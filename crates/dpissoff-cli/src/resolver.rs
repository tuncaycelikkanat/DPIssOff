//! Bounded DNS resolution interface, OS `getaddrinfo` adapter, and post-DNS SSRF validation
//! (`REQ-V2-S03`, `REQ-V2-S06`, `docs/REPOSITORY_STRUCTURE.md`).
//!
//! Enforces:
//! - Pre-resolution SOCKS5 target and port allowlist checking (`dpissoff_core::ssrf`).
//! - Literal IP fast-path bypassing DNS while checking SSRF ranges.
//! - Fixed `Semaphore(DNS_CONCURRENCY_LIMIT)` permit moved into `spawn_blocking` so an
//!   outer timeout never releases the blocking slot prematurely.
//! - Single-resolution validation across **all** returned IPs (up to `MAX_RESOLVED_IPS`) to
//!   defeat mixed public/private DNS rebinding responses before returning a direct [`SocketAddr`].

use std::error::Error;
use std::fmt;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use dpissoff_core::resource::ResourceBudget;
use dpissoff_core::socks5::{Socks5ReplyCode, Socks5Request, Socks5TargetAddr};
use dpissoff_core::ssrf::{
    DestinationPolicy, SsrfDenial, validate_destination_ip, validate_resolved_ips,
    validate_socks5_request,
};
use tokio::sync::Semaphore;

/// Static, privacy-safe error returned by a [`DnsLookupBackend`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsBackendError {
    /// Underlying resolver failed to produce an address list.
    LookupFailed,
}

impl fmt::Display for DnsBackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LookupFailed => f.write_str("DNS backend lookup failed"),
        }
    }
}

impl Error for DnsBackendError {}

/// Hard cap on unique IP addresses collected per OS `getaddrinfo` resolution.
pub const MAX_RESOLVED_IPS: usize = 64;

/// Synchronous blocking DNS resolution adapter executed inside `tokio::task::spawn_blocking`.
///
/// Production implementations must avoid mutating system DNS configuration (`REQ-V2-I01`)
/// and must never embed sensitive query targets in [`DnsBackendError`].
pub trait DnsLookupBackend: Send + Sync + 'static {
    /// Resolves `host` for destination `port` using OS or mock resolution semantics.
    fn resolve_blocking(&self, host: &str, port: u16) -> Result<Vec<IpAddr>, DnsBackendError>;
}

/// OS `getaddrinfo` [`DnsLookupBackend`] executed inside [`BoundedResolver`]'s bounded
/// blocking pool (`REQ-V2-S03`, `REQ-V2-I01`).
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemDnsBackend;

impl DnsLookupBackend for SystemDnsBackend {
    fn resolve_blocking(&self, host: &str, port: u16) -> Result<Vec<IpAddr>, DnsBackendError> {
        let addrs = (host, port)
            .to_socket_addrs()
            .map_err(|_| DnsBackendError::LookupFailed)?;
        let mut unique = Vec::new();
        for addr in addrs {
            let ip = addr.ip();
            if !unique.contains(&ip) {
                unique.push(ip);
                if unique.len() >= MAX_RESOLVED_IPS {
                    break;
                }
            }
        }
        Ok(unique)
    }
}

/// Static, privacy-safe resolution and SSRF enforcement error (`REQ-V2-S03`, `REQ-V2-S07`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolverError {
    /// Destination violated SSRF CIDR, command, port allowlist, or empty-resolution policy.
    SsrfDenied(SsrfDenial),
    /// Concurrent DNS resolution quota (`DNS_CONCURRENCY_LIMIT = 16`) is exhausted.
    DnsQuotaExhausted,
    /// Blocking DNS resolution exceeded `dns_timeout_ms`.
    DnsTimeout,
    /// Blocking DNS backend returned an error.
    DnsLookupFailed,
    /// Blocking DNS task aborted or was cancelled.
    TaskCancelled,
}

impl ResolverError {
    /// Canonical RFC 1928 SOCKS5 `REP` reply code (`0x02`/`0x07` SSRF, `0x04` DNS, `0x01` internal).
    #[must_use]
    pub const fn reply_code(self) -> Socks5ReplyCode {
        match self {
            Self::SsrfDenied(denial) => denial.reply_code(),
            Self::DnsTimeout | Self::DnsLookupFailed => Socks5ReplyCode::HostUnreachable,
            Self::DnsQuotaExhausted | Self::TaskCancelled => Socks5ReplyCode::GeneralFailure,
        }
    }
}

impl fmt::Display for ResolverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SsrfDenied(denial) => denial.fmt(f),
            Self::DnsQuotaExhausted => f.write_str("DNS concurrency limit exhausted"),
            Self::DnsTimeout => f.write_str("DNS resolution timed out"),
            Self::DnsLookupFailed => f.write_str("DNS resolution failed"),
            Self::TaskCancelled => f.write_str("DNS resolution task cancelled"),
        }
    }
}

impl Error for ResolverError {}

/// Concurrency-bounded, timeout-enforced resolver with post-DNS SSRF validation.
#[derive(Debug, Clone)]
pub struct BoundedResolver<B> {
    policy: DestinationPolicy,
    dns_semaphore: Arc<Semaphore>,
    dns_timeout: Duration,
    backend: Arc<B>,
}

impl BoundedResolver<SystemDnsBackend> {
    /// Creates a bounded resolver backed by OS `getaddrinfo` ([`SystemDnsBackend`]).
    #[must_use]
    pub fn with_system_dns(policy: DestinationPolicy, budget: ResourceBudget) -> Self {
        Self::new(policy, budget, Arc::new(SystemDnsBackend))
    }
}

impl<B: DnsLookupBackend> BoundedResolver<B> {
    /// Creates a bounded resolver using `policy`, `budget`, and blocking `backend`.
    #[must_use]
    pub fn new(policy: DestinationPolicy, budget: ResourceBudget, backend: Arc<B>) -> Self {
        Self {
            policy,
            dns_semaphore: Arc::new(Semaphore::new(budget.dns_concurrency_limit())),
            dns_timeout: Duration::from_millis(budget.timeouts().dns_ms()),
            backend,
        }
    }

    /// Active destination SSRF/port policy.
    #[must_use]
    pub const fn policy(&self) -> &DestinationPolicy {
        &self.policy
    }

    /// Configured blocking DNS lookup timeout.
    #[must_use]
    pub const fn dns_timeout(&self) -> Duration {
        self.dns_timeout
    }

    /// Currently available DNS concurrency permits (maximum `DNS_CONCURRENCY_LIMIT`).
    #[must_use]
    pub fn available_dns_permits(&self) -> usize {
        self.dns_semaphore.available_permits()
    }

    /// Validates a parsed [`Socks5Request`], resolves domain targets through the bounded
    /// blocking pool, and returns the first SSRF-verified [`SocketAddr`] for direct connect.
    pub async fn resolve_socks5_target(
        &self,
        req: &Socks5Request,
    ) -> Result<SocketAddr, ResolverError> {
        validate_socks5_request(req, &self.policy).map_err(ResolverError::SsrfDenied)?;

        let port = req.port();
        let host = match req.addr() {
            Socks5TargetAddr::Ipv4(v4) => {
                return validate_destination_ip(IpAddr::V4(*v4), port, &self.policy)
                    .map_err(ResolverError::SsrfDenied);
            }
            Socks5TargetAddr::Ipv6(v6) => {
                return validate_destination_ip(IpAddr::V6(*v6), port, &self.policy)
                    .map_err(ResolverError::SsrfDenied);
            }
            Socks5TargetAddr::Domain(domain) => {
                if let Ok(ip) = domain.parse::<IpAddr>() {
                    return validate_destination_ip(ip, port, &self.policy)
                        .map_err(ResolverError::SsrfDenied);
                }
                domain.clone()
            }
        };

        let permit = self
            .dns_semaphore
            .clone()
            .try_acquire_owned()
            .map_err(|_| ResolverError::DnsQuotaExhausted)?;
        let backend = Arc::clone(&self.backend);
        let handle = tokio::task::spawn_blocking(move || {
            let _held_permit = permit;
            backend.resolve_blocking(&host, port)
        });

        let join_result = tokio::time::timeout(self.dns_timeout, handle)
            .await
            .map_err(|_| ResolverError::DnsTimeout)?;
        let ips = join_result
            .map_err(|_| ResolverError::TaskCancelled)?
            .map_err(|_| ResolverError::DnsLookupFailed)?;

        validate_resolved_ips(&ips, port, &self.policy).map_err(ResolverError::SsrfDenied)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;

    use dpissoff_core::protocol::ParseStatus;
    use dpissoff_core::resource::{DNS_CONCURRENCY_LIMIT, MAX_BLOCKING_THREADS, TimeoutBudget};
    use dpissoff_core::socks5::parse_request;
    use dpissoff_core::ssrf::SsrfDenialReason;
    use tokio::runtime::Builder;

    use super::*;

    fn req_domain(host: &str, port: u16) -> Result<Socks5Request, Box<dyn Error>> {
        let len = u8::try_from(host.len())?;
        let mut raw = vec![0x05, 0x01, 0x00, 0x03, len];
        raw.extend_from_slice(host.as_bytes());
        raw.extend_from_slice(&port.to_be_bytes());
        match parse_request(&raw)? {
            ParseStatus::Complete { value, .. } => Ok(value),
            ParseStatus::Incomplete { .. } => Err("incomplete domain request fixture".into()),
        }
    }

    fn req_ipv4(ip: Ipv4Addr, port: u16) -> Result<Socks5Request, Box<dyn Error>> {
        let mut raw = vec![0x05, 0x01, 0x00, 0x01];
        raw.extend_from_slice(&ip.octets());
        raw.extend_from_slice(&port.to_be_bytes());
        match parse_request(&raw)? {
            ParseStatus::Complete { value, .. } => Ok(value),
            ParseStatus::Incomplete { .. } => Err("incomplete IPv4 request fixture".into()),
        }
    }

    fn req_ipv6(ip: Ipv6Addr, port: u16) -> Result<Socks5Request, Box<dyn Error>> {
        let mut raw = vec![0x05, 0x01, 0x00, 0x04];
        raw.extend_from_slice(&ip.octets());
        raw.extend_from_slice(&port.to_be_bytes());
        match parse_request(&raw)? {
            ParseStatus::Complete { value, .. } => Ok(value),
            ParseStatus::Incomplete { .. } => Err("incomplete IPv6 request fixture".into()),
        }
    }

    struct MockDns {
        calls: AtomicUsize,
        result: Result<Vec<IpAddr>, DnsBackendError>,
    }

    impl DnsLookupBackend for MockDns {
        fn resolve_blocking(
            &self,
            _host: &str,
            _port: u16,
        ) -> Result<Vec<IpAddr>, DnsBackendError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.result.clone()
        }
    }

    struct BlockingDns {
        started_tx: mpsc::Sender<()>,
        release_rx: std::sync::Mutex<mpsc::Receiver<()>>,
        done_tx: mpsc::Sender<()>,
    }

    impl DnsLookupBackend for BlockingDns {
        fn resolve_blocking(
            &self,
            _host: &str,
            _port: u16,
        ) -> Result<Vec<IpAddr>, DnsBackendError> {
            let _ = self.started_tx.send(());
            if let Ok(rx) = self.release_rx.lock() {
                let _ = rx.recv_timeout(Duration::from_secs(5));
            }
            let _ = self.done_tx.send(());
            Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))])
        }
    }

    fn test_runtime() -> Result<tokio::runtime::Runtime, Box<dyn Error>> {
        Ok(Builder::new_current_thread()
            .max_blocking_threads(MAX_BLOCKING_THREADS)
            .enable_time()
            .build()?)
    }

    #[test]
    fn fast_path_literals_and_post_dns_ssrf_rebinding_checks() -> Result<(), Box<dyn Error>> {
        let rt = test_runtime()?;
        let policy = DestinationPolicy::new(false, &[443])?;
        let backend = Arc::new(MockDns {
            calls: AtomicUsize::new(0),
            result: Ok(vec![
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
            ]),
        });
        let resolver = BoundedResolver::new(policy.clone(), ResourceBudget::default(), backend);

        let lit_v4_req = req_ipv4(Ipv4Addr::new(93, 184, 216, 34), 443)?;
        let lit_v6_req = req_ipv6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1), 443)?;
        let smuggled_v4_req = req_domain("93.184.216.34", 443)?;
        let rebind_req = req_domain("rebind.example.com", 443)?;

        rt.block_on(async {
            // Public IPv4/IPv6 literals succeed without calling DNS backend.
            let public_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443);
            assert_eq!(
                resolver.resolve_socks5_target(&lit_v4_req).await,
                Ok(public_v4)
            );
            let public_v6 = SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
                443,
            );
            assert_eq!(
                resolver.resolve_socks5_target(&lit_v6_req).await,
                Ok(public_v6)
            );
            assert_eq!(resolver.backend.calls.load(Ordering::SeqCst), 0);

            // Literal IPv4 smuggled in ATYP 0x03 stays off the DNS backend too.
            assert_eq!(
                resolver.resolve_socks5_target(&smuggled_v4_req).await,
                Ok(public_v4)
            );
            assert_eq!(resolver.backend.calls.load(Ordering::SeqCst), 0);

            // Mixed public + loopback DNS rebinding response rejects entire resolution (`0x02`).
            let rebind_err = resolver.resolve_socks5_target(&rebind_req).await.err();
            assert!(matches!(rebind_err, Some(ResolverError::SsrfDenied(_))));
            assert_eq!(
                rebind_err.map(ResolverError::reply_code),
                Some(Socks5ReplyCode::ConnectionNotAllowed)
            );
            assert_eq!(resolver.backend.calls.load(Ordering::SeqCst), 1);
            assert_eq!(resolver.available_dns_permits(), DNS_CONCURRENCY_LIMIT);
        });

        // Clean single public resolution succeeds; empty and failed resolutions fail closed.
        let ok_resolver = BoundedResolver::new(
            policy.clone(),
            ResourceBudget::default(),
            Arc::new(MockDns {
                calls: AtomicUsize::new(0),
                result: Ok(vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))]),
            }),
        );
        let empty_resolver = BoundedResolver::new(
            policy.clone(),
            ResourceBudget::default(),
            Arc::new(MockDns {
                calls: AtomicUsize::new(0),
                result: Ok(Vec::new()),
            }),
        );
        let err_resolver = BoundedResolver::new(
            policy,
            ResourceBudget::default(),
            Arc::new(MockDns {
                calls: AtomicUsize::new(0),
                result: Err(DnsBackendError::LookupFailed),
            }),
        );

        let ok_req = req_domain("example.com", 443)?;
        let empty_req = req_domain("empty.example.com", 443)?;
        let fail_req = req_domain("fail.example.com", 443)?;

        rt.block_on(async {
            assert_eq!(
                ok_resolver.resolve_socks5_target(&ok_req).await,
                Ok(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
                    443
                ))
            );
            assert!(matches!(
                empty_resolver.resolve_socks5_target(&empty_req).await,
                Err(ResolverError::SsrfDenied(denial))
                    if denial.reason() == SsrfDenialReason::EmptyResolution
            ));
            let fail = err_resolver.resolve_socks5_target(&fail_req).await;
            assert_eq!(fail, Err(ResolverError::DnsLookupFailed));
            assert_eq!(
                fail.err().map(ResolverError::reply_code),
                Some(Socks5ReplyCode::HostUnreachable)
            );
        });

        Ok(())
    }

    #[test]
    fn enforces_dns_concurrency_quota_and_holds_permit_past_timeout() -> Result<(), Box<dyn Error>>
    {
        let rt = test_runtime()?;
        let policy = DestinationPolicy::new(false, &[443])?;
        let timeouts = TimeoutBudget::try_new(5_000, 500, 10_000, 2_000, 30_000, 300_000)?;
        let budget = ResourceBudget::try_new(256, timeouts)?;

        let (started_tx, started_rx) = mpsc::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let (done_tx, done_rx) = mpsc::channel::<()>();
        let resolver = BoundedResolver::new(
            policy.clone(),
            budget,
            Arc::new(BlockingDns {
                started_tx,
                release_rx: std::sync::Mutex::new(release_rx),
                done_tx,
            }),
        );

        let slow_req = req_domain("slow.example.com", 443)?;
        let saturated_req = req_domain("saturated.example.com", 443)?;

        rt.block_on(async {
            let timed_out = resolver.resolve_socks5_target(&slow_req).await;
            assert!(started_rx.recv_timeout(Duration::from_secs(2)).is_ok());
            assert_eq!(timed_out, Err(ResolverError::DnsTimeout));
            assert_eq!(
                timed_out.err().map(ResolverError::reply_code),
                Some(Socks5ReplyCode::HostUnreachable)
            );
            // Permit MUST stay held by the in-flight blocking task after timeout!
            assert_eq!(resolver.available_dns_permits(), DNS_CONCURRENCY_LIMIT - 1);

            // Saturating the remaining 15 permits causes the next lookup to return DnsQuotaExhausted.
            let mut held = Vec::new();
            for _ in 0..(DNS_CONCURRENCY_LIMIT - 1) {
                held.push(resolver.dns_semaphore.clone().try_acquire_owned()?);
            }
            assert_eq!(resolver.available_dns_permits(), 0);
            let exhausted = resolver.resolve_socks5_target(&saturated_req).await;
            assert_eq!(exhausted, Err(ResolverError::DnsQuotaExhausted));
            assert_eq!(
                exhausted.err().map(ResolverError::reply_code),
                Some(Socks5ReplyCode::GeneralFailure)
            );
            drop(held);

            release_tx.send(())?;
            done_rx.recv_timeout(Duration::from_secs(5))?;
            // Yield once or poll until spawned closure finishes dropping `_held_permit`.
            tokio::task::yield_now().await;
            for _ in 0..50 {
                if resolver.available_dns_permits() == DNS_CONCURRENCY_LIMIT {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(resolver.available_dns_permits(), DNS_CONCURRENCY_LIMIT);

            Ok::<(), Box<dyn Error>>(())
        })?;

        let loopback_denial =
            validate_destination_ip(IpAddr::V4(Ipv4Addr::LOCALHOST), 443, &policy)
                .err()
                .ok_or("loopback IP must fail SSRF check")?;
        for err in [
            ResolverError::SsrfDenied(loopback_denial),
            ResolverError::DnsQuotaExhausted,
            ResolverError::DnsTimeout,
            ResolverError::DnsLookupFailed,
            ResolverError::TaskCancelled,
        ] {
            let text = err.to_string();
            assert!(!text.is_empty());
            assert!(!text.chars().any(char::is_control));
            assert!(!text.contains("127.0.0.1"));
            assert!(!text.contains("example.com"));
        }

        Ok(())
    }

    #[test]
    fn system_dns_backend_rejects_localhost_via_post_dns_ssrf_without_external_dns()
    -> Result<(), Box<dyn Error>> {
        let rt = test_runtime()?;
        let policy = DestinationPolicy::new(false, &[443])?;
        let resolver = BoundedResolver::with_system_dns(policy, ResourceBudget::default());
        let localhost_req = req_domain("localhost", 443)?;

        rt.block_on(async {
            let err = resolver
                .resolve_socks5_target(&localhost_req)
                .await
                .err()
                .ok_or("localhost must fail post-DNS SSRF validation")?;
            assert!(matches!(
                err,
                ResolverError::SsrfDenied(denial)
                    if denial.reason() == SsrfDenialReason::LoopbackAddress
            ));
            assert_eq!(err.reply_code(), Socks5ReplyCode::ConnectionNotAllowed);
            assert_eq!(resolver.available_dns_permits(), DNS_CONCURRENCY_LIMIT);
            Ok::<(), Box<dyn Error>>(())
        })?;

        Ok(())
    }
}
