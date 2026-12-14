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
use std::fs::File;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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

const MAX_RESOLV_CONF_BYTES: u64 = 8192;
const MAX_RESOLV_SERVERS: usize = 4;
const FAST_DNS_UDP_TIMEOUT: Duration = Duration::from_millis(1500);
const MAX_DNS_UDP_PACKET_BYTES: usize = 1500;

fn parse_resolv_conf_ipv4_nameservers(content: &str) -> Vec<Ipv4Addr> {
    let mut servers = Vec::new();
    for raw_line in content.lines() {
        let line = raw_line.split(['#', ';']).next().unwrap_or("").trim();
        let mut parts = line.split_whitespace();
        if parts.next() == Some("nameserver") {
            if let Some(ip_str) = parts.next() {
                if let Ok(v4) = ip_str.parse::<Ipv4Addr>() {
                    if !servers.contains(&v4) {
                        servers.push(v4);
                        if servers.len() >= MAX_RESOLV_SERVERS {
                            break;
                        }
                    }
                }
            }
        }
    }
    servers
}

fn read_resolv_conf_ipv4_nameservers(path: &str) -> Vec<SocketAddr> {
    let Ok(file) = File::open(path) else {
        return Vec::new();
    };
    let mut content = String::new();
    if file
        .take(MAX_RESOLV_CONF_BYTES)
        .read_to_string(&mut content)
        .is_err()
    {
        return Vec::new();
    }
    parse_resolv_conf_ipv4_nameservers(&content)
        .into_iter()
        .map(|ip| SocketAddr::new(IpAddr::V4(ip), 53))
        .collect()
}

fn encode_dns_a_query(txid: u16, host: &str) -> Option<Vec<u8>> {
    let trimmed = host.trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    let mut pkt = Vec::with_capacity(trimmed.len() + 18);
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&0x0100_u16.to_be_bytes()); // Standard query, RD=1
    pkt.extend_from_slice(&1_u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0_u16.to_be_bytes()); // ANCOUNT=0
    pkt.extend_from_slice(&0_u16.to_be_bytes()); // NSCOUNT=0
    pkt.extend_from_slice(&0_u16.to_be_bytes()); // ARCOUNT=0

    for label in trimmed.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return None;
        }
        pkt.push(bytes.len() as u8);
        pkt.extend_from_slice(bytes);
    }
    pkt.push(0); // Root label
    pkt.extend_from_slice(&1_u16.to_be_bytes()); // QTYPE = A
    pkt.extend_from_slice(&1_u16.to_be_bytes()); // QCLASS = IN
    Some(pkt)
}

fn skip_dns_name(packet: &[u8], start: usize) -> Option<usize> {
    let mut idx = start;
    for _ in 0..128 {
        let len_byte = *packet.get(idx)?;
        if len_byte == 0 {
            return Some(idx + 1);
        }
        match len_byte & 0xC0 {
            0xC0 => {
                // Compression pointer consumes 2 bytes and terminates the name field here.
                let _second = *packet.get(idx + 1)?;
                return Some(idx + 2);
            }
            0x00 => {
                let next = idx + 1 + usize::from(len_byte);
                if next > packet.len() {
                    return None;
                }
                idx = next;
            }
            _ => return None,
        }
    }
    None
}

fn decode_dns_a_response(packet: &[u8], expected_txid: u16) -> Option<Vec<IpAddr>> {
    if packet.len() < 12 {
        return None;
    }
    let txid = u16::from_be_bytes([packet[0], packet[1]]);
    if txid != expected_txid {
        return None;
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let qr = (flags & 0x8000) != 0;
    let tc = (flags & 0x0200) != 0;
    let rcode = flags & 0x000F;
    if !qr || tc || rcode != 0 {
        return None;
    }

    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    let ancount = u16::from_be_bytes([packet[6], packet[7]]);

    let mut offset = 12_usize;
    for _ in 0..qdcount {
        offset = skip_dns_name(packet, offset)?;
        offset = offset.checked_add(4)?;
        if offset > packet.len() {
            return None;
        }
    }

    let mut ips = Vec::new();
    for _ in 0..ancount {
        offset = skip_dns_name(packet, offset)?;
        let header_end = offset.checked_add(10)?;
        if header_end > packet.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let rclass = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
        let rdlength = usize::from(u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]));
        let rdata_end = header_end.checked_add(rdlength)?;
        if rdata_end > packet.len() {
            return None;
        }
        if rtype == 1 && rclass == 1 && rdlength == 4 {
            let ip = IpAddr::V4(Ipv4Addr::new(
                packet[header_end],
                packet[header_end + 1],
                packet[header_end + 2],
                packet[header_end + 3],
            ));
            if !ips.contains(&ip) {
                ips.push(ip);
                if ips.len() >= MAX_RESOLVED_IPS {
                    break;
                }
            }
        }
        offset = rdata_end;
    }

    (!ips.is_empty()).then_some(ips)
}

fn next_dns_txid(seed: u16) -> u16 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0_u128, |d| d.as_nanos());
    let mixed = nanos ^ u128::from(std::process::id()) ^ u128::from(seed);
    ((mixed & 0xFFFF) as u16) ^ 0x53A1
}

fn resolve_ipv4_udp(
    host: &str,
    nameservers: &[SocketAddr],
    timeout: Duration,
) -> Option<Vec<IpAddr>> {
    if !host.trim_end_matches('.').contains('.') || nameservers.is_empty() {
        return None;
    }
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.set_read_timeout(Some(timeout)).ok()?;
    sock.set_write_timeout(Some(timeout)).ok()?;

    let mut recv_buf = [0_u8; MAX_DNS_UDP_PACKET_BYTES];
    for (idx, &ns) in nameservers.iter().enumerate() {
        let txid = next_dns_txid(idx as u16);
        let query = encode_dns_a_query(txid, host)?;
        if sock.send_to(&query, ns).is_err() {
            continue;
        }
        for _ in 0..4 {
            let Ok((n, src)) = sock.recv_from(&mut recv_buf) else {
                break;
            };
            if src != ns {
                continue;
            }
            if let Some(ips) = decode_dns_a_response(&recv_buf[..n], txid) {
                return Some(ips);
            }
            break;
        }
    }
    None
}

impl SystemDnsBackend {
    fn resolve_with_nameservers(
        &self,
        host: &str,
        port: u16,
        nameservers: &[SocketAddr],
    ) -> Result<Vec<IpAddr>, DnsBackendError> {
        if let Some(ips) = resolve_ipv4_udp(host, nameservers, FAST_DNS_UDP_TIMEOUT) {
            return Ok(ips);
        }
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

impl DnsLookupBackend for SystemDnsBackend {
    fn resolve_blocking(&self, host: &str, port: u16) -> Result<Vec<IpAddr>, DnsBackendError> {
        let nameservers = if host.trim_end_matches('.').contains('.') {
            read_resolv_conf_ipv4_nameservers("/etc/resolv.conf")
        } else {
            Vec::new()
        };
        self.resolve_with_nameservers(host, port, &nameservers)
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

    #[test]
    fn fast_ipv4_udp_dns_parses_resolv_conf_wire_format_and_mock_server()
    -> Result<(), Box<dyn Error>> {
        use super::{
            decode_dns_a_response, encode_dns_a_query, parse_resolv_conf_ipv4_nameservers,
            resolve_ipv4_udp,
        };

        let parsed = parse_resolv_conf_ipv4_nameservers(
            "# comment\nnameserver ::1\nnameserver 8.8.8.8 # inline\nnameserver 8.8.8.8\nnameserver 1.1.1.1\nsearch local\n",
        );
        assert_eq!(
            parsed,
            vec![Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::new(1, 1, 1, 1)]
        );

        let query = encode_dns_a_query(0x1234, "discord.com.").ok_or("valid host encodes")?;
        assert_eq!(&query[0..2], &[0x12, 0x34]);
        assert!(encode_dns_a_query(1, "").is_none());
        assert!(encode_dns_a_query(1, "bad..label").is_none());
        assert!(encode_dns_a_query(1, &"a".repeat(64)).is_none());

        // Construct RFC 1035 compressed response for `discord.com` -> `162.159.136.232`.
        let mut resp = Vec::new();
        resp.extend_from_slice(&0x1234_u16.to_be_bytes());
        resp.extend_from_slice(&0x8180_u16.to_be_bytes()); // QR=1, RD=1, RA=1, RCODE=0
        resp.extend_from_slice(&1_u16.to_be_bytes()); // QDCOUNT=1
        resp.extend_from_slice(&2_u16.to_be_bytes()); // ANCOUNT=2 (one CNAME/other + one A)
        resp.extend_from_slice(&0_u16.to_be_bytes());
        resp.extend_from_slice(&0_u16.to_be_bytes());
        // Question: 7discord3com0 TYPE=A CLASS=IN
        resp.extend_from_slice(&query[12..]);
        // Answer 1: compressed name 0xC00C, TYPE=TXT (16), CLASS=IN, TTL=60, RDLENGTH=1, data=0
        resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x10, 0x00, 0x01, 0, 0, 0, 60, 0, 1, 0]);
        // Answer 2: compressed name 0xC00C, TYPE=A (1), CLASS=IN, TTL=60, RDLENGTH=4, 162.159.136.232
        resp.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 162, 159, 136, 232,
        ]);
        assert_eq!(
            decode_dns_a_response(&resp, 0x1234),
            Some(vec![IpAddr::V4(Ipv4Addr::new(162, 159, 136, 232))])
        );

        // Reject wrong txid, RCODE != 0, TC=1, short header, and bad label flags.
        assert!(decode_dns_a_response(&resp, 0x9999).is_none());
        assert!(decode_dns_a_response(&resp[..8], 0x1234).is_none());
        let mut rcode_fail = resp.clone();
        rcode_fail[3] = 0x83;
        assert!(decode_dns_a_response(&rcode_fail, 0x1234).is_none());
        let mut tc_fail = resp.clone();
        tc_fail[2] |= 0x02;
        assert!(decode_dns_a_response(&tc_fail, 0x1234).is_none());

        // Mock UDP DNS responder on loopback verifying end-to-end `resolve_ipv4_udp`.
        let server = UdpSocket::bind("127.0.0.1:0")?;
        let srv_addr = server.local_addr()?;
        let srv_thread = std::thread::spawn(move || {
            let mut buf = [0_u8; 512];
            if let Ok((n, peer)) = server.recv_from(&mut buf) {
                if n >= 12 {
                    let mut reply = Vec::new();
                    reply.extend_from_slice(&buf[0..2]); // echo txid
                    reply.extend_from_slice(&0x8180_u16.to_be_bytes());
                    reply.extend_from_slice(&1_u16.to_be_bytes());
                    reply.extend_from_slice(&1_u16.to_be_bytes());
                    reply.extend_from_slice(&0_u32.to_be_bytes());
                    reply.extend_from_slice(&buf[12..n]); // echo question
                    reply.extend_from_slice(&[
                        0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34,
                    ]);
                    let _ = server.send_to(&reply, peer);
                }
            }
        });

        // Single-label hosts must bypass UDP DNS so /etc/hosts handles `localhost`.
        assert!(resolve_ipv4_udp("localhost", &[srv_addr], Duration::from_millis(50)).is_none());
        let resolved = resolve_ipv4_udp("example.com", &[srv_addr], Duration::from_millis(500));
        assert_eq!(
            resolved,
            Some(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))])
        );
        let _ = srv_thread.join();

        // Exercise `read_resolv_conf_ipv4_nameservers` (present & missing), `DnsBackendError`
        // Display, `BoundedResolver` getters, and edge error paths in UDP/wire parsing.
        assert!(
            super::read_resolv_conf_ipv4_nameservers("/nonexistent/dpissoff-resolv").is_empty()
        );
        let tmp_resolv =
            std::env::temp_dir().join(format!("dpissoff-resolv-test-{}.conf", std::process::id()));
        std::fs::write(&tmp_resolv, "nameserver 8.8.8.8\nnameserver 1.1.1.1\n")?;
        if let Some(p_str) = tmp_resolv.to_str() {
            assert_eq!(super::read_resolv_conf_ipv4_nameservers(p_str).len(), 2);
        }
        let _ = std::fs::remove_file(&tmp_resolv);

        assert!(!DnsBackendError::LookupFailed.to_string().is_empty());
        let getter_res = BoundedResolver::with_system_dns(
            DestinationPolicy::new(false, &[443])?,
            ResourceBudget::default(),
        );
        assert!(!getter_res.policy().allowed_ports().is_empty());
        assert!(getter_res.dns_timeout() >= Duration::from_millis(500));

        // Reserved label flag `0x40`, overlong label, and truncated headers must decode to `None`.
        let mut bad_label = resp.clone();
        bad_label[12] = 0x40;
        assert!(decode_dns_a_response(&bad_label, 0x1234).is_none());
        let mut overlong_label = resp.clone();
        overlong_label[12] = 63;
        assert!(decode_dns_a_response(&overlong_label[..20], 0x1234).is_none());
        assert!(decode_dns_a_response(&resp[..12 + 12], 0x1234).is_none());
        assert!(decode_dns_a_response(&resp[..resp.len() - 12], 0x1234).is_none());
        assert!(decode_dns_a_response(&resp[..resp.len() - 2], 0x1234).is_none());

        // Mock server fallback across a dead/non-responding nameserver then valid nameserver.
        let dead_sock = UdpSocket::bind("127.0.0.1:0")?;
        let dead_addr = dead_sock.local_addr()?;
        drop(dead_sock);
        let srv2 = UdpSocket::bind("127.0.0.1:0")?;
        let srv2_addr = srv2.local_addr()?;
        let srv2_thread = std::thread::spawn(move || {
            let mut buf = [0_u8; 512];
            if let Ok((n, peer)) = srv2.recv_from(&mut buf) {
                if n >= 12 {
                    let mut reply = Vec::new();
                    reply.extend_from_slice(&buf[0..2]);
                    reply.extend_from_slice(&0x8180_u16.to_be_bytes());
                    reply.extend_from_slice(&1_u16.to_be_bytes());
                    reply.extend_from_slice(&1_u16.to_be_bytes());
                    reply.extend_from_slice(&0_u32.to_be_bytes());
                    reply.extend_from_slice(&buf[12..n]);
                    reply.extend_from_slice(&[
                        0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 162, 159, 136, 232,
                    ]);
                    let _ = srv2.send_to(&reply, peer);
                }
            }
        });
        assert_eq!(
            resolve_ipv4_udp(
                "example.com",
                &[dead_addr, srv2_addr],
                Duration::from_millis(50)
            ),
            Some(vec![IpAddr::V4(Ipv4Addr::new(162, 159, 136, 232))])
        );
        let _ = srv2_thread.join();

        // Mock server returning an RCODE=3 failure followed by timeout tests fallback `None`.
        let fail_srv = UdpSocket::bind("127.0.0.1:0")?;
        let fail_addr = fail_srv.local_addr()?;
        let fail_thread = std::thread::spawn(move || {
            let mut buf = [0_u8; 64];
            if let Ok((n, peer)) = fail_srv.recv_from(&mut buf) {
                if n >= 12 {
                    let mut reply = vec![buf[0], buf[1], 0x81, 0x83, 0, 1, 0, 0, 0, 0, 0, 0];
                    reply.extend_from_slice(&buf[12..n]);
                    let _ = fail_srv.send_to(&reply, peer);
                }
            }
        });
        assert!(resolve_ipv4_udp("example.com", &[fail_addr], Duration::from_millis(50)).is_none());
        let _ = fail_thread.join();

        let srv3 = UdpSocket::bind("127.0.0.1:0")?;
        let srv3_addr = srv3.local_addr()?;
        let srv3_thread = std::thread::spawn(move || {
            let mut buf = [0_u8; 512];
            if let Ok((n, peer)) = srv3.recv_from(&mut buf) {
                if n >= 12 {
                    let mut reply = Vec::new();
                    reply.extend_from_slice(&buf[0..2]);
                    reply.extend_from_slice(&0x8180_u16.to_be_bytes());
                    reply.extend_from_slice(&1_u16.to_be_bytes());
                    reply.extend_from_slice(&1_u16.to_be_bytes());
                    reply.extend_from_slice(&0_u32.to_be_bytes());
                    reply.extend_from_slice(&buf[12..n]);
                    reply.extend_from_slice(&[
                        0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34,
                    ]);
                    let _ = srv3.send_to(&reply, peer);
                }
            }
        });
        assert_eq!(
            SystemDnsBackend.resolve_with_nameservers("example.com", 443, &[srv3_addr])?,
            vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]
        );
        let _ = srv3_thread.join();

        assert!(
            SystemDnsBackend
                .resolve_with_nameservers("invalidhost_nonexistent_dpissoff", 443, &[])
                .is_err()
        );

        Ok(())
    }
}
