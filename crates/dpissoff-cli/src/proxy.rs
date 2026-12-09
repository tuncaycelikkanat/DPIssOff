//! Bounded local proxy admission, quota pool, and protocol lifecycle foundation
//! (`REQ-V2-S02`, `REQ-V2-S03`, `REQ-V2-S06`, `docs/REPOSITORY_STRUCTURE.md`).
//!
//! Coordinates:
//! - Loopback-only bind address enforcement (`127.0.0.1` or `::1`),
//! - `RLIMIT_NOFILE`-reconciled connection and pending-handshake RAII permit quotas,
//! - Fail-closed cross-user peer UID verification before handshake evaluation,
//! - Bounded SOCKS5 greeting/request parsing (`<= 257` / `<= 262` bytes) and SSRF-validated
//!   target resolution.
//!
//! **Implementation status:** Live `TcpListener` binding, live `NETLINK_SOCK_DIAG` queries,
//! and bidirectional payload forwarding (`executor.rs`) are **not** wired in this offline
//! foundation. Multi-user cross-UID enforcement remains subject to `TEST-V2-S02-VM`.

use std::error::Error;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use dpissoff_core::access::AccessDenial;
use dpissoff_core::protocol::{ParseStatus, ProtocolError};
use dpissoff_core::resource::{
    MAX_PENDING_HANDSHAKES, NofileAdjustment, ResourceBudget, TimeoutBudget,
};
use dpissoff_core::socks5::{Socks5ReplyCode, parse_greeting, parse_request};
use rustix::process::{Resource, getrlimit};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::resolver::{BoundedResolver, DnsLookupBackend, ResolverError};
use crate::sys::sock_diag::{LocalPeerAuthorizer, PeerUidProvider};

/// Static, privacy-safe proxy lifecycle and admission error (`REQ-V2-S07`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyError {
    /// Listener bind address was not a loopback IP (`REQ-V2-S02`).
    NonLoopbackBindForbidden,
    /// `RLIMIT_NOFILE` or configuration limits cannot satisfy minimum FD safety headroom.
    ResourceBudgetExceeded,
    /// Active session connection quota (`effective_max_connections`) is saturated.
    ConnectionQuotaExhausted,
    /// Concurrent SOCKS5 handshake quota (`MAX_PENDING_HANDSHAKES = 64`) is saturated.
    HandshakeQuotaExhausted,
    /// Local peer UID verification failed or denied cross-user access (`REQ-V2-S02`).
    AccessDenied(AccessDenial),
    /// SOCKS5 request command is unsupported in MVP (`0x07`).
    UnsupportedCommand,
    /// SOCKS5 request address type (`ATYP`) is unsupported (`0x08`).
    UnsupportedAddressType,
    /// SOCKS5 greeting/request framing was incomplete, oversized, or malformed.
    ProtocolRejected,
    /// Target resolution or SSRF validation rejected the destination.
    ResolutionFailed(ResolverError),
}

impl ProxyError {
    /// Maps post-handshake rejections to RFC 1928 SOCKS5 reply bytes when applicable.
    ///
    /// Pre-bind errors (`NonLoopbackBindForbidden`, `ResourceBudgetExceeded`) and pre-SOCKS5
    /// cross-user rejections (`AccessDenied`) return `None` because no SOCKS5 reply is sent.
    #[must_use]
    pub const fn socks5_reply_code(self) -> Option<Socks5ReplyCode> {
        match self {
            Self::ResolutionFailed(err) => Some(err.reply_code()),
            Self::UnsupportedCommand => Some(Socks5ReplyCode::CommandNotSupported),
            Self::UnsupportedAddressType => Some(Socks5ReplyCode::AddressTypeNotSupported),
            Self::ConnectionQuotaExhausted
            | Self::HandshakeQuotaExhausted
            | Self::ProtocolRejected => Some(Socks5ReplyCode::GeneralFailure),
            Self::NonLoopbackBindForbidden
            | Self::ResourceBudgetExceeded
            | Self::AccessDenied(_) => None,
        }
    }
}

impl fmt::Display for ProxyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonLoopbackBindForbidden => {
                f.write_str("proxy bind address must be loopback-only")
            }
            Self::ResourceBudgetExceeded => {
                f.write_str("proxy resource budget exceeds RLIMIT_NOFILE safety limits")
            }
            Self::ConnectionQuotaExhausted => f.write_str("proxy connection quota exhausted"),
            Self::HandshakeQuotaExhausted => f.write_str("proxy pending-handshake quota exhausted"),
            Self::AccessDenied(err) => err.fmt(f),
            Self::UnsupportedCommand => f.write_str("SOCKS5 command is not supported"),
            Self::UnsupportedAddressType => f.write_str("SOCKS5 address type is not supported"),
            Self::ProtocolRejected => f.write_str("SOCKS5 protocol payload rejected"),
            Self::ResolutionFailed(err) => err.fmt(f),
        }
    }
}

impl Error for ProxyError {}

/// Validated, loopback-only local proxy configuration and `RLIMIT_NOFILE`-adjusted budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyConfig {
    bind_ip: IpAddr,
    adjusted_budget: NofileAdjustment,
    timeouts: TimeoutBudget,
}

impl ProxyConfig {
    /// Validates loopback bind IP and reconciles `budget` with `nofile_soft`.
    pub fn new(
        bind_ip: IpAddr,
        budget: ResourceBudget,
        nofile_soft: u64,
    ) -> Result<Self, ProxyError> {
        if !bind_ip.is_loopback() {
            return Err(ProxyError::NonLoopbackBindForbidden);
        }
        let adjusted_budget = budget
            .adjust_for_nofile(nofile_soft)
            .map_err(|_| ProxyError::ResourceBudgetExceeded)?;
        Ok(Self {
            bind_ip,
            adjusted_budget,
            timeouts: *budget.timeouts(),
        })
    }

    /// Reconciles `budget` against the current process's `RLIMIT_NOFILE` via `rustix`.
    pub fn from_current_rlimit(
        bind_ip: IpAddr,
        budget: ResourceBudget,
    ) -> Result<Self, ProxyError> {
        let soft = getrlimit(Resource::Nofile).current.unwrap_or(u64::MAX);
        Self::new(bind_ip, budget, soft)
    }

    /// Validated loopback bind address (`127.0.0.1` or `::1`).
    #[must_use]
    pub const fn bind_ip(&self) -> IpAddr {
        self.bind_ip
    }

    /// Effective per-session connection cap after `RLIMIT_NOFILE` clamping.
    #[must_use]
    pub const fn effective_max_connections(&self) -> u16 {
        self.adjusted_budget.effective_max_connections
    }

    /// Fixed maximum concurrent SOCKS5 handshake cap (`64`).
    #[must_use]
    pub const fn max_pending_handshakes(&self) -> u16 {
        MAX_PENDING_HANDSHAKES
    }

    /// Full `RLIMIT_NOFILE`-reconciled budget metadata.
    #[must_use]
    pub const fn adjusted_budget(&self) -> NofileAdjustment {
        self.adjusted_budget
    }

    /// Validated six-phase timeout budget.
    #[must_use]
    pub const fn timeouts(&self) -> TimeoutBudget {
        self.timeouts
    }
}

/// RAII connection-slot permit released automatically when a connection finishes, fails, or cancels.
#[derive(Debug)]
pub struct ConnectionPermit {
    _permit: OwnedSemaphorePermit,
}

/// RAII handshake-phase permit released once SOCKS5 negotiation finishes or fails.
#[derive(Debug)]
pub struct HandshakePermit {
    _permit: OwnedSemaphorePermit,
}

/// Bounded connection and pending-handshake semaphore pool (`REQ-V2-S06`).
#[derive(Debug, Clone)]
pub struct ProxyQuotaPool {
    conn_sem: Arc<Semaphore>,
    hs_sem: Arc<Semaphore>,
}

impl ProxyQuotaPool {
    /// Initializes bounded semaphore quotas from a validated [`ProxyConfig`].
    #[must_use]
    pub fn from_config(config: &ProxyConfig) -> Self {
        Self {
            conn_sem: Arc::new(Semaphore::new(usize::from(
                config.effective_max_connections(),
            ))),
            hs_sem: Arc::new(Semaphore::new(usize::from(config.max_pending_handshakes()))),
        }
    }

    /// Non-blocking connection slot acquisition.
    pub fn try_acquire_connection(&self) -> Result<ConnectionPermit, ProxyError> {
        let permit = self
            .conn_sem
            .clone()
            .try_acquire_owned()
            .map_err(|_| ProxyError::ConnectionQuotaExhausted)?;
        Ok(ConnectionPermit { _permit: permit })
    }

    /// Non-blocking SOCKS5 handshake slot acquisition.
    pub fn try_acquire_handshake(&self) -> Result<HandshakePermit, ProxyError> {
        let permit = self
            .hs_sem
            .clone()
            .try_acquire_owned()
            .map_err(|_| ProxyError::HandshakeQuotaExhausted)?;
        Ok(HandshakePermit { _permit: permit })
    }

    /// Remaining connection slots currently unallocated.
    #[must_use]
    pub fn available_connections(&self) -> usize {
        self.conn_sem.available_permits()
    }

    /// Remaining pending-handshake slots currently unallocated.
    #[must_use]
    pub fn available_handshakes(&self) -> usize {
        self.hs_sem.available_permits()
    }
}

/// Offline proxy connection admission and bounded SOCKS5 handshake controller.
#[derive(Debug, Clone)]
pub struct ProxyAdmissionController<P, B> {
    config: ProxyConfig,
    quotas: ProxyQuotaPool,
    authorizer: LocalPeerAuthorizer<P>,
    resolver: BoundedResolver<B>,
}

impl<P: PeerUidProvider, B: DnsLookupBackend> ProxyAdmissionController<P, B> {
    /// Builds a proxy admission controller from validated config, peer UID authorizer, and resolver.
    #[must_use]
    pub fn new(
        config: ProxyConfig,
        authorizer: LocalPeerAuthorizer<P>,
        resolver: BoundedResolver<B>,
    ) -> Self {
        let quotas = ProxyQuotaPool::from_config(&config);
        Self {
            config,
            quotas,
            authorizer,
            resolver,
        }
    }

    /// Validated proxy configuration.
    #[must_use]
    pub const fn config(&self) -> &ProxyConfig {
        &self.config
    }

    /// Active connection and handshake permit pool.
    #[must_use]
    pub const fn quotas(&self) -> &ProxyQuotaPool {
        &self.quotas
    }

    /// Cross-user local peer UID authorizer.
    #[must_use]
    pub const fn authorizer(&self) -> &LocalPeerAuthorizer<P> {
        &self.authorizer
    }

    /// Bounded DNS and post-DNS SSRF target resolver.
    #[must_use]
    pub const fn resolver(&self) -> &BoundedResolver<B> {
        &self.resolver
    }

    /// Enforces bounded quotas and fail-closed peer UID authorization on an accepted connection.
    ///
    /// On any authorization failure, both [`ConnectionPermit`] and [`HandshakePermit`] are
    /// dropped before returning `Err(ProxyError::AccessDenied(_))`.
    pub fn admit_connection(
        &self,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Result<(ConnectionPermit, HandshakePermit), ProxyError> {
        let conn = self.quotas.try_acquire_connection()?;
        let hs = self.quotas.try_acquire_handshake()?;
        self.authorizer
            .authorize(local, remote)
            .map_err(ProxyError::AccessDenied)?;
        Ok((conn, hs))
    }

    /// Evaluates a bounded SOCKS5 greeting slice (`<= MAX_SOCKS5_GREETING_BYTES`) and returns
    /// the deterministic selected method byte (`0x00` or `0xFF`).
    pub fn evaluate_socks5_greeting(&self, raw: &[u8]) -> Result<u8, ProxyError> {
        match parse_greeting(raw) {
            Ok(ParseStatus::Complete { value, .. }) => Ok(value.selected_method()),
            Ok(ParseStatus::Incomplete { .. }) | Err(_) => Err(ProxyError::ProtocolRejected),
        }
    }

    /// Evaluates a bounded SOCKS5 request slice (`<= MAX_SOCKS5_REQUEST_BYTES`) and executes
    /// pre-DNS, bounded DNS, and post-DNS SSRF validation before upstream connection setup.
    pub async fn evaluate_socks5_request(&self, raw: &[u8]) -> Result<SocketAddr, ProxyError> {
        let req = match parse_request(raw) {
            Ok(ParseStatus::Complete { value, .. }) => value,
            Err(ProtocolError::Unsupported {
                detail: "unsupported SOCKS5 address type (ATYP)",
                ..
            }) => {
                return Err(ProxyError::UnsupportedAddressType);
            }
            Err(ProtocolError::Unsupported { .. }) => {
                return Err(ProxyError::UnsupportedCommand);
            }
            Ok(ParseStatus::Incomplete { .. }) | Err(_) => {
                return Err(ProxyError::ProtocolRejected);
            }
        };
        self.resolver
            .resolve_socks5_target(&req)
            .await
            .map_err(ProxyError::ResolutionFailed)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4};

    use dpissoff_core::access::PeerUidLookup;
    use dpissoff_core::resource::{ABSOLUTE_MAX_CONNECTIONS, MAX_BLOCKING_THREADS, TimeoutBudget};
    use dpissoff_core::socks5::{
        AUTH_METHOD_NO_ACCEPTABLE, AUTH_METHOD_NO_AUTH, MAX_SOCKS5_GREETING_BYTES,
        MAX_SOCKS5_REQUEST_BYTES,
    };
    use dpissoff_core::ssrf::DestinationPolicy;
    use tokio::runtime::Builder;

    use crate::resolver::DnsBackendError;

    use super::*;

    struct MockUid(PeerUidLookup);
    impl PeerUidProvider for MockUid {
        fn lookup_peer_uid(&self, _local: SocketAddr, _remote: SocketAddr) -> PeerUidLookup {
            self.0
        }
    }

    struct MockDns(Result<Vec<IpAddr>, DnsBackendError>);
    impl DnsLookupBackend for MockDns {
        fn resolve_blocking(
            &self,
            _host: &str,
            _port: u16,
        ) -> Result<Vec<IpAddr>, DnsBackendError> {
            self.0.clone()
        }
    }

    fn make_domain_connect(host: &str, port: u16) -> Result<Vec<u8>, Box<dyn Error>> {
        let len = u8::try_from(host.len())?;
        let mut raw = vec![0x05, 0x01, 0x00, 0x03, len];
        raw.extend_from_slice(host.as_bytes());
        raw.extend_from_slice(&port.to_be_bytes());
        Ok(raw)
    }

    #[test]
    fn validates_loopback_bind_and_rlimit_nofile_budget() -> Result<(), Box<dyn Error>> {
        let budget = ResourceBudget::default();
        assert_eq!(
            ProxyConfig::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), budget, 4096),
            Err(ProxyError::NonLoopbackBindForbidden)
        );
        assert_eq!(
            ProxyConfig::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), budget, 4096),
            Err(ProxyError::NonLoopbackBindForbidden)
        );
        assert_eq!(
            ProxyConfig::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), budget, 4096),
            Err(ProxyError::NonLoopbackBindForbidden)
        );
        assert_eq!(
            ProxyConfig::new(IpAddr::V4(Ipv4Addr::LOCALHOST), budget, 65),
            Err(ProxyError::ResourceBudgetExceeded)
        );

        let max_budget =
            ResourceBudget::try_new(ABSOLUTE_MAX_CONNECTIONS, TimeoutBudget::default())?;
        let clamped = ProxyConfig::new(IpAddr::V4(Ipv4Addr::LOCALHOST), max_budget, 1024)?;
        assert_eq!(clamped.effective_max_connections(), 480);
        assert!(clamped.adjusted_budget().clamped);
        assert!(ProxyConfig::from_current_rlimit(IpAddr::V6(Ipv6Addr::LOCALHOST), budget).is_ok());

        Ok(())
    }

    #[test]
    fn enforces_cross_uid_admission_and_quota_lifecycle_with_socks5_ssrf()
    -> Result<(), Box<dyn Error>> {
        let rt = Builder::new_current_thread()
            .max_blocking_threads(MAX_BLOCKING_THREADS)
            .enable_time()
            .build()?;

        let config = ProxyConfig::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            ResourceBudget::default(),
            4096,
        )?;
        let policy = DestinationPolicy::new(false, &[443])?;
        let denied_auth = LocalPeerAuthorizer::new(1000, MockUid(PeerUidLookup::Found(1001)))?;

        let denied_ctrl = ProxyAdmissionController::new(
            config,
            denied_auth,
            BoundedResolver::new(
                policy.clone(),
                ResourceBudget::default(),
                Arc::new(MockDns(Ok(vec![IpAddr::V4(Ipv4Addr::new(
                    93, 184, 216, 34,
                ))]))),
            ),
        );

        let local = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 41000));
        let remote = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 51000));
        let deny = denied_ctrl.admit_connection(local, remote);
        assert!(matches!(
            deny,
            Err(ProxyError::AccessDenied(AccessDenial::UidMismatch))
        ));
        assert_eq!(deny.err().and_then(ProxyError::socks5_reply_code), None);
        // Both permits MUST be released upon AccessDenied.
        assert_eq!(
            denied_ctrl.quotas().available_connections(),
            usize::from(config.effective_max_connections())
        );
        assert_eq!(
            denied_ctrl.quotas().available_handshakes(),
            usize::from(MAX_PENDING_HANDSHAKES)
        );

        // Authorized user succeeds, consumes quotas until dropped, and enforces SOCKS5/SSRF.
        let ok_auth = LocalPeerAuthorizer::new(1000, MockUid(PeerUidLookup::Found(1000)))?;
        let ok_ctrl = ProxyAdmissionController::new(
            config,
            ok_auth,
            BoundedResolver::new(
                policy,
                ResourceBudget::default(),
                Arc::new(MockDns(Ok(vec![IpAddr::V4(Ipv4Addr::new(
                    93, 184, 216, 34,
                ))]))),
            ),
        );

        let mut held_hs = Vec::new();
        for _ in 0..usize::from(MAX_PENDING_HANDSHAKES) {
            let (conn, hs) = ok_ctrl.admit_connection(local, remote)?;
            drop(conn);
            held_hs.push(hs);
        }
        assert_eq!(ok_ctrl.quotas().available_handshakes(), 0);
        assert!(matches!(
            ok_ctrl.admit_connection(local, remote),
            Err(ProxyError::HandshakeQuotaExhausted)
        ));
        drop(held_hs);
        assert_eq!(
            ok_ctrl.quotas().available_handshakes(),
            usize::from(MAX_PENDING_HANDSHAKES)
        );
        assert_eq!(
            ok_ctrl.quotas().available_connections(),
            usize::from(config.effective_max_connections())
        );

        assert_eq!(
            ok_ctrl.evaluate_socks5_greeting(&[0x05, 0x01, 0x00]),
            Ok(AUTH_METHOD_NO_AUTH)
        );
        assert_eq!(
            ok_ctrl.evaluate_socks5_greeting(&[0x05, 0x01, 0x02]),
            Ok(AUTH_METHOD_NO_ACCEPTABLE)
        );
        assert_eq!(
            ok_ctrl.evaluate_socks5_greeting(&vec![0x00; MAX_SOCKS5_GREETING_BYTES + 1]),
            Err(ProxyError::ProtocolRejected)
        );

        let ok_req = make_domain_connect("example.com", 443)?;
        let bad_port_req = make_domain_connect("example.com", 22)?;

        rt.block_on(async {
            assert_eq!(
                ok_ctrl.evaluate_socks5_request(&ok_req).await,
                Ok(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                    443
                ))
            );

            // Disallowed port (`22`) fails closed with `0x02`.
            let bad_port_err = ok_ctrl.evaluate_socks5_request(&bad_port_req).await.err();
            assert_eq!(
                bad_port_err.and_then(ProxyError::socks5_reply_code),
                Some(Socks5ReplyCode::ConnectionNotAllowed)
            );

            // Unknown command byte (`0x09`) maps to `0x07`, unknown ATYP (`0x09`) maps to `0x08`,
            // and oversized request slices fail closed with ProtocolRejected (`0x01`).
            assert_eq!(
                ok_ctrl
                    .evaluate_socks5_request(&[
                        0x05, 0x09, 0x00, 0x01, 93, 184, 216, 34, 0x01, 0xBB
                    ])
                    .await,
                Err(ProxyError::UnsupportedCommand)
            );
            assert_eq!(
                ProxyError::UnsupportedCommand.socks5_reply_code(),
                Some(Socks5ReplyCode::CommandNotSupported)
            );
            assert_eq!(
                ok_ctrl
                    .evaluate_socks5_request(&[
                        0x05, 0x01, 0x00, 0x09, 93, 184, 216, 34, 0x01, 0xBB
                    ])
                    .await,
                Err(ProxyError::UnsupportedAddressType)
            );
            assert_eq!(
                ProxyError::UnsupportedAddressType.socks5_reply_code(),
                Some(Socks5ReplyCode::AddressTypeNotSupported)
            );
            assert_eq!(
                ok_ctrl
                    .evaluate_socks5_request(&vec![0x00; MAX_SOCKS5_REQUEST_BYTES + 1])
                    .await,
                Err(ProxyError::ProtocolRejected)
            );
        });

        assert_eq!(ok_ctrl.authorizer().expected_uid(), 1000);
        assert_eq!(ok_ctrl.resolver().available_dns_permits(), 16);

        for err in [
            ProxyError::NonLoopbackBindForbidden,
            ProxyError::ResourceBudgetExceeded,
            ProxyError::ConnectionQuotaExhausted,
            ProxyError::HandshakeQuotaExhausted,
            ProxyError::AccessDenied(AccessDenial::UidMismatch),
            ProxyError::UnsupportedCommand,
            ProxyError::UnsupportedAddressType,
            ProxyError::ProtocolRejected,
            ProxyError::ResolutionFailed(ResolverError::DnsTimeout),
        ] {
            let msg = err.to_string();
            assert!(!msg.is_empty());
            assert!(!msg.chars().any(char::is_control));
            assert!(!msg.contains("1000"));
            assert!(!msg.contains("example.com"));
        }

        Ok(())
    }
}
