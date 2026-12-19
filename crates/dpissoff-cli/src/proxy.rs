//! Bounded local proxy admission, quota pool, and loopback listener lifecycle
//! (`REQ-V2-S02`, `REQ-V2-S03`, `REQ-V2-S06`, `docs/REPOSITORY_STRUCTURE.md`).
//!
//! Coordinates:
//! - Loopback-only TCP listener binding (`127.0.0.1` or `::1`, ephemeral port `:0`),
//! - `RLIMIT_NOFILE`-reconciled connection and pending-handshake RAII permit quotas,
//! - Fail-closed cross-user peer UID verification before any SOCKS5 bytes are sent,
//! - Bounded SOCKS5 greeting/request framing (`<= 257` / `<= 262` bytes), handshake timeout,
//!   SSRF-validated target resolution, bidirectional TCP relay, optional `StrategyPolicy`
//!   desync execution, and graceful shutdown draining active tasks.
//!
//! Multi-user cross-UID enforcement remains subject to the mandatory Alpha gate `TEST-V2-S02-VM`.

use std::error::Error;
use std::fmt;
use std::future::{Future, poll_fn};
use std::net::{IpAddr, SocketAddr};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Poll;
use std::time::Duration;

use dpissoff_core::access::AccessDenial;
use dpissoff_core::protocol::{ParseStatus, ProtocolError};
use dpissoff_core::resource::{
    MAX_BLOCKING_THREADS, MAX_PENDING_HANDSHAKES, NofileAdjustment, ResourceBudget, TimeoutBudget,
};
use dpissoff_core::socks5::{
    AUTH_METHOD_NO_ACCEPTABLE, MAX_SOCKS5_GREETING_BYTES, MAX_SOCKS5_REQUEST_BYTES, SOCKS5_VERSION,
    Socks5ReplyCode, Socks5Request, Socks5TargetAddr, parse_greeting, parse_request,
};
use dpissoff_core::strategy::StrategyPolicy;
use rustix::process::{Resource, getrlimit};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;

use crate::executor::{RelayConfig, UpstreamConnector, relay_with_strategy_at};
use crate::resolver::{BoundedResolver, DnsLookupBackend, ResolverError};
use crate::sys::sock_diag::{LocalPeerAuthorizer, PeerUidProvider};
use crate::sys::sockopt::configure_relay_socket;

/// Default graceful drain window waited before aborting remaining relay tasks on shutdown.
pub const DEFAULT_SHUTDOWN_DRAIN: Duration = Duration::from_secs(1);

/// Fixed concurrent blocking peer-UID lookup cap matching Tokio's blocking pool (`M3-F07`).
pub const PEER_AUTH_CONCURRENCY_LIMIT: usize = MAX_BLOCKING_THREADS;

const PEER_AUTH_TIMEOUT_CAP_MS: u64 = 500;
const INITIAL_ACCEPT_BACKOFF: Duration = Duration::from_millis(5);
const MAX_ACCEPT_BACKOFF: Duration = Duration::from_millis(100);
const MAX_HTTP_CONNECT_BYTES: usize = 4096;

/// Deterministic classification for `TcpListener::accept` errors preventing spin loops (`M3-F03`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptErrorAction {
    /// Transient connection reset/abort/interruption safe for immediate retry.
    RetryImmediate,
    /// Resource-exhaustion error (`EMFILE`/`ENFILE`/`ENOMEM`/`ENOBUFS`) requiring bounded backoff.
    Backoff,
    /// Fatal listener socket error requiring shutdown.
    Fatal,
}

/// Classifies an `accept()` OS/IO error into retry, bounded backoff, or fatal shutdown.
#[must_use]
pub fn classify_accept_error(err: &std::io::Error) -> AcceptErrorAction {
    if matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::WouldBlock
    ) {
        return AcceptErrorAction::RetryImmediate;
    }
    if err.kind() == std::io::ErrorKind::OutOfMemory {
        return AcceptErrorAction::Backoff;
    }
    match err.raw_os_error() {
        // EBADF (9), EINVAL (22), ENOTSOCK (88), EOPNOTSUPP (95)
        Some(9 | 22 | 88 | 95) => AcceptErrorAction::Fatal,
        // ENOMEM (12), ENFILE (23), EMFILE (24), ENOBUFS (105) -> backoff (along with unknown errors)
        _ => AcceptErrorAction::Backoff,
    }
}

/// Computes bounded exponential backoff (`5ms -> 10ms -> ... -> 100ms` cap).
#[must_use]
pub fn next_accept_backoff(current: Duration) -> Duration {
    current.saturating_mul(2).min(MAX_ACCEPT_BACKOFF)
}

/// Static, privacy-safe proxy lifecycle and admission error (`REQ-V2-S07`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyError {
    /// Listener bind address was not a loopback IP (`REQ-V2-S02`).
    NonLoopbackBindForbidden,
    /// Ephemeral loopback `TcpListener` binding failed.
    BindFailed,
    /// Listener encountered a fatal unrecoverable `accept()` error.
    AcceptFailed,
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
    /// Pre-bind errors (`NonLoopbackBindForbidden`, `BindFailed`, `ResourceBudgetExceeded`)
    /// and pre-SOCKS5 cross-user rejections (`AccessDenied`) return `None`.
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
            | Self::BindFailed
            | Self::AcceptFailed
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
            Self::BindFailed => f.write_str("failed to bind local loopback proxy listener"),
            Self::AcceptFailed => f.write_str("local loopback proxy listener accept failed"),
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

/// Encodes a canonical RFC 1928 SOCKS5 reply packet (`VER, REP, RSV=0, ATYP, BND.ADDR, BND.PORT`).
#[must_use]
pub fn encode_socks5_reply(code: Socks5ReplyCode, bind_addr: SocketAddr) -> Vec<u8> {
    let mut reply = Vec::with_capacity(22);
    reply.push(SOCKS5_VERSION);
    reply.push(code.as_byte());
    reply.push(0x00);
    match bind_addr {
        SocketAddr::V4(v4) => {
            reply.push(0x01);
            reply.extend_from_slice(&v4.ip().octets());
            reply.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            reply.push(0x04);
            reply.extend_from_slice(&v6.ip().octets());
            reply.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    reply
}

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

/// Bounded connection, pending-handshake, and blocking peer-auth semaphore pool (`REQ-V2-S06`).
#[derive(Debug, Clone)]
pub struct ProxyQuotaPool {
    conn_sem: Arc<Semaphore>,
    hs_sem: Arc<Semaphore>,
    peer_auth_sem: Arc<Semaphore>,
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
            peer_auth_sem: Arc::new(Semaphore::new(PEER_AUTH_CONCURRENCY_LIMIT)),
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

    /// Remaining concurrent blocking peer-authorization permits (`M3-F07`).
    #[must_use]
    pub fn available_peer_auth_permits(&self) -> usize {
        self.peer_auth_sem.available_permits()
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
        let (addr, _) = self.evaluate_socks5_request_with_host(raw).await?;
        Ok(addr)
    }

    /// Evaluates a bounded SOCKS5 request slice (`<= MAX_SOCKS5_REQUEST_BYTES`) and returns both
    /// the SSRF-validated upstream socket address and any requested SOCKS5 domain hostname.
    pub async fn evaluate_socks5_request_with_host(
        &self,
        raw: &[u8],
    ) -> Result<(SocketAddr, Option<String>), ProxyError> {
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
        self.evaluate_parsed_socks5_request_with_host(&req).await
    }

    /// Evaluates an already-parsed [`Socks5Request`] (shared by SOCKS5 and HTTP `CONNECT`)
    /// through SSRF, port allowlist, and bounded DNS resolution checks.
    pub async fn evaluate_parsed_socks5_request_with_host(
        &self,
        req: &Socks5Request,
    ) -> Result<(SocketAddr, Option<String>), ProxyError> {
        let requested_host = match req.addr() {
            Socks5TargetAddr::Domain(domain) => Some(domain.clone()),
            Socks5TargetAddr::Ipv4(_) | Socks5TargetAddr::Ipv6(_) => None,
        };
        let addr = self
            .resolver
            .resolve_socks5_target(req)
            .await
            .map_err(ProxyError::ResolutionFailed)?;
        Ok((addr, requested_host))
    }
}

impl<P, B> ProxyAdmissionController<P, B>
where
    P: PeerUidProvider + Send + Sync + 'static,
    B: DnsLookupBackend + 'static,
{
    /// Async admission that acquires bounded quotas non-blockingly and offloads blocking peer
    /// UID inspection (`NETLINK_SOCK_DIAG` / `/proc/net/tcp{,6}`) onto Tokio's blocking pool.
    pub async fn admit_connection_async(
        self: &Arc<Self>,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Result<(ConnectionPermit, HandshakePermit), ProxyError> {
        let conn = self.quotas.try_acquire_connection()?;
        let hs = self.quotas.try_acquire_handshake()?;
        self.authorize_peer_async(local, remote).await?;
        Ok((conn, hs))
    }

    async fn authorize_peer_async(
        self: &Arc<Self>,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Result<(), ProxyError> {
        let auth_permit = self
            .quotas
            .peer_auth_sem
            .clone()
            .try_acquire_owned()
            .map_err(|_| ProxyError::AccessDenied(AccessDenial::LookupFailed))?;
        let controller = Arc::clone(self);
        let timeout = Duration::from_millis(
            controller
                .config
                .timeouts()
                .socks5_handshake_ms()
                .min(PEER_AUTH_TIMEOUT_CAP_MS),
        );
        let handle = tokio::task::spawn_blocking(move || {
            let _held_permit = auth_permit;
            controller.authorizer.authorize(local, remote)
        });
        let joined = tokio::time::timeout(timeout, handle)
            .await
            .map_err(|_| ProxyError::AccessDenied(AccessDenial::LookupFailed))?;
        joined
            .map_err(|_| ProxyError::AccessDenied(AccessDenial::LookupFailed))?
            .map_err(ProxyError::AccessDenied)
    }
}

/// Ephemeral loopback TCP proxy listener enforcing peer UID access control, bounded
/// connection/handshake/DNS quotas, SOCKS5/SSRF validation, bidirectional relay with optional
/// `StrategyPolicy` segmentation, and graceful task shutdown.
pub struct LocalLoopbackProxy<P, B> {
    listener: TcpListener,
    local_addr: SocketAddr,
    controller: Arc<ProxyAdmissionController<P, B>>,
}

impl<P, B> LocalLoopbackProxy<P, B>
where
    P: PeerUidProvider + Send + Sync + 'static,
    B: DnsLookupBackend + 'static,
{
    /// Binds an ephemeral loopback listener (`127.0.0.1:0` or `[::1]:0`) using `controller`.
    pub async fn bind_ephemeral(
        controller: ProxyAdmissionController<P, B>,
    ) -> Result<Self, ProxyError> {
        let bind_ip = controller.config().bind_ip();
        if !bind_ip.is_loopback() {
            return Err(ProxyError::NonLoopbackBindForbidden);
        }
        let listener = TcpListener::bind(SocketAddr::new(bind_ip, 0))
            .await
            .map_err(|_| ProxyError::BindFailed)?;
        let local_addr = listener.local_addr().map_err(|_| ProxyError::BindFailed)?;
        if !local_addr.ip().is_loopback() {
            return Err(ProxyError::NonLoopbackBindForbidden);
        }
        Ok(Self {
            listener,
            local_addr,
            controller: Arc::new(controller),
        })
    }

    /// Bound ephemeral loopback listener address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Shared admission, quota, and resolver controller.
    #[must_use]
    pub fn controller(&self) -> &Arc<ProxyAdmissionController<P, B>> {
        &self.controller
    }

    /// Runs the bounded handshake-only accept loop until `shutdown` resolves, then aborts and
    /// drains all in-flight tasks so every permit is cleanly released (no external dials).
    pub async fn serve_until<F>(self, shutdown: F) -> Result<(), ProxyError>
    where
        F: Future<Output = ()>,
    {
        self.serve_internal::<NoRelayConnector, F>(None, None, Duration::ZERO, shutdown)
            .await
    }

    /// Runs the full bounded SOCKS5 `CONNECT` accept + pass-through TCP relay loop until
    /// `shutdown` resolves, waiting up to `shutdown_drain` for active relays to complete before
    /// aborting remaining tasks and releasing all quotas.
    pub async fn serve_with_connector_until<C, F>(
        self,
        connector: Arc<C>,
        relay_config: RelayConfig,
        shutdown_drain: Duration,
        shutdown: F,
    ) -> Result<(), ProxyError>
    where
        C: UpstreamConnector,
        F: Future<Output = ()>,
    {
        self.serve_internal(
            Some((connector, relay_config)),
            None,
            shutdown_drain,
            shutdown,
        )
        .await
    }

    /// Runs the bounded SOCKS5 `CONNECT` accept + strategy-aware TCP relay loop (`tlsrec` / `split`
    /// with fail-open fallback) until `shutdown` resolves.
    pub async fn serve_with_strategy_until<C, F>(
        self,
        connector: Arc<C>,
        relay_config: RelayConfig,
        strategy: Arc<StrategyPolicy>,
        shutdown_drain: Duration,
        shutdown: F,
    ) -> Result<(), ProxyError>
    where
        C: UpstreamConnector,
        F: Future<Output = ()>,
    {
        self.serve_internal(
            Some((connector, relay_config)),
            Some(strategy),
            shutdown_drain,
            shutdown,
        )
        .await
    }

    async fn serve_internal<C, F>(
        self,
        relay: Option<(Arc<C>, RelayConfig)>,
        strategy: Option<Arc<StrategyPolicy>>,
        shutdown_drain: Duration,
        shutdown: F,
    ) -> Result<(), ProxyError>
    where
        C: UpstreamConnector,
        F: Future<Output = ()>,
    {
        enum LoopEvent {
            Accepted(std::io::Result<(TcpStream, SocketAddr)>),
            Shutdown,
        }

        let mut shutdown = pin!(shutdown);
        let mut tasks = JoinSet::new();
        let mut accept_backoff = INITIAL_ACCEPT_BACKOFF;
        let mut fatal_accept = false;
        let strategy_cursor = Arc::new(AtomicUsize::new(0));

        loop {
            while tasks.try_join_next().is_some() {}

            let event = {
                let mut accept_fut = pin!(self.listener.accept());
                poll_fn(|cx| {
                    if shutdown.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(LoopEvent::Shutdown);
                    }
                    if let Poll::Ready(res) = accept_fut.as_mut().poll(cx) {
                        return Poll::Ready(LoopEvent::Accepted(res));
                    }
                    Poll::Pending
                })
                .await
            };

            match event {
                LoopEvent::Shutdown => break,
                LoopEvent::Accepted(Ok((stream, remote_addr))) => {
                    accept_backoff = INITIAL_ACCEPT_BACKOFF;
                    let Ok(conn_permit) = self.controller.quotas().try_acquire_connection() else {
                        drop(stream);
                        continue;
                    };
                    let Ok(hs_permit) = self.controller.quotas().try_acquire_handshake() else {
                        drop(stream);
                        continue;
                    };
                    let controller = Arc::clone(&self.controller);
                    let local_addr = self.local_addr;
                    let relay_opts = relay.as_ref().map(|(conn, cfg)| RelayOptions {
                        connector: Arc::clone(conn),
                        config: *cfg,
                        strategy: strategy.clone(),
                        strategy_cursor: Arc::clone(&strategy_cursor),
                    });
                    tasks.spawn(async move {
                        handle_socks5_connection(
                            stream,
                            local_addr,
                            remote_addr,
                            controller,
                            conn_permit,
                            hs_permit,
                            relay_opts,
                        )
                        .await;
                    });
                }
                LoopEvent::Accepted(Err(err)) => match classify_accept_error(&err) {
                    AcceptErrorAction::RetryImmediate => continue,
                    AcceptErrorAction::Fatal => {
                        fatal_accept = true;
                        break;
                    }
                    AcceptErrorAction::Backoff => {
                        if wait_accept_backoff_or_shutdown(accept_backoff, &mut shutdown).await {
                            break;
                        }
                        accept_backoff = next_accept_backoff(accept_backoff);
                    }
                },
            }
        }

        if !shutdown_drain.is_zero() {
            let _ = tokio::time::timeout(shutdown_drain, async {
                while tasks.join_next().await.is_some() {}
            })
            .await;
        }
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        if fatal_accept {
            Err(ProxyError::AcceptFailed)
        } else {
            Ok(())
        }
    }
}

struct NoRelayConnector;

async fn wait_accept_backoff_or_shutdown<F: Future<Output = ()>>(
    accept_backoff: Duration,
    shutdown: &mut Pin<&mut F>,
) -> bool {
    let mut sleep_fut = pin!(tokio::time::sleep(accept_backoff));
    poll_fn(|cx| {
        if shutdown.as_mut().poll(cx).is_ready() {
            return Poll::Ready(true);
        }
        if sleep_fut.as_mut().poll(cx).is_ready() {
            return Poll::Ready(false);
        }
        Poll::Pending
    })
    .await
}

impl UpstreamConnector for NoRelayConnector {
    fn connect(
        &self,
        _target: SocketAddr,
        _timeout: Duration,
    ) -> crate::executor::ConnectFuture<'_> {
        Box::pin(async { Err(crate::executor::UpstreamConnectError::Other) })
    }
}

struct RelayOptions<C> {
    connector: Arc<C>,
    config: RelayConfig,
    strategy: Option<Arc<StrategyPolicy>>,
    strategy_cursor: Arc<AtomicUsize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProxyProtocol {
    Socks5,
    HttpConnect,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HttpConnectParseError {
    BadRequest,
    MethodNotAllowed,
}

fn find_http_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

fn parse_http_connect_request(header_bytes: &[u8]) -> Result<Socks5Request, HttpConnectParseError> {
    let header_str =
        std::str::from_utf8(header_bytes).map_err(|_| HttpConnectParseError::BadRequest)?;
    if header_str
        .bytes()
        .any(|b| b == 0 || (b.is_ascii_control() && b != b'\r' && b != b'\n' && b != b'\t'))
    {
        return Err(HttpConnectParseError::BadRequest);
    }
    let first_line = header_str.split("\r\n").next().unwrap_or("");
    let mut parts = first_line.split(' ');
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    if parts.next().is_some() || target.is_empty() || version.is_empty() {
        return Err(HttpConnectParseError::BadRequest);
    }
    if method != "CONNECT" {
        return Err(HttpConnectParseError::MethodNotAllowed);
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(HttpConnectParseError::BadRequest);
    }

    let (host_str, port_str) = if let Some(rest) = target.strip_prefix('[') {
        let close = rest.find(']').ok_or(HttpConnectParseError::BadRequest)?;
        let host = &rest[..close];
        let after = &rest[close + 1..];
        let port = after
            .strip_prefix(':')
            .ok_or(HttpConnectParseError::BadRequest)?;
        (host, port)
    } else {
        let (host, port) = target
            .rsplit_once(':')
            .ok_or(HttpConnectParseError::BadRequest)?;
        if host.contains(':') {
            return Err(HttpConnectParseError::BadRequest);
        }
        (host, port)
    };

    let port: u16 = port_str
        .parse()
        .map_err(|_| HttpConnectParseError::BadRequest)?;
    if port == 0 {
        return Err(HttpConnectParseError::BadRequest);
    }

    let bracketed = target.starts_with('[');
    let target_addr = if let Ok(v4) = host_str.parse::<std::net::Ipv4Addr>() {
        if bracketed {
            return Err(HttpConnectParseError::BadRequest);
        }
        Socks5TargetAddr::Ipv4(v4)
    } else if let Ok(v6) = host_str.parse::<std::net::Ipv6Addr>() {
        if !bracketed {
            return Err(HttpConnectParseError::BadRequest);
        }
        Socks5TargetAddr::Ipv6(v6)
    } else {
        if bracketed {
            return Err(HttpConnectParseError::BadRequest);
        }
        Socks5TargetAddr::Domain(host_str.to_owned())
    };

    Socks5Request::new_connect(target_addr, port).map_err(|_| HttpConnectParseError::BadRequest)
}

async fn write_http_error_and_close(stream: &mut TcpStream, response: &[u8]) {
    let _ = stream.write_all(response).await;
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
}

async fn handle_http_connect_handshake<P, B>(
    stream: &mut TcpStream,
    controller: &ProxyAdmissionController<P, B>,
    has_relay: bool,
) -> Option<(ProxyProtocol, SocketAddr, Option<String>, Vec<u8>)>
where
    P: PeerUidProvider + Send + Sync + 'static,
    B: DnsLookupBackend + 'static,
{
    let mut buf = vec![0_u8; MAX_HTTP_CONNECT_BYTES];
    let mut total_len = 0_usize;

    let header_end = loop {
        if let Some(end) = find_http_header_end(&buf[..total_len]) {
            break end;
        }
        if total_len == MAX_HTTP_CONNECT_BYTES {
            write_http_error_and_close(stream, b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
            return None;
        }
        let Ok(n) = stream.read(&mut buf[total_len..]).await else {
            return None;
        };
        if n == 0 {
            return None;
        }
        total_len += n;
    };

    let req = match parse_http_connect_request(&buf[..header_end]) {
        Ok(r) => r,
        Err(HttpConnectParseError::MethodNotAllowed) => {
            write_http_error_and_close(stream, b"HTTP/1.1 405 Method Not Allowed\r\n\r\n").await;
            return None;
        }
        Err(HttpConnectParseError::BadRequest) => {
            write_http_error_and_close(stream, b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
            return None;
        }
    };

    let (verified_target, requested_host) = match controller
        .evaluate_parsed_socks5_request_with_host(&req)
        .await
    {
        Ok(target) => target,
        Err(err) => {
            let msg = if matches!(
                err.socks5_reply_code(),
                Some(Socks5ReplyCode::ConnectionNotAllowed)
            ) {
                b"HTTP/1.1 403 Forbidden\r\n\r\n".as_slice()
            } else {
                b"HTTP/1.1 502 Bad Gateway\r\n\r\n".as_slice()
            };
            write_http_error_and_close(stream, msg).await;
            return None;
        }
    };

    if !has_relay {
        write_http_error_and_close(stream, b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
        return None;
    }

    let pipelined_app = buf[header_end..total_len].to_vec();
    Some((
        ProxyProtocol::HttpConnect,
        verified_target,
        requested_host,
        pipelined_app,
    ))
}

async fn handle_socks5_connection<P, B, C>(
    mut stream: TcpStream,
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
    controller: Arc<ProxyAdmissionController<P, B>>,
    _conn_permit: ConnectionPermit,
    hs_permit: HandshakePermit,
    relay: Option<RelayOptions<C>>,
) where
    P: PeerUidProvider + Send + Sync + 'static,
    B: DnsLookupBackend + 'static,
    C: UpstreamConnector,
{
    if controller
        .authorize_peer_async(local_addr, remote_addr)
        .await
        .is_err()
    {
        drop(stream);
        return;
    }

    if configure_relay_socket(&stream).is_err() {
        drop(stream);
        return;
    }
    let handshake_timeout =
        Duration::from_millis(controller.config().timeouts().socks5_handshake_ms());

    let parsed_request = tokio::time::timeout(handshake_timeout, async {
        let mut first = [0_u8; 1];
        let Ok(peeked) = stream.peek(&mut first).await else {
            return None;
        };
        if peeked == 0 {
            return None;
        }
        if first[0] == b'C' {
            return handle_http_connect_handshake(&mut stream, &controller, relay.is_some()).await;
        }

        // Phase 1: Bounded SOCKS5 greeting (`<= 257` bytes).
        let mut greet_buf = [0_u8; MAX_SOCKS5_GREETING_BYTES];
        let mut greet_len = 0_usize;

        let (selected_method, pipelined_start) = loop {
            match parse_greeting(&greet_buf[..greet_len]) {
                Ok(ParseStatus::Complete { value, consumed }) => {
                    break (value.selected_method(), consumed);
                }
                Ok(ParseStatus::Incomplete { .. }) => {
                    if greet_len == MAX_SOCKS5_GREETING_BYTES {
                        return None;
                    }
                    let Ok(n) = stream.read(&mut greet_buf[greet_len..]).await else {
                        return None;
                    };
                    if n == 0 {
                        return None;
                    }
                    greet_len += n;
                }
                Err(_) => return None,
            }
        };

        if stream
            .write_all(&[SOCKS5_VERSION, selected_method])
            .await
            .is_err()
        {
            return None;
        }
        if selected_method == AUTH_METHOD_NO_ACCEPTABLE {
            let _ = stream.shutdown().await;
            return None;
        }

        // Phase 2: Bounded SOCKS5 request (`<= 262` bytes) preserving any trailing app payload.
        let mut req_buf = [0_u8; MAX_SOCKS5_REQUEST_BYTES];
        let mut req_len = greet_len.saturating_sub(pipelined_start);
        if req_len > 0 {
            req_buf[..req_len].copy_from_slice(&greet_buf[pipelined_start..greet_len]);
        }

        let req_consumed = loop {
            match parse_request(&req_buf[..req_len]) {
                Ok(ParseStatus::Complete { consumed, .. }) => break consumed,
                Err(ProtocolError::Unsupported { .. }) => break req_len,
                Ok(ParseStatus::Incomplete { .. }) => {
                    if req_len == MAX_SOCKS5_REQUEST_BYTES {
                        let reply =
                            encode_socks5_reply(Socks5ReplyCode::GeneralFailure, local_addr);
                        let _ = stream.write_all(&reply).await;
                        let _ = stream.shutdown().await;
                        return None;
                    }
                    let Ok(n) = stream.read(&mut req_buf[req_len..]).await else {
                        return None;
                    };
                    if n == 0 {
                        return None;
                    }
                    req_len += n;
                }
                Err(_) => {
                    let reply = encode_socks5_reply(Socks5ReplyCode::GeneralFailure, local_addr);
                    let _ = stream.write_all(&reply).await;
                    let _ = stream.shutdown().await;
                    return None;
                }
            }
        };

        // Phase 3: Evaluate parsed SOCKS5 request + SSRF/DNS policy.
        let (verified_target, requested_host) = match controller
            .evaluate_socks5_request_with_host(&req_buf[..req_consumed])
            .await
        {
            Ok(target) => target,
            Err(err) => {
                let code = err
                    .socks5_reply_code()
                    .unwrap_or(Socks5ReplyCode::GeneralFailure);
                let reply = encode_socks5_reply(code, local_addr);
                let _ = stream.write_all(&reply).await;
                let _ = stream.shutdown().await;
                return None;
            }
        };

        // Handshake-only mode (`serve_until`) avoids outbound connects and returns honest `0x01`.
        if relay.is_none() {
            let reply = encode_socks5_reply(Socks5ReplyCode::GeneralFailure, local_addr);
            let _ = stream.write_all(&reply).await;
            let _ = stream.shutdown().await;
            return None;
        }

        let pipelined_app = req_buf[req_consumed..req_len].to_vec();
        Some((
            ProxyProtocol::Socks5,
            verified_target,
            requested_host,
            pipelined_app,
        ))
    })
    .await;

    let Ok(Some((protocol, verified_target, requested_host, pipelined_app))) = parsed_request
    else {
        drop(hs_permit);
        return;
    };

    let Some(RelayOptions {
        connector,
        config: relay_cfg,
        strategy,
        strategy_cursor,
    }) = relay
    else {
        drop(hs_permit);
        return;
    };

    // Phase 4: Establish upstream TCP socket under its own `connect_timeout` budget so
    // `socks5_handshake_ms` does not prematurely truncate legitimate upstream connect timeouts
    // or suppress RFC 1928 connect error replies (`0x04` / `0x05`).
    let (upstream, upstream_local) = match connector
        .connect(verified_target, relay_cfg.connect_timeout)
        .await
    {
        Ok(connected) => connected,
        Err(err) => {
            let reply = match protocol {
                ProxyProtocol::Socks5 => {
                    encode_socks5_reply(err.socks5_reply_code(), local_addr).to_vec()
                }
                ProxyProtocol::HttpConnect => b"HTTP/1.1 502 Bad Gateway\r\n\r\n".to_vec(),
            };
            let _ = tokio::time::timeout(handshake_timeout, async {
                let _ = stream.write_all(&reply).await;
                let _ = stream.shutdown().await;
            })
            .await;
            drop(hs_permit);
            return;
        }
    };

    let ok_reply = match protocol {
        ProxyProtocol::Socks5 => {
            encode_socks5_reply(Socks5ReplyCode::Succeeded, upstream_local).to_vec()
        }
        ProxyProtocol::HttpConnect => b"HTTP/1.1 200 Connection Established\r\n\r\n".to_vec(),
    };
    let reply_sent = matches!(
        tokio::time::timeout(handshake_timeout, async {
            stream.write_all(&ok_reply).await?;
            stream.flush().await
        })
        .await,
        Ok(Ok(()))
    );

    // Release handshake-phase quota immediately before long-lived TCP relay starts;
    // `_conn_permit` remains held until relay completes or task is cancelled.
    drop(hs_permit);

    if reply_sent {
        let start_idx = strategy_cursor.load(Ordering::Acquire);
        let (stats, used_idx) = relay_with_strategy_at(
            stream,
            upstream,
            &pipelined_app,
            strategy.as_deref(),
            start_idx,
            verified_target.port(),
            requested_host.as_deref(),
            relay_cfg,
        )
        .await;
        if let (Some(policy), Some(idx)) = (strategy.as_deref(), used_idx) {
            if policy.strategies().len() > 1 && stats.upstream_to_client_bytes == 0 {
                let next = (idx + 1) % policy.strategies().len();
                let _ = strategy_cursor.compare_exchange(
                    idx,
                    next,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
            }
        }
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
            ProxyError::BindFailed,
            ProxyError::AcceptFailed,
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

    #[test]
    fn accept_error_classification_and_backoff_are_bounded() {
        assert_eq!(
            classify_accept_error(&std::io::Error::from(std::io::ErrorKind::ConnectionReset)),
            AcceptErrorAction::RetryImmediate
        );
        assert_eq!(
            classify_accept_error(&std::io::Error::from(std::io::ErrorKind::ConnectionAborted)),
            AcceptErrorAction::RetryImmediate
        );
        assert_eq!(
            classify_accept_error(&std::io::Error::from(std::io::ErrorKind::Interrupted)),
            AcceptErrorAction::RetryImmediate
        );
        assert_eq!(
            classify_accept_error(&std::io::Error::from(std::io::ErrorKind::WouldBlock)),
            AcceptErrorAction::RetryImmediate
        );
        assert_eq!(
            classify_accept_error(&std::io::Error::from_raw_os_error(24)), // EMFILE
            AcceptErrorAction::Backoff
        );
        assert_eq!(
            classify_accept_error(&std::io::Error::from_raw_os_error(23)), // ENFILE
            AcceptErrorAction::Backoff
        );
        assert_eq!(
            classify_accept_error(&std::io::Error::from_raw_os_error(12)), // ENOMEM
            AcceptErrorAction::Backoff
        );
        assert_eq!(
            classify_accept_error(&std::io::Error::from_raw_os_error(9)), // EBADF
            AcceptErrorAction::Fatal
        );
        assert_eq!(
            classify_accept_error(&std::io::Error::from_raw_os_error(22)), // EINVAL
            AcceptErrorAction::Fatal
        );

        let mut d = INITIAL_ACCEPT_BACKOFF;
        assert_eq!(d, Duration::from_millis(5));
        d = next_accept_backoff(d);
        assert_eq!(d, Duration::from_millis(10));
        d = next_accept_backoff(d);
        assert_eq!(d, Duration::from_millis(20));
        d = next_accept_backoff(d);
        assert_eq!(d, Duration::from_millis(40));
        d = next_accept_backoff(d);
        assert_eq!(d, Duration::from_millis(80));
        d = next_accept_backoff(d);
        assert_eq!(d, Duration::from_millis(100));
        assert_eq!(next_accept_backoff(d), Duration::from_millis(100));
    }

    struct ControllableBlockingUid {
        started_tx: std::sync::mpsc::Sender<()>,
        release_rx: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
        done_tx: std::sync::mpsc::Sender<()>,
    }

    impl PeerUidProvider for ControllableBlockingUid {
        fn lookup_peer_uid(&self, _local: SocketAddr, _remote: SocketAddr) -> PeerUidLookup {
            let _ = self.started_tx.send(());
            if let Ok(rx) = self.release_rx.lock() {
                let _ = rx.recv_timeout(Duration::from_secs(5));
            }
            let _ = self.done_tx.send(());
            PeerUidLookup::Found(1001)
        }
    }

    #[allow(clippy::type_complexity)]
    fn blocking_uid_controller() -> Result<
        (
            Arc<ProxyAdmissionController<ControllableBlockingUid, MockDns>>,
            std::sync::mpsc::Receiver<()>,
            std::sync::mpsc::Sender<()>,
            std::sync::mpsc::Receiver<()>,
        ),
        Box<dyn Error>,
    > {
        let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let config = ProxyConfig::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            ResourceBudget::default(),
            4096,
        )?;
        let policy = DestinationPolicy::new(false, &[443])?;
        let ctrl = Arc::new(ProxyAdmissionController::new(
            config,
            LocalPeerAuthorizer::new(
                1000,
                ControllableBlockingUid {
                    started_tx,
                    release_rx: std::sync::Mutex::new(release_rx),
                    done_tx,
                },
            )?,
            BoundedResolver::new(
                policy,
                ResourceBudget::default(),
                Arc::new(MockDns(Ok(Vec::new()))),
            ),
        ));
        Ok((ctrl, started_rx, release_tx, done_rx))
    }

    #[test]
    fn blocking_peer_uid_lookup_does_not_stall_async_runtime_and_releases_permits()
    -> Result<(), Box<dyn Error>> {
        use std::sync::atomic::{AtomicBool, Ordering};

        let rt = Builder::new_current_thread()
            .max_blocking_threads(MAX_BLOCKING_THREADS)
            .enable_time()
            .build()?;

        let (ctrl, started_rx, release_tx, done_rx) = blocking_uid_controller()?;
        let local = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 41000));
        let remote = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 51000));
        let max_conns = usize::from(ctrl.config().effective_max_connections());
        let max_hs = usize::from(MAX_PENDING_HANDSHAKES);

        rt.block_on(async {
            let other_task_ran = Arc::new(AtomicBool::new(false));
            let other_flag = Arc::clone(&other_task_ran);
            let admit_task = {
                let ctrl_clone = Arc::clone(&ctrl);
                tokio::spawn(async move { ctrl_clone.admit_connection_async(local, remote).await })
            };
            let ping_task = tokio::spawn(async move {
                tokio::task::yield_now().await;
                other_flag.store(true, Ordering::SeqCst);
            });

            // Async executor remains completely unblocked while UID lookup waits in spawn_blocking.
            ping_task.await?;
            assert!(other_task_ran.load(Ordering::SeqCst));
            started_rx.recv_timeout(Duration::from_secs(2))?;

            // Permits remain held during in-flight blocking check, then release on denial.
            assert_eq!(ctrl.quotas().available_connections(), max_conns - 1);
            assert_eq!(ctrl.quotas().available_handshakes(), max_hs - 1);
            assert_eq!(
                ctrl.quotas().available_peer_auth_permits(),
                PEER_AUTH_CONCURRENCY_LIMIT - 1
            );

            release_tx.send(())?;
            done_rx.recv_timeout(Duration::from_secs(5))?;
            let admit_res = admit_task.await?;
            assert!(matches!(
                admit_res,
                Err(ProxyError::AccessDenied(AccessDenial::UidMismatch))
            ));
            assert_eq!(ctrl.quotas().available_connections(), max_conns);
            assert_eq!(ctrl.quotas().available_handshakes(), max_hs);
            assert_eq!(
                ctrl.quotas().available_peer_auth_permits(),
                PEER_AUTH_CONCURRENCY_LIMIT
            );

            Ok::<(), Box<dyn Error>>(())
        })?;

        Ok(())
    }

    #[test]
    fn blocking_peer_auth_permit_survives_timeout_saturates_and_recovers()
    -> Result<(), Box<dyn Error>> {
        let rt = Builder::new_current_thread()
            .max_blocking_threads(MAX_BLOCKING_THREADS)
            .enable_time()
            .build()?;

        let (ctrl, started_rx, release_tx, done_rx) = blocking_uid_controller()?;
        let local = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 41000));
        let remote = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 51000));
        let max_conns = usize::from(ctrl.config().effective_max_connections());
        let max_hs = usize::from(MAX_PENDING_HANDSHAKES);

        rt.block_on(async {
            // 1. Timeout fails closed and releases conn+hs, while peer_auth permit stays held
            //    until the underlying spawn_blocking task actually returns.
            let res = ctrl.admit_connection_async(local, remote).await;
            started_rx.recv_timeout(Duration::from_secs(2))?;
            assert_eq!(
                res.err(),
                Some(ProxyError::AccessDenied(AccessDenial::LookupFailed))
            );
            assert_eq!(ctrl.quotas().available_connections(), max_conns);
            assert_eq!(ctrl.quotas().available_handshakes(), max_hs);
            assert_eq!(
                ctrl.quotas().available_peer_auth_permits(),
                PEER_AUTH_CONCURRENCY_LIMIT - 1
            );

            // 2. Saturating the remaining permits rejects new lookups fail-closed without spawning.
            let mut held = Vec::with_capacity(PEER_AUTH_CONCURRENCY_LIMIT - 1);
            for _ in 0..(PEER_AUTH_CONCURRENCY_LIMIT - 1) {
                held.push(ctrl.quotas().peer_auth_sem.clone().try_acquire_owned()?);
            }
            assert_eq!(ctrl.quotas().available_peer_auth_permits(), 0);
            let saturated = ctrl.admit_connection_async(local, remote).await;
            assert_eq!(
                saturated.err(),
                Some(ProxyError::AccessDenied(AccessDenial::LookupFailed))
            );
            assert_eq!(ctrl.quotas().available_connections(), max_conns);
            assert_eq!(ctrl.quotas().available_handshakes(), max_hs);
            drop(held);

            // 3. Unblocking the timed-out blocking thread restores all peer_auth permits.
            release_tx.send(())?;
            done_rx.recv_timeout(Duration::from_secs(5))?;
            tokio::task::yield_now().await;
            for _ in 0..50 {
                if ctrl.quotas().available_peer_auth_permits() == PEER_AUTH_CONCURRENCY_LIMIT {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(
                ctrl.quotas().available_peer_auth_permits(),
                PEER_AUTH_CONCURRENCY_LIMIT
            );

            Ok::<(), Box<dyn Error>>(())
        })?;

        Ok(())
    }

    #[test]
    fn blocking_peer_auth_permit_survives_task_abort_and_recovers() -> Result<(), Box<dyn Error>> {
        let rt = Builder::new_current_thread()
            .max_blocking_threads(MAX_BLOCKING_THREADS)
            .enable_time()
            .build()?;

        let (ctrl, started_rx, release_tx, done_rx) = blocking_uid_controller()?;
        let local = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 41000));
        let remote = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 51000));
        let max_conns = usize::from(ctrl.config().effective_max_connections());
        let max_hs = usize::from(MAX_PENDING_HANDSHAKES);

        rt.block_on(async {
            let task = {
                let ctrl_clone = Arc::clone(&ctrl);
                tokio::spawn(async move { ctrl_clone.admit_connection_async(local, remote).await })
            };
            // Pump the current_thread runtime until the spawned task enters spawn_blocking.
            let mut started = false;
            for _ in 0..400 {
                if started_rx.try_recv().is_ok() {
                    started = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert!(started, "blocking peer auth task must start");
            assert_eq!(ctrl.quotas().available_connections(), max_conns - 1);
            assert_eq!(ctrl.quotas().available_handshakes(), max_hs - 1);
            assert_eq!(
                ctrl.quotas().available_peer_auth_permits(),
                PEER_AUTH_CONCURRENCY_LIMIT - 1
            );

            task.abort();
            assert!(task.await.is_err());

            // Connection & handshake slots free immediately on abort; peer_auth stays held until thread exits.
            assert_eq!(ctrl.quotas().available_connections(), max_conns);
            assert_eq!(ctrl.quotas().available_handshakes(), max_hs);
            assert_eq!(
                ctrl.quotas().available_peer_auth_permits(),
                PEER_AUTH_CONCURRENCY_LIMIT - 1
            );

            release_tx.send(())?;
            done_rx.recv_timeout(Duration::from_secs(5))?;
            tokio::task::yield_now().await;
            for _ in 0..50 {
                if ctrl.quotas().available_peer_auth_permits() == PEER_AUTH_CONCURRENCY_LIMIT {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(
                ctrl.quotas().available_peer_auth_permits(),
                PEER_AUTH_CONCURRENCY_LIMIT
            );

            Ok::<(), Box<dyn Error>>(())
        })?;

        Ok(())
    }

    #[test]
    fn socks5_reply_ipv6_serve_until_and_malformed_wire_framing() -> Result<(), Box<dyn Error>> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;
        use tokio::sync::oneshot;

        use crate::sys::sock_diag::LinuxPeerUidProvider;

        let v6_reply = encode_socks5_reply(
            Socks5ReplyCode::Succeeded,
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8443),
        );
        assert_eq!(v6_reply.len(), 22);
        assert_eq!(&v6_reply[..4], &[0x05, 0x00, 0x00, 0x04]);

        let rt = Builder::new_current_thread()
            .max_blocking_threads(MAX_BLOCKING_THREADS)
            .enable_io()
            .enable_time()
            .build()?;

        rt.block_on(async {
            let budget = ResourceBudget::default();
            let cfg = ProxyConfig::from_current_rlimit(IpAddr::V4(Ipv4Addr::LOCALHOST), budget)?;
            let ssrf = DestinationPolicy::new(false, &[443])?;
            let controller = ProxyAdmissionController::new(
                cfg,
                LocalPeerAuthorizer::from_current_process(LinuxPeerUidProvider)?,
                BoundedResolver::new(
                    ssrf,
                    budget,
                    Arc::new(MockDns(Ok(vec![IpAddr::V4(Ipv4Addr::new(
                        93, 184, 216, 34,
                    ))]))),
                ),
            );
            let proxy = LocalLoopbackProxy::bind_ephemeral(controller).await?;
            let addr = proxy.local_addr();

            let (tx, rx) = oneshot::channel::<()>();
            let task = tokio::spawn(async move {
                proxy
                    .serve_until(async {
                        let _ = rx.await;
                    })
                    .await
            });

            // 1. Oversized greeting (> 257 bytes) -> rejected cleanly.
            let mut c1 = TcpStream::connect(addr).await?;
            let mut big_greet = vec![0x05, 0xFF];
            big_greet.extend(std::iter::repeat_n(0x00, MAX_SOCKS5_GREETING_BYTES));
            let _ = c1.write_all(&big_greet).await;
            let mut tmp = [0_u8; 8];
            let _ = c1.read(&mut tmp).await;

            // 2. Truncated greeting EOF -> closes cleanly.
            let mut c2 = TcpStream::connect(addr).await?;
            c2.write_all(&[0x05]).await?;
            c2.shutdown().await?;
            let _ = c2.read(&mut tmp).await;

            // 3. Invalid greeting version -> closes cleanly.
            let mut c3 = TcpStream::connect(addr).await?;
            c3.write_all(&[0x04, 0x01, 0x00]).await?;
            let _ = c3.read(&mut tmp).await;

            // 4. Truncated request after valid greeting -> closes cleanly.
            let mut c4 = TcpStream::connect(addr).await?;
            c4.write_all(&[0x05, 0x01, 0x00]).await?;
            let mut g4 = [0_u8; 2];
            c4.read_exact(&mut g4).await?;
            c4.write_all(&[0x05, 0x01]).await?;
            c4.shutdown().await?;
            let _ = c4.read(&mut tmp).await;

            // 5. Malformed request (bad RSV byte) -> GeneralFailure reply (0x01).
            let mut c5 = TcpStream::connect(addr).await?;
            c5.write_all(&[0x05, 0x01, 0x00]).await?;
            let mut g5 = [0_u8; 2];
            c5.read_exact(&mut g5).await?;
            c5.write_all(&[0x05, 0x01, 0x09, 0x01, 93, 184, 216, 34, 0x01, 0xBB])
                .await?;
            let mut r5 = [0_u8; 10];
            c5.read_exact(&mut r5).await?;
            assert_eq!(r5[1], Socks5ReplyCode::GeneralFailure.as_byte());

            // 6. Oversized incomplete request (262 bytes without ending) -> GeneralFailure reply (0x01).
            let mut c6 = TcpStream::connect(addr).await?;
            c6.write_all(&[0x05, 0x01, 0x00]).await?;
            let mut g6 = [0_u8; 2];
            c6.read_exact(&mut g6).await?;
            let mut big_req = vec![0x05, 0x01, 0x00, 0x03, 255];
            big_req.extend(std::iter::repeat_n(b'a', MAX_SOCKS5_REQUEST_BYTES - 5));
            c6.write_all(&big_req).await?;
            let mut r6 = [0_u8; 10];
            c6.read_exact(&mut r6).await?;
            assert_eq!(r6[1], Socks5ReplyCode::GeneralFailure.as_byte());

            // 7. Valid request in handshake-only `serve_until` -> honest 0x01 GeneralFailure.
            let mut c7 = TcpStream::connect(addr).await?;
            c7.write_all(&[0x05, 0x01, 0x00]).await?;
            let mut g7 = [0_u8; 2];
            c7.read_exact(&mut g7).await?;
            c7.write_all(&make_domain_connect("example.com", 443)?)
                .await?;
            let mut r7 = [0_u8; 10];
            c7.read_exact(&mut r7).await?;
            assert_eq!(r7[1], Socks5ReplyCode::GeneralFailure.as_byte());

            // 8. Unsupported authentication method (no 0x00) -> 0xFF reply and close.
            let mut c8 = TcpStream::connect(addr).await?;
            c8.write_all(&[0x05, 0x01, 0x02]).await?;
            let mut g8 = [0_u8; 2];
            c8.read_exact(&mut g8).await?;
            assert_eq!(g8, [0x05, AUTH_METHOD_NO_ACCEPTABLE]);
            let _ = c8.read(&mut tmp).await;

            // 9. Unsupported SOCKS5 command (BIND 0x02) -> 0x07 CommandNotSupported,
            //    and unsupported ATYP (0x09) -> 0x08 AddressTypeNotSupported.
            let mut c9 = TcpStream::connect(addr).await?;
            c9.write_all(&[0x05, 0x01, 0x00]).await?;
            let mut g9 = [0_u8; 2];
            c9.read_exact(&mut g9).await?;
            c9.write_all(&[0x05, 0x02, 0x00, 0x01, 93, 184, 216, 34, 0x01, 0xBB])
                .await?;
            let mut r9 = [0_u8; 10];
            c9.read_exact(&mut r9).await?;
            assert_eq!(r9[1], Socks5ReplyCode::CommandNotSupported.as_byte());

            let mut c9b = TcpStream::connect(addr).await?;
            c9b.write_all(&[0x05, 0x01, 0x00]).await?;
            let mut g9b = [0_u8; 2];
            c9b.read_exact(&mut g9b).await?;
            c9b.write_all(&[0x05, 0x01, 0x00, 0x09, 1, 2, 3, 4, 0x01, 0xBB])
                .await?;
            let mut r9b = [0_u8; 10];
            c9b.read_exact(&mut r9b).await?;
            assert_eq!(r9b[1], Socks5ReplyCode::AddressTypeNotSupported.as_byte());

            let _ = tx.send(());
            assert_eq!(task.await?, Ok(()));

            // 10. Live cross-UID rejection (`handle_socks5_connection` drops pre-SOCKS5) &
            //     handshake quota exhaustion (`MAX_PENDING_HANDSHAKES = 64`).
            let deny_ctrl = ProxyAdmissionController::new(
                cfg,
                LocalPeerAuthorizer::new(99_999, LinuxPeerUidProvider)?,
                BoundedResolver::new(
                    DestinationPolicy::new(false, &[443])?,
                    budget,
                    Arc::new(MockDns(Ok(vec![IpAddr::V4(Ipv4Addr::new(
                        93, 184, 216, 34,
                    ))]))),
                ),
            );
            let deny_proxy = LocalLoopbackProxy::bind_ephemeral(deny_ctrl).await?;
            let deny_addr = deny_proxy.local_addr();
            let (dtx, drx) = oneshot::channel::<()>();
            let dtask = tokio::spawn(async move {
                deny_proxy
                    .serve_until(async {
                        let _ = drx.await;
                    })
                    .await
            });
            let mut c_deny = TcpStream::connect(deny_addr).await?;
            let _ = c_deny.write_all(&[0x05, 0x01, 0x00]).await;
            let mut deny_buf = [0_u8; 8];
            let deny_read = c_deny.read(&mut deny_buf).await;
            assert!(matches!(deny_read, Ok(0)) || deny_read.is_err());
            let _ = dtx.send(());
            assert_eq!(dtask.await?, Ok(()));

            // Saturate all 64 pending handshake slots while holding < 128 connection slots.
            let hs_sat_ctrl = ProxyAdmissionController::new(
                cfg,
                LocalPeerAuthorizer::from_current_process(LinuxPeerUidProvider)?,
                BoundedResolver::new(
                    DestinationPolicy::new(false, &[443])?,
                    budget,
                    Arc::new(MockDns(Ok(vec![IpAddr::V4(Ipv4Addr::new(
                        93, 184, 216, 34,
                    ))]))),
                ),
            );
            let hs_sat_proxy = LocalLoopbackProxy::bind_ephemeral(hs_sat_ctrl).await?;
            let hs_sat_addr = hs_sat_proxy.local_addr();
            let (htx, hrx) = oneshot::channel::<()>();
            let htask = tokio::spawn(async move {
                hs_sat_proxy
                    .serve_until(async {
                        let _ = hrx.await;
                    })
                    .await
            });
            let mut held_hs = Vec::with_capacity(usize::from(MAX_PENDING_HANDSHAKES));
            for _ in 0..usize::from(MAX_PENDING_HANDSHAKES) {
                let c = TcpStream::connect(hs_sat_addr).await?;
                held_hs.push(c);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
            let mut c_excess_hs = TcpStream::connect(hs_sat_addr).await?;
            let mut ebuf = [0_u8; 4];
            let er = c_excess_hs.read(&mut ebuf).await;
            assert!(matches!(er, Ok(0)) || er.is_err());
            drop(held_hs);
            let _ = htx.send(());
            assert_eq!(htask.await?, Ok(()));

            // 11. `admit_connection_async` success path + `evaluate_socks5_request` direct call.
            let ok_ctrl = Arc::new(ProxyAdmissionController::new(
                cfg,
                LocalPeerAuthorizer::new(1000, MockUid(PeerUidLookup::Found(1000)))?,
                BoundedResolver::new(
                    DestinationPolicy::new(false, &[443])?,
                    budget,
                    Arc::new(MockDns(Ok(vec![IpAddr::V4(Ipv4Addr::new(
                        93, 184, 216, 34,
                    ))]))),
                ),
            ));
            let local_ok = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 41000));
            let remote_ok = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 51000));
            let (cp, hp) = ok_ctrl.admit_connection_async(local_ok, remote_ok).await?;
            drop((cp, hp));
            let resolved = ok_ctrl
                .evaluate_socks5_request(&make_domain_connect("example.com", 443)?)
                .await?;
            assert_eq!(resolved.port(), 443);

            // 12. `wait_accept_backoff_or_shutdown` (both timeout and early shutdown) + `NoRelayConnector`.
            let mut never_shut = pin!(std::future::pending::<()>());
            assert!(
                !wait_accept_backoff_or_shutdown(Duration::from_millis(5), &mut never_shut).await
            );
            let mut ready_shut = pin!(std::future::ready(()));
            assert!(wait_accept_backoff_or_shutdown(Duration::from_secs(5), &mut ready_shut).await);
            assert!(
                NoRelayConnector
                    .connect(local_ok, Duration::from_millis(10))
                    .await
                    .is_err()
            );

            Ok::<(), Box<dyn Error>>(())
        })?;

        Ok(())
    }

    #[test]
    fn http_connect_parsing_ssrf_and_live_relay() -> Result<(), Box<dyn Error>> {
        use super::{HttpConnectParseError, find_http_header_end, parse_http_connect_request};

        assert_eq!(
            find_http_header_end(b"CONNECT a:443 HTTP/1.1\r\n\r\n"),
            Some(26)
        );
        assert_eq!(find_http_header_end(b"CONNECT a:443 HTTP/1.1\r\n"), None);

        let req_dom =
            parse_http_connect_request(b"CONNECT Updates.Discord.COM:443 HTTP/1.1\r\n\r\n")
                .map_err(|_| "domain CONNECT should parse")?;
        assert_eq!(
            req_dom.addr(),
            &Socks5TargetAddr::Domain("updates.discord.com".to_owned())
        );
        assert_eq!(req_dom.port(), 443);

        let req_v4 = parse_http_connect_request(b"CONNECT 1.1.1.1:443 HTTP/1.0\r\n\r\n")
            .map_err(|_| "IPv4 CONNECT should parse")?;
        assert_eq!(
            req_v4.addr(),
            &Socks5TargetAddr::Ipv4(Ipv4Addr::new(1, 1, 1, 1))
        );

        let req_v6 = parse_http_connect_request(b"CONNECT [2606:4700::1]:443 HTTP/1.1\r\n\r\n")
            .map_err(|_| "IPv6 CONNECT should parse")?;
        assert!(matches!(req_v6.addr(), Socks5TargetAddr::Ipv6(_)));

        assert_eq!(
            parse_http_connect_request(b"COPY example.com:443 HTTP/1.1\r\n\r\n"),
            Err(HttpConnectParseError::MethodNotAllowed)
        );
        for bad in [
            b"CONNECT example.com:443 HTTP/2.0\r\n\r\n".as_slice(),
            b"CONNECT example.com HTTP/1.1\r\n\r\n".as_slice(),
            b"CONNECT example.com:0 HTTP/1.1\r\n\r\n".as_slice(),
            b"CONNECT [::1 HTTP/1.1\r\n\r\n".as_slice(),
            b"CONNECT [1.2.3.4]:443 HTTP/1.1\r\n\r\n".as_slice(),
            b"CONNECT [example.com]:443 HTTP/1.1\r\n\r\n".as_slice(),
            b"CONNECT [2606:4700::1]443 HTTP/1.1\r\n\r\n".as_slice(),
            b"CONNECT 2606:4700::1:443 HTTP/1.1\r\n\r\n".as_slice(),
            b"CONNECT example.com:443 HTTP/1.1\r\nX: \x00\r\n\r\n".as_slice(),
            b"CONNECT bad\x07.com:443 HTTP/1.1\r\n\r\n".as_slice(),
            b"\xff\xfe".as_slice(),
        ] {
            assert_eq!(
                parse_http_connect_request(bad),
                Err(HttpConnectParseError::BadRequest)
            );
        }

        struct MockConnectUpstream {
            target: SocketAddr,
            fail: bool,
        }
        impl UpstreamConnector for MockConnectUpstream {
            fn connect(
                &self,
                _target: SocketAddr,
                _timeout: Duration,
            ) -> crate::executor::ConnectFuture<'_> {
                let target = self.target;
                let fail = self.fail;
                Box::pin(async move {
                    if fail {
                        return Err(crate::executor::UpstreamConnectError::ConnectionRefused);
                    }
                    let stream = TcpStream::connect(target)
                        .await
                        .map_err(|e| crate::executor::UpstreamConnectError::from_io_error(&e))?;
                    let local = stream.local_addr().unwrap_or_else(|_| {
                        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
                    });
                    Ok((stream, local))
                })
            }
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()?;

        rt.block_on(async {
            let upstream_echo = TcpListener::bind("127.0.0.1:0").await?;
            let upstream_addr = upstream_echo.local_addr()?;
            let echo_task = tokio::spawn(async move {
                if let Ok((mut s, _)) = upstream_echo.accept().await {
                    let mut buf = [0_u8; 4];
                    if s.read_exact(&mut buf).await.is_ok() {
                        let _ = s.write_all(&buf).await;
                    }
                }
            });

            let budget = ResourceBudget::try_new(32, TimeoutBudget::default())?;
            let cfg = ProxyConfig::new(IpAddr::V4(Ipv4Addr::LOCALHOST), budget, 1024)?;
            let ctrl = ProxyAdmissionController::new(
                cfg,
                LocalPeerAuthorizer::new(1000, MockUid(PeerUidLookup::Found(1000)))?,
                BoundedResolver::new(
                    DestinationPolicy::new(false, &[443])?,
                    budget,
                    Arc::new(MockDns(Ok(vec![IpAddr::V4(Ipv4Addr::new(
                        162, 159, 136, 232,
                    ))]))),
                ),
            );
            let proxy = LocalLoopbackProxy::bind_ephemeral(ctrl).await?;
            let proxy_addr = proxy.local_addr();
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            let task = tokio::spawn(proxy.serve_with_connector_until(
                Arc::new(MockConnectUpstream {
                    target: upstream_addr,
                    fail: false,
                }),
                RelayConfig::default(),
                Duration::from_millis(50),
                async move {
                    let _ = rx.await;
                },
            ));

            // 1. SSRF 127.0.0.1 denied -> 403 Forbidden.
            let mut c_ssrf = TcpStream::connect(proxy_addr).await?;
            c_ssrf
                .write_all(b"CONNECT 127.0.0.1:443 HTTP/1.1\r\n\r\n")
                .await?;
            let mut resp_ssrf = String::new();
            c_ssrf.read_to_string(&mut resp_ssrf).await?;
            assert!(resp_ssrf.starts_with("HTTP/1.1 403 Forbidden"));

            // 2. MethodNotAllowed -> 405, BadRequest -> 400, Oversized -> 400.
            let mut c_405 = TcpStream::connect(proxy_addr).await?;
            c_405
                .write_all(b"COPY example.com:443 HTTP/1.1\r\n\r\n")
                .await?;
            let mut resp_405 = String::new();
            c_405.read_to_string(&mut resp_405).await?;
            assert!(resp_405.starts_with("HTTP/1.1 405 Method Not Allowed"));

            let mut c_400 = TcpStream::connect(proxy_addr).await?;
            c_400.write_all(b"CONNECT example.com HTTP/1.1\r\n\r\n").await?;
            let mut resp_400 = String::new();
            c_400.read_to_string(&mut resp_400).await?;
            assert!(resp_400.starts_with("HTTP/1.1 400 Bad Request"));

            let mut c_big = TcpStream::connect(proxy_addr).await?;
            c_big.write_all(&vec![b'C'; super::MAX_HTTP_CONNECT_BYTES]).await?;
            let mut resp_big = String::new();
            c_big.read_to_string(&mut resp_big).await?;
            assert!(resp_big.starts_with("HTTP/1.1 400 Bad Request"));

            // 3. Valid CONNECT with pipelined payload -> 200 Connection Established + relay.
            let mut c_ok = TcpStream::connect(proxy_addr).await?;
            c_ok.write_all(
                b"CONNECT updates.discord.com:443 HTTP/1.1\r\nHost: updates.discord.com:443\r\n\r\nPING",
            )
            .await?;
            let mut ok_head = [0_u8; 39];
            c_ok.read_exact(&mut ok_head).await?;
            assert_eq!(&ok_head, b"HTTP/1.1 200 Connection Established\r\n\r\n");
            let mut pong = [0_u8; 4];
            c_ok.read_exact(&mut pong).await?;
            assert_eq!(&pong, b"PING");
            drop(c_ok);

            let _ = tx.send(());
            assert_eq!(task.await?, Ok(()));
            let _ = echo_task.await;

            // 4. Upstream connect error -> 502 Bad Gateway.
            let cfg_fail = ProxyConfig::new(IpAddr::V4(Ipv4Addr::LOCALHOST), budget, 1024)?;
            let ctrl_fail = ProxyAdmissionController::new(
                cfg_fail,
                LocalPeerAuthorizer::new(1000, MockUid(PeerUidLookup::Found(1000)))?,
                BoundedResolver::new(
                    DestinationPolicy::new(false, &[443])?,
                    budget,
                    Arc::new(MockDns(Ok(vec![IpAddr::V4(Ipv4Addr::new(
                        162, 159, 136, 232,
                    ))]))),
                ),
            );
            let proxy_fail = LocalLoopbackProxy::bind_ephemeral(ctrl_fail).await?;
            let fail_addr = proxy_fail.local_addr();
            let (tx_f, rx_f) = tokio::sync::oneshot::channel::<()>();
            let task_f = tokio::spawn(proxy_fail.serve_with_connector_until(
                Arc::new(MockConnectUpstream {
                    target: upstream_addr,
                    fail: true,
                }),
                RelayConfig::default(),
                Duration::from_millis(50),
                async move {
                    let _ = rx_f.await;
                },
            ));
            let mut c_502 = TcpStream::connect(fail_addr).await?;
            c_502
                .write_all(b"CONNECT updates.discord.com:443 HTTP/1.1\r\n\r\n")
                .await?;
            let mut resp_502 = String::new();
            c_502.read_to_string(&mut resp_502).await?;
            assert!(resp_502.starts_with("HTTP/1.1 502 Bad Gateway"));
            let _ = tx_f.send(());
            assert_eq!(task_f.await?, Ok(()));

            // 5. Handshake-only (`serve_until`) and DNS failure -> 502 Bad Gateway.
            let proxy_no_relay = LocalLoopbackProxy::bind_ephemeral(ProxyAdmissionController::new(
                ProxyConfig::new(IpAddr::V4(Ipv4Addr::LOCALHOST), budget, 1024)?,
                LocalPeerAuthorizer::new(1000, MockUid(PeerUidLookup::Found(1000)))?,
                BoundedResolver::new(
                    DestinationPolicy::new(false, &[443])?,
                    budget,
                    Arc::new(MockDns(Err(crate::resolver::DnsBackendError::LookupFailed))),
                ),
            ))
            .await?;
            let no_relay_addr = proxy_no_relay.local_addr();
            let (tx_nr, rx_nr) = tokio::sync::oneshot::channel::<()>();
            let task_nr = tokio::spawn(proxy_no_relay.serve_until(async move {
                let _ = rx_nr.await;
            }));
            let mut c_dns_fail = TcpStream::connect(no_relay_addr).await?;
            c_dns_fail
                .write_all(b"CONNECT updates.discord.com:443 HTTP/1.1\r\n\r\n")
                .await?;
            let mut resp_dns = String::new();
            c_dns_fail.read_to_string(&mut resp_dns).await?;
            assert!(resp_dns.starts_with("HTTP/1.1 502 Bad Gateway"));

            let mut c_ip_nr = TcpStream::connect(no_relay_addr).await?;
            c_ip_nr
                .write_all(b"CONNECT 93.184.216.34:443 HTTP/1.1\r\n\r\n")
                .await?;
            let mut resp_nr = String::new();
            c_ip_nr.read_to_string(&mut resp_nr).await?;
            assert!(resp_nr.starts_with("HTTP/1.1 502 Bad Gateway"));
            let _ = tx_nr.send(());
            assert_eq!(task_nr.await?, Ok(()));

            Ok::<(), Box<dyn Error>>(())
        })?;

        Ok(())
    }

    #[test]
    fn automatic_strategy_fallback_switches_from_tlsrec_to_split_on_zero_byte_eof()
    -> Result<(), Box<dyn Error>> {
        use dpissoff_core::domain::DomainMatcher;
        use dpissoff_core::profile::{SplitPosition, StrategySpec};

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()?;

        rt.block_on(async {
            // Minimal valid TLS 1.2 ClientHello with SNI `discord.com`.
            let sni_host = b"discord.com";
            let server_name_entry_len = 3 + sni_host.len();
            let sni_ext_len = 2 + server_name_entry_len;
            let exts_len = 4 + sni_ext_len;
            let ch_body_len = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + exts_len;
            let hs_len = 4 + ch_body_len;
            let mut ch = Vec::with_capacity(5 + hs_len);
            ch.extend_from_slice(&[0x16, 0x03, 0x01]);
            ch.extend_from_slice(&(hs_len as u16).to_be_bytes());
            ch.push(0x01);
            ch.extend_from_slice(&[0x00, 0x00, ch_body_len as u8]);
            ch.extend_from_slice(&[0x03, 0x03]);
            ch.extend_from_slice(&[0xAA; 32]);
            ch.push(0); // session id len
            ch.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
            ch.extend_from_slice(&[0x01, 0x00]); // compression
            ch.extend_from_slice(&(exts_len as u16).to_be_bytes());
            ch.extend_from_slice(&[0x00, 0x00]); // SNI ext type
            ch.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
            ch.extend_from_slice(&(server_name_entry_len as u16).to_be_bytes());
            ch.push(0x00); // host_name
            ch.extend_from_slice(&(sni_host.len() as u16).to_be_bytes());
            ch.extend_from_slice(sni_host);

            let upstream_listener = TcpListener::bind("127.0.0.1:0").await?;
            let upstream_addr = upstream_listener.local_addr()?;
            let expected_len = ch.len();
            let up_task = tokio::spawn(async move {
                // Connection 1 (tlsrec:sni adds a 2nd 5-byte TLS record header -> len == expected_len + 5):
                // read and close immediately with 0 bytes returned (simulating eduroam EOF).
                if let Ok((mut s1, _)) = upstream_listener.accept().await {
                    let mut buf = [0_u8; 256];
                    let mut total = 0_usize;
                    while total < expected_len + 5 {
                        match s1.read(&mut buf[total..]).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => total += n,
                        }
                    }
                    assert_eq!(total, expected_len + 5);
                    drop(s1);
                }
                // Connection 2 (split:sni keeps exact 1 TLS record -> len == expected_len): reply b"OK".
                if let Ok((mut s2, _)) = upstream_listener.accept().await {
                    let mut buf = [0_u8; 256];
                    let mut total = 0_usize;
                    while total < expected_len {
                        match s2.read(&mut buf[total..]).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => total += n,
                        }
                    }
                    assert_eq!(total, expected_len);
                    let _ = s2.write_all(b"OK").await;
                }
            });

            struct DirectLocalConnector(SocketAddr);
            impl UpstreamConnector for DirectLocalConnector {
                fn connect(
                    &self,
                    _target: SocketAddr,
                    _timeout: Duration,
                ) -> crate::executor::ConnectFuture<'_> {
                    let addr = self.0;
                    Box::pin(async move {
                        let s = TcpStream::connect(addr).await.map_err(|e| {
                            crate::executor::UpstreamConnectError::from_io_error(&e)
                        })?;
                        let local = s.local_addr().unwrap_or_else(|_| {
                            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
                        });
                        Ok((s, local))
                    })
                }
            }

            let budget = ResourceBudget::try_new(16, TimeoutBudget::default())?;
            let cfg = ProxyConfig::new(IpAddr::V4(Ipv4Addr::LOCALHOST), budget, 1024)?;
            let ctrl = ProxyAdmissionController::new(
                cfg,
                LocalPeerAuthorizer::new(1000, MockUid(PeerUidLookup::Found(1000)))?,
                BoundedResolver::new(
                    DestinationPolicy::new(false, &[443])?,
                    budget,
                    Arc::new(MockDns(Ok(vec![IpAddr::V4(Ipv4Addr::new(
                        162, 159, 136, 232,
                    ))]))),
                ),
            );
            let prof = dpissoff_core::profile::parse_profile_toml(
                r#"
version = 1
name = "fallback"
exec = "/usr/bin/true"
kind = "generic"
domains = ["discord.com"]
strategies = ["tlsrec:sni", "split:sni"]
ports = [443]
"#,
            )?;
            let policy = Arc::new(StrategyPolicy::new(
                DomainMatcher::from_profile(&prof),
                vec![443],
                vec![
                    StrategySpec::TlsRecord(SplitPosition::Sni),
                    StrategySpec::Split(SplitPosition::Sni),
                ],
            ));
            let proxy = LocalLoopbackProxy::bind_ephemeral(ctrl).await?;
            let proxy_addr = proxy.local_addr();
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            let task = tokio::spawn(proxy.serve_with_strategy_until(
                Arc::new(DirectLocalConnector(upstream_addr)),
                RelayConfig::default(),
                policy,
                Duration::from_millis(50),
                async move {
                    let _ = rx.await;
                },
            ));

            // Attempt 1: tlsrec:sni gets 0-byte EOF -> triggers fallback cursor 0 -> 1.
            let mut c1 = TcpStream::connect(proxy_addr).await?;
            c1.write_all(b"CONNECT discord.com:443 HTTP/1.1\r\n\r\n")
                .await?;
            let mut head1 = [0_u8; 39];
            c1.read_exact(&mut head1).await?;
            assert_eq!(&head1, b"HTTP/1.1 200 Connection Established\r\n\r\n");
            c1.write_all(&ch).await?;
            let mut resp1 = Vec::new();
            c1.read_to_end(&mut resp1).await?;
            assert!(resp1.is_empty());
            drop(c1);
            tokio::time::sleep(Duration::from_millis(20)).await;

            // Attempt 2: automatically uses split:sni -> receives b"OK".
            let mut c2 = TcpStream::connect(proxy_addr).await?;
            c2.write_all(b"CONNECT discord.com:443 HTTP/1.1\r\n\r\n")
                .await?;
            let mut head2 = [0_u8; 39];
            c2.read_exact(&mut head2).await?;
            assert_eq!(&head2, b"HTTP/1.1 200 Connection Established\r\n\r\n");
            c2.write_all(&ch).await?;
            let mut ok_buf = [0_u8; 2];
            c2.read_exact(&mut ok_buf).await?;
            assert_eq!(&ok_buf, b"OK");
            drop(c2);

            let _ = tx.send(());
            assert_eq!(task.await?, Ok(()));
            let _ = up_task.await;
            Ok::<(), Box<dyn Error>>(())
        })?;

        Ok(())
    }
}
