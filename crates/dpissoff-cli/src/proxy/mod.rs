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
mod tests;
