//! Bounded, fail-safe bidirectional TCP relay and desync execution engine
//! (`docs/REPOSITORY_STRUCTURE.md` §4, `ADR-V2-004`, `REQ-V2-F07`, `REQ-V2-S06`).
//!
//! Coordinates:
//! - Bounded upstream TCP connection setup (`upstream_connect_timeout_ms`, `TCP_NODELAY`),
//! - Bounded `16 KiB` initial payload peek with `initial_peek_timeout` and immediate
//!   server-speaks-first pass-through,
//! - Profile strategy segmentation (`tlsrec` / `split` write plans) with fail-open fallback
//!   and explicit peek buffer `drop()` before long-lived relay,
//! - Bounded copy buffers (`PEEK_BUFFER_BYTES = 16 KiB` default) with natural TCP backpressure,
//! - True TCP half-close propagation (`AsyncWriteExt::shutdown`) and bounded `half_close_timeout`
//!   / `idle_timeout` enforcement to prevent FD leaks.

use std::error::Error;
use std::fmt;
use std::future::{Future, poll_fn};
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::Poll;
use std::time::Duration;

use dpissoff_core::protocol::ParseStatus;
use dpissoff_core::resource::{
    DEFAULT_HALF_CLOSE_TIMEOUT_MS, DEFAULT_IDLE_TIMEOUT_MS, DEFAULT_INITIAL_PEEK_TIMEOUT_MS,
    DEFAULT_UPSTREAM_CONNECT_TIMEOUT_MS, PEEK_BUFFER_BYTES, TimeoutBudget,
};
use dpissoff_core::socks5::Socks5ReplyCode;
use dpissoff_core::strategy::{StrategyPolicy, WritePlan};
use dpissoff_core::tls::{TLS_CONTENT_TYPE_HANDSHAKE, parse_client_hello};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;

use crate::sys::sockopt::configure_relay_socket;

/// Minimum supported per-direction relay copy buffer size (`1 KiB`).
pub const MIN_RELAY_BUFFER_BYTES: usize = 1024;
/// Maximum supported per-direction relay copy buffer size (`64 KiB`).
pub const MAX_RELAY_BUFFER_BYTES: usize = 64 * 1024;
/// Default per-direction relay copy buffer size (`16 KiB`).
pub const DEFAULT_RELAY_BUFFER_BYTES: usize = PEEK_BUFFER_BYTES;

/// Bounded timeout and copy-buffer settings for a relayed TCP session (`REQ-V2-S06`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayConfig {
    /// Upstream TCP connect timeout (`upstream_connect_timeout_ms`).
    pub connect_timeout: Duration,
    /// Initial payload peek / server-speaks-first timeout (`initial_peek_timeout_ms`).
    pub initial_peek_timeout: Duration,
    /// Drain timeout after the first direction closes cleanly (`half_close_timeout_ms`).
    pub half_close_timeout: Duration,
    /// Inactivity timeout when neither direction transfers bytes (`idle_timeout_ms`).
    pub idle_timeout: Duration,
    /// Fixed per-direction copy buffer size clamped to `1 KiB..=64 KiB`.
    pub buffer_bytes: usize,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_millis(DEFAULT_UPSTREAM_CONNECT_TIMEOUT_MS),
            initial_peek_timeout: Duration::from_millis(DEFAULT_INITIAL_PEEK_TIMEOUT_MS),
            half_close_timeout: Duration::from_millis(DEFAULT_HALF_CLOSE_TIMEOUT_MS),
            idle_timeout: Duration::from_millis(DEFAULT_IDLE_TIMEOUT_MS),
            buffer_bytes: DEFAULT_RELAY_BUFFER_BYTES,
        }
    }
}

impl RelayConfig {
    /// Derives relay timeouts from a validated [`TimeoutBudget`].
    #[must_use]
    pub const fn from_timeout_budget(timeouts: &TimeoutBudget) -> Self {
        Self {
            connect_timeout: Duration::from_millis(timeouts.upstream_connect_ms()),
            initial_peek_timeout: Duration::from_millis(timeouts.initial_peek_ms()),
            half_close_timeout: Duration::from_millis(timeouts.half_close_ms()),
            idle_timeout: Duration::from_millis(timeouts.idle_ms()),
            buffer_bytes: DEFAULT_RELAY_BUFFER_BYTES,
        }
    }

    /// Returns a copy with `buffer_bytes` clamped cleanly into `1 KiB..=64 KiB`.
    #[must_use]
    pub fn with_buffer_bytes(mut self, buffer_bytes: usize) -> Self {
        self.buffer_bytes = buffer_bytes.clamp(MIN_RELAY_BUFFER_BYTES, MAX_RELAY_BUFFER_BYTES);
        self
    }
}

/// Deterministic completion reason for a bidirectional TCP relay session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayTermination {
    /// Both directions reached EOF and propagated TCP shutdown cleanly.
    CleanEof,
    /// Remaining direction did not drain within `half_close_timeout`.
    HalfCloseTimeout,
    /// Neither direction transferred bytes within `idle_timeout`.
    IdleTimeout,
    /// Read, write, or shutdown encountered a socket I/O error.
    IoError,
}

/// Byte counters and termination state observed for a completed relay session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayStats {
    /// Total application bytes forwarded from client to upstream (including pipelined bytes).
    pub client_to_upstream_bytes: u64,
    /// Total application bytes forwarded from upstream to client.
    pub upstream_to_client_bytes: u64,
    /// Final relay termination classification.
    pub termination: RelayTermination,
}

/// Static, privacy-safe upstream TCP connect error mapped cleanly to RFC 1928 reply codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamConnectError {
    /// Connect attempt exceeded `connect_timeout`.
    TimedOut,
    /// Remote endpoint actively refused the TCP connection (`ECONNREFUSED`).
    ConnectionRefused,
    /// Network was unreachable (`ENETUNREACH`).
    NetworkUnreachable,
    /// Host was unreachable (`EHOSTUNREACH` / `EHOSTDOWN`).
    HostUnreachable,
    /// Any other socket connection or option failure.
    Other,
}

impl UpstreamConnectError {
    /// Classifies a `std::io::Error` without retaining raw IP addresses or OS error strings.
    #[must_use]
    pub fn from_io_error(err: &std::io::Error) -> Self {
        match err.kind() {
            std::io::ErrorKind::TimedOut => Self::TimedOut,
            std::io::ErrorKind::ConnectionRefused => Self::ConnectionRefused,
            _ => match err.raw_os_error() {
                Some(101) => Self::NetworkUnreachable, // ENETUNREACH on Linux
                Some(112 | 113) => Self::HostUnreachable, // EHOSTDOWN / EHOSTUNREACH
                _ => Self::Other,
            },
        }
    }

    /// Maps upstream connect failures to RFC 1928 SOCKS5 reply codes.
    #[must_use]
    pub const fn socks5_reply_code(self) -> Socks5ReplyCode {
        match self {
            Self::TimedOut | Self::HostUnreachable => Socks5ReplyCode::HostUnreachable,
            Self::ConnectionRefused => Socks5ReplyCode::ConnectionRefused,
            Self::NetworkUnreachable => Socks5ReplyCode::NetworkUnreachable,
            Self::Other => Socks5ReplyCode::GeneralFailure,
        }
    }
}

impl fmt::Display for UpstreamConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TimedOut => f.write_str("upstream TCP connection timed out"),
            Self::ConnectionRefused => f.write_str("upstream TCP connection refused"),
            Self::NetworkUnreachable => f.write_str("upstream network unreachable"),
            Self::HostUnreachable => f.write_str("upstream host unreachable"),
            Self::Other => f.write_str("upstream TCP connection failed"),
        }
    }
}

impl Error for UpstreamConnectError {}

/// Boxed future returned by [`UpstreamConnector::connect`] for MSRV 1.85.0 compatibility.
pub type ConnectFuture<'a> = Pin<
    Box<dyn Future<Output = Result<(TcpStream, SocketAddr), UpstreamConnectError>> + Send + 'a>,
>;

/// Abstract upstream TCP connector enabling controlled loopback testing alongside direct connects.
pub trait UpstreamConnector: Send + Sync + 'static {
    /// Establishes an upstream TCP stream to `target` bounded by `timeout`, returning the
    /// connected stream and its bound local socket address for the RFC 1928 `0x00` reply.
    fn connect(&self, target: SocketAddr, timeout: Duration) -> ConnectFuture<'_>;
}

/// Production direct TCP connector with `connect_timeout` and `TCP_NODELAY`.
#[derive(Debug, Default, Clone, Copy)]
pub struct DirectTcpConnector;

impl UpstreamConnector for DirectTcpConnector {
    fn connect(&self, target: SocketAddr, timeout: Duration) -> ConnectFuture<'_> {
        Box::pin(async move {
            let Ok(res) = tokio::time::timeout(timeout, TcpStream::connect(target)).await else {
                return Err(UpstreamConnectError::TimedOut);
            };
            let stream = res.map_err(|err| UpstreamConnectError::from_io_error(&err))?;
            configure_relay_socket(&stream).map_err(|_| UpstreamConnectError::Other)?;
            let local_addr = stream
                .local_addr()
                .map_err(|err| UpstreamConnectError::from_io_error(&err))?;
            Ok((stream, local_addr))
        })
    }
}

/// Forwards initial pipelined client bytes (unmodified) followed by bounded bidirectional TCP
/// pass-through relay between `client` and `upstream` with true half-close and timeouts.
pub async fn relay_bidirectional<C, U>(
    client: C,
    mut upstream: U,
    initial_client_bytes: &[u8],
    config: RelayConfig,
) -> RelayStats
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let buf_len = config
        .buffer_bytes
        .clamp(MIN_RELAY_BUFFER_BYTES, MAX_RELAY_BUFFER_BYTES);
    let c2u_bytes = Arc::new(AtomicU64::new(0));
    let u2c_bytes = Arc::new(AtomicU64::new(0));
    let progress_seq = Arc::new(AtomicU64::new(0));

    if !initial_client_bytes.is_empty() {
        match tokio::time::timeout(
            config.idle_timeout,
            write_all_counted(
                &mut upstream,
                initial_client_bytes,
                &c2u_bytes,
                &progress_seq,
            ),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(())) => {
                return RelayStats {
                    client_to_upstream_bytes: c2u_bytes.load(Ordering::Acquire),
                    upstream_to_client_bytes: 0,
                    termination: RelayTermination::IoError,
                };
            }
            Err(_) => {
                return RelayStats {
                    client_to_upstream_bytes: c2u_bytes.load(Ordering::Acquire),
                    upstream_to_client_bytes: 0,
                    termination: RelayTermination::IdleTimeout,
                };
            }
        }
    }

    let half_close_limit = config.half_close_timeout.min(config.idle_timeout);
    let (mut client_r, mut client_w) = tokio::io::split(client);
    let (mut up_r, mut up_w) = tokio::io::split(upstream);

    let c2u_fut = copy_half(&mut client_r, &mut up_w, buf_len, &c2u_bytes, &progress_seq);
    let u2c_fut = copy_half(&mut up_r, &mut client_w, buf_len, &u2c_bytes, &progress_seq);

    let mut c2u_fut = pin!(c2u_fut);
    let mut u2c_fut = pin!(u2c_fut);
    let mut idle_sleep = pin!(tokio::time::sleep(config.idle_timeout));
    let mut half_close_sleep = pin!(tokio::time::sleep(half_close_limit));

    let mut c2u_done: Option<Result<(), ()>> = None;
    let mut u2c_done: Option<Result<(), ()>> = None;

    let termination = poll_fn(|cx| {
        let prev_seq = progress_seq.load(Ordering::Relaxed);

        if c2u_done.is_none() {
            if let Poll::Ready(res) = c2u_fut.as_mut().poll(cx) {
                c2u_done = Some(res);
                if res.is_ok() && u2c_done.is_none() {
                    half_close_sleep
                        .as_mut()
                        .reset(Instant::now() + half_close_limit);
                }
            }
        }

        if u2c_done.is_none() {
            if let Poll::Ready(res) = u2c_fut.as_mut().poll(cx) {
                u2c_done = Some(res);
                if res.is_ok() && c2u_done.is_none() {
                    half_close_sleep
                        .as_mut()
                        .reset(Instant::now() + half_close_limit);
                }
            }
        }

        match (c2u_done, u2c_done) {
            (Some(Err(())), _) | (_, Some(Err(()))) => {
                return Poll::Ready(RelayTermination::IoError);
            }
            (Some(Ok(())), Some(Ok(()))) => return Poll::Ready(RelayTermination::CleanEof),
            (Some(Ok(())), None) | (None, Some(Ok(()))) => {
                if half_close_sleep.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(RelayTermination::HalfCloseTimeout);
                }
            }
            (None, None) => {
                let new_seq = progress_seq.load(Ordering::Relaxed);
                if new_seq != prev_seq {
                    idle_sleep
                        .as_mut()
                        .reset(Instant::now() + config.idle_timeout);
                }
                if idle_sleep.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(RelayTermination::IdleTimeout);
                }
            }
        }

        Poll::Pending
    })
    .await;

    RelayStats {
        client_to_upstream_bytes: c2u_bytes.load(Ordering::Acquire),
        upstream_to_client_bytes: u2c_bytes.load(Ordering::Acquire),
        termination,
    }
}

/// Peeks the initial outbound payload up to [`PEEK_BUFFER_BYTES`] (`16 KiB`) while racing
/// upstream for server-speaks-first banners, applies any matched [`StrategyPolicy`] segmentation
/// (`tlsrec` / `split`) with fail-open fallback, drops the peek buffer, and transitions to
/// [`relay_bidirectional`].
pub async fn relay_with_strategy<C, U>(
    mut client: C,
    mut upstream: U,
    initial_client_bytes: &[u8],
    policy: Option<&StrategyPolicy>,
    destination_port: u16,
    fallback_host: Option<&str>,
    config: RelayConfig,
) -> RelayStats
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let Some(policy) = policy else {
        return relay_bidirectional(client, upstream, initial_client_bytes, config).await;
    };
    if policy.strategies().is_empty()
        || destination_port == 0
        || policy
            .target_ports()
            .binary_search(&destination_port)
            .is_err()
        || initial_client_bytes.len() > PEEK_BUFFER_BYTES
    {
        return relay_bidirectional(client, upstream, initial_client_bytes, config).await;
    }

    let mut peek_buf = Vec::with_capacity(initial_client_bytes.len().min(PEEK_BUFFER_BYTES));
    peek_buf.extend_from_slice(initial_client_bytes);
    let deadline = Instant::now() + config.initial_peek_timeout;

    if peek_buf.is_empty() {
        enum PeekRaceOutcome {
            Client(std::io::Result<usize>),
            Upstream(std::io::Result<usize>),
            Timeout,
        }

        let mut c_tmp = vec![0_u8; PEEK_BUFFER_BYTES];
        let mut u_tmp = vec![0_u8; 4096];

        let outcome = {
            let mut client_fut = pin!(client.read(&mut c_tmp));
            let mut upstream_fut = pin!(upstream.read(&mut u_tmp));
            let mut sleep_fut = pin!(tokio::time::sleep_until(deadline));
            poll_fn(|cx| {
                if let Poll::Ready(res) = upstream_fut.as_mut().poll(cx) {
                    return Poll::Ready(PeekRaceOutcome::Upstream(res));
                }
                if let Poll::Ready(res) = client_fut.as_mut().poll(cx) {
                    return Poll::Ready(PeekRaceOutcome::Client(res));
                }
                if sleep_fut.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(PeekRaceOutcome::Timeout);
                }
                Poll::Pending
            })
            .await
        };

        match outcome {
            PeekRaceOutcome::Upstream(Ok(0) | Err(_))
            | PeekRaceOutcome::Timeout
            | PeekRaceOutcome::Client(Ok(0) | Err(_)) => {
                drop(peek_buf);
                drop(c_tmp);
                drop(u_tmp);
                return relay_bidirectional(client, upstream, &[], config).await;
            }
            PeekRaceOutcome::Upstream(Ok(n)) => {
                drop(peek_buf);
                drop(c_tmp);
                let u2c_bytes = AtomicU64::new(0);
                let progress_seq = AtomicU64::new(0);
                let res = tokio::time::timeout(
                    config.idle_timeout,
                    write_all_counted(&mut client, &u_tmp[..n], &u2c_bytes, &progress_seq),
                )
                .await;
                drop(u_tmp);
                match res {
                    Ok(Ok(())) => {
                        let initial_u2c = u2c_bytes.load(Ordering::Acquire);
                        let mut stats = relay_bidirectional(client, upstream, &[], config).await;
                        stats.upstream_to_client_bytes =
                            stats.upstream_to_client_bytes.saturating_add(initial_u2c);
                        return stats;
                    }
                    Ok(Err(())) => {
                        return RelayStats {
                            client_to_upstream_bytes: 0,
                            upstream_to_client_bytes: u2c_bytes.load(Ordering::Acquire),
                            termination: RelayTermination::IoError,
                        };
                    }
                    Err(_) => {
                        return RelayStats {
                            client_to_upstream_bytes: 0,
                            upstream_to_client_bytes: u2c_bytes.load(Ordering::Acquire),
                            termination: RelayTermination::IdleTimeout,
                        };
                    }
                }
            }
            PeekRaceOutcome::Client(Ok(n)) => {
                peek_buf.extend_from_slice(&c_tmp[..n]);
            }
        }
    }

    if peek_buf.first() == Some(&TLS_CONTENT_TYPE_HANDSHAKE)
        && matches!(
            parse_client_hello(&peek_buf),
            Ok(ParseStatus::Incomplete { .. })
        )
    {
        let mut tmp = vec![0_u8; PEEK_BUFFER_BYTES];
        while peek_buf.len() < PEEK_BUFFER_BYTES {
            if Instant::now() >= deadline {
                break;
            }
            let remaining_cap = PEEK_BUFFER_BYTES.saturating_sub(peek_buf.len());
            match tokio::time::timeout_at(deadline, client.read(&mut tmp[..remaining_cap])).await {
                Ok(Ok(n)) if n > 0 => {
                    peek_buf.extend_from_slice(&tmp[..n]);
                    if !matches!(
                        parse_client_hello(&peek_buf),
                        Ok(ParseStatus::Incomplete { .. })
                    ) {
                        break;
                    }
                }
                Ok(Ok(_)) | Ok(Err(_)) | Err(_) => break,
            }
        }
    }

    let plan = policy.plan_initial_payload(&peek_buf, destination_port, fallback_host);
    let c2u_bytes = AtomicU64::new(0);
    let progress_seq = AtomicU64::new(0);

    let write_res = tokio::time::timeout(config.idle_timeout, async {
        match &plan {
            WritePlan::Segmented { chunks, .. } => {
                for chunk in chunks {
                    write_all_counted(&mut upstream, chunk, &c2u_bytes, &progress_seq).await?;
                    if upstream.flush().await.is_err() {
                        return Err(());
                    }
                }
            }
            WritePlan::PassThrough { .. } => {
                write_all_counted(&mut upstream, &peek_buf, &c2u_bytes, &progress_seq).await?;
                if upstream.flush().await.is_err() {
                    return Err(());
                }
            }
        }
        Ok::<(), ()>(())
    })
    .await;

    drop(plan);
    drop(peek_buf);

    match write_res {
        Ok(Ok(())) => {
            let initial_c2u = c2u_bytes.load(Ordering::Acquire);
            let mut stats = relay_bidirectional(client, upstream, &[], config).await;
            stats.client_to_upstream_bytes =
                stats.client_to_upstream_bytes.saturating_add(initial_c2u);
            stats
        }
        Ok(Err(())) => RelayStats {
            client_to_upstream_bytes: c2u_bytes.load(Ordering::Acquire),
            upstream_to_client_bytes: 0,
            termination: RelayTermination::IoError,
        },
        Err(_) => RelayStats {
            client_to_upstream_bytes: c2u_bytes.load(Ordering::Acquire),
            upstream_to_client_bytes: 0,
            termination: RelayTermination::IdleTimeout,
        },
    }
}

async fn write_all_counted<W>(
    writer: &mut W,
    data: &[u8],
    counter: &AtomicU64,
    progress_seq: &AtomicU64,
) -> Result<(), ()>
where
    W: AsyncWrite + Unpin,
{
    let mut written = 0_usize;
    while written < data.len() {
        let Ok(n) = writer.write(&data[written..]).await else {
            return Err(());
        };
        if n == 0 {
            return Err(());
        }
        written += n;
        counter.fetch_add(n as u64, Ordering::Release);
        progress_seq.fetch_add(1, Ordering::Relaxed);
    }
    Ok(())
}

async fn copy_half<R, W>(
    reader: &mut R,
    writer: &mut W,
    buf_len: usize,
    counter: &AtomicU64,
    progress_seq: &AtomicU64,
) -> Result<(), ()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0_u8; buf_len];
    loop {
        let Ok(n) = reader.read(&mut buf).await else {
            return Err(());
        };
        if n == 0 {
            return match writer.shutdown().await {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == ErrorKind::NotConnected => Ok(()),
                Err(_) => Err(()),
            };
        }
        write_all_counted(writer, &buf[..n], counter, progress_seq).await?;
    }
}

#[cfg(test)]
mod tests {
    use dpissoff_core::resource::MAX_BLOCKING_THREADS;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use tokio::runtime::Builder;

    use super::*;

    fn test_rt() -> Result<tokio::runtime::Runtime, Box<dyn Error>> {
        Ok(Builder::new_current_thread()
            .max_blocking_threads(MAX_BLOCKING_THREADS)
            .enable_io()
            .enable_time()
            .build()?)
    }

    #[test]
    fn relay_preserves_pipelined_bytes_backpressure_and_half_close_eof()
    -> Result<(), Box<dyn Error>> {
        let rt = test_rt()?;
        rt.block_on(async {
            let (mut client_app, client_proxy) = duplex(1024);
            let (upstream_proxy, mut upstream_app) = duplex(1024);

            let cfg = RelayConfig::default().with_buffer_bytes(1024);
            assert_eq!(cfg.buffer_bytes, 1024);

            let pipelined = b"GET /pipelined HTTP/1.1\r\nHost: example.test\r\n\r\n";
            let tail_send: Vec<u8> = (0..65_536_usize).map(|i| (i % 251) as u8).collect();
            let reply_payload: Vec<u8> = (0..32_768_usize).map(|i| ((i * 7) % 251) as u8).collect();

            let relay_task = tokio::spawn(relay_bidirectional(
                client_proxy,
                upstream_proxy,
                pipelined,
                cfg,
            ));

            let upstream_reader = tokio::spawn({
                let expected_tail = tail_send.clone();
                let to_send = reply_payload.clone();
                async move {
                    let mut received = Vec::new();
                    let mut buf = [0_u8; 700];
                    loop {
                        let n = upstream_app.read(&mut buf).await?;
                        if n == 0 {
                            break;
                        }
                        received.extend_from_slice(&buf[..n]);
                    }
                    assert_eq!(&received[..pipelined.len()], pipelined);
                    assert_eq!(&received[pipelined.len()..], expected_tail.as_slice());

                    // Respond strictly AFTER observing client half-close EOF.
                    upstream_app.write_all(&to_send).await?;
                    upstream_app.shutdown().await?;
                    Ok::<(), std::io::Error>(())
                }
            });

            client_app.write_all(&tail_send).await?;
            client_app.shutdown().await?;

            let mut client_received = Vec::new();
            client_app.read_to_end(&mut client_received).await?;
            assert_eq!(client_received, reply_payload);

            upstream_reader.await??;
            let stats = relay_task.await?;
            assert_eq!(stats.termination, RelayTermination::CleanEof);
            assert_eq!(
                stats.client_to_upstream_bytes,
                (pipelined.len() + tail_send.len()) as u64
            );
            assert_eq!(stats.upstream_to_client_bytes, reply_payload.len() as u64);

            Ok::<(), Box<dyn Error>>(())
        })?;

        Ok(())
    }

    #[test]
    fn relay_enforces_half_close_timeout_and_idle_timeout() -> Result<(), Box<dyn Error>> {
        let rt = test_rt()?;
        rt.block_on(async {
            // 1. Half-close timeout: client closes cleanly, upstream stalls indefinitely.
            let (mut client_app, client_proxy) = duplex(1024);
            let (upstream_proxy, _upstream_stalled) = duplex(1024);
            let hc_cfg = RelayConfig {
                connect_timeout: Duration::from_secs(1),
                half_close_timeout: Duration::from_millis(40),
                idle_timeout: Duration::from_secs(5),
                buffer_bytes: 1024,
                ..RelayConfig::default()
            };
            client_app.write_all(b"ping").await?;
            client_app.shutdown().await?;
            let hc_stats = relay_bidirectional(client_proxy, upstream_proxy, &[], hc_cfg).await;
            assert_eq!(hc_stats.termination, RelayTermination::HalfCloseTimeout);
            assert_eq!(hc_stats.client_to_upstream_bytes, 4);

            // 2. Idle timeout: neither direction closes nor sends data.
            let (_client_idle, client_proxy_2) = duplex(1024);
            let (upstream_proxy_2, _upstream_idle) = duplex(1024);
            let idle_cfg = RelayConfig {
                connect_timeout: Duration::from_secs(1),
                half_close_timeout: Duration::from_secs(5),
                idle_timeout: Duration::from_millis(40),
                buffer_bytes: 1024,
                ..RelayConfig::default()
            };
            let idle_stats =
                relay_bidirectional(client_proxy_2, upstream_proxy_2, &[], idle_cfg).await;
            assert_eq!(idle_stats.termination, RelayTermination::IdleTimeout);
            assert_eq!(idle_stats.client_to_upstream_bytes, 0);
            assert_eq!(idle_stats.upstream_to_client_bytes, 0);

            Ok::<(), Box<dyn Error>>(())
        })?;

        for (err, expected_code) in [
            (
                UpstreamConnectError::TimedOut,
                Socks5ReplyCode::HostUnreachable,
            ),
            (
                UpstreamConnectError::ConnectionRefused,
                Socks5ReplyCode::ConnectionRefused,
            ),
            (
                UpstreamConnectError::NetworkUnreachable,
                Socks5ReplyCode::NetworkUnreachable,
            ),
            (
                UpstreamConnectError::HostUnreachable,
                Socks5ReplyCode::HostUnreachable,
            ),
            (UpstreamConnectError::Other, Socks5ReplyCode::GeneralFailure),
        ] {
            assert_eq!(err.socks5_reply_code(), expected_code);
            let text = err.to_string();
            assert!(!text.is_empty());
            assert!(!text.chars().any(char::is_control));
        }

        Ok(())
    }

    struct PartialFailIo {
        read_chunks: Vec<Vec<u8>>,
        write_budget: usize,
        fail_shutdown: bool,
    }

    impl AsyncRead for PartialFailIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            if let Some(chunk) = self.read_chunks.first_mut() {
                let to_copy = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..to_copy]);
                if to_copy == chunk.len() {
                    self.read_chunks.remove(0);
                } else {
                    chunk.drain(..to_copy);
                }
                return Poll::Ready(Ok(()));
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for PartialFailIo {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            if self.write_budget == 0 {
                return Poll::Ready(Err(std::io::Error::new(
                    ErrorKind::BrokenPipe,
                    "simulated write error",
                )));
            }
            let allow = buf.len().min(self.write_budget);
            self.write_budget -= allow;
            Poll::Ready(Ok(allow))
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            if self.fail_shutdown {
                Poll::Ready(Err(std::io::Error::new(
                    ErrorKind::BrokenPipe,
                    "simulated shutdown error",
                )))
            } else {
                Poll::Ready(Ok(()))
            }
        }
    }

    #[test]
    fn relay_partial_write_and_shutdown_errors_preserve_accurate_counters()
    -> Result<(), Box<dyn Error>> {
        let rt = test_rt()?;
        rt.block_on(async {
            let cfg = RelayConfig {
                connect_timeout: Duration::from_secs(1),
                half_close_timeout: Duration::from_secs(1),
                idle_timeout: Duration::from_secs(1),
                buffer_bytes: 1024,
                ..RelayConfig::default()
            };

            // 1. Initial pipelined bytes partially accepted (3 of 10), then BrokenPipe.
            let (_client_app, client_proxy) = duplex(1024);
            let upstream_partial_init = PartialFailIo {
                read_chunks: Vec::new(),
                write_budget: 3,
                fail_shutdown: false,
            };
            let init_stats =
                relay_bidirectional(client_proxy, upstream_partial_init, b"0123456789", cfg).await;
            assert_eq!(init_stats.termination, RelayTermination::IoError);
            assert_eq!(init_stats.client_to_upstream_bytes, 3);
            assert_eq!(init_stats.upstream_to_client_bytes, 0);

            // 2. Copy loop partially accepts (5 of 12) bytes, then BrokenPipe.
            let (mut client_app_2, client_proxy_2) = duplex(1024);
            let upstream_partial_copy = PartialFailIo {
                read_chunks: Vec::new(),
                write_budget: 5,
                fail_shutdown: false,
            };
            client_app_2.write_all(b"hello_world!").await?;
            let copy_stats =
                relay_bidirectional(client_proxy_2, upstream_partial_copy, &[], cfg).await;
            assert_eq!(copy_stats.termination, RelayTermination::IoError);
            assert_eq!(copy_stats.client_to_upstream_bytes, 5);

            // 3. Upstream rejects shutdown on client EOF -> IoError (not CleanEof).
            let (mut client_app_3, client_proxy_3) = duplex(1024);
            let upstream_shutdown_fail = PartialFailIo {
                read_chunks: Vec::new(),
                write_budget: 16,
                fail_shutdown: true,
            };
            client_app_3.write_all(b"abc").await?;
            client_app_3.shutdown().await?;
            let shutdown_stats =
                relay_bidirectional(client_proxy_3, upstream_shutdown_fail, &[], cfg).await;
            assert_eq!(shutdown_stats.termination, RelayTermination::IoError);
            assert_eq!(shutdown_stats.client_to_upstream_bytes, 3);

            // 4. Half-close drain is bounded by shorter idle_timeout.
            let (mut client_app_4, client_proxy_4) = duplex(1024);
            let (upstream_proxy_4, _upstream_stalled_4) = duplex(1024);
            client_app_4.shutdown().await?;
            let bounded_hc_cfg = RelayConfig {
                connect_timeout: Duration::from_secs(1),
                half_close_timeout: Duration::from_secs(30),
                idle_timeout: Duration::from_millis(35),
                buffer_bytes: 1024,
                ..RelayConfig::default()
            };
            let start = Instant::now();
            let bounded_stats =
                relay_bidirectional(client_proxy_4, upstream_proxy_4, &[], bounded_hc_cfg).await;
            assert_eq!(
                bounded_stats.termination,
                RelayTermination::HalfCloseTimeout
            );
            assert!(start.elapsed() < Duration::from_secs(1));

            Ok::<(), Box<dyn Error>>(())
        })?;

        Ok(())
    }
}
