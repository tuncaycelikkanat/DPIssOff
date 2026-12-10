//! Bounded, fail-safe bidirectional pass-through TCP relay engine
//! (`docs/REPOSITORY_STRUCTURE.md` §4, `REQ-V2-S06`).
//!
//! Coordinates:
//! - Bounded upstream TCP connection setup (`upstream_connect_timeout_ms`, `TCP_NODELAY`),
//! - Byte-for-byte bidirectional forwarding preserving pipelined initial application bytes,
//! - Bounded copy buffers (`PEEK_BUFFER_BYTES = 16 KiB` default) with natural TCP backpressure,
//! - True TCP half-close propagation (`AsyncWriteExt::shutdown`) and bounded `half_close_timeout`
//!   / `idle_timeout` enforcement to prevent FD leaks.
//!
//! **Implementation status:** Pass-through TCP relay only. Profile strategy segmentation
//! (`tlsrec` / `split` write execution) remains explicitly **PENDING** (`M4` follow-up) and is
//! not performed here.

use std::error::Error;
use std::fmt;
use std::future::{Future, poll_fn};
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::Poll;
use std::time::Duration;

use dpissoff_core::resource::{
    DEFAULT_HALF_CLOSE_TIMEOUT_MS, DEFAULT_IDLE_TIMEOUT_MS, DEFAULT_UPSTREAM_CONNECT_TIMEOUT_MS,
    PEEK_BUFFER_BYTES, TimeoutBudget,
};
use dpissoff_core::socks5::Socks5ReplyCode;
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
            let _ = configure_relay_socket(&stream);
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
            upstream.write_all(initial_client_bytes),
        )
        .await
        {
            Ok(Ok(())) => {
                c2u_bytes.store(initial_client_bytes.len() as u64, Ordering::Relaxed);
            }
            Ok(Err(_)) => {
                return RelayStats {
                    client_to_upstream_bytes: 0,
                    upstream_to_client_bytes: 0,
                    termination: RelayTermination::IoError,
                };
            }
            Err(_) => {
                return RelayStats {
                    client_to_upstream_bytes: 0,
                    upstream_to_client_bytes: 0,
                    termination: RelayTermination::IdleTimeout,
                };
            }
        }
    }

    let (mut client_r, mut client_w) = tokio::io::split(client);
    let (mut up_r, mut up_w) = tokio::io::split(upstream);

    let c2u_fut = copy_half(&mut client_r, &mut up_w, buf_len, &c2u_bytes, &progress_seq);
    let u2c_fut = copy_half(&mut up_r, &mut client_w, buf_len, &u2c_bytes, &progress_seq);

    let mut c2u_fut = pin!(c2u_fut);
    let mut u2c_fut = pin!(u2c_fut);
    let mut idle_sleep = pin!(tokio::time::sleep(config.idle_timeout));
    let mut half_close_sleep = pin!(tokio::time::sleep(config.half_close_timeout));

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
                        .reset(Instant::now() + config.half_close_timeout);
                }
            }
        }

        if u2c_done.is_none() {
            if let Poll::Ready(res) = u2c_fut.as_mut().poll(cx) {
                u2c_done = Some(res);
                if res.is_ok() && c2u_done.is_none() {
                    half_close_sleep
                        .as_mut()
                        .reset(Instant::now() + config.half_close_timeout);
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
            let _ = writer.shutdown().await;
            return Ok(());
        }
        if writer.write_all(&buf[..n]).await.is_err() {
            return Err(());
        }
        counter.fetch_add(n as u64, Ordering::Release);
        progress_seq.fetch_add(1, Ordering::Relaxed);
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
}
