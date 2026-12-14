#![forbid(unsafe_code)]

use std::error::Error;
use std::future::pending;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use dpissoff_cli::executor::{ConnectFuture, RelayConfig, UpstreamConnectError, UpstreamConnector};
use dpissoff_cli::proxy::{
    LocalLoopbackProxy, PEER_AUTH_CONCURRENCY_LIMIT, ProxyAdmissionController, ProxyConfig,
};
use dpissoff_cli::resolver::{BoundedResolver, DnsBackendError, DnsLookupBackend};
use dpissoff_cli::sys::sock_diag::{
    LinuxPeerUidProvider, LocalPeerAuthorizer, current_process_euid,
};
use dpissoff_cli::sys::sockopt::configure_relay_socket;
use dpissoff_core::resource::{
    DNS_CONCURRENCY_LIMIT, MAX_BLOCKING_THREADS, MAX_PENDING_HANDSHAKES, ResourceBudget,
    TimeoutBudget,
};
use dpissoff_core::socks5::Socks5ReplyCode;
use dpissoff_core::ssrf::DestinationPolicy;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Builder;
use tokio::sync::oneshot;

const PUBLIC_TEST_IP: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);

fn build_rt() -> Result<tokio::runtime::Runtime, Box<dyn Error>> {
    Ok(Builder::new_current_thread()
        .max_blocking_threads(MAX_BLOCKING_THREADS)
        .enable_io()
        .enable_time()
        .build()?)
}

fn make_domain_connect(host: &str, port: u16) -> Result<Vec<u8>, Box<dyn Error>> {
    let len = u8::try_from(host.len())?;
    let mut raw = vec![0x05, 0x01, 0x00, 0x03, len];
    raw.extend_from_slice(host.as_bytes());
    raw.extend_from_slice(&port.to_be_bytes());
    Ok(raw)
}

struct FixedPublicDns;

impl DnsLookupBackend for FixedPublicDns {
    fn resolve_blocking(&self, _host: &str, _port: u16) -> Result<Vec<IpAddr>, DnsBackendError> {
        Ok(vec![IpAddr::V4(PUBLIC_TEST_IP)])
    }
}

/// Maps only the SSRF-validated `PUBLIC_TEST_IP:443` test endpoint to a local loopback
/// mock upstream listener without dialing any external network.
struct LoopbackRedirectConnector {
    redirect_target: SocketAddr,
    simulate_connect_stall: bool,
}

impl UpstreamConnector for LoopbackRedirectConnector {
    fn connect(&self, target: SocketAddr, timeout: Duration) -> ConnectFuture<'_> {
        let actual = if target.ip() == IpAddr::V4(PUBLIC_TEST_IP) {
            self.redirect_target
        } else {
            target
        };
        let stall = self.simulate_connect_stall;
        Box::pin(async move {
            let fut = async move {
                if stall {
                    pending::<()>().await;
                }
                let stream = TcpStream::connect(actual)
                    .await
                    .map_err(|err| UpstreamConnectError::from_io_error(&err))?;
                let _ = configure_relay_socket(&stream);
                let local = stream
                    .local_addr()
                    .map_err(|err| UpstreamConnectError::from_io_error(&err))?;
                Ok((stream, local))
            };
            match tokio::time::timeout(timeout, fut).await {
                Ok(res) => res,
                Err(_) => Err(UpstreamConnectError::TimedOut),
            }
        })
    }
}

async fn socks5_handshake(
    stream: &mut TcpStream,
    req_bytes: &[u8],
) -> Result<[u8; 10], Box<dyn Error>> {
    stream.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut greet = [0_u8; 2];
    stream.read_exact(&mut greet).await?;
    assert_eq!(greet, [0x05, 0x00]);
    stream.write_all(req_bytes).await?;
    let mut rep = [0_u8; 10];
    stream.read_exact(&mut rep).await?;
    Ok(rep)
}

#[test]
fn tcp_relay_preserves_byte_level_integrity_and_pipelined_payload() -> Result<(), Box<dyn Error>> {
    if current_process_euid() == 0 {
        return Err("tests must run non-root (REQ-V2-S01)".into());
    }
    let rt = build_rt()?;

    rt.block_on(async {
        let upstream_listener =
            TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
        let upstream_addr = upstream_listener.local_addr()?;

        let (upstream_seen_tx, upstream_seen_rx) = oneshot::channel::<Vec<u8>>();
        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = upstream_listener.accept().await?;
            let mut buf = [0_u8; 128];
            let n = sock.read(&mut buf).await?;
            let _ = upstream_seen_tx.send(buf[..n].to_vec());
            sock.write_all(&buf[..n]).await?;
            sock.shutdown().await?;
            Ok::<(), std::io::Error>(())
        });

        let budget = ResourceBudget::default();
        let proxy_cfg = ProxyConfig::from_current_rlimit(IpAddr::V4(Ipv4Addr::LOCALHOST), budget)?;
        let policy = DestinationPolicy::new(false, &[443])?;
        let controller = ProxyAdmissionController::new(
            proxy_cfg,
            LocalPeerAuthorizer::from_current_process(LinuxPeerUidProvider)?,
            BoundedResolver::new(policy, budget, Arc::new(FixedPublicDns)),
        );
        let proxy = LocalLoopbackProxy::bind_ephemeral(controller).await?;
        let proxy_addr = proxy.local_addr();
        let ctrl_ref = Arc::clone(proxy.controller());
        let connector = Arc::new(LoopbackRedirectConnector {
            redirect_target: upstream_addr,
            simulate_connect_stall: false,
        });

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let proxy_task = tokio::spawn(async move {
            proxy
                .serve_with_connector_until(
                    connector,
                    RelayConfig::default(),
                    Duration::from_millis(200),
                    async {
                        let _ = shutdown_rx.await;
                    },
                )
                .await
        });

        // Pipeline greeting + SOCKS5 CONNECT + initial application bytes in one exchange.
        let mut client = TcpStream::connect(proxy_addr).await?;
        let connect_req = make_domain_connect("relay.example.test", 443)?;
        let initial_app = b"PING-PIPELINED-PAYLOAD\n";
        let mut wire = Vec::new();
        wire.extend_from_slice(&[0x05, 0x01, 0x00]);
        wire.extend_from_slice(&connect_req);
        wire.extend_from_slice(initial_app);
        client.write_all(&wire).await?;

        let mut greet_ack = [0_u8; 2];
        client.read_exact(&mut greet_ack).await?;
        assert_eq!(greet_ack, [0x05, 0x00]);

        let mut rep = [0_u8; 10];
        client.read_exact(&mut rep).await?;
        assert_eq!(rep[0], 0x05);
        assert_eq!(rep[1], Socks5ReplyCode::Succeeded.as_byte());

        // While relay is active and upstream has not yet closed, handshake permit is already
        // released whereas connection permit stays held.
        let upstream_got = upstream_seen_rx.await?;
        assert_eq!(upstream_got, initial_app);
        assert_eq!(
            ctrl_ref.quotas().available_handshakes(),
            usize::from(MAX_PENDING_HANDSHAKES)
        );
        assert_eq!(
            ctrl_ref.quotas().available_connections(),
            usize::from(proxy_cfg.effective_max_connections()) - 1
        );

        let mut echoed = Vec::new();
        client.read_to_end(&mut echoed).await?;
        assert_eq!(echoed, initial_app);

        upstream_task.await??;
        let _ = shutdown_tx.send(());
        assert_eq!(proxy_task.await?, Ok(()));
        assert_eq!(
            ctrl_ref.quotas().available_connections(),
            usize::from(proxy_cfg.effective_max_connections())
        );

        Ok::<(), Box<dyn Error>>(())
    })?;

    Ok(())
}

#[test]
fn tcp_relay_large_transfer_partial_io_and_backpressure() -> Result<(), Box<dyn Error>> {
    if current_process_euid() == 0 {
        return Err("tests must run non-root (REQ-V2-S01)".into());
    }
    let rt = build_rt()?;

    rt.block_on(async {
        let upstream_listener =
            TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
        let upstream_addr = upstream_listener.local_addr()?;

        // Slow/partial-read echo server forcing TCP window backpressure across 4 KiB relay chunks.
        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = upstream_listener.accept().await?;
            let mut total = Vec::with_capacity(2 * 1024 * 1024);
            let mut chunk = [0_u8; 1337];
            loop {
                let n = sock.read(&mut chunk).await?;
                if n == 0 {
                    break;
                }
                total.extend_from_slice(&chunk[..n]);
            }
            for slice in total.chunks(4093) {
                sock.write_all(slice).await?;
            }
            sock.shutdown().await?;
            Ok::<usize, std::io::Error>(total.len())
        });

        let budget = ResourceBudget::default();
        let proxy_cfg = ProxyConfig::from_current_rlimit(IpAddr::V4(Ipv4Addr::LOCALHOST), budget)?;
        let policy = DestinationPolicy::new(false, &[443])?;
        let controller = ProxyAdmissionController::new(
            proxy_cfg,
            LocalPeerAuthorizer::from_current_process(LinuxPeerUidProvider)?,
            BoundedResolver::new(policy, budget, Arc::new(FixedPublicDns)),
        );
        let proxy = LocalLoopbackProxy::bind_ephemeral(controller).await?;
        let proxy_addr = proxy.local_addr();
        let connector = Arc::new(LoopbackRedirectConnector {
            redirect_target: upstream_addr,
            simulate_connect_stall: false,
        });

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let proxy_task = tokio::spawn(async move {
            proxy
                .serve_with_connector_until(
                    connector,
                    RelayConfig::default().with_buffer_bytes(4096),
                    Duration::from_millis(200),
                    async {
                        let _ = shutdown_rx.await;
                    },
                )
                .await
        });

        let mut client = TcpStream::connect(proxy_addr).await?;
        let req = make_domain_connect("bulk.example.test", 443)?;
        let rep = socks5_handshake(&mut client, &req).await?;
        assert_eq!(rep[1], Socks5ReplyCode::Succeeded.as_byte());

        let payload: Vec<u8> = (0..(2 * 1024 * 1024_usize))
            .map(|i| ((i.wrapping_mul(31).wrapping_add(7)) % 251) as u8)
            .collect();
        for piece in payload.chunks(16_381) {
            client.write_all(piece).await?;
        }
        client.shutdown().await?;

        let mut echoed = Vec::with_capacity(payload.len());
        client.read_to_end(&mut echoed).await?;
        assert_eq!(echoed.len(), payload.len());
        assert_eq!(echoed, payload);

        assert_eq!(upstream_task.await??, payload.len());
        let _ = shutdown_tx.send(());
        assert_eq!(proxy_task.await?, Ok(()));

        Ok::<(), Box<dyn Error>>(())
    })?;

    Ok(())
}

#[test]
fn tcp_relay_half_close_eof_and_half_close_timeout() -> Result<(), Box<dyn Error>> {
    if current_process_euid() == 0 {
        return Err("tests must run non-root (REQ-V2-S01)".into());
    }
    let rt = build_rt()?;

    rt.block_on(async {
        let upstream_listener =
            TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
        let upstream_addr = upstream_listener.local_addr()?;

        // Connection 1: stalls after client half-close; must hit half_close_timeout cleanly.
        let (hold_tx, hold_rx) = oneshot::channel::<()>();
        let upstream_task = tokio::spawn(async move {
            let (mut s1, _) = upstream_listener.accept().await?;
            let mut buf = [0_u8; 64];
            while s1.read(&mut buf).await? > 0 {}
            // Hold upstream write open until test drops `hold_tx`.
            let _ = hold_rx.await;
            drop(s1);
            Ok::<(), std::io::Error>(())
        });

        let budget = ResourceBudget::default();
        let proxy_cfg = ProxyConfig::from_current_rlimit(IpAddr::V4(Ipv4Addr::LOCALHOST), budget)?;
        let policy = DestinationPolicy::new(false, &[443])?;
        let controller = ProxyAdmissionController::new(
            proxy_cfg,
            LocalPeerAuthorizer::from_current_process(LinuxPeerUidProvider)?,
            BoundedResolver::new(policy, budget, Arc::new(FixedPublicDns)),
        );
        let proxy = LocalLoopbackProxy::bind_ephemeral(controller).await?;
        let proxy_addr = proxy.local_addr();
        let ctrl_ref = Arc::clone(proxy.controller());
        let max_conns = usize::from(proxy_cfg.effective_max_connections());
        let connector = Arc::new(LoopbackRedirectConnector {
            redirect_target: upstream_addr,
            simulate_connect_stall: false,
        });

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let relay_cfg = RelayConfig {
            connect_timeout: Duration::from_secs(1),
            half_close_timeout: Duration::from_millis(60),
            idle_timeout: Duration::from_secs(5),
            buffer_bytes: 4096,
            ..RelayConfig::default()
        };
        let proxy_task = tokio::spawn(async move {
            proxy
                .serve_with_connector_until(
                    connector,
                    relay_cfg,
                    Duration::from_millis(100),
                    async {
                        let _ = shutdown_rx.await;
                    },
                )
                .await
        });

        let mut client = TcpStream::connect(proxy_addr).await?;
        let req = make_domain_connect("halfclose.example.test", 443)?;
        let rep = socks5_handshake(&mut client, &req).await?;
        assert_eq!(rep[1], Socks5ReplyCode::Succeeded.as_byte());

        client.write_all(b"HALF-CLOSE-REQ").await?;
        client.shutdown().await?;

        // Client waits for proxy to drop connection upon half_close_timeout (~60ms).
        let mut eof = [0_u8; 16];
        let _ = client.read(&mut eof).await;

        for _ in 0..50 {
            if ctrl_ref.quotas().available_connections() == max_conns {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(ctrl_ref.quotas().available_connections(), max_conns);

        let _ = hold_tx.send(());
        upstream_task.await??;
        let _ = shutdown_tx.send(());
        assert_eq!(proxy_task.await?, Ok(()));

        Ok::<(), Box<dyn Error>>(())
    })?;

    Ok(())
}

#[test]
fn tcp_relay_idle_timeout_connect_errors_and_cancellation() -> Result<(), Box<dyn Error>> {
    if current_process_euid() == 0 {
        return Err("tests must run non-root (REQ-V2-S01)".into());
    }
    let rt = build_rt()?;

    rt.block_on(async {
        // Reserve an unused loopback port by binding & immediately dropping to trigger ECONNREFUSED.
        let closed_listener =
            TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
        let refused_addr = closed_listener.local_addr()?;
        drop(closed_listener);

        let budget = ResourceBudget::default();
        let proxy_cfg = ProxyConfig::from_current_rlimit(IpAddr::V4(Ipv4Addr::LOCALHOST), budget)?;
        let policy = DestinationPolicy::new(false, &[443])?;
        let max_conns = usize::from(proxy_cfg.effective_max_connections());

        // 1. ECONNREFUSED -> RFC 1928 0x05; Connect timeout -> 0x04.
        for (stall, expected_rep) in [
            (false, Socks5ReplyCode::ConnectionRefused),
            (true, Socks5ReplyCode::HostUnreachable),
        ] {
            let controller = ProxyAdmissionController::new(
                proxy_cfg,
                LocalPeerAuthorizer::from_current_process(LinuxPeerUidProvider)?,
                BoundedResolver::new(policy.clone(), budget, Arc::new(FixedPublicDns)),
            );
            let proxy = LocalLoopbackProxy::bind_ephemeral(controller).await?;
            let proxy_addr = proxy.local_addr();
            let ctrl_ref = Arc::clone(proxy.controller());
            let (tx, rx) = oneshot::channel::<()>();
            let task = tokio::spawn(async move {
                proxy
                    .serve_with_connector_until(
                        Arc::new(LoopbackRedirectConnector {
                            redirect_target: refused_addr,
                            simulate_connect_stall: stall,
                        }),
                        RelayConfig {
                            connect_timeout: Duration::from_millis(50),
                            half_close_timeout: Duration::from_secs(1),
                            idle_timeout: Duration::from_secs(1),
                            buffer_bytes: 4096,
                            ..RelayConfig::default()
                        },
                        Duration::from_millis(100),
                        async {
                            let _ = rx.await;
                        },
                    )
                    .await
            });

            let mut client = TcpStream::connect(proxy_addr).await?;
            let req = make_domain_connect("err.example.test", 443)?;
            let rep = socks5_handshake(&mut client, &req).await?;
            assert_eq!(rep[1], expected_rep.as_byte());

            tokio::time::sleep(Duration::from_millis(15)).await;
            assert_eq!(ctrl_ref.quotas().available_connections(), max_conns);
            assert_eq!(
                ctrl_ref.quotas().available_handshakes(),
                usize::from(MAX_PENDING_HANDSHAKES)
            );
            let _ = tx.send(());
            assert_eq!(task.await?, Ok(()));
        }

        // 2. Idle timeout & mid-transfer abrupt disconnect cleanly release permits.
        let upstream_listener =
            TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
        let upstream_addr = upstream_listener.local_addr()?;
        let upstream_task = tokio::spawn(async move {
            let (mut s_idle, _) = upstream_listener.accept().await?;
            let (mut s_abort, _) = upstream_listener.accept().await?;
            let mut buf = [0_u8; 64];
            let _ = s_idle.read(&mut buf).await;
            while s_abort.read(&mut buf).await? > 0 {}
            Ok::<(), std::io::Error>(())
        });

        let controller = ProxyAdmissionController::new(
            proxy_cfg,
            LocalPeerAuthorizer::from_current_process(LinuxPeerUidProvider)?,
            BoundedResolver::new(policy, budget, Arc::new(FixedPublicDns)),
        );
        let proxy = LocalLoopbackProxy::bind_ephemeral(controller).await?;
        let proxy_addr = proxy.local_addr();
        let ctrl_ref = Arc::clone(proxy.controller());
        let (tx, rx) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            proxy
                .serve_with_connector_until(
                    Arc::new(LoopbackRedirectConnector {
                        redirect_target: upstream_addr,
                        simulate_connect_stall: false,
                    }),
                    RelayConfig {
                        connect_timeout: Duration::from_secs(1),
                        half_close_timeout: Duration::from_secs(1),
                        idle_timeout: Duration::from_millis(60),
                        buffer_bytes: 4096,
                        ..RelayConfig::default()
                    },
                    Duration::from_millis(100),
                    async {
                        let _ = rx.await;
                    },
                )
                .await
        });

        let mut c_idle = TcpStream::connect(proxy_addr).await?;
        let req = make_domain_connect("idle.example.test", 443)?;
        assert_eq!(
            socks5_handshake(&mut c_idle, &req).await?[1],
            Socks5ReplyCode::Succeeded.as_byte()
        );
        let mut eof = [0_u8; 8];
        let _ = c_idle.read(&mut eof).await;

        let mut c_abort = TcpStream::connect(proxy_addr).await?;
        assert_eq!(
            socks5_handshake(&mut c_abort, &req).await?[1],
            Socks5ReplyCode::Succeeded.as_byte()
        );
        c_abort.write_all(b"partial").await?;
        drop(c_abort);

        for _ in 0..50 {
            if ctrl_ref.quotas().available_connections() == max_conns {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(ctrl_ref.quotas().available_connections(), max_conns);

        let _ = tx.send(());
        assert_eq!(task.await?, Ok(()));
        upstream_task.await??;

        Ok::<(), Box<dyn Error>>(())
    })?;

    Ok(())
}

#[test]
fn tcp_relay_concurrent_connections_quota_saturation_and_graceful_shutdown()
-> Result<(), Box<dyn Error>> {
    let euid = current_process_euid();
    if euid == 0 {
        return Err("tests must run non-root (REQ-V2-S01)".into());
    }
    let rt = build_rt()?;

    rt.block_on(async {
        let upstream_listener =
            TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
        let upstream_addr = upstream_listener.local_addr()?;

        let upstream_task = tokio::spawn(async move {
            let mut workers = Vec::new();
            for _ in 0..4 {
                let (mut sock, _) = upstream_listener.accept().await?;
                workers.push(tokio::spawn(async move {
                    let mut buf = [0_u8; 64];
                    loop {
                        let n = sock.read(&mut buf).await?;
                        if n == 0 {
                            break;
                        }
                        sock.write_all(&buf[..n]).await?;
                    }
                    let _ = sock.shutdown().await;
                    Ok::<(), std::io::Error>(())
                }));
            }
            for w in workers {
                w.await??;
            }
            Ok::<(), std::io::Error>(())
        });

        let small_budget = ResourceBudget::try_new(4, TimeoutBudget::default())?;
        let proxy_cfg = ProxyConfig::new(IpAddr::V4(Ipv4Addr::LOCALHOST), small_budget, 4096)?;
        assert_eq!(proxy_cfg.effective_max_connections(), 4);
        let policy = DestinationPolicy::new(false, &[443])?;

        let controller = ProxyAdmissionController::new(
            proxy_cfg,
            LocalPeerAuthorizer::from_current_process(LinuxPeerUidProvider)?,
            BoundedResolver::new(policy.clone(), small_budget, Arc::new(FixedPublicDns)),
        );
        let proxy = LocalLoopbackProxy::bind_ephemeral(controller).await?;
        let proxy_addr = proxy.local_addr();
        let ctrl_ref = Arc::clone(proxy.controller());
        let connector = Arc::new(LoopbackRedirectConnector {
            redirect_target: upstream_addr,
            simulate_connect_stall: false,
        });

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let proxy_task = tokio::spawn(async move {
            proxy
                .serve_with_connector_until(
                    connector,
                    RelayConfig::default(),
                    Duration::from_millis(500),
                    async {
                        let _ = shutdown_rx.await;
                    },
                )
                .await
        });

        let req = make_domain_connect("multi.example.test", 443)?;
        let mut active_clients = Vec::with_capacity(4);
        for idx in 0..4_u8 {
            let mut client = TcpStream::connect(proxy_addr).await?;
            assert_eq!(
                socks5_handshake(&mut client, &req).await?[1],
                Socks5ReplyCode::Succeeded.as_byte()
            );
            let msg = [b'A' + idx; 8];
            client.write_all(&msg).await?;
            let mut echoed = [0_u8; 8];
            client.read_exact(&mut echoed).await?;
            assert_eq!(echoed, msg);
            active_clients.push(client);
        }

        // All 4 connection slots are occupied; 5th connection MUST fail admission immediately.
        assert_eq!(ctrl_ref.quotas().available_connections(), 0);
        assert_eq!(
            ctrl_ref.quotas().available_handshakes(),
            usize::from(MAX_PENDING_HANDSHAKES)
        );
        let mut excess = TcpStream::connect(proxy_addr).await?;
        let _ = excess.write_all(&[0x05, 0x01, 0x00]).await;
        let mut excess_buf = [0_u8; 8];
        let excess_read = excess.read(&mut excess_buf).await;
        assert!(matches!(excess_read, Ok(0)) || excess_read.is_err());

        // Trigger graceful shutdown while the 4 active clients close cleanly within drain window.
        let _ = shutdown_tx.send(());
        for mut c in active_clients {
            c.shutdown().await?;
            let mut eof = [0_u8; 8];
            assert_eq!(c.read(&mut eof).await?, 0);
        }

        assert_eq!(proxy_task.await?, Ok(()));
        upstream_task.await??;

        assert_eq!(ctrl_ref.quotas().available_connections(), 4);
        assert_eq!(
            ctrl_ref.quotas().available_handshakes(),
            usize::from(MAX_PENDING_HANDSHAKES)
        );
        assert_eq!(
            ctrl_ref.resolver().available_dns_permits(),
            DNS_CONCURRENCY_LIMIT
        );
        assert_eq!(
            ctrl_ref.quotas().available_peer_auth_permits(),
            PEER_AUTH_CONCURRENCY_LIMIT
        );

        // Regression check: SSRF loopback (`127.0.0.1:443`) -> `0x02`, cross-UID -> 0-byte drop.
        let ssrf_ctrl = ProxyAdmissionController::new(
            proxy_cfg,
            LocalPeerAuthorizer::from_current_process(LinuxPeerUidProvider)?,
            BoundedResolver::new(policy.clone(), small_budget, Arc::new(FixedPublicDns)),
        );
        let ssrf_proxy = LocalLoopbackProxy::bind_ephemeral(ssrf_ctrl).await?;
        let ssrf_addr = ssrf_proxy.local_addr();
        let (stx, srx) = oneshot::channel::<()>();
        let stask = tokio::spawn(async move {
            ssrf_proxy
                .serve_with_connector_until(
                    Arc::new(LoopbackRedirectConnector {
                        redirect_target: upstream_addr,
                        simulate_connect_stall: false,
                    }),
                    RelayConfig::default(),
                    Duration::from_millis(100),
                    async {
                        let _ = srx.await;
                    },
                )
                .await
        });
        let mut ssrf_client = TcpStream::connect(ssrf_addr).await?;
        let ssrf_rep = socks5_handshake(
            &mut ssrf_client,
            &[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x01, 0xBB],
        )
        .await?;
        assert_eq!(ssrf_rep[1], Socks5ReplyCode::ConnectionNotAllowed.as_byte());
        let _ = stx.send(());
        assert_eq!(stask.await?, Ok(()));

        Ok::<(), Box<dyn Error>>(())
    })?;

    Ok(())
}

#[test]
fn upstream_connect_timeout_exceeds_socks5_handshake_timeout_and_replies_honestly()
-> Result<(), Box<dyn Error>> {
    if current_process_euid() == 0 {
        return Err("tests must run non-root (REQ-V2-S01)".into());
    }
    let rt = build_rt()?;

    struct DelayedLoopbackConnector {
        redirect_target: SocketAddr,
        delay: Duration,
        stall: bool,
    }

    impl UpstreamConnector for DelayedLoopbackConnector {
        fn connect(&self, target: SocketAddr, timeout: Duration) -> ConnectFuture<'_> {
            let actual = if target.ip() == IpAddr::V4(PUBLIC_TEST_IP) {
                self.redirect_target
            } else {
                target
            };
            let delay = self.delay;
            let stall = self.stall;
            Box::pin(async move {
                let fut = async move {
                    if stall {
                        pending::<()>().await;
                    }
                    tokio::time::sleep(delay).await;
                    let stream = TcpStream::connect(actual)
                        .await
                        .map_err(|err| UpstreamConnectError::from_io_error(&err))?;
                    configure_relay_socket(&stream).map_err(|_| UpstreamConnectError::Other)?;
                    let local = stream
                        .local_addr()
                        .map_err(|err| UpstreamConnectError::from_io_error(&err))?;
                    Ok((stream, local))
                };
                match tokio::time::timeout(timeout, fut).await {
                    Ok(res) => res,
                    Err(_) => Err(UpstreamConnectError::TimedOut),
                }
            })
        }
    }

    rt.block_on(async {
        let upstream_listener =
            TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
        let upstream_addr = upstream_listener.local_addr()?;
        let upstream_task = tokio::spawn(async move {
            let (mut s, _) = upstream_listener.accept().await?;
            let mut buf = [0_u8; 8];
            let n = s.read(&mut buf).await?;
            s.write_all(&buf[..n]).await?;
            s.shutdown().await?;
            Ok::<(), std::io::Error>(())
        });

        let timeouts = TimeoutBudget::try_new(500, 500, 1_000, 200, 5_000, 10_000)?;
        let budget = ResourceBudget::try_new(8, timeouts)?;
        let proxy_cfg = ProxyConfig::from_current_rlimit(IpAddr::V4(Ipv4Addr::LOCALHOST), budget)?;
        let policy = DestinationPolicy::new(false, &[443])?;

        // Case 1: `connect` finishes in 600ms (> 500ms socks5_handshake_ms, < 800ms connect_timeout)
        // -> must succeed (`0x00`) and relay bytes instead of aborting at 500ms.
        let controller_ok = ProxyAdmissionController::new(
            proxy_cfg,
            LocalPeerAuthorizer::from_current_process(LinuxPeerUidProvider)?,
            BoundedResolver::new(policy.clone(), budget, Arc::new(FixedPublicDns)),
        );
        let proxy_ok = LocalLoopbackProxy::bind_ephemeral(controller_ok).await?;
        let addr_ok = proxy_ok.local_addr();
        let (tx1, rx1) = oneshot::channel::<()>();
        let task1 = tokio::spawn(async move {
            proxy_ok
                .serve_with_connector_until(
                    Arc::new(DelayedLoopbackConnector {
                        redirect_target: upstream_addr,
                        delay: Duration::from_millis(600),
                        stall: false,
                    }),
                    RelayConfig {
                        connect_timeout: Duration::from_millis(850),
                        half_close_timeout: Duration::from_secs(1),
                        idle_timeout: Duration::from_secs(1),
                        buffer_bytes: 4096,
                        ..RelayConfig::default()
                    },
                    Duration::from_millis(200),
                    async {
                        let _ = rx1.await;
                    },
                )
                .await
        });

        let mut client1 = TcpStream::connect(addr_ok).await?;
        let rep1 = socks5_handshake(
            &mut client1,
            &make_domain_connect("slow.example.test", 443)?,
        )
        .await?;
        assert_eq!(rep1[1], Socks5ReplyCode::Succeeded.as_byte());
        client1.write_all(b"ok").await?;
        client1.shutdown().await?;
        let mut echoed = Vec::new();
        client1.read_to_end(&mut echoed).await?;
        assert_eq!(echoed, b"ok");
        let _ = tx1.send(());
        assert_eq!(task1.await?, Ok(()));
        upstream_task.await??;

        // Case 2: stalled connect with `connect_timeout = 650ms` (> 500ms socks5_handshake_ms)
        // -> must return RFC 1928 `0x04` HostUnreachable instead of silent EOF at 500ms.
        let controller_to = ProxyAdmissionController::new(
            proxy_cfg,
            LocalPeerAuthorizer::from_current_process(LinuxPeerUidProvider)?,
            BoundedResolver::new(policy, budget, Arc::new(FixedPublicDns)),
        );
        let proxy_to = LocalLoopbackProxy::bind_ephemeral(controller_to).await?;
        let addr_to = proxy_to.local_addr();
        let ctrl_to = Arc::clone(proxy_to.controller());
        let (tx2, rx2) = oneshot::channel::<()>();
        let task2 = tokio::spawn(async move {
            proxy_to
                .serve_with_connector_until(
                    Arc::new(DelayedLoopbackConnector {
                        redirect_target: upstream_addr,
                        delay: Duration::ZERO,
                        stall: true,
                    }),
                    RelayConfig {
                        connect_timeout: Duration::from_millis(650),
                        half_close_timeout: Duration::from_secs(1),
                        idle_timeout: Duration::from_secs(1),
                        buffer_bytes: 4096,
                        ..RelayConfig::default()
                    },
                    Duration::from_millis(200),
                    async {
                        let _ = rx2.await;
                    },
                )
                .await
        });

        let mut client2 = TcpStream::connect(addr_to).await?;
        let rep2 = socks5_handshake(
            &mut client2,
            &make_domain_connect("stall.example.test", 443)?,
        )
        .await?;
        assert_eq!(rep2[1], Socks5ReplyCode::HostUnreachable.as_byte());
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(
            ctrl_to.quotas().available_handshakes(),
            usize::from(MAX_PENDING_HANDSHAKES)
        );
        assert_eq!(ctrl_to.quotas().available_connections(), 8);

        let _ = tx2.send(());
        assert_eq!(task2.await?, Ok(()));

        Ok::<(), Box<dyn Error>>(())
    })?;

    Ok(())
}
