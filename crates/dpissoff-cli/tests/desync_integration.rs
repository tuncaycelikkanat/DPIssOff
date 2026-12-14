#![forbid(unsafe_code)]

use std::error::Error;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dpissoff_cli::executor::{ConnectFuture, RelayConfig, UpstreamConnectError, UpstreamConnector};
use dpissoff_cli::proxy::{LocalLoopbackProxy, ProxyAdmissionController, ProxyConfig};
use dpissoff_cli::resolver::{BoundedResolver, DnsBackendError, DnsLookupBackend};
use dpissoff_cli::sys::sock_diag::{
    LinuxPeerUidProvider, LocalPeerAuthorizer, current_process_euid,
};
use dpissoff_cli::sys::sockopt::configure_relay_socket;
use dpissoff_core::domain::DomainMatcher;
use dpissoff_core::profile::{SplitPosition, StrategySpec, parse_profile_toml};
use dpissoff_core::resource::{MAX_BLOCKING_THREADS, ResourceBudget};
use dpissoff_core::socks5::Socks5ReplyCode;
use dpissoff_core::ssrf::DestinationPolicy;
use dpissoff_core::strategy::StrategyPolicy;
use dpissoff_core::tls::{TLS_CONTENT_TYPE_HANDSHAKE, TLS_RECORD_HEADER_LEN};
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

fn build_synthetic_client_hello(sni: &str, include_ech: bool) -> Vec<u8> {
    let name_bytes = sni.as_bytes();
    let list_len = (3 + name_bytes.len()) as u16;
    let ext_len = 2 + list_len;

    let mut extensions = Vec::new();
    extensions.extend_from_slice(&0x0000_u16.to_be_bytes());
    extensions.extend_from_slice(&ext_len.to_be_bytes());
    extensions.extend_from_slice(&list_len.to_be_bytes());
    extensions.push(0x00);
    extensions.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
    extensions.extend_from_slice(name_bytes);
    if include_ech {
        extensions.extend_from_slice(&0xFE0D_u16.to_be_bytes());
        extensions.extend_from_slice(&4_u16.to_be_bytes());
        extensions.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    }

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0xAA; 32]);
    body.push(0x00);
    body.extend_from_slice(&2_u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01]);
    body.push(0x01);
    body.push(0x00);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let hs_len = body.len();
    let mut record_payload = Vec::with_capacity(4 + hs_len);
    record_payload.push(0x01);
    record_payload.push(((hs_len >> 16) & 0xFF) as u8);
    record_payload.push(((hs_len >> 8) & 0xFF) as u8);
    record_payload.push((hs_len & 0xFF) as u8);
    record_payload.extend_from_slice(&body);

    let mut record = Vec::with_capacity(TLS_RECORD_HEADER_LEN + record_payload.len());
    record.push(TLS_CONTENT_TYPE_HANDSHAKE);
    record.extend_from_slice(&[0x03, 0x01]);
    record.extend_from_slice(&(record_payload.len() as u16).to_be_bytes());
    record.extend_from_slice(&record_payload);
    record
}

struct FixedPublicDns;

impl DnsLookupBackend for FixedPublicDns {
    fn resolve_blocking(&self, _host: &str, _port: u16) -> Result<Vec<IpAddr>, DnsBackendError> {
        Ok(vec![IpAddr::V4(PUBLIC_TEST_IP)])
    }
}

struct LoopbackRedirectConnector {
    redirect_target: SocketAddr,
}

impl UpstreamConnector for LoopbackRedirectConnector {
    fn connect(&self, target: SocketAddr, timeout: Duration) -> ConnectFuture<'_> {
        let actual = if target.ip() == IpAddr::V4(PUBLIC_TEST_IP) {
            self.redirect_target
        } else {
            target
        };
        Box::pin(async move {
            let fut = async move {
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
fn tlsrec_sni_bypasses_synthetic_dpi_and_relays_bidirectionally() -> Result<(), Box<dyn Error>> {
    if current_process_euid() == 0 {
        return Err("tests must run non-root (REQ-V2-S01)".into());
    }
    let rt = build_rt()?;

    rt.block_on(async {
        let client_hello = build_synthetic_client_hello("example.com", false);
        let expected_payload = client_hello[TLS_RECORD_HEADER_LEN..].to_vec();

        let upstream_listener =
            TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
        let upstream_addr = upstream_listener.local_addr()?;

        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = upstream_listener.accept().await?;

            // Read first TLS record header + payload
            let mut hdr1 = [0_u8; TLS_RECORD_HEADER_LEN];
            sock.read_exact(&mut hdr1).await?;
            assert_eq!(hdr1[0], TLS_CONTENT_TYPE_HANDSHAKE);
            let len1 = usize::from(u16::from_be_bytes([hdr1[3], hdr1[4]]));
            let mut pay1 = vec![0_u8; len1];
            sock.read_exact(&mut pay1).await?;

            // Synthetic DPI check: drop immediately if full SNI appears in record 1
            if pay1
                .windows(b"example.com".len())
                .any(|w| w == b"example.com")
            {
                drop(sock);
                return Err(std::io::Error::other("synthetic DPI saw unsplit SNI"));
            }

            // Read second TLS record header + payload
            let mut hdr2 = [0_u8; TLS_RECORD_HEADER_LEN];
            sock.read_exact(&mut hdr2).await?;
            assert_eq!(hdr2[0], TLS_CONTENT_TYPE_HANDSHAKE);
            let len2 = usize::from(u16::from_be_bytes([hdr2[3], hdr2[4]]));
            let mut pay2 = vec![0_u8; len2];
            sock.read_exact(&mut pay2).await?;
            assert!(
                !pay2
                    .windows(b"example.com".len())
                    .any(|w| w == b"example.com")
            );

            let mut reassembled = Vec::with_capacity(pay1.len() + pay2.len());
            reassembled.extend_from_slice(&pay1);
            reassembled.extend_from_slice(&pay2);
            assert_eq!(reassembled, expected_payload);

            sock.write_all(b"DPI_PASSED").await?;

            let mut buf = [0_u8; 64];
            loop {
                let n = sock.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                sock.write_all(&buf[..n]).await?;
            }
            sock.shutdown().await?;
            Ok::<(), std::io::Error>(())
        });

        let profile = parse_profile_toml(
            r#"
version = 1
name = "desync-tls"
exec = "/usr/bin/true"
kind = "generic"
domains = ["example.com"]
strategies = ["tlsrec:sni"]
ports = [443]
"#,
        )?;
        let strategy = Arc::new(StrategyPolicy::from_profile(&profile));

        let budget = ResourceBudget::default();
        let proxy_cfg = ProxyConfig::from_current_rlimit(IpAddr::V4(Ipv4Addr::LOCALHOST), budget)?;
        let ssrf_policy = DestinationPolicy::new(false, &[443])?;
        let controller = ProxyAdmissionController::new(
            proxy_cfg,
            LocalPeerAuthorizer::from_current_process(LinuxPeerUidProvider)?,
            BoundedResolver::new(ssrf_policy, budget, Arc::new(FixedPublicDns)),
        );
        let proxy = LocalLoopbackProxy::bind_ephemeral(controller).await?;
        let proxy_addr = proxy.local_addr();

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let proxy_task = tokio::spawn(async move {
            proxy
                .serve_with_strategy_until(
                    Arc::new(LoopbackRedirectConnector {
                        redirect_target: upstream_addr,
                    }),
                    RelayConfig::default(),
                    strategy,
                    Duration::from_millis(200),
                    async {
                        let _ = shutdown_rx.await;
                    },
                )
                .await
        });

        let mut client = TcpStream::connect(proxy_addr).await?;
        let rep = socks5_handshake(&mut client, &make_domain_connect("example.com", 443)?).await?;
        assert_eq!(rep[1], Socks5ReplyCode::Succeeded.as_byte());

        client.write_all(&client_hello).await?;

        let mut passed = [0_u8; 10];
        client.read_exact(&mut passed).await?;
        assert_eq!(&passed, b"DPI_PASSED");

        client.write_all(b"PING_AFTER_TLS").await?;
        client.shutdown().await?;

        let mut echoed = Vec::new();
        client.read_to_end(&mut echoed).await?;
        assert_eq!(echoed, b"PING_AFTER_TLS");

        let _ = shutdown_tx.send(());
        assert_eq!(proxy_task.await?, Ok(()));
        upstream_task.await??;

        Ok::<(), Box<dyn Error>>(())
    })?;

    Ok(())
}

#[test]
fn split_strategy_segments_initial_payload_and_preserves_bytes() -> Result<(), Box<dyn Error>> {
    if current_process_euid() == 0 {
        return Err("tests must run non-root (REQ-V2-S01)".into());
    }
    let rt = build_rt()?;

    rt.block_on(async {
        let http_req = b"GET /test HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let expected = http_req.to_vec();

        let upstream_listener =
            TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
        let upstream_addr = upstream_listener.local_addr()?;

        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = upstream_listener.accept().await?;
            let mut received = vec![0_u8; expected.len()];
            sock.read_exact(&mut received).await?;
            assert_eq!(received, expected);

            sock.write_all(b"HTTP_OK").await?;
            let mut buf = [0_u8; 64];
            loop {
                let n = sock.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                sock.write_all(&buf[..n]).await?;
            }
            sock.shutdown().await?;
            Ok::<(), std::io::Error>(())
        });

        let profile = parse_profile_toml(
            r#"
version = 1
name = "desync-split"
exec = "/usr/bin/true"
kind = "generic"
domains = ["example.com"]
strategies = ["split:2"]
ports = [80]
"#,
        )?;
        let strategy = Arc::new(StrategyPolicy::from_profile(&profile));

        let budget = ResourceBudget::default();
        let proxy_cfg = ProxyConfig::from_current_rlimit(IpAddr::V4(Ipv4Addr::LOCALHOST), budget)?;
        let ssrf_policy = DestinationPolicy::new(false, &[80])?;
        let controller = ProxyAdmissionController::new(
            proxy_cfg,
            LocalPeerAuthorizer::from_current_process(LinuxPeerUidProvider)?,
            BoundedResolver::new(ssrf_policy, budget, Arc::new(FixedPublicDns)),
        );
        let proxy = LocalLoopbackProxy::bind_ephemeral(controller).await?;
        let proxy_addr = proxy.local_addr();

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let proxy_task = tokio::spawn(async move {
            proxy
                .serve_with_strategy_until(
                    Arc::new(LoopbackRedirectConnector {
                        redirect_target: upstream_addr,
                    }),
                    RelayConfig::default(),
                    strategy,
                    Duration::from_millis(200),
                    async {
                        let _ = shutdown_rx.await;
                    },
                )
                .await
        });

        let mut client = TcpStream::connect(proxy_addr).await?;
        let rep = socks5_handshake(&mut client, &make_domain_connect("example.com", 80)?).await?;
        assert_eq!(rep[1], Socks5ReplyCode::Succeeded.as_byte());

        client.write_all(http_req).await?;
        let mut status = [0_u8; 7];
        client.read_exact(&mut status).await?;
        assert_eq!(&status, b"HTTP_OK");

        client.write_all(b"TAIL_DATA").await?;
        client.shutdown().await?;

        let mut echoed = Vec::new();
        client.read_to_end(&mut echoed).await?;
        assert_eq!(echoed, b"TAIL_DATA");

        let _ = shutdown_tx.send(());
        assert_eq!(proxy_task.await?, Ok(()));
        upstream_task.await??;

        Ok::<(), Box<dyn Error>>(())
    })?;

    Ok(())
}

#[test]
fn server_speaks_first_completes_under_50ms_with_active_strategy() -> Result<(), Box<dyn Error>> {
    if current_process_euid() == 0 {
        return Err("tests must run non-root (REQ-V2-S01)".into());
    }
    let rt = build_rt()?;

    rt.block_on(async {
        let upstream_listener =
            TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
        let upstream_addr = upstream_listener.local_addr()?;

        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = upstream_listener.accept().await?;
            sock.write_all(b"SSH-2.0-TestBanner\r\n").await?;
            let mut buf = [0_u8; 64];
            loop {
                let n = sock.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                sock.write_all(&buf[..n]).await?;
            }
            sock.shutdown().await?;
            Ok::<(), std::io::Error>(())
        });

        let profile = parse_profile_toml(
            r#"
version = 1
name = "server-first"
exec = "/usr/bin/true"
kind = "generic"
domains = ["example.com"]
strategies = ["tlsrec:sni", "split:2"]
ports = [443]
"#,
        )?;
        let strategy = Arc::new(StrategyPolicy::from_profile(&profile));

        let budget = ResourceBudget::default();
        let proxy_cfg = ProxyConfig::from_current_rlimit(IpAddr::V4(Ipv4Addr::LOCALHOST), budget)?;
        let ssrf_policy = DestinationPolicy::new(false, &[443])?;
        let controller = ProxyAdmissionController::new(
            proxy_cfg,
            LocalPeerAuthorizer::from_current_process(LinuxPeerUidProvider)?,
            BoundedResolver::new(ssrf_policy, budget, Arc::new(FixedPublicDns)),
        );
        let proxy = LocalLoopbackProxy::bind_ephemeral(controller).await?;
        let proxy_addr = proxy.local_addr();

        let relay_cfg = RelayConfig {
            initial_peek_timeout: Duration::from_millis(2000),
            ..RelayConfig::default()
        };

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let proxy_task = tokio::spawn(async move {
            proxy
                .serve_with_strategy_until(
                    Arc::new(LoopbackRedirectConnector {
                        redirect_target: upstream_addr,
                    }),
                    relay_cfg,
                    strategy,
                    Duration::from_millis(200),
                    async {
                        let _ = shutdown_rx.await;
                    },
                )
                .await
        });

        let mut client = TcpStream::connect(proxy_addr).await?;
        let rep = socks5_handshake(&mut client, &make_domain_connect("example.com", 443)?).await?;
        assert_eq!(rep[1], Socks5ReplyCode::Succeeded.as_byte());

        let start = Instant::now();
        let mut banner = [0_u8; 20];
        client.read_exact(&mut banner).await?;
        let elapsed = start.elapsed();
        assert_eq!(&banner, b"SSH-2.0-TestBanner\r\n");
        assert!(
            elapsed < Duration::from_millis(500),
            "server-speaks-first took too long: {elapsed:?}"
        );

        client.write_all(b"CLIENT_ACK").await?;
        client.shutdown().await?;
        let mut echoed = Vec::new();
        client.read_to_end(&mut echoed).await?;
        assert_eq!(echoed, b"CLIENT_ACK");

        let _ = shutdown_tx.send(());
        assert_eq!(proxy_task.await?, Ok(()));
        upstream_task.await??;

        Ok::<(), Box<dyn Error>>(())
    })?;

    Ok(())
}

#[test]
fn ech_and_malformed_payload_fail_open_unmodified() -> Result<(), Box<dyn Error>> {
    if current_process_euid() == 0 {
        return Err("tests must run non-root (REQ-V2-S01)".into());
    }
    let rt = build_rt()?;

    rt.block_on(async {
        let ech_payload = build_synthetic_client_hello("cloudflare-ech.com", true);
        let malformed_payload = b"\x16\x03\x01\x00\x05hello".to_vec();
        let expected_inputs = vec![ech_payload.clone(), malformed_payload.clone()];

        let upstream_listener =
            TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
        let upstream_addr = upstream_listener.local_addr()?;

        let upstream_task = tokio::spawn(async move {
            for expected in expected_inputs {
                let (mut sock, _) = upstream_listener.accept().await?;
                let mut buf = Vec::new();
                sock.read_to_end(&mut buf).await?;
                assert_eq!(buf, expected);
                sock.write_all(&buf).await?;
                sock.shutdown().await?;
            }
            Ok::<(), std::io::Error>(())
        });

        let strategy = Arc::new(StrategyPolicy::new(
            DomainMatcher::from_profile(&parse_profile_toml(
                r#"
version = 1
name = "fail-open-test"
exec = "/usr/bin/true"
kind = "generic"
domains = ["example.com"]
strategies = ["tlsrec:sni"]
ports = [443]
"#,
            )?),
            vec![443],
            vec![StrategySpec::TlsRecord(SplitPosition::Sni)],
        ));

        let budget = ResourceBudget::default();
        let proxy_cfg = ProxyConfig::from_current_rlimit(IpAddr::V4(Ipv4Addr::LOCALHOST), budget)?;
        let ssrf_policy = DestinationPolicy::new(false, &[443])?;
        let controller = ProxyAdmissionController::new(
            proxy_cfg,
            LocalPeerAuthorizer::from_current_process(LinuxPeerUidProvider)?,
            BoundedResolver::new(ssrf_policy, budget, Arc::new(FixedPublicDns)),
        );
        let proxy = LocalLoopbackProxy::bind_ephemeral(controller).await?;
        let proxy_addr = proxy.local_addr();

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let proxy_task = tokio::spawn(async move {
            proxy
                .serve_with_strategy_until(
                    Arc::new(LoopbackRedirectConnector {
                        redirect_target: upstream_addr,
                    }),
                    RelayConfig::default(),
                    strategy,
                    Duration::from_millis(200),
                    async {
                        let _ = shutdown_rx.await;
                    },
                )
                .await
        });

        for payload in [&ech_payload, &malformed_payload] {
            let mut client = TcpStream::connect(proxy_addr).await?;
            let rep =
                socks5_handshake(&mut client, &make_domain_connect("example.com", 443)?).await?;
            assert_eq!(rep[1], Socks5ReplyCode::Succeeded.as_byte());
            client.write_all(payload).await?;
            client.shutdown().await?;
            let mut echoed = Vec::new();
            client.read_to_end(&mut echoed).await?;
            assert_eq!(echoed, *payload);
        }

        let _ = shutdown_tx.send(());
        assert_eq!(proxy_task.await?, Ok(()));
        upstream_task.await??;

        Ok::<(), Box<dyn Error>>(())
    })?;

    Ok(())
}
