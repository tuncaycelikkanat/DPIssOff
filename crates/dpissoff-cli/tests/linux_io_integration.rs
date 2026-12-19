#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::error::Error;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use dpissoff_cli::proxy::{LocalLoopbackProxy, ProxyAdmissionController, ProxyConfig};
use dpissoff_cli::resolver::{BoundedResolver, DnsBackendError, DnsLookupBackend, ResolverError};
use dpissoff_cli::sys::sock_diag::{
    LinuxPeerUidProvider, LocalPeerAuthorizer, current_process_euid,
};
use dpissoff_core::access::AccessDenial;
use dpissoff_core::protocol::ParseStatus;
use dpissoff_core::resource::{
    DNS_CONCURRENCY_LIMIT, MAX_BLOCKING_THREADS, MAX_PENDING_HANDSHAKES, ResourceBudget,
};
use dpissoff_core::socks5::{Socks5ReplyCode, parse_request};
use dpissoff_core::ssrf::{DestinationPolicy, SsrfDenialReason};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Builder;
use tokio::sync::oneshot;

fn build_rt() -> Result<tokio::runtime::Runtime, Box<dyn Error>> {
    Ok(Builder::new_current_thread()
        .max_blocking_threads(MAX_BLOCKING_THREADS)
        .enable_io()
        .enable_time()
        .build()?)
}

fn make_socks5_connect(host: &str, port: u16) -> Result<Vec<u8>, Box<dyn Error>> {
    let len = u8::try_from(host.len())?;
    let mut raw = vec![0x05, 0x01, 0x00, 0x03, len];
    raw.extend_from_slice(host.as_bytes());
    raw.extend_from_slice(&port.to_be_bytes());
    Ok(raw)
}

struct QueueDns {
    responses: Mutex<VecDeque<Result<Vec<IpAddr>, DnsBackendError>>>,
}

impl QueueDns {
    fn from_results(results: Vec<Result<Vec<IpAddr>, DnsBackendError>>) -> Self {
        Self {
            responses: Mutex::new(results.into()),
        }
    }
}

impl DnsLookupBackend for QueueDns {
    fn resolve_blocking(&self, _host: &str, _port: u16) -> Result<Vec<IpAddr>, DnsBackendError> {
        let Ok(mut guard) = self.responses.lock() else {
            return Err(DnsBackendError::LookupFailed);
        };
        guard
            .pop_front()
            .unwrap_or(Err(DnsBackendError::LookupFailed))
    }
}

#[test]
fn linux_sock_diag_verifies_live_loopback_tcp_socket_uid_and_rejects_mismatch()
-> Result<(), Box<dyn Error>> {
    let euid = current_process_euid();
    if euid == 0 {
        return Err("tests must run as non-root Linux user (REQ-V2-S01)".into());
    }

    let rt = build_rt()?;
    rt.block_on(async {
        let listener =
            TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
        let listen_addr = listener.local_addr()?;

        let connect_task = tokio::spawn(TcpStream::connect(listen_addr));
        let (_server, peer_addr) = listener.accept().await?;
        let _client = connect_task.await??;

        let provider = LinuxPeerUidProvider;
        let same_user = LocalPeerAuthorizer::from_current_process(provider)?;
        assert_eq!(same_user.authorize(listen_addr, peer_addr), Ok(()));

        let other_uid = euid.checked_add(1).unwrap_or(1);
        let wrong_user = LocalPeerAuthorizer::new(other_uid, provider)?;
        assert_eq!(
            wrong_user.authorize(listen_addr, peer_addr),
            Err(AccessDenial::UidMismatch)
        );

        // Also exercise IPv6 loopback kernel lookup if `[::1]` is enabled in the environment.
        if let Ok(listener6) =
            TcpListener::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)).await
        {
            let addr6 = listener6.local_addr()?;
            let connect6_task = tokio::spawn(TcpStream::connect(addr6));
            let (_s6, peer6) = listener6.accept().await?;
            let _c6 = connect6_task.await??;
            assert_eq!(same_user.authorize(addr6, peer6), Ok(()));
            assert_eq!(
                wrong_user.authorize(addr6, peer6),
                Err(AccessDenial::UidMismatch)
            );
        }

        Ok::<(), Box<dyn Error>>(())
    })?;

    Ok(())
}

#[test]
fn system_dns_backend_enforces_ssrf_against_localhost_without_external_network()
-> Result<(), Box<dyn Error>> {
    let rt = build_rt()?;
    let policy = DestinationPolicy::new(false, &[443])?;
    let resolver = BoundedResolver::with_system_dns(policy, ResourceBudget::default());

    let raw_req = make_socks5_connect("localhost", 443)?;
    let req = match parse_request(&raw_req)? {
        ParseStatus::Complete { value, .. } => value,
        ParseStatus::Incomplete { .. } => {
            return Err("synthetic localhost request must parse".into());
        }
    };

    rt.block_on(async {
        let err = resolver
            .resolve_socks5_target(&req)
            .await
            .err()
            .ok_or("localhost resolution must be blocked post-DNS")?;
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
fn loopback_proxy_enforces_uid_socks5_ssrf_quotas_and_graceful_shutdown()
-> Result<(), Box<dyn Error>> {
    let euid = current_process_euid();
    if euid == 0 {
        return Err("tests must run as non-root Linux user (REQ-V2-S01)".into());
    }

    let rt = build_rt()?;
    rt.block_on(async {
        let budget = ResourceBudget::default();
        let proxy_cfg = ProxyConfig::from_current_rlimit(IpAddr::V4(Ipv4Addr::LOCALHOST), budget)?;
        let policy = DestinationPolicy::new(false, &[443])?;
        let dns = Arc::new(QueueDns::from_results(vec![
            Err(DnsBackendError::LookupFailed),
            Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]),
        ]));
        let controller = ProxyAdmissionController::new(
            proxy_cfg,
            LocalPeerAuthorizer::from_current_process(LinuxPeerUidProvider)?,
            BoundedResolver::new(policy.clone(), budget, dns),
        );

        let proxy = LocalLoopbackProxy::bind_ephemeral(controller).await?;
        let proxy_addr = proxy.local_addr();
        let ctrl_ref = Arc::clone(proxy.controller());
        let max_conns = usize::from(proxy_cfg.effective_max_connections());
        let max_hs = usize::from(MAX_PENDING_HANDSHAKES);

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            proxy
                .serve_until(async {
                    let _ = shutdown_rx.await;
                })
                .await
        });

        // 1. Unsupported auth methods -> [0x05, 0xFF] then EOF.
        {
            let mut client = TcpStream::connect(proxy_addr).await?;
            client.write_all(&[0x05, 0x01, 0x02]).await?;
            let mut reply = [0_u8; 2];
            client.read_exact(&mut reply).await?;
            assert_eq!(reply, [0x05, 0xFF]);
            let mut eof = [0_u8; 1];
            assert_eq!(client.read(&mut eof).await?, 0);
        }

        // 2. Pipelined greeting + loopback SSRF IPv4 (`127.0.0.1:443`) -> `0x02`.
        {
            let mut client = TcpStream::connect(proxy_addr).await?;
            let mut wire = vec![0x05, 0x01, 0x00];
            wire.extend_from_slice(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x01, 0xBB]);
            client.write_all(&wire).await?;

            let mut greet_ack = [0_u8; 2];
            client.read_exact(&mut greet_ack).await?;
            assert_eq!(greet_ack, [0x05, 0x00]);

            let mut rep = [0_u8; 10];
            client.read_exact(&mut rep).await?;
            assert_eq!(rep[0], 0x05);
            assert_eq!(rep[1], Socks5ReplyCode::ConnectionNotAllowed.as_byte());
        }

        // 3. Unsupported command (`BIND` 0x02) -> `0x07`, unknown ATYP (`0x09`) -> `0x08`,
        //    DNS failure -> `0x04`, valid mock public target -> honest `0x01` (no external dial).
        let domain_req = make_socks5_connect("example.test", 443)?;
        for (req_bytes, expected_rep) in [
            (
                vec![0x05, 0x02, 0x00, 0x01, 93, 184, 216, 34, 0x01, 0xBB],
                Socks5ReplyCode::CommandNotSupported,
            ),
            (
                vec![0x05, 0x01, 0x00, 0x09, 93, 184, 216, 34, 0x01, 0xBB],
                Socks5ReplyCode::AddressTypeNotSupported,
            ),
            (domain_req.clone(), Socks5ReplyCode::HostUnreachable),
            (domain_req, Socks5ReplyCode::GeneralFailure),
        ] {
            let mut client = TcpStream::connect(proxy_addr).await?;
            client.write_all(&[0x05, 0x01, 0x00]).await?;
            let mut greet_ack = [0_u8; 2];
            client.read_exact(&mut greet_ack).await?;
            assert_eq!(greet_ack, [0x05, 0x00]);

            client.write_all(&req_bytes).await?;
            let mut rep = [0_u8; 10];
            client.read_exact(&mut rep).await?;
            assert_eq!(rep[0], 0x05);
            assert_eq!(rep[1], expected_rep.as_byte());
        }

        // Allow spawned handler tasks a brief turn to finish dropping permits cleanly.
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(ctrl_ref.quotas().available_connections(), max_conns);
        assert_eq!(ctrl_ref.quotas().available_handshakes(), max_hs);
        assert_eq!(
            ctrl_ref.resolver().available_dns_permits(),
            DNS_CONCURRENCY_LIMIT
        );

        let _ = shutdown_tx.send(());
        assert_eq!(server_task.await?, Ok(()));

        // 4. Unauthorized cross-UID proxy drops client connection immediately with 0 bytes.
        let other_uid = euid.checked_add(1).unwrap_or(1);
        let deny_controller = ProxyAdmissionController::new(
            proxy_cfg,
            LocalPeerAuthorizer::new(other_uid, LinuxPeerUidProvider)?,
            BoundedResolver::new(policy, budget, Arc::new(QueueDns::from_results(Vec::new()))),
        );
        let deny_proxy = LocalLoopbackProxy::bind_ephemeral(deny_controller).await?;
        let deny_addr = deny_proxy.local_addr();
        let deny_ctrl_ref = Arc::clone(deny_proxy.controller());
        let (deny_tx, deny_rx) = oneshot::channel::<()>();
        let deny_task = tokio::spawn(async move {
            deny_proxy
                .serve_until(async {
                    let _ = deny_rx.await;
                })
                .await
        });

        let mut unauth_client = TcpStream::connect(deny_addr).await?;
        let _ = unauth_client.write_all(&[0x05, 0x01, 0x00]).await;
        let mut buf = [0_u8; 16];
        let read_res = unauth_client.read(&mut buf).await;
        assert!(matches!(read_res, Ok(0)) || read_res.is_err());

        assert_eq!(deny_ctrl_ref.quotas().available_connections(), max_conns);
        assert_eq!(deny_ctrl_ref.quotas().available_handshakes(), max_hs);

        let _ = deny_tx.send(());
        assert_eq!(deny_task.await?, Ok(()));

        Ok::<(), Box<dyn Error>>(())
    })?;

    Ok(())
}
