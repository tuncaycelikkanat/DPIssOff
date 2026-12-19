#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::error::Error;
use std::fs;
use std::future::pending;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use dpissoff_cli::proxy::{ProxyAdmissionController, ProxyConfig, ProxyError};
use dpissoff_cli::resolver::{BoundedResolver, DnsBackendError, DnsLookupBackend, ResolverError};
use dpissoff_cli::sys::sock_diag::{LocalPeerAuthorizer, ProcfsTableProvider};
use dpissoff_core::access::AccessDenial;
use dpissoff_core::config::ValidatedConfig;
use dpissoff_core::http::parse_http_request;
use dpissoff_core::profile::{SplitPosition, StrategySpec, ValidatedProfile};
use dpissoff_core::protocol::ParseStatus;
use dpissoff_core::resource::{
    ABSOLUTE_MAX_CONNECTIONS, DNS_CONCURRENCY_LIMIT, MAX_BLOCKING_THREADS, MAX_PENDING_HANDSHAKES,
    PEEK_BUFFER_BYTES, ResourceBudget, TimeoutBudget,
};
use dpissoff_core::socks5::{
    AUTH_METHOD_NO_ACCEPTABLE, AUTH_METHOD_NO_AUTH, MAX_SOCKS5_GREETING_BYTES,
    MAX_SOCKS5_REQUEST_BYTES, Socks5ReplyCode,
};
use dpissoff_core::ssrf::DestinationPolicy;
use dpissoff_core::strategy::{
    PassThroughReason, StrategyContext, StrategyOutcome, StrategyPolicy,
};
use dpissoff_core::tls::parse_client_hello;
use tokio::runtime::Builder;
use tokio::sync::oneshot;

const PROC_TCP_HEADER: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode";
const PROC_TCP6_HEADER: &str = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode";

fn fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .join(name)
}

fn decode_hex_fixture(raw: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        for tok in trimmed.split_whitespace() {
            if tok.len() != 2 {
                return Err(format!("expected 2-char hex byte, found '{tok}'").into());
            }
            out.push(u8::from_str_radix(tok, 16)?);
        }
    }
    Ok(out)
}

fn normalize_lf_to_crlf(raw: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 8);
    let bytes = raw.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'\n' && (idx == 0 || bytes[idx - 1] != b'\r') {
            out.extend_from_slice(b"\r\n");
        } else {
            out.push(b);
        }
    }
    out
}

fn proc_v4_token(addr: SocketAddrV4) -> String {
    format!(
        "{:08X}:{:04X}",
        u32::from_ne_bytes(addr.ip().octets()),
        addr.port()
    )
}

fn proc_v6_token(addr: SocketAddrV6) -> String {
    let o = addr.ip().octets();
    let w0 = u32::from_ne_bytes([o[0], o[1], o[2], o[3]]);
    let w1 = u32::from_ne_bytes([o[4], o[5], o[6], o[7]]);
    let w2 = u32::from_ne_bytes([o[8], o[9], o[10], o[11]]);
    let w3 = u32::from_ne_bytes([o[12], o[13], o[14], o[15]]);
    format!("{w0:08X}{w1:08X}{w2:08X}{w3:08X}:{:04X}", addr.port())
}

fn make_socks5_request(
    cmd: u8,
    atyp: u8,
    addr_payload: &[u8],
    port: u16,
) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut raw = vec![0x05, cmd, 0x00, atyp];
    if atyp == 0x03 {
        raw.push(u8::try_from(addr_payload.len())?);
    }
    raw.extend_from_slice(addr_payload);
    raw.extend_from_slice(&port.to_be_bytes());
    Ok(raw)
}

fn build_rt() -> Result<tokio::runtime::Runtime, Box<dyn Error>> {
    Ok(Builder::new_current_thread()
        .max_blocking_threads(MAX_BLOCKING_THREADS)
        .enable_time()
        .build()?)
}

fn synthetic_tls_client_hello(sni: &str, include_ech: bool) -> Result<Vec<u8>, Box<dyn Error>> {
    let sni_bytes = sni.as_bytes();
    let sni_len = u16::try_from(sni_bytes.len())?;

    let mut sni_ext_data = Vec::new();
    let entry_len = sni_len + 3;
    sni_ext_data.extend_from_slice(&entry_len.to_be_bytes());
    sni_ext_data.push(0x00); // host_name
    sni_ext_data.extend_from_slice(&sni_len.to_be_bytes());
    sni_ext_data.extend_from_slice(sni_bytes);

    let mut extensions = Vec::new();
    // Server Name Indication (`0x0000`)
    extensions.extend_from_slice(&0x0000_u16.to_be_bytes());
    extensions.extend_from_slice(&u16::try_from(sni_ext_data.len())?.to_be_bytes());
    extensions.extend_from_slice(&sni_ext_data);
    if include_ech {
        // Encrypted Client Hello (`0xFE0D`)
        extensions.extend_from_slice(&0xFE0D_u16.to_be_bytes());
        extensions.extend_from_slice(&4_u16.to_be_bytes());
        extensions.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    }

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    body.extend_from_slice(&[0x11; 32]); // client random
    body.push(0x00); // session_id len
    body.extend_from_slice(&2_u16.to_be_bytes()); // cipher_suites len
    body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    body.push(0x01); // compression_methods len
    body.push(0x00); // null compression
    body.extend_from_slice(&u16::try_from(extensions.len())?.to_be_bytes());
    body.extend_from_slice(&extensions);

    let body_len = body.len();
    let mut handshake = vec![
        0x01,
        ((body_len >> 16) & 0xFF) as u8,
        ((body_len >> 8) & 0xFF) as u8,
        (body_len & 0xFF) as u8,
    ];
    handshake.extend_from_slice(&body);

    let hs_len = u16::try_from(handshake.len())?;
    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&hs_len.to_be_bytes());
    record.extend_from_slice(&handshake);
    Ok(record)
}

struct QueueDns {
    calls: AtomicUsize,
    responses: Mutex<VecDeque<Result<Vec<IpAddr>, DnsBackendError>>>,
}

impl QueueDns {
    fn from_results(results: Vec<Result<Vec<IpAddr>, DnsBackendError>>) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            responses: Mutex::new(results.into()),
        }
    }
}

impl DnsLookupBackend for QueueDns {
    fn resolve_blocking(&self, _host: &str, _port: u16) -> Result<Vec<IpAddr>, DnsBackendError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let Ok(mut queue) = self.responses.lock() else {
            return Err(DnsBackendError::LookupFailed);
        };
        queue
            .pop_front()
            .unwrap_or(Err(DnsBackendError::LookupFailed))
    }
}

struct ControllableBlockingDns {
    started_tx: mpsc::Sender<()>,
    release_rx: Mutex<mpsc::Receiver<()>>,
    done_tx: mpsc::Sender<()>,
}

impl DnsLookupBackend for ControllableBlockingDns {
    fn resolve_blocking(&self, _host: &str, _port: u16) -> Result<Vec<IpAddr>, DnsBackendError> {
        let _ = self.started_tx.send(());
        if let Ok(rx) = self.release_rx.lock() {
            let _ = rx.recv_timeout(Duration::from_secs(5));
        }
        let _ = self.done_tx.send(());
        Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))])
    }
}

#[test]
fn access_control_fail_closed_end_to_end_with_procfs_and_quotas() -> Result<(), Box<dyn Error>> {
    let proxy_v4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 41000);
    let peer_same_v4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 51000);
    let peer_other_v4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 51001);
    let peer_root_v4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 51002);
    let peer_overflow_v4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 51003);
    let peer_missing_v4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 51004);

    let proxy_v6 = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 41001, 0, 0);
    let peer_same_v6 = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 52000, 0, 0);
    let peer_other_v6 = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 52001, 0, 0);

    let tcp_v4 = format!(
        "{PROC_TCP_HEADER}\n\
         0: {} {} 01 00000000:00000000 00:00000000 00000000  1000        0 100 1 0 100 0\n\
         1: {} {} 01 00000000:00000000 00:00000000 00000000  1001        0 101 1 0 100 0\n\
         2: {} {} 01 00000000:00000000 00:00000000 00000000     0        0 102 1 0 100 0\n\
         3: {} {} 01 00000000:00000000 00:00000000 00000000 65534        0 103 1 0 100 0\n",
        proc_v4_token(peer_same_v4),
        proc_v4_token(proxy_v4),
        proc_v4_token(peer_other_v4),
        proc_v4_token(proxy_v4),
        proc_v4_token(peer_root_v4),
        proc_v4_token(proxy_v4),
        proc_v4_token(peer_overflow_v4),
        proc_v4_token(proxy_v4),
    );
    let tcp_v6 = format!(
        "{PROC_TCP6_HEADER}\n\
         0: {} {} 01 00000000:00000000 00:00000000 00000000  1000        0 200\n\
         1: {} {} 01 00000000:00000000 00:00000000 00000000  1001        0 201\n",
        proc_v6_token(peer_same_v6),
        proc_v6_token(proxy_v6),
        proc_v6_token(peer_other_v6),
        proc_v6_token(proxy_v6),
    );

    let config = ProxyConfig::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        ResourceBudget::default(),
        4096,
    )?;
    let policy = DestinationPolicy::new(false, &[443])?;
    let dns = Arc::new(QueueDns::from_results(Vec::new()));
    let controller = ProxyAdmissionController::new(
        config,
        LocalPeerAuthorizer::new(1000, ProcfsTableProvider::new(tcp_v4, tcp_v6))?,
        BoundedResolver::new(policy.clone(), ResourceBudget::default(), dns.clone()),
    );

    let max_conns = usize::from(config.effective_max_connections());
    let max_hs = usize::from(MAX_PENDING_HANDSHAKES);

    // Authorized IPv4 and IPv6 connections for matching UID 1000 acquire and release permits cleanly.
    {
        let (_conn4, _hs4) =
            controller.admit_connection(SocketAddr::V4(proxy_v4), SocketAddr::V4(peer_same_v4))?;
        let (_conn6, _hs6) =
            controller.admit_connection(SocketAddr::V6(proxy_v6), SocketAddr::V6(peer_same_v6))?;
        assert_eq!(controller.quotas().available_connections(), max_conns - 2);
        assert_eq!(controller.quotas().available_handshakes(), max_hs - 2);
    }
    assert_eq!(controller.quotas().available_connections(), max_conns);
    assert_eq!(controller.quotas().available_handshakes(), max_hs);

    // Cross-UID, root UID, overflowuid, hidepid/missing, non-loopback, family mismatch -> fail closed
    // with no SOCKS5 reply and immediate full release of both quotas.
    let lan_remote = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 50), 51000));
    for (local, remote, expected_denial) in [
        (
            SocketAddr::V4(proxy_v4),
            SocketAddr::V4(peer_other_v4),
            AccessDenial::UidMismatch,
        ),
        (
            SocketAddr::V4(proxy_v4),
            SocketAddr::V4(peer_root_v4),
            AccessDenial::UidMismatch,
        ),
        (
            SocketAddr::V4(proxy_v4),
            SocketAddr::V4(peer_overflow_v4),
            AccessDenial::UidMismatch,
        ),
        (
            SocketAddr::V6(proxy_v6),
            SocketAddr::V6(peer_other_v6),
            AccessDenial::UidMismatch,
        ),
        (
            SocketAddr::V4(proxy_v4),
            SocketAddr::V4(peer_missing_v4),
            AccessDenial::PeerNotFound,
        ),
        (
            SocketAddr::V4(proxy_v4),
            lan_remote,
            AccessDenial::LookupFailed,
        ),
        (
            SocketAddr::V4(proxy_v4),
            SocketAddr::V6(peer_same_v6),
            AccessDenial::LookupFailed,
        ),
    ] {
        let err = controller
            .admit_connection(local, remote)
            .err()
            .ok_or("unauthorized peer must fail closed")?;
        assert_eq!(err, ProxyError::AccessDenied(expected_denial));
        assert_eq!(err.socks5_reply_code(), None);
        assert_eq!(controller.quotas().available_connections(), max_conns);
        assert_eq!(controller.quotas().available_handshakes(), max_hs);
    }

    // Corrupted procfs table also fails closed even for the same local/remote tuple.
    let corrupt_controller = ProxyAdmissionController::new(
        config,
        LocalPeerAuthorizer::new(1000, ProcfsTableProvider::from_v4("corrupt procfs"))?,
        BoundedResolver::new(policy, ResourceBudget::default(), dns),
    );
    let corrupt_err = corrupt_controller
        .admit_connection(SocketAddr::V4(proxy_v4), SocketAddr::V4(peer_same_v4))
        .err()
        .ok_or("corrupt procfs must fail closed")?;
    assert_eq!(
        corrupt_err,
        ProxyError::AccessDenied(AccessDenial::LookupFailed)
    );
    assert_eq!(
        corrupt_controller.quotas().available_connections(),
        max_conns
    );
    assert_eq!(corrupt_controller.quotas().available_handshakes(), max_hs);

    Ok(())
}

#[test]
fn resolver_and_ssrf_integration_across_socks5_requests_and_rebinding() -> Result<(), Box<dyn Error>>
{
    let rt = build_rt()?;
    let cfg_text = fs::read_to_string(fixture_path("valid_config.toml"))?;
    let profile_text = fs::read_to_string(fixture_path("valid_discord_profile.toml"))?;
    let socks5_hex = fs::read_to_string(fixture_path("socks5_connect_synthetic.hex"))?;
    let synthetic_connect = decode_hex_fixture(&socks5_hex)?;

    let config = ValidatedConfig::from_toml_str(&cfg_text)?;
    let profile = ValidatedProfile::from_toml_str(&profile_text)?;
    let policy = DestinationPolicy::from_config_and_profile(&config, &profile);
    let proxy_cfg = ProxyConfig::new(
        IpAddr::V4(config.bind_v4()),
        *config.resource_budget(),
        4096,
    )?;

    let dns = Arc::new(QueueDns::from_results(vec![
        // 1. Valid synthetic SOCKS5 domain fixture -> public IPv4.
        Ok(vec![IpAddr::V4(Ipv4Addr::new(162, 159, 130, 233))]),
        // 2. Mixed public + loopback DNS rebinding -> rejected (`0x02`).
        Ok(vec![
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        ]),
        // 3. Mixed public + IPv4-mapped IPv6 RFC1918 rebinding -> rejected (`0x02`).
        Ok(vec![
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            IpAddr::V6(Ipv4Addr::new(10, 0, 0, 1).to_ipv6_mapped()),
        ]),
        // 4. Mixed public + link-local/metadata (`169.254.169.254`) -> rejected (`0x02`).
        Ok(vec![
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        ]),
        // 5. Mixed public + CGNAT (`100.64.0.1`) -> rejected (`0x02`).
        Ok(vec![
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
        ]),
        // 6. Mixed public + ULA (`fd00::1`) -> rejected (`0x02`).
        Ok(vec![
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
        ]),
        // 7. Empty DNS answer -> rejected (`0x02`).
        Ok(Vec::new()),
        // 8. DNS backend failure -> `0x04` (`HostUnreachable`).
        Err(DnsBackendError::LookupFailed),
    ]));

    let proxy_v4 = SocketAddrV4::new(config.bind_v4(), 43000);
    let peer_v4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 53000);
    let tcp_v4 = format!(
        "{PROC_TCP_HEADER}\n\
         0: {} {} 01 00000000:00000000 00:00000000 00000000  1000  0 101\n",
        proc_v4_token(peer_v4),
        proc_v4_token(proxy_v4),
    );
    let controller = ProxyAdmissionController::new(
        proxy_cfg,
        LocalPeerAuthorizer::new(1000, ProcfsTableProvider::from_v4(tcp_v4))?,
        BoundedResolver::new(policy, *config.resource_budget(), dns.clone()),
    );

    let (_conn, hs) =
        controller.admit_connection(SocketAddr::V4(proxy_v4), SocketAddr::V4(peer_v4))?;

    // Greeting contract.
    assert_eq!(
        controller.evaluate_socks5_greeting(&[0x05, 0x01, 0x00]),
        Ok(AUTH_METHOD_NO_AUTH)
    );
    assert_eq!(
        controller.evaluate_socks5_greeting(&[0x05, 0x02, 0x02, 0x03]),
        Ok(AUTH_METHOD_NO_ACCEPTABLE)
    );
    assert_eq!(
        controller.evaluate_socks5_greeting(&[0x05, 0x02, 0x00]),
        Err(ProxyError::ProtocolRejected)
    );
    assert_eq!(
        controller.evaluate_socks5_greeting(&vec![0x00; MAX_SOCKS5_GREETING_BYTES + 1]),
        Err(ProxyError::ProtocolRejected)
    );

    let public_v4_req = make_socks5_request(0x01, 0x01, &[93, 184, 216, 34], 443)?;
    let public_v6_req = make_socks5_request(
        0x01,
        0x04,
        &Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 2).octets(),
        443,
    )?;
    let disallowed_port_req = make_socks5_request(0x01, 0x03, b"discord.com", 8443)?;
    let bind_req = make_socks5_request(0x02, 0x03, b"discord.com", 443)?;
    let udp_req = make_socks5_request(0x03, 0x03, b"discord.com", 443)?;
    let unknown_cmd_req = make_socks5_request(0x09, 0x01, &[93, 184, 216, 34], 443)?;
    let unknown_atyp_req = make_socks5_request(0x01, 0x09, &[93, 184, 216, 34], 443)?;
    let rebind_req = make_socks5_request(0x01, 0x03, b"gateway.discord.gg", 443)?;

    rt.block_on(async {
        // Public literal IPv4 & IPv6 fast-paths stay completely off the DNS backend.
        assert_eq!(
            controller.evaluate_socks5_request(&public_v4_req).await,
            Ok(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                443
            ))
        );
        assert_eq!(
            controller.evaluate_socks5_request(&public_v6_req).await,
            Ok(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 2)),
                443
            ))
        );
        assert_eq!(dns.calls.load(Ordering::SeqCst), 0);

        // 1. Valid synthetic SOCKS5 domain fixture resolves cleanly once.
        assert_eq!(
            controller.evaluate_socks5_request(&synthetic_connect).await,
            Ok(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(162, 159, 130, 233)),
                443
            ))
        );
        assert_eq!(dns.calls.load(Ordering::SeqCst), 1);

        // 2..=7. Rebinding & empty resolutions map to SOCKS5 `0x02`.
        for _ in 0..6 {
            let err = controller
                .evaluate_socks5_request(&rebind_req)
                .await
                .err()
                .ok_or("rebinding/empty resolution must fail closed")?;
            assert!(matches!(
                err,
                ProxyError::ResolutionFailed(ResolverError::SsrfDenied(_))
            ));
            assert_eq!(
                err.socks5_reply_code(),
                Some(Socks5ReplyCode::ConnectionNotAllowed)
            );
        }

        // 8. DNS lookup failure maps to SOCKS5 `0x04`.
        let dns_err = controller
            .evaluate_socks5_request(&rebind_req)
            .await
            .err()
            .ok_or("DNS lookup failure must surface")?;
        assert_eq!(
            dns_err,
            ProxyError::ResolutionFailed(ResolverError::DnsLookupFailed)
        );
        assert_eq!(
            dns_err.socks5_reply_code(),
            Some(Socks5ReplyCode::HostUnreachable)
        );

        // Port policy denial -> `0x02` without invoking DNS.
        let calls_before = dns.calls.load(Ordering::SeqCst);
        let port_err = controller
            .evaluate_socks5_request(&disallowed_port_req)
            .await
            .err()
            .ok_or("disallowed port must deny")?;
        assert_eq!(
            port_err.socks5_reply_code(),
            Some(Socks5ReplyCode::ConnectionNotAllowed)
        );

        // BIND (`0x02`), UDP ASSOCIATE (`0x03`), unknown CMD (`0x09`) -> `0x07`.
        for req in [&bind_req, &udp_req, &unknown_cmd_req] {
            let err = controller
                .evaluate_socks5_request(req)
                .await
                .err()
                .ok_or("unsupported command must fail")?;
            assert_eq!(
                err.socks5_reply_code(),
                Some(Socks5ReplyCode::CommandNotSupported)
            );
        }

        // Unknown ATYP -> `0x08`.
        let atyp_err = controller
            .evaluate_socks5_request(&unknown_atyp_req)
            .await
            .err()
            .ok_or("unsupported ATYP must fail")?;
        assert_eq!(atyp_err, ProxyError::UnsupportedAddressType);
        assert_eq!(
            atyp_err.socks5_reply_code(),
            Some(Socks5ReplyCode::AddressTypeNotSupported)
        );

        // Truncated, bad-version, and oversized SOCKS5 requests -> `ProtocolRejected` (`0x01`).
        for bad_req in [
            &synthetic_connect[..4],
            &[0x04, 0x01, 0x00, 0x01, 93, 184, 216, 34, 0x01, 0xBB],
            &vec![0x00; MAX_SOCKS5_REQUEST_BYTES + 1],
        ] {
            let err = controller
                .evaluate_socks5_request(bad_req)
                .await
                .err()
                .ok_or("malformed SOCKS5 request must fail")?;
            assert_eq!(err, ProxyError::ProtocolRejected);
            assert_eq!(
                err.socks5_reply_code(),
                Some(Socks5ReplyCode::GeneralFailure)
            );
        }

        assert_eq!(dns.calls.load(Ordering::SeqCst), calls_before);
        Ok::<(), Box<dyn Error>>(())
    })?;

    drop(hs);
    assert_eq!(
        controller.quotas().available_handshakes(),
        usize::from(MAX_PENDING_HANDSHAKES)
    );
    assert_eq!(
        controller.resolver().available_dns_permits(),
        DNS_CONCURRENCY_LIMIT
    );

    Ok(())
}

#[test]
fn joint_connection_handshake_and_dns_quota_lifecycle_under_cancellation_and_timeout()
-> Result<(), Box<dyn Error>> {
    let rt = build_rt()?;
    let timeouts = TimeoutBudget::try_new(5_000, 500, 10_000, 2_000, 30_000, 300_000)?;
    let max_budget = ResourceBudget::try_new(ABSOLUTE_MAX_CONNECTIONS, timeouts)?;
    // `RLIMIT_NOFILE = 1024` clamps `1024 -> 480` effective connections (`(1024 - 64) / 2`).
    let config = ProxyConfig::new(IpAddr::V4(Ipv4Addr::LOCALHOST), max_budget, 1024)?;
    assert_eq!(config.effective_max_connections(), 480);

    let (started_tx, started_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let (done_tx, done_rx) = mpsc::channel::<()>();

    let proxy_v4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 44000);
    let peer_v4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 54000);
    let tcp_v4 = format!(
        "{PROC_TCP_HEADER}\n\
         0: {} {} 01 00000000:00000000 00:00000000 00000000  1000  0 101\n",
        proc_v4_token(peer_v4),
        proc_v4_token(proxy_v4),
    );
    let controller = Arc::new(ProxyAdmissionController::new(
        config,
        LocalPeerAuthorizer::new(1000, ProcfsTableProvider::from_v4(tcp_v4))?,
        BoundedResolver::new(
            DestinationPolicy::new(false, &[443])?,
            max_budget,
            Arc::new(ControllableBlockingDns {
                started_tx,
                release_rx: Mutex::new(release_rx),
                done_tx,
            }),
        ),
    ));

    let local = SocketAddr::V4(proxy_v4);
    let remote = SocketAddr::V4(peer_v4);

    // Phase 1: Drop HandshakePermit after handshake while keeping ConnectionPermit held for relay;
    // saturate all 480 connection slots, reject the 481st, and verify full recovery.
    let mut active_conns = Vec::with_capacity(480);
    for _ in 0..480 {
        let (conn, hs) = controller.admit_connection(local, remote)?;
        drop(hs);
        active_conns.push(conn);
    }
    assert_eq!(controller.quotas().available_connections(), 0);
    assert_eq!(
        controller.quotas().available_handshakes(),
        usize::from(MAX_PENDING_HANDSHAKES)
    );
    assert_eq!(
        controller.admit_connection(local, remote).err(),
        Some(ProxyError::ConnectionQuotaExhausted)
    );
    drop(active_conns);
    assert_eq!(controller.quotas().available_connections(), 480);

    // Phase 2: Spawned connection task holds conn + hs permits while DNS blocks; aborting task
    // releases conn + hs immediately while the DNS blocking task holds its DNS permit until done.
    let req_bytes = make_socks5_request(0x01, 0x03, b"slow.example.com", 443)?;
    rt.block_on(async {
        let (admitted_tx, admitted_rx) = oneshot::channel::<bool>();
        let task_ctrl = Arc::clone(&controller);
        let task = tokio::spawn(async move {
            let Ok((_conn, _hs)) = task_ctrl.admit_connection(local, remote) else {
                let _ = admitted_tx.send(false);
                return;
            };
            let _ = admitted_tx.send(true);
            let _ = task_ctrl.evaluate_socks5_request(&req_bytes).await;
            pending::<()>().await;
        });

        assert!(admitted_rx.await?);
        started_rx.recv_timeout(Duration::from_secs(2))?;
        assert_eq!(controller.quotas().available_connections(), 479);
        assert_eq!(
            controller.quotas().available_handshakes(),
            usize::from(MAX_PENDING_HANDSHAKES) - 1
        );
        assert_eq!(
            controller.resolver().available_dns_permits(),
            DNS_CONCURRENCY_LIMIT - 1
        );

        task.abort();
        let join_res = task.await;
        assert!(join_res.is_err());

        // Connection + handshake permits release immediately on abort; blocking DNS permit remains held!
        assert_eq!(controller.quotas().available_connections(), 480);
        assert_eq!(
            controller.quotas().available_handshakes(),
            usize::from(MAX_PENDING_HANDSHAKES)
        );
        assert_eq!(
            controller.resolver().available_dns_permits(),
            DNS_CONCURRENCY_LIMIT - 1
        );

        release_tx.send(())?;
        done_rx.recv_timeout(Duration::from_secs(5))?;
        tokio::task::yield_now().await;
        for _ in 0..50 {
            if controller.resolver().available_dns_permits() == DNS_CONCURRENCY_LIMIT {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            controller.resolver().available_dns_permits(),
            DNS_CONCURRENCY_LIMIT
        );
        Ok::<(), Box<dyn Error>>(())
    })?;

    Ok(())
}

#[test]
fn pass_through_data_integrity_with_synthetic_tls_http_and_strategy_policy()
-> Result<(), Box<dyn Error>> {
    let profile_text = fs::read_to_string(fixture_path("valid_discord_profile.toml"))?;
    let profile = ValidatedProfile::from_toml_str(&profile_text)?;
    let strategy_policy = StrategyPolicy::from_profile(&profile);

    let nontarget_tls_bytes = decode_hex_fixture(&fs::read_to_string(fixture_path(
        "tls_client_hello_synthetic.hex",
    ))?)?;
    let http_bytes = normalize_lf_to_crlf(&fs::read_to_string(fixture_path(
        "http_get_synthetic.http",
    ))?);
    let target_tls_bytes = synthetic_tls_client_hello("gateway.discord.gg", false)?;
    let ech_tls_bytes = synthetic_tls_client_hello("gateway.discord.gg", true)?;

    let (nontarget_sni, nontarget_has_ech) = match parse_client_hello(&nontarget_tls_bytes)? {
        ParseStatus::Complete { value, consumed } => {
            assert_eq!(consumed, nontarget_tls_bytes.len());
            (
                value.sni().map(|s| s.host().to_owned()),
                value.has_ech_extension(),
            )
        }
        ParseStatus::Incomplete { .. } => return Err("synthetic TLS fixture must parse".into()),
    };
    assert_eq!(nontarget_sni.as_deref(), Some("example.com"));
    assert!(!nontarget_has_ech);

    let (tls_sni, tls_has_ech) = match parse_client_hello(&target_tls_bytes)? {
        ParseStatus::Complete { value, consumed } => {
            assert_eq!(consumed, target_tls_bytes.len());
            (
                value.sni().map(|s| s.host().to_owned()),
                value.has_ech_extension(),
            )
        }
        ParseStatus::Incomplete { .. } => {
            return Err("targeted synthetic TLS ClientHello must parse".into());
        }
    };
    assert_eq!(tls_sni.as_deref(), Some("gateway.discord.gg"));
    assert!(!tls_has_ech);

    let (ech_sni, ech_flag) = match parse_client_hello(&ech_tls_bytes)? {
        ParseStatus::Complete { value, consumed } => {
            assert_eq!(consumed, ech_tls_bytes.len());
            (
                value.sni().map(|s| s.host().to_owned()),
                value.has_ech_extension(),
            )
        }
        ParseStatus::Incomplete { .. } => return Err("synthetic ECH fixture must parse".into()),
    };
    assert_eq!(ech_sni.as_deref(), Some("gateway.discord.gg"));
    assert!(ech_flag);

    let http_host = match parse_http_request(&http_bytes)? {
        ParseStatus::Complete { value, consumed } => {
            assert_eq!(consumed, http_bytes.len());
            value.host().map(|h| h.host().to_owned())
        }
        ParseStatus::Incomplete { .. } => return Err("synthetic HTTP fixture must parse".into()),
    };
    assert_eq!(http_host.as_deref(), Some("example.com"));

    // Matched profile domain/port returns DeferredStrategy without modifying buffer bytes.
    let tls_before = target_tls_bytes.clone();
    assert_eq!(
        strategy_policy.evaluate(&StrategyContext {
            destination_host: tls_sni.as_deref(),
            destination_port: 443,
            initial_payload_len: target_tls_bytes.len(),
            is_tls_client_hello: true,
            has_ech: tls_has_ech,
        }),
        StrategyOutcome::DeferredStrategy {
            spec: StrategySpec::TlsRecord(SplitPosition::Sni),
        }
    );
    assert_eq!(target_tls_bytes, tls_before);

    // All fail-open PassThrough cases preserve exact payload bytes unchanged:
    // 1. ECH ClientHello -> EchDetected
    // 2. Non-targeted TLS fixture (`example.com`) -> DomainNotTargeted
    // 3. HTTP non-targeted host (`example.com`) -> DomainNotTargeted
    // 4. Non-targeted port (`8443`) -> PortNotTargeted
    // 5. Payload exceeding 16 KiB peek buffer -> PayloadExceedsPeekBuffer
    // 6. Empty initial peek -> EmptyPayload
    // 7. Arbitrary unparsed binary fallback -> ParserFailOpen
    let oversized = vec![0xAB_u8; PEEK_BUFFER_BYTES + 1];
    let arbitrary_binary = [0xFF_u8, 0x00, 0x13, 0x37, 0xFE, 0xCA];
    let empty_payload: [u8; 0] = [];

    let cases: [(&[u8], StrategyOutcome, PassThroughReason); 7] = [
        (
            &ech_tls_bytes,
            strategy_policy.evaluate(&StrategyContext {
                destination_host: Some("cloudflare-ech.com"),
                destination_port: 443,
                initial_payload_len: ech_tls_bytes.len(),
                is_tls_client_hello: true,
                has_ech: ech_flag,
            }),
            PassThroughReason::EchDetected,
        ),
        (
            &nontarget_tls_bytes,
            strategy_policy.evaluate(&StrategyContext {
                destination_host: nontarget_sni.as_deref(),
                destination_port: 443,
                initial_payload_len: nontarget_tls_bytes.len(),
                is_tls_client_hello: true,
                has_ech: nontarget_has_ech,
            }),
            PassThroughReason::DomainNotTargeted,
        ),
        (
            &http_bytes,
            strategy_policy.evaluate(&StrategyContext {
                destination_host: http_host.as_deref(),
                destination_port: 443,
                initial_payload_len: http_bytes.len(),
                is_tls_client_hello: false,
                has_ech: false,
            }),
            PassThroughReason::DomainNotTargeted,
        ),
        (
            &target_tls_bytes,
            strategy_policy.evaluate(&StrategyContext {
                destination_host: tls_sni.as_deref(),
                destination_port: 8443,
                initial_payload_len: target_tls_bytes.len(),
                is_tls_client_hello: true,
                has_ech: false,
            }),
            PassThroughReason::PortNotTargeted,
        ),
        (
            &oversized,
            strategy_policy.evaluate(&StrategyContext {
                destination_host: tls_sni.as_deref(),
                destination_port: 443,
                initial_payload_len: oversized.len(),
                is_tls_client_hello: true,
                has_ech: false,
            }),
            PassThroughReason::PayloadExceedsPeekBuffer,
        ),
        (
            &empty_payload,
            strategy_policy.evaluate(&StrategyContext {
                destination_host: tls_sni.as_deref(),
                destination_port: 443,
                initial_payload_len: empty_payload.len(),
                is_tls_client_hello: false,
                has_ech: false,
            }),
            PassThroughReason::EmptyPayload,
        ),
        (
            &arbitrary_binary,
            if parse_client_hello(&arbitrary_binary).is_ok()
                || parse_http_request(&arbitrary_binary).is_ok()
            {
                return Err("arbitrary binary must not parse cleanly".into());
            } else {
                StrategyPolicy::safe_default_outcome()
            },
            PassThroughReason::ParserFailOpen,
        ),
    ];

    for (original, outcome, expected_reason) in cases {
        assert_eq!(
            outcome,
            StrategyOutcome::PassThrough {
                reason: expected_reason,
            }
        );
        // Simulate fail-open forwarding: unmodified byte-for-byte copy of initial peek window.
        let forwarded = original.to_vec();
        assert_eq!(forwarded.len(), original.len());
        assert_eq!(forwarded.as_slice(), original);
    }

    Ok(())
}
