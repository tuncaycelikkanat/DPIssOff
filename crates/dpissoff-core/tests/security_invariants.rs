#![forbid(unsafe_code)]

use std::error::Error;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;

use dpissoff_core::config::parse_config_toml;
use dpissoff_core::profile::parse_profile_toml;
use dpissoff_core::protocol::{ParseStatus, ProtocolError};
use dpissoff_core::resource::{
    ABSOLUTE_MAX_CONNECTIONS, BASE_RESERVED_FDS, DEFAULT_DNS_TIMEOUT_MS,
    DEFAULT_HALF_CLOSE_TIMEOUT_MS, DEFAULT_IDLE_TIMEOUT_MS, DEFAULT_INITIAL_PEEK_TIMEOUT_MS,
    DEFAULT_MAX_CONNECTIONS, DEFAULT_SOCKS5_HANDSHAKE_TIMEOUT_MS,
    DEFAULT_UPSTREAM_CONNECT_TIMEOUT_MS, DNS_CONCURRENCY_LIMIT, MAX_BLOCKING_THREADS,
    MAX_DNS_TIMEOUT_MS, MAX_HALF_CLOSE_TIMEOUT_MS, MAX_IDLE_TIMEOUT_MS,
    MAX_INITIAL_PEEK_TIMEOUT_MS, MAX_PENDING_HANDSHAKES, MAX_SOCKS5_HANDSHAKE_TIMEOUT_MS,
    MAX_UPSTREAM_CONNECT_TIMEOUT_MS, MIN_DNS_TIMEOUT_MS, MIN_HALF_CLOSE_TIMEOUT_MS,
    MIN_IDLE_TIMEOUT_MS, MIN_INITIAL_PEEK_TIMEOUT_MS, MIN_SOCKS5_HANDSHAKE_TIMEOUT_MS,
    MIN_UPSTREAM_CONNECT_TIMEOUT_MS, PEEK_BUFFER_BYTES, ResourceBudget, TimeoutBudget,
    effective_max_connections_for_nofile, required_fds_for_connections,
};
use dpissoff_core::socks5::{Socks5ReplyCode, parse_request};
use dpissoff_core::ssrf::{
    DestinationPolicy, SsrfDenialReason, check_ip, validate_destination_ip, validate_resolved_ips,
    validate_socks5_request,
};
use dpissoff_core::{CoreError, ExitCode, ensure_non_root_euid, parse_proc_status_euid};

fn fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .join(name)
}

#[test]
fn req_v2_s03_ssrf_ipv4_and_ipv6_cidr_boundaries() -> Result<(), Box<dyn Error>> {
    // Blocked IPv4 ranges and exact boundaries (default allow_private_destinations = false).
    let blocked_v4 = [
        ("0.0.0.0", SsrfDenialReason::UnspecifiedAddress),
        ("0.255.255.255", SsrfDenialReason::UnspecifiedAddress),
        ("127.0.0.1", SsrfDenialReason::LoopbackAddress),
        ("127.255.255.254", SsrfDenialReason::LoopbackAddress),
        ("169.254.0.1", SsrfDenialReason::LinkLocalOrMetadata),
        ("169.254.169.254", SsrfDenialReason::LinkLocalOrMetadata),
        ("10.0.0.1", SsrfDenialReason::PrivateNetwork),
        ("172.16.0.1", SsrfDenialReason::PrivateNetwork),
        ("172.31.255.254", SsrfDenialReason::PrivateNetwork),
        ("192.168.1.1", SsrfDenialReason::PrivateNetwork),
        ("100.64.0.1", SsrfDenialReason::CgnatAddress),
        ("100.127.255.254", SsrfDenialReason::CgnatAddress),
        ("224.0.0.1", SsrfDenialReason::MulticastOrReserved),
        ("240.0.0.1", SsrfDenialReason::MulticastOrReserved),
        ("255.255.255.255", SsrfDenialReason::MulticastOrReserved),
    ];

    for (raw, expected_reason) in blocked_v4 {
        let v4: Ipv4Addr = raw.parse()?;
        let res = check_ip(IpAddr::V4(v4), false);
        assert_eq!(
            res.err().map(|e| (e.reason(), e.reply_code())),
            Some((expected_reason, Socks5ReplyCode::ConnectionNotAllowed)),
            "expected IPv4 {raw} rejection"
        );

        // ::ffff:0:0/96 IPv4-mapped IPv6 unwrap must enforce the identical IPv4 policy.
        let mapped = v4.to_ipv6_mapped();
        let mapped_res = check_ip(IpAddr::V6(mapped), false);
        assert_eq!(
            mapped_res.err().map(|e| (e.reason(), e.reply_code())),
            Some((expected_reason, Socks5ReplyCode::ConnectionNotAllowed)),
            "expected ::ffff:{raw} mapped IPv6 rejection"
        );
    }

    // Blocked IPv6 ranges.
    let blocked_v6 = [
        ("::", SsrfDenialReason::UnspecifiedAddress),
        ("::1", SsrfDenialReason::LoopbackAddress),
        ("fe80::1", SsrfDenialReason::LinkLocalOrMetadata),
        ("febf::1", SsrfDenialReason::LinkLocalOrMetadata),
        ("fc00::1", SsrfDenialReason::PrivateNetwork),
        ("fd12:3456::1", SsrfDenialReason::PrivateNetwork),
        ("ff02::1", SsrfDenialReason::MulticastOrReserved),
    ];
    for (raw, expected_reason) in blocked_v6 {
        let v6: Ipv6Addr = raw.parse()?;
        let res = check_ip(IpAddr::V6(v6), false);
        assert_eq!(
            res.err().map(|e| (e.reason(), e.reply_code())),
            Some((expected_reason, Socks5ReplyCode::ConnectionNotAllowed)),
            "expected IPv6 {raw} rejection"
        );
    }

    // Adjacent public addresses (including outside CGNAT 100.64.0.0/10 and RFC1918 172.16/12) pass.
    for public in [
        "1.1.1.1",
        "93.184.216.34",
        "100.63.255.254",
        "100.128.0.1",
        "172.15.255.254",
        "172.32.0.1",
        "::ffff:93.184.216.34",
        "2606:4700:4700::1111",
    ] {
        let ip: IpAddr = public.parse()?;
        assert!(
            check_ip(ip, false).is_ok(),
            "expected public IP {public} to be permitted"
        );
    }

    // Even when allow_private_destinations = true, RFC1918/CGNAT/ULA pass ONLY while
    // loopback, unspecified, metadata/link-local, multicast, and reserved remain blocked.
    assert!(check_ip("10.0.0.1".parse()?, true).is_ok());
    assert!(check_ip("100.64.0.1".parse()?, true).is_ok());
    assert!(check_ip("fd00::1".parse()?, true).is_ok());
    assert!(check_ip("::ffff:192.168.1.1".parse()?, true).is_ok());
    for always_blocked in [
        "127.0.0.1",
        "::1",
        "::ffff:127.0.0.1",
        "169.254.169.254",
        "fe80::1",
        "0.0.0.0",
        "224.0.0.1",
        "255.255.255.255",
    ] {
        assert!(
            check_ip(always_blocked.parse()?, true).is_err(),
            "expected {always_blocked} to remain blocked even with allow_private_destinations=true"
        );
    }

    Ok(())
}

#[test]
fn req_v2_s03_post_dns_single_resolution_and_port_allowlist() -> Result<(), Box<dyn Error>> {
    let config_toml = fs::read_to_string(fixture_path("valid_config.toml"))?;
    let profile_toml = fs::read_to_string(fixture_path("valid_discord_profile.toml"))?;
    let config = parse_config_toml(&config_toml)?;
    let profile = parse_profile_toml(&profile_toml)?;
    let policy = DestinationPolicy::from_config_and_profile(&config, &profile);

    assert!(!policy.allow_private_destinations());
    assert_eq!(policy.allowed_ports(), &[443]);

    // Empty DNS resolution fails closed with 0x02.
    let empty_err = validate_resolved_ips(&[], 443, &policy)
        .err()
        .ok_or("empty resolution must be rejected")?;
    assert_eq!(empty_err.reason(), SsrfDenialReason::EmptyResolution);
    assert_eq!(
        empty_err.reply_code(),
        Socks5ReplyCode::ConnectionNotAllowed
    );

    // Mixed public + loopback DNS response (rebinding pattern) must be rejected as a whole.
    let mixed = ["93.184.216.34".parse()?, "127.0.0.1".parse()?];
    let mixed_err = validate_resolved_ips(&mixed, 443, &policy)
        .err()
        .ok_or("mixed public+loopback resolution must be rejected")?;
    assert_eq!(mixed_err.reason(), SsrfDenialReason::LoopbackAddress);
    assert_eq!(
        mixed_err.reply_code(),
        Socks5ReplyCode::ConnectionNotAllowed
    );

    // Pure public resolution succeeds and pins the first validated SocketAddr.
    let public = [
        "93.184.216.34".parse()?,
        "2606:2800:21f:cb07:6820:80da:af6b:8b2c".parse()?,
    ];
    let pinned = validate_resolved_ips(&public, 443, &policy)?;
    assert_eq!(pinned, SocketAddr::new(public[0], 443));

    // Port outside profile allowlist (22, 6379, 0) fails with 0x02 even on public IPs.
    for bad_port in [0_u16, 22, 6379] {
        let port_err = validate_destination_ip(public[0], bad_port, &policy)
            .err()
            .ok_or("disallowed port must be rejected")?;
        assert_eq!(port_err.reason(), SsrfDenialReason::PortNotAllowed);
        assert_eq!(port_err.reply_code(), Socks5ReplyCode::ConnectionNotAllowed);
    }

    // SOCKS5 request policy: BIND / UDP ASSOCIATE -> 0x07; literal "127.0.0.1" in ATYP 0x03 -> 0x02.
    let bind_raw = [0x05, 0x02, 0x00, 0x01, 93, 184, 216, 34, 0x01, 0xBB];
    if let ParseStatus::Complete { value: req, .. } = parse_request(&bind_raw)? {
        let err = validate_socks5_request(&req, &policy)
            .err()
            .ok_or("BIND must be rejected")?;
        assert_eq!(err.reason(), SsrfDenialReason::UnsupportedCommand);
        assert_eq!(err.reply_code(), Socks5ReplyCode::CommandNotSupported);
    } else {
        return Err("expected complete SOCKS5 BIND parse".into());
    }

    let mut smuggled_v4 = vec![0x05, 0x01, 0x00, 0x03, 9];
    smuggled_v4.extend_from_slice(b"127.0.0.1");
    smuggled_v4.extend_from_slice(&443_u16.to_be_bytes());
    if let ParseStatus::Complete { value: req, .. } = parse_request(&smuggled_v4)? {
        let err = validate_socks5_request(&req, &policy)
            .err()
            .ok_or("smuggled IPv4 loopback in ATYP 0x03 must be rejected")?;
        assert_eq!(err.reason(), SsrfDenialReason::LoopbackAddress);
        assert_eq!(err.reply_code(), Socks5ReplyCode::ConnectionNotAllowed);
    } else {
        return Err("expected complete SOCKS5 domain parse".into());
    }

    Ok(())
}

#[test]
fn req_v2_s06_resource_budget_and_timeout_invariants() -> Result<(), Box<dyn Error>> {
    assert_eq!(PEEK_BUFFER_BYTES, 16 * 1024);
    assert_eq!(MAX_BLOCKING_THREADS, 16);
    assert_eq!(DNS_CONCURRENCY_LIMIT, 16);
    assert_eq!(MAX_PENDING_HANDSHAKES, 64);
    assert_eq!(BASE_RESERVED_FDS, 64);
    assert_eq!(DEFAULT_MAX_CONNECTIONS, 256);
    assert_eq!(ABSOLUTE_MAX_CONNECTIONS, 1024);

    let budget = ResourceBudget::default();
    assert_eq!(budget.max_connections(), DEFAULT_MAX_CONNECTIONS);
    let no_clamp = effective_max_connections_for_nofile(budget.max_connections(), 1024)?;
    assert_eq!(no_clamp.effective_max_connections, 256);
    assert!(!no_clamp.clamped);

    let clamped = effective_max_connections_for_nofile(1024, 1024)?;
    assert_eq!(clamped.effective_max_connections, 480);
    assert!(clamped.clamped);

    let min_viable = effective_max_connections_for_nofile(1024, 66)?;
    assert_eq!(min_viable.effective_max_connections, 1);
    assert_eq!(min_viable.required_fds, 66);
    for insufficient_nofile in [0_u64, 64, 65] {
        assert!(matches!(
            effective_max_connections_for_nofile(1024, insufficient_nofile),
            Err(CoreError::InvalidResourceBudget(_))
        ));
        assert!(matches!(
            budget.adjust_for_nofile(insufficient_nofile),
            Err(CoreError::InvalidResourceBudget(_))
        ));
    }
    for bad_max in [0_u16, 1025, u16::MAX] {
        assert!(matches!(
            required_fds_for_connections(bad_max),
            Err(CoreError::InvalidResourceBudget(_))
        ));
        assert!(matches!(
            effective_max_connections_for_nofile(bad_max, 4096),
            Err(CoreError::InvalidResourceBudget(_))
        ));
    }

    let timeouts = TimeoutBudget::default();
    assert_eq!(
        timeouts.socks5_handshake_ms(),
        DEFAULT_SOCKS5_HANDSHAKE_TIMEOUT_MS
    );
    assert_eq!(timeouts.dns_ms(), DEFAULT_DNS_TIMEOUT_MS);
    assert_eq!(
        timeouts.upstream_connect_ms(),
        DEFAULT_UPSTREAM_CONNECT_TIMEOUT_MS
    );
    assert_eq!(timeouts.initial_peek_ms(), DEFAULT_INITIAL_PEEK_TIMEOUT_MS);
    assert_eq!(timeouts.half_close_ms(), DEFAULT_HALF_CLOSE_TIMEOUT_MS);
    assert_eq!(timeouts.idle_ms(), DEFAULT_IDLE_TIMEOUT_MS);

    // Exact minimum and maximum boundaries pass for all six timeouts.
    assert!(
        TimeoutBudget::try_new(
            MIN_SOCKS5_HANDSHAKE_TIMEOUT_MS,
            MIN_DNS_TIMEOUT_MS,
            MIN_UPSTREAM_CONNECT_TIMEOUT_MS,
            MIN_INITIAL_PEEK_TIMEOUT_MS,
            MIN_HALF_CLOSE_TIMEOUT_MS,
            MIN_IDLE_TIMEOUT_MS,
        )
        .is_ok()
    );
    assert!(
        TimeoutBudget::try_new(
            MAX_SOCKS5_HANDSHAKE_TIMEOUT_MS,
            MAX_DNS_TIMEOUT_MS,
            MAX_UPSTREAM_CONNECT_TIMEOUT_MS,
            MAX_INITIAL_PEEK_TIMEOUT_MS,
            MAX_HALF_CLOSE_TIMEOUT_MS,
            MAX_IDLE_TIMEOUT_MS,
        )
        .is_ok()
    );

    // Out-of-range (0, min - 1, max + 1, u64::MAX) rejected for every timeout field.
    for invalid_hs in [
        0_u64,
        MIN_SOCKS5_HANDSHAKE_TIMEOUT_MS - 1,
        MAX_SOCKS5_HANDSHAKE_TIMEOUT_MS + 1,
        u64::MAX,
    ] {
        assert!(matches!(
            TimeoutBudget::try_new(invalid_hs, 5_000, 10_000, 2_000, 30_000, 300_000),
            Err(CoreError::InvalidResourceBudget(_))
        ));
    }
    for invalid_dns in [
        0_u64,
        MIN_DNS_TIMEOUT_MS - 1,
        MAX_DNS_TIMEOUT_MS + 1,
        u64::MAX,
    ] {
        assert!(matches!(
            TimeoutBudget::try_new(5_000, invalid_dns, 10_000, 2_000, 30_000, 300_000),
            Err(CoreError::InvalidResourceBudget(_))
        ));
    }
    for invalid_conn in [
        0_u64,
        MIN_UPSTREAM_CONNECT_TIMEOUT_MS - 1,
        MAX_UPSTREAM_CONNECT_TIMEOUT_MS + 1,
        u64::MAX,
    ] {
        assert!(matches!(
            TimeoutBudget::try_new(5_000, 5_000, invalid_conn, 2_000, 30_000, 300_000),
            Err(CoreError::InvalidResourceBudget(_))
        ));
    }
    for invalid_peek in [
        0_u64,
        MIN_INITIAL_PEEK_TIMEOUT_MS - 1,
        MAX_INITIAL_PEEK_TIMEOUT_MS + 1,
        u64::MAX,
    ] {
        assert!(matches!(
            TimeoutBudget::try_new(5_000, 5_000, 10_000, invalid_peek, 30_000, 300_000),
            Err(CoreError::InvalidResourceBudget(_))
        ));
    }
    for invalid_half in [
        0_u64,
        MIN_HALF_CLOSE_TIMEOUT_MS - 1,
        MAX_HALF_CLOSE_TIMEOUT_MS + 1,
        u64::MAX,
    ] {
        assert!(matches!(
            TimeoutBudget::try_new(5_000, 5_000, 10_000, 2_000, invalid_half, 300_000),
            Err(CoreError::InvalidResourceBudget(_))
        ));
    }
    for invalid_idle in [
        0_u64,
        MIN_IDLE_TIMEOUT_MS - 1,
        MAX_IDLE_TIMEOUT_MS + 1,
        u64::MAX,
    ] {
        assert!(matches!(
            TimeoutBudget::try_new(5_000, 5_000, 10_000, 2_000, 30_000, invalid_idle),
            Err(CoreError::InvalidResourceBudget(_))
        ));
    }

    assert!(matches!(
        ResourceBudget::try_new(0, timeouts),
        Err(CoreError::InvalidResourceBudget(_))
    ));
    assert!(matches!(
        ResourceBudget::try_new(ABSOLUTE_MAX_CONNECTIONS + 1, timeouts),
        Err(CoreError::InvalidResourceBudget(_))
    ));

    Ok(())
}

#[test]
fn req_v2_s01_s05_s07_static_error_and_privilege_invariants() {
    assert_eq!(parse_proc_status_euid("Uid:\t1000\t0\t0\t0\n"), Some(0));
    assert_eq!(
        parse_proc_status_euid("Uid:\t1000\t1000\t1000\t1000\n"),
        Some(1000)
    );
    assert_eq!(parse_proc_status_euid("Name:\tdpissoff\n"), None);

    assert!(matches!(
        ensure_non_root_euid(Some(0)),
        Err(CoreError::RootForbidden)
    ));
    assert!(matches!(
        ensure_non_root_euid(None),
        Err(CoreError::PrivilegeCheckFailed)
    ));
    assert!(ensure_non_root_euid(Some(1000)).is_ok());

    assert_eq!(CoreError::RootForbidden.exit_code(), ExitCode::RuntimeError);
    assert_eq!(
        CoreError::PrivilegeCheckFailed.exit_code(),
        ExitCode::RuntimeError
    );
    assert_eq!(
        CoreError::InvalidProfile("x".to_owned()).exit_code(),
        ExitCode::ConfigError
    );

    let proto_err = ProtocolError::InvalidFormat {
        protocol: "http",
        detail: "control byte forbidden",
    };
    assert!(!proto_err.to_string().chars().any(char::is_control));
}
