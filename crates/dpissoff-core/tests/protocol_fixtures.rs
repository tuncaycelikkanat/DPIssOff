#![forbid(unsafe_code)]

use std::error::Error;
use std::fs;
use std::path::PathBuf;

use dpissoff_core::http::{HttpVersion, MAX_HTTP_INSPECT_BYTES, parse_http_request};
use dpissoff_core::protocol::{ParseStatus, ProtocolError};
use dpissoff_core::socks5::{
    MAX_SOCKS5_REQUEST_BYTES, MIN_SOCKS5_REQUEST_BYTES, Socks5Command, Socks5TargetAddr,
    parse_request,
};
use dpissoff_core::tls::{MAX_TLS_INSPECT_BYTES, parse_client_hello};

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

#[test]
fn parses_synthetic_socks5_connect_fixture() -> Result<(), Box<dyn Error>> {
    let text = fs::read_to_string(fixture_path("socks5_connect_synthetic.hex"))?;
    let bytes = decode_hex_fixture(&text)?;
    match parse_request(&bytes)? {
        ParseStatus::Complete { value, consumed } => {
            assert_eq!(consumed, bytes.len());
            assert_eq!(value.command(), Socks5Command::Connect);
            assert!(value.ensure_mvp_supported().is_ok());
            assert_eq!(
                value.addr(),
                &Socks5TargetAddr::Domain("example.com".to_owned())
            );
            assert_eq!(value.port(), 443);
        }
        ParseStatus::Incomplete { .. } => {
            return Err("synthetic SOCKS5 fixture must parse completely".into());
        }
    }

    // Every strict prefix must report Incomplete with a valid total-length hint (> prefix.len()).
    for prefix_len in 0..bytes.len() {
        match parse_request(&bytes[..prefix_len])? {
            ParseStatus::Incomplete {
                needed_hint: Some(hint),
            } => {
                assert!(
                    hint > prefix_len && hint <= bytes.len(),
                    "invalid needed_hint={hint} for prefix_len={prefix_len}"
                );
                if prefix_len <= 4 {
                    assert_eq!(hint, MIN_SOCKS5_REQUEST_BYTES);
                } else {
                    assert_eq!(hint, bytes.len());
                }
            }
            other => {
                return Err(format!(
                    "expected Incomplete with Some hint for prefix_len={prefix_len}, got {other:?}"
                )
                .into());
            }
        }
    }

    // Trailing bytes within MAX_SOCKS5_REQUEST_BYTES are preserved unconsumed.
    let mut with_trailing = bytes.clone();
    with_trailing.extend_from_slice(b"\x16\x03\x01\x00\x05hello");
    assert!(with_trailing.len() <= MAX_SOCKS5_REQUEST_BYTES);
    match parse_request(&with_trailing)? {
        ParseStatus::Complete { consumed, .. } => {
            assert_eq!(consumed, bytes.len());
            assert_eq!(&with_trailing[consumed..], b"\x16\x03\x01\x00\x05hello");
        }
        ParseStatus::Incomplete { .. } => {
            return Err("SOCKS5 fixture with trailing bytes must parse completely".into());
        }
    }

    // Passing a slice larger than MAX_SOCKS5_REQUEST_BYTES fails with InputTooLarge.
    let mut over_cap = bytes;
    over_cap.resize(MAX_SOCKS5_REQUEST_BYTES + 1, 0x00);
    assert!(matches!(
        parse_request(&over_cap),
        Err(ProtocolError::InputTooLarge { .. })
    ));
    Ok(())
}

#[test]
fn parses_synthetic_tls_client_hello_fixture() -> Result<(), Box<dyn Error>> {
    let text = fs::read_to_string(fixture_path("tls_client_hello_synthetic.hex"))?;
    let bytes = decode_hex_fixture(&text)?;
    match parse_client_hello(&bytes)? {
        ParseStatus::Complete { value, consumed } => {
            assert_eq!(consumed, bytes.len());
            assert_eq!(value.record_version(), (3, 1));
            assert_eq!(value.client_version(), (3, 3));
            assert!(value.supported_versions_present());
            assert!(!value.has_ech_extension());
            assert_eq!(value.extension_count(), 2);
            let sni = value.sni().ok_or("missing expected SNI")?;
            assert_eq!(sni.host(), "example.com");
            assert_eq!(sni.span().slice(&bytes), Some(&b"example.com"[..]));
        }
        ParseStatus::Incomplete { .. } => {
            return Err("synthetic TLS ClientHello fixture must parse completely".into());
        }
    }
    Ok(())
}

#[test]
fn parses_synthetic_http_get_fixture() -> Result<(), Box<dyn Error>> {
    let text = fs::read_to_string(fixture_path("http_get_synthetic.http"))?;
    let bytes = normalize_lf_to_crlf(&text);
    match parse_http_request(&bytes)? {
        ParseStatus::Complete { value, consumed } => {
            assert_eq!(consumed, bytes.len());
            assert_eq!(value.method(), "GET");
            assert_eq!(value.target(), "/api/synthetic");
            assert_eq!(value.version(), HttpVersion::Http11);
            assert_eq!(value.header_count(), 3);
            let host = value.host().ok_or("missing expected Host header")?;
            assert_eq!(host.host(), "example.com");
            assert_eq!(host.port(), Some(443));
            assert_eq!(host.span().slice(&bytes), Some(&b"example.com:443"[..]));
        }
        ParseStatus::Incomplete { .. } => {
            return Err("synthetic HTTP fixture must parse completely".into());
        }
    }
    Ok(())
}

#[test]
fn validates_tls_synthetic_fixture_truncation_trailing_and_malformed_variants()
-> Result<(), Box<dyn Error>> {
    let text = fs::read_to_string(fixture_path("tls_client_hello_synthetic.hex"))?;
    let bytes = decode_hex_fixture(&text)?;

    // All truncated prefixes must return Incomplete with a total-byte hint > prefix_len.
    for prefix_len in 0..bytes.len() {
        match parse_client_hello(&bytes[..prefix_len])? {
            ParseStatus::Incomplete {
                needed_hint: Some(hint),
            } => {
                assert!(
                    hint > prefix_len && hint <= bytes.len(),
                    "invalid TLS needed_hint={hint} for prefix_len={prefix_len}"
                );
            }
            other => {
                return Err(format!(
                    "expected Incomplete with Some hint for prefix_len={prefix_len}, got {other:?}"
                )
                .into());
            }
        }
    }

    // Trailing bytes after the single ClientHello record are preserved unconsumed.
    let mut with_trailing = bytes.clone();
    with_trailing.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x01, 0x00]);
    assert!(with_trailing.len() <= MAX_TLS_INSPECT_BYTES);
    match parse_client_hello(&with_trailing)? {
        ParseStatus::Complete { value, consumed } => {
            assert_eq!(consumed, bytes.len());
            assert_eq!(
                &with_trailing[consumed..],
                &[0x17, 0x03, 0x03, 0x00, 0x01, 0x00]
            );
            let sni = value.sni().ok_or("missing SNI")?;
            assert_eq!(sni.span().slice(&with_trailing), Some(&b"example.com"[..]));
        }
        ParseStatus::Incomplete { .. } => {
            return Err("TLS fixture with trailing record must parse completely".into());
        }
    }

    // Structural mutations of the synthetic fixture must be rejected cleanly.
    let mut bad_content_type = bytes.clone();
    bad_content_type[0] = 0x17;
    assert!(matches!(
        parse_client_hello(&bad_content_type),
        Err(ProtocolError::InvalidFormat { .. })
    ));

    let mut bad_record_ver = bytes.clone();
    bad_record_ver[1] = 0x02;
    assert!(matches!(
        parse_client_hello(&bad_record_ver),
        Err(ProtocolError::InvalidVersion { .. })
    ));

    let mut bad_handshake_type = bytes.clone();
    bad_handshake_type[5] = 0x02;
    assert!(matches!(
        parse_client_hello(&bad_handshake_type),
        Err(ProtocolError::InvalidFormat { .. })
    ));

    // Handshake length smaller than enclosing record payload -> InvalidLength.
    let mut short_handshake_len = bytes.clone();
    let orig_hs_len = usize::from(short_handshake_len[8]);
    short_handshake_len[8] = (orig_hs_len - 1) as u8;
    assert!(matches!(
        parse_client_hello(&short_handshake_len),
        Err(ProtocolError::InvalidLength { .. })
    ));

    // Handshake length larger than enclosing record payload -> Unsupported (fragmented).
    let mut fragmented = bytes.clone();
    fragmented[7] = fragmented[7].saturating_add(1);
    assert!(matches!(
        parse_client_hello(&fragmented),
        Err(ProtocolError::Unsupported { .. })
    ));

    // Corrupt client_version (offset 9..11).
    let mut bad_client_ver = bytes.clone();
    bad_client_ver[9] = 0x04;
    assert!(matches!(
        parse_client_hello(&bad_client_ver),
        Err(ProtocolError::InvalidVersion { .. })
    ));

    // Corrupt session_id_len > 32 (offset 43 in standard fixture with 0 session_id).
    let mut bad_sid_len = bytes.clone();
    bad_sid_len[43] = 33;
    assert!(matches!(
        parse_client_hello(&bad_sid_len),
        Err(ProtocolError::InvalidLength { .. })
    ));

    // Corrupt SNI hostname byte to control byte -> InvalidFormat.
    let mut bad_sni_char = bytes;
    let sni_pos = bad_sni_char
        .windows(b"example.com".len())
        .position(|w| w == b"example.com")
        .ok_or("expected example.com in synthetic fixture")?;
    bad_sni_char[sni_pos] = 0x00;
    assert!(parse_client_hello(&bad_sni_char).is_err());

    Ok(())
}

#[test]
fn validates_http_synthetic_fixture_truncation_trailing_and_boundary() -> Result<(), Box<dyn Error>>
{
    let text = fs::read_to_string(fixture_path("http_get_synthetic.http"))?;
    let bytes = normalize_lf_to_crlf(&text);

    // Every strict prefix must return Incomplete { needed_hint: None }.
    for prefix_len in 0..bytes.len() {
        assert_eq!(
            parse_http_request(&bytes[..prefix_len])?,
            ParseStatus::Incomplete { needed_hint: None },
            "unexpected HTTP status for prefix_len={prefix_len}"
        );
    }

    // Trailing body bytes after \r\n\r\n are left uninspected at &input[consumed..].
    let mut with_body = bytes.clone();
    with_body.extend_from_slice(b"{\"uninspected\":true}");
    assert!(with_body.len() <= MAX_HTTP_INSPECT_BYTES);
    match parse_http_request(&with_body)? {
        ParseStatus::Complete { value, consumed } => {
            assert_eq!(consumed, bytes.len());
            assert_eq!(value.header_end_offset(), bytes.len());
            assert_eq!(&with_body[consumed..], b"{\"uninspected\":true}");
        }
        ParseStatus::Incomplete { .. } => {
            return Err("HTTP fixture with trailing body must parse head completely".into());
        }
    }

    // Structural parsing extracts Host metadata even for loopback/private literals without
    // making any authorization or SSRF decision.
    let loopback_req = b"CONNECT 127.0.0.1:22 HTTP/1.1\r\nHost: 127.0.0.1:22\r\n\r\n";
    match parse_http_request(loopback_req)? {
        ParseStatus::Complete { value, .. } => {
            assert_eq!(value.method(), "CONNECT");
            let host = value.host().ok_or("missing Host")?;
            assert_eq!(host.host(), "127.0.0.1");
            assert_eq!(host.port(), Some(22));
        }
        ParseStatus::Incomplete { .. } => {
            return Err("loopback CONNECT head should parse structurally".into());
        }
    }

    Ok(())
}

#[test]
fn validates_synthetic_fixtures_as_binary_fuzz_seeds_not_hex_text() -> Result<(), Box<dyn Error>> {
    // Raw ASCII hex text must never be mistaken for binary wire bytes.
    let socks_hex_text = fs::read(fixture_path("socks5_connect_synthetic.hex"))?;
    let socks_prefix = &socks_hex_text[..socks_hex_text.len().min(MAX_SOCKS5_REQUEST_BYTES)];
    assert!(parse_request(socks_prefix).is_err());

    let tls_hex_text = fs::read(fixture_path("tls_client_hello_synthetic.hex"))?;
    let tls_prefix = &tls_hex_text[..tls_hex_text.len().min(MAX_TLS_INSPECT_BYTES)];
    assert!(parse_client_hello(tls_prefix).is_err());

    // Decoded binary seeds must satisfy all fuzz target invariants.
    let socks_bin = decode_hex_fixture(std::str::from_utf8(&socks_hex_text)?)?;
    if let ParseStatus::Complete { value, consumed } = parse_request(&socks_bin)? {
        assert!((MIN_SOCKS5_REQUEST_BYTES..=MAX_SOCKS5_REQUEST_BYTES).contains(&consumed));
        assert_eq!(consumed, socks_bin.len());
        assert_ne!(value.port(), 0);
    } else {
        return Err("decoded SOCKS5 seed must parse completely".into());
    }

    let tls_bin = decode_hex_fixture(std::str::from_utf8(&tls_hex_text)?)?;
    if let ParseStatus::Complete { value, consumed } = parse_client_hello(&tls_bin)? {
        assert!(consumed > 5 && consumed <= MAX_TLS_INSPECT_BYTES);
        assert_eq!(consumed, tls_bin.len());
        let sni = value.sni().ok_or("TLS seed must carry SNI")?;
        assert!(sni.span().end() <= consumed);
        assert_eq!(sni.span().slice(&tls_bin), Some(&b"example.com"[..]));
    } else {
        return Err("decoded TLS seed must parse completely".into());
    }

    let http_raw = fs::read_to_string(fixture_path("http_get_synthetic.http"))?;
    let http_bin = normalize_lf_to_crlf(&http_raw);
    if let ParseStatus::Complete { value, consumed } = parse_http_request(&http_bin)? {
        assert_eq!(consumed, http_bin.len());
        assert_eq!(consumed, value.header_end_offset());
        let host = value.host().ok_or("HTTP seed must carry Host")?;
        assert!(host.span().end() <= consumed);
        assert_eq!(host.span().slice(&http_bin), Some(&b"example.com:443"[..]));
    } else {
        return Err("CRLF-normalized HTTP seed must parse completely".into());
    }

    Ok(())
}
