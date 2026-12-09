#![forbid(unsafe_code)]

use std::error::Error;
use std::fs;
use std::path::PathBuf;

use dpissoff_core::http::{HttpVersion, parse_http_request};
use dpissoff_core::protocol::ParseStatus;
use dpissoff_core::socks5::{Socks5Command, Socks5TargetAddr, parse_request};
use dpissoff_core::tls::parse_client_hello;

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
