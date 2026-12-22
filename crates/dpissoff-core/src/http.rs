//! Bounded, read-only HTTP/1.x request-line and `Host` header parser
//! (`REQ-V2-F06`, `TEST-V2-U02`).
//!
//! ## Structural Inspection vs. Full HTTP Validation
//! - This module performs **structural request-head inspection** only, up to the
//!   terminating `\r\n\r\n` sequence within [`MAX_HTTP_INSPECT_BYTES`] (`16 KiB`).
//! - It extracts `method`, `request-target`, `HttpVersion` (`HTTP/1.0` or `HTTP/1.1`),
//!   validated `Host` (`+ optional non-zero port`) with exact [`ByteSpan`], `header_count`,
//!   and `header_end_offset`.
//! - It does **not** perform full RFC 9110/9112 HTTP message validation: `Content-Length`,
//!   `Transfer-Encoding` (chunked framing), message bodies, trailers, URI/request-target
//!   form semantics, and cross-header semantic consistency are uninspected. Bytes at
//!   `&input[consumed..]` are untouched.
//!
//! ## Security & Trust Boundary
//! - **Untrusted observational metadata:** [`HttpRequestHead`] and [`HttpHost`] are
//!   derived from untrusted client bytes. A syntactically valid `Host` or `target`
//!   **must never** be treated as an authorization, routing, or destination-trust
//!   decision, and does not replace SSRF filtering, `ports` allowlist enforcement, or
//!   single-resolution DNS rebinding protection (`REQ-V2-S03`).
//! - `HttpHost` may validly contain an IPv4 or IPv6 literal (including loopback/private
//!   addresses); callers must validate resolved destinations independently.
//!
//! ## Unsupported Semantics & Limitations
//! - HTTP/0.9, HTTP/2 (including the `PRI * HTTP/2.0` cleartext preface), and HTTP/3 are
//!   classified explicitly as [`ProtocolError::Unsupported`].
//! - `obs-fold`, bare LF, bare CR, NUL, and control characters in header values are
//!   rejected; `obs-text` (`0x80..=0xFF`) is permitted in non-`Host` header values.
//! - Request smuggling / body-framing discrepancies are outside this head-only,
//!   read-only parser's scope; it never mutates headers or forwards based on framing.

use std::net::Ipv6Addr;

use crate::protocol::{
    ByteSpan, MAX_PROTOCOL_PEEK_BYTES, ParseStatus, ProtocolError, validate_ascii_hostname,
};

/// Maximum inspected HTTP request head window (`16 KiB`).
pub const MAX_HTTP_INSPECT_BYTES: usize = MAX_PROTOCOL_PEEK_BYTES;
/// Maximum allowed HTTP request-line length in bytes (`8 KiB`).
pub const MAX_HTTP_REQUEST_LINE_BYTES: usize = 8 * 1024;
/// Maximum number of header lines accepted in an HTTP/1.x request head.
pub const MAX_HTTP_HEADERS: usize = 100;
/// Maximum allowed length of any single HTTP header line in bytes (`4 KiB`).
pub const MAX_HTTP_HEADER_LINE_BYTES: usize = 4 * 1024;

const HTTP2_PREFACE_PREFIX: &[u8] = b"PRI * HTTP/2.0";

/// Supported HTTP/1.x protocol versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpVersion {
    /// `HTTP/1.0` (`Host` header optional).
    Http10,
    /// `HTTP/1.1` (`Host` header mandatory per RFC 9112 §3.2).
    Http11,
}

impl HttpVersion {
    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http10 => "HTTP/1.0",
            Self::Http11 => "HTTP/1.1",
        }
    }
}

/// Validated `Host` header target (`host[:port]`) and its wire byte span.
///
/// Observational metadata only: a valid `HttpHost` does **not** imply destination trust,
/// SSRF safety, or policy authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpHost {
    host: String,
    port: Option<u16>,
    span: ByteSpan,
}

impl HttpHost {
    /// Normalized lowercase ASCII hostname, IPv4 literal, or bracketed IPv6 literal (`[...]` ).
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Optional explicit non-zero port from `Host: <host>:<port>`.
    #[must_use]
    pub const fn port(&self) -> Option<u16> {
        self.port
    }

    /// Exact `[start, end)` byte offset of the trimmed `Host` value inside `input`.
    #[must_use]
    pub const fn span(&self) -> ByteSpan {
        self.span
    }
}

/// Parsed structural HTTP/1.x request head up to `\r\n\r\n`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequestHead {
    method: String,
    target: String,
    version: HttpVersion,
    host: Option<HttpHost>,
    header_count: usize,
    header_end_offset: usize,
}

impl HttpRequestHead {
    /// HTTP request method token (e.g. `GET`, `POST`, `CONNECT`).
    #[must_use]
    pub fn method(&self) -> &str {
        &self.method
    }

    /// Raw request-target token (visible ASCII).
    #[must_use]
    pub fn target(&self) -> &str {
        &self.target
    }

    /// Parsed HTTP/1.x version.
    #[must_use]
    pub const fn version(&self) -> HttpVersion {
        self.version
    }

    /// Validated `Host` header, if present (`Some` guaranteed for `HTTP/1.1`).
    #[must_use]
    pub const fn host(&self) -> Option<&HttpHost> {
        self.host.as_ref()
    }

    /// Number of parsed header lines (excluding the request-line).
    #[must_use]
    pub const fn header_count(&self) -> usize {
        self.header_count
    }

    /// Byte offset immediately following the terminating `\r\n\r\n` sequence.
    #[must_use]
    pub const fn header_end_offset(&self) -> usize {
        self.header_end_offset
    }
}

/// Structurally parses an HTTP/1.x request head within [`MAX_HTTP_INSPECT_BYTES`].
///
/// Inspects only up to `\r\n\r\n`, returning `ParseStatus::Incomplete { needed_hint: None }`
/// when the delimiter has not yet arrived. Parsed metadata is untrusted observational
/// data and must not be used directly for authorization or destination-trust decisions.
pub fn parse_http_request(input: &[u8]) -> Result<ParseStatus<HttpRequestHead>, ProtocolError> {
    if input.len() > MAX_HTTP_INSPECT_BYTES {
        return Err(ProtocolError::InputTooLarge {
            actual: input.len(),
            max: MAX_HTTP_INSPECT_BYTES,
        });
    }
    if input.is_empty() {
        return Ok(ParseStatus::Incomplete { needed_hint: None });
    }
    if input.starts_with(HTTP2_PREFACE_PREFIX) {
        return Err(ProtocolError::Unsupported {
            protocol: "http",
            detail: "HTTP/2 cleartext preface is unsupported",
        });
    }

    let head_end = match scan_for_head_end(input)? {
        Some(end) => end,
        None => return Ok(ParseStatus::Incomplete { needed_hint: None }),
    };

    let head_bytes =
        input
            .get(..head_end.saturating_sub(4))
            .ok_or(ProtocolError::InvalidLength {
                protocol: "http",
                detail: "invalid HTTP head slice bounds",
            })?;

    let mut pos = 0_usize;
    let first_crlf = find_crlf(head_bytes, 0);
    let req_line_end = first_crlf.unwrap_or(head_bytes.len());
    let req_line = head_bytes
        .get(pos..req_line_end)
        .ok_or(ProtocolError::InvalidLength {
            protocol: "http",
            detail: "request-line bounds error",
        })?;
    if req_line.len() > MAX_HTTP_REQUEST_LINE_BYTES {
        return Err(ProtocolError::LimitExceeded {
            protocol: "http",
            detail: "HTTP request-line exceeds 8 KiB limit",
        });
    }
    let (method, target, version) = parse_request_line(req_line)?;

    let mut host: Option<HttpHost> = None;
    let mut header_count = 0_usize;

    if let Some(crlf_pos) = first_crlf {
        pos = crlf_pos.saturating_add(2);
        while pos <= head_bytes.len() {
            let line_end = find_crlf(head_bytes, pos).unwrap_or(head_bytes.len());
            let line = head_bytes
                .get(pos..line_end)
                .ok_or(ProtocolError::InvalidLength {
                    protocol: "http",
                    detail: "header line bounds error",
                })?;
            if line.is_empty() {
                return Err(ProtocolError::InvalidFormat {
                    protocol: "http",
                    detail: "unexpected empty line inside HTTP header block",
                });
            }
            if line.len() > MAX_HTTP_HEADER_LINE_BYTES {
                return Err(ProtocolError::LimitExceeded {
                    protocol: "http",
                    detail: "HTTP header line exceeds 4 KiB limit",
                });
            }
            header_count = header_count
                .checked_add(1)
                .ok_or(ProtocolError::LimitExceeded {
                    protocol: "http",
                    detail: "HTTP header count overflow",
                })?;
            if header_count > MAX_HTTP_HEADERS {
                return Err(ProtocolError::LimitExceeded {
                    protocol: "http",
                    detail: "HTTP header count exceeds 100 limit",
                });
            }

            if line[0] == b' ' || line[0] == b'\t' {
                return Err(ProtocolError::InvalidFormat {
                    protocol: "http",
                    detail: "obsolete line folding (obs-fold) is forbidden",
                });
            }

            let colon_pos =
                line.iter()
                    .position(|&b| b == b':')
                    .ok_or(ProtocolError::InvalidFormat {
                        protocol: "http",
                        detail: "header line missing ':' separator",
                    })?;
            let name = &line[..colon_pos];
            if !is_valid_token(name) {
                return Err(ProtocolError::InvalidFormat {
                    protocol: "http",
                    detail: "invalid HTTP header field name",
                });
            }
            let raw_val = &line[colon_pos.saturating_add(1)..];
            let (trim_start, trim_end) = trim_ows_bounds(raw_val);
            let val_slice = &raw_val[trim_start..trim_end];
            validate_header_value_bytes(val_slice)?;

            if name.eq_ignore_ascii_case(b"host") {
                if host.is_some() {
                    return Err(ProtocolError::InvalidFormat {
                        protocol: "http",
                        detail: "duplicate Host header is forbidden",
                    });
                }
                let abs_start = pos
                    .checked_add(colon_pos)
                    .and_then(|v| v.checked_add(1))
                    .and_then(|v| v.checked_add(trim_start))
                    .ok_or(ProtocolError::InvalidLength {
                        protocol: "http",
                        detail: "Host span start overflow",
                    })?;
                let abs_end =
                    abs_start
                        .checked_add(val_slice.len())
                        .ok_or(ProtocolError::InvalidLength {
                            protocol: "http",
                            detail: "Host span end overflow",
                        })?;
                let span =
                    ByteSpan::new(abs_start, abs_end).ok_or(ProtocolError::InvalidLength {
                        protocol: "http",
                        detail: "invalid Host byte span",
                    })?;
                host = Some(parse_host_value(val_slice, span)?);
            }

            if line_end == head_bytes.len() {
                break;
            }
            pos = line_end.saturating_add(2);
        }
    }

    if version == HttpVersion::Http11 && host.is_none() {
        return Err(ProtocolError::InvalidFormat {
            protocol: "http",
            detail: "HTTP/1.1 request requires a Host header",
        });
    }

    Ok(ParseStatus::Complete {
        value: HttpRequestHead {
            method,
            target,
            version,
            host,
            header_count,
            header_end_offset: head_end,
        },
        consumed: head_end,
    })
}

fn scan_for_head_end(input: &[u8]) -> Result<Option<usize>, ProtocolError> {
    let mut i = 0_usize;
    let mut first_line_checked = false;

    while i < input.len() {
        let b = input[i];
        match b {
            0x00 => {
                return Err(ProtocolError::InvalidFormat {
                    protocol: "http",
                    detail: "NUL byte forbidden in HTTP request head",
                });
            }
            b'\n' => {
                return Err(ProtocolError::InvalidFormat {
                    protocol: "http",
                    detail: "bare LF forbidden in HTTP/1.x request head",
                });
            }
            b'\r' => {
                let Some(&next) = input.get(i.saturating_add(1)) else {
                    return Ok(None);
                };
                if next != b'\n' {
                    return Err(ProtocolError::InvalidFormat {
                        protocol: "http",
                        detail: "bare CR without LF is forbidden in HTTP/1.x",
                    });
                }
                if !first_line_checked {
                    if i > MAX_HTTP_REQUEST_LINE_BYTES {
                        return Err(ProtocolError::LimitExceeded {
                            protocol: "http",
                            detail: "HTTP request-line exceeds 8 KiB limit",
                        });
                    }
                    first_line_checked = true;
                }
                if input.get(i..i.saturating_add(4)) == Some(b"\r\n\r\n") {
                    return Ok(Some(i.saturating_add(4)));
                }
                i = i.saturating_add(2);
                continue;
            }
            0x09 | 0x20..=0x7E => {}
            0x80..=0xFF => {
                // Allowed only as obs-text inside header values if strict CTL rules hold;
                // checked again per field.
            }
            _ => {
                return Err(ProtocolError::InvalidFormat {
                    protocol: "http",
                    detail: "control byte forbidden in HTTP/1.x request head",
                });
            }
        }
        i = i.saturating_add(1);
    }

    if !first_line_checked && input.len() > MAX_HTTP_REQUEST_LINE_BYTES {
        return Err(ProtocolError::LimitExceeded {
            protocol: "http",
            detail: "HTTP request-line exceeds 8 KiB limit",
        });
    }
    Ok(None)
}

fn find_crlf(buf: &[u8], start: usize) -> Option<usize> {
    let slice = buf.get(start..)?;
    slice
        .windows(2)
        .position(|w| w == b"\r\n")
        .map(|rel| start.saturating_add(rel))
}

fn parse_request_line(line: &[u8]) -> Result<(String, String, HttpVersion), ProtocolError> {
    let first_sp = line
        .iter()
        .position(|&b| b == b' ')
        .ok_or(ProtocolError::InvalidFormat {
            protocol: "http",
            detail: "request-line missing first space delimiter",
        })?;
    let method_bytes = &line[..first_sp];
    if method_bytes.is_empty() || method_bytes.len() > 32 || !is_valid_token(method_bytes) {
        return Err(ProtocolError::InvalidFormat {
            protocol: "http",
            detail: "invalid HTTP request method token",
        });
    }

    let rest = &line[first_sp.saturating_add(1)..];
    let second_sp = rest
        .iter()
        .position(|&b| b == b' ')
        .ok_or(ProtocolError::InvalidFormat {
            protocol: "http",
            detail: "request-line missing second space delimiter",
        })?;
    let target_bytes = &rest[..second_sp];
    if target_bytes.is_empty() || !target_bytes.iter().all(|&b| (0x21..=0x7E).contains(&b)) {
        return Err(ProtocolError::InvalidFormat {
            protocol: "http",
            detail: "invalid HTTP request-target bytes",
        });
    }

    let version_bytes = &rest[second_sp.saturating_add(1)..];
    let version = match version_bytes {
        b"HTTP/1.0" => HttpVersion::Http10,
        b"HTTP/1.1" => HttpVersion::Http11,
        b"HTTP/2.0" | b"HTTP/3.0" | b"HTTP/0.9" => {
            return Err(ProtocolError::Unsupported {
                protocol: "http",
                detail: "only HTTP/1.0 and HTTP/1.1 versions are supported",
            });
        }
        _ => {
            return Err(ProtocolError::InvalidFormat {
                protocol: "http",
                detail: "malformed HTTP version token",
            });
        }
    };

    let method = std::str::from_utf8(method_bytes)
        .map_err(|_| ProtocolError::InvalidFormat {
            protocol: "http",
            detail: "non-UTF8 method",
        })?
        .to_owned();
    let target = std::str::from_utf8(target_bytes)
        .map_err(|_| ProtocolError::InvalidFormat {
            protocol: "http",
            detail: "non-UTF8 request-target",
        })?
        .to_owned();
    Ok((method, target, version))
}

fn is_valid_token(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().all(|&b| is_tchar(b))
}

const fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn trim_ows_bounds(bytes: &[u8]) -> (usize, usize) {
    let start = bytes
        .iter()
        .position(|&b| b != b' ' && b != b'\t')
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|&b| b != b' ' && b != b'\t')
        .map_or(start, |idx| idx.saturating_add(1));
    (start, end)
}

fn validate_header_value_bytes(bytes: &[u8]) -> Result<(), ProtocolError> {
    for &b in bytes {
        if b != b'\t' && (b < 0x20 || b == 0x7F) {
            return Err(ProtocolError::InvalidFormat {
                protocol: "http",
                detail: "control byte forbidden in HTTP header value",
            });
        }
    }
    Ok(())
}

fn parse_host_value(bytes: &[u8], span: ByteSpan) -> Result<HttpHost, ProtocolError> {
    if bytes.is_empty() {
        return Err(ProtocolError::InvalidLength {
            protocol: "http",
            detail: "Host header value cannot be empty",
        });
    }
    if bytes[0] == b'[' {
        let close_idx =
            bytes
                .iter()
                .position(|&b| b == b']')
                .ok_or(ProtocolError::InvalidFormat {
                    protocol: "http",
                    detail: "unclosed IPv6 literal in Host header",
                })?;
        let ip6_bytes = &bytes[1..close_idx];
        let ip6_str = std::str::from_utf8(ip6_bytes).map_err(|_| ProtocolError::InvalidFormat {
            protocol: "http",
            detail: "non-UTF8 IPv6 literal in Host header",
        })?;
        let ip6: Ipv6Addr = ip6_str.parse().map_err(|_| ProtocolError::InvalidFormat {
            protocol: "http",
            detail: "invalid IPv6 address in Host header",
        })?;
        let rest = &bytes[close_idx.saturating_add(1)..];
        let port = if rest.is_empty() {
            None
        } else if let Some(port_bytes) = rest.strip_prefix(b":") {
            Some(parse_nonzero_port(port_bytes)?)
        } else {
            return Err(ProtocolError::InvalidFormat {
                protocol: "http",
                detail: "unexpected trailing bytes after bracketed IPv6 Host",
            });
        };
        return Ok(HttpHost {
            host: format!("[{ip6}]"),
            port,
            span,
        });
    }

    if let Some(colon_idx) = bytes.iter().position(|&b| b == b':') {
        let host_bytes = &bytes[..colon_idx];
        let port_bytes = &bytes[colon_idx.saturating_add(1)..];
        if port_bytes.contains(&b':') {
            return Err(ProtocolError::InvalidFormat {
                protocol: "http",
                detail: "multiple ':' separators without IPv6 brackets in Host",
            });
        }
        let host = validate_ascii_hostname(host_bytes, "http")?;
        let port = parse_nonzero_port(port_bytes)?;
        Ok(HttpHost {
            host,
            port: Some(port),
            span,
        })
    } else {
        let host = validate_ascii_hostname(bytes, "http")?;
        Ok(HttpHost {
            host,
            port: None,
            span,
        })
    }
}

fn parse_nonzero_port(bytes: &[u8]) -> Result<u16, ProtocolError> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return Err(ProtocolError::InvalidFormat {
            protocol: "http",
            detail: "Host port must consist of ASCII digits",
        });
    }
    let port_str = std::str::from_utf8(bytes).map_err(|_| ProtocolError::InvalidFormat {
        protocol: "http",
        detail: "Host port must be UTF-8",
    })?;
    let port: u16 = port_str.parse().map_err(|_| ProtocolError::InvalidFormat {
        protocol: "http",
        detail: "Host port out of u16 range",
    })?;
    if port == 0 {
        return Err(ProtocolError::InvalidFormat {
            protocol: "http",
            detail: "Host port cannot be zero",
        });
    }
    Ok(port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_minimal_http10_and_complete_http11_requests() {
        let minimal = b"GET / HTTP/1.0\r\n\r\n";
        let res_min = parse_http_request(minimal);
        assert!(matches!(
            res_min,
            Ok(ParseStatus::Complete { consumed: 18, .. })
        ));
        if let Ok(ParseStatus::Complete { value, .. }) = res_min {
            assert_eq!(value.method(), "GET");
            assert_eq!(value.target(), "/");
            assert_eq!(value.version(), HttpVersion::Http10);
            assert!(value.host().is_none());
            assert_eq!(value.header_count(), 0);
            assert_eq!(value.header_end_offset(), minimal.len());
        }

        let full = b"POST /api/v9/ping HTTP/1.1\r\nHost:   Discord.COM:8443 \r\nUser-Agent: test\r\n\r\nBODY";
        let res_full = parse_http_request(full);
        assert!(matches!(res_full, Ok(ParseStatus::Complete { .. })));
        if let Ok(ParseStatus::Complete { value, consumed }) = res_full {
            assert_eq!(consumed, full.len() - 4);
            assert_eq!(value.method(), "POST");
            assert_eq!(value.target(), "/api/v9/ping");
            assert_eq!(value.version(), HttpVersion::Http11);
            assert_eq!(value.header_count(), 2);
            if let Some(host) = value.host() {
                assert_eq!(host.host(), "discord.com");
                assert_eq!(host.port(), Some(8443));
                assert_eq!(host.span().slice(full), Some(&b"Discord.COM:8443"[..]));
            }
        }

        // Bracketed IPv6 Host
        let v6_req = b"GET /health HTTP/1.1\r\nHost: [2001:DB8::1]:8080\r\n\r\n";
        if let Ok(ParseStatus::Complete { value, .. }) = parse_http_request(v6_req) {
            if let Some(host) = value.host() {
                assert_eq!(host.host(), "[2001:db8::1]");
                assert_eq!(host.port(), Some(8080));
            }
        }
    }

    #[test]
    fn handles_incomplete_invalid_unsupported_boundaries_and_binary_inputs() {
        assert!(matches!(
            parse_http_request(b""),
            Ok(ParseStatus::Incomplete { .. })
        ));
        assert!(matches!(
            parse_http_request(b"GET / HTTP/1.1\r\nHost: example.com\r\n"),
            Ok(ParseStatus::Incomplete { .. })
        ));

        // HTTP/2 preface & unsupported versions
        assert!(matches!(
            parse_http_request(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"),
            Err(ProtocolError::Unsupported { .. })
        ));
        assert!(matches!(
            parse_http_request(b"GET / HTTP/2.0\r\nHost: example.com\r\n\r\n"),
            Err(ProtocolError::Unsupported { .. })
        ));

        // Invalid syntax: bare LF, obs-fold, whitespace before ':', duplicate Host, missing Host in 1.1, bad ports
        for invalid in [
            &b"GET / HTTP/1.1\nHost: example.com\r\n\r\n"[..],
            b"GET / HTTP/1.1\rHost: example.com\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: example.com\r\n folded: 1\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost : example.com\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n\r\n",
            b"GET / HTTP/1.1\r\nUser-Agent: x\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: example.com:0\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: example.com:65536\r\n\r\n",
            b"GET / HTTP/1.1\r\n\0: x\r\n\r\n",
        ] {
            assert!(
                parse_http_request(invalid).is_err(),
                "expected HTTP error for {invalid:?}"
            );
        }

        // > 100 headers -> LimitExceeded
        let mut many_headers = b"GET / HTTP/1.1\r\nHost: example.com\r\n".to_vec();
        for i in 0..MAX_HTTP_HEADERS {
            many_headers.extend_from_slice(format!("X-H{i}: 1\r\n").as_bytes());
        }
        many_headers.extend_from_slice(b"\r\n");
        assert!(matches!(
            parse_http_request(&many_headers),
            Err(ProtocolError::LimitExceeded { .. })
        ));

        // Request-line > 8 KiB -> LimitExceeded
        let long_target = format!(
            "GET /{} HTTP/1.1\r\nHost: a.com\r\n\r\n",
            "a".repeat(MAX_HTTP_REQUEST_LINE_BYTES)
        );
        assert!(matches!(
            parse_http_request(long_target.as_bytes()),
            Err(ProtocolError::LimitExceeded { .. })
        ));

        // Exact 16 KiB request head (3 headers padded cleanly inside 4 KiB line caps)
        let prefix = b"GET / HTTP/1.1\r\nHost: example.com\r\n";
        let mut exact_max = prefix.to_vec();
        for pad_idx in 0..4 {
            let hdr_prefix = format!("X-Pad-{pad_idx}: ");
            let needed =
                (MAX_HTTP_INSPECT_BYTES - exact_max.len() - 2).saturating_sub(hdr_prefix.len() + 2);
            let chunk = needed.min(MAX_HTTP_HEADER_LINE_BYTES - hdr_prefix.len() - 2);
            exact_max.extend_from_slice(hdr_prefix.as_bytes());
            exact_max.extend(std::iter::repeat_n(b'p', chunk));
            exact_max.extend_from_slice(b"\r\n");
            if exact_max.len() + 2 == MAX_HTTP_INSPECT_BYTES {
                break;
            }
        }
        exact_max.extend_from_slice(b"\r\n");
        assert_eq!(exact_max.len(), MAX_HTTP_INSPECT_BYTES);
        assert!(matches!(
            parse_http_request(&exact_max),
            Ok(ParseStatus::Complete { .. })
        ));

        let mut oversized = exact_max;
        oversized.push(b'x');
        assert!(matches!(
            parse_http_request(&oversized),
            Err(ProtocolError::InputTooLarge { .. })
        ));

        // Arbitrary binary noise produces safe error output
        let binary = [0x16_u8, 0x03, 0x01, 0x00, 0x1B, 0x7F, 0xFF];
        if let Err(err) = parse_http_request(&binary) {
            assert!(!err.to_string().chars().any(char::is_control));
        }
    }

    #[test]
    fn covers_request_line_and_header_validation_edges() {
        // Control byte in request head
        assert!(parse_http_request(b"GET / HTTP/1.1\r\nHost: a\x01b\r\n\r\n").is_err());
        // Overlong request-line without CRLF (> 8 KiB)
        let mut long_line = vec![b'A'; MAX_HTTP_REQUEST_LINE_BYTES + 16];
        long_line[0..4].copy_from_slice(b"GET ");
        assert!(matches!(
            parse_http_request(&long_line),
            Err(ProtocolError::LimitExceeded { .. })
        ));
        // Bad method (>32 chars), missing space, bad target byte, bad version token
        let long_method = format!("{} / HTTP/1.1\r\nHost: a\r\n\r\n", "A".repeat(35));
        assert!(parse_http_request(long_method.as_bytes()).is_err());
        assert!(parse_http_request(b"GET\r\nHost: a\r\n\r\n").is_err());
        assert!(parse_http_request(b"GET /a HTTP/1.1\r\nHost: a\r\n\r\n").is_ok());
        assert!(parse_http_request(b"GET /\x7f HTTP/1.1\r\nHost: a\r\n\r\n").is_err());
        assert!(parse_http_request(b"GET / HTTP/9.9\r\nHost: a\r\n\r\n").is_err());
        assert!(parse_http_request(b"GET / HTTP/0.9\r\nHost: a\r\n\r\n").is_err());
        assert!(parse_http_request(b"GET / HTTP/3.0\r\nHost: a\r\n\r\n").is_err());
        assert!(parse_http_request(b"GET / HTTP/1.1\r\nHost: a\x80b\r\n\r\n").is_err());
        assert!(
            parse_http_request(b"GET / HTTP/1.1\r\nX-Test: val\x80\r\nHost: a.com\r\n\r\n").is_ok()
        );
    }

    #[test]
    fn covers_host_header_ipv6_port_and_limit_errors() {
        // Unclosed IPv6 bracket, non-UTF8 IPv6, invalid IPv6, trailing junk after bracket
        assert!(parse_http_request(b"GET / HTTP/1.1\r\nHost: [2001:db8::1\r\n\r\n").is_err());
        assert!(parse_http_request(b"GET / HTTP/1.1\r\nHost: [\x80]\r\n\r\n").is_err());
        assert!(parse_http_request(b"GET / HTTP/1.1\r\nHost: [not-ipv6]\r\n\r\n").is_err());
        assert!(parse_http_request(b"GET / HTTP/1.1\r\nHost: [::1]junk\r\n\r\n").is_err());
        assert!(parse_http_request(b"GET / HTTP/1.1\r\nHost: [::1]\r\n\r\n").is_ok());

        // Multiple colons without brackets, empty/non-digit/overflow/zero port, empty Host
        assert!(parse_http_request(b"GET / HTTP/1.1\r\nHost: 2001:db8::1\r\n\r\n").is_err());
        assert!(parse_http_request(b"GET / HTTP/1.1\r\nHost: example.com:\r\n\r\n").is_err());
        assert!(parse_http_request(b"GET / HTTP/1.1\r\nHost: example.com:abc\r\n\r\n").is_err());
        assert!(parse_http_request(b"GET / HTTP/1.1\r\nHost: example.com:99999\r\n\r\n").is_err());
        assert!(parse_http_request(b"GET / HTTP/1.1\r\nHost: example.com:0\r\n\r\n").is_err());
        assert!(parse_http_request(b"GET / HTTP/1.1\r\nHost:   \r\n\r\n").is_err());

        // Duplicate Host headers rejected; invalid header name / missing colon rejected
        assert!(
            parse_http_request(b"GET / HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n\r\n").is_err()
        );
        assert!(parse_http_request(b"GET / HTTP/1.1\r\nNoColon\r\n\r\n").is_err());
        assert!(parse_http_request(b"GET / HTTP/1.1\r\nBad Name: v\r\n\r\n").is_err());

        // Exceeding MAX_HTTP_HEADERS (100) rejected
        let mut many_hdrs = b"GET / HTTP/1.1\r\n".to_vec();
        for i in 0..101 {
            many_hdrs.extend_from_slice(format!("X-H{i}: v\r\n").as_bytes());
        }
        many_hdrs.extend_from_slice(b"\r\n");
        assert!(matches!(
            parse_http_request(&many_hdrs),
            Err(ProtocolError::LimitExceeded { .. })
        ));

        // Request-line edge cases: HTTP/2.0 unsupported, empty target, missing second space
        assert!(matches!(
            parse_http_request(b"GET / HTTP/2.0\r\nHost: a.com\r\n\r\n"),
            Err(ProtocolError::Unsupported { .. })
        ));
        assert!(parse_http_request(b"GET  HTTP/1.1\r\nHost: a.com\r\n\r\n").is_err());
        assert!(parse_http_request(b"GET /\r\nHost: a.com\r\n\r\n").is_err());
        // Overlong header line (> 8 KiB) triggers LimitExceeded
        let mut long_hdr = b"GET / HTTP/1.1\r\nX-Long: ".to_vec();
        long_hdr.extend(std::iter::repeat_n(b'a', 9000));
        long_hdr.extend_from_slice(b"\r\n\r\n");
        assert!(matches!(
            parse_http_request(&long_hdr),
            Err(ProtocolError::LimitExceeded { .. })
        ));
    }
}
