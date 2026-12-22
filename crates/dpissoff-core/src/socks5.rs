//! Bounded RFC 1928 SOCKS5 greeting and request parser (`REQ-V2-F03`, `TEST-V2-U03`).
//!
//! Supported MVP subset:
//! - Authentication negotiation: `NO AUTHENTICATION REQUIRED` (`0x00`) among offered methods.
//! - Commands: `CONNECT` (`0x01`) supported; `BIND` (`0x02`) and `UDP ASSOCIATE` (`0x03`)
//!   are decoded and classified as unsupported in MVP (`Socks5ReplyCode::CommandNotSupported = 0x07`).
//! - Address types: IPv4 (`0x01`), ASCII domain name (`0x03`), IPv6 (`0x04`).
//!
//! ## Buffer & Boundary Contract
//! - `parse_greeting` enforces `input.len() <= MAX_SOCKS5_GREETING_BYTES` (`257` bytes).
//! - `parse_request` enforces `input.len() <= MAX_SOCKS5_REQUEST_BYTES` (`262` bytes).
//! - Callers reading into a larger shared buffer (such as a `16 KiB` peek buffer) MUST pass a
//!   prefix slice capped at the respective `MAX_SOCKS5_*` constant; passing an uncapped larger
//!   slice returns [`ProtocolError::InputTooLarge`].
//! - Within those bounds, trailing/pipelined bytes after a complete message are preserved
//!   unconsumed at `&input[consumed..]`.
//! - `ParseStatus::Incomplete { needed_hint: Some(n) }` always reports the minimum **total**
//!   bytes from offset `0` (`n > input.len()`).

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::protocol::{ParseStatus, ProtocolError, validate_ascii_hostname};

/// RFC 1928 SOCKS protocol version `5`.
pub const SOCKS5_VERSION: u8 = 0x05;
/// RFC 1928 authentication method: `NO AUTHENTICATION REQUIRED`.
pub const AUTH_METHOD_NO_AUTH: u8 = 0x00;
/// RFC 1928 authentication reply: `NO ACCEPTABLE METHODS`.
pub const AUTH_METHOD_NO_ACCEPTABLE: u8 = 0xFF;

/// Minimum SOCKS5 client greeting length (`VER + NMETHODS(1) + 1 method`).
pub const MIN_SOCKS5_GREETING_BYTES: usize = 3;
/// Maximum SOCKS5 client greeting length (`VER + NMETHODS + 255 methods`).
pub const MAX_SOCKS5_GREETING_BYTES: usize = 257;
/// Minimum SOCKS5 request length (`VER + CMD + RSV + ATYP_DOMAIN + LEN(1) + 1-byte host + PORT(2)`).
pub const MIN_SOCKS5_REQUEST_BYTES: usize = 8;
/// Maximum SOCKS5 request length (`VER + CMD + RSV + ATYP + 1-byte len + 255 + 2-byte port`).
pub const MAX_SOCKS5_REQUEST_BYTES: usize = 262;

const CMD_CONNECT: u8 = 0x01;
const CMD_BIND: u8 = 0x02;
const CMD_UDP_ASSOCIATE: u8 = 0x03;

const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

/// Parsed RFC 1928 client authentication method selection greeting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socks5Greeting {
    methods: Vec<u8>,
}

impl Socks5Greeting {
    /// Returns the raw method identifiers offered by the client (`1..=255`).
    #[must_use]
    pub fn methods(&self) -> &[u8] {
        &self.methods
    }

    /// Returns `true` if `NO AUTHENTICATION REQUIRED` (`0x00`) was offered.
    #[must_use]
    pub fn supports_no_auth(&self) -> bool {
        self.methods.contains(&AUTH_METHOD_NO_AUTH)
    }

    /// Selects the deterministic server authentication method response byte (`0x00` or `0xFF`).
    #[must_use]
    pub fn selected_method(&self) -> u8 {
        if self.supports_no_auth() {
            AUTH_METHOD_NO_AUTH
        } else {
            AUTH_METHOD_NO_ACCEPTABLE
        }
    }
}

/// RFC 1928 SOCKS5 request commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Socks5Command {
    /// TCP `CONNECT` (`0x01`) — supported in MVP.
    Connect,
    /// `BIND` (`0x02`) — unsupported in MVP (`0x07`).
    Bind,
    /// `UDP ASSOCIATE` (`0x03`) — unsupported in MVP (`0x07`).
    UdpAssociate,
}

impl Socks5Command {
    /// Returns `true` only for [`Self::Connect`].
    #[must_use]
    pub const fn is_supported_in_mvp(self) -> bool {
        matches!(self, Self::Connect)
    }
}

/// Canonical RFC 1928 `REP` codes referenced by DPIssOff MVP policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Socks5ReplyCode {
    /// Connection succeeded (`0x00`).
    Succeeded = 0x00,
    /// General SOCKS server failure (`0x01`, internal quota/task abort).
    GeneralFailure = 0x01,
    /// Connection not allowed by ruleset (`0x02`, SSRF or port policy denial).
    ConnectionNotAllowed = 0x02,
    /// Network unreachable (`0x03`, upstream connect ENETUNREACH).
    NetworkUnreachable = 0x03,
    /// Host unreachable / DNS resolution timeout or failure (`0x04`).
    HostUnreachable = 0x04,
    /// Connection refused (`0x05`, upstream connect ECONNREFUSED).
    ConnectionRefused = 0x05,
    /// TTL expired / upstream connect timeout (`0x06`).
    TtlExpired = 0x06,
    /// Command not supported (`0x07`, e.g. `BIND` or `UDP ASSOCIATE`).
    CommandNotSupported = 0x07,
    /// Address type not supported (`0x08`).
    AddressTypeNotSupported = 0x08,
}

impl Socks5ReplyCode {
    /// Raw RFC 1928 reply byte.
    #[must_use]
    pub const fn as_byte(self) -> u8 {
        self as u8
    }
}

/// Parsed SOCKS5 destination address (`ATYP`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Socks5TargetAddr {
    /// IPv4 address (`ATYP 0x01`).
    Ipv4(Ipv4Addr),
    /// Validated ASCII domain hostname (`ATYP 0x03`, lowercase).
    Domain(String),
    /// IPv6 address (`ATYP 0x04`).
    Ipv6(Ipv6Addr),
}

/// Parsed RFC 1928 SOCKS5 request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socks5Request {
    command: Socks5Command,
    addr: Socks5TargetAddr,
    port: u16,
}

impl Socks5Request {
    /// Requested SOCKS5 command.
    #[must_use]
    pub const fn command(&self) -> Socks5Command {
        self.command
    }

    /// Validated destination address.
    #[must_use]
    pub const fn addr(&self) -> &Socks5TargetAddr {
        &self.addr
    }

    /// Non-zero destination TCP port in host byte order.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Constructs a validated `CONNECT` [`Socks5Request`] from an address and non-zero port.
    pub fn new_connect(addr: Socks5TargetAddr, port: u16) -> Result<Self, ProtocolError> {
        if port == 0 {
            return Err(ProtocolError::InvalidFormat {
                protocol: "socks5",
                detail: "destination port must be non-zero",
            });
        }
        let validated_addr = match addr {
            Socks5TargetAddr::Domain(domain) => {
                if domain.is_empty() || domain.len() > 255 {
                    return Err(ProtocolError::InvalidLength {
                        protocol: "socks5",
                        detail: "domain length must be 1..=255 bytes",
                    });
                }
                Socks5TargetAddr::Domain(validate_ascii_hostname(domain.as_bytes(), "socks5")?)
            }
            other => other,
        };
        Ok(Self {
            command: Socks5Command::Connect,
            addr: validated_addr,
            port,
        })
    }

    /// Enforces MVP command restriction, returning `ProtocolError::Unsupported`
    /// (`CommandNotSupported = 0x07`) for `BIND` and `UDP ASSOCIATE`.
    pub const fn ensure_mvp_supported(&self) -> Result<(), ProtocolError> {
        if self.command.is_supported_in_mvp() {
            Ok(())
        } else {
            Err(ProtocolError::Unsupported {
                protocol: "socks5",
                detail: "only CONNECT (0x01) command is supported in MVP",
            })
        }
    }
}

/// Parses an RFC 1928 SOCKS5 client greeting (`[VER, NMETHODS, METHODS...]`).
///
/// Rejects slices longer than [`MAX_SOCKS5_GREETING_BYTES`] (`257` bytes) with
/// [`ProtocolError::InputTooLarge`]. Trailing bytes within that cap are left unconsumed at
/// `&input[consumed..]`.
pub fn parse_greeting(input: &[u8]) -> Result<ParseStatus<Socks5Greeting>, ProtocolError> {
    if input.len() > MAX_SOCKS5_GREETING_BYTES {
        return Err(ProtocolError::InputTooLarge {
            actual: input.len(),
            max: MAX_SOCKS5_GREETING_BYTES,
        });
    }
    if input.is_empty() {
        return Ok(ParseStatus::Incomplete {
            needed_hint: Some(MIN_SOCKS5_GREETING_BYTES),
        });
    }
    if input[0] != SOCKS5_VERSION {
        return Err(ProtocolError::InvalidVersion {
            protocol: "socks5",
            version: u16::from(input[0]),
        });
    }
    if input.len() < 2 {
        return Ok(ParseStatus::Incomplete {
            needed_hint: Some(MIN_SOCKS5_GREETING_BYTES),
        });
    }
    let nmethods = usize::from(input[1]);
    if nmethods == 0 {
        return Err(ProtocolError::InvalidLength {
            protocol: "socks5",
            detail: "NMETHODS must be at least 1",
        });
    }
    let total_len = 2_usize
        .checked_add(nmethods)
        .ok_or(ProtocolError::InvalidLength {
            protocol: "socks5",
            detail: "greeting length overflow",
        })?;
    if total_len > MAX_SOCKS5_GREETING_BYTES {
        return Err(ProtocolError::InputTooLarge {
            actual: total_len,
            max: MAX_SOCKS5_GREETING_BYTES,
        });
    }
    let Some(methods_slice) = input.get(2..total_len) else {
        return Ok(ParseStatus::Incomplete {
            needed_hint: Some(total_len),
        });
    };

    Ok(ParseStatus::Complete {
        value: Socks5Greeting {
            methods: methods_slice.to_vec(),
        },
        consumed: total_len,
    })
}

/// Parses an RFC 1928 SOCKS5 request (`[VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT]`).
///
/// Rejects slices longer than [`MAX_SOCKS5_REQUEST_BYTES`] (`262` bytes) with
/// [`ProtocolError::InputTooLarge`]. Trailing bytes within that cap are left unconsumed at
/// `&input[consumed..]`.
pub fn parse_request(input: &[u8]) -> Result<ParseStatus<Socks5Request>, ProtocolError> {
    if input.len() > MAX_SOCKS5_REQUEST_BYTES {
        return Err(ProtocolError::InputTooLarge {
            actual: input.len(),
            max: MAX_SOCKS5_REQUEST_BYTES,
        });
    }
    if input.is_empty() {
        return Ok(ParseStatus::Incomplete {
            needed_hint: Some(MIN_SOCKS5_REQUEST_BYTES),
        });
    }
    if input[0] != SOCKS5_VERSION {
        return Err(ProtocolError::InvalidVersion {
            protocol: "socks5",
            version: u16::from(input[0]),
        });
    }
    if input.len() < 4 {
        return Ok(ParseStatus::Incomplete {
            needed_hint: Some(MIN_SOCKS5_REQUEST_BYTES),
        });
    }

    let command = match input[1] {
        CMD_CONNECT => Socks5Command::Connect,
        CMD_BIND => Socks5Command::Bind,
        CMD_UDP_ASSOCIATE => Socks5Command::UdpAssociate,
        _ => {
            return Err(ProtocolError::Unsupported {
                protocol: "socks5",
                detail: "unknown SOCKS5 command byte",
            });
        }
    };

    if input[2] != 0x00 {
        return Err(ProtocolError::InvalidFormat {
            protocol: "socks5",
            detail: "RSV byte must be 0x00",
        });
    }

    let (addr, addr_end) = match input[3] {
        ATYP_IPV4 => {
            let end = 4_usize.checked_add(4).ok_or(ProtocolError::InvalidLength {
                protocol: "socks5",
                detail: "IPv4 offset overflow",
            })?;
            let Some(octets) = input.get(4..end) else {
                return Ok(ParseStatus::Incomplete {
                    needed_hint: Some(end + 2),
                });
            };
            let ip = Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]);
            (Socks5TargetAddr::Ipv4(ip), end)
        }
        ATYP_DOMAIN => {
            let Some(&domain_len_u8) = input.get(4) else {
                return Ok(ParseStatus::Incomplete {
                    needed_hint: Some(8),
                });
            };
            let domain_len = usize::from(domain_len_u8);
            if domain_len == 0 {
                return Err(ProtocolError::InvalidLength {
                    protocol: "socks5",
                    detail: "domain length must be at least 1 byte",
                });
            }
            let end = 5_usize
                .checked_add(domain_len)
                .ok_or(ProtocolError::InvalidLength {
                    protocol: "socks5",
                    detail: "domain offset overflow",
                })?;
            let Some(domain_bytes) = input.get(5..end) else {
                return Ok(ParseStatus::Incomplete {
                    needed_hint: Some(end.saturating_add(2)),
                });
            };
            let host = validate_ascii_hostname(domain_bytes, "socks5")?;
            (Socks5TargetAddr::Domain(host), end)
        }
        ATYP_IPV6 => {
            let end = 4_usize
                .checked_add(16)
                .ok_or(ProtocolError::InvalidLength {
                    protocol: "socks5",
                    detail: "IPv6 offset overflow",
                })?;
            let Some(octets) = input.get(4..end) else {
                return Ok(ParseStatus::Incomplete {
                    needed_hint: Some(end + 2),
                });
            };
            let arr: [u8; 16] = octets
                .try_into()
                .map_err(|_| ProtocolError::InvalidLength {
                    protocol: "socks5",
                    detail: "invalid IPv6 slice length",
                })?;
            (Socks5TargetAddr::Ipv6(Ipv6Addr::from(arr)), end)
        }
        _ => {
            return Err(ProtocolError::Unsupported {
                protocol: "socks5",
                detail: "unsupported SOCKS5 address type (ATYP)",
            });
        }
    };

    let total_len = addr_end
        .checked_add(2)
        .ok_or(ProtocolError::InvalidLength {
            protocol: "socks5",
            detail: "port offset overflow",
        })?;
    let Some(port_bytes) = input.get(addr_end..total_len) else {
        return Ok(ParseStatus::Incomplete {
            needed_hint: Some(total_len),
        });
    };
    let port = u16::from_be_bytes([port_bytes[0], port_bytes[1]]);
    if port == 0 {
        return Err(ProtocolError::InvalidFormat {
            protocol: "socks5",
            detail: "destination port must be non-zero",
        });
    }

    Ok(ParseStatus::Complete {
        value: Socks5Request {
            command,
            addr,
            port,
        },
        consumed: total_len,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_minimal_and_complete_greetings() {
        let minimal = [0x05, 0x01, 0x00];
        assert_eq!(
            parse_greeting(&minimal),
            Ok(ParseStatus::Complete {
                value: Socks5Greeting {
                    methods: vec![0x00]
                },
                consumed: 3
            })
        );

        let multi = [0x05, 0x02, 0x02, 0x00, 0xAA];
        let parsed = parse_greeting(&multi);
        assert!(matches!(
            parsed,
            Ok(ParseStatus::Complete { consumed: 4, .. })
        ));
        if let Ok(ParseStatus::Complete { value, .. }) = parsed {
            assert!(value.supports_no_auth());
            assert_eq!(value.selected_method(), AUTH_METHOD_NO_AUTH);
            assert_eq!(value.methods(), [0x02, 0x00]);
        }

        let no_acceptable = [0x05, 0x01, 0x02];
        if let Ok(ParseStatus::Complete { value, .. }) = parse_greeting(&no_acceptable) {
            assert!(!value.supports_no_auth());
            assert_eq!(value.selected_method(), AUTH_METHOD_NO_ACCEPTABLE);
        }

        // Exact maximum greeting (257 bytes: 2 + 255 methods).
        let mut exact_max = Vec::with_capacity(MAX_SOCKS5_GREETING_BYTES);
        exact_max.push(0x05);
        exact_max.push(0xFF);
        exact_max.resize(MAX_SOCKS5_GREETING_BYTES, 0x00);
        assert!(matches!(
            parse_greeting(&exact_max),
            Ok(ParseStatus::Complete { consumed: 257, .. })
        ));

        let oversized = vec![0x05; MAX_SOCKS5_GREETING_BYTES + 1];
        assert!(matches!(
            parse_greeting(&oversized),
            Err(ProtocolError::InputTooLarge { .. })
        ));
    }

    #[test]
    fn parses_valid_ipv4_domain_and_ipv6_connect_requests() {
        // IPv4 93.184.216.34:443
        let req_v4 = [0x05, 0x01, 0x00, 0x01, 93, 184, 216, 34, 0x01, 0xBB];
        let res_v4 = parse_request(&req_v4);
        assert!(matches!(
            res_v4,
            Ok(ParseStatus::Complete { consumed: 10, .. })
        ));
        if let Ok(ParseStatus::Complete { value, .. }) = res_v4 {
            assert_eq!(value.command(), Socks5Command::Connect);
            assert!(value.ensure_mvp_supported().is_ok());
            assert_eq!(
                value.addr(),
                &Socks5TargetAddr::Ipv4(Ipv4Addr::new(93, 184, 216, 34))
            );
            assert_eq!(value.port(), 443);
        }

        // Domain Discord.COM:443 -> normalized lowercase
        let mut req_dom = vec![0x05, 0x01, 0x00, 0x03, 11];
        req_dom.extend_from_slice(b"Discord.COM");
        req_dom.extend_from_slice(&443_u16.to_be_bytes());
        let res_dom = parse_request(&req_dom);
        assert!(matches!(
            res_dom,
            Ok(ParseStatus::Complete { consumed: 18, .. })
        ));
        if let Ok(ParseStatus::Complete { value, .. }) = res_dom {
            assert_eq!(
                value.addr(),
                &Socks5TargetAddr::Domain("discord.com".to_owned())
            );
            assert_eq!(value.port(), 443);
        }

        // IPv6 2606:4700::1:443
        let mut req_v6 = vec![0x05, 0x01, 0x00, 0x04];
        req_v6.extend_from_slice(&[
            0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x01, 0xBB,
        ]);
        let res_v6 = parse_request(&req_v6);
        assert!(matches!(
            res_v6,
            Ok(ParseStatus::Complete { consumed: 22, .. })
        ));
        if let Ok(ParseStatus::Complete { value, .. }) = res_v6 {
            assert!(matches!(value.addr(), Socks5TargetAddr::Ipv6(_)));
        }
    }

    #[test]
    fn handles_incomplete_invalid_unsupported_boundary_and_binary_inputs() {
        // Empty & truncated inputs -> Incomplete
        assert!(matches!(
            parse_greeting(&[]),
            Ok(ParseStatus::Incomplete { .. })
        ));
        assert!(matches!(
            parse_greeting(&[0x05]),
            Ok(ParseStatus::Incomplete { .. })
        ));
        assert!(matches!(
            parse_greeting(&[0x05, 0x02, 0x00]),
            Ok(ParseStatus::Incomplete {
                needed_hint: Some(4)
            })
        ));
        assert!(matches!(
            parse_request(&[]),
            Ok(ParseStatus::Incomplete { .. })
        ));
        assert!(matches!(
            parse_request(&[0x05, 0x01, 0x00]),
            Ok(ParseStatus::Incomplete { .. })
        ));
        assert!(matches!(
            parse_request(&[0x05, 0x01, 0x00, 0x01, 1, 2, 3]),
            Ok(ParseStatus::Incomplete {
                needed_hint: Some(10)
            })
        ));
        assert!(matches!(
            parse_request(&[0x05, 0x01, 0x00, 0x03, 5, b'a', b'.', b'c']),
            Ok(ParseStatus::Incomplete {
                needed_hint: Some(12)
            })
        ));

        // Invalid versions, lengths, RSV, port 0
        assert!(matches!(
            parse_greeting(&[0x04, 0x01, 0x00]),
            Err(ProtocolError::InvalidVersion { version: 4, .. })
        ));
        assert!(matches!(
            parse_greeting(&[0x05, 0x00]),
            Err(ProtocolError::InvalidLength { .. })
        ));
        assert!(matches!(
            parse_request(&[0x04, 0x01, 0x00, 0x01, 1, 2, 3, 4, 0, 80]),
            Err(ProtocolError::InvalidVersion { version: 4, .. })
        ));
        assert!(matches!(
            parse_request(&[0x05, 0x01, 0x7F, 0x01, 1, 2, 3, 4, 0, 80]),
            Err(ProtocolError::InvalidFormat { .. })
        ));
        assert!(matches!(
            parse_request(&[0x05, 0x01, 0x00, 0x03, 0x00, 0, 80]),
            Err(ProtocolError::InvalidLength { .. })
        ));
        assert!(matches!(
            parse_request(&[0x05, 0x01, 0x00, 0x01, 93, 184, 216, 34, 0, 0]),
            Err(ProtocolError::InvalidFormat { .. })
        ));

        // Non-UTF8 / control characters in domain
        assert!(matches!(
            parse_request(&[0x05, 0x01, 0x00, 0x03, 4, 0xFF, 0xFE, b'.', b'a', 0, 80]),
            Err(ProtocolError::InvalidFormat { .. })
        ));
        assert!(matches!(
            parse_request(&[0x05, 0x01, 0x00, 0x03, 4, b'a', 0x1B, b'.', b'c', 0, 80]),
            Err(ProtocolError::InvalidFormat { .. })
        ));

        // BIND / UDP ASSOCIATE decoded cleanly as unsupported in MVP (reply 0x07)
        let bind_req = [0x05, 0x02, 0x00, 0x01, 93, 184, 216, 34, 0, 80];
        if let Ok(ParseStatus::Complete { value, .. }) = parse_request(&bind_req) {
            assert_eq!(value.command(), Socks5Command::Bind);
            assert!(!value.command().is_supported_in_mvp());
            assert!(matches!(
                value.ensure_mvp_supported(),
                Err(ProtocolError::Unsupported { .. })
            ));
            assert_eq!(Socks5ReplyCode::CommandNotSupported.as_byte(), 0x07);
        }
        let udp_req = [0x05, 0x03, 0x00, 0x01, 93, 184, 216, 34, 0, 80];
        assert!(matches!(
            parse_request(&udp_req),
            Ok(ParseStatus::Complete {
                value: Socks5Request {
                    command: Socks5Command::UdpAssociate,
                    ..
                },
                ..
            })
        ));
        assert!(matches!(
            parse_request(&[0x05, 0x99, 0x00, 0x01, 1, 2, 3, 4, 0, 80]),
            Err(ProtocolError::Unsupported { .. })
        ));
        assert!(matches!(
            parse_request(&[0x05, 0x01, 0x00, 0x09, 1, 2, 3, 4, 0, 80]),
            Err(ProtocolError::Unsupported { .. })
        ));

        // Oversized request (> 262) & exact 262-byte domain boundary
        let oversized = vec![0x05; MAX_SOCKS5_REQUEST_BYTES + 1];
        assert!(matches!(
            parse_request(&oversized),
            Err(ProtocolError::InputTooLarge { .. })
        ));

        // Domain length 255 exceeds 253 DNS max -> InvalidLength without panic
        let mut max_wire_dom = vec![0x05, 0x01, 0x00, 0x03, 255];
        max_wire_dom.extend(std::iter::repeat_n(b'a', 255));
        max_wire_dom.extend_from_slice(&80_u16.to_be_bytes());
        assert_eq!(max_wire_dom.len(), MAX_SOCKS5_REQUEST_BYTES);
        assert!(matches!(
            parse_request(&max_wire_dom),
            Err(ProtocolError::InvalidLength { .. })
        ));

        // Arbitrary binary noise produces safe error output
        let binary = [0xFF_u8, 0x00, 0x1B, 0x80, 0xAA, 0xBB];
        if let Err(err) = parse_request(&binary) {
            assert!(!err.to_string().chars().any(char::is_control));
        }
    }

    #[test]
    fn enforces_socks5_buffer_contract_for_incomplete_complete_and_trailing_bytes() {
        // Minimal 8-byte domain request: all prefixes 0..8 must report Incomplete with total hint 8.
        let min_domain_req = [0x05, 0x01, 0x00, 0x03, 0x01, b'a', 0x00, 0x50];
        for prefix_len in 0..min_domain_req.len() {
            let status = parse_request(&min_domain_req[..prefix_len]);
            assert_eq!(
                status,
                Ok(ParseStatus::Incomplete {
                    needed_hint: Some(MIN_SOCKS5_REQUEST_BYTES),
                }),
                "unexpected status for prefix_len={prefix_len}"
            );
        }

        // Trailing bytes within MAX_SOCKS5_REQUEST_BYTES are preserved unconsumed.
        let mut with_trailing = min_domain_req.to_vec();
        with_trailing.extend_from_slice(b"GET / HTTP/1.1\r\n");
        let parsed = parse_request(&with_trailing);
        assert!(matches!(
            parsed,
            Ok(ParseStatus::Complete { consumed: 8, .. })
        ));
        if let Ok(ParseStatus::Complete { consumed, .. }) = parsed {
            assert_eq!(&with_trailing[consumed..], b"GET / HTTP/1.1\r\n");
        }

        // Trailing bytes pushing input past MAX_SOCKS5_REQUEST_BYTES are rejected with InputTooLarge.
        let mut over_cap = min_domain_req.to_vec();
        over_cap.resize(MAX_SOCKS5_REQUEST_BYTES + 1, 0xAA);
        assert!(matches!(
            parse_request(&over_cap),
            Err(ProtocolError::InputTooLarge {
                actual: 263,
                max: 262
            })
        ));

        // Direct CONNECT construction validates domain and non-zero port.
        let ok_req = Socks5Request::new_connect(
            Socks5TargetAddr::Domain("Updates.Discord.COM".to_owned()),
            443,
        );
        assert!(matches!(
            ok_req,
            Ok(ref r)
                if r.port() == 443
                    && matches!(r.addr(), Socks5TargetAddr::Domain(d) if d == "updates.discord.com")
        ));
        assert!(
            Socks5Request::new_connect(Socks5TargetAddr::Ipv4(Ipv4Addr::LOCALHOST), 0).is_err()
        );
        assert!(Socks5Request::new_connect(Socks5TargetAddr::Domain(String::new()), 443).is_err());
        assert!(
            Socks5Request::new_connect(Socks5TargetAddr::Ipv6(std::net::Ipv6Addr::LOCALHOST), 8443)
                .is_ok_and(|r| r.port() == 8443 && r.command() == Socks5Command::Connect)
        );
        assert_eq!(Socks5ReplyCode::Succeeded as u8, 0x00);
        assert_eq!(Socks5ReplyCode::ConnectionNotAllowed as u8, 0x02);
        assert_eq!(Socks5ReplyCode::ConnectionRefused as u8, 0x05);
        assert_eq!(Socks5ReplyCode::CommandNotSupported as u8, 0x07);
    }
}
