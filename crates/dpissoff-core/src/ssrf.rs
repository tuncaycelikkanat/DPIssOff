//! Pure, zero-I/O SSRF, CIDR, and destination port policy (`REQ-V2-S03`, `TEST-V2-U03`, `TEST-V2-S03`).
//!
//! Enforces:
//! - Default-deny for private, loopback, link-local/metadata, CGNAT, ULA, unspecified,
//!   multicast, and reserved IPv4/IPv6 ranges.
//! - Mandatory `::ffff:0:0/96` IPv4-mapped IPv6 unwrapping through IPv4 SSRF checks.
//! - Profile destination `ports` allowlist (`Socks5ReplyCode::ConnectionNotAllowed = 0x02`).
//! - Post-DNS single-resolution validation across **all** returned IP addresses to defeat
//!   mixed public/private DNS rebinding responses.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::config::ValidatedConfig;
use crate::error::{CoreError, CoreResult};
use crate::profile::ValidatedProfile;
use crate::socks5::{Socks5ReplyCode, Socks5Request, Socks5TargetAddr};

/// Validated destination policy derived from [`ValidatedConfig`] and [`ValidatedProfile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestinationPolicy {
    allow_private_destinations: bool,
    allowed_ports: Vec<u16>,
}

impl DestinationPolicy {
    /// Constructs a validated destination policy.
    ///
    /// Rejects an empty port allowlist or port `0`, and deduplicates ports in ascending order.
    pub fn new(allow_private_destinations: bool, allowed_ports: &[u16]) -> CoreResult<Self> {
        if allowed_ports.is_empty() {
            return Err(CoreError::InvalidProfile(
                "destination policy requires at least one allowed port".to_owned(),
            ));
        }
        let mut unique = BTreeSet::new();
        for &port in allowed_ports {
            if port == 0 {
                return Err(CoreError::InvalidProfile(
                    "port 0 is forbidden in destination policy".to_owned(),
                ));
            }
            unique.insert(port);
        }
        Ok(Self {
            allow_private_destinations,
            allowed_ports: unique.into_iter().collect(),
        })
    }

    /// Derives the active policy from validated [`ValidatedConfig`] and [`ValidatedProfile`].
    #[must_use]
    pub fn from_config_and_profile(config: &ValidatedConfig, profile: &ValidatedProfile) -> Self {
        Self {
            allow_private_destinations: config.allow_private_destinations(),
            allowed_ports: profile.ports().to_vec(),
        }
    }

    /// Returns `true` only when RFC1918/CGNAT/ULA destinations are explicitly permitted.
    #[must_use]
    pub const fn allow_private_destinations(&self) -> bool {
        self.allow_private_destinations
    }

    /// Sorted, deduplicated list of allowed non-zero TCP destination ports.
    #[must_use]
    pub fn allowed_ports(&self) -> &[u16] {
        &self.allowed_ports
    }

    /// Returns `true` if `port` is non-zero and present in the allowlist.
    #[must_use]
    pub fn is_port_allowed(&self, port: u16) -> bool {
        port != 0 && self.allowed_ports.binary_search(&port).is_ok()
    }
}

/// Deterministic SSRF/policy denial category (`REQ-V2-S03`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsrfDenialReason {
    /// SOCKS5 command is not `CONNECT` (`0x01`) — maps to `0x07`.
    UnsupportedCommand,
    /// Destination port is `0` or absent from `profile.ports` — maps to `0x02`.
    PortNotAllowed,
    /// Loopback range (`127.0.0.0/8` or `::1/128`) — maps to `0x02`.
    LoopbackAddress,
    /// Unspecified/this-host range (`0.0.0.0/8` or `::/128`) — maps to `0x02`.
    UnspecifiedAddress,
    /// Link-local / cloud metadata range (`169.254.0.0/16` or `fe80::/10`) — maps to `0x02`.
    LinkLocalOrMetadata,
    /// RFC1918 IPv4 or ULA `fc00::/7` IPv6 private network — maps to `0x02`.
    PrivateNetwork,
    /// Carrier-grade NAT range (`100.64.0.0/10`) — maps to `0x02`.
    CgnatAddress,
    /// Multicast (`224.0.0.0/4`, `ff00::/8`) or reserved (`240.0.0.0/4`) — maps to `0x02`.
    MulticastOrReserved,
    /// DNS resolution returned zero addresses — maps to `0x02`.
    EmptyResolution,
}

/// Static, privacy-safe destination rejection carrying its canonical SOCKS5 reply code.
///
/// Never embeds raw IP addresses, hostnames, or untrusted packet bytes in `Display`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SsrfDenial {
    reason: SsrfDenialReason,
}

impl SsrfDenial {
    const fn new(reason: SsrfDenialReason) -> Self {
        Self { reason }
    }

    /// Structured denial classification.
    #[must_use]
    pub const fn reason(self) -> SsrfDenialReason {
        self.reason
    }

    /// Canonical RFC 1928 SOCKS5 `REP` code (`0x07` for unsupported commands, `0x02` otherwise).
    #[must_use]
    pub const fn reply_code(self) -> Socks5ReplyCode {
        match self.reason {
            SsrfDenialReason::UnsupportedCommand => Socks5ReplyCode::CommandNotSupported,
            SsrfDenialReason::PortNotAllowed
            | SsrfDenialReason::LoopbackAddress
            | SsrfDenialReason::UnspecifiedAddress
            | SsrfDenialReason::LinkLocalOrMetadata
            | SsrfDenialReason::PrivateNetwork
            | SsrfDenialReason::CgnatAddress
            | SsrfDenialReason::MulticastOrReserved
            | SsrfDenialReason::EmptyResolution => Socks5ReplyCode::ConnectionNotAllowed,
        }
    }
}

impl fmt::Display for SsrfDenial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self.reason {
            SsrfDenialReason::UnsupportedCommand => {
                "destination rejected: unsupported SOCKS5 command"
            }
            SsrfDenialReason::PortNotAllowed => {
                "destination rejected: port not in profile allowlist"
            }
            SsrfDenialReason::LoopbackAddress => "destination rejected: loopback address forbidden",
            SsrfDenialReason::UnspecifiedAddress => {
                "destination rejected: unspecified address forbidden"
            }
            SsrfDenialReason::LinkLocalOrMetadata => {
                "destination rejected: link-local or metadata address forbidden"
            }
            SsrfDenialReason::PrivateNetwork => {
                "destination rejected: private network address forbidden"
            }
            SsrfDenialReason::CgnatAddress => "destination rejected: CGNAT address forbidden",
            SsrfDenialReason::MulticastOrReserved => {
                "destination rejected: multicast or reserved address forbidden"
            }
            SsrfDenialReason::EmptyResolution => {
                "destination rejected: empty DNS resolution result"
            }
        };
        f.write_str(msg)
    }
}

impl Error for SsrfDenial {}

/// Validates an IPv4/IPv6 address against the canonical SSRF CIDR rules (`REQ-V2-S03`).
///
/// IPv4-mapped IPv6 addresses (`::ffff:0:0/96`) are unwrapped and checked against IPv4 rules.
/// Loopback, unspecified, link-local/metadata, multicast, and reserved ranges remain blocked
/// even when `allow_private_destinations` is `true`.
pub fn check_ip(ip: IpAddr, allow_private_destinations: bool) -> Result<(), SsrfDenial> {
    match ip {
        IpAddr::V4(v4) => check_ipv4(v4, allow_private_destinations),
        IpAddr::V6(v6) => check_ipv6(v6, allow_private_destinations),
    }
}

fn check_ipv4(v4: Ipv4Addr, allow_private_destinations: bool) -> Result<(), SsrfDenial> {
    let octets = v4.octets();
    if octets[0] == 0 {
        return Err(SsrfDenial::new(SsrfDenialReason::UnspecifiedAddress));
    }
    if v4.is_loopback() {
        return Err(SsrfDenial::new(SsrfDenialReason::LoopbackAddress));
    }
    if v4.is_link_local() {
        return Err(SsrfDenial::new(SsrfDenialReason::LinkLocalOrMetadata));
    }
    if v4.is_multicast() || octets[0] >= 240 {
        return Err(SsrfDenial::new(SsrfDenialReason::MulticastOrReserved));
    }
    if !allow_private_destinations {
        // 100.64.0.0/10 (RFC 6598 CGNAT)
        if octets[0] == 100 && (octets[1] & 0b1100_0000) == 64 {
            return Err(SsrfDenial::new(SsrfDenialReason::CgnatAddress));
        }
        if v4.is_private() {
            return Err(SsrfDenial::new(SsrfDenialReason::PrivateNetwork));
        }
    }
    Ok(())
}

fn check_ipv6(v6: Ipv6Addr, allow_private_destinations: bool) -> Result<(), SsrfDenial> {
    if let Some(mapped_v4) = v6.to_ipv4_mapped() {
        return check_ipv4(mapped_v4, allow_private_destinations);
    }
    if v6.is_unspecified() {
        return Err(SsrfDenial::new(SsrfDenialReason::UnspecifiedAddress));
    }
    if v6.is_loopback() {
        return Err(SsrfDenial::new(SsrfDenialReason::LoopbackAddress));
    }
    let seg0 = v6.segments()[0];
    // fe80::/10 link-local
    if (seg0 & 0xffc0) == 0xfe80 {
        return Err(SsrfDenial::new(SsrfDenialReason::LinkLocalOrMetadata));
    }
    if v6.is_multicast() {
        return Err(SsrfDenial::new(SsrfDenialReason::MulticastOrReserved));
    }
    // fc00::/7 Unique Local Addresses (ULA)
    if !allow_private_destinations && (seg0 & 0xfe00) == 0xfc00 {
        return Err(SsrfDenial::new(SsrfDenialReason::PrivateNetwork));
    }
    Ok(())
}

/// Validates a single destination `(ip, port)` pair against `policy`.
pub fn validate_destination_ip(
    ip: IpAddr,
    port: u16,
    policy: &DestinationPolicy,
) -> Result<SocketAddr, SsrfDenial> {
    if !policy.is_port_allowed(port) {
        return Err(SsrfDenial::new(SsrfDenialReason::PortNotAllowed));
    }
    check_ip(ip, policy.allow_private_destinations())?;
    Ok(SocketAddr::new(ip, port))
}

/// Validates **all** IP addresses returned from a single DNS resolution (`REQ-V2-S03`).
///
/// If any resolved address violates SSRF policy (for example a mixed public + loopback
/// DNS rebinding response), the entire resolution is rejected with `0x02`. Returns the
/// first validated `SocketAddr` for direct `TcpStream::connect` without re-resolving.
pub fn validate_resolved_ips(
    ips: &[IpAddr],
    port: u16,
    policy: &DestinationPolicy,
) -> Result<SocketAddr, SsrfDenial> {
    if !policy.is_port_allowed(port) {
        return Err(SsrfDenial::new(SsrfDenialReason::PortNotAllowed));
    }
    let Some(&first_ip) = ips.first() else {
        return Err(SsrfDenial::new(SsrfDenialReason::EmptyResolution));
    };
    for &ip in ips {
        check_ip(ip, policy.allow_private_destinations())?;
    }
    Ok(SocketAddr::new(first_ip, port))
}

/// Pre-resolution validation of a parsed [`Socks5Request`] against `policy`.
///
/// Rejects unsupported commands (`0x07`), disallowed ports (`0x02`), forbidden IPv4/IPv6
/// literals (`0x02`), and literal IPv4 strings smuggled inside `ATYP 0x03` (`0x02`).
pub fn validate_socks5_request(
    req: &Socks5Request,
    policy: &DestinationPolicy,
) -> Result<(), SsrfDenial> {
    if !req.command().is_supported_in_mvp() {
        return Err(SsrfDenial::new(SsrfDenialReason::UnsupportedCommand));
    }
    if !policy.is_port_allowed(req.port()) {
        return Err(SsrfDenial::new(SsrfDenialReason::PortNotAllowed));
    }
    match req.addr() {
        Socks5TargetAddr::Ipv4(v4) => check_ipv4(*v4, policy.allow_private_destinations()),
        Socks5TargetAddr::Ipv6(v6) => check_ipv6(*v6, policy.allow_private_destinations()),
        Socks5TargetAddr::Domain(host) => {
            if let Ok(v4) = host.parse::<Ipv4Addr>() {
                check_ipv4(v4, policy.allow_private_destinations())?;
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_rejects_empty_and_zero_ports_and_deduplicates() {
        assert!(matches!(
            DestinationPolicy::new(false, &[]),
            Err(CoreError::InvalidProfile(_))
        ));
        assert!(matches!(
            DestinationPolicy::new(false, &[443, 0]),
            Err(CoreError::InvalidProfile(_))
        ));
        let policy = DestinationPolicy::new(false, &[443, 80, 443]).ok();
        assert!(policy.is_some());
        if let Some(p) = policy {
            assert_eq!(p.allowed_ports(), &[80, 443]);
            assert!(p.is_port_allowed(80));
            assert!(p.is_port_allowed(443));
            assert!(!p.is_port_allowed(22));
            assert!(!p.is_port_allowed(0));
        }
    }

    #[test]
    fn ssrf_denial_display_contains_no_control_characters() {
        for reason in [
            SsrfDenialReason::UnsupportedCommand,
            SsrfDenialReason::PortNotAllowed,
            SsrfDenialReason::LoopbackAddress,
            SsrfDenialReason::UnspecifiedAddress,
            SsrfDenialReason::LinkLocalOrMetadata,
            SsrfDenialReason::PrivateNetwork,
            SsrfDenialReason::CgnatAddress,
            SsrfDenialReason::MulticastOrReserved,
            SsrfDenialReason::EmptyResolution,
        ] {
            let denial = SsrfDenial::new(reason);
            assert!(!denial.to_string().chars().any(char::is_control));
        }
    }
}
