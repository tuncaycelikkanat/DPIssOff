//! Pure, zero-I/O cross-user peer UID access control and `/proc/net/tcp{,6}` fallback
//! parsing (`REQ-V2-S02`, `REQ-V2-I02`, `ADR-V2-005`, `docs/SECURITY.md`).
//!
//! ## Security Boundary (`SECURITY.md` §6.1)
//! - Peer UID verification enforces a **cross-user** boundary (`UID 1001 -> UID 1000`);
//!   it is **not** application identity authentication. Same-UID processes share the
//!   Linux user trust domain and are bounded downstream only by SSRF CIDR and port policy.
//! - Any missing, conflicting, malformed, or unavailable peer UID lookup fails **closed**.

use std::error::Error;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

/// Result of inspecting kernel peer ownership for a local loopback connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerUidLookup {
    /// Kernel lookup unambiguously identified the peer socket owner UID.
    Found(u32),
    /// Exact 4-tuple was not present (or hidden via `hidepid=2` / race).
    NotFound,
    /// Lookup failed, returned malformed data, or produced conflicting owners.
    LookupFailed,
}

/// Deterministic, privacy-safe access control rejection (`REQ-V2-S02`, `REQ-V2-S07`).
///
/// Contains strictly static diagnostic strings; numeric UIDs, ports, IPs, and
/// control characters are never reflected into `Display`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessDenial {
    /// Server is running as UID `0` (forbidden by `REQ-V2-S01`).
    RootForbidden,
    /// Peer socket belongs to a different Linux UID (cross-user access denied).
    UidMismatch,
    /// Kernel peer lookup could not locate the exact 4-tuple (fail-closed).
    PeerNotFound,
    /// Kernel peer lookup errored or returned ambiguous/malformed metadata (fail-closed).
    LookupFailed,
}

impl fmt::Display for AccessDenial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::RootForbidden => "local proxy access rejected: root UID is forbidden",
            Self::UidMismatch => "local proxy access rejected: peer UID mismatch",
            Self::PeerNotFound => "local proxy access rejected: peer socket owner not found",
            Self::LookupFailed => "local proxy access rejected: peer UID lookup failed",
        };
        f.write_str(msg)
    }
}

impl Error for AccessDenial {}

/// Enforces fail-closed cross-user peer UID authorization (`idiag_uid == geteuid()`).
///
/// Rejects `expected_uid == 0`, missing lookups, lookup errors, and any UID differing
/// from `expected_uid` (including `0` and `overflowuid`).
pub const fn verify_peer_uid(
    expected_uid: u32,
    observed: PeerUidLookup,
) -> Result<(), AccessDenial> {
    if expected_uid == 0 {
        return Err(AccessDenial::RootForbidden);
    }
    match observed {
        PeerUidLookup::Found(uid) if uid == expected_uid => Ok(()),
        PeerUidLookup::Found(_) => Err(AccessDenial::UidMismatch),
        PeerUidLookup::NotFound => Err(AccessDenial::PeerNotFound),
        PeerUidLookup::LookupFailed => Err(AccessDenial::LookupFailed),
    }
}

/// Fallback `/proc/net/tcp` exact 4-tuple UID lookup (`REQ-V2-S02`).
///
/// Matches Linux procfs `local_address` and `rem_address` columns against `(local, remote)`.
/// Returns [`PeerUidLookup::LookupFailed`] if conflicting UIDs or malformed UID fields match
/// the 4-tuple, and [`PeerUidLookup::NotFound`] when no entry matches (including `hidepid=2`).
#[must_use]
pub fn parse_proc_net_tcp_uid(
    table: &str,
    local: SocketAddrV4,
    remote: SocketAddrV4,
) -> PeerUidLookup {
    parse_proc_net_table(table, |local_col, remote_col| {
        matches_proc_v4(local_col, remote) && matches_proc_v4(remote_col, local)
    })
}

/// Fallback `/proc/net/tcp6` exact 4-tuple UID lookup (`REQ-V2-S02`).
///
/// Matches Linux procfs `local_address` and `rem_address` columns against `(local, remote)`.
/// Fails closed on malformed or conflicting rows.
#[must_use]
pub fn parse_proc_net_tcp6_uid(
    table: &str,
    local: SocketAddrV6,
    remote: SocketAddrV6,
) -> PeerUidLookup {
    parse_proc_net_table(table, |local_col, remote_col| {
        matches_proc_v6(local_col, remote) && matches_proc_v6(remote_col, local)
    })
}

fn parse_proc_net_table<F>(table: &str, mut matches_tuple: F) -> PeerUidLookup
where
    F: FnMut(&str, &str) -> bool,
{
    let mut matched_uid: Option<u32> = None;

    for line in table.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("sl ") {
            continue;
        }
        let mut cols = trimmed.split_whitespace();
        let _sl = cols.next();
        let (Some(local_col), Some(remote_col)) = (cols.next(), cols.next()) else {
            continue;
        };
        if !matches_tuple(local_col, remote_col) {
            continue;
        }

        // Columns 3..=6: st, tx_queue:rx_queue, tr:tm->when, retrnsmt; column 7: uid.
        let Some(uid_str) = cols.nth(4) else {
            return PeerUidLookup::LookupFailed;
        };
        let Ok(uid) = uid_str.parse::<u32>() else {
            return PeerUidLookup::LookupFailed;
        };

        match matched_uid {
            None => matched_uid = Some(uid),
            Some(prev) if prev == uid => {}
            Some(_) => return PeerUidLookup::LookupFailed,
        }
    }

    match matched_uid {
        Some(uid) => PeerUidLookup::Found(uid),
        None => PeerUidLookup::NotFound,
    }
}

fn matches_proc_v4(col: &str, expected: SocketAddrV4) -> bool {
    let Some((ip_hex, port_hex)) = col.split_once(':') else {
        return false;
    };
    if ip_hex.len() != 8 || port_hex.len() != 4 {
        return false;
    }
    let Ok(ip_word) = u32::from_str_radix(ip_hex, 16) else {
        return false;
    };
    let Ok(port) = u16::from_str_radix(port_hex, 16) else {
        return false;
    };
    Ipv4Addr::from(ip_word.to_ne_bytes()) == *expected.ip() && port == expected.port()
}

fn matches_proc_v6(col: &str, expected: SocketAddrV6) -> bool {
    let Some((ip_hex, port_hex)) = col.split_once(':') else {
        return false;
    };
    if ip_hex.len() != 32 || port_hex.len() != 4 {
        return false;
    }
    let Ok(port) = u16::from_str_radix(port_hex, 16) else {
        return false;
    };
    if port != expected.port() {
        return false;
    }

    let mut octets = [0_u8; 16];
    for word_idx in 0..4 {
        let start = word_idx * 8;
        let Some(chunk) = ip_hex.get(start..start + 8) else {
            return false;
        };
        let Ok(word) = u32::from_str_radix(chunk, 16) else {
            return false;
        };
        let bytes = word.to_ne_bytes();
        octets[word_idx * 4..word_idx * 4 + 4].copy_from_slice(&bytes);
    }
    Ipv6Addr::from(octets) == *expected.ip()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn access_denial_display_contains_no_control_chars_or_uids() {
        for denial in [
            AccessDenial::RootForbidden,
            AccessDenial::UidMismatch,
            AccessDenial::PeerNotFound,
            AccessDenial::LookupFailed,
        ] {
            let text = denial.to_string();
            assert!(!text.is_empty());
            assert!(!text.chars().any(char::is_control));
            assert!(!text.chars().any(|c| c.is_ascii_digit()));
        }
    }
}
