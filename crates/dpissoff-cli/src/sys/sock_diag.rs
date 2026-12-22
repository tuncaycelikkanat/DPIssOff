//! Fail-closed local peer UID access verification via `NETLINK_SOCK_DIAG` and
//! `/proc/net/tcp{,6}` fallback (`REQ-V2-S02`, `REQ-V2-I02`, `ADR-V2-005`).
//!
//! Provides `#![forbid(unsafe_code)]` peer ownership verification using:
//! - `rustix::net` (`AF_NETLINK` / `NETLINK_SOCK_DIAG`) as the primary kernel query path,
//! - Capped (`4 MiB`) `/proc/net/tcp{,6}` fallback via `dpissoff_core::access` when Netlink
//!   cannot be opened or is unsupported in the current environment,
//! - Strict `idiag_uid == geteuid()` enforcement (`SECURITY.md` §6.1: cross-user isolation
//!   boundary only — not per-binary application identity).
//!
//! **Verification boundary:** Real multi-user cross-UID verification requires the mandatory
//! Alpha gate `TEST-V2-S02-VM`.

use std::fs::File;
use std::io::Read;
use std::net::SocketAddr;
use std::time::Duration;

use dpissoff_core::access::{
    AccessDenial, PeerUidLookup, parse_proc_net_tcp_uid, parse_proc_net_tcp6_uid, verify_peer_uid,
};
use rustix::net::netlink::{SOCK_DIAG, SocketAddrNetlink};
use rustix::net::sockopt::{Timeout, set_socket_timeout};
use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType, recvfrom, sendto, socket_with,
};
use rustix::process::geteuid;

const AF_INET_U8: u8 = 2;
const AF_INET6_U8: u8 = 10;
const IPPROTO_TCP_U8: u8 = 6;

const NLMSG_HDR_LEN: usize = 16;
const INET_DIAG_REQ_V2_LEN: usize = 56;
const SOCK_DIAG_REQ_LEN: usize = NLMSG_HDR_LEN + INET_DIAG_REQ_V2_LEN;
const INET_DIAG_MSG_LEN: usize = 72;

const NLMSG_NOOP: u16 = 1;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLM_F_REQUEST: u16 = 1;

const EPERM_NEG: i32 = -1;
const ENOENT_NEG: i32 = -2;
const EACCES_NEG: i32 = -13;
const EPROTONOSUPPORT_NEG: i32 = -93;
const EOPNOTSUPP_NEG: i32 = -95;
const MAX_PROC_NET_BYTES: usize = 4 * 1024 * 1024;
const NETLINK_IO_TIMEOUT: Duration = Duration::from_millis(250);
const NETLINK_RECV_BUF_BYTES: usize = 4096;

/// Returns the calling process's effective Linux UID via safe `rustix::process::geteuid()`.
#[must_use]
pub fn current_process_euid() -> u32 {
    geteuid().as_raw()
}

/// Abstract kernel/procfs peer UID lookup provider for local loopback TCP sockets.
///
/// Implementations MUST fail closed ([`PeerUidLookup::LookupFailed`]) on ambiguous,
/// truncated, malformed, or unavailable kernel responses.
pub trait PeerUidProvider {
    /// Looks up the peer socket's owner UID for a loopback connection `(local, remote)`
    /// accepted on `local` from `remote`.
    fn lookup_peer_uid(&self, local: SocketAddr, remote: SocketAddr) -> PeerUidLookup;
}

/// Offline / procfs-table [`PeerUidProvider`] delegating to `dpissoff_core::access`.
///
/// Accepts text snapshots formatted as `/proc/net/tcp` and `/proc/net/tcp6`, enforcing
/// loopback-only endpoints and address-family matching before parsing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcfsTableProvider {
    tcp_table: String,
    tcp6_table: String,
}

impl ProcfsTableProvider {
    /// Creates a provider from `/proc/net/tcp` (IPv4) and `/proc/net/tcp6` (IPv6) snapshots.
    #[must_use]
    pub fn new(tcp_table: impl Into<String>, tcp6_table: impl Into<String>) -> Self {
        Self {
            tcp_table: tcp_table.into(),
            tcp6_table: tcp6_table.into(),
        }
    }

    /// Creates a provider populated only with an IPv4 `/proc/net/tcp` snapshot.
    #[must_use]
    pub fn from_v4(tcp_table: impl Into<String>) -> Self {
        Self {
            tcp_table: tcp_table.into(),
            tcp6_table: String::new(),
        }
    }

    /// Creates a provider populated only with an IPv6 `/proc/net/tcp6` snapshot.
    #[must_use]
    pub fn from_v6(tcp6_table: impl Into<String>) -> Self {
        Self {
            tcp_table: String::new(),
            tcp6_table: tcp6_table.into(),
        }
    }
}

impl PeerUidProvider for ProcfsTableProvider {
    fn lookup_peer_uid(&self, local: SocketAddr, remote: SocketAddr) -> PeerUidLookup {
        if !local.ip().is_loopback() || !remote.ip().is_loopback() {
            return PeerUidLookup::LookupFailed;
        }
        match (local, remote) {
            (SocketAddr::V4(l), SocketAddr::V4(r)) => parse_proc_net_tcp_uid(&self.tcp_table, l, r),
            (SocketAddr::V6(l), SocketAddr::V6(r)) => {
                parse_proc_net_tcp6_uid(&self.tcp6_table, l, r)
            }
            _ => PeerUidLookup::LookupFailed,
        }
    }
}

/// Builds a 72-byte `NETLINK_SOCK_DIAG` (`inet_diag_req_v2`) query for the peer socket
/// `(src = remote, dst = local)` on loopback endpoints.
///
/// Returns `None` if either endpoint is non-loopback or their IP families differ.
#[must_use]
pub fn build_sock_diag_request(
    local: SocketAddr,
    remote: SocketAddr,
    seq: u32,
) -> Option<[u8; SOCK_DIAG_REQ_LEN]> {
    if !local.ip().is_loopback() || !remote.ip().is_loopback() {
        return None;
    }

    let (family, src_ip, dst_ip) = match (local, remote) {
        (SocketAddr::V4(l4), SocketAddr::V4(r4)) => {
            let mut src = [0_u8; 16];
            let mut dst = [0_u8; 16];
            src[..4].copy_from_slice(&r4.ip().octets());
            dst[..4].copy_from_slice(&l4.ip().octets());
            (AF_INET_U8, src, dst)
        }
        (SocketAddr::V6(l6), SocketAddr::V6(r6)) => {
            (AF_INET6_U8, r6.ip().octets(), l6.ip().octets())
        }
        _ => return None,
    };

    let mut buf = [0_u8; SOCK_DIAG_REQ_LEN];
    // `struct nlmsghdr` (16 bytes, host endianness).
    buf[0..4].copy_from_slice(&(SOCK_DIAG_REQ_LEN as u32).to_ne_bytes());
    buf[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    buf[6..8].copy_from_slice(&NLM_F_REQUEST.to_ne_bytes());
    buf[8..12].copy_from_slice(&seq.to_ne_bytes());
    buf[12..16].copy_from_slice(&0_u32.to_ne_bytes());

    // `struct inet_diag_req_v2` (56 bytes at offset 16..72).
    buf[16] = family;
    buf[17] = IPPROTO_TCP_U8;
    buf[18] = 0; // idiag_ext
    buf[19] = 0; // pad
    buf[20..24].copy_from_slice(&u32::MAX.to_ne_bytes()); // idiag_states: all TCP states
    // `struct inet_diag_sockid`: sport, dport, src[4], dst[4], if, cookie[2]
    buf[24..26].copy_from_slice(&remote.port().to_be_bytes());
    buf[26..28].copy_from_slice(&local.port().to_be_bytes());
    buf[28..44].copy_from_slice(&src_ip);
    buf[44..60].copy_from_slice(&dst_ip);
    buf[60..64].copy_from_slice(&0_u32.to_ne_bytes()); // idiag_if
    buf[64..68].copy_from_slice(&u32::MAX.to_ne_bytes()); // INET_DIAG_NOCOOKIE[0]
    buf[68..72].copy_from_slice(&u32::MAX.to_ne_bytes()); // INET_DIAG_NOCOOKIE[1]

    Some(buf)
}

/// Parses a Linux `NETLINK_SOCK_DIAG` response buffer fail-closed for `(expected_local, expected_remote)`.
///
/// Validates Netlink framing, sequence number, address family, exact 4-tuple `(src=remote, dst=local)`,
/// and conflicting UID entries. `-ENOENT` maps to [`PeerUidLookup::NotFound`]; all other errors or
/// truncated/mismatched messages return [`PeerUidLookup::LookupFailed`].
#[must_use]
pub fn parse_netlink_sock_diag_response(
    buf: &[u8],
    expected_seq: u32,
    expected_local: SocketAddr,
    expected_remote: SocketAddr,
) -> PeerUidLookup {
    if !expected_local.ip().is_loopback() || !expected_remote.ip().is_loopback() {
        return PeerUidLookup::LookupFailed;
    }
    if expected_local.is_ipv4() != expected_remote.is_ipv4() || buf.is_empty() {
        return PeerUidLookup::LookupFailed;
    }

    let mut offset = 0_usize;
    let mut matched_uid: Option<u32> = None;

    while offset < buf.len() {
        let Some(hdr_bytes) = buf.get(offset..offset + NLMSG_HDR_LEN) else {
            return PeerUidLookup::LookupFailed;
        };
        let Ok(len_arr): Result<[u8; 4], _> = hdr_bytes[0..4].try_into() else {
            return PeerUidLookup::LookupFailed;
        };
        let Ok(type_arr): Result<[u8; 2], _> = hdr_bytes[4..6].try_into() else {
            return PeerUidLookup::LookupFailed;
        };
        let Ok(seq_arr): Result<[u8; 4], _> = hdr_bytes[8..12].try_into() else {
            return PeerUidLookup::LookupFailed;
        };
        let nlmsg_len = u32::from_ne_bytes(len_arr) as usize;
        let nlmsg_type = u16::from_ne_bytes(type_arr);
        let nlmsg_seq = u32::from_ne_bytes(seq_arr);

        if nlmsg_len < NLMSG_HDR_LEN || nlmsg_len > buf.len().saturating_sub(offset) {
            return PeerUidLookup::LookupFailed;
        }
        if nlmsg_seq != expected_seq {
            return PeerUidLookup::LookupFailed;
        }

        let payload = &buf[offset + NLMSG_HDR_LEN..offset + nlmsg_len];
        match nlmsg_type {
            NLMSG_NOOP => {}
            NLMSG_DONE => break,
            NLMSG_ERROR => {
                let Some(err_slice) = payload.get(0..4) else {
                    return PeerUidLookup::LookupFailed;
                };
                let Ok(err_arr): Result<[u8; 4], _> = err_slice.try_into() else {
                    return PeerUidLookup::LookupFailed;
                };
                let err_code = i32::from_ne_bytes(err_arr);
                if err_code == ENOENT_NEG {
                    return PeerUidLookup::NotFound;
                }
                if err_code != 0 {
                    return PeerUidLookup::LookupFailed;
                }
            }
            SOCK_DIAG_BY_FAMILY => {
                if payload.len() < INET_DIAG_MSG_LEN {
                    return PeerUidLookup::LookupFailed;
                }
                let idiag_family = payload[0];
                let Ok(sport_arr): Result<[u8; 2], _> = payload[4..6].try_into() else {
                    return PeerUidLookup::LookupFailed;
                };
                let Ok(dport_arr): Result<[u8; 2], _> = payload[6..8].try_into() else {
                    return PeerUidLookup::LookupFailed;
                };
                let Ok(uid_arr): Result<[u8; 4], _> = payload[64..68].try_into() else {
                    return PeerUidLookup::LookupFailed;
                };
                let sport = u16::from_be_bytes(sport_arr);
                let dport = u16::from_be_bytes(dport_arr);
                let src = &payload[8..24];
                let dst = &payload[24..40];

                let tuple_matches = match (expected_local, expected_remote) {
                    (SocketAddr::V4(l4), SocketAddr::V4(r4)) => {
                        idiag_family == AF_INET_U8
                            && sport == r4.port()
                            && dport == l4.port()
                            && src[..4] == r4.ip().octets()
                            && dst[..4] == l4.ip().octets()
                    }
                    (SocketAddr::V6(l6), SocketAddr::V6(r6)) => {
                        idiag_family == AF_INET6_U8
                            && sport == r6.port()
                            && dport == l6.port()
                            && src == r6.ip().octets()
                            && dst == l6.ip().octets()
                    }
                    _ => false,
                };
                if !tuple_matches {
                    return PeerUidLookup::LookupFailed;
                }
                let uid = u32::from_ne_bytes(uid_arr);
                match matched_uid {
                    None => matched_uid = Some(uid),
                    Some(prev) if prev == uid => {}
                    Some(_) => return PeerUidLookup::LookupFailed,
                }
            }
            _ => return PeerUidLookup::LookupFailed,
        }

        let aligned = (nlmsg_len + 3) & !3;
        if aligned > buf.len().saturating_sub(offset) {
            return PeerUidLookup::LookupFailed;
        }
        offset += aligned;
    }

    match matched_uid {
        Some(uid) => PeerUidLookup::Found(uid),
        None => PeerUidLookup::NotFound,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NetlinkOutcome {
    Resolved(PeerUidLookup),
    UnsupportedFallback,
}

fn is_netlink_unsupported_error(buf: &[u8], expected_seq: u32) -> bool {
    let Some(hdr_bytes) = buf.get(0..NLMSG_HDR_LEN) else {
        return false;
    };
    let Ok(len_arr): Result<[u8; 4], _> = hdr_bytes[0..4].try_into() else {
        return false;
    };
    let Ok(type_arr): Result<[u8; 2], _> = hdr_bytes[4..6].try_into() else {
        return false;
    };
    let Ok(seq_arr): Result<[u8; 4], _> = hdr_bytes[8..12].try_into() else {
        return false;
    };
    let nlmsg_len = u32::from_ne_bytes(len_arr) as usize;
    let nlmsg_type = u16::from_ne_bytes(type_arr);
    let nlmsg_seq = u32::from_ne_bytes(seq_arr);
    if nlmsg_type != NLMSG_ERROR
        || nlmsg_seq != expected_seq
        || nlmsg_len < NLMSG_HDR_LEN + 4
        || nlmsg_len > buf.len()
    {
        return false;
    }
    let Ok(err_arr): Result<[u8; 4], _> = buf[NLMSG_HDR_LEN..NLMSG_HDR_LEN + 4].try_into() else {
        return false;
    };
    matches!(
        i32::from_ne_bytes(err_arr),
        EOPNOTSUPP_NEG | EPROTONOSUPPORT_NEG | EACCES_NEG | EPERM_NEG
    )
}

fn resolve_netlink_or_fallback<F>(outcome: NetlinkOutcome, procfs_fallback: F) -> PeerUidLookup
where
    F: FnOnce() -> PeerUidLookup,
{
    match outcome {
        NetlinkOutcome::Resolved(lookup) => lookup,
        NetlinkOutcome::UnsupportedFallback => procfs_fallback(),
    }
}

/// Live Linux [`PeerUidProvider`] using `NETLINK_SOCK_DIAG` (`rustix`) with capped
/// `/proc/net/tcp{,6}` fallback strictly when Netlink is unavailable or unsupported.
#[derive(Debug, Clone, Copy, Default)]
pub struct LinuxPeerUidProvider;

impl LinuxPeerUidProvider {
    fn query_netlink(local: SocketAddr, remote: SocketAddr) -> NetlinkOutcome {
        let seq = 1_u32;
        let Some(req) = build_sock_diag_request(local, remote, seq) else {
            return NetlinkOutcome::Resolved(PeerUidLookup::LookupFailed);
        };
        let Ok(sock) = socket_with(
            AddressFamily::NETLINK,
            SocketType::DGRAM,
            SocketFlags::CLOEXEC,
            Some(SOCK_DIAG),
        ) else {
            return NetlinkOutcome::UnsupportedFallback;
        };
        if set_socket_timeout(&sock, Timeout::Recv, Some(NETLINK_IO_TIMEOUT)).is_err()
            || set_socket_timeout(&sock, Timeout::Send, Some(NETLINK_IO_TIMEOUT)).is_err()
        {
            return NetlinkOutcome::UnsupportedFallback;
        }

        let kernel_addr = SocketAddrNetlink::new(0, 0);
        let Ok(sent) = sendto(&sock, &req, SendFlags::empty(), &kernel_addr) else {
            return NetlinkOutcome::UnsupportedFallback;
        };
        if sent != req.len() {
            return NetlinkOutcome::UnsupportedFallback;
        }

        let mut buf = [0_u8; NETLINK_RECV_BUF_BYTES];
        let Ok((filled, total_len, sender)) = recvfrom(&sock, &mut buf[..], RecvFlags::empty())
        else {
            return NetlinkOutcome::UnsupportedFallback;
        };
        if filled == 0 || total_len > buf.len() {
            return NetlinkOutcome::Resolved(PeerUidLookup::LookupFailed);
        }
        let Some(sender_addr) = sender else {
            return NetlinkOutcome::Resolved(PeerUidLookup::LookupFailed);
        };
        let Ok(nl_sender) = SocketAddrNetlink::try_from(sender_addr) else {
            return NetlinkOutcome::Resolved(PeerUidLookup::LookupFailed);
        };
        if nl_sender.pid() != 0 {
            return NetlinkOutcome::Resolved(PeerUidLookup::LookupFailed);
        }

        let slice = &buf[..filled];
        if is_netlink_unsupported_error(slice, seq) {
            return NetlinkOutcome::UnsupportedFallback;
        }

        NetlinkOutcome::Resolved(parse_netlink_sock_diag_response(slice, seq, local, remote))
    }

    fn query_procfs(local: SocketAddr, remote: SocketAddr) -> PeerUidLookup {
        let path = match (local, remote) {
            (SocketAddr::V4(_), SocketAddr::V4(_)) => "/proc/net/tcp",
            (SocketAddr::V6(_), SocketAddr::V6(_)) => "/proc/net/tcp6",
            _ => return PeerUidLookup::LookupFailed,
        };
        let Ok(file) = File::open(path) else {
            return PeerUidLookup::LookupFailed;
        };
        let mut raw = Vec::new();
        if file
            .take((MAX_PROC_NET_BYTES as u64) + 1)
            .read_to_end(&mut raw)
            .is_err()
            || raw.len() > MAX_PROC_NET_BYTES
        {
            return PeerUidLookup::LookupFailed;
        }
        let Ok(table) = String::from_utf8(raw) else {
            return PeerUidLookup::LookupFailed;
        };
        match (local, remote) {
            (SocketAddr::V4(l), SocketAddr::V4(r)) => parse_proc_net_tcp_uid(&table, l, r),
            (SocketAddr::V6(l), SocketAddr::V6(r)) => parse_proc_net_tcp6_uid(&table, l, r),
            _ => PeerUidLookup::LookupFailed,
        }
    }
}

impl PeerUidProvider for LinuxPeerUidProvider {
    fn lookup_peer_uid(&self, local: SocketAddr, remote: SocketAddr) -> PeerUidLookup {
        if !local.ip().is_loopback() || !remote.ip().is_loopback() {
            return PeerUidLookup::LookupFailed;
        }
        if local.is_ipv4() != remote.is_ipv4() {
            return PeerUidLookup::LookupFailed;
        }
        resolve_netlink_or_fallback(Self::query_netlink(local, remote), || {
            Self::query_procfs(local, remote)
        })
    }
}

/// Fail-closed cross-user peer UID authorizer for the local loopback proxy (`REQ-V2-S02`).
///
/// Enforces:
/// - `expected_uid != 0` (`REQ-V2-S01`),
/// - Loopback-only endpoints with matching IPv4/IPv6 families,
/// - Strict equality `peer_uid == expected_uid` (`SECURITY.md` §6.1: cross-user boundary only,
///   not per-binary application identity).
#[derive(Debug, Clone)]
pub struct LocalPeerAuthorizer<P> {
    expected_uid: u32,
    provider: P,
}

impl<P: PeerUidProvider> LocalPeerAuthorizer<P> {
    /// Constructs an authorizer bound to `expected_uid`, rejecting `0` (root) fail-closed.
    pub fn new(expected_uid: u32, provider: P) -> Result<Self, AccessDenial> {
        if expected_uid == 0 {
            return Err(AccessDenial::RootForbidden);
        }
        Ok(Self {
            expected_uid,
            provider,
        })
    }

    /// Constructs an authorizer bound to [`current_process_euid()`], rejecting root `0`.
    pub fn from_current_process(provider: P) -> Result<Self, AccessDenial> {
        Self::new(current_process_euid(), provider)
    }

    /// Expected non-root Linux UID authorized to connect.
    #[must_use]
    pub const fn expected_uid(&self) -> u32 {
        self.expected_uid
    }

    /// Verifies that `(local, remote)` are matching-family loopback addresses owned by
    /// `self.expected_uid`. Fails closed on lookup failure, missing entry, or UID mismatch.
    pub fn authorize(&self, local: SocketAddr, remote: SocketAddr) -> Result<(), AccessDenial> {
        if self.expected_uid == 0 {
            return Err(AccessDenial::RootForbidden);
        }
        if !local.ip().is_loopback() || !remote.ip().is_loopback() {
            return Err(AccessDenial::LookupFailed);
        }
        if local.is_ipv4() != remote.is_ipv4() {
            return Err(AccessDenial::LookupFailed);
        }
        let observed = self.provider.lookup_peer_uid(local, remote);
        verify_peer_uid(self.expected_uid, observed)
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

    use super::*;

    const PROC_TCP_HEADER: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode";
    const PROC_TCP6_HEADER: &str = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode";

    struct MockProvider(PeerUidLookup);

    impl PeerUidProvider for MockProvider {
        fn lookup_peer_uid(&self, _local: SocketAddr, _remote: SocketAddr) -> PeerUidLookup {
            self.0
        }
    }

    fn v4_token(addr: SocketAddrV4) -> String {
        format!(
            "{:08X}:{:04X}",
            u32::from_ne_bytes(addr.ip().octets()),
            addr.port()
        )
    }

    fn v6_token(addr: SocketAddrV6) -> String {
        let o = addr.ip().octets();
        let w0 = u32::from_ne_bytes([o[0], o[1], o[2], o[3]]);
        let w1 = u32::from_ne_bytes([o[4], o[5], o[6], o[7]]);
        let w2 = u32::from_ne_bytes([o[8], o[9], o[10], o[11]]);
        let w3 = u32::from_ne_bytes([o[12], o[13], o[14], o[15]]);
        format!("{w0:08X}{w1:08X}{w2:08X}{w3:08X}:{:04X}", addr.port())
    }

    #[test]
    fn rejects_root_uid_non_loopback_and_family_mismatches() -> Result<(), Box<dyn Error>> {
        assert_eq!(
            LocalPeerAuthorizer::new(0, MockProvider(PeerUidLookup::Found(0))).err(),
            Some(AccessDenial::RootForbidden)
        );

        let euid = current_process_euid();
        if euid != 0 {
            let auth =
                LocalPeerAuthorizer::from_current_process(MockProvider(PeerUidLookup::Found(euid)));
            assert!(auth.is_ok());
        }

        let auth = LocalPeerAuthorizer::new(1000, MockProvider(PeerUidLookup::Found(1000)))?;
        let lo_v4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 41000));
        let lo_v4_peer = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 51000));
        let lan_v4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 10), 51000));
        let lo_v6_peer = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 51000, 0, 0));

        assert_eq!(auth.authorize(lo_v4, lo_v4_peer), Ok(()));
        assert_eq!(
            auth.authorize(lo_v4, lan_v4),
            Err(AccessDenial::LookupFailed)
        );
        assert_eq!(
            auth.authorize(lan_v4, lo_v4_peer),
            Err(AccessDenial::LookupFailed)
        );
        assert_eq!(
            auth.authorize(lo_v4, lo_v6_peer),
            Err(AccessDenial::LookupFailed)
        );

        Ok(())
    }

    #[test]
    fn enforces_fail_closed_mock_and_procfs_provider_decisions() -> Result<(), Box<dyn Error>> {
        let l4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 42000);
        let r4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 52000);
        let local_v4 = SocketAddr::V4(l4);
        let peer_v4 = SocketAddr::V4(r4);

        for (lookup, expected) in [
            (PeerUidLookup::Found(1000), Ok(())),
            (PeerUidLookup::Found(1001), Err(AccessDenial::UidMismatch)),
            (PeerUidLookup::Found(0), Err(AccessDenial::UidMismatch)),
            (PeerUidLookup::Found(65_534), Err(AccessDenial::UidMismatch)),
            (PeerUidLookup::NotFound, Err(AccessDenial::PeerNotFound)),
            (PeerUidLookup::LookupFailed, Err(AccessDenial::LookupFailed)),
        ] {
            let auth = LocalPeerAuthorizer::new(1000, MockProvider(lookup))?;
            assert_eq!(auth.authorize(local_v4, peer_v4), expected);
        }

        let l6 = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 42001, 0, 0);
        let r6 = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 52001, 0, 0);

        let tcp = format!(
            "{PROC_TCP_HEADER}\n\
             0: {} {} 01 00000000:00000000 00:00000000 00000000 1000 0 101\n",
            v4_token(r4),
            v4_token(l4),
        );
        let tcp6 = format!(
            "{PROC_TCP6_HEADER}\n\
             0: {} {} 01 00000000:00000000 00:00000000 00000000 1001 0 202\n",
            v6_token(r6),
            v6_token(l6),
        );
        let provider = ProcfsTableProvider::new(tcp, tcp6);
        let auth = LocalPeerAuthorizer::new(1000, provider)?;
        assert_eq!(auth.authorize(local_v4, peer_v4), Ok(()));
        assert_eq!(
            auth.authorize(SocketAddr::V6(l6), SocketAddr::V6(r6)),
            Err(AccessDenial::UidMismatch)
        );

        let bad_auth = LocalPeerAuthorizer::new(1000, ProcfsTableProvider::from_v4("corrupt"))?;
        assert_eq!(
            bad_auth.authorize(local_v4, peer_v4),
            Err(AccessDenial::LookupFailed)
        );

        Ok(())
    }

    fn build_inet_diag_response(
        seq: u32,
        local: SocketAddr,
        remote: SocketAddr,
        uid: u32,
    ) -> Result<[u8; NLMSG_HDR_LEN + INET_DIAG_MSG_LEN], Box<dyn Error>> {
        let mut msg = [0_u8; NLMSG_HDR_LEN + INET_DIAG_MSG_LEN];
        let msg_len = u32::try_from(msg.len())?;
        msg[0..4].copy_from_slice(&msg_len.to_ne_bytes());
        msg[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        msg[8..12].copy_from_slice(&seq.to_ne_bytes());

        let p = &mut msg[NLMSG_HDR_LEN..];
        match (local, remote) {
            (SocketAddr::V4(l4), SocketAddr::V4(r4)) => {
                p[0] = AF_INET_U8;
                p[4..6].copy_from_slice(&r4.port().to_be_bytes());
                p[6..8].copy_from_slice(&l4.port().to_be_bytes());
                p[8..12].copy_from_slice(&r4.ip().octets());
                p[24..28].copy_from_slice(&l4.ip().octets());
            }
            (SocketAddr::V6(l6), SocketAddr::V6(r6)) => {
                p[0] = AF_INET6_U8;
                p[4..6].copy_from_slice(&r6.port().to_be_bytes());
                p[6..8].copy_from_slice(&l6.port().to_be_bytes());
                p[8..24].copy_from_slice(&r6.ip().octets());
                p[24..40].copy_from_slice(&l6.ip().octets());
            }
            _ => return Err("mismatched test address families".into()),
        }
        p[64..68].copy_from_slice(&uid.to_ne_bytes());
        Ok(msg)
    }

    #[test]
    fn netlink_sock_diag_request_and_fail_closed_response_parsing() -> Result<(), Box<dyn Error>> {
        let l4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 41000));
        let r4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 51000));
        let l6 = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 41001, 0, 0));
        let r6 = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 51001, 0, 0));
        let lan = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 2), 51000));

        assert!(build_sock_diag_request(l4, lan, 1).is_none());
        assert!(build_sock_diag_request(l4, r6, 1).is_none());

        let req4 = build_sock_diag_request(l4, r4, 7).ok_or("v4 request must build")?;
        assert_eq!(req4[16], AF_INET_U8);
        assert_eq!(req4[17], IPPROTO_TCP_U8);
        assert_eq!(&req4[24..26], &51000_u16.to_be_bytes());
        assert_eq!(&req4[26..28], &41000_u16.to_be_bytes());

        let req6 = build_sock_diag_request(l6, r6, 9).ok_or("v6 request must build")?;
        assert_eq!(req6[16], AF_INET6_U8);

        // Valid IPv4 & IPv6 Netlink responses extract `idiag_uid`.
        let resp4 = build_inet_diag_response(7, l4, r4, 1000)?;
        assert_eq!(
            parse_netlink_sock_diag_response(&resp4, 7, l4, r4),
            PeerUidLookup::Found(1000)
        );
        let resp6 = build_inet_diag_response(9, l6, r6, 1001)?;
        assert_eq!(
            parse_netlink_sock_diag_response(&resp6, 9, l6, r6),
            PeerUidLookup::Found(1001)
        );

        // Empty buffer, sequence mismatch, wrong tuple, trailing garbage, conflicting UIDs,
        // non-ENOENT error, or truncation fail closed.
        assert_eq!(
            parse_netlink_sock_diag_response(&[], 7, l4, r4),
            PeerUidLookup::LookupFailed
        );
        assert_eq!(
            parse_netlink_sock_diag_response(&resp4, 8, l4, r4),
            PeerUidLookup::LookupFailed
        );
        let wrong_peer = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 59999));
        assert_eq!(
            parse_netlink_sock_diag_response(&resp4, 7, l4, wrong_peer),
            PeerUidLookup::LookupFailed
        );
        assert_eq!(
            parse_netlink_sock_diag_response(&resp4[..20], 7, l4, r4),
            PeerUidLookup::LookupFailed
        );
        let mut with_trailing = Vec::from(resp4);
        with_trailing.extend_from_slice(&[0xAA, 0xBB]);
        assert_eq!(
            parse_netlink_sock_diag_response(&with_trailing, 7, l4, r4),
            PeerUidLookup::LookupFailed
        );

        let mut conflict = Vec::from(resp4);
        conflict.extend_from_slice(&build_inet_diag_response(7, l4, r4, 1001)?);
        assert_eq!(
            parse_netlink_sock_diag_response(&conflict, 7, l4, r4),
            PeerUidLookup::LookupFailed
        );

        let mut enoent = [0_u8; NLMSG_HDR_LEN + 4];
        let enoent_len = u32::try_from(enoent.len())?;
        enoent[0..4].copy_from_slice(&enoent_len.to_ne_bytes());
        enoent[4..6].copy_from_slice(&NLMSG_ERROR.to_ne_bytes());
        enoent[8..12].copy_from_slice(&7_u32.to_ne_bytes());
        enoent[16..20].copy_from_slice(&ENOENT_NEG.to_ne_bytes());
        assert_eq!(
            parse_netlink_sock_diag_response(&enoent, 7, l4, r4),
            PeerUidLookup::NotFound
        );
        assert!(!is_netlink_unsupported_error(&enoent, 7));

        let mut eopnotsupp = enoent;
        eopnotsupp[16..20].copy_from_slice(&EOPNOTSUPP_NEG.to_ne_bytes());
        assert!(is_netlink_unsupported_error(&eopnotsupp, 7));
        assert_eq!(
            parse_netlink_sock_diag_response(&eopnotsupp, 7, l4, r4),
            PeerUidLookup::LookupFailed
        );

        // Fail-closed fallback boundary: procfs fallback only runs on UnsupportedFallback,
        // never overriding explicit Netlink Found, NotFound, or LookupFailed decisions.
        assert_eq!(
            resolve_netlink_or_fallback(
                NetlinkOutcome::Resolved(PeerUidLookup::LookupFailed),
                || PeerUidLookup::Found(1000)
            ),
            PeerUidLookup::LookupFailed
        );
        assert_eq!(
            resolve_netlink_or_fallback(NetlinkOutcome::Resolved(PeerUidLookup::NotFound), || {
                PeerUidLookup::Found(1000)
            }),
            PeerUidLookup::NotFound
        );
        assert_eq!(
            resolve_netlink_or_fallback(
                NetlinkOutcome::Resolved(PeerUidLookup::Found(1001)),
                || PeerUidLookup::Found(1000)
            ),
            PeerUidLookup::Found(1001)
        );
        assert_eq!(
            resolve_netlink_or_fallback(NetlinkOutcome::UnsupportedFallback, || {
                PeerUidLookup::Found(1000)
            }),
            PeerUidLookup::Found(1000)
        );

        // Cover ProcfsTableProvider::from_v6 and family/loopback mismatches.
        let v6_provider = ProcfsTableProvider::from_v6(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid\n",
        );
        let l6 = SocketAddr::new(std::net::IpAddr::V6(Ipv6Addr::LOCALHOST), 40000);
        let r6 = SocketAddr::new(std::net::IpAddr::V6(Ipv6Addr::LOCALHOST), 50000);
        let public = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443);
        assert_eq!(v6_provider.lookup_peer_uid(l6, r6), PeerUidLookup::NotFound);
        assert_eq!(
            v6_provider.lookup_peer_uid(public, r4),
            PeerUidLookup::LookupFailed
        );
        assert_eq!(
            v6_provider.lookup_peer_uid(l4, r6),
            PeerUidLookup::LookupFailed
        );

        // Cover Netlink edge cases: non-loopback, NLMSG_DONE, NLMSG_NOOP, truncated NLMSG_ERROR, err=0.
        assert_eq!(
            parse_netlink_sock_diag_response(&enoent, 7, public, r4),
            PeerUidLookup::LookupFailed
        );
        assert!(!is_netlink_unsupported_error(&[], 7));
        assert!(!is_netlink_unsupported_error(&enoent[..10], 7));

        let mut done = [0_u8; NLMSG_HDR_LEN];
        done[0..4].copy_from_slice(&(NLMSG_HDR_LEN as u32).to_ne_bytes());
        done[4..6].copy_from_slice(&NLMSG_DONE.to_ne_bytes());
        done[8..12].copy_from_slice(&7_u32.to_ne_bytes());
        assert_eq!(
            parse_netlink_sock_diag_response(&done, 7, l4, r4),
            PeerUidLookup::NotFound
        );

        let mut noop_then_done = Vec::new();
        let mut noop = done;
        noop[4..6].copy_from_slice(&NLMSG_NOOP.to_ne_bytes());
        noop_then_done.extend_from_slice(&noop);
        noop_then_done.extend_from_slice(&done);
        assert_eq!(
            parse_netlink_sock_diag_response(&noop_then_done, 7, l4, r4),
            PeerUidLookup::NotFound
        );

        let mut trunc_err = [0_u8; NLMSG_HDR_LEN];
        trunc_err[0..4].copy_from_slice(&(NLMSG_HDR_LEN as u32).to_ne_bytes());
        trunc_err[4..6].copy_from_slice(&NLMSG_ERROR.to_ne_bytes());
        trunc_err[8..12].copy_from_slice(&7_u32.to_ne_bytes());
        assert_eq!(
            parse_netlink_sock_diag_response(&trunc_err, 7, l4, r4),
            PeerUidLookup::LookupFailed
        );

        let mut ok_err = enoent;
        ok_err[16..20].copy_from_slice(&0_i32.to_ne_bytes());
        assert_eq!(
            parse_netlink_sock_diag_response(&ok_err, 7, l4, r4),
            PeerUidLookup::NotFound
        );

        // Live LinuxPeerUidProvider & query_procfs on loopback IPv4 pair
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let listen_addr = listener.local_addr()?;
        let client = std::net::TcpStream::connect(listen_addr)?;
        let (server, client_addr) = listener.accept()?;
        let _keep = (client, server);
        let live = LinuxPeerUidProvider;
        let expected_uid = crate::runtime::current_non_root_euid()?;
        assert_eq!(
            live.lookup_peer_uid(listen_addr, client_addr),
            PeerUidLookup::Found(expected_uid)
        );
        assert_eq!(
            LinuxPeerUidProvider::query_procfs(listen_addr, client_addr),
            PeerUidLookup::Found(expected_uid)
        );
        // Reject non-loopback and family mismatch
        assert_eq!(
            live.lookup_peer_uid(public, r4),
            PeerUidLookup::LookupFailed
        );
        assert_eq!(live.lookup_peer_uid(l4, r6), PeerUidLookup::LookupFailed);
        assert_eq!(
            LinuxPeerUidProvider::query_procfs(l4, r6),
            PeerUidLookup::LookupFailed
        );

        Ok(())
    }
}
