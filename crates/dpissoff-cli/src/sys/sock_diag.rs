//! Fail-closed local peer UID access verification foundation (`REQ-V2-S02`,
//! `REQ-V2-I02`, `ADR-V2-005`).
//!
//! Provides the `#![forbid(unsafe_code)]` authorization contract over `rustix::process::geteuid`
//! and injectable [`PeerUidProvider`] backends (including [`ProcfsTableProvider`] backed by
//! `dpissoff_core::access`).
//!
//! **Implementation status:** Live `NETLINK_SOCK_DIAG` kernel socket querying is **not** wired
//! in this foundation; production multi-user cross-UID verification additionally requires the
//! mandatory Alpha gate `TEST-V2-S02-VM`.

use std::net::SocketAddr;

use dpissoff_core::access::{
    AccessDenial, PeerUidLookup, parse_proc_net_tcp_uid, parse_proc_net_tcp6_uid, verify_peer_uid,
};
use rustix::process::geteuid;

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
    fn rejects_root_uid_non_loopback_and_family_mismatches() {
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

        let Ok(auth) = LocalPeerAuthorizer::new(1000, MockProvider(PeerUidLookup::Found(1000)))
        else {
            panic!("non-zero expected UID must construct authorizer");
        };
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
    }

    #[test]
    fn enforces_fail_closed_mock_and_procfs_provider_decisions() {
        let local_v4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 42000));
        let peer_v4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 52000));

        for (lookup, expected) in [
            (PeerUidLookup::Found(1000), Ok(())),
            (PeerUidLookup::Found(1001), Err(AccessDenial::UidMismatch)),
            (PeerUidLookup::Found(0), Err(AccessDenial::UidMismatch)),
            (PeerUidLookup::Found(65_534), Err(AccessDenial::UidMismatch)),
            (PeerUidLookup::NotFound, Err(AccessDenial::PeerNotFound)),
            (PeerUidLookup::LookupFailed, Err(AccessDenial::LookupFailed)),
        ] {
            let Ok(auth) = LocalPeerAuthorizer::new(1000, MockProvider(lookup)) else {
                panic!("non-zero UID must succeed");
            };
            assert_eq!(auth.authorize(local_v4, peer_v4), expected);
        }

        let SocketAddr::V4(l4) = local_v4 else {
            panic!("expected V4");
        };
        let SocketAddr::V4(r4) = peer_v4 else {
            panic!("expected V4");
        };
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
        let Ok(auth) = LocalPeerAuthorizer::new(1000, provider) else {
            panic!("non-zero UID must succeed");
        };
        assert_eq!(auth.authorize(local_v4, peer_v4), Ok(()));
        assert_eq!(
            auth.authorize(SocketAddr::V6(l6), SocketAddr::V6(r6)),
            Err(AccessDenial::UidMismatch)
        );

        let Ok(bad_auth) = LocalPeerAuthorizer::new(1000, ProcfsTableProvider::from_v4("corrupt"))
        else {
            panic!("non-zero UID must succeed");
        };
        assert_eq!(
            bad_auth.authorize(local_v4, peer_v4),
            Err(AccessDenial::LookupFailed)
        );
    }
}
