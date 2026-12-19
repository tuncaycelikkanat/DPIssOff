#![forbid(unsafe_code)]

use std::error::Error;
use std::future::pending;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use dpissoff_core::access::{
    AccessDenial, PeerUidLookup, parse_proc_net_tcp_uid, parse_proc_net_tcp6_uid, verify_peer_uid,
};
use dpissoff_core::resource::{MAX_BLOCKING_THREADS, MAX_PENDING_HANDSHAKES, ResourceBudget};
use tokio::runtime::Builder;
use tokio::sync::{Semaphore, oneshot};

const PROC_TCP_HEADER: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode";
const PROC_TCP6_HEADER: &str = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode";

fn proc_v4_token(addr: SocketAddrV4) -> String {
    format!(
        "{:08X}:{:04X}",
        u32::from_ne_bytes(addr.ip().octets()),
        addr.port()
    )
}

fn proc_v6_token(addr: SocketAddrV6) -> String {
    let octets = addr.ip().octets();
    let w0 = u32::from_ne_bytes([octets[0], octets[1], octets[2], octets[3]]);
    let w1 = u32::from_ne_bytes([octets[4], octets[5], octets[6], octets[7]]);
    let w2 = u32::from_ne_bytes([octets[8], octets[9], octets[10], octets[11]]);
    let w3 = u32::from_ne_bytes([octets[12], octets[13], octets[14], octets[15]]);
    format!("{w0:08X}{w1:08X}{w2:08X}{w3:08X}:{:04X}", addr.port())
}

#[test]
fn req_v2_s02_i02_peer_uid_access_control_and_same_uid_boundary() {
    // Same non-root UID passes cross-user authorization (`SECURITY.md` §6.1: UID != app identity).
    assert_eq!(verify_peer_uid(1000, PeerUidLookup::Found(1000)), Ok(()));

    // Different UIDs (including root 0 and overflowuid 65534) are rejected.
    assert_eq!(
        verify_peer_uid(1000, PeerUidLookup::Found(1001)),
        Err(AccessDenial::UidMismatch)
    );
    assert_eq!(
        verify_peer_uid(1000, PeerUidLookup::Found(0)),
        Err(AccessDenial::UidMismatch)
    );
    assert_eq!(
        verify_peer_uid(1000, PeerUidLookup::Found(65_534)),
        Err(AccessDenial::UidMismatch)
    );

    // Server running as root (UID 0) fails closed even if peer UID matches 0 (`REQ-V2-S01`).
    assert_eq!(
        verify_peer_uid(0, PeerUidLookup::Found(0)),
        Err(AccessDenial::RootForbidden)
    );

    // Missing or failed peer lookup always fails closed.
    assert_eq!(
        verify_peer_uid(1000, PeerUidLookup::NotFound),
        Err(AccessDenial::PeerNotFound)
    );
    assert_eq!(
        verify_peer_uid(1000, PeerUidLookup::LookupFailed),
        Err(AccessDenial::LookupFailed)
    );

    // All denial Display strings are static, non-empty, control-free, and never leak UIDs.
    for denial in [
        AccessDenial::RootForbidden,
        AccessDenial::UidMismatch,
        AccessDenial::PeerNotFound,
        AccessDenial::LookupFailed,
    ] {
        let msg = denial.to_string();
        assert!(!msg.is_empty());
        assert!(!msg.chars().any(char::is_control));
        assert!(!msg.chars().any(|c| c.is_ascii_digit()));
    }
}

#[test]
fn req_v2_s02_proc_net_tcp_and_tcp6_fallback_parsing() {
    let proxy_v4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 41000);
    let peer_v4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 51234);
    let other_v4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 59999);

    let tcp_table = format!(
        "{PROC_TCP_HEADER}\n\
            0: {} {} 01 00000000:00000000 00:00000000 00000000  1001        0 100 1 0 100 0\n\
            1: {} {} 01 00000000:00000000 00:00000000 00000000  1000        0 101 1 0 100 0\n",
        proc_v4_token(other_v4),
        proc_v4_token(proxy_v4),
        proc_v4_token(peer_v4),
        proc_v4_token(proxy_v4),
    );
    assert_eq!(
        parse_proc_net_tcp_uid(&tcp_table, proxy_v4, peer_v4),
        PeerUidLookup::Found(1000)
    );
    assert_eq!(
        parse_proc_net_tcp_uid(&tcp_table, proxy_v4, other_v4),
        PeerUidLookup::Found(1001)
    );
    assert_eq!(
        verify_peer_uid(1000, parse_proc_net_tcp_uid(&tcp_table, proxy_v4, other_v4)),
        Err(AccessDenial::UidMismatch)
    );

    // Valid hidepid=2 / header-only table -> NotFound -> fail-closed PeerNotFound.
    let hidepid_table = format!("{PROC_TCP_HEADER}\n");
    let lookup_missing = parse_proc_net_tcp_uid(&hidepid_table, proxy_v4, peer_v4);
    assert_eq!(lookup_missing, PeerUidLookup::NotFound);
    assert_eq!(
        verify_peer_uid(1000, lookup_missing),
        Err(AccessDenial::PeerNotFound)
    );

    // Lowercase hex and tab-separated header remain valid; directionality must not match
    // proxy's own row (`local == proxy, remote == peer`) as the peer socket.
    let lowercase_v4_table = format!(
        "sl\tlocal_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n\
         0: {} {} 01 00000000:00000000 00:00000000 00000000  1000  0 101\n",
        proc_v4_token(peer_v4).to_ascii_lowercase(),
        proc_v4_token(proxy_v4).to_ascii_lowercase(),
    );
    assert_eq!(
        parse_proc_net_tcp_uid(&lowercase_v4_table, proxy_v4, peer_v4),
        PeerUidLookup::Found(1000)
    );
    let proxy_only_v4 = format!(
        "{PROC_TCP_HEADER}\n\
         0: {} {} 01 00000000:00000000 00:00000000 00000000  1000  0 101\n",
        proc_v4_token(proxy_v4),
        proc_v4_token(peer_v4),
    );
    assert_eq!(
        parse_proc_net_tcp_uid(&proxy_only_v4, proxy_v4, peer_v4),
        PeerUidLookup::NotFound
    );

    // ACC-001 regressions: empty, headerless, truncated, signed, or malformed procfs tables must fail
    // closed (`LookupFailed`), even if a valid matching row also exists in the same table.
    for bad_v4_table in [
        "".to_owned(),
        "   \n\n".to_owned(),
        format!(
            "0: {} {} 01 00000000:00000000 00:00000000 00000000  1000        0 101\n",
            proc_v4_token(peer_v4),
            proc_v4_token(proxy_v4),
        ),
        format!(
            "{PROC_TCP_HEADER}\n\
             0: {} {} 01 00000000:00000000 00:00000000 00000000  1000        0 101\n\
             1: {} {} 01 00000000:00000000 00:00000000 00000000  1001        0 102\n",
            proc_v4_token(peer_v4),
            proc_v4_token(proxy_v4),
            proc_v4_token(peer_v4),
            proc_v4_token(proxy_v4),
        ),
        format!(
            "{PROC_TCP_HEADER}\n\
             0: {} {} 01 00000000:00000000 00:00000000 00000000  not_uid  0 101\n",
            proc_v4_token(peer_v4),
            proc_v4_token(proxy_v4),
        ),
        // Signed `+1000` UID must be rejected fail-closed.
        format!(
            "{PROC_TCP_HEADER}\n\
             0: {} {} 01 00000000:00000000 00:00000000 00000000  +1000  0 101\n",
            proc_v4_token(peer_v4),
            proc_v4_token(proxy_v4),
        ),
        // Signed `+` hex address must be rejected fail-closed.
        format!(
            "{PROC_TCP_HEADER}\n\
             0: +100007F:C822 {} 01 00000000:00000000 00:00000000 00000000  1000  0 101\n",
            proc_v4_token(proxy_v4),
        ),
        // Truncated non-matching row alongside valid matching row -> LookupFailed.
        format!(
            "{PROC_TCP_HEADER}\n\
             0: {} {} 01 00000000:00000000 00:00000000 00000000  1000  0 101\n\
             1: 0100007F:9999\n",
            proc_v4_token(peer_v4),
            proc_v4_token(proxy_v4),
        ),
        // Malformed hex address on non-matching row -> LookupFailed.
        format!(
            "{PROC_TCP_HEADER}\n\
             0: {} {} 01 00000000:00000000 00:00000000 00000000  1000  0 101\n\
             1: ZZZZZZZZ:9999 {} 01 00000000:00000000 00:00000000 00000000  1000  0 102\n",
            proc_v4_token(peer_v4),
            proc_v4_token(proxy_v4),
            proc_v4_token(proxy_v4),
        ),
        // Invalid sl column without ':' -> LookupFailed.
        format!(
            "{PROC_TCP_HEADER}\n\
             bad_sl {} {} 01 00000000:00000000 00:00000000 00000000  1000  0 101\n",
            proc_v4_token(peer_v4),
            proc_v4_token(proxy_v4),
        ),
    ] {
        let res = parse_proc_net_tcp_uid(&bad_v4_table, proxy_v4, peer_v4);
        assert_eq!(
            res,
            PeerUidLookup::LookupFailed,
            "expected LookupFailed for malformed IPv4 procfs table: {bad_v4_table:?}"
        );
        assert_eq!(verify_peer_uid(1000, res), Err(AccessDenial::LookupFailed));
    }

    // IPv6 loopback `/proc/net/tcp6` exact 4-tuple, directionality, hidepid=2, and malformed failure.
    let proxy_v6 = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 41001, 0, 0);
    let peer_v6 = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 52000, 0, 0);
    let tcp6_table = format!(
        "{PROC_TCP6_HEADER}\n\
            0: {} {} 01 00000000:00000000 00:00000000 00000000  1000        0 202\n",
        proc_v6_token(peer_v6),
        proc_v6_token(proxy_v6),
    );
    assert_eq!(
        parse_proc_net_tcp6_uid(&tcp6_table, proxy_v6, peer_v6),
        PeerUidLookup::Found(1000)
    );
    let tcp6_lowercase = format!(
        "{PROC_TCP6_HEADER}\n\
         0: {} {} 01 00000000:00000000 00:00000000 00000000  1000        0 202\n",
        proc_v6_token(peer_v6).to_ascii_lowercase(),
        proc_v6_token(proxy_v6).to_ascii_lowercase(),
    );
    assert_eq!(
        parse_proc_net_tcp6_uid(&tcp6_lowercase, proxy_v6, peer_v6),
        PeerUidLookup::Found(1000)
    );
    assert_eq!(
        parse_proc_net_tcp6_uid(
            &tcp6_table,
            proxy_v6,
            SocketAddrV6::new(Ipv6Addr::LOCALHOST, 52001, 0, 0)
        ),
        PeerUidLookup::NotFound
    );
    // Proxy's own IPv6 socket row (`local == proxy, remote == peer`) must not match as peer.
    let proxy_only_v6 = format!(
        "{PROC_TCP6_HEADER}\n\
         0: {} {} 01 00000000:00000000 00:00000000 00000000  1000        0 202\n",
        proc_v6_token(proxy_v6),
        proc_v6_token(peer_v6),
    );
    assert_eq!(
        parse_proc_net_tcp6_uid(&proxy_only_v6, proxy_v6, peer_v6),
        PeerUidLookup::NotFound
    );
    // Valid hidepid=2 header-only `/proc/net/tcp6` -> NotFound -> fail-closed PeerNotFound.
    assert_eq!(
        parse_proc_net_tcp6_uid(&format!("{PROC_TCP6_HEADER}\n"), proxy_v6, peer_v6),
        PeerUidLookup::NotFound
    );

    for bad_v6_table in [
        "".to_owned(),
        "malformed without header".to_owned(),
        format!(
            "{PROC_TCP6_HEADER}\n\
             0: {} {} 01 00000000:00000000 00:00000000 00000000  1000  0 202\n\
             1: {} {} 01 00000000:00000000 00:00000000 00000000  1001  0 203\n",
            proc_v6_token(peer_v6),
            proc_v6_token(proxy_v6),
            proc_v6_token(peer_v6),
            proc_v6_token(proxy_v6),
        ),
        format!(
            "{PROC_TCP6_HEADER}\n\
             0: {} {} 01 00000000:00000000 00:00000000 00000000  +1000  0 202\n",
            proc_v6_token(peer_v6),
            proc_v6_token(proxy_v6),
        ),
        format!(
            "{PROC_TCP6_HEADER}\n\
             0: {} {} 01 00000000:00000000 00:00000000 00000000  1000  0 202\n\
             1: 00000000000000000000000001000000:CB20\n",
            proc_v6_token(peer_v6),
            proc_v6_token(proxy_v6),
        ),
        format!(
            "{PROC_TCP6_HEADER}\n\
             0: +0000000000000000000000001000000:CB20 {} 01 00000000:00000000 00:00000000 00000000  1000  0 202\n",
            proc_v6_token(proxy_v6),
        ),
    ] {
        assert_eq!(
            parse_proc_net_tcp6_uid(&bad_v6_table, proxy_v6, peer_v6),
            PeerUidLookup::LookupFailed,
            "expected LookupFailed for malformed IPv6 procfs table: {bad_v6_table:?}"
        );
    }
}

#[test]
fn req_v2_s02_s06_access_denial_and_cancellation_release_quota_permits()
-> Result<(), Box<dyn Error>> {
    let rt = Builder::new_current_thread()
        .max_blocking_threads(MAX_BLOCKING_THREADS)
        .enable_time()
        .build()?;
    let budget = ResourceBudget::default();
    let max_conns = usize::from(budget.max_connections());
    let max_hs = usize::from(MAX_PENDING_HANDSHAKES);
    let conn_sem = Arc::new(Semaphore::new(max_conns));
    let hs_sem = Arc::new(Semaphore::new(max_hs));

    rt.block_on(async {
        // Unauthorized peer UID (1001 vs 1000) denies access and releases both permits.
        let denied = async {
            let _conn = conn_sem
                .clone()
                .try_acquire_owned()
                .map_err(|_| AccessDenial::LookupFailed)?;
            let _hs = hs_sem
                .clone()
                .try_acquire_owned()
                .map_err(|_| AccessDenial::LookupFailed)?;
            verify_peer_uid(1000, PeerUidLookup::Found(1001))
        }
        .await;
        assert_eq!(denied, Err(AccessDenial::UidMismatch));
        assert_eq!(conn_sem.available_permits(), max_conns);
        assert_eq!(hs_sem.available_permits(), max_hs);

        // Failed lookup fails closed and restores both permits.
        let failed = async {
            let _conn = conn_sem
                .clone()
                .try_acquire_owned()
                .map_err(|_| AccessDenial::LookupFailed)?;
            let _hs = hs_sem
                .clone()
                .try_acquire_owned()
                .map_err(|_| AccessDenial::LookupFailed)?;
            verify_peer_uid(1000, PeerUidLookup::LookupFailed)
        }
        .await;
        assert_eq!(failed, Err(AccessDenial::LookupFailed));
        assert_eq!(conn_sem.available_permits(), max_conns);
        assert_eq!(hs_sem.available_permits(), max_hs);

        // ACC-002: deterministic task abort cancellation using oneshot handshake (timer-free).
        let (entered_tx, entered_rx) = oneshot::channel::<bool>();
        let task = tokio::spawn({
            let conn_sem = conn_sem.clone();
            let hs_sem = hs_sem.clone();
            async move {
                let Ok(_conn) = conn_sem.try_acquire_owned() else {
                    let _ = entered_tx.send(false);
                    return;
                };
                let Ok(_hs) = hs_sem.try_acquire_owned() else {
                    let _ = entered_tx.send(false);
                    return;
                };
                let _ = entered_tx.send(true);
                pending::<()>().await;
            }
        });
        assert!(entered_rx.await?);
        assert_eq!(conn_sem.available_permits(), max_conns - 1);
        assert_eq!(hs_sem.available_permits(), max_hs - 1);
        task.abort();
        let join_err = task.await;
        assert!(join_err.is_err());
        assert_eq!(conn_sem.available_permits(), max_conns);
        assert_eq!(hs_sem.available_permits(), max_hs);

        // Timeout cancellation guarded by AtomicBool confirming both permits were acquired
        // inside the timed-out future before being released upon expiration.
        let acquired = Arc::new(AtomicBool::new(false));
        let acquired_clone = acquired.clone();
        let timeout_conn_sem = conn_sem.clone();
        let timeout_hs_sem = hs_sem.clone();
        let cancelled = tokio::time::timeout(Duration::from_millis(25), async move {
            let _conn = timeout_conn_sem.try_acquire_owned()?;
            let _hs = timeout_hs_sem.try_acquire_owned()?;
            acquired_clone.store(true, Ordering::SeqCst);
            pending::<()>().await;
            Ok::<(), Box<dyn Error>>(())
        })
        .await;
        assert!(cancelled.is_err());
        assert!(acquired.load(Ordering::SeqCst));
        assert_eq!(conn_sem.available_permits(), max_conns);
        assert_eq!(hs_sem.available_permits(), max_hs);

        Ok::<(), Box<dyn Error>>(())
    })?;

    Ok(())
}
