#![forbid(unsafe_code)]

use std::error::Error;
use std::future::pending;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use dpissoff_core::CoreError;
use dpissoff_core::resource::{
    ABSOLUTE_MAX_CONNECTIONS, DEFAULT_MAX_CONNECTIONS, DNS_CONCURRENCY_LIMIT, MAX_BLOCKING_THREADS,
    MAX_PENDING_HANDSHAKES, ResourceBudget, TimeoutBudget,
};
use rustix::process::{Resource, getrlimit};
use tokio::runtime::Builder;
use tokio::sync::Semaphore;

fn build_bounded_runtime() -> Result<tokio::runtime::Runtime, Box<dyn Error>> {
    Ok(Builder::new_current_thread()
        .max_blocking_threads(MAX_BLOCKING_THREADS)
        .enable_time()
        .build()?)
}

#[test]
fn quota_permits_release_on_error_and_timeout_cancellation() -> Result<(), Box<dyn Error>> {
    let rt = build_bounded_runtime()?;
    let budget = ResourceBudget::default();
    let conn_sem = Arc::new(Semaphore::new(usize::from(budget.max_connections())));
    let hs_sem = Arc::new(Semaphore::new(usize::from(MAX_PENDING_HANDSHAKES)));

    rt.block_on(async {
        // Early error path releases both connection and handshake permits via RAII Drop.
        let err_res: Result<(), &'static str> = async {
            let _conn = conn_sem
                .clone()
                .try_acquire_owned()
                .map_err(|_| "conn quota")?;
            let _hs = hs_sem
                .clone()
                .try_acquire_owned()
                .map_err(|_| "handshake quota")?;
            assert_eq!(
                conn_sem.available_permits(),
                usize::from(budget.max_connections()) - 1
            );
            assert_eq!(
                hs_sem.available_permits(),
                usize::from(MAX_PENDING_HANDSHAKES) - 1
            );
            Err("simulated pre-relay failure")
        }
        .await;
        assert!(err_res.is_err());
        assert_eq!(
            conn_sem.available_permits(),
            usize::from(budget.max_connections())
        );
        assert_eq!(
            hs_sem.available_permits(),
            usize::from(MAX_PENDING_HANDSHAKES)
        );

        // Deterministic timeout cancellation over `pending()` releases held permits immediately,
        // with AtomicBool proving both permits were acquired before expiration.
        let acquired = Arc::new(AtomicBool::new(false));
        let acquired_clone = acquired.clone();
        let timed_out = tokio::time::timeout(Duration::from_millis(25), async {
            let _conn = conn_sem.clone().try_acquire_owned()?;
            let _hs = hs_sem.clone().try_acquire_owned()?;
            assert_eq!(
                conn_sem.available_permits(),
                usize::from(budget.max_connections()) - 1
            );
            assert_eq!(
                hs_sem.available_permits(),
                usize::from(MAX_PENDING_HANDSHAKES) - 1
            );
            acquired_clone.store(true, Ordering::SeqCst);
            pending::<()>().await;
            Ok::<(), Box<dyn Error>>(())
        })
        .await;
        assert!(timed_out.is_err());
        assert!(acquired.load(Ordering::SeqCst));
        assert_eq!(
            conn_sem.available_permits(),
            usize::from(budget.max_connections())
        );
        assert_eq!(
            hs_sem.available_permits(),
            usize::from(MAX_PENDING_HANDSHAKES)
        );

        Ok::<(), Box<dyn Error>>(())
    })?;

    Ok(())
}

#[test]
fn connection_quota_saturation_rejects_excess_and_recovers_cleanly() -> Result<(), Box<dyn Error>> {
    let budgets = [
        ResourceBudget::default(),
        ResourceBudget::try_new(ABSOLUTE_MAX_CONNECTIONS, TimeoutBudget::default())?,
    ];
    assert_eq!(budgets[0].max_connections(), DEFAULT_MAX_CONNECTIONS);
    assert_eq!(budgets[1].max_connections(), ABSOLUTE_MAX_CONNECTIONS);

    for budget in budgets {
        let cap = usize::from(budget.max_connections());
        let conn_sem = Arc::new(Semaphore::new(cap));
        let mut held = Vec::with_capacity(cap);
        for _ in 0..cap {
            held.push(conn_sem.clone().try_acquire_owned()?);
        }
        assert_eq!(conn_sem.available_permits(), 0);
        assert!(conn_sem.clone().try_acquire_owned().is_err());

        // Releasing a single permit recovers exactly one connection slot.
        let popped = held.pop().ok_or("expected non-empty permit vector")?;
        drop(popped);
        assert_eq!(conn_sem.available_permits(), 1);
        let replacement = conn_sem.clone().try_acquire_owned()?;
        assert_eq!(conn_sem.available_permits(), 0);
        assert!(conn_sem.clone().try_acquire_owned().is_err());

        drop(replacement);
        drop(held);
        assert_eq!(conn_sem.available_permits(), cap);
    }

    // Pending-handshake quota (`MAX_PENDING_HANDSHAKES = 64`) also saturates and recovers cleanly.
    let hs_cap = usize::from(MAX_PENDING_HANDSHAKES);
    let hs_sem = Arc::new(Semaphore::new(hs_cap));
    let mut held_hs = Vec::with_capacity(hs_cap);
    for _ in 0..hs_cap {
        held_hs.push(hs_sem.clone().try_acquire_owned()?);
    }
    assert_eq!(hs_sem.available_permits(), 0);
    assert!(hs_sem.clone().try_acquire_owned().is_err());
    drop(held_hs);
    assert_eq!(hs_sem.available_permits(), hs_cap);

    Ok(())
}

#[test]
fn blocking_dns_permit_remains_held_until_blocking_task_finishes() -> Result<(), Box<dyn Error>> {
    let rt = build_bounded_runtime()?;
    let dns_sem = Arc::new(Semaphore::new(DNS_CONCURRENCY_LIMIT));

    rt.block_on(async {
        let permit = dns_sem.clone().try_acquire_owned()?;
        assert_eq!(dns_sem.available_permits(), DNS_CONCURRENCY_LIMIT - 1);

        let (started_tx, started_rx) = mpsc::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let (done_tx, done_rx) = mpsc::channel::<()>();

        let handle = tokio::task::spawn_blocking(move || {
            let held_permit = permit;
            let _ = started_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(5));
            drop(held_permit);
            let _ = done_tx.send(());
        });

        // Wait deterministically until the blocking task owns the permit, verify an outer
        // timeout does not release it prematurely, and verify full DNS_CONCURRENCY_LIMIT saturation.
        started_rx.recv_timeout(Duration::from_secs(5))?;
        let waiter = tokio::time::timeout(Duration::from_millis(5), handle).await;
        assert!(waiter.is_err());
        assert_eq!(dns_sem.available_permits(), DNS_CONCURRENCY_LIMIT - 1);

        let mut remaining_dns = Vec::with_capacity(DNS_CONCURRENCY_LIMIT - 1);
        for _ in 0..(DNS_CONCURRENCY_LIMIT - 1) {
            remaining_dns.push(dns_sem.clone().try_acquire_owned()?);
        }
        assert_eq!(dns_sem.available_permits(), 0);
        assert!(dns_sem.clone().try_acquire_owned().is_err());
        drop(remaining_dns);
        assert_eq!(dns_sem.available_permits(), DNS_CONCURRENCY_LIMIT - 1);

        // Unblock the blocking closure; explicit `drop(held_permit)` precedes `done_tx.send(())`,
        // so completion guarantees deterministic immediate release without sleep/polling.
        release_tx.send(())?;
        done_rx.recv_timeout(Duration::from_secs(5))?;
        assert_eq!(dns_sem.available_permits(), DNS_CONCURRENCY_LIMIT);

        Ok::<(), Box<dyn Error>>(())
    })?;

    Ok(())
}

#[test]
fn safe_rustix_rlimit_nofile_reconciles_with_resource_budget() -> Result<(), Box<dyn Error>> {
    let default_budget = ResourceBudget::default();
    let max_budget = ResourceBudget::try_new(ABSOLUTE_MAX_CONNECTIONS, TimeoutBudget::default())?;

    // Environment-independent deterministic table across constrained and unconstrained RLIMIT_NOFILE.
    for synthetic_soft in [0_u64, 65, 66, 128, 576, 1024, 4096, u64::MAX] {
        for budget in [default_budget, max_budget] {
            if synthetic_soft < 66 {
                assert!(matches!(
                    budget.adjust_for_nofile(synthetic_soft),
                    Err(CoreError::InvalidResourceBudget(_))
                ));
            } else {
                let adjusted = budget.adjust_for_nofile(synthetic_soft)?;
                assert!(adjusted.effective_max_connections >= 1);
                assert!(adjusted.effective_max_connections <= budget.max_connections());
                if synthetic_soft < u64::MAX {
                    assert!(u64::from(adjusted.required_fds) <= synthetic_soft);
                }
            }
        }
    }

    // Assert exact clamping behavior against RLIMIT_NOFILE = 1024 (`1024 - 64 = 960 -> 480 connections`).
    let clamped_max = max_budget.adjust_for_nofile(1024)?;
    assert_eq!(clamped_max.effective_max_connections, 480);
    assert!(clamped_max.clamped);
    let unclamped_default = default_budget.adjust_for_nofile(1024)?;
    assert_eq!(unclamped_default.effective_max_connections, 256);
    assert!(!unclamped_default.clamped);

    // Also reconcile safely against the current host/sandbox RLIMIT_NOFILE without assuming a fixed value.
    let limit = getrlimit(Resource::Nofile);
    let host_soft = limit.current.unwrap_or(u64::MAX);
    if host_soft < 66 {
        assert!(matches!(
            default_budget.adjust_for_nofile(host_soft),
            Err(CoreError::InvalidResourceBudget(_))
        ));
    } else {
        let adjusted = default_budget.adjust_for_nofile(host_soft)?;
        assert!(adjusted.effective_max_connections >= 1);
        assert!(adjusted.effective_max_connections <= default_budget.max_connections());
        if host_soft < u64::MAX {
            assert!(u64::from(adjusted.required_fds) <= host_soft);
        }
    }
    Ok(())
}
