#![forbid(unsafe_code)]

use std::error::Error;
use std::sync::Arc;
use std::sync::mpsc;
use std::time::Duration;

use dpissoff_core::resource::{
    DNS_CONCURRENCY_LIMIT, MAX_BLOCKING_THREADS, MAX_PENDING_HANDSHAKES, ResourceBudget,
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

        // Saturation rejects additional acquisitions deterministically, and timeout
        // cancellation drops the pending future's permits cleanly.
        let mut held = Vec::with_capacity(usize::from(MAX_PENDING_HANDSHAKES));
        for _ in 0..MAX_PENDING_HANDSHAKES {
            held.push(hs_sem.clone().try_acquire_owned()?);
        }
        assert_eq!(hs_sem.available_permits(), 0);
        assert!(hs_sem.clone().try_acquire_owned().is_err());
        drop(held);
        assert_eq!(
            hs_sem.available_permits(),
            usize::from(MAX_PENDING_HANDSHAKES)
        );

        let timed_out = tokio::time::timeout(Duration::from_millis(10), async {
            let _conn = conn_sem.clone().try_acquire_owned()?;
            let _hs = hs_sem.clone().try_acquire_owned()?;
            tokio::time::sleep(Duration::from_secs(5)).await;
            Ok::<(), Box<dyn Error>>(())
        })
        .await;
        assert!(timed_out.is_err());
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
fn blocking_dns_permit_remains_held_until_blocking_task_finishes() -> Result<(), Box<dyn Error>> {
    let rt = build_bounded_runtime()?;
    let dns_sem = Arc::new(Semaphore::new(DNS_CONCURRENCY_LIMIT));

    rt.block_on(async {
        let permit = dns_sem.clone().try_acquire_owned()?;
        assert_eq!(dns_sem.available_permits(), DNS_CONCURRENCY_LIMIT - 1);

        let (tx, rx) = mpsc::channel::<()>();
        let (done_tx, done_rx) = mpsc::channel::<()>();

        let handle = tokio::task::spawn_blocking(move || {
            let _held_permit = permit;
            let _ = rx.recv_timeout(Duration::from_secs(2));
            let _ = done_tx.send(());
        });

        // Outer timeout fires while the blocking closure is still running; permit MUST
        // stay held inside the blocking task rather than leaking back to allow pool exhaustion.
        let waiter = tokio::time::timeout(Duration::from_millis(15), handle).await;
        assert!(waiter.is_err());
        assert_eq!(dns_sem.available_permits(), DNS_CONCURRENCY_LIMIT - 1);

        // Unblock the blocking closure and confirm the permit is released cleanly.
        tx.send(())?;
        done_rx.recv_timeout(Duration::from_secs(2))?;

        // Give Tokio a brief poll/yield if needed for final drop visibility.
        for _ in 0..20 {
            if dns_sem.available_permits() == DNS_CONCURRENCY_LIMIT {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(dns_sem.available_permits(), DNS_CONCURRENCY_LIMIT);

        Ok::<(), Box<dyn Error>>(())
    })?;

    Ok(())
}

#[test]
fn safe_rustix_rlimit_nofile_reconciles_with_resource_budget() -> Result<(), Box<dyn Error>> {
    let limit = getrlimit(Resource::Nofile);
    let soft_nofile = limit.current.unwrap_or(u64::MAX);
    let budget = ResourceBudget::default();
    let adjusted = budget.adjust_for_nofile(soft_nofile)?;

    assert!(adjusted.effective_max_connections >= 1);
    assert!(adjusted.effective_max_connections <= budget.max_connections());
    if soft_nofile < u64::MAX {
        assert!(u64::from(adjusted.required_fds) <= soft_nofile);
    }
    Ok(())
}
