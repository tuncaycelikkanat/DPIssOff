#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::error::Error;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::Duration;

use dpissoff_cli::runtime::SessionStorage;
use dpissoff_cli::session::{ManagedSession, SessionHealth, SessionManager, TerminateOutcome};
use dpissoff_cli::sys::pidfd::{
    ControlledChildGuard, LinuxProcessInspector, ProcessInspector, ProcessOpenOutcome,
    ProcessSignal, SignalError, SignallableProcess, current_process_identity,
};
use dpissoff_core::config::CONFIG_SCHEMA_VERSION;
use dpissoff_core::profile::ProfileName;
use dpissoff_core::resource::MAX_BLOCKING_THREADS;
use dpissoff_core::session::{
    ProcessIdentity, ProcessVerification, RawSessionMetadata, SessionId, SessionMetadata,
    StaleReason,
};
use dpissoff_core::{CoreError, CoreResult};
use tokio::runtime::Builder;
use tokio::sync::oneshot;

#[derive(Debug)]
enum Slot {
    Valid(SessionMetadata),
    Corrupt,
    SecurityViolation,
}

#[derive(Debug, Default)]
struct ConcurrentMockStorage {
    slots: Mutex<BTreeMap<SessionId, Slot>>,
    temp_orphans: AtomicUsize,
}

impl ConcurrentMockStorage {
    fn insert_valid(&self, meta: SessionMetadata) -> Result<(), Box<dyn Error>> {
        let mut guard = self.slots.lock().map_err(|_| "storage mutex poisoned")?;
        guard.insert(meta.session_id().clone(), Slot::Valid(meta));
        Ok(())
    }

    fn insert_slot(&self, id: SessionId, slot: Slot) -> Result<(), Box<dyn Error>> {
        let mut guard = self.slots.lock().map_err(|_| "storage mutex poisoned")?;
        guard.insert(id, slot);
        Ok(())
    }
}

impl SessionStorage for ConcurrentMockStorage {
    fn list_session_ids(&self) -> CoreResult<Vec<SessionId>> {
        let guard = self
            .slots
            .lock()
            .map_err(|_| CoreError::RuntimeDirectory("mutex poisoned".to_owned()))?;
        Ok(guard.keys().cloned().collect())
    }

    fn read_session_if_exists(
        &self,
        session_id: &SessionId,
    ) -> CoreResult<Option<SessionMetadata>> {
        let guard = self
            .slots
            .lock()
            .map_err(|_| CoreError::RuntimeDirectory("mutex poisoned".to_owned()))?;
        match guard.get(session_id) {
            None => Ok(None),
            Some(Slot::Valid(meta)) => Ok(Some(meta.clone())),
            Some(Slot::Corrupt) => Err(CoreError::InvalidMetadata("corrupt json".to_owned())),
            Some(Slot::SecurityViolation) => {
                Err(CoreError::FilesystemSecurity("untrusted slot".to_owned()))
            }
        }
    }

    fn update_session(&self, metadata: &SessionMetadata) -> CoreResult<PathBuf> {
        let mut guard = self
            .slots
            .lock()
            .map_err(|_| CoreError::RuntimeDirectory("mutex poisoned".to_owned()))?;
        let id = metadata.session_id().clone();
        match guard.get(&id) {
            Some(Slot::Valid(existing)) => {
                if existing.profile_name() != metadata.profile_name()
                    || existing.dpissoff_identity() != metadata.dpissoff_identity()
                    || existing.scope_unit() != metadata.scope_unit()
                {
                    return Err(CoreError::InvalidMetadata(
                        "immutable session identity changed".to_owned(),
                    ));
                }
                guard.insert(id, Slot::Valid(metadata.clone()));
                Ok(PathBuf::from("mock"))
            }
            Some(_) => Err(CoreError::FilesystemSecurity("bad slot".to_owned())),
            None => Err(CoreError::InvalidMetadata(
                "session metadata file does not exist".to_owned(),
            )),
        }
    }

    fn remove_session_if_exists(&self, session_id: &SessionId) -> CoreResult<bool> {
        let mut guard = self
            .slots
            .lock()
            .map_err(|_| CoreError::RuntimeDirectory("mutex poisoned".to_owned()))?;
        Ok(guard.remove(session_id).is_some())
    }

    fn remove_session_if_identity_matches(
        &self,
        session_id: &SessionId,
        expected_owner: ProcessIdentity,
    ) -> CoreResult<bool> {
        let mut guard = self
            .slots
            .lock()
            .map_err(|_| CoreError::RuntimeDirectory("mutex poisoned".to_owned()))?;
        let owner_matches = matches!(
            guard.get(session_id),
            Some(Slot::Valid(existing)) if existing.dpissoff_identity() == expected_owner
        );
        if owner_matches {
            guard.remove(session_id);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn remove_verified_corrupt_session(&self, session_id: &SessionId) -> CoreResult<bool> {
        let mut guard = self
            .slots
            .lock()
            .map_err(|_| CoreError::RuntimeDirectory("mutex poisoned".to_owned()))?;
        if matches!(guard.get(session_id), Some(Slot::Corrupt)) {
            guard.remove(session_id);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn prune_orphaned_temp_files(&self, _min_age: Duration) -> CoreResult<usize> {
        Ok(self.temp_orphans.swap(0, Ordering::AcqRel))
    }
}

#[derive(Debug, Clone)]
struct FakeProcessBehavior {
    verification: ProcessVerification,
    exit_on_term: bool,
    exit_on_kill: bool,
}

#[derive(Default)]
struct MockProcessRegistry {
    entries: Mutex<BTreeMap<(u32, u64), FakeProcessBehavior>>,
    signals: Mutex<Vec<(ProcessIdentity, ProcessSignal)>>,
}

impl MockProcessRegistry {
    fn set(
        &self,
        id: ProcessIdentity,
        behavior: FakeProcessBehavior,
    ) -> Result<(), Box<dyn Error>> {
        let mut guard = self.entries.lock().map_err(|_| "registry mutex poisoned")?;
        guard.insert((id.pid(), id.start_time_ticks()), behavior);
        Ok(())
    }

    fn recorded_signals(&self) -> Result<Vec<(ProcessIdentity, ProcessSignal)>, Box<dyn Error>> {
        let guard = self.signals.lock().map_err(|_| "signals mutex poisoned")?;
        Ok(guard.clone())
    }
}

#[derive(Clone)]
struct MockProcessInspector(Arc<MockProcessRegistry>);

struct MockSignallableHandle {
    id: ProcessIdentity,
    registry: Arc<MockProcessRegistry>,
}

impl SignallableProcess for MockSignallableHandle {
    fn send_signal(&self, signal: ProcessSignal) -> Result<(), SignalError> {
        let mut sigs = self
            .registry
            .signals
            .lock()
            .map_err(|_| SignalError::Failed)?;
        sigs.push((self.id, signal));
        drop(sigs);

        let mut entries = self
            .registry
            .entries
            .lock()
            .map_err(|_| SignalError::Failed)?;
        if let Some(entry) = entries.get_mut(&(self.id.pid(), self.id.start_time_ticks())) {
            let exits = match signal {
                ProcessSignal::Term => entry.exit_on_term,
                ProcessSignal::Kill => entry.exit_on_kill,
            };
            if exits {
                entry.verification = ProcessVerification::Exited;
            }
        }
        Ok(())
    }
}

impl ProcessInspector for MockProcessInspector {
    type Handle = MockSignallableHandle;

    fn open_verified(&self, expected: ProcessIdentity) -> ProcessOpenOutcome<Self::Handle> {
        let Ok(guard) = self.0.entries.lock() else {
            return ProcessOpenOutcome::Unverifiable;
        };
        match guard
            .get(&(expected.pid(), expected.start_time_ticks()))
            .map(|b| b.verification)
        {
            Some(ProcessVerification::Alive) => ProcessOpenOutcome::Alive(MockSignallableHandle {
                id: expected,
                registry: Arc::clone(&self.0),
            }),
            Some(ProcessVerification::Zombie) => ProcessOpenOutcome::Zombie,
            Some(ProcessVerification::Exited) | None => ProcessOpenOutcome::Exited,
            Some(ProcessVerification::PidReused {
                observed_start_time_ticks,
            }) => ProcessOpenOutcome::PidReused {
                observed_start_time_ticks,
            },
            Some(ProcessVerification::Unverifiable) => ProcessOpenOutcome::Unverifiable,
        }
    }
}

fn make_session(
    id_hex: &str,
    owner_pid: u32,
    owner_ticks: u64,
    app_pid: u32,
    app_ticks: u64,
    port: u16,
) -> CoreResult<SessionMetadata> {
    let session_id = SessionId::parse(id_hex)?;
    let profile = ProfileName::parse("chromium")?;
    SessionMetadata::try_new(RawSessionMetadata {
        version: CONFIG_SCHEMA_VERSION,
        scope_unit: session_id.scope_unit(&profile),
        session_id,
        profile_name: profile.as_str().to_owned(),
        dpissoff_pid: owner_pid,
        dpissoff_start_time_ticks: owner_ticks,
        app_pid,
        app_start_time_ticks: app_ticks,
        listen_v4: Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)),
        listen_v6: None,
        started_at_unix: 1_760_000_000,
    })
}

#[test]
fn stale_session_detection_and_pid_reuse_zero_signal_lifecycle() -> Result<(), Box<dyn Error>> {
    let storage = Arc::new(ConcurrentMockStorage::default());
    storage.temp_orphans.store(3, Ordering::Release);
    let registry = Arc::new(MockProcessRegistry::default());

    let s_exited = make_session("00000001", 101, 5001, 102, 5002, 41001)?;
    let s_zombie = make_session("00000002", 201, 5003, 202, 5004, 41002)?;
    let s_reused = make_session("00000003", 301, 5005, 302, 5006, 41003)?;
    let s_unverifiable = make_session("00000004", 401, 5007, 402, 5008, 41004)?;
    let s_app_gone = make_session("00000005", 501, 5009, 502, 5010, 41005)?;
    let s_stubborn = make_session("00000006", 601, 5011, 602, 5012, 41006)?;
    let id_corrupt = SessionId::parse("00000007")?;
    let id_sec = SessionId::parse("00000008")?;

    for s in [
        &s_exited,
        &s_zombie,
        &s_reused,
        &s_unverifiable,
        &s_app_gone,
        &s_stubborn,
    ] {
        storage.insert_valid(s.clone())?;
    }
    storage.insert_slot(id_corrupt.clone(), Slot::Corrupt)?;
    storage.insert_slot(id_sec.clone(), Slot::SecurityViolation)?;

    registry.set(
        s_exited.dpissoff_identity(),
        FakeProcessBehavior {
            verification: ProcessVerification::Exited,
            exit_on_term: false,
            exit_on_kill: false,
        },
    )?;
    registry.set(
        s_zombie.dpissoff_identity(),
        FakeProcessBehavior {
            verification: ProcessVerification::Zombie,
            exit_on_term: false,
            exit_on_kill: false,
        },
    )?;
    registry.set(
        s_reused.dpissoff_identity(),
        FakeProcessBehavior {
            verification: ProcessVerification::PidReused {
                observed_start_time_ticks: 99_999,
            },
            exit_on_term: false,
            exit_on_kill: false,
        },
    )?;
    registry.set(
        s_unverifiable.dpissoff_identity(),
        FakeProcessBehavior {
            verification: ProcessVerification::Unverifiable,
            exit_on_term: false,
            exit_on_kill: false,
        },
    )?;
    registry.set(
        s_app_gone.dpissoff_identity(),
        FakeProcessBehavior {
            verification: ProcessVerification::Alive,
            exit_on_term: true,
            exit_on_kill: true,
        },
    )?;
    registry.set(
        s_stubborn.dpissoff_identity(),
        FakeProcessBehavior {
            verification: ProcessVerification::Alive,
            exit_on_term: false,
            exit_on_kill: true,
        },
    )?;

    let manager = SessionManager::new(
        Arc::clone(&storage),
        MockProcessInspector(Arc::clone(&registry)),
    );

    let report = manager.reconcile_sessions(true, Duration::from_secs(60))?;
    assert_eq!(report.pruned_sessions, 4);
    assert_eq!(report.pruned_temp_files, 3);
    assert!(registry.recorded_signals()?.is_empty());

    let app_gone_snap = report
        .sessions
        .iter()
        .find(|s| &s.session_id == s_app_gone.session_id())
        .ok_or("missing app_gone snapshot")?;
    assert_eq!(app_gone_snap.health, SessionHealth::AppExited);
    assert!(!app_gone_snap.pruned);

    // Re-insert PID-reused session and call `terminate_session` -> zero signals, stale pruned.
    storage.insert_valid(s_reused.clone())?;
    assert_eq!(
        manager.terminate_session(s_reused.session_id(), Duration::from_millis(30), true)?,
        TerminateOutcome::AlreadyStalePruned(StaleReason::OwnerPidReused)
    );
    assert!(registry.recorded_signals()?.is_empty());

    // Fail closed on `Unverifiable` and `FilesystemSecurity` (zero signals, retained intact).
    assert_eq!(
        manager.terminate_session(s_unverifiable.session_id(), Duration::from_millis(30), true)?,
        TerminateOutcome::Unverifiable
    );
    assert_eq!(
        manager.terminate_session(&id_sec, Duration::from_millis(30), true)?,
        TerminateOutcome::Unverifiable
    );
    assert!(registry.recorded_signals()?.is_empty());
    assert!(
        storage
            .read_session_if_exists(s_unverifiable.session_id())?
            .is_some()
    );
    assert!(storage.list_session_ids()?.contains(&id_sec));

    // Graceful SIGTERM on `s_app_gone` and escalated SIGKILL on `s_stubborn`.
    assert_eq!(
        manager.terminate_session(s_app_gone.session_id(), Duration::from_millis(30), true)?,
        TerminateOutcome::TerminatedGracefully
    );
    assert_eq!(
        manager.terminate_session(s_stubborn.session_id(), Duration::from_millis(20), true)?,
        TerminateOutcome::TerminatedForced
    );
    assert_eq!(
        registry.recorded_signals()?,
        vec![
            (s_app_gone.dpissoff_identity(), ProcessSignal::Term),
            (s_stubborn.dpissoff_identity(), ProcessSignal::Term),
            (s_stubborn.dpissoff_identity(), ProcessSignal::Kill),
        ]
    );

    Ok(())
}

#[test]
fn concurrent_session_updates_reconcile_and_removal_preserve_consistency()
-> Result<(), Box<dyn Error>> {
    let storage = Arc::new(ConcurrentMockStorage::default());
    let registry = Arc::new(MockProcessRegistry::default());

    let target = make_session("abcdef01", 701, 7001, 702, 7002, 42000)?;
    let stale = make_session("abcdef02", 703, 7003, 704, 7004, 42001)?;
    storage.insert_valid(target.clone())?;
    storage.insert_valid(stale.clone())?;

    registry.set(
        target.dpissoff_identity(),
        FakeProcessBehavior {
            verification: ProcessVerification::Alive,
            exit_on_term: true,
            exit_on_kill: true,
        },
    )?;
    registry.set(
        stale.dpissoff_identity(),
        FakeProcessBehavior {
            verification: ProcessVerification::Exited,
            exit_on_term: false,
            exit_on_kill: false,
        },
    )?;

    let barrier = Arc::new(Barrier::new(4));
    let removed_once = Arc::new(AtomicBool::new(false));
    let resurrected = Arc::new(AtomicBool::new(false));

    let mut handles = Vec::new();

    // Thread 1: repeatedly updates listener port; once removed, updates must fail closed.
    {
        let st = Arc::clone(&storage);
        let b = Arc::clone(&barrier);
        let base = target.clone();
        let res_flag = Arc::clone(&resurrected);
        handles.push(thread::spawn(move || {
            b.wait();
            for i in 0..80_u16 {
                let mut raw = base.to_raw();
                raw.listen_v4 = Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 42_100 + i));
                if let Ok(updated) = SessionMetadata::try_new(raw) {
                    if st.update_session(&updated).is_ok()
                        && matches!(st.read_session_if_exists(base.session_id()), Ok(None))
                    {
                        res_flag.store(true, Ordering::Release);
                    }
                }
            }
        }));
    }

    // Thread 2: removes `target` cleanly mid-stream.
    {
        let st = Arc::clone(&storage);
        let b = Arc::clone(&barrier);
        let id = target.session_id().clone();
        let owner = target.dpissoff_identity();
        let rem_flag = Arc::clone(&removed_once);
        handles.push(thread::spawn(move || {
            b.wait();
            thread::sleep(Duration::from_millis(1));
            if let Ok(true) = st.remove_session_if_identity_matches(&id, owner) {
                rem_flag.store(true, Ordering::Release);
            }
        }));
    }

    // Thread 3: runs concurrent reconciliation pruning stale entries.
    {
        let st = Arc::clone(&storage);
        let reg = Arc::clone(&registry);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let mgr = SessionManager::new(st, MockProcessInspector(reg));
            b.wait();
            for _ in 0..20 {
                let _ = mgr.reconcile_sessions(true, Duration::ZERO);
            }
        }));
    }

    // Thread 4: attempts identity-mismatched removal against `target` -> must NEVER remove.
    {
        let st = Arc::clone(&storage);
        let b = Arc::clone(&barrier);
        let id = target.session_id().clone();
        handles.push(thread::spawn(move || {
            b.wait();
            if let Ok(wrong_owner) = ProcessIdentity::try_new(9999, 9999) {
                let _ = st.remove_session_if_identity_matches(&id, wrong_owner);
            }
        }));
    }

    for h in handles {
        h.join().map_err(|_| "worker thread panicked")?;
    }

    assert!(removed_once.load(Ordering::Acquire));
    assert!(!resurrected.load(Ordering::Acquire));
    assert!(
        storage
            .read_session_if_exists(target.session_id())?
            .is_none()
    );
    assert!(
        storage
            .read_session_if_exists(stale.session_id())?
            .is_none()
    );

    // Further updates to deleted session must always be rejected (zero resurrection).
    assert!(matches!(
        storage.update_session(&target),
        Err(CoreError::InvalidMetadata(_))
    ));
    assert!(
        storage
            .read_session_if_exists(target.session_id())?
            .is_none()
    );

    Ok(())
}

#[test]
fn managed_session_cleans_up_on_error_and_tokio_abort_cancellation() -> Result<(), Box<dyn Error>> {
    let storage = Arc::new(ConcurrentMockStorage::default());
    let rt = Builder::new_current_thread()
        .max_blocking_threads(MAX_BLOCKING_THREADS)
        .enable_time()
        .build()?;

    let s_err = make_session("dead0001", 801, 8001, 802, 8002, 43001)?;
    let s_bystander = make_session("dead0003", 805, 8005, 806, 8006, 43003)?;
    storage.insert_valid(s_err.clone())?;
    storage.insert_valid(s_bystander.clone())?;
    let err_res: CoreResult<()> = {
        let mut guard = ManagedSession::new(Arc::clone(&storage), s_err.clone());
        // Cross-session update attempt must fail closed without modifying bystander.
        assert!(matches!(
            guard.update(s_bystander.clone()),
            Err(CoreError::InvalidMetadata(_))
        ));
        assert_eq!(guard.metadata(), &s_err);
        Err(CoreError::RuntimeDirectory(
            "simulated startup failure".to_owned(),
        ))
    };
    assert!(err_res.is_err());
    assert!(
        storage
            .read_session_if_exists(s_err.session_id())?
            .is_none()
    );
    assert_eq!(
        storage.read_session_if_exists(s_bystander.session_id())?,
        Some(s_bystander)
    );

    // Tokio task cancellation (`abort()`) must still drop `ManagedSession` and prune its record.
    let s_abort = make_session("dead0002", 803, 8003, 804, 8004, 43002)?;
    storage.insert_valid(s_abort.clone())?;

    rt.block_on(async {
        let (started_tx, started_rx) = oneshot::channel::<()>();
        let st = Arc::clone(&storage);
        let meta = s_abort.clone();

        let task = tokio::spawn(async move {
            let _guard = ManagedSession::new(st, meta);
            let _ = started_tx.send(());
            std::future::pending::<()>().await;
        });

        started_rx.await?;
        assert!(
            storage
                .read_session_if_exists(s_abort.session_id())?
                .is_some()
        );
        task.abort();
        let join_err = task.await.err().ok_or("expected cancelled JoinError")?;
        assert!(join_err.is_cancelled());
        assert!(
            storage
                .read_session_if_exists(s_abort.session_id())?
                .is_none()
        );
        Ok::<(), Box<dyn Error>>(())
    })?;

    Ok(())
}

#[test]
fn live_pidfd_controlled_child_lifecycle_and_simulated_pid_reuse() -> Result<(), Box<dyn Error>> {
    let storage = Arc::new(ConcurrentMockStorage::default());
    let inspector = LinuxProcessInspector::from_current_process()?;
    let manager = SessionManager::new(Arc::clone(&storage), inspector);
    let self_id = current_process_identity()?;

    let mut child = ControlledChildGuard::spawn_absolute(Path::new("/usr/bin/sleep"), &["30"])?;
    let child_id = child.identity();

    // 1. Forged record reusing child's PID with mismatched start_time_ticks must NEVER signal it.
    let forged_meta = make_session(
        "f0f0f0f1",
        child_id.pid(),
        child_id.start_time_ticks().saturating_add(42),
        self_id.pid(),
        self_id.start_time_ticks(),
        44001,
    )?;
    storage.insert_valid(forged_meta.clone())?;

    let pre_report = manager.reconcile_sessions(false, Duration::ZERO)?;
    assert_eq!(pre_report.sessions.len(), 1);
    assert_eq!(
        pre_report.sessions[0].health,
        SessionHealth::Stale(StaleReason::OwnerPidReused)
    );
    assert_eq!(
        manager.terminate_session(forged_meta.session_id(), Duration::from_millis(50), true)?,
        TerminateOutcome::AlreadyStalePruned(StaleReason::OwnerPidReused)
    );
    // Genuine child process must still be running untouched.
    assert!(child.try_wait()?.is_none());

    // 2. Genuine session tracking the live child terminates it cleanly via `pidfd_send_signal`.
    let real_meta = make_session(
        "f0f0f0f2",
        child_id.pid(),
        child_id.start_time_ticks(),
        self_id.pid(),
        self_id.start_time_ticks(),
        44002,
    )?;
    storage.insert_valid(real_meta.clone())?;

    let active_report = manager.reconcile_sessions(false, Duration::ZERO)?;
    assert_eq!(active_report.sessions.len(), 1);
    assert_eq!(active_report.sessions[0].health, SessionHealth::Active);

    assert_eq!(
        manager.terminate_session(real_meta.session_id(), Duration::from_millis(500), true)?,
        TerminateOutcome::TerminatedGracefully
    );
    assert!(
        storage
            .read_session_if_exists(real_meta.session_id())?
            .is_none()
    );

    // Reap zombie child via `terminate_gracefully` and verify it exited non-zero (SIGTERM).
    let exit_status = child.terminate_gracefully(Duration::from_millis(100))?;
    assert!(!exit_status.success());
    assert!(child.is_reaped());
    assert_eq!(inspector.verify(child_id), ProcessVerification::Exited);

    // 3. `finish_with_child` preserves metadata on failed termination and removes it on success.
    let mut second_child =
        ControlledChildGuard::spawn_absolute(Path::new("/usr/bin/sleep"), &["30"])?;
    let second_id = second_child.identity();
    let second_meta = make_session(
        "f0f0f0f3",
        second_id.pid(),
        second_id.start_time_ticks(),
        self_id.pid(),
        self_id.start_time_ticks(),
        44003,
    )?;
    storage.insert_valid(second_meta.clone())?;

    // Calling `finish_with_child` with an already-reaped guard fails -> metadata retained.
    let guard_fail = ManagedSession::new(Arc::clone(&storage), second_meta.clone());
    assert!(
        guard_fail
            .finish_with_child(&mut child, Duration::from_millis(50))
            .is_err()
    );
    assert_eq!(
        storage.read_session_if_exists(second_meta.session_id())?,
        Some(second_meta.clone())
    );

    // Calling `finish_with_child` on the live `second_child` terminates/reaps and cleans metadata.
    let guard_ok = ManagedSession::new(Arc::clone(&storage), second_meta.clone());
    let second_status =
        guard_ok.finish_with_child(&mut second_child, Duration::from_millis(500))?;
    assert!(!second_status.success());
    assert!(second_child.is_reaped());
    assert!(
        storage
            .read_session_if_exists(second_meta.session_id())?
            .is_none()
    );
    assert_eq!(inspector.verify(second_id), ProcessVerification::Exited);

    Ok(())
}
