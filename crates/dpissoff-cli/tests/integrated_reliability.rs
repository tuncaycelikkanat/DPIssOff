#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::error::Error;
use std::fs::{self, Permissions};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use dpissoff_cli::cli::{
    StopTarget, build_controlled_session_metadata, execute_run_with_stores,
    execute_stop_with_storage,
};
use dpissoff_cli::profile_store::{NewProfileSpec, ProfileStore};
use dpissoff_cli::runtime::{SessionStorage, current_non_root_euid};
use dpissoff_cli::session::{
    ControlledProcessSession, SessionHealth, SessionManager, TerminateOutcome,
};
use dpissoff_cli::sys::pidfd::{
    ChildExitOutcome, ControlledChildGuard, LinuxProcessInspector, ProcessInspector,
    ProcessOpenOutcome, ProcessSignal, SignalError, SignallableProcess, current_process_identity,
};
use dpissoff_core::config::CONFIG_SCHEMA_VERSION;
use dpissoff_core::profile::ProfileName;
use dpissoff_core::session::{
    ProcessIdentity, ProcessVerification, RawSessionMetadata, SessionId, SessionMetadata,
    StaleReason,
};
use dpissoff_core::{CoreError, CoreResult, ExitCode};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_private_dir(tag: &str) -> Result<PathBuf, Box<dyn Error>> {
    let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "dpissoff-int-rel-{tag}-{}-{seq}",
        std::process::id()
    ));
    if dir.exists() {
        fs::remove_dir_all(&dir)?;
    }
    fs::create_dir_all(&dir)?;
    fs::set_permissions(&dir, Permissions::from_mode(0o700))?;
    Ok(dir)
}

#[derive(Debug, Default)]
struct ThreadSafeMockStorage {
    sessions: Mutex<BTreeMap<SessionId, SessionMetadata>>,
}

impl ThreadSafeMockStorage {
    fn insert(&self, meta: SessionMetadata) -> Result<(), Box<dyn Error>> {
        let mut guard = self.sessions.lock().map_err(|_| "storage mutex poisoned")?;
        guard.insert(meta.session_id().clone(), meta);
        Ok(())
    }
}

impl SessionStorage for ThreadSafeMockStorage {
    fn list_session_ids(&self) -> CoreResult<Vec<SessionId>> {
        let guard = self
            .sessions
            .lock()
            .map_err(|_| CoreError::RuntimeDirectory("storage mutex poisoned".to_owned()))?;
        Ok(guard.keys().cloned().collect())
    }

    fn read_session_if_exists(
        &self,
        session_id: &SessionId,
    ) -> CoreResult<Option<SessionMetadata>> {
        let guard = self
            .sessions
            .lock()
            .map_err(|_| CoreError::RuntimeDirectory("storage mutex poisoned".to_owned()))?;
        Ok(guard.get(session_id).cloned())
    }

    fn update_session(&self, metadata: &SessionMetadata) -> CoreResult<PathBuf> {
        let mut guard = self
            .sessions
            .lock()
            .map_err(|_| CoreError::RuntimeDirectory("storage mutex poisoned".to_owned()))?;
        let id = metadata.session_id().clone();
        match guard.get(&id) {
            Some(existing) => {
                if existing.profile_name() != metadata.profile_name()
                    || existing.dpissoff_identity() != metadata.dpissoff_identity()
                    || existing.scope_unit() != metadata.scope_unit()
                {
                    return Err(CoreError::InvalidMetadata(
                        "immutable session identity changed".to_owned(),
                    ));
                }
                guard.insert(id, metadata.clone());
                Ok(PathBuf::from("mock-session.json"))
            }
            None => Err(CoreError::InvalidMetadata(
                "session metadata does not exist".to_owned(),
            )),
        }
    }

    fn remove_session_if_exists(&self, session_id: &SessionId) -> CoreResult<bool> {
        let mut guard = self
            .sessions
            .lock()
            .map_err(|_| CoreError::RuntimeDirectory("storage mutex poisoned".to_owned()))?;
        Ok(guard.remove(session_id).is_some())
    }

    fn remove_session_if_identity_matches(
        &self,
        session_id: &SessionId,
        expected_owner: ProcessIdentity,
    ) -> CoreResult<bool> {
        let mut guard = self
            .sessions
            .lock()
            .map_err(|_| CoreError::RuntimeDirectory("storage mutex poisoned".to_owned()))?;
        let matches_owner = matches!(
            guard.get(session_id),
            Some(existing) if existing.dpissoff_identity() == expected_owner
        );
        if matches_owner {
            guard.remove(session_id);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn remove_verified_corrupt_session(&self, _session_id: &SessionId) -> CoreResult<bool> {
        Ok(false)
    }

    fn prune_orphaned_temp_files(&self, _min_age: Duration) -> CoreResult<usize> {
        Ok(0)
    }
}

#[derive(Debug, Clone, Copy)]
struct FailingSignalHandle;

impl SignallableProcess for FailingSignalHandle {
    fn send_signal(&self, _signal: ProcessSignal) -> Result<(), SignalError> {
        Err(SignalError::PermissionDenied)
    }
}

#[derive(Debug, Clone, Copy)]
struct FailingSignalInspector;

impl ProcessInspector for FailingSignalInspector {
    type Handle = FailingSignalHandle;

    fn open_verified(&self, _expected: ProcessIdentity) -> ProcessOpenOutcome<Self::Handle> {
        ProcessOpenOutcome::Alive(FailingSignalHandle)
    }
}

fn build_session_metadata(
    id_hex: &str,
    owner: ProcessIdentity,
    app: ProcessIdentity,
    port: u16,
) -> CoreResult<SessionMetadata> {
    let session_id = SessionId::parse(id_hex)?;
    let profile = ProfileName::parse("demo")?;
    SessionMetadata::try_new(RawSessionMetadata {
        version: CONFIG_SCHEMA_VERSION,
        scope_unit: session_id.scope_unit(&profile),
        session_id,
        profile_name: profile.as_str().to_owned(),
        dpissoff_pid: owner.pid(),
        dpissoff_start_time_ticks: owner.start_time_ticks(),
        app_pid: app.pid(),
        app_start_time_ticks: app.start_time_ticks(),
        listen_v4: Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)),
        listen_v6: None,
        started_at_unix: 1_760_000_000,
    })
}

fn sample_profile_spec(name: &str) -> Result<NewProfileSpec, Box<dyn Error>> {
    Ok(NewProfileSpec {
        name: ProfileName::parse(name)?,
        exec: "/usr/bin/true".to_owned(),
        args: vec!["--safe-arg".to_owned()],
        kind: "generic".to_owned(),
        domains: vec!["example.com".to_owned()],
        strategies: vec!["tlsrec:sni".to_owned()],
        ports: vec![443],
        lockfile: Some("singleton-lock".to_owned()),
    })
}

fn check_balanced_json_object(raw: &str) -> bool {
    let trimmed = raw.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return false;
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\t'))
    {
        return false;
    }

    let mut depth_brace = 0_i32;
    let mut depth_bracket = 0_i32;
    let mut in_string = false;
    let mut escaped = false;

    for ch in trimmed.chars() {
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' => in_string = true,
            '{' => depth_brace += 1,
            '}' => {
                depth_brace -= 1;
                if depth_brace < 0 {
                    return false;
                }
            }
            '[' => depth_bracket += 1,
            ']' => {
                depth_bracket -= 1;
                if depth_bracket < 0 {
                    return false;
                }
            }
            _ => {}
        }
    }

    !in_string && depth_brace == 0 && depth_bracket == 0
}

#[test]
fn controlled_process_lifecycle_and_failed_cleanup_preserves_metadata() -> Result<(), Box<dyn Error>>
{
    let mut child = ControlledChildGuard::spawn_absolute(Path::new("/usr/bin/sleep"), &["30"])?;
    let child_id = child.identity();
    let sid = SessionId::parse("10000001")?;
    let meta = build_session_metadata("10000001", child_id, child_id, 42100)?;

    let storage = Arc::new(ThreadSafeMockStorage::default());
    storage.insert(meta)?;

    let real_inspector = LinuxProcessInspector::from_current_process()?;
    let manager = SessionManager::new(Arc::clone(&storage), real_inspector);

    // 1. While controlled child is running, reconciliation reports `Active`.
    let report = manager.reconcile_sessions(false, Duration::ZERO)?;
    assert_eq!(report.sessions.len(), 1);
    assert_eq!(report.sessions[0].health, SessionHealth::Active);
    assert_eq!(report.pruned_sessions, 0);

    // 2. If signal-based cleanup fails, `terminate_session` fails closed and preserves metadata.
    let failing_mgr = SessionManager::new(Arc::clone(&storage), FailingSignalInspector);
    let outcome = failing_mgr.terminate_session(&sid, Duration::from_millis(20), true)?;
    assert_eq!(outcome, TerminateOutcome::Unverifiable);
    assert!(storage.read_session_if_exists(&sid)?.is_some());

    // 3. After real controlled child exits, reconciliation verifies exit and prunes metadata.
    let status = child.terminate_gracefully(Duration::from_millis(150))?;
    assert!(!status.success() || status.code().is_some());
    assert!(child.is_reaped());

    let after_exit = manager.reconcile_sessions(true, Duration::ZERO)?;
    assert_eq!(after_exit.sessions.len(), 1);
    assert_eq!(
        after_exit.sessions[0].health,
        SessionHealth::Stale(StaleReason::OwnerExited)
    );
    assert!(after_exit.sessions[0].pruned);
    assert_eq!(after_exit.pruned_sessions, 1);
    assert!(storage.read_session_if_exists(&sid)?.is_none());

    Ok(())
}

#[test]
fn unexpected_process_crash_recovers_kernel_flock_cleanly() -> Result<(), Box<dyn Error>> {
    let cfg_home = temp_private_dir("flock-crash")?;
    let uid = current_non_root_euid()?;
    let store = ProfileStore::with_base_dir(cfg_home.clone(), uid);

    // Seed an initial profile so `.profiles.lock` exists with `0600` ownership.
    let seed_spec = sample_profile_spec("seed")?;
    let (_, seed_path) = store.create_profile(&seed_spec)?;
    assert!(seed_path.exists());

    let lock_path = store.profiles_dir().join(".profiles.lock");
    assert!(lock_path.exists());

    // External child process acquires exclusive kernel `flock` without forking (`-F`)
    // so `SIGKILL` terminates the sole lock holder directly.
    let mut lock_holder = Command::new("/usr/bin/flock")
        .arg("-F")
        .arg("-x")
        .arg(&lock_path)
        .arg("/usr/bin/sleep")
        .arg("30")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;

    let deadline = Instant::now() + Duration::from_secs(2);
    let mut lock_observed = false;
    while Instant::now() < deadline {
        let probe = Command::new("/usr/bin/flock")
            .arg("-F")
            .arg("-n")
            .arg("-x")
            .arg(&lock_path)
            .arg("/usr/bin/true")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if !probe.success() {
            lock_observed = true;
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    if !lock_observed {
        let _ = lock_holder.kill();
        let _ = lock_holder.wait();
        let _ = fs::remove_dir_all(&cfg_home);
        return Err("external flock child failed to acquire lock in time".into());
    }

    // While external child holds kernel `flock`, `create_profile` must fail cleanly without creating file.
    let after_spec = sample_profile_spec("after-crash")?;
    let blocked_res = store.create_profile(&after_spec);
    assert!(matches!(blocked_res, Err(CoreError::FilesystemSecurity(_))));
    assert!(!store.profile_path(&after_spec.name).exists());

    // Simulate abrupt crash (`SIGKILL`) of lock-holder process without user-space unlock.
    lock_holder.kill()?;
    let _ = lock_holder.wait()?;

    // Kernel automatically releases `flock` on process termination -> recovery succeeds immediately.
    let (_, created_after_crash) = store.create_profile(&after_spec)?;
    assert!(created_after_crash.exists());
    let (loaded, write_warn) = store.show_profile(&after_spec.name)?;
    assert_eq!(loaded.name().as_str(), "after-crash");
    assert!(!write_warn);

    let _ = fs::remove_dir_all(&cfg_home);
    Ok(())
}

#[test]
fn concurrent_profile_and_session_operations_remain_consistent() -> Result<(), Box<dyn Error>> {
    let cfg_home = temp_private_dir("concurrent")?;
    let uid = current_non_root_euid()?;
    let store = Arc::new(ProfileStore::with_base_dir(cfg_home.clone(), uid));

    let self_id = current_process_identity()?;
    let session_meta = build_session_metadata("20000001", self_id, self_id, 42200)?;
    let storage = Arc::new(ThreadSafeMockStorage::default());
    storage.insert(session_meta)?;
    let inspector = LinuxProcessInspector::from_current_process()?;
    let manager = Arc::new(SessionManager::new(Arc::clone(&storage), inspector));

    let worker_count = 6_usize;
    let barrier = Arc::new(Barrier::new(worker_count));
    let mut handles = Vec::with_capacity(worker_count);

    for idx in 0..4_usize {
        let store_ref = Arc::clone(&store);
        let barrier_ref = Arc::clone(&barrier);
        handles.push(thread::spawn(move || -> Result<bool, String> {
            let shared_spec = sample_profile_spec("shared").map_err(|e| e.to_string())?;
            let unique_name = format!("worker-{idx}");
            let unique_spec = sample_profile_spec(&unique_name).map_err(|e| e.to_string())?;

            barrier_ref.wait();

            let won_shared = match store_ref.create_profile(&shared_spec) {
                Ok(_) => true,
                Err(CoreError::SessionAlreadyExists(_)) => false,
                Err(err) => return Err(format!("unexpected contested create error: {err}")),
            };

            store_ref
                .create_profile(&unique_spec)
                .map_err(|e| format!("unique profile create failed: {e}"))?;
            let _ = store_ref
                .list_profiles()
                .map_err(|e| format!("concurrent list_profiles failed: {e}"))?;
            let (shown, _) = store_ref
                .show_profile(&shared_spec.name)
                .map_err(|e| format!("concurrent show_profile failed: {e}"))?;
            if shown.name().as_str() != "shared" {
                return Err("concurrent show_profile returned unexpected profile".to_owned());
            }

            Ok(won_shared)
        }));
    }

    for _ in 0..2_usize {
        let mgr_ref = Arc::clone(&manager);
        let barrier_ref = Arc::clone(&barrier);
        handles.push(thread::spawn(move || -> Result<bool, String> {
            barrier_ref.wait();
            for _ in 0..8 {
                let report = mgr_ref
                    .reconcile_sessions(false, Duration::ZERO)
                    .map_err(|e| format!("reconcile failed: {e}"))?;
                if report.sessions.len() != 1 || report.sessions[0].health != SessionHealth::Active
                {
                    return Err("concurrent session reconcile lost active state".to_owned());
                }
            }
            Ok(false)
        }));
    }

    let mut shared_winners = 0_usize;
    for handle in handles {
        let outcome = handle
            .join()
            .map_err(|_| "worker thread panicked")?
            .map_err(|msg| format!("worker failed: {msg}"))?;
        if outcome {
            shared_winners += 1;
        }
    }

    assert_eq!(shared_winners, 1);

    let final_profiles = store.list_profiles()?;
    assert_eq!(final_profiles.len(), 5);
    assert!(final_profiles.iter().all(|entry| entry.valid));

    let _ = fs::remove_dir_all(&cfg_home);
    Ok(())
}

#[test]
fn cli_exit_codes_json_consistency_and_file_privacy_regressions() -> Result<(), Box<dyn Error>> {
    let bin = env!("CARGO_BIN_EXE_dpissoff");
    let root = temp_private_dir("cli-contract")?;
    let cfg_home = root.join("cfg");
    fs::create_dir_all(&cfg_home)?;
    fs::set_permissions(&cfg_home, Permissions::from_mode(0o700))?;

    // Exit 0: --help and --version
    for flag in ["--help", "--version"] {
        let out = Command::new(bin).arg(flag).output()?;
        assert_eq!(out.status.code(), Some(0));
        assert!(out.stderr.is_empty());
    }

    // Exit 1: unimplemented detach flag on `run` and missing runtime target behavior
    let out_detach = Command::new(bin)
        .args(["run", "demo", "--detach"])
        .output()?;
    assert_eq!(out_detach.status.code(), Some(1));
    assert!(out_detach.stdout.is_empty());
    let detach_stderr = String::from_utf8(out_detach.stderr)?;
    assert!(detach_stderr.contains("not implemented"));

    // Exit 2: usage error and non-reflected control characters
    let out_unknown = Command::new(bin).arg("--definitely-unknown").output()?;
    assert_eq!(out_unknown.status.code(), Some(2));
    assert!(out_unknown.stdout.is_empty());

    let out_ctrl = Command::new(bin).arg("secret\nline").output()?;
    assert_eq!(out_ctrl.status.code(), Some(2));
    let ctrl_stderr = String::from_utf8(out_ctrl.stderr)?;
    assert!(!ctrl_stderr.contains("secret"));

    // Exit 3: status --json and doctor --json --redact without XDG_RUNTIME_DIR
    let out_status = Command::new(bin)
        .args(["status", "--json"])
        .env_remove("XDG_RUNTIME_DIR")
        .output()?;
    assert_eq!(out_status.status.code(), Some(3));
    assert!(out_status.stdout.is_empty());

    let out_doctor = Command::new(bin)
        .args(["doctor", "--json", "--redact"])
        .env_remove("XDG_RUNTIME_DIR")
        .output()?;
    assert_eq!(out_doctor.status.code(), Some(3));
    let doctor_json = String::from_utf8(out_doctor.stdout)?;
    assert!(check_balanced_json_object(&doctor_json));
    assert!(doctor_json.contains("\"redacted\": true"));
    assert!(doctor_json.contains("uid=[REDACTED]"));

    // Exit 0 -> 6 -> 0 -> 5 across profile CRUD + JSON checks
    let out_new = Command::new(bin)
        .args([
            "profile",
            "new",
            "app",
            "--exec",
            "/usr/bin/true",
            "--arg",
            "--flag",
            "--lockfile",
            "SingletonLock",
            "--domain",
            "example.com",
            "--strategy",
            "tlsrec:sni",
            "--port",
            "443",
        ])
        .env("XDG_CONFIG_HOME", &cfg_home)
        .output()?;
    assert_eq!(out_new.status.code(), Some(0));

    let out_dup = Command::new(bin)
        .args(["profile", "new", "app", "--exec", "/usr/bin/false"])
        .env("XDG_CONFIG_HOME", &cfg_home)
        .output()?;
    assert_eq!(out_dup.status.code(), Some(6));

    let out_list = Command::new(bin)
        .args(["profile", "list", "--json"])
        .env("XDG_CONFIG_HOME", &cfg_home)
        .output()?;
    assert_eq!(out_list.status.code(), Some(0));
    let list_json = String::from_utf8(out_list.stdout)?;
    assert!(check_balanced_json_object(&list_json));
    assert!(list_json.contains("\"name\": \"app\""));

    let out_show = Command::new(bin)
        .args(["profile", "show", "app", "--json"])
        .env("XDG_CONFIG_HOME", &cfg_home)
        .output()?;
    assert_eq!(out_show.status.code(), Some(0));
    let show_json = String::from_utf8(out_show.stdout)?;
    assert!(check_balanced_json_object(&show_json));
    assert!(show_json.contains("\"exec\": \"/usr/bin/true\""));

    let out_val = Command::new(bin)
        .args(["profile", "validate", "app"])
        .env("XDG_CONFIG_HOME", &cfg_home)
        .output()?;
    assert_eq!(out_val.status.code(), Some(0));

    let out_rm = Command::new(bin)
        .args(["profile", "rm", "app"])
        .env("XDG_CONFIG_HOME", &cfg_home)
        .output()?;
    assert_eq!(out_rm.status.code(), Some(0));

    let out_missing = Command::new(bin)
        .args(["profile", "show", "app"])
        .env("XDG_CONFIG_HOME", &cfg_home)
        .output()?;
    assert_eq!(out_missing.status.code(), Some(5));

    // Exit 5: symlink & FIFO rejection in `profile validate` without blocking
    let real_prof = root.join("real.toml");
    fs::write(
        &real_prof,
        "version = 1\nname = \"real\"\nexec = \"/usr/bin/true\"\nkind = \"generic\"\ndomains = [\"example.com\"]\nstrategies = [\"tlsrec:sni\"]\nports = [443]\n",
    )?;
    fs::set_permissions(&real_prof, Permissions::from_mode(0o600))?;
    let sym_prof = root.join("link.toml");
    std::os::unix::fs::symlink(&real_prof, &sym_prof)?;

    let out_sym = Command::new(bin)
        .args(["profile", "validate", &sym_prof.to_string_lossy()])
        .output()?;
    assert_eq!(out_sym.status.code(), Some(5));
    assert!(out_sym.stdout.is_empty());

    let fifo_prof = root.join("fifo.toml");
    let mkfifo_status = Command::new("/usr/bin/mkfifo").arg(&fifo_prof).status()?;
    assert!(mkfifo_status.success());

    let out_fifo = Command::new(bin)
        .args(["profile", "validate", &fifo_prof.to_string_lossy()])
        .output()?;
    assert_eq!(out_fifo.status.code(), Some(5));
    assert!(out_fifo.stdout.is_empty());

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn controlled_process_session_reports_exit_codes_and_rolls_back_on_startup_failure()
-> Result<(), Box<dyn Error>> {
    let storage = Arc::new(ThreadSafeMockStorage::default());
    let cancel = AtomicBool::new(false);

    // 1. `/usr/bin/true` exits 0 and removes its session metadata cleanly.
    let sid_ok = SessionId::parse("30000001")?;
    let storage_ok = Arc::clone(&storage);
    let sess_ok =
        ControlledProcessSession::start(Arc::clone(&storage), Path::new("/usr/bin/true"), &[], {
            move |child_id| {
                let meta = build_session_metadata("30000001", child_id, child_id, 42301)?;
                let mut guard = storage_ok
                    .sessions
                    .lock()
                    .map_err(|_| CoreError::RuntimeDirectory("mutex poisoned".to_owned()))?;
                guard.insert(sid_ok, meta.clone());
                Ok(meta)
            }
        })?;
    let report_ok = sess_ok.wait_until_exit_or_cancel(
        &cancel,
        Duration::from_millis(5),
        Duration::from_millis(100),
    )?;
    assert_eq!(report_ok.exit, ChildExitOutcome::Exited(0));
    assert!(report_ok.exit.is_success());
    assert!(!report_ok.cancelled);
    assert!(report_ok.metadata_removed);
    assert!(storage.list_session_ids()?.is_empty());

    // 2. `/usr/bin/false` reports `Exited(1)` (`is_success() == false`) and removes metadata.
    let sid_fail = SessionId::parse("30000002")?;
    let storage_fail = Arc::clone(&storage);
    let sess_fail = ControlledProcessSession::start(
        Arc::clone(&storage),
        Path::new("/usr/bin/false"),
        &[],
        move |child_id| {
            let meta = build_session_metadata("30000002", child_id, child_id, 42302)?;
            let mut guard = storage_fail
                .sessions
                .lock()
                .map_err(|_| CoreError::RuntimeDirectory("mutex poisoned".to_owned()))?;
            guard.insert(sid_fail, meta.clone());
            Ok(meta)
        },
    )?;
    let report_fail = sess_fail.wait_until_exit_or_cancel(
        &cancel,
        Duration::from_millis(5),
        Duration::from_millis(100),
    )?;
    assert_eq!(report_fail.exit, ChildExitOutcome::Exited(1));
    assert!(!report_fail.exit.is_success());
    assert!(!report_fail.cancelled);
    assert!(report_fail.metadata_removed);
    assert!(storage.list_session_ids()?.is_empty());

    // 3. Startup failure during persistence must terminate & reap the child (rollback).
    let mut captured_child: Option<ProcessIdentity> = None;
    let rollback_res = ControlledProcessSession::start(
        Arc::clone(&storage),
        Path::new("/usr/bin/sleep"),
        &["30"],
        |child_id| {
            captured_child = Some(child_id);
            Err(CoreError::RuntimeDirectory(
                "simulated metadata persistence failure".to_owned(),
            ))
        },
    );
    assert!(matches!(rollback_res, Err(CoreError::RuntimeDirectory(_))));
    let Some(rolled_back_id) = captured_child else {
        return Err("expected child identity capture before rollback".into());
    };
    let inspector = LinuxProcessInspector::from_current_process()?;
    assert!(matches!(
        inspector.verify(rolled_back_id),
        ProcessVerification::Exited | ProcessVerification::PidReused { .. }
    ));
    assert!(storage.list_session_ids()?.is_empty());

    Ok(())
}

#[test]
fn controlled_process_session_handles_cancellation_metadata_updates_and_drop_cleanup()
-> Result<(), Box<dyn Error>> {
    let storage = Arc::new(ThreadSafeMockStorage::default());
    let inspector = LinuxProcessInspector::from_current_process()?;

    // 1. AtomicBool cancellation terminates `/usr/bin/sleep 30`, reports signal, and clears metadata.
    let sid_cancel = SessionId::parse("40000001")?;
    let storage_cancel = Arc::clone(&storage);
    let sess_cancel = ControlledProcessSession::start(
        Arc::clone(&storage),
        Path::new("/usr/bin/sleep"),
        &["30"],
        move |child_id| {
            let meta = build_session_metadata("40000001", child_id, child_id, 42401)?;
            let mut guard = storage_cancel
                .sessions
                .lock()
                .map_err(|_| CoreError::RuntimeDirectory("mutex poisoned".to_owned()))?;
            guard.insert(sid_cancel, meta.clone());
            Ok(meta)
        },
    )?;
    let cancel_id = sess_cancel
        .child_identity()
        .ok_or("missing active child identity")?;

    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_trigger = Arc::clone(&cancel);
    let trigger_thread = thread::spawn(move || {
        thread::sleep(Duration::from_millis(30));
        cancel_trigger.store(true, Ordering::Release);
    });

    let report = sess_cancel.wait_until_exit_or_cancel(
        &cancel,
        Duration::from_millis(5),
        Duration::from_millis(100),
    )?;
    trigger_thread
        .join()
        .map_err(|_| "cancel trigger thread panicked")?;

    assert!(matches!(report.exit, ChildExitOutcome::Signaled(_)));
    assert!(report.cancelled);
    assert!(report.metadata_removed);
    assert!(matches!(
        inspector.verify(cancel_id),
        ProcessVerification::Exited | ProcessVerification::PidReused { .. }
    ));
    assert!(storage.list_session_ids()?.is_empty());

    // 2. Metadata update + early Drop cleans up child process and session metadata atomically.
    let sid_drop = SessionId::parse("40000002")?;
    let sid_drop_check = sid_drop.clone();
    let storage_drop = Arc::clone(&storage);
    let mut sess_drop = ControlledProcessSession::start(
        Arc::clone(&storage),
        Path::new("/usr/bin/sleep"),
        &["30"],
        move |child_id| {
            let meta = build_session_metadata("40000002", child_id, child_id, 42402)?;
            let mut guard = storage_drop
                .sessions
                .lock()
                .map_err(|_| CoreError::RuntimeDirectory("mutex poisoned".to_owned()))?;
            guard.insert(sid_drop, meta.clone());
            Ok(meta)
        },
    )?;
    let drop_id = sess_drop
        .child_identity()
        .ok_or("missing active child identity for drop test")?;
    let updated_meta = build_session_metadata("40000002", drop_id, drop_id, 42403)?;
    sess_drop.update_metadata(updated_meta)?;
    let stored_updated = storage
        .read_session_if_exists(&sid_drop_check)?
        .ok_or("expected stored updated metadata")?;
    assert_eq!(stored_updated.listen_v4().map(|a| a.port()), Some(42403));
    assert!(sess_drop.poll_exit()?.is_none());

    drop(sess_drop);

    assert!(matches!(
        inspector.verify(drop_id),
        ProcessVerification::Exited | ProcessVerification::PidReused { .. }
    ));
    assert!(storage.list_session_ids()?.is_empty());

    Ok(())
}

#[test]
fn cli_run_status_stop_and_cancellation_contracts_work_consistently() -> Result<(), Box<dyn Error>>
{
    let cfg_home = temp_private_dir("cli-run-stop")?;
    let uid = current_non_root_euid()?;
    let profile_store = ProfileStore::with_base_dir(cfg_home.clone(), uid);
    let storage = Arc::new(ThreadSafeMockStorage::default());
    let inspector = LinuxProcessInspector::from_current_process()?;

    let ok_name = ProfileName::parse("ok-proc")?;
    let fail_name = ProfileName::parse("fail-proc")?;
    let sleep_name = ProfileName::parse("sleep-proc")?;

    profile_store.create_profile(&NewProfileSpec {
        name: ok_name.clone(),
        exec: "/usr/bin/true".to_owned(),
        args: Vec::new(),
        kind: "generic".to_owned(),
        domains: vec!["example.com".to_owned()],
        strategies: vec!["tlsrec:sni".to_owned()],
        ports: vec![443],
        lockfile: None,
    })?;
    profile_store.create_profile(&NewProfileSpec {
        name: fail_name.clone(),
        exec: "/usr/bin/false".to_owned(),
        args: Vec::new(),
        kind: "generic".to_owned(),
        domains: vec!["example.com".to_owned()],
        strategies: vec!["tlsrec:sni".to_owned()],
        ports: vec![443],
        lockfile: None,
    })?;
    profile_store.create_profile(&NewProfileSpec {
        name: sleep_name.clone(),
        exec: "/usr/bin/sleep".to_owned(),
        args: vec!["30".to_owned()],
        kind: "generic".to_owned(),
        domains: vec!["example.com".to_owned()],
        strategies: vec!["tlsrec:sni".to_owned()],
        ports: vec![443],
        lockfile: None,
    })?;

    // 1. `/usr/bin/true` returns ExitCode::Success (0) with balanced JSON and cleaned storage.
    let cancel_never = AtomicBool::new(false);
    let sid_ok = SessionId::parse("50000001")?;
    let st_ok = Arc::clone(&storage);
    let res_ok = execute_run_with_stores(
        &profile_store,
        Arc::clone(&storage),
        move |child_id, prof, v4| {
            let meta =
                build_controlled_session_metadata(sid_ok.clone(), prof, child_id, child_id, v4)?;
            st_ok.insert(meta.clone()).map_err(|_| {
                CoreError::RuntimeDirectory("failed inserting mock session".to_owned())
            })?;
            Ok(meta)
        },
        &ok_name,
        true,
        &cancel_never,
    );
    assert_eq!(res_ok.exit_code, ExitCode::Success);
    assert!(check_balanced_json_object(&res_ok.stdout));
    assert!(res_ok.stdout.contains("\"succeeded\": true"));
    assert!(res_ok.stdout.contains("\"metadata_removed\": true"));
    assert!(storage.list_session_ids()?.is_empty());

    // 2. `/usr/bin/false` MUST report ExitCode::RuntimeError (1), never ExitCode::Success (0).
    let sid_fail = SessionId::parse("50000002")?;
    let st_fail = Arc::clone(&storage);
    let res_fail = execute_run_with_stores(
        &profile_store,
        Arc::clone(&storage),
        move |child_id, prof, v4| {
            let meta =
                build_controlled_session_metadata(sid_fail.clone(), prof, child_id, child_id, v4)?;
            st_fail.insert(meta.clone()).map_err(|_| {
                CoreError::RuntimeDirectory("failed inserting mock session".to_owned())
            })?;
            Ok(meta)
        },
        &fail_name,
        true,
        &cancel_never,
    );
    assert_eq!(res_fail.exit_code, ExitCode::RuntimeError);
    assert!(check_balanced_json_object(&res_fail.stdout));
    assert!(res_fail.stdout.contains("\"exit_status\": \"exited(1)\""));
    assert!(res_fail.stdout.contains("\"succeeded\": false"));
    assert!(storage.list_session_ids()?.is_empty());

    // 3. `stop` on nonexistent target fails honestly (`ExitCode::RuntimeError`, exit 1).
    let stop_missing = execute_stop_with_storage(
        Arc::clone(&storage),
        inspector,
        &StopTarget::Profile(sleep_name.clone()),
        false,
    );
    assert_eq!(stop_missing.exit_code, ExitCode::RuntimeError);
    assert!(stop_missing.stdout.is_empty());

    // 4. Long-lived `/usr/bin/sleep 30` supervised in worker thread: status sees `Active`,
    //    `execute_stop_with_storage` stops it cleanly (`exit 0`), and `run` exits `1`.
    let sid_sleep = SessionId::parse("50000003")?;
    let sid_sleep_check = sid_sleep.clone();
    let cfg_clone = cfg_home.clone();
    let st_run = Arc::clone(&storage);
    let name_clone = sleep_name.clone();
    let run_thread = thread::spawn(move || {
        let ps = ProfileStore::with_base_dir(cfg_clone, uid);
        let cancel_flag = AtomicBool::new(false);
        let st_inner = Arc::clone(&st_run);
        execute_run_with_stores(
            &ps,
            st_run,
            move |child_id, prof, v4| {
                let meta = build_controlled_session_metadata(
                    sid_sleep.clone(),
                    prof,
                    child_id,
                    child_id,
                    v4,
                )?;
                st_inner.insert(meta.clone()).map_err(|_| {
                    CoreError::RuntimeDirectory("failed inserting mock session".to_owned())
                })?;
                Ok(meta)
            },
            &name_clone,
            true,
            &cancel_flag,
        )
    });

    let mgr = SessionManager::new(Arc::clone(&storage), inspector);
    let wait_deadline = Instant::now() + Duration::from_secs(2);
    let mut saw_active = false;
    while Instant::now() < wait_deadline {
        let rep = mgr.reconcile_sessions(false, Duration::ZERO)?;
        if rep.sessions.len() == 1
            && rep.sessions[0].session_id == sid_sleep_check
            && rep.sessions[0].health == SessionHealth::Active
        {
            saw_active = true;
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(saw_active);

    let stop_ok = execute_stop_with_storage(
        Arc::clone(&storage),
        inspector,
        &StopTarget::Profile(sleep_name.clone()),
        true,
    );
    assert_eq!(stop_ok.exit_code, ExitCode::Success);
    assert!(check_balanced_json_object(&stop_ok.stdout));
    assert!(stop_ok.stdout.contains("\"all_succeeded\": true"));

    let run_outcome = run_thread
        .join()
        .map_err(|_| "run worker thread panicked")?;
    assert_eq!(run_outcome.exit_code, ExitCode::RuntimeError);
    assert!(check_balanced_json_object(&run_outcome.stdout));
    assert!(run_outcome.stdout.contains("\"succeeded\": false"));
    assert!(storage.list_session_ids()?.is_empty());

    // 5. Cancellation flag terminates controlled process, removes metadata, and reports `exit 1`.
    let cancel_shared = Arc::new(AtomicBool::new(false));
    let cancel_trigger = Arc::clone(&cancel_shared);
    let canceller = thread::spawn(move || {
        thread::sleep(Duration::from_millis(30));
        cancel_trigger.store(true, Ordering::Release);
    });
    let sid_cancel = SessionId::parse("50000004")?;
    let st_cancel = Arc::clone(&storage);
    let res_cancel = execute_run_with_stores(
        &profile_store,
        Arc::clone(&storage),
        move |child_id, prof, v4| {
            let meta = build_controlled_session_metadata(
                sid_cancel.clone(),
                prof,
                child_id,
                child_id,
                v4,
            )?;
            st_cancel.insert(meta.clone()).map_err(|_| {
                CoreError::RuntimeDirectory("failed inserting mock session".to_owned())
            })?;
            Ok(meta)
        },
        &sleep_name,
        true,
        &cancel_shared,
    );
    canceller
        .join()
        .map_err(|_| "canceller worker thread panicked")?;
    assert_eq!(res_cancel.exit_code, ExitCode::RuntimeError);
    assert!(check_balanced_json_object(&res_cancel.stdout));
    assert!(res_cancel.stdout.contains("\"cancelled\": true"));
    assert!(res_cancel.stdout.contains("\"metadata_removed\": true"));
    assert!(storage.list_session_ids()?.is_empty());

    let _ = fs::remove_dir_all(&cfg_home);
    Ok(())
}
