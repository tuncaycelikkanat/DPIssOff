//! End-to-end rootless session runner coordinating `LocalLoopbackProxy`,
//! `StrategyPolicy`, `launcher`, `ManagedSession`, and `systemd --user` scope supervision
//! (`ADR-V2-002`, `ADR-V2-003`, `REQ-V2-F02`, `REQ-V2-F07`, `REQ-V2-F10`).

use std::fs;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr, SocketAddrV4};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use dpissoff_core::config::{MAX_CONFIG_BYTES, ValidatedConfig};
use dpissoff_core::profile::ValidatedProfile;
use dpissoff_core::resource::MAX_BLOCKING_THREADS;
use dpissoff_core::session::{ProcessIdentity, SessionId, SessionMetadata};
use dpissoff_core::ssrf::DestinationPolicy;
use dpissoff_core::strategy::StrategyPolicy;
use dpissoff_core::{CoreError, CoreResult};
use tokio::runtime::Builder;
use tokio::sync::oneshot;

use crate::executor::{RelayConfig, UpstreamConnector};
use crate::launcher::{
    LaunchMode, LaunchedApp, is_scope_populated, launch_profile_app, stop_systemd_scope,
};
use crate::profile_store::read_verified_toml_file;
use crate::proxy::{
    DEFAULT_SHUTDOWN_DRAIN, LocalLoopbackProxy, ProxyAdmissionController, ProxyConfig,
};
use crate::resolver::{BoundedResolver, DnsLookupBackend};
use crate::runtime::SessionStorage;
use crate::session::ManagedSession;
use crate::sys::pidfd::ChildExitOutcome;
use crate::sys::sock_diag::{LocalPeerAuthorizer, PeerUidProvider};

const ROLLBACK_GRACE: Duration = Duration::from_millis(150);
const CANCEL_GRACE: Duration = Duration::from_millis(500);
const POLL_INTERVAL: Duration = Duration::from_millis(10);
const SCOPE_POLL_INTERVAL: Duration = Duration::from_millis(20);

/// Summary returned when a live proxy-backed profile session finishes or is cancelled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyRunReport {
    /// Unique 8-hex session ID.
    pub session_id: SessionId,
    /// Validated profile name.
    pub profile_name: String,
    /// Systemd user scope unit name (`dpissoff-<profile>-<8hex>.scope`).
    pub scope_unit: String,
    /// Bound ephemeral IPv4 loopback SOCKS5 listener address.
    pub listen_v4: SocketAddrV4,
    /// Spawned child process PID (`systemd-run` wrapper or direct app PID).
    pub app_pid: u32,
    /// Child process exit outcome.
    pub exit: ChildExitOutcome,
    /// `true` when stopped via cancellation signal.
    pub cancelled: bool,
    /// `true` when persisted session metadata was cleanly removed.
    pub metadata_removed: bool,
}

/// Runtime I/O adapters injected into [`run_profile_session`].
pub struct RunRuntimeDeps<P, B, C> {
    /// Local loopback peer UID authorizer (`NETLINK_SOCK_DIAG` / mock).
    pub authorizer: LocalPeerAuthorizer<P>,
    /// Bounded DNS lookup backend.
    pub dns_backend: Arc<B>,
    /// Upstream TCP connector (`DirectTcpConnector` / loopback redirect mock).
    pub connector: Arc<C>,
    /// Application spawn mode (`SystemdUserScope` / `Direct`).
    pub launch_mode: LaunchMode,
    /// Non-root effective UID owning the session and runtime artifacts.
    pub expected_uid: u32,
}

/// Loads `$XDG_CONFIG_HOME/dpissoff/config.toml` if present, returning
/// `(ValidatedConfig::default(), false)` only on `NotFound` and failing closed otherwise.
pub fn load_optional_config(path: &Path, expected_uid: u32) -> CoreResult<(ValidatedConfig, bool)> {
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Ok((ValidatedConfig::default(), false));
        }
        Err(_) => {
            return Err(CoreError::FilesystemSecurity(
                "failed to inspect config file metadata".to_owned(),
            ));
        }
        Ok(_) => {}
    }

    let (content, write_warn) =
        read_verified_toml_file(path, MAX_CONFIG_BYTES, expected_uid, false, "config")?;
    let cfg = ValidatedConfig::from_toml_str(&content)?;
    Ok((cfg, write_warn))
}

fn wait_for_scope_exit(
    scope_unit: &str,
    cancel: &AtomicBool,
    check_populated: &mut dyn FnMut(&str) -> Option<bool>,
) -> bool {
    while check_populated(scope_unit) == Some(true) {
        if cancel.load(Ordering::Acquire) {
            return true;
        }
        thread::sleep(SCOPE_POLL_INTERVAL);
    }
    false
}

fn stop_proxy_thread(shutdown_tx: Option<oneshot::Sender<()>>, handle: Option<JoinHandle<()>>) {
    if let Some(tx) = shutdown_tx {
        let _ = tx.send(());
    }
    if let Some(h) = handle {
        let _ = h.join();
    }
}

fn stop_scope_checked(
    is_systemd_scope: bool,
    scope_unit: &str,
    is_populated: &mut dyn FnMut(&str) -> Option<bool>,
    stop_scope: &mut dyn FnMut(&str) -> bool,
) -> bool {
    is_systemd_scope && !stop_scope(scope_unit) && is_populated(scope_unit) == Some(true)
}

fn supervise_launched_app(
    launched: &mut LaunchedApp,
    is_systemd_scope: bool,
    expected_uid: u32,
    scope_unit: &str,
    cancel: &AtomicBool,
) -> (Option<ChildExitOutcome>, bool, bool) {
    let mut populated = |unit: &str| is_scope_populated(expected_uid, unit);
    let mut stop_fn = |unit: &str| stop_systemd_scope(unit);
    supervise_launched_app_with(
        launched,
        is_systemd_scope,
        scope_unit,
        cancel,
        &mut populated,
        &mut stop_fn,
    )
}

fn supervise_launched_app_with(
    launched: &mut LaunchedApp,
    is_systemd_scope: bool,
    scope_unit: &str,
    cancel: &AtomicBool,
    is_populated: &mut dyn FnMut(&str) -> Option<bool>,
    stop_scope: &mut dyn FnMut(&str) -> bool,
) -> (Option<ChildExitOutcome>, bool, bool) {
    loop {
        if cancel.load(Ordering::Acquire) {
            let mut exit = None;
            let mut cleanup_failed = false;
            match launched.guard_mut().terminate_gracefully(CANCEL_GRACE) {
                Ok(status) => exit = Some(ChildExitOutcome::from_exit_status(status)),
                Err(_) => cleanup_failed = true,
            }
            if stop_scope_checked(is_systemd_scope, scope_unit, is_populated, stop_scope) {
                cleanup_failed = true;
            }
            return (exit, true, cleanup_failed);
        }

        match launched.guard_mut().try_wait() {
            Ok(Some(status)) => {
                let exit = Some(ChildExitOutcome::from_exit_status(status));
                let mut cancelled = false;
                let mut cleanup_failed = false;
                if is_systemd_scope && wait_for_scope_exit(scope_unit, cancel, is_populated) {
                    cancelled = true;
                    if stop_scope_checked(is_systemd_scope, scope_unit, is_populated, stop_scope) {
                        cleanup_failed = true;
                    }
                }
                return (exit, cancelled, cleanup_failed);
            }
            Ok(None) => thread::sleep(POLL_INTERVAL),
            Err(_) => return (None, false, true),
        }
    }
}

fn rollback_persisted_launch(
    launched: &mut LaunchedApp,
    is_systemd_scope: bool,
    scope_unit: &str,
    persist_err: CoreError,
) -> CoreError {
    let rollback_res = launched.guard_mut().terminate_gracefully(ROLLBACK_GRACE);
    if is_systemd_scope {
        let _ = stop_systemd_scope(scope_unit);
    }
    match rollback_res {
        Ok(_) => persist_err,
        Err(_) => CoreError::RuntimeDirectory(format!(
            "{persist_err}; additionally failed to terminate rolled-back child process"
        )),
    }
}

trait ManagedSessionGuard {
    fn finish_or_retain(self: Box<Self>, cleanup_failed: bool) -> bool;
}

impl<S: SessionStorage> ManagedSessionGuard for ManagedSession<S> {
    fn finish_or_retain(self: Box<Self>, cleanup_failed: bool) -> bool {
        if cleanup_failed {
            let _ = self.retain_metadata();
            false
        } else {
            self.finish().is_ok()
        }
    }
}

/// Binds an ephemeral `LocalLoopbackProxy` with the profile's `StrategyPolicy`, launches the
/// application via `launcher`, persists session metadata with rollback on failure, and
/// supervises the session until exit or `cancel`.
pub fn run_profile_session<S, P, B, C, F>(
    storage: Arc<S>,
    profile: &ValidatedProfile,
    config: &ValidatedConfig,
    session_id: SessionId,
    deps: RunRuntimeDeps<P, B, C>,
    persist_metadata: F,
    cancel: &AtomicBool,
) -> CoreResult<ProxyRunReport>
where
    S: SessionStorage + 'static,
    P: PeerUidProvider + Send + Sync + 'static,
    B: DnsLookupBackend + 'static,
    C: UpstreamConnector,
    F: FnOnce(ProcessIdentity, SocketAddrV4) -> CoreResult<SessionMetadata>,
{
    let mut persist_slot = Some(persist_metadata);
    let mut persist_fn =
        |app_id: ProcessIdentity, addr: SocketAddrV4| -> CoreResult<SessionMetadata> {
            let Some(f) = persist_slot.take() else {
                return Err(CoreError::RuntimeDirectory(
                    "persist callback already consumed".to_owned(),
                ));
            };
            f(app_id, addr)
        };
    run_profile_session_dyn_persist(
        storage,
        profile,
        config,
        session_id,
        deps,
        &mut persist_fn,
        cancel,
    )
}

fn run_profile_session_dyn_persist<S, P, B, C>(
    storage: Arc<S>,
    profile: &ValidatedProfile,
    config: &ValidatedConfig,
    session_id: SessionId,
    deps: RunRuntimeDeps<P, B, C>,
    persist_metadata: &mut dyn FnMut(ProcessIdentity, SocketAddrV4) -> CoreResult<SessionMetadata>,
    cancel: &AtomicBool,
) -> CoreResult<ProxyRunReport>
where
    S: SessionStorage + 'static,
    P: PeerUidProvider + Send + Sync + 'static,
    B: DnsLookupBackend + 'static,
    C: UpstreamConnector,
{
    let rt = Builder::new_current_thread()
        .max_blocking_threads(MAX_BLOCKING_THREADS)
        .enable_io()
        .enable_time()
        .build()
        .map_err(|_| {
            CoreError::RuntimeDirectory("failed to build single-threaded proxy runtime".to_owned())
        })?;

    let ssrf_policy = DestinationPolicy::new(config.allow_private_destinations(), profile.ports())?;
    let strategy_policy = Arc::new(StrategyPolicy::from_profile(profile));
    let budget = *config.resource_budget();
    let proxy_cfg = ProxyConfig::from_current_rlimit(IpAddr::V4(config.bind_v4()), budget)
        .map_err(|err| CoreError::RuntimeDirectory(err.to_string()))?;
    let resolver = BoundedResolver::new(ssrf_policy, budget, deps.dns_backend);
    let controller = ProxyAdmissionController::new(proxy_cfg, deps.authorizer, resolver);

    let proxy = rt
        .block_on(LocalLoopbackProxy::bind_ephemeral(controller))
        .map_err(|err| CoreError::RuntimeDirectory(err.to_string()))?;
    let SocketAddr::V4(listen_v4) = proxy.local_addr() else {
        return Err(CoreError::RuntimeDirectory(
            "bound local proxy listener was not IPv4".to_owned(),
        ));
    };

    let relay_cfg = RelayConfig::from_timeout_budget(budget.timeouts());
    let connector = deps.connector;
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let proxy_thread = thread::Builder::new()
        .name("dpissoff-proxy".to_owned())
        .spawn(move || {
            let _ = rt.block_on(proxy.serve_with_strategy_until(
                connector,
                relay_cfg,
                strategy_policy,
                DEFAULT_SHUTDOWN_DRAIN,
                async move {
                    let _ = shutdown_rx.await;
                },
            ));
        })
        .map_err(|_| {
            CoreError::RuntimeDirectory("failed to spawn proxy worker thread".to_owned())
        })?;

    let mut build_managed =
        |app_id: ProcessIdentity, addr: SocketAddrV4| -> CoreResult<Box<dyn ManagedSessionGuard>> {
            let meta = persist_metadata(app_id, addr)?;
            Ok(Box::new(ManagedSession::new(Arc::clone(&storage), meta)))
        };

    run_profile_session_inner(
        profile,
        session_id,
        deps.launch_mode,
        deps.expected_uid,
        listen_v4,
        shutdown_tx,
        proxy_thread,
        &mut build_managed,
        cancel,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_profile_session_inner(
    profile: &ValidatedProfile,
    session_id: SessionId,
    launch_mode: LaunchMode,
    expected_uid: u32,
    listen_v4: SocketAddrV4,
    shutdown_tx: oneshot::Sender<()>,
    proxy_thread: JoinHandle<()>,
    build_managed: &mut dyn FnMut(
        ProcessIdentity,
        SocketAddrV4,
    ) -> CoreResult<Box<dyn ManagedSessionGuard>>,
    cancel: &AtomicBool,
) -> CoreResult<ProxyRunReport> {
    let mut proxy_tx = Some(shutdown_tx);
    let mut proxy_handle = Some(proxy_thread);

    let mut launched = match launch_profile_app(
        profile,
        session_id.clone(),
        SocketAddr::V4(listen_v4),
        expected_uid,
        launch_mode,
    ) {
        Ok(app) => app,
        Err(err) => {
            stop_proxy_thread(proxy_tx.take(), proxy_handle.take());
            return Err(err);
        }
    };

    let app_identity = launched.identity();
    let app_pid = app_identity.pid();
    let scope_unit = launched.scope_unit().to_owned();
    let is_systemd_scope = matches!(launched.mode(), LaunchMode::SystemdUserScope { .. });

    let managed = match build_managed(app_identity, listen_v4) {
        Ok(guard) => guard,
        Err(persist_err) => {
            let err = rollback_persisted_launch(
                &mut launched,
                is_systemd_scope,
                &scope_unit,
                persist_err,
            );
            stop_proxy_thread(proxy_tx.take(), proxy_handle.take());
            return Err(err);
        }
    };

    let (exit, cancelled, cleanup_failed) = supervise_launched_app(
        &mut launched,
        is_systemd_scope,
        expected_uid,
        &scope_unit,
        cancel,
    );

    stop_proxy_thread(proxy_tx.take(), proxy_handle.take());

    let metadata_removed = managed.finish_or_retain(cleanup_failed);

    Ok(ProxyRunReport {
        session_id,
        profile_name: profile.name().as_str().to_owned(),
        scope_unit,
        listen_v4,
        app_pid,
        exit: exit.unwrap_or(ChildExitOutcome::Unknown),
        cancelled,
        metadata_removed,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::error::Error;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::sync::Mutex;
    use std::time::{SystemTime, UNIX_EPOCH};

    use dpissoff_core::ExitCode;
    use dpissoff_core::profile::parse_profile_toml;
    use dpissoff_core::session::RawSessionMetadata;

    use crate::executor::DirectTcpConnector;
    use crate::resolver::SystemDnsBackend;
    use crate::runtime::current_non_root_euid;
    use crate::sys::pidfd::current_process_identity;
    use crate::sys::sock_diag::LinuxPeerUidProvider;

    use super::*;

    #[derive(Default)]
    struct InMemoryStorage {
        records: Mutex<BTreeMap<String, SessionMetadata>>,
    }

    impl InMemoryStorage {
        fn lock_records(
            &self,
        ) -> CoreResult<std::sync::MutexGuard<'_, BTreeMap<String, SessionMetadata>>> {
            self.records
                .lock()
                .map_err(|_| CoreError::RuntimeDirectory("lock poisoned".to_owned()))
        }

        fn len(&self) -> usize {
            self.records.lock().map_or(0, |g| g.len())
        }
    }

    impl SessionStorage for InMemoryStorage {
        fn list_session_ids(&self) -> CoreResult<Vec<SessionId>> {
            let guard = self.lock_records()?;
            let mut ids = Vec::new();
            for key in guard.keys() {
                ids.push(SessionId::parse(key)?);
            }
            Ok(ids)
        }

        fn read_session_if_exists(
            &self,
            session_id: &SessionId,
        ) -> CoreResult<Option<SessionMetadata>> {
            let guard = self.lock_records()?;
            Ok(guard.get(session_id.as_str()).cloned())
        }

        fn update_session(&self, metadata: &SessionMetadata) -> CoreResult<std::path::PathBuf> {
            let mut guard = self.lock_records()?;
            guard.insert(metadata.session_id().as_str().to_owned(), metadata.clone());
            Ok(std::path::PathBuf::from(format!(
                "{}.json",
                metadata.session_id()
            )))
        }

        fn remove_session_if_exists(&self, session_id: &SessionId) -> CoreResult<bool> {
            let mut guard = self.lock_records()?;
            Ok(guard.remove(session_id.as_str()).is_some())
        }

        fn remove_session_if_identity_matches(
            &self,
            session_id: &SessionId,
            expected_owner: ProcessIdentity,
        ) -> CoreResult<bool> {
            let mut guard = self.lock_records()?;
            let matches = guard
                .get(session_id.as_str())
                .is_some_and(|m| m.dpissoff_identity() == expected_owner);
            if matches {
                guard.remove(session_id.as_str());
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

    fn unique_temp_dir(label: &str) -> Result<PathBufWrapper, Box<dyn Error>> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "dpissoff-runner-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;
        Ok(PathBufWrapper(dir))
    }

    struct PathBufWrapper(std::path::PathBuf);

    impl Drop for PathBufWrapper {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn make_metadata(
        sid: SessionId,
        profile: &ValidatedProfile,
        owner: ProcessIdentity,
        app: ProcessIdentity,
        listen_v4: SocketAddrV4,
    ) -> CoreResult<SessionMetadata> {
        SessionMetadata::try_new(RawSessionMetadata {
            version: 1,
            scope_unit: sid.scope_unit(profile.name()),
            session_id: sid,
            profile_name: profile.name().as_str().to_owned(),
            dpissoff_pid: owner.pid(),
            dpissoff_start_time_ticks: owner.start_time_ticks(),
            app_pid: app.pid(),
            app_start_time_ticks: app.start_time_ticks(),
            listen_v4: Some(listen_v4),
            listen_v6: None,
            started_at_unix: 1_700_000_000,
        })
    }

    fn default_deps(
        uid: u32,
    ) -> Result<
        RunRuntimeDeps<LinuxPeerUidProvider, SystemDnsBackend, DirectTcpConnector>,
        Box<dyn Error>,
    > {
        Ok(RunRuntimeDeps {
            authorizer: LocalPeerAuthorizer::from_current_process(LinuxPeerUidProvider)?,
            dns_backend: Arc::new(SystemDnsBackend),
            connector: Arc::new(DirectTcpConnector),
            launch_mode: LaunchMode::Direct,
            expected_uid: uid,
        })
    }

    #[test]
    fn load_optional_config_handles_missing_valid_invalid_and_error_paths()
    -> Result<(), Box<dyn Error>> {
        let uid = current_non_root_euid()?;
        let dir = unique_temp_dir("cfg")?;

        let missing = dir.0.join("missing.toml");
        let (def_cfg, warn) = load_optional_config(&missing, uid)?;
        assert_eq!(def_cfg, ValidatedConfig::default());
        assert!(!warn);

        let valid = dir.0.join("config.toml");
        fs::write(&valid, "version = 1\nmax_connections = 64\n")?;
        fs::set_permissions(&valid, fs::Permissions::from_mode(0o600))?;
        let (parsed, warn2) = load_optional_config(&valid, uid)?;
        assert_eq!(parsed.resource_budget().max_connections(), 64);
        assert!(!warn2);

        let invalid = dir.0.join("bad.toml");
        fs::write(&invalid, "version = 999\n")?;
        fs::set_permissions(&invalid, fs::Permissions::from_mode(0o600))?;
        assert_eq!(
            load_optional_config(&invalid, uid)
                .err()
                .ok_or("expected bad config error")?
                .exit_code(),
            ExitCode::ConfigError
        );

        let enotdir = valid.join("child.toml");
        assert_eq!(
            load_optional_config(&enotdir, uid)
                .err()
                .ok_or("expected metadata error")?
                .exit_code(),
            ExitCode::RuntimeError
        );

        let link = dir.0.join("link.toml");
        symlink(&valid, &link)?;
        assert_eq!(
            load_optional_config(&link, uid)
                .err()
                .ok_or("expected symlink rejection")?
                .exit_code(),
            ExitCode::ConfigError
        );

        Ok(())
    }

    #[test]
    fn run_profile_session_handles_success_failure_cancel_rollback_and_conflict()
    -> Result<(), Box<dyn Error>> {
        let uid = current_non_root_euid()?;
        let owner = current_process_identity()?;
        let config = ValidatedConfig::default();
        let storage = Arc::new(InMemoryStorage::default());
        let cancel_never = AtomicBool::new(false);

        // 1. `/usr/bin/true` -> Exited(0), proxy shut down, metadata cleaned up.
        let prof_true = parse_profile_toml(
            r#"
version = 1
name = "runner-true"
exec = "/usr/bin/true"
kind = "generic"
domains = ["example.com"]
strategies = ["tlsrec:sni"]
ports = [443]
"#,
        )?;
        let sid1 = SessionId::parse("10000001")?;
        let rep1 = run_profile_session(
            Arc::clone(&storage),
            &prof_true,
            &config,
            sid1.clone(),
            default_deps(uid)?,
            |app_id, listen_v4| {
                let meta = make_metadata(sid1, &prof_true, owner, app_id, listen_v4)?;
                storage.update_session(&meta)?;
                Ok(meta)
            },
            &cancel_never,
        )?;
        assert_eq!(rep1.exit, ChildExitOutcome::Exited(0));
        assert!(!rep1.cancelled);
        assert!(rep1.metadata_removed);
        assert!(rep1.listen_v4.ip().is_loopback());
        assert_ne!(rep1.listen_v4.port(), 0);
        assert_eq!(storage.len(), 0);

        // 2. `/usr/bin/false` -> Exited(1), metadata cleaned up.
        let prof_false = parse_profile_toml(
            r#"
version = 1
name = "runner-false"
exec = "/usr/bin/false"
kind = "generic"
domains = ["example.com"]
strategies = ["split:2"]
ports = [443]
"#,
        )?;
        let sid2 = SessionId::parse("10000002")?;
        let rep2 = run_profile_session(
            Arc::clone(&storage),
            &prof_false,
            &config,
            sid2.clone(),
            default_deps(uid)?,
            |app_id, listen_v4| {
                let meta = make_metadata(sid2, &prof_false, owner, app_id, listen_v4)?;
                storage.update_session(&meta)?;
                Ok(meta)
            },
            &cancel_never,
        )?;
        assert_eq!(rep2.exit, ChildExitOutcome::Exited(1));
        assert!(!rep2.cancelled);
        assert!(rep2.metadata_removed);
        assert_eq!(storage.len(), 0);

        // 3. `/usr/bin/sleep 10` with cancellation -> terminated, cancelled = true, metadata removed.
        let prof_sleep = parse_profile_toml(
            r#"
version = 1
name = "runner-sleep"
exec = "/usr/bin/sleep"
args = ["10"]
kind = "generic"
domains = ["example.com"]
strategies = ["tlsrec:sni"]
ports = [443]
"#,
        )?;
        let sid3 = SessionId::parse("10000003")?;
        let cancel_shared = Arc::new(AtomicBool::new(false));
        let cancel_trigger = Arc::clone(&cancel_shared);
        let trigger_thread = thread::spawn(move || {
            thread::sleep(Duration::from_millis(40));
            cancel_trigger.store(true, Ordering::Release);
        });
        let rep3 = run_profile_session(
            Arc::clone(&storage),
            &prof_sleep,
            &config,
            sid3.clone(),
            default_deps(uid)?,
            |app_id, listen_v4| {
                let meta = make_metadata(sid3, &prof_sleep, owner, app_id, listen_v4)?;
                storage.update_session(&meta)?;
                Ok(meta)
            },
            &cancel_shared,
        )?;
        let _ = trigger_thread.join();
        assert!(rep3.cancelled);
        assert!(rep3.metadata_removed);
        assert_eq!(storage.len(), 0);

        // 4. Startup rollback when persist_metadata returns Err -> child killed, proxy closed.
        let sid4 = SessionId::parse("10000004")?;
        let rollback_err = run_profile_session(
            Arc::clone(&storage),
            &prof_sleep,
            &config,
            sid4,
            default_deps(uid)?,
            |_app_id, _listen_v4| Err(CoreError::RuntimeDirectory("simulated persist fail".into())),
            &cancel_never,
        )
        .err()
        .ok_or("expected persist rollback error")?;
        assert_eq!(rollback_err.exit_code(), ExitCode::EnvironmentUnavailable);
        assert_eq!(storage.len(), 0);

        // 5. Launch failure (lockfile conflict -> ExitCode::Conflict) shuts down proxy cleanly.
        let lock_dir = unique_temp_dir("lock")?;
        let lock_file = lock_dir.0.join("app.lock");
        fs::write(&lock_file, b"busy")?;
        let lock_str = lock_file.to_str().ok_or("non-UTF8 temp path")?;
        let prof_conflict = parse_profile_toml(&format!(
            r#"
version = 1
name = "runner-conflict"
exec = "/usr/bin/true"
kind = "generic"
domains = ["example.com"]
strategies = ["split:2"]
ports = [443]
lockfile = "{lock_str}"
"#
        ))?;
        let sid5 = SessionId::parse("10000005")?;
        let conflict_err = run_profile_session(
            Arc::clone(&storage),
            &prof_conflict,
            &config,
            sid5,
            default_deps(uid)?,
            |_app_id, _listen_v4| {
                Err(CoreError::RuntimeDirectory(
                    "should not reach persist".into(),
                ))
            },
            &cancel_never,
        )
        .err()
        .ok_or("expected lockfile conflict")?;
        assert_eq!(conflict_err.exit_code(), ExitCode::Conflict);

        // 6. Verify wait_for_scope_exit, stop_proxy_thread(None, None), and InMemoryStorage helpers.
        stop_proxy_thread(None, None);
        let mut checks = 0_u8;
        assert!(!wait_for_scope_exit(
            "dpissoff-demo-12345678.scope",
            &cancel_never,
            &mut |_| {
                checks += 1;
                if checks < 2 { Some(true) } else { Some(false) }
            }
        ));
        let cancel_always = AtomicBool::new(true);
        assert!(wait_for_scope_exit(
            "dpissoff-demo-12345678.scope",
            &cancel_always,
            &mut |_| Some(true)
        ));

        // Exercise SystemdUserScope branch in run_profile_session using /usr/bin/true as dummy wrapper.
        let sid_sys = SessionId::parse("1000000a")?;
        let mut sys_deps = default_deps(uid)?;
        sys_deps.launch_mode = LaunchMode::SystemdUserScope {
            systemd_run_path: std::path::PathBuf::from("/usr/bin/true"),
        };
        let rep_sys = run_profile_session(
            Arc::clone(&storage),
            &prof_true,
            &config,
            sid_sys.clone(),
            sys_deps,
            |app_id, listen_v4| {
                let meta = make_metadata(sid_sys, &prof_true, owner, app_id, listen_v4)?;
                storage.update_session(&meta)?;
                Ok(meta)
            },
            &cancel_never,
        )?;
        assert_eq!(rep_sys.exit, ChildExitOutcome::Exited(0));
        assert!(rep_sys.metadata_removed);

        let sid6 = SessionId::parse("10000006")?;
        let m6 = make_metadata(
            sid6.clone(),
            &prof_true,
            owner,
            owner,
            std::net::SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 45000),
        )?;
        storage.update_session(&m6)?;
        assert_eq!(storage.list_session_ids()?, vec![sid6.clone()]);
        assert_eq!(storage.read_session_if_exists(&sid6)?, Some(m6));
        assert!(!storage.remove_session_if_identity_matches(
            &sid6,
            ProcessIdentity::try_new(owner.pid() + 1, owner.start_time_ticks())?
        )?);
        assert!(storage.remove_session_if_exists(&sid6)?);
        assert!(!storage.remove_verified_corrupt_session(&sid6)?);
        assert_eq!(storage.prune_orphaned_temp_files(Duration::ZERO)?, 0);

        // 7. Live SOCKS5 + StrategyPolicy end-to-end flow inside run_profile_session via loopback.
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let upstream_listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let upstream_addr = upstream_listener.local_addr()?;
        let upstream_thread = thread::spawn(move || -> Result<(), std::io::Error> {
            let (mut sock, _) = upstream_listener.accept()?;
            let mut buf = [0_u8; 5];
            std::io::Read::read_exact(&mut sock, &mut buf)?;
            std::io::Write::write_all(&mut sock, &buf)?;
            Ok(())
        });

        struct RedirectConnector(SocketAddr);
        impl UpstreamConnector for RedirectConnector {
            fn connect(
                &self,
                _target: SocketAddr,
                _timeout: Duration,
            ) -> crate::executor::ConnectFuture<'_> {
                let target = self.0;
                Box::pin(async move {
                    let s = tokio::net::TcpStream::connect(target)
                        .await
                        .map_err(|e| crate::executor::UpstreamConnectError::from_io_error(&e))?;
                    let local = s
                        .local_addr()
                        .map_err(|e| crate::executor::UpstreamConnectError::from_io_error(&e))?;
                    Ok((s, local))
                })
            }
        }
        struct FixedDns;
        impl DnsLookupBackend for FixedDns {
            fn resolve_blocking(
                &self,
                _h: &str,
                _p: u16,
            ) -> Result<Vec<IpAddr>, crate::resolver::DnsBackendError> {
                Ok(vec![IpAddr::V4(std::net::Ipv4Addr::new(93, 184, 216, 34))])
            }
        }

        let prof_live = parse_profile_toml(
            r#"
version = 1
name = "runner-live"
exec = "/usr/bin/sleep"
args = ["1"]
kind = "generic"
domains = ["example.com"]
strategies = ["split:2"]
ports = [443]
"#,
        )?;
        let sid7 = SessionId::parse("10000007")?;
        let storage_live = Arc::clone(&storage);
        let cancel_live = Arc::new(AtomicBool::new(false));
        let cancel_live_clone = Arc::clone(&cancel_live);
        let prof_live_clone = prof_live.clone();
        let live_deps = RunRuntimeDeps {
            authorizer: LocalPeerAuthorizer::from_current_process(LinuxPeerUidProvider)?,
            dns_backend: Arc::new(FixedDns),
            connector: Arc::new(RedirectConnector(upstream_addr)),
            launch_mode: LaunchMode::Direct,
            expected_uid: uid,
        };
        let rt_client = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()?;
        let session_thread = thread::spawn(move || {
            run_profile_session(
                Arc::clone(&storage_live),
                &prof_live_clone,
                &ValidatedConfig::default(),
                sid7.clone(),
                live_deps,
                |app_id, listen_v4| {
                    let meta = make_metadata(sid7, &prof_live_clone, owner, app_id, listen_v4)?;
                    storage_live.update_session(&meta)?;
                    Ok(meta)
                },
                &cancel_live_clone,
            )
        });
        let mut bound_addr = None;
        for _ in 0..100 {
            if let Some(meta) = storage.read_session_if_exists(&SessionId::parse("10000007")?)? {
                bound_addr = meta.listen_v4();
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let proxy_v4 = bound_addr.ok_or("proxy metadata did not appear")?;
        rt_client.block_on(async {
            let mut client = tokio::net::TcpStream::connect(proxy_v4).await?;
            client.write_all(&[0x05, 0x01, 0x00]).await?;
            let mut greet = [0_u8; 2];
            client.read_exact(&mut greet).await?;
            assert_eq!(greet, [0x05, 0x00]);
            let host = b"example.com";
            let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
            req.extend_from_slice(host);
            req.extend_from_slice(&443_u16.to_be_bytes());
            client.write_all(&req).await?;
            let mut rep = [0_u8; 10];
            client.read_exact(&mut rep).await?;
            assert_eq!(rep[1], 0x00);
            client.write_all(b"HELLO").await?;
            let mut echo = [0_u8; 5];
            client.read_exact(&mut echo).await?;
            assert_eq!(&echo, b"HELLO");
            Ok::<(), Box<dyn Error>>(())
        })?;
        cancel_live.store(true, Ordering::Release);
        let rep7 = session_thread
            .join()
            .map_err(|_| "session thread panicked")??;
        assert!(rep7.cancelled);
        assert!(rep7.metadata_removed);
        let _ = upstream_thread.join();
        let closed_listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let closed_addr = closed_listener.local_addr()?;
        drop(closed_listener);
        assert!(
            rt_client
                .block_on(
                    RedirectConnector(closed_addr).connect(closed_addr, Duration::from_secs(1))
                )
                .is_err()
        );

        // 8. Cover supervise_launched_app error branch (reaped child) & systemd scope rollback branch.
        let mut launched_reaped = launch_profile_app(
            &prof_true,
            SessionId::parse("10000008")?,
            SocketAddr::V4(std::net::SocketAddrV4::new(
                std::net::Ipv4Addr::LOCALHOST,
                45100,
            )),
            uid,
            LaunchMode::Direct,
        )?;
        let _ = launched_reaped
            .guard_mut()
            .wait_bounded(Duration::from_secs(2))?;
        let (reaped_exit, reaped_cancel, reaped_err) = supervise_launched_app(
            &mut launched_reaped,
            false,
            uid,
            "dpissoff-test-10000008.scope",
            &cancel_never,
        );
        assert_eq!(reaped_exit, None);
        assert!(!reaped_cancel);
        assert!(reaped_err);

        let (reaped_cancel_exit, reaped_cancel_flag, reaped_cancel_err) =
            supervise_launched_app_with(
                &mut launched_reaped,
                true,
                "dpissoff-test-10000008.scope",
                &AtomicBool::new(true),
                &mut |_| Some(true),
                &mut |_| false,
            );
        assert_eq!(reaped_cancel_exit, None);
        assert!(reaped_cancel_flag);
        assert!(reaped_cancel_err);

        // Exercise try_wait Ok(Some(_)) -> wait_for_scope_exit cancelled -> stop_scope_checked fail-closed.
        let mut launched_scope_fail = launch_profile_app(
            &prof_true,
            SessionId::parse("1000000d")?,
            SocketAddr::V4(std::net::SocketAddrV4::new(
                std::net::Ipv4Addr::LOCALHOST,
                45104,
            )),
            uid,
            LaunchMode::Direct,
        )?;
        let cancel_scope = AtomicBool::new(false);
        let (sc_exit, sc_cancel, sc_err) = supervise_launched_app_with(
            &mut launched_scope_fail,
            true,
            "dpissoff-test-1000000d.scope",
            &cancel_scope,
            &mut |_| {
                cancel_scope.store(true, Ordering::Release);
                Some(true)
            },
            &mut |_| false,
        );
        assert!(sc_exit.is_some());
        assert!(sc_cancel);
        assert!(sc_err);

        let mut launched_rb = launch_profile_app(
            &prof_true,
            SessionId::parse("10000009")?,
            SocketAddr::V4(std::net::SocketAddrV4::new(
                std::net::Ipv4Addr::LOCALHOST,
                45101,
            )),
            uid,
            LaunchMode::Direct,
        )?;
        let _ = launched_rb
            .guard_mut()
            .wait_bounded(Duration::from_secs(2))?;
        let rb_err = rollback_persisted_launch(
            &mut launched_rb,
            true,
            "dpissoff-test-10000009.scope",
            CoreError::RuntimeDirectory("persist".to_owned()),
        );
        assert!(rb_err.to_string().contains("persist"));

        // Exercise supervise_launched_app cancel + is_systemd_scope=true branch on /usr/bin/sleep.
        let mut launched_sup_sys = launch_profile_app(
            &prof_sleep,
            SessionId::parse("1000000b")?,
            SocketAddr::V4(std::net::SocketAddrV4::new(
                std::net::Ipv4Addr::LOCALHOST,
                45102,
            )),
            uid,
            LaunchMode::Direct,
        )?;
        let cancel_now = AtomicBool::new(true);
        let (sup_exit, sup_cancel, sup_err) = supervise_launched_app(
            &mut launched_sup_sys,
            true,
            uid,
            "dpissoff-test-1000000b.scope",
            &cancel_now,
        );
        assert!(sup_exit.is_some());
        assert!(sup_cancel);
        assert!(!sup_err);

        // Exercise ManagedSessionGuard::finish_or_retain(true) retaining metadata in storage.
        let sid_ret = SessionId::parse("1000000c")?;
        let meta_ret = make_metadata(
            sid_ret.clone(),
            &prof_true,
            owner,
            owner,
            std::net::SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 45103),
        )?;
        storage.update_session(&meta_ret)?;
        let guard_ret: Box<dyn ManagedSessionGuard> =
            Box::new(ManagedSession::new(Arc::clone(&storage), meta_ret));
        assert!(!guard_ret.finish_or_retain(true));
        assert_eq!(storage.len(), 1);
        assert!(storage.remove_session_if_exists(&sid_ret)?);
        assert_eq!(storage.len(), 0);

        Ok(())
    }
}
