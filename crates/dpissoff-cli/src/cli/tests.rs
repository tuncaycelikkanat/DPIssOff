use std::error::Error;
use std::ffi::OsStr;
use std::fs;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use dpissoff_core::profile::ProfileName;
use dpissoff_core::session::{RawSessionMetadata, SessionId, SessionMetadata, StaleReason};
use dpissoff_core::{CoreError, ExitCode};

use super::{
    Command, NewProfileSpec, StopTarget, execute_command, execute_config_validate, execute_doctor,
    execute_profile_validate, format_profile_show_human, format_profile_show_json,
    format_profiles_human, format_profiles_json, format_run_json, format_status_human,
    format_status_json, format_stop_human, format_stop_json, health_label, help_text, parse_args,
    terminate_outcome_label, version_text,
};
use crate::profile_store::ProfileEntry;
use crate::session::{SessionHealth, SessionSnapshot, TerminateOutcome};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

#[test]
fn parses_supported_commands_and_flags() -> Result<(), Box<dyn Error>> {
    assert_eq!(parse_args(["--help"]), Ok(Command::Help));
    assert_eq!(parse_args(["-h"]), Ok(Command::Help));
    assert_eq!(parse_args(["--version"]), Ok(Command::Version));
    assert_eq!(parse_args(["-V"]), Ok(Command::Version));
    assert_eq!(parse_args(["status"]), Ok(Command::Status { json: false }));
    assert_eq!(
        parse_args(["status", "--json"]),
        Ok(Command::Status { json: true })
    );
    assert_eq!(
        parse_args(["doctor"]),
        Ok(Command::Doctor {
            json: false,
            redact: false
        })
    );
    assert_eq!(
        parse_args(["doctor", "--json", "--redact"]),
        Ok(Command::Doctor {
            json: true,
            redact: true
        })
    );
    assert_eq!(
        parse_args(["profile", "list", "--json"]),
        Ok(Command::ProfileList { json: true })
    );
    assert_eq!(
        parse_args(["profile", "show", "demo", "--json"]),
        Ok(Command::ProfileShow {
            name: ProfileName::parse("demo")?,
            json: true
        })
    );
    assert_eq!(
        parse_args([
            "profile",
            "new",
            "demo",
            "--exec",
            "/usr/bin/true",
            "--port",
            "80",
            "--port",
            "443",
            "--domain",
            "example.com",
            "--strategy",
            "split:2",
        ]),
        Ok(Command::ProfileNew(NewProfileSpec {
            name: ProfileName::parse("demo")?,
            exec: "/usr/bin/true".to_owned(),
            args: Vec::new(),
            kind: "generic".to_owned(),
            domains: vec!["example.com".to_owned()],
            strategies: vec!["split:2".to_owned()],
            ports: vec![80, 443],
            lockfile: None,
        }))
    );
    assert_eq!(
        parse_args(["profile", "rm", "demo"]),
        Ok(Command::ProfileRm {
            name: ProfileName::parse("demo")?
        })
    );
    assert_eq!(
        parse_args(["profile", "validate", "/tmp/discord.toml"]),
        Ok(Command::ProfileValidate {
            path: PathBuf::from("/tmp/discord.toml")
        })
    );
    assert_eq!(
        parse_args(["config", "validate", "/tmp/config.toml"]),
        Ok(Command::ConfigValidate {
            path: PathBuf::from("/tmp/config.toml")
        })
    );
    assert_eq!(
        parse_args(["run", "demo", "--json"]),
        Ok(Command::Run {
            profile: ProfileName::parse("demo")?,
            json: true,
            detach: false,
        })
    );
    assert_eq!(
        parse_args(["run", "demo", "--detach", "--json"]),
        Ok(Command::Run {
            profile: ProfileName::parse("demo")?,
            json: true,
            detach: true,
        })
    );
    assert_eq!(
        parse_args(["stop", "deadbeef", "--json"]),
        Ok(Command::Stop {
            target: StopTarget::Session(SessionId::parse("deadbeef")?),
            json: true
        })
    );
    assert_eq!(
        parse_args(["stop", "demo"]),
        Ok(Command::Stop {
            target: StopTarget::Profile(ProfileName::parse("demo")?),
            json: false
        })
    );
    Ok(())
}

#[test]
fn rejects_empty_and_unknown_arguments_with_safe_usage_error() {
    let empty = parse_args(Vec::<&OsStr>::new());
    assert!(matches!(empty, Err(CoreError::InvalidArgument(_))));
    if let Err(err) = empty {
        assert_eq!(err.exit_code(), ExitCode::UsageError);
    }

    let unknown = parse_args(["--token=super_secret_value"]);
    assert!(matches!(unknown, Err(CoreError::InvalidArgument(_))));
    if let Err(err) = unknown {
        assert_eq!(err.exit_code(), ExitCode::UsageError);
        let msg = err.to_string();
        assert!(!msg.contains("super_secret_value"));
        assert!(!msg.contains("--token"));
    }

    for bad in [
        vec!["--help", "--extra"],
        vec!["status", "--bad"],
        vec!["status", "--json", "--json"],
        vec!["doctor", "--json", "--json"],
        vec!["profile"],
        vec!["profile", "list", "--bad"],
        vec!["profile", "show"],
        vec!["profile", "new", "demo"],
        vec!["profile", "new", "demo", "--exec"],
        vec!["profile", "validate"],
        vec!["profile", "validate", "-flag"],
        vec!["profile", "rm"],
        vec!["config", "validate"],
        vec!["config", "unknown"],
        vec!["run"],
        vec!["run", "demo", "--bad"],
        vec!["run", "demo", "--json", "--json"],
        vec!["stop"],
        vec!["stop", "demo", "--bad"],
        vec!["stop", "demo", "--json", "--json"],
    ] {
        let res = parse_args(bad);
        assert!(matches!(res, Err(CoreError::InvalidArgument(_))));
    }

    assert!(matches!(
        parse_args(["profile", "rm", "BAD_NAME"]),
        Err(CoreError::InvalidProfile(_))
    ));
    assert!(matches!(
        parse_args(["run", "BAD_NAME"]),
        Err(CoreError::InvalidProfile(_))
    ));
    assert!(matches!(
        parse_args(["stop", "BAD_TARGET"]),
        Err(CoreError::InvalidProfile(_))
    ));
}

#[test]
fn rejects_terminal_control_sequences_without_reflecting_bytes() {
    let malicious = "\x1b[31mFAKE_ERROR\x1b[0m\r\n\x07";
    let res = parse_args([malicious]);
    assert!(matches!(res, Err(CoreError::InvalidArgument(_))));
    if let Err(err) = res {
        let msg = err.to_string();
        assert!(!msg.contains("FAKE_ERROR"));
        assert!(msg.bytes().all(|b| !b.is_ascii_control()));
    }

    let bad_path = parse_args(["config", "validate", "bad\npath.toml"]);
    assert!(matches!(bad_path, Err(CoreError::InvalidArgument(_))));
}

#[cfg(unix)]
#[test]
fn rejects_non_utf8_osstr_losslessly() {
    use std::os::unix::ffi::OsStrExt;

    let bad = OsStr::from_bytes(b"--\xff\xfe-arg");
    let res = parse_args([bad]);
    assert!(matches!(res, Err(CoreError::InvalidArgument(_))));
    if let Err(err) = res {
        assert_eq!(err.exit_code(), ExitCode::UsageError);
        let msg = err.to_string();
        assert!(msg.contains("non-UTF-8"));
        assert!(!msg.contains('\u{FFFD}'));
    }
}

#[test]
fn rejects_duplicate_run_detach_and_unknown_options() {
    let dup = parse_args(["run", "demo", "--detach", "--detach"]);
    assert!(matches!(dup, Err(CoreError::InvalidArgument(_))));
    if let Err(err) = dup {
        assert_eq!(err.exit_code(), ExitCode::UsageError);
    }
}

#[test]
fn help_version_and_validation_execution_work_deterministically() -> Result<(), Box<dyn Error>> {
    let expected_version = env!("CARGO_PKG_VERSION");
    let help = help_text();
    assert!(help.contains("dpissoff"));
    assert!(help.contains(expected_version));
    assert!(help.contains("Mind your own packets."));
    assert!(help.contains("profile list"));
    assert!(help.contains("profile new"));
    assert!(help.contains("--arg <arg>"));
    assert!(help.contains("--lockfile <hint>"));
    assert!(help.contains("run <profile> [--detach] [--json]"));
    assert!(help.contains("stop <session-id|profile>"));
    assert!(help.contains("local SOCKS5 DPI desync"));
    assert_eq!(version_text(), format!("dpissoff {expected_version}"));
    assert_eq!(format_status_json(&[]), "{\n  \"sessions\": []\n}");
    assert_eq!(format_profiles_json(&[]), "{\n  \"profiles\": []\n}");

    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("dpissoff-cli-unit-{}-{seq}", std::process::id()));
    fs::create_dir_all(&dir)?;

    let cfg_path = dir.join("config.toml");
    fs::write(&cfg_path, "version = 1\nbind_v4 = \"127.0.0.1\"\n")?;
    let ok_cfg = execute_command(Command::ConfigValidate {
        path: cfg_path.clone(),
    });
    assert_eq!(ok_cfg.exit_code, ExitCode::Success);
    assert!(ok_cfg.stdout.contains("config valid"));

    let symlink_cfg = dir.join("link.toml");
    std::os::unix::fs::symlink(&cfg_path, &symlink_cfg)?;
    let bad_sym = execute_command(Command::ConfigValidate { path: symlink_cfg });
    assert_eq!(bad_sym.exit_code, ExitCode::ConfigError);
    assert!(bad_sym.stderr.contains("regular non-symlink"));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn detached_run_helper_validates_conflict_bad_exe_success_and_early_exit()
-> Result<(), Box<dyn Error>> {
    use std::path::Path;
    use std::sync::Arc;
    use std::time::Duration;

    use super::{execute_run_detached_with_exe, resolve_systemd_launch_mode};
    use crate::runtime::SessionStorage;
    use dpissoff_core::CoreResult;
    use dpissoff_core::config::ValidatedConfig;
    use dpissoff_core::profile::parse_profile_toml;
    use dpissoff_core::session::{ProcessIdentity, SessionMetadata};

    struct EmptyStorage;
    impl SessionStorage for EmptyStorage {
        fn list_session_ids(&self) -> CoreResult<Vec<SessionId>> {
            Ok(Vec::new())
        }
        fn read_session_if_exists(
            &self,
            _session_id: &SessionId,
        ) -> CoreResult<Option<SessionMetadata>> {
            Ok(None)
        }
        fn update_session(&self, _metadata: &SessionMetadata) -> CoreResult<PathBuf> {
            Ok(PathBuf::new())
        }
        fn remove_session_if_exists(&self, _session_id: &SessionId) -> CoreResult<bool> {
            Ok(false)
        }
        fn remove_session_if_identity_matches(
            &self,
            _session_id: &SessionId,
            _expected_owner: ProcessIdentity,
        ) -> CoreResult<bool> {
            Ok(false)
        }
        fn remove_verified_corrupt_session(&self, _session_id: &SessionId) -> CoreResult<bool> {
            Ok(false)
        }
        fn prune_orphaned_temp_files(&self, _min_age: Duration) -> CoreResult<usize> {
            Ok(0)
        }
    }

    let _ = resolve_systemd_launch_mode();

    let uid = crate::runtime::current_non_root_euid()?;
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("dpissoff-detach-unit-{}-{seq}", std::process::id()));
    fs::create_dir_all(&dir)?;

    let store = Arc::new(EmptyStorage);
    let cfg = ValidatedConfig::default();

    // 1. Lockfile conflict triggers ExitCode::Conflict before spawning.
    let lock_file = dir.join("busy.lock");
    fs::write(&lock_file, b"busy")?;
    let prof_conflict = parse_profile_toml(&format!(
        r#"
version = 1
name = "det-conflict"
exec = "/usr/bin/true"
kind = "generic"
domains = ["example.com"]
strategies = ["split:2"]
ports = [443]
lockfile = "{}"
"#,
        lock_file.to_string_lossy()
    ))?;
    let res_conflict = execute_run_detached_with_exe(
        Path::new("/usr/bin/true"),
        &prof_conflict,
        &cfg,
        Arc::clone(&store),
        &crate::launcher::LaunchMode::Direct,
        uid,
        false,
        String::new(),
    );
    assert_eq!(res_conflict.exit_code, ExitCode::Conflict);

    // 2. Non-existent supervisor executable returns EnvironmentUnavailable (3).
    let prof_ok = parse_profile_toml(
        r#"
version = 1
name = "det-ok"
exec = "/usr/bin/true"
kind = "generic"
domains = ["example.com"]
strategies = ["split:2"]
ports = [443]
"#,
    )?;
    let res_bad_exe = execute_run_detached_with_exe(
        Path::new("/nonexistent/dpissoff"),
        &prof_ok,
        &cfg,
        Arc::clone(&store),
        &crate::launcher::LaunchMode::Direct,
        uid,
        false,
        String::new(),
    );
    assert_eq!(res_bad_exe.exit_code, ExitCode::EnvironmentUnavailable);

    // 3. Supervisor exiting 0 immediately reports completed cleanly (human & JSON).
    let res_ok_json = execute_run_detached_with_exe(
        Path::new("/usr/bin/true"),
        &prof_ok,
        &cfg,
        Arc::clone(&store),
        &crate::launcher::LaunchMode::Direct,
        uid,
        true,
        String::new(),
    );
    assert_eq!(res_ok_json.exit_code, ExitCode::Success);
    assert!(res_ok_json.stdout.contains("\"detached\": true"));
    assert!(res_ok_json.stdout.contains("\"status\": \"completed\""));

    let res_ok_human = execute_run_detached_with_exe(
        Path::new("/usr/bin/true"),
        &prof_ok,
        &cfg,
        Arc::clone(&store),
        &crate::launcher::LaunchMode::Direct,
        uid,
        false,
        String::new(),
    );
    assert_eq!(res_ok_human.exit_code, ExitCode::Success);
    assert!(res_ok_human.stdout.contains("status=completed"));

    // 4. Supervisor exiting non-zero prematurely reports RuntimeError (1), preserving warnings.
    let res_premature = execute_run_detached_with_exe(
        Path::new("/usr/bin/false"),
        &prof_ok,
        &cfg,
        store,
        &crate::launcher::LaunchMode::Direct,
        uid,
        false,
        "warn: prior permission warning\n".to_owned(),
    );
    assert_eq!(res_premature.exit_code, ExitCode::RuntimeError);
    assert!(res_premature.stderr.contains("prior permission warning"));
    assert!(res_premature.stderr.contains("exited prematurely"));

    // Verify err_exec_with_stderr preserves pre-existing warnings.
    let preserved = execute_run_detached_with_exe(
        Path::new("/nonexistent/dpissoff"),
        &prof_ok,
        &cfg,
        Arc::new(EmptyStorage),
        &crate::launcher::LaunchMode::Direct,
        uid,
        false,
        "warn: cfg permission\n".to_owned(),
    );
    assert_eq!(preserved.exit_code, ExitCode::EnvironmentUnavailable);
    assert!(preserved.stderr.contains("warn: cfg permission"));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn stop_helper_handles_concurrent_supervisor_cleanup_and_populated_scope()
-> Result<(), Box<dyn Error>> {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use dpissoff_core::CoreResult;
    use dpissoff_core::config::CONFIG_SCHEMA_VERSION;
    use dpissoff_core::session::{
        ProcessIdentity, ProcessVerification, RawSessionMetadata, SessionMetadata,
    };

    use super::{ScopeStopResult, execute_stop_with_storage_and_scope};
    use crate::runtime::SessionStorage;
    use crate::sys::pidfd::{
        ProcessInspector, ProcessOpenOutcome, ProcessSignal, SignalError, SignallableProcess,
    };

    #[derive(Default)]
    struct TestStorage {
        slots: Mutex<BTreeMap<SessionId, SessionMetadata>>,
    }
    impl SessionStorage for TestStorage {
        fn list_session_ids(&self) -> CoreResult<Vec<SessionId>> {
            Ok(self
                .slots
                .lock()
                .map_err(|_| CoreError::RuntimeDirectory("poisoned".to_owned()))?
                .keys()
                .cloned()
                .collect())
        }
        fn read_session_if_exists(
            &self,
            session_id: &SessionId,
        ) -> CoreResult<Option<SessionMetadata>> {
            Ok(self
                .slots
                .lock()
                .map_err(|_| CoreError::RuntimeDirectory("poisoned".to_owned()))?
                .get(session_id)
                .cloned())
        }
        fn update_session(&self, metadata: &SessionMetadata) -> CoreResult<PathBuf> {
            self.slots
                .lock()
                .map_err(|_| CoreError::RuntimeDirectory("poisoned".to_owned()))?
                .insert(metadata.session_id().clone(), metadata.clone());
            Ok(PathBuf::from("mock"))
        }
        fn remove_session_if_exists(&self, session_id: &SessionId) -> CoreResult<bool> {
            Ok(self
                .slots
                .lock()
                .map_err(|_| CoreError::RuntimeDirectory("poisoned".to_owned()))?
                .remove(session_id)
                .is_some())
        }
        fn remove_session_if_identity_matches(
            &self,
            session_id: &SessionId,
            expected_owner: ProcessIdentity,
        ) -> CoreResult<bool> {
            let mut g = self
                .slots
                .lock()
                .map_err(|_| CoreError::RuntimeDirectory("poisoned".to_owned()))?;
            if matches!(g.get(session_id), Some(m) if m.dpissoff_identity() == expected_owner) {
                g.remove(session_id);
                return Ok(true);
            }
            Ok(false)
        }
        fn remove_verified_corrupt_session(&self, _session_id: &SessionId) -> CoreResult<bool> {
            Ok(false)
        }
        fn prune_orphaned_temp_files(&self, _min_age: Duration) -> CoreResult<usize> {
            Ok(0)
        }
    }

    #[derive(Clone, Default)]
    struct TestInspector {
        states: Arc<Mutex<BTreeMap<u32, ProcessVerification>>>,
    }
    struct TestHandle;
    impl SignallableProcess for TestHandle {
        fn send_signal(&self, _signal: ProcessSignal) -> Result<(), SignalError> {
            Ok(())
        }
    }
    impl ProcessInspector for TestInspector {
        type Handle = TestHandle;
        fn open_verified(&self, identity: ProcessIdentity) -> ProcessOpenOutcome<Self::Handle> {
            let state = self
                .states
                .lock()
                .ok()
                .and_then(|g| g.get(&identity.pid()).copied())
                .unwrap_or(ProcessVerification::Exited);
            match state {
                ProcessVerification::Alive => ProcessOpenOutcome::Alive(TestHandle),
                ProcessVerification::Exited => ProcessOpenOutcome::Exited,
                ProcessVerification::Zombie => ProcessOpenOutcome::Zombie,
                ProcessVerification::PidReused {
                    observed_start_time_ticks,
                } => ProcessOpenOutcome::PidReused {
                    observed_start_time_ticks,
                },
                ProcessVerification::Unverifiable => ProcessOpenOutcome::Unverifiable,
            }
        }
    }

    let sid1 = SessionId::parse("aaaa1111")?;
    let owner1 = ProcessIdentity::try_new(8101, 81001)?;
    let app1 = ProcessIdentity::try_new(8102, 81002)?;
    let meta1 = SessionMetadata::try_new(RawSessionMetadata {
        version: CONFIG_SCHEMA_VERSION,
        scope_unit: format!("dpissoff-discord-{sid1}.scope"),
        session_id: sid1.clone(),
        profile_name: "discord".to_owned(),
        dpissoff_pid: owner1.pid(),
        dpissoff_start_time_ticks: owner1.start_time_ticks(),
        app_pid: app1.pid(),
        app_start_time_ticks: app1.start_time_ticks(),
        listen_v4: Some(std::net::SocketAddrV4::new(
            std::net::Ipv4Addr::LOCALHOST,
            40001,
        )),
        listen_v6: None,
        started_at_unix: 1_700_000_000,
    })?;
    let storage = Arc::new(TestStorage::default());
    storage.update_session(&meta1)?;
    let inspector = TestInspector::default();
    if let Ok(mut g) = inspector.states.lock() {
        g.insert(owner1.pid(), ProcessVerification::Alive);
        g.insert(app1.pid(), ProcessVerification::Alive);
    }

    // Case 1: stop_scope stops the systemd scope AND supervisor removes metadata + exits concurrently.
    let res_raced = execute_stop_with_storage_and_scope(
        Arc::clone(&storage),
        inspector.clone(),
        &StopTarget::Session(sid1.clone()),
        false,
        |meta| {
            let _ = storage
                .remove_session_if_identity_matches(meta.session_id(), meta.dpissoff_identity());
            if let Ok(mut g) = inspector.states.lock() {
                g.insert(meta.app_identity().pid(), ProcessVerification::Exited);
                g.insert(meta.dpissoff_identity().pid(), ProcessVerification::Exited);
            }
            ScopeStopResult::StoppedCleanly
        },
    );
    assert_eq!(res_raced.exit_code, ExitCode::Success);
    assert!(res_raced.stdout.contains("terminated_gracefully"));

    // Case 2: scope remains populated after stop_systemd_scope -> fails closed (RuntimeError).
    let sid2 = SessionId::parse("bbbb2222")?;
    let owner2 = ProcessIdentity::try_new(8201, 82001)?;
    let app2 = ProcessIdentity::try_new(8202, 82002)?;
    let meta2 = SessionMetadata::try_new(RawSessionMetadata {
        version: CONFIG_SCHEMA_VERSION,
        scope_unit: format!("dpissoff-discord-{sid2}.scope"),
        session_id: sid2.clone(),
        profile_name: "discord".to_owned(),
        dpissoff_pid: owner2.pid(),
        dpissoff_start_time_ticks: owner2.start_time_ticks(),
        app_pid: app2.pid(),
        app_start_time_ticks: app2.start_time_ticks(),
        listen_v4: Some(std::net::SocketAddrV4::new(
            std::net::Ipv4Addr::LOCALHOST,
            40002,
        )),
        listen_v6: None,
        started_at_unix: 1_700_000_000,
    })?;
    storage.update_session(&meta2)?;
    let res_populated = execute_stop_with_storage_and_scope(
        Arc::clone(&storage),
        inspector,
        &StopTarget::Session(sid2),
        false,
        |_| ScopeStopResult::FailedPopulated,
    );
    assert_eq!(res_populated.exit_code, ExitCode::RuntimeError);
    assert!(res_populated.stderr.contains("unverifiable"));

    Ok(())
}

#[test]
fn detached_supervisor_args_use_systemd_user_unit_and_filter_env() -> Result<(), Box<dyn Error>> {
    use std::collections::BTreeMap;
    use std::path::Path;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use dpissoff_core::CoreResult;
    use dpissoff_core::config::{CONFIG_SCHEMA_VERSION, ValidatedConfig};
    use dpissoff_core::session::{ProcessIdentity, RawSessionMetadata, SessionMetadata};

    use super::{build_detached_supervisor_args, execute_run_detached_with_exe};
    use crate::launcher::LaunchMode;
    use crate::runtime::SessionStorage;

    let sid = SessionId::parse("1234abcd")?;
    let exe = Path::new("/usr/bin/dpissoff");

    let (prog_direct, args_direct, is_unit_direct) = build_detached_supervisor_args(
        exe,
        "discord",
        &sid,
        &LaunchMode::Direct,
        &[("DISPLAY", ":1")],
    )?;
    assert_eq!(prog_direct, exe);
    assert_eq!(args_direct, vec!["run", "discord"]);
    assert!(!is_unit_direct);

    let sys_mode = LaunchMode::SystemdUserScope {
        systemd_run_path: PathBuf::from("/usr/bin/systemd-run"),
    };
    let (prog_sys, args_sys, is_unit_sys) = build_detached_supervisor_args(
        exe,
        "discord",
        &sid,
        &sys_mode,
        &[
            ("DISPLAY", ":1"),
            ("WAYLAND_DISPLAY", "wayland-1"),
            ("ALL_PROXY", "socks5://127.0.0.1:9999"),
            ("HTTPS_PROXY", "http://127.0.0.1:8888"),
            ("XDG_RUNTIME_DIR", "/bad\nvalue"),
            ("DBUS_SESSION_BUS_ADDRESS", ""),
        ],
    )?;
    assert_eq!(prog_sys, PathBuf::from("/usr/bin/systemd-run"));
    assert!(is_unit_sys);
    assert!(args_sys.contains(&"--user".to_owned()));
    assert!(args_sys.contains(&"--collect".to_owned()));
    assert!(args_sys.contains(&"--quiet".to_owned()));
    assert!(args_sys.contains(&"--slice=app.slice".to_owned()));
    assert!(args_sys.contains(&"--unit=dpissoff-sup-discord-1234abcd.service".to_owned()));
    assert!(args_sys.contains(&"--setenv=DISPLAY=:1".to_owned()));
    assert!(args_sys.contains(&"--setenv=WAYLAND_DISPLAY=wayland-1".to_owned()));
    assert!(!args_sys.iter().any(|a| a.contains("ALL_PROXY")));
    assert!(!args_sys.iter().any(|a| a.contains("HTTPS_PROXY")));
    assert!(!args_sys.iter().any(|a| a.contains("/bad")));
    assert!(
        !args_sys
            .iter()
            .any(|a| a.contains("DBUS_SESSION_BUS_ADDRESS="))
    );
    let dash_pos = args_sys
        .iter()
        .position(|a| a == "--")
        .ok_or("missing '--' separator")?;
    assert_eq!(
        &args_sys[dash_pos + 1..],
        &["/usr/bin/dpissoff", "run", "discord"]
    );

    let bad_sys = LaunchMode::SystemdUserScope {
        systemd_run_path: PathBuf::from("systemd-run"),
    };
    assert!(build_detached_supervisor_args(exe, "discord", &sid, &bad_sys, &[]).is_err());

    // Exercise execute_run_detached_with_exe with uses_systemd_unit=true and existing vs new session.
    #[derive(Default)]
    struct DetachMockStorage {
        slots: Mutex<BTreeMap<SessionId, SessionMetadata>>,
    }
    impl SessionStorage for DetachMockStorage {
        fn list_session_ids(&self) -> CoreResult<Vec<SessionId>> {
            Ok(self
                .slots
                .lock()
                .map_err(|_| CoreError::RuntimeDirectory("poisoned".to_owned()))?
                .keys()
                .cloned()
                .collect())
        }
        fn read_session_if_exists(
            &self,
            session_id: &SessionId,
        ) -> CoreResult<Option<SessionMetadata>> {
            Ok(self
                .slots
                .lock()
                .map_err(|_| CoreError::RuntimeDirectory("poisoned".to_owned()))?
                .get(session_id)
                .cloned())
        }
        fn update_session(&self, _metadata: &SessionMetadata) -> CoreResult<PathBuf> {
            Ok(PathBuf::from("mock"))
        }
        fn remove_session_if_exists(&self, _session_id: &SessionId) -> CoreResult<bool> {
            Ok(false)
        }
        fn remove_session_if_identity_matches(
            &self,
            _session_id: &SessionId,
            _expected_owner: ProcessIdentity,
        ) -> CoreResult<bool> {
            Ok(false)
        }
        fn remove_verified_corrupt_session(&self, _session_id: &SessionId) -> CoreResult<bool> {
            Ok(false)
        }
        fn prune_orphaned_temp_files(&self, _min_age: Duration) -> CoreResult<usize> {
            Ok(0)
        }
    }

    let store = Arc::new(DetachMockStorage::default());
    let old_sid = SessionId::parse("1111aaaa")?;
    let new_sid = SessionId::parse("2222bbbb")?;
    let old_owner = ProcessIdentity::try_new(4001, 40001)?;
    let new_owner = ProcessIdentity::try_new(4002, 40002)?;
    let make_meta = |s: SessionId, ow: ProcessIdentity, port: u16| {
        SessionMetadata::try_new(RawSessionMetadata {
            version: CONFIG_SCHEMA_VERSION,
            scope_unit: format!("dpissoff-det-unit-{s}.scope"),
            session_id: s,
            profile_name: "det-unit".to_owned(),
            dpissoff_pid: ow.pid(),
            dpissoff_start_time_ticks: ow.start_time_ticks(),
            app_pid: ow.pid(),
            app_start_time_ticks: ow.start_time_ticks(),
            listen_v4: Some(std::net::SocketAddrV4::new(
                std::net::Ipv4Addr::LOCALHOST,
                port,
            )),
            listen_v6: None,
            started_at_unix: 1_700_000_000,
        })
    };
    if let Ok(mut g) = store.slots.lock() {
        g.insert(old_sid.clone(), make_meta(old_sid, old_owner, 41001)?);
    }
    let store_bg = Arc::clone(&store);
    let new_meta = make_meta(new_sid.clone(), new_owner, 41002)?;
    let bg = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(40));
        if let Ok(mut g) = store_bg.slots.lock() {
            g.insert(new_sid, new_meta);
        }
    });

    let prof = dpissoff_core::profile::parse_profile_toml(
        r#"
version = 1
name = "det-unit"
exec = "/usr/bin/true"
kind = "generic"
domains = ["example.com"]
strategies = ["split:2"]
ports = [443]
"#,
    )?;
    let res = execute_run_detached_with_exe(
        Path::new("/usr/bin/dpissoff"),
        &prof,
        &ValidatedConfig::default(),
        Arc::clone(&store),
        &LaunchMode::SystemdUserScope {
            systemd_run_path: PathBuf::from("/usr/bin/true"),
        },
        crate::runtime::current_non_root_euid()?,
        false,
        String::new(),
    );
    let _ = bg.join();
    assert_eq!(res.exit_code, ExitCode::Success);
    assert!(res.stdout.contains("session 2222bbbb"));
    assert!(res.stdout.contains("supervisor_pid=4002"));
    assert!(res.stdout.contains("listen=127.0.0.1:41002"));
    assert!(res.stdout.contains("status=detached"));

    Ok(())
}

#[test]
fn parses_all_error_branches_and_formats_human_and_json_outputs() -> Result<(), Box<dyn Error>> {
    // Trailing args / missing / duplicate / unknown across all subcommands.
    let bad_invocations: &[&[&str]] = &[
        &["--help", "extra"],
        &["--version", "extra"],
        &["run"],
        &["run", "demo", "extra"],
        &["run", "demo", "--json", "--json"],
        &["run", "demo", "--detach", "--detach"],
        &["run", "demo", "--bogus"],
        &["stop"],
        &["stop", "demo", "extra"],
        &["stop", "demo", "--json", "--json"],
        &["stop", "demo", "--bogus"],
        &["status", "--json", "--json"],
        &["status", "--bogus"],
        &["doctor", "--json", "--json"],
        &["doctor", "--redact", "--redact"],
        &["doctor", "--bogus"],
        &["profile"],
        &["profile", "unknown"],
        &["profile", "list", "--json", "--json"],
        &["profile", "list", "--bogus"],
        &["profile", "show"],
        &["profile", "show", "demo", "extra"],
        &["profile", "show", "demo", "--json", "--json"],
        &["profile", "show", "demo", "--bogus"],
        &["profile", "rm"],
        &["profile", "rm", "demo", "extra"],
        &["profile", "validate"],
        &["profile", "validate", "a", "b"],
        &["profile", "new"],
        &["profile", "new", "demo"],
        &["profile", "new", "demo", "--exec"],
        &[
            "profile",
            "new",
            "demo",
            "--exec",
            "/usr/bin/true",
            "--kind",
        ],
        &[
            "profile",
            "new",
            "demo",
            "--exec",
            "/usr/bin/true",
            "--port",
        ],
        &[
            "profile",
            "new",
            "demo",
            "--exec",
            "/usr/bin/true",
            "--port",
            "notanumber",
        ],
        &[
            "profile",
            "new",
            "demo",
            "--exec",
            "/usr/bin/true",
            "--domain",
        ],
        &[
            "profile",
            "new",
            "demo",
            "--exec",
            "/usr/bin/true",
            "--strategy",
        ],
        &["profile", "new", "demo", "--exec", "/usr/bin/true", "--arg"],
        &[
            "profile",
            "new",
            "demo",
            "--exec",
            "/usr/bin/true",
            "--lockfile",
        ],
        &[
            "profile",
            "new",
            "demo",
            "--exec",
            "/usr/bin/true",
            "--unknown-flag",
        ],
        &["config"],
        &["config", "unknown"],
        &["config", "validate"],
        &["config", "validate", "a", "b"],
    ];
    for args in bad_invocations {
        assert!(
            parse_args(*args).is_err(),
            "expected parse error for {args:?}"
        );
    }

    // Formatters (human + JSON) across empty, valid, invalid, and mixed outcomes.
    let sid = SessionId::parse("1234abcd")?;
    let run_json = format_run_json(sid.as_str(), "demo", 42, "completed", false, true, true);
    assert!(run_json.contains("\"session_id\": \"1234abcd\""));
    assert!(run_json.contains("\"succeeded\": true"));

    let stop_outcomes = vec![
        (sid.clone(), TerminateOutcome::TerminatedGracefully),
        (
            SessionId::parse("deadbeef")?,
            TerminateOutcome::Unverifiable,
        ),
    ];
    let stop_human = format_stop_human(&stop_outcomes);
    assert!(stop_human.contains("1234abcd"));
    let stop_json = format_stop_json(&stop_outcomes, false);
    assert!(stop_json.contains("\"all_succeeded\": false"));

    assert!(format_status_human(&[]).contains("no active"));
    assert!(format_status_json(&[]).contains("\"sessions\": []"));

    assert!(format_profiles_human(&[]).contains("no profiles"));
    let good_prof = dpissoff_core::profile::parse_profile_toml(
        r#"
version = 1
name = "goodprof"
exec = "/usr/bin/true"
kind = "chromium"
domains = ["example.com"]
strategies = ["tlsrec:sni"]
ports = [443]
"#,
    )?;
    let entries = vec![
        ProfileEntry {
            name: "badprof".to_owned(),
            valid: false,
            kind: None,
            exec: None,
            ports: Vec::new(),
            domains: Vec::new(),
            strategies: Vec::new(),
            error: Some("schema error".to_owned()),
        },
        ProfileEntry {
            name: "goodprof".to_owned(),
            valid: true,
            kind: Some("chromium".to_owned()),
            exec: Some("/usr/bin/true".to_owned()),
            ports: vec![443],
            domains: vec!["example.com".to_owned()],
            strategies: vec!["tlsrec:sni".to_owned()],
            error: None,
        },
    ];
    let prof_human = format_profiles_human(&entries);
    assert!(prof_human.contains("badprof"));
    assert!(prof_human.contains("goodprof"));
    let prof_json = format_profiles_json(&entries);
    assert!(prof_json.contains("\"valid\": false"));
    assert!(prof_json.contains("\"valid\": true"));

    assert!(format_profile_show_human(&good_prof).contains("goodprof"));
    assert!(format_profile_show_json(&good_prof).contains("\"kind\": \"chromium\""));

    Ok(())
}

#[test]
fn covers_status_formatters_all_health_states_and_validate_commands() -> Result<(), Box<dyn Error>>
{
    let sid1 = SessionId::parse("1111aaaa")?;
    let sid2 = SessionId::parse("2222bbbb")?;
    let meta = SessionMetadata::try_new(RawSessionMetadata {
        version: 1,
        session_id: sid1.clone(),
        profile_name: "demo".to_owned(),
        dpissoff_pid: 100,
        dpissoff_start_time_ticks: 10,
        scope_unit: sid1.scope_unit(&ProfileName::parse("demo")?),
        app_pid: 200,
        app_start_time_ticks: 20,
        listen_v4: Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 41000)),
        listen_v6: None,
        started_at_unix: 1_760_000_000,
    })?;

    let snaps = vec![
        SessionSnapshot {
            session_id: sid1.clone(),
            metadata: Some(meta),
            health: SessionHealth::Active,
            pruned: false,
        },
        SessionSnapshot {
            session_id: sid2.clone(),
            metadata: None,
            health: SessionHealth::Stale(StaleReason::CorruptMetadata),
            pruned: false,
        },
    ];
    let human = format_status_human(&snaps);
    assert!(human.contains("1111aaaa profile=demo pid=100 health=active"));
    assert!(human.contains("2222bbbb profile=<corrupt> pid=- health=stale_corrupt_metadata"));
    let json = format_status_json(&snaps);
    assert!(json.contains("\"health\": \"active\""));
    assert!(json.contains("\"profile_name\": null"));
    assert!(json.contains("\"health\": \"stale_corrupt_metadata\""));

    assert_eq!(health_label(SessionHealth::AppExited), "app_exited");
    assert_eq!(
        health_label(SessionHealth::Stale(StaleReason::OwnerExited)),
        "stale_owner_exited"
    );
    assert_eq!(
        health_label(SessionHealth::Stale(StaleReason::OwnerPidReused)),
        "stale_owner_pid_reused"
    );
    assert_eq!(health_label(SessionHealth::Unverifiable), "unverifiable");

    assert_eq!(
        terminate_outcome_label(TerminateOutcome::NotFound),
        "not_found"
    );
    assert_eq!(
        terminate_outcome_label(TerminateOutcome::AlreadyStalePruned(
            StaleReason::OwnerExited
        )),
        "already_stale_pruned"
    );
    assert_eq!(
        terminate_outcome_label(TerminateOutcome::TerminatedForced),
        "terminated_forced"
    );

    // execute_doctor both json and human
    let doc_json = execute_doctor(true, true);
    assert!(doc_json.stdout.contains("\"checks\""));
    let doc_human = execute_doctor(false, false);
    assert!(doc_human.stdout.contains("dpissoff doctor"));

    // execute_config_validate & execute_profile_validate error/warn branches
    let dir = std::env::temp_dir().join(format!("dpissoff-cli-val-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    }
    let missing = dir.join("missing.toml");
    assert_eq!(
        execute_config_validate(&missing).exit_code,
        ExitCode::ConfigError
    );
    assert_eq!(
        execute_profile_validate(&missing).exit_code,
        ExitCode::ConfigError
    );

    let bad_cfg = dir.join("bad_cfg.toml");
    fs::write(&bad_cfg, b"version = 99\n")?;
    assert_eq!(
        execute_config_validate(&bad_cfg).exit_code,
        ExitCode::ConfigError
    );

    let gw_cfg = dir.join("gw_cfg.toml");
    fs::write(&gw_cfg, b"version = 1\n")?;
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&gw_cfg, fs::Permissions::from_mode(0o660))?;
    }
    let cfg_res = execute_config_validate(&gw_cfg);
    assert_eq!(cfg_res.exit_code, ExitCode::Success);
    assert!(!cfg_res.stderr.is_empty());

    let bad_prof = dir.join("bad_prof.toml");
    fs::write(&bad_prof, b"version = 99\n")?;
    assert_eq!(
        execute_profile_validate(&bad_prof).exit_code,
        ExitCode::ConfigError
    );

    let warn_prof = dir.join("warn_prof.toml");
    fs::write(
        &warn_prof,
        b"version = 1\nname = \"warnp\"\nexec = \"/nonexistent/bin\"\nkind = \"generic\"\ndomains = [\"example.com\"]\nstrategies = [\"split:2\"]\nports = [443]\n",
    )?;
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&warn_prof, fs::Permissions::from_mode(0o660))?;
    }
    let prof_res = execute_profile_validate(&warn_prof);
    assert_eq!(prof_res.exit_code, ExitCode::Success);
    assert!(prof_res.stdout.contains("profile 'warnp' valid"));
    assert!(!prof_res.stderr.is_empty());

    // parse_profile_new_args duplicate single-value flags and invalid leading dashes
    assert!(parse_args(["profile", "rm", "-bad"]).is_err());
    assert!(parse_args(["profile", "new", "-bad", "--exec", "/usr/bin/true"]).is_err());
    assert!(
        parse_args([
            "profile",
            "new",
            "dup",
            "--exec",
            "/usr/bin/true",
            "--exec",
            "/usr/bin/false"
        ])
        .is_err()
    );
    assert!(parse_args(["config", "validate", "-bad"]).is_err());

    // execute_stop_with_storage covers matching profile target, corrupt metadata, and missing target
    let store = std::sync::Arc::new(crate::runtime::RuntimeStore::with_paths(
        crate::runtime::RuntimePaths::from_base_dir(dir.clone())?,
    )?);
    let inspector = crate::sys::pidfd::LinuxProcessInspector::from_current_process()?;
    let stop_miss = super::execute_stop_with_storage(
        std::sync::Arc::clone(&store),
        inspector,
        &StopTarget::Session(sid1.clone()),
        true,
    );
    assert_eq!(stop_miss.exit_code, ExitCode::RuntimeError);
    let inspector2 = crate::sys::pidfd::LinuxProcessInspector::from_current_process()?;
    let stop_miss_prof = super::execute_stop_with_storage(
        Arc::clone(&store),
        inspector2,
        &StopTarget::Profile(ProfileName::parse("absent")?),
        false,
    );
    assert_eq!(stop_miss_prof.exit_code, ExitCode::RuntimeError);

    // execute_run_with_stores covers missing profile, success (human & json), and nonzero exit.
    let cfg_home = dir.join("cfg");
    fs::create_dir_all(&cfg_home)?;
    let prof_store = crate::profile_store::ProfileStore::with_base_dir(
        cfg_home,
        crate::runtime::current_non_root_euid()?,
    );
    let cancel = std::sync::atomic::AtomicBool::new(false);
    let owner = crate::sys::pidfd::current_process_identity()?;
    let missing_prof = ProfileName::parse("no-such")?;
    let res_miss = super::execute_run_with_stores(
        &prof_store,
        Arc::clone(&store),
        |app_id, prof, listen| {
            let sid = SessionId::parse("3333cccc")?;
            super::build_controlled_session_metadata(sid, prof, owner, app_id, listen)
        },
        &missing_prof,
        false,
        &cancel,
    );
    assert_eq!(res_miss.exit_code, ExitCode::ConfigError);

    let ok_spec = NewProfileSpec {
        name: ProfileName::parse("ok-run")?,
        exec: "/usr/bin/true".to_owned(),
        args: Vec::new(),
        kind: "generic".to_owned(),
        domains: vec!["example.com".to_owned()],
        strategies: vec!["split:2".to_owned()],
        ports: vec![443],
        lockfile: None,
    };
    let (_, ok_path) = prof_store.create_profile(&ok_spec)?;
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&ok_path, fs::Permissions::from_mode(0o660))?;
    }
    let res_ok_human = super::execute_run_with_stores(
        &prof_store,
        Arc::clone(&store),
        |app_id, prof, listen| {
            let sid = SessionId::parse("4444dddd")?;
            let meta = super::build_controlled_session_metadata(sid, prof, owner, app_id, listen)?;
            let _ = store.create_session(&meta)?;
            Ok(meta)
        },
        &ok_spec.name,
        false,
        &cancel,
    );
    assert_eq!(res_ok_human.exit_code, ExitCode::Success);
    assert!(res_ok_human.stdout.contains("session 4444dddd"));
    assert!(!res_ok_human.stderr.is_empty());

    let fail_spec = NewProfileSpec {
        name: ProfileName::parse("fail-run")?,
        exec: "/usr/bin/false".to_owned(),
        args: Vec::new(),
        kind: "generic".to_owned(),
        domains: vec!["example.com".to_owned()],
        strategies: vec!["split:2".to_owned()],
        ports: vec![443],
        lockfile: None,
    };
    let _ = prof_store.create_profile(&fail_spec)?;
    let res_fail_json = super::execute_run_with_stores(
        &prof_store,
        Arc::clone(&store),
        |app_id, prof, listen| {
            let sid = SessionId::parse("5555eeee")?;
            let meta = super::build_controlled_session_metadata(sid, prof, owner, app_id, listen)?;
            let _ = store.create_session(&meta)?;
            Ok(meta)
        },
        &fail_spec.name,
        true,
        &cancel,
    );
    assert_eq!(res_fail_json.exit_code, ExitCode::RuntimeError);
    assert!(res_fail_json.stdout.contains("\"succeeded\": false"));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
