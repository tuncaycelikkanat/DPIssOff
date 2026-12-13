//! Safe, non-reflecting CLI argument parser and local command dispatcher
//! (`REQ-V2-F01`, `REQ-V2-F10`, `REQ-V2-F11`, `REQ-V2-S05`, `REQ-V2-S07`, `T-V2-4.3`).

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, Stdio};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dpissoff_core::config::{CONFIG_SCHEMA_VERSION, LogLevel, MAX_CONFIG_BYTES, ValidatedConfig};
use dpissoff_core::profile::{MAX_PROFILE_BYTES, ProfileName, ValidatedProfile};
use dpissoff_core::session::{
    ProcessIdentity, RawSessionMetadata, SessionId, SessionMetadata, StaleReason,
};
use dpissoff_core::{APP_NAME, CoreError, CoreResult, ExitCode, SLOGAN, VERSION};

use crate::doctor::run_doctor;
use crate::executor::DirectTcpConnector;
use crate::launcher::{
    LaunchMode, build_launch_spec, check_single_instance, is_cgroup_v2_available,
    is_scope_populated, is_valid_scope_unit, resolve_systemd_run_path, stop_systemd_scope,
};
use crate::log::{OperationalEvent, PrivacyLogger, json_quoted_string};
use crate::profile_store::{
    NewProfileSpec, ProfileEntry, ProfileStore, format_strategy, read_verified_toml_file,
};
use crate::resolver::SystemDnsBackend;
use crate::runner::{RunRuntimeDeps, load_optional_config, run_profile_session};
use crate::runtime::{RuntimeStore, SessionStorage, current_non_root_euid, generate_session_id};
use crate::session::{
    ControlledProcessSession, SessionHealth, SessionManager, SessionSnapshot, TerminateOutcome,
};
use crate::sys::pidfd::{
    ChildExitOutcome, LinuxProcessInspector, ProcessInspector, current_process_identity,
};
use crate::sys::sock_diag::{LinuxPeerUidProvider, LocalPeerAuthorizer};

/// Target selector accepted by `dpissoff stop <session-id|profile> [--json]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopTarget {
    /// Exact 8-hex session ID.
    Session(SessionId),
    /// Configured profile name (stops all matching active/stale sessions).
    Profile(ProfileName),
}

/// Parsed CLI command routed after strict `OsStr` UTF-8 and control-char validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Print CLI usage and implementation status.
    Help,
    /// Print binary name and workspace version.
    Version,
    /// Inspect runtime session records read-only (`status [--json]`).
    Status {
        /// Render machine-readable JSON output.
        json: bool,
    },
    /// Run read-only host environment diagnostics (`doctor [--json] [--redact]`).
    Doctor {
        /// Render machine-readable JSON output.
        json: bool,
        /// Redact runtime filesystem paths and UIDs.
        redact: bool,
    },
    /// List locally configured profiles (`profile list [--json]`).
    ProfileList {
        /// Render machine-readable JSON output.
        json: bool,
    },
    /// Show and validate a stored profile (`profile show <name> [--json]`).
    ProfileShow {
        /// Validated profile name.
        name: ProfileName,
        /// Render machine-readable JSON output.
        json: bool,
    },
    /// Create a new local profile atomically (`profile new <name> --exec <path> ...`).
    ProfileNew(NewProfileSpec),
    /// Remove an existing local profile (`profile rm <name>`).
    ProfileRm {
        /// Validated profile name.
        name: ProfileName,
    },
    /// Validate a TOML profile file or stored profile name offline (`profile validate <path|name>`).
    ProfileValidate {
        /// Profile file path or name supplied by caller.
        path: PathBuf,
    },
    /// Validate a TOML configuration file offline (`config validate <path>`).
    ConfigValidate {
        /// Configuration file path supplied by caller.
        path: PathBuf,
    },
    /// Launch and supervise a profile session with local SOCKS5 proxy (`run <profile> [--detach] [--json]`).
    Run {
        /// Validated profile name.
        profile: ProfileName,
        /// Render machine-readable JSON summary on exit.
        json: bool,
        /// Detach supervisor into the background after verifying startup.
        detach: bool,
    },
    /// Stop active controlled session(s) matching a session ID or profile name (`stop <target> [--json]`).
    Stop {
        /// Session ID (8 hex chars) or profile name.
        target: StopTarget,
        /// Render machine-readable JSON summary.
        json: bool,
    },
}

/// Structured command execution output with deterministic [`ExitCode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandExecution {
    /// Deterministic MVP exit code (`0`..=`6`).
    pub exit_code: ExitCode,
    /// Standard output lines/document (empty on failures).
    pub stdout: String,
    /// Non-fatal privacy-safe warnings/errors intended for `stderr`.
    pub stderr: String,
}

/// Parses OS-native CLI arguments after the program name (`argv[1..]`) without
/// lossy UTF-8 conversion or unsafe reflection of untrusted bytes.
pub fn parse_args<I, S>(args: I) -> CoreResult<Command>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let raw_args: Vec<String> = args
        .into_iter()
        .map(|s| {
            let os = s.as_ref();
            let text = os.to_str().ok_or_else(|| {
                CoreError::InvalidArgument(
                    "non-UTF-8 argument is not supported (try '--help')".to_owned(),
                )
            })?;
            if text.bytes().any(|b| b == 0) || text.chars().any(char::is_control) {
                return Err(CoreError::InvalidArgument(
                    "argument contains forbidden control characters (try '--help')".to_owned(),
                ));
            }
            Ok(text.to_owned())
        })
        .collect::<CoreResult<Vec<String>>>()?;
    let raw_refs: Vec<&str> = raw_args.iter().map(String::as_str).collect();

    let Some((&first, rest)) = raw_refs.split_first() else {
        return Err(CoreError::InvalidArgument(
            "no arguments provided (try '--help')".to_owned(),
        ));
    };

    match first {
        "-h" | "--help" => {
            if !rest.is_empty() {
                return Err(CoreError::InvalidArgument(
                    "unexpected trailing arguments after '--help'".to_owned(),
                ));
            }
            Ok(Command::Help)
        }
        "-V" | "--version" => {
            if !rest.is_empty() {
                return Err(CoreError::InvalidArgument(
                    "unexpected trailing arguments after '--version'".to_owned(),
                ));
            }
            Ok(Command::Version)
        }
        "status" => parse_status_args(rest),
        "doctor" => parse_doctor_args(rest),
        "profile" => parse_profile_args(rest),
        "config" => parse_config_args(rest),
        "run" => parse_run_args(rest),
        "stop" => parse_stop_args(rest),
        _ => Err(CoreError::InvalidArgument(
            "unrecognized option or command (try '--help')".to_owned(),
        )),
    }
}

fn parse_run_args(rest: &[&str]) -> CoreResult<Command> {
    let mut profile_raw: Option<&str> = None;
    let mut json = false;
    let mut detach = false;
    for &arg in rest {
        if arg == "--json" {
            if json {
                return Err(CoreError::InvalidArgument(
                    "duplicate '--json' option".to_owned(),
                ));
            }
            json = true;
        } else if arg == "--detach" {
            if detach {
                return Err(CoreError::InvalidArgument(
                    "duplicate '--detach' option".to_owned(),
                ));
            }
            detach = true;
        } else if arg.starts_with('-') {
            return Err(CoreError::InvalidArgument(
                "unrecognized option for 'run'".to_owned(),
            ));
        } else if profile_raw.is_none() {
            profile_raw = Some(arg);
        } else {
            return Err(CoreError::InvalidArgument(
                "usage: dpissoff run <profile> [--detach] [--json]".to_owned(),
            ));
        }
    }
    let Some(name) = profile_raw else {
        return Err(CoreError::InvalidArgument(
            "usage: dpissoff run <profile> [--detach] [--json]".to_owned(),
        ));
    };
    Ok(Command::Run {
        profile: ProfileName::parse(name)?,
        json,
        detach,
    })
}

fn parse_stop_args(rest: &[&str]) -> CoreResult<Command> {
    let mut target_raw: Option<&str> = None;
    let mut json = false;
    for &arg in rest {
        if arg == "--json" {
            if json {
                return Err(CoreError::InvalidArgument(
                    "duplicate '--json' option".to_owned(),
                ));
            }
            json = true;
        } else if arg.starts_with('-') {
            return Err(CoreError::InvalidArgument(
                "unrecognized option for 'stop'".to_owned(),
            ));
        } else if target_raw.is_none() {
            target_raw = Some(arg);
        } else {
            return Err(CoreError::InvalidArgument(
                "usage: dpissoff stop <session-id|profile> [--json]".to_owned(),
            ));
        }
    }
    let Some(raw) = target_raw else {
        return Err(CoreError::InvalidArgument(
            "usage: dpissoff stop <session-id|profile> [--json]".to_owned(),
        ));
    };
    let target = if let Ok(sid) = SessionId::parse(raw) {
        StopTarget::Session(sid)
    } else {
        StopTarget::Profile(ProfileName::parse(raw)?)
    };
    Ok(Command::Stop { target, json })
}

fn parse_status_args(rest: &[&str]) -> CoreResult<Command> {
    let mut json = false;
    for &flag in rest {
        match flag {
            "--json" if !json => json = true,
            "--json" => {
                return Err(CoreError::InvalidArgument(
                    "duplicate '--json' flag for 'status'".to_owned(),
                ));
            }
            _ => {
                return Err(CoreError::InvalidArgument(
                    "unrecognized option for 'status' (try '--help')".to_owned(),
                ));
            }
        }
    }
    Ok(Command::Status { json })
}

fn parse_doctor_args(rest: &[&str]) -> CoreResult<Command> {
    let mut json = false;
    let mut redact = false;
    for &flag in rest {
        match flag {
            "--json" if !json => json = true,
            "--redact" if !redact => redact = true,
            "--json" | "--redact" => {
                return Err(CoreError::InvalidArgument(
                    "duplicate option for 'doctor' (try '--help')".to_owned(),
                ));
            }
            _ => {
                return Err(CoreError::InvalidArgument(
                    "unrecognized option for 'doctor' (try '--help')".to_owned(),
                ));
            }
        }
    }
    Ok(Command::Doctor { json, redact })
}

fn parse_profile_args(rest: &[&str]) -> CoreResult<Command> {
    let Some((&action, tail)) = rest.split_first() else {
        return Err(CoreError::InvalidArgument(
            "usage: dpissoff profile <list|show|new|validate|rm> ...".to_owned(),
        ));
    };
    match action {
        "list" => parse_profile_list_args(tail),
        "show" => parse_profile_show_args(tail),
        "new" => parse_profile_new_args(tail),
        "rm" => parse_profile_rm_args(tail),
        "validate" => {
            let [raw_path] = tail else {
                return Err(CoreError::InvalidArgument(
                    "usage: dpissoff profile validate <path|name>".to_owned(),
                ));
            };
            if raw_path.starts_with('-') {
                return Err(CoreError::InvalidArgument(
                    "profile path must not start with '-'".to_owned(),
                ));
            }
            Ok(Command::ProfileValidate {
                path: PathBuf::from(raw_path),
            })
        }
        _ => Err(CoreError::InvalidArgument(
            "unrecognized 'profile' subcommand (try '--help')".to_owned(),
        )),
    }
}

fn parse_profile_list_args(tail: &[&str]) -> CoreResult<Command> {
    let mut json = false;
    for &flag in tail {
        match flag {
            "--json" if !json => json = true,
            "--json" => {
                return Err(CoreError::InvalidArgument(
                    "duplicate '--json' flag for 'profile list'".to_owned(),
                ));
            }
            _ => {
                return Err(CoreError::InvalidArgument(
                    "unrecognized option for 'profile list'".to_owned(),
                ));
            }
        }
    }
    Ok(Command::ProfileList { json })
}

fn parse_profile_show_args(tail: &[&str]) -> CoreResult<Command> {
    let mut json = false;
    let mut raw_name: Option<&str> = None;
    for &arg in tail {
        if arg == "--json" {
            if json {
                return Err(CoreError::InvalidArgument(
                    "duplicate '--json' flag for 'profile show'".to_owned(),
                ));
            }
            json = true;
        } else if arg.starts_with('-') {
            return Err(CoreError::InvalidArgument(
                "unrecognized option for 'profile show'".to_owned(),
            ));
        } else if raw_name.is_none() {
            raw_name = Some(arg);
        } else {
            return Err(CoreError::InvalidArgument(
                "usage: dpissoff profile show <name> [--json]".to_owned(),
            ));
        }
    }
    let Some(name_str) = raw_name else {
        return Err(CoreError::InvalidArgument(
            "usage: dpissoff profile show <name> [--json]".to_owned(),
        ));
    };
    Ok(Command::ProfileShow {
        name: ProfileName::parse(name_str)?,
        json,
    })
}

fn parse_profile_rm_args(tail: &[&str]) -> CoreResult<Command> {
    let [raw_name] = tail else {
        return Err(CoreError::InvalidArgument(
            "usage: dpissoff profile rm <name>".to_owned(),
        ));
    };
    if raw_name.starts_with('-') {
        return Err(CoreError::InvalidArgument(
            "profile name must not start with '-'".to_owned(),
        ));
    }
    Ok(Command::ProfileRm {
        name: ProfileName::parse(raw_name)?,
    })
}

fn parse_profile_new_args(tail: &[&str]) -> CoreResult<Command> {
    let Some((&raw_name, opts)) = tail.split_first() else {
        return Err(CoreError::InvalidArgument(
            "usage: dpissoff profile new <name> --exec <path> [--kind generic|chromium] [--port <port>] [--domain <pattern>] [--strategy <spec>] [--arg <arg>] [--lockfile <hint>]"
                .to_owned(),
        ));
    };
    if raw_name.starts_with('-') {
        return Err(CoreError::InvalidArgument(
            "profile name must precede options".to_owned(),
        ));
    }
    let name = ProfileName::parse(raw_name)?;

    let mut exec: Option<String> = None;
    let mut kind: Option<String> = None;
    let mut ports: Vec<u16> = Vec::new();
    let mut domains: Vec<String> = Vec::new();
    let mut strategies: Vec<String> = Vec::new();
    let mut args: Vec<String> = Vec::new();
    let mut lockfile: Option<String> = None;

    let mut idx = 0_usize;
    while idx < opts.len() {
        let flag = opts[idx];
        let val = opts.get(idx + 1).copied().ok_or_else(|| {
            CoreError::InvalidArgument("missing value for 'profile new' option".to_owned())
        })?;
        match flag {
            "--exec" if exec.is_none() => exec = Some(val.to_owned()),
            "--kind" if kind.is_none() => kind = Some(val.to_owned()),
            "--port" => {
                let port: u16 = val.parse().map_err(|_| {
                    CoreError::InvalidProfile("port must be an integer within 1..=65535".to_owned())
                })?;
                ports.push(port);
            }
            "--domain" => domains.push(val.to_owned()),
            "--strategy" => strategies.push(val.to_owned()),
            "--arg" => args.push(val.to_owned()),
            "--lockfile" if lockfile.is_none() => lockfile = Some(val.to_owned()),
            "--exec" | "--kind" | "--lockfile" => {
                return Err(CoreError::InvalidArgument(
                    "duplicate single-value option for 'profile new'".to_owned(),
                ));
            }
            _ => {
                return Err(CoreError::InvalidArgument(
                    "unrecognized option for 'profile new' (try '--help')".to_owned(),
                ));
            }
        }
        idx += 2;
    }

    let Some(exec_path) = exec else {
        return Err(CoreError::InvalidArgument(
            "usage: dpissoff profile new <name> --exec <abs-path> ...".to_owned(),
        ));
    };

    if ports.is_empty() {
        ports.push(443);
    }
    if strategies.is_empty() {
        strategies.push("tlsrec:sni".to_owned());
    }

    Ok(Command::ProfileNew(NewProfileSpec {
        name,
        exec: exec_path,
        args,
        kind: kind.unwrap_or_else(|| "generic".to_owned()),
        domains,
        strategies,
        ports,
        lockfile,
    }))
}

fn parse_config_args(rest: &[&str]) -> CoreResult<Command> {
    let Some((&action, tail)) = rest.split_first() else {
        return Err(CoreError::InvalidArgument(
            "usage: dpissoff config validate <path>".to_owned(),
        ));
    };
    match action {
        "validate" => {
            let [raw_path] = tail else {
                return Err(CoreError::InvalidArgument(
                    "usage: dpissoff config validate <path>".to_owned(),
                ));
            };
            if raw_path.starts_with('-') {
                return Err(CoreError::InvalidArgument(
                    "config path must not start with '-'".to_owned(),
                ));
            }
            Ok(Command::ConfigValidate {
                path: PathBuf::from(raw_path),
            })
        }
        _ => Err(CoreError::InvalidArgument(
            "unrecognized 'config' subcommand (try '--help')".to_owned(),
        )),
    }
}

/// Executes a validated [`Command`] and returns deterministic output and [`ExitCode`].
#[must_use]
pub fn execute_command(cmd: Command) -> CommandExecution {
    let never_cancel = AtomicBool::new(false);
    execute_command_with_cancel(cmd, &never_cancel)
}

/// Executes a validated [`Command`] while observing an external cancellation flag.
#[must_use]
pub fn execute_command_with_cancel(cmd: Command, cancel: &AtomicBool) -> CommandExecution {
    match cmd {
        Command::Help => CommandExecution {
            exit_code: ExitCode::Success,
            stdout: format!("{}\n", help_text()),
            stderr: String::new(),
        },
        Command::Version => CommandExecution {
            exit_code: ExitCode::Success,
            stdout: format!("{}\n", version_text()),
            stderr: String::new(),
        },
        Command::Status { json } => execute_status(json),
        Command::Doctor { json, redact } => execute_doctor(json, redact),
        Command::ProfileList { json } => execute_profile_list(json),
        Command::ProfileShow { name, json } => execute_profile_show(&name, json),
        Command::ProfileNew(spec) => execute_profile_new(&spec),
        Command::ProfileRm { name } => execute_profile_rm(&name),
        Command::ProfileValidate { path } => execute_profile_validate(&path),
        Command::ConfigValidate { path } => execute_config_validate(&path),
        Command::Run {
            profile,
            json,
            detach,
        } => execute_run(&profile, json, detach, cancel),
        Command::Stop { target, json } => execute_stop(&target, json),
    }
}

fn err_exec(err: &CoreError) -> CommandExecution {
    err_exec_with_stderr(String::new(), err)
}

fn err_exec_with_stderr(mut stderr: String, err: &CoreError) -> CommandExecution {
    let _ = writeln!(stderr, "error: {err}");
    CommandExecution {
        exit_code: err.exit_code(),
        stdout: String::new(),
        stderr,
    }
}

fn execute_status(json: bool) -> CommandExecution {
    let store = match RuntimeStore::from_env() {
        Ok(s) => s,
        Err(err) => return err_exec(&err),
    };

    let layout_exists = match store.verify_existing_layout_readonly() {
        Ok(exists) => exists,
        Err(err) => return err_exec(&err),
    };

    let sessions = if layout_exists {
        let inspector = match LinuxProcessInspector::from_current_process() {
            Ok(insp) => insp,
            Err(err) => return err_exec(&err),
        };
        let manager = SessionManager::new(Arc::new(store), inspector);
        match manager.reconcile_sessions(false, Duration::ZERO) {
            Ok(report) => report.sessions,
            Err(err) => return err_exec(&err),
        }
    } else {
        Vec::new()
    };

    let stdout = if json {
        format!("{}\n", format_status_json(&sessions))
    } else {
        format!("{}\n", format_status_human(&sessions))
    };

    CommandExecution {
        exit_code: ExitCode::Success,
        stdout,
        stderr: String::new(),
    }
}

fn execute_doctor(json: bool, redact: bool) -> CommandExecution {
    let report = run_doctor(redact);
    let exit_code = if report.all_required_passed {
        ExitCode::Success
    } else {
        ExitCode::EnvironmentUnavailable
    };
    let body = if json {
        report.to_json_pretty()
    } else {
        report.to_human_text()
    };
    CommandExecution {
        exit_code,
        stdout: format!("{body}\n"),
        stderr: String::new(),
    }
}

fn execute_profile_list(json: bool) -> CommandExecution {
    let store = match ProfileStore::from_env() {
        Ok(s) => s,
        Err(err) => return err_exec(&err),
    };
    let entries = match store.list_profiles() {
        Ok(list) => list,
        Err(err) => return err_exec(&err),
    };
    let stdout = if json {
        format!("{}\n", format_profiles_json(&entries))
    } else {
        format!("{}\n", format_profiles_human(&entries))
    };
    CommandExecution {
        exit_code: ExitCode::Success,
        stdout,
        stderr: String::new(),
    }
}

fn execute_profile_show(name: &ProfileName, json: bool) -> CommandExecution {
    let store = match ProfileStore::from_env() {
        Ok(s) => s,
        Err(err) => return err_exec(&err),
    };
    let (profile, write_warn) = match store.show_profile(name) {
        Ok(ok) => ok,
        Err(err) => return err_exec(&err),
    };

    let logger = PrivacyLogger::new(LogLevel::Info, false);
    let mut stderr = String::new();
    if write_warn {
        if let Some(msg) = logger.format_operational(
            LogLevel::Warn,
            "profile",
            OperationalEvent::PermissionWarning { target: "profile" },
        ) {
            let _ = writeln!(stderr, "{msg}");
        }
    }

    let stdout = if json {
        format!("{}\n", format_profile_show_json(&profile))
    } else {
        format!("{}\n", format_profile_show_human(&profile))
    };
    CommandExecution {
        exit_code: ExitCode::Success,
        stdout,
        stderr,
    }
}

fn execute_profile_new(spec: &NewProfileSpec) -> CommandExecution {
    let store = match ProfileStore::from_env() {
        Ok(s) => s,
        Err(err) => return err_exec(&err),
    };
    let (profile, _) = match store.create_profile(spec) {
        Ok(created) => created,
        Err(err) => return err_exec(&err),
    };

    let logger = PrivacyLogger::new(LogLevel::Info, false);
    let mut stderr = String::new();
    if !Path::new(profile.exec().as_str()).exists() {
        if let Some(warn) = logger.format_operational(
            LogLevel::Warn,
            "profile",
            OperationalEvent::ExecutableMissing,
        ) {
            let _ = writeln!(stderr, "{warn}");
        }
    }

    let stdout = format!(
        "profile '{}' created (kind={}, ports={}, domains={}, strategies={})\n",
        profile.name().as_str(),
        profile.kind().as_str(),
        profile.ports().len(),
        profile.domains().len(),
        profile.strategies().len()
    );
    CommandExecution {
        exit_code: ExitCode::Success,
        stdout,
        stderr,
    }
}

fn execute_profile_rm(name: &ProfileName) -> CommandExecution {
    let store = match ProfileStore::from_env() {
        Ok(s) => s,
        Err(err) => return err_exec(&err),
    };
    if let Err(err) = store.remove_profile(name) {
        return err_exec(&err);
    }
    CommandExecution {
        exit_code: ExitCode::Success,
        stdout: format!("profile '{}' removed\n", name.as_str()),
        stderr: String::new(),
    }
}

fn execute_config_validate(path: &Path) -> CommandExecution {
    let uid = match current_non_root_euid() {
        Ok(uid) => uid,
        Err(err) => return err_exec(&err),
    };
    let (content, write_warn) =
        match read_verified_toml_file(path, MAX_CONFIG_BYTES, uid, true, "config") {
            Ok(ok) => ok,
            Err(err) => {
                return CommandExecution {
                    exit_code: ExitCode::ConfigError,
                    stdout: String::new(),
                    stderr: format!("error: {err}\n"),
                };
            }
        };

    let logger = PrivacyLogger::new(LogLevel::Info, false);
    let mut stderr = String::new();
    if write_warn {
        if let Some(warn) = logger.format_operational(
            LogLevel::Warn,
            "config",
            OperationalEvent::PermissionWarning { target: "config" },
        ) {
            let _ = writeln!(stderr, "{warn}");
        }
    }

    match ValidatedConfig::from_toml_str(&content) {
        Ok(cfg) => {
            let stdout = format!(
                "config valid (version={}, bind_v4={}, enable_ipv6={}, max_connections={})\n",
                cfg.version(),
                cfg.bind_v4(),
                cfg.enable_ipv6(),
                cfg.resource_budget().max_connections()
            );
            CommandExecution {
                exit_code: ExitCode::Success,
                stdout,
                stderr,
            }
        }
        Err(err) => {
            let _ = writeln!(stderr, "error: {err}");
            CommandExecution {
                exit_code: ExitCode::ConfigError,
                stdout: String::new(),
                stderr,
            }
        }
    }
}

fn execute_profile_validate(path: &Path) -> CommandExecution {
    let logger = PrivacyLogger::new(LogLevel::Info, false);
    let mut stderr = String::new();

    let looks_like_store_name = path.components().count() == 1
        && path
            .to_str()
            .is_some_and(|s| !s.ends_with(".toml") && ProfileName::parse(s).is_ok())
        && fs::symlink_metadata(path).is_err();

    let (profile, write_warn) = if looks_like_store_name {
        let Some(name_str) = path.to_str() else {
            return CommandExecution {
                exit_code: ExitCode::ConfigError,
                stdout: String::new(),
                stderr: "error: profile name must be valid UTF-8\n".to_owned(),
            };
        };
        let name = match ProfileName::parse(name_str) {
            Ok(n) => n,
            Err(err) => return err_exec(&err),
        };
        let store = match ProfileStore::from_env() {
            Ok(s) => s,
            Err(err) => return err_exec(&err),
        };
        match store.show_profile(&name) {
            Ok(ok) => ok,
            Err(err) => return err_exec(&err),
        }
    } else {
        let uid = match current_non_root_euid() {
            Ok(uid) => uid,
            Err(err) => return err_exec(&err),
        };
        let (content, warn) =
            match read_verified_toml_file(path, MAX_PROFILE_BYTES, uid, true, "profile") {
                Ok(ok) => ok,
                Err(err) => {
                    return CommandExecution {
                        exit_code: ExitCode::ConfigError,
                        stdout: String::new(),
                        stderr: format!("error: {err}\n"),
                    };
                }
            };
        match ValidatedProfile::from_toml_str(&content) {
            Ok(p) => (p, warn),
            Err(err) => {
                let _ = writeln!(stderr, "error: {err}");
                return CommandExecution {
                    exit_code: ExitCode::ConfigError,
                    stdout: String::new(),
                    stderr,
                };
            }
        }
    };

    if write_warn {
        if let Some(warn) = logger.format_operational(
            LogLevel::Warn,
            "profile",
            OperationalEvent::PermissionWarning { target: "profile" },
        ) {
            let _ = writeln!(stderr, "{warn}");
        }
    }
    if !Path::new(profile.exec().as_str()).exists() {
        if let Some(warn) = logger.format_operational(
            LogLevel::Warn,
            "profile",
            OperationalEvent::ExecutableMissing,
        ) {
            let _ = writeln!(stderr, "{warn}");
        }
    }

    let stdout = format!(
        "profile '{}' valid (kind={}, ports={}, domains={}, strategies={})\n",
        profile.name().as_str(),
        profile.kind().as_str(),
        profile.ports().len(),
        profile.domains().len(),
        profile.strategies().len()
    );
    CommandExecution {
        exit_code: ExitCode::Success,
        stdout,
        stderr,
    }
}

/// Builds validated [`SessionMetadata`] for a controlled local process session.
pub fn build_controlled_session_metadata(
    session_id: SessionId,
    profile: &ValidatedProfile,
    owner: ProcessIdentity,
    app: ProcessIdentity,
    listen_v4: SocketAddrV4,
) -> CoreResult<SessionMetadata> {
    let started_at_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    SessionMetadata::try_new(RawSessionMetadata {
        version: CONFIG_SCHEMA_VERSION,
        scope_unit: session_id.scope_unit(profile.name()),
        session_id,
        profile_name: profile.name().as_str().to_owned(),
        dpissoff_pid: owner.pid(),
        dpissoff_start_time_ticks: owner.start_time_ticks(),
        app_pid: app.pid(),
        app_start_time_ticks: app.start_time_ticks(),
        listen_v4: Some(listen_v4),
        listen_v6: None,
        started_at_unix,
    })
}

fn reserve_ephemeral_loopback_v4() -> CoreResult<SocketAddrV4> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|_| {
        CoreError::RuntimeDirectory(
            "failed to reserve ephemeral loopback address for session metadata".to_owned(),
        )
    })?;
    let local = listener.local_addr().map_err(|_| {
        CoreError::RuntimeDirectory("failed to inspect reserved loopback address".to_owned())
    })?;
    match local {
        std::net::SocketAddr::V4(v4) if v4.port() != 0 => Ok(v4),
        _ => Err(CoreError::RuntimeDirectory(
            "reserved loopback address was not valid IPv4".to_owned(),
        )),
    }
}

fn resolve_systemd_launch_mode() -> CoreResult<LaunchMode> {
    let systemd_run_path = resolve_systemd_run_path()?;
    if !is_cgroup_v2_available() {
        return Err(CoreError::RuntimeDirectory(
            "cgroup v2 is required for systemd --user scope supervision".to_owned(),
        ));
    }
    Ok(LaunchMode::SystemdUserScope { systemd_run_path })
}

fn execute_run(
    profile: &ProfileName,
    json: bool,
    detach: bool,
    cancel: &AtomicBool,
) -> CommandExecution {
    let uid = match current_non_root_euid() {
        Ok(uid) => uid,
        Err(err) => return err_exec(&err),
    };
    let profile_store = match ProfileStore::from_env() {
        Ok(s) => s,
        Err(err) => return err_exec(&err),
    };
    let (validated, write_warn) = match profile_store.show_profile(profile) {
        Ok(ok) => ok,
        Err(err) => return err_exec(&err),
    };
    let (config, cfg_warn) = match load_optional_config(&profile_store.config_path(), uid) {
        Ok(ok) => ok,
        Err(err) => return err_exec(&err),
    };
    let runtime_store = match RuntimeStore::from_env() {
        Ok(s) => Arc::new(s),
        Err(err) => return err_exec(&err),
    };
    let launch_mode = match resolve_systemd_launch_mode() {
        Ok(mode) => mode,
        Err(err) => return err_exec(&err),
    };

    let logger = PrivacyLogger::new(config.log_level(), false);
    let mut stderr = String::new();
    if write_warn {
        if let Some(warn) = logger.format_operational(
            LogLevel::Warn,
            "profile",
            OperationalEvent::PermissionWarning { target: "profile" },
        ) {
            let _ = writeln!(stderr, "{warn}");
        }
    }
    if cfg_warn {
        if let Some(warn) = logger.format_operational(
            LogLevel::Warn,
            "config",
            OperationalEvent::PermissionWarning { target: "config" },
        ) {
            let _ = writeln!(stderr, "{warn}");
        }
    }

    if detach {
        let exe = match std::env::current_exe() {
            Ok(path) => path,
            Err(_) => {
                return err_exec_with_stderr(
                    stderr,
                    &CoreError::RuntimeDirectory(
                        "failed to resolve current dpissoff executable path for --detach"
                            .to_owned(),
                    ),
                );
            }
        };
        return execute_run_detached_with_exe(
            &exe,
            &validated,
            &config,
            runtime_store,
            &launch_mode,
            uid,
            json,
            stderr,
        );
    }

    let owner_id = match current_process_identity() {
        Ok(id) => id,
        Err(err) => return err_exec_with_stderr(stderr, &err),
    };
    let session_id = match generate_session_id() {
        Ok(sid) => sid,
        Err(err) => return err_exec_with_stderr(stderr, &err),
    };
    let authorizer = match LocalPeerAuthorizer::from_current_process(LinuxPeerUidProvider) {
        Ok(auth) => auth,
        Err(err) => {
            return err_exec_with_stderr(stderr, &CoreError::RuntimeDirectory(err.to_string()));
        }
    };

    let persist_store = Arc::clone(&runtime_store);
    let sid_for_persist = session_id.clone();
    let validated_for_persist = validated.clone();
    let report = match run_profile_session(
        runtime_store,
        &validated,
        &config,
        session_id,
        RunRuntimeDeps {
            authorizer,
            dns_backend: Arc::new(SystemDnsBackend),
            connector: Arc::new(DirectTcpConnector),
            launch_mode,
            expected_uid: uid,
        },
        move |app_id, listen_v4| {
            let meta = build_controlled_session_metadata(
                sid_for_persist,
                &validated_for_persist,
                owner_id,
                app_id,
                listen_v4,
            )?;
            let _ = persist_store.create_session(&meta)?;
            Ok(meta)
        },
        cancel,
    ) {
        Ok(rep) => rep,
        Err(err) => {
            let _ = writeln!(stderr, "error: {err}");
            return CommandExecution {
                exit_code: err.exit_code(),
                stdout: String::new(),
                stderr,
            };
        }
    };

    let succeeded = report.exit.is_success() && !report.cancelled && report.metadata_removed;
    let exit_code = if succeeded {
        ExitCode::Success
    } else {
        ExitCode::RuntimeError
    };
    let exit_label = match report.exit {
        ChildExitOutcome::Exited(code) => format!("exited({code})"),
        ChildExitOutcome::Signaled(sig) => format!("signaled({sig})"),
        ChildExitOutcome::Unknown => "unknown".to_owned(),
    };

    if json {
        let json_body = format_run_json(
            report.session_id.as_str(),
            &report.profile_name,
            report.app_pid,
            &exit_label,
            report.cancelled,
            report.metadata_removed,
            succeeded,
        );
        return CommandExecution {
            exit_code,
            stdout: format!("{json_body}\n"),
            stderr,
        };
    }

    if succeeded {
        let stdout = format!(
            "session {} profile={} scope={} listen={} app_pid={} exit={} metadata_removed={}\n",
            report.session_id,
            report.profile_name,
            report.scope_unit,
            report.listen_v4,
            report.app_pid,
            exit_label,
            report.metadata_removed
        );
        CommandExecution {
            exit_code,
            stdout,
            stderr,
        }
    } else {
        let _ = writeln!(
            stderr,
            "error: session {} ended unsuccessfully ({exit_label}, cancelled={})",
            report.session_id, report.cancelled
        );
        CommandExecution {
            exit_code,
            stdout: String::new(),
            stderr,
        }
    }
}

const DETACHED_ENV_KEYS: [&str; 6] = [
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XDG_RUNTIME_DIR",
    "XDG_CONFIG_HOME",
    "XDG_SESSION_TYPE",
    "DBUS_SESSION_BUS_ADDRESS",
];

fn collect_detached_env_pairs() -> Vec<(&'static str, String)> {
    let mut pairs = Vec::with_capacity(DETACHED_ENV_KEYS.len());
    for key in DETACHED_ENV_KEYS {
        if let Ok(val) = std::env::var(key) {
            if !val.is_empty() && !val.bytes().any(|b| b == 0 || b.is_ascii_control()) {
                pairs.push((key, val));
            }
        }
    }
    pairs
}

fn build_detached_supervisor_args(
    exe: &Path,
    profile_name: &str,
    probe_sid: &SessionId,
    launch_mode: &LaunchMode,
    forwarded_env: &[(&str, &str)],
) -> CoreResult<(PathBuf, Vec<String>, bool)> {
    match launch_mode {
        LaunchMode::Direct => Ok((
            exe.to_path_buf(),
            vec!["run".to_owned(), profile_name.to_owned()],
            false,
        )),
        LaunchMode::SystemdUserScope { systemd_run_path } => {
            if !systemd_run_path.is_absolute() {
                return Err(CoreError::InvalidArgument(
                    "systemd-run path must be absolute".to_owned(),
                ));
            }
            let exe_str = exe.to_str().ok_or_else(|| {
                CoreError::InvalidArgument(
                    "dpissoff executable path is not valid UTF-8 for detached unit launch"
                        .to_owned(),
                )
            })?;
            let mut args = Vec::with_capacity(9 + forwarded_env.len());
            args.push("--user".to_owned());
            args.push("--collect".to_owned());
            args.push("--quiet".to_owned());
            args.push("--slice=app.slice".to_owned());
            args.push(format!(
                "--unit=dpissoff-sup-{profile_name}-{probe_sid}.service"
            ));
            for &(key, val) in forwarded_env {
                if DETACHED_ENV_KEYS.contains(&key)
                    && !val.is_empty()
                    && !val.bytes().any(|b| b == 0 || b.is_ascii_control())
                {
                    args.push(format!("--setenv={key}={val}"));
                }
            }
            args.push("--".to_owned());
            args.push(exe_str.to_owned());
            args.push("run".to_owned());
            args.push(profile_name.to_owned());
            Ok((systemd_run_path.clone(), args, true))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_run_detached_with_exe<S: SessionStorage>(
    exe: &Path,
    validated: &ValidatedProfile,
    config: &ValidatedConfig,
    runtime_store: Arc<S>,
    launch_mode: &LaunchMode,
    uid: u32,
    json: bool,
    mut stderr: String,
) -> CommandExecution {
    if let Err(err) = check_single_instance(validated, uid) {
        return err_exec_with_stderr(stderr, &err);
    }
    let probe_sid = match generate_session_id() {
        Ok(sid) => sid,
        Err(err) => return err_exec_with_stderr(stderr, &err),
    };
    let probe_addr = SocketAddr::V4(SocketAddrV4::new(config.bind_v4(), 1));
    if let Err(err) = build_launch_spec(validated, probe_sid.clone(), probe_addr, launch_mode) {
        return err_exec_with_stderr(stderr, &err);
    }

    let env_owned = collect_detached_env_pairs();
    let env_refs: Vec<(&str, &str)> = env_owned.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let (program, args, uses_systemd_unit) = match build_detached_supervisor_args(
        exe,
        validated.name().as_str(),
        &probe_sid,
        launch_mode,
        &env_refs,
    ) {
        Ok(spec) => spec,
        Err(err) => return err_exec_with_stderr(stderr, &err),
    };

    let existing_sids: BTreeSet<SessionId> = runtime_store
        .list_session_ids()
        .unwrap_or_default()
        .into_iter()
        .collect();

    let mut cmd = ProcessCommand::new(&program);
    cmd.args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for var in [
        "ALL_PROXY",
        "HTTPS_PROXY",
        "HTTP_PROXY",
        "all_proxy",
        "https_proxy",
        "http_proxy",
    ] {
        cmd.env_remove(var);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(_) => {
            return err_exec_with_stderr(
                stderr,
                &CoreError::RuntimeDirectory(
                    "failed to spawn detached dpissoff session supervisor".to_owned(),
                ),
            );
        }
    };

    let supervisor_pid = child.id();
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut detected_session: Option<SessionMetadata> = None;
    let mut child_finished_ok = false;
    let mut spawn_reaped = false;

    while Instant::now() < deadline {
        if let Ok(ids) = runtime_store.list_session_ids() {
            for sid in ids {
                if let Ok(Some(meta)) = runtime_store.read_session_if_exists(&sid) {
                    let matched = meta.profile_name() == validated.name().as_str()
                        && if uses_systemd_unit {
                            !existing_sids.contains(&sid)
                        } else {
                            meta.dpissoff_pid() == supervisor_pid
                        };
                    if matched {
                        detected_session = Some(meta);
                        break;
                    }
                }
            }
        }
        if detected_session.is_some() {
            break;
        }
        if spawn_reaped {
            thread::sleep(Duration::from_millis(20));
            continue;
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                spawn_reaped = true;
                if !status.success() {
                    let _ = writeln!(stderr, "error: detached session exited prematurely");
                    return CommandExecution {
                        exit_code: ExitCode::RuntimeError,
                        stdout: String::new(),
                        stderr,
                    };
                }
                if !uses_systemd_unit {
                    child_finished_ok = true;
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
            Ok(None) => thread::sleep(Duration::from_millis(20)),
            Err(_) => break,
        }
    }

    let effective_supervisor_pid = detected_session
        .as_ref()
        .map_or(supervisor_pid, SessionMetadata::dpissoff_pid);
    let sid_str = detected_session
        .as_ref()
        .map_or_else(|| "pending".to_owned(), |m| m.session_id().to_string());
    let listen_str = detected_session
        .as_ref()
        .and_then(|m| m.listen_v4())
        .map_or_else(|| "-".to_owned(), |a| a.to_string());
    let status_label = if child_finished_ok {
        "completed"
    } else {
        "detached"
    };

    if json {
        let mut out = String::from("{\n");
        let _ = writeln!(out, "  \"session_id\": {},", json_quoted_string(&sid_str));
        let _ = writeln!(
            out,
            "  \"profile\": {},",
            json_quoted_string(validated.name().as_str())
        );
        let _ = writeln!(out, "  \"supervisor_pid\": {effective_supervisor_pid},");
        let _ = writeln!(out, "  \"listen_v4\": {},", json_quoted_string(&listen_str));
        let _ = writeln!(out, "  \"status\": {},", json_quoted_string(status_label));
        let _ = writeln!(out, "  \"detached\": true");
        out.push_str("}\n");
        CommandExecution {
            exit_code: ExitCode::Success,
            stdout: out,
            stderr,
        }
    } else {
        CommandExecution {
            exit_code: ExitCode::Success,
            stdout: format!(
                "session {sid_str} profile={} supervisor_pid={effective_supervisor_pid} listen={listen_str} status={status_label}\n",
                validated.name().as_str()
            ),
            stderr,
        }
    }
}

/// Runs a controlled local executable bound to `profile` across [`ProfileStore`] and
/// [`SessionStorage`] without configuring network routing or proxy injection.
pub fn execute_run_with_stores<S, P>(
    profile_store: &ProfileStore,
    storage: Arc<S>,
    mut persist: P,
    profile: &ProfileName,
    json: bool,
    cancel: &AtomicBool,
) -> CommandExecution
where
    S: SessionStorage,
    P: FnMut(ProcessIdentity, &ValidatedProfile, SocketAddrV4) -> CoreResult<SessionMetadata>,
{
    let (validated, write_warn) = match profile_store.show_profile(profile) {
        Ok(ok) => ok,
        Err(err) => return err_exec(&err),
    };

    let logger = PrivacyLogger::new(LogLevel::Info, false);
    let mut stderr = String::new();
    if write_warn {
        if let Some(warn) = logger.format_operational(
            LogLevel::Warn,
            "profile",
            OperationalEvent::PermissionWarning { target: "profile" },
        ) {
            let _ = writeln!(stderr, "{warn}");
        }
    }

    let reserved_v4 = match reserve_ephemeral_loopback_v4() {
        Ok(addr) => addr,
        Err(err) => return err_exec(&err),
    };

    let arg_refs: Vec<&str> = validated.args().iter().map(String::as_str).collect();
    let session = match ControlledProcessSession::start(
        storage,
        Path::new(validated.exec().as_str()),
        &arg_refs,
        |child_id| persist(child_id, &validated, reserved_v4),
    ) {
        Ok(sess) => sess,
        Err(err) => {
            let _ = writeln!(stderr, "error: {err}");
            return CommandExecution {
                exit_code: err.exit_code(),
                stdout: String::new(),
                stderr,
            };
        }
    };

    let session_id = session
        .metadata()
        .map_or_else(|| "unknown".to_owned(), |m| m.session_id().to_string());
    let app_pid = session.child_identity().map_or(0, |id| id.pid());

    let report = match session.wait_until_exit_or_cancel(
        cancel,
        Duration::from_millis(10),
        Duration::from_millis(500),
    ) {
        Ok(r) => r,
        Err(err) => {
            let _ = writeln!(stderr, "error: {err}");
            return CommandExecution {
                exit_code: err.exit_code(),
                stdout: String::new(),
                stderr,
            };
        }
    };

    let succeeded = report.exit.is_success() && !report.cancelled && report.metadata_removed;
    let exit_code = if succeeded {
        ExitCode::Success
    } else {
        ExitCode::RuntimeError
    };
    let exit_label = match report.exit {
        ChildExitOutcome::Exited(code) => format!("exited({code})"),
        ChildExitOutcome::Signaled(sig) => format!("signaled({sig})"),
        ChildExitOutcome::Unknown => "unknown".to_owned(),
    };

    if json {
        let json_body = format_run_json(
            &session_id,
            validated.name().as_str(),
            app_pid,
            &exit_label,
            report.cancelled,
            report.metadata_removed,
            succeeded,
        );
        return CommandExecution {
            exit_code,
            stdout: format!("{json_body}\n"),
            stderr,
        };
    }

    if succeeded {
        let stdout = format!(
            "session {} profile={} app_pid={} exit={} metadata_removed={}\n",
            session_id,
            validated.name().as_str(),
            app_pid,
            exit_label,
            report.metadata_removed
        );
        CommandExecution {
            exit_code,
            stdout,
            stderr,
        }
    } else {
        let _ = writeln!(
            stderr,
            "error: controlled session {session_id} ended unsuccessfully ({exit_label}, cancelled={})",
            report.cancelled
        );
        CommandExecution {
            exit_code,
            stdout: String::new(),
            stderr,
        }
    }
}

fn execute_stop(target: &StopTarget, json: bool) -> CommandExecution {
    let store = match RuntimeStore::from_env() {
        Ok(s) => s,
        Err(err) => return err_exec(&err),
    };

    let layout_exists = match store.verify_existing_layout_readonly() {
        Ok(exists) => exists,
        Err(err) => return err_exec(&err),
    };
    if !layout_exists {
        return CommandExecution {
            exit_code: ExitCode::RuntimeError,
            stdout: String::new(),
            stderr: "error: no matching session found\n".to_owned(),
        };
    }

    let uid = match current_non_root_euid() {
        Ok(u) => u,
        Err(err) => return err_exec(&err),
    };
    let inspector = match LinuxProcessInspector::from_current_process() {
        Ok(insp) => insp,
        Err(err) => return err_exec(&err),
    };
    execute_stop_with_storage_and_scope(Arc::new(store), inspector, target, json, |meta| {
        if is_valid_scope_unit(meta.scope_unit())
            && is_scope_populated(uid, meta.scope_unit()).is_some()
        {
            let stopped = stop_systemd_scope(meta.scope_unit());
            if stopped || is_scope_populated(uid, meta.scope_unit()) != Some(true) {
                ScopeStopResult::StoppedCleanly
            } else {
                ScopeStopResult::FailedPopulated
            }
        } else {
            ScopeStopResult::NotApplicable
        }
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScopeStopResult {
    NotApplicable,
    StoppedCleanly,
    FailedPopulated,
}

/// Stops persisted controlled session(s) matching `target` via [`SessionManager`] and
/// refuses to report unverifiable or failed terminations as success.
pub fn execute_stop_with_storage<S, I>(
    storage: Arc<S>,
    inspector: I,
    target: &StopTarget,
    json: bool,
) -> CommandExecution
where
    S: SessionStorage,
    I: ProcessInspector,
{
    execute_stop_with_storage_and_scope(storage, inspector, target, json, |_| {
        ScopeStopResult::NotApplicable
    })
}

fn execute_stop_with_storage_and_scope<S, I, F>(
    storage: Arc<S>,
    inspector: I,
    target: &StopTarget,
    json: bool,
    mut stop_scope: F,
) -> CommandExecution
where
    S: SessionStorage,
    I: ProcessInspector,
    F: FnMut(&SessionMetadata) -> ScopeStopResult,
{
    let manager = SessionManager::new(storage, inspector);
    let report = match manager.reconcile_sessions(false, Duration::ZERO) {
        Ok(r) => r,
        Err(err) => return err_exec(&err),
    };

    let matching_sessions: Vec<(SessionId, Option<SessionMetadata>)> = report
        .sessions
        .iter()
        .filter(|snap| match (target, &snap.metadata) {
            (StopTarget::Session(id), _) => &snap.session_id == id,
            (StopTarget::Profile(prof), Some(meta)) => meta.profile_name() == prof.as_str(),
            (StopTarget::Profile(_), None) => false,
        })
        .map(|snap| (snap.session_id.clone(), snap.metadata.clone()))
        .collect();

    if matching_sessions.is_empty() {
        return CommandExecution {
            exit_code: ExitCode::RuntimeError,
            stdout: String::new(),
            stderr: "error: no matching session found\n".to_owned(),
        };
    }

    let mut outcomes = Vec::with_capacity(matching_sessions.len());
    for (sid, meta_opt) in matching_sessions {
        let scope_res = meta_opt
            .as_ref()
            .map_or(ScopeStopResult::NotApplicable, &mut stop_scope);
        let mut outcome =
            match manager.terminate_session_with_app(&sid, Duration::from_millis(500), true) {
                Ok(outcome) => outcome,
                Err(err) => return err_exec(&err),
            };
        if outcome == TerminateOutcome::NotFound {
            if let Some(meta) = meta_opt.as_ref() {
                outcome = manager.finalize_vanished_session_owner(
                    meta.dpissoff_identity(),
                    Duration::from_millis(500),
                    true,
                    scope_res == ScopeStopResult::StoppedCleanly,
                );
            }
        }
        if scope_res == ScopeStopResult::FailedPopulated {
            outcome = TerminateOutcome::Unverifiable;
        }
        outcomes.push((sid, outcome));
    }

    let all_succeeded = outcomes.iter().all(|(_, outcome)| {
        matches!(
            outcome,
            TerminateOutcome::AlreadyStalePruned(_)
                | TerminateOutcome::TerminatedGracefully
                | TerminateOutcome::TerminatedForced
        )
    });
    let exit_code = if all_succeeded {
        ExitCode::Success
    } else {
        ExitCode::RuntimeError
    };

    if json {
        return CommandExecution {
            exit_code,
            stdout: format!("{}\n", format_stop_json(&outcomes, all_succeeded)),
            stderr: String::new(),
        };
    }

    if all_succeeded {
        CommandExecution {
            exit_code,
            stdout: format!("{}\n", format_stop_human(&outcomes)),
            stderr: String::new(),
        }
    } else {
        CommandExecution {
            exit_code,
            stdout: String::new(),
            stderr: format!("error: {}\n", format_stop_human(&outcomes)),
        }
    }
}

const fn terminate_outcome_label(outcome: TerminateOutcome) -> &'static str {
    match outcome {
        TerminateOutcome::NotFound => "not_found",
        TerminateOutcome::AlreadyStalePruned(_) => "already_stale_pruned",
        TerminateOutcome::TerminatedGracefully => "terminated_gracefully",
        TerminateOutcome::TerminatedForced => "terminated_forced",
        TerminateOutcome::Unverifiable => "unverifiable",
    }
}

fn format_run_json(
    session_id: &str,
    profile: &str,
    app_pid: u32,
    exit_status: &str,
    cancelled: bool,
    metadata_removed: bool,
    succeeded: bool,
) -> String {
    let mut out = String::from("{\n");
    let _ = writeln!(out, "  \"session_id\": {},", json_quoted_string(session_id));
    let _ = writeln!(out, "  \"profile\": {},", json_quoted_string(profile));
    let _ = writeln!(out, "  \"app_pid\": {app_pid},");
    let _ = writeln!(
        out,
        "  \"exit_status\": {},",
        json_quoted_string(exit_status)
    );
    let _ = writeln!(out, "  \"cancelled\": {cancelled},");
    let _ = writeln!(out, "  \"metadata_removed\": {metadata_removed},");
    let _ = writeln!(out, "  \"succeeded\": {succeeded}");
    out.push('}');
    out
}

fn format_stop_human(outcomes: &[(SessionId, TerminateOutcome)]) -> String {
    outcomes
        .iter()
        .map(|(sid, outcome)| format!("stopped {sid} ({})", terminate_outcome_label(*outcome)))
        .collect::<Vec<_>>()
        .join("\n")
}

fn format_stop_json(outcomes: &[(SessionId, TerminateOutcome)], all_succeeded: bool) -> String {
    let mut out = String::from("{\n  \"stopped\": [\n");
    for (idx, (sid, outcome)) in outcomes.iter().enumerate() {
        out.push_str("    {\n");
        let _ = writeln!(
            out,
            "      \"session_id\": {},",
            json_quoted_string(sid.as_str())
        );
        let _ = writeln!(
            out,
            "      \"outcome\": {}",
            json_quoted_string(terminate_outcome_label(*outcome))
        );
        if idx + 1 < outcomes.len() {
            out.push_str("    },\n");
        } else {
            out.push_str("    }\n");
        }
    }
    let _ = writeln!(out, "  ],\n  \"all_succeeded\": {all_succeeded}");
    out.push('}');
    out
}

const fn health_label(health: SessionHealth) -> &'static str {
    match health {
        SessionHealth::Active => "active",
        SessionHealth::AppExited => "app_exited",
        SessionHealth::Stale(StaleReason::OwnerExited) => "stale_owner_exited",
        SessionHealth::Stale(StaleReason::OwnerPidReused) => "stale_owner_pid_reused",
        SessionHealth::Stale(StaleReason::CorruptMetadata) => "stale_corrupt_metadata",
        SessionHealth::Unverifiable => "unverifiable",
    }
}

fn format_status_human(sessions: &[SessionSnapshot]) -> String {
    if sessions.is_empty() {
        return "no active runtime sessions".to_owned();
    }
    let mut lines = Vec::with_capacity(sessions.len() + 1);
    lines.push(format!("runtime sessions ({}):", sessions.len()));
    for snap in sessions {
        let profile = snap
            .metadata
            .as_ref()
            .map_or("<corrupt>", |m| m.profile_name());
        let pid_str = snap
            .metadata
            .as_ref()
            .map_or_else(|| "-".to_owned(), |m| m.dpissoff_pid().to_string());
        lines.push(format!(
            "  {} profile={} pid={} health={}",
            snap.session_id,
            profile,
            pid_str,
            health_label(snap.health)
        ));
    }
    lines.join("\n")
}

fn format_status_json(sessions: &[SessionSnapshot]) -> String {
    let mut out = String::from("{\n  \"sessions\": [");
    if sessions.is_empty() {
        out.push_str("]\n}");
        return out;
    }
    out.push('\n');
    for (idx, snap) in sessions.iter().enumerate() {
        out.push_str("    {\n");
        let _ = writeln!(
            out,
            "      \"session_id\": {},",
            json_quoted_string(snap.session_id.as_str())
        );
        let _ = writeln!(
            out,
            "      \"health\": {},",
            json_quoted_string(health_label(snap.health))
        );
        match &snap.metadata {
            Some(meta) => {
                let _ = writeln!(
                    out,
                    "      \"profile_name\": {},",
                    json_quoted_string(meta.profile_name())
                );
                let _ = writeln!(out, "      \"dpissoff_pid\": {},", meta.dpissoff_pid());
                let _ = writeln!(out, "      \"app_pid\": {},", meta.app_pid());
                let _ = writeln!(
                    out,
                    "      \"scope_unit\": {}",
                    json_quoted_string(meta.scope_unit())
                );
            }
            None => {
                let _ = writeln!(out, "      \"profile_name\": null,");
                let _ = writeln!(out, "      \"dpissoff_pid\": null,");
                let _ = writeln!(out, "      \"app_pid\": null,");
                let _ = writeln!(out, "      \"scope_unit\": null");
            }
        }
        if idx + 1 < sessions.len() {
            out.push_str("    },\n");
        } else {
            out.push_str("    }\n");
        }
    }
    out.push_str("  ]\n}");
    out
}

fn format_profiles_human(entries: &[ProfileEntry]) -> String {
    if entries.is_empty() {
        return "no profiles configured".to_owned();
    }
    let mut lines = Vec::with_capacity(entries.len() + 1);
    lines.push(format!("profiles ({}):", entries.len()));
    for entry in entries {
        if entry.valid {
            lines.push(format!(
                "  {} kind={} ports={} strategies={}",
                entry.name,
                entry.kind.as_deref().unwrap_or("-"),
                entry.ports.len(),
                entry.strategies.len()
            ));
        } else {
            lines.push(format!(
                "  {} status=invalid ({})",
                entry.name,
                entry.error.as_deref().unwrap_or("validation failed")
            ));
        }
    }
    lines.join("\n")
}

fn format_profiles_json(entries: &[ProfileEntry]) -> String {
    let mut out = String::from("{\n  \"profiles\": [");
    if entries.is_empty() {
        out.push_str("]\n}");
        return out;
    }
    out.push('\n');
    for (idx, entry) in entries.iter().enumerate() {
        out.push_str("    {\n");
        let _ = writeln!(out, "      \"name\": {},", json_quoted_string(&entry.name));
        let _ = writeln!(out, "      \"valid\": {},", entry.valid);
        match &entry.kind {
            Some(k) => {
                let _ = writeln!(out, "      \"kind\": {},", json_quoted_string(k));
            }
            None => {
                let _ = writeln!(out, "      \"kind\": null,");
            }
        }
        let port_strs: Vec<String> = entry.ports.iter().map(u16::to_string).collect();
        let _ = writeln!(out, "      \"ports\": [{}],", port_strs.join(", "));
        match &entry.error {
            Some(err) => {
                let _ = writeln!(out, "      \"error\": {}", json_quoted_string(err));
            }
            None => {
                let _ = writeln!(out, "      \"error\": null");
            }
        }
        if idx + 1 < entries.len() {
            out.push_str("    },\n");
        } else {
            out.push_str("    }\n");
        }
    }
    out.push_str("  ]\n}");
    out
}

fn format_profile_show_human(profile: &ValidatedProfile) -> String {
    let strat_strs: Vec<String> = profile
        .strategies()
        .iter()
        .map(|s| format_strategy(*s))
        .collect();
    let dom_strs: Vec<&str> = profile.domains().iter().map(|d| d.as_str()).collect();
    let port_strs: Vec<String> = profile.ports().iter().map(u16::to_string).collect();
    format!(
        "profile: {}\n  kind: {}\n  exec: {}\n  ports: [{}]\n  domains: [{}]\n  strategies: [{}]",
        profile.name().as_str(),
        profile.kind().as_str(),
        profile.exec().as_str(),
        port_strs.join(", "),
        dom_strs.join(", "),
        strat_strs.join(", ")
    )
}

fn format_profile_show_json(profile: &ValidatedProfile) -> String {
    let strat_strs: Vec<String> = profile
        .strategies()
        .iter()
        .map(|s| json_quoted_string(&format_strategy(*s)))
        .collect();
    let dom_strs: Vec<String> = profile
        .domains()
        .iter()
        .map(|d| json_quoted_string(d.as_str()))
        .collect();
    let port_strs: Vec<String> = profile.ports().iter().map(u16::to_string).collect();

    let mut out = String::from("{\n");
    let _ = writeln!(
        out,
        "  \"name\": {},",
        json_quoted_string(profile.name().as_str())
    );
    let _ = writeln!(
        out,
        "  \"kind\": {},",
        json_quoted_string(profile.kind().as_str())
    );
    let _ = writeln!(
        out,
        "  \"exec\": {},",
        json_quoted_string(profile.exec().as_str())
    );
    let _ = writeln!(out, "  \"ports\": [{}],", port_strs.join(", "));
    let _ = writeln!(out, "  \"domains\": [{}],", dom_strs.join(", "));
    let _ = writeln!(out, "  \"strategies\": [{}]", strat_strs.join(", "));
    out.push('}');
    out
}

/// Returns concise CLI help output documenting supported commands and options.
#[must_use]
pub fn help_text() -> String {
    format!(
        "\
{APP_NAME} {VERSION} - {SLOGAN}
Application-selective DPI circumvention for Linux (rootless CLI).

Usage:
  {APP_NAME} --help | -h
  {APP_NAME} --version | -V
  {APP_NAME} run <profile> [--detach] [--json]
  {APP_NAME} stop <session-id|profile> [--json]
  {APP_NAME} status [--json]
  {APP_NAME} doctor [--json] [--redact]
  {APP_NAME} profile list [--json]
  {APP_NAME} profile show <name> [--json]
  {APP_NAME} profile new <name> --exec <path> [--kind generic|chromium] [--port <port>] [--domain <pattern>] [--strategy <spec>] [--arg <arg>] [--lockfile <hint>]
  {APP_NAME} profile validate <path|name>
  {APP_NAME} profile rm <name>
  {APP_NAME} config validate <path>

Options:
  -h, --help       Print this help message and exit
  -V, --version    Print version information and exit

Status:
  'run' launches profiles inside a rootless systemd --user scope with local SOCKS5 DPI desync ('--detach' supported); 'stop' terminates active sessions and scopes."
    )
}

/// Returns canonical `--version` output.
#[must_use]
pub fn version_text() -> String {
    format!("{APP_NAME} {VERSION}")
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::ffi::OsStr;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use dpissoff_core::profile::ProfileName;
    use dpissoff_core::session::SessionId;
    use dpissoff_core::{CoreError, ExitCode};

    use super::{
        Command, NewProfileSpec, StopTarget, execute_command, format_profiles_json,
        format_status_json, help_text, parse_args, version_text,
    };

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
    fn help_version_and_validation_execution_work_deterministically() -> Result<(), Box<dyn Error>>
    {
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
        let dir =
            std::env::temp_dir().join(format!("dpissoff-cli-unit-{}-{seq}", std::process::id()));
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
                let _ = storage.remove_session_if_identity_matches(
                    meta.session_id(),
                    meta.dpissoff_identity(),
                );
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
    fn detached_supervisor_args_use_systemd_user_unit_and_filter_env() -> Result<(), Box<dyn Error>>
    {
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
}
