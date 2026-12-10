//! Safe, non-reflecting CLI argument parser and local command dispatcher
//! (`REQ-V2-F01`, `REQ-V2-F10`, `REQ-V2-F11`, `REQ-V2-S05`, `REQ-V2-S07`, `T-V2-4.3`).

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use dpissoff_core::config::{LogLevel, MAX_CONFIG_BYTES, ValidatedConfig};
use dpissoff_core::profile::{MAX_PROFILE_BYTES, ProfileName, ValidatedProfile};
use dpissoff_core::session::StaleReason;
use dpissoff_core::{APP_NAME, CoreError, CoreResult, ExitCode, SLOGAN, VERSION};

use crate::doctor::run_doctor;
use crate::log::{OperationalEvent, PrivacyLogger, json_quoted_string};
use crate::profile_store::{
    NewProfileSpec, ProfileEntry, ProfileStore, format_strategy, read_verified_toml_file,
};
use crate::runtime::{RuntimeStore, current_non_root_euid};
use crate::session::{SessionHealth, SessionManager, SessionSnapshot};
use crate::sys::pidfd::LinuxProcessInspector;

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
        "run" => Err(CoreError::NotImplemented("run")),
        "stop" => Err(CoreError::NotImplemented("stop")),
        _ => Err(CoreError::InvalidArgument(
            "unrecognized option or command (try '--help')".to_owned(),
        )),
    }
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
    }
}

fn err_exec(err: &CoreError) -> CommandExecution {
    CommandExecution {
        exit_code: err.exit_code(),
        stdout: String::new(),
        stderr: format!("error: {err}\n"),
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

/// Returns concise CLI help output documenting implemented vs pending commands.
#[must_use]
pub fn help_text() -> String {
    format!(
        "\
{APP_NAME} {VERSION} - {SLOGAN}
Application-selective DPI circumvention for Linux (rootless CLI foundation).

Usage:
  {APP_NAME} --help | -h
  {APP_NAME} --version | -V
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
  Session launcher and traffic proxy runtime commands ('run', 'stop') are not implemented yet."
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
    use dpissoff_core::{CoreError, ExitCode};

    use super::{
        Command, NewProfileSpec, execute_command, format_profiles_json, format_status_json,
        help_text, parse_args, version_text,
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
        ] {
            let res = parse_args(bad);
            assert!(matches!(res, Err(CoreError::InvalidArgument(_))));
        }

        assert!(matches!(
            parse_args(["profile", "rm", "BAD_NAME"]),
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
    fn rejects_unimplemented_subcommands_explicitly() {
        for (args, expected) in [(vec!["run"], "run"), (vec!["stop"], "stop")] {
            let res = parse_args(args);
            assert_eq!(res, Err(CoreError::NotImplemented(expected)));
            if let Err(err) = res {
                assert_eq!(err.exit_code(), ExitCode::RuntimeError);
            }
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
        assert!(help.contains("not implemented yet"));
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
}
