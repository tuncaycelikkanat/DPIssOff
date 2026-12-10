//! Safe, non-reflecting CLI argument parser and local command dispatcher
//! (`REQ-V2-F01`, `REQ-V2-F10`, `REQ-V2-F11`, `REQ-V2-S05`, `REQ-V2-S07`, `T-V2-4.3`).

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use dpissoff_core::config::{LogLevel, MAX_CONFIG_BYTES, ValidatedConfig};
use dpissoff_core::profile::{MAX_PROFILE_BYTES, ValidatedProfile};
use dpissoff_core::session::StaleReason;
use dpissoff_core::{APP_NAME, CoreError, CoreResult, ExitCode, SLOGAN, VERSION};

use crate::doctor::run_doctor;
use crate::log::{PrivacyLogger, json_quoted_string};
use crate::runtime::RuntimeStore;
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
    /// Validate a TOML profile file offline (`profile validate <path>`).
    ProfileValidate {
        /// Profile file path supplied by caller.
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
        return Err(CoreError::NotImplemented("profile"));
    };
    match action {
        "validate" => {
            let [raw_path] = tail else {
                return Err(CoreError::InvalidArgument(
                    "usage: dpissoff profile validate <path>".to_owned(),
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
        "list" | "show" | "new" | "rm" => Err(CoreError::NotImplemented("profile")),
        _ => Err(CoreError::InvalidArgument(
            "unrecognized 'profile' subcommand (try '--help')".to_owned(),
        )),
    }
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
        Command::ProfileValidate { path } => execute_profile_validate(&path),
        Command::ConfigValidate { path } => execute_config_validate(&path),
    }
}

fn execute_status(json: bool) -> CommandExecution {
    let store = match RuntimeStore::from_env() {
        Ok(s) => s,
        Err(err) => {
            return CommandExecution {
                exit_code: err.exit_code(),
                stdout: String::new(),
                stderr: format!("error: {err}\n"),
            };
        }
    };

    let layout_exists = match store.verify_existing_layout_readonly() {
        Ok(exists) => exists,
        Err(err) => {
            return CommandExecution {
                exit_code: err.exit_code(),
                stdout: String::new(),
                stderr: format!("error: {err}\n"),
            };
        }
    };

    let sessions = if layout_exists {
        let inspector = match LinuxProcessInspector::from_current_process() {
            Ok(insp) => insp,
            Err(err) => {
                return CommandExecution {
                    exit_code: err.exit_code(),
                    stdout: String::new(),
                    stderr: format!("error: {err}\n"),
                };
            }
        };
        let manager = SessionManager::new(Arc::new(store), inspector);
        match manager.reconcile_sessions(false, Duration::ZERO) {
            Ok(report) => report.sessions,
            Err(err) => {
                return CommandExecution {
                    exit_code: err.exit_code(),
                    stdout: String::new(),
                    stderr: format!("error: {err}\n"),
                };
            }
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

fn execute_config_validate(path: &Path) -> CommandExecution {
    let logger = PrivacyLogger::new(LogLevel::Info, false);
    let (content, mut stderr) =
        match read_bounded_toml_file(path, MAX_CONFIG_BYTES, "config", &logger) {
            Ok(ok) => ok,
            Err(err) => {
                return CommandExecution {
                    exit_code: ExitCode::ConfigError,
                    stdout: String::new(),
                    stderr: format!("error: {err}\n"),
                };
            }
        };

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
    let (content, mut stderr) =
        match read_bounded_toml_file(path, MAX_PROFILE_BYTES, "profile", &logger) {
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
        Ok(profile) => {
            if !Path::new(profile.exec().as_str()).exists() {
                if let Some(warn) = logger.format_event(
                    LogLevel::Warn,
                    "profile",
                    "configured executable path does not exist on host",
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

fn read_bounded_toml_file(
    path: &Path,
    max_bytes: usize,
    kind_label: &str,
    logger: &PrivacyLogger,
) -> CoreResult<(String, String)> {
    let make_err = |msg: String| -> CoreError {
        if kind_label == "profile" {
            CoreError::InvalidProfile(msg)
        } else {
            CoreError::InvalidConfig(msg)
        }
    };

    let lstat_meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Err(make_err(format!("{kind_label} file does not exist")));
        }
        Err(_) => {
            return Err(make_err(format!(
                "failed to inspect {kind_label} file metadata"
            )));
        }
    };

    if lstat_meta.file_type().is_symlink() || !lstat_meta.is_file() {
        return Err(make_err(format!(
            "{kind_label} path must be a regular non-symlink file"
        )));
    }

    if lstat_meta.len() > max_bytes as u64 {
        return Err(make_err(format!(
            "{kind_label} file exceeds {max_bytes} bytes"
        )));
    }

    let mut warnings = String::new();
    if (lstat_meta.permissions().mode() & 0o022) != 0 {
        if let Some(warn) = logger.format_event(
            LogLevel::Warn,
            kind_label,
            "file permissions allow group/world write (mode & 0o022 != 0); recommend chmod 0600",
        ) {
            let _ = writeln!(warnings, "{warn}");
        }
    }

    let file =
        File::open(path).map_err(|_| make_err(format!("failed to open {kind_label} file")))?;
    let opened_meta = file
        .metadata()
        .map_err(|_| make_err(format!("failed to stat opened {kind_label} file")))?;
    if !opened_meta.is_file()
        || opened_meta.dev() != lstat_meta.dev()
        || opened_meta.ino() != lstat_meta.ino()
    {
        return Err(make_err(format!(
            "{kind_label} file changed unexpectedly during open"
        )));
    }

    let mut content = String::new();
    let max_read = (max_bytes as u64).saturating_add(1);
    file.take(max_read)
        .read_to_string(&mut content)
        .map_err(|_| make_err(format!("{kind_label} file must be valid UTF-8")))?;
    if content.len() > max_bytes {
        return Err(make_err(format!(
            "{kind_label} file exceeds {max_bytes} bytes"
        )));
    }

    Ok((content, warnings))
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
  {APP_NAME} profile validate <path>
  {APP_NAME} config validate <path>

Options:
  -h, --help       Print this help message and exit
  -V, --version    Print version information and exit

Status:
  Launcher/proxy runtime commands ('run', 'stop', and 'profile list|show|new|rm') are not implemented yet."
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

    use dpissoff_core::{CoreError, ExitCode};

    use super::{
        Command, execute_command, format_status_json, help_text, parse_args, version_text,
    };

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn parses_supported_commands_and_flags() {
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
            vec!["profile", "validate"],
            vec!["profile", "validate", "-flag"],
            vec!["config", "validate"],
            vec!["config", "unknown"],
        ] {
            let res = parse_args(bad);
            assert!(matches!(res, Err(CoreError::InvalidArgument(_))));
        }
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
        for (args, expected) in [
            (vec!["run"], "run"),
            (vec!["stop"], "stop"),
            (vec!["profile"], "profile"),
            (vec!["profile", "list"], "profile"),
        ] {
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
        assert!(help.contains("profile validate"));
        assert!(help.contains("not implemented yet"));
        assert_eq!(version_text(), format!("dpissoff {expected_version}"));
        assert_eq!(format_status_json(&[]), "{\n  \"sessions\": []\n}");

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
