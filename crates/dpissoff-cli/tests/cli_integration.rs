#![forbid(unsafe_code)]

use std::error::Error;
use std::ffi::OsStr;
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

fn run_cli<I, S>(args: I) -> Result<Output, Box<dyn Error>>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let bin = env!("CARGO_BIN_EXE_dpissoff");
    let output = Command::new(bin).args(args).output()?;
    Ok(output)
}

fn temp_test_dir(tag: &str) -> Result<PathBuf, Box<dyn Error>> {
    let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "dpissoff-cli-int-{tag}-{}-{seq}",
        std::process::id()
    ));
    if dir.exists() {
        fs::remove_dir_all(&dir)?;
    }
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

#[test]
fn help_flag_succeeds_and_writes_to_stdout() -> Result<(), Box<dyn Error>> {
    for flag in ["--help", "-h"] {
        let out = run_cli([flag])?;
        assert_eq!(out.status.code(), Some(0));
        assert!(out.stderr.is_empty());

        let stdout = String::from_utf8(out.stdout)?;
        assert!(stdout.contains("dpissoff"));
        assert!(stdout.contains(env!("CARGO_PKG_VERSION")));
        assert!(stdout.contains("Mind your own packets."));
        assert!(stdout.contains("status [--json]"));
        assert!(stdout.contains("doctor [--json] [--redact]"));
        assert!(stdout.contains("profile validate"));
        assert!(stdout.contains("config validate"));
    }
    Ok(())
}

#[test]
fn version_flag_succeeds_and_prints_workspace_version() -> Result<(), Box<dyn Error>> {
    let expected = format!("dpissoff {}\n", env!("CARGO_PKG_VERSION"));
    for flag in ["--version", "-V"] {
        let out = run_cli([flag])?;
        assert_eq!(out.status.code(), Some(0));
        assert!(out.stderr.is_empty());

        let stdout = String::from_utf8(out.stdout)?;
        assert_eq!(stdout, expected);
    }
    Ok(())
}

#[test]
fn unknown_argument_returns_safe_usage_error_on_stderr() -> Result<(), Box<dyn Error>> {
    let out = run_cli(["--unknown-flag"])?;
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());

    let stderr = String::from_utf8(out.stderr)?;
    assert!(stderr.contains("invalid argument"));
    assert!(stderr.contains("unrecognized option or command"));
    assert!(!stderr.contains("--unknown-flag"));
    Ok(())
}

#[test]
fn missing_arguments_returns_usage_error_on_stderr() -> Result<(), Box<dyn Error>> {
    let out = run_cli(Vec::<&str>::new())?;
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());

    let stderr = String::from_utf8(out.stderr)?;
    assert!(stderr.contains("invalid argument"));
    Ok(())
}

#[test]
fn terminal_control_chars_and_secrets_are_not_reflected_to_stderr() -> Result<(), Box<dyn Error>> {
    let evil = "\x1b[31mINJECTED_ANSI\x1b[0m\x07";
    let out_ansi = run_cli([evil])?;
    assert_eq!(out_ansi.status.code(), Some(2));
    assert!(out_ansi.stdout.is_empty());
    let stderr_ansi = String::from_utf8(out_ansi.stderr)?;
    assert!(!stderr_ansi.contains("INJECTED_ANSI"));
    assert!(!stderr_ansi.contains('\x1b'));
    assert!(!stderr_ansi.contains('\x07'));

    let secret = "--password=top_secret_token_999";
    let out_sec = run_cli([secret])?;
    assert_eq!(out_sec.status.code(), Some(2));
    assert!(out_sec.stdout.is_empty());
    let stderr_sec = String::from_utf8(out_sec.stderr)?;
    assert!(!stderr_sec.contains("top_secret_token_999"));
    assert!(!stderr_sec.contains("--password"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn non_utf8_argument_is_rejected_safely() -> Result<(), Box<dyn Error>> {
    use std::os::unix::ffi::OsStrExt;

    let raw_arg = OsStr::from_bytes(b"--\xff\xfe-invalid");
    let out = run_cli([raw_arg])?;
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());

    let stderr = String::from_utf8(out.stderr)?;
    assert!(stderr.contains("non-UTF-8 argument is not supported"));
    assert!(!stderr.contains('\u{FFFD}'));
    Ok(())
}

#[test]
fn unimplemented_subcommands_fail_honestly_on_stderr() -> Result<(), Box<dyn Error>> {
    for (args, expected) in [
        (vec!["run"], "run"),
        (vec!["stop"], "stop"),
        (vec!["profile", "list"], "profile"),
    ] {
        let out = run_cli(&args)?;
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());

        let stderr = String::from_utf8(out.stderr)?;
        assert!(stderr.contains("not implemented"));
        assert!(stderr.contains(expected));
    }
    Ok(())
}

#[test]
fn config_and_profile_validate_subcommands_enforce_schema_and_file_safety()
-> Result<(), Box<dyn Error>> {
    let dir = temp_test_dir("validate")?;

    // 1. Valid private config (`0600`) -> exit 0, zero stderr warnings.
    let valid_cfg = dir.join("valid-config.toml");
    fs::write(
        &valid_cfg,
        "version = 1\nbind_v4 = \"127.0.0.1\"\nmax_connections = 128\n",
    )?;
    fs::set_permissions(&valid_cfg, Permissions::from_mode(0o600))?;
    let out_ok_cfg = run_cli(["config", "validate", &valid_cfg.to_string_lossy()])?;
    assert_eq!(out_ok_cfg.status.code(), Some(0));
    assert!(out_ok_cfg.stderr.is_empty());
    let stdout_cfg = String::from_utf8(out_ok_cfg.stdout)?;
    assert!(stdout_cfg.contains("config valid"));

    // 2. Group/world-writable config (`0664`) -> still validates with explicit stderr warning.
    fs::set_permissions(&valid_cfg, Permissions::from_mode(0o664))?;
    let out_warn_cfg = run_cli(["config", "validate", &valid_cfg.to_string_lossy()])?;
    assert_eq!(out_warn_cfg.status.code(), Some(0));
    let stderr_warn = String::from_utf8(out_warn_cfg.stderr)?;
    assert!(stderr_warn.contains("[warn] config:"));

    // 3. Non-loopback bind_v4 rejected with exit 5 (`ConfigError`).
    let bad_cfg = dir.join("bad-config.toml");
    fs::write(&bad_cfg, "version = 1\nbind_v4 = \"0.0.0.0\"\n")?;
    let out_bad_cfg = run_cli(["config", "validate", &bad_cfg.to_string_lossy()])?;
    assert_eq!(out_bad_cfg.status.code(), Some(5));
    assert!(out_bad_cfg.stdout.is_empty());

    // 4. Valid synthetic profile -> exit 0.
    let valid_prof = dir.join("valid-profile.toml");
    fs::write(
        &valid_prof,
        "version = 1\nname = \"demo\"\nexec = \"/usr/bin/true\"\nkind = \"generic\"\ndomains = [\"example.com\"]\nstrategies = [\"tlsrec:sni\"]\nports = [443]\n",
    )?;
    fs::set_permissions(&valid_prof, Permissions::from_mode(0o600))?;
    let out_ok_prof = run_cli(["profile", "validate", &valid_prof.to_string_lossy()])?;
    assert_eq!(out_ok_prof.status.code(), Some(0));
    let stdout_prof = String::from_utf8(out_ok_prof.stdout)?;
    assert!(stdout_prof.contains("profile 'demo' valid"));

    // 5. Shell-injection / non-absolute exec rejected with exit 5.
    let bad_prof = dir.join("bad-profile.toml");
    fs::write(
        &bad_prof,
        "version = 1\nname = \"bad\"\nexec = \"/bin/sh -c id\"\nkind = \"generic\"\ndomains = [\"example.com\"]\nstrategies = [\"split:2\"]\nports = [443]\n",
    )?;
    let out_bad_prof = run_cli(["profile", "validate", &bad_prof.to_string_lossy()])?;
    assert_eq!(out_bad_prof.status.code(), Some(5));
    assert!(out_bad_prof.stdout.is_empty());

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn doctor_and_status_behave_honestly_and_enforce_redaction_and_no_tmp_fallback()
-> Result<(), Box<dyn Error>> {
    let bin = env!("CARGO_BIN_EXE_dpissoff");

    // `doctor --json --redact` with unset XDG_RUNTIME_DIR deterministically fails required
    // `xdg_runtime_dir` (exit 3) while passing non-root & pidfd checks and redacting UID.
    let out_doc = Command::new(bin)
        .args(["doctor", "--json", "--redact"])
        .env_remove("XDG_RUNTIME_DIR")
        .output()?;
    assert_eq!(out_doc.status.code(), Some(3));
    assert!(out_doc.stderr.is_empty());
    let doc_stdout = String::from_utf8(out_doc.stdout)?;
    assert!(doc_stdout.contains("\"redacted\": true"));
    assert!(doc_stdout.contains("\"all_required_passed\": false"));
    assert!(doc_stdout.contains("\"non_root_euid\""));
    assert!(doc_stdout.contains("uid=[REDACTED]"));
    assert!(
        doc_stdout
            .chars()
            .all(|c| !c.is_control() || matches!(c, '\n' | '\t'))
    );

    // `status --json` with unset XDG_RUNTIME_DIR must fail honestly (`exit 3`, no `/tmp` fallback).
    let out_status = Command::new(bin)
        .args(["status", "--json"])
        .env_remove("XDG_RUNTIME_DIR")
        .output()?;
    assert_eq!(out_status.status.code(), Some(3));
    assert!(out_status.stdout.is_empty());
    let status_stderr = String::from_utf8(out_status.stderr)?;
    assert!(status_stderr.contains("XDG_RUNTIME_DIR is not set"));

    Ok(())
}
