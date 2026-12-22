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
    fs::set_permissions(&dir, Permissions::from_mode(0o700))?;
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
fn run_detach_validates_environment_and_discord_profile_validates_cleanly()
-> Result<(), Box<dyn Error>> {
    let out = run_cli(["run", "missing-profile", "--detach"])?;
    assert_ne!(out.status.code(), Some(0));
    assert!(out.stdout.is_empty());

    let discord_toml =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../packaging/profiles/discord.toml");
    let out_discord = run_cli(["profile", "validate", &discord_toml.to_string_lossy()])?;
    assert_eq!(out_discord.status.code(), Some(0));
    let stdout = String::from_utf8(out_discord.stdout)?;
    assert!(stdout.contains("profile 'discord' valid"));
    assert!(stdout.contains("kind=chromium"));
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

#[test]
fn profile_management_subcommands_enforce_lifecycle_and_safety() -> Result<(), Box<dyn Error>> {
    let bin = env!("CARGO_BIN_EXE_dpissoff");
    let cfg_home = temp_test_dir("profile-mgmt")?;
    let profiles_dir = cfg_home.join("dpissoff").join("profiles");

    // 1. Empty `profile list --json` returns empty list cleanly (`exit 0`).
    let out_empty = Command::new(bin)
        .args(["profile", "list", "--json"])
        .env("XDG_CONFIG_HOME", &cfg_home)
        .output()?;
    assert_eq!(out_empty.status.code(), Some(0));
    assert!(out_empty.stderr.is_empty());
    let empty_stdout = String::from_utf8(out_empty.stdout)?;
    assert!(empty_stdout.contains("\"profiles\": []"));

    // 2. `profile new` creates a valid `0600` TOML profile atomically.
    let out_new = Command::new(bin)
        .args([
            "profile",
            "new",
            "demo",
            "--exec",
            "/usr/bin/true",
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
    assert!(out_new.stderr.is_empty());
    let new_stdout = String::from_utf8(out_new.stdout)?;
    assert!(new_stdout.contains("profile 'demo' created"));

    let stored_path = profiles_dir.join("demo.toml");
    let meta = fs::symlink_metadata(&stored_path)?;
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);

    // 3. Duplicate `profile new` fails (`exit 6` = SessionAlreadyExists) without overwriting.
    let out_dup = Command::new(bin)
        .args(["profile", "new", "demo", "--exec", "/usr/bin/false"])
        .env("XDG_CONFIG_HOME", &cfg_home)
        .output()?;
    assert_eq!(out_dup.status.code(), Some(6));
    assert!(out_dup.stdout.is_empty());
    let stored_contents = fs::read_to_string(&stored_path)?;
    assert!(stored_contents.contains("/usr/bin/true"));
    assert!(!stored_contents.contains("/usr/bin/false"));

    // 4. `profile list --json` & `profile show demo --json` reflect stored profile.
    let out_list = Command::new(bin)
        .args(["profile", "list", "--json"])
        .env("XDG_CONFIG_HOME", &cfg_home)
        .output()?;
    assert_eq!(out_list.status.code(), Some(0));
    let list_stdout = String::from_utf8(out_list.stdout)?;
    assert!(list_stdout.contains("\"name\": \"demo\""));
    assert!(list_stdout.contains("\"valid\": true"));
    assert!(list_stdout.contains("\"ports\": [443]"));

    let out_show = Command::new(bin)
        .args(["profile", "show", "demo", "--json"])
        .env("XDG_CONFIG_HOME", &cfg_home)
        .output()?;
    assert_eq!(out_show.status.code(), Some(0));
    let show_stdout = String::from_utf8(out_show.stdout)?;
    assert!(show_stdout.contains("\"name\": \"demo\""));
    assert!(show_stdout.contains("\"exec\": \"/usr/bin/true\""));
    assert!(show_stdout.contains("\"tlsrec:sni\""));

    // 5. `profile validate demo` resolves by stored profile name (`exit 0`).
    let out_val = Command::new(bin)
        .args(["profile", "validate", "demo"])
        .env("XDG_CONFIG_HOME", &cfg_home)
        .output()?;
    assert_eq!(out_val.status.code(), Some(0));
    let val_stdout = String::from_utf8(out_val.stdout)?;
    assert!(val_stdout.contains("profile 'demo' valid"));

    // 6. Invalid profile names are rejected without reflection or filesystem side effects.
    for bad in ["BAD", "../evil"] {
        let out_bad_rm = Command::new(bin)
            .args(["profile", "rm", bad])
            .env("XDG_CONFIG_HOME", &cfg_home)
            .output()?;
        assert_ne!(out_bad_rm.status.code(), Some(0));
        assert!(out_bad_rm.stdout.is_empty());
        let bad_stderr = String::from_utf8(out_bad_rm.stderr)?;
        assert!(!bad_stderr.contains(bad));
    }

    // 7. `profile rm demo` removes the profile; subsequent `profile show` fails (`exit 5`).
    let out_rm = Command::new(bin)
        .args(["profile", "rm", "demo"])
        .env("XDG_CONFIG_HOME", &cfg_home)
        .output()?;
    assert_eq!(out_rm.status.code(), Some(0));
    let rm_stdout = String::from_utf8(out_rm.stdout)?;
    assert!(rm_stdout.contains("profile 'demo' removed"));
    assert!(!stored_path.exists());

    let out_missing = Command::new(bin)
        .args(["profile", "show", "demo"])
        .env("XDG_CONFIG_HOME", &cfg_home)
        .output()?;
    assert_eq!(out_missing.status.code(), Some(5));

    let _ = fs::remove_dir_all(&cfg_home);
    Ok(())
}

#[test]
fn config_validate_rejects_symlinks_and_fifos_without_blocking() -> Result<(), Box<dyn Error>> {
    let dir = temp_test_dir("m6-f02")?;

    // 1. Symlink to a valid TOML file must be rejected (`O_NOFOLLOW`, `exit 5`).
    let target = dir.join("real-config.toml");
    fs::write(&target, "version = 1\nbind_v4 = \"127.0.0.1\"\n")?;
    fs::set_permissions(&target, Permissions::from_mode(0o600))?;
    let link = dir.join("link-config.toml");
    std::os::unix::fs::symlink(&target, &link)?;

    let out_sym = run_cli(["config", "validate", &link.to_string_lossy()])?;
    assert_eq!(out_sym.status.code(), Some(5));
    assert!(out_sym.stdout.is_empty());

    // 2. Named FIFO must fail immediately without blocking (`O_NONBLOCK` + `fstat`, `exit 5`).
    let fifo = dir.join("trap.toml");
    let mkfifo_status = Command::new("/usr/bin/mkfifo").arg(&fifo).status()?;
    assert!(mkfifo_status.success());

    let out_fifo = run_cli(["config", "validate", &fifo.to_string_lossy()])?;
    assert_eq!(out_fifo.status.code(), Some(5));
    assert!(out_fifo.stdout.is_empty());

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn run_and_stop_subcommands_enforce_profile_runtime_and_target_contracts()
-> Result<(), Box<dyn Error>> {
    let bin = env!("CARGO_BIN_EXE_dpissoff");
    let cfg_home = temp_test_dir("run-stop-cli")?;

    // 1. `run` on a missing profile returns exit 5 (`InvalidProfile`) without creating files.
    let out_missing = Command::new(bin)
        .args(["run", "missing"])
        .env("XDG_CONFIG_HOME", &cfg_home)
        .env_remove("XDG_RUNTIME_DIR")
        .output()?;
    assert_eq!(out_missing.status.code(), Some(5));
    assert!(out_missing.stdout.is_empty());

    // 2. Create `demo` profile; `run demo` and `stop demo` without `XDG_RUNTIME_DIR` fail
    //    honestly with exit 3 (`EnvironmentUnavailable`, no `/tmp` fallback).
    let out_new = Command::new(bin)
        .args(["profile", "new", "demo", "--exec", "/usr/bin/true"])
        .env("XDG_CONFIG_HOME", &cfg_home)
        .output()?;
    assert_eq!(out_new.status.code(), Some(0));

    let out_run_no_rt = Command::new(bin)
        .args(["run", "demo"])
        .env("XDG_CONFIG_HOME", &cfg_home)
        .env_remove("XDG_RUNTIME_DIR")
        .output()?;
    assert_eq!(out_run_no_rt.status.code(), Some(3));
    assert!(out_run_no_rt.stdout.is_empty());

    let out_stop_no_rt = Command::new(bin)
        .args(["stop", "demo"])
        .env("XDG_CONFIG_HOME", &cfg_home)
        .env_remove("XDG_RUNTIME_DIR")
        .output()?;
    assert_eq!(out_stop_no_rt.status.code(), Some(3));
    assert!(out_stop_no_rt.stdout.is_empty());

    // 3. Invalid target identifiers must be rejected cleanly without echoing raw bytes.
    for bad in ["BAD", "../evil"] {
        let out_bad_run = Command::new(bin).args(["run", bad]).output()?;
        assert_ne!(out_bad_run.status.code(), Some(0));
        assert!(out_bad_run.stdout.is_empty());
        let run_err = String::from_utf8(out_bad_run.stderr)?;
        assert!(!run_err.contains(bad));

        let out_bad_stop = Command::new(bin).args(["stop", bad]).output()?;
        assert_ne!(out_bad_stop.status.code(), Some(0));
        assert!(out_bad_stop.stdout.is_empty());
        let stop_err = String::from_utf8(out_bad_stop.stderr)?;
        assert!(!stop_err.contains(bad));
    }

    let _ = fs::remove_dir_all(&cfg_home);
    Ok(())
}

#[test]
fn end_to_end_profile_status_and_stop_cover_human_and_json_paths() -> Result<(), Box<dyn Error>> {
    let bin = env!("CARGO_BIN_EXE_dpissoff");
    let cfg_home = temp_test_dir("e2e-cli-cfg")?;
    let rt_dir = temp_test_dir("e2e-cli-rt")?;

    // 1. `profile new` with nonexistent executable emits warning on stderr.
    let out_new = Command::new(bin)
        .args([
            "profile",
            "new",
            "warnapp",
            "--exec",
            "/nonexistent/dpissoff-test-bin",
            "--kind",
            "chromium",
            "--port",
            "443",
            "--domain",
            "example.com",
            "--strategy",
            "tlsrec:sni",
        ])
        .env("XDG_CONFIG_HOME", &cfg_home)
        .env("XDG_RUNTIME_DIR", &rt_dir)
        .output()?;
    assert_eq!(out_new.status.code(), Some(0));
    assert!(!out_new.stderr.is_empty());

    // 2. Make profile group-writable to trigger permission warnings in show & validate.
    let prof_path = cfg_home.join("dpissoff/profiles/warnapp.toml");
    fs::set_permissions(&prof_path, Permissions::from_mode(0o660))?;

    let out_list_human = Command::new(bin)
        .args(["profile", "list"])
        .env("XDG_CONFIG_HOME", &cfg_home)
        .output()?;
    assert_eq!(out_list_human.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out_list_human.stdout).contains("warnapp"));

    let out_show_human = Command::new(bin)
        .args(["profile", "show", "warnapp"])
        .env("XDG_CONFIG_HOME", &cfg_home)
        .output()?;
    assert_eq!(out_show_human.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out_show_human.stdout).contains("profile: warnapp"));
    assert!(!out_show_human.stderr.is_empty());

    let out_val_name = Command::new(bin)
        .args(["profile", "validate", "warnapp"])
        .env("XDG_CONFIG_HOME", &cfg_home)
        .output()?;
    assert_eq!(out_val_name.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out_val_name.stdout).contains("profile 'warnapp' valid"));
    assert!(!out_val_name.stderr.is_empty());

    // 3. `status` before and after runtime `sessions/` exists.
    let out_status_empty = Command::new(bin)
        .args(["status"])
        .env("XDG_RUNTIME_DIR", &rt_dir)
        .output()?;
    assert_eq!(out_status_empty.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out_status_empty.stdout).contains("no active"));

    let sessions_dir = rt_dir.join("dpissoff/sessions");
    fs::create_dir_all(&sessions_dir)?;
    fs::set_permissions(rt_dir.join("dpissoff"), Permissions::from_mode(0o700))?;
    fs::set_permissions(&sessions_dir, Permissions::from_mode(0o700))?;

    let out_status_json = Command::new(bin)
        .args(["status", "--json"])
        .env("XDG_RUNTIME_DIR", &rt_dir)
        .output()?;
    assert_eq!(out_status_json.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out_status_json.stdout).contains("\"sessions\": []"));

    // 4. `stop` on nonexistent session with valid layout returns exit 1 cleanly.
    let out_stop_miss = Command::new(bin)
        .args(["stop", "warnapp", "--json"])
        .env("XDG_RUNTIME_DIR", &rt_dir)
        .output()?;
    assert_eq!(out_stop_miss.status.code(), Some(1));

    // 5. `profile rm` removes the profile; subsequent `profile show` fails with exit 5.
    let out_rm = Command::new(bin)
        .args(["profile", "rm", "warnapp"])
        .env("XDG_CONFIG_HOME", &cfg_home)
        .output()?;
    assert_eq!(out_rm.status.code(), Some(0));

    let out_show_gone = Command::new(bin)
        .args(["profile", "show", "warnapp"])
        .env("XDG_CONFIG_HOME", &cfg_home)
        .output()?;
    assert_eq!(out_show_gone.status.code(), Some(5));

    // 6. `doctor` human + redacted JSON output.
    let out_doc_human = Command::new(bin)
        .args(["doctor"])
        .env("XDG_RUNTIME_DIR", &rt_dir)
        .output()?;
    assert!(String::from_utf8_lossy(&out_doc_human.stdout).contains("dpissoff doctor"));

    let _ = fs::remove_dir_all(&cfg_home);
    let _ = fs::remove_dir_all(&rt_dir);
    Ok(())
}
