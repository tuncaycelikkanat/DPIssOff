use std::error::Error;
use std::ffi::OsStr;
use std::process::{Command, Output};

fn run_cli<I, S>(args: I) -> Result<Output, Box<dyn Error>>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let bin = env!("CARGO_BIN_EXE_dpissoff");
    let output = Command::new(bin).args(args).output()?;
    Ok(output)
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
        assert!(stdout.contains("--help"));
        assert!(stdout.contains("--version"));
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
    for subcommand in ["run", "stop", "status", "profile", "doctor"] {
        let out = run_cli([subcommand])?;
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());

        let stderr = String::from_utf8(out.stderr)?;
        assert!(stderr.contains("not implemented"));
        assert!(stderr.contains(subcommand));
    }
    Ok(())
}
