use std::error::Error;
use std::process::{Command, Output};

fn run_cli(args: &[&str]) -> Result<Output, Box<dyn Error>> {
    let bin = env!("CARGO_BIN_EXE_dpissoff");
    let output = Command::new(bin).args(args).output()?;
    Ok(output)
}

#[test]
fn help_flag_succeeds_and_writes_to_stdout() -> Result<(), Box<dyn Error>> {
    for flag in ["--help", "-h"] {
        let out = run_cli(&[flag])?;
        assert_eq!(out.status.code(), Some(0));
        assert!(out.stderr.is_empty());

        let stdout = String::from_utf8(out.stdout)?;
        assert!(stdout.contains("dpissoff"));
        assert!(stdout.contains("Mind your own packets."));
        assert!(stdout.contains("--help"));
        assert!(stdout.contains("--version"));
    }
    Ok(())
}

#[test]
fn version_flag_succeeds_and_prints_workspace_version() -> Result<(), Box<dyn Error>> {
    for flag in ["--version", "-V"] {
        let out = run_cli(&[flag])?;
        assert_eq!(out.status.code(), Some(0));
        assert!(out.stderr.is_empty());

        let stdout = String::from_utf8(out.stdout)?;
        assert_eq!(stdout, "dpissoff 0.1.0-dev\n");
    }
    Ok(())
}

#[test]
fn unknown_argument_returns_usage_error_on_stderr() -> Result<(), Box<dyn Error>> {
    let out = run_cli(&["--unknown-flag"])?;
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());

    let stderr = String::from_utf8(out.stderr)?;
    assert!(stderr.contains("invalid argument"));
    assert!(stderr.contains("--unknown-flag"));
    Ok(())
}

#[test]
fn missing_arguments_returns_usage_error_on_stderr() -> Result<(), Box<dyn Error>> {
    let out = run_cli(&[])?;
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());

    let stderr = String::from_utf8(out.stderr)?;
    assert!(stderr.contains("invalid argument"));
    Ok(())
}

#[test]
fn unimplemented_subcommands_fail_honestly_on_stderr() -> Result<(), Box<dyn Error>> {
    for subcommand in ["run", "stop", "status", "profile", "doctor"] {
        let out = run_cli(&[subcommand])?;
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());

        let stderr = String::from_utf8(out.stderr)?;
        assert!(stderr.contains("not implemented"));
        assert!(stderr.contains(subcommand));
    }
    Ok(())
}
