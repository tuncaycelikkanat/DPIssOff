#![forbid(unsafe_code)]
//! CLI entry point for `dpissoff`.

use std::io::Write;
use std::process::ExitCode;

use dpissoff_cli::cli::{execute_command, parse_args};
use dpissoff_cli::runtime::current_non_root_euid;
use dpissoff_core::{CoreResult, ExitCode as CoreExitCode};

fn check_non_root() -> CoreResult<()> {
    let _uid = current_non_root_euid()?;
    Ok(())
}

fn run() -> CoreExitCode {
    if let Err(err) = check_non_root() {
        let mut err_out = std::io::stderr().lock();
        let _ = writeln!(err_out, "error: {err}");
        return err.exit_code();
    }

    match parse_args(std::env::args_os().skip(1)) {
        Ok(cmd) => {
            let outcome = execute_command(cmd);
            if !outcome.stderr.is_empty() {
                let mut err_out = std::io::stderr().lock();
                let _ = err_out.write_all(outcome.stderr.as_bytes());
            }
            if !outcome.stdout.is_empty() {
                let mut out = std::io::stdout().lock();
                if out.write_all(outcome.stdout.as_bytes()).is_err() {
                    return CoreExitCode::RuntimeError;
                }
            }
            outcome.exit_code
        }
        Err(err) => {
            let mut err_out = std::io::stderr().lock();
            let _ = writeln!(err_out, "error: {err}");
            err.exit_code()
        }
    }
}

fn main() -> ExitCode {
    ExitCode::from(run().code())
}
