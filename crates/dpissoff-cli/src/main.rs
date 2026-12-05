#![forbid(unsafe_code)]
//! CLI entry point for `dpissoff` (Milestone 1 foundation).

mod cli;

use std::io::Write;
use std::process::ExitCode;

use dpissoff_core::{
    CoreResult, ExitCode as CoreExitCode, ensure_non_root_euid, parse_proc_status_euid,
};

use crate::cli::{Command, help_text, parse_args, version_text};

fn check_non_root() -> CoreResult<()> {
    let status = std::fs::read_to_string("/proc/self/status").ok();
    let euid = status.as_deref().and_then(parse_proc_status_euid);
    ensure_non_root_euid(euid)
}

fn run() -> CoreExitCode {
    if let Err(err) = check_non_root() {
        let mut err_out = std::io::stderr().lock();
        let _ = writeln!(err_out, "error: {err}");
        return err.exit_code();
    }

    match parse_args(std::env::args_os().skip(1)) {
        Ok(Command::Help) => {
            let mut out = std::io::stdout().lock();
            if writeln!(out, "{}", help_text()).is_err() {
                return CoreExitCode::RuntimeError;
            }
            CoreExitCode::Success
        }
        Ok(Command::Version) => {
            let mut out = std::io::stdout().lock();
            if writeln!(out, "{}", version_text()).is_err() {
                return CoreExitCode::RuntimeError;
            }
            CoreExitCode::Success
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
