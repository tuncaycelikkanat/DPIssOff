#![forbid(unsafe_code)]
//! CLI entry point for `dpissoff` (Milestone 1 foundation).

mod cli;

use std::io::Write;
use std::process::ExitCode;

use dpissoff_core::ExitCode as CoreExitCode;

use crate::cli::{Command, help_text, parse_args, version_text};

fn run() -> CoreExitCode {
    match parse_args(
        std::env::args_os()
            .skip(1)
            .map(|arg| arg.to_string_lossy().into_owned()),
    ) {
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
