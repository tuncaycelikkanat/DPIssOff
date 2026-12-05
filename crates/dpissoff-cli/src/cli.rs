use std::ffi::OsStr;

use dpissoff_core::{APP_NAME, CoreError, CoreResult, SLOGAN, VERSION};

/// Supported CLI commands in Milestone 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    /// Print concise CLI help text.
    Help,
    /// Print binary name and workspace version.
    Version,
}

/// Parses OS-native CLI arguments after the program name (`argv[1..]`) without
/// lossy UTF-8 conversion.
///
/// Non-UTF-8 arguments and unknown flags return safe static error messages so
/// untrusted bytes or terminal control sequences are never reflected to `stderr`.
pub fn parse_args<I, S>(args: I) -> CoreResult<Command>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut iter = args.into_iter();
    let Some(first) = iter.next() else {
        return Err(CoreError::InvalidArgument(
            "no arguments provided (try '--help')".to_owned(),
        ));
    };

    let Some(arg) = first.as_ref().to_str() else {
        return Err(CoreError::InvalidArgument(
            "non-UTF-8 argument is not supported (try '--help')".to_owned(),
        ));
    };

    match arg {
        "-h" | "--help" => {
            if iter.next().is_some() {
                return Err(CoreError::InvalidArgument(
                    "unexpected trailing arguments after '--help'".to_owned(),
                ));
            }
            Ok(Command::Help)
        }
        "-V" | "--version" => {
            if iter.next().is_some() {
                return Err(CoreError::InvalidArgument(
                    "unexpected trailing arguments after '--version'".to_owned(),
                ));
            }
            Ok(Command::Version)
        }
        "run" => Err(CoreError::NotImplemented("run")),
        "stop" => Err(CoreError::NotImplemented("stop")),
        "status" => Err(CoreError::NotImplemented("status")),
        "profile" => Err(CoreError::NotImplemented("profile")),
        "doctor" => Err(CoreError::NotImplemented("doctor")),
        _ => Err(CoreError::InvalidArgument(
            "unrecognized option or command (try '--help')".to_owned(),
        )),
    }
}

/// Returns concise Milestone 1 help output.
#[must_use]
pub fn help_text() -> String {
    format!(
        "\
{APP_NAME} {VERSION} - {SLOGAN}
Application-selective DPI circumvention for Linux (workspace foundation build).

Usage:
  {APP_NAME} --help | -h
  {APP_NAME} --version | -V

Options:
  -h, --help       Print this help message and exit
  -V, --version    Print version information and exit

Status:
  Milestone 1 foundation build. Session, launcher, and proxy subcommands are not implemented yet."
    )
}

/// Returns canonical `--version` output.
#[must_use]
pub fn version_text() -> String {
    format!("{APP_NAME} {VERSION}")
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use dpissoff_core::{CoreError, ExitCode};

    use super::{Command, help_text, parse_args, version_text};

    #[test]
    fn parses_help_and_version_flags() {
        assert_eq!(parse_args(["--help"]), Ok(Command::Help));
        assert_eq!(parse_args(["-h"]), Ok(Command::Help));
        assert_eq!(parse_args(["--version"]), Ok(Command::Version));
        assert_eq!(parse_args(["-V"]), Ok(Command::Version));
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

        let trailing = parse_args(["--help", "--extra"]);
        assert!(matches!(trailing, Err(CoreError::InvalidArgument(_))));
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
        for sub in ["run", "stop", "status", "profile", "doctor"] {
            let res = parse_args([sub]);
            assert_eq!(res, Err(CoreError::NotImplemented(sub)));
            if let Err(err) = res {
                assert_eq!(err.exit_code(), ExitCode::RuntimeError);
            }
        }
    }

    #[test]
    fn help_and_version_texts_match_cargo_metadata() {
        let expected_version = env!("CARGO_PKG_VERSION");
        let help = help_text();
        assert!(help.contains("dpissoff"));
        assert!(help.contains(expected_version));
        assert!(help.contains("Mind your own packets."));
        assert!(help.contains("not implemented yet"));

        assert_eq!(version_text(), format!("dpissoff {expected_version}"));
    }
}
