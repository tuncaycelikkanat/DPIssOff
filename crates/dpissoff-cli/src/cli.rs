use dpissoff_core::{APP_NAME, CoreError, CoreResult, SLOGAN, VERSION};

/// Supported CLI commands in Milestone 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    /// Print concise CLI help text.
    Help,
    /// Print binary name and workspace version.
    Version,
}

/// Parses CLI arguments after the program name (`argv[1..]`).
///
/// Unimplemented MVP subcommands return [`CoreError::NotImplemented`] rather
/// than silently succeeding. Unknown or missing arguments return
/// [`CoreError::InvalidArgument`].
pub fn parse_args<I, S>(args: I) -> CoreResult<Command>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut iter = args.into_iter();
    let Some(first) = iter.next() else {
        return Err(CoreError::InvalidArgument(
            "no arguments provided (try '--help')".to_owned(),
        ));
    };

    let arg = first.as_ref();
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
        other => Err(CoreError::InvalidArgument(format!(
            "unknown option or command '{other}' (try '--help')"
        ))),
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
    fn rejects_empty_and_unknown_arguments_with_usage_error() {
        let empty = parse_args(Vec::<&str>::new());
        assert!(matches!(empty, Err(CoreError::InvalidArgument(_))));
        if let Err(err) = empty {
            assert_eq!(err.exit_code(), ExitCode::UsageError);
        }

        let unknown = parse_args(["--nope"]);
        assert!(matches!(unknown, Err(CoreError::InvalidArgument(_))));
        if let Err(err) = unknown {
            assert_eq!(err.exit_code(), ExitCode::UsageError);
            assert!(err.to_string().contains("--nope"));
        }

        let trailing = parse_args(["--help", "--extra"]);
        assert!(matches!(trailing, Err(CoreError::InvalidArgument(_))));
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
    fn help_and_version_texts_match_project_identity() {
        let help = help_text();
        assert!(help.contains("dpissoff"));
        assert!(help.contains("Mind your own packets."));
        assert!(help.contains("not implemented yet"));

        assert_eq!(version_text(), "dpissoff 0.1.0-dev");
    }
}
