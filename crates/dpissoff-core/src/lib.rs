#![forbid(unsafe_code)]
//! Pure, I/O-free core library foundation for DPIssOff.

pub mod error;

pub use error::{CoreError, CoreResult, ExitCode};

/// Canonical CLI binary name.
pub const APP_NAME: &str = "dpissoff";

/// Canonical project tagline.
pub const SLOGAN: &str = "Mind your own packets.";

/// Workspace crate version aligned with `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::{APP_NAME, CoreError, CoreResult, ExitCode, SLOGAN, VERSION};

    #[test]
    fn exit_codes_match_mvp_specification() {
        assert_eq!(ExitCode::Success.code(), 0);
        assert_eq!(ExitCode::RuntimeError.code(), 1);
        assert_eq!(ExitCode::UsageError.code(), 2);
        assert_eq!(ExitCode::EnvironmentUnavailable.code(), 3);
        assert_eq!(ExitCode::ReservedHelper.code(), 4);
        assert_eq!(ExitCode::ConfigError.code(), 5);
        assert_eq!(ExitCode::Conflict.code(), 6);
    }

    #[test]
    fn core_error_maps_to_expected_exit_code_and_message() {
        let arg_err = CoreError::InvalidArgument("--bogus".to_owned());
        assert_eq!(arg_err.exit_code(), ExitCode::UsageError);
        assert_eq!(arg_err.to_string(), "invalid argument: --bogus");

        let cfg_err = CoreError::InvalidConfig("bad bind address".to_owned());
        assert_eq!(cfg_err.exit_code(), ExitCode::ConfigError);
        assert_eq!(
            cfg_err.to_string(),
            "invalid configuration: bad bind address"
        );

        let unimpl = CoreError::NotImplemented("run");
        assert_eq!(unimpl.exit_code(), ExitCode::RuntimeError);
        assert!(unimpl.to_string().contains("not implemented"));
    }

    #[test]
    fn core_result_round_trips_ok_and_err() {
        let ok: CoreResult<u8> = Ok(42);
        assert_eq!(ok, Ok(42));
        let err: CoreResult<u8> = Err(CoreError::NotImplemented("status"));
        assert!(err.is_err());
    }

    #[test]
    fn project_metadata_constants_are_populated() {
        assert_eq!(APP_NAME, "dpissoff");
        assert_eq!(SLOGAN, "Mind your own packets.");
        assert_eq!(VERSION, "0.1.0-dev");
    }
}
