#![forbid(unsafe_code)]
//! Pure, I/O-free core library foundation for DPIssOff.

pub mod access;
pub mod config;
pub mod domain;
pub mod error;
pub mod http;
pub mod profile;
pub mod protocol;
pub mod resource;
pub mod session;
pub mod socks5;
pub mod ssrf;
pub mod strategy;
pub mod tls;
mod toml_util;

pub use error::{CoreError, CoreResult, ExitCode};

/// Canonical CLI binary name.
pub const APP_NAME: &str = "dpissoff";

/// Canonical project tagline.
pub const SLOGAN: &str = "Mind your own packets.";

/// Workspace crate version aligned with `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Extracts the effective UID (`euid`, 2nd column of Linux `Uid:` line) from
/// `/proc/self/status` contents without performing any OS calls or `unsafe`.
#[must_use]
pub fn parse_proc_status_euid(status: &str) -> Option<u32> {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut cols = rest.split_whitespace();
            let _ruid = cols.next()?;
            let euid = cols.next()?.parse::<u32>().ok()?;
            return Some(euid);
        }
    }
    None
}

/// Enforces `REQ-V2-S01` non-root execution (`euid != 0`), failing closed when
/// effective user verification fails.
pub fn ensure_non_root_euid(euid: Option<u32>) -> CoreResult<()> {
    match euid {
        Some(0) => Err(CoreError::RootForbidden),
        Some(_) => Ok(()),
        None => Err(CoreError::PrivilegeCheckFailed),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        APP_NAME, CoreError, CoreResult, ExitCode, SLOGAN, VERSION, ensure_non_root_euid,
        parse_proc_status_euid,
    };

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
        let arg_err = CoreError::InvalidArgument("usage error".to_owned());
        assert_eq!(arg_err.exit_code(), ExitCode::UsageError);
        assert_eq!(arg_err.to_string(), "invalid argument: usage error");

        let cfg_err = CoreError::InvalidConfig("bad bind address".to_owned());
        assert_eq!(cfg_err.exit_code(), ExitCode::ConfigError);
        assert_eq!(
            cfg_err.to_string(),
            "invalid configuration: bad bind address"
        );

        let unimpl = CoreError::NotImplemented("run");
        assert_eq!(unimpl.exit_code(), ExitCode::RuntimeError);
        assert!(unimpl.to_string().contains("not implemented"));

        assert_eq!(CoreError::RootForbidden.exit_code(), ExitCode::RuntimeError);
        assert!(CoreError::RootForbidden.to_string().contains("euid == 0"));

        assert_eq!(
            CoreError::PrivilegeCheckFailed.exit_code(),
            ExitCode::RuntimeError
        );
        assert!(
            CoreError::PrivilegeCheckFailed
                .to_string()
                .contains("fail-closed")
        );
    }

    #[test]
    fn core_result_round_trips_ok_and_err() {
        let ok: CoreResult<u8> = Ok(42);
        assert_eq!(ok, Ok(42));
        let err: CoreResult<u8> = Err(CoreError::NotImplemented("status"));
        assert!(err.is_err());
    }

    #[test]
    fn project_metadata_constants_match_cargo_pkg_metadata() {
        assert_eq!(APP_NAME, "dpissoff");
        assert_eq!(SLOGAN, "Mind your own packets.");
        assert_eq!(VERSION, env!("CARGO_PKG_VERSION"));
        assert!(!VERSION.is_empty());
    }

    #[test]
    fn proc_status_euid_parser_and_root_rejection_work_correctly() {
        let normal =
            "Name:\tdpissoff\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n";
        let euid_normal = parse_proc_status_euid(normal);
        assert_eq!(euid_normal, Some(1000));
        assert_eq!(ensure_non_root_euid(euid_normal), Ok(()));

        let root = "Uid:\t0\t0\t0\t0\n";
        let euid_root = parse_proc_status_euid(root);
        assert_eq!(euid_root, Some(0));
        assert_eq!(
            ensure_non_root_euid(euid_root),
            Err(CoreError::RootForbidden)
        );

        // Real UID 1000 but effective UID 0 (setuid binary) must be rejected.
        let setuid_root = "Uid:\t1000\t0\t0\t0\n";
        let euid_setuid = parse_proc_status_euid(setuid_root);
        assert_eq!(euid_setuid, Some(0));
        assert_eq!(
            ensure_non_root_euid(euid_setuid),
            Err(CoreError::RootForbidden)
        );

        assert_eq!(parse_proc_status_euid("Name:\tmissing\n"), None);
        assert_eq!(parse_proc_status_euid("Uid:\t1000\tbad\n"), None);
        assert_eq!(
            ensure_non_root_euid(None),
            Err(CoreError::PrivilegeCheckFailed)
        );
    }
}
