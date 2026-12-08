use std::error::Error;
use std::fmt;

/// Deterministic CLI exit codes defined in `docs/MVP_SPECIFICATION.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ExitCode {
    /// Operation completed successfully.
    Success = 0,
    /// General runtime error, root rejection, or feature not implemented yet.
    RuntimeError = 1,
    /// Invalid CLI arguments or usage syntax.
    UsageError = 2,
    /// Required runtime environment (`systemd --user` / `cgroup v2`) unavailable.
    EnvironmentUnavailable = 3,
    /// Reserved for future Phase 7 helper authorization checks.
    ReservedHelper = 4,
    /// Configuration or profile validation error.
    ConfigError = 5,
    /// Single-instance or active profile session conflict.
    Conflict = 6,
}

impl ExitCode {
    /// Returns the raw POSIX-compatible exit status byte (`0..=6`).
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }
}

/// Minimal recoverable error model shared across `dpissoff-core` and `dpissoff-cli`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreError {
    /// Caller supplied invalid CLI arguments or usage syntax.
    InvalidArgument(String),
    /// Configuration or profile schema check failed.
    InvalidConfig(String),
    /// Planned MVP subcommand or workflow is not yet implemented in the current milestone.
    NotImplemented(&'static str),
    /// Execution as effective UID `0` is forbidden (`REQ-V2-S01`).
    RootForbidden,
    /// Effective UID verification could not be completed (fail-closed).
    PrivilegeCheckFailed,
    /// Configuration or profile schema version is unsupported.
    UnsupportedConfigVersion {
        /// Version integer encountered in input.
        found: u64,
        /// Version integer supported by this release.
        expected: u32,
    },
    /// Application profile failed validation (`docs/MVP_SPECIFICATION.md`).
    InvalidProfile(String),
    /// Session identifier failed strict format validation (`8` lowercase hex chars).
    InvalidSessionId(String),
    /// Resource or timeout budget is outside canonical bounds (`REQ-V2-S06`).
    InvalidResourceBudget(String),
    /// Persisted session metadata is malformed or violates invariants.
    InvalidMetadata(String),
    /// Runtime environment directory (`XDG_RUNTIME_DIR`) is missing or invalid.
    RuntimeDirectory(String),
    /// Runtime filesystem ownership or mode boundary check failed (`0700`/`0600`).
    FilesystemSecurity(String),
    /// A session with this identifier already exists on disk (`exit 6`).
    SessionAlreadyExists(String),
}

impl CoreError {
    /// Maps the error variant to its deterministic MVP [`ExitCode`].
    #[must_use]
    pub const fn exit_code(&self) -> ExitCode {
        match self {
            Self::InvalidArgument(_) => ExitCode::UsageError,
            Self::InvalidConfig(_)
            | Self::UnsupportedConfigVersion { .. }
            | Self::InvalidProfile(_)
            | Self::InvalidSessionId(_)
            | Self::InvalidResourceBudget(_)
            | Self::InvalidMetadata(_) => ExitCode::ConfigError,
            Self::RuntimeDirectory(_) => ExitCode::EnvironmentUnavailable,
            Self::SessionAlreadyExists(_) => ExitCode::Conflict,
            Self::NotImplemented(_)
            | Self::RootForbidden
            | Self::PrivilegeCheckFailed
            | Self::FilesystemSecurity(_) => ExitCode::RuntimeError,
        }
    }
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgument(msg) => write!(f, "invalid argument: {msg}"),
            Self::InvalidConfig(msg) => write!(f, "invalid configuration: {msg}"),
            Self::NotImplemented(feature) => {
                write!(
                    f,
                    "'{feature}' is not implemented in this development milestone"
                )
            }
            Self::RootForbidden => write!(f, "running dpissoff as root (euid == 0) is forbidden"),
            Self::PrivilegeCheckFailed => {
                write!(f, "failed to verify effective user id (fail-closed)")
            }
            Self::UnsupportedConfigVersion { found, expected } => write!(
                f,
                "unsupported schema version {found} (expected version {expected})"
            ),
            Self::InvalidProfile(msg) => write!(f, "invalid profile: {msg}"),
            Self::InvalidSessionId(msg) => write!(f, "invalid session id: {msg}"),
            Self::InvalidResourceBudget(msg) => write!(f, "invalid resource budget: {msg}"),
            Self::InvalidMetadata(msg) => write!(f, "invalid session metadata: {msg}"),
            Self::RuntimeDirectory(msg) => write!(f, "runtime directory error: {msg}"),
            Self::FilesystemSecurity(msg) => write!(f, "filesystem security error: {msg}"),
            Self::SessionAlreadyExists(msg) => write!(f, "session already exists: {msg}"),
        }
    }
}

impl Error for CoreError {}

/// Convenience result alias for pure core operations.
pub type CoreResult<T> = Result<T, CoreError>;
