//! Secure rootless runtime directory and session metadata persistence (`REQ-V2-S02`, `0700`/`0600`).

use std::ffi::{OsStr, OsString};
use std::fs::{self, DirBuilder, Metadata, OpenOptions, Permissions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use dpissoff_core::session::{MAX_SESSION_METADATA_BYTES, SessionId, SessionMetadata};
use dpissoff_core::{CoreError, CoreResult, ensure_non_root_euid, parse_proc_status_euid};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Reads `/proc/self/status`, enforces non-root execution (`euid != 0`), and
/// returns the verified non-zero effective UID (`REQ-V2-S01`).
pub fn current_non_root_euid() -> CoreResult<u32> {
    let status = fs::read_to_string("/proc/self/status").ok();
    let euid = status.as_deref().and_then(parse_proc_status_euid);
    ensure_non_root_euid(euid)?;
    euid.ok_or(CoreError::PrivilegeCheckFailed)
}

/// Validated runtime directory layout rooted inside `$XDG_RUNTIME_DIR`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimePaths {
    base_dir: PathBuf,
    runtime_root: PathBuf,
    sessions_dir: PathBuf,
}

impl RuntimePaths {
    /// Resolves and validates `XDG_RUNTIME_DIR` from the current process environment.
    /// Rejects missing, empty, relative, or traversal paths with **no `/tmp` fallback**.
    pub fn from_env() -> CoreResult<Self> {
        Self::from_env_os(std::env::var_os("XDG_RUNTIME_DIR"))
    }

    /// Validates a raw `XDG_RUNTIME_DIR` environment value with **no `/tmp` fallback**.
    pub fn from_env_os(raw: Option<OsString>) -> CoreResult<Self> {
        let value = raw.ok_or_else(|| {
            CoreError::RuntimeDirectory(
                "XDG_RUNTIME_DIR is not set; refusing unsafe /tmp fallback".to_owned(),
            )
        })?;
        if value.is_empty() {
            return Err(CoreError::RuntimeDirectory(
                "XDG_RUNTIME_DIR is empty; refusing unsafe /tmp fallback".to_owned(),
            ));
        }
        Self::from_base_dir(PathBuf::from(value))
    }

    /// Validates an explicit base runtime directory (`$XDG_RUNTIME_DIR`) and
    /// computes `<base>/dpissoff` and `<base>/dpissoff/sessions`.
    pub fn from_base_dir(base_dir: PathBuf) -> CoreResult<Self> {
        validate_base_dir(&base_dir)?;
        let runtime_root = base_dir.join("dpissoff");
        let sessions_dir = runtime_root.join("sessions");
        Ok(Self {
            base_dir,
            runtime_root,
            sessions_dir,
        })
    }

    /// Returns the validated `$XDG_RUNTIME_DIR` base path.
    #[must_use]
    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }

    /// Returns `<base>/dpissoff`.
    #[must_use]
    pub fn runtime_root(&self) -> &Path {
        &self.runtime_root
    }

    /// Returns `<base>/dpissoff/sessions`.
    #[must_use]
    pub fn sessions_dir(&self) -> &Path {
        &self.sessions_dir
    }

    /// Returns `<base>/dpissoff/sessions/<session-id>.json`.
    #[must_use]
    pub fn session_file(&self, session_id: &SessionId) -> PathBuf {
        self.sessions_dir.join(session_id.metadata_filename())
    }
}

/// Secure runtime filesystem store enforcing `0700` directories, `0600` session
/// metadata files, owner matching, symlink rejection, and atomic writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeStore {
    paths: RuntimePaths,
    expected_uid: u32,
}

impl RuntimeStore {
    /// Constructs a [`RuntimeStore`] using `XDG_RUNTIME_DIR` and verified non-root EUID.
    pub fn from_env() -> CoreResult<Self> {
        let paths = RuntimePaths::from_env()?;
        Self::with_paths(paths)
    }

    /// Constructs a [`RuntimeStore`] with explicit validated [`RuntimePaths`] and verified non-root EUID.
    pub fn with_paths(paths: RuntimePaths) -> CoreResult<Self> {
        let uid = current_non_root_euid()?;
        Self::with_paths_and_uid(paths, uid)
    }

    /// Constructs a [`RuntimeStore`] with an explicit non-root expected UID.
    pub fn with_paths_and_uid(paths: RuntimePaths, expected_uid: u32) -> CoreResult<Self> {
        ensure_non_root_euid(Some(expected_uid))?;
        Ok(Self {
            paths,
            expected_uid,
        })
    }

    /// Returns the validated [`RuntimePaths`].
    #[must_use]
    pub const fn paths(&self) -> &RuntimePaths {
        &self.paths
    }

    /// Returns the expected owner UID enforced on runtime directories and session files.
    #[must_use]
    pub const fn expected_uid(&self) -> u32 {
        self.expected_uid
    }

    /// Verifies `$XDG_RUNTIME_DIR` and creates/verifies `dpissoff/` and
    /// `dpissoff/sessions/` with mode `0700`, current owner UID, and zero symlinks.
    pub fn ensure_layout(&self) -> CoreResult<()> {
        verify_existing_base_dir(self.paths.base_dir())?;
        ensure_private_dir(self.paths.runtime_root(), self.expected_uid)?;
        ensure_private_dir(self.paths.sessions_dir(), self.expected_uid)?;
        Ok(())
    }

    /// Atomically writes validated session metadata to `<sessions>/<session-id>.json`
    /// with permissions `0600` (`O_CREAT | O_EXCL` temp file -> `write_all` -> `sync_all` -> `rename`).
    pub fn write_session(&self, metadata: &SessionMetadata) -> CoreResult<PathBuf> {
        let json = metadata.to_json_pretty()?;
        self.ensure_layout()?;

        let target = self.paths.session_file(metadata.session_id());
        match fs::symlink_metadata(&target) {
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(_) => {
                return Err(CoreError::FilesystemSecurity(
                    "failed to inspect existing session metadata path".to_owned(),
                ));
            }
            Ok(meta) => {
                verify_regular_private_file(&meta, self.expected_uid)?;
            }
        }

        let tmp_path = self.unique_temp_path(metadata.session_id());
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|_| {
                CoreError::FilesystemSecurity(
                    "failed to create private temporary session file".to_owned(),
                )
            })?;

        let write_res = (|| -> CoreResult<()> {
            file.set_permissions(Permissions::from_mode(0o600))
                .map_err(|_| {
                    CoreError::FilesystemSecurity(
                        "failed to enforce 0600 mode on temporary session file".to_owned(),
                    )
                })?;
            let tmp_meta = fs::symlink_metadata(&tmp_path).map_err(|_| {
                CoreError::FilesystemSecurity("failed to stat temporary session file".to_owned())
            })?;
            verify_regular_private_file(&tmp_meta, self.expected_uid)?;

            file.write_all(json.as_bytes()).map_err(|_| {
                CoreError::FilesystemSecurity("failed to write session metadata bytes".to_owned())
            })?;
            file.sync_all().map_err(|_| {
                CoreError::FilesystemSecurity("failed to sync session metadata to disk".to_owned())
            })?;
            Ok(())
        })();

        drop(file);
        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }

        if fs::rename(&tmp_path, &target).is_err() {
            let _ = fs::remove_file(&tmp_path);
            return Err(CoreError::FilesystemSecurity(
                "failed to atomically install session metadata file".to_owned(),
            ));
        }

        Ok(target)
    }

    /// Safely reads and validates `<sessions>/<session-id>.json`, rejecting symlinks,
    /// wrong owners, group/world-accessible modes, oversized payloads, and schema mismatches.
    pub fn read_session(&self, session_id: &SessionId) -> CoreResult<SessionMetadata> {
        self.ensure_layout()?;
        let target = self.paths.session_file(session_id);
        let lstat_meta = match fs::symlink_metadata(&target) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(CoreError::InvalidMetadata(
                    "session metadata file does not exist".to_owned(),
                ));
            }
            Err(_) => {
                return Err(CoreError::FilesystemSecurity(
                    "failed to inspect session metadata file".to_owned(),
                ));
            }
        };

        verify_regular_private_file(&lstat_meta, self.expected_uid)?;
        if lstat_meta.len() > MAX_SESSION_METADATA_BYTES as u64 {
            return Err(CoreError::InvalidMetadata(format!(
                "session metadata file exceeds {MAX_SESSION_METADATA_BYTES} bytes"
            )));
        }

        let file = fs::File::open(&target).map_err(|_| {
            CoreError::FilesystemSecurity("failed to open session metadata file".to_owned())
        })?;
        let opened_meta = file.metadata().map_err(|_| {
            CoreError::FilesystemSecurity("failed to stat opened session metadata file".to_owned())
        })?;
        verify_regular_private_file(&opened_meta, self.expected_uid)?;

        if lstat_meta.dev() != opened_meta.dev() || lstat_meta.ino() != opened_meta.ino() {
            return Err(CoreError::FilesystemSecurity(
                "session metadata path changed between lstat and open".to_owned(),
            ));
        }

        let mut content = String::new();
        let max_read = (MAX_SESSION_METADATA_BYTES as u64).saturating_add(1);
        file.take(max_read)
            .read_to_string(&mut content)
            .map_err(|_| {
                CoreError::InvalidMetadata("session metadata file is not valid UTF-8".to_owned())
            })?;

        let parsed = SessionMetadata::from_json_str(&content)?;
        if parsed.session_id() != session_id {
            return Err(CoreError::InvalidMetadata(
                "session metadata id does not match requested filename".to_owned(),
            ));
        }
        Ok(parsed)
    }

    /// Safely removes `<sessions>/<session-id>.json` after verifying directory and file boundaries.
    pub fn remove_session(&self, session_id: &SessionId) -> CoreResult<()> {
        self.ensure_layout()?;
        let target = self.paths.session_file(session_id);
        let meta = match fs::symlink_metadata(&target) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(CoreError::InvalidMetadata(
                    "session metadata file does not exist".to_owned(),
                ));
            }
            Err(_) => {
                return Err(CoreError::FilesystemSecurity(
                    "failed to inspect session metadata file before removal".to_owned(),
                ));
            }
        };
        verify_regular_private_file(&meta, self.expected_uid)?;
        fs::remove_file(&target).map_err(|_| {
            CoreError::FilesystemSecurity("failed to remove session metadata file".to_owned())
        })
    }

    fn unique_temp_path(&self, session_id: &SessionId) -> PathBuf {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        self.paths
            .sessions_dir
            .join(format!(".tmp-{session_id}-{pid}-{seq}.json"))
    }
}

fn validate_base_dir(base_dir: &Path) -> CoreResult<()> {
    let raw_str = os_str_to_safe_str(base_dir.as_os_str())?;
    if raw_str.is_empty() || !base_dir.is_absolute() {
        return Err(CoreError::RuntimeDirectory(
            "XDG_RUNTIME_DIR must be a non-empty absolute path".to_owned(),
        ));
    }
    for component in base_dir.components() {
        if matches!(component, Component::ParentDir) {
            return Err(CoreError::RuntimeDirectory(
                "XDG_RUNTIME_DIR must not contain '..' traversal segments".to_owned(),
            ));
        }
    }
    Ok(())
}

fn os_str_to_safe_str(raw: &OsStr) -> CoreResult<&str> {
    let s = raw.to_str().ok_or_else(|| {
        CoreError::RuntimeDirectory("XDG_RUNTIME_DIR must be valid UTF-8".to_owned())
    })?;
    if s.as_bytes().contains(&0) || s.chars().any(char::is_control) {
        return Err(CoreError::RuntimeDirectory(
            "XDG_RUNTIME_DIR must not contain NUL or control characters".to_owned(),
        ));
    }
    Ok(s)
}

fn verify_existing_base_dir(base_dir: &Path) -> CoreResult<()> {
    let meta = fs::symlink_metadata(base_dir).map_err(|_| {
        CoreError::RuntimeDirectory(
            "XDG_RUNTIME_DIR directory does not exist or cannot be inspected".to_owned(),
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(CoreError::FilesystemSecurity(
            "XDG_RUNTIME_DIR must be a real directory, not a symlink".to_owned(),
        ));
    }
    Ok(())
}

fn ensure_private_dir(path: &Path, expected_uid: u32) -> CoreResult<()> {
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == ErrorKind::NotFound => {
            match DirBuilder::new().mode(0o700).create(path) {
                Ok(()) => {}
                Err(create_err) if create_err.kind() == ErrorKind::AlreadyExists => {}
                Err(_) => {
                    return Err(CoreError::FilesystemSecurity(
                        "failed to create private 0700 runtime directory".to_owned(),
                    ));
                }
            }
            let created_meta = fs::symlink_metadata(path).map_err(|_| {
                CoreError::FilesystemSecurity(
                    "failed to verify newly created runtime directory".to_owned(),
                )
            })?;
            verify_private_dir_meta(&created_meta, expected_uid)
        }
        Err(_) => Err(CoreError::FilesystemSecurity(
            "failed to inspect runtime directory metadata".to_owned(),
        )),
        Ok(existing) => verify_private_dir_meta(&existing, expected_uid),
    }
}

fn verify_private_dir_meta(meta: &Metadata, expected_uid: u32) -> CoreResult<()> {
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(CoreError::FilesystemSecurity(
            "runtime directory must be a real directory, not a symlink".to_owned(),
        ));
    }
    if meta.uid() != expected_uid {
        return Err(CoreError::FilesystemSecurity(
            "runtime directory is not owned by the current user".to_owned(),
        ));
    }
    if (meta.mode() & 0o077) != 0 {
        return Err(CoreError::FilesystemSecurity(
            "runtime directory permissions are too permissive (expected 0700)".to_owned(),
        ));
    }
    Ok(())
}

fn verify_regular_private_file(meta: &Metadata, expected_uid: u32) -> CoreResult<()> {
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(CoreError::FilesystemSecurity(
            "session metadata path must be a regular non-symlink file".to_owned(),
        ));
    }
    if meta.uid() != expected_uid {
        return Err(CoreError::FilesystemSecurity(
            "session metadata file is not owned by the current user".to_owned(),
        ));
    }
    if (meta.mode() & 0o077) != 0 {
        return Err(CoreError::FilesystemSecurity(
            "session metadata file permissions are too permissive (expected 0600)".to_owned(),
        ));
    }
    Ok(())
}
