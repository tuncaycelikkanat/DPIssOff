//! Secure rootless runtime directory and session metadata persistence
//! (`REQ-V2-S01`, `REQ-V2-I02`, `REQ-V2-F04`, `TEST-V2-I06`).
//!
//! # Race and Threat Model Notes
//! - Protects cross-UID boundaries (ownership verification, exact `0700`/`0600`
//!   directory/file modes without special bits, non-symlink enforcement via
//!   `symlink_metadata`, `fstat` (`file.metadata()`) on temp/read FDs, `create_new(true)`
//!   temp files, and atomic `hard_link` create-if-not-exists / `rename` update).
//! - Explicitly prevents `lstat`-vs-`open` target swaps (`dev`/`ino` check) on read.
//! - Same-UID local attackers share access to `$XDG_RUNTIME_DIR` and `sessions/`;
//!   isolating same-UID adversaries is outside the MVP threat model (`docs/THREAT_MODEL.md`).
//! - Concurrent lifecycle synchronization between same-UID `update_session` and
//!   `remove_session` calls, along with orphaned `.tmp-*` / stale session pruning,
//!   belongs to Milestone 5 (`T-V2-4.1`, `T-V2-4.2`). Best-effort temp-file cleanup
//!   on error paths intentionally avoids masking the primary failure.

use std::ffi::{OsStr, OsString};
use std::fs::{self, DirBuilder, File, Metadata, OpenOptions, Permissions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, SystemTime};

use dpissoff_core::session::{
    MAX_SESSION_METADATA_BYTES, ProcessIdentity, SessionId, SessionMetadata,
};
use dpissoff_core::{CoreError, CoreResult, ensure_non_root_euid, parse_proc_status_euid};
use rustix::fs::{FlockOperation, Mode, OFlags, flock, open as rustix_open};
use rustix::io::Errno;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Maximum number of OS-entropy session ID generation retries upon rare collision.
pub const MAX_SESSION_ID_RESERVATION_ATTEMPTS: usize = 8;
const LOCK_ACQUIRE_ATTEMPTS: usize = 100;
const LOCK_RETRY_DELAY: Duration = Duration::from_millis(5);

/// Exact POSIX mode bits required on runtime directories (`0700`, no special bits).
const REQUIRED_DIR_MODE: u32 = 0o700;
/// Exact POSIX mode bits required on session metadata files (`0600`, no special bits).
const REQUIRED_FILE_MODE: u32 = 0o600;
/// Mask covering `setuid`/`setgid`/`sticky` + `rwxrwxrwx`.
const FULL_MODE_MASK: u32 = 0o7777;

/// Reads `/proc/self/status`, enforces non-root execution (`euid != 0`), and
/// returns the verified non-zero effective UID (`REQ-V2-S01`).
pub fn current_non_root_euid() -> CoreResult<u32> {
    let status = fs::read_to_string("/proc/self/status").ok();
    let euid = status.as_deref().and_then(parse_proc_status_euid);
    ensure_non_root_euid(euid)?;
    euid.ok_or(CoreError::PrivilegeCheckFailed)
}

/// Generates a fresh [`SessionId`] backed by 4 OS-entropy bytes from `/dev/urandom`.
///
/// Fails closed if `/dev/urandom` cannot be opened or read.
/// Note: `SessionId` is strictly an operational label/scope suffix and is **not**
/// an authentication secret or proxy credential.
pub fn generate_session_id() -> CoreResult<SessionId> {
    let mut file = File::open("/dev/urandom").map_err(|_| {
        CoreError::RuntimeDirectory("failed to open /dev/urandom for session id generation".into())
    })?;
    let mut buf = [0_u8; 4];
    file.read_exact(&mut buf).map_err(|_| {
        CoreError::RuntimeDirectory("failed to read OS entropy from /dev/urandom".into())
    })?;
    Ok(SessionId::from_entropy_bytes(buf))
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

    /// Returns `<base>/dpissoff/sessions/.lifecycle.lock` used for kernel-enforced
    /// `flock(2)` lifecycle serialization.
    #[must_use]
    pub fn lifecycle_lock_file(&self) -> PathBuf {
        self.sessions_dir.join(".lifecycle.lock")
    }
}

/// Secure runtime filesystem store enforcing exact `0700` directories, exact `0600`
/// session metadata files, owner matching, symlink rejection, atomic creation without
/// silent overwrite, and verified updates (`REQ-V2-I02`, `REQ-V2-F04`).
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

    /// Constructs a [`RuntimeStore`] with explicit validated [`RuntimePaths`] and
    /// verified current non-root EUID.
    pub fn with_paths(paths: RuntimePaths) -> CoreResult<Self> {
        let uid = current_non_root_euid()?;
        Self::with_verified_uid(paths, uid)
    }

    fn with_verified_uid(paths: RuntimePaths, expected_uid: u32) -> CoreResult<Self> {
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

    /// Verifies `$XDG_RUNTIME_DIR` (`0700`, owned by `expected_uid`, real dir, ancestor
    /// chain, and `/proc/self/uid_map`) read-only without creating directories on disk.
    pub fn verify_base_dir_readonly(&self) -> CoreResult<()> {
        verify_existing_base_dir(self.paths.base_dir(), self.expected_uid)
    }

    /// Verifies runtime layout read-only without mutating disk:
    /// - Returns `Ok(false)` when `<base>/dpissoff` or `<base>/dpissoff/sessions` does not exist yet
    ///   (after validating `$XDG_RUNTIME_DIR` and any existing parent).
    /// - Returns `Ok(true)` when `sessions/` exists and passes `0700` non-symlink ownership checks.
    pub fn verify_existing_layout_readonly(&self) -> CoreResult<bool> {
        self.verify_base_dir_readonly()?;

        match fs::symlink_metadata(self.paths.runtime_root()) {
            Ok(meta) => verify_private_dir_meta(&meta, self.expected_uid)?,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
            Err(_) => {
                return Err(CoreError::FilesystemSecurity(
                    "failed to inspect runtime root directory metadata".to_owned(),
                ));
            }
        }

        match fs::symlink_metadata(self.paths.sessions_dir()) {
            Ok(meta) => {
                verify_private_dir_meta(&meta, self.expected_uid)?;
                Ok(true)
            }
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
            Err(_) => Err(CoreError::FilesystemSecurity(
                "failed to inspect runtime sessions directory metadata".to_owned(),
            )),
        }
    }

    /// Verifies `$XDG_RUNTIME_DIR` (`0700`, owned by `expected_uid`, real dir) and
    /// creates/verifies `dpissoff/` and `dpissoff/sessions/` (`0700`, owner-matched, non-symlink).
    pub fn ensure_layout(&self) -> CoreResult<()> {
        verify_existing_base_dir(self.paths.base_dir(), self.expected_uid)?;
        ensure_private_dir(self.paths.runtime_root(), self.expected_uid)?;
        ensure_private_dir(self.paths.sessions_dir(), self.expected_uid)?;
        Ok(())
    }

    /// Generates an OS-entropy [`SessionId`], constructs validated [`SessionMetadata`],
    /// and atomically reserves `<sessions>/<session-id>.json` via [`Self::create_session`],
    /// retrying up to [`MAX_SESSION_ID_RESERVATION_ATTEMPTS`] times if an ID collides.
    pub fn reserve_session<F>(&self, build_metadata: F) -> CoreResult<(SessionMetadata, PathBuf)>
    where
        F: FnMut(SessionId) -> CoreResult<SessionMetadata>,
    {
        self.reserve_session_with_generator(generate_session_id, build_metadata)
    }

    /// Reservation implementation parameterized by ID source for deterministic unit testing.
    pub(crate) fn reserve_session_with_generator<G, F>(
        &self,
        mut next_id: G,
        mut build_metadata: F,
    ) -> CoreResult<(SessionMetadata, PathBuf)>
    where
        G: FnMut() -> CoreResult<SessionId>,
        F: FnMut(SessionId) -> CoreResult<SessionMetadata>,
    {
        for _attempt in 0..MAX_SESSION_ID_RESERVATION_ATTEMPTS {
            let candidate_id = next_id()?;
            let metadata = build_metadata(candidate_id.clone())?;
            if metadata.session_id() != &candidate_id {
                return Err(CoreError::InvalidMetadata(
                    "session metadata builder returned mismatched session_id".to_owned(),
                ));
            }
            match self.create_session(&metadata) {
                Ok(path) => return Ok((metadata, path)),
                Err(CoreError::SessionAlreadyExists(_)) => continue,
                Err(err) => return Err(err),
            }
        }
        Err(CoreError::SessionAlreadyExists(
            "exhausted session id reservation attempts after repeated collisions".to_owned(),
        ))
    }

    /// Atomically creates a **new** `<sessions>/<session-id>.json` (`0600`) without
    /// overwriting any pre-existing record.
    ///
    /// Uses `create_new(true)` for the temporary file, `fstat` verification on the
    /// open descriptor, `sync_all()`, and POSIX `hard_link` + temp unlink so concurrent
    /// creators never overwrite each other (`CoreError::SessionAlreadyExists` -> `exit 6`).
    pub fn create_session(&self, metadata: &SessionMetadata) -> CoreResult<PathBuf> {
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
                return Err(CoreError::SessionAlreadyExists(
                    "session metadata file already exists".to_owned(),
                ));
            }
        }

        let (tmp_path, _, _) =
            self.write_private_temp_file(metadata.session_id(), json.as_bytes())?;
        let link_res = fs::hard_link(&tmp_path, &target);
        let _ = fs::remove_file(&tmp_path);

        match link_res {
            Ok(()) => Ok(target),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                Err(CoreError::SessionAlreadyExists(
                    "concurrent session creation claimed this session id".to_owned(),
                ))
            }
            Err(_) => Err(CoreError::FilesystemSecurity(
                "failed to atomically create session metadata file".to_owned(),
            )),
        }
    }

    /// Atomically updates an **existing** `<sessions>/<session-id>.json` after
    /// verifying filesystem security boundaries and session identity continuity
    /// (`profile_name`, `dpissoff_pid`, `dpissoff_start_time_ticks`, `scope_unit`),
    /// serialized with [`Self::acquire_session_lock`].
    pub fn update_session(&self, metadata: &SessionMetadata) -> CoreResult<PathBuf> {
        let _lock = self.acquire_session_lock(metadata.session_id())?;
        let existing = self.read_session_unlocked(metadata.session_id())?;
        if existing.profile_name() != metadata.profile_name()
            || existing.dpissoff_pid() != metadata.dpissoff_pid()
            || existing.dpissoff_start_time_ticks() != metadata.dpissoff_start_time_ticks()
            || existing.scope_unit() != metadata.scope_unit()
        {
            return Err(CoreError::InvalidMetadata(
                "session update rejected because immutable identity fields changed".to_owned(),
            ));
        }

        let json = metadata.to_json_pretty()?;
        let (tmp_path, _, _) =
            self.write_private_temp_file(metadata.session_id(), json.as_bytes())?;
        let target = self.paths.session_file(metadata.session_id());

        if fs::rename(&tmp_path, &target).is_err() {
            let _ = fs::remove_file(&tmp_path);
            return Err(CoreError::FilesystemSecurity(
                "failed to atomically replace existing session metadata file".to_owned(),
            ));
        }

        Ok(target)
    }

    /// Safely reads and validates `<sessions>/<session-id>.json`, rejecting symlinks,
    /// wrong owners, non-`0600` modes, oversized payloads, and schema mismatches.
    pub fn read_session(&self, session_id: &SessionId) -> CoreResult<SessionMetadata> {
        self.ensure_layout()?;
        self.read_session_unlocked(session_id)
    }

    /// Reads and validates `<sessions>/<session-id>.json`, returning `Ok(None)` when the
    /// file does not exist (e.g. removed concurrently) while still failing closed on
    /// security or metadata errors.
    pub fn read_session_if_exists(
        &self,
        session_id: &SessionId,
    ) -> CoreResult<Option<SessionMetadata>> {
        self.ensure_layout()?;
        self.read_session_unlocked_opt(session_id)
    }

    fn read_session_unlocked(&self, session_id: &SessionId) -> CoreResult<SessionMetadata> {
        match self.read_session_unlocked_opt(session_id)? {
            Some(meta) => Ok(meta),
            None => Err(CoreError::InvalidMetadata(
                "session metadata file does not exist".to_owned(),
            )),
        }
    }

    fn read_session_unlocked_opt(
        &self,
        session_id: &SessionId,
    ) -> CoreResult<Option<SessionMetadata>> {
        let target = self.paths.session_file(session_id);
        let (file, opened_meta) = match open_regular_file_readonly(
            &target,
            MAX_SESSION_METADATA_BYTES,
            self.expected_uid,
            false,
        ) {
            Ok(ok) => ok,
            Err(OpenReadonlyError::NotFound) => return Ok(None),
            Err(OpenReadonlyError::TooLarge) => {
                return Err(CoreError::InvalidMetadata(format!(
                    "session metadata file exceeds {MAX_SESSION_METADATA_BYTES} bytes"
                )));
            }
            Err(OpenReadonlyError::NotRegularOrSymlink) => {
                return Err(CoreError::FilesystemSecurity(
                    "session metadata path must be a regular non-symlink file".to_owned(),
                ));
            }
            Err(OpenReadonlyError::UntrustedOwner) => {
                return Err(CoreError::FilesystemSecurity(
                    "session metadata file is not owned by the current user".to_owned(),
                ));
            }
            Err(OpenReadonlyError::IoFailed) => {
                return Err(CoreError::FilesystemSecurity(
                    "failed to open session metadata file safely".to_owned(),
                ));
            }
        };

        verify_regular_private_file(&opened_meta, self.expected_uid)?;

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
        Ok(Some(parsed))
    }

    /// Safely removes `<sessions>/<session-id>.json` after acquiring the session lock and
    /// verifying regular non-symlink `0600` file boundaries.
    pub fn remove_session(&self, session_id: &SessionId) -> CoreResult<()> {
        if self.remove_session_if_exists(session_id)? {
            Ok(())
        } else {
            Err(CoreError::InvalidMetadata(
                "session metadata file does not exist".to_owned(),
            ))
        }
    }

    /// Safely removes `<sessions>/<session-id>.json` if present, returning `Ok(false)` when
    /// already absent. Serialized against concurrent `update_session` via lockfile.
    pub fn remove_session_if_exists(&self, session_id: &SessionId) -> CoreResult<bool> {
        let _lock = self.acquire_session_lock(session_id)?;
        let target = self.paths.session_file(session_id);
        let meta = match fs::symlink_metadata(&target) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
            Err(_) => {
                return Err(CoreError::FilesystemSecurity(
                    "failed to inspect session metadata file before removal".to_owned(),
                ));
            }
        };
        verify_regular_private_file(&meta, self.expected_uid)?;
        match fs::remove_file(&target) {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
            Err(_) => Err(CoreError::FilesystemSecurity(
                "failed to remove session metadata file".to_owned(),
            )),
        }
    }

    /// Removes `<sessions>/<session-id>.json` only if the locked record still belongs to
    /// `expected_owner`, preventing stale cleanup from deleting a replacement session.
    pub fn remove_session_if_identity_matches(
        &self,
        session_id: &SessionId,
        expected_owner: ProcessIdentity,
    ) -> CoreResult<bool> {
        let _lock = self.acquire_session_lock(session_id)?;
        let Some(current) = self.read_session_unlocked_opt(session_id)? else {
            return Ok(false);
        };
        if current.dpissoff_identity() != expected_owner {
            return Ok(false);
        }
        let target = self.paths.session_file(session_id);
        match fs::remove_file(&target) {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
            Err(_) => Err(CoreError::FilesystemSecurity(
                "failed to remove verified session metadata file".to_owned(),
            )),
        }
    }

    /// Removes a corrupt `<sessions>/<session-id>.json` **only** if it fails strict metadata
    /// parsing and passes `0600` regular non-symlink owner verification.
    pub fn remove_verified_corrupt_session(&self, session_id: &SessionId) -> CoreResult<bool> {
        let _lock = self.acquire_session_lock(session_id)?;
        match self.read_session_unlocked_opt(session_id) {
            Ok(Some(_)) => Ok(false),
            Ok(None) => Ok(false),
            Err(CoreError::InvalidMetadata(_)) => {
                let target = self.paths.session_file(session_id);
                let meta = match fs::symlink_metadata(&target) {
                    Ok(meta) => meta,
                    Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
                    Err(_) => {
                        return Err(CoreError::FilesystemSecurity(
                            "failed to inspect corrupt session metadata file".to_owned(),
                        ));
                    }
                };
                verify_regular_private_file(&meta, self.expected_uid)?;
                match fs::remove_file(&target) {
                    Ok(()) => Ok(true),
                    Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
                    Err(_) => Err(CoreError::FilesystemSecurity(
                        "failed to remove corrupt session metadata file".to_owned(),
                    )),
                }
            }
            Err(err) => Err(err),
        }
    }

    /// Lists valid `<session-id>.json` entries inside `<sessions>/`, ignoring internal
    /// `.tmp-*` and `.lock-*` files and sorting deterministically.
    pub fn list_session_ids(&self) -> CoreResult<Vec<SessionId>> {
        self.ensure_layout()?;
        let entries = fs::read_dir(self.paths.sessions_dir()).map_err(|_| {
            CoreError::FilesystemSecurity("failed to read runtime sessions directory".to_owned())
        })?;
        let mut ids = Vec::new();
        for entry_res in entries {
            let entry = entry_res.map_err(|_| {
                CoreError::FilesystemSecurity(
                    "failed to iterate runtime sessions directory".to_owned(),
                )
            })?;
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            if name.starts_with('.') {
                continue;
            }
            if let Some(stem) = name.strip_suffix(".json") {
                if let Ok(id) = SessionId::parse(stem) {
                    ids.push(id);
                }
            }
        }
        ids.sort();
        Ok(ids)
    }

    /// Prunes verified `0600` regular `.tmp-<session-id>-*.json` orphan files older than
    /// `min_age`, refusing to unlink symlinks or files owned by other UIDs.
    pub fn prune_orphaned_temp_files(&self, min_age: Duration) -> CoreResult<usize> {
        self.ensure_layout()?;
        prune_orphaned_files_at(self.paths.sessions_dir(), self.expected_uid, min_age)
    }

    /// Acquires an exclusive kernel `flock(2)` lock on `<sessions>/.lifecycle.lock`,
    /// opened with `O_NOFOLLOW | O_CLOEXEC` and verified via `fstat` (`0600`, `expected_uid`).
    /// Kernel descriptor cleanup guarantees automatic release on crash or `SIGKILL`.
    pub fn acquire_session_lock(&self, _session_id: &SessionId) -> CoreResult<SessionFileLock> {
        self.ensure_layout()?;
        acquire_flock_at(&self.paths.lifecycle_lock_file(), self.expected_uid)
    }

    fn write_private_temp_file(
        &self,
        session_id: &SessionId,
        bytes: &[u8],
    ) -> CoreResult<(PathBuf, u64, u64)> {
        write_private_temp_at(
            self.paths.sessions_dir(),
            &format!(".tmp-{session_id}"),
            self.expected_uid,
            bytes,
        )
    }
}

pub(crate) fn write_private_temp_at(
    dir: &Path,
    prefix: &str,
    expected_uid: u32,
    bytes: &[u8],
) -> CoreResult<(PathBuf, u64, u64)> {
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_path = dir.join(format!("{prefix}-{pid}-{seq}.json"));

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(REQUIRED_FILE_MODE)
        .open(&tmp_path)
        .map_err(|_| {
            CoreError::FilesystemSecurity(
                "failed to create private temporary session file".to_owned(),
            )
        })?;

    let write_res = (|| -> CoreResult<(u64, u64)> {
        // Normalize mode only on our newly-created exclusive FD so a restrictive
        // process umask (e.g. 0177) cannot strip owner bits before verification.
        file.set_permissions(Permissions::from_mode(REQUIRED_FILE_MODE))
            .map_err(|_| {
                CoreError::FilesystemSecurity(
                    "failed to apply 0600 mode to temporary session file".to_owned(),
                )
            })?;
        let fd_meta = file.metadata().map_err(|_| {
            CoreError::FilesystemSecurity(
                "failed to stat open temporary session descriptor".to_owned(),
            )
        })?;
        verify_regular_private_file(&fd_meta, expected_uid)?;

        file.write_all(bytes).map_err(|_| {
            CoreError::FilesystemSecurity("failed to write session metadata bytes".to_owned())
        })?;
        file.sync_all().map_err(|_| {
            CoreError::FilesystemSecurity("failed to sync session metadata to disk".to_owned())
        })?;
        Ok((fd_meta.dev(), fd_meta.ino()))
    })();

    drop(file);
    match write_res {
        Ok((dev, ino)) => Ok((tmp_path, dev, ino)),
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            Err(err)
        }
    }
}

/// Exclusive kernel `flock(2)` lifecycle lock guard whose descriptor closes (and unlocks)
/// automatically on `Drop` or process termination.
#[derive(Debug)]
pub struct SessionFileLock {
    _file: File,
}

/// Reason why safe `O_NOFOLLOW | O_NONBLOCK` read-only file opening failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OpenReadonlyError {
    NotFound,
    NotRegularOrSymlink,
    UntrustedOwner,
    TooLarge,
    IoFailed,
}

/// Safely opens an existing regular file with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`,
/// verifies `fstat` regular-file status, ownership (`expected_uid` or optionally root `0`),
/// and byte size `<= max_bytes`, without blocking on FIFOs or traversing symlinks (`M6-F02`).
pub(crate) fn open_regular_file_readonly(
    path: &Path,
    max_bytes: usize,
    expected_uid: u32,
    allow_root_owner: bool,
) -> Result<(File, Metadata), OpenReadonlyError> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let fd = match rustix_open(path, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Err(OpenReadonlyError::NotFound),
        Err(Errno::LOOP | Errno::ISDIR | Errno::NXIO) => {
            return Err(OpenReadonlyError::NotRegularOrSymlink);
        }
        Err(_) => return Err(OpenReadonlyError::IoFailed),
    };

    let file = File::from(fd);
    let meta = file.metadata().map_err(|_| OpenReadonlyError::IoFailed)?;
    if !meta.is_file() {
        return Err(OpenReadonlyError::NotRegularOrSymlink);
    }
    let uid = meta.uid();
    if uid != expected_uid && !(allow_root_owner && uid == 0) {
        return Err(OpenReadonlyError::UntrustedOwner);
    }
    if meta.len() > max_bytes as u64 {
        return Err(OpenReadonlyError::TooLarge);
    }

    Ok((file, meta))
}

/// Acquires an exclusive non-blocking `flock(2)` on `lock_path` opened safely via
/// `O_CREATE | O_RDWR | O_NOFOLLOW | O_CLOEXEC` and verified `0600` regular non-symlink
/// owned by `expected_uid` (`M5-F01`).
pub(crate) fn acquire_flock_at(lock_path: &Path, expected_uid: u32) -> CoreResult<SessionFileLock> {
    let flags = OFlags::CREATE | OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mode = Mode::from_raw_mode(REQUIRED_FILE_MODE);
    let fd = rustix_open(lock_path, flags, mode).map_err(|_| {
        CoreError::FilesystemSecurity(
            "failed to open lockfile safely (symlink or permission failure)".to_owned(),
        )
    })?;
    let file = File::from(fd);

    let meta = file.metadata().map_err(|_| {
        CoreError::FilesystemSecurity("failed to stat opened lifecycle lockfile".to_owned())
    })?;
    if !meta.is_file() || meta.uid() != expected_uid || (meta.mode() & 0o7077) != 0 {
        return Err(CoreError::FilesystemSecurity(
            "lifecycle lockfile must be a private regular file owned by current user".to_owned(),
        ));
    }
    if (meta.mode() & FULL_MODE_MASK) != REQUIRED_FILE_MODE {
        file.set_permissions(Permissions::from_mode(REQUIRED_FILE_MODE))
            .map_err(|_| {
                CoreError::FilesystemSecurity(
                    "failed to enforce 0600 permissions on lifecycle lockfile".to_owned(),
                )
            })?;
    }
    let verified_meta = file.metadata().map_err(|_| {
        CoreError::FilesystemSecurity("failed to re-stat lifecycle lockfile".to_owned())
    })?;
    verify_regular_private_file(&verified_meta, expected_uid)?;

    for _attempt in 0..LOCK_ACQUIRE_ATTEMPTS {
        match flock(&file, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => return Ok(SessionFileLock { _file: file }),
            Err(Errno::WOULDBLOCK) => thread::sleep(LOCK_RETRY_DELAY),
            Err(_) => {
                return Err(CoreError::FilesystemSecurity(
                    "failed to acquire kernel flock on lifecycle lockfile".to_owned(),
                ));
            }
        }
    }

    Err(CoreError::FilesystemSecurity(
        "timed out waiting for concurrent lifecycle lock".to_owned(),
    ))
}

/// Abstract session persistence backend for [`crate::session::SessionManager`] and
/// offline concurrency tests.
pub trait SessionStorage: Send + Sync {
    /// Lists known session IDs in deterministic order.
    fn list_session_ids(&self) -> CoreResult<Vec<SessionId>>;

    /// Reads and validates a session record if present (`Ok(None)` when absent).
    fn read_session_if_exists(&self, session_id: &SessionId)
    -> CoreResult<Option<SessionMetadata>>;

    /// Atomically updates an existing session record while preserving identity fields.
    fn update_session(&self, metadata: &SessionMetadata) -> CoreResult<PathBuf>;

    /// Removes a session record if present, returning `true` if deleted.
    fn remove_session_if_exists(&self, session_id: &SessionId) -> CoreResult<bool>;

    /// Removes a session record only if its stored owner matches `expected_owner`.
    fn remove_session_if_identity_matches(
        &self,
        session_id: &SessionId,
        expected_owner: ProcessIdentity,
    ) -> CoreResult<bool>;

    /// Removes a session file that fails schema/UTF-8 parsing while still passing `0600`
    /// non-symlink ownership verification.
    fn remove_verified_corrupt_session(&self, session_id: &SessionId) -> CoreResult<bool>;

    /// Prunes orphaned temporary session files older than `min_age`.
    fn prune_orphaned_temp_files(&self, min_age: Duration) -> CoreResult<usize>;
}

impl SessionStorage for RuntimeStore {
    fn list_session_ids(&self) -> CoreResult<Vec<SessionId>> {
        Self::list_session_ids(self)
    }

    fn read_session_if_exists(
        &self,
        session_id: &SessionId,
    ) -> CoreResult<Option<SessionMetadata>> {
        Self::read_session_if_exists(self, session_id)
    }

    fn update_session(&self, metadata: &SessionMetadata) -> CoreResult<PathBuf> {
        Self::update_session(self, metadata)
    }

    fn remove_session_if_exists(&self, session_id: &SessionId) -> CoreResult<bool> {
        Self::remove_session_if_exists(self, session_id)
    }

    fn remove_session_if_identity_matches(
        &self,
        session_id: &SessionId,
        expected_owner: ProcessIdentity,
    ) -> CoreResult<bool> {
        Self::remove_session_if_identity_matches(self, session_id, expected_owner)
    }

    fn remove_verified_corrupt_session(&self, session_id: &SessionId) -> CoreResult<bool> {
        Self::remove_verified_corrupt_session(self, session_id)
    }

    fn prune_orphaned_temp_files(&self, min_age: Duration) -> CoreResult<usize> {
        Self::prune_orphaned_temp_files(self, min_age)
    }
}

fn age_meets_threshold(modified: Option<SystemTime>, min_age: Duration) -> bool {
    if min_age.is_zero() {
        return true;
    }
    let Some(mtime) = modified else {
        return false;
    };
    let Ok(elapsed) = SystemTime::now().duration_since(mtime) else {
        return false;
    };
    elapsed >= min_age
}

fn prune_orphaned_files_at(
    sessions_dir: &Path,
    expected_uid: u32,
    min_age: Duration,
) -> CoreResult<usize> {
    let entries = fs::read_dir(sessions_dir).map_err(|_| {
        CoreError::FilesystemSecurity("failed to read runtime sessions directory".to_owned())
    })?;
    let mut pruned = 0_usize;

    for entry_res in entries {
        let entry = entry_res.map_err(|_| {
            CoreError::FilesystemSecurity("failed to iterate runtime sessions directory".to_owned())
        })?;
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if !name.starts_with(".tmp-") || !name.ends_with(".json") {
            continue;
        }

        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(_) => {
                return Err(CoreError::FilesystemSecurity(
                    "failed to inspect orphaned temp session file".to_owned(),
                ));
            }
        };
        verify_regular_private_file(&meta, expected_uid)?;

        if !age_meets_threshold(meta.modified().ok(), min_age) {
            continue;
        }
        match fs::remove_file(&path) {
            Ok(()) => {
                pruned += 1;
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(_) => {
                return Err(CoreError::FilesystemSecurity(
                    "failed to prune orphaned temporary session file".to_owned(),
                ));
            }
        }
    }

    Ok(pruned)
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

fn verify_existing_base_dir(base_dir: &Path, expected_uid: u32) -> CoreResult<()> {
    let meta = match fs::symlink_metadata(base_dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Err(CoreError::RuntimeDirectory(
                "XDG_RUNTIME_DIR directory does not exist".to_owned(),
            ));
        }
        Err(_) => {
            return Err(CoreError::FilesystemSecurity(
                "XDG_RUNTIME_DIR directory cannot be inspected".to_owned(),
            ));
        }
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(CoreError::FilesystemSecurity(
            "XDG_RUNTIME_DIR must be a real directory, not a symlink".to_owned(),
        ));
    }
    if meta.uid() != expected_uid {
        return Err(CoreError::FilesystemSecurity(
            "XDG_RUNTIME_DIR is not owned by the current user".to_owned(),
        ));
    }
    if (meta.mode() & FULL_MODE_MASK) != REQUIRED_DIR_MODE {
        return Err(CoreError::FilesystemSecurity(
            "XDG_RUNTIME_DIR must have exact 0700 permissions".to_owned(),
        ));
    }
    let uid_map = fs::read_to_string("/proc/self/uid_map").map_err(|_| {
        CoreError::FilesystemSecurity("unable to inspect /proc/self/uid_map".to_owned())
    })?;
    if !validate_uid_map_for_user(&uid_map, expected_uid) {
        return Err(CoreError::FilesystemSecurity(
            "process /proc/self/uid_map is malformed or ambiguous for current user".to_owned(),
        ));
    }

    for ancestor in base_dir.ancestors().skip(1) {
        let anc_meta = fs::symlink_metadata(ancestor).map_err(|_| {
            CoreError::FilesystemSecurity(
                "XDG_RUNTIME_DIR ancestor directory cannot be inspected".to_owned(),
            )
        })?;
        if anc_meta.file_type().is_symlink() || !anc_meta.is_dir() {
            return Err(CoreError::FilesystemSecurity(
                "XDG_RUNTIME_DIR ancestor path must be a real directory, not a symlink".to_owned(),
            ));
        }
        check_ancestor_trust(anc_meta.uid(), anc_meta.mode(), expected_uid)?;
    }
    Ok(())
}

/// Strictly validates `/proc/self/uid_map` for `expected_uid`.
///
/// Rejects (`false`) empty maps, malformed lines, non-numeric fields, zero-length
/// mappings, `u32` range overflows, and maps where `expected_uid` is not covered.
fn validate_uid_map_for_user(uid_map: &str, expected_uid: u32) -> bool {
    const MAX_UID_SPACE: u64 = (u32::MAX as u64) + 1;

    let mut any_entry = false;
    let mut expected_uid_mapped = false;

    for line in uid_map.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let (Some(inside), Some(outside), Some(len)) = (parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        if parts.next().is_some() {
            return false;
        }
        let (Ok(inside_uid), Ok(outside_uid), Ok(range_len)) = (
            inside.parse::<u32>(),
            outside.parse::<u32>(),
            len.parse::<u32>(),
        ) else {
            return false;
        };
        if range_len == 0 {
            return false;
        }
        let inside_end = u64::from(inside_uid).saturating_add(u64::from(range_len));
        let outside_end = u64::from(outside_uid).saturating_add(u64::from(range_len));
        if inside_end > MAX_UID_SPACE || outside_end > MAX_UID_SPACE {
            return false;
        }

        any_entry = true;
        let inside_start = u64::from(inside_uid);
        let exp = u64::from(expected_uid);
        if exp >= inside_start && exp < inside_end {
            expected_uid_mapped = true;
        }
    }

    any_entry && expected_uid_mapped
}

/// Verifies ancestor directory ownership (`0` or `expected_uid`) and mode bits.
///
/// Ambiguous ownership states (including `overflowuid` in unmapped-root user namespaces,
/// which conflates host root `0` with all other unmapped host UIDs) fail closed.
fn check_ancestor_trust(anc_uid: u32, anc_mode: u32, expected_uid: u32) -> CoreResult<()> {
    let writable_by_group_or_other = (anc_mode & 0o022) != 0;
    let sticky = (anc_mode & 0o1000) != 0;
    if writable_by_group_or_other && !sticky {
        return Err(CoreError::FilesystemSecurity(
            "XDG_RUNTIME_DIR ancestor is group/world-writable without sticky bit".to_owned(),
        ));
    }
    if anc_uid != 0 && anc_uid != expected_uid {
        return Err(CoreError::FilesystemSecurity(
            "XDG_RUNTIME_DIR ancestor is owned by an untrusted UID".to_owned(),
        ));
    }
    Ok(())
}

pub(crate) fn ensure_private_dir(path: &Path, expected_uid: u32) -> CoreResult<()> {
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == ErrorKind::NotFound => {
            match DirBuilder::new().mode(REQUIRED_DIR_MODE).create(path) {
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

pub(crate) fn verify_private_dir_meta(meta: &Metadata, expected_uid: u32) -> CoreResult<()> {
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
    if (meta.mode() & FULL_MODE_MASK) != REQUIRED_DIR_MODE {
        return Err(CoreError::FilesystemSecurity(
            "runtime directory must have exact 0700 permissions".to_owned(),
        ));
    }
    Ok(())
}

pub(crate) fn verify_regular_private_file(meta: &Metadata, expected_uid: u32) -> CoreResult<()> {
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
    if (meta.mode() & FULL_MODE_MASK) != REQUIRED_FILE_MODE {
        return Err(CoreError::FilesystemSecurity(
            "session metadata file must have exact 0600 permissions".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

    use dpissoff_core::profile::ProfileName;
    use dpissoff_core::session::RawSessionMetadata;

    use super::*;

    fn temp_test_dir(tag: &str) -> Result<PathBuf, Box<dyn Error>> {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("dpissoff-unit-{tag}-{}-{seq}", std::process::id()));
        if dir.exists() {
            fs::remove_dir_all(&dir)?;
        }
        fs::create_dir_all(&dir)?;
        fs::set_permissions(&dir, Permissions::from_mode(0o700))?;
        Ok(dir)
    }

    fn build_sample(id: SessionId, profile: &str) -> CoreResult<SessionMetadata> {
        let pname = ProfileName::parse(profile)?;
        SessionMetadata::try_new(RawSessionMetadata {
            version: 1,
            scope_unit: id.scope_unit(&pname),
            session_id: id,
            profile_name: pname.as_str().to_owned(),
            dpissoff_pid: std::process::id(),
            dpissoff_start_time_ticks: 1000,
            app_pid: std::process::id() + 1,
            app_start_time_ticks: 1001,
            listen_v4: Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 41000)),
            listen_v6: None,
            started_at_unix: 1_760_000_000,
        })
    }

    #[test]
    fn rejects_wrong_expected_owner_uid_internally() -> Result<(), Box<dyn Error>> {
        let dir = temp_test_dir("owner-unit")?;
        let real_uid = current_non_root_euid()?;
        let other_uid = if real_uid == 1 { 2 } else { 1 };
        let paths = RuntimePaths::from_base_dir(dir.clone())?;
        let store = RuntimeStore::with_verified_uid(paths, other_uid)?;
        assert!(matches!(
            store.ensure_layout(),
            Err(CoreError::FilesystemSecurity(_))
        ));
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn with_verified_uid_rejects_root() {
        let paths = RuntimePaths::from_base_dir(PathBuf::from("/run/user/1000"));
        assert!(paths.is_ok());
        if let Ok(p) = paths {
            assert!(matches!(
                RuntimeStore::with_verified_uid(p, 0),
                Err(CoreError::RootForbidden)
            ));
        }
    }

    #[test]
    fn reserve_session_retries_on_collision_and_halts_at_limit() -> Result<(), Box<dyn Error>> {
        let dir = temp_test_dir("reserve-retry")?;
        let paths = RuntimePaths::from_base_dir(dir.clone())?;
        let store = RuntimeStore::with_paths(paths)?;

        let first = SessionId::parse("11111111")?;
        let second = SessionId::parse("22222222")?;
        let seeded = build_sample(first.clone(), "discord")?;
        store.create_session(&seeded)?;

        let calls = AtomicUsize::new(0);
        let (reserved, path) = store.reserve_session_with_generator(
            || {
                let idx = calls.fetch_add(1, AtomicOrdering::Relaxed);
                if idx == 0 {
                    Ok(first.clone())
                } else {
                    Ok(second.clone())
                }
            },
            |id| build_sample(id, "firefox"),
        )?;

        assert_eq!(reserved.session_id(), &second);
        assert_eq!(calls.load(AtomicOrdering::Relaxed), 2);
        assert!(path.exists());

        let exhausted = store
            .reserve_session_with_generator(|| Ok(first.clone()), |id| build_sample(id, "curl"));
        assert!(matches!(exhausted, Err(CoreError::SessionAlreadyExists(_))));

        // Builder returning a mismatched SessionId must fail immediately without creating a file.
        let mismatch = store.reserve_session_with_generator(
            || SessionId::parse("33333333"),
            |_ignored| build_sample(SessionId::parse("44444444")?, "discord"),
        );
        assert!(matches!(mismatch, Err(CoreError::InvalidMetadata(_))));
        assert!(
            !store
                .paths()
                .session_file(&SessionId::parse("44444444")?)
                .exists()
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn ancestor_trust_enforces_strict_ownership_uid_map_and_group_write_bits() {
        assert!(validate_uid_map_for_user(
            "         0          0 4294967295\n",
            1000
        ));
        assert!(validate_uid_map_for_user(
            "      1000       1000          1\n",
            1000
        ));

        // Fail closed on empty, malformed, non-numeric, zero-length, overflowing, or unmapped uid_maps.
        for bad_map in [
            "",
            "   \n\n",
            "1000 1000\n",
            "1000 1000 1 extra\n",
            "1000 not_a_num 1\n",
            "1000 1000 1\ngarbage_second_line\n",
            "1000 1000 0\n",
            "1000 1000 1\n2000 2000 0\n",
            "4294967295 1000 2\n",
            "1000 4294967295 2\n",
            // expected_uid (1000) is not mapped in this map -> ambiguous namespace state
            "2000 2000 1\n",
        ] {
            assert!(
                !validate_uid_map_for_user(bad_map, 1000),
                "expected fail-closed uid_map validation for {bad_map:?}"
            );
        }

        // Ambiguous / untrusted UIDs (including overflowuid 65534) must always fail closed,
        // even on sticky or 0755 directories.
        for untrusted_uid in [65_534_u32, 1001, 2000] {
            for mode in [0o755_u32, 0o1777] {
                assert!(matches!(
                    check_ancestor_trust(untrusted_uid, mode, 1000),
                    Err(CoreError::FilesystemSecurity(_))
                ));
            }
        }

        // Root (0) and expected_uid are trusted only when not group/world-writable without sticky bit.
        assert!(check_ancestor_trust(0, 0o755, 1000).is_ok());
        assert!(check_ancestor_trust(0, 0o1777, 1000).is_ok());
        assert!(check_ancestor_trust(1000, 0o700, 1000).is_ok());
        assert!(check_ancestor_trust(1000, 0o1775, 1000).is_ok());

        // Group/world-writable without sticky bit must always be rejected.
        assert!(matches!(
            check_ancestor_trust(0, 0o0777, 1000),
            Err(CoreError::FilesystemSecurity(_))
        ));
        assert!(matches!(
            check_ancestor_trust(1000, 0o0775, 1000),
            Err(CoreError::FilesystemSecurity(_))
        ));
    }

    #[test]
    fn lifecycle_flock_serializes_threads_and_open_readonly_rejects_symlinks_and_fifos()
    -> Result<(), Box<dyn Error>> {
        use std::sync::{Arc, Barrier};

        let paths = RuntimePaths::from_base_dir(PathBuf::from("/run/user/1000"))?;
        assert_eq!(
            paths.lifecycle_lock_file(),
            PathBuf::from("/run/user/1000/dpissoff/sessions/.lifecycle.lock")
        );

        let dir = temp_test_dir("flock-readonly")?;
        let uid = current_non_root_euid()?;
        let lock_path = dir.join(".lifecycle.lock");

        // 1. Multi-threaded kernel flock exclusion and automatic release on Drop.
        let barrier = Arc::new(Barrier::new(4));
        let in_critical = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let max_seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut threads = Vec::new();
        for _ in 0..4 {
            let p = lock_path.clone();
            let b = Arc::clone(&barrier);
            let cur = Arc::clone(&in_critical);
            let max_s = Arc::clone(&max_seen);
            threads.push(thread::spawn(move || -> CoreResult<()> {
                b.wait();
                for _ in 0..5 {
                    let _guard = acquire_flock_at(&p, uid)?;
                    let now = cur.fetch_add(1, Ordering::AcqRel) + 1;
                    max_s.fetch_max(now, Ordering::AcqRel);
                    thread::sleep(Duration::from_millis(2));
                    cur.fetch_sub(1, Ordering::AcqRel);
                }
                Ok(())
            }));
        }
        for t in threads {
            t.join().map_err(|_| "worker thread panicked")??;
        }
        assert_eq!(max_seen.load(Ordering::Acquire), 1);

        // 2. Orphaned .tmp-*.json pruning works cleanly.
        let (tmp_orphan, _, _) = write_private_temp_at(&dir, ".tmp-deadbeef", uid, b"{}")?;
        assert!(tmp_orphan.exists());
        assert_eq!(prune_orphaned_files_at(&dir, uid, Duration::ZERO)?, 1);
        assert!(!tmp_orphan.exists());

        // 3. Symlink lockfile fails closed (`ELOOP`).
        let regular_path = dir.join("valid.toml");
        fs::write(&regular_path, b"version = 1\n")?;
        let symlink_lock = dir.join(".symlink.lock");
        std::os::unix::fs::symlink(&regular_path, &symlink_lock)?;
        assert!(matches!(
            acquire_flock_at(&symlink_lock, uid),
            Err(CoreError::FilesystemSecurity(_))
        ));

        // 4. `open_regular_file_readonly` rejects symlinks, FIFOs (non-blocking), oversized
        //    files, and wrong UIDs while accepting valid regular files.
        assert_eq!(
            open_regular_file_readonly(&symlink_lock, 1024, uid, true).err(),
            Some(OpenReadonlyError::NotRegularOrSymlink)
        );
        assert_eq!(
            open_regular_file_readonly(&regular_path, 4, uid, true).err(),
            Some(OpenReadonlyError::TooLarge)
        );
        let other_uid = if uid == 1 { 2 } else { 1 };
        assert_eq!(
            open_regular_file_readonly(&regular_path, 1024, other_uid, false).err(),
            Some(OpenReadonlyError::UntrustedOwner)
        );

        let fifo_path = dir.join("pipe.fifo");
        let fifo_status = std::process::Command::new("/usr/bin/mkfifo")
            .arg(&fifo_path)
            .status()?;
        assert!(fifo_status.success());
        assert_eq!(
            open_regular_file_readonly(&fifo_path, 1024, uid, true).err(),
            Some(OpenReadonlyError::NotRegularOrSymlink)
        );

        let (_f, meta) = open_regular_file_readonly(&regular_path, 1024, uid, true)
            .map_err(|e| format!("unexpected open error: {e:?}"))?;
        assert!(meta.is_file());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn runtime_store_covers_layout_crud_session_storage_and_security_errors()
    -> Result<(), Box<dyn Error>> {
        use std::os::unix::ffi::OsStrExt;

        let dir = temp_test_dir("crud-full")?;
        let uid = current_non_root_euid()?;
        let paths = RuntimePaths::from_base_dir(dir.clone())?;
        let store = RuntimeStore::with_paths(paths.clone())?;
        assert_eq!(store.expected_uid(), uid);

        // Readonly layout checks before creation -> Ok(false).
        assert!(!store.verify_existing_layout_readonly()?);
        fs::create_dir(paths.runtime_root())?;
        fs::set_permissions(paths.runtime_root(), Permissions::from_mode(0o700))?;
        assert!(!store.verify_existing_layout_readonly()?);
        fs::create_dir(paths.sessions_dir())?;
        fs::set_permissions(paths.sessions_dir(), Permissions::from_mode(0o700))?;
        assert!(store.verify_existing_layout_readonly()?);

        // Symlink/mode checks on verify_private_dir_meta and verify_regular_private_file.
        let other_uid = if uid == 1 { 2 } else { 1 };
        let root_meta = fs::symlink_metadata(paths.runtime_root())?;
        assert!(matches!(
            verify_private_dir_meta(&root_meta, other_uid),
            Err(CoreError::FilesystemSecurity(_))
        ));
        assert!(matches!(
            verify_regular_private_file(&root_meta, uid),
            Err(CoreError::FilesystemSecurity(_))
        ));

        fs::set_permissions(paths.sessions_dir(), Permissions::from_mode(0o755))?;
        assert!(matches!(
            store.verify_existing_layout_readonly(),
            Err(CoreError::FilesystemSecurity(_))
        ));
        fs::set_permissions(paths.sessions_dir(), Permissions::from_mode(0o700))?;

        // CRUD through both direct methods and SessionStorage trait.
        let storage: &dyn SessionStorage = &store;
        let id1 = SessionId::parse("aaaa1111")?;
        let id2 = SessionId::parse("bbbb2222")?;
        let m1 = build_sample(id1.clone(), "discord")?;
        let p1 = store.create_session(&m1)?;
        assert!(p1.exists());
        assert_eq!(store.read_session(&id1)?, m1);
        assert_eq!(storage.read_session_if_exists(&id1)?, Some(m1.clone()));
        assert_eq!(storage.read_session_if_exists(&id2)?, None);

        // Duplicate create_session fails with SessionAlreadyExists.
        assert!(matches!(
            store.create_session(&m1),
            Err(CoreError::SessionAlreadyExists(_))
        ));

        // Update session with matching identity succeeds; changed identity fails.
        let mut updated = RawSessionMetadata {
            version: 1,
            scope_unit: m1.scope_unit().to_owned(),
            session_id: id1.clone(),
            profile_name: m1.profile_name().to_owned(),
            dpissoff_pid: m1.dpissoff_pid(),
            dpissoff_start_time_ticks: m1.dpissoff_start_time_ticks(),
            app_pid: m1.app_pid() + 5,
            app_start_time_ticks: m1.app_start_time_ticks() + 5,
            listen_v4: m1.listen_v4(),
            listen_v6: None,
            started_at_unix: m1.started_at_unix(),
        };
        let m1_upd = SessionMetadata::try_new(updated.clone())?;
        storage.update_session(&m1_upd)?;
        assert_eq!(store.read_session(&id1)?.app_pid(), m1.app_pid() + 5);

        updated.dpissoff_start_time_ticks += 99;
        let bad_upd = SessionMetadata::try_new(updated)?;
        assert!(matches!(
            store.update_session(&bad_upd),
            Err(CoreError::InvalidMetadata(_))
        ));

        // list_session_ids ignores dotfiles, non-json, and invalid stems.
        fs::write(paths.sessions_dir().join(".hidden.json"), b"{}")?;
        fs::write(paths.sessions_dir().join("notes.txt"), b"x")?;
        fs::write(paths.sessions_dir().join("NOT_VALID.json"), b"{}")?;
        assert_eq!(storage.list_session_ids()?, vec![id1.clone()]);

        // remove_session_if_identity_matches: absent, mismatch, then match.
        let wrong_owner =
            ProcessIdentity::try_new(m1.dpissoff_pid(), m1.dpissoff_start_time_ticks() + 1)?;
        assert!(!storage.remove_session_if_identity_matches(&id2, wrong_owner)?);
        assert!(!storage.remove_session_if_identity_matches(&id1, wrong_owner)?);
        assert!(storage.remove_session_if_identity_matches(&id1, m1.dpissoff_identity())?);
        assert!(matches!(
            store.remove_session(&id1),
            Err(CoreError::InvalidMetadata(_))
        ));
        assert!(!storage.remove_session_if_exists(&id1)?);

        // remove_verified_corrupt_session: absent, valid (keeps), corrupt (removes).
        assert!(!storage.remove_verified_corrupt_session(&id2)?);
        store.create_session(&m1)?;
        assert!(!storage.remove_verified_corrupt_session(&id1)?);
        let corrupt_id = SessionId::parse("cccc3333")?;
        let corrupt_path = paths.session_file(&corrupt_id);
        fs::write(&corrupt_path, b"{not json")?;
        fs::set_permissions(&corrupt_path, Permissions::from_mode(0o600))?;
        assert!(storage.remove_verified_corrupt_session(&corrupt_id)?);
        assert!(!corrupt_path.exists());

        // Oversized, invalid UTF-8, and mismatched session_id reads fail cleanly.
        let oversized = paths.session_file(&id2);
        fs::write(&oversized, vec![b'a'; MAX_SESSION_METADATA_BYTES + 8])?;
        fs::set_permissions(&oversized, Permissions::from_mode(0o600))?;
        assert!(matches!(
            store.read_session(&id2),
            Err(CoreError::InvalidMetadata(_))
        ));
        fs::write(&oversized, [0xff, 0xfe])?;
        fs::set_permissions(&oversized, Permissions::from_mode(0o600))?;
        assert!(matches!(
            store.read_session(&id2),
            Err(CoreError::InvalidMetadata(_))
        ));
        fs::write(&oversized, m1.to_json_pretty()?)?;
        fs::set_permissions(&oversized, Permissions::from_mode(0o600))?;
        assert!(matches!(
            store.read_session(&id2),
            Err(CoreError::InvalidMetadata(_))
        ));

        // remove_session / remove_session_if_exists on valid record.
        store.remove_session(&id1)?;
        assert!(!paths.session_file(&id1).exists());

        // prune_orphaned_temp_files via SessionStorage trait.
        let (tmp_path, _, _) =
            write_private_temp_at(paths.sessions_dir(), ".tmp-orph", uid, b"{}")?;
        assert!(tmp_path.exists());
        assert_eq!(storage.prune_orphaned_temp_files(Duration::ZERO)?, 1);
        assert!(!tmp_path.exists());

        // acquire_flock_at rejects 0400 (no write access) and 0640 (group-readable).
        let lock_norm = dir.join("norm.lock");
        fs::write(&lock_norm, b"")?;
        fs::set_permissions(&lock_norm, Permissions::from_mode(0o400))?;
        assert!(matches!(
            acquire_flock_at(&lock_norm, uid),
            Err(CoreError::FilesystemSecurity(_))
        ));
        fs::set_permissions(&lock_norm, Permissions::from_mode(0o640))?;
        assert!(matches!(
            acquire_flock_at(&lock_norm, uid),
            Err(CoreError::FilesystemSecurity(_))
        ));

        // os_str_to_safe_str & validate_base_dir edge cases.
        assert!(os_str_to_safe_str(OsStr::from_bytes(&[0xff])).is_err());
        assert!(os_str_to_safe_str(OsStr::new("bad\npath")).is_err());
        assert!(validate_base_dir(Path::new("relative/path")).is_err());
        assert!(validate_base_dir(Path::new("/tmp/../etc")).is_err());

        // verify_existing_base_dir: missing, not a dir, wrong mode.
        assert!(matches!(
            verify_existing_base_dir(&dir.join("missing"), uid),
            Err(CoreError::RuntimeDirectory(_))
        ));
        let plain_file = dir.join("not-a-dir");
        fs::write(&plain_file, b"x")?;
        assert!(matches!(
            verify_existing_base_dir(&plain_file, uid),
            Err(CoreError::FilesystemSecurity(_))
        ));
        let bad_mode_dir = dir.join("bad-mode");
        fs::create_dir(&bad_mode_dir)?;
        fs::set_permissions(&bad_mode_dir, Permissions::from_mode(0o755))?;
        assert!(matches!(
            verify_existing_base_dir(&bad_mode_dir, uid),
            Err(CoreError::FilesystemSecurity(_))
        ));

        // age_meets_threshold branches.
        assert!(age_meets_threshold(None, Duration::ZERO));
        assert!(!age_meets_threshold(None, Duration::from_secs(1)));
        assert!(!age_meets_threshold(
            Some(SystemTime::now() + Duration::from_secs(60)),
            Duration::from_secs(1)
        ));
        assert!(!age_meets_threshold(
            Some(SystemTime::now()),
            Duration::from_secs(60)
        ));
        assert!(age_meets_threshold(
            Some(SystemTime::now() - Duration::from_secs(5)),
            Duration::from_secs(1)
        ));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
