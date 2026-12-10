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
    MAX_SESSION_METADATA_BYTES, ProcessIdentity, ProcessVerification, SessionId, SessionMetadata,
};
use dpissoff_core::{CoreError, CoreResult, ensure_non_root_euid, parse_proc_status_euid};

use crate::sys::pidfd::{LinuxProcessInspector, ProcessInspector, current_process_identity};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Maximum number of OS-entropy session ID generation retries upon rare collision.
pub const MAX_SESSION_ID_RESERVATION_ATTEMPTS: usize = 8;
const LOCK_ACQUIRE_ATTEMPTS: usize = 100;
const LOCK_RETRY_DELAY: Duration = Duration::from_millis(5);
const RECLAIM_STALE_COOLDOWN: Duration = Duration::from_millis(50);
const MAX_LOCKFILE_BYTES: u64 = 64;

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

    /// Returns `<base>/dpissoff/sessions/.lock-<session-id>` for same-UID lifecycle locking.
    #[must_use]
    pub fn session_lock_file(&self, session_id: &SessionId) -> PathBuf {
        self.sessions_dir.join(format!(".lock-{session_id}"))
    }

    /// Returns `<base>/dpissoff/sessions/.lock-<session-id>.reclaim` used to serialize
    /// stale lockfile reclamation.
    #[must_use]
    pub fn session_reclaim_lock_file(&self, session_id: &SessionId) -> PathBuf {
        self.sessions_dir
            .join(format!(".lock-{session_id}.reclaim"))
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
        let lstat_meta = match fs::symlink_metadata(&target) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Ok(None);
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

        let file = match fs::File::open(&target) {
            Ok(file) => file,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(_) => {
                return Err(CoreError::FilesystemSecurity(
                    "failed to open session metadata file".to_owned(),
                ));
            }
        };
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
            if name.starts_with(".tmp-") || name.starts_with(".lock-") {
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

    /// Prunes verified `0600` regular `.tmp-<session-id>-*.json` orphan files and dead-owner
    /// orphaned `.lock-<session-id>.reclaim` files older than `min_age`, refusing to unlink
    /// symlinks, live reclaim locks, or files owned by other UIDs.
    pub fn prune_orphaned_temp_files(&self, min_age: Duration) -> CoreResult<usize> {
        self.ensure_layout()?;
        let inspector = LinuxProcessInspector::with_expected_uid(self.expected_uid)?;
        prune_orphaned_files_at(
            self.paths.sessions_dir(),
            self.expected_uid,
            min_age,
            &inspector,
        )
    }

    /// Acquires an exclusive per-session lockfile (`<sessions>/.lock-<session-id>`) via
    /// atomic `hard_link` of a verified `0600` temp file containing `<pid>:<start_ticks>`.
    /// Reclaims stale locks only under `.lock-<session-id>.reclaim` serialization when the
    /// owning `(pid, start_time_ticks)` is verified `Exited`, `Zombie`, or `PidReused`, and
    /// verifies the lockfile inode before releasing on `Drop`.
    pub fn acquire_session_lock(&self, session_id: &SessionId) -> CoreResult<SessionFileLock> {
        self.ensure_layout()?;
        let self_id = current_process_identity()?;
        let lock_payload = format!("{}:{}\n", self_id.pid(), self_id.start_time_ticks());
        let lock_path = self.paths.session_lock_file(session_id);
        let reclaim_path = self.paths.session_reclaim_lock_file(session_id);
        let inspector = LinuxProcessInspector::with_expected_uid(self.expected_uid)?;
        let temp_prefix = format!(".tmp-{session_id}");

        for _attempt in 0..LOCK_ACQUIRE_ATTEMPTS {
            let (tmp_path, dev, ino) = write_private_temp_at(
                self.paths.sessions_dir(),
                &temp_prefix,
                self.expected_uid,
                lock_payload.as_bytes(),
            )?;
            let link_res = fs::hard_link(&tmp_path, &lock_path);
            let _ = fs::remove_file(&tmp_path);

            match link_res {
                Ok(()) => {
                    return Ok(SessionFileLock {
                        path: lock_path,
                        expected_uid: self.expected_uid,
                        dev,
                        ino,
                    });
                }
                Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                    try_reclaim_stale_lock_at(
                        self.paths.sessions_dir(),
                        &temp_prefix,
                        &lock_path,
                        &reclaim_path,
                        lock_payload.as_bytes(),
                        self.expected_uid,
                        RECLAIM_STALE_COOLDOWN,
                        &inspector,
                    )?;
                    thread::sleep(LOCK_RETRY_DELAY);
                }
                Err(_) => {
                    return Err(CoreError::FilesystemSecurity(
                        "failed to create per-session lifecycle lockfile".to_owned(),
                    ));
                }
            }
        }

        Err(CoreError::FilesystemSecurity(
            "timed out waiting for concurrent session lifecycle lock".to_owned(),
        ))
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

fn write_private_temp_at(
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

/// Exclusive per-session lockfile guard releasing `<sessions>/.lock-<session-id>` on `Drop`
/// **only** if its `(dev, ino)` matches the file created by this guard.
#[derive(Debug)]
pub struct SessionFileLock {
    path: PathBuf,
    expected_uid: u32,
    dev: u64,
    ino: u64,
}

impl Drop for SessionFileLock {
    fn drop(&mut self) {
        if let Ok(meta) = fs::symlink_metadata(&self.path) {
            if verify_regular_private_file(&meta, self.expected_uid).is_ok()
                && meta.dev() == self.dev
                && meta.ino() == self.ino
            {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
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

#[derive(Debug, Clone, Copy)]
enum LockFileState {
    Missing,
    Valid {
        dev: u64,
        ino: u64,
        modified: Option<SystemTime>,
        owner: ProcessIdentity,
    },
}

fn is_stale_lock_owner(owner: ProcessIdentity, inspector: &LinuxProcessInspector) -> bool {
    matches!(
        inspector.verify(owner),
        ProcessVerification::Exited
            | ProcessVerification::Zombie
            | ProcessVerification::PidReused { .. }
    )
}

fn read_verified_lock_owner(lock_path: &Path, expected_uid: u32) -> CoreResult<LockFileState> {
    let lstat_meta = match fs::symlink_metadata(lock_path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(LockFileState::Missing),
        Err(_) => {
            return Err(CoreError::FilesystemSecurity(
                "failed to inspect existing session lockfile".to_owned(),
            ));
        }
    };
    verify_regular_private_file(&lstat_meta, expected_uid)?;
    if lstat_meta.len() > MAX_LOCKFILE_BYTES {
        return Err(CoreError::FilesystemSecurity(
            "session lockfile exceeded maximum permitted size".to_owned(),
        ));
    }

    let file = match fs::File::open(lock_path) {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(LockFileState::Missing),
        Err(_) => {
            return Err(CoreError::FilesystemSecurity(
                "failed to open existing session lockfile".to_owned(),
            ));
        }
    };
    let opened_meta = file.metadata().map_err(|_| {
        CoreError::FilesystemSecurity("failed to stat opened session lockfile".to_owned())
    })?;
    verify_regular_private_file(&opened_meta, expected_uid)?;
    if lstat_meta.dev() != opened_meta.dev() || lstat_meta.ino() != opened_meta.ino() {
        return Ok(LockFileState::Missing);
    }

    let mut raw = String::new();
    if file
        .take(MAX_LOCKFILE_BYTES.saturating_add(1))
        .read_to_string(&mut raw)
        .is_err()
    {
        return Err(CoreError::FilesystemSecurity(
            "session lockfile contains invalid UTF-8".to_owned(),
        ));
    }

    let Some(owner) = parse_lock_owner(&raw) else {
        return Err(CoreError::FilesystemSecurity(
            "session lockfile is corrupted or malformed".to_owned(),
        ));
    };

    Ok(LockFileState::Valid {
        dev: opened_meta.dev(),
        ino: opened_meta.ino(),
        modified: opened_meta.modified().ok(),
        owner,
    })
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

#[allow(clippy::too_many_arguments)]
fn try_reclaim_stale_lock_at(
    dir: &Path,
    temp_prefix: &str,
    lock_path: &Path,
    reclaim_path: &Path,
    reclaim_payload: &[u8],
    expected_uid: u32,
    reclaim_stale_cooldown: Duration,
    inspector: &LinuxProcessInspector,
) -> CoreResult<()> {
    let LockFileState::Valid {
        dev: stale_dev,
        ino: stale_ino,
        owner: lock_owner,
        ..
    } = read_verified_lock_owner(lock_path, expected_uid)?
    else {
        return Ok(());
    };
    if !is_stale_lock_owner(lock_owner, inspector) {
        return Ok(());
    }

    let (tmp_reclaim, rec_dev, rec_ino) =
        write_private_temp_at(dir, temp_prefix, expected_uid, reclaim_payload)?;
    let link_res = fs::hard_link(&tmp_reclaim, reclaim_path);
    let _ = fs::remove_file(&tmp_reclaim);

    let _reclaim_guard = match link_res {
        Ok(()) => SessionFileLock {
            path: reclaim_path.to_path_buf(),
            expected_uid,
            dev: rec_dev,
            ino: rec_ino,
        },
        Err(err) if err.kind() == ErrorKind::AlreadyExists => {
            if let LockFileState::Valid {
                dev: old_dev,
                ino: old_ino,
                modified: old_mtime,
                owner: old_owner,
            } = read_verified_lock_owner(reclaim_path, expected_uid)?
            {
                if is_stale_lock_owner(old_owner, inspector)
                    && age_meets_threshold(old_mtime, reclaim_stale_cooldown)
                {
                    if let Ok(recheck) = fs::symlink_metadata(reclaim_path) {
                        if verify_regular_private_file(&recheck, expected_uid).is_ok()
                            && recheck.dev() == old_dev
                            && recheck.ino() == old_ino
                        {
                            let _ = fs::remove_file(reclaim_path);
                        }
                    }
                }
            }
            return Ok(());
        }
        Err(_) => {
            return Err(CoreError::FilesystemSecurity(
                "failed to create stale-lock reclaim guard".to_owned(),
            ));
        }
    };

    if let LockFileState::Valid {
        dev: cur_dev,
        ino: cur_ino,
        owner: cur_owner,
        ..
    } = read_verified_lock_owner(lock_path, expected_uid)?
    {
        if cur_dev == stale_dev && cur_ino == stale_ino && is_stale_lock_owner(cur_owner, inspector)
        {
            match fs::remove_file(lock_path) {
                Ok(()) => {}
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(_) => {
                    return Err(CoreError::FilesystemSecurity(
                        "failed to remove stale session lockfile".to_owned(),
                    ));
                }
            }
        }
    }

    Ok(())
}

fn prune_orphaned_files_at(
    sessions_dir: &Path,
    expected_uid: u32,
    min_age: Duration,
    inspector: &LinuxProcessInspector,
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
        let is_tmp = name.starts_with(".tmp-") && name.ends_with(".json");
        let is_reclaim = name.starts_with(".lock-") && name.ends_with(".reclaim");
        if !is_tmp && !is_reclaim {
            continue;
        }

        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(_) => {
                return Err(CoreError::FilesystemSecurity(
                    "failed to inspect orphaned runtime file".to_owned(),
                ));
            }
        };
        verify_regular_private_file(&meta, expected_uid)?;

        if is_tmp {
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
            continue;
        }

        if let LockFileState::Valid {
            dev,
            ino,
            modified,
            owner,
        } = read_verified_lock_owner(&path, expected_uid)?
        {
            if is_stale_lock_owner(owner, inspector) && age_meets_threshold(modified, min_age) {
                if let Ok(recheck) = fs::symlink_metadata(&path) {
                    if verify_regular_private_file(&recheck, expected_uid).is_ok()
                        && recheck.dev() == dev
                        && recheck.ino() == ino
                    {
                        match fs::remove_file(&path) {
                            Ok(()) => {
                                pruned += 1;
                            }
                            Err(err) if err.kind() == ErrorKind::NotFound => {}
                            Err(_) => {
                                return Err(CoreError::FilesystemSecurity(
                                    "failed to prune orphaned reclaim lockfile".to_owned(),
                                ));
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(pruned)
}

fn parse_lock_owner(raw: &str) -> Option<ProcessIdentity> {
    let trimmed = raw.trim();
    let (pid_str, ticks_str) = trimmed.split_once(':')?;
    let pid = pid_str.parse::<u32>().ok()?;
    let ticks = ticks_str.parse::<u64>().ok()?;
    ProcessIdentity::try_new(pid, ticks).ok()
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

fn ensure_private_dir(path: &Path, expected_uid: u32) -> CoreResult<()> {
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
    if (meta.mode() & FULL_MODE_MASK) != REQUIRED_DIR_MODE {
        return Err(CoreError::FilesystemSecurity(
            "runtime directory must have exact 0700 permissions".to_owned(),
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
    fn session_lock_path_and_owner_parser_work_correctly() -> Result<(), Box<dyn Error>> {
        let paths = RuntimePaths::from_base_dir(PathBuf::from("/run/user/1000"))?;
        let id = SessionId::parse("cafebabe")?;
        assert_eq!(
            paths.session_lock_file(&id),
            PathBuf::from("/run/user/1000/dpissoff/sessions/.lock-cafebabe")
        );
        assert_eq!(
            paths.session_reclaim_lock_file(&id),
            PathBuf::from("/run/user/1000/dpissoff/sessions/.lock-cafebabe.reclaim")
        );

        let parsed = parse_lock_owner("4321:987654\n").ok_or("expected valid lock owner")?;
        assert_eq!(parsed.pid(), 4321);
        assert_eq!(parsed.start_time_ticks(), 987_654);

        for invalid in ["", "0:123\n", "123:0\n", "abc:123\n", "123\n", "1:2:3\n"] {
            assert!(
                parse_lock_owner(invalid).is_none(),
                "expected None for {invalid:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn session_file_lock_drop_verifies_inode_and_stale_reclaim_is_serialized()
    -> Result<(), Box<dyn Error>> {
        let dir = temp_test_dir("lock-inode-reclaim")?;
        let uid = current_non_root_euid()?;
        let inspector = LinuxProcessInspector::with_expected_uid(uid)?;
        let self_id = current_process_identity()?;
        let self_payload = format!("{}:{}\n", self_id.pid(), self_id.start_time_ticks());

        let lock_path = dir.join(".lock-deadbeef");
        let reclaim_path = dir.join(".lock-deadbeef.reclaim");

        // 1. Inode mismatch on Drop: replaced lockfile must NOT be unlinked by stale guard.
        let (tmp1, dev1, ino1) =
            write_private_temp_at(&dir, ".tmp-deadbeef", uid, self_payload.as_bytes())?;
        fs::hard_link(&tmp1, &lock_path)?;
        let _ = fs::remove_file(&tmp1);
        let stale_guard = SessionFileLock {
            path: lock_path.clone(),
            expected_uid: uid,
            dev: dev1,
            ino: ino1,
        };

        // Replace `lock_path` with a different inode owned by a live holder.
        let (tmp2, dev2, ino2) =
            write_private_temp_at(&dir, ".tmp-deadbeef", uid, self_payload.as_bytes())?;
        assert_ne!((dev1, ino1), (dev2, ino2));
        fs::rename(&tmp2, &lock_path)?;
        drop(stale_guard);
        assert!(lock_path.exists());

        // Dropping the matching-inode guard removes it cleanly.
        drop(SessionFileLock {
            path: lock_path.clone(),
            expected_uid: uid,
            dev: dev2,
            ino: ino2,
        });
        assert!(!lock_path.exists());

        // 2. Live lock owner must NOT be reclaimed.
        let (live_tmp, live_dev, live_ino) =
            write_private_temp_at(&dir, ".tmp-deadbeef", uid, self_payload.as_bytes())?;
        fs::hard_link(&live_tmp, &lock_path)?;
        let _ = fs::remove_file(&live_tmp);
        try_reclaim_stale_lock_at(
            &dir,
            ".tmp-deadbeef",
            &lock_path,
            &reclaim_path,
            self_payload.as_bytes(),
            uid,
            RECLAIM_STALE_COOLDOWN,
            &inspector,
        )?;
        assert!(lock_path.exists());
        drop(SessionFileLock {
            path: lock_path.clone(),
            expected_uid: uid,
            dev: live_dev,
            ino: live_ino,
        });

        // 3. Spawn a short-lived child, capture its dead identity, then verify active
        //    `.reclaim` guard blocks reclaim and released `.reclaim` lets reclaim succeed.
        let mut exited_child = crate::sys::pidfd::ControlledChildGuard::spawn_absolute(
            Path::new("/usr/bin/true"),
            &[],
        )?;
        let dead_id = exited_child.identity();
        let _ = exited_child.terminate_gracefully(Duration::from_millis(200))?;
        let dead_payload = format!("{}:{}\n", dead_id.pid(), dead_id.start_time_ticks());

        let (dead_tmp, _, _) =
            write_private_temp_at(&dir, ".tmp-deadbeef", uid, dead_payload.as_bytes())?;
        fs::hard_link(&dead_tmp, &lock_path)?;
        let _ = fs::remove_file(&dead_tmp);

        // Hold `.reclaim` by live current process -> reclaim call skips deletion cleanly.
        let (rec_tmp, rec_dev, rec_ino) =
            write_private_temp_at(&dir, ".tmp-deadbeef", uid, self_payload.as_bytes())?;
        fs::hard_link(&rec_tmp, &reclaim_path)?;
        let _ = fs::remove_file(&rec_tmp);
        let live_reclaim = SessionFileLock {
            path: reclaim_path.clone(),
            expected_uid: uid,
            dev: rec_dev,
            ino: rec_ino,
        };
        try_reclaim_stale_lock_at(
            &dir,
            ".tmp-deadbeef",
            &lock_path,
            &reclaim_path,
            self_payload.as_bytes(),
            uid,
            RECLAIM_STALE_COOLDOWN,
            &inspector,
        )?;
        assert!(lock_path.exists());
        drop(live_reclaim);

        // Dead `.reclaim` file is NOT removed before `reclaim_stale_cooldown`,
        // and IS recovered once cooldown elapses; orphaned dead `.reclaim` is also prunable.
        let (dead_rec_tmp, _, _) =
            write_private_temp_at(&dir, ".tmp-deadbeef", uid, dead_payload.as_bytes())?;
        fs::hard_link(&dead_rec_tmp, &reclaim_path)?;
        let _ = fs::remove_file(&dead_rec_tmp);
        try_reclaim_stale_lock_at(
            &dir,
            ".tmp-deadbeef",
            &lock_path,
            &reclaim_path,
            self_payload.as_bytes(),
            uid,
            Duration::from_secs(60),
            &inspector,
        )?;
        assert!(reclaim_path.exists());
        assert!(lock_path.exists());

        thread::sleep(Duration::from_millis(60));
        try_reclaim_stale_lock_at(
            &dir,
            ".tmp-deadbeef",
            &lock_path,
            &reclaim_path,
            self_payload.as_bytes(),
            uid,
            RECLAIM_STALE_COOLDOWN,
            &inspector,
        )?;
        assert!(!reclaim_path.exists());
        assert!(lock_path.exists());

        // Now reclaim succeeds cleanly and unlinks `.reclaim` afterwards.
        try_reclaim_stale_lock_at(
            &dir,
            ".tmp-deadbeef",
            &lock_path,
            &reclaim_path,
            self_payload.as_bytes(),
            uid,
            RECLAIM_STALE_COOLDOWN,
            &inspector,
        )?;
        assert!(!lock_path.exists());
        assert!(!reclaim_path.exists());

        // Orphaned dead `.reclaim` cleanup keeps live `.reclaim` untouched and prunes dead ones.
        let (orphan_dead, _, _) =
            write_private_temp_at(&dir, ".tmp-deadbeef", uid, dead_payload.as_bytes())?;
        let dead_reclaim_orphan = dir.join(".lock-11112222.reclaim");
        fs::hard_link(&orphan_dead, &dead_reclaim_orphan)?;
        let _ = fs::remove_file(&orphan_dead);
        assert_eq!(
            prune_orphaned_files_at(&dir, uid, Duration::ZERO, &inspector)?,
            1
        );
        assert!(!dead_reclaim_orphan.exists());

        // 4. Corrupt lockfile fails closed immediately.
        let (corrupt_tmp, _, _) = write_private_temp_at(&dir, ".tmp-deadbeef", uid, b"corrupt\n")?;
        fs::hard_link(&corrupt_tmp, &lock_path)?;
        let _ = fs::remove_file(&corrupt_tmp);
        assert!(matches!(
            try_reclaim_stale_lock_at(
                &dir,
                ".tmp-deadbeef",
                &lock_path,
                &reclaim_path,
                self_payload.as_bytes(),
                uid,
                RECLAIM_STALE_COOLDOWN,
                &inspector,
            ),
            Err(CoreError::FilesystemSecurity(_))
        ));
        let _ = fs::remove_file(&lock_path);

        // 5. Symlink lockfile fails closed.
        let dummy = dir.join("dummy");
        fs::write(&dummy, b"1")?;
        std::os::unix::fs::symlink(&dummy, &lock_path)?;
        assert!(matches!(
            try_reclaim_stale_lock_at(
                &dir,
                ".tmp-deadbeef",
                &lock_path,
                &reclaim_path,
                self_payload.as_bytes(),
                uid,
                RECLAIM_STALE_COOLDOWN,
                &inspector,
            ),
            Err(CoreError::FilesystemSecurity(_))
        ));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
