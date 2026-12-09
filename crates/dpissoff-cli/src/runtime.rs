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

use dpissoff_core::session::{MAX_SESSION_METADATA_BYTES, SessionId, SessionMetadata};
use dpissoff_core::{CoreError, CoreResult, ensure_non_root_euid, parse_proc_status_euid};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Maximum number of OS-entropy session ID generation retries upon rare collision.
pub const MAX_SESSION_ID_RESERVATION_ATTEMPTS: usize = 8;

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

        let tmp_path = self.write_private_temp_file(metadata.session_id(), json.as_bytes())?;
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
    /// (`profile_name`, `dpissoff_pid`, `dpissoff_start_time_ticks`, `scope_unit`).
    pub fn update_session(&self, metadata: &SessionMetadata) -> CoreResult<PathBuf> {
        let existing = self.read_session(metadata.session_id())?;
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
        let tmp_path = self.write_private_temp_file(metadata.session_id(), json.as_bytes())?;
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

    /// Safely removes `<sessions>/<session-id>.json` after verifying directory and
    /// regular non-symlink `0600` file boundaries. `fs::remove_file` unlinks the
    /// named entry without traversing symlinks.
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

    fn write_private_temp_file(&self, session_id: &SessionId, bytes: &[u8]) -> CoreResult<PathBuf> {
        let tmp_path = self.unique_temp_path(session_id);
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

        let write_res = (|| -> CoreResult<()> {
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
            verify_regular_private_file(&fd_meta, self.expected_uid)?;

            file.write_all(bytes).map_err(|_| {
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

        Ok(tmp_path)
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
    let overflow_uid = read_overflow_uid();
    let ancestor_policy = fs::read_to_string("/proc/self/uid_map")
        .map(|s| resolve_ancestor_trust_policy(&s, expected_uid, overflow_uid))
        .unwrap_or(AncestorTrustPolicy {
            unmapped_overflow_uid: None,
        });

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
        check_ancestor_trust(
            anc_meta.uid(),
            anc_meta.mode(),
            expected_uid,
            ancestor_policy,
        )?;
    }
    Ok(())
}

/// Ancestor-ownership trust policy derived from `/proc/self/uid_map`.
///
/// ## Verified Host Behavior vs. Unmapped-Root Namespace Assumption
/// - **Verified host behavior:** On a standard multi-user host (or any userns where UID `0`
///   is mapped), `unmapped_overflow_uid` is `None`. Ancestors must be owned by UID `0` or
///   `expected_uid`, and `overflowuid` (typically `65534`) is unconditionally rejected.
/// - **Unmapped-root namespace assumption:** In a rootless user namespace where UID `0` is
///   unmapped, the Linux kernel projects *all* unmapped host UIDs (including host root `0`,
///   as well as any other unmapped host user) to `/proc/sys/kernel/overflowuid`. Equality
///   with `overflowuid` therefore **cannot** prove host-root ownership by itself. It is
///   permitted for ancestors *only* when `/proc/self/uid_map` parses strictly without
///   malformed/zero-length/overflowing entries, `0` is unmapped, `expected_uid` is mapped,
///   `overflowuid` itself is unmapped (`!= 0`, `!= expected_uid`), and the ancestor passes
///   directory/non-symlink and non-writable-without-sticky mode checks. `base_dir` itself
///   must always be owned by `expected_uid` with exact `0700` mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AncestorTrustPolicy {
    unmapped_overflow_uid: Option<u32>,
}

/// Strictly parses `/proc/self/uid_map` and resolves [`AncestorTrustPolicy`].
///
/// Fails closed (`unmapped_overflow_uid: None`) on empty maps, malformed lines, non-numeric
/// fields, zero-length mappings, `u32` range overflows, unmapped `expected_uid`, mapped
/// `0`, or when `overflow_uid` itself is mapped in `uid_map`.
fn resolve_ancestor_trust_policy(
    uid_map: &str,
    expected_uid: u32,
    overflow_uid: Option<u32>,
) -> AncestorTrustPolicy {
    const FAIL_CLOSED: AncestorTrustPolicy = AncestorTrustPolicy {
        unmapped_overflow_uid: None,
    };
    const MAX_UID_SPACE: u64 = (u32::MAX as u64) + 1;

    let mut any_entry = false;
    let mut root_mapped = false;
    let mut expected_uid_mapped = false;
    let mut overflow_mapped = false;

    for line in uid_map.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let (Some(inside), Some(outside), Some(len)) = (parts.next(), parts.next(), parts.next())
        else {
            return FAIL_CLOSED;
        };
        if parts.next().is_some() {
            return FAIL_CLOSED;
        }
        let (Ok(inside_uid), Ok(outside_uid), Ok(range_len)) = (
            inside.parse::<u32>(),
            outside.parse::<u32>(),
            len.parse::<u32>(),
        ) else {
            return FAIL_CLOSED;
        };
        if range_len == 0 {
            return FAIL_CLOSED;
        }
        let inside_end = u64::from(inside_uid).saturating_add(u64::from(range_len));
        let outside_end = u64::from(outside_uid).saturating_add(u64::from(range_len));
        if inside_end > MAX_UID_SPACE || outside_end > MAX_UID_SPACE {
            return FAIL_CLOSED;
        }

        any_entry = true;
        let inside_start = u64::from(inside_uid);
        if inside_start == 0 {
            root_mapped = true;
        }
        let exp = u64::from(expected_uid);
        if exp >= inside_start && exp < inside_end {
            expected_uid_mapped = true;
        }
        if let Some(ov) = overflow_uid {
            let ov_u64 = u64::from(ov);
            if ov_u64 >= inside_start && ov_u64 < inside_end {
                overflow_mapped = true;
            }
        }
    }

    if !any_entry || root_mapped || !expected_uid_mapped {
        return FAIL_CLOSED;
    }

    match overflow_uid {
        Some(ov) if ov != 0 && ov != expected_uid && !overflow_mapped => AncestorTrustPolicy {
            unmapped_overflow_uid: Some(ov),
        },
        _ => FAIL_CLOSED,
    }
}

fn read_overflow_uid() -> Option<u32> {
    fs::read_to_string("/proc/sys/kernel/overflowuid")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
}

fn check_ancestor_trust(
    anc_uid: u32,
    anc_mode: u32,
    expected_uid: u32,
    policy: AncestorTrustPolicy,
) -> CoreResult<()> {
    let writable_by_group_or_other = (anc_mode & 0o022) != 0;
    let sticky = (anc_mode & 0o1000) != 0;
    if writable_by_group_or_other && !sticky {
        return Err(CoreError::FilesystemSecurity(
            "XDG_RUNTIME_DIR ancestor is group/world-writable without sticky bit".to_owned(),
        ));
    }
    let is_owner_trusted = anc_uid == 0
        || anc_uid == expected_uid
        || matches!(policy.unmapped_overflow_uid, Some(ov) if anc_uid == ov);
    if !is_owner_trusted {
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
    fn ancestor_trust_enforces_userns_root_mapping_and_group_write_bits() {
        let host_policy =
            resolve_ancestor_trust_policy("         0          0 4294967295\n", 1000, Some(65_534));
        assert_eq!(host_policy.unmapped_overflow_uid, None);

        let userns_policy =
            resolve_ancestor_trust_policy("      1000       1000          1\n", 1000, Some(65_534));
        assert_eq!(userns_policy.unmapped_overflow_uid, Some(65_534));

        // Fail closed on empty, malformed, non-numeric, zero-length, overflowing, or ambiguous uid_maps.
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
            // overflow_uid (65534) is explicitly mapped -> must NOT be treated as unmapped root
            "1000 1000 1\n65534 65534 1\n",
        ] {
            assert_eq!(
                resolve_ancestor_trust_policy(bad_map, 1000, Some(65_534)).unmapped_overflow_uid,
                None,
                "expected fail-closed policy for uid_map={bad_map:?}"
            );
        }

        // Unreadable or degenerate overflow_uid fails closed.
        assert_eq!(
            resolve_ancestor_trust_policy("1000 1000 1\n", 1000, None).unmapped_overflow_uid,
            None
        );
        assert_eq!(
            resolve_ancestor_trust_policy("1000 1000 1\n", 1000, Some(0)).unmapped_overflow_uid,
            None
        );
        assert_eq!(
            resolve_ancestor_trust_policy("1000 1000 1\n", 1000, Some(1000)).unmapped_overflow_uid,
            None
        );

        // Standard mapped-root host: UID 65534 (nobody) is untrusted on ancestors.
        assert!(matches!(
            check_ancestor_trust(65_534, 0o1777, 1000, host_policy),
            Err(CoreError::FilesystemSecurity(_))
        ));
        assert!(check_ancestor_trust(0, 0o755, 1000, host_policy).is_ok());

        // Unmapped-root userns: overflow UID allowed only when policy permits it AND sticky if writable.
        assert!(check_ancestor_trust(65_534, 0o1777, 1000, userns_policy).is_ok());
        assert!(matches!(
            check_ancestor_trust(65_534, 0o0777, 1000, userns_policy),
            Err(CoreError::FilesystemSecurity(_))
        ));

        // Group-writable without sticky bit must always be rejected.
        assert!(matches!(
            check_ancestor_trust(1000, 0o0775, 1000, host_policy),
            Err(CoreError::FilesystemSecurity(_))
        ));
        assert!(check_ancestor_trust(1000, 0o1775, 1000, host_policy).is_ok());
    }
}
