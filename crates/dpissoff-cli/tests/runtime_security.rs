#![forbid(unsafe_code)]

use std::error::Error;
use std::ffi::OsString;
use std::fs::{self, Permissions};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use dpissoff_cli::runtime::{
    RuntimePaths, RuntimeStore, current_non_root_euid, generate_session_id,
};
use dpissoff_core::CoreError;
use dpissoff_core::config::parse_config_toml;
use dpissoff_core::profile::{ProfileName, parse_profile_toml};
use dpissoff_core::session::{RawSessionMetadata, SessionId, SessionMetadata};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct ScopedTempDir {
    path: PathBuf,
}

impl ScopedTempDir {
    fn new(prefix: &str) -> Result<Self, Box<dyn Error>> {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let base =
            std::env::temp_dir().join(format!("dpissoff-m2-{prefix}-{}-{seq}", std::process::id()));
        if base.exists() {
            fs::remove_dir_all(&base)?;
        }
        fs::create_dir_all(&base)?;
        fs::set_permissions(&base, Permissions::from_mode(0o700))?;
        Ok(Self { path: base })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ScopedTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn sample_metadata_for(
    session_id: &str,
    profile_name: &str,
    app_pid: u32,
) -> Result<SessionMetadata, Box<dyn Error>> {
    let sid = SessionId::parse(session_id)?;
    let profile = ProfileName::parse(profile_name)?;
    Ok(SessionMetadata::try_new(RawSessionMetadata {
        version: 1,
        scope_unit: sid.scope_unit(&profile),
        session_id: sid,
        profile_name: profile.as_str().to_owned(),
        dpissoff_pid: std::process::id(),
        dpissoff_start_time_ticks: 12345,
        app_pid,
        app_start_time_ticks: 12346,
        listen_v4: Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 42001)),
        listen_v6: Some(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 42002, 0, 0)),
        started_at_unix: 1_760_000_000,
    })?)
}

fn sample_metadata(session_id: &str) -> Result<SessionMetadata, Box<dyn Error>> {
    sample_metadata_for(session_id, "discord", std::process::id() + 1)
}

#[test]
fn rejects_missing_relative_and_traversal_xdg_runtime_dir() {
    assert!(matches!(
        RuntimePaths::from_env_os(None),
        Err(CoreError::RuntimeDirectory(_))
    ));
    assert!(matches!(
        RuntimePaths::from_env_os(Some(OsString::new())),
        Err(CoreError::RuntimeDirectory(_))
    ));
    assert!(matches!(
        RuntimePaths::from_env_os(Some(OsString::from("relative/runtime"))),
        Err(CoreError::RuntimeDirectory(_))
    ));
    assert!(matches!(
        RuntimePaths::from_env_os(Some(OsString::from("/run/user/../1000"))),
        Err(CoreError::RuntimeDirectory(_))
    ));
    assert!(matches!(
        RuntimePaths::from_env_os(Some(OsString::from("/run/user/\x1b1000"))),
        Err(CoreError::RuntimeDirectory(_))
    ));
}

#[test]
fn rejects_untrusted_missing_wrong_owner_or_non_0700_base_dir_without_chmod()
-> Result<(), Box<dyn Error>> {
    let _uid = current_non_root_euid()?;

    // Missing base directory fails closed without /tmp fallback.
    let missing_paths =
        RuntimePaths::from_base_dir(PathBuf::from("/nonexistent-dpissoff-base-dir-check"))?;
    let missing_store = RuntimeStore::with_paths(missing_paths)?;
    assert!(matches!(
        missing_store.ensure_layout(),
        Err(CoreError::RuntimeDirectory(_))
    ));

    // Shared /tmp itself must be rejected (root-owned, mode 1777).
    let tmp_paths = RuntimePaths::from_base_dir(std::env::temp_dir())?;
    let tmp_store = RuntimeStore::with_paths(tmp_paths)?;
    assert!(matches!(
        tmp_store.ensure_layout(),
        Err(CoreError::FilesystemSecurity(_))
    ));

    // User-owned base directory with any mode != 0700 must be rejected and NOT auto-chmodded.
    let dir = ScopedTempDir::new("basedir-perms")?;
    let paths = RuntimePaths::from_base_dir(dir.path().to_path_buf())?;
    let store = RuntimeStore::with_paths(paths)?;
    for bad_mode in [0o755_u32, 0o777, 0o711, 0o500, 0o1700, 0o2700] {
        fs::set_permissions(dir.path(), Permissions::from_mode(bad_mode))?;
        assert!(
            matches!(store.ensure_layout(), Err(CoreError::FilesystemSecurity(_))),
            "expected base_dir mode {bad_mode:o} rejection"
        );
        let observed = fs::symlink_metadata(dir.path())?.permissions().mode() & 0o7777;
        assert_eq!(
            observed, bad_mode,
            "ensure_layout must never auto-chmod base_dir"
        );
    }

    fs::set_permissions(dir.path(), Permissions::from_mode(0o700))?;

    // A 0700 base_dir nested inside a world-writable (0777) or group-writable (0775)
    // non-sticky ancestor must be rejected.
    let nested_parent = dir.path().join("untrusted_parent");
    let nested_base = nested_parent.join("runtime_0700");
    fs::create_dir_all(&nested_base)?;
    fs::set_permissions(&nested_base, Permissions::from_mode(0o700))?;
    let nested_paths = RuntimePaths::from_base_dir(nested_base)?;
    let nested_store = RuntimeStore::with_paths(nested_paths)?;
    for unsafe_parent_mode in [0o777_u32, 0o775] {
        fs::set_permissions(&nested_parent, Permissions::from_mode(unsafe_parent_mode))?;
        let res = nested_store.ensure_layout();
        let observed = fs::symlink_metadata(&nested_parent)?.permissions().mode() & 0o7777;
        let _ = fs::set_permissions(&nested_parent, Permissions::from_mode(0o700));
        assert!(
            matches!(res, Err(CoreError::FilesystemSecurity(_))),
            "expected parent mode {unsafe_parent_mode:o} rejection"
        );
        assert_eq!(observed, unsafe_parent_mode);
    }

    // A symlinked ancestor directory must be rejected.
    let sym_parent = dir.path().join("sym_parent");
    symlink(&nested_parent, &sym_parent)?;
    let sym_anc_paths = RuntimePaths::from_base_dir(sym_parent.join("runtime_0700"))?;
    let sym_anc_store = RuntimeStore::with_paths(sym_anc_paths)?;
    assert!(matches!(
        sym_anc_store.ensure_layout(),
        Err(CoreError::FilesystemSecurity(_))
    ));
    Ok(())
}

#[test]
fn round_trips_session_metadata_with_exact_0700_and_0600_modes() -> Result<(), Box<dyn Error>> {
    let dir = ScopedTempDir::new("roundtrip")?;
    let paths = RuntimePaths::from_base_dir(dir.path().to_path_buf())?;
    let store = RuntimeStore::with_paths(paths.clone())?;
    let meta = sample_metadata("a1b2c3d4")?;

    let file_path = store.create_session(&meta)?;
    let root_mode = fs::symlink_metadata(paths.runtime_root())?
        .permissions()
        .mode()
        & 0o7777;
    let sessions_mode = fs::symlink_metadata(paths.sessions_dir())?
        .permissions()
        .mode()
        & 0o7777;
    let file_mode = fs::symlink_metadata(&file_path)?.permissions().mode() & 0o7777;
    assert_eq!(root_mode, 0o700);
    assert_eq!(sessions_mode, 0o700);
    assert_eq!(file_mode, 0o600);

    let loaded = store.read_session(meta.session_id())?;
    assert_eq!(loaded, meta);

    store.remove_session(meta.session_id())?;
    assert!(!file_path.exists());
    Ok(())
}

#[test]
fn rejects_duplicate_create_and_concurrent_session_creation_preserves_winner()
-> Result<(), Box<dyn Error>> {
    let dir = ScopedTempDir::new("duplicate-concurrent")?;
    let paths = RuntimePaths::from_base_dir(dir.path().to_path_buf())?;
    let store = RuntimeStore::with_paths(paths)?;

    let first = sample_metadata_for("abcd1234", "discord", 2001)?;
    let second = sample_metadata_for("abcd1234", "firefox", 2002)?;
    let created_path = store.create_session(&first)?;
    let original_bytes = fs::read(&created_path)?;

    // Duplicate create_session must fail with SessionAlreadyExists and preserve bytes.
    assert!(matches!(
        store.create_session(&second),
        Err(CoreError::SessionAlreadyExists(_))
    ));
    assert_eq!(fs::read(&created_path)?, original_bytes);

    // Concurrent race across 8 threads creating the same ID must produce 1 winner & 7 conflicts.
    let shared_store = Arc::new(store);
    let shared_id = "beef5678";
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::with_capacity(8);

    for idx in 0_u32..8 {
        let store_ref = Arc::clone(&shared_store);
        let barrier_ref = Arc::clone(&barrier);
        let candidate = sample_metadata_for(shared_id, "discord", 3000 + idx)?;
        handles.push(thread::spawn(move || {
            barrier_ref.wait();
            store_ref.create_session(&candidate)
        }));
    }

    let mut successes = 0_usize;
    let mut conflicts = 0_usize;
    for handle in handles {
        let outcome = handle
            .join()
            .map_err(|_| std::io::Error::other("worker thread panicked"))?;
        match outcome {
            Ok(_) => successes += 1,
            Err(CoreError::SessionAlreadyExists(_)) => conflicts += 1,
            Err(other) => return Err(Box::new(other)),
        }
    }

    assert_eq!(successes, 1);
    assert_eq!(conflicts, 7);

    let winner = shared_store.read_session(&SessionId::parse(shared_id)?)?;
    assert!((3000..3008).contains(&winner.app_pid()));
    Ok(())
}

#[test]
fn update_session_enforces_existence_and_identity_continuity() -> Result<(), Box<dyn Error>> {
    let dir = ScopedTempDir::new("update")?;
    let paths = RuntimePaths::from_base_dir(dir.path().to_path_buf())?;
    let store = RuntimeStore::with_paths(paths)?;

    let initial = sample_metadata_for("cafe1234", "discord", 4001)?;
    assert!(matches!(
        store.update_session(&initial),
        Err(CoreError::InvalidMetadata(_))
    ));

    store.create_session(&initial)?;

    // Reject identity mutation on update.
    let mut raw_bad_pid = initial.to_raw();
    raw_bad_pid.dpissoff_pid = initial.dpissoff_pid() + 1;
    let bad_pid_update = SessionMetadata::try_new(raw_bad_pid)?;
    assert!(matches!(
        store.update_session(&bad_pid_update),
        Err(CoreError::InvalidMetadata(_))
    ));

    // Allow legitimate port/app update for the same session owner.
    let mut raw_valid = initial.to_raw();
    raw_valid.listen_v4 = Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 42999));
    let valid_update = SessionMetadata::try_new(raw_valid)?;
    store.update_session(&valid_update)?;
    assert_eq!(store.read_session(initial.session_id())?, valid_update);
    Ok(())
}

#[test]
fn enforces_exact_0700_dir_and_0600_file_modes_including_special_bits() -> Result<(), Box<dyn Error>>
{
    let dir = ScopedTempDir::new("exact-modes")?;
    let paths = RuntimePaths::from_base_dir(dir.path().to_path_buf())?;
    let store = RuntimeStore::with_paths(paths.clone())?;
    let meta = sample_metadata("deadbeef")?;
    let file_path = store.create_session(&meta)?;

    for bad_file_mode in [0o644_u32, 0o700, 0o400, 0o604, 0o1600, 0o2600] {
        fs::set_permissions(&file_path, Permissions::from_mode(bad_file_mode))?;
        assert!(
            matches!(
                store.read_session(meta.session_id()),
                Err(CoreError::FilesystemSecurity(_))
            ),
            "expected file mode {bad_file_mode:o} rejection"
        );
        let unchanged = fs::symlink_metadata(&file_path)?.permissions().mode() & 0o7777;
        assert_eq!(
            unchanged, bad_file_mode,
            "read_session must never silently chmod insecure files"
        );
    }

    fs::set_permissions(&file_path, Permissions::from_mode(0o600))?;

    for bad_dir_mode in [0o755_u32, 0o777, 0o500, 0o710, 0o1700, 0o2700] {
        fs::set_permissions(paths.sessions_dir(), Permissions::from_mode(bad_dir_mode))?;
        assert!(
            matches!(
                store.read_session(meta.session_id()),
                Err(CoreError::FilesystemSecurity(_))
            ),
            "expected dir mode {bad_dir_mode:o} rejection"
        );
        let unchanged = fs::symlink_metadata(paths.sessions_dir())?
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(
            unchanged, bad_dir_mode,
            "ensure_layout must never silently chmod insecure directories"
        );
    }

    fs::set_permissions(paths.sessions_dir(), Permissions::from_mode(0o700))?;
    Ok(())
}

#[test]
fn rejects_symlink_attacks_on_dirs_and_session_files() -> Result<(), Box<dyn Error>> {
    let dir = ScopedTempDir::new("symlinks")?;
    let decoy = dir.path().join("decoy");
    fs::create_dir_all(&decoy)?;
    fs::set_permissions(&decoy, Permissions::from_mode(0o700))?;

    let sym_base = dir.path().join("sym_xdg");
    symlink(&decoy, &sym_base)?;
    let paths_sym_xdg = RuntimePaths::from_base_dir(sym_base)?;
    let store_sym_xdg = RuntimeStore::with_paths(paths_sym_xdg)?;
    assert!(matches!(
        store_sym_xdg.ensure_layout(),
        Err(CoreError::FilesystemSecurity(_))
    ));

    let real_base = dir.path().join("real_xdg");
    fs::create_dir_all(&real_base)?;
    fs::set_permissions(&real_base, Permissions::from_mode(0o700))?;
    let paths = RuntimePaths::from_base_dir(real_base)?;
    let store = RuntimeStore::with_paths(paths.clone())?;
    store.ensure_layout()?;

    let decoy_file = decoy.join("secret.json");
    fs::write(&decoy_file, "{}")?;
    fs::set_permissions(&decoy_file, Permissions::from_mode(0o600))?;

    let sid = SessionId::parse("cafebabe")?;
    let session_target = paths.session_file(&sid);
    symlink(&decoy_file, &session_target)?;

    assert!(matches!(
        store.read_session(&sid),
        Err(CoreError::FilesystemSecurity(_))
    ));
    assert!(matches!(
        store.remove_session(&sid),
        Err(CoreError::FilesystemSecurity(_))
    ));

    let meta = sample_metadata("cafebabe")?;
    assert!(matches!(
        store.create_session(&meta),
        Err(CoreError::FilesystemSecurity(_))
    ));
    Ok(())
}

#[test]
fn reserves_sessions_using_os_entropy_id_generator() -> Result<(), Box<dyn Error>> {
    let dir = ScopedTempDir::new("os-entropy")?;
    let paths = RuntimePaths::from_base_dir(dir.path().to_path_buf())?;
    let store = RuntimeStore::with_paths(paths)?;

    let generated = generate_session_id()?;
    assert_eq!(generated.as_str().len(), 8);

    let (meta1, path1) = store.reserve_session(|sid| {
        let profile = ProfileName::parse("discord")?;
        SessionMetadata::try_new(RawSessionMetadata {
            version: 1,
            scope_unit: sid.scope_unit(&profile),
            session_id: sid,
            profile_name: profile.as_str().to_owned(),
            dpissoff_pid: std::process::id(),
            dpissoff_start_time_ticks: 9001,
            app_pid: std::process::id() + 10,
            app_start_time_ticks: 9002,
            listen_v4: Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 43001)),
            listen_v6: None,
            started_at_unix: 1_760_000_000,
        })
    })?;

    assert!(path1.exists());
    assert_eq!(store.read_session(meta1.session_id())?, meta1);
    Ok(())
}

#[test]
fn parses_synthetic_repository_fixtures() -> Result<(), Box<dyn Error>> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let fixtures_dir = manifest_dir.join("../../tests/fixtures");

    let cfg_raw = fs::read_to_string(fixtures_dir.join("valid_config.toml"))?;
    let cfg = parse_config_toml(&cfg_raw)?;
    assert_eq!(cfg.version(), 1);
    assert_eq!(cfg.resource_budget().max_connections(), 256);

    let profile_raw = fs::read_to_string(fixtures_dir.join("valid_discord_profile.toml"))?;
    let profile = parse_profile_toml(&profile_raw)?;
    assert_eq!(profile.name().as_str(), "discord");
    assert_eq!(profile.ports(), [443]);
    Ok(())
}
