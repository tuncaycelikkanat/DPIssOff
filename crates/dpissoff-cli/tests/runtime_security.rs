#![forbid(unsafe_code)]

use std::error::Error;
use std::ffi::OsString;
use std::fs::{self, Permissions};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use dpissoff_cli::runtime::{RuntimePaths, RuntimeStore, current_non_root_euid};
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

fn sample_metadata(session_id: &str) -> Result<SessionMetadata, Box<dyn Error>> {
    let sid = SessionId::parse(session_id)?;
    let profile = ProfileName::parse("discord")?;
    Ok(SessionMetadata::try_new(RawSessionMetadata {
        version: 1,
        scope_unit: sid.scope_unit(&profile),
        session_id: sid,
        profile_name: profile.as_str().to_owned(),
        dpissoff_pid: std::process::id(),
        dpissoff_start_time_ticks: 12345,
        app_pid: std::process::id() + 1,
        app_start_time_ticks: 12346,
        listen_v4: Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 42001)),
        listen_v6: Some(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 42002, 0, 0)),
        started_at_unix: 1_760_000_000,
    })?)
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
fn round_trips_session_metadata_with_0700_and_0600_modes() -> Result<(), Box<dyn Error>> {
    let dir = ScopedTempDir::new("roundtrip")?;
    let paths = RuntimePaths::from_base_dir(dir.path().to_path_buf())?;
    let store = RuntimeStore::with_paths(paths.clone())?;
    let meta = sample_metadata("a1b2c3d4")?;

    let file_path = store.write_session(&meta)?;
    let root_mode = fs::symlink_metadata(paths.runtime_root())?
        .permissions()
        .mode()
        & 0o777;
    let sessions_mode = fs::symlink_metadata(paths.sessions_dir())?
        .permissions()
        .mode()
        & 0o777;
    let file_mode = fs::symlink_metadata(&file_path)?.permissions().mode() & 0o777;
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
fn rejects_permissive_directory_and_file_modes() -> Result<(), Box<dyn Error>> {
    let dir = ScopedTempDir::new("perms")?;
    let paths = RuntimePaths::from_base_dir(dir.path().to_path_buf())?;
    let store = RuntimeStore::with_paths(paths.clone())?;
    let meta = sample_metadata("deadbeef")?;
    let file_path = store.write_session(&meta)?;

    fs::set_permissions(&file_path, Permissions::from_mode(0o644))?;
    assert!(matches!(
        store.read_session(meta.session_id()),
        Err(CoreError::FilesystemSecurity(_))
    ));

    fs::set_permissions(&file_path, Permissions::from_mode(0o600))?;
    fs::set_permissions(paths.sessions_dir(), Permissions::from_mode(0o755))?;
    assert!(matches!(
        store.read_session(meta.session_id()),
        Err(CoreError::FilesystemSecurity(_))
    ));

    fs::set_permissions(paths.sessions_dir(), Permissions::from_mode(0o700))?;
    fs::set_permissions(paths.runtime_root(), Permissions::from_mode(0o777))?;
    assert!(matches!(
        store.ensure_layout(),
        Err(CoreError::FilesystemSecurity(_))
    ));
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
        store.write_session(&meta),
        Err(CoreError::FilesystemSecurity(_))
    ));
    Ok(())
}

#[test]
fn rejects_wrong_expected_owner_uid() -> Result<(), Box<dyn Error>> {
    let dir = ScopedTempDir::new("owner")?;
    let real_uid = current_non_root_euid()?;
    let other_uid = if real_uid == 1 { 2 } else { 1 };
    let paths = RuntimePaths::from_base_dir(dir.path().to_path_buf())?;
    let store = RuntimeStore::with_paths_and_uid(paths, other_uid)?;
    assert!(matches!(
        store.ensure_layout(),
        Err(CoreError::FilesystemSecurity(_))
    ));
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
