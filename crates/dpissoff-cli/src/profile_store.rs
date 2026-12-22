//! Secure, atomic, rootless local profile file management (`dpissoff profile`,
//! `REQ-V2-F01`, `REQ-V2-S05`).
//!
//! Security & consistency guarantees:
//! - Reuses `dpissoff_core::profile::ValidatedProfile` as the single schema authority.
//! - Uses `open_regular_file_readonly` (`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, `fstat`
//!   owner & size verification) for all reads.
//! - Uses kernel `flock(2)` on `<profiles_dir>/.profiles.lock`, `0600` `create_new(true)`
//!   temp files, and atomic `hard_link` so concurrent `create_profile` operations never
//!   silently overwrite existing profiles (`CoreError::SessionAlreadyExists` -> `exit 6`).

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs::{self, DirBuilder};
use std::io::{ErrorKind, Read};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use dpissoff_core::config::CONFIG_SCHEMA_VERSION;
use dpissoff_core::profile::{
    MAX_PROFILE_BYTES, ProfileName, SplitPosition, StrategySpec, ValidatedProfile,
};
use dpissoff_core::{CoreError, CoreResult};

use crate::runtime::{
    OpenReadonlyError, acquire_flock_at, current_non_root_euid, ensure_private_dir,
    open_regular_file_readonly, write_private_temp_at,
};

const REQUIRED_DIR_MODE: u32 = 0o700;

/// Specification for creating a new local profile TOML document via [`ProfileStore::create_profile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewProfileSpec {
    /// Validated profile name (`^[a-z0-9][a-z0-9-]{0,31}$`).
    pub name: ProfileName,
    /// Absolute executable path (`exec`).
    pub exec: String,
    /// Static `argv` arguments passed without shell invocation.
    pub args: Vec<String>,
    /// Application kind (`"chromium"` or `"generic"`).
    pub kind: String,
    /// Domain patterns (`example.com` or `*.example.com`).
    pub domains: Vec<String>,
    /// DPI strategy rules (`split:<pos>` / `tlsrec:<pos>`).
    pub strategies: Vec<String>,
    /// Allowed destination TCP ports (`1..=65535`).
    pub ports: Vec<u16>,
    /// Optional single-instance lockfile hint.
    pub lockfile: Option<String>,
}

/// Summary entry returned by [`ProfileStore::list_profiles`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileEntry {
    /// Profile name derived from filename stem `<name>.toml`.
    pub name: String,
    /// Whether the profile passed strict core TOML & file-safety validation.
    pub valid: bool,
    /// Validated application kind, if valid.
    pub kind: Option<String>,
    /// Validated executable path, if valid.
    pub exec: Option<String>,
    /// Validated destination TCP ports.
    pub ports: Vec<u16>,
    /// Validated domain rules.
    pub domains: Vec<String>,
    /// Validated strategy strings.
    pub strategies: Vec<String>,
    /// Static error detail if invalid/unreadable.
    pub error: Option<String>,
}

/// Safe bounded TOML file reader shared by [`ProfileStore`] and CLI `validate` subcommands
/// (`M6-F02`).
///
/// Opens the target with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, verifies regular-file and
/// ownership checks on the open file descriptor, flags `(mode & 0o022) != 0` group/world write
/// permissions via `bool`, and enforces a strict `max_bytes` UTF-8 read cap.
pub(crate) fn read_verified_toml_file(
    path: &Path,
    max_bytes: usize,
    expected_uid: u32,
    allow_root_owner: bool,
    kind_label: &str,
) -> CoreResult<(String, bool)> {
    let make_err = |msg: String| -> CoreError {
        if kind_label == "profile" {
            CoreError::InvalidProfile(msg)
        } else {
            CoreError::InvalidConfig(msg)
        }
    };

    let (file, meta) =
        match open_regular_file_readonly(path, max_bytes, expected_uid, allow_root_owner) {
            Ok(ok) => ok,
            Err(OpenReadonlyError::NotFound) => {
                return Err(make_err(format!("{kind_label} file does not exist")));
            }
            Err(OpenReadonlyError::NotRegularOrSymlink) => {
                return Err(make_err(format!(
                    "{kind_label} path must be a regular non-symlink file"
                )));
            }
            Err(OpenReadonlyError::UntrustedOwner) => {
                return Err(make_err(format!(
                    "{kind_label} file is not owned by the current user"
                )));
            }
            Err(OpenReadonlyError::TooLarge) => {
                return Err(make_err(format!(
                    "{kind_label} file exceeds {max_bytes} bytes"
                )));
            }
            Err(OpenReadonlyError::IoFailed) => {
                return Err(make_err(format!("failed to open {kind_label} file")));
            }
        };

    let has_group_or_world_write = (meta.permissions().mode() & 0o022) != 0;

    let mut content = String::new();
    let max_read = (max_bytes as u64).saturating_add(1);
    file.take(max_read)
        .read_to_string(&mut content)
        .map_err(|_| make_err(format!("{kind_label} file must be valid UTF-8")))?;
    if content.len() > max_bytes {
        return Err(make_err(format!(
            "{kind_label} file exceeds {max_bytes} bytes"
        )));
    }

    Ok((content, has_group_or_world_write))
}

/// Manages `<XDG_CONFIG_HOME|HOME/.config>/dpissoff/profiles/*.toml` strictly under
/// rootless ownership and atomic creation invariants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileStore {
    config_base: PathBuf,
    config_root: PathBuf,
    profiles_dir: PathBuf,
    expected_uid: u32,
}

impl ProfileStore {
    /// Resolves the user's configuration base (`$XDG_CONFIG_HOME` or `$HOME/.config`),
    /// verifies current non-root EUID, and constructs a [`ProfileStore`].
    pub fn from_env() -> CoreResult<Self> {
        let uid = current_non_root_euid()?;
        let base = resolve_config_base_from_env(
            std::env::var_os("XDG_CONFIG_HOME").as_deref(),
            std::env::var_os("HOME").as_deref(),
        )?;
        Ok(Self::with_base_dir(base, uid))
    }

    /// Constructs a [`ProfileStore`] rooted at `<base>/dpissoff/profiles` for testing.
    #[must_use]
    pub fn with_base_dir(config_base: PathBuf, expected_uid: u32) -> Self {
        let config_root = config_base.join("dpissoff");
        let profiles_dir = config_root.join("profiles");
        Self {
            config_base,
            config_root,
            profiles_dir,
            expected_uid,
        }
    }

    /// Returns `<base>/dpissoff/profiles`.
    #[must_use]
    pub fn profiles_dir(&self) -> &Path {
        &self.profiles_dir
    }

    /// Returns `<base>/dpissoff/config.toml`.
    #[must_use]
    pub fn config_path(&self) -> PathBuf {
        self.config_root.join("config.toml")
    }

    /// Returns `<base>/dpissoff/profiles/<name>.toml`.
    #[must_use]
    pub fn profile_path(&self, name: &ProfileName) -> PathBuf {
        self.profiles_dir.join(format!("{}.toml", name.as_str()))
    }

    /// Lists all `.toml` profiles in [`Self::profiles_dir`] read-only without mutating disk.
    pub fn list_profiles(&self) -> CoreResult<Vec<ProfileEntry>> {
        if !self.verify_dirs_readonly()? {
            return Ok(Vec::new());
        }

        let entries = fs::read_dir(&self.profiles_dir).map_err(|_| {
            CoreError::FilesystemSecurity("failed to read local profiles directory".to_owned())
        })?;

        let mut results = Vec::new();
        for entry_res in entries {
            let entry = entry_res.map_err(|_| {
                CoreError::FilesystemSecurity("failed to iterate local profiles directory".into())
            })?;
            let file_name = entry.file_name();
            let Some(name_str) = file_name.to_str() else {
                continue;
            };
            if name_str.starts_with('.') {
                continue;
            }
            let Some(stem) = name_str.strip_suffix(".toml") else {
                continue;
            };
            if ProfileName::parse(stem).is_err() {
                results.push(ProfileEntry {
                    name: stem.to_owned(),
                    valid: false,
                    kind: None,
                    exec: None,
                    ports: Vec::new(),
                    domains: Vec::new(),
                    strategies: Vec::new(),
                    error: Some("invalid profile filename".to_owned()),
                });
                continue;
            }

            let path = entry.path();
            match read_verified_toml_file(
                &path,
                MAX_PROFILE_BYTES,
                self.expected_uid,
                false,
                "profile",
            )
            .and_then(|(content, _)| ValidatedProfile::from_toml_str(&content))
            {
                Ok(validated) if validated.name().as_str() == stem => {
                    results.push(ProfileEntry {
                        name: validated.name().as_str().to_owned(),
                        valid: true,
                        kind: Some(validated.kind().as_str().to_owned()),
                        exec: Some(validated.exec().as_str().to_owned()),
                        ports: validated.ports().to_vec(),
                        domains: validated
                            .domains()
                            .iter()
                            .map(|d| d.as_str().to_owned())
                            .collect(),
                        strategies: validated
                            .strategies()
                            .iter()
                            .map(|s| format_strategy(*s))
                            .collect(),
                        error: None,
                    });
                }
                Ok(_) => {
                    results.push(ProfileEntry {
                        name: stem.to_owned(),
                        valid: false,
                        kind: None,
                        exec: None,
                        ports: Vec::new(),
                        domains: Vec::new(),
                        strategies: Vec::new(),
                        error: Some("profile name inside file does not match filename".to_owned()),
                    });
                }
                Err(err) => {
                    results.push(ProfileEntry {
                        name: stem.to_owned(),
                        valid: false,
                        kind: None,
                        exec: None,
                        ports: Vec::new(),
                        domains: Vec::new(),
                        strategies: Vec::new(),
                        error: Some(err.to_string()),
                    });
                }
            }
        }

        results.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(results)
    }

    /// Reads and validates `<profiles_dir>/<name>.toml` read-only.
    /// Returns `(ValidatedProfile, has_group_or_world_write)`.
    pub fn show_profile(&self, name: &ProfileName) -> CoreResult<(ValidatedProfile, bool)> {
        if !self.verify_dirs_readonly()? {
            return Err(CoreError::InvalidProfile(
                "profile does not exist".to_owned(),
            ));
        }
        let path = self.profile_path(name);
        let (content, write_warn) = read_verified_toml_file(
            &path,
            MAX_PROFILE_BYTES,
            self.expected_uid,
            false,
            "profile",
        )?;
        let profile = ValidatedProfile::from_toml_str(&content)?;
        if profile.name() != name {
            return Err(CoreError::InvalidProfile(
                "profile name inside file does not match requested profile".to_owned(),
            ));
        }
        Ok((profile, write_warn))
    }

    /// Formats `spec`, validates it through [`ValidatedProfile::from_toml_str`] BEFORE writing,
    /// acquires a kernel `flock(2)` on `<profiles_dir>/.profiles.lock`, and atomically creates
    /// `<name>.toml` (`0600`) without ever overwriting an existing profile (`exit 6`).
    pub fn create_profile(&self, spec: &NewProfileSpec) -> CoreResult<(ValidatedProfile, PathBuf)> {
        let toml_text = format_profile_toml(spec);
        let validated = ValidatedProfile::from_toml_str(&toml_text)?;
        if validated.name() != &spec.name {
            return Err(CoreError::InvalidProfile(
                "rendered profile failed name consistency check".to_owned(),
            ));
        }

        self.ensure_layout()?;
        let lock_path = self.profiles_dir.join(".profiles.lock");
        let _lock = acquire_flock_at(&lock_path, self.expected_uid)?;

        let target = self.profile_path(&spec.name);
        match fs::symlink_metadata(&target) {
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(_) => {
                return Err(CoreError::FilesystemSecurity(
                    "failed to inspect existing profile path".to_owned(),
                ));
            }
            Ok(_) => {
                return Err(CoreError::SessionAlreadyExists(
                    "profile file already exists".to_owned(),
                ));
            }
        }

        let (tmp_path, _, _) = write_private_temp_at(
            &self.profiles_dir,
            &format!(".tmp-profile-{}", spec.name.as_str()),
            self.expected_uid,
            toml_text.as_bytes(),
        )?;
        let link_res = fs::hard_link(&tmp_path, &target);
        let _ = fs::remove_file(&tmp_path);

        match link_res {
            Ok(()) => Ok((validated, target)),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => Err(
                CoreError::SessionAlreadyExists("profile file already exists".to_owned()),
            ),
            Err(_) => Err(CoreError::FilesystemSecurity(
                "failed to atomically create profile file".to_owned(),
            )),
        }
    }

    /// Atomically removes `<profiles_dir>/<name>.toml` under kernel `flock(2)` after verifying
    /// regular non-symlink ownership. Rejects missing profiles with `CoreError::InvalidProfile`.
    pub fn remove_profile(&self, name: &ProfileName) -> CoreResult<()> {
        if !self.verify_dirs_readonly()? {
            return Err(CoreError::InvalidProfile(
                "profile does not exist".to_owned(),
            ));
        }

        let lock_path = self.profiles_dir.join(".profiles.lock");
        let _lock = acquire_flock_at(&lock_path, self.expected_uid)?;

        let target = self.profile_path(name);
        let meta = match fs::symlink_metadata(&target) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(CoreError::InvalidProfile(
                    "profile does not exist".to_owned(),
                ));
            }
            Err(_) => {
                return Err(CoreError::FilesystemSecurity(
                    "failed to inspect profile file before removal".to_owned(),
                ));
            }
        };

        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(CoreError::FilesystemSecurity(
                "profile path must be a regular non-symlink file".to_owned(),
            ));
        }
        if meta.uid() != self.expected_uid {
            return Err(CoreError::FilesystemSecurity(
                "profile file is not owned by the current user".to_owned(),
            ));
        }

        fs::remove_file(&target)
            .map_err(|_| CoreError::FilesystemSecurity("failed to remove profile file".to_owned()))
    }

    fn verify_dirs_readonly(&self) -> CoreResult<bool> {
        verify_existing_base_dir_owner(&self.config_base, self.expected_uid)?;
        for dir in [&self.config_root, &self.profiles_dir] {
            match fs::symlink_metadata(dir) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        return Err(CoreError::FilesystemSecurity(
                            "profile configuration directory must be a real directory, not a symlink"
                                .to_owned(),
                        ));
                    }
                    if meta.uid() != self.expected_uid {
                        return Err(CoreError::FilesystemSecurity(
                            "profile configuration directory is not owned by the current user"
                                .to_owned(),
                        ));
                    }
                    if (meta.mode() & 0o022) != 0 {
                        return Err(CoreError::FilesystemSecurity(
                            "profile configuration directory must not be group/world-writable"
                                .to_owned(),
                        ));
                    }
                }
                Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
                Err(_) => {
                    return Err(CoreError::FilesystemSecurity(
                        "failed to inspect profile configuration directory".to_owned(),
                    ));
                }
            }
        }
        Ok(true)
    }

    fn ensure_layout(&self) -> CoreResult<()> {
        match fs::symlink_metadata(&self.config_base) {
            Err(err) if err.kind() == ErrorKind::NotFound => {
                DirBuilder::new()
                    .recursive(true)
                    .mode(REQUIRED_DIR_MODE)
                    .create(&self.config_base)
                    .map_err(|_| {
                        CoreError::FilesystemSecurity(
                            "failed to create user configuration base directory".to_owned(),
                        )
                    })?;
            }
            Err(_) => {
                return Err(CoreError::FilesystemSecurity(
                    "failed to inspect user configuration base directory".to_owned(),
                ));
            }
            Ok(_) => {}
        }
        verify_existing_base_dir_owner(&self.config_base, self.expected_uid)?;
        ensure_private_dir(&self.config_root, self.expected_uid)?;
        ensure_private_dir(&self.profiles_dir, self.expected_uid)?;
        Ok(())
    }
}

fn verify_existing_base_dir_owner(base: &Path, expected_uid: u32) -> CoreResult<()> {
    let meta = match fs::symlink_metadata(base) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Err(CoreError::RuntimeDirectory(
                "user configuration base directory does not exist".to_owned(),
            ));
        }
        Err(_) => {
            return Err(CoreError::FilesystemSecurity(
                "user configuration base directory cannot be inspected".to_owned(),
            ));
        }
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(CoreError::FilesystemSecurity(
            "configuration base path must be a real directory, not a symlink".to_owned(),
        ));
    }
    if meta.uid() != expected_uid {
        return Err(CoreError::FilesystemSecurity(
            "configuration base directory is not owned by the current user".to_owned(),
        ));
    }
    if (meta.mode() & 0o022) != 0 {
        return Err(CoreError::FilesystemSecurity(
            "configuration base directory must not be group/world-writable".to_owned(),
        ));
    }
    Ok(())
}

fn resolve_config_base_from_env(
    xdg_config_home: Option<&OsStr>,
    home: Option<&OsStr>,
) -> CoreResult<PathBuf> {
    if let Some(raw_xdg) = xdg_config_home {
        if !raw_xdg.is_empty() {
            return validate_absolute_config_path(raw_xdg, "XDG_CONFIG_HOME");
        }
    }
    let Some(raw_home) = home else {
        return Err(CoreError::RuntimeDirectory(
            "neither XDG_CONFIG_HOME nor HOME is set".to_owned(),
        ));
    };
    if raw_home.is_empty() {
        return Err(CoreError::RuntimeDirectory(
            "HOME is empty; cannot resolve configuration directory".to_owned(),
        ));
    }
    let home_dir = validate_absolute_config_path(raw_home, "HOME")?;
    Ok(home_dir.join(".config"))
}

fn validate_absolute_config_path(raw: &OsStr, var_name: &str) -> CoreResult<PathBuf> {
    let s = raw
        .to_str()
        .ok_or_else(|| CoreError::RuntimeDirectory(format!("{var_name} must be valid UTF-8")))?;
    if s.as_bytes().contains(&0) || s.chars().any(char::is_control) {
        return Err(CoreError::RuntimeDirectory(format!(
            "{var_name} must not contain control characters"
        )));
    }
    let path = PathBuf::from(s);
    if !path.is_absolute() {
        return Err(CoreError::RuntimeDirectory(format!(
            "{var_name} must be an absolute path"
        )));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(CoreError::RuntimeDirectory(format!(
            "{var_name} must not contain '..' traversal segments"
        )));
    }
    Ok(path)
}

/// Formats a canonical [`StrategySpec`] string compatible with `ValidatedProfile`.
#[must_use]
pub fn format_strategy(spec: StrategySpec) -> String {
    let format_pos = |pos: SplitPosition| -> String {
        match pos {
            SplitPosition::Sni => "sni".to_owned(),
            SplitPosition::SniPlus(n) => format!("sni+{n}"),
            SplitPosition::Offset(n) => n.to_string(),
        }
    };
    match spec {
        StrategySpec::Split(pos) => format!("split:{}", format_pos(pos)),
        StrategySpec::TlsRecord(pos) => format!("tlsrec:{}", format_pos(pos)),
    }
}

fn format_toml_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn format_string_array(items: &[String]) -> String {
    let quoted: Vec<String> = items.iter().map(|s| format_toml_string(s)).collect();
    format!("[{}]", quoted.join(", "))
}

fn format_profile_toml(spec: &NewProfileSpec) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "version = {CONFIG_SCHEMA_VERSION}");
    let _ = writeln!(out, "name = {}", format_toml_string(spec.name.as_str()));
    let _ = writeln!(out, "exec = {}", format_toml_string(&spec.exec));
    if !spec.args.is_empty() {
        let _ = writeln!(out, "args = {}", format_string_array(&spec.args));
    }
    let _ = writeln!(out, "kind = {}", format_toml_string(&spec.kind));
    if !spec.domains.is_empty() {
        let _ = writeln!(out, "domains = {}", format_string_array(&spec.domains));
    }
    let _ = writeln!(
        out,
        "strategies = {}",
        format_string_array(&spec.strategies)
    );
    let port_strs: Vec<String> = spec.ports.iter().map(u16::to_string).collect();
    let _ = writeln!(out, "ports = [{}]", port_strs.join(", "));
    if let Some(lockfile) = &spec.lockfile {
        let _ = writeln!(out, "lockfile = {}", format_toml_string(lockfile));
    }
    out
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Barrier};
    use std::thread;

    use super::*;

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_config_base(tag: &str) -> Result<PathBuf, Box<dyn Error>> {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "dpissoff-profile-store-{tag}-{}-{n}",
            std::process::id()
        ));
        if dir.exists() {
            fs::remove_dir_all(&dir)?;
        }
        fs::create_dir_all(&dir)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        Ok(dir)
    }

    fn sample_spec(name: &str) -> CoreResult<NewProfileSpec> {
        Ok(NewProfileSpec {
            name: ProfileName::parse(name)?,
            exec: "/usr/bin/true".to_owned(),
            args: Vec::new(),
            kind: "generic".to_owned(),
            domains: vec!["example.com".to_owned()],
            strategies: vec!["tlsrec:sni".to_owned()],
            ports: vec![443],
            lockfile: None,
        })
    }

    #[test]
    fn profile_store_create_list_show_rm_and_rejects_overwrite_or_symlinks()
    -> Result<(), Box<dyn Error>> {
        let base = temp_config_base("crud")?;
        let uid = current_non_root_euid()?;
        let store = ProfileStore::with_base_dir(base.clone(), uid);

        // Missing directory read-only list returns empty cleanly without creating dirs.
        assert!(store.list_profiles()?.is_empty());
        assert!(!store.profiles_dir().exists());

        // Invalid spec rejected BEFORE creating directory structure.
        let mut bad_spec = sample_spec("bad")?;
        bad_spec.exec = "/bin/sh -c id".to_owned();
        assert!(matches!(
            store.create_profile(&bad_spec),
            Err(CoreError::InvalidProfile(_))
        ));
        assert!(!store.profiles_dir().exists());

        // Create two valid profiles atomically.
        let spec_a = sample_spec("alpha")?;
        let spec_b = sample_spec("beta")?;
        let (prof_a, path_a) = store.create_profile(&spec_a)?;
        assert_eq!(prof_a.name().as_str(), "alpha");
        assert!(path_a.exists());
        assert_eq!(
            fs::symlink_metadata(&path_a)?.permissions().mode() & 0o777,
            0o600
        );
        let _ = store.create_profile(&spec_b)?;

        // Duplicate create must fail with SessionAlreadyExists without modifying existing file.
        let original_bytes = fs::read(&path_a)?;
        let mut alt_a = spec_a;
        alt_a.ports = vec![80];
        assert!(matches!(
            store.create_profile(&alt_a),
            Err(CoreError::SessionAlreadyExists(_))
        ));
        assert_eq!(fs::read(&path_a)?, original_bytes);

        // `show_profile` and `list_profiles` validate via core schema.
        let (shown, warn) = store.show_profile(&ProfileName::parse("alpha")?)?;
        assert_eq!(shown.ports(), &[443]);
        assert!(!warn);

        // Write a corrupt profile directly -> `list_profiles` surfaces `valid = false` cleanly.
        let corrupt_path = store.profiles_dir().join("broken.toml");
        fs::write(&corrupt_path, b"not valid toml ===\n")?;
        let listed = store.list_profiles()?;
        assert_eq!(listed.len(), 3);
        assert_eq!(listed[0].name, "alpha");
        assert!(listed[0].valid);
        assert_eq!(listed[1].name, "beta");
        assert!(listed[1].valid);
        assert_eq!(listed[2].name, "broken");
        assert!(!listed[2].valid);

        // Symlink inside profiles dir is rejected on `show_profile` and `remove_profile`.
        let evil_link = store.profiles_dir().join("sym.toml");
        std::os::unix::fs::symlink(&path_a, &evil_link)?;
        assert!(matches!(
            store.show_profile(&ProfileName::parse("sym")?),
            Err(CoreError::InvalidProfile(_))
        ));
        assert!(matches!(
            store.remove_profile(&ProfileName::parse("sym")?),
            Err(CoreError::FilesystemSecurity(_))
        ));
        let _ = fs::remove_file(&evil_link);

        // Remove `alpha`, verify missing remove returns InvalidProfile.
        store.remove_profile(&ProfileName::parse("alpha")?)?;
        assert!(!path_a.exists());
        assert!(matches!(
            store.remove_profile(&ProfileName::parse("alpha")?),
            Err(CoreError::InvalidProfile(_))
        ));

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn concurrent_profile_create_allows_exactly_one_winner() -> Result<(), Box<dyn Error>> {
        let base = temp_config_base("race")?;
        let uid = current_non_root_euid()?;
        let store = Arc::new(ProfileStore::with_base_dir(base.clone(), uid));
        let barrier = Arc::new(Barrier::new(4));

        let mut threads = Vec::new();
        for _ in 0..4 {
            let st = Arc::clone(&store);
            let b = Arc::clone(&barrier);
            threads.push(thread::spawn(move || -> CoreResult<bool> {
                let spec = sample_spec("raced")?;
                b.wait();
                match st.create_profile(&spec) {
                    Ok(_) => Ok(true),
                    Err(CoreError::SessionAlreadyExists(_)) => Ok(false),
                    Err(e) => Err(e),
                }
            }));
        }

        let mut winners = 0_usize;
        for t in threads {
            if t.join().map_err(|_| "worker panicked")?? {
                winners += 1;
            }
        }
        assert_eq!(winners, 1);

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn covers_missing_dir_stem_mismatch_perm_warning_and_chromium_roundtrip()
    -> Result<(), Box<dyn Error>> {
        let base = temp_config_base("edges")?;
        let uid = current_non_root_euid()?;
        let store = ProfileStore::with_base_dir(base.clone(), uid);

        // Nonexistent profiles dir yields empty list and missing `show_profile` error.
        assert!(store.list_profiles()?.is_empty());
        assert!(matches!(
            store.show_profile(&ProfileName::parse("absent")?),
            Err(CoreError::InvalidProfile(_))
        ));

        // Round-trip a chromium profile with extra args and lockfile hint.
        let spec = NewProfileSpec {
            name: ProfileName::parse("browser")?,
            exec: "/usr/bin/true".to_owned(),
            kind: "chromium".to_owned(),
            ports: vec![443, 8443],
            domains: vec!["example.com".to_owned()],
            strategies: vec!["tlsrec:sni".to_owned()],
            args: vec!["--flag=1".to_owned()],
            lockfile: Some("SingletonLock".to_owned()),
        };
        let (_, path) = store.create_profile(&spec)?;
        let (loaded, warn) = store.show_profile(&spec.name)?;
        assert!(!warn);
        assert_eq!(loaded.kind(), dpissoff_core::profile::AppKind::Chromium);
        assert_eq!(loaded.ports(), &[443, 8443]);

        // Group-writable profile emits permission warning on `show_profile`.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o660))?;
        let (_, perm_warn) = store.show_profile(&spec.name)?;
        assert!(perm_warn);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;

        // Non-.toml file and subdirectory are ignored; stem mismatch is flagged invalid.
        fs::write(store.profiles_dir().join("notes.txt"), b"ignore me")?;
        fs::create_dir(store.profiles_dir().join("nested.toml"))?;
        fs::write(
            store.profiles_dir().join("wrong.toml"),
            b"version = 1\nname = \"right\"\nexec = \"/usr/bin/true\"\nkind = \"generic\"\ndomains = [\"example.com\"]\nstrategies = [\"split:2\"]\nports = [443]\n",
        )?;
        let listed = store.list_profiles()?;
        assert_eq!(listed.len(), 3);
        assert!(listed.iter().any(|e| e.name == "wrong" && !e.valid));
        assert!(listed.iter().any(|e| e.name == "nested" && !e.valid));

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn covers_read_errors_env_resolution_dir_security_and_formatting() -> Result<(), Box<dyn Error>>
    {
        use std::os::unix::ffi::OsStrExt;

        let base = temp_config_base("sec-fmt")?;
        let uid = current_non_root_euid()?;
        let other_uid = if uid == 1 { 2 } else { 1 };

        // read_verified_toml_file error branches for both "profile" and "config".
        let missing = base.join("nope.toml");
        assert!(matches!(
            read_verified_toml_file(&missing, 64, uid, false, "profile"),
            Err(CoreError::InvalidProfile(_))
        ));
        assert!(matches!(
            read_verified_toml_file(&missing, 64, uid, false, "config"),
            Err(CoreError::InvalidConfig(_))
        ));
        let dir_path = base.join("dir.toml");
        fs::create_dir(&dir_path)?;
        assert!(matches!(
            read_verified_toml_file(&dir_path, 64, uid, false, "config"),
            Err(CoreError::InvalidConfig(_))
        ));
        let file_path = base.join("data.toml");
        fs::write(&file_path, b"0123456789")?;
        assert!(matches!(
            read_verified_toml_file(&file_path, 64, other_uid, false, "profile"),
            Err(CoreError::InvalidProfile(_))
        ));
        assert!(matches!(
            read_verified_toml_file(&file_path, 4, uid, false, "profile"),
            Err(CoreError::InvalidProfile(_))
        ));
        fs::write(&file_path, [0xff, 0xfe])?;
        assert!(matches!(
            read_verified_toml_file(&file_path, 64, uid, false, "config"),
            Err(CoreError::InvalidConfig(_))
        ));

        // resolve_config_base_from_env & validate_absolute_config_path.
        assert_eq!(
            resolve_config_base_from_env(Some(OsStr::new("/xdg")), Some(OsStr::new("/home/u")))?,
            PathBuf::from("/xdg")
        );
        assert_eq!(
            resolve_config_base_from_env(Some(OsStr::new("")), Some(OsStr::new("/home/u")))?,
            PathBuf::from("/home/u/.config")
        );
        assert!(resolve_config_base_from_env(None, None).is_err());
        assert!(resolve_config_base_from_env(None, Some(OsStr::new(""))).is_err());
        assert!(validate_absolute_config_path(OsStr::from_bytes(&[0xff]), "X").is_err());
        assert!(validate_absolute_config_path(OsStr::new("/a\nb"), "X").is_err());
        assert!(validate_absolute_config_path(OsStr::new("rel/path"), "X").is_err());
        assert!(validate_absolute_config_path(OsStr::new("/a/../b"), "X").is_err());

        // Base dir security checks (missing, symlink, wrong owner, group-writable).
        let missing_store = ProfileStore::with_base_dir(base.join("absent-base"), uid);
        assert!(matches!(
            missing_store.list_profiles(),
            Err(CoreError::RuntimeDirectory(_))
        ));
        let wrong_owner_store = ProfileStore::with_base_dir(base.clone(), other_uid);
        assert!(matches!(
            wrong_owner_store.list_profiles(),
            Err(CoreError::FilesystemSecurity(_))
        ));
        let gw_base = base.join("gw");
        fs::create_dir(&gw_base)?;
        fs::set_permissions(&gw_base, fs::Permissions::from_mode(0o775))?;
        assert!(matches!(
            ProfileStore::with_base_dir(gw_base.clone(), uid).list_profiles(),
            Err(CoreError::FilesystemSecurity(_))
        ));
        let sym_base = base.join("sym-base");
        std::os::unix::fs::symlink(&gw_base, &sym_base)?;
        assert!(matches!(
            ProfileStore::with_base_dir(sym_base, uid).list_profiles(),
            Err(CoreError::FilesystemSecurity(_))
        ));

        // ensure_layout creates missing config_base cleanly.
        let nested_base = base.join("auto-created/cfg");
        let nested_store = ProfileStore::with_base_dir(nested_base.clone(), uid);
        let (_, created_path) = nested_store.create_profile(&sample_spec("auto")?)?;
        assert!(created_path.exists());
        assert!(nested_base.is_dir());

        // Group-writable profiles_dir is rejected on list_profiles.
        fs::set_permissions(
            nested_store.profiles_dir(),
            fs::Permissions::from_mode(0o775),
        )?;
        assert!(matches!(
            nested_store.list_profiles(),
            Err(CoreError::FilesystemSecurity(_))
        ));
        fs::set_permissions(
            nested_store.profiles_dir(),
            fs::Permissions::from_mode(0o700),
        )?;

        // Invalid filename stem in profiles_dir is surfaced as invalid.
        fs::write(nested_store.profiles_dir().join("BAD_NAME.toml"), b"")?;
        let listed = nested_store.list_profiles()?;
        assert!(listed.iter().any(|e| e.name == "BAD_NAME" && !e.valid));

        // show_profile rejects stem mismatch inside file.
        fs::write(
            nested_store.profiles_dir().join("mismatch.toml"),
            b"version = 1\nname = \"other\"\nexec = \"/usr/bin/true\"\nkind = \"generic\"\ndomains = [\"example.com\"]\nstrategies = [\"split:2\"]\nports = [443]\n",
        )?;
        assert!(matches!(
            nested_store.show_profile(&ProfileName::parse("mismatch")?),
            Err(CoreError::InvalidProfile(_))
        ));

        // remove_profile on missing profiles dir returns InvalidProfile.
        let empty_base = base.join("empty-rm");
        fs::create_dir(&empty_base)?;
        fs::set_permissions(&empty_base, fs::Permissions::from_mode(0o700))?;
        assert!(matches!(
            ProfileStore::with_base_dir(empty_base, uid)
                .remove_profile(&ProfileName::parse("auto")?),
            Err(CoreError::InvalidProfile(_))
        ));

        // format_strategy & format_toml_string cover all variants and escape branches.
        assert_eq!(
            format_strategy(StrategySpec::Split(SplitPosition::Sni)),
            "split:sni"
        );
        assert_eq!(
            format_strategy(StrategySpec::Split(SplitPosition::SniPlus(2))),
            "split:sni+2"
        );
        assert_eq!(
            format_strategy(StrategySpec::Split(SplitPosition::Offset(3))),
            "split:3"
        );
        assert_eq!(
            format_strategy(StrategySpec::TlsRecord(SplitPosition::Sni)),
            "tlsrec:sni"
        );
        assert_eq!(
            format_strategy(StrategySpec::TlsRecord(SplitPosition::SniPlus(1))),
            "tlsrec:sni+1"
        );
        assert_eq!(
            format_strategy(StrategySpec::TlsRecord(SplitPosition::Offset(4))),
            "tlsrec:4"
        );
        let escaped = format_toml_string("a\"b\\c\x08d\x0ce\nf\rg\th\x01");
        assert_eq!(escaped, "\"a\\\"b\\\\c\\bd\\fe\\nf\\rg\\th\\u0001\"");

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }
}
