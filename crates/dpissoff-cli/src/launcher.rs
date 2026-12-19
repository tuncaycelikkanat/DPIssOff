//! Shell-free application launcher, `systemd --user` scope construction, Chromium
//! `--proxy-server` injection, and single-instance conflict detection
//! (`ADR-V2-003`, `REQ-V2-F02`, `REQ-V2-F09`, `REQ-V2-S05`).

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::net::SocketAddr;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use dpissoff_core::profile::{AppKind, ValidatedProfile};
use dpissoff_core::session::{ProcessIdentity, SessionId};
use dpissoff_core::{CoreError, CoreResult};

use crate::sys::pidfd::{ChildExitOutcome, ControlledChildGuard};

const SYSTEMD_RUN_CANDIDATES: [&str; 2] = ["/usr/bin/systemd-run", "/bin/systemd-run"];
const SYSTEMCTL_CANDIDATES: [&str; 2] = ["/usr/bin/systemctl", "/bin/systemctl"];
const CGROUP_CONTROLLERS_PATH: &str = "/sys/fs/cgroup/cgroup.controllers";
const MAX_PROC_READ_BYTES: u64 = 4096;
const DEFAULT_SCOPE_STOP_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_SCOPE_TERMINATE_GRACE: Duration = Duration::from_millis(100);

/// Application spawn backend controlling `systemd --user` scope wrapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaunchMode {
    /// Production default (`ADR-V2-003`): `systemd-run --user --scope --slice=app.slice`.
    SystemdUserScope {
        /// Absolute path to the `systemd-run` executable.
        systemd_run_path: PathBuf,
    },
    /// Direct `execve` spawn without `systemd-run` (for controlled tests / non-systemd fallback).
    Direct,
}

/// Verified `argv`-only process launch specification with zero shell interpolation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchSpec {
    /// Absolute executable path (`systemd-run` or target application binary).
    pub program: PathBuf,
    /// Ordered argument vector passed directly without a shell.
    pub args: Vec<String>,
    /// Canonical systemd scope unit name (`dpissoff-<profile>-<8hex>.scope`).
    pub scope_unit: String,
}

fn resolve_binary_from_candidates(candidates: &[&str], label: &str) -> CoreResult<PathBuf> {
    candidates
        .iter()
        .map(PathBuf::from)
        .find(|path| path.is_file())
        .ok_or_else(|| CoreError::RuntimeDirectory(format!("{label} binary not found")))
}

/// Locates `systemd-run` at canonical system paths without relying on `PATH` traversal.
pub fn resolve_systemd_run_path() -> CoreResult<PathBuf> {
    resolve_binary_from_candidates(&SYSTEMD_RUN_CANDIDATES, "systemd-run")
}

fn is_cgroup_v2_available_at(path: &Path) -> bool {
    path.is_file()
}

/// Returns `true` when cgroup v2 unified hierarchy controllers are mounted.
#[must_use]
pub fn is_cgroup_v2_available() -> bool {
    is_cgroup_v2_available_at(Path::new(CGROUP_CONTROLLERS_PATH))
}

/// Validates a systemd scope unit name against option injection and path traversal.
#[must_use]
pub fn is_valid_scope_unit(scope_unit: &str) -> bool {
    !scope_unit.is_empty()
        && !scope_unit.starts_with('-')
        && !scope_unit.contains('/')
        && !scope_unit.contains("..")
        && !scope_unit.contains('\0')
        && !scope_unit.chars().any(char::is_control)
}

/// Formats `--proxy-server=socks5://<loopback>:<port>` after validating loopback-only bounds.
pub fn format_socks5_proxy_flag(proxy_addr: SocketAddr) -> CoreResult<String> {
    if !proxy_addr.ip().is_loopback() || proxy_addr.port() == 0 {
        return Err(CoreError::InvalidArgument(
            "proxy listener address must be loopback with a non-zero port".to_owned(),
        ));
    }
    Ok(format!("--proxy-server=socks5://{proxy_addr}"))
}

/// Builds a shell-free [`LaunchSpec`] for `profile`, injecting `--proxy-server` only for
/// `AppKind::Chromium` and wrapping under `systemd-run --user --scope --slice=app.slice` when
/// [`LaunchMode::SystemdUserScope`] is selected.
pub fn build_launch_spec(
    profile: &ValidatedProfile,
    session_id: SessionId,
    proxy_addr: SocketAddr,
    mode: &LaunchMode,
) -> CoreResult<LaunchSpec> {
    if profile.kind() == AppKind::Chromium {
        for arg in profile.args() {
            if arg == "--proxy-server" || arg.starts_with("--proxy-server=") {
                return Err(CoreError::InvalidProfile(
                    "profile args must not override --proxy-server".to_owned(),
                ));
            }
        }
    }

    let scope_unit = session_id.scope_unit(profile.name());
    let mut app_args = Vec::with_capacity(profile.args().len() + 1);
    if profile.kind() == AppKind::Chromium {
        app_args.push(format_socks5_proxy_flag(proxy_addr)?);
    } else if !proxy_addr.ip().is_loopback() || proxy_addr.port() == 0 {
        return Err(CoreError::InvalidArgument(
            "proxy listener address must be loopback with a non-zero port".to_owned(),
        ));
    }
    app_args.extend(profile.args().iter().cloned());

    match mode {
        LaunchMode::SystemdUserScope { systemd_run_path } => {
            if !systemd_run_path.is_absolute() {
                return Err(CoreError::InvalidArgument(
                    "systemd-run path must be absolute".to_owned(),
                ));
            }
            let mut args = Vec::with_capacity(7 + app_args.len());
            args.push("--user".to_owned());
            args.push("--scope".to_owned());
            args.push("--slice=app.slice".to_owned());
            args.push(format!("--unit={scope_unit}"));
            args.push("--".to_owned());
            args.push(profile.exec().as_str().to_owned());
            args.extend(app_args);
            Ok(LaunchSpec {
                program: systemd_run_path.clone(),
                args,
                scope_unit,
            })
        }
        LaunchMode::Direct => Ok(LaunchSpec {
            program: PathBuf::from(profile.exec().as_str()),
            args: app_args,
            scope_unit,
        }),
    }
}

/// Resolves an optional profile lockfile hint into an absolute path using `XDG_CONFIG_HOME` / `HOME`.
#[must_use]
pub fn resolve_lockfile_path(profile: &ValidatedProfile) -> Option<PathBuf> {
    let xdg = std::env::var_os("XDG_CONFIG_HOME");
    let home = std::env::var_os("HOME");
    resolve_lockfile_path_with_env(profile, xdg.as_deref(), home.as_deref())
}

fn resolve_lockfile_path_with_env(
    profile: &ValidatedProfile,
    xdg_config_home: Option<&OsStr>,
    home: Option<&OsStr>,
) -> Option<PathBuf> {
    let lf = profile.lockfile()?;
    if lf.starts_with('/') {
        return Some(PathBuf::from(lf));
    }
    let abs_home = home.map(PathBuf::from).filter(|path| path.is_absolute());
    if let Some(rel) = lf.strip_prefix("~/") {
        return abs_home.map(|path| path.join(rel));
    }
    let base = match xdg_config_home.map(PathBuf::from) {
        Some(path) if path.is_absolute() => path,
        _ => abs_home?.join(".config"),
    };
    Some(base.join(profile.name().as_str()).join(lf))
}

/// Checks whether a Chromium/application lockfile indicates a live conflicting instance (`exit 6`).
pub fn check_lockfile_conflict(lockfile_path: &Path) -> CoreResult<()> {
    let meta = match fs::symlink_metadata(lockfile_path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(_) => {
            return Err(CoreError::FilesystemSecurity(
                "failed to inspect target application lockfile".to_owned(),
            ));
        }
    };
    if meta.file_type().is_symlink() {
        if let Ok(target) = fs::read_link(lockfile_path) {
            let target_str = target.to_string_lossy();
            if let Some((_, pid_str)) = target_str.rsplit_once('-') {
                if !pid_str.is_empty() && pid_str.bytes().all(|b| b.is_ascii_digit()) {
                    if let Ok(pid) = pid_str.parse::<u32>() {
                        if pid > 0 {
                            return match fs::metadata(format!("/proc/{pid}")) {
                                Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
                                Ok(_) | Err(_) => Err(CoreError::SessionAlreadyExists(
                                    "target application lockfile points to a running instance"
                                        .to_owned(),
                                )),
                            };
                        }
                    }
                }
            }
        }
        return Err(CoreError::SessionAlreadyExists(
            "target application lockfile is present".to_owned(),
        ));
    }
    Err(CoreError::SessionAlreadyExists(
        "target application lockfile already exists".to_owned(),
    ))
}

/// Checks `/proc/<pid>/exe` and `/proc/<pid>/cmdline` for an already-running same-UID instance.
pub fn check_running_exec_conflict(exec: &Path, expected_uid: u32) -> CoreResult<()> {
    check_running_exec_conflict_in(Path::new("/proc"), exec, expected_uid)
}

fn check_running_exec_conflict_in(
    proc_root: &Path,
    exec: &Path,
    expected_uid: u32,
) -> CoreResult<()> {
    let canonical_exec = fs::canonicalize(exec).unwrap_or_else(|_| exec.to_path_buf());
    let entries = fs::read_dir(proc_root).map_err(|_| {
        CoreError::RuntimeDirectory(
            "failed to inspect /proc for running application instances".to_owned(),
        )
    })?;
    let self_pid = std::process::id();

    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.is_empty() || !name_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(pid) = name_str.parse::<u32>() else {
            continue;
        };
        if pid == 0 || pid == self_pid {
            continue;
        }

        let proc_dir = entry.path();
        let Ok(meta) = fs::metadata(&proc_dir) else {
            continue;
        };
        if meta.uid() != expected_uid {
            continue;
        }

        if let Ok(exe_path) = fs::read_link(proc_dir.join("exe")) {
            if exe_path == canonical_exec {
                return Err(CoreError::SessionAlreadyExists(
                    "target application is already running".to_owned(),
                ));
            }
        }

        if let Some(argv0) = read_proc_argv0(&proc_dir.join("cmdline")) {
            let argv0_path = Path::new(&argv0);
            if argv0_path == exec || argv0_path == canonical_exec {
                return Err(CoreError::SessionAlreadyExists(
                    "target application is already running".to_owned(),
                ));
            }
        }
    }

    Ok(())
}

fn read_proc_argv0(cmdline_path: &Path) -> Option<String> {
    let mut file = File::open(cmdline_path).ok()?;
    let mut buf = Vec::with_capacity(256);
    file.by_ref()
        .take(MAX_PROC_READ_BYTES)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.is_empty() {
        return None;
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let first = buf.get(..end)?;
    if first.is_empty() {
        return None;
    }
    std::str::from_utf8(first).ok().map(str::to_owned)
}

/// Enforces pre-launch single-instance conflict checks (`lockfile` + Chromium exec/cmdline scan).
pub fn check_single_instance(profile: &ValidatedProfile, expected_uid: u32) -> CoreResult<()> {
    if profile.lockfile().is_some() {
        let Some(lf_path) = resolve_lockfile_path(profile) else {
            return Err(CoreError::RuntimeDirectory(
                "cannot resolve configured profile lockfile path".to_owned(),
            ));
        };
        check_lockfile_conflict(&lf_path)?;
    }
    if profile.kind() == AppKind::Chromium {
        check_running_exec_conflict(Path::new(profile.exec().as_str()), expected_uid)?;
    }
    Ok(())
}

/// Parses Linux cgroup v2 `cgroup.events` content for the `populated` state.
#[must_use]
pub fn parse_cgroup_events_populated(content: &str) -> Option<bool> {
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() == Some("populated") {
            return match parts.next() {
                Some("1") if parts.next().is_none() => Some(true),
                Some("0") if parts.next().is_none() => Some(false),
                _ => None,
            };
        }
    }
    None
}

/// Returns the canonical systemd `--user` `app.slice` cgroup v2 directory for `scope_unit`.
#[must_use]
pub fn scope_cgroup_dir(uid: u32, scope_unit: &str) -> PathBuf {
    PathBuf::from(format!(
        "/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/{scope_unit}"
    ))
}

fn is_scope_populated_at(events_path: &Path) -> Option<bool> {
    let mut file = File::open(events_path).ok()?;
    let mut content = String::new();
    file.by_ref()
        .take(MAX_PROC_READ_BYTES)
        .read_to_string(&mut content)
        .ok()?;
    parse_cgroup_events_populated(&content)
}

/// Reads `cgroup.events` for `scope_unit` (`<= 4 KiB`) and reports whether tasks remain populated.
#[must_use]
pub fn is_scope_populated(uid: u32, scope_unit: &str) -> Option<bool> {
    if !is_valid_scope_unit(scope_unit) {
        return None;
    }
    let events_path = scope_cgroup_dir(uid, scope_unit).join("cgroup.events");
    is_scope_populated_at(&events_path)
}

fn stop_systemd_scope_with_args(bin: &Path, args: &[&str], timeout: Duration) -> bool {
    let Ok(mut guard) = ControlledChildGuard::spawn_absolute(bin, args) else {
        return false;
    };
    match guard.wait_bounded(timeout) {
        Ok(Some(ChildExitOutcome::Exited(0))) => true,
        Ok(Some(_)) | Err(_) => false,
        Ok(None) => {
            let _ = guard.terminate_gracefully(DEFAULT_SCOPE_TERMINATE_GRACE);
            false
        }
    }
}

fn stop_systemd_scope_with_bin(bin: &Path, scope_unit: &str, timeout: Duration) -> bool {
    if !is_valid_scope_unit(scope_unit) {
        return false;
    }
    stop_systemd_scope_with_args(bin, &["--user", "stop", "--", scope_unit], timeout)
}

/// Requests `systemctl --user stop -- <scope_unit>` with bounded wait and zero shell/proxy leakage.
#[must_use]
pub fn stop_systemd_scope(scope_unit: &str) -> bool {
    if !is_valid_scope_unit(scope_unit) {
        return false;
    }
    let Ok(bin) = resolve_binary_from_candidates(&SYSTEMCTL_CANDIDATES, "systemctl") else {
        return false;
    };
    stop_systemd_scope_with_bin(&bin, scope_unit, DEFAULT_SCOPE_STOP_TIMEOUT)
}

/// Supervised handle to a launched profile application process and its scope unit metadata.
#[derive(Debug)]
pub struct LaunchedApp {
    guard: ControlledChildGuard,
    scope_unit: String,
    mode: LaunchMode,
}

impl LaunchedApp {
    /// Returns the captured `(pid, start_time_ticks)` identity of the spawned child.
    #[must_use]
    pub const fn identity(&self) -> ProcessIdentity {
        self.guard.identity()
    }

    /// Returns the systemd scope unit name (`dpissoff-<profile>-<8hex>.scope`).
    #[must_use]
    pub fn scope_unit(&self) -> &str {
        &self.scope_unit
    }

    /// Returns the [`LaunchMode`] used to spawn this application.
    #[must_use]
    pub const fn mode(&self) -> &LaunchMode {
        &self.mode
    }

    /// Borrows the underlying [`ControlledChildGuard`].
    #[must_use]
    pub const fn guard(&self) -> &ControlledChildGuard {
        &self.guard
    }

    /// Mutably borrows the underlying [`ControlledChildGuard`].
    pub fn guard_mut(&mut self) -> &mut ControlledChildGuard {
        &mut self.guard
    }

    /// Unwraps and returns the underlying [`ControlledChildGuard`].
    #[must_use]
    pub fn into_guard(self) -> ControlledChildGuard {
        self.guard
    }
}

/// Validates launch arguments, checks single-instance state, and spawns the
/// controlled child process with proxy environment variables stripped.
pub fn launch_profile_app(
    profile: &ValidatedProfile,
    session_id: SessionId,
    proxy_addr: SocketAddr,
    expected_uid: u32,
    mode: LaunchMode,
) -> CoreResult<LaunchedApp> {
    let spec = build_launch_spec(profile, session_id, proxy_addr, &mode)?;
    check_single_instance(profile, expected_uid)?;
    let arg_refs: Vec<&str> = spec.args.iter().map(String::as_str).collect();
    let http_proxy = (profile.proxy_env() && proxy_addr.ip().is_loopback())
        .then(|| format!("http://{proxy_addr}"));
    let guard = ControlledChildGuard::spawn_absolute_with_http_proxy(
        &spec.program,
        &arg_refs,
        http_proxy.as_deref(),
    )?;
    Ok(LaunchedApp {
        guard,
        scope_unit: spec.scope_unit,
        mode,
    })
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::os::unix::fs::symlink;
    use std::time::{SystemTime, UNIX_EPOCH};

    use dpissoff_core::ExitCode;
    use dpissoff_core::profile::parse_profile_toml;

    use super::*;

    fn sample_chromium_profile() -> Result<ValidatedProfile, Box<dyn Error>> {
        Ok(parse_profile_toml(
            r#"
version = 1
name = "discord"
exec = "/usr/bin/discord"
args = ["--start-minimized"]
kind = "chromium"
domains = ["discord.com"]
strategies = ["tlsrec:sni"]
ports = [443]
lockfile = "SingletonLock"
"#,
        )?)
    }

    fn sample_generic_profile() -> Result<ValidatedProfile, Box<dyn Error>> {
        Ok(parse_profile_toml(
            r#"
version = 1
name = "cli-tool"
exec = "/usr/bin/true"
args = ["--flag"]
kind = "generic"
domains = ["example.com"]
strategies = ["split:2"]
ports = [443]
"#,
        )?)
    }

    fn unique_temp_dir(label: &str) -> Result<PathBuf, Box<dyn Error>> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "dpissoff-launcher-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    #[test]
    fn binary_resolution_and_cgroup_helpers() -> Result<(), Box<dyn Error>> {
        assert_eq!(
            resolve_binary_from_candidates(&["/nonexistent/bin", "/usr/bin/true"], "true")?,
            PathBuf::from("/usr/bin/true")
        );
        let missing_err = resolve_binary_from_candidates(&["/nonexistent/bin"], "missing")
            .err()
            .ok_or("expected missing binary error")?;
        assert_eq!(missing_err.exit_code(), ExitCode::EnvironmentUnavailable);
        let _ = resolve_systemd_run_path();

        let dir = unique_temp_dir("cgroup")?;
        let ctrl_file = dir.join("cgroup.controllers");
        assert!(!is_cgroup_v2_available_at(&ctrl_file));
        fs::write(&ctrl_file, b"cpu memory\n")?;
        assert!(is_cgroup_v2_available_at(&ctrl_file));
        let _ = is_cgroup_v2_available();

        let events_file = dir.join("cgroup.events");
        assert_eq!(is_scope_populated_at(&events_file), None);
        fs::write(&events_file, b"populated 1\nfrozen 0\n")?;
        assert_eq!(is_scope_populated_at(&events_file), Some(true));
        fs::write(&events_file, b"populated 0\nfrozen 0\n")?;
        assert_eq!(is_scope_populated_at(&events_file), Some(false));

        let oversized = vec![b'x'; (MAX_PROC_READ_BYTES as usize) + 64];
        fs::write(&events_file, oversized)?;
        assert_eq!(is_scope_populated_at(&events_file), None);

        assert_eq!(
            scope_cgroup_dir(1000, "dpissoff-app-12345678.scope"),
            PathBuf::from(
                "/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice/dpissoff-app-12345678.scope"
            )
        );
        assert_eq!(is_scope_populated(1000, "../bad.scope"), None);
        assert_eq!(
            is_scope_populated(1000, "dpissoff-missing-12345678.scope"),
            None
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn builds_launch_specs_for_systemd_scope_and_direct_modes() -> Result<(), Box<dyn Error>> {
        let chromium = sample_chromium_profile()?;
        let generic = sample_generic_profile()?;
        let sid = SessionId::parse("deadbeef")?;
        let v4_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 43210);
        let v6_addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 43211);
        let systemd_mode = LaunchMode::SystemdUserScope {
            systemd_run_path: PathBuf::from("/usr/bin/systemd-run"),
        };

        assert_eq!(
            format_socks5_proxy_flag(v4_addr)?,
            "--proxy-server=socks5://127.0.0.1:43210"
        );
        assert_eq!(
            format_socks5_proxy_flag(v6_addr)?,
            "--proxy-server=socks5://[::1]:43211"
        );

        let spec_v4 = build_launch_spec(&chromium, sid.clone(), v4_addr, &systemd_mode)?;
        assert_eq!(spec_v4.program, PathBuf::from("/usr/bin/systemd-run"));
        assert_eq!(spec_v4.scope_unit, "dpissoff-discord-deadbeef.scope");
        assert_eq!(
            spec_v4.args,
            vec![
                "--user",
                "--scope",
                "--slice=app.slice",
                "--unit=dpissoff-discord-deadbeef.scope",
                "--",
                "/usr/bin/discord",
                "--proxy-server=socks5://127.0.0.1:43210",
                "--start-minimized",
            ]
        );

        let spec_v6 = build_launch_spec(&chromium, sid.clone(), v6_addr, &systemd_mode)?;
        assert!(
            spec_v6
                .args
                .contains(&"--proxy-server=socks5://[::1]:43211".to_owned())
        );

        let spec_generic = build_launch_spec(&generic, sid.clone(), v4_addr, &systemd_mode)?;
        assert_eq!(
            spec_generic.args,
            vec![
                "--user",
                "--scope",
                "--slice=app.slice",
                "--unit=dpissoff-cli-tool-deadbeef.scope",
                "--",
                "/usr/bin/true",
                "--flag",
            ]
        );

        let spec_direct = build_launch_spec(&chromium, sid, v4_addr, &LaunchMode::Direct)?;
        assert_eq!(spec_direct.program, PathBuf::from("/usr/bin/discord"));
        assert_eq!(
            spec_direct.args,
            vec![
                "--proxy-server=socks5://127.0.0.1:43210",
                "--start-minimized",
            ]
        );

        Ok(())
    }

    #[test]
    fn rejects_non_loopback_zero_port_relative_systemd_and_proxy_override_args()
    -> Result<(), Box<dyn Error>> {
        let chromium = sample_chromium_profile()?;
        let generic = sample_generic_profile()?;
        let sid = SessionId::parse("1234abcd")?;

        let non_loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 1080);
        assert!(format_socks5_proxy_flag(non_loopback).is_err());
        assert!(
            build_launch_spec(&chromium, sid.clone(), non_loopback, &LaunchMode::Direct).is_err()
        );
        assert!(
            build_launch_spec(&generic, sid.clone(), non_loopback, &LaunchMode::Direct).is_err()
        );

        let zero_port = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        assert!(format_socks5_proxy_flag(zero_port).is_err());
        assert!(build_launch_spec(&chromium, sid.clone(), zero_port, &LaunchMode::Direct).is_err());

        let valid_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9050);
        let rel_mode = LaunchMode::SystemdUserScope {
            systemd_run_path: PathBuf::from("systemd-run"),
        };
        assert!(build_launch_spec(&generic, sid.clone(), valid_addr, &rel_mode).is_err());

        for bad_arg in ["--proxy-server=direct://", "--proxy-server"] {
            let override_profile = parse_profile_toml(&format!(
                r#"
version = 1
name = "bad-chromium"
exec = "/usr/bin/chromium"
args = ["{bad_arg}"]
kind = "chromium"
domains = ["example.com"]
strategies = ["tlsrec:sni"]
ports = [443]
"#
            ))?;
            let err = build_launch_spec(
                &override_profile,
                sid.clone(),
                valid_addr,
                &LaunchMode::Direct,
            )
            .err()
            .ok_or("expected override rejection")?;
            assert_eq!(err.exit_code(), ExitCode::ConfigError);
        }

        Ok(())
    }

    #[test]
    fn parses_cgroup_events_and_resolves_lockfile_paths() -> Result<(), Box<dyn Error>> {
        assert_eq!(
            parse_cgroup_events_populated("populated 1\nfrozen 0\n"),
            Some(true)
        );
        assert_eq!(
            parse_cgroup_events_populated("populated 0\nfrozen 0\n"),
            Some(false)
        );
        assert_eq!(parse_cgroup_events_populated("populated 1 extra\n"), None);
        assert_eq!(parse_cgroup_events_populated("populated 0 extra\n"), None);
        assert_eq!(parse_cgroup_events_populated(""), None);
        assert_eq!(parse_cgroup_events_populated("populated maybe\n"), None);

        let rel = sample_chromium_profile()?;
        assert_eq!(
            resolve_lockfile_path_with_env(
                &rel,
                Some(OsStr::new("/tmp/xdg-cfg")),
                Some(OsStr::new("/home/tester"))
            ),
            Some(PathBuf::from("/tmp/xdg-cfg/discord/SingletonLock"))
        );
        assert_eq!(
            resolve_lockfile_path_with_env(
                &rel,
                Some(OsStr::new("relative-xdg")),
                Some(OsStr::new("/home/tester"))
            ),
            Some(PathBuf::from("/home/tester/.config/discord/SingletonLock"))
        );
        assert_eq!(
            resolve_lockfile_path_with_env(&rel, None, Some(OsStr::new("relative-home"))),
            None
        );
        assert_eq!(resolve_lockfile_path_with_env(&rel, None, None), None);

        let tilde = parse_profile_toml(
            r#"
version = 1
name = "tilde-lock"
exec = "/usr/bin/true"
kind = "generic"
domains = ["example.com"]
strategies = ["split:2"]
ports = [443]
lockfile = "~/app.lock"
"#,
        )?;
        assert_eq!(
            resolve_lockfile_path_with_env(&tilde, None, Some(OsStr::new("/home/tester"))),
            Some(PathBuf::from("/home/tester/app.lock"))
        );
        assert_eq!(
            resolve_lockfile_path_with_env(&tilde, None, Some(OsStr::new("relative"))),
            None
        );
        assert_eq!(resolve_lockfile_path_with_env(&tilde, None, None), None);

        let generic_none = sample_generic_profile()?;
        assert_eq!(
            resolve_lockfile_path_with_env(&generic_none, None, None),
            None
        );

        let abs = parse_profile_toml(
            r#"
version = 1
name = "abs-lock"
exec = "/usr/bin/true"
kind = "generic"
domains = ["example.com"]
strategies = ["split:2"]
ports = [443]
lockfile = "/tmp/custom.lock"
"#,
        )?;
        assert_eq!(
            resolve_lockfile_path_with_env(&abs, None, None),
            Some(PathBuf::from("/tmp/custom.lock"))
        );

        Ok(())
    }

    #[test]
    fn lockfile_conflict_handles_missing_regular_live_stale_and_malformed_symlinks()
    -> Result<(), Box<dyn Error>> {
        let dir = unique_temp_dir("lockfile")?;

        let missing = dir.join("missing.lock");
        assert!(check_lockfile_conflict(&missing).is_ok());

        let regular = dir.join("regular.lock");
        fs::write(&regular, b"123")?;
        let reg_err = check_lockfile_conflict(&regular)
            .err()
            .ok_or("expected regular file lockfile conflict")?;
        assert_eq!(reg_err.exit_code(), ExitCode::Conflict);

        // Non-NotFound symlink_metadata error (ENOTDIR under regular file) must fail closed.
        let not_dir = regular.join("child.lock");
        let enotdir_err = check_lockfile_conflict(&not_dir)
            .err()
            .ok_or("expected ENOTDIR fail-closed error")?;
        assert_eq!(enotdir_err.exit_code(), ExitCode::RuntimeError);

        let live_sym = dir.join("live.lock");
        symlink(format!("testhost-{}", std::process::id()), &live_sym)?;
        let live_err = check_lockfile_conflict(&live_sym)
            .err()
            .ok_or("expected live pid symlink lockfile conflict")?;
        assert_eq!(live_err.exit_code(), ExitCode::Conflict);

        let stale_sym = dir.join("stale.lock");
        symlink("testhost-99999999", &stale_sym)?;
        assert!(check_lockfile_conflict(&stale_sym).is_ok());

        for (name, target) in [
            ("no_dash.lock", "justhost"),
            ("bad_pid.lock", "testhost-abc"),
            ("zero_pid.lock", "testhost-0"),
        ] {
            let p = dir.join(name);
            symlink(target, &p)?;
            let err = check_lockfile_conflict(&p)
                .err()
                .ok_or("expected malformed symlink fail-closed conflict")?;
            assert_eq!(err.exit_code(), ExitCode::Conflict);
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn running_exec_conflict_and_argv0_scanner_fail_closed_and_fallback()
    -> Result<(), Box<dyn Error>> {
        let dir = unique_temp_dir("procscan")?;
        let uid = crate::runtime::current_non_root_euid()?;

        // Missing proc_root must fail closed.
        let missing_proc = dir.join("missing-proc");
        let missing_err =
            check_running_exec_conflict_in(&missing_proc, Path::new("/usr/bin/true"), uid)
                .err()
                .ok_or("expected fail-closed error when proc_root is unreadable")?;
        assert_eq!(missing_err.exit_code(), ExitCode::EnvironmentUnavailable);

        // Synthetic /proc tree covering non-numeric, self-pid, cmdline edge cases, and argv0 match.
        let proc_root = dir.join("proc");
        fs::create_dir_all(proc_root.join("self"))?;
        fs::create_dir_all(proc_root.join(std::process::id().to_string()))?;
        fs::create_dir_all(proc_root.join("0"))?;

        let pid_dir = proc_root.join("99999991");
        fs::create_dir_all(&pid_dir)?;
        let cmdline = pid_dir.join("cmdline");

        fs::write(&cmdline, b"")?;
        assert_eq!(read_proc_argv0(&cmdline), None);

        fs::write(&cmdline, b"\0rest")?;
        assert_eq!(read_proc_argv0(&cmdline), None);

        fs::write(&cmdline, b"\xff\xfe\0rest")?;
        assert_eq!(read_proc_argv0(&cmdline), None);

        fs::write(&cmdline, b"/usr/bin/other")?;
        assert_eq!(read_proc_argv0(&cmdline), Some("/usr/bin/other".to_owned()));
        assert!(
            check_running_exec_conflict_in(&proc_root, Path::new("/usr/bin/sleep"), uid).is_ok()
        );

        fs::write(&cmdline, b"/usr/bin/fake-app\0--flag\0")?;
        let match_err =
            check_running_exec_conflict_in(&proc_root, Path::new("/usr/bin/fake-app"), uid)
                .err()
                .ok_or("expected argv0 fallback conflict")?;
        assert_eq!(match_err.exit_code(), ExitCode::Conflict);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn scope_unit_validation_and_bounded_stop_behavior() {
        assert!(is_valid_scope_unit("dpissoff-discord-1234abcd.scope"));
        for bad in [
            "",
            "-leading-dash",
            "path/traversal",
            "dots..scope",
            "nul\0byte",
            "ctrl\nchar",
        ] {
            assert!(!is_valid_scope_unit(bad), "expected invalid scope: {bad:?}");
            assert!(!stop_systemd_scope(bad));
            assert!(!stop_systemd_scope_with_bin(
                Path::new("/usr/bin/true"),
                bad,
                Duration::from_millis(100)
            ));
        }

        assert!(stop_systemd_scope_with_bin(
            Path::new("/usr/bin/true"),
            "dpissoff-test-12345678.scope",
            Duration::from_secs(1)
        ));
        assert!(!stop_systemd_scope_with_bin(
            Path::new("/usr/bin/false"),
            "dpissoff-test-12345678.scope",
            Duration::from_secs(1)
        ));
        assert!(!stop_systemd_scope_with_args(
            Path::new("/usr/bin/sleep"),
            &["5"],
            Duration::from_millis(20)
        ));
        assert!(!stop_systemd_scope_with_args(
            Path::new("/nonexistent/bin"),
            &[],
            Duration::from_millis(20)
        ));
    }
}
