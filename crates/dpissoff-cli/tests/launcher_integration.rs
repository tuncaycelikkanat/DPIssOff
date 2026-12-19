#![forbid(unsafe_code)]

use std::error::Error;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dpissoff_cli::launcher::{LaunchMode, check_single_instance, launch_profile_app};
use dpissoff_cli::runtime::current_non_root_euid;
use dpissoff_cli::sys::pidfd::{ChildExitOutcome, ControlledChildGuard};
use dpissoff_core::profile::parse_profile_toml;
use dpissoff_core::session::SessionId;
use dpissoff_core::{CoreError, ExitCode};

fn unique_temp_path(label: &str) -> Result<std::path::PathBuf, Box<dyn Error>> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    Ok(std::env::temp_dir().join(format!(
        "dpissoff-launcher-it-{label}-{}-{nanos}",
        std::process::id()
    )))
}

fn wait_for_environ(
    pid: u32,
    expected_comm: &str,
    expected_entry: Option<&[u8]>,
) -> std::io::Result<Vec<u8>> {
    let deadline = std::time::Instant::now() + Duration::from_secs(1);
    loop {
        let comm = fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
        let raw = fs::read(format!("/proc/{pid}/environ"))?;
        let comm_ok = comm.trim() == expected_comm;
        let entry_ok =
            expected_entry.is_none_or(|needle| raw.split(|&b| b == 0).any(|entry| entry == needle));
        if (comm_ok && entry_ok) || std::time::Instant::now() >= deadline {
            return Ok(raw);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn launch_direct_profile_runs_and_strips_proxy_env_vars() -> Result<(), Box<dyn Error>> {
    let uid = current_non_root_euid()?;
    let proxy_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 44100);

    let true_profile = parse_profile_toml(
        r#"
version = 1
name = "it-true"
exec = "/usr/bin/true"
kind = "generic"
domains = ["example.com"]
strategies = ["split:2"]
ports = [443]
"#,
    )?;
    let launched_true = launch_profile_app(
        &true_profile,
        SessionId::parse("11223344")?,
        proxy_addr,
        uid,
        LaunchMode::Direct,
    )?;
    assert_eq!(
        launched_true.scope_unit(),
        "dpissoff-it-true-11223344.scope"
    );
    assert_eq!(launched_true.mode(), &LaunchMode::Direct);
    assert!(!launched_true.guard().is_reaped());
    let mut guard = launched_true.into_guard();
    let outcome = guard.wait_bounded(Duration::from_secs(2))?;
    assert_eq!(outcome, Some(ChildExitOutcome::Exited(0)));

    let sleep_profile = parse_profile_toml(
        r#"
version = 1
name = "it-sleep"
exec = "/usr/bin/sleep"
args = ["5"]
kind = "generic"
domains = ["example.com"]
strategies = ["split:2"]
ports = [443]
"#,
    )?;
    let mut launched_sleep = launch_profile_app(
        &sleep_profile,
        SessionId::parse("55667788")?,
        proxy_addr,
        uid,
        LaunchMode::Direct,
    )?;
    let child_pid = launched_sleep.identity().pid();
    let environ_bytes = wait_for_environ(child_pid, "sleep", None)?;
    for entry in environ_bytes.split(|&b| b == 0) {
        let Ok(kv) = std::str::from_utf8(entry) else {
            continue;
        };
        for forbidden in [
            "ALL_PROXY=",
            "HTTPS_PROXY=",
            "HTTP_PROXY=",
            "all_proxy=",
            "https_proxy=",
            "http_proxy=",
        ] {
            assert!(
                !kv.starts_with(forbidden),
                "proxy environment variable leaked into launched child: {kv}"
            );
        }
    }

    let _ = launched_sleep
        .guard_mut()
        .terminate_gracefully(Duration::from_millis(200))?;

    Ok(())
}

#[test]
fn single_instance_detects_running_chromium_kind_process_and_exits_conflict()
-> Result<(), Box<dyn Error>> {
    let uid = current_non_root_euid()?;
    let lock_path = unique_temp_path("conflict.lock")?;
    let lock_str = lock_path.to_str().ok_or("non-UTF8 temp path")?;

    // 1. Running Chromium-kind executable triggers ExitCode::Conflict via /proc scan.
    let mut child = ControlledChildGuard::spawn_absolute(Path::new("/usr/bin/sleep"), &["10"])?;
    let sleep_chromium = parse_profile_toml(&format!(
        r#"
version = 1
name = "it-chromium-sleep"
exec = "/usr/bin/sleep"
kind = "chromium"
domains = ["example.com"]
strategies = ["tlsrec:sni"]
ports = [443]
lockfile = "{lock_str}"
"#
    ))?;

    let err = check_single_instance(&sleep_chromium, uid)
        .err()
        .ok_or("expected running exec single-instance conflict")?;
    assert!(matches!(err, CoreError::SessionAlreadyExists(_)));
    assert_eq!(err.exit_code(), ExitCode::Conflict);

    let _ = child.terminate_gracefully(Duration::from_millis(200))?;

    // 2. Lockfile conflict prevents launch (`exit 6`) until lockfile is cleared.
    fs::write(&lock_path, b"active")?;
    let true_with_lock = parse_profile_toml(&format!(
        r#"
version = 1
name = "it-lock-true"
exec = "/usr/bin/true"
kind = "generic"
domains = ["example.com"]
strategies = ["split:2"]
ports = [443]
lockfile = "{lock_str}"
"#
    ))?;
    let proxy_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 44101);
    let sid = SessionId::parse("aabbccdd")?;

    let lock_err = launch_profile_app(
        &true_with_lock,
        sid.clone(),
        proxy_addr,
        uid,
        LaunchMode::Direct,
    )
    .err()
    .ok_or("expected lockfile conflict")?;
    assert_eq!(lock_err.exit_code(), ExitCode::Conflict);

    fs::remove_file(&lock_path)?;
    let mut ok_launch =
        launch_profile_app(&true_with_lock, sid, proxy_addr, uid, LaunchMode::Direct)?;
    let outcome = ok_launch.guard_mut().wait_bounded(Duration::from_secs(2))?;
    assert_eq!(outcome, Some(ChildExitOutcome::Exited(0)));

    // 3. Opt-in `proxy_env = true` injects loopback `HTTPS_PROXY`/`HTTP_PROXY` while omitting `ALL_PROXY`.
    let env_sleep = parse_profile_toml(
        r#"
version = 1
name = "it-env-sleep"
exec = "/usr/bin/sleep"
args = ["5"]
kind = "generic"
domains = ["example.com"]
strategies = ["tlsrec:sni"]
ports = [443]
proxy_env = true
"#,
    )?;
    let mut launched_env = launch_profile_app(
        &env_sleep,
        SessionId::parse("12345678")?,
        proxy_addr,
        uid,
        LaunchMode::Direct,
    )?;
    let environ = wait_for_environ(
        launched_env.identity().pid(),
        "sleep",
        Some(b"HTTPS_PROXY=http://127.0.0.1:44101"),
    )?;
    let vars: Vec<&str> = environ
        .split(|&b| b == 0)
        .filter_map(|raw| std::str::from_utf8(raw).ok())
        .collect();
    assert!(vars.contains(&"HTTPS_PROXY=http://127.0.0.1:44101"));
    assert!(vars.contains(&"HTTP_PROXY=http://127.0.0.1:44101"));
    assert!(!vars.iter().any(|v| v.starts_with("ALL_PROXY=")));
    let _ = launched_env
        .guard_mut()
        .terminate_gracefully(Duration::from_millis(200))?;

    Ok(())
}
