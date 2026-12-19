//! Shell-free CLI bridge invoking the installed `dpissoff` binary with `--json`.
//! Zero daemon, zero IPC, zero root privileges (`ADR-V2-010`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Deserialize;

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct ProfileListResponse {
    pub profiles: Vec<ProfileSummary>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct ProfileSummary {
    pub name: String,
    pub valid: bool,
    pub kind: Option<String>,
    #[serde(default)]
    pub ports: Vec<u16>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct StatusResponse {
    pub sessions: Vec<SessionSummary>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct SessionSummary {
    pub session_id: String,
    pub health: String,
    pub profile_name: String,
    pub dpissoff_pid: Option<u32>,
    pub app_pid: Option<u32>,
    pub scope_unit: Option<String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct DoctorResponse {
    pub redacted: bool,
    pub all_required_passed: bool,
    pub checks: Vec<DoctorCheck>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct DoctorCheck {
    pub name: String,
    pub required: bool,
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopAppEntry {
    pub display_name: String,
    pub profile_slug: String,
    pub exec_path: String,
    pub icon_name: Option<String>,
}

#[derive(Debug, Clone)]
pub struct NewProfileRequest {
    pub name: String,
    pub exec_path: String,
    pub kind: String,
    pub domains: Vec<String>,
    pub ports: Vec<u16>,
    pub strategies: Vec<String>,
}

pub fn resolve_dpissoff_bin() -> PathBuf {
    if let Ok(override_path) = std::env::var("DPISSOFF_BIN") {
        let path = PathBuf::from(override_path);
        if path.is_absolute() && path.is_file() {
            return path;
        }
    }
    let packaged = PathBuf::from("/usr/bin/dpissoff");
    if packaged.is_file() {
        return packaged;
    }
    PathBuf::from("dpissoff")
}

fn run_cli(args: &[&str]) -> Result<String, String> {
    let bin = resolve_dpissoff_bin();
    let output = Command::new(&bin)
        .args(args)
        .output()
        .map_err(|err| format!("Failed to invoke {}: {err}", bin.display()))?;

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    if !output.status.success() {
        let detail = if !stderr.is_empty() {
            stderr
        } else if !stdout.trim().is_empty() {
            stdout.trim().to_owned()
        } else {
            format!("exit code {:?}", output.status.code())
        };
        return Err(detail);
    }
    Ok(stdout)
}

pub fn list_profiles() -> Result<Vec<ProfileSummary>, String> {
    let stdout = run_cli(&["profile", "list", "--json"])?;
    let parsed: ProfileListResponse =
        serde_json::from_str(&stdout).map_err(|err| format!("Invalid profile JSON: {err}"))?;
    Ok(parsed.profiles)
}

pub fn list_sessions() -> Result<Vec<SessionSummary>, String> {
    let stdout = run_cli(&["status", "--json"])?;
    let parsed: StatusResponse =
        serde_json::from_str(&stdout).map_err(|err| format!("Invalid status JSON: {err}"))?;
    Ok(parsed.sessions)
}

pub fn run_doctor() -> Result<DoctorResponse, String> {
    let stdout = run_cli(&["doctor", "--json"])?;
    serde_json::from_str(&stdout).map_err(|err| format!("Invalid doctor JSON: {err}"))
}

pub fn start_profile_detached(profile_name: &str) -> Result<String, String> {
    run_cli(&["run", profile_name, "--detach", "--json"])
}

pub fn stop_target(target: &str) -> Result<String, String> {
    run_cli(&["stop", target, "--json"])
}

pub fn remove_profile(profile_name: &str) -> Result<(), String> {
    let _ = run_cli(&["profile", "rm", profile_name])?;
    Ok(())
}

pub fn create_profile(req: &NewProfileRequest) -> Result<(), String> {
    let mut args = vec![
        "profile".to_owned(),
        "new".to_owned(),
        req.name.trim().to_owned(),
        "--exec".to_owned(),
        req.exec_path.trim().to_owned(),
        "--kind".to_owned(),
        req.kind.trim().to_owned(),
    ];
    for port in &req.ports {
        args.push("--port".to_owned());
        args.push(port.to_string());
    }
    for domain in &req.domains {
        let trimmed = domain.trim();
        if !trimmed.is_empty() {
            args.push("--domain".to_owned());
            args.push(trimmed.to_owned());
        }
    }
    for strategy in &req.strategies {
        let trimmed = strategy.trim();
        if !trimmed.is_empty() {
            args.push("--strategy".to_owned());
            args.push(trimmed.to_owned());
        }
    }
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let _ = run_cli(&refs)?;
    Ok(())
}

fn slugify_profile_name(name: &str) -> String {
    let mut out = String::new();
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if (ch == '-' || ch == '_' || ch == ' ') && !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

fn parse_desktop_entry(contents: &str) -> Option<DesktopAppEntry> {
    let mut in_main = false;
    let mut name: Option<String> = None;
    let mut exec_raw: Option<String> = None;
    let mut icon_name: Option<String> = None;
    let mut no_display = false;
    let mut terminal = false;
    let mut is_application = false;

    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_main = line == "[Desktop Entry]";
            continue;
        }
        if !in_main {
            continue;
        }
        if let Some(val) = line.strip_prefix("Name=") {
            name = Some(val.trim().to_owned());
        } else if let Some(val) = line.strip_prefix("Exec=") {
            exec_raw = Some(val.trim().to_owned());
        } else if let Some(val) = line.strip_prefix("Icon=") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                icon_name = Some(trimmed.to_owned());
            }
        } else if let Some(val) = line.strip_prefix("Type=") {
            is_application = val.trim() == "Application";
        } else if let Some(val) = line.strip_prefix("NoDisplay=") {
            no_display = val.trim().eq_ignore_ascii_case("true");
        } else if let Some(val) = line.strip_prefix("Terminal=") {
            terminal = val.trim().eq_ignore_ascii_case("true");
        }
    }

    if !is_application || no_display || terminal {
        return None;
    }

    let display_name = name?;
    let first_token = exec_raw?
        .split_whitespace()
        .next()?
        .trim_matches('"')
        .to_owned();
    let exec_path = if first_token.starts_with('/') {
        first_token
    } else {
        let candidate = Path::new("/usr/bin").join(&first_token);
        if candidate.is_file() {
            candidate.to_string_lossy().into_owned()
        } else {
            return None;
        }
    };
    let profile_slug = slugify_profile_name(&display_name);
    if profile_slug.is_empty() || !Path::new(&exec_path).is_file() {
        return None;
    }
    Some(DesktopAppEntry {
        display_name,
        profile_slug,
        exec_path,
        icon_name,
    })
}

pub fn scan_desktop_apps() -> Vec<DesktopAppEntry> {
    let mut dirs = vec![PathBuf::from("/usr/share/applications")];
    if let Ok(home) = std::env::var("HOME") {
        dirs.push(PathBuf::from(home).join(".local/share/applications"));
    }

    let mut dedup: BTreeMap<String, DesktopAppEntry> = BTreeMap::new();
    for dir in dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
                continue;
            }
            let Ok(text) = fs::read_to_string(&path) else {
                continue;
            };
            if let Some(app) = parse_desktop_entry(&text) {
                dedup
                    .entry(app.display_name.to_ascii_lowercase())
                    .or_insert(app);
            }
        }
    }
    dedup.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cli_json_responses() {
        let profiles: ProfileListResponse = serde_json::from_str(
            r#"{"profiles":[{"name":"discord","valid":true,"kind":"chromium","ports":[443,2053],"error":null}]}"#,
        )
        .expect("profiles json");
        assert_eq!(profiles.profiles.len(), 1);
        assert_eq!(profiles.profiles[0].ports, vec![443, 2053]);

        let status: StatusResponse = serde_json::from_str(
            r#"{"sessions":[{"session_id":"abc12345","health":"active","profile_name":"discord","dpissoff_pid":10,"app_pid":11,"scope_unit":"dpissoff-discord-abc12345.scope"}]}"#,
        )
        .expect("status json");
        assert_eq!(status.sessions[0].health, "active");

        let doctor: DoctorResponse = serde_json::from_str(
            r#"{"redacted":false,"all_required_passed":true,"checks":[{"name":"non_root_euid","required":true,"status":"pass","detail":"ok"}]}"#,
        )
        .expect("doctor json");
        assert!(doctor.all_required_passed);
    }

    #[test]
    fn parses_desktop_entry_and_slugifies() {
        let raw = "[Desktop Entry]\nType=Application\nName=Test App!\nExec=/usr/bin/true %U\nIcon=test-app\nNoDisplay=false\n";
        let entry = parse_desktop_entry(raw).expect("valid desktop entry");
        assert_eq!(entry.display_name, "Test App!");
        assert_eq!(entry.profile_slug, "test-app");
        assert_eq!(entry.exec_path, "/usr/bin/true");
        assert_eq!(entry.icon_name.as_deref(), Some("test-app"));

        assert!(parse_desktop_entry("[Desktop Entry]\nType=Application\nName=Hidden\nExec=/usr/bin/true\nNoDisplay=true\n").is_none());
    }
}
