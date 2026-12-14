//! Read-only rootless system diagnostics (`dpissoff doctor`, `REQ-V2-F11`, `T-V2-4.3`).
//!
//! Performs strictly read-only inspections: never mutates filesystem directories,
//! never writes `/etc/`, never executes external commands, and supports `--redact`.

use std::fmt::Write as _;
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use dpissoff_core::resource::ResourceBudget;
use rustix::process::{Resource, getrlimit};

use crate::log::{json_quoted_string, redact_text};
use crate::runtime::{RuntimeStore, current_non_root_euid};
use crate::sys::pidfd::{LinuxProcessInspector, ProcessInspector, current_process_identity};

const MAX_RESOLV_CONF_BYTES: u64 = 8 * 1024;
const CGROUP_CONTROLLERS_PATH: &str = "/sys/fs/cgroup/cgroup.controllers";
const SYSTEMD_RUN_CANDIDATES: [&str; 2] = ["/usr/bin/systemd-run", "/bin/systemd-run"];

/// Verification result for a single diagnostic check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    /// Check passed its security or runtime prerequisite.
    Pass,
    /// Non-blocking informational notice or optional component missing.
    Warn,
    /// Mandatory prerequisite failed.
    Fail,
}

impl CheckStatus {
    /// Lowercase machine-readable JSON token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Warn => "warn",
            Self::Fail => "fail",
        }
    }

    /// Uppercase label for concise human-readable terminal tables.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
        }
    }
}

/// Single read-only diagnostic check item inside [`DoctorReport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagnosticCheck {
    /// Stable machine-readable check identifier.
    pub name: &'static str,
    /// Whether failure causes `dpissoff doctor` to exit with code `3`.
    pub required: bool,
    /// Verification status (`pass`, `warn`, `fail`).
    pub status: CheckStatus,
    /// Safe human-readable summary free of secrets and control sequences.
    pub detail: String,
}

/// Full read-only diagnostic report returned by [`run_doctor`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorReport {
    /// Whether `--redact` path/identifier masking was applied.
    pub redacted: bool,
    /// Ordered list of read-only runtime checks.
    pub checks: Vec<DiagnosticCheck>,
    /// `true` when every `required` check passed (`status == Pass`).
    pub all_required_passed: bool,
}

impl DoctorReport {
    /// Renders a concise deterministic multi-line human summary.
    #[must_use]
    pub fn to_human_text(&self) -> String {
        let mut lines = Vec::with_capacity(self.checks.len() + 2);
        lines.push("dpissoff doctor (read-only diagnostics):".to_owned());
        for check in &self.checks {
            let req = if check.required {
                "required"
            } else {
                "optional"
            };
            lines.push(format!(
                "  [{}] {} ({}): {}",
                check.status.label(),
                check.name,
                req,
                check.detail
            ));
        }
        let summary = if self.all_required_passed {
            "overall: ready (all required rootless checks passed)"
        } else {
            "overall: environment unavailable (one or more required checks failed)"
        };
        lines.push(summary.to_owned());
        lines.join("\n")
    }

    /// Renders deterministic machine-readable pretty JSON without external dependencies.
    #[must_use]
    pub fn to_json_pretty(&self) -> String {
        let mut out = String::from("{\n");
        let _ = writeln!(out, "  \"redacted\": {},", self.redacted);
        let _ = writeln!(
            out,
            "  \"all_required_passed\": {},",
            self.all_required_passed
        );
        out.push_str("  \"checks\": [\n");
        for (idx, check) in self.checks.iter().enumerate() {
            out.push_str("    {\n");
            let _ = writeln!(out, "      \"name\": {},", json_quoted_string(check.name));
            let _ = writeln!(out, "      \"required\": {},", check.required);
            let _ = writeln!(
                out,
                "      \"status\": {},",
                json_quoted_string(check.status.as_str())
            );
            let _ = writeln!(
                out,
                "      \"detail\": {}",
                json_quoted_string(&check.detail)
            );
            if idx + 1 < self.checks.len() {
                out.push_str("    },\n");
            } else {
                out.push_str("    }\n");
            }
        }
        out.push_str("  ]\n}");
        out
    }
}

/// Runs strictly read-only rootless host diagnostics.
#[must_use]
pub fn run_doctor(redact: bool) -> DoctorReport {
    let checks = vec![
        check_non_root_euid(redact),
        check_xdg_runtime_dir(redact),
        check_rlimit_nofile(),
        check_pidfd_support(),
        check_cgroup_v2(),
        check_systemd_run_binary(redact),
        check_systemd_resolved_notice(),
    ];

    let all_required_passed = checks
        .iter()
        .filter(|c| c.required)
        .all(|c| c.status == CheckStatus::Pass);

    DoctorReport {
        redacted: redact,
        checks,
        all_required_passed,
    }
}

fn check_non_root_euid(redact: bool) -> DiagnosticCheck {
    match current_non_root_euid() {
        Ok(uid) => {
            let detail = if redact {
                "running non-root (uid=[REDACTED])".to_owned()
            } else {
                format!("running non-root (euid={uid})")
            };
            DiagnosticCheck {
                name: "non_root_euid",
                required: true,
                status: CheckStatus::Pass,
                detail,
            }
        }
        Err(err) => DiagnosticCheck {
            name: "non_root_euid",
            required: true,
            status: CheckStatus::Fail,
            detail: redact_text(&err.to_string(), redact),
        },
    }
}

fn check_xdg_runtime_dir(redact: bool) -> DiagnosticCheck {
    let store = match RuntimeStore::from_env() {
        Ok(store) => store,
        Err(err) => {
            return DiagnosticCheck {
                name: "xdg_runtime_dir",
                required: true,
                status: CheckStatus::Fail,
                detail: redact_text(&err.to_string(), redact),
            };
        }
    };

    match store.verify_base_dir_readonly() {
        Ok(()) => {
            let detail = if redact {
                "XDG_RUNTIME_DIR verified (0700, owner-matched, [REDACTED_PATH])".to_owned()
            } else {
                format!(
                    "XDG_RUNTIME_DIR verified (0700, owner-matched, {})",
                    store.paths().base_dir().display()
                )
            };
            DiagnosticCheck {
                name: "xdg_runtime_dir",
                required: true,
                status: CheckStatus::Pass,
                detail,
            }
        }
        Err(err) => DiagnosticCheck {
            name: "xdg_runtime_dir",
            required: true,
            status: CheckStatus::Fail,
            detail: redact_text(&err.to_string(), redact),
        },
    }
}

fn check_rlimit_nofile() -> DiagnosticCheck {
    let budget = ResourceBudget::default();
    let soft = getrlimit(Resource::Nofile).current.unwrap_or(u64::MAX);
    let required = u64::from(budget.required_fds().unwrap_or(576));

    match budget.adjust_for_nofile(soft) {
        Ok(adj) if !adj.clamped && soft >= required => DiagnosticCheck {
            name: "rlimit_nofile",
            required: true,
            status: CheckStatus::Pass,
            detail: format!("RLIMIT_NOFILE soft limit sufficient ({soft} >= {required})"),
        },
        Ok(adj) => DiagnosticCheck {
            name: "rlimit_nofile",
            required: true,
            status: CheckStatus::Pass,
            detail: format!(
                "RLIMIT_NOFILE soft={soft} clamps default max_connections cleanly to {}",
                adj.effective_max_connections
            ),
        },
        Err(_) => DiagnosticCheck {
            name: "rlimit_nofile",
            required: true,
            status: CheckStatus::Fail,
            detail: format!("RLIMIT_NOFILE soft limit too low ({soft})"),
        },
    }
}

fn check_pidfd_support() -> DiagnosticCheck {
    let Ok(inspector) = LinuxProcessInspector::from_current_process() else {
        return DiagnosticCheck {
            name: "pidfd_support",
            required: true,
            status: CheckStatus::Fail,
            detail: "cannot initialize non-root pidfd inspector".to_owned(),
        };
    };
    let Ok(self_id) = current_process_identity() else {
        return DiagnosticCheck {
            name: "pidfd_support",
            required: true,
            status: CheckStatus::Fail,
            detail: "failed to inspect current process /proc/self/stat".to_owned(),
        };
    };
    match inspector.verify(self_id) {
        dpissoff_core::session::ProcessVerification::Alive => DiagnosticCheck {
            name: "pidfd_support",
            required: true,
            status: CheckStatus::Pass,
            detail: "pidfd_open(2) and /proc/<pid>/stat verification available".to_owned(),
        },
        other => DiagnosticCheck {
            name: "pidfd_support",
            required: true,
            status: CheckStatus::Fail,
            detail: format!("pidfd self-verification returned unexpected state ({other:?})"),
        },
    }
}

fn check_cgroup_v2() -> DiagnosticCheck {
    let path = Path::new(CGROUP_CONTROLLERS_PATH);
    match fs::read_to_string(path) {
        Ok(content) if !content.trim().is_empty() => DiagnosticCheck {
            name: "cgroup_v2",
            required: true,
            status: CheckStatus::Pass,
            detail: "unified cgroup v2 hierarchy active".to_owned(),
        },
        Ok(_) => DiagnosticCheck {
            name: "cgroup_v2",
            required: true,
            status: CheckStatus::Fail,
            detail: "cgroup.controllers is empty; cgroup v2 controllers unavailable".to_owned(),
        },
        Err(_) => DiagnosticCheck {
            name: "cgroup_v2",
            required: true,
            status: CheckStatus::Fail,
            detail: "cgroup v2 controller file is unreadable or missing".to_owned(),
        },
    }
}

fn check_systemd_run_binary(redact: bool) -> DiagnosticCheck {
    for candidate in SYSTEMD_RUN_CANDIDATES {
        let path = Path::new(candidate);
        if let Ok(meta) = fs::metadata(path) {
            if meta.is_file() && (meta.permissions().mode() & 0o111) != 0 {
                let detail = if redact {
                    "systemd-run executable present ([REDACTED_PATH])".to_owned()
                } else {
                    format!("systemd-run executable present ({candidate})")
                };
                return DiagnosticCheck {
                    name: "systemd_run_binary",
                    required: false,
                    status: CheckStatus::Pass,
                    detail,
                };
            }
        }
    }
    DiagnosticCheck {
        name: "systemd_run_binary",
        required: false,
        status: CheckStatus::Warn,
        detail: "systemd-run binary not found in /usr/bin or /bin (launcher milestone will require systemd --user)"
            .to_owned(),
    }
}

fn check_systemd_resolved_notice() -> DiagnosticCheck {
    let Ok(file) = fs::File::open("/etc/resolv.conf") else {
        return DiagnosticCheck {
            name: "systemd_resolved_notice",
            required: false,
            status: CheckStatus::Warn,
            detail: "could not read /etc/resolv.conf (informational check)".to_owned(),
        };
    };

    let mut content = String::new();
    if file
        .take(MAX_RESOLV_CONF_BYTES)
        .read_to_string(&mut content)
        .is_err()
    {
        return DiagnosticCheck {
            name: "systemd_resolved_notice",
            required: false,
            status: CheckStatus::Warn,
            detail: "/etc/resolv.conf could not be decoded cleanly".to_owned(),
        };
    }

    if resolv_conf_uses_systemd_resolved(&content) {
        DiagnosticCheck {
            name: "systemd_resolved_notice",
            required: false,
            status: CheckStatus::Warn,
            detail: "local DNS stub 127.0.0.53 detected (application SOCKS5 uses remote DNS; direct UDP/53 remains host-managed)"
                .to_owned(),
        }
    } else {
        DiagnosticCheck {
            name: "systemd_resolved_notice",
            required: false,
            status: CheckStatus::Pass,
            detail: "no local 127.0.0.53 systemd-resolved stub detected in /etc/resolv.conf"
                .to_owned(),
        }
    }
}

fn resolv_conf_uses_systemd_resolved(raw: &str) -> bool {
    raw.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#') && !line.starts_with(';'))
        .any(|line| {
            let mut parts = line.split_whitespace();
            parts.next() == Some("nameserver") && parts.next() == Some("127.0.0.53")
        })
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use super::*;

    #[test]
    fn doctor_report_redacts_and_serializes_json_without_control_chars()
    -> Result<(), Box<dyn Error>> {
        let report = run_doctor(true);
        assert!(report.redacted);
        assert_eq!(report.checks.len(), 7);
        assert!(
            !report
                .checks
                .iter()
                .any(|c| c.detail.chars().any(char::is_control))
        );

        if let Some(uid_check) = report.checks.iter().find(|c| c.name == "non_root_euid") {
            assert_eq!(uid_check.status, CheckStatus::Pass);
            assert!(uid_check.detail.contains("[REDACTED]"));
        }

        let human = report.to_human_text();
        assert!(human.contains("dpissoff doctor"));
        let json = report.to_json_pretty();
        assert!(json.contains("\"non_root_euid\""));
        assert!(json.contains("\"all_required_passed\""));

        assert!(resolv_conf_uses_systemd_resolved(
            "# comment\nnameserver 127.0.0.53\n"
        ));
        assert!(!resolv_conf_uses_systemd_resolved(
            "# nameserver 127.0.0.53\nnameserver 1.1.1.1\n"
        ));
        Ok(())
    }
}
