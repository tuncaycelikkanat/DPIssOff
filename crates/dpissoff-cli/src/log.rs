//! Privacy-preserving structured logging and terminal output sanitization (`REQ-V2-S07`,
//! `docs/MVP_SPECIFICATION.md` §5, `T-V2-4.4`).
//!
//! Security & privacy guarantees:
//! - **Primary structural guarantee:** Callers must emit [`OperationalEvent`] or sanitized
//!   destination-free events at `Error`/`Warn`/`Info` and never pass passwords, tokens,
//!   cookies, headers, or traffic payloads into logger calls.
//! - **Defense-in-depth fallback (`redact_text`):** Sanitizes control sequences and scrubs
//!   incidental credential/header/URL patterns, without claiming completeness as a sole control.
//! - Suppresses destination domain/IP metadata below [`LogLevel::Debug`], and emits a
//!   mandatory one-time privacy notice when `Debug` or `Trace` is active.
//! - Supports `--redact` masking for filesystem paths and destination metadata.

use std::sync::atomic::{AtomicBool, Ordering};

use dpissoff_core::config::LogLevel;

const SENSITIVE_KEY_FRAGMENTS: [&str; 9] = [
    "authorization",
    "api_key",
    "apikey",
    "cookie",
    "passwd",
    "password",
    "secret",
    "token",
    "auth",
];

const HEADER_VALUE_KEYS: [&str; 3] = ["authorization", "cookie", "set-cookie"];

const DEBUG_PRIVACY_WARNING: &str = "warning: debug/trace logging enabled; target domain/SNI and IP metadata may appear in diagnostics (payloads and credentials remain suppressed)";

/// Structurally safe, bounded operational log events (`REQ-V2-S07`) guaranteed to contain
/// no credentials, session secrets, headers, or traffic payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationalEvent<'a> {
    /// Validated `config.toml` summary.
    ConfigValid {
        /// Config schema version.
        version: u32,
        /// Configured `max_connections`.
        max_connections: u16,
    },
    /// Validated `<profile>.toml` summary.
    ProfileValid {
        /// Validated profile name.
        name: &'a str,
        /// Application kind (`chromium` / `generic`).
        kind: &'a str,
        /// Count of allowed destination ports.
        ports: usize,
    },
    /// Group/world write bit (`mode & 0o022 != 0`) permission warning.
    PermissionWarning {
        /// Logical resource label (for example `"config"` or `"profile"`).
        target: &'a str,
    },
    /// Configured profile executable was absent on host during offline validation.
    ExecutableMissing,
    /// Active runtime session count summary.
    SessionCount {
        /// Count of observed session records.
        count: usize,
    },
    /// Read-only `doctor` summary counts.
    DoctorSummary {
        /// Number of passing checks.
        passed: usize,
        /// Total number of checks evaluated.
        total: usize,
        /// Whether all required checks passed.
        ready: bool,
    },
}

/// Sanitizes untrusted text by replacing all Unicode control characters with ASCII space
/// so terminal control sequences and multi-line log forging are impossible.
#[must_use]
pub fn sanitize_log_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if ch.is_control() {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}

/// Formats `raw` as a quoted JSON string literal with strict RFC 8259 control-character escaping.
#[must_use]
pub(crate) fn json_quoted_string(raw: &str) -> String {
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
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Defense-in-depth text sanitizer and credential scrubber.
///
/// Replaces control characters, scrubs credential keys (`token`, `secret`, `password`,
/// `api_key`, `x-auth-*`), `Cookie`/`Authorization` header continuations, URL userinfo and
/// query strings, and (when `redact_paths` is true) user/runtime paths.
#[must_use]
pub fn redact_text(input: &str, redact_paths: bool) -> String {
    let clean = sanitize_log_text(input);
    let mut tokens: Vec<String> = Vec::new();
    let mut mask_next = false;
    let mut mask_cookie_header = false;

    for raw_tok in clean.split_whitespace() {
        if mask_cookie_header {
            let trimmed = raw_tok.trim_end_matches(';');
            let is_url = raw_tok.contains("://");
            let looks_like_cookie_pair =
                !is_url && (trimmed.contains('=') || raw_tok.ends_with(';'));
            if looks_like_cookie_pair
                || (!is_url && tokens.last().is_some_and(|t| t.ends_with(':')))
            {
                if tokens.last().is_some_and(|t| t == "[REDACTED]") {
                    if !raw_tok.ends_with(';') {
                        mask_cookie_header = false;
                    }
                    continue;
                }
                tokens.push("[REDACTED]".to_owned());
                if !raw_tok.ends_with(';') {
                    mask_cookie_header = false;
                }
                continue;
            }
            mask_cookie_header = false;
        }

        if mask_next {
            if raw_tok.eq_ignore_ascii_case("bearer") || raw_tok.eq_ignore_ascii_case("basic") {
                tokens.push(raw_tok.to_owned());
                continue;
            }
            tokens.push("[REDACTED]".to_owned());
            mask_next = false;
            continue;
        }

        if let Some(redacted_url) = redact_url_token(raw_tok) {
            tokens.push(redacted_url);
            continue;
        }

        let lower = raw_tok.to_ascii_lowercase();
        if let Some(prefix_len) = find_compound_sensitive_prefix(&lower) {
            let prefix = &raw_tok[..prefix_len];
            let val = &raw_tok[prefix_len..];
            if val.is_empty() {
                tokens.push(raw_tok.to_owned());
                let header_key = lower[..prefix_len - 1].trim_start_matches('-');
                if header_key == "cookie" || header_key == "set-cookie" {
                    mask_cookie_header = true;
                } else {
                    mask_next = true;
                }
            } else {
                tokens.push(format!("{prefix}[REDACTED]"));
            }
            continue;
        }

        if !lower.contains('=')
            && !lower.contains(':')
            && (is_sensitive_key_name(&lower) || lower == "bearer")
        {
            tokens.push(raw_tok.to_owned());
            if HEADER_VALUE_KEYS
                .iter()
                .any(|h| *h == lower && h.contains("cookie"))
            {
                mask_cookie_header = true;
            } else {
                mask_next = true;
            }
            continue;
        }

        if redact_paths {
            if looks_like_sensitive_path(raw_tok) {
                tokens.push("[REDACTED_PATH]".to_owned());
                continue;
            }
            if let Some((key_part, val_part)) = raw_tok.split_once('=') {
                if looks_like_sensitive_path(val_part) {
                    tokens.push(format!("{key_part}=[REDACTED_PATH]"));
                    continue;
                }
            }
        }

        tokens.push(raw_tok.to_owned());
    }

    tokens.join(" ")
}

fn is_sensitive_key_name(lower_bare: &str) -> bool {
    let trimmed = lower_bare.trim_start_matches('-');
    SENSITIVE_KEY_FRAGMENTS
        .iter()
        .any(|frag| trimmed.contains(frag))
}

fn find_compound_sensitive_prefix(lower_tok: &str) -> Option<usize> {
    let sep_idx = lower_tok.find(['=', ':'])?;
    if lower_tok.get(sep_idx..sep_idx + 3) == Some("://") {
        return None;
    }
    let key_part = &lower_tok[..sep_idx];
    if is_sensitive_key_name(key_part) {
        Some(sep_idx + 1)
    } else {
        None
    }
}

fn redact_url_token(raw_tok: &str) -> Option<String> {
    let scheme_end = raw_tok.find("://")?;
    let after_scheme = &raw_tok[scheme_end + 3..];
    let (without_query, had_query) = match after_scheme.find('?') {
        Some(q_idx) => (&after_scheme[..q_idx], true),
        None => (after_scheme, false),
    };

    let authority_end = without_query.find('/').unwrap_or(without_query.len());
    let authority = &without_query[..authority_end];
    let path_part = &without_query[authority_end..];

    let redacted_authority = if let Some(at_idx) = authority.find('@') {
        format!("[REDACTED]@{}", &authority[at_idx + 1..])
    } else if !had_query {
        return None;
    } else {
        authority.to_owned()
    };

    let mut out = format!(
        "{}://{}{}",
        &raw_tok[..scheme_end],
        redacted_authority,
        path_part
    );
    if had_query {
        out.push_str("?[REDACTED]");
    }
    Some(out)
}

fn looks_like_sensitive_path(token: &str) -> bool {
    let trimmed = token.trim_matches(|c| matches!(c, '\'' | '"' | ',' | ';'));
    trimmed.starts_with("/run/")
        || trimmed.starts_with("/home/")
        || trimmed.starts_with("/tmp/")
        || trimmed.starts_with("/etc/")
}

const fn level_rank(level: LogLevel) -> u8 {
    match level {
        LogLevel::Error => 0,
        LogLevel::Warn => 1,
        LogLevel::Info => 2,
        LogLevel::Debug => 3,
        LogLevel::Trace => 4,
    }
}

/// Privacy-enforcing log formatter honoring `LogLevel` and `--redact`.
#[derive(Debug)]
pub struct PrivacyLogger {
    level: LogLevel,
    redact: bool,
    warned_debug: AtomicBool,
}

impl PrivacyLogger {
    /// Creates a new logger configured for `level` and optional `--redact` path/target masking.
    #[must_use]
    pub const fn new(level: LogLevel, redact: bool) -> Self {
        Self {
            level,
            redact,
            warned_debug: AtomicBool::new(false),
        }
    }

    /// Configured verbosity level.
    #[must_use]
    pub const fn level(&self) -> LogLevel {
        self.level
    }

    /// Whether `--redact` path/identifier masking is enabled.
    #[must_use]
    pub const fn redact(&self) -> bool {
        self.redact
    }

    /// Returns `true` if `msg_level` is enabled under the configured threshold.
    #[must_use]
    pub const fn level_enabled(&self, msg_level: LogLevel) -> bool {
        level_rank(msg_level) <= level_rank(self.level)
    }

    /// Returns the mandatory privacy warning once when `Debug` or `Trace` is active
    /// (`docs/MVP_SPECIFICATION.md` §5).
    pub fn take_debug_privacy_warning(&self) -> Option<&'static str> {
        if !self.level_enabled(LogLevel::Debug) {
            return None;
        }
        if !self.warned_debug.swap(true, Ordering::AcqRel) {
            Some(DEBUG_PRIVACY_WARNING)
        } else {
            None
        }
    }

    /// Formats a structurally safe [`OperationalEvent`] without accepting arbitrary raw
    /// credential or payload strings (`M6-F01`, `REQ-V2-S07`).
    #[must_use]
    pub fn format_operational(
        &self,
        level: LogLevel,
        component: &str,
        event: OperationalEvent<'_>,
    ) -> Option<String> {
        if !self.level_enabled(level) {
            return None;
        }
        let clean_comp = sanitize_log_text(component);
        let body = match event {
            OperationalEvent::ConfigValid {
                version,
                max_connections,
            } => format!("config_valid version={version} max_connections={max_connections}"),
            OperationalEvent::ProfileValid { name, kind, ports } => {
                format!(
                    "profile_valid name={} kind={} ports={ports}",
                    sanitize_log_text(name),
                    sanitize_log_text(kind)
                )
            }
            OperationalEvent::PermissionWarning { target } => format!(
                "{} permissions allow group/world write (mode & 0o022 != 0); recommend chmod 0600",
                sanitize_log_text(target)
            ),
            OperationalEvent::ExecutableMissing => {
                "configured executable path does not exist on host".to_owned()
            }
            OperationalEvent::SessionCount { count } => {
                format!("sessions_inspected count={count}")
            }
            OperationalEvent::DoctorSummary {
                passed,
                total,
                ready,
            } => format!("doctor_complete passed={passed} total={total} ready={ready}"),
        };
        Some(format!("[{}] {}: {}", level.as_str(), clean_comp, body))
    }

    /// Formats a general operational log line if `level` is enabled, applying control-char
    /// sanitization, secret scrubbing, and optional `--redact` path masking.
    #[must_use]
    pub fn format_event(&self, level: LogLevel, component: &str, message: &str) -> Option<String> {
        if !self.level_enabled(level) {
            return None;
        }
        let clean_comp = sanitize_log_text(component);
        let clean_msg = redact_text(message, self.redact);
        Some(format!(
            "[{}] {}: {}",
            level.as_str(),
            clean_comp,
            clean_msg
        ))
    }

    /// Formats a destination-bearing diagnostic event **only** when `Debug` or `Trace` is
    /// enabled; returns `None` at `Info`/`Warn`/`Error` (`REQ-V2-S07`).
    #[must_use]
    pub fn format_debug_destination(
        &self,
        component: &str,
        event: &str,
        host: &str,
        port: u16,
    ) -> Option<String> {
        if !self.level_enabled(LogLevel::Debug) {
            return None;
        }
        let clean_comp = sanitize_log_text(component);
        let clean_event = sanitize_log_text(event);
        let dest = if self.redact {
            "[REDACTED_DEST]".to_owned()
        } else {
            sanitize_log_text(host)
        };
        Some(format!(
            "[{}] {}: {} dest={}:{}",
            self.level.as_str(),
            clean_comp,
            clean_event,
            dest,
            port
        ))
    }
}

#[cfg(test)]
mod tests {
    use dpissoff_core::config::LogLevel;

    use super::*;

    #[test]
    fn info_suppresses_destinations_and_debug_emits_single_privacy_warning() {
        let info_logger = PrivacyLogger::new(LogLevel::Info, false);
        assert!(info_logger.take_debug_privacy_warning().is_none());
        assert!(
            info_logger
                .format_debug_destination("proxy", "connect", "example.com", 443)
                .is_none()
        );
        assert!(
            info_logger
                .format_event(LogLevel::Debug, "proxy", "detail")
                .is_none()
        );

        let info_line = info_logger.format_event(LogLevel::Info, "cli", "ready");
        assert_eq!(info_line.as_deref(), Some("[info] cli: ready"));

        let dbg_logger = PrivacyLogger::new(LogLevel::Debug, false);
        assert!(dbg_logger.take_debug_privacy_warning().is_some());
        assert!(dbg_logger.take_debug_privacy_warning().is_none());
        let dest_line = dbg_logger.format_debug_destination("proxy", "dial", "1.1.1.1", 443);
        assert_eq!(
            dest_line.as_deref(),
            Some("[debug] proxy: dial dest=1.1.1.1:443")
        );
    }

    #[test]
    fn redacts_secrets_paths_and_control_sequences() {
        let logger = PrivacyLogger::new(LogLevel::Debug, true);
        let line = logger.format_event(
            LogLevel::Warn,
            "cli\x1b[31m",
            "token=super_secret_123 authorization: bearer xyz path=/run/user/1000/dpissoff\r\npassword other_secret",
        );
        if let Some(text) = line {
            assert!(!text.chars().any(char::is_control));
            assert!(!text.contains("super_secret_123"));
            assert!(!text.contains("other_secret"));
            assert!(!text.contains("xyz"));
            assert!(!text.contains("/run/user/1000"));
            assert!(text.contains("[REDACTED]"));
        } else {
            // Keep workspace deny(panic) clean without panic! macro.
            assert!(line.is_some());
        }

        let dest = logger.format_debug_destination("proxy", "dial", "secret.internal", 443);
        assert_eq!(
            dest.as_deref(),
            Some("[debug] proxy: dial dest=[REDACTED_DEST]:443")
        );

        // Compound keys, Cookie header continuations, and URL userinfo/query redaction.
        let hard = logger.format_event(
            LogLevel::Info,
            "http",
            "api_key=ak_live_999 x-auth-token: tok_abc Cookie: a=1; session=xyz_secret https://alice:pw123@example.com/path?token=q99",
        );
        if let Some(h) = hard {
            assert!(!h.contains("ak_live_999"));
            assert!(!h.contains("tok_abc"));
            assert!(!h.contains("xyz_secret"));
            assert!(!h.contains("alice"));
            assert!(!h.contains("pw123"));
            assert!(!h.contains("q99"));
            assert!(h.contains("example.com/path?[REDACTED]"));
        } else {
            assert!(hard.is_some());
        }

        // Primary structural operational events carry no secrets or free-form payloads.
        let op = logger.format_operational(
            LogLevel::Warn,
            "profile",
            OperationalEvent::PermissionWarning { target: "profile" },
        );
        assert_eq!(
            op.as_deref(),
            Some(
                "[warn] profile: profile permissions allow group/world write (mode & 0o022 != 0); recommend chmod 0600"
            )
        );
    }

    #[test]
    fn covers_all_operational_events_log_levels_and_json_escaping() {
        let info = PrivacyLogger::new(LogLevel::Info, false);
        assert!(!info.redact());
        assert_eq!(info.level(), LogLevel::Info);
        assert!(
            info.format_operational(LogLevel::Trace, "cli", OperationalEvent::ExecutableMissing)
                .is_none()
        );
        assert!(
            info.format_operational(
                LogLevel::Info,
                "cfg",
                OperationalEvent::ConfigValid {
                    version: 1,
                    max_connections: 256,
                }
            )
            .is_some_and(|s| s.contains("config_valid version=1 max_connections=256"))
        );
        assert!(
            info.format_operational(
                LogLevel::Info,
                "profile",
                OperationalEvent::ProfileValid {
                    name: "discord",
                    kind: "chromium",
                    ports: 6,
                }
            )
            .is_some_and(|s| s.contains("profile_valid name=discord kind=chromium ports=6"))
        );
        assert!(
            info.format_operational(LogLevel::Warn, "app", OperationalEvent::ExecutableMissing)
                .is_some_and(|s| s.contains("executable path does not exist"))
        );
        assert!(
            info.format_operational(
                LogLevel::Info,
                "status",
                OperationalEvent::SessionCount { count: 2 }
            )
            .is_some_and(|s| s.contains("sessions_inspected count=2"))
        );
        assert!(
            info.format_operational(
                LogLevel::Info,
                "doctor",
                OperationalEvent::DoctorSummary {
                    passed: 7,
                    total: 7,
                    ready: true,
                }
            )
            .is_some_and(|s| s.contains("doctor_complete passed=7 total=7 ready=true"))
        );
        assert_eq!(
            json_quoted_string("a\"b\\c\n\r\t\x07"),
            "\"a\\\"b\\\\c\\n\\r\\t\\u0007\""
        );
    }
}
