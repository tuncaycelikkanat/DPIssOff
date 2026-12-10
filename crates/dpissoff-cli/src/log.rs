//! Privacy-preserving structured logging and terminal output sanitization (`REQ-V2-S07`,
//! `docs/MVP_SPECIFICATION.md` §5, `T-V2-4.4`).
//!
//! Security & privacy guarantees:
//! - Strips/neutralizes all ASCII control characters (`\r`, `\n`, `\x1b`, `\x07`, NUL)
//!   to prevent terminal escape / log injection.
//! - Redacts credential-like key/value markers (`password`, `token`, `cookie`, `secret`,
//!   `authorization`, `bearer`) at **every** verbosity level.
//! - Suppresses destination domain/IP metadata below [`LogLevel::Debug`], and emits a
//!   mandatory one-time privacy notice when `Debug` or `Trace` is active.
//! - Supports `--redact` masking for filesystem paths and destination metadata.

use std::sync::atomic::{AtomicBool, Ordering};

use dpissoff_core::config::LogLevel;

const SENSITIVE_KEYS: [&str; 6] = [
    "authorization",
    "bearer",
    "cookie",
    "password",
    "secret",
    "token",
];

const DEBUG_PRIVACY_WARNING: &str = "warning: debug/trace logging enabled; target domain/SNI and IP metadata may appear in diagnostics (payloads and credentials remain suppressed)";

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

/// Masks credential-like `key=value` / `key: value` / `bearer <value>` tokens and, when
/// `redact_paths` is true, masks Unix filesystem paths (`/home/...`, `/run/...`, etc.).
#[must_use]
pub fn redact_text(input: &str, redact_paths: bool) -> String {
    let clean = sanitize_log_text(input);
    let mut tokens: Vec<String> = Vec::new();
    let mut mask_next = false;

    for raw_tok in clean.split_whitespace() {
        if mask_next {
            if raw_tok.eq_ignore_ascii_case("bearer") {
                tokens.push(raw_tok.to_owned());
                continue;
            }
            tokens.push("[REDACTED]".to_owned());
            mask_next = false;
            continue;
        }

        let lower = raw_tok.to_ascii_lowercase();
        let mut handled = false;
        for key in SENSITIVE_KEYS {
            if lower == key || lower == format!("{key}:") {
                tokens.push(raw_tok.to_owned());
                mask_next = true;
                handled = true;
                break;
            }
            if let Some(prefix_len) = find_key_sep_prefix(&lower, key) {
                let prefix = &raw_tok[..prefix_len];
                tokens.push(format!("{prefix}[REDACTED]"));
                handled = true;
                break;
            }
        }
        if handled {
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

fn find_key_sep_prefix(lower_tok: &str, key: &str) -> Option<usize> {
    let trimmed = lower_tok.trim_start_matches('-');
    let offset = lower_tok.len().saturating_sub(trimmed.len());
    for sep in ['=', ':'] {
        if trimmed.starts_with(key) && trimmed.as_bytes().get(key.len()) == Some(&(sep as u8)) {
            return Some(offset + key.len() + 1);
        }
    }
    None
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
    }
}
