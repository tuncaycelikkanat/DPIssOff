//! Pure, zero-I/O DNS hostname validation and exact/wildcard domain matching
//! (`REQ-V2-F07`, `TEST-V2-U06`).
//!
//! Serves as the single source of truth for ASCII DNS hostname syntax across
//! `protocol` parsers and `profile` configuration, preventing validation drift and
//! rejecting single-label TLD wildcards (such as `*.com`), control bytes, or
//! suffix-spoofing matches (`evil-example.com` vs `*.example.com`).

use std::error::Error;
use std::fmt;

use crate::profile::{DomainPattern, ValidatedProfile};

/// Maximum wire/ASCII length of a DNS hostname (`RFC 1035` / `RFC 1123`).
pub const MAX_DNS_HOSTNAME_BYTES: usize = 253;
/// Maximum length of any single DNS label (`RFC 1035`).
pub const MAX_DNS_LABEL_BYTES: usize = 63;

/// Privacy-safe validation error for hostnames and domain rules.
///
/// Contains strictly static diagnostic strings; raw untrusted input is never reflected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainValidationError {
    /// Total hostname or pattern length is `0` or exceeds `253` bytes.
    InvalidLength(&'static str),
    /// Syntactic violation (non-UTF8, non-ASCII, whitespace, control byte, invalid label/wildcard).
    InvalidFormat(&'static str),
}

impl DomainValidationError {
    /// Static diagnostic explanation without untrusted bytes.
    #[must_use]
    pub const fn detail(self) -> &'static str {
        match self {
            Self::InvalidLength(detail) | Self::InvalidFormat(detail) => detail,
        }
    }
}

impl fmt::Display for DomainValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.detail())
    }
}

impl Error for DomainValidationError {}

/// Validated, lowercase ASCII DNS hostname (`1..=253` bytes, no trailing dot, no wildcards).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Hostname(String);

impl Hostname {
    /// Validates and normalizes an ASCII DNS hostname string to lowercase.
    pub fn parse(raw: &str) -> Result<Self, DomainValidationError> {
        Self::parse_bytes(raw.as_bytes())
    }

    /// Validates and normalizes an ASCII DNS hostname byte slice to lowercase.
    pub fn parse_bytes(bytes: &[u8]) -> Result<Self, DomainValidationError> {
        if bytes.is_empty() || bytes.len() > MAX_DNS_HOSTNAME_BYTES {
            return Err(DomainValidationError::InvalidLength(
                "hostname must be 1..=253 bytes",
            ));
        }
        let text = std::str::from_utf8(bytes)
            .map_err(|_| DomainValidationError::InvalidFormat("hostname must be valid UTF-8"))?;
        if !text.is_ascii() {
            return Err(DomainValidationError::InvalidFormat(
                "hostname must contain ASCII characters only",
            ));
        }
        if text.chars().any(char::is_control) || text.chars().any(char::is_whitespace) {
            return Err(DomainValidationError::InvalidFormat(
                "hostname must not contain whitespace or control characters",
            ));
        }
        for label in text.split('.') {
            if label.is_empty() || label.len() > MAX_DNS_LABEL_BYTES {
                return Err(DomainValidationError::InvalidFormat(
                    "hostname labels must be 1..=63 bytes without empty segments",
                ));
            }
            if label.starts_with('-') || label.ends_with('-') {
                return Err(DomainValidationError::InvalidFormat(
                    "hostname label must not begin or end with '-'",
                ));
            }
            if !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return Err(DomainValidationError::InvalidFormat(
                    "hostname contains invalid characters",
                ));
            }
        }
        Ok(Self(text.to_ascii_lowercase()))
    }

    /// Canonical lowercase ASCII hostname slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Validates and normalizes a domain rule (`example.com` or leading `*.example.com`).
///
/// Rejects single-label TLD wildcards (`*.com`), mid-label wildcards (`a.*.b`),
/// schemes/ports/paths, whitespace, and control characters.
pub fn validate_domain_pattern(raw: &str) -> Result<String, DomainValidationError> {
    if raw.is_empty() || raw.len() > MAX_DNS_HOSTNAME_BYTES {
        return Err(DomainValidationError::InvalidLength(
            "domain pattern must be 1..=253 bytes",
        ));
    }
    if raw.chars().any(char::is_control) || raw.chars().any(char::is_whitespace) {
        return Err(DomainValidationError::InvalidFormat(
            "domain pattern must not contain whitespace or control characters",
        ));
    }

    if let Some(host_part) = raw.strip_prefix("*.") {
        if host_part.is_empty() || host_part.contains('*') {
            return Err(DomainValidationError::InvalidFormat(
                "domain wildcard is only allowed as a single leading '*.' prefix",
            ));
        }
        if !host_part.contains('.') {
            return Err(DomainValidationError::InvalidFormat(
                "wildcard domain pattern must include at least two labels after '*.'",
            ));
        }
        let normalized_base = Hostname::parse(host_part)?;
        return Ok(format!("*.{}", normalized_base.as_str()));
    }

    if raw.contains('*') {
        return Err(DomainValidationError::InvalidFormat(
            "domain wildcard is only allowed as a single leading '*.' prefix",
        ));
    }

    let normalized = Hostname::parse(raw)?;
    Ok(normalized.0)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DomainRule {
    Exact(String),
    WildcardSuffix(String),
}

impl DomainRule {
    fn from_pattern(pattern: &DomainPattern) -> Self {
        let s = pattern.as_str();
        if let Some(suffix) = s.strip_prefix("*.") {
            Self::WildcardSuffix(suffix.to_owned())
        } else {
            Self::Exact(s.to_owned())
        }
    }

    fn matches_normalized(&self, host: &str) -> bool {
        match self {
            Self::Exact(exact) => host == exact,
            Self::WildcardSuffix(suffix) => {
                // Must be a strict subdomain (`<non-empty-prefix>.<suffix>`),
                // never matching the apex (`host == suffix`) or partial label suffixes
                // (`evil-example.com`).
                if let Some(prefix) = host.strip_suffix(suffix.as_str()) {
                    prefix.ends_with('.') && prefix.len() > 1
                } else {
                    false
                }
            }
        }
    }
}

/// Deterministic, case-insensitive exact and label-boundary wildcard domain matcher.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DomainMatcher {
    rules: Vec<DomainRule>,
}

impl DomainMatcher {
    /// Builds a matcher from validated [`DomainPattern`] entries.
    #[must_use]
    pub fn from_patterns(patterns: &[DomainPattern]) -> Self {
        let rules = patterns.iter().map(DomainRule::from_pattern).collect();
        Self { rules }
    }

    /// Builds a matcher from a [`ValidatedProfile`].
    #[must_use]
    pub fn from_profile(profile: &ValidatedProfile) -> Self {
        Self::from_patterns(profile.domains())
    }

    /// Returns `true` when no domain rules are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Number of configured domain rules.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// Matches a pre-validated [`Hostname`] against exact and `*.suffix` rules.
    #[must_use]
    pub fn matches_hostname(&self, host: &Hostname) -> bool {
        let normalized = host.as_str();
        self.rules
            .iter()
            .any(|rule| rule.matches_normalized(normalized))
    }

    /// Validates `raw_host` as a DNS [`Hostname`] and checks it against the rules.
    ///
    /// Invalid hostnames (wildcards, trailing dots, ports, whitespace, non-ASCII, control
    /// bytes) fail closed and return `false`.
    #[must_use]
    pub fn matches(&self, raw_host: &str) -> bool {
        match Hostname::parse(raw_host) {
            Ok(host) => self.matches_hostname(&host),
            Err(_) => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::parse_profile_toml;

    #[test]
    fn hostname_validation_normalizes_and_enforces_rfc_boundaries() {
        let parsed = Hostname::parse("Gateway.Discord.GG");
        assert_eq!(
            parsed.as_ref().map(Hostname::as_str),
            Ok("gateway.discord.gg")
        );

        // Exact 63-byte label and 253-byte hostname succeed.
        let label63 = "a".repeat(63);
        assert!(Hostname::parse(&format!("{label63}.com")).is_ok());

        let max_host = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        assert_eq!(max_host.len(), 253);
        assert!(Hostname::parse(&max_host).is_ok());

        // Boundary violations and invalid inputs fail safely without raw input leakage.
        for bad in [
            "",
            &"a".repeat(254),
            &format!("{}.com", "a".repeat(64)),
            "example.com.",
            ".example.com",
            "a..b.com",
            "-bad.com",
            "bad-.com",
            "bad .com",
            "bad\x1b.com",
            "bad\0.com",
            "*.example.com",
            "https://example.com",
            "example.com:443",
            "ünicode.example",
        ] {
            let err = Hostname::parse(bad);
            assert!(err.is_err(), "expected Hostname rejection for {bad:?}");
            if let Err(e) = err {
                assert!(!e.to_string().chars().any(char::is_control));
            }
        }
    }

    #[test]
    fn wildcard_pattern_validation_rejects_tld_and_malformed_wildcards() {
        assert_eq!(
            validate_domain_pattern("*.Discord.COM"),
            Ok("*.discord.com".to_owned())
        );
        assert_eq!(
            validate_domain_pattern("Discord.COM"),
            Ok("discord.com".to_owned())
        );

        for bad in [
            "",
            "*",
            "*.",
            "*.com",
            "*.COM",
            "*.*.discord.com",
            "discord.*.com",
            "sub*.discord.com",
            "*.bad-.com",
            "https://*.discord.com",
            "*.discord.com:443",
            "*.discord.com.",
            "*.dis cord.com",
            "*.dis\ncord.com",
        ] {
            let err = validate_domain_pattern(bad);
            assert!(err.is_err(), "expected pattern rejection for {bad:?}");
            if let Err(e) = err {
                assert!(!e.to_string().chars().any(char::is_control));
            }
        }
    }

    #[test]
    fn domain_matcher_enforces_exact_and_label_boundary_wildcard_semantics()
    -> Result<(), Box<dyn Error>> {
        let profile_toml = r#"
            version = 1
            name = "discord"
            exec = "/usr/bin/discord"
            kind = "chromium"
            strategies = ["tlsrec:sni"]
            ports = [443]
            domains = ["discord.com", "*.discordapp.com", "*.cdn.discord.gg"]
        "#;
        let profile = parse_profile_toml(profile_toml)?;
        let matcher = DomainMatcher::from_profile(&profile);
        assert!(!matcher.is_empty());
        assert_eq!(matcher.len(), 3);

        // Exact rule: matches exact case-insensitively, does NOT match subdomains.
        assert!(matcher.matches("discord.com"));
        assert!(matcher.matches("DISCORD.COM"));
        assert!(!matcher.matches("sub.discord.com"));

        // Wildcard rule: matches proper subdomains only, never apex or suffix spoofing.
        assert!(matcher.matches("media.discordapp.com"));
        assert!(matcher.matches("a.b.DISCORDAPP.COM"));
        assert!(!matcher.matches("discordapp.com"));
        assert!(!matcher.matches("evil-discordapp.com"));
        assert!(!matcher.matches("notdiscordapp.com"));

        // Multi-label wildcard suffix.
        assert!(matcher.matches("edge.cdn.discord.gg"));
        assert!(!matcher.matches("cdn.discord.gg"));
        assert!(!matcher.matches("discord.gg"));

        // Invalid candidate strings always fail closed (false).
        for invalid in [
            "",
            "*.discordapp.com",
            "media.discordapp.com.",
            "media.discordapp.com:443",
            "media.discordapp.com\n",
            "bad media.discordapp.com",
        ] {
            assert!(
                !matcher.matches(invalid),
                "expected invalid host {invalid:?} not to match"
            );
        }

        // Empty matcher matches nothing.
        let empty = DomainMatcher::from_patterns(&[]);
        assert!(empty.is_empty());
        assert!(!empty.matches("discord.com"));

        Ok(())
    }
}
