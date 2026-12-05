//! Global configuration schema, TOML parser, and validation (`docs/MVP_SPECIFICATION.md` §3.1).

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::error::{CoreError, CoreResult};
use crate::resource::{
    DEFAULT_DNS_TIMEOUT_MS, DEFAULT_HALF_CLOSE_TIMEOUT_MS, DEFAULT_IDLE_TIMEOUT_MS,
    DEFAULT_INITIAL_PEEK_TIMEOUT_MS, DEFAULT_MAX_CONNECTIONS, DEFAULT_SOCKS5_HANDSHAKE_TIMEOUT_MS,
    DEFAULT_UPSTREAM_CONNECT_TIMEOUT_MS, ResourceBudget, TimeoutBudget,
};
use crate::toml_util::{
    opt_bool, opt_string, opt_u16, opt_u32, opt_u64, parse_toml_value, reject_unknown_keys,
};

/// Canonical `config.toml` schema version for MVP.
pub const CONFIG_SCHEMA_VERSION: u32 = 1;

/// Maximum accepted `config.toml` size in bytes (`64 KiB`).
pub const MAX_CONFIG_BYTES: usize = 64 * 1024;

const ALLOWED_CONFIG_KEYS: &[&str] = &[
    "version",
    "bind_v4",
    "enable_ipv6",
    "bind_v6",
    "max_connections",
    "socks5_handshake_timeout_ms",
    "dns_timeout_ms",
    "upstream_connect_timeout_ms",
    "initial_peek_timeout_ms",
    "half_close_timeout_ms",
    "idle_timeout_ms",
    "allow_private_destinations",
    "log_level",
];

/// Canonical logging verbosity levels (`docs/MVP_SPECIFICATION.md` §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogLevel {
    /// Fatal or non-recoverable runtime failures.
    Error,
    /// Recoverable warnings, clamping, or fail-open parser events.
    Warn,
    /// Standard operational lifecycle events without sensitive metadata.
    #[default]
    Info,
    /// Verbose diagnostic metadata (still free of secrets/payloads).
    Debug,
    /// Detailed trace diagnostics for development troubleshooting.
    Trace,
}

impl LogLevel {
    /// Parses a lowercase canonical log level name.
    pub fn parse(raw: &str) -> CoreResult<Self> {
        match raw {
            "error" => Ok(Self::Error),
            "warn" => Ok(Self::Warn),
            "info" => Ok(Self::Info),
            "debug" => Ok(Self::Debug),
            "trace" => Ok(Self::Trace),
            _ => Err(CoreError::InvalidConfig(
                "log_level must be one of: error, warn, info, debug, trace".to_owned(),
            )),
        }
    }

    /// Returns the canonical lowercase identifier for this level.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }
}

/// Raw unvalidated configuration decoded from `config.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RawConfig {
    /// Required schema version (`1`).
    pub version: Option<u32>,
    /// IPv4 bind address string (defaults to `127.0.0.1`).
    pub bind_v4: Option<String>,
    /// Whether an IPv6 loopback listener is enabled (defaults to `true`).
    pub enable_ipv6: Option<bool>,
    /// IPv6 bind address string (defaults to `::1`).
    pub bind_v6: Option<String>,
    /// Maximum concurrent proxied connections (`1..=1024`, default `256`).
    pub max_connections: Option<u16>,
    /// SOCKS5 handshake timeout in ms (`500..=15000`, default `5000`).
    pub socks5_handshake_timeout_ms: Option<u64>,
    /// DNS lookup timeout in ms (`500..=15000`, default `5000`).
    pub dns_timeout_ms: Option<u64>,
    /// Upstream connect timeout in ms (`1000..=30000`, default `10000`).
    pub upstream_connect_timeout_ms: Option<u64>,
    /// Initial payload peek timeout in ms (`200..=10000`, default `2000`).
    pub initial_peek_timeout_ms: Option<u64>,
    /// TCP half-close drain timeout in ms (`5000..=120000`, default `30000`).
    pub half_close_timeout_ms: Option<u64>,
    /// Idle session connection timeout in ms (`10000..=3600000`, default `300000`).
    pub idle_timeout_ms: Option<u64>,
    /// Explicitly allow private/CGNAT/ULA destination IPs (`REQ-V2-S03`, default `false`).
    pub allow_private_destinations: Option<bool>,
    /// Canonical log verbosity level (default `info`).
    pub log_level: Option<String>,
}

/// Validated global configuration guaranteed to uphold loopback-only bind,
/// schema version, and bounded resource/timeout invariants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedConfig {
    version: u32,
    bind_v4: Ipv4Addr,
    enable_ipv6: bool,
    bind_v6: Ipv6Addr,
    resource_budget: ResourceBudget,
    allow_private_destinations: bool,
    log_level: LogLevel,
}

impl Default for ValidatedConfig {
    fn default() -> Self {
        Self {
            version: CONFIG_SCHEMA_VERSION,
            bind_v4: Ipv4Addr::LOCALHOST,
            enable_ipv6: true,
            bind_v6: Ipv6Addr::LOCALHOST,
            resource_budget: ResourceBudget::default(),
            allow_private_destinations: false,
            log_level: LogLevel::Info,
        }
    }
}

impl ValidatedConfig {
    /// Parses `config.toml` content using [`parse_config_toml`] and validates all invariants.
    pub fn from_toml_str(input: &str) -> CoreResult<Self> {
        parse_config_toml(input)
    }

    /// Validates a [`RawConfig`] into a canonical [`ValidatedConfig`].
    pub fn validate_raw(raw: RawConfig) -> CoreResult<Self> {
        let version = match raw.version {
            Some(CONFIG_SCHEMA_VERSION) => CONFIG_SCHEMA_VERSION,
            Some(found) => {
                return Err(CoreError::UnsupportedConfigVersion {
                    found: u64::from(found),
                    expected: CONFIG_SCHEMA_VERSION,
                });
            }
            None => {
                return Err(CoreError::InvalidConfig(
                    "missing required field 'version'".to_owned(),
                ));
            }
        };

        let bind_v4 = match raw.bind_v4 {
            Some(addr) => parse_loopback_v4(&addr)?,
            None => Ipv4Addr::LOCALHOST,
        };

        let enable_ipv6 = raw.enable_ipv6.unwrap_or(true);

        let bind_v6 = match raw.bind_v6 {
            Some(addr) => parse_loopback_v6(&addr)?,
            None => Ipv6Addr::LOCALHOST,
        };

        let max_connections = raw.max_connections.unwrap_or(DEFAULT_MAX_CONNECTIONS);
        let timeouts = TimeoutBudget::try_new(
            raw.socks5_handshake_timeout_ms
                .unwrap_or(DEFAULT_SOCKS5_HANDSHAKE_TIMEOUT_MS),
            raw.dns_timeout_ms.unwrap_or(DEFAULT_DNS_TIMEOUT_MS),
            raw.upstream_connect_timeout_ms
                .unwrap_or(DEFAULT_UPSTREAM_CONNECT_TIMEOUT_MS),
            raw.initial_peek_timeout_ms
                .unwrap_or(DEFAULT_INITIAL_PEEK_TIMEOUT_MS),
            raw.half_close_timeout_ms
                .unwrap_or(DEFAULT_HALF_CLOSE_TIMEOUT_MS),
            raw.idle_timeout_ms.unwrap_or(DEFAULT_IDLE_TIMEOUT_MS),
        )?;
        let resource_budget = ResourceBudget::try_new(max_connections, timeouts)?;

        let allow_private_destinations = raw.allow_private_destinations.unwrap_or(false);
        let log_level = match raw.log_level {
            Some(level) => LogLevel::parse(&level)?,
            None => LogLevel::Info,
        };

        Ok(Self {
            version,
            bind_v4,
            enable_ipv6,
            bind_v6,
            resource_budget,
            allow_private_destinations,
            log_level,
        })
    }

    /// Validated configuration schema version (`1`).
    #[must_use]
    pub const fn version(&self) -> u32 {
        self.version
    }

    /// Loopback IPv4 listener address (`127.0.0.0/8`).
    #[must_use]
    pub const fn bind_v4(&self) -> Ipv4Addr {
        self.bind_v4
    }

    /// Whether the IPv6 loopback listener is enabled.
    #[must_use]
    pub const fn enable_ipv6(&self) -> bool {
        self.enable_ipv6
    }

    /// Loopback IPv6 listener address (`::1`).
    #[must_use]
    pub const fn bind_v6(&self) -> Ipv6Addr {
        self.bind_v6
    }

    /// Active IPv6 bind address when `enable_ipv6` is `true`, otherwise `None`.
    #[must_use]
    pub const fn active_bind_v6(&self) -> Option<Ipv6Addr> {
        if self.enable_ipv6 {
            Some(self.bind_v6)
        } else {
            None
        }
    }

    /// Validated resource and timeout budget.
    #[must_use]
    pub const fn resource_budget(&self) -> &ResourceBudget {
        &self.resource_budget
    }

    /// Whether private/RFC1918/CGNAT/ULA destination IPs are allowed (`REQ-V2-S03`).
    #[must_use]
    pub const fn allow_private_destinations(&self) -> bool {
        self.allow_private_destinations
    }

    /// Validated logging level.
    #[must_use]
    pub const fn log_level(&self) -> LogLevel {
        self.log_level
    }
}

/// Parses and strictly validates global `config.toml` text.
pub fn parse_config_toml(input: &str) -> CoreResult<ValidatedConfig> {
    let root = parse_toml_value(input, MAX_CONFIG_BYTES, CoreError::InvalidConfig)?;
    let table = root
        .as_table()
        .ok_or_else(|| CoreError::InvalidConfig("config root must be a table".to_owned()))?;

    reject_unknown_keys(table, ALLOWED_CONFIG_KEYS, CoreError::InvalidConfig)?;

    let raw = RawConfig {
        version: opt_u32(table, "version", CoreError::InvalidConfig)?,
        bind_v4: opt_string(table, "bind_v4", CoreError::InvalidConfig)?,
        enable_ipv6: opt_bool(table, "enable_ipv6", CoreError::InvalidConfig)?,
        bind_v6: opt_string(table, "bind_v6", CoreError::InvalidConfig)?,
        max_connections: opt_u16(table, "max_connections", CoreError::InvalidConfig)?,
        socks5_handshake_timeout_ms: opt_u64(
            table,
            "socks5_handshake_timeout_ms",
            CoreError::InvalidConfig,
        )?,
        dns_timeout_ms: opt_u64(table, "dns_timeout_ms", CoreError::InvalidConfig)?,
        upstream_connect_timeout_ms: opt_u64(
            table,
            "upstream_connect_timeout_ms",
            CoreError::InvalidConfig,
        )?,
        initial_peek_timeout_ms: opt_u64(
            table,
            "initial_peek_timeout_ms",
            CoreError::InvalidConfig,
        )?,
        half_close_timeout_ms: opt_u64(table, "half_close_timeout_ms", CoreError::InvalidConfig)?,
        idle_timeout_ms: opt_u64(table, "idle_timeout_ms", CoreError::InvalidConfig)?,
        allow_private_destinations: opt_bool(
            table,
            "allow_private_destinations",
            CoreError::InvalidConfig,
        )?,
        log_level: opt_string(table, "log_level", CoreError::InvalidConfig)?,
    };

    ValidatedConfig::validate_raw(raw)
}

fn parse_loopback_v4(raw: &str) -> CoreResult<Ipv4Addr> {
    let addr: Ipv4Addr = raw
        .parse()
        .map_err(|_| CoreError::InvalidConfig("bind_v4 must be a valid IPv4 address".to_owned()))?;
    if !addr.is_loopback() {
        return Err(CoreError::InvalidConfig(
            "bind_v4 must be within 127.0.0.0/8 loopback range (REQ-V2-S02)".to_owned(),
        ));
    }
    Ok(addr)
}

fn parse_loopback_v6(raw: &str) -> CoreResult<Ipv6Addr> {
    let addr: Ipv6Addr = raw
        .parse()
        .map_err(|_| CoreError::InvalidConfig("bind_v6 must be a valid IPv6 address".to_owned()))?;
    if !addr.is_loopback() {
        return Err(CoreError::InvalidConfig(
            "bind_v6 must be loopback address ::1 (REQ-V2-S02)".to_owned(),
        ));
    }
    Ok(addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimal_config_applies_canonical_defaults() -> CoreResult<()> {
        let cfg = parse_config_toml("version = 1\n")?;
        assert_eq!(cfg.version(), 1);
        assert_eq!(cfg.bind_v4(), Ipv4Addr::new(127, 0, 0, 1));
        assert!(cfg.enable_ipv6());
        assert_eq!(cfg.bind_v6(), Ipv6Addr::LOCALHOST);
        assert_eq!(cfg.active_bind_v6(), Some(Ipv6Addr::LOCALHOST));
        assert_eq!(cfg.resource_budget().max_connections(), 256);
        assert!(!cfg.allow_private_destinations());
        assert_eq!(cfg.log_level(), LogLevel::Info);
        Ok(())
    }

    #[test]
    fn full_valid_config_parses_all_fields() -> CoreResult<()> {
        let toml = r#"
            version = 1
            bind_v4 = "127.0.1.1"
            enable_ipv6 = false
            bind_v6 = "::1"
            max_connections = 512
            socks5_handshake_timeout_ms = 6000
            dns_timeout_ms = 4000
            upstream_connect_timeout_ms = 12000
            initial_peek_timeout_ms = 1500
            half_close_timeout_ms = 45000
            idle_timeout_ms = 120000
            allow_private_destinations = true
            log_level = "debug"
        "#;
        let cfg = parse_config_toml(toml)?;
        assert_eq!(cfg.bind_v4(), Ipv4Addr::new(127, 0, 1, 1));
        assert!(!cfg.enable_ipv6());
        assert_eq!(cfg.active_bind_v6(), None);
        assert_eq!(cfg.resource_budget().max_connections(), 512);
        assert_eq!(cfg.resource_budget().timeouts().socks5_handshake_ms(), 6000);
        assert_eq!(cfg.resource_budget().timeouts().dns_ms(), 4000);
        assert_eq!(
            cfg.resource_budget().timeouts().upstream_connect_ms(),
            12000
        );
        assert_eq!(cfg.resource_budget().timeouts().initial_peek_ms(), 1500);
        assert_eq!(cfg.resource_budget().timeouts().half_close_ms(), 45000);
        assert_eq!(cfg.resource_budget().timeouts().idle_ms(), 120000);
        assert!(cfg.allow_private_destinations());
        assert_eq!(cfg.log_level(), LogLevel::Debug);
        Ok(())
    }

    #[test]
    fn rejects_non_loopback_binds() {
        for bad_v4 in ["0.0.0.0", "192.168.1.10", "10.0.0.1", "127.0.0.1:1080"] {
            let input = format!("version = 1\nbind_v4 = \"{bad_v4}\"\n");
            assert!(matches!(
                parse_config_toml(&input),
                Err(CoreError::InvalidConfig(_))
            ));
        }
        for bad_v6 in ["::", "fe80::1", "::ffff:127.0.0.1", "[::1]:1080"] {
            let input = format!("version = 1\nbind_v6 = \"{bad_v6}\"\n");
            assert!(matches!(
                parse_config_toml(&input),
                Err(CoreError::InvalidConfig(_))
            ));
        }
    }

    #[test]
    fn rejects_unknown_keys_duplicate_keys_and_bad_versions() {
        assert!(matches!(
            parse_config_toml(""),
            Err(CoreError::InvalidConfig(_))
        ));
        assert!(matches!(
            parse_config_toml("version = 2\n"),
            Err(CoreError::UnsupportedConfigVersion {
                found: 2,
                expected: 1
            })
        ));
        assert!(matches!(
            parse_config_toml("version = 0\n"),
            Err(CoreError::UnsupportedConfigVersion {
                found: 0,
                expected: 1
            })
        ));
        assert!(matches!(
            parse_config_toml("version = 1\nunexpected = true\n"),
            Err(CoreError::InvalidConfig(_))
        ));
        assert!(matches!(
            parse_config_toml("version = 1\nversion = 1\n"),
            Err(CoreError::InvalidConfig(_))
        ));
        assert!(matches!(
            parse_config_toml("version = 1\nlog_level = \"INFO\"\n"),
            Err(CoreError::InvalidConfig(_))
        ));
    }

    #[test]
    fn rejects_oversized_and_control_char_inputs() {
        let prefix = "version = 1\n# ";
        let exact_max = format!("{prefix}{}", "a".repeat(MAX_CONFIG_BYTES - prefix.len()));
        assert_eq!(exact_max.len(), MAX_CONFIG_BYTES);
        assert!(parse_config_toml(&exact_max).is_ok());

        let huge = format!("version = 1\n# {}\n", "a".repeat(MAX_CONFIG_BYTES + 1));
        assert!(matches!(
            parse_config_toml(&huge),
            Err(CoreError::InvalidConfig(_))
        ));
        assert!(matches!(
            parse_config_toml("version = 1\nlog_level = \"info\u{001b}[31m\"\n"),
            Err(CoreError::InvalidConfig(_))
        ));
    }

    #[test]
    fn rejects_malformed_deep_nesting_integer_bounds_and_sanitizes_errors() {
        for malformed in [
            "version = \"unclosed",
            "version = 1\n[broken",
            "version = 1\nbind_v4 = = \"127.0.0.1\"",
            "not_a_table",
            "version = 1\n\0",
        ] {
            let err = parse_config_toml(malformed).err();
            assert!(err.is_some(), "expected error for malformed TOML");
            if let Some(e) = err {
                assert!(!e.to_string().chars().any(char::is_control));
            }
        }

        // Duplicate keys across TOML syntax forms must fail cleanly.
        assert!(matches!(
            parse_config_toml("version = 1\nbind_v4 = \"127.0.0.1\"\nbind_v4 = \"127.0.0.1\"\n"),
            Err(CoreError::InvalidConfig(_))
        ));

        // Deeply nested inline tables / arrays must never overflow stack or panic.
        let deep_array = format!(
            "version = 1\nmax_connections = {}{}",
            "[".repeat(256),
            "]".repeat(256)
        );
        assert!(matches!(
            parse_config_toml(&deep_array),
            Err(CoreError::InvalidConfig(_))
        ));

        // Integer boundaries outside canonical u16/u32/u64 or allowed ranges.
        for bad_int in [
            "version = -1\n",
            "version = 9223372036854775807\n",
            "version = -9223372036854775808\n",
            "version = 1\nmax_connections = -1\n",
            "version = 1\nmax_connections = 65536\n",
            "version = 1\nidle_timeout_ms = -5\n",
            "version = 1\nidle_timeout_ms = 9223372036854775807\n",
        ] {
            assert!(
                parse_config_toml(bad_int).is_err(),
                "expected error for {bad_int}"
            );
        }

        // Unknown keys with escape/secret content must be sanitized in Display output.
        let secret_input = "version = 1\n\"bad\u{001b}[31mKEY_SECRET_VAL\" = \"SUPER_SECRET\"\n";
        if let Err(err) = parse_config_toml(secret_input) {
            let msg = err.to_string();
            assert!(!msg.chars().any(char::is_control));
            assert!(!msg.contains("SUPER_SECRET"));
        }
    }
}
