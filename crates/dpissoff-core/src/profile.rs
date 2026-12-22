//! Application profile schema, parsing, and strict validation (`docs/MVP_SPECIFICATION.md` §3.2).

use std::collections::BTreeSet;
use std::fmt;

use crate::config::CONFIG_SCHEMA_VERSION;
use crate::error::{CoreError, CoreResult};
use crate::resource::PEEK_BUFFER_BYTES;
use crate::toml_util::{
    has_control_chars, opt_bool, opt_string, opt_string_vec, opt_u16_vec, opt_u32,
    parse_toml_value, reject_unknown_keys,
};

/// Maximum accepted `profiles/<name>.toml` size in bytes (`64 KiB`).
pub const MAX_PROFILE_BYTES: usize = 64 * 1024;
/// Maximum number of CLI arguments in a profile.
pub const MAX_PROFILE_ARGS: usize = 64;
/// Maximum byte length of a single CLI argument in a profile.
pub const MAX_PROFILE_ARG_LEN: usize = 4096;
/// Maximum number of domain patterns per profile.
pub const MAX_PROFILE_DOMAINS: usize = 256;
/// Maximum number of DPI strategies per profile.
pub const MAX_PROFILE_STRATEGIES: usize = 16;
/// Maximum number of allowed TCP destination ports per profile.
pub const MAX_PROFILE_PORTS: usize = 64;
/// Maximum numeric byte split position (`16 KiB` peek buffer ceiling).
pub const MAX_SPLIT_POSITION: u16 = PEEK_BUFFER_BYTES as u16;

const ALLOWED_PROFILE_KEYS: &[&str] = &[
    "version",
    "name",
    "exec",
    "args",
    "kind",
    "domains",
    "strategies",
    "ports",
    "lockfile",
    "proxy_env",
];

const SHELL_METACHARS: &[char] = &[
    ';', '|', '&', '$', '`', '<', '>', '(', ')', '{', '}', '*', '?', '\\', '\'', '"', '!',
];

/// Validated profile name matching `^[a-z0-9][a-z0-9-]{0,31}$`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProfileName(String);

impl ProfileName {
    /// Validates and constructs a [`ProfileName`].
    pub fn parse(raw: &str) -> CoreResult<Self> {
        let bytes = raw.as_bytes();
        if bytes.is_empty() || bytes.len() > 32 {
            return Err(CoreError::InvalidProfile(
                "profile name must be 1..=32 ASCII characters".to_owned(),
            ));
        }
        let first = bytes[0];
        if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
            return Err(CoreError::InvalidProfile(
                "profile name must start with [a-z0-9]".to_owned(),
            ));
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return Err(CoreError::InvalidProfile(
                "profile name may contain only [a-z0-9-]".to_owned(),
            ));
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns the validated profile name slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ProfileName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated absolute executable path (`REQ-V2-S05`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutablePath(String);

impl ExecutablePath {
    /// Validates an absolute executable path with no traversal, whitespace,
    /// control characters, or shell metacharacters.
    ///
    /// **Design note:** Although `dpissoff` never invokes a shell (`REQ-V2-S05`)
    /// and passes commands directly via `argv`, rejecting whitespace and shell
    /// metacharacters prevents callers from embedding CLI flags inside `exec`
    /// instead of using `args`.
    pub fn parse(raw: &str) -> CoreResult<Self> {
        if raw.is_empty() || raw.len() > 4096 {
            return Err(CoreError::InvalidProfile(
                "exec path must be non-empty and at most 4096 bytes".to_owned(),
            ));
        }
        if !raw.starts_with('/') || raw == "/" || raw.ends_with('/') {
            return Err(CoreError::InvalidProfile(
                "exec must be an absolute file path without a trailing slash".to_owned(),
            ));
        }
        if has_control_chars(raw) || raw.chars().any(char::is_whitespace) {
            return Err(CoreError::InvalidProfile(
                "exec path must not contain whitespace or control characters".to_owned(),
            ));
        }
        if raw.chars().any(|ch| SHELL_METACHARS.contains(&ch)) {
            return Err(CoreError::InvalidProfile(
                "exec path contains forbidden shell metacharacters".to_owned(),
            ));
        }
        for segment in raw[1..].split('/') {
            if segment.is_empty() || segment == "." || segment == ".." {
                return Err(CoreError::InvalidProfile(
                    "exec path must not contain empty, '.' or '..' segments".to_owned(),
                ));
            }
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns the validated absolute path string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Application launch classification controlling launcher integration rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppKind {
    /// Chromium/Electron applications subject to single-instance lockfile checks.
    Chromium,
    /// Generic applications without Chromium single-instance behavior.
    Generic,
}

impl AppKind {
    /// Parses `"chromium"` or `"generic"`.
    pub fn parse(raw: &str) -> CoreResult<Self> {
        match raw {
            "chromium" => Ok(Self::Chromium),
            "generic" => Ok(Self::Generic),
            _ => Err(CoreError::InvalidProfile(
                "profile kind must be 'chromium' or 'generic'".to_owned(),
            )),
        }
    }

    /// Returns the canonical lowercase string form.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Chromium => "chromium",
            Self::Generic => "generic",
        }
    }
}

/// Validated domain or leading-wildcard domain rule (`example.com` or `*.example.com`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainPattern(String);

impl DomainPattern {
    /// Validates a DNS domain pattern, rejecting schemes, ports, paths, and invalid wildcards.
    pub fn parse(raw: &str) -> CoreResult<Self> {
        let normalized = crate::domain::validate_domain_pattern(raw)
            .map_err(|err| CoreError::InvalidProfile(err.detail().to_owned()))?;
        Ok(Self(normalized))
    }

    /// Returns the canonical lowercase domain pattern.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Split or TLS record position specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitPosition {
    /// Split immediately around the detected TLS SNI boundary.
    Sni,
    /// Split `offset` bytes relative to the detected SNI start (`1..=16384`).
    SniPlus(u16),
    /// Fixed byte offset from payload start (`1..=16384`).
    Offset(u16),
}

impl SplitPosition {
    /// Parses `sni`, `sni+<N>`, or `<N>` within `1..=16384`.
    pub fn parse(raw: &str) -> CoreResult<Self> {
        if raw == "sni" {
            return Ok(Self::Sni);
        }
        if let Some(rest) = raw.strip_prefix("sni+") {
            let offset: u16 = rest.parse().map_err(|_| {
                CoreError::InvalidProfile("invalid integer in 'sni+<N>' split position".to_owned())
            })?;
            if offset == 0 || offset > MAX_SPLIT_POSITION {
                return Err(CoreError::InvalidProfile(format!(
                    "'sni+<N>' offset must be within 1..={MAX_SPLIT_POSITION}"
                )));
            }
            return Ok(Self::SniPlus(offset));
        }
        let offset: u16 = raw.parse().map_err(|_| {
            CoreError::InvalidProfile(
                "split position must be 'sni', 'sni+<N>', or integer 1..=16384".to_owned(),
            )
        })?;
        if offset == 0 || offset > MAX_SPLIT_POSITION {
            return Err(CoreError::InvalidProfile(format!(
                "numeric split position must be within 1..={MAX_SPLIT_POSITION}"
            )));
        }
        Ok(Self::Offset(offset))
    }
}

/// MVP-supported userspace DPI circumvention strategies (`split:<pos>`, `tlsrec:<pos>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrategySpec {
    /// Split first outbound ClientHello/HTTP request across two writes.
    Split(SplitPosition),
    /// Segment a TLS record at the given offset.
    TlsRecord(SplitPosition),
}

impl StrategySpec {
    /// Parses canonical strategy expressions, rejecting unprivileged-impossible or unsupported names.
    pub fn parse(raw: &str) -> CoreResult<Self> {
        if let Some(pos) = raw.strip_prefix("split:") {
            return Ok(Self::Split(SplitPosition::parse(pos)?));
        }
        if let Some(pos) = raw.strip_prefix("tlsrec:") {
            return Ok(Self::TlsRecord(SplitPosition::parse(pos)?));
        }
        Err(CoreError::InvalidProfile(
            "unsupported strategy; MVP supports only 'split:<pos>' and 'tlsrec:<pos>'".to_owned(),
        ))
    }
}

/// Raw unvalidated profile decoded from `profiles/<name>.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RawProfile {
    /// Required schema version (`1`).
    pub version: Option<u32>,
    /// Required profile identifier (`^[a-z0-9][a-z0-9-]{0,31}$`).
    pub name: Option<String>,
    /// Required absolute executable path.
    pub exec: Option<String>,
    /// Optional argument vector (defaults to empty).
    pub args: Option<Vec<String>>,
    /// Required application kind (`chromium` or `generic`).
    pub kind: Option<String>,
    /// Optional domain pattern list (defaults to empty).
    pub domains: Option<Vec<String>>,
    /// Required non-empty strategy list.
    pub strategies: Option<Vec<String>>,
    /// Required non-empty destination port allowlist.
    pub ports: Option<Vec<u16>>,
    /// Optional Chromium lockfile hint.
    pub lockfile: Option<String>,
    /// Opt-in loopback HTTP proxy environment variables (`HTTPS_PROXY` / `HTTP_PROXY`).
    pub proxy_env: Option<bool>,
}

/// Strictly validated application profile ready for runtime enforcement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedProfile {
    version: u32,
    name: ProfileName,
    exec: ExecutablePath,
    args: Vec<String>,
    kind: AppKind,
    domains: Vec<DomainPattern>,
    strategies: Vec<StrategySpec>,
    ports: Vec<u16>,
    lockfile: Option<String>,
    proxy_env: bool,
}

impl ValidatedProfile {
    /// Parses and validates a `profiles/<name>.toml` document.
    pub fn from_toml_str(input: &str) -> CoreResult<Self> {
        parse_profile_toml(input)
    }

    /// Validates a [`RawProfile`] into a canonical [`ValidatedProfile`].
    pub fn validate_raw(raw: RawProfile) -> CoreResult<Self> {
        let version = match raw.version {
            Some(CONFIG_SCHEMA_VERSION) => CONFIG_SCHEMA_VERSION,
            Some(found) => {
                return Err(CoreError::UnsupportedConfigVersion {
                    found: u64::from(found),
                    expected: CONFIG_SCHEMA_VERSION,
                });
            }
            None => {
                return Err(CoreError::InvalidProfile(
                    "missing required field 'version'".to_owned(),
                ));
            }
        };

        let name = raw
            .name
            .ok_or_else(|| CoreError::InvalidProfile("missing required field 'name'".to_owned()))
            .and_then(|s| ProfileName::parse(&s))?;

        let exec = raw
            .exec
            .ok_or_else(|| CoreError::InvalidProfile("missing required field 'exec'".to_owned()))
            .and_then(|s| ExecutablePath::parse(&s))?;

        let args = raw.args.unwrap_or_default();
        if args.len() > MAX_PROFILE_ARGS {
            return Err(CoreError::InvalidProfile(format!(
                "args exceeds maximum item count of {MAX_PROFILE_ARGS}"
            )));
        }
        for arg in &args {
            if arg.len() > MAX_PROFILE_ARG_LEN || has_control_chars(arg) {
                return Err(CoreError::InvalidProfile(
                    "profile argument violates length or control-character rules".to_owned(),
                ));
            }
        }

        let kind = raw
            .kind
            .ok_or_else(|| CoreError::InvalidProfile("missing required field 'kind'".to_owned()))
            .and_then(|s| AppKind::parse(&s))?;

        let raw_domains = raw.domains.unwrap_or_default();
        if raw_domains.len() > MAX_PROFILE_DOMAINS {
            return Err(CoreError::InvalidProfile(format!(
                "domains exceeds maximum item count of {MAX_PROFILE_DOMAINS}"
            )));
        }
        let mut domains = Vec::with_capacity(raw_domains.len());
        for domain in &raw_domains {
            domains.push(DomainPattern::parse(domain)?);
        }

        let raw_strategies = raw.strategies.ok_or_else(|| {
            CoreError::InvalidProfile("missing required field 'strategies'".to_owned())
        })?;
        if raw_strategies.is_empty() || raw_strategies.len() > MAX_PROFILE_STRATEGIES {
            return Err(CoreError::InvalidProfile(format!(
                "strategies must contain 1..={MAX_PROFILE_STRATEGIES} items"
            )));
        }
        let mut strategies = Vec::with_capacity(raw_strategies.len());
        for strategy in &raw_strategies {
            strategies.push(StrategySpec::parse(strategy)?);
        }

        let raw_ports = raw.ports.ok_or_else(|| {
            CoreError::InvalidProfile("missing required field 'ports'".to_owned())
        })?;
        if raw_ports.is_empty() || raw_ports.len() > MAX_PROFILE_PORTS {
            return Err(CoreError::InvalidProfile(format!(
                "ports must contain 1..={MAX_PROFILE_PORTS} items"
            )));
        }
        let mut seen_ports = BTreeSet::new();
        for &port in &raw_ports {
            if port == 0 {
                return Err(CoreError::InvalidProfile(
                    "port 0 is forbidden in profile ports".to_owned(),
                ));
            }
            seen_ports.insert(port);
        }
        let ports: Vec<u16> = seen_ports.into_iter().collect();

        let lockfile = match raw.lockfile {
            Some(lf) => Some(validate_lockfile_hint(&lf)?),
            None => None,
        };

        Ok(Self {
            version,
            name,
            exec,
            args,
            kind,
            domains,
            strategies,
            ports,
            lockfile,
            proxy_env: raw.proxy_env.unwrap_or(false),
        })
    }

    /// Validated profile schema version (`1`).
    #[must_use]
    pub const fn version(&self) -> u32 {
        self.version
    }

    /// Validated profile identifier.
    #[must_use]
    pub const fn name(&self) -> &ProfileName {
        &self.name
    }

    /// Validated absolute executable path.
    #[must_use]
    pub const fn exec(&self) -> &ExecutablePath {
        &self.exec
    }

    /// Static `argv` arguments passed without shell expansion.
    #[must_use]
    pub fn args(&self) -> &[String] {
        &self.args
    }

    /// Application launch classification.
    #[must_use]
    pub const fn kind(&self) -> AppKind {
        self.kind
    }

    /// Validated domain routing patterns.
    #[must_use]
    pub fn domains(&self) -> &[DomainPattern] {
        &self.domains
    }

    /// Validated DPI strategies.
    #[must_use]
    pub fn strategies(&self) -> &[StrategySpec] {
        &self.strategies
    }

    /// Sorted unique destination TCP port allowlist (`1..=65535`).
    #[must_use]
    pub fn ports(&self) -> &[u16] {
        &self.ports
    }

    /// Optional Chromium lockfile hint.
    #[must_use]
    pub fn lockfile(&self) -> Option<&str> {
        self.lockfile.as_deref()
    }

    /// Opt-in loopback HTTP proxy environment variables (`HTTPS_PROXY` / `HTTP_PROXY`).
    #[must_use]
    pub const fn proxy_env(&self) -> bool {
        self.proxy_env
    }
}

/// Parses and validates a `profiles/<name>.toml` document.
pub fn parse_profile_toml(input: &str) -> CoreResult<ValidatedProfile> {
    let root = parse_toml_value(input, MAX_PROFILE_BYTES, CoreError::InvalidProfile)?;
    let table = root
        .as_table()
        .ok_or_else(|| CoreError::InvalidProfile("profile root must be a table".to_owned()))?;

    reject_unknown_keys(table, ALLOWED_PROFILE_KEYS, CoreError::InvalidProfile)?;

    let raw = RawProfile {
        version: opt_u32(table, "version", CoreError::InvalidProfile)?,
        name: opt_string(table, "name", CoreError::InvalidProfile)?,
        exec: opt_string(table, "exec", CoreError::InvalidProfile)?,
        args: opt_string_vec(table, "args", MAX_PROFILE_ARGS, CoreError::InvalidProfile)?,
        kind: opt_string(table, "kind", CoreError::InvalidProfile)?,
        domains: opt_string_vec(
            table,
            "domains",
            MAX_PROFILE_DOMAINS,
            CoreError::InvalidProfile,
        )?,
        strategies: opt_string_vec(
            table,
            "strategies",
            MAX_PROFILE_STRATEGIES,
            CoreError::InvalidProfile,
        )?,
        ports: opt_u16_vec(table, "ports", MAX_PROFILE_PORTS, CoreError::InvalidProfile)?,
        lockfile: opt_string(table, "lockfile", CoreError::InvalidProfile)?,
        proxy_env: opt_bool(table, "proxy_env", CoreError::InvalidProfile)?,
    };

    ValidatedProfile::validate_raw(raw)
}

fn validate_lockfile_hint(raw: &str) -> CoreResult<String> {
    if raw.is_empty() || raw.len() > 256 {
        return Err(CoreError::InvalidProfile(
            "lockfile must be 1..=256 bytes".to_owned(),
        ));
    }
    if has_control_chars(raw) || raw.chars().any(char::is_whitespace) {
        return Err(CoreError::InvalidProfile(
            "lockfile must not contain whitespace or control characters".to_owned(),
        ));
    }
    if raw.split('/').any(|seg| seg == "..") {
        return Err(CoreError::InvalidProfile(
            "lockfile must not contain '..' traversal segments".to_owned(),
        ));
    }
    Ok(raw.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_PROFILE: &str = r#"
        version = 1
        name = "discord"
        exec = "/usr/bin/discord"
        args = ["--no-sandbox"]
        kind = "chromium"
        domains = ["discord.com", "*.discord.com", "*.discordapp.com", "*.discord.gg"]
        strategies = ["tlsrec:sni", "split:sni+2", "split:40"]
        ports = [443, 80, 443]
        lockfile = "SingletonLock"
    "#;

    #[test]
    fn valid_chromium_profile_parses_and_deduplicates_ports() -> CoreResult<()> {
        let profile = parse_profile_toml(SAMPLE_PROFILE)?;
        assert_eq!(profile.version(), 1);
        assert_eq!(profile.name().as_str(), "discord");
        assert_eq!(profile.exec().as_str(), "/usr/bin/discord");
        assert_eq!(profile.args(), ["--no-sandbox"]);
        assert_eq!(profile.kind(), AppKind::Chromium);
        assert_eq!(profile.domains().len(), 4);
        assert_eq!(
            profile.strategies(),
            [
                StrategySpec::TlsRecord(SplitPosition::Sni),
                StrategySpec::Split(SplitPosition::SniPlus(2)),
                StrategySpec::Split(SplitPosition::Offset(40)),
            ]
        );
        assert_eq!(profile.ports(), [80, 443]);
        assert_eq!(profile.lockfile(), Some("SingletonLock"));
        Ok(())
    }

    #[test]
    fn rejects_invalid_profile_names() {
        for bad in ["", "Discord", "-bad", "bad_name", "a".repeat(33).as_str()] {
            assert!(ProfileName::parse(bad).is_err(), "expected err for {bad}");
        }
    }

    #[test]
    fn rejects_non_absolute_or_shell_injection_exec_paths() {
        for bad in [
            "",
            "/",
            "/usr/bin/",
            "discord",
            "/usr/bin/../bin/discord",
            "/usr/bin/discord;id",
            "/usr/bin/discord | sh",
            "/usr/bin/$(whoami)",
            "/usr/bin/`id`",
            "/usr/bin/my app",
        ] {
            assert!(
                ExecutablePath::parse(bad).is_err(),
                "expected exec rejection for {bad}"
            );
        }
    }

    #[test]
    fn rejects_unsupported_strategies_invalid_ports_and_bad_domains() {
        assert!(StrategySpec::parse("fake:1").is_err());
        assert!(StrategySpec::parse("disorder:sni").is_err());
        assert!(StrategySpec::parse("split:0").is_err());
        assert!(StrategySpec::parse("split:sni+0").is_err());
        assert!(StrategySpec::parse("split:16385").is_err());
        assert!(DomainPattern::parse("https://discord.com").is_err());
        assert!(DomainPattern::parse("discord.*.com").is_err());
        assert!(DomainPattern::parse("*.com").is_err());
        assert!(DomainPattern::parse("-bad.com").is_err());

        let zero_port = r#"
            version = 1
            name = "curl"
            exec = "/usr/bin/curl"
            kind = "generic"
            strategies = ["split:sni"]
            ports = [0, 443]
        "#;
        assert!(matches!(
            parse_profile_toml(zero_port),
            Err(CoreError::InvalidProfile(_))
        ));
    }

    #[test]
    fn rejects_unknown_keys_and_unsupported_versions() {
        assert!(matches!(
            parse_profile_toml("version = 2\nname = \"a\"\n"),
            Err(CoreError::UnsupportedConfigVersion {
                found: 2,
                expected: 1
            })
        ));
        assert!(matches!(
            parse_profile_toml("version = 1\nextra = 1\n"),
            Err(CoreError::InvalidProfile(_))
        ));
    }

    #[test]
    fn enforces_profile_size_boundary_nesting_int_bounds_and_safe_errors() {
        let base = SAMPLE_PROFILE.trim();
        let comment_prefix = "\n# ";
        let exact_max = format!(
            "{base}{comment_prefix}{}",
            "x".repeat(MAX_PROFILE_BYTES - base.len() - comment_prefix.len())
        );
        assert_eq!(exact_max.len(), MAX_PROFILE_BYTES);
        assert!(parse_profile_toml(&exact_max).is_ok());

        let oversized = format!("{exact_max}y");
        assert_eq!(oversized.len(), MAX_PROFILE_BYTES + 1);
        assert!(matches!(
            parse_profile_toml(&oversized),
            Err(CoreError::InvalidProfile(_))
        ));

        for malformed in [
            "version = 1\nname = \"discord\n",
            "version = 1\nports = [443\n",
            "version = 1\0",
            "version = 1\nname = \"discord\"\nname = \"discord\"\nexec = \"/usr/bin/discord\"\nkind = \"chromium\"\nstrategies = [\"tlsrec:sni\"]\nports = [443]\n",
        ] {
            assert!(matches!(
                parse_profile_toml(malformed),
                Err(CoreError::InvalidProfile(_))
            ));
        }

        let deep_nest = format!("version = 1\nargs = {}{}", "[".repeat(256), "]".repeat(256));
        assert!(matches!(
            parse_profile_toml(&deep_nest),
            Err(CoreError::InvalidProfile(_))
        ));

        for bad_int in [
            "version = -1\n",
            "version = 9223372036854775807\n",
            "version = 1\nname = \"a\"\nexec = \"/usr/bin/a\"\nkind = \"generic\"\nstrategies = [\"split:1\"]\nports = [-1]\n",
            "version = 1\nname = \"a\"\nexec = \"/usr/bin/a\"\nkind = \"generic\"\nstrategies = [\"split:1\"]\nports = [65536]\n",
            "version = 1\nname = \"a\"\nexec = \"/usr/bin/a\"\nkind = \"generic\"\nstrategies = [\"split:1\"]\nports = [9223372036854775807]\n",
        ] {
            assert!(parse_profile_toml(bad_int).is_err());
        }

        let control_key = "version = 1\n\"bad\u{001b}[31mKEY\" = \"SECRET_PAYLOAD\"\n";
        if let Err(err) = parse_profile_toml(control_key) {
            let msg = err.to_string();
            assert!(!msg.chars().any(char::is_control));
            assert!(!msg.contains("SECRET_PAYLOAD"));
        }

        // Verify optional `proxy_env` defaults to false, parses true, and rejects non-bool values.
        assert!(parse_profile_toml(SAMPLE_PROFILE).is_ok_and(|p| !p.proxy_env()));
        assert!(
            parse_profile_toml(&format!("{SAMPLE_PROFILE}\nproxy_env = true\n"))
                .is_ok_and(|p| p.proxy_env())
        );
        assert!(matches!(
            parse_profile_toml(&format!("{SAMPLE_PROFILE}\nproxy_env = \"yes\"\n")),
            Err(CoreError::InvalidProfile(_))
        ));
    }

    #[test]
    fn covers_missing_required_fields_and_limit_errors() {
        assert!(ValidatedProfile::from_toml_str(SAMPLE_PROFILE).is_ok());

        let missing_cases = [
            "name = \"a\"\nexec = \"/usr/bin/true\"\nkind = \"generic\"\nstrategies = [\"split:2\"]\nports = [443]\n",
            "version = 1\nexec = \"/usr/bin/true\"\nkind = \"generic\"\nstrategies = [\"split:2\"]\nports = [443]\n",
            "version = 1\nname = \"a\"\nkind = \"generic\"\nstrategies = [\"split:2\"]\nports = [443]\n",
            "version = 1\nname = \"a\"\nexec = \"/usr/bin/true\"\nstrategies = [\"split:2\"]\nports = [443]\n",
            "version = 1\nname = \"a\"\nexec = \"/usr/bin/true\"\nkind = \"generic\"\nports = [443]\n",
            "version = 1\nname = \"a\"\nexec = \"/usr/bin/true\"\nkind = \"generic\"\nstrategies = [\"split:2\"]\n",
        ];
        for doc in missing_cases {
            assert!(matches!(
                parse_profile_toml(doc),
                Err(CoreError::InvalidProfile(_))
            ));
        }

        // Empty strategies / empty ports / port 0 / bad args count
        assert!(parse_profile_toml("version = 1\nname = \"a\"\nexec = \"/usr/bin/true\"\nkind = \"generic\"\nstrategies = []\nports = [443]\n").is_err());
        assert!(parse_profile_toml("version = 1\nname = \"a\"\nexec = \"/usr/bin/true\"\nkind = \"generic\"\nstrategies = [\"split:2\"]\nports = []\n").is_err());
        assert!(parse_profile_toml("version = 1\nname = \"a\"\nexec = \"/usr/bin/true\"\nkind = \"generic\"\nstrategies = [\"split:2\"]\nports = [0]\n").is_err());
        assert!(parse_profile_toml("version = 1\nname = \"a\"\nexec = \"/usr/bin/true\"\nkind = \"generic\"\nstrategies = [\"split:2\"]\nports = [443]\nargs = [\"ok\\n\"]\n").is_err());

        // AppKind, SplitPosition, and StrategySpec error branches
        assert!(AppKind::parse("unknown").is_err());
        assert!(SplitPosition::parse("sni+abc").is_err());
        assert!(SplitPosition::parse("sni+0").is_err());
        assert!(SplitPosition::parse("sni+20000").is_err());
        assert!(SplitPosition::parse("abc").is_err());
        assert!(SplitPosition::parse("0").is_err());
        assert!(SplitPosition::parse("20000").is_err());
        assert!(StrategySpec::parse("fake:1").is_err());

        // args and domains exceeding max item count
        let too_many_args = vec!["-a".to_owned(); MAX_PROFILE_ARGS + 1];
        assert!(matches!(
            ValidatedProfile::validate_raw(RawProfile {
                version: Some(1),
                name: Some("a".to_owned()),
                exec: Some("/usr/bin/true".to_owned()),
                args: Some(too_many_args),
                kind: Some("generic".to_owned()),
                domains: None,
                strategies: Some(vec!["split:2".to_owned()]),
                ports: Some(vec![443]),
                lockfile: None,
                proxy_env: None,
            }),
            Err(CoreError::InvalidProfile(_))
        ));
        let too_many_domains = vec!["example.com".to_owned(); MAX_PROFILE_DOMAINS + 1];
        assert!(matches!(
            ValidatedProfile::validate_raw(RawProfile {
                version: Some(1),
                name: Some("a".to_owned()),
                exec: Some("/usr/bin/true".to_owned()),
                args: None,
                kind: Some("generic".to_owned()),
                domains: Some(too_many_domains),
                strategies: Some(vec!["split:2".to_owned()]),
                ports: Some(vec![443]),
                lockfile: None,
                proxy_env: None,
            }),
            Err(CoreError::InvalidProfile(_))
        ));
    }
}
