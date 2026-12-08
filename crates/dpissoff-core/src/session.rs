//! Session identity and persisted session metadata schema
//! (`REQ-V2-F04`, `REQ-V2-I02`, `REQ-V2-S02`, `docs/MVP_SPECIFICATION.md` §3.3).

use std::fmt;
use std::net::{SocketAddrV4, SocketAddrV6};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::config::CONFIG_SCHEMA_VERSION;
use crate::error::{CoreError, CoreResult};
use crate::profile::ProfileName;

/// Canonical length of a hexadecimal session identifier.
pub const SESSION_ID_LEN: usize = 8;
/// Maximum accepted JSON session metadata size (`16 KiB`).
pub const MAX_SESSION_METADATA_BYTES: usize = 16 * 1024;

/// Strictly formatted 8-character lowercase hexadecimal session identifier (`^[0-9a-f]{8}$`).
///
/// **Security note:** `SessionId` is an operational correlation and systemd scope
/// label only. It is **not** an authentication secret, capability token, ownership
/// proof, or proxy credential (`docs/THREAT_MODEL.md`). Cross-user proxy access control
/// relies on `NETLINK_SOCK_DIAG` peer-UID verification (`REQ-V2-S02`) and runtime
/// `0700`/`0600` filesystem ownership (`REQ-V2-I02`), not knowledge of a session ID.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SessionId(String);

impl SessionId {
    /// Parses and validates an 8-character lowercase hexadecimal session ID.
    pub fn parse(raw: &str) -> CoreResult<Self> {
        let bytes = raw.as_bytes();
        if bytes.len() != SESSION_ID_LEN {
            return Err(CoreError::InvalidSessionId(format!(
                "session id must be exactly {SESSION_ID_LEN} lowercase hex characters"
            )));
        }
        if !bytes.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(CoreError::InvalidSessionId(
                "session id must contain only lowercase hex digits [0-9a-f]".to_owned(),
            ));
        }
        Ok(Self(raw.to_owned()))
    }

    /// Deterministically formats 4 entropy bytes into an 8-character lowercase hex ID.
    /// Callers must pass OS-sourced CSPRNG bytes (for example `/dev/urandom`).
    #[must_use]
    pub fn from_entropy_bytes(bytes: [u8; 4]) -> Self {
        Self(format!(
            "{:02x}{:02x}{:02x}{:02x}",
            bytes[0], bytes[1], bytes[2], bytes[3]
        ))
    }

    /// Returns the validated 8-character lowercase hex string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Formats the canonical systemd transient scope unit name for this session:
    /// `dpissoff-<profile>-<session-id>.scope`.
    #[must_use]
    pub fn scope_unit(&self, profile: &ProfileName) -> String {
        format!("dpissoff-{profile}-{}.scope", self.0)
    }

    /// Formats the canonical session metadata filename `<session-id>.json`.
    #[must_use]
    pub fn metadata_filename(&self) -> String {
        format!("{}.json", self.0)
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for SessionId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SessionId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Raw unvalidated session metadata input prior to invariant verification.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawSessionMetadata {
    /// Metadata schema version (`1`).
    pub version: u32,
    /// Unique 8-hex session correlation label.
    pub session_id: SessionId,
    /// Profile name associated with this session.
    pub profile_name: String,
    /// PID of the `dpissoff` session owner process.
    pub dpissoff_pid: u32,
    /// `/proc/<pid>/stat` field 22 start time in clock ticks for `dpissoff_pid`.
    pub dpissoff_start_time_ticks: u64,
    /// Systemd transient scope unit (`dpissoff-<profile>-<session-id>.scope`).
    pub scope_unit: String,
    /// PID of the launched target application.
    pub app_pid: u32,
    /// `/proc/<pid>/stat` field 22 start time in clock ticks for `app_pid`.
    pub app_start_time_ticks: u64,
    /// Ephemeral IPv4 loopback SOCKS5 socket address, if bound.
    pub listen_v4: Option<SocketAddrV4>,
    /// Ephemeral IPv6 loopback SOCKS5 socket address, if bound.
    pub listen_v6: Option<SocketAddrV6>,
    /// UNIX epoch timestamp in seconds when the session started.
    pub started_at_unix: u64,
}

/// Validated, immutable session metadata persisted to
/// `$XDG_RUNTIME_DIR/dpissoff/sessions/<session-id>.json`.
///
/// Every [`SessionMetadata`] instance is valid by construction via [`Self::try_new`]
/// or JSON deserialization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawSessionMetadata")]
pub struct SessionMetadata {
    version: u32,
    session_id: SessionId,
    profile_name: String,
    dpissoff_pid: u32,
    dpissoff_start_time_ticks: u64,
    scope_unit: String,
    app_pid: u32,
    app_start_time_ticks: u64,
    listen_v4: Option<SocketAddrV4>,
    listen_v6: Option<SocketAddrV6>,
    started_at_unix: u64,
}

impl TryFrom<RawSessionMetadata> for SessionMetadata {
    type Error = CoreError;

    fn try_from(raw: RawSessionMetadata) -> CoreResult<Self> {
        Self::try_new(raw)
    }
}

impl SessionMetadata {
    /// Validates all schema, identity, PID, scope, and loopback listener invariants
    /// and constructs an immutable [`SessionMetadata`].
    pub fn try_new(raw: RawSessionMetadata) -> CoreResult<Self> {
        if raw.version != CONFIG_SCHEMA_VERSION {
            return Err(CoreError::UnsupportedConfigVersion {
                found: u64::from(raw.version),
                expected: CONFIG_SCHEMA_VERSION,
            });
        }

        let profile = ProfileName::parse(&raw.profile_name).map_err(|_| {
            CoreError::InvalidMetadata("profile_name failed strict profile identifier rules".into())
        })?;

        if raw.dpissoff_pid == 0 || raw.app_pid == 0 {
            return Err(CoreError::InvalidMetadata(
                "dpissoff_pid and app_pid must be positive non-zero PIDs".to_owned(),
            ));
        }
        if raw.dpissoff_start_time_ticks == 0 || raw.app_start_time_ticks == 0 {
            return Err(CoreError::InvalidMetadata(
                "process start_time_ticks must be non-zero for PID-reuse verification".to_owned(),
            ));
        }

        let expected_scope = raw.session_id.scope_unit(&profile);
        if raw.scope_unit != expected_scope {
            return Err(CoreError::InvalidMetadata(format!(
                "scope_unit does not match expected canonical name '{expected_scope}'"
            )));
        }

        if raw.listen_v4.is_none() && raw.listen_v6.is_none() {
            return Err(CoreError::InvalidMetadata(
                "session must expose at least one loopback listener (listen_v4 or listen_v6)"
                    .to_owned(),
            ));
        }
        if let Some(addr) = raw.listen_v4 {
            if !addr.ip().is_loopback() || addr.port() == 0 {
                return Err(CoreError::InvalidMetadata(
                    "listen_v4 must be a loopback address with a non-zero ephemeral port"
                        .to_owned(),
                ));
            }
        }
        if let Some(addr) = raw.listen_v6 {
            if !addr.ip().is_loopback() || addr.port() == 0 {
                return Err(CoreError::InvalidMetadata(
                    "listen_v6 must be ::1 with a non-zero ephemeral port".to_owned(),
                ));
            }
        }

        Ok(Self {
            version: raw.version,
            session_id: raw.session_id,
            profile_name: raw.profile_name,
            dpissoff_pid: raw.dpissoff_pid,
            dpissoff_start_time_ticks: raw.dpissoff_start_time_ticks,
            scope_unit: raw.scope_unit,
            app_pid: raw.app_pid,
            app_start_time_ticks: raw.app_start_time_ticks,
            listen_v4: raw.listen_v4,
            listen_v6: raw.listen_v6,
            started_at_unix: raw.started_at_unix,
        })
    }

    /// Validated metadata schema version (`1`).
    #[must_use]
    pub const fn version(&self) -> u32 {
        self.version
    }

    /// Validated 8-character lowercase hex session ID.
    #[must_use]
    pub const fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    /// Validated profile identifier string.
    #[must_use]
    pub fn profile_name(&self) -> &str {
        &self.profile_name
    }

    /// PID of the `dpissoff` session owner process.
    #[must_use]
    pub const fn dpissoff_pid(&self) -> u32 {
        self.dpissoff_pid
    }

    /// `/proc/<pid>/stat` field 22 start time in clock ticks for `dpissoff_pid`.
    #[must_use]
    pub const fn dpissoff_start_time_ticks(&self) -> u64 {
        self.dpissoff_start_time_ticks
    }

    /// Canonical systemd transient scope unit (`dpissoff-<profile>-<session-id>.scope`).
    #[must_use]
    pub fn scope_unit(&self) -> &str {
        &self.scope_unit
    }

    /// PID of the launched target application.
    #[must_use]
    pub const fn app_pid(&self) -> u32 {
        self.app_pid
    }

    /// `/proc/<pid>/stat` field 22 start time in clock ticks for `app_pid`.
    #[must_use]
    pub const fn app_start_time_ticks(&self) -> u64 {
        self.app_start_time_ticks
    }

    /// Ephemeral IPv4 loopback SOCKS5 listener socket, if bound.
    #[must_use]
    pub const fn listen_v4(&self) -> Option<SocketAddrV4> {
        self.listen_v4
    }

    /// Ephemeral IPv6 loopback SOCKS5 listener socket, if bound.
    #[must_use]
    pub const fn listen_v6(&self) -> Option<SocketAddrV6> {
        self.listen_v6
    }

    /// UNIX epoch timestamp in seconds when the session started.
    #[must_use]
    pub const fn started_at_unix(&self) -> u64 {
        self.started_at_unix
    }

    /// Returns a [`RawSessionMetadata`] snapshot for constructing an updated record
    /// subject to re-validation through [`Self::try_new`].
    #[must_use]
    pub fn to_raw(&self) -> RawSessionMetadata {
        RawSessionMetadata {
            version: self.version,
            session_id: self.session_id.clone(),
            profile_name: self.profile_name.clone(),
            dpissoff_pid: self.dpissoff_pid,
            dpissoff_start_time_ticks: self.dpissoff_start_time_ticks,
            scope_unit: self.scope_unit.clone(),
            app_pid: self.app_pid,
            app_start_time_ticks: self.app_start_time_ticks,
            listen_v4: self.listen_v4,
            listen_v6: self.listen_v6,
            started_at_unix: self.started_at_unix,
        }
    }

    /// Validates and serializes this metadata record into canonical pretty JSON.
    pub fn to_json_pretty(&self) -> CoreResult<String> {
        serde_json::to_string_pretty(self).map_err(|_| {
            CoreError::InvalidMetadata("failed to serialize session metadata".to_owned())
        })
    }

    /// Deserializes JSON text up to [`MAX_SESSION_METADATA_BYTES`] and enforces all invariants.
    pub fn from_json_str(input: &str) -> CoreResult<Self> {
        if input.len() > MAX_SESSION_METADATA_BYTES {
            return Err(CoreError::InvalidMetadata(format!(
                "session metadata exceeds maximum size of {MAX_SESSION_METADATA_BYTES} bytes"
            )));
        }
        if input.as_bytes().contains(&0) {
            return Err(CoreError::InvalidMetadata(
                "session metadata must not contain NUL bytes".to_owned(),
            ));
        }
        let raw: RawSessionMetadata = serde_json::from_str(input).map_err(|_| {
            CoreError::InvalidMetadata("malformed JSON or unknown field in session metadata".into())
        })?;
        Self::try_new(raw)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    fn sample_raw_metadata() -> CoreResult<RawSessionMetadata> {
        let profile = ProfileName::parse("discord")?;
        let session_id = SessionId::parse("a1b2c3d4")?;
        Ok(RawSessionMetadata {
            version: 1,
            scope_unit: session_id.scope_unit(&profile),
            session_id,
            profile_name: profile.as_str().to_owned(),
            dpissoff_pid: 1001,
            dpissoff_start_time_ticks: 42_000,
            app_pid: 1002,
            app_start_time_ticks: 42_050,
            listen_v4: Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 45123)),
            listen_v6: Some(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 45124, 0, 0)),
            started_at_unix: 1_760_000_000,
        })
    }

    #[test]
    fn session_id_validation_and_formatting() -> CoreResult<()> {
        let id = SessionId::from_entropy_bytes([0x0a, 0x1b, 0x2c, 0xff]);
        assert_eq!(id.as_str(), "0a1b2cff");
        let profile = ProfileName::parse("firefox-dev")?;
        assert_eq!(
            id.scope_unit(&profile),
            "dpissoff-firefox-dev-0a1b2cff.scope"
        );
        assert_eq!(id.metadata_filename(), "0a1b2cff.json");

        for bad in [
            "",
            "1234567",
            "123456789",
            "A1B2C3D4",
            "0a1b2cfg",
            "../a1b2c",
            "a1b2c3d\0",
        ] {
            assert!(SessionId::parse(bad).is_err(), "expected err for {bad}");
        }
        Ok(())
    }

    #[test]
    fn session_id_entropy_mapping_collision_smoke_test() {
        let mut seen = BTreeSet::new();
        for i in 0_u32..4_096 {
            let mixed = i.wrapping_mul(0x9E37_79B9) ^ (i << 13);
            let id = SessionId::from_entropy_bytes(mixed.to_be_bytes());
            assert!(seen.insert(id));
        }
        assert_eq!(seen.len(), 4_096);
    }

    #[test]
    fn session_metadata_round_trip_and_invariant_checks() -> CoreResult<()> {
        let raw = sample_raw_metadata()?;
        let meta = SessionMetadata::try_new(raw.clone())?;
        assert_eq!(meta.version(), 1);
        assert_eq!(meta.session_id().as_str(), "a1b2c3d4");
        assert_eq!(meta.profile_name(), "discord");
        assert_eq!(meta.scope_unit(), "dpissoff-discord-a1b2c3d4.scope");

        let json = meta.to_json_pretty()?;
        let decoded = SessionMetadata::from_json_str(&json)?;
        assert_eq!(meta, decoded);

        let mut bad_scope = raw.clone();
        bad_scope.scope_unit = "evil.scope".to_owned();
        assert!(matches!(
            SessionMetadata::try_new(bad_scope),
            Err(CoreError::InvalidMetadata(_))
        ));

        let mut non_loopback = raw.clone();
        non_loopback.listen_v4 = Some(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 1080));
        assert!(matches!(
            SessionMetadata::try_new(non_loopback),
            Err(CoreError::InvalidMetadata(_))
        ));

        let mut zero_port = raw.clone();
        zero_port.listen_v6 = Some(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0));
        assert!(matches!(
            SessionMetadata::try_new(zero_port),
            Err(CoreError::InvalidMetadata(_))
        ));

        let mut no_listeners = raw;
        no_listeners.listen_v4 = None;
        no_listeners.listen_v6 = None;
        assert!(matches!(
            SessionMetadata::try_new(no_listeners),
            Err(CoreError::InvalidMetadata(_))
        ));

        let unknown_field = json.replace(
            "\"started_at_unix\"",
            "\"extra_field\": 1, \"started_at_unix\"",
        );
        assert!(matches!(
            SessionMetadata::from_json_str(&unknown_field),
            Err(CoreError::InvalidMetadata(_))
        ));
        Ok(())
    }

    #[test]
    fn enforces_session_json_boundaries_nesting_duplicates_and_safe_errors() -> CoreResult<()> {
        let base_json = SessionMetadata::try_new(sample_raw_metadata()?)?.to_json_pretty()?;
        let padding_len = MAX_SESSION_METADATA_BYTES - base_json.len();
        let exact_max = format!("{}{}", " ".repeat(padding_len), base_json);
        assert_eq!(exact_max.len(), MAX_SESSION_METADATA_BYTES);
        assert!(SessionMetadata::from_json_str(&exact_max).is_ok());

        let oversized = format!(" {exact_max}");
        assert_eq!(oversized.len(), MAX_SESSION_METADATA_BYTES + 1);
        assert!(matches!(
            SessionMetadata::from_json_str(&oversized),
            Err(CoreError::InvalidMetadata(_))
        ));

        for malformed in [
            "",
            "{",
            "[]",
            "{\"version\":1}\0",
            &format!("{base_json} trailing"),
            "{\"version\":1,\"version\":1}",
            "{\"version\":18446744073709551615}",
            "{\"version\":-1}",
        ] {
            let err = SessionMetadata::from_json_str(malformed).err();
            assert!(err.is_some(), "expected error for {malformed}");
            if let Some(e) = err {
                assert!(!e.to_string().chars().any(char::is_control));
            }
        }

        // Deeply nested JSON object must be rejected cleanly by serde_json recursion limit.
        let deep_json = format!(
            "{{\"version\":1,\"nested\":{}{}}}",
            "{\"a\":".repeat(256),
            "1".to_owned() + &"}".repeat(256)
        );
        assert!(matches!(
            SessionMetadata::from_json_str(&deep_json),
            Err(CoreError::InvalidMetadata(_))
        ));

        // Control characters & sensitive tokens inside invalid JSON must never leak to Display.
        let leaky = "{\"version\":1,\"bad\u{001b}[31m\":\"TOP_SECRET_VALUE\"}";
        if let Err(err) = SessionMetadata::from_json_str(leaky) {
            let msg = err.to_string();
            assert!(!msg.chars().any(char::is_control));
            assert!(!msg.contains("TOP_SECRET_VALUE"));
        }
        Ok(())
    }

    #[test]
    fn rejects_serde_json_advisory_regression_payloads() {
        // RUSTSEC-2026-0649: "$serde_json::private::RawValue" injection must fail closed
        // under strongly typed RawSessionMetadata with #[serde(deny_unknown_fields)].
        let raw_value_injection = r#"{"$serde_json::private::RawValue":"1,\"role\":\"admin\""}"#;
        assert!(matches!(
            SessionMetadata::from_json_str(raw_value_injection),
            Err(CoreError::InvalidMetadata(_))
        ));

        // RUSTSEC-2026-0650: Deeply nested "$serde_json::private::RawValue" payloads must
        // be rejected cleanly without stack overflow or panic.
        let mut nested = "1".to_owned();
        for _ in 0..8 {
            let inner = format!("{}{nested}{}", "[".repeat(40), "]".repeat(40))
                .replace('\\', "\\u005c")
                .replace('"', "\\u0022");
            nested = format!(r#"{{"$serde_json::private::RawValue":"{inner}"}}"#);
        }
        assert!(matches!(
            SessionMetadata::from_json_str(&nested),
            Err(CoreError::InvalidMetadata(_))
        ));

        // RUSTSEC-2026-0659: Non-ASCII object keys must be rejected cleanly with valid UTF-8
        // and no control characters in Display.
        let non_ascii_key = "{\"éx\":1}";
        let err = SessionMetadata::from_json_str(non_ascii_key).err();
        assert!(matches!(err, Some(CoreError::InvalidMetadata(_))));
        if let Some(e) = err {
            let msg = e.to_string();
            assert!(std::str::from_utf8(msg.as_bytes()).is_ok());
            assert!(!msg.chars().any(char::is_control));
        }
    }
}
