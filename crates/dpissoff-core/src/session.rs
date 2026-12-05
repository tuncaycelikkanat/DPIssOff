//! Session identity and persisted session metadata schema (`docs/MVP_SPECIFICATION.md` §3.3).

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
/// label only. It is **not** an authentication secret, capability token, or proxy
/// credential (`docs/THREAT_MODEL.md`).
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

/// Validated metadata persisted to `$XDG_RUNTIME_DIR/dpissoff/sessions/<session-id>.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionMetadata {
    /// Metadata schema version (`1`).
    pub version: u32,
    /// Unique 8-hex session correlation label.
    pub session_id: SessionId,
    /// Validated profile name associated with this session.
    pub profile_name: String,
    /// PID of the `dpissoff` session owner process.
    pub dpissoff_pid: u32,
    /// `/proc/<pid>/stat` field 22 start time in clock ticks for `dpissoff_pid` (PID reuse guard).
    pub dpissoff_start_time_ticks: u64,
    /// Systemd transient scope unit (`dpissoff-<profile>-<session-id>.scope`).
    pub scope_unit: String,
    /// PID of the launched target application.
    pub app_pid: u32,
    /// `/proc/<pid>/stat` field 22 start time in clock ticks for `app_pid` (PID reuse guard).
    pub app_start_time_ticks: u64,
    /// Ephemeral IPv4 loopback SOCKS5 socket address, if bound.
    pub listen_v4: Option<SocketAddrV4>,
    /// Ephemeral IPv6 loopback SOCKS5 socket address, if bound.
    pub listen_v6: Option<SocketAddrV6>,
    /// UNIX epoch timestamp in seconds when the session started.
    pub started_at_unix: u64,
}

impl SessionMetadata {
    /// Validates all schema, identity, PID, scope, and loopback listener invariants.
    pub fn validate(&self) -> CoreResult<()> {
        if self.version != CONFIG_SCHEMA_VERSION {
            return Err(CoreError::UnsupportedConfigVersion {
                found: u64::from(self.version),
                expected: CONFIG_SCHEMA_VERSION,
            });
        }

        let profile = ProfileName::parse(&self.profile_name).map_err(|_| {
            CoreError::InvalidMetadata("profile_name failed strict profile identifier rules".into())
        })?;

        if self.dpissoff_pid == 0 || self.app_pid == 0 {
            return Err(CoreError::InvalidMetadata(
                "dpissoff_pid and app_pid must be positive non-zero PIDs".to_owned(),
            ));
        }
        if self.dpissoff_start_time_ticks == 0 || self.app_start_time_ticks == 0 {
            return Err(CoreError::InvalidMetadata(
                "process start_time_ticks must be non-zero for PID-reuse verification".to_owned(),
            ));
        }

        let expected_scope = self.session_id.scope_unit(&profile);
        if self.scope_unit != expected_scope {
            return Err(CoreError::InvalidMetadata(format!(
                "scope_unit does not match expected canonical name '{expected_scope}'"
            )));
        }

        if self.listen_v4.is_none() && self.listen_v6.is_none() {
            return Err(CoreError::InvalidMetadata(
                "session must expose at least one loopback listener (listen_v4 or listen_v6)"
                    .to_owned(),
            ));
        }
        if let Some(addr) = self.listen_v4 {
            if !addr.ip().is_loopback() || addr.port() == 0 {
                return Err(CoreError::InvalidMetadata(
                    "listen_v4 must be a loopback address with a non-zero ephemeral port"
                        .to_owned(),
                ));
            }
        }
        if let Some(addr) = self.listen_v6 {
            if !addr.ip().is_loopback() || addr.port() == 0 {
                return Err(CoreError::InvalidMetadata(
                    "listen_v6 must be ::1 with a non-zero ephemeral port".to_owned(),
                ));
            }
        }

        Ok(())
    }

    /// Validates and serializes this metadata record into canonical pretty JSON.
    pub fn to_json_pretty(&self) -> CoreResult<String> {
        self.validate()?;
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
        let parsed: Self = serde_json::from_str(input).map_err(|_| {
            CoreError::InvalidMetadata("malformed JSON or unknown field in session metadata".into())
        })?;
        parsed.validate()?;
        Ok(parsed)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    fn sample_metadata() -> CoreResult<SessionMetadata> {
        let profile = ProfileName::parse("discord")?;
        let session_id = SessionId::parse("a1b2c3d4")?;
        Ok(SessionMetadata {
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
        let meta = sample_metadata()?;
        let json = meta.to_json_pretty()?;
        let decoded = SessionMetadata::from_json_str(&json)?;
        assert_eq!(meta, decoded);

        let mut bad_scope = meta.clone();
        bad_scope.scope_unit = "evil.scope".to_owned();
        assert!(matches!(
            bad_scope.validate(),
            Err(CoreError::InvalidMetadata(_))
        ));

        let mut non_loopback = meta.clone();
        non_loopback.listen_v4 = Some(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 1080));
        assert!(matches!(
            non_loopback.validate(),
            Err(CoreError::InvalidMetadata(_))
        ));

        let mut zero_port = meta.clone();
        zero_port.listen_v6 = Some(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0));
        assert!(matches!(
            zero_port.validate(),
            Err(CoreError::InvalidMetadata(_))
        ));

        let mut no_listeners = meta;
        no_listeners.listen_v4 = None;
        no_listeners.listen_v6 = None;
        assert!(matches!(
            no_listeners.validate(),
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
}
