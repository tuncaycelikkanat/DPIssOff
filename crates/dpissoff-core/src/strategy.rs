//! Pure, zero-I/O strategy policy interface and safe pass-through defaults
//! (`docs/REPOSITORY_STRUCTURE.md`, `ADR-V2-007`).
//!
//! Evaluates whether an initial connection payload falls within a validated profile's
//! domain, port, peek-buffer, and protocol constraints. This foundation module performs
//! **no** socket I/O, packet segmentation, or traffic manipulation: unimplemented
//! write execution paths remain explicitly deferred while defaulting safely to
//! pass-through (`fail-open`).

use crate::domain::DomainMatcher;
use crate::http::parse_http_request;
use crate::profile::{SplitPosition, StrategySpec, ValidatedProfile};
use crate::protocol::ParseStatus;
use crate::resource::PEEK_BUFFER_BYTES;
use crate::tls::{TLS_CONTENT_TYPE_HANDSHAKE, TLS_RECORD_HEADER_LEN, parse_client_hello};

/// Bounded per-connection context inspected before forwarding initial payload bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StrategyContext<'a> {
    /// Extracted SNI / HTTP `Host` / SOCKS5 domain hostname, if available.
    pub destination_host: Option<&'a str>,
    /// Target TCP port (`1..=65535`).
    pub destination_port: u16,
    /// Length in bytes of the initially peeked client payload.
    pub initial_payload_len: usize,
    /// Whether the peeked payload parsed cleanly as a TLS `ClientHello`.
    pub is_tls_client_hello: bool,
    /// Whether Encrypted Client Hello (`ECH`, `0xfe0d`) was detected.
    pub has_ech: bool,
}

/// Deterministic explanation for forwarding initial bytes unmodified (`fail-open`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PassThroughReason {
    /// Destination host was missing or did not match any configured domain pattern.
    DomainNotTargeted,
    /// Destination port is `0` or outside the profile's target port allowlist.
    PortNotTargeted,
    /// Initial payload peek was empty (`0` bytes).
    EmptyPayload,
    /// Initial payload length exceeds [`PEEK_BUFFER_BYTES`] (`16 KiB`).
    PayloadExceedsPeekBuffer,
    /// TLS Encrypted Client Hello (`ECH`) detected — never split or rewrite (`fail-open`).
    EchDetected,
    /// No strategy rules were configured on the policy.
    NoConfiguredStrategy,
    /// Peeked payload could not use the configured strategy (parser fail-open).
    ParserFailOpen,
}

/// Pure policy evaluation decision for an initial payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrategyOutcome {
    /// Forward initial bytes unmodified (`fail-open` safe default).
    PassThrough {
        /// Deterministic classification of why pass-through was chosen.
        reason: PassThroughReason,
    },
    /// Profile matched a candidate [`StrategySpec`], deferred to the runtime executor.
    DeferredStrategy {
        /// Matched validated strategy specification.
        spec: StrategySpec,
    },
}

/// Pure, zero-I/O initial payload write plan produced by [`StrategyPolicy::plan_initial_payload`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WritePlan {
    /// Forward initial payload bytes unmodified (`fail-open`).
    PassThrough {
        /// Deterministic classification of why pass-through was chosen.
        reason: PassThroughReason,
    },
    /// Write ordered byte chunks sequentially (`TCP_NODELAY=1` + flush between chunks).
    Segmented {
        /// Matched strategy specification used to build the chunks.
        spec: StrategySpec,
        /// Ordered non-empty byte chunks to write sequentially to upstream.
        chunks: Vec<Vec<u8>>,
    },
}

/// Validated, zero-I/O strategy policy derived from a [`ValidatedProfile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrategyPolicy {
    domains: DomainMatcher,
    target_ports: Vec<u16>,
    strategies: Vec<StrategySpec>,
}

impl StrategyPolicy {
    /// Builds a strategy policy directly from validated profile rules.
    #[must_use]
    pub fn from_profile(profile: &ValidatedProfile) -> Self {
        Self {
            domains: DomainMatcher::from_profile(profile),
            target_ports: profile.ports().to_vec(),
            strategies: profile.strategies().to_vec(),
        }
    }

    /// Constructs a strategy policy from pre-validated components (primarily for tests).
    #[must_use]
    pub fn new(
        domains: DomainMatcher,
        mut target_ports: Vec<u16>,
        strategies: Vec<StrategySpec>,
    ) -> Self {
        target_ports.retain(|&port| port != 0);
        target_ports.sort_unstable();
        target_ports.dedup();
        Self {
            domains,
            target_ports,
            strategies,
        }
    }

    /// Conservative fail-open pass-through outcome used whenever parsing or
    /// execution cannot safely proceed.
    #[must_use]
    pub const fn safe_default_outcome() -> StrategyOutcome {
        StrategyOutcome::PassThrough {
            reason: PassThroughReason::ParserFailOpen,
        }
    }

    /// Targeted TCP ports covered by this policy.
    #[must_use]
    pub fn target_ports(&self) -> &[u16] {
        &self.target_ports
    }

    /// Configured strategy specifications in profile priority order.
    #[must_use]
    pub fn strategies(&self) -> &[StrategySpec] {
        &self.strategies
    }

    /// Evaluates `ctx` against profile boundaries with strict fail-open pass-through defaults.
    #[must_use]
    pub fn evaluate(&self, ctx: &StrategyContext<'_>) -> StrategyOutcome {
        if self.strategies.is_empty() {
            return StrategyOutcome::PassThrough {
                reason: PassThroughReason::NoConfiguredStrategy,
            };
        }
        if ctx.initial_payload_len == 0 {
            return StrategyOutcome::PassThrough {
                reason: PassThroughReason::EmptyPayload,
            };
        }
        if ctx.initial_payload_len > PEEK_BUFFER_BYTES {
            return StrategyOutcome::PassThrough {
                reason: PassThroughReason::PayloadExceedsPeekBuffer,
            };
        }
        if !self.is_port_targeted(ctx.destination_port) {
            return StrategyOutcome::PassThrough {
                reason: PassThroughReason::PortNotTargeted,
            };
        }
        let targeted_host = ctx
            .destination_host
            .is_some_and(|host| self.domains.matches(host));
        // Real outer ECH uses an un-targeted public cover SNI (e.g. cloudflare-ech.com) or no
        // matching SNI; Chromium/BoringSSL ECH GREASE (0xFE0D) still exposes the targeted plaintext
        // SNI and must still be segmented to bypass SNI DPI.
        if ctx.has_ech && !targeted_host {
            return StrategyOutcome::PassThrough {
                reason: PassThroughReason::EchDetected,
            };
        }
        if !targeted_host {
            return StrategyOutcome::PassThrough {
                reason: PassThroughReason::DomainNotTargeted,
            };
        }

        let selected = self.strategies.iter().copied().find(|spec| match spec {
            StrategySpec::TlsRecord(_) => ctx.is_tls_client_hello,
            StrategySpec::Split(_) => true,
        });

        match selected {
            Some(spec) => StrategyOutcome::DeferredStrategy { spec },
            None => Self::safe_default_outcome(),
        }
    }

    fn is_port_targeted(&self, port: u16) -> bool {
        port != 0 && self.target_ports.binary_search(&port).is_ok()
    }

    /// Produces a deterministic, zero-I/O write plan for `payload` (`<= 16 KiB`),
    /// defaulting to [`WritePlan::PassThrough`] on ECH, parse errors, or out-of-scope targets.
    #[must_use]
    pub fn plan_initial_payload(
        &self,
        payload: &[u8],
        destination_port: u16,
        fallback_host: Option<&str>,
    ) -> WritePlan {
        self.plan_initial_payload_at(payload, destination_port, fallback_host, 0)
            .0
    }

    /// Produces a deterministic write plan starting from `start_index % strategies.len()` and
    /// returns the selected strategy index when [`WritePlan::Segmented`] is chosen.
    #[must_use]
    pub fn plan_initial_payload_at(
        &self,
        payload: &[u8],
        destination_port: u16,
        fallback_host: Option<&str>,
        start_index: usize,
    ) -> (WritePlan, Option<usize>) {
        if self.strategies.is_empty() {
            return (
                WritePlan::PassThrough {
                    reason: PassThroughReason::NoConfiguredStrategy,
                },
                None,
            );
        }
        if payload.is_empty() {
            return (
                WritePlan::PassThrough {
                    reason: PassThroughReason::EmptyPayload,
                },
                None,
            );
        }
        if payload.len() > PEEK_BUFFER_BYTES {
            return (
                WritePlan::PassThrough {
                    reason: PassThroughReason::PayloadExceedsPeekBuffer,
                },
                None,
            );
        }
        if !self.is_port_targeted(destination_port) {
            return (
                WritePlan::PassThrough {
                    reason: PassThroughReason::PortNotTargeted,
                },
                None,
            );
        }

        let (tls_meta, has_ech, sni_span, parsed_host) = if let Ok(ParseStatus::Complete {
            value: info,
            consumed,
        }) = parse_client_hello(payload)
        {
            let span = info.sni().map(|s| s.span());
            let host = info.sni().map(|s| s.host().to_owned());
            (
                Some((info.record_version(), info.record_payload_len(), consumed)),
                info.has_ech_extension(),
                span,
                host,
            )
        } else {
            let host = match parse_http_request(payload) {
                Ok(ParseStatus::Complete { value: head, .. }) => {
                    head.host().map(|h| h.host().to_owned())
                }
                _ => None,
            };
            (None, false, None, host)
        };

        let destination_host = parsed_host.as_deref().or(fallback_host);
        let ctx = StrategyContext {
            destination_host,
            destination_port,
            initial_payload_len: payload.len(),
            is_tls_client_hello: tls_meta.is_some(),
            has_ech,
        };

        if let StrategyOutcome::PassThrough { reason } = self.evaluate(&ctx) {
            return (WritePlan::PassThrough { reason }, None);
        }

        let len = self.strategies.len();
        let base = start_index % len;
        for shift in 0..len {
            let idx = (base + shift) % len;
            let spec = self.strategies[idx];
            match spec {
                StrategySpec::TlsRecord(pos) => {
                    if let Some((rec_ver, rec_payload_len, tls_consumed)) = tls_meta {
                        if let Some(chunks) = build_tls_record_chunks(
                            payload,
                            rec_ver,
                            rec_payload_len,
                            tls_consumed,
                            sni_span,
                            pos,
                        ) {
                            return (WritePlan::Segmented { spec, chunks }, Some(idx));
                        }
                    }
                }
                StrategySpec::Split(pos) => {
                    if let Some(chunks) = build_split_chunks(payload, sni_span, pos) {
                        return (WritePlan::Segmented { spec, chunks }, Some(idx));
                    }
                }
            }
        }

        (
            WritePlan::PassThrough {
                reason: PassThroughReason::ParserFailOpen,
            },
            None,
        )
    }
}

fn resolve_sni_offset(
    sni_span: Option<crate::protocol::ByteSpan>,
    pos: SplitPosition,
) -> Option<usize> {
    match pos {
        SplitPosition::Sni => {
            let span = sni_span?;
            let mid_delta = (span.len() / 2).max(1);
            span.start().checked_add(mid_delta)
        }
        SplitPosition::SniPlus(n) => {
            let span = sni_span?;
            span.start().checked_add(usize::from(n))
        }
        SplitPosition::Offset(n) => Some(usize::from(n)),
    }
}

fn build_tls_record_chunks(
    payload: &[u8],
    rec_ver: (u8, u8),
    rec_payload_len: usize,
    tls_consumed: usize,
    sni_span: Option<crate::protocol::ByteSpan>,
    pos: SplitPosition,
) -> Option<Vec<Vec<u8>>> {
    if tls_consumed != TLS_RECORD_HEADER_LEN.checked_add(rec_payload_len)?
        || rec_payload_len < 2
        || tls_consumed > payload.len()
    {
        return None;
    }

    let split_in_payload = match pos {
        SplitPosition::Sni | SplitPosition::SniPlus(_) => {
            resolve_sni_offset(sni_span, pos)?.checked_sub(TLS_RECORD_HEADER_LEN)?
        }
        SplitPosition::Offset(n) => usize::from(n),
    };

    if split_in_payload == 0 || split_in_payload >= rec_payload_len {
        return None;
    }

    let rec_payload = payload.get(TLS_RECORD_HEADER_LEN..tls_consumed)?;
    let trailing = payload.get(tls_consumed..)?;
    let len1 = u16::try_from(split_in_payload).ok()?;
    let len2 = u16::try_from(rec_payload_len.checked_sub(split_in_payload)?).ok()?;

    let mut chunk1 = Vec::with_capacity(TLS_RECORD_HEADER_LEN + split_in_payload);
    chunk1.extend_from_slice(&[TLS_CONTENT_TYPE_HANDSHAKE, rec_ver.0, rec_ver.1]);
    chunk1.extend_from_slice(&len1.to_be_bytes());
    chunk1.extend_from_slice(rec_payload.get(..split_in_payload)?);

    let mut chunk2 = Vec::with_capacity(
        TLS_RECORD_HEADER_LEN + (rec_payload_len - split_in_payload) + trailing.len(),
    );
    chunk2.extend_from_slice(&[TLS_CONTENT_TYPE_HANDSHAKE, rec_ver.0, rec_ver.1]);
    chunk2.extend_from_slice(&len2.to_be_bytes());
    chunk2.extend_from_slice(rec_payload.get(split_in_payload..)?);
    chunk2.extend_from_slice(trailing);

    Some(vec![chunk1, chunk2])
}

fn build_split_chunks(
    payload: &[u8],
    sni_span: Option<crate::protocol::ByteSpan>,
    pos: SplitPosition,
) -> Option<Vec<Vec<u8>>> {
    let split = resolve_sni_offset(sni_span, pos)?;
    if split == 0 || split >= payload.len() {
        return None;
    }
    let first = payload.get(..split)?.to_vec();
    let second = payload.get(split..)?.to_vec();
    Some(vec![first, second])
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use super::*;
    use crate::profile::{SplitPosition, parse_profile_toml};

    fn sample_profile() -> Result<ValidatedProfile, Box<dyn Error>> {
        let toml = r#"
version = 1
name = "sample-browser"
exec = "/usr/bin/chromium"
kind = "chromium"
domains = ["example.com", "*.cdn.example.net"]
strategies = ["tlsrec:sni", "split:2"]
ports = [443, 80]
"#;
        Ok(parse_profile_toml(toml)?)
    }

    #[test]
    fn safe_default_and_empty_strategies_pass_through() {
        assert_eq!(
            StrategyPolicy::safe_default_outcome(),
            StrategyOutcome::PassThrough {
                reason: PassThroughReason::ParserFailOpen,
            }
        );

        let empty_policy = StrategyPolicy::new(DomainMatcher::default(), vec![443], Vec::new());
        let ctx = StrategyContext {
            destination_host: Some("example.com"),
            destination_port: 443,
            initial_payload_len: 128,
            is_tls_client_hello: true,
            has_ech: false,
        };
        assert_eq!(
            empty_policy.evaluate(&ctx),
            StrategyOutcome::PassThrough {
                reason: PassThroughReason::NoConfiguredStrategy,
            }
        );
    }

    #[test]
    fn evaluates_domain_port_payload_and_ech_pass_through_boundaries() -> Result<(), Box<dyn Error>>
    {
        let profile = sample_profile()?;
        let policy = StrategyPolicy::from_profile(&profile);

        assert_eq!(
            policy.evaluate(&StrategyContext {
                destination_host: Some("example.com"),
                destination_port: 443,
                initial_payload_len: 0,
                is_tls_client_hello: true,
                has_ech: false,
            }),
            StrategyOutcome::PassThrough {
                reason: PassThroughReason::EmptyPayload,
            }
        );

        assert_eq!(
            policy.evaluate(&StrategyContext {
                destination_host: Some("example.com"),
                destination_port: 443,
                initial_payload_len: PEEK_BUFFER_BYTES + 1,
                is_tls_client_hello: true,
                has_ech: false,
            }),
            StrategyOutcome::PassThrough {
                reason: PassThroughReason::PayloadExceedsPeekBuffer,
            }
        );

        assert_eq!(
            policy.evaluate(&StrategyContext {
                destination_host: Some("cloudflare-ech.com"),
                destination_port: 443,
                initial_payload_len: PEEK_BUFFER_BYTES,
                is_tls_client_hello: true,
                has_ech: true,
            }),
            StrategyOutcome::PassThrough {
                reason: PassThroughReason::EchDetected,
            }
        );
        assert_eq!(
            policy.evaluate(&StrategyContext {
                destination_host: Some("example.com"),
                destination_port: 443,
                initial_payload_len: PEEK_BUFFER_BYTES,
                is_tls_client_hello: true,
                has_ech: true,
            }),
            StrategyOutcome::DeferredStrategy {
                spec: StrategySpec::TlsRecord(SplitPosition::Sni),
            }
        );

        assert_eq!(
            policy.evaluate(&StrategyContext {
                destination_host: Some("example.com"),
                destination_port: 8443,
                initial_payload_len: 128,
                is_tls_client_hello: true,
                has_ech: false,
            }),
            StrategyOutcome::PassThrough {
                reason: PassThroughReason::PortNotTargeted,
            }
        );

        assert_eq!(
            policy.evaluate(&StrategyContext {
                destination_host: None,
                destination_port: 443,
                initial_payload_len: 128,
                is_tls_client_hello: true,
                has_ech: false,
            }),
            StrategyOutcome::PassThrough {
                reason: PassThroughReason::DomainNotTargeted,
            }
        );

        assert_eq!(
            policy.evaluate(&StrategyContext {
                destination_host: Some("other.org"),
                destination_port: 443,
                initial_payload_len: 128,
                is_tls_client_hello: true,
                has_ech: false,
            }),
            StrategyOutcome::PassThrough {
                reason: PassThroughReason::DomainNotTargeted,
            }
        );

        Ok(())
    }

    #[test]
    fn matches_validated_profile_strategies_and_non_tls_fallback() -> Result<(), Box<dyn Error>> {
        let profile = sample_profile()?;
        let policy = StrategyPolicy::from_profile(&profile);

        // TLS ClientHello matches primary `tlsrec:sni` strategy without rewriting bytes.
        assert_eq!(
            policy.evaluate(&StrategyContext {
                destination_host: Some("Edge.CDN.Example.Net"),
                destination_port: 443,
                initial_payload_len: 256,
                is_tls_client_hello: true,
                has_ech: false,
            }),
            StrategyOutcome::DeferredStrategy {
                spec: StrategySpec::TlsRecord(SplitPosition::Sni),
            }
        );

        // Non-TLS payload skips `tlsrec` and selects `split:2`.
        assert_eq!(
            policy.evaluate(&StrategyContext {
                destination_host: Some("example.com"),
                destination_port: 80,
                initial_payload_len: 64,
                is_tls_client_hello: false,
                has_ech: false,
            }),
            StrategyOutcome::DeferredStrategy {
                spec: StrategySpec::Split(SplitPosition::Offset(2)),
            }
        );

        // Policy with only `tlsrec:sni` passes through fail-open when payload is not TLS.
        let tls_only = StrategyPolicy::new(
            DomainMatcher::from_profile(&profile),
            vec![443],
            vec![StrategySpec::TlsRecord(SplitPosition::Sni)],
        );
        assert_eq!(
            tls_only.evaluate(&StrategyContext {
                destination_host: Some("example.com"),
                destination_port: 443,
                initial_payload_len: 64,
                is_tls_client_hello: false,
                has_ech: false,
            }),
            StrategyOutcome::PassThrough {
                reason: PassThroughReason::ParserFailOpen,
            }
        );

        Ok(())
    }

    fn build_synthetic_client_hello(sni: Option<&str>, include_ech: bool) -> Vec<u8> {
        let mut extensions = Vec::new();
        if let Some(host) = sni {
            let name_bytes = host.as_bytes();
            let list_len = (3 + name_bytes.len()) as u16;
            let ext_len = 2 + list_len;
            extensions.extend_from_slice(&0x0000_u16.to_be_bytes());
            extensions.extend_from_slice(&ext_len.to_be_bytes());
            extensions.extend_from_slice(&list_len.to_be_bytes());
            extensions.push(0x00); // host_name
            extensions.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
            extensions.extend_from_slice(name_bytes);
        }
        if include_ech {
            extensions.extend_from_slice(&0xFE0D_u16.to_be_bytes());
            extensions.extend_from_slice(&4_u16.to_be_bytes());
            extensions.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        }

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // client_version TLS 1.2
        body.extend_from_slice(&[0xAA; 32]); // random
        body.push(0x00); // session_id_len
        body.extend_from_slice(&2_u16.to_be_bytes()); // cipher_suites_len
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.push(0x01); // compression_methods_len
        body.push(0x00); // null compression
        if !extensions.is_empty() {
            body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
            body.extend_from_slice(&extensions);
        }

        let hs_len = body.len();
        let mut record_payload = Vec::with_capacity(4 + hs_len);
        record_payload.push(0x01); // ClientHello
        record_payload.push(((hs_len >> 16) & 0xFF) as u8);
        record_payload.push(((hs_len >> 8) & 0xFF) as u8);
        record_payload.push((hs_len & 0xFF) as u8);
        record_payload.extend_from_slice(&body);

        let mut record = Vec::with_capacity(TLS_RECORD_HEADER_LEN + record_payload.len());
        record.push(TLS_CONTENT_TYPE_HANDSHAKE);
        record.extend_from_slice(&[0x03, 0x01]); // record_version TLS 1.0
        record.extend_from_slice(&(record_payload.len() as u16).to_be_bytes());
        record.extend_from_slice(&record_payload);
        record
    }

    #[test]
    fn write_plan_tlsrec_splits_sni_sni_plus_offset_and_preserves_trailing()
    -> Result<(), Box<dyn Error>> {
        let profile = sample_profile()?;
        let policy = StrategyPolicy::from_profile(&profile);
        let ch = build_synthetic_client_hello(Some("example.com"), false);

        let plan = policy.plan_initial_payload(&ch, 443, None);
        let WritePlan::Segmented { spec, chunks } = plan else {
            return Err("expected Segmented plan for tlsrec:sni".into());
        };
        assert_eq!(spec, StrategySpec::TlsRecord(SplitPosition::Sni));
        assert_eq!(chunks.len(), 2);
        assert_eq!(&chunks[0][..3], &[0x16, 0x03, 0x01]);
        assert_eq!(&chunks[1][..3], &[0x16, 0x03, 0x01]);
        assert!(
            !chunks[0]
                .windows(b"example.com".len())
                .any(|w| w == b"example.com")
        );
        assert!(
            !chunks[1]
                .windows(b"example.com".len())
                .any(|w| w == b"example.com")
        );

        let len1 = usize::from(u16::from_be_bytes([chunks[0][3], chunks[0][4]]));
        let len2 = usize::from(u16::from_be_bytes([chunks[1][3], chunks[1][4]]));
        assert_eq!(chunks[0].len(), TLS_RECORD_HEADER_LEN + len1);
        assert_eq!(chunks[1].len(), TLS_RECORD_HEADER_LEN + len2);

        let mut reassembled = Vec::new();
        reassembled.extend_from_slice(&chunks[0][TLS_RECORD_HEADER_LEN..]);
        reassembled.extend_from_slice(&chunks[1][TLS_RECORD_HEADER_LEN..]);
        assert_eq!(reassembled, &ch[TLS_RECORD_HEADER_LEN..]);

        // Test tlsrec:sni+2 and tlsrec:4 with trailing bytes preserved
        let mut ch_trailing = ch.clone();
        ch_trailing.extend_from_slice(b"TRAIL_APP");
        let parsed = match parse_client_hello(&ch_trailing)? {
            ParseStatus::Complete { value, .. } => value,
            ParseStatus::Incomplete { .. } => return Err("expected complete CH".into()),
        };
        let sni_start = parsed.sni().ok_or("missing SNI")?.span().start();

        let p_plus = StrategyPolicy::new(
            DomainMatcher::from_profile(&profile),
            vec![443],
            vec![StrategySpec::TlsRecord(SplitPosition::SniPlus(2))],
        );
        let WritePlan::Segmented { chunks: c_plus, .. } =
            p_plus.plan_initial_payload(&ch_trailing, 443, None)
        else {
            return Err("expected Segmented for tlsrec:sni+2".into());
        };
        let expected_split_plus = sni_start + 2 - TLS_RECORD_HEADER_LEN;
        assert_eq!(
            usize::from(u16::from_be_bytes([c_plus[0][3], c_plus[0][4]])),
            expected_split_plus
        );
        assert!(c_plus[1].ends_with(b"TRAIL_APP"));
        let len2_plus = usize::from(u16::from_be_bytes([c_plus[1][3], c_plus[1][4]]));
        let mut re_plus = Vec::new();
        re_plus.extend_from_slice(&c_plus[0][TLS_RECORD_HEADER_LEN..]);
        re_plus.extend_from_slice(
            &c_plus[1][TLS_RECORD_HEADER_LEN..TLS_RECORD_HEADER_LEN + len2_plus],
        );
        assert_eq!(re_plus, &ch[TLS_RECORD_HEADER_LEN..]);

        let p_off = StrategyPolicy::new(
            DomainMatcher::from_profile(&profile),
            vec![443],
            vec![StrategySpec::TlsRecord(SplitPosition::Offset(4))],
        );
        let WritePlan::Segmented { chunks: c_off, .. } =
            p_off.plan_initial_payload(&ch_trailing, 443, None)
        else {
            return Err("expected Segmented for tlsrec:4".into());
        };
        assert_eq!(
            usize::from(u16::from_be_bytes([c_off[0][3], c_off[0][4]])),
            4
        );
        assert!(c_off[1].ends_with(b"TRAIL_APP"));

        Ok(())
    }

    #[test]
    fn write_plan_split_and_fail_open_boundaries() -> Result<(), Box<dyn Error>> {
        let profile = sample_profile()?;
        let policy = StrategyPolicy::from_profile(&profile);

        // HTTP payload falls back from tlsrec:sni to split:2
        let http = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let WritePlan::Segmented { spec, chunks } = policy.plan_initial_payload(http, 80, None)
        else {
            return Err("expected Segmented split:2 fallback for HTTP".into());
        };
        assert_eq!(spec, StrategySpec::Split(SplitPosition::Offset(2)));
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0], &http[..2]);
        assert_eq!(chunks[1], &http[2..]);

        // TLS without SNI using fallback_host falls back from tlsrec:sni to split:2
        let ch_no_sni = build_synthetic_client_hello(None, false);
        let WritePlan::Segmented {
            spec: spec_nosni,
            chunks: c_nosni,
        } = policy.plan_initial_payload(&ch_no_sni, 443, Some("example.com"))
        else {
            return Err("expected split:2 fallback when TLS has no SNI".into());
        };
        assert_eq!(spec_nosni, StrategySpec::Split(SplitPosition::Offset(2)));
        assert_eq!(
            [c_nosni[0].as_slice(), c_nosni[1].as_slice()].concat(),
            ch_no_sni
        );

        // split:sni and split:sni+2 on TLS with SNI
        let ch_sni = build_synthetic_client_hello(Some("example.com"), false);
        for pos in [SplitPosition::Sni, SplitPosition::SniPlus(2)] {
            let p = StrategyPolicy::new(
                DomainMatcher::from_profile(&profile),
                vec![443],
                vec![StrategySpec::Split(pos)],
            );
            let WritePlan::Segmented { chunks: sc, .. } =
                p.plan_initial_payload(&ch_sni, 443, None)
            else {
                return Err("expected Segmented for split:sni*".into());
            };
            assert_eq!([sc[0].as_slice(), sc[1].as_slice()].concat(), ch_sni);
            assert!(
                !sc[0]
                    .windows(b"example.com".len())
                    .any(|w| w == b"example.com")
            );
            assert!(
                !sc[1]
                    .windows(b"example.com".len())
                    .any(|w| w == b"example.com")
            );
        }

        // Real ECH (cover SNI) -> PassThrough(EchDetected); ECH GREASE on targeted SNI -> Segmented.
        let ch_ech_cover = build_synthetic_client_hello(Some("cloudflare-ech.com"), true);
        assert_eq!(
            policy.plan_initial_payload(&ch_ech_cover, 443, None),
            WritePlan::PassThrough {
                reason: PassThroughReason::EchDetected,
            }
        );
        let ch_ech_grease = build_synthetic_client_hello(Some("example.com"), true);
        assert!(matches!(
            policy.plan_initial_payload(&ch_ech_grease, 443, None),
            WritePlan::Segmented {
                spec: StrategySpec::TlsRecord(SplitPosition::Sni),
                ..
            }
        ));

        // Untargeted domain / port -> PassThrough
        assert_eq!(
            policy.plan_initial_payload(&ch_sni, 8443, None),
            WritePlan::PassThrough {
                reason: PassThroughReason::PortNotTargeted,
            }
        );
        let ch_other = build_synthetic_client_hello(Some("other.org"), false);
        assert_eq!(
            policy.plan_initial_payload(&ch_other, 443, None),
            WritePlan::PassThrough {
                reason: PassThroughReason::DomainNotTargeted,
            }
        );

        // Malformed TLS + tlsrec-only -> PassThrough(ParserFailOpen)
        let tls_only = StrategyPolicy::new(
            DomainMatcher::from_profile(&profile),
            vec![443],
            vec![StrategySpec::TlsRecord(SplitPosition::Sni)],
        );
        assert_eq!(
            tls_only.plan_initial_payload(b"\x16\x03\x01\x00\x05hello", 443, Some("example.com")),
            WritePlan::PassThrough {
                reason: PassThroughReason::ParserFailOpen,
            }
        );

        // Out-of-bounds split offset -> PassThrough(ParserFailOpen)
        let split_oob = StrategyPolicy::new(
            DomainMatcher::from_profile(&profile),
            vec![80],
            vec![StrategySpec::Split(SplitPosition::Offset(9999))],
        );
        assert_eq!(
            split_oob.plan_initial_payload(http, 80, None),
            WritePlan::PassThrough {
                reason: PassThroughReason::ParserFailOpen,
            }
        );

        // `plan_initial_payload_at` rotates cleanly across configured strategies.
        let ch = build_synthetic_client_hello(Some("example.com"), false);
        let rotating = StrategyPolicy::new(
            DomainMatcher::from_profile(&profile),
            vec![443],
            vec![
                StrategySpec::TlsRecord(SplitPosition::Sni),
                StrategySpec::Split(SplitPosition::Sni),
            ],
        );
        let (p0, idx0) = rotating.plan_initial_payload_at(&ch, 443, Some("example.com"), 0);
        assert_eq!(idx0, Some(0));
        assert!(matches!(
            p0,
            WritePlan::Segmented {
                spec: StrategySpec::TlsRecord(SplitPosition::Sni),
                ..
            }
        ));
        let (p1, idx1) = rotating.plan_initial_payload_at(&ch, 443, Some("example.com"), 1);
        assert_eq!(idx1, Some(1));
        assert!(matches!(
            p1,
            WritePlan::Segmented {
                spec: StrategySpec::Split(SplitPosition::Sni),
                ..
            }
        ));
        let (p2, idx2) = rotating.plan_initial_payload_at(&ch, 443, Some("example.com"), 2);
        assert_eq!(idx2, Some(0));
        assert_eq!(p2, p0);

        // Pass-through boundaries on `plan_initial_payload_at`
        let empty_policy =
            StrategyPolicy::new(DomainMatcher::from_profile(&profile), vec![443], vec![]);
        assert_eq!(
            empty_policy.plan_initial_payload_at(&ch, 443, Some("example.com"), 0),
            (
                WritePlan::PassThrough {
                    reason: PassThroughReason::NoConfiguredStrategy
                },
                None
            )
        );
        assert_eq!(
            rotating.plan_initial_payload_at(&[], 443, Some("example.com"), 0),
            (
                WritePlan::PassThrough {
                    reason: PassThroughReason::EmptyPayload
                },
                None
            )
        );
        let oversized = vec![0x16_u8; PEEK_BUFFER_BYTES + 1];
        assert_eq!(
            rotating.plan_initial_payload_at(&oversized, 443, Some("example.com"), 0),
            (
                WritePlan::PassThrough {
                    reason: PassThroughReason::PayloadExceedsPeekBuffer
                },
                None
            )
        );
        assert_eq!(
            rotating.plan_initial_payload_at(&ch, 8443, Some("example.com"), 0),
            (
                WritePlan::PassThrough {
                    reason: PassThroughReason::PortNotTargeted
                },
                None
            )
        );

        Ok(())
    }
}
