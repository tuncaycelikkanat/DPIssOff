//! Pure, zero-I/O strategy policy interface and safe pass-through defaults
//! (`docs/REPOSITORY_STRUCTURE.md`, `ADR-V2-007`).
//!
//! Evaluates whether an initial connection payload falls within a validated profile's
//! domain, port, peek-buffer, and protocol constraints. This foundation module performs
//! **no** socket I/O, packet segmentation, or traffic manipulation: unimplemented
//! write execution paths remain explicitly deferred while defaulting safely to
//! pass-through (`fail-open`).

use crate::domain::DomainMatcher;
use crate::profile::{StrategySpec, ValidatedProfile};
use crate::resource::PEEK_BUFFER_BYTES;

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
        if ctx.has_ech {
            return StrategyOutcome::PassThrough {
                reason: PassThroughReason::EchDetected,
            };
        }
        if !self.is_port_targeted(ctx.destination_port) {
            return StrategyOutcome::PassThrough {
                reason: PassThroughReason::PortNotTargeted,
            };
        }
        let Some(host) = ctx.destination_host else {
            return StrategyOutcome::PassThrough {
                reason: PassThroughReason::DomainNotTargeted,
            };
        };
        if !self.domains.matches(host) {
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
                destination_host: Some("example.com"),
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
}
