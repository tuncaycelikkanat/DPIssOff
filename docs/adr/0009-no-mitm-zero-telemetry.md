# ADR-V2-009: No-MITM, Zero Telemetry, and CLI-First Principle

## Context
Because DPI circumvention tools touch local network traffic, user privacy and trust are foundational requirements of the project. Building a GUI early would also dilute single-developer maintenance bandwidth.

## Decision
1. **TLS MITM Prohibited (`REQ-V2-S04`):** DPIssOff never generates a local CA certificate, never installs certificates into system/browser trust stores, never decrypts TLS traffic, and never alters client-generated cryptographic parameters or ECH keys. Only `ClientHello`/HTTP request framing is adjusted.
2. **Zero Telemetry and No External Servers (`REQ-V2-S04`):** No usage metrics, crash reports, domain lists, or traffic metadata are ever sent to external servers; there are no default outbound network connections (no auto-update checks, no default DoH).
3. **Privacy-Focused Logging (`REQ-V2-S07`):** Default `INFO` logs omit domains and IP addresses; passwords, tokens, cookies, and payloads are never logged even at `TRACE`; `--redact` is supported.
4. **CLI-First (`ADR-0009` Preserved):** `v0.1` MVP provides a CLI only (`dpissoff`); the `--json` output contract is preserved, and GUI work is deferred to Phase 7 (post-`v1.0`).

## Alternatives
- **Local MITM TLS Proxy:** Enables full HTTP/2 content inspection, but is unacceptable on privacy, certificate-security, and compatibility grounds.
- **Early Desktop GUI:** Fragments single-developer focus before the core engine and security tests mature.

## Consequences
- **Positive:** Maximum user privacy; zero need to ship TLS libraries (`rustls`/`openssl`) in MVP binaries.
- **Negative:** ECH injection or encrypted HTTP/2 header manipulation is not possible; end users use the CLI in `v0.1`.

## Security implications
Provides the strongest privacy guarantee: user credentials and message payloads remain unreadable (`REQ-V2-S04`, `REQ-V2-S07`).

## Validation requirements
- `TEST-V2-S08` (absence of sensitive data/payloads in logs) and `TEST-V2-S09` (`cargo-deny` ban on TLS/telemetry crates).

## Status
**ACCEPTED** — Immutable core principle independent of experimental verification (`ADR-V2-009`; enforced in CI via `TEST-V2-S08` and `TEST-V2-S09`).

## Limitations & Scope
Only TLS `ClientHello`/HTTP header framing is modified; ECH key exchange and encrypted HTTP/2 content intervention are out of scope. The initial interface is CLI-only; GUI is deferred to Phase 7.

## Supersedes
Keeps archived V1 `ADR-0011` (`0011-no-mitm-no-telemetry.md`) and `ADR-0009` (`0009-gui-deferred.md`).
