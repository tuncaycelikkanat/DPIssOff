# DPIssOff — Traceability Matrix (`TRACEABILITY_MATRIX`)

This document verifies end-to-end traceability across all `REQ-V2-*` requirements in Architecture V2, V1 audit findings (`ARCH-001`..`DOC-001`), V2 ADRs (`ADR-V2-001`..`009`), roadmap tasks (`T-V2-*`), and PoC/test targets.

---

## 1. Main Traceability Matrix

| Requirement | Audit Finding | ADR | Task / Milestone | PoC / Test | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `REQ-V2-F01` (Profile selection & schema) | `ARCH-001`, `DOC-001` | `ADR-V2-002` | `M2` (`T-V2-3.4`, `4.2`), `M6` (`4.5`) | `TEST-V2-U04`, `TEST-V2-F03`, `TEST-V2-I06` | `SPECIFIED IN V2` |
| `REQ-V2-F02` (Rootless launcher & flag) | `ISO-001`, `COMPAT-002` | `ADR-V2-003` | `T-V2-1.1`, `M5` (`T-V2-4.1`), `M7` | `POC-01`, `POC-02`, `TEST-V2-I05`, `TEST-V2-S05` | `PARTIALLY VERIFIED IN POC (Discord M7)` |
| `REQ-V2-F03` (Ephemeral SOCKS5 `:0`) | `ARCH-001`, `ARCH-003` | `ADR-V2-002` | `T-V2-1.2`, `M3` (`T-V2-3.3`, `3.5`) | `POC-04`, `TEST-V2-U03`, `TEST-V2-F04`, `TEST-V2-I01` | `VERIFIED IN POC` |
| `REQ-V2-F04` (Multiple independent sessions) | `ARCH-001`, `ARCH-003` | `ADR-V2-002` | `T-V2-1.2`, `M3` (`T-V2-3.5`), `M5` (`4.2`) | `POC-04`, `TEST-V2-I06`, `TEST-V2-E02` | `VERIFIED IN POC` |
| `REQ-V2-F05` (IPv4 & IPv6 equivalence) | `ARCH-001`, `SEC-001` | `ADR-V2-002`, `ADR-V2-005` | `T-V2-1.3`, `M3` (`T-V2-3.5`) | `POC-08`, `TEST-V2-I01`, `TEST-V2-E04` | `VERIFIED IN POC` |
| `REQ-V2-F06` (`dpissoff-core` safe parser) | `PROTO-001`, `TEST-001` | `ADR-V2-001`, `ADR-V2-004` | `T-V2-1.4`, `M3` (`T-V2-3.2..3.4`) | `POC-16`, `TEST-V2-U01..U03`, `TEST-V2-F01..F04` | `VERIFIED IN POC` |
| `REQ-V2-F07` (Desync, server-first, fail-open) | `PROTO-001`, `REL-001`, `COMPAT-002` | `ADR-V2-004`, `ADR-V2-007` | `T-V2-1.4`, `M3` (`3.3`), `M4` (`3.6`, `3.7`) | `POC-10`, `POC-11`, `POC-16`, `POC-17`, `TEST-V2-I02..I03`, `TEST-V2-E01` | `VERIFIED IN POC (Synthetic/Lab)` |
| `REQ-V2-F08` (Remote system DNS) | `ISO-001` | `ADR-V2-004` | `T-V2-1.1`, `M3` (`T-V2-3.5`), `M7` | `POC-09`, `POC-12`, `TEST-V2-I01` | `PARTIALLY VERIFIED IN POC (Electron M7)` |
| `REQ-V2-F09` (`app.slice`, `pidfd`, single-instance) | `ISO-001` | `ADR-V2-003` | `T-V2-1.1..1.2`, `M5` (`T-V2-4.1..4.2`), `M7` | `POC-01`, `POC-03`, `TEST-V2-I05`, `TEST-V2-E03` | `PARTIALLY VERIFIED IN POC (POC-03 PASS; Discord M7)` |
| `REQ-V2-F10` (Graceful stop & crash pruning) | `REL-001` | `ADR-V2-003`, `ADR-V2-007` | `T-V2-1.2`, `M5` (`4.2`), `M6` (`4.3`), `M7` (`5.2`) | `POC-14`, `POC-15`, `TEST-V2-R01..R05`, `TEST-V2-E05` | `VERIFIED IN POC` |
| `REQ-V2-F11` (CLI, exit codes, doctor, validation) | `DOC-001` | `ADR-V2-002`, `ADR-V2-009` | `M2` (`T-V2-3.4`), `M6` (`T-V2-4.3`) | `TEST-V2-U04`, `TEST-V2-I04`, `TEST-V2-I07` | `SPECIFIED IN V2` |
| `REQ-V2-S01` (`euid == 0` rejection, zero cap/sys mut) | `TEST-001`, `SEC-003` | `ADR-V2-002` | `M6` (`4.3`), `M7` (`5.1`), `M8` (`6.1`) | `TEST-V2-S01` | `SPECIFIED IN V2` |
| `REQ-V2-S02` (Loopback + `sock_diag` UID fail-closed) | `SEC-001`, `TEST-001` | `ADR-V2-005` | `T-V2-1.3`, `M3` (`3.5`), `M7` (`5.1`, `5.4`) | `POC-07`, `TEST-V2-S02`, `TEST-V2-S02-VM`, `TEST-V2-S04` | `MANDATORY ALPHA GATE (POC-07 VM)` |
| `REQ-V2-S03` (SSRF, port allowlist & DNS rebinding) | `SEC-001`, `TEST-001` | `ADR-V2-005` | `T-V2-1.3`, `M3` (`3.3`, `3.5`), `M7` (`5.1`) | `POC-06`, `TEST-V2-U03`, `TEST-V2-S03` | `VERIFIED IN POC` |
| `REQ-V2-S04` (No MITM, zero telemetry) | — | `ADR-V2-009` | `M1` (`T-V2-3.1`), `M6` (`T-V2-4.4`) | `TEST-V2-S08`, `TEST-V2-S09` | `ACCEPTED` |
| `REQ-V2-S05` (No shell, `--` boundary, perms warn) | `ISO-001` | `ADR-V2-003` | `M2` (`3.4`), `M5` (`4.1`), `M6` (`4.3`) | `TEST-V2-U04`, `TEST-V2-I07`, `TEST-V2-S05`, `TEST-V2-S06` | `VERIFIED IN POC (argv/no-shell)` |
| `REQ-V2-S06` (Quotas, `RLIMIT_NOFILE`, `16 KiB` drop, `16` threads) | `PERF-001`, `PROTO-001` | `ADR-V2-001` | `T-V2-1.4`, `M3` (`3.5`), `M4` (`3.6`), `M7` (`5.5`) | `POC-12`, `POC-13`, `TEST-V2-I08`, `TEST-V2-S07`, `TEST-V2-P01..P05` | `VERIFIED IN POC (Proto; Prod M7)` |
| `REQ-V2-S07` (Privacy-preserving log & `--redact`) | `DOC-001` | `ADR-V2-009` | `M6` (`T-V2-4.4`), `M8` (`T-V2-6.2`) | `TEST-V2-S08`, `TEST-V2-I07` | `SPECIFIED IN V2` |
| `REQ-V2-S08` (`Cargo.lock`, `cargo-deny`, license) | `ARCH-002` | `ADR-V2-008` | `T-V2-0.3`, `M1` (`T-V2-3.1`), `M8` | `TEST-V2-S09` | `ACCEPTED (MIT OR Apache-2.0)` |
| `REQ-V2-I01` (Unselected applications untouched) | `ISO-001`, `SEC-001` | `ADR-V2-006` | `T-V2-1.4`, `M4` (`3.7`), `M7` (`5.3`) | `POC-05`, `TEST-V2-E01`, `TEST-V2-E02` | `VERIFIED IN POC (Revised E01)` |
| `REQ-V2-I02` (Cross-user isolated) | `SEC-001`, `TEST-001` | `ADR-V2-005`, `ADR-V2-006` | `T-V2-1.3`, `M7` (`T-V2-5.4`) | `POC-07`, `TEST-V2-S02`, `TEST-V2-S02-VM` | `MANDATORY ALPHA GATE (POC-07 VM)` |
| `REQ-V2-I03` (PID reuse safety & post-stop normalization) | `ISO-001`, `REL-001`, `TEST-001` | `ADR-V2-003`, `ADR-V2-007` | `T-V2-1.2`, `M5` (`4.2`), `M7` (`5.2`) | `POC-03`, `POC-14`, `POC-15`, `TEST-V2-E05`, `TEST-V2-E06`, `TEST-V2-R01..R05` | `VERIFIED IN POC` |
| `DEFERRED` (Helper/`nft`/`flags owner`/A2) | `COMPAT-001`, `SEC-002`, `ARCH-002` | `ADR-V2-002` | `T-V2-7.1`..`T-V2-7.4` | Phase 7 VM suite | `DEFERRED TO PHASE 7` |
| `DEFERRED` (Daemon/IPC/GUI/UDP A3/Global) | `ARCH-003`, `COMPAT-002`, `REL-001`, `SEC-003` | `ADR-V2-002`, `ADR-V2-009` | `T-V2-7.3`, `T-V2-7.5` | Phase 7 evaluation | `DEFERRED TO PHASE 7` |

---

## 2. Completeness and Integrity Audit

- **Orphaned `MUST` requirements:** **0** (all `22` requirements across `REQ-V2-F01..F11`, `REQ-V2-S01..S08`, `REQ-V2-I01..I03` are linked to both a `T-V2-*` task and a `TEST-V2-*` test).
- **Unaddressed critical/high findings:** **0** (all `14` findings across `ARCH-001`..`DOC-001` are mapped either to a V2 resolution or Phase 7 deferral).
- **Unverified critical ADRs:** **0** (`ADR-V2-001`, `002`, `007`, `008`, `009` `ACCEPTED`; `ADR-V2-003..006` `ACCEPTED WITH LIMITATIONS`).
- **Tasks intentionally removed from V1:** V1 `T3.1` (`dpissoff-ipc`/`control.sock`), `T3.3` `sessions.json`, `T3.6` `dpissoffd.service` user unit, and early `T4.*` helper skeletons were removed due to unnecessary complexity (`ARCH-003`).
