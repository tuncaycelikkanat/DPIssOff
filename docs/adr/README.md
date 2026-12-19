# DPIssOff Architecture V2 — Architecture Decision Records (`adr/`)

This directory contains the Architecture V2 decision records (`ADR-V2-001`..`009`) and the final disposition of the initial design ADRs (`ADR-0001`..`ADR-0011`, archived outside the active repository).

> [!NOTE]
> Following Phase 1B real Arch host verification (`13 PASS`, `4 PARTIAL`, `0 FAIL`) and `OQ-08` (`MIT OR Apache-2.0`) license approval, all V2 ADRs (`ADR-V2-001`..`009`) are finalized. Supported statuses: `ACCEPTED`, `ACCEPTED WITH LIMITATIONS`, `PROPOSED`, `DEFERRED`, `SUPERSEDED`.

---

## 1. Evaluation of Legacy Design ADRs (`ADR-0001`..`ADR-0011`)

| Legacy ADR | Title | V2 Disposition | Concise Rationale and V2 Mapping |
| :--- | :--- | :---: | :--- |
| `ADR-0001` | Rust as the Programming Language | **REVISE** | Rust and `#![forbid(unsafe_code)]` are retained; the `libnftables` C FFI rationale is removed and `tokio` `max_blocking_threads(16)` is added → `ADR-V2-001`. |
| `ADR-0002` | Application Capture Mechanism | **SUPERSEDE** | Shared-port A1+A2 is replaced in MVP by a daemonless per-session ephemeral SOCKS5 listener; isolation boundaries are rewritten → `ADR-V2-002`, `ADR-V2-006`. |
| `ADR-0003` | Privileged Helper and `nft` Access | **DEFER** | Helper and `nftables` are removed from `v0.1` MVP; `flags owner` (`COMPAT-001`) and `libnftables` (`ARCH-002`) will be redesigned in Phase 7 → `ADR-V2-002`. |
| `ADR-0004` | Launcher-Only Startup and Scope | **REVISE** | Launcher-first is retained; `--slice=app.slice`, wrapper/symlink `canonicalize()` single-instance detection, `pidfd`+`cgroup.events`, and a `zbus`-free design are added → `ADR-V2-003`. |
| `ADR-0005` | Stream-Level Desync Priority | **REVISE** | `mss` (`TCP_MAXSEG`) is downgraded from `MUST` to `COULD`; server-speaks-first `select!`, `half_close=30s`, and wire `tcpdump` verification are added → `ADR-V2-004`. |
| `ADR-0006` | IPC Protocol and Framing | **DEFER** | Because MVP is daemonless, `control.sock`/`helper.sock` and `dpissoff-ipc` are deferred to Phase 7 → `ADR-V2-002`. |
| `ADR-0007` | Default Fail-Open Behavior | **REVISE** | Separates parser/timeout fail-open from natural fail-closed on session crash; removes the daemon-restart misconception → `ADR-V2-007`. |
| `ADR-0008` | DNS Resolution Strategy | **KEEP** | MVP system `getaddrinfo` remote DNS and leaving system DNS untouched are retained (incorporated into `ADR-V2-004`; Beta DoH deferred to Phase 7). |
| `ADR-0009` | Deferral of GUI | **KEEP** | CLI-first and deferring GUI past `v1.0` are retained (`--json` contract preserved) → `ADR-V2-009` / Roadmap Phase 7. |
| `ADR-0010` | Open-Source License Selection | **SUPERSEDE** | Corrects the false premise that `libnftables` might be `GPLv2+` (`GPL-2.0-only`); because MVP does not depend on netlink, `OQ-08` is simplified → `ADR-V2-008`. |
| `ADR-0011` | No MITM and Zero Telemetry | **KEEP** | Retained unchanged as an immutable core principle → `ADR-V2-009`. |

*Note:* Within the V1 ADRs, a direct `REJECT` disposition applies only at the sub-decision level to the `libnftables` C FFI premise in `ADR-0003` and the fixed shared port in `ADR-0002`; their overall frameworks are recorded under `DEFER` or `SUPERSEDE`.

---

## 2. V2 Architecture Decision Records (`ADR-V2-001`..`ADR-V2-009`)

| ID | Title | Status | Link |
| :--- | :--- | :---: | :--- |
| `ADR-V2-001` | Programming Language and Async Runtime | **`ACCEPTED`** | [0001-programming-language-and-runtime.md](./0001-programming-language-and-runtime.md) |
| `ADR-V2-002` | Daemonless, Rootless, Session-Based MVP Architecture | **`ACCEPTED`** | [0002-daemonless-rootless-mvp-architecture.md](./0002-daemonless-rootless-mvp-architecture.md) |
| `ADR-V2-003` | Application Lifecycle and Secure Launcher | **`ACCEPTED WITH LIMITATIONS`** | [0003-application-lifecycle-and-launcher.md](./0003-application-lifecycle-and-launcher.md) |
| `ADR-V2-004` | Session Model, Stream Desync, and DNS Strategy | **`ACCEPTED WITH LIMITATIONS`** | [0004-session-model-and-stream-desync.md](./0004-session-model-and-stream-desync.md) |
| `ADR-V2-005` | Local Proxy Security Model (`sock_diag` + SSRF) | **`ACCEPTED WITH LIMITATIONS`** | [0005-local-proxy-security-model.md](./0005-local-proxy-security-model.md) |
| `ADR-V2-006` | Application Isolation Guarantees and Boundaries | **`ACCEPTED WITH LIMITATIONS`** | [0006-application-isolation-guarantees.md](./0006-application-isolation-guarantees.md) |
| `ADR-V2-007` | Failure and Crash Semantics (`Fail-Open` vs `Fail-Closed`) | **`ACCEPTED`** | [0007-failure-semantics.md](./0007-failure-semantics.md) |
| `ADR-V2-008` | Dependency and Open-Source Licensing Strategy (`MIT OR Apache-2.0`) | **`ACCEPTED`** | [0008-dependency-and-licensing-strategy.md](./0008-dependency-and-licensing-strategy.md) |
| `ADR-V2-009` | No-MITM, Zero Telemetry, and CLI-First Principle | **`ACCEPTED`** | [0009-no-mitm-zero-telemetry.md](./0009-no-mitm-zero-telemetry.md) |
| `ADR-V2-010` | Desktop GUI Architecture (`DPIssOff Desktop` — GTK4 + `libadwaita`) | **`ACCEPTED`** | [0010-desktop-gui-architecture.md](./0010-desktop-gui-architecture.md) |
