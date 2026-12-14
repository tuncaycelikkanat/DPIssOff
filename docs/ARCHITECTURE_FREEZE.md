# DPIssOff — Architecture Freeze Gates, Decisions, and Final Assessment (`ARCHITECTURE_FREEZE`)

> [!IMPORTANT]
> **Architecture Freeze Status — `GO` (Phase 2 Completed: `OQ-08` `MIT OR Apache-2.0` and `G6` Risk Acceptance Approved; Production Release `NO-GO`).**
>
> Real Arch Linux host PoC verifications (`13 PASS`, `4 PARTIAL`, `0 FAIL`, `0 BLOCKED`, `0 NOT RUN`) are complete ([aggregated_poc_status.json](../research/results/aggregated_poc_status.json)), and the project owner has approved the `OQ-08` (`MIT OR Apache-2.0`: [LICENSE-MIT](../LICENSE-MIT), [LICENSE-APACHE](../LICENSE-APACHE)) license decision and `G6` residual risk acceptance. Phase 3 (Milestone 1 — Rust Workspace Foundation) is ready to proceed while strictly preserving the mandatory Alpha/Release `POC-07` (`TEST-V2-S02-VM`) security gate and Milestone 1–8 quality gates.

---

## 1. Final PoC Evidence Summary and `PARTIAL` PoC Dispositions

### 1.1 Distribution Summary (Real Arch Linux Host)
- **`PASS` (13):** `POC-03`, `POC-04`, `POC-05`, `POC-06`, `POC-08`, `POC-10`, `POC-11`, `POC-12`, `POC-13`, `POC-14`, `POC-15`, `POC-16`, `POC-17`.
- **`PARTIAL` (4):** `POC-01`, `POC-02`, `POC-07`, `POC-09`.
- **`FAIL` / `BLOCKED` / `NOT RUN`:** `0` / `0` / `0` *(Runner: `Failed steps: 0`, `Blocked steps: 0`)*.
- **Scope Honesty Note:** Capturing `4` synthetic loopback packets via `tcpdump` on `userns+netns` (`lo`) under `POC-17` proves only isolated in-lab observability; it is not proof of real physical network behavior, ISP infrastructure, or DPI bypass effectiveness.

### 1.2 Remaining `PARTIAL` PoC Decisions (Disposition Table)

> **Rule:** Deferring an experiment does not mean the corresponding requirement is verified; the 4 PoCs below are never labeled as `PASS`.

| PoC ID | Disposition | Rationale | Risk | Affected Requirement | Target Phase | Mandatory Acceptance Criterion | Release Blocking? |
| :--- | :---: | :--- | :--- | :--- | :---: | :--- | :---: |
| **`POC-01`** | **`DEFER TO APPLICATION INTEGRATION`** | `systemd-run --user --scope --slice=app.slice`, shell-less `argv`, `ALL_PROXY` isolation, and single-instance passed; `/usr/bin/discord` was not installed on the host, so the real wrapper script could not be inspected. | The Arch Discord wrapper script could swallow or alter `--proxy-server` or extra arguments. | `REQ-V2-F02`, `REQ-V2-F09` | **Milestone 7** (`T-V2-4.5` / `5.x`) | Inspecting real `/usr/bin/discord` confirms `--proxy-server` pass-through and `canonicalize`/`lockfile` detection work. | **No** (Freeze/Core); **Yes** (Before Release to advertise Discord profile support) |
| **`POC-02`** | **`DEFER TO APPLICATION INTEGRATION`** | Real `Chromium 158` `--proxy-server=socks5://...` passed on local HTTP; closed-source Discord Node.js/updater and UDP media modules were not tested. | Discord updater or child processes may ignore `--proxy-server` and connect directly. | `REQ-V2-F02`, `REQ-V2-I01` | **Milestone 7** | Observe Chromium vs Node/UDP network stack behavior in an authorized live Discord session and update [DISCORD_COMPATIBILITY.md](./DISCORD_COMPATIBILITY.md). | **No** (Freeze/Core); **Yes** (For `v0.1` Discord documentation accuracy) |
| **`POC-07`** | **`MANDATORY SECURITY GATE BEFORE ALPHA`** | A same-UID process discovered and connected to the port via `/proc/net/tcp` (`0500`). Real `UID 1001 vs UID 1000`, `/proc` fallback, and `hidepid=2` require a multi-user VM. | Fail-closed rejection of another local user or netlink/proc behavior under `hidepid=2` is not proven in a real VM. | `REQ-V2-S02`, `REQ-V2-I02` | **Milestone 7 (`TEST-V2-S02-VM`)** | Prove 100% fail-closed rejection of `UID 1001` connections and verify `hidepid=2` behavior in an isolated VM. | **Yes — ABSOLUTE BLOCKER for Alpha and Release** |
| **`POC-09`** | **`DEFER TO APPLICATION INTEGRATION`** | Mock DNS guardrails and real `Chromium 158` `ATYP 0x03` delegation passed; Electron/Discord client's own async DNS (`UDP/53`) behavior was not tested. | Electron's built-in DNS may leak `UDP/53` (`OQ-12`). | `REQ-V2-F08` | **Milestone 7** | `0` local DNS leaks under `tcpdump udp port 53` in real Electron/Discord testing (add `--host-resolver-rules` if needed). | **No** (Freeze/Core); **Yes** (Before `v0.1` Release) |

---

## 2. Architecture Freeze Gates (`G1`–`G6`)

Supported gate statuses: `SATISFIED` · `SATISFIED WITH ACCEPTED LIMITATIONS` · `PARTIALLY SATISFIED` · `NOT SATISFIED` · `BLOCKED`.

| Gate | Original Requirement | Existing Evidence | Missing Evidence | Accepted Limitations | Required Decisions | Current Status |
| :---: | :--- | :--- | :--- | :--- | :--- | :---: |
| **`G1`** | MVP scope documents (`PROJECT_SPECIFICATION`, `MVP_SPECIFICATION`, `DEVELOPMENT_ROADMAP`, `TRACEABILITY_MATRIX`) must be consistent and contradiction-free. | Phase 2 cross-consistency update; all 22 `MUST` requirements linked to tasks and tests (`0` orphaned requirements). | None. | Explicit out-of-scope status of Discord/UDP and A2 helper/daemon is documented. | None. | **`SATISFIED`** |
| **`G2`** | Security boundaries (`cross-UID vs same-UID`, SSRF, `euid=0`, no-MITM, `unsafe`) must be documented and agreed upon. | [SECURITY.md](./SECURITY.md) (10-point MVP Security Contract) and [THREAT_MODEL.md](./THREAT_MODEL.md) (5-attacker-class matrix). | Multi-user VM execution (`G3` / Alpha gate). | Same-UID process isolation is not guaranteed (`OUT OF SCOPE`); PoC ≠ production audit. | None. | **`SATISFIED`** |
| **`G3`** | `POC-01..17` must be executed and verified (ADR revisions on failure). *(Original "17/17 PASS" expectation recorded with honest dispositions for 4 environment-dependent partial PoCs; criteria were not artificially relaxed.)* | `13 PASS` (`POC-03..06`, `08`, `10..17`), `4 PARTIAL` (`POC-01`, `02`, `07`, `09`), `0 FAIL`, Tokio `1.54.1` Run 1 & Run 2 (`256/256`, `7.17–7.18 MiB`). | Multi-UID VM (`POC-07`), real Discord/Electron (`POC-01`/`02`/`09`), `1024` connections & `veth` `split` full `dpissoff-cli` measurements. | `POC-17` is synthetic `lo` capture only; PoC benchmark ≠ production acceptance threshold. | Confirming `POC-07` as a mandatory pre-Alpha gate (and deferring `01`/`02`/`09` to M7). | **`SATISFIED WITH ACCEPTED LIMITATIONS`** |
| **`G4`** | All `MUST` requirements must be tied to the rootless MVP test gate + `userns` CI runner requirement; `TEST-V2-E01` must be physically consistent. | [TEST_STRATEGY.md](./TEST_STRATEGY.md) (`TEST-V2-E01` revision record and `TEST-V2-S02-VM` Alpha gate separation). | Production test code (Phase 3+ scope). | On restricted sandbox runners, `netns` runs on a separate `unprivileged_userns_clone=1` CI runner. | None. | **`SATISFIED`** |
| **`G5`** | All MVP-impacting open questions must be closed and the `LICENSE` choice approved by the project owner. | `OQ-08` (`MIT OR Apache-2.0`), `OQ-09`, `OQ-11`, `OQ-15`, `OQ-V2-18` `RESOLVED`; `LICENSE-MIT` + `LICENSE-APACHE` added; `Cargo.lock` (`tokio 1.54.1`) transitive license compatibility verified. | `OQ-V2-16` (mandatory pre-Alpha multi-UID VM blocker); `OQ-01/02/12/13/17` (M4/M7). | `OQ-02`/`12`/`13` do not block core implementation. | None (`OQ-08` user decision recorded; `OQ-V2-16` is the M7 Alpha gate). | **`SATISFIED WITH ACCEPTED LIMITATIONS`** |
| **`G6`** | Residual risks (same-UID access, Node/updater escape, UDP out-of-scope, natural fail-closed, PoC ≠ production) must be documented and approved. | [SECURITY.md](./SECURITY.md) §6, [DISCORD_COMPATIBILITY.md](./DISCORD_COMPATIBILITY.md), project owner Phase 2 `G6` risk acceptance (`sign-off`) record. | Mandatory pre-Alpha VM test (`POC-07`) and M7 application checks. | All known MVP limitations accepted by the project owner; missing security tests and Alpha/Release gates were not removed. | None (Approved by project owner). | **`SATISFIED`** |

---

## 3. License Decision (`OQ-08` — `RESOLVED`: `MIT OR Apache-2.0`)

- **Approved License Model:** **`MIT OR Apache-2.0`** *(approved by the user for `OQ-08`; dual-licensed permissive Rust ecosystem standard)*.
- **Repository and Workspace Contract:**
  - Official, unmodified [LICENSE-MIT](../LICENSE-MIT) (`Copyright (c) 2026 Tuncay Çelikkanat`) and [LICENSE-APACHE](../LICENSE-APACHE) texts have been created in the repository root (`ADR-V2-008` → **`ACCEPTED`**).
  - `[workspace.package] license = "MIT OR Apache-2.0"` SPDX expression is defined for the upcoming Cargo workspace.
  - Unless explicitly stated otherwise, all contributions are recorded in [CONTRIBUTING.md](../CONTRIBUTING.md) §4 as submitted under the same **`MIT OR Apache-2.0`** dual license.
- **Dependency & Transitive License Analysis (`research/poc/rust_tokio_bench/Cargo.toml` & `Cargo.lock`):**
  - `tokio 1.54.1` (`MIT`), `bytes 1.12.2` (`MIT`), `libc 0.2.191`, `mio 1.2.5`, `socket2 0.6.5`, `signal-hook-registry 1.4.9`, `errno 0.3.15`, `pin-project-lite 0.2.19`, `proc-macro2 1.0.107`, `quote 1.0.47`, `syn 3.0.10` (`MIT OR Apache-2.0`), `unicode-ident 1.0.27` (`(MIT OR Apache-2.0) AND Unicode-3.0`), and conditional non-target `wasi`/`windows-*` (`MIT`/`Apache-2.0`). Zero `GPL-2.0-only` or copyleft conflicts exist.

---

## 4. Final 3-Tier Readiness Decision

> **Critical Distinction:** All technical prerequisites and the license decision (`OQ-08`) are complete for Core Implementation; Architecture Freeze depended on the final `G6` risk acceptance, whereas Production Release remains subject to separate security and application test gates.

| Assessment Tier | Decision | Rationale and Conditions |
| :--- | :---: | :--- |
| **1. Architecture Freeze Readiness** | **`GO`** | Technical architecture (`13 PASS`, `4 PARTIAL`, `0 FAIL`), `TEST-V2-E01` revision, 10-point security contract, `ADR-V2-001..009`, `OQ-08` (`MIT OR Apache-2.0`), and **`G6` residual risk acceptance** approved by the project owner. |
| **2. Core Implementation Readiness** | **`GO`** | `docs/architecture-freeze` merged into `develop`, and **Milestone 1 (`T-V2-3.1`)** is proceeding on **`feature/workspace-foundation`**. |
| **3. Production Release Readiness** | **`NO-GO`** | Production code is still in its initial stage; release cannot happen until the **mandatory `POC-07` / `TEST-V2-S02-VM` multi-UID + `hidepid=2` security gate**, Milestone 1–8 tests, and Milestone 7 Discord/Electron checks are completed. |

### First Implementation Stage (Post-Approval)
- **Target Branch:** `feature/workspace-foundation` *(branched from `develop`)*
- **First Task:** `Milestone 1` (`T-V2-3.1a..d`: `Cargo.toml` `license = "MIT OR Apache-2.0"`, `crates/dpissoff-core`, `crates/dpissoff-cli`, `deny.toml`, `.github/workflows/ci.yml`) — [DEVELOPMENT_ROADMAP.md](./DEVELOPMENT_ROADMAP.md) §3.
