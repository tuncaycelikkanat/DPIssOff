# DPIssOff — Architecture V2 Documentation

> **Mind your own packets.**  
> *Application-Selective DPI Circumvention for Linux.*

> [!IMPORTANT]
> **Active Architectural Design — Architecture Freeze Complete (`GO`):** This directory (`docs/`) contains the **sole active and canonical Architecture V2** documentation for DPIssOff. Legacy Architecture V1 documents have been removed from the active repository and archived; [audit/](../audit/AUDIT_REPORT.md) is preserved read-only as a historical audit reference. Phase 1B PoC validation (`13 PASS`, `4 PARTIAL`, `0 FAIL`), `OQ-08` (`MIT OR Apache-2.0`), and `G6` risk acceptance are complete, and Phase 3 Core Implementation (`Milestone 1`) has started.

---

## 1. Architecture V2 Summary

DPIssOff Architecture V2 was redesigned with a **rootless, daemonless, session-based, CLI-first, and launcher-first** approach to eliminate the complexity of V1 and resolve the critical contradictions identified in the independent technical audit (`audit/FINDINGS.md`):

- **MVP (`v0.1`) Structure:** 2 crates (`dpissoff-core` + `dpissoff-cli`), a single `dpissoff` binary; **no** always-on daemon (`dpissoffd`), IPC crate (`dpissoff-ipc`), `dpissoff-helper`, `nftables`, or persistent system service.
- **Per-Session Isolated Proxy:** Each `dpissoff run <application>` invocation opens an ephemeral loopback SOCKS5 listener (`127.0.0.1:0` / `[::1]:0`) in its own process, launches the application via `systemd-run --user --scope --slice=app.slice`, and enforces `NETLINK_SOCK_DIAG` peer-UID verification + an SSRF filter.
- **Strict Validation Sequence:** Phase 0 (Architecture V2) → Phase 1/1B (`13 PASS`, `4 PARTIAL`, `0 FAIL`, [POC_PLAN.md](./POC_PLAN.md)) → Phase 2 (Architecture Freeze **`GO`**, [ARCHITECTURE_FREEZE.md](./ARCHITECTURE_FREEZE.md)) → Phase 3+ (`Milestone 1–8`, [DEVELOPMENT_ROADMAP.md](./DEVELOPMENT_ROADMAP.md)).

---

## 2. Evidence Standard (Mandatory Label Vocabulary)

All technical claims under `docs/` carry strictly one of the following **7 standard statuses**:

| Label | Definition |
| :--- | :--- |
| **`VERIFIED BY SOURCE`** | Verified against primary sources such as Linux kernel sources/documentation, RFCs, systemd man pages, official Chromium/Electron documentation, or Netfilter `COPYING`. |
| **`VERIFIED BY EXPERIMENT`** | Observed in authorized/controlled local experiments (`EXP-01`..`EXP-04` or subsequent `POC-*`); scope is limited to the experiment environment. |
| **`PARTIALLY VERIFIED`** | Partially verified by a primary source or experiment; a critical sub-condition (e.g., multi-user VM, real network `tcpdump`) remains missing. |
| **`THEORETICAL`** | Engineering expectation derived from known protocol/kernel mechanics; not yet experimentally measured. |
| **`ASSUMPTION`** | Unverified assumption such as closed-source behavior, field ISP conditions, or initial resource budgets. |
| **`CONTRADICTED`** | Legacy design claim refuted by a primary source or experiment. |
| **`UNKNOWN`** | State unknown with current information and evidence (e.g., live ISP DPI / UDP blocking, internal behavior of the Arch Discord wrapper). |

---

## 3. Document Map and Single-Source (Canonical Ownership) Rule

To prevent duplication, each requirement, finding, risk, and decision is defined in **only one canonical document**; other documents reference it strictly by ID.

| Document | Canonical Ownership / Purpose | Link |
| :--- | :--- | :--- |
| **Introduction & Evidence Standard** | V2 summary, reading order, 7 evidence labels | This file (`README.md`) |
| **Project & Requirement Specification** | Project identity, MVP Scope Contract (`MUST`..`OUT OF SCOPE`), canonical `REQ-V2-*` table | [PROJECT_SPECIFICATION.md](./PROJECT_SPECIFICATION.md) |
| **Audit Remediation & Audit of the Audit** | `audit/` critique (§6.1–6.6), 14 findings + 14 `REM-*` decisions, 3-part scoring | [AUDIT_REMEDIATION.md](./AUDIT_REMEDIATION.md) |
| **System Architecture & Performance Model** | Daemonless session architecture, TCP/TLS layer separation, mathematical FD/RAM/CPU budget | [ARCHITECTURE.md](./ARCHITECTURE.md) |
| **MVP Specification (`v0.1`)** | CLI contract, exit codes, TOML/runtime schemas, SOCKS5/desync rules, DoD | [MVP_SPECIFICATION.md](./MVP_SPECIFICATION.md) |
| **Application Isolation & Lifecycle** | Separation of 5 security/isolation guarantees, 15 lifecycle scenarios, `single-instance` | [APP_ISOLATION.md](./APP_ISOLATION.md) |
| **Discord Compatibility Contract** | Honest compatibility status of 11 Discord features (Chromium/Node/Native split) | [DISCORD_COMPATIBILITY.md](./DISCORD_COMPATIBILITY.md) |
| **Repository Structure** | 2-crate workspace (`dpissoff-core`, `dpissoff-cli`), dependency direction, `unsafe` boundary | [REPOSITORY_STRUCTURE.md](./REPOSITORY_STRUCTURE.md) |
| **Security Architecture** | Rootless security boundaries, `sock_diag`, SSRF/DNS rebinding, same-UID boundary | [SECURITY.md](./SECURITY.md) |
| **Threat Model** | 9 trust boundaries, 14 threat vectors (`STRIDE` + concrete mitigation/verification) | [THREAT_MODEL.md](./THREAT_MODEL.md) |
| **Proof of Concept Plan** | 17 controlled pre-production experiments (`POC-01`..`POC-17`) | [POC_PLAN.md](./POC_PLAN.md) |
| **Test Strategy** | Rootless MVP gate vs. VM gate, `dpi-sim`, `TEST-V2-*` catalog | [TEST_STRATEGY.md](./TEST_STRATEGY.md) |
| **Development Roadmap** | Phase 0–7 task plan (`T-V2-*`), solo-developer effort scale | [DEVELOPMENT_ROADMAP.md](./DEVELOPMENT_ROADMAP.md) |
| **Open Questions** | Categorization of `OQ-01..15` + `OQ-V2-16..18` | [OPEN_QUESTIONS.md](./OPEN_QUESTIONS.md) |
| **Traceability Matrix** | Full mapping of `REQ-V2-*` ↔ Finding ↔ `ADR-V2-*` ↔ Task ↔ PoC/Test | [TRACEABILITY_MATRIX.md](./TRACEABILITY_MATRIX.md) |
| **Architecture Freeze & Final Decision** | `G1`–`G6` gates, 15 final questions, 4 readiness decisions (`GO`/`CONDITIONAL GO`/`NO-GO`) | [ARCHITECTURE_FREEZE.md](./ARCHITECTURE_FREEZE.md) |
| **Architecture Decision Records (ADR)** | 11 legacy ADR decisions + `ADR-V2-001`..`ADR-V2-009` | [adr/README.md](./adr/README.md) |

---

## 4. Recommended Reading Order

1. [AUDIT_REMEDIATION.md](./AUDIT_REMEDIATION.md) — To understand how the V1 audit findings and the critique of the audit were addressed.
2. [PROJECT_SPECIFICATION.md](./PROJECT_SPECIFICATION.md) & [MVP_SPECIFICATION.md](./MVP_SPECIFICATION.md) — For the scope contract, `REQ-V2-*`, and CLI/configuration contracts.
3. [ARCHITECTURE.md](./ARCHITECTURE.md) & [REPOSITORY_STRUCTURE.md](./REPOSITORY_STRUCTURE.md) — For the daemonless 2-crate architecture and mathematical resource model.
4. [APP_ISOLATION.md](./APP_ISOLATION.md), [DISCORD_COMPATIBILITY.md](./DISCORD_COMPATIBILITY.md), [SECURITY.md](./SECURITY.md) & [THREAT_MODEL.md](./THREAT_MODEL.md) — For realistic isolation boundaries and the security model.
5. [POC_PLAN.md](./POC_PLAN.md), [TEST_STRATEGY.md](./TEST_STRATEGY.md), [DEVELOPMENT_ROADMAP.md](./DEVELOPMENT_ROADMAP.md), [OPEN_QUESTIONS.md](./OPEN_QUESTIONS.md), [TRACEABILITY_MATRIX.md](./TRACEABILITY_MATRIX.md) & [ARCHITECTURE_FREEZE.md](./ARCHITECTURE_FREEZE.md) — For validation, roadmap, and Freeze gates.
6. [adr/README.md](./adr/README.md) — For Architecture Decision Records.
