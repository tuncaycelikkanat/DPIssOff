# AGENTS.md — DPIssOff AI Developer and Engineering Rules

**Purpose:** This file contains **binding** architectural, security, and process rules for all AI agents and developers reading, prototyping, coding, or reviewing the DPIssOff repository.  
**Active Phase:** Phase 3 — **Core Implementation (`Milestone 1: Rust Workspace Foundation`, `feature/workspace-foundation`; Architecture Freeze `GO`)**

---

## 1. Canonical Source and Current Project Status (Mandatory)

1. **The [`docs/`](./docs/README.md) directory is the sole active architectural source (Architecture V2).**
2. **[`audit/`](./audit/AUDIT_REPORT.md) is a historical reference (read-only).** Do not use legacy V1 design decisions or recommendations from audit reports as active requirements; do not modify `audit/` files.
3. **Do not use legacy V1 architectural decisions as valid instructions.** V1 documents have been removed from the active repository and archived.
4. **Phase 1 & 1B PoC validation is complete ([research/POC_SUMMARY.md](./research/POC_SUMMARY.md) — `13 PASS`, `4 PARTIAL`, `0 FAIL`).**
5. **Architecture Freeze is complete ([docs/ARCHITECTURE_FREEZE.md](./docs/ARCHITECTURE_FREEZE.md) — `GO`; `OQ-08` `MIT OR Apache-2.0` and `G6` risk acceptance approved; Production Release `NO-GO`).**
6. **Phase 3 production coding follows the phased Milestone 1–8 plan ([docs/DEVELOPMENT_ROADMAP.md](./docs/DEVELOPMENT_ROADMAP.md)).** Each milestone is developed on its own `feature/<name>` branch without exceeding its defined scope or removing mandatory Alpha/Release security gates (`POC-07` / `TEST-V2-S02-VM`).
7. **MVP (`v0.1`) is designed to be rootless, daemonless, and application-first** (`dpissoff-core` + `dpissoff-cli`, single `dpissoff` binary, per-session ephemeral loopback SOCKS5).
8. **Privileged helper, persistent daemon (`dpissoffd`), IPC (`dpissoff-ipc`), `nftables`, `Global Mode`, `UDP/NFQUEUE`, and GUI are out of MVP scope** (deferred to Phase 7).
9. **Experiments must only be run in controlled and authorized test environments** (localhost, mock services, synthetic traffic, isolated `netns`, or VM; in a temporary directory outside the project).
10. **Unverified technical assumptions must not be presented as verified.** Use only the 7 standard evidence tags defined in [docs/README.md](./docs/README.md#2-evidence-standard-mandatory-label-vocabulary).

---

## 2. Documents to Read First

Review in the following order before starting any task:
1. [docs/README.md](./docs/README.md) — Architecture V2 entry point and evidence standard.
2. [docs/PROJECT_SPECIFICATION.md](./docs/PROJECT_SPECIFICATION.md) & [docs/MVP_SPECIFICATION.md](./docs/MVP_SPECIFICATION.md) — MVP scope contract and canonical `REQ-V2-*` requirements.
3. [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md) & [docs/REPOSITORY_STRUCTURE.md](./docs/REPOSITORY_STRUCTURE.md) — Daemonless 2-crate architecture and resource model.
4. [docs/SECURITY.md](./docs/SECURITY.md) & [docs/THREAT_MODEL.md](./docs/THREAT_MODEL.md) — Security boundaries and SSRF/cross-UID model.
5. [docs/POC_PLAN.md](./docs/POC_PLAN.md) & [docs/ARCHITECTURE_FREEZE.md](./docs/ARCHITECTURE_FREEZE.md) — PoC experiments and Freeze gates.
6. [docs/adr/README.md](./docs/adr/README.md) — V2 ADR decisions (`ADR-V2-001`..`009`).

---

## 3. Immutable Project Principles (`ADR-V2-009`)

- **Application-first:** Network settings, DNS, or traffic of unselected applications are never modified (`REQ-V2-I01`).
- **No MITM & Zero Telemetry:** Generating/modifying TLS certificates, decrypting encrypted content, or sending metrics/telemetry to external servers is strictly prohibited (`REQ-V2-S04`).
- **Loopback-only & Local-only:** Listeners bind only to `127.0.0.1` or `::1` (`REQ-V2-S02`). No external proxy/VPN dependencies are added.
- **Fail-open parser / Honest session semantics (`ADR-V2-007`):** On parser error or peek timeout, bytes are relayed unmodified; session crash is explicitly documented as natural fail-closed behavior.

---

## 4. Architecture, Crate, and Security Rules (Non-Negotiable)

1. **2-Crate Boundary ([docs/REPOSITORY_STRUCTURE.md](./docs/REPOSITORY_STRUCTURE.md)):**
   - `#![forbid(unsafe_code)]` is preserved on both `dpissoff-core` and `dpissoff-cli` (`dpissoff-core` contains zero I/O, zero `tokio`, and zero OS calls).
   - Linux syscall adapters under `crates/dpissoff-cli/src/sys/` (`NETLINK_SOCK_DIAG`, `pidfd_open`, `getrlimit`, optional `setsockopt`) prefer `rustix`'s safe Rust APIs to eliminate direct `unsafe` need in project code; this approach does not guarantee that dependencies themselves contain no `unsafe`. If `rustix` proves incompatible with MSRV (`1.85.0`) or `deny.toml`, do not automatically fall back to `libc` / `unsafe` (requires an explicit re-decision); full MSRV and `Cargo.lock` compatibility will be verified when adding M3 Part 2 dependencies.
2. **Root Rejection (`REQ-V2-S01`):** `dpissoff` must check `euid == 0` at startup and exit immediately; capabilities, `sudo`, firewall, or system DNS changes are prohibited in MVP.
3. **Shell Prohibition (`REQ-V2-S05`):** `sh -c`, `bash -c`, or shell string concatenation is strictly prohibited. Subprocesses are launched only via an `argv` array with verified absolute paths (`systemd-run --user --scope --slice=app.slice ... -- <exec>`).
4. **Environment Variable Leak Prohibition:** Do not inject environment variables such as `ALL_PROXY` / `HTTPS_PROXY` into the target application.
5. **Local Proxy Security (`REQ-V2-S02`, `REQ-V2-S03`):**
   - On every connection, `idiag_uid == geteuid()` is verified via `NETLINK_SOCK_DIAG` (`/proc/net/tcp{,6}` fallback); on lookup failure, close **fail-closed**.
   - SSRF filter (loopback, link-local, RFC1918, CGNAT, ULA, `::ffff:0:0/96` unwrap, profile `ports` allowlist) and single-resolution DNS rebinding protection are mandatory.
6. **Bounded Resources (`REQ-V2-S06`):** `16 KiB` peek buffer (`drop()` before relay), `max_connections` (`256`/`1024`), `RLIMIT_NOFILE` check, `max_blocking_threads(16)`, DNS `Semaphore(16)`, and 6 fixed timeouts are mandatory.
7. **Sensitive Data Logging Prohibition (`REQ-V2-S07`):** Do not log passwords, tokens, cookies, payloads, or raw packets; do not print domains/IPs in default `INFO` logs.
8. **Code Copying Prohibition:** Source code from GoodbyeDPI, Zapret, ByeDPI, or SpoofDPI may not be copied and translated to Rust.

---

## 5. Code Quality, Dependency, and Verification Rules (Once Phase 3+ Coding Begins)

- **Formatting and Lint:** `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo deny check` must pass without error.
- **Panic / `unwrap` Prohibition:** `.unwrap()` and `.expect()` are prohibited in production code (allowed only in tests).
- **Prohibited MVP Dependencies:** MVP binaries must not include `rustls`, `openssl`, `native-tls`, `zbus`, or `libnftables`.
- **Test Gate ([docs/TEST_STRATEGY.md](./docs/TEST_STRATEGY.md)):** The MVP acceptance gate must run completely rootless (`cargo test` + `cargo fuzz` + rootless `netns` lab). Real user `pcap` files must never be added to `tests/fixtures/`.

---

## 6. Git Workflow Rules (Mandatory)

- **Branch Strategy (Lightweight Git Flow):** Permanent branches are `main` (stable releases) and `develop` (active integration). Temporary branches are created only as `research/<topic>`, `feature/<name>`, `fix/<name>`, `refactor/<component>`, `docs/<topic>`, `release/<version>`, or `hotfix/<name>`; development branches are branched from `develop` and merged back into `develop`.
- **Commit Standard:** Conventional Commits 1.0.0 (`feat`, `fix`, `docs`, `refactor`, `test`, `perf`, `build`, `ci`, `chore`, `revert`), in English and imperative mood; each commit is a single logical atomic change.
- **Merge and Review:** Diff review and the relevant test gate (`fmt`, `clippy`, `test`, `cargo deny check`) are mandatory before merging to `develop`/`main`. `release/*` and `hotfix/*` changes are preserved on both `main` and `develop`.
- **Versioning and Tags:** Semantic Versioning (`v0.1.0`, etc.); do not create version tags before the first release is published.
- **Privacy and History Protection:** Verify before committing that the staged diff contains no secrets, tokens, `.env`, or `pcap` files. `--force` push and rewriting shared history on `main` and `develop` are prohibited.

---

## 7. Prohibited Actions (Agent Restrictions)

- Do not write out-of-scope production code before Phase 2 Architecture Freeze is complete and the relevant milestone is approved.
- Do not run `sudo`, modify system firewall rules, write under `/etc/`, or enable persistent services in the development environment without developer permission.
- Do not write Phase 7 code (`dpissoff-helper`, `dpissoffd`, `nftables`, `Global Mode`, GUI, `eBPF`, `NFQUEUE`) before MVP (`v0.1`) is complete.
- Do not modify historical audit files under `audit/`.
