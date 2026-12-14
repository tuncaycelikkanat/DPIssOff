# Contributing to DPIssOff

**Purpose:** Summarizes the DPIssOff development environment, build and test workflow, code style and commit rules, contribution licensing process, and security reporting guidelines.  
**Project Status:** Phase 3 Core Implementation — Milestone 1 (`feature/workspace-foundation`; Architecture V2 Freeze complete, `MIT OR Apache-2.0`).

## Table of Contents
- [1. Development Environment](#1-development-environment)
- [2. Build and Test Workflow](#2-build-and-test-workflow)
- [3. Git Workflow, Code Style, and Commit Rules](#3-git-workflow-code-style-and-commit-rules)
- [4. Contribution Licensing and Security Reporting](#4-contribution-licensing-and-security-reporting)

---

## 1. Development Environment

DPIssOff is primarily developed on **Arch Linux (`x86_64`)**:
- **Required Tools (once Phase 3+ coding begins):** `rustup` / `rust` (stable toolchain, pinned via `rust-toolchain.toml`), `systemd` + `cgroup v2`.
- **Optional Test Tools (for test lab/CI only):** `iproute2`, `tcpdump`, `openssl`, `cargo-deny`, `cargo-fuzz` (nightly for fuzzing only).
- Rootless MVP tests do not modify system settings or the firewall. Optional multi-user (`UID 1000 vs 1001`) or future Phase 7 tests must be run inside an isolated VM (QEMU / `virtme-ng`) rather than on the local system.

---

## 2. Build and Test Workflow

*(With Phase 3 `Milestone 1`, the following workspace checks are active; `cargo deny check` is run in environments/CI where installed.)*

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --workspace
cargo deny check
```

For rootless network isolation tests (`T-V2-3.7`):
```bash
./testkit/lab/run-isolation-tests.sh
```

---

## 3. Git Workflow, Code Style, and Commit Rules

- All contributions must follow the security, 2-crate boundary (`dpissoff-core` + `dpissoff-cli`), and process rules in [AGENTS.md](./AGENTS.md).
- The [docs/](./docs/README.md) directory is the sole active architectural source; [audit/](./audit/AUDIT_REPORT.md) is historical reference only.
- **Branch Strategy:** Permanent branches are `main` and `develop`. New work is branched from `develop` as `research/<topic>`, `feature/<feature-name>`, `fix/<issue-name>`, `refactor/<component>`, or `docs/<topic>` and merged back into `develop` after review and test gate passage. `release/<version>` and `hotfix/<issue-name>` changes are preserved on both `main` and `develop`.
- **History and Force-Push Protection:** `--force` push and rewriting commit history on `main` and `develop` branches are prohibited. Releases are tagged with Semantic Versioning (`v0.1.0`, etc.).
- **Atomic & Conventional Commits 1.0.0:** Supported types are `feat`, `fix`, `docs`, `refactor`, `test`, `perf`, `build`, `ci`, `chore`, `revert`. Messages must be in English and imperative mood; verify before committing that the staged diff contains no secrets, keys, or `pcap` files:
  - `feat(core): add TLS ClientHello SNI parser`
  - `fix(proxy): enforce fail-closed NETLINK_SOCK_DIAG UID check`
  - `docs(adr): update ADR-V2-003 after POC-01`
  - `test(lab): add TEST-V2-E01 pcap isolation comparison`
- Do not copy code directly from existing DPI circumvention tools (GoodbyeDPI, Zapret, ByeDPI, SpoofDPI); reference conceptual inspirations instead.

---

## 4. Contribution Licensing and Security Reporting

- **Dual Licensing (`MIT OR Apache-2.0` — `OQ-08` Approved):** DPIssOff is dual-licensed under [LICENSE-MIT](./LICENSE-MIT) or [LICENSE-APACHE](./LICENSE-APACHE) (`SPDX: MIT OR Apache-2.0`) (`ADR-V2-008`). The future Cargo workspace configuration (`Cargo.toml`) will use `license = "MIT OR Apache-2.0"`.
- **Contribution Terms (Inbound = Outbound):** Unless explicitly stated otherwise by the contributor (within the meaning of Apache-2.0 Section 5), all contributions intentionally submitted for inclusion in the DPIssOff repository are deemed submitted under the same **`MIT OR Apache-2.0`** dual license without additional terms or restrictions. A lightweight **Developer Certificate of Origin (`Signed-off-by`)** model is planned.
- **Security Vulnerabilities:** Do **not** open public GitHub issues for security vulnerabilities. Follow [docs/SECURITY.md](./docs/SECURITY.md#7-measurable-security-guarantees-and-disclosure-policy).
- **Code of Conduct:** Technical criticism must target ideas and code, not include personal attacks.
