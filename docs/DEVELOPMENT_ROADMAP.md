# DPIssOff — Development Roadmap (`DEVELOPMENT_ROADMAP`)

This document defines the Phase 0–7 development roadmap for Architecture V2, rough single-developer effort estimates (`XS`/`S`/`M`/`L`), and the 9 required fields for every task.

---

## 1. Phase Dependency Flow

```mermaid
flowchart LR
    P0["Phase 0: Architecture V2"] --> P1["Phase 1: Proof of Concept (POC-01..17)"]
    P1 --> P2["Phase 2: Architecture Freeze (G1..G6)"]
    P2 --> P3["Phase 3: Core Implementation"]
    P3 --> P4["Phase 4: Application Integration"]
    P4 --> P5["Phase 5: Security and Reliability"]
    P5 --> P6["Phase 6: MVP Release (v0.1)"]
    P6 --> P7["Phase 7: Future Architecture (Helper/Daemon/UDP/GUI)"]
```

*Effort Scale (Single Developer, Net Focused Time):* `XS` (`≤ 0.5 days`), `S` (`1–2 days`), `M` (`3–5 days`), `L` (`6–10 days`). Calendar duration should be estimated at `~2x` for part-time work; artificial day/hour precision is avoided.

---

## 2. Phase and Task Tables

### Phase 0 — Architecture V2
| Task ID | Description | Dependencies | Affected files | Related requirements | Related findings | Acceptance criteria | Validation method | Estimated effort |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- | :--- | :---: |
| `T-V2-0.1` | Author V2 architecture, scope, security, PoC, and test documentation | — | `docs/*.md` | All `REQ-V2-*` | `ARCH-001`..`DOC-001` | All 14 findings and 14 `REM-*` resolved, links consistent, `audit/` untouched | SHA-256 + link audit | `S` (Completed) |
| `T-V2-0.2` | Record V2 ADR set and dispositions of legacy ADRs | `T-V2-0.1` | `docs/adr/*.md` | All `REQ-V2-*` | `ARCH-002`, `ARCH-003` | 11 legacy ADRs evaluated, 9 V2 ADRs written | Document review | `XS` (Completed) |
| `T-V2-0.3` | Select open license decision (`OQ-08`) (`MIT OR Apache-2.0`) | `T-V2-0.2` | `docs/adr/0008-*`, `LICENSE-MIT`, `LICENSE-APACHE`, `CONTRIBUTING.md` | `REQ-V2-S08` | `ARCH-002` | `MIT OR Apache-2.0` approved, official license files and contribution rule added | Decision record (`G5`) | `XS` (Completed) |

### Phase 1 — Proof of Concept (Completed: `13 PASS`, `4 PARTIAL`, `0 FAIL`)
| Task ID | Description | Dependencies | Affected files | Related requirements | Related findings | Acceptance criteria | Validation method | Estimated effort |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- | :--- | :---: |
| `T-V2-1.1` | Launcher, Chromium proxy scope, and DNS PoCs | `T-V2-0.1` | `research/poc/{launcher_lifecycle,chromium_proxy_poc}.py` | `REQ-V2-F02`, `REQ-V2-F08`, `REQ-V2-F09` | `ISO-001`, `COMPAT-002` | `POC-01`/`02`/`09`: `systemd --user` + `Chromium 158` passed; Discord/Electron deferred to M7 (`PARTIAL`) | `POC-01`, `POC-02`, `POC-09` | `S` (Completed) |
| `T-V2-1.2` | Session lifecycle, multi-session, shutdown, and PID reuse PoCs | `T-V2-0.1` | `research/poc/{launcher_lifecycle,systemd_scope_poc,proxy_isolation}.py` | `REQ-V2-F03`, `REQ-V2-F04`, `REQ-V2-F10`, `REQ-V2-I03` | `ARCH-001`, `REL-001` | `POC-03`, `POC-04`, `POC-14`, `POC-15` `PASS` on real host | `POC-03`, `POC-04`, `POC-14`, `POC-15` | `S` (Completed) |
| `T-V2-1.3` | Proxy security, SSRF/rebinding, multi-UID `sock_diag`, and dual-stack PoCs | `T-V2-0.1` | `research/poc/{security_access,ipv4_ipv6_dns}.py` | `REQ-V2-F05`, `REQ-V2-S02`, `REQ-V2-S03`, `REQ-V2-I02` | `SEC-001` | `POC-06`, `POC-08` `PASS`; `POC-07` `PARTIAL` (mandatory pre-Alpha VM gate) | `POC-06`, `POC-07`, `POC-08` | `S` (Completed) |
| `T-V2-1.4` | Executor, half-close, server-first, timeout, Tokio `OQ-11`, and `netns` `tcpdump` PoCs | `T-V2-0.1` | `research/poc/{tcp_protocol,netns_lab_poc,rust_tokio_bench}` | `REQ-V2-F06`, `REQ-V2-F07`, `REQ-V2-S06`, `REQ-V2-I01` | `PROTO-001`, `PERF-001` | `POC-05`, `POC-10..13`, `POC-16`, `POC-17` `PASS` on real host | `POC-05`, `POC-10..13`, `POC-16`, `POC-17` | `M` (Completed) |

### Phase 2 — Architecture Freeze (Completed — `GO`, `G6` Risk Acceptance Approved)
| Task ID | Description | Dependencies | Affected files | Related requirements | Related findings | Acceptance criteria | Validation method | Estimated effort |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- | :--- | :---: |
| `T-V2-2.1` | Update V2 docs, security contract, `TEST-V2-E01`, and ADRs from PoC findings | `T-V2-1.1`..`1.4` | `docs/*.md`, `docs/adr/*.md` | All | All | Contradictions resolved, `TEST-V2-E01` revised, ADRs updated | Cross-consistency + link check | `XS` (Completed) |
| `T-V2-2.2` | Close `OQ-08` (`MIT OR Apache-2.0`) + approve `G6` residual risk acceptance | `T-V2-0.3`, `T-V2-2.1` | `docs/ARCHITECTURE_FREEZE.md`, `LICENSE-MIT`, `LICENSE-APACHE` | All | All | `OQ-08` and `G6` approved by project owner | Freeze checklist | `XS` (Completed) |

### Phase 3 — Core Implementation
| Task ID | Description | Dependencies | Affected files | Related requirements | Related findings | Acceptance criteria | Validation method | Estimated effort |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- | :--- | :---: |
| `T-V2-3.1` | 2-crate Cargo workspace, `rust-toolchain.toml`, `deny.toml`, `LICENSE-*`, CI skeleton *(Milestone 1)* | `T-V2-2.2` | `Cargo.toml`, `Cargo.lock`, `deny.toml`, `LICENSE-MIT`, `LICENSE-APACHE`, `crates/*`, `.github/workflows/ci.yml`, `fuzz/` | `REQ-V2-S04`, `REQ-V2-S08` | `ARCH-002`, `ARCH-003` | `fmt`, `clippy`, `test --locked` (`18/18` including MSRV `1.85.0`), debug/release `build`, `cargo deny check` (`advisories/bans/licenses/sources ok`) green on real Arch Linux host | `TEST-V2-S09` | **`COMPLETE`** (`ae5a8df`, `feature/workspace-foundation`) |
| `T-V2-3.2` | `dpissoff-core` TLS ClientHello/SNI/ECH and HTTP/1.x Host parsers | `T-V2-3.1` | `crates/dpissoff-core/src/{protocol,tls,http}.rs` | `REQ-V2-F06` | `PROTO-001` | `#![forbid(unsafe_code)]`, no `unwrap`, all RFC/boundary tests pass | `TEST-V2-U01`, `TEST-V2-U02` | **`COMPLETE`** (`feature/local-protocol-foundation`; Stable + MSRV `1.85.0` `69/69 PASS`, synthetic fixtures `6/6 PASS`, seeded `tls_client_hello` `1,381,368` + `http_request` `993,545` iterations `0` crashes) |
| `T-V2-3.3` | `dpissoff-core` SOCKS5 parser, SSRF/CIDR filter, strategy, and domain matching | `T-V2-3.1` | `crates/dpissoff-core/src/{socks5,ssrf,strategy,domain}.rs` | `REQ-V2-F03`, `REQ-V2-F07`, `REQ-V2-S03` | `SEC-001`, `PROTO-001` | `::ffff:` unwrap, `0x07`/`0x02` decisions, `split`/`tlsrec` plan pass tests | `TEST-V2-U03`, `TEST-V2-U05`, `TEST-V2-U06` | **`COMPLETE`** (completed at M3 close; active desync execution awaits M4 `T-V2-3.6`) |
| `T-V2-3.4` | `dpissoff-core` config/profile TOML validator and fuzz targets + synthetic fixtures | `T-V2-3.2`, `T-V2-3.3` | `crates/dpissoff-core/src/{config,profile,resource,session}.rs`, `fuzz/fuzz_targets/*.rs`, `tests/fixtures/*` | `REQ-V2-F01`, `REQ-V2-S05` | `TEST-001` | Invalid `exec`/non-loopback IP rejected; zero panics across all fuzz targets | `TEST-V2-U04`, `TEST-V2-F01..F04` | **`COMPLETE`** (M2 3 targets `8.39M` iterations `0` crashes; M3 3 protocol targets with binary seeds + invariants total `3,133,673` iterations `0` crashes) |
| `T-V2-3.5` | `dpissoff-cli` ephemeral SOCKS5 listener, `sys::sock_diag`, single-resolution DNS + post-DNS SSRF, quotas/RLIMIT | `T-V2-3.3`, `T-V2-3.4` | `crates/dpissoff-cli/src/{proxy,resolver,sys/sock_diag}.rs` | `REQ-V2-F03`, `REQ-V2-F05`, `REQ-V2-F08`, `REQ-V2-S02`, `REQ-V2-S03`, `REQ-V2-S06` | `ARCH-001`, `SEC-001`, `PERF-001` | Ephemeral `:0` bind, fail-closed `sock_diag`, DNS rebinding rejection | `TEST-V2-I01`, `TEST-V2-I08`, `TEST-V2-S02..S04` | **`COMPLETE`** (M3 Part 2 + controlled loopback tests passed; multi-user `TEST-V2-S02-VM` Alpha gate open) |
| `T-V2-3.6` | Desync executor (`tlsrec`/`split`, `select!` server-first, `half_close`/`idle` timeouts, `16 KiB` drop) | `T-V2-3.5` | `crates/dpissoff-cli/src/{executor,proxy,sys/sockopt}.rs` | `REQ-V2-F07`, `REQ-V2-S06` | `PROTO-001`, `REL-001` | Server-first `< 50 ms`, half-close `30 s` closure, fail-open byte preservation | `TEST-V2-I02`, `TEST-V2-I03` | **`COMPLETE`** (pass-through + active `tlsrec`/`split` execution, automatic strategy fallback, and ECH GREASE SNI targeting verified; `testkit/lab` tracked in `T-V2-3.7`) |
| `T-V2-3.7` | Rootless `netns` test lab (`testkit/lab`) and synthetic `dpi-sim` | `T-V2-3.2` | `testkit/lab/*`, `testkit/dpi-sim/*` | `REQ-V2-F07`, `REQ-V2-I01` | `TEST-001` | `dpi-sim` blocks baseline; `tlsrec`/`split` + multi-session & IPv6 pass | `TEST-V2-E01`, `TEST-V2-E02`, `TEST-V2-E04` | **`PARTIAL`** (`dpi-sim` + rootless `unshare -Urn` `tc tbf` lab implemented and passing `TEST-V2-E01` baseline drop / `tlsrec` allow; 3-`netns` `veth` IPv6 & `dpissoff` proxy single-hop `100 Mbit/s` ratio open) |

### Phase 4 — Application Integration
| Task ID | Description | Dependencies | Affected files | Related requirements | Related findings | Acceptance criteria | Validation method | Estimated effort |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- | :--- | :---: |
| `T-V2-4.1` | `systemd-run --user --scope --slice=app.slice`, `--proxy-server` injection, `pidfd` + `cgroup.events` | `T-V2-3.5` | `crates/dpissoff-cli/src/{launcher,sys/pidfd}.rs` | `REQ-V2-F02`, `REQ-V2-F09`, `REQ-V2-S05` | `ISO-001` | Child processes stay in same scope, no `sh -c`, `--` boundary preserved | `TEST-V2-I05`, `TEST-V2-E03`, `TEST-V2-S05..S06` | `M` |
| `T-V2-4.2` | Single-instance (`canonicalize` + `cmdline` + `lockfile`) and session metadata (`0700`/`0600`) + stale pruning | `T-V2-4.1` | `crates/dpissoff-cli/src/{launcher,session}.rs` | `REQ-V2-F04`, `REQ-V2-F09`, `REQ-V2-F10`, `REQ-V2-I03` | `ISO-001`, `REL-001` | External running instance `exit 6`; zero false signals in PID reuse simulation | `TEST-V2-I05`, `TEST-V2-I06`, `TEST-V2-E06` | `S` |
| `T-V2-4.3` | CLI commands (`run`, `stop`, `status`, `profile`, `doctor`), `--detach`, `--json`, exit codes `0`–`6` | `T-V2-4.2` | `crates/dpissoff-cli/src/{main,cli,doctor}.rs` | `REQ-V2-F10`, `REQ-V2-F11`, `REQ-V2-S01` | `DOC-001` | `euid == 0` rejected; all commands & exit codes work | `TEST-V2-I04`, `TEST-V2-I07`, `TEST-V2-S01` | `M` |
| `T-V2-4.4` | Privacy-preserving logging (`INFO` without domains/IPs, `DEBUG` warning, `--redact`) | `T-V2-4.3` | `crates/dpissoff-cli/src/log.rs` | `REQ-V2-S04`, `REQ-V2-S07` | `DOC-001` | No secrets/payloads including `TRACE`; `--redact` verified | `TEST-V2-S08`, `TEST-V2-I07` | `S` |
| `T-V2-4.5` | Sample `discord.toml` profile (aligned with `POC-01`/`POC-02`) | `T-V2-4.3` | `packaging/profiles/discord.toml` | `REQ-V2-F01` | `COMPAT-002` | `dpissoff profile validate discord` passes | `TEST-V2-U04` | `XS` |

### Phase 5 — Security and Reliability
| Task ID | Description | Dependencies | Affected files | Related requirements | Related findings | Acceptance criteria | Validation method | Estimated effort |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- | :--- | :---: |
| `T-V2-5.1` | Security test suite (`euid=0`, `sock_diag`, SSRF/rebinding, shell/arg injection, quotas) | `T-V2-4.4` | `crates/*/tests/`, `testkit/lab/` | `REQ-V2-S01..S08` | `SEC-001`, `TEST-001` | All `TEST-V2-S01..S09` rootless green | `TEST-V2-S01..S09` | `S` |
| `T-V2-5.2` | Lifecycle & crash recovery tests (`SIGTERM`/`SIGINT`/`SIGKILL`/app crash/network loss) | `T-V2-4.4` | `crates/*/tests/`, `testkit/lab/` | `REQ-V2-F10`, `REQ-V2-I03` | `REL-001` | `TEST-V2-R01..R05` and `TEST-V2-E05..E06` green | `TEST-V2-R01..R05` | `S` |
| `T-V2-5.3` | Comprehensive rootless E2E isolation & `pcap` baseline verification | `T-V2-3.7`, `T-V2-4.4` | `testkit/lab/` | `REQ-V2-I01`, `REQ-V2-F04`, `REQ-V2-F05` | `ARCH-001`, `ISO-001` | `TEST-V2-E01..E06` green | `TEST-V2-E01..E06` | `S` |
| `T-V2-5.4` | Optional multi-user VM verification (`UID 1000 vs 1001` `sock_diag`) | `T-V2-5.1` | `testkit/lab/vm/` | `REQ-V2-I02`, `REQ-V2-S02` | `SEC-001`, `TEST-001` | `TEST-V2-S02-VM` supplemental verification report | `TEST-V2-S02-VM` | `S` |
| `T-V2-5.5` | Performance and resource budget measurements (`VmRSS`, `VmHWM`, FD, threads, CPU, throughput) | `T-V2-5.3` | `testkit/lab/` | `REQ-V2-S06` | `PERF-001` | `TEST-V2-P01..P05` measured within targets | `TEST-V2-P01..P05` | `S` |

### Phase 6 — MVP Release (`v0.1`) & `Milestone 1–8` Execution Plan
| Task ID | Description | Dependencies | Affected files | Related requirements | Related findings | Acceptance criteria | Validation method | Estimated effort |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- | :--- | :---: |
| `T-V2-6.1` | Local Arch `PKGBUILD` (no service enablement, `--frozen` build) | `T-V2-5.1..5.5` | `packaging/arch/PKGBUILD` | `REQ-V2-S01`, `REQ-V2-S08` | `SEC-003` | Clean `makepkg` install/remove; zero system service/firewall changes | Local package test | `S` |
| `T-V2-6.2` | User documentation (`README.md`, TR/EN, honest Discord & UDP boundaries) | `T-V2-5.5` | `README.md`, user guides | `REQ-V2-S07` | `COMPAT-002`, `ISO-001` | No unmeasured performance or full Discord support claims | Doc audit | `S` |
| `T-V2-6.3` | MVP (`v0.1`) Release Gate & signed tag (`SHA256SUMS` + `.asc`/`.minisig`) | `T-V2-6.1`, `T-V2-6.2` | Release artifacts | All `REQ-V2-*` | All | All MVP rootless tests + mandatory `TEST-V2-S02-VM` + `cargo deny` green | MVP DoD check | `XS` |

---

## 3. Controlled Post-Freeze Execution Plan (`Milestone 1`–`Milestone 8`)

> [!IMPORTANT]
> **Implementation Scope Boundary:** Phase 3–6 implementation is limited to standard secure network programming primitives (SOCKS5 `CONNECT`, bounded parsing, TCP relay, timeouts, launcher, synthetic `testkit/lab`); operational DPI circumvention mechanisms are not tested against real third-party ISP/application networks.

### Milestone 1 — Rust Workspace Foundation
- **Goal:** Establish the 2-crate Cargo workspace (`dpissoff-core` + `dpissoff-cli`), build/lint discipline, and test skeleton (`T-V2-3.1`).
- **Scope (Atomic Tasks):**
  1. `T-V2-3.1a`: Root `Cargo.toml` aligned with existing `LICENSE-MIT` and `LICENSE-APACHE` (`[workspace.package] license = "MIT OR Apache-2.0"`, `members = ["crates/dpissoff-core", "crates/dpissoff-cli"]`) + `rust-toolchain.toml` (`stable`).
  2. `T-V2-3.1b`: `crates/dpissoff-core` (`#![forbid(unsafe_code)]`, zero I/O/Tokio, `license.workspace = true`) + `crates/dpissoff-cli` skeleton modules and shared structured error enums (`CoreError`, `CliExitCode` `0..6`).
  3. `T-V2-3.1c`: `deny.toml` (`advisories`, `licenses`, `bans = ["rustls", "openssl", "native-tls", "zbus", "libnftables"]`, `sources`), `.github/workflows/ci.yml` (`fmt`, `clippy --all-targets -- -D warnings`, `test --locked`, `cargo deny check`).
  4. `T-V2-3.1d`: `fuzz/` skeleton + synthetic test fixture directory (`tests/fixtures/`, `pcap` prohibited) + rootless mock test helpers.
- **Dependencies:** `T-V2-2.2` (`OQ-08` completed; `G6` residual risk acceptance and branch merge approved).
- **Deliverables:** `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `deny.toml`, `crates/dpissoff-{core,cli}`, `fuzz/`, `.github/workflows/ci.yml`.
- **Acceptance criteria:** `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --workspace --locked`, and `cargo deny check` pass with zero warnings.
- **Security requirements:** `REQ-V2-S04`, `REQ-V2-S08`, `#![forbid(unsafe_code)]` (`dpissoff-core`), `.unwrap()`/`.expect()` prohibited in production code.
- **Test requirements:** `TEST-V2-S09` + skeleton compilation/smoke tests.
- **Suggested Git branch:** `feature/workspace-foundation` *(from `develop`)*.
- **Definition of Done (Milestone 1 — `COMPLETE`):** On real Arch Linux host verification (`ae5a8df`), `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --workspace --locked` (`18/18`, including Rust `1.85.0` MSRV), debug/release `cargo build`, and full `cargo deny check` (`advisories`, `bans`, `licenses`, `sources ok`) passed (`94/100 — GO`). Remaining operational notes: remote CI action SHA pinning (`M1-005`) is deferred to remote setup, and real process-level root rejection verification is deferred to the security integration gate.

### Milestone 2 — Configuration and Session Model
- **Goal:** Establish type-safe TOML config/profile validation, session ID generation, secure tmpfs metadata (`0700`/`0600`), and resource budget structures (`T-V2-3.4`, `T-V2-4.2` pre-work).
- **Scope:** `config.rs` + `profile.rs` + `resource.rs` (`config.toml` + `profiles/<name>.toml` validation, `RLIMIT_NOFILE` ceiling calculation), `session.rs` (immutable validated `SessionMetadata`, `SessionId`), `runtime.rs` (`XDG_RUNTIME_DIR` + parent directory chain ownership/sticky and exact `0700`/`0600` permission contract, atomic `create_session`/`update_session`, `/dev/urandom`-based `reserve_session` ID consistency check).
- **Dependencies:** Milestone 1.
- **Deliverables:** `crates/dpissoff-core/src/{resource,config,profile,session}.rs`, `crates/dpissoff-cli/src/runtime.rs`, `crates/dpissoff-cli/tests/runtime_security.rs`, `tests/fixtures/*`, `fuzz/fuzz_targets/{config_toml,profile_toml,session_metadata_json}.rs`, `fuzz/Cargo.lock`.
- **Acceptance criteria:** Invalid `exec`/non-loopback bind IP/unknown strategy returns `exit 5`; exact `0700`/`0600` permissions enforced; `create_session` does not overwrite on conflict (`exit 6`); `max_connections` scales down safely when `RLIMIT_NOFILE` is low.
- **Security requirements:** `REQ-V2-F01`, `REQ-V2-F04`, `REQ-V2-I02`, `REQ-V2-S01`, `REQ-V2-S02`, `REQ-V2-S05`, `REQ-V2-S06`.
- **Test requirements:** `TEST-V2-U04`, `TEST-V2-F03`, `TEST-V2-I06`, `TEST-V2-I08`.
- **Suggested Git branch:** `feature/config-session-model`.
- **Definition of Done (Milestone 2 — `COMPLETE`):** On real Arch Linux host verification (`1ef8e4f`, `94/100`), `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --workspace --locked` (`51/51`, including Rust `1.85.0` MSRV), `cargo deny check` (`advisories ok, bans ok, licenses ok, sources ok`, `RUSTSEC-2026-0649`/`0650`/`0659` resolved with `serde_json 1.0.157`), and 3 split fuzz targets (`config_toml`: `386,652`, `profile_toml`: `1,971,530`, `session_metadata_json`: `6,034,503` — total `8,392,685` iterations, `0` crashes) passed (`cov` and fuzzer RSS are not production metrics and do not constitute complete security proof). Post-close additions to `runtime.rs` for parent directory chain and `reserve_session` ID consistency checks were re-verified with `51/51` tests passing. Deferred/mandatory follow-ups: same-UID `update_session`/`remove_session` lifecycle synchronization, stale `.tmp-*`/session pruning, and single-instance lock under M5 (`T-V2-4.1`/`T-V2-4.2`); mandatory pre-M7 multi-user **`TEST-V2-S02-VM`** Alpha security gate; CI action SHA pinning (`M1-005`) before remote repo setup. Same-UID attacker isolation is outside the MVP threat model.

### Milestone 3 — Local Protocol Foundation *(COMPLETE — Part 1 & Part 2)*
- **Goal:** Build pure parsers, SSRF/port/DNS rebinding protection policies, and `NETLINK_SOCK_DIAG` fail-closed access control (`T-V2-3.2`, `T-V2-3.3`, `T-V2-3.5`).
- **Implemented Scope (Part 1 — `COMPLETE`, `feature/local-protocol-foundation`):** I/O-free `#![forbid(unsafe_code)]` modules in `dpissoff-core` (`protocol.rs`, `socks5.rs`, `tls.rs`, `http.rs`), synthetic protocol fixtures (`tests/fixtures/{socks5_connect_synthetic.hex,tls_client_hello_synthetic.hex,http_get_synthetic.http}`), `crates/dpissoff-core/tests/protocol_fixtures.rs`, fail-closed parent-directory trust chain fix in M2 `runtime.rs`, and `M3-001`..`M3-006` closures (`FIXED`).
- **Implemented Scope (Part 2 & Linux I/O Adapters — `COMPLETE`, `feature/local-protocol-foundation`):** Verified runtime dependency integration (`rustix 1.1.6` [`RUSTSEC-2026-0486` patched], `tokio 1.54.1`, `serde 1.0.230`) and isolated `fuzz/deny.toml` (narrowly scoped `NCSA` exception for `libfuzzer-sys@0.4.13`); I/O-free `ssrf.rs`, `domain.rs`, `access.rs`, and pass-through-default `strategy.rs` interface; in `dpissoff-cli` under `#![forbid(unsafe_code)]`: `sys/sock_diag.rs` (`NETLINK_SOCK_DIAG` + kernel sender/truncation/timeout checks + `4 MiB` `/proc/net/tcp{,6}` fallback only when unsupported), `resolver.rs` (`BoundedResolver` + `SystemDnsBackend` + `Semaphore(16)`), `proxy.rs` (`LocalLoopbackProxy` + `spawn_blocking` peer UID check + bounded `accept()` backoff + graceful shutdown), and controlled loopback/offline test suites (`security_invariants.rs`, `resource_lifecycle.rs`, `access_control.rs`, `proxy_integration.rs`, `linux_io_integration.rs`). Closeout review findings (`M3-F01`..`M3-F06`) were resolved and fresh fuzz regression with synthetic binary seeds was verified at M3 close (`socks5_request`: `1,676,121`, `tls_client_hello`: `1,042,300`, `http_request`: `1,490,277` — total `4,208,698` runs, `0` crashes; this is a short fuzz-smoke regression and does not by itself constitute complete security proof).
- **Deferred Scope (M4–M7 — Not Implemented / Not Verified):** Upstream TCP connection/bidirectional relay and desync execution (`executor.rs`, `sys/sockopt.rs` — M4); `launcher.rs` / `sys/pidfd.rs` and lifecycle stale pruning (`T-V2-4.1`/`T-V2-4.2` — M5); CLI subcommands and `doctor.rs` (M6); mandatory multi-user **`TEST-V2-S02-VM`** Alpha security gate (M7 — `BLOCKED`); `M1-005` SHA pinning before remote CI.
- **Dependencies:** Milestone 2.
- **Security requirements:** `REQ-V2-S02`, `REQ-V2-S03`, `REQ-V2-I02`; `#![forbid(unsafe_code)]` preserved in both `dpissoff-core` and `dpissoff-cli`; `sys/sock_diag.rs` uses the safe API of `rustix` (`1.1.6`) to eliminate direct `unsafe` in project code (absence of `unsafe` inside dependencies is not guaranteed; same-UID isolation is outside the MVP threat model).
- **Test requirements:** `TEST-V2-U01..U03`, `TEST-V2-U05..U06`, `TEST-V2-F01..F04`, offline + controlled loopback I/O tests (`PASS`), deferred `TEST-V2-I01..I05` / `TEST-V2-E01..E06` (M4–M6), and mandatory Alpha gate **`TEST-V2-S02-VM`**.
- **Suggested Git branch:** `feature/local-protocol-foundation`.
- **Definition of Done (Milestone 3 — `COMPLETE`):** `fmt`, `clippy --all-targets -- -D warnings`, release build, fuzz check, main + fuzz `cargo deny check`, fresh seeded fuzz regressions (`4,208,698` runs, `0` crashes), and M3 core + Linux loopback I/O/proxy tests passed on Stable and MSRV `1.85.0`; remaining live upstream relay/desync, launcher, and multi-user **`TEST-V2-S02-VM`** verifications remain scoped to M4–M7.

### Milestone 4 — TCP Relay and Reliability *(IN PROGRESS — Active Desync Implemented; `testkit/lab` Pending)*
- **Goal:** Implement bidirectional standard TCP relay, `tlsrec`/`split` write plan, `select!` server-speaks-first, backpressure, quotas, and 6 timeouts (`T-V2-3.6`, `T-V2-3.7`).
- **Implemented Scope:** `crates/dpissoff-cli/src/{executor.rs,proxy.rs,resolver.rs,sys/sockopt.rs}` and `crates/dpissoff-core/src/strategy.rs`; bidirectional TCP relay, active `tlsrec`/`split` write-plan execution, lock-free automatic strategy fallback on zero-byte upstream EOF (`strategy_cursor`), targeted SNI segmentation with ECH GREASE (`0xFE0D`), dual-protocol (SOCKS5 + HTTP `CONNECT`) loopback listener, fast IPv4 UDP DNS + fallback, `TCP_NODELAY`, backpressure, EOF/half-close, and timeouts (`tests/tcp_relay_integration.rs`, `tests/desync_integration.rs`).
- **Pending Scope (Incomplete):** Rootless `netns` `testkit/lab` and `testkit/dpi-sim` (`TEST-V2-E01`..`E04`), recorded low-priority findings `M4-L01`/`M4-L02`.
- **Dependencies:** Milestone 3 (`COMPLETE`).
- **Acceptance criteria:** Half-close `0` loss / `0` FD leaks; server-first `< 50 ms`; SHA-256 identical fail-open on parse error; `tokio` `current_thread` + `max_blocking_threads(16)` preserved.
- **Security requirements:** `REQ-V2-F06`, `REQ-V2-F07`, `REQ-V2-S06`.
- **Test requirements:** `TEST-V2-I02..I03`, `TEST-V2-S07`, `TEST-V2-E01` (revised), `TEST-V2-E02`, `TEST-V2-E04`.
- **Suggested Git branch:** `feature/tcp-relay-reliability`.
- **Status (`IN PROGRESS`):** Core TCP relay, active `tlsrec`/`split` execution, and loopback integration tests are verified; `IN PROGRESS` is retained because `testkit/lab` is not yet implemented.

### Milestone 5 — Launcher and Lifecycle *(COMPLETE)*
- **Goal:** Implement shell-less application launching, `systemd --user --scope --slice=app.slice`, single-instance detection, `pidfd` + `cgroup.events`, and crash recovery (`T-V2-4.1`, `T-V2-4.2`).
- **Implemented Scope:** `crates/dpissoff-cli/src/{launcher.rs,runner.rs,session.rs,sys/pidfd.rs}`, `systemd-run --user --scope --slice=app.slice` + `--proxy-server` (and opt-in `proxy_env`), `ControlledChildGuard`, `LinuxProcessInspector` (`pidfd_open` + `start_time_ticks`), `SessionManager` / `ManagedSession`, fail-closed termination, kernel `rustix::fs::flock` `.lifecycle.lock` lock, single-instance checks, and `tests/{launcher_integration,process_lifecycle,integrated_reliability}.rs`.
- **Dependencies:** Milestone 4.
- **Acceptance criteria:** Child processes remain under `app.slice`; scope cleans up when the last child exits; no spurious signal sent on `start_time` mismatch after `SIGKILL`.
- **Security requirements:** `REQ-V2-F02`, `REQ-V2-F09`, `REQ-V2-F10`, `REQ-V2-I01`, `REQ-V2-I03`, `REQ-V2-S05`.
- **Test requirements:** `TEST-V2-I05`, `TEST-V2-E03`, `TEST-V2-E05..E06`, `TEST-V2-S05..S06`, `TEST-V2-R01..R05`.
- **Suggested Git branch:** `feature/launcher-lifecycle`.
- **Status (`COMPLETE`):** `launcher.rs`, `runner.rs`, `pidfd` verification, `SessionManager`, and kernel `flock` recovery integrated and passing tests (`716bc25`).

### Milestone 6 — CLI Integration *(COMPLETE)*
- **Goal:** Complete all `dpissoff` CLI subcommands, deterministic exit codes (`0`–`6`), `--json`/`--detach`/`--redact` support, and privacy-preserving logging (`T-V2-4.3`, `T-V2-4.4`, `T-V2-4.5`).
- **Implemented Scope:** `main.rs` (`euid == 0` rejection), `cli.rs` (`--help`, `--version`, `run [--detach] [--json]`, `stop [--json]`, `status [--json]`, `doctor [--json] [--redact]`, `profile list|show|new|validate|rm`, `config validate`, `0`–`6` exit codes), `profile_store.rs`, `doctor.rs`, `log.rs`, `packaging/profiles/discord.toml`, and `tests/cli_integration.rs`.
- **Dependencies:** Milestone 5.
- **Acceptance criteria:** `euid == 0` deterministically returns `exit 1`; all commands, `0`–`6` exit codes, and `--json` contract pass; no sensitive data in logs.
- **Security requirements:** `REQ-V2-S01`, `REQ-V2-S04`, `REQ-V2-S07`, `REQ-V2-F11`.
- **Test requirements:** `TEST-V2-S01`, `TEST-V2-S08`, `TEST-V2-I04`, `TEST-V2-I07`.
- **Suggested Git branch:** `feature/cli-integration`.
- **Status (`COMPLETE`):** All CLI subcommands, `--detach` transient `systemd-run --user` supervisor flow, profile management, and `packaging/profiles/discord.toml` integrated and verified (`716bc25`).

### Milestone 7 — Security and Application Validation (Alpha Exit Gate)
- **Goal:** Execute the mandatory pre-Alpha multi-user `POC-07` VM security verification, deferred `POC-01`/`02`/`09` application compatibility checks, and full `dpissoff-cli` performance benchmarks (`T-V2-5.1..T-V2-5.5`).
- **Scope:**
  - **Mandatory Alpha Security Gate:** `UID 1001 vs UID 1000` + `hidepid=2` + `/proc` fallback test inside an isolated VM (`TEST-V2-S02-VM`).
  - **Deferred Application Integration:** `/usr/bin/discord` wrapper inspection (`POC-01`), Discord Electron/Node/updater/UDP observation (`POC-02`), and Electron async DNS check (`POC-09`) — in a controlled local/authorized environment.
  - **Production Performance & Crash Tests:** `TEST-V2-P01..P05` (`256` & `1024` connections, `VmHWM`, real `FD_base` delta, `100 Mbit/s` CPU) + `TEST-V2-R01..R05`.
- **Dependencies:** Milestone 6.
- **Deliverables:** `TEST-V2-S02-VM` report, `TEST-V2-P01..P05` production benchmark report, updated `DISCORD_COMPATIBILITY.md`.
- **Acceptance criteria:** `UID 1001` connections drop 100% fail-closed; `hidepid=2` behavior verified; production RSS/FD/thread budgets met; `DISCORD_COMPATIBILITY.md` claims no unmeasured feature as supported.
- **Security requirements:** `REQ-V2-I02`, `REQ-V2-S01..S09`, and `SECURITY.md` §6 all verified.
- **Test requirements:** `TEST-V2-S01..S09`, `TEST-V2-S02-VM`, `TEST-V2-R01..R05`, `TEST-V2-E01..E06`, `TEST-V2-P01..P05`.
- **Suggested Git branch:** `feature/security-app-validation`.
- **Definition of Done:** Mandatory pre-Alpha multi-UID VM security gate passed; all performance/compatibility boundaries verified.

### Milestone 8 — Release Readiness
- **Goal:** Prepare the `v0.1.0` MVP release with acceptance tests, dependency/license auditing, Arch `PKGBUILD`, and honest user documentation (`T-V2-6.1..T-V2-6.3`).
- **Scope:** `packaging/arch/PKGBUILD` (`--frozen`, no services), `README.md` TR/EN + known limitations, final `cargo deny check`, `SHA256SUMS` & signing checklist *(release tag created only upon user release approval)*.
- **Dependencies:** Milestone 7.
- **Deliverables:** `packaging/arch/PKGBUILD`, release documentation, and release gate report.
- **Acceptance criteria:** All Milestone 1–7 test gates green; `cargo deny` 0 violations; license files & copyright notices consistent; clean `makepkg` passes.
- **Security requirements:** `REQ-V2-S08`, `SECURITY.md` disclosure channel active, zero sensitive data/`pcap` in release artifacts.
- **Test requirements:** Full MVP DoD verification run + clean `makepkg` install/uninstall test.
- **Suggested Git branch:** `release/v0.1.0` *(merged into `main`+`develop` only upon user release approval)*.
- **Definition of Done:** Production Release Readiness gate is **`GO`**, ready for release upon user approval.

### Phase 7 — Future Architecture (Post-MVP)
| Task ID | Description | Dependencies | Affected files | Related requirements | Related findings | Acceptance criteria | Validation method | Estimated effort |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- | :--- | :---: |
| `T-V2-7.1` | A2 `nftables socket cgroupv2` & `flags owner` vs `ExecStopPost` VM spike and `libnftables` vs pure Rust netlink decision | `T-V2-6.3` | Research report + new ADR | Phase 7 `DEFERRED` | `COMPAT-001`, `ARCH-002` | `systemctl reload nftables` does not return `EPERM`; license-compatible (`cargo-deny`) | Phase 7 VM test | `M` |
| `T-V2-7.2` | `dpissoff-helper` (`CAP_NET_ADMIN`, `O_NOFOLLOW`/`fstat`, port `inode` tracking, `<1024` port rejection) | `T-V2-7.1` | New crate + systemd units | Phase 7 `DEFERRED` | `SEC-002`, `SEC-003` | Symlink/TOCTOU/port attack simulations rejected | Phase 7 VM security suite | `L` |
| `T-V2-7.3` | Always-on `dpissoffd` + `dpissoff-ipc` + transparent listener (`SO_ORIGINAL_DST`) + `UDP/443 reject` + Global Mode loop protection | `T-V2-7.2` | New crates + `sys/` | Phase 7 `DEFERRED` | `REL-001`, `ISO-001` | Firefox/Node updater captured; helper timeout `≤ 2s` fail-open | Phase 7 E2E + VM | `L` |
| `T-V2-7.4` | Firewall/ecosystem VM compatibility (`firewalld`, `UFW`, `iptables`, `Docker`, `WireGuard`) + `disorder`/`oob` + `probe` + opt-in DoH | `T-V2-7.3` | `testkit/lab/vm/` + `dpissoff-core` | Phase 7 `DEFERRED` | `COMPAT-001`, `PROTO-001` | Zero firewall conflicts; `disorder`/`oob` + DoH work optionally | Phase 7 VM compatibility | `L` |
| `T-V2-7.5` | UDP voice/video/QUIC (`A3` `NFQUEUE`) necessity assessment & `DPIssOff Desktop` GUI (`GTK4`) | `T-V2-7.4` | Separate evaluation/crate | Phase 7 `DEFERRED` | `COMPAT-002` | Initiated with a new ADR only if field evidence requires it | Phase 7 evaluation | `L` |
