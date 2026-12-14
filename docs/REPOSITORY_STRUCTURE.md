# DPIssOff — Repository Structure and Module Boundaries (`REPOSITORY_STRUCTURE`)

This document defines the simplified monorepo and 2-crate Cargo workspace structure of Architecture V2, the responsibility/security/lifecycle boundaries of each component, and structures intentionally excluded from the MVP.

---

## 1. Crate Count Evaluation (1 vs 2 vs 5 Crates)

- **Why were 5 crates abandoned?** V1's `dpissoff-ipc`, `dpissoffd`, and `dpissoff-helper` crates relied on the always-on daemon and A2 helper assumptions. Since these do not exist in the V2 MVP (`ARCH-003`), 5 crates create unnecessary abstraction and build/maintenance overhead.
- **Why 2 crates instead of 1?** Keeping the `#![forbid(unsafe_code)]` compiler guarantee locked strictly to the parser/policy layer and running millisecond-fast `cargo fuzz` + unit tests without I/O or Tokio is harder in a single crate (`AGENTS.md` §3).
- **Decision:** **2 crates (`dpissoff-core` + `dpissoff-cli`)** form the minimal sufficient and cleanest boundary for the MVP; if `dpissoff-helper` is needed in Phase 7, it will be added later as a new crate (with a new ADR).

---

## 2. Repository Tree (Planned Structure)

*Note:* Currently only documentation exists in the repository; `Cargo.toml` and `.rs` files will be created in **Phase 3**.

```text
dpissoff/
├── Cargo.toml                  # Workspace (2 members: dpissoff-core, dpissoff-cli + testkit/dpi-sim)
├── Cargo.lock                  # --locked / --frozen CI requirement
├── rust-toolchain.toml         # Pinned stable MSRV
├── deny.toml                   # cargo-deny (advisories, licenses, bans, sources)
├── LICENSE-MIT                 # MIT License (SPDX: "MIT OR Apache-2.0")
├── LICENSE-APACHE              # Apache License 2.0 (SPDX: "MIT OR Apache-2.0")
├── README.md                   # Project overview (historical/current entry point)
├── AGENTS.md                   # Developer/agent rules
├── CONTRIBUTING.md             # Contribution guide
├── crates/
│   ├── dpissoff-core/          # #![forbid(unsafe_code)], ZERO I/O, ZERO tokio
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── tls.rs          # TLS Record + ClientHello/SNI/ECH parser
│   │       ├── http.rs         # HTTP/1.x request-line + Host parser
│   │       ├── socks5.rs       # RFC 1928 handshake & CONNECT request parser
│   │       ├── ssrf.rs         # CIDR & IPv4-mapped IPv6 destination policy
│   │       ├── strategy.rs     # split / tlsrec (optional mss) write plan
│   │       ├── domain.rs       # Wildcard/exact domain matching policy
│   │       └── config.rs       # config.toml & profile TOML schema validation
│   └── dpissoff-cli/           # Single "dpissoff" binary (CLI + Launcher + Session Proxy)
│       ├── Cargo.toml
│       └── src/
│           ├── main.rs         # euid==0 check, CLI dispatch, exit codes (0..6)
│           ├── cli.rs          # run, stop, status, profile, doctor arguments
│           ├── session.rs      # Session orchestration, runtime JSON (0600), stale pruning
│           ├── launcher.rs     # systemd-run --user --scope, single-instance, pidfd/cgroup
│           ├── proxy.rs        # Ephemeral loopback SOCKS5 listener + quota/timeouts
│           ├── executor.rs     # Desync write steps, server-first select!, relay
│           ├── resolver.rs     # getaddrinfo + Semaphore(16) + post-DNS SSRF validation
│           ├── doctor.rs       # Read-only environment diagnostics + --redact
│           ├── log.rs          # Privacy-preserving tracing + DEBUG warning + --redact
│           └── sys/            # Linux syscall adapters (rustix safe API; #![forbid(unsafe_code)] in both crates)
│               ├── mod.rs
│               ├── sock_diag.rs # NETLINK_SOCK_DIAG peer UID + /proc/net/tcp{,6} fallback
│               ├── sockopt.rs   # TCP_NODELAY (optional TCP_MAXSEG)
│               └── pidfd.rs     # pidfd_open(2) & /proc/<pid>/stat start-time reader
├── fuzz/                       # cargo-fuzz (separate package outside workspace)
│   ├── Cargo.toml
│   └── fuzz_targets/
│       ├── tls_client_hello.rs
│       ├── http_request.rs
│       ├── socks5_request.rs
│       └── config_toml.rs
├── testkit/
│   ├── dpi-sim/                # Test-only AF_PACKET DPI simulator
│   └── lab/                    # Rootless userns + netns scripts & isolated test runners
├── tests/
│   └── fixtures/               # Synthetic byte/TOML fixtures only (real pcaps PROHIBITED)
├── packaging/
│   ├── arch/                   # Local PKGBUILD (does not enable services)
│   └── profiles/               # Example discord.toml profile
├── audit/                      # Independent audit archive (READ-ONLY)
└── docs/                       # Active Architecture V2 documentation (sole canonical source)
```

---

## 3. Dependency Direction and `unsafe` Boundary

```mermaid
flowchart BT
    CORE["dpissoff-core (#![forbid(unsafe_code)], No I/O)"]
    CLI["dpissoff-cli (dpissoff binary)"]
    FUZZ["fuzz/ (4 targets)"]
    SIM["testkit/dpi-sim"]

    CLI --> CORE
    FUZZ --> CORE
    SIM --> CORE
```

- **Strict Rule:** `dpissoff-core` may never contain `tokio`, `std::net`, `std::fs`, `libc`, or `rustix`.
- **`unsafe` Policy:** `#![forbid(unsafe_code)]` is preserved in both `dpissoff-core` and `dpissoff-cli`. Linux syscall adapters under `crates/dpissoff-cli/src/sys/` (`NETLINK_SOCK_DIAG`, `pidfd_open`, `getrlimit`, optional `setsockopt`) prefer `rustix`'s safe APIs to avoid direct `unsafe` in project source code; this choice does not guarantee that dependencies contain no `unsafe` internally. If `rustix` proves incompatible, falling back to `libc` / `unsafe` is not automatic; full MSRV (`1.85.0`) and `deny.toml` compatibility will be verified during M3 Part 2 dependency integration.

---

## 4. Component Responsibility and Behavior Contract

| Component / Module | Single Clear Responsibility | Security Boundary | Dependency Direction | Testability | Lifecycle | Error Behavior |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`dpissoff-core`** | Pure byte parsing (`tls`, `http`, `socks5`), SSRF/domain/strategy decision, and TOML schema validation. | Processes untrusted input under `#![forbid(unsafe_code)]`; zero OS/network access. | Pure `serde`/`toml`/`thiserror` (`std`) only. | Milliseconds via `cargo test` + `cargo fuzz` without I/O. | Stateless (in-memory per call). | Never panics; returns `ParseError`/`FailOpen` or `ValidationError`. |
| **`dpissoff-cli::main/cli`** | `euid == 0` rejection, `RLIMIT_NOFILE` check, CLI argument routing. | User input (`--` boundary) and root rejection (`REQ-V2-S01`). | `dpissoff-core`, `clap`/`lexopt`. | `TEST-V2-S01`, `TEST-V2-I04`, `TEST-V2-S06`. | Duration of command. | Deterministic exit codes (`0`–`6`). |
| **`dpissoff-cli::launcher`** | Single-instance check, `systemd-run --user --scope --slice=app.slice`, `pidfd` + `cgroup.events` monitoring. | Shell prohibited (`argv` exec); `--proxy-server` injected strictly as a flag. | `sys::pidfd`, `std::process::Command`. | Mock binary + `systemd --user` `TEST-V2-I05`. | From session start until target exit. | Exit `6` on conflict; `3` if `systemd` missing; cleans up on launch error. |
| **`dpissoff-cli::proxy/resolver`** | Ephemeral `:0` loopback listener, `sock_diag` UID verification, single-resolution DNS + SSRF rejection, quota management. | Cross-UID rejection (`REQ-V2-S02`) and SSRF/DNS rebinding prevention (`REQ-V2-S03`). | `dpissoff-core`, `tokio`, `sys::sock_diag`. | Localhost/multi-UID & SSRF integration tests. | Duration of session. | **Fail-closed** on `sock_diag` error; `0x02` on SSRF; `0x04` on DNS error. |
| **`dpissoff-cli::executor`** | `tokio::select!` initial data read, `tlsrec`/`split` writes, `copy_bidirectional`, and timeout management. | Fixed `16 KiB` buffer + `drop()`, FD leak prevention via `half_close`/`idle` timeouts. | `dpissoff-core`, `tokio`, `sys::sockopt`. | `TEST-V2-I02`, `TEST-V2-I03`, `TEST-V2-E01`. | Per-connection tokio task. | **Fail-open** relay on parse/timeout error; clean close on socket I/O error. |
| **`dpissoff-cli::session/doctor`** | Writing/pruning `$XDG_RUNTIME_DIR/dpissoff/sessions/*.json` (`0600`), `stop`, `status`, read-only `doctor`. | `0700`/`0600` permissions + PID reuse protection via PID+start-time matching (`REQ-V2-I03`). | `sys::pidfd`, `serde_json`. | `TEST-V2-R01..R05`, `TEST-V2-I07`. | Non-persistent runtime session lifetime. | Safely deletes stale file; never sends spurious `SIGTERM` on mismatch. |
| **`dpissoff-cli::sys`** | Linux syscall adapters for `NETLINK_SOCK_DIAG`, `/proc/net/tcp{,6}`, `pidfd_open`, `getrlimit`, optional `setsockopt`. | `#![forbid(unsafe_code)]` preserved in both crates; uses `rustix` safe API to reduce direct `unsafe` (does not guarantee absence of `unsafe` in dependencies). | `rustix` (sole preferred crate; no automatic `libc` fallback on incompatibility; MSRV/`deny` verified in M3 Part 2). | Unit + integration + `EXP-01`/`POC-07`. | Duration of call / `OwnedFd` lifetime. | Returns error (`Errno`); `sock_diag` errors are enforced fail-closed above. |

---

## 5. Intentionally Absent Structures (Prohibited in MVP)

- `crates/dpissoffd/`, `crates/dpissoff-ipc/`, `crates/dpissoff-helper/` (not created until Phase 7).
- `crates/dpissoff-desktop/` (GUI is deferred).
- `rustls` / `openssl` / `native-tls` (prohibited due to MITM ban and absence of DoH in MVP).
- `zbus` (D-Bus dependency is unnecessary).
