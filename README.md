# DPIssOff

> **Mind your own packets.**  
> *Application-selective, rootless DPI circumvention for Linux.*

> [!NOTE]
> **Status (`0.1.0-dev` on `develop`):** Core proxy, desync strategy engine (`tlsrec` / `split` with automatic fallback and ECH GREASE handling), dual SOCKS5 + HTTP `CONNECT` listener, `systemd-run --user` launcher (`--detach` / `stop`), CLI profile management, and `packaging/profiles/discord.toml` are implemented and verified (`172/172` workspace tests passing).  
> **Alpha / Production Release:** `NO-GO` — multi-user VM validation (`TEST-V2-S02-VM`), shaped `100 Mbit/s` throughput testing (`TEST-V2-P03`), and release packaging checks (`namcap`, release checksums) remain open.

---

## Overview

**DPIssOff** is a Linux-native, **application-selective** DPI (Deep Packet Inspection) circumvention tool built in Rust (targeting Arch Linux `x86_64`, `systemd`, `cgroup v2`).

Under **Architecture V2**, the MVP (`v0.1`) is **rootless, daemonless, and session-scoped**:

- **Application-Selective:** Unselected applications, system services, and system-wide DNS/firewall settings are left untouched.
- **Per-Session Ephemeral Proxy:** Each `dpissoff run <profile>` session binds an isolated loopback listener (`127.0.0.1:0`) supporting both SOCKS5 and HTTP `CONNECT`, launches the target application via `systemd-run --user`, and cleans up all resources on exit or `stop`.
- **Stream-Level Desync:** Applies `tlsrec` and `split` segmentation (with lock-free automatic fallback across configured strategies) only to destinations matching the profile's `domains` and `ports` allowlists. Non-matching or unrecognized traffic is relayed untouched (fail-open).
- **Safe Rust & Strict Boundaries:** `#![forbid(unsafe_code)]` across both `dpissoff-core` (zero I/O) and `dpissoff-cli`, `NETLINK_SOCK_DIAG` peer UID verification (fail-closed), SSRF/DNS-rebinding protection, and bounded resource quotas.

### Non-Goals

- **Not a VPN or anonymity tool:** Does not mask your IP address or route traffic through external servers.
- **No TLS MITM:** Never generates, installs, or modifies certificates or decrypts TLS payloads.
- **Zero telemetry:** Collects and transmits nothing; operational logs redact secrets and suppress destination details by default.
- **No privileged changes in MVP:** No persistent daemon, SUID helpers, `nftables`/firewall rules, or system DNS edits.

---

## Architecture Summary

```mermaid
flowchart LR
    CLI["dpissoff run &lt;profile&gt;"] -->|"argv + --proxy-server"| SCOPE["systemd --user scope/service (app.slice)"]
    SCOPE -->|"Loopback Ephemeral SOCKS5 / HTTP CONNECT :0"| PROXY["dpissoff Session Proxy (Rootless)"]
    PROXY -->|"NETLINK_SOCK_DIAG UID + SSRF Filter"| CORE["dpissoff-core (Parsers + Strategy Plan)"]
    CORE -->|"tlsrec / split or Fail-Open"| NET["Upstream"]
    OTHER["Other Applications"] -->|"Direct (Untouched)"| NET
```

---

## Quick Start

### Build & Verify

- **Rust:** Edition `2024`, MSRV **`1.85.0`** ([Cargo.toml](./Cargo.toml), [rust-toolchain.toml](./rust-toolchain.toml))

```bash
# Quality & security gates
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo +1.85.0 test --workspace --locked
cargo deny check

# Release build
cargo build --workspace --release --locked
```

### CLI Usage

```bash
# Check environment readiness (read-only)
./target/release/dpissoff doctor

# Install or create a profile (example: packaging/profiles/discord.toml)
./target/release/dpissoff profile list
./target/release/dpissoff profile show discord
./target/release/dpissoff profile validate discord

# Launch an application in a detached session and manage it
./target/release/dpissoff run discord --detach
./target/release/dpissoff status
./target/release/dpissoff stop discord
```

Available subcommands: `run [--detach] [--json]`, `stop [--json]`, `status [--json]`, `doctor [--json] [--redact]`, `config validate`, and `profile {list, show, new, validate, rm}`.

---

## Known Limitations (MVP)

- **Launcher-first:** Attaching to an already-running process is not supported; launch the target through `dpissoff run`.
- **Proxy-aware TCP clients:** MVP intercepts TCP flows from applications honoring `--proxy-server` (or opt-in `proxy_env` for `HTTPS_PROXY`/`HTTP_PROXY`). Unproxied subprocesses or non-proxy-aware apps are outside MVP scope.
- **TCP only:** UDP traffic (such as Discord voice/video/screen share) is not proxied in MVP.
- **Same-UID trust boundary:** `NETLINK_SOCK_DIAG` blocks connections from other Linux users (`UID != euid`), but does not isolate processes running under the same UID.

---

## Documentation

The canonical architecture reference is **[docs/](./docs/README.md)** (`Architecture V2`):

- **Specifications:** [docs/README.md](./docs/README.md) · [docs/PROJECT_SPECIFICATION.md](./docs/PROJECT_SPECIFICATION.md) · [docs/MVP_SPECIFICATION.md](./docs/MVP_SPECIFICATION.md)
- **Architecture & Layout:** [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md) · [docs/REPOSITORY_STRUCTURE.md](./docs/REPOSITORY_STRUCTURE.md) · [docs/adr/README.md](./docs/adr/README.md)
- **Security & Isolation:** [docs/SECURITY.md](./docs/SECURITY.md) · [docs/THREAT_MODEL.md](./docs/THREAT_MODEL.md) · [docs/APP_ISOLATION.md](./docs/APP_ISOLATION.md)
- **Testing, Benchmarks & Roadmap:** [docs/TEST_STRATEGY.md](./docs/TEST_STRATEGY.md) · [docs/BENCHMARK_EVIDENCE.md](./docs/BENCHMARK_EVIDENCE.md) · [docs/DEVELOPMENT_ROADMAP.md](./docs/DEVELOPMENT_ROADMAP.md) · [docs/ARCHITECTURE_FREEZE.md](./docs/ARCHITECTURE_FREEZE.md)
- **Contributing & Rules:** [CONTRIBUTING.md](./CONTRIBUTING.md) · [AGENTS.md](./AGENTS.md)
- **Historical Audit Archive (Read-Only):** [audit/AUDIT_REPORT.md](./audit/AUDIT_REPORT.md) *(V1 audit archive; not active architecture guidance.)*

---

## Legal & License

- **Responsibility:** Using network filtering circumvention tools may be subject to local regulations; the user assumes all legal responsibility (`OQ-15`).
- **License:** Dual-licensed under **`MIT OR Apache-2.0`** ([LICENSE-MIT](./LICENSE-MIT), [LICENSE-APACHE](./LICENSE-APACHE)). Contributions are accepted under the same terms unless explicitly stated otherwise ([CONTRIBUTING.md](./CONTRIBUTING.md)).
