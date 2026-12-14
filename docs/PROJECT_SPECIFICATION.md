# DPIssOff — Project and Requirement Specification (`PROJECT_SPECIFICATION`)

This document defines the project identity, immutable principles, MVP Scope Contract, and the **sole canonical definition** of all `MUST` requirements (`REQ-V2-*`) for DPIssOff Architecture V2. All other `docs/` files reference these IDs without duplicating requirements.

---

## 1. Project Identity and Immutable Principles

- **Project Name:** DPIssOff (*"Mind your own packets."*)
- **Description:** Application-Selective DPI Circumvention for Linux
- **Repository / CLI:** `dpissoff`
- **Target Platform:** Arch Linux (`x86_64`, `systemd`, `cgroup v2`, Wayland/X11)
- **Language and Runtime:** Rust (`stable`, `tokio` `current_thread` + `max_blocking_threads(16)` — `ADR-V2-001` `ACCEPTED`)
- **Initial Interface:** CLI (`dpissoff`)
- **Initial Use Case:** Discord (TCP/TLS components — a profile-based modular Linux networking tool, not a temporary "Discord-only" patch)
- **External Servers / Telemetry / TLS MITM:** **None / Prohibited** (`ADR-V2-009`)

### Immutable Principles
1. **Application-first (Selective Intervention):** Network settings, DNS, and traffic of unselected applications are never modified.
2. **No MITM & Zero Telemetry (`ADR-V2-009`):** No TLS certificates are generated, no encrypted content is decrypted, and no data is sent to external servers.
3. **Rootless & Non-invasive MVP:** The main tool does not run with root privileges and does not modify system firewalls, routing, DNS, or persistent system services.
4. **Loopback-only & Bounded Resources:** All local listeners bind exclusively to loopback (`127.0.0.1` / `::1`) and enforce fixed memory/FD/timeout bounds.
5. **Fail-open Parser & Honest Failures:** Unknown or malformed protocol streams are relayed unmodified; unsupported scenarios are reported to the user with clear exit codes rather than hidden.

---

## 2. MVP (`v0.1`) Scope Contract

Each feature is assigned one of 5 statuses: **`MUST`**, **`SHOULD`**, **`COULD`**, **`DEFERRED`** (Phase 7), **`OUT OF SCOPE`**.

| Feature / Area | V2 MVP Status | Brief Rationale and Boundary |
| :--- | :---: | :--- |
| **Application selection** | **MUST** | Selection via explicit profile file (`<name>.toml`) with an absolute binary path (`REQ-V2-F01`). |
| **Application launcher** | **MUST** | Shell-less `argv` execution and `--proxy-server` injection via `dpissoff run <profile>` (`REQ-V2-F02`). |
| **Application profiles** | **MUST** | Independent per-profile `domains`, `strategies`, `ports`, and validation (`REQ-V2-F01`, `REQ-V2-F11`). |
| **Multiple concurrent sessions** | **MUST** | Each session opens an isolated ephemeral port pair in its own process (`REQ-V2-F04`). |
| **SOCKS5** | **MUST** | `RFC 1928` `NO AUTH` + `CONNECT` (`ATYP 0x01`, `0x03`, `0x04`); `BIND`/`UDP ASSOCIATE` rejected with `0x07` (`REQ-V2-F03`). |
| **TCP connections** | **MUST** | Stream desync (`split`, `tlsrec`), server-speaks-first (`select!`), half-close/idle timeouts (`REQ-V2-F06`, `REQ-V2-F07`). |
| **IPv4** | **MUST** | `127.0.0.1:0` listener, SOCKS5 IPv4, `AF_INET` upstream & `sock_diag` (`REQ-V2-F05`). |
| **IPv6** | **MUST** | `[::1]:0` listener (configurable, enabled by default), SOCKS5 IPv6, `AF_INET6` upstream & `sock_diag` (`REQ-V2-F05`). |
| **DNS** | **MUST** | Remote DNS delegated to system resolver (`getaddrinfo`); system DNS is untouched (`REQ-V2-F08`). |
| **Child process management** | **MUST** | Process grouping via `systemd-run --user --scope --slice=app.slice` + `pidfd`/`cgroup.events` tracking (`REQ-V2-F09`). |
| **Session teardown** | **MUST** | Clean termination and runtime metadata removal on `SIGTERM`/`SIGINT`/`dpissoff stop` (`REQ-V2-F10`). |
| **Crash recovery** | **MUST** | Cleanup of stale runtime metadata (`sessions/*.json`) via PID+starttime on the next `status`/`run`/`stop` after a session crash (`REQ-V2-F10`). |
| **Resource quotas** | **MUST** | Bounds on connections, FDs, buffers, `max_blocking_threads`, DNS concurrency, and timeouts (`REQ-V2-S06`). |
| **Log management** | **MUST** | `stderr` / `journald` compatibility, secret logging prohibition, `DEBUG` warning (`REQ-V2-S07`). |
| **Configuration validation** | **MUST** | Strict TOML schema, absolute `exec`, port range, rejection of unknown strategies (`REQ-V2-F11`). |
| **Application compatibility (Chromium/Electron)** | **MUST** | Chromium/Electron TCP streams supporting `--proxy-server` (`REQ-V2-F02`; real `Chromium 158` verified in `POC-02`/`POC-09`; live Discord/Electron verification deferred to Milestone 7). *(Non-proxy-flag/Node leaks are outside MVP scope.)* |
| **JSON output, `--detach`, `--redact`** | **SHOULD** | `status --json`, `doctor --json`, `run --detach`, `doctor/logs --redact`, TR+EN docs. |
| **`mss` (`TCP_MAXSEG`), `profile edit`** | **COULD** | `mss` is an optional disabled-by-default strategy due to permanent throughput degradation risk; `profile edit`. |
| **UDP (Voice / Video / QUIC desync)** | **DEFERRED** | Phase 7 (`A3` / `NFQUEUE` research); UDP flows are untouched in MVP. |
| **GUI (`DPIssOff Desktop`)** | **DEFERRED** | Phase 7 (post-`v1.0`); UI burden avoided until the core engine matures. |
| **Always-on Daemon (`dpissoffd`) & IPC** | **DEFERRED** | Phase 7; unnecessary complexity for single-session management in MVP (`ARCH-003`). |
| **Privileged Helper (`nftables` A2)** | **DEFERRED** | Phase 7; decision after `POC-02` for transparent capture of Node/updater/Firefox. |
| **Global Mode (Per-user opt-in)** | **DEFERRED** | Phase 7 (`v1.0` candidate feature). |
| **TLS MITM / Telemetry / Live `attach`** | **OUT OF SCOPE** | Permanently prohibited (`ADR-V2-009`, `sk_cgrp_data` kernel constraint). |
| **Same-UID local process auth** | **OUT OF SCOPE** | Cannot be enforced within the Linux UID trust boundary (`AUDIT_REMEDIATION.md` §1.1). |

> [!NOTE]
> **Explicit Product Limitation:** The MVP (`v0.1`) guarantees not altering network settings of unselected applications (`REQ-V2-I01`), but cannot prevent child processes of the selected application that ignore `--proxy-server` (Node.js core modules, external updaters, UDP media) or other local processes under the same UID from discovering and connecting to the loopback port.

---

## 3. Canonical `MUST` Requirements (`REQ-V2-*`)

### 3.1 Functional Requirements (`REQ-V2-F01`..`REQ-V2-F11`)

| ID | Expected Behavior | Boundaries | Acceptance Criteria | Verification Test | Failure Behavior |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `REQ-V2-F01` | Target application selection via user-defined `config.toml` and `profiles/<name>.toml`. | Name `^[a-z0-9][a-z0-9-]{0,31}$`; `exec` absolute path; max `1` active session/profile (default). | Valid profile loads; missing/malformed fields rejected. | `TEST-V2-U04`, `TEST-V2-I06` | Exit code `5` and clear message identifying the invalid field. |
| `REQ-V2-F02` | `dpissoff run <profile>` launches target directly via `argv`; when `kind = "chromium"`, injects `--proxy-server` and `--proxy-bypass-list=<-loopback>`/localhost. | No shell; no env proxy (`ALL_PROXY`); Node/native UDP may ignore the flag. | Target process starts inside `systemd` scope; Chromium traffic reaches proxy. | `POC-01`, `POC-02`, `TEST-V2-I05`, `TEST-V2-S05` | If scope or binary fails to start, listener closes and exits with `1` or `5`. |
| `REQ-V2-F03` | Each `dpissoff run` session opens an ephemeral loopback SOCKS5 `CONNECT` listener (`127.0.0.1:0` / `[::1]:0`) in its own process. | Only `NO AUTH` (`0x00`) and `CONNECT` (`0x01`); `BIND`/`UDP ASSOCIATE` returns `0x07`. | Bind with port `0` succeeds; `UDP ASSOCIATE` receives `0x07`. | `TEST-V2-I01`, `TEST-V2-F04` | On bind error, exits with code `1` before starting session. |
| `REQ-V2-F04` | Multiple independent application sessions (`discord`, `appB`) run concurrently without conflict. | Each session holds a separate ephemeral port pair and in-memory profile context. | Two parallel profiles do not mix `domains`/`strategies` policies. | `POC-04`, `TEST-V2-E02` | If profile is already active, conflicting second instance is not started (exit `6` or warning). |
| `REQ-V2-F05` | IPv4 and IPv6 work equivalently: dual-stack listener, SOCKS5 `ATYP 0x01/0x03/0x04`, `AF_INET`/`AF_INET6` upstream, and `sock_diag`. | If host lacks IPv6 loopback, IPv6 listener can be disabled via config or degrades with warning. | In `netns` lab, IPv4 (`10.200.x`) and IPv6 (`fd00:x`) bypass pass. | `POC-08`, `TEST-V2-E04` | If one family fails, SOCKS5 returns appropriate error code (`0x04`/`0x05`); the other family continues working. |
| `REQ-V2-F06` | `#![forbid(unsafe_code)]`, I/O-free TLS `ClientHello`/SNI/ECH, HTTP/1.x `Host`, and SOCKS5 parsers run inside `dpissoff-core`. | Max `16 KiB` initial packet inspection; heap overflow and `unwrap`/`expect` prohibited. | Zero panics/OOM across all unit tests and 4 fuzz targets. | `POC-16`, `TEST-V2-U01..U03`, `TEST-V2-F01..F04` | Parse error returns `FailOpen` decision to upper layer; process never crashes. |
| `REQ-V2-F07` | Applies `split` / `tlsrec` to matching `domains` flows; also listens to upstream on initial read (`tokio::select!`); enforces `half_close_timeout=30s` and `idle_timeout=300s`. | Does not wait `2 s` on server-speaks-first flows; frames only `ClientHello`/HTTP headers. | Bypass against `dpi-sim` (`stateless`); server-first `< 50 ms`; half-close closes at `30 s`. | `POC-10`, `POC-11`, `POC-16`, `POC-17`, `TEST-V2-I02..I03`, `TEST-V2-E01` | On parse error or `2 s` peek timeout, read raw bytes are relayed unmodified. |
| `REQ-V2-F08` | SOCKS5 `ATYP 0x03` hostnames are resolved via system `getaddrinfo`; system DNS files are untouched. | `Semaphore(16)` and `max_blocking_threads(16)`; `5 s` DNS timeout. | Hostnames resolve to IPv4/IPv6; `/etc/resolv.conf` unchanged. | `POC-09`, `POC-12`, `TEST-V2-I01` | On resolution failure/timeout, returns SOCKS5 `Host unreachable` (`0x04`). |
| `REQ-V2-F09` | Target starts inside `systemd-run --user --scope --slice=app.slice --unit=dpissoff-<profile>-<8hex>.scope`; `pidfd` + `cgroup.events` monitored; single-instance checked via `canonicalize` + `cmdline`/lockfile. | Requires `systemd --user`; AppImage `/tmp/.mount_*` exception documented. | Child processes stay in same scope; externally running instance rejected with `exit 6`. | `POC-01`, `POC-03`, `TEST-V2-I05`, `TEST-V2-E03` | If an instance is already running, exit code `6`; if `systemd --user` unavailable, exit code `3`. |
| `REQ-V2-F10` | On `dpissoff stop`, `SIGTERM`, `SIGINT`, or target exit, session resources close with `1 s` drain grace and runtime JSON is deleted; dead crash-leftover records are pruned. | Cannot self-clean on `SIGKILL`; next CLI command cleans dead metadata. | No lingering process/port/runtime file after stop; stale record auto-deleted. | `POC-14`, `POC-15`, `TEST-V2-R01..R05`, `TEST-V2-E05` | After grace expires, remaining sockets close, scope stops, and runtime file is removed. |
| `REQ-V2-F11` | `dpissoff` CLI (`run`, `stop`, `status`, `profile`, `doctor`) provides deterministic exit codes (`0`–`6`) and TOML validation. | `doctor` performs read-only diagnostics only; modifies no system settings. | All subcommands and `0`–`6` exit codes pass integration tests. | `TEST-V2-I04`, `TEST-V2-I06`, `TEST-V2-I07` | Exit code `2` on invalid CLI argument, `5` on malformed config/profile. |

### 3.2 Security and Privacy Requirements (`REQ-V2-S01`..`REQ-V2-S08`)

| ID | Expected Behavior | Boundaries | Acceptance Criteria | Verification Test | Failure Behavior |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `REQ-V2-S01` | Checks `euid == 0` at startup and exits immediately; makes no capability, firewall, routing, or persistent service changes. | User-space privileges only. | Execution as root (`euid == 0`) deterministically rejected. | `TEST-V2-S01` | Prints error message and exits with code `1` without doing work. |
| `REQ-V2-S02` | Listener binds loopback only (`0.0.0.0`/`::` rejected) and verifies `idiag_uid == geteuid()` on every connection via `NETLINK_SOCK_DIAG` (`/proc/net/tcp{,6}` fallback). | Does not isolate same-UID processes (cross-UID boundary only). | Different UID rejected; on lookup failure, connection closes **fail-closed**. | `POC-07`, `TEST-V2-S02` | On UID mismatch or lookup error, socket is closed without handshake. |
| `REQ-V2-S03` | Single-resolution SSRF & DNS rebinding protection: rejects loopback, link-local (`169.254/16`), RFC1918, CGNAT (`100.64/10`), ULA (`fc00::/7`), `fe80::/10`, private IPv4 inside `::ffff:0:0/96`, and destinations outside profile `ports`. | `allow_private_destinations` defaults to `false`. | Pre-DNS and post-DNS private IPs and out-of-policy ports are blocked. | `POC-06`, `TEST-V2-S03` | Returns SOCKS5 `Connection not allowed by ruleset` (`0x02`) and opens no socket. |
| `REQ-V2-S04` | Zero TLS MITM and zero telemetry (`ADR-V2-009`). | Client cryptography is untouched. | MVP binaries contain no `rustls`/`openssl` crates and no external telemetry calls. | `TEST-V2-S08`, `TEST-V2-S09` | CI `cargo-deny` rejects prohibited TLS/telemetry crates. |
| `REQ-V2-S05` | `sh -c` prohibited; executed via `argv` only; `exec` must be an absolute path; user args after `--` safely separated; loose file permissions trigger warning. | Direct `argv` passthrough only in wrapper scripts. | `exec` with shell metacharacters rejected; argument injection prevented. | `TEST-V2-U04`, `TEST-V2-S05`, `TEST-V2-S06` | Invalid `exec` exits with `5`; `--` boundary violation exits with `2`. |
| `REQ-V2-S06` | Session quotas: `max_connections` (default `256`, max `1024`), startup `RLIMIT_NOFILE` check, `drop()` of `16 KiB` peek buffer before relay, `max_blocking_threads(16)`, all timeouts. | Under load, new connections are rejected in a controlled manner. | No panic/OOM at quota saturation; FD and RAM stay within budget. | `POC-12`, `POC-13`, `TEST-V2-S07`, `TEST-V2-P01..P05` | When quota is full, new connection is rejected immediately; on timeout, socket closes. |
| `REQ-V2-S07` | Default `INFO` logs omit domain/IP; passwords, tokens, cookies, payloads are never logged even at `TRACE`; `DEBUG` prints a warning; `--redact` supported. | `dpissoff` does not manage its own disk log files (`stderr`/`journald`). | Zero token/payload leakage in logs; `--redact` masks IPs/user. | `TEST-V2-S08`, `TEST-V2-I07` | Test fails if sensitive fields are detected. |
| `REQ-V2-S08` | `Cargo.lock` (`--locked`), minimal features, and `cargo-deny check` (`advisories`, `licenses`, `bans`, `sources`) are mandatory in CI. | Stable toolchain except nightly `cargo-fuzz`. | `cargo deny check` passes with zero violations. | `TEST-V2-S09` | CI pipeline halts build/release gate. |

### 3.3 Application Isolation Requirements (`REQ-V2-I01`..`REQ-V2-I03`)

| ID | Expected Behavior | Boundaries | Acceptance Criteria | Verification Test | Failure Behavior |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `REQ-V2-I01` | Network settings and packet-level traffic of unselected applications remain unchanged. | If a newly spawned browser via `xdg-open` lands in the same scope, that is an edge case in `APP_ISOLATION.md`. | Observable application selectivity: unselected process connects directly to target with zero proxy/env mutation, proxy accepts zero connections, payload SHA-256 preserved (`TEST-V2-E01` revised). | `POC-05`, `TEST-V2-E01`, `TEST-V2-E02` | Test fails if isolation leakage occurs. |
| `REQ-V2-I02` | Processes of other Linux users (`UID != geteuid()`) cannot connect to the session proxy or access runtime files. | Does not cover same-UID processes. | Runtime dir `0700`/file `0600` and `NETLINK_SOCK_DIAG` reject foreign UID. | `POC-07`, `TEST-V2-S02` | Foreign UID connection is dropped immediately. |
| `REQ-V2-I03` | On PID reuse, the wrong process is not tracked or killed; upon session termination, new connections return directly to normal. | If proxy crashes, existing app flows fail closed naturally. | `pidfd` + start-time check avoids sending `SIGTERM` to a spoofed PID; post-stop flows pass directly. | `POC-03`, `POC-14`, `TEST-V2-E05`, `TEST-V2-E06` | On PID identity mismatch, process is not signaled; only stale metadata is deleted. |
