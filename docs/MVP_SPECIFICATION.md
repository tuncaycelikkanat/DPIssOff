# DPIssOff — MVP Specification (`v0.1`)

This document defines the user interface, configuration, and runtime contract of the `v0.1` MVP release. All requirement definitions map to the `REQ-V2-*` IDs in [PROJECT_SPECIFICATION.md](./PROJECT_SPECIFICATION.md).

---

## 1. MVP Goal and Boundary

The Architecture V2 MVP (`v0.1`) implements a **daemonless, rootless, session-based CLI/launcher + per-session ephemeral SOCKS5 proxy** architecture (`ADR-V2-002`):
- Each `dpissoff run <profile>` command opens an isolated SOCKS5 proxy in its own process (or a background child process with `--detach`), launches the application under `systemd-run --user --scope --slice=app.slice`, and tracks the application's lifecycle.
- There is no persistent background service (`dpissoffd`), IPC crate (`dpissoff-ipc`), `dpissoff-helper`, `nftables` rule, or `root`/`sudo` step (`REQ-V2-S01`).

---

## 2. CLI Contract (`dpissoff`)

| Command | Status | Description |
| :--- | :---: | :--- |
| `dpissoff run <profile> [--detach] [-- <extra_args...>]` | **MUST** (`--detach` **SHOULD**) | Validates the profile, checks for single-instance conflicts, opens an ephemeral SOCKS5 listener, and launches the application inside a `systemd` user scope (`REQ-V2-F02`, `REQ-V2-F09`). |
| `dpissoff stop <profile\|session-id>` | **MUST** | Sends `SIGTERM` to the running session process (or stops its scope) and waits for clean termination (`REQ-V2-F10`). |
| `dpissoff status [--json]` | **MUST** (`--json` **SHOULD**) | Reads `$XDG_RUNTIME_DIR/dpissoff/sessions/*.json`, prunes dead records via `pidfd`/start-time, and lists active sessions (`REQ-V2-F10`, `REQ-V2-F11`). |
| `dpissoff profile list\|show\|new\|validate\|rm <name>` | **MUST** (`edit` **COULD**) | Manages profiles under `~/.config/dpissoff/profiles/` and performs schema validation (`REQ-V2-F01`, `REQ-V2-F11`). |
| `dpissoff doctor [--json] [--redact]` | **MUST** (`--json`/`--redact` **SHOULD**) | Read-only diagnostics: `euid != 0`, `systemd --user`, `cgroup v2`, `RLIMIT_NOFILE`, `systemd-resolved` warning, config permissions (`REQ-V2-F11`). |

### Exit Codes (`REQ-V2-F11`)
- **`0`:** Success (target application exited normally or command completed).
- **`1`:** General runtime error (or `euid == 0` rejection / bind failure).
- **`2`:** CLI argument or usage error.
- **`3`:** `systemd --user` / `systemd-run` or `cgroup v2` runtime environment unavailable.
- **`4`:** *Reserved (for Phase 7 privileged helper missing/unauthorized state).*
- **`5`:** `config.toml` or profile TOML validation error (missing binary, non-absolute `exec`, invalid field).
- **`6`:** Target application is already running outside a DPIssOff scope (single-instance conflict) or an active DPIssOff session already exists for the same profile.

---

## 3. Configuration, Profile, and Runtime Schemas

### 3.1 User Configuration (`~/.config/dpissoff/config.toml`)

| Field | Type | Default | Mandatory Validation Rule |
| :--- | :--- | :--- | :--- |
| `version` | `u32` | `1` | Only `1` is accepted. |
| `bind_v4` | `Ipv4Addr` | `127.0.0.1` | Loopback only (`127.0.0.0/8`); `0.0.0.0` is rejected (`REQ-V2-S02`). |
| `enable_ipv6` | `bool` | `true` | If `true`, opens an additional `[::1]:0` listener (`REQ-V2-F05`). |
| `bind_v6` | `Ipv6Addr` | `::1` | `::1` only; `::` is rejected (`REQ-V2-S02`). |
| `max_connections` | `usize` | `256` | `1..=1024`; checked against `RLIMIT_NOFILE` at startup (`REQ-V2-S06`). |
| `socks5_handshake_timeout_ms` | `u64` | `5000` | `500..=15000`. |
| `dns_timeout_ms` | `u64` | `5000` | `500..=15000`. |
| `upstream_connect_timeout_ms` | `u64` | `10000` | `1000..=30000`. |
| `initial_peek_timeout_ms` | `u64` | `2000` | `200..=10000` (`REQ-V2-F07`). |
| `half_close_timeout_ms` | `u64` | `30000` | `5000..=120000` (`REQ-V2-F07`). |
| `idle_timeout_ms` | `u64` | `300000` | `10000..=3600000` (`0` is not disallowed but disabled by default). |
| `allow_private_destinations` | `bool` | `false` | Default `false` blocks all private/loopback destinations (`REQ-V2-S03`). |
| `log_level` | `String` | `"info"` | `error \| warn \| info \| debug \| trace` (`REQ-V2-S07`). |

*Note:* The fixed `listen_v4 = 127.0.0.1:47010` / `listen_v6` fields from V1 have been completely removed; ports are always assigned ephemerally by the kernel via `:0` (`REQ-V2-F03`).

### 3.2 Application Profile (`~/.config/dpissoff/profiles/<name>.toml`)

```toml
version = 1
name = "discord"
exec = "/usr/bin/discord"
args = []
kind = "chromium"         # "chromium" | "generic"
domains = [
  "discord.com",
  "*.discord.com",
  "gateway.discord.gg",
  "cdn.discordapp.com",
  "media.discordapp.net",
  "*.discord.media"
]
strategies = ["tlsrec:1+sni", "split:2"]
ports = [80, 443]
# Optional: helper lockfile path for single-instance detection
# lockfile = "$XDG_CONFIG_HOME/discord/SingletonLock"
```

**Profile Validation Rules (`REQ-V2-F01`, `REQ-V2-S05`):**
- `name`: `^[a-z0-9][a-z0-9-]{0,31}$`.
- `exec`: Must be an absolute path starting with `/`, exist on disk, and be executable; shell metacharacters or space-separated embedded arguments are rejected (`args` array is separate).
- `kind`: In MVP, `"chromium"` (automatically injects `--proxy-server`) or `"generic"` (provides only scope + proxy port info; user can pass custom arguments).
- `ports`: Cannot be empty; each port must be in `1..=65535` (`REQ-V2-S03`).
- `strategies`: Only MVP-supported `split:<pos>` (`pos` = `sni`, `sni+N`, `1..=16384`) and `tlsrec:<pos>` (`1+sni`, etc.) are accepted; `mss:<n>` may be accepted as an optional `COULD` (logs a performance warning if enabled); unknown strategies are rejected with `exit 5`.
- If the configuration directory or files are group- or world-writable (`mode & 0o022 != 0`), an explicit security warning is emitted at startup (`REQ-V2-S05`).

### 3.3 Runtime Session Metadata (`$XDG_RUNTIME_DIR/dpissoff/sessions/<session-id>.json`)

Directory is created with `0700` permissions and session JSON files with `0600` (`REQ-V2-I02`):
- Fields: `version`, `session_id` (`8hex`), `profile_name`, `dpissoff_pid`, `dpissoff_start_time_ticks`, `scope_unit`, `app_pid`, `app_start_time_ticks`, `listen_v4`, `listen_v6`, `started_at_unix`.
- `dpissoff status` / `stop` reads these files; if the `/proc/<dpissoff_pid>/stat` start-time mismatches, the PID is assumed reused and the stale JSON is deleted (`REQ-V2-F10`, `REQ-V2-I03`).

---

## 4. SOCKS5 Listener and Desync Executor Behavior

1. **Connection Acceptance & Peer UID Verification (`REQ-V2-S02`):**
   - After `accept()`, the connection's `local_addr` / `peer_addr` 4-tuple is retrieved.
   - `NETLINK_SOCK_DIAG` (`SOCK_DIAG_BY_FAMILY`, exact 4-tuple) is queried; if netlink fails, `/proc/net/tcp` or `/proc/net/tcp6` fallback is read.
   - If `idiag_uid == geteuid()` cannot be verified (including on error), the connection is closed immediately (**fail-closed**).
2. **SOCKS5 (`RFC 1928`, `REQ-V2-F03`):**
   - Only `NO AUTH` (`0x00`) and `CONNECT` (`0x01`) are supported; other methods receive `0xFF`, and `BIND`/`UDP ASSOCIATE` commands receive `0x07`.
3. **SSRF, Port Policy, and DNS (`REQ-V2-F08`, `REQ-V2-S03`):**
   - If the requested port is not in the profile `ports` list, it is rejected with `0x02`.
   - `ATYP 0x01`/`0x04` IPs are checked directly; `ATYP 0x03` domains are resolved once via `getaddrinfo` (`Semaphore(16)`), the **resolved IPs** are checked, and the connected IP is never re-resolved (DNS rebinding protection).
   - `::ffff:0:0/96` IPv4-mapped IPv6 addresses are unwrapped to IPv4 and checked against the same SSRF CIDR filter.
4. **Initial Data Inspection and Desync (`REQ-V2-F06`, `REQ-V2-F07`):**
   - After upstream TCP `connect()` succeeds, a temporary `16 KiB` buffer is allocated within the `max_handshakes = 64` quota (`TCP_NODELAY=1` is set).
   - Within `initial_peek_timeout` (`2000 ms`), `tokio::select!` waits simultaneously for initial client data and any **server-speaks-first** banner from upstream.
   - If upstream speaks first, or client data cannot be parsed / times out / domain is not in `domains`, the read bytes are relayed unmodified (`fail-open`).
   - If `domains` matches, the `dpissoff-core` write plan (`tlsrec` / `split`) is applied.
   - Immediately upon handshake completion, the `16 KiB` buffer is `drop()`ped; bidirectional relay runs with `half_close_timeout = 30s` and `idle_timeout = 300s`.

---

## 5. Logging and Privacy Policy (`REQ-V2-S07`)

- **Default `INFO`:** Logs only session start/stop events, ephemeral ports, and aggregate counter summaries; **does not log target domains or IPs**.
- **`DEBUG` / `TRACE` Warning:** When `DEBUG` is enabled, an explicit warning is emitted that target SNI/Host and IPs may appear on screen; passwords, tokens, cookies, HTTP bodies, WebSocket messages, or raw `ClientHello` dumps are never logged at any level.
- **`--redact`:** Masks `$HOME`, `$USER`, `hostname`, private IPs, and non-profile domain names.

---

## 6. MVP (`v0.1`) Acceptance Gate (Definition of Done)

The MVP (`v0.1`) is considered Release Ready when all of the following conditions are met:
1. The Phase 1 PoC gate (`13 PASS`, `4 PARTIAL`, `0 FAIL`) is complete; `OQ-08` (`MIT OR Apache-2.0`) is approved and Phase 2 Freeze (`G1`–`G6`) is closed.
2. `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo deny check` pass with zero errors (`REQ-V2-S08`).
3. All MVP rootless tests in [TEST_STRATEGY.md](./TEST_STRATEGY.md) (`TEST-V2-U01..U06`, `TEST-V2-F01..F04`, `TEST-V2-I01..I08`, `TEST-V2-E01..E06`, `TEST-V2-S01`, `TEST-V2-S03..S09`, `TEST-V2-R01..R05`, `TEST-V2-P01..P05`) are green.
4. **Pre-Alpha Mandatory Security Gate (`POC-07` / `TEST-V2-S02-VM`):** Cross-UID access denial must be verified in a real multi-user VM environment (`UID 1000 vs UID 1001`, `NETLINK_SOCK_DIAG` fail-closed, `/proc` fallback, and `hidepid=2`). *(Until this test passes, cross-UID protection is not considered verified and no Alpha release will be cut.)*
5. **Application Integration Verification (Milestone 7):** Deferred `POC-01` (`/usr/bin/discord` wrapper), `POC-02` (Discord Electron/Node/updater/UDP stack), and `POC-09` (real Electron async DNS) checks must be completed; the `discord.toml` profile must strictly align with the boundaries in [DISCORD_COMPATIBILITY.md](./DISCORD_COMPATIBILITY.md) (no claim of full Discord or UDP voice support).
