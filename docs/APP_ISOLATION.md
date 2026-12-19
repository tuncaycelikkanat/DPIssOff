# DPIssOff — Application Isolation and Lifecycle (`APP_ISOLATION`)

This document defines the isolation guarantees the V2 MVP can and cannot actually provide, the distinction between process grouping and network capture, and the exact behavior across 15 lifecycle scenarios.

---

## 1. Process Grouping vs. Network Isolation (Fundamental Distinction)

> [!IMPORTANT]
> **`systemd` scopes do not provide network isolation (`ISO-01`, `VERIFIED BY SOURCE` / `VERIFIED BY EXPERIMENT` `EXP-04`).**  
> Within the MVP (`v0.1`), `systemd-run --user --scope --slice=app.slice` manages only the **process group** of the target application and its `fork`/`clone` children (bulk `stop`, resource tracking, process tree). Routing traffic to the SOCKS5 proxy is performed solely by the `--proxy-server` CLI flag; any child process that ignores this flag goes directly to the kernel network stack.

### MVP Status of the 5 Guarantees (Consistent with `AUDIT_REMEDIATION.md` §1.1)

| Guarantee | MVP V2 Status | Technical Basis and PoC Evidence |
| :--- | :---: | :--- |
| 1. Unselected applications' network settings remain unmodified (`REQ-V2-I01`) | **PROVIDED** | System proxy, `ALL_PROXY`/`HTTPS_PROXY` env, `/etc/resolv.conf`, and firewall remain unchanged (`POC-05` `PASS`). *(However, preventing an unselected same-UID process from discovering the port and connecting to the proxy is not guaranteed; see [SECURITY.md](./SECURITY.md).)* |
| 2. Supported connections of the selected application are processed (`REQ-V2-F02`, `REQ-V2-F07`) | **CONDITIONAL** | Only the Chromium/Electron network stack honors the `--proxy-server` flag (verified with `Chromium 158` in `POC-02`/`09`; live Discord deferred to Milestone 7). |
| 3. Other users are blocked from accessing the proxy (`REQ-V2-I02`) | **PROVIDED BY DESIGN (PRE-ALPHA MANDATORY VM GATE)** | `NETLINK_SOCK_DIAG` (`idiag_uid == geteuid()`) + `/proc` fallback + fail-closed. Single-user host (`POC-07` `PARTIAL`) lacks multi-user VM verification; `TEST-V2-S02-VM` is mandatory pre-Alpha. |
| 4. Other processes of the same user are blocked from accessing the proxy | **CANNOT BE PROVIDED** | Same-UID processes can discover the loopback port via `/proc/net/tcp` and connect (empirically verified in `POC-07`, `OUT OF SCOPE`). |
| 5. All network traffic of the selected application is captured | **CANNOT BE PROVIDED** | Node.js core modules, external updater binaries, native UDP media, and connections ignoring `--proxy-server` are out of scope. |

---

## 2. Secure Launch, `app.slice`, and Single-Instance Detection

1. **Launcher Command (`REQ-V2-F02`, `REQ-V2-F09`):**
   - Shell (`sh -c`) is strictly prohibited.
   - `systemd-run --user --scope --slice=app.slice --unit=dpissoff-<profile>-<8hex>.scope -- <exec> [--proxy-server=socks5://...] [--proxy-bypass-list=...] <args...>` is invoked directly via `argv`.
   - `WAYLAND_DISPLAY`, `DISPLAY`, `DBUS_SESSION_BUS_ADDRESS`, and `XDG_RUNTIME_DIR` are preserved; `ALL_PROXY`/`HTTPS_PROXY` are **never** set.
2. **Single-Instance Detection (`REQ-V2-F09`):**
   - In Arch packages, targets like `/usr/bin/discord` may be symlinks or small launcher wrapper scripts (`ISO-01`).
   - Therefore, prior to launch, processes under the user's own UID are scanned across three layers:
     1. Comparison of `std::fs::canonicalize()` of the profile `exec` path against `/proc/<pid>/exe`.
     2. Matching `/proc/<pid>/cmdline` (`argv[0]`/`argv[1]`) and script `exec` targets (tuned per `T0.2` / `POC-01` findings).
     3. Optional `lockfile` if defined in the profile (e.g., `$XDG_CONFIG_HOME/discord/SingletonLock` symlink target PID/liveness check).
   - If an active external instance is found, launch is rejected with **exit code `6`**, because already-open connections cannot be migrated.

---

## 3. Application Lifecycle Scenarios (15 Scenarios)

*Immutable Principle:* In Linux, an established TCP/UDP socket is bound at creation time (`sk_cgrp_data` / `connect()`) (`VERIFIED BY SOURCE`). **Already-open connections cannot be migrated later to another proxy or network mechanism.**

| # | Scenario | V2 MVP Behavior | User Warning / Exit |
| :-: | :--- | :--- | :--- |
| 1 | **Initial application launch** | Ephemeral SOCKS5 opens → runtime JSON is written → app starts via `systemd-run --user --scope --slice=app.slice`. | If successful, waits in foreground or prints session ID + port and returns (`0`) with `--detach`. |
| 2 | **Application is already running** | Single-instance scan detects existing external process; no new proxy/scope is started. | **Exit code `6`:** *"Target application is already running; existing connections cannot be migrated. Close it and start with `dpissoff run`."* |
| 3 | **Single-instance apps (Electron/Firefox)** | A second window opened from the desktop forwards to the existing protected instance (good), though the reverse causes silent bypass. | If a protected DPIssOff session is already running, a new `dpissoff run` is still rejected with `exit 6`. |
| 4 | **Electron child processes (`renderer`/`GPU`/`zygote`/`Node`)** | Chromium `main` process passes `--proxy-server` to the Chromium network service (`VERIFIED BY SOURCE`). Node/updater child processes may ignore the flag. | Known boundary; `doctor` / documentation explains possible Node/updater leaks (`POC-02`). |
| 5 | **Multiple concurrent sessions** | E.g., `dpissoff run discord` and `dpissoff run appB` spawn two independent `dpissoff` processes, two separate ephemeral port pairs, and two separate scopes (`REQ-V2-F04`). | Completely isolated; `dpissoff status` displays both on separate rows. |
| 6 | **Profile conflicts** | Calling `dpissoff run` a second time with the same `<profile>` name is caught by `sessions/*.json` + liveness checks. | **Exit code `6`:** *"Profile '<name>' is already active (session <id>)."* |
| 7 | **User closes the application** | `pidfd` + `cgroup.events` (`populated=0`) detects exit → listener closes (`1 s` drain grace) → runtime JSON is deleted. | `dpissoff run` exits cleanly with `0`; system returns to normal (`REQ-V2-I03`). |
| 8 | **Application crashes** | Once `cgroup.events` reaches `populated=0` (or `pidfd` closes with no remaining child processes), the session cleans up all ports and the runtime file. | Emits a warning log (`WARN`) and shuts down cleanly. |
| 9 | **DPIssOff session crashes** | The proxy listener dies; because the application is bound via `--proxy-server`, it **fails closed naturally** (`ADR-V2-007`). New flows receive `ECONNREFUSED`. | The next `dpissoff status`/`run`/`stop` cleans up the stale runtime JSON (`REQ-V2-F10`). |
| 10 | **`SIGTERM` (or `dpissoff stop`)** | Listener stops accepting new connections, gives open relays `1 s` drain grace, sends `SIGTERM` to target app (`systemctl --user stop <unit>` if lingering), and deletes JSON. | Clean shutdown (`0`). |
| 11 | **`SIGINT` (`Ctrl+C`)** | On foreground `dpissoff run`, triggers the same orderly shutdown sequence as `SIGTERM` (`REQ-V2-F10`). | Clean shutdown (`0` or signal exit code). |
| 12 | **`SIGKILL` (`kill -9`)** | `dpissoff` cannot run cleanup code; the kernel closes the listener port, and if the target app remains alive in the scope, it stays fail-closed. | The next `dpissoff status`/`stop` prunes the stale JSON via PID+start-time verification and can close the remaining scope via `stop`. |
| 13 | **Network connection loss** | Upstream TCP receives `ENETUNREACH`/`ETIMEDOUT`; SOCKS5 returns `0x04`/`0x05` and existing streams drop. Local listener remains up. | When connectivity returns, new app connections work again. |
| 14 | **Suspend / Resume** | Remote server/NAT flows drop during sleep; on wake, old sockets hit timeout/RST (`idle_timeout` cleans them up). Local loopback listener is unaffected. | Desync continues normally when the app opens new connections. |
| 15 | **System shutdown** | `systemd` terminates the user session (`SIGTERM` -> `SIGKILL`). All ports and `$XDG_RUNTIME_DIR` tmpfs files are removed; no persistent firewall/network config exists on disk. | Zero persistent system trace (`REQ-V2-S01`). |

---

## 4. Known Edge Cases and Unsupported Scenarios

- **`xdg-open` / External Links:** If a browser is already open outside the target application, `xdg-open` reaches it over D-Bus and the browser is unaffected. If no browser is open and it spawns as a child process of Discord instead of D-Bus activation (`R-06`), since `ALL_PROXY` is not set, in A1 the browser uses its normal connection—though it is born inside the scope (captured under Phase 7 A2).
- **Flatpak:** Because it can create its own transient `app-flatpak-*` scope and has different `--proxy-server` / sandbox file access behavior, it is **out of MVP scope** (`DEFERRED`); if a user specifies `flatpak` as `exec`, `doctor`/warnings inform the user.
- **AppImage:** Because of the FUSE `/tmp/.mount_*` path, `/proc/<pid>/exe` comparison can break (`ISO-01`); `cmdline` matching or a `lockfile` is required.
- **Wayland & X11:** Because `netns` isolation is not used, `WAYLAND_DISPLAY` and `DISPLAY` abstract Unix sockets work unmodified (`VERIFIED BY SOURCE`).
