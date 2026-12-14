# DPIssOff — Proof of Concept (PoC) Plan (`POC_PLAN`)

This document defines the **17 independent and safe verification experiments (`POC-01`..`POC-17`)** to be executed under Phase 1.

> [!IMPORTANT]
> **Current Status:** At this stage, **no PoC code has been written and no PoC has been executed**. The PoC phase is not production implementation; all experiments will be conducted in an isolated temporary directory outside the project directory, using localhost, mock services, synthetic traffic, and authorized/controlled laboratory environments.

---

## PoC Catalog (`POC-01`..`POC-17`)

### `POC-01` — Rootless Launcher Behavior and Arch Discord Wrapper Inspection
- **PoC ID:** `POC-01`
- **Hypothesis to verify:** `systemd-run --user --scope --slice=app.slice --unit=...` produces a consistent 5-level cgroup without root; the Arch `/usr/bin/discord` binary/script forwards `--proxy-server` arguments to the inner Electron binary, and running instances are detected via `canonicalize`/lockfile.
- **Related requirement:** `REQ-V2-F02`, `REQ-V2-F09`
- **Related audit finding:** `ISO-001`
- **Required environment:** Arch Linux `x86_64` desktop (`systemd --user`, `cgroup v2`), temporary test binary, and (if installed) read-only inspection (`file`/`head`) of `/usr/bin/discord`.
- **Required privileges:** Unprivileged user (`UID=1000`).
- **Test methodology:** Inspect `/proc/<pid>/cgroup` path with temporary synthetic child processes + `systemd-run --user --scope --slice=app.slice`; read `/usr/bin/discord` wrapper/ELF structure; test `/proc/*/exe`, `cmdline`, and `SingletonLock` matching on a running instance.
- **Expected result:** The cgroup path always spawns under `user.slice/.../app.slice/dpissoff-*.scope`; argument passing works without a shell.
- **PASS criterion:** All child processes spawn in the same scope; `canonicalize`+`cmdline`/lockfile detects existing running instances 100% of the time.
- **FAIL criterion:** The wrapper script swallows arguments or `systemd --user` fails to create a scope.
- **Architectural decision on failure:** If the wrapper swallows arguments, require the inner ELF binary path or `--` argument rules in the profile schema; if `systemd --user` is unavailable, re-evaluate direct child process fallback requirements in `ADR-V2-003`.

### `POC-02` — Application-Specific Proxy Configuration and Discord Network Stack Distribution
- **PoC ID:** `POC-02`
- **Hypothesis to verify:** When Chromium/Electron launches with `--proxy-server=socks5://127.0.0.1:<port>`, HTTPS/WSS requests route through SOCKS5; however, Node.js core modules or native UDP modules may bypass it (`OQ-02`).
- **Related requirement:** `REQ-V2-F02`, `REQ-V2-I01`
- **Related audit finding:** `ISO-001`, `COMPAT-002`
- **Required environment:** Isolated test SOCKS5 listener (recording only domain/port counters, never payloads) + Electron/Chromium test app (and authorized Discord session).
- **Required privileges:** Unprivileged user.
- **Test methodology:** Launch the target application with `--proxy-server` only (no env proxy); observe via `ss -tunp` and listener counters which connections enter SOCKS5 and which exit directly.
- **Expected result:** Chromium HTTPS/WSS routes through SOCKS5; Node updater/UDP voice (if present) are observed exiting directly.
- **PASS criterion:** Chromium traffic enters the proxy and the `DISCORD_COMPATIBILITY.md` table is updated from real measurements.
- **FAIL criterion:** Even Discord's core login/Gateway components ignore `--proxy-server`.
- **Architectural decision on failure:** Remove Discord as a primary viable MVP target and prioritize Phase 7 `A2` transparent capture.

### `POC-03` — Session Resource Lifecycle (`pidfd` + `cgroup.events`)
- **PoC ID:** `POC-03`
- **Hypothesis to verify:** Even if the main PID exits, `cgroup.events` (`populated=1`) keeps the session alive while background child processes (or a self-restarting Electron process) remain; when the last process exits, `populated=0` triggers, and `pidfd` is safe against PID reuse.
- **Related requirement:** `REQ-V2-F09`, `REQ-V2-I03`
- **Related audit finding:** `ISO-001`, `REL-001`
- **Required environment:** Arch Linux `systemd --user` + `cgroup v2`, temporary Python/Rust test harness (synthetic test binary that forks and exits its parent PID immediately).
- **Required privileges:** Unprivileged user.
- **Test methodology:** Monitor `pidfd_open(2)` and scope `cgroup.events` (`inotify`) together; main process spawns a child and exits, then the child is terminated.
- **Expected result:** Even when `pidfd` detects the main PID exit, the proxy listener stays open until `cgroup.events` reaches `populated=0`.
- **PASS criterion:** Proxy stays open while the child lives; cleans up within `≤ 500 ms` after the child exits.
- **FAIL criterion:** User cgroup directory `cgroup.events` is unreadable or `inotify` fails to trigger.
- **Architectural decision on failure:** Add `systemd` `UnitRemoved` or lightweight `/sys/fs/cgroup/.../cgroup.procs` polling fallback to `ADR-V2-003`.

### `POC-04` — Multiple Independent Concurrent Sessions
- **PoC ID:** `POC-04`
- **Hypothesis to verify:** Two parallel sessions (`profilA` `tlsrec:1+sni` and `profilB` `split:2`) operate with their own `:0` ephemeral port pairs without conflicts or policy cross-talk.
- **Related requirement:** `REQ-V2-F03`, `REQ-V2-F04`
- **Related audit finding:** `ARCH-001`
- **Required environment:** Localhost mock TLS server and two parallel temporary proxy/client instances.
- **Required privileges:** Unprivileged user.
- **Test methodology:** Start two sessions in parallel with different `domains` and strategies, send requests to the same target localhost port, and inspect runtime `sessions/*.json` files.
- **Expected result:** Each session applies only its own profile's strategy and domain list.
- **PASS criterion:** Zero port/file collisions and 100% policy isolation.
- **FAIL criterion:** Race conditions observed in runtime metadata locking or port sharing.
- **Architectural decision on failure:** Enforce revision of session ID generation and atomic file locking (`flock`/temp-rename).

### `POC-05` — Non-Interference with Unselected Applications
- **PoC ID:** `POC-05`
- **Hypothesis to verify:** While a `dpissoff` session is running, network connections from an unselected client (`curl` / separate Chromium profile) on the same host remain completely untouched at the packet level.
- **Related requirement:** `REQ-V2-I01`
- **Related audit finding:** `ISO-001`, `SEC-001`
- **Required environment:** 3-namespace `netns` lab via `unshare --user --map-root-user --net` (or VM) + `tcpdump`.
- **Required privileges:** Unprivileged user (host with `userns` enabled).
- **Test methodology:** While a session runs with `sim-app`, `sim-unselected` concurrently connects to the same local TLS server; compare `pcap` output with baseline.
- **Expected result:** `sim-unselected` stream is identical to baseline.
- **PASS criterion:** Segment count, lengths, TCP options, and `ClientHello` SHA-256 are 100% identical to baseline.
- **FAIL criterion:** Any env leak or misrouting is observed.
- **Architectural decision on failure:** Strengthen environment sanitization (`env_clear` / allowlist).

### `POC-06` — Local Proxy SSRF and DNS Rebinding Protection
- **PoC ID:** `POC-06`
- **Hypothesis to verify:** The pre/post-DNS filter strictly rejects `127.0.0.1`, `::1`, `169.254.169.254`, RFC1918, `::ffff:127.0.0.1`, disallowed ports (e.g., `22`), and DNS rebinding (`TTL=0` first response public, second response `127.0.0.1`).
- **Related requirement:** `REQ-V2-S03`
- **Related audit finding:** `SEC-001`
- **Required environment:** Localhost mock DNS (rebinding simulator) and localhost target port listener.
- **Required privileges:** Unprivileged user.
- **Test methodology:** Send SOCKS5 `CONNECT` requests for private IPs, `::ffff:7f00:1`, port `22`, and a rebinding domain.
- **Expected result:** All forbidden targets are rejected with SOCKS5 `0x02`; no TCP `SYN` reaches the target port.
- **PASS criterion:** 100% rejection and zero local connections.
- **FAIL criterion:** Any IPv4-mapped format or second-resolution bypass succeeds.
- **Architectural decision on failure:** Enforce `IpAddr::to_canonical()` and single-IP `connect()`.

### `POC-07` — Same-UID and Cross-UID Behavior (`NETLINK_SOCK_DIAG` Multi-User)
- **PoC ID:** `POC-07`
- **Hypothesis to verify:** Extending `EXP-01`, `NETLINK_SOCK_DIAG` returns `idiag_uid == 1001` for a socket opened by another user (`UID 1001`) to a `UID 1000` loopback listener and rejects it; same UID (`1000`) passes; observe netlink vs `/proc/net/tcp` behavior under `hidepid=2`.
- **Related requirement:** `REQ-V2-S02`, `REQ-V2-I02`
- **Related audit finding:** `SEC-001`
- **Required environment:** Isolated QEMU/Arch VM with two local users (`UID 1000` and `UID 1001`) (and `hidepid=2` test).
- **Required privileges:** Two distinct test users strictly within the VM test environment.
- **Test methodology:** `UID 1000` opens a loopback `:0` listener; `UID 1001` attempts to connect; the server records `NETLINK_SOCK_DIAG` and `/proc/net/tcp` responses.
- **Expected result:** The `UID 1001` socket is caught with `idiag_uid=1001 != 1000` and rejected.
- **PASS criterion:** `UID 1001` connections are dropped 100% fail-closed; netlink works even under `hidepid=2`.
- **FAIL criterion:** If kernel policy (seccomp/LSM) blocks both netlink and `/proc/net/tcp`, fail-closed behavior holds, but the proxy cannot operate in that user environment.
- **Architectural decision on failure:** If `NETLINK_SOCK_DIAG` is blocked on target Arch setups, enable the HTTP CONNECT proxy alternative (with `user:pass` support) in `ADR-V2-005`.

### `POC-08` — IPv4 and IPv6 Dual-Stack Equivalence
- **PoC ID:** `POC-08`
- **Hypothesis to verify:** `127.0.0.1:0` and `[::1]:0` listeners work equivalently with SOCKS5 `ATYP 0x01`, `0x03`, `0x04` and `NETLINK_SOCK_DIAG` (`AF_INET` + `AF_INET6`); hosts with IPv6 disabled fall back gracefully.
- **Related requirement:** `REQ-V2-F05`
- **Related audit finding:** `ARCH-001`, `SEC-001`
- **Required environment:** IPv6-enabled `netns` lab and IPv6-disabled (`disable_ipv6=1`) lab.
- **Required privileges:** Unprivileged user (`userns`).
- **Test methodology:** Issue SOCKS5 requests to IPv4-only, IPv6-only, and dual-stack destinations.
- **Expected result:** `sock_diag` UID matches in both address families and upstream connections succeed.
- **PASS criterion:** Handshake and `tlsrec` pass over both `10.200.x` and `fd00:x`; with IPv6 disabled, the IPv4 session starts without crashing.
- **FAIL criterion:** An IPv6 `::1` bind error crashes the entire session or `AF_INET6` `sock_diag` fails.
- **Architectural decision on failure:** Add `enable_ipv6 = "auto"` graceful fallback.

### `POC-09` — DNS Behavior and Chromium Async DNS (`OQ-12`)
- **PoC ID:** `POC-09`
- **Hypothesis to verify:** When Chromium/Electron runs with `--proxy-server=socks5://...`, DNS queries are sent to the proxy as SOCKS5 `ATYP 0x03` hostnames (resolved via `getaddrinfo`) rather than to local UDP/53.
- **Related requirement:** `REQ-V2-F08`
- **Related audit finding:** `ISO-001`
- **Required environment:** Localhost SOCKS5 listener + `netns` `tcpdump` watching UDP/53 + Electron/Chromium test.
- **Required privileges:** Unprivileged user (`userns`).
- **Test methodology:** Launch Chromium with `--proxy-server` and monitor `ATYP 0x03` vs `ATYP 0x01` distribution and local UDP/53 traffic.
- **Expected result:** Hostnames arrive via `ATYP 0x03` with zero local UDP/53 leaks.
- **PASS criterion:** All Chromium domain requests are observed as `ATYP 0x03`.
- **FAIL criterion:** Chromium built-in async DNS leaks UDP/53 (`OQ-12`).
- **Architectural decision on failure:** Add `--host-resolver-rules` or corresponding Chromium DNS policy evaluation to launcher flags.

### `POC-10` — TCP Half-Close (`SHUT_WR`) Behavior
- **PoC ID:** `POC-10`
- **Hypothesis to verify:** After the client sends `shutdown(Write)`, receiving the server's final response within `half_close_timeout = 30s` avoids data loss without leaking FDs; stuck half-open connections clean up at 30s.
- **Related requirement:** `REQ-V2-F07`, `REQ-V2-S06`
- **Related audit finding:** `PROTO-001`
- **Required environment:** Localhost TCP mock server and client (one sends early `SHUT_WR`, the other delays its response or never sends `FIN`).
- **Required privileges:** Unprivileged user.
- **Test methodology:** (a) Client sends `FIN`, server sends 4 KiB response after 200 ms and sends `FIN`; (b) Server never sends `FIN`, measure `half_close_timeout`.
- **Expected result:** (a) All 4 KiB delivered intact; (b) FD released after `30 s`.
- **PASS criterion:** `0` data loss; `0` dangling half-open FDs.
- **FAIL criterion:** `copy_bidirectional` closes both directions prematurely or hangs indefinitely.
- **Architectural decision on failure:** Write a custom bidirectional pump with half-close timer using `tokio::io::split`.

### `POC-11` — Server-Speaks-First Immediate Passthrough
- **PoC ID:** `POC-11`
- **Hypothesis to verify:** If the upstream server sends a banner immediately upon connect (like SSH/SMTP), `tokio::select!` passes the banner to the client before `initial_peek_timeout` (`2 s`) expires and switches to fail-open relay.
- **Related requirement:** `REQ-V2-F07`
- **Related audit finding:** `PROTO-001`
- **Required environment:** Localhost TCP mock server (sending `"220 BANNER\r\n"` immediately after connect).
- **Required privileges:** Unprivileged user.
- **Test methodology:** Client waits without sending any bytes after SOCKS5 `CONNECT`; measure time for the server banner to reach the client.
- **Expected result:** Banner reaches the client immediately without waiting `2 s`.
- **PASS criterion:** First-byte latency `< 50 ms`.
- **FAIL criterion:** `2000 ms` timeout is waited.
- **Architectural decision on failure:** Fix `executor` handshake read loop as a design defect.

### `POC-12` — Connection Timeouts (6-Timeout Verification)
- **PoC ID:** `POC-12`
- **Hypothesis to verify:** Slow/silent SOCKS5 client (`5s`), slow DNS (`5s`), blackhole upstream IP (`10s`), idle TCP client (`2s` fail-open), and long-idle relay (`idle_timeout`) terminate cleanly as designed.
- **Related requirement:** `REQ-V2-S06`, `REQ-V2-F07`
- **Related audit finding:** `PROTO-001`, `PERF-001`
- **Required environment:** Localhost mock blackhole / tarpit listeners (scaled with short test thresholds).
- **Required privileges:** Unprivileged user.
- **Test methodology:** Trigger each of the 5 timeout scenarios (plus `POC-10` half-close) separately and measure `/proc/<pid>/fd` count at start/end.
- **Expected result:** After timeout, connections and FDs close without leaks; only `initial_peek_timeout` transitions to fail-open relay.
- **PASS criterion:** All socket FDs return to baseline count after closure.
- **FAIL criterion:** FD leak or hung `spawn_blocking` DNS task.
- **Architectural decision on failure:** Tighten DNS blocking task `Semaphore` and post-timeout resource release.

### `POC-13` — Resource Limits, Tokio `max_blocking_threads`, and RSS/FD Budget (`OQ-11`)
- **PoC ID:** `POC-13`
- **Hypothesis to verify:** With `tokio` `current_thread` + `max_blocking_threads(16)` + `Semaphore(16)` + `max_handshakes=64` + `16 KiB` `drop()` before relay, FD, thread, and RAM budgets ([ARCHITECTURE.md](./ARCHITECTURE.md) §4) hold at `256` and `1024` connections.
- **Related requirement:** `REQ-V2-S06`
- **Related audit finding:** `PERF-001`
- **Required environment:** Localhost load generator + low `ulimit -n` (e.g., `512`) test.
- **Required privileges:** Unprivileged user.
- **Test methodology:** Open `256` and `1024` concurrent connections; also test `RLIMIT_NOFILE` clamping under `ulimit -n 512` and measure thread count (`/proc/<pid>/status`) under heavy parallel DNS load.
- **Expected result:** Thread count `≤ 20`, RSS within budget, zero `EMFILE` crashes under low `ulimit -n`.
- **PASS criterion:** `Threads ≤ 20`, `VmHWM ≤ 35 MiB` at `256` connections, `≤ 64 MiB` at `1024` connections, and zero `EMFILE`.
- **FAIL criterion:** `tokio` memory/RSS exceeds budget (`OQ-11`).
- **Architectural decision on failure:** Evaluate `copy_bidirectional_with_sizes(4096, 4096)` or a `mio`-based loop (`ADR-V2-001`).

### `POC-14` — Graceful Shutdown (`SIGTERM`, `SIGINT`, `dpissoff stop`)
- **PoC ID:** `POC-14`
- **Hypothesis to verify:** During `SIGTERM`, `SIGINT`, and `dpissoff stop`, new connections are rejected, open connections get a `1 s` grace period, the scope is stopped, and runtime JSON is deleted.
- **Related requirement:** `REQ-V2-F10`, `REQ-V2-I03`
- **Related audit finding:** `REL-001`
- **Required environment:** Mock application scope under `systemd --user` + active localhost TCP streams.
- **Required privileges:** Unprivileged user.
- **Test methodology:** Send `SIGINT`, `SIGTERM`, and `stop` while `dpissoff run` runs in background or foreground.
- **Expected result:** Scope, listener, and `$XDG_RUNTIME_DIR/dpissoff/sessions/<id>.json` clean up within `≤ 1.5 s`.
- **PASS criterion:** No leftover orphan processes or files; subsequent new connections revert to direct baseline.
- **FAIL criterion:** A long-lived WebSocket blocks the grace period.
- **Architectural decision on failure:** Add `AbortHandle` + `systemctl --user stop` forced termination upon grace expiration.

### `POC-15` — Unexpected Termination (`SIGKILL`, Application Crash, Stale Pruning)
- **PoC ID:** `POC-15`
- **Hypothesis to verify:** Even if `dpissoff` is killed with `SIGKILL`, `dpissoff_pid` + `start_time` verification in runtime JSON safely cleans up stale records on the next `status`/`stop` call and never signals an unrelated process even on PID reuse.
- **Related requirement:** `REQ-V2-F10`, `REQ-V2-I03`
- **Related audit finding:** `REL-001`, `ISO-001`
- **Required environment:** `systemd --user` + synthetic stale JSON (scenario with another live process's PID but mismatched `start_time`).
- **Required privileges:** Unprivileged user.
- **Test methodology:** Run `dpissoff status` / `stop` after `kill -9` and a forged PID-reuse JSON file.
- **Expected result:** Stale file is cleaned up; the live process with a different `start_time` is never touched.
- **PASS criterion:** Stale record deleted, innocent process survives (`0` spurious signals).
- **FAIL criterion:** A PID is erroneously signaled on a start-time read failure.
- **Architectural decision on failure:** Enforce fail-safe non-signaling whenever `pidfd` / `start_time` verification fails.

### `POC-16` — Protocol Parsing (`TLS`/`HTTP`/`SOCKS5`) and Fail-Open Relay
- **PoC ID:** `POC-16`
- **Hypothesis to verify:** `tlsrec` produces 2 `RFC 8446 §5.1`-compliant `TLSPlaintext` records split at the midpoint of a valid `ClientHello` SNI (accepted by real `openssl s_server`); malformed/unknown payloads (`SSH`, random bytes, `>16 KiB` fragmented headers) pass fail-open without corrupting a single byte.
- **Related requirement:** `REQ-V2-F06`, `REQ-V2-F07`
- **Related audit finding:** `PROTO-001`, `REL-001`
- **Required environment:** Localhost `openssl s_server` (TLS 1.2 & 1.3) + raw echo server.
- **Required privileges:** Unprivileged user.
- **Test methodology:** Pass valid TLS 1.2/1.3, ECH mock, HTTP/1.1, SSH, and malformed byte sequences through the proxy.
- **Expected result:** `openssl s_server` completes handshakes on `tlsrec`-split `ClientHello` without error; malformed streams return byte-exact echoes.
- **PASS criterion:** TLS handshake 100% successful; SHA-256 digest 100% preserved for non-TLS data.
- **FAIL criterion:** `tlsrec` breaks TLS handshakes due to header length calculation or padding/legacy version errors.
- **Architectural decision on failure:** Revise `tlsrec` strictly to preserve handshake frame length.

### `POC-17` — Controlled Local Network Observations (`veth` + `tcpdump` Wire Segments & `dpi-sim`)
- **PoC ID:** `POC-17`
- **Hypothesis to verify:** Observe real wire TCP segment boundaries over `veth` via `tcpdump` (which `EXP-03` could not measure): `tlsrec` always produces multiple TLS records; verify whether `split` + `TCP_NODELAY=1` + small flush/delay produces 2 TCP segments on `veth` (against a `stateless` DPI simulator). *(Optionally, `OQ-01`/`OQ-03` checks on authorized user networks can also be isolated with this methodology.)*
- **Related requirement:** `REQ-V2-F07`, `REQ-V2-I01`
- **Related audit finding:** `PROTO-001`, `COMPAT-002`
- **Required environment:** 3-namespace `netns` lab via `unshare --user --map-root-user --net` (`veth-cr`, `veth-rs`), `tcpdump`, `openssl s_server`, simple `stateless` DPI simulator.
- **Required privileges:** Unprivileged user (host with `userns` enabled; GSO/TSO disabled or default `veth`).
- **Test methodology:** While capturing `tcpdump` on `ns-router`, run (a) `tlsrec`, (b) `split` (`0 ms`, `2 ms` delay), (c) `tlsrec+split`, and measure packet counts and `dpi-sim` RST behavior.
- **Expected result:** `tlsrec` shows 2 records in `tcpdump` payload; `split`'s wire segment generation rate/delay need is measured.
- **PASS criterion:** At least one MVP strategy (`tlsrec` or `tlsrec+split`) bypasses the `stateless` simulator 100% and wire behavior is quantitatively recorded.
- **FAIL criterion:** Kernel coalescing on `veth` merges `split` into a single segment and `tlsrec` also proves insufficient.
- **Architectural decision on failure:** `split` alone is not considered reliable, making `tlsrec` the primary default strategy; if needed, evaluate a delay parameter (`split:N+delay`) or Phase 7 `disorder`/`NFQUEUE`.
