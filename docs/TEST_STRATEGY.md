# DPIssOff — Test Strategy and Acceptance Gates (`TEST_STRATEGY`)

This document defines the V2 test pyramid, the **100% rootless MVP test gate** resolving finding `TEST-001`, the separation from extended tests requiring a VM, and the full `TEST-V2-*` catalog.

---

## 1. MVP Gate vs Extended VM Gate (`TEST-001` Resolution)

In V1, placing VM-dependent tests inside the MVP acceptance gate blocked delivery (`TEST-001`). V2 strictly separates two tiers:

1. **MVP (`v0.1`) Acceptance Gate — 100% Rootless (No VM and No `sudo`):**
   - **Unit (`TEST-V2-U*`):** `dpissoff-core` and pure logic (`cargo test`), no root required.
   - **Fuzz (`TEST-V2-F*`):** `cargo fuzz` (corpus regression on PRs, timed nightly runs), no root required.
   - **Integration (`TEST-V2-I*`):** Localhost sockets, injected `UidProvider` trait (`euid == 0` and cross-UID logic), `systemd --user` scope or mock launcher, no root required.
   - **Rootless `netns` E2E (`TEST-V2-E*`, `TEST-V2-P*`):** 3-namespace `netns` lab via `unshare --user --map-root-user --net` + `dpi-sim` + `tcpdump` baseline comparison.
   - *CI Runner Note (`EXP-04` Lesson):* `EXP-04` showed that in some restricted sandbox/container runners, `unshare` syscalls may be disabled with `Function not implemented`. CI workflows must use a standard Linux runner supporting `unprivileged_userns_clone=1`; in restricted environments, the `netns` tier is explicitly marked `SKIPPED (no userns)` and executed on a host/CI runner.
2. **Extended / Multi-User VM Gate (Mandatory Pre-Alpha Security Gate & Phase 7):**
   - The real multi-user (`UID 1000` vs `UID 1001`, `/proc` fallback, and `hidepid=2`) **`TEST-V2-S02-VM`** test (`POC-07`) is a **mandatory security gate before Alpha release** (`MANDATORY SECURITY GATE BEFORE ALPHA`). Real kernel PID wrap-around and Phase 7 `dpissoff-helper` (`nft flush ruleset` `EPERM`, `O_NOFOLLOW`, `firewalld`/`UFW`) tests also run inside an isolated QEMU / `virtme-ng` VM.

---

## 2. Rootless `netns` Lab and `dpi-sim`

`testkit/lab` (`ns-client` ↔ `ns-router` ↔ `ns-server`) operates with `veth` IPv4 (`10.200.1.0/24`) and IPv6 (`fd00:1::/64`) interfaces. `testkit/dpi-sim` on the router is strictly for synthetic regression:
- Modes: `stateless-first-packet-sni`, `stateful-reassembly-sni` (negative boundary test), `tls-record-aware` (negative boundary test), `http-host`.
- Real user traffic captures (`pcap`) must **never** be placed in `tests/fixtures/` (`AGENTS.md` §6).

---

## 3. Comprehensive V2 Test Catalog (`TEST-V2-*`)

### 3.1 Unit and Fuzz Tests (Root: No, `dpissoff-core`)

| ID | Target | Related `REQ` |
| :--- | :--- | :--- |
| `TEST-V2-U01` | TLS Record & ClientHello SNI/ECH parser (fragmented, boundary, malformed lengths) *(covered in M3 Part 1 with `tls.rs` + fixtures)* | `REQ-V2-F06` |
| `TEST-V2-U02` | HTTP/1.x request-line & `Host` parser *(covered in M3 Part 1 with `http.rs` + fixtures)* | `REQ-V2-F06` |
| `TEST-V2-U03` | SOCKS5 handshake & `CONNECT` (`ATYP 0x01/03/04`, `0x07` rejection) + SSRF CIDR / `::ffff:` unwrap *(`socks5.rs` covered; SSRF/`::ffff:` in subsequent M3 step)* | `REQ-V2-F03`, `REQ-V2-S03` |
| `TEST-V2-U04` | `config.toml` & profile TOML validation (loopback, absolute `exec`, port, strategy) | `REQ-V2-F01`, `REQ-V2-F11`, `REQ-V2-S05` |
| `TEST-V2-U05` | `split` / `tlsrec` (and optional `mss`) strategy planner | `REQ-V2-F07` |
| `TEST-V2-U06` | Wildcard/exact domain matching policy | `REQ-V2-F07` |
| `TEST-V2-F01` | Fuzz: `tls_client_hello` (`16 KiB` + malformed lengths, 0 panics/OOM) *(M3 Part 1: seeded `1,381,368` iterations, `0` crashes — short fuzz-smoke)* | `REQ-V2-F06` |
| `TEST-V2-F02` | Fuzz: `http_request` *(M3 Part 1: seeded `993,545` iterations, `0` crashes — short fuzz-smoke)* | `REQ-V2-F06` |
| `TEST-V2-F03` | Fuzz: `config_toml` *(M2 targets `config_toml`/`profile_toml`/`session_metadata_json` `8.39M` iterations on host, `0` crashes)* | `REQ-V2-F01`, `REQ-V2-S05` |
| `TEST-V2-F04` | Fuzz: `socks5_request` *(M3 Part 1: seeded `758,760` iterations, `0` crashes — short fuzz-smoke; missing in V1, resolves `TEST-001`/`SEC-001`)* | `REQ-V2-F03`, `REQ-V2-F06` |

### 3.2 Integration Tests (Root: No)

| ID | Target | Related `REQ` |
| :--- | :--- | :--- |
| `TEST-V2-I01` | Ephemeral `:0` SOCKS5 handshake, `ATYP 0x01/03/04`, remote `getaddrinfo` DNS, `0x07` rejection | `REQ-V2-F03`, `REQ-V2-F05`, `REQ-V2-F08` |
| `TEST-V2-I02` | Desync executor: `tlsrec`/`split`, byte-exact fail-open on parse error, `tokio::select!` server-speaks-first (`< 50 ms`) | `REQ-V2-F07` |
| `TEST-V2-I03` | `half_close_timeout` (`30 s` / scaled test) and `idle_timeout` closure, `0` FD leaks | `REQ-V2-F07`, `REQ-V2-S06` |
| `TEST-V2-I04` | CLI subcommands (`run`, `stop`, `status`, `profile`, `doctor`) and exit codes (`0`–`6`) + `--json` | `REQ-V2-F11` |
| `TEST-V2-I05` | Launcher `systemd-run --user --scope --slice=app.slice`, wrapper/symlink `canonicalize()` + `lockfile` single-instance (`exit 6`) | `REQ-V2-F02`, `REQ-V2-F09` |
| `TEST-V2-I06` | Multi-session profile conflict detection (`exit 6`) and runtime `sessions/*.json` (`0700`/`0600`) management | `REQ-V2-F01`, `REQ-V2-F04` |
| `TEST-V2-I07` | `dpissoff doctor` read-only checks, group-writable config warning, and `--redact` masking | `REQ-V2-F11`, `REQ-V2-S05`, `REQ-V2-S07` |
| `TEST-V2-I08` | `RLIMIT_NOFILE` startup ceiling clamping (safe scaling down under low `ulimit -n`) | `REQ-V2-S06` |

### 3.3 E2E Isolation, Security, Recovery, and Performance Tests

| ID | Target | Environment | Related `REQ` |
| :--- | :--- | :---: | :--- |
| `TEST-V2-E01` | `netns` + `dpi-sim` (`stateless`) bypass (`tlsrec`, `split`) + direct path for unselected process, `0` proxy accepts, zero env/system mutations, and unmodified payload (revised criterion) | Rootless `netns` | `REQ-V2-F07`, `REQ-V2-I01` |
| `TEST-V2-E02` | Two parallel profiles (`profilA` `tlsrec` vs `profilB` `split`) do not mix distinct `domains` policies (`ARCH-001` resolution) | Rootless `netns` | `REQ-V2-F04`, `REQ-V2-I01` |
| `TEST-V2-E03` | Child processes (`fork`/`exec`) stay inside scope and clean up via `cgroup.events` (`populated=0`) | Rootless `systemd` | `REQ-V2-F09` |
| `TEST-V2-E04` | Full IPv4 + IPv6 (`[::1]:0`, `fd00::/64`) equivalent bypass + graceful fallback on hosts with IPv6 disabled | Rootless `netns` | `REQ-V2-F05` |
| `TEST-V2-E05` | After `dpissoff stop`, new connections revert to direct baseline without proxy | Rootless `netns` | `REQ-V2-F10`, `REQ-V2-I03` |
| `TEST-V2-E06` | PID reuse simulation (injected runtime JSON with mismatched `start_time` produces no spurious `SIGTERM`) | Rootless (`TEST-V2-E06-VM` optional) | `REQ-V2-I03` |
| `TEST-V2-S01` | `euid == 0` rejection (`UidProvider` unit/integration + optional `unshare -r`) | Rootless | `REQ-V2-S01` |
| `TEST-V2-S02` | `NETLINK_SOCK_DIAG` peer-UID check, `/proc/net/tcp{,6}` fallback, fail-closed on lookup failure (`TEST-V2-S02-VM`: `UID 1000 vs 1001` mandatory before Alpha) | Rootless + **Mandatory Alpha VM** | `REQ-V2-S02`, `REQ-V2-I02` |
| `TEST-V2-S03` | SSRF CIDR (`127/8`, `169.254/16`, RFC1918, ULA, `::ffff:127.0.0.1`), port allowlist, and DNS rebinding rejection | Rootless | `REQ-V2-S03` |
| `TEST-V2-S04` | Loopback-only bind validation (rejects `0.0.0.0` and `::`) | Rootless | `REQ-V2-S02` |
| `TEST-V2-S05` | Shell injection prohibition (`exec` metacharacter rejection, no `sh -c` invocation) | Rootless | `REQ-V2-S05` |
| `TEST-V2-S06` | Rejection of CLI argument injection after `--` | Rootless | `REQ-V2-S05` |
| `TEST-V2-S07` | Connection quota (`max_connections`), `max_handshakes=64`, `max_blocking_threads(16)`, 6-timeout DoS resilience | Rootless | `REQ-V2-S06` |
| `TEST-V2-S08` | No sensitive data/payloads in logs (`INFO` omits domain/IP; `TRACE` omits payloads) | Rootless | `REQ-V2-S04`, `REQ-V2-S07` |
| `TEST-V2-S09` | `cargo deny check` + absence of `rustls`/`openssl`/`zbus` in the MVP binary | CI | `REQ-V2-S04`, `REQ-V2-S08` |
| `TEST-V2-R01..R05` | `SIGTERM`, `SIGINT`, `SIGKILL` stale JSON pruning, app crash (`populated=0`), cleanup after network loss / IP change | Rootless | `REQ-V2-F10`, `REQ-V2-I03` |
| `TEST-V2-P01..P05` | Idle RSS, active 256/1024-connection `VmHWM`/FD/threads, 100 Mbit/s CPU/throughput ratio, p95 latency, start/stop time | Rootless `netns` | `REQ-V2-S06` |

---

## 4. Test Criterion Revision Record (`TEST-V2-E01` / `POC-05`)

- **Old criterion:** The parallel `pcap` flow of an unselected application must be **`100%` byte/packet-identical** to baseline in segment count, lengths, TCP options, and raw wire bytes (`POC_PLAN.md` `POC-05`, initial `TEST-V2-E01` row).
- **Technical problem:** Across separate TCP connections, **TCP sequence/acknowledgment numbers, ephemeral source ports, timing, kernel scheduling, and socket buffering/offload coalescing** naturally and legitimately vary. Requiring exact equality across those fields is technically unrealistic and measures kernel determinism rather than application selectivity.
- **New criterion:**
  1. Traffic from the selected session (`App A` / `App C`) passes through its own ephemeral proxy using the expected strategy.
  2. The unselected process (`App B`) connects directly to the expected target IP:port without a proxy; proxy listeners accept **`0` connections** from this process.
  3. System network settings, `/etc/resolv.conf`, `ALL_PROXY`/`HTTPS_PROXY` env vars, and other profiles' environments remain unmodified.
  4. Application-layer payload content (`ClientHello` / HTTP body SHA-256) and target connectivity match standard behavior without corruption; stopping the selected session does not affect the unselected process's streams.
- **Rationale:** Exclude non-deterministic L3/L4 header fields in a real network stack in order to measure DPIssOff's actual responsibilities: observable application selectivity, direct connection path, and configuration isolation.
- **Security impact:** Absence of proxy/env leakage into unselected applications is directly verified; the security scope is not relaxed (the boundary where same-UID processes *intentionally* discover loopback ports is documented separately under `SECURITY.md` §6 and `POC-07`). *Note: This revision is not a relaxation of criteria to pass a failing test; `POC-05` achieved `PASS` in a real host `netns` environment after the correction.*
- **Related experimental evidence:** `POC-05` ([proxy_isolation.json](../research/results/host/proxy_isolation.json), [netns_lab_poc.json](../research/results/host/netns_lab_poc.json)) and `POC-17` (isolated `netns` + `tcpdump` observation of 4 synthetic loopback packets).
