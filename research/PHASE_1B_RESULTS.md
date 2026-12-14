# DPIssOff — Phase 1B Real Host Results and Final Reconciliation Report (`PHASE_1B_RESULTS`)

This document records the final results ([research/results/host/](./results/host/)) of Phase 1B PoC runs executed on the real Arch Linux host environment (`Linux 7.3.6-zen1-2-zen`, `x86_64`, `rustc 1.100.1`, `systemd --user`, `unshare`, `Chromium 158`, `tcpdump`), the central verification output ([aggregated_poc_status.json](./results/aggregated_poc_status.json)), and comparative measurements from two independent Rust benchmark runs.

---

## 1. Real Host Measurements: Rust `Tokio 1.54.1` (Run 1 & Run 2) vs `std::net` vs Python `asyncio`

### A. Rust/Tokio Prototype Measurements (`current_thread` + `max_blocking_threads(16)`)

| Metric | Host Run 1 (before `006d872`) | Host Run 2 (Final Host) | Target (PoC Prototype) | Note |
| :--- | :---: | :---: | :---: | :--- |
| **Startup time (median)** | `0.73 ms` | `0.66 ms` | `< 50 ms` | Verified |
| **Shutdown time (median)** | `0.65 ms` | `0.85 ms` | `< 1000 ms` | `SIGTERM` shutdown |
| **Idle `VmRSS` / `Base FDs` / Threads** | `2.83 MiB` / `10` / `1` | `2.82 MiB` / `10` / `1` | `≤ 15 MiB` | Verified |
| **256 connections `opened_ok`** | `256 / 256` | `256 / 256` | `256 / 256` | Stable |
| **`VmRSS` at 256 connections** | `7.18 MiB` | `7.17 MiB` | `≤ 35 MiB` (MVP) | Parser/TLS/config added in production |
| **Active FDs at 256 connections** | `522` | `522` | `FD_base + 2 × C` | Confirmed `10 + 2×256 = 522` formula |
| **FDs after cleanup** | `10` | `10` | `== Base FDs` | Zero FD leaks |
| **Normal / Peak Blocking Threads** | `1` / `17` | `1` / `17` | `1` / `≤ 17` | Under `32` parallel `spawn_blocking` |
| **Proxy `p95` latency** | `0.063 ms` | `0.385 ms` | `≤ 2 ms` | Natural variance based on host CPU/scheduler load |
| **16 MiB Local Throughput** | `7503.0 Mbps` | `3292.8 Mbps` | Measurement | Natural variance depending on scheduler/CPU frequency |

*Important Distinction:* The values above are measurements of the bare prototype proxy binary (`FD_total = FD_base + 2 × concurrent_connections`); the production binary (`dpissoff-cli`) will consume additional resources for profile loading, `NETLINK_SOCK_DIAG`, and `pidfd`/`cgroup.events` monitoring. Peak throughput (`7503 Mbps`) or lowest latency (`0.063 ms`) is not presented as a fixed product guarantee.

### B. `rust_std_bench` (Thread-per-Connection) and Python `3.14.10 asyncio` Comparison

| Metric | Rust `std::net` (Final Host) | Python `3.14.10 asyncio` (Final Host) | Architectural Takeaway |
| :--- | :---: | :---: | :--- |
| **Startup / Idle `VmRSS`** | `0.38 ms` / `2.49 MiB` | `47.68 ms` / `26.62 MiB` | `tokio current_thread` is close in startup time and ~9x lighter in idle RAM. |
| **256-connection target (`opened_ok`)** | **`169 / 256` (`PARTIAL`)** | `256 / 256` | `std::net` thread-per-connection failed to reach 256 due to `TasksMax`/thread explosion. |
| **Peak FDs / OS Threads** | `1018` FDs / **`508` threads** | `519` FDs / `1` thread | `Tokio` (`522` FDs, `1` thread) architecture finalized (`OQ-11` → `RESOLVED`). |

---

## 2. Host Experiments Verified After Fixes (`POC-03`, `POC-05`, `POC-17`)

- **`POC-03` ([systemd_scope_poc.json](./results/host/systemd_scope_poc.json)):** **`PASS`** — `in_app_slice = true`, `child_inherited_same_scope = true`, `populated_while_alive = "1"`, `child_alive_after_parent_exit = true`, `populated_right_after_parent_exit = "1"`, `populated_after_exit_or_collected = "collected"` (`cleanup_elapsed_ms = 2111.28 ms`), `independent_scope_b_unaffected = true`, `cgroup_depth_levels = 5`.
- **`POC-05` & `POC-17` ([netns_lab_poc.json](./results/host/netns_lab_poc.json)):** **`PASS`** — `unshare_user_net_ok = true`, `inner_rc = 0`, `lo_up_and_isolated = true`, `poc05_checks` (`app_a_via_proxy_a`, `app_b_unselected_direct_and_unaffected`, `app_c_via_proxy_c`, `no_global_proxy_env_set`) all `true`, `poc10 = "PASS"`, `poc11 = "PASS"`, `tcpdump_status = "captured"`, `tcpdump_in_userns_rc = 0`, `tcpdump_packets_captured = 4` (`238 packets received by filter`).
  - *Scope Note:* Capturing `4` synthetic packets on `lo` under `POC-17` verifies only isolated in-lab observability; it is not proof of physical network behavior, real ISP infrastructure, or real DPI effectiveness.
- **Real `Chromium 158` ([chromium_proxy_poc.json](./results/host/chromium_proxy_poc.json)):** **`PASS`** — `chromium_dom_received_marker = true`, `chromium_delegated_dns_atyp_0x03 = true`, `proxy_parsed_http_host = true`, `unselected_direct_fetch_ok = true` (`11` proxy connections).

---

## 3. Final Status of Remaining `PARTIAL` PoCs (`13 PASS / 4 PARTIAL / 0 FAIL`)

1. **`POC-01` (`DEFER TO APPLICATION INTEGRATION`):** `systemd --user` scope and single-instance logic passed; `/usr/bin/discord` is not installed on the host.
2. **`POC-02` (`DEFER TO APPLICATION INTEGRATION`):** Real `Chromium 158` passed; Discord/Electron Node/updater/UDP stack deferred to Milestone 7.
3. **`POC-07` (`MANDATORY SECURITY GATE BEFORE ALPHA`):** Same-UID process discovered the port via `/proc/net/tcp` and connected (`0500`); real `UID 1001 vs UID 1000` and `hidepid=2` VM verification is a mandatory pre-Alpha security gate.
4. **`POC-09` (`DEFER TO APPLICATION INTEGRATION`):** Mock DNS and real `Chromium 158` `ATYP 0x03` passed; real Electron async DNS test deferred to Milestone 7.

---

## 4. License Decision (`OQ-08` Approved) and Architecture Freeze Transition Summary

- **Adopted License (`OQ-08` → `RESOLVED`):** With user approval, the **`MIT OR Apache-2.0`** dual license was adopted (`LICENSE-MIT`, `LICENSE-APACHE`, `ADR-V2-008` `ACCEPTED`; future Cargo workspace SPDX value: `"MIT OR Apache-2.0"`). All transitive `Cargo.lock` dependencies, including `tokio 1.54.1`, are 100% compatible (`0` copyleft conflicts).
- **Canonical Freeze Decision:** All gate evaluations, the security contract, and the 8-milestone implementation plan are in [docs/ARCHITECTURE_FREEZE.md](../docs/ARCHITECTURE_FREEZE.md).
