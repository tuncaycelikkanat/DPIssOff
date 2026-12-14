# DPIssOff — Controlled Loopback Pass-Through Benchmark Evidence

> [!IMPORTANT]
> **Scope & Status Boundary:** This document records local loopback (`127.0.0.1`) measurements for the pass-through `LocalLoopbackProxy` + `NETLINK_SOCK_DIAG` + `BoundedResolver` + TCP relay pipeline (originally measured at `d5924b3` on `feature/tcp-relay-reliability`). The harness source is preserved in [tools/perf-bench/](../tools/perf-bench/Cargo.toml). Shaped `100 Mbit/s` throughput testing (`testkit/lab`) and the mandatory multi-user VM security gate (**`TEST-V2-S02-VM`**, `BLOCKED`) remain open; **Alpha: `NO-GO`** and **Production Release: `NO-GO`**.

---

## 1. Measurement Environment & Reproducibility

- **Baseline Commit:** `feature/tcp-relay-reliability` @ `d5924b3` (`0.1.0-dev`, clean tree)
- **Kernel & Architecture:** `Linux 7.3.7-zen1-1-zen x86_64`, `#![forbid(unsafe_code)]`, loopback only (`127.0.0.1`)
- **Runtime Configuration:** `--release --offline` build; isolated child proxy (`--proxy <upstream_addr> <max_connections>`):
  - `LocalLoopbackProxy` (`127.0.0.1:0` ephemeral bind)
  - `LinuxPeerUidProvider` (live `NETLINK_SOCK_DIAG` peer-UID check)
  - `DestinationPolicy` (port `443` allowlist) + `BoundedResolver` (`93.184.216.34:443` mapped to local mock loopback server)
  - `Tokio current_thread` + `max_blocking_threads(16)` + `RelayConfig::default()`
- **Metric Source:** Read directly from `/proc/<proxy_pid>/status` (`VmRSS`, `VmHWM`, `Threads`), `/proc/<proxy_pid>/fd`, and `/proc/<proxy_pid>/stat` (`utime + stime`, `CLK_TCK = 100`).

Run the reproducible benchmark harness from [tools/perf-bench/Cargo.toml](../tools/perf-bench/Cargo.toml):

```bash
cargo run --manifest-path tools/perf-bench/Cargo.toml --release --offline --locked
```

---

## 2. Measured Results

| Test ID | Scenario / Metric | Sample (`N`) | Acceptance Threshold (`ARCHITECTURE.md`) | Observed Measurement | Status / Tag |
| :--- | :--- | :---: | :---: | :--- | :---: |
| **`TEST-V2-P01`** | Idle RAM (`VmRSS`), `FD_base`, `Threads` | `N = 1` process | `≤ 15 MiB` (gate `≤ 20 MiB`) | `VmRSS = 3.01 MiB` (`3080 KiB`), `VmHWM = 3.01 MiB`, `FD_base = 9`, `Threads = 2` | **`PASS`** |
| **`TEST-V2-P02`** | `256` Concurrent Connections + Close Cleanup | `256/256` open + close | `≤ 25 MiB` (gate `≤ 35 MiB`), `0` FD leaks | `VmRSS = 11.65 MiB` (`11932 KiB`), `VmHWM = 11.65 MiB`, `peak_FD = 521`, `Threads = 15` · post-close `FD = 9`, `VmRSS = 11.29 MiB` | **`PASS`** |
| **`TEST-V2-P02`** | `1024` Concurrent Connections + Close Cleanup | `1024/1024` open + close | `≤ 45 MiB` (gate `≤ 64 MiB`), `FD ≤ 2150`, `Threads ≤ 20` | `VmRSS = 37.38 MiB` (`38272 KiB`), `VmHWM = 37.38 MiB`, `peak_FD = 2057`, `Threads = 17` · post-close `FD = 9`, `VmRSS = 37.01 MiB` | **`PASS`** |
| **`TEST-V2-P03`** | Raw Loopback Pass-Through Throughput & CPU Ticks | `N = 5 × 16 MiB` & `N = 5 × 64 MiB` | Direct observation | `16 MiB`: direct median `36338.7 Mbps`, proxy median `11697.1 Mbps` (`32.2%`), `4` ticks (`0.040 s / 0.058 s`, burst `69.1%`) · `64 MiB`: direct median `37831.6 Mbps`, proxy median `11848.0 Mbps` (`31.3%`), `14` ticks (`0.140 s / 0.223 s`, burst `62.7%`) | **Raw observation** |
| **`TEST-V2-P03`** | `@100 Mbit/s` CPU Usage *(Linear Projection)* | Derived from `5 × 16 MiB` / `5 × 64 MiB` | `≤ 10%` CPU `@100 Mbit/s` (gate `≤ 15%`) | `16 MiB` burst → `0.60%` · `64 MiB` burst → `0.52%` | **`[ESTIMATE]`** *(not a shaped `100M` run)* |
| **`TEST-V2-P03`** | Shaped `100 Mbit/s` `veth` Baseline Ratio | — | `≥ 80%` `@100 Mbit/s` (`testkit/lab`) | `testkit/lab` not yet implemented | **`PENDING` / `BLOCKED`** |
| **`TEST-V2-P04`** | Connect + SOCKS5 + `sock_diag` + 64B Echo RTT | `N = 200` (after `10` warmup) | Added `p95 ≤ 2 ms` (gate `≤ 3 ms`) | Direct: `p50 = 0.049 ms`, `p95 = 0.061 ms`, `p99 = 0.067 ms` · Proxy: `p50 = 0.168 ms`, `p95 = 0.199 ms`, `p99 = 0.214 ms` · **Proxy overhead: `p50 = +0.119 ms`, `p95 = +0.137 ms`, `p99 = +0.147 ms`** | **`PASS`** |
| **`TEST-V2-P05`** | `LocalLoopbackProxy` Process Startup / Shutdown | `N = 20` + final (after `1024`) | `< 50 ms` startup, `< 1000 ms` shutdown | Startup: `p50 = 1.350 ms`, `p95 = 1.577 ms` · Shutdown: `p50 = 0.282 ms`, `p95 = 0.376 ms` · final shutdown `5.020 ms`, `0` leftover processes | **`PASS`** *(proxy only; excludes target app / `systemd-run`)* |

---

## 3. Known Boundaries & Open Gates

1. **`P03` CPU Projection (`[ESTIMATE]`):** `0.52%`–`0.60%` values are linear projections from unshaped `~11.7–11.8 Gbps` burst runs; direct shaped `100 Mbit/s` testing remains open.
2. **`P05` Scope Boundary:** `1.350 ms` / `1.577 ms` covers only the standalone `LocalLoopbackProxy` process lifecycle, not `systemd-run --user` scope launch or target application startup.
3. **Multi-User VM Gate (`TEST-V2-S02-VM`):** **`BLOCKED`** due to lack of a multi-user VM environment; single-UID and mock tests do not substitute for this gate.
4. **Release Gate:** **Alpha = `NO-GO`**, **Production Release = `NO-GO`**.
