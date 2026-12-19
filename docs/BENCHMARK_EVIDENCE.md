# DPIssOff — Controlled Loopback Pass-Through Benchmark Evidence

> [!IMPORTANT]
> **Scope & Status Boundary:** This document records local loopback (`127.0.0.1`) measurements for the `LocalLoopbackProxy` + `NETLINK_SOCK_DIAG` + `BoundedResolver` + TCP relay pipeline on `develop` (`3b09270`). The harness source is preserved in [tools/perf-bench/](../tools/perf-bench/Cargo.toml). Multi-user VM security gate **`TEST-V2-S02-VM`** has **`PASS`**ed ([VM_SECURITY_EVIDENCE.md](./VM_SECURITY_EVIDENCE.md)); **Production Release (`v0.1.0`)** awaits M8 release tarball/checksums and `namcap` cleanup.

---

## 1. Measurement Environment & Reproducibility

- **Baseline Commit:** `develop` @ `3b09270` (`0.1.0-dev`, measured `2026-12-19`)
- **Architecture:** `x86_64` Linux, `#![forbid(unsafe_code)]`, loopback only (`127.0.0.1`)
- **Runtime Configuration:** `--release --offline --locked` build; isolated child proxy (`--proxy <upstream_addr> <max_connections>`):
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
| **`TEST-V2-P01`** | Idle RAM (`VmRSS`), `FD_base`, `Threads` | `N = 1` process | `≤ 15 MiB` (gate `≤ 20 MiB`) | `VmRSS = 3.08 MiB` (`3156 KiB`), `VmHWM = 3.08 MiB`, `FD_base = 16`, `Threads = 1` | **`PASS`** |
| **`TEST-V2-P02`** | `256` Concurrent Connections + Close Cleanup | `256/256` open + close | `≤ 25 MiB` (gate `≤ 35 MiB`), `0` FD leaks | `VmRSS = 11.92 MiB` (`12208 KiB`), `VmHWM = 11.92 MiB`, `peak_FD = 528`, `Threads = 11` · post-close `FD = 16`, `VmRSS = 11.57 MiB` | **`PASS`** |
| **`TEST-V2-P02`** | `1024` Concurrent Connections + Close Cleanup | `1024/1024` open + close | `≤ 45 MiB` (gate `≤ 64 MiB`), `FD ≤ 2150`, `Threads ≤ 20` | `VmRSS = 38.16 MiB` (`39080 KiB`), `VmHWM = 38.16 MiB`, `peak_FD = 2064`, `Threads = 17` · post-close `FD = 16`, `VmRSS = 37.81 MiB` | **`PASS`** |
| **`TEST-V2-P03`** | Raw Loopback Pass-Through Throughput & CPU Ticks | `N = 5 × 16 MiB` & `N = 5 × 64 MiB` | Direct observation | `16 MiB`: direct median `18935.1 Mbps`, proxy median `6067.3 Mbps` (`32.0%`), `6` ticks (`0.060 s / 0.113 s`, burst `53.0%`) · `64 MiB`: direct median `18277.5 Mbps`, proxy median `5829.3 Mbps` (`31.9%`), `26` ticks (`0.260 s / 0.453 s`, burst `57.4%`) | **Raw observation** |
| **`TEST-V2-P03`** | `@100 Mbit/s` CPU Usage *(Linear Projection)* | Derived from `5 × 16 MiB` / `5 × 64 MiB` | `≤ 10%` CPU `@100 Mbit/s` (gate `≤ 15%`) | `16 MiB` burst → `0.89%` · `64 MiB` burst → `0.97%` | **`[ESTIMATE]`** *(not a shaped `100M` run)* |
| **`TEST-V2-P03`** | Shaped `100 Mbit/s` `veth` Baseline Ratio | `1 × 16 MiB` (`testkit/lab`) | `≥ 80%` `@100 Mbit/s` (`testkit/lab`) | `direct = 94.75 Mbps`, `dpi_sim_proxy = 95.63 Mbps` (`100.9%`); `dpi-sim` harness only (production `dpissoff-cli` blocks RFC1918 `10.200.1.2` via SSRF policy) | **`PASS`** *(harness baseline)* |
| **`TEST-V2-P04`** | Connect + SOCKS5 + `sock_diag` + 64B Echo RTT | `N = 200` (after `10` warmup) | Added `p95 ≤ 2 ms` (gate `≤ 3 ms`) | Direct: `p50 = 0.116 ms`, `p95 = 0.240 ms`, `p99 = 0.457 ms` · Proxy: `p50 = 0.382 ms`, `p95 = 0.507 ms`, `p99 = 0.577 ms` · **Proxy overhead: `p50 = +0.267 ms`, `p95 = +0.267 ms`, `p99 = +0.120 ms`** | **`PASS`** |
| **`TEST-V2-P05`** | `LocalLoopbackProxy` Process Startup / Shutdown | `N = 20` + final (after `1024`) | `< 50 ms` startup, `< 1000 ms` shutdown | Startup: `p50 = 1.069 ms`, `p95 = 1.325 ms` · Shutdown: `p50 = 0.437 ms`, `p95 = 0.596 ms` · final shutdown `11.209 ms`, `0` leftover processes | **`PASS`** *(proxy only; excludes target app / `systemd-run`)* |

---

## 3. Known Boundaries & Open Gates

1. **`P03` CPU Projection (`[ESTIMATE]`):** `0.89%`–`0.97%` values are linear projections from unshaped `~5.8–6.1 Gbps` loopback burst runs; direct shaped `100 Mbit/s` testing remains open.
2. **`P05` Scope Boundary:** `1.069 ms` / `1.325 ms` covers only the standalone `LocalLoopbackProxy` process lifecycle, not `systemd-run --user` scope launch or target application startup.
3. **Multi-User VM Gate (`TEST-V2-S02-VM`):** **`PASS`** on QEMU/KVM (`2026-12-19`, see [VM_SECURITY_EVIDENCE.md](./VM_SECURITY_EVIDENCE.md)).
4. **Release Gate:** **Alpha = `GO`**, **Production Release = `NO-GO`** (awaits M8 tagged source archive, SHA-256 checksums, and `PKGBUILD` `namcap` cleanup).
