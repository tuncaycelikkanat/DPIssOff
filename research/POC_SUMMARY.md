# DPIssOff — Phase 1 & 1B PoC Results Summary and Freeze Assessment (`POC_SUMMARY`)

This document summarizes the final central aggregator results ([aggregated_poc_status.json](./results/aggregated_poc_status.json)) obtained by re-running the 17 PoC experiments (`POC-01`..`POC-17`) in `docs/POC_PLAN.md` on the real Arch Linux host after fixes, `rust_tokio_bench` (`tokio 1.54.1`) vs `rust_std_bench` measurements, and the Phase 2 readiness status of `docs/ARCHITECTURE_FREEZE.md` gates.

**Final Host Evidence Total Status (17 PoCs):** **`13 PASS`**, **`4 PARTIAL`**, **`0 FAIL`**, **`0 BLOCKED`**, **`0 NOT RUN`** *(Runner: Failed steps `0`, Blocked steps `0`)*.

---

## 1. Final Central PoC Results Table (`aggregated_poc_status.json`)

| PoC ID | Requirement | Final Status (Host) | Passed / Failed / Blocked | Evidence References | Remaining Limitations & Disposition |
| :--- | :--- | :---: | :---: | :--- | :--- |
| **`POC-01`** | `REQ-V2-F02`, `F09`, `S05` | **`PARTIAL`** | `4 / 0 / 1` | [launcher_lifecycle.json](./results/host/launcher_lifecycle.json), [systemd_scope_poc.json](./results/host/systemd_scope_poc.json) | `systemd-run --user --scope --slice=app.slice`, `argv`, non-leakage of `ALL_PROXY`, and single-instance check passed; `/usr/bin/discord` not installed on host → **`DEFER TO APPLICATION INTEGRATION`**. |
| **`POC-02`** | `REQ-V2-F02`, `I01` | **`PARTIAL`** | `4 / 0 / 1` | [proxy_isolation.json](./results/host/proxy_isolation.json), [chromium_proxy_poc.json](./results/host/chromium_proxy_poc.json) | Real `Chromium 158` `--proxy-server=socks5://...` local HTTP verified; Discord/Electron/Node/updater and UDP behaviors not measured with live client → **`DEFER TO APPLICATION INTEGRATION`**. |
| **`POC-03`** | `REQ-V2-F09`, `I03` | **`PASS`** | `5 / 0 / 0` | [launcher_lifecycle.json](./results/host/launcher_lifecycle.json), [systemd_scope_poc.json](./results/host/systemd_scope_poc.json) | `pidfd_open`, `/proc` `start_time`, child process remaining in scope after parent exit (`populated_right_after_parent_exit="1"`), scope cleanup on natural exit (`collected`, `2111.28 ms`), and Scope B independence verified. |
| **`POC-04`** | `REQ-V2-F03`, `F04` | **`PASS`** | `5 / 0 / 0` | [proxy_isolation.json](./results/host/proxy_isolation.json) | Separate `:0` ephemeral ports, zero profile cross-talk, `max_connections` quota, `0x07` command rejection, and session C health after session A closure verified (Python test harness). |
| **`POC-05`** | `REQ-V2-I01` | **`PASS`** | `5 / 0 / 0` | [proxy_isolation.json](./results/host/proxy_isolation.json), [netns_lab_poc.json](./results/host/netns_lab_poc.json) | 3-app selectivity (`App B` connected directly, zero env/proxy leak) verified on loopback and in isolated `userns+netns` (`lo_up=true`) (observational selectivity; `100% byte` criterion revised). |
| **`POC-06`** | `REQ-V2-S03` | **`PASS`** | `4 / 0 / 0` | [security_access.json](./results/host/security_access.json) | Loopback/RFC1918/CGNAT/ULA/`::ffff:`/disallowed-port and DNS rebinding targets received `0x02`; `flip-rebind.test` resolved only `1` time; malformed SOCKS5 did not crash. |
| **`POC-07`** | `REQ-V2-S02`, `I02` | **`PARTIAL`** | `4 / 0 / 1` | [security_access.json](./results/host/security_access.json) | `NETLINK_SOCK_DIAG` (v4/v6), `/proc/net/tcp{,6}` fallback, and fail-closed on lookup error passed; **same-UID port discovery and connection verified**. Multi-user `UID 1001 vs 1000` + `hidepid=2` VM test missing → **`MANDATORY SECURITY GATE BEFORE ALPHA`**. |
| **`POC-08`** | `REQ-V2-F05` | **`PASS`** | `2 / 0 / 0` | [ipv4_ipv6_dns.json](./results/host/ipv4_ipv6_dns.json) | Loopback dual-stack (`v4->v4`, `v4->v6`, `v6->v6`, `v6->v4`, `ATYP 0x03/04`) and `::ffff:` canonicalization verified. |
| **`POC-09`** | `REQ-V2-F08` | **`PARTIAL`** | `7 / 0 / 1` | [ipv4_ipv6_dns.json](./results/host/ipv4_ipv6_dns.json), [chromium_proxy_poc.json](./results/host/chromium_proxy_poc.json) | Mock DNS guardrails (`0x04`, multi-IP `0x02`) + real `Chromium 158` `ATYP 0x03` remote DNS delegation verified; real Electron async DNS test not performed → **`DEFER TO APPLICATION INTEGRATION`**. |
| **`POC-10`** | `REQ-V2-F07`, `S06` | **`PASS`** | `3 / 0 / 0` | [tcp_protocol.json](./results/host/tcp_protocol.json) | `4096 B` response arrived losslessly after client `SHUT_WR`; stalled half-close cleaned up on timeout; `0` FD leaks (`9 -> 9`). |
| **`POC-11`** | `REQ-V2-F07` | **`PASS`** | `4 / 0 / 0` | [tcp_protocol.json](./results/host/tcp_protocol.json) | Server-speaks-first banner relayed within `< 50 ms` (did not wait for `2000 ms` peek timeout). |
| **`POC-12`** | `REQ-V2-S06`, `F07` | **`PASS`** | `7 / 0 / 0` | [tcp_protocol.json](./results/host/tcp_protocol.json) | Handshake/idle timeout, upstream refused (`0x05`), partial R/W, `256 KiB` backpressure, TCP `RST`, and `0` FD leaks verified. |
| **`POC-13`** | `REQ-V2-S06` | **`PASS`** | `6 / 0 / 0` | [performance_limits.json](./results/host/performance_limits.json), [rust_std_bench.json](./results/host/rust_std_bench.json), [rust_tokio_bench.json](./results/host/rust_tokio_bench.json) | **Tokio `1.54.1` `current_thread` + `max_blocking_threads(16)` (`OQ-11`)** verified across two independent host runs (`256/256` connections, `7.17–7.18 MiB` RSS, `522` FDs, `1` normal / `17` peak blocking threads). `rust_std_bench` could open only `169/256` connections (`508` threads, `1018` FDs). |
| **`POC-14`** | `REQ-V2-F10`, `I03` | **`PASS`** | `2 / 0 / 0` | [launcher_lifecycle.json](./results/host/launcher_lifecycle.json) | `SIGINT` (`15.38 ms`) and `SIGTERM` (`15.29 ms`) closed the listener, preserved `0700`/`0600` permissions, and deleted the session JSON. |
| **`POC-15`** | `REQ-V2-F10`, `I03` | **`PASS`** | `5 / 0 / 0` | [launcher_lifecycle.json](./results/host/launcher_lifecycle.json) | `SIGKILL` fail-closed, session B healthy, stale and forged `start_time` PID-reuse JSON pruned with zero false signals. |
| **`POC-16`** | `REQ-V2-F06`, `F07` | **`PASS`** | `5 / 0 / 0` | [tcp_protocol.json](./results/host/tcp_protocol.json) | Bounded `<= 16 KiB` synthetic TLS SNI / HTTP Host parsing, `0` exceptions on `200` malformed inputs, and SHA-256 identical fail-open relay verified (not proof of ISP DPI). |
| **`POC-17`** | `REQ-V2-F07`, `I01` | **`PASS`** | `3 / 0 / 0` | [netns_lab_poc.json](./results/host/netns_lab_poc.json), [tcp_protocol.json](./results/host/tcp_protocol.json) | `4` synthetic loopback packets captured with `tcpdump` inside isolated `userns+netns` (`lo` up) (`rc=0`, `238 packets received by filter`); **evidence of isolated lab observation only**, not proof of real ISP network or DPI effectiveness. |

---

## 2. Canonical Architectural Revisions (Phase 2 Architecture Freeze)

Detailed analysis and decision records have been incorporated into the canonical documents:
- **`TEST-V2-E01` / `POC-05` Revision:** The impossible "100% byte/packet identity" criterion (due to natural differences in TCP sequence numbers, ephemeral ports, timing, kernel scheduling, and socket buffering) was updated to observable application selectivity and structural connection path criteria ([docs/TEST_STRATEGY.md](../docs/TEST_STRATEGY.md)).
- **`PARTIAL` PoC Dispositions and Freeze Gates (`G1`–`G6`):** Details are in [docs/ARCHITECTURE_FREEZE.md](../docs/ARCHITECTURE_FREEZE.md).

### Final 3-Tier Readiness Decision (Summary)
1. **Architecture Freeze Readiness:** **`CONDITIONAL GO`** *(`OQ-08` `MIT OR Apache-2.0` approved; awaiting `G6` residual risk acceptance).*
2. **Core Implementation Readiness:** **`GO`** *(May proceed to Milestone 1 on `feature/workspace-foundation` following user `develop` merge / Phase 3 kickoff approval).*
3. **Production Release Readiness:** **`NO-GO`** *(No production code yet; mandatory pre-Alpha `POC-07` multi-UID VM security gate and full test/security suite must be completed).*
