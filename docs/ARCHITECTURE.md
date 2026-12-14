# DPIssOff — System Architecture and Performance Model (`ARCHITECTURE`)

This document defines the daemonless, rootless, session-based system architecture of DPIssOff Architecture V2, the components removed from V1, the TCP/TLS layer model, and the mathematical resource/performance budget.

---

## 1. Architectural Overview (Daemonless, Rootless, Session-Based)

DPIssOff V2 MVP (`v0.1`) uses an isolated, self-managing session model per invocation (`ADR-V2-002`):
- The **`dpissoff run <profile>`** command validates the profile in its own process (`tokio` `current_thread`), opens an ephemeral loopback SOCKS5 listener (`127.0.0.1:0` and optional `[::1]:0`), starts the application inside `systemd-run --user --scope --slice=app.slice`, and monitors its lifecycle via `pidfd` + `cgroup.events`.
- When the session ends (`SIGTERM`, `SIGINT`, `dpissoff stop`, or application exit), the listener, sockets, `systemd` scope, and `$XDG_RUNTIME_DIR/dpissoff/sessions/<id>.json` file are closed and cleaned up directly by the same session.

```mermaid
flowchart LR
    U["dpissoff run discord"] -->|"argv + --proxy-server"| SD["systemd-run --user --scope (--slice=app.slice)"]
    SD --> APP["Application Scope (Chromium / Electron)"]
    APP -->|"Loopback Ephemeral SOCKS5 :0"| PROXY["dpissoff Session Proxy (Same Process)"]
    PROXY -->|"NETLINK_SOCK_DIAG UID + SSRF Filter"| CORE["dpissoff-core (Parser + Strategy Plan)"]
    CORE -->|"tlsrec / split or Fail-Open"| UP["Upstream TCP (Internet)"]
    OTHER["Other Applications (Firefox, Steam)"] -->|"Direct (Untouched)"| UP
```

### Components Removed from V1 and YAGNI Rationale

| V1 Component | V2 MVP Status | Why Removed? |
| :--- | :---: | :--- |
| **`dpissoffd` (always-on daemon)** | **Removed** (Deferred to Phase 7) | Per-session process model achieves the same result with zero idle RSS and zero IPC (`ARCH-003`). |
| **`dpissoff-ipc` (`control.sock`)** | **Removed** (Deferred to Phase 7) | Custom JSON framing protocol between CLI and daemon added unnecessary attack and maintenance surface. |
| **`sessions.json` crash reconciliation** | **Removed** | Replaced by simple `$XDG_RUNTIME_DIR/dpissoff/sessions/<id>.json` PID+start-time validation (`REL-001`). |
| **Fixed ports (`47010`/`47011`/`47012`)** | **Removed** | Caused multi-profile collisions (`ARCH-001`) and stale-port issues; replaced with `:0` ephemeral ports. |
| **`dpissoff-helper` & `nftables`** | **Deferred to Phase 7** | MVP is strictly bounded to rootless operation and zero firewall changes (`REQ-V2-S01`). |
| **`zbus` (D-Bus crate tree)** | **Removed** | Dozens of D-Bus crates are unnecessary since `systemd-run --user --scope` runs directly via `argv`. |

*Engineering Evidence:* This simplification aligns with the `REQ-V2-F01..F11` design framework and was verified in experiments `POC-03`/`04`/`05`/`13`/`14`/`15` (`13 PASS`, `4 PARTIAL`, `0 FAIL`). An always-on daemon or helper is justified only if (a) post-Milestone 7 live Discord testing (`POC-02`) mandates transparent capture (`A2`) for non-proxy-flag applications, or (b) GUI (`DPIssOff Desktop`) support is added (`Phase 7`).

---

## 2. Session Data Flow and Execution Order

```mermaid
flowchart TD
    A["SOCKS5 Request (Loopback :0)"] --> B{"NETLINK_SOCK_DIAG: idiag_uid == geteuid()?"}
    B -->|"No / Error (Fail-Closed)"| DROP["Close Connection"]
    B -->|"Yes"| C{"Port in profile.ports & Target IP Not SSRF?"}
    C -->|"No"| REJ["SOCKS5 0x02 Rejection"]
    C -->|"Yes (If ATYP 0x03: Single-Resolution + Post-DNS SSRF)"| D["Upstream TCP Connect (10s Timeout)"]
    D --> E{"tokio::select! (2s Peek Timeout)"}
    E -->|"Upstream Spoke First (Server-Speaks-First)"| FO["Drop 16 KiB Buffer -> Direct Relay"]
    E -->|"Client Data Arrived <= 16 KiB"| P["dpissoff-core Parser (SNI / Host)"]
    P -->|"Parse Error / Timeout / Domain Mismatch"| FO
    P -->|"Domain Matched"| DES["Write Plan (tlsrec / split)"]
    DES --> REL["Drop Buffer -> copy_bidirectional (half_close=30s, idle=300s)"]
    FO --> REL
```

---

## 3. TCP Stream and Protocol Layer Separation

Per `AUDIT_REMEDIATION.md` §1.2, interpreting DPI bypass behavior strictly separates the following 6 concepts:

1. **Application Write Boundaries (`write()`):** Each `write()` call from userspace to a socket merely places bytes into the kernel send buffer; it does not guarantee packet boundaries on the wire (`VERIFIED BY SOURCE` — `tcp(7)`).
2. **TCP Stream Semantics:** TCP is a continuous byte stream that does not preserve message boundaries.
3. **TCP Segment Boundaries (Wire-Level):** Actual IP/TCP packet boundaries leaving the NIC depend on `tcp_write_xmit()`, Nagle, tail coalescing, MSS/PMTU, and timing (`VERIFIED BY SOURCE`); observable only via `tcpdump` on a `veth`/`NIC` (`POC-17`).
4. **TLS Record Boundaries (`RFC 8446` §5.1):** The `tlsrec` technique splits a single `ClientHello` handshake message into multiple `TLSPlaintext` (`0x16`) records within the byte stream (`VERIFIED BY SOURCE`). Even if the kernel coalesces TCP segments, TLS record boundaries remain **deterministic** at the byte level.
5. **Receiver Buffering:** The receiving application's `recv()` timing (e.g., delayed reads in `EXP-03`) merges separately arriving segments into a single userspace read; thus receiver `recv()` output cannot indicate wire segment counts.
6. **Kernel Offload (`TSO`/`GSO`/`GRO`):** Hardware or kernel offload mechanisms may coalesce small writes or segment large writes to MSS (`VERIFIED BY SOURCE`).

**Design Consequence:** `tlsrec` is the primary deterministic technique of the V2 MVP; `split` with `TCP_NODELAY=1` is a complementary technique (`POC-17` observed 4 synthetic loopback packets in an isolated `netns` + `tcpdump` environment, while real ISP/DPI wire effectiveness has not yet been measured). `TCP_MAXSEG` (`mss`) is kept as `COULD` rather than `MUST` because it degrades throughput for the entire connection lifetime.

---

## 4. Performance and Resource Budget (Mathematical Model)

The initial design's `4096`-connection target is unrealistic for a single desktop application session (`PERF-001`). V2 is budgeted to realistic desktop scale per session:
- **Default `max_connections`:** $C_{\text{def}} = 256$ (a single Discord/Chromium session typically opens $10\text{--}60$ concurrent TCP streams `[ASSUMPTION]`).
- **Hard Upper Bound:** $C_{\max} = 1024$.

### 4.1 Mathematical Equations

1. **File Descriptors (FD):**
   $$FD_{\text{total}} = FD_{\text{base}} + 2 \cdot C + FD_{\text{dns}}$$
   - $FD_{\text{base}} \le 24$ (`stdin/stdout/stderr`, `epoll`, `eventfd`, v4/v6 listeners, `pidfd`, `cgroup.events`, `NETLINK_SOCK_DIAG` socket).
   - Each active proxy connection consumes $2$ FDs (client socket + upstream socket).
   - $FD_{\text{dns}} \le 16$ (concurrent DNS `Semaphore(16)`).
   - $C = 256 \implies FD_{\text{total}} \le 24 + 512 + 16 = 552$; $C = 1024 \implies FD_{\text{total}} \le 24 + 2048 + 16 = 2088$.
   - **Startup Guard:** At launch, `dpissoff` reads the `getrlimit(RLIMIT_NOFILE)` soft limit; it caps the effective ceiling at $(RLIMIT_{\text{soft}} - 64) / 2$ so it does not exceed `max_connections` (`EMFILE` prevention).
2. **Userspace Memory (RSS) & Handshake Buffer Pool:**
   $$M_{\text{userspace}} \approx M_{\text{base}} + H_{\max} \cdot B_{\text{peek}} + C \cdot (2 \cdot B_{\text{relay}} + M_{\text{task}})$$
   - $M_{\text{base}} \approx 8\text{--}15\text{ MiB}$ (Rust + `tokio` `current_thread` baseline, `[ASSUMPTION]`).
   - Handshake-phase $16\text{ KiB}$ (`B_peek`) buffers are bounded by a separate `Semaphore(max_handshakes = 64)` ($64 \times 16\text{ KiB} = 1\text{ MiB}$ peak) and are **`drop()`ped before relay starts** as soon as the handshake finishes.
   - During relay, `tokio::io::copy_bidirectional` uses $2 \times 8\text{ KiB} = 16\text{ KiB}$ buffers by default (`VERIFIED BY SOURCE`) + task/socket state $M_{\text{task}} \approx 4\text{ KiB} \implies \sim 20\text{ KiB}$/connection.
   - $C = 256 \implies M_{\text{userspace}} \approx 15 + 1 + (256 \times 20\text{ KiB}) \approx 21\text{ MiB}$.
   - $C = 1024 \implies M_{\text{userspace}} \approx 15 + 1 + (1024 \times 20\text{ KiB}) \approx 36\text{ MiB}$.
3. **Kernel Socket Buffers & Backpressure:**
   - Kernel `sk_rmem` / `sk_wmem` buffers are separate from process RSS (`rmem_default`/`tcp_rmem`).
   - Because `copy_bidirectional` does not issue the next `read()` in a given direction until the previously read bytes are written to the peer, a slow upstream/client naturally fills the TCP window and applies **backpressure** without growing userspace buffers (`VERIFIED BY SOURCE`).
4. **Tokio Runtime & Blocking Thread Pool:**
   - Uses `tokio::runtime::Builder::new_current_thread()` (1 async worker thread).
   - Tokio's default `512`-thread limit (`VERIFIED BY SOURCE`) for `getaddrinfo` and `systemd-run` waits is explicitly capped via **`.max_blocking_threads(16)`**; DNS resolutions are additionally gated behind `Semaphore(16)`.
5. **Connection Timeouts (6 Fixed Bounds):**
   - `socks5_handshake_timeout`: `5 s`
   - `dns_timeout`: `5 s`
   - `upstream_connect_timeout`: `10 s`
   - `initial_peek_timeout`: `2 s`
   - `half_close_timeout`: `30 s`
   - `idle_timeout`: `300 s`

### 4.2 PoC Benchmark Measurements vs. Production Acceptance Targets

> [!IMPORTANT]
> The PoC measurements below come from a bare Rust/Tokio prototype (`dpissoff-poc-tokio-bench`, `tokio 1.54.1` `current_thread + max_blocking_threads(16)`) (`POC-13`, Run 1 & Run 2). **PoC prototype results do not substitute for full production binary (`dpissoff-cli`) acceptance tests (`TEST-V2-P01..P05`);** the production binary will consume additional FDs (`FD_base`) and memory due to `NETLINK_SOCK_DIAG`, profile loading, `pidfd`/`cgroup.events`, and the parser layer. Peak throughput (`7503 Mbps`) or lowest latency (`0.063 ms`) numbers are not product guarantees.

1. **Verified Prototype FD Formula:** $FD_{\text{total}} = FD_{\text{base}} + 2 \times \text{concurrent\_connections}$ (`10 + 2×256 = 522` FDs, `10` FDs after cleanup; Run 1 & Run 2). *Note:* In the production binary, `systemd` scope / `pidfd` / `NETLINK_SOCK_DIAG` FDs will be added to $FD_{\text{base}}$.
2. **Thread-per-Connection Rejection (`rust_std_bench`):** The `std::net` prototype reached only `169` of the `256`-connection target, spawning `508` OS threads and `1018` FDs; the necessity of `Tokio current_thread` is experimentally proven (`OQ-11` → `RESOLVED`).

| Metric | PoC Measurement (Tokio Run 1 / Run 2) | Production Acceptance Target (`TEST-V2-P*`) | Test / Measurement Method | Verification Status |
| :--- | :---: | :---: | :--- | :---: |
| **Idle RAM (`VmRSS`)** | `2.83 MiB` / `2.82 MiB` | **`≤ 15 MiB`** (gate: `≤ 20 MiB`) | `/proc/<pid>/status` `VmRSS` | `PARTIALLY VERIFIED` *(PoC passed; awaiting production code)* |
| **Active RAM (`256` connections)** | `7.18 MiB` / `7.17 MiB` (`256/256`) | **`≤ 25 MiB`** (gate: `≤ 35 MiB`) | `VmHWM` + `/proc/<pid>/fd` (`522` FD PoC) | `PARTIALLY VERIFIED` *(PoC passed; awaiting production code)* |
| **Active RAM (`1024` connections)** | Not run in PoC (up to `256`) | **`≤ 45 MiB`** (gate: `≤ 64 MiB`, FD `≤ 2150`) | `testkit/lab` stress test | `THEORETICAL` *(Milestone 7 stress test)* |
| **Startup / Shutdown (median)** | `0.73 / 0.65 ms` (R1) · `0.66 / 0.85 ms` (R2) | `< 50 ms` / `< 1000 ms` | Multi-run median | `PARTIALLY VERIFIED` *(PoC passed)* |
| **Added connection latency (`p95`)** | `0.063 ms` (R1) · `0.385 ms` (R2) | **`≤ 2 ms`** (gate: `≤ 3 ms`, excluding desync) | Loopback accept + passthrough p95 | `PARTIALLY VERIFIED` *(Variance observed; production adds `sock_diag`)* |
| **Local 16 MiB throughput / CPU** | `7503.0 Mbps` / `3292.8 Mbps` (`3` / `7` ticks) | **`≥ 80%`** of baseline, **`≤ 10%`** (`≤ 15%`) CPU @100M | `testkit/lab` (`veth` + HTTP/iperf3) | `PARTIALLY VERIFIED` *(Production HTTP/TCP tests in Milestone 7)* |
| **OS Thread / Blocking Ceiling** | `1` normal / **`17`** peak (`32` blocking tasks) | **`≤ 20` OS threads** (never `> 24`) | `/proc/<pid>/status` `Threads` | `VERIFIED BY EXPERIMENT` *(Prototype `max_blocking_threads(16)`)* |
