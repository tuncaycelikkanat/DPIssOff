# DPIssOff — Audit Remediation and Audit-of-the-Audit (`AUDIT_REMEDIATION`)

This document records the independent technical audit report under `audit/` (`FINDINGS.md`, `REMEDIATION_PLAN.md`, `FINAL_VERDICT.md`), the audit's own technical gaps (§1), and the final Architecture V2 dispositions of all 14 findings and 14 `REM-*` tasks.

> [!IMPORTANT]
> At this stage, no fix has been implemented in code yet. Therefore, **no finding is marked `RESOLVED`**. Current statuses are tracked as `SPECIFIED IN V2`, `PENDING POC`, or `DEFERRED TO PHASE 7`.

---

## 1. Audit of the Audit (Independent Technical Scrutiny)

Although the prior audit report (`audit/`) caught many real contradictions, several of its recommendations contained overly absolute claims or scope-exceeding generalizations. Six critical areas are re-evaluated below.

### 1.1 UID Verification Is Not Application Identity

The Antigravity audit recommended peer UID verification via `NETLINK_SOCK_DIAG` (`idiag_uid == geteuid()`) on the loopback SOCKS5 listener (`SEC-001`, `EXP-01`). V2 strictly separates the technical boundaries of this recommendation:

- **`NETLINK_SOCK_DIAG` is strictly a user-level (UID) check (`VERIFIED BY SOURCE` — `net/ipv4/inet_diag.c`, `sk_uid(sk)`).** Discord, Firefox, Steam, `curl`, or an unauthorized browser extension running under the same Linux user (`UID 1000`) carry the exact same `UID`.
- **`EXP-01` (`audit/TEST_RESULTS.md`) only showed `idiag_uid=1000` on a TCP connection within the same process and same `UID=1000` (`PARTIALLY VERIFIED`).** That experiment guarantees neither cross-user rejection (`UID 1001 -> UID 1000`) nor intra-user application identity verification.
- **An ephemeral port (`127.0.0.1:0`) is not an authentication mechanism:** Any process under the same user can discover and connect to the open loopback port via `/proc/net/tcp`, `ss`, `NETLINK_SOCK_DIAG`, or `/proc/<pid>/cmdline`.
- **Listening on loopback alone is not a security boundary:** Destination IP and port policy (`REQ-V2-S03`) is mandatory due to pivot (SSRF) risk to local services.

**MVP (`v0.1`) Guarantee Breakdown (5 Guarantees):**

| # | Guarantee Statement | MVP V2 Status | Evidence / Rationale |
| :-: | :--- | :--- | :--- |
| 1 | **Not modifying unselected applications' network settings** | **GUARANTEED** (`REQ-V2-I01`) | System proxy/DNS/firewall are unchanged; `ALL_PROXY`/`HTTPS_PROXY` env vars are not injected. |
| 2 | **Processing supported connections of the selected application** | **CONDITIONALLY GUARANTEED** (`REQ-V2-F02`, `REQ-V2-F07`) | Covers only Chromium/Electron TCP streams that honor `--proxy-server`; actual coverage will be verified in `POC-02`. |
| 3 | **Blocking proxy access by other users** | **GUARANTEED IN DESIGN, AWAITS VM VERIFICATION** (`REQ-V2-S02`, `REQ-V2-I02`) | `NETLINK_SOCK_DIAG` (`idiag_uid == geteuid()`) + fail-closed policy (`PARTIALLY VERIFIED`, multi-user `POC-07` required). |
| 4 | **Blocking proxy access by other processes of the same user** | **NOT GUARANTEED (OUT OF SCOPE)** | Within the Linux UID trust boundary, same-UID processes can observe and connect to the loopback port; `sock_diag` does not block this. |
| 5 | **Covering all network traffic of the selected application** | **NOT GUARANTEED (MVP LIMITATION)** | Node.js core modules, external updaters, UDP media, and system DNS (`nss-resolve`) may remain outside `--proxy-server` (`THEORETICAL`, `POC-02`/`POC-09`). |

### 1.2 TCP Stream and Packet Boundaries

Experiment `EXP-03` in the audit showed that even with `TCP_NODELAY=1` enabled, two separate `write()` calls (`"HELLO"`, `"WORLD"`) can be read in a single `recv()` call (`'HELLOWORLD'`) on loopback (`VERIFIED BY EXPERIMENT` — for receiver/stream coalescing only). However, that experiment is **not proof of how many TCP segments were sent on the wire**:

- **Application write boundaries:** Application `write()` / `send()` calls only copy data into the kernel socket send buffer (`VERIFIED BY SOURCE` — `tcp(7)`).
- **TCP stream semantics:** TCP is a byte stream without message boundaries; receiver `recv()` may split a single `write()` or coalesce multiple segments.
- **TCP segment boundaries (wire-level):** Actual TCP segments leaving the network interface depend on `tcp_write_xmit()`, Nagle, tail coalescing, MSS/PMTU, and timing; they can only be observed via `tcpdump` capture on `veth`/`NIC` (`POC-17`).
- **TLS record boundaries (`RFC 8446` §5.1):** The `tlsrec` technique inserts multiple `TLSPlaintext` (`0x16`) headers into the byte stream; because this is application-level byte framing, it is preserved even if the kernel coalesces segments (`VERIFIED BY SOURCE`).
- **Receiver buffering:** The receiving socket's `recv()` timing (e.g., the `20 ms` sleep in `EXP-03`) coalesces separately arriving segments into one userspace read; thus receiver `recv()` count cannot measure wire segment count.
- **Kernel offload (TSO/GSO/GRO):** The NIC hardware/software offload layer may coalesce small segments or split large writes into MSS chunks (`VERIFIED BY SOURCE`).

*V2 Decision:* The `split` strategy is documented as a secondary/complementary stream step that does not guarantee wire segmentation certainty; it is not considered successful until real wire behavior is measured with `POC-17` (`veth` + `tcpdump`). `TCP_MAXSEG` (`mss`) is downgraded from `MUST` to `COULD` due to permanent throughput degradation.

### 1.3 Pure Rust Netlink Is Not Mandatory

The audit declared using pure Rust netlink (`NETLINK_NETFILTER`) instead of `libnftables` C FFI a P0 mandate (`ARCH-002`, `REM-004`). V2's independent evaluation:

- **The license finding is accurate (`VERIFIED BY SOURCE`):** The Netfilter `COPYING` file explicitly specifies **`GPL-2.0-only`** ("or any later version" absent) for `nftables` / `libnftables`, which is incompatible with `GPL-3.0-or-later` and `Apache-2.0`.
- **However, the conclusion that "pure Rust netlink is automatically safer and more maintainable" is overstated:**
  - Binary netlink attribute encoding for `NETLINK_NETFILTER` / `nfnetlink` batches + `nft_expr` (especially `socket cgroupv2`, `nat redirect`, `reject`, and `set` interval elements) is complex and requires exact maintenance against the kernel ABI.
  - Pure Rust `nftables` crates in the Rust ecosystem (`rustables`, etc.) have limited maturity and maintenance continuity (`ASSUMPTION`); writing a raw `AF_NETLINK` attribute parser/serializer also incurs substantial development and testing cost.
  - Conversely, because the helper process is a separate TCB, the comparison between `nft` C FFI (a `GPL-2.0-only`-compatible distribution boundary or separate process boundary) vs pure Rust netlink should be made **in Phase 7 (during the A2 helper phase)**.
- **Not an MVP Prerequisite:** Architecture V2 MVP (`v0.1`) has **no** `dpissoff-helper`, `nftables`, or netfilter rule management. Therefore, netlink library choice is not a Phase 0/MVP blocker (`ADR-V2-002`, `ADR-V2-008`).

### 1.4 Firewall `flags owner` Issue (`COMPAT-001`)

The audit noted that using `table inet dpissoff { flags owner }` breaks `nft flush ruleset` and `sudo nft delete table` with `EPERM`:

- **The kernel/nftables mechanism is verified by primary source (`VERIFIED BY SOURCE`):** Linux `net/netfilter/nf_tables_api.c` (`NFT_TABLE_F_OWNER`, `nlportid` check) and `firewalld` `NftablesTableOwner` documentation confirm that tables with the `owner` flag reject modification/deletion with `EPERM` from any socket other than the owning netlink socket (including root).
- **Experimental verification is missing (`NOT VERIFIED BY EXPERIMENT`):** Because `CAP_NET_ADMIN` and `unshare` were disabled in the `EXP-04` environment, this behavior has not yet been executed and tested in a VM.
- **V2 Decision:** Technical finding `COMPAT-001` is valid, but because no firewall/nftables changes are made in the MVP, resolving it (removing `flags owner` + `ExecStopPost` or isolated table lifecycle) is deferred to the **Phase 7 (Future Architecture)** design.

### 1.5 UDP and Discord Compatibility (`COMPAT-002`)

- TCP/SOCKS5 proxy support is **not synonymous** with full Discord compatibility.
- The UDP (`STUN`/`DTLS-SRTP`/`RTP`) behavior of Discord's voice, video, and screen-sharing components and target ISP UDP blocking status have not yet been measured (`UNKNOWN`).
- A stream-level TCP proxy (`v0.1`) cannot intercept or modify UDP media flows.
- In V2, UDP/NFQUEUE (`A3`) is not forced into an early MVP; instead, each feature is honestly specified with an individual status (none `VERIFIED SUPPORTED`) in [DISCORD_COMPATIBILITY.md](./DISCORD_COMPATIBILITY.md), and claiming "full Discord support" in README/marketing copy is **prohibited**.

### 1.6 Narrowing P0 Scope (Daemonless MVP Decision)

The initial audit's `REMEDIATION_PLAN.md` placed `REM-014` (daemonless MVP evaluation) after `P3`, while putting A2 helper issues such as `REM-004` (`libnftables` vs pure Rust netlink) and `REM-005` (`flags owner` vs `flush ruleset`) into `P0`. That ordering is inconsistent:

- If the `v0.1` MVP is **rootless, daemonless, and session-based**, then `dpissoff-helper`, `nftables`, `flags owner`, `Global Mode`, `eBPF`, `NFQUEUE`, `dpissoffd.service`, and system-wide crash reconciliation are removed entirely from the MVP.
- Therefore, in V2, `REM-014` was promoted to a **Phase 0 early architectural decision**; `REM-004`, `REM-005`, `REM-011`, `REM-012`, and `REM-013` were moved to Phase 7.

---

## 2. Evaluation of All Audit Findings (`ARCH-001`..`DOC-001`)

| Finding ID | Decision | Brief Rationale | Target Version |
| :--- | :---: | :--- | :--- |
| `ARCH-001` | **ACCEPT** | Shared port breaks multi-profile; solved with per-session ephemeral ports | `v0.1` (MVP) |
| `COMPAT-001` | **PARTIALLY ACCEPT** | Kernel `EPERM` risk `VERIFIED BY SOURCE`, but not yet experimentally measured; no `nft` in MVP | Phase 7 (`A2`) |
| `SEC-001` | **PARTIALLY ACCEPT** | Loopback `NO AUTH` + SSRF gap valid; however, `sock_diag` is only a cross-UID boundary, not app identity | `v0.1` (MVP) |
| `SEC-002` | **PARTIALLY ACCEPT** | Helper `CAP_NET_ADMIN` and TOCTOU risks valid; pure Rust netlink mandate overstated; no helper in MVP | Phase 7 (`A2`) |
| `ARCH-002` | **PARTIALLY ACCEPT** | `libnftables` `GPL-2.0-only` conflict `VERIFIED BY SOURCE`; P0 pure Rust netlink mandate unnecessary in MVP | Phase 0 (`ADR-V2-008`) / Phase 7 |
| `PERF-001` | **ACCEPT** | Mathematical contradiction of `4096` connections × 2 FD / RAM / Tokio `512` threads is accurate | `v0.1` (MVP) |
| `ISO-001` | **ACCEPT** | `systemd` scope is not network isolation; `--slice=app.slice` and wrapper single-instance were missing | `v0.1` (MVP) |
| `COMPAT-002` | **PARTIALLY ACCEPT** | Product expectation risk is real; solution is an honest scope contract + `POC-02`/`POC-17`, not early `NFQUEUE` | `v0.1` (MVP scope) / Phase 7 (`UDP`) |
| `REL-001` | **ACCEPT** | A1 natural fail-closed breaks on daemon restart with ephemeral ports; daemonless session simplifies this | `v0.1` (MVP) / Phase 7 (`A2`) |
| `SEC-003` | **ACCEPT** | `PrivateTmp=yes` causes `226/NAMESPACE` in user units; no daemon unit in MVP, rule preserved for Phase 7 | `v0.1` (removed) / Phase 7 |
| `ARCH-003` | **ACCEPT** | 5 crates + always-on daemon + IPC is over-engineering for MVP; 2-crate daemonless V2 chosen | `v0.1` (MVP) |
| `PROTO-001` | **ACCEPT** | `TCP_MAXSEG` permanent throughput loss, `2s` server-speaks-first stall, and missing half-close/idle timeout are real | `v0.1` (MVP) |
| `TEST-001` | **ACCEPT** | Requiring VM tests in the MVP acceptance gate was inconsistent; MVP gate separated as 100% rootless | `v0.1` (MVP) |
| `DOC-001` | **ACCEPT** | Cross-document port/CLI/tag inconsistencies; cleaned up with V2 single-source discipline | `v0.1` (Phase 0) |

### Detailed Finding Records

#### `ARCH-001` — Single Shared Listener Port Breaks Multi-Profile
- **Decision:** `ACCEPT`
- **Technical Rationale:** A static single port (`47010`) cannot deterministically distinguish which profile's `domains` and `strategies` rules apply across concurrent sessions.
- **Existing Evidence:** `CONTRADICTED` (within V1 design: `MVP_SPECIFICATION.md:92` vs `REQUIREMENTS.md:57`).
- **Sufficiency of Audit Recommendation:** Sufficient — per-session ephemeral loopback ports (`127.0.0.1:0` / `[::1]:0`) solve the problem at the root.
- **V2 Resolution:** Under the daemonless session model, each `dpissoff run` opens an isolated ephemeral port pair in its own process and binds profile context directly to that listener.
- **Affected Requirements & ADRs:** `REQ-V2-F03`, `REQ-V2-F04`; `ADR-V2-002`, `ADR-V2-004`.
- **Verification Method:** `POC-04`, `TEST-V2-E02` — Status: `SPECIFIED IN V2 / PENDING POC` — **Target Version:** `v0.1` (MVP).

#### `COMPAT-001` — `nftables` `flags owner` vs `flush ruleset` (`EPERM`)
- **Decision:** `PARTIALLY ACCEPT`
- **Technical Rationale:** It is accurate that `flush ruleset` or `delete table` calls from outside the socket owning an `NFT_TABLE_F_OWNER` table (including root) are rejected with `EPERM`; however, there is no `nftables` in the MVP.
- **Existing Evidence:** `VERIFIED BY SOURCE` (`nf_tables_api.c`, `nft(8)`, `firewalld` `NftablesTableOwner`); `NOT VERIFIED BY EXPERIMENT` in a VM yet.
- **Sufficiency of Audit Recommendation:** `ExecStopPost` + standard table is reasonable, but classifying it as P0 is unnecessary for the MVP scope.
- **V2 Resolution:** All `nftables`/helper components were removed from the MVP; the `flags owner` vs `ExecStopPost` decision was deferred to the Phase 7 VM spike.
- **Affected Requirements & ADRs:** `REQ-V2-S01` (no firewall changes in MVP); `ADR-V2-002`.
- **Verification Method:** Phase 7 VM test (`systemd reload nftables` + `SIGKILL` recovery) — Status: `DEFERRED TO PHASE 7` — **Target Version:** Phase 7 (`A2`).

#### `SEC-001` — Unauthenticated Loopback SOCKS5 and Missing SSRF Protection
- **Decision:** `PARTIALLY ACCEPT`
- **Technical Rationale:** Allowing other users to use a `NO AUTH` loopback listener and leaving it open to private IPs (SSRF) is a valid HIGH vulnerability. However, the audit came close to misframing `NETLINK_SOCK_DIAG` as application isolation/identity (§1.1).
- **Existing Evidence:** `VERIFIED BY EXPERIMENT` (`EXP-02`: `AF_INET` `SO_PEERCRED` returns `pid=0, uid=-1`; `EXP-01`: `idiag_uid=1000` read within the same process); multi-user rejection is `PARTIALLY VERIFIED` (no VM/multi-user test).
- **Sufficiency of Audit Recommendation:** Partially sufficient (`NETLINK_SOCK_DIAG` + ephemeral port + SSRF filter are right, but `::ffff:0:0/96` IPv4-mapped IPv6 bypass and single-resolution DNS rebinding constraints were missing from the audit).
- **V2 Resolution:** Mandatory `idiag_uid == geteuid()` via `NETLINK_SOCK_DIAG` (`/proc/net/tcp{,6}` fallback, fail-closed) on every connection + pre/post-DNS single-resolution SSRF & port allowlist filter (`REQ-V2-S02`, `REQ-V2-S03`); explicit documentation that same-UID processes are out of scope.
- **Affected Requirements & ADRs:** `REQ-V2-S02`, `REQ-V2-S03`, `REQ-V2-I02`; `ADR-V2-005`.
- **Verification Method:** `POC-06`, `POC-07`, `TEST-V2-S02`, `TEST-V2-S03` — Status: `SPECIFIED IN V2 / PENDING POC` — **Target Version:** `v0.1` (MVP).

#### `SEC-002` — `dpissoff-helper` `CAP_NET_ADMIN` Blast Radius and Port TOCTOU
- **Decision:** `PARTIALLY ACCEPT`
- **Technical Rationale:** `CAP_NET_ADMIN` in `init_net` can touch the entire routing/netfilter/XFRM plane; `O_NOFOLLOW` + `fstat` and port inode tracking are necessary. However, partially accepted because there is no helper in the MVP and the pure Rust netlink mandate is not absolute.
- **Existing Evidence:** `VERIFIED BY SOURCE` (`capabilities(7)`, `openat(2)`).
- **Sufficiency of Audit Recommendation:** `O_NOFOLLOW`, `<1024` port rejection, and inode tracking are sound; prohibiting C `libnftables` is overstated.
- **V2 Resolution:** Helper deferred to Phase 7; `O_NOFOLLOW` + inode tracking recorded as Phase 7 security prerequisites.
- **Affected Requirements & ADRs:** Phase 7 requirements; `ADR-V2-002`.
- **Verification Method:** Phase 7 VM security tests — Status: `DEFERRED TO PHASE 7` — **Target Version:** Phase 7 (`A2`).

#### `ARCH-002` — `libnftables` `GPL-2.0-only` License Conflict
- **Decision:** `PARTIALLY ACCEPT`
- **Technical Rationale:** `libnftables` is indeed `GPL-2.0-only` and conflicts with `GPL-3.0-or-later` / `Apache-2.0`. However, the fix is not "mandate writing pure Rust netlink before MVP"; the MVP has no `libnftables`, and `ADR-V2-008` selects the license with this reality in mind.
- **Existing Evidence:** `VERIFIED BY SOURCE` (Netfilter `COPYING`, SPDX `GPL-2.0-only`).
- **Sufficiency of Audit Recommendation:** License finding is accurate; P0 pure Rust netlink mandate is unnecessarily strict.
- **V2 Resolution:** No `libnftables` dependency in MVP; when selecting `MIT OR Apache-2.0` or `GPL-3.0-or-later` in `ADR-V2-008`, the `GPL-2.0-only` conflict is recorded as an explicit constraint for the Phase 7 helper (in Phase 7, either pure Rust netlink is used or a compatible process/license model for the helper is evaluated).
- **Affected Requirements & ADRs:** `REQ-V2-S08`; `ADR-V2-008`.
- **Verification Method:** `T-V2-0.3` (`OQ-08` closure) + `T-V2-3.1` (`cargo deny check licenses`) — Status: `SPECIFIED IN V2 / PENDING DECISION` — **Target Version:** Phase 0/2 (`ADR-V2-008`), netlink decision Phase 7.

#### `PERF-001` — FD, `MemoryMax`, and `TasksMax` Mathematical Contradiction
- **Decision:** `ACCEPT`
- **Technical Rationale:** `4096` connections require `≥ 8224` FDs (> `8192`) and `~156–164 MiB` RAM (> `128M`), and Tokio's default `512` blocking threads exceed the `256` limit. Moreover, a `4096`-connection target for a single application session is unrealistic.
- **Existing Evidence:** `CONTRADICTED` (Mathematical calculation + `VERIFIED BY SOURCE` Tokio `max_blocking_threads=512` and `copy_bidirectional` 2×8 KiB buffers).
- **Sufficiency of Audit Recommendation:** Sufficient — additionally, a handshake buffer pool cap (`max_handshakes`) and startup `RLIMIT_NOFILE` check must be included.
- **V2 Resolution:** Per-session default `max_connections = 256` (hard cap `1024`), `max_blocking_threads(16)`, DNS `Semaphore(16)`, `drop()` of the handshake buffer (`16 KiB`) before relay, and `RLIMIT_NOFILE` compatibility check ([ARCHITECTURE.md](./ARCHITECTURE.md)).
- **Affected Requirements & ADRs:** `REQ-V2-S06`; `ADR-V2-001`.
- **Verification Method:** `POC-13`, `TEST-V2-P01..P05`, `TEST-V2-S07` — Status: `SPECIFIED IN V2 / PENDING POC` — **Target Version:** `v0.1` (MVP).

#### `ISO-001` — A1 `systemd` Scope Illusion and Wrapper/Symlink Escapes
- **Decision:** `ACCEPT`
- **Technical Rationale:** A `systemd` scope is only a process group, not network routing; `--slice=app.slice` must be passed explicitly; because `/usr/bin/discord` may be a wrapper/symlink, a bare `/proc/*/exe` scan can miss a running instance.
- **Existing Evidence:** `PARTIALLY VERIFIED` (`EXP-04`: 5-level `app.slice` cgroup verified; Discord wrapper `UNKNOWN`).
- **Sufficiency of Audit Recommendation:** Sufficient.
- **V2 Resolution:** Docs clarify "process group + `--proxy-server` flag" rather than "network isolation"; `--slice=app.slice` made mandatory; single-instance scan adds `canonicalize()`, `cmdline[0]` / wrapper target, and optional `lockfile` checks (`REQ-V2-F09`).
- **Affected Requirements & ADRs:** `REQ-V2-F09`, `REQ-V2-I01`; `ADR-V2-003`, `ADR-V2-006`.
- **Verification Method:** `POC-01`, `POC-03`, `POC-05`, `TEST-V2-I05`, `TEST-V2-E03` — Status: `SPECIFIED IN V2 / PENDING POC` — **Target Version:** `v0.1` (MVP).

#### `COMPAT-002` — Impact of Missing UDP/Voice Support on Primary Discord Scenario
- **Decision:** `PARTIALLY ACCEPT`
- **Technical Rationale:** If UDP is blocked, a TCP proxy cannot resolve voice/video — this product risk is real. However, the audit's recommendation to "switch early to A3 NFQUEUE if T0.1 finds UDP blocking" undermines single-developer MVP sustainability.
- **Existing Evidence:** `UNKNOWN` (No live ISP UDP or Discord stack measurements).
- **Sufficiency of Audit Recommendation:** Risk identification is accurate; the solution should be keeping product positioning honest.
- **V2 Resolution:** DPIssOff MVP (`v0.1`) is explicitly positioned as a **TCP/TLS (`HTTP/HTTPS/WSS`) stream desync** tool; Discord voice/video/screen share are separated from MVP delivery criteria and no "full Discord support" claim is made ([DISCORD_COMPATIBILITY.md](./DISCORD_COMPATIBILITY.md)). UDP support is left to Phase 7 (`A3`) evaluation.
- **Affected Requirements & ADRs:** `REQ-V2-F07`; `ADR-V2-004`.
- **Verification Method:** `POC-02`, `POC-17` — Status: `SPECIFIED IN V2 / PENDING POC` — **Target Version:** `v0.1` (scope clarity) / Phase 7 (UDP).

#### `REL-001` — Fail-Open Claim vs A1 Fail-Closed & Conntrack Reality
- **Decision:** `ACCEPT`
- **Technical Rationale:** Under A1, if the proxy crashes, application connections drop (natural fail-closed), and restarting a daemon on a new ephemeral port cannot rescue the running app; existing TCP/conntrack sockets cannot be migrated to a new mechanism.
- **Existing Evidence:** `VERIFIED BY SOURCE` (`cgroup-v2.html`, `sk_cgrp_data`).
- **Sufficiency of Audit Recommendation:** Sufficient — the daemonless session model (`REM-014`) eliminates this contradiction.
- **V2 Resolution:** The parser/timeout layer is honestly defined as **fail-open** (`REQ-V2-F07`), and a session process crash as **natural fail-closed**; once a `dpissoff` session ends, newly launched applications revert directly to normal (`ADR-V2-007`). Global Mode routing loop risk is deferred to Phase 7.
- **Affected Requirements & ADRs:** `REQ-V2-F07`, `REQ-V2-F10`, `REQ-V2-I03`; `ADR-V2-007`.
- **Verification Method:** `POC-14`, `POC-15`, `POC-16`, `TEST-V2-R01..R05` — Status: `SPECIFIED IN V2 / PENDING POC` — **Target Version:** `v0.1` (MVP).

#### `SEC-003` — `PrivateTmp=yes` (`226/NAMESPACE`) Failure in User Unit
- **Decision:** `ACCEPT`
- **Technical Rationale:** `PrivateTmp=yes` in `systemd --user` units requires mount/user namespaces and fails with `226/NAMESPACE` on kernels with `unprivileged_userns_clone=0`.
- **Existing Evidence:** `VERIFIED BY SOURCE` (`systemd.exec(5)`).
- **Sufficiency of Audit Recommendation:** Sufficient.
- **V2 Resolution:** The `dpissoffd.service` user unit is completely removed from the V2 MVP; if a daemon unit is added in Phase 7, `PrivateTmp=yes` will strictly be omitted.
- **Affected Requirements & ADRs:** `REQ-V2-S01`; `ADR-V2-002`.
- **Verification Method:** Daemon unit tests in Phase 7 (`kernel.unprivileged_userns_clone=0`) — Status: `SPECIFIED IN V2 (ELIMINATED IN MVP)` — **Target Version:** `v0.1` (eliminated) / Phase 7.

#### `ARCH-003` — Early 5 Crates + Always-On Daemon + IPC Over-Engineering
- **Decision:** `ACCEPT`
- **Technical Rationale:** An always-on daemon, `dpissoff-ipc`, `control.sock`, `sessions.json` reconciliation, and 5 crates are premature abstractions for a `v0.1` MVP; they inflate delivery time and bug surface for a solo developer.
- **Existing Evidence:** `ASSUMPTION` (Architectural effort/complexity analysis, V1 `DEVELOPMENT_ROADMAP.md` 24–34 full-day estimate).
- **Sufficiency of Audit Recommendation:** Very apt — V2 moved directly to the 2-crate (`dpissoff-core` + `dpissoff-cli`) daemonless model.
- **V2 Resolution:** `dpissoffd`, `dpissoff-ipc`, `dpissoff-helper`, and `sessions.json` were removed from the MVP; each `dpissoff run` manages its own session listener and lifecycle ([ARCHITECTURE.md](./ARCHITECTURE.md), [REPOSITORY_STRUCTURE.md](./REPOSITORY_STRUCTURE.md)).
- **Affected Requirements & ADRs:** `REQ-V2-F03`, `REQ-V2-F04`, `REQ-V2-F09`; `ADR-V2-002`.
- **Verification Method:** `POC-03`, `POC-04`, `TEST-V2-I04` — Status: `SPECIFIED IN V2` — **Target Version:** `v0.1` (MVP).

#### `PROTO-001` — `TCP_MAXSEG`, `2s` Server-Speaks-First Stall, and Half-Close
- **Decision:** `ACCEPT`
- **Technical Rationale:** `TCP_MAXSEG` permanently degrades throughput; waiting only on client reads stalls server-speaks-first protocols for `2 s`; omitting `half_close_timeout` and `idle_timeout` causes FD leaks.
- **Existing Evidence:** `VERIFIED BY SOURCE` (`tcp(7)`), `PARTIALLY VERIFIED` (`EXP-03` loopback coalescing only; wire evidence in `POC-17`).
- **Sufficiency of Audit Recommendation:** Sufficient.
- **V2 Resolution:** `mss` downgraded from `MUST` -> `COULD`; concurrent client + upstream listening via `tokio::select!` added on initial read; `half_close_timeout = 30 s` and `idle_timeout = 300 s` made mandatory (`REQ-V2-F07`, `REQ-V2-S06`).
- **Affected Requirements & ADRs:** `REQ-V2-F07`, `REQ-V2-S06`; `ADR-V2-004`.
- **Verification Method:** `POC-10`, `POC-11`, `POC-12`, `POC-17`, `TEST-V2-I02..I03` — Status: `SPECIFIED IN V2 / PENDING POC` — **Target Version:** `v0.1` (MVP).

#### `TEST-001` — VM Tests in MVP Gate and Missing Security Tests
- **Decision:** `ACCEPT`
- **Technical Rationale:** Having P4 VM tests (`TEST-E-ISO-06`, `TEST-S-01`, `TEST-S-05`) inside the MVP gate and lacking SSRF tests deadlocked the delivery gate.
- **Existing Evidence:** `CONTRADICTED` (V1 `MVP_SPECIFICATION.md` vs `TEST_STRATEGY.md` vs `EXP-04` sandbox `unshare` failure).
- **Sufficiency of Audit Recommendation:** Sufficient.
- **V2 Resolution:** MVP test gate restructured to run completely rootless (without VMs); `TEST-V2-S03` (SSRF + DNS rebinding) and `TEST-V2-F04` (`socks5_request` fuzzing) added; multi-user VM tests moved to a separate supplemental gate and Phase 7 scope ([TEST_STRATEGY.md](./TEST_STRATEGY.md)).
- **Affected Requirements & ADRs:** `REQ-V2-S02`, `REQ-V2-S03`, `REQ-V2-I02`, `REQ-V2-I03`.
- **Verification Method:** `TEST_STRATEGY.md` gate audit + CI run — Status: `SPECIFIED IN V2` — **Target Version:** `v0.1` (MVP).

#### `DOC-001` — Cross-Document Inconsistencies
- **Decision:** `ACCEPT`
- **Technical Rationale:** The `listen_v4` contradiction, nonexistent `doctor --cleanup` command, non-standard evidence tags, and unnecessary `zbus` undermined document integrity.
- **Existing Evidence:** `CONTRADICTED` (inconsistencies across V1 documents).
- **Sufficiency of Audit Recommendation:** Sufficient.
- **V2 Resolution:** Each concept within `docs/` is kept in a single canonical file; `zbus` removed; 7 evidence tags enforced; CLI commands and port model synchronized.
- **Affected Requirements & ADRs:** `REQ-V2-F11`, `REQ-V2-S07`; all V2 documents.
- **Verification Method:** Cross-link and consistency check — Status: `SPECIFIED IN V2` — **Target Version:** Phase 0.

---

## 3. Evaluation of All `REM-001..REM-014` Remediation Tasks

| Old Task | Related Finding(s) | V2 Decision | V2 Equivalent / Rationale |
| :--- | :--- | :--- | :--- |
| `REM-001` | `COMPAT-002`, `ISO-01` | **MODIFIED** | Removed live ISP measurement as a mandatory P0 blocker; replaced with controlled local/optional field PoCs (`POC-02`, `POC-17`) and an honest TCP-only Discord contract. |
| `REM-002` | `ARCH-001`, `DOC-001` | **ADOPTED** | Per-session ephemeral port (`127.0.0.1:0` / `[::1]:0`) became the foundation of the V2 session model (`T-V2-3.5`). |
| `REM-003` | `SEC-001` | **ADOPTED & STRENGTHENED** | Added `NETLINK_SOCK_DIAG` + pre/post-DNS single resolution + `::ffff:0:0/96` unwrap + port allowlist; clarified that `sock_diag` boundary is cross-UID only (`T-V2-3.5`, `T-V2-3.6`). |
| `REM-004` | `ARCH-002`, `SEC-002` | **DEFERRED (Partially)** | `libnftables` `GPL-2.0-only` fact recorded in `ADR-V2-008`; P0 pure Rust netlink requirement dropped and deferred to Phase 7 (`T-V2-7.1`). |
| `REM-005` | `COMPAT-001`, `SEC-002` | **DEFERRED** | No `nftables` in MVP; `flags owner` vs `ExecStopPost` decision deferred to Phase 7 (`T-V2-7.1`). |
| `REM-006` | `ISO-001` | **ADOPTED** | Added `--slice=app.slice`, wrapper/symlink `canonicalize()` single-instance, and honest A1 scope definition (`T-V2-4.1`, `T-V2-4.2`). |
| `REM-007` | `TEST-001` | **ADOPTED** | MVP test gate made 100% rootless; added `TEST-V2-S03` (SSRF) and `TEST-V2-F04` (`socks5`) (`T-V2-5.1..5.4`). |
| `REM-008` | `PROTO-001` | **ADOPTED** | `mss` became `COULD`; added `tokio::select!` server-speaks-first, `half_close_timeout=30s`, and `idle_timeout=300s` (`T-V2-3.6`). |
| `REM-009` | `PERF-001` | **ADOPTED & SCALED** | Defined realistic session quota (`256` default / `1024` ceiling), `RLIMIT_NOFILE` guard, `max_blocking_threads(16)`, and DNS `Semaphore(16)` (`T-V2-3.5`, `T-V2-5.5`). |
| `REM-010` | `SEC-003`, `DOC-001` | **ADOPTED** | Daemon user unit removed (`SEC-003` eliminated); document inconsistencies resolved in V2. |
| `REM-011` | `SEC-002` | **DEFERRED** | Helper `O_NOFOLLOW`/inode protection moved to Phase 7 (`T-V2-7.2`). |
| `REM-012` | `REL-001` | **SPLIT** | Fail-open/fail-closed clarity brought into V2 MVP (`ADR-V2-007`); helper IPC timeout & Global Mode loop protection moved to Phase 7 (`T-V2-7.3`). |
| `REM-013` | `COMPAT-001`, `SEC-002` | **DEFERRED** | VM firewall/systemd compatibility suite moved to Phase 7 (`T-V2-7.4`). |
| `REM-014` | `ARCH-003`, `ARCH-001`, `REL-001` | **PROMOTED TO PHASE 0** | Daemonless 2-crate architecture promoted from a `P3` option to the **primary Phase 0 V2 architecture** (`ADR-V2-002`). |

---

## 4. Comparative Architectural Evaluation (3 Designs)

*Disclaimer:* The scores below are not experimental benchmark outputs or objective measurements; they are **reasoned engineering evaluations** across architectural maturity, consistency, and verifiability.

| Category | Maximum | 1. Initial Claude Design | 2. Antigravity Independent Proposal | 3. DPIssOff Architecture V2 |
| :--- | :---: | :---: | :---: | :---: |
| **Technical accuracy** | 15 | 7 | 12 | **13** |
| **Security** | 20 | 10 | 15 | **16** |
| **Application isolation** | 20 | 10 | 14 | **14** |
| **Protocol compatibility** | 10 | 5 | 7 | **7** |
| **Reliability** | 10 | 5 | 7 | **8** |
| **Performance design** | 5 | 2 | 4 | **4** |
| **Testability** | 10 | 6 | 7 | **9** |
| **Maintainability** | 10 | 6 | 8 | **9** |
| **TOTAL** | **100** | **51 / 100** | **74 / 100** | **80 / 100** |

*Note:* V1 and Antigravity scores in this table are recalibrated under the same strict rubric (specifically deducting for `ARCH-001`/`COMPAT-001` in V1 and the `EXP-01`/`EXP-03` over-generalizations and `P0` pure Rust netlink mandate in Antigravity).

### Honest Rationale for the 20 Deducted Points in DPIssOff Architecture V2

Concrete technical reasons why the V2 design is not scored 95–100:
1. **Technical accuracy (−2):** `POC-01..17` have not been executed yet; Arch `/usr/bin/discord` wrapper behavior and `NETLINK_SOCK_DIAG` multi-user behavior still await verification.
2. **Security (−4):** Preventing malicious processes running under the same Linux UID from discovering and using the loopback ephemeral SOCKS5 port cannot be solved within the Linux UID model (`OUT OF SCOPE`); additionally, `sock_diag` multi-user rejection has not yet been tested in a VM.
3. **Application isolation (−6):** MVP A1 only captures Chromium/Electron TCP streams that honor the `--proxy-server` flag; Node.js core modules, external updaters, applications without proxy flags (Firefox), and `systemd-resolved` DNS queries are out of scope (because `A2` is deferred to Phase 7).
4. **Protocol compatibility (−3):** Discord UDP voice/video/screen share are unsupported; `split` wire segmentation and real ISP DPI effectiveness are unmeasured (`UNKNOWN`).
5. **Reliability (−2):** If an MVP session crashes, the running application falls into a **natural fail-closed** state (the user must restart the application due to the ephemeral port); there is no live session migration.
6. **Performance design (−1):** The mathematical resource model is consistent, but benchmarks (`TEST-V2-P01..P05`) have not yet been measured on real code (`THEORETICAL` / `ASSUMPTION`).
7. **Testability (−1):** Multi-user `UID 1000 vs 1001` testing and running the E2E lab where `userns` (`unshare`) is disabled require additional setup.
8. **Maintainability (−1):** Adding a daemon/helper/GUI (`Phase 7`) in the future will require extending the session management layer (an accepted YAGNI trade-off).
