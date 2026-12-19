# DPIssOff — Security Architecture (`SECURITY`)

This document defines the DPIssOff Architecture V2 MVP (`v0.1`) security model, rootless privilege boundaries, local proxy security controls, SSRF/DNS rebinding mitigations, and same-UID versus cross-UID protection boundaries (`REQ-V2-S01..S08`).

---

## 1. Privilege Model (Zero Root, Zero Capabilities)

| Component | Execution Identity | Capabilities | System Modifications |
| :--- | :--- | :--- | :--- |
| **`dpissoff` (CLI + Launcher + Session Proxy)** | Unprivileged user (`UID`); rejects startup if `euid == 0` (`REQ-V2-S01`) | **None** | Zero firewall (`nftables`), zero routing, zero `/etc/` DNS changes, zero persistent services |
| **Target Application Scope** | Same user (`UID`), `app.slice` under `systemd --user` | **None** | Ephemeral session with `--proxy-server` flag only |

*Note:* Because V1's `dpissoff-helper` (`CAP_NET_ADMIN`) and `dpissoffd.service` are absent from the MVP, the helper `confused deputy` (`SEC-002`), `flags owner` `EPERM` (`COMPAT-001`), and `PrivateTmp=yes` `226/NAMESPACE` (`SEC-003`) attack surfaces are completely eliminated from the MVP.

---

## 2. Local Proxy Security Model (`REQ-V2-S02`)

1. **Loopback & Ephemeral Port Reality:**
   - `bind_v4` (`127.0.0.1:0`) and `bind_v6` (`[::1]:0`) bind exclusively to loopback; `0.0.0.0` and `::` are rejected during TOML validation.
   - However, listening on loopback and using a random ephemeral port is **not authentication**; other local users and same-UID processes on the same host can discover open ports via `ss` or `/proc/net/tcp`.
2. **Cross-User Verification (`NETLINK_SOCK_DIAG`):**
   - Chromium does not support `--proxy-server=socks5://user:pass@...` SOCKS5 authentication (`VERIFIED BY SOURCE` — `net/docs/proxy.md`), and `SO_PEERCRED` over `AF_INET` does not return identity (`VERIFIED BY EXPERIMENT` `EXP-02`: `pid=0, uid=-1`).
   - Therefore, `dpissoff` queries `NETLINK_SOCK_DIAG` (`SOCK_DIAG_BY_FAMILY`, exact 4-tuple) on every incoming loopback connection; if netlink fails, it falls back to reading `/proc/net/tcp` / `/proc/net/tcp6`.
   - If `idiag_uid == geteuid()` **cannot be verified** (including errors or `hidepid` restrictions), the connection is closed **fail-closed**.
   - **Explicit Boundary:** `NETLINK_SOCK_DIAG` is a **cross-user** (`UID 1001 -> UID 1000`) check; it is **not application identity** (`AUDIT_REMEDIATION.md` §1.1).

---

## 3. SSRF and DNS Rebinding Protection (`REQ-V2-S03`)

A Chromium renderer/XSS exploit or a same-UID process could attempt to pivot to local services (SSH, Redis, cloud metadata) over the loopback SOCKS5 proxy:
- **Default Policy:** `allow_private_destinations = false`.
- **Blocked IPv4 Destinations:** `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10` (CGNAT), `127.0.0.0/8` (loopback), `169.254.0.0/16` (link-local/metadata), `172.16.0.0/12`, `192.168.0.0/16`, `224.0.0.0/4` (multicast), `240.0.0.0/4`.
- **Blocked IPv6 Destinations:** `::/128`, `::1/128`, `fc00::/7` (ULA), `fe80::/10` (link-local), `ff00::/8` (multicast).
- **IPv4-Mapped IPv6 Unwrapping:** `::ffff:0:0/96` addresses are unwrapped to their underlying IPv4 addresses and checked against the IPv4 blocklist (bypass prevention).
- **Port Allowlist:** If the target port is not in the profile's `ports` array (e.g., `[80, 443]`), it is rejected with SOCKS5 `0x02`.
- **DNS Rebinding Mitigation:** For an `ATYP 0x03` domain, `getaddrinfo` is called **only once**; all returned IPs are checked against the CIDR blocklist above; `TcpStream::connect(SocketAddr)` connects directly to a single validated IP (no second DNS lookup is performed).

---

## 4. Malicious Process Boundary Under the Same User

Under the Linux security model, two processes executing under the same `UID` share the same trust domain:

| Protection / Question | Provided by MVP? | Explanation |
| :--- | :---: | :--- |
| Prevent another `UID` from using the loopback proxy | **Yes by Design — Not Yet Verified in a Multi-User VM** | `NETLINK_SOCK_DIAG` `idiag_uid` check + `0700`/`0600` runtime files. Could not be tested on a single-user host (`POC-07` `PARTIAL`); **mandatory pre-Alpha VM security gate** (`TEST-V2-S02-VM`). |
| Prevent an unauthorized same-`UID` process from connecting to the loopback port | **No (Out of Scope)** | Same-`UID` processes can inspect and connect to the socket; `sock_diag` permits the same `UID`. |
| Prevent a same-`UID` process from performing SSRF to `127.0.0.1:22` / `169.254.169.254` via the proxy | **Yes (Blast-Radius Limiting)** | `REQ-V2-S03` SSRF CIDR filter and profile `ports` restriction block this. |
| Prevent a same-`UID` process from exhausting `dpissoff` quotas and causing OOM/EMFILE | **Partial (Session-Scoped)** | `max_connections` and the `16 KiB` peek limit protect the session process; new connections are rejected (local DoS risk remains). |

---

## 5. Rust Memory Safety vs Application-Level Security

- **What Rust Provides:** `#![forbid(unsafe_code)]` in `dpissoff-core` prevents buffer overflows, use-after-free, out-of-bounds reads, and data races at compile time (against malformed TLS/HTTP/SOCKS5 packets).
- **What Rust Alone Does Not Provide (Requires Engineering Controls):**
  1. **Logical / Protocol Security:** SSRF CIDR filtering, single-resolution DNS rebinding protection, `::ffff:` unwrapping, `sock_diag` fail-closed enforcement.
  2. **Resource Exhaustion (DoS):** `max_connections`, `max_handshakes`, `max_blocking_threads(16)`, and 6 distinct timeouts (`REQ-V2-S06`).
  3. **Command / Argument Injection:** `sh -c` prohibition, absolute `exec` path, `--` delimiter (`REQ-V2-S05`).
  4. **Safe Failure / Privacy:** `unwrap`/`expect` prohibition, log redaction, MITM/telemetry prohibition (`REQ-V2-S04`, `REQ-V2-S07`).
  5. **Supply Chain:** `Cargo.lock` + `cargo-deny` (`REQ-V2-S08`).

---

## 6. MVP Security Contract

The following **10 core security truths** are immutable boundaries of the DPIssOff Architecture V2 MVP (`v0.1`) contract:

1. **UID verification is not application identity authentication.** `NETLINK_SOCK_DIAG` only verifies the socket owner's Linux `UID`; it cannot distinguish between two different programs running under the same `UID`.
2. **Ephemeral ports are not an authentication mechanism.** Random `:0` ports are visible to other local processes via `/proc/net/tcp` or `ss` (empirically verified in `POC-07`).
3. **Loopback access alone is not a security boundary.** A local user or malicious extension can connect to `127.0.0.1` / `::1`.
4. **Process isolation under the same UID is not guaranteed.** Preventing other processes within the Linux user trust domain (`UID 1000`) from connecting to the proxy socket is outside MVP scope (`OUT OF SCOPE`).
5. **Not modifying unselected applications' network settings does not mean those applications can never access the proxy.** An unselected same-`UID` process can discover the port and intentionally connect to SOCKS5; the SSRF filter only blocks unauthorized destinations.
6. **`systemd` scopes provide process grouping; they do not provide network isolation on their own.** Traffic routing occurs solely through the `--proxy-server` flag.
7. **Connections that do not honor the proxy configuration are not automatically routed through the proxy.** Node.js core modules, external updater binaries, and native UDP streams exit directly to the kernel network.
8. **If the proxy crashes, existing and new proxied connections may drop.** If the session proxy dies, an application connected via `--proxy-server` behaves naturally **fail-closed**.
9. **Parser fail-open behavior and connection fail-closed behavior are distinct.** On the data path, a `ClientHello`/HTTP parse error or `2 s` peek timeout relays raw bytes unmodified (`fail-open`); by contrast, a `NETLINK_SOCK_DIAG` UID lookup failure or session process crash closes the connection (`fail-closed`).
10. **Passing PoC tests does not replace a production security audit.** Phase 1/1B PoCs demonstrate design feasibility; once production code is complete, full fuzzing (`cargo fuzz`), static analysis (`clippy`/`cargo-deny`), a multi-user VM test (`POC-07` / `TEST-V2-S02-VM`), and an independent security review are mandatory.

---

## 7. Measurable Security Guarantees and Disclosure Policy

All security requirements are verified by `TEST-V2-S01..S09`, `TEST-V2-F01..F04`, and the mandatory pre-Alpha **`TEST-V2-S02-VM`** gate ([TEST_STRATEGY.md](./TEST_STRATEGY.md)). Security vulnerabilities must be reported via GitHub Private Vulnerability Reporting rather than public issues (acknowledgment target `72 hours`, coordinated disclosure `≤ 90 days`).
