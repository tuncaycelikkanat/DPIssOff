# DPIssOff — Threat Model (`THREAT_MODEL`)

This document defines the trust boundaries, threat actors, and analysis of 14 concrete threat vectors for the DPIssOff Architecture V2 MVP (`v0.1`) system.

---

## 1. Trust Boundaries (9 Boundaries)

1. **CLI (`dpissoff`):** User arguments, application arguments after `--`, `euid == 0` check.
2. **Configuration and Runtime Files:** `~/.config/dpissoff/*.toml`, `$XDG_RUNTIME_DIR/dpissoff/sessions/*.json` (`0700`/`0600`).
3. **Application Process (`app.slice` Scope):** Launched Chromium/Electron or `generic` process tree.
4. **Local Proxy (`127.0.0.1:0` / `[::1]:0`):** Ephemeral SOCKS5 listener, `dpissoff-core` parser, `executor`.
5. **Operating System / Kernel:** `NETLINK_SOCK_DIAG`, `/proc`, `pidfd`, `cgroup v2`, `RLIMIT_NOFILE`.
6. **Other Local Processes (Same UID):** Other user applications/extensions (*full access isolation within the same UID is out of scope*).
7. **Other Users (Different UID):** Other local user accounts on the same machine (`UID 1001`, etc.).
8. **External Network:** ISP/DPI middleboxes, local LAN, remote servers (malformed responses / DNS rebinding).
9. **Dependencies (Supply Chain):** Cargo crate graph and `Cargo.lock`.

```mermaid
flowchart LR
    subgraph TB_USER ["Trust Domain: User UID 1000"]
        CLI["1. CLI and Profiles"]
        APP["3. Target Application Scope"]
        PROXY["4. Session Proxy + Core"]
        SAME["6. Same-UID Processes (Out of Isolation Scope)"]
        FILES["2. Config and Runtime 0700/0600"]
    end

    subgraph TB_OTHER ["7. Other Users (UID != 1000)"]
        ATK_LOCAL["Local Attacker UID 1001"]
    end

    subgraph TB_OS ["5. Linux Kernel / OS"]
        KERN["sock_diag / cgroup v2 / pidfd"]
    end

    subgraph TB_NET ["8. External Network / ISP / Server"]
        EXT["Remote Server and DPI"]
    end

    CLI -->|"argv (no shell)"| APP
    APP -->|"Loopback SOCKS5"| PROXY
    SAME -.->|"Same UID: Can reach loopback, SSRF blocked"| PROXY
    ATK_LOCAL -.->|"Blocked (sock_diag UID + 0700)"| PROXY
    PROXY <-->|"NETLINK_SOCK_DIAG"| KERN
    PROXY <-->|"Untrusted Bytes (16 KiB)"| EXT
```

---

## 2. 14 Threat Vectors Analysis

| # | Threat Vector | Attack Scenario | Trust Boundary | Mitigation (`REQ-V2-*`) | Verification | Residual Risk |
| :-: | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | **Local proxy abuse** | Another process/extension on the same host uses the open proxy for its own outbound traffic. | `4 ↔ 6, 7` | Different UIDs rejected via `sock_diag` (`REQ-V2-S02`); port allowlist (`REQ-V2-S03`). | `POC-07`, `TEST-V2-S02` | Same-UID processes can use the proxy for public destinations on ports `80/443`. |
| 2 | **Unauthorized access** | User `UID 1001` accesses `UID 1000`'s proxy or session JSON file. | `2, 4 ↔ 7` | Runtime directory `0700`, file `0600`; `NETLINK_SOCK_DIAG` fail-closed (`REQ-V2-S02`, `REQ-V2-I02`). | `POC-07` (`PARTIAL`), **`TEST-V2-S02-VM` (Mandatory Alpha Gate)** | Multi-user `UID 1001 vs 1000` + `hidepid=2` VM test has not run yet (not considered verified). |
| 3 | **Local network access** | In-app XSS or a local process scans the LAN (`192.168.x`, `10.x`, `fc00::/7`) via the proxy. | `3, 6 ↔ 4` | `allow_private_destinations = false` rejects RFC1918/ULA/link-local (`REQ-V2-S03`). | `POC-06`, `TEST-V2-S03` | Enabled if the user explicitly sets `allow_private_destinations = true`. |
| 4 | **Sensitive destination handling** | Bypass attempts targeting `127.0.0.1:22`, `169.254.169.254` (metadata), or `::ffff:127.0.0.1`. | `3, 6 ↔ 4` | Loopback, metadata CIDR, `::ffff:0:0/96` unwrap, and profile `ports` allowlist (`REQ-V2-S03`). | `POC-06`, `TEST-V2-S03` | Only public IPs on profile-allowed ports (e.g., `80, 443`) remain reachable. |
| 5 | **DNS rebinding risk** | Attacker domain returns a public IP on the first query and `127.0.0.1` milliseconds later (`TOCTOU`). | `4 ↔ 8` | Single `getaddrinfo` call → all IPs checked by SSRF filter → direct connect to validated IP (`REQ-V2-S03`). | `POC-06`, `TEST-V2-S03` | Very low (TCP connection uses the already resolved IP). |
| 6 | **Command injection** | Shell execution via `; rm -rf`, `$(...)`, or `sh -c` in the profile `exec` field. | `1, 2 ↔ 5` | `sh -c` prohibited; `exec` absolute path + executable validation + `argv` array (`REQ-V2-S05`). | `TEST-V2-U04`, `TEST-V2-S05` | The profile file already resides in a user-writable location. |
| 7 | **Argument injection** | Extra arguments passed to `dpissoff run` override `systemd-run` flags. | `1 ↔ 3` | `systemd-run ... -- <exec>` `--` delimiter; plus profile-specific argument validation (`REQ-V2-S05`). | `TEST-V2-S06` | Target application's own CLI flags may be supplied (intended usage). |
| 8 | **Resource exhaustion** | FD/RAM/thread exhaustion via thousands of concurrent SOCKS5 connections, huge peeks, or slow half-close sockets. | `3, 6, 8 ↔ 4` | `max_connections` (`256`/`1024`), `max_handshakes=64`, `RLIMIT_NOFILE` clamp, `max_blocking_threads(16)`, 6 timeouts (`REQ-V2-S06`). | `POC-12`, `POC-13`, `TEST-V2-S07` | A same-UID process can fill the quota and cause new session flows to be rejected. |
| 9 | **Malformed protocol input** | Corrupt TLS `ClientHello` lengths, HTTP header overflow, or malformed SOCKS5 packets. | `3, 8 ↔ 4` | `#![forbid(unsafe_code)]`, `unwrap` prohibited, `16 KiB` peek cap, 4 `cargo-fuzz` targets, fail-open (`REQ-V2-F06`). | `POC-16`, `TEST-V2-F01..F04` | Only the single affected connection fails open or closes; the process does not crash. |
| 10 | **Race conditions** | Multiple `dpissoff run` invocations race on the same profile or write half-written runtime JSON. | `1, 2 ↔ 5` | Atomic runtime JSON write (`O_CREAT \| O_EXCL` / temp+rename) and profile lock check (`REQ-V2-F04`, `REQ-V2-F09`). | `POC-04`, `TEST-V2-I05` | Single-instance `/proc` scan narrows the startup race window. |
| 11 | **PID reuse** | Another process acquires the PID of a crashed `dpissoff` or application; `dpissoff stop` kills the wrong process. | `2 ↔ 5` | `pidfd_open(2)` + `/proc/<pid>/stat` start-time ticks + scope unit name match (`REQ-V2-I03`). | `POC-03`, `POC-15`, `TEST-V2-E06` | Near zero. |
| 12 | **Configuration tampering** | Another local user injects malicious `exec` into a group-writable config/profile file. | `2 ↔ 6, 7` | Config permissions (`0o022`) checked at startup and in `doctor` with explicit warning (`REQ-V2-S05`). | `TEST-V2-I07` | Misconfigured user `chmod` permissions trigger a warning. |
| 13 | **Sensitive logging** | Passwords, Discord tokens, cookies, HTTP bodies, or domains leak into logs. | `3, 4 ↔ 2` | `INFO` omits domains/IPs; payloads/secrets banned even at `TRACE`; `DEBUG` carries warning; `--redact` (`REQ-V2-S07`). | `TEST-V2-S08` | Enabling `DEBUG` reveals visited SNI/Host locally (with warning). |
| 14 | **Supply chain attacks** | Malicious Cargo crate, known CVE, or incompatible license enters the dependency tree. | `9 ↔ 4` | Minimal crate footprint, `Cargo.lock` `--locked`, `cargo-deny` CI gate (`REQ-V2-S08`). | `TEST-V2-S09` | General zero-day risk in the Rust ecosystem cannot be reduced to zero. |

---

## 3. Attacker Classes and MVP Guarantee Matrix (5 Attacker Classes)

| Attacker Class | Example Threat / Access Level | Does MVP Aim to Block? | MVP Control and Evidence Status | Unguaranteed Scope (Explicit Boundary) |
| :--- | :--- | :---: | :--- | :--- |
| **`Untrusted remote input`** | Malformed TLS/HTTP response, oversized headers, DNS rebinding, blackhole TCP server | **Yes** | `dpissoff-core` `#![forbid(unsafe_code)]`, `16 KiB` peek cap + `drop()`, 6 timeouts, single-resolution SSRF (`POC-06`, `10`, `11`, `12`, `16` `PASS`; production code awaits fuzzing) | Vulnerabilities in the client's own application layer (Chromium/Electron JS engine) |
| **`Different local UID`** | Another local user (`UID 1001`) on the same host attempts to access `UID 1000` proxy/runtime data | **Yes** *(Awaits Verification)* | `0700`/`0600` permissions + `NETLINK_SOCK_DIAG` `idiag_uid == geteuid()` fail-closed (`POC-07` **PARTIAL** — **`TEST-V2-S02-VM` mandatory before Alpha**) | Not considered proven until the `UID 1001 vs 1000` + `hidepid=2` VM test completes |
| **`Same-UID process`** | Another process or malicious script running under the user's own `UID` | **No (Blast-Radius Limiting for SSRF Only)** | SSRF CIDR + port allowlist (`REQ-V2-S03`) and `max_connections` quota (`POC-06`, `POC-07`) | Does not prevent a same-`UID` process from discovering/using the loopback port or exhausting the quota |
| **`Compromised target application`** | XSS/renderer exploit or malicious extension inside the target application | **Partial (No SSRF / No Shell)** | SSRF to private/local network targets (`0x02`) and `sh -c` execution are blocked (`REQ-V2-S03`, `S05`) | Sockets opened directly by the application, UDP, Node.js modules, or public `80/443` targets allowed by the profile |
| **`Privileged local process`** | Local process with `root` (`UID 0`) or `CAP_NET_ADMIN`/`CAP_SYS_PTRACE` | **No (`OUT OF SCOPE`)** | None (root has absolute authority over memory, sockets, and networking) | Memory inspection, `ptrace`, `nftables`/packet capture, or bypassing local user isolation |
