# ADR-V2-005: Local Proxy Security Model (`sock_diag` + SSRF)

## Context
As verified in `EXP-02`, `SO_PEERCRED` returns `pid=0, uid=-1` on `AF_INET` loopback sockets, and Chromium `--proxy-server=socks5://` does not support username/password authentication (`VERIFIED BY SOURCE`). The V1 design used `NO AUTH` on a fixed `47010` port without an SSRF filter, exposing it to cross-user abuse and local-service SSRF (`SEC-001`). At the same time, the `NETLINK_SOCK_DIAG` UID check must not be mistaken for application identity (`AUDIT_REMEDIATION.md` §1.1).

## Decision
1. Each session listens exclusively on loopback (`127.0.0.1:0`, optional `[::1]:0`); `0.0.0.0`/`::` are rejected.
2. On every incoming connection, perform an exact 4-tuple `NETLINK_SOCK_DIAG` query (with `/proc/net/tcp{,6}` fallback); **if `idiag_uid == geteuid()` cannot be verified, close the connection fail-closed**.
3. Enforce SSRF and DNS rebinding protection (`REQ-V2-S03`): profile `ports` allowlist, `allow_private_destinations = false`, `::ffff:0:0/96` IPv4-mapped IPv6 unwrapping, and a single `getaddrinfo` resolution followed by `connect()` to that single validated IP.
4. Preventing other processes under the same Linux `UID` from seeing or using the loopback port is explicitly documented as **OUT OF SCOPE**.

## Alternatives
- **HTTP `CONNECT` Proxy + Username/Password Auth:** Chromium supports HTTP proxy auth, but it lacks SOCKS5's clean UDP-rejection/binary handshake simplicity and other same-UID local processes can still read credential flags from `/proc/<pid>/cmdline`. (Retained only as a fallback if `POC-07` found `sock_diag` unworkable.)
- **Unauthenticated Loopback + Ephemeral Port Only:** Easily discovered and abused by `UID 1001` on multi-user systems.

## Consequences
- **Positive:** Eliminates cross-user proxy abuse (`REQ-V2-I02`), localhost SSH/Redis/metadata SSRF, and DNS rebinding.
- **Negative:** On multi-user systems where `hidepid=2` + seccomp blocks netlink, sessions fail-closed and reject connections (tested via VM in `POC-07`).

## Security implications
`NETLINK_SOCK_DIAG` enforces only a `UID` boundary, not application identity. If malicious code executes under the same UID, blast radius is limited solely by SSRF filtering and the port allowlist.

## Experimental Evidence, Limitations & Dependencies
- **Experimental Evidence:** `POC-06` (`PASS` — all SSRF CIDRs, `::ffff:127.0.0.1`, port `22`, DNS rebinding `0x02` rejection, and single resolver call) and `POC-07` (`PARTIAL` — `NETLINK_SOCK_DIAG` v4/v6, `/proc` fallback, fail-closed behavior, and same-UID `/proc/net/tcp` discovery boundary).
- **Known Limitations:** Real multi-user (`UID 1001 vs UID 1000` and `hidepid=2`) VM verification has not yet been executed (**mandatory pre-Alpha security gate: `TEST-V2-S02-VM`**); same-UID process isolation is not guaranteed (`SECURITY.md` §6).
- **Dependencies & Applicability:** Applies to the MVP (`v0.1`) local loopback proxy layer.

## Status
**ACCEPTED WITH LIMITATIONS** — SSRF protections and same-UID boundaries are verified (`POC-06` `PASS`); cross-UID enforcement depends on the mandatory pre-Alpha VM test (`POC-07` / `TEST-V2-S02-VM`).

## Supersedes
None (New Architecture V2 ADR; addresses `SEC-001` and audit §6.1).
