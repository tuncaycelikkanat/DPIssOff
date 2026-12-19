# ADR-V2-004: Session Model, Stream Desync, and DNS Strategy

## Context
In V1, `TCP_MAXSEG` (`mss`) was an MVP `MUST`, the initial read waited solely on the client (causing a `2 s` stall on server-speaks-first protocols), and half-close/idle timeouts were undefined (`PROTO-001`). Furthermore, `EXP-03` only demonstrated loopback `recv()` coalescing without proving wire-level segmentation.

## Decision
1. **Stream Desync (`REQ-V2-F07`):** Set MVP `MUST` strategies to **`tlsrec`** (byte-deterministic RFC 8446 §5.1 record splitting) and **`split`** (`TCP_NODELAY=1`); **downgrade `mss` (`TCP_MAXSEG`) to `COULD`** and disable it by default.
2. **Server-Speaks-First & Timeouts:** During the initial data phase, await client and upstream concurrently via `tokio::select!`; if upstream speaks first, immediately switch to fail-open relay. `half_close_timeout = 30s` and `idle_timeout = 300s` are mandatory.
3. **DNS Strategy (`ADR-0008` Preserved):** Resolve SOCKS5 `ATYP 0x03` hostnames via system `getaddrinfo` (`Semaphore(16)`); do not modify system DNS files. Defer DoH/DoT to Phase 7.

## Alternatives
- **Starting with an `NFQUEUE` Packet Engine (`A3`):** Requires `CAP_NET_ADMIN` + `CAP_NET_RAW` and complex packet reconstruction, breaking the rootless MVP goal.
- **Built-in Default DoH:** Violates the prohibition on automatic traffic to third-party servers (`ADR-V2-009`) and minimal-dependency principles.

## Consequences
- **Positive:** Avoids permanent `MSS` throughput penalties on large transfers; SSH/SMTP-style banners pass in `< 50 ms`; prevents half-open FD leaks.
- **Negative:** Stream desync may be insufficient against UDP media (Discord voice/video) and stateful/TLS-record-aware DPI (`COMPAT-002`); if ISP DNS poisoning occurs, users must configure system DoT.

## Security implications
The `16 KiB` peek buffer is `drop()`ed immediately after handshake (`REQ-V2-S06`); DNS resolution runs once and passes through the SSRF filter (`REQ-V2-S03`).

## Experimental Evidence, Limitations & Dependencies
- **Experimental Evidence:** `POC-10` (`PASS` — half-close with 0 loss / 0 FD leaks), `POC-11` (`PASS` — server-first `< 50 ms`), `POC-12` (`PASS` — 6 timeouts/RST/backpressure), `POC-16` (`PASS` — 16 KiB boundary & fail-open), `POC-17` (`PASS` — isolated `netns` `tcpdump` showing 4 loopback packets), and `POC-09` (`Chromium 158` `ATYP 0x03` + mock DNS).
- **Known Limitations:** `POC-17` is solely an isolated loopback lab observation (not proof of physical-network or real ISP DPI bypass); Discord/Electron async DNS (`POC-09` `PARTIAL`) is deferred to Milestone 7.
- **Dependencies & Applicability:** Applies to `dpissoff-core` + `dpissoff-cli::executor` TCP/HTTP/TLS streams (MVP `v0.1`); UDP is deferred to Phase 7.

## Status
**ACCEPTED WITH LIMITATIONS** — Protocol mechanics and Chromium DNS delegation are verified; real Electron async DNS and live ISP DPI effectiveness are not yet verified.

## Supersedes
Supersedes/Revises archived V1 `ADR-0005` (`0005-stream-desync-first.md`) and incorporates archived V1 `ADR-0008` (`0008-dns-strategy.md`) for MVP.
