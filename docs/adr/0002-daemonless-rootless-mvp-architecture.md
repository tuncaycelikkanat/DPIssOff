# ADR-V2-002: Daemonless, Rootless, Session-Based MVP Architecture

## Context
The V1 design specified 5 crates for `v0.1` MVP, an always-on `dpissoffd` daemon, `dpissoff-ipc`, `sessions.json` crash reconciliation, and fixed listener ports (`47010`). An independent audit showed this caused `ARCH-001` (multi-profile breakage), `REL-001` (stale port/reconciliation issues), `SEC-003` (`PrivateTmp` `226/NAMESPACE`), and `ARCH-003` (over-engineering). Helper/nftables issues (`COMPAT-001`, `SEC-002`, `ARCH-002`) also introduced premature complexity ahead of MVP.

## Decision
1. Design MVP (`v0.1`) as **daemonless, rootless, and session-based**: the single `dpissoff` binary opens its own ephemeral loopback SOCKS5 listener (`127.0.0.1:0`, optional `[::1]:0`) on each `dpissoff run <profile>` invocation.
2. Remove always-on `dpissoffd`, `dpissoff-ipc`, `dpissoff-helper`, `nftables`, `Global Mode`, `eBPF`, and `NFQUEUE` from MVP scope and defer them to **Phase 7 (Future Architecture)**.
3. Keep each session active strictly for its own lifetime and store its metadata in `$XDG_RUNTIME_DIR/dpissoff/sessions/<id>.json` (`0700`/`0600`).

## Alternatives
- **Fixed Always-On Daemon (`dpissoffd`) + IPC:** Ephemeral ports can resolve multi-profile conflicts, but MVP still incurs the cost of `dpissoff-ipc`, `control.sock`, a systemd user unit, and crash reconciliation.
- **Starting Early with `A2` (`dpissoff-helper` + `nftables`):** Blocks single-developer MVP velocity until `CAP_NET_ADMIN`, `flags owner` vs `flush ruleset`, and licensing (`libnftables` vs netlink) are resolved.

## Consequences
- **Positive:** Eliminates `ARCH-001` and `SEC-003` at the root; idle RAM is `0 MiB` with no background daemon; code surface is halved.
- **Negative:** Processes that ignore proxy flags (e.g., Node updaters, Firefox) cannot be covered in MVP; adding a GUI or transparent capture later will require introducing a daemon/helper layer in Phase 7.

## Security implications
Zero root, zero capabilities, zero firewall/DNS modifications, and zero IPC socket attack surface (`REQ-V2-S01`). Ephemeral ports alone do not constitute authentication (`ADR-V2-005`).

## Experimental Evidence, Limitations & Dependencies
- **Experimental Evidence:** `POC-03` (`PASS`), `POC-04` (`PASS` — separate `:0` ports, zero cross-talk, `0x07` rejection), `POC-14` (`PASS`), and `POC-15` (`PASS`) verified the session-based daemonless model.
- **Known Limitations:** Processes ignoring proxy flags and UDP audio are outside MVP scope; persistent daemon/helper/IPC/`nftables`/GUI are deferred to Phase 7.
- **Dependencies & Applicability:** Applies to MVP (`v0.1`) together with `ADR-V2-001`, `ADR-V2-003`, and `ADR-V2-005`.

## Status
**ACCEPTED** — Confirmed by real-host verification in `POC-03`, `POC-04`, `POC-14`, and `POC-15`.

## Supersedes
Supersedes archived V1 `ADR-0002` (`0002-app-capture-mechanism.md`) and defers archived V1 `ADR-0003` (`0003-privileged-helper-and-nft-access.md`) & `ADR-0006` (`0006-ipc-protocol.md`) to Phase 7.
