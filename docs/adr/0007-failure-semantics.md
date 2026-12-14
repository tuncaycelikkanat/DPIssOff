# ADR-V2-007: Failure and Crash Semantics (`Fail-Open` vs `Fail-Closed`)

## Context
V1 `ADR-0007` presented a broad "fail-open default" guarantee without clearly separating the reality that when `dpissoffd` crashes under A1, the application naturally fails closed and an ephemeral-port restart cannot rescue a running app (`REL-001`). Stale runtime data and PID reuse risks after a `dpissoff` session or target app crash must also be managed.

## Decision
1. **Data Path / Parser Layer — Mandatory `Fail-Open`:** On `dpissoff-core` parse errors, non-TLS/HTTP protocols, non-matching domains, or the `2 s` peek timeout (and `select!` server-speaks-first), already-read raw bytes are relayed **unmodified** upstream (`REQ-V2-F07`).
2. **Session Process Crash — Honest `Natural Fail-Closed`:** If the `dpissoff` session process crashes (or receives `SIGKILL`), the `--proxy-server`-bound application receives `ECONNREFUSED` on new connections; no live session migration or background port handoff occurs (the user restarts the application).
3. **Shutdown and Stale Cleanup:** `SIGTERM`/`SIGINT`/`stop` closes the scope and removes the runtime JSON after a `1 s` drain grace; after `SIGKILL`, the next `status`/`stop` invocation prunes stale JSON via PID + `start_time` validation (`REQ-V2-F10`, `REQ-V2-I03`).
4. **Network / `sock_diag` Errors:** Upstream network errors are mapped to SOCKS5 error codes; **`NETLINK_SOCK_DIAG` UID verification failures remain `Fail-Closed` for security** (`REQ-V2-S02`).

## Alternatives
- **Closing the connection on parse error (data-path fail-closed):** Needlessly breaks SSH, custom binary protocols, or unexpected TLS extensions.
- **Claiming recovery via background daemon restart as in V1:** Misleads users due to ephemeral ports and broken `conntrack`/TCP sockets.

## Consequences
- **Positive:** Non-TLS protocols on the data path are not broken; no false fail-open promise is made for session crashes, and stale state does not accumulate.
- **Negative:** If `dpissoff` crashes, the open target application cannot reach the network until restarted.

## Security implications
The `NETLINK_SOCK_DIAG` fail-closed policy (`REQ-V2-S02`) prevents other users from accessing the proxy during kernel/`/proc` read failures; the `start_time` check prevents spurious `SIGTERM` due to PID reuse.

## Experimental Evidence, Limitations & Dependencies
- **Experimental Evidence:** `POC-11` (`PASS` — server-first passthrough), `POC-14` (`PASS` — `SIGINT`/`SIGTERM` cleanup), `POC-15` (`PASS` — `SIGKILL` fail-closed + 0 spurious PID-reuse signals), and `POC-16` (`PASS` — SHA-256 byte-exact fail-open relay).
- **Known Limitations:** Parser `fail-open` behavior applies strictly to the data path; `sock_diag` UID failures and proxy process crashes remain `fail-closed`.
- **Dependencies & Applicability:** Applies across MVP (`v0.1`) for the `dpissoff-core`, `executor`, and `session` modules.

## Status
**ACCEPTED** — Fully verified by `POC-11`, `POC-14`, `POC-15`, and `POC-16`.

## Supersedes
Supersedes/Revises archived V1 `ADR-0007` (`0007-fail-open-default.md`).
