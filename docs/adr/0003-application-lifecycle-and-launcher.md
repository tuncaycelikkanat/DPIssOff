# ADR-V2-003: Application Lifecycle and Secure Launcher

## Context
Because the Linux kernel binds sockets to `sk_cgrp_data` at creation time (`VERIFIED BY SOURCE`), attaching to an already-running application fails to cover existing connections. Additionally, the V1 `systemd-run --user --scope` invocation omitted `--slice=app.slice`, and `/proc/*/exe` checks could fail on symlinks or wrapper scripts (`ISO-001`).

## Decision
1. **Launcher-first:** Only sessions launched via `dpissoff run <profile>` are managed; live `attach` remains `OUT OF SCOPE`.
2. **Scope Creation:** Execute `systemd-run --user --scope --slice=app.slice --unit=dpissoff-<profile>-<8hex>.scope -- <exec> ...` directly with an `argv` array (no `sh -c`, no `zbus`).
3. **Lifecycle Monitoring:** Monitor both `pidfd_open(2)` and `/sys/fs/cgroup/.../cgroup.events` (`populated=0`), and verify `start_time` ticks in runtime JSON to guard against PID reuse.
4. **Single-Instance Detection:** Combine `std::fs::canonicalize(exec)`, `/proc/<pid>/cmdline`, and an optional profile `lockfile`; exit with code `6` on conflict.

## Alternatives
- **D-Bus `StartTransientUnit` via `zbus`:** Pulls in dozens of extra crates; since A1 requires no exec gate, `systemd-run` is simpler.
- **Plain `Command::spawn()` (without scope):** Makes collective tracking of child processes (`fork`/`clone`) and cleanup via `dpissoff stop` unreliable.

## Consequences
- **Positive:** Electron child-process trees are cleanly grouped under `app.slice`; `WAYLAND_DISPLAY`/`DISPLAY` are preserved; wrapper scripts are not missed.
- **Negative:** Fails in environments lacking `systemd --user` and `cgroup v2` (exit code `3`); `xdg-open` or Flatpak apps may move into their own scope.

## Security implications
`sh -c` is prohibited (`REQ-V2-S05`); the `--` argument delimiter is mandatory; banning `ALL_PROXY`/`HTTPS_PROXY` env injection prevents leakage to external processes.

## Experimental Evidence, Limitations & Dependencies
- **Experimental Evidence:** `POC-01` (`PARTIAL` — verified `systemd-run --user --scope --slice=app.slice`, `argv`, absence of `ALL_PROXY`, and single-instance detection), `POC-03` (`PASS` — verified child-process tracking after parent exit and `collected` / `2111.28 ms` cleanup), and `POC-14`/`15` (`PASS`).
- **Known Limitations:** Because `/usr/bin/discord` was not installed on the test host, the real Arch Discord wrapper script was not tested (`DEFER TO APPLICATION INTEGRATION` — Milestone 7).
- **Dependencies & Applicability:** Applies to MVP (`v0.1`) on `systemd --user` + `cgroup v2` environments; Flatpak is out of scope.

## Status
**ACCEPTED WITH LIMITATIONS** — Core scope/pidfd lifecycle verified (`POC-03` `PASS`); live Discord wrapper inspection deferred to Milestone 7 (`POC-01` `PARTIAL`).

## Supersedes
Supersedes/Revises archived V1 `ADR-0004` (`0004-launcher-and-scope-creation.md`).
