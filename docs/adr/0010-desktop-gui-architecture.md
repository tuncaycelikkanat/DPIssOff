# ADR-V2-010: Desktop GUI Architecture (`DPIssOff Desktop`)

- **Status:** `ACCEPTED` (Phase 7 — `T-V2-7.5`)
- **Date:** 2026-12-19

## Context

The CLI MVP (`v0.1.0-alpha.1`) provides complete rootless, session-scoped profile and lifecycle management with structured `--json` outputs (`profile list|show|new|validate|rm`, `run --detach`, `stop`, `status`, `doctor`). Adding a desktop GUI should preserve every Architecture V2 boundary without reintroducing a daemon (`dpissoffd`), custom IPC (`dpissoff-ipc`), root privileges, or GUI dependencies inside `dpissoff-core` / `dpissoff-cli`.

## Decision

1. **Isolated standalone crate (`gui/dpissoff-desktop/`):**
   - Maintained with its own `Cargo.toml`, `Cargo.lock`, and `#![forbid(unsafe_code)]`, outside the core 2-crate workspace.
   - Zero GUI dependencies or changes to `deny.toml` for `dpissoff-core` / `dpissoff-cli`.
2. **Native Linux toolkit (`GTK4` + `libadwaita`):**
   - Uses `gtk4` and `libadwaita` (`gtk4-rs`) for native Wayland/X11 integration and minimal runtime footprint on Arch Linux.
3. **Zero daemon / zero IPC CLI bridge:**
   - Spawns the installed `dpissoff` binary (`/usr/bin/dpissoff` or `DPISSOFF_BIN` override) strictly via `argv` arrays (no shells) and consumes `--json` output.
   - Closing the GUI never terminates detached application sessions; reopening automatically reconciles live state from `dpissoff status --json`.
4. **Application-first UX:**
   - Profiles render as application rows with one-click `Start` (`run <profile> --detach`) / `Stop` (`stop <profile>`), live session badges, and `.desktop` app discovery under `/usr/share/applications` and `~/.local/share/applications`.

## Consequences

- Keeps the core CLI attack surface and security gates unchanged.
- Any future features requiring root or UDP (`NFQUEUE`) remain separate Phase 7 ADRs (`T-V2-7.1..T-V2-7.4`).
