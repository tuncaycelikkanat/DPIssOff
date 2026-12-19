# ADR-V2-006: Application Isolation Guarantees and Boundaries

## Context
V1 documentation (notably `README.md` and `APP_ISOLATION.md`) gave the impression that an A1 `systemd` scope provided full network isolation (`ISO-01`). In reality, a `systemd` scope is only a process group; network routing is performed solely via `--proxy-server`, and Node.js, native UDP, or system DNS flows within the selected application can bypass that flag.

## Decision
1. Split the MVP (`v0.1`) isolation guarantee into two explicit propositions:
   - **Guaranteed:** Network settings, environment variables (no `ALL_PROXY`), and packet-level traffic of unselected applications remain untouched (`REQ-V2-I01`).
   - **Not Guaranteed (Explicit Boundary):** Child processes of the selected application that ignore `--proxy-server` (Node core, external updaters, native UDP) and loopback access from same-UID processes are not blocked in MVP.
2. Strictly separate process-group isolation (`systemd-run --user --scope --slice=app.slice`) from network routing in documentation; full TCP capture is evaluated only under Phase 7 (`A2` transparent `nftables socket cgroupv2`).

## Alternatives
- **Per-app `netns` + `veth` (or `pasta`):** Rejected for MVP and `v1.0` due to X11/LAN/mDNS breakage, root requirements, or `pasta` altering TCP segment boundaries.
- **Presenting A1 as an "isolated network scope" as in V1:** Creates a false sense of security (`ISO-01`).

## Consequences
- **Positive:** User expectations and security documentation align 100% with actual Linux behavior; `TEST-V2-E01` proves via `pcap` that unselected applications are untouched.
- **Negative:** Applications without CLI proxy flags (such as Firefox) and Discord UDP/Node bypasses are outside MVP scope.

## Security implications
Prohibiting `ALL_PROXY`/`HTTPS_PROXY` environment variables prevents proxy leakage to an already-running browser invoked via `xdg-open`.

## Experimental Evidence, Limitations & Dependencies
- **Experimental Evidence:** `POC-05` (`PASS` — loopback and isolated `netns` selectivity) and `POC-02` (`PARTIAL` — synthetic Chromium/Node/UDP separation + real `Chromium 158` HTTP verification).
- **Known Limitations:** The Node.js/updater and UDP media breakdown of the closed-source Discord client has not yet been measured (`DEFER TO APPLICATION INTEGRATION` — Milestone 7); port discovery by same-UID processes is excluded per `SECURITY.md` §6.
- **Dependencies & Applicability:** Applies to MVP (`v0.1`) alongside `ADR-V2-003`, `ADR-V2-005`, and the revised `TEST-V2-E01` criteria.

## Status
**ACCEPTED WITH LIMITATIONS** — Non-target application isolation and Chromium separation are verified; live Discord/Electron stack breakdown is deferred to Milestone 7.

## Supersedes
Supersedes the A1 isolation claims in archived V1 `ADR-0002` (`0002-app-capture-mechanism.md`).
