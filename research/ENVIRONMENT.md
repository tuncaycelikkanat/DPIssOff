# DPIssOff — PoC Test Environment and Constraints (`ENVIRONMENT`)

This document records the verified technical inventory and remaining environment gaps for the two environments (initial offline sandbox and real Arch Linux host) where Phase 1 & Phase 1B PoC experiments were run.

## 1. Real Arch Linux Host Inventory (Final Phase 1B Run)

Verified directly via `research/results/host/*.json` (`environment.kind = "host"`):

| Component | Real Host Value | Status / Note |
| :--- | :--- | :--- |
| **OS / Kernel** | Arch Linux (`x86_64`), `Linux 7.3.6-zen1-2-zen` | `18` CPU cores, `cgroup v2` active |
| **Execution Identity** | Unprivileged user (`UID=1000`) | Zero root/`sudo` |
| **Rust / Cargo** | `rustc 1.100.1 (20ddd0171 2026-11-25)` | `rust_std_bench` + `rust_tokio_bench` (`tokio 1.54.1`) compiled and run |
| **Python** | `Python 3.14.10` | All PoC harness and aggregator scripts |
| **`systemd --user` (`app.slice`)** | **Active** (`systemd_user_available = true`) | `POC-01` / `POC-03` (`collected` / `2111.28 ms`) verified |
| **`unshare --user --net` + `tcpdump`** | **Active** (`userns_available = true`) | `POC-05` / `POC-17` (`4` synthetic loopback packets) verified |
| **`Chromium`** | **Installed** (`chromium_available = true`, v158) | `POC-02` / `POC-09` (`--proxy-server=socks5://` + `ATYP 0x03`) verified |
| **`/usr/bin/discord`** | **Not installed** (`usr_bin_discord_present = false`) | Live Discord/Electron tests deferred to Milestone 7 (`POC-01`, `02`, `09`) |
| **Multi-User VM (`UID 1001`)** | **Not available** (`cross_user_multi_uid_vm_tested = false`) | Left to mandatory pre-Alpha VM security gate for `POC-07` |

## 2. Offline Sandbox vs Host Differences

Due to the absence of `$DBUS_SESSION_BUS_ADDRESS` (`systemd-run --user` `rc=1`), seccomp (`unshare` `Function not implemented`), and Chromium userns sandbox restrictions (`rc=-5`) in the offline sandbox environment, those experiments remain `BLOCKED` in the sandbox; `research/aggregate_results.py` prevents real `host` evidence from being overwritten by sandbox outputs.

## 3. Original File Integrity

Read-only historical audit documents under `audit/` (7 files) are never modified in any phase and are subject to SHA-256 verification.
