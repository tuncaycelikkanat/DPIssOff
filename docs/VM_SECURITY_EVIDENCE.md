# DPIssOff — Multi-User VM Security Gate Evidence (`TEST-V2-S02-VM`)

> [!IMPORTANT]
> **Result: `PASS` (`2026-12-19`, `develop` @ `90f8fab`).** Verified inside an isolated QEMU/KVM virtual machine using real Linux users (`UID 1000` owner vs `UID 1001` attacker), live `NETLINK_SOCK_DIAG` (`inet_diag` + `tcp_diag`), and `/proc` remounted with `hidepid=2`.

---

## 1. Environment

- **Host & Hypervisor:** Arch Linux `x86_64`, `qemu-system-x86_64 -enable-kvm -cpu host -m 512M -nographic -no-reboot`
- **Guest Kernel:** `/usr/lib/modules/7.3.9-zen1-1-zen/vmlinuz` with ephemeral 4.1 MiB initramfs (`init` compiled directly against `dpissoff-cli` and `dpissoff-core`)
- **Kernel Modules Loaded in Guest:** `inet_diag.ko` and `tcp_diag.ko` (matching standard Arch Linux runtime)
- **Tested Code:** `LocalLoopbackProxy`, `ProxyAdmissionController`, `LocalPeerAuthorizer`, and `LinuxPeerUidProvider` (unchanged production code)

---

## 2. Observed Results

| Scenario | `UID 1000` (Owner) | `UID 1001` (Attacker) | Verdict |
| :--- | :--- | :--- | :---: |
| **Missing `inet_diag`/`tcp_diag` modules** | `NotFound` → `ConnectionReset` (fail-closed) | `ConnectionReset` (fail-closed) | **Verified fail-closed** |
| **Default `/proc` + `NETLINK_SOCK_DIAG`** | `ALLOWED` (`Found(1000)`) | `DENIED` (`ConnectionReset` / `104`, fail-closed) | **`PASS`** |
| **`/proc` remounted `hidepid=2` + `NETLINK_SOCK_DIAG`** | `ALLOWED` (`Found(1000)`) | `DENIED` (`ConnectionReset` / `104`, fail-closed) | **`PASS`** |
| **`hidepid=2` `/proc/<pid>/cmdline` isolation** | — | Blocked from reading UID 1000 `/proc/69/cmdline` | **`PASS`** |

Boot-to-poweroff duration: `0.479 s`.

---

## 3. Related Packaging Lint (`namcap`)

Ran `namcap packaging/arch/PKGBUILD` on `2026-12-19`:
- `E: File referenced in $startdir` (expected for pre-release local-tree `PKGBUILD` prior to tagged tarball release)
- `E: Missing url` (to be populated with official repository URL when preparing `release/v0.1.0`)

---

## 4. Remaining Boundaries

- **Same-UID processes** remain explicitly outside the MVP isolation boundary (`SECURITY.md` §4).
- **Production Release (`v0.1.0`)** still requires M8 tagged source archive, SHA-256 checksums, `PKGBUILD` `url`/tarball update, and user release approval.
