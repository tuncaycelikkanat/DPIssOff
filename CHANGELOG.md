# Changelog

All notable changes to **DPIssOff** are documented in this file.  
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0-alpha.3] - 2026-12-22

### Added
- **Security Policy:** Added root `SECURITY.md` with private vulnerability reporting instructions, supported version scope, and safe-testing rules; linked from `README.md`.
- **Expanded Test Coverage & Architecture:** Added dependency-injected `CliRunner` trait + unit tests in `gui/dpissoff-desktop/`, split monolithic `proxy.rs` and `cli.rs` into modular `mod.rs`/`tests.rs`, added pure evaluators in `doctor.rs`, and expanded end-to-end CLI, `runtime`, `profile_store`, `session`, `sys/pidfd`, `sys/sock_diag`, `http`, `tls`, `profile`, `strategy`, and `socks5` tests — raising workspace line coverage (`cargo llvm-cov`) to **`92.05%`** (`92.52%` functions, `89.38%` regions).

### Fixed
- Eliminated the flaky refused-port test in `executor.rs` by holding an unlistening bound `TcpSocket`.

### Changed
- Bumped workspace, GUI crate, and Arch `PKGBUILD` versions to `0.1.0-alpha.3` (`pkgver=0.1.0alpha3`).

## [0.1.0-alpha.2] - 2026-12-19

### Added
- **Desktop GUI (`gui/dpissoff-desktop/`):** Standalone rootless `GTK4` + `libadwaita` launcher (`ADR-V2-010`, `#![forbid(unsafe_code)]`) invoking the installed `dpissoff` CLI via `--json` with zero daemon or IPC.
- **Application-first UX:** `Apps`, `Sessions`, and `Doctor` views, one-click `Start`/`Stop`/`Remove`, `.desktop` app scanner (`+ Add App`), row status icons, and 5-second automatic refresh.
- **Branding & desktop integration:** Custom SVG icon (`packaging/desktop/io.github.dpissoff.Desktop.svg`), freedesktop `.desktop` entry (`packaging/desktop/io.github.dpissoff.Desktop.desktop`), and Arch Linux GUI package recipe (`packaging/arch/desktop/PKGBUILD`).
- **Documentation:** Added `docs/adr/0010-desktop-gui-architecture.md` and linked it from `docs/adr/README.md` and `README.md`.

### Changed
- Bumped workspace, GUI crate, and Arch `PKGBUILD` versions to `0.1.0-alpha.2` (`pkgver=0.1.0alpha2`).

## [0.1.0-alpha.1] - 2026-12-19

### Added
- **Core & CLI (`dpissoff-core`, `dpissoff-cli`):** Rootless, daemonless, session-scoped DPI circumvention CLI (`#![forbid(unsafe_code)]`, MSRV `1.85.0`) with dual SOCKS5 + HTTP `CONNECT` loopback proxy, `NETLINK_SOCK_DIAG` peer-UID verification (fail-closed), SSRF/post-DNS rebinding protection, fast IPv4 UDP DNS, and bounded resource quotas.
- **Desync engine:** Active `tlsrec` and `split` write plans, lock-free automatic strategy fallback on zero-byte upstream EOF, and targeted SNI segmentation when ECH GREASE (`0xFE0D`) is present.
- **Launcher & CLI:** `systemd-run --user` scope launch (`run --detach`), `stop`, `status`, `doctor`, `config validate`, `profile list|show|new|validate|rm`, and `packaging/profiles/discord.toml` (including `discord.media` and Cloudflare TLS ports `[443, 2053, 2083, 2087, 2096, 8443]`).
- **Verification & Lab:** `testkit/dpi-sim/` and rootless dual-`netns` `veth` IPv4/IPv6 + `100 Mbit/s` `tc tbf` lab (`TEST-V2-E01`, `E02`, `E04`, shaped `dpi-sim` baseline), reproducible `tools/perf-bench/` harness, and multi-user QEMU/KVM security gate (`TEST-V2-S02-VM`: **`PASS`**).
- **Packaging & CI:** Pre-release Arch Linux `PKGBUILD` (`packaging/arch/PKGBUILD`), pinned GitHub Actions CI (`stable`, MSRV `1.85.0`, `cargo-deny`).

### Fixed
- Eliminated flaky `/proc/<pid>/environ` `execve` races in `sys::pidfd` and `launcher_integration` tests.
- Fixed duplicate `check` argument in `.github/workflows/ci.yml` `cargo-deny-action`.
