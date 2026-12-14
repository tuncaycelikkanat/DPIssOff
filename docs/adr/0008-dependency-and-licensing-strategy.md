# ADR-V2-008: Dependency and Open-Source Licensing Strategy

## Context
V1 `ADR-0010` recommended `GPL-3.0-or-later` under the mistaken assumption that `libnftables` might be `GPL-2.0-or-later`. However, Netfilter's official `COPYING` file shows that `nftables`/`libnftables` is **`GPL-2.0-only`** (`VERIFIED BY SOURCE`, `ARCH-002`). Meanwhile, because V2 MVP (`v0.1`) is daemonless and helperless, it does not include `libnftables`, `zbus`, `rustls`, or `openssl` (`ADR-V2-002`).

## Decision
1. **MVP (`v0.1`) Dependency Policy:** Maintain a minimal crate footprint, `Cargo.lock` (`--locked`), minimal features, and a mandatory `cargo-deny check` (`advisories`, `licenses`, `bans`, `sources`) CI gate (`REQ-V2-S08`). MVP binaries exclude `libnftables`, `zbus`, `rustls`, and `openssl`.
2. **License Selection (`OQ-08` — Finalized):** With the `libnftables` constraint removed from MVP and project-owner approval granted, DPIssOff adopts dual **`MIT OR Apache-2.0`** licensing:
   - Official [LICENSE-MIT](../../LICENSE-MIT) (`Copyright (c) 2026 Tuncay Çelikkanat`) and [LICENSE-APACHE](../../LICENSE-APACHE) texts are maintained at the repository root.
   - The Cargo workspace `[workspace.package]` section mandates `license = "MIT OR Apache-2.0"`.
   - Contributions are accepted under the same **`MIT OR Apache-2.0`** dual license unless explicitly stated otherwise ([CONTRIBUTING.md](../../CONTRIBUTING.md)).
3. **Phase 7 (`A2` Helper) Note:** If `dpissoff-helper` is added in Phase 7, pure-Rust netlink or separate process/license alignment will be evaluated in that phase (`T-V2-7.1`) to avoid conflicts with `libnftables` (`GPL-2.0-only`).

## Alternatives
- **Licensing the entire project as `GPL-2.0-only`:** Causes `cargo-deny` license conflicts due to GPLv2-only incompatibility with standard `Apache-2.0` Rust crates (`ARCH-002`).
- **Mandating pure-Rust netlink before MVP:** Creates a premature P0 blocker since MVP does not use netfilter.

## Consequences
- **Positive:** Removes the artificial `libnftables` blocker ahead of `T-V2-3.1` and `cargo-deny`; aligns license choice with technical reality.
- **Negative:** Does not restrict proprietary forks as `GPL-3.0-or-later` would; if `GPL-2.0-only` `libnftables` is needed in Phase 7, separate-process or license alignment must be evaluated then.

## Security implications
`cargo-deny` advisories/sources/bans checks and the minimal-crate rule narrow the supply-chain attack surface (`R-12`).

## Dependency License Verification (`Cargo.lock`)
- Transitive dependency analysis of `research/poc/rust_tokio_bench/Cargo.toml` and `Cargo.lock` (`tokio 1.54.1`): `tokio` (`MIT`), `bytes` (`MIT`), `libc`/`mio`/`pin-project-lite`/`proc-macro2`/`quote`/`socket2`/`syn`/`signal-hook-registry`/`errno` (`MIT OR Apache-2.0`), `unicode-ident` (`(MIT OR Apache-2.0) AND Unicode-3.0`), and non-target conditional `wasi` (`Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT`) / `windows-*` (`MIT OR Apache-2.0`). Zero `GPL-2.0-only` or copyleft conflicts exist.
- **Advantages and Obligations of `MIT OR Apache-2.0`:** End users and contributors may choose either permissive license (`MIT` simplicity + `Apache-2.0` explicit patent grant and contributor protection), with no copyleft obligations beyond preserving copyright and license notices.

## Validation Requirements & Scope
- `T-V2-0.3` / `OQ-08`: **Completed** — Project owner approved `MIT OR Apache-2.0`; `LICENSE-MIT` and `LICENSE-APACHE` were added to the repository root.
- `T-V2-3.1`: Workspace initialization will enforce `license = "MIT OR Apache-2.0"` and `cargo deny check` (`TEST-V2-S09`).

## Status
**ACCEPTED** — Owner approval obtained for `OQ-08`, `LICENSE-MIT` / `LICENSE-APACHE` created, and `Cargo.lock` transitive dependency compatibility verified.

## Supersedes
Supersedes archived V1 `ADR-0010` (`0010-license.md`).
