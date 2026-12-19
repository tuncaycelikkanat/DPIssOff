# ADR-V2-001: Programming Language and Async Runtime

## Context
DPIssOff network parsers (`ClientHello`, HTTP `Host`, SOCKS5) process untrusted input, while requiring low idle memory, a low thread count (`REQ-V2-S06`), and high single-developer maintenance velocity. The V1 design did not account for `tokio`'s default `512` blocking thread pool limit (`PERF-001`).

## Decision
1. Select **Rust (stable, pinned MSRV)** with a 2-crate architecture (`dpissoff-core` with `#![forbid(unsafe_code)]` + `dpissoff-cli`).
2. Use **`tokio` (`current_thread`)** as the async runtime with a minimal feature set (`rt`, `net`, `io-util`, `time`, `signal`, `macros`) and an explicit **`.max_blocking_threads(16)`** cap.
3. Isolate Linux low-level calls (`NETLINK_SOCK_DIAG`, `pidfd_open`, `setsockopt`) exclusively under `crates/dpissoff-cli/src/sys/`.

## Alternatives
- **Go:** Faster compilation and straightforward concurrency, but higher GC RSS floor and less ergonomic low-level Linux socket/netlink `syscall` control.
- **Plain `mio` (without Tokio):** Fewer dependencies, but hand-rolling the SOCKS5 + `select!` + bidirectional half-close timer state machine increases defect risk for a single developer.
- **C/C++:** High memory-safety risk in network parsers.

## Consequences
- **Positive:** `dpissoff-core` is memory-safe, I/O-free, and fuzzable in milliseconds; thread count remains within `≤ 20`.
- **Negative:** Compilation times and Cargo supply-chain discipline (`cargo-deny`) require ongoing tracking; the RSS target remained an `ASSUMPTION` until verified by `POC-13`.

## Security implications
`unsafe` is completely forbidden in `dpissoff-core`; `unwrap`/`expect` are forbidden in production paths; any `unsafe` is restricted to `sys/` with a `// SAFETY:` justification.

## Experimental Evidence, Limitations & Dependencies
- **Experimental Evidence (`POC-13` `PASS`):** On a real Arch host, `tokio 1.54.1` (`current_thread + max_blocking_threads(16)`) achieved `2.82–2.83 MiB` idle RSS across two runs and `256/256` connections (`7.17–7.18 MiB` RSS, `522` FDs, `1` normal / `17` peak blocking threads), whereas a `std::net` thread-per-connection prototype stalled at `169/256` connections with `508` threads and `1018` FDs (`OQ-11` → `RESOLVED`).
- **Known Limitations:** Measurements reflect a bare prototype; the full `dpissoff-cli` binary will consume additional resources for parsers, configuration, and `sock_diag`.
- **Dependencies & Applicability:** Applies to `tokio` (minimal features) for `dpissoff-core` + `dpissoff-cli` within the Arch Linux `x86_64` MVP (`v0.1`) scope; `T-V2-3.1` (`fmt`/`clippy`/`cargo-deny`) is enforced during implementation.

## Status
**ACCEPTED** — Verified by real-host benchmarks in `POC-13` (`OQ-11`).

## Amendment — M3 Security Decision Alignment (Post-`97142fa`)
- **Rationale:** Because `rustix` (`net`, `process`) satisfies `NETLINK_SOCK_DIAG`, `getrlimit`, and `pidfd_open` via safe Rust APIs (`OwnedFd`, type-safe `Errno`), there is no longer a need to write direct `unsafe` code in `dpissoff-cli/src/sys/`.
- **`#![forbid(unsafe_code)]`:** Within the current 2-crate structure, `#![forbid(unsafe_code)]` is preserved on both `dpissoff-core` and `dpissoff-cli`.
- **Dependency Boundary:** Choosing `rustix` only eliminates direct `unsafe` in project source code; it does not guarantee that third-party dependencies contain no internal `unsafe`.
- **No Automatic Fallback:** If `rustix` proves incompatible with MSRV `1.85.0` or `deny.toml` policies, there is no automatic fallback to `libc` / `unsafe`; a new architectural/security decision is required.
- **Verification Status:** MSRV `1.85.0`, dual licensing (`MIT OR Apache-2.0`), and `cargo deny check` compatibility via `Cargo.toml`/`Cargo.lock` are **not yet fully verified** (`rustix` has not yet been added to the workspace; this will be verified during M3 Part 2 dependency addition).

## Supersedes
Revises archived V1 `ADR-0001` (`0001-language-rust.md`).
