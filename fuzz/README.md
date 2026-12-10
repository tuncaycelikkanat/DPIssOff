# Fuzzing Infrastructure (`fuzz/`)

This directory is intentionally isolated from the stable Cargo workspace via its own `[workspace]` table and tracked lockfile ([fuzz/Cargo.lock](./Cargo.lock), `serde_json 1.0.157`). Runtime fuzz outputs (`fuzz/corpus/`, `fuzz/artifacts/`, `fuzz/target/`) are ignored via `.gitignore`.

- **Toolchain:** Nightly Rust + `cargo-fuzz` (kept separate from the stable `rust-toolchain.toml` build).
- **Supply-Chain & License Policy ([fuzz/deny.toml](./deny.toml)):** Mirrors the root [deny.toml](../deny.toml) `advisories`, `bans`, `sources`, and global `licenses` rules, adding only a version-pinned `NCSA` exception scoped strictly to `libfuzzer-sys@0.4.13` (a test-only `publish = false` harness never linked into production binaries). Keep [fuzz/deny.toml](./deny.toml) synchronized whenever the root [deny.toml](../deny.toml) changes so the policies do not diverge.
- **Verified Host Fuzz Results (Milestone 2 targets on `Arch Linux`, `-max_len=4096` / `61s` per target, `0` reported crashes across `8,392,685` total iterations):**

| Target | Runs | Duration | `cov` *(edge count, not %)* | `ft` | Fuzzer RSS *(not prod RSS)* | Crashes |
|---|---:|---:|---:|---:|---:|---:|
| `config_toml` | `386,652` | `61s` | `2149` | `10270` | `463 MB` | `0` |
| `profile_toml` | `1,971,530` | `61s` | `2073` | `8894` | `500 MB` | `0` |
| `session_metadata_json` | `6,034,503` | `61s` | `1362` | `3714` | `537 MB` | `0` |

- **Verified Host Fuzz Results (Milestone 3 Part 1 seeded protocol targets, `-max_len=16384` / `16s` per target, `0` reported crashes across `3,133,673` total iterations with binary synthetic seeds + output/span invariants):**

| Target | Runs | Duration | `cov` *(edge count, not %)* | `ft` | Fuzzer RSS *(not prod RSS)* | Crashes |
|---|---:|---:|---:|---:|---:|---:|
| `tls_client_hello` | `1,381,368` | `16s` | `321` | `430` | `513 MB` | `0` |
| `socks5_request` | `758,760` | `16s` | `382` | `684` | `417 MB` | `0` |
| `http_request` | `993,545` | `16s` | `458` | `1253` | `496 MB` | `0` |

- *Scope note:* Input bounds (`64 KiB` TOML, `16 KiB` JSON/protocol) bound allocation/CPU on oversized inputs; short seeded runs validate parser invariants and provide fuzz-smoke confidence rather than a comprehensive security proof.
- **Targets (`Milestones 2–3`):**
  - `config_toml` (`TEST-V2-F03`, Milestone 2 — `parse_config_toml`) — **PASS (host)**
  - `profile_toml` (`TEST-V2-F03`, Milestone 2 — `parse_profile_toml`) — **PASS (host)**
  - `session_metadata_json` (`TEST-V2-F03`, Milestone 2 — `SessionMetadata::from_json_str`) — **PASS (host)**
  - `socks5_request` (`TEST-V2-F04`, Milestone 3 Part 1 — `parse_greeting` + `parse_request`) — **PASS (seeded smoke, 0 crashes)**
  - `tls_client_hello` (`TEST-V2-F01`, Milestone 3 Part 1 — `parse_client_hello`) — **PASS (seeded smoke, 0 crashes)**
  - `http_request` (`TEST-V2-F02`, Milestone 3 Part 1 — `parse_http_request`) — **PASS (seeded smoke, 0 crashes)**
