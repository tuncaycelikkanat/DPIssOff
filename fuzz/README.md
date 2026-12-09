# Fuzzing Infrastructure (`fuzz/`)

This directory is intentionally isolated from the stable Cargo workspace via its own `[workspace]` table and tracked lockfile ([fuzz/Cargo.lock](./Cargo.lock), `serde_json 1.0.157`). Runtime fuzz outputs (`fuzz/corpus/`, `fuzz/artifacts/`, `fuzz/target/`) are ignored via `.gitignore`.

- **Toolchain:** Nightly Rust + `cargo-fuzz` (kept separate from the stable `rust-toolchain.toml` build).
- **Verified Host Fuzz Results (Milestone 2 targets on `Arch Linux`, `-max_len=4096` / `61s` per target, `0` reported crashes across `8,392,685` total iterations):**

| Target | Runs | Duration | `cov` *(edge count, not %)* | `ft` | Fuzzer RSS *(not prod RSS)* | Crashes |
|---|---:|---:|---:|---:|---:|---:|
| `config_toml` | `386,652` | `61s` | `2149` | `10270` | `463 MB` | `0` |
| `profile_toml` | `1,971,530` | `61s` | `2073` | `8894` | `500 MB` | `0` |
| `session_metadata_json` | `6,034,503` | `61s` | `1362` | `3714` | `537 MB` | `0` |

- *Scope note:* Input bounds (`64 KiB` TOML, `16 KiB` JSON/protocol) bound allocation/CPU on oversized inputs, and `0` crashes provides fuzz-smoke confidence rather than a complete security proof.
- **Targets (`Milestones 2–3`):**
  - `config_toml` (`TEST-V2-F03`, Milestone 2 — `parse_config_toml`) — **PASS (host)**
  - `profile_toml` (`TEST-V2-F03`, Milestone 2 — `parse_profile_toml`) — **PASS (host)**
  - `session_metadata_json` (`TEST-V2-F03`, Milestone 2 — `SessionMetadata::from_json_str`) — **PASS (host)**
  - `socks5_request` (`TEST-V2-F04`, Milestone 3 — `parse_greeting` + `parse_request`) — **`NOT RUN` locally**
  - `tls_client_hello` (`TEST-V2-F01`, Milestone 3 — `parse_client_hello`) — **`NOT RUN` locally**
  - `http_request` (`TEST-V2-F02`, Milestone 3 — `parse_http_request`) — **`NOT RUN` locally**
