# Fuzzing Infrastructure (`fuzz/`)

This directory is intentionally isolated from the stable Cargo workspace via its own `[workspace]` table in `fuzz/Cargo.toml`.

- **Toolchain:** Nightly Rust + `cargo-fuzz` (kept separate from the stable `rust-toolchain.toml` build).
- **Status (Milestone 2):** `config_toml` fuzz target (`TEST-V2-F03`) added for `parse_config_toml`, `parse_profile_toml`, and `SessionMetadata::from_json_str` (`NOT RUN` locally without `cargo-fuzz` / `libfuzzer-sys`).
- **Targets (`Milestones 2–3`):**
  - `config_toml` (`TEST-V2-F03`, Milestone 2 — `config.toml`, `profiles/*.toml`, `sessions/*.json`)
  - `tls_client_hello` (`TEST-V2-F01`, Milestone 3 — planned)
  - `http_request` (`TEST-V2-F02`, Milestone 3 — planned)
  - `socks5_request` (`TEST-V2-F04`, Milestone 3 — planned)
