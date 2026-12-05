# Fuzzing Infrastructure (`fuzz/`)

This directory is intentionally isolated from the stable Cargo workspace via its own `[workspace]` table in `fuzz/Cargo.toml`.

- **Toolchain:** Nightly Rust + `cargo-fuzz` (kept separate from the stable `rust-toolchain.toml` build).
- **Status (Milestone 1):** Infrastructure initialized (`NOT RUN`). No fake fuzz targets are included before real parsers exist.
- **Planned Targets (Milestones 2–3):**
  - `config_toml` (`TEST-V2-F03`, Milestone 2)
  - `tls_client_hello` (`TEST-V2-F01`, Milestone 3)
  - `http_request` (`TEST-V2-F02`, Milestone 3)
  - `socks5_request` (`TEST-V2-F04`, Milestone 3)
