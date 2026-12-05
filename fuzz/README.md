# Fuzzing Infrastructure (`fuzz/`)

This directory is intentionally isolated from the stable Cargo workspace via its own `[workspace]` table in `fuzz/Cargo.toml`.

- **Toolchain:** Nightly Rust + `cargo-fuzz` (kept separate from the stable `rust-toolchain.toml` build).
- **Verified Host Fuzz Result (`config_toml`, combined config/profile/session run on Arch Linux):**
  - `runs`: `2,477,583` in `61` seconds (`-max_len=4096`), `0` crashes.
  - `cov`: `3181`, `ft`: `9917` *(libFuzzer edge/feature counts, **not** line/branch percentage)*.
  - `corpus`: `2163` entries / `126 KB`; final fuzzer RSS `552 MB` *(libFuzzer process footprint, **not** production `dpissoff` application RSS)*.
  - *Scope note:* Bounded `64 KiB` / `16 KiB` input limits prevent unbounded allocation/CPU exhaustion on oversized files, and `0` crashes in 61s provides fuzz-smoke evidence, **not** a complete formal security proof.
- **Targets (`Milestones 2–3`):**
  - `config_toml` (`TEST-V2-F03`, Milestone 2 — `parse_config_toml`, focused parser target)
  - `profile_toml` (`TEST-V2-F03`, Milestone 2 — `parse_profile_toml`, split target **`NOT RUN`** yet after split)
  - `session_metadata_json` (`TEST-V2-F03`, Milestone 2 — `SessionMetadata::from_json_str`, split target **`NOT RUN`** yet after split)
  - `tls_client_hello` (`TEST-V2-F01`, Milestone 3 — planned)
  - `http_request` (`TEST-V2-F02`, Milestone 3 — planned)
  - `socks5_request` (`TEST-V2-F04`, Milestone 3 — planned)
