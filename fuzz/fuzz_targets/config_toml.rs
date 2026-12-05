#![no_main]

use dpissoff_core::config::parse_config_toml;
use dpissoff_core::profile::parse_profile_toml;
use dpissoff_core::session::SessionMetadata;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = parse_config_toml(text);
        let _ = parse_profile_toml(text);
        let _ = SessionMetadata::from_json_str(text);
    }
});
