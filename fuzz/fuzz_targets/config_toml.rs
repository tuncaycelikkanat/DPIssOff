#![no_main]

use dpissoff_core::config::parse_config_toml;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = parse_config_toml(text);
    }
});
