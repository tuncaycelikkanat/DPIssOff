#![no_main]

use dpissoff_core::profile::parse_profile_toml;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = parse_profile_toml(text);
    }
});
