#![no_main]

use dpissoff_core::socks5::{parse_greeting, parse_request};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = parse_greeting(data);
    let _ = parse_request(data);
});
