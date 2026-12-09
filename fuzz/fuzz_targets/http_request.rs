#![no_main]

use dpissoff_core::http::parse_http_request;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = parse_http_request(data);
});
