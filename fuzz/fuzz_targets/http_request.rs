#![no_main]

use dpissoff_core::http::{MAX_HTTP_HEADERS, MAX_HTTP_INSPECT_BYTES, parse_http_request};
use dpissoff_core::protocol::ParseStatus;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    match parse_http_request(data) {
        Ok(ParseStatus::Complete { value, consumed }) => {
            assert!(consumed > 0);
            assert!(consumed <= data.len());
            assert!(consumed <= MAX_HTTP_INSPECT_BYTES);
            assert_eq!(consumed, value.header_end_offset());
            assert_eq!(
                data.get(consumed.saturating_sub(4)..consumed),
                Some(&b"\r\n\r\n"[..])
            );
            assert!(value.header_count() <= MAX_HTTP_HEADERS);
            assert!(!value.method().is_empty() && !value.target().is_empty());
            if let Some(host) = value.host() {
                assert!(!host.host().is_empty());
                assert!(host.span().end() <= consumed);
                let slice = host
                    .span()
                    .slice(data)
                    .expect("Host ByteSpan must be valid within input");
                assert!(!slice.is_empty());
                if let Some(port) = host.port() {
                    assert_ne!(port, 0);
                }
            }
        }
        Ok(ParseStatus::Incomplete { needed_hint }) => {
            assert!(needed_hint.is_none());
            assert!(data.len() <= MAX_HTTP_INSPECT_BYTES);
        }
        Err(err) => {
            assert!(!err.to_string().chars().any(char::is_control));
        }
    }
});
