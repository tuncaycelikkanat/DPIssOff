#![no_main]

use dpissoff_core::protocol::ParseStatus;
use dpissoff_core::tls::{
    MAX_TLS_EXTENSIONS, MAX_TLS_INSPECT_BYTES, TLS_RECORD_HEADER_LEN, parse_client_hello,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    match parse_client_hello(data) {
        Ok(ParseStatus::Complete { value, consumed }) => {
            assert!(consumed > TLS_RECORD_HEADER_LEN);
            assert!(consumed <= data.len());
            assert!(consumed <= MAX_TLS_INSPECT_BYTES);
            assert_eq!(
                consumed,
                TLS_RECORD_HEADER_LEN.saturating_add(value.record_payload_len())
            );
            assert!(value.extension_count() <= MAX_TLS_EXTENSIONS);
            if let Some(sni) = value.sni() {
                assert!(!sni.host().is_empty() && sni.host().len() <= 253);
                assert!(sni.span().end() <= consumed);
                let slice = sni
                    .span()
                    .slice(data)
                    .expect("SNI ByteSpan must be valid within input");
                assert_eq!(slice.len(), sni.host().len());
                let raw = std::str::from_utf8(slice).expect("SNI slice must be ASCII/UTF-8");
                assert!(raw.eq_ignore_ascii_case(sni.host()));
            }
        }
        Ok(ParseStatus::Incomplete { needed_hint }) => {
            assert!(data.len() < MAX_TLS_INSPECT_BYTES);
            if let Some(hint) = needed_hint {
                assert!(hint > data.len() && hint <= MAX_TLS_INSPECT_BYTES);
            }
        }
        Err(err) => {
            assert!(!err.to_string().chars().any(char::is_control));
        }
    }
});
