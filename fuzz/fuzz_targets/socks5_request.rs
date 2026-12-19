#![no_main]

use dpissoff_core::protocol::ParseStatus;
use dpissoff_core::socks5::{
    MAX_SOCKS5_GREETING_BYTES, MAX_SOCKS5_REQUEST_BYTES, MIN_SOCKS5_GREETING_BYTES,
    MIN_SOCKS5_REQUEST_BYTES, Socks5TargetAddr, parse_greeting, parse_request,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    match parse_greeting(data) {
        Ok(ParseStatus::Complete { value, consumed }) => {
            assert!(consumed >= MIN_SOCKS5_GREETING_BYTES);
            assert!(consumed <= data.len());
            assert!(consumed <= MAX_SOCKS5_GREETING_BYTES);
            assert!(!value.methods().is_empty());
            assert_eq!(value.methods().len().saturating_add(2), consumed);
        }
        Ok(ParseStatus::Incomplete { needed_hint }) => {
            assert!(data.len() < MAX_SOCKS5_GREETING_BYTES);
            if let Some(hint) = needed_hint {
                assert!(hint > data.len() && hint <= MAX_SOCKS5_GREETING_BYTES);
            }
        }
        Err(err) => {
            assert!(!err.to_string().chars().any(char::is_control));
        }
    }

    match parse_request(data) {
        Ok(ParseStatus::Complete { value, consumed }) => {
            assert!(consumed >= MIN_SOCKS5_REQUEST_BYTES);
            assert!(consumed <= data.len());
            assert!(consumed <= MAX_SOCKS5_REQUEST_BYTES);
            assert_ne!(value.port(), 0);
            if let Socks5TargetAddr::Domain(domain) = value.addr() {
                assert!(!domain.is_empty() && domain.len() <= 253);
                assert!(domain.is_ascii());
                assert_eq!(domain, &domain.to_ascii_lowercase());
            }
        }
        Ok(ParseStatus::Incomplete { needed_hint }) => {
            assert!(data.len() < MAX_SOCKS5_REQUEST_BYTES);
            if let Some(hint) = needed_hint {
                assert!(hint > data.len() && hint <= MAX_SOCKS5_REQUEST_BYTES);
            }
        }
        Err(err) => {
            assert!(!err.to_string().chars().any(char::is_control));
        }
    }
});
