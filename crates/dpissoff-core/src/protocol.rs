//! Shared bounded protocol parsing primitives and deterministic error model
//! (`REQ-V2-F03`, `REQ-V2-F06`, `REQ-V2-S06`).
//!
//! All protocol parsers in `dpissoff-core` are purely structural, I/O-free,
//! allocation-bounded (`MAX_PROTOCOL_PEEK_BYTES`), and read-only.

use std::error::Error;
use std::fmt;

use crate::resource::PEEK_BUFFER_BYTES;

/// Canonical maximum inspection window matching the `16 KiB` peek buffer (`REQ-V2-S06`).
pub const MAX_PROTOCOL_PEEK_BYTES: usize = PEEK_BUFFER_BYTES;

/// Checked half-open byte range `[start, end)` within an inspected protocol buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteSpan {
    start: usize,
    end: usize,
}

impl ByteSpan {
    /// Constructs a validated half-open byte span (`start <= end`).
    #[must_use]
    pub const fn new(start: usize, end: usize) -> Option<Self> {
        if start <= end {
            Some(Self { start, end })
        } else {
            None
        }
    }

    /// Inclusive start byte offset.
    #[must_use]
    pub const fn start(self) -> usize {
        self.start
    }

    /// Exclusive end byte offset.
    #[must_use]
    pub const fn end(self) -> usize {
        self.end
    }

    /// Length of the spanned slice in bytes.
    #[must_use]
    pub const fn len(self) -> usize {
        self.end.saturating_sub(self.start)
    }

    /// Returns `true` when `start == end`.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.start == self.end
    }

    /// Safely extracts the referenced slice from `buf`, returning `None` if out of bounds.
    #[must_use]
    pub fn slice(self, buf: &[u8]) -> Option<&[u8]> {
        buf.get(self.start..self.end)
    }
}

/// Deterministic parsing state distinguishing complete messages from truncated/partial frames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseStatus<T> {
    /// Complete structural parse consuming `consumed` leading bytes.
    ///
    /// Any bytes at `&input[consumed..]` belong to subsequent pipelined messages or
    /// application payload and are left uninspected.
    Complete {
        /// Typed parsed protocol structure.
        value: T,
        /// Number of bytes consumed from offset `0` of the inspected buffer (`<= input.len()`).
        consumed: usize,
    },
    /// Buffer ended cleanly mid-message; additional bytes are needed before deciding.
    Incomplete {
        /// Minimum **total** buffer length in bytes (from offset `0` of `input`, always strictly
        /// greater than `input.len()` when `Some`) required to complete or advance parsing.
        ///
        /// `None` indicates a delimiter-framed protocol (such as HTTP/1.x request heads) where
        /// the required total byte length cannot be determined from the available prefix.
        needed_hint: Option<usize>,
    },
}

impl<T> ParseStatus<T> {
    /// Returns `true` if parsing produced a complete value.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        matches!(self, Self::Complete { .. })
    }

    /// Returns `true` if parsing paused awaiting more bytes.
    #[must_use]
    pub const fn is_incomplete(&self) -> bool {
        matches!(self, Self::Incomplete { .. })
    }

    /// Returns the total byte hint when `Incomplete { needed_hint: Some(n) }`.
    #[must_use]
    pub const fn needed_hint(&self) -> Option<usize> {
        match self {
            Self::Complete { .. } => None,
            Self::Incomplete { needed_hint } => *needed_hint,
        }
    }
}

/// Deterministic, non-allocating protocol error classification.
///
/// Error strings contain strictly static diagnostic labels and numeric bounds;
/// raw untrusted packet bytes or control characters are never reflected into `Display`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolError {
    /// Input exceeds the canonical upper byte bound for the protocol message.
    InputTooLarge {
        /// Actual observed byte slice length.
        actual: usize,
        /// Maximum permitted bytes.
        max: usize,
    },
    /// Protocol or record version byte/field is invalid.
    InvalidVersion {
        /// Short protocol tag (e.g. `"socks5"`, `"tls"`, `"http"`).
        protocol: &'static str,
        /// Observed raw version field.
        version: u16,
    },
    /// Syntactic or structural violation unrelated to simple truncation.
    InvalidFormat {
        /// Short protocol tag.
        protocol: &'static str,
        /// Static diagnostic explanation without untrusted bytes.
        detail: &'static str,
    },
    /// Framed length field is zero, overflows, or disagrees with enclosing container bounds.
    InvalidLength {
        /// Short protocol tag.
        protocol: &'static str,
        /// Static diagnostic explanation without untrusted bytes.
        detail: &'static str,
    },
    /// Valid syntax belonging to a subset intentionally unsupported by MVP (e.g. BIND, HTTP/2, fragmented handshake).
    Unsupported {
        /// Short protocol tag.
        protocol: &'static str,
        /// Static diagnostic explanation.
        detail: &'static str,
    },
    /// Structural fan-out limit exceeded (e.g. excessive TLS extensions or HTTP headers).
    LimitExceeded {
        /// Short protocol tag.
        protocol: &'static str,
        /// Static diagnostic explanation.
        detail: &'static str,
    },
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputTooLarge { actual, max } => {
                write!(
                    f,
                    "protocol input size {actual} bytes exceeds limit of {max} bytes"
                )
            }
            Self::InvalidVersion { protocol, version } => {
                write!(f, "{protocol} invalid version ({version})")
            }
            Self::InvalidFormat { protocol, detail } => {
                write!(f, "{protocol} invalid format: {detail}")
            }
            Self::InvalidLength { protocol, detail } => {
                write!(f, "{protocol} invalid length: {detail}")
            }
            Self::Unsupported { protocol, detail } => {
                write!(f, "{protocol} unsupported feature: {detail}")
            }
            Self::LimitExceeded { protocol, detail } => {
                write!(f, "{protocol} structural limit exceeded: {detail}")
            }
        }
    }
}

impl Error for ProtocolError {}

/// Validates an ASCII DNS hostname slice (`1..=253` bytes, valid `[A-Za-z0-9-]` labels
/// `1..=63` bytes without leading/trailing `-` or empty labels) and returns lowercase ASCII.
pub(crate) fn validate_ascii_hostname(
    bytes: &[u8],
    protocol: &'static str,
) -> Result<String, ProtocolError> {
    if bytes.is_empty() || bytes.len() > 253 {
        return Err(ProtocolError::InvalidLength {
            protocol,
            detail: "hostname must be 1..=253 bytes",
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ProtocolError::InvalidFormat {
        protocol,
        detail: "hostname must be valid UTF-8",
    })?;
    if !text.is_ascii() {
        return Err(ProtocolError::InvalidFormat {
            protocol,
            detail: "hostname must contain ASCII characters only",
        });
    }
    for label in text.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(ProtocolError::InvalidFormat {
                protocol,
                detail: "hostname labels must be 1..=63 bytes without empty segments",
            });
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(ProtocolError::InvalidFormat {
                protocol,
                detail: "hostname label must not begin or end with '-'",
            });
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(ProtocolError::InvalidFormat {
                protocol,
                detail: "hostname contains invalid characters",
            });
        }
    }
    Ok(text.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_span_validates_bounds_and_slices_safely() {
        assert!(ByteSpan::new(10, 5).is_none());
        let empty = ByteSpan::new(3, 3);
        assert!(empty.is_some());
        if let Some(span) = empty {
            assert!(span.is_empty());
            assert_eq!(span.len(), 0);
            assert_eq!(span.slice(b"abcdef"), Some(&b""[..]));
        }

        if let Some(span) = ByteSpan::new(2, 5) {
            assert_eq!(span.start(), 2);
            assert_eq!(span.end(), 5);
            assert_eq!(span.len(), 3);
            assert_eq!(span.slice(b"abcdef"), Some(&b"cde"[..]));
            assert_eq!(span.slice(b"abcd"), None);
        }
    }

    #[test]
    fn protocol_error_display_contains_no_control_characters() {
        let errors = [
            ProtocolError::InputTooLarge {
                actual: 20_000,
                max: MAX_PROTOCOL_PEEK_BYTES,
            },
            ProtocolError::InvalidVersion {
                protocol: "socks5",
                version: 4,
            },
            ProtocolError::InvalidFormat {
                protocol: "http",
                detail: "malformed header",
            },
            ProtocolError::InvalidLength {
                protocol: "tls",
                detail: "truncated extension",
            },
            ProtocolError::Unsupported {
                protocol: "socks5",
                detail: "BIND command not supported in MVP",
            },
            ProtocolError::LimitExceeded {
                protocol: "tls",
                detail: "extension count exceeds limit",
            },
        ];

        for err in errors {
            let msg = err.to_string();
            assert!(!msg.is_empty());
            assert!(!msg.chars().any(char::is_control));
        }
    }
}
