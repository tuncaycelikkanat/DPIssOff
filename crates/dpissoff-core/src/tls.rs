//! Bounded, read-only TLS ClientHello structural parser (`REQ-V2-F06`, `TEST-V2-U01`).
//!
//! Supported scope:
//! - Single-record TLS Handshake (`0x16`) containing a single `ClientHello` (`0x01`)
//!   within the `16 KiB` inspection window (`MAX_TLS_INSPECT_BYTES`).
//! - Structural extraction of legacy/record version, SNI `host_name` (`0x0000`) with
//!   exact byte span, `supported_versions` (`0x002B`), and ECH (`0xFE0D`) presence.
//! - Multi-record fragmented ClientHello records are explicitly classified as
//!   [`ProtocolError::Unsupported`].
//! - Trailing bytes after the complete `ClientHello` record (within [`MAX_TLS_INSPECT_BYTES`])
//!   are left unconsumed at `&input[consumed..]`.
//! - **Zero TLS termination, decryption, MITM, or packet mutation.**
//!
//! > Note: High fuzz iteration counts on an empty corpus do not establish structural
//! > coverage of nested TLS extensions; offline deterministic fixture and mutation tests
//! > are required alongside seeded fuzzing.

use std::net::Ipv4Addr;

use crate::protocol::{
    ByteSpan, MAX_PROTOCOL_PEEK_BYTES, ParseStatus, ProtocolError, validate_ascii_hostname,
};

/// TLS Record content type for Handshake (`0x16`).
pub const TLS_CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
/// TLS Handshake message type for `ClientHello` (`0x01`).
pub const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
/// Fixed TLS record header length (`content_type + version(2) + length(2)`).
pub const TLS_RECORD_HEADER_LEN: usize = 5;
/// Maximum inspected byte window (`16 KiB`).
pub const MAX_TLS_INSPECT_BYTES: usize = MAX_PROTOCOL_PEEK_BYTES;
/// Maximum parsed TLS ClientHello extensions before failing with `LimitExceeded`.
pub const MAX_TLS_EXTENSIONS: usize = 128;

/// RFC 6066 Server Name Indication extension type (`0x0000`).
pub const TLS_EXT_SERVER_NAME: u16 = 0x0000;
/// RFC 8446 `supported_versions` extension type (`0x002B`).
pub const TLS_EXT_SUPPORTED_VERSIONS: u16 = 0x002B;
/// Draft/RFC Encrypted Client Hello (`encrypted_client_hello`) extension type (`0xFE0D`).
pub const TLS_EXT_ENCRYPTED_CLIENT_HELLO: u16 = 0xFE0D;

const TLS_SNI_HOST_NAME_TYPE: u8 = 0x00;

/// Validated TLS Server Name Indication (`host_name`) and its wire byte span.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsSni {
    host: String,
    span: ByteSpan,
}

impl TlsSni {
    /// Lowercase ASCII DNS hostname from SNI.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Exact `[start, end)` byte offset of the SNI hostname inside the inspected `input`.
    #[must_use]
    pub const fn span(&self) -> ByteSpan {
        self.span
    }
}

/// Read-only structural summary of a single-record TLS `ClientHello`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsClientHelloInfo {
    record_version: (u8, u8),
    record_payload_len: usize,
    client_version: (u8, u8),
    sni: Option<TlsSni>,
    has_ech_extension: bool,
    supported_versions_present: bool,
    extension_count: usize,
}

impl TlsClientHelloInfo {
    /// Outer TLS record `(major, minor)` version bytes.
    #[must_use]
    pub const fn record_version(&self) -> (u8, u8) {
        self.record_version
    }

    /// Declared payload length of the TLS record in bytes.
    #[must_use]
    pub const fn record_payload_len(&self) -> usize {
        self.record_payload_len
    }

    /// `ClientHello.legacy_version` `(major, minor)` bytes.
    #[must_use]
    pub const fn client_version(&self) -> (u8, u8) {
        self.client_version
    }

    /// Parsed SNI hostname and byte span, if present.
    #[must_use]
    pub const fn sni(&self) -> Option<&TlsSni> {
        self.sni.as_ref()
    }

    /// `true` if Encrypted Client Hello (`0xFE0D`) extension is structurally present.
    #[must_use]
    pub const fn has_ech_extension(&self) -> bool {
        self.has_ech_extension
    }

    /// `true` if `supported_versions` (`0x002B`) extension is present.
    #[must_use]
    pub const fn supported_versions_present(&self) -> bool {
        self.supported_versions_present
    }

    /// Total number of extensions parsed inside `ClientHello`.
    #[must_use]
    pub const fn extension_count(&self) -> usize {
        self.extension_count
    }
}

/// Cursor over a byte slice tracking both relative slice positions and absolute offsets in `input`.
struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
    base_offset: usize,
}

impl<'a> Cursor<'a> {
    const fn new(buf: &'a [u8], base_offset: usize) -> Self {
        Self {
            buf,
            pos: 0,
            base_offset,
        }
    }

    const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    const fn abs_pos(&self) -> usize {
        self.base_offset.saturating_add(self.pos)
    }

    fn read_u8(&mut self, detail: &'static str) -> Result<u8, ProtocolError> {
        let Some(&b) = self.buf.get(self.pos) else {
            return Err(ProtocolError::InvalidLength {
                protocol: "tls",
                detail,
            });
        };
        self.pos = self
            .pos
            .checked_add(1)
            .ok_or(ProtocolError::InvalidLength {
                protocol: "tls",
                detail: "cursor overflow",
            })?;
        Ok(b)
    }

    fn read_u16(&mut self, detail: &'static str) -> Result<u16, ProtocolError> {
        let end = self
            .pos
            .checked_add(2)
            .ok_or(ProtocolError::InvalidLength {
                protocol: "tls",
                detail: "cursor overflow",
            })?;
        let Some(bytes) = self.buf.get(self.pos..end) else {
            return Err(ProtocolError::InvalidLength {
                protocol: "tls",
                detail,
            });
        };
        self.pos = end;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn read_u24(&mut self, detail: &'static str) -> Result<usize, ProtocolError> {
        let end = self
            .pos
            .checked_add(3)
            .ok_or(ProtocolError::InvalidLength {
                protocol: "tls",
                detail: "cursor overflow",
            })?;
        let Some(bytes) = self.buf.get(self.pos..end) else {
            return Err(ProtocolError::InvalidLength {
                protocol: "tls",
                detail,
            });
        };
        self.pos = end;
        Ok(
            ((usize::from(bytes[0])) << 16)
                | ((usize::from(bytes[1])) << 8)
                | usize::from(bytes[2]),
        )
    }

    fn read_slice(
        &mut self,
        len: usize,
        detail: &'static str,
    ) -> Result<(&'a [u8], usize), ProtocolError> {
        let start_abs = self.abs_pos();
        let end = self
            .pos
            .checked_add(len)
            .ok_or(ProtocolError::InvalidLength {
                protocol: "tls",
                detail: "slice offset overflow",
            })?;
        let Some(slice) = self.buf.get(self.pos..end) else {
            return Err(ProtocolError::InvalidLength {
                protocol: "tls",
                detail,
            });
        };
        self.pos = end;
        Ok((slice, start_abs))
    }
}

/// Structurally parses a single-record TLS `ClientHello` within [`MAX_TLS_INSPECT_BYTES`].
pub fn parse_client_hello(input: &[u8]) -> Result<ParseStatus<TlsClientHelloInfo>, ProtocolError> {
    if input.len() > MAX_TLS_INSPECT_BYTES {
        return Err(ProtocolError::InputTooLarge {
            actual: input.len(),
            max: MAX_TLS_INSPECT_BYTES,
        });
    }
    if input.len() < TLS_RECORD_HEADER_LEN {
        return Ok(ParseStatus::Incomplete {
            needed_hint: Some(TLS_RECORD_HEADER_LEN),
        });
    }

    if input[0] != TLS_CONTENT_TYPE_HANDSHAKE {
        return Err(ProtocolError::InvalidFormat {
            protocol: "tls",
            detail: "TLS record content type is not Handshake (0x16)",
        });
    }

    let record_version = (input[1], input[2]);
    if !is_valid_tls_version(record_version) {
        return Err(ProtocolError::InvalidVersion {
            protocol: "tls",
            version: u16::from_be_bytes([input[1], input[2]]),
        });
    }

    let record_payload_len = usize::from(u16::from_be_bytes([input[3], input[4]]));
    if record_payload_len == 0 {
        return Err(ProtocolError::InvalidLength {
            protocol: "tls",
            detail: "TLS handshake record payload length cannot be zero",
        });
    }
    if record_payload_len > 16_384 {
        return Err(ProtocolError::InvalidLength {
            protocol: "tls",
            detail: "TLS plaintext record payload exceeds 16384-byte protocol ceiling",
        });
    }
    let total_record_len = TLS_RECORD_HEADER_LEN
        .checked_add(record_payload_len)
        .ok_or(ProtocolError::InvalidLength {
            protocol: "tls",
            detail: "TLS record length overflow",
        })?;
    if total_record_len > MAX_TLS_INSPECT_BYTES {
        return Err(ProtocolError::LimitExceeded {
            protocol: "tls",
            detail: "TLS ClientHello record exceeds 16 KiB inspection window",
        });
    }

    let Some(record_payload) = input.get(TLS_RECORD_HEADER_LEN..total_record_len) else {
        return Ok(ParseStatus::Incomplete {
            needed_hint: Some(total_record_len),
        });
    };

    let mut rec_cur = Cursor::new(record_payload, TLS_RECORD_HEADER_LEN);
    let handshake_type = rec_cur.read_u8("missing TLS handshake message type")?;
    if handshake_type != TLS_HANDSHAKE_CLIENT_HELLO {
        return Err(ProtocolError::InvalidFormat {
            protocol: "tls",
            detail: "TLS handshake message is not ClientHello (0x01)",
        });
    }
    let handshake_len = rec_cur.read_u24("missing TLS ClientHello length")?;
    if handshake_len > rec_cur.remaining() {
        return Err(ProtocolError::Unsupported {
            protocol: "tls",
            detail: "multi-record fragmented ClientHello is unsupported in single-record parser",
        });
    }
    if handshake_len != rec_cur.remaining() {
        return Err(ProtocolError::InvalidLength {
            protocol: "tls",
            detail: "ClientHello handshake length does not match enclosing TLS record payload",
        });
    }

    let (hello_bytes, hello_base) =
        rec_cur.read_slice(handshake_len, "truncated ClientHello payload")?;
    let mut cur = Cursor::new(hello_bytes, hello_base);

    let major = cur.read_u8("missing ClientHello major version")?;
    let minor = cur.read_u8("missing ClientHello minor version")?;
    let client_version = (major, minor);
    if !is_valid_tls_version(client_version) {
        return Err(ProtocolError::InvalidVersion {
            protocol: "tls",
            version: u16::from_be_bytes([major, minor]),
        });
    }

    let _random = cur.read_slice(32, "truncated ClientHello random bytes")?;

    let session_id_len = usize::from(cur.read_u8("missing ClientHello session_id_len")?);
    if session_id_len > 32 {
        return Err(ProtocolError::InvalidLength {
            protocol: "tls",
            detail: "ClientHello session_id_len exceeds 32 bytes",
        });
    }
    let _session_id = cur.read_slice(session_id_len, "truncated ClientHello session_id")?;

    let cipher_suites_len = usize::from(cur.read_u16("missing cipher_suites_len")?);
    if cipher_suites_len < 2 || cipher_suites_len % 2 != 0 {
        return Err(ProtocolError::InvalidLength {
            protocol: "tls",
            detail: "cipher_suites_len must be non-zero and even",
        });
    }
    let _ciphers = cur.read_slice(cipher_suites_len, "truncated ClientHello cipher_suites")?;

    let compression_len = usize::from(cur.read_u8("missing compression_methods_len")?);
    if compression_len == 0 {
        return Err(ProtocolError::InvalidLength {
            protocol: "tls",
            detail: "compression_methods_len must be at least 1",
        });
    }
    let _compressions = cur.read_slice(compression_len, "truncated compression_methods")?;

    if cur.remaining() == 0 {
        return Ok(ParseStatus::Complete {
            value: TlsClientHelloInfo {
                record_version,
                record_payload_len,
                client_version,
                sni: None,
                has_ech_extension: false,
                supported_versions_present: false,
                extension_count: 0,
            },
            consumed: total_record_len,
        });
    }

    let extensions_total_len = usize::from(cur.read_u16("missing ClientHello extensions length")?);
    if extensions_total_len != cur.remaining() {
        return Err(ProtocolError::InvalidLength {
            protocol: "tls",
            detail: "ClientHello extensions length mismatches remaining handshake payload",
        });
    }
    let (ext_block, ext_base) = cur.read_slice(extensions_total_len, "truncated extensions")?;
    let mut ext_cur = Cursor::new(ext_block, ext_base);

    let mut sni: Option<TlsSni> = None;
    let mut has_ech_extension = false;
    let mut supported_versions_present = false;
    let mut extension_count = 0_usize;

    while ext_cur.remaining() > 0 {
        extension_count = extension_count
            .checked_add(1)
            .ok_or(ProtocolError::LimitExceeded {
                protocol: "tls",
                detail: "TLS extension count overflow",
            })?;
        if extension_count > MAX_TLS_EXTENSIONS {
            return Err(ProtocolError::LimitExceeded {
                protocol: "tls",
                detail: "ClientHello extension count exceeds 128 limit",
            });
        }

        let ext_type = ext_cur.read_u16("truncated TLS extension header type")?;
        let ext_len = usize::from(ext_cur.read_u16("truncated TLS extension header length")?);
        let (ext_data, ext_abs) =
            ext_cur.read_slice(ext_len, "TLS extension length exceeds extensions block")?;

        match ext_type {
            TLS_EXT_SERVER_NAME => {
                if sni.is_some() {
                    return Err(ProtocolError::InvalidFormat {
                        protocol: "tls",
                        detail: "duplicate SNI extension in ClientHello",
                    });
                }
                sni = Some(parse_sni_extension(ext_data, ext_abs)?);
            }
            TLS_EXT_SUPPORTED_VERSIONS => {
                validate_supported_versions_ext(ext_data)?;
                supported_versions_present = true;
            }
            TLS_EXT_ENCRYPTED_CLIENT_HELLO => {
                if ext_data.is_empty() {
                    return Err(ProtocolError::InvalidLength {
                        protocol: "tls",
                        detail: "empty ECH extension payload",
                    });
                }
                has_ech_extension = true;
            }
            _ => {}
        }
    }

    Ok(ParseStatus::Complete {
        value: TlsClientHelloInfo {
            record_version,
            record_payload_len,
            client_version,
            sni,
            has_ech_extension,
            supported_versions_present,
            extension_count,
        },
        consumed: total_record_len,
    })
}

const fn is_valid_tls_version(ver: (u8, u8)) -> bool {
    ver.0 == 0x03 && ver.1 <= 0x04
}

fn validate_supported_versions_ext(ext_data: &[u8]) -> Result<(), ProtocolError> {
    let Some(&list_len_u8) = ext_data.first() else {
        return Err(ProtocolError::InvalidLength {
            protocol: "tls",
            detail: "supported_versions extension is empty",
        });
    };
    let list_len = usize::from(list_len_u8);
    if list_len < 2 || list_len % 2 != 0 || 1_usize.saturating_add(list_len) != ext_data.len() {
        return Err(ProtocolError::InvalidLength {
            protocol: "tls",
            detail: "supported_versions list length mismatch",
        });
    }
    Ok(())
}

fn parse_sni_extension(ext_data: &[u8], ext_abs_base: usize) -> Result<TlsSni, ProtocolError> {
    let mut cur = Cursor::new(ext_data, ext_abs_base);
    let list_len = usize::from(cur.read_u16("missing SNI ServerNameList length")?);
    if list_len == 0 || list_len != cur.remaining() {
        return Err(ProtocolError::InvalidLength {
            protocol: "tls",
            detail: "invalid SNI ServerNameList length",
        });
    }

    let mut host_sni: Option<TlsSni> = None;
    while cur.remaining() > 0 {
        let name_type = cur.read_u8("missing SNI name_type")?;
        let name_len = usize::from(cur.read_u16("missing SNI host_name length")?);
        if name_len == 0 {
            return Err(ProtocolError::InvalidLength {
                protocol: "tls",
                detail: "SNI entry length cannot be zero",
            });
        }
        let (name_bytes, abs_start) =
            cur.read_slice(name_len, "SNI entry length exceeds ServerNameList")?;
        if name_type == TLS_SNI_HOST_NAME_TYPE {
            if host_sni.is_some() {
                return Err(ProtocolError::InvalidFormat {
                    protocol: "tls",
                    detail: "duplicate host_name entry in SNI extension",
                });
            }
            let host = validate_ascii_hostname(name_bytes, "tls")?;
            if host.parse::<Ipv4Addr>().is_ok() {
                return Err(ProtocolError::InvalidFormat {
                    protocol: "tls",
                    detail: "SNI host_name must not be a literal IPv4 address (RFC 6066)",
                });
            }
            let abs_end = abs_start
                .checked_add(name_len)
                .ok_or(ProtocolError::InvalidLength {
                    protocol: "tls",
                    detail: "SNI span offset overflow",
                })?;
            let span = ByteSpan::new(abs_start, abs_end).ok_or(ProtocolError::InvalidLength {
                protocol: "tls",
                detail: "invalid SNI byte span",
            })?;
            host_sni = Some(TlsSni { host, span });
        }
    }

    host_sni.ok_or(ProtocolError::InvalidFormat {
        protocol: "tls",
        detail: "SNI extension contained no host_name entry",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_client_hello(extensions: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // client_version TLS 1.2
        body.extend_from_slice(&[0x11_u8; 32]); // random
        body.push(0x00); // session_id_len = 0
        body.extend_from_slice(&2_u16.to_be_bytes()); // cipher_suites_len = 2
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.push(0x01); // compression_methods_len = 1
        body.push(0x00); // null compression

        if !extensions.is_empty() {
            body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
            body.extend_from_slice(extensions);
        }

        let handshake_len = body.len();
        let mut record_payload = Vec::with_capacity(4 + handshake_len);
        record_payload.push(TLS_HANDSHAKE_CLIENT_HELLO);
        record_payload.extend_from_slice(&[
            ((handshake_len >> 16) & 0xFF) as u8,
            ((handshake_len >> 8) & 0xFF) as u8,
            (handshake_len & 0xFF) as u8,
        ]);
        record_payload.extend_from_slice(&body);

        let mut frame = Vec::with_capacity(5 + record_payload.len());
        frame.push(TLS_CONTENT_TYPE_HANDSHAKE);
        frame.extend_from_slice(&[0x03, 0x01]); // record legacy version TLS 1.0
        frame.extend_from_slice(&(record_payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(&record_payload);
        frame
    }

    fn build_sni_ext(host: &[u8]) -> Vec<u8> {
        let entry_len = 3 + host.len();
        let mut ext = Vec::with_capacity(6 + host.len());
        ext.extend_from_slice(&TLS_EXT_SERVER_NAME.to_be_bytes());
        ext.extend_from_slice(&((2 + entry_len) as u16).to_be_bytes());
        ext.extend_from_slice(&(entry_len as u16).to_be_bytes());
        ext.push(TLS_SNI_HOST_NAME_TYPE);
        ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
        ext.extend_from_slice(host);
        ext
    }

    #[test]
    fn parses_minimal_client_hello_without_extensions() {
        let hello = build_client_hello(&[]);
        let res = parse_client_hello(&hello);
        assert!(matches!(res, Ok(ParseStatus::Complete { .. })));
        if let Ok(ParseStatus::Complete { value, consumed }) = res {
            assert_eq!(consumed, hello.len());
            assert_eq!(value.record_version(), (3, 1));
            assert_eq!(value.client_version(), (3, 3));
            assert!(value.sni().is_none());
            assert!(!value.has_ech_extension());
            assert!(!value.supported_versions_present());
            assert_eq!(value.extension_count(), 0);
        }
    }

    #[test]
    fn parses_complete_client_hello_with_sni_supported_versions_and_ech() {
        let mut exts = build_sni_ext(b"Gateway.Discord.GG");
        // supported_versions (TLS 1.3 = 0x0304)
        exts.extend_from_slice(&TLS_EXT_SUPPORTED_VERSIONS.to_be_bytes());
        exts.extend_from_slice(&3_u16.to_be_bytes());
        exts.extend_from_slice(&[2, 0x03, 0x04]);
        // ECH extension (0xFE0D) with dummy opaque payload
        exts.extend_from_slice(&TLS_EXT_ENCRYPTED_CLIENT_HELLO.to_be_bytes());
        exts.extend_from_slice(&4_u16.to_be_bytes());
        exts.extend_from_slice(&[0x00, 0x01, 0xAA, 0xBB]);

        let hello = build_client_hello(&exts);
        let res = parse_client_hello(&hello);
        assert!(matches!(res, Ok(ParseStatus::Complete { .. })));
        if let Ok(ParseStatus::Complete { value, consumed }) = res {
            assert_eq!(consumed, hello.len());
            assert_eq!(value.record_payload_len(), hello.len() - 5);
            assert!(value.supported_versions_present());
            assert!(value.has_ech_extension());
            assert_eq!(value.extension_count(), 3);
            assert!(value.sni().is_some());
            if let Some(sni) = value.sni() {
                assert_eq!(sni.host(), "gateway.discord.gg");
                assert_eq!(sni.span().slice(&hello), Some(&b"Gateway.Discord.GG"[..]));
            }
        }
    }

    #[test]
    fn handles_incomplete_invalid_fragmented_oversized_and_arbitrary_binary() {
        // Empty and truncated headers -> Incomplete
        assert!(matches!(
            parse_client_hello(&[]),
            Ok(ParseStatus::Incomplete { .. })
        ));
        assert!(matches!(
            parse_client_hello(&[0x16, 0x03, 0x01, 0x00]),
            Ok(ParseStatus::Incomplete {
                needed_hint: Some(5)
            })
        ));

        let full = build_client_hello(&build_sni_ext(b"example.com"));
        let half = &full[..full.len() - 1];
        assert!(matches!(
            parse_client_hello(half),
            Ok(ParseStatus::Incomplete { .. })
        ));

        // Non-handshake content type & invalid version & non-ClientHello handshake type
        assert!(matches!(
            parse_client_hello(&[0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5]),
            Err(ProtocolError::InvalidFormat { .. })
        ));
        assert!(matches!(
            parse_client_hello(&[0x16, 0x02, 0x00, 0x00, 0x05, 1, 2, 3, 4, 5]),
            Err(ProtocolError::InvalidVersion { .. })
        ));
        assert!(matches!(
            parse_client_hello(&[0x16, 0x03, 0x01, 0x00, 0x00]),
            Err(ProtocolError::InvalidLength { .. })
        ));

        let mut server_hello = full.clone();
        server_hello[5] = 0x02;
        assert!(matches!(
            parse_client_hello(&server_hello),
            Err(ProtocolError::InvalidFormat { .. })
        ));

        // Multi-record fragmented ClientHello -> Unsupported
        let mut fragmented = full.clone();
        fragmented[6] = 0x00;
        fragmented[7] = 0x10;
        fragmented[8] = 0x00; // declared handshake_len 4096 > record_payload_len
        assert!(matches!(
            parse_client_hello(&fragmented),
            Err(ProtocolError::Unsupported { .. })
        ));

        // Duplicate SNI extension -> InvalidFormat
        let mut dup_sni = build_sni_ext(b"a.example");
        dup_sni.extend_from_slice(&build_sni_ext(b"b.example"));
        assert!(matches!(
            parse_client_hello(&build_client_hello(&dup_sni)),
            Err(ProtocolError::InvalidFormat { .. })
        ));

        // Literal IPv4 or control chars inside SNI -> InvalidFormat
        assert!(matches!(
            parse_client_hello(&build_client_hello(&build_sni_ext(b"127.0.0.1"))),
            Err(ProtocolError::InvalidFormat { .. })
        ));
        assert!(matches!(
            parse_client_hello(&build_client_hello(&build_sni_ext(b"bad\x1b.com"))),
            Err(ProtocolError::InvalidFormat { .. })
        ));

        // > 128 extensions -> LimitExceeded
        let mut many_exts = Vec::new();
        for _ in 0..=MAX_TLS_EXTENSIONS {
            many_exts.extend_from_slice(&0x1234_u16.to_be_bytes());
            many_exts.extend_from_slice(&0_u16.to_be_bytes());
        }
        assert!(matches!(
            parse_client_hello(&build_client_hello(&many_exts)),
            Err(ProtocolError::LimitExceeded { .. })
        ));

        // Exact 16 KiB boundary (5-byte record + 16379-byte ClientHello via padding extension 0x0015)
        let base_hello = build_client_hello(&[]);
        // Add empty extensions length + padding extension to reach exactly MAX_TLS_INSPECT_BYTES (16384)
        let pad_data_len = MAX_TLS_INSPECT_BYTES - base_hello.len() - 2 - 4;
        let mut max_ext = Vec::with_capacity(4 + pad_data_len);
        max_ext.extend_from_slice(&0x0015_u16.to_be_bytes());
        max_ext.extend_from_slice(&(pad_data_len as u16).to_be_bytes());
        max_ext.resize(4 + pad_data_len, 0x00);
        let exact_max = build_client_hello(&max_ext);
        assert_eq!(exact_max.len(), MAX_TLS_INSPECT_BYTES);
        assert!(matches!(
            parse_client_hello(&exact_max),
            Ok(ParseStatus::Complete { .. })
        ));

        // 16 KiB + 1 -> InputTooLarge
        let mut oversized = exact_max;
        oversized.push(0x00);
        assert!(matches!(
            parse_client_hello(&oversized),
            Err(ProtocolError::InputTooLarge { .. })
        ));

        // Arbitrary binary noise produces safe error output
        let binary = [
            0x16, 0x03, 0x01, 0x00, 0x08, 0x01, 0x00, 0x00, 0x04, 0xFF, 0x00, 0x1B, 0x7F,
        ];
        if let Err(err) = parse_client_hello(&binary) {
            assert!(!err.to_string().chars().any(char::is_control));
        }
    }

    #[test]
    fn covers_record_length_ceiling_and_truncated_field_boundaries() {
        // Record payload > 16384 ceiling
        let too_big_rec = [0x16_u8, 0x03, 0x01, 0x40, 0x01, 0x01, 0x00];
        assert!(matches!(
            parse_client_hello(&too_big_rec),
            Err(ProtocolError::InvalidLength { .. })
        ));
        // Zero-length record payload
        let zero_rec = [0x16_u8, 0x03, 0x01, 0x00, 0x00];
        assert!(matches!(
            parse_client_hello(&zero_rec),
            Err(ProtocolError::InvalidLength { .. })
        ));
        // Non-handshake record content type
        let app_data = [0x17_u8, 0x03, 0x03, 0x00, 0x01, 0x00];
        assert!(matches!(
            parse_client_hello(&app_data),
            Err(ProtocolError::InvalidFormat { .. })
        ));
        // Invalid record version
        let bad_ver = [0x16_u8, 0x02, 0x00, 0x00, 0x01, 0x01];
        assert!(matches!(
            parse_client_hello(&bad_ver),
            Err(ProtocolError::InvalidVersion { .. })
        ));
        // Record length 16384 -> total_record_len (16389) > MAX_TLS_INSPECT_BYTES (16384)
        let over_window = [0x16_u8, 0x03, 0x01, 0x40, 0x00, 0x01];
        assert!(matches!(
            parse_client_hello(&over_window),
            Err(ProtocolError::LimitExceeded { .. })
        ));
        // Truncated ClientHello inside complete record triggers InvalidLength on u16/u24/slice
        let trunc_hs = [0x16_u8, 0x03, 0x01, 0x00, 0x01, 0x01];
        assert!(matches!(
            parse_client_hello(&trunc_hs),
            Err(ProtocolError::InvalidLength { .. })
        ));
        let trunc_ver = [
            0x16_u8, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x03,
        ];
        assert!(matches!(
            parse_client_hello(&trunc_ver),
            Err(ProtocolError::InvalidLength { .. })
        ));
        let trunc_rand = [
            0x16_u8, 0x03, 0x01, 0x00, 0x07, 0x01, 0x00, 0x00, 0x03, 0x03, 0x03, 0xAA,
        ];
        assert!(matches!(
            parse_client_hello(&trunc_rand),
            Err(ProtocolError::InvalidLength { .. })
        ));
    }

    #[test]
    fn covers_client_hello_extension_and_sni_validation_edges() {
        fn build_ch(body: &[u8]) -> Vec<u8> {
            let hs_len = body.len();
            let rec_len = 4 + hs_len;
            let mut out = vec![
                0x16,
                0x03,
                0x01,
                (rec_len >> 8) as u8,
                (rec_len & 0xff) as u8,
                0x01,
                ((hs_len >> 16) & 0xff) as u8,
                ((hs_len >> 8) & 0xff) as u8,
                (hs_len & 0xff) as u8,
            ];
            out.extend_from_slice(body);
            out
        }

        let mut base = vec![0x03, 0x03];
        base.extend_from_slice(&[0xAA; 32]); // random
        base.push(0x00); // session_id_len = 0

        // Odd cipher_suites_len -> InvalidLength
        let mut odd_cs = base.clone();
        odd_cs.extend_from_slice(&[0x00, 0x01, 0x00]);
        assert!(matches!(
            parse_client_hello(&build_ch(&odd_cs)),
            Err(ProtocolError::InvalidLength { .. })
        ));

        // Zero compression_methods_len -> InvalidLength
        let mut zero_comp = base.clone();
        zero_comp.extend_from_slice(&[0x00, 0x02, 0x13, 0x01, 0x00]);
        assert!(matches!(
            parse_client_hello(&build_ch(&zero_comp)),
            Err(ProtocolError::InvalidLength { .. })
        ));

        // No extensions block at all -> Ok(sni: None, extension_count: 0)
        let mut no_ext = base.clone();
        no_ext.extend_from_slice(&[0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
        let no_ext_res = parse_client_hello(&build_ch(&no_ext));
        assert!(matches!(
            no_ext_res,
            Ok(ParseStatus::Complete { value, .. })
                if value.sni().is_none() && value.extension_count() == 0
        ));

        // Mismatched extensions_total_len -> InvalidLength
        let mut bad_ext_len = no_ext.clone();
        bad_ext_len.extend_from_slice(&[0x00, 0x04, 0x00, 0x00]);
        assert!(matches!(
            parse_client_hello(&build_ch(&bad_ext_len)),
            Err(ProtocolError::InvalidLength { .. })
        ));

        // Empty ECH extension -> InvalidLength
        let mut empty_ech = no_ext.clone();
        empty_ech.extend_from_slice(&[0x00, 0x04, 0xfe, 0x0d, 0x00, 0x00]);
        assert!(matches!(
            parse_client_hello(&build_ch(&empty_ech)),
            Err(ProtocolError::InvalidLength { .. })
        ));

        // Empty / mismatched supported_versions extension -> InvalidLength
        let mut bad_sv = no_ext.clone();
        bad_sv.extend_from_slice(&[0x00, 0x05, 0x00, 0x2b, 0x00, 0x01, 0x02]);
        assert!(matches!(
            parse_client_hello(&build_ch(&bad_sv)),
            Err(ProtocolError::InvalidLength { .. })
        ));
        assert!(validate_supported_versions_ext(&[]).is_err());

        // > 128 extensions -> LimitExceeded
        let mut many_ext = no_ext.clone();
        let ext_bytes_len = (129_usize * 4) as u16;
        many_ext.extend_from_slice(&ext_bytes_len.to_be_bytes());
        for _ in 0..129 {
            many_ext.extend_from_slice(&[0x00, 0x17, 0x00, 0x00]);
        }
        assert!(matches!(
            parse_client_hello(&build_ch(&many_ext)),
            Err(ProtocolError::LimitExceeded { .. })
        ));

        // SNI edge cases: zero list len, zero entry len, IPv4 literal, no host_name entry, duplicate host_name
        assert!(parse_sni_extension(&[0x00, 0x00], 0).is_err());
        assert!(parse_sni_extension(&[0x00, 0x03, 0x00, 0x00, 0x00], 0).is_err());
        assert!(parse_sni_extension(&[0x00, 0x04, 0x01, 0x00, 0x01, b'a'], 0).is_err());
        assert!(
            parse_sni_extension(
                &[
                    0x00, 0x0a, 0x00, 0x00, 0x07, b'1', b'.', b'2', b'.', b'3', b'.', b'4'
                ],
                0
            )
            .is_err()
        );
        let dup_sni = [
            0x00, 0x0e, // list_len = 14
            0x00, 0x00, 0x04, b'a', b'.', b'i', b'o', 0x00, 0x00, 0x04, b'b', b'.', b'i', b'o',
        ];
        assert!(parse_sni_extension(&dup_sni, 0).is_err());
    }
}
