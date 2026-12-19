//! Internal TOML extraction helpers shared by configuration and profile parsers.

use crate::error::{CoreError, CoreResult};
use toml_span::value::{Table, Value};

/// Replaces non-safe or control characters and truncates keys in error messages
/// so terminal escape sequences and oversized tokens cannot leak to logs/stderr.
pub(crate) fn sanitize_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(32));
    for ch in raw.chars().take(32) {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == '.' {
            out.push(ch);
        } else {
            out.push('?');
        }
    }
    if raw.chars().count() > 32 {
        out.push_str("...");
    }
    if out.is_empty() {
        "<empty>".to_owned()
    } else {
        out
    }
}

/// Checks whether a string contains ASCII or Unicode control characters.
pub(crate) fn has_control_chars(s: &str) -> bool {
    s.chars().any(char::is_control)
}

/// Parses bounded TOML text (`<= max_bytes`, no NUL bytes) into a root [`Value`].
pub(crate) fn parse_toml_value(
    input: &str,
    max_bytes: usize,
    make_err: fn(String) -> CoreError,
) -> CoreResult<Value<'_>> {
    if input.len() > max_bytes {
        return Err(make_err(format!(
            "TOML input exceeds maximum size of {max_bytes} bytes"
        )));
    }
    if input.as_bytes().contains(&0) {
        return Err(make_err("TOML input must not contain NUL bytes".to_owned()));
    }
    let root = toml_span::parse(input)
        .map_err(|_| make_err("malformed TOML syntax or duplicate key".to_owned()))?;
    if root.as_table().is_none() {
        return Err(make_err("TOML root document must be a table".to_owned()));
    }
    Ok(root)
}

/// Verifies every top-level key belongs to `allowed_keys`.
pub(crate) fn reject_unknown_keys(
    table: &Table<'_>,
    allowed_keys: &[&str],
    make_err: fn(String) -> CoreError,
) -> CoreResult<()> {
    for key in table.keys() {
        let name = key.name.as_ref();
        if !allowed_keys.contains(&name) {
            let safe_key = sanitize_label(name);
            return Err(make_err(format!("unknown key '{safe_key}'")));
        }
    }
    Ok(())
}

/// Extracts an optional `bool` field, rejecting non-boolean TOML types.
pub(crate) fn opt_bool(
    table: &Table<'_>,
    key: &str,
    make_err: fn(String) -> CoreError,
) -> CoreResult<Option<bool>> {
    match table.get(key) {
        None => Ok(None),
        Some(val) => val
            .as_bool()
            .map(Some)
            .ok_or_else(|| make_err(format!("field '{key}' must be a boolean"))),
    }
}

/// Extracts an optional `u32` field, rejecting negative or out-of-range integers.
pub(crate) fn opt_u32(
    table: &Table<'_>,
    key: &str,
    make_err: fn(String) -> CoreError,
) -> CoreResult<Option<u32>> {
    match table.get(key) {
        None => Ok(None),
        Some(val) => {
            let raw = val
                .as_integer()
                .ok_or_else(|| make_err(format!("field '{key}' must be an integer")))?;
            u32::try_from(raw)
                .map(Some)
                .map_err(|_| make_err(format!("field '{key}' is out of u32 range")))
        }
    }
}

/// Extracts an optional `u16` field, rejecting negative or out-of-range integers.
pub(crate) fn opt_u16(
    table: &Table<'_>,
    key: &str,
    make_err: fn(String) -> CoreError,
) -> CoreResult<Option<u16>> {
    match table.get(key) {
        None => Ok(None),
        Some(val) => {
            let raw = val
                .as_integer()
                .ok_or_else(|| make_err(format!("field '{key}' must be an integer")))?;
            u16::try_from(raw)
                .map(Some)
                .map_err(|_| make_err(format!("field '{key}' is out of u16 range")))
        }
    }
}

/// Extracts an optional `u64` field, rejecting negative integers.
pub(crate) fn opt_u64(
    table: &Table<'_>,
    key: &str,
    make_err: fn(String) -> CoreError,
) -> CoreResult<Option<u64>> {
    match table.get(key) {
        None => Ok(None),
        Some(val) => {
            let raw = val
                .as_integer()
                .ok_or_else(|| make_err(format!("field '{key}' must be an integer")))?;
            u64::try_from(raw)
                .map(Some)
                .map_err(|_| make_err(format!("field '{key}' must be a non-negative integer")))
        }
    }
}

/// Extracts an optional string field, rejecting non-strings or control characters.
pub(crate) fn opt_string(
    table: &Table<'_>,
    key: &str,
    make_err: fn(String) -> CoreError,
) -> CoreResult<Option<String>> {
    match table.get(key) {
        None => Ok(None),
        Some(val) => {
            let s = val
                .as_str()
                .ok_or_else(|| make_err(format!("field '{key}' must be a string")))?;
            if has_control_chars(s) {
                return Err(make_err(format!(
                    "field '{key}' must not contain control characters"
                )));
            }
            Ok(Some(s.to_owned()))
        }
    }
}

/// Extracts an optional string array field, enforcing element count and string types.
pub(crate) fn opt_string_vec(
    table: &Table<'_>,
    key: &str,
    max_items: usize,
    make_err: fn(String) -> CoreError,
) -> CoreResult<Option<Vec<String>>> {
    match table.get(key) {
        None => Ok(None),
        Some(val) => {
            let arr = val
                .as_array()
                .ok_or_else(|| make_err(format!("field '{key}' must be an array of strings")))?;
            if arr.len() > max_items {
                return Err(make_err(format!(
                    "field '{key}' exceeds maximum item limit of {max_items}"
                )));
            }
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item
                    .as_str()
                    .ok_or_else(|| make_err(format!("all items in '{key}' must be strings")))?;
                if has_control_chars(s) {
                    return Err(make_err(format!(
                        "items in '{key}' must not contain control characters"
                    )));
                }
                out.push(s.to_owned());
            }
            Ok(Some(out))
        }
    }
}

/// Extracts an optional `u16` array field, enforcing element count and integer range.
pub(crate) fn opt_u16_vec(
    table: &Table<'_>,
    key: &str,
    max_items: usize,
    make_err: fn(String) -> CoreError,
) -> CoreResult<Option<Vec<u16>>> {
    match table.get(key) {
        None => Ok(None),
        Some(val) => {
            let arr = val
                .as_array()
                .ok_or_else(|| make_err(format!("field '{key}' must be an array of integers")))?;
            if arr.len() > max_items {
                return Err(make_err(format!(
                    "field '{key}' exceeds maximum item limit of {max_items}"
                )));
            }
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let raw = item
                    .as_integer()
                    .ok_or_else(|| make_err(format!("all items in '{key}' must be integers")))?;
                let port = u16::try_from(raw).map_err(|_| {
                    make_err(format!("integer item in '{key}' is out of u16 range"))
                })?;
                out.push(port);
            }
            Ok(Some(out))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_err(msg: String) -> CoreError {
        CoreError::InvalidConfig(msg)
    }

    #[test]
    fn sanitize_and_parse_helpers_cover_all_error_branches() {
        assert_eq!(sanitize_label(""), "<empty>");
        assert_eq!(sanitize_label("safe_key-1.a"), "safe_key-1.a");
        assert_eq!(sanitize_label("bad\x1bkey"), "bad?key");
        assert!(sanitize_label(&"a".repeat(40)).ends_with("..."));

        assert!(parse_toml_value("a = 1", 2, mk_err).is_err());
        assert!(parse_toml_value("a = \"x\0y\"", 64, mk_err).is_err());
        assert!(parse_toml_value("=bad", 64, mk_err).is_err());

        let parsed = parse_toml_value(
            r#"
flag = "nope"
u32_bad_type = "x"
u32_neg = -1
u16_bad_type = "x"
u16_big = 70000
u64_bad_type = "x"
u64_neg = -1
str_bad_type = 42
str_ctrl = "hi\n"
svec_bad_type = 1
svec_too_many = ["a", "b", "c"]
svec_item_type = [1]
svec_item_ctrl = ["a\tb"]
uvec_bad_type = 1
uvec_too_many = [1, 2, 3]
uvec_item_type = ["a"]
uvec_item_big = [70000]
extra = true
"#,
            4096,
            mk_err,
        );
        assert!(parsed.is_ok());
        if let Ok(root) = parsed {
            if let Some(t) = root.as_table() {
                assert!(reject_unknown_keys(t, &["flag"], mk_err).is_err());
                assert!(opt_bool(t, "missing", mk_err).ok() == Some(None));
                assert!(opt_bool(t, "flag", mk_err).is_err());
                assert!(opt_u32(t, "u32_bad_type", mk_err).is_err());
                assert!(opt_u32(t, "u32_neg", mk_err).is_err());
                assert!(opt_u16(t, "u16_bad_type", mk_err).is_err());
                assert!(opt_u16(t, "u16_big", mk_err).is_err());
                assert!(opt_u64(t, "u64_bad_type", mk_err).is_err());
                assert!(opt_u64(t, "u64_neg", mk_err).is_err());
                assert!(opt_string(t, "str_bad_type", mk_err).is_err());
                assert!(opt_string(t, "str_ctrl", mk_err).is_err());
                assert!(opt_string_vec(t, "svec_bad_type", 2, mk_err).is_err());
                assert!(opt_string_vec(t, "svec_too_many", 2, mk_err).is_err());
                assert!(opt_string_vec(t, "svec_item_type", 2, mk_err).is_err());
                assert!(opt_string_vec(t, "svec_item_ctrl", 2, mk_err).is_err());
                assert!(opt_u16_vec(t, "uvec_bad_type", 2, mk_err).is_err());
                assert!(opt_u16_vec(t, "uvec_too_many", 2, mk_err).is_err());
                assert!(opt_u16_vec(t, "uvec_item_type", 2, mk_err).is_err());
                assert!(opt_u16_vec(t, "uvec_item_big", 2, mk_err).is_err());
            }
        }
    }
}
