use ring::hmac;
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeParse {
    Span(u64, u64),
    Unsatisfiable,
    Ignore,
}

/// Strictly match `^(?:snapshots|overlays)/[a-z0-9][a-z0-9._-]{0,120}\Z` with no `..`.
pub fn validate_blob_key(key: &str) -> bool {
    if key.is_empty() || key.contains("..") {
        return false;
    }
    let rest = if let Some(r) = key.strip_prefix("snapshots/") {
        r
    } else if let Some(r) = key.strip_prefix("overlays/") {
        r
    } else {
        return false;
    };
    let bytes = rest.as_bytes();
    if bytes.is_empty() || bytes.len() > 121 {
        return false;
    }
    let first = bytes[0];
    if !matches!(first, b'a'..=b'z' | b'0'..=b'9') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex_lower(&h.finalize())
}

pub fn digest_for_key(key: &str) -> String {
    sha256_hex(key.as_bytes())
}

pub fn hex_lower(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn verify_sig(
    hmac_key: &[u8],
    op: &str,
    key: &str,
    origin_hash: &str,
    exp_raw: &str,
    sig: &str,
) -> bool {
    if exp_raw.is_empty() || sig.is_empty() {
        return false;
    }
    let Ok(exp) = exp_raw.trim().parse::<i64>() else {
        return false;
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    if exp < now {
        return false;
    }
    let msg = format!("{op}\n{key}\n{origin_hash}\n{exp}");
    let signing_key = hmac::Key::new(hmac::HMAC_SHA256, hmac_key);
    let tag = hmac::sign(&signing_key, msg.as_bytes());
    let expected = hex_lower(tag.as_ref());
    let sig_lower = sig.to_ascii_lowercase();
    sig_lower.as_bytes().ct_eq(expected.as_bytes()).into()
}

pub fn is_range_syntax(header: &str) -> bool {
    let val = header.trim();
    if val.len() < 6 || !val[..6].eq_ignore_ascii_case("bytes=") {
        return false;
    }
    let spec = &val[6..];
    if spec.contains(',') || !spec.contains('-') {
        return false;
    }
    let Some((start_s, end_s)) = spec.split_once('-') else {
        return false;
    };
    if start_s.is_empty() {
        return !end_s.is_empty() && end_s.bytes().all(|b| b.is_ascii_digit());
    }
    if !start_s.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if end_s.is_empty() {
        return true;
    }
    if !end_s.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    match (start_s.parse::<u128>(), end_s.parse::<u128>()) {
        (Ok(s), Ok(e)) => e >= s,
        _ => false,
    }
}

pub fn parse_byte_range(header: &str, total_size: u64) -> RangeParse {
    let val = header.trim();
    if val.len() < 6 || !val[..6].eq_ignore_ascii_case("bytes=") {
        return RangeParse::Ignore;
    }
    let spec = &val[6..];
    if spec.contains(',') || !spec.contains('-') {
        return RangeParse::Ignore;
    }
    let Some((start_s, end_s)) = spec.split_once('-') else {
        return RangeParse::Ignore;
    };
    if (!start_s.is_empty() && !start_s.bytes().all(|b| b.is_ascii_digit()))
        || (!end_s.is_empty() && !end_s.bytes().all(|b| b.is_ascii_digit()))
    {
        return RangeParse::Ignore;
    }
    if start_s.is_empty() && end_s.is_empty() {
        return RangeParse::Ignore;
    }
    if start_s.is_empty() {
        let Ok(suffix) = end_s.parse::<u128>() else {
            return RangeParse::Ignore;
        };
        if suffix == 0 || total_size == 0 {
            return RangeParse::Unsatisfiable;
        }
        let start = (total_size as u128).saturating_sub(suffix) as u64;
        return RangeParse::Span(start, total_size - 1);
    }
    let Ok(start) = start_s.parse::<u128>() else {
        return RangeParse::Unsatisfiable;
    };
    let end = if !end_s.is_empty() {
        let Ok(e) = end_s.parse::<u128>() else {
            return RangeParse::Ignore;
        };
        if e < start {
            return RangeParse::Ignore;
        }
        e
    } else if total_size == 0 {
        return RangeParse::Unsatisfiable;
    } else {
        (total_size - 1) as u128
    };
    if total_size == 0 || start >= total_size as u128 {
        return RangeParse::Unsatisfiable;
    }
    let clamped_end = end.min((total_size - 1) as u128) as u64;
    RangeParse::Span(start as u64, clamped_end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blob_key_validation() {
        assert!(validate_blob_key("snapshots/a-b_1.tar.zst"));
        assert!(validate_blob_key("overlays/foo.rafs"));
        assert!(!validate_blob_key("snapshots/foo\n"));
        assert!(!validate_blob_key("snapshots/../etc/passwd"));
        assert!(!validate_blob_key("other/key"));
        assert!(!validate_blob_key("snapshots/.hidden"));
        let max_len = format!("snapshots/a{}", "b".repeat(120));
        assert!(validate_blob_key(&max_len));
        let too_long = format!("snapshots/a{}", "b".repeat(121));
        assert!(!validate_blob_key(&too_long));
    }

    #[test]
    fn range_parsing() {
        assert_eq!(parse_byte_range("bytes=2-5", 12), RangeParse::Span(2, 5));
        assert_eq!(parse_byte_range("bytes=2-99", 12), RangeParse::Span(2, 11));
        assert_eq!(parse_byte_range("bytes=-4", 12), RangeParse::Span(8, 11));
        assert_eq!(parse_byte_range("bytes=-0", 12), RangeParse::Unsatisfiable);
        assert_eq!(parse_byte_range("bytes=12-", 12), RangeParse::Unsatisfiable);
        assert_eq!(parse_byte_range("bytes=0-1,2-3", 12), RangeParse::Ignore);
        assert_eq!(parse_byte_range("bytes=10-5", 12), RangeParse::Ignore);
        assert_eq!(parse_byte_range("bytes=abc-def", 12), RangeParse::Ignore);
    }

    #[test]
    fn hmac_sig_check() {
        let key = b"secret";
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() + 60;
        let msg = format!("GET\nsnapshots/k.tar.zst\n\n{now}");
        let k = hmac::Key::new(hmac::HMAC_SHA256, key);
        let sig = hex_lower(hmac::sign(&k, msg.as_bytes()).as_ref());
        assert!(verify_sig(key, "GET", "snapshots/k.tar.zst", "", &now.to_string(), &sig));
        assert!(!verify_sig(key, "PUT", "snapshots/k.tar.zst", "", &now.to_string(), &sig));
        assert!(!verify_sig(key, "GET", "snapshots/k.tar.zst", "", "1", &sig));
    }
}
