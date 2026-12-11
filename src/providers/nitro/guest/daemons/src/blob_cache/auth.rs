use crate::common::{ct_eq_str, hex_lower, hmac_sha256_bytes, now_unix_secs, sha256_hex};

#[derive(Debug, PartialEq, Eq)]
pub enum RangeParse {
    Span(u64, u64),
    Unsatisfiable,
    Ignore,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RawRange {
    Suffix(u64),
    FromTo(u64, Option<u64>),
}

/// Strictly match `^(?:snapshots|overlays)/[a-z0-9][a-z0-9._-]{0,120}\Z` with no `..`.
pub fn validate_blob_key(key: &str) -> bool {
    if key.is_empty() || key.contains("..") {
        return false;
    }
    let Some(rest) = key.strip_prefix("snapshots/").or_else(|| key.strip_prefix("overlays/")) else {
        return false;
    };
    let b = rest.as_bytes();
    !b.is_empty()
        && b.len() <= 121
        && matches!(b[0], b'a'..=b'z' | b'0'..=b'9')
        && b[1..].iter().all(|&c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
}

pub fn digest_for_key(key: &str) -> String { sha256_hex(key.as_bytes()) }

pub fn verify_sig(hmac_key: &[u8], op: &str, blob_key: &str, origin_hash: &str, exp: &str, sig: &str) -> bool {
    if exp.is_empty() || sig.is_empty() {
        return false;
    }
    let Ok(exp_val) = exp.trim().parse::<i64>() else { return false };
    if exp_val < (now_unix_secs() as i64) {
        return false;
    }
    let expected = hex_lower(&hmac_sha256_bytes(hmac_key, format!("{op}\n{blob_key}\n{origin_hash}\n{exp_val}").as_bytes()));
    ct_eq_str(&sig.trim().to_ascii_lowercase(), &expected)
}

fn split_range_parts(header: &str) -> Option<(&str, &str)> {
    let t = header.trim();
    let spec = t.get(6..).filter(|s| t.len() >= 7 && t[..6].eq_ignore_ascii_case("bytes=") && !s.contains(','))?;
    let (s, e) = spec.split_once('-')?;
    let is_digits = |v: &str| v.bytes().all(|b| b.is_ascii_digit());
    if s.is_empty() {
        (!e.is_empty() && is_digits(e)).then_some((s, e))
    } else {
        (is_digits(s) && (e.is_empty() || is_digits(e))).then_some((s, e))
    }
}

pub fn is_range_syntax(header: &str) -> bool { split_range_parts(header).is_some() }

pub fn parse_raw_range(header: &str) -> Option<RawRange> {
    let (s, e) = split_range_parts(header)?;
    if s.is_empty() {
        Some(RawRange::Suffix(e.parse().ok()?))
    } else {
        let start = s.parse().ok()?;
        let end = if e.is_empty() { None } else { Some(e.parse().ok()?) };
        if end.is_some_and(|ev| ev < start) {
            return None;
        }
        Some(RawRange::FromTo(start, end))
    }
}

impl RawRange {
    pub fn resolve(self, total_size: u64) -> RangeParse {
        if total_size == 0 {
            return RangeParse::Unsatisfiable;
        }
        match self {
            RawRange::Suffix(0) => RangeParse::Unsatisfiable,
            RawRange::Suffix(suf) => RangeParse::Span(total_size.saturating_sub(suf), total_size - 1),
            RawRange::FromTo(start, _) if start >= total_size => RangeParse::Unsatisfiable,
            RawRange::FromTo(start, None) => RangeParse::Span(start, total_size - 1),
            RawRange::FromTo(start, Some(end)) if end < start => RangeParse::Unsatisfiable,
            RawRange::FromTo(start, Some(end)) => RangeParse::Span(start, end.min(total_size - 1)),
        }
    }
}

pub fn parse_byte_range(header: &str, total_size: u64) -> RangeParse {
    let Some((s, e)) = split_range_parts(header) else { return RangeParse::Ignore };
    if s.is_empty() {
        return e.parse::<u64>().ok().map_or(RangeParse::Ignore, |v| RawRange::Suffix(v).resolve(total_size));
    }
    let Ok(start) = s.parse::<u64>() else { return RangeParse::Unsatisfiable };
    let end = if e.is_empty() { None } else { match e.parse::<u64>() { Ok(v) => Some(v), Err(_) => return RangeParse::Unsatisfiable } };
    RawRange::FromTo(start, end).resolve(total_size)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blob_key_validation() {
        assert!(validate_blob_key("snapshots/s-1-base.rafs"));
        assert!(validate_blob_key("overlays/0a1.tar.zst"));
        for bad in ["", "/abs/path", "snapshots/a/b", "other/bad.bin", "snapshots/a..b", "snapshots/bad key!"] {
            assert!(!validate_blob_key(bad));
        }
    }

    #[test]
    fn range_parsing() {
        assert_eq!(parse_byte_range("bytes=0-9", 100), RangeParse::Span(0, 9));
        assert_eq!(parse_byte_range("bytes=90-", 100), RangeParse::Span(90, 99));
        assert_eq!(parse_byte_range("bytes=-10", 100), RangeParse::Span(90, 99));
        assert_eq!(parse_byte_range("bytes=100-101", 100), RangeParse::Unsatisfiable);
        assert_eq!(parse_byte_range("bytes=0-1,2-3", 100), RangeParse::Ignore);
    }

    #[test]
    fn hmac_sig_check() {
        let key = b"secret";
        let exp = format!("{}", (now_unix_secs() as u64) + 120);
        let sig = hex_lower(&hmac_sha256_bytes(key, format!("GET\nmy/key\n\n{exp}").as_bytes()));
        assert!(verify_sig(key, "GET", "my/key", "", &exp, &sig));
        assert!(!verify_sig(key, "PUT", "my/key", "", &exp, &sig));
        assert!(!verify_sig(key, "GET", "my/key", "", "1", &sig));
    }
}
