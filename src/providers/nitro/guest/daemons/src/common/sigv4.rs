use std::collections::HashMap;
use std::time::{Duration, Instant};

use percent_encoding::{percent_decode_str, utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

use crate::common::{hex_lower, hmac_sha256_bytes, sha256_hex};

pub const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

const AWS_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'_').remove(b'.').remove(b'~');
const AWS_URI_SAFE_SET: &AsciiSet = &AWS_ENCODE_SET.remove(b'/');

pub fn aws_percent_encode(s: &str) -> String {
    utf8_percent_encode(s, AWS_ENCODE_SET).to_string()
}

pub fn aws_encode_path(s: &str) -> String {
    utf8_percent_encode(s, AWS_URI_SAFE_SET).to_string()
}

pub fn aws_amz_date_now() -> String {
    let dt = OffsetDateTime::now_utc();
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        dt.year(),
        dt.month() as u8,
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    )
}

pub fn canonical_query(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let mut pairs: Vec<(String, String)> = raw
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|part| {
            let (k, v) = part.split_once('=').unwrap_or((part, ""));
            (
                aws_percent_encode(&percent_decode_str(k).decode_utf8_lossy()),
                aws_percent_encode(&percent_decode_str(v).decode_utf8_lossy()),
            )
        })
        .collect();
    pairs.sort();
    pairs.into_iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("&")
}

pub fn canonical_query_pairs(query: &[(String, String)]) -> String {
    let mut pairs: Vec<(String, String)> = query
        .iter()
        .map(|(k, v)| (aws_percent_encode(k), aws_percent_encode(v)))
        .collect();
    pairs.sort();
    pairs.into_iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("&")
}

fn posix_normpath(path: &str) -> String {
    if path.is_empty() {
        return ".".into();
    }
    let leading = if path.starts_with("//") && !path.starts_with("///") {
        2
    } else if path.starts_with('/') {
        1
    } else {
        0
    };
    let mut comps = Vec::new();
    for comp in path.split('/') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp != ".." || (leading == 0 && comps.is_empty()) || comps.last() == Some(&"..") {
            comps.push(comp);
        } else if !comps.is_empty() {
            comps.pop();
        }
    }
    let joined = comps.join("/");
    if leading > 0 {
        format!("{}{joined}", "/".repeat(leading))
    } else if joined.is_empty() {
        ".".into()
    } else {
        joined
    }
}

pub fn canonical_uri(raw_path: &str, service: &str) -> String {
    if service == "s3" {
        return if raw_path.is_empty() { "/" } else { raw_path }.into();
    }
    let mut path = if raw_path.is_empty() { "/".into() } else { posix_normpath(raw_path) };
    if raw_path.ends_with('/') && path != "/" {
        path.push('/');
    }
    if path.starts_with("//") {
        path = format!("/{}", path.trim_start_matches('/'));
    }
    utf8_percent_encode(&path, AWS_URI_SAFE_SET).to_string()
}

pub fn sigv4_signature(
    method: &str,
    canonical_uri_str: &str,
    canonical_query_str: &str,
    headers_lower: &HashMap<String, String>,
    signed: &[String],
    payload_hash: &str,
    service: &str,
    region: &str,
    amz_date: &str,
    secret: &str,
) -> (String, String) {
    let date = &amz_date[..amz_date.len().min(8)];
    let mut canon_headers = String::new();
    for h in signed {
        let norm: String = headers_lower
            .get(h)
            .map_or("", String::as_str)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        canon_headers.push_str(&format!("{h}:{norm}\n"));
    }
    let signed_joined = signed.join(";");
    let creq = format!(
        "{method}\n{canonical_uri_str}\n{canonical_query_str}\n{canon_headers}\n{signed_joined}\n{payload_hash}"
    );
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let sts = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}", sha256_hex(creq.as_bytes()));
    let k_signing = hmac_sha256_bytes(
        &hmac_sha256_bytes(
            &hmac_sha256_bytes(
                &hmac_sha256_bytes(format!("AWS4{secret}").as_bytes(), date.as_bytes()),
                region.as_bytes(),
            ),
            service.as_bytes(),
        ),
        b"aws4_request",
    );
    let sig = hex_lower(&hmac_sha256_bytes(&k_signing, sts.as_bytes()));
    (scope, sig)
}

#[allow(clippy::too_many_arguments)]
pub fn sign_sigv4(
    method: &str,
    raw_path: &str,
    raw_query: &str,
    headers_lower: &HashMap<String, String>,
    signed: &[String],
    payload_hash: &str,
    service: &str,
    region: &str,
    akid: &str,
    secret: &str,
) -> String {
    let amz_date = headers_lower.get("x-amz-date").map_or("", String::as_str);
    let (scope, sig) = sigv4_signature(
        method,
        &canonical_uri(raw_path, service),
        &canonical_query(raw_query),
        headers_lower,
        signed,
        payload_hash,
        service,
        region,
        amz_date,
        secret,
    );
    format!(
        "AWS4-HMAC-SHA256 Credential={akid}/{scope}, SignedHeaders={}, Signature={sig}",
        signed.join(";")
    )
}

#[allow(clippy::too_many_arguments)]
pub fn presign_sigv4_s3(
    scheme: &str,
    host_header: &str,
    canon_uri: &str,
    method: &str,
    region: &str,
    akid: &str,
    secret: &str,
    session_token: Option<&str>,
    extra_query: &[(String, String)],
    signed_headers: &[(String, String)],
    expires_secs: u64,
) -> String {
    let amz_date = aws_amz_date_now();
    let date_stamp = &amz_date[..8];
    let scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let mut hdr_map = HashMap::new();
    hdr_map.insert("host".to_string(), host_header.to_string());
    for (k, v) in signed_headers {
        let kl = k.trim().to_ascii_lowercase();
        if !kl.is_empty() {
            let norm = v.split_whitespace().collect::<Vec<_>>().join(" ");
            hdr_map.insert(kl, norm);
        }
    }
    let mut signed: Vec<String> = hdr_map.keys().cloned().collect();
    signed.sort();
    let signed_joined = signed.join(";");

    let mut params: Vec<(String, String)> = extra_query.to_vec();
    params.push(("X-Amz-Algorithm".into(), "AWS4-HMAC-SHA256".into()));
    params.push(("X-Amz-Credential".into(), format!("{akid}/{scope}")));
    params.push(("X-Amz-Date".into(), amz_date.clone()));
    params.push(("X-Amz-Expires".into(), expires_secs.to_string()));
    params.push(("X-Amz-SignedHeaders".into(), signed_joined));
    if let Some(tok) = session_token.filter(|s| !s.is_empty()) {
        params.push(("X-Amz-Security-Token".into(), tok.to_string()));
    }
    let cq = canonical_query_pairs(&params);
    let (_, sig) = sigv4_signature(
        method,
        canon_uri,
        &cq,
        &hdr_map,
        &signed,
        "UNSIGNED-PAYLOAD",
        "s3",
        region,
        &amz_date,
        secret,
    );
    format!("{scheme}://{host_header}{canon_uri}?{cq}&X-Amz-Signature={sig}")
}

#[derive(Debug, Clone)]
pub struct ParsedSigV4Auth {
    pub akid: String,
    pub region: String,
    pub service: String,
    pub signed_headers: Vec<String>,
}

pub fn parse_sigv4_authorization(auth: &str) -> Option<ParsedSigV4Auth> {
    let rest = auth.strip_prefix("AWS4-HMAC-SHA256 ")?.trim();
    let (mut cred, mut signed, mut sig) = (None, None, None);
    for p in rest.split(',').map(str::trim) {
        if let Some(v) = p.strip_prefix("Credential=") {
            cred = Some(v);
        } else if let Some(v) = p.strip_prefix("SignedHeaders=") {
            signed = Some(v);
        } else if let Some(v) = p.strip_prefix("Signature=") {
            sig = Some(v);
        } else {
            return None;
        }
    }
    let (cred, signed_raw, sig_raw) = (cred?, signed?, sig?);
    if sig_raw.is_empty() || !sig_raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let parts: Vec<&str> = cred.split('/').collect();
    if parts.len() != 5 || parts[4] != "aws4_request" {
        return None;
    }
    let (akid, date, region, service) = (parts[0], parts[1], parts[2], parts[3]);
    if akid.is_empty() || date.len() != 8 || !date.bytes().all(|b| b.is_ascii_digit()) || region.is_empty() || service.is_empty() {
        return None;
    }
    let signed_headers: Vec<String> = signed_raw
        .split(';')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    (!signed_headers.is_empty()).then_some(ParsedSigV4Auth {
        akid: akid.into(),
        region: region.into(),
        service: service.into(),
        signed_headers,
    })
}

pub fn extract_presigned_akid(raw_query: &str) -> Option<String> {
    raw_query.split('&').filter(|s| !s.is_empty()).find_map(|part| {
        let (k, v) = part.split_once('=')?;
        k.eq_ignore_ascii_case("X-Amz-Credential")
            .then(|| {
                percent_decode_str(v)
                    .decode_utf8_lossy()
                    .split('/')
                    .next()
                    .unwrap_or("")
                    .to_string()
            })
            .filter(|s| !s.is_empty())
    })
}

pub fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn xml_local_tag_name(inner: &str) -> Option<&str> {
    let trimmed = inner.trim_start();
    if trimmed.is_empty() || trimmed.starts_with('/') || trimmed.starts_with('?') || trimmed.starts_with('!') {
        return None;
    }
    let raw_name = trimmed.split_whitespace().next()?;
    let raw_name = raw_name.trim_end_matches('/');
    if raw_name.is_empty() {
        return None;
    }
    Some(raw_name.rsplit(':').next().unwrap_or(raw_name))
}

fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

pub fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let mut pos = 0;
    while let Some(lt) = xml[pos..].find('<') {
        let abs_lt = pos + lt;
        if xml[abs_lt..].starts_with("<!--") {
            let end = xml[abs_lt + 4..].find("-->")?;
            pos = abs_lt + 4 + end + 3;
            continue;
        }
        let start = abs_lt + 1;
        let Some(gt) = xml[start..].find('>') else { break };
        let inner = &xml[start..start + gt];
        let is_self_closing = inner.trim_end().ends_with('/');
        if !is_self_closing && xml_local_tag_name(inner) == Some(tag) {
            let val_start = start + gt + 1;
            let mut search = val_start;
            while let Some(c_idx) = xml[search..].find("</") {
                let cs = search + c_idx + 2;
                let Some(cgt) = xml[cs..].find('>') else { break };
                let close_name = xml[cs..cs + cgt].trim().split_whitespace().next().unwrap_or("");
                if close_name.rsplit(':').next().unwrap_or(close_name) == tag {
                    return Some(xml_unescape(&xml[val_start..search + c_idx]).trim().to_string());
                }
                search = cs + cgt + 1;
            }
        }
        pos = start + gt + 1;
    }
    None
}

pub fn extract_xml_error_codes(xml: &str) -> Vec<String> {
    let mut codes = Vec::new();
    let mut pos = 0;
    while let Some(lt) = xml[pos..].find('<') {
        let abs_lt = pos + lt;
        if xml[abs_lt..].starts_with("<!--") {
            let Some(end) = xml[abs_lt + 4..].find("-->") else { break };
            pos = abs_lt + 4 + end + 3;
            continue;
        }
        let start = abs_lt + 1;
        let Some(gt) = xml[start..].find('>') else { break };
        let inner = &xml[start..start + gt];
        let is_self_closing = inner.trim_end().ends_with('/');
        if !is_self_closing && xml_local_tag_name(inner) == Some("Code") {
            let val_start = start + gt + 1;
            if let Some(c_idx) = xml[val_start..].find("</") {
                let val = xml_unescape(&xml[val_start..val_start + c_idx]);
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    codes.push(trimmed.to_string());
                }
                pos = val_start + c_idx + 2;
                continue;
            }
        }
        pos = start + gt + 1;
    }
    codes
}

pub fn xml_has_error_element(xml: &str) -> bool {
    let mut pos = 0;
    while let Some(lt) = xml[pos..].find('<') {
        let abs_lt = pos + lt;
        if xml[abs_lt..].starts_with("<!--") {
            let Some(end) = xml[abs_lt + 4..].find("-->") else { break };
            pos = abs_lt + 4 + end + 3;
            continue;
        }
        let start = abs_lt + 1;
        let Some(gt) = xml[start..].find('>') else { break };
        let inner = &xml[start..start + gt];
        if xml_local_tag_name(inner) == Some("Error") {
            return true;
        }
        pos = start + gt + 1;
    }
    false
}

#[derive(Debug, Clone)]
pub struct StsCredentials {
    pub akid: String,
    pub secret: String,
    pub session_token: Option<String>,
    pub expires_mono: Option<Instant>,
}

pub fn parse_assume_role_xml(xml: &str) -> Result<StsCredentials, String> {
    let block = extract_xml_tag(xml, "Credentials")
        .ok_or_else(|| {
            let snippet: String = xml.chars().take(300).collect();
            format!("no credentials in STS response: {snippet}")
        })?;
    let (akid, secret) = (
        extract_xml_tag(&block, "AccessKeyId").unwrap_or_default(),
        extract_xml_tag(&block, "SecretAccessKey").unwrap_or_default(),
    );
    if akid.is_empty() || secret.is_empty() {
        return Err("STS response missing AccessKeyId/SecretAccessKey".into());
    }
    let session_token = extract_xml_tag(&block, "SessionToken").filter(|s| !s.is_empty());
    let exp_raw = extract_xml_tag(&block, "Expiration").unwrap_or_default();
    let ttl = if exp_raw.is_empty() {
        Duration::from_secs(3600)
    } else {
        let parsed = OffsetDateTime::parse(&exp_raw, &Rfc3339)
            .map_err(|e| format!("invalid STS Expiration {exp_raw:?}: {e}"))?;
        Duration::from_secs_f64((parsed - OffsetDateTime::now_utc()).as_seconds_f64().max(0.0))
    };
    Ok(StsCredentials {
        akid,
        secret,
        session_token,
        expires_mono: Some(Instant::now() + ttl),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sigv4_canonical_presign_and_xml() {
        assert_eq!(canonical_uri("/my-bucket/a%20b/../c", "s3"), "/my-bucket/a%20b/../c");
        assert_eq!(canonical_uri("/a/b/../c/", "sts"), "/a/c/");
        assert_eq!(canonical_query("b=2&a=hello%20world"), "a=hello%20world&b=2");
        assert_eq!(aws_encode_path("snapshots/a b/c.zst"), "snapshots/a%20b/c.zst");
        let url = presign_sigv4_s3(
            "https",
            "b.s3.us-west-2.amazonaws.com",
            "/snapshots/s1.tar.zst",
            "PUT",
            "us-west-2",
            "AKIAEXAMPLE",
            "secret",
            Some("tok"),
            &[],
            &[("If-None-Match".into(), "*".into())],
            900,
        );
        assert!(url.contains("X-Amz-SignedHeaders=host%3Bif-none-match"));
        assert!(url.contains("X-Amz-Security-Token=tok"));
        assert!(url.contains("&X-Amz-Signature="));
        let err_xml = "<CompleteMultipartUploadResult><Error><Code>PreconditionFailed</Code></Error></CompleteMultipartUploadResult>";
        assert!(xml_has_error_element(err_xml));
        assert_eq!(extract_xml_error_codes(err_xml), vec!["PreconditionFailed"]);
        assert_eq!(xml_escape("a<b>&\"'"), "a&lt;b&gt;&amp;&quot;&apos;");
        let ns_err = r#"<Error xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Code>InternalError</Code><Message>&amp;lt;boom&amp;gt;</Message></Error>"#;
        assert!(xml_has_error_element(ns_err));
        assert_eq!(extract_xml_error_codes(ns_err), vec!["InternalError"]);
        assert_eq!(extract_xml_tag(ns_err, "Message").as_deref(), Some("&lt;boom&gt;"));
        let multibyte = "é".repeat(400);
        let err = parse_assume_role_xml(&multibyte).unwrap_err();
        assert!(err.contains("no credentials"));
    }
}
