use std::collections::HashMap;
use std::fs;
use std::sync::Arc;
use std::time::{Duration, Instant};

use percent_encoding::{percent_decode_str, utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;
use url::Url;

use crate::common::http::{
    build_tls_client_config, dial_upstream, format_http_head, parse_http_status_and_headers,
    read_http_head_bytes, stream_decoded_body, BodyReadError,
};
use crate::common::{hex_lower, hmac_sha256_bytes, log_line, non_empty_trim, sha256_hex};

const AWS_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'_').remove(b'.').remove(b'~');
const AWS_URI_SAFE_SET: &AsciiSet = &AWS_ENCODE_SET.remove(b'/');

pub fn aws_percent_encode(s: &str) -> String { utf8_percent_encode(s, AWS_ENCODE_SET).to_string() }

pub fn canonical_query(raw: &str) -> String {
    if raw.is_empty() { return String::new(); }
    let mut pairs: Vec<(String, String)> = raw.split('&').filter(|p| !p.is_empty()).map(|part| {
        let (k, v) = part.split_once('=').unwrap_or((part, ""));
        (aws_percent_encode(&percent_decode_str(k).decode_utf8_lossy()), aws_percent_encode(&percent_decode_str(v).decode_utf8_lossy()))
    }).collect();
    pairs.sort();
    pairs.into_iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("&")
}

fn posix_normpath(path: &str) -> String {
    if path.is_empty() { return ".".into(); }
    let leading = if path.starts_with("//") && !path.starts_with("///") { 2 } else if path.starts_with('/') { 1 } else { 0 };
    let mut comps = Vec::new();
    for comp in path.split('/') {
        if comp.is_empty() || comp == "." { continue; }
        if comp != ".." || (leading == 0 && comps.is_empty()) || comps.last() == Some(&"..") { comps.push(comp); }
        else if !comps.is_empty() { comps.pop(); }
    }
    let joined = comps.join("/");
    if leading > 0 { format!("{}{joined}", "/".repeat(leading)) } else if joined.is_empty() { ".".into() } else { joined }
}

pub fn canonical_uri(raw_path: &str, service: &str) -> String {
    if service == "s3" { return if raw_path.is_empty() { "/" } else { raw_path }.into(); }
    let mut path = if raw_path.is_empty() { "/".into() } else { posix_normpath(raw_path) };
    if raw_path.ends_with('/') && path != "/" { path.push('/'); }
    if path.starts_with("//") { path = format!("/{}", path.trim_start_matches('/')); }
    utf8_percent_encode(&path, AWS_URI_SAFE_SET).to_string()
}

#[allow(clippy::too_many_arguments)]
pub fn sign_sigv4(
    method: &str, raw_path: &str, raw_query: &str, headers_lower: &HashMap<String, String>,
    signed: &[String], payload_hash: &str, service: &str, region: &str, akid: &str, secret: &str,
) -> String {
    let amz_date = headers_lower.get("x-amz-date").map_or("", String::as_str);
    let date = &amz_date[..amz_date.len().min(8)];
    let mut canon_headers = String::new();
    for h in signed {
        let norm: String = headers_lower.get(h).map_or("", String::as_str).split_whitespace().collect::<Vec<_>>().join(" ");
        canon_headers.push_str(&format!("{h}:{norm}\n"));
    }
    let signed_joined = signed.join(";");
    let creq = format!("{method}\n{}\n{}\n{canon_headers}\n{signed_joined}\n{payload_hash}", canonical_uri(raw_path, service), canonical_query(raw_query));
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let sts = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}", sha256_hex(creq.as_bytes()));
    let k_signing = hmac_sha256_bytes(&hmac_sha256_bytes(&hmac_sha256_bytes(&hmac_sha256_bytes(format!("AWS4{secret}").as_bytes(), date.as_bytes()), region.as_bytes()), service.as_bytes()), b"aws4_request");
    let sig = hex_lower(&hmac_sha256_bytes(&k_signing, sts.as_bytes()));
    format!("AWS4-HMAC-SHA256 Credential={akid}/{scope}, SignedHeaders={signed_joined}, Signature={sig}")
}

#[derive(Debug, Clone)]
pub struct ParsedSigV4Auth { pub akid: String, pub region: String, pub service: String, pub signed_headers: Vec<String> }

pub fn parse_sigv4_authorization(auth: &str) -> Option<ParsedSigV4Auth> {
    let rest = auth.strip_prefix("AWS4-HMAC-SHA256 ")?.trim();
    let (mut cred, mut signed, mut sig) = (None, None, None);
    for p in rest.split(',').map(str::trim) {
        if let Some(v) = p.strip_prefix("Credential=") { cred = Some(v); }
        else if let Some(v) = p.strip_prefix("SignedHeaders=") { signed = Some(v); }
        else if let Some(v) = p.strip_prefix("Signature=") { sig = Some(v); }
        else { return None; }
    }
    let (cred, signed_raw, sig_raw) = (cred?, signed?, sig?);
    if sig_raw.is_empty() || !sig_raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) { return None; }
    let parts: Vec<&str> = cred.split('/').collect();
    if parts.len() != 5 || parts[4] != "aws4_request" { return None; }
    let (akid, date, region, service) = (parts[0], parts[1], parts[2], parts[3]);
    if akid.is_empty() || date.len() != 8 || !date.bytes().all(|b| b.is_ascii_digit()) || region.is_empty() || service.is_empty() { return None; }
    let signed_headers: Vec<String> = signed_raw.split(';').map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()).collect();
    (!signed_headers.is_empty()).then_some(ParsedSigV4Auth { akid: akid.into(), region: region.into(), service: service.into(), signed_headers })
}

pub fn extract_presigned_akid(raw_query: &str) -> Option<String> {
    raw_query.split('&').filter(|s| !s.is_empty()).find_map(|part| {
        let (k, v) = part.split_once('=')?;
        k.eq_ignore_ascii_case("X-Amz-Credential").then(|| percent_decode_str(v).decode_utf8_lossy().split('/').next().unwrap_or("").to_string()).filter(|s| !s.is_empty())
    })
}

pub(crate) fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let mut pos = 0;
    while let Some(lt) = xml[pos..].find('<') {
        let start = pos + lt + 1;
        let Some(gt) = xml[start..].find('>') else { break };
        let name = &xml[start..start + gt];
        let local = name.rsplit(':').next().unwrap_or(name).split_whitespace().next().unwrap_or("");
        if local == tag && !name.starts_with('/') {
            let val_start = start + gt + 1;
            let mut search = val_start;
            while let Some(c_idx) = xml[search..].find("</") {
                let cs = search + c_idx + 2;
                let Some(cgt) = xml[cs..].find('>') else { break };
                if xml[cs..cs + cgt].rsplit(':').next().unwrap_or("").trim() == tag {
                    return Some(xml[val_start..search + c_idx]
                        .replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'")
                        .trim().to_string());
                }
                search = cs + cgt + 1;
            }
        }
        pos = start + gt + 1;
    }
    None
}

#[derive(Debug, Clone)]
pub struct StsCredentials { pub akid: String, pub secret: String, pub session_token: Option<String>, pub expires_mono: Option<Instant> }

pub fn parse_assume_role_xml(xml: &str) -> Result<StsCredentials, String> {
    let block = extract_xml_tag(xml, "Credentials").ok_or_else(|| format!("no credentials in STS response: {}", &xml[..xml.len().min(300)]))?;
    let (akid, secret) = (extract_xml_tag(&block, "AccessKeyId").unwrap_or_default(), extract_xml_tag(&block, "SecretAccessKey").unwrap_or_default());
    if akid.is_empty() || secret.is_empty() { return Err("STS response missing AccessKeyId/SecretAccessKey".into()); }
    let session_token = extract_xml_tag(&block, "SessionToken").filter(|s| !s.is_empty());
    let exp_raw = extract_xml_tag(&block, "Expiration").unwrap_or_default();
    let ttl = if exp_raw.is_empty() { Duration::from_secs(3600) } else {
        let parsed = OffsetDateTime::parse(&exp_raw, &Rfc3339).map_err(|e| format!("invalid STS Expiration {exp_raw:?}: {e}"))?;
        Duration::from_secs_f64((parsed - OffsetDateTime::now_utc()).as_seconds_f64().max(0.0))
    };
    Ok(StsCredentials { akid, secret, session_token, expires_mono: Some(Instant::now() + ttl) })
}

pub struct SandboxAwsCredentials {
    pub role_arn: Option<String>,
    pub region: String,
    pub session_name: String,
    pub identity_token_file: String,
    pub sts_endpoint: Option<String>,
    inner: Mutex<Option<StsCredentials>>,
}

impl SandboxAwsCredentials {
    #[allow(clippy::too_many_arguments)]
    pub fn new(sandbox: &str, region: &str, role_arn: Option<&str>, static_akid: Option<&str>, static_secret: Option<&str>, static_token: Option<&str>, identity_token_file: &str, sts_endpoint: Option<&str>) -> Self {
        let role = non_empty_trim(role_arn);
        let reg = non_empty_trim(Some(region)).unwrap_or_else(|| "us-east-1".into());
        let session_name = format!("sbx-{}", if sandbox.is_empty() { "edge" } else { sandbox }).chars()
            .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '_' | '+' | '=' | ',' | '.' | '@' | '-') { c } else { '-' }).take(64).collect();
        let initial = if role.is_none() {
            match (static_akid, static_secret) {
                (Some(ak), Some(sk)) if !ak.is_empty() && !sk.is_empty() => Some(StsCredentials {
                    akid: ak.into(), secret: sk.into(), session_token: non_empty_trim(static_token), expires_mono: None,
                }),
                _ => None,
            }
        } else { None };
        Self { role_arn: role, region: reg, session_name, identity_token_file: identity_token_file.into(), sts_endpoint: sts_endpoint.map(str::to_string), inner: Mutex::new(initial) }
    }

    pub async fn get(&self) -> Result<(String, String, Option<String>), String> {
        let mut guard = self.inner.lock().await;
        if let Some(ref role_arn) = self.role_arn {
            let need = guard.as_ref().is_none_or(|c| c.expires_mono.is_none_or(|e| Instant::now() + Duration::from_secs(600) >= e));
            if need { *guard = Some(self.assume_role_async(role_arn).await?); }
        }
        let Some(ref cur) = *guard else { return Err("no AWS credentials configured for this sandbox".into()) };
        if cur.akid.is_empty() || cur.secret.is_empty() { return Err("no AWS credentials configured for this sandbox".into()); }
        Ok((cur.akid.clone(), cur.secret.clone(), cur.session_token.clone()))
    }

    async fn assume_role_async(&self, role_arn: &str) -> Result<StsCredentials, String> {
        let web_token = fs::read_to_string(&self.identity_token_file).map_err(|e| format!("failed to read identity token {}: {e}", self.identity_token_file))?.trim().to_string();
        let sts_url = self.sts_endpoint.clone().unwrap_or_else(|| format!("https://sts.{}.amazonaws.com/", self.region));
        let parsed = Url::parse(&sts_url).map_err(|e| format!("invalid sts_endpoint {sts_url}: {e}"))?;
        let (scheme, host) = (parsed.scheme(), parsed.host_str().ok_or("STS URL missing host")?.to_string());
        let port = parsed.port_or_known_default().ok_or("STS URL missing port")?;
        if scheme != "http" && scheme != "https" { return Err(format!("unsupported STS URL scheme: {scheme}")); }
        let mut path = if parsed.path().is_empty() { "/" } else { parsed.path() }.to_string();
        if let Some(q) = parsed.query() { path.push('?'); path.push_str(q); }
        let form = form_urlencoded::Serializer::new(String::new())
            .append_pair("Action", "AssumeRoleWithWebIdentity").append_pair("Version", "2011-06-15")
            .append_pair("RoleArn", role_arn).append_pair("RoleSessionName", &self.session_name)
            .append_pair("WebIdentityToken", &web_token).append_pair("DurationSeconds", "3600").finish();
        let host_hdr = if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) { host.clone() } else { format!("{host}:{port}") };
        let req_head = format_http_head(
            &format!("POST {path} HTTP/1.1"),
            &[("Host", host_hdr.as_str()), ("Content-Type", "application/x-www-form-urlencoded"), ("Content-Length", &form.len().to_string()), ("Connection", "close")],
        );
        let tls_cfg = if scheme == "https" { Some(Arc::new(build_tls_client_config(None, false)?)) } else { None };
        let mut stream = dial_upstream(&host, port, None, tls_cfg.as_ref().map(|c| (c, host.as_str())), Duration::from_secs(10), "STS").await?;
        let io_to = Duration::from_secs(10);
        tokio::time::timeout(io_to, async { stream.write_all(&req_head).await?; stream.write_all(form.as_bytes()).await?; stream.flush().await })
            .await.map_err(|_| "STS write timeout".to_string())?.map_err(|e| format!("STS write error: {e}"))?;

        let mut buf = Vec::with_capacity(4096);
        let he = read_http_head_bytes(&mut stream, &mut buf, 65536, Some(io_to)).await.map_err(|e| format!("STS response read error: {e}"))?;
        let head = parse_http_status_and_headers(&buf[..he]).map_err(|e| format!("STS invalid HTTP response: {e}"))?;
        buf.drain(..he);
        let mut body = Vec::new();
        stream_decoded_body(&mut stream, &mut buf, head.has_chunked, head.content_length, Some(1024 * 1024), 8192, Some(io_to), true, |c, _| {
            body.extend_from_slice(c); Ok::<(), BodyReadError>(())
        }).await.map_err(|e| format!("STS body error: {}", e.into_string()))?;
        if head.status != 200 {
            return Err(format!("STS AssumeRoleWithWebIdentity HTTP {}: {}", head.status, String::from_utf8_lossy(&body[..body.len().min(400)])));
        }
        let creds = parse_assume_role_xml(&String::from_utf8_lossy(&body))?;
        log_line("node-proxy", &format!("assumed {role_arn} as {}", self.session_name));
        Ok(creds)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sigv4_canonical_and_sts_xml() {
        assert_eq!(canonical_uri("/my-bucket/a%20b/../c", "s3"), "/my-bucket/a%20b/../c");
        assert_eq!(canonical_uri("/a/b/../c/", "sts"), "/a/c/");
        assert_eq!(canonical_query("b=2&a=hello%20world"), "a=hello%20world&b=2");
        let xml = r#"<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>ASIAEXAMPLE123</AccessKeyId><SecretAccessKey>secret-example-key</SecretAccessKey><SessionToken>tok-123</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>"#;
        let creds = parse_assume_role_xml(xml).unwrap();
        assert_eq!((creds.akid.as_str(), creds.secret.as_str(), creds.session_token.as_deref()), ("ASIAEXAMPLE123", "secret-example-key", Some("tok-123")));
        let p = parse_sigv4_authorization("AWS4-HMAC-SHA256 Credential=AKIASBXPLACEHOLDER00/20260401/us-west-2/s3/aws4_request, SignedHeaders=host;x-amz-date;x-test, Signature=0123456789abcdef").unwrap();
        assert_eq!((p.akid.as_str(), p.region.as_str(), p.service.as_str()), ("AKIASBXPLACEHOLDER00", "us-west-2", "s3"));
        assert_eq!(p.signed_headers, vec!["host", "x-amz-date", "x-test"]);
    }
}
