use crate::node_proxy::config::{hex_lower, log_line, sha256_hex};
use crate::node_proxy::http::{build_tls_client_config, parse_http_status_and_headers, read_http_head_buf};
use percent_encoding::{percent_decode_str, utf8_percent_encode, AsciiSet, CONTROLS};
use ring::hmac;
use std::collections::HashMap;
use std::fs;
use std::net::ToSocketAddrs;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;
use url::Url;

const AWS_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'!')
    .add(b'"')
    .add(b'#')
    .add(b'$')
    .add(b'%')
    .add(b'&')
    .add(b'\'')
    .add(b'(')
    .add(b')')
    .add(b'*')
    .add(b'+')
    .add(b',')
    .add(b'/')
    .add(b':')
    .add(b';')
    .add(b'<')
    .add(b'=')
    .add(b'>')
    .add(b'?')
    .add(b'@')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

const AWS_URI_SAFE_SET: &AsciiSet = &AWS_ENCODE_SET.remove(b'/');

fn hmac_bytes(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::sign(&k, msg).as_ref().to_vec()
}

pub fn aws_percent_encode(s: &str) -> String {
    utf8_percent_encode(s, AWS_ENCODE_SET).to_string()
}

pub fn canonical_query(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let mut pairs: Vec<(String, String)> = Vec::new();
    for part in raw.split('&') {
        if part.is_empty() {
            continue;
        }
        let (k, v) = match part.split_once('=') {
            Some((k, v)) => (k, v),
            None => (part, ""),
        };
        let kd = percent_decode_str(k).decode_utf8_lossy();
        let vd = percent_decode_str(v).decode_utf8_lossy();
        pairs.push((aws_percent_encode(&kd), aws_percent_encode(&vd)));
    }
    pairs.sort();
    pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn posix_normpath(path: &str) -> String {
    if path.is_empty() {
        return ".".to_string();
    }
    let leading_slashes = if path.starts_with("//") && !path.starts_with("///") {
        2
    } else if path.starts_with('/') {
        1
    } else {
        0
    };
    let mut comps: Vec<&str> = Vec::new();
    for comp in path.split('/') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp != ".."
            || (leading_slashes == 0 && comps.is_empty())
            || comps.last() == Some(&"..")
        {
            comps.push(comp);
        } else if !comps.is_empty() {
            comps.pop();
        }
    }
    let joined = comps.join("/");
    if leading_slashes > 0 {
        format!("{}{joined}", "/".repeat(leading_slashes))
    } else if joined.is_empty() {
        ".".to_string()
    } else {
        joined
    }
}

pub fn canonical_uri(raw_path: &str, service: &str) -> String {
    if service == "s3" {
        return if raw_path.is_empty() {
            "/".to_string()
        } else {
            raw_path.to_string()
        };
    }
    let mut path = if raw_path.is_empty() {
        "/".to_string()
    } else {
        posix_normpath(raw_path)
    };
    if raw_path.ends_with('/') && path != "/" {
        path.push('/');
    }
    if path.starts_with("//") {
        path = format!("/{}", path.trim_start_matches('/'));
    }
    utf8_percent_encode(&path, AWS_URI_SAFE_SET).to_string()
}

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
    let amz_date = headers_lower
        .get("x-amz-date")
        .map(String::as_str)
        .unwrap_or("");
    let date = if amz_date.len() >= 8 {
        &amz_date[..8]
    } else {
        amz_date
    };
    let mut canon_headers = String::new();
    for h in signed {
        let v = headers_lower.get(h).map(String::as_str).unwrap_or("");
        let norm: String = v.split_whitespace().collect::<Vec<_>>().join(" ");
        canon_headers.push_str(h);
        canon_headers.push(':');
        canon_headers.push_str(&norm);
        canon_headers.push('\n');
    }
    let signed_joined = signed.join(";");
    let creq = format!(
        "{method}\n{}\n{}\n{canon_headers}\n{signed_joined}\n{payload_hash}",
        canonical_uri(raw_path, service),
        canonical_query(raw_query)
    );
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let creq_hash = sha256_hex(creq.as_bytes());
    let sts = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{creq_hash}");
    let k_date = hmac_bytes(format!("AWS4{secret}").as_bytes(), date.as_bytes());
    let k_region = hmac_bytes(&k_date, region.as_bytes());
    let k_service = hmac_bytes(&k_region, service.as_bytes());
    let k_signing = hmac_bytes(&k_service, b"aws4_request");
    let sig = hex_lower(&hmac_bytes(&k_signing, sts.as_bytes()));
    format!("AWS4-HMAC-SHA256 Credential={akid}/{scope}, SignedHeaders={signed_joined}, Signature={sig}")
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
    // Format: Credential=<akid>/<date>/<region>/<service>/aws4_request, SignedHeaders=<h1;h2>, Signature=<hex>
    let mut cred = None;
    let mut signed = None;
    let mut sig = None;
    for part in rest.split(',') {
        let p = part.trim();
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
    let (Some(cred), Some(signed_raw), Some(sig_raw)) = (cred, signed, sig) else {
        return None;
    };
    if sig_raw.is_empty() || !sig_raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let parts: Vec<&str> = cred.split('/').collect();
    if parts.len() != 5 || parts[4] != "aws4_request" {
        return None;
    }
    let akid = parts[0];
    let date = parts[1];
    let region = parts[2];
    let service = parts[3];
    if akid.is_empty()
        || date.len() != 8
        || !date.bytes().all(|b| b.is_ascii_digit())
        || region.is_empty()
        || service.is_empty()
    {
        return None;
    }
    let signed_headers: Vec<String> = signed_raw
        .split(';')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if signed_headers.is_empty() {
        return None;
    }
    Some(ParsedSigV4Auth {
        akid: akid.to_string(),
        region: region.to_string(),
        service: service.to_string(),
        signed_headers,
    })
}

pub fn extract_presigned_akid(raw_query: &str) -> Option<String> {
    if raw_query.is_empty() {
        return None;
    }
    for part in raw_query.split('&') {
        if let Some((k, v)) = part.split_once('=') {
            if k.eq_ignore_ascii_case("X-Amz-Credential") {
                let decoded = percent_decode_str(v).decode_utf8_lossy();
                let akid = decoded.split('/').next().unwrap_or("");
                if !akid.is_empty() {
                    return Some(akid.to_string());
                }
            }
        }
    }
    None
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open_end = format!("{tag}>");
    let close_pat = format!("</");
    let mut pos = 0;
    while let Some(lt) = xml[pos..].find('<') {
        let start = pos + lt + 1;
        let rest = &xml[start..];
        if let Some(gt) = rest.find('>') {
            let name = &rest[..gt];
            let local = name.rsplit(':').next().unwrap_or(name);
            let local_clean = local.split_whitespace().next().unwrap_or("");
            if local_clean == tag && !name.starts_with('/') {
                let val_start = start + gt + 1;
                // Find matching end tag (with optional namespace prefix)
                let mut search = val_start;
                while let Some(c_idx) = xml[search..].find(&close_pat) {
                    let cs = search + c_idx + 2;
                    if let Some(cgt) = xml[cs..].find('>') {
                        let cname = &xml[cs..cs + cgt];
                        let clocal = cname.rsplit(':').next().unwrap_or(cname).trim();
                        if clocal == tag {
                            return Some(unescape_xml(&xml[val_start..search + c_idx]).trim().to_string());
                        }
                        search = cs + cgt + 1;
                    } else {
                        break;
                    }
                }
            }
            pos = start + gt + 1;
        } else {
            break;
        }
    }
    let _ = open_end;
    None
}

fn unescape_xml(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

#[derive(Debug, Clone)]
pub struct StsCredentials {
    pub akid: String,
    pub secret: String,
    pub session_token: Option<String>,
    pub expires_mono: Option<Instant>,
}

pub fn parse_assume_role_xml(xml: &str) -> Result<StsCredentials, String> {
    let creds_block = extract_xml_tag(xml, "Credentials")
        .ok_or_else(|| format!("no credentials in STS response: {}", &xml[..xml.len().min(300)]))?;
    let akid = extract_xml_tag(&creds_block, "AccessKeyId").unwrap_or_default();
    let secret = extract_xml_tag(&creds_block, "SecretAccessKey").unwrap_or_default();
    if akid.is_empty() || secret.is_empty() {
        return Err("STS response missing AccessKeyId/SecretAccessKey".into());
    }
    let session_token = extract_xml_tag(&creds_block, "SessionToken").filter(|s| !s.is_empty());
    let exp_raw = extract_xml_tag(&creds_block, "Expiration").unwrap_or_default();
    let ttl = if !exp_raw.is_empty() {
        let parsed = time::OffsetDateTime::parse(
            &exp_raw,
            &time::format_description::well_known::Rfc3339,
        )
        .map_err(|e| format!("invalid STS Expiration {exp_raw:?}: {e}"))?;
        let now = time::OffsetDateTime::now_utc();
        let diff = parsed - now;
        Duration::from_secs_f64(diff.as_seconds_f64().max(0.0))
    } else {
        Duration::from_secs(3600)
    };
    Ok(StsCredentials {
        akid,
        secret,
        session_token,
        expires_mono: Some(Instant::now() + ttl),
    })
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
    pub fn new(
        sandbox: &str,
        region: &str,
        role_arn: Option<&str>,
        static_akid: Option<&str>,
        static_secret: Option<&str>,
        static_token: Option<&str>,
        identity_token_file: &str,
        sts_endpoint: Option<&str>,
    ) -> Self {
        let role = role_arn
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let reg = if region.trim().is_empty() {
            "us-east-1".to_string()
        } else {
            region.trim().to_string()
        };
        let raw_name = format!(
            "sbx-{}",
            if sandbox.is_empty() { "edge" } else { sandbox }
        );
        let session_name: String = raw_name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '_' | '+' | '=' | ',' | '.' | '@' | '-')
                {
                    c
                } else {
                    '-'
                }
            })
            .take(64)
            .collect();

        let initial = if role.is_none() {
            match (static_akid, static_secret) {
                (Some(ak), Some(sk)) if !ak.is_empty() && !sk.is_empty() => Some(StsCredentials {
                    akid: ak.to_string(),
                    secret: sk.to_string(),
                    session_token: static_token
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string),
                    expires_mono: None,
                }),
                _ => None,
            }
        } else {
            None
        };

        Self {
            role_arn: role,
            region: reg,
            session_name,
            identity_token_file: identity_token_file.to_string(),
            sts_endpoint: sts_endpoint.map(str::to_string),
            inner: Mutex::new(initial),
        }
    }

    pub async fn get(&self) -> Result<(String, String, Option<String>), String> {
        let mut guard = self.inner.lock().await;
        if let Some(ref role_arn) = self.role_arn {
            let needs_refresh = match &*guard {
                None => true,
                Some(c) => match c.expires_mono {
                    None => true,
                    Some(exp) => Instant::now() + Duration::from_secs(600) >= exp,
                },
            };
            if needs_refresh {
                let creds = self.assume_role_async(role_arn).await?;
                *guard = Some(creds);
            }
        }
        let Some(ref cur) = *guard else {
            return Err("no AWS credentials configured for this sandbox".into());
        };
        if cur.akid.is_empty() || cur.secret.is_empty() {
            return Err("no AWS credentials configured for this sandbox".into());
        }
        Ok((cur.akid.clone(), cur.secret.clone(), cur.session_token.clone()))
    }

    async fn assume_role_async(&self, role_arn: &str) -> Result<StsCredentials, String> {
        let token_file = self.identity_token_file.clone();
        let web_token = fs::read_to_string(&token_file)
            .map_err(|e| format!("failed to read identity token {token_file}: {e}"))?
            .trim()
            .to_string();
        let sts_url = self
            .sts_endpoint
            .clone()
            .unwrap_or_else(|| format!("https://sts.{}.amazonaws.com/", self.region));
        let parsed = Url::parse(&sts_url).map_err(|e| format!("invalid sts_endpoint {sts_url}: {e}"))?;
        let scheme = parsed.scheme();
        let host = parsed
            .host_str()
            .ok_or_else(|| "STS URL missing host".to_string())?
            .to_string();
        let port = parsed
            .port_or_known_default()
            .ok_or_else(|| "STS URL missing port".to_string())?;
        let mut path = parsed.path().to_string();
        if path.is_empty() {
            path = "/".to_string();
        }
        if let Some(q) = parsed.query() {
            path.push('?');
            path.push_str(q);
        }

        let form: String = form_urlencoded::Serializer::new(String::new())
            .append_pair("Action", "AssumeRoleWithWebIdentity")
            .append_pair("Version", "2011-06-15")
            .append_pair("RoleArn", role_arn)
            .append_pair("RoleSessionName", &self.session_name)
            .append_pair("WebIdentityToken", &web_token)
            .append_pair("DurationSeconds", "3600")
            .finish();

        let host_hdr = if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
            host.clone()
        } else {
            format!("{host}:{port}")
        };
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {host_hdr}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form}",
            form.len()
        );

        let resolve_target = format!("{host}:{port}");
        let addr = tokio::task::spawn_blocking(move || {
            resolve_target
                .to_socket_addrs()
                .map_err(|e| format!("STS DNS resolution failed: {e}"))?
                .next()
                .ok_or_else(|| "STS DNS returned no addresses".to_string())
        })
        .await
        .map_err(|e| format!("STS resolve join failed: {e}"))??;

        let tcp = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(addr))
            .await
            .map_err(|_| "STS connect timeout".to_string())?
            .map_err(|e| format!("STS connect error: {e}"))?;
        let _ = tcp.set_nodelay(true);

        let body_bytes = if scheme == "http" {
            exchange_sts_http(tcp, &req).await?
        } else if scheme == "https" {
            let tls_cfg = build_tls_client_config(None, false)?;
            let connector = TlsConnector::from(Arc::new(tls_cfg));
            let sni = rustls::pki_types::ServerName::try_from(host.clone())
                .map_err(|e| format!("invalid STS host {host}: {e}"))?;
            let tls = tokio::time::timeout(Duration::from_secs(10), connector.connect(sni, tcp))
                .await
                .map_err(|_| "STS TLS handshake timeout".to_string())?
                .map_err(|e| format!("STS TLS error: {e}"))?;
            exchange_sts_http(tls, &req).await?
        } else {
            return Err(format!("unsupported STS URL scheme: {scheme}"));
        };

        let body_str = String::from_utf8_lossy(&body_bytes);
        let creds = parse_assume_role_xml(&body_str)?;
        log_line(&format!("assumed {role_arn} as {}", self.session_name));
        Ok(creds)
    }
}

async fn exchange_sts_http<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    req: &str,
) -> Result<Vec<u8>, String> {
    tokio::time::timeout(Duration::from_secs(10), stream.write_all(req.as_bytes()))
        .await
        .map_err(|_| "STS write timeout".to_string())?
        .map_err(|e| format!("STS write error: {e}"))?;
    tokio::time::timeout(Duration::from_secs(10), stream.flush())
        .await
        .map_err(|_| "STS flush timeout".to_string())?
        .map_err(|e| format!("STS flush error: {e}"))?;

    let mut buf = Vec::with_capacity(4096);
    let head_end = read_http_head_buf(&mut stream, &mut buf, Duration::from_secs(10))
        .await
        .map_err(|e| format!("STS response read error: {e}"))?;
    let head = parse_http_status_and_headers(&buf[..head_end])
        .map_err(|e| format!("STS invalid HTTP response: {e}"))?;

    let mut body = buf[head_end..].to_vec();
    let cl = head
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("Content-Length"))
        .and_then(|(_, v)| v.trim().parse::<usize>().ok());

    let mut tmp = [0u8; 8192];
    if let Some(expected_len) = cl {
        while body.len() < expected_len {
            let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut tmp))
                .await
                .map_err(|_| "STS body timeout".to_string())?
                .map_err(|e| format!("STS body read error: {e}"))?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(expected_len);
    } else {
        loop {
            let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut tmp))
                .await
                .map_err(|_| "STS body timeout".to_string())?
                .map_err(|e| format!("STS body read error: {e}"))?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
            if body.len() > 1024 * 1024 {
                return Err("STS response too large".into());
            }
        }
    }

    if head.status != 200 {
        let preview = String::from_utf8_lossy(&body[..body.len().min(400)]);
        return Err(format!("STS AssumeRoleWithWebIdentity HTTP {}: {preview}", head.status));
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sigv4_canonical_uri_and_query() {
        assert_eq!(canonical_uri("/my-bucket/a%20b/../c", "s3"), "/my-bucket/a%20b/../c");
        assert_eq!(canonical_uri("/a/b/../c/", "sts"), "/a/c/");
        assert_eq!(canonical_query("b=2&a=hello%20world"), "a=hello%20world&b=2");
    }

    #[test]
    fn test_parse_assume_role_xml() {
        let xml = r#"<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
            <AssumeRoleWithWebIdentityResult>
                <Credentials>
                    <AccessKeyId>ASIAEXAMPLE123</AccessKeyId>
                    <SecretAccessKey>secret-example-key</SecretAccessKey>
                    <SessionToken>tok-123</SessionToken>
                    <Expiration>2099-01-01T00:00:00Z</Expiration>
                </Credentials>
            </AssumeRoleWithWebIdentityResult>
        </AssumeRoleWithWebIdentityResponse>"#;
        let creds = parse_assume_role_xml(xml).expect("parse sts xml");
        assert_eq!(creds.akid, "ASIAEXAMPLE123");
        assert_eq!(creds.secret, "secret-example-key");
        assert_eq!(creds.session_token.as_deref(), Some("tok-123"));
    }

    #[test]
    fn test_parse_sigv4_header() {
        let h = "AWS4-HMAC-SHA256 Credential=AKIASBXPLACEHOLDER00/20260401/us-west-2/s3/aws4_request, SignedHeaders=host;x-amz-date;x-test, Signature=0123456789abcdef";
        let p = parse_sigv4_authorization(h).expect("parse auth");
        assert_eq!(p.akid, "AKIASBXPLACEHOLDER00");
        assert_eq!(p.region, "us-west-2");
        assert_eq!(p.service, "s3");
        assert_eq!(p.signed_headers, vec!["host", "x-amz-date", "x-test"]);
    }
}
