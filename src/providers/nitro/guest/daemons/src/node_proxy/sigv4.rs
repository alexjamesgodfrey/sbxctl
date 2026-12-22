use std::fs;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;
use url::Url;

use crate::common::http::{
    build_tls_client_config, dial_upstream, format_http_head, parse_http_status_and_headers,
    read_http_head_bytes, stream_decoded_body, BodyReadError,
};
use crate::common::{log_line, non_empty_trim};

pub use crate::common::sigv4::{
    extract_presigned_akid, extract_xml_tag, parse_assume_role_xml, parse_sigv4_authorization,
    sign_sigv4, StsCredentials,
};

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
        let role = non_empty_trim(role_arn);
        let reg = non_empty_trim(Some(region)).unwrap_or_else(|| "us-east-1".into());
        let session_name = format!("sbx-{}", if sandbox.is_empty() { "edge" } else { sandbox })
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '_' | '+' | '=' | ',' | '.' | '@' | '-') {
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
                    akid: ak.into(),
                    secret: sk.into(),
                    session_token: non_empty_trim(static_token),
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
            identity_token_file: identity_token_file.into(),
            sts_endpoint: sts_endpoint.map(str::to_string),
            inner: Mutex::new(initial),
        }
    }

    pub async fn get(&self) -> Result<(String, String, Option<String>), String> {
        let mut guard = self.inner.lock().await;
        if let Some(ref role_arn) = self.role_arn {
            let need = guard
                .as_ref()
                .is_none_or(|c| c.expires_mono.is_none_or(|e| std::time::Instant::now() + Duration::from_secs(600) >= e));
            if need {
                *guard = Some(self.assume_role_async(role_arn).await?);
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
        let web_token = fs::read_to_string(&self.identity_token_file)
            .map_err(|e| format!("failed to read identity token {}: {e}", self.identity_token_file))?
            .trim()
            .to_string();
        let sts_url = self
            .sts_endpoint
            .clone()
            .unwrap_or_else(|| format!("https://sts.{}.amazonaws.com/", self.region));
        let parsed = Url::parse(&sts_url).map_err(|e| format!("invalid sts_endpoint {sts_url}: {e}"))?;
        let (scheme, host) = (parsed.scheme(), parsed.host_str().ok_or("STS URL missing host")?.to_string());
        let port = parsed.port_or_known_default().ok_or("STS URL missing port")?;
        if scheme != "http" && scheme != "https" {
            return Err(format!("unsupported STS URL scheme: {scheme}"));
        }
        let mut path = if parsed.path().is_empty() { "/" } else { parsed.path() }.to_string();
        if let Some(q) = parsed.query() {
            path.push('?');
            path.push_str(q);
        }
        let form = form_urlencoded::Serializer::new(String::new())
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
        let req_head = format_http_head(
            &format!("POST {path} HTTP/1.1"),
            &[
                ("Host", host_hdr.as_str()),
                ("Content-Type", "application/x-www-form-urlencoded"),
                ("Content-Length", &form.len().to_string()),
                ("Connection", "close"),
            ],
        );
        let tls_cfg = if scheme == "https" {
            Some(Arc::new(build_tls_client_config(None, false)?))
        } else {
            None
        };
        let mut stream = dial_upstream(
            &host,
            port,
            None,
            tls_cfg.as_ref().map(|c| (c, host.as_str())),
            Duration::from_secs(10),
            "STS",
        )
        .await?;
        let io_to = Duration::from_secs(10);
        tokio::time::timeout(io_to, async {
            stream.write_all(&req_head).await?;
            stream.write_all(form.as_bytes()).await?;
            stream.flush().await
        })
        .await
        .map_err(|_| "STS write timeout".to_string())?
        .map_err(|e| format!("STS write error: {e}"))?;

        let mut buf = Vec::with_capacity(4096);
        let he = read_http_head_bytes(&mut stream, &mut buf, 65536, Some(io_to))
            .await
            .map_err(|e| format!("STS response read error: {e}"))?;
        let head = parse_http_status_and_headers(&buf[..he])
            .map_err(|e| format!("STS invalid HTTP response: {e}"))?;
        buf.drain(..he);
        let mut body = Vec::new();
        stream_decoded_body(
            &mut stream,
            &mut buf,
            head.has_chunked,
            head.content_length,
            Some(1024 * 1024),
            8192,
            Some(io_to),
            true,
            |c, _| {
                body.extend_from_slice(c);
                Ok::<(), BodyReadError>(())
            },
        )
        .await
        .map_err(|e| format!("STS body error: {}", e.into_string()))?;
        if head.status != 200 {
            return Err(format!(
                "STS AssumeRoleWithWebIdentity HTTP {}: {}",
                head.status,
                String::from_utf8_lossy(&body[..body.len().min(400)])
            ));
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
        let xml = r#"<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>ASIAEXAMPLE123</AccessKeyId><SecretAccessKey>secret-example-key</SecretAccessKey><SessionToken>tok-123</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>"#;
        let creds = parse_assume_role_xml(xml).unwrap();
        assert_eq!(
            (creds.akid.as_str(), creds.secret.as_str(), creds.session_token.as_deref()),
            ("ASIAEXAMPLE123", "secret-example-key", Some("tok-123"))
        );
        let p = parse_sigv4_authorization("AWS4-HMAC-SHA256 Credential=AKIASBXPLACEHOLDER00/20260401/us-west-2/s3/aws4_request, SignedHeaders=host;x-amz-date;x-test, Signature=0123456789abcdef").unwrap();
        assert_eq!((p.akid.as_str(), p.region.as_str(), p.service.as_str()), ("AKIASBXPLACEHOLDER00", "us-west-2", "s3"));
        assert_eq!(p.signed_headers, vec!["host", "x-amz-date", "x-test"]);
    }
}
