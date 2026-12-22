use std::env;
use std::fs;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::ClientConfig;
use serde_json::Value;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use tokio::io::AsyncWriteExt;
use url::Url;

use crate::common::http::{
    build_tls_client_config, dial_upstream, format_http_head, parse_http_status_and_headers,
    read_http_head_bytes, stream_decoded_body, BodyReadError,
};
use crate::common::sigv4::extract_xml_tag;
use crate::common::now_unix_secs;

const POD_IDENTITY_HTTP_HOSTS: &[&str] = &["169.254.170.23", "169.254.170.2", "fd00:ec2::23"];

pub fn build_aws_tls_config() -> Result<Arc<ClientConfig>, String> {
    let ca = env::var("AWS_CA_BUNDLE").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    Ok(Arc::new(build_tls_client_config(ca.as_deref(), false)?))
}

#[derive(Debug, Clone)]
pub struct AwsCreds {
    pub akid: String,
    pub secret: String,
    pub session_token: Option<String>,
    pub expires_at: Option<f64>,
}

fn parse_iso_epoch(raw: Option<&str>) -> Option<f64> {
    let s = raw?.trim();
    if s.is_empty() {
        return None;
    }
    let has_tz = s.ends_with('Z')
        || s.ends_with('z')
        || s.contains('+')
        || (s.is_char_boundary(19) && s.get(19..).is_some_and(|t| t.contains('-')));
    let normalized = if has_tz {
        if s.ends_with('z') {
            format!("{}Z", &s[..s.len() - 1])
        } else {
            s.to_string()
        }
    } else {
        format!("{s}Z")
    };
    OffsetDateTime::parse(&normalized, &Rfc3339)
        .ok()
        .map(|dt| dt.unix_timestamp() as f64 + (dt.nanosecond() as f64) / 1e9)
}

pub fn validate_pod_identity_uri(uri: &str) -> Result<Url, String> {
    let parsed = Url::parse(uri).map_err(|e| format!("invalid Pod Identity URI: {e}"))?;
    let host = parsed
        .host_str()
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .ok_or_else(|| "Pod Identity URI missing host".to_string())?;
    let clean_host = host.trim_matches(|c| c == '[' || c == ']');
    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" => {
            if clean_host == "localhost" || POD_IDENTITY_HTTP_HOSTS.contains(&clean_host) {
                return Ok(parsed);
            }
            let ip: IpAddr = clean_host
                .parse()
                .map_err(|_| format!("Pod Identity http URI must target loopback or link-local endpoint, got {clean_host}"))?;
            if ip.is_loopback() || POD_IDENTITY_HTTP_HOSTS.contains(&ip.to_string().as_str()) {
                Ok(parsed)
            } else {
                Err(format!("Pod Identity http URI host not permitted: {clean_host}"))
            }
        }
        other => Err(format!("Pod Identity URI scheme not allowed: {other}")),
    }
}

struct CachedCreds {
    creds: Option<AwsCreds>,
    last_fetch: Option<Instant>,
    generation: u64,
}

type FetchFn = dyn Fn(&str) -> Result<AwsCreds, String> + Send + Sync;

pub struct CredentialProvider {
    region: String,
    state: Mutex<CachedCreds>,
    fetch_lock: tokio::sync::Mutex<()>,
    custom_fetch: Option<Arc<FetchFn>>,
}

impl CredentialProvider {
    pub fn new(region: String) -> Self {
        Self {
            region,
            state: Mutex::new(CachedCreds {
                creds: None,
                last_fetch: None,
                generation: 0,
            }),
            fetch_lock: tokio::sync::Mutex::new(()),
            custom_fetch: None,
        }
    }

    #[cfg(test)]
    pub fn with_fetcher<F>(region: &str, f: F) -> Self
    where
        F: Fn(&str) -> Result<AwsCreds, String> + Send + Sync + 'static,
    {
        Self {
            region: region.to_string(),
            state: Mutex::new(CachedCreds {
                creds: None,
                last_fetch: None,
                generation: 0,
            }),
            fetch_lock: tokio::sync::Mutex::new(()),
            custom_fetch: Some(Arc::new(f)),
        }
    }

    #[cfg(test)]
    pub fn rewind_last_fetch(&self, secs: u64) {
        let mut st = self.state.lock().unwrap();
        st.last_fetch = Instant::now().checked_sub(Duration::from_secs(secs));
    }

    pub fn has_source(&self) -> bool {
        if self.custom_fetch.is_some() {
            return true;
        }
        let non_empty = |k: &str| env::var(k).ok().is_some_and(|v| !v.trim().is_empty());
        if non_empty("AWS_CONTAINER_CREDENTIALS_FULL_URI") {
            return true;
        }
        if non_empty("AWS_WEB_IDENTITY_TOKEN_FILE") && non_empty("AWS_ROLE_ARN") {
            return true;
        }
        non_empty("AWS_ACCESS_KEY_ID") && non_empty("AWS_SECRET_ACCESS_KEY")
    }

    pub async fn warm(&self, attempts: usize) -> (bool, u64, String) {
        let t0 = Instant::now();
        let mut last_err = String::new();
        for i in 0..attempts {
            match self.get(i > 0, 300.0, 60.0).await {
                Ok(_) => return (true, t0.elapsed().as_millis() as u64, String::new()),
                Err(e) => {
                    last_err = e;
                    if i + 1 < attempts {
                        tokio::time::sleep(Duration::from_secs_f64(0.2 * (1u64 << i) as f64)).await;
                    }
                }
            }
        }
        (false, t0.elapsed().as_millis() as u64, last_err)
    }

    pub async fn get_versioned(
        &self,
        force_refresh: bool,
        refresh_if_generation: Option<u64>,
        min_ttl: f64,
        force_cooldown: f64,
    ) -> Result<(AwsCreds, u64), String> {
        // Fast path under short mutex.
        {
            let st = self.state.lock().unwrap();
            let now = now_unix_secs();
            let need_refresh = force_refresh && refresh_if_generation.is_none_or(|g| g == st.generation);
            if let Some(ref c) = st.creds {
                let fresh = c.expires_at.is_none_or(|exp| exp - now > min_ttl);
                if fresh
                    && (!need_refresh
                        || (force_cooldown > 0.0
                            && st.last_fetch.is_some_and(|t| t.elapsed().as_secs_f64() < force_cooldown)))
                {
                    return Ok((c.clone(), st.generation));
                }
            }
        }
        let _guard = self.fetch_lock.lock().await;
        // Re-check after acquiring fetch_lock.
        {
            let st = self.state.lock().unwrap();
            let now = now_unix_secs();
            let need_refresh = force_refresh && refresh_if_generation.is_none_or(|g| g == st.generation);
            if let Some(ref c) = st.creds {
                let fresh = c.expires_at.is_none_or(|exp| exp - now > min_ttl);
                if fresh
                    && (!need_refresh
                        || (force_cooldown > 0.0
                            && st.last_fetch.is_some_and(|t| t.elapsed().as_secs_f64() < force_cooldown)))
                {
                    return Ok((c.clone(), st.generation));
                }
            }
        }
        let creds = if let Some(ref f) = self.custom_fetch {
            f(&self.region)?
        } else {
            self.fetch_real().await?
        };
        let mut st = self.state.lock().unwrap();
        st.creds = Some(creds.clone());
        st.last_fetch = Some(Instant::now());
        st.generation += 1;
        Ok((creds, st.generation))
    }

    pub async fn get(&self, force_refresh: bool, min_ttl: f64, force_cooldown: f64) -> Result<AwsCreds, String> {
        Ok(self.get_versioned(force_refresh, None, min_ttl, force_cooldown).await?.0)
    }

    async fn fetch_real(&self) -> Result<AwsCreds, String> {
        if let Some(uri) = env::var("AWS_CONTAINER_CREDENTIALS_FULL_URI").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
            return self.fetch_pod_identity(&uri).await;
        }
        let web_token_file = env::var("AWS_WEB_IDENTITY_TOKEN_FILE").ok().map(|s| s.trim().to_string()).unwrap_or_default();
        let role_arn = env::var("AWS_ROLE_ARN").ok().map(|s| s.trim().to_string()).unwrap_or_default();
        if !web_token_file.is_empty() && !role_arn.is_empty() {
            return self.fetch_irsa(&web_token_file, &role_arn).await;
        }
        let ak = env::var("AWS_ACCESS_KEY_ID").ok().map(|s| s.trim().to_string()).unwrap_or_default();
        let sk = env::var("AWS_SECRET_ACCESS_KEY").ok().map(|s| s.trim().to_string()).unwrap_or_default();
        if !ak.is_empty() && !sk.is_empty() {
            let tok = env::var("AWS_SESSION_TOKEN").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            return Ok(AwsCreds { akid: ak, secret: sk, session_token: tok, expires_at: None });
        }
        Err("no AWS credentials found (Pod Identity, IRSA, or env)".into())
    }

    async fn http_fetch(
        &self,
        url: &Url,
        method: &str,
        body: Option<&[u8]>,
        extra_headers: &[(&str, &str)],
        label: &str,
    ) -> Result<Vec<u8>, String> {
        let scheme = url.scheme();
        let host = url.host_str().ok_or_else(|| format!("{label} URL missing host"))?;
        let clean_host = host.trim_matches(|c| c == '[' || c == ']');
        let port = url.port_or_known_default().ok_or_else(|| format!("{label} URL missing port"))?;
        let path = match url.query() {
            Some(q) if !q.is_empty() => format!("{}?{q}", if url.path().is_empty() { "/" } else { url.path() }),
            _ => if url.path().is_empty() { "/".to_string() } else { url.path().to_string() },
        };
        let tls_cfg = if scheme == "https" { Some(build_aws_tls_config()?) } else { None };
        let mut conn = dial_upstream(
            clean_host,
            port,
            None,
            tls_cfg.as_ref().map(|c| (c, clean_host)),
            Duration::from_secs(5),
            label,
        )
        .await?;
        let host_hdr = if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
            host.to_string()
        } else {
            format!("{host}:{port}")
        };
        let cl_s = body.map(|b| b.len().to_string());
        let mut hdrs = vec![("Host", host_hdr.as_str()), ("Connection", "close")];
        if let Some(ref cl) = cl_s {
            hdrs.push(("Content-Length", cl.as_str()));
        }
        hdrs.extend_from_slice(extra_headers);
        let head = format_http_head(&format!("{method} {path} HTTP/1.1"), &hdrs);
        tokio::time::timeout(Duration::from_secs(5), async {
            conn.write_all(&head).await?;
            if let Some(b) = body {
                conn.write_all(b).await?;
            }
            conn.flush().await
        })
        .await
        .map_err(|_| format!("{label} write timeout"))?
        .map_err(|e| format!("{label} write error: {e}"))?;

        let mut buf = Vec::with_capacity(4096);
        let he = read_http_head_bytes(&mut conn, &mut buf, 65_536, Some(Duration::from_secs(5))).await?;
        if he == 0 {
            return Err(format!("{label} closed before response"));
        }
        let parsed = parse_http_status_and_headers(&buf[..he])?;
        buf.drain(..he);
        let mut out = Vec::new();
        stream_decoded_body(
            &mut conn,
            &mut buf,
            parsed.has_chunked,
            parsed.content_length,
            Some(1024 * 1024),
            8192,
            Some(Duration::from_secs(5)),
            true,
            |c, _| {
                out.extend_from_slice(c);
                Ok::<(), BodyReadError>(())
            },
        )
        .await
        .map_err(|e| format!("{label} body error: {}", e.into_string()))?;
        if parsed.status != 200 {
            return Err(format!(
                "{label} returned HTTP {}: {}",
                parsed.status,
                String::from_utf8_lossy(&out[..out.len().min(200)])
            ));
        }
        Ok(out)
    }

    async fn fetch_pod_identity(&self, uri: &str) -> Result<AwsCreds, String> {
        let parsed = validate_pod_identity_uri(uri)?;
        let auth_token = if let Some(tf) = env::var("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
            fs::read_to_string(&tf).map_err(|e| format!("read auth token file {tf}: {e}"))?.trim().to_string()
        } else {
            env::var("AWS_CONTAINER_AUTHORIZATION_TOKEN").ok().map(|s| s.trim().to_string()).unwrap_or_default()
        };
        let hdrs: Vec<(&str, &str)> = if auth_token.is_empty() {
            vec![]
        } else {
            vec![("Authorization", auth_token.as_str())]
        };
        let raw = self.http_fetch(&parsed, "GET", None, &hdrs, "Pod Identity").await?;
        let data: Value = serde_json::from_slice(&raw).map_err(|e| format!("Pod Identity JSON: {e}"))?;
        let ak = data.get("AccessKeyId").and_then(Value::as_str).unwrap_or("").to_string();
        let sk = data.get("SecretAccessKey").and_then(Value::as_str).unwrap_or("").to_string();
        if ak.is_empty() || sk.is_empty() {
            return Err("Pod Identity response missing AccessKeyId/SecretAccessKey".into());
        }
        let tok = data.get("Token").and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string);
        let exp = parse_iso_epoch(data.get("Expiration").and_then(Value::as_str));
        Ok(AwsCreds { akid: ak, secret: sk, session_token: tok, expires_at: exp })
    }

    async fn fetch_irsa(&self, token_file: &str, role_arn: &str) -> Result<AwsCreds, String> {
        let web_token = fs::read_to_string(token_file)
            .map_err(|e| format!("read web identity token {token_file}: {e}"))?
            .trim()
            .to_string();
        let sts_raw = env::var("AWS_STS_ENDPOINT_URL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("https://sts.{}.amazonaws.com/", self.region));
        let parsed = Url::parse(&sts_raw).map_err(|e| format!("invalid STS URL: {e}"))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(format!("STS endpoint scheme not allowed: {}", parsed.scheme()));
        }
        let form = form_urlencoded::Serializer::new(String::new())
            .append_pair("Action", "AssumeRoleWithWebIdentity")
            .append_pair("Version", "2011-06-15")
            .append_pair("RoleArn", role_arn)
            .append_pair("RoleSessionName", "sbx-snapshot-daemon")
            .append_pair("WebIdentityToken", &web_token)
            .finish();
        let raw = self
            .http_fetch(
                &parsed,
                "POST",
                Some(form.as_bytes()),
                &[("Content-Type", "application/x-www-form-urlencoded")],
                "STS AssumeRoleWithWebIdentity",
            )
            .await?;
        let xml = String::from_utf8_lossy(&raw);
        let ak = extract_xml_tag(&xml, "AccessKeyId").unwrap_or_default();
        let sk = extract_xml_tag(&xml, "SecretAccessKey").unwrap_or_default();
        if ak.is_empty() || sk.is_empty() {
            return Err("STS AssumeRoleWithWebIdentity missing Credentials".into());
        }
        let tok = extract_xml_tag(&xml, "SessionToken").filter(|s| !s.is_empty());
        let exp = parse_iso_epoch(extract_xml_tag(&xml, "Expiration").as_deref());
        Ok(AwsCreds { akid: ak, secret: sk, session_token: tok, expires_at: exp })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn test_pod_identity_uri_validation() {
        assert!(validate_pod_identity_uri("https://creds.example.com/v1").is_ok());
        assert!(validate_pod_identity_uri("http://localhost:8080/creds").is_ok());
        assert!(validate_pod_identity_uri("http://127.0.0.1:8080/creds").is_ok());
        assert!(validate_pod_identity_uri("http://169.254.170.23/v1/credentials").is_ok());
        assert!(validate_pod_identity_uri("http://169.254.170.2/v2/credentials/abc").is_ok());
        assert!(validate_pod_identity_uri("http://[fd00:ec2::23]/v1/credentials").is_ok());
        assert!(validate_pod_identity_uri("http://169.254.169.254/latest/meta-data").is_err());
        assert!(validate_pod_identity_uri("http://example.com/creds").is_err());
        assert!(validate_pod_identity_uri("ftp://localhost/creds").is_err());
    }

    #[tokio::test]
    async fn test_credential_force_cooldown() {
        let count = Arc::new(AtomicU64::new(0));
        let c2 = count.clone();
        let cp = CredentialProvider::with_fetcher("us-west-2", move |_| {
            let n = c2.fetch_add(1, Ordering::SeqCst) + 1;
            Ok(AwsCreds {
                akid: format!("ak{n}"),
                secret: format!("sk{n}"),
                session_token: Some(format!("tok{n}")),
                expires_at: Some(now_unix_secs() + 3600.0),
            })
        });
        assert_eq!(cp.get_versioned(false, None, 300.0, 60.0).await.unwrap().1, 1);
        assert_eq!(count.load(Ordering::SeqCst), 1);
        assert_eq!(cp.get_versioned(true, None, 300.0, 60.0).await.unwrap().1, 1);
        assert_eq!(count.load(Ordering::SeqCst), 1);
        assert_eq!(cp.get_versioned(true, None, 300.0, 0.0).await.unwrap().1, 2);
        assert_eq!(count.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn test_creds_initial_last_fetch_none_iso_lower_z_and_irsa_scheme() {
        let cp = CredentialProvider::with_fetcher("us-west-2", |_| {
            Ok(AwsCreds { akid: "ak".into(), secret: "sk".into(), session_token: None, expires_at: None })
        });
        assert!(cp.state.lock().unwrap().last_fetch.is_none());
        cp.rewind_last_fetch(u64::MAX);
        assert!(cp.state.lock().unwrap().last_fetch.is_none());
        assert_eq!(parse_iso_epoch(Some("2026-12-01T00:00:00z")), parse_iso_epoch(Some("2026-12-01T00:00:00Z")));

        let tmp = std::env::temp_dir().join(format!("sbx-irsa-tok-{}", std::process::id()));
        fs::write(&tmp, "dummy-web-token").unwrap();
        let prev = env::var("AWS_STS_ENDPOINT_URL").ok();
        env::set_var("AWS_STS_ENDPOINT_URL", "file:///etc/passwd");
        let err = cp.fetch_irsa(tmp.to_str().unwrap(), "arn:aws:iam::123456789012:role/r").await.unwrap_err();
        if let Some(v) = prev {
            env::set_var("AWS_STS_ENDPOINT_URL", v);
        } else {
            env::remove_var("AWS_STS_ENDPOINT_URL");
        }
        let _ = fs::remove_file(&tmp);
        assert!(err.contains("scheme"), "unexpected error: {err}");
    }
}
