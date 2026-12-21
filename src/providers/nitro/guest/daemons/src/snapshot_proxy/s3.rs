use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use rustls::ClientConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use url::Url;

use crate::common::http::{
    build_tls_client_config, dial_upstream, format_http_head, parse_http_status_and_headers,
    read_http_head_bytes, stream_decoded_body, BodyReadError, ConnPool, HttpHeaders,
    ParsedHttpResponse, UpstreamConn,
};
use crate::common::sha256_hex;
use crate::common::sigv4::{
    aws_amz_date_now, aws_encode_path, aws_percent_encode, canonical_query_pairs,
    extract_xml_error_codes, extract_xml_tag, presign_sigv4_s3, sigv4_signature, xml_escape,
    xml_has_error_element, EMPTY_SHA256,
};
use crate::snapshot_proxy::config::{PRESIGN_TTL_SECONDS, WRITEBACK_STREAM_CHUNK};
use crate::snapshot_proxy::creds::{AwsCreds, CredentialProvider};

#[derive(Debug, Clone)]
pub struct S3Error {
    pub status: u16,
    pub message: String,
    pub conflict: bool,
}

impl S3Error {
    pub fn new(status: u16, message: impl Into<String>) -> Self {
        Self { status, message: message.into(), conflict: false }
    }
    pub fn conflict(status: u16, message: impl Into<String>) -> Self {
        Self { status, message: message.into(), conflict: true }
    }
    pub fn from_body(status: u16, prefix: &str, body: &[u8], limit: usize) -> Self {
        let msg = if body.is_empty() {
            prefix.to_string()
        } else {
            format!("{prefix}: {}", String::from_utf8_lossy(&body[..body.len().min(limit)]))
        };
        Self::new(status, msg)
    }
}

impl std::fmt::Display for S3Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

fn is_expired_token(text: &str) -> bool {
    text.contains("ExpiredToken") || text.contains("InvalidToken") || text.contains("RequestExpired")
}

pub struct S3Client {
    pub bucket: String,
    pub region: String,
    pub creds: Arc<CredentialProvider>,
    pub scheme: String,
    pub host_header: String,
    pub hostname: String,
    pub port: u16,
    pub base_path: String,
    pub path_style: bool,
    pub unsigned_payload: bool,
    tls_cfg: Option<Arc<ClientConfig>>,
    pool: ConnPool<String, ()>,
}

impl S3Client {
    pub fn new(
        bucket: String,
        region: String,
        creds: Arc<CredentialProvider>,
        endpoint: Option<&str>,
        unsigned_payload: Option<bool>,
    ) -> Result<Self, String> {
        let (scheme, host_header, hostname, port, base_path, path_style) = if let Some(ep) = endpoint.filter(|s| !s.trim().is_empty()) {
            let parsed = Url::parse(ep.trim().trim_end_matches('/')).map_err(|e| format!("invalid s3_endpoint {ep}: {e}"))?;
            let scheme = if parsed.scheme().is_empty() { "https" } else { parsed.scheme() }.to_string();
            let host = parsed.host_str().ok_or_else(|| format!("s3_endpoint missing host: {ep}"))?.to_string();
            let clean_host = host.trim_matches(|c| c == '[' || c == ']').to_string();
            let port = parsed.port_or_known_default().unwrap_or(if scheme == "http" { 80 } else { 443 });
            let host_header = match parsed.port() {
                Some(p) => format!("{host}:{p}"),
                None => host,
            };
            let base_path = parsed.path().trim_end_matches('/').to_string();
            (scheme, host_header, clean_host, port, base_path, true)
        } else {
            let host = format!("{bucket}.s3.{region}.amazonaws.com");
            ("https".to_string(), host.clone(), host, 443, String::new(), false)
        };
        let tls_cfg = if scheme == "https" {
            let ca = std::env::var("AWS_CA_BUNDLE").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            Some(Arc::new(build_tls_client_config(ca.as_deref(), false)?))
        } else {
            None
        };
        let unsigned = unsigned_payload.unwrap_or(scheme == "https");
        Ok(Self {
            bucket,
            region,
            creds,
            scheme,
            host_header,
            hostname,
            port,
            base_path,
            path_style,
            unsigned_payload: unsigned,
            tls_cfg,
            pool: ConnPool::new(Duration::from_secs(60), 4, 16, 32),
        })
    }

    fn uri_for(&self, key: &str) -> String {
        let encoded = aws_encode_path(key.trim_start_matches('/'));
        if self.path_style {
            format!("{}/{}/{}", self.base_path, aws_percent_encode(&self.bucket), encoded)
        } else {
            format!("/{encoded}")
        }
    }

    fn signed_headers(
        &self,
        method: &str,
        canonical_uri: &str,
        query: &[(String, String)],
        extra_headers: &[(String, String)],
        payload_hash: &str,
        creds: &AwsCreds,
    ) -> Vec<(String, String)> {
        let amz_date = aws_amz_date_now();
        let mut hdrs: HashMap<String, String> = HashMap::new();
        hdrs.insert("host".into(), self.host_header.clone());
        hdrs.insert("x-amz-content-sha256".into(), payload_hash.into());
        hdrs.insert("x-amz-date".into(), amz_date.clone());
        if let Some(ref tok) = creds.session_token {
            if !tok.is_empty() {
                hdrs.insert("x-amz-security-token".into(), tok.clone());
            }
        }
        for (k, v) in extra_headers {
            hdrs.insert(k.to_ascii_lowercase(), v.trim().to_string());
        }
        let mut signed: Vec<String> = hdrs.keys().cloned().collect();
        signed.sort();
        let cq = canonical_query_pairs(query);
        let (scope, sig) = sigv4_signature(
            method,
            canonical_uri,
            &cq,
            &hdrs,
            &signed,
            payload_hash,
            "s3",
            &self.region,
            &amz_date,
            &creds.secret,
        );
        let mut out = Vec::with_capacity(signed.len() + 2);
        out.push(("Host".into(), self.host_header.clone()));
        for k in &signed {
            if k != "host" {
                out.push((k.clone(), hdrs[k].clone()));
            }
        }
        out.push((
            "Authorization".into(),
            format!(
                "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={}, Signature={sig}",
                creds.akid,
                signed.join(";")
            ),
        ));
        out
    }

    pub async fn presign(
        &self,
        method: &str,
        key: &str,
        query: &[(String, String)],
        expires: u64,
        signed_headers: &[(String, String)],
    ) -> Result<String, S3Error> {
        let creds = self
            .creds
            .get(false, (expires as f64 + 60.0).max(300.0), 60.0)
            .await
            .map_err(|e| S3Error::new(502, e))?;
        let uri = self.uri_for(key);
        Ok(presign_sigv4_s3(
            &self.scheme,
            &self.host_header,
            &uri,
            method,
            &self.region,
            &creds.akid,
            &creds.secret,
            creds.session_token.as_deref(),
            query,
            signed_headers,
            expires,
        ))
    }

    async fn dial(&self, timeout: Duration) -> Result<UpstreamConn, String> {
        dial_upstream(
            &self.hostname,
            self.port,
            None,
            self.tls_cfg.as_ref().map(|c| (c, self.hostname.as_str())),
            timeout,
            "S3",
        )
        .await
    }

    fn pool_key(&self) -> String {
        format!("{}://{}:{}", self.scheme, self.hostname, self.port)
    }

    async fn acquire_conn(&self, timeout: Duration, use_pool: bool) -> Result<(UpstreamConn, bool), String> {
        if use_pool {
            if let Some((conn, _)) = self.pool.borrow_matching(&self.pool_key(), |_| true) {
                return Ok((conn, true));
            }
            self.pool.record_miss();
        }
        Ok((self.dial(timeout).await?, false))
    }

    fn return_conn(&self, conn: UpstreamConn, use_pool: bool, will_close: bool, buf_empty: bool) {
        if use_pool && !will_close && buf_empty {
            self.pool.put(self.pool_key(), (), conn);
        }
    }

    fn should_close(parsed: &ParsedHttpResponse) -> bool {
        let is_http10 = parsed.status_line.starts_with("HTTP/1.0");
        !parsed.is_keep_alive(is_http10)
    }

    #[allow(clippy::too_many_arguments)]
    async fn open(
        &self,
        method: &str,
        key: &str,
        query: &[(String, String)],
        body: &[u8],
        extra_headers: &[(String, String)],
        timeout: Duration,
        use_pool: bool,
        unsigned: bool,
        ambiguous_retry: Option<&mut bool>,
        allow_head_403_refresh: bool,
    ) -> Result<(UpstreamConn, ParsedHttpResponse, Vec<u8>), S3Error> {
        let mut amb = ambiguous_retry;
        let payload_hash = if unsigned && !body.is_empty() {
            "UNSIGNED-PAYLOAD".to_string()
        } else if body.is_empty() {
            EMPTY_SHA256.to_string()
        } else {
            sha256_hex(body)
        };
        let uri = self.uri_for(key);
        let cq = canonical_query_pairs(query);
        let target = if cq.is_empty() { uri.clone() } else { format!("{uri}?{cq}") };

        let mut refreshed = false;
        let mut refresh_gen: Option<u64> = None;
        let mut refresh_cooldown = 0.0;
        let mut stale_retried = false;
        let mut last_err = String::new();
        let mut attempt = 0usize;

        while attempt < 3 {
            let (creds, cur_gen) = self
                .creds
                .get_versioned(refreshed, refresh_gen, 300.0, refresh_cooldown)
                .await
                .map_err(|e| S3Error::new(502, e))?;
            let mut hdrs = self.signed_headers(method, &uri, query, extra_headers, &payload_hash, &creds);
            if !body.is_empty() || matches!(method, "PUT" | "POST" | "PATCH") {
                hdrs.push(("Content-Length".into(), body.len().to_string()));
            }
            if !use_pool {
                hdrs.push(("Connection".into(), "close".into()));
            }
            let head = format_http_head(&format!("{method} {target} HTTP/1.1"), &hdrs);
            let (mut conn, reused) = self
                .acquire_conn(timeout, use_pool)
                .await
                .map_err(|e| S3Error::new(502, e))?;

            let io_res: Result<(ParsedHttpResponse, Vec<u8>), (String, bool)> = async {
                tokio::time::timeout(timeout, async {
                    conn.write_all(&head).await?;
                    if !body.is_empty() {
                        conn.write_all(body).await?;
                    }
                    conn.flush().await
                })
                .await
                .map_err(|_| ("write timeout".to_string(), false))?
                .map_err(|e| {
                    let is_stale = matches!(
                        e.kind(),
                        std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
                    );
                    (e.to_string(), is_stale)
                })?;

                let mut buf = Vec::with_capacity(4096);
                let he = read_http_head_bytes(&mut conn, &mut buf, 131_072, Some(timeout))
                    .await
                    .map_err(|e| {
                        let stale = e_is_stale_msg(&e);
                        (e, stale)
                    })?;
                if he == 0 {
                    return Err(("remote disconnected".to_string(), true));
                }
                let parsed = parse_http_status_and_headers(&buf[..he])
                    .map_err(|e| (e, true))?;
                buf.drain(..he);
                Ok((parsed, buf))
            }
            .await;

            let (parsed, mut buf) = match io_res {
                Ok(v) => v,
                Err((msg, is_stale)) => {
                    if let Some(a) = amb.as_deref_mut() {
                        if !is_stale || !reused || !body.is_empty() {
                            *a = true;
                        }
                    }
                    if is_stale && reused && !stale_retried {
                        stale_retried = true;
                        continue;
                    }
                    last_err = msg;
                    if attempt < 2 {
                        tokio::time::sleep(Duration::from_secs_f64(0.25 * (1u64 << attempt) as f64)).await;
                        attempt += 1;
                        continue;
                    }
                    return Err(S3Error::new(502, format!("S3 {method} {key} failed: {last_err}")));
                }
            };

            if matches!(parsed.status, 500 | 502 | 503 | 504) && attempt < 2 {
                if let Some(a) = amb.as_deref_mut() {
                    *a = true;
                }
                let _ = drain_body_quiet(&mut conn, &mut buf, &parsed, method, timeout).await;
                tokio::time::sleep(Duration::from_secs_f64(0.25 * (1u64 << attempt) as f64)).await;
                attempt += 1;
                continue;
            }
            if parsed.status == 403 && !refreshed {
                let err_body = read_resp_body(&mut conn, &mut buf, &parsed, method, timeout, Some(1024 * 1024))
                    .await
                    .unwrap_or_default();
                let text = String::from_utf8_lossy(&err_body);
                if is_expired_token(&text) {
                    refreshed = true;
                    refresh_gen = Some(cur_gen);
                    refresh_cooldown = 0.0;
                    continue;
                }
                if method == "HEAD" && text.is_empty() && allow_head_403_refresh {
                    if let Ok((_, next_gen)) = self.creds.get_versioned(true, Some(cur_gen), 300.0, 60.0).await {
                        if next_gen != cur_gen {
                            refreshed = true;
                            refresh_gen = Some(cur_gen);
                            refresh_cooldown = 60.0;
                            continue;
                        }
                    }
                }
                return Err(S3Error::from_body(
                    403,
                    &format!("S3 {method} {key} HTTP 403"),
                    &err_body,
                    250,
                ));
            }
            return Ok((conn, parsed, buf));
        }
        Err(S3Error::new(502, format!("S3 {method} {key} failed: {last_err}")))
    }

    #[allow(clippy::too_many_arguments)]
    async fn request(
        &self,
        method: &str,
        key: &str,
        query: &[(String, String)],
        body: &[u8],
        extra_headers: &[(String, String)],
        timeout: Duration,
        unsigned: bool,
        mut ambiguous_retry: Option<&mut bool>,
        allow_head_403_refresh: bool,
    ) -> Result<(u16, Vec<(String, String)>, Vec<u8>), S3Error> {
        let mut last_err = String::new();
        for attempt in 0..3 {
            let (mut conn, parsed, mut buf) = self
                .open(
                    method,
                    key,
                    query,
                    body,
                    extra_headers,
                    timeout,
                    true,
                    unsigned,
                    ambiguous_retry.as_deref_mut(),
                    allow_head_403_refresh,
                )
                .await?;
            match read_resp_body(&mut conn, &mut buf, &parsed, method, timeout, Some(1024 * 1024)).await {
                Ok(data) => {
                    let will_close = Self::should_close(&parsed);
                    self.return_conn(conn, true, will_close, buf.is_empty());
                    return Ok((parsed.status, parsed.headers, data));
                }
                Err(e) => {
                    last_err = e;
                    if (method == "GET" || method == "HEAD") && attempt < 2 {
                        tokio::time::sleep(Duration::from_secs_f64(0.2 * (1u64 << attempt) as f64)).await;
                        continue;
                    }
                    return Err(S3Error::new(502, format!("S3 {method} {key} read failed: {last_err}")));
                }
            }
        }
        Err(S3Error::new(502, format!("S3 {method} {key} read failed: {last_err}")))
    }

    pub async fn head_object(&self, key: &str, allow_403_refresh: bool) -> Result<Option<u64>, S3Error> {
        let (status, headers, _) = self
            .request(
                "HEAD",
                key,
                &[],
                &[],
                &[],
                Duration::from_secs(15),
                false,
                None,
                allow_403_refresh,
            )
            .await?;
        if status != 200 {
            return Err(S3Error::new(status, format!("S3 HEAD {key} returned HTTP {status}")));
        }
        let cl = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("Content-Length"))
            .and_then(|(_, v)| v.trim().parse::<u64>().ok());
        Ok(cl)
    }

    pub async fn object_exists(&self, key: &str) -> Result<bool, S3Error> {
        match self.head_object(key, false).await {
            Ok(_) => Ok(true),
            Err(e) if e.status == 403 || e.status == 404 => Ok(false),
            Err(e) => Err(e),
        }
    }

    pub async fn open_get_stream(
        &self,
        key: &str,
        start_byte: u64,
        read_timeout: Duration,
    ) -> Result<(UpstreamConn, ParsedHttpResponse, Vec<u8>), S3Error> {
        let extra = if start_byte > 0 {
            vec![("Range".into(), format!("bytes={start_byte}-"))]
        } else {
            vec![]
        };
        let (mut conn, parsed, mut buf) = self
            .open("GET", key, &[], &[], &extra, read_timeout, false, false, None, true)
            .await?;
        let want = if start_byte > 0 { 206 } else { 200 };
        if parsed.status != want {
            let body = read_resp_body(&mut conn, &mut buf, &parsed, "GET", read_timeout, Some(1024 * 1024))
                .await
                .unwrap_or_default();
            let st = if parsed.status != 200 { parsed.status } else { 502 };
            return Err(S3Error::from_body(
                st,
                &format!("S3 GET {key} (start={start_byte}) returned HTTP {}", parsed.status),
                &body,
                250,
            ));
        }
        Ok((conn, parsed, buf))
    }

    pub async fn get_range(
        &self,
        key: &str,
        start: u64,
        end: u64,
        read_timeout: Duration,
    ) -> Result<(Vec<u8>, usize), S3Error> {
        if end < start {
            return Err(S3Error::new(400, format!("invalid S3 range {start}-{end}")));
        }
        let expected_u64 = end
            .saturating_sub(start)
            .checked_add(1)
            .ok_or_else(|| S3Error::new(400, format!("S3 range overflow {start}-{end}")))?;
        let expected = usize::try_from(expected_u64)
            .map_err(|_| S3Error::new(400, format!("S3 range too large {start}-{end}")))?;
        let range_hdr = vec![("Range".into(), format!("bytes={start}-{end}"))];
        let mut last_err = String::new();
        for attempt in 0..4 {
            let (mut conn, parsed, mut buf) = self
                .open("GET", key, &[], &[], &range_hdr, read_timeout, true, false, None, true)
                .await?;
            if parsed.status != 200 && parsed.status != 206 {
                let err_res = read_resp_body(&mut conn, &mut buf, &parsed, "GET", read_timeout, Some(1024 * 1024)).await;
                let err_body = match err_res {
                    Ok(b) => {
                        let will_close = Self::should_close(&parsed);
                        self.return_conn(conn, true, will_close, buf.is_empty());
                        b
                    }
                    Err(_) => Vec::new(),
                };
                if matches!(parsed.status, 500 | 502 | 503 | 504) && attempt < 3 {
                    tokio::time::sleep(Duration::from_secs_f64(0.2 * (1u64 << attempt) as f64)).await;
                    continue;
                }
                return Err(S3Error::from_body(
                    parsed.status,
                    &format!("S3 GET {key} range {start}-{end} returned HTTP {}", parsed.status),
                    &err_body,
                    200,
                ));
            }
            if parsed.status == 200 && start > 0 {
                last_err = format!("S3 GET {key} range {start}-{end} returned HTTP 200 instead of 206");
                drop(conn);
                if attempt < 3 {
                    tokio::time::sleep(Duration::from_secs_f64(0.2 * (1u64 << attempt) as f64)).await;
                }
                continue;
            }
            let max_range_bytes = (parsed.status == 206).then(|| expected_u64.saturating_add(1));
            match read_resp_body(&mut conn, &mut buf, &parsed, "GET", read_timeout, max_range_bytes).await {
                Ok(mut data) => {
                    let will_close = Self::should_close(&parsed);
                    self.return_conn(conn, true, will_close, buf.is_empty());
                    if parsed.status == 200 && start == 0 && data.len() >= expected {
                        data.truncate(expected);
                        return Ok((data, attempt));
                    }
                    if data.len() != expected {
                        last_err = format!("short range read {} != {expected}", data.len());
                    } else {
                        return Ok((data, attempt));
                    }
                }
                Err(e) => {
                    last_err = e;
                }
            }
            if attempt < 3 {
                tokio::time::sleep(Duration::from_secs_f64(0.2 * (1u64 << attempt) as f64)).await;
            }
        }
        Err(S3Error::new(502, format!("S3 GET {key} range {start}-{end} failed: {last_err}")))
    }

    pub async fn put_object(
        &self,
        key: &str,
        data: &[u8],
        content_type: &str,
        if_none_match: bool,
    ) -> Result<(), S3Error> {
        let mut hdrs = vec![("Content-Type".to_string(), content_type.to_string())];
        if if_none_match {
            hdrs.push(("If-None-Match".into(), "*".into()));
        }
        let mut ambiguous = false;
        let unsigned = self.unsigned_payload && data.len() >= 4096;
        let (status, _, body) = self
            .request(
                "PUT",
                key,
                &[],
                data,
                &hdrs,
                Duration::from_secs(120),
                unsigned,
                if_none_match.then_some(&mut ambiguous),
                true,
            )
            .await?;
        if status == 409 || status == 412 {
            if if_none_match && ambiguous {
                if let Ok((200, _, get_body)) = self
                    .request("GET", key, &[], &[], &[], Duration::from_secs(15), false, None, true)
                    .await
                {
                    if get_body == data {
                        return Ok(());
                    }
                }
            }
            return Err(S3Error::conflict(409, format!("S3 key already exists: {key}")));
        }
        if status != 200 && status != 201 {
            return Err(S3Error::from_body(status, &format!("S3 PUT {key} returned HTTP {status}"), &body, 250));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn put_object_stream<R: AsyncReadExt + Unpin>(
        &self,
        key: &str,
        mut reader: R,
        mut leftover: Vec<u8>,
        content_length: u64,
        content_type: &str,
        timeout: Duration,
        if_none_match: bool,
    ) -> Result<u64, S3Error> {
        let uri = self.uri_for(key);
        let creds = self.creds.get(false, 300.0, 60.0).await.map_err(|e| S3Error::new(502, e))?;
        let mut extra = vec![("Content-Type".into(), content_type.into())];
        if if_none_match {
            extra.push(("If-None-Match".into(), "*".into()));
        }
        let mut hdrs = self.signed_headers("PUT", &uri, &[], &extra, "UNSIGNED-PAYLOAD", &creds);
        hdrs.push(("Content-Length".into(), content_length.to_string()));
        hdrs.push(("Connection".into(), "close".into()));
        let head = format_http_head(&format!("PUT {uri} HTTP/1.1"), &hdrs);
        let mut conn = self.dial(timeout).await.map_err(|e| S3Error::new(502, e))?;
        tokio::time::timeout(timeout, conn.write_all(&head))
            .await
            .map_err(|_| S3Error::new(502, format!("S3 PUT {key} write timeout")))?
            .map_err(|e| S3Error::new(502, format!("S3 PUT {key} stream failed: {e}")))?;

        let mut sent = 0u64;
        if !leftover.is_empty() {
            let take = (content_length as usize).min(leftover.len());
            tokio::time::timeout(timeout, conn.write_all(&leftover[..take]))
                .await
                .map_err(|_| S3Error::new(502, format!("S3 PUT {key} write timeout")))?
                .map_err(|e| S3Error::new(502, format!("S3 PUT {key} stream failed: {e}")))?;
            leftover.clear();
            sent += take as u64;
        }
        let mut chunk = vec![0u8; WRITEBACK_STREAM_CHUNK];
        while sent < content_length {
            let want = ((content_length - sent) as usize).min(chunk.len());
            let n = tokio::time::timeout(timeout, reader.read(&mut chunk[..want]))
                .await
                .map_err(|_| S3Error::new(502, format!("truncated cache read timeout for {key}: {sent}/{content_length}")))?
                .map_err(|e| S3Error::new(502, format!("cache read failed for {key}: {e}")))?;
            if n == 0 {
                return Err(S3Error::new(502, format!("truncated cache read for {key}: {sent}/{content_length}")));
            }
            tokio::time::timeout(timeout, conn.write_all(&chunk[..n]))
                .await
                .map_err(|_| S3Error::new(502, format!("S3 PUT {key} write timeout")))?
                .map_err(|e| S3Error::new(502, format!("S3 PUT {key} stream failed: {e}")))?;
            sent += n as u64;
        }
        tokio::time::timeout(timeout, conn.flush())
            .await
            .map_err(|_| S3Error::new(502, format!("S3 PUT {key} flush timeout")))?
            .map_err(|e| S3Error::new(502, format!("S3 PUT {key} flush failed: {e}")))?;
        let mut buf = Vec::with_capacity(4096);
        let he = read_http_head_bytes(&mut conn, &mut buf, 131_072, Some(timeout))
            .await
            .map_err(|e| S3Error::new(502, format!("S3 PUT {key} response failed: {e}")))?;
        if he == 0 {
            return Err(S3Error::new(502, format!("S3 PUT {key} closed before response")));
        }
        let parsed = parse_http_status_and_headers(&buf[..he])
            .map_err(|e| S3Error::new(502, format!("S3 PUT {key} invalid response: {e}")))?;
        buf.drain(..he);
        let body = read_resp_body(&mut conn, &mut buf, &parsed, "PUT", timeout, Some(1024 * 1024))
            .await
            .unwrap_or_default();
        if parsed.status == 403 {
            let text = String::from_utf8_lossy(&body);
            if is_expired_token(&text) {
                let _ = self.creds.get(true, 300.0, 0.0).await;
            }
            return Err(S3Error::from_body(
                403,
                &format!("S3 PUT {key} HTTP 403"),
                &body,
                250,
            ));
        }
        if parsed.status == 409 || parsed.status == 412 {
            return Err(S3Error::conflict(409, format!("S3 key already exists: {key}")));
        }
        if parsed.status != 200 && parsed.status != 201 {
            return Err(S3Error::from_body(
                parsed.status,
                &format!("S3 PUT {key} returned HTTP {}", parsed.status),
                &body,
                250,
            ));
        }
        Ok(sent)
    }

    pub async fn create_multipart(&self, key: &str, content_type: &str) -> Result<String, S3Error> {
        let (status, _, body) = self
            .request(
                "POST",
                key,
                &[("uploads".into(), String::new())],
                &[],
                &[("Content-Type".into(), content_type.into())],
                Duration::from_secs(120),
                false,
                None,
                true,
            )
            .await?;
        if status != 200 {
            return Err(S3Error::from_body(
                status,
                &format!("S3 CreateMultipartUpload {key} HTTP {status}"),
                &body,
                250,
            ));
        }
        let xml = String::from_utf8_lossy(&body);
        extract_xml_tag(&xml, "UploadId")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| S3Error::new(502, format!("S3 CreateMultipartUpload {key} missing UploadId")))
    }

    pub async fn upload_part(
        &self,
        key: &str,
        upload_id: &str,
        part_number: u32,
        data: &[u8],
    ) -> Result<String, S3Error> {
        let (status, headers, body) = self
            .request(
                "PUT",
                key,
                &[("partNumber".into(), part_number.to_string()), ("uploadId".into(), upload_id.into())],
                data,
                &[],
                Duration::from_secs(180),
                self.unsigned_payload,
                None,
                true,
            )
            .await?;
        if status != 200 {
            return Err(S3Error::from_body(
                status,
                &format!("S3 UploadPart {key} part {part_number} HTTP {status}"),
                &body,
                250,
            ));
        }
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("ETag"))
            .map(|(_, v)| v.trim().to_string())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| S3Error::new(502, format!("S3 UploadPart {key} part {part_number} missing ETag")))
    }

    pub async fn complete_multipart(
        &self,
        key: &str,
        upload_id: &str,
        parts: &[(u32, String)],
    ) -> Result<(), S3Error> {
        let mut xml = String::from("<CompleteMultipartUpload>");
        for (num, etag) in parts {
            xml.push_str(&format!("<Part><PartNumber>{num}</PartNumber><ETag>{}</ETag></Part>", xml_escape(etag)));
        }
        xml.push_str("</CompleteMultipartUpload>");
        let (status, _, body) = self
            .request(
                "POST",
                key,
                &[("uploadId".into(), upload_id.into())],
                xml.as_bytes(),
                &[
                    ("Content-Type".into(), "application/xml".into()),
                    ("If-None-Match".into(), "*".into()),
                ],
                Duration::from_secs(120),
                false,
                None,
                true,
            )
            .await?;
        if status == 409 || status == 412 {
            return Err(S3Error::conflict(409, format!("S3 key already exists: {key}")));
        }
        if status != 200 {
            return Err(S3Error::from_body(
                status,
                &format!("S3 CompleteMultipartUpload {key} HTTP {status}"),
                &body,
                250,
            ));
        }
        let text = String::from_utf8_lossy(&body);
        if xml_has_error_element(&text) {
            let codes = extract_xml_error_codes(&text);
            if codes.iter().any(|c| c == "PreconditionFailed" || c == "ConditionalRequestConflict") {
                return Err(S3Error::conflict(409, format!("S3 key already exists: {key}")));
            }
            return Err(S3Error::from_body(
                502,
                &format!("S3 CompleteMultipartUpload {key} failed"),
                &body,
                250,
            ));
        }
        if extract_xml_tag(&text, "ETag").is_none()
            && !text.contains("</CompleteMultipartUploadResult>")
            && !text.contains("<CompleteMultipartUploadResult/>")
        {
            return Err(S3Error::from_body(
                502,
                &format!("S3 CompleteMultipartUpload {key} missing result XML"),
                &body,
                250,
            ));
        }
        Ok(())
    }

    pub async fn abort_multipart(&self, key: &str, upload_id: &str) -> Result<(), S3Error> {
        let (status, _, body) = self
            .request(
                "DELETE",
                key,
                &[("uploadId".into(), upload_id.into())],
                &[],
                &[],
                Duration::from_secs(30),
                false,
                None,
                true,
            )
            .await?;
        if !matches!(status, 200 | 204 | 404) {
            return Err(S3Error::from_body(
                status,
                &format!("S3 AbortMultipartUpload {key} HTTP {status}"),
                &body,
                250,
            ));
        }
        Ok(())
    }

    pub fn _presign_ttl(&self) -> u64 {
        PRESIGN_TTL_SECONDS
    }
}

fn e_is_stale_msg(msg: &str) -> bool {
    msg.contains("closed") || msg.contains("Broken pipe") || msg.contains("Connection reset") || msg.contains("malformed HTTP status line")
}

async fn read_resp_body(
    conn: &mut UpstreamConn,
    buf: &mut Vec<u8>,
    parsed: &ParsedHttpResponse,
    method: &str,
    timeout: Duration,
    max_bytes: Option<u64>,
) -> Result<Vec<u8>, String> {
    if method == "HEAD" || (100..200).contains(&parsed.status) || parsed.status == 204 || parsed.status == 304 {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    stream_decoded_body(
        conn,
        buf,
        parsed.has_chunked,
        parsed.content_length,
        max_bytes,
        65_536,
        Some(timeout),
        true,
        |c, _| {
            out.extend_from_slice(c);
            Ok::<(), BodyReadError>(())
        },
    )
    .await
    .map_err(BodyReadError::into_string)?;
    Ok(out)
}

async fn drain_body_quiet(
    conn: &mut UpstreamConn,
    buf: &mut Vec<u8>,
    parsed: &ParsedHttpResponse,
    method: &str,
    timeout: Duration,
) {
    let _ = read_resp_body(conn, buf, parsed, method, timeout, Some(1024 * 1024)).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::bind_tcp_listener;
    use crate::snapshot_proxy::creds::AwsCreds;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn test_put_object_ambiguous_retry_412_idempotency() {
        let (listener, addr) = bind_tcp_listener("127.0.0.1", 0).unwrap();
        let puts = Arc::new(AtomicUsize::new(0));
        let gets = Arc::new(AtomicUsize::new(0));
        let get_body = Arc::new(std::sync::Mutex::new(b"exact-bytes".to_vec()));
        let (p2, g2, gb2) = (puts.clone(), gets.clone(), get_body.clone());
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else { break };
                let (p, g, gb) = (p2.clone(), g2.clone(), gb2.clone());
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.starts_with("PUT ") {
                        let attempt = p.fetch_add(1, Ordering::SeqCst) + 1;
                        if attempt == 1 {
                            drop(s);
                            return;
                        }
                        let _ = s.write_all(b"HTTP/1.1 412 Precondition Failed\r\nContent-Length: 18\r\nConnection: close\r\n\r\nPreconditionFailed").await;
                    } else if req.starts_with("GET ") {
                        g.fetch_add(1, Ordering::SeqCst);
                        let b = gb.lock().unwrap().clone();
                        let h = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", b.len());
                        let _ = s.write_all(h.as_bytes()).await;
                        let _ = s.write_all(&b).await;
                    }
                });
            }
        });
        let creds = Arc::new(CredentialProvider::with_fetcher("us-west-2", |_| {
            Ok(AwsCreds { akid: "ak".into(), secret: "sk".into(), session_token: None, expires_at: None })
        }));
        let s3 = S3Client::new("bucket".into(), "us-west-2".into(), creds, Some(&format!("http://{addr}")), Some(false)).unwrap();
        s3.put_object("k", b"exact-bytes", "application/zstd", true).await.unwrap();
        assert_eq!(puts.load(Ordering::SeqCst), 2);
        assert_eq!(gets.load(Ordering::SeqCst), 1);

        puts.store(0, Ordering::SeqCst);
        *get_body.lock().unwrap() = b"different".to_vec();
        let err = s3.put_object("k", b"exact-bytes", "application/zstd", true).await.unwrap_err();
        assert!(err.conflict && err.status == 409);
    }

    #[tokio::test]
    async fn test_object_exists_skips_head_403_refresh() {
        let (listener, addr) = bind_tcp_listener("127.0.0.1", 0).unwrap();
        let head_calls = Arc::new(AtomicUsize::new(0));
        let hc2 = head_calls.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else { break };
                let hc = hc2.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    if s.read(&mut buf).await.unwrap_or(0) == 0 {
                        return;
                    }
                    hc.fetch_add(1, Ordering::SeqCst);
                    let _ = s.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                });
            }
        });
        let fetches = Arc::new(AtomicUsize::new(0));
        let f2 = fetches.clone();
        let creds = Arc::new(CredentialProvider::with_fetcher("us-west-2", move |_| {
            let n = f2.fetch_add(1, Ordering::SeqCst) + 1;
            Ok(AwsCreds { akid: format!("ak{n}"), secret: format!("sk{n}"), session_token: Some(format!("tok{n}")), expires_at: None })
        }));
        let s3 = S3Client::new("bucket".into(), "us-west-2".into(), creds.clone(), Some(&format!("http://{addr}")), None).unwrap();
        assert!(!s3.object_exists("snapshots/missing.json").await.unwrap());
        assert_eq!(head_calls.load(Ordering::SeqCst), 1);
        assert_eq!(fetches.load(Ordering::SeqCst), 1);

        let err = s3.head_object("snapshots/missing.json", true).await.unwrap_err();
        assert_eq!(err.status, 403);
        assert_eq!(head_calls.load(Ordering::SeqCst), 2);
        assert_eq!(fetches.load(Ordering::SeqCst), 1);

        creds.rewind_last_fetch(120);
        let err2 = s3.head_object("snapshots/missing.json", true).await.unwrap_err();
        assert_eq!(err2.status, 403);
        assert_eq!(head_calls.load(Ordering::SeqCst), 4);
        assert_eq!(fetches.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn test_complete_multipart_xml_conflict_and_status() {
        let (listener, addr) = bind_tcp_listener("127.0.0.1", 0).unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else { break };
                let body = b"<Error><Code>PreconditionFailed</Code><Message>exists</Message></Error>";
                let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.write_all(body).await;
            }
        });
        let creds = Arc::new(CredentialProvider::with_fetcher("us-west-2", |_| {
            Ok(AwsCreds { akid: "ak".into(), secret: "sk".into(), session_token: None, expires_at: None })
        }));
        let s3 = S3Client::new("b".into(), "us-west-2".into(), creds, Some(&format!("http://{addr}")), None).unwrap();
        let err = s3.complete_multipart("k", "uid", &[(1, "\"e1\"".into())]).await.unwrap_err();
        assert!(err.conflict && err.status == 409);
    }

    #[tokio::test]
    async fn test_empty_put_post_sends_cl0_close_and_complete_checks_result() {
        let (listener, addr) = bind_tcp_listener("127.0.0.1", 0).unwrap();
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen2 = seen.clone();
        let mode = Arc::new(AtomicUsize::new(0));
        let mode2 = mode.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else { break };
                let (seen, mode) = (seen2.clone(), mode2.clone());
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    seen.lock().unwrap().push(req.clone());
                    let m = mode.load(Ordering::SeqCst);
                    let body: &[u8] = if req.starts_with("POST ") && req.contains("uploadId=") {
                        if m == 1 {
                            b"<html>proxy ok</html>"
                        } else {
                            br#"<Error xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Code>InternalError</Code></Error>"#
                        }
                    } else if req.starts_with("POST ") && req.contains("uploads") {
                        b"<InitiateMultipartUploadResult><UploadId>u1</UploadId></InitiateMultipartUploadResult>"
                    } else {
                        b""
                    };
                    let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.write_all(body).await;
                });
            }
        });
        let creds = Arc::new(CredentialProvider::with_fetcher("us-west-2", |_| {
            Ok(AwsCreds { akid: "ak".into(), secret: "sk".into(), session_token: None, expires_at: None })
        }));
        let s3 = S3Client::new("b".into(), "us-west-2".into(), creds, Some(&format!("http://{addr}")), Some(false)).unwrap();
        s3.put_object("refs/b/s", b"", "application/octet-stream", false).await.unwrap();
        assert_eq!(s3.create_multipart("k", "application/zstd").await.unwrap(), "u1");
        let _ = s3.open_get_stream("k", 0, Duration::from_secs(5)).await.unwrap();
        let reqs = seen.lock().unwrap().clone();
        assert!(reqs[0].to_ascii_lowercase().contains("content-length: 0"));
        assert!(reqs[1].to_ascii_lowercase().contains("content-length: 0"));
        assert!(reqs[2].to_ascii_lowercase().contains("connection: close"));

        mode.store(1, Ordering::SeqCst);
        let e1 = s3.complete_multipart("k", "u1", &[(1, "\"e1\"".into())]).await.unwrap_err();
        assert!(e1.message.contains("missing result XML"), "got: {e1:?}");

        mode.store(2, Ordering::SeqCst);
        let e2 = s3.complete_multipart("k", "u1", &[(1, "\"e1\"".into())]).await.unwrap_err();
        assert!(e2.message.contains("InternalError"), "got: {e2:?}");
    }

    #[tokio::test]
    async fn test_complete_multipart_rejects_empty_and_whitespace_200() {
        let (listener, addr) = bind_tcp_listener("127.0.0.1", 0).unwrap();
        let mode = Arc::new(AtomicUsize::new(0));
        let m2 = mode.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else { break };
                let mode = m2.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = s.read(&mut buf).await;
                    let body: &[u8] = match mode.load(Ordering::SeqCst) {
                        0 => b"",
                        1 => b"   \n\t  ",
                        _ => b"<CompleteMultipartUploadResult><ETag>\"ok\"</ETag></CompleteMultipartUploadResult>",
                    };
                    let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.write_all(body).await;
                });
            }
        });
        let creds = Arc::new(CredentialProvider::with_fetcher("us-west-2", |_| {
            Ok(AwsCreds { akid: "ak".into(), secret: "sk".into(), session_token: None, expires_at: None })
        }));
        let s3 = S3Client::new("b".into(), "us-west-2".into(), creds, Some(&format!("http://{addr}")), None).unwrap();
        assert!(s3.complete_multipart("k", "u1", &[(1, "\"e1\"".into())]).await.is_err());
        mode.store(1, Ordering::SeqCst);
        assert!(s3.complete_multipart("k", "u1", &[(1, "\"e1\"".into())]).await.is_err());
        mode.store(2, Ordering::SeqCst);
        assert!(s3.complete_multipart("k", "u1", &[(1, "\"e1\"".into())]).await.is_ok());
    }

    #[tokio::test]
    async fn test_get_range_rejects_200_for_nonzero_start() {
        let (listener, addr) = bind_tcp_listener("127.0.0.1", 0).unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else { break };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = s.read(&mut buf).await;
                    let body = b"0123";
                    let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.write_all(body).await;
                });
            }
        });
        let creds = Arc::new(CredentialProvider::with_fetcher("us-west-2", |_| {
            Ok(AwsCreds { akid: "ak".into(), secret: "sk".into(), session_token: None, expires_at: None })
        }));
        let s3 = S3Client::new("b".into(), "us-west-2".into(), creds, Some(&format!("http://{addr}")), Some(false)).unwrap();
        let err = s3.get_range("k", 4, 7, Duration::from_secs(5)).await.unwrap_err();
        assert_eq!(err.status, 502);
        assert!(err.message.contains("200 instead of 206"), "got: {err:?}");
    }
}
