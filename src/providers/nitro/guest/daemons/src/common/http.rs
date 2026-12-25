use crate::common::{ct_eq_str, hex_lower, hmac_sha256_bytes, is_http_token_byte, is_rfc1918_or_cgnat, is_valid_header_name, now_unix_secs, sha256_hex};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use serde_json::json;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::hash::Hash;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

pub const MAX_LINE_BYTES: usize = 8192;
pub const MAX_TRAILERS: usize = 64;
pub const DEFAULT_STREAM_CHUNK: usize = 65_536;
pub const GATEWAY_HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection", "keep-alive", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade",
];

pub fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

pub trait HttpHeaders {
    fn headers_slice(&self) -> &[(String, String)];
    fn header_first(&self, name: &str) -> Option<&str> {
        self.headers_slice().iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
    fn header_all(&self, name: &str) -> Vec<&str> {
        self.headers_slice().iter().filter(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str()).collect()
    }
    fn is_keep_alive(&self, is_http10: bool) -> bool {
        let conn = self.header_all("Connection").into_iter().map(|s| s.to_ascii_lowercase()).collect::<Vec<_>>().join(",");
        !conn.contains("close") && (!is_http10 || conn.contains("keep-alive"))
    }
}

pub struct ParsedHttpRequest {
    pub method: String,
    pub target: String,
    pub is_http10: bool,
    pub headers: Vec<(String, String)>,
    pub has_chunked: bool,
    pub content_length: Option<u64>,
}

impl HttpHeaders for ParsedHttpRequest {
    fn headers_slice(&self) -> &[(String, String)] { &self.headers }
}

pub struct ParsedHttpResponse {
    pub status_line: String,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub has_chunked: bool,
    pub content_length: Option<u64>,
}

impl HttpHeaders for ParsedHttpResponse {
    fn headers_slice(&self) -> &[(String, String)] { &self.headers }
}

pub enum UpstreamConn {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl UpstreamConn {
    pub fn tcp_ref(&self) -> &TcpStream {
        match self {
            UpstreamConn::Plain(s) => s,
            UpstreamConn::Tls(s) => s.get_ref().0,
        }
    }

    pub fn peer_cert_sha256(&self) -> Option<String> {
        match self {
            UpstreamConn::Tls(s) => s.get_ref().1.peer_certificates().and_then(|c| c.first()).map(|c| sha256_hex(c.as_ref())),
            UpstreamConn::Plain(_) => None,
        }
    }

    pub fn is_idle_alive(&mut self) -> bool {
        if self.tcp_ref().take_error().ok().flatten().is_some() {
            return false;
        }
        let mut cx = Context::from_waker(Waker::noop());
        let mut probe = [0u8; 1];
        let mut read_buf = ReadBuf::new(&mut probe);
        matches!(Pin::new(self).poll_read(&mut cx, &mut read_buf), Poll::Pending)
    }
}

impl AsyncRead for UpstreamConn {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            UpstreamConn::Plain(s) => Pin::new(s).poll_read(cx, buf),
            UpstreamConn::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamConn {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match &mut *self {
            UpstreamConn::Plain(s) => Pin::new(s).poll_write(cx, buf),
            UpstreamConn::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            UpstreamConn::Plain(s) => Pin::new(s).poll_flush(cx),
            UpstreamConn::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            UpstreamConn::Plain(s) => Pin::new(s).poll_shutdown(cx),
            UpstreamConn::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

struct PoolEntry<M> {
    conn: UpstreamConn,
    meta: M,
    returned_at: Instant,
}

struct PoolInner<K, M> {
    buckets: HashMap<K, VecDeque<PoolEntry<M>>>,
    total: usize,
}

pub struct ConnPool<K, M = ()> {
    ttl: Duration,
    max_keys: usize,
    max_per_key: usize,
    max_total: usize,
    inner: Mutex<PoolInner<K, M>>,
    reuses: AtomicU64,
    misses: AtomicU64,
}

impl<K: Eq + Hash + Clone, M> ConnPool<K, M> {
    pub fn new(ttl: Duration, max_keys: usize, max_per_key: usize, max_total: usize) -> Self {
        Self {
            ttl,
            max_keys,
            max_per_key,
            max_total,
            inner: Mutex::new(PoolInner { buckets: HashMap::new(), total: 0 }),
            reuses: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    pub fn borrow_matching<F: FnMut(&M) -> bool>(&self, key: &K, mut accept: F) -> Option<(UpstreamConn, M)> {
        let now = Instant::now();
        let mut st = self.inner.lock().unwrap();
        let (mut found, mut popped, mut empty) = (None, 0usize, false);
        if let Some(q) = st.buckets.get_mut(key) {
            while let Some(mut e) = q.pop_back() {
                popped += 1;
                if now.duration_since(e.returned_at) < self.ttl && accept(&e.meta) && e.conn.is_idle_alive() {
                    found = Some((e.conn, e.meta));
                    break;
                }
            }
            empty = q.is_empty();
        }
        st.total = st.total.saturating_sub(popped);
        if empty {
            st.buckets.remove(key);
        }
        if found.is_some() {
            self.reuses.fetch_add(1, Ordering::Relaxed);
        }
        found
    }

    pub fn record_miss(&self) {
        self.misses.fetch_add(1, Ordering::Relaxed);
    }

    pub fn put(&self, key: K, meta: M, mut conn: UpstreamConn) {
        if !conn.is_idle_alive() {
            return;
        }
        let now = Instant::now();
        let mut st = self.inner.lock().unwrap();
        Self::prune_locked(&mut st, now, self.ttl);
        if !st.buckets.contains_key(&key) && st.buckets.len() >= self.max_keys {
            if let Some(old_k) = st.buckets.iter().filter_map(|(k, q)| q.front().map(|e| (k.clone(), e.returned_at))).min_by_key(|x| x.1).map(|x| x.0) {
                if let Some(q) = st.buckets.remove(&old_k) {
                    st.total = st.total.saturating_sub(q.len());
                }
            }
        }
        if st.total >= self.max_total {
            if let Some(old_k) = st.buckets.iter().filter_map(|(k, q)| q.front().map(|e| (k.clone(), e.returned_at))).min_by_key(|x| x.1).map(|x| x.0) {
                let mut empty = false;
                let mut ev = 0usize;
                if let Some(q) = st.buckets.get_mut(&old_k) {
                    ev = usize::from(q.pop_front().is_some());
                    empty = q.is_empty();
                }
                st.total = st.total.saturating_sub(ev);
                if empty {
                    st.buckets.remove(&old_k);
                }
            }
        }
        let ev_pk = {
            let q = st.buckets.entry(key).or_default();
            let ev = usize::from(q.len() >= self.max_per_key && q.pop_front().is_some());
            q.push_back(PoolEntry { conn, meta, returned_at: now });
            ev
        };
        st.total = st.total.saturating_sub(ev_pk) + 1;
    }

    pub fn evict_key(&self, key: &K) {
        let mut st = self.inner.lock().unwrap();
        if let Some(q) = st.buckets.remove(key) {
            st.total = st.total.saturating_sub(q.len());
        }
    }

    pub fn prune_expired(&self) {
        let mut st = self.inner.lock().unwrap();
        Self::prune_locked(&mut st, Instant::now(), self.ttl);
    }

    pub fn clear(&self) {
        let mut st = self.inner.lock().unwrap();
        st.buckets.clear();
        st.total = 0;
    }

    pub fn stats(&self) -> (u64, u64, u64) {
        let idle = self.inner.lock().unwrap().total as u64;
        (self.reuses.load(Ordering::Relaxed), self.misses.load(Ordering::Relaxed), idle)
    }

    fn prune_locked(st: &mut PoolInner<K, M>, now: Instant, ttl: Duration) {
        let mut expired = 0usize;
        st.buckets.retain(|_, q| {
            while q.front().is_some_and(|e| now.duration_since(e.returned_at) >= ttl) {
                q.pop_front();
                expired += 1;
            }
            !q.is_empty()
        });
        st.total = st.total.saturating_sub(expired);
    }
}

pub(crate) fn is_in_cluster_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || is_rfc1918_or_cgnat(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.is_loopback() || is_rfc1918_or_cgnat(v4);
            }
            v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00
        }
    }
}

fn connect_attempt_budgets(total: Duration) -> Vec<Duration> {
    let mut budgets = Vec::with_capacity(3);
    let mut used = Duration::ZERO;
    for step in [Duration::from_millis(150), Duration::from_millis(300)] {
        let rem = total.saturating_sub(used);
        if rem <= step {
            if !rem.is_zero() {
                budgets.push(rem);
            }
            return budgets;
        }
        budgets.push(step);
        used += step;
    }
    let rem = total.saturating_sub(used);
    if !rem.is_zero() {
        budgets.push(rem);
    }
    budgets
}

async fn connect_tcp_addr(addr: SocketAddr, attempt_to: Duration, label: &str) -> Result<TcpStream, String> {
    if is_in_cluster_ip(addr.ip()) && attempt_to > Duration::from_millis(200) {
        let deadline = tokio::time::Instant::now() + attempt_to;
        let budgets = connect_attempt_budgets(attempt_to);
        let mut last_err = format!("{label} connect timeout ({addr})");
        for budget in budgets {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                break;
            }
            match tokio::time::timeout(budget.min(rem), TcpStream::connect(addr)).await {
                Ok(Ok(tcp)) => return Ok(tcp),
                Ok(Err(e)) => return Err(format!("{label} connect failed ({addr}): {e}")),
                Err(_) => last_err = format!("{label} connect timeout ({addr})"),
            }
        }
        return Err(last_err);
    }
    match tokio::time::timeout(attempt_to, TcpStream::connect(addr)).await {
        Ok(Ok(tcp)) => Ok(tcp),
        Ok(Err(e)) => Err(format!("{label} connect failed ({addr}): {e}")),
        Err(_) => Err(format!("{label} connect timeout ({addr})")),
    }
}

pub async fn dial_upstream(
    host: &str,
    port: u16,
    pinned_ip: Option<IpAddr>,
    tls: Option<(&Arc<ClientConfig>, &str)>,
    timeout: Duration,
    label: &str,
) -> Result<UpstreamConn, String> {
    let deadline = tokio::time::Instant::now() + timeout;
    let addrs: Vec<SocketAddr> = match pinned_ip {
        Some(ip) => vec![SocketAddr::new(ip, port)],
        None => {
            let clean = host.trim_matches(|c| c == '[' || c == ']');
            if let Ok(ip) = clean.parse::<IpAddr>() {
                vec![SocketAddr::new(ip, port)]
            } else {
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                let resolved = tokio::time::timeout(rem, tokio::net::lookup_host((clean, port)))
                    .await
                    .map_err(|_| format!("{label} DNS timeout ({clean}:{port})"))?
                    .map_err(|e| format!("{label} DNS lookup failed ({clean}:{port}): {e}"))?;
                let list: Vec<SocketAddr> = resolved.collect();
                if list.is_empty() {
                    return Err(format!("{label} DNS returned no addresses for {clean}:{port}"));
                }
                list
            }
        }
    };
    let mut last_err = String::new();
    let mut connected: Option<TcpStream> = None;
    let total_addrs = addrs.len();
    for (idx, addr) in addrs.into_iter().enumerate() {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            if last_err.is_empty() {
                last_err = format!("{label} connect timeout ({addr})");
            }
            break;
        }
        let left = (total_addrs - idx) as u32;
        let attempt_to = (rem / left).max(Duration::from_millis(500)).min(rem);
        match connect_tcp_addr(addr, attempt_to, label).await {
            Ok(tcp) => {
                let _ = tcp.set_nodelay(true);
                connected = Some(tcp);
                break;
            }
            Err(e) => last_err = e,
        }
    }
    let Some(tcp) = connected else {
        return Err(last_err);
    };
    let Some((cfg, sni_host)) = tls else {
        return Ok(UpstreamConn::Plain(tcp));
    };
    let sni_clean = sni_host.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(sni_host);
    let sni = ServerName::try_from(sni_clean.to_string()).map_err(|_| format!("invalid {label} TLS host: {sni_host}"))?;
    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    let tls_stream = tokio::time::timeout(rem, TlsConnector::from(cfg.clone()).connect(sni, tcp))
        .await
        .map_err(|_| format!("{label} TLS handshake timeout"))?
        .map_err(|e| format!("{label} TLS handshake failed: {e}"))?;
    Ok(UpstreamConn::Tls(Box::new(tls_stream)))
}

pub async fn read_opt_timeout<R: AsyncRead + Unpin>(reader: &mut R, dst: &mut [u8], timeout: Option<Duration>) -> Result<usize, String> {
    if let Some(t) = timeout {
        tokio::time::timeout(t, reader.read(dst))
            .await
            .map_err(|_| "read timeout".to_string())?
            .map_err(|e| format!("read error: {e}"))
    } else {
        reader.read(dst).await.map_err(|e| format!("read error: {e}"))
    }
}

#[derive(Debug)]
pub enum BodyReadError {
    BadRequest(String),
    PayloadTooLarge(String),
    Custom(String),
    Io(String),
}

impl BodyReadError {
    pub fn into_string(self) -> String {
        match self {
            BodyReadError::BadRequest(s) | BodyReadError::PayloadTooLarge(s) | BodyReadError::Custom(s) | BodyReadError::Io(s) => s,
        }
    }
    pub fn http_status(&self) -> u16 {
        match self {
            BodyReadError::PayloadTooLarge(_) => 413,
            _ => 400,
        }
    }
}

async fn read_until_delim<R: AsyncRead + Unpin>(
    stream: &mut R,
    buf: &mut Vec<u8>,
    delim: &[u8],
    max_bytes: usize,
    label: &str,
    timeout: Option<Duration>,
) -> Result<usize, BodyReadError> {
    if let Some(pos) = find_subslice(buf, delim) {
        let end = pos + delim.len();
        return if end > max_bytes { Err(BodyReadError::BadRequest(format!("{label} too long"))) } else { Ok(end) };
    }
    let mut tmp = [0u8; 8192];
    let deadline = timeout.map(|t| tokio::time::Instant::now() + t);
    loop {
        if buf.len() > max_bytes {
            return Err(BodyReadError::BadRequest(format!("{label} too long")));
        }
        let rem = deadline.map(|dl| dl.saturating_duration_since(tokio::time::Instant::now()));
        if matches!(rem, Some(d) if d.is_zero()) {
            return Err(BodyReadError::Io(format!("timed out reading {label}")));
        }
        let n = read_opt_timeout(stream, &mut tmp, rem).await.map_err(BodyReadError::Io)?;
        if n == 0 {
            return if buf.is_empty() { Ok(0) } else { Err(BodyReadError::BadRequest(format!("connection closed inside {label}"))) };
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_subslice(buf, delim) {
            let end = pos + delim.len();
            return if end > max_bytes { Err(BodyReadError::BadRequest(format!("{label} too long"))) } else { Ok(end) };
        }
    }
}

pub async fn read_http_head_bytes<R: AsyncRead + Unpin>(
    stream: &mut R,
    buf: &mut Vec<u8>,
    max_head_bytes: usize,
    timeout: Option<Duration>,
) -> Result<usize, String> {
    read_until_delim(stream, buf, b"\r\n\r\n", max_head_bytes, "HTTP head", timeout)
        .await
        .map_err(BodyReadError::into_string)
}

async fn read_line_from_buf<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    timeout: Option<Duration>,
) -> Result<Vec<u8>, BodyReadError> {
    let end = read_until_delim(reader, buf, b"\n", MAX_LINE_BYTES, "chunk line", timeout).await?;
    Ok(if end == 0 { Vec::new() } else { buf.drain(..end).collect() })
}

fn parse_headers_and_framing(lines: std::str::Split<'_, &str>, label: &str) -> Result<(Vec<(String, String)>, bool, Option<u64>), String> {
    let mut headers = Vec::new();
    for line in lines {
        if line.contains('\r') || line.contains('\n') {
            return Err(format!("bare CR/LF in {label} header"));
        }
        let Some((k, v)) = line.split_once(':') else { return Err(format!("invalid {label} header syntax")) };
        if !is_valid_header_name(k) {
            return Err(format!("invalid {label} header name"));
        }
        headers.push((k.to_string(), v.trim_matches(|c| c == ' ' || c == '\t').to_string()));
    }
    let te_vals: Vec<&str> = headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case("Transfer-Encoding")).map(|(_, v)| v.as_str()).collect();
    let has_chunked = parse_transfer_encoding(&te_vals)?;
    let cl_vals: Vec<&str> = headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case("Content-Length")).map(|(_, v)| v.trim()).collect();
    if has_chunked && !cl_vals.is_empty() {
        return Err("conflicting Transfer-Encoding and Content-Length".into());
    }
    if cl_vals.len() > 1 {
        return Err("multiple Content-Length headers".into());
    }
    let content_length = match cl_vals.first() {
        Some(raw) if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) => return Err("invalid Content-Length header".into()),
        Some(raw) => Some(raw.parse::<u64>().map_err(|_| "invalid Content-Length header".to_string())?),
        None => None,
    };
    Ok((headers, has_chunked, content_length))
}

pub fn parse_transfer_encoding(vals: &[&str]) -> Result<bool, String> {
    if vals.is_empty() {
        return Ok(false);
    }
    let mut codings: Vec<String> = Vec::new();
    for h in vals {
        let parts: Vec<String> = h
            .split(',')
            .map(|t| t.trim().to_ascii_lowercase())
            .filter(|t| !t.is_empty())
            .collect();
        if parts.is_empty() {
            return Err("empty Transfer-Encoding header".into());
        }
        codings.extend(parts);
    }
    if codings != ["chunked"] {
        return Err("unsupported Transfer-Encoding".into());
    }
    Ok(true)
}

pub fn parse_and_validate_http_request(head_bytes: &[u8], require_host_on_11: bool) -> Result<ParsedHttpRequest, String> {
    if head_bytes.len() < 4 || !head_bytes.ends_with(b"\r\n\r\n") {
        return Err("invalid HTTP head terminator".into());
    }
    let raw_str: String = head_bytes[..head_bytes.len() - 4].iter().map(|&b| b as char).collect();
    let mut lines = raw_str.split("\r\n");
    let first = lines.next().filter(|s| !s.is_empty()).ok_or_else(|| "empty HTTP start line".to_string())?;
    if first.contains('\r') || first.contains('\n') {
        return Err("bare CR/LF in HTTP start line".into());
    }
    let parts: Vec<&str> = first.split(' ').collect();
    if parts.len() != 3 {
        return Err("malformed request line".into());
    }
    let (method, target, version) = (parts[0], parts[1], parts[2]);
    if method.is_empty()
        || !method.bytes().all(is_http_token_byte)
        || target.is_empty()
        || (version != "HTTP/1.1" && version != "HTTP/1.0")
        || target.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err("malformed request line".into());
    }
    if method.eq_ignore_ascii_case("CONNECT") {
        return Err("CONNECT not permitted".into());
    }
    let (headers, has_chunked, content_length) = parse_headers_and_framing(lines, "HTTP")?;
    let is_http10 = version == "HTTP/1.0";
    let host_count = headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case("Host")).count();
    if host_count > 1 || (require_host_on_11 && !is_http10 && host_count != 1) {
        return Err("invalid or duplicate Host header".into());
    }
    Ok(ParsedHttpRequest { method: method.into(), target: target.into(), is_http10, headers, has_chunked, content_length })
}

pub fn parse_http_status_and_headers(head_bytes: &[u8]) -> Result<ParsedHttpResponse, String> {
    if head_bytes.len() < 4 || !head_bytes.ends_with(b"\r\n\r\n") {
        return Err("invalid HTTP response head".into());
    }
    let raw_str: String = head_bytes[..head_bytes.len() - 4].iter().map(|&b| b as char).collect();
    let mut lines = raw_str.split("\r\n");
    let first = lines.next().filter(|s| !s.is_empty()).ok_or_else(|| "empty HTTP status line".to_string())?;
    if first.contains('\r') || first.contains('\n') {
        return Err("bare CR/LF in HTTP status line".into());
    }
    let mut parts = first.splitn(3, ' ');
    let version = parts.next().unwrap_or("");
    let code_str = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") || code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("malformed HTTP status line: {first}"));
    }
    let status = code_str.parse::<u16>().map_err(|_| format!("invalid HTTP status code: {code_str}"))?;
    if !(100..=599).contains(&status) {
        return Err(format!("HTTP status code out of range: {status}"));
    }
    let (headers, has_chunked, content_length) = parse_headers_and_framing(lines, "upstream")?;
    Ok(ParsedHttpResponse { status_line: first.into(), status, headers, has_chunked, content_length })
}

pub fn connection_nominated_headers(headers: &[(String, String)]) -> HashSet<String> {
    headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("Connection"))
        .flat_map(|(_, v)| v.split(','))
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|tok| !tok.is_empty() && tok != "keep-alive" && tok != "close")
        .collect()
}

pub fn precheck_admin_headers(ts_header: Option<&str>, sig_header: Option<&str>, window_secs: f64) -> Result<(), String> {
    let (Some(ts_raw), Some(sig_raw)) = (ts_header, sig_header) else {
        return Err("missing auth headers".into());
    };
    if sig_raw.trim().is_empty() {
        return Err("missing auth headers".into());
    }
    let ts_val: f64 = ts_raw.trim().parse().map_err(|_| "invalid timestamp".to_string())?;
    if !ts_val.is_finite() {
        return Err("invalid timestamp".into());
    }
    if (now_unix_secs() - ts_val).abs() > window_secs {
        return Err("timestamp outside allowed window".into());
    }
    Ok(())
}

pub fn verify_admin_hmac(
    key: &[u8],
    method: &str,
    path_with_query: &str,
    raw_body: &[u8],
    ts_header: Option<&str>,
    sig_header: Option<&str>,
    window_secs: f64,
) -> Result<(), String> {
    precheck_admin_headers(ts_header, sig_header, window_secs)?;
    let ts_str = ts_header.unwrap().trim();
    let sig_lc = sig_header.unwrap().trim().to_ascii_lowercase();
    let canonical = format!("{}\n{path_with_query}\n{ts_str}\n{}", method.to_ascii_uppercase(), sha256_hex(raw_body));
    let expected = hex_lower(&hmac_sha256_bytes(key, canonical.as_bytes()));
    if !ct_eq_str(&sig_lc, &expected) {
        return Err("invalid signature".into());
    }
    Ok(())
}

pub async fn read_next_http_request<W: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut W,
    buf: &mut Vec<u8>,
    max_head_bytes: usize,
) -> Option<ParsedHttpRequest> {
    let head_end = read_http_head_bytes(stream, buf, max_head_bytes, Some(Duration::from_secs(30))).await.ok()?;
    if head_end == 0 {
        return None;
    }
    match parse_and_validate_http_request(&buf[..head_end], false) {
        Ok(r) => {
            buf.drain(..head_end);
            Some(r)
        }
        Err(e) => {
            let _ = send_json(stream, 400, json!({ "error": e }), true).await;
            None
        }
    }
}

pub async fn read_signed_body<W: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut W,
    buf: &mut Vec<u8>,
    req: &ParsedHttpRequest,
    hmac_key: &[u8],
    max_body: usize,
    window_secs: f64,
    skip_body: bool,
) -> Option<Vec<u8>> {
    let (ts_hdr, sig_hdr) = (req.header_first("X-Sbx-Timestamp"), req.header_first("X-Sbx-Signature"));
    if let Err(err) = precheck_admin_headers(ts_hdr, sig_hdr, window_secs) {
        let _ = send_json(stream, 401, json!({ "error": err }), true).await;
        return None;
    }
    let raw_body = if skip_body {
        Vec::new()
    } else {
        match read_body_bytes(stream, buf, req, max_body, Duration::from_secs(60)).await {
            Ok(b) => b,
            Err(BodyReadError::Io(_)) => return None,
            Err(e) => {
                let st = e.http_status();
                let _ = send_json(stream, st, json!({ "error": e.into_string() }), true).await;
                return None;
            }
        }
    };
    if let Err(err) = verify_admin_hmac(hmac_key, &req.method, &req.target, &raw_body, ts_hdr, sig_hdr, window_secs) {
        let _ = send_json(stream, 401, json!({ "error": err }), true).await;
        return None;
    }
    Some(raw_body)
}

pub fn parse_url_query_map(target: &str) -> (&str, HashMap<String, Vec<String>>) {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    if !query.is_empty() {
        for (k, v) in form_urlencoded::parse(query.as_bytes()) {
            map.entry(k.into_owned()).or_default().push(v.into_owned());
        }
    }
    (path, map)
}

pub fn status_reason(code: u16) -> &'static str {
    match code {
        200 => "OK", 201 => "Created", 202 => "Accepted", 204 => "No Content", 206 => "Partial Content",
        400 => "Bad Request", 401 => "Unauthorized", 403 => "Forbidden", 404 => "Not Found",
        405 => "Method Not Allowed", 409 => "Conflict", 410 => "Gone", 411 => "Length Required",
        412 => "Precondition Failed", 413 => "Payload Too Large", 416 => "Range Not Satisfiable",
        421 => "Misdirected Request", 429 => "Too Many Requests",
        500 => "Internal Server Error", 501 => "Not Implemented", 502 => "Bad Gateway",
        503 => "Service Unavailable", 504 => "Gateway Timeout", 507 => "Insufficient Storage",
        _ => "Error",
    }
}

pub fn format_http_head<K: AsRef<str>, V: AsRef<str>>(start_line: &str, headers: &[(K, V)]) -> Vec<u8> {
    let mut s = String::with_capacity(start_line.len() + headers.len() * 32 + 4);
    s.push_str(start_line);
    s.push_str("\r\n");
    for (k, v) in headers {
        s.push_str(k.as_ref());
        s.push_str(": ");
        s.push_str(v.as_ref());
        s.push_str("\r\n");
    }
    s.push_str("\r\n");
    s.into_bytes()
}

pub async fn send_response_with_headers<W: AsyncWrite + Unpin>(
    writer: &mut W,
    status: u16,
    body: &[u8],
    content_type: &str,
    extra_headers: &[(&str, &str)],
    close: bool,
) -> io::Result<()> {
    let cl = body.len().to_string();
    let conn = if close { "close" } else { "keep-alive" };
    let mut hdrs: Vec<(&str, &str)> = Vec::with_capacity(3 + extra_headers.len());
    hdrs.push(("Content-Type", content_type));
    hdrs.push(("Content-Length", cl.as_str()));
    let mut has_connection = false;
    for &(k, v) in extra_headers {
        if k.eq_ignore_ascii_case("connection") {
            has_connection = true;
        }
        hdrs.push((k, v));
    }
    if !has_connection {
        hdrs.push(("Connection", conn));
    }
    let head = format_http_head(&format!("HTTP/1.1 {status} {}", status_reason(status)), &hdrs);
    writer.write_all(&head).await?;
    if !body.is_empty() {
        writer.write_all(body).await?;
    }
    writer.flush().await
}

pub async fn send_response<W: AsyncWrite + Unpin>(writer: &mut W, status: u16, body: &[u8], content_type: &str, close: bool) -> io::Result<()> {
    send_response_with_headers(writer, status, body, content_type, &[], close).await
}

pub async fn send_json_with_headers<W: AsyncWrite + Unpin>(
    writer: &mut W,
    status: u16,
    obj: serde_json::Value,
    extra_headers: &[(&str, &str)],
    close: bool,
) -> io::Result<()> {
    let body = serde_json::to_vec(&obj).unwrap_or_else(|_| b"{}".to_vec());
    send_response_with_headers(writer, status, &body, "application/json", extra_headers, close).await
}

pub async fn send_json<W: AsyncWrite + Unpin>(writer: &mut W, status: u16, obj: serde_json::Value, close: bool) -> io::Result<()> {
    send_json_with_headers(writer, status, obj, &[], close).await
}

pub async fn send_head_status<W: AsyncWrite + Unpin>(writer: &mut W, status: u16, headers: &[(&str, &str)], close: bool) -> io::Result<()> {
    let mut all: Vec<(&str, &str)> = if headers.is_empty() { vec![("Content-Length", "0")] } else { headers.to_vec() };
    if close {
        all.push(("Connection", "close"));
    }
    let head = format_http_head(&format!("HTTP/1.1 {status} {}", status_reason(status)), &all);
    writer.write_all(&head).await?;
    writer.flush().await
}

async fn read_exact_from_buf<R: AsyncRead + Unpin>(reader: &mut R, buf: &mut Vec<u8>, count: usize, timeout: Option<Duration>) -> Result<Vec<u8>, BodyReadError> {
    let mut out = Vec::with_capacity(count);
    let take = buf.len().min(count);
    if take > 0 {
        out.extend(buf.drain(..take));
    }
    let deadline = timeout.map(|t| tokio::time::Instant::now() + t);
    let mut tmp = vec![0u8; DEFAULT_STREAM_CHUNK.min(count.max(1))];
    while out.len() < count {
        let rem = deadline.map(|dl| dl.saturating_duration_since(tokio::time::Instant::now()));
        if matches!(rem, Some(d) if d.is_zero()) {
            return Err(BodyReadError::Io("timed out reading body".into()));
        }
        let need = (count - out.len()).min(tmp.len());
        let n = read_opt_timeout(reader, &mut tmp[..need], rem).await.map_err(BodyReadError::Io)?;
        if n == 0 {
            return Err(BodyReadError::BadRequest("unexpected EOF inside body".into()));
        }
        out.extend_from_slice(&tmp[..n]);
    }
    Ok(out)
}

fn parse_chunk_size_line(line: &[u8]) -> Result<u64, BodyReadError> {
    if !line.ends_with(b"\r\n") {
        return Err(BodyReadError::BadRequest("missing CRLF on chunk size line".into()));
    }
    let no_crlf = &line[..line.len() - 2];
    if no_crlf.contains(&b'\r') || no_crlf.contains(&b'\0') {
        return Err(BodyReadError::BadRequest("bare CR/NUL in chunk size line".into()));
    }
    let semi = no_crlf.iter().position(|&b| b == b';').unwrap_or(no_crlf.len());
    let raw_sz = &no_crlf[..semi];
    let s = std::str::from_utf8(raw_sz)
        .map_err(|_| BodyReadError::BadRequest("invalid chunk size".into()))?
        .trim_matches(|c| c == ' ' || c == '\t');
    if s.is_empty() || s.len() > 16 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(BodyReadError::BadRequest("invalid chunk size".into()));
    }
    u64::from_str_radix(s, 16).map_err(|_| BodyReadError::BadRequest("invalid chunk size".into()))
}

fn validate_chunk_trailer_line(tr: &[u8]) -> Result<(), String> {
    let body = &tr[..tr.len() - 2];
    if body.contains(&b'\r') || body.contains(&b'\0') {
        return Err("bare CR/NUL in chunk trailer".into());
    }
    let Some(colon) = body.iter().position(|&b| b == b':') else {
        return Err("malformed chunk trailer".into());
    };
    let name = std::str::from_utf8(&body[..colon]).map_err(|_| "invalid chunk trailer name".to_string())?;
    if name.is_empty() || !name.bytes().all(is_http_token_byte) {
        return Err("invalid chunk trailer name".into());
    }
    if name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("host")
        || name.eq_ignore_ascii_case("trailer")
    {
        return Err(format!("forbidden framing trailer: {name}"));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn stream_decoded_body<R, E, F>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    has_chunked: bool,
    content_length: Option<u64>,
    max_bytes: Option<u64>,
    step_bytes: usize,
    timeout: Option<Duration>,
    eof_if_unsized: bool,
    mut on_chunk: F,
) -> Result<u64, BodyReadError>
where
    R: AsyncRead + Unpin,
    E: Into<BodyReadError>,
    F: FnMut(&[u8], Option<u64>) -> Result<(), E>,
{
    let mut total: u64 = 0;
    let mut tmp = vec![0u8; step_bytes.max(1024)];
    if has_chunked {
        loop {
            let line = read_line_from_buf(reader, buf, timeout).await?;
            if line.is_empty() {
                return Err(BodyReadError::BadRequest("unexpected EOF in chunked body".into()));
            }
            let size = parse_chunk_size_line(&line)?;
            if size == 0 {
                for _ in 0..=MAX_TRAILERS {
                    let tr = read_line_from_buf(reader, buf, timeout).await?;
                    if tr.is_empty() || !tr.ends_with(b"\r\n") {
                        return Err(BodyReadError::BadRequest("invalid chunk trailers".into()));
                    }
                    if tr == b"\r\n" {
                        return Ok(total);
                    }
                    validate_chunk_trailer_line(&tr).map_err(BodyReadError::BadRequest)?;
                }
                return Err(BodyReadError::BadRequest("too many chunk trailers".into()));
            }
            if max_bytes.is_some_and(|lim| total.saturating_add(size) > lim) {
                return Err(BodyReadError::PayloadTooLarge("body too large".into()));
            }
            let mut rem = size;
            while rem > 0 {
                if !buf.is_empty() {
                    let take = rem.min(step_bytes as u64).min(buf.len() as u64) as usize;
                    let chunk: Vec<u8> = buf.drain(..take).collect();
                    total += take as u64;
                    on_chunk(&chunk, None).map_err(Into::into)?;
                    rem -= take as u64;
                } else {
                    let want = rem.min(tmp.len() as u64) as usize;
                    let n = read_opt_timeout(reader, &mut tmp[..want], timeout).await.map_err(BodyReadError::Io)?;
                    if n == 0 {
                        return Err(BodyReadError::BadRequest("unexpected EOF inside chunk data".into()));
                    }
                    total += n as u64;
                    on_chunk(&tmp[..n], None).map_err(Into::into)?;
                    rem -= n as u64;
                }
            }
            if read_exact_from_buf(reader, buf, 2, timeout).await? != b"\r\n" {
                return Err(BodyReadError::BadRequest("missing CRLF after chunk".into()));
            }
        }
    }

    if let Some(cl) = content_length {
        if max_bytes.is_some_and(|lim| cl > lim) {
            return Err(BodyReadError::PayloadTooLarge("body too large".into()));
        }
        on_chunk(&[], Some(cl)).map_err(Into::into)?;
        let mut rem = cl;
        while rem > 0 {
            if !buf.is_empty() {
                let take = rem.min(step_bytes as u64).min(buf.len() as u64) as usize;
                let chunk: Vec<u8> = buf.drain(..take).collect();
                total += take as u64;
                on_chunk(&chunk, None).map_err(Into::into)?;
                rem -= take as u64;
            } else {
                let want = rem.min(tmp.len() as u64) as usize;
                let n = read_opt_timeout(reader, &mut tmp[..want], timeout).await.map_err(BodyReadError::Io)?;
                if n == 0 {
                    return Err(BodyReadError::BadRequest("unexpected EOF inside body".into()));
                }
                total += n as u64;
                on_chunk(&tmp[..n], None).map_err(Into::into)?;
                rem -= n as u64;
            }
        }
        return Ok(total);
    }

    if eof_if_unsized {
        if !buf.is_empty() {
            let drained = std::mem::take(buf);
            if max_bytes.is_some_and(|lim| drained.len() as u64 > lim) {
                return Err(BodyReadError::PayloadTooLarge("body too large".into()));
            }
            total += drained.len() as u64;
            on_chunk(&drained, None).map_err(Into::into)?;
        }
        loop {
            let n = read_opt_timeout(reader, &mut tmp, timeout).await.map_err(BodyReadError::Io)?;
            if n == 0 {
                break;
            }
            let next = total.saturating_add(n as u64);
            if max_bytes.is_some_and(|lim| next > lim) {
                return Err(BodyReadError::PayloadTooLarge("body too large".into()));
            }
            on_chunk(&tmp[..n], None).map_err(Into::into)?;
            total = next;
        }
    }
    Ok(total)
}

pub async fn read_body_bytes<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    req: &ParsedHttpRequest,
    max_bytes: usize,
    timeout: Duration,
) -> Result<Vec<u8>, BodyReadError> {
    let mut out = Vec::new();
    stream_decoded_body(reader, buf, req.has_chunked, req.content_length, Some(max_bytes as u64), DEFAULT_STREAM_CHUNK, Some(timeout), false, |chunk, _| -> Result<(), BodyReadError> {
        out.extend_from_slice(chunk);
        Ok(())
    }).await?;
    Ok(out)
}

pub async fn copy_exactly<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    writer: &mut W,
    mut count: u64,
    timeout: Option<Duration>,
) -> Result<(), String> {
    if count == 0 {
        return Ok(());
    }
    if !buf.is_empty() {
        let take = count.min(buf.len() as u64) as usize;
        writer.write_all(&buf[..take]).await.map_err(|e| format!("write error: {e}"))?;
        writer.flush().await.map_err(|e| format!("flush error: {e}"))?;
        buf.drain(..take);
        count -= take as u64;
    }
    let mut tmp = vec![0u8; DEFAULT_STREAM_CHUNK];
    while count > 0 {
        let want = count.min(tmp.len() as u64) as usize;
        let n = read_opt_timeout(reader, &mut tmp[..want], timeout).await?;
        if n == 0 {
            return Err("unexpected EOF inside body".into());
        }
        writer.write_all(&tmp[..n]).await.map_err(|e| format!("write error: {e}"))?;
        writer.flush().await.map_err(|e| format!("flush error: {e}"))?;
        count -= n as u64;
    }
    Ok(())
}

/// `trailers` is set when some came after the last chunk.
pub async fn copy_chunked<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    writer: &mut W,
    timeout: Option<Duration>,
    trailers: &mut bool,
) -> Result<(), String> {
    let io_to = timeout.unwrap_or(Duration::from_secs(600));
    loop {
        let line = read_line_from_buf(reader, buf, Some(io_to)).await.map_err(BodyReadError::into_string)?;
        if line.is_empty() {
            return Err("unexpected EOF inside chunked body".into());
        }
        let size = parse_chunk_size_line(&line).map_err(BodyReadError::into_string)?;
        let canon = format!("{size:x}\r\n");
        writer.write_all(canon.as_bytes()).await.map_err(|e| format!("write error: {e}"))?;
        if size == 0 {
            for _ in 0..=MAX_TRAILERS {
                let tr = read_line_from_buf(reader, buf, Some(io_to)).await.map_err(BodyReadError::into_string)?;
                if tr.is_empty() || !tr.ends_with(b"\r\n") {
                    return Err("invalid chunk trailers".into());
                }
                if tr == b"\r\n" {
                    writer.write_all(&tr).await.map_err(|e| format!("write error: {e}"))?;
                    writer.flush().await.map_err(|e| format!("flush error: {e}"))?;
                    return Ok(());
                }
                validate_chunk_trailer_line(&tr)?;
                *trailers = true;
                writer.write_all(&tr).await.map_err(|e| format!("write error: {e}"))?;
            }
            return Err("too many chunk trailers".into());
        }
        copy_exactly(reader, buf, writer, size, timeout).await?;
        let crlf = read_exact_from_buf(reader, buf, 2, Some(io_to)).await.map_err(BodyReadError::into_string)?;
        if crlf != b"\r\n" {
            return Err("missing CRLF after chunk".into());
        }
        writer.write_all(&crlf).await.map_err(|e| format!("write error: {e}"))?;
        writer.flush().await.map_err(|e| format!("flush error: {e}"))?;
    }
}

pub async fn read_non100_response_head<R: AsyncRead + Unpin>(
    up_reader: &mut R,
    up_buf: &mut Vec<u8>,
    max_head_bytes: usize,
    head_timeout: Option<Duration>,
) -> Result<Option<ParsedHttpResponse>, String> {
    read_response_head_noting(up_reader, up_buf, max_head_bytes, head_timeout, &mut false).await
}

/// `read_non100_response_head`, which also says whether it passed over a 1xx answer.
pub async fn read_response_head_noting<R: AsyncRead + Unpin>(
    up_reader: &mut R,
    up_buf: &mut Vec<u8>,
    max_head_bytes: usize,
    head_timeout: Option<Duration>,
    interim: &mut bool,
) -> Result<Option<ParsedHttpResponse>, String> {
    loop {
        let head_end = read_http_head_bytes(up_reader, up_buf, max_head_bytes, head_timeout).await?;
        if head_end == 0 {
            return Ok(None);
        }
        let resp = parse_http_status_and_headers(&up_buf[..head_end])?;
        up_buf.drain(..head_end);
        if !(100..200).contains(&resp.status) || resp.status == 101 {
            return Ok(Some(resp));
        }
        *interim = true;
    }
}

pub async fn stream_parsed_http_response<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    method: &str,
    parsed: &ParsedHttpResponse,
    extra_headers: &[(&str, &str)],
    up_reader: &mut R,
    up_buf: &mut Vec<u8>,
    client_writer: &mut W,
    body_timeout: Option<Duration>,
) -> Result<(bool, bool), String> {
    stream_response_noting(method, parsed, extra_headers, up_reader, up_buf, client_writer, body_timeout, &mut false).await
}

/// `stream_parsed_http_response`, which also says whether trailers came after the body.
#[allow(clippy::too_many_arguments)]
pub async fn stream_response_noting<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    method: &str,
    parsed: &ParsedHttpResponse,
    extra_headers: &[(&str, &str)],
    up_reader: &mut R,
    up_buf: &mut Vec<u8>,
    client_writer: &mut W,
    body_timeout: Option<Duration>,
    trailers: &mut bool,
) -> Result<(bool, bool), String> {
    let mut drop_headers: HashSet<String> = GATEWAY_HOP_BY_HOP_HEADERS.iter().map(|s| (*s).to_string()).collect();
    drop_headers.extend(connection_nominated_headers(&parsed.headers));
    let no_body = method.eq_ignore_ascii_case("HEAD") || (100..200).contains(&parsed.status) || parsed.status == 204 || parsed.status == 304;
    let is_chunked = !no_body && parsed.has_chunked;
    let cl_len = parsed.content_length;
    let is_http10 = parsed.status_line.starts_with("HTTP/1.0");
    let mut keep_alive = parsed.is_keep_alive(is_http10);

    let mut out_headers = Vec::with_capacity(parsed.headers.len() + extra_headers.len() + 1);
    let mut emitted_te = false;
    for (k, v) in &parsed.headers {
        let kl = k.to_ascii_lowercase();
        if kl == "transfer-encoding" && is_chunked {
            if !emitted_te {
                out_headers.push((k.clone(), "chunked".to_string()));
                emitted_te = true;
            }
        } else if !drop_headers.contains(&kl) {
            out_headers.push((k.clone(), v.clone()));
        }
    }
    for &(k, v) in extra_headers {
        let kl = k.to_ascii_lowercase();
        if !drop_headers.contains(&kl) && kl != "connection" {
            out_headers.push((k.to_string(), v.to_string()));
        }
    }
    if !no_body && !is_chunked && cl_len.is_none() {
        keep_alive = false;
        out_headers.push(("Connection".into(), "close".into()));
    } else if !keep_alive {
        out_headers.push(("Connection".into(), "close".into()));
    }

    let head = format_http_head(&parsed.status_line, &out_headers);
    client_writer.write_all(&head).await.map_err(|e| format!("client write error: {e}"))?;
    client_writer.flush().await.map_err(|e| format!("client flush error: {e}"))?;

    if no_body {
        return Ok((keep_alive, keep_alive && up_buf.is_empty()));
    }
    if is_chunked {
        copy_chunked(up_reader, up_buf, client_writer, body_timeout, trailers).await?;
        return Ok((keep_alive, keep_alive && up_buf.is_empty()));
    }
    if let Some(n) = cl_len {
        copy_exactly(up_reader, up_buf, client_writer, n, body_timeout).await?;
        return Ok((keep_alive, keep_alive && up_buf.is_empty()));
    }
    if !up_buf.is_empty() {
        client_writer.write_all(up_buf).await.map_err(|e| format!("client write error: {e}"))?;
        client_writer.flush().await.map_err(|e| format!("client flush error: {e}"))?;
        up_buf.clear();
    }
    let mut tmp = vec![0u8; DEFAULT_STREAM_CHUNK];
    loop {
        let n = read_opt_timeout(up_reader, &mut tmp, body_timeout).await?;
        if n == 0 {
            break;
        }
        client_writer.write_all(&tmp[..n]).await.map_err(|e| format!("client write error: {e}"))?;
        client_writer.flush().await.map_err(|e| format!("client flush error: {e}"))?;
    }
    Ok((false, false))
}

#[derive(Debug)]
struct NoCertVerify;

impl ServerCertVerifier for NoCertVerify {
    fn verify_server_cert(&self, _: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256, SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384, SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512, SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256, SignatureScheme::RSA_PSS_SHA384, SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

pub fn load_pem_certs_into(path: &Path, store: &mut RootCertStore) -> io::Result<()> {
    let mut reader = io::BufReader::new(fs::File::open(path)?);
    for cert in rustls_pemfile::certs(&mut reader) {
        let _ = store.add(cert.map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?);
    }
    Ok(())
}

pub fn build_tls_client_config(cafile: Option<&str>, skip_verify: bool) -> Result<ClientConfig, String> {
    let mut cfg = if skip_verify {
        ClientConfig::builder().dangerous().with_custom_certificate_verifier(Arc::new(NoCertVerify)).with_no_client_auth()
    } else {
        let mut store = RootCertStore::empty();
        if let Some(path) = cafile {
            load_pem_certs_into(Path::new(path), &mut store).map_err(|e| format!("failed to load CA {path}: {e}"))?;
            if store.is_empty() {
                return Err(format!("no valid CA certificates found in {path}"));
            }
        } else {
            store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            if Path::new("/etc/ssl/certs/ca-certificates.crt").is_file() {
                let _ = load_pem_certs_into(Path::new("/etc/ssl/certs/ca-certificates.crt"), &mut store);
            }
        }
        ClientConfig::builder().with_root_certificates(store).with_no_client_auth()
    };
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

/// Incremental HTTP/1.1 body decoder supporting fixed Content-Length, Transfer-Encoding: chunked
/// (with strict hex/OWS/CRLF and bare CR/NUL validation plus a total line deadline), and
/// close-delimited response bodies.
pub struct FramedBodyReader<'a, R> {
    reader: &'a mut R,
    buf: &'a mut Vec<u8>,
    chunked: bool,
    remaining_cl: Option<u64>,
    chunk_rem: u64,
    need_crlf: bool,
    done: bool,
    timeout: Duration,
}

impl<'a, R: AsyncRead + Unpin> FramedBodyReader<'a, R> {
    pub fn new(
        reader: &'a mut R,
        buf: &'a mut Vec<u8>,
        chunked: bool,
        content_length: Option<u64>,
        timeout: Duration,
    ) -> Self {
        let done = !chunked && content_length == Some(0);
        Self {
            reader,
            buf,
            chunked,
            remaining_cl: if chunked { None } else { content_length },
            chunk_rem: 0,
            need_crlf: false,
            done,
            timeout,
        }
    }

    async fn read_line(&mut self) -> Result<Vec<u8>, String> {
        let deadline = tokio::time::Instant::now() + self.timeout;
        let mut tmp = [0u8; 4096];
        loop {
            if let Some(pos) = find_subslice(self.buf, b"\n") {
                let end = pos + 1;
                if end > 8192 {
                    return Err("chunk line too long".into());
                }
                return Ok(self.buf.drain(..end).collect());
            }
            if self.buf.len() > 8192 {
                return Err("chunk line too long".into());
            }
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                return Err("timed out reading chunk line".into());
            }
            let n = tokio::time::timeout(rem, self.reader.read(&mut tmp))
                .await
                .map_err(|_| "timed out reading chunk line".to_string())?
                .map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("unexpected EOF in chunked body".into());
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
    }

    async fn read_exact_2(&mut self) -> Result<[u8; 2], String> {
        let deadline = tokio::time::Instant::now() + self.timeout;
        while self.buf.len() < 2 {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                return Err("timed out reading chunk CRLF".into());
            }
            let mut tmp = [0u8; 64];
            let n = tokio::time::timeout(rem, self.reader.read(&mut tmp))
                .await
                .map_err(|_| "timed out reading chunk CRLF".to_string())?
                .map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("unexpected EOF after chunk".into());
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
        Ok([self.buf.remove(0), self.buf.remove(0)])
    }

    pub async fn next_chunk(&mut self, max_len: usize) -> Result<Option<Vec<u8>>, String> {
        let max_len = max_len.max(1);
        if self.done {
            return Ok(None);
        }
        if !self.chunked {
            let want = match self.remaining_cl {
                Some(cl) => cl.min(max_len as u64) as usize,
                None => max_len,
            };
            let out = if !self.buf.is_empty() {
                let take = want.min(self.buf.len());
                self.buf.drain(..take).collect::<Vec<u8>>()
            } else {
                let mut tmp = vec![0u8; want];
                let n = tokio::time::timeout(self.timeout, self.reader.read(&mut tmp))
                    .await
                    .map_err(|_| "timed out reading body".to_string())?
                    .map_err(|e| e.to_string())?;
                if n == 0 {
                    return if self.remaining_cl.is_some() {
                        Err("unexpected EOF inside body".into())
                    } else {
                        self.done = true;
                        Ok(None)
                    };
                }
                tmp.truncate(n);
                tmp
            };
            if let Some(ref mut rem) = self.remaining_cl {
                *rem = rem.saturating_sub(out.len() as u64);
                if *rem == 0 {
                    self.done = true;
                }
            }
            return Ok(Some(out));
        }

        loop {
            if self.need_crlf {
                let crlf = self.read_exact_2().await?;
                if crlf != *b"\r\n" {
                    return Err("missing CRLF after chunk".into());
                }
                self.need_crlf = false;
            }
            if self.chunk_rem == 0 {
                let line = self.read_line().await?;
                let sz = parse_chunk_size_line(&line).map_err(BodyReadError::into_string)?;
                if sz == 0 {
                    for _ in 0..=MAX_TRAILERS {
                        let tr = self.read_line().await?;
                        if !tr.ends_with(b"\r\n") {
                            return Err("invalid chunk trailers".into());
                        }
                        if tr == b"\r\n" {
                            self.done = true;
                            return Ok(None);
                        }
                        validate_chunk_trailer_line(&tr)?;
                    }
                    return Err("too many chunk trailers".into());
                }
                self.chunk_rem = sz;
            }
            let want = self.chunk_rem.min(max_len as u64) as usize;
            let out = if !self.buf.is_empty() {
                let take = want.min(self.buf.len());
                self.buf.drain(..take).collect::<Vec<u8>>()
            } else {
                let mut tmp = vec![0u8; want];
                let n = tokio::time::timeout(self.timeout, self.reader.read(&mut tmp))
                    .await
                    .map_err(|_| "timed out reading chunk data".to_string())?
                    .map_err(|e| e.to_string())?;
                if n == 0 {
                    return Err("unexpected EOF inside chunk data".into());
                }
                tmp.truncate(n);
                tmp
            };
            self.chunk_rem -= out.len() as u64;
            if self.chunk_rem == 0 {
                self.need_crlf = true;
            }
            return Ok(Some(out));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{duplex, AsyncWriteExt};

    #[test]
    fn strict_status_line_and_chunk_trailers() {
        assert!(parse_http_status_and_headers(b"GARBAGE\r\n\r\n").is_err());
        assert!(parse_http_status_and_headers(b"HTTP/1.1 abc OK\r\n\r\n").is_err());
        assert!(parse_http_status_and_headers(b"HTTP/2 200 OK\r\n\r\n").is_err());
        let ok = parse_http_status_and_headers(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").unwrap();
        assert_eq!(ok.status, 200);
        assert!(validate_chunk_trailer_line(b"X-Checksum: abc\r\n").is_ok());
        assert!(validate_chunk_trailer_line(b"Content-Length: 99\r\n").is_err());
        assert!(validate_chunk_trailer_line(b"Transfer-Encoding: chunked\r\n").is_err());
        assert!(validate_chunk_trailer_line(b"X-Bad\rSmug: 1\r\n").is_err());
    }

    #[tokio::test]
    async fn skips_interim_1xx_except_101() {
        let (mut w, mut r) = duplex(4096);
        w.write_all(b"HTTP/1.1 103 Early Hints\r\nLink: </a.js>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi").await.unwrap();
        let mut buf = Vec::new();
        let resp = read_non100_response_head(&mut r, &mut buf, 8192, Some(Duration::from_secs(2))).await.unwrap().unwrap();
        assert_eq!(resp.status, 200);

        let (mut w2, mut r2) = duplex(4096);
        w2.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n").await.unwrap();
        let mut buf2 = Vec::new();
        let resp2 = read_non100_response_head(&mut r2, &mut buf2, 8192, Some(Duration::from_secs(2))).await.unwrap().unwrap();
        assert_eq!(resp2.status, 101);
    }

    #[tokio::test]
    async fn chunk_size_rejects_bare_cr_nul_and_framed_reader_detects_truncation() {
        assert!(parse_chunk_size_line(b"4;ext=a\rb\r\n").is_err());
        assert!(parse_chunk_size_line(b"4;ext=a\0b\r\n").is_err());
        assert_eq!(parse_chunk_size_line(b"4 \t;ext=ok\r\n").unwrap(), 4);

        let (mut w, mut r) = duplex(1024);
        w.write_all(b"5\r\nhello\r\n0\r\n\r\n").await.unwrap();
        drop(w);
        let mut buf = Vec::new();
        let mut fr = FramedBodyReader::new(&mut r, &mut buf, true, None, Duration::from_secs(2));
        let mut out = Vec::new();
        while let Some(c) = fr.next_chunk(1024).await.unwrap() {
            out.extend_from_slice(&c);
        }
        assert_eq!(out, b"hello");

        let (mut w2, mut r2) = duplex(1024);
        w2.write_all(b"5\r\nhel").await.unwrap();
        drop(w2);
        let mut buf2 = Vec::new();
        let mut fr2 = FramedBodyReader::new(&mut r2, &mut buf2, true, None, Duration::from_secs(2));
        assert_eq!(fr2.next_chunk(1024).await.unwrap().as_deref(), Some(&b"hel"[..]));
        assert!(fr2.next_chunk(1024).await.is_err());
    }

    #[test]
    fn transfer_encoding_rejects_comma_only_duplicate() {
        assert!(parse_transfer_encoding(&["chunked"]).unwrap());
        assert!(parse_transfer_encoding(&["chunked", ","]).is_err());
        assert!(parse_transfer_encoding(&[",", "chunked"]).is_err());
        assert!(parse_transfer_encoding(&["chunked", "chunked"]).is_err());
    }

    #[test]
    fn in_cluster_ip_and_connect_budgets() {
        assert!(is_in_cluster_ip("127.0.0.1".parse().unwrap()));
        assert!(is_in_cluster_ip("10.0.1.5".parse().unwrap()));
        assert!(is_in_cluster_ip("172.20.127.38".parse().unwrap()));
        assert!(is_in_cluster_ip("192.168.1.2".parse().unwrap()));
        assert!(is_in_cluster_ip("100.64.0.1".parse().unwrap()));
        assert!(is_in_cluster_ip("::1".parse().unwrap()));
        assert!(is_in_cluster_ip("fd00::1".parse().unwrap()));
        assert!(is_in_cluster_ip("::ffff:10.0.1.5".parse().unwrap()));
        assert!(!is_in_cluster_ip("::ffff:198.51.100.10".parse().unwrap()));
        assert!(!is_in_cluster_ip("198.51.100.10".parse().unwrap()));
        assert!(!is_in_cluster_ip("2001:db8::1".parse().unwrap()));

        assert_eq!(
            connect_attempt_budgets(Duration::from_secs(2)),
            vec![Duration::from_millis(150), Duration::from_millis(300), Duration::from_millis(1550)]
        );
        assert_eq!(
            connect_attempt_budgets(Duration::from_millis(400)),
            vec![Duration::from_millis(150), Duration::from_millis(250)]
        );
    }

    #[tokio::test]
    async fn connect_tcp_addr_succeeds_and_fails_fast_on_refused() {
        use std::os::unix::io::AsRawFd;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let tcp = connect_tcp_addr(addr, Duration::from_secs(2), "test").await.unwrap();
        drop(tcp);
        unsafe { libc::shutdown(listener.as_raw_fd(), libc::SHUT_RDWR); }
        drop(listener);
        let t0 = Instant::now();
        let err = connect_tcp_addr(addr, Duration::from_secs(5), "test").await.unwrap_err();
        assert!(err.contains("connect failed"), "unexpected error: {err}");
        assert!(t0.elapsed() < Duration::from_millis(500), "expected fast fail on ECONNREFUSED, took {:?}", t0.elapsed());
    }
}
