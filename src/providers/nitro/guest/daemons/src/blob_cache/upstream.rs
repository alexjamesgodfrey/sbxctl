use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::ClientConfig;
use tokio::io::AsyncWriteExt;
use tokio::task::JoinSet;

use crate::blob_cache::config::{PEER_CONNECT_TIMEOUT_SECS, PEER_READ_TIMEOUT_SECS, PULL_THROUGH_TIMEOUT_SECS, STREAM_CHUNK};
use crate::blob_cache::ssrf::{parse_origin_url_for_connect, resolve_origin_url, validate_origin_url, ParsedOrigin};
use crate::blob_cache::store::{ftruncate_retry, pwrite_all, BlobError, BlobStore};
use crate::common::http::{
    build_tls_client_config, dial_upstream, format_http_head, read_non100_response_head,
    stream_decoded_body, BodyReadError, ConnPool, HttpHeaders, ParsedHttpResponse, UpstreamConn,
};
use crate::common::open_tmp_file_0600;

const MAX_RESP_HEAD: usize = 64 * 1024;
const ERROR_SNIPPET_LIMIT: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PoolKey {
    scheme: String,
    host: String,
    port: u16,
    pinned_ip: IpAddr,
}

impl PoolKey {
    fn new(p: &ParsedOrigin, ip: IpAddr) -> Self {
        Self { scheme: p.scheme.to_ascii_lowercase(), host: p.host.to_ascii_lowercase(), port: p.port, pinned_ip: ip }
    }
}

pub struct OriginConnPool {
    tls: Arc<ClientConfig>,
    pool: ConnPool<PoolKey, ()>,
}

impl OriginConnPool {
    pub fn new() -> Self {
        Self {
            tls: Arc::new(build_tls_client_config(None, false).expect("built-in TLS roots available")),
            pool: ConnPool::new(Duration::from_secs(45), 128, 32, 128),
        }
    }
    pub fn stats(&self) -> (u64, u64, u64) { self.pool.stats() }
    pub fn close_all(&self) { self.pool.clear(); }

    async fn acquire(&self, parsed: &ParsedOrigin, ip: IpAddr, connect_to: Duration, allow_reuse: bool) -> Result<(UpstreamConn, bool), BlobError> {
        let key = PoolKey::new(parsed, ip);
        if allow_reuse {
            if let Some((conn, ())) = self.pool.borrow_matching(&key, |_| true) {
                return Ok((conn, true));
            }
        }
        self.pool.record_miss();
        let tls = (parsed.scheme == "https").then_some((&self.tls, parsed.host.as_str()));
        let conn = dial_upstream(&parsed.host, parsed.port, Some(ip), tls, connect_to, "origin")
            .await
            .map_err(|e| if e.contains("timeout") { BlobError::Timeout(e) } else if e.contains("invalid") { BlobError::Validation(e) } else { BlobError::OriginHttp(502, e) })?;
        Ok((conn, false))
    }

    fn release(&self, parsed: &ParsedOrigin, ip: IpAddr, conn: UpstreamConn) {
        self.pool.put(PoolKey::new(parsed, ip), (), conn);
    }
}

struct ActiveConn { conn: UpstreamConn, buf: Vec<u8> }

async fn open_with_retry(
    pool: &OriginConnPool,
    parsed: &ParsedOrigin,
    pinned_ip: IpAddr,
    extra_headers: &[(&str, &str)],
    connect_to: Duration,
    read_to: Duration,
) -> Result<(ActiveConn, ParsedHttpResponse), BlobError> {
    let mut hdrs = Vec::with_capacity(2 + extra_headers.len());
    hdrs.push(("Host", parsed.host_header.as_str()));
    hdrs.push(("Connection", "keep-alive"));
    for &(k, v) in extra_headers {
        if k.contains('\r') || k.contains('\n') || v.contains('\r') || v.contains('\n') {
            return Err(BlobError::Validation("CR/LF in upstream request header".into()));
        }
        hdrs.push((k, v));
    }
    let req = format_http_head(&format!("GET {} HTTP/1.1", parsed.target), &hdrs);
    for i in 0..2 {
        let (mut conn, reused) = pool.acquire(parsed, pinned_ip, connect_to, i == 0).await?;
        let write_res = tokio::time::timeout(read_to, async { conn.write_all(&req).await?; conn.flush().await }).await;
        match write_res {
            Ok(Ok(())) => {}
            _ if reused && i == 0 => continue,
            Err(_) => return Err(BlobError::Timeout("upstream request write timeout".into())),
            Ok(Err(e)) => return Err(BlobError::Io(e)),
        }
        let mut buf = Vec::with_capacity(8192);
        match read_non100_response_head(&mut conn, &mut buf, MAX_RESP_HEAD, Some(read_to)).await {
            Ok(Some(resp)) => return Ok((ActiveConn { conn, buf }, resp)),
            Ok(None) if reused && i == 0 => continue,
            Ok(None) => return Err(BlobError::OriginHttp(502, "unexpected EOF reading upstream status".into())),
            Err(_) if reused && i == 0 => continue,
            Err(s) => return Err(map_head_err(s)),
        }
    }
    unreachable!()
}

fn map_head_err(s: String) -> BlobError {
    if s.contains("timed out") || s.contains("timeout") { BlobError::Timeout(s) } else { BlobError::OriginHttp(502, s) }
}

fn header_etag(resp: &ParsedHttpResponse) -> String { resp.header_first("ETag").unwrap_or("").trim().to_string() }

async fn read_upstream_body<F>(ac: &mut ActiveConn, resp: &ParsedHttpResponse, max_bytes: Option<u64>, read_to: Duration, mut on_chunk: F) -> Result<(u64, bool), BlobError>
where
    F: FnMut(&[u8]) -> Result<(), BlobError>,
{
    let mut stashed: Option<BlobError> = None;
    let res = stream_decoded_body(
        &mut ac.conn, &mut ac.buf, resp.has_chunked, resp.content_length, max_bytes, STREAM_CHUNK, Some(read_to), true,
        |chunk, _| {
            if !chunk.is_empty() {
                if let Err(e) = on_chunk(chunk) {
                    let msg = e.to_string();
                    stashed = Some(e);
                    return Err(BodyReadError::Custom(msg));
                }
            }
            Ok::<(), BodyReadError>(())
        },
    ).await;
    if let Some(e) = stashed { return Err(e); }
    let written = res.map_err(|e| match e {
        BodyReadError::PayloadTooLarge(m) => BlobError::PayloadTooLarge(m),
        BodyReadError::Io(m) if m.contains("timeout") || m.contains("timed out") => BlobError::Timeout(m),
        BodyReadError::BadRequest(m) | BodyReadError::Io(m) | BodyReadError::Custom(m) => BlobError::OriginHttp(502, m),
    })?;
    let keep = resp.is_keep_alive(resp.status_line.starts_with("HTTP/1.0"))
        && (resp.has_chunked || resp.content_length.is_some())
        && ac.buf.is_empty();
    Ok((written, keep))
}

async fn read_error_snippet(ac: &mut ActiveConn, resp: &ParsedHttpResponse, read_to: Duration) -> (String, bool) {
    let mut snippet = Vec::with_capacity(ERROR_SNIPPET_LIMIT);
    let r = read_upstream_body(ac, resp, Some(64 * 1024), read_to, |chunk| {
        if snippet.len() < ERROR_SNIPPET_LIMIT {
            snippet.extend_from_slice(&chunk[..(ERROR_SNIPPET_LIMIT - snippet.len()).min(chunk.len())]);
        }
        Ok(())
    }).await;
    (String::from_utf8_lossy(&snippet).chars().take(200).collect(), matches!(r, Ok((_, true))))
}

/// Parse `bytes S-E/T`.
pub fn parse_content_range_span(raw: &str) -> Option<(u64, u64, u64)> {
    let s = raw.trim();
    let rest = s.get(6..).filter(|_| s.len() >= 6 && s[..5].eq_ignore_ascii_case("bytes") && s.as_bytes()[5].is_ascii_whitespace())?;
    let (span, tot_s) = rest.trim_start().split_once('/')?;
    let (start_s, end_s) = span.split_once('-')?;
    let (start, end, tot) = (start_s.parse().ok()?, end_s.parse().ok()?, tot_s.parse().ok()?);
    (start <= end && end < tot).then_some((start, end, tot))
}

/// Parse `bytes */T`.
pub fn parse_content_range_star(raw: &str) -> Option<u64> {
    let s = raw.trim();
    let rest = s.get(6..).filter(|_| s.len() >= 6 && s[..5].eq_ignore_ascii_case("bytes") && s.as_bytes()[5].is_ascii_whitespace())?;
    rest.trim_start().strip_prefix("*/")?.parse().ok()
}

pub async fn download_peer_to_temp(store: &Arc<BlobStore>, peer_url: &str, tmp_path: &Path) -> Result<Option<(u64, String)>, BlobError> {
    let Ok(parsed) = parse_origin_url_for_connect(peer_url) else { return Ok(None) };
    let Ok(ip) = parsed.host.parse::<IpAddr>() else { return Ok(None) };
    let read_to = Duration::from_secs_f64(PEER_READ_TIMEOUT_SECS);
    let Ok((mut ac, resp)) = open_with_retry(&store.origin_pool, &parsed, ip, &[("Accept-Encoding", "identity")], Duration::from_secs_f64(PEER_CONNECT_TIMEOUT_SECS), read_to).await else {
        return Ok(None);
    };
    if resp.status != 200 || resp.content_length.is_some_and(|cl| cl > store.config.max_bytes) {
        return Ok(None);
    }
    let Ok(file) = open_tmp_file_0600(tmp_path, false) else { return Ok(None) };
    let etag = header_etag(&resp);
    let mut off = 0u64;
    match read_upstream_body(&mut ac, &resp, Some(store.config.max_bytes), read_to, |chunk| {
        pwrite_all(&file, chunk, off, Some(store))?;
        off += chunk.len() as u64;
        Ok(())
    }).await {
        Ok((written, reusable)) => {
            if reusable { store.origin_pool.release(&parsed, ip, ac.conn); }
            Ok(Some((written, etag)))
        }
        Err(_) => { let _ = fs::remove_file(tmp_path); Ok(None) }
    }
}

async fn fetch_range_once<F>(
    store: &BlobStore,
    parsed: &ParsedOrigin,
    pinned_ip: IpAddr,
    range_hdr: &str,
    expected_etag: &str,
    allow_200: bool,
    max_bytes: u64,
    connect_to: Duration,
    read_to: Duration,
    mut sink: F,
) -> Result<(u64, u64, u64, String), BlobError>
where
    F: FnMut(u64, &[u8]) -> Result<(), BlobError>,
{
    let mut hdrs = vec![("Accept-Encoding", "identity"), ("Range", range_hdr)];
    if !expected_etag.is_empty() { hdrs.push(("If-Match", expected_etag)); }
    let (mut ac, resp) = open_with_retry(&store.origin_pool, parsed, pinned_ip, &hdrs, connect_to, read_to).await?;
    let etag = header_etag(&resp);
    if !expected_etag.is_empty() && !etag.is_empty() && etag != expected_etag {
        return Err(BlobError::ETagMismatch("upstream ETag mismatch".into()));
    }
    match resp.status {
        412 => Err(BlobError::ETagMismatch("upstream precondition failed (412)".into())),
        416 => Err(BlobError::RangeUnsatisfiable(resp.header_first("Content-Range").and_then(parse_content_range_star).unwrap_or(0))),
        206 => {
            let Some((rs, re, tot)) = resp.header_first("Content-Range").and_then(parse_content_range_span) else {
                return Err(BlobError::OriginHttp(502, "missing Content-Range on 206".into()));
            };
            let want = re - rs + 1;
            if want > max_bytes { return Err(BlobError::PayloadTooLarge("upstream range exceeded max_resp_bytes".into())); }
            let mut off = rs;
            let (written, reusable) = read_upstream_body(&mut ac, &resp, Some(want), read_to, |chunk| {
                sink(off, chunk)?;
                off += chunk.len() as u64;
                Ok(())
            }).await?;
            if written != want { return Err(BlobError::Timeout(format!("short upstream 206 body {written} != {want}"))); }
            if reusable { store.origin_pool.release(parsed, pinned_ip, ac.conn); }
            Ok((rs, re, tot, etag))
        }
        200 if allow_200 => {
            if resp.content_length.is_some_and(|cl| cl > max_bytes) {
                return Err(BlobError::PayloadTooLarge("upstream 200 exceeded max_resp_bytes".into()));
            }
            let mut off = 0u64;
            let (written, reusable) = read_upstream_body(&mut ac, &resp, Some(max_bytes), read_to, |chunk| {
                sink(off, chunk)?;
                off += chunk.len() as u64;
                Ok(())
            }).await?;
            if written == 0 { return Err(BlobError::RangeUnsatisfiable(0)); }
            if reusable { store.origin_pool.release(parsed, pinned_ip, ac.conn); }
            Ok((0, written - 1, written, etag))
        }
        200 => Err(BlobError::OriginHttp(502, "upstream ignored Range header".into())),
        st => {
            let (msg, reusable) = read_error_snippet(&mut ac, &resp, read_to).await;
            if reusable { store.origin_pool.release(parsed, pinned_ip, ac.conn); }
            Err(BlobError::OriginHttp(st, msg))
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn fetch_and_pwrite_origin_range(
    store: &Arc<BlobStore>, parsed: &ParsedOrigin, pinned_ip: IpAddr, file: &fs::File,
    start: u64, end: u64, total_len: u64, expected_etag: &str, deadline: Instant,
) -> Result<(), BlobError> {
    let range_hdr = format!("bytes={start}-{end}");
    let want = end - start + 1;
    let mut last_err = BlobError::Other("range fetch failed".into());
    for attempt in 0..3u64 {
        let now = Instant::now();
        if now >= deadline { return Err(BlobError::Timeout("origin range pull timed out".into())); }
        let rem = deadline - now;
        match fetch_range_once(
            store, parsed, pinned_ip, &range_hdr, expected_etag, false, want, rem.min(Duration::from_secs(10)), rem,
            |off, chunk| pwrite_all(file, chunk, off, Some(store)),
        ).await {
            Ok((rs, re, rtot, _)) if rs == start && re == end && rtot == total_len => return Ok(()),
            Ok((rs, re, rtot, _)) => return Err(BlobError::ETagMismatch(format!("range {rs}-{re}/{rtot} != {start}-{end}/{total_len}"))),
            Err(BlobError::RangeUnsatisfiable(0)) => return Err(BlobError::RangeUnsatisfiable(total_len)),
            Err(e @ (BlobError::OriginHttp(403 | 404, _) | BlobError::ETagMismatch(_) | BlobError::RangeUnsatisfiable(_) | BlobError::InsufficientStorage(_))) => return Err(e),
            Err(e) => {
                last_err = e;
                tokio::time::sleep(Duration::from_millis(80 * (attempt + 1))).await;
            }
        }
    }
    Err(last_err)
}

pub async fn download_origin_to_temp(
    store: &Arc<BlobStore>, url: &str, tmp_path: &Path, timeout: Duration, pinned_ip_opt: Option<IpAddr>, reserved: &mut u64,
) -> Result<(u64, String), BlobError> {
    let deadline = Instant::now() + timeout;
    let (parsed, pinned_ip) = match pinned_ip_opt {
        Some(ip) => (validate_origin_url(url, store.config.allow_insecure_origin, store.config.allow_private_origin).map_err(BlobError::Validation)?, ip),
        None => resolve_origin_url(url, store.config.allow_insecure_origin, store.config.allow_private_origin).await.map_err(BlobError::Validation)?,
    };
    let rem = deadline.saturating_duration_since(Instant::now());
    let (mut ac, resp) = open_with_retry(&store.origin_pool, &parsed, pinned_ip, &[("Accept-Encoding", "identity")], rem.min(Duration::from_secs(10)), rem).await?;
    if resp.status != 200 {
        let (msg, reusable) = read_error_snippet(&mut ac, &resp, rem).await;
        if reusable { store.origin_pool.release(&parsed, pinned_ip, ac.conn); }
        return Err(BlobError::OriginHttp(resp.status, msg));
    }
    let cl = resp.content_length;
    if let Some(len) = cl {
        if len > store.config.max_bytes { return Err(BlobError::PayloadTooLarge(format!("origin size {len} exceeds max_bytes"))); }
        *reserved += store.reserve_space(len);
    }
    let etag = header_etag(&resp);
    let accept_ranges = resp.header_first("Accept-Ranges").is_some_and(|v| v.to_ascii_lowercase().contains("bytes"));
    let chunk_sz = store.config.range_chunk_bytes.max(4096);
    if cl.is_some_and(|len| len >= store.config.range_threshold_bytes && accept_ranges && store.config.range_workers > 1 && len.div_ceil(chunk_sz) >= 2) {
        drop(ac);
        let total_len = cl.unwrap();
        let file = Arc::new(open_tmp_file_0600(tmp_path, false).map_err(BlobError::Io)?);
        ftruncate_retry(&file, total_len, Some(store))?;
        let spans = Arc::new((0..total_len.div_ceil(chunk_sz)).map(|i| (i * chunk_sz, ((i + 1) * chunk_sz - 1).min(total_len - 1))).collect::<Vec<_>>());
        let cursor = Arc::new(AtomicU64::new(0));
        let mut set = JoinSet::new();
        for _ in 0..store.config.range_workers.min(spans.len()) {
            let (st_c, p_c, f_c, sp_c, cur_c, et_c) = (store.clone(), parsed.clone(), file.clone(), spans.clone(), cursor.clone(), etag.clone());
            set.spawn(async move {
                loop {
                    let idx = cur_c.fetch_add(1, Ordering::Relaxed) as usize;
                    if idx >= sp_c.len() { return Ok::<(), BlobError>(()); }
                    let (rs, re) = sp_c[idx];
                    fetch_and_pwrite_origin_range(&st_c, &p_c, pinned_ip, &f_c, rs, re, total_len, &et_c, deadline).await?;
                }
            });
        }
        while let Some(res) = set.join_next().await {
            match res {
                Ok(Ok(())) => {}
                Ok(Err(e)) => { set.abort_all(); let _ = fs::remove_file(tmp_path); return Err(e); }
                Err(e) => { set.abort_all(); let _ = fs::remove_file(tmp_path); return Err(BlobError::Other(format!("range worker join error: {e}"))); }
            }
        }
        return Ok((total_len, etag));
    }

    let file = open_tmp_file_0600(tmp_path, false).map_err(BlobError::Io)?;
    if let Some(len) = cl { ftruncate_retry(&file, len, Some(store))?; }
    let mut off = 0u64;
    let res = read_upstream_body(&mut ac, &resp, Some(store.config.max_bytes), deadline.saturating_duration_since(Instant::now()), |chunk| {
        store.reserve_up_to(reserved, off + chunk.len() as u64);
        pwrite_all(&file, chunk, off, Some(store))?;
        off += chunk.len() as u64;
        Ok(())
    }).await;
    match res {
        Ok((written, reusable)) => {
            if cl.is_some_and(|exp| written != exp) {
                let _ = fs::remove_file(tmp_path);
                return Err(BlobError::Timeout(format!("truncated origin body {written} != {}", cl.unwrap())));
            }
            if reusable { store.origin_pool.release(&parsed, pinned_ip, ac.conn); }
            Ok((written, etag))
        }
        Err(e) => { let _ = fs::remove_file(tmp_path); Err(e) }
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn fetch_upstream_range(
    store: &BlobStore, origin_parsed: Option<&ParsedOrigin>, pinned_ip: Option<IpAddr>,
    range_hdr: &str, peer_url: &str, expected_etag: &str, allow_200_from_nonzero: bool, max_resp_bytes: u64,
) -> Result<(Vec<u8>, u64, u64, u64, String, &'static str), BlobError> {
    if !peer_url.is_empty() {
        if let Some((peer_parsed, ip)) = parse_origin_url_for_connect(peer_url).ok().and_then(|p| p.host.parse::<IpAddr>().ok().map(|ip| (p, ip))) {
            let mut body = Vec::new();
            if let Ok((rs, re, tot, et)) = fetch_range_once(
                store, &peer_parsed, ip, range_hdr, expected_etag, false, max_resp_bytes,
                Duration::from_secs_f64(PEER_CONNECT_TIMEOUT_SECS), Duration::from_secs_f64(PEER_READ_TIMEOUT_SECS),
                |_, chunk| { body.extend_from_slice(chunk); Ok(()) },
            ).await {
                return Ok((body, rs, re, tot, et, "peer"));
            }
        }
    }
    let (Some(parsed), Some(ip)) = (origin_parsed, pinned_ip) else {
        return Err(BlobError::OriginHttp(404, "missing origin URL for range fetch".into()));
    };
    let read_to = Duration::from_secs_f64(PULL_THROUGH_TIMEOUT_SECS);
    let mut last_err = BlobError::Other("origin range fetch failed".into());
    for i in 0..2 {
        let mut body = Vec::new();
        match fetch_range_once(
            store, parsed, ip, range_hdr, expected_etag, allow_200_from_nonzero, max_resp_bytes,
            Duration::from_secs(10), read_to, |_, chunk| { body.extend_from_slice(chunk); Ok(()) },
        ).await {
            Ok((rs, re, tot, et)) => return Ok((body, rs, re, tot, et, "origin")),
            Err(e @ (BlobError::OriginHttp(403 | 404, _) | BlobError::ETagMismatch(_) | BlobError::RangeUnsatisfiable(_) | BlobError::PayloadTooLarge(_))) => return Err(e),
            Err(e) => {
                last_err = e;
                if i == 0 { tokio::time::sleep(Duration::from_millis(80)).await; }
            }
        }
    }
    Err(last_err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_range_parsers_and_pool_init() {
        assert_eq!(parse_content_range_span("bytes 0-9/100"), Some((0, 9, 100)));
        assert!(parse_content_range_span("bytes 10-5/100").is_none());
        assert_eq!(parse_content_range_star("bytes */42"), Some(42));
        let pool = OriginConnPool::new();
        assert_eq!(pool.stats(), (0, 0, 0));
    }
}
