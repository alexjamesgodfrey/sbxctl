use crate::blob_cache::config::{
    now_unix_secs, PEER_CONNECT_TIMEOUT_SECS, PEER_READ_TIMEOUT_SECS,
    PULL_THROUGH_TIMEOUT_SECS, STREAM_CHUNK,
};
use crate::blob_cache::ssrf::{resolve_origin_url, ParsedOrigin};
use crate::blob_cache::store::{ftruncate_retry, pwrite_all, BlobError, BlobStore};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use bytes::BytesMut;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use std::collections::HashMap;
use std::fs;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

const MAX_POOL_PER_KEY: usize = 32;
const MAX_POOL_TOTAL: usize = 128;
const POOL_IDLE_TTL_SECS: f64 = 45.0;
const MAX_RESP_HEADER_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PoolKey {
    scheme: String,
    host: String,
    port: u16,
    pinned_ip: IpAddr,
}

impl PoolKey {
    fn new(parsed: &ParsedOrigin, pinned_ip: IpAddr) -> Self {
        Self {
            scheme: parsed.scheme.to_ascii_lowercase(),
            host: parsed.host.to_ascii_lowercase(),
            port: parsed.port,
            pinned_ip,
        }
    }
}

pub enum UpstreamStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl UpstreamStream {
    fn is_healthy(&self) -> bool {
        let fd = match self {
            UpstreamStream::Plain(s) => s.as_raw_fd(),
            UpstreamStream::Tls(s) => s.get_ref().0.as_raw_fd(),
        };
        if fd < 0 {
            return false;
        }
        let mut buf = [0u8; 1];
        let rc = unsafe {
            libc::recv(
                fd,
                buf.as_mut_ptr() as *mut libc::c_void,
                1,
                libc::MSG_PEEK | libc::MSG_DONTWAIT,
            )
        };
        if rc == 0 {
            // Peer closed cleanly (EOF)
            return false;
        }
        if rc > 0 {
            // Unexpected unsolicited data sitting on idle keep-alive socket
            return false;
        }
        let err = io::Error::last_os_error();
        matches!(
            err.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
        )
    }
}

impl AsyncRead for UpstreamStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            UpstreamStream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            UpstreamStream::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            UpstreamStream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            UpstreamStream::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            UpstreamStream::Plain(s) => Pin::new(s).poll_flush(cx),
            UpstreamStream::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            UpstreamStream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            UpstreamStream::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

pub struct PooledConn {
    stream: UpstreamStream,
    buf: BytesMut,
}

struct PoolEntry {
    created_at: Instant,
    conn: PooledConn,
}

struct PoolInner {
    buckets: HashMap<PoolKey, Vec<PoolEntry>>,
    total: usize,
    closed: bool,
}

pub struct OriginConnPool {
    inner: Mutex<PoolInner>,
    reuses: AtomicU64,
    misses: AtomicU64,
    tls_connector: TlsConnector,
}

impl OriginConnPool {
    pub fn new() -> Self {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(p) = std::env::var_os("SSL_CERT_FILE") {
            let _ = load_pem_certs_into(Path::new(&p), &mut roots);
        } else {
            let sys_ca = Path::new("/etc/ssl/certs/ca-certificates.crt");
            if sys_ca.is_file() {
                let _ = load_pem_certs_into(sys_ca, &mut roots);
            }
        }
        let cfg = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Self {
            inner: Mutex::new(PoolInner {
                buckets: HashMap::new(),
                total: 0,
                closed: false,
            }),
            reuses: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            tls_connector: TlsConnector::from(Arc::new(cfg)),
        }
    }

    pub async fn acquire(
        &self,
        parsed: &ParsedOrigin,
        pinned_ip: IpAddr,
        connect_timeout: Duration,
        allow_reuse: bool,
    ) -> Result<(PooledConn, bool), io::Error> {
        let key = PoolKey::new(parsed, pinned_ip);
        let ttl = Duration::from_secs_f64(POOL_IDLE_TTL_SECS);
        while allow_reuse {
            let cand = {
                let mut guard = self.inner.lock().unwrap();
                if guard.closed {
                    None
                } else {
                    let (entry, is_empty) = match guard.buckets.get_mut(&key) {
                        Some(bucket) => (bucket.pop(), bucket.is_empty()),
                        None => (None, false),
                    };
                    if entry.is_some() {
                        guard.total = guard.total.saturating_sub(1);
                    }
                    if is_empty {
                        guard.buckets.remove(&key);
                    }
                    entry
                }
            };
            let Some(entry) = cand else {
                break;
            };
            if entry.created_at.elapsed() > ttl || !entry.conn.stream.is_healthy() {
                drop(entry);
                continue;
            }
            self.reuses.fetch_add(1, Ordering::Relaxed);
            return Ok((entry.conn, true));
        }

        self.misses.fetch_add(1, Ordering::Relaxed);
        let conn = open_origin_conn(&self.tls_connector, parsed, pinned_ip, connect_timeout).await?;
        Ok((conn, false))
    }

    pub fn release(&self, parsed: &ParsedOrigin, pinned_ip: IpAddr, mut conn: PooledConn) {
        if !conn.buf.is_empty() || !conn.stream.is_healthy() {
            return;
        }
        conn.buf.clear();
        let key = PoolKey::new(parsed, pinned_ip);
        let now = Instant::now();
        let ttl = Duration::from_secs_f64(POOL_IDLE_TTL_SECS);
        let mut evicted: Vec<PooledConn> = Vec::new();
        {
            let mut guard = self.inner.lock().unwrap();
            if guard.closed {
                return;
            }
            // Expire old entries across all keys.
            let mut empty_keys = Vec::new();
            let mut removed_expired = 0usize;
            for (k, bucket) in guard.buckets.iter_mut() {
                let before = bucket.len();
                bucket.retain(|e| now.duration_since(e.created_at) <= ttl);
                let after = bucket.len();
                removed_expired += before.saturating_sub(after);
                if after == 0 {
                    empty_keys.push(k.clone());
                }
            }
            guard.total = guard.total.saturating_sub(removed_expired);
            for k in empty_keys {
                guard.buckets.remove(&k);
            }

            {
                let bucket = guard.buckets.entry(key.clone()).or_default();
                while bucket.len() >= MAX_POOL_PER_KEY {
                    let old = bucket.remove(0);
                    evicted.push(old.conn);
                }
            }
            if !evicted.is_empty() {
                guard.total = guard.total.saturating_sub(evicted.len());
            }

            while guard.total >= MAX_POOL_TOTAL {
                let oldest_key = guard
                    .buckets
                    .iter()
                    .filter_map(|(k, b)| b.first().map(|e| (k.clone(), e.created_at)))
                    .min_by_key(|(_, ts)| *ts)
                    .map(|(k, _)| k);
                let Some(ok) = oldest_key else {
                    break;
                };
                let (popped, b_empty) = match guard.buckets.get_mut(&ok) {
                    Some(b) => {
                        let p = if !b.is_empty() { Some(b.remove(0)) } else { None };
                        (p, b.is_empty())
                    }
                    None => (None, false),
                };
                if let Some(old) = popped {
                    evicted.push(old.conn);
                    guard.total = guard.total.saturating_sub(1);
                }
                if b_empty {
                    guard.buckets.remove(&ok);
                }
            }

            let bucket = guard.buckets.entry(key).or_default();
            bucket.push(PoolEntry {
                created_at: now,
                conn,
            });
            guard.total += 1;
        }
        drop(evicted);
    }

    pub fn stats(&self) -> (u64, u64, u64) {
        let guard = self.inner.lock().unwrap();
        let idle: usize = guard.buckets.values().map(|b| b.len()).sum();
        (
            self.reuses.load(Ordering::Relaxed),
            self.misses.load(Ordering::Relaxed),
            idle as u64,
        )
    }

    pub fn close_all(&self) {
        let mut guard = self.inner.lock().unwrap();
        guard.closed = true;
        guard.buckets.clear();
        guard.total = 0;
    }

    pub fn tls_connector(&self) -> &TlsConnector {
        &self.tls_connector
    }
}

fn load_pem_certs_into(path: &Path, store: &mut RootCertStore) -> io::Result<()> {
    let text = fs::read_to_string(path)?;
    let mut in_cert = false;
    let mut b64 = String::new();
    for line in text.lines() {
        let t = line.trim();
        if t == "-----BEGIN CERTIFICATE-----" {
            in_cert = true;
            b64.clear();
        } else if t == "-----END CERTIFICATE-----" {
            if in_cert {
                if let Ok(der) = B64.decode(&b64) {
                    let _ = store.add(CertificateDer::from(der));
                }
            }
            in_cert = false;
            b64.clear();
        } else if in_cert {
            b64.push_str(t);
        }
    }
    Ok(())
}

pub async fn open_origin_conn(
    tls: &TlsConnector,
    parsed: &ParsedOrigin,
    pinned_ip: IpAddr,
    connect_timeout: Duration,
) -> Result<PooledConn, io::Error> {
    let addr = SocketAddr::new(pinned_ip, parsed.port);
    let tcp = tokio::time::timeout(connect_timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect timeout"))??;
    let _ = tcp.set_nodelay(true);
    let stream = if parsed.scheme == "https" {
        let sni = ServerName::try_from(parsed.host.clone()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS server name")
        })?;
        let tls_stream = tokio::time::timeout(connect_timeout, tls.connect(sni, tcp))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS handshake timeout"))??;
        UpstreamStream::Tls(Box::new(tls_stream))
    } else {
        UpstreamStream::Plain(tcp)
    };
    Ok(PooledConn {
        stream,
        buf: BytesMut::with_capacity(8192),
    })
}

#[derive(Debug)]
struct RespHead {
    status: u16,
    content_length: Option<String>,
    content_range: Option<String>,
    etag: Option<String>,
    chunked: bool,
    will_close: bool,
}

async fn send_get_and_read_head(
    conn: &mut PooledConn,
    parsed: &ParsedOrigin,
    extra_headers: &[(&str, &str)],
    read_timeout: Duration,
) -> Result<RespHead, io::Error> {
    let mut req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: sbx-blob-cache/1.0\r\nAccept: */*\r\n",
        parsed.target, parsed.host_header
    );
    let mut has_conn = false;
    for (k, v) in extra_headers {
        if k.eq_ignore_ascii_case("connection") {
            has_conn = true;
        }
        req.push_str(k);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    if !has_conn {
        req.push_str("Connection: keep-alive\r\n");
    }
    req.push_str("\r\n");

    tokio::time::timeout(read_timeout, conn.stream.write_all(req.as_bytes()))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "request write timeout"))??;
    tokio::time::timeout(read_timeout, conn.stream.flush())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "request flush timeout"))??;

    // Read until \r\n\r\n
    let header_end;
    loop {
        if let Some(pos) = find_subslice(&conn.buf, b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if conn.buf.len() >= MAX_RESP_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "upstream response headers too large",
            ));
        }
        let n = tokio::time::timeout(read_timeout, conn.stream.read_buf(&mut conn.buf))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "response header read timeout"))??;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "remote disconnected before response headers",
            ));
        }
    }

    let head_bytes = conn.buf.split_to(header_end);
    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut resp = httparse::Response::new(&mut headers);
    match resp.parse(&head_bytes) {
        Ok(httparse::Status::Complete(_)) => {}
        Ok(httparse::Status::Partial) | Err(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed upstream HTTP response",
            ));
        }
    }
    let version = resp.version.unwrap_or(1);
    let status = resp.code.ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "missing HTTP status")
    })?;

    let mut content_length: Option<String> = None;
    let mut content_range: Option<String> = None;
    let mut etag: Option<String> = None;
    let mut chunked = false;
    let mut conn_close = false;
    let mut conn_keep_alive = false;

    for h in resp.headers.iter() {
        let val = std::str::from_utf8(h.value).unwrap_or("").trim();
        if h.name.eq_ignore_ascii_case("content-length") {
            if content_length.is_none() {
                content_length = Some(val.to_string());
            }
        } else if h.name.eq_ignore_ascii_case("content-range") {
            if content_range.is_none() {
                content_range = Some(val.to_string());
            }
        } else if h.name.eq_ignore_ascii_case("etag") {
            if etag.is_none() {
                etag = Some(val.to_string());
            }
        } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
            if val
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("chunked"))
            {
                chunked = true;
            }
        } else if h.name.eq_ignore_ascii_case("connection") {
            for tok in val.split(',') {
                let t = tok.trim();
                if t.eq_ignore_ascii_case("close") {
                    conn_close = true;
                } else if t.eq_ignore_ascii_case("keep-alive") {
                    conn_keep_alive = true;
                }
            }
        }
    }

    let will_close = if conn_close {
        true
    } else if version == 0 && !conn_keep_alive {
        true
    } else if !chunked && content_length.is_none() {
        true
    } else {
        false
    };

    Ok(RespHead {
        status,
        content_length,
        content_range,
        etag,
        chunked,
        will_close,
    })
}

async fn send_range_get_with_pool(
    pool: Option<&OriginConnPool>,
    tls: &TlsConnector,
    parsed: &ParsedOrigin,
    pinned_ip: IpAddr,
    extra_headers: &[(&str, &str)],
    connect_timeout: Duration,
    read_timeout: Duration,
) -> Result<(PooledConn, RespHead), io::Error> {
    let max_tries = if pool.is_some() { 2 } else { 1 };
    for reuse_try in 0..max_tries {
        let (mut conn, reused) = if let Some(p) = pool {
            p.acquire(parsed, pinned_ip, connect_timeout, reuse_try == 0)
                .await?
        } else {
            (
                open_origin_conn(tls, parsed, pinned_ip, connect_timeout).await?,
                false,
            )
        };
        match send_get_and_read_head(&mut conn, parsed, extra_headers, read_timeout).await {
            Ok(head) => return Ok((conn, head)),
            Err(_e) if reused && reuse_try == 0 => {
                drop(conn);
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    unreachable!()
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

async fn read_body_chunked<F>(
    conn: &mut PooledConn,
    read_timeout: Duration,
    mut on_chunk: F,
) -> Result<bool, BlobError>
where
    F: FnMut(&[u8]) -> Result<(), BlobError>,
{
    loop {
        // Read chunk-size line ending in \r\n
        let line_end;
        loop {
            if let Some(pos) = find_subslice(&conn.buf, b"\r\n") {
                line_end = pos;
                break;
            }
            if conn.buf.len() > 8192 {
                return Err(BlobError::OriginHttp(
                    502,
                    "oversized upstream chunk line".to_string(),
                ));
            }
            let n = tokio::time::timeout(read_timeout, conn.stream.read_buf(&mut conn.buf))
                .await
                .map_err(|_| BlobError::Timeout("upstream chunk read timeout".to_string()))?
                .map_err(BlobError::Io)?;
            if n == 0 {
                return Err(BlobError::Timeout("upstream chunk EOF".to_string()));
            }
        }
        let line = conn.buf.split_to(line_end + 2);
        let size_bytes = &line[..line_end];
        let semi = size_bytes
            .iter()
            .position(|&b| b == b';')
            .unwrap_or(size_bytes.len());
        let size_str = std::str::from_utf8(&size_bytes[..semi])
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16).map_err(|_| {
            BlobError::OriginHttp(502, "invalid upstream chunk size".to_string())
        })?;
        if size == 0 {
            // Drain trailers until empty \r\n
            for _ in 0..64 {
                let tend;
                loop {
                    if let Some(pos) = find_subslice(&conn.buf, b"\r\n") {
                        tend = pos;
                        break;
                    }
                    if conn.buf.len() > 8192 {
                        return Err(BlobError::OriginHttp(
                            502,
                            "oversized upstream trailer".to_string(),
                        ));
                    }
                    let n = tokio::time::timeout(read_timeout, conn.stream.read_buf(&mut conn.buf))
                        .await
                        .map_err(|_| BlobError::Timeout("upstream trailer timeout".to_string()))?
                        .map_err(BlobError::Io)?;
                    if n == 0 {
                        return Err(BlobError::Timeout("upstream trailer EOF".to_string()));
                    }
                }
                let tr = conn.buf.split_to(tend + 2);
                if tend == 0 || tr.as_ref() == b"\r\n" {
                    return Ok(true);
                }
            }
            return Err(BlobError::OriginHttp(
                502,
                "too many upstream trailers".to_string(),
            ));
        }

        let mut remaining = size;
        while remaining > 0 {
            if conn.buf.is_empty() {
                let n = tokio::time::timeout(read_timeout, conn.stream.read_buf(&mut conn.buf))
                    .await
                    .map_err(|_| BlobError::Timeout("upstream body timeout".to_string()))?
                    .map_err(BlobError::Io)?;
                if n == 0 {
                    return Err(BlobError::Timeout("upstream truncated chunk".to_string()));
                }
            }
            let take = remaining.min(conn.buf.len());
            let data = conn.buf.split_to(take);
            on_chunk(&data)?;
            remaining -= take;
        }
        // Consume CRLF after chunk
        while conn.buf.len() < 2 {
            let n = tokio::time::timeout(read_timeout, conn.stream.read_buf(&mut conn.buf))
                .await
                .map_err(|_| BlobError::Timeout("upstream chunk CRLF timeout".to_string()))?
                .map_err(BlobError::Io)?;
            if n == 0 {
                return Err(BlobError::Timeout("upstream chunk CRLF EOF".to_string()));
            }
        }
        let crlf = conn.buf.split_to(2);
        if crlf.as_ref() != b"\r\n" {
            return Err(BlobError::OriginHttp(
                502,
                "invalid upstream chunk CRLF".to_string(),
            ));
        }
    }
}

async fn read_body_fixed<F>(
    conn: &mut PooledConn,
    expected: u64,
    read_timeout: Duration,
    mut on_chunk: F,
) -> Result<bool, BlobError>
where
    F: FnMut(&[u8]) -> Result<(), BlobError>,
{
    let mut remaining = expected;
    while remaining > 0 {
        if conn.buf.is_empty() {
            let n = tokio::time::timeout(read_timeout, conn.stream.read_buf(&mut conn.buf))
                .await
                .map_err(|_| BlobError::Timeout("upstream body timeout".to_string()))?
                .map_err(BlobError::Io)?;
            if n == 0 {
                return Err(BlobError::Timeout(format!(
                    "truncated upstream body: remaining {remaining} of {expected}"
                )));
            }
        }
        let take = (remaining.min(conn.buf.len() as u64)) as usize;
        let data = conn.buf.split_to(take);
        on_chunk(&data)?;
        remaining -= take as u64;
    }
    Ok(true)
}

async fn read_body_until_eof<F>(
    conn: &mut PooledConn,
    read_timeout: Duration,
    mut on_chunk: F,
) -> Result<bool, BlobError>
where
    F: FnMut(&[u8]) -> Result<(), BlobError>,
{
    if !conn.buf.is_empty() {
        let data = conn.buf.split();
        on_chunk(&data)?;
    }
    let mut tmp = vec![0u8; STREAM_CHUNK.min(256 * 1024)];
    loop {
        let n = tokio::time::timeout(read_timeout, conn.stream.read(&mut tmp))
            .await
            .map_err(|_| BlobError::Timeout("upstream EOF read timeout".to_string()))?
            .map_err(BlobError::Io)?;
        if n == 0 {
            return Ok(false); // closed by remote
        }
        on_chunk(&tmp[..n])?;
    }
}

async fn read_resp_body<F>(
    conn: &mut PooledConn,
    head: &RespHead,
    read_timeout: Duration,
    on_chunk: F,
) -> Result<bool, BlobError>
where
    F: FnMut(&[u8]) -> Result<(), BlobError>,
{
    if head.chunked {
        let closed_ok = read_body_chunked(conn, read_timeout, on_chunk).await?;
        Ok(closed_ok && !head.will_close)
    } else if let Some(ref cl_raw) = head.content_length {
        let cl_s = cl_raw.trim();
        if cl_s.is_empty() || !cl_s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(BlobError::OriginHttp(
                502,
                "invalid Content-Length".to_string(),
            ));
        }
        let cl: u64 = cl_s.parse().map_err(|_| {
            BlobError::OriginHttp(502, "invalid Content-Length".to_string())
        })?;
        let closed_ok = read_body_fixed(conn, cl, read_timeout, on_chunk).await?;
        Ok(closed_ok && !head.will_close)
    } else {
        let _ = read_body_until_eof(conn, read_timeout, on_chunk).await?;
        Ok(false)
    }
}

async fn read_small_error_body(
    conn: &mut PooledConn,
    head: &RespHead,
    read_timeout: Duration,
) -> String {
    let mut out = Vec::new();
    let _ = read_resp_body(conn, head, read_timeout, |chunk| {
        if out.len() < 256 {
            let take = (256 - out.len()).min(chunk.len());
            out.extend_from_slice(&chunk[..take]);
        }
        Ok(())
    })
    .await;
    String::from_utf8_lossy(&out).chars().take(200).collect()
}

/// Parse `bytes S-E/T`.
pub fn parse_content_range_span(raw: &str) -> Option<(u64, u64, u64)> {
    let s = raw.trim();
    if s.len() < 6 || !s[..5].eq_ignore_ascii_case("bytes") {
        return None;
    }
    let rest = s[5..].trim_start();
    if rest.as_bytes().len() == s[5..].len() {
        return None; // need whitespace after "bytes"
    }
    let (span, total_s) = rest.split_once('/')?;
    let (start_s, end_s) = span.split_once('-')?;
    if !is_digits(start_s) || !is_digits(end_s) || !is_digits(total_s) {
        return None;
    }
    let start: u64 = start_s.parse().ok()?;
    let end: u64 = end_s.parse().ok()?;
    let total: u64 = total_s.parse().ok()?;
    Some((start, end, total))
}

/// Parse `bytes */T`.
pub fn parse_content_range_star(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.len() < 6 || !s[..5].eq_ignore_ascii_case("bytes") {
        return None;
    }
    let rest = s[5..].trim_start();
    if rest.as_bytes().len() == s[5..].len() {
        return None;
    }
    let total_s = rest.strip_prefix("*/")?;
    if !is_digits(total_s) {
        return None;
    }
    total_s.parse().ok()
}

fn is_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

pub async fn download_peer_to_temp(
    store: &Arc<BlobStore>,
    peer_url: &str,
    tmp_path: &Path,
) -> Result<Option<(u64, String)>, BlobError> {
    let parsed = match url::Url::parse(peer_url) {
        Ok(u) => {
            let scheme = u.scheme().to_ascii_lowercase();
            let host = match u.host() {
                Some(url::Host::Ipv4(ip)) => ip.to_string(),
                Some(url::Host::Ipv6(ip)) => ip.to_string(),
                Some(url::Host::Domain(d)) => d.to_string(),
                None => return Ok(None),
            };
            let default_port = if scheme == "https" { 443 } else { 80 };
            let port = u.port().unwrap_or(default_port);
            let mut target = u.path().to_string();
            if target.is_empty() {
                target.push('/');
            }
            if let Some(q) = u.query() {
                target.push('?');
                target.push_str(q);
            }
            let host_header = if port == default_port {
                host.clone()
            } else {
                format!("{host}:{port}")
            };
            ParsedOrigin {
                scheme,
                host,
                port,
                target,
                host_header,
            }
        }
        Err(_) => return Ok(None),
    };
    let Ok(peer_ip) = parsed.host.parse::<IpAddr>() else {
        return Ok(None);
    };
    let connect_timeout = Duration::from_secs_f64(PEER_CONNECT_TIMEOUT_SECS);
    let read_timeout = Duration::from_secs_f64(PEER_READ_TIMEOUT_SECS);

    let mut conn = match open_origin_conn(
        store.origin_pool.tls_connector(),
        &parsed,
        peer_ip,
        connect_timeout,
    )
    .await
    {
        Ok(c) => c,
        Err(e) => {
            crate::blob_cache::config::log_line(&format!(
                "peer miss: {} {} {e}",
                parsed.netloc(),
                parsed.target.split('?').next().unwrap_or("/")
            ));
            return Ok(None);
        }
    };

    let head = match send_get_and_read_head(&mut conn, &parsed, &[], read_timeout).await {
        Ok(h) => h,
        Err(e) => {
            crate::blob_cache::config::log_line(&format!(
                "peer miss: {} {} {e}",
                parsed.netloc(),
                parsed.target.split('?').next().unwrap_or("/")
            ));
            return Ok(None);
        }
    };
    if head.status != 200 {
        let _ = read_small_error_body(&mut conn, &head, read_timeout).await;
        crate::blob_cache::config::log_line(&format!(
            "peer miss: {} {} status={}",
            parsed.netloc(),
            parsed.target.split('?').next().unwrap_or("/"),
            head.status
        ));
        return Ok(None);
    }

    let expected_len: Option<u64> = if let Some(ref cl) = head.content_length {
        let cl_s = cl.trim();
        if !is_digits(cl_s) {
            return Ok(None);
        }
        let n: u64 = cl_s.parse().unwrap_or(u64::MAX);
        if n > store.config.max_bytes {
            return Err(BlobError::PayloadTooLarge(
                "blob exceeds max_bytes".to_string(),
            ));
        }
        Some(n)
    } else {
        None
    };

    let mut file = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(tmp_path)
        .map_err(BlobError::Io)?;
    let mut size: u64 = 0;
    let max_bytes = store.config.max_bytes;
    let store_ref = store.clone();
    let res = read_resp_body(&mut conn, &head, read_timeout, |chunk| {
        let new_size = size.saturating_add(chunk.len() as u64);
        if new_size > max_bytes {
            return Err(BlobError::PayloadTooLarge(
                "blob exceeds max_bytes".to_string(),
            ));
        }
        pwrite_all(&mut file, chunk, size, Some(&store_ref))?;
        size = new_size;
        Ok(())
    })
    .await;

    match res {
        Ok(_) => {
            if size == 0 {
                return Ok(None);
            }
            if let Some(exp) = expected_len {
                if size != exp {
                    return Ok(None);
                }
            }
            Ok(Some((size, head.etag.unwrap_or_default())))
        }
        Err(e @ BlobError::PayloadTooLarge(_)) => Err(e),
        Err(e) => {
            crate::blob_cache::config::log_line(&format!(
                "peer miss: {} {} {e}",
                parsed.netloc(),
                parsed.target.split('?').next().unwrap_or("/")
            ));
            Ok(None)
        }
    }
}

async fn fetch_and_pwrite_origin_range(
    store: &Arc<BlobStore>,
    parsed: &ParsedOrigin,
    pinned_ip: IpAddr,
    start: u64,
    end: u64,
    total: u64,
    file: &Arc<fs::File>,
    timeout: Duration,
    cancel: &Arc<AtomicBool>,
    expected_etag: &str,
) -> Result<(), BlobError> {
    let expected = end - start + 1;
    let mut last_err: Option<BlobError> = None;
    for attempt in 0..4u32 {
        if cancel.load(Ordering::Relaxed) {
            return Err(BlobError::Other("ranged origin fetch cancelled".to_string()));
        }
        let range_val = format!("bytes={start}-{end}");
        let res = send_range_get_with_pool(
            Some(&store.origin_pool),
            store.origin_pool.tls_connector(),
            parsed,
            pinned_ip,
            &[("Range", &range_val), ("Connection", "keep-alive")],
            Duration::from_secs_f64(5.0_f64.min(timeout.as_secs_f64())),
            timeout,
        )
        .await;

        let (mut conn, head) = match res {
            Ok(v) => v,
            Err(e) => {
                last_err = Some(BlobError::Io(e));
                if attempt < 3 && !cancel.load(Ordering::Relaxed) {
                    tokio::time::sleep(Duration::from_millis(200 * (1 << attempt))).await;
                    continue;
                }
                break;
            }
        };

        if head.status == 200 && start > 0 {
            return Err(BlobError::OriginHttp(
                502,
                "origin ignored Range header".to_string(),
            ));
        }
        if head.status != 206 {
            let body = read_small_error_body(&mut conn, &head, timeout).await;
            if matches!(head.status, 500 | 502 | 503 | 504) && attempt < 3 {
                tokio::time::sleep(Duration::from_millis(200 * (1 << attempt))).await;
                continue;
            }
            let st = if head.status == 404 { 404 } else { 502 };
            return Err(BlobError::OriginHttp(
                st,
                format!("origin HTTP {}: {body}", head.status),
            ));
        }

        let Some(ref cr_hdr) = head.content_range else {
            return Err(BlobError::OriginHttp(
                502,
                format!("missing Content-Range for {start}-{end}/{total}"),
            ));
        };
        let Some((rs, re_end, rtot)) = parse_content_range_span(cr_hdr) else {
            return Err(BlobError::OriginHttp(
                502,
                format!("unexpected Content-Range {cr_hdr:?} for {start}-{end}/{total}"),
            ));
        };
        if rs != start || re_end != end || rtot != total {
            return Err(BlobError::OriginHttp(
                502,
                format!("unexpected Content-Range {cr_hdr:?} for {start}-{end}/{total}"),
            ));
        }
        let resp_etag = head.etag.clone().unwrap_or_default();
        if !expected_etag.is_empty() && !resp_etag.is_empty() && resp_etag != expected_etag {
            return Err(BlobError::OriginHttp(
                502,
                "origin ETag changed during download".to_string(),
            ));
        }

        let mut written: u64 = 0;
        let cancel_ref = cancel.clone();
        let file_ref = file.clone();
        let store_ref = store.clone();
        let body_res = read_resp_body(&mut conn, &head, timeout, |chunk| {
            if cancel_ref.load(Ordering::Relaxed) {
                return Err(BlobError::Other("ranged origin fetch cancelled".to_string()));
            }
            if written.saturating_add(chunk.len() as u64) > expected {
                return Err(BlobError::OriginHttp(
                    502,
                    format!("oversized range {start}-{end}: > {expected}"),
                ));
            }
            pwrite_all(&file_ref, chunk, start + written, Some(&store_ref))?;
            written += chunk.len() as u64;
            Ok(())
        })
        .await;

        match body_res {
            Ok(reusable) => {
                if written != expected {
                    last_err = Some(BlobError::Timeout(format!(
                        "short range {start}-{end}: got {written}, expected {expected}"
                    )));
                    if attempt < 3 && !cancel.load(Ordering::Relaxed) {
                        tokio::time::sleep(Duration::from_millis(200 * (1 << attempt))).await;
                        continue;
                    }
                    break;
                }
                if reusable {
                    store.origin_pool.release(parsed, pinned_ip, conn);
                }
                return Ok(());
            }
            Err(e @ BlobError::OriginHttp(_, _)) => return Err(e),
            Err(e) => {
                last_err = Some(e);
                if attempt < 3 && !cancel.load(Ordering::Relaxed) {
                    tokio::time::sleep(Duration::from_millis(200 * (1 << attempt))).await;
                    continue;
                }
                break;
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        BlobError::Other(format!("range {start}-{end} failed"))
    }))
}

pub async fn download_origin_to_temp(
    store: &Arc<BlobStore>,
    url: &str,
    tmp_path: &Path,
    timeout: Duration,
    pinned_ip_opt: Option<IpAddr>,
    reserved: &mut u64,
) -> Result<(u64, String), BlobError> {
    let (parsed, pinned_ip) = if let Some(ip) = pinned_ip_opt {
        let p = crate::blob_cache::ssrf::validate_origin_url(
            url,
            store.config.allow_insecure_origin,
            store.config.allow_private_origin,
        )
        .map_err(BlobError::Validation)?;
        (p, ip)
    } else {
        resolve_origin_url(
            url,
            store.config.allow_insecure_origin,
            store.config.allow_private_origin,
        )
        .await
        .map_err(BlobError::Validation)?
    };

    let chunk_bytes = store.config.range_chunk_bytes;
    let range_hdr = format!("bytes=0-{}", chunk_bytes - 1);
    let mut r_end: u64 = 0;
    let mut total: u64 = 0;
    let mut etag0 = String::new();
    let mut got_206 = false;
    let mut last_err: Option<BlobError> = None;

    for attempt in 0..4u32 {
        let mut conn = match open_origin_conn(
            store.origin_pool.tls_connector(),
            &parsed,
            pinned_ip,
            timeout,
        )
        .await
        {
            Ok(c) => c,
            Err(e) => {
                last_err = Some(BlobError::Io(e));
                if attempt < 3 {
                    tokio::time::sleep(Duration::from_millis(200 * (1 << attempt))).await;
                    continue;
                }
                return Err(last_err.unwrap());
            }
        };

        let head = match send_get_and_read_head(
            &mut conn,
            &parsed,
            &[("Range", &range_hdr)],
            timeout,
        )
        .await
        {
            Ok(h) => h,
            Err(e) => {
                last_err = Some(BlobError::Io(e));
                if attempt < 3 {
                    tokio::time::sleep(Duration::from_millis(200 * (1 << attempt))).await;
                    continue;
                }
                return Err(last_err.unwrap());
            }
        };

        if head.status == 206 {
            let Some(ref cr) = head.content_range else {
                return Err(BlobError::OriginHttp(
                    502,
                    "invalid Content-Range from origin".to_string(),
                ));
            };
            let Some((rs, re_end_val, tot)) = parse_content_range_span(cr) else {
                return Err(BlobError::OriginHttp(
                    502,
                    "invalid Content-Range from origin".to_string(),
                ));
            };
            if tot == 0 {
                return Err(BlobError::OriginHttp(
                    502,
                    "origin returned empty blob".to_string(),
                ));
            }
            if tot > store.config.max_bytes {
                return Err(BlobError::PayloadTooLarge(
                    "blob exceeds max_bytes".to_string(),
                ));
            }
            if rs != 0 || re_end_val < rs || re_end_val >= tot {
                return Err(BlobError::OriginHttp(
                    502,
                    format!("invalid initial Content-Range {rs}-{re_end_val}/{tot}"),
                ));
            }
            r_end = re_end_val;
            total = tot;
            etag0 = head.etag.clone().unwrap_or_default();
            let expected_first = r_end - rs + 1;
            if *reserved < total {
                *reserved += store.reserve_space(total - *reserved);
            }
            let file = fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(tmp_path)
                .map_err(BlobError::Io)?;
            ftruncate_retry(&file, total, Some(store))?;
            let mut first_written: u64 = 0;
            let max_bytes = store.config.max_bytes;
            let store_ref = store.clone();
            let body_res = read_resp_body(&mut conn, &head, timeout, |chunk| {
                let next_w = first_written.saturating_add(chunk.len() as u64);
                if next_w > max_bytes {
                    return Err(BlobError::PayloadTooLarge(
                        "blob exceeds max_bytes".to_string(),
                    ));
                }
                if next_w > expected_first {
                    return Err(BlobError::OriginHttp(
                        502,
                        format!("oversized first range {rs}-{r_end}"),
                    ));
                }
                pwrite_all(&file, chunk, first_written, Some(&store_ref))?;
                first_written = next_w;
                Ok(())
            })
            .await;

            match body_res {
                Ok(_) => {
                    if first_written != expected_first {
                        last_err = Some(BlobError::Timeout(format!(
                            "short first range {rs}-{r_end}: got {first_written}, expected {expected_first}"
                        )));
                        if attempt < 3 {
                            tokio::time::sleep(Duration::from_millis(200 * (1 << attempt))).await;
                            continue;
                        }
                        return Err(last_err.unwrap());
                    }
                    got_206 = true;
                    break;
                }
                Err(e @ BlobError::PayloadTooLarge(_))
                | Err(e @ BlobError::OriginHttp(_, _)) => return Err(e),
                Err(e) => {
                    last_err = Some(e);
                    if attempt < 3 {
                        tokio::time::sleep(Duration::from_millis(200 * (1 << attempt))).await;
                        continue;
                    }
                    return Err(last_err.unwrap());
                }
            }
        }

        if head.status == 200 {
            let resp_etag = head.etag.clone().unwrap_or_default();
            let expected_len: Option<u64> = if let Some(ref cl) = head.content_length {
                let cl_s = cl.trim();
                if !is_digits(cl_s) {
                    return Err(BlobError::OriginHttp(
                        502,
                        "invalid origin Content-Length".to_string(),
                    ));
                }
                let n: u64 = cl_s.parse().map_err(|_| {
                    BlobError::OriginHttp(502, "invalid origin Content-Length".to_string())
                })?;
                if n > store.config.max_bytes {
                    return Err(BlobError::PayloadTooLarge(
                        "blob exceeds max_bytes".to_string(),
                    ));
                }
                if *reserved < n {
                    *reserved += store.reserve_space(n - *reserved);
                }
                Some(n)
            } else {
                None
            };

            let file = fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(tmp_path)
                .map_err(BlobError::Io)?;
            let mut size: u64 = 0;
            let max_bytes = store.config.max_bytes;
            let store_ref = store.clone();
            let body_res = read_resp_body(&mut conn, &head, timeout, |chunk| {
                let next_s = size.saturating_add(chunk.len() as u64);
                if next_s > max_bytes {
                    return Err(BlobError::PayloadTooLarge(
                        "blob exceeds max_bytes".to_string(),
                    ));
                }
                if expected_len.is_none() {
                    *reserved += store_ref.reserve_space(chunk.len() as u64);
                }
                pwrite_all(&file, chunk, size, Some(&store_ref))?;
                size = next_s;
                Ok(())
            })
            .await;

            match body_res {
                Ok(_) => {
                    if size == 0 {
                        return Err(BlobError::OriginHttp(
                            502,
                            "origin returned empty blob".to_string(),
                        ));
                    }
                    if let Some(exp) = expected_len {
                        if size != exp {
                            last_err = Some(BlobError::Timeout(format!(
                                "truncated origin stream {size}/{exp}"
                            )));
                            if attempt < 3 {
                                tokio::time::sleep(Duration::from_millis(200 * (1 << attempt)))
                                    .await;
                                continue;
                            }
                            return Err(last_err.unwrap());
                        }
                    }
                    return Ok((size, resp_etag));
                }
                Err(e @ BlobError::PayloadTooLarge(_))
                | Err(e @ BlobError::OriginHttp(_, _)) => return Err(e),
                Err(e) => {
                    last_err = Some(e);
                    if attempt < 3 {
                        tokio::time::sleep(Duration::from_millis(200 * (1 << attempt))).await;
                        continue;
                    }
                    return Err(last_err.unwrap());
                }
            }
        }

        let body = read_small_error_body(&mut conn, &head, timeout).await;
        if matches!(head.status, 500 | 502 | 503 | 504) && attempt < 3 {
            tokio::time::sleep(Duration::from_millis(200 * (1 << attempt))).await;
            continue;
        }
        let st = if head.status == 404 { 404 } else { 502 };
        return Err(BlobError::OriginHttp(
            st,
            format!("origin HTTP {}: {body}", head.status),
        ));
    }

    if !got_206 {
        return Err(last_err.unwrap_or_else(|| {
            BlobError::OriginHttp(502, "origin fetch failed".to_string())
        }));
    }

    if r_end + 1 >= total {
        return Ok((total, etag0));
    }

    let file = Arc::new(
        fs::OpenOptions::new()
            .write(true)
            .open(tmp_path)
            .map_err(BlobError::Io)?,
    );
    let cancel = Arc::new(AtomicBool::new(false));
    if total <= store.config.range_threshold_bytes {
        fetch_and_pwrite_origin_range(
            store,
            &parsed,
            pinned_ip,
            r_end + 1,
            total - 1,
            total,
            &file,
            timeout,
            &cancel,
            &etag0,
        )
        .await?;
        return Ok((total, etag0));
    }

    let mut ranges = Vec::new();
    let mut s = r_end + 1;
    while s < total {
        let e = (s + chunk_bytes - 1).min(total - 1);
        ranges.push((s, e));
        s += chunk_bytes;
    }

    let max_workers = store.config.range_workers.min(ranges.len()).max(1);
    let max_inflight = (max_workers * 2).max(2);
    let mut join_set = JoinSet::new();
    let mut idx = 0usize;

    loop {
        while idx < ranges.len()
            && join_set.len() < max_inflight
            && !cancel.load(Ordering::Relaxed)
        {
            let (rs, re) = ranges[idx];
            idx += 1;
            let st_c = store.clone();
            let parsed_c = parsed.clone();
            let file_c = file.clone();
            let cancel_c = cancel.clone();
            let etag_c = etag0.clone();
            join_set.spawn(async move {
                fetch_and_pwrite_origin_range(
                    &st_c, &parsed_c, pinned_ip, rs, re, total, &file_c, timeout, &cancel_c,
                    &etag_c,
                )
                .await
            });
        }
        let Some(res) = join_set.join_next().await else {
            break;
        };
        match res {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                cancel.store(true, Ordering::Relaxed);
                join_set.abort_all();
                return Err(e);
            }
            Err(join_err) => {
                cancel.store(true, Ordering::Relaxed);
                join_set.abort_all();
                return Err(BlobError::Other(format!("range task failed: {join_err}")));
            }
        }
    }

    Ok((total, etag0))
}

pub async fn http_range_once(
    store: &BlobStore,
    parsed: &ParsedOrigin,
    pinned_ip: IpAddr,
    range_hdr: &str,
    connect_timeout: Duration,
    read_timeout: Duration,
    expected_etag: &str,
    allow_200: bool,
    max_resp_bytes: u64,
) -> Result<(Vec<u8>, u64, u64, u64, String), BlobError> {
    let cap_bytes = store.config.max_bytes.min(max_resp_bytes);
    let mut req_headers: Vec<(&str, &str)> =
        vec![("Range", range_hdr), ("Connection", "keep-alive")];
    if !expected_etag.is_empty() {
        req_headers.push(("If-Match", expected_etag));
    }
    let (mut conn, head) = send_range_get_with_pool(
        Some(&store.origin_pool),
        store.origin_pool.tls_connector(),
        parsed,
        pinned_ip,
        &req_headers,
        connect_timeout,
        read_timeout,
    )
    .await
    .map_err(BlobError::Io)?;

    if head.status == 416 {
        let cr = head.content_range.clone().unwrap_or_default();
        let _ = read_small_error_body(&mut conn, &head, read_timeout).await;
        let total_star = parse_content_range_star(&cr).unwrap_or(0);
        return Err(BlobError::RangeUnsatisfiable(total_star));
    }
    if head.status == 412 {
        let _ = read_small_error_body(&mut conn, &head, read_timeout).await;
        return Err(BlobError::ETagMismatch(
            "origin returned 412 Precondition Failed".to_string(),
        ));
    }
    if head.status == 200 && !allow_200 {
        let _ = read_small_error_body(&mut conn, &head, read_timeout).await;
        return Err(BlobError::OriginHttp(
            502,
            "origin ignored Range header".to_string(),
        ));
    }
    if head.status != 200 && head.status != 206 {
        let body = read_small_error_body(&mut conn, &head, read_timeout).await;
        let st = if head.status == 404 { 404 } else { 502 };
        return Err(BlobError::OriginHttp(
            st,
            format!("origin HTTP {}: {body}", head.status),
        ));
    }
    let resp_etag = head.etag.clone().unwrap_or_default();
    if !expected_etag.is_empty() && !resp_etag.is_empty() && resp_etag != expected_etag {
        return Err(BlobError::ETagMismatch(
            "origin ETag changed during sparse fetch".to_string(),
        ));
    }

    if head.status == 206 {
        let Some(ref cr) = head.content_range else {
            return Err(BlobError::OriginHttp(
                502,
                "invalid Content-Range \"\"".to_string(),
            ));
        };
        let Some((rs, re_end, total)) = parse_content_range_span(cr) else {
            return Err(BlobError::OriginHttp(
                502,
                format!("invalid Content-Range {cr:?}"),
            ));
        };
        if total == 0 || rs > re_end || re_end >= total {
            return Err(BlobError::OriginHttp(
                502,
                format!("invalid Content-Range {cr:?}"),
            ));
        }
        if total > store.config.max_bytes {
            return Err(BlobError::PayloadTooLarge(
                "blob exceeds max_bytes".to_string(),
            ));
        }
        let expected_len = re_end - rs + 1;
        if expected_len > cap_bytes {
            return Err(BlobError::OriginHttp(
                502,
                format!("upstream range {rs}-{re_end} exceeds buffer cap {cap_bytes}"),
            ));
        }
        let mut data = Vec::with_capacity((expected_len as usize).min(16 * 1024 * 1024));
        let reusable = read_resp_body(&mut conn, &head, read_timeout, |chunk| {
            if (data.len() as u64).saturating_add(chunk.len() as u64) > expected_len {
                return Err(BlobError::OriginHttp(
                    502,
                    format!("oversized range {rs}-{re_end}: > {expected_len}"),
                ));
            }
            data.extend_from_slice(chunk);
            Ok(())
        })
        .await?;
        if (data.len() as u64) != expected_len {
            return Err(BlobError::Timeout(format!(
                "short range {rs}-{re_end}: got {}, expected {expected_len}",
                data.len()
            )));
        }
        if reusable {
            store.origin_pool.release(parsed, pinned_ip, conn);
        }
        return Ok((data, rs, re_end, total, resp_etag));
    }

    // 200 OK full small object
    if let Some(ref cl) = head.content_length {
        let cl_s = cl.trim();
        if is_digits(cl_s) {
            if let Ok(n) = cl_s.parse::<u64>() {
                if n > cap_bytes {
                    return Err(BlobError::OriginHttp(
                        502,
                        format!("upstream 200 response {cl_s} exceeds sparse buffer cap {cap_bytes}"),
                    ));
                }
            }
        }
    }
    let mut data = Vec::new();
    let reusable = read_resp_body(&mut conn, &head, read_timeout, |chunk| {
        if (data.len() as u64).saturating_add(chunk.len() as u64) > cap_bytes {
            return Err(BlobError::OriginHttp(
                502,
                format!("upstream 200 response exceeds sparse buffer cap {cap_bytes}"),
            ));
        }
        data.extend_from_slice(chunk);
        Ok(())
    })
    .await?;
    if data.is_empty() {
        return Err(BlobError::OriginHttp(
            502,
            "origin returned empty blob".to_string(),
        ));
    }
    if reusable {
        store.origin_pool.release(parsed, pinned_ip, conn);
    }
    let len = data.len() as u64;
    Ok((data, 0, len - 1, len, resp_etag))
}

pub async fn fetch_upstream_range(
    store: &BlobStore,
    origin_parsed: Option<&ParsedOrigin>,
    pinned_ip: Option<IpAddr>,
    range_hdr: &str,
    peer_url: &str,
    expected_etag: &str,
    allow_200_from_nonzero: bool,
    max_resp_bytes: u64,
) -> Result<(Vec<u8>, u64, u64, u64, String, &'static str), BlobError> {
    if !peer_url.is_empty() {
        if let Ok(u) = url::Url::parse(peer_url) {
            let host = match u.host() {
                Some(url::Host::Ipv4(ip)) => ip.to_string(),
                Some(url::Host::Ipv6(ip)) => ip.to_string(),
                Some(url::Host::Domain(d)) => d.to_string(),
                None => String::new(),
            };
            if let Ok(peer_ip) = host.parse::<IpAddr>() {
                let scheme = u.scheme().to_ascii_lowercase();
                let default_port = if scheme == "https" { 443 } else { 80 };
                let port = u.port().unwrap_or(default_port);
                let mut target = u.path().to_string();
                if target.is_empty() {
                    target.push('/');
                }
                if let Some(q) = u.query() {
                    target.push('?');
                    target.push_str(q);
                }
                let p_parsed = ParsedOrigin {
                    scheme,
                    host,
                    port,
                    target,
                    host_header: if port == default_port {
                        peer_ip.to_string()
                    } else {
                        format!("{peer_ip}:{port}")
                    },
                };
                match http_range_once(
                    store,
                    &p_parsed,
                    peer_ip,
                    range_hdr,
                    Duration::from_secs_f64(PEER_CONNECT_TIMEOUT_SECS),
                    Duration::from_secs_f64(PEER_READ_TIMEOUT_SECS.min(PULL_THROUGH_TIMEOUT_SECS)),
                    expected_etag,
                    allow_200_from_nonzero,
                    max_resp_bytes,
                )
                .await
                {
                    Ok((d, rs, re, tot, et)) => return Ok((d, rs, re, tot, et, "peer")),
                    Err(e @ BlobError::RangeUnsatisfiable(_))
                    | Err(e @ BlobError::ETagMismatch(_))
                    | Err(e @ BlobError::PayloadTooLarge(_)) => return Err(e),
                    Err(e) => {
                        crate::blob_cache::config::log_line(&format!(
                            "peer range miss: {} {} {e}",
                            p_parsed.netloc(),
                            p_parsed.target.split('?').next().unwrap_or("/")
                        ));
                    }
                }
            }
        }
    }

    let (Some(op), Some(pip)) = (origin_parsed, pinned_ip) else {
        return Err(BlobError::OriginHttp(404, "peer range miss".to_string()));
    };

    let mut last_err: Option<BlobError> = None;
    for attempt in 0..4u32 {
        match http_range_once(
            store,
            op,
            pip,
            range_hdr,
            Duration::from_secs(5),
            Duration::from_secs_f64(PULL_THROUGH_TIMEOUT_SECS),
            expected_etag,
            allow_200_from_nonzero,
            max_resp_bytes,
        )
        .await
        {
            Ok((d, rs, re, tot, et)) => return Ok((d, rs, re, tot, et, "origin")),
            Err(e @ BlobError::RangeUnsatisfiable(_))
            | Err(e @ BlobError::ETagMismatch(_))
            | Err(e @ BlobError::PayloadTooLarge(_)) => return Err(e),
            Err(BlobError::OriginHttp(st, msg)) => {
                if matches!(st, 500 | 502 | 503 | 504) && attempt < 3 {
                    last_err = Some(BlobError::OriginHttp(st, msg));
                    tokio::time::sleep(Duration::from_millis(200 * (1 << attempt))).await;
                    continue;
                }
                return Err(BlobError::OriginHttp(st, msg));
            }
            Err(e) => {
                last_err = Some(e);
                if attempt < 3 {
                    tokio::time::sleep(Duration::from_millis(200 * (1 << attempt))).await;
                    continue;
                }
                break;
            }
        }
    }
    let _ = now_unix_secs();
    Err(BlobError::OriginHttp(
        502,
        format!(
            "origin range failed: {}",
            last_err.map(|e| e.to_string()).unwrap_or_default()
        ),
    ))
}
