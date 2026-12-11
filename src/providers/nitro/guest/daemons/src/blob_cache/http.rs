use crate::blob_cache::auth::{
    is_range_syntax, parse_byte_range, sha256_hex, validate_blob_key, verify_sig, RangeParse,
};
use crate::blob_cache::config::{
    log_line, MAX_HEADER_BYTES, MAX_LINE_BYTES, MAX_TRAILERS, MAX_WARM_BODY, PUT_STREAM_CHUNK,
    SENDFILE_CHUNK, SOCKET_TIMEOUT_SECS, STREAM_CHUNK,
};
use crate::blob_cache::sparse::SparseRangeLookup;
use crate::blob_cache::ssrf::{resolve_origin_url, validate_origin_url, validate_peer_url};
use crate::blob_cache::store::{pwrite_all, BlobError, BlobStore};
use bytes::BytesMut;
use percent_encoding::percent_decode_str;
use std::collections::HashMap;
use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt, Interest};
use tokio::net::TcpStream;

struct ParsedRequest {
    method: String,
    raw_target: String,
    is_http10: bool,
    headers: Vec<(String, String)>,
}

impl ParsedRequest {
    fn header_all(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }

    fn header_first(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

enum BodyError {
    MissingLength,
    BadRequest(String),
    PayloadTooLarge(String),
    InsufficientStorage(String),
    Io,
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn status_reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        202 => "Accepted",
        206 => "Partial Content",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        411 => "Length Required",
        413 => "Payload Too Large",
        416 => "Range Not Satisfiable",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        507 => "Insufficient Storage",
        _ => "Error",
    }
}

async fn send_bytes(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
    close: bool,
) -> io::Result<()> {
    let mut hdr = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n",
        status,
        status_reason(status),
        content_type,
        body.len()
    );
    if close {
        hdr.push_str("Connection: close\r\n");
    }
    hdr.push_str("\r\n");
    stream.write_all(hdr.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await
}

async fn send_json(
    stream: &mut TcpStream,
    status: u16,
    obj: serde_json::Value,
    close: bool,
) -> io::Result<()> {
    let body = serde_json::to_vec(&obj).unwrap_or_else(|_| b"{}".to_vec());
    send_bytes(stream, status, "application/json", &body, close).await
}

async fn send_head_status(
    stream: &mut TcpStream,
    status: u16,
    headers: &[(&str, &str)],
    close: bool,
) -> io::Result<()> {
    let mut hdr = format!("HTTP/1.1 {} {}\r\n", status, status_reason(status));
    if headers.is_empty() {
        hdr.push_str("Content-Length: 0\r\n");
    } else {
        for (k, v) in headers {
            hdr.push_str(k);
            hdr.push_str(": ");
            hdr.push_str(v);
            hdr.push_str("\r\n");
        }
    }
    if close {
        hdr.push_str("Connection: close\r\n");
    }
    hdr.push_str("\r\n");
    stream.write_all(hdr.as_bytes()).await?;
    stream.flush().await
}

async fn send_file_range(
    stream: &mut TcpStream,
    file: &fs::File,
    start: u64,
    length: u64,
    close: &mut bool,
) -> io::Result<bool> {
    stream.flush().await?;
    if length == 0 {
        return Ok(false);
    }
    let out_fd = stream.as_raw_fd();
    let in_fd = file.as_raw_fd();
    let mut off = start as libc::off_t;
    let mut remaining = length as usize;
    let mut sent_total = 0usize;
    let timeout = Duration::from_secs_f64(SOCKET_TIMEOUT_SECS);
    let mut deadline = Instant::now() + timeout;

    while remaining > 0 {
        let now = Instant::now();
        if now >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "sendfile write stall timeout",
            ));
        }
        tokio::time::timeout(deadline - now, stream.writable())
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "sendfile write stall timeout")
            })??;

        let res = stream.try_io(Interest::WRITABLE, || loop {
            let to_send = remaining.min(SENDFILE_CHUNK);
            let n = unsafe { libc::sendfile(out_fd, in_fd, &mut off, to_send) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            return Ok(n as usize);
        });

        match res {
            Ok(0) => break,
            Ok(n) => {
                remaining -= n;
                sent_total += n;
                deadline = Instant::now() + timeout;
            }
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(ref e)
                if sent_total == 0
                    && matches!(
                        e.raw_os_error(),
                        Some(libc::ENOSYS | libc::EINVAL | libc::ENOTSOCK | libc::EOPNOTSUPP)
                    ) =>
            {
                // Fallback to pread/write loop
                let mut pos = start;
                let mut rem = length as usize;
                let mut chunk = vec![0u8; STREAM_CHUNK.min(rem)];
                while rem > 0 {
                    let want = chunk.len().min(rem);
                    let n = file.read_at(&mut chunk[..want], pos)?;
                    if n == 0 {
                        break;
                    }
                    stream.write_all(&chunk[..n]).await?;
                    pos += n as u64;
                    rem -= n;
                }
                if rem > 0 {
                    *close = true;
                }
                stream.flush().await?;
                return Ok(false);
            }
            Err(e) => return Err(e),
        }
    }
    if remaining > 0 {
        *close = true;
    }
    Ok(true)
}

async fn read_request_head(
    stream: &mut TcpStream,
    buf: &mut BytesMut,
) -> Result<Option<ParsedRequest>, io::Error> {
    let io_timeout = Duration::from_secs_f64(SOCKET_TIMEOUT_SECS);
    let header_end;
    loop {
        if let Some(pos) = find_subslice(buf, b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "request headers too large",
            ));
        }
        let n = tokio::time::timeout(io_timeout, stream.read_buf(buf))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "header read timeout"))??;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF in request headers",
            ));
        }
    }

    let head_bytes = buf.split_to(header_end);
    let mut headers_arr = [httparse::EMPTY_HEADER; 128];
    let mut req = httparse::Request::new(&mut headers_arr);
    match req.parse(&head_bytes) {
        Ok(httparse::Status::Complete(_)) => {}
        Ok(httparse::Status::Partial) | Err(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed HTTP request",
            ));
        }
    }

    let method = req
        .method
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing method"))?
        .to_string();
    let raw_target = req
        .path
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing path"))?
        .to_string();
    let is_http10 = req.version.unwrap_or(1) == 0;
    let headers = req
        .headers
        .iter()
        .map(|h| {
            (
                h.name.to_string(),
                String::from_utf8_lossy(h.value).to_string(),
            )
        })
        .collect();

    Ok(Some(ParsedRequest {
        method,
        raw_target,
        is_http10,
        headers,
    }))
}

fn parse_path_and_query(raw_target: &str) -> Result<(String, HashMap<String, Vec<String>>), String> {
    let target_part = if let Some(rest) = raw_target
        .strip_prefix("http://")
        .or_else(|| raw_target.strip_prefix("https://"))
    {
        if let Some(pos) = rest.find('/') {
            &rest[pos..]
        } else {
            "/"
        }
    } else {
        raw_target
    };
    let (raw_path, raw_query) = match target_part.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target_part, None),
    };
    let path = percent_decode_str(raw_path)
        .decode_utf8()
        .map_err(|_| "invalid UTF-8 path".to_string())?
        .into_owned();
    let mut qs: HashMap<String, Vec<String>> = HashMap::new();
    if let Some(q) = raw_query {
        for (k, v) in form_urlencoded::parse(q.as_bytes()) {
            qs.entry(k.into_owned()).or_default().push(v.into_owned());
        }
    }
    Ok((path, qs))
}

fn qs_first<'a>(qs: &'a HashMap<String, Vec<String>>, name: &str) -> &'a str {
    qs.get(name)
        .and_then(|v| v.first())
        .map(|s| s.as_str())
        .unwrap_or("")
}

async fn read_crlf_line(
    stream: &mut TcpStream,
    buf: &mut BytesMut,
    timeout: Duration,
) -> Result<Vec<u8>, BodyError> {
    loop {
        if let Some(lf_pos) = buf.iter().position(|&b| b == b'\n') {
            if lf_pos >= MAX_LINE_BYTES {
                return Err(BodyError::BadRequest(
                    "invalid or oversized chunked body line".to_string(),
                ));
            }
            if lf_pos == 0 || buf[lf_pos - 1] != b'\r' {
                return Err(BodyError::BadRequest(
                    "invalid or oversized chunked body line".to_string(),
                ));
            }
            let line = buf.split_to(lf_pos + 1);
            return Ok(line.to_vec());
        }
        if buf.len() > MAX_LINE_BYTES {
            return Err(BodyError::BadRequest(
                "invalid or oversized chunked body line".to_string(),
            ));
        }
        let n = tokio::time::timeout(timeout, stream.read_buf(buf))
            .await
            .map_err(|_| BodyError::Io)
            .map_err_flatten()?;
        if n == 0 {
            return Err(BodyError::BadRequest(
                "invalid or oversized chunked body line".to_string(),
            ));
        }
    }
}

trait MapErrFlatten<T> {
    fn map_err_flatten(self) -> Result<T, BodyError>;
}
impl<T> MapErrFlatten<T> for Result<io::Result<T>, BodyError> {
    fn map_err_flatten(self) -> Result<T, BodyError> {
        match self {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(_e)) => Err(BodyError::Io),
            Err(be) => Err(be),
        }
    }
}

enum BodyKind {
    Chunked,
    ContentLength(u64),
}

fn validate_request_framing(
    req: &ParsedRequest,
    max_bytes: u64,
) -> Result<BodyKind, BodyError> {
    let te_headers = req.header_all("Transfer-Encoding");
    let cl_headers = req.header_all("Content-Length");
    if !te_headers.is_empty() && !cl_headers.is_empty() {
        return Err(BodyError::BadRequest(
            "conflicting Transfer-Encoding and Content-Length headers".to_string(),
        ));
    }
    if !te_headers.is_empty() {
        if te_headers.iter().any(|h| h.trim().is_empty()) {
            return Err(BodyError::BadRequest(
                "empty Transfer-Encoding header".to_string(),
            ));
        }
        let mut codings = Vec::new();
        for hdr in te_headers {
            for tok in hdr.split(',') {
                let t = tok.trim().to_ascii_lowercase();
                if !t.is_empty() {
                    codings.push(t);
                }
            }
        }
        if codings != ["chunked"] {
            return Err(BodyError::BadRequest(
                "unsupported Transfer-Encoding".to_string(),
            ));
        }
        return Ok(BodyKind::Chunked);
    }

    if cl_headers.is_empty() {
        return Err(BodyError::MissingLength);
    }
    if cl_headers.len() != 1 {
        return Err(BodyError::BadRequest(
            "duplicate Content-Length headers".to_string(),
        ));
    }
    let cl_str = cl_headers[0].trim();
    if cl_str.is_empty() || !cl_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(BodyError::BadRequest("invalid Content-Length".to_string()));
    }
    let len: u64 = cl_str
        .parse()
        .map_err(|_| BodyError::BadRequest("invalid Content-Length".to_string()))?;
    if len > max_bytes {
        return Err(BodyError::PayloadTooLarge(
            "blob exceeds max_bytes".to_string(),
        ));
    }
    Ok(BodyKind::ContentLength(len))
}

async fn consume_request_body<F>(
    stream: &mut TcpStream,
    buf: &mut BytesMut,
    req: &ParsedRequest,
    max_bytes: u64,
    mut on_chunk: F,
) -> Result<(), BodyError>
where
    F: FnMut(&[u8], Option<u64>) -> Result<(), BlobError>,
{
    let framing = validate_request_framing(req, max_bytes)?;
    let timeout = Duration::from_secs_f64(SOCKET_TIMEOUT_SECS);
    match framing {
        BodyKind::ContentLength(expected) => {
            on_chunk(&[], Some(expected)).map_err(blob_to_body_err)?;
            let mut remaining = expected;
            while remaining > 0 {
                if buf.is_empty() {
                    let n = tokio::time::timeout(timeout, stream.read_buf(buf))
                        .await
                        .map_err(|_| BodyError::Io)
                        .map_err_flatten()?;
                    if n == 0 {
                        return Err(BodyError::BadRequest(
                            "unexpected EOF in request body".to_string(),
                        ));
                    }
                }
                let take = (remaining.min(PUT_STREAM_CHUNK as u64).min(buf.len() as u64)) as usize;
                let data = buf.split_to(take);
                on_chunk(&data, None).map_err(blob_to_body_err)?;
                remaining -= take as u64;
            }
            Ok(())
        }
        BodyKind::Chunked => {
            let mut total: u64 = 0;
            loop {
                let line = read_crlf_line(stream, buf, timeout).await?;
                let no_crlf = &line[..line.len() - 2];
                let semi = no_crlf.iter().position(|&b| b == b';').unwrap_or(no_crlf.len());
                let size_hex = &no_crlf[..semi];
                // Trim spaces around size_hex like python `.strip()`
                let size_hex_str = std::str::from_utf8(size_hex).unwrap_or("").trim();
                if size_hex_str.is_empty()
                    || size_hex_str.len() > 16
                    || !size_hex_str.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    return Err(BodyError::BadRequest("invalid chunk size".to_string()));
                }
                let size = u64::from_str_radix(size_hex_str, 16)
                    .map_err(|_| BodyError::BadRequest("invalid chunk size".to_string()))?;
                if size == 0 {
                    for _ in 0..=MAX_TRAILERS {
                        let trailer = read_crlf_line(stream, buf, timeout).await?;
                        if trailer.as_slice() == b"\r\n" {
                            return Ok(());
                        }
                    }
                    return Err(BodyError::BadRequest(
                        "too many chunked trailers".to_string(),
                    ));
                }
                if total.saturating_add(size) > max_bytes {
                    return Err(BodyError::PayloadTooLarge(
                        "blob exceeds max_bytes".to_string(),
                    ));
                }
                let mut remaining = size;
                while remaining > 0 {
                    if buf.is_empty() {
                        let n = tokio::time::timeout(timeout, stream.read_buf(buf))
                            .await
                            .map_err(|_| BodyError::Io)
                            .map_err_flatten()?;
                        if n == 0 {
                            return Err(BodyError::BadRequest(
                                "unexpected EOF inside chunk data".to_string(),
                            ));
                        }
                    }
                    let take =
                        (remaining.min(PUT_STREAM_CHUNK as u64).min(buf.len() as u64)) as usize;
                    let data = buf.split_to(take);
                    total += take as u64;
                    if total > max_bytes {
                        return Err(BodyError::PayloadTooLarge(
                            "blob exceeds max_bytes".to_string(),
                        ));
                    }
                    on_chunk(&data, None).map_err(blob_to_body_err)?;
                    remaining -= take as u64;
                }
                while buf.len() < 2 {
                    let n = tokio::time::timeout(timeout, stream.read_buf(buf))
                        .await
                        .map_err(|_| BodyError::Io)
                        .map_err_flatten()?;
                    if n == 0 {
                        return Err(BodyError::BadRequest(
                            "missing CRLF after chunk".to_string(),
                        ));
                    }
                }
                let crlf = buf.split_to(2);
                if crlf.as_ref() != b"\r\n" {
                    return Err(BodyError::BadRequest(
                        "missing CRLF after chunk".to_string(),
                    ));
                }
            }
        }
    }
}

fn blob_to_body_err(e: BlobError) -> BodyError {
    match e {
        BlobError::PayloadTooLarge(m) => BodyError::PayloadTooLarge(m),
        BlobError::InsufficientStorage(m) => BodyError::InsufficientStorage(m),
        BlobError::Io(_) => BodyError::Io,
        other => BodyError::BadRequest(other.to_string()),
    }
}

async fn read_small_json_body(
    stream: &mut TcpStream,
    buf: &mut BytesMut,
    req: &ParsedRequest,
    close: &mut bool,
) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    match consume_request_body(stream, buf, req, MAX_WARM_BODY as u64, |chunk, _cl| {
        if !chunk.is_empty() {
            out.extend_from_slice(chunk);
        }
        Ok(())
    })
    .await
    {
        Ok(()) => Some(out),
        Err(BodyError::MissingLength) => Some(Vec::new()),
        Err(BodyError::PayloadTooLarge(m)) => {
            *close = true;
            let _ = send_json(stream, 413, serde_json::json!({"error": m}), true).await;
            None
        }
        Err(BodyError::InsufficientStorage(m)) => {
            *close = true;
            let _ = send_json(stream, 507, serde_json::json!({"error": m}), true).await;
            None
        }
        Err(BodyError::BadRequest(m)) => {
            *close = true;
            let _ = send_json(stream, 400, serde_json::json!({"error": m}), true).await;
            None
        }
        Err(BodyError::Io) => {
            *close = true;
            None
        }
    }
}

pub async fn handle_connection(mut stream: TcpStream, store: Arc<BlobStore>) {
    let _ = stream.set_nodelay(true);
    let mut buf = BytesMut::with_capacity(8192);

    loop {
        let req = match read_request_head(&mut stream, &mut buf).await {
            Ok(Some(r)) => r,
            Ok(None) | Err(_) => return,
        };

        let mut close_connection = if req.is_http10 {
            !req.header_all("Connection")
                .iter()
                .any(|v| v.to_ascii_lowercase().contains("keep-alive"))
        } else {
            req.header_all("Connection")
                .iter()
                .any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("close")))
        };

        let Ok((path, qs)) = parse_path_and_query(&req.raw_target) else {
            let _ = send_json(
                &mut stream,
                400,
                serde_json::json!({"error": "invalid request target"}),
                true,
            )
            .await;
            return;
        };

        let res = match req.method.as_str() {
            "HEAD" => handle_head(&mut stream, &store, &path, &qs, &mut close_connection).await,
            "GET" => handle_get(&mut stream, &store, &req, &path, &qs, &mut close_connection).await,
            "PUT" => {
                handle_put(
                    &mut stream,
                    &mut buf,
                    &store,
                    &req,
                    &path,
                    &qs,
                    &mut close_connection,
                )
                .await
            }
            "POST" => {
                handle_post(
                    &mut stream,
                    &mut buf,
                    &store,
                    &req,
                    &path,
                    &qs,
                    &mut close_connection,
                )
                .await
            }
            "DELETE" => {
                handle_delete(&mut stream, &store, &path, &qs, &mut close_connection).await
            }
            _ => {
                close_connection = true;
                send_json(
                    &mut stream,
                    405,
                    serde_json::json!({"error": "method not allowed"}),
                    true,
                )
                .await
            }
        };

        if res.is_err() || close_connection {
            return;
        }
    }
}

async fn verify_auth_or_send(
    stream: &mut TcpStream,
    store: &BlobStore,
    op: &str,
    key: &str,
    qs: &HashMap<String, Vec<String>>,
    origin_hash: &str,
    close: &mut bool,
) -> Result<bool, io::Error> {
    let exp = qs_first(qs, "exp");
    let sig = qs_first(qs, "sig");
    if verify_sig(&store.config.hmac_key, op, key, origin_hash, exp, sig) {
        return Ok(true);
    }
    *close = true;
    send_json(stream, 403, serde_json::json!({"error": "forbidden"}), true).await?;
    Ok(false)
}

async fn verify_pull_through_auth_or_send(
    stream: &mut TcpStream,
    store: &BlobStore,
    key: &str,
    qs: &HashMap<String, Vec<String>>,
    origin: &str,
    close: &mut bool,
) -> Result<bool, io::Error> {
    let exp = qs_first(qs, "exp");
    let sig = qs_first(qs, "sig");
    let origin_hash = sha256_hex(origin.as_bytes());
    if verify_sig(&store.config.hmac_key, "GET", key, &origin_hash, exp, sig) {
        return Ok(true);
    }
    if verify_sig(&store.config.hmac_key, "GET", key, "", exp, sig) {
        let o_exp = qs
            .get("origin_exp")
            .or_else(|| qs.get("warm_exp"))
            .and_then(|v| v.first())
            .map(|s| s.as_str())
            .unwrap_or("");
        let o_sig = qs
            .get("origin_sig")
            .or_else(|| qs.get("warm_sig"))
            .and_then(|v| v.first())
            .map(|s| s.as_str())
            .unwrap_or("");
        if verify_sig(&store.config.hmac_key, "WARM", key, &origin_hash, o_exp, o_sig) {
            return Ok(true);
        }
    }
    *close = true;
    send_json(stream, 403, serde_json::json!({"error": "forbidden"}), true).await?;
    Ok(false)
}

async fn handle_head(
    stream: &mut TcpStream,
    store: &BlobStore,
    path: &str,
    qs: &HashMap<String, Vec<String>>,
    close: &mut bool,
) -> io::Result<()> {
    if path == "/health" {
        return send_head_status(
            stream,
            200,
            &[
                ("Content-Type", "text/plain; charset=utf-8"),
                ("Content-Length", "3"),
            ],
            *close,
        )
        .await;
    }
    let Some(key) = path.strip_prefix("/blobs/") else {
        return send_head_status(stream, 404, &[], *close).await;
    };
    if !validate_blob_key(key) {
        return send_head_status(stream, 400, &[], *close).await;
    }
    let exp = qs_first(qs, "exp");
    let sig = qs_first(qs, "sig");
    if !verify_sig(&store.config.hmac_key, "GET", key, "", exp, sig) {
        *close = true;
        return send_head_status(stream, 403, &[], true).await;
    }
    let Some((size, pin_lbl, etag)) = store.stat(key) else {
        return send_head_status(stream, 404, &[], *close).await;
    };
    let size_s = size.to_string();
    let mut hdrs = vec![
        ("Content-Type", "application/octet-stream"),
        ("Accept-Ranges", "bytes"),
        ("Content-Length", size_s.as_str()),
        ("X-Sbx-Pinned", pin_lbl),
    ];
    if !etag.is_empty() {
        hdrs.push(("ETag", etag.as_str()));
    }
    send_head_status(stream, 200, &hdrs, *close).await
}

async fn stream_file_range_response(
    stream: &mut TcpStream,
    file: &fs::File,
    total_size: u64,
    start: u64,
    end: u64,
    etag: &str,
    source_label: &str,
    close: &mut bool,
) -> io::Result<bool> {
    let length = end - start + 1;
    let mut hdr = format!(
        "HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\nAccept-Ranges: bytes\r\nContent-Range: bytes {start}-{end}/{total_size}\r\nContent-Length: {length}\r\n"
    );
    if !etag.is_empty() {
        hdr.push_str(&format!("ETag: {etag}\r\n"));
    }
    hdr.push_str(&format!("X-Sbx-Cache-Source: {source_label}\r\n"));
    if *close {
        hdr.push_str("Connection: close\r\n");
    }
    hdr.push_str("\r\n");
    stream.write_all(hdr.as_bytes()).await?;
    send_file_range(stream, file, start, length, close).await
}

async fn handle_get(
    stream: &mut TcpStream,
    store: &Arc<BlobStore>,
    req: &ParsedRequest,
    path: &str,
    qs: &HashMap<String, Vec<String>>,
    close: &mut bool,
) -> io::Result<()> {
    let t0 = Instant::now();
    if path == "/health" {
        return send_bytes(stream, 200, "text/plain; charset=utf-8", b"ok\n", *close).await;
    }
    if path == "/stats" {
        if !verify_auth_or_send(stream, store, "STATS", "_stats", qs, "", close).await? {
            return Ok(());
        }
        let flush_q = qs_first(qs, "flush").trim();
        if flush_q.eq_ignore_ascii_case("1") || flush_q.eq_ignore_ascii_case("true") {
            store.flush_pins_sync().await;
        }
        return send_json(stream, 200, store.stats(), *close).await;
    }
    let Some(key) = path.strip_prefix("/blobs/") else {
        return send_json(stream, 404, serde_json::json!({"error": "not found"}), *close).await;
    };
    if !validate_blob_key(key) {
        return send_json(
            stream,
            400,
            serde_json::json!({"error": "invalid blob key"}),
            *close,
        )
        .await;
    }

    let origin = qs_first(qs, "origin").to_string();
    let peer = qs_first(qs, "peer").to_string();

    if !origin.is_empty() {
        if !verify_pull_through_auth_or_send(stream, store, key, qs, &origin, close).await? {
            return Ok(());
        }
        if let Err(reason) = validate_origin_url(
            &origin,
            store.config.allow_insecure_origin,
            store.config.allow_private_origin,
        ) {
            return send_json(stream, 400, serde_json::json!({"error": reason}), *close).await;
        }
    } else if !verify_auth_or_send(stream, store, "GET", key, qs, "", close).await? {
        return Ok(());
    }

    if !peer.is_empty() {
        let peer_exp = qs_first(qs, "peer_exp");
        let peer_sig = qs_first(qs, "peer_sig");
        if let Err((st_code, reason)) =
            validate_peer_url(&store.config, &peer, key, peer_exp, peer_sig)
        {
            *close = true;
            return send_json(stream, st_code, serde_json::json!({"error": reason}), true).await;
        }
    }

    let range_hdr = req.header_first("Range");
    let mut opened = store.open_for_read(key);
    let mut was_hit = opened.is_some();
    let mut source_label = if was_hit { "local" } else { "origin" };

    if opened.is_none() {
        if let Some(rh) = range_hdr {
            if is_range_syntax(rh) {
                if !origin.is_empty() || !peer.is_empty() {
                    let pinned_ip = if !origin.is_empty() {
                        match resolve_origin_url(
                            &origin,
                            store.config.allow_insecure_origin,
                            store.config.allow_private_origin,
                        )
                        .await
                        {
                            Ok((_p, ip)) => Some(ip),
                            Err(reason) => {
                                return send_json(
                                    stream,
                                    400,
                                    serde_json::json!({"error": reason}),
                                    *close,
                                )
                                .await;
                            }
                        }
                    } else {
                        None
                    };
                    let (sp_res, sp_status, sp_err, sp_src, unsat_total) =
                        store.fetch_range(key, rh, &origin, pinned_ip, &peer).await;
                    if sp_status == 416 {
                        let mut hdr = format!(
                            "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{unsat_total}\r\nContent-Length: 0\r\n"
                        );
                        if *close {
                            hdr.push_str("Connection: close\r\n");
                        }
                        hdr.push_str("\r\n");
                        stream.write_all(hdr.as_bytes()).await?;
                        return stream.flush().await;
                    }
                    let Some((f, total_size, start, end, etag)) = sp_res else {
                        let ms = t0.elapsed().as_millis();
                        log_line(&format!(
                            "sbx-timing: phase=cache_get hit=0 pull=1 sparse=1 status={sp_status} key={key} ms={ms}"
                        ));
                        let msg = if sp_err.is_empty() {
                            "sparse range fetch failed".to_string()
                        } else {
                            sp_err
                        };
                        return send_json(stream, sp_status, serde_json::json!({"error": msg}), *close)
                            .await;
                    };
                    let etag_out = if etag.is_empty() {
                        store.etag_for(key)
                    } else {
                        etag
                    };
                    let used_sf = stream_file_range_response(
                        stream,
                        &f,
                        total_size,
                        start,
                        end,
                        &etag_out,
                        &sp_src,
                        close,
                    )
                    .await?;
                    let length = end - start + 1;
                    let ms = t0.elapsed().as_millis();
                    let hit_num = if sp_src == "local" || sp_src == "sparse" {
                        1
                    } else {
                        0
                    };
                    let pull_num = if sp_src == "peer" || sp_src == "origin" {
                        1
                    } else {
                        0
                    };
                    log_line(&format!(
                        "sbx-timing: phase=cache_get hit={hit_num} pull={pull_num} sparse=1 src={sp_src} sendfile={} key={key} bytes={length} range=1 ms={ms}",
                        if used_sf { 1 } else { 0 }
                    ));
                    return Ok(());
                }

                match store.open_sparse_range_if_present(key, rh) {
                    SparseRangeLookup::Unsatisfiable(total) => {
                        let mut hdr = format!(
                            "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{total}\r\nContent-Length: 0\r\n"
                        );
                        if *close {
                            hdr.push_str("Connection: close\r\n");
                        }
                        hdr.push_str("\r\n");
                        stream.write_all(hdr.as_bytes()).await?;
                        return stream.flush().await;
                    }
                    SparseRangeLookup::Hit {
                        file,
                        total_size,
                        start,
                        end,
                        etag,
                    } => {
                        let etag_out = if etag.is_empty() {
                            store.etag_for(key)
                        } else {
                            etag
                        };
                        let used_sf = stream_file_range_response(
                            stream,
                            &file,
                            total_size,
                            start,
                            end,
                            &etag_out,
                            "sparse",
                            close,
                        )
                        .await?;
                        let length = end - start + 1;
                        let ms = t0.elapsed().as_millis();
                        log_line(&format!(
                            "sbx-timing: phase=cache_get hit=1 sparse=1 sendfile={} key={key} bytes={length} range=1 ms={ms}",
                            if used_sf { 1 } else { 0 }
                        ));
                        return Ok(());
                    }
                    SparseRangeLookup::None => {}
                }
            }
        }
    }

    if opened.is_none() && (!origin.is_empty() || !peer.is_empty()) {
        let pinned_ip = if !origin.is_empty() {
            match resolve_origin_url(
                &origin,
                store.config.allow_insecure_origin,
                store.config.allow_private_origin,
            )
            .await
            {
                Ok((_p, ip)) => Some(ip),
                Err(reason) => {
                    return send_json(stream, 400, serde_json::json!({"error": reason}), *close)
                        .await;
                }
            }
        } else {
            None
        };
        let (op_res, status, err_msg, hit) =
            store.fetch_or_wait(key, &origin, pinned_ip, &peer).await;
        was_hit = hit;
        source_label = if was_hit { "local" } else { "origin" };
        if op_res.is_none() {
            let ms = t0.elapsed().as_millis();
            log_line(&format!(
                "sbx-timing: phase=cache_get hit=0 pull=1 status={status} key={key} ms={ms}"
            ));
            let msg = if err_msg.is_empty() {
                "pull-through failed".to_string()
            } else {
                err_msg
            };
            return send_json(stream, status, serde_json::json!({"error": msg}), *close).await;
        }
        opened = op_res;
    }

    let Some((file, total_size, etag_out)) = opened else {
        let ms = t0.elapsed().as_millis();
        log_line(&format!(
            "sbx-timing: phase=cache_get hit=0 key={key} ms={ms}"
        ));
        return send_json(stream, 404, serde_json::json!({"error": "not found"}), *close).await;
    };

    let parsed_range = if let Some(rh) = range_hdr {
        match parse_byte_range(rh, total_size) {
            RangeParse::Unsatisfiable => {
                let mut hdr = format!(
                    "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{total_size}\r\nContent-Length: 0\r\n"
                );
                if *close {
                    hdr.push_str("Connection: close\r\n");
                }
                hdr.push_str("\r\n");
                stream.write_all(hdr.as_bytes()).await?;
                return stream.flush().await;
            }
            other => other,
        }
    } else {
        RangeParse::Ignore
    };

    let pull_num = if !origin.is_empty() && !was_hit { 1 } else { 0 };
    let hit_num = if was_hit { 1 } else { 0 };

    if let RangeParse::Span(start, end) = parsed_range {
        let used_sf = stream_file_range_response(
            stream,
            &file,
            total_size,
            start,
            end,
            &etag_out,
            source_label,
            close,
        )
        .await?;
        let length = end - start + 1;
        let ms = t0.elapsed().as_millis();
        log_line(&format!(
            "sbx-timing: phase=cache_get hit={hit_num} pull={pull_num} sendfile={} key={key} bytes={length} range=1 ms={ms}",
            if used_sf { 1 } else { 0 }
        ));
        Ok(())
    } else {
        let mut hdr = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nAccept-Ranges: bytes\r\nContent-Length: {total_size}\r\n"
        );
        if !etag_out.is_empty() {
            hdr.push_str(&format!("ETag: {etag_out}\r\n"));
        }
        hdr.push_str(&format!("X-Sbx-Cache-Source: {source_label}\r\n"));
        if *close {
            hdr.push_str("Connection: close\r\n");
        }
        hdr.push_str("\r\n");
        stream.write_all(hdr.as_bytes()).await?;
        let used_sf = send_file_range(stream, &file, 0, total_size, close).await?;
        let ms = t0.elapsed().as_millis();
        log_line(&format!(
            "sbx-timing: phase=cache_get hit={hit_num} pull={pull_num} sendfile={} key={key} bytes={total_size} range=0 ms={ms}",
            if used_sf { 1 } else { 0 }
        ));
        Ok(())
    }
}

async fn handle_put(
    stream: &mut TcpStream,
    buf: &mut BytesMut,
    store: &Arc<BlobStore>,
    req: &ParsedRequest,
    path: &str,
    qs: &HashMap<String, Vec<String>>,
    close: &mut bool,
) -> io::Result<()> {
    let t0 = Instant::now();
    let Some(key) = path.strip_prefix("/blobs/") else {
        *close = true;
        return send_json(stream, 404, serde_json::json!({"error": "not found"}), true).await;
    };
    if !validate_blob_key(key) {
        *close = true;
        return send_json(
            stream,
            400,
            serde_json::json!({"error": "invalid blob key"}),
            true,
        )
        .await;
    }

    let pin_raw = qs_first(qs, "pin").trim().to_ascii_lowercase();
    let (pin_kind, required_op) = match pin_raw.as_str() {
        "" | "0" | "false" => (None, "PUT"),
        "pending_s3" => (Some("pending_s3"), "PUT:pending_s3"),
        _ => {
            *close = true;
            return send_json(
                stream,
                403,
                serde_json::json!({"error": "forbidden pin mode"}),
                true,
            )
            .await;
        }
    };
    if !verify_auth_or_send(stream, store, required_op, key, qs, "", close).await? {
        return Ok(());
    }

    if pin_kind == Some("pending_s3") && store.is_shutting_down() {
        *close = true;
        return send_json(
            stream,
            503,
            serde_json::json!({"error": "blob-cache shutting down"}),
            true,
        )
        .await;
    }

    let (fast_hit, fast_gen, fast_added) = match store.try_pin_existing(key, pin_kind) {
        Ok(v) => v,
        Err(BlobError::InsufficientStorage(m)) => {
            *close = true;
            return send_json(stream, 507, serde_json::json!({"error": m}), true).await;
        }
        Err(e) => {
            *close = true;
            return send_json(
                stream,
                500,
                serde_json::json!({"error": e.to_string()}),
                true,
            )
            .await;
        }
    };

    if fast_hit {
        let max_bytes = store.config.max_bytes;
        let drain_res = consume_request_body(stream, buf, req, max_bytes, |_chunk, _cl| Ok(())).await;
        if let Err(err) = drain_res {
            if fast_added {
                if let Some(pk) = pin_kind {
                    store.unpin(key, Some(pk));
                }
            }
            *close = true;
            match err {
                BodyError::PayloadTooLarge(m) => {
                    return send_json(stream, 413, serde_json::json!({"error": m}), true).await;
                }
                BodyError::MissingLength => {
                    return send_json(
                        stream,
                        411,
                        serde_json::json!({"error": "Content-Length or chunked Transfer-Encoding required"}),
                        true,
                    )
                    .await;
                }
                BodyError::InsufficientStorage(m) => {
                    return send_json(stream, 507, serde_json::json!({"error": m}), true).await;
                }
                BodyError::BadRequest(m) => {
                    return send_json(stream, 400, serde_json::json!({"error": m}), true).await;
                }
                BodyError::Io => return Ok(()),
            }
        }
        if pin_kind == Some("pending_s3") {
            if let Err(err_no) = store.ensure_pins_durable(fast_gen).await {
                if fast_added {
                    store.unpin(key, Some("pending_s3"));
                }
                *close = true;
                let st_code = if err_no == Some(libc::ENOSPC) {
                    507
                } else {
                    500
                };
                return send_json(
                    stream,
                    st_code,
                    serde_json::json!({"error": format!("failed to persist pending_s3 pin (errno={err_no:?})")}),
                    true,
                )
                .await;
            }
        }
        let ms = t0.elapsed().as_millis();
        log_line(&format!(
            "sbx-timing: phase=cache_put key={key} bytes=0 existed=1 ms={ms}"
        ));
        return send_json(
            stream,
            200,
            serde_json::json!({"cached": true, "existed": true, "pinned": store.pin_label(key)}),
            *close,
        )
        .await;
    }

    let tmp_path = store.new_temp_path();
    let mut total: u64 = 0;
    let mut reserved: u64 = 0;
    let mut cl_known = false;
    let mut tmp_file: Option<fs::File> = None;

    let stream_res = consume_request_body(
        stream,
        buf,
        req,
        store.config.max_bytes,
        |chunk, cl_hint| {
            if let Some(cl) = cl_hint {
                cl_known = true;
                if cl > 0 {
                    reserved += store.reserve_space(cl);
                }
                return Ok(());
            }
            if tmp_file.is_none() {
                let f = fs::OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .mode(0o600)
                    .open(&tmp_path)
                    .map_err(BlobError::Io)?;
                tmp_file = Some(f);
            }
            if !cl_known && !chunk.is_empty() {
                reserved += store.reserve_space(chunk.len() as u64);
            }
            if !chunk.is_empty() {
                if let Some(ref f) = tmp_file {
                    pwrite_all(f, chunk, total, Some(store))?;
                    total += chunk.len() as u64;
                }
            }
            Ok(())
        },
    )
    .await;

    drop(tmp_file);

    if let Err(err) = stream_res {
        if reserved > 0 {
            store.release_space(reserved);
        }
        let _ = fs::remove_file(&tmp_path);
        *close = true;
        return match err {
            BodyError::PayloadTooLarge(m) => {
                send_json(stream, 413, serde_json::json!({"error": m}), true).await
            }
            BodyError::MissingLength => {
                send_json(
                    stream,
                    411,
                    serde_json::json!({"error": "Content-Length or chunked Transfer-Encoding required"}),
                    true,
                )
                .await
            }
            BodyError::InsufficientStorage(m) => {
                send_json(stream, 507, serde_json::json!({"error": m}), true).await
            }
            BodyError::BadRequest(m) => {
                send_json(stream, 400, serde_json::json!({"error": m}), true).await
            }
            BodyError::Io => Ok(()),
        };
    }

    if total == 0 {
        if reserved > 0 {
            store.release_space(reserved);
        }
        let _ = fs::remove_file(&tmp_path);
        return send_json(
            stream,
            400,
            serde_json::json!({"error": "empty blob"}),
            *close,
        )
        .await;
    }

    let r = reserved;
    let commit_res =
        store.commit_temp_tracked(key, &tmp_path, total, r, pin_kind, true, "");
    let _ = fs::remove_file(&tmp_path);

    let (existed, pin_gen, added_pin) = match commit_res {
        Ok(v) => v,
        Err(BlobError::InsufficientStorage(m)) => {
            *close = true;
            return send_json(stream, 507, serde_json::json!({"error": m}), true).await;
        }
        Err(BlobError::PayloadTooLarge(m)) => {
            *close = true;
            return send_json(stream, 413, serde_json::json!({"error": m}), true).await;
        }
        Err(e) => {
            *close = true;
            return send_json(
                stream,
                500,
                serde_json::json!({"error": e.to_string()}),
                true,
            )
            .await;
        }
    };

    if pin_kind == Some("pending_s3") {
        if let Err(err_no) = store.ensure_pins_durable(pin_gen).await {
            if added_pin {
                store.unpin(key, Some("pending_s3"));
            }
            *close = true;
            let st_code = if err_no == Some(libc::ENOSPC) {
                507
            } else {
                500
            };
            return send_json(
                stream,
                st_code,
                serde_json::json!({"error": format!("failed to persist pending_s3 pin (errno={err_no:?})")}),
                true,
            )
            .await;
        }
    }

    let ms = t0.elapsed().as_millis();
    log_line(&format!(
        "sbx-timing: phase=cache_put key={key} bytes={total} existed={} ms={ms}",
        if existed { 1 } else { 0 }
    ));
    send_json(
        stream,
        200,
        serde_json::json!({"cached": true, "existed": existed, "bytes": total, "pinned": store.pin_label(key)}),
        *close,
    )
    .await
}

async fn handle_post(
    stream: &mut TcpStream,
    buf: &mut BytesMut,
    store: &Arc<BlobStore>,
    req: &ParsedRequest,
    path: &str,
    qs: &HashMap<String, Vec<String>>,
    close: &mut bool,
) -> io::Result<()> {
    if let Some(key) = path.strip_prefix("/pin/") {
        if !validate_blob_key(key) {
            return send_json(
                stream,
                400,
                serde_json::json!({"error": "invalid blob key"}),
                *close,
            )
            .await;
        }
        if qs_first(qs, "exp").is_empty() || qs_first(qs, "sig").is_empty() {
            *close = true;
            return send_json(stream, 403, serde_json::json!({"error": "forbidden"}), true).await;
        }
        let Some(raw) = read_small_json_body(stream, buf, req, close).await else {
            return Ok(());
        };
        let raw_trimmed = String::from_utf8_lossy(&raw).trim().to_string();
        let kind: String = if !raw_trimmed.is_empty() {
            let val: serde_json::Value = match serde_json::from_str(&raw_trimmed) {
                Ok(v) => v,
                Err(_) => {
                    return send_json(
                        stream,
                        400,
                        serde_json::json!({"error": "invalid JSON body"}),
                        *close,
                    )
                    .await;
                }
            };
            let Some(obj) = val.as_object() else {
                return send_json(
                    stream,
                    400,
                    serde_json::json!({"error": "JSON body must be an object"}),
                    *close,
                )
                .await;
            };
            match obj.get("kind") {
                None => "user".to_string(),
                Some(serde_json::Value::String(s)) => s.clone(),
                Some(_) => {
                    return send_json(
                        stream,
                        400,
                        serde_json::json!({"error": "kind must be user or pending_s3"}),
                        *close,
                    )
                    .await;
                }
            }
        } else {
            "user".to_string()
        };
        if kind != "user" && kind != "pending_s3" {
            return send_json(
                stream,
                400,
                serde_json::json!({"error": "kind must be user or pending_s3"}),
                *close,
            )
            .await;
        }
        if !verify_auth_or_send(stream, store, &format!("PIN:{kind}"), key, qs, "", close).await? {
            return Ok(());
        }
        let (ok, pin_gen, added_pin) = match store.pin_tracked(key, &kind) {
            Ok(v) => v,
            Err(BlobError::InsufficientStorage(m)) => {
                return send_json(stream, 507, serde_json::json!({"error": m}), *close).await;
            }
            Err(e) => {
                return send_json(
                    stream,
                    500,
                    serde_json::json!({"error": e.to_string()}),
                    *close,
                )
                .await;
            }
        };
        if !ok {
            return send_json(stream, 404, serde_json::json!({"error": "not found"}), *close).await;
        }
        if kind == "pending_s3" {
            if let Err(err_no) = store.ensure_pins_durable(pin_gen).await {
                if added_pin {
                    store.unpin(key, Some("pending_s3"));
                }
                let st_code = if err_no == Some(libc::ENOSPC) {
                    507
                } else {
                    500
                };
                return send_json(
                    stream,
                    st_code,
                    serde_json::json!({"error": format!("failed to persist pending_s3 pin (errno={err_no:?})")}),
                    *close,
                )
                .await;
            }
        }
        return send_json(
            stream,
            200,
            serde_json::json!({"key": key, "pinned": store.pin_label(key)}),
            *close,
        )
        .await;
    }

    let Some(key) = path.strip_prefix("/warm/") else {
        *close = true;
        return send_json(stream, 404, serde_json::json!({"error": "not found"}), true).await;
    };
    if !validate_blob_key(key) {
        *close = true;
        return send_json(
            stream,
            400,
            serde_json::json!({"error": "invalid blob key"}),
            true,
        )
        .await;
    }
    if qs_first(qs, "exp").is_empty() || qs_first(qs, "sig").is_empty() {
        *close = true;
        return send_json(stream, 403, serde_json::json!({"error": "forbidden"}), true).await;
    }
    let Some(raw_body) = read_small_json_body(stream, buf, req, close).await else {
        return Ok(());
    };
    let val: serde_json::Value = match serde_json::from_slice(&raw_body) {
        Ok(v) => v,
        Err(_) => {
            *close = true;
            return send_json(
                stream,
                400,
                serde_json::json!({"error": "invalid JSON body"}),
                true,
            )
            .await;
        }
    };
    let obj = val.as_object();
    let url = match obj.and_then(|o| o.get("url")).and_then(|v| v.as_str()) {
        Some(s) if !s.is_empty() => s.to_string(),
        _ => {
            *close = true;
            return send_json(
                stream,
                400,
                serde_json::json!({"error": "url is required"}),
                true,
            )
            .await;
        }
    };
    let (pin_kind, required_op) = match obj.and_then(|o| o.get("pin")) {
        None | Some(serde_json::Value::Null) | Some(serde_json::Value::Bool(false)) => {
            (None, "WARM")
        }
        Some(serde_json::Value::Number(n)) if n.as_u64() == Some(0) => (None, "WARM"),
        Some(serde_json::Value::String(s)) if matches!(s.as_str(), "" | "0" | "false") => {
            (None, "WARM")
        }
        Some(serde_json::Value::Bool(true)) => (Some("user"), "WARM:pin"),
        Some(serde_json::Value::Number(n)) if n.as_u64() == Some(1) => (Some("user"), "WARM:pin"),
        Some(serde_json::Value::String(s)) if matches!(s.as_str(), "1" | "true" | "user") => {
            (Some("user"), "WARM:pin")
        }
        _ => {
            return send_json(
                stream,
                400,
                serde_json::json!({"error": "pin must be boolean"}),
                *close,
            )
            .await;
        }
    };

    let origin_hash = sha256_hex(url.as_bytes());
    if !verify_auth_or_send(stream, store, required_op, key, qs, &origin_hash, close).await? {
        return Ok(());
    }

    let pinned_ip = match resolve_origin_url(
        &url,
        store.config.allow_insecure_origin,
        store.config.allow_private_origin,
    )
    .await
    {
        Ok((_p, ip)) => ip,
        Err(reason) => {
            *close = true;
            return send_json(stream, 400, serde_json::json!({"error": reason}), true).await;
        }
    };

    let status_word = store.warm(key, &url, Some(pinned_ip), pin_kind);
    let code = if status_word == "present" { 200 } else { 202 };
    send_json(
        stream,
        code,
        serde_json::json!({"status": status_word, "pinned": store.pin_label(key)}),
        *close,
    )
    .await
}

async fn handle_delete(
    stream: &mut TcpStream,
    store: &BlobStore,
    path: &str,
    qs: &HashMap<String, Vec<String>>,
    close: &mut bool,
) -> io::Result<()> {
    let Some(key) = path.strip_prefix("/pin/") else {
        return send_json(stream, 404, serde_json::json!({"error": "not found"}), *close).await;
    };
    if !validate_blob_key(key) {
        return send_json(
            stream,
            400,
            serde_json::json!({"error": "invalid blob key"}),
            *close,
        )
        .await;
    }
    let kind = qs_first(qs, "kind").trim();
    if !kind.is_empty() && kind != "user" && kind != "pending_s3" {
        return send_json(
            stream,
            400,
            serde_json::json!({"error": "kind must be user or pending_s3"}),
            *close,
        )
        .await;
    }
    let op = format!("UNPIN:{}", if kind.is_empty() { "all" } else { kind });
    if !verify_auth_or_send(stream, store, &op, key, qs, "", close).await? {
        return Ok(());
    }
    let removed = store.unpin(key, if kind.is_empty() { None } else { Some(kind) });
    send_json(
        stream,
        200,
        serde_json::json!({"key": key, "unpinned": removed, "pinned": store.pin_label(key)}),
        *close,
    )
    .await
}
