use std::collections::HashMap;
use std::fs;
use std::io;
use std::net::IpAddr;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use percent_encoding::percent_decode_str;
use serde::Deserialize;
use serde_json::json;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use crate::blob_cache::auth::{is_range_syntax, parse_byte_range, validate_blob_key, verify_sig, RangeParse};
#[cfg(target_os = "linux")]
use crate::blob_cache::config::SENDFILE_CHUNK;
use crate::blob_cache::config::{bc_log, MAX_WARM_BODY, SOCKET_TIMEOUT_SECS, STREAM_CHUNK};
use crate::blob_cache::sparse::SparseRangeLookup;
use crate::blob_cache::ssrf::{resolve_origin_url, validate_peer_url};
use crate::blob_cache::store::{pwrite_all, BlobStore, PinKind, SpaceGuard};
use crate::common::http::{
    format_http_head, parse_and_validate_http_request, read_http_head_bytes, send_head_status, send_json,
    send_response, status_reason, stream_decoded_body, BodyReadError, HttpHeaders, ParsedHttpRequest,
};
use crate::common::{open_tmp_file_0600, sha256_hex};

const MAX_HEADER_BYTES: usize = 64 * 1024;
const PUT_STREAM_CHUNK: usize = 1024 * 1024;

#[derive(Deserialize)]
struct WarmReq { url: Option<String>, pin: Option<serde_json::Value> }
#[derive(Deserialize)]
struct PinReq { kind: Option<String> }

fn parse_target(raw: &str) -> Result<(String, HashMap<String, Vec<String>>), String> {
    let trimmed = raw.strip_prefix("http://").or_else(|| raw.strip_prefix("https://"))
        .map_or(raw, |r| r.find('/').map_or("/", |i| &r[i..]));
    let (raw_path, raw_qs) = trimmed.split_once('?').map_or((trimmed, None), |(p, q)| (p, Some(q)));
    let path = percent_decode_str(raw_path).decode_utf8().map_err(|_| "invalid UTF-8 path".to_string())?.into_owned();
    let mut qs: HashMap<String, Vec<String>> = HashMap::new();
    if let Some(q) = raw_qs {
        for (k, v) in form_urlencoded::parse(q.as_bytes()) { qs.entry(k.into_owned()).or_default().push(v.into_owned()); }
    }
    Ok((path, qs))
}

fn qs_first<'a>(qs: &'a HashMap<String, Vec<String>>, k: &str) -> &'a str {
    qs.get(k).and_then(|v| v.first()).map_or("", String::as_str)
}

fn origin_err_status(msg: &str) -> u16 {
    if msg.contains("rejected") || msg.contains("non-public") || msg.contains("loopback") || msg.contains("RFC1918") { 403 } else { 400 }
}

async fn send_err(stream: &mut TcpStream, status: u16, msg: &str, close: bool) {
    let _ = send_json(stream, status, json!({ "error": msg }), close).await;
}

async fn send_416(stream: &mut TcpStream, total: u64, close: bool) {
    let cr = format!("bytes */{total}");
    let _ = send_head_status(stream, 416, &[("Content-Range", &cr), ("Content-Length", "0")], close).await;
}

async fn persist_pins_or_err(stream: &mut TcpStream, store: &BlobStore, pin_gen: u64, close: bool) -> bool {
    if let Err(err_no) = store.ensure_pins_durable(pin_gen).await {
        send_err(stream, if err_no == Some(libc::ENOSPC) { 507 } else { 500 }, "failed to persist pins.json", close).await;
        return false;
    }
    true
}

async fn resolve_opt_origin(stream: &mut TcpStream, store: &BlobStore, origin: &str, close: bool) -> Option<Option<IpAddr>> {
    if origin.is_empty() { return Some(None); }
    match resolve_origin_url(origin, store.config.allow_insecure_origin, store.config.allow_private_origin).await {
        Ok((_, ip)) => Some(Some(ip)),
        Err(m) => { send_err(stream, origin_err_status(&m), &m, close).await; None }
    }
}

#[cfg(target_os = "linux")]
async fn send_file_range(stream: &mut TcpStream, file: &fs::File, start: u64, length: u64, head_bytes: &[u8]) -> io::Result<bool> {
    use std::os::fd::AsRawFd;
    use tokio::io::Interest;
    stream.write_all(head_bytes).await?;
    stream.flush().await?;
    if length == 0 { return Ok(true); }
    let (in_fd, out_fd, mut off, mut rem) = (file.as_raw_fd(), stream.as_raw_fd(), start as libc::off_t, length);
    let stall_to = Duration::from_secs_f64(SOCKET_TIMEOUT_SECS);
    while rem > 0 {
        tokio::time::timeout(stall_to, stream.writable()).await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "sendfile timeout"))??;
        match stream.try_io(Interest::WRITABLE, || {
            let n = unsafe { libc::sendfile(out_fd, in_fd, &mut off, (rem as usize).min(SENDFILE_CHUNK)) };
            if n > 0 { Ok(n as u64) }
            else if n == 0 { Err(io::Error::new(io::ErrorKind::UnexpectedEof, "sendfile EOF")) }
            else { Err(io::Error::last_os_error()) }
        }) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "sendfile EOF")),
            Ok(written) => { rem -= written; }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOSYS | libc::EINVAL | libc::ENOTSOCK | libc::EOPNOTSUPP)) => {
                stream_pread_range(stream, file, off as u64, rem).await?;
                return Ok(false);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

#[cfg(not(target_os = "linux"))]
async fn send_file_range(stream: &mut TcpStream, file: &fs::File, start: u64, length: u64, head_bytes: &[u8]) -> io::Result<bool> {
    stream.write_all(head_bytes).await?;
    stream.flush().await?;
    if length > 0 { stream_pread_range(stream, file, start, length).await?; }
    Ok(false)
}

async fn stream_pread_range(stream: &mut TcpStream, file: &fs::File, mut offset: u64, mut rem: u64) -> io::Result<()> {
    let mut buf = vec![0u8; STREAM_CHUNK.min(256 * 1024)];
    while rem > 0 {
        let want = (rem as usize).min(buf.len());
        let n = file.read_at(&mut buf[..want], offset)?;
        if n == 0 { return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short pread")); }
        tokio::time::timeout(Duration::from_secs_f64(SOCKET_TIMEOUT_SECS), stream.write_all(&buf[..n])).await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "write stall"))??;
        offset += n as u64;
        rem -= n as u64;
    }
    stream.flush().await
}

async fn send_file_response(
    stream: &mut TcpStream, file: &fs::File, total_size: u64, range: Option<(u64, u64)>, etag: &str, headers: &[(&str, &str)], close: bool,
) -> io::Result<bool> {
    let (status, start, len) = range.map_or((200u16, 0, total_size), |(s, e)| (206u16, s, e - s + 1));
    let len_s = len.to_string();
    let cr_s = range.map(|(s, e)| format!("bytes {s}-{e}/{total_size}"));
    let mut all = vec![("Content-Type", "application/octet-stream"), ("Content-Length", len_s.as_str()), ("Accept-Ranges", "bytes")];
    if let Some(ref cr) = cr_s { all.push(("Content-Range", cr.as_str())); }
    if !etag.is_empty() { all.push(("ETag", etag)); }
    all.extend_from_slice(headers);
    all.push(("Connection", if close { "close" } else { "keep-alive" }));
    let head = format_http_head(&format!("HTTP/1.1 {status} {}", status_reason(status)), &all);
    send_file_range(stream, file, start, len, &head).await
}

fn require_auth(store: &BlobStore, op: &str, key: &str, origin_hash: &str, qs: &HashMap<String, Vec<String>>) -> bool {
    verify_sig(&store.config.hmac_key, op, key, origin_hash, qs_first(qs, "exp"), qs_first(qs, "sig"))
}

struct TempFileGuard<'a>(&'a Path);
impl Drop for TempFileGuard<'_> {
    fn drop(&mut self) { let _ = fs::remove_file(self.0); }
}

async fn serve_file(
    stream: &mut TcpStream, store: &BlobStore, key: &str, range_hdr: &str,
    file: fs::File, total_size: u64, etag: &str, hit: &str, pull: &str, close: bool, t0: Instant,
) -> bool {
    let hdrs = [("X-Sbx-Cache-Hit", hit), ("X-Sbx-Cache-Pull", pull), ("X-Sbx-Pinned", store.pin_label(key))];
    let span = if !range_hdr.is_empty() {
        match parse_byte_range(range_hdr, total_size) {
            RangeParse::Span(s, e) => Some((s, e)),
            RangeParse::Unsatisfiable => { send_416(stream, total_size, close).await; return !close; }
            RangeParse::Ignore => None,
        }
    } else { None };
    let Ok(sf) = send_file_response(stream, &file, total_size, span, etag, &hdrs, close).await else { return false };
    let bytes = span.map_or(total_size, |(s, e)| e - s + 1);
    bc_log(&format!("sbx-timing: phase=cache_get hit={hit} pull={pull} sendfile={} key={key} bytes={bytes} range={} ms={}", u8::from(sf), u8::from(span.is_some()), t0.elapsed().as_millis()));
    !close
}

async fn handle_get_blob(stream: &mut TcpStream, store: &Arc<BlobStore>, key: &str, qs: &HashMap<String, Vec<String>>, range_hdr: &str, close: bool) -> bool {
    let t0 = Instant::now();
    if !require_auth(store, "GET", key, "", qs) { send_err(stream, 403, "forbidden", close).await; return !close; }
    let origin = qs_first(qs, "origin");
    if !origin.is_empty() && !verify_sig(&store.config.hmac_key, "WARM", key, &sha256_hex(origin.as_bytes()), qs_first(qs, "origin_exp"), qs_first(qs, "origin_sig")) {
        send_err(stream, 403, "forbidden origin signature", close).await;
        return !close;
    }
    if let Some((file, total_size, etag)) = store.open_for_read(key) {
        return serve_file(stream, store, key, range_hdr, file, total_size, &etag, "1", "0", close, t0).await;
    }
    let peer = qs_first(qs, "peer");
    if !peer.is_empty() {
        if let Err((st, msg)) = validate_peer_url(&store.config, peer, key, qs_first(qs, "peer_exp"), qs_first(qs, "peer_sig")) {
            send_err(stream, st, &msg, close).await;
            return !close;
        }
    }
    if !range_hdr.is_empty() && is_range_syntax(range_hdr) {
        match store.open_sparse_range_if_present(key, range_hdr) {
            SparseRangeLookup::Hit { file, total_size, start, end, etag } => {
                let hdrs = [("X-Sbx-Cache-Hit", "1"), ("X-Sbx-Cache-Pull", "0"), ("X-Sbx-Pinned", "0"), ("X-Sbx-Sparse", "1")];
                let Ok(sf) = send_file_response(stream, &file, total_size, Some((start, end)), &etag, &hdrs, close).await else { return false };
                bc_log(&format!("sbx-timing: phase=cache_get hit=1 sparse=1 sendfile={} key={key} bytes={} range=1 ms={}", u8::from(sf), end - start + 1, t0.elapsed().as_millis()));
                return !close;
            }
            SparseRangeLookup::Unsatisfiable(total) => { send_416(stream, total, close).await; return !close; }
            SparseRangeLookup::None => {}
        }
        if origin.is_empty() && peer.is_empty() { send_err(stream, 404, "not found", close).await; return !close; }
        let Some(pinned_ip) = resolve_opt_origin(stream, store, origin, close).await else { return !close };
        match store.fetch_range(key, range_hdr, origin, pinned_ip, peer).await {
            Ok(h) => {
                let hdrs = [
                    ("X-Sbx-Cache-Hit", if h.source == "sparse" || h.source == "local" { "1" } else { "0" }),
                    ("X-Sbx-Cache-Pull", if h.source == "origin" || h.source == "peer" { "1" } else { "0" }),
                    ("X-Sbx-Pinned", store.pin_label(key)), ("X-Sbx-Sparse", "1"),
                ];
                let Ok(sf) = send_file_response(stream, &h.file, h.total_size, Some((h.start, h.end)), &h.etag, &hdrs, close).await else { return false };
                bc_log(&format!("sbx-timing: phase=cache_get hit=0 pull=1 sparse=1 src={} sendfile={} key={key} bytes={} range=1 ms={}", h.source, u8::from(sf), h.end - h.start + 1, t0.elapsed().as_millis()));
                return !close;
            }
            Err(e) if e.status == 416 && e.unsatisfiable_total > 0 => send_416(stream, e.unsatisfiable_total, close).await,
            Err(e) => send_err(stream, e.status, &e.message, close).await,
        }
        return !close;
    }

    if origin.is_empty() && peer.is_empty() { send_err(stream, 404, "not found", close).await; return !close; }
    let Some(pinned_ip) = resolve_opt_origin(stream, store, origin, close).await else { return !close };
    let (res, st, err, existed_hit) = store.fetch_or_wait(key, origin, pinned_ip, peer).await;
    match res {
        Some((file, total_size, etag)) => serve_file(stream, store, key, range_hdr, file, total_size, &etag, if existed_hit { "1" } else { "0" }, if existed_hit { "0" } else { "1" }, close, t0).await,
        None => { send_err(stream, st, &err, close).await; !close }
    }
}

async fn handle_put_blob(stream: &mut TcpStream, buf: &mut Vec<u8>, store: &Arc<BlobStore>, req: &ParsedHttpRequest, key: &str, qs: &HashMap<String, Vec<String>>, close: bool) -> bool {
    let Ok(pin_kind) = PinKind::parse(qs_first(qs, "pin"), false) else {
        send_err(stream, 400, "invalid pin parameter", true).await; return false;
    };
    if pin_kind == Some(PinKind::User) {
        send_err(stream, 403, "PUT ?pin=user is forbidden; use POST /pin", true).await; return false;
    }
    if !require_auth(store, PinKind::put_op(pin_kind), key, "", qs) {
        send_err(stream, 403, "forbidden", true).await; return false;
    }
    if !req.has_chunked && req.content_length.is_none() {
        send_err(stream, 411, "Content-Length or Transfer-Encoding: chunked required", true).await; return false;
    }
    if req.content_length.is_some_and(|cl| cl > store.config.max_bytes) {
        send_err(stream, 413, "blob exceeds cache max_bytes", true).await; return false;
    }
    let io_to = Some(Duration::from_secs_f64(SOCKET_TIMEOUT_SECS));

    match store.try_pin_existing(key, pin_kind) {
        Ok((true, pin_gen, added_pin)) => {
            if let Err(e) = stream_decoded_body(stream, buf, req.has_chunked, req.content_length, Some(store.config.max_bytes), PUT_STREAM_CHUNK, io_to, false, |_, _| Ok::<(), BodyReadError>(())).await {
                send_err(stream, e.http_status(), &e.into_string(), true).await; return false;
            }
            if added_pin && !persist_pins_or_err(stream, store, pin_gen, close).await { return !close; }
            let _ = send_json(stream, 200, json!({ "cached": true, "existed": true, "pin": store.pin_label(key) }), close).await;
            return !close;
        }
        Ok((false, _, _)) => {}
        Err(e) => { let (st, msg, _) = e.to_http_err(); send_err(stream, st, &msg, true).await; return false; }
    }

    let mut space = SpaceGuard::new(store, store.reserve_space(req.content_length.unwrap_or(0)));
    let tmp_path = store.new_temp_path();
    let _tmp_guard = TempFileGuard(&tmp_path);
    let Ok(file) = open_tmp_file_0600(&tmp_path, false) else {
        send_err(stream, 500, "failed to open temp cache file", true).await; return false;
    };
    let (mut written, mut write_err) = (0u64, None);
    let stream_res = stream_decoded_body(stream, buf, req.has_chunked, req.content_length, Some(store.config.max_bytes), PUT_STREAM_CHUNK, io_to, false, |chunk, _| {
        if !chunk.is_empty() {
            space.reserve_up_to(written + chunk.len() as u64);
            if let Err(e) = pwrite_all(&file, chunk, written, Some(store)) {
                let msg = e.to_string(); write_err = Some(e); return Err(BodyReadError::Custom(msg));
            }
            written += chunk.len() as u64;
        }
        Ok::<(), BodyReadError>(())
    }).await;
    drop(file);

    if let Some(e) = write_err {
        let (st, msg, _) = e.to_http_err(); send_err(stream, st, &msg, true).await; return false;
    }
    if let Err(e) = stream_res {
        send_err(stream, e.http_status(), &e.into_string(), true).await; return false;
    }
    let reserved = space.take();
    let (existed, pin_gen, added_pin) = match store.commit_temp_tracked(key, &tmp_path, written, reserved, pin_kind, true, "") {
        Ok(v) => v,
        Err(e) => { let (st, msg, _) = e.to_http_err(); send_err(stream, st, &msg, close).await; return !close; }
    };
    if added_pin && !persist_pins_or_err(stream, store, pin_gen, close).await { return !close; }
    let _ = send_json(stream, 200, json!({ "cached": true, "existed": existed, "bytes": written, "pin": store.pin_label(key) }), close).await;
    !close
}

async fn read_small_body(stream: &mut TcpStream, buf: &mut Vec<u8>, req: &ParsedHttpRequest) -> Result<Vec<u8>, (u16, String)> {
    let mut body = Vec::new();
    stream_decoded_body(stream, buf, req.has_chunked, req.content_length, Some(MAX_WARM_BODY as u64), MAX_WARM_BODY, Some(Duration::from_secs_f64(SOCKET_TIMEOUT_SECS)), false, |c, _| {
        body.extend_from_slice(c); Ok::<(), BodyReadError>(())
    }).await.map_err(|e| (e.http_status(), e.into_string()))?;
    Ok(body)
}

async fn handle_warm_blob(stream: &mut TcpStream, buf: &mut Vec<u8>, store: &Arc<BlobStore>, req: &ParsedHttpRequest, key: &str, qs: &HashMap<String, Vec<String>>, close: bool) -> bool {
    let Ok(qs_pin) = PinKind::parse(qs_first(qs, "pin"), false) else { send_err(stream, 400, "invalid pin parameter", true).await; return false; };
    if !req.has_chunked && req.content_length.is_none() { send_err(stream, 411, "Content-Length or Transfer-Encoding: chunked required", true).await; return false; }
    let body = match read_small_body(stream, buf, req).await { Ok(b) => b, Err((st, msg)) => { send_err(stream, st, &msg, true).await; return false; } };
    let Ok(parsed_body) = serde_json::from_slice::<WarmReq>(&body) else { send_err(stream, 400, "invalid warm JSON body", close).await; return !close; };
    let Ok(body_pin) = parsed_body.pin.as_ref().map(PinKind::from_json).transpose() else { send_err(stream, 400, "invalid warm pin value", close).await; return !close; };
    let body_pin = body_pin.flatten();
    if qs_pin.is_some() && body_pin.is_some() && qs_pin != body_pin { send_err(stream, 400, "conflicting warm pin parameter", close).await; return !close; }
    let pin_kind = body_pin.or(qs_pin);
    let origin_url = parsed_body.url.unwrap_or_default().trim().to_string();
    if origin_url.is_empty() { send_err(stream, 400, "missing url in warm request", close).await; return !close; }
    if !require_auth(store, if pin_kind.is_some() { "WARM:pin" } else { "WARM" }, key, &sha256_hex(origin_url.as_bytes()), qs) {
        send_err(stream, 403, "forbidden", close).await; return !close;
    }
    let Some(Some(pinned_ip)) = resolve_opt_origin(stream, store, &origin_url, close).await else { return !close; };
    let st = store.warm(key, &origin_url, Some(pinned_ip), pin_kind);
    let _ = send_json(stream, 202, json!({ "status": st, "pin": store.pin_label(key) }), close).await;
    !close
}

async fn handle_pin_route(stream: &mut TcpStream, buf: &mut Vec<u8>, store: &Arc<BlobStore>, req: &ParsedHttpRequest, key: &str, qs: &HashMap<String, Vec<String>>, close: bool) -> bool {
    if !validate_blob_key(key) { send_err(stream, 400, "invalid blob key", close).await; return !close; }
    match req.method.as_str() {
        "POST" => {
            let body = if req.has_chunked || req.content_length.is_some() {
                match read_small_body(stream, buf, req).await { Ok(b) => b, Err((st, msg)) => { send_err(stream, st, &msg, true).await; return false; } }
            } else { Vec::new() };
            let body_kind = if body.is_empty() { None } else {
                let Ok(p) = serde_json::from_slice::<PinReq>(&body) else { send_err(stream, 400, "invalid pin JSON body", close).await; return !close; };
                p.kind
            };
            let k_raw = body_kind.as_deref().filter(|s| !s.trim().is_empty()).unwrap_or_else(|| qs_first(qs, "kind"));
            let Ok(Some(kind)) = (if k_raw.is_empty() { Ok(Some(PinKind::User)) } else { PinKind::parse(k_raw, false) }) else {
                send_err(stream, 400, "invalid pin kind", close).await; return !close;
            };
            if !require_auth(store, kind.pin_op(), key, "", qs) { send_err(stream, 403, "forbidden", close).await; return !close; }
            match store.pin_tracked(key, kind) {
                Ok((false, _, _)) => send_err(stream, 404, "not found", close).await,
                Ok((true, gen, added)) => {
                    if added && !persist_pins_or_err(stream, store, gen, close).await { return !close; }
                    let _ = send_json(stream, 200, json!({ "pinned": true, "kind": kind.as_str(), "pin": store.pin_label(key) }), close).await;
                }
                Err(e) => { let (st, msg, _) = e.to_http_err(); send_err(stream, st, &msg, close).await; }
            }
        }
        "DELETE" => {
            let Ok(kind) = PinKind::parse(qs_first(qs, "kind"), true) else { send_err(stream, 400, "invalid pin kind", close).await; return !close; };
            if !require_auth(store, PinKind::unpin_op(kind), key, "", qs) { send_err(stream, 403, "forbidden", close).await; return !close; }
            let removed = store.unpin(key, kind);
            if removed { let _ = store.flush_pins_sync().await; }
            let _ = send_json(stream, 200, json!({ "unpinned": removed, "pin": store.pin_label(key) }), close).await;
        }
        _ => send_err(stream, 405, "method not allowed", close).await,
    }
    !close
}

pub async fn handle_connection(mut stream: TcpStream, store: Arc<BlobStore>) {
    let _ = stream.set_nodelay(true);
    let mut buf: Vec<u8> = Vec::with_capacity(8192);
    let io_to = Duration::from_secs_f64(SOCKET_TIMEOUT_SECS);
    loop {
        let head_end = match read_http_head_bytes(&mut stream, &mut buf, MAX_HEADER_BYTES, Some(io_to)).await {
            Ok(0) => return,
            Ok(n) => n,
            Err(e) => { send_err(&mut stream, 400, &e, true).await; return; }
        };
        let req = match parse_and_validate_http_request(&buf[..head_end], false) {
            Ok(r) => r,
            Err(e) => { send_err(&mut stream, 400, &e, true).await; return; }
        };
        buf.drain(..head_end);
        let close = !req.is_keep_alive(req.is_http10);
        let (path, qs) = match parse_target(&req.target) {
            Ok(v) => v,
            Err(e) => { send_err(&mut stream, 400, &e, true).await; return; }
        };
        let method = req.method.as_str();
        if path == "/health" {
            match (method, store.is_shutting_down()) {
                ("HEAD", true) => { let _ = send_head_status(&mut stream, 503, &[("Content-Length", "9")], close).await; }
                ("HEAD", false) => { let _ = send_head_status(&mut stream, 200, &[("Content-Length", "3")], close).await; }
                ("GET", true) => { let _ = send_response(&mut stream, 503, b"draining\n", "text/plain", close).await; }
                ("GET", false) => { let _ = send_response(&mut stream, 200, b"ok\n", "text/plain", close).await; }
                _ => send_err(&mut stream, 405, "method not allowed", close).await,
            }
        } else if path == "/stats" {
            if method != "GET" { send_err(&mut stream, 405, "method not allowed", close).await; }
            else if !require_auth(&store, "STATS", "_stats", "", &qs) { send_err(&mut stream, 403, "forbidden", close).await; }
            else { let _ = send_json(&mut stream, 200, store.stats(), close).await; }
        } else if let Some(key) = path.strip_prefix("/blobs/") {
            if !validate_blob_key(key) {
                send_err(&mut stream, 400, "invalid blob key", close || method == "PUT").await;
                if close || method == "PUT" { return; }
            } else if method == "HEAD" {
                if !require_auth(&store, "GET", key, "", &qs) {
                    let _ = send_head_status(&mut stream, 403, &[("Content-Length", "0")], close).await;
                } else if let Some((sz, pin_lbl, etag)) = store.stat(key) {
                    let sz_s = sz.to_string();
                    let mut hdrs = vec![
                        ("Content-Length", sz_s.as_str()), ("Content-Type", "application/octet-stream"),
                        ("Accept-Ranges", "bytes"), ("X-Sbx-Cache-Hit", "1"), ("X-Sbx-Pinned", pin_lbl),
                    ];
                    if !etag.is_empty() { hdrs.push(("ETag", etag.as_str())); }
                    let _ = send_head_status(&mut stream, 200, &hdrs, close).await;
                } else {
                    let _ = send_head_status(&mut stream, 404, &[("Content-Length", "0")], close).await;
                }
            } else if method == "GET" {
                let range_hdr = req.header_first("Range").unwrap_or("").trim().to_string();
                if !handle_get_blob(&mut stream, &store, key, &qs, &range_hdr, close).await { return; }
                continue;
            } else if method == "PUT" {
                if !handle_put_blob(&mut stream, &mut buf, &store, &req, key, &qs, close).await { return; }
                continue;
            } else { send_err(&mut stream, 405, "method not allowed", close).await; }
        } else if let Some(key) = path.strip_prefix("/pin/") {
            if !handle_pin_route(&mut stream, &mut buf, &store, &req, key, &qs, close).await { return; }
            continue;
        } else if let Some(key) = path.strip_prefix("/warm/") {
            if method != "POST" { send_err(&mut stream, 405, "method not allowed", close).await; }
            else if !validate_blob_key(key) { send_err(&mut stream, 400, "invalid blob key", true).await; return; }
            else if !handle_warm_blob(&mut stream, &mut buf, &store, &req, key, &qs, close).await { return; }
            else { continue; }
        } else {
            send_err(&mut stream, 404, "not found", close).await;
        }
        if close { return; }
    }
}
