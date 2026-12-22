use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;

use crate::common::http::{
    format_http_head, parse_url_query_map, read_body_bytes, read_next_http_request,
    send_json_with_headers, send_response_with_headers, FramedBodyReader, HttpHeaders,
    ParsedHttpRequest,
};
use crate::common::{log_line, now_unix_secs, utc_timestamp_now};
use crate::snapshot_proxy::config::{
    build_pull_through_url, content_type_for_part, is_valid_etag, layer_fmt, parse_json_obj,
    pos_int_field, qp, rafs_meta_entries, upload_target, validate_upload_opts, MAX_COMMITTED_PER_SESSION,
    MAX_JSON_BODY, MAX_PENDING_LOCAL_PER_SESSION, MAX_PRESIGNED_PER_SESSION, PRESIGN_TTL_SECONDS,
    PROXY_RESTORE_WINDOW, PROXY_RESTORE_WORKERS, PROXY_UPLOAD_INFLIGHT, STREAM_CHUNK,
};
use crate::snapshot_proxy::s3::{S3Client, S3Error};
use crate::snapshot_proxy::state::{
    abort_upload_entries, AbortEntry, DaemonState, PendingUploadEntry, PresignedEntry,
    SessionMutable, TenantSession, WritebackItem, LOG_P,
};

const MAX_HEAD_BYTES: usize = 65_536;

pub async fn graceful_close(stream: &mut TcpStream) {
    let _ = stream.shutdown().await;
    let mut drain = [0u8; 4096];
    for _ in 0..8 {
        match stream.try_read(&mut drain) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
}

pub async fn handle_data_conn(mut stream: TcpStream, peer_ip: String, state: Arc<DaemonState>) {
    let mut buf = Vec::with_capacity(8192);
    loop {
        let Some(req) = read_next_http_request(&mut stream, &mut buf, MAX_HEAD_BYTES).await else {
            graceful_close(&mut stream).await;
            return;
        };
        let keep_alive = req.is_keep_alive(req.is_http10);
        let close = handle_request(&mut stream, &mut buf, &req, &peer_ip, &state, !keep_alive).await;
        if close || !keep_alive {
            graceful_close(&mut stream).await;
            return;
        }
    }
}

async fn fail(
    stream: &mut TcpStream,
    status: u16,
    msg: &str,
    close: bool,
    extra: &[(&str, &str)],
) -> bool {
    let _ = send_json_with_headers(stream, status, json!({ "error": msg }), extra, close).await;
    close
}

fn s3_err_status(err: &S3Error) -> u16 {
    if err.conflict { err.status } else { 502 }
}

async fn check_s3_snap_available(sess: &TenantSession, data_key: &str, snap_id: &str) -> Result<(), S3Error> {
    let man_key = format!("snapshots/{snap_id}.json");
    let (exists_data, exists_man) = tokio::try_join!(
        sess.s3.object_exists(data_key),
        sess.s3.object_exists(&man_key),
    )?;
    if exists_data || exists_man {
        return Err(S3Error::conflict(409, format!("snapshot already exists in S3: {snap_id}")));
    }
    Ok(())
}

async fn handle_request(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    req: &ParsedHttpRequest,
    peer_ip: &str,
    state: &Arc<DaemonState>,
    default_close: bool,
) -> bool {
    let (path_str, qs) = parse_url_query_map(&req.target);
    let path = path_str.to_string();
    let has_unread_body = req.has_chunked || req.content_length.is_some_and(|n| n > 0);
    let bodyless_close = default_close || has_unread_body;
    match req.method.as_str() {
        "GET" => match path.as_str() {
            "/livez" => {
                let _ = send_response_with_headers(stream, 200, b"ok\n", "text/plain; charset=utf-8", &[], bodyless_close).await;
                bodyless_close
            }
            "/readyz" => {
                if !state.creds.has_source() {
                    return fail(stream, 503, "no AWS credentials configured (Pod Identity, IRSA, or env)", bodyless_close, &[]).await;
                }
                let _ = send_response_with_headers(stream, 200, b"ok\n", "text/plain; charset=utf-8", &[], bodyless_close).await;
                bodyless_close
            }
            "/health" => {
                let ua = req.header_first("User-Agent").unwrap_or("").to_ascii_lowercase();
                if qp(&qs, "probe") == "1" || ua.starts_with("kube-probe/") {
                    let _ = send_response_with_headers(stream, 200, b"ok\n", "text/plain; charset=utf-8", &[], bodyless_close).await;
                    return bodyless_close;
                }
                let tok = req.header_first("X-Sbx-Snapshot-Token").unwrap_or("");
                let (st, msg) = state.check_health_session(tok, peer_ip);
                if st == 200 {
                    let _ = send_response_with_headers(stream, 200, msg.as_bytes(), "text/plain; charset=utf-8", &[], bodyless_close).await;
                    bodyless_close
                } else {
                    let extra: &[(&str, &str)] = if st == 503 { &[("Retry-After", "1")] } else { &[] };
                    fail(stream, st, msg, bodyless_close, extra).await
                }
            }
            "/presign/restore" => {
                let Some(sess) = auth_sandbox(stream, req, peer_ip, state, true).await else { return true };
                handle_presign_restore(stream, state, &sess, &qs, bodyless_close).await
            }
            "/restore" => {
                let Some(sess) = auth_sandbox(stream, req, peer_ip, state, true).await else { return true };
                handle_proxy_restore(stream, state, &sess, &qs, bodyless_close).await
            }
            _ => fail(stream, 404, "not found", bodyless_close, &[]).await,
        },
        "PUT" => {
            let Some(sess) = auth_sandbox(stream, req, peer_ip, state, false).await else { return true };
            if path != "/upload" {
                return fail(stream, 404, "not found", true, &[]).await;
            }
            handle_put_upload(stream, buf, req, state, &sess, &qs).await
        }
        "POST" => {
            let Some(sess) = auth_sandbox(stream, req, peer_ip, state, false).await else { return true };
            if path == "/presign/upload/local" {
                return handle_presign_upload_local(stream, buf, req, state, &sess, &qs, default_close).await;
            }
            if !matches!(
                path.as_str(),
                "/abort" | "/commit" | "/presign/upload/init" | "/presign/upload/parts" | "/presign/upload/finish"
            ) {
                return fail(stream, 404, "not found", true, &[]).await;
            }
            let snap_id = qp(&qs, "id").to_string();
            if let Some((st, msg)) = sess.validate_id(&snap_id) {
                return fail(stream, st, msg, true, &[]).await;
            }
            match path.as_str() {
                "/abort" => handle_abort(stream, state, &sess, &snap_id, &qs, bodyless_close).await,
                "/presign/upload/init" => handle_presign_upload_init(stream, state, &sess, &snap_id, &qs, bodyless_close).await,
                "/presign/upload/parts" => handle_presign_upload_parts(stream, &sess, &snap_id, &qs, bodyless_close).await,
                "/presign/upload/finish" => handle_presign_upload_finish(stream, buf, req, state, &sess, &snap_id, &qs, default_close).await,
                "/commit" => handle_commit(stream, buf, req, state, &sess, &snap_id, &qs, default_close).await,
                _ => fail(stream, 404, "not found", true, &[]).await,
            }
        }
        _ => fail(stream, 405, "method not allowed", true, &[]).await,
    }
}

async fn auth_sandbox(
    stream: &mut TcpStream,
    req: &ParsedHttpRequest,
    peer_ip: &str,
    state: &Arc<DaemonState>,
    cold_retryable: bool,
) -> Option<Arc<TenantSession>> {
    let tok = req.header_first("X-Sbx-Snapshot-Token").unwrap_or("");
    match state.authenticate_sandbox(tok, peer_ip, cold_retryable) {
        Ok(sess) => Some(sess),
        Err((st, msg)) => {
            let extra: &[(&str, &str)] = if st == 503 { &[("Retry-After", "1")] } else { &[] };
            let _ = fail(stream, st, msg, true, extra).await;
            None
        }
    }
}

fn resolve_restore_part(
    sess: &TenantSession,
    qs: &HashMap<String, Vec<String>>,
) -> Result<(String, String, String, u64, String, u64, u64), (u16, String)> {
    let part = if qp(qs, "docker") == "1" { "docker" } else {
        let p = qp(qs, "part");
        if p.is_empty() { "base" } else { p }
    };
    if part == "docker" {
        let Some(ref rd) = sess.restore_docker else {
            return Err((404, "no restore docker archive configured".into()));
        };
        return Ok(("docker".into(), rd.key.clone(), rd.compression.clone(), rd.size_bytes, "tar".into(), 0, rd.unpacked_bytes));
    }
    if part == "base" || part == "delta" || part == "layer" {
        let (layer, label, err_msg) = if part == "layer" {
            let lname = qp(qs, "name").trim();
            (sess.restore_layers.get(lname), format!("layer:{lname}"), format!("no restore layer {lname:?} configured"))
        } else if part == "base" {
            (sess.restore_base.as_ref(), "base".into(), "no restore snapshot configured".into())
        } else {
            (sess.restore_delta.as_ref(), "delta".into(), "no restore delta archive configured".into())
        };
        let Some(l) = layer else { return Err((404, err_msg)) };
        return Ok((label, l.data_key.clone(), l.compression.clone(), l.size_bytes, l.format.clone(), l.toc_size_bytes, l.unpacked_bytes));
    }
    Err((400, "part must be base, delta, docker, or layer".into()))
}

async fn handle_presign_restore(
    stream: &mut TcpStream,
    state: &Arc<DaemonState>,
    sess: &Arc<TenantSession>,
    qs: &HashMap<String, Vec<String>>,
    default_close: bool,
) -> bool {
    let (part, restore_key, restore_comp, mut size_bytes, restore_fmt, toc_sz, unpacked_bytes) =
        match resolve_restore_part(sess, qs) {
            Ok(v) => v,
            Err((st, msg)) => return fail(stream, st, &msg, default_close, &[]).await,
        };
    if size_bytes == 0 {
        match sess.s3.head_object(&restore_key, true).await {
            Ok(Some(n)) => size_bytes = n,
            Ok(None) => {}
            Err(e) if e.status == 404 => return fail(stream, 404, &e.message, default_close, &[]).await,
            Err(e) => log_line(LOG_P, &format!("presign restore HEAD warning: {restore_key} {e}")),
        }
    }
    let s3_url = match sess.s3.presign("GET", &restore_key, &[], PRESIGN_TTL_SECONDS, &[]).await {
        Ok(u) => u,
        Err(e) => return fail(stream, 502, &e.message, default_close, &[]).await,
    };
    let mut obj = serde_json::Map::new();
    obj.insert("part".into(), json!(part));
    obj.insert("key".into(), json!(restore_key));
    obj.insert("compression".into(), json!(restore_comp));
    obj.insert("sizeBytes".into(), json!(size_bytes));
    obj.insert("url".into(), json!(s3_url));
    if unpacked_bytes > 0 {
        obj.insert("unpackedBytes".into(), json!(unpacked_bytes));
    }
    for (k, v) in rafs_meta_entries(&restore_fmt, toc_sz) {
        obj.insert(k.into(), v);
    }
    if let (Some(cg), Some(cw)) = (
        state.sign_cache_url("GET", &restore_key, PRESIGN_TTL_SECONDS, ""),
        state.sign_cache_url("WARM", &restore_key, PRESIGN_TTL_SECONDS, &s3_url),
    ) {
        if let Some(pt) = build_pull_through_url(&cg, &cw, &s3_url) {
            obj.insert("pullThroughUrl".into(), json!(pt));
        }
        obj.insert("cacheUrl".into(), json!(cg));
        obj.insert("cacheWarmUrl".into(), json!(cw));
    }
    let _ = send_json_with_headers(stream, 200, Value::Object(obj), &[], default_close).await;
    default_close
}

async fn send_restore_head(stream: &mut TcpStream, comp: &str, content_len: Option<u64>, close: bool) -> std::io::Result<()> {
    let cl_s = content_len.map(|n| n.to_string());
    let mut hdrs = vec![
        ("Content-Type", "application/octet-stream"),
        ("X-Sbx-Compression", comp),
    ];
    if let Some(ref cl) = cl_s {
        hdrs.push(("Content-Length", cl.as_str()));
    }
    if close || cl_s.is_none() {
        hdrs.push(("Connection", "close"));
    }
    let head = format_http_head("HTTP/1.1 200 OK", &hdrs);
    stream.write_all(&head).await?;
    stream.flush().await
}

async fn handle_proxy_restore(
    stream: &mut TcpStream,
    state: &Arc<DaemonState>,
    sess: &Arc<TenantSession>,
    qs: &HashMap<String, Vec<String>>,
    default_close: bool,
) -> bool {
    let (_, restore_key, restore_comp, size_bytes, _, _, _) = match resolve_restore_part(sess, qs) {
        Ok(v) => v,
        Err((st, msg)) => return fail(stream, st, &msg, default_close, &[]).await,
    };
    let _sess_permit = match tokio::time::timeout(Duration::from_secs(5), sess.stream_sem.clone().acquire_owned()).await {
        Ok(Ok(p)) => p,
        Ok(Err(_)) => return fail(stream, 503, "snapshot proxy shutting down", default_close, &[]).await,
        Err(_) => return fail(stream, 429, "too many concurrent streams in session", default_close, &[("Retry-After", "1")]).await,
    };
    let _stream_permit = match tokio::time::timeout(Duration::from_secs(5), state.stream_sem.clone().acquire_owned()).await {
        Ok(Ok(p)) => p,
        Ok(Err(_)) => return fail(stream, 503, "snapshot proxy shutting down", default_close, &[]).await,
        Err(_) => return fail(stream, 503, "snapshot proxy busy", default_close, &[("Retry-After", "1")]).await,
    };
    let read_to = Duration::from_secs_f64(state.config.read_timeout_seconds);
    let mut headers_sent = false;

    if size_bytes > state.config.range_threshold_bytes {
        let cs = state.config.range_chunk_bytes.max(1);
        let mut ranges = Vec::new();
        let mut s = 0u64;
        while s < size_bytes {
            let e = s.saturating_add(cs - 1).min(size_bytes - 1);
            ranges.push((s, e));
            s = e.saturating_add(1);
        }
        let sem = Arc::new(Semaphore::new(PROXY_RESTORE_WORKERS));
        let mut futures: HashMap<usize, tokio::task::JoinHandle<Result<(Vec<u8>, usize), S3Error>>> = HashMap::new();
        let mut next_sub = 0usize;
        let fill = |next: &mut usize, futs: &mut HashMap<usize, tokio::task::JoinHandle<Result<(Vec<u8>, usize), S3Error>>>| {
            while *next < ranges.len() && futs.len() < PROXY_RESTORE_WINDOW {
                let (rs, re) = ranges[*next];
                let s3_c = sess.s3.clone();
                let key_c = restore_key.clone();
                let sem_c = sem.clone();
                futs.insert(
                    *next,
                    tokio::spawn(async move {
                        let _p = sem_c.acquire().await.map_err(|_| S3Error::new(502, "cancelled"))?;
                        s3_c.get_range(&key_c, rs, re, read_to).await
                    }),
                );
                *next += 1;
            }
        };
        fill(&mut next_sub, &mut futures);
        for idx in 0..ranges.len() {
            if sess.inner.lock().unwrap().evicted {
                for (_, f) in futures { f.abort(); }
                return if !headers_sent {
                    fail(stream, 410, "Session Unknown", true, &[]).await
                } else {
                    true
                };
            }
            let Some(jh) = futures.remove(&idx) else { break };
            let data = match jh.await {
                Ok(Ok((d, _))) => d,
                Ok(Err(e)) => {
                    for (_, f) in futures { f.abort(); }
                    return if !headers_sent {
                        fail(stream, if e.status == 404 { 404 } else { 502 }, &e.message, default_close, &[]).await
                    } else {
                        true
                    };
                }
                Err(e) => {
                    for (_, f) in futures { f.abort(); }
                    return if !headers_sent {
                        fail(stream, 502, &format!("restore task failed: {e}"), default_close, &[]).await
                    } else {
                        true
                    };
                }
            };
            if !headers_sent {
                if !matches!(
                    tokio::time::timeout(read_to, send_restore_head(stream, &restore_comp, Some(size_bytes), default_close)).await,
                    Ok(Ok(()))
                ) {
                    for (_, f) in futures { f.abort(); }
                    return true;
                }
                headers_sent = true;
            }
            fill(&mut next_sub, &mut futures);
            if !matches!(tokio::time::timeout(read_to, stream.write_all(&data)).await, Ok(Ok(()))) {
                for (_, f) in futures { f.abort(); }
                return true;
            }
        }
        let _ = tokio::time::timeout(read_to, stream.flush()).await;
        return default_close;
    }

    let mut sent = 0u64;
    let mut expected_len: Option<u64> = None;
    let mut retries = 0usize;
    loop {
        if sess.inner.lock().unwrap().evicted {
            return if !headers_sent {
                fail(stream, 410, "Session Unknown", true, &[]).await
            } else {
                true
            };
        }
        let (mut conn, parsed, mut buf) = match sess.s3.open_get_stream(&restore_key, sent, read_to).await {
            Ok(v) => v,
            Err(e) => {
                return if !headers_sent {
                    fail(stream, if e.status == 404 { 404 } else { 502 }, &e.message, default_close, &[]).await
                } else {
                    true
                };
            }
        };
        if sent > 0 {
            let cr = parsed.header_first("Content-Range").unwrap_or("").trim();
            let want_prefix = format!("bytes {sent}-");
            if !cr.starts_with(&want_prefix) {
                log_line(LOG_P, &format!("restore retry Content-Range mismatch for {restore_key}: got {cr:?}, want prefix {want_prefix:?}"));
                return true;
            }
        }
        if !headers_sent {
            expected_len = if parsed.has_chunked { None } else { parsed.content_length };
            let force_close = default_close || expected_len.is_none();
            if !matches!(tokio::time::timeout(read_to, send_restore_head(stream, &restore_comp, expected_len, force_close)).await, Ok(Ok(()))) {
                return true;
            }
            headers_sent = true;
        }
        let mut failed = false;
        let mut err_msg = String::new();
        {
            let mut decoder = FramedBodyReader::new(
                &mut conn,
                &mut buf,
                parsed.has_chunked,
                if parsed.has_chunked { None } else { parsed.content_length },
                read_to,
            );
            loop {
                if sess.inner.lock().unwrap().evicted {
                    return true;
                }
                match decoder.next_chunk(STREAM_CHUNK).await {
                    Ok(None) => break,
                    Ok(Some(chunk)) => {
                        if let Some(exp) = expected_len {
                            if sent.saturating_add(chunk.len() as u64) > exp {
                                log_line(LOG_P, &format!("restore stream exceeded Content-Length for {restore_key}: {} > {exp}", sent.saturating_add(chunk.len() as u64)));
                                return true;
                            }
                        }
                        if !matches!(tokio::time::timeout(read_to, stream.write_all(&chunk)).await, Ok(Ok(()))) {
                            return true;
                        }
                        sent = sent.saturating_add(chunk.len() as u64);
                    }
                    Err(e) => {
                        failed = true;
                        err_msg = e;
                        break;
                    }
                }
            }
        }
        if !failed && expected_len.is_some_and(|exp| sent != exp) {
            failed = true;
            err_msg = format!("length mismatch {sent}/{}", expected_len.unwrap());
        }
        if !failed {
            let _ = tokio::time::timeout(read_to, stream.flush()).await;
            return default_close || expected_len.is_none();
        }
        if retries < 3 && expected_len.is_none_or(|exp| sent < exp) {
            retries += 1;
            tokio::time::sleep(Duration::from_secs_f64(0.2 * (1u64 << (retries - 1)) as f64)).await;
            continue;
        }
        log_line(LOG_P, &format!("restore stream failed for {restore_key}: {err_msg}"));
        return true;
    }
}

fn claim_upload_slot(
    sess: &TenantSession,
    snap_id: &str,
    part: &str,
    abort_tx: Option<watch::Sender<bool>>,
    check_local_limit: bool,
) -> Result<(), (u16, &'static str)> {
    let upload_key = (snap_id.to_string(), part.to_string());
    let mut st = sess.inner.lock().unwrap();
    if st.evicted {
        return Err((410, "Session Unknown"));
    }
    if st.presigned.len() + st.uploading.len() >= MAX_PRESIGNED_PER_SESSION
        || st.pending.len() >= MAX_PRESIGNED_PER_SESSION
    {
        return Err((429, "too many active presigned uploads in session"));
    }
    if check_local_limit {
        let local_inflight = st.presigned.values().filter(|e| e.mode == "local-write-through").count()
            + st.pending.values().flat_map(|pm| pm.values()).filter(|e| e.local_flushed).count();
        if local_inflight >= MAX_PENDING_LOCAL_PER_SESSION {
            return Err((429, "too many uncommitted local uploads in session"));
        }
    }
    if st.committed.contains_key(snap_id)
        || st.committing.contains(snap_id)
        || st.uploading.contains(&upload_key)
        || st.pending.get(snap_id).is_some_and(|pm| pm.contains_key(part))
        || st.presigned.contains_key(&upload_key)
    {
        return Err((409, "snapshot id already exists"));
    }
    st.uploading.insert(upload_key.clone());
    if let Some(tx) = abort_tx {
        st.upload_aborts.insert(upload_key, tx);
    }
    Ok(())
}

async fn abort_s3_multipart_quiet(s3: &S3Client, data_key: &str, upload_id: Option<&str>) {
    if let Some(uid) = upload_id.filter(|s| !s.is_empty()) {
        let _ = s3.abort_multipart(data_key, uid).await;
    }
}

async fn read_optional_json_body(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    req: &ParsedHttpRequest,
) -> Result<Value, (u16, String)> {
    let te_absent = !req.has_chunked;
    let cl_empty = req.content_length.is_none_or(|n| n == 0);
    if te_absent && cl_empty {
        return Ok(json!({}));
    }
    read_required_json_body(stream, buf, req).await
}

async fn read_required_json_body(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    req: &ParsedHttpRequest,
) -> Result<Value, (u16, String)> {
    if !req.has_chunked && req.content_length.is_none() {
        return Err((411, "Content-Length or chunked Transfer-Encoding required".into()));
    }
    let raw = read_body_bytes(stream, buf, req, MAX_JSON_BODY, Duration::from_secs(60))
        .await
        .map_err(|e| (e.http_status(), e.into_string()))?;
    parse_json_obj(&raw).map_err(|e| (400, e))
}

struct BodyStreamDecoder<'a, R>(FramedBodyReader<'a, R>);

impl<'a, R: AsyncRead + Unpin> BodyStreamDecoder<'a, R> {
    fn new(reader: &'a mut R, buf: &'a mut Vec<u8>, req: &ParsedHttpRequest) -> Result<Self, (u16, String)> {
        if !req.has_chunked && req.content_length.is_none() {
            return Err((411, "Content-Length or chunked Transfer-Encoding required".into()));
        }
        Ok(Self(FramedBodyReader::new(
            reader,
            buf,
            req.has_chunked,
            if req.has_chunked { None } else { req.content_length },
            Duration::from_secs(60),
        )))
    }

    async fn next_chunk(&mut self, max_len: usize) -> Result<Option<Vec<u8>>, String> {
        self.0.next_chunk(max_len).await
    }
}

async fn handle_put_upload(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    req: &ParsedHttpRequest,
    state: &Arc<DaemonState>,
    sess: &Arc<TenantSession>,
    qs: &HashMap<String, Vec<String>>,
) -> bool {
    let snap_id = qp(qs, "id").to_string();
    let compression = qp(qs, "compression").to_string();
    let part = {
        let p = qp(qs, "part");
        if p.is_empty() { "upper" } else { p }.to_string()
    };
    let fmt = {
        let f = qp(qs, "format");
        if f.is_empty() { "tar" } else { f }.to_string()
    };
    if let Some((st, msg)) = sess.validate_id(&snap_id) {
        return fail(stream, st, msg, true, &[]).await;
    }
    if let Some(msg) = validate_upload_opts(&compression, &part, &fmt) {
        return fail(stream, 400, msg, true, &[]).await;
    }
    let (abort_tx, mut abort_rx) = watch::channel(false);
    let upload_key = (snap_id.clone(), part.clone());
    if let Err((st, msg)) = claim_upload_slot(sess, &snap_id, &part, Some(abort_tx.clone()), false) {
        return fail(stream, st, msg, true, &[]).await;
    }
    let cleanup_upload = || {
        let mut st = sess.inner.lock().unwrap();
        if st.upload_aborts.get(&upload_key).is_some_and(|tx| tx.same_channel(&abort_tx)) {
            st.upload_aborts.remove(&upload_key);
            st.uploading.remove(&upload_key);
        }
    };
    let _sess_permit = tokio::select! {
        r = tokio::time::timeout(Duration::from_secs(5), sess.stream_sem.clone().acquire_owned()) => match r {
            Ok(Ok(p)) => p,
            Ok(Err(_)) => { cleanup_upload(); return fail(stream, 503, "snapshot proxy shutting down", true, &[]).await; }
            Err(_) => { cleanup_upload(); return fail(stream, 429, "too many concurrent streams in session", true, &[("Retry-After", "1")]).await; }
        },
        _ = abort_rx.changed() => { cleanup_upload(); return fail(stream, 409, "upload aborted", true, &[]).await; }
    };
    let _stream_permit = tokio::select! {
        r = tokio::time::timeout(Duration::from_secs(5), state.stream_sem.clone().acquire_owned()) => match r {
            Ok(Ok(p)) => p,
            Ok(Err(_)) => { cleanup_upload(); return fail(stream, 503, "snapshot proxy shutting down", true, &[]).await; }
            Err(_) => { cleanup_upload(); return fail(stream, 503, "snapshot proxy busy", true, &[("Retry-After", "1")]).await; }
        },
        _ = abort_rx.changed() => { cleanup_upload(); return fail(stream, 409, "upload aborted", true, &[]).await; }
    };

    let (data_key, content_type) = upload_target(&snap_id, &part, &compression, &fmt);
    let mut upload_id: Option<String> = None;
    let mut join_set: JoinSet<Result<(u32, String), S3Error>> = JoinSet::new();
    let part_sem = Arc::new(Semaphore::new(PROXY_UPLOAD_INFLIGHT));
    let part_size = state.config.part_size_bytes;

    let check_aborted = |rx: &watch::Receiver<bool>| -> Result<(), (u16, String)> {
        if sess.inner.lock().unwrap().evicted {
            return Err((410, "Session Unknown".into()));
        }
        if *rx.borrow() {
            return Err((409, "upload aborted".into()));
        }
        Ok(())
    };

    let outcome: Result<(u64, Vec<(u32, String)>), (u16, String)> = async {
        check_aborted(&abort_rx)?;
        check_s3_snap_available(sess, &data_key, &snap_id)
            .await
            .map_err(|e| (s3_err_status(&e), e.message))?;
        let mut decoder = BodyStreamDecoder::new(stream, buf, req)?;
        let mut acc = Vec::new();
        let mut total_bytes: u64 = 0;
        let mut next_part_num: u32 = 0;
        let mut parts: Vec<(u32, String)> = Vec::new();

        loop {
            let chunk_opt = tokio::select! {
                res = decoder.next_chunk(STREAM_CHUNK) => res.map_err(|e| (400, e))?,
                _ = abort_rx.changed() => {
                    return Err(check_aborted(&abort_rx).err().unwrap_or((409, "upload aborted".into())));
                }
            };
            let Some(chunk) = chunk_opt else { break };
            check_aborted(&abort_rx)?;
            total_bytes += chunk.len() as u64;
            acc.extend_from_slice(&chunk);
            while acc.len() >= part_size {
                check_aborted(&abort_rx)?;
                while let Some(done) = join_set.try_join_next() {
                    let pair = done
                        .map_err(|e| (502, format!("part task join: {e}")))?
                        .map_err(|e| (s3_err_status(&e), e.message))?;
                    parts.push(pair);
                }
                if upload_id.is_none() {
                    upload_id = Some(
                        sess.s3
                            .create_multipart(&data_key, content_type)
                            .await
                            .map_err(|e| (s3_err_status(&e), e.message))?,
                    );
                }
                let part_data: Vec<u8> = acc.drain(..part_size).collect();
                next_part_num += 1;
                let pnum = next_part_num;
                let uid_c = upload_id.as_ref().unwrap().clone();
                let s3_c = sess.s3.clone();
                let dk_c = data_key.clone();
                let permit = tokio::select! {
                    p = part_sem.clone().acquire_owned() => p.map_err(|_| (502, "sem closed".into()))?,
                    _ = abort_rx.changed() => {
                        return Err(check_aborted(&abort_rx).err().unwrap_or((409, "upload aborted".into())));
                    }
                };
                join_set.spawn(async move {
                    let _p = permit;
                    let etag = s3_c.upload_part(&dk_c, &uid_c, pnum, &part_data).await?;
                    Ok((pnum, etag))
                });
            }
        }
        check_aborted(&abort_rx)?;
        if total_bytes == 0 {
            return Err((400, "empty snapshot upload".into()));
        }
        if upload_id.is_none() {
            sess.s3
                .put_object(&data_key, &acc, content_type, true)
                .await
                .map_err(|e| (s3_err_status(&e), e.message))?;
        } else {
            if !acc.is_empty() {
                check_aborted(&abort_rx)?;
                while let Some(done) = join_set.try_join_next() {
                    let pair = done
                        .map_err(|e| (502, format!("part task join: {e}")))?
                        .map_err(|e| (s3_err_status(&e), e.message))?;
                    parts.push(pair);
                }
                next_part_num += 1;
                let pnum = next_part_num;
                let uid_c = upload_id.as_ref().unwrap().clone();
                let s3_c = sess.s3.clone();
                let dk_c = data_key.clone();
                let tail = std::mem::take(&mut acc);
                let permit = tokio::select! {
                    p = part_sem.clone().acquire_owned() => p.map_err(|_| (502, "sem closed".into()))?,
                    _ = abort_rx.changed() => {
                        return Err(check_aborted(&abort_rx).err().unwrap_or((409, "upload aborted".into())));
                    }
                };
                join_set.spawn(async move {
                    let _p = permit;
                    let etag = s3_c.upload_part(&dk_c, &uid_c, pnum, &tail).await?;
                    Ok((pnum, etag))
                });
            }
            while let Some(done) = tokio::select! {
                d = join_set.join_next() => d,
                _ = abort_rx.changed() => {
                    return Err(check_aborted(&abort_rx).err().unwrap_or((409, "upload aborted".into())));
                }
            } {
                let pair = done
                    .map_err(|e| (502, format!("part task join: {e}")))?
                    .map_err(|e| (s3_err_status(&e), e.message))?;
                parts.push(pair);
            }
            parts.sort_by_key(|(p, _)| *p);
        }
        check_aborted(&abort_rx)?;
        Ok((total_bytes, parts))
    }
    .await;

    let close = match outcome {
        Ok((total_bytes, parts)) => {
            let err_opt = {
                let mut st = sess.inner.lock().unwrap();
                if st.evicted {
                    Some((410, "Session Unknown"))
                } else if st.committed.contains_key(&snap_id) || st.committing.contains(&snap_id) {
                    Some((409, "snapshot already committed or committing"))
                } else if *abort_rx.borrow() {
                    Some((409, "upload aborted"))
                } else {
                    st.pending.entry(snap_id.clone()).or_default().insert(
                        part.clone(),
                        PendingUploadEntry {
                            part: part.clone(),
                            compression,
                            format: fmt,
                            data_key: data_key.clone(),
                            size_bytes: total_bytes,
                            upload_id: upload_id.clone(),
                            parts,
                            verified_by_proxy: true,
                            local_flushed: false,
                            toc_size_bytes: 0,
                            manifest_written: false,
                            exit_created_at: String::new(),
                            commit_res: None,
                        },
                    );
                    None
                }
            };
            if let Some((status, msg)) = err_opt {
                abort_s3_multipart_quiet(&sess.s3, &data_key, upload_id.as_deref()).await;
                fail(stream, status, msg, true, &[]).await
            } else {
                let _ = send_json_with_headers(
                    stream,
                    200,
                    json!({ "id": snap_id, "part": part, "sizeBytes": total_bytes }),
                    &[],
                    true,
                )
                .await;
                true
            }
        }
        Err((status, msg)) => {
            join_set.abort_all();
            while join_set.join_next().await.is_some() {}
            abort_s3_multipart_quiet(&sess.s3, &data_key, upload_id.as_deref()).await;
            fail(stream, status, &msg, true, &[]).await
        }
    };

    {
        let mut st = sess.inner.lock().unwrap();
        if st.upload_aborts.get(&upload_key).is_some_and(|tx| tx.same_channel(&abort_tx)) {
            st.upload_aborts.remove(&upload_key);
            st.uploading.remove(&upload_key);
        }
    }
    close
}

async fn handle_abort(
    stream: &mut TcpStream,
    state: &Arc<DaemonState>,
    sess: &Arc<TenantSession>,
    snap_id: &str,
    qs: &HashMap<String, Vec<String>>,
    default_close: bool,
) -> bool {
    let part_filter = qp(qs, "part");
    if !part_filter.is_empty() && part_filter != "upper" && part_filter != "docker" {
        return fail(stream, 400, "part must be upper or docker", true, &[]).await;
    }
    let mut to_abort = Vec::new();
    let mut had_inflight = false;
    let committing = {
        let mut st = sess.inner.lock().unwrap();
        if st.committing.contains(snap_id) {
            true
        } else {
            let targets: Vec<&str> = if !part_filter.is_empty() {
                vec![part_filter]
            } else {
                vec!["upper", "docker"]
            };
            if !part_filter.is_empty() {
                let mut drop_snap = false;
                if let Some(pm) = st.pending.get_mut(snap_id) {
                    if let Some(e) = pm.remove(part_filter) {
                        to_abort.push(AbortEntry {
                            data_key: e.data_key,
                            upload_id: e.upload_id,
                            local_or_wt: e.local_flushed,
                        });
                    }
                    drop_snap = pm.is_empty();
                }
                if drop_snap {
                    st.pending.remove(snap_id);
                }
            } else if let Some(pm) = st.pending.remove(snap_id) {
                for (_, e) in pm {
                    to_abort.push(AbortEntry {
                        data_key: e.data_key,
                        upload_id: e.upload_id,
                        local_or_wt: e.local_flushed,
                    });
                }
            }
            for p in targets {
                let key = (snap_id.to_string(), p.to_string());
                if let Some(pe) = st.presigned.remove(&key) {
                    to_abort.push(AbortEntry {
                        data_key: pe.data_key,
                        upload_id: pe.upload_id,
                        local_or_wt: pe.mode == "local-write-through",
                    });
                }
                if let Some(tx) = st.upload_aborts.get(&key) {
                    let _ = tx.send(true);
                    had_inflight = true;
                } else {
                    st.uploading.remove(&key);
                }
            }
            false
        }
    };
    if committing {
        return fail(stream, 409, "snapshot commit in progress", default_close, &[]).await;
    }
    let aborted = !to_abort.is_empty() || had_inflight;
    abort_upload_entries(state, &sess.s3, to_abort, "abort error:").await;
    let _ = send_json_with_headers(stream, 200, json!({ "aborted": aborted }), &[], default_close).await;
    default_close
}

async fn handle_presign_upload_local(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    req: &ParsedHttpRequest,
    state: &Arc<DaemonState>,
    sess: &Arc<TenantSession>,
    qs: &HashMap<String, Vec<String>>,
    default_close: bool,
) -> bool {
    let body = match read_optional_json_body(stream, buf, req).await {
        Ok(b) => b,
        Err((st, msg)) => return fail(stream, st, &msg, true, &[]).await,
    };
    if state.is_shutting_down() {
        return fail(stream, 503, "snapshot proxy shutting down", default_close, &[]).await;
    }
    if !state.config.async_s3_writeback || state.config.cache_key.is_none() || state.cache_base_url().is_none() {
        return fail(stream, 501, "local write-through cache not configured", default_close, &[]).await;
    }
    let snap_id = {
        let q = qp(qs, "id");
        if !q.is_empty() { q.to_string() } else { crate::snapshot_proxy::config::str_field(&body, &["id", "snap_id", "snapId"], "") }
    };
    let compression = {
        let q = qp(qs, "compression");
        if !q.is_empty() { q.to_string() } else { crate::snapshot_proxy::config::str_field(&body, &["compression"], "zstd") }
    };
    let part = {
        let q = qp(qs, "part");
        if !q.is_empty() { q.to_string() } else { crate::snapshot_proxy::config::str_field(&body, &["part"], "upper") }
    };
    let fmt = {
        let q = qp(qs, "format");
        if !q.is_empty() { q.to_string() } else { crate::snapshot_proxy::config::str_field(&body, &["format"], "tar") }
    };
    if let Some((st, msg)) = sess.validate_id(&snap_id) {
        return fail(stream, st, msg, default_close, &[]).await;
    }
    if let Some(msg) = validate_upload_opts(&compression, &part, &fmt) {
        return fail(stream, 400, msg, default_close, &[]).await;
    }
    let (data_key, content_type) = upload_target(&snap_id, &part, &compression, &fmt);
    let (exists, _, _) = state.head_cache_blob(&data_key, Duration::from_secs(2)).await;
    if exists {
        return fail(stream, 409, &format!("snapshot already exists in local cache: {snap_id}"), default_close, &[]).await;
    }
    let Some(cache_put_url) = state.sign_cache_route(
        "blobs",
        "PUT:pending_s3",
        &data_key,
        PRESIGN_TTL_SECONDS,
        "",
        "pin=pending_s3",
        None,
    ) else {
        return fail(stream, 501, "local write-through cache not configured", default_close, &[]).await;
    };
    let slot_res: Result<(), (u16, &'static str)> = {
        let upload_key = (snap_id.clone(), part.clone());
        let mut st = sess.inner.lock().unwrap();
        if st.evicted {
            Err((410, "Session Unknown"))
        } else if st.presigned.len() + st.uploading.len() >= MAX_PRESIGNED_PER_SESSION
            || st.pending.len() >= MAX_PRESIGNED_PER_SESSION
        {
            Err((429, "too many active presigned uploads in session"))
        } else {
            let local_inflight = st.presigned.values().filter(|e| e.mode == "local-write-through").count()
                + st.pending.values().flat_map(|pm| pm.values()).filter(|e| e.local_flushed).count();
            if local_inflight >= MAX_PENDING_LOCAL_PER_SESSION {
                Err((429, "too many uncommitted local uploads in session"))
            } else if st.committed.contains_key(&snap_id)
                || st.committing.contains(&snap_id)
                || st.uploading.contains(&upload_key)
                || st.pending.get(&snap_id).is_some_and(|pm| pm.contains_key(&part))
                || st.presigned.contains_key(&upload_key)
            {
                Err((409, "snapshot id already exists"))
            } else {
                st.presigned.insert(
                    upload_key,
                    PresignedEntry {
                        mode: "local-write-through".into(),
                        compression,
                        format: fmt,
                        data_key: data_key.clone(),
                        upload_id: None,
                    },
                );
                Ok(())
            }
        }
    };
    if let Err((st, msg)) = slot_res {
        return fail(stream, st, msg, default_close, &[]).await;
    }
    let _ = send_json_with_headers(
        stream,
        200,
        json!({
            "mode": "local-write-through",
            "id": snap_id,
            "part": part,
            "key": data_key,
            "contentType": content_type,
            "cachePutUrl": cache_put_url,
        }),
        &[],
        default_close,
    )
    .await;
    default_close
}

async fn handle_presign_upload_init(
    stream: &mut TcpStream,
    state: &Arc<DaemonState>,
    sess: &Arc<TenantSession>,
    snap_id: &str,
    qs: &HashMap<String, Vec<String>>,
    default_close: bool,
) -> bool {
    let compression = qp(qs, "compression").to_string();
    let part = {
        let p = qp(qs, "part");
        if p.is_empty() { "upper" } else { p }.to_string()
    };
    let mode = {
        let m = qp(qs, "mode");
        if m.is_empty() { "single" } else { m }.to_string()
    };
    let fmt = {
        let f = qp(qs, "format");
        if f.is_empty() { "tar" } else { f }.to_string()
    };
    if let Some(msg) = validate_upload_opts(&compression, &part, &fmt) {
        return fail(stream, 400, msg, default_close, &[]).await;
    }
    if mode != "single" && mode != "multipart" {
        return fail(stream, 400, "mode must be single or multipart", default_close, &[]).await;
    }
    let count: u32 = match {
        let raw = qp(qs, "parts");
        if raw.is_empty() { Ok(16) } else { raw.parse::<i64>() }
    } {
        Ok(n) => n.clamp(1, 64) as u32,
        Err(_) => return fail(stream, 400, "invalid parts count", default_close, &[]).await,
    };

    let upload_key = (snap_id.to_string(), part.clone());
    let (abort_tx, abort_rx) = watch::channel(false);
    if let Err((st, msg)) = claim_upload_slot(sess, snap_id, &part, Some(abort_tx.clone()), false) {
        return fail(stream, st, msg, default_close, &[]).await;
    }
    let (data_key, content_type) = upload_target(snap_id, &part, &compression, &fmt);
    let mut upload_id: Option<String> = None;

    let res: Result<Value, S3Error> = async {
        check_s3_snap_available(sess, &data_key, snap_id).await?;
        let mut obj = serde_json::Map::new();
        obj.insert("mode".into(), json!(mode));
        obj.insert("id".into(), json!(snap_id));
        obj.insert("part".into(), json!(part));
        obj.insert("key".into(), json!(data_key));
        obj.insert("contentType".into(), json!(content_type));
        obj.insert("partSizeBytes".into(), json!(state.config.part_size_bytes));
        if mode == "single" {
            let url = sess
                .s3
                .presign("PUT", &data_key, &[], PRESIGN_TTL_SECONDS, &[("If-None-Match".into(), "*".into())])
                .await?;
            obj.insert("url".into(), json!(url));
            obj.insert("headers".into(), json!({ "If-None-Match": "*" }));
        } else {
            let uid = sess.s3.create_multipart(&data_key, content_type).await?;
            upload_id = Some(uid.clone());
            let mut part_urls = serde_json::Map::new();
            for n in 1..=count {
                let purl = sess
                    .s3
                    .presign(
                        "PUT",
                        &data_key,
                        &[("partNumber".into(), n.to_string()), ("uploadId".into(), uid.clone())],
                        PRESIGN_TTL_SECONDS,
                        &[],
                    )
                    .await?;
                part_urls.insert(n.to_string(), json!(purl));
            }
            obj.insert("uploadId".into(), json!(uid));
            obj.insert("partUrls".into(), Value::Object(part_urls));
        }
        Ok(Value::Object(obj))
    }
    .await;

    match res {
        Ok(val) => {
            let fail_opt = {
                let mut st = sess.inner.lock().unwrap();
                let owned = st.upload_aborts.get(&upload_key).is_some_and(|tx| tx.same_channel(&abort_tx));
                if st.evicted {
                    if owned {
                        st.upload_aborts.remove(&upload_key);
                        st.uploading.remove(&upload_key);
                    }
                    Some((410u16, "Session Unknown"))
                } else if st.committed.contains_key(snap_id) || st.committing.contains(snap_id) {
                    if owned {
                        st.upload_aborts.remove(&upload_key);
                        st.uploading.remove(&upload_key);
                    }
                    Some((409u16, "snapshot already committed or committing"))
                } else if *abort_rx.borrow() || !owned {
                    if owned {
                        st.upload_aborts.remove(&upload_key);
                        st.uploading.remove(&upload_key);
                    }
                    Some((409u16, "upload aborted"))
                } else {
                    st.upload_aborts.remove(&upload_key);
                    st.uploading.remove(&upload_key);
                    st.presigned.insert(
                        upload_key,
                        PresignedEntry {
                            mode,
                            compression,
                            format: fmt,
                            data_key: data_key.clone(),
                            upload_id: upload_id.clone(),
                        },
                    );
                    None
                }
            };
            if let Some((status, msg)) = fail_opt {
                abort_s3_multipart_quiet(&sess.s3, &data_key, upload_id.as_deref()).await;
                return fail(stream, status, msg, default_close, &[]).await;
            }
            let _ = send_json_with_headers(stream, 200, val, &[], default_close).await;
            default_close
        }
        Err(e) => {
            abort_s3_multipart_quiet(&sess.s3, &data_key, upload_id.as_deref()).await;
            {
                let mut st = sess.inner.lock().unwrap();
                if st.upload_aborts.get(&upload_key).is_some_and(|tx| tx.same_channel(&abort_tx)) {
                    st.upload_aborts.remove(&upload_key);
                    st.uploading.remove(&upload_key);
                }
            }
            fail(stream, s3_err_status(&e), &e.message, default_close, &[]).await
        }
    }
}

async fn handle_presign_upload_parts(
    stream: &mut TcpStream,
    sess: &Arc<TenantSession>,
    snap_id: &str,
    qs: &HashMap<String, Vec<String>>,
    default_close: bool,
) -> bool {
    let part = {
        let p = qp(qs, "part");
        if p.is_empty() { "upper" } else { p }.to_string()
    };
    if part != "upper" && part != "docker" {
        return fail(stream, 400, "part must be upper or docker", default_close, &[]).await;
    }
    let start: u32 = match { let s = qp(qs, "start"); if s.is_empty() { Ok(1) } else { s.parse() } } {
        Ok(n) => n,
        Err(_) => return fail(stream, 400, "invalid start or count", default_close, &[]).await,
    };
    let count: u32 = match { let c = qp(qs, "count"); if c.is_empty() { Ok(16) } else { c.parse() } } {
        Ok(n) => n,
        Err(_) => return fail(stream, 400, "invalid start or count", default_close, &[]).await,
    };
    if !(1..=10_000).contains(&start) || !(1..=64).contains(&count) {
        return fail(stream, 400, "start/count out of range", default_close, &[]).await;
    }
    let entry = {
        let st = sess.inner.lock().unwrap();
        if st.evicted {
            Err((410u16, "Session Unknown"))
        } else {
            Ok(st.presigned.get(&(snap_id.to_string(), part)).cloned())
        }
    };
    let entry = match entry {
        Ok(e) => e,
        Err((st, msg)) => return fail(stream, st, msg, default_close, &[]).await,
    };
    let Some(entry) = entry else {
        return fail(stream, 404, "no active presigned upload for id/part", default_close, &[]).await;
    };
    let Some(uid) = entry.upload_id.filter(|s| !s.is_empty()).filter(|_| entry.mode == "multipart") else {
        return fail(stream, 400, "upload is not multipart", default_close, &[]).await;
    };
    let end = (start + count - 1).min(10_000);
    let mut part_urls = serde_json::Map::new();
    for n in start..=end {
        match sess
            .s3
            .presign(
                "PUT",
                &entry.data_key,
                &[("partNumber".into(), n.to_string()), ("uploadId".into(), uid.clone())],
                PRESIGN_TTL_SECONDS,
                &[],
            )
            .await
        {
            Ok(u) => {
                part_urls.insert(n.to_string(), json!(u));
            }
            Err(e) => return fail(stream, 502, &e.message, default_close, &[]).await,
        }
    }
    let _ = send_json_with_headers(stream, 200, json!({ "partUrls": part_urls }), &[], default_close).await;
    default_close
}

#[allow(clippy::too_many_arguments)]
async fn handle_presign_upload_finish(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    req: &ParsedHttpRequest,
    state: &Arc<DaemonState>,
    sess: &Arc<TenantSession>,
    snap_id: &str,
    qs: &HashMap<String, Vec<String>>,
    default_close: bool,
) -> bool {
    let part = {
        let p = qp(qs, "part");
        if p.is_empty() { "upper" } else { p }.to_string()
    };
    if part != "upper" && part != "docker" {
        return fail(stream, 400, "part must be upper or docker", true, &[]).await;
    }
    let body = match read_required_json_body(stream, buf, req).await {
        Ok(b) => b,
        Err((st, msg)) => return fail(stream, st, &msg, true, &[]).await,
    };
    let size_bytes = match pos_int_field(&body, "sizeBytes") {
        Ok(Some(n)) => n,
        Ok(None) => return fail(stream, 400, "sizeBytes must be a positive integer", true, &[]).await,
        Err(msg) => return fail(stream, 400, &msg, true, &[]).await,
    };
    let toc_size_bytes = match pos_int_field(&body, "tocSizeBytes") {
        Ok(v) => v.unwrap_or(0),
        Err(msg) => return fail(stream, 400, &msg, true, &[]).await,
    };

    let upload_key = (snap_id.to_string(), part.clone());
    let entry = {
        let st = sess.inner.lock().unwrap();
        if st.evicted {
            Err((410u16, "Session Unknown"))
        } else {
            Ok(st.presigned.get(&upload_key).cloned())
        }
    };
    let entry = match entry {
        Ok(e) => e,
        Err((st, msg)) => return fail(stream, st, msg, default_close, &[]).await,
    };
    let Some(entry) = entry else {
        return fail(stream, 404, "no active presigned upload for id/part", default_close, &[]).await;
    };

    let mut parts = Vec::new();
    match entry.mode.as_str() {
        "multipart" => {
            let Some(raw_parts) = body.get("parts").and_then(Value::as_array).filter(|a| !a.is_empty()) else {
                return fail(stream, 400, "parts list required for multipart upload", default_close, &[]).await;
            };
            let mut seen = HashSet::new();
            for item in raw_parts {
                let Some(pnum) = item.get("partNumber").and_then(Value::as_u64) else {
                    return fail(stream, 400, "invalid partNumber or etag", default_close, &[]).await;
                };
                let etag = item.get("etag").and_then(Value::as_str).map(str::trim).unwrap_or("");
                if !(1..=10_000).contains(&pnum) || !seen.insert(pnum as u32) || !is_valid_etag(etag) {
                    return fail(stream, 400, "invalid partNumber or etag", default_close, &[]).await;
                }
                parts.push((pnum as u32, etag.to_string()));
            }
            parts.sort_by_key(|(p, _)| *p);
        }
        "local-write-through" => {
            let (ok, actual_sz, _) = state.head_cache_blob(&entry.data_key, Duration::from_secs(5)).await;
            if !ok {
                return fail(stream, 400, "uploaded object missing in local cache", default_close, &[]).await;
            }
            let Some(a) = actual_sz else {
                return fail(stream, 400, "missing Content-Length from local cache", default_close, &[]).await;
            };
            if a == 0 || a != size_bytes {
                return fail(
                    stream,
                    400,
                    &format!("sizeBytes mismatch with local cache object ({size_bytes} != {a})"),
                    default_close,
                    &[],
                )
                .await;
            }
        }
        _ => match sess.s3.head_object(&entry.data_key, true).await {
            Ok(Some(a)) if a == 0 || a != size_bytes => {
                return fail(
                    stream,
                    400,
                    &format!("sizeBytes mismatch with S3 object ({size_bytes} != {a})"),
                    default_close,
                    &[],
                )
                .await;
            }
            Ok(Some(_)) => {}
            Ok(None) => {
                return fail(stream, 400, "missing Content-Length from S3 object", default_close, &[]).await;
            }
            Err(e) if e.status == 403 || e.status == 404 => {
                return fail(stream, 400, "uploaded object missing in S3", default_close, &[]).await;
            }
            Err(e) => return fail(stream, 502, &e.message, default_close, &[]).await,
        },
    }

    let fin_err: Option<(u16, &'static str)> = {
        let mut st = sess.inner.lock().unwrap();
        if st.evicted {
            Some((410, "Session Unknown"))
        } else if st.committed.contains_key(snap_id) || st.committing.contains(snap_id) {
            Some((409, "snapshot already committed or committing"))
        } else if st.presigned.get(&upload_key) != Some(&entry) {
            Some((409, "upload already finalized or aborted"))
        } else {
            st.presigned.remove(&upload_key);
            st.uploading.remove(&upload_key);
            let fmt = layer_fmt(Some(&entry.format), &entry.data_key).to_string();
            st.pending.entry(snap_id.to_string()).or_default().insert(
                part.clone(),
                PendingUploadEntry {
                    part: part.clone(),
                    compression: entry.compression,
                    format: fmt,
                    data_key: entry.data_key,
                    size_bytes,
                    upload_id: entry.upload_id,
                    parts,
                    verified_by_proxy: false,
                    local_flushed: entry.mode == "local-write-through",
                    toc_size_bytes,
                    manifest_written: false,
                    exit_created_at: String::new(),
                    commit_res: None,
                },
            );
            None
        }
    };
    if let Some((st, msg)) = fin_err {
        return fail(stream, st, msg, default_close, &[]).await;
    }
    let _ = send_json_with_headers(
        stream,
        200,
        json!({ "id": snap_id, "part": part, "sizeBytes": size_bytes }),
        &[],
        default_close,
    )
    .await;
    default_close
}

fn parse_local_flushed_keys(snap_id: &str, body: &Value) -> Result<HashMap<String, (String, String, String)>, (u16, String)> {
    let Some(raw_val) = body.get("localFlushedKeys") else { return Ok(HashMap::new()) };
    if raw_val.is_null() {
        return Ok(HashMap::new());
    }
    let Some(arr) = raw_val.as_array() else {
        return Err((400, "localFlushedKeys must be a list".into()));
    };
    let mut allowed: HashMap<String, (&str, &str, &str)> = HashMap::new();
    allowed.insert(format!("snapshots/{snap_id}.tar.zst"), ("upper", "zstd", "tar"));
    allowed.insert(format!("snapshots/{snap_id}.tar.gz"), ("upper", "gzip", "tar"));
    allowed.insert(format!("snapshots/{snap_id}.rafs"), ("upper", "zstd", "rafs"));
    allowed.insert(format!("snapshots/{snap_id}.docker.tar.zst"), ("docker", "zstd", "tar"));
    allowed.insert(format!("snapshots/{snap_id}.docker.tar.gz"), ("docker", "gzip", "tar"));

    let mut out: HashMap<String, (String, String, String)> = HashMap::new();
    for item in arr {
        let Some(k) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
            return Err((400, "localFlushedKeys entries must be non-empty strings".into()));
        };
        let Some(&(p_name, comp_n, fmt_n)) = allowed.get(k) else {
            return Err((403, format!("localFlushedKeys key does not belong to snapshot {snap_id}: {k}")));
        };
        if let Some((prev_k, _, _)) = out.get(p_name) {
            if prev_k != k {
                return Err((400, format!("duplicate localFlushedKeys for part {p_name}")));
            }
        }
        out.insert(p_name.to_string(), (k.to_string(), comp_n.to_string(), fmt_n.to_string()));
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn build_commit_manifest(
    state: &DaemonState,
    sess: &TenantSession,
    snap_id: &str,
    kind: &str,
    upper: &PendingUploadEntry,
    docker: Option<&PendingUploadEntry>,
    docker_mode: &str,
    docker_digest: &str,
    now: &str,
    upper_unpacked_bytes: u64,
    docker_unpacked_bytes: u64,
) -> (Value, String, String) {
    let upper_fmt = layer_fmt(Some(&upper.format), &upper.data_key);
    let mut m = serde_json::Map::new();
    m.insert("version".into(), json!(2));
    m.insert("kind".into(), json!(kind));
    m.insert("id".into(), json!(snap_id));
    m.insert("image".into(), json!(sess.image));
    m.insert("arch".into(), json!(sess.arch));
    m.insert("compression".into(), json!(upper.compression));
    m.insert("dataKey".into(), json!(upper.data_key));
    m.insert("sizeBytes".into(), json!(upper.size_bytes));
    m.insert("sandbox".into(), json!(sess.sandbox));
    m.insert("createdAt".into(), json!(now));
    if upper_unpacked_bytes > 0 {
        m.insert("unpackedBytes".into(), json!(upper_unpacked_bytes));
    }
    for (k, v) in rafs_meta_entries(upper_fmt, upper.toc_size_bytes) {
        m.insert(k.into(), v);
    }
    if !state.config.node_name.is_empty() {
        m.insert("cacheNode".into(), json!(state.config.node_name));
    }
    if !sess.nfs_abi.is_empty() {
        m.insert("nfsAbi".into(), json!(sess.nfs_abi));
    }

    let mut base_id = String::new();
    if kind == "delta" {
        if let Some(ref rb) = sess.restore_base {
            base_id = rb.id.clone();
            let mut bm = serde_json::Map::new();
            bm.insert("id".into(), json!(rb.id));
            bm.insert("dataKey".into(), json!(rb.data_key));
            bm.insert("compression".into(), json!(rb.compression));
            bm.insert("sizeBytes".into(), json!(rb.size_bytes));
            if rb.unpacked_bytes > 0 {
                bm.insert("unpackedBytes".into(), json!(rb.unpacked_bytes));
            }
            for (k, v) in rafs_meta_entries(layer_fmt(Some(&rb.format), &rb.data_key), rb.toc_size_bytes) {
                bm.insert(k.into(), v);
            }
            m.insert("base".into(), Value::Object(bm));
        }
    }

    let mut docker_owner = String::new();
    if docker_mode == "new" {
        if let Some(dk) = docker {
            docker_owner = snap_id.to_string();
            m.insert("dockerKey".into(), json!(dk.data_key));
            m.insert("dockerCompression".into(), json!(dk.compression));
            m.insert("dockerSizeBytes".into(), json!(dk.size_bytes));
            m.insert("dockerOwner".into(), json!(docker_owner));
            if docker_unpacked_bytes > 0 {
                m.insert("dockerUnpackedBytes".into(), json!(docker_unpacked_bytes));
            }
            if !docker_digest.is_empty() {
                m.insert("dockerDigest".into(), json!(docker_digest));
            }
        }
    } else if docker_mode == "inherit" {
        if let Some(ref rd) = sess.restore_docker {
            docker_owner = rd.owner.clone().unwrap_or_default();
            m.insert("dockerKey".into(), json!(rd.key));
            m.insert(
                "dockerCompression".into(),
                json!(if rd.compression.is_empty() { &upper.compression } else { &rd.compression }),
            );
            m.insert("dockerSizeBytes".into(), json!(rd.size_bytes));
            if rd.unpacked_bytes > 0 {
                m.insert("dockerUnpackedBytes".into(), json!(rd.unpacked_bytes));
            }
            if !docker_owner.is_empty() {
                m.insert("dockerOwner".into(), json!(docker_owner));
            }
            if let Some(ref d) = rd.digest {
                m.insert("dockerDigest".into(), json!(d));
            }
        }
    }
    (Value::Object(m), base_id, docker_owner)
}

#[allow(clippy::too_many_arguments)]
async fn handle_commit(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    req: &ParsedHttpRequest,
    state: &Arc<DaemonState>,
    sess: &Arc<TenantSession>,
    snap_id: &str,
    qs: &HashMap<String, Vec<String>>,
    default_close: bool,
) -> bool {
    let body = match read_optional_json_body(stream, buf, req).await {
        Ok(b) => b,
        Err((st, msg)) => return fail(stream, st, &msg, true, &[]).await,
    };
    let is_exit = qp(qs, "exit") == "1";
    let kind = {
        let k = qp(qs, "kind");
        if k.is_empty() { "base" } else { k }
    };
    let docker_mode_raw = qp(qs, "docker").to_string();
    let docker_digest = qp(qs, "docker_digest").to_string();
    let upper_unpacked_bytes = qp(qs, "unpacked_bytes").trim().parse::<i64>().unwrap_or(0).max(0) as u64;
    let docker_unpacked_bytes = qp(qs, "docker_unpacked_bytes").trim().parse::<i64>().unwrap_or(0).max(0) as u64;

    if kind != "base" && kind != "delta" {
        return fail(stream, 400, "kind must be base or delta", default_close, &[]).await;
    }
    if kind == "delta" && sess.restore_base.is_none() {
        return fail(stream, 400, "delta commit requires restore_base", default_close, &[]).await;
    }
    if !docker_mode_raw.is_empty() && !matches!(docker_mode_raw.as_str(), "none" | "inherit" | "new") {
        return fail(stream, 400, "docker must be none, inherit, or new", default_close, &[]).await;
    }
    if !state.try_begin_commit() {
        return fail(stream, 503, "snapshot proxy shutting down", default_close, &[]).await;
    }
    let commit_toc_size = match pos_int_field(&body, "tocSizeBytes") {
        Ok(v) => v,
        Err(msg) => {
            state.end_commit();
            return fail(stream, 400, &msg, default_close, &[]).await;
        }
    };
    let mut keys_to_head = match parse_local_flushed_keys(snap_id, &body) {
        Ok(m) => m,
        Err((st, msg)) => {
            state.end_commit();
            return fail(stream, st, &msg, default_close, &[]).await;
        }
    };

    let close = handle_commit_inner(
        stream,
        state,
        sess,
        snap_id,
        kind,
        &docker_mode_raw,
        &docker_digest,
        is_exit,
        upper_unpacked_bytes,
        docker_unpacked_bytes,
        commit_toc_size,
        &mut keys_to_head,
        default_close,
    )
    .await;
    state.end_commit();
    close
}

#[allow(clippy::too_many_arguments)]
async fn handle_commit_inner(
    stream: &mut TcpStream,
    state: &Arc<DaemonState>,
    sess: &Arc<TenantSession>,
    snap_id: &str,
    kind: &str,
    docker_mode_raw: &str,
    docker_digest: &str,
    is_exit: bool,
    upper_unpacked_bytes: u64,
    docker_unpacked_bytes: u64,
    commit_toc_size: Option<u64>,
    keys_to_head: &mut HashMap<String, (String, String, String)>,
    default_close: bool,
) -> bool {
    let mut resume_exit_only = false;
    let mut resume_exit_at = String::new();
    let mut resume_res = json!({ "snapshot": format!("nitro:s3:{snap_id}") });

    enum PreCommitOutcome {
        Proceed,
        ReturnOk(Value),
        Fail(u16, String),
    }

    let pre = {
        let mut st = sess.inner.lock().unwrap();
        if st.evicted {
            PreCommitOutcome::Fail(410, "Session Unknown".into())
        } else if let Some(prev) = st.committed.get(snap_id).cloned() {
            if is_exit {
                PreCommitOutcome::ReturnOk(prev)
            } else {
                PreCommitOutcome::Fail(409, "snapshot already committed".into())
            }
        } else if st.committing.contains(snap_id) {
            PreCommitOutcome::Fail(409, "commit already in progress".into())
        } else {
            let pend_upper = st.pending.get(snap_id).and_then(|pm| pm.get("upper"));
            let mut err_opt: Option<(u16, String)> = None;
            if let Some(u) = pend_upper.filter(|u| u.manifest_written) {
                if !is_exit {
                    err_opt = Some((400, "manifest already committed for exit snapshot; retry with exit=1".into()));
                } else {
                    resume_exit_only = true;
                    resume_exit_at = if u.exit_created_at.is_empty() { utc_timestamp_now() } else { u.exit_created_at.clone() };
                    if let Some(ref cr) = u.commit_res {
                        resume_res = cr.clone();
                    }
                }
            } else {
                let pend_map = st.pending.get(snap_id);
                for (p_name, (dkey, _, _)) in keys_to_head.iter() {
                    let valid_pend = pend_map
                        .and_then(|pm| pm.get(p_name))
                        .is_some_and(|e| e.local_flushed && e.data_key == *dkey);
                    let valid_pres = st
                        .presigned
                        .get(&(snap_id.to_string(), p_name.clone()))
                        .is_some_and(|e| e.mode == "local-write-through" && e.data_key == *dkey);
                    if !(valid_pend || valid_pres) {
                        err_opt = Some((400, format!("localFlushedKeys key was not presigned as local-write-through: {dkey}")));
                        break;
                    }
                }
                if err_opt.is_none() {
                    if let Some(pm) = pend_map {
                        for (p_name, p_entry) in pm {
                            if p_entry.local_flushed {
                                keys_to_head.entry(p_name.clone()).or_insert_with(|| {
                                    (
                                        p_entry.data_key.clone(),
                                        p_entry.compression.clone(),
                                        layer_fmt(Some(&p_entry.format), &p_entry.data_key).to_string(),
                                    )
                                });
                            }
                        }
                    }
                    if !keys_to_head.is_empty() && (state.config.cache_key.is_none() || state.cache_base_url().is_none()) {
                        err_opt = Some((501, "local write-through cache not configured".into()));
                    }
                }
            }
            if let Some((code, msg)) = err_opt {
                PreCommitOutcome::Fail(code, msg)
            } else {
                st.committing.insert(snap_id.to_string());
                PreCommitOutcome::Proceed
            }
        }
    };
    match pre {
        PreCommitOutcome::Proceed => {}
        PreCommitOutcome::ReturnOk(prev) => {
            let _ = send_json_with_headers(stream, 200, prev, &[], default_close).await;
            return default_close;
        }
        PreCommitOutcome::Fail(code, msg) => {
            return fail(stream, code, &msg, default_close, &[]).await;
        }
    }

    struct CommitGuard {
        state: Arc<DaemonState>,
        sess: Arc<TenantSession>,
        snap_id: String,
    }
    impl Drop for CommitGuard {
        fn drop(&mut self) {
            let aborts = {
                let mut st = self.sess.inner.lock().unwrap_or_else(|e| e.into_inner());
                st.committing.remove(&self.snap_id);
                if st.evicted {
                    drain_snap_aborts_locked(&mut st, &self.snap_id)
                } else {
                    Vec::new()
                }
            };
            if !aborts.is_empty() {
                if let Ok(h) = tokio::runtime::Handle::try_current() {
                    let state = self.state.clone();
                    let s3 = self.sess.s3.clone();
                    h.spawn(async move {
                        abort_upload_entries(&state, &s3, aborts, "evicted commit drop cleanup:").await;
                    });
                }
            }
        }
    }
    let _guard = CommitGuard { state: state.clone(), sess: sess.clone(), snap_id: snap_id.to_string() };

    if resume_exit_only {
        let exit_body = serde_json::to_vec(&json!({
            "snapshot": format!("nitro:s3:{snap_id}"),
            "createdAt": resume_exit_at,
        }))
        .unwrap();
        let exit_key = format!("exits/{}/{}.json", sess.pod_name, sess.boot);
        return match sess.s3.put_object(&exit_key, &exit_body, "application/json", true).await {
            Ok(()) => {
                {
                    let mut st = sess.inner.lock().unwrap();
                    st.pending.remove(snap_id);
                    TenantSession::record_committed_locked(&mut st, snap_id, resume_res.clone(), MAX_COMMITTED_PER_SESSION);
                }
                let st_ck = state.clone();
                let sid_ck = sess.session_id.clone();
                let _ = tokio::task::spawn_blocking(move || st_ck.sync_session_checkpoint(&sid_ck)).await;
                let _ = send_json_with_headers(stream, 200, resume_res, &[], default_close).await;
                default_close
            }
            Err(e) => {
                if e.conflict {
                    sess.inner.lock().unwrap().pending.remove(snap_id);
                } else {
                    log_line(LOG_P, &format!("exit commit retry error: {snap_id} {e}"));
                }
                fail(stream, s3_err_status(&e), &e.message, default_close, &[]).await
            }
        };
    }

    let mut verified_local: HashMap<String, (String, String, String, u64)> = HashMap::new();
    for (p_name, (dkey, comp_n, fmt_n)) in keys_to_head.iter() {
        let (ok, cl_opt, pinned) = state.head_cache_blob(dkey, Duration::from_secs(5)).await;
        let Some(cl_val) = cl_opt.filter(|&v| ok && v > 0) else {
            return fail(stream, 404, &format!("local blob not found in cache: {dkey}"), default_close, &[]).await;
        };
        if pinned != "pending_s3" && !state.pin_cache_blob(dkey, "pending_s3", Duration::from_secs(5)).await {
            return fail(stream, 507, &format!("could not pin local blob pending_s3: {dkey}"), default_close, &[]).await;
        }
        verified_local.insert(p_name.clone(), (dkey.clone(), comp_n.clone(), fmt_n.clone(), cl_val));
    }

    enum PrepareOutcome {
        Ready(PendingUploadEntry, Option<PendingUploadEntry>, Option<PendingUploadEntry>, String),
        ReturnOk(Value),
        Fail(u16, String),
    }

    let prepared = {
        let st = sess.inner.lock().unwrap();
        if st.evicted {
            PrepareOutcome::Fail(410, "Session Unknown".into())
        } else if let Some(prev) = st.committed.get(snap_id).cloned() {
            if is_exit {
                PrepareOutcome::ReturnOk(prev)
            } else {
                PrepareOutcome::Fail(409, "snapshot already committed".into())
            }
        } else {
            let mut parts_map = st.pending.get(snap_id).cloned().unwrap_or_default();
            let mut mismatch_err = None;
            for (p_name, (dkey, comp_n, fmt_n, cl_val)) in verified_local {
                if let Some(existing) = parts_map.get_mut(&p_name) {
                    if existing.data_key != dkey {
                        mismatch_err = Some((400, format!("localFlushedKeys mismatch for part {p_name}")));
                        break;
                    }
                    if existing.size_bytes > 0 && existing.size_bytes != cl_val {
                        mismatch_err = Some((400, format!("sizeBytes mismatch for local part {p_name} ({} != {cl_val})", existing.size_bytes)));
                        break;
                    }
                    existing.local_flushed = true;
                    if existing.format.is_empty() {
                        existing.format = fmt_n;
                    }
                    if existing.size_bytes == 0 {
                        existing.size_bytes = cl_val;
                    }
                } else {
                    parts_map.insert(
                        p_name.clone(),
                        PendingUploadEntry {
                            part: p_name,
                            compression: comp_n,
                            format: fmt_n,
                            data_key: dkey,
                            size_bytes: cl_val,
                            upload_id: None,
                            parts: Vec::new(),
                            verified_by_proxy: false,
                            local_flushed: true,
                            toc_size_bytes: 0,
                            manifest_written: false,
                            exit_created_at: String::new(),
                            commit_res: None,
                        },
                    );
                }
            }
            if let Some((code, msg)) = mismatch_err {
                PrepareOutcome::Fail(code, msg)
            } else if let Some(mut upper_e) = parts_map.get("upper").cloned() {
                if let Some(tsz) = commit_toc_size {
                    if upper_e.toc_size_bytes == 0 {
                        upper_e.toc_size_bytes = tsz;
                    }
                }
                let dmode = if !docker_mode_raw.is_empty() {
                    docker_mode_raw.to_string()
                } else if parts_map.contains_key("docker") {
                    "new".to_string()
                } else {
                    "none".to_string()
                };
                if dmode == "new" && !parts_map.contains_key("docker") {
                    PrepareOutcome::Fail(400, "docker=new requires a pending docker upload".into())
                } else if dmode == "inherit" && sess.restore_docker.is_none() {
                    PrepareOutcome::Fail(400, "docker=inherit requires a restored docker archive".into())
                } else {
                    let dk_e = if dmode == "new" { parts_map.get("docker").cloned() } else { None };
                    let disc_dk = if dmode != "new" { parts_map.get("docker").cloned() } else { None };
                    PrepareOutcome::Ready(upper_e, dk_e, disc_dk, dmode)
                }
            } else {
                PrepareOutcome::Fail(404, "no pending upload for id".into())
            }
        }
    };
    let (upper_entry, docker_entry, discarded_docker, docker_mode) = match prepared {
        PrepareOutcome::Ready(u, d, disc, m) => (u, d, disc, m),
        PrepareOutcome::ReturnOk(prev) => {
            let _ = send_json_with_headers(stream, 200, prev, &[], default_close).await;
            return default_close;
        }
        PrepareOutcome::Fail(code, msg) => {
            let evicted_aborts = {
                let mut st = sess.inner.lock().unwrap();
                if st.evicted {
                    drain_snap_aborts_locked(&mut st, snap_id)
                } else {
                    Vec::new()
                }
            };
            if !evicted_aborts.is_empty() {
                abort_upload_entries(state, &sess.s3, evicted_aborts, "evicted commit abort:").await;
            }
            return fail(stream, code, &msg, default_close, &[]).await;
        }
    };

    let uncompleted: Vec<&PendingUploadEntry> = std::iter::once(&upper_entry)
        .chain(docker_entry.as_ref())
        .collect();
    let mut completed_parts: HashSet<String> = HashSet::new();
    let mut staged_wb_keys: Vec<String> = Vec::new();
    let mut manifest_written = false;
    let mut saved_exit_at = String::new();
    let mut saved_commit_res = Value::Null;

    let res: Result<Value, (u16, String, bool)> = async {
        let needs_man_check = uncompleted.iter().any(|e| !e.local_flushed && e.upload_id.is_some());
        if needs_man_check && sess.s3.object_exists(&format!("snapshots/{snap_id}.json")).await.map_err(|e| (s3_err_status(&e), e.message, e.conflict))? {
            return Err((409, format!("S3 key already exists: snapshots/{snap_id}.json"), true));
        }
        if is_exit && sess.boot.is_empty() {
            return Err((400, "session missing boot id for exit record".into(), false));
        }
        for e in &uncompleted {
            if !e.local_flushed {
                if let Some(ref uid) = e.upload_id {
                    sess.s3
                        .complete_multipart(&e.data_key, uid, &e.parts)
                        .await
                        .map_err(|err| (s3_err_status(&err), err.message, err.conflict))?;
                    let mut st = sess.inner.lock().unwrap();
                    if let Some(pm) = st.pending.get_mut(snap_id) {
                        if let Some(cur) = pm.get_mut(&e.part) {
                            cur.upload_id = None;
                        }
                    }
                }
            }
            completed_parts.insert(e.part.clone());
            if !e.local_flushed && !e.verified_by_proxy {
                let headed = sess.s3.head_object(&e.data_key, true).await.map_err(|err| (s3_err_status(&err), err.message, err.conflict))?;
                let Some(h) = headed else {
                    return Err((400, format!("missing Content-Length from S3 object for {}", e.part), false));
                };
                if h == 0 || h != e.size_bytes {
                    return Err((
                        400,
                        format!("sizeBytes mismatch with S3 object for {} ({} != {h})", e.part, e.size_bytes),
                        false,
                    ));
                }
            }
        }
        if sess.inner.lock().unwrap().evicted {
            return Err((410, "Session Unknown".into(), true));
        }

        let now = utc_timestamp_now();
        let (manifest, base_id, docker_owner) = build_commit_manifest(
            state,
            sess,
            snap_id,
            kind,
            &upper_entry,
            docker_entry.as_ref(),
            &docker_mode,
            docker_digest,
            &now,
            upper_unpacked_bytes,
            docker_unpacked_bytes,
        );
        let wb_items: Vec<WritebackItem> = uncompleted
            .iter()
            .filter(|e| e.local_flushed)
            .map(|e| WritebackItem {
                key: e.data_key.clone(),
                bucket: sess.bucket.clone(),
                region: sess.region.clone(),
                content_type: content_type_for_part(layer_fmt(Some(&e.format), &e.data_key), &e.compression).into(),
                size_bytes: e.size_bytes,
                enqueued_at: now_unix_secs(),
                attempts: 0,
                staged: true,
                next_retry_at: 0.0,
                last_error: None,
            })
            .collect();
        staged_wb_keys = state.stage_s3_writebacks_async(wb_items).await;

        // Parallel refs/ PUTs.
        let mut ref_ids: Vec<String> = Vec::new();
        for r in [base_id, docker_owner] {
            if !r.is_empty() && r != snap_id && !ref_ids.contains(&r) {
                ref_ids.push(r);
            }
        }
        ref_ids.sort();
        if !ref_ids.is_empty() {
            let mut rset = JoinSet::new();
            for rid in ref_ids {
                let s3_c = sess.s3.clone();
                let rkey = format!("refs/{rid}/{snap_id}");
                rset.spawn(async move {
                    s3_c.put_object(&rkey, &[], "application/octet-stream", false).await
                });
            }
            while let Some(res) = rset.join_next().await {
                match res {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        rset.abort_all();
                        return Err((s3_err_status(&e), e.message, e.conflict));
                    }
                    Err(e) => {
                        rset.abort_all();
                        return Err((502, format!("refs put join: {e}"), false));
                    }
                }
            }
        }

        let man_bytes = serde_json::to_vec(&manifest).unwrap();
        sess.s3
            .put_object(&format!("snapshots/{snap_id}.json"), &man_bytes, "application/json", true)
            .await
            .map_err(|e| (s3_err_status(&e), e.message, e.conflict))?;
        manifest_written = true;

        let full_id = format!("nitro:s3:{snap_id}");
        let flushed_keys: Vec<String> = uncompleted
            .iter()
            .filter(|e| e.local_flushed)
            .map(|e| e.data_key.clone())
            .collect();
        let mut res_obj = serde_json::Map::new();
        res_obj.insert("snapshot".into(), json!(full_id));
        res_obj.insert("sizeBytes".into(), json!(upper_entry.size_bytes));
        res_obj.insert("kind".into(), json!(kind));
        res_obj.insert("dataKey".into(), json!(upper_entry.data_key));
        for (k, v) in rafs_meta_entries(layer_fmt(Some(&upper_entry.format), &upper_entry.data_key), upper_entry.toc_size_bytes) {
            res_obj.insert(k.into(), v);
        }
        if let Some(base_obj) = manifest.get("base").and_then(Value::as_object) {
            res_obj.insert(
                "base".into(),
                json!({ "id": base_obj.get("id"), "dataKey": base_obj.get("dataKey") }),
            );
        }
        if let Some(dk) = manifest.get("dockerKey") {
            res_obj.insert("dockerKey".into(), dk.clone());
        }
        if !flushed_keys.is_empty() {
            res_obj.insert("localFlushedKeys".into(), json!(flushed_keys));
        }
        let res_val = Value::Object(res_obj);
        saved_exit_at = now.clone();
        saved_commit_res = res_val.clone();

        if is_exit {
            let exit_bytes = serde_json::to_vec(&json!({ "snapshot": full_id, "createdAt": now })).unwrap();
            sess.s3
                .put_object(&format!("exits/{}/{}.json", sess.pod_name, sess.boot), &exit_bytes, "application/json", true)
                .await
                .map_err(|e| (s3_err_status(&e), e.message, e.conflict))?;
        }
        if !flushed_keys.is_empty() {
            state.start_s3_writebacks(&flushed_keys);
        }
        // Non-blocking cache warm notifications.
        for e in &uncompleted {
            if !e.local_flushed {
                let st_w = state.clone();
                let s3_w = sess.s3.clone();
                let dk_w = e.data_key.clone();
                tokio::spawn(async move {
                    let _ = st_w.warm_cache_blob(&s3_w, &dk_w, Duration::from_secs(1)).await;
                });
            }
        }
        Ok(res_val)
    }
    .await;

    match res {
        Ok(res_val) => {
            let mut to_abort = Vec::new();
            {
                let mut st = sess.inner.lock().unwrap();
                st.pending.remove(snap_id);
                for p_done in ["upper", "docker"] {
                    let k = (snap_id.to_string(), p_done.to_string());
                    if let Some(tx) = st.upload_aborts.remove(&k) {
                        let _ = tx.send(true);
                    }
                    if let Some(pe) = st.presigned.remove(&k) {
                        to_abort.push(AbortEntry {
                            data_key: pe.data_key,
                            upload_id: pe.upload_id,
                            local_or_wt: pe.mode == "local-write-through",
                        });
                    }
                    st.uploading.remove(&k);
                }
                TenantSession::record_committed_locked(&mut st, snap_id, res_val.clone(), MAX_COMMITTED_PER_SESSION);
            }
            if let Some(disc) = discarded_docker {
                to_abort.push(AbortEntry { data_key: disc.data_key, upload_id: disc.upload_id, local_or_wt: disc.local_flushed });
            }
            if !to_abort.is_empty() {
                abort_upload_entries(state, &sess.s3, to_abort, "post-commit cleanup:").await;
            }
            let st_ck = state.clone();
            let sid_ck = sess.session_id.clone();
            let _ = tokio::task::spawn_blocking(move || st_ck.sync_session_checkpoint(&sid_ck)).await;
            let _ = send_json_with_headers(stream, 200, res_val, &[], default_close).await;
            default_close
        }
        Err((status, msg, is_conflict)) => {
            if manifest_written {
                state.start_s3_writebacks(&staged_wb_keys);
            } else {
                state.rollback_s3_writebacks_async(&staged_wb_keys).await;
            }
            let is_val_err = status == 400;
            if !is_conflict && !is_val_err {
                log_line(LOG_P, &format!("commit error: {snap_id} ({status}) {msg}"));
            }
            if manifest_written && is_exit && !is_conflict && !is_val_err {
                let mut to_abort = Vec::new();
                {
                    let mut st = sess.inner.lock().unwrap();
                    let mut retry_entry = upper_entry;
                    retry_entry.upload_id = None;
                    retry_entry.parts.clear();
                    retry_entry.verified_by_proxy = true;
                    retry_entry.local_flushed = false;
                    retry_entry.manifest_written = true;
                    retry_entry.exit_created_at = saved_exit_at;
                    retry_entry.commit_res = Some(saved_commit_res);
                    let mut m = HashMap::new();
                    m.insert("upper".into(), retry_entry);
                    st.pending.insert(snap_id.to_string(), m);
                    for p_done in ["upper", "docker"] {
                        let k = (snap_id.to_string(), p_done.to_string());
                        if let Some(tx) = st.upload_aborts.remove(&k) {
                            let _ = tx.send(true);
                        }
                        if let Some(pe) = st.presigned.remove(&k) {
                            to_abort.push(AbortEntry {
                                data_key: pe.data_key,
                                upload_id: pe.upload_id,
                                local_or_wt: pe.mode == "local-write-through",
                            });
                        }
                        st.uploading.remove(&k);
                    }
                }
                if let Some(disc) = discarded_docker {
                    to_abort.push(AbortEntry { data_key: disc.data_key, upload_id: disc.upload_id, local_or_wt: disc.local_flushed });
                }
                if !to_abort.is_empty() {
                    abort_upload_entries(state, &sess.s3, to_abort, "post-commit cleanup:").await;
                }
            } else {
                let mut to_abort = Vec::new();
                let evicted_now = {
                    let mut st = sess.inner.lock().unwrap();
                    if manifest_written || is_conflict || is_val_err || st.evicted {
                        st.pending.remove(snap_id);
                        for p_done in ["upper", "docker"] {
                            let k = (snap_id.to_string(), p_done.to_string());
                            if let Some(tx) = st.upload_aborts.remove(&k) {
                                let _ = tx.send(true);
                            }
                            if let Some(pe) = st.presigned.remove(&k) {
                                to_abort.push(AbortEntry {
                                    data_key: pe.data_key,
                                    upload_id: pe.upload_id,
                                    local_or_wt: pe.mode == "local-write-through",
                                });
                            }
                            st.uploading.remove(&k);
                        }
                        st.evicted
                    } else {
                        false
                    }
                };
                if manifest_written || is_conflict || is_val_err || evicted_now {
                    for e in &uncompleted {
                        if let Some(ref uid) = e.upload_id {
                            if !completed_parts.contains(&e.part) {
                                to_abort.push(AbortEntry {
                                    data_key: e.data_key.clone(),
                                    upload_id: Some(uid.clone()),
                                    local_or_wt: false,
                                });
                            }
                        } else if !manifest_written && e.local_flushed {
                            to_abort.push(AbortEntry {
                                data_key: e.data_key.clone(),
                                upload_id: None,
                                local_or_wt: true,
                            });
                        }
                    }
                    if let Some(disc) = discarded_docker {
                        to_abort.push(AbortEntry {
                            data_key: disc.data_key,
                            upload_id: disc.upload_id,
                            local_or_wt: disc.local_flushed,
                        });
                    }
                }
                if !to_abort.is_empty() {
                    abort_upload_entries(state, &sess.s3, to_abort, "commit error cleanup:").await;
                }
            }
            fail(stream, status, &msg, default_close, &[]).await
        }
    }
}

fn drain_snap_aborts_locked(st: &mut SessionMutable, snap_id: &str) -> Vec<AbortEntry> {
    let mut out = Vec::new();
    if let Some(pm) = st.pending.remove(snap_id) {
        for e in pm.into_values() {
            let local_or_wt = e.local_flushed && !e.manifest_written;
            if e.upload_id.is_none() && !local_or_wt {
                continue;
            }
            out.push(AbortEntry {
                data_key: e.data_key,
                upload_id: e.upload_id,
                local_or_wt,
            });
        }
    }
    for p_done in ["upper", "docker"] {
        let k = (snap_id.to_string(), p_done.to_string());
        if let Some(tx) = st.upload_aborts.remove(&k) {
            let _ = tx.send(true);
        }
        if let Some(pe) = st.presigned.remove(&k) {
            let local_or_wt = pe.mode == "local-write-through";
            if pe.upload_id.is_some() || local_or_wt {
                out.push(AbortEntry {
                    data_key: pe.data_key,
                    upload_id: pe.upload_id,
                    local_or_wt,
                });
            }
        }
        st.uploading.remove(&k);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::bind_tcp_listener;
    use crate::snapshot_proxy::config::SnapshotProxyConfig;
    use crate::snapshot_proxy::creds::{AwsCreds, CredentialProvider};
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn test_proxy_restore_keep_alive_cl_and_chunked() {
        let (s3_listener, s3_addr) = bind_tcp_listener("127.0.0.1", 0).unwrap();
        let seen_ranges = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let sr2 = seen_ranges.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = s3_listener.accept().await else { break };
                let sr = sr2.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        let n = s.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        let req = String::from_utf8_lossy(&buf[..n]);
                        for line in req.lines() {
                            if line.to_ascii_lowercase().starts_with("range:") {
                                sr.lock().unwrap().push(line.to_string());
                            }
                        }
                        if req.contains("cl.tar.zst") {
                            // Keep-alive S3 response with Content-Length (connection stays open).
                            let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: keep-alive\r\n\r\nhello-fixed";
                            if s.write_all(resp).await.is_err() {
                                return;
                            }
                        } else if req.contains("ch.tar.zst") {
                            // Keep-alive S3 response with Transfer-Encoding: chunked.
                            let resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n5\r\nhello\r\n8\r\n-chunked\r\n0\r\n\r\n";
                            if s.write_all(resp).await.is_err() {
                                return;
                            }
                        } else {
                            let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                            return;
                        }
                    }
                });
            }
        });

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let cfg = SnapshotProxyConfig {
            listen: "127.0.0.1".into(),
            port: 0,
            admin_listen: "127.0.0.1".into(),
            admin_port: 0,
            hmac_key: b"k".to_vec(),
            region: "us-west-2".into(),
            bucket: "b".into(),
            s3_endpoint: Some(format!("http://{s3_addr}")),
            unsigned_payload: None,
            allow_any_peer_ip: true,
            require_pod_uid: false,
            state_file: None,
            part_size_bytes: 16 * 1024 * 1024,
            writeback_multipart_threshold_bytes: 16 * 1024 * 1024,
            writeback_part_size_bytes: 8 * 1024 * 1024,
            read_timeout_seconds: 10.0,
            range_threshold_bytes: 32 * 1024 * 1024,
            range_chunk_bytes: 16 * 1024 * 1024,
            cache_key: None,
            cache_url: None,
            node_name: "node-1".into(),
            async_s3_writeback: false,
            writeback_retry_base_seconds: 0.05,
            writeback_requeue_seconds: 30.0,
            reaper_interval_seconds: 30.0,
            drain_timeout_seconds: 10.0,
            ready_file: None,
            k8s_watch: crate::common::k8s_watch::default_k8s_watch(),
        };
        let creds = Arc::new(CredentialProvider::with_fetcher("us-west-2", |_| {
            Ok(AwsCreds { akid: "ak".into(), secret: "sk".into(), session_token: None, expires_at: None })
        }));
        let ds = Arc::new(DaemonState::new(cfg, creds));
        let tok_cl = format!("tok-cl-{}", "a".repeat(32));
        let tok_ch = format!("tok-ch-{}", "b".repeat(32));
        ds.upsert_session("p-cl:b1", &json!({
            "podName": "p-cl", "podIp": "127.0.0.2", "boot": "b1", "token": tok_cl,
            "restoreBase": { "id": "b-cl", "dataKey": "snapshots/cl.tar.zst", "compression": "zstd", "sizeBytes": 11 }
        })).unwrap();
        ds.upsert_session("p-ch:b1", &json!({
            "podName": "p-ch", "podIp": "127.0.0.3", "boot": "b1", "token": tok_ch,
            "restoreBase": { "id": "b-ch", "dataKey": "snapshots/ch.tar.zst", "compression": "zstd", "sizeBytes": 13 }
        })).unwrap();

        let (proxy_listener, proxy_addr) = bind_tcp_listener("127.0.0.1", 0).unwrap();
        let ds2 = ds.clone();
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = proxy_listener.accept().await else { break };
                let d = ds2.clone();
                tokio::spawn(async move { handle_data_conn(s, "127.0.0.1".into(), d).await });
            }
        });

        let fetch_restore = |tok: String| async move {
            let mut c = TcpStream::connect(proxy_addr).await.unwrap();
            let req = format!("GET /restore?part=base HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Sbx-Snapshot-Token: {tok}\r\nConnection: close\r\n\r\n");
            c.write_all(req.as_bytes()).await.unwrap();
            let mut raw = Vec::new();
            tokio::time::timeout(Duration::from_secs(3), c.read_to_end(&mut raw)).await.unwrap().unwrap();
            let txt = String::from_utf8_lossy(&raw).to_string();
            let (head, body) = txt.split_once("\r\n\r\n").unwrap();
            (head.to_string(), body.to_string())
        };

        let (h_cl, b_cl) = fetch_restore(tok_cl).await;
        assert!(h_cl.starts_with("HTTP/1.1 200 OK"), "cl head: {h_cl}");
        assert_eq!(b_cl, "hello-fixed");

        let (h_ch, b_ch) = fetch_restore(tok_ch).await;
        assert!(h_ch.starts_with("HTTP/1.1 200 OK"), "ch head: {h_ch}");
        assert_eq!(b_ch, "hello-chunked");
        assert!(seen_ranges.lock().unwrap().is_empty(), "unexpected range retry: {:?}", *seen_ranges.lock().unwrap());
    }

    #[tokio::test]
    async fn test_commit_rejects_local_size_mismatch_and_restore_retry_checks_content_range() {
        // Mock cache returns Content-Length: 99 while pending entry recorded size_bytes: 11.
        let (cache_listener, cache_addr) = bind_tcp_listener("127.0.0.1", 0).unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = cache_listener.accept().await else { break };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    if s.read(&mut buf).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\nX-Sbx-Pinned: pending_s3\r\nConnection: close\r\n\r\n").await;
                });
            }
        });
        // Mock S3 truncates initial GET (5 of 10 bytes) then answers retry with wrong Content-Range.
        let (s3_listener, s3_addr) = bind_tcp_listener("127.0.0.1", 0).unwrap();
        let get_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let gc2 = get_calls.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = s3_listener.accept().await else { break };
                let gc = gc2.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    if s.read(&mut buf).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let n = gc.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    if n == 0 {
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nhello").await;
                    } else {
                        let _ = s.write_all(b"HTTP/1.1 206 Partial Content\r\nContent-Length: 5\r\nContent-Range: bytes 0-4/10\r\nConnection: close\r\n\r\nWRONG").await;
                    }
                });
            }
        });

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let cfg = SnapshotProxyConfig {
            listen: "127.0.0.1".into(),
            port: 0,
            admin_listen: "127.0.0.1".into(),
            admin_port: 0,
            hmac_key: b"k".to_vec(),
            region: "us-west-2".into(),
            bucket: "b".into(),
            s3_endpoint: Some(format!("http://{s3_addr}")),
            unsigned_payload: None,
            allow_any_peer_ip: true,
            require_pod_uid: false,
            state_file: None,
            part_size_bytes: 16 * 1024 * 1024,
            writeback_multipart_threshold_bytes: 16 * 1024 * 1024,
            writeback_part_size_bytes: 8 * 1024 * 1024,
            read_timeout_seconds: 5.0,
            range_threshold_bytes: 32 * 1024 * 1024,
            range_chunk_bytes: 16 * 1024 * 1024,
            cache_key: Some(b"ck".to_vec()),
            cache_url: Some(format!("http://{cache_addr}")),
            node_name: "node-1".into(),
            async_s3_writeback: true,
            writeback_retry_base_seconds: 0.05,
            writeback_requeue_seconds: 30.0,
            reaper_interval_seconds: 30.0,
            drain_timeout_seconds: 10.0,
            ready_file: None,
            k8s_watch: crate::common::k8s_watch::default_k8s_watch(),
        };
        let creds = Arc::new(CredentialProvider::with_fetcher("us-west-2", |_| {
            Ok(AwsCreds { akid: "ak".into(), secret: "sk".into(), session_token: None, expires_at: None })
        }));
        let ds = Arc::new(DaemonState::new(cfg, creds));
        let tok = format!("tok-p2-{}", "c".repeat(32));
        ds.upsert_session("p2:b1", &json!({
            "podName": "p2", "podIp": "127.0.0.4", "boot": "b1", "token": tok,
            "restoreBase": { "id": "b-rng", "dataKey": "snapshots/rng.tar.zst", "compression": "zstd", "sizeBytes": 10 }
        })).unwrap();
        let sess = ds.authenticate_sandbox(&tok, "127.0.0.1", true).unwrap();
        sess.inner.lock().unwrap().pending.entry("p2-b1-s1".into()).or_default().insert(
            "upper".into(),
            PendingUploadEntry {
                part: "upper".into(),
                compression: "zstd".into(),
                format: "tar".into(),
                data_key: "snapshots/p2-b1-s1.tar.zst".into(),
                size_bytes: 11,
                upload_id: None,
                parts: Vec::new(),
                verified_by_proxy: false,
                local_flushed: true,
                toc_size_bytes: 0,
                manifest_written: false,
                exit_created_at: String::new(),
                commit_res: None,
            },
        );

        let (proxy_listener, proxy_addr) = bind_tcp_listener("127.0.0.1", 0).unwrap();
        let ds2 = ds.clone();
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = proxy_listener.accept().await else { break };
                let d = ds2.clone();
                tokio::spawn(async move { handle_data_conn(s, "127.0.0.1".into(), d).await });
            }
        });

        let mut c1 = TcpStream::connect(proxy_addr).await.unwrap();
        let body = r#"{"localFlushedKeys":["snapshots/p2-b1-s1.tar.zst"]}"#;
        let req = format!(
            "POST /commit?id=p2-b1-s1 HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Sbx-Snapshot-Token: {tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        c1.write_all(req.as_bytes()).await.unwrap();
        let mut r1 = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), c1.read_to_end(&mut r1)).await.unwrap().unwrap();
        let t1 = String::from_utf8_lossy(&r1);
        assert!(t1.starts_with("HTTP/1.1 400"), "expected 400 mismatch, got: {t1}");
        assert!(t1.contains("sizeBytes mismatch"), "got: {t1}");

        let mut c2 = TcpStream::connect(proxy_addr).await.unwrap();
        let req2 = format!("GET /restore?part=base HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Sbx-Snapshot-Token: {tok}\r\nConnection: close\r\n\r\n");
        c2.write_all(req2.as_bytes()).await.unwrap();
        let mut r2 = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), c2.read_to_end(&mut r2)).await.unwrap().unwrap();
        let t2 = String::from_utf8_lossy(&r2);
        let (_, b2) = t2.split_once("\r\n\r\n").unwrap();
        assert_eq!(b2, "hello", "mismatched Content-Range bytes leaked: {b2:?}");
    }
}
