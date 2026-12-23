//! Streaming snapshot upload (`sbx-nfs upload`) with zero-stall local write-through,
//! bounded replay buffer fallback, pooled S3 presigned single/multipart PUTs, and proxy fallback.

use crate::helpers::read_toc_size_from_meta;
use crate::pack::{
    connect_tcp_url, join_url_path, parse_http_url, url_encode, write_slices_all,
    HttpChunkedWriter, PackMeta, ParsedHttpUrl,
};
use bytes::Bytes;
use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

pub const LOCAL_WRITE_THROUGH_RETRY_EXIT: i32 = 75;
pub const DEFAULT_PART_SIZE: usize = 16 * 1024 * 1024;
pub const DEFAULT_UPLOAD_WORKERS: usize = 6;
const STREAM_CHUNK: usize = 262_144;

#[derive(Default)]
pub struct UploadArgs {
    pub url: String,
    pub token_file: String,
    pub snap_id: String,
    pub compression: String,
    pub part: String,
    pub format: String,
    pub toc_meta_file: String,
    pub part_size_bytes: usize,
    pub workers: usize,
    pub timeout_secs: f64,
    pub proxy_only: bool,
    pub sync_s3: bool,
    pub local_keys_file: String,
}

pub fn default_part_size() -> usize {
    std::env::var("SBX_UPLOAD_PART_SIZE_BYTES")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_PART_SIZE)
}

#[cfg(test)]
fn next_arg<'a>(it: &mut impl Iterator<Item = &'a String>, flag: &str) -> Result<String, (i32, String)> {
    it.next().cloned().ok_or_else(|| (2, format!("sbx: missing value for {flag}")))
}

#[cfg(test)]
pub fn parse_upload_args(args: &[String]) -> Result<UploadArgs, (i32, String)> {
    let mut out = UploadArgs {
        part: String::from("upper"),
        format: String::from("tar"),
        part_size_bytes: default_part_size(),
        workers: DEFAULT_UPLOAD_WORKERS,
        timeout_secs: 60.0,
        ..UploadArgs::default()
    };
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--url" => out.url = next_arg(&mut it, arg)?,
            "--token-file" => out.token_file = next_arg(&mut it, arg)?,
            "--id" => out.snap_id = next_arg(&mut it, arg)?,
            "--compression" => out.compression = next_arg(&mut it, arg)?,
            "--part" => out.part = next_arg(&mut it, arg)?,
            "--format" => out.format = next_arg(&mut it, arg)?,
            "--toc-meta-file" => out.toc_meta_file = next_arg(&mut it, arg)?,
            "--part-size-bytes" => {
                let v = next_arg(&mut it, arg)?;
                out.part_size_bytes = v.parse().ok().filter(|&n: &usize| n > 0)
                    .ok_or_else(|| (2, format!("sbx: invalid --part-size-bytes {v:?}")))?;
            }
            "--workers" => {
                let v = next_arg(&mut it, arg)?;
                out.workers = v.parse().ok().filter(|&n: &usize| n > 0)
                    .ok_or_else(|| (2, format!("sbx: invalid --workers {v:?}")))?;
            }
            "--timeout" => {
                let v = next_arg(&mut it, arg)?;
                out.timeout_secs = v.parse().ok().filter(|t: &f64| t.is_finite() && *t > 0.0)
                    .ok_or_else(|| (2, format!("sbx: invalid --timeout {v:?}")))?;
            }
            "--proxy-only" => out.proxy_only = true,
            "--sync-s3" => out.sync_s3 = true,
            "--local-keys-file" => out.local_keys_file = next_arg(&mut it, arg)?,
            other => return Err((2, format!("sbx: unknown option {other:?}"))),
        }
    }
    if out.url.is_empty() || out.token_file.is_empty() || out.snap_id.is_empty() || out.compression.is_empty() {
        return Err((2, "sbx: upload requires --url, --token-file, --id, and --compression".into()));
    }
    if !matches!(out.compression.as_str(), "zstd" | "gzip") {
        return Err((2, "sbx: --compression must be zstd or gzip".into()));
    }
    if !matches!(out.part.as_str(), "upper" | "docker") {
        return Err((2, "sbx: --part must be upper or docker".into()));
    }
    if !matches!(out.format.as_str(), "tar" | "rafs") {
        return Err((2, "sbx: --format must be tar or rafs".into()));
    }
    Ok(out)
}

fn emit_upload_timing(snap_id: &str, part: &str, mode: &str, comp: &str, bytes: u64, parts: usize, retries: usize, t0: Instant) {
    eprintln!(
        "sbx-timing: phase=upload_part id={snap_id} part={part} mode={mode} comp={comp} bytes={bytes} parts={parts} retries={retries} upload_ms={}",
        t0.elapsed().as_millis()
    );
}

fn assert_rafs_upload_key(fmt: &str, obj: &Value) -> Result<(), String> {
    if fmt == "rafs" {
        if let Some(key) = obj.get("key").and_then(Value::as_str) {
            if !key.ends_with(".rafs") {
                return Err(format!(
                    "snapshot-proxy does not support format=rafs (returned key={key:?}); update snapshot-proxy or use snapshot_format=tar"
                ));
            }
        }
    }
    Ok(())
}

fn content_type_for(obj: &Value, fmt: &str, comp: &str) -> String {
    if let Some(ct) = obj.get("contentType").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        return ct.to_string();
    }
    if fmt == "rafs" {
        "application/octet-stream".into()
    } else if comp == "zstd" {
        "application/zstd".into()
    } else {
        "application/gzip".into()
    }
}

async fn sidecar_json(
    client: &reqwest::Client,
    base_url: &str,
    path_and_query: &str,
    token: &str,
    body_obj: Option<&Value>,
    timeout: Duration,
) -> Result<(u16, Value), String> {
    let full = format!("{}{path_and_query}", base_url.trim_end_matches('/'));
    let body_bytes = body_obj.map(|v| serde_json::to_vec(v).unwrap()).unwrap_or_default();
    let mut last_err = String::new();
    for attempt in 0..3 {
        let mut req = client
            .post(&full)
            .timeout(timeout)
            .header("X-Sbx-Snapshot-Token", token)
            .header("Content-Length", body_bytes.len().to_string());
        if body_obj.is_some() {
            req = req
                .header("Content-Type", "application/json")
                .body(body_bytes.clone());
        }
        match req.send().await {
            Ok(resp) => {
                let status = resp.status().as_u16();
                let raw = resp.bytes().await.unwrap_or_default();
                let val: Value = if raw.iter().all(|b| b.is_ascii_whitespace()) {
                    json!({})
                } else {
                    match serde_json::from_slice(&raw) {
                        Ok(Value::Object(m)) => Value::Object(m),
                        _ => json!({ "raw": String::from_utf8_lossy(&raw[..raw.len().min(250)]) }),
                    }
                };
                if matches!(status, 500 | 502 | 503 | 504) && attempt < 2 {
                    tokio::time::sleep(Duration::from_millis(150 * (1u64 << attempt))).await;
                    continue;
                }
                return Ok((status, val));
            }
            Err(e) => {
                last_err = e.to_string();
                if attempt < 2 {
                    tokio::time::sleep(Duration::from_millis(150 * (1u64 << attempt))).await;
                    continue;
                }
            }
        }
    }
    Err(last_err)
}

async fn abort_part_best_effort(client: &reqwest::Client, base_url: &str, token: &str, snap_id: &str, part: &str) {
    let q = format!("/abort?id={}&part={part}", url_encode(snap_id));
    let _ = sidecar_json(client, base_url, &q, token, None, Duration::from_secs(10)).await;
}

async fn finish_upload_part(
    client: &reqwest::Client,
    args: &UploadArgs,
    token: &str,
    q_id: &str,
    mut body_obj: serde_json::Map<String, Value>,
    toc_meta_slot: Option<&Arc<Mutex<Option<PackMeta>>>>,
) -> Result<(), String> {
    let slot_tsz = toc_meta_slot.and_then(|s| {
        let guard = s.lock().unwrap();
        guard.as_ref().and_then(|m| {
            if m.toc_fetch_hint_bytes > 0 {
                Some(m.toc_fetch_hint_bytes)
            } else if m.toc_size_bytes > 0 {
                Some(m.toc_size_bytes)
            } else {
                None
            }
        })
    });
    if let Some(tsz) = slot_tsz.or_else(|| {
        (!args.toc_meta_file.is_empty())
            .then(|| read_toc_size_from_meta(&args.toc_meta_file))
            .flatten()
    }) {
        body_obj.insert("tocSizeBytes".into(), json!(tsz));
    }
    let val = Value::Object(body_obj);
    let q = format!("/presign/upload/finish?id={q_id}&part={}", args.part);
    let (st, fin) = sidecar_json(client, &args.url, &q, token, Some(&val), Duration::from_secs(15)).await?;
    if st != 200 {
        abort_part_best_effort(client, &args.url, token, &args.snap_id, &args.part).await;
        return Err(format!("POST /presign/upload/finish returned HTTP {st}: {fin}"));
    }
    Ok(())
}

async fn put_bytes_with_retry(
    client: &reqwest::Client,
    url: &str,
    data: Bytes,
    content_type: &str,
    timeout: Duration,
    expect_etag: bool,
    max_retries: usize,
    extra_headers: &[(String, String)],
    fast_fail_connect: bool,
) -> Result<(String, usize), String> {
    let mut last_err = String::new();
    let mut retries_done = 0usize;
    for attempt in 0..=max_retries {
        retries_done = attempt;
        let mut req = client
            .put(url)
            .timeout(timeout)
            .header("Content-Type", content_type)
            .header("Content-Length", data.len().to_string());
        for (k, v) in extra_headers {
            req = req.header(k.as_str(), v.as_str());
        }
        req = req.body(data.clone());
        match req.send().await {
            Ok(resp) => {
                let status = resp.status().as_u16();
                let etag = resp
                    .headers()
                    .get("etag")
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default();
                let body = resp.bytes().await.unwrap_or_default();
                if status != 200 && status != 201 {
                    if matches!(status, 500 | 502 | 503 | 504) && attempt < max_retries {
                        tokio::time::sleep(Duration::from_millis(200 * (1u64 << attempt))).await;
                        continue;
                    }
                    return Err(format!(
                        "PUT {} HTTP {status}: {}",
                        url.split('?').next().unwrap_or(url),
                        String::from_utf8_lossy(&body[..body.len().min(250)])
                    ));
                }
                if expect_etag && etag.is_empty() {
                    return Err("S3 UploadPart missing ETag".into());
                }
                return Ok((etag, attempt));
            }
            Err(e) => {
                last_err = e.to_string();
                let limit = if fast_fail_connect && e.is_connect() {
                    max_retries.min(1)
                } else {
                    max_retries
                };
                if attempt < limit {
                    tokio::time::sleep(Duration::from_millis(200 * (1u64 << attempt))).await;
                    continue;
                }
                break;
            }
        }
    }
    Err(format!("direct PUT failed after {retries_done} retries: {last_err}"))
}

fn open_chunked_put(url_parsed: &ParsedHttpUrl, headers: &[(&str, &str)], connect_to: Duration, rw_to: Duration) -> Result<HttpChunkedWriter, (bool, String)> {
    let mut stream = connect_tcp_url(url_parsed, connect_to, rw_to)
        .map_err(|e| (true, format!("local cache connect failed: {e}")))?;
    let mut hdr = format!(
        "PUT {} HTTP/1.1\r\nHost: {}\r\n",
        url_parsed.path_and_query, url_parsed.host_header
    );
    for (k, v) in headers {
        hdr.push_str(&format!("{k}: {v}\r\n"));
    }
    hdr.push_str("Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
    write_slices_all(&mut stream, &[hdr.as_bytes()])
        .map_err(|e| (true, format!("write PUT headers failed: {e}")))?;
    Ok(HttpChunkedWriter { stream, buf: Vec::with_capacity(STREAM_CHUNK) })
}

fn proxy_upload_blocking(
    reader: &Arc<Mutex<Box<dyn Read + Send>>>,
    base_url: &str,
    token: &str,
    snap_id: &str,
    compression: &str,
    part: &str,
    fmt: &str,
    initial: Vec<Bytes>,
    read_remaining_stdin: bool,
    timeout: Duration,
) -> Result<u64, String> {
    let base_parsed = parse_http_url(base_url)?;
    let fmt_q = if fmt == "rafs" { "&format=rafs" } else { "" };
    let rel = format!(
        "/upload?id={}&compression={compression}&part={part}{fmt_q}",
        url_encode(snap_id)
    );
    let target = join_url_path(&base_parsed.path_and_query, &rel);
    let put_url = ParsedHttpUrl {
        host: base_parsed.host,
        host_header: base_parsed.host_header,
        port: base_parsed.port,
        path_and_query: target,
    };
    let mut writer = open_chunked_put(
        &put_url,
        &[("X-Sbx-Snapshot-Token", token)],
        timeout,
        timeout,
    )
    .map_err(|(_, e)| format!("PUT /upload connect failed: {e}"))?;

    let mut total = 0u64;
    for chunk in initial {
        if !chunk.is_empty() {
            writer.write_all(&chunk).map_err(|e| format!("PUT /upload write failed: {e}"))?;
            total += chunk.len() as u64;
        }
    }
    if read_remaining_stdin {
        let mut tmp = vec![0u8; STREAM_CHUNK];
        loop {
            let n = read_src_chunk(reader, &mut tmp).map_err(|e| format!("stdin read failed: {e}"))?;
            if n == 0 {
                break;
            }
            writer.write_all(&tmp[..n]).map_err(|e| format!("PUT /upload write failed: {e}"))?;
            total += n as u64;
        }
    }
    let (st, body) = writer.finish().map_err(|e| format!("PUT /upload finish failed: {e}"))?;
    if !(200..300).contains(&st) {
        let snippet: String = body.chars().take(250).collect();
        return Err(format!("PUT /upload returned HTTP {st}: {snippet}"));
    }
    Ok(total)
}

enum LocalWtResult {
    Ok(u64),
    Empty,
    /// Unrecoverable source reader I/O failure (must not fall back to partial upload).
    ReadError(String),
    /// Failed while the entire stream read so far fits in `replay_buf` (transparent S3 fallback).
    Fallback { replay: Vec<u8>, eof: bool, reason: String },
    /// Failed after exceeding `part_size_bytes` replay budget (caller must exit 75).
    RetrySyncS3(String),
}

fn try_local_write_through_blocking(
    reader: &Arc<Mutex<Box<dyn Read + Send>>>,
    cache_put_url: &str,
    content_type: &str,
    part_size_bytes: usize,
    timeout: Duration,
) -> LocalWtResult {
    let mut tmp = vec![0u8; STREAM_CHUNK];
    let first_cap = STREAM_CHUNK.min(part_size_bytes.max(1));
    // Read first non-empty chunk bounded by `part_size_bytes` so we never open a PUT for an empty
    // stream or overflow the replay budget on the initial read.
    let first_n = match read_src_chunk(reader, &mut tmp[..first_cap]) {
        Ok(0) => return LocalWtResult::Empty,
        Ok(n) => n,
        Err(e) => return LocalWtResult::ReadError(format!("stdin read: {e}")),
    };

    let mut replay = Vec::with_capacity(part_size_bytes.min(STREAM_CHUNK * 4));
    let mut replay_active = true;
    if first_n <= part_size_bytes {
        replay.extend_from_slice(&tmp[..first_n]);
    } else {
        replay_active = false;
    }

    let put_parsed = match parse_http_url(cache_put_url) {
        Ok(u) => u,
        Err(e) => {
            return if replay_active {
                LocalWtResult::Fallback { replay, eof: false, reason: e }
            } else {
                LocalWtResult::RetrySyncS3(e)
            };
        }
    };
    let mut writer = match open_chunked_put(
        &put_parsed,
        &[("Content-Type", content_type)],
        Duration::from_secs(1),
        timeout,
    ) {
        Ok(w) => w,
        Err((_, e)) => {
            return if replay_active {
                LocalWtResult::Fallback { replay, eof: false, reason: e }
            } else {
                LocalWtResult::RetrySyncS3(e)
            };
        }
    };

    let mut total = first_n as u64;
    if let Err(e) = writer.write_all(&tmp[..first_n]) {
        return if replay_active {
            LocalWtResult::Fallback { replay, eof: false, reason: format!("local write failed: {e}") }
        } else {
            LocalWtResult::RetrySyncS3(format!("local write failed after streaming: {e}"))
        };
    }

    let eof;
    loop {
        let n = match read_src_chunk(reader, &mut tmp) {
            Ok(0) => {
                eof = true;
                break;
            }
            Ok(n) => n,
            Err(e) => {
                return LocalWtResult::ReadError(format!("stdin read: {e}"));
            }
        };
        total += n as u64;
        if replay_active {
            if replay.len() + n <= part_size_bytes {
                replay.extend_from_slice(&tmp[..n]);
            } else {
                replay.clear();
                replay.shrink_to_fit();
                replay_active = false;
            }
        }
        if let Err(e) = writer.write_all(&tmp[..n]) {
            return if replay_active {
                LocalWtResult::Fallback { replay, eof: false, reason: format!("local write failed: {e}") }
            } else {
                LocalWtResult::RetrySyncS3(format!("local write failed after streaming: {e}"))
            };
        }
    }

    match writer.finish() {
        Ok((200 | 201, _)) => LocalWtResult::Ok(total),
        Ok((st, body)) => {
            let snippet: String = body.chars().take(250).collect();
            let msg = format!("local PUT returned HTTP {st}: {snippet}");
            if replay_active {
                LocalWtResult::Fallback { replay, eof, reason: msg }
            } else {
                LocalWtResult::RetrySyncS3(msg)
            }
        }
        Err(e) => {
            let msg = format!("local PUT finish failed: {e}");
            if replay_active {
                LocalWtResult::Fallback { replay, eof, reason: msg }
            } else {
                LocalWtResult::RetrySyncS3(msg)
            }
        }
    }
}

#[cfg(test)]
pub(crate) fn run_upload_with_reader(args: &[String], reader: Box<dyn Read + Send>) -> Result<(), (i32, String)> {
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
    let parsed = parse_upload_args(args)?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| (1, format!("tokio runtime: {e}")))?;
    let res = rt
        .block_on(run_upload_stream(parsed, Arc::new(Mutex::new(reader)), None))
        .map(|_| ());
    rt.shutdown_timeout(Duration::from_millis(50));
    res
}

fn read_src_chunk(reader: &Arc<Mutex<Box<dyn Read + Send>>>, buf: &mut [u8]) -> io::Result<usize> {
    let mut r = reader.lock().unwrap();
    loop {
        match r.read(buf) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            other => return other,
        }
    }
}

fn read_up_to_from_src(reader: &Arc<Mutex<Box<dyn Read + Send>>>, limit: usize) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut tmp = vec![0u8; STREAM_CHUNK.min(limit.max(1))];
    while out.len() < limit {
        let want = (limit - out.len()).min(tmp.len());
        let n = read_src_chunk(reader, &mut tmp[..want])?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&tmp[..n]);
    }
    Ok(out)
}

pub(crate) async fn run_upload_stream(
    args: UploadArgs,
    reader: Arc<Mutex<Box<dyn Read + Send>>>,
    toc_meta_slot: Option<Arc<Mutex<Option<PackMeta>>>>,
) -> Result<Option<String>, (i32, String)> {
    let t0 = Instant::now();
    let token = fs::read_to_string(&args.token_file)
        .map_err(|e| (1, format!("read --token-file {:?}: {e}", args.token_file)))?
        .trim()
        .to_string();
    if token.is_empty() {
        return Err((1, "empty snapshot token file".into()));
    }
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(5))
        .pool_max_idle_per_host(args.workers.max(4))
        .build()
        .map_err(|e| (1, format!("build HTTP client: {e}")))?;
    let s3_client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(2))
        .pool_max_idle_per_host(args.workers.max(4))
        .build()
        .map_err(|e| (1, format!("build S3 HTTP client: {e}")))?;
    let timeout = Duration::from_secs_f64(args.timeout_secs);
    let q_id = url_encode(&args.snap_id);
    let fmt_q = if args.format == "rafs" { "&format=rafs" } else { "" };

    let mut replay_prefix: Vec<u8> = Vec::new();
    let mut stdin_eof = false;

    // 1. Zero-stall local write-through attempt (with bounded part_size_bytes replay buffer).
    if !args.proxy_only && !args.sync_s3 {
        let loc_path = format!(
            "/presign/upload/local?id={q_id}&compression={}&part={}{fmt_q}",
            args.compression, args.part
        );
        let (loc_st, loc) = sidecar_json(&client, &args.url, &loc_path, &token, None, Duration::from_secs(15))
            .await
            .map_err(|e| (1, e))?;
        if matches!(loc_st, 403 | 409 | 410) {
            return Err((1, format!("POST /presign/upload/local returned HTTP {loc_st}: {loc}")));
        }
        if loc_st == 200 {
            if let (Some(cache_put_url), Some(data_key)) = (
                loc.get("cachePutUrl").and_then(Value::as_str).map(str::to_string),
                loc.get("key").and_then(Value::as_str).map(str::to_string),
            ) {
                assert_rafs_upload_key(&args.format, &loc).map_err(|e| (1, e))?;
                let ct = content_type_for(&loc, &args.format, &args.compression);
                let ps_b = args.part_size_bytes;
                let rd_c = reader.clone();
                let wt_res = tokio::task::spawn_blocking(move || {
                    try_local_write_through_blocking(&rd_c, &cache_put_url, &ct, ps_b, timeout)
                })
                .await
                .map_err(|e| (1, format!("local write-through join: {e}")))?;
                match wt_res {
                    LocalWtResult::Ok(local_bytes) => {
                        let mut fin = serde_json::Map::new();
                        fin.insert("sizeBytes".into(), json!(local_bytes));
                        fin.insert("localFlushed".into(), json!(true));
                        fin.insert("key".into(), json!(data_key));
                        finish_upload_part(&client, &args, &token, &q_id, fin, toc_meta_slot.as_ref()).await.map_err(|e| (1, e))?;
                        if !args.local_keys_file.is_empty() && !data_key.is_empty() {
                            if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&args.local_keys_file) {
                                let _ = writeln!(f, "{data_key}");
                            }
                        }
                        emit_upload_timing(&args.snap_id, &args.part, "local_write_through", &args.compression, local_bytes, 1, 0, t0);
                        return Ok((!data_key.is_empty()).then_some(data_key));
                    }
                    LocalWtResult::Empty => {
                        abort_part_best_effort(&client, &args.url, &token, &args.snap_id, &args.part).await;
                        return Err((1, "empty snapshot upload".into()));
                    }
                    LocalWtResult::ReadError(reason) => {
                        abort_part_best_effort(&client, &args.url, &token, &args.snap_id, &args.part).await;
                        return Err((1, reason));
                    }
                    LocalWtResult::Fallback { replay, eof, reason } => {
                        eprintln!("sbx: local blob-cache write-through failed ({reason}), falling back to S3");
                        abort_part_best_effort(&client, &args.url, &token, &args.snap_id, &args.part).await;
                        replay_prefix = replay;
                        stdin_eof = eof;
                    }
                    LocalWtResult::RetrySyncS3(reason) => {
                        eprintln!("sbx: local blob-cache write-through failed after streaming ({reason}); requesting sync-s3 retry");
                        abort_part_best_effort(&client, &args.url, &token, &args.snap_id, &args.part).await;
                        return Err((
                            LOCAL_WRITE_THROUGH_RETRY_EXIT,
                            format!("local write-through requires --sync-s3 retry: {reason}"),
                        ));
                    }
                }
            }
        }
    }

    // 2. Ensure we have up to `part_size_bytes + 1` buffered to decide single vs multipart.
    let mut first_chunk = replay_prefix;
    if !stdin_eof && first_chunk.len() < args.part_size_bytes + 1 {
        let need = args.part_size_bytes + 1 - first_chunk.len();
        let rd_c = reader.clone();
        let more = tokio::task::spawn_blocking(move || read_up_to_from_src(&rd_c, need))
            .await
            .map_err(|e| (1, format!("stdin join: {e}")))?
            .map_err(|e| (1, format!("stdin read: {e}")))?;
        if more.len() < need {
            stdin_eof = true;
        }
        first_chunk.extend_from_slice(&more);
    }
    if first_chunk.is_empty() {
        return Err((1, "empty snapshot upload".into()));
    }

    let do_proxy = |initial: Vec<Bytes>, read_rest: bool, parts_cnt: usize| {
        let url = args.url.clone();
        let tok = token.clone();
        let sid = args.snap_id.clone();
        let comp = args.compression.clone();
        let part = args.part.clone();
        let fmt = args.format.clone();
        let sid_log = sid.clone();
        let part_log = part.clone();
        let comp_log = comp.clone();
        let rd_c = reader.clone();
        async move {
            let total = tokio::task::spawn_blocking(move || {
                proxy_upload_blocking(&rd_c, &url, &tok, &sid, &comp, &part, &fmt, initial, read_rest, timeout)
            })
            .await
            .map_err(|e| (1, format!("proxy upload join: {e}")))?
            .map_err(|e| (1, e))?;
            emit_upload_timing(&sid_log, &part_log, "proxy", &comp_log, total, parts_cnt, 0, t0);
            Ok(None)
        }
    };

    // 3. Single-shot upload when total fits in `part_size_bytes`.
    if first_chunk.len() <= args.part_size_bytes {
        let first_bytes = Bytes::from(first_chunk);
        if args.proxy_only {
            return do_proxy(vec![first_bytes], false, 1).await;
        }
        let init_q = format!(
            "/presign/upload/init?id={q_id}&compression={}&part={}&mode=single{fmt_q}",
            args.compression, args.part
        );
        let (st, init) = sidecar_json(&client, &args.url, &init_q, &token, None, Duration::from_secs(15))
            .await
            .map_err(|e| (1, e))?;
        if st == 404 && init.get("error").and_then(Value::as_str) == Some("not found") {
            return do_proxy(vec![first_bytes], false, 1).await;
        }
        let Some(put_url) = init.get("url").and_then(Value::as_str).filter(|_| st == 200) else {
            return Err((1, format!("POST /presign/upload/init returned HTTP {st}: {init}")));
        };
        if let Err(e) = assert_rafs_upload_key(&args.format, &init) {
            abort_part_best_effort(&client, &args.url, &token, &args.snap_id, &args.part).await;
            return Err((1, e));
        }
        let ct = content_type_for(&init, &args.format, &args.compression);
        let mut extra_hdrs = Vec::new();
        if let Some(hm) = init.get("headers").and_then(Value::as_object) {
            for (k, v) in hm {
                if let Some(vs) = v.as_str() {
                    extra_hdrs.push((k.clone(), vs.to_string()));
                }
            }
        }
        let sz = first_bytes.len() as u64;
        match put_bytes_with_retry(&s3_client, put_url, first_bytes.clone(), &ct, timeout, false, 3, &extra_hdrs, true).await {
            Ok((_, retries)) => {
                let mut fin = serde_json::Map::new();
                fin.insert("sizeBytes".into(), json!(sz));
                finish_upload_part(&client, &args, &token, &q_id, fin, toc_meta_slot.as_ref()).await.map_err(|e| (1, e))?;
                emit_upload_timing(&args.snap_id, &args.part, "presigned_single", &args.compression, sz, 1, retries, t0);
                return Ok(None);
            }
            Err(_) => {
                abort_part_best_effort(&client, &args.url, &token, &args.snap_id, &args.part).await;
                return do_proxy(vec![first_bytes], false, 1).await;
            }
        }
    }

    // 4. Multipart upload with concurrent S3 part PUTs + reachable-guarded proxy fallback.
    let mut part_size = args.part_size_bytes;
    let mut carry = first_chunk.split_off(part_size);
    let mut part1 = first_chunk;
    if args.proxy_only {
        return do_proxy(vec![Bytes::from(part1), Bytes::from(carry)], !stdin_eof, 0).await;
    }

    let init_q = format!(
        "/presign/upload/init?id={q_id}&compression={}&part={}&mode=multipart&parts=16{fmt_q}",
        args.compression, args.part
    );
    let (st, init) = sidecar_json(&client, &args.url, &init_q, &token, None, Duration::from_secs(15))
        .await
        .map_err(|e| (1, e))?;
    if st == 404 && init.get("error").and_then(Value::as_str) == Some("not found") {
        return do_proxy(vec![Bytes::from(part1), Bytes::from(carry)], !stdin_eof, 0).await;
    }
    let Some(raw_part_urls) = init.get("partUrls").and_then(Value::as_object).filter(|_| st == 200) else {
        return Err((1, format!("POST /presign/upload/init (multipart) returned HTTP {st}: {init}")));
    };
    if let Err(e) = assert_rafs_upload_key(&args.format, &init) {
        abort_part_best_effort(&client, &args.url, &token, &args.snap_id, &args.part).await;
        return Err((1, e));
    }

    if let Some(eff) = init.get("partSizeBytes").and_then(Value::as_u64).map(|n| n as usize).filter(|&n| n > 0) {
        if eff != part_size {
            let mut rebuf = part1;
            rebuf.extend_from_slice(&carry);
            part_size = eff;
            if !stdin_eof && rebuf.len() < part_size + 1 {
                let need = part_size + 1 - rebuf.len();
                let rd_c = reader.clone();
                let more = match tokio::task::spawn_blocking(move || read_up_to_from_src(&rd_c, need)).await {
                    Ok(Ok(m)) => m,
                    Ok(Err(e)) => {
                        abort_part_best_effort(&client, &args.url, &token, &args.snap_id, &args.part).await;
                        return Err((1, format!("stdin read: {e}")));
                    }
                    Err(e) => {
                        abort_part_best_effort(&client, &args.url, &token, &args.snap_id, &args.part).await;
                        return Err((1, format!("stdin join: {e}")));
                    }
                };
                if more.len() < need {
                    stdin_eof = true;
                }
                rebuf.extend_from_slice(&more);
            }
            if rebuf.len() <= part_size {
                part1 = rebuf;
                carry = Vec::new();
            } else {
                carry = rebuf.split_off(part_size);
                part1 = rebuf;
            }
        }
    }

    let ct = content_type_for(&init, &args.format, &args.compression);
    let mut part_urls: std::collections::HashMap<u32, String> = raw_part_urls
        .iter()
        .filter_map(|(k, v)| Some((k.parse::<u32>().ok()?, v.as_str()?.to_string())))
        .collect();

    struct FallbackState {
        s3_reachable: bool,
        fell_back: bool,
        parts: Vec<Bytes>,
    }

    let sem = Arc::new(Semaphore::new(args.workers.max(1)));
    let fb_state = Arc::new(Mutex::new(FallbackState {
        s3_reachable: false,
        fell_back: false,
        parts: Vec::new(),
    }));
    let mut join_set: JoinSet<(u32, Result<(String, usize), String>)> = JoinSet::new();
    let mut total_bytes = (part1.len() + carry.len()) as u64;
    let mut total_retries = 0usize;
    let mut uploaded_parts: Vec<(u32, String)> = Vec::new();
    let mut next_pnum: u32 = 2;

    let mp_outcome: Result<Option<Vec<Bytes>>, String> = async {
        macro_rules! get_url {
            ($pnum:expr) => {{
                if !part_urls.contains_key(&$pnum) {
                    let mq = format!("/presign/upload/parts?id={q_id}&part={}&start={}&count=16", args.part, $pnum);
                    let (mst, more) = sidecar_json(&client, &args.url, &mq, &token, None, Duration::from_secs(15)).await?;
                    let Some(map) = more.get("partUrls").and_then(Value::as_object).filter(|_| mst == 200) else {
                        return Err(format!("POST /presign/upload/parts returned HTTP {mst}: {more}"));
                    };
                    for (k, v) in map {
                        if let (Ok(n), Some(u)) = (k.parse::<u32>(), v.as_str()) {
                            part_urls.insert(n, u.to_string());
                        }
                    }
                }
                part_urls
                    .get(&$pnum)
                    .cloned()
                    .ok_or_else(|| format!("missing presigned URL for part {}", $pnum))?
            }};
        }

        let submit = |js: &mut JoinSet<(u32, Result<(String, usize), String>)>,
                      pnum: u32,
                      purl: String,
                      pdata: Vec<u8>,
                      permit: tokio::sync::OwnedSemaphorePermit| {
            let pdata = Bytes::from(pdata);
            {
                let mut st = fb_state.lock().unwrap();
                if !st.s3_reachable && !st.fell_back {
                    st.parts.push(pdata.clone());
                }
            }
            let c = s3_client.clone();
            let ct_c = ct.clone();
            let fb_c = fb_state.clone();
            js.spawn(async move {
                let _p = permit;
                let fast_fail_connect = !fb_c.lock().unwrap().s3_reachable;
                let res = put_bytes_with_retry(&c, &purl, pdata, &ct_c, timeout, true, 3, &[], fast_fail_connect).await;
                if res.is_ok() {
                    let mut st = fb_c.lock().unwrap();
                    if !st.fell_back {
                        st.s3_reachable = true;
                        st.parts.clear();
                    }
                }
                (pnum, res)
            });
        };

        let p1_url = get_url!(1u32);
        let p1_perm = sem.clone().acquire_owned().await.map_err(|_| "upload semaphore closed".to_string())?;
        submit(&mut join_set, 1, p1_url, part1, p1_perm);
        next_pnum = 2u32;

        let mut failed_err: Option<String> = None;

        macro_rules! handle_done {
            ($res:expr) => {
                match $res {
                    Ok((pnum, Ok((etag, r)))) => {
                        total_retries += r;
                        uploaded_parts.push((pnum, etag));
                    }
                    Ok((_, Err(e))) => {
                        failed_err = Some(e);
                        break;
                    }
                    Err(e) => return Err(format!("part join: {e}")),
                }
            };
        }

        loop {
            while let Some(res) = join_set.try_join_next() {
                handle_done!(res);
            }
            if failed_err.is_some() {
                break;
            }
            // Keep at most 2 buffered parts before S3 reachability is proven (bounds fallback RAM).
            let gate_wait = {
                let st = fb_state.lock().unwrap();
                !st.s3_reachable && st.parts.len() >= 2 && !join_set.is_empty()
            };
            if gate_wait {
                if let Some(res) = join_set.join_next().await {
                    handle_done!(res);
                }
                if failed_err.is_some() {
                    break;
                }
                continue;
            }
            if carry.len() >= part_size {
                let pdata: Vec<u8> = carry.drain(..part_size).collect();
                let purl = get_url!(next_pnum);
                let perm = sem.clone().acquire_owned().await.map_err(|_| "upload semaphore closed".to_string())?;
                submit(&mut join_set, next_pnum, purl, pdata, perm);
                next_pnum += 1;
                continue;
            }
            if stdin_eof {
                break;
            }
            let rd_c = reader.clone();
            let more = tokio::task::spawn_blocking(move || {
                let mut buf = vec![0u8; STREAM_CHUNK];
                let n = read_src_chunk(&rd_c, &mut buf)?;
                buf.truncate(n);
                Ok::<_, io::Error>(buf)
            })
            .await
            .map_err(|e| format!("stdin join: {e}"))?
            .map_err(|e| format!("stdin read: {e}"))?;
            if more.is_empty() {
                stdin_eof = true;
                break;
            }
            total_bytes += more.len() as u64;
            carry.extend_from_slice(&more);
        }

        if failed_err.is_none() {
            while carry.len() >= part_size {
                let gate_wait = {
                    let st = fb_state.lock().unwrap();
                    !st.s3_reachable && st.parts.len() >= 2 && !join_set.is_empty()
                };
                if gate_wait {
                    if let Some(res) = join_set.join_next().await {
                        handle_done!(res);
                    }
                    if failed_err.is_some() {
                        break;
                    }
                    continue;
                }
                let pdata: Vec<u8> = carry.drain(..part_size).collect();
                let purl = get_url!(next_pnum);
                let perm = sem.clone().acquire_owned().await.map_err(|_| "upload semaphore closed".to_string())?;
                submit(&mut join_set, next_pnum, purl, pdata, perm);
                next_pnum += 1;
            }
        }
        if failed_err.is_none() && !carry.is_empty() {
            let pdata = std::mem::take(&mut carry);
            let purl = get_url!(next_pnum);
            let perm = sem.clone().acquire_owned().await.map_err(|_| "upload semaphore closed".to_string())?;
            submit(&mut join_set, next_pnum, purl, pdata, perm);
        }
        if failed_err.is_none() {
            while let Some(res) = join_set.join_next().await {
                handle_done!(res);
            }
        }

        if let Some(err) = failed_err {
            // Atomically check reachability and claim fallback buffers BEFORE calling abort_all(),
            // so a racing worker finishing during abort cannot clear Parts 1..N.
            let taken = {
                let mut st = fb_state.lock().unwrap();
                if !st.s3_reachable {
                    st.fell_back = true;
                    Some(std::mem::take(&mut st.parts))
                } else {
                    None
                }
            };
            if let Some(mut buffered) = taken {
                if !carry.is_empty() {
                    buffered.push(Bytes::from(std::mem::take(&mut carry)));
                }
                return Ok(Some(buffered));
            }
            return Err(err);
        }
        Ok(None)
    }
    .await;

    match mp_outcome {
        Ok(Some(buffered)) => {
            join_set.abort_all();
            while join_set.join_next().await.is_some() {}
            abort_part_best_effort(&client, &args.url, &token, &args.snap_id, &args.part).await;
            return do_proxy(buffered, !stdin_eof, 0).await;
        }
        Err(err) => {
            join_set.abort_all();
            while join_set.join_next().await.is_some() {}
            abort_part_best_effort(&client, &args.url, &token, &args.snap_id, &args.part).await;
            return Err((1, err));
        }
        Ok(None) => {}
    }

    uploaded_parts.sort_by_key(|(p, _)| *p);
    let parts_json: Vec<Value> = uploaded_parts
        .iter()
        .map(|(p, etag)| json!({ "partNumber": p, "etag": etag }))
        .collect();
    let mut fin = serde_json::Map::new();
    fin.insert("sizeBytes".into(), json!(total_bytes));
    fin.insert("parts".into(), Value::Array(parts_json));
    finish_upload_part(&client, &args, &token, &q_id, fin, toc_meta_slot.as_ref()).await.map_err(|e| (1, e))?;
    emit_upload_timing(&args.snap_id, &args.part, "presigned_multipart", &args.compression, total_bytes, uploaded_parts.len(), total_retries, t0);
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::io::AsRawFd;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn put_bytes_with_retry_caps_connect_retries_when_fast_fail_enabled() {
        let client = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_millis(500))
            .build()
            .unwrap();
        // Bind then drop to guarantee an immediate ECONNREFUSED port.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = listener.local_addr().unwrap();
        unsafe { libc::shutdown(listener.as_raw_fd(), libc::SHUT_RDWR); }
        drop(listener);
        let t0 = Instant::now();
        let err = put_bytes_with_retry(
            &client,
            &format!("http://{dead_addr}/obj"),
            Bytes::from_static(b"abc"),
            "application/octet-stream",
            Duration::from_secs(2),
            false,
            3,
            &[],
            true,
        )
        .await
        .unwrap_err();
        let elapsed = t0.elapsed();
        assert!(err.contains("direct PUT failed after 1 retries"), "unexpected err: {err}");
        // 1 initial attempt + 1 retry (200ms sleep) — NOT 3 retries (200+400+800 = 1400ms).
        assert!(elapsed < Duration::from_millis(1000), "fast_fail_connect took too long: {elapsed:?}");

        // HTTP 503 still retries up to max_retries (3 retries -> 4 total requests).
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_c = hits.clone();
        let srv_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_l.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            for _ in 0..4 {
                let (mut s, _) = srv_l.accept().await.unwrap();
                let n = hits_c.fetch_add(1, Ordering::SeqCst) + 1;
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let resp = if n < 4 {
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno".as_slice()
                } else {
                    b"HTTP/1.1 200 OK\r\nETag: \"ok\"\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".as_slice()
                };
                let _ = s.write_all(resp).await;
                let _ = s.shutdown().await;
            }
        });
        let (etag, retries) = put_bytes_with_retry(
            &client,
            &format!("http://{srv_addr}/obj"),
            Bytes::from_static(b"abc"),
            "application/octet-stream",
            Duration::from_secs(2),
            true,
            3,
            &[],
            true,
        )
        .await
        .unwrap();
        assert_eq!(etag, "\"ok\"");
        assert_eq!(retries, 3);
        assert_eq!(hits.load(Ordering::SeqCst), 4);
        srv.await.unwrap();
    }
}
