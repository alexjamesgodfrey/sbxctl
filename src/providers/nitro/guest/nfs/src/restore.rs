//! Unified snapshot restore (`sbx-nfs restore`):
//! direct manifest (cache/pull-through/S3 ranged/lazy RAFS NFSv3), sidecar fallback,
//! single-URL ranged restore, `--check-fit`, `--sync-lazy`, and `--has-sync`.

use crate::fetcher::write_atomic;
use crate::helpers::{copy_prefix_attrs, realpath_lex, resolve_target_dir};
use crate::pack::url_encode;
use crate::plan::{check_disk_fit, disk_nearly_full, load_json_dict, run_check_fit, EXIT_DISK_FULL};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::{mpsc, Semaphore};
use tokio::task::JoinSet;

const STDERR_CAP: usize = 65_536;
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name).ok().and_then(|s| s.trim().parse::<usize>().ok()).filter(|&n| n > 0).unwrap_or(default)
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name).ok().and_then(|s| s.trim().parse::<u64>().ok()).filter(|&n| n > 0).unwrap_or(default)
}

fn default_range_threshold() -> u64 {
    env_u64("SBX_RANGE_THRESHOLD_BYTES", 16 * 1024 * 1024)
}

fn default_range_chunk() -> u64 {
    env_u64("SBX_RANGE_CHUNK_BYTES", 8 * 1024 * 1024)
}

fn default_range_workers() -> usize {
    env_usize("SBX_RANGE_WORKERS", 8)
}

struct RestoreClients {
    local: reqwest::Client,
    remote: reqwest::Client,
}

impl RestoreClients {
    fn build(pool_size: usize) -> Result<Self, String> {
        let local = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(Duration::from_millis(500))
            .pool_max_idle_per_host(pool_size.max(4))
            .build()
            .map_err(|e| format!("build local HTTP client: {e}"))?;
        let remote = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
            .pool_max_idle_per_host(pool_size.max(4))
            .build()
            .map_err(|e| format!("build remote HTTP client: {e}"))?;
        Ok(Self { local, remote })
    }
}

async fn read_body_capped(mut resp: reqwest::Response, max_bytes: usize, timeout: Duration) -> Vec<u8> {
    let mut out = Vec::new();
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() || out.len() >= max_bytes {
            break;
        }
        match tokio::time::timeout(rem, resp.chunk()).await {
            Ok(Ok(Some(chunk))) => {
                let take = (max_bytes - out.len()).min(chunk.len());
                out.extend_from_slice(&chunk[..take]);
                if take < chunk.len() {
                    break;
                }
            }
            _ => break,
        }
    }
    out
}

#[derive(Debug)]
enum RestoreErr {
    DiskFull(String),
    RangeNotSupported { message: String, no_extract: bool },
    Http { status: u16, message: String, no_extract: bool },
    Other { message: String, no_extract: bool },
}

impl RestoreErr {
    fn into_exit(self) -> (i32, String) {
        match self {
            RestoreErr::DiskFull(m) => (EXIT_DISK_FULL, m),
            RestoreErr::RangeNotSupported { message, .. } => (1, message),
            RestoreErr::Http { message, .. } | RestoreErr::Other { message, .. } => (1, message),
        }
    }
    fn no_extract(&self) -> bool {
        match self {
            RestoreErr::Http { no_extract, .. }
            | RestoreErr::Other { no_extract, .. }
            | RestoreErr::RangeNotSupported { no_extract, .. } => *no_extract,
            _ => false,
        }
    }
}

fn emit_restore_timing(
    part: &str,
    mode: &str,
    comp: &str,
    t0: Instant,
    dl_started: Instant,
    b_cnt: u64,
    c_cnt: usize,
    r_cnt: usize,
    ttfb_ms: u64,
    dl_ms: u64,
) {
    let after_extract = dl_started.elapsed().as_millis() as u64;
    let extract_ms = after_extract.saturating_sub(dl_ms);
    let total_ms = t0.elapsed().as_millis() as u64;
    eprintln!(
        "sbx-timing: phase=restore_part part={part} mode={mode} comp={comp} bytes={b_cnt} chunks={c_cnt} retries={r_cnt} s3_ttfb_ms={ttfb_ms} download_ms={dl_ms} extract_ms={extract_ms} total_ms={total_ms}"
    );
}

fn drain_stream_capped(mut stream: impl Read, limit: usize) -> Vec<u8> {
    let marker = b"\n...[stderr truncated]...\n";
    let use_marker = limit > marker.len() + 16;
    let head_limit = if use_marker { limit / 4 } else { 0 };
    let tail_limit = if use_marker { limit - head_limit - marker.len() } else { limit };
    let mut head = Vec::new();
    let mut tail = Vec::new();
    let mut truncated = false;
    let mut tmp = [0u8; 4096];
    while let Ok(n) = stream.read(&mut tmp) {
        if n == 0 {
            break;
        }
        let chunk = &tmp[..n];
        if !truncated {
            if head.len() + chunk.len() <= limit {
                head.extend_from_slice(chunk);
                continue;
            }
            truncated = true;
            if head_limit > head.len() {
                let need = head_limit - head.len();
                head.extend_from_slice(&chunk[..need]);
                let ov = &chunk[need..];
                let start = ov.len().saturating_sub(tail_limit);
                if tail_limit > 0 {
                    tail.extend_from_slice(&ov[start..]);
                }
            } else {
                let mut ov = head.split_off(head_limit);
                ov.extend_from_slice(chunk);
                let start = ov.len().saturating_sub(tail_limit);
                if tail_limit > 0 {
                    tail.extend_from_slice(&ov[start..]);
                }
            }
        } else if tail_limit > 0 {
            if chunk.len() >= tail_limit {
                tail.clear();
                tail.extend_from_slice(&chunk[chunk.len() - tail_limit..]);
            } else {
                tail.extend_from_slice(chunk);
                if tail.len() > tail_limit {
                    let drop_n = tail.len() - tail_limit;
                    tail.drain(..drop_n);
                }
            }
        }
    }
    if truncated {
        if use_marker {
            head.extend_from_slice(marker);
        }
        if tail_limit > 0 {
            head.extend_from_slice(&tail);
        }
    }
    head
}

fn find_in_path(name: &str) -> bool {
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let p = dir.join(name);
            if p.is_file() {
                return true;
            }
        }
    }
    false
}

fn decompress_argv(comp: &str) -> Result<Vec<&'static str>, String> {
    match comp {
        "zstd" => Ok(vec!["zstd", "-d", "-T0", "-c"]),
        "gzip" => {
            if find_in_path("pigz") {
                Ok(vec!["pigz", "-d", "-c"])
            } else {
                Ok(vec!["gzip", "-d", "-c"])
            }
        }
        other => Err(format!("unsupported compression: {other}")),
    }
}

fn tar_xattr_args() -> &'static [&'static str] {
    if cfg!(target_os = "linux") {
        &[
            "--xattrs", "--xattrs-include=*", "--xattrs-exclude=security.selinux",
            "--anchored", "--exclude", crate::docker_delta::GUARD_MEMBER,
        ]
    } else {
        &[]
    }
}

struct ExtractPipeline {
    decomp: Option<Child>,
    tar: Option<Child>,
    decomp_err_t: Option<JoinHandle<Vec<u8>>>,
    tar_err_t: Option<JoinHandle<Vec<u8>>>,
    writer_tx: Option<mpsc::Sender<Vec<u8>>>,
    writer_t: Option<JoinHandle<()>>,
    broken_pipe: Arc<AtomicBool>,
}

impl ExtractPipeline {
    fn start(comp: &str, target_dir: &Path) -> Result<Self, RestoreErr> {
        fs::create_dir_all(target_dir).map_err(|e| RestoreErr::Other {
            message: format!("mkdir {}: {e}", target_dir.display()),
            no_extract: false,
        })?;
        let argv = decompress_argv(comp).map_err(|m| RestoreErr::Other { message: m, no_extract: false })?;
        let mut decomp = Command::new(argv[0])
            .args(&argv[1..])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| RestoreErr::Other {
                message: format!("failed to start decompressor: {e}"),
                no_extract: false,
            })?;
        let decomp_stdout = decomp.stdout.take().unwrap();
        let tar_res = Command::new("tar")
            .args(tar_xattr_args())
            .args(["--numeric-owner", "-xf", "-", "-C"])
            .arg(target_dir)
            .stdin(Stdio::from(decomp_stdout))
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn();
        let mut tar = match tar_res {
            Ok(t) => t,
            Err(e) => {
                let _ = decomp.kill();
                let _ = decomp.wait();
                return Err(RestoreErr::Other {
                    message: format!("failed to start tar extractor: {e}"),
                    no_extract: false,
                });
            }
        };
        let decomp_err_t = decomp.stderr.take().map(|s| std::thread::spawn(move || drain_stream_capped(s, STDERR_CAP)));
        let tar_err_t = tar.stderr.take().map(|s| std::thread::spawn(move || drain_stream_capped(s, STDERR_CAP)));
        let mut decomp_stdin = decomp.stdin.take().unwrap();
        let broken_pipe = Arc::new(AtomicBool::new(false));
        let bp_c = broken_pipe.clone();
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(8);
        let writer_t = std::thread::spawn(move || {
            while let Some(chunk) = rx.blocking_recv() {
                if decomp_stdin.write_all(&chunk).is_err() {
                    bp_c.store(true, Ordering::Release);
                    break;
                }
            }
            drop(decomp_stdin);
        });
        Ok(Self {
            decomp: Some(decomp),
            tar: Some(tar),
            decomp_err_t,
            tar_err_t,
            writer_tx: Some(tx),
            writer_t: Some(writer_t),
            broken_pipe,
        })
    }

    async fn write_chunk(&self, chunk: Vec<u8>) -> bool {
        if self.broken_pipe.load(Ordering::Acquire) {
            return false;
        }
        let Some(ref tx) = self.writer_tx else { return false };
        if tx.send(chunk).await.is_err() {
            return false;
        }
        !self.broken_pipe.load(Ordering::Acquire)
    }

    async fn finish_async(self, label: &str) -> Result<(), RestoreErr> {
        let label_owned = label.to_string();
        tokio::task::spawn_blocking(move || self.finish(&label_owned))
            .await
            .map_err(|e| RestoreErr::Other {
                message: format!("extract join ({label}): {e}"),
                no_extract: false,
            })?
    }

    async fn kill_quiet_async(self) {
        let _ = tokio::task::spawn_blocking(move || self.kill_quiet()).await;
    }

    fn finish(mut self, label: &str) -> Result<(), RestoreErr> {
        drop(self.writer_tx.take());
        if let Some(wt) = self.writer_t.take() {
            let _ = wt.join();
        }
        let mut tar = self.tar.take().ok_or_else(|| RestoreErr::Other {
            message: format!("missing tar child ({label})"),
            no_extract: false,
        })?;
        let mut decomp = self.decomp.take().ok_or_else(|| RestoreErr::Other {
            message: format!("missing decomp child ({label})"),
            no_extract: false,
        })?;
        let tar_res = tar.wait();
        let decomp_res = decomp.wait();
        let tar_status = tar_res.map_err(|e| RestoreErr::Other {
            message: format!("wait tar ({label}): {e}"),
            no_extract: false,
        })?;
        let decomp_status = decomp_res.map_err(|e| RestoreErr::Other {
            message: format!("wait decomp ({label}): {e}"),
            no_extract: false,
        })?;
        let decomp_err = self.decomp_err_t.take().and_then(|h| h.join().ok()).unwrap_or_default();
        let tar_err = self.tar_err_t.take().and_then(|h| h.join().ok()).unwrap_or_default();
        let tar_rc = tar_status.code().unwrap_or(-1);
        let decomp_rc = decomp_status.code().unwrap_or(-1);
        let decomp_text = String::from_utf8_lossy(&decomp_err);
        let tar_text = String::from_utf8_lossy(&tar_err);
        let tar_lc = tar_text.to_ascii_lowercase();
        let warned_only = decomp_rc == 2
            && tar_rc == 0
            && !decomp_text.trim().is_empty()
            && decomp_text.trim().lines().all(|l| l.contains("trailing garbage ignored"));
        if tar_rc != 0 && (tar_lc.contains("no space left on device") || tar_lc.contains("disk quota exceeded")) {
            return Err(RestoreErr::DiskFull(format!(
                "tar ({label}) ran out of disk space (exit {tar_rc}): {}",
                tar_text.trim()
            )));
        }
        if decomp_rc != 0 && !warned_only {
            return Err(RestoreErr::Other {
                message: format!("decompress ({label}) exit {decomp_rc}: {}", decomp_text.trim()),
                no_extract: false,
            });
        }
        if tar_rc != 0 {
            return Err(RestoreErr::Other {
                message: format!("tar ({label}) exit {tar_rc}: {}", tar_text.trim()),
                no_extract: false,
            });
        }
        Ok(())
    }

    fn kill_quiet(mut self) {
        self.abort_children();
    }

    fn abort_children(&mut self) {
        drop(self.writer_tx.take());
        if let Some(mut tar) = self.tar.take() {
            let _ = tar.kill();
            let _ = tar.wait();
        }
        if let Some(mut decomp) = self.decomp.take() {
            let _ = decomp.kill();
            let _ = decomp.wait();
        }
        if let Some(wt) = self.writer_t.take() {
            let _ = wt.join();
        }
        if let Some(h) = self.decomp_err_t.take() {
            let _ = h.join();
        }
        if let Some(h) = self.tar_err_t.take() {
            let _ = h.join();
        }
    }
}

impl Drop for ExtractPipeline {
    fn drop(&mut self) {
        self.abort_children();
    }
}

fn clean_owned_dir(owned_dir: &Path) {
    if owned_dir.as_os_str().is_empty() {
        return;
    }
    if realpath_lex(owned_dir) == Path::new("/") {
        return;
    }
    if owned_dir.is_dir() {
        if let Ok(rd) = fs::read_dir(owned_dir) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_symlink() || !p.is_dir() {
                    let _ = fs::remove_file(&p);
                } else {
                    let _ = fs::remove_dir_all(&p);
                }
            }
        }
    }
    let _ = fs::create_dir_all(owned_dir);
}

fn parse_strict_content_range(hdr: &str) -> Option<(u64, u64, u64)> {
    let s = hdr.trim();
    let rest = if s.len() >= 6 && s[..6].eq_ignore_ascii_case("bytes ") {
        s[6..].trim()
    } else {
        return None;
    };
    let (span, total_s) = rest.split_once('/')?;
    let (start_s, end_s) = span.split_once('-')?;
    if !start_s.bytes().all(|b| b.is_ascii_digit())
        || !end_s.bytes().all(|b| b.is_ascii_digit())
        || !total_s.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    Some((start_s.parse().ok()?, end_s.parse().ok()?, total_s.parse().ok()?))
}

async fn fetch_url_range(
    client: &reqwest::Client,
    url: &str,
    start: u64,
    end: u64,
    read_timeout: Duration,
    total_size: u64,
    expected_etag: &str,
    cancel: &AtomicBool,
) -> Result<(Vec<u8>, usize, bool, String), RestoreErr> {
    let expected = (end - start + 1) as usize;
    let mut last_err = String::new();
    for attempt in 0..=3usize {
        if cancel.load(Ordering::Acquire) {
            return Err(RestoreErr::Other {
                message: format!("range {start}-{end} cancelled"),
                no_extract: true,
            });
        }
        let resp_res = tokio::time::timeout(
            read_timeout.max(DEFAULT_CONNECT_TIMEOUT),
            client.get(url).header("Range", format!("bytes={start}-{end}")).send(),
        )
        .await;
        let mut resp = match resp_res {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                last_err = e.to_string();
                if attempt < 3 {
                    tokio::time::sleep(Duration::from_millis(200 * (1u64 << attempt))).await;
                    continue;
                }
                break;
            }
            Err(_) => {
                last_err = "connect/head timeout".into();
                if attempt < 3 {
                    tokio::time::sleep(Duration::from_millis(200 * (1u64 << attempt))).await;
                    continue;
                }
                break;
            }
        };
        let status = resp.status().as_u16();
        if status == 200 {
            if start > 0 || total_size == 0 || total_size > expected as u64 {
                return Err(RestoreErr::RangeNotSupported {
                    message: format!("range {start}-{end} returned HTTP 200 (Range ignored)"),
                    no_extract: start == 0,
                });
            }
        } else if status == 206 {
            let cr = resp.headers().get("content-range").and_then(|v| v.to_str().ok()).unwrap_or("").trim();
            let Some((cr_s, cr_e, cr_tot)) = parse_strict_content_range(cr) else {
                return Err(RestoreErr::Other {
                    message: format!("range {start}-{end} missing/invalid Content-Range: {cr:?}"),
                    no_extract: true,
                });
            };
            if cr_s != start || cr_e != end || (total_size > 0 && cr_tot != total_size) {
                return Err(RestoreErr::Other {
                    message: format!("range {start}-{end} unexpected Content-Range: {cr}"),
                    no_extract: true,
                });
            }
        } else {
            let body = read_body_capped(resp, 64 * 1024, Duration::from_secs(5)).await;
            if matches!(status, 500 | 502 | 503 | 504) && attempt < 3 {
                tokio::time::sleep(Duration::from_millis(200 * (1u64 << attempt))).await;
                continue;
            }
            return Err(RestoreErr::Http {
                status,
                message: format!(
                    "range {start}-{end} returned HTTP {status}: {}",
                    String::from_utf8_lossy(&body[..body.len().min(250)])
                ),
                no_extract: true,
            });
        }
        let resp_etag = resp
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        if !expected_etag.is_empty() && !resp_etag.is_empty() && resp_etag != expected_etag {
            return Err(RestoreErr::Other {
                message: format!("range {start}-{end} ETag changed across ranges"),
                no_extract: true,
            });
        }
        let mut buf = Vec::with_capacity(expected);
        let mut read_ok = true;
        loop {
            if cancel.load(Ordering::Acquire) {
                return Err(RestoreErr::Other {
                    message: format!("range {start}-{end} cancelled"),
                    no_extract: true,
                });
            }
            match tokio::time::timeout(read_timeout, resp.chunk()).await {
                Ok(Ok(Some(chunk))) => {
                    if buf.len() + chunk.len() > expected {
                        return Err(RestoreErr::Other {
                            message: format!("oversized range {start}-{end}: > {expected}"),
                            no_extract: true,
                        });
                    }
                    buf.extend_from_slice(&chunk);
                }
                Ok(Ok(None)) => break,
                Ok(Err(e)) => {
                    last_err = e.to_string();
                    read_ok = false;
                    break;
                }
                Err(_) => {
                    last_err = "range body timeout".into();
                    read_ok = false;
                    break;
                }
            }
        }
        if !read_ok {
            if attempt < 3 {
                tokio::time::sleep(Duration::from_millis(200 * (1u64 << attempt))).await;
                continue;
            }
            break;
        }
        if status == 200 && start == 0 && total_size > 0 && buf.len() as u64 == total_size {
            return Ok((buf, attempt, true, resp_etag));
        }
        if buf.len() != expected {
            last_err = format!("short range {start}-{end}: got {} bytes, expected {expected}", buf.len());
            if attempt < 3 {
                tokio::time::sleep(Duration::from_millis(200 * (1u64 << attempt))).await;
                continue;
            }
            break;
        }
        return Ok((buf, attempt, false, resp_etag));
    }
    Err(RestoreErr::Other {
        message: format!("range {start}-{end} failed after retries: {last_err}"),
        no_extract: true,
    })
}

#[allow(clippy::too_many_arguments)]
async fn restore_url_ranged(
    client: &reqwest::Client,
    url: &str,
    size_bytes: u64,
    compression: &str,
    target_dir: &Path,
    chunk_bytes: u64,
    workers: usize,
    read_timeout: Duration,
    label: &str,
) -> Result<(u64, usize, usize, u64, u64), RestoreErr> {
    let t0 = Instant::now();
    let mut ranges = Vec::new();
    let mut s = 0u64;
    while s < size_bytes {
        let end = s.saturating_add(chunk_bytes - 1).min(size_bytes - 1);
        ranges.push((s, end));
        if end == size_bytes - 1 {
            break;
        }
        s = end + 1;
    }
    let max_workers = workers.max(1).min(ranges.len());
    let window = (max_workers + 2).max(2);
    let sem = Arc::new(Semaphore::new(max_workers));
    let cancel = Arc::new(AtomicBool::new(false));
    let mut futures: HashMap<usize, tokio::task::JoinHandle<Result<(Vec<u8>, usize, bool, String), RestoreErr>>> =
        HashMap::new();
    let mut next_submit = 0usize;

    let fill = |next: &mut usize,
                futs: &mut HashMap<usize, tokio::task::JoinHandle<Result<(Vec<u8>, usize, bool, String), RestoreErr>>>,
                etag: &str| {
        while *next < ranges.len() && futs.len() < window {
            let (rs, re) = ranges[*next];
            let c = client.clone();
            let u = url.to_string();
            let et = etag.to_string();
            let sem_c = sem.clone();
            let can = cancel.clone();
            futs.insert(
                *next,
                tokio::spawn(async move {
                    let _p = sem_c.acquire().await.map_err(|_| RestoreErr::Other {
                        message: "cancelled".into(),
                        no_extract: true,
                    })?;
                    fetch_url_range(&c, &u, rs, re, read_timeout, size_bytes, &et, &can).await
                }),
            );
            *next += 1;
        }
    };

    fill(&mut next_submit, &mut futures, "");
    let (data0, r0, is_full, etag0) = match futures.remove(&0).unwrap().await {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => {
            cancel.store(true, Ordering::Release);
            for (_, f) in futures { f.abort(); }
            return Err(e);
        }
        Err(e) => {
            cancel.store(true, Ordering::Release);
            for (_, f) in futures { f.abort(); }
            return Err(RestoreErr::Other { message: format!("range0 join: {e}"), no_extract: true });
        }
    };
    let mut total_retries = r0;
    let ttfb_ms = t0.elapsed().as_millis() as u64;
    let pipe = match ExtractPipeline::start(compression, target_dir) {
        Ok(p) => p,
        Err(e) => {
            cancel.store(true, Ordering::Release);
            for (_, f) in futures { f.abort(); }
            return Err(e);
        }
    };
    let d0_len = data0.len() as u64;
    let ok0 = pipe.write_chunk(data0).await;
    if is_full || ranges.len() == 1 || !ok0 {
        if !is_full && !ok0 && ranges.len() > 1 {
            if let Some(jh1) = futures.remove(&1) {
                if let Ok(Ok(Err(e @ RestoreErr::RangeNotSupported { .. }))) =
                    tokio::time::timeout(Duration::from_millis(500), jh1).await
                {
                    cancel.store(true, Ordering::Release);
                    for (_, f) in futures { f.abort(); }
                    pipe.kill_quiet_async().await;
                    return Err(e);
                }
            }
        }
        cancel.store(true, Ordering::Release);
        for (_, f) in futures { f.abort(); }
        let dl_ms = t0.elapsed().as_millis() as u64;
        pipe.finish_async(label).await?;
        return Ok((d0_len, 1, total_retries, ttfb_ms, dl_ms));
    }

    fill(&mut next_submit, &mut futures, &etag0);
    for idx in 1..ranges.len() {
        let jh = futures.remove(&idx).unwrap();
        let (chunk_data, r_cnt, _, chunk_etag) = match jh.await {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => {
                cancel.store(true, Ordering::Release);
                for (_, f) in futures { f.abort(); }
                pipe.kill_quiet_async().await;
                return Err(e);
            }
            Err(e) => {
                cancel.store(true, Ordering::Release);
                for (_, f) in futures { f.abort(); }
                pipe.kill_quiet_async().await;
                return Err(RestoreErr::Other { message: format!("range join: {e}"), no_extract: false });
            }
        };
        total_retries += r_cnt;
        if !etag0.is_empty() && !chunk_etag.is_empty() && chunk_etag != etag0 {
            cancel.store(true, Ordering::Release);
            for (_, f) in futures { f.abort(); }
            pipe.kill_quiet_async().await;
            return Err(RestoreErr::Other { message: "origin ETag changed across ranges".into(), no_extract: false });
        }
        fill(&mut next_submit, &mut futures, &etag0);
        if !pipe.write_chunk(chunk_data).await {
            cancel.store(true, Ordering::Release);
            for (_, f) in futures { f.abort(); }
            break;
        }
    }
    let dl_ms = t0.elapsed().as_millis() as u64;
    pipe.finish_async(label).await?;
    Ok((size_bytes, ranges.len(), total_retries, ttfb_ms, dl_ms))
}

#[allow(clippy::too_many_arguments)]
async fn stream_url_to_tar(
    client: &reqwest::Client,
    url: &str,
    compression: &str,
    target_dir: &Path,
    headers: &[(String, String)],
    _connect_timeout: Duration,
    read_timeout: Duration,
    max_retries: usize,
    label: &str,
) -> Result<(u64, usize, u64, u64), RestoreErr> {
    let t0 = Instant::now();
    let mut sent = 0u64;
    let mut expected_len: Option<u64> = None;
    let mut initial_etag = String::new();
    let mut retries = 0usize;
    let mut ttfb_ms: Option<u64> = None;
    let mut pipe: Option<ExtractPipeline> = None;

    loop {
        let mut req = client.get(url);
        for (k, v) in headers {
            req = req.header(k.as_str(), v.as_str());
        }
        if sent > 0 {
            req = req.header("Range", format!("bytes={sent}-"));
        }
        // Connect timeout is enforced on the reqwest::Client builder (500ms local / 5s remote);
        // req.send() TTFB is bounded by read_timeout so pull-through cache misses can finish.
        let resp_res = tokio::time::timeout(read_timeout, req.send()).await;
        let mut resp = match resp_res {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                if retries < max_retries {
                    retries += 1;
                    tokio::time::sleep(Duration::from_millis(200 * (1u64 << (retries - 1)))).await;
                    continue;
                }
                let no_ext = pipe.is_none();
                if let Some(p) = pipe.take() { p.kill_quiet_async().await; }
                return Err(RestoreErr::Other {
                    message: format!("GET {label} stalled/failed after {retries} retries: {e}"),
                    no_extract: no_ext,
                });
            }
            Err(_) => {
                if retries < max_retries {
                    retries += 1;
                    tokio::time::sleep(Duration::from_millis(200 * (1u64 << (retries - 1)))).await;
                    continue;
                }
                let no_ext = pipe.is_none();
                if let Some(p) = pipe.take() { p.kill_quiet_async().await; }
                return Err(RestoreErr::Other {
                    message: format!("GET {label} response timeout after {retries} retries"),
                    no_extract: no_ext,
                });
            }
        };
        let status = resp.status().as_u16();
        if (sent == 0 && status != 200) || (sent > 0 && status != 200 && status != 206) {
            let err_body = read_body_capped(resp, 64 * 1024, Duration::from_secs(5)).await;
            if matches!(status, 500 | 502 | 503 | 504) && retries < max_retries && (sent == 0 || status != 500) {
                retries += 1;
                tokio::time::sleep(Duration::from_millis(200 * (1u64 << (retries - 1)))).await;
                continue;
            }
            let no_ext = pipe.is_none();
            if let Some(p) = pipe.take() { p.kill_quiet_async().await; }
            let tag = if sent == 0 { format!("GET {label}") } else { format!("GET {label} (resume {sent})") };
            return Err(RestoreErr::Http {
                status,
                message: format!("{tag} returned HTTP {status}: {}", String::from_utf8_lossy(&err_body[..err_body.len().min(300)])),
                no_extract: no_ext,
            });
        }
        let resp_etag = resp.headers().get("etag").and_then(|v| v.to_str().ok()).map(|s| s.trim().to_string()).unwrap_or_default();
        if sent == 0 {
            initial_etag = resp_etag;
        } else if !initial_etag.is_empty() && !resp_etag.is_empty() && resp_etag != initial_etag {
            let no_ext = pipe.is_none();
            if let Some(p) = pipe.take() { p.kill_quiet_async().await; }
            return Err(RestoreErr::Other { message: format!("GET {label} ETag changed during resume"), no_extract: no_ext });
        }
        if sent > 0 && status == 206 {
            if let Some(cr) = resp.headers().get("content-range").and_then(|v| v.to_str().ok()) {
                if !cr.trim().to_ascii_lowercase().starts_with(&format!("bytes {sent}-")) {
                    let no_ext = pipe.is_none();
                    if let Some(p) = pipe.take() { p.kill_quiet_async().await; }
                    return Err(RestoreErr::Other {
                        message: format!("GET {label} (resume {sent}) unexpected Content-Range: {cr}"),
                        no_extract: no_ext,
                    });
                }
            }
        }
        if ttfb_ms.is_none() {
            ttfb_ms = Some(t0.elapsed().as_millis() as u64);
        }
        if pipe.is_none() {
            let eff_comp = resp
                .headers()
                .get("x-sbx-compression")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(if compression.is_empty() { "zstd" } else { compression });
            if expected_len.is_none() {
                expected_len = resp
                    .headers()
                    .get("content-length")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.trim().parse::<u64>().ok());
            }
            pipe = Some(ExtractPipeline::start(eff_comp, target_dir)?);
        }
        let mut skip = if sent > 0 && status == 200 { sent as usize } else { 0 };
        let mut pipe_broken = false;
        let mut io_err: Option<String> = None;
        let p_ref = pipe.as_ref().unwrap();
        loop {
            match tokio::time::timeout(read_timeout, resp.chunk()).await {
                Ok(Ok(Some(chunk))) => {
                    let slice = if skip > 0 {
                        if chunk.len() <= skip {
                            skip -= chunk.len();
                            continue;
                        }
                        let s = &chunk[skip..];
                        skip = 0;
                        s
                    } else {
                        &chunk[..]
                    };
                    if slice.is_empty() {
                        continue;
                    }
                    if !p_ref.write_chunk(slice.to_vec()).await {
                        pipe_broken = true;
                        break;
                    }
                    sent += slice.len() as u64;
                }
                Ok(Ok(None)) => break,
                Ok(Err(e)) => {
                    io_err = Some(e.to_string());
                    break;
                }
                Err(_) => {
                    io_err = Some("read timeout".into());
                    break;
                }
            }
        }
        if io_err.is_none() && !pipe_broken && expected_len.is_some_and(|exp| sent < exp) {
            io_err = Some(format!("truncated stream {sent}/{}", expected_len.unwrap()));
        }
        if let Some(err) = io_err {
            if retries < max_retries {
                retries += 1;
                tokio::time::sleep(Duration::from_millis(200 * (1u64 << (retries - 1)))).await;
                continue;
            }
            if let Some(p) = pipe.take() { p.kill_quiet_async().await; }
            return Err(RestoreErr::Other {
                message: format!("GET {label} stalled/failed after {retries} retries: {err}"),
                no_extract: false,
            });
        }
        let dl_ms = t0.elapsed().as_millis() as u64;
        pipe.take().unwrap().finish_async(label).await?;
        return Ok((sent, retries, ttfb_ms.unwrap_or(0), dl_ms));
    }
}

fn spawn_warm_task(client: &reqwest::Client, warm_url: &str, s3_url: &str) -> Option<tokio::task::JoinHandle<()>> {
    if warm_url.is_empty() || s3_url.is_empty() {
        return None;
    }
    let c = client.clone();
    let w = warm_url.to_string();
    let s = s3_url.to_string();
    Some(tokio::spawn(async move {
        let body = serde_json::to_vec(&json!({ "url": s })).unwrap();
        let _ = c
            .post(&w)
            .timeout(Duration::from_secs(2))
            .header("Content-Type", "application/json")
            .header("Content-Length", body.len().to_string())
            .body(body)
            .send()
            .await;
    }))
}

fn parse_query_param(url: &str, key: &str) -> String {
    let Some((_, q)) = url.split_once('?') else { return String::new() };
    let q = q.split('#').next().unwrap_or(q);
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return v.to_string();
            }
        }
    }
    String::new()
}

pub fn build_pull_through_url(
    cache_url: &str,
    s3_url: &str,
    cache_warm_url: &str,
    peer_url: &str,
    peer_exp: &str,
    peer_sig: &str,
) -> String {
    if cache_url.is_empty() || (s3_url.is_empty() && peer_url.is_empty()) {
        return String::new();
    }
    let mut params = Vec::new();
    if !s3_url.is_empty() {
        params.push(format!("origin={}", url_encode(s3_url)));
        if !cache_warm_url.is_empty() {
            let w_exp = parse_query_param(cache_warm_url, "exp");
            let w_sig = parse_query_param(cache_warm_url, "sig");
            if !w_exp.is_empty() && !w_sig.is_empty() {
                params.push(format!("origin_exp={}", url_encode(&w_exp)));
                params.push(format!("origin_sig={}", url_encode(&w_sig)));
            }
        }
    }
    if !peer_url.is_empty() {
        params.push(format!("peer={}", url_encode(peer_url)));
        if !peer_exp.is_empty() {
            params.push(format!("peer_exp={}", url_encode(peer_exp)));
        }
        if !peer_sig.is_empty() {
            params.push(format!("peer_sig={}", url_encode(peer_sig)));
        }
    }
    if params.is_empty() {
        return String::new();
    }
    let sep = if cache_url.contains('?') { '&' } else { '?' };
    format!("{cache_url}{sep}{}", params.join("&"))
}

fn is_rafs_entry(entry: &Value) -> bool {
    let fmt = entry.get("format").and_then(Value::as_str).unwrap_or("").trim().to_ascii_lowercase();
    if fmt == "rafs" || fmt == "tar" {
        return fmt == "rafs";
    }
    for k in ["cacheUrl", "s3Url"] {
        if let Some(u) = entry.get(k).and_then(Value::as_str) {
            if u.trim().split('?').next().unwrap_or("").ends_with(".rafs") {
                return true;
            }
        }
    }
    false
}

#[derive(Debug, Clone)]
pub struct DirectLayer {
    pub name: String,
    pub phase: String,
    pub raw_target: String,
    pub target_dir: PathBuf,
    pub owned_dir: PathBuf,
    pub cache_url: String,
    pub s3_url: String,
    pub cache_warm_url: String,
    pub peer_url: String,
    pub peer_exp: String,
    pub peer_sig: String,
    pub fallback_cache_url: String,
    pub fallback_s3_url: String,
    pub fallback_compression: String,
    pub fallback_size_bytes: u64,
    pub format: String,
    pub compression: String,
    pub size_bytes: u64,
    pub unpacked_bytes: u64,
    pub toc_size_bytes: u64,
    pub pull_through: bool,
}

fn val_str(obj: &Value, key: &str, default: &str) -> String {
    match obj.get(key) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        _ => default.to_string(),
    }
}

fn val_u64(obj: &Value, key: &str) -> u64 {
    obj.get(key)
        .and_then(|v| v.as_u64().or_else(|| v.as_f64().map(|f| f.max(0.0) as u64)))
        .unwrap_or(0)
}

pub fn normalize_direct_layers(
    spec: &Value,
    disk: &Path,
    _root: Option<&Path>,
    upper_parent: &str,
) -> Result<Vec<DirectLayer>, String> {
    let Some(obj) = spec.as_object() else {
        return Err("direct-restore.json must be a JSON object".into());
    };
    let global_pt = obj.get("pullThrough").and_then(Value::as_bool).unwrap_or(false);
    let disk_real = realpath_lex(disk);
    let eff_upper_parent = if upper_parent.is_empty() { disk.to_path_buf() } else { PathBuf::from(upper_parent) };
    let eff_upper_dir = eff_upper_parent.join("upper");

    let mut raw_entries: Vec<(String, &Value, bool)> = Vec::new();
    let mut layer_entries: Vec<(String, &Value, bool)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut layer_sync_names: HashSet<String> = HashSet::new();
    if let Some(layers_val) = obj.get("layers") {
        let Some(arr) = layers_val.as_array() else {
            return Err("direct-restore layers must be a list".into());
        };
        for (idx, entry) in arr.iter().enumerate() {
            if !entry.is_object() {
                return Err(format!("direct-restore layer[{idx}] must be an object"));
            }
            let name = entry.get("name").and_then(Value::as_str).map(str::trim).unwrap_or("");
            if name.is_empty() {
                return Err(format!("direct-restore layer[{idx}] missing name"));
            }
            if !seen.insert(name.to_string()) {
                return Err(format!("duplicate direct-restore layer name: {name}"));
            }
            let phase = val_str(entry, "phase", "sync").trim().to_ascii_lowercase();
            if phase == "sync" {
                layer_sync_names.insert(name.to_string());
            }
            layer_entries.push((name.to_string(), entry, true));
        }
    }
    // Emit root base/delta/docker first (matching launch-restore.sh sync_layers ordering so
    // lazy-fallback/<idx> indices remain deterministic).
    for lname in ["base", "delta", "docker"] {
        if !layer_sync_names.contains(lname) {
            if let Some(entry) = obj.get(lname).filter(|v| v.is_object()) {
                let has_u = entry.get("cacheUrl").and_then(Value::as_str).is_some_and(|s| !s.is_empty())
                    || entry.get("s3Url").and_then(Value::as_str).is_some_and(|s| !s.is_empty());
                if has_u {
                    raw_entries.push((lname.to_string(), entry, false));
                }
            }
        }
    }
    raw_entries.extend(layer_entries);

    let mut out = Vec::with_capacity(raw_entries.len());
    for (name, entry, is_raw_layer) in raw_entries {
        let phase = if is_raw_layer {
            val_str(entry, "phase", "sync").trim().to_ascii_lowercase()
        } else {
            "sync".to_string()
        };
        if is_raw_layer && phase != "sync" {
            return Err(format!("direct-restore layer {name:?} has unsupported phase: {phase:?}"));
        }
        let cache_url = val_str(entry, "cacheUrl", "");
        let s3_url = val_str(entry, "s3Url", "");
        if is_raw_layer && cache_url.is_empty() && s3_url.is_empty() {
            return Err(format!("direct-restore layer {name:?} missing cacheUrl and s3Url"));
        }
        let comp = val_str(entry, "compression", "zstd").trim().to_string();
        let fmt = if is_rafs_entry(entry) { "rafs" } else { "tar" }.to_string();
        if is_raw_layer && fmt != "rafs" && comp != "zstd" && comp != "gzip" {
            return Err(format!("direct-restore layer {name:?} has unsupported compression: {comp:?}"));
        }
        let raw_target = if is_raw_layer { val_str(entry, "targetDir", "") } else { String::new() };
        let target_dir = if name == "delta" && matches!(raw_target.as_str(), "" | "." | "/") {
            eff_upper_parent.clone()
        } else if !matches!(name.as_str(), "base" | "delta" | "docker") {
            resolve_target_dir(&eff_upper_dir, &raw_target)?
        } else if !raw_target.is_empty() {
            resolve_target_dir(disk, &raw_target)?
        } else if name == "base" {
            disk.join("base")
        } else {
            disk.to_path_buf()
        };
        let owned_dir = if !matches!(name.as_str(), "base" | "delta" | "docker") {
            PathBuf::new()
        } else if !matches!(raw_target.as_str(), "" | "." | "/") {
            if realpath_lex(&target_dir) != disk_real { target_dir.clone() } else { PathBuf::new() }
        } else if name == "delta" {
            eff_upper_dir.clone()
        } else if name == "docker" {
            disk.join("docker")
        } else if realpath_lex(&target_dir) != disk_real {
            target_dir.clone()
        } else {
            PathBuf::new()
        };
        let peer_url = val_str(entry, "peerUrl", "");
        let pull_through = entry
            .get("pullThrough")
            .and_then(Value::as_bool)
            .unwrap_or(global_pt || !peer_url.is_empty());
        out.push(DirectLayer {
            name,
            phase,
            raw_target,
            target_dir,
            owned_dir,
            cache_url,
            s3_url,
            cache_warm_url: val_str(entry, "cacheWarmUrl", ""),
            peer_url,
            peer_exp: val_str(entry, "peerExp", ""),
            peer_sig: val_str(entry, "peerSig", ""),
            fallback_cache_url: val_str(entry, "fallbackCacheUrl", ""),
            fallback_s3_url: val_str(entry, "fallbackS3Url", ""),
            fallback_compression: val_str(entry, "fallbackCompression", "zstd"),
            fallback_size_bytes: val_u64(entry, "fallbackSizeBytes"),
            format: fmt,
            compression: comp,
            size_bytes: val_u64(entry, "sizeBytes"),
            unpacked_bytes: val_u64(entry, "unpackedBytes"),
            toc_size_bytes: val_u64(entry, "tocSizeBytes"),
            pull_through,
        });
    }
    Ok(out)
}

fn finalize_base_dir(disk: &Path, promote_docker: bool) {
    let _ = fs::create_dir_all(disk.join("base").join("upper"));
    if promote_docker {
        let legacy = disk.join("base").join("docker");
        let dest = disk.join("docker");
        let dest_empty = !dest.exists() || (dest.is_dir() && fs::read_dir(&dest).ok().and_then(|mut it| it.next()).is_none());
        if legacy.is_dir() && dest_empty {
            let _ = fs::create_dir_all(&dest);
            if let Ok(rd) = fs::read_dir(&legacy) {
                for ent in rd.flatten() {
                    let from = ent.path();
                    let to = dest.join(ent.file_name());
                    if fs::rename(&from, &to).is_err() {
                        let _ = fs::copy(&from, &to);
                        let _ = fs::remove_file(&from);
                    }
                }
            }
            let _ = fs::remove_dir(&legacy);
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn restore_direct_url_async(
    clients: &RestoreClients,
    s3_url: &str,
    compression: &str,
    target_dir: &Path,
    owned_dir: &Path,
    part: &str,
    size_bytes: u64,
    cache_warm_url: &str,
    range_threshold: u64,
    range_chunk: u64,
    range_workers: usize,
    read_timeout: Duration,
) -> Result<(), RestoreErr> {
    fs::create_dir_all(target_dir).map_err(|e| RestoreErr::Other {
        message: format!("mkdir {}: {e}", target_dir.display()),
        no_extract: true,
    })?;
    let warm_jh = spawn_warm_task(&clients.local, cache_warm_url, s3_url);
    let t0 = Instant::now();
    let res = if size_bytes > range_threshold && range_chunk > 0 {
        match restore_url_ranged(
            &clients.remote, s3_url, size_bytes, compression, target_dir, range_chunk, range_workers, read_timeout, &format!("s3:{part}"),
        )
        .await
        {
            Ok((b, c, r, ttfb, dl)) => Ok((b, c, r, ttfb, "direct_range", dl)),
            Err(RestoreErr::RangeNotSupported { no_extract: true, .. }) => {
                clean_owned_dir(owned_dir);
                stream_url_to_tar(
                    &clients.remote, s3_url, compression, target_dir, &[], DEFAULT_CONNECT_TIMEOUT, read_timeout, 3, &format!("s3:{part}"),
                )
                .await
                .map(|(b, r, ttfb, dl)| (b, 1, r, ttfb, "direct_single", dl))
            }
            Err(e) => Err(e),
        }
    } else {
        stream_url_to_tar(
            &clients.remote, s3_url, compression, target_dir, &[], DEFAULT_CONNECT_TIMEOUT, read_timeout, 3, &format!("s3:{part}"),
        )
        .await
        .map(|(b, r, ttfb, dl)| (b, 1, r, ttfb, "direct_single", dl))
    };
    if let Some(jh) = warm_jh {
        let _ = tokio::time::timeout(Duration::from_millis(1500), jh).await;
    }
    match res {
        Ok((b, c, r, ttfb, mode, dl)) => {
            emit_restore_timing(part, mode, compression, t0, t0, b, c, r, ttfb, dl);
            Ok(())
        }
        Err(e) => {
            clean_owned_dir(owned_dir);
            Err(e)
        }
    }
}

async fn restore_direct_layer_async(
    clients: &RestoreClients,
    layer: DirectLayer,
    range_threshold: u64,
    range_chunk: u64,
    range_workers: usize,
    read_timeout: Duration,
) -> Result<(), RestoreErr> {
    if layer.format == "rafs" {
        if layer.fallback_cache_url.is_empty() && layer.fallback_s3_url.is_empty() {
            return Err(RestoreErr::Other {
                message: format!("cannot eagerly restore RAFS layer {:?} without sbx-nfs or .tar.zst fallback", layer.name),
                no_extract: true,
            });
        }
        let fb = DirectLayer {
            format: "tar".into(),
            cache_url: layer.fallback_cache_url.clone(),
            s3_url: layer.fallback_s3_url.clone(),
            cache_warm_url: String::new(),
            peer_url: String::new(),
            compression: layer.fallback_compression.clone(),
            size_bytes: layer.fallback_size_bytes,
            pull_through: false,
            ..layer
        };
        return Box::pin(restore_direct_layer_async(clients, fb, range_threshold, range_chunk, range_workers, read_timeout)).await;
    }
    fs::create_dir_all(&layer.target_dir).map_err(|e| RestoreErr::Other {
        message: format!("mkdir {}: {e}", layer.target_dir.display()),
        no_extract: true,
    })?;
    let t0 = Instant::now();
    let mut tried_pt = false;
    let mut restored_via_cache = false;
    if !layer.cache_url.is_empty() {
        let (fetch_url, mode_label) = if layer.pull_through && (!layer.s3_url.is_empty() || !layer.peer_url.is_empty()) {
            tried_pt = true;
            (
                build_pull_through_url(
                    &layer.cache_url, &layer.s3_url, &layer.cache_warm_url,
                    &layer.peer_url, &layer.peer_exp, &layer.peer_sig,
                ),
                "pull_through",
            )
        } else {
            (layer.cache_url.clone(), "cache")
        };
        let step_to = if mode_label == "pull_through" { read_timeout.max(Duration::from_secs(180)) } else { read_timeout };
        match stream_url_to_tar(
            &clients.local, &fetch_url, &layer.compression, &layer.target_dir, &[],
            Duration::from_millis(500), step_to, 0, &format!("{mode_label}:{}", layer.name),
        )
        .await
        {
            Ok((b, r, ttfb, dl)) => {
                emit_restore_timing(&layer.name, mode_label, &layer.compression, t0, t0, b, 1, r, ttfb, dl);
                restored_via_cache = true;
            }
            Err(RestoreErr::DiskFull(m)) => {
                clean_owned_dir(&layer.owned_dir);
                return Err(RestoreErr::DiskFull(m));
            }
            Err(e @ RestoreErr::Http { status: 404, .. }) => {
                let _ = e;
            }
            Err(e) => {
                if !e.no_extract() {
                    clean_owned_dir(&layer.owned_dir);
                }
            }
        }
    }
    if !restored_via_cache {
        if layer.s3_url.is_empty() {
            return Err(RestoreErr::Other {
                message: format!("direct restore ({}) has no cacheUrl or s3Url", layer.name),
                no_extract: true,
            });
        }
        restore_direct_url_async(
            clients, &layer.s3_url, &layer.compression, &layer.target_dir, &layer.owned_dir,
            &layer.name, layer.size_bytes, if tried_pt { "" } else { &layer.cache_warm_url },
            range_threshold, range_chunk, range_workers, read_timeout,
        )
        .await?;
    }
    Ok(())
}

fn next_arg<'a>(it: &mut impl Iterator<Item = &'a String>, flag: &str) -> Result<String, (i32, String)> {
    it.next().cloned().ok_or_else(|| (2, format!("sbx: missing value for {flag}")))
}

struct RangeOpts {
    threshold: u64,
    chunk: u64,
    workers: usize,
    read_timeout: Duration,
}

impl Default for RangeOpts {
    fn default() -> Self {
        Self {
            threshold: default_range_threshold(),
            chunk: default_range_chunk(),
            workers: default_range_workers(),
            read_timeout: Duration::from_secs(20),
        }
    }
}

fn parse_range_flag<'a>(arg: &str, it: &mut impl Iterator<Item = &'a String>, ro: &mut RangeOpts) -> Result<bool, (i32, String)> {
    match arg {
        "--range-threshold-bytes" => {
            let v = it.next().ok_or_else(|| (2, format!("sbx: missing value for {arg}")))?;
            ro.threshold = v.parse().map_err(|_| (2, format!("sbx: invalid {arg} {v:?}")))?;
            Ok(true)
        }
        "--range-chunk-bytes" => {
            let v = it.next().ok_or_else(|| (2, format!("sbx: missing value for {arg}")))?;
            ro.chunk = v.parse().map_err(|_| (2, format!("sbx: invalid {arg} {v:?}")))?;
            Ok(true)
        }
        "--range-workers" => {
            let v = it.next().ok_or_else(|| (2, format!("sbx: missing value for {arg}")))?;
            ro.workers = v.parse().map_err(|_| (2, format!("sbx: invalid {arg} {v:?}")))?;
            Ok(true)
        }
        "--read-timeout" => {
            let v = it.next().ok_or_else(|| (2, format!("sbx: missing value for {arg}")))?;
            let secs: f64 = v.parse().ok().filter(|t: &f64| t.is_finite() && *t > 0.0)
                .ok_or_else(|| (2, format!("sbx: invalid {arg} {v:?}")))?;
            ro.read_timeout = Duration::from_secs_f64(secs);
            Ok(true)
        }
        _ => Ok(false),
    }
}

pub fn run_restore_url(args: &[String]) -> Result<(), (i32, String)> {
    let mut url = String::new();
    let mut comp = String::new();
    let mut target_dir = String::new();
    let mut owned_dir = String::new();
    let mut size_bytes = 0u64;
    let mut part = String::from("base");
    let mut cache_warm_url = String::new();
    let mut ro = RangeOpts::default();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        if parse_range_flag(arg, &mut it, &mut ro)? {
            continue;
        }
        match arg.as_str() {
            "--url" => url = next_arg(&mut it, arg)?,
            "--compression" => comp = next_arg(&mut it, arg)?,
            "--target-dir" => target_dir = next_arg(&mut it, arg)?,
            "--owned-dir" => owned_dir = next_arg(&mut it, arg)?,
            "--size-bytes" => {
                let v = next_arg(&mut it, arg)?;
                size_bytes = v.parse().map_err(|_| (2, format!("sbx: invalid --size-bytes {v:?}")))?;
            }
            "--part" => part = next_arg(&mut it, arg)?,
            "--cache-warm-url" => cache_warm_url = next_arg(&mut it, arg)?,
            other => return Err((2, format!("sbx: unknown option {other:?}"))),
        }
    }
    if url.is_empty() || comp.is_empty() || target_dir.is_empty() {
        return Err((2, "sbx: restore-url requires --url, --compression, and --target-dir".into()));
    }
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().map_err(|e| (1, e.to_string()))?;
    let res = rt.block_on(async {
        let clients = RestoreClients::build(ro.workers.max(4)).map_err(|e| (1, e))?;
        restore_direct_url_async(
            &clients, &url, &comp, Path::new(&target_dir), Path::new(&owned_dir), &part, size_bytes,
            &cache_warm_url, ro.threshold, ro.chunk, ro.workers, ro.read_timeout,
        )
        .await
        .map_err(RestoreErr::into_exit)
    });
    rt.shutdown_timeout(Duration::from_millis(50));
    res
}

fn is_executable_file(p: &Path) -> bool {
    fs::metadata(p).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
}

pub(crate) fn lazy_backend_available() -> bool {
    if std::env::var("SBX_DISABLE_NFS").as_deref() == Ok("1") {
        return false;
    }
    let pref = std::env::var("SBX_LAZY_BACKEND").unwrap_or_else(|_| "auto".into());
    if !matches!(pref.trim(), "" | "auto" | "nfs") {
        return false;
    }
    let proc_fs = std::env::var("SBX_PROC_FILESYSTEMS").unwrap_or_else(|_| "/proc/filesystems".into());
    let Ok(raw) = fs::read_to_string(&proc_fs) else { return false };
    if !raw.split_whitespace().any(|w| w == "nfs") {
        return false;
    }
    if let Ok(env_bin) = std::env::var("SBX_NFS_BIN") {
        if !env_bin.trim().is_empty() {
            return is_executable_file(Path::new(env_bin.trim()));
        }
    }
    true
}

fn is_pid_alive(pid: u32) -> bool {
    if pid <= 1 {
        return false;
    }
    if unsafe { libc::kill(pid as i32, 0) } != 0 {
        return false;
    }
    if let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) {
        if let Some((_, rest)) = stat.rsplit_once(") ") {
            if rest.split_whitespace().next() == Some("Z") {
                return false;
            }
        }
    }
    true
}

async fn unix_ctrl_req(sock_path: &Path, method: &str, endpoint: &str, body: &str) -> Result<(u16, String), String> {
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut stream = UnixStream::connect(sock_path)
            .await
            .map_err(|e| format!("connect {}: {e}", sock_path.display()))?;
        let path = format!("/{}", endpoint.trim_start_matches('/'));
        let req = if method == "GET" {
            format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        } else {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        };
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("write ctrl {path}: {e}"))?;
        let mut resp = Vec::new();
        stream
            .take(1024 * 1024)
            .read_to_end(&mut resp)
            .await
            .map_err(|e| format!("read ctrl {path}: {e}"))?;
        let text = String::from_utf8_lossy(&resp);
        let (head, rbody) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(500);
        Ok((status, rbody.to_string()))
    })
    .await
    .map_err(|_| format!("unix ctrl {endpoint} timed out"))?
}

async fn unix_ctrl_post(sock_path: &Path, endpoint: &str, body: &str) -> Result<(u16, String), String> {
    unix_ctrl_req(sock_path, "POST", endpoint, body).await
}

async fn kill_pid_quiet(pid: u32) {
    if !is_pid_alive(pid) {
        return;
    }
    unsafe {
        libc::kill(pid as i32, libc::SIGTERM);
    }
    for _ in 0..20 {
        if !is_pid_alive(pid) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    if is_pid_alive(pid) {
        unsafe {
            libc::kill(pid as i32, libc::SIGKILL);
        }
    }
}

async fn ensure_lazy_daemon(run_dir: &Path, lazy_root: &Path, layers_file: &Path) -> Result<(String, bool), String> {
    use std::os::unix::fs::FileTypeExt;
    let pid_file = run_dir.join("sbx-nfs.pid");
    let port_file = run_dir.join("sbx-nfs.port");
    let ctrl_sock = run_dir.join("sbx-nfs.sock");
    let sock_ok = fs::symlink_metadata(&ctrl_sock).is_ok_and(|m| m.file_type().is_socket());
    if pid_file.is_file() {
        let pid_s = fs::read_to_string(&pid_file).unwrap_or_default();
        if let Ok(pid) = pid_s.trim().parse::<u32>() {
            if is_pid_alive(pid) {
                if sock_ok && port_file.is_file() {
                    let port_s = fs::read_to_string(&port_file).unwrap_or_default();
                    if !port_s.trim().is_empty() {
                        let (probe_method, probe_ep, probe_body) = if layers_file.is_file() {
                            ("POST", "/reload", "{}")
                        } else {
                            ("GET", "/health", "")
                        };
                        let responsive = tokio::time::timeout(
                            Duration::from_secs(3),
                            unix_ctrl_req(&ctrl_sock, probe_method, probe_ep, probe_body),
                        )
                        .await
                        .is_ok_and(|r| matches!(r, Ok((200, _))));
                        if responsive {
                            return Ok((port_s.trim().to_string(), false));
                        }
                    }
                }
                kill_pid_quiet(pid).await;
            }
        }
    }
    let _ = fs::remove_file(&pid_file);
    let _ = fs::remove_file(&port_file);
    let _ = fs::remove_file(&ctrl_sock);
    let _ = fs::create_dir_all(lazy_root);

    let bin = std::env::var("SBX_NFS_BIN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && is_executable_file(Path::new(s)))
        .map(PathBuf::from)
        .or_else(|| std::env::current_exe().ok())
        .ok_or_else(|| "cannot locate sbx-nfs executable".to_string())?;

    let ctrl_s = ctrl_sock.to_string_lossy().into_owned();
    let layers_s = layers_file.to_string_lossy().into_owned();
    let port_s = port_file.to_string_lossy().into_owned();
    let pid_s = pid_file.to_string_lossy().into_owned();
    let status = tokio::task::spawn_blocking(move || {
        Command::new(&bin)
            .args([
                "daemon",
                "--control-sock",
                &ctrl_s,
                "--config-file",
                &layers_s,
                "--port-file",
                &port_s,
                "--pid-file",
                &pid_s,
                "--daemon",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .status()
    })
    .await
    .map_err(|e| format!("spawn sbx-nfs daemon join: {e}"))?
    .map_err(|e| format!("spawn sbx-nfs daemon: {e}"))?;
    if !status.success() {
        return Err(format!("sbx-nfs daemon exited with {status}"));
    }
    let port = fs::read_to_string(&port_file).unwrap_or_default();
    if port.trim().is_empty() {
        return Err("sbx-nfs daemon did not write port file".into());
    }
    Ok((port.trim().to_string(), true))
}

pub(crate) fn direct_has_sync(path: &Path) -> Result<bool, (i32, String)> {
    if !path.is_file() || fs::metadata(path).is_ok_and(|m| m.len() == 0) {
        return Ok(false);
    }
    let raw = fs::read_to_string(path).map_err(|e| (2, format!("sbx: read {}: {e}", path.display())))?;
    let val: Value = serde_json::from_str(&raw).map_err(|e| (2, format!("sbx: invalid JSON in {}: {e}", path.display())))?;
    let Some(d) = val.as_object() else {
        return Err((2, format!("sbx: {} must be a JSON object", path.display())));
    };
    let has_core = ["base", "delta", "docker"]
        .iter()
        .any(|k| d.get(*k).is_some_and(|v| !v.is_null()));
    let has_layer = d.get("layers").and_then(Value::as_array).is_some_and(|arr| {
        arr.iter().any(|l| {
            l.is_object()
                && l.get("phase")
                    .and_then(Value::as_str)
                    .unwrap_or("sync")
                    == "sync"
        })
    });
    Ok(has_core || has_layer)
}

fn restore_json_can_fallback(path: &Path, skip_parts: &HashSet<String>, _lazy_ok: bool) -> bool {
    if !path.is_file() || fs::metadata(path).is_ok_and(|m| m.len() == 0) {
        return false;
    }
    let d = load_json_dict(&path.to_string_lossy());
    let has_any = ["base", "delta", "docker"]
        .iter()
        .any(|k| !skip_parts.contains(*k) && d.get(*k).is_some_and(|v| !v.is_null()));
    if !has_any {
        return false;
    }
    for k in ["base", "delta", "docker"] {
        if skip_parts.contains(k) {
            continue;
        }
        if let Some(fmt) = d.get(k).and_then(Value::as_object).and_then(|o| o.get("format")).and_then(Value::as_str) {
            if fmt.trim().eq_ignore_ascii_case("rafs") {
                return false;
            }
        }
    }
    true
}

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn read_trimmed(path: &Path) -> String {
    fs::read_to_string(path).map(|s| s.trim().to_string()).unwrap_or_default()
}

enum LayerOutcome {
    Eager,
    EagerBase(PathBuf),
    Lazy { pid: String, mount: String, is_base: bool },
    FallbackDir(PathBuf),
}

struct LazyEnv {
    run_dir: PathBuf,
    lazy_root: PathBuf,
    lazy_base_dir: PathBuf,
    lazy_overlay_prefix: String,
    ctrl_sock: PathBuf,
    layers_file: PathBuf,
    pids_file: PathBuf,
    snap_url: String,
    token_file: PathBuf,
    lazy_ok: bool,
    daemon_ready: bool,
}

#[allow(clippy::too_many_arguments)]
async fn restore_rafs_layer_async(
    clients: &RestoreClients,
    disk: &Path,
    eff_upper_dir: &Path,
    idx: usize,
    mountpoint: &str,
    layer: DirectLayer,
    lazy: &LazyEnv,
    ro: &RangeOpts,
) -> Result<LayerOutcome, RestoreErr> {
    let is_base = layer.name == "base";
    let prefix_owned = if !is_base {
        let eff_real = realpath_lex(eff_upper_dir);
        layer
            .target_dir
            .strip_prefix(&eff_real)
            .or_else(|_| layer.target_dir.strip_prefix(eff_upper_dir))
            .ok()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default()
    } else {
        String::new()
    };
    let prefix = prefix_owned.as_str();
    let pt = if layer.pull_through {
        build_pull_through_url(
            &layer.cache_url,
            &layer.s3_url,
            &layer.cache_warm_url,
            &layer.peer_url,
            &layer.peer_exp,
            &layer.peer_sig,
        )
    } else {
        String::new()
    };
    let primary = if !pt.is_empty() {
        pt
    } else if !layer.cache_url.is_empty() {
        layer.cache_url.clone()
    } else {
        layer.s3_url.clone()
    };
    let fallback_url = if !layer.s3_url.is_empty() && layer.s3_url != primary {
        layer.s3_url.clone()
    } else {
        String::new()
    };
    let has_tok = lazy.token_file.is_file() && fs::metadata(&lazy.token_file).is_ok_and(|m| m.len() > 0);
    let (refresh_url, refresh_tok) = if !lazy.snap_url.is_empty() && has_tok {
        let part_q = if matches!(layer.name.as_str(), "base" | "delta" | "docker") {
            format!("part={}", layer.name)
        } else {
            format!("part=layer&name={}", url_encode(&layer.name))
        };
        (
            format!("{}/presign/restore?{part_q}", lazy.snap_url.trim_end_matches('/')),
            lazy.token_file.to_string_lossy().into_owned(),
        )
    } else {
        (String::new(), String::new())
    };

    if lazy.lazy_ok && lazy.daemon_ready && !mountpoint.is_empty() {
        let _ = fs::create_dir_all(mountpoint);
        let pid_file = lazy.run_dir.join(format!("sbx-lazy-{idx}.pid"));
        let req_body = serde_json::to_string(&json!({
            "keep_existing": true,
            "layers": [{
                "part": layer.name,
                "mount": mountpoint,
                "pid_file": pid_file.to_string_lossy(),
                "url": primary,
                "fallback_url": fallback_url,
                "refresh_url": refresh_url,
                "refresh_token_file": refresh_tok,
                "toc_hint": layer.toc_size_bytes,
            }]
        }))
        .unwrap();
        let mount_ok = match unix_ctrl_post(&lazy.ctrl_sock, "/mount-stack", &req_body).await {
            Ok((200, _)) => true,
            Ok((st, body)) => {
                eprintln!("sbx: could not mount the {} layer (HTTP {st}): {}", layer.name, body.trim());
                false
            }
            Err(e) => {
                eprintln!("sbx: could not mount the {} layer: {e}", layer.name);
                false
            }
        };
        if mount_ok {
            let pid = read_trimmed(&pid_file);
            let _ = fs::remove_file(&pid_file);
            return Ok(LayerOutcome::Lazy {
                pid,
                mount: mountpoint.to_string(),
                is_base,
            });
        }
        let _ = fs::remove_file(&pid_file);
    }

    if layer.fallback_cache_url.is_empty() && layer.fallback_s3_url.is_empty() {
        return Err(RestoreErr::Other {
            message: format!(
                "cannot restore rafs {} layer without sbx-nfs or .tar.zst fallback",
                layer.name
            ),
            no_extract: true,
        });
    }

    let fb_comp = if layer.fallback_compression.is_empty() {
        "zstd".to_string()
    } else {
        layer.fallback_compression.clone()
    };
    let fb_cache = layer.fallback_cache_url.clone();
    let fb_s3 = layer.fallback_s3_url.clone();
    if is_base {
        let base_dir = disk.join("base");
        let _ = fs::create_dir_all(&base_dir);
        let fb = DirectLayer {
            format: "tar".into(),
            target_dir: base_dir.clone(),
            owned_dir: base_dir.clone(),
            cache_url: fb_cache,
            s3_url: fb_s3,
            cache_warm_url: String::new(),
            peer_url: String::new(),
            compression: fb_comp,
            size_bytes: layer.fallback_size_bytes,
            pull_through: false,
            ..layer
        };
        restore_direct_layer_async(clients, fb, ro.threshold, ro.chunk, ro.workers, ro.read_timeout).await?;
        Ok(LayerOutcome::EagerBase(base_dir))
    } else {
        let fb_root = disk.join("lazy-fallback").join(idx.to_string());
        let fb_dest = if prefix.is_empty() {
            fb_root.clone()
        } else {
            fb_root.join(prefix)
        };
        let _ = fs::remove_dir_all(&fb_root);
        fs::create_dir_all(&fb_dest).map_err(|e| RestoreErr::Other {
            message: format!("mkdir {}: {e}", fb_dest.display()),
            no_extract: true,
        })?;
        if !prefix.is_empty() {
            copy_prefix_attrs(&fb_root, prefix, &lazy.lazy_base_dir, &disk.join("base/upper"));
        }
        let fb = DirectLayer {
            format: "tar".into(),
            target_dir: fb_dest,
            owned_dir: fb_root.clone(),
            cache_url: fb_cache,
            s3_url: fb_s3,
            cache_warm_url: String::new(),
            peer_url: String::new(),
            compression: fb_comp,
            size_bytes: layer.fallback_size_bytes,
            pull_through: false,
            ..layer
        };
        restore_direct_layer_async(clients, fb, ro.threshold, ro.chunk, ro.workers, ro.read_timeout).await?;
        Ok(LayerOutcome::FallbackDir(fb_root))
    }
}

struct UnifiedOpts {
    disk: PathBuf,
    direct_json: Option<PathBuf>,
    restore_json: Option<PathBuf>,
    url: String,
    token_file: PathBuf,
    upper_parent: PathBuf,
    root: Option<PathBuf>,
    run_dir: PathBuf,
    nitro_dir: PathBuf,
    backing: String,
    skip_parts: HashSet<String>,
    phase: String,
    workers: usize,
    proxy_only: bool,
    ro: RangeOpts,
}

async fn poll_sidecar_for_restore(
    client: &reqwest::Client,
    base_url: &str,
    token: &str,
    poll_base: bool,
) -> Result<Option<Value>, (i32, String)> {
    let target = if poll_base {
        format!("{}/presign/restore?part=base", base_url.trim_end_matches('/'))
    } else {
        format!("{}/health", base_url.trim_end_matches('/'))
    };
    let mut tries = 0usize;
    loop {
        let resp_res = tokio::time::timeout(
            Duration::from_secs(3),
            client
                .get(&target)
                .header("X-Sbx-Snapshot-Token", token)
                .send(),
        )
        .await;
        match resp_res {
            Ok(Ok(resp)) => {
                let st = resp.status().as_u16();
                let raw = read_body_capped(resp, 64 * 1024, Duration::from_secs(5)).await;
                match st {
                    200 => {
                        if poll_base {
                            let val = serde_json::from_slice::<Value>(&raw).ok();
                            return Ok(val);
                        }
                        return Ok(None);
                    }
                    0 | 502 | 503 | 504 => {
                        tries += 1;
                        if tries > 3600 {
                            return Err((1, "snapshot sidecar did not become ready".into()));
                        }
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    404 if poll_base => {
                        let msg = serde_json::from_slice::<Value>(&raw)
                            .ok()
                            .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_string))
                            .unwrap_or_default();
                        if msg.is_empty() || msg == "not found" {
                            return Ok(None);
                        }
                        return Err((1, format!("GET /presign/restore?part=base returned HTTP 404: {msg}")));
                    }
                    _ => {
                        return Err((1, format!("snapshot sidecar returned HTTP {st}")));
                    }
                }
            }
            _ => {
                tries += 1;
                if tries > 3600 {
                    return Err((1, "snapshot sidecar did not become ready".into()));
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

async fn restore_direct_inner(
    clients: &RestoreClients,
    opts: &UnifiedOpts,
    direct_path: &Path,
    lazy_ok: bool,
) -> Result<bool, (i32, String)> {
    let raw = fs::read_to_string(direct_path).map_err(|e| (1, format!("read {}: {e}", direct_path.display())))?;
    let spec: Value = serde_json::from_str(&raw).map_err(|e| (1, format!("parse {}: {e}", direct_path.display())))?;
    let eff_up_s = opts.upper_parent.to_string_lossy();
    let eff_upper_dir = opts.upper_parent.join("upper");
    let all = normalize_direct_layers(&spec, &opts.disk, opts.root.as_deref(), &eff_up_s)
        .map_err(|e| (1, e))?;
    if all.is_empty() {
        // When all core parts are skipped (e.g. Tier-1 delta rollback with `{}`), nothing to do.
        if ["base", "delta", "docker"].iter().all(|p| opts.skip_parts.contains(*p)) {
            return Ok(true);
        }
        // Empty manifest: let caller try --restore-json fallback if available.
        return Ok(false);
    }
    let selected: Vec<DirectLayer> = all
        .into_iter()
        .filter(|l| (opts.phase == "all" || l.phase == opts.phase) && !opts.skip_parts.contains(&l.name))
        .collect();
    if selected.is_empty() {
        return Ok(true);
    }

    let names: HashSet<String> = selected.iter().map(|l| l.name.clone()).collect();
    let only_archive = crate::docker_delta::before_restore(&opts.disk, &opts.upper_parent, &names).map_err(|e| (1, e))?;
    let _ = fs::create_dir_all(opts.upper_parent.join("upper"));
    let _ = fs::create_dir_all(opts.disk.join("docker"));

    let disk_real = realpath_lex(&opts.disk);
    let has_rafs = selected.iter().any(|l| l.format == "rafs");
    let lazy_root = env_nonempty("SBX_LAZY_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| opts.run_dir.join("sbx-lazy"));
    let lazy_base_dir = env_nonempty("SBX_LAZY_BASE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| lazy_root.join("base"));
    let lazy_overlay_prefix = env_nonempty("SBX_LAZY_OVERLAY_PREFIX")
        .unwrap_or_else(|| lazy_root.join("overlay").to_string_lossy().into_owned());
    let eff_snap_url = if opts.url.is_empty() {
        read_trimmed(&opts.nitro_dir.join("snapshot-url"))
    } else {
        opts.url.clone()
    };
    let mut lazy = LazyEnv {
        ctrl_sock: opts.run_dir.join("sbx-nfs.sock"),
        layers_file: opts.run_dir.join("sbx-lazy-layers.json"),
        pids_file: opts.run_dir.join("sbx-lazy.pids"),
        run_dir: opts.run_dir.clone(),
        lazy_root,
        lazy_base_dir,
        lazy_overlay_prefix,
        snap_url: eff_snap_url,
        token_file: opts.token_file.clone(),
        lazy_ok,
        daemon_ready: false,
    };

    let mut spawned_daemon = false;
    if has_rafs && lazy.lazy_ok {
        let tok_s = lazy.token_file.to_string_lossy();
        if sync_lazy_layers_inner(
            &direct_path.to_string_lossy(),
            &lazy.layers_file.to_string_lossy(),
            &lazy.snap_url,
            &tok_s,
            opts.skip_parts.contains("base"),
        )
        .is_ok()
        {
            if let Ok((_, spawned)) = ensure_lazy_daemon(&lazy.run_dir, &lazy.lazy_root, &lazy.layers_file).await {
                lazy.daemon_ready = true;
                spawned_daemon = spawned;
            }
        }
    }

    let mut ovl_idx = 0usize;
    let indexed: Vec<(usize, DirectLayer, String)> = selected
        .iter()
        .cloned()
        .enumerate()
        .map(|(i, l)| {
            let mp = if l.format == "rafs" {
                if l.name == "base" {
                    lazy.lazy_base_dir.to_string_lossy().into_owned()
                } else {
                    ovl_idx += 1;
                    if ovl_idx == 1 {
                        lazy.lazy_overlay_prefix.clone()
                    } else {
                        format!("{}-{ovl_idx}", lazy.lazy_overlay_prefix)
                    }
                }
            } else {
                String::new()
            };
            (i, l, mp)
        })
        .collect();

    let owned_dirs: Vec<PathBuf> = indexed
        .iter()
        .filter(|(_, l, _)| l.format != "rafs")
        .map(|(_, l, _)| l.owned_dir.clone())
        .filter(|p| !p.as_os_str().is_empty() && realpath_lex(p) != disk_real)
        .collect();
    let lazy_arc = Arc::new(lazy);
    let sem = Arc::new(Semaphore::new(opts.workers.max(1).min(indexed.len())));
    let is_core = |n: &str| matches!(n, "base" | "delta" | "docker");
    let (core, custom): (Vec<_>, Vec<_>) = indexed.into_iter().partition(|(_, l, _)| is_core(&l.name));
    let order_delta_first = core.iter().any(|(_, l, _)| l.name == "delta") && !custom.is_empty();

    let spawn_one = |set: &mut JoinSet<Result<(usize, LayerOutcome), RestoreErr>>,
                     idx: usize,
                     l: DirectLayer,
                     mp: String| {
        let c_local = clients.local.clone();
        let c_remote = clients.remote.clone();
        let s = sem.clone();
        let lz = lazy_arc.clone();
        let disk_c = opts.disk.clone();
        let eff_up_dir_c = eff_upper_dir.clone();
        let thr = opts.ro.threshold;
        let chk = opts.ro.chunk;
        let wrk = opts.ro.workers;
        let rto = opts.ro.read_timeout;
        set.spawn(async move {
            let _p = s.acquire().await.unwrap();
            let cs = RestoreClients { local: c_local, remote: c_remote };
            let outcome = if l.format == "rafs" {
                let ro_l = RangeOpts { threshold: thr, chunk: chk, workers: wrk, read_timeout: rto };
                restore_rafs_layer_async(&cs, &disk_c, &eff_up_dir_c, idx, &mp, l, &lz, &ro_l).await?
            } else {
                restore_direct_layer_async(&cs, l, thr, chk, wrk, rto).await?;
                LayerOutcome::Eager
            };
            Ok((idx, outcome))
        });
    };

    let mut outcomes: Vec<(usize, LayerOutcome)> = Vec::new();
    let mut first_err: Option<RestoreErr> = None;
    let record_err = |slot: &mut Option<RestoreErr>, e: RestoreErr| {
        if matches!(e, RestoreErr::DiskFull(_)) || slot.is_none() {
            *slot = Some(e);
        }
    };

    if order_delta_first {
        let mut delta_set = JoinSet::new();
        let mut other_core = JoinSet::new();
        for (idx, l, mp) in core {
            if l.name == "delta" {
                spawn_one(&mut delta_set, idx, l, mp);
            } else {
                spawn_one(&mut other_core, idx, l, mp);
            }
        }
        while let Some(res) = delta_set.join_next().await {
            match res {
                Ok(Ok(o)) => outcomes.push(o),
                Ok(Err(e)) => record_err(&mut first_err, e),
                Err(e) => record_err(&mut first_err, RestoreErr::Other { message: e.to_string(), no_extract: true }),
            }
        }
        let mut custom_set = JoinSet::new();
        if first_err.is_none() {
            // Re-validate custom targetDir after delta extraction to prevent symlink-escape TOCTOU.
            for (idx, mut l, mp) in custom {
                match resolve_target_dir(&eff_upper_dir, &l.raw_target) {
                    Ok(revalidated) => {
                        l.target_dir = revalidated;
                        spawn_one(&mut custom_set, idx, l, mp);
                    }
                    Err(msg) => {
                        record_err(&mut first_err, RestoreErr::Other { message: msg, no_extract: true });
                        break;
                    }
                }
            }
        }
        for set in [&mut other_core, &mut custom_set] {
            while let Some(res) = set.join_next().await {
                match res {
                    Ok(Ok(o)) => outcomes.push(o),
                    Ok(Err(e)) => record_err(&mut first_err, e),
                    Err(e) => record_err(&mut first_err, RestoreErr::Other { message: e.to_string(), no_extract: true }),
                }
            }
        }
    } else {
        let mut set = JoinSet::new();
        for (idx, mut l, mp) in core.into_iter().chain(custom) {
            if !is_core(&l.name) {
                match resolve_target_dir(&eff_upper_dir, &l.raw_target) {
                    Ok(revalidated) => l.target_dir = revalidated,
                    Err(msg) => {
                        record_err(&mut first_err, RestoreErr::Other { message: msg, no_extract: true });
                        continue;
                    }
                }
            }
            spawn_one(&mut set, idx, l, mp);
        }
        while let Some(res) = set.join_next().await {
            match res {
                Ok(Ok(o)) => outcomes.push(o),
                Ok(Err(e)) => record_err(&mut first_err, e),
                Err(e) => record_err(&mut first_err, RestoreErr::Other { message: e.to_string(), no_extract: true }),
            }
        }
    }

    if first_err.is_none() {
        let digest = crate::docker_delta::digest_beside(opts.restore_json.as_deref());
        if let Err(message) =
            crate::docker_delta::after_restore(&opts.disk, &opts.upper_parent, only_archive, &digest)
        {
            first_err = Some(RestoreErr::Other { message, no_extract: true });
        }
    }

    if let Some(err) = first_err {
        // Check disk pressure BEFORE removing extracted dirs so ENOSPC isn't masked as exit 1.
        let is_disk_full = matches!(err, RestoreErr::DiskFull(_))
            || disk_nearly_full(&opts.disk)
            || (!opts.backing.is_empty() && disk_nearly_full(Path::new(&opts.backing)));
        // Roll back only layers mounted in THIS invocation (preserve pre-existing lazy base!).
        for (_, o) in &outcomes {
            match o {
                LayerOutcome::Lazy { mount, .. } => {
                    if !mount.is_empty() {
                        let body = serde_json::to_string(&json!({ "mountpoint": mount })).unwrap();
                        let _ = unix_ctrl_post(&lazy_arc.ctrl_sock, "/unmount-part", &body).await;
                    }
                }
                LayerOutcome::FallbackDir(fb) => {
                    let _ = fs::remove_dir_all(fb);
                }
                LayerOutcome::EagerBase(b) => {
                    clean_owned_dir(b);
                }
                LayerOutcome::Eager => {}
            }
        }
        for od in &owned_dirs {
            clean_owned_dir(od);
        }
        if spawned_daemon {
            let _ = unix_ctrl_post(&lazy_arc.ctrl_sock, "/shutdown", "{}").await;
            let pid_file = lazy_arc.run_dir.join("sbx-nfs.pid");
            if let Ok(pid) = read_trimmed(&pid_file).parse::<u32>() {
                if is_pid_alive(pid) {
                    unsafe { libc::kill(pid as i32, libc::SIGTERM); }
                }
            }
            let _ = fs::remove_file(&pid_file);
            let _ = fs::remove_file(lazy_arc.run_dir.join("sbx-nfs.port"));
            let _ = fs::remove_file(&lazy_arc.ctrl_sock);
        }
        if is_disk_full {
            return Err((EXIT_DISK_FULL, err.into_exit().1));
        }
        return Err(err.into_exit());
    }

    outcomes.sort_by_key(|(idx, _)| *idx);
    let mut base_is_lazy = false;
    let mut overlay_lines: Vec<String> = Vec::new();
    let mut pid_lines: Vec<String> = Vec::new();
    for (_, o) in outcomes {
        match o {
            LayerOutcome::Lazy { pid, mount, is_base } => {
                pid_lines.push(format!("{pid}|{mount}|{}", u8::from(is_base)));
                if is_base {
                    base_is_lazy = true;
                    write_atomic(
                        &opts.run_dir.join("sbx-base-lazy-mount").to_string_lossy(),
                        format!("{mount}\n").as_bytes(),
                        None,
                    )
                    .map_err(|e| (1, format!("write sbx-base-lazy-mount: {e}")))?;
                } else {
                    overlay_lines.push(mount);
                }
            }
            LayerOutcome::FallbackDir(fb) => {
                overlay_lines.push(fb.to_string_lossy().into_owned());
            }
            LayerOutcome::Eager | LayerOutcome::EagerBase(_) => {}
        }
    }
    if !pid_lines.is_empty() {
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&lazy_arc.pids_file)
            .map_err(|e| (1, format!("write {}: {e}", lazy_arc.pids_file.display())))?;
        for line in pid_lines {
            let _ = writeln!(f, "{line}");
        }
    }
    let ovl_path = opts.run_dir.join("sbx-lazy-overlay-mounts");
    if !overlay_lines.is_empty() {
        write_atomic(
            &ovl_path.to_string_lossy(),
            format!("{}\n", overlay_lines.join("\n")).as_bytes(),
            None,
        )
        .map_err(|e| (1, format!("write sbx-lazy-overlay-mounts: {e}")))?;
    } else {
        let _ = fs::remove_file(&ovl_path);
    }
    if !base_is_lazy && names.contains("base") && (opts.phase == "sync" || opts.phase == "all") {
        finalize_base_dir(&opts.disk, !names.contains("docker") && !opts.skip_parts.contains("docker"));
    }
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
async fn restore_sidecar_inner(
    clients: &RestoreClients,
    opts: &UnifiedOpts,
    restore_path: &Path,
    lazy_ok: bool,
) -> Result<(), (i32, String)> {
    if !restore_json_can_fallback(restore_path, &opts.skip_parts, lazy_ok) {
        let spec = load_json_dict(&restore_path.to_string_lossy());
        for k in ["base", "delta", "docker"] {
            if opts.skip_parts.contains(k) {
                continue;
            }
            if let Some(fmt) = spec.get(k).and_then(Value::as_object).and_then(|o| o.get("format")).and_then(Value::as_str) {
                if fmt.trim().eq_ignore_ascii_case("rafs") {
                    return Err((
                        1,
                        format!("cannot eagerly restore RAFS layer {k:?} without sbx-nfs or .tar.zst fallback"),
                    ));
                }
            }
        }
        return Err((1, "could not restore snapshot from S3".into()));
    }
    if opts.url.is_empty() || !opts.token_file.is_file() {
        return Err((1, "snapshot sidecar config missing for restore".into()));
    }
    let token = fs::read_to_string(&opts.token_file)
        .map_err(|e| (1, format!("read {}: {e}", opts.token_file.display())))?
        .trim()
        .to_string();
    let spec = load_json_dict(&restore_path.to_string_lossy());
    let eff_upper_dir = opts.upper_parent.join("upper");
    let _ = fs::create_dir_all(&eff_upper_dir);
    let _ = fs::create_dir_all(opts.disk.join("docker"));

    let mut tasks = Vec::new();
    let mut agg_bytes = 0u64;
    for p in ["base", "delta", "docker"] {
        if opts.skip_parts.contains(p) {
            continue;
        }
        if let Some(ps) = spec.get(p).and_then(Value::as_object) {
            let pfmt = ps.get("format").and_then(Value::as_str).unwrap_or("tar").trim().to_string();
            if pfmt.eq_ignore_ascii_case("rafs") {
                return Err((
                    1,
                    format!("cannot eagerly restore RAFS layer {p:?} without sbx-nfs or .tar.zst fallback"),
                ));
            }
            if let Some(comp) = ps.get("compression").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                let (tgt, own) = match p {
                    "base" => (opts.disk.join("base"), opts.disk.join("base")),
                    "delta" => (opts.upper_parent.clone(), eff_upper_dir.clone()),
                    _ => (opts.disk.clone(), opts.disk.join("docker")),
                };
                agg_bytes = agg_bytes.saturating_add(val_u64(&Value::Object(ps.clone()), "unpackedBytes").max(val_u64(&Value::Object(ps.clone()), "sizeBytes")));
                tasks.push((p.to_string(), comp.to_string(), tgt, own, pfmt));
            }
        }
    }
    if agg_bytes > 0 {
        check_disk_fit(&opts.disk, agg_bytes, &opts.backing)?;
    }
    let has_base = tasks.iter().any(|(p, ..)| p == "base");
    if has_base {
        let _ = fs::create_dir_all(opts.disk.join("base"));
    }
    if tasks.is_empty() {
        return Ok(());
    }

    let prefetched_base = if !opts.proxy_only {
        poll_sidecar_for_restore(&clients.remote, &opts.url, &token, has_base).await?
    } else {
        None
    };

    let owned_dirs: Vec<PathBuf> = tasks.iter().map(|(_, _, _, own, _)| own.clone()).collect();
    let names: HashSet<String> = tasks.iter().map(|(p, ..)| p.clone()).collect();
    let only_archive = crate::docker_delta::before_restore(&opts.disk, &opts.upper_parent, &names).map_err(|e| (1, e))?;
    let sem = Arc::new(Semaphore::new(opts.workers.max(1).min(tasks.len())));
    let mut set = JoinSet::new();
    for (part, comp, tgt, own, pfmt) in tasks {
        let c_local = clients.local.clone();
        let c_remote = clients.remote.clone();
        let u = opts.url.clone();
        let t = token.clone();
        let s = sem.clone();
        let thr = opts.ro.threshold;
        let chk = opts.ro.chunk;
        let wrk = opts.ro.workers;
        let rto = opts.ro.read_timeout;
        let proxy_only = opts.proxy_only;
        let backing = opts.backing.clone();
        let pre = if part == "base" { prefetched_base.clone() } else { None };
        set.spawn(async move {
            let _p = s.acquire().await.unwrap();
            let cs = RestoreClients { local: c_local, remote: c_remote };
            let ro_l = RangeOpts { threshold: thr, chunk: chk, workers: wrk, read_timeout: rto };
            restore_one_legacy(&cs, &u, &t, &part, &comp, &tgt, &own, &pfmt, proxy_only, &ro_l, pre, &backing).await
        });
    }
    let mut first_err: Option<(i32, String)> = None;
    let mut disk_full_err: Option<String> = None;
    while let Some(res) = set.join_next().await {
        match res {
            Ok(Ok(())) => {}
            Ok(Err(RestoreErr::DiskFull(m))) => {
                if disk_full_err.is_none() {
                    disk_full_err = Some(m);
                }
            }
            Ok(Err(e)) => {
                if first_err.is_none() {
                    first_err = Some(e.into_exit());
                }
            }
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some((1, e.to_string()));
                }
            }
        }
    }
    if first_err.is_none() && disk_full_err.is_none() {
        let digest = crate::docker_delta::digest_beside(Some(restore_path));
        first_err = crate::docker_delta::after_restore(&opts.disk, &opts.upper_parent, only_archive, &digest)
            .err()
            .map(|m| (1, m));
    }
    if first_err.is_some() || disk_full_err.is_some() {
        let full_msg = if let Some(m) = disk_full_err {
            Some(m)
        } else if disk_nearly_full(&opts.disk) || (!opts.backing.is_empty() && disk_nearly_full(Path::new(&opts.backing))) {
            Some("disk filled while restoring snapshot".into())
        } else {
            None
        };
        for own in &owned_dirs {
            clean_owned_dir(own);
        }
        return if let Some(m) = full_msg {
            Err((EXIT_DISK_FULL, m))
        } else {
            Err(first_err.unwrap())
        };
    }
    if has_base {
        finalize_base_dir(&opts.disk, !spec.contains_key("docker") && !opts.skip_parts.contains("docker"));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn restore_one_legacy(
    clients: &RestoreClients,
    base_url: &str,
    token: &str,
    part: &str,
    comp: &str,
    target_dir: &Path,
    owned_dir: &Path,
    part_fmt: &str,
    proxy_only: bool,
    ro: &RangeOpts,
    prefetched: Option<Value>,
    backing: &str,
) -> Result<(), RestoreErr> {
    fs::create_dir_all(target_dir).map_err(|e| RestoreErr::Other {
        message: format!("mkdir {}: {e}", target_dir.display()),
        no_extract: false,
    })?;
    let t0 = Instant::now();
    let mut s3_url = String::new();
    let mut cache_url = String::new();
    let mut cache_warm_url = String::new();
    let mut size_bytes = 0u64;
    let mut unpacked_bytes = 0u64;
    let mut eff_comp = comp.to_string();
    let mut eff_fmt = if part_fmt.is_empty() { "tar" } else { part_fmt }.to_string();
    let mut cache_missed = false;

    let apply_presign = |info: &Value,
                         s3_url: &mut String,
                         cache_url: &mut String,
                         cache_warm_url: &mut String,
                         size_bytes: &mut u64,
                         unpacked_bytes: &mut u64,
                         eff_comp: &mut String,
                         eff_fmt: &mut String| {
        if let Some(u) = info.get("url").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            *s3_url = u.to_string();
        }
        if let Some(c) = info.get("compression").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            *eff_comp = c.to_string();
        }
        *size_bytes = val_u64(info, "sizeBytes");
        *unpacked_bytes = val_u64(info, "unpackedBytes");
        if let Some(f) = info.get("format").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
            *eff_fmt = f.to_string();
        } else if info.get("key").and_then(Value::as_str).is_some_and(|k| k.ends_with(".rafs"))
            || s3_url.split('?').next().unwrap_or("").ends_with(".rafs")
            || info.get("cacheUrl").and_then(Value::as_str).is_some_and(|k| k.split('?').next().unwrap_or("").ends_with(".rafs"))
        {
            *eff_fmt = "rafs".into();
        }
        *cache_url = val_str(info, "cacheUrl", "");
        *cache_warm_url = val_str(info, "cacheWarmUrl", "");
    };

    if !proxy_only {
        if let Some(info) = prefetched {
            apply_presign(
                &info, &mut s3_url, &mut cache_url, &mut cache_warm_url,
                &mut size_bytes, &mut unpacked_bytes, &mut eff_comp, &mut eff_fmt,
            );
        } else {
            let pres_url = format!("{}/presign/restore?part={part}", base_url.trim_end_matches('/'));
            for attempt in 0..3 {
                let resp_res = clients
                    .remote
                    .get(&pres_url)
                    .timeout(Duration::from_secs(15))
                    .header("X-Sbx-Snapshot-Token", token)
                    .send()
                    .await;
                match resp_res {
                    Ok(resp) => {
                        let st = resp.status().as_u16();
                        let raw = read_body_capped(resp, 64 * 1024, Duration::from_secs(5)).await;
                        let info: Value = serde_json::from_slice(&raw).unwrap_or_else(|_| json!({}));
                        if st == 200 {
                            apply_presign(
                                &info, &mut s3_url, &mut cache_url, &mut cache_warm_url,
                                &mut size_bytes, &mut unpacked_bytes, &mut eff_comp, &mut eff_fmt,
                            );
                            break;
                        } else if matches!(st, 500 | 502 | 503 | 504) && attempt < 2 {
                            tokio::time::sleep(Duration::from_millis(150 * (1u64 << attempt))).await;
                            continue;
                        } else if st == 404 {
                            let err_msg = info.get("error").and_then(Value::as_str).unwrap_or("");
                            if !err_msg.is_empty() && err_msg != "not found" {
                                return Err(RestoreErr::Http {
                                    status: 404,
                                    message: format!("GET /presign/restore?part={part} returned HTTP 404: {err_msg}"),
                                    no_extract: true,
                                });
                            }
                            break;
                        } else {
                            return Err(RestoreErr::Http {
                                status: st,
                                message: format!("GET /presign/restore?part={part} returned HTTP {st}: {info}"),
                                no_extract: true,
                            });
                        }
                    }
                    Err(_) if attempt < 2 => {
                        tokio::time::sleep(Duration::from_millis(150 * (1u64 << attempt))).await;
                    }
                    Err(_) => break,
                }
            }
        }
        if eff_fmt.eq_ignore_ascii_case("rafs") {
            return Err(RestoreErr::Other {
                message: format!("cannot eagerly restore RAFS layer {part:?} without sbx-nfs or .tar.zst fallback"),
                no_extract: true,
            });
        }
        if let Err((_, msg)) = check_disk_fit(target_dir, unpacked_bytes.max(size_bytes), backing) {
            return Err(RestoreErr::DiskFull(msg));
        }
    } else if eff_fmt.eq_ignore_ascii_case("rafs") {
        return Err(RestoreErr::Other {
            message: format!("cannot eagerly restore RAFS layer {part:?} without sbx-nfs or .tar.zst fallback"),
            no_extract: true,
        });
    }

    if !cache_url.is_empty() {
        match stream_url_to_tar(
            &clients.local, &cache_url, &eff_comp, target_dir, &[], Duration::from_secs(2), ro.read_timeout, 0, &format!("cache:{part}"),
        )
        .await
        {
            Ok((b, r, ttfb, dl)) => {
                emit_restore_timing(part, "cache", &eff_comp, t0, t0, b, 1, r, ttfb, dl);
                return Ok(());
            }
            Err(RestoreErr::DiskFull(m)) => {
                clean_owned_dir(owned_dir);
                return Err(RestoreErr::DiskFull(m));
            }
            Err(RestoreErr::Http { status: 404, .. }) => cache_missed = true,
            Err(_) => clean_owned_dir(owned_dir),
        }
    }

    if !s3_url.is_empty() {
        let warm_jh = if cache_missed { spawn_warm_task(&clients.local, &cache_warm_url, &s3_url) } else { None };
        let t_dl = Instant::now();
        let s3_res = if size_bytes > ro.threshold && ro.chunk > 0 {
            restore_url_ranged(
                &clients.remote, &s3_url, size_bytes, &eff_comp, target_dir, ro.chunk, ro.workers, ro.read_timeout, &format!("s3:{part}"),
            )
            .await
            .map(|(b, c, r, ttfb, dl)| (b, c, r, ttfb, "presigned_range", dl))
        } else {
            stream_url_to_tar(
                &clients.remote, &s3_url, &eff_comp, target_dir, &[], DEFAULT_CONNECT_TIMEOUT, ro.read_timeout, 3, &format!("s3:{part}"),
            )
            .await
            .map(|(b, r, ttfb, dl)| (b, 1, r, ttfb, "presigned_single", dl))
        };
        if let Some(jh) = warm_jh {
            let _ = tokio::time::timeout(Duration::from_millis(1500), jh).await;
        }
        match s3_res {
            Ok((b, c, r, ttfb, mode, dl)) => {
                emit_restore_timing(part, mode, &eff_comp, t0, t_dl, b, c, r, ttfb, dl);
                return Ok(());
            }
            Err(RestoreErr::DiskFull(m)) => {
                clean_owned_dir(owned_dir);
                return Err(RestoreErr::DiskFull(m));
            }
            Err(RestoreErr::Http { status: 404, .. }) => {
                clean_owned_dir(owned_dir);
                return Err(RestoreErr::Http {
                    status: 404,
                    message: format!("S3 restore ({part}) returned HTTP 404"),
                    no_extract: true,
                });
            }
            Err(_) => clean_owned_dir(owned_dir),
        }
    }

    let t_proxy = Instant::now();
    let proxy_url = format!("{}/restore?part={part}", base_url.trim_end_matches('/'));
    let (b, r, ttfb, dl) = match stream_url_to_tar(
        &clients.remote,
        &proxy_url,
        comp,
        target_dir,
        &[("X-Sbx-Snapshot-Token".into(), token.to_string())],
        DEFAULT_CONNECT_TIMEOUT,
        ro.read_timeout,
        2,
        &format!("proxy:{part}"),
    )
    .await
    {
        Ok(v) => v,
        Err(e) => {
            if !e.no_extract() {
                clean_owned_dir(owned_dir);
            }
            return Err(e);
        }
    };
    emit_restore_timing(part, "proxy", comp, t0, t_proxy, b, 1, r, ttfb, dl);
    Ok(())
}

fn compute_preflight_bytes(
    direct_json: Option<&Path>,
    restore_json: Option<&Path>,
    disk: &Path,
    upper_parent: &str,
    skip_parts: &HashSet<String>,
    skip_rafs: bool,
    phase: &str,
) -> Result<u64, String> {
    let mut req = 0u64;
    if let Some(dp) = direct_json.filter(|p| p.is_file() && fs::metadata(p).is_ok_and(|m| m.len() > 0)) {
        let spec = load_json_dict(&dp.to_string_lossy());
        if !spec.is_empty() {
            let layers = normalize_direct_layers(&Value::Object(spec), disk, None, upper_parent)?;
            for l in layers {
                if (phase == "all" || l.phase == phase)
                    && !skip_parts.contains(&l.name)
                    && !(skip_rafs && l.format == "rafs")
                {
                    req = req.saturating_add(l.unpacked_bytes.max(l.size_bytes));
                }
            }
            return Ok(req);
        }
    }
    if let Some(rp) = restore_json.filter(|p| p.is_file() && fs::metadata(p).is_ok_and(|m| m.len() > 0)) {
        let spec = load_json_dict(&rp.to_string_lossy());
        for p_name in ["base", "delta", "docker"] {
            if skip_parts.contains(p_name) {
                continue;
            }
            if let Some(ps) = spec.get(p_name).and_then(Value::as_object) {
                let fmt = ps.get("format").and_then(Value::as_str).unwrap_or("").trim().to_ascii_lowercase();
                if skip_rafs && fmt == "rafs" {
                    continue;
                }
                req = req.saturating_add(val_u64(&Value::Object(ps.clone()), "unpackedBytes"));
            }
        }
    }
    Ok(req)
}

pub fn run_restore_cmd(args: &[String]) -> Result<(), (i32, String)> {
    match args.first().map(String::as_str) {
        Some("--check-fit") => return run_check_fit(&args[1..]),
        Some("--sync-lazy") => return run_sync_lazy_layers(&args[1..]),
        Some("--has-sync") => {
            let path = match args.get(1).map(String::as_str) {
                Some("--direct-json") => args.get(2).ok_or_else(|| (2, "sbx: missing value for --direct-json".into()))?,
                Some(p) if !p.starts_with('-') => p,
                _ => return Err((2, "usage: sbx-nfs restore --has-sync --direct-json PATH".into())),
            };
            return match direct_has_sync(Path::new(path)) {
                Ok(true) => Ok(()),
                Ok(false) => Err((1, String::new())),
                Err(e) => Err(e),
            };
        }
        _ => {}
    }

    if args.iter().any(|a| a == "--target-dir") {
        return run_restore_url(args);
    }

    let mut disk = String::new();
    let mut direct_json = String::new();
    let mut restore_json = String::new();
    let mut url = String::new();
    let mut token_file = String::new();
    let mut upper_parent = String::new();
    let mut root = String::new();
    let mut run_dir: Option<String> = None;
    let mut nitro_dir: Option<String> = None;
    let mut backing = env_nonempty("SBX_DISK_BACKING_DIR").unwrap_or_else(|| "/sbx-disk-backing".into());
    let mut skip_parts: HashSet<String> = HashSet::new();
    let mut phase = String::from("sync");
    let mut workers = 3usize;
    let mut proxy_only = false;
    let mut ro = RangeOpts::default();

    let mut it = args.iter();
    while let Some(arg) = it.next() {
        if parse_range_flag(arg, &mut it, &mut ro)? {
            continue;
        }
        match arg.as_str() {
            "--disk" => disk = next_arg(&mut it, arg)?,
            "--direct-json" => direct_json = next_arg(&mut it, arg)?,
            "--restore-json" => restore_json = next_arg(&mut it, arg)?,
            "--url" => url = next_arg(&mut it, arg)?,
            "--token-file" => token_file = next_arg(&mut it, arg)?,
            "--upper-parent" => upper_parent = next_arg(&mut it, arg)?,
            "--root" => root = next_arg(&mut it, arg)?,
            "--run-dir" => run_dir = Some(next_arg(&mut it, arg)?),
            "--nitro-dir" => nitro_dir = Some(next_arg(&mut it, arg)?),
            "--backing" => backing = next_arg(&mut it, arg)?,
            "--skip-part" => { skip_parts.insert(next_arg(&mut it, arg)?); }
            "--phase" => {
                let p = next_arg(&mut it, arg)?;
                if !matches!(p.as_str(), "sync" | "async" | "all") {
                    return Err((2, format!("sbx: invalid --phase {p:?}")));
                }
                phase = p;
            }
            "--workers" => {
                let v = next_arg(&mut it, arg)?;
                workers = v
                    .parse()
                    .ok()
                    .filter(|&n: &usize| n > 0)
                    .ok_or_else(|| (2, format!("sbx: invalid --workers {v:?}")))?;
            }
            "--proxy-only" => proxy_only = true,
            other => return Err((2, format!("sbx: unknown option {other:?}"))),
        }
    }
    if disk.is_empty() || (direct_json.is_empty() && restore_json.is_empty()) {
        return Err((2, "sbx: restore requires --disk and --direct-json or --restore-json (or --target-dir)".into()));
    }

    let eff_run = run_dir
        .or_else(|| env_nonempty("SBX_RUN_DIR"))
        .unwrap_or_else(|| "/run".into());
    let eff_nitro = nitro_dir
        .or_else(|| env_nonempty("SBX_NITRO_DIR"))
        .unwrap_or_else(|| format!("{}/sbx-nitro", eff_run.trim_end_matches('/')));
    let eff_up = if upper_parent.is_empty() { disk.clone() } else { upper_parent };
    let direct_opt = (!direct_json.is_empty())
        .then(|| PathBuf::from(&direct_json))
        .filter(|p| p.is_file() && fs::metadata(p).is_ok_and(|m| m.len() > 0));
    let restore_opt = (!restore_json.is_empty())
        .then(|| PathBuf::from(&restore_json))
        .filter(|p| p.is_file() && fs::metadata(p).is_ok_and(|m| m.len() > 0));

    let lazy_ok = lazy_backend_available();
    let disk_p = Path::new(&disk);

    // Preflight disk fit before any network I/O (skipping lazy RAFS layers when NFS is available).
    // Defer malformed direct-json parse errors to restore_direct_inner unless fit fails.
    if let Ok(req_bytes) = compute_preflight_bytes(
        direct_opt.as_deref(),
        restore_opt.as_deref(),
        disk_p,
        &eff_up,
        &skip_parts,
        lazy_ok,
        &phase,
    ) {
        check_disk_fit(disk_p, req_bytes, &backing)?;
    }

    let opts = UnifiedOpts {
        disk: disk_p.to_path_buf(),
        direct_json: direct_opt,
        restore_json: restore_opt,
        url,
        token_file: PathBuf::from(token_file),
        upper_parent: PathBuf::from(&eff_up),
        root: (!root.is_empty()).then(|| PathBuf::from(root)),
        run_dir: PathBuf::from(eff_run),
        nitro_dir: PathBuf::from(eff_nitro),
        backing,
        skip_parts,
        phase,
        workers,
        proxy_only,
        ro,
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| (1, e.to_string()))?;
    let res = rt.block_on(async {
        let clients = RestoreClients::build(opts.ro.workers.max(opts.workers).max(4)).map_err(|e| (1, e))?;

        let mut direct_err: Option<(i32, String)> = None;
        if let Some(ref dp) = opts.direct_json {
            match restore_direct_inner(&clients, &opts, dp, lazy_ok).await {
                Ok(true) => return Ok(()),
                Ok(false) => {}
                Err((EXIT_DISK_FULL, m)) => return Err((EXIT_DISK_FULL, m)),
                Err(e) => direct_err = Some(e),
            }
        }

        if let Some(ref rp) = opts.restore_json {
            if restore_json_can_fallback(rp, &opts.skip_parts, lazy_ok) && !opts.url.is_empty() && opts.token_file.is_file() {
                return restore_sidecar_inner(&clients, &opts, rp, lazy_ok).await;
            }
        }
        if let Some(e) = direct_err {
            return Err(e);
        }
        if let Some(ref rp) = opts.restore_json {
            return restore_sidecar_inner(&clients, &opts, rp, lazy_ok).await;
        }
        Err((1, "could not restore snapshot from S3".into()))
    });
    rt.shutdown_timeout(Duration::from_millis(50));
    res
}

fn sync_lazy_layers_inner(
    direct_json: &str,
    out_path: &str,
    snap_url: &str,
    token_file: &str,
    keep_existing: bool,
) -> Result<(), String> {
    let d = load_json_dict(direct_json);
    let existing_layers = if keep_existing {
        load_json_dict(out_path)
            .get("layers")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default()
    } else {
        serde_json::Map::new()
    };
    let global_pt = d.get("pullThrough").and_then(Value::as_bool).unwrap_or(false);
    let snap_base = snap_url.trim().trim_end_matches('/');
    let has_tok = !token_file.is_empty() && Path::new(token_file).is_file();

    let mut layers = serde_json::Map::new();
    if keep_existing {
        if let Some(b) = existing_layers.get("base") {
            layers.insert("base".into(), b.clone());
        }
    }
    let mut candidates: Vec<(String, &Value)> = Vec::new();
    for pname in ["base", "delta", "docker"] {
        if let Some(ent) = d.get(pname).filter(|v| v.is_object()) {
            candidates.push((pname.to_string(), ent));
        }
    }
    if let Some(arr) = d.get("layers").and_then(Value::as_array) {
        for ent in arr {
            if let Some(name) = ent.get("name").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                candidates.push((name.to_string(), ent));
            }
        }
    }
    for (pname, ent) in candidates {
        if !is_rafs_entry(ent) {
            continue;
        }
        let c_url = val_str(ent, "cacheUrl", "").trim().to_string();
        let s_url = val_str(ent, "s3Url", "").trim().to_string();
        let w_url = val_str(ent, "cacheWarmUrl", "").trim().to_string();
        let p_url = val_str(ent, "peerUrl", "").trim().to_string();
        let use_pt = ent.get("pullThrough").and_then(Value::as_bool).unwrap_or(global_pt || !p_url.is_empty());
        let pt = if use_pt {
            build_pull_through_url(
                &c_url, &s_url, &w_url, &p_url,
                &val_str(ent, "peerExp", ""), val_str(ent, "peerSig", "").trim(),
            )
        } else {
            String::new()
        };
        let primary = if !pt.is_empty() { pt } else if !c_url.is_empty() { c_url } else { s_url.clone() };
        if primary.is_empty() {
            continue;
        }
        let part_q = if matches!(pname.as_str(), "base" | "delta" | "docker") {
            format!("part={pname}")
        } else {
            format!("part=layer&name={}", url_encode(&pname))
        };
        let ref_url = if !snap_base.is_empty() && has_tok {
            format!("{snap_base}/presign/restore?{part_q}")
        } else {
            String::new()
        };
        let fallback_url = if !s_url.is_empty() && s_url != primary { s_url } else { String::new() };
        let refresh_tok = if !ref_url.is_empty() { token_file.to_string() } else { String::new() };
        layers.insert(
            pname,
            json!({
                "url": primary,
                "fallback_url": fallback_url,
                "refresh_url": ref_url,
                "refresh_token_file": refresh_tok,
                "size_bytes": val_u64(ent, "sizeBytes"),
            }),
        );
    }
    let body = serde_json::to_vec(&json!({ "layers": layers })).unwrap();
    write_atomic(out_path, &body, Some(0o600))
}

pub fn run_sync_lazy_layers(args: &[String]) -> Result<(), (i32, String)> {
    let mut direct_json = String::new();
    let mut out_path = String::new();
    let mut snap_url = String::new();
    let mut token_file = String::new();
    let mut keep_existing = false;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--direct-json" => direct_json = next_arg(&mut it, arg)?,
            "--out" => out_path = next_arg(&mut it, arg)?,
            "--snap-url" => snap_url = next_arg(&mut it, arg)?,
            "--token-file" => token_file = next_arg(&mut it, arg)?,
            "--keep-existing" => keep_existing = true,
            other => return Err((2, format!("sbx: unknown option {other:?}"))),
        }
    }
    if direct_json.is_empty() || out_path.is_empty() {
        return Err((2, "sbx: sync-lazy-layers requires --direct-json and --out".into()));
    }
    sync_lazy_layers_inner(&direct_json, &out_path, &snap_url, &token_file, keep_existing)
        .map_err(|e| (1, e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[tokio::test]
    async fn test_stream_url_to_tar_allows_ttfb_over_connect_timeout() {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = std::thread::spawn(move || {
            let Ok((mut s, _)) = listener.accept() else { return };
            let mut req = [0u8; 1024];
            let _ = s.read(&mut req);
            // Delay HTTP headers past 500ms connect_timeout to ensure read_timeout governs TTFB.
            std::thread::sleep(Duration::from_millis(700));
            let tmp = std::env::temp_dir().join(format!("sbx-ttfb-{}", std::process::id()));
            let _ = fs::remove_dir_all(&tmp);
            fs::create_dir_all(&tmp).unwrap();
            fs::write(tmp.join("ok.txt"), b"ttfb-ok").unwrap();
            let out = Command::new("tar")
                .args(["-cf", "-", "-C"])
                .arg(&tmp)
                .arg("ok.txt")
                .output()
                .unwrap();
            let gz = Command::new("gzip")
                .arg("-c")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            gz.stdin.as_ref().unwrap().write_all(&out.stdout).unwrap();
            let body = gz.wait_with_output().unwrap().stdout;
            let _ = fs::remove_dir_all(&tmp);
            let hdr = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
            let _ = s.write_all(hdr.as_bytes());
            let _ = s.write_all(&body);
        });
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_millis(500))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .unwrap();
        let dst = std::env::temp_dir().join(format!("sbx-ttfb-dst-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dst);
        fs::create_dir_all(&dst).unwrap();
        stream_url_to_tar(
            &client,
            &format!("http://127.0.0.1:{port}/blob.tar.gz"),
            "gzip",
            &dst,
            &[],
            Duration::from_millis(500),
            Duration::from_secs(5),
            1,
            "test:ttfb",
        )
        .await
        .unwrap();
        assert_eq!(fs::read_to_string(dst.join("ok.txt")).unwrap(), "ttfb-ok");
        let _ = fs::remove_dir_all(&dst);
        let _ = srv.join();
    }

    #[test]
    fn test_extract_pipeline_drop_reaps_children() {
        let child = Command::new("sleep").arg("30").spawn().unwrap();
        let pid = child.id() as libc::pid_t;
        let pipe = ExtractPipeline {
            decomp: Some(child),
            tar: None,
            decomp_err_t: None,
            tar_err_t: None,
            writer_tx: None,
            writer_t: None,
            broken_pipe: Arc::new(AtomicBool::new(false)),
        };
        drop(pipe);
        // After Drop, waitpid should report ECHILD (already reaped).
        let mut status: libc::c_int = 0;
        let rc = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        assert_eq!(rc, -1, "expected child {pid} to be reaped by Drop");
    }

    #[tokio::test]
    async fn test_ensure_lazy_daemon_uses_get_health_and_sidecar_rejects_rafs() {
        use tokio::io::AsyncReadExt;
        use tokio::net::UnixListener;
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();

        let tmp = std::env::temp_dir().join(format!("sbx-p2-restore-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        // 1. restore_json_can_fallback and restore_sidecar_inner reject RAFS even without compression / when lazy_ok is true.
        let rjson = tmp.join("restore.json");
        fs::write(&rjson, r#"{"base":{"format":"rafs"}}"#).unwrap();
        assert!(!restore_json_can_fallback(&rjson, &HashSet::new(), true));
        let rjson_skip = tmp.join("restore-skip.json");
        fs::write(&rjson_skip, r#"{"base":{"format":"rafs"},"delta":{"compression":"zstd"}}"#).unwrap();
        assert!(!restore_json_can_fallback(&rjson_skip, &HashSet::new(), true));
        assert!(restore_json_can_fallback(&rjson_skip, &HashSet::from(["base".to_string()]), true));
        let tok_file = tmp.join("tok");
        fs::write(&tok_file, "tok").unwrap();
        let opts = UnifiedOpts {
            disk: tmp.clone(),
            direct_json: None,
            restore_json: Some(rjson.clone()),
            upper_parent: tmp.join("upper-parent"),
            root: None,
            run_dir: tmp.clone(),
            nitro_dir: tmp.clone(),
            backing: tmp.to_string_lossy().into_owned(),
            token_file: tok_file,
            url: "http://127.0.0.1:1".into(),
            skip_parts: HashSet::new(),
            ro: RangeOpts::default(),
            workers: 1,
            phase: "sync".into(),
            proxy_only: true,
        };
        let clients = RestoreClients::build(1).unwrap();
        let err = restore_sidecar_inner(&clients, &opts, &rjson, true).await.unwrap_err();
        assert!(err.1.to_ascii_lowercase().contains("rafs"), "unexpected err: {err:?}");

        // 2. ensure_lazy_daemon sends GET /health (not POST) and keeps healthy running PID alive.
        let sock = tmp.join("sbx-nfs.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let seen_method = Arc::new(std::sync::Mutex::new(String::new()));
        let sm2 = seen_method.clone();
        let srv = tokio::spawn(async move {
            let Ok((mut s, _)) = listener.accept().await else { return };
            let mut buf = [0u8; 512];
            let n = s.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let first = req.lines().next().unwrap_or("").to_string();
            *sm2.lock().unwrap() = first.clone();
            let resp = if first.starts_with("GET /health ") {
                "HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}"
            } else {
                "HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
            };
            let _ = s.write_all(resp.as_bytes()).await;
        });
        let mut child = Command::new("sleep").arg("30").spawn().unwrap();
        fs::write(tmp.join("sbx-nfs.pid"), format!("{}\n", child.id())).unwrap();
        fs::write(tmp.join("sbx-nfs.port"), "20491\n").unwrap();
        let (port, spawned) = ensure_lazy_daemon(&tmp, &tmp.join("lazy"), &tmp.join("missing-layers.json")).await.unwrap();
        assert_eq!(port, "20491");
        assert!(!spawned);
        assert!(is_pid_alive(child.id()));
        assert!(seen_method.lock().unwrap().starts_with("GET /health "));
        let _ = child.kill();
        let _ = child.wait();
        let _ = srv.await;
        let _ = fs::remove_dir_all(&tmp);
    }
}
