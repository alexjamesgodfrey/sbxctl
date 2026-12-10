//! Async HTTP Range + local-file chunk fetcher, URL refresh/failover registry,
//! per-chunk singleflight deduplication, byte-bounded LRU cache, and loopback Range proxy.

use crate::rafs::{CompAlgo, PrefetchBlock, PrefetchSpan};
use crate::toc::{extract_boot_and_meta, TailError, TocInfo, DEFAULT_TOC_HINT_BYTES};
use lru::LruCache;
use reqwest::header::RANGE;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{Cursor, Read};
use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Mutex as AsyncMutex};

pub const DEFAULT_CACHE_MB: usize = 64;
const MAX_HTTP_BODY: usize = 128 * 1024 * 1024;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LayerConfig {
    #[serde(default)]
    pub url: String,
    #[serde(default, alias = "fallbackUrl")]
    pub fallback_url: String,
    #[serde(default, alias = "refreshUrl")]
    pub refresh_url: String,
    #[serde(default, alias = "refreshTokenFile")]
    pub refresh_token_file: String,
    #[serde(default, alias = "localFile")]
    pub local_file: String,
    #[serde(default, alias = "sizeBytes")]
    pub size_bytes: u64,
    #[serde(default = "default_true", alias = "preferPullThrough")]
    pub prefer_pull_through: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct LayersFileConfig {
    #[serde(default)]
    pub layers: HashMap<String, LayerConfig>,
}

pub fn valid_part_name(part: &str) -> bool {
    !part.is_empty()
        && part.len() <= 64
        && part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
        && part != "."
        && part != ".."
}

pub(crate) fn is_cluster_local_http(url: &str) -> bool {
    let trimmed = url.trim();
    let lower = trimmed.to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let hostport = authority.rsplit('@').next().unwrap_or("");
    let host = if let Some(after_open) = hostport.strip_prefix('[') {
        after_open.split(']').next().unwrap_or("")
    } else {
        hostport.split(':').next().unwrap_or("")
    };
    if host == "localhost" || host == "::1" {
        return true;
    }
    match host.parse::<std::net::Ipv4Addr>() {
        Ok(ip) => ip.is_loopback() || ip.is_private() || ip.is_link_local(),
        Err(_) => false,
    }
}

pub fn validate_http_url(url: &str, label: &str) -> Result<String, String> {
    let trimmed = url.trim();
    let lower = trimmed.to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return Err(format!("invalid {label}: must start with http:// or https://"));
    }
    if trimmed.contains('\r') || trimmed.contains('\n') || trimmed.chars().any(|c| c.is_whitespace()) {
        return Err(format!("invalid {label}: contains whitespace/control chars"));
    }
    Ok(trimmed.to_string())
}

pub fn parse_content_range(hdr: &str) -> Result<(u64, u64, Option<u64>), String> {
    let s = hdr.trim();
    let rest = s
        .strip_prefix("bytes ")
        .or_else(|| s.strip_prefix("BYTES "))
        .ok_or_else(|| format!("invalid Content-Range: {hdr:?}"))?;
    let (span, total_s) = rest
        .trim()
        .split_once('/')
        .ok_or_else(|| format!("invalid Content-Range: {hdr:?}"))?;
    let (start_s, end_s) = span
        .split_once('-')
        .ok_or_else(|| format!("invalid Content-Range: {hdr:?}"))?;
    let start: u64 = start_s
        .parse()
        .map_err(|_| format!("invalid Content-Range start: {hdr:?}"))?;
    let end: u64 = end_s
        .parse()
        .map_err(|_| format!("invalid Content-Range end: {hdr:?}"))?;
    let total = if total_s.trim() == "*" {
        None
    } else {
        Some(
            total_s
                .trim()
                .parse::<u64>()
                .map_err(|_| format!("invalid Content-Range total: {hdr:?}"))?,
        )
    };
    if end < start || total.is_some_and(|t| end >= t) {
        return Err(format!("out-of-bounds Content-Range: {hdr:?}"));
    }
    Ok((start, end, total))
}

#[inline]
fn is_auth_refresh_status(status: u16, body: &[u8]) -> bool {
    if status == 401 || status == 403 {
        return true;
    }
    if status == 502 {
        return body.windows(8).any(|w| w == b"HTTP 403" || w == b"HTTP 401")
            || body.windows(12).any(|w| w == b"ExpiredToken");
    }
    false
}

#[derive(Deserialize)]
struct PresignResp {
    #[serde(default, alias = "pullThroughUrl")]
    pull_through_url: String,
    #[serde(default, alias = "cacheUrl")]
    cache_url: String,
    #[serde(default)]
    url: String,
    #[serde(default, alias = "s3Url")]
    s3_url: String,
    #[serde(default, alias = "fallbackUrl")]
    fallback_url: String,
}

#[derive(Clone)]
pub struct LayerRegistry {
    client: reqwest::Client,
    local_client: reqwest::Client,
    config_file: Option<String>,
    layers: Arc<RwLock<HashMap<String, LayerConfig>>>,
    refresh_locks: Arc<StdMutex<HashMap<String, Arc<AsyncMutex<()>>>>>,
    reload_pending: Arc<AtomicBool>,
}

impl LayerRegistry {
    pub fn new(initial: HashMap<String, LayerConfig>, config_file: Option<String>) -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .pool_max_idle_per_host(32)
            .tcp_nodelay(true)
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(25))
            .build()
            .map_err(|e| format!("reqwest client build failed: {e}"))?;
        // Short connect timeout for cluster-local blob-cache HTTP so cold-pod NetworkPolicy
        // SYN drops retry in 250 ms instead of sitting through Linux TCP_TIMEOUT_INIT (1 s).
        let local_client = reqwest::Client::builder()
            .pool_max_idle_per_host(32)
            .tcp_nodelay(true)
            .connect_timeout(Duration::from_millis(250))
            .timeout(Duration::from_secs(25))
            .build()
            .map_err(|e| format!("reqwest local client build failed: {e}"))?;
        let reg = Self {
            client,
            local_client,
            config_file,
            layers: Arc::new(RwLock::new(HashMap::new())),
            refresh_locks: Arc::new(StdMutex::new(HashMap::new())),
            reload_pending: Arc::new(AtomicBool::new(false)),
        };
        reg.apply_map(initial, false)?;
        Ok(reg)
    }

    pub fn mark_reload(&self) {
        self.reload_pending.store(true, Ordering::Release);
    }

    pub fn maybe_reload(&self) {
        if self.reload_pending.swap(false, Ordering::AcqRel) {
            let _ = self.reload_from_file();
        }
    }

    pub fn reload_from_file(&self) -> Result<(), String> {
        let Some(ref path) = self.config_file else {
            return Ok(());
        };
        if !Path::new(path).is_file() {
            return Ok(());
        }
        let raw = std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        let parsed: LayersFileConfig =
            serde_json::from_str(trimmed).map_err(|e| format!("parse {path}: {e}"))?;
        self.apply_map(parsed.layers, false)
    }

    pub fn apply_map(
        &self,
        incoming: HashMap<String, LayerConfig>,
        keep_existing: bool,
    ) -> Result<(), String> {
        let mut norm = HashMap::with_capacity(incoming.len());
        for (part, mut cfg) in incoming {
            if !valid_part_name(&part) {
                continue;
            }
            if !cfg.url.trim().is_empty() {
                cfg.url = validate_http_url(&cfg.url, "url")?;
            } else {
                cfg.url.clear();
            }
            if !cfg.fallback_url.trim().is_empty() {
                let fb = validate_http_url(&cfg.fallback_url, "fallback_url")?;
                cfg.fallback_url = if fb == cfg.url { String::new() } else { fb };
            } else {
                cfg.fallback_url.clear();
            }
            if !cfg.refresh_url.trim().is_empty() {
                cfg.refresh_url = validate_http_url(&cfg.refresh_url, "refresh_url")?;
            } else {
                cfg.refresh_url.clear();
            }
            cfg.refresh_token_file = cfg.refresh_token_file.trim().to_string();
            cfg.local_file = cfg.local_file.trim().to_string();
            norm.insert(part, cfg);
        }

        let snapshot = {
            let mut w = self.layers.write().unwrap();
            let mut rl = self.refresh_locks.lock().unwrap();
            let mut merged = if keep_existing {
                w.clone()
            } else {
                HashMap::new()
            };
            for (k, v) in norm {
                rl.entry(k.clone()).or_insert_with(|| Arc::new(AsyncMutex::new(())));
                merged.insert(k, v);
            }
            *w = merged.clone();
            merged
        };

        if let Some(ref path) = self.config_file {
            if keep_existing {
                let bytes = serde_json::to_vec(&LayersFileConfig { layers: snapshot })
                    .map_err(|e| format!("serialize layers config: {e}"))?;
                let _ = write_atomic_private(path, &bytes);
            }
        }
        Ok(())
    }

    pub fn get(&self, part: &str) -> Option<LayerConfig> {
        self.maybe_reload();
        self.layers.read().unwrap().get(part).cloned()
    }

    pub fn set_size(&self, part: &str, size_bytes: u64) {
        if size_bytes == 0 {
            return;
        }
        let mut w = self.layers.write().unwrap();
        if let Some(ent) = w.get_mut(part) {
            if ent.size_bytes == 0 {
                ent.size_bytes = size_bytes;
            }
        }
    }

    pub async fn refresh_layer(&self, part: &str, prev_url: &str) -> Result<LayerConfig, String> {
        let rlock = {
            let mut map = self.refresh_locks.lock().unwrap();
            map.entry(part.to_string())
                .or_insert_with(|| Arc::new(AsyncMutex::new(())))
                .clone()
        };
        let _guard = rlock.lock().await;
        let cur = self
            .get(part)
            .ok_or_else(|| format!("unknown layer {part:?}"))?;
        if !cur.url.is_empty() && cur.url != prev_url {
            return Ok(cur);
        }
        if cur.refresh_url.is_empty() || cur.refresh_token_file.is_empty() {
            return Err("no refresh_url or refresh_token_file configured".into());
        }
        let tok = tokio::fs::read_to_string(&cur.refresh_token_file)
            .await
            .map_err(|e| format!("read refresh token: {e}"))?;
        let tok = tok.trim();
        if tok.is_empty() {
            return Err("empty refresh token file".into());
        }
        let resp = self
            .client
            .get(&cur.refresh_url)
            .header("X-Sbx-Snapshot-Token", tok)
            .send()
            .await
            .map_err(|e| format!("refresh request failed: {e}"))?;
        let status = resp.status().as_u16();
        let body = resp
            .bytes()
            .await
            .map_err(|e| format!("refresh body read: {e}"))?;
        if status != 200 {
            return Err(format!("refresh URL returned HTTP {status}"));
        }
        let payload: PresignResp =
            serde_json::from_slice(&body).map_err(|e| format!("refresh JSON parse: {e}"))?;
        let primary = if cur.prefer_pull_through && !payload.pull_through_url.trim().is_empty() {
            payload.pull_through_url.trim()
        } else if !payload.cache_url.trim().is_empty() {
            payload.cache_url.trim()
        } else if !payload.pull_through_url.trim().is_empty() {
            payload.pull_through_url.trim()
        } else if !payload.url.trim().is_empty() {
            payload.url.trim()
        } else {
            payload.s3_url.trim()
        };
        if primary.is_empty() {
            return Err("refresh response contained no primary URL".into());
        }
        let primary = validate_http_url(primary, "refreshed primary")?;
        let fb_cand = if !payload.fallback_url.trim().is_empty() {
            payload.fallback_url.trim()
        } else if !payload.s3_url.trim().is_empty() && payload.s3_url.trim() != primary {
            payload.s3_url.trim()
        } else {
            ""
        };
        let fallback = if fb_cand.is_empty() {
            String::new()
        } else {
            let v = validate_http_url(fb_cand, "refreshed fallback")?;
            if v == primary {
                String::new()
            } else {
                v
            }
        };

        let mut w = self.layers.write().unwrap();
        if let Some(ent) = w.get_mut(part) {
            ent.url = primary;
            if !fallback.is_empty() {
                ent.fallback_url = fallback;
            }
            return Ok(ent.clone());
        }
        Err(format!("layer {part:?} removed during refresh"))
    }

    /// Perform an HTTP Range/HEAD request with automatic refresh + fallback failover.
    pub async fn fetch_range_raw(
        &self,
        part: &str,
        method_head: bool,
        range_header: Option<&str>,
    ) -> Result<(u16, Option<String>, Option<String>, Vec<u8>), String> {
        let cfg = self
            .get(part)
            .ok_or_else(|| format!("layer {part:?} not registered"))?;
        let mut targets: Vec<(String, bool)> = Vec::with_capacity(2);
        if !cfg.url.is_empty() {
            targets.push((cfg.url.clone(), true));
        }
        if !cfg.fallback_url.is_empty() && cfg.fallback_url != cfg.url {
            targets.push((cfg.fallback_url.clone(), false));
        }
        if targets.is_empty() {
            return Err(format!("layer {part:?} has no remote URL"));
        }

        let mut last_err = String::from("no backend URL succeeded");
        for (target_url, can_refresh) in targets {
            let mut cur_url = target_url;
            for refresh_try in 0..2 {
                let cluster_local = is_cluster_local_http(&cur_url);
                let max_conn_tries = if cluster_local { 4 } else { 1 };
                let mut sent_resp = None;
                for conn_try in 0..max_conn_tries {
                    let cli = if cluster_local && conn_try < 3 {
                        &self.local_client
                    } else {
                        &self.client
                    };
                    let req = if method_head {
                        cli.head(&cur_url)
                    } else {
                        cli.get(&cur_url)
                    };
                    let req = if let Some(rh) = range_header {
                        req.header(RANGE, rh)
                    } else {
                        req
                    };
                    let t_send = std::time::Instant::now();
                    match req.send().await {
                        Ok(r) => {
                            sent_resp = Some(r);
                            break;
                        }
                        Err(e) => {
                            let fast_retry = cluster_local
                                && conn_try < 3
                                && (e.is_connect()
                                    || (e.is_timeout() && t_send.elapsed() < Duration::from_secs(1)));
                            if fast_retry {
                                tokio::time::sleep(Duration::from_millis(20)).await;
                                continue;
                            }
                            last_err = format!("HTTP error: {e}");
                            break;
                        }
                    }
                }
                let Some(resp) = sent_resp else {
                    break;
                };
                let status = resp.status().as_u16();
                let cr = resp
                    .headers()
                    .get("content-range")
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string());
                let cl_hdr = resp
                    .headers()
                    .get("content-length")
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string());
                let etag = resp
                    .headers()
                    .get("etag")
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string());
                let body = if method_head {
                    Vec::new()
                } else {
                    let b = resp
                        .bytes()
                        .await
                        .map_err(|e| format!("HTTP read body: {e}"))?;
                    if b.len() > MAX_HTTP_BODY {
                        return Err(format!("HTTP body exceeds {MAX_HTTP_BODY} cap"));
                    }
                    b.to_vec()
                };

                if is_auth_refresh_status(status, &body)
                    && refresh_try == 0
                    && !cfg.refresh_url.is_empty()
                {
                    if let Ok(updated) = self.refresh_layer(part, &cur_url).await {
                        cur_url = if can_refresh || updated.fallback_url.is_empty() {
                            updated.url
                        } else {
                            updated.fallback_url
                        };
                        continue;
                    }
                }
                if status == 200 || status == 206 {
                    if let Some(ref cr_val) = cr {
                        if let Ok((_s, _e, Some(tot))) = parse_content_range(cr_val) {
                            self.set_size(part, tot);
                        }
                    } else if method_head && status == 200 {
                        if let Some(tot) = cl_hdr.as_deref().and_then(|s| s.trim().parse::<u64>().ok()) {
                            self.set_size(part, tot);
                        }
                    }
                    return Ok((status, cr.or(cl_hdr), etag, body));
                }
                last_err = format!("HTTP {status}");
                if status < 500 {
                    break;
                }
            }
        }
        Err(last_err)
    }

    pub async fn fetch_exact_range(
        &self,
        part: &str,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, String> {
        let cfg = self
            .get(part)
            .ok_or_else(|| format!("layer {part:?} not registered"))?;
        if !cfg.local_file.is_empty() {
            let path = cfg.local_file.clone();
            return tokio::task::spawn_blocking(move || {
                use std::os::unix::fs::FileExt;
                let f = std::fs::File::open(&path).map_err(|e| format!("open {path}: {e}"))?;
                let mut buf = vec![0u8; len];
                f.read_exact_at(&mut buf, offset)
                    .map_err(|e| format!("pread {path}@{offset}+{len}: {e}"))?;
                Ok(buf)
            })
            .await
            .map_err(|e| format!("local pread join: {e}"))?;
        }
        if len == 0 {
            return Ok(Vec::new());
        }
        let end = offset + (len as u64) - 1;
        let range = format!("bytes={offset}-{end}");
        let (status, cr, _etag, mut body) = self.fetch_range_raw(part, false, Some(&range)).await?;
        if status == 200 {
            let start = offset as usize;
            if start + len > body.len() {
                return Err(format!("short HTTP 200 body for {range}: {}", body.len()));
            }
            return Ok(body.drain(start..start + len).collect());
        }
        if let Some(ref cr_val) = cr {
            let (s, e, _tot) = parse_content_range(cr_val)?;
            if s != offset || e != end || body.len() != len {
                return Err(format!(
                    "range mismatch for {range}: got {s}-{e} len={}",
                    body.len()
                ));
            }
        } else if body.len() != len {
            return Err(format!(
                "short HTTP 206 body for {range}: got {} != {len}",
                body.len()
            ));
        }
        Ok(body)
    }

    pub async fn extract_boot(
        &self,
        part: &str,
        toc_hint: u64,
    ) -> Result<(Vec<u8>, Option<Vec<u8>>, TocInfo, u32), String> {
        let cfg = self
            .get(part)
            .ok_or_else(|| format!("layer {part:?} not registered"))?;
        let hint = if toc_hint > 0 {
            (toc_hint as usize).saturating_add(4096).max(16384)
        } else {
            DEFAULT_TOC_HINT_BYTES
        };

        if !cfg.local_file.is_empty() {
            let path = cfg.local_file.clone();
            return tokio::task::spawn_blocking(move || {
                use std::os::unix::fs::FileExt;
                let f = std::fs::File::open(&path).map_err(|e| format!("open {path}: {e}"))?;
                let total = f.metadata().map_err(|e| format!("stat {path}: {e}"))?.len();
                let sz1 = (total as usize).min(hint);
                let mut tail1 = vec![0u8; sz1];
                let start1 = total - sz1 as u64;
                f.read_exact_at(&mut tail1, start1)
                    .map_err(|e| format!("read tail {path}: {e}"))?;
                match extract_boot_and_meta(&tail1, start1, total) {
                    Ok((boot, meta, toc)) => Ok((boot, meta, toc, 1)),
                    Err(TailError::NeedMoreTail(need)) => {
                        let sz2 = (total as usize).min((need + 4096).max(sz1 * 2));
                        let mut tail2 = vec![0u8; sz2];
                        let start2 = total - sz2 as u64;
                        f.read_exact_at(&mut tail2, start2)
                            .map_err(|e| format!("read tail2 {path}: {e}"))?;
                        let (boot, meta, toc) = extract_boot_and_meta(&tail2, start2, total)
                            .map_err(|e| e.to_string())?;
                        Ok((boot, meta, toc, 2))
                    }
                    Err(e) => Err(e.to_string()),
                }
            })
            .await
            .map_err(|e| format!("local extract join: {e}"))?;
        }

        let range1 = format!("bytes=-{hint}");
        let (st1, cr1, _et1, tail1) = self.fetch_range_raw(part, false, Some(&range1)).await?;
        let (total_size, tail1_start) = if st1 == 200 {
            (tail1.len() as u64, 0u64)
        } else {
            let cr_s = cr1.as_deref().ok_or("missing Content-Range on suffix GET")?;
            let (s, e, tot) = parse_content_range(cr_s)?;
            let tot = tot.ok_or("missing total in Content-Range on suffix GET")?;
            if (e - s + 1) as usize != tail1.len() {
                return Err("suffix Content-Range length mismatch".into());
            }
            (tot, s)
        };
        self.set_size(part, total_size);

        match extract_boot_and_meta(&tail1, tail1_start, total_size) {
            Ok((boot, meta, toc)) => Ok((boot, meta, toc, 1)),
            Err(TailError::NeedMoreTail(need)) => {
                if tail1_start == 0 {
                    return Err("truncated tail on full response".into());
                }
                let want = (total_size).min(((need + 4096).max(hint * 2)) as u64);
                let start2 = total_size.saturating_sub(want);
                let end2 = tail1_start - 1;
                let range2 = format!("bytes={start2}-{end2}");
                let (st2, _cr2, _et2, mut prefix) =
                    self.fetch_range_raw(part, false, Some(&range2)).await?;
                let (full_tail, full_start) = if st2 == 200 {
                    (prefix, 0u64)
                } else {
                    if prefix.len() as u64 != (end2 - start2 + 1) {
                        return Err("follow-up tail range length mismatch".into());
                    }
                    prefix.extend_from_slice(&tail1);
                    (prefix, start2)
                };
                let (boot, meta, toc) = extract_boot_and_meta(&full_tail, full_start, total_size)
                    .map_err(|e| e.to_string())?;
                Ok((boot, meta, toc, 2))
            }
            Err(e) => Err(e.to_string()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct CacheKey {
    layer_id: u32,
    blob_idx: u32,
    fetch_offset: u64,
}

struct ByteLru {
    map: LruCache<CacheKey, Arc<Vec<u8>>>,
    cur_bytes: usize,
    max_bytes: usize,
}

impl ByteLru {
    fn new(max_bytes: usize) -> Self {
        Self {
            map: LruCache::new(NonZeroUsize::new(16384).unwrap()),
            cur_bytes: 0,
            max_bytes: max_bytes.max(1024 * 1024),
        }
    }

    fn contains(&self, key: &CacheKey) -> bool {
        self.map.contains(key)
    }

    fn get(&mut self, key: &CacheKey) -> Option<Arc<Vec<u8>>> {
        self.map.get(key).cloned()
    }

    fn insert(&mut self, key: CacheKey, val: Arc<Vec<u8>>) {
        let len = val.len();
        if len > self.max_bytes {
            return;
        }
        if let Some(old) = self.map.put(key, val) {
            self.cur_bytes = self.cur_bytes.saturating_sub(old.len());
        }
        self.cur_bytes += len;
        while self.cur_bytes > self.max_bytes {
            if let Some((_, evicted)) = self.map.pop_lru() {
                self.cur_bytes = self.cur_bytes.saturating_sub(evicted.len());
            } else {
                break;
            }
        }
    }
}

#[derive(Clone)]
enum InflightOutcome {
    Ready(Arc<Vec<u8>>),
    Err(String),
    PrefetchRetry,
}

type InflightWaiter = watch::Receiver<Option<InflightOutcome>>;

struct PendingInflightGuard {
    inflight: Arc<StdMutex<HashMap<CacheKey, InflightWaiter>>>,
    pending: Vec<(CacheKey, watch::Sender<Option<InflightOutcome>>)>,
}

impl PendingInflightGuard {
    fn resolve(&mut self, key: &CacheKey, outcome: InflightOutcome) {
        if let Some(pos) = self.pending.iter().position(|(k, _)| k == key) {
            let (k, tx) = self.pending.swap_remove(pos);
            self.inflight.lock().unwrap().remove(&k);
            let _ = tx.send(Some(outcome));
        }
    }
}

impl Drop for PendingInflightGuard {
    fn drop(&mut self) {
        if self.pending.is_empty() {
            return;
        }
        let mut inf = self.inflight.lock().unwrap();
        for (k, tx) in self.pending.drain(..) {
            inf.remove(&k);
            let _ = tx.send(Some(InflightOutcome::PrefetchRetry));
        }
    }
}

#[derive(Clone)]
pub struct ChunkFetcher {
    registry: LayerRegistry,
    cache: Arc<StdMutex<ByteLru>>,
    inflight: Arc<StdMutex<HashMap<CacheKey, InflightWaiter>>>,
}

impl ChunkFetcher {
    pub fn new(registry: LayerRegistry, cache_mb: usize) -> Self {
        Self {
            registry,
            cache: Arc::new(StdMutex::new(ByteLru::new(cache_mb * 1024 * 1024))),
            inflight: Arc::new(StdMutex::new(HashMap::new())),
        }
    }

    pub async fn get_decompressed_block(
        &self,
        layer_id: u32,
        part_name: &str,
        blob_idx: u32,
        fetch_offset: u64,
        fetch_size: u32,
        uncomp_len: usize,
        comp_algo: CompAlgo,
        compressed: bool,
    ) -> Result<Arc<Vec<u8>>, String> {
        let key = CacheKey {
            layer_id,
            blob_idx,
            fetch_offset,
        };
        enum Role {
            Wait(InflightWaiter),
            Leader(watch::Sender<Option<InflightOutcome>>),
        }

        let tx = loop {
            if let Some(hit) = self.cache.lock().unwrap().get(&key) {
                return Ok(hit);
            }

            let role = {
                let mut inf = self.inflight.lock().unwrap();
                if let Some(rx) = inf.get(&key) {
                    Role::Wait(rx.clone())
                } else {
                    let (tx, rx) = watch::channel(None);
                    inf.insert(key, rx);
                    Role::Leader(tx)
                }
            };

            match role {
                Role::Wait(mut rx) => {
                    let retry = loop {
                        if let Some(outcome) = rx.borrow().clone() {
                            match outcome {
                                InflightOutcome::Ready(arc) => return Ok(arc),
                                InflightOutcome::Err(e) => return Err(e),
                                InflightOutcome::PrefetchRetry => break true,
                            }
                        }
                        if rx.changed().await.is_err() {
                            return Err("chunk singleflight sender dropped".into());
                        }
                    };
                    if retry {
                        continue;
                    }
                }
                Role::Leader(tx) => break tx,
            }
        };

        let mut guard = PendingInflightGuard {
            inflight: self.inflight.clone(),
            pending: vec![(key, tx)],
        };

        let res: Result<Arc<Vec<u8>>, String> = async {
            let raw = self
                .registry
                .fetch_exact_range(part_name, fetch_offset, fetch_size as usize)
                .await?;
            let decoded = decompress_block(raw, comp_algo, compressed, uncomp_len)?;
            let arc = Arc::new(decoded);
            self.cache.lock().unwrap().insert(key, arc.clone());
            Ok(arc)
        }
        .await;

        match &res {
            Ok(arc) => guard.resolve(&key, InflightOutcome::Ready(arc.clone())),
            Err(e) => guard.resolve(&key, InflightOutcome::Err(e.clone())),
        }
        res
    }

    /// Fetch boot-hot coalesced spans asynchronously right after `/mount-stack`, registering
    /// uncached blocks in `inflight` so concurrent NFS READs share the transfer (and retry if needed).
    pub fn spawn_prefetch_spans(
        &self,
        layer_id: u32,
        part_name: String,
        spans: Vec<PrefetchSpan>,
    ) {
        if spans.is_empty() {
            return;
        }
        if let Some(cfg) = self.registry.get(&part_name) {
            if !cfg.local_file.is_empty() {
                return;
            }
        }
        let fetcher = self.clone();
        tokio::spawn(async move {
            let t0 = std::time::Instant::now();
            let total_spans = spans.len();
            let mut join_set = tokio::task::JoinSet::new();
            let mut iter = spans.into_iter();
            let max_conc = 4usize;

            let launch_span = |fetcher: ChunkFetcher, part_name: String, span: PrefetchSpan| async move {
                let mut active: Vec<(CacheKey, PrefetchBlock)> = Vec::new();
                let mut guard = PendingInflightGuard {
                    inflight: fetcher.inflight.clone(),
                    pending: Vec::new(),
                };
                {
                    let cache_guard = fetcher.cache.lock().unwrap();
                    let mut inf = fetcher.inflight.lock().unwrap();
                    for blk in span.blocks {
                        let key = CacheKey {
                            layer_id,
                            blob_idx: blk.blob_index,
                            fetch_offset: blk.fetch_offset,
                        };
                        if cache_guard.contains(&key) || inf.contains_key(&key) {
                            continue;
                        }
                        let (tx, rx) = watch::channel(None);
                        inf.insert(key, rx);
                        guard.pending.push((key, tx));
                        active.push((key, blk));
                    }
                }
                if active.is_empty() {
                    return (0usize, 0u64);
                }

                let range_hdr = format!("bytes={}-{}", span.start, span.end);
                let Ok((status, cr, _etag, body)) = fetcher
                    .registry
                    .fetch_range_raw(&part_name, false, Some(&range_hdr))
                    .await
                else {
                    return (0usize, 0u64);
                };

                let base_off = if status == 200 {
                    0u64
                } else if let Some(ref cr_val) = cr {
                    match parse_content_range(cr_val) {
                        Ok((s, _e, _tot)) => s,
                        Err(_) => return (0usize, 0u64),
                    }
                } else {
                    span.start
                };

                let mut blocks_ok = 0usize;
                let mut bytes_ok = 0u64;
                for (key, blk) in active {
                    let Some(rel) = blk.fetch_offset.checked_sub(base_off) else {
                        guard.resolve(&key, InflightOutcome::PrefetchRetry);
                        continue;
                    };
                    let rel_u = rel as usize;
                    let len_u = blk.fetch_size as usize;
                    if rel_u.saturating_add(len_u) > body.len() {
                        guard.resolve(&key, InflightOutcome::PrefetchRetry);
                        continue;
                    }
                    let raw = body[rel_u..rel_u + len_u].to_vec();
                    match decompress_block(raw, blk.comp_algo, blk.compressed, blk.uncomp_chunk_len)
                    {
                        Ok(decoded) => {
                            let arc = Arc::new(decoded);
                            fetcher.cache.lock().unwrap().insert(key, arc.clone());
                            guard.resolve(&key, InflightOutcome::Ready(arc));
                            blocks_ok += 1;
                            bytes_ok += len_u as u64;
                        }
                        Err(_) => {
                            guard.resolve(&key, InflightOutcome::PrefetchRetry);
                        }
                    }
                }
                (blocks_ok, bytes_ok)
            };

            for _ in 0..max_conc {
                if let Some(sp) = iter.next() {
                    join_set.spawn(launch_span(fetcher.clone(), part_name.clone(), sp));
                } else {
                    break;
                }
            }

            let mut total_blocks = 0usize;
            let mut total_bytes = 0u64;
            while let Some(res) = join_set.join_next().await {
                if let Ok((b, by)) = res {
                    total_blocks += b;
                    total_bytes += by;
                }
                if let Some(sp) = iter.next() {
                    join_set.spawn(launch_span(fetcher.clone(), part_name.clone(), sp));
                }
            }

            crate::emit_timing(&format!(
                "sbx-timing: phase=nydus_prefetch part={part_name} spans={total_spans} blocks={total_blocks} bytes={total_bytes} ms={}",
                t0.elapsed().as_millis()
            ));
        });
    }
}

fn decompress_block(
    raw: Vec<u8>,
    comp_algo: CompAlgo,
    compressed: bool,
    expected_len: usize,
) -> Result<Vec<u8>, String> {
    if !compressed || comp_algo == CompAlgo::None {
        if raw.len() != expected_len {
            return Err(format!(
                "uncompressed chunk size mismatch: {} != {expected_len}",
                raw.len()
            ));
        }
        return Ok(raw);
    }
    match comp_algo {
        CompAlgo::None => Ok(raw),
        CompAlgo::Zstd => {
            let mut dec =
                zstd::stream::Decoder::new(Cursor::new(&raw)).map_err(|e| format!("zstd: {e}"))?;
            let mut out = Vec::with_capacity(expected_len);
            dec.read_to_end(&mut out)
                .map_err(|e| format!("zstd decompress chunk: {e}"))?;
            if out.len() != expected_len {
                return Err(format!(
                    "chunk zstd decoded len {} != expected {expected_len}",
                    out.len()
                ));
            }
            Ok(out)
        }
        CompAlgo::Lz4Block => lz4_flex::block::decompress(&raw, expected_len)
            .map_err(|e| format!("lz4 decompress chunk: {e}")),
        CompAlgo::GZip => Err("GZip chunk compression unsupported".into()),
    }
}

pub fn write_atomic_private(path: &str, data: &[u8]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let abs = Path::new(path);
    if let Some(parent) = abs.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("mkdir parent: {e}"))?;
        }
    }
    let tmp = format!("{path}.tmp.{}", std::process::id());
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| format!("open {tmp}: {e}"))?;
    f.write_all(data).map_err(|e| format!("write {tmp}: {e}"))?;
    drop(f);
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("rename {tmp} -> {path}: {e}")
    })
}

/// Bind and spawn loopback HTTP/1.1 Range/HEAD proxy compatible with `nydus.py proxy`.
pub async fn spawn_loopback_proxy(reg: LayerRegistry) -> Result<u16, String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("bind loopback proxy: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("local_addr: {e}"))?
        .port();
    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((sock, _)) => {
                    let _ = sock.set_nodelay(true);
                    let r = reg.clone();
                    tokio::spawn(async move {
                        let _ = handle_proxy_conn(sock, r).await;
                    });
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        }
    });
    Ok(port)
}

async fn handle_proxy_conn(mut sock: TcpStream, reg: LayerRegistry) -> Result<(), String> {
    let (rd, mut wr) = sock.split();
    let mut reader = BufReader::new(rd);
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(());
        }
        let req_line = line.trim_end_matches(&['\r', '\n'][..]);
        if req_line.is_empty() {
            continue;
        }
        let mut parts_it = req_line.split_whitespace();
        let method = parts_it.next().unwrap_or("").to_string();
        let target = parts_it.next().unwrap_or("/").to_string();
        let mut range_hdr: Option<String> = None;
        let mut close_conn = false;
        let mut content_len: usize = 0;

        loop {
            line.clear();
            let hn = reader.read_line(&mut line).await.map_err(|e| e.to_string())?;
            if hn == 0 {
                return Ok(());
            }
            let h = line.trim_end_matches(&['\r', '\n'][..]);
            if h.is_empty() {
                break;
            }
            if let Some((k, v)) = h.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                let vt = v.trim();
                if kl == "range" {
                    range_hdr = Some(vt.to_string());
                } else if kl == "connection" && vt.eq_ignore_ascii_case("close") {
                    close_conn = true;
                } else if kl == "content-length" {
                    content_len = vt.parse::<usize>().unwrap_or(0);
                }
            }
        }
        if content_len > 0 {
            let mut discard = vec![0u8; content_len.min(1024 * 1024)];
            let _ = reader.read_exact(&mut discard).await;
        }

        let path_only = target.split('?').next().unwrap_or(&target).trim_start_matches('/');
        let part = path_only
            .strip_prefix("blobs/")
            .or_else(|| path_only.strip_prefix("layers/"))
            .unwrap_or(path_only);

        if !(method == "GET" || method == "HEAD") {
            let _ = send_http(&mut wr, 405, None, None, &[]).await;
        } else if !valid_part_name(part) || reg.get(part).is_none() {
            let _ = send_http(&mut wr, 404, None, None, &[]).await;
        } else if method == "HEAD" {
            let size = reg.get(part).map(|c| c.size_bytes).unwrap_or(0);
            if size > 0 {
                let _ = send_head(&mut wr, size).await;
            } else {
                match reg.fetch_range_raw(part, true, None).await {
                    Ok((st, cl, etag, _)) => {
                        let sz = cl.and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
                        let _ = send_head_status(&mut wr, st, sz, etag.as_deref()).await;
                    }
                    Err(_) => {
                        let _ = send_http(&mut wr, 502, None, None, &[]).await;
                    }
                }
            }
        } else {
            match reg.fetch_range_raw(part, false, range_hdr.as_deref()).await {
                Ok((st, cr, etag, body)) => {
                    let _ = send_http(&mut wr, st, cr.as_deref(), etag.as_deref(), &body).await;
                }
                Err(e) => {
                    let _ = send_http(&mut wr, 502, None, None, e.as_bytes()).await;
                }
            }
        }
        if close_conn {
            return Ok(());
        }
    }
}

async fn send_head<W: AsyncWriteExt + Unpin>(wr: &mut W, len: u64) -> Result<(), String> {
    send_head_status(wr, 200, len, None).await
}

async fn send_head_status<W: AsyncWriteExt + Unpin>(
    wr: &mut W,
    status: u16,
    len: u64,
    etag: Option<&str>,
) -> Result<(), String> {
    let reason = match status {
        200 => "OK",
        206 => "Partial Content",
        _ => "Error",
    };
    let mut hdr = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {len}\r\nAccept-Ranges: bytes\r\n"
    );
    if let Some(et) = etag {
        hdr.push_str(&format!("ETag: {et}\r\n"));
    }
    hdr.push_str("\r\n");
    wr.write_all(hdr.as_bytes()).await.map_err(|e| e.to_string())
}

async fn send_http<W: AsyncWriteExt + Unpin>(
    wr: &mut W,
    status: u16,
    content_range: Option<&str>,
    etag: Option<&str>,
    body: &[u8],
) -> Result<(), String> {
    let reason = match status {
        200 => "OK",
        206 => "Partial Content",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Bad Gateway",
    };
    let mut hdr = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\n",
        body.len()
    );
    if let Some(cr) = content_range {
        if status == 206 {
            hdr.push_str(&format!("Content-Range: {cr}\r\n"));
        }
    }
    if let Some(et) = etag {
        hdr.push_str(&format!("ETag: {et}\r\n"));
    }
    hdr.push_str("\r\n");
    wr.write_all(hdr.as_bytes()).await.map_err(|e| e.to_string())?;
    if !body.is_empty() {
        wr.write_all(body).await.map_err(|e| e.to_string())?;
    }
    Ok(())
}
