//! Async HTTP Range + local-file chunk fetcher, URL refresh/failover registry,
//! per-chunk singleflight deduplication, and byte-bounded LRU cache.

use crate::rafs::{decompress_bytes_capped, BlockRef, ChunkPlan, CompAlgo, PrefetchSpan, RafsImage, MAX_CHUNK_UNCOMP_BYTES};
use crate::toc::{extract_boot_and_meta, TailError, TocInfo, DEFAULT_TOC_HINT_BYTES};
use lru::LruCache;
use reqwest::header::RANGE;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::{watch, Mutex as AsyncMutex, Semaphore};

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
        && part != "."
        && part != ".."
        && part.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

pub(crate) fn is_cluster_local_http(url: &str) -> bool {
    let Some(rest) = url.trim().to_ascii_lowercase().strip_prefix("http://").map(str::to_string) else {
        return false;
    };
    let hostport = rest.split(['/', '?', '#']).next().unwrap_or("").rsplit('@').next().unwrap_or("");
    let host = hostport
        .strip_prefix('[')
        .and_then(|s| s.split(']').next())
        .unwrap_or_else(|| hostport.split(':').next().unwrap_or(""));
    if host == "localhost" || host == "::1" {
        return true;
    }
    host.parse::<std::net::Ipv4Addr>()
        .is_ok_and(|ip| ip.is_loopback() || ip.is_private() || ip.is_link_local())
}

pub fn validate_http_url(url: &str, label: &str) -> Result<String, String> {
    let trimmed = url.trim();
    let lower = trimmed.to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return Err(format!("invalid {label}: must start with http:// or https://"));
    }
    if trimmed.contains('\r') || trimmed.contains('\n') || trimmed.chars().any(char::is_whitespace) {
        return Err(format!("invalid {label}: contains whitespace/control chars"));
    }
    Ok(trimmed.to_string())
}

fn validate_opt_url(raw: &str, label: &str) -> Result<String, String> {
    if raw.trim().is_empty() { Ok(String::new()) } else { validate_http_url(raw, label) }
}

pub fn parse_content_range(hdr: &str) -> Result<(u64, u64, Option<u64>), String> {
    let s = hdr.trim();
    let rest = s
        .strip_prefix("bytes ")
        .or_else(|| s.strip_prefix("BYTES "))
        .ok_or_else(|| format!("invalid Content-Range: {hdr:?}"))?;
    let (span, total_s) = rest.trim().split_once('/')
        .ok_or_else(|| format!("invalid Content-Range: {hdr:?}"))?;
    let (start_s, end_s) = span.split_once('-')
        .ok_or_else(|| format!("invalid Content-Range: {hdr:?}"))?;
    let start: u64 = start_s.parse().map_err(|_| format!("invalid Content-Range start: {hdr:?}"))?;
    let end: u64 = end_s.parse().map_err(|_| format!("invalid Content-Range end: {hdr:?}"))?;
    let total = match total_s.trim() {
        "*" => None,
        t => Some(t.parse::<u64>().map_err(|_| format!("invalid Content-Range total: {hdr:?}"))?),
    };
    if end < start || total.is_some_and(|t| end >= t) {
        return Err(format!("out-of-bounds Content-Range: {hdr:?}"));
    }
    Ok((start, end, total))
}

#[inline]
fn is_auth_refresh_status(status: u16, body: &[u8]) -> bool {
    status == 401
        || status == 403
        || (status == 502
            && (body.windows(8).any(|w| w == b"HTTP 403" || w == b"HTTP 401")
                || body.windows(12).any(|w| w == b"ExpiredToken")))
}

async fn read_body_capped(mut resp: reqwest::Response, cap: usize) -> Result<Vec<u8>, String> {
    if let Some(cl) = resp.content_length() {
        if cl > cap as u64 {
            return Err(format!("HTTP body Content-Length {cl} exceeds {cap} cap"));
        }
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| format!("HTTP read body: {e}"))? {
        if out.len().checked_add(chunk.len()).is_none_or(|n| n > cap) {
            return Err(format!("HTTP body exceeds {cap} cap"));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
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

fn build_http_client(connect_timeout: Duration, label: &str) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .pool_max_idle_per_host(32)
        .tcp_nodelay(true)
        .connect_timeout(connect_timeout)
        .timeout(Duration::from_secs(25))
        .build()
        .map_err(|e| format!("reqwest {label} client build failed: {e}"))
}

impl LayerRegistry {
    pub fn new(initial: HashMap<String, LayerConfig>, config_file: Option<String>) -> Result<Self, String> {
        // Short connect timeout for cluster-local blob-cache HTTP so cold-pod NetworkPolicy
        // SYN drops retry in 250 ms instead of sitting through Linux TCP_TIMEOUT_INIT (1 s).
        let reg = Self {
            client: build_http_client(Duration::from_secs(10), "")?,
            local_client: build_http_client(Duration::from_millis(250), "local")?,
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
        let Some(ref path) = self.config_file else { return Ok(()) };
        if !Path::new(path).is_file() {
            return Ok(());
        }
        let raw = std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        let parsed: LayersFileConfig = serde_json::from_str(trimmed).map_err(|e| format!("parse {path}: {e}"))?;
        self.apply_map(parsed.layers, false)
    }

    pub fn apply_map(&self, incoming: HashMap<String, LayerConfig>, keep_existing: bool) -> Result<(), String> {
        let mut norm = HashMap::with_capacity(incoming.len());
        for (part, mut cfg) in incoming {
            if !valid_part_name(&part) {
                continue;
            }
            cfg.url = validate_opt_url(&cfg.url, "url")?;
            let fb = validate_opt_url(&cfg.fallback_url, "fallback_url")?;
            cfg.fallback_url = if fb == cfg.url { String::new() } else { fb };
            cfg.refresh_url = validate_opt_url(&cfg.refresh_url, "refresh_url")?;
            cfg.refresh_token_file = cfg.refresh_token_file.trim().to_string();
            cfg.local_file = cfg.local_file.trim().to_string();
            norm.insert(part, cfg);
        }

        let snapshot = {
            let mut w = self.layers.write().unwrap();
            let mut rl = self.refresh_locks.lock().unwrap();
            let mut merged = if keep_existing { w.clone() } else { HashMap::new() };
            for (k, v) in norm {
                rl.entry(k.clone()).or_insert_with(|| Arc::new(AsyncMutex::new(())));
                merged.insert(k, v);
            }
            *w = merged.clone();
            merged
        };

        if let Some(ref path) = self.config_file.as_ref().filter(|_| keep_existing) {
            let bytes = serde_json::to_vec(&LayersFileConfig { layers: snapshot })
                .map_err(|e| format!("serialize layers config: {e}"))?;
            let _ = write_atomic(path, &bytes, Some(0o600));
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
        if let Some(ent) = self.layers.write().unwrap().get_mut(part).filter(|e| e.size_bytes == 0) {
            ent.size_bytes = size_bytes;
        }
    }

    pub async fn refresh_layer(&self, part: &str, prev_url: &str) -> Result<LayerConfig, String> {
        let rlock = self.refresh_locks.lock().unwrap()
            .entry(part.to_string())
            .or_insert_with(|| Arc::new(AsyncMutex::new(())))
            .clone();
        let _guard = rlock.lock().await;
        let cur = self.get(part).ok_or_else(|| format!("unknown layer {part:?}"))?;
        if !cur.url.is_empty() && cur.url != prev_url && cur.fallback_url != prev_url {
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
        let resp = self.client.get(&cur.refresh_url)
            .header("X-Sbx-Snapshot-Token", tok)
            .send().await.map_err(|e| format!("refresh request failed: {e}"))?;
        let status = resp.status().as_u16();
        let body = read_body_capped(resp, 1024 * 1024).await.map_err(|e| format!("refresh body read: {e}"))?;
        if status != 200 {
            return Err(format!("refresh URL returned HTTP {status}"));
        }
        let p: PresignResp = serde_json::from_slice(&body).map_err(|e| format!("refresh JSON parse: {e}"))?;
        let preferred_pt = cur.prefer_pull_through.then_some(p.pull_through_url.as_str()).unwrap_or("");
        let primary = [preferred_pt, &p.cache_url, &p.pull_through_url, &p.url, &p.s3_url]
            .into_iter()
            .map(str::trim)
            .find(|s| !s.is_empty())
            .ok_or_else(|| "refresh response contained no primary URL".to_string())?;
        let primary = validate_http_url(primary, "refreshed primary")?;
        let fb_cand = [p.fallback_url.as_str(), p.s3_url.as_str(), p.url.as_str()]
            .into_iter()
            .map(str::trim)
            .find(|s| !s.is_empty() && *s != primary)
            .unwrap_or("");
        let fallback = if fb_cand.is_empty() { String::new() } else {
            let v = validate_http_url(fb_cand, "refreshed fallback")?;
            if v == primary { String::new() } else { v }
        };

        let mut w = self.layers.write().unwrap();
        let ent = w.get_mut(part).ok_or_else(|| format!("layer {part:?} removed during refresh"))?;
        ent.url = primary;
        if !fallback.is_empty() {
            ent.fallback_url = fallback;
        }
        Ok(ent.clone())
    }

    /// Perform an HTTP Range request with automatic refresh + fallback failover.
    pub async fn fetch_range_raw(
        &self,
        part: &str,
        range_header: Option<&str>,
    ) -> Result<(u16, Option<String>, Vec<u8>), String> {
        let cfg = self.get(part).ok_or_else(|| format!("layer {part:?} not registered"))?;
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
                    let cli = if cluster_local && conn_try < 3 { &self.local_client } else { &self.client };
                    let req = cli.get(&cur_url);
                    let req = if let Some(rh) = range_header { req.header(RANGE, rh) } else { req };
                    let t_send = std::time::Instant::now();
                    match req.send().await {
                        Ok(r) => {
                            sent_resp = Some(r);
                            break;
                        }
                        Err(e) => {
                            let fast_retry = cluster_local
                                && conn_try < 3
                                && (e.is_connect() || (e.is_timeout() && t_send.elapsed() < Duration::from_secs(1)));
                            if fast_retry {
                                tokio::time::sleep(Duration::from_millis(20)).await;
                                continue;
                            }
                            last_err = format!("HTTP error: {e}");
                            break;
                        }
                    }
                }
                let Some(resp) = sent_resp else { break };
                let status = resp.status().as_u16();
                let hdr = |name: &str| resp.headers().get(name).and_then(|v| v.to_str().ok()).map(str::to_string);
                let cr = hdr("content-range");
                let cl_hdr = hdr("content-length");
                let body = read_body_capped(resp, MAX_HTTP_BODY).await?;

                if is_auth_refresh_status(status, &body) && refresh_try == 0 && !cfg.refresh_url.is_empty() {
                    if let Ok(updated) = self.refresh_layer(part, &cur_url).await {
                        cur_url = if can_refresh || updated.fallback_url.is_empty() { updated.url } else { updated.fallback_url };
                        continue;
                    }
                }
                if status == 200 || status == 206 {
                    if let Some((_s, _e, Some(tot))) = cr.as_deref().and_then(|v| parse_content_range(v).ok()) {
                        self.set_size(part, tot);
                    }
                    return Ok((status, cr.or(cl_hdr), body));
                }
                last_err = format!("HTTP {status}");
                if status < 500 {
                    break;
                }
            }
        }
        Err(last_err)
    }

    /// One try at the bytes `start..=end`, for read-ahead: from the layer's first URL, and only an answer
    /// that is exactly that range. No refresh and no fallback: a reader that needs the bytes does those.
    async fn fetch_range_once(&self, part: &str, start: u64, end: u64) -> Option<Vec<u8>> {
        let url = self.get(part)?.url;
        if url.is_empty() {
            return None;
        }
        let cli = if is_cluster_local_http(&url) { &self.local_client } else { &self.client };
        let resp = cli.get(&url).header(RANGE, format!("bytes={start}-{end}")).send().await.ok()?;
        if resp.status().as_u16() != 206 {
            return None;
        }
        let (s, e, _) = parse_content_range(resp.headers().get("content-range")?.to_str().ok()?).ok()?;
        let len = usize::try_from(end - start + 1).ok()?;
        if (s, e) != (start, end) {
            return None;
        }
        read_body_capped(resp, len).await.ok().filter(|b| b.len() == len)
    }

    pub async fn fetch_exact_range(&self, part: &str, offset: u64, len: usize) -> Result<Vec<u8>, String> {
        let cfg = self.get(part).ok_or_else(|| format!("layer {part:?} not registered"))?;
        if !cfg.local_file.is_empty() {
            let path = cfg.local_file;
            return tokio::task::spawn_blocking(move || {
                let f = std::fs::File::open(&path).map_err(|e| format!("open {path}: {e}"))?;
                let mut buf = vec![0u8; len];
                f.read_exact_at(&mut buf, offset).map_err(|e| format!("pread {path}@{offset}+{len}: {e}"))?;
                Ok(buf)
            })
            .await
            .map_err(|e| format!("local pread join: {e}"))?;
        }
        if len == 0 {
            return Ok(Vec::new());
        }
        let end = offset.checked_add((len as u64).checked_sub(1).unwrap_or(0))
            .ok_or_else(|| format!("range end overflow for {offset}+{len}"))?;
        let range = format!("bytes={offset}-{end}");
        let (status, cr, mut body) = self.fetch_range_raw(part, Some(&range)).await?;
        if status == 200 {
            let start = usize::try_from(offset).map_err(|_| format!("range start overflow: {offset}"))?;
            let end_idx = start.checked_add(len).filter(|&e| e <= body.len())
                .ok_or_else(|| format!("short HTTP 200 body for {range}: {}", body.len()))?;
            return Ok(body.drain(start..end_idx).collect());
        }
        if let Some(ref cr_val) = cr {
            let (s, e, _tot) = parse_content_range(cr_val)?;
            if s != offset || e != end || body.len() != len {
                return Err(format!("range mismatch for {range}: got {s}-{e} len={}", body.len()));
            }
        } else if body.len() != len {
            return Err(format!("short HTTP 206 body for {range}: got {} != {len}", body.len()));
        }
        Ok(body)
    }

    pub async fn extract_boot(
        &self,
        part: &str,
        toc_hint: u64,
    ) -> Result<(Vec<u8>, Option<Vec<u8>>, TocInfo, u32), String> {
        let cfg = self.get(part).ok_or_else(|| format!("layer {part:?} not registered"))?;
        let hint = if toc_hint > 0 { (toc_hint as usize).saturating_add(4096).max(16384) } else { DEFAULT_TOC_HINT_BYTES };

        if !cfg.local_file.is_empty() {
            let path = cfg.local_file;
            return tokio::task::spawn_blocking(move || {
                let f = std::fs::File::open(&path).map_err(|e| format!("open {path}: {e}"))?;
                let total = f.metadata().map_err(|e| format!("stat {path}: {e}"))?.len();
                let read_tail = |want: usize| -> Result<(Vec<u8>, u64), String> {
                    let sz = (total as usize).min(want);
                    let start = total - sz as u64;
                    let mut buf = vec![0u8; sz];
                    f.read_exact_at(&mut buf, start).map_err(|e| format!("read tail {path}: {e}"))?;
                    Ok((buf, start))
                };
                let (tail1, start1) = read_tail(hint)?;
                match extract_boot_and_meta(&tail1, start1, total) {
                    Ok((b, m, t)) => Ok((b, m, t, 1)),
                    Err(TailError::NeedMoreTail(need)) => {
                        let (tail2, start2) = read_tail((need + 4096).max(tail1.len() * 2))?;
                        let (b, m, t) = extract_boot_and_meta(&tail2, start2, total).map_err(|e| e.to_string())?;
                        Ok((b, m, t, 2))
                    }
                    Err(e) => Err(e.to_string()),
                }
            })
            .await
            .map_err(|e| format!("local extract join: {e}"))?;
        }

        let range1 = format!("bytes=-{hint}");
        let (st1, cr1, tail1) = self.fetch_range_raw(part, Some(&range1)).await?;
        let (total_size, tail1_start) = if st1 == 200 {
            (tail1.len() as u64, 0u64)
        } else {
            let (s, e, tot) = parse_content_range(cr1.as_deref().ok_or("missing Content-Range on suffix GET")?)?;
            let tot = tot.ok_or("missing total in Content-Range on suffix GET")?;
            if (e - s + 1) as usize != tail1.len() {
                return Err("suffix Content-Range length mismatch".into());
            }
            (tot, s)
        };
        self.set_size(part, total_size);

        match extract_boot_and_meta(&tail1, tail1_start, total_size) {
            Ok((b, m, t)) => Ok((b, m, t, 1)),
            Err(TailError::NeedMoreTail(need)) => {
                if tail1_start == 0 {
                    return Err("truncated tail on full response".into());
                }
                let start2 = total_size.saturating_sub(total_size.min(((need + 4096).max(hint * 2)) as u64));
                let end2 = tail1_start - 1;
                let (st2, _cr2, mut prefix) = self.fetch_range_raw(part, Some(&format!("bytes={start2}-{end2}"))).await?;
                let (full_tail, full_start) = if st2 == 200 {
                    (prefix, 0u64)
                } else {
                    if prefix.len() as u64 != (end2 - start2 + 1) {
                        return Err("follow-up tail range length mismatch".into());
                    }
                    prefix.extend_from_slice(&tail1);
                    (prefix, start2)
                };
                let (b, m, t) = extract_boot_and_meta(&full_tail, full_start, total_size).map_err(|e| e.to_string())?;
                Ok((b, m, t, 2))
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
            let Some((_, evicted)) = self.map.pop_lru() else { break };
            self.cur_bytes = self.cur_bytes.saturating_sub(evicted.len());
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

/// So much must be read in a row before anything is fetched ahead of the reader.
pub(crate) const AHEAD_AFTER_BYTES: u64 = 256 * 1024;
/// The most that is fetched ahead in a big file (its bytes), and in a tree of small ones (the pack's).
const AHEAD_FILE_BYTES: u64 = 8 * 1024 * 1024;
const AHEAD_TREE_BYTES: u64 = 1024 * 1024;
/// How many reads in a row are followed at once: with these all that is ahead of its readers fits in the
/// block cache.
const AHEAD_FILES: usize = 4;
const AHEAD_TREES: usize = 6;
/// What one GET of the read-ahead asks for, at most, and how many there are at once.
const AHEAD_GET_BYTES: u64 = 1024 * 1024;
const AHEAD_GETS: usize = 8;
/// A GET of the read-ahead ends after this, long before a reader's own would (25 s): whoever waits for
/// one that hangs then fetches its block by itself.
const AHEAD_TIMEOUT: Duration = Duration::from_secs(3);
/// One slower than this halves what is fetched ahead.
const AHEAD_SLOW: Duration = Duration::from_secs(1);
/// After one that failed nothing is fetched ahead for this long.
const AHEAD_PAUSE: Duration = Duration::from_secs(10);

/// Bytes read in a row: of one file, or of the pack.
struct Run {
    of: (u32, u64),
    /// Where they end, and how many they are.
    next: u64,
    bytes: u64,
    /// Up to where the read-ahead has fetched.
    ahead: u64,
}

impl Run {
    fn new(of: (u32, u64), off: u64) -> Self {
        Self { of, next: off, bytes: 0, ahead: 0 }
    }

    /// Whether the bytes `off..end` go on from here. Two reads sent at once arrive in either order.
    fn goes_on_with(&self, off: u64, end: u64) -> bool {
        let len = end - off;
        off <= self.next.saturating_add(len) && end.saturating_add(2 * len) >= self.next
    }
}

/// Which reads go on from one another, and how far ahead of them to fetch.
pub(crate) struct ReadAhead {
    /// The latest at the end.
    runs: Vec<Run>,
    max_runs: usize,
    /// Several runs in one thing are told apart by where they are; otherwise a jump ends its run.
    many: bool,
    max_bytes: u64,
    /// `max_bytes`, or less while the line is slow.
    bytes: u64,
    paused_until: Option<Instant>,
}

impl ReadAhead {
    pub(crate) fn in_files() -> Self {
        Self { runs: Vec::new(), max_runs: AHEAD_FILES, many: false, max_bytes: AHEAD_FILE_BYTES, bytes: AHEAD_FILE_BYTES, paused_until: None }
    }

    pub(crate) fn in_trees() -> Self {
        Self { runs: Vec::new(), max_runs: AHEAD_TREES, many: true, max_bytes: AHEAD_TREE_BYTES, bytes: AHEAD_TREE_BYTES, paused_until: None }
    }

    /// Note a read of the bytes `off..end` of something `size` long. Gives the part of it to fetch now, if
    /// any: never more than was read in a row before, and nothing for a read that goes on from no other.
    pub(crate) fn on_read(&mut self, of: (u32, u64), off: u64, end: u64, size: u64, now: Instant) -> Option<(u64, u64)> {
        let mut run = match self.runs.iter().position(|r| r.of == of && (!self.many || r.goes_on_with(off, end))) {
            Some(i) => self.runs.remove(i),
            None => {
                if self.runs.len() >= self.max_runs {
                    self.runs.remove(0);
                }
                Run::new(of, off)
            }
        };
        if !run.goes_on_with(off, end) {
            run = Run::new(of, off);
        }
        if end > run.next {
            run.bytes += end - run.next;
            run.next = end;
        }
        let want = self.wanted(&run, size, now);
        if let Some((_, to)) = want {
            run.ahead = to;
        }
        self.runs.push(run);
        want
    }

    /// The run that was told to fetch up to `to` got no further than `from`.
    fn not_fetched(&mut self, of: (u32, u64), to: u64, from: u64) {
        if let Some(run) = self.runs.iter_mut().find(|r| r.of == of && r.ahead == to) {
            run.ahead = from.min(to);
        }
    }

    fn is_paused(&self, now: Instant) -> bool {
        self.paused_until.is_some_and(|t| now < t)
    }

    fn wanted(&self, run: &Run, size: u64, now: Instant) -> Option<(u64, u64)> {
        if run.bytes < AHEAD_AFTER_BYTES || self.is_paused(now) {
            return None;
        }
        let window = run.bytes.min(self.bytes);
        let (from, to) = (run.ahead.max(run.next), run.next.saturating_add(window).min(size));
        // Not a little with each read: half of it at a time, or what is left.
        let worth = to > from && (to - from >= (window / 2).min(AHEAD_GET_BYTES) || to == size);
        worth.then_some((from, to))
    }

    pub(crate) fn on_fetched(&mut self, ok: bool, took: Duration, now: Instant) {
        if !ok {
            self.bytes = AHEAD_AFTER_BYTES;
            self.paused_until = Some(now + AHEAD_PAUSE);
        } else if took > AHEAD_SLOW {
            self.bytes = (self.bytes / 2).max(AHEAD_AFTER_BYTES);
        } else {
            self.bytes = (self.bytes * 2).min(self.max_bytes);
        }
    }
}

/// Neighbouring blocks as one span each, so that one GET brings them.
pub(crate) fn join_blocks(mut blocks: Vec<BlockRef>) -> Vec<PrefetchSpan> {
    blocks.retain(|b| b.fetch_size > 0 && u64::from(b.fetch_size) <= AHEAD_GET_BYTES);
    blocks.sort_by_key(|b| (b.blob_index, b.fetch_offset));
    blocks.dedup_by_key(|b| (b.blob_index, b.fetch_offset));
    let mut spans: Vec<PrefetchSpan> = Vec::new();
    for b in blocks {
        let end = b.fetch_offset + u64::from(b.fetch_size) - 1;
        match spans.last_mut() {
            Some(s) if s.end + 1 == b.fetch_offset && s.blocks[0].blob_index == b.blob_index && end - s.start < AHEAD_GET_BYTES => {
                s.end = end;
                s.blocks.push(b);
            }
            _ => spans.push(PrefetchSpan { start: b.fetch_offset, end, blocks: vec![b] }),
        }
    }
    spans
}

#[derive(Clone)]
pub struct ChunkFetcher {
    registry: LayerRegistry,
    cache: Arc<StdMutex<ByteLru>>,
    inflight: Arc<StdMutex<HashMap<CacheKey, InflightWaiter>>>,
    /// Of files, and of trees.
    ahead: Option<[Arc<StdMutex<ReadAhead>>; 2]>,
    ahead_gets: Arc<Semaphore>,
}

impl ChunkFetcher {
    pub fn new(registry: LayerRegistry, cache_mb: usize) -> Self {
        Self {
            registry,
            cache: Arc::new(StdMutex::new(ByteLru::new(cache_mb * 1024 * 1024))),
            inflight: Arc::new(StdMutex::new(HashMap::new())),
            ahead: prefetch_enabled().then(|| [ReadAhead::in_files(), ReadAhead::in_trees()].map(|a| Arc::new(StdMutex::new(a)))),
            ahead_gets: Arc::new(Semaphore::new(AHEAD_GETS)),
        }
    }

    #[cfg(test)]
    pub(crate) fn without_read_ahead(mut self) -> Self {
        self.ahead = None;
        self
    }

    fn decode_and_cache(&self, key: CacheKey, raw: Vec<u8>, blk: &BlockRef) -> Result<Arc<Vec<u8>>, String> {
        let algo = if blk.compressed { blk.comp_algo } else { CompAlgo::None };
        let decoded = decompress_bytes_capped(Cow::Owned(raw), algo, Some(blk.uncomp_chunk_len), MAX_CHUNK_UNCOMP_BYTES, "chunk")?;
        let arc = Arc::new(decoded);
        self.cache.lock().unwrap().insert(key, arc.clone());
        Ok(arc)
    }

    pub async fn get_decompressed_block(
        &self,
        layer_id: u32,
        part_name: &str,
        blk: &BlockRef,
    ) -> Result<Arc<Vec<u8>>, String> {
        let key = CacheKey { layer_id, blob_idx: blk.blob_index, fetch_offset: blk.fetch_offset };
        let tx = loop {
            if let Some(hit) = self.cache.lock().unwrap().map.get(&key).cloned() {
                return Ok(hit);
            }
            let waiter = {
                let mut inf = self.inflight.lock().unwrap();
                if let Some(rx) = inf.get(&key) {
                    Err(rx.clone())
                } else {
                    let (tx, rx) = watch::channel(None);
                    inf.insert(key, rx);
                    Ok(tx)
                }
            };
            match waiter {
                Ok(tx) => break tx,
                Err(mut rx) => loop {
                    if let Some(outcome) = rx.borrow().clone() {
                        match outcome {
                            InflightOutcome::Ready(arc) => return Ok(arc),
                            InflightOutcome::Err(e) => return Err(e),
                            InflightOutcome::PrefetchRetry => break,
                        }
                    }
                    if rx.changed().await.is_err() {
                        return Err("chunk singleflight sender dropped".into());
                    }
                },
            }
        };

        let mut guard = PendingInflightGuard { inflight: self.inflight.clone(), pending: vec![(key, tx)] };
        let res = async {
            let raw = self.registry.fetch_exact_range(part_name, blk.fetch_offset, blk.fetch_size as usize).await?;
            self.decode_and_cache(key, raw, blk)
        }.await;
        match &res {
            Ok(arc) => guard.resolve(&key, InflightOutcome::Ready(arc.clone())),
            Err(e) => guard.resolve(&key, InflightOutcome::Err(e.clone())),
        }
        res
    }

    /// The blocks that are neither here nor on their way, taken so that readers wait for them.
    fn claim(&self, layer_id: u32, blocks: Vec<BlockRef>) -> (PendingInflightGuard, Vec<(CacheKey, BlockRef)>) {
        let mut guard = PendingInflightGuard { inflight: self.inflight.clone(), pending: Vec::new() };
        let mut active = Vec::new();
        let cache = self.cache.lock().unwrap();
        let mut inf = self.inflight.lock().unwrap();
        for blk in blocks {
            let key = CacheKey { layer_id, blob_idx: blk.blob_index, fetch_offset: blk.fetch_offset };
            if cache.map.contains(&key) || inf.contains_key(&key) {
                continue;
            }
            let (tx, rx) = watch::channel(None);
            inf.insert(key, rx);
            guard.pending.push((key, tx));
            active.push((key, blk));
        }
        (guard, active)
    }

    /// Note a read of a file, and fetch what comes next when it goes on from the ones before: the next
    /// blocks of a big file, and for small ones those that follow in the pack, where files lie in the
    /// order of their paths. A block that could not be fetched ahead is one its reader fetches by itself,
    /// as if there were no read-ahead.
    pub fn read_ahead(&self, layer_id: u32, part: &str, img: &RafsImage, nid: u64, off: u64, plans: &[ChunkPlan]) {
        let Some([files, trees]) = &self.ahead else { return };
        let (Some(first), Some(last)) = (plans.first().map(|p| p.block), plans.last().map(|p| p.block)) else { return };
        let Ok(size) = img.inode_meta(nid).map(|m| m.size) else { return };
        let now = Instant::now();
        // Where the blocks of a file are in it; those of a tree go by their place in the pack.
        let mut places: Vec<(u64, u64)> = Vec::new();
        let (ahead, of, to, blocks) = if size > AHEAD_AFTER_BYTES {
            let of = (layer_id, nid);
            let end = off + plans.iter().map(|p| p.slice_len as u64).sum::<u64>();
            let Some((from, to)) = files.lock().unwrap().on_read(of, off, end, size, now) else { return };
            let Ok((next, _)) = img.file_chunk_plans(nid, from, (to - from) as u32) else { return };
            let mut at = from;
            for p in &next {
                places.push((p.block.fetch_offset, at));
                at += p.slice_len as u64;
            }
            (files, of, to, next.into_iter().map(|p| p.block).collect())
        } else {
            // Small files share blocks, and these lie apart from the blocks of one file.
            let shared = first.uncomp_chunk_len as u64 > size;
            let of = (layer_id, u64::from(first.blob_index) << 1 | u64::from(shared));
            let end = (last.fetch_offset + u64::from(last.fetch_size)).max(first.fetch_offset);
            let Some(blob) = img.blobs.get(first.blob_index as usize) else { return };
            let Some((from, to)) = trees.lock().unwrap().on_read(of, first.fetch_offset, end, blob.ci_offset, now) else { return };
            (trees, of, to, img.blocks_between(first.blob_index, from, to).to_vec())
        };
        let place_of = |start: u64| places.iter().find(|p| p.0 == start).map_or(start, |p| p.1);
        if self.registry.get(part).is_none_or(|c| !c.local_file.is_empty()) {
            return;
        }
        for span in join_blocks(blocks) {
            // Nothing waits for its turn: with all GETs busy this and what follows is left to the reader,
            // whose next read asks again for what is still ahead of it by then.
            let Ok(permit) = self.ahead_gets.clone().try_acquire_owned() else {
                ahead.lock().unwrap().not_fetched(of, to, place_of(span.start));
                return;
            };
            let (mut guard, active) = self.claim(layer_id, span.blocks);
            let (Some(first), Some(last)) = (active.first(), active.last()) else { continue };
            let (start, end) = (first.1.fetch_offset, last.1.fetch_offset + u64::from(last.1.fetch_size) - 1);
            let (me, part, ahead) = (self.clone(), part.to_string(), ahead.clone());
            tokio::spawn(async move {
                let _permit = permit;
                let t0 = Instant::now();
                let body = tokio::time::timeout(AHEAD_TIMEOUT, me.registry.fetch_range_once(&part, start, end)).await.ok().flatten();
                let mut ok = body.is_some();
                for (key, blk) in active {
                    let Some(body) = &body else { break };
                    let rel = (blk.fetch_offset - start) as usize;
                    let raw = body.get(rel..rel + blk.fetch_size as usize);
                    match raw.and_then(|r| me.decode_and_cache(key, r.to_vec(), &blk).ok()) {
                        Some(arc) => guard.resolve(&key, InflightOutcome::Ready(arc)),
                        None => ok = false,
                    }
                }
                ahead.lock().unwrap().on_fetched(ok, t0.elapsed(), Instant::now());
                // What is still in the guard goes back to its readers.
            });
        }
    }

    /// Fetch boot-hot coalesced spans asynchronously right after `/mount-stack`, registering
    /// uncached blocks in `inflight` so concurrent NFS READs share the transfer (and retry if needed).
    pub fn spawn_prefetch_spans(&self, layer_id: u32, part_name: String, spans: Vec<PrefetchSpan>) {
        if spans.is_empty() || self.registry.get(&part_name).is_some_and(|c| !c.local_file.is_empty()) {
            return;
        }
        let fetcher = self.clone();
        tokio::spawn(async move {
            let t0 = std::time::Instant::now();
            let total_spans = spans.len();
            let mut join_set = tokio::task::JoinSet::new();
            let mut iter = spans.into_iter();

            let launch_span = |fetcher: ChunkFetcher, part_name: String, span: PrefetchSpan| async move {
                let (mut guard, active) = fetcher.claim(layer_id, span.blocks);
                if active.is_empty() {
                    return (0usize, 0u64);
                }

                let Ok((status, cr, body)) = fetcher
                    .registry
                    .fetch_range_raw(&part_name, Some(&format!("bytes={}-{}", span.start, span.end)))
                    .await
                else {
                    return (0, 0);
                };
                let base_off = if status == 200 {
                    0u64
                } else if let Some(ref cr_val) = cr {
                    let Ok((s, _, _)) = parse_content_range(cr_val) else { return (0, 0) };
                    s
                } else {
                    span.start
                };

                let (mut blocks_ok, mut bytes_ok) = (0usize, 0u64);
                for (key, blk) in active {
                    let len_u = blk.fetch_size as usize;
                    let ok = blk.fetch_offset.checked_sub(base_off)
                        .map(|r| r as usize)
                        .filter(|&rel| rel.saturating_add(len_u) <= body.len())
                        .and_then(|rel| fetcher.decode_and_cache(key, body[rel..rel + len_u].to_vec(), &blk).ok());
                    match ok {
                        Some(arc) => {
                            guard.resolve(&key, InflightOutcome::Ready(arc));
                            blocks_ok += 1;
                            bytes_ok += len_u as u64;
                        }
                        None => guard.resolve(&key, InflightOutcome::PrefetchRetry),
                    }
                }
                (blocks_ok, bytes_ok)
            };

            for sp in iter.by_ref().take(4) {
                join_set.spawn(launch_span(fetcher.clone(), part_name.clone(), sp));
            }
            let (mut total_blocks, mut total_bytes) = (0usize, 0u64);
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
                "sbx-timing: phase=lazy_prefetch part={part_name} spans={total_spans} blocks={total_blocks} bytes={total_bytes} ms={}",
                t0.elapsed().as_millis()
            ));
        });
    }
}

/// `SBX_NFS_PREFETCH=0` turns off all fetching of what nobody has asked for yet.
pub fn prefetch_enabled() -> bool {
    std::env::var("SBX_NFS_PREFETCH").as_deref() != Ok("0")
}

pub fn write_atomic(path: &str, data: &[u8], mode: Option<u32>) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::io::AsRawFd;
    use std::time::{SystemTime, UNIX_EPOCH};
    let abs = Path::new(path);
    if let Some(parent) = abs.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|e| format!("mkdir parent: {e}"))?;
    }
    let eff_mode = mode.unwrap_or(0o600);
    for i in 0..16u64 {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        let tmp = format!("{path}.tmp.{}.{nanos:x}.{i}", std::process::id());
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true)
            .create_new(true)
            .mode(eff_mode)
            .custom_flags(libc::O_NOFOLLOW);
        let mut f = match opts.open(&tmp) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("open {tmp}: {e}")),
        };
        let write_res = (|| -> Result<(), String> {
            f.write_all(data).map_err(|e| format!("write {tmp}: {e}"))?;
            unsafe {
                libc::fchmod(f.as_raw_fd(), eff_mode as libc::mode_t);
            }
            drop(f);
            std::fs::rename(&tmp, path).map_err(|e| format!("rename {tmp} -> {path}: {e}"))
        })();
        if let Err(e) = write_res {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        return Ok(());
    }
    Err(format!("could not allocate temp file for {path}"))
}
