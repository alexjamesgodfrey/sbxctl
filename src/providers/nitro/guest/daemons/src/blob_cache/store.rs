use crate::blob_cache::auth::digest_for_key;
use crate::blob_cache::config::{
    log_line, now_unix_secs, BlobCacheConfig, PULL_THROUGH_TIMEOUT_SECS,
    UTIME_THROTTLE_SECS, WARM_CONCURRENCY, WARM_TIMEOUT_SECS,
};
use crate::blob_cache::sparse::SparseBlob;
use crate::blob_cache::upstream::{
    download_origin_to_temp, download_peer_to_temp, OriginConnPool,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io;
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{Notify, Semaphore};

#[derive(Debug)]
pub enum BlobError {
    Validation(String),
    PayloadTooLarge(String),
    InsufficientStorage(String),
    OriginHttp(u16, String),
    RangeUnsatisfiable(u64),
    ETagMismatch(String),
    Timeout(String),
    Io(io::Error),
    Other(String),
}

impl fmt::Display for BlobError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BlobError::Validation(s) => write!(f, "{s}"),
            BlobError::PayloadTooLarge(s) => write!(f, "{s}"),
            BlobError::InsufficientStorage(s) => write!(f, "{s}"),
            BlobError::OriginHttp(st, s) => write!(f, "HTTP {st}: {s}"),
            BlobError::RangeUnsatisfiable(t) => write!(f, "unsatisfiable range for total={t}"),
            BlobError::ETagMismatch(s) => write!(f, "{s}"),
            BlobError::Timeout(s) => write!(f, "{s}"),
            BlobError::Io(e) => write!(f, "{e}"),
            BlobError::Other(s) => write!(f, "{s}"),
        }
    }
}

pub fn pwrite_all(
    file: &fs::File,
    mut data: &[u8],
    mut offset: u64,
    store: Option<&Arc<BlobStore>>,
) -> Result<(), BlobError> {
    while !data.is_empty() {
        match file.write_at(data, offset) {
            Ok(0) => {
                return Err(BlobError::Io(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "short pwrite",
                )));
            }
            Ok(n) => {
                data = &data[n..];
                offset += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.raw_os_error() == Some(libc::ENOSPC) => {
                if let Some(st) = store {
                    if st.evict_for_enospc(data.len() as u64) {
                        continue;
                    }
                }
                return Err(BlobError::InsufficientStorage(format!(
                    "disk full during write: {e}"
                )));
            }
            Err(e) => return Err(BlobError::Io(e)),
        }
    }
    Ok(())
}

pub fn ftruncate_retry(
    file: &fs::File,
    total: u64,
    store: Option<&Arc<BlobStore>>,
) -> Result<(), BlobError> {
    loop {
        match file.set_len(total) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.raw_os_error() == Some(libc::ENOSPC) => {
                if let Some(st) = store {
                    if st.evict_for_enospc(total) {
                        continue;
                    }
                }
                return Err(BlobError::InsufficientStorage(format!(
                    "disk full during ftruncate: {e}"
                )));
            }
            Err(e) => return Err(BlobError::Io(e)),
        }
    }
}

pub fn touch_fd_now(file: &fs::File) {
    unsafe {
        let _ = libc::futimens(file.as_raw_fd(), std::ptr::null());
    }
}

pub fn unlink_sparse_files(data_path: &Path, meta_path: &Path) {
    if !data_path.as_os_str().is_empty() {
        let _ = fs::remove_file(data_path);
    }
    if !meta_path.as_os_str().is_empty() {
        let _ = fs::remove_file(meta_path);
    }
}

#[derive(Debug, Clone)]
pub struct BlobEntry {
    pub path: PathBuf,
    pub size: u64,
    pub seq: u64,
    pub last_utime: f64,
}

#[derive(Debug, Clone, Default)]
pub struct PinState {
    pub user: bool,
    pub pending_s3: bool,
}

impl PinState {
    pub fn is_empty(&self) -> bool {
        !self.user && !self.pending_s3
    }
    pub fn label(&self) -> &'static str {
        if self.pending_s3 {
            "pending_s3"
        } else if self.user {
            "user"
        } else {
            "0"
        }
    }
    pub fn to_vec(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.pending_s3 {
            out.push("pending_s3".to_string());
        }
        if self.user {
            out.push("user".to_string());
        }
        out
    }
}

pub struct InflightFetch {
    pub _key: String,
    pub notify: Notify,
    pub inner: Mutex<InflightResult>,
}

pub struct InflightResult {
    pub pin_kind: Option<String>,
    pub done: bool,
    pub ok: bool,
    pub status: u16,
    pub error: String,
    pub size: u64,
    pub source: String,
}

impl InflightFetch {
    pub fn new(key: String, pin_kind: Option<String>) -> Arc<Self> {
        Arc::new(Self {
            _key: key,
            notify: Notify::new(),
            inner: Mutex::new(InflightResult {
                pin_kind,
                done: false,
                ok: false,
                status: 502,
                error: String::new(),
                size: 0,
                source: String::new(),
            }),
        })
    }
}

pub struct SparseInitFlight {
    pub _key: String,
    pub notify: Notify,
    pub inner: Mutex<SparseInitResult>,
}

pub struct SparseInitResult {
    pub done: bool,
    pub ok: bool,
    pub status: u16,
    pub error: String,
    pub entry: Option<Arc<SparseBlob>>,
    pub source: String,
    pub unsatisfiable_total: Option<u64>,
}

impl SparseInitFlight {
    pub fn new(key: String) -> Arc<Self> {
        Arc::new(Self {
            _key: key,
            notify: Notify::new(),
            inner: Mutex::new(SparseInitResult {
                done: false,
                ok: false,
                status: 502,
                error: String::new(),
                entry: None,
                source: String::new(),
                unsatisfiable_total: None,
            }),
        })
    }
}

#[derive(Serialize, Deserialize)]
struct PinsFileDisk {
    version: Option<u32>,
    #[serde(default)]
    pins: HashMap<String, serde_json::Value>,
    #[serde(default, rename = "pendingS3Since")]
    pending_s3_since: HashMap<String, f64>,
}

#[derive(Serialize)]
struct PinsPayload {
    version: u32,
    pins: HashMap<String, Vec<String>>,
    #[serde(rename = "pendingS3Since")]
    pending_s3_since: HashMap<String, f64>,
}

pub struct StoreState {
    pub lru: HashMap<String, BlobEntry>,
    pub sparse: HashMap<String, Arc<SparseBlob>>,
    pub access_seq: u64,
    pub sparse_init: HashMap<String, Arc<SparseInitFlight>>,
    pub pins: HashMap<String, PinState>,
    pub pending_s3_since: HashMap<String, f64>,
    pub user_pin_seq: HashMap<String, u64>,
    pub user_pin_counter: u64,
    pub total_bytes: u64,
    pub reserved_bytes: u64,
    pub etags: HashMap<String, String>,
    pub inflight: HashMap<String, Arc<InflightFetch>>,
    pub warm_inflight: HashMap<String, Arc<InflightFetch>>,
    pub pins_gen: u64,
    pub pins_flushed_gen: u64,
    pub last_pins_error_errno: Option<i32>,
}

pub struct BlobStore {
    pub config: BlobCacheConfig,
    pub blobs_dir: PathBuf,
    pub sparse_dir: PathBuf,
    pub tmp_dir: PathBuf,
    pub pins_path: PathBuf,
    pub state: Mutex<StoreState>,
    pub pins_io_lock: tokio::sync::Mutex<()>,
    pub pins_notify: Notify,
    pub pending_s3_notify: Notify,
    pub warm_sem: Arc<Semaphore>,
    pub origin_pool: OriginConnPool,
    pub sparse_window_hits: AtomicU64,
    pub sparse_window_misses: AtomicU64,
    pub sparse_peer_hits: AtomicU64,
    pub sparse_origin_hits: AtomicU64,
    pub shutting_down: AtomicBool,
    pub pins_stop: AtomicBool,
    temp_seq: AtomicU64,
}

impl BlobStore {
    pub fn new(config: BlobCacheConfig) -> Arc<Self> {
        let blobs_dir = config.cache_dir.join("blobs");
        let sparse_dir = config.cache_dir.join("sparse");
        let tmp_dir = config.cache_dir.join("tmp");
        let pins_path = config.cache_dir.join("pins.json");

        let store = Arc::new(Self {
            config,
            blobs_dir,
            sparse_dir,
            tmp_dir,
            pins_path,
            state: Mutex::new(StoreState {
                lru: HashMap::new(),
                sparse: HashMap::new(),
                access_seq: 0,
                sparse_init: HashMap::new(),
                pins: HashMap::new(),
                pending_s3_since: HashMap::new(),
                user_pin_seq: HashMap::new(),
                user_pin_counter: 0,
                total_bytes: 0,
                reserved_bytes: 0,
                etags: HashMap::new(),
                inflight: HashMap::new(),
                warm_inflight: HashMap::new(),
                pins_gen: 0,
                pins_flushed_gen: 0,
                last_pins_error_errno: None,
            }),
            pins_io_lock: tokio::sync::Mutex::new(()),
            pins_notify: Notify::new(),
            pending_s3_notify: Notify::new(),
            warm_sem: Arc::new(Semaphore::new(WARM_CONCURRENCY)),
            origin_pool: OriginConnPool::new(),
            sparse_window_hits: AtomicU64::new(0),
            sparse_window_misses: AtomicU64::new(0),
            sparse_peer_hits: AtomicU64::new(0),
            sparse_origin_hits: AtomicU64::new(0),
            shutting_down: AtomicBool::new(false),
            pins_stop: AtomicBool::new(false),
            temp_seq: AtomicU64::new(0),
        });

        store.cleanup_tmp();
        store.load_pins();
        store.scan_existing();
        store
    }

    pub fn spawn_background_flusher(store: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let st = store.clone();
        tokio::spawn(async move {
            st.pin_flusher_loop().await;
        })
    }

    pub async fn ensure_startup_pins_flushed(&self) {
        let need = {
            let g = self.state.lock().unwrap();
            g.pins_gen > 0 && g.pins_flushed_gen < g.pins_gen
        };
        if need {
            let _ = self.flush_pins_sync().await;
        }
    }

    pub fn new_temp_path(&self) -> PathBuf {
        let seq = self.temp_seq.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        self.tmp_dir.join(format!("{pid}.{seq}.{ns:x}.tmp"))
    }

    pub fn dst_path(&self, digest: &str) -> PathBuf {
        let prefix = if digest.len() >= 2 { &digest[..2] } else { digest };
        self.blobs_dir.join(prefix).join(digest)
    }

    pub fn sparse_paths(&self, digest: &str) -> (PathBuf, PathBuf) {
        let prefix = if digest.len() >= 2 { &digest[..2] } else { digest };
        let dir = self.sparse_dir.join(prefix);
        (
            dir.join(format!("{digest}.data")),
            dir.join(format!("{digest}.meta")),
        )
    }

    fn cleanup_tmp(&self) {
        if let Ok(entries) = fs::read_dir(&self.tmp_dir) {
            for ent in entries.flatten() {
                if ent.file_type().map(|t| t.is_file()).unwrap_or(false) {
                    let _ = fs::remove_file(ent.path());
                }
            }
        }
        if let Ok(entries) = fs::read_dir(&self.config.cache_dir) {
            for ent in entries.flatten() {
                if let Some(name) = ent.file_name().to_str() {
                    if name.starts_with("pins.json.")
                        && name.ends_with(".tmp")
                        && ent.file_type().map(|t| t.is_file()).unwrap_or(false)
                    {
                        let _ = fs::remove_file(ent.path());
                    }
                }
            }
        }
        remove_sparse_tmps(&self.sparse_dir);
    }

    fn load_pins(&self) {
        if !self.pins_path.is_file() {
            return;
        }
        let raw_text = match fs::read_to_string(&self.pins_path) {
            Ok(t) => t,
            Err(e) => {
                log_line(&format!("pins.json load ignored: {e}"));
                return;
            }
        };
        let val: serde_json::Value = match serde_json::from_str(&raw_text) {
            Ok(v) => v,
            Err(e) => {
                log_line(&format!("pins.json load ignored: {e}"));
                return;
            }
        };
        let obj = match val.as_object() {
            Some(o) => o,
            None => return,
        };
        let (raw_pins_val, raw_since_val) = if obj.get("pins").and_then(|v| v.as_object()).is_some()
        {
            (obj.get("pins").unwrap(), obj.get("pendingS3Since"))
        } else {
            (&val, None)
        };
        let Some(raw_pins) = raw_pins_val.as_object() else {
            return;
        };
        let raw_since = raw_since_val.and_then(|v| v.as_object());
        let now = now_unix_secs();

        let mut st = self.state.lock().unwrap();
        for (digest, kinds_val) in raw_pins {
            if digest.is_empty() {
                continue;
            }
            let mut ps = PinState::default();
            match kinds_val {
                serde_json::Value::Array(arr) => {
                    for k in arr {
                        if let Some(ks) = k.as_str() {
                            match ks {
                                "user" => ps.user = true,
                                "pending_s3" => ps.pending_s3 = true,
                                _ => {}
                            }
                        }
                    }
                }
                serde_json::Value::String(ks) => match ks.as_str() {
                    "user" => ps.user = true,
                    "pending_s3" => ps.pending_s3 = true,
                    _ => {}
                },
                _ => {}
            }
            if !ps.is_empty() {
                if ps.user {
                    st.user_pin_counter += 1;
                    let c = st.user_pin_counter;
                    st.user_pin_seq.insert(digest.clone(), c);
                }
                if ps.pending_s3 {
                    let ts = raw_since
                        .and_then(|m| m.get(digest))
                        .and_then(|v| v.as_f64())
                        .filter(|&v| v > 0.0)
                        .unwrap_or(now);
                    st.pending_s3_since.insert(digest.clone(), ts);
                }
                st.pins.insert(digest.clone(), ps);
            }
        }
    }

    fn scan_existing(&self) {
        let mut found: Vec<(u128, String, PathBuf, u64)> = Vec::new();
        walk_blobs_dir(&self.blobs_dir, &mut found);
        found.sort_by_key(|item| item.0);

        let mut sparse_found: Vec<(u128, Arc<SparseBlob>)> = Vec::new();
        walk_sparse_dir(
            &self.sparse_dir,
            self.config.sparse_window_bytes,
            &mut sparse_found,
        );
        sparse_found.sort_by_key(|item| item.0);

        let mut st = self.state.lock().unwrap();
        for (_mtime, digest, path, size) in found {
            st.access_seq += 1;
            let seq = st.access_seq;
            st.lru.insert(
                digest,
                BlobEntry {
                    path,
                    size,
                    seq,
                    last_utime: 0.0,
                },
            );
            st.total_bytes += size;
        }
        for (_mtime, sp) in sparse_found {
            let digest = sp.digest.clone();
            if st.lru.contains_key(&digest) {
                unlink_sparse_files(&sp.data_path, &sp.meta_path);
                continue;
            }
            st.access_seq += 1;
            let cached = sp.cached_bytes();
            let seq = st.access_seq;
            sp.seq.store(seq, Ordering::Relaxed);
            st.sparse.insert(digest, sp);
            st.total_bytes += cached;
        }
        let stale_pin_digests: Vec<String> = st
            .pins
            .keys()
            .filter(|d| !st.lru.contains_key(*d))
            .cloned()
            .collect();
        let mut pruned = false;
        for d in stale_pin_digests {
            st.pins.remove(&d);
            st.pending_s3_since.remove(&d);
            st.user_pin_seq.remove(&d);
            pruned = true;
        }
        self.expire_stale_pending_s3_locked(&mut st);
        self.evict_locked(&mut st, 0);
        if pruned {
            self.mark_pins_dirty_locked(&mut st);
        }
    }

    pub fn mark_pins_dirty_locked(&self, st: &mut StoreState) -> u64 {
        st.pins_gen += 1;
        self.pins_notify.notify_waiters();
        st.pins_gen
    }

    fn snapshot_pins_if_dirty(&self, min_gen: Option<u64>) -> Option<(u64, PinsPayload)> {
        let st = self.state.lock().unwrap();
        if let Some(mg) = min_gen {
            if st.pins_flushed_gen >= mg {
                return None;
            }
        }
        if st.pins_flushed_gen >= st.pins_gen {
            return None;
        }
        let gen = st.pins_gen;
        let mut pins_map = HashMap::new();
        for (d, ps) in &st.pins {
            if !ps.is_empty() {
                pins_map.insert(d.clone(), ps.to_vec());
            }
        }
        let mut since_map = HashMap::new();
        for (d, &ts) in &st.pending_s3_since {
            if let Some(ps) = st.pins.get(d) {
                if ps.pending_s3 {
                    since_map.insert(d.clone(), ts);
                }
            }
        }
        Some((
            gen,
            PinsPayload {
                version: 2,
                pins: pins_map,
                pending_s3_since: since_map,
            },
        ))
    }

    fn write_pins_payload(&self, payload: &PinsPayload) -> Result<(), i32> {
        let seq = self.temp_seq.fetch_add(1, Ordering::Relaxed);
        write_pins_payload_sync(&self.config.cache_dir, &self.pins_path, seq, payload)
    }

    async fn flush_pins_once(&self, min_gen: Option<u64>) -> bool {
        let _io_guard = self.pins_io_lock.lock().await;
        let Some((gen, payload)) = self.snapshot_pins_if_dirty(min_gen) else {
            return false;
        };
        {
            let mut st = self.state.lock().unwrap();
            st.last_pins_error_errno = None;
        }
        let path_dir = self.config.cache_dir.clone();
        let pins_path = self.pins_path.clone();
        let tmp_seq = self.temp_seq.fetch_add(1, Ordering::Relaxed);
        let write_res = tokio::task::spawn_blocking(move || {
            write_pins_payload_sync(&path_dir, &pins_path, tmp_seq, &payload)
        })
        .await
        .unwrap_or(Err(libc::EIO));

        let ok = match write_res {
            Ok(()) => {
                let mut st = self.state.lock().unwrap();
                if gen > st.pins_flushed_gen {
                    st.pins_flushed_gen = gen;
                }
                st.last_pins_error_errno = None;
                self.pins_notify.notify_waiters();
                true
            }
            Err(errno) => {
                let mut st = self.state.lock().unwrap();
                st.last_pins_error_errno = Some(errno);
                self.pins_notify.notify_waiters();
                false
            }
        };
        ok
    }

    pub async fn ensure_pins_durable(&self, target_gen: u64) -> Result<(), Option<i32>> {
        if target_gen == 0 {
            return Ok(());
        }
        {
            let st = self.state.lock().unwrap();
            if st.pins_flushed_gen >= target_gen {
                return Ok(());
            }
        }
        let _ = self.flush_pins_once(Some(target_gen)).await;
        let st = self.state.lock().unwrap();
        if st.pins_flushed_gen >= target_gen {
            Ok(())
        } else {
            Err(st.last_pins_error_errno)
        }
    }

    pub async fn flush_pins_sync(&self) -> u64 {
        let target_gen = {
            let st = self.state.lock().unwrap();
            st.pins_gen
        };
        loop {
            {
                let st = self.state.lock().unwrap();
                if st.pins_flushed_gen >= target_gen {
                    return st.pins_flushed_gen;
                }
            }
            if !self.flush_pins_once(Some(target_gen)).await {
                let st = self.state.lock().unwrap();
                return st.pins_flushed_gen;
            }
        }
    }

    pub fn flush_pins_blocking(&self) {
        let _ = self
            .snapshot_pins_if_dirty(None)
            .map(|(gen, payload)| {
                if self.write_pins_payload(&payload).is_ok() {
                    let mut st = self.state.lock().unwrap();
                    if gen > st.pins_flushed_gen {
                        st.pins_flushed_gen = gen;
                    }
                }
            });
    }

    async fn pin_flusher_loop(&self) {
        loop {
            if self.pins_stop.load(Ordering::Relaxed) {
                return;
            }
            let dirty = {
                let st = self.state.lock().unwrap();
                st.pins_flushed_gen < st.pins_gen
            };
            if dirty {
                let ok = self.flush_pins_once(None).await;
                if !ok {
                    if self.pins_stop.load(Ordering::Relaxed) {
                        return;
                    }
                    let still_dirty = {
                        let st = self.state.lock().unwrap();
                        st.pins_flushed_gen < st.pins_gen
                    };
                    if still_dirty {
                        let _ = tokio::time::timeout(
                            Duration::from_millis(500),
                            self.pins_notify.notified(),
                        )
                        .await;
                    }
                }
                continue;
            }
            if self.pins_stop.load(Ordering::Relaxed) {
                return;
            }
            let _ = tokio::time::timeout(Duration::from_secs(1), self.pins_notify.notified()).await;
        }
    }

    pub fn expire_stale_pending_s3_locked(&self, st: &mut StoreState) -> usize {
        if self.config.pending_s3_ttl_seconds <= 0.0 || st.pending_s3_since.is_empty() {
            return 0;
        }
        let cur = now_unix_secs();
        let ttl = self.config.pending_s3_ttl_seconds;
        let expired: Vec<String> = st
            .pending_s3_since
            .iter()
            .filter(|(_, &since)| (cur - since) >= ttl)
            .map(|(d, _)| d.clone())
            .collect();
        if expired.is_empty() {
            return 0;
        }
        for digest in &expired {
            st.pending_s3_since.remove(digest);
            let mut remove_entry = false;
            if let Some(ps) = st.pins.get_mut(digest) {
                if ps.pending_s3 {
                    ps.pending_s3 = false;
                    let prefix = if digest.len() >= 16 { &digest[..16] } else { digest };
                    log_line(&format!("expired stale pending_s3 pin: {prefix}"));
                }
                if ps.is_empty() {
                    remove_entry = true;
                }
            }
            if remove_entry {
                st.pins.remove(digest);
            }
        }
        self.mark_pins_dirty_locked(st);
        self.pending_s3_notify.notify_waiters();
        expired.len()
    }

    fn pending_s3_count_locked(&self, st: &mut StoreState) -> usize {
        self.expire_stale_pending_s3_locked(st);
        st.lru
            .keys()
            .filter(|d| st.pins.get(*d).map(|p| p.pending_s3).unwrap_or(false))
            .count()
    }

    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::Acquire)
    }

    pub fn begin_shutdown(&self) -> usize {
        self.shutting_down.store(true, Ordering::Release);
        let mut st = self.state.lock().unwrap();
        self.pending_s3_notify.notify_waiters();
        self.pending_s3_count_locked(&mut st)
    }

    pub async fn wait_for_pending_s3_drain(&self) -> usize {
        let limit = Duration::from_secs_f64(self.config.drain_timeout_seconds);
        let deadline = Instant::now() + limit;
        loop {
            let left = {
                let mut st = self.state.lock().unwrap();
                self.pending_s3_count_locked(&mut st)
            };
            if left == 0 {
                return 0;
            }
            let now = Instant::now();
            if now >= deadline {
                return left;
            }
            let rem = deadline - now;
            let wait_step = rem.min(Duration::from_millis(500));
            let _ = tokio::time::timeout(wait_step, self.pending_s3_notify.notified()).await;
        }
    }

    pub fn evict_locked(&self, st: &mut StoreState, reserve: u64) {
        self.expire_stale_pending_s3_locked(st);
        if st.total_bytes.saturating_add(st.reserved_bytes).saturating_add(reserve)
            <= self.config.max_bytes
        {
            return;
        }
        let mut lru_cand: Vec<(u64, String, PathBuf, u64)> = st
            .lru
            .iter()
            .filter(|(d, _)| !st.pins.get(*d).map(|p| !p.is_empty()).unwrap_or(false))
            .map(|(d, ent)| (ent.seq, d.clone(), ent.path.clone(), ent.size))
            .collect();
        lru_cand.sort_unstable_by_key(|x| x.0);

        let mut sp_cand: Vec<(u64, String, Arc<SparseBlob>, u64)> = st
            .sparse
            .iter()
            .filter(|(d, sp)| {
                sp.active_ops.load(Ordering::Relaxed) == 0
                    && !st.pins.get(*d).map(|p| !p.is_empty()).unwrap_or(false)
            })
            .map(|(d, sp)| {
                (
                    sp.seq.load(Ordering::Relaxed),
                    d.clone(),
                    sp.clone(),
                    sp.cached_bytes(),
                )
            })
            .collect();
        sp_cand.sort_unstable_by_key(|x| x.0);

        let mut to_evict_lru = Vec::new();
        let mut to_evict_sparse = Vec::new();
        let mut freed: u64 = 0;
        let mut li = 0usize;
        let mut si = 0usize;
        let target_needed = st
            .total_bytes
            .saturating_add(st.reserved_bytes)
            .saturating_add(reserve)
            .saturating_sub(self.config.max_bytes);

        while freed < target_needed && (li < lru_cand.len() || si < sp_cand.len()) {
            let pick_sparse = if li >= lru_cand.len() {
                true
            } else if si < sp_cand.len() && sp_cand[si].0 < lru_cand[li].0 {
                true
            } else {
                false
            };
            if pick_sparse {
                let (_, d, sp, sz) = &sp_cand[si];
                to_evict_sparse.push((d.clone(), sp.clone(), *sz));
                freed += *sz;
                si += 1;
            } else {
                let (_, d, p, sz) = &lru_cand[li];
                to_evict_lru.push((d.clone(), p.clone(), *sz));
                freed += *sz;
                li += 1;
            }
        }

        for (digest, path, size) in to_evict_lru {
            st.lru.remove(&digest);
            st.etags.remove(&digest);
            st.total_bytes = st.total_bytes.saturating_sub(size);
            if let Err(e) = fs::remove_file(&path) {
                if e.kind() != io::ErrorKind::NotFound {
                    log_line(&format!("cache evict error: {} {e}", path.display()));
                }
            }
        }
        for (digest, sp, size) in to_evict_sparse {
            st.sparse.remove(&digest);
            st.total_bytes = st.total_bytes.saturating_sub(size);
            sp.mark_superseded_and_unlink();
        }
    }

    pub fn reserve_space(&self, needed_bytes: u64) -> u64 {
        if needed_bytes == 0 {
            return 0;
        }
        let mut st = self.state.lock().unwrap();
        self.evict_locked(&mut st, needed_bytes);
        st.reserved_bytes += needed_bytes;
        needed_bytes
    }

    pub fn reserve_sparse_space(&self, needed_bytes: u64) -> Result<u64, BlobError> {
        if needed_bytes == 0 {
            return Ok(0);
        }
        let mut st = self.state.lock().unwrap();
        self.evict_locked(&mut st, needed_bytes);
        if st.total_bytes.saturating_add(st.reserved_bytes).saturating_add(needed_bytes)
            > self.config.max_bytes
        {
            return Err(BlobError::InsufficientStorage(
                "cache full: pinned blobs cannot be evicted".to_string(),
            ));
        }
        st.reserved_bytes += needed_bytes;
        Ok(needed_bytes)
    }

    pub fn release_space(&self, reserved: u64) {
        if reserved == 0 {
            return;
        }
        let mut st = self.state.lock().unwrap();
        st.reserved_bytes = st.reserved_bytes.saturating_sub(reserved);
    }

    pub fn evict_for_enospc(&self, min_bytes: u64) -> bool {
        let min_b = min_bytes.max(1);
        let mut st = self.state.lock().unwrap();
        self.expire_stale_pending_s3_locked(&mut st);
        let mut lru_cand: Vec<(u64, String, PathBuf, u64)> = st
            .lru
            .iter()
            .filter(|(d, _)| !st.pins.get(*d).map(|p| !p.is_empty()).unwrap_or(false))
            .map(|(d, ent)| (ent.seq, d.clone(), ent.path.clone(), ent.size))
            .collect();
        lru_cand.sort_unstable_by_key(|x| x.0);

        let mut to_evict_lru = Vec::new();
        let mut to_evict_sparse = Vec::new();
        let mut freed = 0u64;
        for (_, d, p, sz) in lru_cand {
            to_evict_lru.push((d, p, sz));
            freed += sz;
            if freed >= min_b {
                break;
            }
        }
        if freed < min_b {
            let mut sp_cand: Vec<(u64, String, Arc<SparseBlob>, u64)> = st
                .sparse
                .iter()
                .filter(|(d, sp)| {
                    sp.active_ops.load(Ordering::Relaxed) == 0
                        && !st.pins.get(*d).map(|p| !p.is_empty()).unwrap_or(false)
                })
                .map(|(d, sp)| {
                    (
                        sp.seq.load(Ordering::Relaxed),
                        d.clone(),
                        sp.clone(),
                        sp.cached_bytes(),
                    )
                })
                .collect();
            sp_cand.sort_unstable_by_key(|x| x.0);
            for (_, d, sp, sz) in sp_cand {
                to_evict_sparse.push((d, sp, sz));
                freed += sz;
                if freed >= min_b {
                    break;
                }
            }
        }
        let evicted_any = !to_evict_lru.is_empty() || !to_evict_sparse.is_empty();
        for (digest, path, size) in to_evict_lru {
            st.lru.remove(&digest);
            st.etags.remove(&digest);
            st.total_bytes = st.total_bytes.saturating_sub(size);
            let _ = fs::remove_file(path);
        }
        for (digest, sp, size) in to_evict_sparse {
            st.sparse.remove(&digest);
            st.total_bytes = st.total_bytes.saturating_sub(size);
            sp.mark_superseded_and_unlink();
        }
        evicted_any
    }

    fn pinned_bytes_locked(&self, st: &StoreState, kind: &str) -> u64 {
        let mut total = 0u64;
        for (digest, ps) in &st.pins {
            let matches = match kind {
                "user" => ps.user,
                "pending_s3" => ps.pending_s3,
                _ => false,
            };
            if matches {
                if let Some(ent) = st.lru.get(digest) {
                    total += ent.size;
                }
            }
        }
        total
    }

    pub fn set_pin_locked(
        &self,
        st: &mut StoreState,
        digest: &str,
        kind: &str,
        strict_cap: bool,
    ) -> Result<bool, BlobError> {
        let Some(blob_size) = st.lru.get(digest).map(|e| e.size) else {
            return Ok(false);
        };
        let already = st
            .pins
            .get(digest)
            .map(|p| match kind {
                "user" => p.user,
                "pending_s3" => p.pending_s3,
                _ => false,
            })
            .unwrap_or(false);
        if already {
            if kind == "user" {
                st.user_pin_counter += 1;
                let c = st.user_pin_counter;
                st.user_pin_seq.insert(digest.to_string(), c);
            } else if kind == "pending_s3" {
                st.pending_s3_since
                    .insert(digest.to_string(), now_unix_secs());
                self.mark_pins_dirty_locked(st);
            }
            return Ok(true);
        }

        if kind == "user" {
            if blob_size > self.config.max_pin_bytes {
                if strict_cap {
                    return Err(BlobError::InsufficientStorage(
                        "blob exceeds max_pin_bytes".to_string(),
                    ));
                }
                return Ok(false);
            }
            let mut used = self.pinned_bytes_locked(st, "user");
            while !st.user_pin_seq.is_empty() && used + blob_size > self.config.max_pin_bytes {
                let oldest = st
                    .user_pin_seq
                    .iter()
                    .min_by_key(|(_, &seq)| seq)
                    .map(|(d, _)| d.clone());
                let Some(old_d) = oldest else {
                    break;
                };
                st.user_pin_seq.remove(&old_d);
                let mut remove_entry = false;
                if let Some(ps) = st.pins.get_mut(&old_d) {
                    if ps.user {
                        ps.user = false;
                        if let Some(ent) = st.lru.get(&old_d) {
                            used = used.saturating_sub(ent.size);
                        }
                    }
                    if ps.is_empty() {
                        remove_entry = true;
                    }
                }
                if remove_entry {
                    st.pins.remove(&old_d);
                }
            }
            if used + blob_size > self.config.max_pin_bytes {
                if strict_cap {
                    return Err(BlobError::InsufficientStorage(
                        "user pin tier full".to_string(),
                    ));
                }
                return Ok(false);
            }
            st.user_pin_counter += 1;
            let c = st.user_pin_counter;
            st.user_pin_seq.insert(digest.to_string(), c);
        } else if kind == "pending_s3" {
            self.expire_stale_pending_s3_locked(st);
            if strict_cap
                && self.pinned_bytes_locked(st, "pending_s3") + blob_size
                    > self.config.max_pending_s3_bytes
            {
                return Err(BlobError::InsufficientStorage(
                    "pending_s3 pin tier full".to_string(),
                ));
            }
        } else {
            return Ok(false);
        }

        let ps = st.pins.entry(digest.to_string()).or_default();
        if kind == "user" {
            ps.user = true;
        } else if kind == "pending_s3" {
            ps.pending_s3 = true;
            st.pending_s3_since
                .insert(digest.to_string(), now_unix_secs());
        }
        self.mark_pins_dirty_locked(st);
        Ok(true)
    }

    pub fn pin_label(&self, key: &str) -> &'static str {
        let digest = digest_for_key(key);
        let mut st = self.state.lock().unwrap();
        self.pin_label_locked(&mut st, &digest)
    }

    fn pin_label_locked(&self, st: &mut StoreState, digest: &str) -> &'static str {
        self.expire_stale_pending_s3_locked(st);
        st.pins.get(digest).map(|p| p.label()).unwrap_or("0")
    }

    fn pin_with_state_locked(
        &self,
        st: &mut StoreState,
        digest: &str,
        kind: &str,
        strict_cap: bool,
    ) -> Result<(bool, u64, bool), BlobError> {
        let was_present = st
            .pins
            .get(digest)
            .map(|p| match kind {
                "user" => p.user,
                "pending_s3" => p.pending_s3,
                _ => false,
            })
            .unwrap_or(false);
        let ok = self.set_pin_locked(st, digest, kind, strict_cap)?;
        Ok((ok, st.pins_gen, ok && !was_present))
    }

    pub fn try_pin_existing(
        &self,
        key: &str,
        kind: Option<&str>,
    ) -> Result<(bool, u64, bool), BlobError> {
        let digest = digest_for_key(key);
        let dst = self.dst_path(&digest);
        let mut st = self.state.lock().unwrap();
        if st.lru.contains_key(&digest) {
            st.access_seq += 1;
            let seq = st.access_seq;
            if let Some(ent) = st.lru.get_mut(&digest) {
                ent.seq = seq;
            }
        } else {
            let Ok(meta) = fs::metadata(&dst) else {
                return Ok((false, 0, false));
            };
            if !meta.is_file() {
                return Ok((false, 0, false));
            }
            let size = meta.len();
            st.access_seq += 1;
            let seq = st.access_seq;
            st.lru.insert(
                digest.clone(),
                BlobEntry {
                    path: dst,
                    size,
                    seq,
                    last_utime: 0.0,
                },
            );
            st.total_bytes += size;
        }
        let Some(k) = kind else {
            return Ok((true, st.pins_gen, false));
        };
        self.pin_with_state_locked(&mut st, &digest, k, true)
    }

    pub fn pin_tracked(&self, key: &str, kind: &str) -> Result<(bool, u64, bool), BlobError> {
        let digest = digest_for_key(key);
        let mut st = self.state.lock().unwrap();
        if !st.lru.contains_key(&digest) {
            let dst = self.dst_path(&digest);
            let Ok(meta) = fs::metadata(&dst) else {
                return Ok((false, 0, false));
            };
            if !meta.is_file() {
                return Ok((false, 0, false));
            }
            let size = meta.len();
            st.access_seq += 1;
            let seq = st.access_seq;
            st.lru.insert(
                digest.clone(),
                BlobEntry {
                    path: dst,
                    size,
                    seq,
                    last_utime: 0.0,
                },
            );
            st.total_bytes += size;
        }
        self.pin_with_state_locked(&mut st, &digest, kind, true)
    }

    pub fn unpin(&self, key: &str, kind: Option<&str>) -> bool {
        let digest = digest_for_key(key);
        let mut st = self.state.lock().unwrap();
        let Some(ps) = st.pins.get(&digest) else {
            return false;
        };
        if ps.is_empty() {
            return false;
        }
        let Some(k) = kind else {
            st.pins.remove(&digest);
            st.pending_s3_since.remove(&digest);
            st.user_pin_seq.remove(&digest);
            self.mark_pins_dirty_locked(&mut st);
            self.pending_s3_notify.notify_waiters();
            return true;
        };
        let has_k = match k {
            "user" => ps.user,
            "pending_s3" => ps.pending_s3,
            _ => false,
        };
        if !has_k {
            return false;
        }
        let mut remove_entry = false;
        if let Some(ps_mut) = st.pins.get_mut(&digest) {
            if k == "user" {
                ps_mut.user = false;
            } else if k == "pending_s3" {
                ps_mut.pending_s3 = false;
            }
            if ps_mut.is_empty() {
                remove_entry = true;
            }
        }
        if k == "user" {
            st.user_pin_seq.remove(&digest);
        } else if k == "pending_s3" {
            st.pending_s3_since.remove(&digest);
        }
        if remove_entry {
            st.pins.remove(&digest);
        }
        self.mark_pins_dirty_locked(&mut st);
        if k == "pending_s3" {
            self.pending_s3_notify.notify_waiters();
        }
        true
    }

    pub fn stat(&self, key: &str) -> Option<(u64, &'static str, String)> {
        let digest = digest_for_key(key);
        let dst = self.dst_path(&digest);
        let meta = fs::metadata(&dst).ok()?;
        if !meta.is_file() {
            return None;
        }
        let size = meta.len();
        let mut st = self.state.lock().unwrap();
        if !st.lru.contains_key(&digest) {
            st.access_seq += 1;
            let seq = st.access_seq;
            st.lru.insert(
                digest.clone(),
                BlobEntry {
                    path: dst,
                    size,
                    seq,
                    last_utime: 0.0,
                },
            );
            st.total_bytes += size;
        }
        let etag = st.etags.get(&digest).cloned().unwrap_or_default();
        let lbl = self.pin_label_locked(&mut st, &digest);
        Some((size, lbl, etag))
    }

    pub fn etag_for(&self, key: &str) -> String {
        let digest = digest_for_key(key);
        let st = self.state.lock().unwrap();
        if let Some(et) = st.etags.get(&digest) {
            if !et.is_empty() {
                return et.clone();
            }
        }
        if let Some(sp) = st.sparse.get(&digest) {
            return sp.etag();
        }
        String::new()
    }

    pub fn stats(&self) -> serde_json::Value {
        let (
            bytes,
            pinned_bytes,
            pending_s3_bytes,
            count,
            pinned_count,
            pending_s3_count,
            sparse_bytes,
            sparse_count,
        ) = {
            let mut st = self.state.lock().unwrap();
            self.expire_stale_pending_s3_locked(&mut st);
            let mut pb = 0u64;
            let mut pc = 0u64;
            let mut psb = 0u64;
            let mut psc = 0u64;
            for (digest, ent) in &st.lru {
                if let Some(ps) = st.pins.get(digest) {
                    if ps.user {
                        pb += ent.size;
                        pc += 1;
                    }
                    if ps.pending_s3 {
                        psb += ent.size;
                        psc += 1;
                    }
                }
            }
            let sb: u64 = st.sparse.values().map(|sp| sp.cached_bytes()).sum();
            let sc = st.sparse.len() as u64;
            (
                st.total_bytes,
                pb,
                psb,
                st.lru.len() as u64,
                pc,
                psc,
                sb,
                sc,
            )
        };
        let (reuses, misses, idle) = self.origin_pool.stats();
        serde_json::json!({
            "bytes": bytes,
            "pinnedBytes": pinned_bytes,
            "pendingS3Bytes": pending_s3_bytes,
            "count": count,
            "pinnedCount": pinned_count,
            "pendingS3Count": pending_s3_count,
            "sparseBytes": sparse_bytes,
            "sparseCount": sparse_count,
            "sparseWindowHits": self.sparse_window_hits.load(Ordering::Relaxed),
            "sparseWindowMisses": self.sparse_window_misses.load(Ordering::Relaxed),
            "sparsePeerHits": self.sparse_peer_hits.load(Ordering::Relaxed),
            "sparseOriginHits": self.sparse_origin_hits.load(Ordering::Relaxed),
            "originConnReuses": reuses,
            "originConnMisses": misses,
            "originConnIdle": idle,
        })
    }

    pub fn has(&self, key: &str) -> bool {
        self.dst_path(&digest_for_key(key)).is_file()
    }

    pub fn open_for_read(&self, key: &str) -> Option<(fs::File, u64, String)> {
        let digest = digest_for_key(key);
        let dst = self.dst_path(&digest);
        let file = fs::File::open(&dst).ok()?;
        let meta = file.metadata().ok()?;
        if !meta.is_file() {
            return None;
        }
        let size = meta.len();
        let now = now_unix_secs();
        let mut do_utime = false;
        let etag;
        {
            let mut st = self.state.lock().unwrap();
            st.access_seq += 1;
            let seq = st.access_seq;
            if let Some(ent) = st.lru.get_mut(&digest) {
                ent.seq = seq;
                if now - ent.last_utime > UTIME_THROTTLE_SECS {
                    ent.last_utime = now;
                    do_utime = true;
                }
            } else if let Ok(cur_meta) = fs::symlink_metadata(&dst) {
                if cur_meta.ino() == meta.ino() && cur_meta.dev() == meta.dev() {
                    st.lru.insert(
                        digest.clone(),
                        BlobEntry {
                            path: dst.clone(),
                            size,
                            seq,
                            last_utime: now,
                        },
                    );
                    st.total_bytes += size;
                    self.evict_locked(&mut st, 0);
                }
            }
            if st.user_pin_seq.contains_key(&digest) {
                st.user_pin_counter += 1;
                let c = st.user_pin_counter;
                st.user_pin_seq.insert(digest.clone(), c);
            }
            etag = st.etags.get(&digest).cloned().unwrap_or_default();
        }
        if do_utime {
            touch_fd_now(&file);
        }
        Some((file, size, etag))
    }

    pub fn commit_temp_tracked(
        &self,
        key: &str,
        tmp_path: &Path,
        size: u64,
        reserved: u64,
        pin_kind: Option<&str>,
        strict_pin_cap: bool,
        etag: &str,
    ) -> Result<(bool, u64, bool), BlobError> {
        let digest = digest_for_key(key);
        let dst = self.dst_path(&digest);
        let mut existed = false;
        let mut added_pin = false;

        let mut st = self.state.lock().unwrap();
        if reserved > 0 {
            st.reserved_bytes = st.reserved_bytes.saturating_sub(reserved);
        }
        if pin_kind == Some("user") && strict_pin_cap && size > self.config.max_pin_bytes {
            return Err(BlobError::InsufficientStorage(
                "blob exceeds max_pin_bytes".to_string(),
            ));
        }
        if pin_kind == Some("pending_s3") && strict_pin_cap {
            self.expire_stale_pending_s3_locked(&mut st);
            let already_pending = st.pins.get(&digest).map(|p| p.pending_s3).unwrap_or(false);
            if !already_pending
                && self.pinned_bytes_locked(&st, "pending_s3") + size
                    > self.config.max_pending_s3_bytes
            {
                return Err(BlobError::InsufficientStorage(
                    "pending_s3 pin tier full".to_string(),
                ));
            }
        }

        if st.lru.contains_key(&digest) {
            st.access_seq += 1;
            let seq = st.access_seq;
            if let Some(ent) = st.lru.get_mut(&digest) {
                ent.seq = seq;
            }
            if !etag.is_empty() {
                st.etags.insert(digest.clone(), etag.to_string());
            }
            existed = true;
        } else {
            if let Some(sp_old) = st.sparse.remove(&digest) {
                let cb = sp_old.cached_bytes();
                st.total_bytes = st.total_bytes.saturating_sub(cb);
                sp_old.mark_superseded_and_unlink();
            }
            self.evict_locked(&mut st, size);
            if st.total_bytes + size > self.config.max_bytes {
                return Err(BlobError::InsufficientStorage(
                    "cache full: pinned blobs cannot be evicted".to_string(),
                ));
            }
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent).map_err(BlobError::Io)?;
            }
            match fs::hard_link(tmp_path, &dst) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    existed = true;
                }
                Err(e) => return Err(BlobError::Io(e)),
            }
            if !existed {
                st.access_seq += 1;
                let seq = st.access_seq;
                st.lru.insert(
                    digest.clone(),
                    BlobEntry {
                        path: dst,
                        size,
                        seq,
                        last_utime: now_unix_secs(),
                    },
                );
                st.total_bytes += size;
                if !etag.is_empty() {
                    st.etags.insert(digest.clone(), etag.to_string());
                }
            }
        }
        let mut pin_gen = st.pins_gen;
        if let Some(pk) = pin_kind {
            let (_, pg, ap) = self.pin_with_state_locked(&mut st, &digest, pk, strict_pin_cap)?;
            pin_gen = pg;
            added_pin = ap;
        }
        Ok((existed, pin_gen, added_pin))
    }

    async fn run_inflight(
        self: &Arc<Self>,
        key: String,
        url: String,
        flight: Arc<InflightFetch>,
        phase: &str,
        timeout: Duration,
        pinned_ip: Option<IpAddr>,
        use_warm_map: bool,
        peer_url: String,
    ) {
        let t0 = Instant::now();
        let mut tmp_path: Option<PathBuf> = None;
        let mut size: u64 = 0;
        let mut reserved: u64 = 0;
        let mut source = "none";
        let mut ok = false;
        let mut status = 502u16;
        let mut error = String::new();

        let res: Result<(), BlobError> = async {
            if self.has(&key) {
                let pin_k = flight.inner.lock().unwrap().pin_kind.clone();
                if let Some(pk) = pin_k {
                    if let Err(e) = self.pin_tracked(&key, &pk) {
                        log_line(&format!("{phase} pin skipped: {key} {e}"));
                    }
                }
                ok = true;
                status = 200;
                source = "local";
                return Ok(());
            }

            let tp = self.new_temp_path();
            tmp_path = Some(tp.clone());
            let mut fetched_etag = String::new();
            let mut got_peer = false;

            if !peer_url.is_empty() {
                match download_peer_to_temp(self, &peer_url, &tp).await? {
                    Some((psz, pet)) => {
                        size = psz;
                        fetched_etag = pet;
                        source = "peer";
                        got_peer = true;
                    }
                    None => {
                        let _ = fs::remove_file(&tp);
                    }
                }
            }

            if !got_peer {
                if url.is_empty() {
                    status = 404;
                    error = "peer miss".to_string();
                    return Ok(());
                }
                let (osz, oet) =
                    download_origin_to_temp(self, &url, &tp, timeout, pinned_ip, &mut reserved)
                        .await?;
                size = osz;
                fetched_etag = oet;
                source = "origin";
            }

            let r = reserved;
            reserved = 0;
            let pin_k = flight.inner.lock().unwrap().pin_kind.clone();
            self.commit_temp_tracked(
                &key,
                &tp,
                size,
                r,
                pin_k.as_deref(),
                false,
                &fetched_etag,
            )?;
            ok = true;
            status = 200;
            Ok(())
        }
        .await;

        if let Err(e) = res {
            match e {
                BlobError::Validation(m) => {
                    status = 400;
                    error = m;
                }
                BlobError::PayloadTooLarge(m) => {
                    status = 413;
                    error = m;
                }
                BlobError::InsufficientStorage(m) => {
                    status = 507;
                    error = m;
                }
                BlobError::OriginHttp(st_code, m) => {
                    status = st_code;
                    error = m;
                }
                BlobError::Timeout(m) => {
                    status = 502;
                    error = m;
                }
                other => {
                    status = 502;
                    error = other.to_string();
                }
            }
            log_line(&format!("{phase} error: {key} {error}"));
        }

        if reserved > 0 {
            self.release_space(reserved);
        }
        if let Some(ref tp) = tmp_path {
            let _ = fs::remove_file(tp);
        }
        {
            let mut res_g = flight.inner.lock().unwrap();
            res_g.ok = ok;
            res_g.status = status;
            res_g.error = error;
            res_g.size = size;
            res_g.source = source.to_string();
            res_g.done = true;
        }
        {
            let mut st = self.state.lock().unwrap();
            let map = if use_warm_map {
                &mut st.warm_inflight
            } else {
                &mut st.inflight
            };
            if map.get(&key).map(|f| Arc::ptr_eq(f, &flight)).unwrap_or(false) {
                map.remove(&key);
            }
        }
        flight.notify.notify_waiters();
        let ms = t0.elapsed().as_millis();
        log_line(&format!(
            "sbx-timing: phase={phase} source={source} key={key} bytes={size} ms={ms} ok={}",
            if ok { 1 } else { 0 }
        ));
    }

    pub async fn fetch_or_wait(
        self: &Arc<Self>,
        key: &str,
        url: &str,
        pinned_ip: Option<IpAddr>,
        peer_url: &str,
    ) -> (Option<(fs::File, u64, String)>, u16, String, bool) {
        let timeout = Duration::from_secs_f64(PULL_THROUGH_TIMEOUT_SECS);
        for _ in 0..3 {
            if let Some(opened) = self.open_for_read(key) {
                return (Some(opened), 200, String::new(), true);
            }
            let (flight_opt, is_leader) = {
                let mut st = self.state.lock().unwrap();
                if self.has(key) {
                    (None, false)
                } else if let Some(existing) = st.inflight.get(key) {
                    (Some(existing.clone()), false)
                } else {
                    let f = InflightFetch::new(key.to_string(), None);
                    st.inflight.insert(key.to_string(), f.clone());
                    (Some(f), true)
                }
            };
            let Some(flight) = flight_opt else {
                if let Some(opened) = self.open_for_read(key) {
                    return (Some(opened), 200, String::new(), true);
                }
                continue;
            };
            if is_leader {
                self.run_inflight(
                    key.to_string(),
                    url.to_string(),
                    flight.clone(),
                    "pull_through",
                    timeout,
                    pinned_ip,
                    false,
                    peer_url.to_string(),
                )
                .await;
            } else {
                let wait_res = tokio::time::timeout(timeout, async {
                    loop {
                        let notified = flight.notify.notified();
                        if flight.inner.lock().unwrap().done {
                            return;
                        }
                        notified.await;
                    }
                })
                .await;
                if wait_res.is_err() {
                    return (
                        None,
                        504,
                        "timed out waiting for inflight fetch".to_string(),
                        false,
                    );
                }
            }
            let (ok, status, err) = {
                let g = flight.inner.lock().unwrap();
                (g.ok, g.status, g.error.clone())
            };
            if ok {
                if let Some(opened) = self.open_for_read(key) {
                    return (Some(opened), 200, String::new(), false);
                }
                continue;
            }
            let msg = if err.is_empty() {
                "pull-through failed".to_string()
            } else {
                err
            };
            return (None, status, msg, false);
        }
        (
            None,
            500,
            "cached blob evicted concurrently".to_string(),
            false,
        )
    }

    pub fn warm(
        self: &Arc<Self>,
        key: &str,
        url: &str,
        pinned_ip: Option<IpAddr>,
        pin_kind: Option<&str>,
    ) -> &'static str {
        let flight = {
            let mut st = self.state.lock().unwrap();
            let digest = digest_for_key(key);
            if self.has(key) {
                if !st.lru.contains_key(&digest) {
                    let dst = self.dst_path(&digest);
                    if let Ok(meta) = fs::metadata(&dst) {
                        st.access_seq += 1;
                        let seq = st.access_seq;
                        st.lru.insert(
                            digest.clone(),
                            BlobEntry {
                                path: dst,
                                size: meta.len(),
                                seq,
                                last_utime: 0.0,
                            },
                        );
                        st.total_bytes += meta.len();
                    }
                }
                if let Some(pk) = pin_kind {
                    if let Err(e) = self.set_pin_locked(&mut st, &digest, pk, false) {
                        log_line(&format!("warm pin skipped: {key} {e}"));
                    }
                }
                return "present";
            }
            if let Some(existing) = st
                .inflight
                .get(key)
                .or_else(|| st.warm_inflight.get(key))
                .cloned()
            {
                if let Some(pk) = pin_kind {
                    let mut g = existing.inner.lock().unwrap();
                    if g.pin_kind.is_none() {
                        g.pin_kind = Some(pk.to_string());
                    }
                }
                return "warming";
            }
            let f = InflightFetch::new(key.to_string(), pin_kind.map(|s| s.to_string()));
            st.warm_inflight.insert(key.to_string(), f.clone());
            f
        };

        let store_c = self.clone();
        let key_s = key.to_string();
        let url_s = url.to_string();
        let sem = self.warm_sem.clone();
        tokio::spawn(async move {
            let _permit = sem.acquire_owned().await.ok();
            store_c
                .run_inflight(
                    key_s,
                    url_s,
                    flight,
                    "cache_warm",
                    Duration::from_secs_f64(WARM_TIMEOUT_SECS),
                    pinned_ip,
                    true,
                    String::new(),
                )
                .await;
        });
        "warming"
    }

    pub fn close(&self) {
        self.origin_pool.close_all();
        let all_sparse: Vec<Arc<SparseBlob>> = {
            let st = self.state.lock().unwrap();
            st.sparse.values().cloned().collect()
        };
        for sp in all_sparse {
            let save_now = sp.inner.lock().unwrap().dirty_writes > 0
                && !sp.superseded.load(Ordering::Relaxed);
            if save_now {
                sp.save_meta();
            }
        }
        self.pins_stop.store(true, Ordering::Release);
        self.pins_notify.notify_waiters();
        self.flush_pins_blocking();
    }
}

fn remove_sparse_tmps(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for ent in entries.flatten() {
        let p = ent.path();
        if ent.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            remove_sparse_tmps(&p);
        } else if ent.file_type().map(|t| t.is_file()).unwrap_or(false) {
            if let Some(name) = ent.file_name().to_str() {
                if name.contains(".tmp") {
                    let _ = fs::remove_file(p);
                }
            }
        }
    }
}

fn mtime_ns(meta: &fs::Metadata) -> u128 {
    let secs = meta.mtime() as i128;
    let nsecs = meta.mtime_nsec() as i128;
    (secs * 1_000_000_000 + nsecs).max(0) as u128
}

fn walk_blobs_dir(dir: &Path, out: &mut Vec<(u128, String, PathBuf, u64)>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for ent in entries.flatten() {
        let p = ent.path();
        if ent.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            walk_blobs_dir(&p, out);
        } else if let Ok(meta) = fs::symlink_metadata(&p) {
            if meta.is_file() {
                if let Some(name) = ent.file_name().to_str() {
                    out.push((mtime_ns(&meta), name.to_string(), p, meta.len()));
                }
            }
        }
    }
}

fn walk_sparse_dir(
    dir: &Path,
    default_window: u64,
    out: &mut Vec<(u128, Arc<SparseBlob>)>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut subdirs = Vec::new();
    let mut data_names = HashSet::new();
    let mut meta_names = HashSet::new();
    for ent in entries.flatten() {
        let p = ent.path();
        if ent.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            subdirs.push(p);
        } else if let Some(name) = ent.file_name().to_str() {
            if let Some(d) = name.strip_suffix(".data") {
                data_names.insert(d.to_string());
            } else if let Some(d) = name.strip_suffix(".meta") {
                meta_names.insert(d.to_string());
            }
        }
    }
    for orphan in data_names.difference(&meta_names) {
        unlink_sparse_files(&dir.join(format!("{orphan}.data")), Path::new(""));
    }
    for orphan in meta_names.difference(&data_names) {
        unlink_sparse_files(Path::new(""), &dir.join(format!("{orphan}.meta")));
    }
    let mut both: Vec<String> = data_names.intersection(&meta_names).cloned().collect();
    both.sort();
    for digest in both {
        let dpath = dir.join(format!("{digest}.data"));
        let mpath = dir.join(format!("{digest}.meta"));
        match SparseBlob::load_from_disk(&digest, &dpath, &mpath) {
            Ok((mtime, sp)) => out.push((mtime, sp)),
            Err(_) => {
                let _ = default_window;
                unlink_sparse_files(&dpath, &mpath);
            }
        }
    }
    for sub in subdirs {
        walk_sparse_dir(&sub, default_window, out);
    }
}

fn write_pins_payload_sync(
    cache_dir: &Path,
    pins_path: &Path,
    tmp_seq: u64,
    payload: &PinsPayload,
) -> Result<(), i32> {
    let pid = std::process::id();
    let tmp = cache_dir.join(format!("pins.json.{pid}.{tmp_seq}.tmp"));
    let raw = match serde_json::to_vec(payload) {
        Ok(b) => b,
        Err(e) => {
            log_line(&format!("pins.json serialize error: {e}"));
            return Err(libc::EIO);
        }
    };
    let io_res = (|| -> io::Result<()> {
        let mut file = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        use std::io::Write;
        file.write_all(&raw)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, pins_path)?;
        Ok(())
    })();
    match io_res {
        Ok(()) => Ok(()),
        Err(e) => {
            let errno = e.raw_os_error().unwrap_or(libc::EIO);
            log_line(&format!("pins.json save error: {e}"));
            let _ = fs::remove_file(&tmp);
            Err(errno)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blob_cache::config::DEFAULT_PEER_PORT;

    fn test_cfg(cache_dir: PathBuf, max_bytes: u64) -> BlobCacheConfig {
        fs::create_dir_all(cache_dir.join("blobs")).unwrap();
        fs::create_dir_all(cache_dir.join("sparse")).unwrap();
        fs::create_dir_all(cache_dir.join("tmp")).unwrap();
        BlobCacheConfig {
            listen: "127.0.0.1".to_string(),
            port: 0,
            cache_dir,
            max_bytes,
            max_pin_bytes: max_bytes / 2,
            max_pending_s3_bytes: max_bytes / 2,
            pending_s3_ttl_seconds: 3600.0,
            drain_timeout_seconds: 10.0,
            peer_port: DEFAULT_PEER_PORT,
            hmac_key: b"k".to_vec(),
            ready_file: None,
            allow_https_peer: false,
            allow_loopback_peer: true,
            allow_insecure_origin: true,
            allow_private_origin: true,
            range_threshold_bytes: 1024 * 1024,
            range_chunk_bytes: 256 * 1024,
            range_workers: 4,
            sparse_window_bytes: 4096,
            sparse_coalesce_bytes: 8192,
        }
    }

    #[test]
    fn reserve_enospc_and_pins_roundtrip() {
        let dir = std::env::temp_dir().join(format!("sbx-rs-store-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = BlobStore::new(test_cfg(dir.clone(), 200));

        let t1 = store.new_temp_path();
        fs::write(&t1, vec![b'a'; 120]).unwrap();
        store
            .commit_temp_tracked("overlays/b1", &t1, 120, 0, None, true, "")
            .unwrap();
        assert!(store.has("overlays/b1"));

        let r = store.reserve_space(150);
        assert_eq!(r, 150);
        assert!(!store.has("overlays/b1"));
        assert_eq!(store.state.lock().unwrap().reserved_bytes, 150);
        store.release_space(r);
        assert_eq!(store.state.lock().unwrap().reserved_bytes, 0);

        let t2 = store.new_temp_path();
        fs::write(&t2, vec![b'b'; 100]).unwrap();
        store
            .commit_temp_tracked("overlays/b2", &t2, 100, 0, Some("user"), true, "")
            .unwrap();
        // Pinned blob must NOT be evicted by evict_for_enospc
        assert!(!store.evict_for_enospc(10));
        assert!(store.has("overlays/b2"));

        store.flush_pins_blocking();
        drop(store);

        let store2 = BlobStore::new(test_cfg(dir.clone(), 200));
        assert_eq!(store2.pin_label("overlays/b2"), "user");
        let _ = fs::remove_dir_all(&dir);
    }
}
