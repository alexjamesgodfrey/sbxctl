use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io;
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{Notify, Semaphore};

use crate::blob_cache::auth::digest_for_key;
use crate::blob_cache::config::{
    bc_log, statvfs_space, BlobCacheConfig, PULL_THROUGH_TIMEOUT_SECS, UTIME_THROTTLE_SECS, WARM_CONCURRENCY, WARM_TIMEOUT_SECS,
};
use crate::blob_cache::sparse::SparseBlob;
use crate::blob_cache::upstream::{download_origin_to_temp, download_peer_to_temp, OriginConnPool};
use crate::common::{atomic_write_file, mkdir_0700, mtime_ns, now_unix_secs};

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
            BlobError::Validation(s) | BlobError::PayloadTooLarge(s) | BlobError::InsufficientStorage(s)
            | BlobError::ETagMismatch(s) | BlobError::Timeout(s) | BlobError::Other(s) => write!(f, "{s}"),
            BlobError::OriginHttp(st, s) => write!(f, "HTTP {st}: {s}"),
            BlobError::RangeUnsatisfiable(t) => write!(f, "unsatisfiable range for total={t}"),
            BlobError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl BlobError {
    pub fn to_http_err(&self) -> (u16, String, Option<u64>) {
        match self {
            BlobError::Validation(m) => (400, m.clone(), None),
            BlobError::PayloadTooLarge(m) => (413, m.clone(), None),
            BlobError::InsufficientStorage(m) => (507, m.clone(), None),
            BlobError::OriginHttp(st, m) => (*st, m.clone(), None),
            BlobError::RangeUnsatisfiable(t) => (416, format!("unsatisfiable range for total={t}"), Some(*t)),
            BlobError::ETagMismatch(m) => (412, m.clone(), None),
            BlobError::Timeout(m) => (504, m.clone(), None),
            BlobError::Io(e) if e.raw_os_error() == Some(libc::ENOSPC) => (507, format!("disk full: {e}"), None),
            BlobError::Io(e) => (500, e.to_string(), None),
            BlobError::Other(m) => (502, m.clone(), None),
        }
    }
}

fn retry_enospc<F>(store: Option<&Arc<BlobStore>>, min_bytes: u64, what: &str, mut op: F) -> Result<usize, BlobError>
where
    F: FnMut() -> io::Result<usize>,
{
    loop {
        match op() {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.raw_os_error() == Some(libc::ENOSPC) => {
                if store.is_some_and(|st| st.evict_for_enospc(min_bytes)) {
                    continue;
                }
                return Err(BlobError::InsufficientStorage(format!("disk full during {what}: {e}")));
            }
            Err(e) => return Err(BlobError::Io(e)),
        }
    }
}

pub fn pwrite_all(file: &fs::File, mut data: &[u8], mut offset: u64, store: Option<&Arc<BlobStore>>) -> Result<(), BlobError> {
    while !data.is_empty() {
        let n = retry_enospc(store, data.len() as u64, "write", || file.write_at(data, offset))?;
        if n == 0 {
            return Err(BlobError::Io(io::Error::new(io::ErrorKind::WriteZero, "short pwrite")));
        }
        data = &data[n..];
        offset += n as u64;
    }
    Ok(())
}

pub fn ftruncate_retry(file: &fs::File, total: u64, store: Option<&Arc<BlobStore>>) -> Result<(), BlobError> {
    retry_enospc(store, total, "ftruncate", || file.set_len(total).map(|()| 0)).map(|_| ())
}

pub fn touch_fd_now(file: &fs::File) { unsafe { let _ = libc::futimens(file.as_raw_fd(), std::ptr::null()); } }

pub fn unlink_sparse_files(data_path: &Path, meta_path: &Path) {
    for p in [data_path, meta_path] {
        if !p.as_os_str().is_empty() { let _ = fs::remove_file(p); }
    }
}

#[derive(Debug, Clone)]
pub struct BlobEntry {
    pub path: PathBuf,
    pub size: u64,
    pub seq: u64,
    pub last_utime: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinKind { User, PendingS3 }

impl PinKind {
    pub fn parse(raw: &str, allow_all: bool) -> Result<Option<Self>, ()> {
        match raw.trim() {
            "" | "0" => Ok(None),
            "1" | "user" => Ok(Some(Self::User)),
            "pending_s3" => Ok(Some(Self::PendingS3)),
            "all" if allow_all => Ok(None),
            _ => Err(()),
        }
    }

    pub fn from_json(v: &Value) -> Result<Option<Self>, ()> {
        match v {
            Value::Null | Value::Bool(false) => Ok(None),
            Value::Bool(true) => Ok(Some(Self::User)),
            Value::String(s) => Self::parse(s, false),
            _ => Err(()),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self { Self::User => "user", Self::PendingS3 => "pending_s3" }
    }
    pub fn put_op(k: Option<Self>) -> &'static str {
        if k == Some(Self::PendingS3) { "PUT:pending_s3" } else { "PUT" }
    }
    pub fn pin_op(self) -> &'static str {
        if self == Self::PendingS3 { "PIN:pending_s3" } else { "PIN:user" }
    }
    pub fn unpin_op(k: Option<Self>) -> &'static str {
        match k { None => "UNPIN:all", Some(Self::User) => "UNPIN:user", Some(Self::PendingS3) => "UNPIN:pending_s3" }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct PinState {
    pub user: bool,
    pub pending_s3: bool,
}

impl PinState {
    pub fn is_empty(self) -> bool { !self.user && !self.pending_s3 }
    pub fn has(self, k: PinKind) -> bool {
        match k { PinKind::User => self.user, PinKind::PendingS3 => self.pending_s3 }
    }
    pub fn set(&mut self, k: PinKind, v: bool) {
        match k { PinKind::User => self.user = v, PinKind::PendingS3 => self.pending_s3 = v }
    }
    pub fn label(self) -> &'static str {
        if self.pending_s3 { "pending_s3" } else if self.user { "user" } else { "0" }
    }
    pub fn to_vec(self) -> Vec<&'static str> {
        let mut out = Vec::with_capacity(2);
        if self.pending_s3 { out.push("pending_s3"); }
        if self.user { out.push("user"); }
        out
    }
}

pub struct Flight<T> {
    pub notify: Notify,
    pub inner: Mutex<T>,
}

impl<T> Flight<T> {
    pub fn new(val: T) -> Arc<Self> {
        Arc::new(Self { notify: Notify::new(), inner: Mutex::new(val) })
    }
    pub fn finish(&self, f: impl FnOnce(&mut T)) {
        f(&mut self.inner.lock().unwrap());
        self.notify.notify_waiters();
    }
    pub async fn wait_until(&self, timeout: Duration, is_done: impl Fn(&T) -> bool) -> bool {
        tokio::time::timeout(timeout, async {
            loop {
                let n = self.notify.notified();
                if is_done(&self.inner.lock().unwrap()) { return; }
                n.await;
            }
        }).await.is_ok()
    }
}

pub struct InflightResult {
    pub pin_kind: Option<PinKind>,
    pub done: bool,
    pub ok: bool,
    pub status: u16,
    pub error: String,
    pub size: u64,
    pub source: &'static str,
}

impl InflightResult {
    pub fn pending(pin_kind: Option<PinKind>) -> Self {
        Self { pin_kind, done: false, ok: false, status: 502, error: String::new(), size: 0, source: "" }
    }
}

pub struct SparseInitResult {
    pub done: bool,
    pub ok: bool,
    pub status: u16,
    pub error: String,
    pub entry: Option<Arc<SparseBlob>>,
    pub source: &'static str,
    pub unsatisfiable_total: Option<u64>,
}

impl Default for SparseInitResult {
    fn default() -> Self {
        Self { done: false, ok: false, status: 502, error: String::new(), entry: None, source: "", unsatisfiable_total: None }
    }
}

pub struct SpaceGuard<'a> {
    store: &'a BlobStore,
    pub reserved: u64,
}

impl<'a> SpaceGuard<'a> {
    pub fn new(store: &'a BlobStore, reserved: u64) -> Self { Self { store, reserved } }
    pub fn take(&mut self) -> u64 { std::mem::take(&mut self.reserved) }
    pub fn reserve_up_to(&mut self, target: u64) { self.store.reserve_up_to(&mut self.reserved, target); }
}

impl Drop for SpaceGuard<'_> {
    fn drop(&mut self) { self.store.release_space(self.reserved); }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum PinDiskVal { One(String), Many(Vec<String>) }

#[derive(Deserialize)]
struct PinsFileDisk {
    version: Option<u32>,
    #[serde(default)]
    pins: HashMap<String, PinDiskVal>,
    #[serde(default, rename = "pendingS3Since")]
    pending_s3_since: HashMap<String, f64>,
}

#[derive(Serialize)]
struct PinsPayload {
    version: u32,
    pins: HashMap<String, Vec<&'static str>>,
    #[serde(rename = "pendingS3Since")]
    pending_s3_since: HashMap<String, f64>,
}

pub struct StoreState {
    pub lru: HashMap<String, BlobEntry>,
    pub sparse: HashMap<String, Arc<SparseBlob>>,
    pub access_seq: u64,
    pub sparse_init: HashMap<String, Arc<Flight<SparseInitResult>>>,
    pub pins: HashMap<String, PinState>,
    pub pending_s3_since: HashMap<String, f64>,
    pub user_pin_seq: HashMap<String, u64>,
    pub user_pin_counter: u64,
    pub total_bytes: u64,
    pub reserved_bytes: u64,
    pub etags: HashMap<String, String>,
    pub inflight: HashMap<String, Arc<Flight<InflightResult>>>,
    pub warm_inflight: HashMap<String, Arc<Flight<InflightResult>>>,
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
    pub pins_stop: AtomicBool,
    pub shutting_down: AtomicBool,
    pub temp_seq: AtomicU64,
    pub warm_sem: Arc<Semaphore>,
    pub origin_pool: OriginConnPool,
    pub sparse_window_hits: AtomicU64,
    pub sparse_window_misses: AtomicU64,
    pub sparse_peer_hits: AtomicU64,
    pub sparse_origin_hits: AtomicU64,
}

impl BlobStore {
    pub fn new(config: BlobCacheConfig) -> Arc<Self> {
        let blobs_dir = config.cache_dir.join("blobs");
        let sparse_dir = config.cache_dir.join("sparse");
        let tmp_dir = config.cache_dir.join("tmp");
        let pins_path = config.cache_dir.join("pins.json");
        for d in [&config.cache_dir, &blobs_dir, &sparse_dir, &tmp_dir] {
            let _ = mkdir_0700(d);
        }
        cleanup_dir_entries(&tmp_dir);
        remove_sparse_tmps(&sparse_dir);

        let store = Arc::new(Self {
            config, blobs_dir, sparse_dir, tmp_dir, pins_path,
            state: Mutex::new(StoreState {
                lru: HashMap::new(), sparse: HashMap::new(), access_seq: 0, sparse_init: HashMap::new(),
                pins: HashMap::new(), pending_s3_since: HashMap::new(), user_pin_seq: HashMap::new(),
                user_pin_counter: 0, total_bytes: 0, reserved_bytes: 0, etags: HashMap::new(),
                inflight: HashMap::new(), warm_inflight: HashMap::new(),
                pins_gen: 0, pins_flushed_gen: 0, last_pins_error_errno: None,
            }),
            pins_io_lock: tokio::sync::Mutex::new(()),
            pins_notify: Notify::new(),
            pending_s3_notify: Notify::new(),
            pins_stop: AtomicBool::new(false),
            shutting_down: AtomicBool::new(false),
            temp_seq: AtomicU64::new(0),
            warm_sem: Arc::new(Semaphore::new(WARM_CONCURRENCY)),
            origin_pool: OriginConnPool::new(),
            sparse_window_hits: AtomicU64::new(0),
            sparse_window_misses: AtomicU64::new(0),
            sparse_peer_hits: AtomicU64::new(0),
            sparse_origin_hits: AtomicU64::new(0),
        });
        store.load_pins();
        store.scan_existing();
        store
    }

    pub fn spawn_background_flusher(store: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let st = store.clone();
        tokio::spawn(async move { st.pin_flusher_loop().await })
    }

    pub async fn ensure_startup_pins_flushed(&self) {
        if { let st = self.state.lock().unwrap(); st.pins_gen > st.pins_flushed_gen } {
            self.flush_pins_sync().await;
        }
    }

    pub fn dst_path(&self, digest: &str) -> PathBuf { self.blobs_dir.join(&digest[..2.min(digest.len())]).join(digest) }

    pub fn sparse_paths(&self, digest: &str) -> (PathBuf, PathBuf) {
        let sub = self.sparse_dir.join(&digest[..2.min(digest.len())]);
        (sub.join(format!("{digest}.data")), sub.join(format!("{digest}.meta")))
    }

    pub fn new_temp_path(&self) -> PathBuf {
        self.tmp_dir.join(format!("t.{}.{}", std::process::id(), self.temp_seq.fetch_add(1, Ordering::Relaxed)))
    }

    fn load_pins(&self) {
        let Ok(raw) = fs::read_to_string(&self.pins_path) else { return };
        let Ok(disk) = serde_json::from_str::<PinsFileDisk>(&raw) else { return };
        let mut st = self.state.lock().unwrap();
        let now = now_unix_secs();
        let mut upgraded = disk.version != Some(2);
        for (digest, v) in disk.pins {
            let mut ps = PinState::default();
            let items: &[String] = match &v {
                PinDiskVal::One(s) => { upgraded = true; std::slice::from_ref(s) }
                PinDiskVal::Many(arr) => arr,
            };
            for s in items {
                if let Ok(Some(pk)) = PinKind::parse(s, false) { ps.set(pk, true); }
            }
            if !ps.is_empty() {
                if ps.user {
                    st.user_pin_counter += 1;
                    let c = st.user_pin_counter;
                    st.user_pin_seq.insert(digest.clone(), c);
                }
                if ps.pending_s3 {
                    let ts = disk.pending_s3_since.get(&digest).copied().filter(|t| t.is_finite()).unwrap_or(now);
                    st.pending_s3_since.insert(digest.clone(), ts);
                }
                st.pins.insert(digest, ps);
            }
        }
        if upgraded && !st.pins.is_empty() { self.mark_pins_dirty_locked(&mut st); }
    }

    fn scan_existing(&self) {
        let (mut found, mut sparse_found) = (Vec::new(), Vec::new());
        walk_blobs_dir(&self.blobs_dir, &mut found);
        found.sort_by_key(|item| item.0);
        walk_sparse_dir(&self.sparse_dir, &mut sparse_found);
        sparse_found.sort_by_key(|item| item.0);

        let mut st = self.state.lock().unwrap();
        for (_, digest, path, size) in found {
            st.access_seq += 1;
            let seq = st.access_seq;
            st.lru.insert(digest, BlobEntry { path, size, seq, last_utime: 0.0 });
            st.total_bytes += size;
        }
        for (_, sp) in sparse_found {
            let digest = sp.digest.clone();
            if st.lru.contains_key(&digest) {
                unlink_sparse_files(&sp.data_path, &sp.meta_path);
                continue;
            }
            st.access_seq += 1;
            let cached = sp.cached_bytes();
            sp.seq.store(st.access_seq, Ordering::Relaxed);
            st.sparse.insert(digest, sp);
            st.total_bytes += cached;
        }
        let stale: Vec<String> = st.pins.keys().filter(|d| !st.lru.contains_key(*d)).cloned().collect();
        let pruned = !stale.is_empty();
        for d in stale {
            st.pins.remove(&d);
            st.pending_s3_since.remove(&d);
            st.user_pin_seq.remove(&d);
        }
        self.expire_stale_pending_s3_locked(&mut st);
        self.evict_locked(&mut st, 0);
        if pruned { self.mark_pins_dirty_locked(&mut st); }
    }

    pub fn mark_pins_dirty_locked(&self, st: &mut StoreState) -> u64 {
        st.pins_gen += 1;
        self.pins_notify.notify_waiters();
        st.pins_gen
    }

    fn snapshot_pins_if_dirty(&self, min_gen: Option<u64>) -> Option<(u64, PinsPayload)> {
        let st = self.state.lock().unwrap();
        if min_gen.is_some_and(|mg| st.pins_flushed_gen >= mg) || st.pins_flushed_gen >= st.pins_gen {
            return None;
        }
        let pins = st.pins.iter().filter(|(_, p)| !p.is_empty()).map(|(d, p)| (d.clone(), p.to_vec())).collect();
        let pending_s3_since = st.pending_s3_since.iter()
            .filter(|(d, _)| st.pins.get(*d).is_some_and(|p| p.pending_s3))
            .map(|(d, &ts)| (d.clone(), ts))
            .collect();
        Some((st.pins_gen, PinsPayload { version: 2, pins, pending_s3_since }))
    }

    async fn flush_pins_once(&self, min_gen: Option<u64>) -> bool {
        let _io = self.pins_io_lock.lock().await;
        let Some((gen, payload)) = self.snapshot_pins_if_dirty(min_gen) else { return false };
        self.state.lock().unwrap().last_pins_error_errno = None;
        let pp = self.pins_path.clone();
        let res = tokio::task::spawn_blocking(move || write_pins_payload_sync(&pp, &payload)).await.unwrap_or(Err(libc::EIO));
        let mut st = self.state.lock().unwrap();
        match res {
            Ok(()) => {
                if gen > st.pins_flushed_gen { st.pins_flushed_gen = gen; }
                st.last_pins_error_errno = None;
                self.pins_notify.notify_waiters();
                true
            }
            Err(errno) => {
                st.last_pins_error_errno = Some(errno);
                self.pins_notify.notify_waiters();
                false
            }
        }
    }

    pub async fn ensure_pins_durable(&self, target_gen: u64) -> Result<(), Option<i32>> {
        if target_gen == 0 || self.state.lock().unwrap().pins_flushed_gen >= target_gen {
            return Ok(());
        }
        let _ = self.flush_pins_once(Some(target_gen)).await;
        let st = self.state.lock().unwrap();
        if st.pins_flushed_gen >= target_gen { Ok(()) } else { Err(st.last_pins_error_errno) }
    }

    pub async fn flush_pins_sync(&self) -> u64 {
        let target_gen = self.state.lock().unwrap().pins_gen;
        loop {
            {
                let st = self.state.lock().unwrap();
                if st.pins_flushed_gen >= target_gen { return st.pins_flushed_gen; }
            }
            if !self.flush_pins_once(Some(target_gen)).await {
                return self.state.lock().unwrap().pins_flushed_gen;
            }
        }
    }

    pub fn flush_pins_blocking(&self) {
        if let Some((gen, payload)) = self.snapshot_pins_if_dirty(None) {
            if write_pins_payload_sync(&self.pins_path, &payload).is_ok() {
                let mut st = self.state.lock().unwrap();
                if gen > st.pins_flushed_gen { st.pins_flushed_gen = gen; }
            }
        }
    }

    async fn pin_flusher_loop(&self) {
        while !self.pins_stop.load(Ordering::Relaxed) {
            let dirty = { let st = self.state.lock().unwrap(); st.pins_flushed_gen < st.pins_gen };
            let wait = if dirty && !self.flush_pins_once(None).await { Duration::from_millis(500) } else if dirty { continue } else { Duration::from_secs(1) };
            if !self.pins_stop.load(Ordering::Relaxed) {
                let _ = tokio::time::timeout(wait, self.pins_notify.notified()).await;
            }
        }
    }

    pub fn expire_stale_pending_s3_locked(&self, st: &mut StoreState) -> usize {
        if self.config.pending_s3_ttl_seconds <= 0.0 || st.pending_s3_since.is_empty() { return 0; }
        let (cur, ttl) = (now_unix_secs(), self.config.pending_s3_ttl_seconds);
        let expired: Vec<String> = st.pending_s3_since.iter().filter(|(_, &ts)| cur - ts >= ttl).map(|(d, _)| d.clone()).collect();
        if expired.is_empty() { return 0; }
        for d in &expired {
            st.pending_s3_since.remove(d);
            if let Some(ps) = st.pins.get_mut(d) {
                if ps.pending_s3 {
                    ps.pending_s3 = false;
                    bc_log(&format!("expired stale pending_s3 pin: {}", &d[..d.len().min(16)]));
                }
                if ps.is_empty() { st.pins.remove(d); }
            }
        }
        self.mark_pins_dirty_locked(st);
        self.pending_s3_notify.notify_waiters();
        expired.len()
    }

    fn pending_s3_count_locked(&self, st: &mut StoreState) -> usize {
        self.expire_stale_pending_s3_locked(st);
        st.lru.keys().filter(|d| st.pins.get(*d).is_some_and(|p| p.pending_s3)).count()
    }

    pub fn is_shutting_down(&self) -> bool { self.shutting_down.load(Ordering::Acquire) }

    pub fn begin_shutdown(&self) -> usize {
        self.shutting_down.store(true, Ordering::Release);
        self.pending_s3_notify.notify_waiters();
        let mut st = self.state.lock().unwrap();
        self.pending_s3_count_locked(&mut st)
    }

    pub async fn wait_for_pending_s3_drain(&self) -> usize {
        let deadline = Instant::now() + Duration::from_secs_f64(self.config.drain_timeout_seconds);
        loop {
            let left = self.pending_s3_count_locked(&mut self.state.lock().unwrap());
            if left == 0 || Instant::now() >= deadline { return left; }
            let _ = tokio::time::timeout((deadline - Instant::now()).min(Duration::from_millis(500)), self.pending_s3_notify.notified()).await;
        }
    }

    fn evict_target_locked(&self, st: &mut StoreState, target_needed: u64, prefer_lru_first: bool) -> bool {
        if target_needed == 0 { return false; }
        let mut lru_c: Vec<(u64, String, PathBuf, u64)> = st.lru.iter()
            .filter(|(d, _)| !st.pins.get(*d).is_some_and(|p| !p.is_empty()))
            .map(|(d, e)| (e.seq, d.clone(), e.path.clone(), e.size))
            .collect();
        lru_c.sort_unstable_by_key(|x| x.0);
        let mut sp_c: Vec<(u64, String, Arc<SparseBlob>, u64)> = st.sparse.iter()
            .filter(|(d, sp)| sp.active_ops.load(Ordering::Relaxed) == 0 && !st.pins.get(*d).is_some_and(|p| !p.is_empty()))
            .map(|(d, sp)| (sp.seq.load(Ordering::Relaxed), d.clone(), sp.clone(), sp.cached_bytes()))
            .collect();
        sp_c.sort_unstable_by_key(|x| x.0);

        let (mut li, mut si, mut freed) = (0usize, 0usize, 0u64);
        let (mut ev_lru, mut ev_sp) = (Vec::new(), Vec::new());
        while freed < target_needed && (li < lru_c.len() || si < sp_c.len()) {
            let pick_sp = li >= lru_c.len() || (si < sp_c.len() && !prefer_lru_first && sp_c[si].0 < lru_c[li].0);
            if pick_sp {
                ev_sp.push((sp_c[si].1.clone(), sp_c[si].2.clone(), sp_c[si].3));
                freed += sp_c[si].3;
                si += 1;
            } else {
                ev_lru.push((lru_c[li].1.clone(), lru_c[li].2.clone(), lru_c[li].3));
                freed += lru_c[li].3;
                li += 1;
            }
        }
        let any = !ev_lru.is_empty() || !ev_sp.is_empty();
        for (digest, path, size) in ev_lru {
            st.lru.remove(&digest);
            st.etags.remove(&digest);
            st.total_bytes = st.total_bytes.saturating_sub(size);
            if let Err(e) = fs::remove_file(&path) {
                if e.kind() != io::ErrorKind::NotFound { bc_log(&format!("cache evict error: {} {e}", path.display())); }
            }
        }
        for (digest, sp, size) in ev_sp {
            st.sparse.remove(&digest);
            st.total_bytes = st.total_bytes.saturating_sub(size);
            sp.mark_superseded_and_unlink();
        }
        any
    }

    pub fn evict_locked(&self, st: &mut StoreState, reserve: u64) {
        self.expire_stale_pending_s3_locked(st);
        let mut needed = st.total_bytes.saturating_add(st.reserved_bytes).saturating_add(reserve).saturating_sub(self.config.max_bytes);
        if let Ok((fs_tot, fs_avail)) = statvfs_space(&self.config.cache_dir) {
            let min_free = ((fs_tot as f64) * (1.0 - self.config.max_fs_fraction)) as u64;
            let fs_needed = min_free.saturating_add(reserve).saturating_sub(fs_avail).min(st.total_bytes);
            needed = needed.max(fs_needed);
        }
        self.evict_target_locked(st, needed, false);
    }

    pub fn reserve_space(&self, needed_bytes: u64) -> u64 {
        if needed_bytes == 0 { return 0; }
        let mut st = self.state.lock().unwrap();
        self.evict_locked(&mut st, needed_bytes);
        st.reserved_bytes += needed_bytes;
        needed_bytes
    }

    pub fn reserve_up_to(&self, reserved: &mut u64, target: u64) {
        if target > *reserved {
            const STEP: u64 = 4 * 1024 * 1024;
            let step = STEP.min(self.config.max_bytes.max(1));
            let delta = target - *reserved;
            let alloc = delta.div_ceil(step).saturating_mul(step);
            *reserved += self.reserve_space(alloc);
        }
    }

    pub fn reserve_sparse_space(&self, needed_bytes: u64) -> Result<u64, BlobError> {
        if needed_bytes == 0 { return Ok(0); }
        let mut st = self.state.lock().unwrap();
        self.evict_locked(&mut st, needed_bytes);
        if st.total_bytes.saturating_add(st.reserved_bytes).saturating_add(needed_bytes) > self.config.max_bytes {
            return Err(BlobError::InsufficientStorage("cache full: pinned blobs cannot be evicted".into()));
        }
        st.reserved_bytes += needed_bytes;
        Ok(needed_bytes)
    }

    pub fn release_space(&self, reserved: u64) {
        if reserved > 0 {
            let mut st = self.state.lock().unwrap();
            st.reserved_bytes = st.reserved_bytes.saturating_sub(reserved);
        }
    }

    pub fn evict_for_enospc(&self, min_bytes: u64) -> bool {
        let mut st = self.state.lock().unwrap();
        self.expire_stale_pending_s3_locked(&mut st);
        self.evict_target_locked(&mut st, min_bytes.max(1), true)
    }

    fn pinned_bytes_locked(&self, st: &StoreState, kind: PinKind) -> u64 {
        st.pins.iter().filter(|(_, ps)| ps.has(kind)).filter_map(|(d, _)| st.lru.get(d).map(|e| e.size)).sum()
    }

    pub fn set_pin_locked(&self, st: &mut StoreState, digest: &str, kind: PinKind, strict_cap: bool) -> Result<bool, BlobError> {
        let Some(blob_size) = st.lru.get(digest).map(|e| e.size) else { return Ok(false) };
        if st.pins.get(digest).is_some_and(|p| p.has(kind)) {
            if kind == PinKind::User {
                st.user_pin_counter += 1;
                let c = st.user_pin_counter;
                st.user_pin_seq.insert(digest.into(), c);
            } else {
                st.pending_s3_since.insert(digest.into(), now_unix_secs());
                self.mark_pins_dirty_locked(st);
            }
            return Ok(true);
        }
        match kind {
            PinKind::User => {
                if blob_size > self.config.max_pin_bytes {
                    return if strict_cap { Err(BlobError::InsufficientStorage("blob exceeds max_pin_bytes".into())) } else { Ok(false) };
                }
                let mut used = self.pinned_bytes_locked(st, PinKind::User);
                while !st.user_pin_seq.is_empty() && used + blob_size > self.config.max_pin_bytes {
                    let Some(old_d) = st.user_pin_seq.iter().min_by_key(|(_, &seq)| seq).map(|(d, _)| d.clone()) else { break };
                    st.user_pin_seq.remove(&old_d);
                    if let Some(ps) = st.pins.get_mut(&old_d) {
                        if ps.user {
                            ps.user = false;
                            if let Some(ent) = st.lru.get(&old_d) { used = used.saturating_sub(ent.size); }
                        }
                        if ps.is_empty() { st.pins.remove(&old_d); }
                    }
                }
                if used + blob_size > self.config.max_pin_bytes {
                    return if strict_cap { Err(BlobError::InsufficientStorage("user pin tier full".into())) } else { Ok(false) };
                }
                st.user_pin_counter += 1;
                let c = st.user_pin_counter;
                st.user_pin_seq.insert(digest.into(), c);
            }
            PinKind::PendingS3 => {
                self.expire_stale_pending_s3_locked(st);
                if strict_cap && self.pinned_bytes_locked(st, PinKind::PendingS3) + blob_size > self.config.max_pending_s3_bytes {
                    return Err(BlobError::InsufficientStorage("pending_s3 pin tier full".into()));
                }
                st.pending_s3_since.insert(digest.into(), now_unix_secs());
            }
        }
        st.pins.entry(digest.into()).or_default().set(kind, true);
        self.mark_pins_dirty_locked(st);
        Ok(true)
    }

    pub fn pin_label(&self, key: &str) -> &'static str {
        let mut st = self.state.lock().unwrap();
        self.expire_stale_pending_s3_locked(&mut st);
        st.pins.get(&digest_for_key(key)).map_or("0", |p| p.label())
    }

    fn ensure_lru_loaded(&self, st: &mut StoreState, digest: &str) -> bool {
        if st.lru.contains_key(digest) { return true; }
        let dst = self.dst_path(digest);
        let Some(meta) = fs::metadata(&dst).ok().filter(|m| m.is_file()) else { return false };
        let size = meta.len();
        st.access_seq += 1;
        let seq = st.access_seq;
        st.lru.insert(digest.into(), BlobEntry { path: dst, size, seq, last_utime: 0.0 });
        st.total_bytes += size;
        true
    }

    fn pin_with_state_locked(&self, st: &mut StoreState, digest: &str, kind: PinKind, strict_cap: bool) -> Result<(bool, u64, bool), BlobError> {
        let was = st.pins.get(digest).is_some_and(|p| p.has(kind));
        let ok = self.set_pin_locked(st, digest, kind, strict_cap)?;
        Ok((ok, st.pins_gen, ok && !was))
    }

    pub fn try_pin_existing(&self, key: &str, kind: Option<PinKind>) -> Result<(bool, u64, bool), BlobError> {
        let digest = digest_for_key(key);
        let mut st = self.state.lock().unwrap();
        if !self.ensure_lru_loaded(&mut st, &digest) { return Ok((false, 0, false)); }
        st.access_seq += 1;
        let seq = st.access_seq;
        if let Some(ent) = st.lru.get_mut(&digest) { ent.seq = seq; }
        let Some(k) = kind else { return Ok((true, st.pins_gen, false)) };
        self.pin_with_state_locked(&mut st, &digest, k, true)
    }

    pub fn pin_tracked(&self, key: &str, kind: PinKind) -> Result<(bool, u64, bool), BlobError> {
        let digest = digest_for_key(key);
        let mut st = self.state.lock().unwrap();
        if !self.ensure_lru_loaded(&mut st, &digest) { return Ok((false, 0, false)); }
        self.pin_with_state_locked(&mut st, &digest, kind, true)
    }

    pub fn unpin(&self, key: &str, kind: Option<PinKind>) -> bool {
        let digest = digest_for_key(key);
        let mut st = self.state.lock().unwrap();
        let Some(ps) = st.pins.get(&digest).copied() else { return false };
        if ps.is_empty() { return false; }
        match kind {
            None => {
                st.pins.remove(&digest);
                st.pending_s3_since.remove(&digest);
                st.user_pin_seq.remove(&digest);
                self.pending_s3_notify.notify_waiters();
            }
            Some(k) => {
                if !ps.has(k) { return false; }
                let ps_m = st.pins.get_mut(&digest).unwrap();
                ps_m.set(k, false);
                if ps_m.is_empty() { st.pins.remove(&digest); }
                if k == PinKind::User { st.user_pin_seq.remove(&digest); }
                else { st.pending_s3_since.remove(&digest); self.pending_s3_notify.notify_waiters(); }
            }
        }
        self.mark_pins_dirty_locked(&mut st);
        true
    }

    pub fn stat(&self, key: &str) -> Option<(u64, &'static str, String)> {
        let digest = digest_for_key(key);
        let size = fs::metadata(self.dst_path(&digest)).ok().filter(|m| m.is_file())?.len();
        let mut st = self.state.lock().unwrap();
        self.ensure_lru_loaded(&mut st, &digest);
        let etag = st.etags.get(&digest).cloned().unwrap_or_default();
        self.expire_stale_pending_s3_locked(&mut st);
        let lbl = st.pins.get(&digest).map_or("0", |p| p.label());
        Some((size, lbl, etag))
    }

    pub fn stats(&self) -> Value {
        let (bytes, pb, psb, count, pc, psc, sb, sc) = {
            let mut st = self.state.lock().unwrap();
            self.expire_stale_pending_s3_locked(&mut st);
            let (mut pb, mut pc, mut psb, mut psc) = (0u64, 0u64, 0u64, 0u64);
            for (d, ent) in &st.lru {
                if let Some(ps) = st.pins.get(d) {
                    if ps.user { pb += ent.size; pc += 1; }
                    if ps.pending_s3 { psb += ent.size; psc += 1; }
                }
            }
            let sb: u64 = st.sparse.values().map(|sp| sp.cached_bytes()).sum();
            (st.total_bytes, pb, psb, st.lru.len() as u64, pc, psc, sb, st.sparse.len() as u64)
        };
        let (reuses, misses, idle) = self.origin_pool.stats();
        serde_json::json!({
            "bytes": bytes, "pinnedBytes": pb, "pendingS3Bytes": psb, "count": count,
            "pinnedCount": pc, "pendingS3Count": psc, "sparseBytes": sb, "sparseCount": sc,
            "sparseWindowHits": self.sparse_window_hits.load(Ordering::Relaxed),
            "sparseWindowMisses": self.sparse_window_misses.load(Ordering::Relaxed),
            "sparsePeerHits": self.sparse_peer_hits.load(Ordering::Relaxed),
            "sparseOriginHits": self.sparse_origin_hits.load(Ordering::Relaxed),
            "originConnReuses": reuses, "originConnMisses": misses, "originConnIdle": idle,
        })
    }

    pub fn has(&self, key: &str) -> bool { self.dst_path(&digest_for_key(key)).is_file() }

    pub fn open_for_read(&self, key: &str) -> Option<(fs::File, u64, String)> {
        let digest = digest_for_key(key);
        let dst = self.dst_path(&digest);
        let file = fs::File::open(&dst).ok()?;
        let meta = file.metadata().ok().filter(|m| m.is_file())?;
        let (size, now) = (meta.len(), now_unix_secs());
        let mut do_utime = false;
        let etag = {
            let mut st = self.state.lock().unwrap();
            st.access_seq += 1;
            let seq = st.access_seq;
            if let Some(ent) = st.lru.get_mut(&digest) {
                ent.seq = seq;
                if now - ent.last_utime > UTIME_THROTTLE_SECS { ent.last_utime = now; do_utime = true; }
            } else if fs::symlink_metadata(&dst).is_ok_and(|cm| cm.ino() == meta.ino() && cm.dev() == meta.dev()) {
                st.lru.insert(digest.clone(), BlobEntry { path: dst, size, seq, last_utime: now });
                st.total_bytes += size;
                self.evict_locked(&mut st, 0);
            }
            if st.user_pin_seq.contains_key(&digest) {
                st.user_pin_counter += 1;
                let c = st.user_pin_counter;
                st.user_pin_seq.insert(digest.clone(), c);
            }
            st.etags.get(&digest).cloned().unwrap_or_default()
        };
        if do_utime { touch_fd_now(&file); }
        Some((file, size, etag))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn commit_temp_tracked(
        &self, key: &str, tmp_path: &Path, size: u64, reserved: u64,
        pin_kind: Option<PinKind>, strict_pin_cap: bool, etag: &str,
    ) -> Result<(bool, u64, bool), BlobError> {
        let digest = digest_for_key(key);
        let dst = self.dst_path(&digest);
        let (mut existed, mut added_pin) = (false, false);
        let mut st = self.state.lock().unwrap();
        if reserved > 0 { st.reserved_bytes = st.reserved_bytes.saturating_sub(reserved); }
        if strict_pin_cap {
            if pin_kind == Some(PinKind::User) && size > self.config.max_pin_bytes {
                return Err(BlobError::InsufficientStorage("blob exceeds max_pin_bytes".into()));
            }
            if pin_kind == Some(PinKind::PendingS3) {
                self.expire_stale_pending_s3_locked(&mut st);
                if !st.pins.get(&digest).is_some_and(|p| p.pending_s3)
                    && self.pinned_bytes_locked(&st, PinKind::PendingS3) + size > self.config.max_pending_s3_bytes
                {
                    return Err(BlobError::InsufficientStorage("pending_s3 pin tier full".into()));
                }
            }
        }
        if st.lru.contains_key(&digest) {
            st.access_seq += 1;
            let seq = st.access_seq;
            if let Some(e) = st.lru.get_mut(&digest) { e.seq = seq; }
            if !etag.is_empty() { st.etags.insert(digest.clone(), etag.into()); }
            existed = true;
        } else {
            if let Some(sp) = st.sparse.remove(&digest) {
                st.total_bytes = st.total_bytes.saturating_sub(sp.cached_bytes());
                sp.mark_superseded_and_unlink();
            }
            self.evict_locked(&mut st, size);
            if st.total_bytes + size > self.config.max_bytes {
                return Err(BlobError::InsufficientStorage("cache full: pinned blobs cannot be evicted".into()));
            }
            if let Some(p) = dst.parent() { fs::create_dir_all(p).map_err(BlobError::Io)?; }
            match fs::hard_link(tmp_path, &dst) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => existed = true,
                Err(e) => return Err(BlobError::Io(e)),
            }
            if !existed {
                st.access_seq += 1;
                let seq = st.access_seq;
                st.lru.insert(digest.clone(), BlobEntry { path: dst, size, seq, last_utime: now_unix_secs() });
                st.total_bytes += size;
                if !etag.is_empty() { st.etags.insert(digest.clone(), etag.into()); }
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

    #[allow(clippy::too_many_arguments)]
    async fn run_inflight(
        self: &Arc<Self>, key: String, url: String, flight: Arc<Flight<InflightResult>>,
        phase: &str, timeout: Duration, pinned_ip: Option<IpAddr>, use_warm: bool, peer_url: String,
    ) {
        let t0 = Instant::now();
        let mut space = SpaceGuard::new(self, 0);
        let (mut tmp_path, mut size, mut source, mut ok, mut status, mut error) =
            (None, 0u64, "none", false, 502u16, String::new());
        let res: Result<(), BlobError> = async {
            if self.has(&key) {
                if let Some(pk) = flight.inner.lock().unwrap().pin_kind {
                    if let Err(e) = self.pin_tracked(&key, pk) { bc_log(&format!("{phase} pin skipped: {key} {e}")); }
                }
                ok = true; status = 200; source = "local";
                return Ok(());
            }
            let tp = self.new_temp_path();
            tmp_path = Some(tp.clone());
            let (mut etag, mut got_peer) = (String::new(), false);
            if !peer_url.is_empty() {
                if let Some((psz, pet)) = download_peer_to_temp(self, &peer_url, &tp).await? {
                    size = psz; etag = pet; source = "peer"; got_peer = true;
                } else {
                    let _ = fs::remove_file(&tp);
                }
            }
            if !got_peer {
                if url.is_empty() { status = 404; error = "peer miss".into(); return Ok(()); }
                let (osz, oet) = download_origin_to_temp(self, &url, &tp, timeout, pinned_ip, &mut space.reserved).await?;
                size = osz; etag = oet; source = "origin";
            }
            let r = space.take();
            let pk = flight.inner.lock().unwrap().pin_kind;
            self.commit_temp_tracked(&key, &tp, size, r, pk, false, &etag)?;
            ok = true; status = 200;
            Ok(())
        }.await;

        if let Err(e) = res {
            let (sc, msg, _) = e.to_http_err();
            status = sc;
            error = msg;
            bc_log(&format!("{phase} error: {key} {error}"));
        }
        if let Some(ref tp) = tmp_path { let _ = fs::remove_file(tp); }
        flight.finish(|g| { g.ok = ok; g.status = status; g.error = error; g.size = size; g.source = source; g.done = true; });
        {
            let mut st = self.state.lock().unwrap();
            let map = if use_warm { &mut st.warm_inflight } else { &mut st.inflight };
            if map.get(&key).is_some_and(|f| Arc::ptr_eq(f, &flight)) { map.remove(&key); }
        }
        bc_log(&format!("sbx-timing: phase={phase} source={source} key={key} bytes={size} ms={} ok={}", t0.elapsed().as_millis(), u8::from(ok)));
    }

    pub async fn fetch_or_wait(
        self: &Arc<Self>, key: &str, url: &str, pinned_ip: Option<IpAddr>, peer_url: &str,
    ) -> (Option<(fs::File, u64, String)>, u16, String, bool) {
        let timeout = Duration::from_secs_f64(PULL_THROUGH_TIMEOUT_SECS);
        for _ in 0..3 {
            if let Some(opened) = self.open_for_read(key) { return (Some(opened), 200, String::new(), true); }
            let (f_opt, is_leader) = {
                let mut st = self.state.lock().unwrap();
                if self.has(key) { (None, false) }
                else if let Some(ex) = st.inflight.get(key).cloned() { (Some(ex), false) }
                else {
                    let f = Flight::new(InflightResult::pending(None));
                    st.inflight.insert(key.into(), f.clone());
                    (Some(f), true)
                }
            };
            let Some(flight) = f_opt else {
                if let Some(o) = self.open_for_read(key) { return (Some(o), 200, String::new(), true); }
                continue;
            };
            if is_leader {
                self.run_inflight(key.into(), url.into(), flight.clone(), "pull_through", timeout, pinned_ip, false, peer_url.into()).await;
            } else if !flight.wait_until(timeout, |g| g.done).await {
                return (None, 504, "timed out waiting for inflight fetch".into(), false);
            }
            let (ok, status, err) = {
                let g = flight.inner.lock().unwrap();
                (g.ok, g.status, g.error.clone())
            };
            if ok {
                if let Some(o) = self.open_for_read(key) { return (Some(o), 200, String::new(), false); }
                continue;
            }
            return (None, status, if err.is_empty() { "pull-through failed".into() } else { err }, false);
        }
        (None, 500, "cached blob evicted concurrently".into(), false)
    }

    pub fn warm(self: &Arc<Self>, key: &str, url: &str, pinned_ip: Option<IpAddr>, pin_kind: Option<PinKind>) -> &'static str {
        let flight = {
            let mut st = self.state.lock().unwrap();
            let digest = digest_for_key(key);
            if self.has(key) {
                self.ensure_lru_loaded(&mut st, &digest);
                if let Some(pk) = pin_kind {
                    if let Err(e) = self.set_pin_locked(&mut st, &digest, pk, false) {
                        bc_log(&format!("warm pin skipped: {key} {e}"));
                    }
                }
                return "present";
            }
            if let Some(ex) = st.inflight.get(key).or_else(|| st.warm_inflight.get(key)).cloned() {
                if let Some(pk) = pin_kind {
                    let mut g = ex.inner.lock().unwrap();
                    if g.pin_kind.is_none() { g.pin_kind = Some(pk); }
                }
                return "warming";
            }
            let f = Flight::new(InflightResult::pending(pin_kind));
            st.warm_inflight.insert(key.into(), f.clone());
            f
        };
        let (st_c, k_s, u_s, sem) = (self.clone(), key.to_string(), url.to_string(), self.warm_sem.clone());
        tokio::spawn(async move {
            let _permit = sem.acquire_owned().await.ok();
            st_c.run_inflight(k_s, u_s, flight, "cache_warm", Duration::from_secs_f64(WARM_TIMEOUT_SECS), pinned_ip, true, String::new()).await;
        });
        "warming"
    }

    pub fn close(&self) {
        self.origin_pool.close_all();
        let all_sp: Vec<Arc<SparseBlob>> = self.state.lock().unwrap().sparse.values().cloned().collect();
        for sp in all_sp {
            if sp.inner.lock().unwrap().dirty_writes > 0 && !sp.superseded.load(Ordering::Relaxed) { sp.save_meta(); }
        }
        self.pins_stop.store(true, Ordering::Release);
        self.pins_notify.notify_waiters();
        self.flush_pins_blocking();
    }
}

fn cleanup_dir_entries(dir: &Path) {
    if let Ok(entries) = fs::read_dir(dir) {
        for ent in entries.flatten() { let _ = fs::remove_file(ent.path()); }
    }
}

fn remove_sparse_tmps(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for ent in entries.flatten() {
        let p = ent.path();
        if ent.file_type().is_ok_and(|t| t.is_dir()) { remove_sparse_tmps(&p); }
        else if ent.file_name().to_str().is_some_and(|n| n.contains(".tmp")) { let _ = fs::remove_file(p); }
    }
}

fn walk_blobs_dir(dir: &Path, out: &mut Vec<(u128, String, PathBuf, u64)>) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for ent in entries.flatten() {
        let p = ent.path();
        if ent.file_type().is_ok_and(|t| t.is_dir()) { walk_blobs_dir(&p, out); }
        else if let Some(meta) = fs::symlink_metadata(&p).ok().filter(|m| m.is_file()) {
            if let Some(name) = ent.file_name().to_str() { out.push((mtime_ns(&meta), name.into(), p, meta.len())); }
        }
    }
}

fn walk_sparse_dir(dir: &Path, out: &mut Vec<(u128, Arc<SparseBlob>)>) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    let (mut subdirs, mut data_n, mut meta_n) = (Vec::new(), HashSet::new(), HashSet::new());
    for ent in entries.flatten() {
        let p = ent.path();
        if ent.file_type().is_ok_and(|t| t.is_dir()) { subdirs.push(p); }
        else if let Some(n) = ent.file_name().to_str() {
            if let Some(d) = n.strip_suffix(".data") { data_n.insert(d.to_string()); }
            else if let Some(d) = n.strip_suffix(".meta") { meta_n.insert(d.to_string()); }
        }
    }
    for o in data_n.difference(&meta_n) { unlink_sparse_files(&dir.join(format!("{o}.data")), Path::new("")); }
    for o in meta_n.difference(&data_n) { unlink_sparse_files(Path::new(""), &dir.join(format!("{o}.meta"))); }
    let mut both: Vec<String> = data_n.intersection(&meta_n).cloned().collect();
    both.sort();
    for d in both {
        let (dp, mp) = (dir.join(format!("{d}.data")), dir.join(format!("{d}.meta")));
        match SparseBlob::load_from_disk(&d, &dp, &mp) {
            Ok((mt, sp)) => out.push((mt, sp)),
            Err(_) => unlink_sparse_files(&dp, &mp),
        }
    }
    for sub in subdirs { walk_sparse_dir(&sub, out); }
}

fn write_pins_payload_sync(pins_path: &Path, payload: &PinsPayload) -> Result<(), i32> {
    let raw = serde_json::to_vec(payload).map_err(|e| { bc_log(&format!("pins.json serialize: {e}")); libc::EIO })?;
    atomic_write_file(pins_path, &raw, true, false).map_err(|e| {
        bc_log(&format!("pins.json save error: {e}"));
        e.raw_os_error().unwrap_or(libc::EIO)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blob_cache::config::DEFAULT_PEER_PORT;

    fn test_cfg(cache_dir: PathBuf, max_bytes: u64) -> BlobCacheConfig {
        BlobCacheConfig {
            listen: "127.0.0.1".into(), port: 0, cache_dir, max_bytes, max_fs_fraction: 0.85,
            max_pin_bytes: max_bytes / 2, max_pending_s3_bytes: max_bytes / 2,
            pending_s3_ttl_seconds: 3600.0, drain_timeout_seconds: 10.0, peer_port: DEFAULT_PEER_PORT,
            hmac_key: b"k".to_vec(), ready_file: None,
            allow_https_peer: false, allow_loopback_peer: true, allow_insecure_origin: true, allow_private_origin: true,
            range_threshold_bytes: 1024 * 1024, range_chunk_bytes: 256 * 1024, range_workers: 4,
            sparse_window_bytes: 4096, sparse_coalesce_bytes: 8192,
        }
    }

    #[test]
    fn reserve_enospc_and_pins_roundtrip() {
        let dir = std::env::temp_dir().join(format!("sbx-rs-store-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = BlobStore::new(test_cfg(dir.clone(), 200));
        let t1 = store.new_temp_path();
        fs::write(&t1, vec![b'a'; 120]).unwrap();
        store.commit_temp_tracked("overlays/b1", &t1, 120, 0, None, true, "").unwrap();
        assert!(store.has("overlays/b1"));

        let r = store.reserve_space(150);
        assert_eq!(r, 150);
        assert!(!store.has("overlays/b1"));
        store.release_space(r);

        let t2 = store.new_temp_path();
        fs::write(&t2, vec![b'b'; 100]).unwrap();
        store.commit_temp_tracked("overlays/b2", &t2, 100, 0, Some(PinKind::User), true, "").unwrap();
        assert!(!store.evict_for_enospc(10));
        assert!(store.has("overlays/b2"));

        store.flush_pins_blocking();
        drop(store);
        let store2 = BlobStore::new(test_cfg(dir.clone(), 200));
        assert_eq!(store2.pin_label("overlays/b2"), "user");
        let mut reserved = 0u64;
        store2.reserve_up_to(&mut reserved, 50);
        assert!(reserved >= 50);
        store2.release_space(reserved);
        let _ = fs::remove_dir_all(&dir);
    }
}
