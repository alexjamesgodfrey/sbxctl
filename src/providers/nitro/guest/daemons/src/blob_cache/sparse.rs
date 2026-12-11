use crate::blob_cache::auth::{digest_for_key, is_range_syntax, parse_byte_range, RangeParse};
use crate::blob_cache::config::{
    log_line, now_unix_secs, PULL_THROUGH_TIMEOUT_SECS,
};
use crate::blob_cache::ssrf::{parse_origin_url_for_connect, ParsedOrigin};
use crate::blob_cache::store::{
    ftruncate_retry, pwrite_all, unlink_sparse_files, BlobEntry, BlobError, BlobStore,
    SparseInitFlight,
};
use crate::blob_cache::upstream::fetch_upstream_range;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io;
use std::net::IpAddr;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;

pub struct WindowFlight {
    pub notify: Notify,
    pub inner: Mutex<WindowFlightState>,
}

pub struct WindowFlightState {
    pub done: bool,
    pub ok: bool,
    pub status: u16,
    pub error: String,
    pub source: &'static str,
}

impl WindowFlight {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            notify: Notify::new(),
            inner: Mutex::new(WindowFlightState {
                done: false,
                ok: false,
                status: 502,
                error: String::new(),
                source: "",
            }),
        })
    }

    pub fn complete_ok(&self, source: &'static str) {
        {
            let mut g = self.inner.lock().unwrap();
            g.ok = true;
            g.status = 200;
            g.source = source;
            g.done = true;
        }
        self.notify.notify_waiters();
    }

    pub fn complete_err(&self, status: u16, error: String) {
        {
            let mut g = self.inner.lock().unwrap();
            g.ok = false;
            g.status = status;
            g.error = error;
            g.done = true;
        }
        self.notify.notify_waiters();
    }

    pub fn is_done(&self) -> bool {
        self.inner.lock().unwrap().done
    }
}

#[derive(Serialize, Deserialize)]
struct SparseMetaDisk {
    version: Option<u32>,
    key: String,
    digest: Option<String>,
    #[serde(rename = "totalSize")]
    total_size: u64,
    #[serde(rename = "windowSize")]
    window_size: u64,
    #[serde(rename = "tailCachedFrom")]
    tail_cached_from: Option<u64>,
    #[serde(default)]
    etag: Option<String>,
    #[serde(rename = "bitmapB64")]
    bitmap_b64: String,
}

pub struct SparseInner {
    pub bitmap: Vec<u8>,
    pub tail_cached_from: u64,
    pub etag: String,
    pub file: Option<Arc<fs::File>>,
    pub inflight_windows: HashMap<u64, Arc<WindowFlight>>,
    pub dirty_writes: u64,
    pub present_windows: u64,
    pub cached_bytes: u64,
}

pub struct SparseBlob {
    pub digest: String,
    pub key: String,
    pub data_path: PathBuf,
    pub meta_path: PathBuf,
    pub total_size: u64,
    pub window_size: u64,
    pub num_windows: u64,
    pub inner: Mutex<SparseInner>,
    pub cached_bytes_atomic: AtomicU64,
    pub active_ops: AtomicU64,
    pub seq: AtomicU64,
    pub superseded: AtomicBool,
    pub unlinked: AtomicBool,
}

impl SparseBlob {
    pub fn new(
        digest: String,
        key: String,
        data_path: PathBuf,
        meta_path: PathBuf,
        total_size: u64,
        window_size: u64,
        file: Option<Arc<fs::File>>,
        bitmap_opt: Option<Vec<u8>>,
        tail_cached_from_opt: Option<u64>,
        etag: String,
    ) -> Self {
        let ws = window_size.max(1);
        let num_windows = if total_size > 0 {
            (total_size + ws - 1) / ws
        } else {
            0
        };
        let bmap_len = ((num_windows + 7) / 8) as usize;
        let bitmap = match bitmap_opt {
            Some(b) if b.len() == bmap_len => b,
            _ => vec![0u8; bmap_len],
        };
        let tail_cached_from = match tail_cached_from_opt {
            Some(v) => v.min(total_size),
            None => total_size,
        };
        let sp = Self {
            digest,
            key,
            data_path,
            meta_path,
            total_size,
            window_size: ws,
            num_windows,
            inner: Mutex::new(SparseInner {
                bitmap,
                tail_cached_from,
                etag,
                file,
                inflight_windows: HashMap::new(),
                dirty_writes: 0,
                present_windows: 0,
                cached_bytes: 0,
            }),
            cached_bytes_atomic: AtomicU64::new(0),
            active_ops: AtomicU64::new(0),
            seq: AtomicU64::new(0),
            superseded: AtomicBool::new(false),
            unlinked: AtomicBool::new(false),
        };
        let cached = {
            let mut g = sp.inner.lock().unwrap();
            recompute_counts(&mut g, total_size, ws, num_windows);
            g.cached_bytes
        };
        sp.cached_bytes_atomic.store(cached, Ordering::Relaxed);
        sp
    }

    pub fn load_from_disk(
        digest: &str,
        dpath: &Path,
        mpath: &Path,
    ) -> Result<(u128, Arc<Self>), ()> {
        let meta_str = fs::read_to_string(mpath).map_err(|_| ())?;
        let meta: SparseMetaDisk = serde_json::from_str(&meta_str).map_err(|_| ())?;
        let st = fs::symlink_metadata(dpath).map_err(|_| ())?;
        if !st.is_file() || meta.total_size == 0 || st.len() != meta.total_size {
            return Err(());
        }
        let bitmap_raw = B64.decode(meta.bitmap_b64.as_bytes()).map_err(|_| ())?;
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(dpath)
            .map_err(|_| ())?;
        let mtime = ((st.mtime() as i128) * 1_000_000_000 + (st.mtime_nsec() as i128)).max(0) as u128;
        let sp = Arc::new(Self::new(
            digest.to_string(),
            meta.key,
            dpath.to_path_buf(),
            mpath.to_path_buf(),
            meta.total_size,
            meta.window_size,
            Some(Arc::new(file)),
            Some(bitmap_raw),
            meta.tail_cached_from,
            meta.etag.unwrap_or_default(),
        ));
        Ok((mtime, sp))
    }

    pub fn cached_bytes(&self) -> u64 {
        self.cached_bytes_atomic.load(Ordering::Relaxed)
    }

    pub fn etag(&self) -> String {
        self.inner.lock().unwrap().etag.clone()
    }

    pub fn mark_superseded_and_unlink(&self) {
        self.superseded.store(true, Ordering::Release);
        if self.active_ops.load(Ordering::Acquire) == 0 {
            self.inner.lock().unwrap().file = None;
        }
        if !self.unlinked.swap(true, Ordering::AcqRel) {
            unlink_sparse_files(&self.data_path, &self.meta_path);
        }
    }

    pub fn save_meta(&self) {
        if let Some(parent) = self.meta_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let pid = std::process::id();
        let seq = self.seq.load(Ordering::Relaxed);
        let ns = now_unix_secs().to_bits();
        let tmp = self
            .meta_path
            .with_file_name(format!("{}.{}.{seq}.{ns:x}.tmp", self.digest, pid));
        let payload = {
            let g = self.inner.lock().unwrap();
            serde_json::json!({
                "version": 1,
                "key": self.key,
                "digest": self.digest,
                "totalSize": self.total_size,
                "windowSize": self.window_size,
                "tailCachedFrom": g.tail_cached_from,
                "etag": g.etag,
                "bitmapB64": B64.encode(&g.bitmap),
            })
        };
        let write_ok = (|| -> io::Result<()> {
            let raw = serde_json::to_vec(&payload)
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            let mut f = fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?;
            use std::io::Write;
            f.write_all(&raw)?;
            drop(f);
            fs::rename(&tmp, &self.meta_path)?;
            Ok(())
        })();
        match write_ok {
            Ok(()) => {
                self.inner.lock().unwrap().dirty_writes = 0;
            }
            Err(e) => {
                log_line(&format!(
                    "sparse meta save error: {} {e}",
                    self.meta_path.display()
                ));
                let _ = fs::remove_file(&tmp);
            }
        }
    }

    pub fn record_written_span(&self, r_start: u64, r_end: u64) -> (u64, bool) {
        if self.total_size == 0 || r_end < r_start {
            return (0, false);
        }
        let mut g = self.inner.lock().unwrap();
        let old_bytes = g.cached_bytes;
        if r_end >= self.total_size - 1 && r_start < g.tail_cached_from {
            g.tail_cached_from = r_start;
        }
        let w0 = r_start / self.window_size;
        let w1 = (self.num_windows.saturating_sub(1)).min(r_end / self.window_size);
        for idx in w0..=w1 {
            let (ws, we) = window_bounds(idx, self.total_size, self.window_size);
            if r_start <= ws && r_end.saturating_add(1) >= we {
                let byte_i = (idx >> 3) as usize;
                let bit = 1u8 << (idx & 7);
                if byte_i < g.bitmap.len() {
                    g.bitmap[byte_i] |= bit;
                }
            }
        }
        recompute_counts(&mut g, self.total_size, self.window_size, self.num_windows);
        g.dirty_writes += 1;
        let added = g.cached_bytes.saturating_sub(old_bytes);
        self.cached_bytes_atomic
            .store(g.cached_bytes, Ordering::Relaxed);
        let complete = is_complete_inner(&g, self.num_windows);
        (added, complete)
    }

    pub fn is_complete(&self) -> bool {
        let g = self.inner.lock().unwrap();
        is_complete_inner(&g, self.num_windows)
    }
}

fn window_bounds(idx: u64, total_size: u64, window_size: u64) -> (u64, u64) {
    let ws = idx * window_size;
    let we = total_size.min(ws + window_size);
    (ws, we)
}

fn has_window_bitmap(bitmap: &[u8], idx: u64, num_windows: u64) -> bool {
    if idx >= num_windows {
        return false;
    }
    let byte_i = (idx >> 3) as usize;
    if byte_i >= bitmap.len() {
        return false;
    }
    (bitmap[byte_i] & (1u8 << (idx & 7))) != 0
}

fn recompute_counts(g: &mut SparseInner, total_size: u64, window_size: u64, num_windows: u64) {
    let mut present = 0u64;
    let mut cached = 0u64;
    for idx in 0..num_windows {
        let (ws, we) = window_bounds(idx, total_size, window_size);
        if has_window_bitmap(&g.bitmap, idx, num_windows) {
            present += 1;
            cached += we - ws;
        } else if we > g.tail_cached_from {
            cached += we - ws.max(g.tail_cached_from);
        }
    }
    g.present_windows = present;
    g.cached_bytes = cached;
}

fn covers_range_inner(
    g: &SparseInner,
    start: u64,
    end: u64,
    window_size: u64,
    num_windows: u64,
) -> bool {
    if start > end {
        return true;
    }
    if start >= g.tail_cached_from {
        return true;
    }
    let check_end = end.min(g.tail_cached_from.saturating_sub(1));
    let w0 = start / window_size;
    let w1 = check_end / window_size;
    for idx in w0..=w1 {
        if !has_window_bitmap(&g.bitmap, idx, num_windows) {
            return false;
        }
    }
    true
}

fn is_complete_inner(g: &SparseInner, num_windows: u64) -> bool {
    if num_windows == 0 {
        return true;
    }
    g.present_windows >= num_windows || g.tail_cached_from == 0
}

pub enum SparseRangeLookup {
    Hit {
        file: fs::File,
        total_size: u64,
        start: u64,
        end: u64,
        etag: String,
    },
    Unsatisfiable(u64),
    None,
}

impl BlobStore {
    fn touch_sparse_locked(&self, st: &mut crate::blob_cache::store::StoreState, sp: &Arc<SparseBlob>) {
        st.access_seq += 1;
        let seq = st.access_seq;
        sp.seq.store(seq, Ordering::Relaxed);
        st.sparse.entry(sp.digest.clone()).or_insert_with(|| sp.clone());
    }

    fn promote_sparse_locked(
        &self,
        st: &mut crate::blob_cache::store::StoreState,
        entry: &Arc<SparseBlob>,
    ) -> bool {
        let digest = &entry.digest;
        let dst = self.dst_path(digest);
        let mut existed = st.lru.contains_key(digest) || dst.is_file();
        if !existed {
            if let Some(parent) = dst.parent() {
                if fs::create_dir_all(parent).is_err() {
                    return false;
                }
            }
            match fs::hard_link(&entry.data_path, &dst) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    existed = true;
                }
                Err(e) => {
                    log_line(&format!("sparse promote link error: {} {e}", dst.display()));
                    return false;
                }
            }
        }
        st.sparse.remove(digest);
        let cached = entry.cached_bytes();
        st.total_bytes = st.total_bytes.saturating_sub(cached);
        if !st.lru.contains_key(digest) {
            st.access_seq += 1;
            let seq = st.access_seq;
            st.lru.insert(
                digest.clone(),
                BlobEntry {
                    path: dst,
                    size: entry.total_size,
                    seq,
                    last_utime: now_unix_secs(),
                },
            );
            st.total_bytes += entry.total_size;
        }
        let et = entry.etag();
        if !et.is_empty() {
            st.etags.insert(digest.clone(), et);
        }
        entry.mark_superseded_and_unlink();
        self.evict_locked(st, 0);
        let _ = existed;
        true
    }

    fn release_sparse_entry(&self, entry: &Arc<SparseBlob>, try_promote: bool) {
        // Check if active_ops reaches 0 under state lock so promotion and active_ops never race.
        let mut need_save = false;
        {
            let st = self.state.lock().unwrap();
            let prev = entry.active_ops.fetch_sub(1, Ordering::AcqRel);
            if prev <= 1 {
                if entry.superseded.load(Ordering::Acquire) {
                    entry.mark_superseded_and_unlink();
                } else if try_promote
                    && st
                        .sparse
                        .get(&entry.digest)
                        .map(|p| Arc::ptr_eq(p, entry))
                        .unwrap_or(false)
                    && entry.is_complete()
                {
                    need_save = true;
                }
            }
            drop(st);
        }
        if need_save {
            entry.save_meta();
            let mut st = self.state.lock().unwrap();
            if entry.active_ops.load(Ordering::Acquire) == 0
                && !entry.superseded.load(Ordering::Acquire)
                && st
                    .sparse
                    .get(&entry.digest)
                    .map(|p| Arc::ptr_eq(p, entry))
                    .unwrap_or(false)
                && entry.is_complete()
            {
                self.promote_sparse_locked(&mut st, entry);
            }
        }
    }

    fn maybe_promote_sparse(&self, entry: &Arc<SparseBlob>) -> bool {
        let can_try = {
            let st = self.state.lock().unwrap();
            st.sparse
                .get(&entry.digest)
                .map(|p| Arc::ptr_eq(p, entry))
                .unwrap_or(false)
                && entry.active_ops.load(Ordering::Acquire) == 0
                && !entry.superseded.load(Ordering::Acquire)
                && entry.is_complete()
        };
        if !can_try {
            return false;
        }
        entry.save_meta();
        let mut st = self.state.lock().unwrap();
        if st
            .sparse
            .get(&entry.digest)
            .map(|p| Arc::ptr_eq(p, entry))
            .unwrap_or(false)
            && entry.active_ops.load(Ordering::Acquire) == 0
            && !entry.superseded.load(Ordering::Acquire)
            && entry.is_complete()
        {
            return self.promote_sparse_locked(&mut st, entry);
        }
        false
    }

    pub fn open_sparse_range_if_present(&self, key: &str, range_hdr: &str) -> SparseRangeLookup {
        let digest = digest_for_key(key);
        let (entry, start, end) = {
            let st = self.state.lock().unwrap();
            let Some(entry) = st.sparse.get(&digest).cloned() else {
                return SparseRangeLookup::None;
            };
            if entry.superseded.load(Ordering::Acquire) {
                return SparseRangeLookup::None;
            }
            match parse_byte_range(range_hdr, entry.total_size) {
                RangeParse::Unsatisfiable => {
                    return SparseRangeLookup::Unsatisfiable(entry.total_size);
                }
                RangeParse::Ignore => return SparseRangeLookup::None,
                RangeParse::Span(s, e) => {
                    entry.active_ops.fetch_add(1, Ordering::AcqRel);
                    (entry, s, e)
                }
            }
        };

        struct OpsGuard<'a>(&'a BlobStore, &'a Arc<SparseBlob>);
        impl Drop for OpsGuard<'_> {
            fn drop(&mut self) {
                self.0.release_sparse_entry(self.1, false);
            }
        }
        let _guard = OpsGuard(self, &entry);

        let etag = {
            let g = entry.inner.lock().unwrap();
            if entry.superseded.load(Ordering::Acquire)
                || !covers_range_inner(&g, start, end, entry.window_size, entry.num_windows)
            {
                return SparseRangeLookup::None;
            }
            g.etag.clone()
        };

        let file = match fs::File::open(&entry.data_path) {
            Ok(f) => f,
            Err(_) => {
                if let Some((f, sz, et)) = self.open_for_read(key) {
                    return SparseRangeLookup::Hit {
                        file: f,
                        total_size: sz,
                        start,
                        end,
                        etag: et,
                    };
                }
                return SparseRangeLookup::None;
            }
        };

        self.sparse_window_hits.fetch_add(1, Ordering::Relaxed);
        {
            let mut st = self.state.lock().unwrap();
            if st
                .sparse
                .get(&digest)
                .map(|p| Arc::ptr_eq(p, &entry))
                .unwrap_or(false)
            {
                self.touch_sparse_locked(&mut st, &entry);
            }
        }

        SparseRangeLookup::Hit {
            file,
            total_size: entry.total_size,
            start,
            end,
            etag,
        }
    }

    async fn init_sparse_blob(
        self: &Arc<Self>,
        key: &str,
        digest: &str,
        range_hdr: &str,
        origin_parsed: Option<&ParsedOrigin>,
        pinned_ip: Option<IpAddr>,
        peer_url: &str,
        flight: &Arc<SparseInitFlight>,
    ) {
        let sparse_buf_cap = self.config.sparse_coalesce_bytes.max(4 * 1024 * 1024);
        let mut tmp_data: Option<PathBuf> = None;
        let mut pre_res: u64 = 0;

        let mut out_ok = false;
        let mut out_status = 502u16;
        let mut out_error = String::new();
        let mut out_entry: Option<Arc<SparseBlob>> = None;
        let mut out_source = String::new();
        let mut out_unsat: Option<u64> = None;

        let res: Result<(), BlobError> = async {
            let trimmed = range_hdr.trim();
            let (upstream_range, allow_200, fetch_n) =
                if let Some(suf_s) = trimmed.get(7..).filter(|_| {
                    trimmed.len() > 7
                        && trimmed[..7].eq_ignore_ascii_case("bytes=-")
                        && trimmed[7..].bytes().all(|b| b.is_ascii_digit())
                }) {
                    let suffix_n: u64 = suf_s.parse().unwrap_or(u64::MAX);
                    if suffix_n == 0 {
                        out_status = 416;
                        out_unsat = Some(0);
                        out_error = "unsatisfiable range".to_string();
                        return Ok(());
                    }
                    let fn_b = suffix_n.min(sparse_buf_cap);
                    (format!("bytes=-{fn_b}"), true, fn_b)
                } else {
                    match parse_explicit_range_bounds(trimmed) {
                        Some((req_start, req_end_opt)) => {
                            let w = self.config.sparse_window_bytes;
                            let ws = (req_start / w) * w;
                            let max_we = ws + self.config.sparse_coalesce_bytes - 1;
                            let we = if let Some(req_end) = req_end_opt {
                                max_we.min((ws + w - 1).max(((req_end / w) + 1) * w - 1))
                            } else {
                                max_we
                            };
                            (
                                format!("bytes={ws}-{we}"),
                                req_start == 0,
                                we - ws + 1,
                            )
                        }
                        None => {
                            out_status = 400;
                            out_error = "invalid Range header".to_string();
                            return Ok(());
                        }
                    }
                };

            pre_res = self.reserve_sparse_space(self.config.max_bytes.min(fetch_n))?;
            let (data, rs, re_end, total_size, etag, src) = fetch_upstream_range(
                self,
                origin_parsed,
                pinned_ip,
                &upstream_range,
                peer_url,
                "",
                allow_200,
                sparse_buf_cap,
            )
            .await?;

            let (data_path, meta_path) = self.sparse_paths(digest);
            if let Some(parent) = data_path.parent() {
                fs::create_dir_all(parent).map_err(BlobError::Io)?;
            }
            let pid = std::process::id();
            let seq = self.state.lock().unwrap().access_seq + 1;
            let tp = data_path.with_file_name(format!(
                "{digest}.data.{pid}.{seq}.{:x}.tmp",
                now_unix_secs().to_bits()
            ));
            tmp_data = Some(tp.clone());
            {
                let f = fs::OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .mode(0o600)
                    .open(&tp)
                    .map_err(BlobError::Io)?;
                ftruncate_retry(&f, total_size, Some(self))?;
                pwrite_all(&f, &data, rs, Some(self))?;
            }

            let new_entry = Arc::new(SparseBlob::new(
                digest.to_string(),
                key.to_string(),
                data_path.clone(),
                meta_path,
                total_size,
                self.config.sparse_window_bytes,
                None,
                None,
                None,
                etag,
            ));
            let (added, _) = new_entry.record_written_span(rs, re_end);

            let mut need_promote = false;
            let mut need_save = false;
            {
                let mut st = self.state.lock().unwrap();
                if pre_res > 0 {
                    st.reserved_bytes = st.reserved_bytes.saturating_sub(pre_res);
                    pre_res = 0;
                }
                if st.lru.contains_key(digest) {
                    if let Some(ref p) = tmp_data {
                        let _ = fs::remove_file(p);
                    }
                    tmp_data = None;
                    out_ok = true;
                    out_status = 200;
                    out_source = "local".to_string();
                    return Ok(());
                }
                if let Some(existing) = st.sparse.get(digest).cloned() {
                    if let Some(ref p) = tmp_data {
                        let _ = fs::remove_file(p);
                    }
                    tmp_data = None;
                    out_entry = Some(existing);
                } else {
                    self.evict_locked(&mut st, added);
                    if st.total_bytes + st.reserved_bytes + added > self.config.max_bytes {
                        return Err(BlobError::InsufficientStorage(
                            "cache full: pinned blobs cannot be evicted".to_string(),
                        ));
                    }
                    fs::rename(&tp, &data_path).map_err(BlobError::Io)?;
                    tmp_data = None;
                    let rw_file = fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(&data_path)
                        .map_err(BlobError::Io)?;
                    new_entry.inner.lock().unwrap().file = Some(Arc::new(rw_file));
                    self.touch_sparse_locked(&mut st, &new_entry);
                    st.total_bytes += added;
                    out_entry = Some(new_entry.clone());
                    need_save = true;
                    need_promote = new_entry.is_complete();
                }
                self.sparse_window_misses.fetch_add(1, Ordering::Relaxed);
                if src == "peer" {
                    self.sparse_peer_hits.fetch_add(1, Ordering::Relaxed);
                } else {
                    self.sparse_origin_hits.fetch_add(1, Ordering::Relaxed);
                }
            }
            if need_save {
                new_entry.save_meta();
            }
            if need_promote {
                self.maybe_promote_sparse(&new_entry);
            }
            out_ok = true;
            out_status = 200;
            out_source = src.to_string();
            Ok(())
        }
        .await;

        if let Err(e) = res {
            match e {
                BlobError::RangeUnsatisfiable(t) => {
                    out_status = 416;
                    out_unsat = Some(t);
                    out_error = format!("unsatisfiable range for total={t}");
                }
                BlobError::PayloadTooLarge(m) => {
                    out_status = 413;
                    out_error = m;
                }
                BlobError::InsufficientStorage(m) => {
                    out_status = 507;
                    out_error = m;
                }
                BlobError::OriginHttp(st_code, m) => {
                    out_status = st_code;
                    out_error = m;
                }
                BlobError::Validation(m) => {
                    out_status = 400;
                    out_error = m;
                }
                other => {
                    out_status = 502;
                    out_error = other.to_string();
                }
            }
        }

        if pre_res > 0 {
            self.release_space(pre_res);
        }
        if let Some(ref p) = tmp_data {
            let _ = fs::remove_file(p);
        }
        {
            let mut g = flight.inner.lock().unwrap();
            g.ok = out_ok;
            g.status = out_status;
            g.error = out_error;
            g.entry = out_entry;
            g.source = out_source;
            g.unsatisfiable_total = out_unsat;
            g.done = true;
        }
        {
            let mut st = self.state.lock().unwrap();
            if st
                .sparse_init
                .get(digest)
                .map(|f| Arc::ptr_eq(f, flight))
                .unwrap_or(false)
            {
                st.sparse_init.remove(digest);
            }
        }
        flight.notify.notify_waiters();
    }

    pub async fn fetch_range(
        self: &Arc<Self>,
        key: &str,
        range_hdr: &str,
        origin_url: &str,
        pinned_ip: Option<IpAddr>,
        peer_url: &str,
    ) -> (Option<(fs::File, u64, u64, u64, String)>, u16, String, String, u64) {
        if !is_range_syntax(range_hdr) {
            return (
                None,
                400,
                "invalid Range header".to_string(),
                "none".to_string(),
                0,
            );
        }
        let digest = digest_for_key(key);
        let origin_parsed: Option<ParsedOrigin> = if origin_url.is_empty() {
            None
        } else {
            parse_origin_url_for_connect(origin_url).ok()
        };
        let sparse_buf_cap = self.config.sparse_coalesce_bytes.max(4 * 1024 * 1024);
        let timeout = Duration::from_secs_f64(PULL_THROUGH_TIMEOUT_SECS);

        for _attempt in 0..8 {
            if let Some((f, total_size, etag)) = self.open_for_read(key) {
                match parse_byte_range(range_hdr, total_size) {
                    RangeParse::Unsatisfiable => {
                        return (
                            None,
                            416,
                            "unsatisfiable range".to_string(),
                            "local".to_string(),
                            total_size,
                        );
                    }
                    RangeParse::Ignore => {
                        return (
                            None,
                            400,
                            "invalid Range header".to_string(),
                            "local".to_string(),
                            0,
                        );
                    }
                    RangeParse::Span(s, e) => {
                        return (
                            Some((f, total_size, s, e, etag)),
                            200,
                            String::new(),
                            "local".to_string(),
                            0,
                        );
                    }
                }
            }

            let (entry_opt, init_flight_opt, is_init_leader) = {
                let mut st = self.state.lock().unwrap();
                if let Some(sp) = st.sparse.get(&digest).cloned() {
                    if !sp.superseded.load(Ordering::Acquire) {
                        sp.active_ops.fetch_add(1, Ordering::AcqRel);
                        (Some(sp), None, false)
                    } else {
                        let f = st.sparse_init.get(&digest).cloned();
                        if let Some(existing) = f {
                            (None, Some(existing), false)
                        } else {
                            let new_f = SparseInitFlight::new(key.to_string());
                            st.sparse_init.insert(digest.clone(), new_f.clone());
                            (None, Some(new_f), true)
                        }
                    }
                } else if let Some(existing) = st.sparse_init.get(&digest).cloned() {
                    (None, Some(existing), false)
                } else {
                    let new_f = SparseInitFlight::new(key.to_string());
                    st.sparse_init.insert(digest.clone(), new_f.clone());
                    (None, Some(new_f), true)
                }
            };

            let Some(entry) = entry_opt else {
                let init_flight = init_flight_opt.unwrap();
                if is_init_leader {
                    self.init_sparse_blob(
                        key,
                        &digest,
                        range_hdr,
                        origin_parsed.as_ref(),
                        pinned_ip,
                        peer_url,
                        &init_flight,
                    )
                    .await;
                } else {
                    let waited = tokio::time::timeout(timeout, async {
                        loop {
                            let notified = init_flight.notify.notified();
                            if init_flight.inner.lock().unwrap().done {
                                return;
                            }
                            notified.await;
                        }
                    })
                    .await;
                    if waited.is_err() {
                        return (
                            None,
                            504,
                            "timed out waiting for sparse blob init".to_string(),
                            "none".to_string(),
                            0,
                        );
                    }
                }

                let (ok, status, err, entry_res, init_src, unsat_total) = {
                    let g = init_flight.inner.lock().unwrap();
                    (
                        g.ok,
                        g.status,
                        g.error.clone(),
                        g.entry.clone(),
                        g.source.clone(),
                        g.unsatisfiable_total.unwrap_or(0),
                    )
                };
                if !ok {
                    if !is_init_leader
                        && (status == 416 || (status == 404 && origin_parsed.is_some()))
                    {
                        continue;
                    }
                    return (None, status, err, "none".to_string(), unsat_total);
                }
                let Some(entry) = entry_res else {
                    continue;
                };
                let entry_active = {
                    let st = self.state.lock().unwrap();
                    if st
                        .sparse
                        .get(&digest)
                        .map(|p| Arc::ptr_eq(p, &entry))
                        .unwrap_or(false)
                        && !entry.superseded.load(Ordering::Acquire)
                    {
                        entry.active_ops.fetch_add(1, Ordering::AcqRel);
                        true
                    } else {
                        false
                    }
                };
                if !entry_active {
                    continue;
                }

                struct EntryOpsGuard<'a>(&'a BlobStore, &'a Arc<SparseBlob>, bool);
                impl Drop for EntryOpsGuard<'_> {
                    fn drop(&mut self) {
                        self.0.release_sparse_entry(self.1, self.2);
                    }
                }
                let _guard = EntryOpsGuard(self, &entry, false);

                match parse_byte_range(range_hdr, entry.total_size) {
                    RangeParse::Unsatisfiable => {
                        return (
                            None,
                            416,
                            "unsatisfiable range".to_string(),
                            "sparse".to_string(),
                            entry.total_size,
                        );
                    }
                    RangeParse::Ignore => {
                        return (
                            None,
                            400,
                            "invalid Range header".to_string(),
                            "sparse".to_string(),
                            0,
                        );
                    }
                    RangeParse::Span(start, end) => {
                        let (covered, etag) = {
                            let g = entry.inner.lock().unwrap();
                            (
                                !entry.superseded.load(Ordering::Acquire)
                                    && covers_range_inner(
                                        &g,
                                        start,
                                        end,
                                        entry.window_size,
                                        entry.num_windows,
                                    ),
                                g.etag.clone(),
                            )
                        };
                        if covered {
                            let Ok(f) = fs::File::open(&entry.data_path) else {
                                continue;
                            };
                            if !is_init_leader {
                                self.sparse_window_hits.fetch_add(1, Ordering::Relaxed);
                            }
                            {
                                let mut st = self.state.lock().unwrap();
                                if st
                                    .sparse
                                    .get(&digest)
                                    .map(|p| Arc::ptr_eq(p, &entry))
                                    .unwrap_or(false)
                                {
                                    self.touch_sparse_locked(&mut st, &entry);
                                }
                            }
                            let src_out = if init_src.is_empty() {
                                "origin".to_string()
                            } else {
                                init_src
                            };
                            return (
                                Some((f, entry.total_size, start, end, etag)),
                                200,
                                String::new(),
                                src_out,
                                0,
                            );
                        }
                    }
                }
                continue;
            };

            // Entry existed; ensure release_sparse_entry(try_promote=true) runs on exit of this iteration
            struct PromOpsGuard<'a>(&'a BlobStore, &'a Arc<SparseBlob>);
            impl Drop for PromOpsGuard<'_> {
                fn drop(&mut self) {
                    self.0.release_sparse_entry(self.1, true);
                }
            }
            let _guard = PromOpsGuard(self, &entry);

            let (start, end) = match parse_byte_range(range_hdr, entry.total_size) {
                RangeParse::Unsatisfiable => {
                    return (
                        None,
                        416,
                        "unsatisfiable range".to_string(),
                        "sparse".to_string(),
                        entry.total_size,
                    );
                }
                RangeParse::Ignore => {
                    return (
                        None,
                        400,
                        "invalid Range header".to_string(),
                        "sparse".to_string(),
                        0,
                    );
                }
                RangeParse::Span(s, e) => (s, e),
            };

            // Fast check if already covered
            let fast_hit = {
                let g = entry.inner.lock().unwrap();
                if !entry.superseded.load(Ordering::Acquire)
                    && covers_range_inner(&g, start, end, entry.window_size, entry.num_windows)
                {
                    fs::File::open(&entry.data_path)
                        .ok()
                        .map(|f| (f, g.etag.clone()))
                } else {
                    None
                }
            };
            if let Some((f, etag)) = fast_hit {
                self.sparse_window_hits.fetch_add(1, Ordering::Relaxed);
                {
                    let mut st = self.state.lock().unwrap();
                    if st
                        .sparse
                        .get(&digest)
                        .map(|p| Arc::ptr_eq(p, &entry))
                        .unwrap_or(false)
                    {
                        self.touch_sparse_locked(&mut st, &entry);
                    }
                }
                return (
                    Some((f, entry.total_size, start, end, etag)),
                    200,
                    String::new(),
                    "sparse".to_string(),
                    0,
                );
            }

            // Collect wait_flights and claim missing window runs under entry.inner lock
            let (wait_flights, my_runs, mut etag, was_superseded) = {
                let mut g = entry.inner.lock().unwrap();
                if entry.superseded.load(Ordering::Acquire) {
                    (Vec::new(), Vec::new(), String::new(), true)
                } else {
                    let check_end = if g.tail_cached_from <= end {
                        end.min(g.tail_cached_from.saturating_sub(1))
                    } else {
                        end
                    };
                    let w = entry.window_size;
                    let w0 = start / w;
                    let w1 = w0.max(check_end / w);
                    let mut waits: Vec<Arc<WindowFlight>> = Vec::new();
                    let mut missing_wins: Vec<u64> = Vec::new();
                    for idx in w0..=w1 {
                        if has_window_bitmap(&g.bitmap, idx, entry.num_windows) {
                            continue;
                        }
                        if let Some(ewf) = g.inflight_windows.get(&idx) {
                            if !waits.iter().any(|wf| Arc::ptr_eq(wf, ewf)) {
                                waits.push(ewf.clone());
                            }
                        } else {
                            missing_wins.push(idx);
                        }
                    }

                    let mut runs: Vec<(Vec<u64>, Arc<WindowFlight>)> = Vec::new();
                    if !missing_wins.is_empty() {
                        let mut cur_run = vec![missing_wins[0]];
                        for &idx in &missing_wins[1..] {
                            let run_span = ((idx + 1) - cur_run[0]) * w;
                            if idx == *cur_run.last().unwrap() + 1
                                && run_span <= self.config.sparse_coalesce_bytes
                            {
                                cur_run.push(idx);
                            } else {
                                let wf = WindowFlight::new();
                                for &rw in &cur_run {
                                    g.inflight_windows.insert(rw, wf.clone());
                                }
                                runs.push((cur_run, wf));
                                cur_run = vec![idx];
                            }
                        }
                        let wf = WindowFlight::new();
                        for &rw in &cur_run {
                            g.inflight_windows.insert(rw, wf.clone());
                        }
                        runs.push((cur_run, wf));
                    }
                    (waits, runs, g.etag.clone(), false)
                }
            };
            if was_superseded {
                continue;
            }

            let mut last_src = "sparse".to_string();
            let mut etag_invalidated = false;

            for (run_idx, (run_wins, wf)) in my_runs.iter().enumerate() {
                let ws = run_wins[0] * entry.window_size;
                let we = (entry.total_size - 1)
                    .min((*run_wins.last().unwrap() + 1) * entry.window_size - 1);
                let mut run_res: u64 = 0;

                let run_res_out: Result<(), (u16, String, bool)> = async {
                    run_res = self
                        .reserve_sparse_space(we - ws + 1)
                        .map_err(|e| (507, e.to_string(), false))?;
                    let (data, rs, re_end, r_total, resp_etag, src) = fetch_upstream_range(
                        self,
                        origin_parsed.as_ref(),
                        pinned_ip,
                        &format!("bytes={ws}-{we}"),
                        peer_url,
                        &etag,
                        ws == 0,
                        sparse_buf_cap,
                    )
                    .await
                    .map_err(|e| match e {
                        BlobError::ETagMismatch(m) => (412, m, true),
                        BlobError::OriginHttp(st, m) => (st, m, false),
                        BlobError::PayloadTooLarge(m) => (413, m, false),
                        BlobError::InsufficientStorage(m) => (507, m, false),
                        other => (502, other.to_string(), false),
                    })?;

                    if r_total != entry.total_size || rs != ws || re_end != we {
                        return Err((
                            412,
                            format!(
                                "upstream range {rs}-{re_end}/{r_total} mismatched {ws}-{we}/{}",
                                entry.total_size
                            ),
                            true,
                        ));
                    }

                    let file_opt = {
                        let g = entry.inner.lock().unwrap();
                        if entry.superseded.load(Ordering::Acquire) {
                            None
                        } else {
                            g.file.clone()
                        }
                    };
                    let Some(f_arc) = file_opt else {
                        etag_invalidated = true;
                        return Ok(());
                    };
                    pwrite_all(&f_arc, &data, rs, Some(self)).map_err(|e| match e {
                        BlobError::InsufficientStorage(m) => (507, m, false),
                        other => (502, other.to_string(), false),
                    })?;

                    let (added, should_save) = {
                        let mut g = entry.inner.lock().unwrap();
                        let old_bytes = g.cached_bytes;
                        if re_end >= entry.total_size - 1 && rs < g.tail_cached_from {
                            g.tail_cached_from = rs;
                        }
                        let rw0 = rs / entry.window_size;
                        let rw1 = (entry.num_windows.saturating_sub(1))
                            .min(re_end / entry.window_size);
                        for idx in rw0..=rw1 {
                            let (bws, bwe) =
                                window_bounds(idx, entry.total_size, entry.window_size);
                            if rs <= bws && re_end.saturating_add(1) >= bwe {
                                let byte_i = (idx >> 3) as usize;
                                if byte_i < g.bitmap.len() {
                                    g.bitmap[byte_i] |= 1u8 << (idx & 7);
                                }
                            }
                        }
                        recompute_counts(
                            &mut g,
                            entry.total_size,
                            entry.window_size,
                            entry.num_windows,
                        );
                        g.dirty_writes += 1;
                        entry
                            .cached_bytes_atomic
                            .store(g.cached_bytes, Ordering::Relaxed);
                        if !resp_etag.is_empty() && g.etag.is_empty() {
                            g.etag = resp_etag.clone();
                            etag = resp_etag;
                        }
                        for &rw in run_wins {
                            g.inflight_windows.remove(&rw);
                        }
                        let save = g.dirty_writes >= 16 || is_complete_inner(&g, entry.num_windows);
                        (g.cached_bytes.saturating_sub(old_bytes), save)
                    };
                    if should_save {
                        entry.save_meta();
                    }
                    {
                        let mut st = self.state.lock().unwrap();
                        if run_res > 0 {
                            st.reserved_bytes = st.reserved_bytes.saturating_sub(run_res);
                            run_res = 0;
                        }
                        st.total_bytes += added;
                        self.sparse_window_misses
                            .fetch_add(run_wins.len() as u64, Ordering::Relaxed);
                        if src == "peer" {
                            self.sparse_peer_hits.fetch_add(1, Ordering::Relaxed);
                        } else {
                            self.sparse_origin_hits.fetch_add(1, Ordering::Relaxed);
                        }
                        if st
                            .sparse
                            .get(&digest)
                            .map(|p| Arc::ptr_eq(p, &entry))
                            .unwrap_or(false)
                        {
                            self.touch_sparse_locked(&mut st, &entry);
                        }
                        self.evict_locked(&mut st, 0);
                    }
                    last_src = src.to_string();
                    wf.complete_ok(src);
                    Ok(())
                }
                .await;

                if run_res > 0 {
                    self.release_space(run_res);
                }

                match run_res_out {
                    Ok(()) => {
                        if etag_invalidated {
                            let mut g = entry.inner.lock().unwrap();
                            for &rw in run_wins {
                                g.inflight_windows.remove(&rw);
                            }
                            drop(g);
                            wf.complete_ok("sparse");
                            break;
                        }
                    }
                    Err((st_code, err_msg, is_etag_err)) => {
                        {
                            let mut g = entry.inner.lock().unwrap();
                            for &rw in run_wins {
                                g.inflight_windows.remove(&rw);
                            }
                        }
                        if is_etag_err {
                            etag_invalidated = true;
                        }
                        wf.complete_err(st_code, err_msg.clone());
                        for (rem_wins, rem_wf) in &my_runs[run_idx + 1..] {
                            {
                                let mut g = entry.inner.lock().unwrap();
                                for &rw in rem_wins {
                                    g.inflight_windows.remove(&rw);
                                }
                            }
                            rem_wf.complete_err(st_code, err_msg.clone());
                        }
                        break;
                    }
                }
            }

            // Ensure any uncompleted runs (e.g. if cancelled) release waiters
            for (rem_wins, rem_wf) in &my_runs {
                if !rem_wf.is_done() {
                    let mut g = entry.inner.lock().unwrap();
                    for &rw in rem_wins {
                        g.inflight_windows.remove(&rw);
                    }
                    drop(g);
                    rem_wf.complete_err(502, "aborted sparse range run".to_string());
                }
            }

            if etag_invalidated {
                let mut st = self.state.lock().unwrap();
                if st
                    .sparse
                    .get(&digest)
                    .map(|p| Arc::ptr_eq(p, &entry))
                    .unwrap_or(false)
                {
                    st.sparse.remove(&digest);
                    st.total_bytes = st.total_bytes.saturating_sub(entry.cached_bytes());
                    entry.mark_superseded_and_unlink();
                }
                continue;
            }

            for (_rw, wf) in &my_runs {
                let g = wf.inner.lock().unwrap();
                if !g.ok {
                    let msg = if g.error.is_empty() {
                        "sparse range fetch failed".to_string()
                    } else {
                        g.error.clone()
                    };
                    return (None, g.status, msg, "none".to_string(), 0);
                }
            }

            for wf in &wait_flights {
                let waited = tokio::time::timeout(timeout, async {
                    loop {
                        let notified = wf.notify.notified();
                        if wf.is_done() {
                            return;
                        }
                        notified.await;
                    }
                })
                .await;
                if waited.is_err() {
                    return (
                        None,
                        504,
                        "timed out waiting for inflight sparse window".to_string(),
                        "none".to_string(),
                        0,
                    );
                }
                let (wf_ok, wf_status, wf_err, wf_src) = {
                    let g = wf.inner.lock().unwrap();
                    (g.ok, g.status, g.error.clone(), g.source)
                };
                if !wf_ok {
                    if wf_status == 412 {
                        etag_invalidated = true;
                        break;
                    }
                    let msg = if wf_err.is_empty() {
                        "sparse range fetch failed".to_string()
                    } else {
                        wf_err
                    };
                    return (None, wf_status, msg, "none".to_string(), 0);
                }
                if !wf_src.is_empty() {
                    last_src = wf_src.to_string();
                }
            }
            if etag_invalidated {
                continue;
            }

            let (now_covered, etag_out) = {
                let g = entry.inner.lock().unwrap();
                (
                    !entry.superseded.load(Ordering::Acquire)
                        && covers_range_inner(&g, start, end, entry.window_size, entry.num_windows),
                    g.etag.clone(),
                )
            };
            if now_covered {
                let Ok(f) = fs::File::open(&entry.data_path) else {
                    continue;
                };
                return (
                    Some((f, entry.total_size, start, end, etag_out)),
                    200,
                    String::new(),
                    last_src,
                    0,
                );
            }
        }

        (
            None,
            500,
            "sparse blob range retry exhausted".to_string(),
            "none".to_string(),
            0,
        )
    }
}

fn parse_explicit_range_bounds(trimmed: &str) -> Option<(u64, Option<u64>)> {
    if trimmed.len() < 6 || !trimmed[..6].eq_ignore_ascii_case("bytes=") {
        return None;
    }
    let spec = &trimmed[6..];
    if spec.contains(',') {
        return None;
    }
    let (start_s, end_s) = spec.split_once('-')?;
    if start_s.is_empty() || !start_s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let start: u64 = start_s.parse().ok()?;
    if end_s.is_empty() {
        return Some((start, None));
    }
    if !end_s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let end: u64 = end_s.parse().ok()?;
    if end < start {
        return None;
    }
    Some((start, Some(end)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_bitmap_coverage_and_completion() {
        let dir = std::env::temp_dir();
        let sp = SparseBlob::new(
            "d1".to_string(),
            "snapshots/s.rafs".to_string(),
            dir.join("s.data"),
            dir.join("s.meta"),
            10_000,
            4096,
            None,
            None,
            None,
            "\"e1\"".to_string(),
        );
        // 3 windows: [0..4095], [4096..8191], [8192..9999]
        assert_eq!(sp.num_windows, 3);
        let (added1, complete1) = sp.record_written_span(8192, 9999);
        assert_eq!(added1, 1808);
        assert!(!complete1);

        {
            let g = sp.inner.lock().unwrap();
            assert!(covers_range_inner(&g, 8192, 9999, 4096, 3));
            assert!(!covers_range_inner(&g, 0, 100, 4096, 3));
        }

        let (added2, complete2) = sp.record_written_span(0, 8191);
        assert_eq!(added2, 8192);
        assert!(complete2);
        assert_eq!(sp.cached_bytes(), 10_000);
        assert!(sp.is_complete());
    }
}
