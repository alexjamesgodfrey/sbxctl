use std::collections::HashMap;
use std::fs;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::blob_cache::auth::{digest_for_key, parse_raw_range, RangeParse, RawRange};
use crate::blob_cache::config::{bc_log, PULL_THROUGH_TIMEOUT_SECS};
use crate::blob_cache::ssrf::{parse_origin_url_for_connect, ParsedOrigin};
use crate::blob_cache::store::{
    ftruncate_retry, pwrite_all, touch_fd_now, unlink_sparse_files, BlobEntry, BlobError,
    BlobStore, Flight, SpaceGuard, SparseInitResult, StoreState,
};
use crate::blob_cache::upstream::fetch_upstream_range;
use crate::common::{atomic_write_file, decode_hex, hex_lower, mtime_ns, now_unix_secs, open_tmp_file_0600};

pub struct WindowOutcome {
    pub done: bool,
    pub ok: bool,
    pub status: u16,
    pub error: String,
    pub source: &'static str,
}

impl WindowOutcome {
    pub fn pending() -> Self {
        Self { done: false, ok: false, status: 502, error: String::new(), source: "" }
    }
}

#[derive(Serialize, Deserialize)]
struct SparseMetaDisk {
    version: u32,
    digest: String,
    key: String,
    #[serde(rename = "totalSize")]
    total_size: u64,
    #[serde(rename = "windowSize")]
    window_size: u64,
    #[serde(rename = "numWindows")]
    num_windows: u64,
    #[serde(rename = "bitmapHex")]
    bitmap_hex: String,
    #[serde(rename = "tailCachedFrom")]
    tail_cached_from: u64,
    #[serde(default)]
    etag: String,
}

pub struct SparseInner {
    pub bitmap: Vec<u8>,
    pub tail_cached_from: u64,
    pub etag: String,
    pub present_windows: u64,
    pub cached_bytes: u64,
    pub dirty_writes: u64,
    pub inflight_windows: HashMap<u64, Arc<Flight<WindowOutcome>>>,
    pub file: Option<Arc<fs::File>>,
}

pub struct SparseBlob {
    pub digest: String,
    pub key: String,
    pub data_path: PathBuf,
    pub meta_path: PathBuf,
    pub total_size: u64,
    pub window_size: u64,
    pub num_windows: u64,
    pub cached_bytes_atomic: AtomicU64,
    pub seq: AtomicU64,
    pub active_ops: AtomicU64,
    pub superseded: AtomicBool,
    pub inner: Mutex<SparseInner>,
}

impl SparseBlob {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        digest: String, key: String, data_path: PathBuf, meta_path: PathBuf,
        total_size: u64, window_size: u64, bitmap: Option<Vec<u8>>,
        tail_cached_from: Option<u64>, file: Option<Arc<fs::File>>, etag: String,
    ) -> Self {
        let num_windows = if total_size == 0 { 0 } else { total_size.div_ceil(window_size) };
        let bmp_len = (num_windows as usize).div_ceil(8);
        let bmp = bitmap.map(|mut b| { b.resize(bmp_len, 0); b }).unwrap_or_else(|| vec![0u8; bmp_len]);
        let mut inner = SparseInner {
            bitmap: bmp, tail_cached_from: tail_cached_from.unwrap_or(total_size).min(total_size), etag,
            present_windows: 0, cached_bytes: 0, dirty_writes: 0, inflight_windows: HashMap::new(), file,
        };
        recompute_counts(&mut inner, total_size, window_size, num_windows);
        let cached = inner.cached_bytes;
        Self {
            digest, key, data_path, meta_path, total_size, window_size, num_windows,
            cached_bytes_atomic: AtomicU64::new(cached), seq: AtomicU64::new(0),
            active_ops: AtomicU64::new(0), superseded: AtomicBool::new(false), inner: Mutex::new(inner),
        }
    }

    pub fn load_from_disk(digest: &str, data_path: &Path, meta_path: &Path) -> Result<(u128, Arc<Self>), ()> {
        let d: SparseMetaDisk = serde_json::from_str(&fs::read_to_string(meta_path).map_err(|_| ())?).map_err(|_| ())?;
        if d.version != 1 || d.digest != digest || d.total_size == 0 || d.window_size < 4096 { return Err(()); }
        let d_meta = fs::metadata(data_path).map_err(|_| ())?;
        if !d_meta.is_file() || d_meta.len() != d.total_size { return Err(()); }
        let bmp = decode_hex(&d.bitmap_hex).ok_or(())?;
        let f = fs::OpenOptions::new().read(true).write(true).open(data_path).map_err(|_| ())?;
        Ok((mtime_ns(&d_meta), Arc::new(Self::new(
            digest.into(), d.key, data_path.to_path_buf(), meta_path.to_path_buf(),
            d.total_size, d.window_size, Some(bmp), Some(d.tail_cached_from), Some(Arc::new(f)), d.etag,
        ))))
    }

    pub fn cached_bytes(&self) -> u64 { self.cached_bytes_atomic.load(Ordering::Relaxed) }
    pub fn etag(&self) -> String { self.inner.lock().unwrap().etag.clone() }

    pub fn mark_superseded_and_unlink(&self) {
        self.superseded.store(true, Ordering::Release);
        unlink_sparse_files(&self.data_path, &self.meta_path);
        if self.active_ops.load(Ordering::Acquire) == 0 { self.inner.lock().unwrap().file = None; }
    }

    pub fn is_complete(&self) -> bool { is_complete_inner(&self.inner.lock().unwrap(), self.num_windows) }

    pub fn save_meta(&self) {
        if self.superseded.load(Ordering::Acquire) { return; }
        let payload = {
            let mut g = self.inner.lock().unwrap();
            g.dirty_writes = 0;
            SparseMetaDisk {
                version: 1, digest: self.digest.clone(), key: self.key.clone(),
                total_size: self.total_size, window_size: self.window_size, num_windows: self.num_windows,
                bitmap_hex: hex_lower(&g.bitmap), tail_cached_from: g.tail_cached_from, etag: g.etag.clone(),
            }
        };
        if let Ok(raw) = serde_json::to_vec(&payload) {
            let _ = atomic_write_file(&self.meta_path, &raw, false, false);
        }
    }

    pub fn record_span_locked(&self, g: &mut SparseInner, r_start: u64, r_end: u64, new_etag: Option<&str>, rm_wins: &[u64]) -> (u64, bool, bool) {
        let old = g.cached_bytes;
        if r_end >= self.total_size.saturating_sub(1) && r_start < g.tail_cached_from { g.tail_cached_from = r_start; }
        if self.num_windows > 0 {
            let rw0 = r_start / self.window_size;
            let rw1 = (self.num_windows - 1).min(r_end / self.window_size);
            for idx in rw0..=rw1 {
                let (bws, bwe) = window_bounds(idx, self.total_size, self.window_size);
                if r_start <= bws && r_end.saturating_add(1) >= bwe {
                    if let Some(byte) = g.bitmap.get_mut((idx >> 3) as usize) { *byte |= 1u8 << (idx & 7); }
                }
            }
        }
        recompute_counts(g, self.total_size, self.window_size, self.num_windows);
        g.dirty_writes += 1;
        if let Some(et) = new_etag.filter(|s| !s.is_empty()) {
            if g.etag.is_empty() { g.etag = et.to_string(); }
        }
        for &rw in rm_wins { g.inflight_windows.remove(&rw); }
        self.cached_bytes_atomic.store(g.cached_bytes, Ordering::Relaxed);
        (g.cached_bytes.saturating_sub(old), is_complete_inner(g, self.num_windows), g.dirty_writes >= 16)
    }

    pub fn record_written_span(&self, r_start: u64, r_end: u64) -> (u64, bool) {
        let (added, complete, _) = self.record_span_locked(&mut self.inner.lock().unwrap(), r_start, r_end, None, &[]);
        (added, complete)
    }
}

fn window_bounds(idx: u64, total_size: u64, window_size: u64) -> (u64, u64) {
    let ws = idx.saturating_mul(window_size);
    (ws, total_size.min(ws.saturating_add(window_size)))
}

fn has_window_bitmap(bitmap: &[u8], idx: u64, num_windows: u64) -> bool {
    idx < num_windows && bitmap.get((idx >> 3) as usize).is_some_and(|b| (b & (1u8 << (idx & 7))) != 0)
}

fn recompute_counts(g: &mut SparseInner, total_size: u64, window_size: u64, num_windows: u64) {
    let (mut present, mut cached) = (0u64, 0u64);
    for idx in 0..num_windows {
        let (ws, we) = window_bounds(idx, total_size, window_size);
        if has_window_bitmap(&g.bitmap, idx, num_windows) { present += 1; cached += we - ws; }
        else if we > g.tail_cached_from { cached += we - ws.max(g.tail_cached_from); }
    }
    g.present_windows = present;
    g.cached_bytes = cached;
}

fn covers_range_inner(g: &SparseInner, start: u64, end: u64, window_size: u64, num_windows: u64) -> bool {
    if start > end || start >= g.tail_cached_from { return true; }
    let check_end = end.min(g.tail_cached_from.saturating_sub(1));
    (start / window_size..=check_end / window_size).all(|idx| has_window_bitmap(&g.bitmap, idx, num_windows))
}

fn is_complete_inner(g: &SparseInner, num_windows: u64) -> bool {
    num_windows == 0 || g.present_windows >= num_windows || g.tail_cached_from == 0
}

pub enum SparseRangeLookup {
    Hit { file: fs::File, total_size: u64, start: u64, end: u64, etag: String },
    Unsatisfiable(u64),
    None,
}

pub struct SparseHit {
    pub file: fs::File,
    pub total_size: u64,
    pub start: u64,
    pub end: u64,
    pub etag: String,
    pub source: &'static str,
}

pub struct RangeErr {
    pub status: u16,
    pub message: String,
    pub unsatisfiable_total: u64,
}

impl RangeErr {
    fn new(status: u16, message: impl Into<String>, unsat: u64) -> Self {
        Self { status, message: message.into(), unsatisfiable_total: unsat }
    }
}

struct SparseOpsGuard<'a>(&'a BlobStore, &'a Arc<SparseBlob>, bool);
impl Drop for SparseOpsGuard<'_> {
    fn drop(&mut self) { self.0.release_sparse_entry(self.1, self.2); }
}

impl BlobStore {
    fn touch_sparse_locked(&self, st: &mut StoreState, sp: &Arc<SparseBlob>) {
        st.access_seq += 1;
        sp.seq.store(st.access_seq, Ordering::Relaxed);
        st.sparse.entry(sp.digest.clone()).or_insert_with(|| sp.clone());
    }

    fn promote_sparse_locked(&self, st: &mut StoreState, entry: &Arc<SparseBlob>) -> bool {
        let digest = &entry.digest;
        let dst = self.dst_path(digest);
        if !(st.lru.contains_key(digest) || dst.is_file()) {
            if dst.parent().is_some_and(|p| fs::create_dir_all(p).is_err()) { return false; }
            match fs::hard_link(&entry.data_path, &dst) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => { bc_log(&format!("sparse promote link error: {} {e}", dst.display())); return false; }
            }
        }
        st.sparse.remove(digest);
        st.total_bytes = st.total_bytes.saturating_sub(entry.cached_bytes());
        if !st.lru.contains_key(digest) {
            st.access_seq += 1;
            let seq = st.access_seq;
            st.lru.insert(digest.clone(), BlobEntry { path: dst, size: entry.total_size, seq, last_utime: now_unix_secs() });
            st.total_bytes += entry.total_size;
        }
        let et = entry.etag();
        if !et.is_empty() { st.etags.insert(digest.clone(), et); }
        entry.mark_superseded_and_unlink();
        self.evict_locked(st, 0);
        true
    }

    fn is_promotable_locked(&self, st: &StoreState, entry: &Arc<SparseBlob>) -> bool {
        entry.active_ops.load(Ordering::Acquire) == 0
            && !entry.superseded.load(Ordering::Acquire)
            && st.sparse.get(&entry.digest).is_some_and(|p| Arc::ptr_eq(p, entry))
            && entry.is_complete()
    }

    fn try_promote_sparse(&self, entry: &Arc<SparseBlob>) {
        if !self.is_promotable_locked(&self.state.lock().unwrap(), entry) { return; }
        entry.save_meta();
        let mut st = self.state.lock().unwrap();
        if self.is_promotable_locked(&st, entry) {
            self.promote_sparse_locked(&mut st, entry);
        }
    }

    pub fn release_sparse_entry(&self, entry: &Arc<SparseBlob>, try_promote: bool) {
        let should_promote = {
            let st = self.state.lock().unwrap();
            let prev = entry.active_ops.fetch_sub(1, Ordering::AcqRel);
            if prev <= 1 && entry.superseded.load(Ordering::Acquire) {
                entry.mark_superseded_and_unlink();
                false
            } else {
                prev <= 1 && try_promote && self.is_promotable_locked(&st, entry)
            }
        };
        if should_promote { self.try_promote_sparse(entry); }
    }

    fn try_open_covered_sparse(&self, entry: &Arc<SparseBlob>, start: u64, end: u64, count_hit: bool, touch_fd: bool) -> Option<(fs::File, String)> {
        let (cov, etag) = {
            let g = entry.inner.lock().unwrap();
            (!entry.superseded.load(Ordering::Acquire) && covers_range_inner(&g, start, end, entry.window_size, entry.num_windows), g.etag.clone())
        };
        if !cov { return None; }
        let file = fs::File::open(&entry.data_path).ok()?;
        if touch_fd { touch_fd_now(&file); }
        if count_hit { self.sparse_window_hits.fetch_add(1, Ordering::Relaxed); }
        let mut st = self.state.lock().unwrap();
        if st.sparse.get(&entry.digest).is_some_and(|p| Arc::ptr_eq(p, entry)) {
            self.touch_sparse_locked(&mut st, entry);
        }
        Some((file, etag))
    }

    pub fn open_sparse_range_if_present(&self, key: &str, range_hdr: &str) -> SparseRangeLookup {
        let digest = digest_for_key(key);
        let (entry, start, end) = {
            let st = self.state.lock().unwrap();
            let Some(entry) = st.sparse.get(&digest).cloned().filter(|e| !e.superseded.load(Ordering::Acquire)) else {
                return SparseRangeLookup::None;
            };
            match parse_raw_range(range_hdr).map(|r| r.resolve(entry.total_size)) {
                Some(RangeParse::Span(s, e)) => { entry.active_ops.fetch_add(1, Ordering::AcqRel); (entry, s, e) }
                Some(RangeParse::Unsatisfiable) => return SparseRangeLookup::Unsatisfiable(entry.total_size),
                _ => return SparseRangeLookup::None,
            }
        };
        let _guard = SparseOpsGuard(self, &entry, false);
        if let Some((file, etag)) = self.try_open_covered_sparse(&entry, start, end, true, true) {
            return SparseRangeLookup::Hit { file, total_size: entry.total_size, start, end, etag };
        }
        if entry.data_path.exists() { return SparseRangeLookup::None; }
        match self.open_for_read(key) {
            Some((f, sz, et)) => SparseRangeLookup::Hit { file: f, total_size: sz, start, end, etag: et },
            None => SparseRangeLookup::None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn init_sparse_blob(
        self: &Arc<Self>, key: &str, digest: &str, range_hdr: &str,
        origin_parsed: Option<&ParsedOrigin>, pinned_ip: Option<IpAddr>, peer_url: &str, flight: &Arc<Flight<SparseInitResult>>,
    ) {
        let cap = self.config.sparse_coalesce_bytes.max(4 * 1024 * 1024);
        let mut space = SpaceGuard::new(self, 0);
        let mut tmp_data = None;
        let (mut out_ok, mut out_status, mut out_error, mut out_entry, mut out_source, mut out_unsat) =
            (false, 502u16, String::new(), None, "", None);

        let res: Result<(), BlobError> = async {
            let (upstream_range, allow_200, fetch_n) = match parse_raw_range(range_hdr) {
                Some(RawRange::Suffix(0)) => { out_status = 416; out_unsat = Some(0); out_error = "unsatisfiable range".into(); return Ok(()); }
                Some(RawRange::Suffix(suf)) => { let fn_b = suf.min(cap); (format!("bytes=-{fn_b}"), true, fn_b) }
                Some(RawRange::FromTo(rs, re_opt)) => {
                    let w = self.config.sparse_window_bytes;
                    let ws = (rs / w).saturating_mul(w);
                    let max_we = ws.saturating_add(self.config.sparse_coalesce_bytes).saturating_sub(1);
                    let we = re_opt.map_or(max_we, |e| {
                        let e_end = (e / w).saturating_add(1).saturating_mul(w).saturating_sub(1);
                        max_we.min(ws.saturating_add(w).saturating_sub(1).max(e_end))
                    });
                    if we < ws { out_status = 400; out_error = "invalid Range header".into(); return Ok(()); }
                    (format!("bytes={ws}-{we}"), rs == 0, we.saturating_sub(ws).saturating_add(1))
                }
                None => { out_status = 400; out_error = "invalid Range header".into(); return Ok(()); }
            };

            space.reserved = self.reserve_sparse_space(self.config.max_bytes.min(fetch_n))?;
            let (data, rs, re_end, total_size, etag, src) = fetch_upstream_range(
                self, origin_parsed, pinned_ip, &upstream_range, peer_url, "", allow_200, cap,
            ).await?;

            let (data_path, meta_path) = self.sparse_paths(digest);
            if let Some(p) = data_path.parent() { fs::create_dir_all(p).map_err(BlobError::Io)?; }
            let seq = self.state.lock().unwrap().access_seq + 1;
            let tp = data_path.with_file_name(format!("{digest}.data.{}.{seq}.{:x}.tmp", std::process::id(), now_unix_secs().to_bits()));
            tmp_data = Some(tp.clone());
            {
                let f = open_tmp_file_0600(&tp, false).map_err(BlobError::Io)?;
                ftruncate_retry(&f, total_size, Some(self))?;
                pwrite_all(&f, &data, rs, Some(self))?;
            }
            let new_entry = Arc::new(SparseBlob::new(
                digest.into(), key.into(), data_path.clone(), meta_path, total_size,
                self.config.sparse_window_bytes, None, None, None, etag,
            ));
            let (added, _) = new_entry.record_written_span(rs, re_end);
            let (mut need_save, mut need_promote) = (false, false);
            {
                let mut st = self.state.lock().unwrap();
                let pre = space.take();
                st.reserved_bytes = st.reserved_bytes.saturating_sub(pre);
                if st.lru.contains_key(digest) {
                    if let Some(p) = tmp_data.take() { let _ = fs::remove_file(p); }
                    out_ok = true; out_status = 200; out_source = "local";
                    return Ok(());
                }
                if let Some(existing) = st.sparse.get(digest).cloned() {
                    if let Some(p) = tmp_data.take() { let _ = fs::remove_file(p); }
                    out_entry = Some(existing);
                } else {
                    self.evict_locked(&mut st, added);
                    if st.total_bytes + st.reserved_bytes + added > self.config.max_bytes {
                        return Err(BlobError::InsufficientStorage("cache full: pinned blobs cannot be evicted".into()));
                    }
                    fs::rename(&tp, &data_path).map_err(BlobError::Io)?;
                    tmp_data = None;
                    new_entry.inner.lock().unwrap().file = Some(Arc::new(fs::OpenOptions::new().read(true).write(true).open(&data_path).map_err(BlobError::Io)?));
                    self.touch_sparse_locked(&mut st, &new_entry);
                    st.total_bytes += added;
                    out_entry = Some(new_entry.clone());
                    need_save = true;
                    need_promote = new_entry.is_complete();
                }
                self.sparse_window_misses.fetch_add(1, Ordering::Relaxed);
                if src == "peer" { self.sparse_peer_hits.fetch_add(1, Ordering::Relaxed); } else { self.sparse_origin_hits.fetch_add(1, Ordering::Relaxed); }
            }
            if need_save { new_entry.save_meta(); }
            if need_promote { self.try_promote_sparse(&new_entry); }
            out_ok = true; out_status = 200; out_source = src;
            Ok(())
        }.await;

        if let Err(e) = res {
            let (st_c, msg, u_tot) = e.to_http_err();
            out_status = st_c; out_error = msg; out_unsat = u_tot;
        }
        if let Some(ref p) = tmp_data { let _ = fs::remove_file(p); }
        flight.finish(|g| {
            g.ok = out_ok; g.status = out_status; g.error = out_error;
            g.entry = out_entry; g.source = out_source; g.unsatisfiable_total = out_unsat; g.done = true;
        });
        let mut st = self.state.lock().unwrap();
        if st.sparse_init.get(digest).is_some_and(|f| Arc::ptr_eq(f, flight)) { st.sparse_init.remove(digest); }
    }

    pub async fn fetch_range(
        self: &Arc<Self>, key: &str, range_hdr: &str, origin_url: &str, pinned_ip: Option<IpAddr>, peer_url: &str,
    ) -> Result<SparseHit, RangeErr> {
        let raw_range = parse_raw_range(range_hdr).ok_or_else(|| RangeErr::new(400, "invalid Range header", 0))?;
        let digest = digest_for_key(key);
        let origin_parsed = (!origin_url.is_empty()).then(|| parse_origin_url_for_connect(origin_url).ok()).flatten();
        let cap = self.config.sparse_coalesce_bytes.max(4 * 1024 * 1024);
        let timeout = Duration::from_secs_f64(PULL_THROUGH_TIMEOUT_SECS);

        for _ in 0..8 {
            if let Some((file, total_size, etag)) = self.open_for_read(key) {
                return match raw_range.resolve(total_size) {
                    RangeParse::Span(start, end) => Ok(SparseHit { file, total_size, start, end, etag, source: "local" }),
                    RangeParse::Unsatisfiable => Err(RangeErr::new(416, "unsatisfiable range", total_size)),
                    RangeParse::Ignore => Err(RangeErr::new(400, "invalid Range header", 0)),
                };
            }

            let (entry_opt, init_opt, is_leader) = {
                let mut st = self.state.lock().unwrap();
                if let Some(sp) = st.sparse.get(&digest).filter(|sp| !sp.superseded.load(Ordering::Acquire)).cloned() {
                    sp.active_ops.fetch_add(1, Ordering::AcqRel);
                    (Some(sp), None, false)
                } else if let Some(ex) = st.sparse_init.get(&digest).cloned() {
                    (None, Some(ex), false)
                } else {
                    let nf = Flight::new(SparseInitResult::default());
                    st.sparse_init.insert(digest.clone(), nf.clone());
                    (None, Some(nf), true)
                }
            };

            let Some(entry) = entry_opt else {
                let init_flight = init_opt.unwrap();
                if is_leader {
                    self.init_sparse_blob(key, &digest, range_hdr, origin_parsed.as_ref(), pinned_ip, peer_url, &init_flight).await;
                } else if !init_flight.wait_until(timeout, |g| g.done).await {
                    return Err(RangeErr::new(504, "timed out waiting for sparse blob init", 0));
                }
                let (ok, status, err, entry_res, init_src, unsat_tot) = {
                    let g = init_flight.inner.lock().unwrap();
                    (g.ok, g.status, g.error.clone(), g.entry.clone(), g.source, g.unsatisfiable_total.unwrap_or(0))
                };
                if !ok {
                    if !is_leader && (status == 416 || (status == 404 && origin_parsed.is_some())) { continue; }
                    return Err(RangeErr::new(status, err, unsat_tot));
                }
                let Some(entry) = entry_res else { continue };
                let active = {
                    let st = self.state.lock().unwrap();
                    st.sparse.get(&digest).is_some_and(|p| Arc::ptr_eq(p, &entry)) && !entry.superseded.load(Ordering::Acquire)
                        && { entry.active_ops.fetch_add(1, Ordering::AcqRel); true }
                };
                if !active { continue; }
                let _g = SparseOpsGuard(self, &entry, false);
                let RangeParse::Span(start, end) = raw_range.resolve(entry.total_size) else {
                    return Err(RangeErr::new(416, "unsatisfiable range", entry.total_size));
                };
                if let Some((file, etag)) = self.try_open_covered_sparse(&entry, start, end, !is_leader, false) {
                    let source = if init_src.is_empty() { "origin" } else { init_src };
                    return Ok(SparseHit { file, total_size: entry.total_size, start, end, etag, source });
                }
                continue;
            };

            let _guard = SparseOpsGuard(self, &entry, true);
            let RangeParse::Span(start, end) = raw_range.resolve(entry.total_size) else {
                return Err(RangeErr::new(416, "unsatisfiable range", entry.total_size));
            };
            if let Some((file, etag)) = self.try_open_covered_sparse(&entry, start, end, true, false) {
                return Ok(SparseHit { file, total_size: entry.total_size, start, end, etag, source: "sparse" });
            }

            let Some((waits, runs, mut etag)) = plan_missing_runs(&entry, start, end, self.config.sparse_coalesce_bytes) else {
                continue;
            };
            let (mut last_src, mut etag_inv) = ("sparse", false);

            for (ri, (rwins, wf)) in runs.iter().enumerate() {
                let ws = rwins[0].saturating_mul(entry.window_size);
                let we = (entry.total_size.saturating_sub(1)).min(rwins.last().unwrap().saturating_add(1).saturating_mul(entry.window_size).saturating_sub(1));
                let mut space = SpaceGuard::new(self, 0);
                let r_out: Result<(), (u16, String, bool)> = async {
                    space.reserved = self.reserve_sparse_space(we.saturating_sub(ws).saturating_add(1)).map_err(|e| (507, e.to_string(), false))?;
                    let (data, rs, re_end, r_tot, r_et, src) = fetch_upstream_range(
                        self, origin_parsed.as_ref(), pinned_ip, &format!("bytes={ws}-{we}"), peer_url, &etag, ws == 0, cap,
                    ).await.map_err(|e| { let (s, m, _) = e.to_http_err(); (s, m, s == 412) })?;
                    if r_tot != entry.total_size || rs != ws || re_end != we {
                        return Err((412, format!("upstream range {rs}-{re_end}/{r_tot} mismatched {ws}-{we}/{}", entry.total_size), true));
                    }
                    let Some(f_arc) = ({ let g = entry.inner.lock().unwrap(); (!entry.superseded.load(Ordering::Acquire)).then(|| g.file.clone()).flatten() }) else {
                        etag_inv = true; return Ok(());
                    };
                    pwrite_all(&f_arc, &data, rs, Some(self)).map_err(|e| { let (s, m, _) = e.to_http_err(); (s, m, false) })?;
                    let (added, should_save, out_et) = {
                        let mut g = entry.inner.lock().unwrap();
                        let (added, complete, dirty) = entry.record_span_locked(&mut g, rs, re_end, Some(&r_et), rwins);
                        (added, dirty || complete, g.etag.clone())
                    };
                    if !out_et.is_empty() { etag = out_et; }
                    if should_save { entry.save_meta(); }
                    {
                        let mut st = self.state.lock().unwrap();
                        let r = space.take();
                        st.reserved_bytes = st.reserved_bytes.saturating_sub(r);
                        st.total_bytes += added;
                        self.sparse_window_misses.fetch_add(rwins.len() as u64, Ordering::Relaxed);
                        if src == "peer" { self.sparse_peer_hits.fetch_add(1, Ordering::Relaxed); } else { self.sparse_origin_hits.fetch_add(1, Ordering::Relaxed); }
                        if st.sparse.get(&digest).is_some_and(|p| Arc::ptr_eq(p, &entry)) { self.touch_sparse_locked(&mut st, &entry); }
                        self.evict_locked(&mut st, 0);
                    }
                    last_src = src;
                    wf.finish(|w| { w.ok = true; w.status = 200; w.source = src; w.done = true; });
                    Ok(())
                }.await;

                match r_out {
                    Ok(()) if etag_inv => { abort_runs(&entry, &runs[ri..=ri], 200, "", true); break; }
                    Ok(()) => {}
                    Err((st_c, msg, is_et)) => { abort_runs(&entry, &runs[ri..], st_c, &msg, false); if is_et { etag_inv = true; } break; }
                }
            }
            abort_runs(&entry, &runs, 502, "aborted sparse range run", false);
            if etag_inv {
                let mut st = self.state.lock().unwrap();
                if st.sparse.get(&digest).is_some_and(|p| Arc::ptr_eq(p, &entry)) {
                    st.sparse.remove(&digest);
                    st.total_bytes = st.total_bytes.saturating_sub(entry.cached_bytes());
                    entry.mark_superseded_and_unlink();
                }
                continue;
            }
            for (_, wf) in &runs {
                let g = wf.inner.lock().unwrap();
                if !g.ok {
                    let msg = if g.error.is_empty() { "sparse range fetch failed".into() } else { g.error.clone() };
                    return Err(RangeErr::new(g.status, msg, 0));
                }
            }
            for wf in &waits {
                if !wf.wait_until(timeout, |g| g.done).await {
                    return Err(RangeErr::new(504, "timed out waiting for inflight sparse window", 0));
                }
                let (ok, st_c, err, src) = {
                    let g = wf.inner.lock().unwrap();
                    (g.ok, g.status, g.error.clone(), g.source)
                };
                if !ok {
                    if st_c == 412 { etag_inv = true; break; }
                    return Err(RangeErr::new(st_c, if err.is_empty() { "sparse range fetch failed".into() } else { err }, 0));
                }
                if !src.is_empty() { last_src = src; }
            }
            if etag_inv { continue; }
            if let Some((file, etag_out)) = self.try_open_covered_sparse(&entry, start, end, false, false) {
                return Ok(SparseHit { file, total_size: entry.total_size, start, end, etag: etag_out, source: last_src });
            }
        }
        Err(RangeErr::new(500, "sparse blob range retry exhausted", 0))
    }
}

type RunPlan = (Vec<Arc<Flight<WindowOutcome>>>, Vec<(Vec<u64>, Arc<Flight<WindowOutcome>>)>, String);

fn plan_missing_runs(entry: &Arc<SparseBlob>, start: u64, end: u64, max_coalesce: u64) -> Option<RunPlan> {
    let mut g = entry.inner.lock().unwrap();
    if entry.superseded.load(Ordering::Acquire) { return None; }
    let check_end = if g.tail_cached_from <= end { end.min(g.tail_cached_from.saturating_sub(1)) } else { end };
    let w = entry.window_size;
    let (mut waits, mut missing) = (Vec::<Arc<Flight<WindowOutcome>>>::new(), Vec::<u64>::new());
    for idx in start / w..=(start / w).max(check_end / w) {
        if has_window_bitmap(&g.bitmap, idx, entry.num_windows) { continue; }
        if let Some(ewf) = g.inflight_windows.get(&idx) {
            if !waits.iter().any(|wf| Arc::ptr_eq(wf, ewf)) { waits.push(ewf.clone()); }
        } else {
            missing.push(idx);
        }
    }
    let mut runs = Vec::new();
    let mut i = 0;
    while i < missing.len() {
        let mut j = i + 1;
        while j < missing.len() && missing[j] == missing[j - 1] + 1 && ((missing[j] + 1) - missing[i]) * w <= max_coalesce {
            j += 1;
        }
        let wf = Flight::new(WindowOutcome::pending());
        for &rw in &missing[i..j] { g.inflight_windows.insert(rw, wf.clone()); }
        runs.push((missing[i..j].to_vec(), wf));
        i = j;
    }
    Some((waits, runs, g.etag.clone()))
}

fn abort_runs(entry: &SparseBlob, runs: &[(Vec<u64>, Arc<Flight<WindowOutcome>>)], status: u16, msg: &str, ok: bool) {
    let mut g = entry.inner.lock().unwrap();
    for (wins, wf) in runs {
        if !wf.inner.lock().unwrap().done {
            for &rw in wins { g.inflight_windows.remove(&rw); }
            wf.finish(|w| { w.ok = ok; w.status = status; w.error = msg.into(); w.source = if ok { "sparse" } else { "" }; w.done = true; });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_bitmap_coverage_and_completion() {
        let dir = std::env::temp_dir();
        let sp = SparseBlob::new("d1".into(), "snapshots/s.rafs".into(), dir.join("s.data"), dir.join("s.meta"), 10_000, 4096, None, None, None, "\"e1\"".into());
        assert_eq!(sp.num_windows, 3);
        let (a1, c1) = sp.record_written_span(8192, 9999);
        assert_eq!((a1, c1), (1808, false));
        {
            let g = sp.inner.lock().unwrap();
            assert!(covers_range_inner(&g, 8192, 9999, 4096, 3));
            assert!(!covers_range_inner(&g, 0, 100, 4096, 3));
        }
        let (a2, c2) = sp.record_written_span(0, 8191);
        assert_eq!((a2, c2), (8192, true));
        assert_eq!(sp.cached_bytes(), 10_000);
        assert!(sp.is_complete());
    }
}
