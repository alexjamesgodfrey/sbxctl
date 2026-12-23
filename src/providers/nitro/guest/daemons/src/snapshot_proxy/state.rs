use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tokio::io::AsyncWriteExt;
use tokio::sync::{watch, Notify, Semaphore};
use tokio::task::JoinSet;
use url::Url;

use crate::common::checkpoint::{
    checkpoint_item_path, checkpoint_shard_dir, cleanup_stale_checkpoint_tmps,
    cleanup_stale_tmps_in_dir, read_checkpoint, unlink_checkpoint_quiet,
    write_checkpoint_atomic_opts,
};
use crate::common::http::{
    build_tls_client_config, dial_upstream, format_http_head, parse_http_status_and_headers,
    read_http_head_bytes, stream_decoded_body, BodyReadError, ConnPool, FramedBodyReader,
    HttpHeaders, ParsedHttpResponse, UpstreamConn,
};
use crate::common::k8s_watch::{
    live_pod_tuples, should_evict_session_for_pod_event, spawn_k8s_pod_watch_generic, K8sPod,
    K8sWatchOptions,
};
use crate::common::sigv4::aws_encode_path;
use crate::common::{
    ct_eq_str, hex_lower, hmac_sha256_bytes, log_line, normalize_ip, now_unix_secs, random_hex,
    sha256_hex,
};
use crate::snapshot_proxy::config::{
    format_cache_base_url, i64_field, is_valid_boot_id, is_valid_pod_name, is_valid_snap_id,
    layer_fmt, resolve_cache_url, str_field, url_host_is_ip, SnapshotProxyConfig, DEFAULT_TTL_SECONDS,
    EVICTED_HISTORY_MAX, EVICTED_HISTORY_TTL_SECS, MAX_TTL_SECONDS, PRESIGN_TTL_SECONDS,
    WRITEBACK_JOB_CONCURRENCY, WRITEBACK_PART_CONCURRENCY, WRITEBACK_STREAM_CHUNK,
};
use crate::snapshot_proxy::creds::CredentialProvider;
use crate::snapshot_proxy::s3::{S3Client, S3Error};

pub const LOG_P: &str = "snapshot-proxy";

#[derive(Debug, Clone)]
pub struct RestoreLayer {
    pub id: String,
    pub data_key: String,
    pub compression: String,
    pub size_bytes: u64,
    pub unpacked_bytes: u64,
    pub format: String,
    pub toc_size_bytes: u64,
}

impl RestoreLayer {
    pub fn from_value(v: Option<&Value>) -> Option<Self> {
        let obj = v.filter(|x| x.is_object())?;
        let data_key = str_field(obj, &["dataKey", "data_key"], "");
        if data_key.is_empty() {
            return None;
        }
        let fmt = layer_fmt(obj.get("format").and_then(Value::as_str), &data_key).to_string();
        Some(Self {
            id: str_field(obj, &["id"], ""),
            data_key,
            compression: str_field(obj, &["compression"], "zstd"),
            size_bytes: i64_field(obj, "sizeBytes", "size_bytes"),
            unpacked_bytes: i64_field(obj, "unpackedBytes", "unpacked_bytes"),
            format: fmt,
            toc_size_bytes: i64_field(obj, "tocSizeBytes", "toc_size_bytes"),
        })
    }
}

#[derive(Debug, Clone)]
pub struct RestoreDocker {
    pub key: String,
    pub compression: String,
    pub size_bytes: u64,
    pub unpacked_bytes: u64,
    pub owner: Option<String>,
    pub digest: Option<String>,
}

impl RestoreDocker {
    pub fn from_value(v: Option<&Value>) -> Option<Self> {
        let obj = v.filter(|x| x.is_object())?;
        let key = str_field(obj, &["key", "dataKey", "data_key"], "");
        if key.is_empty() {
            return None;
        }
        let owner = obj.get("owner").and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string);
        let digest = obj.get("digest").and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string);
        Some(Self {
            key,
            compression: str_field(obj, &["compression"], "zstd"),
            size_bytes: i64_field(obj, "sizeBytes", "size_bytes"),
            unpacked_bytes: i64_field(obj, "unpackedBytes", "unpacked_bytes"),
            owner,
            digest,
        })
    }
}

pub fn parse_restore_layers(v: Option<&Value>) -> HashMap<String, RestoreLayer> {
    let mut out = HashMap::new();
    match v {
        Some(Value::Object(map)) => {
            for (k, val) in map {
                let name = k.trim();
                if !name.is_empty() {
                    if let Some(rl) = RestoreLayer::from_value(Some(val)) {
                        out.insert(name.to_string(), rl);
                    }
                }
            }
        }
        Some(Value::Array(arr)) => {
            for item in arr {
                let name = str_field(item, &["name"], "");
                if !name.is_empty() {
                    if let Some(rl) = RestoreLayer::from_value(Some(item)) {
                        out.insert(name, rl);
                    }
                }
            }
        }
        _ => {}
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresignedEntry {
    pub mode: String,
    pub compression: String,
    pub format: String,
    pub data_key: String,
    pub upload_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PendingUploadEntry {
    pub part: String,
    pub compression: String,
    pub format: String,
    pub data_key: String,
    pub size_bytes: u64,
    pub upload_id: Option<String>,
    pub parts: Vec<(u32, String)>,
    pub verified_by_proxy: bool,
    pub local_flushed: bool,
    pub toc_size_bytes: u64,
    pub manifest_written: bool,
    pub exit_created_at: String,
    pub commit_res: Option<Value>,
}

#[derive(Debug, Clone)]
pub struct WritebackItem {
    pub key: String,
    pub bucket: String,
    pub region: String,
    pub content_type: String,
    pub size_bytes: u64,
    pub enqueued_at: f64,
    pub attempts: u32,
    pub staged: bool,
    pub next_retry_at: f64,
    pub last_error: Option<String>,
}

impl WritebackItem {
    pub fn to_json(&self) -> Value {
        let mut m = serde_json::Map::new();
        m.insert("key".into(), json!(self.key));
        m.insert("bucket".into(), json!(self.bucket));
        m.insert("region".into(), json!(self.region));
        m.insert("contentType".into(), json!(self.content_type));
        m.insert("sizeBytes".into(), json!(self.size_bytes));
        m.insert("enqueuedAt".into(), json!(self.enqueued_at));
        m.insert("attempts".into(), json!(self.attempts));
        if self.staged {
            m.insert("staged".into(), json!(true));
        }
        if self.next_retry_at > 0.0 {
            m.insert("nextRetryAt".into(), json!(self.next_retry_at));
        }
        if let Some(ref e) = self.last_error {
            m.insert("lastError".into(), json!(e));
        }
        Value::Object(m)
    }

    pub fn from_json(v: &Value, default_bucket: &str, default_region: &str, now: f64) -> Option<Self> {
        let key = str_field(v, &["key"], "");
        if key.is_empty() {
            return None;
        }
        let bucket = str_field(v, &["bucket"], default_bucket);
        let region = str_field(v, &["region"], default_region);
        if bucket.is_empty() || region.is_empty() {
            return None;
        }
        Some(Self {
            key,
            bucket,
            region,
            content_type: str_field(v, &["contentType"], "application/octet-stream"),
            size_bytes: i64_field(v, "sizeBytes", "size_bytes"),
            enqueued_at: v.get("enqueuedAt").and_then(Value::as_f64).unwrap_or(now),
            attempts: v.get("attempts").and_then(Value::as_u64).unwrap_or(0) as u32,
            staged: false, // On restart, persisted pending items are resumed immediately.
            next_retry_at: 0.0,
            last_error: v.get("lastError").and_then(Value::as_str).map(str::to_string),
        })
    }
}

pub struct AbortEntry {
    pub data_key: String,
    pub upload_id: Option<String>,
    pub local_or_wt: bool,
}

pub struct SessionMutable {
    pub evicted: bool,
    pub uploading: HashSet<(String, String)>,
    pub upload_aborts: HashMap<(String, String), watch::Sender<bool>>,
    pub presigned: HashMap<(String, String), PresignedEntry>,
    pub pending: HashMap<String, HashMap<String, PendingUploadEntry>>,
    pub committing: HashSet<String>,
    pub committed_order: VecDeque<String>,
    pub committed: HashMap<String, Value>,
}

pub struct TenantSession {
    pub session_id: String,
    pub s3: Arc<S3Client>,
    pub pod_name: String,
    pub pod_uid: String,
    pub pod_ip: String,
    pub boot: String,
    pub sandbox: String,
    pub image: String,
    pub arch: String,
    pub bucket: String,
    pub region: String,
    pub token: String,
    pub nfs_abi: String,
    pub exit_id: String,
    pub expires_at: f64,
    pub created_mono: Option<Instant>,
    pub raw_spec: Value,
    pub restore_base: Option<RestoreLayer>,
    pub restore_delta: Option<RestoreLayer>,
    pub restore_docker: Option<RestoreDocker>,
    pub restore_layers: HashMap<String, RestoreLayer>,
    pub stream_sem: Arc<Semaphore>,
    pub inner: Mutex<SessionMutable>,
}

impl TenantSession {
    pub fn is_expired(&self, now: f64) -> bool {
        now >= self.expires_at
    }

    pub fn validate_id(&self, snap_id: &str) -> Option<(u16, &'static str)> {
        if !is_valid_snap_id(snap_id) {
            return Some((400, "invalid snapshot id"));
        }
        let ok = (!self.exit_id.is_empty() && snap_id == self.exit_id)
            || (!self.pod_name.is_empty()
                && !self.boot.is_empty()
                && snap_id.starts_with(&format!("{}-{}-", self.pod_name, self.boot)));
        if ok {
            None
        } else {
            Some((403, "snapshot id does not belong to this sandbox"))
        }
    }

    pub fn collect_abort_all(&self) -> Vec<AbortEntry> {
        let mut st = self.inner.lock().unwrap();
        st.evicted = true;
        for tx in st.upload_aborts.values() {
            let _ = tx.send(true);
        }
        let committing = st.committing.clone();
        let mut out = Vec::new();
        let pending_keys: Vec<String> = st
            .pending
            .keys()
            .filter(|sid| !committing.contains(*sid))
            .cloned()
            .collect();
        for sid in pending_keys {
            if let Some(pm) = st.pending.remove(&sid) {
                for (_, e) in pm {
                    out.push(AbortEntry {
                        data_key: e.data_key,
                        upload_id: e.upload_id,
                        local_or_wt: e.local_flushed,
                    });
                }
            }
        }
        let presigned_keys: Vec<(String, String)> = st
            .presigned
            .keys()
            .filter(|(sid, _)| !committing.contains(sid))
            .cloned()
            .collect();
        for k in presigned_keys {
            if let Some(p) = st.presigned.remove(&k) {
                let local_wt = p.mode == "local-write-through";
                out.push(AbortEntry {
                    data_key: p.data_key,
                    upload_id: p.upload_id,
                    local_or_wt: local_wt,
                });
            }
        }
        let active_keys: HashSet<(String, String)> = st.upload_aborts.keys().cloned().collect();
        st.uploading.retain(|k| active_keys.contains(k));
        out
    }

    pub fn record_committed_locked(st: &mut SessionMutable, snap_id: &str, res: Value, max_kept: usize) {
        if !st.committed.contains_key(snap_id) {
            st.committed_order.push_back(snap_id.to_string());
        }
        st.committed.insert(snap_id.to_string(), res);
        while st.committed.len() > max_kept {
            if let Some(oldest) = st.committed_order.pop_front() {
                st.committed.remove(&oldest);
            } else {
                break;
            }
        }
    }
}

pub async fn abort_upload_entries(
    state: &Arc<DaemonState>,
    s3: &S3Client,
    entries: Vec<AbortEntry>,
    log_prefix: &str,
) {
    let mut unpin_keys = HashSet::new();
    for entry in entries {
        if let Some(uid) = entry.upload_id.filter(|s| !s.is_empty()) {
            if let Err(e) = s3.abort_multipart(&entry.data_key, &uid).await {
                log_line(LOG_P, &format!("{log_prefix} {e}"));
            }
        } else if entry.local_or_wt && !entry.data_key.is_empty() {
            unpin_keys.insert(entry.data_key);
        }
    }
    let mut sorted: Vec<String> = unpin_keys.into_iter().collect();
    sorted.sort();
    for dk in sorted {
        state.safe_unpin_cache_blob(&dk, "pending_s3", Duration::from_secs(5)).await;
    }
}

struct ItemLockTable(Mutex<HashMap<(String, String), Weak<Mutex<()>>>>);

impl ItemLockTable {
    fn new() -> Self {
        Self(Mutex::new(HashMap::new()))
    }
    fn get(&self, subdir: &str, id: &str) -> Arc<Mutex<()>> {
        let key = (subdir.to_string(), id.to_string());
        let mut map = self.0.lock().unwrap();
        if map.len() > 128 {
            map.retain(|_, w| w.strong_count() > 0);
        }
        if let Some(arc) = map.get(&key).and_then(Weak::upgrade) {
            return arc;
        }
        let arc = Arc::new(Mutex::new(()));
        map.insert(key, Arc::downgrade(&arc));
        arc
    }
}

struct SessionsIndex {
    by_id: HashMap<String, Arc<TenantSession>>,
    by_ip: HashMap<String, Arc<TenantSession>>,
    by_token_hash: HashMap<String, Arc<TenantSession>>,
    evicted_tokens: HashMap<String, f64>,
    evicted_order: VecDeque<String>,
}

impl SessionsIndex {
    fn new() -> Self {
        Self {
            by_id: HashMap::new(),
            by_ip: HashMap::new(),
            by_token_hash: HashMap::new(),
            evicted_tokens: HashMap::new(),
            evicted_order: VecDeque::new(),
        }
    }

    fn remove_session(&mut self, sess: &Arc<TenantSession>) {
        self.by_id.remove(&sess.session_id);
        if self.by_ip.get(&sess.pod_ip).is_some_and(|c| Arc::ptr_eq(c, sess)) {
            self.by_ip.remove(&sess.pod_ip);
        }
        let th = sha256_hex(sess.token.as_bytes());
        if self.by_token_hash.get(&th).is_some_and(|c| Arc::ptr_eq(c, sess)) {
            self.by_token_hash.remove(&th);
        }
    }

    fn insert_session(&mut self, sess: Arc<TenantSession>) {
        let th = sha256_hex(sess.token.as_bytes());
        self.evicted_tokens.remove(&th);
        self.by_ip.insert(sess.pod_ip.clone(), sess.clone());
        self.by_token_hash.insert(th, sess.clone());
        self.by_id.insert(sess.session_id.clone(), sess);
    }

    fn record_evicted(&mut self, sess: &Arc<TenantSession>) {
        sess.inner.lock().unwrap().evicted = true;
        let th = sha256_hex(sess.token.as_bytes());
        if self.evicted_tokens.contains_key(&th) {
            self.evicted_order.retain(|x| x != &th);
        }
        self.evicted_tokens.insert(th.clone(), now_unix_secs());
        self.evicted_order.push_back(th);
        while self.evicted_tokens.len() > EVICTED_HISTORY_MAX {
            if let Some(old) = self.evicted_order.pop_front() {
                self.evicted_tokens.remove(&old);
            } else {
                break;
            }
        }
    }

    fn evict_session(&mut self, sess: &Arc<TenantSession>) {
        self.remove_session(sess);
        self.record_evicted(sess);
    }
}

struct WritebackState {
    pending: HashMap<String, WritebackItem>,
    order: VecDeque<String>,
    running: HashSet<String>,
}

struct CommitDrainState {
    shutting_down: bool,
    active_commits: usize,
}

struct ManifestState {
    epoch: String,
    ready: bool,
}

struct CachePodState {
    cache_url: Option<String>,
    local_ip: Option<String>,
    local_pod: Option<String>,
    local_pods: HashMap<String, (String, bool)>,
}

impl CachePodState {
    fn reselect_local(&mut self) {
        let mut active: Vec<(&String, &String)> = self
            .local_pods
            .iter()
            .filter(|(_, (_, term))| !*term)
            .map(|(n, (ip, _))| (n, ip))
            .collect();
        active.sort_by(|a, b| a.0.cmp(b.0));
        if let Some((n, ip)) = active.first() {
            self.local_pod = (!n.is_empty()).then(|| (*n).clone());
            self.local_ip = Some((*ip).clone());
            return;
        }
        let mut term: Vec<(&String, &String)> = self
            .local_pods
            .iter()
            .map(|(n, (ip, _))| (n, ip))
            .collect();
        term.sort_by(|a, b| a.0.cmp(b.0));
        if let Some((n, ip)) = term.first() {
            self.local_pod = (!n.is_empty()).then(|| (*n).clone());
            self.local_ip = Some((*ip).clone());
        } else {
            self.local_pod = None;
            self.local_ip = None;
        }
    }
}

pub enum CacheBlobMissing {
    Missing(String),
    Other(String),
}

pub struct DaemonState {
    pub config: SnapshotProxyConfig,
    pub creds: Arc<CredentialProvider>,
    pub boot_id: String,
    pub stream_sem: Arc<Semaphore>,
    s3_clients: Mutex<HashMap<(String, String), Arc<S3Client>>>,
    sessions: RwLock<SessionsIndex>,
    writebacks: Mutex<WritebackState>,
    writeback_sem: Arc<Semaphore>,
    commit_state: Mutex<CommitDrainState>,
    commit_notify: Notify,
    manifest: Mutex<ManifestState>,
    ckpt_locks: ItemLockTable,
    cache_pod: Mutex<CachePodState>,
    cache_resolve_inflight: AtomicBool,
    blob_cache_pool: ConnPool<String, ()>,
}

impl DaemonState {
    pub fn new(config: SnapshotProxyConfig, creds: Arc<CredentialProvider>) -> Self {
        let cache_url = config.cache_url.clone();
        Self {
            config,
            creds,
            boot_id: random_hex(8),
            stream_sem: Arc::new(Semaphore::new(8)),
            s3_clients: Mutex::new(HashMap::new()),
            sessions: RwLock::new(SessionsIndex::new()),
            writebacks: Mutex::new(WritebackState {
                pending: HashMap::new(),
                order: VecDeque::new(),
                running: HashSet::new(),
            }),
            writeback_sem: Arc::new(Semaphore::new(WRITEBACK_JOB_CONCURRENCY)),
            commit_state: Mutex::new(CommitDrainState {
                shutting_down: false,
                active_commits: 0,
            }),
            commit_notify: Notify::new(),
            manifest: Mutex::new(ManifestState {
                epoch: random_hex(16),
                ready: false,
            }),
            ckpt_locks: ItemLockTable::new(),
            cache_pod: Mutex::new(CachePodState {
                cache_url,
                local_ip: None,
                local_pod: None,
                local_pods: HashMap::new(),
            }),
            cache_resolve_inflight: AtomicBool::new(false),
            blob_cache_pool: ConnPool::new(Duration::from_secs(60), 8, 8, 16),
        }
    }

    pub fn begin_shutdown(&self) {
        self.stream_sem.close();
        let mut st = self.commit_state.lock().unwrap();
        st.shutting_down = true;
        drop(st);
        self.commit_notify.notify_waiters();
    }

    pub fn is_shutting_down(&self) -> bool {
        self.commit_state.lock().unwrap().shutting_down
    }

    pub fn try_begin_commit(&self) -> bool {
        let mut st = self.commit_state.lock().unwrap();
        if st.shutting_down {
            return false;
        }
        st.active_commits += 1;
        true
    }

    pub fn end_commit(&self) {
        let mut st = self.commit_state.lock().unwrap();
        st.active_commits = st.active_commits.saturating_sub(1);
        let notify = st.active_commits == 0;
        drop(st);
        if notify {
            self.commit_notify.notify_waiters();
        }
    }

    pub async fn wait_active_commits(&self, timeout: Duration) -> usize {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.commit_notify.notified();
            let active = self.commit_state.lock().unwrap().active_commits;
            if active == 0 {
                return 0;
            }
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                return active;
            }
            let _ = tokio::time::timeout(rem.min(Duration::from_millis(250)), notified).await;
        }
    }

    pub fn get_s3(&self, bucket: &str, region: &str) -> Result<Arc<S3Client>, String> {
        let key = (bucket.to_string(), region.to_string());
        let mut map = self.s3_clients.lock().unwrap();
        if let Some(c) = map.get(&key) {
            return Ok(c.clone());
        }
        let client = Arc::new(S3Client::new(
            bucket.to_string(),
            region.to_string(),
            self.creds.clone(),
            self.config.s3_endpoint.as_deref(),
            self.config.unsigned_payload,
        )?);
        map.insert(key, client.clone());
        Ok(client)
    }

    pub fn apply_resolved_cache_url(&self, resolved: &str) -> bool {
        if !url_host_is_ip(resolved) {
            return false;
        }
        let mut st = self.cache_pod.lock().unwrap();
        if st.cache_url.as_deref().is_some_and(|u| u.starts_with("http://") && !url_host_is_ip(u)) {
            st.cache_url = Some(resolved.to_string());
            return true;
        }
        false
    }

    pub fn resolve_cache_url(&self) {
        let cur = self.cache_pod.lock().unwrap().cache_url.clone();
        if !cur.as_deref().is_some_and(|u| u.starts_with("http://") && !url_host_is_ip(u)) {
            return;
        }
        if let Some(resolved) = resolve_cache_url(cur.as_deref()) {
            let _ = self.apply_resolved_cache_url(&resolved);
        }
    }

    pub async fn resolve_cache_url_async(&self, timeout: Duration) {
        if !self.cache_url_needs_resolve() {
            return;
        }
        if self
            .cache_resolve_inflight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        struct ResetFlag<'a>(&'a AtomicBool);
        impl Drop for ResetFlag<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let _guard = ResetFlag(&self.cache_resolve_inflight);
        let Some(cur) = self.cache_base_url() else { return };
        let Ok(parsed) = Url::parse(cur.trim()) else { return };
        if parsed.scheme() != "http" || url_host_is_ip(&cur) {
            return;
        }
        let Some(host) = parsed.host_str() else { return };
        let clean_host = host.trim_matches(|c| c == '[' || c == ']');
        let port = parsed.port().unwrap_or(80);
        if let Ok(Ok(mut addrs)) = tokio::time::timeout(timeout, tokio::net::lookup_host((clean_host, port))).await {
            if let Some(addr) = addrs.next() {
                let host_fmt = match addr.ip() {
                    IpAddr::V6(v6) => format!("[{v6}]"),
                    IpAddr::V4(v4) => v4.to_string(),
                };
                let path = parsed.path().trim_end_matches('/');
                let resolved = match parsed.port() {
                    Some(p) => format!("http://{host_fmt}:{p}{path}"),
                    None => format!("http://{host_fmt}{path}"),
                };
                let _ = self.apply_resolved_cache_url(&resolved);
            }
        };
    }

    pub fn cache_url_needs_resolve(&self) -> bool {
        let cur = self.cache_pod.lock().unwrap().cache_url.clone();
        cur.as_deref().is_some_and(|u| u.starts_with("http://") && !url_host_is_ip(u))
    }

    pub fn cache_base_url(&self) -> Option<String> {
        self.cache_pod.lock().unwrap().cache_url.clone()
    }

    pub fn sandbox_cache_base_url(&self) -> Option<String> {
        let st = self.cache_pod.lock().unwrap();
        let base = st.cache_url.as_deref()?;
        if base.starts_with("http://") && !url_host_is_ip(base) {
            if let Some(ip) = st.local_ip.as_deref().filter(|s| !s.is_empty()) {
                return Some(format_cache_base_url(base, ip));
            }
        }
        Some(base.to_string())
    }

    pub fn internal_cache_base_url(&self) -> Option<String> {
        let st = self.cache_pod.lock().unwrap();
        let base = st.cache_url.as_deref()?;
        match st.local_ip.as_deref() {
            Some(ip) if !ip.is_empty() => Some(format_cache_base_url(base, ip)),
            _ => Some(base.to_string()),
        }
    }

    #[cfg(test)]
    pub fn local_blob_cache_ip(&self) -> Option<String> {
        self.cache_pod.lock().unwrap().local_ip.clone()
    }

    fn pod_matches_node(&self, pod: &K8sPod) -> bool {
        if self.config.node_name.is_empty() {
            return true;
        }
        let pn = pod.spec.node_name.trim();
        pn.is_empty() || pn == self.config.node_name
    }

    pub fn update_local_blob_cache_pod(&self, ev_type: &str, pod: &K8sPod) {
        if !self.pod_matches_node(pod) {
            return;
        }
        let p_name = pod.metadata.name.trim();
        let p_ip = pod.status.pod_ip.trim();
        let p_phase = pod.status.phase.trim();
        let is_term = !pod.metadata.deletion_timestamp.trim().is_empty();
        let mut st = self.cache_pod.lock().unwrap();
        if ev_type == "DELETED" || p_phase == "Succeeded" || p_phase == "Failed" || p_ip.is_empty() {
            if !p_name.is_empty() {
                st.local_pods.remove(p_name);
            } else if !p_ip.is_empty() {
                st.local_pods.retain(|_, (ip, _)| ip != p_ip);
            }
        } else {
            let key = if !p_name.is_empty() { p_name.to_string() } else { p_ip.to_string() };
            st.local_pods.insert(key, (p_ip.to_string(), is_term));
        }
        st.reselect_local();
    }

    pub fn reconcile_local_blob_cache_pods(&self, pods: &[K8sPod]) {
        let mut next: HashMap<String, (String, bool)> = HashMap::new();
        for pod in pods {
            if !self.pod_matches_node(pod) {
                continue;
            }
            let p_name = pod.metadata.name.trim();
            let p_ip = pod.status.pod_ip.trim();
            let p_phase = pod.status.phase.trim();
            if p_phase == "Succeeded" || p_phase == "Failed" || p_ip.is_empty() {
                continue;
            }
            let key = if !p_name.is_empty() { p_name.to_string() } else { p_ip.to_string() };
            let is_term = !pod.metadata.deletion_timestamp.trim().is_empty();
            next.insert(key, (p_ip.to_string(), is_term));
        }
        let mut st = self.cache_pod.lock().unwrap();
        st.local_pods = next;
        st.reselect_local();
    }

    pub fn sign_cache_route(
        &self,
        route: &str,
        op: &str,
        key: &str,
        expires: u64,
        origin_url: &str,
        extra_query: &str,
        base_override: Option<&str>,
    ) -> Option<String> {
        let cache_key = self.config.cache_key.as_deref()?;
        let base_owned;
        let base = match base_override {
            Some(b) => b.trim_end_matches('/'),
            None => {
                base_owned = self.sandbox_cache_base_url()?;
                base_owned.trim_end_matches('/')
            }
        };
        if base.is_empty() {
            return None;
        }
        let exp = now_unix_secs() as u64 + expires;
        let origin_hash = if origin_url.is_empty() {
            String::new()
        } else {
            sha256_hex(origin_url.as_bytes())
        };
        let msg = format!("{op}\n{key}\n{origin_hash}\n{exp}");
        let sig = hex_lower(&hmac_sha256_bytes(cache_key, msg.as_bytes()));
        let enc_key = aws_encode_path(key.trim_start_matches('/'));
        let url = format!("{base}/{route}/{enc_key}?exp={exp}&sig={sig}");
        if extra_query.is_empty() {
            Some(url)
        } else {
            Some(format!("{url}&{extra_query}"))
        }
    }

    pub fn sign_cache_url(&self, op: &str, key: &str, expires: u64, origin_url: &str) -> Option<String> {
        let route = if op == "WARM" { "warm" } else { "blobs" };
        self.sign_cache_route(route, op, key, expires, origin_url, "", None)
    }

    #[allow(clippy::too_many_arguments)]
    async fn cache_http(
        &self,
        method: &str,
        route: &str,
        op: &str,
        key: &str,
        origin_url: &str,
        extra_query: &str,
        body: Option<&[u8]>,
        timeout: Duration,
        use_pool: bool,
    ) -> Result<(UpstreamConn, ParsedHttpResponse, Vec<u8>, String), String> {
        let direct_base = self.internal_cache_base_url();
        let pub_base = self.cache_base_url();
        let mut bases = Vec::with_capacity(2);
        if let Some(d) = direct_base {
            bases.push(d);
        }
        if let Some(p) = pub_base {
            if bases.first().map(String::as_str) != Some(p.as_str()) {
                bases.push(p);
            }
        }
        if bases.is_empty() {
            return Err("blob-cache not configured".into());
        }
        let mut last_err = String::new();
        for base in bases {
            let Some(url_str) = self.sign_cache_route(route, op, key, PRESIGN_TTL_SECONDS, origin_url, extra_query, Some(&base)) else {
                return Err("blob-cache not configured".into());
            };
            let parsed_url = Url::parse(&url_str).map_err(|e| format!("invalid cache URL: {e}"))?;
            let scheme = parsed_url.scheme();
            let host = parsed_url.host_str().ok_or("cache URL missing host")?.to_string();
            let clean_host = host.trim_matches(|c| c == '[' || c == ']').to_string();
            let port = parsed_url.port_or_known_default().unwrap_or(if scheme == "https" { 443 } else { 80 });
            let target = match parsed_url.query() {
                Some(q) if !q.is_empty() => format!("{}?{q}", parsed_url.path()),
                _ => parsed_url.path().to_string(),
            };
            let host_hdr = match parsed_url.port() {
                Some(p) => format!("{host}:{p}"),
                None => host.clone(),
            };
            let pool_key = format!("{scheme}://{clean_host}:{port}");
            let tls_cfg = if scheme == "https" {
                Some(Arc::new(build_tls_client_config(None, false)?))
            } else {
                None
            };
            let mut stale_retried = false;
            loop {
                let (mut conn, reused) = if use_pool {
                    if let Some((c, _)) = self.blob_cache_pool.borrow_matching(&pool_key, |_| true) {
                        (c, true)
                    } else {
                        self.blob_cache_pool.record_miss();
                        match dial_upstream(
                            &clean_host,
                            port,
                            None,
                            tls_cfg.as_ref().map(|c| (c, clean_host.as_str())),
                            timeout,
                            "blob-cache",
                        )
                        .await
                        {
                            Ok(c) => (c, false),
                            Err(e) => {
                                last_err = e;
                                break;
                            }
                        }
                    }
                } else {
                    match dial_upstream(
                        &clean_host,
                        port,
                        None,
                        tls_cfg.as_ref().map(|c| (c, clean_host.as_str())),
                        timeout,
                        "blob-cache",
                    )
                    .await
                    {
                        Ok(c) => (c, false),
                        Err(e) => {
                            last_err = e;
                            break;
                        }
                    }
                };
                let cl_s = body.map(|b| b.len().to_string());
                let mut hdrs = vec![("Host", host_hdr.as_str())];
                if let Some(ref cl) = cl_s {
                    hdrs.push(("Content-Type", "application/json"));
                    hdrs.push(("Content-Length", cl.as_str()));
                }
                if !use_pool {
                    hdrs.push(("Connection", "close"));
                }
                let head = format_http_head(&format!("{method} {target} HTTP/1.1"), &hdrs);
                let io_res: Result<(ParsedHttpResponse, Vec<u8>), String> = async {
                    tokio::time::timeout(timeout, async {
                        conn.write_all(&head).await?;
                        if let Some(b) = body {
                            conn.write_all(b).await?;
                        }
                        conn.flush().await
                    })
                    .await
                    .map_err(|_| "blob-cache write timeout".to_string())?
                    .map_err(|e| e.to_string())?;
                    let mut buf = Vec::with_capacity(4096);
                    let he = read_http_head_bytes(&mut conn, &mut buf, 131_072, Some(timeout)).await?;
                    if he == 0 {
                        return Err("blob-cache disconnected".into());
                    }
                    let parsed = parse_http_status_and_headers(&buf[..he])?;
                    buf.drain(..he);
                    Ok((parsed, buf))
                }
                .await;
                match io_res {
                    Ok((parsed, buf)) => return Ok((conn, parsed, buf, pool_key)),
                    Err(e) => {
                        if reused && !stale_retried {
                            stale_retried = true;
                            continue;
                        }
                        last_err = e;
                        break;
                    }
                }
            }
        }
        Err(last_err)
    }

    #[allow(clippy::too_many_arguments)]
    async fn cache_call_status(
        &self,
        label: &str,
        method: &str,
        route: &str,
        op: &str,
        key: &str,
        origin_url: &str,
        extra_query: &str,
        body: Option<&[u8]>,
        timeout: Duration,
    ) -> Option<(u16, Vec<(String, String)>)> {
        let (mut conn, parsed, mut buf, pool_key) = match self
            .cache_http(method, route, op, key, origin_url, extra_query, body, timeout, true)
            .await
        {
            Ok(v) => v,
            Err(e) => {
                log_line(LOG_P, &format!("cache {label} error: {key} {e}"));
                return None;
            }
        };
        if method != "HEAD" && !(100..200).contains(&parsed.status) && parsed.status != 204 && parsed.status != 304 {
            let drain = stream_decoded_body(
                &mut conn,
                &mut buf,
                parsed.has_chunked,
                parsed.content_length,
                None,
                65_536,
                Some(timeout),
                true,
                |_, _| Ok::<(), BodyReadError>(()),
            )
            .await;
            if drain.is_err() {
                return Some((parsed.status, parsed.headers));
            }
        }
        let is_http10 = parsed.status_line.starts_with("HTTP/1.0");
        if parsed.is_keep_alive(is_http10) && buf.is_empty() {
            self.blob_cache_pool.put(pool_key, (), conn);
        }
        Some((parsed.status, parsed.headers))
    }

    pub async fn head_cache_blob(&self, key: &str, timeout: Duration) -> (bool, Option<u64>, String) {
        if self.config.cache_key.is_none() || self.cache_base_url().is_none() {
            return (false, None, String::new());
        }
        let Some((st, hdrs)) = self
            .cache_call_status("head", "HEAD", "blobs", "GET", key, "", "", None, timeout)
            .await
        else {
            return (false, None, String::new());
        };
        if st != 200 {
            return (false, None, String::new());
        }
        let cl = hdrs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("Content-Length"))
            .and_then(|(_, v)| v.trim().parse::<u64>().ok());
        let pinned = hdrs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("X-Sbx-Pinned"))
            .map(|(_, v)| v.trim().to_string())
            .unwrap_or_else(|| "0".into());
        (true, cl, pinned)
    }

    pub async fn pin_cache_blob(&self, key: &str, kind: &str, timeout: Duration) -> bool {
        if self.config.cache_key.is_none() || self.cache_base_url().is_none() {
            return false;
        }
        let body = serde_json::to_vec(&json!({ "kind": kind })).unwrap();
        let op = format!("PIN:{kind}");
        let res = self
            .cache_call_status("pin", "POST", "pin", &op, key, "", "", Some(&body), timeout)
            .await;
        match res {
            Some((200, _)) => true,
            Some((st, _)) => {
                log_line(LOG_P, &format!("cache pin status: {key} {st}"));
                false
            }
            None => false,
        }
    }

    pub async fn unpin_cache_blob(&self, key: &str, kind: &str, timeout: Duration) -> bool {
        if self.config.cache_key.is_none() || self.cache_base_url().is_none() {
            return false;
        }
        let extra = if kind.is_empty() {
            String::new()
        } else {
            format!("kind={}", crate::common::sigv4::aws_percent_encode(kind))
        };
        let op = format!("UNPIN:{}", if kind.is_empty() { "all" } else { kind });
        for attempt in 0..3 {
            match self
                .cache_call_status("unpin", "DELETE", "pin", &op, key, "", &extra, None, timeout)
                .await
            {
                Some((200, _)) => return true,
                Some((st, _)) => log_line(LOG_P, &format!("cache unpin status: {key} {st}")),
                None => {}
            }
            if attempt < 2 {
                tokio::time::sleep(Duration::from_secs_f64(0.15 * (1u64 << attempt) as f64)).await;
            }
        }
        false
    }

    pub async fn warm_cache_blob(&self, s3: &S3Client, key: &str, timeout: Duration) -> &'static str {
        if self.config.cache_key.is_none() || self.cache_base_url().is_none() {
            return "skip";
        }
        let Ok(s3_url) = s3.presign("GET", key, &[], PRESIGN_TTL_SECONDS, &[]).await else {
            return "err";
        };
        let body = serde_json::to_vec(&json!({ "url": s3_url })).unwrap();
        match self
            .cache_call_status("warm notify", "POST", "warm", "WARM", key, &s3_url, "", Some(&body), timeout)
            .await
        {
            Some((200 | 202, _)) => "ok",
            _ => "err",
        }
    }

    async fn open_cache_blob_stream(
        &self,
        key: &str,
        timeout: Duration,
    ) -> Result<(UpstreamConn, Vec<u8>, Option<u64>, bool), CacheBlobMissing> {
        let (mut conn, parsed, mut buf, _) = self
            .cache_http("GET", "blobs", "GET", key, "", "", None, timeout, false)
            .await
            .map_err(CacheBlobMissing::Other)?;
        if parsed.status != 200 {
            let mut body = Vec::new();
            let _ = stream_decoded_body(
                &mut conn,
                &mut buf,
                parsed.has_chunked,
                parsed.content_length,
                Some(4096),
                4096,
                Some(timeout),
                true,
                |c, _| {
                    body.extend_from_slice(c);
                    Ok::<(), BodyReadError>(())
                },
            )
            .await;
            let text = String::from_utf8_lossy(&body[..body.len().min(200)]);
            return if parsed.status == 404 {
                Err(CacheBlobMissing::Missing(format!("blob-cache GET {key} returned HTTP 404: {text}")))
            } else {
                Err(CacheBlobMissing::Other(format!("blob-cache GET {key} returned HTTP {}: {text}", parsed.status)))
            };
        }
        Ok((conn, buf, parsed.content_length, parsed.has_chunked))
    }

    pub fn is_writeback_pending(&self, key: &str) -> bool {
        let st = self.writebacks.lock().unwrap();
        st.pending.contains_key(key) || st.running.contains(key)
    }

    pub async fn safe_unpin_cache_blob(&self, key: &str, kind: &str, timeout: Duration) -> bool {
        if self.config.cache_key.is_none() || self.cache_base_url().is_none() {
            return false;
        }
        let extra = if kind.is_empty() {
            String::new()
        } else {
            format!("kind={}", crate::common::sigv4::aws_percent_encode(kind))
        };
        let op = format!("UNPIN:{}", if kind.is_empty() { "all" } else { kind });
        for attempt in 0..3 {
            if self.is_writeback_pending(key) {
                return false;
            }
            match self
                .cache_call_status("unpin", "DELETE", "pin", &op, key, "", &extra, None, timeout)
                .await
            {
                Some((200, _)) => return true,
                Some((st, _)) => log_line(LOG_P, &format!("cache unpin status: {key} {st}")),
                None => {}
            }
            if attempt < 2 {
                tokio::time::sleep(Duration::from_secs_f64(0.15 * (1u64 << attempt) as f64)).await;
            }
        }
        false
    }

    fn stage_s3_writebacks_locked(&self, items: Vec<WritebackItem>) -> Vec<String> {
        let mut staged = Vec::new();
        let mut st = self.writebacks.lock().unwrap();
        for mut item in items {
            if !st.pending.contains_key(&item.key) {
                item.staged = true;
                let k = item.key.clone();
                st.order.push_back(k.clone());
                st.pending.insert(k.clone(), item);
                staged.push(k);
            }
        }
        staged
    }

    #[cfg(test)]
    pub fn stage_s3_writebacks(&self, items: Vec<WritebackItem>) -> Vec<String> {
        let staged = self.stage_s3_writebacks_locked(items);
        for key in &staged {
            self.sync_pending_checkpoint(key);
        }
        staged
    }

    pub async fn stage_s3_writebacks_async(self: &Arc<Self>, items: Vec<WritebackItem>) -> Vec<String> {
        let staged = self.stage_s3_writebacks_locked(items);
        if !staged.is_empty() {
            let s = self.clone();
            let keys = staged.clone();
            let _ = tokio::task::spawn_blocking(move || {
                for key in &keys {
                    s.sync_pending_checkpoint(key);
                }
            })
            .await;
        }
        staged
    }

    fn rollback_s3_writebacks_locked(&self, keys: &[String]) -> Vec<String> {
        let mut removed = Vec::new();
        let mut st = self.writebacks.lock().unwrap();
        for k in keys {
            if !st.running.contains(k) && st.pending.remove(k).is_some() {
                st.order.retain(|x| x != k);
                removed.push(k.clone());
            }
        }
        removed
    }

    pub async fn rollback_s3_writebacks_async(self: &Arc<Self>, keys: &[String]) {
        let removed = self.rollback_s3_writebacks_locked(keys);
        if !removed.is_empty() {
            let s = self.clone();
            let _ = tokio::task::spawn_blocking(move || {
                for key in &removed {
                    s.sync_pending_checkpoint(key);
                }
            })
            .await;
        }
    }

    fn spawn_writeback_task(self: &Arc<Self>, key: String) {
        let guard = OwnedRunningGuard { state: self.clone(), key: key.clone(), active: true };
        let s = self.clone();
        tokio::spawn(async move {
            let _permit = s.writeback_sem.acquire().await.ok();
            s.run_s3_writeback_guarded(&key, guard).await;
        });
    }

    pub fn start_s3_writebacks(self: &Arc<Self>, keys: &[String]) {
        let mut to_spawn = Vec::new();
        {
            let mut st = self.writebacks.lock().unwrap();
            for k in keys {
                let mut should_submit = false;
                if let Some(item) = st.pending.get_mut(k) {
                    item.staged = false;
                    should_submit = !st.running.contains(k);
                }
                if should_submit {
                    st.running.insert(k.clone());
                    to_spawn.push(k.clone());
                }
            }
        }
        for key in to_spawn {
            self.spawn_writeback_task(key);
        }
    }

    pub fn requeue_stalled_writebacks(self: &Arc<Self>) -> usize {
        if self.is_shutting_down() {
            return 0;
        }
        let now = now_unix_secs();
        let mut to_spawn = Vec::new();
        {
            let mut st = self.writebacks.lock().unwrap();
            for k in st.order.clone() {
                if st.running.contains(&k) {
                    continue;
                }
                if let Some(item) = st.pending.get_mut(&k) {
                    if !item.staged && now >= item.next_retry_at {
                        item.next_retry_at = 0.0;
                        st.running.insert(k.clone());
                        to_spawn.push(k);
                    }
                }
            }
        }
        let n = to_spawn.len();
        for key in to_spawn {
            self.spawn_writeback_task(key);
        }
        if n > 0 {
            log_line(LOG_P, &format!("requeued {n} stalled s3_writeback job(s)"));
        }
        n
    }

    async fn flush_blob_once(&self, item: &WritebackItem) -> Result<u64, FlushErr> {
        let s3 = self.get_s3(&item.bucket, &item.region).map_err(FlushErr::Other)?;
        let ct = if item.content_type.is_empty() { "application/octet-stream" } else { &item.content_type };
        let read_to = Duration::from_secs_f64(self.config.read_timeout_seconds.max(30.0));
        let (mut conn, mut buf, expected_len, has_chunked) = self
            .open_cache_blob_stream(&item.key, read_to)
            .await
            .map_err(|e| match e {
                CacheBlobMissing::Missing(m) => FlushErr::Missing(m),
                CacheBlobMissing::Other(m) => FlushErr::Other(m),
            })?;
        if expected_len == Some(0) && !has_chunked {
            return Err(FlushErr::Other(format!("empty blob from cache: {}", item.key)));
        }
        if let Some(exp) = expected_len {
            if !has_chunked && exp <= self.config.writeback_multipart_threshold_bytes as u64 {
                return s3
                    .put_object_stream(&item.key, &mut conn, buf, exp, ct, Duration::from_secs(120), true)
                    .await
                    .map_err(FlushErr::S3);
            }
        }

        // Pipelined concurrent multipart write-back (up to WRITEBACK_PART_CONCURRENCY in flight),
        // respecting HTTP Content-Length / chunked framing and scaling part_size past 10k parts.
        let est_len = expected_len.or_else(|| (item.size_bytes > 0).then_some(item.size_bytes));
        let min_part = est_len.map_or(0, |exp| exp.div_ceil(10_000) as usize);
        let part_size = self.config.writeback_part_size_bytes.max(min_part).max(1);
        let mut upload_id: Option<String> = None;
        let mut next_part_num: u32 = 0;
        let mut total_bytes: u64 = 0;
        let mut first_part_buf: Option<Vec<u8>> = None;
        let mut part_buf = Vec::with_capacity(part_size.min(WRITEBACK_STREAM_CHUNK * 8));
        let mut decoder = FramedBodyReader::new(
            &mut conn,
            &mut buf,
            has_chunked,
            if has_chunked { None } else { expected_len },
            read_to,
        );
        let mut join_set: JoinSet<Result<(u32, String), S3Error>> = JoinSet::new();
        let part_sem = Arc::new(Semaphore::new(WRITEBACK_PART_CONCURRENCY));
        let mut parts: Vec<(u32, String)> = Vec::new();

        let res: Result<u64, FlushErr> = async {
            loop {
                match decoder.next_chunk(WRITEBACK_STREAM_CHUNK).await {
                    Ok(Some(chunk)) => {
                        total_bytes += chunk.len() as u64;
                        part_buf.extend_from_slice(&chunk);
                    }
                    Ok(None) => break,
                    Err(e) => return Err(FlushErr::Other(format!("cache read failed for {}: {e}", item.key))),
                }
                while part_buf.len() >= part_size {
                    let chunk: Vec<u8> = part_buf.drain(..part_size).collect();
                    if upload_id.is_none() {
                        let uid = s3.create_multipart(&item.key, ct).await.map_err(FlushErr::S3)?;
                        upload_id = Some(uid);
                    }
                    next_part_num += 1;
                    let pnum = next_part_num;
                    let uid_c = upload_id.as_ref().unwrap().clone();
                    let s3_c = s3.clone();
                    let key_c = item.key.clone();
                    let permit = part_sem.clone().acquire_owned().await.map_err(|_| FlushErr::Other("part sem closed".into()))?;
                    while let Some(done) = join_set.try_join_next() {
                        let pair = done.map_err(|e| FlushErr::Other(format!("part join: {e}")))?.map_err(FlushErr::S3)?;
                        parts.push(pair);
                    }
                    join_set.spawn(async move {
                        let _p = permit;
                        let etag = s3_c.upload_part(&key_c, &uid_c, pnum, &chunk).await?;
                        Ok((pnum, etag))
                    });
                }
            }

            if !part_buf.is_empty() {
                if upload_id.is_none() && first_part_buf.is_none() {
                    first_part_buf = Some(std::mem::take(&mut part_buf));
                } else {
                    let chunk = std::mem::take(&mut part_buf);
                    next_part_num += 1;
                    let pnum = next_part_num;
                    let uid_c = upload_id.as_ref().unwrap().clone();
                    let s3_c = s3.clone();
                    let key_c = item.key.clone();
                    let permit = part_sem.clone().acquire_owned().await.map_err(|_| FlushErr::Other("part sem closed".into()))?;
                    while let Some(done) = join_set.try_join_next() {
                        let pair = done.map_err(|e| FlushErr::Other(format!("part join: {e}")))?.map_err(FlushErr::S3)?;
                        parts.push(pair);
                    }
                    join_set.spawn(async move {
                        let _p = permit;
                        let etag = s3_c.upload_part(&key_c, &uid_c, pnum, &chunk).await?;
                        Ok((pnum, etag))
                    });
                }
            }

            if total_bytes == 0 {
                return Err(FlushErr::Other(format!("empty blob from cache: {}", item.key)));
            }
            if let Some(exp) = est_len {
                if total_bytes != exp {
                    return Err(FlushErr::Other(format!("truncated cache read for {}: {total_bytes}/{exp}", item.key)));
                }
            }
            if let Some(single) = first_part_buf {
                s3.put_object(&item.key, &single, ct, true).await.map_err(FlushErr::S3)?;
                return Ok(total_bytes);
            }
            while let Some(done) = join_set.join_next().await {
                let pair = done.map_err(|e| FlushErr::Other(format!("part join: {e}")))?.map_err(FlushErr::S3)?;
                parts.push(pair);
            }
            parts.sort_by_key(|(p, _)| *p);
            let uid_ref = upload_id.as_deref().ok_or_else(|| FlushErr::Other("missing upload_id".into()))?;
            s3.complete_multipart(&item.key, uid_ref, &parts).await.map_err(FlushErr::S3)?;
            upload_id = None;
            Ok(total_bytes)
        }
        .await;

        if res.is_err() {
            join_set.abort_all();
            while join_set.join_next().await.is_some() {}
            if let Some(uid) = upload_id {
                let _ = s3.abort_multipart(&item.key, &uid).await;
            }
        }
        res
    }

    async fn finish_writeback_async(self: &Arc<Self>, key: &str, pop_pending: bool, last_err: Option<String>) {
        {
            let mut st = self.writebacks.lock().unwrap_or_else(|e| e.into_inner());
            if pop_pending {
                st.pending.remove(key);
                st.order.retain(|x| x != key);
            } else if let Some(item) = st.pending.get_mut(key) {
                if let Some(err) = last_err {
                    item.last_error = Some(err);
                    item.next_retry_at = now_unix_secs() + self.config.writeback_requeue_seconds;
                }
            }
            st.running.remove(key);
        }
        let s = self.clone();
        let k = key.to_string();
        let _ = tokio::task::spawn_blocking(move || s.sync_pending_checkpoint(&k)).await;
    }

    async fn run_s3_writeback_guarded(self: &Arc<Self>, key: &str, mut _running_guard: OwnedRunningGuard) {
        let t0 = Instant::now();
        let max_attempts = 6u32;
        let mut last_err = String::new();
        for attempt in 1..=max_attempts {
            let item = {
                let mut st = self.writebacks.lock().unwrap();
                let Some(cur) = st.pending.get_mut(key) else {
                    st.running.remove(key);
                    _running_guard.active = false;
                    return;
                };
                cur.attempts = attempt;
                cur.clone()
            };
            match self.flush_blob_once(&item).await {
                Ok(written) => {
                    let unpinned = self.unpin_cache_blob(key, "pending_s3", Duration::from_secs(5)).await;
                    _running_guard.active = false;
                    self.finish_writeback_async(key, true, None).await;
                    log_line(
                        LOG_P,
                        &format!(
                            "sbx-timing: phase=s3_writeback key={key} bytes={written} attempts={attempt} unpinned={} ms={} ok=1",
                            u8::from(unpinned),
                            t0.elapsed().as_millis()
                        ),
                    );
                    return;
                }
                Err(FlushErr::Missing(msg)) => {
                    log_line(LOG_P, &format!("ERROR: s3_writeback dropping permanently missing blob {key}: {msg}"));
                    _running_guard.active = false;
                    self.finish_writeback_async(key, true, None).await;
                    log_line(
                        LOG_P,
                        &format!(
                            "sbx-timing: phase=s3_writeback key={key} attempts={attempt} ms={} ok=0 dropped=404 err={msg}",
                            t0.elapsed().as_millis()
                        ),
                    );
                    return;
                }
                Err(FlushErr::S3(se)) if se.conflict => {
                    let expected_sz = item.size_bytes;
                    match self.get_s3(&item.bucket, &item.region) {
                        Ok(s3) => match s3.head_object(key, true).await {
                            Ok(Some(existing_sz)) if expected_sz == 0 || existing_sz == expected_sz => {
                                let unpinned = self.unpin_cache_blob(key, "pending_s3", Duration::from_secs(5)).await;
                                _running_guard.active = false;
                                self.finish_writeback_async(key, true, None).await;
                                log_line(
                                    LOG_P,
                                    &format!(
                                        "sbx-timing: phase=s3_writeback key={key} bytes={existing_sz} attempts={attempt} unpinned={} dedup=412 ms={} ok=1",
                                        u8::from(unpinned),
                                        t0.elapsed().as_millis()
                                    ),
                                );
                                return;
                            }
                            Ok(existing_sz) => {
                                log_line(
                                    LOG_P,
                                    &format!("ERROR: s3_writeback size conflict for {key}: expected={expected_sz} existing={existing_sz:?}"),
                                );
                                _running_guard.active = false;
                                self.finish_writeback_async(key, true, None).await;
                                return;
                            }
                            Err(he) => {
                                last_err = format!("412 verify failed ({se}): {he}");
                                log_line(LOG_P, &format!("s3_writeback conflict HEAD check failed for {key}: {he}"));
                                {
                                    let mut st = self.writebacks.lock().unwrap();
                                    if let Some(cur) = st.pending.get_mut(key) {
                                        cur.last_error = Some(last_err.clone());
                                    }
                                }
                                if attempt < max_attempts {
                                    let wait_s = (self.config.writeback_retry_base_seconds * (1u64 << (attempt - 1)) as f64).min(16.0);
                                    tokio::time::sleep(Duration::from_secs_f64(wait_s)).await;
                                }
                            }
                        },
                        Err(e) => last_err = e,
                    }
                }
                Err(e) => {
                    last_err = e.to_string();
                    log_line(LOG_P, &format!("s3_writeback attempt {attempt}/{max_attempts} failed for {key}: {last_err}"));
                    {
                        let mut st = self.writebacks.lock().unwrap();
                        if let Some(cur) = st.pending.get_mut(key) {
                            cur.last_error = Some(last_err.clone());
                        }
                    }
                    if attempt < max_attempts {
                        let wait_s = (self.config.writeback_retry_base_seconds * (1u64 << (attempt - 1)) as f64).min(16.0);
                        tokio::time::sleep(Duration::from_secs_f64(wait_s)).await;
                    }
                }
            }
        }
        _running_guard.active = false;
        self.finish_writeback_async(key, false, Some(last_err.clone())).await;
        log_line(
            LOG_P,
            &format!(
                "sbx-timing: phase=s3_writeback key={key} attempts={max_attempts} ms={} ok=0 err={last_err}",
                t0.elapsed().as_millis()
            ),
        );
    }

    pub fn pending_uploads_snapshot(&self) -> Vec<Value> {
        let st = self.writebacks.lock().unwrap();
        st.order.iter().filter_map(|k| st.pending.get(k).map(WritebackItem::to_json)).collect()
    }

    pub async fn drain_pending_uploads(self: &Arc<Self>, timeout: Duration) -> usize {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut submitted = HashSet::new();
        loop {
            let now = now_unix_secs();
            let mut to_spawn = Vec::new();
            let still_running;
            {
                let mut st = self.writebacks.lock().unwrap();
                for k in st.order.clone() {
                    let is_running = st.running.contains(&k);
                    let mut submit = false;
                    if let Some(item) = st.pending.get_mut(&k) {
                        if !item.staged && !is_running && (item.next_retry_at <= now || !submitted.contains(&k)) {
                            submitted.insert(k.clone());
                            item.next_retry_at = 0.0;
                            submit = true;
                        }
                    }
                    if submit {
                        st.running.insert(k.clone());
                        to_spawn.push(k);
                    }
                }
                still_running = !st.running.is_empty();
            }
            let spawned_any = !to_spawn.is_empty();
            for key in to_spawn {
                self.spawn_writeback_task(key);
            }
            if (!still_running && !spawned_any) || tokio::time::Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let left = self.writebacks.lock().unwrap().pending.len();
        if left > 0 {
            log_line(LOG_P, &format!("drain_pending_uploads finished with {left} still pending"));
        }
        left
    }

    fn was_evicted(&self, token: &str) -> bool {
        if token.is_empty() {
            return false;
        }
        let th = sha256_hex(token.as_bytes());
        let st = self.sessions.read().unwrap();
        st.evicted_tokens
            .get(&th)
            .is_some_and(|&ts| now_unix_secs() - ts <= EVICTED_HISTORY_TTL_SECS)
    }

    fn build_session(
        &self,
        session_id: &str,
        spec: &Value,
        explicit_expires_at: Option<f64>,
        restored: bool,
    ) -> Result<Arc<TenantSession>, String> {
        let pod_ip = normalize_ip(&str_field(spec, &["podIp", "pod_ip"], ""));
        let token = str_field(spec, &["token"], "");
        let pod_name = str_field(spec, &["podName", "pod_name", "pod"], "");
        let pod_uid = str_field(spec, &["podUid", "pod_uid"], "");
        let boot = str_field(spec, &["boot"], "");
        let bucket = str_field(spec, &["bucket"], &self.config.bucket);
        let region = str_field(spec, &["region"], &self.config.region);

        if pod_ip.is_empty() {
            return Err("podIp is required".into());
        }
        if token.is_empty() {
            return Err("token is required".into());
        }
        if !is_valid_pod_name(&pod_name) {
            return Err("podName must be a valid Kubernetes pod name".into());
        }
        if self.config.require_pod_uid && pod_uid.is_empty() {
            return Err("podUid is required".into());
        }
        if !is_valid_boot_id(&boot) {
            return Err("boot is required and must be 1..32 lowercase alphanumeric/underscore characters".into());
        }
        if bucket.is_empty() {
            return Err("bucket is required".into());
        }

        let expires_at = match explicit_expires_at {
            Some(e) => e,
            None => {
                let raw_ttl = spec
                    .get("ttlSeconds")
                    .filter(|v| !v.is_null())
                    .or_else(|| spec.get("ttl_seconds"));
                let ttl = match raw_ttl {
                    None | Some(Value::Null) => DEFAULT_TTL_SECONDS,
                    Some(Value::Number(n)) => n.as_i64().ok_or("ttlSeconds must be an integer")?,
                    Some(Value::String(s)) => s.trim().parse::<i64>().map_err(|_| "ttlSeconds must be an integer")?,
                    _ => return Err("ttlSeconds must be an integer".into()),
                };
                now_unix_secs() + ttl.clamp(1, MAX_TTL_SECONDS) as f64
            }
        };

        let s3 = self.get_s3(&bucket, &region)?;
        let mut raw_spec = spec.clone();
        if let Some(m) = raw_spec.as_object_mut() {
            m.insert("sessionId".into(), json!(session_id));
            m.insert("podIp".into(), json!(pod_ip));
            m.insert("podName".into(), json!(pod_name));
            m.insert("expiresAt".into(), json!(expires_at));
        }

        let sandbox = str_field(spec, &["sandbox"], &pod_name);
        Ok(Arc::new(TenantSession {
            session_id: session_id.to_string(),
            s3,
            pod_name,
            pod_uid,
            pod_ip,
            boot,
            sandbox,
            image: str_field(spec, &["image"], ""),
            arch: str_field(spec, &["arch"], "arm64"),
            bucket,
            region,
            token,
            nfs_abi: str_field(spec, &["nfsAbi", "nfs_abi"], ""),
            exit_id: str_field(spec, &["exitId", "exit_id"], ""),
            expires_at,
            created_mono: (!restored).then(Instant::now),
            raw_spec,
            restore_base: RestoreLayer::from_value(spec.get("restoreBase").or_else(|| spec.get("restore_base"))),
            restore_delta: RestoreLayer::from_value(spec.get("restoreDelta").or_else(|| spec.get("restore_delta"))),
            restore_docker: RestoreDocker::from_value(spec.get("restoreDocker").or_else(|| spec.get("restore_docker"))),
            restore_layers: parse_restore_layers(spec.get("restoreLayers").or_else(|| spec.get("restore_layers"))),
            stream_sem: Arc::new(Semaphore::new(4)),
            inner: Mutex::new(SessionMutable {
                evicted: false,
                uploading: HashSet::new(),
                upload_aborts: HashMap::new(),
                presigned: HashMap::new(),
                pending: HashMap::new(),
                committing: HashSet::new(),
                committed_order: VecDeque::new(),
                committed: HashMap::new(),
            }),
        }))
    }

    fn ensure_manifest(&self) -> Option<String> {
        let sf = self.config.state_file.as_deref()?;
        let mut st = self.manifest.lock().unwrap();
        if st.ready {
            return Some(st.epoch.clone());
        }
        let doc = json!({
            "version": 2,
            "mode": "sharded",
            "epoch": st.epoch,
            "savedAt": now_unix_secs(),
        });
        match write_checkpoint_atomic_opts(Path::new(sf), &self.config.hmac_key, &doc, true) {
            Ok(()) => {
                st.ready = true;
                Some(st.epoch.clone())
            }
            Err(e) => {
                log_line(LOG_P, &format!("checkpoint manifest save failed: {e}"));
                None
            }
        }
    }

    fn sync_checkpoint_shard<F>(&self, subdir: &str, item_id: &str, build: F)
    where
        F: FnOnce(&str) -> Option<Value>,
    {
        let Some(sf) = self.config.state_file.as_deref() else { return };
        let lk = self.ckpt_locks.get(subdir, item_id);
        let _guard = lk.lock().unwrap();
        let Some(epoch) = self.ensure_manifest() else { return };
        let path = checkpoint_item_path(sf, subdir, item_id);
        let Some(payload) = build(&epoch) else {
            unlink_checkpoint_quiet(&path);
            return;
        };
        if let Err(e) = write_checkpoint_atomic_opts(&path, &self.config.hmac_key, &payload, true) {
            log_line(LOG_P, &format!("{subdir} checkpoint save failed: {item_id} {e}"));
        }
    }

    pub fn sync_session_checkpoint(&self, sid: &str) {
        self.sync_checkpoint_shard("sessions", sid, |epoch| {
            let now = now_unix_secs();
            let sess = self.sessions.read().unwrap().by_id.get(sid).cloned()?;
            if sess.is_expired(now) {
                return None;
            }
            let committed = sess.inner.lock().unwrap().committed.clone();
            Some(json!({
                "version": 2,
                "epoch": epoch,
                "savedAt": now,
                "session": sess.raw_spec,
                "committed": committed,
            }))
        });
    }

    pub fn sync_pending_checkpoint(&self, key: &str) {
        self.sync_checkpoint_shard("pending", key, |epoch| {
            let item = self.writebacks.lock().unwrap().pending.get(key).map(WritebackItem::to_json)?;
            Some(json!({
                "version": 2,
                "epoch": epoch,
                "savedAt": now_unix_secs(),
                "pending": item,
            }))
        });
    }

    fn iter_valid_shards(&self, dir_path: &Path, epoch: &str) -> Vec<(std::path::PathBuf, Value)> {
        let Ok(entries) = fs::read_dir(dir_path) else { return Vec::new() };
        let mut paths: Vec<_> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("enc"))
            .collect();
        paths.sort();
        let mut out = Vec::new();
        for p in paths {
            match read_checkpoint(&p, &self.config.hmac_key) {
                Some(doc)
                    if doc.get("version").and_then(Value::as_i64) == Some(2)
                        && doc.get("epoch").and_then(Value::as_str) == Some(epoch) =>
                {
                    out.push((p, doc));
                }
                _ => unlink_checkpoint_quiet(&p),
            }
        }
        out
    }

    pub fn load_checkpoint(self: &Arc<Self>) -> usize {
        let Some(sf) = self.config.state_file.as_deref() else { return 0 };
        cleanup_stale_checkpoint_tmps(sf);
        let shard_dir = checkpoint_shard_dir(sf);
        let sessions_dir = shard_dir.join("sessions");
        let pending_dir = shard_dir.join("pending");
        cleanup_stale_tmps_in_dir(&sessions_dir);
        cleanup_stale_tmps_in_dir(&pending_dir);

        let Some(data) = read_checkpoint(Path::new(sf), &self.config.hmac_key) else {
            let _ = fs::remove_dir_all(&shard_dir);
            return 0;
        };
        let epoch = data.get("epoch").and_then(Value::as_str).map(str::trim).unwrap_or("").to_string();
        if data.get("version").and_then(Value::as_i64) != Some(2)
            || data.get("mode").and_then(Value::as_str) != Some("sharded")
            || epoch.is_empty()
        {
            let _ = fs::remove_dir_all(&shard_dir);
            return 0;
        }
        {
            let mut m = self.manifest.lock().unwrap();
            m.epoch = epoch.clone();
            m.ready = true;
        }

        let now = now_unix_secs();
        let mut loaded_sessions = Vec::new();
        for (fp, shard) in self.iter_valid_shards(&sessions_dir, &epoch) {
            let Some(item) = shard.get("session").filter(|v| v.is_object()) else {
                unlink_checkpoint_quiet(&fp);
                continue;
            };
            let sid = item.get("sessionId").and_then(Value::as_str).map(str::trim).unwrap_or("");
            let exp = item.get("expiresAt").and_then(Value::as_f64);
            if sid.is_empty() || !exp.is_some_and(|e| e.is_finite() && e > now) {
                unlink_checkpoint_quiet(&fp);
                continue;
            }
            match self.build_session(sid, item, exp, true) {
                Ok(sess) => {
                    if let Some(saved_comm) = shard.get("committed").and_then(Value::as_object) {
                        let mut st = sess.inner.lock().unwrap();
                        for (k, v) in saved_comm {
                            if v.is_object() {
                                TenantSession::record_committed_locked(&mut st, k, v.clone(), usize::MAX);
                            }
                        }
                    }
                    loaded_sessions.push(sess);
                }
                Err(e) => {
                    log_line(LOG_P, &format!("skipping invalid checkpoint session: {sid} {e}"));
                }
            }
        }
        let restored = loaded_sessions.len();
        {
            let mut idx = self.sessions.write().unwrap();
            for sess in loaded_sessions {
                idx.insert_session(sess);
            }
        }

        let mut resumed_keys = Vec::new();
        if self.config.cache_key.is_some() && self.cache_base_url().is_some() {
            let mut loaded_pending = Vec::new();
            for (fp, shard) in self.iter_valid_shards(&pending_dir, &epoch) {
                if let Some(p) = shard.get("pending") {
                    if let Some(item) = WritebackItem::from_json(p, &self.config.bucket, &self.config.region, now) {
                        loaded_pending.push(item);
                        continue;
                    }
                }
                unlink_checkpoint_quiet(&fp);
            }
            {
                let mut wb = self.writebacks.lock().unwrap();
                for item in loaded_pending {
                    let k = item.key.clone();
                    if !wb.pending.contains_key(&k) {
                        wb.order.push_back(k.clone());
                        wb.pending.insert(k.clone(), item);
                        resumed_keys.push(k);
                    }
                }
            }
            self.start_s3_writebacks(&resumed_keys);
        }
        if restored > 0 {
            log_line(LOG_P, &format!("restored {restored} active sessions from encrypted checkpoint"));
        }
        if !resumed_keys.is_empty() {
            log_line(LOG_P, &format!("resumed {} pending S3 write-back uploads from encrypted checkpoint", resumed_keys.len()));
        }
        restored
    }

    fn apply_sessions_locked(
        idx: &mut SessionsIndex,
        built: Vec<Arc<TenantSession>>,
        replace: bool,
    ) -> (Vec<String>, Vec<Arc<TenantSession>>, usize) {
        let mut evicted = Vec::new();
        let mut sync_sids = Vec::new();
        let mut seen_sync = HashSet::new();
        let mut mark = |sid: &str| {
            if seen_sync.insert(sid.to_string()) {
                sync_sids.push(sid.to_string());
            }
        };
        if replace {
            let keep: HashSet<String> = built.iter().map(|s| s.session_id.clone()).collect();
            let to_del: Vec<Arc<TenantSession>> = idx
                .by_id
                .values()
                .filter(|s| !keep.contains(&s.session_id))
                .cloned()
                .collect();
            for old in to_del {
                idx.evict_session(&old);
                mark(&old.session_id);
                evicted.push(old);
            }
        }
        for sess in built {
            if let Some(old_id) = idx.by_id.get(&sess.session_id).cloned() {
                idx.remove_session(&old_id);
                if old_id.token != sess.token {
                    idx.record_evicted(&old_id);
                    evicted.push(old_id);
                } else {
                    let old_st = old_id.inner.lock().unwrap();
                    let mut new_st = sess.inner.lock().unwrap();
                    for k in &old_st.committed_order {
                        if let Some(v) = old_st.committed.get(k) {
                            TenantSession::record_committed_locked(&mut new_st, k, v.clone(), usize::MAX);
                        }
                    }
                }
            }
            if let Some(old_ip) = idx.by_ip.get(&sess.pod_ip).cloned() {
                if old_ip.session_id != sess.session_id {
                    idx.evict_session(&old_ip);
                    mark(&old_ip.session_id);
                    evicted.push(old_ip);
                }
            }
            mark(&sess.session_id);
            idx.insert_session(sess);
        }
        (sync_sids, evicted, idx.by_id.len())
    }

    fn finalize_mutations(self: &Arc<Self>, sync_sids: &[String], evicted: Vec<Arc<TenantSession>>) {
        for sid in sync_sids {
            self.sync_session_checkpoint(sid);
        }
        for sess in evicted {
            let entries = sess.collect_abort_all();
            if !entries.is_empty() {
                let st = self.clone();
                let s3 = sess.s3.clone();
                let sid = sess.session_id.clone();
                tokio::spawn(async move {
                    abort_upload_entries(&st, &s3, entries, &format!("abort pending error: {sid}")).await;
                });
            }
        }
    }

    pub fn upsert_session(self: &Arc<Self>, session_id: &str, spec: &Value) -> Result<usize, String> {
        let sess = self.build_session(session_id, spec, None, false)?;
        let (sync_sids, evicted, count) = {
            let mut idx = self.sessions.write().unwrap();
            Self::apply_sessions_locked(&mut idx, vec![sess], false)
        };
        self.finalize_mutations(&sync_sids, evicted);
        Ok(count)
    }

    pub fn bulk_sessions(self: &Arc<Self>, specs: &[Value], replace: bool) -> Result<(usize, usize), String> {
        let mut built = Vec::with_capacity(specs.len());
        for item in specs {
            if !item.is_object() {
                return Err("each session must be an object".into());
            }
            let sid = item
                .get("sessionId")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or("sessionId is required in bulk payload")?;
            built.push(self.build_session(sid, item, None, false)?);
        }
        let added = built.len();
        let (sync_sids, evicted, total) = {
            let mut idx = self.sessions.write().unwrap();
            Self::apply_sessions_locked(&mut idx, built, replace)
        };
        self.finalize_mutations(&sync_sids, evicted);
        Ok((added, total))
    }

    fn evict_where<F, C>(self: &Arc<Self>, pred: F, mut on_evict: C) -> usize
    where
        F: Fn(&TenantSession) -> bool,
        C: FnMut(&TenantSession),
    {
        let evicted: Vec<Arc<TenantSession>> = {
            let mut idx = self.sessions.write().unwrap();
            let hits: Vec<Arc<TenantSession>> = idx.by_id.values().filter(|s| pred(s)).cloned().collect();
            for s in &hits {
                idx.evict_session(s);
            }
            hits
        };
        let sync_sids: Vec<String> = evicted.iter().map(|s| s.session_id.clone()).collect();
        let count = evicted.len();
        for s in &evicted {
            on_evict(s);
        }
        self.finalize_mutations(&sync_sids, evicted);
        count
    }

    pub fn delete_session(self: &Arc<Self>, session_id: &str) -> bool {
        self.evict_where(|s| s.session_id == session_id, |_| {}) > 0
    }

    pub fn evict_for_pod_event(
        self: &Arc<Self>,
        event_type: &str,
        pod_name: &str,
        pod_uid: &str,
        pod_ip: &str,
        phase: &str,
    ) -> usize {
        let norm_ip = normalize_ip(pod_ip);
        self.evict_where(
            |s| {
                should_evict_session_for_pod_event(
                    &s.pod_name, &s.pod_uid, &s.pod_ip, event_type, pod_name, pod_uid, &norm_ip, phase,
                )
            },
            |s| log_line(LOG_P, &format!("pod-watch evicted session: {} event={event_type} phase={phase}", s.session_id)),
        )
    }

    pub fn reconcile_live_pods(
        self: &Arc<Self>,
        live_pods: &[(String, String, String)],
        listed_before: Option<Instant>,
    ) -> usize {
        let live_uids: HashSet<&str> = live_pods.iter().map(|(_, u, _)| u.as_str()).filter(|s| !s.is_empty()).collect();
        let live_names: HashSet<&str> = live_pods.iter().map(|(n, _, _)| n.as_str()).filter(|s| !s.is_empty()).collect();
        let live_ips: HashSet<String> = live_pods.iter().map(|(_, _, i)| normalize_ip(i)).filter(|s| !s.is_empty()).collect();
        self.evict_where(
            |s| {
                if listed_before.zip(s.created_mono).is_some_and(|(b, c)| c > b) {
                    return false;
                }
                if !s.pod_uid.is_empty() {
                    !live_uids.contains(s.pod_uid.as_str())
                } else if !s.pod_name.is_empty() {
                    !live_names.contains(s.pod_name.as_str())
                } else if !s.pod_ip.is_empty() {
                    !live_ips.contains(s.pod_ip.as_str())
                } else {
                    true
                }
            },
            |s| log_line(LOG_P, &format!("pod-watch reconciled missing pod: {} {}", s.session_id, s.pod_name)),
        )
    }

    pub fn reap_expired(self: &Arc<Self>) -> usize {
        let now = now_unix_secs();
        self.evict_where(
            |s| s.is_expired(now),
            |s| log_line(LOG_P, &format!("reaped expired session: {}", s.session_id)),
        )
    }

    pub async fn abort_all(self: &Arc<Self>) {
        let all: Vec<Arc<TenantSession>> = self.sessions.read().unwrap().by_id.values().cloned().collect();
        for sess in all {
            let entries = sess.collect_abort_all();
            if !entries.is_empty() {
                abort_upload_entries(self, &sess.s3, entries, &format!("shutdown abort error: {}", sess.session_id)).await;
            }
        }
    }

    pub fn authenticate_sandbox(
        self: &Arc<Self>,
        token: &str,
        peer_ip: &str,
        cold_retryable: bool,
    ) -> Result<Arc<TenantSession>, (u16, &'static str)> {
        if token.is_empty() {
            return Err((403, "forbidden"));
        }
        let now = now_unix_secs();
        let norm_ip = normalize_ip(peer_ip);
        let tok_hash = sha256_hex(token.as_bytes());
        let (matched_by_token, matched_by_ip, expired_match) = {
            let idx = self.sessions.read().unwrap();
            let mut m_tok = None;
            let mut m_ip = None;
            let mut exp = false;
            if let Some(cand) = idx.by_token_hash.get(&tok_hash) {
                if ct_eq_str(token, &cand.token) {
                    if cand.is_expired(now) {
                        exp = true;
                    } else {
                        m_tok = Some(cand.clone());
                    }
                }
            }
            if let Some(cand) = idx.by_ip.get(&norm_ip) {
                if cand.is_expired(now) {
                    exp = true;
                } else {
                    m_ip = Some(cand.clone());
                }
            }
            (m_tok, m_ip, exp)
        };
        if let Some(sess) = matched_by_token {
            return if !self.config.allow_any_peer_ip && sess.pod_ip != norm_ip {
                Err((403, "forbidden"))
            } else {
                Ok(sess)
            };
        }
        if matched_by_ip.is_some() {
            return Err((403, "forbidden"));
        }
        if expired_match {
            if let Ok(h) = tokio::runtime::Handle::try_current() {
                let sr = self.clone();
                h.spawn_blocking(move || sr.reap_expired());
            } else {
                self.reap_expired();
            }
            return Err((410, "Session Unknown"));
        }
        if self.was_evicted(token) || !cold_retryable {
            return Err((410, "Session Unknown"));
        }
        Err((503, "session not registered yet"))
    }

    pub fn check_health_session(self: &Arc<Self>, token: &str, peer_ip: &str) -> (u16, &'static str) {
        if !token.is_empty() {
            return match self.authenticate_sandbox(token, peer_ip, true) {
                Ok(_) => (200, "ok\n"),
                Err((st, msg)) => (st, msg),
            };
        }
        let norm_ip = normalize_ip(peer_ip);
        let now = now_unix_secs();
        let idx = self.sessions.read().unwrap();
        let ok = idx.by_ip.get(&norm_ip).is_some_and(|s| !s.is_expired(now))
            || (self.config.allow_any_peer_ip && idx.by_id.values().any(|s| !s.is_expired(now)));
        if ok { (200, "ok\n") } else { (503, "session not registered yet") }
    }

    pub fn active_count(&self) -> usize {
        let now = now_unix_secs();
        self.sessions.read().unwrap().by_id.values().filter(|s| !s.is_expired(now)).count()
    }
}

pub fn spawn_k8s_watches(
    state: Arc<DaemonState>,
    stop_rx: watch::Receiver<bool>,
) -> Vec<tokio::task::JoinHandle<()>> {
    let mut handles = Vec::new();
    let st_evt = state.clone();
    let st_list = state.clone();
    if let Some(h) = spawn_k8s_pod_watch_generic(
        K8sWatchOptions {
            config: state.config.k8s_watch.clone(),
            log_prefix: LOG_P,
            namespace_override: None,
            label_selector: None,
            on_pod_event: Some(Arc::new(move |ev_type, pod| {
                let st_c = st_evt.clone();
                let ev = ev_type.to_string();
                let p = pod.clone();
                if let Ok(h) = tokio::runtime::Handle::try_current() {
                    h.spawn_blocking(move || {
                        st_c.evict_for_pod_event(&ev, &p.metadata.name, &p.metadata.uid, &p.status.pod_ip, &p.status.phase);
                    });
                } else {
                    st_c.evict_for_pod_event(&ev, &p.metadata.name, &p.metadata.uid, &p.status.pod_ip, &p.status.phase);
                }
            })),
            on_pod_list: Some(Arc::new(move |pods, listed_before| {
                let st_c = st_list.clone();
                let pods_owned = pods.to_vec();
                let run = move || {
                    for pod in &pods_owned {
                        st_c.evict_for_pod_event(
                            "MODIFIED",
                            &pod.metadata.name,
                            &pod.metadata.uid,
                            &pod.status.pod_ip,
                            &pod.status.phase,
                        );
                    }
                    let live = live_pod_tuples(&pods_owned);
                    st_c.reconcile_live_pods(&live, Some(listed_before));
                };
                if let Ok(h) = tokio::runtime::Handle::try_current() {
                    h.spawn_blocking(run);
                } else {
                    run();
                }
            })),
        },
        stop_rx.clone(),
    ) {
        handles.push(h);
    }

    if let Some(cache_ns) = state.config.k8s_watch.blob_cache_namespace.clone() {
        if state.cache_base_url().is_some() {
            let st_ce = state.clone();
            let st_cl = state.clone();
            if let Some(h) = spawn_k8s_pod_watch_generic(
                K8sWatchOptions {
                    config: state.config.k8s_watch.clone(),
                    log_prefix: LOG_P,
                    namespace_override: Some(cache_ns),
                    label_selector: Some("sbxctl.dev/role=blob-cache".into()),
                    on_pod_event: Some(Arc::new(move |ev_type, pod| {
                        st_ce.update_local_blob_cache_pod(ev_type, pod);
                    })),
                    on_pod_list: Some(Arc::new(move |pods, _| {
                        st_cl.reconcile_local_blob_cache_pods(pods);
                    })),
                },
                stop_rx,
            ) {
                handles.push(h);
            }
        }
    }
    handles
}

struct OwnedRunningGuard {
    state: Arc<DaemonState>,
    key: String,
    active: bool,
}

impl Drop for OwnedRunningGuard {
    fn drop(&mut self) {
        if self.active {
            self.state
                .writebacks
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .running
                .remove(&self.key);
        }
    }
}

enum FlushErr {
    Missing(String),
    S3(S3Error),
    Other(String),
}

impl std::fmt::Display for FlushErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FlushErr::Missing(s) | FlushErr::Other(s) => f.write_str(s),
            FlushErr::S3(e) => f.write_str(&e.message),
        }
    }
}

#[cfg(test)]
pub(crate) fn test_daemon_state(state_file: Option<String>, bucket: &str) -> Arc<DaemonState> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let cfg = SnapshotProxyConfig {
        listen: "127.0.0.1".into(),
        port: 0,
        admin_listen: "127.0.0.1".into(),
        admin_port: 0,
        hmac_key: b"super-secret-master-key".to_vec(),
        region: "us-west-2".into(),
        bucket: bucket.into(),
        s3_endpoint: Some("http://127.0.0.1:1".into()),
        unsigned_payload: None,
        allow_any_peer_ip: false,
        require_pod_uid: false,
        state_file,
        part_size_bytes: 16 * 1024 * 1024,
        writeback_multipart_threshold_bytes: 16 * 1024 * 1024,
        writeback_part_size_bytes: 8 * 1024 * 1024,
        read_timeout_seconds: 20.0,
        range_threshold_bytes: 32 * 1024 * 1024,
        range_chunk_bytes: 16 * 1024 * 1024,
        cache_key: None,
        cache_url: None,
        node_name: "node-1".into(),
        async_s3_writeback: false,
        writeback_retry_base_seconds: 0.05,
        writeback_requeue_seconds: 30.0,
        reaper_interval_seconds: 30.0,
        drain_timeout_seconds: 105.0,
        ready_file: None,
        k8s_watch: crate::common::k8s_watch::default_k8s_watch(),
    };
    let creds = Arc::new(CredentialProvider::with_fetcher("us-west-2", |_| {
        Ok(crate::snapshot_proxy::creds::AwsCreds {
            akid: "ak".into(),
            secret: "sk".into(),
            session_token: None,
            expires_at: None,
        })
    }));
    Arc::new(DaemonState::new(cfg, creds))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::bind_tcp_listener;
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::AsyncReadExt;

    #[test]
    fn test_sharded_checkpoint_isolation_and_ttl_limit() {
        assert_eq!(MAX_TTL_SECONDS, 30 * 86_400);
        let dir = std::env::temp_dir().join(format!("sbx-sp-ckpt-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let sf = dir.join("snap.enc").to_string_lossy().to_string();
        let d1 = test_daemon_state(Some(sf.clone()), "test-bucket");
        d1.upsert_session("pod-a:b1", &json!({ "podName": "pod-a", "podIp": "10.0.0.1", "boot": "b1", "token": format!("tok-a-{}", "a".repeat(32)) })).unwrap();
        let shard_a = checkpoint_item_path(&sf, "sessions", "pod-a:b1");
        let meta_before = fs::metadata(&shard_a).unwrap();
        assert_eq!(meta_before.permissions().mode() & 0o777, 0o600);
        d1.upsert_session("pod-b:b1", &json!({ "podName": "pod-b", "podIp": "10.0.0.2", "boot": "b1", "token": format!("tok-b-{}", "b".repeat(32)) })).unwrap();
        let meta_after = fs::metadata(&shard_a).unwrap();
        use std::os::unix::fs::MetadataExt;
        assert_eq!(meta_before.ino(), meta_after.ino());
        assert_eq!(meta_before.mtime_nsec(), meta_after.mtime_nsec());

        let d2 = test_daemon_state(Some(sf), "test-bucket");
        assert_eq!(d2.load_checkpoint(), 2);
        assert!(d2.authenticate_sandbox(&format!("tok-a-{}", "a".repeat(32)), "10.0.0.1", false).is_ok());
        assert!(d2.delete_session("pod-a:b1"));
        assert!(!shard_a.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_staged_writebacks_and_412_dedup_unpin() {
        let (listener, addr) = bind_tcp_listener("127.0.0.1", 0).unwrap();
        let unpins = Arc::new(Mutex::new(Vec::<String>::new()));
        let u2 = unpins.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else { break };
                let u = u2.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first = req.lines().next().unwrap_or("");
                    if first.starts_with("HEAD ") && first.contains("/blobs/") {
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-Sbx-Pinned: pending_s3\r\nConnection: close\r\n\r\n").await;
                    } else if first.starts_with("DELETE ") && first.contains("/pin/") {
                        u.lock().unwrap().push(first.to_string());
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").await;
                    } else if first.starts_with("GET ") && first.contains("/blobs/") {
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello").await;
                    } else if first.starts_with("PUT ") {
                        let _ = s.write_all(b"HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                    } else if first.starts_with("HEAD ") {
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\n").await;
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
            s3_endpoint: Some(format!("http://{addr}")),
            unsigned_payload: None,
            allow_any_peer_ip: false,
            require_pod_uid: false,
            state_file: None,
            part_size_bytes: 16 * 1024 * 1024,
            writeback_multipart_threshold_bytes: 16 * 1024 * 1024,
            writeback_part_size_bytes: 8 * 1024 * 1024,
            read_timeout_seconds: 20.0,
            range_threshold_bytes: 32 * 1024 * 1024,
            range_chunk_bytes: 16 * 1024 * 1024,
            cache_key: Some(b"test-cache-key".to_vec()),
            cache_url: Some(format!("http://{addr}")),
            node_name: "node-1".into(),
            async_s3_writeback: true,
            writeback_retry_base_seconds: 0.01,
            writeback_requeue_seconds: 30.0,
            reaper_interval_seconds: 30.0,
            drain_timeout_seconds: 10.0,
            ready_file: None,
            k8s_watch: crate::common::k8s_watch::default_k8s_watch(),
        };
        let creds = Arc::new(CredentialProvider::with_fetcher("us-west-2", |_| {
            Ok(crate::snapshot_proxy::creds::AwsCreds { akid: "ak".into(), secret: "sk".into(), session_token: None, expires_at: None })
        }));
        let ds = Arc::new(DaemonState::new(cfg, creds));
        ds.stage_s3_writebacks(vec![WritebackItem {
            key: "snapshots/k412.tar.zst".into(),
            bucket: "b".into(),
            region: "us-west-2".into(),
            content_type: "application/zstd".into(),
            size_bytes: 5,
            enqueued_at: now_unix_secs(),
            attempts: 0,
            staged: true,
            next_retry_at: 0.0,
            last_error: None,
        }]);
        assert_eq!(ds.requeue_stalled_writebacks(), 0);
        assert!(ds.is_writeback_pending("snapshots/k412.tar.zst"));
        assert!(!ds.safe_unpin_cache_blob("snapshots/k412.tar.zst", "pending_s3", Duration::from_secs(2)).await);
        ds.start_s3_writebacks(&["snapshots/k412.tar.zst".into()]);
        assert_eq!(ds.drain_pending_uploads(Duration::from_secs(5)).await, 0);
        assert!(!ds.is_writeback_pending("snapshots/k412.tar.zst"));
        assert_eq!(unpins.lock().unwrap().len(), 1);
    }

    #[test]
    fn test_reconcile_local_blob_cache_prefers_non_terminating() {
        let ds = test_daemon_state(None, "b");
        ds.cache_pod.lock().unwrap().cache_url = Some("http://198.51.100.10:8081".into());
        let term = K8sPod {
            metadata: crate::common::k8s_watch::K8sMeta {
                name: "bc-old".into(),
                deletion_timestamp: "2026-12-09T00:00:00Z".into(),
                ..Default::default()
            },
            spec: crate::common::k8s_watch::K8sPodSpec { node_name: "node-1".into() },
            status: crate::common::k8s_watch::K8sPodStatus { pod_ip: "10.0.0.1".into(), phase: "Running".into() },
        };
        let live = K8sPod {
            metadata: crate::common::k8s_watch::K8sMeta { name: "bc-new".into(), ..Default::default() },
            spec: crate::common::k8s_watch::K8sPodSpec { node_name: "node-1".into() },
            status: crate::common::k8s_watch::K8sPodStatus { pod_ip: "10.0.0.2".into(), phase: "Running".into() },
        };
        ds.reconcile_local_blob_cache_pods(&[term.clone(), live]);
        assert_eq!(ds.local_blob_cache_ip().as_deref(), Some("10.0.0.2"));
        assert_eq!(ds.internal_cache_base_url().as_deref(), Some("http://10.0.0.2:8081"));
        ds.reconcile_local_blob_cache_pods(&[term]);
        assert_eq!(ds.local_blob_cache_ip().as_deref(), Some("10.0.0.1"));
        ds.update_local_blob_cache_pod("DELETED", &K8sPod {
            metadata: crate::common::k8s_watch::K8sMeta { name: "bc-old".into(), ..Default::default() },
            spec: crate::common::k8s_watch::K8sPodSpec { node_name: "node-1".into() },
            status: crate::common::k8s_watch::K8sPodStatus { phase: "Succeeded".into(), ..Default::default() },
        });
        assert_eq!(ds.internal_cache_base_url().as_deref(), Some("http://198.51.100.10:8081"));
    }

    #[test]
    fn test_sandbox_cache_base_url_uses_local_ip_when_hostname_unresolved() {
        let ds = test_daemon_state(None, "b");
        ds.cache_pod.lock().unwrap().cache_url = Some("http://blob-cache.svc.cluster.local:8081".into());
        assert!(ds.cache_url_needs_resolve());
        // Without a local pod IP, keep the configured hostname.
        assert_eq!(ds.sandbox_cache_base_url().as_deref(), Some("http://blob-cache.svc.cluster.local:8081"));
        let live = K8sPod {
            metadata: crate::common::k8s_watch::K8sMeta { name: "bc-new".into(), ..Default::default() },
            spec: crate::common::k8s_watch::K8sPodSpec { node_name: "node-1".into() },
            status: crate::common::k8s_watch::K8sPodStatus { pod_ip: "10.0.0.9".into(), phase: "Running".into() },
        };
        ds.reconcile_local_blob_cache_pods(&[live]);
        // With an unresolved hostname and known local IP, prefer the node-local IP.
        assert_eq!(ds.sandbox_cache_base_url().as_deref(), Some("http://10.0.0.9:8081"));
        // Once resolved to an IP, keep the resolved cluster IP URL.
        ds.cache_pod.lock().unwrap().cache_url = Some("http://172.20.99.5:8081".into());
        assert!(!ds.cache_url_needs_resolve());
        assert_eq!(ds.sandbox_cache_base_url().as_deref(), Some("http://172.20.99.5:8081"));
    }

    #[tokio::test]
    async fn test_resolve_cache_url_never_overwrites_resolved_ip_with_hostname() {
        let ds = test_daemon_state(None, "b");
        ds.cache_pod.lock().unwrap().cache_url = Some("http://blob-cache.svc.cluster.local:8081".into());
        // Failed / non-IP result must not overwrite hostname or IP.
        assert!(!ds.apply_resolved_cache_url("http://blob-cache.svc.cluster.local:8081"));
        assert_eq!(ds.cache_base_url().as_deref(), Some("http://blob-cache.svc.cluster.local:8081"));
        // First valid IP resolves it.
        assert!(ds.apply_resolved_cache_url("http://172.20.99.5:8081"));
        assert_eq!(ds.cache_base_url().as_deref(), Some("http://172.20.99.5:8081"));
        // Late raw hostname or competing IP must not overwrite an already-resolved IP.
        assert!(!ds.apply_resolved_cache_url("http://blob-cache.svc.cluster.local:8081"));
        assert!(!ds.apply_resolved_cache_url("http://172.20.99.6:8081"));
        ds.resolve_cache_url();
        assert_eq!(ds.cache_base_url().as_deref(), Some("http://172.20.99.5:8081"));

        // Async resolution resolves localhost to an IP and never reverts on later failed lookup.
        ds.cache_pod.lock().unwrap().cache_url = Some("http://localhost:8081".into());
        ds.resolve_cache_url_async(Duration::from_secs(2)).await;
        let resolved = ds.cache_base_url().unwrap();
        assert!(url_host_is_ip(&resolved), "expected IP URL, got {resolved}");
        assert!(!ds.cache_url_needs_resolve());
        assert!(!ds.apply_resolved_cache_url("http://localhost:8081"));
        assert_eq!(ds.cache_base_url().as_deref(), Some(resolved.as_str()));
        assert!(!ds.cache_resolve_inflight.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn test_drain_pending_uploads_exits_quickly_on_failed_writeback() {
        let (listener, addr) = bind_tcp_listener("127.0.0.1", 0).unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else { break };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    if s.read(&mut buf).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let _ = s.write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nConnection: close\r\n\r\nboom").await;
                });
            }
        });
        let ds = test_daemon_state(None, "b");
        {
            let mut cp = ds.cache_pod.lock().unwrap();
            cp.cache_url = Some(format!("http://{addr}"));
        }
        // Enable async writeback path by directly staging with cache_key configured.
        let mut cfg = ds.config.clone();
        cfg.cache_key = Some(b"test-cache-key".to_vec());
        cfg.cache_url = Some(format!("http://{addr}"));
        cfg.async_s3_writeback = true;
        cfg.writeback_retry_base_seconds = 0.001;
        let ds2 = Arc::new(DaemonState::new(cfg, ds.creds.clone()));
        ds2.stage_s3_writebacks(vec![WritebackItem {
            key: "snapshots/fail-wb.tar.zst".into(),
            bucket: "b".into(),
            region: "us-west-2".into(),
            content_type: "application/zstd".into(),
            size_bytes: 5,
            enqueued_at: now_unix_secs(),
            attempts: 0,
            staged: true,
            next_retry_at: 0.0,
            last_error: None,
        }]);
        ds2.start_s3_writebacks(&["snapshots/fail-wb.tar.zst".into()]);
        let t0 = Instant::now();
        let rem = ds2.drain_pending_uploads(Duration::from_secs(5)).await;
        assert_eq!(rem, 1);
        assert!(t0.elapsed() < Duration::from_secs(2), "drain burned too long: {:?}", t0.elapsed());
    }
}
