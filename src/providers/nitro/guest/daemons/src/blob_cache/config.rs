use std::path::{Path, PathBuf};
use serde::Deserialize;
use crate::common::{load_hmac_key, load_json_config, log_line, non_empty_trim};

pub const STREAM_CHUNK: usize = 1024 * 1024;
#[cfg(target_os = "linux")]
pub const SENDFILE_CHUNK: usize = 64 * 1024 * 1024;
pub const DEFAULT_MAX_BYTES: u64 = 80 * 1024 * 1024 * 1024;
pub const DEFAULT_PEER_PORT: u16 = 8081;
pub const PEER_CONNECT_TIMEOUT_SECS: f64 = 0.3;
pub const PEER_READ_TIMEOUT_SECS: f64 = 15.0;
pub const MAX_WARM_BODY: usize = 16 * 1024;
pub const WARM_TIMEOUT_SECS: f64 = 30.0;
pub const PULL_THROUGH_TIMEOUT_SECS: f64 = 180.0;
pub const SOCKET_TIMEOUT_SECS: f64 = 60.0;
pub const UTIME_THROTTLE_SECS: f64 = 60.0;
pub const WARM_CONCURRENCY: usize = 16;

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RawConfig {
    listen: Option<String>,
    port: Option<u16>,
    cache_dir: Option<String>,
    max_bytes: Option<u64>,
    max_fs_fraction: Option<f64>,
    max_pin_bytes: Option<u64>,
    max_pending_s3_bytes: Option<u64>,
    pending_s3_ttl_seconds: Option<f64>,
    drain_timeout_seconds: Option<f64>,
    peer_port: Option<u16>,
    hmac_key: Option<String>,
    hmac_key_file: Option<String>,
    ready_file: Option<String>,
    allow_https_peer: bool,
    allow_loopback_peer: bool,
    allow_insecure_origin: bool,
    allow_private_origin: bool,
    range_threshold_bytes: Option<u64>,
    range_chunk_bytes: Option<u64>,
    range_workers: Option<usize>,
    sparse_window_bytes: Option<u64>,
    sparse_coalesce_bytes: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct BlobCacheConfig {
    pub listen: String,
    pub port: u16,
    pub cache_dir: PathBuf,
    pub max_bytes: u64,
    pub max_fs_fraction: f64,
    pub max_pin_bytes: u64,
    pub max_pending_s3_bytes: u64,
    pub pending_s3_ttl_seconds: f64,
    pub drain_timeout_seconds: f64,
    pub peer_port: u16,
    pub hmac_key: Vec<u8>,
    pub ready_file: Option<PathBuf>,
    pub allow_https_peer: bool,
    pub allow_loopback_peer: bool,
    pub allow_insecure_origin: bool,
    pub allow_private_origin: bool,
    pub range_threshold_bytes: u64,
    pub range_chunk_bytes: u64,
    pub range_workers: usize,
    pub sparse_window_bytes: u64,
    pub sparse_coalesce_bytes: u64,
}

impl BlobCacheConfig {
    pub fn load(path: &str) -> Result<Self, String> {
        let raw: RawConfig = load_json_config(path)?;
        let cache_dir = PathBuf::from(non_empty_trim(raw.cache_dir.as_deref()).unwrap_or_else(|| "/var/lib/sbx-blob-cache".into()));
        let hmac_key = load_hmac_key(raw.hmac_key.as_deref(), raw.hmac_key_file.as_deref())
            .map_err(|_| "blob-cache: hmac_key or hmac_key_file is required".to_string())?;
        let max_fs_fraction = raw.max_fs_fraction.filter(|v| v.is_finite() && *v > 0.0 && *v <= 0.95).unwrap_or(0.75);
        let max_bytes = raw.max_bytes.filter(|&v| v > 0).unwrap_or_else(|| {
            statvfs_space(&cache_dir)
                .map(|(tot, _)| (((tot as f64) * max_fs_fraction) as u64).clamp(100 * 1024 * 1024, DEFAULT_MAX_BYTES))
                .unwrap_or(DEFAULT_MAX_BYTES)
        });
        let half = max_bytes / 2;
        Ok(Self {
            listen: non_empty_trim(raw.listen.as_deref()).unwrap_or_else(|| "0.0.0.0".into()),
            port: raw.port.unwrap_or(DEFAULT_PEER_PORT),
            cache_dir,
            max_bytes,
            max_fs_fraction,
            max_pin_bytes: raw.max_pin_bytes.unwrap_or(half).min(max_bytes),
            max_pending_s3_bytes: raw.max_pending_s3_bytes.unwrap_or(half).min(max_bytes),
            pending_s3_ttl_seconds: raw.pending_s3_ttl_seconds.filter(|v| v.is_finite() && *v >= 0.0).unwrap_or(3600.0),
            drain_timeout_seconds: raw.drain_timeout_seconds.filter(|v| v.is_finite() && *v >= 0.0).unwrap_or(10.0),
            peer_port: raw.peer_port.filter(|&p| p > 0).unwrap_or(DEFAULT_PEER_PORT),
            hmac_key,
            ready_file: non_empty_trim(raw.ready_file.as_deref()).map(PathBuf::from),
            allow_https_peer: raw.allow_https_peer,
            allow_loopback_peer: raw.allow_loopback_peer,
            allow_insecure_origin: raw.allow_insecure_origin,
            allow_private_origin: raw.allow_private_origin,
            range_threshold_bytes: raw.range_threshold_bytes.filter(|&v| v > 0).unwrap_or(16 * 1024 * 1024),
            range_chunk_bytes: raw.range_chunk_bytes.filter(|&v| v > 0).unwrap_or(8 * 1024 * 1024),
            range_workers: raw.range_workers.unwrap_or(8).clamp(1, 32),
            sparse_window_bytes: raw.sparse_window_bytes.filter(|&v| v >= 4096).unwrap_or(256 * 1024),
            sparse_coalesce_bytes: raw.sparse_coalesce_bytes.filter(|&v| v >= 4096).unwrap_or(2 * 1024 * 1024),
        })
    }
}

pub fn statvfs_space(path: &Path) -> Result<(u64, u64), std::io::Error> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let probe = if path.exists() { path } else { path.parent().unwrap_or(Path::new("/")) };
    let c_path = CString::new(probe.as_os_str().as_bytes()).map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "nul"))?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let fr = stat.f_frsize as u64;
    Ok(((stat.f_blocks as u64).saturating_mul(fr), (stat.f_bavail as u64).saturating_mul(fr)))
}

pub fn bc_log(msg: &str) { log_line("blob-cache", msg); }
