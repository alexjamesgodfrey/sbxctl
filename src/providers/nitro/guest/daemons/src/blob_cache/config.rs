use serde::Deserialize;
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const STREAM_CHUNK: usize = 1024 * 1024;
pub const PUT_STREAM_CHUNK: usize = 4 * 1024 * 1024;
pub const SENDFILE_CHUNK: usize = 64 * 1024 * 1024;
pub const DEFAULT_MAX_BYTES: u64 = 80 * 1024 * 1024 * 1024;
pub const DEFAULT_RANGE_THRESHOLD: u64 = 16 * 1024 * 1024;
pub const DEFAULT_RANGE_CHUNK: u64 = 8 * 1024 * 1024;
pub const DEFAULT_RANGE_WORKERS: usize = 8;
pub const DEFAULT_SPARSE_WINDOW: u64 = 256 * 1024;
pub const DEFAULT_SPARSE_COALESCE: u64 = 2 * 1024 * 1024;
pub const DEFAULT_PEER_PORT: u16 = 8081;
pub const PEER_CONNECT_TIMEOUT_SECS: f64 = 0.3;
pub const PEER_READ_TIMEOUT_SECS: f64 = 15.0;
pub const MAX_WARM_BODY: usize = 16 * 1024;
pub const MAX_LINE_BYTES: usize = 8192;
pub const MAX_HEADER_BYTES: usize = 64 * 1024;
pub const MAX_TRAILERS: usize = 64;
pub const WARM_TIMEOUT_SECS: f64 = 30.0;
pub const PULL_THROUGH_TIMEOUT_SECS: f64 = 180.0;
pub const SOCKET_TIMEOUT_SECS: f64 = 60.0;
pub const UTIME_THROTTLE_SECS: f64 = 60.0;
pub const WARM_CONCURRENCY: usize = 16;

#[derive(Debug, Deserialize)]
struct RawConfig {
    listen: Option<String>,
    port: Option<u16>,
    cache_dir: Option<String>,
    max_bytes: Option<u64>,
    max_pin_bytes: Option<u64>,
    max_pending_s3_bytes: Option<u64>,
    max_fs_fraction: Option<f64>,
    pending_s3_ttl_seconds: Option<f64>,
    drain_timeout_seconds: Option<f64>,
    peer_port: Option<u16>,
    hmac_key: Option<String>,
    hmac_key_file: Option<String>,
    ready_file: Option<String>,
    #[serde(default)]
    allow_https_peer: bool,
    #[serde(default)]
    allow_loopback_peer: bool,
    #[serde(default)]
    allow_insecure_origin: bool,
    #[serde(default)]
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
        let raw_text = fs::read_to_string(path)
            .map_err(|e| format!("failed to read config {path}: {e}"))?;
        let raw: RawConfig = serde_json::from_str(&raw_text)
            .map_err(|e| format!("invalid JSON config {path}: {e}"))?;

        let listen = match raw.listen {
            Some(s) if !s.is_empty() => s,
            _ => "0.0.0.0".to_string(),
        };
        let port = raw.port.unwrap_or(8081);
        let cache_dir = PathBuf::from(match raw.cache_dir {
            Some(s) if !s.is_empty() => s,
            _ => "/cache".to_string(),
        });

        fs::create_dir_all(cache_dir.join("blobs"))
            .map_err(|e| format!("failed to create blobs dir: {e}"))?;
        fs::create_dir_all(cache_dir.join("sparse"))
            .map_err(|e| format!("failed to create sparse dir: {e}"))?;
        fs::create_dir_all(cache_dir.join("tmp"))
            .map_err(|e| format!("failed to create tmp dir: {e}"))?;

        let mut effective_max = match raw.max_bytes {
            Some(v) if v > 0 => v,
            _ => DEFAULT_MAX_BYTES,
        }
        .max(1);

        if let Some(frac) = raw.max_fs_fraction {
            if frac > 0.0 && frac <= 1.0 {
                match statvfs_total_bytes(&cache_dir) {
                    Ok(fs_total) if fs_total > 0 => {
                        let fs_cap = ((fs_total as f64) * frac).max(1.0) as u64;
                        if fs_cap < effective_max {
                            log_line(&format!(
                                "clamping max_bytes from {effective_max} to {fs_cap} ({frac:.2} of fs={fs_total})"
                            ));
                            effective_max = fs_cap;
                        }
                    }
                    Ok(_) => {}
                    Err(e) => {
                        log_line(&format!("statvfs clamp skipped: {e}"));
                    }
                }
            }
        }

        let default_pin = effective_max / 2;
        let max_pin_bytes = raw.max_pin_bytes.unwrap_or(default_pin).min(effective_max);
        let max_pending_s3_bytes = raw
            .max_pending_s3_bytes
            .unwrap_or(default_pin)
            .min(effective_max);

        let pending_s3_ttl_seconds = raw.pending_s3_ttl_seconds.unwrap_or(3600.0).max(0.0);
        let drain_timeout_seconds = raw.drain_timeout_seconds.unwrap_or(110.0).max(0.0);
        let peer_port = match raw.peer_port {
            Some(p) if p > 0 => p,
            _ => DEFAULT_PEER_PORT,
        };

        let hmac_key = load_hmac_key(raw.hmac_key.as_deref(), raw.hmac_key_file.as_deref())?;

        let range_threshold_bytes = match raw.range_threshold_bytes {
            Some(v) if v > 0 => v,
            _ => DEFAULT_RANGE_THRESHOLD,
        }
        .max(1);
        let range_chunk_bytes = match raw.range_chunk_bytes {
            Some(v) if v > 0 => v,
            _ => DEFAULT_RANGE_CHUNK,
        }
        .max(1);
        let range_workers = match raw.range_workers {
            Some(v) if v > 0 => v,
            _ => DEFAULT_RANGE_WORKERS,
        }
        .max(1);
        let sparse_window_bytes = match raw.sparse_window_bytes {
            Some(v) if v > 0 => v,
            _ => DEFAULT_SPARSE_WINDOW,
        }
        .max(4096);
        let sparse_coalesce_bytes = match raw.sparse_coalesce_bytes {
            Some(v) if v > 0 => v,
            _ => DEFAULT_SPARSE_COALESCE,
        }
        .max(sparse_window_bytes);

        let ready_file = raw
            .ready_file
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);

        Ok(Self {
            listen,
            port,
            cache_dir,
            max_bytes: effective_max,
            max_pin_bytes,
            max_pending_s3_bytes,
            pending_s3_ttl_seconds,
            drain_timeout_seconds,
            peer_port,
            hmac_key,
            ready_file,
            allow_https_peer: raw.allow_https_peer,
            allow_loopback_peer: raw.allow_loopback_peer,
            allow_insecure_origin: raw.allow_insecure_origin,
            allow_private_origin: raw.allow_private_origin,
            range_threshold_bytes,
            range_chunk_bytes,
            range_workers,
            sparse_window_bytes,
            sparse_coalesce_bytes,
        })
    }
}

fn load_hmac_key(key: Option<&str>, key_file: Option<&str>) -> Result<Vec<u8>, String> {
    if let Some(s) = key {
        if !s.is_empty() {
            return Ok(s.as_bytes().to_vec());
        }
    }
    if let Some(p) = key_file {
        if !p.is_empty() {
            let raw = fs::read_to_string(p)
                .map_err(|e| format!("failed to read hmac_key_file {p}: {e}"))?;
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Ok(trimmed.as_bytes().to_vec());
            }
        }
    }
    Err("blob-cache requires hmac_key or hmac_key_file".to_string())
}

fn statvfs_total_bytes(path: &Path) -> Result<u64, std::io::Error> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in path"))?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut st) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let total = (st.f_blocks as u128) * (st.f_frsize as u128);
    Ok(total.min(u64::MAX as u128) as u64)
}

pub fn utc_timestamp_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    unsafe {
        libc::gmtime_r(&secs, &mut tm);
    }
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    )
}

pub fn log_line(msg: &str) {
    use std::io::Write;
    println!("{} {msg}", utc_timestamp_now());
    let _ = std::io::stdout().flush();
}

pub fn now_unix_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}
