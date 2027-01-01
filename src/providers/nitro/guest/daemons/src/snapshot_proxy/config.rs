use std::collections::HashMap;
use std::env;
use std::net::{IpAddr, ToSocketAddrs};

use serde::Deserialize;
use serde_json::{json, Value};
use url::Url;

use crate::common::k8s_watch::{build_k8s_watch_config, K8sWatchConfig, RawK8sWatchConfig};
use crate::common::{load_hmac_key, load_json_config, load_secret_text, non_empty_trim};

pub const DEFAULT_PART_SIZE: usize = 16 * 1024 * 1024;
pub const DEFAULT_WRITEBACK_MULTIPART_THRESHOLD: usize = 16 * 1024 * 1024;
pub const DEFAULT_WRITEBACK_PART_SIZE: usize = 8 * 1024 * 1024;
pub const DEFAULT_RANGE_THRESHOLD: u64 = 32 * 1024 * 1024;
pub const DEFAULT_RANGE_CHUNK: u64 = 16 * 1024 * 1024;
pub const DEFAULT_READ_TIMEOUT_SECS: f64 = 20.0;
pub const STREAM_CHUNK: usize = 262_144;
pub const WRITEBACK_STREAM_CHUNK: usize = 1024 * 1024;
pub const MAX_PENDING_LOCAL_PER_SESSION: usize = 64;
pub const MAX_PRESIGNED_PER_SESSION: usize = 64;
pub const MAX_COMMITTED_PER_SESSION: usize = 256;
pub const PROXY_UPLOAD_INFLIGHT: usize = 4;
pub const PROXY_RESTORE_WORKERS: usize = 4;
pub const PROXY_RESTORE_WINDOW: usize = 6;
pub const WRITEBACK_PART_CONCURRENCY: usize = 4;
pub const WRITEBACK_JOB_CONCURRENCY: usize = 4;
pub const MAX_JSON_BODY: usize = 16 * 1024 * 1024;
pub const PRESIGN_TTL_SECONDS: u64 = 900;
pub const MAX_TTL_SECONDS: i64 = 30 * 86_400;
pub const DEFAULT_TTL_SECONDS: i64 = 86_400;
pub const EVICTED_HISTORY_MAX: usize = 4096;
pub const EVICTED_HISTORY_TTL_SECS: f64 = 3600.0;
pub const DEFAULT_DRAIN_TIMEOUT_SECS: f64 = 105.0;

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RawSnapshotProxyConfig {
    listen: Option<String>,
    port: Option<u16>,
    admin_listen: Option<String>,
    admin_port: Option<u16>,
    hmac_key: Option<String>,
    hmac_key_file: Option<String>,
    region: Option<String>,
    bucket: Option<String>,
    s3_endpoint: Option<String>,
    unsigned_payload: Option<bool>,
    allow_any_peer_ip: Option<bool>,
    require_pod_uid: Option<bool>,
    state_file: Option<String>,
    part_size_bytes: Option<usize>,
    writeback_multipart_threshold_bytes: Option<usize>,
    writeback_part_size_bytes: Option<usize>,
    read_timeout_seconds: Option<f64>,
    range_threshold_bytes: Option<u64>,
    range_chunk_bytes: Option<u64>,
    cache_key: Option<String>,
    cache_key_file: Option<String>,
    blob_cache_key: Option<String>,
    blob_cache_key_file: Option<String>,
    cache_url: Option<String>,
    blob_cache_url: Option<String>,
    node_name: Option<String>,
    async_s3_writeback: Option<bool>,
    writeback_retry_base_seconds: Option<f64>,
    writeback_requeue_seconds: Option<f64>,
    reaper_interval_seconds: Option<f64>,
    drain_timeout_seconds: Option<f64>,
    ready_file: Option<String>,
    k8s_watch: Option<RawK8sWatchConfig>,
}

#[derive(Debug, Clone)]
pub struct SnapshotProxyConfig {
    pub listen: String,
    pub port: u16,
    pub admin_listen: String,
    pub admin_port: u16,
    pub hmac_key: Vec<u8>,
    pub region: String,
    pub bucket: String,
    pub s3_endpoint: Option<String>,
    pub unsigned_payload: Option<bool>,
    pub allow_any_peer_ip: bool,
    pub require_pod_uid: bool,
    pub state_file: Option<String>,
    pub part_size_bytes: usize,
    pub writeback_multipart_threshold_bytes: usize,
    pub writeback_part_size_bytes: usize,
    pub read_timeout_seconds: f64,
    pub range_threshold_bytes: u64,
    pub range_chunk_bytes: u64,
    pub cache_key: Option<Vec<u8>>,
    pub cache_url: Option<String>,
    pub node_name: String,
    pub async_s3_writeback: bool,
    pub writeback_retry_base_seconds: f64,
    pub writeback_requeue_seconds: f64,
    pub reaper_interval_seconds: f64,
    pub drain_timeout_seconds: f64,
    pub ready_file: Option<String>,
    pub k8s_watch: K8sWatchConfig,
}

impl SnapshotProxyConfig {
    pub fn load(path: &str) -> Result<Self, String> {
        let raw: RawSnapshotProxyConfig = load_json_config(path)?;
        let listen = non_empty_trim(raw.listen.as_deref()).unwrap_or_else(|| "0.0.0.0".into());
        let admin_listen = non_empty_trim(raw.admin_listen.as_deref()).unwrap_or_else(|| listen.clone());
        let hmac_key = load_hmac_key(raw.hmac_key.as_deref(), raw.hmac_key_file.as_deref())
            .map_err(|_| "snapshot-proxy: hmac_key or hmac_key_file is required".to_string())?;
        let env_region = env::var("AWS_REGION").ok();
        let region = non_empty_trim(raw.region.as_deref())
            .or_else(|| non_empty_trim(env_region.as_deref()))
            .unwrap_or_else(|| "us-east-1".into());
        let k8s_watch = build_k8s_watch_config(raw.k8s_watch);
        let require_pod_uid = raw.require_pod_uid.unwrap_or(k8s_watch.enabled);
        let part_size_bytes = raw.part_size_bytes.filter(|&n| n > 0).unwrap_or(DEFAULT_PART_SIZE);
        let writeback_multipart_threshold_bytes = raw
            .writeback_multipart_threshold_bytes
            .filter(|&n| n > 0)
            .unwrap_or_else(|| part_size_bytes.min(DEFAULT_WRITEBACK_MULTIPART_THRESHOLD))
            .max(1);
        let writeback_part_size_bytes = raw
            .writeback_part_size_bytes
            .filter(|&n| n > 0)
            .unwrap_or_else(|| part_size_bytes.min(DEFAULT_WRITEBACK_PART_SIZE))
            .max(1);
        let cache_key = load_secret_text(raw.cache_key.as_deref(), raw.cache_key_file.as_deref())
            .or_else(|| load_secret_text(raw.blob_cache_key.as_deref(), raw.blob_cache_key_file.as_deref()))
            .map(String::into_bytes);
        let raw_cache_url = non_empty_trim(raw.cache_url.as_deref())
            .or_else(|| non_empty_trim(raw.blob_cache_url.as_deref()))
            .map(|s| s.trim_end_matches('/').to_string());
        let cache_url = if cache_key.is_some() { raw_cache_url } else { None };
        // Off unless asked for: with it a snapshot is answered as saved while only this machine's cache
        // has it, and a machine that goes before its copy to S3 is finished takes the snapshot with it.
        let async_s3_writeback = raw.async_s3_writeback.unwrap_or(false) && cache_url.is_some() && cache_key.is_some();
        let env_node = env::var("NODE_NAME").ok();
        let node_name = non_empty_trim(raw.node_name.as_deref())
            .or_else(|| non_empty_trim(env_node.as_deref()))
            .unwrap_or_default();
        let drain_timeout_seconds = raw
            .drain_timeout_seconds
            .filter(|v| v.is_finite())
            .unwrap_or(DEFAULT_DRAIN_TIMEOUT_SECS)
            .clamp(0.0, 105.0);

        Ok(Self {
            listen,
            port: raw.port.unwrap_or(8080),
            admin_listen,
            admin_port: raw.admin_port.unwrap_or(8081),
            hmac_key,
            region,
            bucket: non_empty_trim(raw.bucket.as_deref()).unwrap_or_default(),
            s3_endpoint: non_empty_trim(raw.s3_endpoint.as_deref()),
            unsigned_payload: raw.unsigned_payload,
            allow_any_peer_ip: raw.allow_any_peer_ip.unwrap_or(false),
            require_pod_uid,
            state_file: non_empty_trim(raw.state_file.as_deref()),
            part_size_bytes,
            writeback_multipart_threshold_bytes,
            writeback_part_size_bytes,
            read_timeout_seconds: raw
                .read_timeout_seconds
                .filter(|v| v.is_finite() && *v > 0.0)
                .unwrap_or(DEFAULT_READ_TIMEOUT_SECS),
            range_threshold_bytes: raw.range_threshold_bytes.filter(|&n| n > 0).unwrap_or(DEFAULT_RANGE_THRESHOLD),
            range_chunk_bytes: raw.range_chunk_bytes.filter(|&n| n > 0).unwrap_or(DEFAULT_RANGE_CHUNK),
            cache_key,
            cache_url,
            node_name,
            async_s3_writeback,
            writeback_retry_base_seconds: raw
                .writeback_retry_base_seconds
                .filter(|v| v.is_finite() && *v > 0.0)
                .unwrap_or(0.5),
            writeback_requeue_seconds: raw
                .writeback_requeue_seconds
                .filter(|v| v.is_finite() && *v > 0.0)
                .unwrap_or(30.0),
            reaper_interval_seconds: raw
                .reaper_interval_seconds
                .filter(|v| v.is_finite() && *v > 0.0)
                .unwrap_or(30.0)
                .max(0.05),
            drain_timeout_seconds,
            ready_file: non_empty_trim(raw.ready_file.as_deref()),
            k8s_watch,
        })
    }
}

pub fn is_valid_snap_id(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=81).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b[1..].iter().all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

pub fn is_valid_pod_name(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 253 {
        return false;
    }
    if !(b[0].is_ascii_lowercase() || b[0].is_ascii_digit()) {
        return false;
    }
    if b.len() == 1 {
        return true;
    }
    let last = b[b.len() - 1];
    (last.is_ascii_lowercase() || last.is_ascii_digit())
        && b[1..b.len() - 1]
            .iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'-')
}

pub fn is_valid_boot_id(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=32).contains(&b.len())
        && b.iter().all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

pub fn is_valid_etag(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() {
        return false;
    }
    let start = usize::from(b[0] == b'"');
    let end = b.len() - usize::from(b.len() > start && b[b.len() - 1] == b'"');
    let inner = &b[start..end];
    (1..=128).contains(&inner.len())
        && inner.iter().all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

pub fn qp<'a>(qs: &'a HashMap<String, Vec<String>>, key: &str) -> &'a str {
    qs.get(key).and_then(|v| v.first()).map(String::as_str).unwrap_or("")
}

pub fn str_field(obj: &Value, keys: &[&str], default: &str) -> String {
    if let Some(map) = obj.as_object() {
        for &k in keys {
            if let Some(v) = map.get(k) {
                let s = match v {
                    Value::Null => continue,
                    Value::String(s) => s.trim().to_string(),
                    Value::Number(n) => n.to_string(),
                    Value::Bool(b) => b.to_string(),
                    other => other.to_string(),
                };
                if !s.is_empty() {
                    return s;
                }
            }
        }
    }
    default.to_string()
}

pub fn i64_field(obj: &Value, camel: &str, snake: &str) -> u64 {
    let raw = obj.get(camel).filter(|v| !v.is_null()).or_else(|| obj.get(snake));
    match raw {
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0).max(0) as u64,
        Some(Value::String(s)) => s.trim().parse::<i64>().unwrap_or(0).max(0) as u64,
        _ => 0,
    }
}

pub fn pos_int_field(obj: &Value, field: &str) -> Result<Option<u64>, String> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => match n.as_i64() {
            Some(v) if v > 0 => Ok(Some(v as u64)),
            _ => Err(format!("{field} must be a positive integer")),
        },
        _ => Err(format!("{field} must be a positive integer")),
    }
}

pub fn layer_fmt(raw_fmt: Option<&str>, data_key: &str) -> &'static str {
    if let Some(f) = raw_fmt.map(str::trim).filter(|s| !s.is_empty()) {
        if f == "rafs" { "rafs" } else { "tar" }
    } else if data_key.ends_with(".rafs") {
        "rafs"
    } else {
        "tar"
    }
}

pub fn rafs_meta_entries(fmt: &str, toc_sz: u64) -> Vec<(&'static str, Value)> {
    if fmt != "rafs" {
        return Vec::new();
    }
    let mut out = vec![("format", json!("rafs"))];
    if toc_sz > 0 {
        out.push(("tocSizeBytes", json!(toc_sz)));
    }
    out
}

pub fn upload_target(snap_id: &str, part: &str, compression: &str, fmt: &str) -> (String, &'static str) {
    let ext = if compression == "zstd" { "zst" } else { "gz" };
    if part == "upper" && fmt == "rafs" {
        return (format!("snapshots/{snap_id}.rafs"), "application/octet-stream");
    }
    let key = if part == "upper" {
        format!("snapshots/{snap_id}.tar.{ext}")
    } else {
        format!("snapshots/{snap_id}.docker.tar.{ext}")
    };
    let ct = if compression == "zstd" { "application/zstd" } else { "application/gzip" };
    (key, ct)
}

pub fn content_type_for_part(fmt: &str, compression: &str) -> &'static str {
    if fmt == "rafs" {
        "application/octet-stream"
    } else if compression == "zstd" {
        "application/zstd"
    } else {
        "application/gzip"
    }
}

pub fn validate_upload_opts(compression: &str, part: &str, fmt: &str) -> Option<&'static str> {
    if compression != "zstd" && compression != "gzip" {
        return Some("compression must be zstd or gzip");
    }
    if part != "upper" && part != "docker" {
        return Some("part must be upper or docker");
    }
    if fmt != "tar" && fmt != "rafs" {
        return Some("format must be tar or rafs");
    }
    if fmt == "rafs" && part != "upper" {
        return Some("rafs format is only supported for part=upper");
    }
    None
}

pub fn url_host_is_ip(raw_url: &str) -> bool {
    let Ok(parsed) = Url::parse(raw_url.trim()) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let clean = host.trim_matches(|c| c == '[' || c == ']');
    clean.parse::<IpAddr>().is_ok()
}

pub fn resolve_cache_url(raw_url: Option<&str>) -> Option<String> {
    let raw = raw_url?.trim();
    if raw.is_empty() {
        return None;
    }
    let stripped = raw.trim_end_matches('/').to_string();
    let Ok(parsed) = Url::parse(raw) else { return Some(stripped) };
    if parsed.scheme() != "http" {
        return Some(stripped);
    }
    let Some(host) = parsed.host_str() else { return Some(stripped) };
    if host.parse::<IpAddr>().is_ok() || (host.starts_with('[') && host.ends_with(']')) {
        return Some(stripped);
    }
    let port = parsed.port().unwrap_or(80);
    if let Ok(mut addrs) = format!("{host}:{port}").to_socket_addrs() {
        if let Some(addr) = addrs.next() {
            let host_fmt = match addr.ip() {
                IpAddr::V6(v6) => format!("[{v6}]"),
                IpAddr::V4(v4) => v4.to_string(),
            };
            let path = parsed.path().trim_end_matches('/');
            return Some(match parsed.port() {
                Some(p) => format!("http://{host_fmt}:{p}{path}"),
                None => format!("http://{host_fmt}{path}"),
            });
        }
    }
    Some(stripped)
}

pub fn build_pull_through_url(cache_get: &str, cache_warm: &str, s3_url: &str) -> Option<String> {
    if cache_get.is_empty() || cache_warm.is_empty() || s3_url.is_empty() {
        return None;
    }
    let parsed = Url::parse(cache_warm).ok()?;
    let mut origin_exp = String::new();
    let mut origin_sig = String::new();
    for (k, v) in parsed.query_pairs() {
        if k == "exp" && origin_exp.is_empty() {
            origin_exp = v.into_owned();
        } else if k == "sig" && origin_sig.is_empty() {
            origin_sig = v.into_owned();
        }
    }
    if origin_exp.is_empty() || origin_sig.is_empty() {
        return None;
    }
    let qs = form_urlencoded::Serializer::new(String::new())
        .append_pair("origin", s3_url)
        .append_pair("origin_exp", &origin_exp)
        .append_pair("origin_sig", &origin_sig)
        .finish();
    let sep = if cache_get.contains('?') { '&' } else { '?' };
    Some(format!("{cache_get}{sep}{qs}"))
}

pub fn parse_json_obj(raw: &[u8]) -> Result<Value, String> {
    if raw.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(json!({}));
    }
    let v: Value = serde_json::from_slice(raw).map_err(|e| format!("invalid json: {e}"))?;
    if !v.is_object() {
        return Err("JSON body must be an object".into());
    }
    Ok(v)
}

pub fn format_cache_base_url(base: &str, local_ip: &str) -> String {
    let Ok(parsed) = Url::parse(base) else {
        return base.to_string();
    };
    let scheme = parsed.scheme();
    let port = parsed.port_or_known_default().unwrap_or(if scheme == "https" { 443 } else { 80 });
    let clean_ip = local_ip.trim_matches(|c| c == '[' || c == ']');
    let host_fmt = if clean_ip.contains(':') {
        format!("[{clean_ip}]")
    } else {
        clean_ip.to_string()
    };
    format!("{scheme}://{host_fmt}:{port}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validators_and_url_helpers() {
        assert!(is_valid_snap_id("pod-a-1"));
        assert!(!is_valid_snap_id("-bad"));
        assert!(!is_valid_snap_id("UPPER"));
        assert!(is_valid_pod_name("a"));
        assert!(is_valid_pod_name("pod-a.1"));
        assert!(!is_valid_pod_name("pod-a-"));
        assert!(is_valid_boot_id("boot_1a"));
        assert!(!is_valid_boot_id("boot-1"));
        assert!(is_valid_etag("\"abc-123_4.5\""));
        assert!(is_valid_etag("deadbeef"));
        assert!(!is_valid_etag("\"\""));
        assert_eq!(resolve_cache_url(Some("http://127.0.0.1:8081/")).as_deref(), Some("http://127.0.0.1:8081"));
        assert_eq!(resolve_cache_url(Some("https://sbx-cache.sbx:8443/")).as_deref(), Some("https://sbx-cache.sbx:8443"));
        assert!(url_host_is_ip("http://127.0.0.1:8081/"));
        assert!(url_host_is_ip("http://[2001:db8::1]:8081"));
        assert!(!url_host_is_ip("http://blob-cache.svc.cluster.local:8081"));
        assert!(!url_host_is_ip("not-a-url"));
        assert_eq!(format_cache_base_url("http://172.20.99.5:8081", "10.0.99.22"), "http://10.0.99.22:8081");
        assert_eq!(format_cache_base_url("http://172.20.99.5:8081", "2001:db8::1"), "http://[2001:db8::1]:8081");
        let pt = build_pull_through_url(
            "http://c:8081/blobs/k?exp=10&sig=aa",
            "http://c:8081/warm/k?exp=20&sig=bb",
            "https://s3.example/k?x=1",
        )
        .unwrap();
        assert!(pt.contains("origin=https%3A%2F%2Fs3.example%2Fk%3Fx%3D1"));
        assert!(pt.contains("origin_exp=20"));
        assert!(pt.contains("origin_sig=bb"));
    }
}
