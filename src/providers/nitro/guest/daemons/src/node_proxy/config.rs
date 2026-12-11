use serde::Deserialize;
use std::collections::HashMap;
use std::env;
use std::fs;
use std::net::IpAddr;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

pub const HEAD_LIMIT: usize = 131_072;
pub const MAX_LINE_BYTES: usize = 8192;
pub const MAX_TRAILERS: usize = 64;
pub const STREAM_CHUNK: usize = 65_536;
pub const MAX_ADMIN_BODY: usize = 16 * 1024 * 1024;
pub const MAX_GATEWAY_BODY: usize = 64 * 1024 * 1024;
pub const MAX_SIGV4_BUFFER: usize = 64 * 1024 * 1024;
pub const MAX_TTL_SECONDS: i64 = 86_400;
pub const DEFAULT_TTL_SECONDS: i64 = 86_400;
pub const MAX_CERT_CACHE: usize = 512;
pub const CERT_CACHE_TTL_SECONDS: f64 = 20.0 * 86_400.0;
pub const DEFAULT_HMAC_WINDOW_SECONDS: f64 = 60.0;

pub const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "expect",
];

pub const GATEWAY_HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

#[derive(Debug, Clone, Deserialize)]
pub struct UpstreamOverride {
    pub host: Option<String>,
    pub port: Option<u16>,
    #[serde(default)]
    pub tls: bool,
    pub cafile: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct RawK8sWatchConfig {
    pub host: Option<String>,
    pub port: Option<u16>,
    pub scheme: Option<String>,
    pub token: Option<String>,
    pub token_file: Option<String>,
    pub ca_file: Option<String>,
    pub namespace: Option<String>,
    pub namespace_file: Option<String>,
    pub node_name: Option<String>,
}

#[derive(Debug, Clone)]
pub struct K8sWatchConfig {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    pub scheme: String,
    pub token: Option<String>,
    pub token_file: String,
    pub ca_file: String,
    pub namespace: Option<String>,
    pub namespace_file: String,
    pub node_name: String,
}

#[derive(Debug, Deserialize)]
struct RawNodeProxyConfig {
    listen: Option<String>,
    edge_port: Option<u16>,
    egress_port: Option<u16>,
    admin_listen: Option<String>,
    admin_port: Option<u16>,
    gateway_listen: Option<String>,
    gateway_port: Option<u16>,
    hmac_key: Option<String>,
    hmac_key_file: Option<String>,
    agent_hmac_key: Option<String>,
    agent_hmac_key_file: Option<String>,
    state_file: Option<String>,
    identity_token_file: Option<String>,
    sts_endpoint: Option<String>,
    #[serde(default)]
    allow_loopback_target: bool,
    require_pod_uid: Option<bool>,
    gateway_target_port: Option<u16>,
    gateway_target_tls: Option<bool>,
    upstream_overrides: Option<HashMap<String, UpstreamOverride>>,
    ca_dir: Option<String>,
    egress_ca_cert: Option<String>,
    egress_ca_cert_file: Option<String>,
    egress_ca_key: Option<String>,
    egress_ca_key_file: Option<String>,
    k8s_watch: Option<RawK8sWatchConfig>,
    reaper_interval_seconds: Option<f64>,
    ready_file: Option<String>,
}

#[derive(Debug, Clone)]
pub struct NodeProxyConfig {
    pub listen: String,
    pub edge_port: u16,
    pub egress_port: u16,
    pub admin_listen: String,
    pub admin_port: u16,
    pub gateway_listen: String,
    pub gateway_port: u16,
    pub hmac_key: Vec<u8>,
    pub agent_hmac_key: Vec<u8>,
    pub state_file: Option<String>,
    pub identity_token_file: String,
    pub sts_endpoint: Option<String>,
    pub allow_loopback_target: bool,
    pub require_pod_uid: bool,
    pub gateway_target_port: u16,
    pub gateway_target_tls: bool,
    pub upstream_overrides: HashMap<String, UpstreamOverride>,
    pub ca_dir: PathBuf,
    pub egress_ca_cert_pem: Option<String>,
    pub egress_ca_key_pem: Option<String>,
    pub k8s_watch: K8sWatchConfig,
    pub reaper_interval_seconds: f64,
    pub ready_file: Option<String>,
}

fn load_text(val: Option<&str>, file: Option<&str>) -> Option<String> {
    if let Some(s) = val {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    if let Some(path) = file {
        let p = path.trim();
        if !p.is_empty() {
            if let Ok(content) = fs::read_to_string(p) {
                let trimmed = content.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
    }
    None
}

impl NodeProxyConfig {
    pub fn load(path: &str) -> Result<Self, String> {
        let raw_text =
            fs::read_to_string(path).map_err(|e| format!("failed to read config {path}: {e}"))?;
        let raw: RawNodeProxyConfig = serde_json::from_str(&raw_text)
            .map_err(|e| format!("invalid JSON config {path}: {e}"))?;

        let listen = raw
            .listen
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("0.0.0.0")
            .to_string();
        let edge_port = raw.edge_port.unwrap_or(8443);
        let egress_port = raw.egress_port.unwrap_or(8444);
        let admin_listen = raw
            .admin_listen
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&listen)
            .to_string();
        let admin_port = raw.admin_port.unwrap_or(8445);
        let gateway_listen = raw
            .gateway_listen
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&listen)
            .to_string();
        let gateway_port = raw.gateway_port.unwrap_or(8082);

        let hmac_key = load_text(raw.hmac_key.as_deref(), raw.hmac_key_file.as_deref())
            .ok_or_else(|| "node-proxy: hmac_key or hmac_key_file is required".to_string())?
            .into_bytes();
        let agent_hmac_key = load_text(
            raw.agent_hmac_key.as_deref(),
            raw.agent_hmac_key_file.as_deref(),
        )
        .ok_or_else(|| {
            "node-proxy: agent_hmac_key or agent_hmac_key_file is required".to_string()
        })?
        .into_bytes();

        let state_file = raw
            .state_file
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        let env_identity = env::var("SBX_IDENTITY_TOKEN_FILE").ok();
        let identity_token_file = raw
            .identity_token_file
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                env_identity
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or("/var/run/sbx-identity/token")
            .to_string();
        let sts_endpoint = raw
            .sts_endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());

        let kw = raw.k8s_watch.unwrap_or_default();
        let env_k8s_host = env::var("KUBERNETES_SERVICE_HOST").ok();
        let env_node_name = env::var("NODE_NAME").ok();
        let env_k8s_port = env::var("KUBERNETES_SERVICE_PORT").ok();
        let env_pod_ns = env::var("POD_NAMESPACE").ok();

        let kw_host = kw
            .host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| env_k8s_host.as_deref().map(str::trim).filter(|s| !s.is_empty()))
            .unwrap_or("")
            .to_string();
        let kw_node_name = kw
            .node_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                env_node_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or("")
            .to_string();
        let kw_enabled = !kw_host.is_empty() && !kw_node_name.is_empty();
        let kw_port = kw
            .port
            .filter(|p| *p > 0)
            .or_else(|| {
                env_k8s_port
                    .as_deref()
                    .and_then(|s| s.trim().parse::<u16>().ok())
                    .filter(|p| *p > 0)
            })
            .unwrap_or(443);
        let kw_scheme = kw
            .scheme
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("https")
            .to_ascii_lowercase();
        let kw_ns = kw
            .namespace
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| env_pod_ns.as_deref().map(str::trim).filter(|s| !s.is_empty()))
            .map(|s| s.to_string());

        let k8s_watch = K8sWatchConfig {
            enabled: kw_enabled,
            host: kw_host,
            port: kw_port,
            scheme: kw_scheme,
            token: kw
                .token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string()),
            token_file: kw
                .token_file
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("/var/run/secrets/kubernetes.io/serviceaccount/token")
                .to_string(),
            ca_file: kw
                .ca_file
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")
                .to_string(),
            namespace: kw_ns,
            namespace_file: kw
                .namespace_file
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("/var/run/secrets/kubernetes.io/serviceaccount/namespace")
                .to_string(),
            node_name: kw_node_name,
        };

        let require_pod_uid = raw.require_pod_uid.unwrap_or(k8s_watch.enabled);
        let gateway_target_port = raw
            .gateway_target_port
            .filter(|p| *p > 0)
            .unwrap_or(19222);
        let gateway_target_tls = raw.gateway_target_tls.unwrap_or(true);

        let mut upstream_overrides = HashMap::new();
        if let Some(map) = raw.upstream_overrides {
            for (k, v) in map {
                upstream_overrides.insert(k.to_ascii_lowercase(), v);
            }
        }

        let ca_dir = match raw
            .ca_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(d) => PathBuf::from(d),
            None => make_temp_ca_dir()?,
        };

        let egress_ca_cert_pem = load_text(
            raw.egress_ca_cert.as_deref(),
            raw.egress_ca_cert_file.as_deref(),
        );
        let egress_ca_key_pem = load_text(
            raw.egress_ca_key.as_deref(),
            raw.egress_ca_key_file.as_deref(),
        );

        let reaper_interval_seconds = raw
            .reaper_interval_seconds
            .filter(|v| v.is_finite() && *v > 0.0)
            .unwrap_or(30.0)
            .max(0.1);
        let ready_file = raw
            .ready_file
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());

        Ok(Self {
            listen,
            edge_port,
            egress_port,
            admin_listen,
            admin_port,
            gateway_listen,
            gateway_port,
            hmac_key,
            agent_hmac_key,
            state_file,
            identity_token_file,
            sts_endpoint,
            allow_loopback_target: raw.allow_loopback_target,
            require_pod_uid,
            gateway_target_port,
            gateway_target_tls,
            upstream_overrides,
            ca_dir,
            egress_ca_cert_pem,
            egress_ca_key_pem,
            k8s_watch,
            reaper_interval_seconds,
            ready_file,
        })
    }
}

fn make_temp_ca_dir() -> Result<PathBuf, String> {
    let mut rnd = [0u8; 6];
    let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut rnd);
    let suffix: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
    let dir = env::temp_dir().join(format!("sbx-node-proxy-ca-{}-{suffix}", std::process::id()));
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    builder.mode(0o700);
    builder
        .create(&dir)
        .map_err(|e| format!("failed to create temp ca_dir {}: {e}", dir.display()))?;
    Ok(dir)
}

pub fn now_unix_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

pub fn log_line(msg: &str) {
    use std::io::Write;
    let ts = time::OffsetDateTime::now_utc();
    let fmt = time::macros::format_description!("[year]-[month]-[day]T[hour]:[minute]:[second]Z");
    let ts_str = ts.format(fmt).unwrap_or_else(|_| "0000-00-00T00:00:00Z".into());
    println!("{ts_str} [node-proxy] {msg}");
    let _ = std::io::stdout().flush();
}

pub fn normalize_ip(raw: &str) -> String {
    let s = raw.trim();
    if s.is_empty() {
        return String::new();
    }
    match s.parse::<IpAddr>() {
        Ok(IpAddr::V6(v6)) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                v4.to_string()
            } else {
                v6.to_string()
            }
        }
        Ok(IpAddr::V4(v4)) => v4.to_string(),
        Err(_) => s.to_string(),
    }
}

pub fn pem_fingerprint(pem: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(pem.trim().as_bytes());
    hex_lower(&hasher.finalize())
}

pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex_lower(&hasher.finalize())
}

pub fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn random_hex(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut buf);
    hex_lower(&buf)
}

pub fn is_valid_sni_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let bytes = label.as_bytes();
        let is_alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        if !is_alnum(bytes[0]) || !is_alnum(bytes[bytes.len() - 1]) {
            return false;
        }
        if !bytes.iter().all(|&b| is_alnum(b) || b == b'-') {
            return false;
        }
    }
    true
}

pub fn is_aws_host(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    h == "amazonaws.com"
        || h.ends_with(".amazonaws.com")
        || h.ends_with(".amazonaws.com.cn")
        || h.ends_with(".aws.amazon.com")
}

pub fn has_ctl_or_crlf(val: &str) -> bool {
    val.chars()
        .any(|c| ((c as u32) < 0x20 && c != '\t') || (c as u32) == 0x7f)
}

pub fn is_http_token_byte(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'#'
            | b'$'
            | b'%'
            | b'&'
            | b'\''
            | b'*'
            | b'+'
            | b'-'
            | b'.'
            | b'^'
            | b'_'
            | b'`'
            | b'|'
            | b'~'
            | b'0'..=b'9'
            | b'A'..=b'Z'
            | b'a'..=b'z'
    )
}

pub fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(is_http_token_byte)
}

pub fn is_safe_person_key(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

pub fn create_private_file_sync(path: &std::path::Path, content: &[u8], mode: u32) -> Result<(), String> {
    use std::io::Write;
    let mut f = fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| format!("open {} failed: {e}", path.display()))?;
    f.write_all(content)
        .map_err(|e| format!("write {} failed: {e}", path.display()))?;
    Ok(())
}
