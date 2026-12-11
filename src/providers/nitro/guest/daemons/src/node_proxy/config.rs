use std::collections::HashMap;
use std::env;
use std::path::PathBuf;

use serde::Deserialize;

use crate::common::{load_hmac_key, load_json_config, load_secret_text, mkdir_0700, non_empty_trim, random_hex};

pub const DEFAULT_TTL_SECONDS: i64 = 86_400;
pub const MAX_TTL_SECONDS: i64 = 86_400;
pub const MAX_ADMIN_BODY: usize = 16 * 1024 * 1024;
pub const MAX_GATEWAY_BODY: usize = 64 * 1024 * 1024;
pub const MAX_SIGV4_BUFFER: usize = 64 * 1024 * 1024;
pub const DEFAULT_HMAC_WINDOW_SECONDS: f64 = 60.0;
pub const CERT_CACHE_TTL_SECONDS: f64 = 20.0 * 86_400.0;
pub const MAX_CERT_CACHE: usize = 512;

pub const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection", "keep-alive", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade", "expect",
];

#[derive(Debug, Clone, Deserialize)]
pub struct UpstreamOverride {
    pub host: Option<String>,
    pub port: Option<u16>,
    #[serde(default)]
    pub tls: bool,
    #[serde(alias = "ca_file", alias = "caFile")]
    pub cafile: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct RawK8sWatchConfig {
    host: Option<String>,
    port: Option<u16>,
    scheme: Option<String>,
    token: Option<String>,
    #[serde(alias = "tokenFile")]
    token_file: Option<String>,
    #[serde(alias = "caFile")]
    ca_file: Option<String>,
    namespace: Option<String>,
    #[serde(alias = "namespaceFile")]
    namespace_file: Option<String>,
    #[serde(alias = "nodeName")]
    node_name: Option<String>,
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

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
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
    allow_loopback_target: bool,
    require_pod_uid: Option<bool>,
    gateway_target_port: Option<u16>,
    gateway_target_tls: Option<bool>,
    upstream_overrides: Option<HashMap<String, UpstreamOverride>>,
    ca_dir: Option<String>,
    #[serde(alias = "egress_ca_cert_pem")]
    egress_ca_cert: Option<String>,
    egress_ca_cert_file: Option<String>,
    #[serde(alias = "egress_ca_key_pem")]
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

pub fn default_k8s_watch() -> K8sWatchConfig {
    K8sWatchConfig {
        enabled: false,
        host: env::var("KUBERNETES_SERVICE_HOST").unwrap_or_default().trim().to_string(),
        port: env::var("KUBERNETES_SERVICE_PORT").ok().and_then(|s| s.trim().parse().ok()).filter(|&p| p > 0).unwrap_or(443),
        scheme: "https".into(),
        token: None,
        token_file: "/var/run/secrets/kubernetes.io/serviceaccount/token".into(),
        ca_file: "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt".into(),
        namespace: non_empty_trim(env::var("POD_NAMESPACE").ok().as_deref()),
        namespace_file: "/var/run/secrets/kubernetes.io/serviceaccount/namespace".into(),
        node_name: env::var("NODE_NAME").unwrap_or_default().trim().to_string(),
    }
}

impl NodeProxyConfig {
    pub fn load(path: &str) -> Result<Self, String> {
        let raw: RawNodeProxyConfig = load_json_config(path)?;
        let listen = non_empty_trim(raw.listen.as_deref()).unwrap_or_else(|| "0.0.0.0".into());
        let hmac_key = load_hmac_key(raw.hmac_key.as_deref(), raw.hmac_key_file.as_deref())
            .map_err(|_| "node-proxy: hmac_key or hmac_key_file is required".to_string())?;
        let agent_hmac_key = load_hmac_key(raw.agent_hmac_key.as_deref(), raw.agent_hmac_key_file.as_deref())
            .map_err(|_| "node-proxy: agent_hmac_key or agent_hmac_key_file is required".to_string())?;
        let env_id = env::var("SBX_IDENTITY_TOKEN_FILE").ok();
        let identity_token_file = non_empty_trim(raw.identity_token_file.as_deref())
            .or_else(|| non_empty_trim(env_id.as_deref()))
            .unwrap_or_else(|| "/var/run/sbx-identity/token".into());

        let (kw_raw, def_kw) = (raw.k8s_watch.unwrap_or_default(), default_k8s_watch());
        let kw_host = non_empty_trim(kw_raw.host.as_deref()).unwrap_or(def_kw.host);
        let kw_node = non_empty_trim(kw_raw.node_name.as_deref()).unwrap_or(def_kw.node_name);
        let k8s_watch = K8sWatchConfig {
            enabled: !kw_host.is_empty() && !kw_node.is_empty(),
            host: kw_host,
            port: kw_raw.port.filter(|&p| p > 0).unwrap_or(def_kw.port),
            scheme: non_empty_trim(kw_raw.scheme.as_deref()).unwrap_or(def_kw.scheme).to_ascii_lowercase(),
            token: non_empty_trim(kw_raw.token.as_deref()),
            token_file: non_empty_trim(kw_raw.token_file.as_deref()).unwrap_or(def_kw.token_file),
            ca_file: non_empty_trim(kw_raw.ca_file.as_deref()).unwrap_or(def_kw.ca_file),
            namespace: non_empty_trim(kw_raw.namespace.as_deref()).or(def_kw.namespace),
            namespace_file: non_empty_trim(kw_raw.namespace_file.as_deref()).unwrap_or(def_kw.namespace_file),
            node_name: kw_node,
        };
        let ca_dir = match non_empty_trim(raw.ca_dir.as_deref()) {
            Some(d) => PathBuf::from(d),
            None => {
                let d = env::temp_dir().join(format!("sbx-node-proxy-ca-{}-{}", std::process::id(), random_hex(6)));
                mkdir_0700(&d)?;
                d
            }
        };
        let require_pod_uid = raw.require_pod_uid.unwrap_or(k8s_watch.enabled);
        Ok(Self {
            admin_listen: non_empty_trim(raw.admin_listen.as_deref()).unwrap_or_else(|| listen.clone()),
            gateway_listen: non_empty_trim(raw.gateway_listen.as_deref()).unwrap_or_else(|| listen.clone()),
            listen,
            edge_port: raw.edge_port.unwrap_or(8443),
            egress_port: raw.egress_port.unwrap_or(8444),
            admin_port: raw.admin_port.unwrap_or(8445),
            gateway_port: raw.gateway_port.unwrap_or(8082),
            hmac_key,
            agent_hmac_key,
            state_file: non_empty_trim(raw.state_file.as_deref()),
            identity_token_file,
            sts_endpoint: non_empty_trim(raw.sts_endpoint.as_deref()),
            allow_loopback_target: raw.allow_loopback_target,
            require_pod_uid,
            gateway_target_port: raw.gateway_target_port.filter(|&p| p > 0).unwrap_or(19222),
            gateway_target_tls: raw.gateway_target_tls.unwrap_or(true),
            upstream_overrides: raw.upstream_overrides.unwrap_or_default().into_iter().map(|(k, v)| (k.to_ascii_lowercase(), v)).collect(),
            ca_dir,
            egress_ca_cert_pem: load_secret_text(raw.egress_ca_cert.as_deref(), raw.egress_ca_cert_file.as_deref()),
            egress_ca_key_pem: load_secret_text(raw.egress_ca_key.as_deref(), raw.egress_ca_key_file.as_deref()),
            k8s_watch,
            reaper_interval_seconds: raw.reaper_interval_seconds.filter(|v| v.is_finite() && *v > 0.0).unwrap_or(30.0).max(0.1),
            ready_file: non_empty_trim(raw.ready_file.as_deref()),
        })
    }
}

pub fn is_valid_sni_host(host: &str) -> bool {
    !host.is_empty() && host.len() <= 253 && host.split('.').all(|l| {
        let b = l.as_bytes();
        !b.is_empty() && b.len() <= 63
            && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
            && (b[b.len() - 1].is_ascii_lowercase() || b[b.len() - 1].is_ascii_digit())
            && b.iter().all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
    })
}

pub fn is_aws_host(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    h == "amazonaws.com" || h.ends_with(".amazonaws.com") || h.ends_with(".amazonaws.com.cn") || h.ends_with(".aws.amazon.com")
}

pub fn has_ctl_or_crlf(val: &str) -> bool {
    val.chars().any(|c| ((c as u32) < 0x20 && c != '\t') || (c as u32) == 0x7f)
}

pub fn is_safe_person_key(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

#[cfg(test)]
pub fn test_node_proxy_state(
    dir: &std::path::Path, state_file: Option<String>, target_port: u16, target_tls: bool, allow_loopback: bool,
) -> std::sync::Arc<crate::node_proxy::session::NodeProxyState> {
    use std::sync::Arc;
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let _ = std::fs::create_dir_all(dir);
    let (cert, key) = crate::node_proxy::certs::ensure_egress_ca(dir, None, None).unwrap();
    let certs = Arc::new(crate::node_proxy::certs::CertManager::new(dir).unwrap());
    let cfg = NodeProxyConfig {
        listen: "127.0.0.1".into(), edge_port: 0, egress_port: 0,
        admin_listen: "127.0.0.1".into(), admin_port: 0, gateway_listen: "127.0.0.1".into(), gateway_port: 0,
        hmac_key: b"admin-key".to_vec(), agent_hmac_key: b"agent-key".to_vec(),
        state_file, identity_token_file: "/nonexistent".into(), sts_endpoint: None,
        allow_loopback_target: allow_loopback, require_pod_uid: false,
        gateway_target_port: target_port, gateway_target_tls: target_tls,
        upstream_overrides: HashMap::new(), ca_dir: dir.to_path_buf(),
        egress_ca_cert_pem: None, egress_ca_key_pem: None,
        k8s_watch: default_k8s_watch(), reaper_interval_seconds: 30.0, ready_file: None,
    };
    Arc::new(crate::node_proxy::session::NodeProxyState::new(cfg, cert, key, certs).unwrap())
}
