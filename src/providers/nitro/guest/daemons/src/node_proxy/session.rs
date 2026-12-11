use crate::node_proxy::certs::CertManager;
use crate::node_proxy::checkpoint::{
    checkpoint_session_path, checkpoint_shard_dir, cleanup_stale_checkpoint_tmps,
    cleanup_stale_tmps_in_dir, read_checkpoint, unlink_checkpoint_quiet,
    write_checkpoint_atomic_opts,
};
use crate::node_proxy::config::{
    has_ctl_or_crlf, is_aws_host, is_safe_person_key, is_valid_header_name, log_line,
    normalize_ip, now_unix_secs, pem_fingerprint, random_hex, NodeProxyConfig, DEFAULT_TTL_SECONDS,
    MAX_TTL_SECONDS,
};
use crate::node_proxy::gateway::AgentConnPool;
use crate::node_proxy::http::build_tls_client_config;
use crate::node_proxy::sigv4::SandboxAwsCredentials;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rustls::ClientConfig;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::sync::{Arc, Mutex, MutexGuard, RwLock, Weak};
use std::time::Instant;

#[derive(Debug, Clone)]
pub struct GithubPerson {
    pub token: String,
    pub login: String,
}

pub struct EdgeConfig {
    pub ca_cert_pem: String,
    pub ca_key_pem: String,
    pub ca_fp: String,
    pub intercept: Vec<String>,
    pub placeholder_akid: String,
    pub aws_creds: Option<Arc<SandboxAwsCredentials>>,
    pub aws_deny: Vec<String>,
    pub github_domains: Vec<String>,
    pub github_people: std::sync::RwLock<HashMap<String, GithubPerson>>,
}

impl EdgeConfig {
    fn from_value(
        raw: &Value,
        sandbox: &str,
        identity_token_file: &str,
        sts_endpoint: Option<&str>,
    ) -> Result<Self, String> {
        let obj = raw
            .as_object()
            .ok_or_else(|| "edge must be an object".to_string())?;
        let raw_cert = obj
            .get("caCertPem")
            .or_else(|| obj.get("ca_cert_pem"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        let raw_key = obj
            .get("caKeyPem")
            .or_else(|| obj.get("ca_key_pem"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        let ca_cert_pem = if raw_cert.is_empty() {
            String::new()
        } else {
            format!("{raw_cert}\n")
        };
        let ca_key_pem = if raw_key.is_empty() {
            String::new()
        } else {
            format!("{raw_key}\n")
        };
        let ca_fp = if ca_cert_pem.is_empty() {
            String::new()
        } else {
            pem_fingerprint(&ca_cert_pem)
        };

        let intercept = obj
            .get("intercept")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str())
                    .map(|s| s.trim().to_ascii_lowercase().trim_start_matches('.').to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();

        let mut placeholder_akid = String::new();
        let mut aws_deny = Vec::new();
        let mut aws_creds = None;
        if let Some(aws_obj) = obj.get("aws").and_then(|v| v.as_object()) {
            placeholder_akid = aws_obj
                .get("placeholderAkid")
                .and_then(|v| v.as_str())
                .unwrap_or("AKIASBXPLACEHOLDER00")
                .trim()
                .to_string();
            let role_arn = aws_obj
                .get("roleArn")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            if let Some(deny_arr) = aws_obj.get("deny").and_then(|v| v.as_array()) {
                for item in deny_arr {
                    if let Some(s) = item.as_str() {
                        let d = s.trim().to_ascii_lowercase();
                        if !d.is_empty() {
                            aws_deny.push(d);
                        }
                    }
                }
            }
            let static_keys = aws_obj.get("staticKeys").and_then(|v| v.as_object());
            let (st_ak, st_sk, st_tok) = match static_keys {
                Some(sk) => (
                    sk.get("accessKeyId").and_then(|v| v.as_str()),
                    sk.get("secretAccessKey").and_then(|v| v.as_str()),
                    sk.get("sessionToken").and_then(|v| v.as_str()),
                ),
                None => (None, None, None),
            };
            let has_static = st_ak.is_some_and(|s| !s.is_empty())
                && st_sk.is_some_and(|s| !s.is_empty());
            if role_arn.is_some() || has_static {
                let region = aws_obj
                    .get("region")
                    .and_then(|v| v.as_str())
                    .unwrap_or("us-east-1");
                aws_creds = Some(Arc::new(SandboxAwsCredentials::new(
                    sandbox,
                    region,
                    role_arn.as_deref(),
                    st_ak,
                    st_sk,
                    st_tok,
                    identity_token_file,
                    sts_endpoint,
                )));
            }
        }

        let mut github_domains = Vec::new();
        let mut github_people = HashMap::new();
        if let Some(gh_obj) = obj.get("github").and_then(|v| v.as_object()) {
            if let Some(doms) = gh_obj.get("domains").and_then(|v| v.as_array()) {
                for d in doms {
                    if let Some(s) = d.as_str() {
                        let clean = s.trim().to_ascii_lowercase().trim_start_matches('.').to_string();
                        if !clean.is_empty() {
                            github_domains.push(clean);
                        }
                    }
                }
            }
            if let Some(people) = gh_obj.get("people").and_then(|v| v.as_object()) {
                for (person, info) in people {
                    if !is_safe_person_key(person) {
                        continue;
                    }
                    let Some(info_obj) = info.as_object() else {
                        continue;
                    };
                    let Some(tok) = info_obj.get("token").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) else {
                        continue;
                    };
                    let login = info_obj
                        .get("login")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .unwrap_or("x-access-token");
                    if has_ctl_or_crlf(tok) || has_ctl_or_crlf(login) {
                        return Err(format!(
                            "invalid control characters in GitHub credential for {person}"
                        ));
                    }
                    github_people.insert(
                        person.clone(),
                        GithubPerson {
                            token: tok.to_string(),
                            login: login.to_string(),
                        },
                    );
                }
            }
        }

        Ok(Self {
            ca_cert_pem,
            ca_key_pem,
            ca_fp,
            intercept,
            placeholder_akid,
            aws_creds,
            aws_deny,
            github_domains,
            github_people: RwLock::new(github_people),
        })
    }

    pub fn is_intercepted(&self, host: &str) -> bool {
        let h = host.trim_end_matches('.').to_ascii_lowercase();
        if h.ends_with(".eks.amazonaws.com") || h.ends_with(".eks.amazonaws.com.cn") {
            return false;
        }
        self.intercept
            .iter()
            .any(|d| h == *d || h.ends_with(&format!(".{d}")))
    }

    pub fn on_github(&self, host: &str) -> bool {
        let h = host.trim_end_matches('.').to_ascii_lowercase();
        self.github_domains
            .iter()
            .any(|d| h == *d || h.ends_with(&format!(".{d}")))
    }

    pub fn is_denied_aws(&self, service: Option<&str>, host: &str) -> Option<String> {
        if self.aws_deny.is_empty() {
            return None;
        }
        let svc = service.unwrap_or("").trim().to_ascii_lowercase();
        let h = host.trim_end_matches('.').to_ascii_lowercase();
        let aws_host = is_aws_host(&h);
        for denied in &self.aws_deny {
            if !svc.is_empty()
                && (svc == *denied
                    || svc.starts_with(&format!("{denied}-"))
                    || svc.starts_with(&format!("{denied}.")))
            {
                return Some(denied.clone());
            }
            if aws_host
                && (h.starts_with(&format!("{denied}."))
                    || h.starts_with(&format!("{denied}-"))
                    || h.contains(&format!(".{denied}."))
                    || h.contains(&format!(".{denied}-")))
            {
                return Some(denied.clone());
            }
        }
        None
    }

    /// Returns `(Option<replacement_auth>, Option<matched_person>)`.
    pub fn github_auth(&self, auth: &str) -> (Option<String>, Option<String>) {
        let trimmed = auth.trim();
        let (scheme, value) = match trimmed.split_once(' ') {
            Some((s, v)) => (s, v),
            None => (trimmed, ""),
        };
        let scheme_lc = scheme.to_ascii_lowercase();
        let people = self.github_people.read().unwrap();
        if scheme_lc == "basic" {
            let Ok(decoded_bytes) = B64.decode(value.trim()) else {
                return (None, None);
            };
            let Ok(decoded) = String::from_utf8(decoded_bytes) else {
                return (None, None);
            };
            let (user, password) = decoded.split_once(':').unwrap_or((&decoded, ""));
            let person = parse_gh_person(password).or_else(|| parse_gh_person(user));
            let Some(person) = person else {
                return (None, None);
            };
            let Some(entry) = people.get(person) else {
                return (None, Some(person.to_string()));
            };
            let cred = format!("{}:{}", entry.login, entry.token);
            let encoded = B64.encode(cred.as_bytes());
            return (Some(format!("Basic {encoded}")), Some(person.to_string()));
        }
        if scheme_lc == "bearer" || scheme_lc == "token" {
            let Some(person) = parse_gh_person(value.trim()) else {
                return (None, None);
            };
            let Some(entry) = people.get(person) else {
                return (None, Some(person.to_string()));
            };
            return (
                Some(format!("{scheme} {}", entry.token)),
                Some(person.to_string()),
            );
        }
        (None, None)
    }
}

/// Matches `sbx-gh-([a-z_][a-z0-9_-]{0,31})`.
fn parse_gh_person(raw: &str) -> Option<&str> {
    let person = raw.strip_prefix("sbx-gh-")?;
    if person.is_empty() || person.len() > 32 {
        return None;
    }
    let bytes = person.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0] == b'_') {
        return None;
    }
    if bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        Some(person)
    } else {
        None
    }
}

pub struct ProxySession {
    pub session_id: String,
    pub pod_name: String,
    pub pod_uid: String,
    pub pod_ip: String,
    pub expires_at: f64,
    pub created_mono: Option<Instant>,
    pub raw_spec: RwLock<Value>,
    pub edge: Option<EdgeConfig>,
    pub egress_routes: HashMap<String, Vec<(String, String)>>,
}

impl ProxySession {
    fn from_spec(
        session_id: &str,
        spec: &Value,
        expires_at: f64,
        identity_token_file: &str,
        sts_endpoint: Option<&str>,
        restored: bool,
        require_pod_uid: bool,
    ) -> Result<Self, String> {
        let obj = spec
            .as_object()
            .ok_or_else(|| "session spec must be an object".to_string())?;
        let raw_ip = obj
            .get("podIp")
            .or_else(|| obj.get("pod_ip"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let pod_ip = normalize_ip(raw_ip);
        if pod_ip.is_empty() {
            return Err("podIp is required".into());
        }
        let pod_name = obj
            .get("podName")
            .or_else(|| obj.get("pod_name"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let pod_uid = obj
            .get("podUid")
            .or_else(|| obj.get("pod_uid"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if require_pod_uid && pod_uid.is_empty() {
            return Err("podUid is required".into());
        }
        let sandbox = obj
            .get("sandbox")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                if !pod_name.is_empty() {
                    pod_name.clone()
                } else {
                    session_id.to_string()
                }
            });

        let mut raw_spec = spec.clone();
        if let Some(m) = raw_spec.as_object_mut() {
            m.insert("sessionId".into(), Value::String(session_id.to_string()));
            m.insert("podIp".into(), Value::String(pod_ip.clone()));
            m.insert("podName".into(), Value::String(pod_name.clone()));
            m.insert("expiresAt".into(), json!(expires_at));
        }

        let edge = match obj.get("edge") {
            Some(v) if v.is_object() => Some(EdgeConfig::from_value(
                v,
                &sandbox,
                identity_token_file,
                sts_endpoint,
            )?),
            _ => None,
        };

        let mut egress_routes = HashMap::new();
        if let Some(eg_obj) = obj.get("egress").and_then(|v| v.as_object()) {
            if let Some(routes) = eg_obj.get("routes").and_then(|v| v.as_object()) {
                for (dom, hdrs) in routes {
                    let dom_clean = dom.trim().to_ascii_lowercase().trim_end_matches('.').to_string();
                    if dom_clean.is_empty() {
                        continue;
                    }
                    let Some(hdr_arr) = hdrs.as_array() else {
                        continue;
                    };
                    let mut pairs = Vec::new();
                    for item in hdr_arr {
                        let Some(pair) = item.as_array() else {
                            continue;
                        };
                        if pair.len() != 2 {
                            continue;
                        }
                        let hk = value_as_string(&pair[0]);
                        let hv = value_as_string(&pair[1]);
                        if !is_valid_header_name(&hk) || has_ctl_or_crlf(&hv) {
                            return Err(format!("invalid egress header for {dom}"));
                        }
                        pairs.push((hk, hv));
                    }
                    egress_routes.insert(dom_clean, pairs);
                }
            }
        }

        Ok(Self {
            session_id: session_id.to_string(),
            pod_name,
            pod_uid,
            pod_ip,
            expires_at,
            created_mono: if restored { None } else { Some(Instant::now()) },
            raw_spec: RwLock::new(raw_spec),
            edge,
            egress_routes,
        })
    }

    pub fn is_expired(&self, now: f64) -> bool {
        now >= self.expires_at
    }
}

fn value_as_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => v.to_string(),
    }
}

struct SessionLockTable {
    map: Mutex<HashMap<String, Weak<Mutex<()>>>>,
}

impl SessionLockTable {
    fn new() -> Self {
        Self {
            map: Mutex::new(HashMap::new()),
        }
    }

    fn get(&self, sid: &str) -> Arc<Mutex<()>> {
        let mut map = self.map.lock().unwrap();
        if map.len() > 128 {
            map.retain(|_, w| w.strong_count() > 0);
        }
        if let Some(weak) = map.get(sid) {
            if let Some(arc) = weak.upgrade() {
                return arc;
            }
        }
        let arc = Arc::new(Mutex::new(()));
        map.insert(sid.to_string(), Arc::downgrade(&arc));
        arc
    }
}

struct ManifestState {
    epoch: String,
    ready: bool,
}

struct SessionsInner {
    by_id: HashMap<String, Arc<ProxySession>>,
    by_ip: HashMap<String, Arc<ProxySession>>,
}

pub struct NodeProxyState {
    pub config: NodeProxyConfig,
    pub boot_id: String,
    pub egress_ca_cert_pem: String,
    pub egress_ca_key_pem: String,
    pub egress_ca_fp: String,
    pub certs: Arc<CertManager>,
    pub default_upstream_tls: Arc<ClientConfig>,
    pub gateway_tls: Arc<ClientConfig>,
    pub agent_pool: AgentConnPool,
    sessions: RwLock<SessionsInner>,
    session_locks: SessionLockTable,
    manifest_lock: Mutex<ManifestState>,
}

impl NodeProxyState {
    pub fn new(
        config: NodeProxyConfig,
        egress_ca_cert_pem: String,
        egress_ca_key_pem: String,
        certs: Arc<CertManager>,
    ) -> Result<Self, String> {
        let egress_ca_fp = pem_fingerprint(&egress_ca_cert_pem);
        let default_upstream_tls = Arc::new(build_tls_client_config(None, false)?);
        let gateway_tls = Arc::new(build_tls_client_config(None, true)?);
        Ok(Self {
            config,
            boot_id: random_hex(8),
            egress_ca_cert_pem,
            egress_ca_key_pem,
            egress_ca_fp,
            certs,
            default_upstream_tls,
            gateway_tls,
            agent_pool: AgentConnPool::new(),
            sessions: RwLock::new(SessionsInner {
                by_id: HashMap::new(),
                by_ip: HashMap::new(),
            }),
            session_locks: SessionLockTable::new(),
            manifest_lock: Mutex::new(ManifestState {
                epoch: random_hex(16),
                ready: false,
            }),
        })
    }

    fn build_session(
        &self,
        session_id: &str,
        spec: &Value,
        explicit_expires_at: Option<f64>,
        restored: bool,
    ) -> Result<Arc<ProxySession>, String> {
        let obj = spec
            .as_object()
            .ok_or_else(|| "body must be object".to_string())?;
        let expires_at = if let Some(exp) = explicit_expires_at {
            exp
        } else {
            let raw_ttl = obj.get("ttlSeconds").or_else(|| obj.get("ttl_seconds"));
            let ttl = match raw_ttl {
                None | Some(Value::Null) => DEFAULT_TTL_SECONDS,
                Some(v) => v
                    .as_i64()
                    .or_else(|| v.as_f64().map(|f| f as i64))
                    .ok_or_else(|| "invalid ttlSeconds".to_string())?,
            };
            let clamped = ttl.clamp(1, MAX_TTL_SECONDS);
            now_unix_secs() + (clamped as f64)
        };
        Ok(Arc::new(ProxySession::from_spec(
            session_id,
            spec,
            expires_at,
            &self.config.identity_token_file,
            self.config.sts_endpoint.as_deref(),
            restored,
            self.config.require_pod_uid,
        )?))
    }

    fn active_ca_fps_locked(&self, inner: &SessionsInner) -> HashSet<String> {
        let mut active = HashSet::new();
        active.insert(self.egress_ca_fp.clone());
        for s in inner.by_id.values() {
            if let Some(ref edge) = s.edge {
                if !edge.ca_fp.is_empty() {
                    active.insert(edge.ca_fp.clone());
                }
            }
        }
        active
    }

    fn ensure_manifest(&self) -> Option<String> {
        let path = self.config.state_file.as_ref()?;
        let mut st = self.manifest_lock.lock().unwrap();
        if st.ready {
            return Some(st.epoch.clone());
        }
        let payload = json!({
            "version": 2,
            "mode": "sharded",
            "epoch": st.epoch,
            "savedAt": now_unix_secs(),
        });
        if let Err(e) = write_checkpoint_atomic_opts(path, &self.config.hmac_key, &payload, true) {
            log_line(&format!("checkpoint manifest save failed: {e}"));
            return None;
        }
        st.ready = true;
        Some(st.epoch.clone())
    }

    fn write_session_shard_with_lock(
        &self,
        sid: &str,
        epoch: &str,
        _guard: &MutexGuard<'_, ()>,
    ) {
        let Some(ref state_file) = self.config.state_file else {
            return;
        };
        let shard_path = checkpoint_session_path(state_file, sid);
        let now = now_unix_secs();
        let raw_opt = {
            let inner = self.sessions.read().unwrap();
            match inner.by_id.get(sid) {
                Some(sess) if !sess.is_expired(now) => Some(sess.raw_spec.read().unwrap().clone()),
                _ => None,
            }
        };
        let Some(raw) = raw_opt else {
            unlink_checkpoint_quiet(&shard_path);
            return;
        };
        let payload = json!({
            "version": 2,
            "epoch": epoch,
            "savedAt": now,
            "session": raw,
        });
        let Some(shard_str) = shard_path.to_str() else {
            log_line(&format!("session checkpoint non-utf8 path: {sid}"));
            return;
        };
        if let Err(e) = write_checkpoint_atomic_opts(shard_str, &self.config.hmac_key, &payload, false)
        {
            log_line(&format!("session checkpoint save failed: {sid} {e}"));
        }
    }

    fn sync_session_checkpoint_with_lock(&self, sid: &str, guard: &MutexGuard<'_, ()>) {
        if self.config.state_file.is_none() {
            return;
        }
        let Some(epoch) = self.ensure_manifest() else {
            return;
        };
        self.write_session_shard_with_lock(sid, &epoch, guard);
    }

    fn sync_session_checkpoint(&self, sid: &str) {
        if self.config.state_file.is_none() {
            return;
        }
        let lk = self.session_locks.get(sid);
        let guard = lk.lock().unwrap();
        self.sync_session_checkpoint_with_lock(sid, &guard);
    }

    pub fn load_checkpoint(&self) -> usize {
        let Some(ref path) = self.config.state_file else {
            return 0;
        };
        cleanup_stale_checkpoint_tmps(path);
        let shard_dir = checkpoint_shard_dir(path);
        let sessions_dir = shard_dir.join("sessions");
        cleanup_stale_tmps_in_dir(&sessions_dir);

        let Some(data) = read_checkpoint(path, &self.config.hmac_key) else {
            let _ = fs::remove_dir_all(&shard_dir);
            return 0;
        };

        let now = now_unix_secs();
        let is_sharded = data.get("version").and_then(|v| v.as_i64()) == Some(2)
            && data.get("mode").and_then(|v| v.as_str()) == Some("sharded");

        let mut restored = 0usize;

        if is_sharded {
            let epoch = data
                .get("epoch")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("")
                .to_string();
            if epoch.is_empty() {
                let _ = fs::remove_dir_all(&shard_dir);
                return 0;
            }
            {
                let mut st = self.manifest_lock.lock().unwrap();
                st.epoch = epoch.clone();
                st.ready = true;
            }

            let mut shard_files = Vec::new();
            if sessions_dir.is_dir() {
                if let Ok(entries) = fs::read_dir(&sessions_dir) {
                    for entry in entries.flatten() {
                        let p = entry.path();
                        if p.extension().and_then(|e| e.to_str()) == Some("enc") {
                            shard_files.push(p);
                        }
                    }
                }
                shard_files.sort();
            }

            let mut inner = self.sessions.write().unwrap();
            for fpath in shard_files {
                let Some(fpath_str) = fpath.to_str() else {
                    unlink_checkpoint_quiet(&fpath);
                    continue;
                };
                let Some(shard) = read_checkpoint(fpath_str, &self.config.hmac_key) else {
                    unlink_checkpoint_quiet(&fpath);
                    continue;
                };
                let ver_ok = shard.get("version").and_then(|v| v.as_i64()) == Some(2);
                let epoch_ok = shard.get("epoch").and_then(|v| v.as_str()) == Some(epoch.as_str());
                if !ver_ok || !epoch_ok {
                    unlink_checkpoint_quiet(&fpath);
                    continue;
                }
                let Some(item) = shard.get("session").filter(|v| v.is_object()) else {
                    unlink_checkpoint_quiet(&fpath);
                    continue;
                };
                let sid = item
                    .get("sessionId")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .unwrap_or("");
                let Some(exp) = item.get("expiresAt").and_then(|v| v.as_f64()) else {
                    unlink_checkpoint_quiet(&fpath);
                    continue;
                };
                if sid.is_empty() || !exp.is_finite() || exp <= now {
                    unlink_checkpoint_quiet(&fpath);
                    continue;
                }
                match self.build_session(sid, item, Some(exp), true) {
                    Ok(sess) => {
                        if let Some(old_same_ip) = inner.by_ip.get(&sess.pod_ip).cloned() {
                            if old_same_ip.session_id != sid {
                                inner.by_id.remove(&old_same_ip.session_id);
                                restored = restored.saturating_sub(1);
                            }
                        }
                        let ip = sess.pod_ip.clone();
                        if inner.by_id.insert(sid.to_string(), sess.clone()).is_none() {
                            restored += 1;
                        }
                        inner.by_ip.insert(ip, sess);
                    }
                    Err(e) => {
                        unlink_checkpoint_quiet(&fpath);
                        log_line(&format!("skipping invalid checkpoint session: {sid} {e}"));
                    }
                }
            }
        } else {
            let Some(raw_sessions) = data.get("sessions").and_then(|v| v.as_array()) else {
                let _ = fs::remove_dir_all(&shard_dir);
                return 0;
            };
            let migrated_sids: Vec<String> = {
                let mut inner = self.sessions.write().unwrap();
                for item in raw_sessions {
                    let Some(obj) = item.as_object() else {
                        continue;
                    };
                    let sid = obj
                        .get("sessionId")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .unwrap_or("");
                    let Some(exp) = obj.get("expiresAt").and_then(|v| v.as_f64()) else {
                        continue;
                    };
                    if sid.is_empty() || !exp.is_finite() || exp <= now {
                        continue;
                    }
                    match self.build_session(sid, item, Some(exp), true) {
                        Ok(sess) => {
                            if let Some(old_same_ip) = inner.by_ip.get(&sess.pod_ip).cloned() {
                                if old_same_ip.session_id != sid {
                                    inner.by_id.remove(&old_same_ip.session_id);
                                    restored = restored.saturating_sub(1);
                                }
                            }
                            let ip = sess.pod_ip.clone();
                            if inner.by_id.insert(sid.to_string(), sess.clone()).is_none() {
                                restored += 1;
                            }
                            inner.by_ip.insert(ip, sess);
                        }
                        Err(e) => {
                            log_line(&format!("skipping invalid checkpoint session: {sid} {e}"));
                        }
                    }
                }
                inner.by_id.keys().cloned().collect()
            };
            let _ = fs::remove_dir_all(&shard_dir);
            let epoch = self.manifest_lock.lock().unwrap().epoch.clone();
            for sid in &migrated_sids {
                let lk = self.session_locks.get(sid);
                let guard = lk.lock().unwrap();
                self.write_session_shard_with_lock(sid, &epoch, &guard);
            }
            let _ = self.ensure_manifest();
        }
        if restored > 0 {
            log_line(&format!(
                "restored {restored} active sessions from encrypted checkpoint"
            ));
        }
        restored
    }

    pub fn upsert_session(&self, session_id: &str, spec: &Value) -> Result<usize, String> {
        let sess = self.build_session(session_id, spec, None, false)?;
        let lk = self.session_locks.get(session_id);
        let guard = lk.lock().unwrap();
        let mut replaced = false;
        let mut evicted_sid: Option<String> = None;
        let mut evict_ips: Vec<String> = Vec::new();
        let (count, active_fps) = {
            let mut inner = self.sessions.write().unwrap();
            if let Some(old_same_id) = inner.by_id.get(session_id).cloned() {
                replaced = true;
                if inner
                    .by_ip
                    .get(&old_same_id.pod_ip)
                    .is_some_and(|cur| Arc::ptr_eq(cur, &old_same_id))
                {
                    inner.by_ip.remove(&old_same_id.pod_ip);
                    if old_same_id.pod_ip != sess.pod_ip {
                        evict_ips.push(old_same_id.pod_ip.clone());
                    }
                }
            }
            if let Some(old_same_ip) = inner.by_ip.get(&sess.pod_ip).cloned() {
                if old_same_ip.session_id != session_id {
                    replaced = true;
                    evicted_sid = Some(old_same_ip.session_id.clone());
                    if old_same_ip.pod_uid != sess.pod_uid {
                        evict_ips.push(old_same_ip.pod_ip.clone());
                    }
                    inner.by_id.remove(&old_same_ip.session_id);
                }
            }
            let ip = sess.pod_ip.clone();
            inner.by_id.insert(session_id.to_string(), sess.clone());
            inner.by_ip.insert(ip, sess);
            let count = inner.by_id.len();
            let active_fps = if replaced {
                Some(self.active_ca_fps_locked(&inner))
            } else {
                None
            };
            (count, active_fps)
        };
        for ip in evict_ips {
            self.agent_pool.evict_ip(&ip);
        }
        self.sync_session_checkpoint_with_lock(session_id, &guard);
        drop(guard);
        if let Some(old_sid) = evicted_sid {
            self.sync_session_checkpoint(&old_sid);
        }
        if let Some(fps) = active_fps {
            self.certs.prune_unused_cas(&fps);
        }
        Ok(count)
    }

    pub fn patch_person(
        &self,
        session_id: &str,
        person: &str,
        token: Option<&str>,
        login: Option<&str>,
    ) -> Result<bool, String> {
        if !is_safe_person_key(person) {
            return Err("invalid person name".into());
        }
        if let Some(t) = token {
            if has_ctl_or_crlf(t) {
                return Err("invalid token".into());
            }
        }
        if let Some(l) = login {
            if has_ctl_or_crlf(l) {
                return Err("invalid login".into());
            }
        }
        let lk = self.session_locks.get(session_id);
        let guard = lk.lock().unwrap();
        let updated = {
            let inner = self.sessions.read().unwrap();
            let now = now_unix_secs();
            let Some(sess) = inner.by_id.get(session_id) else {
                return Ok(false);
            };
            if sess.is_expired(now) {
                return Ok(false);
            }
            let Some(ref edge) = sess.edge else {
                return Ok(false);
            };
            {
                let mut people = edge.github_people.write().unwrap();
                let mut raw = sess.raw_spec.write().unwrap();
                if let Some(tok) = token.filter(|s| !s.is_empty()) {
                    let login_str = login
                        .filter(|s| !s.is_empty())
                        .unwrap_or("x-access-token")
                        .to_string();
                    people.insert(
                        person.to_string(),
                        GithubPerson {
                            token: tok.to_string(),
                            login: login_str.clone(),
                        },
                    );
                    if let Some(root) = raw.as_object_mut() {
                        let edge_obj = ensure_object_field(root, "edge");
                        let gh_obj = ensure_object_field(edge_obj, "github");
                        let ppl_obj = ensure_object_field(gh_obj, "people");
                        ppl_obj.insert(
                            person.to_string(),
                            json!({ "token": tok, "login": login_str }),
                        );
                    }
                } else {
                    people.remove(person);
                    if let Some(ppl) = raw
                        .get_mut("edge")
                        .and_then(|v| v.as_object_mut())
                        .and_then(|e| e.get_mut("github"))
                        .and_then(|v| v.as_object_mut())
                        .and_then(|g| g.get_mut("people"))
                        .and_then(|v| v.as_object_mut())
                    {
                        ppl.remove(person);
                    }
                }
            }
            true
        };
        if updated {
            self.sync_session_checkpoint_with_lock(session_id, &guard);
        }
        Ok(updated)
    }

    pub fn bulk_sessions(&self, specs: &[Value], replace: bool) -> Result<(usize, usize), String> {
        let mut built = Vec::with_capacity(specs.len());
        for item in specs {
            let Some(obj) = item.as_object() else {
                return Err("each session must be an object".into());
            };
            let sid = obj
                .get("sessionId")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("");
            if sid.is_empty() {
                return Err("sessionId is required in bulk payload".into());
            }
            built.push(self.build_session(sid, item, None, false)?);
        }
        let added = built.len();
        let mut pruned = false;
        let mut touched_sids: HashSet<String> = HashSet::with_capacity(added);
        let (total, active_fps, evict_ips) = {
            let mut inner = self.sessions.write().unwrap();
            let mut removed_ips: Vec<String> = Vec::new();
            let mut replaced_ips: Vec<String> = Vec::new();
            if replace {
                let new_ids: HashSet<String> =
                    built.iter().map(|s| s.session_id.clone()).collect();
                let to_remove: Vec<String> = inner
                    .by_id
                    .keys()
                    .filter(|sid| !new_ids.contains(*sid))
                    .cloned()
                    .collect();
                for sid in to_remove {
                    if let Some(old) = inner.by_id.remove(&sid) {
                        pruned = true;
                        touched_sids.insert(sid);
                        if inner
                            .by_ip
                            .get(&old.pod_ip)
                            .is_some_and(|cur| Arc::ptr_eq(cur, &old))
                        {
                            inner.by_ip.remove(&old.pod_ip);
                            removed_ips.push(old.pod_ip.clone());
                        }
                    }
                }
            }
            for sess in built {
                if let Some(old_same_id) = inner.by_id.get(&sess.session_id).cloned() {
                    pruned = true;
                    if inner
                        .by_ip
                        .get(&old_same_id.pod_ip)
                        .is_some_and(|cur| Arc::ptr_eq(cur, &old_same_id))
                    {
                        inner.by_ip.remove(&old_same_id.pod_ip);
                        if old_same_id.pod_ip != sess.pod_ip {
                            removed_ips.push(old_same_id.pod_ip.clone());
                        }
                    }
                }
                if let Some(old_same_ip) = inner.by_ip.get(&sess.pod_ip).cloned() {
                    if old_same_ip.session_id != sess.session_id {
                        pruned = true;
                        touched_sids.insert(old_same_ip.session_id.clone());
                        if old_same_ip.pod_uid != sess.pod_uid {
                            replaced_ips.push(old_same_ip.pod_ip.clone());
                        }
                        inner.by_id.remove(&old_same_ip.session_id);
                    }
                }
                let sid = sess.session_id.clone();
                let ip = sess.pod_ip.clone();
                touched_sids.insert(sid.clone());
                inner.by_id.insert(sid, sess.clone());
                inner.by_ip.insert(ip, sess);
            }
            removed_ips.retain(|ip| !inner.by_ip.contains_key(ip));
            removed_ips.extend(replaced_ips);
            let total = inner.by_id.len();
            let active_fps = if pruned {
                Some(self.active_ca_fps_locked(&inner))
            } else {
                None
            };
            (total, active_fps, removed_ips)
        };
        for ip in evict_ips {
            self.agent_pool.evict_ip(&ip);
        }
        if self.config.state_file.is_some() {
            if !touched_sids.is_empty() {
                for sid in &touched_sids {
                    self.sync_session_checkpoint(sid);
                }
            } else {
                let _ = self.ensure_manifest();
            }
        }
        if let Some(fps) = active_fps {
            self.certs.prune_unused_cas(&fps);
        }
        Ok((added, total))
    }

    pub fn delete_session(&self, session_id: &str) -> bool {
        let lk = self.session_locks.get(session_id);
        let guard = lk.lock().unwrap();
        let (removed, active_fps, removed_ip) = {
            let mut inner = self.sessions.write().unwrap();
            let rem = inner.by_id.remove(session_id);
            if let Some(ref r) = rem {
                let evicted_ip = if inner
                    .by_ip
                    .get(&r.pod_ip)
                    .is_some_and(|cur| Arc::ptr_eq(cur, r))
                {
                    inner.by_ip.remove(&r.pod_ip);
                    Some(r.pod_ip.clone())
                } else {
                    None
                };
                let fps = self.active_ca_fps_locked(&inner);
                (true, Some(fps), evicted_ip)
            } else {
                (false, None, None)
            }
        };
        if let Some(ip) = removed_ip {
            self.agent_pool.evict_ip(&ip);
        }
        if removed {
            self.sync_session_checkpoint_with_lock(session_id, &guard);
        }
        if let Some(fps) = active_fps {
            self.certs.prune_unused_cas(&fps);
        }
        removed
    }

    pub fn lookup_by_ip(&self, peer_ip: &str) -> Option<Arc<ProxySession>> {
        let norm = normalize_ip(peer_ip);
        let now = now_unix_secs();
        let inner = self.sessions.read().unwrap();
        let sess = inner.by_ip.get(&norm)?;
        if sess.is_expired(now) {
            return None;
        }
        Some(sess.clone())
    }

    pub fn is_session_still_active(&self, sess: &Arc<ProxySession>) -> bool {
        let now = now_unix_secs();
        let inner = self.sessions.read().unwrap();
        let Some(cur) = inner.by_id.get(&sess.session_id) else {
            return false;
        };
        Arc::ptr_eq(cur, sess) && !sess.is_expired(now)
    }

    pub fn active_count(&self) -> usize {
        let now = now_unix_secs();
        let inner = self.sessions.read().unwrap();
        inner
            .by_id
            .values()
            .filter(|s| !s.is_expired(now))
            .count()
    }

    pub fn reap_expired(&self) -> usize {
        let now = now_unix_secs();
        let (reaped, active_fps, expired_ids, expired_ips) = {
            let mut inner = self.sessions.write().unwrap();
            let expired_ids: Vec<String> = inner
                .by_id
                .iter()
                .filter(|(_, s)| s.is_expired(now))
                .map(|(sid, _)| sid.clone())
                .collect();
            let n = expired_ids.len();
            let mut expired_ips = Vec::with_capacity(n);
            for sid in &expired_ids {
                if let Some(sess) = inner.by_id.remove(sid) {
                    if inner
                        .by_ip
                        .get(&sess.pod_ip)
                        .is_some_and(|cur| Arc::ptr_eq(cur, &sess))
                    {
                        inner.by_ip.remove(&sess.pod_ip);
                        expired_ips.push(sess.pod_ip.clone());
                    }
                }
            }
            if n > 0 {
                let fps = self.active_ca_fps_locked(&inner);
                (n, Some(fps), expired_ids, expired_ips)
            } else {
                (0, None, Vec::new(), Vec::new())
            }
        };
        for ip in expired_ips {
            self.agent_pool.evict_ip(&ip);
        }
        if reaped > 0 {
            for sid in &expired_ids {
                self.sync_session_checkpoint(sid);
            }
            log_line(&format!("reaped {reaped} expired sessions"));
        }
        if let Some(fps) = active_fps {
            self.certs.prune_unused_cas(&fps);
        }
        reaped
    }

    pub fn evict_for_pod_event(
        &self,
        event_type: &str,
        pod_name: &str,
        pod_uid: &str,
        pod_ip: &str,
        phase: &str,
    ) -> usize {
        let norm_ip = normalize_ip(pod_ip);
        let (evicted, active_fps, to_evict, evicted_ips) = {
            let mut inner = self.sessions.write().unwrap();
            let to_evict: Vec<String> = inner
                .by_id
                .iter()
                .filter(|(_, s)| {
                    should_evict_session_for_pod_event(
                        &s.pod_name,
                        &s.pod_uid,
                        &s.pod_ip,
                        event_type,
                        pod_name,
                        pod_uid,
                        &norm_ip,
                        phase,
                    )
                })
                .map(|(sid, _)| sid.clone())
                .collect();
            let n = to_evict.len();
            let mut evicted_ips = Vec::with_capacity(n + 1);
            for sid in &to_evict {
                if let Some(sess) = inner.by_id.remove(sid) {
                    if inner
                        .by_ip
                        .get(&sess.pod_ip)
                        .is_some_and(|cur| Arc::ptr_eq(cur, &sess))
                    {
                        inner.by_ip.remove(&sess.pod_ip);
                        evicted_ips.push(sess.pod_ip.clone());
                    }
                    log_line(&format!(
                        "pod-watch evicted session: {sid} event={event_type} phase={phase}"
                    ));
                }
            }
            if event_type == "DELETED" && !norm_ip.is_empty() && !inner.by_ip.contains_key(&norm_ip) {
                evicted_ips.push(norm_ip.clone());
            }
            if n > 0 {
                let fps = self.active_ca_fps_locked(&inner);
                (n, Some(fps), to_evict, evicted_ips)
            } else {
                (0, None, Vec::new(), evicted_ips)
            }
        };
        for ip in evicted_ips {
            self.agent_pool.evict_ip(&ip);
        }
        if evicted > 0 {
            for sid in &to_evict {
                self.sync_session_checkpoint(sid);
            }
        }
        if let Some(fps) = active_fps {
            self.certs.prune_unused_cas(&fps);
        }
        evicted
    }

    pub fn reconcile_live_pods(
        &self,
        live_pods: &[(String, String, String)],
        listed_before: Option<Instant>,
    ) -> usize {
        let live_uids: HashSet<&str> = live_pods
            .iter()
            .map(|(_, u, _)| u.as_str())
            .filter(|u| !u.is_empty())
            .collect();
        let live_names: HashSet<&str> = live_pods
            .iter()
            .map(|(n, _, _)| n.as_str())
            .filter(|n| !n.is_empty())
            .collect();
        let live_ips: HashSet<String> = live_pods
            .iter()
            .map(|(_, _, ip)| normalize_ip(ip))
            .filter(|ip| !ip.is_empty())
            .collect();

        let (evicted, active_fps, to_evict, evicted_ips) = {
            let mut inner = self.sessions.write().unwrap();
            let to_evict: Vec<String> = inner
                .by_id
                .iter()
                .filter(|(_, sess)| {
                    if let (Some(before), Some(created)) = (listed_before, sess.created_mono) {
                        if created > before {
                            return false;
                        }
                    }
                    let still_live = if !sess.pod_uid.is_empty() {
                        live_uids.contains(sess.pod_uid.as_str())
                    } else if !sess.pod_name.is_empty() {
                        live_names.contains(sess.pod_name.as_str())
                    } else if !sess.pod_ip.is_empty() {
                        live_ips.contains(sess.pod_ip.as_str())
                    } else {
                        false
                    };
                    !still_live
                })
                .map(|(sid, _)| sid.clone())
                .collect();
            let n = to_evict.len();
            let mut evicted_ips = Vec::with_capacity(n);
            for sid in &to_evict {
                if let Some(sess) = inner.by_id.remove(sid) {
                    if inner
                        .by_ip
                        .get(&sess.pod_ip)
                        .is_some_and(|cur| Arc::ptr_eq(cur, &sess))
                    {
                        inner.by_ip.remove(&sess.pod_ip);
                        evicted_ips.push(sess.pod_ip.clone());
                    }
                    log_line(&format!(
                        "pod-watch reconciled missing pod: {sid} {}",
                        sess.pod_name
                    ));
                }
            }
            if n > 0 {
                let fps = self.active_ca_fps_locked(&inner);
                (n, Some(fps), to_evict, evicted_ips)
            } else {
                (0, None, Vec::new(), Vec::new())
            }
        };
        for ip in evicted_ips {
            self.agent_pool.evict_ip(&ip);
        }
        if evicted > 0 {
            for sid in &to_evict {
                self.sync_session_checkpoint(sid);
            }
        }
        if let Some(fps) = active_fps {
            self.certs.prune_unused_cas(&fps);
        }
        evicted
    }
}

fn ensure_object_field<'a>(
    parent: &'a mut Map<String, Value>,
    key: &str,
) -> &'a mut Map<String, Value> {
    if !parent.get(key).is_some_and(|v| v.is_object()) {
        parent.insert(key.to_string(), Value::Object(Map::new()));
    }
    parent.get_mut(key).unwrap().as_object_mut().unwrap()
}

pub fn should_evict_session_for_pod_event(
    sess_name: &str,
    sess_uid: &str,
    sess_ip: &str,
    event_type: &str,
    pod_name: &str,
    pod_uid: &str,
    norm_ip: &str,
    phase: &str,
) -> bool {
    let matches_name = !pod_name.is_empty() && sess_name == pod_name;
    let matches_ip = !norm_ip.is_empty() && sess_ip == norm_ip;
    if !(matches_name || matches_ip) {
        return false;
    }
    if event_type == "DELETED" || phase == "Succeeded" || phase == "Failed" {
        if !pod_uid.is_empty() && !sess_uid.is_empty() {
            return pod_uid == sess_uid;
        }
        if !pod_name.is_empty() && !sess_name.is_empty() {
            return matches_name;
        }
        return true;
    }
    if !pod_uid.is_empty() && !sess_uid.is_empty() && pod_uid != sess_uid {
        return true;
    }
    if matches_ip && !pod_name.is_empty() && !sess_name.is_empty() && pod_name != sess_name {
        return true;
    }
    if matches_ip && !pod_uid.is_empty() && sess_uid.is_empty() && !matches_name {
        return true;
    }
    if matches_name && !norm_ip.is_empty() && !sess_ip.is_empty() && norm_ip != sess_ip {
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node_proxy::certs::{ensure_egress_ca, CertManager};
    use crate::node_proxy::config::K8sWatchConfig;

    fn test_state_with_file(dir: &std::path::Path, state_file: Option<String>) -> NodeProxyState {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let _ = fs::create_dir_all(dir);
        let (cert, key) = ensure_egress_ca(dir, None, None).unwrap();
        let certs = Arc::new(CertManager::new(dir).unwrap());
        let cfg = NodeProxyConfig {
            listen: "127.0.0.1".into(),
            edge_port: 0,
            egress_port: 0,
            admin_listen: "127.0.0.1".into(),
            admin_port: 0,
            gateway_listen: "127.0.0.1".into(),
            gateway_port: 0,
            hmac_key: b"k1".to_vec(),
            agent_hmac_key: b"k2".to_vec(),
            state_file,
            identity_token_file: "/nonexistent".into(),
            sts_endpoint: None,
            allow_loopback_target: false,
            require_pod_uid: false,
            gateway_target_port: 19222,
            gateway_target_tls: true,
            upstream_overrides: HashMap::new(),
            ca_dir: dir.to_path_buf(),
            egress_ca_cert_pem: None,
            egress_ca_key_pem: None,
            k8s_watch: K8sWatchConfig {
                enabled: false,
                host: String::new(),
                port: 443,
                scheme: "https".into(),
                token: None,
                token_file: String::new(),
                ca_file: String::new(),
                namespace: None,
                namespace_file: String::new(),
                node_name: String::new(),
            },
            reaper_interval_seconds: 30.0,
            ready_file: None,
        };
        NodeProxyState::new(cfg, cert, key, certs).unwrap()
    }

    fn test_state(dir: &std::path::Path) -> NodeProxyState {
        test_state_with_file(dir, None)
    }

    #[test]
    fn test_sharded_checkpoint_roundtrip_patch_and_v1_migration() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("sbx-shard-ckpt-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let state_file = dir.join("node-proxy.enc").to_string_lossy().to_string();

        // 1. Sharded upsert + patch_person + delete
        let st1 = test_state_with_file(&dir, Some(state_file.clone()));
        st1.upsert_session(
            "s-one",
            &json!({
                "podName": "pod-1",
                "podUid": "uid-1",
                "podIp": "10.77.1.11",
                "ttlSeconds": 3600,
                "edge": {
                    "intercept": ["github.com"],
                    "github": { "domains": ["api.github.com"], "people": {} }
                }
            }),
        )
        .unwrap();
        st1.upsert_session(
            "s-two",
            &json!({
                "podName": "pod-2",
                "podUid": "uid-2",
                "podIp": "10.77.1.12",
                "ttlSeconds": 3600,
            }),
        )
        .unwrap();
        assert!(st1
            .patch_person("s-one", "alice", Some("ghp_alice"), Some("alice-gh"))
            .unwrap());

        let shard1 = checkpoint_session_path(&state_file, "s-one");
        let shard2 = checkpoint_session_path(&state_file, "s-two");
        assert!(shard1.exists());
        assert!(shard2.exists());
        assert_eq!(
            fs::metadata(&state_file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&shard1).unwrap().permissions().mode() & 0o777,
            0o600
        );

        assert!(st1.delete_session("s-two"));
        assert!(!shard2.exists());

        // Reload in fresh state -> s-one (with alice) survives, s-two stays gone
        let st2 = test_state_with_file(&dir, Some(state_file.clone()));
        assert_eq!(st2.load_checkpoint(), 1);
        let s1 = st2.lookup_by_ip("10.77.1.11").expect("s-one restored");
        assert_eq!(s1.session_id, "s-one");
        let (tok, _) = s1.edge.as_ref().unwrap().github_auth("token sbx-gh-alice");
        assert_eq!(tok.as_deref(), Some("token ghp_alice"));
        assert!(st2.lookup_by_ip("10.77.1.12").is_none());

        // 2. Legacy v1 monolithic file migrates cleanly to sharded v2 on load
        let legacy_dir = std::env::temp_dir().join(format!("sbx-v1-mig-{}", std::process::id()));
        let _ = fs::remove_dir_all(&legacy_dir);
        let legacy_state = legacy_dir.join("legacy.enc").to_string_lossy().to_string();
        let exp = now_unix_secs() + 3600.0;
        write_checkpoint_atomic_opts(
            &legacy_state,
            b"k1",
            &json!({
                "version": 1,
                "savedAt": now_unix_secs(),
                "sessions": [
                    { "sessionId": "v1-a", "podName": "p-a", "podUid": "u-a", "podIp": "10.77.2.1", "expiresAt": exp },
                    { "sessionId": "v1-expired", "podName": "p-x", "podUid": "u-x", "podIp": "10.77.2.2", "expiresAt": now_unix_secs() - 10.0 }
                ]
            }),
            true,
        )
        .unwrap();
        let st_mig = test_state_with_file(&legacy_dir, Some(legacy_state.clone()));
        assert_eq!(st_mig.load_checkpoint(), 1);
        assert!(st_mig.lookup_by_ip("10.77.2.1").is_some());
        assert!(checkpoint_session_path(&legacy_state, "v1-a").exists());
        assert!(!checkpoint_session_path(&legacy_state, "v1-expired").exists());
        let manifest = read_checkpoint(&legacy_state, b"k1").unwrap();
        assert_eq!(manifest["version"], 2);
        assert_eq!(manifest["mode"], "sharded");

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&legacy_dir);
    }

    #[test]
    fn test_concurrent_per_sandbox_checkpoints() {
        let dir = std::env::temp_dir().join(format!("sbx-conc-ckpt-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let state_file = dir.join("conc.enc").to_string_lossy().to_string();
        let st = Arc::new(test_state_with_file(&dir, Some(state_file.clone())));

        let mut handles = Vec::new();
        for i in 0..16usize {
            let st_c = st.clone();
            handles.push(std::thread::spawn(move || {
                let sid = format!("sess-{i}");
                let ip = format!("10.77.5.{}", 10 + i);
                st_c.upsert_session(
                    &sid,
                    &json!({
                        "podName": format!("pod-{i}"),
                        "podUid": format!("uid-{i}"),
                        "podIp": ip,
                        "ttlSeconds": 3600,
                        "edge": {
                            "intercept": ["github.com"],
                            "github": { "domains": ["api.github.com"], "people": {} }
                        }
                    }),
                )
                .unwrap();
                assert!(st_c
                    .patch_person(&sid, "bob", Some(&format!("tok-{i}")), Some("bob"))
                    .unwrap());
                if i % 2 == 1 {
                    assert!(st_c.delete_session(&sid));
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(st.active_count(), 8);

        let st_reloaded = test_state_with_file(&dir, Some(state_file.clone()));
        assert_eq!(st_reloaded.load_checkpoint(), 8);
        for i in 0..16usize {
            let sid = format!("sess-{i}");
            let shard = checkpoint_session_path(&state_file, &sid);
            let ip = format!("10.77.5.{}", 10 + i);
            if i % 2 == 0 {
                assert!(shard.exists(), "missing shard for {sid}");
                let s = st_reloaded.lookup_by_ip(&ip).unwrap();
                let (tok, _) = s.edge.as_ref().unwrap().github_auth("token sbx-gh-bob");
                assert_eq!(tok.as_deref(), Some(format!("token tok-{i}").as_str()));
            } else {
                assert!(!shard.exists(), "deleted shard leaked for {sid}");
                assert!(st_reloaded.lookup_by_ip(&ip).is_none());
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_delayed_deleted_uid_protection() {
        let dir = std::env::temp_dir().join(format!("sbx-sess-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let st = test_state(&dir);
        st.upsert_session(
            "sbx-1-b2",
            &json!({
                "podName": "sbx-1",
                "podUid": "uid-NEW",
                "podIp": "10.77.1.10",
                "ttlSeconds": 3600,
            }),
        )
        .unwrap();
        assert_eq!(
            st.evict_for_pod_event("DELETED", "sbx-1", "uid-OLD", "10.77.1.10", "Failed"),
            0
        );
        assert_eq!(st.active_count(), 1);
        assert_eq!(
            st.evict_for_pod_event("DELETED", "sbx-1", "uid-NEW", "10.77.1.10", "Running"),
            1
        );
        assert_eq!(st.active_count(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
