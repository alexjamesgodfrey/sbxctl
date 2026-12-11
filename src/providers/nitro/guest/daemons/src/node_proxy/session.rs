use crate::node_proxy::certs::CertManager;
use crate::node_proxy::checkpoint::{
    cleanup_stale_checkpoint_tmps, read_checkpoint, write_checkpoint_atomic,
};
use crate::node_proxy::config::{
    has_ctl_or_crlf, is_aws_host, is_safe_person_key, is_valid_header_name, log_line,
    normalize_ip, now_unix_secs, pem_fingerprint, random_hex, NodeProxyConfig, DEFAULT_TTL_SECONDS,
    MAX_TTL_SECONDS,
};
use crate::node_proxy::http::build_tls_client_config;
use crate::node_proxy::sigv4::SandboxAwsCredentials;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rustls::ClientConfig;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};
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
    sessions: RwLock<SessionsInner>,
    checkpoint_lock: std::sync::Mutex<()>,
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
            sessions: RwLock::new(SessionsInner {
                by_id: HashMap::new(),
                by_ip: HashMap::new(),
            }),
            checkpoint_lock: std::sync::Mutex::new(()),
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

    fn snapshot_checkpoint_locked(&self, inner: &SessionsInner) -> Option<Value> {
        self.config.state_file.as_ref()?;
        let now = now_unix_secs();
        let mut sessions = Vec::new();
        for s in inner.by_id.values() {
            if !s.is_expired(now) {
                let raw = s.raw_spec.read().unwrap().clone();
                sessions.push(raw);
            }
        }
        Some(json!({
            "version": 1,
            "savedAt": now,
            "sessions": sessions,
        }))
    }

    fn write_checkpoint(&self, payload: Option<Value>) {
        let (Some(ref path), Some(ref payload)) = (&self.config.state_file, &payload) else {
            return;
        };
        if let Err(e) = write_checkpoint_atomic(path, &self.config.hmac_key, payload) {
            log_line(&format!("checkpoint save failed: {e}"));
        }
    }

    pub fn load_checkpoint(&self) -> usize {
        let Some(ref path) = self.config.state_file else {
            return 0;
        };
        cleanup_stale_checkpoint_tmps(path);
        let Some(data) = read_checkpoint(path, &self.config.hmac_key) else {
            return 0;
        };
        let Some(raw_sessions) = data.get("sessions").and_then(|v| v.as_array()) else {
            return 0;
        };
        let now = now_unix_secs();
        let mut restored = 0usize;
        {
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
                        let ip = sess.pod_ip.clone();
                        inner.by_id.insert(sid.to_string(), sess.clone());
                        inner.by_ip.insert(ip, sess);
                        restored += 1;
                    }
                    Err(e) => {
                        log_line(&format!("skipping invalid checkpoint session: {sid} {e}"));
                    }
                }
            }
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
        let _ck = self.checkpoint_lock.lock().unwrap();
        let mut replaced = false;
        let (count, active_fps, payload) = {
            let mut inner = self.sessions.write().unwrap();
            if let Some(old_same_id) = inner.by_id.get(session_id).cloned() {
                replaced = true;
                if inner
                    .by_ip
                    .get(&old_same_id.pod_ip)
                    .is_some_and(|cur| Arc::ptr_eq(cur, &old_same_id))
                {
                    inner.by_ip.remove(&old_same_id.pod_ip);
                }
            }
            if let Some(old_same_ip) = inner.by_ip.get(&sess.pod_ip).cloned() {
                if old_same_ip.session_id != session_id {
                    replaced = true;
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
            let payload = self.snapshot_checkpoint_locked(&inner);
            (count, active_fps, payload)
        };
        self.write_checkpoint(payload);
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
        let _ck = self.checkpoint_lock.lock().unwrap();
        let (updated, payload) = {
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
            let payload = self.snapshot_checkpoint_locked(&inner);
            (true, payload)
        };
        if updated {
            self.write_checkpoint(payload);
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
        let _ck = self.checkpoint_lock.lock().unwrap();
        let mut pruned = false;
        let (total, active_fps, payload) = {
            let mut inner = self.sessions.write().unwrap();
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
                        if inner
                            .by_ip
                            .get(&old.pod_ip)
                            .is_some_and(|cur| Arc::ptr_eq(cur, &old))
                        {
                            inner.by_ip.remove(&old.pod_ip);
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
                    }
                }
                if let Some(old_same_ip) = inner.by_ip.get(&sess.pod_ip).cloned() {
                    if old_same_ip.session_id != sess.session_id {
                        pruned = true;
                        inner.by_id.remove(&old_same_ip.session_id);
                    }
                }
                let sid = sess.session_id.clone();
                let ip = sess.pod_ip.clone();
                inner.by_id.insert(sid, sess.clone());
                inner.by_ip.insert(ip, sess);
            }
            let total = inner.by_id.len();
            let active_fps = if pruned {
                Some(self.active_ca_fps_locked(&inner))
            } else {
                None
            };
            let payload = self.snapshot_checkpoint_locked(&inner);
            (total, active_fps, payload)
        };
        self.write_checkpoint(payload);
        if let Some(fps) = active_fps {
            self.certs.prune_unused_cas(&fps);
        }
        Ok((added, total))
    }

    pub fn delete_session(&self, session_id: &str) -> bool {
        let _ck = self.checkpoint_lock.lock().unwrap();
        let (removed, active_fps, payload) = {
            let mut inner = self.sessions.write().unwrap();
            let rem = inner.by_id.remove(session_id);
            if let Some(ref r) = rem {
                if inner
                    .by_ip
                    .get(&r.pod_ip)
                    .is_some_and(|cur| Arc::ptr_eq(cur, r))
                {
                    inner.by_ip.remove(&r.pod_ip);
                }
                let fps = self.active_ca_fps_locked(&inner);
                let payload = self.snapshot_checkpoint_locked(&inner);
                (true, Some(fps), payload)
            } else {
                (false, None, None)
            }
        };
        if removed {
            self.write_checkpoint(payload);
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
        let _ck = self.checkpoint_lock.lock().unwrap();
        let (reaped, active_fps, payload) = {
            let mut inner = self.sessions.write().unwrap();
            let expired_ids: Vec<String> = inner
                .by_id
                .iter()
                .filter(|(_, s)| s.is_expired(now))
                .map(|(sid, _)| sid.clone())
                .collect();
            let n = expired_ids.len();
            for sid in expired_ids {
                if let Some(sess) = inner.by_id.remove(&sid) {
                    if inner
                        .by_ip
                        .get(&sess.pod_ip)
                        .is_some_and(|cur| Arc::ptr_eq(cur, &sess))
                    {
                        inner.by_ip.remove(&sess.pod_ip);
                    }
                }
            }
            if n > 0 {
                let fps = self.active_ca_fps_locked(&inner);
                let payload = self.snapshot_checkpoint_locked(&inner);
                (n, Some(fps), payload)
            } else {
                (0, None, None)
            }
        };
        if reaped > 0 {
            self.write_checkpoint(payload);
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
        let _ck = self.checkpoint_lock.lock().unwrap();
        let (evicted, active_fps, payload) = {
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
            for sid in to_evict {
                if let Some(sess) = inner.by_id.remove(&sid) {
                    if inner
                        .by_ip
                        .get(&sess.pod_ip)
                        .is_some_and(|cur| Arc::ptr_eq(cur, &sess))
                    {
                        inner.by_ip.remove(&sess.pod_ip);
                    }
                    log_line(&format!(
                        "pod-watch evicted session: {sid} event={event_type} phase={phase}"
                    ));
                }
            }
            if n > 0 {
                let fps = self.active_ca_fps_locked(&inner);
                let payload = self.snapshot_checkpoint_locked(&inner);
                (n, Some(fps), payload)
            } else {
                (0, None, None)
            }
        };
        if evicted > 0 {
            self.write_checkpoint(payload);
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

        let _ck = self.checkpoint_lock.lock().unwrap();
        let (evicted, active_fps, payload) = {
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
            for sid in to_evict {
                if let Some(sess) = inner.by_id.remove(&sid) {
                    if inner
                        .by_ip
                        .get(&sess.pod_ip)
                        .is_some_and(|cur| Arc::ptr_eq(cur, &sess))
                    {
                        inner.by_ip.remove(&sess.pod_ip);
                    }
                    log_line(&format!(
                        "pod-watch reconciled missing pod: {sid} {}",
                        sess.pod_name
                    ));
                }
            }
            if n > 0 {
                let fps = self.active_ca_fps_locked(&inner);
                let payload = self.snapshot_checkpoint_locked(&inner);
                (n, Some(fps), payload)
            } else {
                (0, None, None)
            }
        };
        if evicted > 0 {
            self.write_checkpoint(payload);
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

    fn test_state(dir: &std::path::Path) -> NodeProxyState {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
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
            state_file: None,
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
