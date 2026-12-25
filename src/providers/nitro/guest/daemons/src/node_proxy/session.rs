use std::collections::{HashMap, HashSet};
use std::fs;
use std::sync::{Arc, Mutex, MutexGuard, RwLock, Weak};
use std::time::Instant;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rustls::ClientConfig;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Mutex as StdMutex;

use crate::common::http::build_tls_client_config;
use crate::common::{is_valid_header_name, log_line, non_empty_trim, normalize_ip, now_unix_secs, random_hex, sha256_hex};
use crate::node_proxy::certs::CertManager;
use crate::common::checkpoint::{
    checkpoint_session_path, checkpoint_shard_dir, cleanup_stale_checkpoint_tmps,
    cleanup_stale_tmps_in_dir, read_checkpoint, unlink_checkpoint_quiet, write_checkpoint_atomic_opts,
};
pub use crate::common::k8s_watch::should_evict_session_for_pod_event;
use crate::node_proxy::exchange::{Exchanges, RawExchange};
use crate::node_proxy::store::{RawStore, StoreSecrets};
use crate::node_proxy::config::{has_ctl_or_crlf, is_aws_host, is_safe_person_key, NodeProxyConfig, DEFAULT_TTL_SECONDS, MAX_TTL_SECONDS};
use crate::node_proxy::gateway::AgentConnPool;
use crate::node_proxy::keep::{MAX_KEPT, MAX_KEPT_PER_SESSION};
use crate::node_proxy::aws_maker::MakerRole;
use crate::node_proxy::sigv4::SandboxAwsCredentials;

const LOG_P: &str = "node-proxy";

fn pem_fingerprint(pem: &str) -> String { sha256_hex(pem.trim().as_bytes()) }

fn domain_matches(host: &str, domains: &[String]) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    domains.iter().any(|d| h == *d || h.ends_with(&format!(".{d}")))
}

#[derive(Debug, Clone)]
pub struct GithubPerson { pub token: String, pub login: String }

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawStaticKeys {
    #[serde(rename = "accessKeyId")] access_key_id: Option<String>,
    #[serde(rename = "secretAccessKey")] secret_access_key: Option<String>,
    #[serde(rename = "sessionToken")] session_token: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawAws {
    #[serde(rename = "placeholderAkid")] placeholder_akid: Option<String>,
    #[serde(rename = "roleArn")] role_arn: Option<String>,
    /// A role per person (an ARN with {person}): the maker's, assumed with the session's identity (aws_maker.rs).
    #[serde(rename = "rolePerPerson")] role_per_person: Option<String>,
    #[serde(alias = "deniedServices")] deny: Vec<String>,
    region: Option<String>,
    #[serde(rename = "staticKeys")] static_keys: Option<RawStaticKeys>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawGithubPerson { token: String, login: Option<String> }

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawGithub { domains: Vec<String>, people: HashMap<String, RawGithubPerson> }

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawEdge {
    /// Whose sandbox it is: the only person whose GitHub token the session holds.
    owner: Option<String>,
    #[serde(rename = "caCertPem", alias = "ca_cert_pem")] ca_cert_pem: String,
    #[serde(rename = "caKeyPem", alias = "ca_key_pem")] ca_key_pem: String,
    intercept: Vec<String>,
    aws: Option<RawAws>,
    github: Option<RawGithub>,
    exchange: Option<RawExchange>,
    /// The one store of sandbox secrets: where to fetch them, and the rules whose headers it adds.
    store: Option<RawStore>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawEgress { routes: HashMap<String, Vec<Vec<Value>>> }

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawSessionSpec {
    #[serde(rename = "podIp", alias = "pod_ip")] pod_ip: String,
    #[serde(rename = "podName", alias = "pod_name")] pod_name: String,
    #[serde(rename = "podUid", alias = "pod_uid")] pod_uid: String,
    sandbox: Option<String>,
    #[serde(rename = "ttlSeconds", alias = "ttl_seconds")] ttl_seconds: Option<f64>,
    edge: Option<RawEdge>,
    egress: Option<RawEgress>,
}

pub struct EdgeConfig {
    pub ca_cert_pem: String,
    pub ca_key_pem: String,
    pub ca_fp: String,
    pub intercept: Vec<String>,
    pub placeholder_akid: String,
    pub aws_creds: Option<Arc<SandboxAwsCredentials>>,
    /// The maker's own role, when the profile has one per person.
    pub aws_maker: Option<Arc<MakerRole>>,
    pub aws_deny: Vec<String>,
    pub github_domains: Vec<String>,
    /// The maker's GitHub token (per person), or the profile's: by the placeholder's account.
    pub github_people: HashMap<String, GithubPerson>,
    /// Other services' tokens, by token exchange (exchange.rs).
    pub exchanges: Option<Exchanges>,
    /// The sandbox's secrets, fetched from the control plane (store.rs): its CA, the maker's GitHub
    /// token, and the values of the header rules. In memory only.
    pub store: Option<Arc<StoreSecrets>>,
    /// Whose sandbox it is: the only person whose GitHub token is ever used here.
    pub owner: Option<String>,
}

impl EdgeConfig {
    fn from_raw(raw: RawEdge, sandbox: &str, identity_token_file: &str, sts_endpoint: Option<&str>) -> Result<Self, String> {
        let ca_cert_pem = non_empty_trim(Some(&raw.ca_cert_pem)).map_or_else(String::new, |s| format!("{s}\n"));
        let ca_key_pem = non_empty_trim(Some(&raw.ca_key_pem)).map_or_else(String::new, |s| format!("{s}\n"));
        let ca_fp = if ca_cert_pem.is_empty() { String::new() } else { pem_fingerprint(&ca_cert_pem) };
        let clean_doms = |v: Vec<String>| -> Vec<String> {
            v.into_iter().map(|s| s.trim().to_ascii_lowercase().trim_start_matches('.').to_string()).filter(|s| !s.is_empty()).collect()
        };
        let mut intercept = clean_doms(raw.intercept);
        let exchanges = match raw.exchange { Some(x) => Exchanges::from_raw(x)?, None => None };
        if let Some(ref x) = exchanges {
            for d in x.domains() { if !intercept.contains(d) { intercept.push(d.clone()); } }
        }
        let store = match raw.store { Some(s) => StoreSecrets::from_raw(s)?, None => None };
        if let Some(ref st) = store {
            for d in st.domains() { if !intercept.contains(d) { intercept.push(d.clone()); } }
        }

        let (mut placeholder_akid, mut aws_deny, mut aws_creds, mut aws_maker) = (String::new(), Vec::new(), None, None);
        if let Some(a) = raw.aws {
            placeholder_akid = a.placeholder_akid.as_deref().unwrap_or("AKIASBXPLACEHOLDER00").trim().to_string();
            // A role per person asked for is that or nothing: never a shared role or keys instead.
            let per_person_asked = non_empty_trim(a.role_per_person.as_deref()).is_some();
            if let Some(template) = non_empty_trim(a.role_per_person.as_deref()) {
                if !template.contains("{person}") || has_ctl_or_crlf(&template) { return Err(format!("rolePerPerson {template:?} has no {{person}}")); }
                match exchanges.as_ref() {
                    Some(x) => {
                        let (url, owner, token) = x.identity();
                        let reg = a.region.as_deref().unwrap_or("us-east-1");
                        aws_maker = Some(Arc::new(MakerRole::new(&template, reg, sandbox, sts_endpoint, url, owner, token)));
                    }
                    None => log_line("node-proxy", "a role per person is off: the session has no identityUrl or token"),
                }
            }
            let role_arn = non_empty_trim(a.role_arn.as_deref()).filter(|_| !per_person_asked);
            aws_deny = a.deny.into_iter().map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()).collect();
            let (ak, sec, tok) = a.static_keys.filter(|_| !per_person_asked).map_or((None, None, None), |sk| (sk.access_key_id, sk.secret_access_key, sk.session_token));
            if role_arn.is_some() || (ak.as_deref().is_some_and(|s| !s.is_empty()) && sec.as_deref().is_some_and(|s| !s.is_empty())) {
                let reg = a.region.as_deref().unwrap_or("us-east-1");
                aws_creds = Some(Arc::new(SandboxAwsCredentials::new(sandbox, reg, role_arn.as_deref(), ak.as_deref(), sec.as_deref(), tok.as_deref(), identity_token_file, sts_endpoint)));
            }
        }

        // A sandbox acts as its maker only: of the GitHub tokens a session spec names, only the
        // maker's is kept (the session's owner, else whom its edge token is for). A checkpoint from
        // before that (which names no owner, and may hold visitors' tokens) keeps none.
        let owner = non_empty_trim(raw.owner.as_deref()).or_else(|| exchanges.as_ref().map(|x| x.identity().1.to_string()).filter(|o| !o.is_empty()));
        let (mut github_domains, mut github_people) = (Vec::new(), HashMap::new());
        if let Some(gh) = raw.github {
            github_domains = clean_doms(gh.domains);
            for (person, info) in gh.people {
                if !is_safe_person_key(&person) || info.token.is_empty() { continue; }
                if owner.as_deref() != Some(person.as_str()) { continue; }
                let login = info.login.filter(|s| !s.is_empty()).unwrap_or_else(|| "x-access-token".into());
                if has_ctl_or_crlf(&info.token) || has_ctl_or_crlf(&login) {
                    return Err(format!("invalid control characters in GitHub credential for {person}"));
                }
                github_people.insert(person, GithubPerson { token: info.token, login });
            }
        }
        Ok(Self { ca_cert_pem, ca_key_pem, ca_fp, intercept, placeholder_akid, aws_creds, aws_maker, aws_deny, github_domains, github_people, exchanges, store, owner })
    }

    pub fn is_intercepted(&self, host: &str) -> bool {
        let h = host.trim_end_matches('.').to_ascii_lowercase();
        !h.ends_with(".eks.amazonaws.com") && !h.ends_with(".eks.amazonaws.com.cn") && domain_matches(&h, &self.intercept)
    }

    pub fn on_github(&self, host: &str) -> bool { domain_matches(host, &self.github_domains) }

    pub fn is_denied_aws(&self, service: Option<&str>, host: &str) -> Option<String> {
        if self.aws_deny.is_empty() { return None; }
        let (svc, h) = (service.unwrap_or("").trim().to_ascii_lowercase(), host.trim_end_matches('.').to_ascii_lowercase());
        let aws_host = is_aws_host(&h);
        self.aws_deny.iter().find(|d| {
            (!svc.is_empty() && (svc == **d || svc.starts_with(&format!("{d}-")) || svc.starts_with(&format!("{d}."))))
                || (aws_host && (h.starts_with(&format!("{d}.")) || h.starts_with(&format!("{d}-")) || h.contains(&format!(".{d}.")) || h.contains(&format!(".{d}-"))))
        }).cloned()
    }

    pub fn github_auth(&self, auth: &str) -> (Option<String>, Option<String>) {
        let (scheme, value) = auth.trim().split_once(' ').unwrap_or((auth.trim(), ""));
        let scheme_lc = scheme.to_ascii_lowercase();
        let mut people = self.github_people.clone();
        // With the one store: the maker's token as last fetched (the maker's only).
        if let (Some(st), Some(owner)) = (self.store.as_ref(), self.owner.as_ref()) {
            let key = owner.to_ascii_uppercase().chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect::<String>();
            if let Some(token) = st.value(&format!("SBX_GH_TOKEN_{key}")).filter(|t| !t.is_empty() && !has_ctl_or_crlf(t)) {
                let login = st.value(&format!("SBX_GH_LOGIN_{key}")).filter(|l| !l.is_empty() && !has_ctl_or_crlf(l)).unwrap_or_else(|| "x-access-token".into());
                people.insert(owner.clone(), GithubPerson { token, login });
            }
        }
        if scheme_lc == "basic" {
            let Ok(bytes) = B64.decode(value.trim()) else { return (None, None) };
            let Ok(dec) = String::from_utf8(bytes) else { return (None, None) };
            let (user, pass) = dec.split_once(':').unwrap_or((&dec, ""));
            let Some(person) = parse_gh_person(pass).or_else(|| parse_gh_person(user)) else { return (None, None) };
            return match people.get(person) {
                Some(e) => (Some(format!("Basic {}", B64.encode(format!("{}:{}", e.login, e.token).as_bytes()))), Some(person.into())),
                None => (None, Some(person.into())),
            };
        }
        if scheme_lc == "bearer" || scheme_lc == "token" {
            let Some(person) = parse_gh_person(value.trim()) else { return (None, None) };
            return match people.get(person) {
                Some(e) => (Some(format!("{scheme} {}", e.token)), Some(person.into())),
                None => (None, Some(person.into())),
            };
        }
        (None, None)
    }
}

pub(crate) fn parse_gh_person(raw: &str) -> Option<&str> {
    let p = raw.strip_prefix("sbx-gh-")?;
    let b = p.as_bytes();
    (!p.is_empty() && p.len() <= 32 && (b[0].is_ascii_lowercase() || b[0] == b'_')
        && b[1..].iter().all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-'))
    .then_some(p)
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
    /// Places for this sandbox's connections that keep theirs to the origin (keep.rs).
    pub keep_sem: Arc<tokio::sync::Semaphore>,
}

impl ProxySession {
    #[allow(clippy::too_many_arguments)]
    fn from_spec(session_id: &str, spec: &Value, exp_override: Option<f64>, id_tok: &str, sts: Option<&str>, restored: bool, req_uid: bool) -> Result<Self, String> {
        if !spec.is_object() { return Err("session spec must be an object".into()); }
        let parsed: RawSessionSpec = serde_json::from_value(spec.clone()).map_err(|e| format!("invalid session spec: {e}"))?;
        let pod_ip = normalize_ip(&parsed.pod_ip);
        if pod_ip.is_empty() { return Err("podIp is required".into()); }
        let (pod_name, pod_uid) = (parsed.pod_name.trim().to_string(), parsed.pod_uid.trim().to_string());
        if req_uid && pod_uid.is_empty() { return Err("podUid is required".into()); }
        let expires_at = exp_override.unwrap_or_else(|| {
            let t = parsed.ttl_seconds.filter(|v| v.is_finite()).unwrap_or(DEFAULT_TTL_SECONDS as f64);
            now_unix_secs() + t.clamp(1.0, MAX_TTL_SECONDS as f64)
        });
        let sandbox = non_empty_trim(parsed.sandbox.as_deref())
            .unwrap_or_else(|| if !pod_name.is_empty() { pod_name.clone() } else { session_id.into() });

        let mut raw_spec = spec.clone();
        if let Some(m) = raw_spec.as_object_mut() {
            m.insert("sessionId".into(), Value::String(session_id.into()));
            m.insert("podIp".into(), Value::String(pod_ip.clone()));
            m.insert("podName".into(), Value::String(pod_name.clone()));
            m.insert("expiresAt".into(), json!(expires_at));
        }
        let edge = match parsed.edge {
            Some(re) if spec.get("edge").is_some_and(|v| v.is_object()) => Some(EdgeConfig::from_raw(re, &sandbox, id_tok, sts)?),
            _ => None,
        };
        let mut egress_routes = HashMap::new();
        if let Some(eg) = parsed.egress {
            for (dom, arr) in eg.routes {
                let d = dom.trim().to_ascii_lowercase().trim_end_matches('.').to_string();
                if d.is_empty() { continue; }
                let mut pairs = Vec::new();
                for pair in arr {
                    if pair.len() != 2 { continue; }
                    let (hk, hv) = (val_to_str(&pair[0]), val_to_str(&pair[1]));
                    if !is_valid_header_name(&hk) || has_ctl_or_crlf(&hv) { return Err(format!("invalid egress header for {dom}")); }
                    pairs.push((hk, hv));
                }
                egress_routes.insert(d, pairs);
            }
        }
        Ok(Self {
            session_id: session_id.into(), pod_name, pod_uid, pod_ip, expires_at,
            created_mono: (!restored).then(Instant::now), raw_spec: RwLock::new(raw_spec), edge, egress_routes,
            keep_sem: Arc::new(tokio::sync::Semaphore::new(MAX_KEPT_PER_SESSION)),
        })
    }

    pub fn is_expired(&self, now: f64) -> bool { now >= self.expires_at }
}

fn val_to_str(v: &Value) -> String {
    match v { Value::String(s) => s.clone(), Value::Number(n) => n.to_string(), Value::Bool(b) => b.to_string(), _ => v.to_string() }
}

struct SessionLockTable(StdMutex<HashMap<String, Weak<Mutex<()>>>>);

impl SessionLockTable {
    fn new() -> Self { Self(StdMutex::new(HashMap::new())) }
    fn get(&self, sid: &str) -> Arc<Mutex<()>> {
        let mut map = self.0.lock().unwrap();
        if map.len() > 128 { map.retain(|_, w| w.strong_count() > 0); }
        if let Some(arc) = map.get(sid).and_then(Weak::upgrade) { return arc; }
        let arc = Arc::new(Mutex::new(()));
        map.insert(sid.into(), Arc::downgrade(&arc));
        arc
    }
}

struct ManifestState { epoch: String, ready: bool }

struct SessionsInner {
    by_id: HashMap<String, Arc<ProxySession>>,
    by_ip: HashMap<String, Arc<ProxySession>>,
}

impl SessionsInner {
    /// Insert `sess` while maintaining `by_id` <-> `by_ip` bijection. Returns `(replaced, evicted_sid, evicted_ips)`.
    fn insert_bijective(&mut self, sess: Arc<ProxySession>) -> (bool, Option<String>, Vec<String>) {
        let (mut replaced, mut evicted_sid, mut evict_ips) = (false, None, Vec::new());
        if let Some(old_id) = self.by_id.get(&sess.session_id).cloned() {
            replaced = true;
            if self.by_ip.get(&old_id.pod_ip).is_some_and(|c| Arc::ptr_eq(c, &old_id)) {
                self.by_ip.remove(&old_id.pod_ip);
                if old_id.pod_ip != sess.pod_ip { evict_ips.push(old_id.pod_ip.clone()); }
            }
        }
        if let Some(old_ip) = self.by_ip.get(&sess.pod_ip).cloned() {
            if old_ip.session_id != sess.session_id {
                replaced = true;
                evicted_sid = Some(old_ip.session_id.clone());
                if old_ip.pod_uid != sess.pod_uid { evict_ips.push(old_ip.pod_ip.clone()); }
                self.by_id.remove(&old_ip.session_id);
            }
        }
        self.by_ip.insert(sess.pod_ip.clone(), sess.clone());
        self.by_id.insert(sess.session_id.clone(), sess);
        (replaced, evicted_sid, evict_ips)
    }

    fn remove_id(&mut self, sid: &str) -> Option<(Arc<ProxySession>, Option<String>)> {
        let sess = self.by_id.remove(sid)?;
        let ip = self.by_ip.get(&sess.pod_ip).is_some_and(|c| Arc::ptr_eq(c, &sess))
            .then(|| self.by_ip.remove(&sess.pod_ip).map(|_| sess.pod_ip.clone())).flatten();
        Some((sess, ip))
    }
}

pub struct NodeProxyState {
    pub config: NodeProxyConfig,
    pub boot_id: String,
    pub egress_ca_cert_pem: String,
    pub egress_ca_key_pem: String,
    pub egress_ca_fp: String,
    pub certs: Arc<CertManager>,
    pub agent_pool: AgentConnPool,
    pub default_upstream_tls: Arc<ClientConfig>,
    pub gateway_tls: Arc<ClientConfig>,
    sessions: RwLock<SessionsInner>,
    session_locks: SessionLockTable,
    manifest_lock: Mutex<ManifestState>,
    pub sigv4_buf_sem: Arc<tokio::sync::Semaphore>,
    /// And the whole node's.
    pub keep_sem: Arc<tokio::sync::Semaphore>,
}

impl NodeProxyState {
    pub fn new(config: NodeProxyConfig, egress_ca_cert_pem: String, egress_ca_key_pem: String, certs: Arc<CertManager>) -> Result<Self, String> {
        Ok(Self {
            config, boot_id: random_hex(8), egress_ca_fp: pem_fingerprint(&egress_ca_cert_pem),
            egress_ca_cert_pem, egress_ca_key_pem, certs, agent_pool: AgentConnPool::new(),
            default_upstream_tls: Arc::new(build_tls_client_config(None, false)?),
            gateway_tls: Arc::new(build_tls_client_config(None, true)?),
            sessions: RwLock::new(SessionsInner { by_id: HashMap::new(), by_ip: HashMap::new() }),
            session_locks: SessionLockTable::new(),
            manifest_lock: Mutex::new(ManifestState { epoch: random_hex(12), ready: false }),
            sigv4_buf_sem: Arc::new(tokio::sync::Semaphore::new(128 * 1024 * 1024)),
            keep_sem: Arc::new(tokio::sync::Semaphore::new(MAX_KEPT)),
        })
    }

    fn active_ca_fps_locked(&self, inner: &SessionsInner) -> HashSet<String> {
        let mut fps: HashSet<String> = inner.by_id.values()
            .filter_map(|s| s.edge.as_ref().map(|e| e.ca_fp.clone()).filter(|f| !f.is_empty())).collect();
        fps.insert(self.egress_ca_fp.clone());
        fps
    }

    fn build_session(&self, session_id: &str, spec: &Value, exp_override: Option<f64>, restored: bool) -> Result<Arc<ProxySession>, String> {
        let sid = session_id.trim();
        if sid.is_empty() { return Err("sessionId is required".into()); }
        let built = Arc::new(ProxySession::from_spec(
            sid, spec, exp_override, &self.config.identity_token_file, self.config.sts_endpoint.as_deref(), restored, self.config.require_pod_uid,
        )?);
        // The sandbox's secrets: the same session's, when it is only being rebuilt; fetched now and
        // every few minutes after (a restart's checkpoint holds none of them).
        if let Some(st) = built.edge.as_ref().and_then(|e| e.store.as_ref()) {
            let old = if restored { None } else { self.sessions.read().unwrap().by_id.get(sid).cloned() };
            if let Some(os) = old.as_ref().and_then(|o| o.edge.as_ref()).and_then(|e| e.store.as_ref()) { st.carry_from(os); }
            st.start();
        }
        // Exchanged tokens: the same session's, warm, when it is only being rebuilt; then fresh
        // ones for what it didn't have.
        // (Not for a restart's checkpoint: there is no session before it, and its lock is held.)
        if let Some(x) = built.edge.as_ref().and_then(|e| e.exchanges.as_ref()) {
            let old = if restored { None } else { self.sessions.read().unwrap().by_id.get(sid).cloned() };
            if let Some(ox) = old.as_ref().and_then(|o| o.edge.as_ref()).and_then(|e| e.exchanges.as_ref()) { x.carry_from(ox); }
            x.start();
        }
        // The maker's own role: the same session's credentials, when it is only being rebuilt.
        if let Some(p) = built.edge.as_ref().and_then(|e| e.aws_maker.as_ref()) {
            let old = if restored { None } else { self.sessions.read().unwrap().by_id.get(sid).cloned() };
            if let Some(op) = old.as_ref().and_then(|o| o.edge.as_ref()).and_then(|e| e.aws_maker.as_ref()) { p.carry_from(op); }
        }
        Ok(built)
    }

    fn ensure_manifest(&self) -> Result<String, String> {
        let Some(ref sf) = self.config.state_file else { return Ok(String::new()) };
        let mut st = self.manifest_lock.lock().unwrap();
        if !st.ready {
            let doc = json!({ "version": 2, "mode": "sharded", "epoch": st.epoch, "savedAt": now_unix_secs() });
            write_checkpoint_atomic_opts(std::path::Path::new(sf), &self.config.hmac_key, &doc, true)?;
            st.ready = true;
        }
        Ok(st.epoch.clone())
    }

    fn sync_session_checkpoint_with_lock(&self, sid: &str, _guard: &MutexGuard<'_, ()>) {
        let Some(ref sf) = self.config.state_file else { return };
        let snap = {
            let inner = self.sessions.read().unwrap();
            let now = now_unix_secs();
            inner.by_id.get(sid).filter(|s| !s.is_expired(now)).map(|s| s.raw_spec.read().unwrap().clone())
        };
        let shard = checkpoint_session_path(sf, sid);
        if let Some(raw_spec) = snap {
            if let Ok(epoch) = self.ensure_manifest() {
                let doc = json!({ "version": 2, "epoch": epoch, "savedAt": now_unix_secs(), "session": raw_spec });
                if let Err(e) = write_checkpoint_atomic_opts(&shard, &self.config.hmac_key, &doc, false) {
                    log_line(LOG_P, &format!("failed writing shard {sid}: {e}"));
                }
            }
        } else {
            unlink_checkpoint_quiet(&shard);
        }
    }

    fn sync_session_checkpoint(&self, sid: &str) {
        if self.config.state_file.is_some() {
            let lk = self.session_locks.get(sid);
            let guard = lk.lock().unwrap();
            self.sync_session_checkpoint_with_lock(sid, &guard);
        }
    }

    pub fn load_checkpoint(&self) -> usize {
        let Some(ref sf) = self.config.state_file else { return 0 };
        cleanup_stale_checkpoint_tmps(sf);
        let shard_dir = checkpoint_shard_dir(sf);
        let sessions_dir = shard_dir.join("sessions");
        cleanup_stale_tmps_in_dir(&sessions_dir);
        let Some(data) = read_checkpoint(std::path::Path::new(sf), &self.config.hmac_key) else {
            let _ = fs::remove_dir_all(&shard_dir); return 0;
        };
        let epoch = data.get("epoch").and_then(Value::as_str).map_or("", str::trim).to_string();
        if data.get("version").and_then(Value::as_i64) != Some(2) || data.get("mode").and_then(Value::as_str) != Some("sharded") || epoch.is_empty() {
            let _ = fs::remove_dir_all(&shard_dir); return 0;
        }
        { let mut st = self.manifest_lock.lock().unwrap(); st.epoch = epoch.clone(); st.ready = true; }

        let mut shard_files: Vec<_> = fs::read_dir(&sessions_dir).ok().into_iter().flatten().flatten()
            .map(|e| e.path()).filter(|p| p.extension().and_then(|s| s.to_str()) == Some("enc")).collect();
        shard_files.sort();
        let now = now_unix_secs();
        let mut inner = self.sessions.write().unwrap();
        for fp in shard_files {
            let Some(shard) = read_checkpoint(&fp, &self.config.hmac_key) else { unlink_checkpoint_quiet(&fp); continue; };
            let item = shard.get("session").filter(|v| v.is_object());
            let sid = item.and_then(|m| m.get("sessionId")).and_then(Value::as_str).map_or("", str::trim);
            let exp = item.and_then(|m| m.get("expiresAt")).and_then(Value::as_f64);
            if shard.get("version").and_then(Value::as_i64) != Some(2) || shard.get("epoch").and_then(Value::as_str) != Some(&epoch)
                || sid.is_empty() || !exp.is_some_and(|e| e.is_finite() && e > now)
            {
                unlink_checkpoint_quiet(&fp); continue;
            }
            match self.build_session(sid, item.unwrap(), exp, true) {
                Ok(sess) => { inner.insert_bijective(sess); }
                Err(e) => { unlink_checkpoint_quiet(&fp); log_line(LOG_P, &format!("skipping invalid checkpoint {sid}: {e}")); }
            }
        }
        let restored = inner.by_id.len();
        if restored > 0 { log_line(LOG_P, &format!("restored {restored} active sessions from checkpoint")); }
        restored
    }

    pub fn upsert_session(&self, session_id: &str, spec: &Value) -> Result<usize, String> {
        let sess = self.build_session(session_id, spec, None, false)?;
        let lk = self.session_locks.get(session_id);
        let guard = lk.lock().unwrap();
        let (count, evicted_sid, evict_ips, active_fps) = {
            let mut inner = self.sessions.write().unwrap();
            let (replaced, evicted_sid, evict_ips) = inner.insert_bijective(sess);
            (inner.by_id.len(), evicted_sid, evict_ips, replaced.then(|| self.active_ca_fps_locked(&inner)))
        };
        for ip in evict_ips { self.agent_pool.evict_ip(&ip); }
        self.sync_session_checkpoint_with_lock(session_id, &guard);
        drop(guard);
        if let Some(old) = evicted_sid { self.sync_session_checkpoint(&old); }
        if let Some(fps) = active_fps { self.certs.prune_unused_cas(&fps); }
        Ok(count)
    }

    pub fn bulk_sessions(&self, specs: &[Value], replace: bool) -> Result<(usize, usize), String> {
        let mut built = Vec::with_capacity(specs.len());
        for item in specs {
            let sid = item.as_object().and_then(|m| m.get("sessionId")).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
                .ok_or("sessionId is required in bulk payload")?;
            built.push(self.build_session(sid, item, None, false)?);
        }
        let added = built.len();
        let mut touched = HashSet::with_capacity(added);
        let (total, fps, evict_ips) = {
            let mut pruned = false;
            let mut inner = self.sessions.write().unwrap();
            let mut rem_ips = Vec::new();
            if replace {
                let keep: HashSet<String> = built.iter().map(|s| s.session_id.clone()).collect();
                let to_del: Vec<String> = inner.by_id.keys().filter(|id| !keep.contains(*id)).cloned().collect();
                for sid in to_del {
                    if let Some((_, ip)) = inner.remove_id(&sid) {
                        pruned = true; touched.insert(sid);
                        if let Some(ip) = ip { rem_ips.push(ip); }
                    }
                }
            }
            for sess in built {
                let sid = sess.session_id.clone();
                let (rep, ev_sid, ev_ips) = inner.insert_bijective(sess);
                pruned |= rep;
                touched.insert(sid);
                if let Some(o) = ev_sid { touched.insert(o); }
                rem_ips.extend(ev_ips);
            }
            rem_ips.retain(|ip| !inner.by_ip.contains_key(ip));
            (inner.by_id.len(), pruned.then(|| self.active_ca_fps_locked(&inner)), rem_ips)
        };
        let touched_vec: Vec<String> = touched.into_iter().collect();
        self.finish_eviction(&touched_vec, evict_ips, fps);
        if self.config.state_file.is_some() && touched_vec.is_empty() { let _ = self.ensure_manifest(); }
        Ok((added, total))
    }

    pub fn delete_session(&self, session_id: &str) -> bool {
        let lk = self.session_locks.get(session_id);
        let guard = lk.lock().unwrap();
        let (removed, fps, rem_ip) = {
            let mut inner = self.sessions.write().unwrap();
            match inner.remove_id(session_id) {
                Some((_, ip)) => (true, Some(self.active_ca_fps_locked(&inner)), ip),
                None => (false, None, None),
            }
        };
        if let Some(ip) = rem_ip { self.agent_pool.evict_ip(&ip); }
        if removed { self.sync_session_checkpoint_with_lock(session_id, &guard); }
        if let Some(f) = fps { self.certs.prune_unused_cas(&f); }
        removed
    }

    pub fn lookup_by_ip(&self, peer_ip: &str) -> Option<Arc<ProxySession>> {
        self.sessions.read().unwrap().by_ip.get(&normalize_ip(peer_ip)).filter(|s| !s.is_expired(now_unix_secs())).cloned()
    }

    pub fn is_session_still_active(&self, sess: &Arc<ProxySession>) -> bool {
        self.sessions.read().unwrap().by_id.get(&sess.session_id)
            .is_some_and(|cur| Arc::ptr_eq(cur, sess) && !sess.is_expired(now_unix_secs()))
    }

    /// The session that took this one's place (updated: a rule, a credential), for a connection of
    /// the same pod that stays open: what a new connection would get. None when there is none, or
    /// when it is another sandbox's or has another CA.
    pub fn successor(&self, old: &ProxySession) -> Option<Arc<ProxySession>> {
        let ca = |s: &ProxySession| s.edge.as_ref().map(|e| (e.ca_fp.clone(), e.ca_cert_pem.clone()));
        self.lookup_by_ip(&old.pod_ip).filter(|new| {
            new.session_id == old.session_id && new.pod_uid == old.pod_uid && new.pod_name == old.pod_name && ca(new) == ca(old)
        })
    }

    pub fn active_count(&self) -> usize {
        let now = now_unix_secs();
        self.sessions.read().unwrap().by_id.values().filter(|s| !s.is_expired(now)).count()
    }

    fn finish_eviction(&self, sids: &[String], ips: Vec<String>, active_fps: Option<HashSet<String>>) {
        for ip in ips { self.agent_pool.evict_ip(&ip); }
        for sid in sids { self.sync_session_checkpoint(sid); }
        if let Some(fps) = active_fps { self.certs.prune_unused_cas(&fps); }
    }

    pub fn reap_expired(&self) -> usize {
        let now = now_unix_secs();
        let (reaped, fps, ids, ips) = self.remove_matching(|_, s| s.is_expired(now), None);
        self.finish_eviction(&ids, ips, fps);
        if reaped > 0 { log_line(LOG_P, &format!("reaped {reaped} expired sessions")); }
        reaped
    }

    pub fn evict_for_pod_event(&self, event_type: &str, pod_name: &str, pod_uid: &str, pod_ip: &str, phase: &str) -> usize {
        let norm_ip = normalize_ip(pod_ip);
        let extra_ip = (event_type == "DELETED" && !norm_ip.is_empty()).then_some(norm_ip.as_str());
        let (evicted, fps, ids, ips) = self.remove_matching(|sid, s| {
            let hit = should_evict_session_for_pod_event(&s.pod_name, &s.pod_uid, &s.pod_ip, event_type, pod_name, pod_uid, &norm_ip, phase);
            if hit { log_line(LOG_P, &format!("pod-watch evicted session: {sid} event={event_type} phase={phase}")); }
            hit
        }, extra_ip);
        self.finish_eviction(&ids, ips, fps);
        evicted
    }

    pub fn reconcile_live_pods(&self, live_pods: &[(String, String, String)], listed_before: Option<Instant>) -> usize {
        let uids: HashSet<&str> = live_pods.iter().map(|(_, u, _)| u.as_str()).filter(|s| !s.is_empty()).collect();
        let names: HashSet<&str> = live_pods.iter().map(|(n, _, _)| n.as_str()).filter(|s| !s.is_empty()).collect();
        let ips: HashSet<String> = live_pods.iter().map(|(_, _, ip)| normalize_ip(ip)).filter(|s| !s.is_empty()).collect();
        let (evicted, fps, ids, ev_ips) = self.remove_matching(|sid, s| {
            if listed_before.zip(s.created_mono).is_some_and(|(b, c)| c > b) { return false; }
            let live = if !s.pod_uid.is_empty() { uids.contains(s.pod_uid.as_str()) }
                else if !s.pod_name.is_empty() { names.contains(s.pod_name.as_str()) }
                else if !s.pod_ip.is_empty() { ips.contains(s.pod_ip.as_str()) }
                else { false };
            if !live { log_line(LOG_P, &format!("pod-watch reconciled missing pod: {sid} {}", s.pod_name)); }
            !live
        }, None);
        self.finish_eviction(&ids, ev_ips, fps);
        evicted
    }

    fn remove_matching<F: Fn(&str, &ProxySession) -> bool>(&self, pred: F, extra_deleted_ip: Option<&str>) -> (usize, Option<HashSet<String>>, Vec<String>, Vec<String>) {
        let mut inner = self.sessions.write().unwrap();
        let ids: Vec<String> = inner.by_id.iter().filter(|(sid, s)| pred(sid, s)).map(|(sid, _)| sid.clone()).collect();
        let mut ips = Vec::with_capacity(ids.len() + 1);
        for sid in &ids {
            if let Some((_, Some(ip))) = inner.remove_id(sid) { ips.push(ip); }
        }
        if let Some(ip) = extra_deleted_ip.filter(|ip| !inner.by_ip.contains_key(*ip)) { ips.push(ip.to_string()); }
        let fps = (!ids.is_empty()).then(|| self.active_ca_fps_locked(&inner));
        (ids.len(), fps, ids, ips)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node_proxy::config::test_node_proxy_state;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn test_a_role_per_person_is_the_makers_with_the_session_identity() {
        let maker = crate::node_proxy::exchange::tests::jwt(json!({ "owner": "ada" }));
        let spec = |aws: Value, exchange: Option<Value>| {
            let mut edge = json!({ "intercept": ["amazonaws.com"], "aws": aws });
            if let Some(x) = exchange { edge["exchange"] = x; }
            serde_json::from_value::<RawEdge>(edge).unwrap()
        };
        let identity = json!({ "exchanges": [], "identityUrl": "https://control.example/v1/sandbox/identity-token", "token": maker });
        // With the session's identity and no exchange: the maker's own role, no provider identity.
        let e = EdgeConfig::from_raw(spec(json!({ "placeholderAkid": "AKIASBXSESSION000000", "rolePerPerson": "arn:aws:iam::123456789012:role/{person}-dev", "region": "us-west-2" }), Some(identity.clone())), "api", "/nonexistent", None).unwrap();
        assert!(e.aws_maker.is_some() && e.aws_creds.is_none());
        assert_eq!(e.aws_maker.as_ref().unwrap().role(), "arn:aws:iam::123456789012:role/ada-dev");
        assert_eq!(e.aws_maker.as_ref().unwrap().session_name(), "sbx-ada-api");
        assert!(e.exchanges.as_ref().is_some_and(|x| x.domains().next().is_none()), "an identity with no exchange intercepts nothing more");
        // Without an identity it is off, never the provider's identity in its place.
        let off = EdgeConfig::from_raw(spec(json!({ "rolePerPerson": "arn:aws:iam::123456789012:role/{person}-dev", "roleArn": "arn:aws:iam::123456789012:role/shared", "staticKeys": { "accessKeyId": "AKIDEXAMPLE", "secretAccessKey": "s" } }), None), "api", "/nonexistent", None).unwrap();
        assert!(off.aws_maker.is_none() && off.aws_creds.is_none());
        // A plain role is as before.
        let plain = EdgeConfig::from_raw(spec(json!({ "roleArn": "arn:aws:iam::123456789012:role/shared" }), Some(identity)), "api", "/nonexistent", None).unwrap();
        assert!(plain.aws_maker.is_none() && plain.aws_creds.is_some());
        assert!(EdgeConfig::from_raw(spec(json!({ "rolePerPerson": "arn:aws:iam::123456789012:role/shared" }), None), "api", "/nonexistent", None).is_err());
    }

    #[test]
    fn test_with_the_store_only_the_makers_github_token_is_used() {
        let spec = json!({
            "owner": "ada", "caCertPem": "", "caKeyPem": "", "intercept": ["amazonaws.com"],
            "github": { "domains": ["github.com"], "people": {} },
            "store": { "url": "http://cp.test/v1/sandbox/secrets", "token": "edge-tok", "names": ["sbx-github-ada", "sbx-github-bo", "p.ada.linear"],
                "headers": [{ "domain": "api.linear.app", "headers": { "Authorization": "Bearer $KEY" }, "secret": "p.ada.linear" }] },
        });
        let raw: RawEdge = serde_json::from_value(spec).unwrap();
        let edge = EdgeConfig::from_raw(raw, "api", "/nonexistent", None).unwrap();
        assert!(edge.is_intercepted("api.linear.app"));
        let st = edge.store.as_ref().unwrap();
        let f = |pairs: &[(&str, &str)]| pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect::<HashMap<_, _>>();
        st.held_for_test(HashMap::from([
            ("sbx-github-ada".to_string(), f(&[("SBX_GH_TOKEN_ADA", "github_pat_ada"), ("SBX_GH_LOGIN_ADA", "ada-gh")])),
            // Even were another's there, it is never used: the session acts as its maker only.
            ("sbx-github-bo".to_string(), f(&[("SBX_GH_TOKEN_BO", "github_pat_bo")])),
        ]));
        assert_eq!(edge.github_auth("Bearer sbx-gh-ada"), (Some("Bearer github_pat_ada".into()), Some("ada".into())));
        assert_eq!(edge.github_auth("Bearer sbx-gh-bo"), (None, Some("bo".into())));
    }

    #[test]
    fn test_eks_cluster_k8s_exclusion() {
        let edge = EdgeConfig::from_raw(serde_json::from_value(json!({ "intercept": ["amazonaws.com", "github.com"] })).unwrap(), "sbx-1", "/nonexistent", None).unwrap();
        for yes in ["sts.amazonaws.com.", "bucket.s3.us-west-2.amazonaws.com", "eks.us-west-2.amazonaws.com", "eks-fips.us-west-2.amazonaws.com", "oidc.eks.us-west-2.amazonaws.com", "eks.amazonaws.com", "noteks.amazonaws.com", "api.github.com"] {
            assert!(edge.is_intercepted(yes), "{yes}");
        }
        for no in ["131ef0b40f71f0a30f6d9c39080652de.gr7.us-west-2.eks.amazonaws.com", "131EF0B40F71F0A30F6D9C39080652DE.GR7.US-WEST-2.EKS.AMAZONAWS.COM.", "abcd1234.gr7.cn-north-1.eks.amazonaws.com.cn", "notamazonaws.com"] {
            assert!(!edge.is_intercepted(no), "{no}");
        }
    }

    #[test]
    fn test_sharded_checkpoint_roundtrip_and_patch() {
        let dir = std::env::temp_dir().join(format!("sbx-shard-ckpt-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let sf = dir.join("node-proxy.enc").to_string_lossy().to_string();
        let st1 = test_node_proxy_state(&dir, Some(sf.clone()), 19222, true, false);
        st1.upsert_session("s-one", &json!({ "podName": "pod-1", "podUid": "uid-1", "podIp": "10.77.1.11", "ttlSeconds": 3600, "edge": { "owner": "alice", "intercept": ["github.com"], "github": { "domains": ["api.github.com"], "people": { "alice": { "token": "ghp_alice", "login": "alice-gh" } } } } })).unwrap();
        st1.upsert_session("s-two", &json!({ "podName": "pod-2", "podUid": "uid-2", "podIp": "10.77.1.12", "ttlSeconds": 3600 })).unwrap();
        let (shard1, shard2) = (checkpoint_session_path(&sf, "s-one"), checkpoint_session_path(&sf, "s-two"));
        assert!(shard1.exists() && shard2.exists());
        assert_eq!(fs::metadata(&sf).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(&shard1).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(st1.delete_session("s-two") && !shard2.exists());

        let st2 = test_node_proxy_state(&dir, Some(sf), 19222, true, false);
        assert_eq!(st2.load_checkpoint(), 1);
        assert_eq!(st2.lookup_by_ip("10.77.1.11").unwrap().edge.as_ref().unwrap().github_auth("token sbx-gh-alice").0.as_deref(), Some("token ghp_alice"));
        // A visitor's placeholder: no token of theirs here (refused by the edge, NOT_YOUR_SANDBOX).
        assert_eq!(st2.lookup_by_ip("10.77.1.11").unwrap().edge.as_ref().unwrap().github_auth("token sbx-gh-bob"), (None, Some("bob".to_string())));
        assert!(st2.lookup_by_ip("10.77.1.12").is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_a_checkpoint_from_before_keeps_no_visitors_github_token() {
        let dir = std::env::temp_dir().join(format!("sbx-old-ckpt-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let sf = dir.join("node-proxy.enc").to_string_lossy().to_string();
        let st1 = test_node_proxy_state(&dir, Some(sf.clone()), 19222, true, false);
        let people = json!({ "alice": { "token": "ghp_alice", "login": "alice-gh" }, "bob": { "token": "ghp_bob", "login": "bob-gh" } });
        // As an older proxy left them: a visitor's token among the maker's, with or without an owner.
        st1.upsert_session("with-owner", &json!({ "podName": "p1", "podUid": "u1", "podIp": "10.77.6.1", "ttlSeconds": 3600, "edge": { "owner": "alice", "intercept": ["github.com"], "github": { "domains": ["api.github.com"], "people": people.clone() } } })).unwrap();
        st1.upsert_session("no-owner", &json!({ "podName": "p2", "podUid": "u2", "podIp": "10.77.6.2", "ttlSeconds": 3600, "edge": { "intercept": ["github.com"], "github": { "domains": ["api.github.com"], "people": people } } })).unwrap();
        let st2 = test_node_proxy_state(&dir, Some(sf), 19222, true, false);
        assert_eq!(st2.load_checkpoint(), 2);
        let one = st2.lookup_by_ip("10.77.6.1").unwrap();
        let e = one.edge.as_ref().unwrap();
        assert_eq!(e.github_auth("token sbx-gh-alice").0.as_deref(), Some("token ghp_alice"));
        assert_eq!(e.github_auth("token sbx-gh-bob"), (None, Some("bob".to_string())));
        // No owner named: whose sandbox it is can't be told, so no one's token is kept.
        let two = st2.lookup_by_ip("10.77.6.2").unwrap();
        assert!(two.edge.as_ref().unwrap().github_people.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_concurrent_per_sandbox_checkpoints() {
        let dir = std::env::temp_dir().join(format!("sbx-conc-ckpt-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let sf = dir.join("conc.enc").to_string_lossy().to_string();
        let st = test_node_proxy_state(&dir, Some(sf.clone()), 19222, true, false);
        let handles: Vec<_> = (0..16usize).map(|i| {
            let st_c = st.clone();
            std::thread::spawn(move || {
                let sid = format!("sess-{i}");
                st_c.upsert_session(&sid, &json!({ "podName": format!("pod-{i}"), "podUid": format!("uid-{i}"), "podIp": format!("10.77.5.{}", 10 + i), "ttlSeconds": 3600, "edge": { "owner": "bob", "intercept": ["github.com"], "github": { "domains": ["api.github.com"], "people": { "bob": { "token": format!("tok-{i}"), "login": "bob" } } } } })).unwrap();
                if i % 2 == 1 { assert!(st_c.delete_session(&sid)); }
            })
        }).collect();
        for h in handles { h.join().unwrap(); }
        assert_eq!(st.active_count(), 8);
        let st_reloaded = test_node_proxy_state(&dir, Some(sf.clone()), 19222, true, false);
        assert_eq!(st_reloaded.load_checkpoint(), 8);
        for i in 0..16usize {
            let (sid, ip) = (format!("sess-{i}"), format!("10.77.5.{}", 10 + i));
            let shard = checkpoint_session_path(&sf, &sid);
            if i % 2 == 0 {
                assert!(shard.exists());
                assert_eq!(st_reloaded.lookup_by_ip(&ip).unwrap().edge.as_ref().unwrap().github_auth("token sbx-gh-bob").0.as_deref(), Some(format!("token tok-{i}").as_str()));
            } else {
                assert!(!shard.exists() && st_reloaded.lookup_by_ip(&ip).is_none());
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_rebuilt_session_keeps_its_warm_exchange_tokens() {
        use crate::node_proxy::exchange::tests::{jwt, raw, stub};
        use std::sync::atomic::Ordering;
        let (base, count, _) = stub().await;
        let dir = std::env::temp_dir().join(format!("sbx-sess-carry-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let st = test_node_proxy_state(&dir, None, 19222, true, false);
        let r = raw(&base, "alex");
        let spec = |token: &str| json!({ "podName": "p", "podUid": "u", "podIp": "10.77.9.1", "ttlSeconds": 3600, "edge": { "intercept": [], "exchange": {
            "exchanges": serde_json::to_value(&r.exchanges.iter().map(|e| json!({ "id": e.id, "domains": e.domains, "tokenEndpoint": e.token_endpoint, "audience": e.audience })).collect::<Vec<_>>()).unwrap(),
            "identityUrl": r.identity_url, "token": token } } });
        let maker = r.token.clone();
        let put = |v: Value| { let st_c = st.clone(); tokio::task::spawn_blocking(move || st_c.upsert_session("s", &v)) };
        put(spec(&maker)).await.unwrap().unwrap();
        let get = |who: Option<&'static str>| {
            let sess = st.lookup_by_ip("10.77.9.1").unwrap();
            let x = sess.edge.as_ref().unwrap().exchanges.as_ref().unwrap();
            let spec = x.exchange_for("api.example.com").unwrap().clone();
            x.source(&spec, who).unwrap()
        };
        assert_eq!(get(None).get().await.unwrap(), "svc-id-alex-1");
        let before = count.load(Ordering::SeqCst);
        // The same session again, and again by bulk: nothing traded again.
        put(spec(&maker)).await.unwrap().unwrap();
        let mut one = spec(&maker);
        one["sessionId"] = json!("s");
        let st3 = st.clone();
        tokio::task::spawn_blocking(move || st3.bulk_sessions(&[one], false)).await.unwrap().unwrap();
        assert_eq!(get(None).get().await.unwrap(), "svc-id-alex-1");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert_eq!(count.load(Ordering::SeqCst), before);
        // A new maker edge token (a new boot): a new token.
        put(spec(&jwt(json!({ "owner": "alex", "use": "edge", "boot": 2 })))).await.unwrap().unwrap();
        assert_ne!(get(None).get().await.unwrap(), "svc-id-alex-1");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_delayed_deleted_uid_protection() {
        let dir = std::env::temp_dir().join(format!("sbx-sess-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let st = test_node_proxy_state(&dir, None, 19222, true, false);
        st.upsert_session("sbx-1-b2", &json!({ "podName": "sbx-1", "podUid": "uid-NEW", "podIp": "10.77.1.10", "ttlSeconds": 3600 })).unwrap();
        assert_eq!(st.evict_for_pod_event("DELETED", "sbx-1", "uid-OLD", "10.77.1.10", "Failed"), 0);
        assert_eq!(st.active_count(), 1);
        assert_eq!(st.evict_for_pod_event("DELETED", "sbx-1", "uid-NEW", "10.77.1.10", "Running"), 1);
        assert_eq!(st.active_count(), 0);
        let _ = fs::remove_dir_all(&dir);
    }
}
