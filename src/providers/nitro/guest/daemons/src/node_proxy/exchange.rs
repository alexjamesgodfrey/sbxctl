//! Other services' tokens for a sandbox, got by token exchange (RFC 8693), as the edge sidecar
//! does it elsewhere (sbxctl's src/plugins/aws/edge/edge.py, which this follows).
//!
//! For each exchange of a session the proxy asks the control plane for the sandbox's identity
//! token (with the sandbox's edge token, which the sandbox never sees), trades it at the
//! service's token endpoint, and puts the service's token in the exchange's header of every
//! request to its domains, in place of what the sandbox sent. Tokens are kept in memory only,
//! refreshed in the background at 80% of their life (the maker's), or on use once 80% has passed
//! (a person let in later, who may have gone), and never logged. A request whose header holds a
//! person's placeholder (an unsigned JWT, `<b64>.<b64>.placeholder`, whose `sbx_person` names
//! them) goes with that person's token, got with the edge token they were given when they
//! connected; anything else with the maker's.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock, RwLock, Weak};
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine as _};
use rustls::ClientConfig;
use serde::Deserialize;
use serde_json::Value;
use tokio::io::AsyncWriteExt;
use url::Url;

use crate::common::http::{build_tls_client_config, dial_upstream, format_http_head, parse_http_status_and_headers, read_http_head_bytes, stream_decoded_body, BodyReadError};
use crate::common::log_line;

const LOG_P: &str = "node-proxy";
const TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const JWT_TYPE: &str = "urn:ietf:params:oauth:token-type:jwt";
/// A request whose body is at most this is kept whole, so it can be sent again after a 401.
pub const MAX_RETRY_BODY: usize = 1 << 20;

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct ExchangeSpec {
    pub id: String,
    pub domains: Vec<String>,
    #[serde(rename = "tokenEndpoint")]
    pub token_endpoint: String,
    pub audience: String,
    #[serde(default)]
    pub header: Option<String>,
    #[serde(default)]
    pub format: Option<String>,
}

impl ExchangeSpec {
    pub fn header_name(&self) -> &str { self.header.as_deref().filter(|s| !s.is_empty()).unwrap_or("Authorization") }
    pub fn header_value(&self, token: &str) -> String {
        self.format.as_deref().filter(|s| !s.is_empty()).unwrap_or("Bearer {token}").replace("{token}", token)
    }
    fn matches(&self, host: &str) -> bool {
        let h = host.trim_end_matches('.').to_ascii_lowercase();
        self.domains.iter().any(|d| h == *d || h.ends_with(&format!(".{d}")))
    }
}

/// What a session spec says under `edge.exchange`.
#[derive(Default, Deserialize)]
#[serde(default)]
pub struct RawExchange {
    pub exchanges: Vec<ExchangeSpec>,
    #[serde(rename = "identityUrl")]
    pub identity_url: String,
    /// The maker's edge token: what the sandbox itself runs acts as them.
    pub token: String,
    /// Edge tokens of the people let in since, by person.
    pub people: HashMap<String, String>,
}

pub fn is_person_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty() && b.len() <= 64 && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b[1..].iter().all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-'))
}

fn b64json(part: &str) -> Option<serde_json::Map<String, Value>> {
    let bytes = B64URL.decode(part.trim_end_matches('=')).ok()?;
    match serde_json::from_slice::<Value>(&bytes).ok()? { Value::Object(m) => Some(m), _ => None }
}

/// The person a placeholder in a header names (its `sbx_person`), or None.
pub fn placeholder_person(value: &str) -> Option<String> {
    let v = value.trim_end();
    let rest = v.strip_suffix(".placeholder")?;
    let start = rest.rfind(char::is_whitespace).map_or(0, |i| i + 1);
    let (head, payload) = rest[start..].split_once('.')?;
    let ok = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !ok(head) || !ok(payload) { return None; }
    let person = b64json(payload)?.get("sbx_person")?.as_str()?.to_string();
    is_person_name(&person).then_some(person)
}

/// Whom an edge token acts for (its `owner`). Read, not checked: the control plane checks it.
pub fn token_owner(edge_token: &str) -> String {
    edge_token.split('.').nth(1).and_then(b64json).and_then(|m| m.get("owner").and_then(Value::as_str).map(str::to_string)).unwrap_or_default()
}

/// What a failed answer says, without anything that could be a token: its error fields only.
pub(crate) fn why(status: u16, body: &[u8]) -> String {
    let Ok(Value::Object(m)) = serde_json::from_slice::<Value>(body) else { return format!("HTTP {status}") };
    let said: Vec<String> = ["error", "error_description"].iter()
        .filter_map(|k| m.get(*k).and_then(Value::as_str).map(|s| s.chars().take(200).collect())).collect();
    if said.is_empty() { format!("HTTP {status}") } else { format!("HTTP {status}: {}", said.join(" ")) }
}

fn tls() -> &'static Arc<ClientConfig> {
    static TLS: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    TLS.get_or_init(|| Arc::new(build_tls_client_config(None, false).expect("TLS client config")))
}

/// One POST, its answer's status and body (at most 1 MiB).
pub(crate) async fn post(url: &str, headers: &[(&str, &str)], body: &[u8]) -> Result<(u16, Vec<u8>), String> {
    let parsed = Url::parse(url).map_err(|e| format!("bad URL {url}: {e}"))?;
    let scheme = parsed.scheme();
    if scheme != "https" && scheme != "http" { return Err(format!("unsupported URL scheme {scheme}")); }
    let host = parsed.host_str().ok_or("URL has no host")?.to_string();
    let port = parsed.port_or_known_default().ok_or("URL has no port")?;
    let mut path = if parsed.path().is_empty() { "/" } else { parsed.path() }.to_string();
    if let Some(q) = parsed.query() { path.push('?'); path.push_str(q); }
    let host_hdr = if parsed.port().is_none() { host.clone() } else { format!("{host}:{port}") };
    let len = body.len().to_string();
    let mut all: Vec<(&str, &str)> = vec![("Host", &host_hdr), ("Content-Length", &len), ("Connection", "close"), ("User-Agent", "sbx-edge/1")];
    all.extend_from_slice(headers);
    let head = format_http_head(&format!("POST {path} HTTP/1.1"), &all);
    let io_to = Duration::from_secs(20);
    let mut stream = dial_upstream(&host, port, None, (scheme == "https").then(|| (tls(), host.as_str())), io_to, &host).await?;
    tokio::time::timeout(io_to, async { stream.write_all(&head).await?; stream.write_all(body).await?; stream.flush().await })
        .await.map_err(|_| format!("{host}: write timed out"))?.map_err(|e| format!("{host}: {e}"))?;
    let mut buf = Vec::with_capacity(4096);
    let he = read_http_head_bytes(&mut stream, &mut buf, 65536, Some(io_to)).await.map_err(|e| format!("{host}: {e}"))?;
    let resp = parse_http_status_and_headers(&buf[..he]).map_err(|e| format!("{host}: {e}"))?;
    buf.drain(..he);
    let mut out = Vec::new();
    stream_decoded_body(&mut stream, &mut buf, resp.has_chunked, resp.content_length, Some(1 << 20), 8192, Some(io_to), true, |c, _| {
        out.extend_from_slice(c); Ok::<(), BodyReadError>(())
    }).await.map_err(|e| format!("{host}: {}", e.into_string()))?;
    Ok((resp.status, out))
}

#[derive(Default, Clone)]
struct Held { token: Option<String>, expires_at: Option<Instant>, refresh_at: Option<Instant>, margin: Duration }

/// Where a source's edge token comes from: the maker's, fixed, or a person's, which a new
/// connection replaces.
enum EdgeTokenOf { Fixed(String), Person(Arc<RwLock<HashMap<String, String>>>) }

/// One exchange's token for one person.
pub struct TokenSource {
    pub spec: Arc<ExchangeSpec>,
    identity_url: String,
    edge_token: EdgeTokenOf,
    pub person: String,
    lazy: bool,
    held: StdMutex<Held>,
    fetching: tokio::sync::Mutex<()>,
    /** A task keeps it fresh (keep_fresh): one, however many sessions it has served. */
    refreshing: AtomicBool,
}

impl TokenSource {
    fn good(&self) -> Option<String> {
        let h = self.held.lock().unwrap();
        let until = if self.lazy { h.refresh_at } else { h.expires_at.map(|e| e - h.margin) };
        h.token.clone().filter(|_| until.is_some_and(|u| Instant::now() < u))
    }

    fn refresh_at(&self) -> Option<Instant> { self.held.lock().unwrap().refresh_at }

    fn edge_token(&self) -> Result<String, String> {
        match &self.edge_token {
            EdgeTokenOf::Fixed(t) => Ok(t.clone()),
            EdgeTokenOf::Person(people) => people.read().unwrap().get(&self.person).cloned().filter(|t| !t.is_empty())
                .ok_or_else(|| format!("{} has no edge token here", self.person)),
        }
    }

    async fn fetch(&self) -> Result<String, String> {
        let edge_token = self.edge_token()?;
        let ask = serde_json::to_vec(&serde_json::json!({ "audience": self.spec.audience })).unwrap();
        let bearer = format!("Bearer {edge_token}");
        let (status, body) = post(&self.identity_url, &[("Content-Type", "application/json"), ("Authorization", &bearer)], &ask).await
            .map_err(|e| format!("the control plane gave no identity token ({e})"))?;
        if status != 200 { return Err(format!("the control plane gave no identity token ({})", why(status, &body))); }
        let identity = serde_json::from_slice::<Value>(&body).ok().and_then(|v| v.get("token").and_then(Value::as_str).map(str::to_string))
            .ok_or("the control plane gave no identity token (no token in its answer)")?;
        let form = form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", TOKEN_EXCHANGE).append_pair("subject_token", &identity).append_pair("subject_token_type", JWT_TYPE).finish();
        let endpoint = &self.spec.token_endpoint;
        let (status, body) = post(endpoint, &[("Content-Type", "application/x-www-form-urlencoded"), ("Accept", "application/json")], form.as_bytes()).await
            .map_err(|e| format!("{endpoint} refused the exchange ({e})"))?;
        if status != 200 { return Err(format!("{endpoint} refused the exchange ({})", why(status, &body))); }
        let answer: Value = serde_json::from_slice(&body).map_err(|_| format!("{endpoint} answered with no access_token"))?;
        let token = answer.get("access_token").and_then(Value::as_str).filter(|s| !s.is_empty())
            .ok_or_else(|| format!("{endpoint} answered with no access_token"))?.to_string();
        let life = answer.get("expires_in").and_then(Value::as_f64).filter(|v| v.is_finite() && *v > 0.0).unwrap_or(300.0);
        let now = Instant::now();
        {
            let mut h = self.held.lock().unwrap();
            h.token = Some(token.clone());
            h.expires_at = Some(now + Duration::from_secs_f64(life));
            h.refresh_at = Some(now + Duration::from_secs_f64(life * 0.8));
            h.margin = Duration::from_secs_f64((life * 0.1).min(15.0));
        }
        log_line(LOG_P, &format!("exchange {}: token for {} for {}s", self.spec.id, if self.person.is_empty() { "the maker" } else { &self.person }, life as u64));
        Ok(token)
    }

    /// The token, got now when there is none good.
    pub async fn get(&self) -> Result<String, String> {
        if let Some(t) = self.good() { return Ok(t); }
        let _g = self.fetching.lock().await;
        if let Some(t) = self.good() { return Ok(t); }
        self.fetch().await
    }

    /// A new token, unless another was got since `stale` was handed out.
    pub async fn renew(&self, stale: Option<&str>) -> Result<String, String> {
        let _g = self.fetching.lock().await;
        if let (Some(s), Some(t)) = (stale, self.good()) { if t != s { return Ok(t); } }
        self.fetch().await
    }
}

/// Get the token now (the edge starts warm), then again at 80% of each one's life, until the
/// session it belongs to is gone.
fn keep_fresh(source: &Arc<TokenSource>) {
    let Ok(rt) = tokio::runtime::Handle::try_current() else { return };
    if source.refreshing.swap(true, AtomicOrdering::SeqCst) { return; }
    let weak: Weak<TokenSource> = Arc::downgrade(source);
    rt.spawn(async move {
        let mut backoff = 2.0f64;
        loop {
            let Some(src) = weak.upgrade() else { return };
            let wait = src.refresh_at().map_or(Duration::ZERO, |r| r.saturating_duration_since(Instant::now()));
            if !wait.is_zero() {
                drop(src);
                tokio::time::sleep(wait.min(Duration::from_secs(60))).await;
                continue;
            }
            match src.renew(None).await {
                Ok(_) => backoff = 2.0,
                Err(e) => {
                    log_line(LOG_P, &format!("exchange {}: {e} (again in {}s)", src.spec.id, backoff as u64));
                    drop(src);
                    tokio::time::sleep(Duration::from_secs_f64(backoff)).await;
                    backoff = (backoff * 2.0).min(60.0);
                }
            }
        }
    });
}

/// A person with no edge token here: they have not connected to this sandbox.
#[derive(Debug)]
pub struct NoIdentity(pub String);

/// Every exchange's tokens for one session, one source per (exchange, person).
pub struct Exchanges {
    specs: Vec<Arc<ExchangeSpec>>,
    identity_url: String,
    owner: String,
    /// The maker's edge token, also what a role per person (aws_people.rs) is assumed with.
    maker_token: String,
    pub people: Arc<RwLock<HashMap<String, String>>>,
    sources: StdMutex<HashMap<(String, String), Arc<TokenSource>>>,
}

impl Exchanges {
    pub fn from_raw(raw: RawExchange) -> Result<Option<Self>, String> {
        let mut specs = Vec::new();
        for mut s in raw.exchanges {
            s.domains = s.domains.into_iter().map(|d| d.trim().to_ascii_lowercase().trim_matches('.').to_string()).filter(|d| !d.is_empty()).collect();
            if s.id.is_empty() || s.domains.is_empty() || s.token_endpoint.is_empty() || s.audience.is_empty() {
                return Err(format!("edge exchange {:?} needs an id, domains, a tokenEndpoint and an audience", s.id));
            }
            if let Some(h) = s.header.as_deref() { if !crate::common::is_valid_header_name(h) { return Err(format!("edge exchange {}: bad header {h:?}", s.id)); } }
            specs.push(Arc::new(s));
        }
        let (url, token) = (raw.identity_url.trim().to_string(), raw.token.trim().to_string());
        if url.is_empty() || token.is_empty() {
            if !specs.is_empty() {
                log_line(LOG_P, &format!("exchanges {} are off: no identityUrl or token", specs.iter().map(|s| s.id.as_str()).collect::<Vec<_>>().join(",")));
            }
            return Ok(None);
        }
        // With no exchange it is still the session's identity: a role per person is assumed with it.
        let people: HashMap<String, String> = raw.people.into_iter().filter(|(p, t)| is_person_name(p) && !t.trim().is_empty()).map(|(p, t)| (p, t.trim().to_string())).collect();
        let owner = token_owner(&token);
        let sources: HashMap<(String, String), Arc<TokenSource>> = specs.iter().map(|s| ((s.id.clone(), owner.clone()), Arc::new(TokenSource {
            spec: s.clone(), identity_url: url.clone(), edge_token: EdgeTokenOf::Fixed(token.clone()), person: owner.clone(), lazy: false,
            held: StdMutex::new(Held::default()), fetching: tokio::sync::Mutex::new(()), refreshing: AtomicBool::new(false),
        }))).collect();
        Ok(Some(Self { specs, identity_url: url, owner, maker_token: token, people: Arc::new(RwLock::new(people)), sources: StdMutex::new(sources) }))
    }

    /// Start keeping the maker's tokens fresh (when there is a runtime to do it on).
    pub fn start(&self) {
        for s in self.sources.lock().unwrap().values() { keep_fresh(s); }
    }

    /// Take over the tokens of the same session as it was before (a PUT again, a bulk resync, a
    /// restart's checkpoint, which rebuild it): each source whose exchange, identity URL and edge
    /// token are unchanged is the old one, warm and still kept fresh by its task, so the node does
    /// not trade every token again. Returns how many were carried over.
    pub fn carry_from(&self, old: &Exchanges) -> usize {
        if self.identity_url != old.identity_url || self.owner != old.owner { return 0; }
        let (old_sources, old_people, new_people) = (old.sources.lock().unwrap(), old.people.read().unwrap(), self.people.read().unwrap());
        let mut sources = self.sources.lock().unwrap();
        let mut carried = 0;
        for ((id, person), src) in old_sources.iter() {
            let Some(spec) = self.specs.iter().find(|s| &s.id == id) else { continue };
            if **spec != *src.spec { continue; }
            let same_token = match (&src.edge_token, person == &self.owner) {
                (EdgeTokenOf::Fixed(t), true) => sources.get(&(id.clone(), person.clone())).is_some_and(|mine| matches!(&mine.edge_token, EdgeTokenOf::Fixed(n) if n == t)),
                (EdgeTokenOf::Person(_), false) => old_people.get(person).is_some() && old_people.get(person) == new_people.get(person),
                _ => false,
            };
            if !same_token { continue; }
            let adopted = if let EdgeTokenOf::Person(_) = src.edge_token {
                // Reads its person's edge token from this session's people from now on.
                Arc::new(TokenSource {
                    spec: spec.clone(), identity_url: self.identity_url.clone(), edge_token: EdgeTokenOf::Person(self.people.clone()), person: person.clone(), lazy: true,
                    held: StdMutex::new(src.held.lock().unwrap().clone()), fetching: tokio::sync::Mutex::new(()), refreshing: AtomicBool::new(false),
                })
            } else { src.clone() };
            sources.insert((id.clone(), person.clone()), adopted);
            carried += 1;
        }
        carried
    }

    /// Where the session's identity is asked for, whose it is, and the maker's edge token.
    pub fn identity(&self) -> (&str, &str, &str) { (&self.identity_url, &self.owner, &self.maker_token) }

    pub fn domains(&self) -> impl Iterator<Item = &String> { self.specs.iter().flat_map(|s| s.domains.iter()) }

    pub fn exchange_for(&self, host: &str) -> Option<&Arc<ExchangeSpec>> { self.specs.iter().find(|s| s.matches(host)) }

    /// The source for `person` (the maker's when None or the maker). NoIdentity when that person
    /// has no edge token here.
    pub fn source(&self, spec: &Arc<ExchangeSpec>, person: Option<&str>) -> Result<Arc<TokenSource>, NoIdentity> {
        let mut sources = self.sources.lock().unwrap();
        let who = match person { Some(p) if p != self.owner => p.to_string(), _ => return Ok(sources[&(spec.id.clone(), self.owner.clone())].clone()) };
        if !self.people.read().unwrap().get(&who).is_some_and(|t| !t.is_empty()) { return Err(NoIdentity(who)); }
        Ok(sources.entry((spec.id.clone(), who.clone())).or_insert_with(|| Arc::new(TokenSource {
            spec: spec.clone(), identity_url: self.identity_url.clone(), edge_token: EdgeTokenOf::Person(self.people.clone()), person: who, lazy: true,
            held: StdMutex::new(Held::default()), fetching: tokio::sync::Mutex::new(()), refreshing: AtomicBool::new(false),
        })).clone())
    }

    /// A person let in (their edge token), or let go (None).
    pub fn set_person(&self, person: &str, edge_token: Option<&str>) {
        {
            let mut people = self.people.write().unwrap();
            match edge_token.map(str::trim).filter(|t| !t.is_empty()) {
                Some(t) => { people.insert(person.into(), t.into()); }
                None => { people.remove(person); }
            }
        }
        // A token got with an edge token that has changed is not kept.
        self.sources.lock().unwrap().retain(|(_, p), _| p != person || *p == self.owner);
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    pub fn jwt(claims: Value) -> String {
        format!("{}.{}.sig", B64URL.encode(br#"{"alg":"none"}"#), B64URL.encode(serde_json::to_vec(&claims).unwrap()))
    }

    pub fn placeholder(person: &str) -> String {
        format!("{}.{}.placeholder", B64URL.encode(br#"{"alg":"none"}"#), B64URL.encode(serde_json::to_vec(&serde_json::json!({ "sbx_person": person })).unwrap()))
    }

    #[test]
    fn test_placeholder_and_owner() {
        assert_eq!(placeholder_person(&format!("Bearer {}", placeholder("alex"))).as_deref(), Some("alex"));
        assert_eq!(placeholder_person(&placeholder("bo")).as_deref(), Some("bo"));
        assert_eq!(placeholder_person(&format!("Bearer {}", placeholder("Not Ok"))), None);
        assert_eq!(placeholder_person("Bearer real-token"), None);
        assert_eq!(placeholder_person("Bearer a.b.c"), None);
        assert_eq!(token_owner(&jwt(serde_json::json!({ "owner": "alex" }))), "alex");
        assert_eq!(token_owner("junk"), "");
        assert_eq!(why(400, br#"{"error":"invalid_grant","error_description":"no delegation","access_token":"x"}"#), "HTTP 400: invalid_grant no delegation");
        assert_eq!(why(500, b"<html>"), "HTTP 500");
    }

    /// A stub of the control plane's identity route and a service's token endpoint, on one port.
    pub async fn stub() -> (String, Arc<AtomicUsize>, Arc<StdMutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let (count, seen) = (Arc::new(AtomicUsize::new(0)), Arc::new(StdMutex::new(Vec::new())));
        let (c2, s2) = (count.clone(), seen.clone());
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { return };
                let (c3, s3) = (c2.clone(), s2.clone());
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    loop {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 { break; }
                        buf.extend_from_slice(&tmp[..n]);
                        let text = String::from_utf8_lossy(&buf).to_string();
                        if let Some(he) = text.find("\r\n\r\n") {
                            let cl = text[..he].lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0))).unwrap_or(0);
                            if buf.len() >= he + 4 + cl { break; }
                        }
                    }
                    let text = String::from_utf8_lossy(&buf).to_string();
                    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
                    let path = head.split_whitespace().nth(1).unwrap_or("").to_string();
                    let auth = head.lines().find_map(|l| l.strip_prefix("Authorization: ").or_else(|| l.strip_prefix("authorization: "))).unwrap_or("").to_string();
                    s3.lock().unwrap().push(format!("{path} {auth} {body}"));
                    let (status, answer) = if path == "/identity" {
                        let owner = auth.strip_prefix("Bearer ").map(token_owner).unwrap_or_default();
                        if owner == "nobody" { (401, r#"{"error":"bad edge token"}"#.to_string()) } else { (200, format!(r#"{{"token":"id-{owner}"}}"#)) }
                    } else if path == "/token" {
                        let n = c3.fetch_add(1, Ordering::SeqCst) + 1;
                        let subject = body.split('&').find_map(|kv| kv.strip_prefix("subject_token=")).unwrap_or("").to_string();
                        if subject == "id-denied" { (400, r#"{"error":"invalid_grant","error_description":"no delegation covers this subject"}"#.to_string()) }
                        else { (200, format!(r#"{{"access_token":"svc-{subject}-{n}","expires_in":900}}"#)) }
                    } else { (404, "{}".to_string()) };
                    let resp = format!("HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}", answer.len());
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        (base, count, seen)
    }

    pub fn raw(base: &str, owner: &str, people: &[(&str, &str)]) -> RawExchange {
        RawExchange {
            exchanges: vec![ExchangeSpec { id: "svc".into(), domains: vec!["api.example.com".into()], token_endpoint: format!("{base}/token"), audience: "https://example.com".into(), header: None, format: None }],
            identity_url: format!("{base}/identity"),
            token: jwt(serde_json::json!({ "owner": owner, "use": "edge" })),
            people: people.iter().map(|(p, o)| (p.to_string(), jwt(serde_json::json!({ "owner": o })))).collect(),
        }
    }

    #[tokio::test]
    async fn test_exchange_cache_people_and_errors() {
        let (base, count, seen) = stub().await;
        let ex = Exchanges::from_raw(raw(&base, "alex", &[("bo", "bo")])).unwrap().unwrap();
        let spec = ex.exchange_for("API.example.com.").unwrap().clone();
        assert!(ex.exchange_for("example.org").is_none());
        let maker = ex.source(&spec, None).unwrap();
        assert_eq!(maker.get().await.unwrap(), "svc-id-alex-1");
        // Cached: no second exchange.
        assert_eq!(maker.get().await.unwrap(), "svc-id-alex-1");
        assert_eq!(count.load(Ordering::SeqCst), 1);
        // The maker named in a placeholder is the maker.
        assert!(Arc::ptr_eq(&ex.source(&spec, Some("alex")).unwrap(), &maker));
        // Another person, with their own edge token.
        let bo = ex.source(&spec, Some("bo")).unwrap();
        assert_eq!(bo.get().await.unwrap(), "svc-id-bo-2");
        assert!(seen.lock().unwrap().iter().any(|l| l.starts_with("/identity Bearer ") && l.contains(r#"{"audience":"https://example.com"}"#)));
        // Someone not let in.
        assert!(matches!(ex.source(&spec, Some("cy")), Err(NoIdentity(p)) if p == "cy"));
        ex.set_person("cy", Some(&jwt(serde_json::json!({ "owner": "denied" }))));
        let cy = ex.source(&spec, Some("cy")).unwrap();
        let err = cy.get().await.unwrap_err();
        assert!(err.contains("refused the exchange (HTTP 400: invalid_grant no delegation covers this subject)"), "{err}");
        ex.set_person("cy", None);
        assert!(ex.source(&spec, Some("cy")).is_err());
        // Renew after a 401 gets a new one; a renew of a token already replaced does not.
        let fresh = maker.renew(Some("svc-id-alex-1")).await.unwrap();
        assert_eq!(fresh, "svc-id-alex-4");
        assert_eq!(maker.renew(Some("svc-id-alex-1")).await.unwrap(), fresh);
        // An edge token the control plane refuses.
        let bad = Exchanges::from_raw(raw(&base, "nobody", &[])).unwrap().unwrap();
        let e = bad.source(&bad.exchange_for("api.example.com").unwrap().clone(), None).unwrap().get().await.unwrap_err();
        assert_eq!(e, "the control plane gave no identity token (HTTP 401: bad edge token)");
    }

    #[tokio::test]
    async fn test_keep_fresh_warms_the_maker() {
        let (base, count, _) = stub().await;
        let ex = Exchanges::from_raw(raw(&base, "alex", &[])).unwrap().unwrap();
        ex.start();
        for _ in 0..100 { if count.load(Ordering::SeqCst) > 0 { break; } tokio::time::sleep(Duration::from_millis(20)).await; }
        assert_eq!(count.load(Ordering::SeqCst), 1);
        let spec = ex.exchange_for("api.example.com").unwrap().clone();
        assert_eq!(ex.source(&spec, None).unwrap().get().await.unwrap(), "svc-id-alex-1");
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn test_off_without_identity() {
        let mut r = raw("http://127.0.0.1:1", "alex", &[]);
        r.identity_url = String::new();
        assert!(Exchanges::from_raw(r).unwrap().is_none());
        let mut r = raw("http://127.0.0.1:1", "alex", &[]);
        r.exchanges[0].audience = String::new();
        assert!(Exchanges::from_raw(r).is_err());
    }
}
