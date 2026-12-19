//! Other services' tokens for a sandbox, got by token exchange (RFC 8693), as the edge sidecar
//! does it elsewhere (sbxctl's src/plugins/aws/edge/edge.py, which this follows).
//!
//! For each exchange of a session the proxy asks the control plane for the sandbox's identity
//! token (with the sandbox's edge token, which the sandbox never sees), trades it at the
//! service's token endpoint, and puts the service's token in the exchange's header of every
//! request to its domains, in place of what the sandbox sent. Tokens are kept in memory only,
//! refreshed in the background at 80% of their life, and never logged. A sandbox acts as its
//! maker only (everyone in it has sudo): a request whose header holds a placeholder (an unsigned
//! JWT, `<b64>.<b64>.placeholder`) naming anyone else in its `sbx_person` is refused.
//!
//! An exchange may name a `resource` (RFC 8693's, sent with the exchange) and a `basicUser`, for a
//! service that takes the token as a Basic password too (GitHub from an identity broker): only a
//! request whose Authorization holds a placeholder (`sbx-gh-<account>`, or an unsigned JWT one)
//! gets the token, as Basic <basicUser>:<token> when it sent Basic and with the scheme it sent
//! otherwise; anything else goes as it was. A refusal by the service (a 4xx) is the person's to act
//! on: the sandbox is told what it said (403), and the background refresh asks less often.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL}, Engine as _};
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

/// What this node proxy's exchanges can do beyond the first ones, as `/admin/health` and a session
/// PUT answer say (`features`): sbxctl hands an exchange that needs one only to a node proxy that
/// says it. An older one, which would drop the field and act on the exchange without it, is refused.
pub const FEATURES: &[&str] = &["exchange.resource", "exchange.basicUser", "exchange.strict"];

/// Unknown fields are refused (`exchange.strict`): a field this proxy does not know is never dropped
/// silently, so the session is refused rather than run without it.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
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
    /// Sent as RFC 8693's `resource`: which of the service's tokens.
    #[serde(default)]
    pub resource: Option<String>,
    /// With it, a placeholder sent as Basic is rebuilt as Basic <basicUser>:<token>, one sent with
    /// another scheme keeps it, and a request with no placeholder goes as it was.
    #[serde(default, rename = "basicUser")]
    pub basic_user: Option<String>,
}

/// After a refusal by the service, how long the background refresh waits at most before asking
/// again: a person who hasn't linked their account doesn't make every sandbox ask each minute. A
/// request asks again once REFUSAL has passed.
const REFUSED_BACKOFF_MAX: f64 = 300.0;

/// How soon after a 401 made the proxy get a new token another 401 may: a service that keeps
/// refusing does not make every request trade the identity again.
pub const RENEW_AFTER_401: Duration = Duration::from_secs(30);

/// Why there is no token: `refused` when the service said no (a 4xx: the person's to act on).
#[derive(Clone, Debug, PartialEq)]
pub struct ExchangeError { pub why: String, pub refused: bool }

impl std::fmt::Display for ExchangeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(&self.why) }
}

impl From<String> for ExchangeError {
    fn from(why: String) -> Self { Self { why, refused: false } }
}
impl From<&str> for ExchangeError {
    fn from(why: &str) -> Self { Self { why: why.to_string(), refused: false } }
}

impl ExchangeSpec {
    pub fn header_name(&self) -> &str { self.header.as_deref().filter(|s| !s.is_empty()).unwrap_or("Authorization") }
    /// The header for this token: as the sandbox sent its placeholder (`form`, with basicUser),
    /// else the exchange's format.
    pub fn header_value(&self, token: &str, form: Option<&str>) -> String {
        if let (Some(user), Some(form)) = (self.basic_user.as_deref().filter(|s| !s.is_empty()), form) {
            if form.eq_ignore_ascii_case("basic") { return format!("Basic {}", B64.encode(format!("{user}:{token}"))); }
            return format!("{form} {token}");
        }
        self.format.as_deref().filter(|s| !s.is_empty()).unwrap_or("Bearer {token}").replace("{token}", token)
    }
    fn matches(&self, host: &str) -> bool {
        let h = host.trim_end_matches('.').to_ascii_lowercase();
        self.domains.iter().any(|d| h == *d || h.ends_with(&format!(".{d}")))
    }
}

/// What a session spec says under `edge.exchange`.
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RawExchange {
    pub exchanges: Vec<ExchangeSpec>,
    #[serde(rename = "identityUrl")]
    pub identity_url: String,
    /// The maker's edge token: what the sandbox acts as.
    pub token: String,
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

/// For an exchange with basicUser: how the sandbox sent a placeholder in Authorization ("Basic",
/// or the word before a token: "token", "Bearer") and whose it is (None for an unsigned JWT one
/// naming no one). None when it sent no placeholder.
pub fn placeholder_auth(value: &str) -> Option<(String, Option<String>)> {
    let (scheme, rest) = value.trim().split_once(' ')?;
    let rest = rest.trim();
    if scheme.is_empty() || rest.is_empty() { return None; }
    let gh = |s: &str| crate::node_proxy::session::parse_gh_person(s).map(str::to_string);
    if scheme.eq_ignore_ascii_case("basic") {
        let dec = String::from_utf8(B64.decode(rest).ok()?).ok()?;
        let (user, pass) = dec.split_once(':').unwrap_or((&dec, ""));
        if let Some(p) = gh(pass).or_else(|| gh(user)) { return Some(("Basic".into(), Some(p))); }
        if pass.ends_with(".placeholder") && !pass.contains(char::is_whitespace) {
            return Some(("Basic".into(), placeholder_person(pass)));
        }
        return None;
    }
    if let Some(p) = gh(rest) { return Some((scheme.to_string(), Some(p))); }
    if rest.ends_with(".placeholder") && !rest.contains(char::is_whitespace) && rest.split('.').count() == 3 {
        return Some((scheme.to_string(), placeholder_person(rest)));
    }
    None
}

/// Whom an edge token acts for (its `owner`). Read, not checked: the control plane checks it.
pub fn token_owner(edge_token: &str) -> String {
    edge_token.split('.').nth(1).and_then(b64json).and_then(|m| m.get("owner").and_then(Value::as_str).map(str::to_string)).unwrap_or_default()
}

/// What a failed answer says, without anything that could be a token: its error fields only.
pub(crate) fn why(status: u16, body: &[u8]) -> String {
    let Ok(Value::Object(m)) = serde_json::from_slice::<Value>(body) else { return format!("HTTP {status}") };
    let said: Vec<String> = ["error", "error_description"].iter()
        .filter_map(|k| m.get(*k).and_then(Value::as_str).map(|s| s.chars().take(500).collect())).collect();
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

/// One exchange's token, the maker's.
pub struct TokenSource {
    pub spec: Arc<ExchangeSpec>,
    identity_url: String,
    edge_token: String,
    held: StdMutex<Held>,
    /// The last refusal: until when, and why.
    refused: StdMutex<Option<(Instant, ExchangeError)>>,
    fetching: tokio::sync::Mutex<()>,
    /** A task keeps it fresh (keep_fresh): one, however many sessions it has served. */
    refreshing: AtomicBool,
    /// When a 401 last made it get a new token.
    renewed_for_401: StdMutex<Option<Instant>>,
}

impl TokenSource {
    fn good(&self) -> Option<String> {
        let h = self.held.lock().unwrap();
        h.token.clone().filter(|_| h.expires_at.is_some_and(|e| Instant::now() < e - h.margin))
    }

    fn refresh_at(&self) -> Option<Instant> { self.held.lock().unwrap().refresh_at }

    async fn fetch(&self) -> Result<String, ExchangeError> {
        let ask = serde_json::to_vec(&serde_json::json!({ "audience": self.spec.audience })).unwrap();
        let bearer = format!("Bearer {}", self.edge_token);
        let (status, body) = post(&self.identity_url, &[("Content-Type", "application/json"), ("Authorization", &bearer)], &ask).await
            .map_err(|e| format!("the control plane gave no identity token ({e})"))?;
        if status != 200 { return Err(format!("the control plane gave no identity token ({})", why(status, &body)).into()); }
        let identity = serde_json::from_slice::<Value>(&body).ok().and_then(|v| v.get("token").and_then(Value::as_str).map(str::to_string))
            .ok_or("the control plane gave no identity token (no token in its answer)")?;
        let form = {
            let mut f = form_urlencoded::Serializer::new(String::new());
            f.append_pair("grant_type", TOKEN_EXCHANGE).append_pair("subject_token", &identity).append_pair("subject_token_type", JWT_TYPE);
            if let Some(r) = self.spec.resource.as_deref().filter(|s| !s.is_empty()) { f.append_pair("resource", r); }
            f.finish()
        };
        let endpoint = &self.spec.token_endpoint;
        let (status, body) = post(endpoint, &[("Content-Type", "application/x-www-form-urlencoded"), ("Accept", "application/json")], form.as_bytes()).await
            .map_err(|e| format!("{endpoint} refused the exchange ({e})"))?;
        if status != 200 {
            return Err(ExchangeError { why: format!("{endpoint} refused the exchange ({})", why(status, &body)), refused: (400..500).contains(&status) });
        }
        let answer: Value = serde_json::from_slice(&body).map_err(|_| format!("{endpoint} answered with no access_token"))?;
        let token = answer.get("access_token").and_then(Value::as_str).filter(|s| !s.is_empty())
            .filter(|s| !s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0))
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
        log_line(LOG_P, &format!("exchange {}: token for the maker for {}s", self.spec.id, life as u64));
        Ok(token)
    }

    /// The token, got now when there is none good. A refusal is remembered (REFUSAL), so every
    /// request doesn't ask again.
    pub async fn get(&self) -> Result<String, ExchangeError> {
        if let Some(t) = self.good() { return Ok(t); }
        let _g = self.fetching.lock().await;
        if let Some(t) = self.good() { return Ok(t); }
        if let Some((until, why)) = self.refused.lock().unwrap().as_ref() {
            if Instant::now() < *until { return Err(why.clone()); }
        }
        match self.fetch().await {
            Ok(t) => { *self.refused.lock().unwrap() = None; Ok(t) }
            Err(e) => {
                *self.refused.lock().unwrap() = Some((Instant::now() + crate::node_proxy::aws_maker::REFUSAL, e.clone()));
                Err(e)
            }
        }
    }

    /// A new token, unless another was got since `stale` was handed out; with no `stale` (the
    /// background refresh), unless the one held is not yet due (another got it meanwhile).
    ///
    /// After a 401 (`stale`): a refusal still remembered is that refusal, a token got for a 401
    /// moments ago (RENEW_AFTER_401) is not got again, and a new one that is the same as `stale`
    /// is no new token: each an error, so the request is not sent again.
    pub async fn renew(&self, stale: Option<&str>) -> Result<String, ExchangeError> {
        let _g = self.fetching.lock().await;
        if let (Some(s), Some(t)) = (stale, self.good()) { if t != s { return Ok(t); } }
        if stale.is_none() {
            if let (Some(t), Some(r)) = (self.good(), self.refresh_at()) { if Instant::now() < r { return Ok(t); } }
        }
        if stale.is_some() {
            if let Some((until, e)) = self.refused.lock().unwrap().as_ref() {
                if Instant::now() < *until { return Err(e.clone()); }
            }
            let mut last = self.renewed_for_401.lock().unwrap();
            if last.is_some_and(|at| at.elapsed() < RENEW_AFTER_401) {
                return Err("a new token was got for a 401 moments ago; not again yet".into());
            }
            *last = Some(Instant::now());
        }
        let got = self.fetch().await;
        if let (Some(s), Ok(t)) = (stale, &got) {
            if t == s {
                return Err(format!("{} gave the same token again", self.spec.token_endpoint).into());
            }
        }
        *self.refused.lock().unwrap() = match &got {
            Ok(_) => None,
            Err(e) => Some((Instant::now() + crate::node_proxy::aws_maker::REFUSAL, e.clone())),
        };
        got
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
                    backoff = (backoff * 2.0).min(if e.refused { REFUSED_BACKOFF_MAX } else { 60.0 });
                }
            }
        }
    });
}

/// A placeholder naming someone other than the sandbox's maker: a visitor, whose own token is
/// never used in another's sandbox (aws_maker::NOT_YOUR_SANDBOX).
#[derive(Debug)]
pub struct NotTheMaker(pub String);

/// Every exchange's token for one session: the maker's, one per exchange.
pub struct Exchanges {
    specs: Vec<Arc<ExchangeSpec>>,
    identity_url: String,
    owner: String,
    /// The maker's edge token, also what the maker's own role (aws_maker.rs) is assumed with.
    maker_token: String,
    sources: StdMutex<HashMap<String, Arc<TokenSource>>>,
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
        // With no exchange it is still the session's identity: the maker's own role is assumed with it.
        let owner = token_owner(&token);
        let sources: HashMap<String, Arc<TokenSource>> = specs.iter().map(|s| (s.id.clone(), Arc::new(TokenSource {
            spec: s.clone(), identity_url: url.clone(), edge_token: token.clone(),
            held: StdMutex::new(Held::default()), refused: StdMutex::new(None), fetching: tokio::sync::Mutex::new(()), refreshing: AtomicBool::new(false), renewed_for_401: StdMutex::new(None),
        }))).collect();
        Ok(Some(Self { specs, identity_url: url, owner, maker_token: token, sources: StdMutex::new(sources) }))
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
        if self.identity_url != old.identity_url || self.maker_token != old.maker_token { return 0; }
        let (old_sources, mut sources) = (old.sources.lock().unwrap(), self.sources.lock().unwrap());
        let mut carried = 0;
        for (id, src) in old_sources.iter() {
            if self.specs.iter().any(|s| &s.id == id && **s == *src.spec) {
                sources.insert(id.clone(), src.clone());
                carried += 1;
            }
        }
        carried
    }

    /// Where the session's identity is asked for, whose it is, and the maker's edge token.
    pub fn identity(&self) -> (&str, &str, &str) { (&self.identity_url, &self.owner, &self.maker_token) }

    pub fn domains(&self) -> impl Iterator<Item = &String> { self.specs.iter().flat_map(|s| s.domains.iter()) }

    pub fn exchange_for(&self, host: &str) -> Option<&Arc<ExchangeSpec>> { self.specs.iter().find(|s| s.matches(host)) }

    /// The maker's source for this exchange. A placeholder naming anyone else is a visitor's:
    /// NotTheMaker.
    pub fn source(&self, spec: &Arc<ExchangeSpec>, person: Option<&str>) -> Result<Arc<TokenSource>, NotTheMaker> {
        if let Some(p) = person { if p != self.owner { return Err(NotTheMaker(p.to_string())); } }
        Ok(self.sources.lock().unwrap()[&spec.id].clone())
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

    pub fn raw(base: &str, owner: &str) -> RawExchange {
        RawExchange {
            exchanges: vec![ExchangeSpec { id: "svc".into(), domains: vec!["api.example.com".into()], token_endpoint: format!("{base}/token"), audience: "https://example.com".into(), header: None, format: None, resource: None, basic_user: None }],
            identity_url: format!("{base}/identity"),
            token: jwt(serde_json::json!({ "owner": owner, "use": "edge" })),
        }
    }

    #[tokio::test]
    async fn test_a_refusal_is_remembered() {
        let (base, _, seen) = stub().await;
        // The maker's edge token is one the control plane refuses (the stub refuses "nobody").
        let ex = Exchanges::from_raw(raw(&base, "nobody")).unwrap().unwrap();
        let spec = ex.exchange_for("api.example.com").unwrap().clone();
        let asked = || seen.lock().unwrap().iter().filter(|l| l.starts_with("/identity")).count();
        let src = ex.source(&spec, None).unwrap();
        assert!(src.get().await.is_err());
        let first = asked();
        // Asked again at once: the refusal is remembered, the control plane is not asked.
        let again = src.get().await.unwrap_err();
        assert!(again.why.contains("control plane gave no identity token"), "{again}");
        assert_eq!(asked(), first);
        // Nor after a 401: the remembered refusal, no new ask.
        assert!(src.renew(Some("stale")).await.unwrap_err().why.contains("control plane gave no identity token"));
        assert_eq!(asked(), first);
    }

    #[tokio::test]
    async fn test_exchange_cache_the_maker_only_and_errors() {
        let (base, count, seen) = stub().await;
        let ex = Exchanges::from_raw(raw(&base, "alex")).unwrap().unwrap();
        let spec = ex.exchange_for("API.example.com.").unwrap().clone();
        assert!(ex.exchange_for("example.org").is_none());
        let maker = ex.source(&spec, None).unwrap();
        assert_eq!(maker.get().await.unwrap(), "svc-id-alex-1");
        // Cached: no second exchange.
        assert_eq!(maker.get().await.unwrap(), "svc-id-alex-1");
        assert_eq!(count.load(Ordering::SeqCst), 1);
        // The maker named in a placeholder is the maker.
        assert!(Arc::ptr_eq(&ex.source(&spec, Some("alex")).unwrap(), &maker));
        assert!(seen.lock().unwrap().iter().any(|l| l.starts_with("/identity Bearer ") && l.contains(r#"{"audience":"https://example.com"}"#)));
        // Anyone else is a visitor: never a token of theirs here.
        assert!(matches!(ex.source(&spec, Some("bo")), Err(NotTheMaker(p)) if p == "bo"));
        // Renew after a 401 gets a new one; a renew of a token already replaced does not.
        let fresh = maker.renew(Some("svc-id-alex-1")).await.unwrap();
        assert_eq!(fresh, "svc-id-alex-2");
        assert_eq!(maker.renew(Some("svc-id-alex-1")).await.unwrap(), fresh);
        // Another 401 at once: not got again (and not sent again).
        let e = maker.renew(Some(&fresh)).await.unwrap_err();
        assert!(e.why.contains("moments ago"), "{e}");
        assert_eq!(count.load(Ordering::SeqCst), 2);
        // Later, a service that gives the same token again: no new token. (The stub numbers its
        // tokens: the held one is made to look like the next it gives.)
        *maker.renewed_for_401.lock().unwrap() = None;
        maker.held.lock().unwrap().token = Some("svc-id-alex-3".into());
        let e = maker.renew(Some("svc-id-alex-3")).await.unwrap_err();
        assert!(e.why.contains("gave the same token again"), "{e}");
        assert_eq!(count.load(Ordering::SeqCst), 3);
        // An edge token the control plane refuses; one the service won't exchange.
        let bad = Exchanges::from_raw(raw(&base, "nobody")).unwrap().unwrap();
        let e = bad.source(&bad.exchange_for("api.example.com").unwrap().clone(), None).unwrap().get().await.unwrap_err();
        assert_eq!(e.why, "the control plane gave no identity token (HTTP 401: bad edge token)");
        assert!(!e.refused);
        let denied = Exchanges::from_raw(raw(&base, "denied")).unwrap().unwrap();
        let e = denied.source(&denied.exchange_for("api.example.com").unwrap().clone(), None).unwrap().get().await.unwrap_err();
        assert!(e.why.contains("refused the exchange (HTTP 400: invalid_grant no delegation covers this subject)"), "{e}");
        assert!(e.refused);
    }

    #[tokio::test]
    async fn test_keep_fresh_warms_the_maker() {
        let (base, count, _) = stub().await;
        let ex = Exchanges::from_raw(raw(&base, "alex")).unwrap().unwrap();
        ex.start();
        for _ in 0..100 { if count.load(Ordering::SeqCst) > 0 { break; } tokio::time::sleep(Duration::from_millis(20)).await; }
        assert_eq!(count.load(Ordering::SeqCst), 1);
        let spec = ex.exchange_for("api.example.com").unwrap().clone();
        assert_eq!(ex.source(&spec, None).unwrap().get().await.unwrap(), "svc-id-alex-1");
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn test_placeholder_auth_and_header_forms() {
        let basic = |u: &str, p: &str| format!("Basic {}", B64.encode(format!("{u}:{p}")));
        assert_eq!(placeholder_auth(&basic("x-access-token", "sbx-gh-alex")), Some(("Basic".into(), Some("alex".into()))));
        assert_eq!(placeholder_auth(&basic("sbx-gh-alex", "")), Some(("Basic".into(), Some("alex".into()))));
        assert_eq!(placeholder_auth("token sbx-gh-alex"), Some(("token".into(), Some("alex".into()))));
        assert_eq!(placeholder_auth(&format!("Bearer {}", placeholder("bo"))), Some(("Bearer".into(), Some("bo".into()))));
        assert_eq!(placeholder_auth("token ghp_real"), None);
        assert_eq!(placeholder_auth(&basic("x-access-token", "ghp_real")), None);
        assert_eq!(placeholder_auth("Basic !!"), None);
        assert_eq!(placeholder_auth(""), None);
        let mut spec = raw("http://127.0.0.1:1", "alex").exchanges.remove(0);
        assert_eq!(spec.header_value("t", Some("Basic")), "Bearer t");
        spec.basic_user = Some("x-access-token".into());
        assert_eq!(spec.header_value("t", Some("Basic")), basic("x-access-token", "t"));
        assert_eq!(spec.header_value("t", Some("token")), "token t");
        assert_eq!(spec.header_value("t", None), "Bearer t");
    }

    #[tokio::test]
    async fn test_resource_is_sent() {
        let (base, _, seen) = stub().await;
        let mut r = raw(&base, "alex");
        r.exchanges[0].resource = Some("github".into());
        let ex = Exchanges::from_raw(r).unwrap().unwrap();
        let spec = ex.exchange_for("api.example.com").unwrap().clone();
        ex.source(&spec, None).unwrap().get().await.unwrap();
        assert!(seen.lock().unwrap().iter().any(|l| l.starts_with("/token") && l.contains("&resource=github")), "{:?}", seen.lock().unwrap());
    }

    #[test]
    fn test_unknown_fields_are_refused() {
        let ok: Result<RawExchange, _> = serde_json::from_value(serde_json::json!({ "exchanges": [{ "id": "a", "domains": ["a.test"], "tokenEndpoint": "https://a.test/t", "audience": "a", "resource": "github", "basicUser": "x" }], "identityUrl": "u", "token": "t" }));
        assert!(ok.is_ok());
        let bad: Result<RawExchange, _> = serde_json::from_value(serde_json::json!({ "exchanges": [{ "id": "a", "domains": ["a.test"], "tokenEndpoint": "https://a.test/t", "audience": "a", "someday": 1 }] }));
        assert!(bad.err().unwrap().to_string().contains("unknown field `someday`"));
        let bad: Result<RawExchange, _> = serde_json::from_value(serde_json::json!({ "exchanges": [], "someday": 1 }));
        assert!(bad.is_err());
    }

    #[test]
    fn test_off_without_identity() {
        let mut r = raw("http://127.0.0.1:1", "alex");
        r.identity_url = String::new();
        assert!(Exchanges::from_raw(r).unwrap().is_none());
        let mut r = raw("http://127.0.0.1:1", "alex");
        r.exchanges[0].audience = String::new();
        assert!(Exchanges::from_raw(r).is_err());
    }
}
