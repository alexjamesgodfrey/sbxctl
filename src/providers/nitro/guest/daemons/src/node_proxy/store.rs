//! A sandbox's secrets from the one store (sbxctl's `[sandbox_secrets] store`), as the edge sidecar
//! fetches them elsewhere (sbxctl's src/plugins/aws/edge/edge.py, which this follows).
//!
//! With the store, the control plane gives the node proxy no secret value in a session's spec:
//! only where to fetch them (`edge.store.url`), the sandbox's edge token, which names them, and the
//! rules whose headers it adds. The proxy asks the control plane with that token when the session
//! is made (and again after a restart, since a checkpoint holds no value), every few minutes after
//! that, and when a service refuses what it added, so that a rotated value is used. Values are
//! kept in memory only: never in a checkpoint, never logged.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex as StdMutex, RwLock, Weak};
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::Value;

use crate::common::{is_valid_header_name, log_line};
use crate::node_proxy::config::has_ctl_or_crlf;
use crate::node_proxy::exchange::{post, why};

const LOG_P: &str = "node-proxy";
/// How long after the last fetch one asked for because a service refused waits.
const ON_DEMAND: Duration = Duration::from_secs(30);
/// How long a failed first fetch is remembered, so every request doesn't ask again.
const REFUSAL: Duration = Duration::from_secs(10);

/// A rule whose headers the edge adds: its exact domain, its headers with `$KEY` from its secret.
#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct HeaderRule {
    pub domain: String,
    pub headers: HashMap<String, String>,
    pub secret: String,
}

/// What a session spec says under `edge.store`.
#[derive(Default, Deserialize)]
#[serde(default)]
pub struct RawStore {
    pub url: String,
    /// The maker's edge token, which names the secrets.
    pub token: String,
    pub names: Vec<String>,
    pub headers: Vec<HeaderRule>,
    /// Which of them holds its CA's key and certificate.
    #[serde(rename = "caSecret")]
    pub ca_secret: String,
}

pub struct StoreSecrets {
    url: String,
    token: String,
    names: Vec<String>,
    ca_secret: String,
    pub rules: Vec<HeaderRule>,
    held: RwLock<HashMap<String, HashMap<String, String>>>,
    fetched_at: StdMutex<Option<Instant>>,
    refused: StdMutex<Option<(Instant, String)>>,
    refresh: StdMutex<Duration>,
    fetching: tokio::sync::Mutex<()>,
    refreshing: AtomicBool,
}

/// `$KEY` in a header, filled from a secret's keys; the first key it lacks, when it lacks one.
pub fn fill(template: &str, fields: &HashMap<String, String>) -> Result<String, String> {
    let mut out = String::with_capacity(template.len());
    let b = template.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'$' && i + 1 < b.len() && (b[i + 1].is_ascii_alphabetic() || b[i + 1] == b'_') {
            let mut j = i + 1;
            while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') { j += 1; }
            let key = &template[i + 1..j];
            out.push_str(fields.get(key).ok_or_else(|| key.to_string())?);
            i = j;
        } else {
            let ch = template[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    Ok(out)
}

impl StoreSecrets {
    pub fn from_raw(raw: RawStore) -> Result<Option<Arc<Self>>, String> {
        let (url, token) = (raw.url.trim().to_string(), raw.token.trim().to_string());
        if url.is_empty() || raw.names.is_empty() { return Ok(None); }
        if token.is_empty() {
            log_line(LOG_P, "sandbox secrets are off: the session has no edge token to fetch them with");
            return Ok(None);
        }
        let mut rules = Vec::new();
        for mut r in raw.headers {
            r.domain = r.domain.trim().trim_matches('.').to_ascii_lowercase();
            if r.domain.is_empty() || r.secret.is_empty() { return Err("a header rule needs a domain and a secret".into()); }
            if r.headers.keys().any(|k| !is_valid_header_name(k)) || r.headers.values().any(|v| has_ctl_or_crlf(v)) {
                return Err(format!("a header rule for {} has a bad header", r.domain));
            }
            rules.push(r);
        }
        Ok(Some(Arc::new(Self {
            url, token, names: raw.names, ca_secret: raw.ca_secret.trim().to_string(), rules,
            held: RwLock::new(HashMap::new()), fetched_at: StdMutex::new(None), refused: StdMutex::new(None),
            refresh: StdMutex::new(Duration::from_secs(300)), fetching: tokio::sync::Mutex::new(()), refreshing: AtomicBool::new(false),
        })))
    }

    pub fn domains(&self) -> impl Iterator<Item = &String> { self.rules.iter().map(|r| &r.domain) }

    /// A key of the sandbox's secrets, as last fetched.
    pub fn value(&self, key: &str) -> Option<String> {
        self.held.read().unwrap().values().find_map(|f| f.get(key).cloned())
    }

    /// Its CA's key and certificate, from the one secret that holds them (never one key from one
    /// secret and the other from another).
    pub fn ca(&self) -> Option<(String, String)> {
        let held = self.held.read().unwrap();
        let both = |f: &HashMap<String, String>| Some((f.get("SBX_CA_CERT")?.clone(), f.get("SBX_CA_KEY")?.clone()));
        if !self.ca_secret.is_empty() { return held.get(&self.ca_secret).and_then(both); }
        let mut names: Vec<&String> = held.keys().collect();
        names.sort();
        names.into_iter().find_map(|n| both(&held[n]))
    }

    pub fn fetched(&self) -> bool { self.fetched_at.lock().unwrap().is_some() }

    /// The headers to send to `host`, by its rules, or None when it has none. Err: a secret or a
    /// key is not here.
    pub fn headers_for(&self, host: &str) -> Option<Result<Vec<(String, String)>, String>> {
        let h = host.trim_end_matches('.').to_ascii_lowercase();
        let rules: Vec<&HeaderRule> = self.rules.iter().filter(|r| r.domain == h).collect();
        if rules.is_empty() { return None; }
        let held = self.held.read().unwrap();
        let mut out = Vec::new();
        for r in rules {
            let Some(fields) = held.get(&r.secret) else {
                return Some(Err(format!("{} is not here (the control plane gave it to no edge, or it is not kept)", r.secret)));
            };
            for (name, template) in &r.headers {
                match fill(template, fields) {
                    Ok(v) if !has_ctl_or_crlf(&v) => out.push((name.clone(), v)),
                    Ok(_) => return Some(Err(format!("{} holds a value no header can carry", r.secret))),
                    Err(key) => return Some(Err(format!("{} has no {key}", r.secret))),
                }
            }
        }
        Some(Ok(out))
    }

    async fn fetch(&self, why_now: &str) -> Result<(), String> {
        let bearer = format!("Bearer {}", self.token);
        let (status, body) = post(&self.url, &[("Content-Type", "application/json"), ("Authorization", &bearer)], b"{}").await
            .map_err(|e| format!("the control plane gave no secrets ({e})"))?;
        if status == 401 || status == 403 {
            // Refused (its maker taken off the team, the sandbox gone): nothing it held is used any
            // more, but the CA it serves with.
            let mut held = self.held.write().unwrap();
            let dropped: Vec<String> = held.keys().filter(|n| **n != self.ca_secret).cloned().collect();
            held.retain(|n, _| *n == self.ca_secret);
            drop(held);
            *self.fetched_at.lock().unwrap() = Some(Instant::now());
            return Err(format!("the control plane refused ({}){}", why(status, &body), if dropped.is_empty() { String::new() } else { format!("; dropped {}", dropped.join(", ")) }));
        }
        if status != 200 { return Err(format!("the control plane gave no secrets ({})", why(status, &body))); }
        let answer: Value = serde_json::from_slice(&body).map_err(|_| "the control plane answered with no secrets".to_string())?;
        let Some(Value::Object(got)) = answer.get("secrets") else { return Err("the control plane answered with no secrets".into()) };
        let mut held = HashMap::new();
        for (name, fields) in got {
            let Value::Object(f) = fields else { continue };
            held.insert(name.clone(), f.iter().filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string()))).collect::<HashMap<_, _>>());
        }
        let mut names: Vec<&String> = held.keys().collect();
        names.sort();
        let listed = |v: Option<&Value>| v.and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")).unwrap_or_default();
        let missing = listed(answer.get("missing"));
        let refused = answer.get("refused").and_then(Value::as_object).map(|m| m.keys().cloned().collect::<Vec<_>>().join(", ")).unwrap_or_default();
        // Names only: never what they hold.
        log_line(LOG_P, &format!(
            "sandbox secrets: fetched {} from the control plane{}{}{}",
            if names.is_empty() { "none".to_string() } else { names.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ") },
            if why_now.is_empty() { String::new() } else { format!(" ({why_now})") },
            if missing.is_empty() { String::new() } else { format!("; not kept: {missing}") },
            if refused.is_empty() { String::new() } else { format!("; refused: {refused}") },
        ));
        if let Some(every) = answer.get("refreshSeconds").and_then(Value::as_f64).filter(|v| v.is_finite() && *v >= 30.0) {
            *self.refresh.lock().unwrap() = Duration::from_secs_f64(every);
        }
        *self.held.write().unwrap() = held;
        *self.fetched_at.lock().unwrap() = Some(Instant::now());
        *self.refused.lock().unwrap() = None;
        Ok(())
    }

    /// Fetched once at least: now, when it never was (a failure is remembered for a moment).
    pub async fn ensure(&self) -> Result<(), String> {
        if self.fetched() { return Ok(()); }
        let _g = self.fetching.lock().await;
        if self.fetched() { return Ok(()); }
        if let Some((until, why)) = self.refused.lock().unwrap().as_ref() {
            if Instant::now() < *until { return Err(why.clone()); }
        }
        let got = self.fetch("for the first request").await;
        if let Err(ref e) = got { *self.refused.lock().unwrap() = Some((Instant::now() + REFUSAL, e.clone())); }
        got
    }

    /// Fetch again now, because a service refused what was added, unless that was done moments ago.
    pub async fn again(&self, why_now: &str) -> bool {
        let _g = self.fetching.lock().await;
        if self.fetched_at.lock().unwrap().is_some_and(|t| t.elapsed() < ON_DEMAND) { return false; }
        match self.fetch(why_now).await {
            Ok(()) => true,
            Err(e) => {
                log_line(LOG_P, &format!("sandbox secrets: {e}"));
                *self.fetched_at.lock().unwrap() = Some(Instant::now());
                false
            }
        }
    }

    fn due(&self) -> Duration {
        let every = *self.refresh.lock().unwrap();
        self.fetched_at.lock().unwrap().map_or(Duration::ZERO, |t| every.saturating_sub(t.elapsed()))
    }

    /// Fetch now, then every few minutes, for as long as the session is there.
    pub fn start(self: &Arc<Self>) {
        let Ok(rt) = tokio::runtime::Handle::try_current() else { return };
        if self.refreshing.swap(true, AtomicOrdering::SeqCst) { return; }
        let weak: Weak<StoreSecrets> = Arc::downgrade(self);
        rt.spawn(async move {
            let mut backoff = 2.0f64;
            loop {
                let Some(s) = weak.upgrade() else { return };
                let wait = s.due();
                if !wait.is_zero() {
                    drop(s);
                    tokio::time::sleep(wait.min(Duration::from_secs(60))).await;
                    continue;
                }
                let got = { let _g = s.fetching.lock().await; s.fetch("").await };
                match got {
                    Ok(()) => backoff = 2.0,
                    Err(e) => {
                        log_line(LOG_P, &format!("sandbox secrets: {e} (again in {}s)", backoff as u64));
                        drop(s);
                        tokio::time::sleep(Duration::from_secs_f64(backoff)).await;
                        backoff = (backoff * 2.0).min(120.0);
                    }
                }
            }
        });
    }

    /// As if fetched (tests).
    #[cfg(test)]
    pub fn held_for_test(&self, held: HashMap<String, HashMap<String, String>>) {
        *self.held.write().unwrap() = held;
        *self.fetched_at.lock().unwrap() = Some(Instant::now());
    }

    /// The same session rebuilt (a PUT again, a bulk resync): what the old one fetched, when it
    /// fetched the same secrets with the same token, so they are not asked for again at once.
    pub fn carry_from(&self, old: &StoreSecrets) -> bool {
        if self.url != old.url || self.token != old.token || self.names != old.names || !old.fetched() { return false; }
        *self.held.write().unwrap() = old.held.read().unwrap().clone();
        *self.fetched_at.lock().unwrap() = *old.fetched_at.lock().unwrap();
        *self.refresh.lock().unwrap() = *old.refresh.lock().unwrap();
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn fields(pairs: &[(&str, &str)]) -> HashMap<String, String> { pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect() }

    #[test]
    fn test_fill_takes_keys_from_the_secret() {
        let f = fields(&[("TOKEN", "t-1"), ("BASIC", "b64")]);
        assert_eq!(fill("Bearer $TOKEN", &f).unwrap(), "Bearer t-1");
        assert_eq!(fill("Basic $BASIC, $TOKEN!", &f).unwrap(), "Basic b64, t-1!");
        assert_eq!(fill("costs $5", &f).unwrap(), "costs $5");
        assert_eq!(fill("Bearer $MISSING", &f).unwrap_err(), "MISSING");
    }

    /// A control plane that answers the secrets route, and says what it was asked.
    async fn control_plane(answer: &'static str) -> (String, Arc<StdMutex<Vec<String>>>) { control_plane_with(200, answer).await }

    async fn control_plane_with(status: u16, answer: &'static str) -> (String, Arc<StdMutex<Vec<String>>>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let seen = Arc::new(StdMutex::new(Vec::new()));
        let s2 = seen.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut c, _)) = l.accept().await else { return };
                let mut buf = vec![0u8; 8192];
                let n = c.read(&mut buf).await.unwrap_or(0);
                s2.lock().unwrap().push(String::from_utf8_lossy(&buf[..n]).to_string());
                let resp = format!("HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}", answer.len());
                let _ = c.write_all(resp.as_bytes()).await;
            }
        });
        (format!("http://127.0.0.1:{port}/v1/sandbox/secrets"), seen)
    }

    #[tokio::test]
    async fn test_fetched_with_the_edge_token_and_used_for_headers() {
        let (url, seen) = control_plane(r#"{"secrets":{"p.ada.linear":{"KEY":"lin-1"},"sbx-github-ada":{"SBX_GH_TOKEN_ADA":"github_pat_x"}},"missing":["sbx-edge-ca"],"refreshSeconds":300}"#).await;
        let store = StoreSecrets::from_raw(RawStore {
            url, token: "edge-tok".into(), names: vec!["p.ada.linear".into(), "sbx-github-ada".into()],
            headers: vec![HeaderRule { domain: "API.linear.app.".into(), headers: HashMap::from([("Authorization".into(), "Bearer $KEY".into())]), secret: "p.ada.linear".into() }],
            ca_secret: String::new(),
        }).unwrap().unwrap();
        // Nothing fetched: no header is made up.
        assert!(store.headers_for("api.linear.app").unwrap().is_err());
        store.ensure().await.unwrap();
        assert!(seen.lock().unwrap()[0].contains("Authorization: Bearer edge-tok"));
        assert_eq!(store.headers_for("api.linear.app").unwrap().unwrap(), vec![("Authorization".to_string(), "Bearer lin-1".to_string())]);
        assert!(store.headers_for("eu.api.linear.app").is_none());
        assert_eq!(store.value("SBX_GH_TOKEN_ADA").as_deref(), Some("github_pat_x"));
        // Asked again moments later because a service refused: not yet.
        assert!(!store.again("refused").await);
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn test_a_refusal_drops_all_but_the_ca() {
        let (url, _) = control_plane_with(403, r#"{"error":"ada may no longer use profile team"}"#).await;
        let store = StoreSecrets::from_raw(RawStore { url, token: "t".into(), names: vec!["ca".into(), "sbx-github-ada".into()], headers: vec![], ca_secret: "ca".into() }).unwrap().unwrap();
        let f = |pairs: &[(&str, &str)]| pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect::<HashMap<_, _>>();
        store.held_for_test(HashMap::from([
            ("ca".to_string(), f(&[("SBX_CA_CERT", "cert"), ("SBX_CA_KEY", "key")])),
            ("sbx-github-ada".to_string(), f(&[("SBX_GH_TOKEN_ADA", "github_pat_x")])),
            // Another secret that happens to hold CA keys is never the CA.
            ("p.ada.x".to_string(), f(&[("SBX_CA_CERT", "other"), ("SBX_CA_KEY", "other")])),
        ]));
        assert_eq!(store.ca(), Some(("cert".to_string(), "key".to_string())));
        *store.fetched_at.lock().unwrap() = Some(Instant::now() - Duration::from_secs(60));
        assert!(!store.again("refused").await);
        assert_eq!(store.value("SBX_GH_TOKEN_ADA"), None);
        assert_eq!(store.ca(), Some(("cert".to_string(), "key".to_string())));
    }

    #[test]
    fn test_without_a_url_or_names_there_is_no_store() {
        assert!(StoreSecrets::from_raw(RawStore::default()).unwrap().is_none());
        assert!(StoreSecrets::from_raw(RawStore { url: "http://x".into(), token: String::new(), names: vec!["a".into()], headers: vec![], ca_secret: String::new() }).unwrap().is_none());
        let bad = RawStore { url: "http://x".into(), token: "t".into(), names: vec!["a".into()], headers: vec![HeaderRule { domain: "x.test".into(), headers: HashMap::from([("Bad Header".into(), "v".into())]), secret: "a".into() }], ca_secret: String::new() };
        assert!(StoreSecrets::from_raw(bad).is_err());
    }
}
