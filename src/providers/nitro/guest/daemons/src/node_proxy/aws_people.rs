//! AWS as each person's own role (aws.role_arn with {person}), as the edge sidecar does it
//! elsewhere (sbxctl's src/plugins/aws/edge/edge.py, PersonCredentials, which this follows).
//!
//! A request signed with a person's placeholder access key id (`person_akid`) is re-signed with
//! that person's role's credentials; one signed with the session's own placeholder, with the
//! maker's. A person's credentials are assumed at STS (AssumeRoleWithWebIdentity) with the
//! control plane's identity of the sandbox for them (audience sts.amazonaws.com), got with their
//! edge token: the maker's for the maker, and for anyone else the one they were given when they
//! connected (the session's exchange people). They are kept in memory per person, assumed again
//! when a fifth of their life is left, and never logged.

use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex, RwLock};
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::common::{ct_eq_str, log_line, sha256_hex};
use crate::node_proxy::exchange::{post, why};
use crate::node_proxy::sigv4::{extract_xml_tag, parse_assume_role_xml, StsCredentials};

const LOG_P: &str = "node-proxy";
pub const STS_AUDIENCE: &str = "sts.amazonaws.com";

/// The placeholder access key id a person's account signs with: AKIASBX and 13 hex digits of a
/// hash of their name (sbxctl's aws plugin and its guest person.sh make the same). Not a secret.
pub fn person_akid(person: &str) -> String {
    format!("AKIASBX{}", sha256_hex(format!("sbx-aws-person:{person}").as_bytes())[..13].to_ascii_uppercase())
}

#[derive(Debug, PartialEq)]
pub enum PersonAwsError {
    /// They have no edge token here: they have not connected to this sandbox.
    NoIdentity(String),
    /// STS would not let them assume their role.
    Refused(String),
    Other(String),
}

/// What STS said: its error code and message only (they hold nothing secret).
fn sts_why(status: u16, body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body);
    let mut out = format!("HTTP {status}");
    if let Some(c) = extract_xml_tag(&text, "Code") { out.push_str(&format!(": {c}")); }
    if let Some(m) = extract_xml_tag(&text, "Message") { out.push_str(&format!(": {}", m.chars().take(300).collect::<String>())); }
    out
}

#[derive(Clone)]
struct Held { creds: StsCredentials, refresh_at: Instant }

pub struct PersonAwsCredentials {
    template: String,
    region: String,
    sandbox: String,
    sts_endpoint: Option<String>,
    identity_url: String,
    owner: String,
    maker_token: String,
    /// Edge tokens of the people let in, by person: the session's exchange people.
    people: Arc<RwLock<HashMap<String, String>>>,
    held: StdMutex<HashMap<String, Held>>,
    fetching: StdMutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

impl PersonAwsCredentials {
    #[allow(clippy::too_many_arguments)]
    pub fn new(template: &str, region: &str, sandbox: &str, sts_endpoint: Option<&str>, identity_url: &str, owner: &str, maker_token: &str, people: Arc<RwLock<HashMap<String, String>>>) -> Self {
        Self {
            template: template.into(), region: region.into(), sandbox: sandbox.into(), sts_endpoint: sts_endpoint.map(str::to_string),
            identity_url: identity_url.into(), owner: owner.into(), maker_token: maker_token.into(), people,
            held: StdMutex::new(HashMap::new()), fetching: StdMutex::new(HashMap::new()),
        }
    }

    /// Whose placeholder `akid` is: the session's own (`base`) is the maker's; otherwise the
    /// maker's or a let-in person's own (person_akid). None for no one here.
    pub fn person_of(&self, akid: &str, base: &str) -> Option<String> {
        if !base.is_empty() && ct_eq_str(akid, base) { return (!self.owner.is_empty()).then(|| self.owner.clone()); }
        let people = self.people.read().unwrap();
        let mut found = std::iter::once(&self.owner).chain(people.keys().filter(|p| **p != self.owner)).filter(|p| !p.is_empty())
            .filter(|p| ct_eq_str(&person_akid(p), akid));
        // Two people whose placeholders are the same: neither, rather than either.
        match (found.next(), found.next()) { (Some(p), None) => Some(p.clone()), _ => None }
    }

    pub fn role_of(&self, person: &str) -> String { self.template.replace("{person}", person) }

    pub fn session_name(&self, person: &str) -> String {
        format!("sbx-{person}-{}", self.sandbox).chars()
            .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '_' | '+' | '=' | ',' | '.' | '@' | '-') { c } else { '-' }).take(64).collect()
    }

    fn good(&self, person: &str) -> Option<StsCredentials> {
        self.held.lock().unwrap().get(person).filter(|h| Instant::now() < h.refresh_at).map(|h| h.creds.clone())
    }

    fn edge_token(&self, person: &str) -> Result<String, PersonAwsError> {
        if person == self.owner { return Ok(self.maker_token.clone()); }
        self.people.read().unwrap().get(person).cloned().filter(|t| !t.is_empty()).ok_or_else(|| PersonAwsError::NoIdentity(person.into()))
    }

    /// `person`'s credentials: (access key id, secret, session token).
    pub async fn get(&self, person: &str) -> Result<(String, String, Option<String>), PersonAwsError> {
        let take = |c: StsCredentials| (c.akid, c.secret, c.session_token);
        if let Some(c) = self.good(person) { return Ok(take(c)); }
        let lock = self.fetching.lock().unwrap().entry(person.into()).or_default().clone();
        let _g = lock.lock().await;
        if let Some(c) = self.good(person) { return Ok(take(c)); }
        let creds = self.assume(person).await?;
        let refresh_at = creds.expires_mono.map_or(Instant::now() + Duration::from_secs(600), |e| {
            let now = Instant::now();
            now + e.saturating_duration_since(now).mul_f64(0.8)
        });
        self.held.lock().unwrap().insert(person.into(), Held { creds: creds.clone(), refresh_at });
        Ok(take(creds))
    }

    async fn assume(&self, person: &str) -> Result<StsCredentials, PersonAwsError> {
        let edge_token = self.edge_token(person)?;
        let ask = serde_json::to_vec(&serde_json::json!({ "audience": STS_AUDIENCE })).unwrap();
        let bearer = format!("Bearer {edge_token}");
        let (status, body) = post(&self.identity_url, &[("Content-Type", "application/json"), ("Authorization", &bearer)], &ask).await
            .map_err(|e| PersonAwsError::Other(format!("the control plane gave no identity token for {person} ({e})")))?;
        if status != 200 { return Err(PersonAwsError::Other(format!("the control plane gave no identity token for {person} ({})", why(status, &body)))); }
        let identity = serde_json::from_slice::<Value>(&body).ok().and_then(|v| v.get("token").and_then(Value::as_str).map(str::to_string))
            .ok_or_else(|| PersonAwsError::Other(format!("the control plane gave no identity token for {person}")))?;
        let role = self.role_of(person);
        let form = form_urlencoded::Serializer::new(String::new())
            .append_pair("Action", "AssumeRoleWithWebIdentity").append_pair("Version", "2011-06-15")
            .append_pair("RoleArn", &role).append_pair("RoleSessionName", &self.session_name(person))
            .append_pair("WebIdentityToken", &identity).append_pair("DurationSeconds", "3600").finish();
        let sts = self.sts_endpoint.clone().unwrap_or_else(|| format!("https://sts.{}.amazonaws.com/", self.region));
        let (status, body) = post(&sts, &[("Content-Type", "application/x-www-form-urlencoded")], form.as_bytes()).await
            .map_err(|e| PersonAwsError::Other(format!("STS gave no credentials for {person} ({e})")))?;
        if status == 400 || status == 403 {
            return Err(PersonAwsError::Refused(format!("{person} has no AWS role here: STS refused {role} ({})", sts_why(status, &body))));
        }
        if status != 200 { return Err(PersonAwsError::Other(format!("STS gave no credentials for {person} ({})", sts_why(status, &body)))); }
        let creds = parse_assume_role_xml(&String::from_utf8_lossy(&body)).map_err(|_| PersonAwsError::Other(format!("STS answered with no credentials for {person}")))?;
        log_line(LOG_P, &format!("assumed {role} as {}", self.session_name(person)));
        Ok(creds)
    }

    /// A person let go, or given another edge token: their credentials are not kept.
    pub fn forget(&self, person: &str) { self.held.lock().unwrap().remove(person); }

    /// Take over the credentials of the same session as it was before (it is being rebuilt):
    /// each person's whose role and edge token are unchanged. Returns how many.
    pub fn carry_from(&self, old: &PersonAwsCredentials) -> usize {
        if self.template != old.template || self.identity_url != old.identity_url || self.owner != old.owner || self.sandbox != old.sandbox { return 0; }
        let (old_people, new_people) = (old.people.read().unwrap(), self.people.read().unwrap());
        let old_held = old.held.lock().unwrap();
        let mut held = self.held.lock().unwrap();
        let mut carried = 0;
        for (person, h) in old_held.iter() {
            let same = if *person == self.owner { self.maker_token == old.maker_token } else { old_people.get(person).is_some() && old_people.get(person) == new_people.get(person) };
            if same { held.insert(person.clone(), h.clone()); carried += 1; }
        }
        carried
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node_proxy::exchange::tests::jwt;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn test_person_akid_is_the_same_everywhere() {
        // sbxctl's personAkid, edge.py's person_akid and guest/person.sh give this for "ada".
        assert_eq!(person_akid("ada"), "AKIASBXA4399D9AD8B97");
        assert_eq!(person_akid("ada").len(), 20);
        assert_ne!(person_akid("ada"), person_akid("bo"));
    }

    /// A stub of the control plane's identity route (/identity) and STS (/sts), on one port.
    /// The identity token names the edge token's owner; STS refuses "eve" and answers each
    /// person with credentials of their own.
    async fn stub() -> (String, Arc<AtomicUsize>, Arc<StdMutex<Vec<String>>>) {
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
                    let auth = head.lines().find_map(|l| l.strip_prefix("Authorization: ")).unwrap_or("").to_string();
                    s3.lock().unwrap().push(format!("{path} {body}"));
                    let (status, ctype, answer) = if path == "/identity" {
                        let owner = auth.strip_prefix("Bearer ").map(crate::node_proxy::exchange::token_owner).unwrap_or_default();
                        assert!(body.contains("sts.amazonaws.com"), "the identity is asked for STS");
                        (200, "application/json", format!(r#"{{"token":"id-{owner}"}}"#))
                    } else {
                        let who = body.split('&').find_map(|kv| kv.strip_prefix("WebIdentityToken=")).unwrap_or("").trim_start_matches("id-").to_string();
                        if who == "eve" {
                            (403, "text/xml", "<ErrorResponse><Error><Code>AccessDenied</Code><Message>Not authorized to perform sts:AssumeRoleWithWebIdentity</Message></Error></ErrorResponse>".to_string())
                        } else {
                            c3.fetch_add(1, Ordering::SeqCst);
                            (200, "text/xml", format!("<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>ASIA{}</AccessKeyId><SecretAccessKey>secret-{who}</SecretAccessKey><SessionToken>session-{who}</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>", who.to_uppercase()))
                        }
                    };
                    let resp = format!("HTTP/1.1 {status} X\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}", answer.len());
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        (base, count, seen)
    }

    fn creds(base: &str, people: &[(&str, &str)]) -> PersonAwsCredentials {
        let people: HashMap<String, String> = people.iter().map(|(p, t)| (p.to_string(), t.to_string())).collect();
        PersonAwsCredentials::new(
            "arn:aws:iam::123456789012:role/people/{person}-dev", "us-west-2", "api", Some(&format!("{base}/sts")),
            &format!("{base}/identity"), "ada", &jwt(serde_json::json!({ "owner": "ada" })), Arc::new(RwLock::new(people)),
        )
    }

    #[tokio::test]
    async fn test_each_person_gets_their_own_role() {
        let (base, count, seen) = stub().await;
        let bo = jwt(serde_json::json!({ "owner": "bo" }));
        let eve = jwt(serde_json::json!({ "owner": "eve" }));
        let c = creds(&base, &[("bo", bo.as_str()), ("eve", eve.as_str())]);
        // Whose placeholder: the session's own is the maker's; each person's own is theirs.
        assert_eq!(c.person_of("AKIASBXSESSION000000", "AKIASBXSESSION000000").as_deref(), Some("ada"));
        assert_eq!(c.person_of(&person_akid("bo"), "AKIASBXSESSION000000").as_deref(), Some("bo"));
        assert_eq!(c.person_of(&person_akid("ada"), "AKIASBXSESSION000000").as_deref(), Some("ada"));
        assert_eq!(c.person_of(&person_akid("cy"), "AKIASBXSESSION000000"), None);

        let ada = c.get("ada").await.unwrap();
        assert_eq!(ada, ("ASIAADA".to_string(), "secret-ada".to_string(), Some("session-ada".to_string())));
        let bo_creds = c.get("bo").await.unwrap();
        assert_eq!(bo_creds.1, "secret-bo");
        // Kept: asked for again, no new STS call.
        c.get("ada").await.unwrap();
        assert_eq!(count.load(Ordering::SeqCst), 2);
        let calls = seen.lock().unwrap().clone();
        assert!(calls.iter().any(|l| l.starts_with("/sts ") && l.contains("RoleArn=arn%3Aaws%3Aiam%3A%3A123456789012%3Arole%2Fpeople%2Fbo-dev") && l.contains("RoleSessionName=sbx-bo-api")));
        assert!(calls.iter().any(|l| l.contains("RoleArn=arn%3Aaws%3Aiam%3A%3A123456789012%3Arole%2Fpeople%2Fada-dev")));

        // Someone not let in has no identity; someone STS refuses is told why, with no secret.
        assert_eq!(c.get("cy").await, Err(PersonAwsError::NoIdentity("cy".into())));
        match c.get("eve").await {
            Err(PersonAwsError::Refused(m)) => {
                assert!(m.contains("eve has no AWS role here") && m.contains("AccessDenied") && m.contains("people/eve-dev"), "{m}");
                assert!(!m.contains("id-eve"), "the identity token is never in an error");
            }
            other => panic!("{other:?}"),
        }

        // Let go: their credentials are not kept.
        c.forget("bo");
        c.get("bo").await.unwrap();
        assert_eq!(count.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn test_a_rebuilt_session_keeps_what_it_may() {
        let (base, count, _) = stub().await;
        let bo = jwt(serde_json::json!({ "owner": "bo" }));
        let old = creds(&base, &[("bo", bo.as_str())]);
        old.get("ada").await.unwrap();
        old.get("bo").await.unwrap();
        // Same template and identity; bo's edge token changed: only the maker's is carried.
        let bo2 = jwt(serde_json::json!({ "owner": "bo", "n": 2 }));
        let new = creds(&base, &[("bo", bo2.as_str())]);
        assert_eq!(new.carry_from(&old), 1);
        new.get("ada").await.unwrap();
        assert_eq!(count.load(Ordering::SeqCst), 2);
        new.get("bo").await.unwrap();
        assert_eq!(count.load(Ordering::SeqCst), 3);
    }
}
