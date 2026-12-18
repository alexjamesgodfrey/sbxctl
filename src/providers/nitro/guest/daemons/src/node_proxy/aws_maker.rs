//! AWS as the sandbox's maker's own role (aws.role_arn with {person}), as the edge sidecar does
//! it elsewhere (sbxctl's src/plugins/aws/edge/edge.py, MakerRole, which this follows).
//!
//! Everyone in a sandbox has sudo, so nothing the proxy sees tells people apart: a sandbox acts
//! as its maker, and only as its maker. A request signed with the session's placeholder access key
//! id is re-signed with the maker's role's credentials, assumed at STS (AssumeRoleWithWebIdentity)
//! with the control plane's identity of the sandbox (audience sts.amazonaws.com), got with the
//! maker's edge token. One signed with the visitor placeholder (`VISITOR_AKID`, what the account of
//! someone let in to another's sandbox has) is refused: their own role is for sandboxes of their
//! own. Credentials are kept in memory, assumed again at 80% of their life, and never logged; a
//! refusal is remembered for REFUSAL, so every request doesn't ask again.

use std::sync::Mutex as StdMutex;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::common::log_line;
use crate::node_proxy::exchange::{post, why};
use crate::node_proxy::sigv4::{extract_xml_tag, parse_assume_role_xml, StsCredentials};

const LOG_P: &str = "node-proxy";
pub const STS_AUDIENCE: &str = "sts.amazonaws.com";
/// What the account of someone let in to another's sandbox signs with: never anyone's role.
pub const VISITOR_AKID: &str = "AKIASBXVISITOR000000";
/// How long a refusal (no identity from the control plane, STS refusing the role) is remembered.
pub const REFUSAL: Duration = Duration::from_secs(45);
/// What a visitor is told, by the edge, for AWS, GitHub and token exchanges alike.
pub const NOT_YOUR_SANDBOX: &str = "a sandbox acts as its maker only: your own credentials are not used in someone else's sandbox (everyone in it has sudo); use a sandbox of your own";

#[derive(Debug, Clone, PartialEq)]
pub enum RoleError {
    /// STS would not let the maker assume their role.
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

pub struct MakerRole {
    template: String,
    region: String,
    sandbox: String,
    sts_endpoint: Option<String>,
    identity_url: String,
    owner: String,
    maker_token: String,
    held: StdMutex<Option<Held>>,
    /// The last refusal: until when, and what it was.
    refused: StdMutex<Option<(Instant, RoleError)>>,
    fetching: tokio::sync::Mutex<()>,
}

impl MakerRole {
    #[allow(clippy::too_many_arguments)]
    pub fn new(template: &str, region: &str, sandbox: &str, sts_endpoint: Option<&str>, identity_url: &str, owner: &str, maker_token: &str) -> Self {
        Self {
            template: template.into(), region: region.into(), sandbox: sandbox.into(), sts_endpoint: sts_endpoint.map(str::to_string),
            identity_url: identity_url.into(), owner: owner.into(), maker_token: maker_token.into(),
            held: StdMutex::new(None), refused: StdMutex::new(None), fetching: tokio::sync::Mutex::new(()),
        }
    }

    pub fn role(&self) -> String { self.template.replace("{person}", &self.owner) }

    pub fn session_name(&self) -> String {
        format!("sbx-{}-{}", self.owner, self.sandbox).chars()
            .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '_' | '+' | '=' | ',' | '.' | '@' | '-') { c } else { '-' }).take(64).collect()
    }

    fn good(&self) -> Option<StsCredentials> {
        self.held.lock().unwrap().as_ref().filter(|h| Instant::now() < h.refresh_at).map(|h| h.creds.clone())
    }

    /// The maker's credentials: (access key id, secret, session token).
    pub async fn get(&self) -> Result<(String, String, Option<String>), RoleError> {
        let take = |c: StsCredentials| (c.akid, c.secret, c.session_token);
        if let Some(c) = self.good() { return Ok(take(c)); }
        let _g = self.fetching.lock().await;
        if let Some(c) = self.good() { return Ok(take(c)); }
        if let Some((until, why)) = self.refused.lock().unwrap().as_ref() {
            if Instant::now() < *until { return Err(why.clone()); }
        }
        let creds = match self.assume().await {
            Ok(c) => c,
            Err(e) => {
                *self.refused.lock().unwrap() = Some((Instant::now() + REFUSAL, e.clone()));
                return Err(e);
            }
        };
        *self.refused.lock().unwrap() = None;
        let now = Instant::now();
        let refresh_at = creds.expires_mono.map_or(now + Duration::from_secs(600), |e| now + e.saturating_duration_since(now).mul_f64(0.8));
        *self.held.lock().unwrap() = Some(Held { creds: creds.clone(), refresh_at });
        Ok(take(creds))
    }

    async fn assume(&self) -> Result<StsCredentials, RoleError> {
        let who = &self.owner;
        let ask = serde_json::to_vec(&serde_json::json!({ "audience": STS_AUDIENCE })).unwrap();
        let bearer = format!("Bearer {}", self.maker_token);
        let (status, body) = post(&self.identity_url, &[("Content-Type", "application/json"), ("Authorization", &bearer)], &ask).await
            .map_err(|e| RoleError::Other(format!("the control plane gave no identity token for {who} ({e})")))?;
        if status != 200 { return Err(RoleError::Other(format!("the control plane gave no identity token for {who} ({})", why(status, &body)))); }
        let identity = serde_json::from_slice::<Value>(&body).ok().and_then(|v| v.get("token").and_then(Value::as_str).map(str::to_string))
            .ok_or_else(|| RoleError::Other(format!("the control plane gave no identity token for {who}")))?;
        let role = self.role();
        let form = form_urlencoded::Serializer::new(String::new())
            .append_pair("Action", "AssumeRoleWithWebIdentity").append_pair("Version", "2011-06-15")
            .append_pair("RoleArn", &role).append_pair("RoleSessionName", &self.session_name())
            .append_pair("WebIdentityToken", &identity).append_pair("DurationSeconds", "3600").finish();
        let sts = self.sts_endpoint.clone().unwrap_or_else(|| format!("https://sts.{}.amazonaws.com/", self.region));
        let (status, body) = post(&sts, &[("Content-Type", "application/x-www-form-urlencoded")], form.as_bytes()).await
            .map_err(|e| RoleError::Other(format!("STS gave no credentials for {who} ({e})")))?;
        if status == 400 || status == 403 {
            return Err(RoleError::Refused(format!("{who} has no AWS role here: STS refused {role} ({})", sts_why(status, &body))));
        }
        if status != 200 { return Err(RoleError::Other(format!("STS gave no credentials for {who} ({})", sts_why(status, &body)))); }
        let creds = parse_assume_role_xml(&String::from_utf8_lossy(&body)).map_err(|_| RoleError::Other(format!("STS answered with no credentials for {who}")))?;
        log_line(LOG_P, &format!("assumed {role} as {}", self.session_name()));
        Ok(creds)
    }

    /// Take over the credentials of the same session as it was before (it is being rebuilt), when
    /// its role, identity and maker's edge token are unchanged.
    pub fn carry_from(&self, old: &MakerRole) -> bool {
        if self.template != old.template || self.identity_url != old.identity_url || self.owner != old.owner || self.sandbox != old.sandbox || self.maker_token != old.maker_token { return false; }
        let held = old.held.lock().unwrap().clone();
        let carried = held.is_some();
        *self.held.lock().unwrap() = held;
        carried
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node_proxy::exchange::tests::jwt;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// A stub of the control plane's identity route (/identity) and STS (/sts), on one port.
    /// The identity token names the edge token's owner; STS refuses "eve".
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
                    let (status, answer) = if path == "/identity" {
                        let owner = auth.strip_prefix("Bearer ").map(crate::node_proxy::exchange::token_owner).unwrap_or_default();
                        assert!(body.contains("sts.amazonaws.com"), "the identity is asked for STS");
                        (200, format!(r#"{{"token":"id-{owner}"}}"#))
                    } else {
                        let who = body.split('&').find_map(|kv| kv.strip_prefix("WebIdentityToken=")).unwrap_or("").trim_start_matches("id-").to_string();
                        if who == "eve" {
                            (403, "<ErrorResponse><Error><Code>AccessDenied</Code><Message>Not authorized to perform sts:AssumeRoleWithWebIdentity</Message></Error></ErrorResponse>".to_string())
                        } else {
                            c3.fetch_add(1, Ordering::SeqCst);
                            (200, format!("<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>ASIA{}</AccessKeyId><SecretAccessKey>secret-{who}</SecretAccessKey><SessionToken>session-{who}</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>", who.to_uppercase()))
                        }
                    };
                    let resp = format!("HTTP/1.1 {status} X\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}", answer.len());
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        (base, count, seen)
    }

    fn role(base: &str, owner: &str) -> MakerRole {
        MakerRole::new("arn:aws:iam::123456789012:role/people/{person}-dev", "us-west-2", "api", Some(&format!("{base}/sts")), &format!("{base}/identity"), owner, &jwt(serde_json::json!({ "owner": owner })))
    }

    #[tokio::test]
    async fn test_the_maker_gets_their_own_role_and_it_is_kept() {
        let (base, count, seen) = stub().await;
        let r = role(&base, "ada");
        assert_eq!(r.get().await.unwrap(), ("ASIAADA".to_string(), "secret-ada".to_string(), Some("session-ada".to_string())));
        r.get().await.unwrap();
        assert_eq!(count.load(Ordering::SeqCst), 1);
        let calls = seen.lock().unwrap().clone();
        assert!(calls.iter().any(|l| l.starts_with("/sts ") && l.contains("RoleArn=arn%3Aaws%3Aiam%3A%3A123456789012%3Arole%2Fpeople%2Fada-dev") && l.contains("RoleSessionName=sbx-ada-api")));
        // A rebuilt session keeps them when nothing changed; a new maker's edge token gets new ones.
        let same = role(&base, "ada");
        assert!(same.carry_from(&r));
        let other = MakerRole::new("arn:aws:iam::123456789012:role/people/{person}-dev", "us-west-2", "api", Some(&format!("{base}/sts")), &format!("{base}/identity"), "ada", &jwt(serde_json::json!({ "owner": "ada", "boot": 2 })));
        assert!(!other.carry_from(&r));
    }

    #[tokio::test]
    async fn test_a_refusal_is_said_without_secrets_and_remembered() {
        let (base, _, seen) = stub().await;
        let r = role(&base, "eve");
        match r.get().await {
            Err(RoleError::Refused(m)) => {
                assert!(m.contains("eve has no AWS role here") && m.contains("AccessDenied") && m.contains("people/eve-dev"), "{m}");
                assert!(!m.contains("id-eve"), "the identity token is never in an error");
            }
            other => panic!("{other:?}"),
        }
        let before = seen.lock().unwrap().len();
        assert!(matches!(r.get().await, Err(RoleError::Refused(_))));
        assert_eq!(seen.lock().unwrap().len(), before, "remembered: neither the control plane nor STS is asked again at once");
    }
}
