//! Which connection to an origin may take another request: one that had only GETs, for a GET.
//!
//! A sandbox's connection has at most one connection to the origin, and nobody else gets it: no
//! pool. It is kept only when it is beyond doubt, on both sides, where the request and the answer
//! ended. For anything else the origin is told `Connection: close`, as every request was before.

use std::mem::MaybeUninit;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::AsyncWriteExt;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::common::http::{read_response_head_noting, HttpHeaders, ParsedHttpRequest, ParsedHttpResponse, UpstreamConn};
use crate::common::sha256_hex;

/// How long a connection waits for the next GET. Shorter than servers usually wait: 5 s for Node
/// and Apache, 60 s and more for load balancers.
pub const IDLE: Duration = Duration::from_secs(4);
/// Then a new one, so that a new address or certificate of the origin is seen.
pub const MAX_AGE: Duration = Duration::from_secs(60);
/// An origin that does not even acknowledge what was sent for so long is gone.
const GONE: Duration = Duration::from_secs(10);
/// Sandbox connections, on this node and of one sandbox, that may keep one. Past it: as before.
pub const MAX_KEPT: usize = 2048;
pub const MAX_KEPT_PER_SESSION: usize = 128;

/// `AWS4-HMAC-SHA256 Credential=<key>/<day>/<region>/<service>/...`: the part that stays the same
/// from one request to the next.
fn sigv4_scope(auth: &str) -> Option<&str> {
    auth.strip_prefix("AWS4-HMAC-SHA256")?.split_once("Credential=")?.1.split([',', ' ']).next()
}

fn is_credential_name(lower: &str) -> bool {
    ["auth", "token", "cookie", "secret", "credential", "api-key", "apikey"].iter().any(|p| lower.contains(p))
}

/// Whose request it is, as the origin sees it: a digest of every credential in it. Read off the
/// request as it goes out, and not told by the code that adds credentials: a header the client
/// did not send with this value is the proxy's, whichever rule put it there.
pub fn who(req: &ParsedHttpRequest, out: &[(String, String)]) -> String {
    let mut parts = Vec::new();
    for (k, v) in out {
        let kl = k.to_ascii_lowercase();
        if matches!(kl.as_str(), "host" | "content-length" | "x-amz-date") { continue; }
        let added = !req.headers.iter().any(|(ck, cv)| ck.eq_ignore_ascii_case(k) && cv == v);
        if !added && !is_credential_name(&kl) { continue; }
        let scope = if kl == "authorization" { sigv4_scope(v) } else { None };
        parts.push(format!("{added}:{kl}:{}", scope.unwrap_or(v)));
    }
    sha256_hex(parts.join("\n").as_bytes())
}

/// A name that some servers read as one that decides where a message ends or whose it is.
fn is_look_alike(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    if n.contains("method-override") || matches!(n.as_str(), "x-http-method" | "x-method") { return true; }
    n.contains('_') && matches!(n.replace('_', "-").as_str(), "content-length" | "transfer-encoding" | "host" | "connection")
}

fn is_clean(headers: &[(String, String)]) -> bool {
    headers.iter().all(|(k, v)| !is_look_alike(k) && !v.chars().any(|c| (c < ' ' && c != '\t') || c == '\x7f'))
}

fn only_keep_alive(m: &impl HttpHeaders) -> bool {
    m.header_all("Connection").iter().flat_map(|v| v.split(',')).all(|t| { let t = t.trim(); t.is_empty() || t.eq_ignore_ascii_case("keep-alive") })
}

/// A GET without a body, and everyone who reads it, as it came and as it goes out (`out`), agrees
/// that it has none.
pub fn is_plain_get(req: &ParsedHttpRequest, out: &[(String, String)]) -> bool {
    req.method == "GET" && !req.is_http10 && !req.has_chunked && req.content_length.unwrap_or(0) == 0 && req.target.is_ascii()
        && only_keep_alive(req) && req.header_first("Upgrade").is_none()
        && is_clean(&req.headers) && is_clean(out)
        && out.iter().filter(|(k, _)| k.eq_ignore_ascii_case("content-length")).all(|(_, v)| v == "0")
        && !out.iter().any(|(k, _)| ["transfer-encoding", "connection", "upgrade", "trailer", "te"].iter().any(|n| k.eq_ignore_ascii_case(n)))
}

/// The answer has a body whose end is told in one way, and is not one that says the origin did not
/// follow the request (400, 408, 413...) or is in trouble (5xx).
pub fn is_plain_answer(a: &ParsedHttpResponse) -> bool {
    a.status_line.starts_with("HTTP/1.1 ")
        && matches!(a.status, 200..=203 | 206 | 300..=303 | 307 | 308 | 401..=404 | 409 | 410 | 412 | 416 | 422 | 429)
        && (a.has_chunked != a.content_length.is_some())
        && only_keep_alive(a) && a.header_first("Upgrade").is_none() && is_clean(&a.headers)
}

pub struct Kept { up: UpstreamConn, who: String, opened: Instant, since: Instant }

impl Kept {
    pub fn new(up: UpstreamConn, who: String, opened: Instant) -> Self { Self { up, who, opened, since: Instant::now() } }

    pub fn time_left(&self) -> Duration {
        IDLE.saturating_sub(self.since.elapsed()).min(MAX_AGE.saturating_sub(self.opened.elapsed()))
    }

    /// The connection, for a GET of `who`'s, when it is still good.
    pub fn take(mut self, who: &str) -> Option<(UpstreamConn, Instant)> {
        let good = self.who == who && !self.time_left().is_zero() && is_silent(&mut self.up);
        good.then_some((self.up, self.opened))
    }
}

/// Open, and the origin has sent nothing. The second look asks the kernel itself: the runtime may
/// not have heard yet of a close that is already here.
fn is_silent(up: &mut UpstreamConn) -> bool {
    if !up.is_idle_alive() { return false; }
    let mut one = [MaybeUninit::<u8>::uninit(); 1];
    matches!(socket2::SockRef::from(up.tcp_ref()).peek(&mut one), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock)
}

pub struct Answered { pub up: UpstreamConn, pub up_buf: Vec<u8>, pub interim: bool, pub head: Result<Option<ParsedHttpResponse>, String> }

/// Sends a GET on a kept connection and reads the answer's head. None when the origin was closing
/// it, or is gone: it ended without a byte of an answer, or with the 408 that some servers send to
/// a connection that asked nothing for long. The GET then goes again, on a new connection.
pub async fn ask(mut up: UpstreamConn, req_head: &[u8], max_head: usize, timeout: Duration) -> Option<Answered> {
    let _ = socket2::SockRef::from(up.tcp_ref()).set_tcp_user_timeout(Some(GONE));
    async { up.write_all(req_head).await?; up.flush().await }.await.ok()?;
    let (mut up_buf, mut interim, asked) = (Vec::with_capacity(4096), false, Instant::now());
    let head = read_response_head_noting(&mut up, &mut up_buf, max_head, Some(timeout), &mut interim).await;
    let closed = match &head {
        Ok(Some(a)) => a.status == 408,
        Ok(None) => true,
        Err(_) => up_buf.is_empty() && asked.elapsed() < timeout,
    };
    if closed && !interim { None } else { Some(Answered { up, up_buf, interim, head }) }
}

/// A sandbox connection's place among those that may keep one, until it ends.
pub struct Slot { _node: OwnedSemaphorePermit, _session: OwnedSemaphorePermit }

pub fn slot(node: &Arc<Semaphore>, session: &Arc<Semaphore>) -> Option<Slot> {
    Some(Slot { _session: session.clone().try_acquire_owned().ok()?, _node: node.clone().try_acquire_owned().ok()? })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::http::{parse_and_validate_http_request, parse_http_status_and_headers};

    fn req(s: &str) -> ParsedHttpRequest { parse_and_validate_http_request(s.replace('\n', "\r\n").as_bytes(), false).unwrap() }
    fn h(v: &[(&str, &str)]) -> Vec<(String, String)> { v.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect() }

    #[test]
    fn test_only_a_plain_get_keeps_the_connection() {
        let plain = |head: &str| {
            let r = req(&format!("{head}\n\n"));
            let out: Vec<_> = r.headers.iter().filter(|(k, _)| !k.eq_ignore_ascii_case("connection")).cloned().collect();
            is_plain_get(&r, &out)
        };
        for head in ["GET / HTTP/1.1\nHost: a", "GET / HTTP/1.1\nConnection: keep-alive", "GET / HTTP/1.1\nContent-Length: 0"] { assert!(plain(head), "{head}"); }
        for head in ["POST / HTTP/1.1\nContent-Length: 0", "PUT / HTTP/1.1\nContent-Length: 5", "PATCH / HTTP/1.1", "DELETE / HTTP/1.1", "HEAD / HTTP/1.1", "OPTIONS * HTTP/1.1", "get / HTTP/1.1",
            "GET / HTTP/1.0", "GET / HTTP/1.0\nConnection: keep-alive", "GET / HTTP/1.1\nContent-Length: 5", "GET / HTTP/1.1\nTransfer-Encoding: chunked",
            "GET / HTTP/1.1\nConnection: close", "GET / HTTP/1.1\nConnection: keep-alive, x-a", "GET / HTTP/1.1\nUpgrade: websocket", "GET / HTTP/1.1\nTE: trailers", "GET / HTTP/1.1\nContent_Length: 5",
            "GET / HTTP/1.1\nTransfer_Encoding: chunked", "GET / HTTP/1.1\nX-HTTP-Method-Override: HEAD", "GET / HTTP/1.1\nX-A: b\0c", "GET /\u{e9} HTTP/1.1"] { assert!(!plain(head), "{head}"); }
        // As it goes out, after a rule added to it.
        let r = req("GET / HTTP/1.1\n\n");
        for out in [h(&[("Content-Length", "5")]), h(&[("Transfer-Encoding", "chunked")]), h(&[("Connection", "x")])] { assert!(!is_plain_get(&r, &out), "{out:?}"); }
    }

    #[test]
    fn test_only_a_plain_answer_keeps_the_connection() {
        let plain = |s: &str| is_plain_answer(&parse_http_status_and_headers(format!("{s}\n\n").replace('\n', "\r\n").as_bytes()).unwrap());
        for s in ["HTTP/1.1 200 OK\nContent-Length: 1", "HTTP/1.1 404 No\nTransfer-Encoding: chunked", "HTTP/1.1 200\nContent-Length: 0\nConnection: Keep-Alive"] { assert!(plain(s), "{s}"); }
        for s in ["HTTP/1.0 200 OK\nContent-Length: 1\nConnection: keep-alive", "HTTP/1.1 200 OK", "HTTP/1.1 204 No\nContent-Length: 0", "HTTP/1.1 304 No\nContent-Length: 9", "HTTP/1.1 101 S\nContent-Length: 0",
            "HTTP/1.1 400 Bad\nContent-Length: 0", "HTTP/1.1 500 X\nContent-Length: 0", "HTTP/1.1 200 OK\nContent-Length: 1\nConnection: close", "HTTP/1.1 200 OK\nContent-Length: 1\nConnection: upgrade\nUpgrade: h2c"] { assert!(!plain(s), "{s}"); }
    }

    #[test]
    fn test_who_a_request_is() {
        let r = req("GET / HTTP/1.1\nAuthorization: token its-own\nAccept: a\n\n");
        let own = who(&r, &h(&[("Authorization", "token its-own"), ("Accept", "a")]));
        assert_eq!(own, who(&r, &h(&[("Host", "a"), ("Authorization", "token its-own")])));
        let added = who(&r, &h(&[("Authorization", "token real")]));
        assert_ne!(added, own);
        assert_ne!(added, who(&r, &h(&[("Authorization", "token rotated")])));
        // A rule's header, whatever its name.
        assert_ne!(who(&r, &h(&[("X-Any", "one")])), who(&r, &h(&[("X-Any", "two")])));
        // An AWS signature: the same for the next request of the same key and session.
        let aws = |key: &str, sig: &str, token: &str| who(&r, &h(&[("Authorization", &format!("AWS4-HMAC-SHA256 Credential={key}/20260101/us-east-1/s3/aws4_request, SignedHeaders=host, Signature={sig}")), ("X-Amz-Date", sig), ("X-Amz-Security-Token", token)]));
        assert_eq!(aws("A", "1", "t"), aws("A", "2", "t"));
        assert_ne!(aws("A", "1", "t"), aws("B", "1", "t"));
        assert_ne!(aws("A", "1", "t"), aws("A", "1", "u"));
    }
}
