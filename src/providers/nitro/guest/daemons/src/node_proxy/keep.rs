//! Which connection to an origin may take another request.
//!
//! A sandbox's connection has at most one connection to the origin, and nobody else gets it: no
//! pool. It is kept only when it is beyond doubt, on both sides, where the request and the answer
//! ended. For anything else the origin is told `Connection: close`, as every request was before.

use std::mem::MaybeUninit;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWriteExt, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::common::http::{read_response_head_noting, HttpHeaders, ParsedHttpRequest, ParsedHttpResponse, UpstreamConn};
use crate::common::sha256_hex;

/// How long a connection waits for a request that can go again (a GET) if the origin closed it
/// meanwhile. Shorter than servers usually wait: 5 s for Node and Apache, 60 s and more for
/// load balancers.
pub const IDLE: Duration = Duration::from_secs(4);
/// And for one that must not go twice.
pub const IDLE_ONCE: Duration = Duration::from_millis(1800);
/// Then a new one, so that a new address or certificate of the origin is seen.
pub const MAX_AGE: Duration = Duration::from_secs(60);
/// An origin that does not even acknowledge what was sent for so long is gone.
#[cfg(target_os = "linux")]
const GONE: Duration = Duration::from_secs(10);
/// Sandbox connections, on this node and of one sandbox, that may keep one. Past it: as before.
pub const MAX_KEPT: usize = 2048;
pub const MAX_KEPT_PER_SESSION: usize = 128;

/// Whose request it is, as the origin sees it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Who {
    /// Of the host and every credential in the request.
    digest: String,
    /// The proxy added a credential that whoever reads it can use (a token, a rule's header). An
    /// AWS signature is not one: it is good for its own request only.
    pub secret: bool,
}

/// `AWS4-HMAC-SHA256 Credential=<key>/<day>/<region>/<service>/...`: the part that stays the same
/// from one request to the next.
fn sigv4_scope(auth: &str) -> Option<&str> {
    auth.strip_prefix("AWS4-HMAC-SHA256")?.split_once("Credential=")?.1.split([',', ' ']).next()
}

fn is_credential_name(lower: &str) -> bool {
    ["auth", "token", "cookie", "secret", "credential", "api-key", "apikey"].iter().any(|p| lower.contains(p))
}

/// Read off the request as it goes out, and not told by the code that adds credentials: a header
/// the client did not send with this value is the proxy's, whichever rule put it there.
pub fn who(host: &str, req: &ParsedHttpRequest, out: &[(String, String)]) -> Who {
    let from_client = |k: &str, v: &str| req.headers.iter().any(|(ck, cv)| ck.eq_ignore_ascii_case(k) && cv == v);
    let signed = out.iter().any(|(k, v)| k.eq_ignore_ascii_case("authorization") && sigv4_scope(v).is_some() && !from_client(k, v));
    let mut secret = false;
    let mut parts = vec![format!("host:{host}")];
    for (k, v) in out {
        let kl = k.to_ascii_lowercase();
        if matches!(kl.as_str(), "host" | "content-length" | "transfer-encoding" | "connection" | "x-amz-date") { continue; }
        let added = !from_client(k, v);
        if !added && !is_credential_name(&kl) { continue; }
        let scope = if kl == "authorization" { sigv4_scope(v) } else { None };
        if added && scope.is_none() && !(signed && kl == "x-amz-security-token") { secret = true; }
        parts.push(format!("{added}:{kl}:{}", scope.unwrap_or(v)));
    }
    Who { digest: sha256_hex(parts.join("\n").as_bytes()), secret }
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

/// Everyone who reads this request, as it came and as it goes out, agrees on where it ends. It
/// goes out as `out` with `body` bytes after it, or, with None, in chunks, whose every size the
/// proxy writes itself. `left_over`: bytes came after it already.
pub fn is_plain_request(req: &ParsedHttpRequest, out: &[(String, String)], body: Option<u64>, left_over: bool) -> bool {
    let method_fits = match req.method.as_str() {
        "GET" | "DELETE" => body == Some(0) && !req.has_chunked,
        "POST" | "PUT" | "PATCH" => req.content_length.is_some() || req.has_chunked,
        _ => false,
    };
    let all = |name: &str| -> Vec<&str> { out.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str()).collect() };
    let (lengths, codings) = (all("content-length"), all("transfer-encoding"));
    let length_fits = match (body, &lengths[..], &codings[..]) {
        (None, [], ["chunked"]) => req.has_chunked,
        (Some(0), [], []) => req.content_length.is_none() && !req.has_chunked,
        (Some(b), [n], []) => *n == b.to_string(),
        _ => false,
    };
    method_fits && length_fits && !left_over && !req.is_http10 && req.target.is_ascii()
        && only_keep_alive(req) && req.header_first("Upgrade").is_none()
        && is_clean(&req.headers) && is_clean(out)
        && !out.iter().any(|(k, _)| ["connection", "upgrade", "trailer", "te"].iter().any(|n| k.eq_ignore_ascii_case(n)))
}

/// The answer has a body whose end is told in one way, and is not one that says the origin did not
/// follow the request (400, 408, 413...) or is in trouble (5xx).
pub fn is_plain_answer(a: &ParsedHttpResponse) -> bool {
    a.status_line.starts_with("HTTP/1.1 ")
        && matches!(a.status, 200..=203 | 206 | 300..=303 | 307 | 308 | 401..=404 | 409 | 410 | 412 | 416 | 422 | 429)
        && (a.has_chunked != a.content_length.is_some())
        && only_keep_alive(a) && a.header_first("Upgrade").is_none() && is_clean(&a.headers)
}

pub struct Kept { up: UpstreamConn, who: Who, opened: Instant, since: Instant }

impl Kept {
    pub fn new(up: UpstreamConn, who: Who, opened: Instant) -> Self { Self { up, who, opened, since: Instant::now() } }

    pub fn time_left(&self) -> Duration {
        IDLE.saturating_sub(self.since.elapsed()).min(MAX_AGE.saturating_sub(self.opened.elapsed()))
    }

    /// The connection, for a request of `who`'s, when it is still good.
    pub fn take(mut self, who: &Who, can_repeat: bool) -> Option<(UpstreamConn, Instant)> {
        let good = self.who == *who && !self.time_left().is_zero() && (can_repeat || self.since.elapsed() < IDLE_ONCE) && is_silent(&mut self.up);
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

/// Whether the origin answers already, right after the last of the body went: it may not have
/// waited for it. What it sent goes to `up_buf`.
pub fn answers_already(up: &mut UpstreamConn, up_buf: &mut Vec<u8>) -> bool {
    let mut tmp = [0u8; 4096];
    let mut rb = ReadBuf::new(&mut tmp);
    match Pin::new(up).poll_read(&mut Context::from_waker(Waker::noop()), &mut rb) {
        Poll::Pending => false,
        Poll::Ready(_) => { up_buf.extend_from_slice(rb.filled()); true }
    }
}

pub struct Answered { pub up: UpstreamConn, pub up_buf: Vec<u8>, pub interim: bool, pub head: Result<Option<ParsedHttpResponse>, String> }

/// Sends a GET on a kept connection and reads the answer's head. None when the origin was closing
/// it, or is gone: it ended without a byte of an answer, or with the 408 that some servers send to
/// a connection that asked nothing for long. The GET then goes again, on a new connection.
pub async fn ask(mut up: UpstreamConn, req_head: &[u8], max_head: usize, timeout: Duration) -> Option<Answered> {
    #[cfg(target_os = "linux")]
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
    fn test_only_a_plain_request_keeps_the_connection() {
        let plain = |head: &str, body: u64| {
            let r = req(&format!("{head}\n\n"));
            let out: Vec<_> = r.headers.iter().filter(|(k, _)| !k.eq_ignore_ascii_case("connection")).cloned().collect();
            is_plain_request(&r, &out, if r.has_chunked { None } else { Some(body) }, false)
        };
        for (head, body) in [("GET / HTTP/1.1\nHost: a", 0), ("GET / HTTP/1.1\nConnection: keep-alive", 0), ("GET / HTTP/1.1\nContent-Length: 0", 0),
            ("DELETE /x HTTP/1.1", 0), ("POST / HTTP/1.1\nContent-Length: 5", 5), ("PUT / HTTP/1.1\nContent-Length: 0", 0), ("PUT / HTTP/1.1\nTransfer-Encoding: chunked", 0)] {
            assert!(plain(head, body), "{head}");
        }
        for (head, body) in [("GET / HTTP/1.0", 0), ("GET / HTTP/1.0\nConnection: keep-alive", 0), ("HEAD / HTTP/1.1", 0), ("OPTIONS * HTTP/1.1", 0), ("get / HTTP/1.1", 0),
            ("GET / HTTP/1.1\nContent-Length: 5", 5), ("DELETE / HTTP/1.1\nContent-Length: 5", 5), ("POST / HTTP/1.1", 0), ("GET / HTTP/1.1\nTransfer-Encoding: chunked", 0), ("DELETE / HTTP/1.1\nTransfer-Encoding: chunked", 0), ("POST / HTTP/1.1\nTransfer-Encoding: chunked\nTrailer: x-a", 0),
            ("POST / HTTP/1.1\nContent-Length: 05", 5), ("GET / HTTP/1.1\nConnection: close", 0), ("GET / HTTP/1.1\nConnection: keep-alive, x-a", 0),
            ("POST / HTTP/1.1\nConnection: content-length\nContent-Length: 5", 5), ("GET / HTTP/1.1\nUpgrade: websocket", 0), ("GET / HTTP/1.1\nContent_Length: 5", 0),
            ("GET / HTTP/1.1\nTransfer_Encoding: chunked", 0), ("GET / HTTP/1.1\nX-HTTP-Method-Override: HEAD", 0), ("GET / HTTP/1.1\nX-A: b\0c", 0), ("GET /\u{e9} HTTP/1.1", 0)] {
            assert!(!plain(head, body), "{head}");
        }
        // As it goes out: the length was dropped (nominated by Connection), doubled, or is another.
        let r = req("POST / HTTP/1.1\nContent-Length: 5\n\n");
        assert!(is_plain_request(&r, &h(&[("Content-Length", "5")]), Some(5), false));
        for out in [h(&[]), h(&[("Content-Length", "5"), ("content-length", "5")]), h(&[("Content-Length", "4")]), h(&[("Content-Length", "5"), ("Transfer-Encoding", "chunked")])] {
            assert!(!is_plain_request(&r, &out, Some(5), false) && !is_plain_request(&r, &out, None, false), "{out:?}");
        }
        assert!(!is_plain_request(&r, &h(&[("Content-Length", "5")]), Some(5), true));
        // Chunks that were read whole to be signed go out with a length.
        let r = req("POST / HTTP/1.1\nTransfer-Encoding: chunked\n\n");
        assert!(is_plain_request(&r, &h(&[("Content-Length", "5")]), Some(5), false));
        for out in [h(&[]), h(&[("Transfer-Encoding", "chunked"), ("Content-Length", "5")]), h(&[("Transfer-Encoding", "chunked"), ("Transfer-Encoding", "chunked")])] {
            assert!(!is_plain_request(&r, &out, None, false), "{out:?}");
        }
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
        let own = who("a", &r, &h(&[("Host", "a"), ("Authorization", "token its-own"), ("Accept", "a")]));
        assert!(!own.secret);
        let added = who("a", &r, &h(&[("Host", "a"), ("Authorization", "token real"), ("Accept", "a")]));
        assert!(added.secret && added != own);
        assert_ne!(added, who("a", &r, &h(&[("Authorization", "token rotated")])));
        assert_ne!(added, who("b", &r, &h(&[("Authorization", "token real")])));
        // A rule's header, whatever its name.
        assert!(who("a", &r, &h(&[("X-Any", "real")])).secret);
        // An AWS signature: the same for the next request of the same key, and nothing to steal.
        let aws = |key: &str, sig: &str, token: &str| who("a", &r, &h(&[("Authorization", &format!("AWS4-HMAC-SHA256 Credential={key}/20260101/us-east-1/s3/aws4_request, SignedHeaders=host, Signature={sig}")), ("X-Amz-Date", sig), ("X-Amz-Security-Token", token)]));
        assert!(!aws("A", "1", "t").secret);
        assert_eq!(aws("A", "1", "t"), aws("A", "2", "t"));
        assert_ne!(aws("A", "1", "t"), aws("B", "1", "t"));
        assert_ne!(aws("A", "1", "t"), aws("A", "1", "u"));
        // The token header alone, from a rule, is a secret like any other.
        assert!(who("a", &r, &h(&[("X-Amz-Security-Token", "t")])).secret);
    }
}
