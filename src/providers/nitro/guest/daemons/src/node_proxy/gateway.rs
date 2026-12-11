use crate::node_proxy::config::{
    log_line, sha256_hex, GATEWAY_HOP_BY_HOP_HEADERS, MAX_GATEWAY_BODY, STREAM_CHUNK,
};
use crate::node_proxy::http::{
    connection_nominated_headers, copy_exactly, parse_and_validate_http_request,
    parse_http_status_and_headers, precheck_admin_headers, read_body_bytes, read_http_head_bytes,
    read_non100_response_head, send_json_response, send_simple_response,
    stream_parsed_http_response, verify_admin_hmac, BodyReadError, ParsedHttpRequest,
    ParsedHttpResponse, UpstreamConn,
};
use crate::node_proxy::session::NodeProxyState;
use bytes::BytesMut;
use rustls::pki_types::ServerName;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const MAX_AGENT_IDLE_PER_POD: usize = 4;
const MAX_AGENT_POOLED_PODS: usize = 256;
const AGENT_POOL_IDLE_TTL: Duration = Duration::from_secs(30);

static NOOP_WAKER_VTABLE: RawWakerVTable = RawWakerVTable::new(
    |ptr| RawWaker::new(ptr, &NOOP_WAKER_VTABLE),
    |_| {},
    |_| {},
    |_| {},
);

struct PooledAgentConn {
    conn: UpstreamConn,
    peer_fp: String,
    last_used: Instant,
}

/// Bounded per-pod-IP pool of idle HTTP/1.1 keep-alive connections to in-pod agents.
pub struct AgentConnPool {
    inner: Mutex<HashMap<String, Vec<PooledAgentConn>>>,
}

fn is_conn_idle_alive(conn: &mut UpstreamConn) -> bool {
    let raw = RawWaker::new(std::ptr::null(), &NOOP_WAKER_VTABLE);
    // SAFETY: NOOP_WAKER_VTABLE methods never dereference the pointer and perform no operations.
    let waker = unsafe { Waker::from_raw(raw) };
    let mut cx = Context::from_waker(&waker);
    let mut byte = [0u8; 1];
    let mut rbuf = ReadBuf::new(&mut byte);
    matches!(Pin::new(conn).poll_read(&mut cx, &mut rbuf), Poll::Pending)
}

impl Default for AgentConnPool {
    fn default() -> Self {
        Self::new()
    }
}

impl AgentConnPool {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
        }
    }

    pub fn borrow(&self, pod_ip: &str, expected_fp: &str) -> Option<(UpstreamConn, String)> {
        let now = Instant::now();
        let mut map = self.inner.lock().unwrap();
        let entries = map.get_mut(pod_ip)?;
        while let Some(mut entry) = entries.pop() {
            if now.duration_since(entry.last_used) >= AGENT_POOL_IDLE_TTL {
                continue;
            }
            if !expected_fp.is_empty()
                && (entry.peer_fp.len() != expected_fp.len()
                    || !bool::from(entry.peer_fp.as_bytes().ct_eq(expected_fp.as_bytes())))
            {
                continue;
            }
            if !is_conn_idle_alive(&mut entry.conn) {
                continue;
            }
            if entries.is_empty() {
                map.remove(pod_ip);
            }
            return Some((entry.conn, entry.peer_fp));
        }
        map.remove(pod_ip);
        None
    }

    pub fn put(&self, pod_ip: &str, peer_fp: String, mut conn: UpstreamConn) {
        if pod_ip.is_empty() || !is_conn_idle_alive(&mut conn) {
            return;
        }
        let now = Instant::now();
        let mut map = self.inner.lock().unwrap();
        if !map.contains_key(pod_ip) && map.len() >= MAX_AGENT_POOLED_PODS {
            Self::prune_expired_locked(&mut map, now);
            if map.len() >= MAX_AGENT_POOLED_PODS {
                if let Some(oldest_ip) = map
                    .iter()
                    .filter_map(|(k, v)| v.last().map(|e| (k.clone(), e.last_used)))
                    .min_by_key(|(_, ts)| *ts)
                    .map(|(k, _)| k)
                {
                    map.remove(&oldest_ip);
                }
            }
        }
        let entries = map.entry(pod_ip.to_string()).or_default();
        while entries.len() >= MAX_AGENT_IDLE_PER_POD {
            entries.remove(0);
        }
        entries.push(PooledAgentConn {
            conn,
            peer_fp,
            last_used: now,
        });
    }

    pub fn evict_ip(&self, pod_ip: &str) {
        if !pod_ip.is_empty() {
            self.inner.lock().unwrap().remove(pod_ip);
        }
    }

    pub fn prune_expired(&self) {
        let now = Instant::now();
        let mut map = self.inner.lock().unwrap();
        Self::prune_expired_locked(&mut map, now);
    }

    fn prune_expired_locked(map: &mut HashMap<String, Vec<PooledAgentConn>>, now: Instant) {
        map.retain(|_, entries| {
            entries.retain(|e| now.duration_since(e.last_used) < AGENT_POOL_IDLE_TTL);
            !entries.is_empty()
        });
    }
}

enum AgentForwardError {
    Connect(u16, String),
    WriteFailed,
    EmptyResponse,
    Protocol(String),
}

fn build_forward_req_bytes(
    method: &str,
    target_path: &str,
    fwd_headers: &[(String, String)],
) -> BytesMut {
    let mut req_head = BytesMut::with_capacity(512);
    req_head.extend_from_slice(format!("{method} {target_path} HTTP/1.1\r\n").as_bytes());
    for (k, v) in fwd_headers {
        req_head.extend_from_slice(k.as_bytes());
        req_head.extend_from_slice(b": ");
        req_head.extend_from_slice(v.as_bytes());
        req_head.extend_from_slice(b"\r\n");
    }
    req_head.extend_from_slice(b"\r\n");
    req_head
}

async fn write_upstream_request(up: &mut UpstreamConn, req_head: &[u8], body: &[u8]) -> bool {
    up.write_all(req_head).await.is_ok()
        && (body.is_empty() || up.write_all(body).await.is_ok())
        && up.flush().await.is_ok()
}

async fn dial_fresh_agent(
    state: &NodeProxyState,
    pod_ip: Ipv4Addr,
    expected_fp: &str,
) -> Result<(UpstreamConn, String), (u16, String)> {
    let target_addr = SocketAddr::new(IpAddr::V4(pod_ip), state.config.gateway_target_port);
    let tcp = match tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(target_addr)).await
    {
        Ok(Ok(t)) => t,
        Ok(Err(e)) => return Err((502, format!("agent gateway error: {e}"))),
        Err(_) => return Err((502, "agent gateway error: connect timeout".to_string())),
    };
    let _ = tcp.set_nodelay(true);

    if state.config.gateway_target_tls {
        let connector = TlsConnector::from(state.gateway_tls.clone());
        let sni = ServerName::try_from("sbx-agent".to_string())
            .map_err(|_| (502, "agent gateway error: invalid SNI".to_string()))?;
        let tls_stream =
            match tokio::time::timeout(Duration::from_secs(10), connector.connect(sni, tcp)).await {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => return Err((502, format!("agent gateway error: {e}"))),
                Err(_) => return Err((502, "agent gateway error: TLS timeout".to_string())),
            };
        let (_, conn) = tls_stream.get_ref();
        let actual_fp = conn
            .peer_certificates()
            .and_then(|certs| certs.first())
            .map(|c| sha256_hex(c.as_ref()))
            .unwrap_or_default();
        if !expected_fp.is_empty()
            && (actual_fp.len() != expected_fp.len()
                || !bool::from(actual_fp.as_bytes().ct_eq(expected_fp.as_bytes())))
        {
            return Err((
                502,
                "pod agent TLS certificate fingerprint mismatch".to_string(),
            ));
        }
        Ok((UpstreamConn::Tls(Box::new(tls_stream)), actual_fp))
    } else {
        Ok((UpstreamConn::Plain(tcp), String::new()))
    }
}

async fn acquire_agent_conn(
    state: &NodeProxyState,
    pod_ip: Ipv4Addr,
    pod_ip_str: &str,
    expected_fp: &str,
) -> Result<(UpstreamConn, String, bool), (u16, String)> {
    if let Some((conn, peer_fp)) = state.agent_pool.borrow(pod_ip_str, expected_fp) {
        return Ok((conn, peer_fp, true));
    }
    let (conn, peer_fp) = dial_fresh_agent(state, pod_ip, expected_fp).await?;
    Ok((conn, peer_fp, false))
}

#[allow(clippy::too_many_arguments)]
async fn send_agent_request_with_retry(
    state: &NodeProxyState,
    pod_ip: Ipv4Addr,
    pod_ip_str: &str,
    expected_fp: &str,
    req_head: &[u8],
    req_body: &[u8],
    head_timeout: Option<Duration>,
    allow_eof_retry: bool,
) -> Result<(UpstreamConn, String, Vec<u8>, ParsedHttpResponse), AgentForwardError> {
    let (mut up, mut peer_fp, mut reused) =
        acquire_agent_conn(state, pod_ip, pod_ip_str, expected_fp)
            .await
            .map_err(|(s, m)| AgentForwardError::Connect(s, m))?;

    if !write_upstream_request(&mut up, req_head, req_body).await {
        if !reused {
            return Err(AgentForwardError::WriteFailed);
        }
        let (fresh, fresh_fp) = dial_fresh_agent(state, pod_ip, expected_fp)
            .await
            .map_err(|(s, m)| AgentForwardError::Connect(s, m))?;
        up = fresh;
        peer_fp = fresh_fp;
        reused = false;
        if !write_upstream_request(&mut up, req_head, req_body).await {
            return Err(AgentForwardError::WriteFailed);
        }
    }

    let mut up_buf = Vec::with_capacity(4096);
    match read_non100_response_head(&mut up, &mut up_buf, head_timeout).await {
        Ok(Some(parsed)) => Ok((up, peer_fp, up_buf, parsed)),
        Ok(None) => {
            if !reused || !allow_eof_retry {
                return Err(AgentForwardError::EmptyResponse);
            }
            let (mut fresh, fresh_fp) = dial_fresh_agent(state, pod_ip, expected_fp)
                .await
                .map_err(|(s, m)| AgentForwardError::Connect(s, m))?;
            if !write_upstream_request(&mut fresh, req_head, req_body).await {
                return Err(AgentForwardError::WriteFailed);
            }
            up_buf.clear();
            match read_non100_response_head(&mut fresh, &mut up_buf, head_timeout).await {
                Ok(Some(parsed)) => Ok((fresh, fresh_fp, up_buf, parsed)),
                Ok(None) => Err(AgentForwardError::EmptyResponse),
                Err(e) => Err(AgentForwardError::Protocol(e)),
            }
        }
        Err(e) => Err(AgentForwardError::Protocol(e)),
    }
}

async fn send_agent_control(
    state: &NodeProxyState,
    pod_ip: Ipv4Addr,
    pod_ip_str: &str,
    expected_fp: &str,
    fwd_auth: Option<&str>,
    control_path: &str,
) -> Result<(), String> {
    let mut headers = Vec::with_capacity(4);
    headers.push((
        "Host".to_string(),
        format!("{pod_ip_str}:{}", state.config.gateway_target_port),
    ));
    if let Some(auth_val) = fwd_auth {
        if !auth_val.is_empty() {
            headers.push(("Authorization".to_string(), auth_val.to_string()));
        }
    }
    headers.push(("Content-Length".to_string(), "0".to_string()));
    headers.push(("Connection".to_string(), "keep-alive".to_string()));
    let req_head = build_forward_req_bytes("POST", control_path, &headers);

    let (mut up, peer_fp, mut up_buf, parsed) = send_agent_request_with_retry(
        state,
        pod_ip,
        pod_ip_str,
        expected_fp,
        &req_head,
        &[],
        Some(Duration::from_secs(30)),
        true,
    )
    .await
    .map_err(|e| match e {
        AgentForwardError::Connect(_, m) | AgentForwardError::Protocol(m) => m,
        AgentForwardError::WriteFailed => "failed writing control request to pod agent".to_string(),
        AgentForwardError::EmptyResponse => "empty control response from pod agent".to_string(),
    })?;

    let mut sink = tokio::io::sink();
    let (_ck, up_keep, _) = stream_parsed_http_response(
        "POST",
        &parsed,
        &[],
        &mut up,
        &mut up_buf,
        &mut sink,
        Some(Duration::from_secs(30)),
    )
    .await?;
    if up_keep {
        state.agent_pool.put(pod_ip_str, peer_fp, up);
    }
    if (200..300).contains(&parsed.status) {
        Ok(())
    } else {
        Err(format!(
            "agent {control_path} failed with HTTP {}",
            parsed.status
        ))
    }
}

fn is_rfc1918_or_cgnat(ip: Ipv4Addr) -> bool {
    let oct = ip.octets();
    // 10.0.0.0/8
    oct[0] == 10
        // 172.16.0.0/12
        || (oct[0] == 172 && (16..=31).contains(&oct[1]))
        // 192.168.0.0/16
        || (oct[0] == 192 && oct[1] == 168)
        // 100.64.0.0/10
        || (oct[0] == 100 && (64..=127).contains(&oct[1]))
}

fn validate_target_pod_ip(raw_ip: &str, allow_loopback: bool) -> Result<Ipv4Addr, (u16, String)> {
    let ip: Ipv4Addr = raw_ip
        .parse()
        .map_err(|_| (400, "invalid IPv4 podIp".to_string()))?;
    let oct = ip.octets();
    let is_reserved = (oct[0] & 0xf0) == 0xf0; // 240.0.0.0/4
    if ip.is_link_local() || ip.is_multicast() || ip.is_unspecified() || is_reserved {
        return Err((403, format!("forbidden target podIp: {raw_ip}")));
    }
    if ip.is_loopback() {
        if allow_loopback {
            return Ok(ip);
        }
        return Err((403, format!("forbidden loopback podIp: {raw_ip}")));
    }
    if is_rfc1918_or_cgnat(ip) {
        return Ok(ip);
    }
    Err((403, format!("forbidden non-private podIp: {raw_ip}")))
}

/// Parses `/pods/<podIp>/v1` or `/pods/<podIp>/v1/<rest>` into `(pod_ip, rest)`.
fn parse_gateway_path(path: &str) -> Option<(&str, &str)> {
    let after_pods = path.strip_prefix("/pods/")?;
    let (pod_ip, after_ip) = after_pods.split_once('/')?;
    if pod_ip.is_empty() {
        return None;
    }
    if after_ip == "v1" {
        return Some((pod_ip, ""));
    }
    if let Some(rest) = after_ip.strip_prefix("v1/") {
        // Reconstruct slice including leading `/`
        let slash_idx = path.len() - rest.len() - 1;
        return Some((pod_ip, &path[slash_idx..]));
    }
    None
}

pub async fn handle_gateway_conn(mut stream: TcpStream, state: Arc<NodeProxyState>) {
    let _ = stream.set_nodelay(true);
    let mut client_buf = Vec::with_capacity(4096);

    loop {
        let head_end =
            match read_http_head_bytes(&mut stream, &mut client_buf, Some(Duration::from_secs(30)))
                .await
            {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
        let req = match parse_and_validate_http_request(&client_buf[..head_end]) {
            Ok(r) => {
                client_buf.drain(..head_end);
                r
            }
            Err(e) => {
                let _ = send_json_response(
                    &mut stream,
                    400,
                    "Bad Request",
                    json!({ "error": e }),
                    true,
                )
                .await;
                break;
            }
        };

        let method = req.method.to_ascii_uppercase();
        let raw_target = req.target.clone();
        let (path, raw_query) = match raw_target.split_once('?') {
            Some((p, q)) => (p, q),
            None => (raw_target.as_str(), ""),
        };
        let client_close = req
            .header_first("Connection")
            .is_some_and(|v| v.eq_ignore_ascii_case("close"));

        if method == "GET" && (path == "/livez" || path == "/readyz") {
            if send_simple_response(
                &mut stream,
                200,
                "OK",
                b"ok\n",
                "text/plain; charset=utf-8",
                false,
            )
            .await
            .is_err()
            {
                break;
            }
            if client_close {
                break;
            }
            continue;
        }

        let is_ws = req
            .header_first("Upgrade")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("websocket"));
        if is_ws {
            let conn_hdr = req
                .header_all("Connection")
                .join(",")
                .to_ascii_lowercase();
            let ws_key = req.header_first("Sec-WebSocket-Key").unwrap_or("").trim();
            let has_body_hdr = req.content_length.is_some() || req.has_chunked;
            if method != "GET" || !conn_hdr.contains("upgrade") || ws_key.is_empty() || has_body_hdr
            {
                let _ = send_json_response(
                    &mut stream,
                    400,
                    "Bad Request",
                    json!({ "error": "invalid websocket upgrade request" }),
                    true,
                )
                .await;
                break;
            }
        }

        let ts_hdr = req.header_first("X-Sbx-Timestamp");
        let sig_hdr = req.header_first("X-Sbx-Signature");
        if let Err(err) = precheck_admin_headers(ts_hdr, sig_hdr) {
            let _ = send_json_response(
                &mut stream,
                401,
                "Unauthorized",
                json!({ "error": err }),
                true,
            )
            .await;
            break;
        }

        let raw_body = if is_ws {
            Vec::new()
        } else {
            match read_body_bytes(
                &mut stream,
                &mut client_buf,
                &req,
                MAX_GATEWAY_BODY,
                Duration::from_secs(60),
            )
            .await
            {
                Ok(b) => b,
                Err(BodyReadError::PayloadTooLarge(e)) => {
                    let _ = send_json_response(
                        &mut stream,
                        413,
                        "Payload Too Large",
                        json!({ "error": e }),
                        true,
                    )
                    .await;
                    break;
                }
                Err(BodyReadError::BadRequest(e)) => {
                    let _ = send_json_response(
                        &mut stream,
                        400,
                        "Bad Request",
                        json!({ "error": e }),
                        true,
                    )
                    .await;
                    break;
                }
                Err(BodyReadError::Io(_)) => break,
            }
        };

        if let Err(err) = verify_admin_hmac(
            &state.config.agent_hmac_key,
            &method,
            &raw_target,
            &raw_body,
            ts_hdr,
            sig_hdr,
        ) {
            let _ = send_json_response(
                &mut stream,
                401,
                "Unauthorized",
                json!({ "error": err }),
                true,
            )
            .await;
            break;
        }

        if method == "GET" && path == "/health" {
            if send_json_response(
                &mut stream,
                200,
                "OK",
                json!({ "ok": true, "bootId": state.boot_id }),
                false,
            )
            .await
            .is_err()
            {
                break;
            }
            if client_close {
                break;
            }
            continue;
        }

        let Some((pod_ip_str, rest)) = parse_gateway_path(path) else {
            let _ = send_json_response(
                &mut stream,
                404,
                "Not Found",
                json!({ "error": "expected /pods/{podIp}/v1/{rest}" }),
                false,
            )
            .await;
            if client_close {
                break;
            }
            continue;
        };
        if rest.contains("..") || rest.contains('\r') || rest.contains('\n') {
            let _ = send_json_response(
                &mut stream,
                400,
                "Bad Request",
                json!({ "error": "invalid target path" }),
                false,
            )
            .await;
            if client_close {
                break;
            }
            continue;
        }
        let pod_ip = match validate_target_pod_ip(pod_ip_str, state.config.allow_loopback_target) {
            Ok(ip) => ip,
            Err((status, err)) => {
                let reason = if status == 403 {
                    "Forbidden"
                } else {
                    "Bad Request"
                };
                let _ = send_json_response(
                    &mut stream,
                    status,
                    reason,
                    json!({ "error": err }),
                    false,
                )
                .await;
                if client_close {
                    break;
                }
                continue;
            }
        };

        let expected_fp = req
            .header_first("X-Sbx-Agent-Cert-Sha256")
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if !expected_fp.is_empty()
            && (expected_fp.len() != 64 || !expected_fp.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            let _ = send_json_response(
                &mut stream,
                400,
                "Bad Request",
                json!({ "error": "invalid X-Sbx-Agent-Cert-Sha256" }),
                false,
            )
            .await;
            if client_close {
                break;
            }
            continue;
        }

        let target_path = if raw_query.is_empty() {
            format!("/v1{rest}")
        } else {
            format!("/v1{rest}?{raw_query}")
        };
        let fwd_auth = req
            .header_first("X-Sbx-Agent-Auth")
            .or_else(|| req.header_first("Authorization"))
            .map(str::to_string);

        if !is_ws && method == "POST" && rest == "/claim-session" {
            if !handle_claim_session(
                &mut stream,
                &state,
                &method,
                &raw_target,
                raw_query,
                ts_hdr,
                &req,
                &raw_body,
                pod_ip,
                pod_ip_str,
                &expected_fp,
                fwd_auth.as_deref(),
                client_close,
            )
            .await
            {
                break;
            }
            continue;
        }

        let mut skip_hdrs: HashSet<String> = [
            "host",
            "x-sbx-timestamp",
            "x-sbx-signature",
            "x-sbx-agent-auth",
            "x-sbx-agent-cert-sha256",
            "authorization",
            "transfer-encoding",
            "content-length",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        if !is_ws {
            for h in GATEWAY_HOP_BY_HOP_HEADERS {
                skip_hdrs.insert((*h).to_string());
            }
            for h in connection_nominated_headers(&req.headers) {
                skip_hdrs.insert(h);
            }
        }

        let mut fwd_headers: Vec<(String, String)> = Vec::with_capacity(req.headers.len() + 4);
        fwd_headers.push((
            "Host".into(),
            format!("{pod_ip_str}:{}", state.config.gateway_target_port),
        ));
        if let Some(ref auth_val) = fwd_auth {
            if !auth_val.is_empty() {
                fwd_headers.push(("Authorization".into(), auth_val.clone()));
            }
        }
        for (k, v) in &req.headers {
            if !skip_hdrs.contains(&k.to_ascii_lowercase()) {
                fwd_headers.push((k.clone(), v.clone()));
            }
        }
        if !is_ws {
            if !raw_body.is_empty() || matches!(method.as_str(), "POST" | "PUT" | "PATCH") {
                fwd_headers.push(("Content-Length".into(), raw_body.len().to_string()));
            }
            fwd_headers.push(("Connection".into(), "keep-alive".into()));
        }

        let req_head = build_forward_req_bytes(&method, &target_path, &fwd_headers);

        if is_ws {
            let (mut up, _) = match dial_fresh_agent(&state, pod_ip, &expected_fp).await {
                Ok(v) => v,
                Err((_, err)) => {
                    let _ = send_json_response(
                        &mut stream,
                        502,
                        "Bad Gateway",
                        json!({ "error": err }),
                        true,
                    )
                    .await;
                    break;
                }
            };
            if !write_upstream_request(&mut up, &req_head, &raw_body).await {
                let _ = send_json_response(
                    &mut stream,
                    502,
                    "Bad Gateway",
                    json!({ "error": "agent gateway error: failed writing to pod agent" }),
                    true,
                )
                .await;
                break;
            }

            let mut up_buf = Vec::with_capacity(4096);
            let resp_end =
                match read_http_head_bytes(&mut up, &mut up_buf, Some(Duration::from_secs(60)))
                    .await
                {
                    Ok(0) => {
                        let _ = send_json_response(
                            &mut stream,
                            502,
                            "Bad Gateway",
                            json!({ "error": "empty upgrade response from pod agent" }),
                            true,
                        )
                        .await;
                        break;
                    }
                    Ok(n) => n,
                    Err(e) => {
                        let _ = send_json_response(
                            &mut stream,
                            502,
                            "Bad Gateway",
                            json!({ "error": format!("agent gateway error: {e}") }),
                            true,
                        )
                        .await;
                        break;
                    }
                };

            let resp_head = up_buf[..resp_end].to_vec();
            up_buf.drain(..resp_end);
            let parsed_resp = match parse_http_status_and_headers(&resp_head) {
                Ok(p) => p,
                Err(e) => {
                    let _ = send_json_response(
                        &mut stream,
                        502,
                        "Bad Gateway",
                        json!({ "error": format!("agent gateway error: {e}") }),
                        true,
                    )
                    .await;
                    break;
                }
            };
            if stream.write_all(&resp_head).await.is_err() || stream.flush().await.is_err() {
                break;
            }
            if parsed_resp.status == 101 {
                if !client_buf.is_empty() {
                    if up.write_all(&client_buf).await.is_err() || up.flush().await.is_err() {
                        break;
                    }
                    client_buf.clear();
                }
                if !up_buf.is_empty() {
                    if stream.write_all(&up_buf).await.is_err() || stream.flush().await.is_err() {
                        break;
                    }
                    up_buf.clear();
                }
                pump_bidirectional_ws(stream, up).await;
                return;
            }
            if let Some(cl) = parsed_resp.content_length {
                let _ = copy_exactly(
                    &mut up,
                    &mut up_buf,
                    &mut stream,
                    cl,
                    Some(Duration::from_secs(60)),
                )
                .await;
            }
            break;
        }

        let is_safe_eof_retry = matches!(method.as_str(), "GET" | "HEAD")
            || matches!(rest, "/health" | "/start" | "/abort-claim");
        let (mut up, peer_fp, mut up_buf, parsed) = match send_agent_request_with_retry(
            &state,
            pod_ip,
            pod_ip_str,
            &expected_fp,
            &req_head,
            &raw_body,
            Some(Duration::from_secs(600)),
            is_safe_eof_retry,
        )
        .await
        {
            Ok(v) => v,
            Err(AgentForwardError::Connect(status, err)) => {
                log_line(&format!(
                    "gateway forward error: {pod_ip_str} {target_path} {err}"
                ));
                let reason = if status == 502 { "Bad Gateway" } else { "Error" };
                let _ = send_json_response(
                    &mut stream,
                    status,
                    reason,
                    json!({ "error": format!("agent gateway error: {err}") }),
                    true,
                )
                .await;
                break;
            }
            Err(AgentForwardError::Protocol(err)) => {
                log_line(&format!(
                    "gateway forward error: {pod_ip_str} {target_path} {err}"
                ));
                let _ = send_json_response(
                    &mut stream,
                    502,
                    "Bad Gateway",
                    json!({ "error": format!("agent gateway error: {err}") }),
                    true,
                )
                .await;
                break;
            }
            Err(AgentForwardError::WriteFailed) => {
                let _ = send_json_response(
                    &mut stream,
                    502,
                    "Bad Gateway",
                    json!({ "error": "agent gateway error: failed writing to pod agent" }),
                    true,
                )
                .await;
                break;
            }
            Err(AgentForwardError::EmptyResponse) => {
                let _ = send_json_response(
                    &mut stream,
                    502,
                    "Bad Gateway",
                    json!({ "error": "agent gateway error: empty response from pod agent" }),
                    true,
                )
                .await;
                break;
            }
        };

        match stream_parsed_http_response(
            &method,
            &parsed,
            &[],
            &mut up,
            &mut up_buf,
            &mut stream,
            None,
        )
        .await
        {
            Ok((keep, up_keep, _)) => {
                if up_keep {
                    state.agent_pool.put(pod_ip_str, peer_fp, up);
                }
                if !keep || client_close {
                    break;
                }
            }
            Err(e) => {
                log_line(&format!(
                    "gateway forward error: {pod_ip_str} {target_path} {e}"
                ));
                break;
            }
        }
    }

    let _ = stream.shutdown().await;
}

#[allow(clippy::too_many_arguments)]
async fn handle_claim_session(
    stream: &mut TcpStream,
    state: &Arc<NodeProxyState>,
    method: &str,
    raw_target: &str,
    raw_query: &str,
    ts_hdr: Option<&str>,
    req: &ParsedHttpRequest,
    raw_body: &[u8],
    pod_ip: Ipv4Addr,
    pod_ip_str: &str,
    expected_fp: &str,
    fwd_auth: Option<&str>,
    client_close: bool,
) -> bool {
    let body_val: Value = match serde_json::from_slice::<Value>(raw_body) {
        Ok(v) if v.is_object() => v,
        _ => {
            let _ = send_json_response(
                stream,
                400,
                "Bad Request",
                json!({ "error": "claim-session body must be JSON object" }),
                true,
            )
            .await;
            return false;
        }
    };
    let Some(claim_obj) = body_val.get("claim").and_then(|v| v.as_object()) else {
        let _ = send_json_response(
            stream,
            400,
            "Bad Request",
            json!({ "error": "claim-session requires claim object" }),
            true,
        )
        .await;
        return false;
    };

    let raw_session = body_val.get("session");
    let has_session = matches!(raw_session, Some(v) if !v.is_null());
    let mut session_id = String::new();
    let mut session_val = Value::Null;
    if has_session {
        let Some(sid) = body_val
            .get("sessionId")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            let _ = send_json_response(
                stream,
                400,
                "Bad Request",
                json!({ "error": "claim-session requires non-empty sessionId when session is set" }),
                true,
            )
            .await;
            return false;
        };
        let Some(sess_obj) = raw_session.and_then(|v| v.as_object()) else {
            let _ = send_json_response(
                stream,
                400,
                "Bad Request",
                json!({ "error": "claim-session session must be an object" }),
                true,
            )
            .await;
            return false;
        };
        let admin_sig = req.header_first("X-Sbx-Admin-Signature");
        if let Err(err) = verify_admin_hmac(
            &state.config.hmac_key,
            method,
            raw_target,
            raw_body,
            ts_hdr,
            admin_sig,
        ) {
            let _ = send_json_response(
                stream,
                401,
                "Unauthorized",
                json!({ "error": format!("admin signature invalid: {err}") }),
                true,
            )
            .await;
            return false;
        }
        let sess_ip = sess_obj
            .get("podIp")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("");
        if sess_ip != pod_ip_str {
            let _ = send_json_response(
                stream,
                400,
                "Bad Request",
                json!({ "error": "session.podIp must match target podIp" }),
                true,
            )
            .await;
            return false;
        }
        session_id = sid.to_string();
        session_val = raw_session.unwrap().clone();
    }

    let auto_start = body_val
        .get("autoStart")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let mut fwd_claim = claim_obj.clone();
    fwd_claim.insert(
        "deferStart".to_string(),
        Value::Bool(has_session || !auto_start),
    );
    let claim_bytes = match serde_json::to_vec(&Value::Object(fwd_claim)) {
        Ok(b) => b,
        Err(e) => {
            let _ = send_json_response(
                stream,
                400,
                "Bad Request",
                json!({ "error": format!("failed serializing claim payload: {e}") }),
                true,
            )
            .await;
            return false;
        }
    };

    let claim_target = if raw_query.is_empty() {
        "/v1/claim".to_string()
    } else {
        format!("/v1/claim?{raw_query}")
    };
    let mut fwd_headers = Vec::with_capacity(5);
    fwd_headers.push((
        "Host".to_string(),
        format!("{pod_ip_str}:{}", state.config.gateway_target_port),
    ));
    if let Some(auth_val) = fwd_auth {
        if !auth_val.is_empty() {
            fwd_headers.push(("Authorization".to_string(), auth_val.to_string()));
        }
    }
    fwd_headers.push(("Content-Type".to_string(), "application/json".to_string()));
    fwd_headers.push(("Content-Length".to_string(), claim_bytes.len().to_string()));
    fwd_headers.push(("Connection".to_string(), "keep-alive".to_string()));
    let req_head = build_forward_req_bytes("POST", &claim_target, &fwd_headers);

    let (mut up, peer_fp, mut up_buf, parsed) = match send_agent_request_with_retry(
        state,
        pod_ip,
        pod_ip_str,
        expected_fp,
        &req_head,
        &claim_bytes,
        Some(Duration::from_secs(600)),
        true,
    )
    .await
    {
        Ok(v) => v,
        Err(AgentForwardError::Connect(status, err)) => {
            log_line(&format!(
                "gateway claim-session error: {pod_ip_str} {claim_target} {err}"
            ));
            let reason = if status == 502 { "Bad Gateway" } else { "Error" };
            let _ = send_json_response(
                stream,
                status,
                reason,
                json!({ "error": format!("agent gateway error: {err}") }),
                true,
            )
            .await;
            return false;
        }
        Err(AgentForwardError::Protocol(err)) => {
            log_line(&format!(
                "gateway claim-session error: {pod_ip_str} {claim_target} {err}"
            ));
            let _ = send_json_response(
                stream,
                502,
                "Bad Gateway",
                json!({ "error": format!("agent gateway error: {err}") }),
                true,
            )
            .await;
            return false;
        }
        Err(AgentForwardError::WriteFailed) => {
            let _ = send_json_response(
                stream,
                502,
                "Bad Gateway",
                json!({ "error": "agent gateway error: failed writing to pod agent" }),
                true,
            )
            .await;
            return false;
        }
        Err(AgentForwardError::EmptyResponse) => {
            let _ = send_json_response(
                stream,
                502,
                "Bad Gateway",
                json!({ "error": "agent gateway error: empty response from pod agent" }),
                true,
            )
            .await;
            return false;
        }
    };

    if parsed.status != 200 {
        match stream_parsed_http_response(
            method,
            &parsed,
            &[],
            &mut up,
            &mut up_buf,
            stream,
            None,
        )
        .await
        {
            Ok((keep, up_keep, _)) => {
                if up_keep {
                    state.agent_pool.put(pod_ip_str, peer_fp, up);
                }
                return keep && !client_close;
            }
            Err(e) => {
                log_line(&format!(
                    "gateway claim-session forward error: {pod_ip_str} {claim_target} {e}"
                ));
                return false;
            }
        }
    }

    let mut session_registered = false;
    let mut agent_started = !has_session && auto_start;
    if has_session {
        let st_c = state.clone();
        let sid_c = session_id.clone();
        let sess_c = session_val.clone();
        let upsert_res =
            tokio::task::spawn_blocking(move || st_c.upsert_session(&sid_c, &sess_c)).await;
        let upsert_err = match upsert_res {
            Ok(Ok(_)) => None,
            Ok(Err(e)) => Some(e),
            Err(e) => Some(format!("session upsert task failed: {e}")),
        };
        if let Some(err) = upsert_err {
            let _ = send_agent_control(
                state,
                pod_ip,
                pod_ip_str,
                expected_fp,
                fwd_auth,
                "/v1/abort-claim",
            )
            .await;
            drop(up);
            let _ = send_json_response(
                stream,
                400,
                "Bad Request",
                json!({ "error": err }),
                true,
            )
            .await;
            return false;
        }
        session_registered = true;
        if auto_start {
            match send_agent_control(
                state,
                pod_ip,
                pod_ip_str,
                expected_fp,
                fwd_auth,
                "/v1/start",
            )
            .await
            {
                Ok(()) => {
                    agent_started = true;
                }
                Err(e) => {
                    log_line(&format!(
                        "gateway claim-session autoStart /v1/start failed for {pod_ip_str}: {e}"
                    ));
                }
            }
        }
    }

    let reg_hdr = if session_registered { "1" } else { "0" };
    let started_hdr = if agent_started { "1" } else { "0" };
    let extra_headers = [
        ("X-Sbx-Session-Registered", reg_hdr),
        ("X-Sbx-Agent-Started", started_hdr),
    ];
    match stream_parsed_http_response(
        method,
        &parsed,
        &extra_headers,
        &mut up,
        &mut up_buf,
        stream,
        None,
    )
    .await
    {
        Ok((keep, up_keep, _)) => {
            if up_keep {
                state.agent_pool.put(pod_ip_str, peer_fp, up);
            }
            keep && !client_close
        }
        Err(e) => {
            log_line(&format!(
                "gateway claim-session stream error: {pod_ip_str} {claim_target} {e}"
            ));
            false
        }
    }
}

async fn pump_bidirectional_ws(client: TcpStream, upstream: UpstreamConn) {
    let (mut c_read, mut c_write) = tokio::io::split(client);
    let (mut u_read, mut u_write) = tokio::io::split(upstream);

    let mut c2u = tokio::spawn(async move {
        let mut buf = [0u8; STREAM_CHUNK];
        loop {
            match c_read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if u_write.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    if u_write.flush().await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = u_write.shutdown().await;
    });

    let mut u2c = tokio::spawn(async move {
        let mut buf = [0u8; STREAM_CHUNK];
        loop {
            match u_read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if c_write.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    if c_write.flush().await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = c_write.shutdown().await;
    });

    tokio::select! {
        _ = &mut c2u => {
            if tokio::time::timeout(Duration::from_millis(500), &mut u2c).await.is_err() {
                u2c.abort();
            }
        }
        _ = &mut u2c => {
            if tokio::time::timeout(Duration::from_millis(500), &mut c2u).await.is_err() {
                c2u.abort();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node_proxy::certs::{ensure_egress_ca, CertManager};
    use crate::node_proxy::config::{hex_lower, now_unix_secs, sha256_hex, K8sWatchConfig, NodeProxyConfig};
    use ring::hmac;
    use std::fs;
    use tokio::net::TcpListener;

    fn test_gateway_state(dir: &std::path::Path, target_port: u16) -> Arc<NodeProxyState> {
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
            hmac_key: b"admin-key-1".to_vec(),
            agent_hmac_key: b"agent-key-2".to_vec(),
            state_file: None,
            identity_token_file: "/nonexistent".into(),
            sts_endpoint: None,
            allow_loopback_target: true,
            require_pod_uid: false,
            gateway_target_port: target_port,
            gateway_target_tls: false,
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
        Arc::new(NodeProxyState::new(cfg, cert, key, certs).unwrap())
    }

    fn sign_hmac(key: &[u8], method: &str, target: &str, ts: &str, body: &[u8]) -> String {
        let canonical = format!(
            "{}\n{}\n{}\n{}",
            method.to_ascii_uppercase(),
            target,
            ts,
            sha256_hex(body)
        );
        let hk = hmac::Key::new(hmac::HMAC_SHA256, key);
        hex_lower(hmac::sign(&hk, canonical.as_bytes()).as_ref())
    }

    async fn send_gw_post(
        state: Arc<NodeProxyState>,
        target: &str,
        body: &[u8],
        include_admin_sig: bool,
        admin_key_override: Option<&[u8]>,
    ) -> (u16, Vec<(String, String)>, String) {
        let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gw_addr = gw_listener.local_addr().unwrap();
        let st_srv = state.clone();
        let srv = tokio::spawn(async move {
            let (sock, _) = gw_listener.accept().await.unwrap();
            handle_gateway_conn(sock, st_srv).await;
        });

        let mut client = TcpStream::connect(gw_addr).await.unwrap();
        let ts = format!("{:.3}", now_unix_secs());
        let agent_sig = sign_hmac(&state.config.agent_hmac_key, "POST", target, &ts, body);
        let admin_sig_hdr = if include_admin_sig {
            let k = admin_key_override.unwrap_or(&state.config.hmac_key);
            format!("X-Sbx-Admin-Signature: {}\r\n", sign_hmac(k, "POST", target, &ts, body))
        } else {
            String::new()
        };
        let head = format!(
            "POST {target} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer tok-1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nX-Sbx-Timestamp: {ts}\r\nX-Sbx-Signature: {agent_sig}\r\n{admin_sig_hdr}Connection: close\r\n\r\n",
            body.len()
        );
        client.write_all(head.as_bytes()).await.unwrap();
        client.write_all(body).await.unwrap();
        client.flush().await.unwrap();

        let mut raw = Vec::new();
        client.read_to_end(&mut raw).await.unwrap();
        let _ = srv.await;
        let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let parsed = parse_http_status_and_headers(&raw[..split + 4]).unwrap();
        let rest = &raw[split + 4..];
        let body_str = if parsed.has_chunked {
            let mut dec = Vec::new();
            let mut pos = 0;
            while pos < rest.len() {
                let line_end = rest[pos..].windows(2).position(|w| w == b"\r\n").unwrap() + pos;
                let sz_str = std::str::from_utf8(&rest[pos..line_end]).unwrap().trim();
                let sz = usize::from_str_radix(sz_str, 16).unwrap();
                pos = line_end + 2;
                if sz == 0 {
                    break;
                }
                dec.extend_from_slice(&rest[pos..pos + sz]);
                pos += sz + 2;
            }
            String::from_utf8(dec).unwrap()
        } else {
            String::from_utf8_lossy(rest).to_string()
        };
        (parsed.status, parsed.headers, body_str)
    }

    async fn make_loopback_conn_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (c, s) = tokio::join!(TcpStream::connect(addr), listener.accept());
        (c.unwrap(), s.unwrap().0)
    }

    #[tokio::test]
    async fn test_agent_conn_pool_borrow_lifo_evict_and_fp_check() {
        let pool = AgentConnPool::new();
        let (c1, s1) = make_loopback_conn_pair().await;
        let (c2, s2) = make_loopback_conn_pair().await;

        let _p1 = c1.local_addr().unwrap().port();
        let p2 = c2.local_addr().unwrap().port();
        pool.put("10.0.0.1", "fp_a".into(), UpstreamConn::Plain(c1));
        pool.put("10.0.0.1", "fp_b".into(), UpstreamConn::Plain(c2));

        // LIFO returns c2 first, only when expected_fp matches or is empty.
        let (borrowed, fp) = pool.borrow("10.0.0.1", "fp_b").expect("lifo c2");
        assert_eq!(fp, "fp_b");
        if let UpstreamConn::Plain(ref sock) = borrowed {
            assert_eq!(sock.local_addr().unwrap().port(), p2);
        } else {
            panic!("expected plain");
        }
        drop(borrowed);

        // Wrong expected_fp discards mismatched c1 entry rather than returning it.
        assert!(pool.borrow("10.0.0.1", "wrong_fp").is_none());
        assert!(pool.borrow("10.0.0.1", "").is_none());

        // Dead peer (EOF) is detected by is_conn_idle_alive and discarded.
        let (c3, s3) = make_loopback_conn_pair().await;
        drop(s3);
        tokio::time::sleep(Duration::from_millis(20)).await;
        pool.put("10.0.0.2", "fp_3".into(), UpstreamConn::Plain(c3));
        assert!(pool.borrow("10.0.0.2", "fp_3").is_none());

        // evict_ip removes healthy pooled entries for that IP.
        let (c4, _s4) = make_loopback_conn_pair().await;
        let (c5, _s5) = make_loopback_conn_pair().await;
        pool.put("10.0.0.3", "".into(), UpstreamConn::Plain(c4));
        pool.put("10.0.0.4", "".into(), UpstreamConn::Plain(c5));
        pool.evict_ip("10.0.0.3");
        assert!(pool.borrow("10.0.0.3", "").is_none());
        assert!(pool.borrow("10.0.0.4", "").is_some());

        let _ = (s1, s2);
    }

    #[tokio::test]
    async fn test_claim_session_rejects_bad_admin_sig_and_pod_ip_mismatch() {
        let dir = std::env::temp_dir().join(format!("sbx-gw-rej-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_port = mock_listener.local_addr().unwrap().port();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_srv = hits.clone();
        let agent_task = tokio::spawn(async move {
            while let Ok(Ok((mut s, _))) = tokio::time::timeout(Duration::from_millis(200), mock_listener.accept()).await {
                hits_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = s.shutdown().await;
            }
        });

        let st = test_gateway_state(&dir, mock_port);
        let target = "/pods/127.0.0.1/v1/claim-session";

        // 1. Missing admin sig when session is present -> 401
        let body_good_ip = serde_json::to_vec(&json!({
            "claim": { "sandbox": "sbx-1" },
            "sessionId": "pod-1-b1",
            "session": { "podName": "pod-1", "podUid": "u1", "podIp": "127.0.0.1", "ttlSeconds": 60 },
            "autoStart": true,
        }))
        .unwrap();
        let (status, _, _) = send_gw_post(st.clone(), target, &body_good_ip, false, None).await;
        assert_eq!(status, 401);

        // 2. Wrong admin key -> 401
        let (status, _, _) = send_gw_post(st.clone(), target, &body_good_ip, true, Some(b"wrong-admin")).await;
        assert_eq!(status, 401);

        // 3. Valid admin sig but mismatched session.podIp -> 400
        let body_bad_ip = serde_json::to_vec(&json!({
            "claim": { "sandbox": "sbx-1" },
            "sessionId": "pod-1-b1",
            "session": { "podName": "pod-1", "podUid": "u1", "podIp": "10.0.0.99", "ttlSeconds": 60 },
            "autoStart": true,
        }))
        .unwrap();
        let (status, _, _) = send_gw_post(st.clone(), target, &body_bad_ip, true, None).await;
        assert_eq!(status, 400);

        agent_task.abort();
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(st.lookup_by_ip("127.0.0.1").is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_claim_session_409_does_not_mutate_sessions() {
        let dir = std::env::temp_dir().join(format!("sbx-gw-409-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_port = mock_listener.local_addr().unwrap().port();
        let agent_task = tokio::spawn(async move {
            let (mut sock, _) = mock_listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let head_end = read_http_head_bytes(&mut sock, &mut buf, Some(Duration::from_secs(5))).await.unwrap();
            let req = parse_and_validate_http_request(&buf[..head_end]).unwrap();
            buf.drain(..head_end);
            let _ = read_body_bytes(&mut sock, &mut buf, &req, 1024 * 1024, Duration::from_secs(5)).await.unwrap();
            let body = br#"{"error":"already claimed"}"#;
            let resp = format!("HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
            sock.write_all(resp.as_bytes()).await.unwrap();
            sock.write_all(body).await.unwrap();
            sock.flush().await.unwrap();
        });

        let st = test_gateway_state(&dir, mock_port);
        let body = serde_json::to_vec(&json!({
            "claim": { "sandbox": "sbx-1" },
            "sessionId": "pod-1-b1",
            "session": { "podName": "pod-1", "podUid": "u1", "podIp": "127.0.0.1", "ttlSeconds": 60 },
            "autoStart": true,
        }))
        .unwrap();
        let (status, hdrs, _) = send_gw_post(st.clone(), "/pods/127.0.0.1/v1/claim-session?stream=1", &body, true, None).await;
        assert_eq!(status, 409);
        assert!(hdrs.iter().all(|(k, _)| !k.eq_ignore_ascii_case("X-Sbx-Session-Registered")));
        assert!(st.lookup_by_ip("127.0.0.1").is_none());
        let _ = agent_task.await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_claim_session_200_registers_session_and_autostarts() {
        let dir = std::env::temp_dir().join(format!("sbx-gw-200-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_port = mock_listener.local_addr().unwrap().port();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let started_tx = Arc::new(Mutex::new(Some(started_tx)));
        let st = test_gateway_state(&dir, mock_port);
        let st_chk = st.clone();

        let agent_task = tokio::spawn(async move {
            let mut started_rx = Some(started_rx);
            for _ in 0..2 {
                let (mut sock, _) = mock_listener.accept().await.unwrap();
                let tx_c = started_tx.clone();
                let rx_opt = started_rx.take();
                let st_inner = st_chk.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let head_end = read_http_head_bytes(&mut sock, &mut buf, Some(Duration::from_secs(5))).await.unwrap();
                    let req = parse_and_validate_http_request(&buf[..head_end]).unwrap();
                    buf.drain(..head_end);
                    let raw = read_body_bytes(&mut sock, &mut buf, &req, 1024 * 1024, Duration::from_secs(5)).await.unwrap();
                    if req.target.starts_with("/v1/claim") {
                        let parsed: Value = serde_json::from_slice(&raw).unwrap();
                        assert_eq!(parsed["deferStart"], true);
                        sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n").await.unwrap();
                        sock.flush().await.unwrap();
                        if let Some(rx) = rx_opt {
                            rx.await.unwrap();
                        }
                        let msg = b"S:ready\n";
                        let chunk = format!("{:x}\r\n", msg.len());
                        sock.write_all(chunk.as_bytes()).await.unwrap();
                        sock.write_all(msg).await.unwrap();
                        sock.write_all(b"\r\n0\r\n\r\n").await.unwrap();
                        sock.flush().await.unwrap();
                    } else if req.target == "/v1/start" {
                        // Session MUST already be registered in NodeProxyState before /v1/start arrives.
                        assert!(st_inner.lookup_by_ip("127.0.0.1").is_some());
                        sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"ok\":true}").await.unwrap();
                        sock.flush().await.unwrap();
                        if let Some(tx) = tx_c.lock().unwrap().take() {
                            let _ = tx.send(());
                        }
                    } else {
                        panic!("unexpected target {}", req.target);
                    }
                });
            }
        });

        let body = serde_json::to_vec(&json!({
            "claim": { "sandbox": "sbx-1" },
            "sessionId": "pod-1-b1",
            "session": { "podName": "pod-1", "podUid": "u1", "podIp": "127.0.0.1", "ttlSeconds": 60 },
            "autoStart": true,
        }))
        .unwrap();
        let (status, hdrs, out_body) = send_gw_post(st.clone(), "/pods/127.0.0.1/v1/claim-session?stream=1", &body, true, None).await;
        assert_eq!(status, 200);
        assert_eq!(out_body, "S:ready\n");
        let reg = hdrs.iter().find(|(k, _)| k.eq_ignore_ascii_case("X-Sbx-Session-Registered")).map(|(_, v)| v.as_str());
        let started = hdrs.iter().find(|(k, _)| k.eq_ignore_ascii_case("X-Sbx-Agent-Started")).map(|(_, v)| v.as_str());
        assert_eq!(reg, Some("1"));
        assert_eq!(started, Some("1"));
        assert_eq!(st.lookup_by_ip("127.0.0.1").unwrap().session_id, "pod-1-b1");
        let _ = agent_task.await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_claim_session_200_autostart_false_skips_start() {
        let dir = std::env::temp_dir().join(format!("sbx-gw-nostart-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_port = mock_listener.local_addr().unwrap().port();
        let start_called = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let sc_srv = start_called.clone();

        let agent_task = tokio::spawn(async move {
            let (mut sock, _) = mock_listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let head_end = read_http_head_bytes(&mut sock, &mut buf, Some(Duration::from_secs(5))).await.unwrap();
            let req = parse_and_validate_http_request(&buf[..head_end]).unwrap();
            buf.drain(..head_end);
            let raw = read_body_bytes(&mut sock, &mut buf, &req, 1024 * 1024, Duration::from_secs(5)).await.unwrap();
            if req.target == "/v1/start" {
                sc_srv.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            let parsed: Value = serde_json::from_slice(&raw).unwrap();
            assert_eq!(parsed["deferStart"], true);
            sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n8\r\nS:ready\n\r\n0\r\n\r\n").await.unwrap();
            sock.flush().await.unwrap();
        });

        let st = test_gateway_state(&dir, mock_port);
        let body = serde_json::to_vec(&json!({
            "claim": { "sandbox": "sbx-1" },
            "sessionId": "pod-1-b2",
            "session": { "podName": "pod-1", "podUid": "u1", "podIp": "127.0.0.1", "ttlSeconds": 60 },
            "autoStart": false,
        }))
        .unwrap();
        let (status, hdrs, out_body) = send_gw_post(st.clone(), "/pods/127.0.0.1/v1/claim-session?stream=1", &body, true, None).await;
        assert_eq!(status, 200);
        assert_eq!(out_body, "S:ready\n");
        let reg = hdrs.iter().find(|(k, _)| k.eq_ignore_ascii_case("X-Sbx-Session-Registered")).map(|(_, v)| v.as_str());
        let started = hdrs.iter().find(|(k, _)| k.eq_ignore_ascii_case("X-Sbx-Agent-Started")).map(|(_, v)| v.as_str());
        assert_eq!(reg, Some("1"));
        assert_eq!(started, Some("0"));
        assert!(!start_called.load(std::sync::atomic::Ordering::SeqCst));
        let _ = agent_task.await;
        let _ = fs::remove_dir_all(&dir);
    }
}
