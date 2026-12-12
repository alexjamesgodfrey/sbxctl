use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{json, Map, Value};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use crate::common::http::{
    connection_nominated_headers, copy_exactly, dial_upstream, format_http_head,
    parse_http_status_and_headers, read_http_head_bytes, read_next_http_request,
    read_non100_response_head, read_signed_body, send_json, send_response,
    stream_parsed_http_response, verify_admin_hmac, ConnPool, HttpHeaders, ParsedHttpResponse,
    UpstreamConn, GATEWAY_HOP_BY_HOP_HEADERS,
};
use crate::common::{ct_eq_str, is_rfc1918_or_cgnat, log_line};
use crate::node_proxy::config::{DEFAULT_HMAC_WINDOW_SECONDS, MAX_GATEWAY_BODY};
use crate::node_proxy::session::NodeProxyState;

const MAX_HEAD_BYTES: usize = 131_072;
const LOG_P: &str = "node-proxy";

pub struct AgentConnPool(ConnPool<String, String>);

impl Default for AgentConnPool {
    fn default() -> Self { Self::new() }
}

impl AgentConnPool {
    pub fn new() -> Self { Self(ConnPool::new(Duration::from_secs(30), 256, 4, 1024)) }

    pub fn borrow(&self, pod_ip: &str, expected_fp: &str) -> Option<(UpstreamConn, String)> {
        self.0.borrow_matching(&pod_ip.to_string(), |fp| expected_fp.is_empty() || ct_eq_str(fp, expected_fp))
    }

    pub fn put(&self, pod_ip: &str, peer_fp: String, conn: UpstreamConn) {
        if !pod_ip.is_empty() { self.0.put(pod_ip.to_string(), peer_fp, conn); }
    }

    pub fn evict_ip(&self, pod_ip: &str) {
        if !pod_ip.is_empty() { self.0.evict_key(&pod_ip.to_string()); }
    }

    pub fn prune_expired(&self) { self.0.prune_expired(); }
}

enum AgentForwardError { Connect(u16, String), WriteFailed, EmptyResponse, Protocol(String) }

impl AgentForwardError {
    fn into_status_msg(self) -> (u16, String) {
        match self {
            Self::Connect(s, m) => (s, m),
            Self::Protocol(m) => (502, m),
            Self::WriteFailed => (502, "failed writing to pod agent".into()),
            Self::EmptyResponse => (502, "empty response from pod agent".into()),
        }
    }
}

fn validate_target_pod_ip(raw_ip: &str, allow_loopback: bool) -> Result<Ipv4Addr, (u16, String)> {
    let ip: Ipv4Addr = raw_ip.parse().map_err(|_| (400, "invalid IPv4 podIp".to_string()))?;
    if ip.is_link_local() || ip.is_multicast() || ip.is_unspecified() || (ip.octets()[0] & 0xf0) == 0xf0 {
        return Err((403, format!("forbidden target podIp: {raw_ip}")));
    }
    if ip.is_loopback() {
        return if allow_loopback { Ok(ip) } else { Err((403, format!("forbidden loopback podIp: {raw_ip}"))) };
    }
    if is_rfc1918_or_cgnat(ip) { Ok(ip) } else { Err((403, format!("forbidden non-private podIp: {raw_ip}"))) }
}

fn parse_gateway_path(path: &str) -> Option<(&str, &str)> {
    let (pod_ip, after_ip) = path.strip_prefix("/pods/")?.split_once('/')?;
    if pod_ip.is_empty() { return None; }
    if after_ip == "v1" { return Some((pod_ip, "")); }
    after_ip.strip_prefix("v1/").map(|rest| (pod_ip, &path[path.len() - rest.len() - 1..]))
}

async fn dial_fresh_agent(state: &NodeProxyState, pod_ip: Ipv4Addr, expected_fp: &str) -> Result<(UpstreamConn, String), (u16, String)> {
    let tls = state.config.gateway_target_tls.then_some((&state.gateway_tls, "sbx-agent"));
    let conn = dial_upstream(&pod_ip.to_string(), state.config.gateway_target_port, Some(IpAddr::V4(pod_ip)), tls, Duration::from_secs(10), "agent gateway")
        .await
        .map_err(|e| (502, e))?;
    let actual_fp = conn.peer_cert_sha256().unwrap_or_default();
    if state.config.gateway_target_tls && !expected_fp.is_empty() && !ct_eq_str(&actual_fp, expected_fp) {
        return Err((502, "pod agent TLS certificate fingerprint mismatch".into()));
    }
    Ok((conn, actual_fp))
}

async fn write_upstream_req(up: &mut UpstreamConn, req_head: &[u8], body: &[u8]) -> bool {
    up.write_all(req_head).await.is_ok() && (body.is_empty() || up.write_all(body).await.is_ok()) && up.flush().await.is_ok()
}

#[allow(clippy::too_many_arguments)]
async fn send_agent_request_with_retry(
    state: &NodeProxyState, pod_ip: Ipv4Addr, pod_ip_str: &str, expected_fp: &str,
    req_head: &[u8], req_body: &[u8], head_timeout: Option<Duration>, allow_eof_retry: bool,
) -> Result<(UpstreamConn, String, Vec<u8>, ParsedHttpResponse), AgentForwardError> {
    let (mut up, mut fp, mut reused) = match state.agent_pool.borrow(pod_ip_str, expected_fp) {
        Some((c, f)) => (c, f, true),
        None => {
            let (c, f) = dial_fresh_agent(state, pod_ip, expected_fp).await.map_err(|(s, m)| AgentForwardError::Connect(s, m))?;
            (c, f, false)
        }
    };
    if !write_upstream_req(&mut up, req_head, req_body).await {
        if !reused { return Err(AgentForwardError::WriteFailed); }
        let (fresh, f_fp) = dial_fresh_agent(state, pod_ip, expected_fp).await.map_err(|(s, m)| AgentForwardError::Connect(s, m))?;
        up = fresh; fp = f_fp; reused = false;
        if !write_upstream_req(&mut up, req_head, req_body).await { return Err(AgentForwardError::WriteFailed); }
    }
    let mut up_buf = Vec::with_capacity(4096);
    match read_non100_response_head(&mut up, &mut up_buf, MAX_HEAD_BYTES, head_timeout).await {
        Ok(Some(parsed)) => Ok((up, fp, up_buf, parsed)),
        Ok(None) if reused && allow_eof_retry => {
            let (mut fresh, f_fp) = dial_fresh_agent(state, pod_ip, expected_fp).await.map_err(|(s, m)| AgentForwardError::Connect(s, m))?;
            if !write_upstream_req(&mut fresh, req_head, req_body).await { return Err(AgentForwardError::WriteFailed); }
            up_buf.clear();
            match read_non100_response_head(&mut fresh, &mut up_buf, MAX_HEAD_BYTES, head_timeout).await {
                Ok(Some(parsed)) => Ok((fresh, f_fp, up_buf, parsed)),
                Ok(None) => Err(AgentForwardError::EmptyResponse),
                Err(e) => Err(AgentForwardError::Protocol(e)),
            }
        }
        Ok(None) => Err(AgentForwardError::EmptyResponse),
        Err(e) => Err(AgentForwardError::Protocol(e)),
    }
}

async fn send_agent_control(
    state: &NodeProxyState, pod_ip: Ipv4Addr, pod_ip_str: &str, expected_fp: &str, fwd_auth: Option<&str>, control_path: &str,
) -> Result<(), String> {
    let host_hdr = format!("{pod_ip_str}:{}", state.config.gateway_target_port);
    let mut headers = vec![("Host", host_hdr.as_str()), ("Content-Length", "0"), ("Connection", "keep-alive")];
    if let Some(a) = fwd_auth.filter(|s| !s.is_empty()) { headers.push(("Authorization", a)); }
    let req_head = format_http_head(&format!("POST {control_path} HTTP/1.1"), &headers);
    let (mut up, fp, mut up_buf, parsed) = send_agent_request_with_retry(
        state, pod_ip, pod_ip_str, expected_fp, &req_head, &[], Some(Duration::from_secs(30)), true,
    ).await.map_err(|e| e.into_status_msg().1)?;
    let (_, up_keep) = stream_parsed_http_response("POST", &parsed, &[], &mut up, &mut up_buf, &mut tokio::io::sink(), Some(Duration::from_secs(30))).await?;
    if up_keep { state.agent_pool.put(pod_ip_str, fp, up); }
    if (200..300).contains(&parsed.status) { Ok(()) } else { Err(format!("agent {control_path} failed with HTTP {}", parsed.status)) }
}

#[allow(clippy::too_many_arguments)]
async fn stream_and_pool_response(
    state: &NodeProxyState, method: &str, parsed: &ParsedHttpResponse, extra_headers: &[(&str, &str)],
    mut up: UpstreamConn, peer_fp: String, mut up_buf: Vec<u8>, stream: &mut TcpStream, pod_ip_str: &str, client_close: bool,
) -> bool {
    let mut all_extra = Vec::with_capacity(extra_headers.len() + 1);
    all_extra.extend_from_slice(extra_headers);
    if !peer_fp.is_empty() {
        all_extra.push(("X-Sbx-Agent-Cert-Sha256", peer_fp.as_str()));
    }
    match stream_parsed_http_response(method, parsed, &all_extra, &mut up, &mut up_buf, stream, None).await {
        Ok((keep, up_keep)) => {
            if up_keep { state.agent_pool.put(pod_ip_str, peer_fp, up); }
            keep && !client_close
        }
        Err(_) => false,
    }
}

pub async fn handle_gateway_conn(mut stream: TcpStream, state: Arc<NodeProxyState>) {
    let _ = stream.set_nodelay(true);
    let mut client_buf = Vec::with_capacity(4096);
    while let Some(req) = read_next_http_request(&mut stream, &mut client_buf, MAX_HEAD_BYTES).await {
        let method = req.method.to_ascii_uppercase();
        let raw_target = req.target.clone();
        let (path, raw_query) = raw_target.split_once('?').unwrap_or((&raw_target, ""));
        let client_close = !req.is_keep_alive(req.is_http10);

        if method == "GET" && (path == "/livez" || path == "/readyz") {
            if send_response(&mut stream, 200, b"ok\n", "text/plain; charset=utf-8", client_close).await.is_err() || client_close { break; }
            continue;
        }
        let is_ws = req.header_first("Upgrade").is_some_and(|v| v.trim().eq_ignore_ascii_case("websocket"));
        if is_ws {
            let conn_hdr = req.header_all("Connection").join(",").to_ascii_lowercase();
            let ws_key = req.header_first("Sec-WebSocket-Key").unwrap_or("").trim();
            if method != "GET" || !conn_hdr.contains("upgrade") || ws_key.is_empty() || req.content_length.is_some() || req.has_chunked {
                let _ = send_json(&mut stream, 400, json!({ "error": "invalid websocket upgrade request" }), true).await;
                break;
            }
        }
        let Some(raw_body) = read_signed_body(&mut stream, &mut client_buf, &req, &state.config.agent_hmac_key, MAX_GATEWAY_BODY, DEFAULT_HMAC_WINDOW_SECONDS, is_ws).await else { break };

        if method == "GET" && path == "/health" {
            if send_json(&mut stream, 200, json!({ "ok": true, "bootId": state.boot_id }), client_close).await.is_err() || client_close { break; }
            continue;
        }
        let Some((pod_ip_str, rest)) = parse_gateway_path(path) else {
            let _ = send_json(&mut stream, 404, json!({ "error": "expected /pods/{podIp}/v1/{rest}" }), client_close).await;
            if client_close { break; }
            continue;
        };
        if rest.contains("..") || rest.contains('\r') || rest.contains('\n') {
            let _ = send_json(&mut stream, 400, json!({ "error": "invalid target path" }), client_close).await;
            if client_close { break; }
            continue;
        }
        let pod_ip = match validate_target_pod_ip(pod_ip_str, state.config.allow_loopback_target) {
            Ok(ip) => ip,
            Err((st_code, err)) => {
                let _ = send_json(&mut stream, st_code, json!({ "error": err }), client_close).await;
                if client_close { break; }
                continue;
            }
        };
        let expected_fp = req.header_first("X-Sbx-Agent-Cert-Sha256").unwrap_or("").trim().to_ascii_lowercase();
        if !expected_fp.is_empty() && (expected_fp.len() != 64 || !expected_fp.bytes().all(|b| b.is_ascii_hexdigit())) {
            let _ = send_json(&mut stream, 400, json!({ "error": "invalid X-Sbx-Agent-Cert-Sha256" }), client_close).await;
            if client_close { break; }
            continue;
        }
        let target_path = if raw_query.is_empty() { format!("/v1{rest}") } else { format!("/v1{rest}?{raw_query}") };
        let fwd_auth = req.header_first("X-Sbx-Agent-Auth").or_else(|| req.header_first("Authorization")).map(str::to_string);

        if !is_ws && method == "POST" && rest == "/claim-session" {
            if !handle_claim_session(&mut stream, &state, &method, &raw_target, raw_query, req.header_first("X-Sbx-Timestamp"), req.header_first("X-Sbx-Admin-Signature"), &raw_body, pod_ip, pod_ip_str, &expected_fp, fwd_auth.as_deref(), client_close).await {
                break;
            }
            continue;
        }

        let mut skip_hdrs: HashSet<String> = ["host", "x-sbx-timestamp", "x-sbx-signature", "x-sbx-agent-auth", "x-sbx-agent-cert-sha256", "authorization", "transfer-encoding", "content-length"]
            .into_iter().map(str::to_string).collect();
        if !is_ws {
            skip_hdrs.extend(GATEWAY_HOP_BY_HOP_HEADERS.iter().map(|s| (*s).to_string()));
            skip_hdrs.extend(connection_nominated_headers(&req.headers));
        }
        let mut fwd_headers = vec![("Host".into(), format!("{pod_ip_str}:{}", state.config.gateway_target_port))];
        if let Some(a) = fwd_auth.as_ref().filter(|s| !s.is_empty()) { fwd_headers.push(("Authorization".into(), a.clone())); }
        for (k, v) in &req.headers {
            if !skip_hdrs.contains(&k.to_ascii_lowercase()) { fwd_headers.push((k.clone(), v.clone())); }
        }
        if !is_ws {
            if !raw_body.is_empty() || matches!(method.as_str(), "POST" | "PUT" | "PATCH") {
                fwd_headers.push(("Content-Length".into(), raw_body.len().to_string()));
            }
            fwd_headers.push(("Connection".into(), "keep-alive".into()));
        }
        let req_head = format_http_head(&format!("{method} {target_path} HTTP/1.1"), &fwd_headers);
        if is_ws {
            proxy_websocket(&mut stream, &mut client_buf, &state, pod_ip, &expected_fp, &req_head, &raw_body).await;
            return;
        }

        let safe_retry = matches!(method.as_str(), "GET" | "HEAD") || matches!(rest, "/health" | "/start" | "/abort-claim");
        let (up, peer_fp, up_buf, parsed) = match send_agent_request_with_retry(&state, pod_ip, pod_ip_str, &expected_fp, &req_head, &raw_body, Some(Duration::from_secs(600)), safe_retry).await {
            Ok(v) => v,
            Err(err) => {
                let (st_code, msg) = err.into_status_msg();
                log_line(LOG_P, &format!("gateway forward error: {pod_ip_str} {target_path} {msg}"));
                let _ = send_json(&mut stream, st_code, json!({ "error": format!("agent gateway error: {msg}") }), true).await;
                break;
            }
        };
        if !stream_and_pool_response(&state, &method, &parsed, &[], up, peer_fp, up_buf, &mut stream, pod_ip_str, client_close).await {
            break;
        }
    }
    let _ = stream.shutdown().await;
}

async fn proxy_websocket(stream: &mut TcpStream, client_buf: &mut Vec<u8>, state: &NodeProxyState, pod_ip: Ipv4Addr, expected_fp: &str, req_head: &[u8], raw_body: &[u8]) {
    let (mut up, _) = match dial_fresh_agent(state, pod_ip, expected_fp).await {
        Ok(v) => v,
        Err((_, err)) => { let _ = send_json(stream, 502, json!({ "error": err }), true).await; return; }
    };
    if !write_upstream_req(&mut up, req_head, raw_body).await {
        let _ = send_json(stream, 502, json!({ "error": "agent gateway error: failed writing to pod agent" }), true).await; return;
    }
    let mut up_buf = Vec::with_capacity(4096);
    let Some(resp_end) = read_http_head_bytes(&mut up, &mut up_buf, MAX_HEAD_BYTES, Some(Duration::from_secs(60))).await.ok().filter(|&n| n > 0) else {
        let _ = send_json(stream, 502, json!({ "error": "empty upgrade response from pod agent" }), true).await; return;
    };
    let resp_head: Vec<u8> = up_buf.drain(..resp_end).collect();
    let Ok(parsed_resp) = parse_http_status_and_headers(&resp_head) else {
        let _ = send_json(stream, 502, json!({ "error": "invalid WS response head" }), true).await; return;
    };
    if stream.write_all(&resp_head).await.is_err() || stream.flush().await.is_err() { return; }
    if parsed_resp.status == 101 {
        if !client_buf.is_empty() && (up.write_all(client_buf).await.is_err() || up.flush().await.is_err()) { return; }
        client_buf.clear();
        if !up_buf.is_empty() && (stream.write_all(&up_buf).await.is_err() || stream.flush().await.is_err()) { return; }
        up_buf.clear();
        let _ = tokio::io::copy_bidirectional(stream, &mut up).await;
    } else if let Some(cl) = parsed_resp.content_length {
        let _ = copy_exactly(&mut up, &mut up_buf, stream, cl, Some(Duration::from_secs(60))).await;
    }
}

#[derive(Deserialize)]
struct ClaimSessionReq {
    claim: Option<Map<String, Value>>,
    #[serde(rename = "sessionId")]
    session_id: Option<String>,
    session: Option<Value>,
    #[serde(rename = "autoStart", default)]
    auto_start: bool,
}

#[allow(clippy::too_many_arguments)]
async fn handle_claim_session(
    stream: &mut TcpStream, state: &Arc<NodeProxyState>, method: &str, raw_target: &str, raw_query: &str,
    ts_hdr: Option<&str>, admin_sig: Option<&str>, raw_body: &[u8], pod_ip: Ipv4Addr, pod_ip_str: &str,
    expected_fp: &str, fwd_auth: Option<&str>, client_close: bool,
) -> bool {
    let Ok(req_body) = serde_json::from_slice::<ClaimSessionReq>(raw_body) else {
        let _ = send_json(stream, 400, json!({ "error": "claim-session body must be JSON object" }), true).await; return false;
    };
    let Some(mut fwd_claim) = req_body.claim else {
        let _ = send_json(stream, 400, json!({ "error": "claim-session requires claim object" }), true).await; return false;
    };
    let has_session = matches!(req_body.session, Some(ref v) if !v.is_null());
    let mut session_id = String::new();
    if has_session {
        let Some(sid) = req_body.session_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
            let _ = send_json(stream, 400, json!({ "error": "claim-session requires non-empty sessionId when session is set" }), true).await; return false;
        };
        let Some(sess_obj) = req_body.session.as_ref().and_then(Value::as_object) else {
            let _ = send_json(stream, 400, json!({ "error": "claim-session session must be an object" }), true).await; return false;
        };
        if let Err(err) = verify_admin_hmac(&state.config.hmac_key, method, raw_target, raw_body, ts_hdr, admin_sig, DEFAULT_HMAC_WINDOW_SECONDS) {
            let _ = send_json(stream, 401, json!({ "error": format!("admin signature invalid: {err}") }), true).await; return false;
        }
        if sess_obj.get("podIp").and_then(Value::as_str).map_or("", str::trim) != pod_ip_str {
            let _ = send_json(stream, 400, json!({ "error": "session.podIp must match target podIp" }), true).await; return false;
        }
        session_id = sid.into();
    }

    fwd_claim.insert("deferStart".into(), Value::Bool(has_session || !req_body.auto_start));
    let Ok(claim_bytes) = serde_json::to_vec(&Value::Object(fwd_claim)) else {
        let _ = send_json(stream, 400, json!({ "error": "failed serializing claim payload" }), true).await; return false;
    };
    let claim_target = if raw_query.is_empty() { "/v1/claim".into() } else { format!("/v1/claim?{raw_query}") };
    let host_hdr = format!("{pod_ip_str}:{}", state.config.gateway_target_port);
    let cl_str = claim_bytes.len().to_string();
    let mut fwd_headers = vec![("Host", host_hdr.as_str()), ("Content-Type", "application/json"), ("Content-Length", cl_str.as_str()), ("Connection", "keep-alive")];
    if let Some(a) = fwd_auth.filter(|s| !s.is_empty()) { fwd_headers.push(("Authorization", a)); }
    let req_head = format_http_head(&format!("POST {claim_target} HTTP/1.1"), &fwd_headers);

    let (up, peer_fp, up_buf, parsed) = match send_agent_request_with_retry(
        state, pod_ip, pod_ip_str, expected_fp, &req_head, &claim_bytes, Some(Duration::from_secs(600)), true,
    ).await {
        Ok(v) => v,
        Err(err) => {
            let (st_code, msg) = err.into_status_msg();
            let _ = send_json(stream, st_code, json!({ "error": format!("agent gateway error: {msg}") }), true).await;
            return false;
        }
    };
    if parsed.status != 200 {
        return stream_and_pool_response(state, method, &parsed, &[], up, peer_fp, up_buf, stream, pod_ip_str, client_close).await;
    }

    let mut session_registered = false;
    let mut agent_started = !has_session && req_body.auto_start;
    if has_session {
        let (st_c, sid_c, sess_c) = (state.clone(), session_id.clone(), req_body.session.unwrap());
        let upsert_err = match tokio::task::spawn_blocking(move || st_c.upsert_session(&sid_c, &sess_c)).await {
            Ok(Ok(_)) => None,
            Ok(Err(e)) => Some(e),
            Err(e) => Some(format!("session upsert task failed: {e}")),
        };
        if let Some(err) = upsert_err {
            let _ = send_agent_control(state, pod_ip, pod_ip_str, expected_fp, fwd_auth, "/v1/abort-claim").await;
            drop(up);
            let _ = send_json(stream, 400, json!({ "error": err }), true).await;
            return false;
        }
        session_registered = true;
        if req_body.auto_start {
            match send_agent_control(state, pod_ip, pod_ip_str, expected_fp, fwd_auth, "/v1/start").await {
                Ok(()) => agent_started = true,
                Err(e) => log_line(LOG_P, &format!("gateway claim-session autoStart /v1/start failed for {pod_ip_str}: {e}")),
            }
        }
    }
    let extra = [("X-Sbx-Session-Registered", if session_registered { "1" } else { "0" }), ("X-Sbx-Agent-Started", if agent_started { "1" } else { "0" })];
    stream_and_pool_response(state, method, &parsed, &extra, up, peer_fp, up_buf, stream, pod_ip_str, client_close).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::http::read_body_bytes;
    use crate::common::{hex_lower, hmac_sha256_bytes, now_unix_secs, sha256_hex};
    use crate::node_proxy::config::test_node_proxy_state;
    use std::fs;
    use std::sync::Mutex;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    fn sign_hmac(key: &[u8], method: &str, target: &str, ts: &str, body: &[u8]) -> String {
        hex_lower(&hmac_sha256_bytes(key, format!("{}\n{target}\n{ts}\n{}", method.to_ascii_uppercase(), sha256_hex(body)).as_bytes()))
    }

    async fn send_gw_post(state: Arc<NodeProxyState>, target: &str, body: &[u8], include_admin_sig: bool, admin_key_override: Option<&[u8]>) -> (u16, Vec<(String, String)>, String) {
        let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gw_addr = gw_listener.local_addr().unwrap();
        let st_srv = state.clone();
        let srv = tokio::spawn(async move { let (sock, _) = gw_listener.accept().await.unwrap(); handle_gateway_conn(sock, st_srv).await; });
        let mut client = TcpStream::connect(gw_addr).await.unwrap();
        let ts = format!("{:.3}", now_unix_secs());
        let agent_sig = sign_hmac(&state.config.agent_hmac_key, "POST", target, &ts, body);
        let admin_hdr = if include_admin_sig { format!("X-Sbx-Admin-Signature: {}\r\n", sign_hmac(admin_key_override.unwrap_or(&state.config.hmac_key), "POST", target, &ts, body)) } else { String::new() };
        let head = format!("POST {target} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer tok-1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nX-Sbx-Timestamp: {ts}\r\nX-Sbx-Signature: {agent_sig}\r\n{admin_hdr}Connection: close\r\n\r\n", body.len());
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
            let (mut dec, mut pos) = (Vec::new(), 0);
            while pos < rest.len() {
                let le = rest[pos..].windows(2).position(|w| w == b"\r\n").unwrap() + pos;
                let sz = usize::from_str_radix(std::str::from_utf8(&rest[pos..le]).unwrap().trim(), 16).unwrap();
                pos = le + 2;
                if sz == 0 { break; }
                dec.extend_from_slice(&rest[pos..pos + sz]);
                pos += sz + 2;
            }
            String::from_utf8(dec).unwrap()
        } else { String::from_utf8_lossy(rest).to_string() };
        (parsed.status, parsed.headers, body_str)
    }

    async fn make_pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (c, s) = tokio::join!(TcpStream::connect(l.local_addr().unwrap()), l.accept());
        (c.unwrap(), s.unwrap().0)
    }

    #[tokio::test]
    async fn test_agent_conn_pool_borrow_lifo_evict_and_fp_check() {
        let pool = AgentConnPool::new();
        let (c1, s1) = make_pair().await;
        let (c2, s2) = make_pair().await;
        let p2 = c2.local_addr().unwrap().port();
        pool.put("10.0.0.1", "fp_a".into(), UpstreamConn::Plain(c1));
        pool.put("10.0.0.1", "fp_b".into(), UpstreamConn::Plain(c2));
        let (borrowed, fp) = pool.borrow("10.0.0.1", "fp_b").unwrap();
        assert_eq!(fp, "fp_b");
        assert_eq!(borrowed.tcp_ref().local_addr().unwrap().port(), p2);
        drop(borrowed);
        assert!(pool.borrow("10.0.0.1", "wrong_fp").is_none());
        assert!(pool.borrow("10.0.0.1", "").is_none());
        let (c3, s3) = make_pair().await;
        drop(s3);
        tokio::time::sleep(Duration::from_millis(20)).await;
        pool.put("10.0.0.2", "fp_3".into(), UpstreamConn::Plain(c3));
        assert!(pool.borrow("10.0.0.2", "fp_3").is_none());
        let (c4, _s4) = make_pair().await;
        let (c5, _s5) = make_pair().await;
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
        let mock_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_port = mock_l.local_addr().unwrap().port();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hs = hits.clone();
        let task = tokio::spawn(async move {
            while let Ok(Ok((mut s, _))) = tokio::time::timeout(Duration::from_millis(200), mock_l.accept()).await {
                hs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = s.shutdown().await;
            }
        });
        let st = test_node_proxy_state(&dir, None, mock_port, false, true);
        let target = "/pods/127.0.0.1/v1/claim-session";
        let good = serde_json::to_vec(&json!({ "claim": { "sandbox": "sbx-1" }, "sessionId": "pod-1-b1", "session": { "podName": "pod-1", "podUid": "u1", "podIp": "127.0.0.1", "ttlSeconds": 60 }, "autoStart": true })).unwrap();
        assert_eq!(send_gw_post(st.clone(), target, &good, false, None).await.0, 401);
        assert_eq!(send_gw_post(st.clone(), target, &good, true, Some(b"wrong")).await.0, 401);
        let bad_ip = serde_json::to_vec(&json!({ "claim": { "sandbox": "sbx-1" }, "sessionId": "pod-1-b1", "session": { "podName": "pod-1", "podUid": "u1", "podIp": "10.0.0.99", "ttlSeconds": 60 }, "autoStart": true })).unwrap();
        assert_eq!(send_gw_post(st.clone(), target, &bad_ip, true, None).await.0, 400);
        task.abort();
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(st.lookup_by_ip("127.0.0.1").is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_claim_session_409_does_not_mutate_sessions() {
        let dir = std::env::temp_dir().join(format!("sbx-gw-409-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mock_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_port = mock_l.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let (mut sock, _) = mock_l.accept().await.unwrap();
            let mut buf = Vec::new();
            let he = read_http_head_bytes(&mut sock, &mut buf, 65536, Some(Duration::from_secs(5))).await.unwrap();
            let req = crate::common::http::parse_and_validate_http_request(&buf[..he], false).unwrap();
            buf.drain(..he);
            let _ = read_body_bytes(&mut sock, &mut buf, &req, 1024 * 1024, Duration::from_secs(5)).await.unwrap();
            let body = br#"{"error":"already claimed"}"#;
            sock.write_all(format!("HTTP/1.1 409 Conflict\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).as_bytes()).await.unwrap();
            sock.write_all(body).await.unwrap();
        });
        let st = test_node_proxy_state(&dir, None, mock_port, false, true);
        let body = serde_json::to_vec(&json!({ "claim": { "sandbox": "sbx-1" }, "sessionId": "pod-1-b1", "session": { "podName": "pod-1", "podUid": "u1", "podIp": "127.0.0.1", "ttlSeconds": 60 }, "autoStart": true })).unwrap();
        let (status, hdrs, _) = send_gw_post(st.clone(), "/pods/127.0.0.1/v1/claim-session?stream=1", &body, true, None).await;
        assert_eq!(status, 409);
        assert!(hdrs.iter().all(|(k, _)| !k.eq_ignore_ascii_case("X-Sbx-Session-Registered")));
        assert!(st.lookup_by_ip("127.0.0.1").is_none());
        let _ = task.await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_claim_session_200_registers_session_and_autostarts() {
        let dir = std::env::temp_dir().join(format!("sbx-gw-200-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mock_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_port = mock_l.local_addr().unwrap().port();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let started_tx = Arc::new(Mutex::new(Some(started_tx)));
        let st = test_node_proxy_state(&dir, None, mock_port, false, true);
        let st_chk = st.clone();
        let task = tokio::spawn(async move {
            let mut started_rx = Some(started_rx);
            for _ in 0..2 {
                let (mut sock, _) = mock_l.accept().await.unwrap();
                let (tx_c, rx_opt, st_in) = (started_tx.clone(), started_rx.take(), st_chk.clone());
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let he = read_http_head_bytes(&mut sock, &mut buf, 65536, Some(Duration::from_secs(5))).await.unwrap();
                    let req = crate::common::http::parse_and_validate_http_request(&buf[..he], false).unwrap();
                    buf.drain(..he);
                    let raw = read_body_bytes(&mut sock, &mut buf, &req, 1024 * 1024, Duration::from_secs(5)).await.unwrap();
                    if req.target.starts_with("/v1/claim") {
                        assert_eq!(serde_json::from_slice::<Value>(&raw).unwrap()["deferStart"], true);
                        sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n").await.unwrap();
                        sock.flush().await.unwrap();
                        if let Some(rx) = rx_opt { rx.await.unwrap(); }
                        sock.write_all(b"8\r\nS:ready\n\r\n0\r\n\r\n").await.unwrap();
                    } else {
                        assert_eq!(req.target, "/v1/start");
                        assert!(st_in.lookup_by_ip("127.0.0.1").is_some());
                        sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"ok\":true}").await.unwrap();
                        sock.flush().await.unwrap();
                        if let Some(tx) = tx_c.lock().unwrap().take() { let _ = tx.send(()); }
                    }
                });
            }
        });
        let body = serde_json::to_vec(&json!({ "claim": { "sandbox": "sbx-1" }, "sessionId": "pod-1-b1", "session": { "podName": "pod-1", "podUid": "u1", "podIp": "127.0.0.1", "ttlSeconds": 60 }, "autoStart": true })).unwrap();
        let (status, hdrs, out_body) = send_gw_post(st.clone(), "/pods/127.0.0.1/v1/claim-session?stream=1", &body, true, None).await;
        assert_eq!(status, 200);
        assert_eq!(out_body, "S:ready\n");
        assert_eq!(hdrs.iter().find(|(k, _)| k.eq_ignore_ascii_case("X-Sbx-Session-Registered")).map(|(_, v)| v.as_str()), Some("1"));
        assert_eq!(hdrs.iter().find(|(k, _)| k.eq_ignore_ascii_case("X-Sbx-Agent-Started")).map(|(_, v)| v.as_str()), Some("1"));
        assert_eq!(st.lookup_by_ip("127.0.0.1").unwrap().session_id, "pod-1-b1");
        let _ = task.await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_claim_session_200_autostart_false_skips_start() {
        let dir = std::env::temp_dir().join(format!("sbx-gw-nostart-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mock_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_port = mock_l.local_addr().unwrap().port();
        let start_called = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let sc_srv = start_called.clone();
        let task = tokio::spawn(async move {
            let (mut sock, _) = mock_l.accept().await.unwrap();
            let mut buf = Vec::new();
            let he = read_http_head_bytes(&mut sock, &mut buf, 65536, Some(Duration::from_secs(5))).await.unwrap();
            let req = crate::common::http::parse_and_validate_http_request(&buf[..he], false).unwrap();
            buf.drain(..he);
            let raw = read_body_bytes(&mut sock, &mut buf, &req, 1024 * 1024, Duration::from_secs(5)).await.unwrap();
            if req.target == "/v1/start" { sc_srv.store(true, std::sync::atomic::Ordering::SeqCst); }
            assert_eq!(serde_json::from_slice::<Value>(&raw).unwrap()["deferStart"], true);
            sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n8\r\nS:ready\n\r\n0\r\n\r\n").await.unwrap();
        });
        let st = test_node_proxy_state(&dir, None, mock_port, false, true);
        let body = serde_json::to_vec(&json!({ "claim": { "sandbox": "sbx-1" }, "sessionId": "pod-1-b2", "session": { "podName": "pod-1", "podUid": "u1", "podIp": "127.0.0.1", "ttlSeconds": 60 }, "autoStart": false })).unwrap();
        let (status, hdrs, out_body) = send_gw_post(st.clone(), "/pods/127.0.0.1/v1/claim-session?stream=1", &body, true, None).await;
        assert_eq!(status, 200);
        assert_eq!(out_body, "S:ready\n");
        assert_eq!(hdrs.iter().find(|(k, _)| k.eq_ignore_ascii_case("X-Sbx-Session-Registered")).map(|(_, v)| v.as_str()), Some("1"));
        assert_eq!(hdrs.iter().find(|(k, _)| k.eq_ignore_ascii_case("X-Sbx-Agent-Started")).map(|(_, v)| v.as_str()), Some("0"));
        assert!(!start_called.load(std::sync::atomic::Ordering::SeqCst));
        let _ = task.await;
        let _ = fs::remove_dir_all(&dir);
    }
}
