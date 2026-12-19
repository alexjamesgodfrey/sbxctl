use std::sync::Arc;

use percent_encoding::percent_decode_str;
use serde_json::{json, Value};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use crate::common::http::{read_next_http_request, read_signed_body, send_json, send_response, HttpHeaders};
use crate::node_proxy::config::{DEFAULT_HMAC_WINDOW_SECONDS, MAX_ADMIN_BODY};
use crate::node_proxy::session::NodeProxyState;

const MAX_HEAD_BYTES: usize = 131_072;

pub async fn handle_admin_conn(mut stream: TcpStream, state: Arc<NodeProxyState>) {
    let _ = stream.set_nodelay(true);
    let mut buf = Vec::with_capacity(4096);
    while let Some(req) = read_next_http_request(&mut stream, &mut buf, MAX_HEAD_BYTES).await {
        let method = req.method.to_ascii_uppercase();
        let path = req.target.split('?').next().unwrap_or(&req.target);
        let close = !req.is_keep_alive(req.is_http10);
        if method == "GET" && (path == "/livez" || path == "/readyz") {
            if send_response(&mut stream, 200, b"ok\n", "text/plain; charset=utf-8", close).await.is_err() || close { break; }
            continue;
        }
        let Some(raw_body) = read_signed_body(&mut stream, &mut buf, &req, &state.config.hmac_key, MAX_ADMIN_BODY, DEFAULT_HMAC_WINDOW_SECONDS, false).await else { break };
        let (status, payload) = route_authenticated(&state, &method, path, &raw_body).await;
        if send_json(&mut stream, status, payload, close).await.is_err() || close { break; }
    }
    let _ = stream.shutdown().await;
}

fn parse_json_obj_or_empty(raw_body: &[u8]) -> Result<Value, (u16, Value)> {
    if raw_body.iter().all(|b| b.is_ascii_whitespace()) { return Ok(json!({})); }
    serde_json::from_slice(raw_body).map_err(|e| (400, json!({ "error": format!("invalid json: {e}") })))
}

async fn spawn_blocking_res<T, F>(f: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, String> + Send + 'static,
{
    tokio::task::spawn_blocking(f).await.map_err(|e| format!("task error: {e}"))?
}

async fn route_authenticated(state: &Arc<NodeProxyState>, method: &str, path: &str, raw_body: &[u8]) -> (u16, Value) {
    if method == "GET" && path == "/admin/health" {
        return (200, json!({ "ok": true, "bootId": state.boot_id, "sessions": state.active_count(), "egressCaSha256": state.egress_ca_fp, "features": crate::node_proxy::exchange::FEATURES }));
    }
    if method == "POST" && path == "/admin/sessions/bulk" {
        let body = match parse_json_obj_or_empty(raw_body) { Ok(v) => v, Err(r) => return r };
        let (specs, replace) = if let Some(arr) = body.as_array() {
            (arr.clone(), false)
        } else if let Some(arr) = body.get("sessions").and_then(|v| v.as_array()) {
            (arr.clone(), body.get("replace").and_then(|v| v.as_bool()).unwrap_or(false))
        } else {
            return (400, json!({ "error": "expected {sessions: [...]} or [...]" }));
        };
        let st_c = state.clone();
        return match spawn_blocking_res(move || st_c.bulk_sessions(&specs, replace)).await {
            Ok((added, total)) => (200, json!({ "ok": true, "count": added, "sessions": total })),
            Err(e) => (400, json!({ "error": e })),
        };
    }

    let Some(suffix) = path.strip_prefix("/admin/sessions/") else {
        return (404, json!({ "error": "not found" }));
    };
    if suffix.contains('/') { return (404, json!({ "error": "not found" })); }
    let sid = percent_decode_str(suffix).decode_utf8_lossy().trim().to_string();
    if sid.is_empty() { return (400, json!({ "error": "invalid sessionId" })); }
    match method {
        "PUT" => {
            let body = match parse_json_obj_or_empty(raw_body) { Ok(v) => v, Err(r) => return r };
            if !body.is_object() { return (400, json!({ "error": "body must be object" })); }
            let (st_c, sid_c) = (state.clone(), sid.clone());
            match spawn_blocking_res(move || st_c.upsert_session(&sid_c, &body)).await {
                Ok(count) => (200, json!({ "ok": true, "sessionId": sid, "sessions": count, "features": crate::node_proxy::exchange::FEATURES })),
                Err(e) => (400, json!({ "error": e })),
            }
        }
        "DELETE" => {
            let (st_c, sid_c) = (state.clone(), sid.clone());
            let deleted = tokio::task::spawn_blocking(move || st_c.delete_session(&sid_c)).await.unwrap_or(false);
            (200, json!({ "ok": true, "sessionId": sid, "deleted": deleted }))
        }
        _ => (405, json!({ "error": "method not allowed" })),
    }
}
