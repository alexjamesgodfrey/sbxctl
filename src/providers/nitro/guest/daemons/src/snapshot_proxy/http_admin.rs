use std::sync::Arc;

use percent_encoding::percent_decode_str;
use serde_json::{json, Value};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use crate::common::http::{read_next_http_request, read_signed_body, send_json, HttpHeaders};
use crate::snapshot_proxy::config::{parse_json_obj, MAX_JSON_BODY};
use crate::snapshot_proxy::state::DaemonState;

const MAX_HEAD_BYTES: usize = 65_536;
const HMAC_WINDOW_SECS: f64 = 60.0;

pub async fn handle_admin_conn(mut stream: TcpStream, state: Arc<DaemonState>) {
    let mut buf = Vec::with_capacity(8192);
    loop {
        let Some(req) = read_next_http_request(&mut stream, &mut buf, MAX_HEAD_BYTES).await else {
            return;
        };
        let keep_alive = req.is_keep_alive(req.is_http10);
        let Some(raw_body) = read_signed_body(
            &mut stream,
            &mut buf,
            &req,
            &state.config.hmac_key,
            MAX_JSON_BODY,
            HMAC_WINDOW_SECS,
            false,
        )
        .await
        else {
            let _ = stream.shutdown().await;
            return;
        };
        let close = !keep_alive;
        let path = req.target.split('?').next().unwrap_or(&req.target);
        match (req.method.as_str(), path) {
            ("GET", "/admin/health") => {
                let _ = send_json(
                    &mut stream,
                    200,
                    json!({
                        "ok": true,
                        "bootId": state.boot_id,
                        "sessions": state.active_count(),
                        "hasCredentialsSource": state.creds.has_source(),
                    }),
                    close,
                )
                .await;
            }
            ("GET", "/admin/pending-uploads") => {
                let pending = state.pending_uploads_snapshot();
                let count = pending.len();
                let _ = send_json(&mut stream, 200, json!({ "pending": pending, "count": count }), close).await;
            }
            ("POST", "/admin/sessions/bulk") => {
                let parsed: Value = if raw_body.iter().all(|b| b.is_ascii_whitespace()) {
                    json!({})
                } else {
                    match serde_json::from_slice(&raw_body) {
                        Ok(v) => v,
                        Err(e) => {
                            let _ = send_json(&mut stream, 400, json!({ "error": format!("invalid json: {e}") }), close).await;
                            if close { let _ = stream.shutdown().await; return; }
                            continue;
                        }
                    }
                };
                let (specs, replace) = if let Some(arr) = parsed.as_array() {
                    (arr.clone(), false)
                } else if let Some(arr) = parsed.get("sessions").and_then(Value::as_array) {
                    let rep = parsed.get("replace").and_then(Value::as_bool).unwrap_or(false);
                    (arr.clone(), rep)
                } else {
                    let _ = send_json(&mut stream, 400, json!({ "error": "expected {sessions: [...]} or [...]" }), close).await;
                    if close { let _ = stream.shutdown().await; return; }
                    continue;
                };
                match state.bulk_sessions(&specs, replace) {
                    Ok((added, total)) => {
                        let _ = send_json(&mut stream, 200, json!({ "ok": true, "count": added, "sessions": total }), close).await;
                    }
                    Err(e) => {
                        let _ = send_json(&mut stream, 400, json!({ "error": e }), close).await;
                    }
                }
            }
            (method, p) if p.starts_with("/admin/sessions/") => {
                let raw_sid = &p["/admin/sessions/".len()..];
                let sid = percent_decode_str(raw_sid).decode_utf8_lossy().trim().to_string();
                if sid.is_empty() || sid.contains('/') {
                    let _ = send_json(&mut stream, 400, json!({ "error": "invalid sessionId" }), close).await;
                } else if method == "PUT" {
                    match parse_json_obj(&raw_body).and_then(|v| state.upsert_session(&sid, &v)) {
                        Ok(count) => {
                            let _ = send_json(&mut stream, 200, json!({ "ok": true, "sessionId": sid, "sessions": count }), close).await;
                        }
                        Err(e) => {
                            let _ = send_json(&mut stream, 400, json!({ "error": e }), close).await;
                        }
                    }
                } else if method == "DELETE" {
                    let deleted = state.delete_session(&sid);
                    let _ = send_json(&mut stream, 200, json!({ "ok": true, "sessionId": sid, "deleted": deleted }), close).await;
                } else {
                    let _ = send_json(&mut stream, 404, json!({ "error": "not found" }), close).await;
                }
            }
            _ => {
                let _ = send_json(&mut stream, 404, json!({ "error": "not found" }), close).await;
            }
        }
        if close {
            let _ = stream.shutdown().await;
            return;
        }
    }
}
