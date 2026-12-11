use crate::node_proxy::config::{is_safe_person_key, MAX_ADMIN_BODY};
use crate::node_proxy::http::{
    parse_and_validate_http_request, precheck_admin_headers, read_body_bytes,
    read_http_head_bytes, send_json_response, send_simple_response, verify_admin_hmac,
    BodyReadError,
};
use crate::node_proxy::session::NodeProxyState;
use percent_encoding::percent_decode_str;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

pub async fn handle_admin_conn(mut stream: TcpStream, state: Arc<NodeProxyState>) {
    let _ = stream.set_nodelay(true);
    let mut buf = Vec::with_capacity(4096);

    loop {
        let head_end = match read_http_head_bytes(&mut stream, &mut buf, Some(Duration::from_secs(30))).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        let req = match parse_and_validate_http_request(&buf[..head_end]) {
            Ok(r) => {
                buf.drain(..head_end);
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
        let path = raw_target.split('?').next().unwrap_or(&raw_target);
        let client_close = req
            .header_first("Connection")
            .is_some_and(|v| v.eq_ignore_ascii_case("close"));

        if method == "GET" && (path == "/livez" || path == "/readyz") {
            if send_simple_response(&mut stream, 200, "OK", b"ok\n", "text/plain; charset=utf-8", false)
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

        let raw_body = match read_body_bytes(
            &mut stream,
            &mut buf,
            &req,
            MAX_ADMIN_BODY,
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
        };

        if let Err(err) = verify_admin_hmac(
            &state.config.hmac_key,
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

        if method == "GET" && path == "/admin/health" {
            let obj = json!({
                "ok": true,
                "bootId": state.boot_id,
                "sessions": state.active_count(),
                "egressCaSha256": state.egress_ca_fp,
            });
            if send_json_response(&mut stream, 200, "OK", obj, client_close)
                .await
                .is_err()
            {
                break;
            }
        } else if method == "POST" && path == "/admin/sessions/bulk" {
            let body: Value = if raw_body.iter().all(|b| b.is_ascii_whitespace()) {
                json!({})
            } else {
                match serde_json::from_slice(&raw_body) {
                    Ok(v) => v,
                    Err(e) => {
                        let _ = send_json_response(
                            &mut stream,
                            400,
                            "Bad Request",
                            json!({ "error": format!("invalid json: {e}") }),
                            false,
                        )
                        .await;
                        if client_close {
                            break;
                        }
                        continue;
                    }
                }
            };
            let (specs, replace) = if let Some(arr) = body.as_array() {
                (arr.clone(), false)
            } else if let Some(arr) = body.get("sessions").and_then(|v| v.as_array()) {
                let rep = body.get("replace").and_then(|v| v.as_bool()).unwrap_or(false);
                (arr.clone(), rep)
            } else {
                let _ = send_json_response(
                    &mut stream,
                    400,
                    "Bad Request",
                    json!({ "error": "expected {sessions: [...]} or [...]" }),
                    false,
                )
                .await;
                if client_close {
                    break;
                }
                continue;
            };
            let st_c = state.clone();
            let res = tokio::task::spawn_blocking(move || st_c.bulk_sessions(&specs, replace))
                .await
                .map_err(|e| format!("bulk task error: {e}"))
                .and_then(|r| r);
            match res {
                Ok((added, total)) => {
                    let _ = send_json_response(
                        &mut stream,
                        200,
                        "OK",
                        json!({ "ok": true, "count": added, "sessions": total }),
                        false,
                    )
                    .await;
                }
                Err(e) => {
                    let _ = send_json_response(
                        &mut stream,
                        400,
                        "Bad Request",
                        json!({ "error": e }),
                        false,
                    )
                    .await;
                }
            }
        } else if let Some(suffix) = path.strip_prefix("/admin/sessions/") {
            if let Some((sid_raw, person_raw)) = suffix.split_once("/people/") {
                if method == "PATCH" || method == "DELETE" {
                    let session_id = percent_decode_str(sid_raw).decode_utf8_lossy().trim().to_string();
                    let person = percent_decode_str(person_raw).decode_utf8_lossy().trim().to_string();
                    if session_id.is_empty()
                        || person.is_empty()
                        || person.contains('/')
                        || !is_safe_person_key(&person)
                    {
                        let _ = send_json_response(
                            &mut stream,
                            400,
                            "Bad Request",
                            json!({ "error": "invalid sessionId or person" }),
                            false,
                        )
                        .await;
                        if client_close {
                            break;
                        }
                        continue;
                    }
                    let mut token_val: Option<String> = None;
                    let mut login_val: Option<String> = None;
                    if method == "PATCH" {
                        let body: Value = if raw_body.iter().all(|b| b.is_ascii_whitespace()) {
                            json!({})
                        } else {
                            match serde_json::from_slice(&raw_body) {
                                Ok(v) => v,
                                Err(e) => {
                                    let _ = send_json_response(
                                        &mut stream,
                                        400,
                                        "Bad Request",
                                        json!({ "error": format!("invalid json: {e}") }),
                                        false,
                                    )
                                    .await;
                                    if client_close {
                                        break;
                                    }
                                    continue;
                                }
                            }
                        };
                        let Some(obj) = body.as_object() else {
                            let _ = send_json_response(
                                &mut stream,
                                400,
                                "Bad Request",
                                json!({ "error": "body must be object" }),
                                false,
                            )
                            .await;
                            if client_close {
                                break;
                            }
                            continue;
                        };
                        token_val = obj
                            .get("token")
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string);
                        login_val = obj
                            .get("login")
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string);
                    }
                    let st_c = state.clone();
                    let sid_c = session_id.clone();
                    let person_c = person.clone();
                    let res = tokio::task::spawn_blocking(move || {
                        st_c.patch_person(
                            &sid_c,
                            &person_c,
                            token_val.as_deref(),
                            login_val.as_deref(),
                        )
                    })
                    .await
                    .map_err(|e| format!("patch task error: {e}"))
                    .and_then(|r| r);
                    match res {
                        Ok(true) => {
                            let _ = send_json_response(
                                &mut stream,
                                200,
                                "OK",
                                json!({ "ok": true, "sessionId": session_id, "person": person }),
                                false,
                            )
                            .await;
                        }
                        Ok(false) => {
                            let _ = send_json_response(
                                &mut stream,
                                404,
                                "Not Found",
                                json!({ "error": "session or edge config not found" }),
                                false,
                            )
                            .await;
                        }
                        Err(e) => {
                            let _ = send_json_response(
                                &mut stream,
                                400,
                                "Bad Request",
                                json!({ "error": e }),
                                false,
                            )
                            .await;
                        }
                    }
                } else {
                    let _ = send_json_response(
                        &mut stream,
                        404,
                        "Not Found",
                        json!({ "error": "not found" }),
                        false,
                    )
                    .await;
                }
            } else if !suffix.contains('/') {
                let session_id = percent_decode_str(suffix).decode_utf8_lossy().trim().to_string();
                if session_id.is_empty() {
                    let _ = send_json_response(
                        &mut stream,
                        400,
                        "Bad Request",
                        json!({ "error": "invalid sessionId" }),
                        false,
                    )
                    .await;
                    if client_close {
                        break;
                    }
                    continue;
                }
                if method == "PUT" {
                    let body: Value = if raw_body.iter().all(|b| b.is_ascii_whitespace()) {
                        json!({})
                    } else {
                        match serde_json::from_slice(&raw_body) {
                            Ok(v) => v,
                            Err(e) => {
                                let _ = send_json_response(
                                    &mut stream,
                                    400,
                                    "Bad Request",
                                    json!({ "error": format!("invalid json: {e}") }),
                                    false,
                                )
                                .await;
                                if client_close {
                                    break;
                                }
                                continue;
                            }
                        }
                    };
                    if !body.is_object() {
                        let _ = send_json_response(
                            &mut stream,
                            400,
                            "Bad Request",
                            json!({ "error": "body must be object" }),
                            false,
                        )
                        .await;
                        if client_close {
                            break;
                        }
                        continue;
                    }
                    let st_c = state.clone();
                    let sid_c = session_id.clone();
                    let res = tokio::task::spawn_blocking(move || st_c.upsert_session(&sid_c, &body))
                        .await
                        .map_err(|e| format!("upsert task error: {e}"))
                        .and_then(|r| r);
                    match res {
                        Ok(count) => {
                            let _ = send_json_response(
                                &mut stream,
                                200,
                                "OK",
                                json!({ "ok": true, "sessionId": session_id, "sessions": count }),
                                false,
                            )
                            .await;
                        }
                        Err(e) => {
                            let _ = send_json_response(
                                &mut stream,
                                400,
                                "Bad Request",
                                json!({ "error": e }),
                                false,
                            )
                            .await;
                        }
                    }
                } else if method == "DELETE" {
                    let st_c = state.clone();
                    let sid_c = session_id.clone();
                    let deleted = tokio::task::spawn_blocking(move || st_c.delete_session(&sid_c))
                        .await
                        .unwrap_or(false);
                    let _ = send_json_response(
                        &mut stream,
                        200,
                        "OK",
                        json!({ "ok": true, "sessionId": session_id, "deleted": deleted }),
                        false,
                    )
                    .await;
                } else {
                    let _ = send_json_response(
                        &mut stream,
                        405,
                        "Method Not Allowed",
                        json!({ "error": "method not allowed" }),
                        false,
                    )
                    .await;
                }
            } else {
                let _ = send_json_response(
                    &mut stream,
                    404,
                    "Not Found",
                    json!({ "error": "not found" }),
                    false,
                )
                .await;
            }
        } else {
            let _ = send_json_response(
                &mut stream,
                404,
                "Not Found",
                json!({ "error": "not found" }),
                false,
            )
            .await;
        }

        if client_close {
            break;
        }
    }

    let _ = stream.shutdown().await;
}
