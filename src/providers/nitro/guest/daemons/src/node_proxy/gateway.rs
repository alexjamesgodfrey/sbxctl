use crate::node_proxy::config::{
    log_line, sha256_hex, GATEWAY_HOP_BY_HOP_HEADERS, MAX_GATEWAY_BODY, STREAM_CHUNK,
};
use crate::node_proxy::http::{
    connection_nominated_headers, copy_exactly, forward_http_response,
    parse_and_validate_http_request, parse_http_status_and_headers, precheck_admin_headers,
    read_body_bytes, read_http_head_bytes, send_json_response, send_simple_response,
    verify_admin_hmac, BodyReadError, UpstreamConn,
};
use crate::node_proxy::session::NodeProxyState;
use bytes::BytesMut;
use rustls::pki_types::ServerName;
use serde_json::json;
use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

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
    let tls_cfg = &state.gateway_tls;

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
            fwd_headers.push(("Connection".into(), "close".into()));
        }

        let target_addr = std::net::SocketAddr::new(
            std::net::IpAddr::V4(pod_ip),
            state.config.gateway_target_port,
        );
        let tcp_res = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(target_addr)).await;
        let tcp = match tcp_res {
            Ok(Ok(t)) => t,
            Ok(Err(e)) => {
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
            Err(_) => {
                let _ = send_json_response(
                    &mut stream,
                    502,
                    "Bad Gateway",
                    json!({ "error": "agent gateway error: connect timeout" }),
                    true,
                )
                .await;
                break;
            }
        };
        let _ = tcp.set_nodelay(true);

        let mut up = if state.config.gateway_target_tls {
            let connector = TlsConnector::from(tls_cfg.clone());
            let Ok(sni) = ServerName::try_from("sbx-agent".to_string()) else {
                break;
            };
            let tls_stream = match tokio::time::timeout(Duration::from_secs(10), connector.connect(sni, tcp)).await {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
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
                Err(_) => {
                    let _ = send_json_response(
                        &mut stream,
                        502,
                        "Bad Gateway",
                        json!({ "error": "agent gateway error: TLS timeout" }),
                        true,
                    )
                    .await;
                    break;
                }
            };
            if !expected_fp.is_empty() {
                let (_, conn) = tls_stream.get_ref();
                let actual_fp = conn
                    .peer_certificates()
                    .and_then(|certs| certs.first())
                    .map(|c| sha256_hex(c.as_ref()))
                    .unwrap_or_default();
                if actual_fp.len() != expected_fp.len()
                    || !bool::from(actual_fp.as_bytes().ct_eq(expected_fp.as_bytes()))
                {
                    let _ = send_json_response(
                        &mut stream,
                        502,
                        "Bad Gateway",
                        json!({ "error": "pod agent TLS certificate fingerprint mismatch" }),
                        true,
                    )
                    .await;
                    break;
                }
            }
            UpstreamConn::Tls(Box::new(tls_stream))
        } else {
            UpstreamConn::Plain(tcp)
        };

        let mut req_head = BytesMut::with_capacity(512);
        req_head.extend_from_slice(format!("{method} {target_path} HTTP/1.1\r\n").as_bytes());
        for (k, v) in &fwd_headers {
            req_head.extend_from_slice(k.as_bytes());
            req_head.extend_from_slice(b": ");
            req_head.extend_from_slice(v.as_bytes());
            req_head.extend_from_slice(b"\r\n");
        }
        req_head.extend_from_slice(b"\r\n");

        if up.write_all(&req_head).await.is_err()
            || (!raw_body.is_empty() && up.write_all(&raw_body).await.is_err())
            || up.flush().await.is_err()
        {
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
        if is_ws {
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

        match forward_http_response(
            &method,
            &mut up,
            &mut up_buf,
            &mut stream,
            Some(Duration::from_secs(600)),
            None,
        )
        .await
        {
            Ok((keep, _)) => {
                if !keep || client_close {
                    break;
                }
            }
            Err(e) => {
                log_line(&format!(
                    "gateway forward error: {pod_ip_str} {target_path} {e}"
                ));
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
        }
    }

    let _ = stream.shutdown().await;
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
