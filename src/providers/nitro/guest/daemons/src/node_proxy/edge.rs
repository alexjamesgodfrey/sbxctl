use crate::node_proxy::certs::peek_client_hello_sni;
use crate::node_proxy::config::{
    is_aws_host, is_valid_sni_host, log_line, MAX_SIGV4_BUFFER, STREAM_CHUNK,
};
use crate::node_proxy::http::{
    connection_nominated_headers, copy_chunked, copy_exactly, forward_http_response,
    open_upstream_for_host, parse_and_validate_http_request, parse_https_host_header,
    read_body_bytes, read_http_head_bytes, send_simple_response, BodyReadError,
};
use crate::node_proxy::session::NodeProxyState;
use crate::node_proxy::sigv4::{extract_presigned_akid, parse_sigv4_authorization, sign_sigv4};
use bytes::BytesMut;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub fn aws_error_bytes(code: &str, message: &str) -> Vec<u8> {
    format!(
        "<ErrorResponse><Error><Type>Sender</Type><Code>{code}</Code><Message>{}</Message></Error><RequestId>sbx-edge</RequestId></ErrorResponse>",
        xml_escape(message)
    )
    .into_bytes()
}

fn is_valid_aws_region_or_service(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn is_valid_payload_hash(s: &str) -> bool {
    let t = s.trim();
    t == "UNSIGNED-PAYLOAD"
        || (t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn format_amz_date_now() -> String {
    let now = time::OffsetDateTime::now_utc();
    let fmt = time::macros::format_description!("[year][month][day]T[hour][minute][second]Z");
    now.format(fmt)
        .unwrap_or_else(|_| "19700101T000000Z".to_string())
}

pub async fn handle_edge_socket(
    sock: TcpStream,
    peer_ip: String,
    state: Arc<NodeProxyState>,
) {
    let Some(session) = state.lookup_by_ip(&peer_ip) else {
        return;
    };
    let Some(ref edge) = session.edge else {
        return;
    };
    if edge.intercept.is_empty() || edge.ca_cert_pem.is_empty() || edge.ca_key_pem.is_empty() {
        return;
    }

    let Some((Some(sni_host), prefixed)) = peek_client_hello_sni(sock, Duration::from_secs(10)).await
    else {
        return;
    };
    if !is_valid_sni_host(&sni_host) || !edge.is_intercepted(&sni_host) {
        return;
    }

    let leaf_cfg = match state
        .certs
        .get_server_config(&edge.ca_fp, &edge.ca_cert_pem, &edge.ca_key_pem, &sni_host)
        .await
    {
        Ok(cfg) => cfg,
        Err(e) => {
            log_line(&format!("edge cert mint failed: {sni_host} {e}"));
            return;
        }
    };

    let acceptor = TlsAcceptor::from(leaf_cfg);
    let Ok(Ok(mut tls)) =
        tokio::time::timeout(Duration::from_secs(12), acceptor.accept(prefixed)).await
    else {
        return;
    };

    serve_edge_tls(&mut tls, &session, edge, &sni_host, &state).await;
    let _ = tls.shutdown().await;
}

async fn serve_edge_tls<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    session: &Arc<crate::node_proxy::session::ProxySession>,
    edge: &crate::node_proxy::session::EdgeConfig,
    sni_host: &str,
    state: &Arc<NodeProxyState>,
) {
    let mut client_buf = Vec::with_capacity(4096);
    loop {
        let head_end = match read_http_head_bytes(stream, &mut client_buf, Some(Duration::from_secs(30))).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        if !state.is_session_still_active(session) {
            let _ = send_simple_response(
                stream,
                403,
                "Forbidden",
                b"sbx edge: session evicted\n",
                "text/plain; charset=utf-8",
                true,
            )
            .await;
            break;
        }

        let req = match parse_and_validate_http_request(&client_buf[..head_end]) {
            Ok(r) => {
                client_buf.drain(..head_end);
                r
            }
            Err(e) => {
                let _ = send_simple_response(
                    stream,
                    400,
                    "Bad Request",
                    format!("malformed request: {e}\n").as_bytes(),
                    "text/plain; charset=utf-8",
                    true,
                )
                .await;
                break;
            }
        };

        let method = req.method.clone();
        let raw_target = req.target.clone();
        if !(raw_target.starts_with('/') || (method == "OPTIONS" && raw_target == "*")) {
            let _ = send_simple_response(
                stream,
                400,
                "Bad Request",
                b"absolute request-target not permitted\n",
                "text/plain; charset=utf-8",
                true,
            )
            .await;
            break;
        }

        let (host_opt, bad_port) = parse_https_host_header(req.header_first("Host"));
        if bad_port {
            let _ = send_simple_response(
                stream,
                400,
                "Bad Request",
                b"sbx edge: invalid Host port\n",
                "text/plain; charset=utf-8",
                true,
            )
            .await;
            break;
        }
        let Some(host) = host_opt else {
            let _ = send_simple_response(
                stream,
                421,
                "Misdirected Request",
                format!("sbx edge: missing Host for SNI {sni_host:?}\n").as_bytes(),
                "text/plain; charset=utf-8",
                true,
            )
            .await;
            break;
        };
        if host != sni_host || !edge.is_intercepted(&host) {
            let _ = send_simple_response(
                stream,
                421,
                "Misdirected Request",
                format!(
                    "sbx edge: host {host:?} does not match SNI {sni_host:?} or allowlist\n"
                )
                .as_bytes(),
                "text/plain; charset=utf-8",
                true,
            )
            .await;
            break;
        }

        let (raw_path, raw_query) = match raw_target.split_once('?') {
            Some((p, q)) => (p, q),
            None => (raw_target.as_str(), ""),
        };
        let auth = req.header_first("Authorization").unwrap_or("");
        let parsed_sigv4 = parse_sigv4_authorization(auth);
        let sigv4_service = parsed_sigv4.as_ref().map(|p| p.service.as_str());

        if let Some(denied_svc) = edge.is_denied_aws(sigv4_service, &host) {
            let _ = send_simple_response(
                stream,
                403,
                "Forbidden",
                &aws_error_bytes(
                    "SbxEdgeServiceOff",
                    &format!("AWS service {denied_svc} is disabled in this sandbox"),
                ),
                "text/xml",
                true,
            )
            .await;
            break;
        }

        if !edge.on_github(&host) && !edge.placeholder_akid.is_empty() {
            if let Some(presigned_akid) = extract_presigned_akid(raw_query) {
                if presigned_akid.len() == edge.placeholder_akid.len()
                    && bool::from(
                        presigned_akid
                            .as_bytes()
                            .ct_eq(edge.placeholder_akid.as_bytes()),
                    )
                {
                    let _ = send_simple_response(
                        stream,
                        501,
                        "Not Implemented",
                        b"sbx edge: presigned URLs made inside the sandbox are not supported yet\n",
                        "text/plain; charset=utf-8",
                        true,
                    )
                    .await;
                    break;
                }
            }
        }

        let mut drop_hdrs: HashSet<String> = crate::node_proxy::config::HOP_BY_HOP_HEADERS
            .iter()
            .map(|s| s.to_string())
            .collect();
        for h in connection_nominated_headers(&req.headers) {
            drop_hdrs.insert(h);
        }

        let mut out_headers: Vec<(String, String)> = Vec::with_capacity(req.headers.len() + 4);
        out_headers.push(("Host".into(), host.clone()));
        for (k, v) in &req.headers {
            let kl = k.to_ascii_lowercase();
            if !drop_hdrs.contains(&kl) && kl != "host" {
                out_headers.push((k.clone(), v.clone()));
            }
        }

        let mut buffered_body: Option<Vec<u8>> = None;

        if edge.on_github(&host) {
            if !auth.is_empty() {
                let (swapped, person) = edge.github_auth(auth);
                if let (Some(p), None) = (person, &swapped) {
                    let msg = format!(
                        "sbx edge: no GitHub token for {p} here; they connect with `sbx up` from their machine, signed in to gh\n"
                    );
                    let _ = send_simple_response(
                        stream,
                        401,
                        "Unauthorized",
                        msg.as_bytes(),
                        "text/plain; charset=utf-8",
                        true,
                    )
                    .await;
                    break;
                }
                if let Some(new_auth) = swapped {
                    out_headers.retain(|(k, _)| !k.eq_ignore_ascii_case("Authorization"));
                    out_headers.push(("Authorization".into(), new_auth));
                }
            }
        } else if let Some(sigv4) = parsed_sigv4 {
            let req_akid = &sigv4.akid;
            let matches_placeholder = !edge.placeholder_akid.is_empty()
                && req_akid.len() == edge.placeholder_akid.len()
                && bool::from(req_akid.as_bytes().ct_eq(edge.placeholder_akid.as_bytes()));
            if matches_placeholder {
                if !is_aws_host(&host) {
                    let _ = send_simple_response(
                        stream,
                        403,
                        "Forbidden",
                        &aws_error_bytes(
                            "SbxEdgeForbiddenHost",
                            "AWS SigV4 signing requires an AWS endpoint host",
                        ),
                        "text/xml",
                        true,
                    )
                    .await;
                    break;
                }
                let Some(ref aws_creds) = edge.aws_creds else {
                    let _ = send_simple_response(
                        stream,
                        503,
                        "Service Unavailable",
                        &aws_error_bytes(
                            "SbxEdgeCredentialsUnavailable",
                            "no AWS credentials configured",
                        ),
                        "text/xml",
                        true,
                    )
                    .await;
                    break;
                };
                if !is_valid_aws_region_or_service(&sigv4.region, 32)
                    || !is_valid_aws_region_or_service(&sigv4.service, 64)
                {
                    let _ = send_simple_response(
                        stream,
                        400,
                        "Bad Request",
                        &aws_error_bytes(
                            "InvalidParameterValue",
                            "invalid AWS region or service in SigV4 scope",
                        ),
                        "text/xml",
                        true,
                    )
                    .await;
                    break;
                }
                let raw_payload_hash = req.header_first("x-amz-content-sha256");
                if let Some(ph) = raw_payload_hash {
                    if ph.starts_with("STREAMING-AWS4-HMAC-SHA256") {
                        let _ = send_simple_response(
                            stream,
                            501,
                            "Not Implemented",
                            b"sbx edge: signed streaming uploads are not supported\n",
                            "text/plain; charset=utf-8",
                            true,
                        )
                        .await;
                        break;
                    }
                    if !is_valid_payload_hash(ph) {
                        let _ = send_simple_response(
                            stream,
                            400,
                            "Bad Request",
                            &aws_error_bytes(
                                "InvalidParameterValue",
                                "invalid x-amz-content-sha256 header",
                            ),
                            "text/xml",
                            true,
                        )
                        .await;
                        break;
                    }
                }
                let (akid, secret, tok) = match aws_creds.get().await {
                    Ok(c) => c,
                    Err(e) => {
                        log_line(&format!("edge aws creds error: {} {e}", session.session_id));
                        let _ = send_simple_response(
                            stream,
                            503,
                            "Service Unavailable",
                            &aws_error_bytes(
                                "SbxEdgeCredentialsUnavailable",
                                "sbx edge could not obtain AWS credentials",
                            ),
                            "text/xml",
                            true,
                        )
                        .await;
                        break;
                    }
                };
                let payload_hash = match raw_payload_hash {
                    Some(ph) => ph.trim().to_string(),
                    None => {
                        let body = match read_body_bytes(
                            stream,
                            &mut client_buf,
                            &req,
                            MAX_SIGV4_BUFFER,
                            Duration::from_secs(60),
                        )
                        .await
                        {
                            Ok(b) => b,
                            Err(BodyReadError::PayloadTooLarge(_)) => {
                                let _ = send_simple_response(
                                    stream,
                                    413,
                                    "Payload Too Large",
                                    b"payload too large\n",
                                    "text/plain; charset=utf-8",
                                    true,
                                )
                                .await;
                                break;
                            }
                            Err(_) => break,
                        };
                        let digest = crate::node_proxy::config::sha256_hex(&body);
                        out_headers.retain(|(k, _)| !k.eq_ignore_ascii_case("Content-Length"));
                        out_headers.push(("Content-Length".into(), body.len().to_string()));
                        buffered_body = Some(body);
                        digest
                    }
                };

                out_headers.retain(|(k, _)| {
                    let kl = k.to_ascii_lowercase();
                    kl != "authorization" && kl != "x-amz-security-token" && kl != "x-amz-date"
                });
                out_headers.push(("X-Amz-Date".into(), format_amz_date_now()));
                if let Some(ref t) = tok {
                    out_headers.push(("X-Amz-Security-Token".into(), t.clone()));
                }

                let mut lower_map: HashMap<String, String> = HashMap::new();
                for (k, v) in &out_headers {
                    let kl = k.to_ascii_lowercase();
                    let norm_v: String = v.split_whitespace().collect::<Vec<_>>().join(" ");
                    lower_map
                        .entry(kl)
                        .and_modify(|cur| {
                            cur.push(',');
                            cur.push_str(&norm_v);
                        })
                        .or_insert(norm_v);
                }
                lower_map.insert("host".into(), host.clone());

                let mut signed_set: HashSet<String> = sigv4
                    .signed_headers
                    .into_iter()
                    .filter(|h| !drop_hdrs.contains(h))
                    .collect();
                signed_set.insert("host".into());
                signed_set.insert("x-amz-date".into());
                if tok.is_some() {
                    signed_set.insert("x-amz-security-token".into());
                }
                let mut signed_list: Vec<String> = signed_set
                    .into_iter()
                    .filter(|h| lower_map.contains_key(h))
                    .collect();
                signed_list.sort();

                let auth_val = sign_sigv4(
                    &method,
                    raw_path,
                    raw_query,
                    &lower_map,
                    &signed_list,
                    &payload_hash,
                    &sigv4.service,
                    &sigv4.region,
                    &akid,
                    &secret,
                );
                out_headers.push(("Authorization".into(), auth_val));
            } else if req_akid.starts_with("AKIASBX") {
                let _ = send_simple_response(
                    stream,
                    403,
                    "Forbidden",
                    &aws_error_bytes(
                        "InvalidClientTokenId",
                        "placeholder access key id does not match this sandbox session",
                    ),
                    "text/xml",
                    true,
                )
                .await;
                break;
            }
        }

        if buffered_body.is_none() && req.has_chunked {
            out_headers.push(("Transfer-Encoding".into(), "chunked".into()));
        }
        out_headers.push(("Connection".into(), "close".into()));

        let mut up = match open_upstream_for_host(
            &state.config,
            &host,
            &state.default_upstream_tls,
            &state.gateway_tls,
        )
        .await
        {
            Ok(c) => c,
            Err(e) => {
                log_line(&format!(
                    "edge upstream error: {host} {} {e}",
                    &raw_path[..raw_path.len().min(80)]
                ));
                let _ = send_simple_response(
                    stream,
                    502,
                    "Bad Gateway",
                    format!("sbx edge: upstream error: {e}\n").as_bytes(),
                    "text/plain; charset=utf-8",
                    true,
                )
                .await;
                break;
            }
        };

        let mut req_head = BytesMut::with_capacity(512);
        req_head.extend_from_slice(format!("{method} {raw_target} HTTP/1.1\r\n").as_bytes());
        for (k, v) in &out_headers {
            req_head.extend_from_slice(k.as_bytes());
            req_head.extend_from_slice(b": ");
            req_head.extend_from_slice(v.as_bytes());
            req_head.extend_from_slice(b"\r\n");
        }
        req_head.extend_from_slice(b"\r\n");

        let send_res = async {
            up.write_all(&req_head)
                .await
                .map_err(|e| format!("upstream write error: {e}"))?;
            if let Some(ref body) = buffered_body {
                if !body.is_empty() {
                    up.write_all(body)
                        .await
                        .map_err(|e| format!("upstream body write error: {e}"))?;
                }
                up.flush()
                    .await
                    .map_err(|e| format!("upstream flush error: {e}"))?;
            } else {
                up.flush()
                    .await
                    .map_err(|e| format!("upstream flush error: {e}"))?;
                if req.has_chunked {
                    copy_chunked(stream, &mut client_buf, &mut up, Some(Duration::from_secs(300)))
                        .await?;
                } else if let Some(cl) = req.content_length {
                    copy_exactly(
                        stream,
                        &mut client_buf,
                        &mut up,
                        cl,
                        Some(Duration::from_secs(300)),
                    )
                    .await?;
                }
            }
            Ok::<(), String>(())
        }
        .await;

        if let Err(e) = send_res {
            log_line(&format!(
                "edge upstream send error: {host} {} {e}",
                &raw_path[..raw_path.len().min(80)]
            ));
            let _ = send_simple_response(
                stream,
                502,
                "Bad Gateway",
                format!("sbx edge: upstream error: {e}\n").as_bytes(),
                "text/plain; charset=utf-8",
                true,
            )
            .await;
            break;
        }

        let mut up_buf = Vec::with_capacity(STREAM_CHUNK.min(8192));
        match forward_http_response(
            &method,
            &mut up,
            &mut up_buf,
            stream,
            Some(Duration::from_secs(300)),
            Some(Duration::from_secs(300)),
        )
        .await
        {
            Ok((keep, _up_keep, _headers_sent)) => {
                let client_close = req
                    .header_first("Connection")
                    .is_some_and(|v| v.eq_ignore_ascii_case("close"));
                if !keep || client_close {
                    break;
                }
            }
            Err(e) => {
                log_line(&format!(
                    "edge upstream response error: {host} {} {e}",
                    &raw_path[..raw_path.len().min(80)]
                ));
                let _ = send_simple_response(
                    stream,
                    502,
                    "Bad Gateway",
                    format!("sbx edge: upstream error: {e}\n").as_bytes(),
                    "text/plain; charset=utf-8",
                    true,
                )
                .await;
                break;
            }
        }
    }
}
