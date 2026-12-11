use crate::node_proxy::certs::peek_client_hello_sni;
use crate::node_proxy::config::{is_valid_sni_host, log_line, HOP_BY_HOP_HEADERS, STREAM_CHUNK};
use crate::node_proxy::http::{
    connection_nominated_headers, copy_chunked, copy_exactly, forward_http_response,
    open_upstream_for_host, parse_and_validate_http_request, parse_https_host_header,
    read_http_head_bytes, send_simple_response,
};
use crate::node_proxy::session::{NodeProxyState, ProxySession};
use bytes::BytesMut;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;

pub async fn handle_egress_socket(
    sock: TcpStream,
    peer_ip: String,
    state: Arc<NodeProxyState>,
) {
    let Some(session) = state.lookup_by_ip(&peer_ip) else {
        return;
    };
    if session.egress_routes.is_empty() {
        return;
    }

    let Some((Some(sni_host), prefixed)) = peek_client_hello_sni(sock, Duration::from_secs(10)).await
    else {
        return;
    };
    if !is_valid_sni_host(&sni_host) || !session.egress_routes.contains_key(&sni_host) {
        return;
    }

    let leaf_cfg = match state
        .certs
        .get_server_config(
            &state.egress_ca_fp,
            &state.egress_ca_cert_pem,
            &state.egress_ca_key_pem,
            &sni_host,
        )
        .await
    {
        Ok(cfg) => cfg,
        Err(e) => {
            log_line(&format!("egress cert mint failed: {sni_host} {e}"));
            return;
        }
    };

    let acceptor = TlsAcceptor::from(leaf_cfg);
    let Ok(Ok(mut tls)) =
        tokio::time::timeout(Duration::from_secs(12), acceptor.accept(prefixed)).await
    else {
        return;
    };

    serve_egress_tls(&mut tls, &session, &sni_host, &state).await;
    let _ = tls.shutdown().await;
}

async fn serve_egress_tls<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    session: &Arc<ProxySession>,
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
                b"sbx egress: session evicted\n",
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
                b"sbx egress: invalid Host port\n",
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
                b"sbx egress: host not in session routes or mismatches SNI\n",
                "text/plain; charset=utf-8",
                true,
            )
            .await;
            break;
        };
        let Some(injected) = session.egress_routes.get(&host) else {
            let _ = send_simple_response(
                stream,
                421,
                "Misdirected Request",
                b"sbx egress: host not in session routes or mismatches SNI\n",
                "text/plain; charset=utf-8",
                true,
            )
            .await;
            break;
        };
        if host != sni_host {
            let _ = send_simple_response(
                stream,
                421,
                "Misdirected Request",
                b"sbx egress: host not in session routes or mismatches SNI\n",
                "text/plain; charset=utf-8",
                true,
            )
            .await;
            break;
        }

        let inject_names: HashSet<String> =
            injected.iter().map(|(k, _)| k.to_ascii_lowercase()).collect();
        let mut drop_hdrs: HashSet<String> =
            HOP_BY_HOP_HEADERS.iter().map(|s| s.to_string()).collect();
        for h in connection_nominated_headers(&req.headers) {
            drop_hdrs.insert(h);
        }

        let mut out_headers: Vec<(String, String)> =
            Vec::with_capacity(req.headers.len() + injected.len() + 3);
        out_headers.push(("Host".into(), host.clone()));
        for (k, v) in &req.headers {
            let kl = k.to_ascii_lowercase();
            if !inject_names.contains(&kl) && !drop_hdrs.contains(&kl) && kl != "host" {
                out_headers.push((k.clone(), v.clone()));
            }
        }
        for (k, v) in injected {
            out_headers.push((k.clone(), v.clone()));
        }
        if req.has_chunked {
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
                log_line(&format!("egress upstream error: {host} {e}"));
                let _ = send_simple_response(
                    stream,
                    502,
                    "Bad Gateway",
                    format!("sbx egress: upstream error: {e}\n").as_bytes(),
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
            up.flush()
                .await
                .map_err(|e| format!("upstream flush error: {e}"))?;
            if req.has_chunked {
                copy_chunked(stream, &mut client_buf, &mut up, Some(Duration::from_secs(300))).await?;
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
            Ok::<(), String>(())
        }
        .await;

        if let Err(e) = send_res {
            log_line(&format!("egress upstream send error: {host} {e}"));
            let _ = send_simple_response(
                stream,
                502,
                "Bad Gateway",
                format!("sbx egress: upstream error: {e}\n").as_bytes(),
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
            Ok((keep, _up_keep, _)) => {
                let client_close = req
                    .header_first("Connection")
                    .is_some_and(|v| v.eq_ignore_ascii_case("close"));
                if !keep || client_close {
                    break;
                }
            }
            Err(e) => {
                log_line(&format!("egress upstream response error: {host} {e}"));
                let _ = send_simple_response(
                    stream,
                    502,
                    "Bad Gateway",
                    format!("sbx egress: upstream error: {e}\n").as_bytes(),
                    "text/plain; charset=utf-8",
                    true,
                )
                .await;
                break;
            }
        }
    }
}
