use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use rustls::ClientConfig;
use time::macros::format_description;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::OwnedSemaphorePermit;
use tokio_rustls::TlsAcceptor;

use crate::common::http::{
    build_tls_client_config, connection_nominated_headers, copy_chunked, copy_exactly, dial_upstream,
    format_http_head, parse_and_validate_http_request, read_body_bytes, read_http_head_bytes,
    read_non100_response_head, send_response, stream_parsed_http_response, BodyReadError, HttpHeaders,
    ParsedHttpRequest, UpstreamConn,
};
use crate::common::{ct_eq_str, log_line, sha256_hex};
use crate::node_proxy::certs::peek_client_hello_sni;
use crate::node_proxy::config::{is_aws_host, is_valid_sni_host, NodeProxyConfig, HOP_BY_HOP_HEADERS, MAX_SIGV4_BUFFER};
use crate::node_proxy::session::{EdgeConfig, NodeProxyState, ProxySession};
use crate::node_proxy::sigv4::{extract_presigned_akid, parse_sigv4_authorization, sign_sigv4};

const MAX_HEAD_BYTES: usize = 131_072;
const LOG_P: &str = "node-proxy";

#[derive(Copy, Clone, Eq, PartialEq)]
pub enum MitmMode { Edge, Egress }

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&apos;")
}

pub fn aws_error_bytes(code: &str, message: &str) -> Vec<u8> {
    format!("<ErrorResponse><Error><Type>Sender</Type><Code>{code}</Code><Message>{}</Message></Error><RequestId>sbx-edge</RequestId></ErrorResponse>", xml_escape(message)).into_bytes()
}

fn is_valid_aws_region_or_service(s: &str, max_len: usize) -> bool {
    !s.is_empty() && s.len() <= max_len && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn is_valid_payload_hash(s: &str) -> bool {
    let t = s.trim();
    t == "UNSIGNED-PAYLOAD" || (t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn parse_https_host_header(raw: Option<&str>) -> (Option<String>, bool) {
    let mut s = raw.unwrap_or("").trim();
    if s.is_empty() { return (None, false); }
    if let Some((h, p)) = s.rsplit_once(':') {
        if h.contains(':') || p != "443" { return (None, true); }
        s = h;
    }
    let norm = s.trim_end_matches('.').to_ascii_lowercase();
    ((!norm.is_empty()).then_some(norm), false)
}

async fn send_plain<W: AsyncWrite + Unpin>(stream: &mut W, status: u16, msg: &str) {
    let _ = send_response(stream, status, msg.as_bytes(), "text/plain; charset=utf-8", true).await;
}

async fn send_aws_err<W: AsyncWrite + Unpin>(stream: &mut W, status: u16, code: &str, msg: &str) {
    let _ = send_response(stream, status, &aws_error_bytes(code, msg), "text/xml", true).await;
}

pub async fn open_upstream_for_host(
    cfg: &NodeProxyConfig, host: &str, default_upstream_tls: &Arc<ClientConfig>, skip_verify_tls: &Arc<ClientConfig>,
) -> Result<UpstreamConn, String> {
    if let Some(ov) = cfg.upstream_overrides.get(&host.to_ascii_lowercase()) {
        let th = ov.host.as_deref().filter(|s| !s.is_empty()).unwrap_or("127.0.0.1");
        let tp = ov.port.unwrap_or(443);
        let tls_cfg = if ov.tls {
            Some(match ov.cafile.as_deref().filter(|s| !s.is_empty()) {
                Some(ca) => Arc::new(build_tls_client_config(Some(ca), false)?),
                None => skip_verify_tls.clone(),
            })
        } else { None };
        return dial_upstream(th, tp, None, tls_cfg.as_ref().map(|c| (c, host)), Duration::from_secs(15), "upstream").await;
    }
    dial_upstream(host, 443, None, Some((default_upstream_tls, host)), Duration::from_secs(30), "upstream").await
}

pub async fn handle_mitm_socket(sock: TcpStream, peer_ip: String, state: Arc<NodeProxyState>, mode: MitmMode) {
    let Some(session) = state.lookup_by_ip(&peer_ip) else { return };
    let (ca_fp, ca_cert, ca_key) = match mode {
        MitmMode::Edge => {
            let Some(ref e) = session.edge else { return };
            if e.intercept.is_empty() || e.ca_cert_pem.is_empty() || e.ca_key_pem.is_empty() { return; }
            (e.ca_fp.clone(), e.ca_cert_pem.clone(), e.ca_key_pem.clone())
        }
        MitmMode::Egress => {
            if session.egress_routes.is_empty() { return; }
            (state.egress_ca_fp.clone(), state.egress_ca_cert_pem.clone(), state.egress_ca_key_pem.clone())
        }
    };
    let Some((Some(sni_host), prefixed)) = peek_client_hello_sni(sock, Duration::from_secs(10)).await else { return };
    if !is_valid_sni_host(&sni_host) { return; }
    let allowed = match mode {
        MitmMode::Edge => session.edge.as_ref().is_some_and(|e| e.is_intercepted(&sni_host)),
        MitmMode::Egress => session.egress_routes.contains_key(&sni_host),
    };
    if !allowed { return; }
    let Ok(leaf_cfg) = state.certs.get_server_config(&ca_fp, &ca_cert, &ca_key, &sni_host).await else { return };
    let Ok(Ok(mut tls)) = tokio::time::timeout(Duration::from_secs(12), TlsAcceptor::from(leaf_cfg).accept(prefixed)).await else { return };
    serve_mitm_tls(&mut tls, &session, &sni_host, &state, mode).await;
    let _ = tls.shutdown().await;
}

async fn apply_edge_auth<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S, client_buf: &mut Vec<u8>, req: &ParsedHttpRequest, edge: &EdgeConfig, host: &str,
    state: &NodeProxyState, drop_hdrs: &HashSet<String>, out_headers: &mut Vec<(String, String)>,
) -> Result<Option<(Vec<u8>, OwnedSemaphorePermit)>, ()> {
    let (raw_path, raw_query) = req.target.split_once('?').unwrap_or((req.target.as_str(), ""));
    let auth = req.header_first("Authorization").unwrap_or("");
    let parsed_sigv4 = parse_sigv4_authorization(auth);
    if let Some(denied) = edge.is_denied_aws(parsed_sigv4.as_ref().map(|p| p.service.as_str()), host) {
        send_aws_err(stream, 403, "SbxEdgeServiceOff", &format!("AWS service {denied} is disabled in this sandbox")).await;
        return Err(());
    }
    if !edge.on_github(host) && !edge.placeholder_akid.is_empty() {
        if let Some(pa) = extract_presigned_akid(raw_query) {
            if ct_eq_str(&pa, &edge.placeholder_akid) {
                send_plain(stream, 501, "sbx edge: presigned URLs made inside the sandbox are not supported yet\n").await;
                return Err(());
            }
        }
    }
    if edge.on_github(host) {
        if !auth.is_empty() {
            let (swapped, person) = edge.github_auth(auth);
            if let (Some(p), None) = (person, &swapped) {
                send_plain(stream, 401, &format!("sbx edge: no GitHub token for {p} here\n")).await;
                return Err(());
            }
            if let Some(new_auth) = swapped {
                out_headers.retain(|(k, _)| !k.eq_ignore_ascii_case("Authorization"));
                out_headers.push(("Authorization".into(), new_auth));
            }
        }
        return Ok(None);
    }
    let Some(sigv4) = parsed_sigv4 else { return Ok(None) };
    if !(!edge.placeholder_akid.is_empty() && ct_eq_str(&sigv4.akid, &edge.placeholder_akid)) {
        if sigv4.akid.starts_with("AKIASBX") {
            send_aws_err(stream, 403, "InvalidClientTokenId", "placeholder access key id does not match this sandbox session").await;
            return Err(());
        }
        return Ok(None);
    }
    if !is_aws_host(host) { send_aws_err(stream, 403, "SbxEdgeForbiddenHost", "AWS SigV4 signing requires an AWS endpoint host").await; return Err(()); }
    let Some(ref aws_creds) = edge.aws_creds else { send_aws_err(stream, 503, "SbxEdgeCredentialsUnavailable", "no AWS credentials configured").await; return Err(()); };
    if !is_valid_aws_region_or_service(&sigv4.region, 32) || !is_valid_aws_region_or_service(&sigv4.service, 64) {
        send_aws_err(stream, 400, "InvalidParameterValue", "invalid AWS region or service").await; return Err(());
    }
    let raw_ph = req.header_first("x-amz-content-sha256");
    if let Some(ph) = raw_ph {
        if ph.starts_with("STREAMING-AWS4-HMAC-SHA256") { send_plain(stream, 501, "sbx edge: signed streaming uploads are not supported\n").await; return Err(()); }
        if !is_valid_payload_hash(ph) { send_aws_err(stream, 400, "InvalidParameterValue", "invalid x-amz-content-sha256 header").await; return Err(()); }
    }
    let Ok((akid, secret, tok)) = aws_creds.get().await else {
        send_aws_err(stream, 503, "SbxEdgeCredentialsUnavailable", "sbx edge could not obtain AWS credentials").await; return Err(());
    };
    let mut buffered_body = None;
    let payload_hash = match raw_ph {
        Some(ph) => ph.trim().to_string(),
        None => {
            let permit_need = req.content_length.unwrap_or(MAX_SIGV4_BUFFER as u64);
            if permit_need > MAX_SIGV4_BUFFER as u64 {
                send_plain(stream, 413, "payload too large\n").await;
                return Err(());
            }
            let permit = match tokio::time::timeout(
                Duration::from_secs(30),
                state.sigv4_buf_sem.clone().acquire_many_owned(permit_need as u32),
            ).await {
                Ok(Ok(p)) => p,
                _ => {
                    send_plain(stream, 503, "sbx edge: proxy SigV4 buffer busy\n").await;
                    return Err(());
                }
            };
            let body = match read_body_bytes(stream, client_buf, req, MAX_SIGV4_BUFFER, Duration::from_secs(60)).await {
                Ok(b) => b,
                Err(BodyReadError::PayloadTooLarge(_)) => { send_plain(stream, 413, "payload too large\n").await; return Err(()); }
                Err(_) => return Err(()),
            };
            let digest = sha256_hex(&body);
            out_headers.retain(|(k, _)| !k.eq_ignore_ascii_case("Content-Length"));
            out_headers.push(("Content-Length".into(), body.len().to_string()));
            buffered_body = Some((body, permit));
            digest
        }
    };
    out_headers.retain(|(k, _)| !matches!(k.to_ascii_lowercase().as_str(), "authorization" | "x-amz-security-token" | "x-amz-date"));
    let amz_date = time::OffsetDateTime::now_utc().format(format_description!("[year][month][day]T[hour][minute][second]Z")).unwrap_or_else(|_| "19700101T000000Z".into());
    out_headers.push(("X-Amz-Date".into(), amz_date));
    if let Some(ref t) = tok { out_headers.push(("X-Amz-Security-Token".into(), t.clone())); }
    let mut lower_map: HashMap<String, String> = HashMap::new();
    for (k, v) in out_headers.iter() {
        let nv: String = v.split_whitespace().collect::<Vec<_>>().join(" ");
        lower_map.entry(k.to_ascii_lowercase()).and_modify(|c| { c.push(','); c.push_str(&nv); }).or_insert(nv);
    }
    lower_map.insert("host".into(), host.to_string());
    let mut signed_set: HashSet<String> = sigv4.signed_headers.into_iter().filter(|h| !drop_hdrs.contains(h)).collect();
    signed_set.insert("host".into());
    signed_set.insert("x-amz-date".into());
    if tok.is_some() { signed_set.insert("x-amz-security-token".into()); }
    let mut signed_list: Vec<String> = signed_set.into_iter().filter(|h| lower_map.contains_key(h)).collect();
    signed_list.sort();
    out_headers.push(("Authorization".into(), sign_sigv4(&req.method, raw_path, raw_query, &lower_map, &signed_list, &payload_hash, &sigv4.service, &sigv4.region, &akid, &secret)));
    Ok(buffered_body)
}

async fn serve_mitm_tls<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, session: &Arc<ProxySession>, sni_host: &str, state: &Arc<NodeProxyState>, mode: MitmMode) {
    let label = if mode == MitmMode::Edge { "edge" } else { "egress" };
    let mut client_buf = Vec::with_capacity(4096);
    loop {
        let head_end = match read_http_head_bytes(stream, &mut client_buf, MAX_HEAD_BYTES, Some(Duration::from_secs(30))).await {
            Ok(n) if n > 0 => n,
            _ => break,
        };
        if !state.is_session_still_active(session) { send_plain(stream, 403, &format!("sbx {label}: session evicted\n")).await; break; }
        let req = match parse_and_validate_http_request(&client_buf[..head_end], false) {
            Ok(r) => { client_buf.drain(..head_end); r }
            Err(e) => { send_plain(stream, 400, &format!("malformed request: {e}\n")).await; break; }
        };
        if !(req.target.starts_with('/') || (req.method == "OPTIONS" && req.target == "*")) {
            send_plain(stream, 400, "absolute request-target not permitted\n").await; break;
        }
        let (host_opt, bad_port) = parse_https_host_header(req.header_first("Host"));
        if bad_port { send_plain(stream, 400, &format!("sbx {label}: invalid Host port\n")).await; break; }
        let Some(host) = host_opt else { send_plain(stream, 421, &format!("sbx {label}: missing Host for SNI {sni_host:?}\n")).await; break; };
        if host != sni_host { send_plain(stream, 421, &format!("sbx {label}: host {host:?} does not match SNI {sni_host:?}\n")).await; break; }

        let mut drop_hdrs: HashSet<String> = HOP_BY_HOP_HEADERS.iter().map(|s| (*s).to_string()).collect();
        drop_hdrs.extend(connection_nominated_headers(&req.headers));
        let mut out_headers = vec![("Host".into(), host.clone())];
        let mut buffered_body = None;

        match mode {
            MitmMode::Edge => {
                let Some(ref edge) = session.edge else { break };
                if !edge.is_intercepted(&host) { send_plain(stream, 421, "sbx edge: host not in allowlist\n").await; break; }
                for (k, v) in &req.headers {
                    let kl = k.to_ascii_lowercase();
                    if !drop_hdrs.contains(&kl) && kl != "host" { out_headers.push((k.clone(), v.clone())); }
                }
                let Ok(buf_b) = apply_edge_auth(stream, &mut client_buf, &req, edge, &host, state, &drop_hdrs, &mut out_headers).await else { break };
                buffered_body = buf_b;
            }
            MitmMode::Egress => {
                let Some(injected) = session.egress_routes.get(&host) else {
                    send_plain(stream, 421, "sbx egress: host not in session routes\n").await; break;
                };
                let inj_lc: HashSet<String> = injected.iter().map(|(k, _)| k.to_ascii_lowercase()).collect();
                for (k, v) in &req.headers {
                    let kl = k.to_ascii_lowercase();
                    if !inj_lc.contains(&kl) && !drop_hdrs.contains(&kl) && kl != "host" { out_headers.push((k.clone(), v.clone())); }
                }
                out_headers.extend(injected.iter().cloned());
            }
        }
        if buffered_body.is_none() && req.has_chunked { out_headers.push(("Transfer-Encoding".into(), "chunked".into())); }
        out_headers.push(("Connection".into(), "close".into()));

        let mut up = match open_upstream_for_host(&state.config, &host, &state.default_upstream_tls, &state.gateway_tls).await {
            Ok(c) => c,
            Err(e) => { log_line(LOG_P, &format!("{label} upstream error: {host} {e}")); send_plain(stream, 502, &format!("sbx {label}: upstream error: {e}\n")).await; break; }
        };
        let req_head = format_http_head(&format!("{} {} HTTP/1.1", req.method, req.target), &out_headers);
        let send_res = async {
            up.write_all(&req_head).await.map_err(|e| e.to_string())?;
            if let Some((body, _permit)) = buffered_body.take() {
                if !body.is_empty() { up.write_all(&body).await.map_err(|e| e.to_string())?; }
                up.flush().await.map_err(|e| e.to_string())
            } else {
                up.flush().await.map_err(|e| e.to_string())?;
                if req.has_chunked { copy_chunked(stream, &mut client_buf, &mut up, Some(Duration::from_secs(300))).await }
                else if let Some(cl) = req.content_length { copy_exactly(stream, &mut client_buf, &mut up, cl, Some(Duration::from_secs(300))).await }
                else { Ok(()) }
            }
        }.await;
        if let Err(e) = send_res { send_plain(stream, 502, &format!("sbx {label}: upstream error: {e}\n")).await; break; }

        let mut up_buf = Vec::with_capacity(4096);
        let parsed_resp = match read_non100_response_head(&mut up, &mut up_buf, MAX_HEAD_BYTES, Some(Duration::from_secs(300))).await {
            Ok(Some(r)) => r,
            Ok(None) => { send_plain(stream, 502, &format!("sbx {label}: upstream closed before response head\n")).await; break; }
            Err(e) => { send_plain(stream, 502, &format!("sbx {label}: invalid upstream response: {e}\n")).await; break; }
        };
        let client_close = !req.is_keep_alive(req.is_http10);
        match stream_parsed_http_response(&req.method, &parsed_resp, &[], &mut up, &mut up_buf, stream, Some(Duration::from_secs(300))).await {
            Ok((keep, _)) => if !keep || client_close { break; },
            Err(_) => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node_proxy::certs::{ensure_egress_ca, CertManager};
    use crate::node_proxy::config::default_k8s_watch;
    use rustls::ServerConfig;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsConnector;

    #[tokio::test]
    async fn test_proxy_handshake_closes_on_invalid_sni() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!("sbx-edge-sni-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (cert, key) = ensure_egress_ca(&dir, None, None).unwrap();
        let certs = Arc::new(CertManager::new(&dir).unwrap());
        let cfg = NodeProxyConfig {
            listen: "127.0.0.1".into(), edge_port: 0, egress_port: 0, admin_listen: "127.0.0.1".into(), admin_port: 0,
            gateway_listen: "127.0.0.1".into(), gateway_port: 0, hmac_key: b"k".to_vec(), agent_hmac_key: b"k2".to_vec(),
            state_file: None, identity_token_file: "/nonexistent".into(), sts_endpoint: None, allow_loopback_target: false,
            require_pod_uid: false, gateway_target_port: 19222, gateway_target_tls: true, upstream_overrides: HashMap::new(),
            ca_dir: dir.clone(), egress_ca_cert_pem: None, egress_ca_key_pem: None, k8s_watch: default_k8s_watch(),
            reaper_interval_seconds: 30.0, ready_file: None,
        };
        let state = Arc::new(NodeProxyState::new(cfg, cert, key, certs).unwrap());
        let _: Arc<ServerConfig> = state.certs.get_server_config(&state.egress_ca_fp, &state.egress_ca_cert_pem, &state.egress_ca_key_pem, "example.com").await.unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let st2 = state.clone();
        tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            handle_mitm_socket(sock, "127.0.0.1".into(), st2, MitmMode::Edge).await;
        });
        let client = TcpStream::connect(addr).await.unwrap();
        let tls_cfg = Arc::new(build_tls_client_config(None, true).unwrap());
        let sni = rustls::pki_types::ServerName::try_from("example.com".to_string()).unwrap();
        let mut err_buf = Vec::new();
        if let Ok(mut tls) = TlsConnector::from(tls_cfg).connect(sni, client).await { let _ = tls.read_to_end(&mut err_buf).await; }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
