use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::ClientConfig;
use time::macros::format_description;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::OwnedSemaphorePermit;
use tokio_rustls::TlsAcceptor;

use crate::common::http::{
    build_tls_client_config, connection_nominated_headers, copy_chunked, copy_exactly, dial_upstream,
    format_http_head, parse_and_validate_http_request, read_body_bytes, read_http_head_bytes,
    read_non100_response_head, read_response_head_noting, send_response, stream_response_noting, BodyReadError, HttpHeaders,
    ParsedHttpRequest, UpstreamConn,
};
use crate::common::{ct_eq_str, log_line, sha256_hex};
use crate::node_proxy::certs::peek_client_hello_sni;
use crate::node_proxy::exchange::{placeholder_auth, placeholder_person, NotTheMaker, TokenSource, MAX_RETRY_BODY};
use crate::node_proxy::config::{is_aws_host, is_valid_sni_host, NodeProxyConfig, HOP_BY_HOP_HEADERS, MAX_SIGV4_BUFFER};
use crate::node_proxy::keep::{self, Kept};
use crate::node_proxy::session::{EdgeConfig, NodeProxyState, ProxySession};
use crate::node_proxy::aws_maker::{RoleError, NOT_YOUR_SANDBOX, VISITOR_AKID};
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

/// What x-amz-content-sha256 may say for the edge to sign the request again: the body's hash, or
/// that the body is not signed. STREAMING-UNSIGNED-PAYLOAD-TRAILER is the latter with a checksum
/// after the body, which goes on as it came: only the headers are signed.
fn is_valid_payload_hash(s: &str) -> bool {
    let t = s.trim();
    matches!(t, "UNSIGNED-PAYLOAD" | "STREAMING-UNSIGNED-PAYLOAD-TRAILER") || (t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// S3's other values (STREAMING-AWS4-HMAC-SHA256-PAYLOAD, the ECDSA one, and each with -TRAILER):
/// every chunk of the body carries a signature made with the sandbox's placeholder key, on top of
/// the one in Authorization, so signing the headers again is not enough.
fn is_signed_in_chunks(s: &str) -> bool { s.trim().starts_with("STREAMING-AWS4-") }

/// `100 Continue`, for a client that waits for it before it sends its body. Called right before a
/// body is read and nowhere else, so that a request the edge refuses gets the refusal instead,
/// and the client keeps its body. Not sent to HTTP/1.0, with no body to wait for, or when the body
/// is already coming (RFC 9110, 10.1.1). Another expectation is passed over, as it always was.
async fn send_continue<S: AsyncWrite + Unpin>(stream: &mut S, client_buf: &[u8], req: &ParsedHttpRequest) -> std::io::Result<()> {
    let has_body = req.has_chunked || req.content_length.is_some_and(|n| n > 0);
    let waits = req.header_all("Expect").iter().flat_map(|v| v.split(',')).any(|e| e.trim().eq_ignore_ascii_case("100-continue"));
    if !waits || !has_body || req.is_http10 || !client_buf.is_empty() { return Ok(()); }
    stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
    stream.flush().await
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
            if e.intercept.is_empty() { return; }
            if !e.ca_cert_pem.is_empty() && !e.ca_key_pem.is_empty() {
                (e.ca_fp.clone(), e.ca_cert_pem.clone(), e.ca_key_pem.clone())
            } else {
                // With the one store, its CA is one of the sandbox's secrets: fetched, never in the spec.
                let Some(ref st) = e.store else { return };
                if let Err(err) = st.ensure().await { log_line(LOG_P, &format!("sandbox secrets: {err}")); return; }
                let Some((cert, key)) = st.ca() else {
                    log_line(LOG_P, "sandbox secrets: the store gave no CA (SBX_CA_CERT, SBX_CA_KEY): `sbx init` makes it");
                    return;
                };
                let (cert, key) = (format!("{}\n", cert.trim()), format!("{}\n", key.trim()));
                (sha256_hex(cert.trim().as_bytes()), cert, key)
            }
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

/// How to send an exchanged request again after the service answers 401: with a new token.
struct ExchangeRetry { source: Arc<TokenSource>, sent: String, header: String, form: Option<String> }

type Buffered = Option<(Vec<u8>, OwnedSemaphorePermit)>;

/// Another service's token, by exchange (exchange.rs): whatever the sandbox put in the header
/// goes, after saying whose it is. A body small enough to keep is kept, so the request can go
/// again after a 401.
async fn apply_exchange<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S, client_buf: &mut Vec<u8>, req: &ParsedHttpRequest, edge: &EdgeConfig, host: &str,
    state: &NodeProxyState, out_headers: &mut Vec<(String, String)>,
) -> Option<Result<(Buffered, Option<ExchangeRetry>), ()>> {
    let x = edge.exchanges.as_ref()?;
    let spec = x.exchange_for(host)?.clone();
    let name = spec.header_name().to_string();
    // With basicUser, only a request that sent a placeholder gets the token (as GitHub's swap
    // does): a token of the sandbox's own, or none, goes as it was.
    let (form, person) = if spec.basic_user.is_some() {
        let (form, person) = placeholder_auth(req.header_first(&name).unwrap_or(""))?;
        (Some(form), person)
    } else {
        (None, req.header_first(&name).and_then(placeholder_person))
    };
    let source = match x.source(&spec, person.as_deref()) {
        Ok(s) => s,
        Err(NotTheMaker(p)) => {
            send_plain(stream, 403, &format!("sbx edge: no {} token for {p} here: {NOT_YOUR_SANDBOX}\n", spec.id)).await;
            return Some(Err(()));
        }
    };
    out_headers.retain(|(k, _)| !k.eq_ignore_ascii_case(&name));
    let attached = match source.get().await {
        Ok(t) => t,
        Err(e) => {
            log_line(LOG_P, &format!("exchange {}: {e}", spec.id));
            // Refused by the service: what it said (link your account, say) is the person's to act on.
            send_plain(stream, if e.refused { 403 } else { 503 }, &format!("sbx edge: no {} token for this sandbox: {e}\n", spec.id)).await;
            return Some(Err(()));
        }
    };
    out_headers.push((name.clone(), spec.header_value(&attached, form.as_deref())));
    let size = req.content_length.unwrap_or(0);
    if req.has_chunked || size > MAX_RETRY_BODY as u64 { return Some(Ok((None, None))); }
    let mut buffered = None;
    if size > 0 {
        let Ok(Ok(permit)) = tokio::time::timeout(Duration::from_secs(30), state.sigv4_buf_sem.clone().acquire_many_owned(size as u32)).await else {
            send_plain(stream, 503, "sbx edge: proxy buffer busy\n").await;
            return Some(Err(()));
        };
        if send_continue(stream, client_buf, req).await.is_err() { return Some(Err(())); }
        let Ok(body) = read_body_bytes(stream, client_buf, req, MAX_RETRY_BODY, Duration::from_secs(60)).await else { return Some(Err(())) };
        out_headers.retain(|(k, _)| !k.eq_ignore_ascii_case("Content-Length"));
        out_headers.push(("Content-Length".into(), body.len().to_string()));
        buffered = Some((body, permit));
    }
    Some(Ok((buffered, Some(ExchangeRetry { source, sent: attached, header: name, form }))))
}

async fn apply_edge_auth<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S, client_buf: &mut Vec<u8>, req: &ParsedHttpRequest, edge: &EdgeConfig, host: &str,
    state: &NodeProxyState, drop_hdrs: &HashSet<String>, out_headers: &mut Vec<(String, String)>,
) -> Result<(Buffered, Option<ExchangeRetry>), ()> {
    if let Some(done) = apply_exchange(stream, client_buf, req, edge, host, state, out_headers).await { return done; }
    // A rule's headers, from its secret in the one store: whatever the sandbox sent in them goes.
    if let Some(st) = edge.store.as_ref().filter(|st| st.rules.iter().any(|r| r.domain == host)) {
        if let Err(e) = st.ensure().await {
            send_plain(stream, 503, &format!("sbx edge: no headers for {host} here: {e}\n")).await;
            return Err(());
        }
        match st.headers_for(host) {
            Some(Ok(adding)) => {
                out_headers.retain(|(k, _)| !adding.iter().any(|(a, _)| a.eq_ignore_ascii_case(k)));
                out_headers.extend(adding);
                return Ok((None, None));
            }
            Some(Err(e)) => {
                send_plain(stream, 503, &format!("sbx edge: no headers for {host} here: {e}\n")).await;
                return Err(());
            }
            None => {}
        }
    }
    if edge.on_github(host) {
        if let Some(st) = edge.store.as_ref() { let _ = st.ensure().await; }
    }
    apply_signing(stream, client_buf, req, edge, host, state, drop_hdrs, out_headers).await.map(|b| (b, None))
}

#[allow(clippy::too_many_arguments)]
async fn apply_signing<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S, client_buf: &mut Vec<u8>, req: &ParsedHttpRequest, edge: &EdgeConfig, host: &str,
    state: &NodeProxyState, drop_hdrs: &HashSet<String>, out_headers: &mut Vec<(String, String)>,
) -> Result<Buffered, ()> {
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
                if edge.store.is_some() && edge.owner.as_deref() == Some(p.as_str()) {
                    // Not kept, or not fetched: only the first is the maker's to fix.
                    if let Some(e) = edge.store.as_ref().and_then(|st| st.last_error()) {
                        send_plain(stream, 503, &format!("sbx edge: your GitHub token is not here: the sandbox's secrets could not be fetched from the control plane ({e}); the edge tries again within a minute\n")).await;
                        return Err(());
                    }
                    send_plain(stream, 403, "sbx edge: you keep no GitHub token for your sandboxes yet: keep a fine-grained one with `sbx github token --stdin` (on your machine); this sandbox picks it up within minutes\n").await;
                    return Err(());
                }
                send_plain(stream, 403, &format!("sbx edge: no GitHub token for {p} here: {NOT_YOUR_SANDBOX}\n")).await;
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
    // With a role per person, the account of someone let in to another's sandbox signs with the
    // visitor placeholder: their own role is for sandboxes of their own.
    if edge.aws_maker.is_some() && ct_eq_str(&sigv4.akid, VISITOR_AKID) {
        send_aws_err(stream, 403, "SbxEdgeNotYourSandbox", &format!("sbx edge: your AWS role is not available in someone else's sandbox: {NOT_YOUR_SANDBOX}")).await;
        return Err(());
    }
    if !(!edge.placeholder_akid.is_empty() && ct_eq_str(&sigv4.akid, &edge.placeholder_akid)) {
        if sigv4.akid.starts_with("AKIASBX") {
            send_aws_err(stream, 403, "InvalidClientTokenId", "placeholder access key id does not match this sandbox session").await;
            return Err(());
        }
        return Ok(None);
    }
    if !is_aws_host(host) { send_aws_err(stream, 403, "SbxEdgeForbiddenHost", "AWS SigV4 signing requires an AWS endpoint host").await; return Err(()); }
    if edge.aws_maker.is_none() && edge.aws_creds.is_none() { send_aws_err(stream, 503, "SbxEdgeCredentialsUnavailable", "no AWS credentials configured").await; return Err(()); }
    if !is_valid_aws_region_or_service(&sigv4.region, 32) || !is_valid_aws_region_or_service(&sigv4.service, 64) {
        send_aws_err(stream, 400, "InvalidParameterValue", "invalid AWS region or service").await; return Err(());
    }
    let raw_ph = req.header_first("x-amz-content-sha256");
    if let Some(ph) = raw_ph {
        if is_signed_in_chunks(ph) {
            send_aws_err(stream, 501, "NotImplemented", "sbx edge: an upload signed chunk by chunk (x-amz-content-sha256: STREAMING-AWS4-...) cannot be signed again here: turn chunk signing off in the SDK (Java: chunkedEncodingEnabled(false)), so that it sends UNSIGNED-PAYLOAD, STREAMING-UNSIGNED-PAYLOAD-TRAILER or the body's SHA-256").await;
            return Err(());
        }
        if !is_valid_payload_hash(ph) { send_aws_err(stream, 400, "InvalidParameterValue", "invalid x-amz-content-sha256 header").await; return Err(()); }
    }
    let got = match (&edge.aws_maker, &edge.aws_creds) {
        (Some(maker), _) => maker.get().await,
        (None, Some(c)) => c.get().await.map_err(RoleError::Other),
        (None, None) => Err(RoleError::Other("no AWS credentials configured".into())),
    };
    let (akid, secret, tok) = match got {
        Ok(c) => c,
        Err(RoleError::Refused(m)) => {
            log_line(LOG_P, &m);
            send_aws_err(stream, 403, "SbxEdgeNoRole", &format!("sbx edge: {m}")).await;
            return Err(());
        }
        Err(RoleError::Other(m)) => {
            log_line(LOG_P, &format!("AWS credentials unavailable: {m}"));
            let shown = if edge.aws_maker.is_some() { m } else { "sbx edge could not obtain AWS credentials".into() };
            send_aws_err(stream, 503, "SbxEdgeCredentialsUnavailable", &shown).await;
            return Err(());
        }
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
            if send_continue(stream, client_buf, req).await.is_err() { return Err(()); }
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

/// The client's next request head, within 30 s. The kept connection goes when its time is up, and
/// the client's waits on.
async fn next_head<S: AsyncRead + Unpin>(stream: &mut S, client_buf: &mut Vec<u8>, kept: &mut Option<Kept>) -> Result<usize, String> {
    let mut wait = Duration::from_secs(30);
    if let Some(left) = kept.as_ref().map(Kept::time_left) {
        if let Ok(head) = tokio::time::timeout(left, read_http_head_bytes(stream, client_buf, MAX_HEAD_BYTES, Some(wait))).await { return head; }
        *kept = None;
        wait -= left;
    }
    read_http_head_bytes(stream, client_buf, MAX_HEAD_BYTES, Some(wait)).await
}

async fn serve_mitm_tls<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, session: &Arc<ProxySession>, sni_host: &str, state: &Arc<NodeProxyState>, mode: MitmMode) {
    let label = if mode == MitmMode::Edge { "edge" } else { "egress" };
    let mut client_buf = Vec::with_capacity(4096);
    // The connection to the origin, between two requests that may share it (keep.rs).
    let mut kept: Option<Kept> = None;
    let mut slot = None;
    let mut served = false;
    loop {
        let head = tokio::select! {
            head = next_head(stream, &mut client_buf, &mut kept) => head,
            _ = session.wait_ended(), if served => break,
        };
        let head_end = match head {
            Ok(n) if n > 0 => n,
            _ => break,
        };
        // Its session is no longer the one (updated, moved, ended): the connection ends, before
        // anything of the request is done, and the client connects again, by the rules of now.
        if served && !state.is_session_still_active(session) { break; }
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
        let mut retry: Option<ExchangeRetry> = None;

        match mode {
            MitmMode::Edge => {
                let Some(ref edge) = session.edge else { break };
                if !edge.is_intercepted(&host) { send_plain(stream, 421, "sbx edge: host not in allowlist\n").await; break; }
                for (k, v) in &req.headers {
                    let kl = k.to_ascii_lowercase();
                    if !drop_hdrs.contains(&kl) && kl != "host" { out_headers.push((k.clone(), v.clone())); }
                }
                let Ok((buf_b, again)) = apply_edge_auth(stream, &mut client_buf, &req, edge, &host, state, &drop_hdrs, &mut out_headers).await else { break };
                buffered_body = buf_b;
                retry = again;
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

        let (body_len, left_over) = match &buffered_body {
            Some((b, _)) => (Some(b.len() as u64), !client_buf.is_empty()),
            None if req.has_chunked => (None, false),
            None => { let n = req.content_length.unwrap_or(0); (Some(n), client_buf.len() as u64 > n) }
        };
        let has_body = body_len != Some(0);
        let who = keep::who(&host, &req, &out_headers);
        let plain = keep::is_plain_request(&req, &out_headers, body_len, left_over);
        let can_repeat = plain && req.method == "GET";
        // Not after a body on a request that got a secret: an origin that does not read the body
        // takes it for the start of the next request, which would hand it the next one's secret.
        let mut keeps = plain && !(who.secret && has_body);
        if keeps && slot.is_none() { slot = keep::slot(&state.keep_sem, &session.keep_sem); }
        keeps &= slot.is_some();
        if !keeps { out_headers.push(("Connection".into(), "close".into())); }
        let req_head = format_http_head(&format!("{} {} HTTP/1.1", req.method, req.target), &out_headers);

        let mut answered = None;
        let mut reused = kept.take().filter(|_| plain).and_then(|k| k.take(&who, can_repeat));
        if let Some((up, opened)) = reused.take_if(|_| can_repeat) {
            answered = keep::ask(up, &req_head, MAX_HEAD_BYTES, Duration::from_secs(300)).await.map(|a| (a, opened));
        }
        // A request that must not go twice, on a kept connection.
        let mut once = false;
        let (mut up, opened, asked) = match answered {
            Some((a, opened)) => (a.up, opened, Some((a.up_buf, a.interim, a.head))),
            None if reused.is_some() => { let (up, opened) = reused.take().unwrap(); once = true; (up, opened, None) }
            None => match open_upstream_for_host(&state.config, &host, &state.default_upstream_tls, &state.gateway_tls).await {
                Ok(c) => (c, Instant::now(), None),
                Err(e) => { log_line(LOG_P, &format!("{label} upstream error: {host} {e}")); send_plain(stream, 502, &format!("sbx {label}: upstream error: {e}\n")).await; break; }
            }
        };
        let kept_body: Option<Vec<u8>> = retry.as_ref().and(buffered_body.as_ref().map(|(b, _)| b.clone()));
        let (mut head_sent, mut trailers) = (false, false);
        let send_res = async {
            if asked.is_some() { return Ok(()); }
            up.write_all(&req_head).await.map_err(|e| e.to_string())?;
            if let Some((body, _permit)) = buffered_body.take() {
                if !body.is_empty() { up.write_all(&body).await.map_err(|e| e.to_string())?; }
                up.flush().await.map_err(|e| e.to_string())
            } else {
                up.flush().await.map_err(|e| e.to_string())?;
                head_sent = true;
                send_continue(stream, &client_buf, &req).await.map_err(|e| format!("client write error: {e}"))?;
                if req.has_chunked { copy_chunked(stream, &mut client_buf, &mut up, Some(Duration::from_secs(300)), &mut trailers).await }
                else if let Some(cl) = req.content_length { copy_exactly(stream, &mut client_buf, &mut up, cl, Some(Duration::from_secs(300))).await }
                else { Ok(()) }
            }
        }.await;
        let mut stays_open = keeps;
        keeps &= client_buf.is_empty() && !trailers;
        // The origin closed the kept connection under a request that must not go twice, and may
        // have done it: the client's connection ends without an answer, which is what it would see
        // of the origin itself, and it knows best whether to ask again.
        let went = |why: &str| log_line(LOG_P, &format!("{label}: {host} closed a kept connection under a {} ({why})", req.method));
        if let Some(e) = send_res.as_ref().err().filter(|e| once && (!head_sent || e.starts_with("write error") || e.starts_with("flush error"))) { went(e); break; }
        if let Err(e) = send_res { send_plain(stream, 502, &format!("sbx {label}: upstream error: {e}\n")).await; break; }

        let (mut up_buf, interim, head) = match asked {
            Some(a) => a,
            None => {
                let (mut buf, mut interim, sent) = (Vec::with_capacity(4096), false, Instant::now());
                if keeps && has_body && keep::answers_already(&mut up, &mut buf) { keeps = false; }
                let head = read_response_head_noting(&mut up, &mut buf, MAX_HEAD_BYTES, Some(Duration::from_secs(300)), &mut interim).await;
                if once && !interim && buf.is_empty() && !matches!(head, Ok(Some(_))) && sent.elapsed() < Duration::from_secs(300) { went("no answer"); break; }
                (buf, interim, head)
            }
        };
        let mut parsed_resp = match head {
            Ok(Some(r)) => r,
            Ok(None) => { send_plain(stream, 502, &format!("sbx {label}: upstream closed before response head\n")).await; break; }
            Err(e) => { send_plain(stream, 502, &format!("sbx {label}: invalid upstream response: {e}\n")).await; break; }
        };
        // A secret of the one store the service refused (rotated since it was fetched): fetched
        // again for the next request, in the background.
        if parsed_resp.status == 401 && mode == MitmMode::Edge && retry.is_none() {
            if let Some(st) = session.edge.as_ref().and_then(|e| e.store.clone()) {
                if st.rules.iter().any(|r| r.domain == host) || session.edge.as_ref().is_some_and(|e| e.on_github(&host)) {
                    let why_now = format!("{host} refused it");
                    tokio::spawn(async move { st.again(&why_now).await; });
                }
            }
        }
        // An exchanged token the service no longer takes (revoked, or the service restarted): a
        // new one, and the request once more.
        if parsed_resp.status == 401 {
            if let Some(again) = retry.take() {
                match again.source.renew(Some(&again.sent)).await {
                    Err(e) => log_line(LOG_P, &format!("exchange {}: {e}", again.source.spec.id)),
                    Ok(fresh) => {
                        out_headers.retain(|(k, _)| !k.eq_ignore_ascii_case(&again.header));
                        out_headers.push((again.header.clone(), again.source.spec.header_value(&fresh, again.form.as_deref())));
                        if std::mem::take(&mut stays_open) { keeps = false; out_headers.push(("Connection".into(), "close".into())); }
                        let head = format_http_head(&format!("{} {} HTTP/1.1", req.method, req.target), &out_headers);
                        let resent = async {
                            let mut up2 = open_upstream_for_host(&state.config, &host, &state.default_upstream_tls, &state.gateway_tls).await?;
                            up2.write_all(&head).await.map_err(|e| e.to_string())?;
                            if let Some(ref b) = kept_body { if !b.is_empty() { up2.write_all(b).await.map_err(|e| e.to_string())?; } }
                            up2.flush().await.map_err(|e| e.to_string())?;
                            let mut buf2 = Vec::with_capacity(4096);
                            let head2 = read_non100_response_head(&mut up2, &mut buf2, MAX_HEAD_BYTES, Some(Duration::from_secs(300))).await?
                                .ok_or_else(|| "upstream closed before response head".to_string())?;
                            Ok::<_, String>((up2, buf2, head2))
                        }.await;
                        match resent {
                            Ok((up2, buf2, head2)) => { up = up2; up_buf = buf2; parsed_resp = head2; }
                            Err(e) => { send_plain(stream, 502, &format!("sbx {label}: upstream error: {e}\n")).await; break; }
                        }
                    }
                }
            }
        }
        // The origin was not told that this request is the last here, and it is after all: the
        // client is told, as it was when the origin answered `Connection: close`.
        if stays_open && (!keeps || interim || !keep::is_plain_answer(&parsed_resp)) {
            keeps = false;
            parsed_resp.headers.push(("Connection".into(), "close".into()));
        }
        let client_close = !req.is_keep_alive(req.is_http10);
        match stream_response_noting(&req.method, &parsed_resp, &[], &mut up, &mut up_buf, stream, Some(Duration::from_secs(300)), &mut trailers).await {
            Ok((keep, whole)) => {
                if !keep || client_close { break; }
                served = true;
                if keeps && whole && !trailers { kept = Some(Kept::new(up, who, opened)); }
            }
            Err(_) => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    use crate::node_proxy::certs::{ensure_egress_ca, CertManager};
    use crate::node_proxy::config::default_k8s_watch;
    use rustls::ServerConfig;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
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

    /// A service behind the edge: it answers with the Authorization it got, and refuses the first
    /// token it sees once (as a service that restarted would), to try the retry.
    async fn service() -> (u16, Arc<std::sync::Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let s2 = seen.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { return };
                let s3 = s2.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    loop {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 { break; }
                        buf.extend_from_slice(&tmp[..n]);
                        let t = String::from_utf8_lossy(&buf).to_string();
                        if let Some(he) = t.find("\r\n\r\n") {
                            let cl = t[..he].lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0))).unwrap_or(0);
                            if buf.len() >= he + 4 + cl { break; }
                        }
                    }
                    let t = String::from_utf8_lossy(&buf).to_string();
                    let (head, body) = t.split_once("\r\n\r\n").unwrap_or((&t, ""));
                    let auth = head.lines().find_map(|l| { let (k, v) = l.split_once(':')?; k.eq_ignore_ascii_case("authorization").then(|| v.trim().to_string()) }).unwrap_or_default();
                    let first = { let mut g = s3.lock().unwrap(); let first = !g.iter().any(|x| x.starts_with(&auth)); g.push(format!("{auth} {body}")); first };
                    let (status, answer) = if auth == "Bearer svc-id-alex-1" && first { (401, "stale".to_string()) } else { (200, format!("{auth}|{body}")) };
                    let resp = format!("HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}", answer.len());
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        (port, seen)
    }

    async fn through(state: &Arc<NodeProxyState>, request: String) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let st2 = state.clone();
        tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            handle_mitm_socket(sock, "127.0.0.1".into(), st2, MitmMode::Edge).await;
        });
        let client = TcpStream::connect(addr).await.unwrap();
        let tls_cfg = Arc::new(build_tls_client_config(None, true).unwrap());
        let sni = rustls::pki_types::ServerName::try_from("api.example.com".to_string()).unwrap();
        let mut tls = TlsConnector::from(tls_cfg).connect(sni, client).await.unwrap();
        tls.write_all(request.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        let _ = tls.read_to_end(&mut out).await;
        String::from_utf8_lossy(&out).to_string()
    }

    #[tokio::test]
    async fn test_exchange_through_the_edge() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!("sbx-edge-exchange-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (cert, key) = ensure_egress_ca(&dir, None, None).unwrap();
        let certs = Arc::new(CertManager::new(&dir).unwrap());
        let (svc_port, svc_seen) = service().await;
        let (base, _count, _) = crate::node_proxy::exchange::tests::stub().await;
        let mut overrides = HashMap::new();
        overrides.insert("api.example.com".to_string(), crate::node_proxy::config::UpstreamOverride { host: Some("127.0.0.1".into()), port: Some(svc_port), tls: false, cafile: None });
        let cfg = NodeProxyConfig {
            listen: "127.0.0.1".into(), edge_port: 0, egress_port: 0, admin_listen: "127.0.0.1".into(), admin_port: 0,
            gateway_listen: "127.0.0.1".into(), gateway_port: 0, hmac_key: b"k".to_vec(), agent_hmac_key: b"k2".to_vec(),
            state_file: None, identity_token_file: "/nonexistent".into(), sts_endpoint: None, allow_loopback_target: false,
            require_pod_uid: false, gateway_target_port: 19222, gateway_target_tls: true, upstream_overrides: overrides,
            ca_dir: dir.clone(), egress_ca_cert_pem: None, egress_ca_key_pem: None, k8s_watch: default_k8s_watch(),
            reaper_interval_seconds: 30.0, ready_file: None,
        };
        let state = Arc::new(NodeProxyState::new(cfg, cert.clone(), key.clone(), certs).unwrap());
        let raw = crate::node_proxy::exchange::tests::raw(&base, "alex");
        let state_spec = serde_json::json!({
            "podIp": "127.0.0.1", "podName": "p", "podUid": "u", "ttlSeconds": 600,
            "edge": { "caCertPem": cert, "caKeyPem": key, "intercept": [], "exchange": serde_json::to_value(serde_json::json!({
                "exchanges": [{ "id": "svc", "domains": ["api.example.com"], "tokenEndpoint": format!("{base}/token"), "audience": "https://example.com" }],
                "identityUrl": format!("{base}/identity"), "token": raw.token
            })).unwrap() }
        });
        state.upsert_session("s1", &state_spec).unwrap();

        // The maker: what the sandbox sent is thrown away, the service's token goes; the service
        // refuses the first once, and the request goes again with a new one, body and all.
        let out = through(&state, "POST /v1/me HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer whatever\r\nContent-Length: 5\r\n\r\nhello".into()).await;
        assert!(out.starts_with("HTTP/1.1 200"), "{out}");
        assert!(out.contains("Bearer svc-id-alex-2|hello"), "{out}");
        assert!(svc_seen.lock().unwrap().iter().all(|l| !l.contains("whatever")));

        // A client that waits for 100 Continue gets it, once, though the request goes twice.
        state.upsert_session("s1", &state_spec).unwrap();
        svc_seen.lock().unwrap().clear();
        let (first, rest) = waiting(&state, "api.example.com", "POST /v1/me HTTP/1.1\r\nHost: api.example.com\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n".into(), "again").await;
        assert_eq!(first, CONTINUE);
        assert!(rest.starts_with("HTTP/1.1 200") && rest.contains("|again"), "{rest}");

        // A visitor (a placeholder naming anyone but the maker): 403, and nothing reaches the service.
        let before = svc_seen.lock().unwrap().len();
        let ph = crate::node_proxy::exchange::tests::placeholder("bo");
        let out = through(&state, format!("GET /v1/me HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer {ph}\r\n\r\n")).await;
        assert!(out.starts_with("HTTP/1.1 403") && out.contains("no svc token for bo here") && out.contains("use a sandbox of your own"), "{out}");
        assert_eq!(svc_seen.lock().unwrap().len(), before);
        // The maker named in a placeholder is the maker.
        let out = through(&state, format!("GET /v1/me HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer {}\r\n\r\n", crate::node_proxy::exchange::tests::placeholder("alex"))).await;
        assert!(out.starts_with("HTTP/1.1 200") && out.contains("Bearer svc-id-alex-"), "{out}");

        // With basicUser (GitHub from a broker): the placeholder's form is kept, Basic rebuilt with
        // the user, and a request with no placeholder goes as it was.
        state.upsert_session("s1", &serde_json::json!({
            "podIp": "127.0.0.1", "podName": "p", "podUid": "u", "ttlSeconds": 600,
            "edge": { "caCertPem": cert, "caKeyPem": key, "intercept": [], "exchange": serde_json::to_value(serde_json::json!({
                "exchanges": [{ "id": "github", "domains": ["api.example.com"], "tokenEndpoint": format!("{base}/token"), "audience": "https://example.com", "resource": "github", "basicUser": "x-access-token" }],
                "identityUrl": format!("{base}/identity"), "token": raw.token
            })).unwrap() }
        })).unwrap();
        let out = through(&state, "GET /user HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: token sbx-gh-alex\r\n\r\n".into()).await;
        assert!(out.starts_with("HTTP/1.1 200") && out.contains("token svc-id-alex-"), "{out}");
        let basic = B64.encode("x-access-token:sbx-gh-alex");
        let out = through(&state, format!("GET /info/refs HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Basic {basic}\r\n\r\n")).await;
        let got = out.split("\r\n\r\n").nth(1).unwrap_or("").split('|').next().unwrap_or("").to_string();
        let dec = String::from_utf8(B64.decode(got.strip_prefix("Basic ").unwrap_or("")).unwrap()).unwrap();
        assert!(dec.starts_with("x-access-token:svc-id-alex-"), "{out}");
        let out = through(&state, "GET /user HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: token ghp_its_own\r\n\r\n".into()).await;
        assert!(out.contains("token ghp_its_own|"), "{out}");
        let out = through(&state, "GET /user HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: token sbx-gh-bo\r\n\r\n".into()).await;
        assert!(out.starts_with("HTTP/1.1 403") && out.contains("no github token for bo here"), "{out}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An S3 behind the edge: keeps what it got, byte for byte, and answers 200 when the request
    /// is whole (by its Content-Length, or by the end of its chunks).
    async fn s3() -> (u16, Arc<std::sync::Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let s2 = seen.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let s3 = s2.clone();
                tokio::spawn(async move {
                    let (mut got, mut tmp) = (Vec::new(), [0u8; 4096]);
                    loop {
                        let t = String::from_utf8_lossy(&got).to_string();
                        if let Some((head, body)) = t.split_once("\r\n\r\n") {
                            let cl = head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap()));
                            let whole = if head.contains("Transfer-Encoding: chunked") { body.starts_with("0\r\n") || body.contains("\r\n0\r\n") } else { body.len() >= cl.unwrap_or(0) };
                            if whole { s3.lock().unwrap().push(t); break; }
                        }
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 { return; }
                        got.extend_from_slice(&tmp[..n]);
                    }
                    let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await;
                });
            }
        });
        (port, seen)
    }

    const S3: &str = "s3.us-east-1.amazonaws.com";
    const CONTINUE: &str = "HTTP/1.1 100 Continue\r\n\r\n";

    /// A sandbox's session with an AWS key, whose S3 is on this port.
    fn s3_state(name: &str, port: u16) -> Arc<NodeProxyState> {
        let dir = std::env::temp_dir().join(format!("sbx-edge-{name}-{}", std::process::id()));
        let base = crate::node_proxy::config::test_node_proxy_state(&dir, None, 1, false, true);
        let mut cfg = base.config.clone();
        cfg.upstream_overrides.insert(S3.into(), crate::node_proxy::config::UpstreamOverride { host: Some("127.0.0.1".into()), port: Some(port), tls: false, cafile: None });
        let (cert, key) = ensure_egress_ca(&dir, None, None).unwrap();
        let state = Arc::new(NodeProxyState::new(cfg, cert.clone(), key.clone(), Arc::new(CertManager::new(&dir).unwrap())).unwrap());
        state.upsert_session("s1", &serde_json::json!({
            "podIp": "127.0.0.1", "podName": "p", "podUid": "u", "ttlSeconds": 600,
            "edge": { "caCertPem": cert, "caKeyPem": key, "intercept": ["amazonaws.com"],
                "aws": { "region": "us-east-1", "placeholderAkid": "AKIASBXPLACEHOLDER00", "staticKeys": { "accessKeyId": "AKIAREAL", "secretAccessKey": "secret" } } }
        })).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        state
    }

    /// A PUT as an SDK signs it with the placeholder key, with these headers too.
    fn put(version: &str, akid: &str, extra: &str) -> String {
        format!("PUT /b/k {version}\r\nHost: {S3}\r\nX-Amz-Date: 20260101T000000Z\r\nAuthorization: AWS4-HMAC-SHA256 Credential={akid}/20260101/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length;x-amz-trailer, Signature=ab\r\n{extra}\r\n")
    }

    /// Sends `head`, waits up to 300 ms for an answer, and sends `body` only if that was
    /// `100 Continue` or nothing. What came first, and all that came after it.
    async fn waiting(state: &Arc<NodeProxyState>, host: &'static str, head: String, body: &str) -> (String, String) {
        let session = state.lookup_by_ip("127.0.0.1").unwrap();
        let (mut client, mut server) = tokio::io::duplex(1 << 16);
        let st = state.clone();
        tokio::spawn(async move { serve_mitm_tls(&mut server, &session, host, &st, MitmMode::Edge).await; });
        client.write_all(head.as_bytes()).await.unwrap();
        let mut tmp = vec![0u8; 1 << 16];
        let n = tokio::time::timeout(Duration::from_millis(300), client.read(&mut tmp)).await.map_or(0, |r| r.unwrap());
        let first = String::from_utf8_lossy(&tmp[..n]).to_string();
        if n == 0 || first == CONTINUE { client.write_all(body.as_bytes()).await.unwrap(); }
        client.shutdown().await.unwrap();
        let mut rest = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut rest)).await;
        (first, String::from_utf8_lossy(&rest).to_string())
    }

    const REAL: &str = "AKIASBXPLACEHOLDER00";
    const UNSIGNED: &str = "X-Amz-Content-Sha256: UNSIGNED-PAYLOAD\r\n";

    #[tokio::test]
    async fn test_expect_100_continue_is_answered_before_a_body() {
        let (port, seen) = s3().await;
        let state = s3_state("expect", port);
        let e = "Expect: 100-continue\r\n";
        // Streamed, streamed in chunks, and kept to be hashed (no x-amz-content-sha256).
        for (extra, body) in [
            (format!("{UNSIGNED}{e}Content-Length: 5\r\n"), "hello"),
            (format!("{UNSIGNED}{e}Transfer-Encoding: chunked\r\n"), "5\r\nhello\r\n0\r\n\r\n"),
            (format!("{e}Content-Length: 5\r\n"), "hello"),
            (format!("{UNSIGNED}Expect: 100-Continue\r\nContent-Length: 5\r\n"), "hello"),
        ] {
            let (first, rest) = waiting(&state, S3, put("HTTP/1.1", REAL, &extra), body).await;
            assert_eq!(first, CONTINUE, "{extra}");
            assert!(rest.starts_with("HTTP/1.1 200") && !rest.contains("100 Continue"), "{rest}");
            let got = seen.lock().unwrap().pop().unwrap();
            assert!(got.contains("hello") && !got.to_ascii_lowercase().contains("expect:"), "{got}");
        }
        // Nothing to wait for, a client too old for it, and an expectation nobody knows: no 100.
        for (version, extra, body) in [
            ("HTTP/1.1", format!("{UNSIGNED}{e}Content-Length: 0\r\n"), ""),
            ("HTTP/1.0", format!("{UNSIGNED}{e}Content-Length: 5\r\n"), "hello"),
            ("HTTP/1.1", format!("{UNSIGNED}Expect: something-else\r\nContent-Length: 5\r\n"), "hello"),
            ("HTTP/1.1", format!("{UNSIGNED}Content-Length: 5\r\n"), "hello"),
        ] {
            let (first, rest) = waiting(&state, S3, put(version, REAL, &extra), body).await;
            assert!(!first.contains("100 Continue") && !rest.contains("100 Continue"), "{first}{rest}");
            assert!(format!("{first}{rest}").contains("HTTP/1.1 200"), "{first}{rest}");
            assert!(seen.lock().unwrap().pop().unwrap().ends_with(body));
        }
        // The body came with the head: it is taken, and no 100 is needed.
        let (first, _) = waiting(&state, S3, format!("{}hello", put("HTTP/1.1", REAL, &format!("{UNSIGNED}{e}Content-Length: 5\r\n"))), "").await;
        assert!(first.starts_with("HTTP/1.1 200"), "{first}");
        assert!(seen.lock().unwrap().pop().unwrap().ends_with("hello"));
        // The next request, sent with that body, is the next request.
        let next = put("HTTP/1.1", REAL, &format!("{UNSIGNED}Content-Length: 4\r\nConnection: close\r\n"));
        let (first, rest) = waiting(&state, S3, put("HTTP/1.1", REAL, &format!("{UNSIGNED}{e}Content-Length: 5\r\n")), &format!("hello{next}next")).await;
        assert_eq!(first, CONTINUE);
        assert_eq!(rest.matches("HTTP/1.1 200").count(), 2, "{rest}");
        let got: Vec<String> = seen.lock().unwrap().drain(..).collect();
        assert!(got.len() == 2 && got[0].ends_with("\r\n\r\nhello") && got[1].ends_with("\r\n\r\nnext"), "{got:?}");
    }

    #[tokio::test]
    async fn test_a_refused_upload_gets_the_refusal_and_no_100() {
        let (port, seen) = s3().await;
        let state = s3_state("refused", port);
        let e = "Expect: 100-continue\r\n";
        for (akid, extra, status) in [
            ("AKIASBXSOMEBODYELSE0", format!("{UNSIGNED}{e}Content-Length: 5\r\n"), 403),
            (REAL, format!("X-Amz-Content-Sha256: nonsense\r\n{e}Content-Length: 5\r\n"), 400),
            (REAL, format!("X-Amz-Content-Sha256: STREAMING-AWS4-HMAC-SHA256-PAYLOAD\r\n{e}Content-Length: 5\r\n"), 501),
            (REAL, format!("{e}Content-Length: {}\r\n", MAX_SIGV4_BUFFER + 1), 413),
        ] {
            let (first, _) = waiting(&state, S3, put("HTTP/1.1", akid, &extra), "hello").await;
            assert!(first.starts_with(&format!("HTTP/1.1 {status} ")), "{extra}: {first}");
        }
        assert!(seen.lock().unwrap().is_empty());
        // Nor when S3 cannot be reached.
        let gone = s3_state("gone", 1);
        let (first, _) = waiting(&gone, S3, put("HTTP/1.1", REAL, &format!("{UNSIGNED}{e}Content-Length: 5\r\n")), "hello").await;
        assert!(first.starts_with("HTTP/1.1 502"), "{first}");
    }

    #[tokio::test]
    async fn test_s3_checksum_trailers_go_on_as_they_came() {
        let (port, seen) = s3().await;
        let state = s3_state("trailer", port);
        let extra = "X-Amz-Content-Sha256: STREAMING-UNSIGNED-PAYLOAD-TRAILER\r\nContent-Encoding: aws-chunked\r\nX-Amz-Decoded-Content-Length: 5\r\nX-Amz-Trailer: x-amz-checksum-crc32\r\n";
        let aws = "5\r\nhello\r\n0\r\nx-amz-checksum-crc32:NhCmhg==\r\n\r\n";
        let chunked = format!("{:x}\r\n{aws}\r\n0\r\n\r\n", aws.len());
        for (framing, body) in [(format!("Content-Length: {}\r\n", aws.len()), aws), ("Transfer-Encoding: chunked\r\n".to_string(), chunked.as_str())] {
            let (_, rest) = waiting(&state, S3, put("HTTP/1.1", REAL, &format!("{extra}{framing}")), body).await;
            assert!(rest.starts_with("HTTP/1.1 200"), "{rest}");
            let got = seen.lock().unwrap().pop().unwrap();
            assert!(got.ends_with(body), "{got}");
            assert!(got.contains("Credential=AKIAREAL/") && got.contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length;x-amz-trailer,"), "{got}");
        }
        // Signed chunk by chunk: not with the edge's key, so refused, in words.
        for ph in ["STREAMING-AWS4-HMAC-SHA256-PAYLOAD", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER", "STREAMING-AWS4-ECDSA-P256-SHA256-PAYLOAD", "STREAMING-AWS4-ECDSA-P256-SHA256-PAYLOAD-TRAILER"] {
            let (first, rest) = waiting(&state, S3, put("HTTP/1.1", REAL, &format!("X-Amz-Content-Sha256: {ph}\r\nContent-Length: 5\r\n")), "hello").await;
            assert!(first.starts_with("HTTP/1.1 501") && format!("{first}{rest}").contains("turn chunk signing off"), "{first}{rest}");
        }
        assert!(seen.lock().unwrap().is_empty());
    }

    /// An origin that counts its connections and answers each request with the number of the
    /// connection it came on. A request for /bye is answered, and the connection closed 20 ms
    /// later without a word; for /gone and /408, on a connection that had one before, it closes
    /// unanswered, or with a 408.
    async fn counting() -> (u16, Arc<std::sync::Mutex<Vec<(usize, String)>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let s2 = seen.clone();
        tokio::spawn(async move {
            let mut conn = 0;
            while let Ok((mut sock, _)) = listener.accept().await {
                conn += 1;
                let (s3, conn) = (s2.clone(), conn);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut nth = 0;
                    while let Ok(end) = read_http_head_bytes(&mut sock, &mut buf, MAX_HEAD_BYTES, None).await {
                        if end == 0 { return; }
                        let head = String::from_utf8(buf.drain(..end).collect()).unwrap();
                        let req = parse_and_validate_http_request(head.as_bytes(), false).unwrap();
                        let _ = read_body_bytes(&mut sock, &mut buf, &req, 1 << 20, Duration::from_secs(5)).await;
                        nth += 1;
                        s3.lock().unwrap().push((conn, head));
                        if nth > 1 && req.target == "/gone" { return; }
                        if nth > 1 && req.target == "/408" { let _ = sock.write_all(b"HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await; return; }
                        let close = !req.is_keep_alive(false);
                        let extra = if close { "Connection: close\r\n" } else { "" };
                        sock.write_all(format!("HTTP/1.1 200 OK\r\n{extra}Content-Length: 2\r\n\r\n{conn:02}").as_bytes()).await.unwrap();
                        if req.target == "/bye" { tokio::time::sleep(Duration::from_millis(20)).await; return; }
                        if close { return; }
                    }
                });
            }
        });
        (port, seen)
    }

    /// One client connection through the edge: every request in turn, and what came back for it
    /// ("" when the connection was closed without an answer).
    struct OneClient { io: tokio::io::DuplexStream, buf: Vec<u8> }

    impl OneClient {
        fn new(state: &Arc<NodeProxyState>, mode: MitmMode) -> Self {
            let session = state.lookup_by_ip("127.0.0.1").unwrap();
            let (io, mut server) = tokio::io::duplex(1 << 16);
            let st = state.clone();
            tokio::spawn(async move { serve_mitm_tls(&mut server, &session, S3, &st, mode).await; });
            Self { io, buf: Vec::new() }
        }
        async fn ask(&mut self, line: &str, extra: &str, body: &str) -> String {
            let len = if body.is_empty() { String::new() } else { format!("Content-Length: {}\r\n", body.len()) };
            let _ = self.io.write_all(format!("{line} HTTP/1.1\r\nHost: {S3}\r\n{extra}{len}\r\n{body}").as_bytes()).await;
            let Ok(Some(resp)) = crate::common::http::read_non100_response_head(&mut self.io, &mut self.buf, MAX_HEAD_BYTES, Some(Duration::from_secs(5))).await else { return String::new() };
            let mut body = Vec::new();
            let _ = crate::common::http::copy_exactly(&mut self.io, &mut self.buf, &mut body, resp.content_length.unwrap_or(0), None).await;
            format!("{} {}", resp.status, String::from_utf8_lossy(&body))
        }
    }

    const SIGNED: &str = "X-Amz-Content-Sha256: UNSIGNED-PAYLOAD\r\nAuthorization: AWS4-HMAC-SHA256 Credential=AKIASBXPLACEHOLDER00/20260101/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=ab\r\n";

    #[tokio::test]
    async fn test_one_connection_to_the_origin_serves_a_clients_requests() {
        let (port, seen) = counting().await;
        let state = s3_state("keep", port);
        let mut c = OneClient::new(&state, MitmMode::Edge);
        for (line, body) in [("GET /a", ""), ("PUT /b", "hello"), ("POST /c", "x"), ("GET /d", "")] {
            assert_eq!(c.ask(line, SIGNED, body).await, "200 01", "{line}");
        }
        // In chunks too, as SDKs upload; but not with trailers after them.
        let chunked = format!("{SIGNED}Transfer-Encoding: chunked\r\n\r\n5;a=b\r\nhello\r\n0\r\n");
        assert_eq!(c.ask("PUT /b", &chunked, "").await, "200 01");
        assert_eq!(c.ask("GET /d", SIGNED, "").await, "200 01");
        assert_eq!(c.ask("PUT /b", &format!("{chunked}X-T: 1\r\n"), "").await, "200 01");
        assert_eq!(c.ask("GET /d", SIGNED, "").await, "");
        let mut c = OneClient::new(&state, MitmMode::Edge);
        assert_eq!(c.ask("GET /d", SIGNED, "").await, "200 02");
        // Chunks that are not: the proxy says so on a kept connection too.
        let bad = format!("{SIGNED}Transfer-Encoding: chunked\r\n\r\nzz\r\n");
        assert!(c.ask("PUT /b", &bad, "").await.starts_with("502 sbx edge: upstream error: invalid chunk size"));
        let mut c = OneClient::new(&state, MitmMode::Edge);
        assert_eq!(c.ask("GET /d", SIGNED, "").await, "200 03");
        // Another client has its own.
        assert_eq!(OneClient::new(&state, MitmMode::Edge).ask("GET /a", SIGNED, "").await, "200 04");
        // Another identity (the sandbox's own, none) on the first's connection: a new one.
        assert_eq!(c.ask("GET /e", "", "").await, "200 05");
        assert_eq!(c.ask("GET /e", "Authorization: token its-own\r\n", "").await, "200 06");
        assert_eq!(c.ask("GET /e", "Authorization: token its-own\r\n", "").await, "200 06");
        // Anything in doubt: a new one, closed after it, and the client told so.
        assert_eq!(c.ask("GET /f", "Authorization: token its-own\r\nX-HTTP-Method-Override: HEAD\r\n", "").await, "200 07");
        assert_eq!(c.ask("GET /g", "", "").await, "");
        assert!(seen.lock().unwrap().iter().all(|(conn, h)| (*conn == 7) == h.contains("Connection: close")), "{:?}", seen.lock().unwrap());
    }

    #[tokio::test]
    async fn test_a_get_on_a_connection_the_origin_closed_goes_again() {
        let (port, seen) = counting().await;
        let state = s3_state("keep-closed", port);
        let mut c = OneClient::new(&state, MitmMode::Edge);
        // Seen closed before the next request.
        assert_eq!(c.ask("GET /bye", SIGNED, "").await, "200 01");
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(c.ask("GET /a", SIGNED, "").await, "200 02");
        // Closed under it, without a word or with a 408.
        assert_eq!(c.ask("GET /gone", SIGNED, "").await, "200 03");
        assert_eq!(c.ask("GET /408", SIGNED, "").await, "200 04");
        assert_eq!(seen.lock().unwrap().len(), 6);
    }

    #[tokio::test]
    async fn test_a_write_on_a_connection_the_origin_closed_goes_once() {
        let (port, seen) = counting().await;
        let state = s3_state("keep-write", port);
        let chunked = format!("{SIGNED}Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n");
        for (n, (line, extra, body)) in [("PUT /gone", SIGNED, "hello"), ("POST /gone", SIGNED, "x"), ("DELETE /gone", SIGNED, ""), ("PUT /gone", chunked.as_str(), "")].into_iter().enumerate() {
            let mut c = OneClient::new(&state, MitmMode::Edge);
            // Seen closed before it: a new one.
            assert_eq!(c.ask("GET /bye", SIGNED, "").await, format!("200 {:02}", 2 * n + 1));
            tokio::time::sleep(Duration::from_millis(80)).await;
            assert_eq!(c.ask("POST /a", SIGNED, "x").await, format!("200 {:02}", 2 * n + 2));
            // Closed under it: the client's connection ends unanswered.
            seen.lock().unwrap().clear();
            assert_eq!(c.ask(line, extra, body).await, "", "{line}");
            assert_eq!(seen.lock().unwrap().len(), 1, "{line}");
        }
    }

    /// A request that got a secret and has a body is the last on its connection.
    #[tokio::test]
    async fn test_a_body_after_a_secret_is_the_last() {
        let (port, _) = counting().await;
        let state = s3_state("keep-secret", port);
        state.upsert_session("s1", &serde_json::json!({ "podIp": "127.0.0.1", "podName": "p", "podUid": "u", "ttlSeconds": 600, "egress": { "routes": { S3: [["X-Key", "one"]] } } })).unwrap();
        let mut c = OneClient::new(&state, MitmMode::Egress);
        assert_eq!(c.ask("GET /a", "", "").await, "200 01");
        assert_eq!(c.ask("DELETE /b", "", "").await, "200 01");
        assert_eq!(c.ask("POST /d", "", "GET /x HTTP/1.1\r\nX: ").await, "200 01");
        assert_eq!(c.ask("GET /e", "", "").await, "");
    }

    #[tokio::test]
    async fn test_a_kept_connection_waits_a_short_time_and_less_for_a_post() {
        let (port, _) = counting().await;
        let state = s3_state("keep-idle", port);
        let mut c = OneClient::new(&state, MitmMode::Edge);
        assert_eq!(c.ask("GET /a", SIGNED, "").await, "200 01");
        tokio::time::sleep(keep::IDLE_ONCE + Duration::from_millis(100)).await;
        assert_eq!(c.ask("GET /b", SIGNED, "").await, "200 01");
        tokio::time::sleep(keep::IDLE_ONCE + Duration::from_millis(100)).await;
        assert_eq!(c.ask("POST /c", SIGNED, "x").await, "200 02");
        tokio::time::sleep(keep::IDLE + Duration::from_millis(100)).await;
        assert_eq!(c.ask("GET /d", SIGNED, "").await, "200 03");
    }

    /// Whatever happens to the session, a client's connection ends with it: at once when it waits,
    /// and without a word to the origin when a request was on its way.
    #[tokio::test]
    async fn test_a_kept_connection_ends_with_its_session() {
        let (port, seen) = counting().await;
        let state = s3_state("keep-session", port);
        let put = |id: &str, ip: &str, uid: &str, key: Option<&str>| {
            let routes = key.map_or(serde_json::json!({}), |v| serde_json::json!({ S3: [["X-Key", v]] }));
            state.upsert_session(id, &serde_json::json!({ "podIp": ip, "podName": "p", "podUid": uid, "ttlSeconds": 600, "egress": { "routes": routes } })).unwrap();
        };
        type Change<'a> = (&'a str, Box<dyn Fn() + 'a>);
        let changes: Vec<Change> = vec![
            ("the same again", Box::new(|| put("s1", "127.0.0.1", "u", Some("one")))),
            ("a new secret", Box::new(|| put("s1", "127.0.0.1", "u", Some("two")))),
            ("a rule less", Box::new(|| put("s1", "127.0.0.1", "u", None))),
            ("another pod at the address", Box::new(|| put("s1", "127.0.0.1", "u2", Some("one")))),
            ("another sandbox at the address", Box::new(|| put("s2", "127.0.0.1", "u3", Some("three")))),
            ("moved to another address", Box::new(|| put("s1", "127.0.0.9", "u4", Some("one")))),
            ("ended", Box::new(|| { state.delete_session("s1"); })),
            ("all replaced", Box::new(|| { state.bulk_sessions(&[], true).unwrap(); })),
        ];
        for (what, change) in &changes {
            for waits in [true, false] {
                let _ = state.bulk_sessions(&[], true);
                put("s1", "127.0.0.1", "u", Some("one"));
                let mut c = OneClient::new(&state, MitmMode::Egress);
                assert!(c.ask("GET /a", "", "").await.starts_with("200"), "{what}");
                assert!(c.ask("GET /b", "", "").await.starts_with("200"), "{what}");
                let before = seen.lock().unwrap().len();
                change();
                if waits {
                    let mut one = [0u8; 1];
                    assert_eq!(tokio::time::timeout(Duration::from_secs(1), c.io.read(&mut one)).await.expect(what).unwrap(), 0, "{what}");
                }
                for line in ["GET /c", "POST /c"] { assert_eq!(c.ask(line, "", "").await, "", "{what}"); }
                assert_eq!(seen.lock().unwrap().len(), before, "{what}");
            }
        }
        assert!(seen.lock().unwrap().iter().all(|(_, h)| h.contains("X-Key: one\r\n")));
    }

    #[tokio::test]
    async fn test_no_place_left_is_as_before() {
        let (port, seen) = counting().await;
        let state = s3_state("keep-full", port);
        let _all = state.keep_sem.clone().try_acquire_many_owned(keep::MAX_KEPT as u32).unwrap();
        let mut c = OneClient::new(&state, MitmMode::Edge);
        assert_eq!(c.ask("GET /a", SIGNED, "").await, "200 01");
        assert_eq!(c.ask("GET /b", SIGNED, "").await, "");
        assert!(seen.lock().unwrap()[0].1.contains("Connection: close"));
    }
}
