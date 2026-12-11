use crate::node_proxy::config::log_line;
use crate::node_proxy::http::{
    build_tls_client_config, parse_http_status_and_headers, read_http_head_bytes, UpstreamConn,
};
use crate::node_proxy::session::NodeProxyState;
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use rustls::pki_types::ServerName;
use serde_json::Value;
use std::fs;
use std::net::ToSocketAddrs;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio_rustls::TlsConnector;

pub fn spawn_k8s_pod_watch(
    state: Arc<NodeProxyState>,
    mut stop_rx: watch::Receiver<bool>,
) -> Option<tokio::task::JoinHandle<()>> {
    if !state.config.k8s_watch.enabled {
        return None;
    }
    let node_name = state.config.k8s_watch.node_name.clone();
    let handle = tokio::spawn(async move {
        run_watch_loop(state, &mut stop_rx).await;
    });
    log_line(&format!(
        "started node-scoped k8s pod watch for node {node_name}"
    ));
    Some(handle)
}

fn read_namespace(state: &NodeProxyState) -> String {
    if let Some(ref ns) = state.config.k8s_watch.namespace {
        if !ns.is_empty() {
            return ns.clone();
        }
    }
    fs::read_to_string(&state.config.k8s_watch.namespace_file)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "default".to_string())
}

fn read_token(state: &NodeProxyState) -> String {
    if let Some(ref tok) = state.config.k8s_watch.token {
        if !tok.is_empty() {
            return tok.clone();
        }
    }
    fs::read_to_string(&state.config.k8s_watch.token_file)
        .ok()
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

async fn connect_k8s(state: &NodeProxyState, timeout: Duration) -> Result<UpstreamConn, String> {
    let kw = &state.config.k8s_watch;
    let host = kw.host.clone();
    let port = kw.port;
    let addr_str = format!("{host}:{port}");
    let addr = tokio::task::spawn_blocking(move || {
        addr_str
            .to_socket_addrs()
            .map_err(|e| format!("k8s DNS resolve failed: {e}"))?
            .next()
            .ok_or_else(|| "k8s DNS returned no addresses".to_string())
    })
    .await
    .map_err(|e| format!("k8s resolve join failed: {e}"))??;

    let tcp = tokio::time::timeout(timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| "k8s connect timeout".to_string())?
        .map_err(|e| format!("k8s connect failed: {e}"))?;
    let _ = tcp.set_nodelay(true);

    if kw.scheme == "http" {
        return Ok(UpstreamConn::Plain(tcp));
    }
    let ca_opt = if Path::new(&kw.ca_file).exists() {
        Some(kw.ca_file.as_str())
    } else {
        None
    };
    let tls_cfg = build_tls_client_config(ca_opt, false)?;
    let connector = TlsConnector::from(Arc::new(tls_cfg));
    let sni = ServerName::try_from(host.clone())
        .map_err(|e| format!("invalid k8s host {host}: {e}"))?;
    let tls = tokio::time::timeout(timeout, connector.connect(sni, tcp))
        .await
        .map_err(|_| "k8s TLS handshake timeout".to_string())?
        .map_err(|e| format!("k8s TLS error: {e}"))?;
    Ok(UpstreamConn::Tls(Box::new(tls)))
}

async fn send_k8s_get(
    conn: &mut UpstreamConn,
    state: &NodeProxyState,
    path: &str,
    tok: &str,
) -> Result<(u16, bool, Option<usize>, Vec<u8>), String> {
    let kw = &state.config.k8s_watch;
    let mut req = format!(
        "GET {path} HTTP/1.1\r\nHost: {}:{}\r\nAccept: application/json\r\nConnection: close\r\n",
        kw.host, kw.port
    );
    if !tok.is_empty() {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req.push_str("\r\n");

    tokio::time::timeout(Duration::from_secs(15), conn.write_all(req.as_bytes()))
        .await
        .map_err(|_| "k8s write timeout".to_string())?
        .map_err(|e| format!("k8s write failed: {e}"))?;
    tokio::time::timeout(Duration::from_secs(15), conn.flush())
        .await
        .map_err(|_| "k8s flush timeout".to_string())?
        .map_err(|e| format!("k8s flush failed: {e}"))?;

    let mut buf = Vec::with_capacity(4096);
    let head_end = read_http_head_bytes(conn, &mut buf, Some(Duration::from_secs(30))).await?;
    if head_end == 0 {
        return Err("k8s closed before response head".into());
    }
    let parsed = parse_http_status_and_headers(&buf[..head_end])?;
    buf.drain(..head_end);
    Ok((parsed.status, parsed.has_chunked, parsed.content_length, buf))
}

async fn read_full_k8s_list_body<R: AsyncRead + Unpin>(
    reader: &mut R,
    mut buf: Vec<u8>,
    chunked: bool,
    cl: Option<usize>,
) -> Result<Vec<u8>, String> {
    if chunked {
        let mut decoder = ChunkStreamDecoder::new();
        let mut out = Vec::new();
        decoder.push(&buf, &mut out)?;
        let mut tmp = [0u8; 8192];
        while !decoder.finished() {
            let n = tokio::time::timeout(Duration::from_secs(15), reader.read(&mut tmp))
                .await
                .map_err(|_| "k8s list body timeout".to_string())?
                .map_err(|e| format!("k8s list body read failed: {e}"))?;
            if n == 0 {
                break;
            }
            decoder.push(&tmp[..n], &mut out)?;
        }
        return Ok(out);
    }

    let mut out = buf;
    let mut tmp = [0u8; 8192];
    if let Some(expected) = cl {
        while out.len() < expected {
            let n = tokio::time::timeout(Duration::from_secs(15), reader.read(&mut tmp))
                .await
                .map_err(|_| "k8s list body timeout".to_string())?
                .map_err(|e| format!("k8s list body read failed: {e}"))?;
            if n == 0 {
                break;
            }
            out.extend_from_slice(&tmp[..n]);
        }
        out.truncate(expected);
        return Ok(out);
    }

    loop {
        let n = tokio::time::timeout(Duration::from_secs(15), reader.read(&mut tmp))
            .await
            .map_err(|_| "k8s list body timeout".to_string())?
            .map_err(|e| format!("k8s list body read failed: {e}"))?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&tmp[..n]);
    }
    buf = Vec::new();
    let _ = buf;
    Ok(out)
}

enum ChunkState {
    SizeLine,
    Data(usize),
    DataCrlf(usize),
    Trailers,
    Done,
}

struct ChunkStreamDecoder {
    state: ChunkState,
    raw: Vec<u8>,
}

impl ChunkStreamDecoder {
    fn new() -> Self {
        Self {
            state: ChunkState::SizeLine,
            raw: Vec::new(),
        }
    }

    fn finished(&self) -> bool {
        matches!(self.state, ChunkState::Done)
    }

    fn push(&mut self, incoming: &[u8], decoded: &mut Vec<u8>) -> Result<(), String> {
        self.raw.extend_from_slice(incoming);
        loop {
            match self.state {
                ChunkState::SizeLine => {
                    let Some(pos) = self.raw.windows(2).position(|w| w == b"\r\n") else {
                        return Ok(());
                    };
                    let line = std::str::from_utf8(&self.raw[..pos])
                        .map_err(|_| "invalid k8s chunk header".to_string())?;
                    let tok = line.split(';').next().unwrap_or("").trim();
                    let size = usize::from_str_radix(tok, 16)
                        .map_err(|_| "invalid k8s chunk size".to_string())?;
                    self.raw.drain(..pos + 2);
                    if size == 0 {
                        self.state = ChunkState::Trailers;
                    } else {
                        self.state = ChunkState::Data(size);
                    }
                }
                ChunkState::Data(rem) => {
                    if self.raw.is_empty() {
                        return Ok(());
                    }
                    let take = rem.min(self.raw.len());
                    decoded.extend_from_slice(&self.raw[..take]);
                    self.raw.drain(..take);
                    if take == rem {
                        self.state = ChunkState::DataCrlf(0);
                    } else {
                        self.state = ChunkState::Data(rem - take);
                        return Ok(());
                    }
                }
                ChunkState::DataCrlf(got) => {
                    let need = 2 - got;
                    if self.raw.len() < need {
                        let avail = self.raw.len();
                        self.raw.clear();
                        self.state = ChunkState::DataCrlf(got + avail);
                        return Ok(());
                    }
                    self.raw.drain(..need);
                    self.state = ChunkState::SizeLine;
                }
                ChunkState::Trailers => {
                    let Some(pos) = self.raw.windows(2).position(|w| w == b"\r\n") else {
                        return Ok(());
                    };
                    let is_end = pos == 0;
                    self.raw.drain(..pos + 2);
                    if is_end {
                        self.state = ChunkState::Done;
                        return Ok(());
                    }
                }
                ChunkState::Done => return Ok(()),
            }
        }
    }
}

async fn sleep_or_stop(stop_rx: &mut watch::Receiver<bool>, dur: Duration) -> bool {
    tokio::select! {
        _ = tokio::time::sleep(dur) => false,
        _ = stop_rx.changed() => *stop_rx.borrow(),
    }
}

async fn run_watch_loop(state: Arc<NodeProxyState>, stop_rx: &mut watch::Receiver<bool>) {
    let ns = read_namespace(&state);
    let field_sel: String = utf8_percent_encode(
        &format!("spec.nodeName={}", state.config.k8s_watch.node_name),
        NON_ALPHANUMERIC,
    )
    .to_string();
    let mut backoff = 0.5f64;
    let mut rv = String::new();
    let mut need_list = true;

    while !*stop_rx.borrow() {
        let tok = read_token(&state);

        if need_list || rv.is_empty() {
            let list_started = Instant::now();
            let list_path = format!("/api/v1/namespaces/{ns}/pods?fieldSelector={field_sel}");
            let list_res = async {
                let mut conn = connect_k8s(&state, Duration::from_secs(15)).await?;
                let (status, chunked, cl, buf) = send_k8s_get(&mut conn, &state, &list_path, &tok).await?;
                let body = read_full_k8s_list_body(&mut conn, buf, chunked, cl).await?;
                if status != 200 {
                    return Err(format!("k8s pod list HTTP {status}"));
                }
                let listed: Value = serde_json::from_slice(&body)
                    .map_err(|e| format!("k8s list json error: {e}"))?;
                Ok::<Value, String>(listed)
            }
            .await;

            let listed = match list_res {
                Ok(v) => v,
                Err(e) => {
                    need_list = true;
                    if !*stop_rx.borrow() {
                        log_line(&format!("k8s pod-watch error (retrying): {e}"));
                        if sleep_or_stop(stop_rx, Duration::from_secs_f64(backoff)).await {
                            break;
                        }
                        backoff = (backoff * 2.0).min(10.0);
                    }
                    continue;
                }
            };

            rv = listed
                .get("metadata")
                .and_then(|m| m.get("resourceVersion"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();

            let mut live_pods: Vec<(String, String, String)> = Vec::new();
            if let Some(items) = listed.get("items").and_then(|v| v.as_array()) {
                for pod in items {
                    let Some(obj) = pod.as_object() else {
                        continue;
                    };
                    let meta = obj.get("metadata").and_then(|v| v.as_object());
                    let st = obj.get("status").and_then(|v| v.as_object());
                    let p_name = meta
                        .and_then(|m| m.get("name"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let p_uid = meta
                        .and_then(|m| m.get("uid"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let p_ip = st
                        .and_then(|s| s.get("podIP"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let p_phase = st
                        .and_then(|s| s.get("phase"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    state.evict_for_pod_event("MODIFIED", p_name, p_uid, p_ip, p_phase);
                    if p_phase != "Succeeded" && p_phase != "Failed" {
                        live_pods.push((p_name.to_string(), p_uid.to_string(), p_ip.to_string()));
                    }
                }
            }
            state.reconcile_live_pods(&live_pods, Some(list_started));
            need_list = false;
        }

        let mut watch_path = format!(
            "/api/v1/namespaces/{ns}/pods?watch=true&fieldSelector={field_sel}&allowWatchBookmarks=true&timeoutSeconds=240"
        );
        if !rv.is_empty() {
            let enc_rv: String = utf8_percent_encode(&rv, NON_ALPHANUMERIC).to_string();
            watch_path.push_str(&format!("&resourceVersion={enc_rv}"));
        }

        let mut conn = match connect_k8s(&state, Duration::from_secs(15)).await {
            Ok(c) => c,
            Err(e) => {
                need_list = true;
                if !*stop_rx.borrow() {
                    log_line(&format!("k8s pod-watch error (retrying): {e}"));
                    if sleep_or_stop(stop_rx, Duration::from_secs_f64(backoff)).await {
                        break;
                    }
                    backoff = (backoff * 2.0).min(10.0);
                }
                continue;
            }
        };

        let (status, chunked, _cl, init_buf) =
            match send_k8s_get(&mut conn, &state, &watch_path, &tok).await {
                Ok(r) => r,
                Err(e) => {
                    need_list = true;
                    if !*stop_rx.borrow() {
                        log_line(&format!("k8s pod-watch error (retrying): {e}"));
                        if sleep_or_stop(stop_rx, Duration::from_secs_f64(backoff)).await {
                            break;
                        }
                        backoff = (backoff * 2.0).min(10.0);
                    }
                    continue;
                }
            };

        if status == 410 {
            rv.clear();
            need_list = true;
            continue;
        }
        if status != 200 {
            need_list = true;
            log_line(&format!(
                "k8s pod-watch error (retrying): k8s pod watch HTTP {status}"
            ));
            if sleep_or_stop(stop_rx, Duration::from_secs_f64(backoff)).await {
                break;
            }
            backoff = (backoff * 2.0).min(10.0);
            continue;
        }

        let mut decoder = ChunkStreamDecoder::new();
        let mut line_buf = Vec::new();
        if chunked {
            if let Err(e) = decoder.push(&init_buf, &mut line_buf) {
                need_list = true;
                log_line(&format!("k8s pod-watch error (retrying): {e}"));
                if sleep_or_stop(stop_rx, Duration::from_secs_f64(backoff)).await {
                    break;
                }
                backoff = (backoff * 2.0).min(10.0);
                continue;
            }
        } else {
            line_buf.extend_from_slice(&init_buf);
        }

        let mut tmp = [0u8; 8192];
        let mut stream_err: Option<String> = None;
        let mut backoff_sleep: Option<f64> = None;

        'watch_stream: while !*stop_rx.borrow() {
            while let Some(pos) = line_buf.iter().position(|&b| b == b'\n') {
                let raw_line = line_buf[..pos].to_vec();
                line_buf.drain(..pos + 1);
                let text = String::from_utf8_lossy(&raw_line);
                let trimmed = text.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let Ok(ev) = serde_json::from_str::<Value>(trimmed) else {
                    continue;
                };
                let ev_type = ev.get("type").and_then(|v| v.as_str()).unwrap_or("");
                let obj = ev.get("object");
                if ev_type == "BOOKMARK" {
                    backoff = 0.5;
                    if let Some(new_rv) = obj
                        .and_then(|o| o.get("metadata"))
                        .and_then(|m| m.get("resourceVersion"))
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                    {
                        rv = new_rv.to_string();
                    }
                    continue;
                }
                if ev_type == "ERROR" {
                    let code = obj.and_then(|o| o.get("code")).and_then(|c| c.as_i64());
                    if code == Some(410) {
                        log_line("k8s pod-watch resourceVersion expired (410), re-listing");
                        backoff = 0.5;
                        rv.clear();
                        need_list = true;
                        break 'watch_stream;
                    }
                    log_line(&format!("k8s pod-watch error event: {:?}", obj));
                    need_list = true;
                    let delay = backoff;
                    backoff = (backoff * 2.0).min(10.0);
                    backoff_sleep = Some(delay);
                    break 'watch_stream;
                }

                backoff = 0.5;
                let Some(obj_map) = obj.and_then(|o| o.as_object()) else {
                    continue;
                };
                let meta = obj_map.get("metadata").and_then(|v| v.as_object());
                if let Some(new_rv) = meta
                    .and_then(|m| m.get("resourceVersion"))
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                {
                    rv = new_rv.to_string();
                }
                let st = obj_map.get("status").and_then(|v| v.as_object());
                let p_name = meta
                    .and_then(|m| m.get("name"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let p_uid = meta
                    .and_then(|m| m.get("uid"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let p_ip = st
                    .and_then(|s| s.get("podIP"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let p_phase = st
                    .and_then(|s| s.get("phase"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                state.evict_for_pod_event(ev_type, p_name, p_uid, p_ip, p_phase);
            }

            if chunked && decoder.finished() {
                break;
            }

            let read_res = tokio::select! {
                r = tokio::time::timeout(Duration::from_secs(300), conn.read(&mut tmp)) => r,
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        break 'watch_stream;
                    }
                    continue;
                }
            };
            match read_res {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => {
                    if chunked {
                        if let Err(e) = decoder.push(&tmp[..n], &mut line_buf) {
                            stream_err = Some(e);
                            break;
                        }
                    } else {
                        line_buf.extend_from_slice(&tmp[..n]);
                    }
                }
                Ok(Err(e)) => {
                    stream_err = Some(format!("watch read error: {e}"));
                    break;
                }
                Err(_) => {
                    stream_err = Some("watch read timeout".into());
                    break;
                }
            }
        }

        if let Some(delay) = backoff_sleep {
            if sleep_or_stop(stop_rx, Duration::from_secs_f64(delay)).await {
                break;
            }
        } else if let Some(err) = stream_err {
            need_list = true;
            if !*stop_rx.borrow() {
                log_line(&format!("k8s pod-watch error (retrying): {err}"));
                if sleep_or_stop(stop_rx, Duration::from_secs_f64(backoff)).await {
                    break;
                }
                backoff = (backoff * 2.0).min(10.0);
            }
        }
    }
}
