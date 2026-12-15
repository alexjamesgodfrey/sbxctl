use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;

use crate::common::http::{
    build_tls_client_config, dial_upstream, format_http_head, parse_http_status_and_headers,
    read_http_head_bytes, stream_decoded_body, BodyReadError, ParsedHttpResponse, UpstreamConn,
};
use crate::common::{load_secret_text, log_line, normalize_ip};
use crate::node_proxy::session::NodeProxyState;

const LOG_P: &str = "node-proxy";
const MAX_LINE_LEN: usize = 4 * 1024 * 1024;

#[derive(Default, Deserialize)]
#[serde(default)]
struct K8sMeta {
    name: String,
    uid: String,
    #[serde(rename = "resourceVersion")]
    resource_version: String,
    #[serde(rename = "continue")]
    cont: String,
}
#[derive(Default, Deserialize)]
#[serde(default)]
struct K8sPodStatus { #[serde(rename = "podIP")] pod_ip: String, phase: String }
#[derive(Default, Deserialize)]
#[serde(default)]
struct K8sPod { metadata: K8sMeta, status: K8sPodStatus }
#[derive(Default, Deserialize)]
#[serde(default)]
struct K8sPodList { metadata: K8sMeta, items: Vec<K8sPod> }
#[derive(Default, Deserialize)]
#[serde(default)]
struct K8sWatchEvent { #[serde(rename = "type")] event_type: String, object: K8sWatchObj }
#[derive(Default, Deserialize)]
#[serde(default)]
struct K8sWatchObj { metadata: K8sMeta, status: K8sPodStatus, code: Option<i64> }

pub fn spawn_k8s_pod_watch(state: Arc<NodeProxyState>, mut stop_rx: watch::Receiver<bool>) -> Option<tokio::task::JoinHandle<()>> {
    if !state.config.k8s_watch.enabled { return None; }
    let node_name = state.config.k8s_watch.node_name.clone();
    let handle = tokio::spawn(async move { run_watch_loop(state, &mut stop_rx).await });
    log_line(LOG_P, &format!("started node-scoped k8s pod watch for node {node_name}"));
    Some(handle)
}

async fn open_k8s_get(state: &NodeProxyState, path: &str, tok: &str) -> Result<(UpstreamConn, ParsedHttpResponse, Vec<u8>), String> {
    let kw = &state.config.k8s_watch;
    let tls_cfg = if kw.scheme == "http" { None } else {
        Some(Arc::new(build_tls_client_config(Path::new(&kw.ca_file).exists().then_some(kw.ca_file.as_str()), false)?))
    };
    let mut conn = dial_upstream(&kw.host, kw.port, None, tls_cfg.as_ref().map(|c| (c, kw.host.as_str())), Duration::from_secs(10), "k8s").await?;
    let host_hdr = format!("{}:{}", kw.host, kw.port);
    let bearer = format!("Bearer {tok}");
    let mut hdrs = vec![("Host", host_hdr.as_str()), ("Accept", "application/json"), ("Connection", "close")];
    if !tok.is_empty() { hdrs.push(("Authorization", bearer.as_str())); }
    let req = format_http_head(&format!("GET {path} HTTP/1.1"), &hdrs);
    tokio::time::timeout(Duration::from_secs(15), conn.write_all(&req)).await.map_err(|_| "k8s write timeout".to_string())?.map_err(|e| format!("k8s write failed: {e}"))?;
    let _ = conn.flush().await;
    let mut buf = Vec::with_capacity(4096);
    let he = read_http_head_bytes(&mut conn, &mut buf, 131_072, Some(Duration::from_secs(30))).await?;
    if he == 0 { return Err("k8s closed before response head".into()); }
    let parsed = parse_http_status_and_headers(&buf[..he])?;
    buf.drain(..he);
    Ok((conn, parsed, buf))
}

async fn sleep_or_stop(stop_rx: &mut watch::Receiver<bool>, dur: Duration) -> bool {
    tokio::select! { _ = tokio::time::sleep(dur) => false, _ = stop_rx.changed() => *stop_rx.borrow() }
}

async fn run_watch_loop(state: Arc<NodeProxyState>, stop_rx: &mut watch::Receiver<bool>) {
    let kw = &state.config.k8s_watch;
    let ns = load_secret_text(kw.namespace.as_deref(), Some(&kw.namespace_file)).unwrap_or_else(|| "default".into());
    let field_sel: String = utf8_percent_encode(&format!("spec.nodeName={}", kw.node_name), NON_ALPHANUMERIC).to_string();
    let base_path = format!("/api/v1/namespaces/{ns}/pods");
    let (mut backoff, mut rv, mut need_list) = (0.5f64, String::new(), true);

    while !*stop_rx.borrow() {
        let tok = load_secret_text(kw.token.as_deref(), Some(&kw.token_file)).unwrap_or_default();
        if need_list || rv.is_empty() {
            let listed_before = Instant::now();
            match async {
                let mut live = Vec::new();
                let mut cont = String::new();
                let mut list_rv = String::new();
                loop {
                    let cont_q = if cont.is_empty() {
                        String::new()
                    } else {
                        format!("&continue={}", utf8_percent_encode(&cont, NON_ALPHANUMERIC))
                    };
                    let list_path = format!("{base_path}?fieldSelector={field_sel}&limit=500{cont_q}");
                    let (mut conn, head, mut buf) = open_k8s_get(&state, &list_path, &tok).await?;
                    if head.status != 200 { return Err(format!("list returned HTTP {}", head.status)); }
                    let mut raw = Vec::new();
                    stream_decoded_body(&mut conn, &mut buf, head.has_chunked, head.content_length, None, 8192, Some(Duration::from_secs(15)), true, |c, _| {
                        raw.extend_from_slice(c); Ok::<(), BodyReadError>(())
                    }).await.map_err(|e| format!("k8s list body: {}", e.into_string()))?;
                    let doc = serde_json::from_slice::<K8sPodList>(&raw).map_err(|e| format!("list json: {e}"))?;
                    if !doc.metadata.resource_version.is_empty() { list_rv = doc.metadata.resource_version; }
                    for p in doc.items {
                        if p.status.phase != "Succeeded" && p.status.phase != "Failed" {
                            live.push((p.metadata.name, p.metadata.uid, normalize_ip(&p.status.pod_ip)));
                        }
                    }
                    if doc.metadata.cont.is_empty() {
                        return Ok::<_, String>((list_rv, live));
                    }
                    cont = doc.metadata.cont;
                }
            }.await {
                Ok((list_rv, live)) => {
                    rv = list_rv;
                    state.reconcile_live_pods(&live, Some(listed_before));
                    need_list = false; backoff = 0.5;
                }
                Err(e) => {
                    log_line(LOG_P, &format!("k8s pod list error: {e}"));
                    if sleep_or_stop(stop_rx, Duration::from_secs_f64(backoff)).await { break; }
                    backoff = (backoff * 2.0).min(10.0);
                    continue;
                }
            }
        }

        let watch_path = format!("{base_path}?fieldSelector={field_sel}&watch=1&allowWatchBookmarks=true&timeoutSeconds=290&resourceVersion={rv}");
        match async {
            let (mut conn, head, init_buf) = open_k8s_get(&state, &watch_path, &tok).await?;
            if head.status == 410 { need_list = true; rv.clear(); return Ok::<(), String>(()); }
            if head.status != 200 { return Err(format!("watch returned HTTP {}", head.status)); }
            let mut dec = ChunkedOrRawLineReader::new(head.has_chunked);
            dec.feed(&init_buf)?;
            let mut tmp = vec![0u8; 16_384];
            loop {
                while let Some(line) = dec.next_line()? {
                    let tr = line.trim();
                    if tr.is_empty() { continue; }
                    let Ok(evt) = serde_json::from_str::<K8sWatchEvent>(tr) else { continue };
                    if evt.event_type == "ERROR" {
                        if evt.object.code == Some(410) { need_list = true; rv.clear(); return Ok(()); }
                        continue;
                    }
                    if !evt.object.metadata.resource_version.is_empty() { rv = evt.object.metadata.resource_version; }
                    if evt.event_type != "BOOKMARK" {
                        state.evict_for_pod_event(&evt.event_type, &evt.object.metadata.name, &evt.object.metadata.uid, &evt.object.status.pod_ip, &evt.object.status.phase);
                    }
                }
                if dec.done { return Ok(()); }
                let n = tokio::select! {
                    r = tokio::time::timeout(Duration::from_secs(320), conn.read(&mut tmp)) => match r {
                        Ok(Ok(n)) => n,
                        Ok(Err(e)) => return Err(format!("watch read: {e}")),
                        Err(_) => return Err("watch read timeout".into()),
                    },
                    _ = stop_rx.changed() => if *stop_rx.borrow() { return Ok(()); } else { continue; }
                };
                if n == 0 { return Ok(()); }
                dec.feed(&tmp[..n])?;
            }
        }.await {
            Ok(()) => backoff = 0.5,
            Err(e) => {
                log_line(LOG_P, &format!("k8s pod watch error: {e}"));
                if sleep_or_stop(stop_rx, Duration::from_secs_f64(backoff)).await { break; }
                backoff = (backoff * 2.0).min(10.0);
            }
        }
    }
}

struct ChunkedOrRawLineReader { chunked: bool, raw: Vec<u8>, decoded: Vec<u8>, chunk_rem: Option<usize>, need_crlf: bool, done: bool }

impl ChunkedOrRawLineReader {
    fn new(chunked: bool) -> Self { Self { chunked, raw: Vec::new(), decoded: Vec::new(), chunk_rem: None, need_crlf: false, done: false } }

    fn feed(&mut self, incoming: &[u8]) -> Result<(), String> {
        if !self.chunked { self.decoded.extend_from_slice(incoming); return Ok(()); }
        self.raw.extend_from_slice(incoming);
        while !self.done {
            if self.need_crlf {
                if self.raw.len() < 2 { break; }
                self.raw.drain(..2);
                self.need_crlf = false;
            }
            if let Some(rem) = self.chunk_rem {
                let take = rem.min(self.raw.len());
                self.decoded.extend(self.raw.drain(..take));
                self.chunk_rem = if take == rem { self.need_crlf = true; None } else { Some(rem - take) };
                if take < rem { break; }
            } else if let Some(pos) = self.raw.windows(2).position(|w| w == b"\r\n") {
                let sz = usize::from_str_radix(String::from_utf8_lossy(&self.raw[..pos]).split(';').next().unwrap_or("").trim(), 16)
                    .map_err(|_| "invalid k8s chunk size".to_string())?;
                self.raw.drain(..pos + 2);
                if sz == 0 { self.done = true; } else { self.chunk_rem = Some(sz); }
            } else { break; }
        }
        Ok(())
    }

    fn next_line(&mut self) -> Result<Option<String>, String> {
        if self.decoded.len() > MAX_LINE_LEN && !self.decoded.contains(&b'\n') { return Err("k8s watch line too long".into()); }
        let Some(pos) = self.decoded.iter().position(|&b| b == b'\n') else { return Ok(None) };
        let bytes: Vec<u8> = self.decoded.drain(..pos + 1).collect();
        Ok(Some(String::from_utf8_lossy(&bytes).to_string()))
    }
}
