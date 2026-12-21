use std::env;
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
use crate::common::{load_secret_text, log_line, non_empty_trim, normalize_ip};

const MAX_LINE_LEN: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct RawK8sWatchConfig {
    pub host: Option<String>,
    pub port: Option<u16>,
    pub scheme: Option<String>,
    pub token: Option<String>,
    #[serde(alias = "tokenFile")]
    pub token_file: Option<String>,
    #[serde(alias = "caFile")]
    pub ca_file: Option<String>,
    pub namespace: Option<String>,
    #[serde(alias = "namespaceFile")]
    pub namespace_file: Option<String>,
    #[serde(alias = "nodeName")]
    pub node_name: Option<String>,
    #[serde(alias = "blobCacheNamespace")]
    pub blob_cache_namespace: Option<String>,
}

#[derive(Debug, Clone)]
pub struct K8sWatchConfig {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    pub scheme: String,
    pub token: Option<String>,
    pub token_file: String,
    pub ca_file: String,
    pub namespace: Option<String>,
    pub namespace_file: String,
    pub node_name: String,
    pub blob_cache_namespace: Option<String>,
}

pub fn default_k8s_watch() -> K8sWatchConfig {
    K8sWatchConfig {
        enabled: false,
        host: env::var("KUBERNETES_SERVICE_HOST").unwrap_or_default().trim().to_string(),
        port: env::var("KUBERNETES_SERVICE_PORT")
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .filter(|&p| p > 0)
            .unwrap_or(443),
        scheme: "https".into(),
        token: None,
        token_file: "/var/run/secrets/kubernetes.io/serviceaccount/token".into(),
        ca_file: "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt".into(),
        namespace: non_empty_trim(env::var("POD_NAMESPACE").ok().as_deref()),
        namespace_file: "/var/run/secrets/kubernetes.io/serviceaccount/namespace".into(),
        node_name: env::var("NODE_NAME").unwrap_or_default().trim().to_string(),
        blob_cache_namespace: None,
    }
}

pub fn build_k8s_watch_config(raw: Option<RawK8sWatchConfig>) -> K8sWatchConfig {
    let (kw_raw, def_kw) = (raw.unwrap_or_default(), default_k8s_watch());
    let kw_host = non_empty_trim(kw_raw.host.as_deref()).unwrap_or(def_kw.host);
    let kw_node = non_empty_trim(kw_raw.node_name.as_deref()).unwrap_or(def_kw.node_name);
    K8sWatchConfig {
        enabled: !kw_host.is_empty() && !kw_node.is_empty(),
        host: kw_host,
        port: kw_raw.port.filter(|&p| p > 0).unwrap_or(def_kw.port),
        scheme: non_empty_trim(kw_raw.scheme.as_deref())
            .unwrap_or(def_kw.scheme)
            .to_ascii_lowercase(),
        token: non_empty_trim(kw_raw.token.as_deref()),
        token_file: non_empty_trim(kw_raw.token_file.as_deref()).unwrap_or(def_kw.token_file),
        ca_file: non_empty_trim(kw_raw.ca_file.as_deref()).unwrap_or(def_kw.ca_file),
        namespace: non_empty_trim(kw_raw.namespace.as_deref()).or(def_kw.namespace),
        namespace_file: non_empty_trim(kw_raw.namespace_file.as_deref()).unwrap_or(def_kw.namespace_file),
        node_name: kw_node,
        blob_cache_namespace: non_empty_trim(kw_raw.blob_cache_namespace.as_deref()),
    }
}

fn de_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct K8sMeta {
    #[serde(deserialize_with = "de_null_default")]
    pub name: String,
    #[serde(deserialize_with = "de_null_default")]
    pub uid: String,
    #[serde(rename = "resourceVersion", deserialize_with = "de_null_default")]
    pub resource_version: String,
    #[serde(rename = "deletionTimestamp", deserialize_with = "de_null_default")]
    pub deletion_timestamp: String,
    #[serde(rename = "continue", deserialize_with = "de_null_default")]
    pub cont: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct K8sPodSpec {
    #[serde(rename = "nodeName", deserialize_with = "de_null_default")]
    pub node_name: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct K8sPodStatus {
    #[serde(rename = "podIP", deserialize_with = "de_null_default")]
    pub pod_ip: String,
    #[serde(deserialize_with = "de_null_default")]
    pub phase: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct K8sPod {
    #[serde(deserialize_with = "de_null_default")]
    pub metadata: K8sMeta,
    #[serde(deserialize_with = "de_null_default")]
    pub spec: K8sPodSpec,
    #[serde(deserialize_with = "de_null_default")]
    pub status: K8sPodStatus,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct K8sPodList {
    #[serde(deserialize_with = "de_null_default")]
    metadata: K8sMeta,
    #[serde(deserialize_with = "de_null_default")]
    items: Vec<K8sPod>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct K8sWatchEvent {
    #[serde(rename = "type")]
    event_type: String,
    object: serde_json::Value,
}

pub type PodEventFn = Arc<dyn Fn(&str, &K8sPod) + Send + Sync>;
pub type PodListFn = Arc<dyn Fn(&[K8sPod], Instant) + Send + Sync>;

pub struct K8sWatchOptions {
    pub config: K8sWatchConfig,
    pub log_prefix: &'static str,
    pub namespace_override: Option<String>,
    pub label_selector: Option<String>,
    pub on_pod_event: Option<PodEventFn>,
    pub on_pod_list: Option<PodListFn>,
}

#[allow(clippy::too_many_arguments)]
pub fn should_evict_session_for_pod_event(
    sess_name: &str,
    sess_uid: &str,
    sess_ip: &str,
    event_type: &str,
    pod_name: &str,
    pod_uid: &str,
    norm_ip: &str,
    phase: &str,
) -> bool {
    let matches_name = !pod_name.is_empty() && sess_name == pod_name;
    let matches_ip = !norm_ip.is_empty() && sess_ip == norm_ip;
    if !(matches_name || matches_ip) {
        return false;
    }
    if event_type == "DELETED" || phase == "Succeeded" || phase == "Failed" {
        if !pod_uid.is_empty() && !sess_uid.is_empty() {
            return pod_uid == sess_uid;
        }
        if !pod_name.is_empty() && !sess_name.is_empty() {
            return matches_name;
        }
        return true;
    }
    (!pod_uid.is_empty() && !sess_uid.is_empty() && pod_uid != sess_uid)
        || (matches_ip && !pod_name.is_empty() && !sess_name.is_empty() && pod_name != sess_name)
        || (matches_ip && !pod_uid.is_empty() && sess_uid.is_empty() && !matches_name)
        || (matches_name && !norm_ip.is_empty() && !sess_ip.is_empty() && norm_ip != sess_ip)
}

pub fn spawn_k8s_pod_watch_generic(
    opts: K8sWatchOptions,
    mut stop_rx: watch::Receiver<bool>,
) -> Option<tokio::task::JoinHandle<()>> {
    if !opts.config.enabled {
        return None;
    }
    let node_name = opts.config.node_name.clone();
    let log_prefix = opts.log_prefix;
    let label = opts.label_selector.clone().unwrap_or_default();
    let handle = tokio::spawn(async move { run_watch_loop(opts, &mut stop_rx).await });
    if label.is_empty() {
        log_line(log_prefix, &format!("started node-scoped k8s pod watch for node {node_name}"));
    } else {
        log_line(
            log_prefix,
            &format!("started node-scoped k8s pod watch for node {node_name} (label={label})"),
        );
    }
    Some(handle)
}

async fn open_k8s_get(
    kw: &K8sWatchConfig,
    path: &str,
    tok: &str,
) -> Result<(UpstreamConn, ParsedHttpResponse, Vec<u8>), String> {
    let tls_cfg = if kw.scheme == "http" {
        None
    } else {
        Some(Arc::new(build_tls_client_config(
            Path::new(&kw.ca_file).exists().then_some(kw.ca_file.as_str()),
            false,
        )?))
    };
    let mut conn = dial_upstream(
        &kw.host,
        kw.port,
        None,
        tls_cfg.as_ref().map(|c| (c, kw.host.as_str())),
        Duration::from_secs(10),
        "k8s",
    )
    .await?;
    let host_hdr = if kw.host.contains(':') && !kw.host.starts_with('[') {
        format!("[{}]:{}", kw.host, kw.port)
    } else {
        format!("{}:{}", kw.host, kw.port)
    };
    let bearer = format!("Bearer {tok}");
    let mut hdrs = vec![
        ("Host", host_hdr.as_str()),
        ("Accept", "application/json"),
        ("Connection", "close"),
    ];
    if !tok.is_empty() {
        hdrs.push(("Authorization", bearer.as_str()));
    }
    let req = format_http_head(&format!("GET {path} HTTP/1.1"), &hdrs);
    tokio::time::timeout(Duration::from_secs(15), async {
        conn.write_all(&req).await?;
        conn.flush().await
    })
    .await
    .map_err(|_| "k8s write timeout".to_string())?
    .map_err(|e| format!("k8s write failed: {e}"))?;
    let mut buf = Vec::with_capacity(4096);
    let he = read_http_head_bytes(&mut conn, &mut buf, 131_072, Some(Duration::from_secs(30))).await?;
    if he == 0 {
        return Err("k8s closed before response head".into());
    }
    let parsed = parse_http_status_and_headers(&buf[..he])?;
    buf.drain(..he);
    Ok((conn, parsed, buf))
}

async fn sleep_or_stop(stop_rx: &mut watch::Receiver<bool>, dur: Duration) -> bool {
    tokio::select! {
        _ = tokio::time::sleep(dur) => false,
        _ = stop_rx.changed() => *stop_rx.borrow(),
    }
}

async fn run_watch_loop(opts: K8sWatchOptions, stop_rx: &mut watch::Receiver<bool>) {
    let kw = &opts.config;
    let ns = opts
        .namespace_override
        .clone()
        .or_else(|| load_secret_text(kw.namespace.as_deref(), Some(&kw.namespace_file)))
        .unwrap_or_else(|| "default".into());
    let field_sel: String = utf8_percent_encode(&format!("spec.nodeName={}", kw.node_name), NON_ALPHANUMERIC).to_string();
    let label_q = opts
        .label_selector
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(|s| format!("&labelSelector={}", utf8_percent_encode(s, NON_ALPHANUMERIC)))
        .unwrap_or_default();
    let base_path = format!("/api/v1/namespaces/{ns}/pods");
    let (mut backoff, mut rv, mut need_list) = (0.5f64, String::new(), true);

    while !*stop_rx.borrow() {
        let tok = load_secret_text(kw.token.as_deref(), Some(&kw.token_file)).unwrap_or_default();
        if need_list || rv.is_empty() {
            let listed_before = Instant::now();
            match async {
                let mut pods = Vec::new();
                let mut cont = String::new();
                let mut list_rv = String::new();
                loop {
                    let cont_q = if cont.is_empty() {
                        String::new()
                    } else {
                        format!("&continue={}", utf8_percent_encode(&cont, NON_ALPHANUMERIC))
                    };
                    let list_path = format!("{base_path}?fieldSelector={field_sel}{label_q}&limit=500{cont_q}");
                    let (mut conn, head, mut buf) = open_k8s_get(kw, &list_path, &tok).await?;
                    if head.status != 200 {
                        return Err(format!("list returned HTTP {}", head.status));
                    }
                    let mut raw = Vec::new();
                    stream_decoded_body(
                        &mut conn,
                        &mut buf,
                        head.has_chunked,
                        head.content_length,
                        None,
                        8192,
                        Some(Duration::from_secs(15)),
                        true,
                        |c, _| {
                            raw.extend_from_slice(c);
                            Ok::<(), BodyReadError>(())
                        },
                    )
                    .await
                    .map_err(|e| format!("k8s list body: {}", e.into_string()))?;
                    let doc = serde_json::from_slice::<K8sPodList>(&raw).map_err(|e| format!("list json: {e}"))?;
                    if !doc.metadata.resource_version.is_empty() {
                        list_rv = doc.metadata.resource_version;
                    }
                    pods.extend(doc.items);
                    if doc.metadata.cont.is_empty() {
                        return Ok::<_, String>((list_rv, pods));
                    }
                    cont = doc.metadata.cont;
                }
            }
            .await
            {
                Ok((list_rv, pods)) => {
                    rv = list_rv;
                    if let Some(ref on_list) = opts.on_pod_list {
                        on_list(&pods, listed_before);
                    }
                    need_list = false;
                }
                Err(e) => {
                    log_line(opts.log_prefix, &format!("k8s pod list error: {e}"));
                    if sleep_or_stop(stop_rx, Duration::from_secs_f64(backoff)).await {
                        break;
                    }
                    backoff = (backoff * 2.0).min(10.0);
                    continue;
                }
            }
        }

        let rv_q = if rv.is_empty() {
            String::new()
        } else {
            format!("&resourceVersion={}", utf8_percent_encode(&rv, NON_ALPHANUMERIC))
        };
        let watch_path = format!(
            "{base_path}?fieldSelector={field_sel}{label_q}&watch=true&allowWatchBookmarks=true&timeoutSeconds=240{rv_q}"
        );
        let watch_started = Instant::now();
        let mut saw_event = false;
        let mut expired_410 = false;
        match async {
            let (mut conn, head, init_buf) = open_k8s_get(kw, &watch_path, &tok).await?;
            if head.status == 410 {
                need_list = true;
                rv.clear();
                expired_410 = true;
                return Ok::<(), String>(());
            }
            if head.status != 200 {
                return Err(format!("watch returned HTTP {}", head.status));
            }
            let mut dec = ChunkedOrRawLineReader::new(head.has_chunked);
            dec.feed(&init_buf)?;
            let mut tmp = vec![0u8; 16_384];
            loop {
                while let Some(line) = dec.next_line()? {
                    let tr = line.trim();
                    if tr.is_empty() {
                        continue;
                    }
                    let Ok(evt) = serde_json::from_str::<K8sWatchEvent>(tr) else { continue };
                    if evt.event_type == "ERROR" {
                        let code = evt.object.get("code").and_then(serde_json::Value::as_i64);
                        if code == Some(410) {
                            log_line(opts.log_prefix, "k8s pod-watch resourceVersion expired (410), re-listing");
                            need_list = true;
                            rv.clear();
                            expired_410 = true;
                            return Ok(());
                        }
                        return Err("k8s pod-watch error event".into());
                    }
                    let obj_rv = evt
                        .object
                        .get("metadata")
                        .and_then(|m| m.get("resourceVersion"))
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("");
                    if !obj_rv.is_empty() {
                        rv = obj_rv.to_string();
                    }
                    saw_event = true;
                    backoff = 0.5;
                    if evt.event_type != "BOOKMARK" {
                        match serde_json::from_value::<K8sPod>(evt.object) {
                            Ok(pod) => {
                                if let Some(ref on_evt) = opts.on_pod_event {
                                    on_evt(&evt.event_type, &pod);
                                }
                            }
                            Err(e) => {
                                log_line(opts.log_prefix, &format!("k8s pod-watch decode error ({}): {e}", evt.event_type));
                            }
                        }
                    }
                }
                if dec.done {
                    if watch_started.elapsed() >= Duration::from_secs(30) {
                        backoff = 0.5;
                    }
                    return Ok(());
                }
                let n = tokio::select! {
                    r = tokio::time::timeout(Duration::from_secs(320), conn.read(&mut tmp)) => match r {
                        Ok(Ok(n)) => n,
                        Ok(Err(e)) => return Err(format!("watch read: {e}")),
                        Err(_) => return Err("watch read timeout".into()),
                    },
                    _ = stop_rx.changed() => if *stop_rx.borrow() { return Ok(()); } else { continue; }
                };
                if n == 0 {
                    if head.has_chunked && !dec.done {
                        return Err("truncated k8s chunked watch stream".into());
                    }
                    if watch_started.elapsed() >= Duration::from_secs(30) {
                        backoff = 0.5;
                    }
                    return Ok(());
                }
                dec.feed(&tmp[..n])?;
            }
        }
        .await
        {
            Ok(()) => {
                if !expired_410 && !saw_event && watch_started.elapsed() < Duration::from_secs(5) && !*stop_rx.borrow() {
                    if sleep_or_stop(stop_rx, Duration::from_secs_f64(backoff)).await {
                        break;
                    }
                    backoff = (backoff * 2.0).min(10.0);
                }
            }
            Err(e) => {
                need_list = true;
                log_line(opts.log_prefix, &format!("k8s pod watch error: {e}"));
                if sleep_or_stop(stop_rx, Duration::from_secs_f64(backoff)).await {
                    break;
                }
                backoff = (backoff * 2.0).min(10.0);
            }
        }
    }
}

pub fn live_pod_tuples(pods: &[K8sPod]) -> Vec<(String, String, String)> {
    pods.iter()
        .filter(|p| p.status.phase != "Succeeded" && p.status.phase != "Failed")
        .map(|p| (p.metadata.name.clone(), p.metadata.uid.clone(), normalize_ip(&p.status.pod_ip)))
        .collect()
}

struct ChunkedOrRawLineReader {
    chunked: bool,
    raw: Vec<u8>,
    decoded: Vec<u8>,
    chunk_rem: Option<usize>,
    need_crlf: bool,
    done: bool,
}

impl ChunkedOrRawLineReader {
    fn new(chunked: bool) -> Self {
        Self { chunked, raw: Vec::new(), decoded: Vec::new(), chunk_rem: None, need_crlf: false, done: false }
    }

    fn feed(&mut self, incoming: &[u8]) -> Result<(), String> {
        if !self.chunked {
            self.decoded.extend_from_slice(incoming);
            return Ok(());
        }
        self.raw.extend_from_slice(incoming);
        while !self.done {
            if self.need_crlf {
                if self.raw.len() < 2 {
                    break;
                }
                if &self.raw[..2] != b"\r\n" {
                    return Err("missing CRLF after k8s chunk".into());
                }
                self.raw.drain(..2);
                self.need_crlf = false;
            }
            if let Some(rem) = self.chunk_rem {
                let take = rem.min(self.raw.len());
                self.decoded.extend(self.raw.drain(..take));
                self.chunk_rem = if take == rem {
                    self.need_crlf = true;
                    None
                } else {
                    Some(rem - take)
                };
                if take < rem {
                    break;
                }
            } else if let Some(pos) = self.raw.windows(2).position(|w| w == b"\r\n") {
                if pos > MAX_LINE_LEN {
                    return Err("k8s chunk size line too long".into());
                }
                let sz = usize::from_str_radix(
                    String::from_utf8_lossy(&self.raw[..pos])
                        .split(';')
                        .next()
                        .unwrap_or("")
                        .trim_matches(|c| c == ' ' || c == '\t'),
                    16,
                )
                .map_err(|_| "invalid k8s chunk size".to_string())?;
                self.raw.drain(..pos + 2);
                if sz == 0 {
                    self.done = true;
                } else {
                    self.chunk_rem = Some(sz);
                }
            } else if self.raw.len() > MAX_LINE_LEN {
                return Err("k8s chunk size line too long".into());
            } else {
                break;
            }
        }
        Ok(())
    }

    fn next_line(&mut self) -> Result<Option<String>, String> {
        if self.decoded.len() > MAX_LINE_LEN && !self.decoded.contains(&b'\n') {
            return Err("k8s watch line too long".into());
        }
        let Some(pos) = self.decoded.iter().position(|&b| b == b'\n') else {
            return Ok(None);
        };
        let bytes: Vec<u8> = self.decoded.drain(..pos + 1).collect();
        Ok(Some(String::from_utf8_lossy(&bytes).to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn test_k8s_error_410_status_and_truncated_chunk() {
        let raw = r#"{"type":"ERROR","object":{"kind":"Status","apiVersion":"v1","status":"Failure","message":"too old resource version","reason":"Expired","code":410}}"#;
        let evt: K8sWatchEvent = serde_json::from_str(raw).unwrap();
        assert_eq!(evt.event_type, "ERROR");
        assert_eq!(evt.object.get("code").and_then(serde_json::Value::as_i64), Some(410));

        let mut dec = ChunkedOrRawLineReader::new(true);
        dec.feed(b"5\r\nhello").unwrap();
        assert!(!dec.done);
        dec.feed(b"\r\n0\r\n\r\n").unwrap();
        assert!(dec.done);
    }

    #[tokio::test]
    async fn test_open_k8s_get_brackets_ipv6_host() {
        let Ok((listener, addr)) = crate::common::bind_tcp_listener("::1", 0) else {
            return;
        };
        let seen = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let s2 = seen.clone();
        let srv = tokio::spawn(async move {
            let Ok((mut s, _)) = listener.accept().await else { return };
            let mut buf = [0u8; 2048];
            let n = s.read(&mut buf).await.unwrap_or(0);
            *s2.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).to_string();
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").await;
        });
        let kw = K8sWatchConfig {
            scheme: "http".into(),
            host: "::1".into(),
            port: addr.port(),
            ..default_k8s_watch()
        };
        let (_conn, head, _buf) = open_k8s_get(&kw, "/api/v1/pods", "tok").await.unwrap();
        assert_eq!(head.status, 200);
        let _ = srv.await;
        let req = seen.lock().unwrap().clone();
        assert!(req.contains(&format!("Host: [::1]:{}", addr.port())), "unexpected headers: {req}");
    }

    #[test]
    fn test_k8s_pod_and_list_accept_explicit_null_fields() {
        let raw_list = r#"{"metadata":{"resourceVersion":null,"continue":null},"items":null}"#;
        let list: K8sPodList = serde_json::from_str(raw_list).unwrap();
        assert!(list.items.is_empty());
        let raw_pod = r#"{"metadata":{"name":"p1","uid":null,"deletionTimestamp":null},"spec":{"nodeName":null},"status":{"podIP":null,"phase":null}}"#;
        let pod: K8sPod = serde_json::from_str(raw_pod).unwrap();
        assert_eq!(pod.metadata.name, "p1");
        assert_eq!(pod.status.pod_ip, "");
    }
}
