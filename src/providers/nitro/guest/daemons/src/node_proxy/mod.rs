pub mod admin;
pub mod certs;
pub mod checkpoint;
pub mod config;
pub mod edge;
pub mod egress;
pub mod gateway;
pub mod http;
pub mod k8s_watch;
pub mod session;
pub mod sigv4;

use certs::{ensure_egress_ca, CertManager};
use config::{log_line, normalize_ip, NodeProxyConfig};
use k8s_watch::spawn_k8s_pod_watch;
use serde_json::json;
use session::NodeProxyState;
use socket2::{Domain, Protocol, Socket, Type};
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::watch;
use tokio::task::JoinSet;

pub fn run_server(cfg_path: &str) -> Result<(), String> {
    let config = NodeProxyConfig::load(cfg_path)?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("node-proxy")
        .build()
        .map_err(|e| format!("failed to start tokio runtime: {e}"))?;

    rt.block_on(async_main(config))
}

fn bind_listener(listen: &str, port: u16) -> Result<(TcpListener, u16), String> {
    let ip: IpAddr = listen
        .parse()
        .map_err(|e| format!("invalid listen IP {listen:?}: {e}"))?;
    let bind_addr = SocketAddr::new(ip, port);
    let domain = if bind_addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
        .map_err(|e| format!("socket create error: {e}"))?;
    sock.set_reuse_address(true)
        .map_err(|e| format!("setsockopt SO_REUSEADDR error: {e}"))?;
    if domain == Domain::IPV6 {
        let _ = sock.set_only_v6(true);
    }
    sock.set_nonblocking(true)
        .map_err(|e| format!("set_nonblocking error: {e}"))?;
    sock.bind(&bind_addr.into())
        .map_err(|e| format!("bind {bind_addr} error: {e}"))?;
    sock.listen(1024)
        .map_err(|e| format!("listen {bind_addr} error: {e}"))?;

    let std_listener: std::net::TcpListener = sock.into();
    let listener = TcpListener::from_std(std_listener)
        .map_err(|e| format!("TcpListener::from_std error: {e}"))?;
    let actual_port = listener
        .local_addr()
        .map_err(|e| format!("local_addr error: {e}"))?
        .port();
    Ok((listener, actual_port))
}

async fn async_main(config: NodeProxyConfig) -> Result<(), String> {
    let (egress_cert_pem, egress_key_pem) = ensure_egress_ca(
        &config.ca_dir,
        config.egress_ca_cert_pem.as_deref(),
        config.egress_ca_key_pem.as_deref(),
    )?;
    let certs = Arc::new(CertManager::new(&config.ca_dir)?);
    let state = Arc::new(NodeProxyState::new(
        config.clone(),
        egress_cert_pem,
        egress_key_pem,
        certs,
    )?);
    state.load_checkpoint();

    let (edge_listener, actual_edge_port) = bind_listener(&config.listen, config.edge_port)?;
    let (egress_listener, actual_egress_port) = bind_listener(&config.listen, config.egress_port)?;
    let (admin_listener, actual_admin_port) =
        bind_listener(&config.admin_listen, config.admin_port)?;
    let (gw_listener, actual_gw_port) =
        bind_listener(&config.gateway_listen, config.gateway_port)?;

    let (stop_tx, mut stop_rx) = watch::channel(false);

    // Reaper background task
    let reaper_interval = Duration::from_secs_f64(config.reaper_interval_seconds);
    let st_reap = state.clone();
    let mut reap_stop = stop_rx.clone();
    let reaper_handle = tokio::spawn(async move {
        while !*reap_stop.borrow() {
            tokio::select! {
                _ = tokio::time::sleep(reaper_interval) => {
                    let s = st_reap.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        s.reap_expired();
                        s.agent_pool.prune_expired();
                    })
                    .await;
                }
                _ = reap_stop.changed() => {
                    if *reap_stop.borrow() {
                        break;
                    }
                }
            }
        }
    });

    // K8s node-scoped pod watch task
    let watch_handle = spawn_k8s_pod_watch(state.clone(), stop_rx.clone());

    if let Some(ref ready_file) = config.ready_file {
        let rp = Path::new(ready_file);
        if let Some(parent) = rp.parent().filter(|p| !p.as_os_str().is_empty()) {
            let _ = fs::create_dir_all(parent);
        }
        let tmp_ready = format!("{ready_file}.{}.tmp", std::process::id());
        let body = serde_json::to_vec(&json!({
            "edgePort": actual_edge_port,
            "egressPort": actual_egress_port,
            "adminPort": actual_admin_port,
            "gatewayPort": actual_gw_port,
            "bootId": state.boot_id,
            "egressCaSha256": state.egress_ca_fp,
        }))
        .map_err(|e| format!("ready_file json error: {e}"))?;
        fs::write(&tmp_ready, &body)
            .and_then(|()| fs::rename(&tmp_ready, rp))
            .map_err(|e| format!("failed to write ready_file {ready_file}: {e}"))?;
    }

    log_line(&format!(
        "ready edge={}:{actual_edge_port} egress={}:{actual_egress_port} admin={}:{actual_admin_port} gateway={}:{actual_gw_port} bootId={} sessions={}",
        config.listen,
        config.listen,
        config.admin_listen,
        config.gateway_listen,
        state.boot_id,
        state.active_count()
    ));

    let mut sigterm = signal(SignalKind::terminate())
        .map_err(|e| format!("SIGTERM handler error: {e}"))?;
    let mut sigint = signal(SignalKind::interrupt())
        .map_err(|e| format!("SIGINT handler error: {e}"))?;

    let mut conns: JoinSet<()> = JoinSet::new();

    loop {
        tokio::select! {
            res = edge_listener.accept() => {
                if let Ok((sock, peer)) = res {
                    let _ = sock.set_nodelay(true);
                    let peer_ip = normalize_ip(&peer.ip().to_string());
                    let st = state.clone();
                    conns.spawn(async move {
                        edge::handle_edge_socket(sock, peer_ip, st).await;
                    });
                }
            }
            res = egress_listener.accept() => {
                if let Ok((sock, peer)) = res {
                    let _ = sock.set_nodelay(true);
                    let peer_ip = normalize_ip(&peer.ip().to_string());
                    let st = state.clone();
                    conns.spawn(async move {
                        egress::handle_egress_socket(sock, peer_ip, st).await;
                    });
                }
            }
            res = admin_listener.accept() => {
                if let Ok((sock, _peer)) = res {
                    let st = state.clone();
                    conns.spawn(async move {
                        admin::handle_admin_conn(sock, st).await;
                    });
                }
            }
            res = gw_listener.accept() => {
                if let Ok((sock, _peer)) = res {
                    let st = state.clone();
                    conns.spawn(async move {
                        gateway::handle_gateway_conn(sock, st).await;
                    });
                }
            }
            _ = sigterm.recv() => {
                let _ = stop_tx.send(true);
                break;
            }
            _ = sigint.recv() => {
                let _ = stop_tx.send(true);
                break;
            }
            _ = stop_rx.changed(), if *stop_rx.borrow() => {
                break;
            }
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
        }
    }

    drop(edge_listener);
    drop(egress_listener);
    drop(admin_listener);
    drop(gw_listener);

    conns.abort_all();
    reaper_handle.abort();
    if let Some(wh) = watch_handle {
        wh.abort();
    }
    while conns.join_next().await.is_some() {}
    Ok(())
}
