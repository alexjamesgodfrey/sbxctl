pub mod admin;
pub mod certs;
pub mod checkpoint;
pub mod config;
pub mod edge;
pub mod exchange;
pub mod gateway;
pub mod k8s_watch;
pub mod session;
pub mod sigv4;
pub mod store;
pub mod aws_maker;

use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use tokio::net::TcpListener;
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::common::{bind_tcp_listener, log_line, normalize_ip, run_tokio, write_ready_file};
use certs::{ensure_egress_ca, CertManager};
use config::NodeProxyConfig;
use edge::MitmMode;
use k8s_watch::spawn_k8s_pod_watch;
use session::NodeProxyState;

const LOG_P: &str = "node-proxy";

pub fn run_server(cfg_path: &str) -> Result<(), String> {
    let config = NodeProxyConfig::load(cfg_path)?;
    run_tokio("node-proxy", async_main(config))
}

fn bind_async(host: &str, port: u16) -> Result<(TcpListener, u16), String> {
    let (l, addr) = bind_tcp_listener(host, port)?;
    Ok((l, addr.port()))
}

async fn async_main(config: NodeProxyConfig) -> Result<(), String> {
    let (egress_cert_pem, egress_key_pem) = ensure_egress_ca(
        &config.ca_dir,
        config.egress_ca_cert_pem.as_deref(),
        config.egress_ca_key_pem.as_deref(),
    )?;
    let certs = Arc::new(CertManager::new(&config.ca_dir)?);
    let state = Arc::new(NodeProxyState::new(config.clone(), egress_cert_pem, egress_key_pem, certs)?);
    state.load_checkpoint();

    let (edge_l, edge_p) = bind_async(&config.listen, config.edge_port)?;
    let (egress_l, egress_p) = bind_async(&config.listen, config.egress_port)?;
    let (admin_l, admin_p) = bind_async(&config.admin_listen, config.admin_port)?;
    let (gw_l, gw_p) = bind_async(&config.gateway_listen, config.gateway_port)?;

    let (stop_tx, mut stop_rx) = watch::channel(false);
    let reaper_interval = Duration::from_secs_f64(config.reaper_interval_seconds);
    let st_reap = state.clone();
    let mut reap_stop = stop_rx.clone();
    let reaper_handle = tokio::spawn(async move {
        while !*reap_stop.borrow() {
            tokio::select! {
                _ = tokio::time::sleep(reaper_interval) => {
                    let s = st_reap.clone();
                    let _ = tokio::task::spawn_blocking(move || { s.reap_expired(); s.agent_pool.prune_expired(); }).await;
                }
                _ = reap_stop.changed() => if *reap_stop.borrow() { break; }
            }
        }
    });

    let watch_handle = spawn_k8s_pod_watch(state.clone(), stop_rx.clone());

    if let Some(ref rf) = config.ready_file {
        let body = serde_json::to_vec(&json!({
            "edgePort": edge_p, "egressPort": egress_p, "adminPort": admin_p,
            "gatewayPort": gw_p, "bootId": state.boot_id, "egressCaSha256": state.egress_ca_fp,
        }))
        .map_err(|e| format!("ready_file json error: {e}"))?;
        write_ready_file(std::path::Path::new(rf), &body)?;
    }

    log_line(LOG_P, &format!(
        "ready edge={}:{edge_p} egress={}:{egress_p} admin={}:{admin_p} gateway={}:{gw_p} bootId={} sessions={}",
        config.listen, config.listen, config.admin_listen, config.gateway_listen, state.boot_id, state.active_count()
    ));

    let mut sigterm = signal(SignalKind::terminate()).map_err(|e| format!("SIGTERM: {e}"))?;
    let mut sigint = signal(SignalKind::interrupt()).map_err(|e| format!("SIGINT: {e}"))?;
    let mut conns: JoinSet<()> = JoinSet::new();

    loop {
        tokio::select! {
            res = edge_l.accept() => if let Ok((s, peer)) = res {
                let _ = s.set_nodelay(true);
                let (ip, st) = (normalize_ip(&peer.ip().to_string()), state.clone());
                conns.spawn(async move { edge::handle_mitm_socket(s, ip, st, MitmMode::Edge).await });
            },
            res = egress_l.accept() => if let Ok((s, peer)) = res {
                let _ = s.set_nodelay(true);
                let (ip, st) = (normalize_ip(&peer.ip().to_string()), state.clone());
                conns.spawn(async move { edge::handle_mitm_socket(s, ip, st, MitmMode::Egress).await });
            },
            res = admin_l.accept() => if let Ok((s, _)) = res {
                let st = state.clone();
                conns.spawn(async move { admin::handle_admin_conn(s, st).await });
            },
            res = gw_l.accept() => if let Ok((s, _)) = res {
                let st = state.clone();
                conns.spawn(async move { gateway::handle_gateway_conn(s, st).await });
            },
            _ = sigterm.recv() => { let _ = stop_tx.send(true); break; }
            _ = sigint.recv() => { let _ = stop_tx.send(true); break; }
            _ = stop_rx.changed(), if *stop_rx.borrow() => break,
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
        }
    }

    drop((edge_l, egress_l, admin_l, gw_l));
    conns.abort_all();
    reaper_handle.abort();
    if let Some(wh) = watch_handle { wh.abort(); }
    while conns.join_next().await.is_some() {}
    Ok(())
}
