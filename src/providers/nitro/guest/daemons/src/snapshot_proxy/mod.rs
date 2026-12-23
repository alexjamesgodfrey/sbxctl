pub mod config;
pub mod creds;
pub mod http_admin;
pub mod http_data;
pub mod s3;
pub mod state;

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::json;
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::common::{bind_tcp_listener, log_line, normalize_ip, run_tokio, write_ready_file};
use config::SnapshotProxyConfig;
use creds::CredentialProvider;
use state::{spawn_k8s_watches, DaemonState, LOG_P};

pub fn run_server(cfg_path: &str) -> Result<(), String> {
    let config = SnapshotProxyConfig::load(cfg_path)?;
    run_tokio("snapshot-proxy", async_main(config))
}

async fn async_main(config: SnapshotProxyConfig) -> Result<(), String> {
    let creds = Arc::new(CredentialProvider::new(config.region.clone()));
    let state = Arc::new(DaemonState::new(config.clone(), creds.clone()));
    state.load_checkpoint();

    let (data_l, data_addr) = bind_tcp_listener(&config.listen, config.port)?;
    let (admin_l, admin_addr) = bind_tcp_listener(&config.admin_listen, config.admin_port)?;

    let (stop_tx, mut stop_rx) = watch::channel(false);

    // Background credential warmup and concurrent blob-cache DNS resolution with retries.
    let creds_warm = creds.clone();
    tokio::spawn(async move {
        let (ok, ms, err) = creds_warm.warm(4).await;
        log_line(LOG_P, &format!("creds warmup ok={} ms={ms}", u8::from(ok)));
        if !ok {
            log_line(LOG_P, &format!("creds warmup warning: {err}"));
        }
    });

    let st_resolve = state.clone();
    let mut resolve_stop = stop_rx.clone();
    tokio::spawn(async move {
        let delays = [200u64, 500, 1000, 2000, 4000];
        for delay_ms in [0u64].into_iter().chain(delays) {
            if !st_resolve.cache_url_needs_resolve() || *resolve_stop.borrow() {
                break;
            }
            if delay_ms > 0 {
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(delay_ms)) => {}
                    _ = resolve_stop.changed() => if *resolve_stop.borrow() { break; }
                }
            }
            tokio::select! {
                _ = st_resolve.resolve_cache_url_async(Duration::from_secs(3)) => {}
                _ = resolve_stop.changed() => if *resolve_stop.borrow() { break; }
            }
        }
    });

    // Periodic TTL reaper and stalled write-back requeuer.
    let reaper_interval = Duration::from_secs_f64(config.reaper_interval_seconds);
    let st_reap = state.clone();
    let mut reap_stop = stop_rx.clone();
    let reaper_handle = tokio::spawn(async move {
        while !*reap_stop.borrow() {
            tokio::select! {
                _ = tokio::time::sleep(reaper_interval) => {
                    let sr = st_reap.clone();
                    let _ = tokio::task::spawn_blocking(move || sr.reap_expired()).await;
                    if st_reap.cache_url_needs_resolve() {
                        let sr = st_reap.clone();
                        tokio::spawn(async move {
                            sr.resolve_cache_url_async(Duration::from_secs(3)).await;
                        });
                    }
                    st_reap.requeue_stalled_writebacks();
                }
                _ = reap_stop.changed() => if *reap_stop.borrow() { break; }
            }
        }
    });

    let watch_handles = spawn_k8s_watches(state.clone(), stop_rx.clone());

    if let Some(ref rf) = config.ready_file {
        let body = serde_json::to_vec(&json!({
            "port": data_addr.port(),
            "adminPort": admin_addr.port(),
            "bootId": state.boot_id,
        }))
        .map_err(|e| format!("ready_file json error: {e}"))?;
        write_ready_file(Path::new(rf), &body)?;
    }

    log_line(
        LOG_P,
        &format!(
            "ready data={}:{} admin={}:{} bootId={} sessions={}",
            config.listen,
            data_addr.port(),
            config.admin_listen,
            admin_addr.port(),
            state.boot_id,
            state.active_count()
        ),
    );

    let mut sigterm = signal(SignalKind::terminate()).map_err(|e| format!("SIGTERM: {e}"))?;
    let mut sigint = signal(SignalKind::interrupt()).map_err(|e| format!("SIGINT: {e}"))?;
    let mut conns: JoinSet<()> = JoinSet::new();

    loop {
        tokio::select! {
            res = data_l.accept() => if let Ok((s, peer)) = res {
                let _ = s.set_nodelay(true);
                let (ip, st) = (normalize_ip(&peer.ip().to_string()), state.clone());
                conns.spawn(async move { http_data::handle_data_conn(s, ip, st).await });
            },
            res = admin_l.accept() => if let Ok((s, _)) = res {
                let _ = s.set_nodelay(true);
                let st = state.clone();
                conns.spawn(async move { http_admin::handle_admin_conn(s, st).await });
            },
            _ = sigterm.recv() => {
                log_line(LOG_P, "received SIGTERM shutting down");
                break;
            }
            _ = sigint.recv() => {
                log_line(LOG_P, "received SIGINT shutting down");
                break;
            }
            _ = stop_rx.changed(), if *stop_rx.borrow() => break,
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
        }
    }

    state.begin_shutdown();
    let _ = stop_tx.send(true);
    drop((data_l, admin_l));
    reaper_handle.abort();
    for h in watch_handles {
        h.abort();
    }

    let drain_total = Duration::from_secs_f64(config.drain_timeout_seconds.clamp(0.0, 105.0));
    let deadline = Instant::now() + drain_total;
    let commit_wait = deadline.saturating_duration_since(Instant::now()).min(Duration::from_secs(30));
    let left_commits = state.wait_active_commits(commit_wait).await;
    if left_commits > 0 {
        log_line(LOG_P, &format!("shutdown proceeding with {left_commits} active commit(s) still running"));
    }
    let wb_wait = deadline.saturating_duration_since(Instant::now());
    let _left_wb = state.drain_pending_uploads(wb_wait).await;
    state.abort_all().await;

    conns.abort_all();
    while conns.join_next().await.is_some() {}
    Ok(())
}
