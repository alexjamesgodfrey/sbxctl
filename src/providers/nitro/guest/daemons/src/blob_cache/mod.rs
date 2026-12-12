pub mod auth;
pub mod config;
pub mod http;
pub mod sparse;
pub mod ssrf;
pub mod store;
pub mod upstream;

use std::sync::Arc;
use std::time::Duration;
use tokio::signal::unix::{signal, SignalKind};
use tokio::task::JoinSet;

use crate::common::{bind_tcp_listener, run_tokio, write_ready_file};
use config::{bc_log, BlobCacheConfig};

pub fn run_server(cfg_path: &str) -> Result<(), String> {
    let config = BlobCacheConfig::load(cfg_path)?;
    run_tokio("blob-cache", async_main(config))
}

async fn async_main(config: BlobCacheConfig) -> Result<(), String> {
    let store = store::BlobStore::new(config.clone());
    store.ensure_startup_pins_flushed().await;
    let flusher_handle = store::BlobStore::spawn_background_flusher(&store);

    let (listener, addr) = bind_tcp_listener(&config.listen, config.port)?;
    let actual_port = addr.port();
    if let Some(ref ready_path) = config.ready_file {
        write_ready_file(ready_path, format!("{actual_port}\n").as_bytes())?;
    }
    bc_log(&format!("blob-cache ready {} {actual_port} {} max_bytes={}", config.listen, config.cache_dir.display(), config.max_bytes));

    let mut sigterm = signal(SignalKind::terminate()).map_err(|e| format!("SIGTERM: {e}"))?;
    let mut sigint = signal(SignalKind::interrupt()).map_err(|e| format!("SIGINT: {e}"))?;
    let mut conns = JoinSet::new();
    let (drain_tx, mut drain_rx) = tokio::sync::oneshot::channel::<()>();
    let mut drain_tx_opt = Some(drain_tx);
    let mut shutdown_initiated = false;

    loop {
        tokio::select! {
            accept_res = listener.accept() => match accept_res {
                Ok((stream, _)) => {
                    let st_c = store.clone();
                    conns.spawn(async move { http::handle_connection(stream, st_c).await; });
                }
                Err(e) => bc_log(&format!("accept error: {e}")),
            },
            _ = sigterm.recv(), if !shutdown_initiated => { shutdown_initiated = true; spawn_drain(&store, drain_tx_opt.take()); }
            _ = sigint.recv(), if !shutdown_initiated => { shutdown_initiated = true; spawn_drain(&store, drain_tx_opt.take()); }
            _ = &mut drain_rx => break,
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
        }
    }

    drop(listener);
    let _ = tokio::time::timeout(Duration::from_secs(2), async { while conns.join_next().await.is_some() {} }).await;
    conns.abort_all();
    store.close();
    let _ = flusher_handle.await;
    Ok(())
}

fn spawn_drain(store: &Arc<store::BlobStore>, tx_opt: Option<tokio::sync::oneshot::Sender<()>>) {
    let st = store.clone();
    tokio::spawn(async move {
        bc_log("received signal, shutting down");
        let pending = st.begin_shutdown();
        if pending > 0 {
            bc_log(&format!("draining {pending} pending_s3 blobs before shutdown (timeout={}s)", st.config.drain_timeout_seconds));
            let left = st.wait_for_pending_s3_drain().await;
            if left > 0 {
                bc_log(&format!("pending_s3 drain timed out with {left} blobs still pinned"));
            } else {
                bc_log("all pending_s3 blobs drained cleanly");
            }
        }
        st.flush_pins_sync().await;
        if let Some(tx) = tx_opt { let _ = tx.send(()); }
    });
}
