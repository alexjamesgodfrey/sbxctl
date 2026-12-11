pub mod auth;
pub mod config;
pub mod http;
pub mod sparse;
pub mod ssrf;
pub mod store;
pub mod upstream;

use config::{log_line, BlobCacheConfig};
use socket2::{Domain, Protocol, Socket, Type};
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::signal::unix::{signal, SignalKind};
use tokio::task::JoinSet;

pub fn run_server(cfg_path: &str) -> Result<(), String> {
    let config = BlobCacheConfig::load(cfg_path)?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("blob-cache")
        .build()
        .map_err(|e| format!("failed to start tokio runtime: {e}"))?;

    rt.block_on(async_main(config))
}

async fn async_main(config: BlobCacheConfig) -> Result<(), String> {
    let store = store::BlobStore::new(config.clone());
    store.ensure_startup_pins_flushed().await;
    let flusher_handle = store::BlobStore::spawn_background_flusher(&store);

    let listen_ip: IpAddr = config
        .listen
        .parse()
        .map_err(|e| format!("invalid listen IP {:?}: {e}", config.listen))?;
    let bind_addr = SocketAddr::new(listen_ip, config.port);
    let domain = if bind_addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
        .map_err(|e| format!("socket create error: {e}"))?;
    sock.set_reuse_address(true)
        .map_err(|e| format!("setsockopt SO_REUSEADDR error: {e}"))?;
    sock.set_nonblocking(true)
        .map_err(|e| format!("set_nonblocking error: {e}"))?;
    sock.bind(&bind_addr.into())
        .map_err(|e| format!("bind {bind_addr} error: {e}"))?;
    sock.listen(1024)
        .map_err(|e| format!("listen error: {e}"))?;

    let std_listener: std::net::TcpListener = sock.into();
    let listener = TcpListener::from_std(std_listener)
        .map_err(|e| format!("TcpListener::from_std error: {e}"))?;
    let actual_port = listener
        .local_addr()
        .map_err(|e| format!("local_addr error: {e}"))?
        .port();

    if let Some(ref ready_path) = config.ready_file {
        if let Some(parent) = ready_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let tmp_ready = ready_path.with_file_name(format!(
            ".{}.{}.ready.tmp",
            ready_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("blob"),
            std::process::id()
        ));
        fs::write(&tmp_ready, format!("{actual_port}\n"))
            .and_then(|()| fs::rename(&tmp_ready, ready_path))
            .map_err(|e| format!("failed to write ready_file {}: {e}", ready_path.display()))?;
    }

    log_line(&format!(
        "blob-cache ready {} {actual_port} {} max_bytes={}",
        config.listen,
        config.cache_dir.display(),
        config.max_bytes
    ));

    let mut sigterm = signal(SignalKind::terminate())
        .map_err(|e| format!("SIGTERM handler error: {e}"))?;
    let mut sigint = signal(SignalKind::interrupt())
        .map_err(|e| format!("SIGINT handler error: {e}"))?;

    let mut conns = JoinSet::new();
    let (drain_tx, mut drain_rx) = tokio::sync::oneshot::channel::<()>();
    let mut drain_tx_opt = Some(drain_tx);
    let mut shutdown_initiated = false;

    loop {
        tokio::select! {
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, _peer)) => {
                        let st_c = store.clone();
                        conns.spawn(async move {
                            http::handle_connection(stream, st_c).await;
                        });
                    }
                    Err(e) => {
                        log_line(&format!("accept error: {e}"));
                    }
                }
            }
            _ = sigterm.recv(), if !shutdown_initiated => {
                shutdown_initiated = true;
                spawn_drain(&store, drain_tx_opt.take());
            }
            _ = sigint.recv(), if !shutdown_initiated => {
                shutdown_initiated = true;
                spawn_drain(&store, drain_tx_opt.take());
            }
            _ = &mut drain_rx => {
                break;
            }
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
        }
    }

    drop(listener);
    let close_timeout = std::time::Duration::from_secs(2);
    let _ = tokio::time::timeout(close_timeout, async {
        while conns.join_next().await.is_some() {}
    })
    .await;
    conns.abort_all();

    store.close();
    let _ = flusher_handle.await;
    Ok(())
}

fn spawn_drain(
    store: &Arc<store::BlobStore>,
    tx_opt: Option<tokio::sync::oneshot::Sender<()>>,
) {
    let st = store.clone();
    tokio::spawn(async move {
        log_line("received signal, shutting down");
        let pending = st.begin_shutdown();
        if pending > 0 {
            log_line(&format!(
                "draining {pending} pending_s3 blobs before shutdown (timeout={}s)",
                st.config.drain_timeout_seconds
            ));
            let left = st.wait_for_pending_s3_drain().await;
            if left > 0 {
                log_line(&format!(
                    "pending_s3 drain timed out with {left} blobs still pinned"
                ));
            } else {
                log_line("all pending_s3 blobs drained cleanly");
            }
        }
        st.flush_pins_sync().await;
        if let Some(tx) = tx_opt {
            let _ = tx.send(());
        }
    });
}
