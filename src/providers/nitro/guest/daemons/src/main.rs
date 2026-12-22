mod blob_cache;
mod common;
mod node_proxy;
mod snapshot_proxy;

use std::process::ExitCode;

fn usage() -> ! {
    eprintln!(
        "usage: sbx-node-daemon [--version | blob-cache <config.json> | node-proxy <config.json> | snapshot-proxy <config.json>]"
    );
    std::process::exit(2);
}

fn main() -> ExitCode {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let args: Vec<String> = std::env::args().skip(1).collect();
    let (res, label) = match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["--version" | "-V"] => {
            println!("sbx-node-daemon 0.1.0");
            return ExitCode::SUCCESS;
        }
        ["blob-cache", cfg] => (blob_cache::run_server(cfg), "blob-cache"),
        ["node-proxy", cfg] => (node_proxy::run_server(cfg), "node-proxy"),
        ["snapshot-proxy", cfg] => (snapshot_proxy::run_server(cfg), "snapshot-proxy"),
        [cmd @ ("blob-cache" | "node-proxy" | "snapshot-proxy"), ..] => {
            eprintln!("usage: sbx-node-daemon {cmd} <config.json>");
            return ExitCode::from(2);
        }
        _ => usage(),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("sbx-node-daemon {label} error: {e}");
            ExitCode::from(1)
        }
    }
}
