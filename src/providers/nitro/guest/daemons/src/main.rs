mod blob_cache;
mod node_proxy;

use std::process::ExitCode;

fn usage() -> ! {
    eprintln!("usage: sbx-node-daemon [--version | blob-cache <config.json> | node-proxy <config.json>]");
    std::process::exit(2);
}

fn main() -> ExitCode {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let mut args = std::env::args().skip(1);
    let Some(cmd) = args.next() else {
        usage();
    };
    match cmd.as_str() {
        "--version" | "-V" => {
            println!("sbx-node-daemon 0.1.0");
            ExitCode::SUCCESS
        }
        "blob-cache" => {
            let Some(cfg_path) = args.next() else {
                eprintln!("usage: sbx-node-daemon blob-cache <config.json>");
                return ExitCode::from(2);
            };
            if args.next().is_some() {
                eprintln!("usage: sbx-node-daemon blob-cache <config.json>");
                return ExitCode::from(2);
            }
            match blob_cache::run_server(&cfg_path) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("sbx-node-daemon blob-cache error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "node-proxy" => {
            let Some(cfg_path) = args.next() else {
                eprintln!("usage: sbx-node-daemon node-proxy <config.json>");
                return ExitCode::from(2);
            };
            if args.next().is_some() {
                eprintln!("usage: sbx-node-daemon node-proxy <config.json>");
                return ExitCode::from(2);
            }
            match node_proxy::run_server(&cfg_path) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("sbx-node-daemon node-proxy error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        _ => usage(),
    }
}
