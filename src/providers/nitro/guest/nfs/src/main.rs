//! `sbx-nfs` daemon: loopback HTTP Range proxy + RAFS v6 NFSv3 server + UNIX control socket.

mod fetcher;
mod nfs3;
mod pack;
mod rafs;
mod toc;
mod vfs_impl;

#[cfg(test)]
mod tests;

use fetcher::{
    spawn_loopback_proxy, valid_part_name, write_atomic_private, ChunkFetcher, LayerConfig,
    LayerRegistry, LayersFileConfig, DEFAULT_CACHE_MB,
};
use nfs3::NfsServer;
use pack::{run_pack, PackArgs};
use rafs::{decompress_blob_meta, CompAlgo, RafsImage};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::ffi::CString;
use std::io;
use std::os::fd::FromRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Notify;
use tokio::task::JoinSet;
use vfs_impl::NfsVfs;

#[derive(Default)]
struct DaemonArgs {
    control_sock: String,
    config_file: String,
    config_fd: i32,
    port_file: String,
    pid_file: String,
    mount_request: String,
    mount_response: String,
    no_mount: bool,
    daemon: bool,
}

#[derive(Deserialize)]
struct MountStackReq {
    #[serde(default)]
    keep_existing: bool,
    #[serde(default)]
    layers: Vec<MountLayerReq>,
}

#[derive(Deserialize)]
struct MountLayerReq {
    part: String,
    mount: String,
    #[serde(default)]
    cache_dir: String,
    #[serde(default)]
    pid_file: String,
    #[serde(default)]
    url: String,
    #[serde(default, alias = "fallbackUrl")]
    fallback_url: String,
    #[serde(default, alias = "refreshUrl")]
    refresh_url: String,
    #[serde(default, alias = "refreshTokenFile")]
    refresh_token_file: String,
    #[serde(default, alias = "localFile")]
    local_file: String,
    #[serde(default, alias = "tocHint")]
    toc_hint: u64,
    #[serde(default, alias = "sizeBytes")]
    size_bytes: u64,
    #[serde(default = "default_true", alias = "preferPullThrough")]
    prefer_pull_through: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Serialize)]
struct MountPartRes {
    part: String,
    mode: &'static str,
    mount: String,
    pid: u32,
    #[serde(rename = "nfsPort")]
    nfs_port: u16,
    #[serde(rename = "tocRtts")]
    toc_rtts: u32,
    #[serde(rename = "sizeBytes")]
    size_bytes: u64,
}

#[derive(Deserialize)]
struct UnmountReq {
    #[serde(default)]
    mountpoint: String,
    #[serde(default)]
    part: String,
    #[serde(default)]
    keep_base: bool,
}

struct AppCtx {
    reg: LayerRegistry,
    vfs: NfsVfs,
    proxy_port: u16,
    nfs_port: u16,
    no_mount: bool,
    shutdown: Arc<Notify>,
    stopped: Arc<AtomicBool>,
}

fn usage() {
    eprintln!(
        "usage: sbx-nfs <daemon|pack> ...\n  sbx-nfs daemon --control-sock PATH --port-file PATH --pid-file PATH [options]\n  sbx-nfs pack --src DIR -o FILE|--output FILE [options]"
    );
}

fn parse_u32_radixed(v: &str, flag: &str) -> Result<u32, (i32, String)> {
    if let Some(hex_s) = v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")) {
        u32::from_str_radix(hex_s, 16)
    } else {
        v.parse::<u32>()
    }
    .map_err(|_| (2, format!("sbx: invalid {flag} {v:?}")))
}

fn parse_pack_args(args: &[String]) -> Result<PackArgs, (i32, String)> {
    let mut out = PackArgs::default();
    let mut i = 1usize;
    let take_val = |idx: &mut usize, flag: &str| -> Result<String, (i32, String)> {
        if *idx + 1 >= args.len() {
            return Err((2, format!("sbx: missing value for {flag}")));
        }
        *idx += 1;
        Ok(args[*idx].clone())
    };
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--src" => out.src = take_val(&mut i, a)?,
            "-o" | "--output" => out.output = take_val(&mut i, a)?,
            "--prefix" => out.prefix = take_val(&mut i, a)?,
            "--meta-out" => out.meta_out = take_val(&mut i, a)?,
            "--upload-url" => out.upload_url = take_val(&mut i, a)?,
            "--token-file" => out.token_file = take_val(&mut i, a)?,
            "--snap-id" => out.snap_id = take_val(&mut i, a)?,
            "--local-keys-file" => out.local_keys_file = take_val(&mut i, a)?,
            "--compression-label" => out.compression_label = take_val(&mut i, a)?,
            "--compressor" => {
                let v = take_val(&mut i, a)?;
                out.compressor = match v.as_str() {
                    "lz4_block" => CompAlgo::Lz4Block,
                    "zstd" => CompAlgo::Zstd,
                    "none" => CompAlgo::None,
                    _ => {
                        return Err((
                            2,
                            format!("sbx: unsupported --compressor {v:?} (expected lz4_block, zstd, none)"),
                        ))
                    }
                };
            }
            "--chunk-size" => {
                let v = take_val(&mut i, a)?;
                out.chunk_size = parse_u32_radixed(&v, a)?;
            }
            "--batch-size" => {
                let v = take_val(&mut i, a)?;
                out.batch_size = parse_u32_radixed(&v, a)?;
            }
            "--threads" => {
                let v = take_val(&mut i, a)?;
                out.threads = v
                    .parse::<usize>()
                    .map_err(|_| (2, format!("sbx: invalid --threads {v:?}")))?;
            }
            "--exclude-throwaway" => out.exclude_throwaway = true,
            "--live" => out.live = true,
            "--help" | "-h" => {
                usage();
                std::process::exit(0);
            }
            other => return Err((2, format!("sbx: unknown option {other:?}"))),
        }
        i += 1;
    }
    if out.src.is_empty() || (out.output.is_empty() && out.upload_url.is_empty()) {
        return Err((2, "sbx: pack requires --src and -o/--output or --upload-url".into()));
    }
    if !out.output.is_empty() && !out.upload_url.is_empty() {
        return Err((2, "sbx: pack cannot combine -o/--output with --upload-url".into()));
    }
    if !out.upload_url.is_empty() && (out.token_file.is_empty() || out.snap_id.is_empty()) {
        return Err((2, "sbx: --upload-url requires --token-file and --snap-id".into()));
    }
    Ok(out)
}

fn parse_args(args: &[String]) -> Result<DaemonArgs, (i32, String)> {
    if args.len() == 1 && (args[0] == "--version" || args[0] == "-V" || args[0] == "version") {
        println!("sbx-nfs 0.1.0");
        std::process::exit(0);
    }
    if args.is_empty() || args[0] != "daemon" {
        return Err((
            2,
            format!(
                "sbx: unsupported sbx-nfs command {:?} (expected 'daemon')",
                args.first().map(|s| s.as_str()).unwrap_or("")
            ),
        ));
    }
    let mut out = DaemonArgs {
        config_fd: -1,
        ..DaemonArgs::default()
    };
    let mut i = 1usize;
    let take_val = |idx: &mut usize, flag: &str| -> Result<String, (i32, String)> {
        if *idx + 1 >= args.len() {
            return Err((2, format!("sbx: missing value for {flag}")));
        }
        *idx += 1;
        Ok(args[*idx].clone())
    };
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--control-sock" => out.control_sock = take_val(&mut i, a)?,
            "--config-file" => out.config_file = take_val(&mut i, a)?,
            "--config-fd" => {
                let v = take_val(&mut i, a)?;
                out.config_fd = v
                    .parse::<i32>()
                    .map_err(|_| (2, format!("sbx: invalid --config-fd {v:?}")))?;
            }
            "--port-file" => out.port_file = take_val(&mut i, a)?,
            "--pid-file" => out.pid_file = take_val(&mut i, a)?,
            "--mount-request" => out.mount_request = take_val(&mut i, a)?,
            "--mount-response" => out.mount_response = take_val(&mut i, a)?,
            // Accepted for daemon CLI parity with nydus.py daemon:
            "--nydusd" | "--nydus-root" | "--nydusd-pid-file" | "--fuse-threads" | "--threads" => {
                let _ = take_val(&mut i, a)?;
            }
            "--no-mount" => out.no_mount = true,
            "--daemon" => out.daemon = true,
            "--help" | "-h" => {
                usage();
                std::process::exit(0);
            }
            other => {
                return Err((2, format!("sbx: unknown option {other:?}")));
            }
        }
        i += 1;
    }
    if out.control_sock.is_empty() || out.port_file.is_empty() || out.pid_file.is_empty() {
        return Err((
            2,
            "sbx: daemon requires --control-sock, --port-file, and --pid-file".into(),
        ));
    }
    Ok(out)
}

fn load_initial_layers(args: &DaemonArgs) -> Result<HashMap<String, LayerConfig>, String> {
    if !args.config_file.is_empty() && Path::new(&args.config_file).is_file() {
        let raw = std::fs::read_to_string(&args.config_file)
            .map_err(|e| format!("read config-file: {e}"))?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(HashMap::new());
        }
        let parsed: LayersFileConfig =
            serde_json::from_str(trimmed).map_err(|e| format!("parse config-file: {e}"))?;
        return Ok(parsed.layers);
    }
    if args.config_fd >= 0 {
        use std::io::Read;
        let mut f = unsafe { std::fs::File::from_raw_fd(args.config_fd) };
        let mut s = String::new();
        f.read_to_string(&mut s)
            .map_err(|e| format!("read config-fd: {e}"))?;
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Ok(HashMap::new());
        }
        if trimmed.starts_with('{') {
            let parsed: LayersFileConfig =
                serde_json::from_str(trimmed).map_err(|e| format!("parse config-fd: {e}"))?;
            return Ok(parsed.layers);
        }
    }
    Ok(HashMap::new())
}

fn parse_kv_mount_request(path: &str) -> Result<MountStackReq, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
    serde_json::from_str(&raw).map_err(|e| format!("parse {path}: {e}"))
}

fn mount_nfs_kernel(part: &str, mountpoint: &str, nfs_port: u16) -> Result<(), String> {
    std::fs::create_dir_all(mountpoint)
        .map_err(|e| format!("mkdir {mountpoint}: {e}"))?;
    // Clear any stale mount at this mountpoint first (idempotent re-mount).
    let mp_c = CString::new(mountpoint).map_err(|_| "invalid mountpoint NUL".to_string())?;
    unsafe {
        libc::umount2(mp_c.as_ptr(), libc::MNT_DETACH);
    }
    let src_c = CString::new(format!("127.0.0.1:/{part}"))
        .map_err(|_| "invalid part NUL".to_string())?;
    let fs_c = CString::new("nfs").unwrap();
    let opts = format!(
        "vers=3,nolock,proto=tcp,mountvers=3,mountproto=tcp,port={nfs_port},mountport={nfs_port},addr=127.0.0.1,nocto,actimeo=3600,rsize=131072,wsize=131072,soft,timeo=50,retrans=2"
    );
    let opts_c = CString::new(opts).unwrap();
    let rc = unsafe {
        libc::mount(
            src_c.as_ptr(),
            mp_c.as_ptr(),
            fs_c.as_ptr(),
            libc::MS_RDONLY,
            opts_c.as_ptr().cast(),
        )
    };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!("mount nfs3 {mountpoint} failed: {err}"));
    }
    Ok(())
}

fn umount_kernel_paths(paths: &[String]) {
    for p in paths {
        if let Ok(mp_c) = CString::new(p.as_str()) {
            unsafe {
                if libc::umount2(mp_c.as_ptr(), 0) != 0 {
                    libc::umount2(mp_c.as_ptr(), libc::MNT_DETACH);
                }
            }
        }
    }
}

async fn handle_mount_stack(ctx: &Arc<AppCtx>, req: MountStackReq) -> Result<serde_json::Value, String> {
    if req.layers.is_empty() {
        return Err("mount-stack requires non-empty layers array".into());
    }
    let mut cfg_updates = HashMap::with_capacity(req.layers.len());
    for l in &req.layers {
        if !valid_part_name(&l.part) {
            return Err(format!("invalid layer part name: {:?}", l.part));
        }
        if l.mount.trim().is_empty() {
            return Err(format!("layer {:?} missing mount", l.part));
        }
        if !l.url.trim().is_empty() || !l.fallback_url.trim().is_empty() || !l.local_file.trim().is_empty() {
            cfg_updates.insert(
                l.part.clone(),
                LayerConfig {
                    url: l.url.clone(),
                    fallback_url: l.fallback_url.clone(),
                    refresh_url: l.refresh_url.clone(),
                    refresh_token_file: l.refresh_token_file.clone(),
                    local_file: l.local_file.clone(),
                    size_bytes: l.size_bytes,
                    prefer_pull_through: l.prefer_pull_through,
                },
            );
        }
    }
    if !cfg_updates.is_empty() {
        ctx.reg.apply_map(cfg_updates, req.keep_existing)?;
    }
    if !req.keep_existing {
        let removed = ctx.vfs.unmount_all(false);
        if !ctx.no_mount && !removed.is_empty() {
            tokio::task::spawn_blocking(move || umount_kernel_paths(&removed))
                .await
                .map_err(|e| format!("umount join: {e}"))?;
        }
    }

    // Parallel boot+meta extraction across layers in 1 RTT each.
    let mut prep_set = JoinSet::new();
    for (idx, l) in req.layers.into_iter().enumerate() {
        let reg = ctx.reg.clone();
        prep_set.spawn(async move {
            let t0 = Instant::now();
            if !l.cache_dir.trim().is_empty() {
                let _ = std::fs::create_dir_all(&l.cache_dir);
            }
            let (boot_bytes, blob_meta_opt, toc, rtts) = reg.extract_boot(&l.part, l.toc_hint).await?;
            let mut img = RafsImage::from_boot(boot_bytes, blob_meta_opt)?;
            let missing = img.missing_blob_metas();
            for (bidx, bdesc) in missing {
                let raw_total = bdesc.ci_compressed_size as usize + rafs::BLOB_CCT_HEADER_SIZE;
                let fetched = reg.fetch_exact_range(&l.part, bdesc.ci_offset, raw_total).await?;
                let ci_slice = &fetched[..bdesc.ci_compressed_size as usize];
                let hdr_slice = &fetched[bdesc.ci_compressed_size as usize..];
                let combined = decompress_blob_meta(ci_slice, hdr_slice, &bdesc)?;
                img.set_blob_meta(bidx, combined)?;
            }
            Ok::<(usize, MountLayerReq, RafsImage, u64, u32, u128), String>((
                idx,
                l,
                img,
                toc.total_size,
                rtts,
                t0.elapsed().as_millis(),
            ))
        });
    }

    let mut prepared: Vec<Option<(MountLayerReq, RafsImage, u64, u32, u128)>> = Vec::new();
    while let Some(joined) = prep_set.join_next().await {
        let (idx, l, img, tot_sz, rtts, prep_ms) =
            joined.map_err(|e| format!("prep join: {e}"))??;
        if prepared.len() <= idx {
            prepared.resize_with(idx + 1, || None);
        }
        prepared[idx] = Some((l, img, tot_sz, rtts, prep_ms));
    }

    let mut max_rtts = 1u32;
    let mut mounts_out = Vec::with_capacity(prepared.len());
    let pid = std::process::id();
    let mut newly_mounted = Vec::new();

    for entry in prepared {
        let (l, img, tot_sz, rtts, prep_ms) = entry.unwrap();
        max_rtts = max_rtts.max(rtts);
        let rank = if l.part == "base" { Some(0) } else { None };
        let mp = l.mount.clone();
        let prefetch_spans = if std::env::var("SBX_NFS_PREFETCH").as_deref() != Ok("0") {
            img.collect_boot_hot_spans(4 * 1024 * 1024, 2 * 1024 * 1024, 64 * 1024, 4)
        } else {
            Vec::new()
        };
        let layer_id = ctx.vfs.mount_part(l.part.clone(), mp.clone(), img, rank) as u32;
        if !ctx.no_mount {
            let part_c = l.part.clone();
            let mp_c = mp.clone();
            let port = ctx.nfs_port;
            let mres = tokio::task::spawn_blocking(move || mount_nfs_kernel(&part_c, &mp_c, port))
                .await
                .map_err(|e| format!("mount join: {e}"))?;
            if let Err(err) = mres {
                ctx.vfs.unmount_by_mount_or_part(&l.part);
                let rollback = newly_mounted.clone();
                let _ = tokio::task::spawn_blocking(move || umount_kernel_paths(&rollback)).await;
                return Err(err);
            }
            newly_mounted.push(mp.clone());
        }
        if !prefetch_spans.is_empty() {
            ctx.vfs
                .fetcher()
                .spawn_prefetch_spans(layer_id, l.part.clone(), prefetch_spans);
        }
        if !l.pid_file.trim().is_empty() {
            let _ = write_atomic_private(&l.pid_file, format!("{pid}\n").as_bytes());
        }
        emit_timing(&format!(
            "sbx-timing: phase=nydus_mount mode=nfs part={} rtts={rtts} size={tot_sz} prep_ms={prep_ms}",
            l.part
        ));
        mounts_out.push(MountPartRes {
            part: l.part,
            mode: "nfs",
            mount: mp,
            pid,
            nfs_port: ctx.nfs_port,
            toc_rtts: rtts,
            size_bytes: tot_sz,
        });
    }

    Ok(serde_json::json!({
        "ok": true,
        "mode": "nfs",
        "port": ctx.proxy_port,
        "nfsPort": ctx.nfs_port,
        "tocRtts": max_rtts,
        "mounts": mounts_out,
    }))
}

async fn handle_ctrl_conn(mut sock: UnixStream, ctx: Arc<AppCtx>) {
    let (rd, mut wr) = sock.split();
    let mut reader = BufReader::new(rd);
    let mut line = String::new();
    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
        return;
    }
    let req_line = line.trim_end_matches(&['\r', '\n'][..]).to_string();
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("/");
    let path = raw_target.split('?').next().unwrap_or(raw_target);

    let mut content_len: usize = 0;
    loop {
        line.clear();
        if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
            return;
        }
        let h = line.trim_end_matches(&['\r', '\n'][..]);
        if h.is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse::<usize>().unwrap_or(0);
            }
        }
    }
    if content_len > 8 * 1024 * 1024 {
        let _ = send_json(&mut wr, 400, serde_json::json!({"ok": false, "error": "body too large"})).await;
        return;
    }
    let mut body = vec![0u8; content_len];
    if content_len > 0 && reader.read_exact(&mut body).await.is_err() {
        return;
    }

    let (status, json_resp) = match (method, path) {
        ("GET", "/health") => (
            200,
            serde_json::json!({
                "ok": true,
                "mode": "nfs",
                "port": ctx.proxy_port,
                "nfsPort": ctx.nfs_port,
                "pid": std::process::id(),
            }),
        ),
        ("POST", "/reload") => {
            let res: Result<(), String> = if body.iter().all(|b| b.is_ascii_whitespace()) {
                ctx.reg.reload_from_file()
            } else {
                #[derive(Deserialize)]
                struct ReloadReq {
                    #[serde(default)]
                    keep_existing: bool,
                    #[serde(default)]
                    layers: HashMap<String, LayerConfig>,
                }
                match serde_json::from_slice::<ReloadReq>(&body) {
                    Ok(r) if !r.layers.is_empty() => ctx.reg.apply_map(r.layers, r.keep_existing),
                    Ok(_) => ctx.reg.reload_from_file(),
                    Err(e) => Err(format!("invalid reload JSON: {e}")),
                }
            };
            match res {
                Ok(()) => (200, serde_json::json!({"ok": true})),
                Err(e) => (500, serde_json::json!({"ok": false, "error": e})),
            }
        }
        ("POST", "/mount-stack") => {
            ctx.reg.maybe_reload();
            match serde_json::from_slice::<MountStackReq>(&body) {
                Ok(mreq) => match handle_mount_stack(&ctx, mreq).await {
                    Ok(v) => (200, v),
                    Err(e) => (500, serde_json::json!({"ok": false, "error": e})),
                },
                Err(e) => (400, serde_json::json!({"ok": false, "error": format!("invalid JSON: {e}")})),
            }
        }
        ("POST", "/unmount-part") => {
            let ureq: UnmountReq = serde_json::from_slice(&body).unwrap_or(UnmountReq {
                mountpoint: String::new(),
                part: String::new(),
                keep_base: false,
            });
            let target = if !ureq.mountpoint.trim().is_empty() {
                ureq.mountpoint.trim().to_string()
            } else {
                ureq.part.trim().to_string()
            };
            let removed = if !target.is_empty() {
                ctx.vfs.unmount_by_mount_or_part(&target)
            } else {
                ctx.vfs.unmount_all(ureq.keep_base)
            };
            if !ctx.no_mount && !removed.is_empty() {
                let _ = tokio::task::spawn_blocking(move || umount_kernel_paths(&removed)).await;
            }
            (200, serde_json::json!({"ok": true}))
        }
        ("POST", "/shutdown") => {
            ctx.stopped.store(true, Ordering::Release);
            ctx.shutdown.notify_waiters();
            (200, serde_json::json!({"ok": true}))
        }
        _ => (404, serde_json::json!({"error": "not found"})),
    };
    let _ = send_json(&mut wr, status, json_resp).await;
}

async fn send_json<W: AsyncWriteExt + Unpin>(
    wr: &mut W,
    status: u16,
    val: serde_json::Value,
) -> io::Result<()> {
    let body = serde_json::to_vec(&val).unwrap_or_else(|_| b"{}".to_vec());
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        _ => "Internal Server Error",
    };
    let hdr = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    wr.write_all(hdr.as_bytes()).await?;
    wr.write_all(&body).await?;
    Ok(())
}

async fn run_daemon_async(
    args: DaemonArgs,
    initial_layers: HashMap<String, LayerConfig>,
    ready_wfd: Option<i32>,
) -> Result<(), String> {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let cfg_path = if args.config_file.is_empty() {
        None
    } else {
        Some(args.config_file.clone())
    };
    let reg = LayerRegistry::new(initial_layers, cfg_path)?;
    let cache_mb = std::env::var("SBX_NFS_CACHE_MB")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(DEFAULT_CACHE_MB);
    let fetcher = ChunkFetcher::new(reg.clone(), cache_mb);
    let vfs = NfsVfs::new(fetcher.clone(), !args.no_mount);

    let proxy_port = spawn_loopback_proxy(reg.clone()).await?;
    let nfs_srv = NfsServer::bind("127.0.0.1:0", vfs.clone())
        .await
        .map_err(|e| format!("bind nfs3 server: {e}"))?;
    let nfs_port = nfs_srv.port();
    tokio::spawn(async move {
        let _ = nfs_srv.serve_forever().await;
    });

    if let Some(parent) = Path::new(&args.control_sock).parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("mkdir ctrl sock parent: {e}"))?;
        }
    }
    let _ = std::fs::remove_file(&args.control_sock);
    let ctrl_listener = UnixListener::bind(&args.control_sock)
        .map_err(|e| format!("bind control sock {}: {e}", args.control_sock))?;
    unsafe {
        libc::listen(ctrl_listener.as_raw_fd(), 256);
    }
    let _ = std::fs::set_permissions(&args.control_sock, std::fs::Permissions::from_mode(0o600));

    let ctx = Arc::new(AppCtx {
        reg: reg.clone(),
        vfs: vfs.clone(),
        proxy_port,
        nfs_port,
        no_mount: args.no_mount,
        shutdown: Arc::new(Notify::new()),
        stopped: Arc::new(AtomicBool::new(false)),
    });

    if !args.mount_request.is_empty() {
        let mreq = parse_kv_mount_request(&args.mount_request)?;
        let res = handle_mount_stack(&ctx, mreq).await?;
        if !args.mount_response.is_empty() {
            let bytes = serde_json::to_vec(&res).map_err(|e| e.to_string())?;
            write_atomic_private(&args.mount_response, &bytes)?;
        }
    }

    let pid = std::process::id();
    write_atomic_private(&args.port_file, format!("{proxy_port}\n").as_bytes())?;
    write_atomic_private(&args.pid_file, format!("{pid}\n").as_bytes())?;

    if let Some(wfd) = ready_wfd {
        let msg = format!("OK port={proxy_port} nfs_port={nfs_port} pid={pid}\n");
        let mb = msg.as_bytes();
        unsafe {
            libc::write(wfd, mb.as_ptr().cast(), mb.len());
            libc::close(wfd);
            let devnull = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
            if devnull >= 0 {
                libc::dup2(devnull, 0);
                libc::dup2(devnull, 1);
                libc::dup2(devnull, 2);
                if devnull > 2 {
                    libc::close(devnull);
                }
            }
        }
    } else {
        eprintln!(
            "sbx-nfs-daemon: proxy=127.0.0.1:{proxy_port} nfs=127.0.0.1:{nfs_port} sock={} pid={pid}",
            args.control_sock
        );
    }

    let mut sig_hup =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).map_err(|e| e.to_string())?;
    let mut sig_term =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).map_err(|e| e.to_string())?;
    let mut sig_int =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).map_err(|e| e.to_string())?;

    let ctrl_sock_path = args.control_sock.clone();
    loop {
        if ctx.stopped.load(Ordering::Acquire) {
            break;
        }
        tokio::select! {
            _ = ctx.shutdown.notified() => break,
            _ = sig_term.recv() => break,
            _ = sig_int.recv() => break,
            _ = sig_hup.recv() => {
                ctx.reg.mark_reload();
            }
            accepted = ctrl_listener.accept() => {
                if let Ok((sock, _)) = accepted {
                    let c = ctx.clone();
                    tokio::spawn(async move {
                        handle_ctrl_conn(sock, c).await;
                    });
                }
            }
        }
    }

    let active_mps = vfs.active_mountpoints();
    vfs.unmount_all(false);
    if !args.no_mount && !active_mps.is_empty() {
        let _ = tokio::task::spawn_blocking(move || umount_kernel_paths(&active_mps)).await;
    }
    let _ = std::fs::remove_file(&ctrl_sock_path);
    Ok(())
}

fn run_runtime(
    args: DaemonArgs,
    initial: HashMap<String, LayerConfig>,
    ready_wfd: Option<i32>,
) -> i32 {
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            if let Some(wfd) = ready_wfd {
                let m = format!("ERR tokio runtime: {e}\n");
                unsafe {
                    libc::write(wfd, m.as_ptr().cast(), m.len());
                    libc::close(wfd);
                }
            } else {
                eprintln!("sbx: runtime error: {e}");
            }
            return 1;
        }
    };
    match rt.block_on(run_daemon_async(args, initial, ready_wfd)) {
        Ok(()) => 0,
        Err(e) => {
            if let Some(wfd) = ready_wfd {
                let m = format!("ERR {e}\n");
                unsafe {
                    libc::write(wfd, m.as_ptr().cast(), m.len());
                    libc::close(wfd);
                }
            } else {
                eprintln!("sbx: sbx-nfs daemon failed: {e}");
            }
            1
        }
    }
}

pub(crate) fn emit_timing(line: &str) {
    eprintln!("{line}");
    if std::process::id() != 1 {
        if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open("/proc/1/fd/2") {
            use std::io::Write;
            let _ = writeln!(f, "{line}");
        }
    }
}

fn close_inherited_fds(keep_fd: i32) {
    let fds: Vec<i32> = match std::fs::read_dir("/proc/self/fd") {
        Ok(entries) => entries
            .filter_map(|e| e.ok())
            .filter_map(|e| e.file_name().to_str().and_then(|s| s.parse::<i32>().ok()))
            .collect(),
        Err(_) => (3..1024).collect(),
    };
    for fd in fds {
        if fd > 2 && fd != keep_fd {
            unsafe { libc::close(fd) };
        }
    }
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.len() == 1 && (argv[0] == "--version" || argv[0] == "-V" || argv[0] == "version") {
        println!("sbx-nfs 0.1.0");
        std::process::exit(0);
    }
    if argv.first().map(|s| s.as_str()) == Some("pack") {
        let pack_args = match parse_pack_args(&argv) {
            Ok(a) => a,
            Err((code, msg)) => {
                eprintln!("{msg}");
                std::process::exit(code);
            }
        };
        if let Err(e) = run_pack(pack_args) {
            eprintln!("sbx: {e}");
            std::process::exit(e.exit_code);
        }
        std::process::exit(0);
    }
    let args = match parse_args(&argv) {
        Ok(a) => a,
        Err((code, msg)) => {
            eprintln!("{msg}");
            std::process::exit(code);
        }
    };
    let initial = match load_initial_layers(&args) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("sbx: {e}");
            std::process::exit(1);
        }
    };

    if !args.daemon {
        std::process::exit(run_runtime(args, initial, None));
    }

    // Fork and create session BEFORE initializing Tokio threads.
    let mut fds = [0i32; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        eprintln!("sbx: pipe failed: {}", std::io::Error::last_os_error());
        std::process::exit(1);
    }
    let (rfd, wfd) = (fds[0], fds[1]);
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        eprintln!("sbx: fork failed: {}", std::io::Error::last_os_error());
        std::process::exit(1);
    }
    if pid > 0 {
        unsafe { libc::close(wfd) };
        let mut msg = Vec::new();
        let mut buf = [0u8; 256];
        loop {
            let n = unsafe { libc::read(rfd, buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                break;
            }
            msg.extend_from_slice(&buf[..n as usize]);
        }
        unsafe { libc::close(rfd) };
        let s = String::from_utf8_lossy(&msg).trim().to_string();
        if !s.starts_with("OK ") {
            eprintln!("sbx: nydus nfs daemon failed: {}", if s.is_empty() { "no ready status" } else { &s });
            std::process::exit(1);
        }
        std::process::exit(0);
    }

    unsafe {
        libc::close(rfd);
        libc::setsid();
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
    close_inherited_fds(wfd);
    let code = run_runtime(args, initial, Some(wfd));
    unsafe { libc::_exit(code) };
}
