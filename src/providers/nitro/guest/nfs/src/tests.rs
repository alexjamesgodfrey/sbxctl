use super::*;
use crate::rafs::decode_linux_dev;
use crate::toc::{parse_nydus_toc_tail, TailError};
use sha2::{Digest, Sha256};
use std::process::Command;
use std::sync::atomic::AtomicUsize;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UnixStream};

fn make_tar_header(
    path: &str,
    mode: u32,
    typeflag: u8,
    size: u64,
    linkname: &str,
    devmajor: u32,
    devminor: u32,
) -> [u8; 512] {
    let mut h = [0u8; 512];
    let pb = path.as_bytes();
    h[..pb.len()].copy_from_slice(pb);
    h[100..108].copy_from_slice(format!("{mode:07o}\0").as_bytes());
    h[108..116].copy_from_slice(b"0000000\0");
    h[116..124].copy_from_slice(b"0000000\0");
    h[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
    h[136..148].copy_from_slice(b"00000000000\0");
    h[148..156].fill(b' ');
    h[156] = typeflag;
    if !linkname.is_empty() {
        let lb = linkname.as_bytes();
        h[157..157 + lb.len()].copy_from_slice(lb);
    }
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    if typeflag == b'3' || typeflag == b'4' {
        h[329..337].copy_from_slice(format!("{devmajor:07o}\0").as_bytes());
        h[337..345].copy_from_slice(format!("{devminor:07o}\0").as_bytes());
    }
    let sum: u32 = h.iter().map(|&b| b as u32).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    h
}

fn append_tar_entry(tar: &mut Vec<u8>, path: &str, mode: u32, typeflag: u8, data: &[u8], link: &str) {
    tar.extend_from_slice(&make_tar_header(path, mode, typeflag, data.len() as u64, link, 0, 0));
    if !data.is_empty() {
        tar.extend_from_slice(data);
        let pad = (512 - (data.len() % 512)) % 512;
        tar.resize(tar.len() + pad, 0);
    }
}

fn append_tar_pax_xattr(tar: &mut Vec<u8>, path: &str, mode: u32, key: &str, val: &[u8]) {
    let rec_body = format!("SCHILY.xattr.{key}=");
    let mut len_guess = 10;
    let total_rec = loop {
        let line_len = len_guess.to_string().len() + 1 + rec_body.len() + val.len() + 1;
        if line_len == len_guess {
            break line_len;
        }
        len_guess = line_len;
    };
    let mut pax = Vec::with_capacity(total_rec);
    pax.extend_from_slice(format!("{total_rec} {rec_body}").as_bytes());
    pax.extend_from_slice(val);
    pax.push(b'\n');
    let pax_name = format!("PaxHeaders/{}", path.trim_end_matches('/'));
    append_tar_entry(tar, &pax_name, 0o644, b'x', &pax, "");
    append_tar_entry(tar, path, mode, b'5', &[], "");
}

fn find_nydus_image() -> Option<String> {
    if let Ok(p) = std::env::var("SBX_NYDUS_IMAGE_BIN") {
        if Path::new(&p).is_file() {
            return Some(p);
        }
    }
    for cand in ["/tmp/sbx-nfs-build/nydus-image", "/usr/local/bin/nydus-image", "/usr/bin/nydus-image"] {
        if Path::new(cand).is_file() {
            return Some(cand.to_string());
        }
    }
    None
}

fn pack_tar_to_nydus(ni: &str, tar_bytes: &[u8], out_path: &Path) {
    let tar_path = out_path.with_extension("tar");
    std::fs::write(&tar_path, tar_bytes).unwrap();
    let out = Command::new(ni)
        .args([
            "create",
            "-t",
            "tar-rafs",
            "--fs-version",
            "6",
            "--compressor",
            "zstd",
            "--chunk-size",
            "0x20000",
            "--batch-size",
            "0x20000",
            "--blob-inline-meta",
            "--features",
            "blob-toc",
            "--whiteout-spec",
            "none",
            "-b",
        ])
        .arg(out_path)
        .arg(&tar_path)
        .output()
        .expect("spawn nydus-image");
    assert!(
        out.status.success(),
        "nydus-image failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn test_decode_dev_and_toc_tail_errors() {
    assert_eq!(decode_linux_dev(0), (0, 0));
    assert_eq!(decode_linux_dev((1 << 8) | 3), (1, 3)); // /dev/null
    assert_eq!(decode_linux_dev((0 << 8) | 0xff | (1 << 20)), (0, 0x1ff));

    // Empty / tiny blob
    assert!(matches!(parse_nydus_toc_tail(&[], 100), Err(TailError::Invalid(_))));
    // Small tail slice triggers NeedMoreTail
    assert!(matches!(parse_nydus_toc_tail(&[0u8; 64], 4096), Err(TailError::NeedMoreTail(512))));
}

async fn spawn_http_mock(
    blob: Vec<u8>,
    fail_mode: Arc<AtomicUsize>, // 0=normal, 1=403_then_refresh, 2=502_primary
    refresh_token: &'static str,
    fallback_blob: Vec<u8>,
) -> (String, String, String, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let l_pri = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_pri = l_pri.local_addr().unwrap().port();
    let l_fb = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_fb = l_fb.local_addr().unwrap().port();
    let l_ref = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_ref = l_ref.local_addr().unwrap().port();

    let pri_url = format!("http://127.0.0.1:{port_pri}/blob.nydus");
    let fb_url = format!("http://127.0.0.1:{port_fb}/blob.nydus");
    let ref_url = format!("http://127.0.0.1:{port_ref}/presign/restore");

    let blob_p = Arc::new(blob);
    let hits_p = hits.clone();
    let mode_p = fail_mode.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l_pri.accept().await {
            let bp = blob_p.clone();
            let hp = hits_p.clone();
            let mp = mode_p.clone();
            tokio::spawn(async move {
                serve_blob_http(&mut s, &bp, &hp, &mp).await;
            });
        }
    });

    let blob_f = Arc::new(fallback_blob);
    let zero_mode = Arc::new(AtomicUsize::new(0));
    let zero_hits = Arc::new(AtomicUsize::new(0));
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l_fb.accept().await {
            let bf = blob_f.clone();
            let zm = zero_mode.clone();
            let zh = zero_hits.clone();
            tokio::spawn(async move {
                serve_blob_http(&mut s, &bf, &zh, &zm).await;
            });
        }
    });

    let fresh_url = pri_url.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l_ref.accept().await {
            let fu = fresh_url.clone();
            let fm = fail_mode.clone();
            tokio::spawn(async move {
                let (rd, mut wr) = s.split();
                let mut reader = BufReader::new(rd);
                let mut line = String::new();
                let mut tok_ok = false;
                loop {
                    line.clear();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = trimmed.split_once(':') {
                        if k.eq_ignore_ascii_case("x-sbx-snapshot-token") && v.trim() == refresh_token {
                            tok_ok = true;
                        }
                    }
                }
                if tok_ok {
                    fm.store(0, Ordering::Release);
                    let body = serde_json::json!({ "cacheUrl": fu, "s3Url": fu }).to_string();
                    let hdr = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
                    let _ = wr.write_all(hdr.as_bytes()).await;
                    let _ = wr.write_all(body.as_bytes()).await;
                } else {
                    let _ = wr.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n").await;
                }
            });
        }
    });

    (pri_url, fb_url, ref_url, hits)
}

async fn serve_blob_http(
    sock: &mut TcpStream,
    data: &[u8],
    hits: &AtomicUsize,
    mode: &AtomicUsize,
) {
    let (rd, mut wr) = sock.split();
    let mut reader = BufReader::new(rd);
    let mut line = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
            return;
        }
        let req = line.trim_end_matches(&['\r', '\n'][..]).to_string();
        if req.is_empty() {
            continue;
        }
        let mut range = None;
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
                if k.eq_ignore_ascii_case("range") {
                    range = Some(v.trim().to_string());
                }
            }
        }
        hits.fetch_add(1, Ordering::AcqRel);
        let cur_mode = mode.load(Ordering::Acquire);
        if cur_mode == 1 {
            let _ = wr
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 12\r\n\r\nExpiredToken")
                .await;
            continue;
        }
        if cur_mode == 2 {
            let _ = wr
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                .await;
            continue;
        }
        let total = data.len();
        let (start, end) = if let Some(r) = range {
            if let Some(suf) = r.strip_prefix("bytes=-") {
                let n = suf.parse::<usize>().unwrap().min(total);
                (total - n, total - 1)
            } else {
                let span = r.strip_prefix("bytes=").unwrap();
                let (a, b) = span.split_once('-').unwrap();
                let s = a.parse::<usize>().unwrap();
                let e = b.parse::<usize>().unwrap().min(total - 1);
                (s, e)
            }
        } else {
            (0, total - 1)
        };
        let slice = &data[start..=end];
        let hdr = format!(
            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{end}/{total}\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\n\r\n",
            slice.len()
        );
        if wr.write_all(hdr.as_bytes()).await.is_err() || wr.write_all(slice).await.is_err() {
            return;
        }
    }
}

async fn rpc_call(sock: &mut TcpStream, xid: u32, prog: u32, vers: u32, proc_num: u32, args: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64 + args.len());
    for v in [xid, 0, 2, prog, vers, proc_num, 0, 0, 0, 0] {
        buf.extend_from_slice(&v.to_be_bytes());
    }
    buf.extend_from_slice(args);
    let hdr = (0x8000_0000u32 | (buf.len() as u32)).to_be_bytes();
    sock.write_all(&hdr).await.unwrap();
    sock.write_all(&buf).await.unwrap();

    let mut rh = [0u8; 4];
    sock.read_exact(&mut rh).await.unwrap();
    let len = (u32::from_be_bytes(rh) & 0x7fff_ffff) as usize;
    let mut rec = vec![0u8; len];
    sock.read_exact(&mut rec).await.unwrap();
    rec
}

fn push_xdr_opaque(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
    let pad = (4 - (data.len() % 4)) % 4;
    buf.resize(buf.len() + pad, 0);
}

fn read_xdr_u32(b: &[u8], off: &mut usize) -> u32 {
    let v = u32::from_be_bytes(b[*off..*off + 4].try_into().unwrap());
    *off += 4;
    v
}

fn read_xdr_u64(b: &[u8], off: &mut usize) -> u64 {
    let v = u64::from_be_bytes(b[*off..*off + 8].try_into().unwrap());
    *off += 8;
    v
}

fn read_xdr_opaque<'a>(b: &'a [u8], off: &mut usize) -> &'a [u8] {
    let len = read_xdr_u32(b, off) as usize;
    let slice = &b[*off..*off + len];
    let pad = (4 - (len % 4)) % 4;
    *off += len + pad;
    slice
}

fn skip_fattr3(_b: &[u8], off: &mut usize) {
    *off += 84;
}

#[test]
fn test_nydus_nfs_full_end_to_end() {
    let Some(ni) = find_nydus_image() else {
        eprintln!("skipping real nydus-image test: binary not found");
        return;
    };

    let tmp_base = std::env::temp_dir().join(format!("sbx-nfs-test-{}", std::process::id()));
    std::fs::create_dir_all(&tmp_base).unwrap();

    // 1. Build base tar with compact/extended/multi-chunk/batch/symlink/hardlink/whiteout/opaque/many-entries
    let mut large_data = vec![0u8; 420 * 1024];
    for (i, byte) in large_data.iter_mut().enumerate() {
        *byte = ((i * 131 + (i >> 8) * 17) & 0xff) as u8;
    }
    let mut tar1 = Vec::new();
    append_tar_entry(&mut tar1, "./", 0o755, b'5', &[], "");
    append_tar_entry(&mut tar1, "./!first.txt", 0o644, b'0', b"bang-first\n", "");
    append_tar_entry(&mut tar1, "./empty.txt", 0o644, b'0', b"", "");
    append_tar_entry(&mut tar1, "./run.sh", 0o755, b'0', b"#!/bin/sh\necho ok\n", "");
    append_tar_entry(&mut tar1, "./data.txt", 0o644, b'0', b"plain-data", "");
    append_tar_entry(&mut tar1, "./large.bin", 0o644, b'0', &large_data, "");
    append_tar_entry(&mut tar1, "./sym.link", 0o777, b'2', &[], "data.txt");
    append_tar_entry(&mut tar1, "./hard_b", 0o644, b'1', &[], "./data.txt");
    // Hardlinks sharing the same directory
    append_tar_entry(&mut tar1, "./hd/", 0o755, b'5', &[], "");
    append_tar_entry(&mut tar1, "./hd/a", 0o644, b'0', b"same-inode", "");
    append_tar_entry(&mut tar1, "./hd/b", 0o644, b'1', &[], "./hd/a");
    // 0/0 char whiteout
    tar1.extend_from_slice(&make_tar_header("./whiteout.txt", 0o000, b'3', 0, "", 0, 0));
    // Opaque dir base population
    append_tar_entry(&mut tar1, "./opq/", 0o755, b'5', &[], "");
    append_tar_entry(&mut tar1, "./opq/old_a.txt", 0o644, b'0', b"old-a", "");
    append_tar_entry(&mut tar1, "./opq/old_b.txt", 0o644, b'0', b"old-b", "");
    // Directory with 60 entries for pagination test
    append_tar_entry(&mut tar1, "./many/", 0o755, b'5', &[], "");
    for k in 0..60 {
        let nm = format!("./many/file_{k:03}.txt");
        append_tar_entry(&mut tar1, &nm, 0o644, b'0', format!("val-{k}").as_bytes(), "");
    }
    tar1.resize(tar1.len() + 1024, 0);

    let base_nydus = tmp_base.join("base.nydus");
    pack_tar_to_nydus(&ni, &tar1, &base_nydus);
    let base_bytes = std::fs::read(&base_nydus).unwrap();

    // 2. Build overlay tar with opaque dir + compressible file for corruption check
    let mut tar2 = Vec::new();
    append_tar_entry(&mut tar2, "./", 0o755, b'5', &[], "");
    append_tar_pax_xattr(&mut tar2, "./opq/", 0o755, "trusted.overlay.opaque", b"y");
    append_tar_entry(&mut tar2, "./opq/new_only.txt", 0o644, b'0', b"new-only", "");
    let comp_payload = vec![b'Z'; 8192];
    append_tar_entry(&mut tar2, "./compressed.bin", 0o644, b'0', &comp_payload, "");
    tar2.resize(tar2.len() + 1024, 0);
    let ovl_nydus = tmp_base.join("overlay.nydus");
    pack_tar_to_nydus(&ni, &tar2, &ovl_nydus);
    let ovl_bytes = std::fs::read(&ovl_nydus).unwrap();

    let tok_file = tmp_base.join("refresh.tok");
    std::fs::write(&tok_file, "secret-tok-123\n").unwrap();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    let tmp_base_async = tmp_base.clone();
    rt.block_on(async move {
        let tmp_base = tmp_base_async;
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();

        // Corrupt clone to test fallback & corrupt error paths (corrupts compressed chunk data)
        let mut corrupt_bytes = ovl_bytes.clone();
        corrupt_bytes[2] ^= 0xff;
        corrupt_bytes[12] ^= 0xff;

        let base_fail = Arc::new(AtomicUsize::new(0));
        let (base_pri, base_fb, base_ref, base_hits) =
            spawn_http_mock(base_bytes.clone(), base_fail.clone(), "secret-tok-123", base_bytes.clone()).await;

        let ovl_fail = Arc::new(AtomicUsize::new(2)); // force 502 on primary -> fallback_url
        let (ovl_pri, ovl_fb, _ovl_ref, _) =
            spawn_http_mock(vec![], ovl_fail, "secret-tok-123", ovl_bytes.clone()).await;

        // Start full AppCtx daemon Unix control socket (--no-mount)
        let ctrl_sock = tmp_base.join("ctrl.sock").to_string_lossy().to_string();
        let port_file = tmp_base.join("proxy.port").to_string_lossy().to_string();
        let pid_file = tmp_base.join("daemon.pid").to_string_lossy().to_string();

        let args = DaemonArgs {
            control_sock: ctrl_sock.clone(),
            config_file: String::new(),
            config_fd: -1,
            port_file: port_file.clone(),
            pid_file: pid_file.clone(),
            mount_request: String::new(),
            mount_response: String::new(),
            no_mount: true,
            daemon: false,
        };
        let mut init_cfg = HashMap::new();
        init_cfg.insert(
            "base".into(),
            LayerConfig {
                url: base_pri.clone(),
                fallback_url: base_fb.clone(),
                refresh_url: base_ref.clone(),
                refresh_token_file: tok_file.to_string_lossy().to_string(),
                local_file: String::new(),
                size_bytes: base_bytes.len() as u64,
                prefer_pull_through: true,
            },
        );
        tokio::spawn(async move {
            let _ = run_daemon_async(args, init_cfg, None).await;
        });

        // Wait for socket + port file
        for _ in 0..100 {
            if Path::new(&ctrl_sock).exists() && Path::new(&port_file).exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }

        // Helper for Unix HTTP calls
        async fn unix_http(sock_path: &str, method: &str, path: &str, body: &str) -> (u16, serde_json::Value) {
            let mut u = UnixStream::connect(sock_path).await.unwrap();
            let req = format!(
                "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            u.write_all(req.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            u.read_to_end(&mut resp).await.unwrap();
            let txt = String::from_utf8(resp).unwrap();
            let (hdrs, b) = txt.split_once("\r\n\r\n").unwrap();
            let st: u16 = hdrs.lines().next().unwrap().split_whitespace().nth(1).unwrap().parse().unwrap();
            (st, serde_json::from_str(b).unwrap())
        }

        let (st, health) = unix_http(&ctrl_sock, "GET", "/health", "").await;
        assert_eq!(st, 200);
        assert_eq!(health["mode"], "nfs");
        let nfs_port = health["nfsPort"].as_u64().unwrap() as u16;

        // Mount base via /mount-stack and overlay via 502 failover
        let mbody = serde_json::json!({
            "keep_existing": true,
            "layers": [
                {
                    "part": "base",
                    "mount": "/tmp/fake-base",
                    "url": base_pri,
                    "fallback_url": base_fb,
                    "refresh_url": base_ref,
                    "refresh_token_file": tok_file.to_string_lossy(),
                    "toc_hint": 65536
                },
                {
                    "part": "overlay",
                    "mount": "/tmp/fake-ovl",
                    "url": ovl_pri,
                    "fallback_url": ovl_fb
                }
            ]
        })
        .to_string();
        let (mst, mres) = unix_http(&ctrl_sock, "POST", "/mount-stack", &mbody).await;
        assert_eq!(mst, 200, "mount-stack failed: {mres}");
        assert_eq!(mres["mounts"].as_array().unwrap().len(), 2);

        // Connect TCP NFSv3 client
        let mut sock = TcpStream::connect(("127.0.0.1", nfs_port)).await.unwrap();
        sock.set_nodelay(true).unwrap();

        // MNT /base
        let mut mnt_args = Vec::new();
        push_xdr_opaque(&mut mnt_args, b"/base");
        let r = rpc_call(&mut sock, 1, 100_005, 3, 1, &mnt_args).await;
        let mut off = 24;
        assert_eq!(read_xdr_u32(&r, &mut off), 0); // MNT3_OK
        let root_fh = read_xdr_opaque(&r, &mut off).to_vec();

        // LOOKUP !first.txt (sorts before '.')
        let mut la = Vec::new();
        push_xdr_opaque(&mut la, &root_fh);
        push_xdr_opaque(&mut la, b"!first.txt");
        let r = rpc_call(&mut sock, 2, 100_003, 3, 3, &la).await;
        off = 24;
        assert_eq!(read_xdr_u32(&r, &mut off), 0, "LOOKUP !first.txt failed");
        let first_fh = read_xdr_opaque(&r, &mut off).to_vec();

        // READ !first.txt
        let mut ra = Vec::new();
        push_xdr_opaque(&mut ra, &first_fh);
        ra.extend_from_slice(&0u64.to_be_bytes());
        ra.extend_from_slice(&64u32.to_be_bytes());
        let r = rpc_call(&mut sock, 3, 100_003, 3, 6, &ra).await;
        off = 24;
        assert_eq!(read_xdr_u32(&r, &mut off), 0);
        assert_eq!(read_xdr_u32(&r, &mut off), 1);
        skip_fattr3(&r, &mut off);
        let cnt = read_xdr_u32(&r, &mut off);
        let eof = read_xdr_u32(&r, &mut off);
        let bytes = read_xdr_opaque(&r, &mut off);
        assert_eq!(cnt, 11);
        assert_eq!(eof, 1);
        assert_eq!(bytes, b"bang-first\n");

        // LOOKUP large.bin and force 403 -> refresh_token -> 206 recovery on read!
        base_fail.store(1, Ordering::Release);
        let mut la = Vec::new();
        push_xdr_opaque(&mut la, &root_fh);
        push_xdr_opaque(&mut la, b"large.bin");
        let r = rpc_call(&mut sock, 4, 100_003, 3, 3, &la).await;
        off = 24;
        assert_eq!(read_xdr_u32(&r, &mut off), 0);
        let large_fh = read_xdr_opaque(&r, &mut off).to_vec();

        let mut ra = Vec::new();
        push_xdr_opaque(&mut ra, &large_fh);
        ra.extend_from_slice(&0u64.to_be_bytes());
        ra.extend_from_slice(&(large_data.len() as u32).to_be_bytes());
        let r = rpc_call(&mut sock, 5, 100_003, 3, 6, &ra).await;
        off = 24;
        assert_eq!(read_xdr_u32(&r, &mut off), 0);
        assert_eq!(read_xdr_u32(&r, &mut off), 1);
        skip_fattr3(&r, &mut off);
        let cnt = read_xdr_u32(&r, &mut off);
        let eof = read_xdr_u32(&r, &mut off);
        let got_large = read_xdr_opaque(&r, &mut off);
        assert_eq!(cnt as usize, large_data.len());
        assert_eq!(eof, 1);
        assert_eq!(Sha256::digest(got_large), Sha256::digest(&large_data));

        // Repeat same read -> must hit 64 MiB LRU cache (zero extra HTTP hits!)
        let hits_before = base_hits.load(Ordering::Acquire);
        let r2 = rpc_call(&mut sock, 6, 100_003, 3, 6, &ra).await;
        assert_eq!(r2[24..28], 0u32.to_be_bytes());
        assert_eq!(base_hits.load(Ordering::Acquire), hits_before);

        // ACCESS execute check: run.sh -> 0x21 (READ|EXECUTE), data.txt -> 0x01 (READ only)
        let mut la_run = Vec::new();
        push_xdr_opaque(&mut la_run, &root_fh);
        push_xdr_opaque(&mut la_run, b"run.sh");
        let r = rpc_call(&mut sock, 7, 100_003, 3, 3, &la_run).await;
        off = 24;
        assert_eq!(read_xdr_u32(&r, &mut off), 0);
        let run_fh = read_xdr_opaque(&r, &mut off).to_vec();
        let mut acc = Vec::new();
        push_xdr_opaque(&mut acc, &run_fh);
        acc.extend_from_slice(&0x3fu32.to_be_bytes());
        let r = rpc_call(&mut sock, 8, 100_003, 3, 4, &acc).await;
        off = 24;
        assert_eq!(read_xdr_u32(&r, &mut off), 0);
        assert_eq!(read_xdr_u32(&r, &mut off), 1);
        skip_fattr3(&r, &mut off);
        assert_eq!(read_xdr_u32(&r, &mut off), 0x21);

        // NFSACL v3 (program 100227) NULL, GETACL (empty access + default ACLs), and SETACL (ROFS=30)
        let r_acl_null = rpc_call(&mut sock, 90, 100_227, 3, 0, &[]).await;
        assert_eq!(r_acl_null.len(), 24);
        assert_eq!(&r_acl_null[16..24], &[0u8; 8]);

        let mut getacl_args = Vec::new();
        push_xdr_opaque(&mut getacl_args, &first_fh);
        getacl_args.extend_from_slice(&0x000fu32.to_be_bytes());
        let r_acl = rpc_call(&mut sock, 91, 100_227, 3, 1, &getacl_args).await;
        off = 24;
        assert_eq!(read_xdr_u32(&r_acl, &mut off), 0, "GETACL status should be NFS3_OK");
        assert_eq!(read_xdr_u32(&r_acl, &mut off), 1, "GETACL post_op_attr follows");
        skip_fattr3(&r_acl, &mut off);
        assert_eq!(read_xdr_u32(&r_acl, &mut off), 0x000f, "GETACL mask echoed");
        assert_eq!(read_xdr_u32(&r_acl, &mut off), 0, "acl_access entries");
        assert_eq!(read_xdr_u32(&r_acl, &mut off), 0, "acl_access array len");
        assert_eq!(read_xdr_u32(&r_acl, &mut off), 0, "acl_default entries");
        assert_eq!(read_xdr_u32(&r_acl, &mut off), 0, "acl_default array len");

        let r_setacl = rpc_call(&mut sock, 92, 100_227, 3, 2, &getacl_args).await;
        off = 24;
        assert_eq!(read_xdr_u32(&r_setacl, &mut off), 30, "SETACL should return NFS3ERR_ROFS");

        // Hardlink identity + paginated READDIR & READDIRPLUS with small count/dircount
        let mut la_many = Vec::new();
        push_xdr_opaque(&mut la_many, &root_fh);
        push_xdr_opaque(&mut la_many, b"many");
        let r = rpc_call(&mut sock, 9, 100_003, 3, 3, &la_many).await;
        off = 24;
        assert_eq!(read_xdr_u32(&r, &mut off), 0);
        let many_fh = read_xdr_opaque(&r, &mut off).to_vec();

        let mut collected = Vec::new();
        let mut cookie = 0u64;
        for pg in 0..20 {
            let mut rda = Vec::new();
            push_xdr_opaque(&mut rda, &many_fh);
            rda.extend_from_slice(&cookie.to_be_bytes());
            rda.extend_from_slice(&[0u8; 8]);
            rda.extend_from_slice(&512u32.to_be_bytes()); // small count forcing multiple pages
            let r = rpc_call(&mut sock, 10 + pg, 100_003, 3, 16, &rda).await;
            off = 24;
            assert_eq!(read_xdr_u32(&r, &mut off), 0);
            if read_xdr_u32(&r, &mut off) == 1 {
                skip_fattr3(&r, &mut off);
            }
            off += 8; // cookieverf
            while read_xdr_u32(&r, &mut off) == 1 {
                let _fid = read_xdr_u64(&r, &mut off);
                let nm = String::from_utf8(read_xdr_opaque(&r, &mut off).to_vec()).unwrap();
                cookie = read_xdr_u64(&r, &mut off);
                collected.push(nm);
            }
            let eof = read_xdr_u32(&r, &mut off);
            if eof == 1 {
                break;
            }
        }
        assert!(collected.len() >= 62, "expected ., .., + 60 files, got {}", collected.len());
        assert!(collected.iter().any(|n| n == "file_059.txt"));

        // Hardlink pagination in READDIRPLUS (/base/hd)
        let mut la_hd = Vec::new();
        push_xdr_opaque(&mut la_hd, &root_fh);
        push_xdr_opaque(&mut la_hd, b"hd");
        let r = rpc_call(&mut sock, 40, 100_003, 3, 3, &la_hd).await;
        off = 24;
        assert_eq!(read_xdr_u32(&r, &mut off), 0);
        let hd_fh = read_xdr_opaque(&r, &mut off).to_vec();
        let mut hd_seen = HashMap::new();
        let mut hc = 0u64;
        loop {
            let mut rdp = Vec::new();
            push_xdr_opaque(&mut rdp, &hd_fh);
            rdp.extend_from_slice(&hc.to_be_bytes());
            rdp.extend_from_slice(&[0u8; 8]);
            rdp.extend_from_slice(&256u32.to_be_bytes());
            rdp.extend_from_slice(&512u32.to_be_bytes()); // force pagination between ., .., a, b
            let r = rpc_call(&mut sock, 41, 100_003, 3, 17, &rdp).await;
            off = 24;
            assert_eq!(read_xdr_u32(&r, &mut off), 0);
            if read_xdr_u32(&r, &mut off) == 1 {
                skip_fattr3(&r, &mut off);
            }
            off += 8;
            while read_xdr_u32(&r, &mut off) == 1 {
                let fid = read_xdr_u64(&r, &mut off);
                let nm = String::from_utf8(read_xdr_opaque(&r, &mut off).to_vec()).unwrap();
                hc = read_xdr_u64(&r, &mut off);
                if read_xdr_u32(&r, &mut off) == 1 {
                    skip_fattr3(&r, &mut off);
                }
                if read_xdr_u32(&r, &mut off) == 1 {
                    let _ = read_xdr_opaque(&r, &mut off);
                }
                hd_seen.insert(nm, fid);
            }
            if read_xdr_u32(&r, &mut off) == 1 {
                break;
            }
        }
        assert_eq!(hd_seen.get("a"), hd_seen.get("b"), "hardlinks must share fileid");

        // Verify opaque directory whiteout synthesis on /overlay/opq
        let mut mnt_ovl = Vec::new();
        push_xdr_opaque(&mut mnt_ovl, b"/overlay");
        let r = rpc_call(&mut sock, 50, 100_005, 3, 1, &mnt_ovl).await;
        off = 24;
        assert_eq!(read_xdr_u32(&r, &mut off), 0);
        let ovl_root_fh = read_xdr_opaque(&r, &mut off).to_vec();

        let mut la_opq = Vec::new();
        push_xdr_opaque(&mut la_opq, &ovl_root_fh);
        push_xdr_opaque(&mut la_opq, b"opq");
        let r = rpc_call(&mut sock, 51, 100_003, 3, 3, &la_opq).await;
        off = 24;
        assert_eq!(read_xdr_u32(&r, &mut off), 0);
        let opq_fh = read_xdr_opaque(&r, &mut off).to_vec();

        let mut la_wh = Vec::new();
        push_xdr_opaque(&mut la_wh, &opq_fh);
        push_xdr_opaque(&mut la_wh, b"old_a.txt");
        let r = rpc_call(&mut sock, 52, 100_003, 3, 3, &la_wh).await;
        off = 24;
        assert_eq!(read_xdr_u32(&r, &mut off), 0, "opaque hidden file must lookup as whiteout");
        let _wh_fh = read_xdr_opaque(&r, &mut off);
        assert_eq!(read_xdr_u32(&r, &mut off), 1);
        let ftype = read_xdr_u32(&r, &mut off);
        assert_eq!(ftype, 4, "synthetic whiteout must be NF3CHR");

        // READLINK on sym.link
        let mut la_sym = Vec::new();
        push_xdr_opaque(&mut la_sym, &root_fh);
        push_xdr_opaque(&mut la_sym, b"sym.link");
        let r = rpc_call(&mut sock, 53, 100_003, 3, 3, &la_sym).await;
        off = 24;
        assert_eq!(read_xdr_u32(&r, &mut off), 0);
        let sym_fh = read_xdr_opaque(&r, &mut off).to_vec();
        let mut rla = Vec::new();
        push_xdr_opaque(&mut rla, &sym_fh);
        let r = rpc_call(&mut sock, 54, 100_003, 3, 5, &rla).await;
        off = 24;
        assert_eq!(read_xdr_u32(&r, &mut off), 0);
        if read_xdr_u32(&r, &mut off) == 1 {
            skip_fattr3(&r, &mut off);
        }
        assert_eq!(read_xdr_opaque(&r, &mut off), b"data.txt");

        // Verify native 0/0 char whiteout on /base/whiteout.txt
        let mut la_native_wh = Vec::new();
        push_xdr_opaque(&mut la_native_wh, &root_fh);
        push_xdr_opaque(&mut la_native_wh, b"whiteout.txt");
        let r = rpc_call(&mut sock, 54, 100_003, 3, 3, &la_native_wh).await;
        off = 24;
        assert_eq!(read_xdr_u32(&r, &mut off), 0);
        let _whn_fh = read_xdr_opaque(&r, &mut off);
        assert_eq!(read_xdr_u32(&r, &mut off), 1);
        assert_eq!(read_xdr_u32(&r, &mut off), 4, "0/0 whiteout must be NF3CHR");

        // Corrupt chunk must return NFS3ERR_IO (5), never silent zeroes
        let corrupt_path = tmp_base.join("corrupt.nydus");
        std::fs::write(&corrupt_path, &corrupt_bytes).unwrap();
        let mbody_bad = serde_json::json!({
            "keep_existing": true,
            "layers": [{"part": "badpart", "mount": "/tmp/fake-bad", "local_file": corrupt_path.to_string_lossy()}]
        })
        .to_string();
        let (bst, _) = unix_http(&ctrl_sock, "POST", "/mount-stack", &mbody_bad).await;
        assert_eq!(bst, 200);
        let mut mnt_bad = Vec::new();
        push_xdr_opaque(&mut mnt_bad, b"/badpart");
        let r = rpc_call(&mut sock, 55, 100_005, 3, 1, &mnt_bad).await;
        off = 24;
        assert_eq!(read_xdr_u32(&r, &mut off), 0);
        let bad_root = read_xdr_opaque(&r, &mut off).to_vec();
        let mut la_b = Vec::new();
        push_xdr_opaque(&mut la_b, &bad_root);
        push_xdr_opaque(&mut la_b, b"compressed.bin");
        let r = rpc_call(&mut sock, 56, 100_003, 3, 3, &la_b).await;
        off = 24;
        assert_eq!(read_xdr_u32(&r, &mut off), 0);
        let bad_file = read_xdr_opaque(&r, &mut off).to_vec();
        let mut ra_b = Vec::new();
        push_xdr_opaque(&mut ra_b, &bad_file);
        ra_b.extend_from_slice(&0u64.to_be_bytes());
        ra_b.extend_from_slice(&32u32.to_be_bytes());
        let r = rpc_call(&mut sock, 57, 100_003, 3, 6, &ra_b).await;
        off = 24;
        assert_eq!(read_xdr_u32(&r, &mut off), 5, "corrupt chunk must return NFS3ERR_IO");

        // Write RPC returns NFS3ERR_ROFS (30)
        let mut wa = Vec::new();
        push_xdr_opaque(&mut wa, &first_fh);
        wa.extend_from_slice(&0u64.to_be_bytes());
        wa.extend_from_slice(&1u32.to_be_bytes());
        wa.extend_from_slice(&0u32.to_be_bytes());
        push_xdr_opaque(&mut wa, b"x");
        let r = rpc_call(&mut sock, 58, 100_003, 3, 7, &wa).await;
        off = 24;
        assert_eq!(read_xdr_u32(&r, &mut off), 30);

        // Unmount & verify STALE handle (70), then shutdown
        let (ust, _) = unix_http(&ctrl_sock, "POST", "/unmount-part", "{\"part\":\"base\"}").await;
        assert_eq!(ust, 200);
        let mut ga = Vec::new();
        push_xdr_opaque(&mut ga, &first_fh);
        let r = rpc_call(&mut sock, 59, 100_003, 3, 1, &ga).await;
        off = 24;
        assert_eq!(read_xdr_u32(&r, &mut off), 70, "unmounted part handle must be NFS3ERR_STALE");
        let (sst, _) = unix_http(&ctrl_sock, "POST", "/shutdown", "{}").await;
        assert_eq!(sst, 200);
    });

    let _ = std::fs::remove_dir_all(&tmp_base);
}

#[test]
fn test_nydus_nfs_multi_batch_reads() {
    let Some(ni) = find_nydus_image() else {
        eprintln!("skipping multi-batch nydus-image test: binary not found");
        return;
    };

    let tmp_base = std::env::temp_dir().join(format!("sbx-nfs-multibatch-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_base);
    std::fs::create_dir_all(&tmp_base).unwrap();

    // 300 unique 8 KiB incompressible files span ~20 Zstd batches at 128 KiB batch size (regression for 40-byte BatchInflateContext stride).
    let expected_payload = |i: usize| -> Vec<u8> {
        let mut buf = vec![0u8; 8192];
        let mut s = ((i as u64) + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        for chunk in buf.chunks_exact_mut(8) {
            s ^= s >> 12;
            s ^= s << 25;
            s ^= s >> 27;
            let v = s.wrapping_mul(0x2545_f491_4f6c_dd1d);
            chunk.copy_from_slice(&v.to_le_bytes());
        }
        buf
    };

    let mut tar = Vec::new();
    append_tar_entry(&mut tar, "./", 0o755, b'5', &[], "");
    for i in 0..300 {
        let nm = format!("./f_{i:04}.bin");
        append_tar_entry(&mut tar, &nm, 0o644, b'0', &expected_payload(i), "");
    }
    tar.resize(tar.len() + 1024, 0);

    let mb_nydus = tmp_base.join("multibatch.nydus");
    pack_tar_to_nydus(&ni, &tar, &mb_nydus);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async move {
        let mut cfg = HashMap::new();
        cfg.insert(
            "mb".into(),
            LayerConfig {
                url: String::new(),
                fallback_url: String::new(),
                refresh_url: String::new(),
                refresh_token_file: String::new(),
                local_file: mb_nydus.to_string_lossy().to_string(),
                size_bytes: 0,
                prefer_pull_through: false,
            },
        );
        let reg = LayerRegistry::new(cfg, None).unwrap();
        let (boot_bytes, blob_meta_opt, _toc, _rtts) = reg.extract_boot("mb", 0).await.unwrap();
        let mut img = RafsImage::from_boot(boot_bytes, blob_meta_opt).unwrap();
        for (bidx, bdesc) in img.missing_blob_metas() {
            let raw_total = bdesc.ci_compressed_size as usize + rafs::BLOB_CCT_HEADER_SIZE;
            let fetched = reg.fetch_exact_range("mb", bdesc.ci_offset, raw_total).await.unwrap();
            let combined = crate::rafs::decompress_blob_meta(
                &fetched[..bdesc.ci_compressed_size as usize],
                &fetched[bdesc.ci_compressed_size as usize..],
                &bdesc,
            )
            .unwrap();
            img.set_blob_meta(bidx, combined).unwrap();
        }

        let fetcher = ChunkFetcher::new(reg, 16);
        let vfs = NfsVfs::new(fetcher, false);
        vfs.mount_part("mb".into(), "/tmp/fake-mb".into(), img, Some(0));
        let root_fid = vfs.path_to_fid(b"/mb").unwrap();

        for idx in [0usize, 20, 150, 299] {
            let fname = format!("f_{idx:04}.bin");
            let fid = vfs.lookup(root_fid, fname.as_bytes()).unwrap();
            let (data, eof) = vfs.read(fid, 0, 8192).await.unwrap();
            assert!(eof, "expected eof for {fname}");
            assert_eq!(data, expected_payload(idx), "payload mismatch for {fname}");
        }
    });

    let _ = std::fs::remove_dir_all(&tmp_base);
}

#[test]
fn test_is_cluster_local_http_and_connect_retry() {
    use crate::fetcher::is_cluster_local_http;

    for local_url in [
        "http://127.0.0.1:8081/blobs/a",
        "http://localhost:8080/x",
        "http://[::1]:8081/x",
        "http://10.77.2.128:8081/blobs/a",
        "http://172.16.0.1:8081/blobs/a",
        "http://172.20.38.232:8081/blobs/a",
        "http://172.31.255.254/blobs/a",
        "http://192.168.1.50:8081/blobs/a",
        "http://169.254.169.254/latest",
    ] {
        assert!(is_cluster_local_http(local_url), "expected local: {local_url}");
    }

    for remote_url in [
        "https://127.0.0.1:8081/blobs/a",
        "https://s3.us-west-2.amazonaws.com/bucket/key",
        "http://172.15.255.1:8081/x",
        "http://172.32.0.1:8081/x",
        "http://8.8.8.8/x",
        "http://example.com/blobs/a",
    ] {
        assert!(!is_cluster_local_http(remote_url), "expected non-local: {remote_url}");
    }

    // Verify LayerRegistry fast connect-retry succeeds on cluster-local HTTP and fails cleanly after retries when closed.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = listener.local_addr().unwrap().port();
        drop(listener);

        let mut cfg = HashMap::new();
        cfg.insert(
            "closed".into(),
            LayerConfig {
                url: format!("http://127.0.0.1:{closed_port}/blobs/missing"),
                fallback_url: String::new(),
                refresh_url: String::new(),
                refresh_token_file: String::new(),
                local_file: String::new(),
                size_bytes: 0,
                prefer_pull_through: false,
            },
        );
        let reg = LayerRegistry::new(cfg, None).unwrap();
        let t0 = std::time::Instant::now();
        let err = reg
            .fetch_range_raw("closed", false, Some("bytes=0-15"))
            .await
            .expect_err("expected connect error on closed local port");
        assert!(err.contains("HTTP error"), "unexpected err: {err}");
        // ECONNREFUSED fails immediately across 4 attempts (~60ms sleep total), nowhere near 10s.
        assert!(t0.elapsed() < std::time::Duration::from_secs(2));
    });
}
