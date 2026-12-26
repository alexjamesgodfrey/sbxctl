use super::*;
use crate::nfs3::{put_opaque, put_u32, put_u64, XdrReader};
use crate::pack::{run_pack, PackArgs};
use crate::rafs::decode_linux_dev;
use crate::toc::{parse_rafs_toc_tail, TailError};
use sha2::{Digest, Sha256};
use std::ffi::CString;
use std::io::{BufRead, Read as _, Write as _};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UnixStream};

struct TempDir(PathBuf);
impl TempDir {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!("{prefix}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl std::ops::Deref for TempDir {
    type Target = Path;
    fn deref(&self) -> &Path { &self.0 }
}
impl Drop for TempDir {
    fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
}

fn det_bytes(mut seed: u64, len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    for chunk in buf.chunks_mut(8) {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let v = seed.wrapping_mul(0x2545_f491_4f6c_dd1d).to_le_bytes();
        let n = chunk.len();
        chunk.copy_from_slice(&v[..n]);
    }
    buf
}

fn mt_rt() -> tokio::runtime::Runtime {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap()
}

#[cfg(target_os = "linux")]
unsafe fn sys_lsetxattr(p: &CString, k: &CString, v: &[u8]) -> libc::c_int {
    libc::lsetxattr(p.as_ptr(), k.as_ptr(), v.as_ptr().cast(), v.len(), 0)
}
#[cfg(target_os = "macos")]
unsafe fn sys_lsetxattr(p: &CString, k: &CString, v: &[u8]) -> libc::c_int {
    libc::setxattr(p.as_ptr(), k.as_ptr(), v.as_ptr().cast(), v.len(), 0, libc::XATTR_NOFOLLOW)
}

fn pack_dir(src: &Path, out: &Path, comp: CompAlgo) {
    run_pack(PackArgs {
        src: src.to_string_lossy().into_owned(),
        output: out.to_string_lossy().into_owned(),
        compressor: comp,
        threads: 2,
        ..Default::default()
    }).unwrap();
}

#[test]
fn test_decode_dev_and_toc_tail_errors() {
    assert_eq!(decode_linux_dev(0), (0, 0));
    assert_eq!(decode_linux_dev((1 << 8) | 3), (1, 3));
    assert_eq!(decode_linux_dev(0xff | (1 << 20)), (0, 0x1ff));
    assert!(matches!(parse_rafs_toc_tail(&[], 100), Err(TailError::Invalid(_))));
    assert!(matches!(parse_rafs_toc_tail(&[0u8; 64], 4096), Err(TailError::NeedMoreTail(512))));
}

async fn serve_blob_http(mut sock: TcpStream, data: Arc<Vec<u8>>, hits: Arc<AtomicUsize>, mode: Arc<AtomicUsize>) {
    let (rd, mut wr) = sock.split();
    let mut reader = BufReader::new(rd);
    let mut line = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
            return;
        }
        let req = line.trim();
        if req.is_empty() {
            continue;
        }
        let is_head = req.starts_with("HEAD ");
        let mut range = None;
        loop {
            line.clear();
            if reader.read_line(&mut line).await.unwrap_or(0) == 0 || line.trim().is_empty() {
                break;
            }
            if let Some((k, v)) = line.trim().split_once(':') {
                if k.trim().eq_ignore_ascii_case("range") {
                    range = Some(v.trim().to_string());
                }
            }
        }
        hits.fetch_add(1, Ordering::AcqRel);
        match mode.load(Ordering::Acquire) {
            1 => {
                let _ = wr.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 12\r\n\r\nExpiredToken").await;
                continue;
            }
            2 => {
                let _ = wr.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n").await;
                continue;
            }
            _ => {}
        }
        let total = data.len();
        if is_head {
            let h = format!("HTTP/1.1 200 OK\r\nContent-Length: {total}\r\nAccept-Ranges: bytes\r\n\r\n");
            let _ = wr.write_all(h.as_bytes()).await;
            continue;
        }
        let (hdr, slice): (String, &[u8]) = if let Some(rh) = range.and_then(|r| r.strip_prefix("bytes=").map(str::to_string)) {
            let (a, z) = rh.split_once('-').unwrap();
            let (s, e) = if a.is_empty() {
                let n = z.parse::<usize>().unwrap().min(total);
                (total - n, total - 1)
            } else {
                let s = a.parse::<usize>().unwrap();
                let e = if z.is_empty() { total - 1 } else { z.parse::<usize>().unwrap().min(total - 1) };
                (s, e)
            };
            (
                format!("HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {s}-{e}/{total}\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\n\r\n", e - s + 1),
                &data[s..=e],
            )
        } else {
            (format!("HTTP/1.1 200 OK\r\nContent-Length: {total}\r\nAccept-Ranges: bytes\r\n\r\n"), &data)
        };
        if wr.write_all(hdr.as_bytes()).await.is_err() || wr.write_all(slice).await.is_err() {
            return;
        }
    }
}

async fn spawn_range_server(blob: Vec<u8>, mode: Arc<AtomicUsize>) -> (String, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://127.0.0.1:{}/blob.rafs", l.local_addr().unwrap().port());
    let (data, hc) = (Arc::new(blob), hits.clone());
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let (d, h, m) = (data.clone(), hc.clone(), mode.clone());
            tokio::spawn(serve_blob_http(s, d, h, m));
        }
    });
    (url, hits)
}

async fn spawn_http_mock(
    blob: Vec<u8>,
    fail_mode: Arc<AtomicUsize>,
    refresh_token: &'static str,
    fallback_blob: Vec<u8>,
) -> (String, String, String, Arc<AtomicUsize>) {
    let (pri_url, hits) = spawn_range_server(blob, fail_mode.clone()).await;
    let (fb_url, _) = spawn_range_server(fallback_blob, Arc::new(AtomicUsize::new(0))).await;
    let l_ref = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ref_url = format!("http://127.0.0.1:{}/presign/restore", l_ref.local_addr().unwrap().port());
    let fresh_url = pri_url.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l_ref.accept().await {
            let (fu, fm) = (fresh_url.clone(), fail_mode.clone());
            tokio::spawn(async move {
                let (rd, mut wr) = s.split();
                let mut reader = BufReader::new(rd);
                let (mut line, mut tok_ok) = (String::new(), false);
                loop {
                    line.clear();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 { return; }
                    let tr = line.trim();
                    if tr.is_empty() { break; }
                    if let Some((k, v)) = tr.split_once(':') {
                        if k.eq_ignore_ascii_case("x-sbx-snapshot-token") && v.trim() == refresh_token {
                            tok_ok = true;
                        }
                    }
                }
                if tok_ok {
                    fm.store(0, Ordering::Release);
                    let body = serde_json::json!({ "cacheUrl": fu, "s3Url": fu }).to_string();
                    let hdr = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len());
                    let _ = wr.write_all(hdr.as_bytes()).await;
                } else {
                    let _ = wr.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n").await;
                }
            });
        }
    });
    (pri_url, fb_url, ref_url, hits)
}

async fn mount_vfs_from_cfg(part: &str, cfg: LayerConfig) -> (NfsVfs, u32, Vec<crate::rafs::PrefetchSpan>) {
    let mut map = HashMap::new();
    map.insert(part.into(), cfg);
    let reg = LayerRegistry::new(map, None).unwrap();
    let (boot_b, bm_opt, _, _) = reg.extract_boot(part, 0).await.unwrap();
    let mut img = RafsImage::from_boot(boot_b, bm_opt).unwrap();
    for (bidx, bd) in img.missing_blob_metas() {
        let ci_len = bd.ci_compressed_size as usize;
        let raw = reg.fetch_exact_range(part, bd.ci_offset, ci_len + rafs::BLOB_CCT_HEADER_SIZE).await.unwrap();
        img.set_blob_meta(bidx, crate::rafs::decompress_blob_meta(&raw[..ci_len], &raw[ci_len..], &bd).unwrap()).unwrap();
    }
    let spans = img.collect_boot_hot_spans(4 << 20, 2 << 20, 64 << 10, 4);
    let vfs = NfsVfs::new(ChunkFetcher::new(reg, 16), false);
    let lid = vfs.mount_part(part.into(), format!("/tmp/fake-{part}"), img, Some(0)) as u32;
    (vfs, lid, spans)
}

struct TestRpc {
    sock: TcpStream,
    xid: u32,
}
impl TestRpc {
    async fn call(&mut self, prog: u32, proc_num: u32, args: &[u8]) -> Vec<u8> {
        self.xid += 1;
        let mut buf = Vec::with_capacity(40 + args.len());
        for v in [self.xid, 0, 2, prog, 3, proc_num, 0, 0, 0, 0] {
            put_u32(&mut buf, v);
        }
        buf.extend_from_slice(args);
        self.sock.write_all(&(0x8000_0000u32 | (buf.len() as u32)).to_be_bytes()).await.unwrap();
        self.sock.write_all(&buf).await.unwrap();
        let mut rh = [0u8; 4];
        self.sock.read_exact(&mut rh).await.unwrap();
        let mut rec = vec![0u8; (u32::from_be_bytes(rh) & 0x7fff_ffff) as usize];
        self.sock.read_exact(&mut rec).await.unwrap();
        rec
    }

    fn rd(rec: &[u8]) -> XdrReader<'_> {
        let mut r = XdrReader::new(rec);
        let _ = r.take::<24>().unwrap();
        r
    }

    async fn mnt(&mut self, path: &[u8]) -> Vec<u8> {
        let mut a = Vec::new();
        put_opaque(&mut a, path);
        let rec = self.call(100_005, 1, &a).await;
        let mut r = Self::rd(&rec);
        assert_eq!(r.u32().unwrap(), 0);
        r.opaque().unwrap().to_vec()
    }

    async fn lookup_raw(&mut self, dir_fh: &[u8], name: &[u8]) -> (Vec<u8>, u32) {
        let mut a = Vec::new();
        put_opaque(&mut a, dir_fh);
        put_opaque(&mut a, name);
        let rec = self.call(100_003, 3, &a).await;
        let mut r = Self::rd(&rec);
        assert_eq!(r.u32().unwrap(), 0);
        let fh = r.opaque().unwrap().to_vec();
        assert_eq!(r.u32().unwrap(), 1);
        let ftype = r.u32().unwrap();
        (fh, ftype)
    }

    async fn read(&mut self, fh: &[u8], offset: u64, len: u32) -> (u32, Vec<u8>, u32) {
        let mut a = Vec::new();
        put_opaque(&mut a, fh);
        put_u64(&mut a, offset);
        put_u32(&mut a, len);
        let rec = self.call(100_003, 6, &a).await;
        let mut r = Self::rd(&rec);
        let status = r.u32().unwrap();
        if status != 0 {
            return (status, Vec::new(), 0);
        }
        assert_eq!(r.u32().unwrap(), 1);
        r.take::<84>().unwrap();
        let cnt = r.u32().unwrap();
        let eof = r.u32().unwrap();
        let bytes = r.opaque().unwrap().to_vec();
        assert_eq!(cnt as usize, bytes.len());
        (0, bytes, eof)
    }
}

#[test]
fn test_rafs_nfs_full_end_to_end() {
    let tmp = TempDir::new("sbx-nfs-test");
    let (base_src, ovl_src) = (tmp.join("base_src"), tmp.join("ovl_src"));
    for d in ["hd", "opq", "many"] { std::fs::create_dir_all(base_src.join(d)).unwrap(); }
    std::fs::create_dir_all(ovl_src.join("opq")).unwrap();

    let large_data = det_bytes(0x55aa_1234_u64, 420 * 1024);
    std::fs::write(base_src.join("!first.txt"), b"bang-first\n").unwrap();
    std::fs::write(base_src.join("empty.txt"), b"").unwrap();
    std::fs::write(base_src.join("run.sh"), b"#!/bin/sh\necho ok\n").unwrap();
    std::fs::set_permissions(base_src.join("run.sh"), std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(base_src.join("data.txt"), b"plain-data").unwrap();
    std::fs::write(base_src.join("large.bin"), &large_data).unwrap();
    std::os::unix::fs::symlink("data.txt", base_src.join("sym.link")).unwrap();
    std::fs::hard_link(base_src.join("data.txt"), base_src.join("hard_b")).unwrap();
    std::fs::write(base_src.join("hd/a"), b"same-inode").unwrap();
    std::fs::hard_link(base_src.join("hd/a"), base_src.join("hd/b")).unwrap();
    std::fs::write(base_src.join("opq/old_a.txt"), b"old-a").unwrap();
    std::fs::write(base_src.join("opq/old_b.txt"), b"old-b").unwrap();
    for k in 0..60 {
        std::fs::write(base_src.join(format!("many/file_{k:03}.txt")), format!("val-{k}")).unwrap();
    }
    let is_root = unsafe { libc::geteuid() } == 0;
    let has_base_wh = is_root && {
        let wo = CString::new(base_src.join("whiteout.txt").as_os_str().as_bytes()).unwrap();
        unsafe { libc::mknod(wo.as_ptr(), libc::S_IFCHR | 0o600, libc::makedev(0, 0)) == 0 }
    };
    let base_rafs = tmp.join("base.rafs");
    pack_dir(&base_src, &base_rafs, CompAlgo::Zstd);
    let base_bytes = std::fs::read(&base_rafs).unwrap();

    std::fs::write(ovl_src.join("opq/new_only.txt"), b"new-only").unwrap();
    std::fs::write(ovl_src.join("compressed.bin"), vec![b'Z'; 8192]).unwrap();
    let has_ovl_opaq = is_root && {
        let (p, k) = (CString::new(ovl_src.join("opq").as_os_str().as_bytes()).unwrap(), CString::new("trusted.overlay.opaque").unwrap());
        unsafe { sys_lsetxattr(&p, &k, b"y") == 0 }
    };
    let ovl_rafs = tmp.join("overlay.rafs");
    pack_dir(&ovl_src, &ovl_rafs, CompAlgo::Zstd);
    let ovl_bytes = std::fs::read(&ovl_rafs).unwrap();
    let tok_file = tmp.join("refresh.tok");
    std::fs::write(&tok_file, "secret-tok-123\n").unwrap();

    mt_rt().block_on(async {
        let mut corrupt_bytes = ovl_bytes.clone();
        corrupt_bytes[2] ^= 0xff;
        corrupt_bytes[12] ^= 0xff;

        let base_fail = Arc::new(AtomicUsize::new(0));
        let (base_pri, base_fb, base_ref, base_hits) =
            spawn_http_mock(base_bytes.clone(), base_fail.clone(), "secret-tok-123", base_bytes.clone()).await;
        let (ovl_pri, ovl_fb, _, _) =
            spawn_http_mock(vec![], Arc::new(AtomicUsize::new(2)), "secret-tok-123", ovl_bytes.clone()).await;

        let ctrl_sock = tmp.join("ctrl.sock").to_string_lossy().into_owned();
        let port_file = tmp.join("proxy.port").to_string_lossy().into_owned();
        let args = DaemonArgs {
            control_sock: ctrl_sock.clone(),
            config_fd: -1,
            port_file: port_file.clone(),
            pid_file: tmp.join("daemon.pid").to_string_lossy().into_owned(),
            no_mount: true,
            ..Default::default()
        };
        let mut init_cfg = HashMap::new();
        init_cfg.insert("base".into(), LayerConfig {
            url: base_pri.clone(), fallback_url: base_fb.clone(), refresh_url: base_ref.clone(),
            refresh_token_file: tok_file.to_string_lossy().into_owned(), size_bytes: base_bytes.len() as u64,
            prefer_pull_through: true, ..Default::default()
        });
        tokio::spawn(async move { let _ = run_daemon_async(args, init_cfg, None).await; });
        for _ in 0..100 {
            if Path::new(&ctrl_sock).exists() && Path::new(&port_file).exists() { break; }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }

        async fn unix_http(sock_path: &str, method: &str, path: &str, body: &str) -> (u16, serde_json::Value) {
            let mut u = UnixStream::connect(sock_path).await.unwrap();
            let req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len());
            u.write_all(req.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            u.read_to_end(&mut resp).await.unwrap();
            let txt = String::from_utf8(resp).unwrap();
            let (hdrs, b) = txt.split_once("\r\n\r\n").unwrap();
            (hdrs.lines().next().unwrap().split_whitespace().nth(1).unwrap().parse().unwrap(), serde_json::from_str(b).unwrap())
        }

        let (st, health) = unix_http(&ctrl_sock, "GET", "/health", "").await;
        assert_eq!(st, 200);
        assert_eq!(health["mode"], "nfs");
        let nfs_port = health["nfsPort"].as_u64().unwrap() as u16;

        let mbody = serde_json::json!({
            "keep_existing": true,
            "layers": [
                { "part": "base", "mount": "/tmp/fake-base", "url": base_pri, "fallback_url": base_fb,
                  "refresh_url": base_ref, "refresh_token_file": tok_file.to_string_lossy(), "toc_hint": 65536 },
                { "part": "overlay", "mount": "/tmp/fake-ovl", "url": ovl_pri, "fallback_url": ovl_fb }
            ]
        }).to_string();
        let (mst, mres) = unix_http(&ctrl_sock, "POST", "/mount-stack", &mbody).await;
        assert_eq!(mst, 200, "mount-stack failed: {mres}");
        assert_eq!(mres["mounts"].as_array().unwrap().len(), 2);

        let sock = TcpStream::connect(("127.0.0.1", nfs_port)).await.unwrap();
        sock.set_nodelay(true).unwrap();
        let mut rpc = TestRpc { sock, xid: 0 };

        let root_fh = rpc.mnt(b"/base").await;
        let (first_fh, _) = rpc.lookup_raw(&root_fh, b"!first.txt").await;
        assert_eq!(rpc.read(&first_fh, 0, 64).await, (0, b"bang-first\n".to_vec(), 1));

        // 403 -> refresh_token -> 206 recovery + LRU 0-HTTP-hit repeat read
        base_fail.store(1, Ordering::Release);
        let (large_fh, _) = rpc.lookup_raw(&root_fh, b"large.bin").await;
        let (st, got_large, eof) = rpc.read(&large_fh, 0, large_data.len() as u32).await;
        assert_eq!((st, eof), (0, 1));
        assert_eq!(Sha256::digest(&got_large), Sha256::digest(&large_data));
        let hits_before = base_hits.load(Ordering::Acquire);
        assert_eq!(rpc.read(&large_fh, 0, large_data.len() as u32).await.0, 0);
        assert_eq!(base_hits.load(Ordering::Acquire), hits_before);

        // ACCESS execute check: run.sh -> 0x21
        let (run_fh, _) = rpc.lookup_raw(&root_fh, b"run.sh").await;
        let mut acc = Vec::new();
        put_opaque(&mut acc, &run_fh);
        put_u32(&mut acc, 0x3f);
        let rec = rpc.call(100_003, 4, &acc).await;
        let mut r = TestRpc::rd(&rec);
        assert_eq!((r.u32().unwrap(), r.u32().unwrap()), (0, 1));
        r.take::<84>().unwrap();
        assert_eq!(r.u32().unwrap(), 0x21);

        // NFSACL v3 (100227) NULL, GETACL, SETACL=30
        let r_acl_null = rpc.call(100_227, 0, &[]).await;
        assert_eq!((r_acl_null.len(), &r_acl_null[16..24]), (24, [0u8; 8].as_slice()));
        let mut getacl = Vec::new();
        put_opaque(&mut getacl, &first_fh);
        put_u32(&mut getacl, 0x000f);
        let r_acl = rpc.call(100_227, 1, &getacl).await;
        let mut r = TestRpc::rd(&r_acl);
        assert_eq!((r.u32().unwrap(), r.u32().unwrap()), (0, 1));
        r.take::<84>().unwrap();
        assert_eq!((r.u32().unwrap(), r.u32().unwrap(), r.u32().unwrap(), r.u32().unwrap(), r.u32().unwrap()), (0x000f, 0, 0, 0, 0));
        let r_setacl = rpc.call(100_227, 2, &getacl).await;
        assert_eq!(TestRpc::rd(&r_setacl).u32().unwrap(), 30);

        // Paginated READDIR on /base/many
        let (many_fh, _) = rpc.lookup_raw(&root_fh, b"many").await;
        let (mut collected, mut cookie) = (Vec::new(), 0u64);
        for _ in 0..20 {
            let mut rda = Vec::new();
            put_opaque(&mut rda, &many_fh);
            put_u64(&mut rda, cookie);
            rda.extend_from_slice(&[0u8; 8]);
            put_u32(&mut rda, 512);
            let rec = rpc.call(100_003, 16, &rda).await;
            let mut r = TestRpc::rd(&rec);
            assert_eq!(r.u32().unwrap(), 0);
            if r.u32().unwrap() == 1 { r.take::<84>().unwrap(); }
            r.take::<8>().unwrap();
            while r.u32().unwrap() == 1 {
                let _ = r.u64().unwrap();
                collected.push(String::from_utf8(r.opaque().unwrap().to_vec()).unwrap());
                cookie = r.u64().unwrap();
            }
            if r.u32().unwrap() == 1 { break; }
        }
        assert!(collected.len() >= 62 && collected.iter().any(|n| n == "file_059.txt"));

        // Hardlink pagination in READDIRPLUS (/base/hd)
        let (hd_fh, _) = rpc.lookup_raw(&root_fh, b"hd").await;
        let (mut hd_seen, mut hc) = (HashMap::new(), 0u64);
        loop {
            let mut rdp = Vec::new();
            put_opaque(&mut rdp, &hd_fh);
            put_u64(&mut rdp, hc);
            rdp.extend_from_slice(&[0u8; 8]);
            put_u32(&mut rdp, 256);
            put_u32(&mut rdp, 512);
            let rec = rpc.call(100_003, 17, &rdp).await;
            let mut r = TestRpc::rd(&rec);
            assert_eq!(r.u32().unwrap(), 0);
            if r.u32().unwrap() == 1 { r.take::<84>().unwrap(); }
            r.take::<8>().unwrap();
            while r.u32().unwrap() == 1 {
                let fid = r.u64().unwrap();
                let nm = String::from_utf8(r.opaque().unwrap().to_vec()).unwrap();
                hc = r.u64().unwrap();
                if r.u32().unwrap() == 1 { r.take::<84>().unwrap(); }
                if r.u32().unwrap() == 1 { let _ = r.opaque().unwrap(); }
                hd_seen.insert(nm, fid);
            }
            if r.u32().unwrap() == 1 { break; }
        }
        assert_eq!(hd_seen.get("a"), hd_seen.get("b"));

        if has_ovl_opaq {
            let ovl_root = rpc.mnt(b"/overlay").await;
            let (opq_fh, _) = rpc.lookup_raw(&ovl_root, b"opq").await;
            let (_wh, ftype) = rpc.lookup_raw(&opq_fh, b"old_a.txt").await;
            assert_eq!(ftype, 4);
        }

        // READLINK on sym.link
        let (sym_fh, _) = rpc.lookup_raw(&root_fh, b"sym.link").await;
        let mut rla = Vec::new();
        put_opaque(&mut rla, &sym_fh);
        let rec = rpc.call(100_003, 5, &rla).await;
        let mut r = TestRpc::rd(&rec);
        assert_eq!(r.u32().unwrap(), 0);
        if r.u32().unwrap() == 1 { r.take::<84>().unwrap(); }
        assert_eq!(r.opaque().unwrap(), b"data.txt");

        if has_base_wh {
            let (_whn, ftype) = rpc.lookup_raw(&root_fh, b"whiteout.txt").await;
            assert_eq!(ftype, 4);
        }

        // Corrupt chunk -> NFS3ERR_IO (5), WRITE -> ROFS (30), unmount -> STALE (70)
        let corrupt_path = tmp.join("corrupt.rafs");
        std::fs::write(&corrupt_path, &corrupt_bytes).unwrap();
        let bad_body = serde_json::json!({
            "keep_existing": true,
            "layers": [{"part": "badpart", "mount": "/tmp/fake-bad", "local_file": corrupt_path.to_string_lossy()}]
        }).to_string();
        assert_eq!(unix_http(&ctrl_sock, "POST", "/mount-stack", &bad_body).await.0, 200);
        let bad_root = rpc.mnt(b"/badpart").await;
        let (bad_file, _) = rpc.lookup_raw(&bad_root, b"compressed.bin").await;
        assert_eq!(rpc.read(&bad_file, 0, 32).await.0, 5);

        let mut wa = Vec::new();
        put_opaque(&mut wa, &first_fh);
        put_u64(&mut wa, 0);
        put_u32(&mut wa, 1);
        put_u32(&mut wa, 0);
        put_opaque(&mut wa, b"x");
        let wrec = rpc.call(100_003, 7, &wa).await;
        assert_eq!(TestRpc::rd(&wrec).u32().unwrap(), 30);

        assert_eq!(unix_http(&ctrl_sock, "POST", "/unmount-part", r#"{"part":"base"}"#).await.0, 200);
        let mut ga = Vec::new();
        put_opaque(&mut ga, &first_fh);
        let grec = rpc.call(100_003, 1, &ga).await;
        assert_eq!(TestRpc::rd(&grec).u32().unwrap(), 70);
        assert_eq!(unix_http(&ctrl_sock, "POST", "/shutdown", "{}").await.0, 200);
    });
}

#[test]
fn test_rafs_nfs_multi_batch_reads() {
    let tmp = TempDir::new("sbx-nfs-multibatch");
    let mb_src = tmp.join("mb_src");
    std::fs::create_dir_all(&mb_src).unwrap();
    let expected = |i: usize| det_bytes((i as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15), 8192);
    for i in 0..300 {
        std::fs::write(mb_src.join(format!("f_{i:04}.bin")), expected(i)).unwrap();
    }
    let mb_rafs = tmp.join("multibatch.rafs");
    pack_dir(&mb_src, &mb_rafs, CompAlgo::Zstd);

    mt_rt().block_on(async {
        let (vfs, _, _) = mount_vfs_from_cfg("mb", LayerConfig { local_file: mb_rafs.to_string_lossy().into_owned(), ..Default::default() }).await;
        let root_fid = vfs.path_to_fid(b"/mb").unwrap();
        for idx in [0usize, 20, 150, 299] {
            let fid = vfs.lookup(root_fid, format!("f_{idx:04}.bin").as_bytes()).unwrap();
            let (data, eof) = vfs.read(fid, 0, 8192).await.unwrap();
            assert!(eof && data == expected(idx));
        }
    });
}

/// What a server does with a GET for more than one block, which only the read-ahead sends.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Joined {
    Answer,
    Status503,
    CutOff,
    WrongBytes,
    WrongRange,
    WholeObject,
    Hang,
    /// After two seconds and a half: slow, but in time.
    Late,
}

/// Serves `blob` by ranges and notes the size of each one asked for.
async fn spawn_joined_server(blob: Arc<Vec<u8>>, joined: Joined) -> (String, Arc<std::sync::Mutex<Vec<usize>>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://127.0.0.1:{}/blob.rafs", l.local_addr().unwrap().port());
    let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = asked.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let (blob, log) = (blob.clone(), log.clone());
            tokio::spawn(async move {
                let (rd, mut wr) = s.split();
                let mut lines = BufReader::new(rd).lines();
                // The index at the end of the pack, which the mount asks for, is always answered.
                let (mut range, mut index) = (None, false);
                while let Ok(Some(line)) = lines.next_line().await {
                    if let Some(r) = line.to_ascii_lowercase().strip_prefix("range: bytes=") {
                        let (a, z) = r.split_once('-').unwrap();
                        index = a.is_empty();
                        range = Some(if index {
                            (blob.len() - z.parse::<usize>().unwrap().min(blob.len()), blob.len() - 1)
                        } else {
                            (a.parse().unwrap(), z.parse::<usize>().unwrap().min(blob.len() - 1))
                        });
                    }
                    if !line.is_empty() { continue; }
                    let (a, z) = range.take().unwrap();
                    log.lock().unwrap().push(z - a + 1);
                    let how = if !index && z - a + 1 > 140 * 1024 { joined } else { Joined::Answer };
                    let mut body = blob[a..=z].to_vec();
                    let (mut status, mut first, mut sent) = ("206 Partial Content", a, body.len());
                    match how {
                        Joined::Answer => {}
                        Joined::Status503 => { status = "503 Slow Down"; body.clear(); sent = 0; }
                        Joined::CutOff => sent /= 2,
                        Joined::WrongBytes => body.fill(0),
                        Joined::WrongRange => first += 1,
                        Joined::WholeObject => { status = "200 OK"; body = blob.to_vec(); sent = body.len(); }
                        Joined::Late => tokio::time::sleep(std::time::Duration::from_millis(2500)).await,
                        Joined::Hang => { tokio::time::sleep(std::time::Duration::from_secs(60)).await; return; }
                    }
                    let cr = if status.starts_with("206") { format!("Content-Range: bytes {first}-{}/{}\r\n", first + z - a, blob.len()) } else { String::new() };
                    let head = format!("HTTP/1.1 {status}\r\n{cr}Content-Length: {}\r\n\r\n", body.len());
                    if wr.write_all(head.as_bytes()).await.is_err() || wr.write_all(&body[..sent]).await.is_err() || sent < body.len() { return; }
                }
            });
        }
    });
    (url, asked)
}

/// One big file and many small ones, packed: (what the files hold, the pack). Every `compress_each`th block of
/// the big one compresses; the others are stored as they are, and only their length can be checked.
fn read_ahead_pack(tmp: &Path, compress_each: u64) -> (HashMap<String, Vec<u8>>, Arc<Vec<u8>>) {
    let src = tmp.join("src");
    std::fs::create_dir_all(&src).unwrap();
    let mut files = HashMap::new();
    let big: Vec<u8> = (0..96u64).flat_map(|i| { let mut b = det_bytes(i + 1, 128 * 1024); if i % compress_each == 0 { b[90_000..].fill(i as u8); } b }).collect();
    files.insert("big.bin".to_string(), big[..big.len() - 777].to_vec());
    for i in 0..60u64 { files.insert(format!("s{i:02}.txt"), det_bytes(1000 + i, 700 * (i as usize + 1))); }
    for (n, d) in &files { std::fs::write(src.join(n), d).unwrap(); }
    pack_dir(&src, &tmp.join("p.rafs"), CompAlgo::Lz4Block);
    (files, Arc::new(std::fs::read(tmp.join("p.rafs")).unwrap()))
}

async fn mount_url(url: String, read_ahead: bool) -> NfsVfs {
    let mut map = HashMap::new();
    map.insert("p".to_string(), LayerConfig { url, ..Default::default() });
    let reg = LayerRegistry::new(map, None).unwrap();
    let (boot, meta, _, _) = reg.extract_boot("p", 0).await.unwrap();
    let mut img = RafsImage::from_boot(boot, meta).unwrap();
    for (i, bd) in img.missing_blob_metas() {
        let n = bd.ci_compressed_size as usize;
        let raw = reg.fetch_exact_range("p", bd.ci_offset, n + rafs::BLOB_CCT_HEADER_SIZE).await.unwrap();
        img.set_blob_meta(i, crate::rafs::decompress_blob_meta(&raw[..n], &raw[n..], &bd).unwrap()).unwrap();
    }
    let f = ChunkFetcher::new(reg, 64);
    let vfs = NfsVfs::new(if read_ahead { f } else { f.without_read_ahead() }, false);
    vfs.mount_part("p".into(), "/tmp/fake-p".into(), img, Some(0));
    vfs
}

/// `big.bin` as the kernel reads it: 128 KB each, two at once.
async fn read_big(vfs: &NfsVfs) -> Vec<u8> {
    let (fid, mut out, mut off) = (vfs.path_to_fid(b"/p/big.bin").unwrap(), Vec::new(), 0u64);
    loop {
        let (b, a) = tokio::join!(vfs.read(fid, off + (128 << 10), 128 << 10), vfs.read(fid, off, 128 << 10));
        let ((a, _), (b, eof)) = (a.unwrap(), b.unwrap());
        out.extend(a);
        out.extend(b);
        off += 256 << 10;
        if eof { return out; }
    }
}

#[test]
fn a_file_read_in_a_row_is_fetched_ahead_in_joined_blocks() {
    let tmp = TempDir::new("sbx-nfs-ahead");
    let (files, blob) = read_ahead_pack(&tmp, 3);
    mt_rt().block_on(async {
        let mut gets = Vec::new();
        for ahead in [false, true] {
            let (url, asked) = spawn_joined_server(blob.clone(), Joined::Answer).await;
            let vfs = mount_url(url, ahead).await;
            asked.lock().unwrap().clear();
            assert!(read_big(&vfs).await == files["big.bin"]);
            let a = asked.lock().unwrap().clone();
            gets.push((a.len(), a.iter().sum::<usize>()));
        }
        assert_eq!(gets[0].0, 96);
        assert!(gets[1].0 <= 32, "GETs: {gets:?}");
        // Each block is fetched once, and nothing but the file.
        assert_eq!(gets[0].1, gets[1].1);
    });
}

#[test]
fn read_ahead_that_fails_leaves_every_read_as_it_was() {
    let tmp = TempDir::new("sbx-nfs-ahead-bad");
    let (files, blob) = read_ahead_pack(&tmp, 1);
    mt_rt().block_on(async {
        for how in [Joined::Status503, Joined::CutOff, Joined::WrongBytes, Joined::WrongRange, Joined::WholeObject, Joined::Hang] {
            let (url, asked) = spawn_joined_server(blob.clone(), how).await;
            let vfs = mount_url(url, true).await;
            asked.lock().unwrap().clear();
            let t0 = std::time::Instant::now();
            assert!(read_big(&vfs).await == files["big.bin"], "{how:?}");
            assert!(t0.elapsed().as_secs() < 8, "{how:?}: {:?}", t0.elapsed());
            // It stops after the first that failed, and those that were on their way with it.
            let joined = asked.lock().unwrap().iter().filter(|&&n| n > 140 * 1024).count();
            assert!((1..=8).contains(&joined), "{how:?}: {joined} joined GETs");
        }
    });
}

#[test]
fn reads_all_over_give_the_same_bytes_with_and_without_read_ahead() {
    let tmp = TempDir::new("sbx-nfs-ahead-same");
    let (files, blob) = read_ahead_pack(&tmp, 3);
    let mut names: Vec<&String> = files.keys().collect();
    names.sort();
    mt_rt().block_on(async {
        let (url_a, asked_a) = spawn_joined_server(blob.clone(), Joined::Answer).await;
        let (url_b, asked_b) = spawn_joined_server(blob.clone(), Joined::Answer).await;
        let (a, b) = (mount_url(url_a, false).await, mount_url(url_b, true).await);
        asked_a.lock().unwrap().clear();
        asked_b.lock().unwrap().clear();
        // Small reads all over the big file, as a database does them: not one byte more is fetched. Then
        // whole small files in between.
        let rnd = |i: u64, n: u64| u64::from_le_bytes(det_bytes(i * 7919 + 13, 8)[..].try_into().unwrap()) % n;
        for i in 0..5000u64 {
            let name = if i > 300 && i % 4 == 0 { names[rnd(i, names.len() as u64) as usize] } else { "big.bin" };
            let want = &files[name];
            let (off, len) = if name == "big.bin" { (rnd(i + 9000, want.len() as u64) & !4095, 4096) } else { (0, 128 << 10) };
            let path = format!("/p/{name}");
            let (ra, rb) = (a.read(a.path_to_fid(path.as_bytes()).unwrap(), off, len).await.unwrap(), b.read(b.path_to_fid(path.as_bytes()).unwrap(), off, len).await.unwrap());
            assert!(ra == rb && ra.0 == want[off as usize..(off as usize + len as usize).min(want.len())]);
            if i == 300 {
                assert_eq!(*asked_a.lock().unwrap(), *asked_b.lock().unwrap());
            }
        }
        // Reads of any size and place, eight at once.
        let mut js = tokio::task::JoinSet::new();
        for w in 0..8u64 {
            let (b, want) = (b.clone(), files["big.bin"].clone());
            js.spawn(async move {
                let fid = b.path_to_fid(b"/p/big.bin").unwrap();
                let mut off = 0u64;
                for i in 0..500u64 {
                    if rnd(w * 1000 + i, 5) == 0 { off = rnd(w * 1000 + i + 50_000, want.len() as u64); }
                    let len = 1 + rnd(w * 1000 + i + 90_000, 300_000);
                    let (got, _) = b.read(fid, off, len as u32).await.unwrap();
                    assert!(got == want[off as usize..(off + len).min(want.len() as u64) as usize]);
                    off = (off + len) % want.len() as u64;
                }
            });
        }
        while let Some(r) = js.join_next().await { r.unwrap(); }
    });
}

#[test]
fn how_far_ahead_goes_by_what_was_read_in_a_row() {
    const KB: u64 = 1024;
    const MB: u64 = 1024 * KB;
    let now = std::time::Instant::now();
    let mut ra = crate::fetcher::ReadAhead::in_files();
    // Never more ahead than was read before, 8 MB at most, no part twice, and to the end of the file.
    let (size, mut done) = (64 * MB + 5, 0u64);
    for i in 0..513u64 {
        let end = ((i + 1) * 128 * KB).min(size);
        if let Some((from, to)) = ra.on_read((1, 7), i * 128 * KB, end, size, now) {
            assert!(i > 0 && from >= done && from >= end && to > from);
            assert!(to - end <= end.min(8 * MB), "read {end}, ahead to {to}");
            done = to;
        }
    }
    assert_eq!(done, size);
    // A slow line halves it, down to 256 KB; one GET that failed stops it for ten seconds.
    let secs = std::time::Duration::from_secs;
    let after = |ra: &mut crate::fetcher::ReadAhead, nid: u64, at| {
        ra.on_read((3, nid), 0, 20 * MB, 900 * MB, at).map(|(from, to)| to - from)
    };
    assert_eq!(after(&mut ra, 1, now), Some(8 * MB));
    ra.on_fetched(true, secs(2), now);
    assert_eq!(after(&mut ra, 2, now), Some(4 * MB));
    for _ in 0..9 { ra.on_fetched(true, secs(2), now); }
    assert_eq!(after(&mut ra, 3, now), Some(256 * KB));
    ra.on_fetched(true, secs(0), now);
    assert_eq!(after(&mut ra, 4, now), Some(512 * KB));
    ra.on_fetched(false, secs(0), now);
    assert_eq!(after(&mut ra, 5, now + secs(9)), None);
    assert_eq!(after(&mut ra, 6, now + secs(10)), Some(256 * KB));
    let now = now + secs(10);
    // Jumps never start it, nor does a file that is over before it would.
    for i in 0..2000u64 {
        let off = (i * 7919 % 16000) * 4 * KB;
        assert_eq!(ra.on_read((1, 8), off, off + 4 * KB, 64 * MB, now), None);
        assert_eq!(ra.on_read((2, i), 0, 128 * KB, 200 * KB, now), None);
    }
}

#[test]
fn a_tree_of_small_files_is_fetched_ahead_too() {
    let tmp = TempDir::new("sbx-nfs-ahead-tree");
    let src = tmp.join("src");
    let mut files = Vec::new();
    // Files that share blocks and files with a block of their own: these lie apart in the pack.
    for i in 0..600u64 {
        let name = format!("d{:02}/f{i:03}", i / 20);
        let data = det_bytes(i + 1, if i % 9 == 0 { 100_000 } else { 9_000 });
        std::fs::create_dir_all(src.join(&name).parent().unwrap()).unwrap();
        std::fs::write(src.join(&name), &data).unwrap();
        files.push((name, data));
    }
    pack_dir(&src, &tmp.join("p.rafs"), CompAlgo::Lz4Block);
    let blob = Arc::new(std::fs::read(tmp.join("p.rafs")).unwrap());
    mt_rt().block_on(async {
        // The whole tree in order, and the first third of it.
        for (part, extra) in [(files.len(), 0), (files.len() / 3, 2 << 20)] {
            let mut gets = Vec::new();
            for ahead in [false, true] {
                let (url, asked) = spawn_joined_server(blob.clone(), Joined::Answer).await;
                let vfs = mount_url(url, ahead).await;
                asked.lock().unwrap().clear();
                for (name, data) in &files[..part] {
                    let fid = vfs.path_to_fid(format!("/p/{name}").as_bytes()).unwrap();
                    assert!(vfs.read(fid, 0, 128 << 10).await.unwrap().0 == *data);
                }
                let a = asked.lock().unwrap().clone();
                gets.push((a.len(), a.iter().sum::<usize>()));
            }
            // Without a delay on the line the reader may get to some blocks first.
            let most = if extra == 0 { gets[0].0 / 2 } else { gets[0].0 * 3 / 4 };
            assert!(gets[1].0 <= most, "GETs: {gets:?}");
            // What nobody read is at most 1 MB for each of the two places in the pack.
            assert!(gets[1].1 <= gets[0].1 + extra, "bytes: {gets:?}");
        }
    });
}

#[test]
fn scans_that_start_again_while_gets_are_slow_queue_nothing() {
    let tmp = TempDir::new("sbx-nfs-ahead-queue");
    let src = tmp.join("src");
    std::fs::create_dir_all(&src).unwrap();
    // More files than are followed at once: each turn starts its run again.
    let data: Vec<Vec<u8>> = (0..8u64).map(|i| det_bytes(i + 1, 2 << 20)).collect();
    for (i, d) in data.iter().enumerate() { std::fs::write(src.join(format!("f{i}")), d).unwrap(); }
    pack_dir(&src, &tmp.join("p.rafs"), CompAlgo::Lz4Block);
    let blob = Arc::new(std::fs::read(tmp.join("p.rafs")).unwrap());
    let rt = mt_rt();
    let metrics = rt.metrics();
    rt.block_on(async {
        let (url, _) = spawn_joined_server(blob, Joined::Late).await;
        let vfs = mount_url(url, true).await;
        let fids: Vec<u64> = (0..8).map(|i| vfs.path_to_fid(format!("/p/f{i}").as_bytes()).unwrap()).collect();
        let mut most = 0;
        for _ in 0..300 {
            for (fid, d) in fids.iter().zip(&data) {
                for off in [0usize, 128 << 10] {
                    assert!(vfs.read(*fid, off as u64, 128 << 10).await.unwrap().0 == d[off..off + (128 << 10)]);
                }
            }
            most = most.max(metrics.num_alive_tasks());
        }
        // Eight GETs, their connections at either end, and the server.
        assert!(most <= 60, "{most} tasks");
    });
}

#[test]
fn test_is_cluster_local_http_and_connect_retry() {
    use crate::fetcher::is_cluster_local_http;
    for u in [
        "http://127.0.0.1:8081/blobs/a", "http://localhost:8080/x", "http://[::1]:8081/x",
        "http://10.77.2.128:8081/blobs/a", "http://172.16.0.1:8081/blobs/a", "http://172.20.38.232:8081/blobs/a",
        "http://172.31.255.254/blobs/a", "http://192.168.1.50:8081/blobs/a", "http://169.254.169.254/latest",
    ] { assert!(is_cluster_local_http(u), "{u}"); }
    for u in [
        "https://127.0.0.1:8081/blobs/a", "https://s3.us-west-2.amazonaws.com/bucket/key",
        "http://172.15.255.1:8081/x", "http://172.32.0.1:8081/x", "http://8.8.8.8/x", "http://example.com/blobs/a",
    ] { assert!(!is_cluster_local_http(u), "{u}"); }

    mt_rt().block_on(async {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = listener.local_addr().unwrap().port();
        drop(listener);
        let mut cfg = HashMap::new();
        cfg.insert("closed".into(), LayerConfig { url: format!("http://127.0.0.1:{closed_port}/blobs/missing"), ..Default::default() });
        let reg = LayerRegistry::new(cfg, None).unwrap();
        let t0 = std::time::Instant::now();
        let err = reg.fetch_range_raw("closed", Some("bytes=0-15")).await.unwrap_err();
        assert!(err.contains("HTTP error"), "unexpected err: {err}");
        assert!(t0.elapsed() < std::time::Duration::from_secs(2));
    });
}

#[test]
fn test_rust_pack_end_to_end() {
    let tmp = TempDir::new("sbx-rust-pack");
    let src = tmp.join("src");
    for d in ["srv/hl", "srv/many", "srv/opaq", "tmp", "var/cache/apt/archives"] {
        std::fs::create_dir_all(src.join(d)).unwrap();
    }
    std::fs::write(src.join("tmp/skip.txt"), b"throwaway").unwrap();
    std::fs::write(src.join("var/cache/apt/archives/p.deb"), b"deb").unwrap();
    let _sock = std::os::unix::net::UnixListener::bind(src.join("srv/live.sock")).unwrap();

    for i in 0..20 {
        let d = src.join(format!("srv/pkg-{i:02}"));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join(format!("mod_{i:02}.ts")), format!("export const ID = {i};\n").repeat(30)).unwrap();
    }
    for i in 0..220 {
        std::fs::write(src.join(format!("srv/many/entry_{i:03}_long_filename_padding.txt")), format!("val-{i}\n")).unwrap();
    }
    let big_comp: Vec<u8> = (0..300 * 1024).map(|i| ((i / 64) & 0xff) as u8).collect();
    let rand_buf = det_bytes(0x1234_5678_9abc_def0, 180 * 1024);
    std::fs::write(src.join("srv/big_comp.bin"), &big_comp).unwrap();
    std::fs::write(src.join("srv/rand.bin"), &rand_buf).unwrap();
    std::fs::write(src.join("srv/empty.txt"), b"").unwrap();
    std::fs::write(src.join("srv/hl/a.txt"), b"hardlink-data\n").unwrap();
    std::fs::hard_link(src.join("srv/hl/a.txt"), src.join("srv/hl/b.txt")).unwrap();
    std::os::unix::fs::symlink("a.txt", src.join("srv/hl/link.lnk")).unwrap();

    let is_root = unsafe { libc::geteuid() } == 0;
    let set_xa = |p: &Path, k: &str, v: &[u8]| unsafe {
        sys_lsetxattr(&CString::new(p.as_os_str().as_bytes()).unwrap(), &CString::new(k).unwrap(), v)
    };
    set_xa(&src.join("srv/hl/a.txt"), "user.kept", b"ok");
    let has_whiteout = is_root && {
        let wo = CString::new(src.join("srv/whiteout.txt").as_os_str().as_bytes()).unwrap();
        set_xa(&src.join("srv/opaq"), "trusted.overlay.opaque", b"y");
        set_xa(&src.join("srv/hl/a.txt"), "trusted.overlay.origin", b"\x00\xfb\x01\x01\n\x12\x34");
        set_xa(&src.join("srv/hl/a.txt"), "security.selinux", b"system_u:object_r:data_t:s0");
        unsafe { libc::mknod(wo.as_ptr(), libc::S_IFCHR | 0o600, libc::makedev(0, 0)) == 0 }
    };

    for comp in [CompAlgo::Lz4Block, CompAlgo::Zstd, CompAlgo::None] {
        let tag = comp.as_str();
        let (out_rafs, meta_out) = (tmp.join(format!("pack_{tag}.rafs")), tmp.join(format!("meta_{tag}.json")));
        run_pack(PackArgs {
            src: src.to_string_lossy().into_owned(),
            output: out_rafs.to_string_lossy().into_owned(),
            prefix: if comp == CompAlgo::Lz4Block { "work/repo".into() } else { String::new() },
            compressor: comp,
            threads: 4,
            exclude_throwaway: true,
            live: true,
            meta_out: meta_out.to_string_lossy().into_owned(),
            ..Default::default()
        }).unwrap();
        let meta_json: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&meta_out).unwrap()).unwrap();
        assert_eq!(meta_json["format"], "rafs");
        assert!(meta_json["tocFetchHintBytes"].as_u64().unwrap() > meta_json["tocSizeBytes"].as_u64().unwrap());
        let b = std::fs::read(&out_rafs).unwrap();
        let toc = parse_rafs_toc_tail(&b[b.len().saturating_sub(65536)..], b.len() as u64).unwrap();
        assert!(toc.entries.contains_key("image.boot") && toc.entries.contains_key("blob.meta"));
    }

    let empty_dir = tmp.join("empty_dir");
    std::fs::create_dir_all(&empty_dir).unwrap();
    run_pack(PackArgs {
        src: empty_dir.to_string_lossy().into_owned(),
        output: tmp.join("empty.rafs").to_string_lossy().into_owned(),
        exclude_throwaway: true,
        ..Default::default()
    }).unwrap();

    let lz4_bytes = std::fs::read(tmp.join("pack_lz4_block.rafs")).unwrap();
    mt_rt().block_on(async {
        let (url, hits) = spawn_range_server(lz4_bytes, Arc::new(AtomicUsize::new(0))).await;
        let (vfs, _, _) = mount_vfs_from_cfg("rp", LayerConfig { url, ..Default::default() }).await;
        let repo_fid = vfs.path_to_fid(b"/rp/work/repo").unwrap();
        let srv_fid = vfs.lookup(repo_fid, b"srv").unwrap();
        assert!(vfs.lookup(vfs.lookup(repo_fid, b"tmp").unwrap(), b"skip.txt").is_err());
        assert!(vfs.lookup(srv_fid, b"live.sock").is_err());

        let many_fid = vfs.lookup(srv_fid, b"many").unwrap();
        for idx in [0, 77, 219] {
            let efid = vfs.lookup(many_fid, format!("entry_{idx:03}_long_filename_padding.txt").as_bytes()).unwrap();
            assert_eq!(vfs.read(efid, 0, 64).await.unwrap().0, format!("val-{idx}\n").as_bytes());
        }
        assert_eq!(vfs.getattr(vfs.lookup(srv_fid, b"empty.txt").unwrap()).unwrap().size, 0);
        let hl = vfs.lookup(srv_fid, b"hl").unwrap();
        let (af, bf) = (vfs.lookup(hl, b"a.txt").unwrap(), vfs.lookup(hl, b"b.txt").unwrap());
        assert_eq!(vfs.getattr(af).unwrap().fileid, vfs.getattr(bf).unwrap().fileid);
        assert_eq!(vfs.read(af, 0, 64).await.unwrap().0, b"hardlink-data\n");
        assert_eq!(vfs.readlink(vfs.lookup(hl, b"link.lnk").unwrap()).unwrap(), b"a.txt");
        if has_whiteout {
            let wa = vfs.getattr(vfs.lookup(srv_fid, b"whiteout.txt").unwrap()).unwrap();
            assert_eq!((wa.rdev_major, wa.rdev_minor), (0, 0));
        }
        if is_root {
            let (entries, eof) = vfs.readdir(vfs.lookup(srv_fid, b"opaq").unwrap(), 0, 64, false).unwrap();
            assert!(eof && entries.len() == 2);
        }

        hits.store(0, Ordering::Relaxed);
        for i in 0..20 {
            let pd = vfs.lookup(srv_fid, format!("pkg-{i:02}").as_bytes()).unwrap();
            let mf = vfs.lookup(pd, format!("mod_{i:02}.ts").as_bytes()).unwrap();
            assert_eq!(vfs.read(mf, 0, 4096).await.unwrap().0, format!("export const ID = {i};\n").repeat(30).as_bytes());
        }
        assert!(hits.load(Ordering::Relaxed) <= 2);

        let bf = vfs.lookup(srv_fid, b"big_comp.bin").unwrap();
        let (b1, _) = vfs.read(bf, 0, 150 * 1024).await.unwrap();
        let (b2, eof) = vfs.read(bf, 150 * 1024, 150 * 1024).await.unwrap();
        assert!(eof && [b1, b2].concat() == big_comp);

        let rf = vfs.lookup(srv_fid, b"rand.bin").unwrap();
        let (r1, _) = vfs.read(rf, 0, 131_072).await.unwrap();
        let (r2, _) = vfs.read(rf, 131_072, 131_072).await.unwrap();
        assert_eq!([r1, r2].concat(), rand_buf);
    });
}

#[test]
fn test_pack_boot_hot_tier0_and_prefetch() {
    let tmp = TempDir::new("sbx-tier0-test");
    let src = tmp.join("src");
    for d in ["etc/ssl/certs", "root/.t3/userdata", "var/log", "work/repo"] {
        std::fs::create_dir_all(src.join(d)).unwrap();
    }
    let passwd_data = b"root:x:0:0:root:/root:/bin/bash\n".repeat(32);
    let ca_data = det_bytes(0x1111, 200 * 1024);
    let db_data = det_bytes(0x2222, 300 * 1024);
    let log_data = b"boot line ok\n".repeat(500);
    let big_data = det_bytes(0x3333, 400 * 1024);
    std::fs::write(src.join("etc/passwd"), &passwd_data).unwrap();
    std::fs::write(src.join("etc/ssl/certs/ca-certificates.crt"), &ca_data).unwrap();
    std::fs::write(src.join("root/.t3/userdata/statev2.sqlite"), &db_data).unwrap();
    std::fs::write(src.join("var/log/t3.log"), &log_data).unwrap();
    std::fs::write(src.join("work/repo/big.bin"), &big_data).unwrap();

    let (out_rafs, meta_out) = (tmp.join("tier0.rafs"), tmp.join("tier0.meta.json"));
    run_pack(PackArgs {
        src: src.to_string_lossy().into_owned(),
        output: out_rafs.to_string_lossy().into_owned(),
        meta_out: meta_out.to_string_lossy().into_owned(),
        compressor: CompAlgo::Lz4Block,
        threads: 4,
        ..Default::default()
    }).unwrap();
    let meta_json: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&meta_out).unwrap()).unwrap();
    assert!(meta_json["bootHotBytes"].as_u64().unwrap() > 500_000);

    let prefixed_rafs = tmp.join("tier0_prefixed.rafs");
    run_pack(PackArgs {
        src: src.to_string_lossy().into_owned(),
        output: prefixed_rafs.to_string_lossy().into_owned(),
        prefix: "snaproot/upper".into(),
        threads: 2,
        ..Default::default()
    }).unwrap();

    mt_rt().block_on(async {
        let mut pcfg = HashMap::new();
        pcfg.insert("pref".into(), LayerConfig { local_file: prefixed_rafs.to_string_lossy().into_owned(), ..Default::default() });
        let (pb, pbm, _, _) = LayerRegistry::new(pcfg, None).unwrap().extract_boot("pref", 0).await.unwrap();
        let pspans = RafsImage::from_boot(pb, pbm).unwrap().collect_boot_hot_spans(4 << 20, 2 << 20, 64 << 10, 4);
        assert_eq!((pspans.len(), pspans[0].start), (1, 0));

        let (url, hits) = spawn_range_server(std::fs::read(&out_rafs).unwrap(), Arc::new(AtomicUsize::new(0))).await;
        let (vfs, lid, boot_b) = mount_vfs_from_cfg("upper", LayerConfig { url, ..Default::default() }).await;
        assert_eq!((boot_b.len(), boot_b[0].start), (1, 0));
        assert!(boot_b[0].end >= 500 * 1024 && boot_b[0].end < 560 * 1024);

        hits.store(0, Ordering::Relaxed);
        vfs.fetcher().spawn_prefetch_spans(lid, "upper".into(), boot_b);
        for _ in 0..100 {
            if hits.load(Ordering::Relaxed) >= 1 { break; }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(hits.load(Ordering::Relaxed), 1);

        let read_all = |path: &[u8]| {
            let v = &vfs;
            let fid = v.path_to_fid(path).unwrap();
            async move {
                let (mut out, mut off) = (Vec::new(), 0u64);
                loop {
                    let (chunk, eof) = v.read(fid, off, 256 * 1024).await.unwrap();
                    off += chunk.len() as u64;
                    out.extend_from_slice(&chunk);
                    if eof || chunk.is_empty() { break out; }
                }
            }
        };
        assert_eq!(read_all(b"/upper/etc/passwd").await, passwd_data);
        assert_eq!(read_all(b"/upper/etc/ssl/certs/ca-certificates.crt").await, ca_data);
        assert_eq!(read_all(b"/upper/root/.t3/userdata/statev2.sqlite").await, db_data);
        assert_eq!(read_all(b"/upper/var/log/t3.log").await, log_data);
        assert_eq!(hits.load(Ordering::Relaxed), 1);
        assert_eq!(read_all(b"/upper/work/repo/big.bin").await, big_data);
        assert!(hits.load(Ordering::Relaxed) > 1);
    });
}

#[test]
fn test_pack_direct_upload_protocol() {
    let tmp = TempDir::new("sbx-direct-up-test");
    let src = tmp.join("src");
    std::fs::create_dir_all(src.join("etc")).unwrap();
    std::fs::create_dir_all(src.join("data")).unwrap();
    std::fs::write(src.join("etc/hostname"), b"sbx-test\n").unwrap();
    std::fs::write(src.join("data/hello.txt"), b"direct-put-ok\n".repeat(100)).unwrap();
    let tok_file = tmp.join("token");
    std::fs::write(&tok_file, "tok-secret\n").unwrap();

    #[derive(Clone, Copy)]
    enum Mode { Ok, Put413, Presign501, Presign404, Presign409 }

    let read_req = |stream: &mut std::net::TcpStream| -> Option<(String, String, HashMap<String, String>, Vec<u8>)> {
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
        let mut r = std::io::BufReader::new(stream);
        let mut line = String::new();
        if r.read_line(&mut line).ok()? == 0 { return None; }
        let mut parts = line.split_whitespace();
        let (method, target) = (parts.next()?.to_string(), parts.next()?.to_string());
        let mut headers = HashMap::new();
        loop {
            line.clear();
            if r.read_line(&mut line).ok()? == 0 || line.trim().is_empty() { break; }
            if let Some((k, v)) = line.trim().split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        let chunked = headers.get("transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
        let body = if chunked {
            let mut out = Vec::new();
            loop {
                line.clear();
                if r.read_line(&mut line).ok()? == 0 { return None; }
                let sz = usize::from_str_radix(line.trim(), 16).ok()?;
                if sz == 0 {
                    let mut crlf = [0u8; 2];
                    let _ = r.read_exact(&mut crlf);
                    break out;
                }
                let old = out.len();
                out.resize(old + sz, 0);
                r.read_exact(&mut out[old..]).ok()?;
                let mut crlf = [0u8; 2];
                r.read_exact(&mut crlf).ok()?;
            }
        } else {
            let clen: usize = headers.get("content-length").and_then(|s| s.parse().ok()).unwrap_or(0);
            let mut b = vec![0u8; clen];
            r.read_exact(&mut b).ok()?;
            b
        };
        Some((method, target, headers, body))
    };

    let run_case = |mode: Mode, name: &str| {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let (stop, aborted) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
        let (put_bytes, finish_json) = (Arc::new(std::sync::Mutex::new(Vec::new())), Arc::new(std::sync::Mutex::new(None::<serde_json::Value>)));
        let (sc, ac, pc, fc) = (stop.clone(), aborted.clone(), put_bytes.clone(), finish_json.clone());

        let srv = std::thread::spawn(move || {
            let send = |s: &mut std::net::TcpStream, code: u16, body: &str| {
                let msg = format!("HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = s.write_all(msg.as_bytes()).and_then(|_| s.flush());
            };
            while !sc.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        let Some((method, target, headers, body)) = read_req(&mut s) else { continue };
                        if method == "POST" && target.starts_with("/presign/upload/local") {
                            assert_eq!(headers.get("x-sbx-snapshot-token").map(String::as_str), Some("tok-secret"));
                            match mode {
                                Mode::Presign501 => send(&mut s, 501, r#"{"error":"disabled"}"#),
                                Mode::Presign404 => send(&mut s, 404, r#"{"error":"not found"}"#),
                                Mode::Presign409 => send(&mut s, 409, r#"{"error":"exists"}"#),
                                Mode::Ok | Mode::Put413 => {
                                    assert!(target.contains("id=snap%201") && target.contains("format=rafs"));
                                    send(&mut s, 200, &serde_json::json!({
                                        "cachePutUrl": format!("http://127.0.0.1:{port}/blobs/snapshots%2Fsnap%201.rafs"),
                                        "key": "snapshots/snap 1.rafs",
                                        "contentType": "application/octet-stream",
                                    }).to_string());
                                }
                            }
                        } else if method == "PUT" && target.starts_with("/blobs/") {
                            if matches!(mode, Mode::Put413) { send(&mut s, 413, r#"{"error":"too big"}"#); }
                            else { *pc.lock().unwrap() = body; send(&mut s, 200, r#"{"cached":true}"#); }
                        } else if method == "POST" && target.starts_with("/presign/upload/finish") {
                            *fc.lock().unwrap() = Some(serde_json::from_slice(&body).unwrap());
                            send(&mut s, 200, r#"{"ok":true}"#);
                        } else if method == "POST" && target.starts_with("/abort") {
                            ac.store(true, Ordering::Relaxed);
                            send(&mut s, 200, r#"{"ok":true}"#);
                        } else {
                            send(&mut s, 404, r#"{"error":"unknown"}"#);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(std::time::Duration::from_millis(5)),
                    Err(_) => break,
                }
            }
        });

        let case_dir = tmp.join(name);
        std::fs::create_dir_all(&case_dir).unwrap();
        let (meta_out, keys_file) = (case_dir.join("meta.json"), case_dir.join("local-keys"));
        let res = run_pack(PackArgs {
            src: src.to_string_lossy().into_owned(),
            meta_out: meta_out.to_string_lossy().into_owned(),
            upload_url: format!("http://127.0.0.1:{port}"),
            token_file: tok_file.to_string_lossy().into_owned(),
            snap_id: "snap 1".into(),
            local_keys_file: keys_file.to_string_lossy().into_owned(),
            threads: 2,
            ..Default::default()
        });
        stop.store(true, Ordering::Relaxed);
        let _ = srv.join();
        let out = (res, meta_out, keys_file, put_bytes.lock().unwrap().clone(), finish_json.lock().unwrap().clone(), aborted.load(Ordering::Relaxed));
        out
    };

    let (res_ok, meta_out, keys_file, uploaded, fin_opt, aborted_ok) = run_case(Mode::Ok, "ok");
    res_ok.unwrap();
    assert!(!aborted_ok);
    assert!(parse_rafs_toc_tail(&uploaded[uploaded.len().saturating_sub(65536)..], uploaded.len() as u64).unwrap().entries.contains_key("image.boot"));
    let fin = fin_opt.expect("finish payload");
    assert_eq!((fin["sizeBytes"].as_u64().unwrap(), &fin["localFlushed"], &fin["key"]), (uploaded.len() as u64, &serde_json::json!(true), &serde_json::json!("snapshots/snap 1.rafs")));
    assert!(fin["tocSizeBytes"].as_u64().unwrap() > 0 && meta_out.exists());
    assert_eq!(std::fs::read_to_string(&keys_file).unwrap().trim(), "snapshots/snap 1.rafs");

    let (res_413, _, _, _, _, aborted_413) = run_case(Mode::Put413, "p413");
    assert_eq!((res_413.unwrap_err().exit_code, aborted_413), (75, true));
    assert_eq!(run_case(Mode::Presign501, "p501").0.unwrap_err().exit_code, 76);
    assert_eq!(run_case(Mode::Presign404, "p404").0.unwrap_err().exit_code, 76);
    assert_eq!(run_case(Mode::Presign409, "p409").0.unwrap_err().exit_code, 1);
}

#[test]
fn test_pr101_pack_security_and_chunk_cap() {
    use crate::pack::{open_dir_nofollow, open_reg_under_root};
    use std::os::unix::io::AsRawFd;

    let tmp = TempDir::new("sbx-pr101-pack");
    let src = tmp.join("src");
    std::fs::create_dir_all(src.join("sub")).unwrap();
    let secret = tmp.join("host-secret.txt");
    std::fs::write(&secret, b"TOP_SECRET_HOST_TOKEN\n").unwrap();
    std::fs::write(src.join("ok.txt"), b"hello-ok").unwrap();
    std::os::unix::fs::symlink(&secret, src.join("sym_secret")).unwrap();
    std::os::unix::fs::symlink(&*tmp, src.join("dir_escape")).unwrap();

    let fifo_path = src.join("sub/pipe_trap");
    let cfifo = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(cfifo.as_ptr(), 0o600) }, 0);

    let root_fd = open_dir_nofollow(&src).unwrap();
    assert!(open_reg_under_root(root_fd.as_raw_fd(), std::path::Path::new("ok.txt")).is_ok());
    assert!(open_reg_under_root(root_fd.as_raw_fd(), std::path::Path::new("sym_secret")).is_err());
    assert!(open_reg_under_root(root_fd.as_raw_fd(), std::path::Path::new("dir_escape/host-secret.txt")).is_err());
    assert!(open_reg_under_root(root_fd.as_raw_fd(), std::path::Path::new("sub/pipe_trap")).is_err());

    let out_16m = tmp.join("bad16m.rafs");
    let res_16m = run_pack(PackArgs {
        src: src.to_string_lossy().into_owned(),
        output: out_16m.to_string_lossy().into_owned(),
        chunk_size: 16 * 1024 * 1024,
        ..Default::default()
    });
    assert!(res_16m.is_err());
}

#[test]
fn test_pr101_fetcher_refresh_fallback_and_streaming_cap() {
    let tmp = TempDir::new("sbx-pr101-fetch");
    let tok_file = tmp.join("tok");
    std::fs::write(&tok_file, "tok-1\n").unwrap();

    mt_rt().block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let refresh_count = Arc::new(AtomicUsize::new(0));
        let rc = refresh_count.clone();

        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else { break };
                let rcc = rc.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("");
                    async fn send_resp(mut st: TcpStream, code: u16, headers: &str, body: &[u8]) {
                        let hdr = format!("HTTP/1.1 {code} X\r\nContent-Length: {}\r\n{headers}Connection: close\r\n\r\n", body.len());
                        let _ = st.write_all(hdr.as_bytes()).await;
                        let _ = st.write_all(body).await;
                    }
                    if path.starts_with("/refresh") {
                        rcc.fetch_add(1, Ordering::Relaxed);
                        let j = serde_json::json!({
                            "cacheUrl": format!("http://127.0.0.1:{port}/cache-new"),
                            "url": format!("http://127.0.0.1:{port}/s3-new"),
                        }).to_string();
                        send_resp(s, 200, "Content-Type: application/json\r\n", j.as_bytes()).await;
                    } else if path == "/cache-old" || path == "/cache-new" {
                        send_resp(s, 502, "", b"cache bad").await;
                    } else if path == "/s3-old" {
                        send_resp(s, 403, "", b"ExpiredToken").await;
                    } else if path == "/s3-new" {
                        send_resp(s, 206, "Content-Range: bytes 0-4/5\r\n", b"hello").await;
                    } else if path == "/huge-cl" {
                        let hdr = "HTTP/1.1 200 OK\r\nContent-Length: 268435456\r\nConnection: close\r\n\r\n";
                        let _ = s.write_all(hdr.as_bytes()).await;
                    }
                });
            }
        });

        let mut init = HashMap::new();
        init.insert("base".into(), LayerConfig {
            url: format!("http://127.0.0.1:{port}/cache-old"),
            fallback_url: format!("http://127.0.0.1:{port}/s3-old"),
            refresh_url: format!("http://127.0.0.1:{port}/refresh"),
            refresh_token_file: tok_file.to_string_lossy().into_owned(),
            ..Default::default()
        });
        init.insert("huge".into(), LayerConfig {
            url: format!("http://127.0.0.1:{port}/huge-cl"),
            ..Default::default()
        });
        let reg = LayerRegistry::new(init, None).unwrap();
        let (st, _cr, body) = reg.fetch_range_raw("base", Some("bytes=0-4")).await.unwrap();
        assert_eq!((st, body, refresh_count.load(Ordering::Acquire)), (206, b"hello".to_vec(), 1));
        assert_eq!(reg.get("base").unwrap().fallback_url, format!("http://127.0.0.1:{port}/s3-new"));
        assert!(reg.fetch_range_raw("huge", Some("bytes=0-4")).await.unwrap_err().contains("exceeds"));
    });
}

#[test]
fn test_pr101_nfs3_auth_sys_access_and_rafs_hardening() {
    use crate::nfs3::NfsServer;
    use crate::rafs::{decompress_bytes_capped, MAX_BLOB_META_UNCOMP_BYTES, MAX_TOC_UNCOMP_BYTES};
    use crate::toc::decompress_toc_slice;

    let tmp = TempDir::new("sbx-pr101-hardening");
    let src = tmp.join("src");
    let deep = (0..70).fold(src.clone(), |p, i| p.join(format!("d{i}")));
    std::fs::create_dir_all(&deep).unwrap();
    std::fs::write(src.join("secret_0600"), b"secret").unwrap();
    std::fs::set_permissions(src.join("secret_0600"), std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(src.join("group_0640"), b"group").unwrap();
    std::fs::set_permissions(src.join("group_0640"), std::fs::Permissions::from_mode(0o640)).unwrap();
    std::fs::write(deep.join("leaf.txt"), b"leaf").unwrap();
    let rafs_p = tmp.join("h.rafs");
    pack_dir(&src, &rafs_p, CompAlgo::Zstd);

    mt_rt().block_on(async {
        let mut init = HashMap::new();
        init.insert("base".into(), LayerConfig { local_file: rafs_p.to_string_lossy().into_owned(), ..Default::default() });
        let reg = LayerRegistry::new(init, None).unwrap();
        let (boot, bmeta, _, _) = reg.extract_boot("base", 0).await.unwrap();
        let img = RafsImage::from_boot(boot.clone(), bmeta).unwrap();
        let vfs = NfsVfs::new(ChunkFetcher::new(reg, 16), false);
        vfs.mount_part("base".into(), "/tmp/h-base".into(), img, Some(0));

        // Corrupt chunk_size < block_size must be rejected
        let mut bad_boot = boot.clone();
        bad_boot[crate::rafs::EROFS_SUPER_OFFSET + crate::rafs::EROFS_SUPER_BLOCK_SIZE + 20..crate::rafs::EROFS_SUPER_OFFSET + crate::rafs::EROFS_SUPER_BLOCK_SIZE + 24]
            .copy_from_slice(&512u32.to_le_bytes());
        assert!(RafsImage::from_boot(bad_boot, None).is_err());

        // Compressed TOC with expected_len == 0 rejected
        assert!(decompress_toc_slice(b"abc", crate::toc::TOC_FLAG_ZSTD, 0, &[0u8; 32], "test").is_err());
        // Oversized expected_len rejected before allocation
        assert!(decompress_bytes_capped(std::borrow::Cow::Borrowed(b""), CompAlgo::Zstd, Some(MAX_BLOB_META_UNCOMP_BYTES + 1), MAX_BLOB_META_UNCOMP_BYTES, "meta").is_err());
        // Zstd bomb exceeding small cap rejected
        let big_zeros = vec![0u8; 8192];
        let z = zstd::stream::encode_all(std::io::Cursor::new(&big_zeros), 1).unwrap();
        assert!(decompress_bytes_capped(std::borrow::Cow::Owned(z), CompAlgo::Zstd, None, 1024, "bomb").is_err());
        // A node_modules of 300,000 files has an index of some 75 MiB: it opens. One past the cap doesn't.
        let index = vec![7u8; 75 * 1024 * 1024];
        let z = zstd::bulk::compress(&index, 1).unwrap();
        let out = decompress_toc_slice(&z, crate::toc::TOC_FLAG_ZSTD, index.len() as u64, &[0u8; 32], "image.boot").unwrap();
        assert_eq!(out.len(), index.len());
        assert!(decompress_toc_slice(b"", crate::toc::TOC_FLAG_ZSTD, MAX_TOC_UNCOMP_BYTES as u64 + 1, &[0u8; 32], "image.boot").is_err());

        // ACCESS3 with AUTH_SYS enforces owner/other bits; require_priv_port rejects AUTH_NULL
        let srv = NfsServer::bind("127.0.0.1:0", vfs.clone()).await.unwrap();
        let port = srv.port();
        tokio::spawn(async move { let _ = srv.serve_forever().await; });

        let mut sock = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        async fn rpc_auth_sys(sock: &mut TcpStream, xid: u32, uid: u32, gid: u32, fh: &[u8]) -> u32 {
            let mut cred = Vec::new();
            put_u32(&mut cred, 0); // stamp
            put_opaque(&mut cred, b"h");
            put_u32(&mut cred, uid);
            put_u32(&mut cred, gid);
            put_u32(&mut cred, 0);
            let mut pkt = Vec::new();
            for v in [xid, 0, 2, 100_003, 3, 4, 1] { put_u32(&mut pkt, v); }
            put_opaque(&mut pkt, &cred);
            put_u32(&mut pkt, 0);
            put_opaque(&mut pkt, &[]);
            put_opaque(&mut pkt, fh);
            put_u32(&mut pkt, 0x3f);
            let hdr = (0x8000_0000u32 | (pkt.len() as u32)).to_be_bytes();
            sock.write_all(&hdr).await.unwrap();
            sock.write_all(&pkt).await.unwrap();
            let mut rh = [0u8; 4];
            sock.read_exact(&mut rh).await.unwrap();
            let rlen = (u32::from_be_bytes(rh) & 0x7fff_ffff) as usize;
            let mut rb = vec![0u8; rlen];
            sock.read_exact(&mut rb).await.unwrap();
            let mut r = XdrReader::new(&rb[24..]);
            assert_eq!(r.u32().unwrap(), 0);
            if r.u32().unwrap() == 1 { r.take::<84>().unwrap(); }
            r.u32().unwrap()
        }
        let root_fid = vfs.path_to_fid(b"/base").unwrap();
        let secret_fid = vfs.path_to_fid(b"/base/secret_0600").unwrap();
        let secret_fh = vfs.fid_to_fh(secret_fid);
        let owner_uid = vfs.getattr(secret_fid).unwrap().uid;
        // Owner can read secret_0600, non-owner unprivileged user cannot
        assert_eq!(rpc_auth_sys(&mut sock, 1, owner_uid, 0, &secret_fh).await & 1, 1);
        assert_eq!(rpc_auth_sys(&mut sock, 2, owner_uid.wrapping_add(12345).max(1), 65534, &secret_fh).await, 0);
        // Root (uid=0) can read
        assert_eq!(rpc_auth_sys(&mut sock, 3, 0, 0, &secret_fh).await & 1, 1);

        // Verify readlink rejects regular file (non-S_IFLNK) & unmount invalidates higher-ranked opaque cache
        assert!(vfs.readlink(secret_fid).is_err());
        let ovl_src = tmp.join("ovl_opq");
        std::fs::create_dir_all(ovl_src.join("opq")).unwrap();
        let ovl_rafs = tmp.join("ovl_opq.rafs");
        pack_dir(&ovl_src, &ovl_rafs, CompAlgo::Zstd);
        let mut init2 = HashMap::new();
        init2.insert("ovl".into(), LayerConfig { local_file: ovl_rafs.to_string_lossy().into_owned(), ..Default::default() });
        let reg2 = LayerRegistry::new(init2, None).unwrap();
        let (ob, om, _, _) = reg2.extract_boot("ovl", 0).await.unwrap();
        vfs.mount_part("ovl".into(), "/tmp/h-ovl".into(), RafsImage::from_boot(ob, om).unwrap(), Some(10));
        let ovl_opq = vfs.path_to_fid(b"/ovl/opq").unwrap();
        assert!(vfs.readdir(ovl_opq, 0, 64, false).is_ok());
        assert_eq!(vfs.unmount_by_mount_or_part("base").len(), 1);
        assert!(vfs.readdir(ovl_opq, 0, 64, false).is_ok());

        // require_priv_port closes connection from unprivileged port (>=1024)
        let priv_srv = NfsServer::bind_with_opts("127.0.0.1:0", vfs.clone(), true).await.unwrap();
        let pport = priv_srv.port();
        tokio::spawn(async move { let _ = priv_srv.serve_forever().await; });
        let mut unpriv = TcpStream::connect(("127.0.0.1", pport)).await.unwrap();
        let mut buf = [0u8; 16];
        // Either EOF (0 bytes) or reset error when server closes socket immediately
        assert!(matches!(unpriv.read(&mut buf).await, Ok(0) | Err(_)));
        let _ = root_fid;
    });
}

#[test]
fn test_pack_virtual_overlay_base_dir_and_unpacked_bytes() {
    let tmp = TempDir::new("sbx-pack-basedir");
    let base = tmp.join("base");
    let upper = tmp.join("upper");
    for d in ["etc", "keep", "opaq", "tmp", "del_dir", "was_opaq"] {
        std::fs::create_dir_all(base.join(d)).unwrap();
    }
    for d in ["etc", "opaq", "tmp", "was_opaq"] {
        std::fs::create_dir_all(upper.join(d)).unwrap();
    }
    std::fs::write(base.join("etc/a.txt"), b"base-a").unwrap();
    std::fs::write(base.join("etc/b.txt"), b"base-b").unwrap();
    std::fs::write(base.join("etc/del.txt"), b"base-del").unwrap();
    std::fs::write(base.join("keep/k.txt"), b"kept-from-base").unwrap();
    std::fs::write(base.join("opaq/old.txt"), b"hidden-by-opaque").unwrap();
    std::fs::write(base.join("tmp/skip.txt"), b"throwaway-base").unwrap();
    std::fs::write(base.join("del_dir/nested.txt"), b"should-be-masked").unwrap();
    std::fs::write(base.join("was_opaq/keep.txt"), b"was-opaq-keep").unwrap();

    std::fs::write(upper.join("etc/a.txt"), b"upper-a-new").unwrap();
    std::fs::write(upper.join("opaq/new.txt"), b"fresh-upper").unwrap();
    std::fs::write(upper.join("tmp/skip2.txt"), b"throwaway-upper").unwrap();
    std::fs::write(upper.join("was_opaq/added.txt"), b"was-opaq-added").unwrap();

    let is_root = unsafe { libc::geteuid() } == 0;
    let set_xa = |p: &Path, k: &str, v: &[u8]| unsafe {
        sys_lsetxattr(&CString::new(p.as_os_str().as_bytes()).unwrap(), &CString::new(k).unwrap(), v)
    };
    let (opaque_attr, whiteout_attr) = if is_root {
        set_xa(&upper.join("opaq"), "trusted.overlay.opaque", b"y");
        set_xa(&base.join("was_opaq"), "trusted.overlay.opaque", b"y");
        for wo_path in [upper.join("etc/del.txt"), upper.join("del_dir"), base.join("base_wo.txt")] {
            let wo = CString::new(wo_path.as_os_str().as_bytes()).unwrap();
            assert_eq!(unsafe { libc::mknod(wo.as_ptr(), libc::S_IFCHR | 0o600, libc::makedev(0, 0)) }, 0);
        }
        ("trusted.overlay.opaque".to_string(), String::new())
    } else {
        set_xa(&upper.join("opaq"), "user.test.opaque", b"y");
        set_xa(&base.join("was_opaq"), "user.test.opaque", b"y");
        for wo_path in [upper.join("etc/del.txt"), upper.join("del_dir"), base.join("base_wo.txt")] {
            std::fs::write(&wo_path, b"").unwrap();
            set_xa(&wo_path, "user.test.whiteout", b"y");
        }
        ("user.test.opaque".to_string(), "user.test.whiteout".to_string())
    };

    let out_rafs = tmp.join("rebased.rafs");
    let meta_out = tmp.join("rebased.meta.json");
    run_pack(PackArgs {
        src: upper.to_string_lossy().into_owned(),
        base_dir: base.to_string_lossy().into_owned(),
        opaque_xattr: opaque_attr,
        whiteout_xattr: whiteout_attr,
        output: out_rafs.to_string_lossy().into_owned(),
        meta_out: meta_out.to_string_lossy().into_owned(),
        compressor: CompAlgo::Lz4Block,
        threads: 2,
        exclude_throwaway: true,
        ..Default::default()
    })
    .unwrap();

    let meta_json: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&meta_out).unwrap()).unwrap();
    let expected_unpacked = (b"upper-a-new".len()
        + b"base-b".len()
        + b"kept-from-base".len()
        + b"fresh-upper".len()
        + b"was-opaq-keep".len()
        + b"was-opaq-added".len()) as u64;
    assert_eq!(meta_json["unpackedBytes"].as_u64(), Some(expected_unpacked));

    mt_rt().block_on(async {
        let mut init = HashMap::new();
        init.insert("rb".into(), LayerConfig { local_file: out_rafs.to_string_lossy().into_owned(), ..Default::default() });
        let reg = LayerRegistry::new(init, None).unwrap();
        let (boot, bmeta, _, _) = reg.extract_boot("rb", 0).await.unwrap();
        let img = RafsImage::from_boot(boot, bmeta).unwrap();
        if is_root {
            let was_opaq_nid = img.lookup_child(img.root_nid, b"was_opaq").unwrap().unwrap().nid;
            assert!(img.has_opaque_xattr(was_opaq_nid), "base opaque xattr must survive directory merge");
        }
        let vfs = NfsVfs::new(ChunkFetcher::new(reg, 16), false);
        vfs.mount_part("rb".into(), "/tmp/rb".into(), img, Some(0));

        let read_str = |p: &[u8]| {
            let v = &vfs;
            let fid = v.path_to_fid(p).unwrap();
            async move { String::from_utf8(v.read(fid, 0, 1024).await.unwrap().0).unwrap() }
        };
        let assert_whiteout = |p: &[u8]| {
            let fid = vfs.path_to_fid(p).unwrap();
            let a = vfs.getattr(fid).unwrap();
            assert_eq!((a.ftype, a.rdev_major, a.rdev_minor), (4, 0, 0), "expected whiteout at {}", String::from_utf8_lossy(p));
        };
        assert_eq!(read_str(b"/rb/etc/a.txt").await, "upper-a-new");
        assert_eq!(read_str(b"/rb/etc/b.txt").await, "base-b");
        assert_whiteout(b"/rb/etc/del.txt");
        assert_whiteout(b"/rb/del_dir");
        assert!(vfs.path_to_fid(b"/rb/del_dir/nested.txt").is_err());
        assert_whiteout(b"/rb/base_wo.txt");
        assert_eq!(read_str(b"/rb/keep/k.txt").await, "kept-from-base");
        assert_eq!(read_str(b"/rb/opaq/new.txt").await, "fresh-upper");
        assert!(vfs.path_to_fid(b"/rb/opaq/old.txt").is_err());
        assert_eq!(read_str(b"/rb/was_opaq/keep.txt").await, "was-opaq-keep");
        assert_eq!(read_str(b"/rb/was_opaq/added.txt").await, "was-opaq-added");
        assert!(vfs.path_to_fid(b"/rb/tmp/skip.txt").is_err());
        assert!(vfs.path_to_fid(b"/rb/tmp/skip2.txt").is_err());
    });
}

#[test]
fn test_plan_merge_and_helpers_parity() {
    let tmp = TempDir::new("sbx-plan-merge");
    let disk = tmp.join("disk");
    let base = disk.join("base/upper");
    let upper = disk.join("upper");
    let docker = disk.join("docker");
    for d in [&base, &upper, &docker] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::write(base.join("f1.txt"), b"from-base").unwrap();
    std::fs::write(base.join("f2.txt"), b"old-f2").unwrap();
    std::fs::write(upper.join("f2.txt"), b"new-f2-longer").unwrap();
    std::fs::write(docker.join("img.bin"), b"docker-layer").unwrap();
    std::fs::create_dir_all(upper.join("tmp")).unwrap();
    std::fs::write(upper.join("tmp/junk"), b"x".repeat(10_000)).unwrap();

    let (dig1, dk_bytes) = crate::plan::compute_docker_digest_and_bytes(&docker);
    assert_eq!(dig1.len(), 64);
    assert_eq!(dk_bytes, b"docker-layer".len() as u64);
    assert_eq!(crate::plan::measure_upper_bytes(&upper), b"new-f2-longer".len() as u64);

    let dest = tmp.join("merged");
    let (out_upper, merged_bytes) = crate::merge::merge_layers(&disk, &dest, None, None, "trusted.overlay.opaque", "").unwrap();
    assert_eq!(std::fs::read(out_upper.join("f1.txt")).unwrap(), b"from-base");
    assert_eq!(std::fs::read(out_upper.join("f2.txt")).unwrap(), b"new-f2-longer");
    assert!(!out_upper.join("tmp/junk").exists());
    assert_eq!(merged_bytes, (b"from-base".len() + b"new-f2-longer".len()) as u64);

    // safe-target-dir rejects escapes
    assert!(crate::helpers::resolve_target_dir(&disk, "/sub/ok").unwrap().ends_with("sub/ok"));
    assert!(crate::helpers::resolve_target_dir(&disk, "../../etc").is_err());
    std::os::unix::fs::symlink("/etc", disk.join("esc")).unwrap();
    assert!(crate::helpers::resolve_target_dir(&disk, "esc/passwd").is_err());
}

#[test]
fn test_snapshot_and_restore_helpers() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new("sbx-snap-rest-helpers");
    let disk = tmp.join("disk");
    std::fs::create_dir_all(disk.join(".snapshots/s1")).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::create_dir_all(disk.join(".snapshots/s2")).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::create_dir_all(disk.join(".snapshots/s3")).unwrap();
    std::fs::create_dir_all(disk.join(".rb-trash.stale")).unwrap();

    // disk_free_pct honors SBX_TEST_DISK_FREE_PCT and prune_local_snapshots caps oldest first
    let pct_prev = std::env::var("SBX_TEST_DISK_FREE_PCT").ok();
    unsafe { std::env::set_var("SBX_TEST_DISK_FREE_PCT", "80"); }
    assert_eq!(crate::plan::disk_free_pct(&disk), 80);
    crate::snapshot::prune_local_snapshots(&disk, 2, 20);
    assert!(!disk.join(".snapshots/s1").exists());
    assert!(disk.join(".snapshots/s2").exists());
    assert!(disk.join(".snapshots/s3").exists());
    assert!(disk.join(".rb-trash.stale").exists());

    // Below min_free_pct prunes snapshots and stale trash
    unsafe { std::env::set_var("SBX_TEST_DISK_FREE_PCT", "5"); }
    crate::snapshot::prune_local_snapshots(&disk, 2, 20);
    assert!(!disk.join(".snapshots/s2").exists());
    assert!(!disk.join(".snapshots/s3").exists());
    assert!(!disk.join(".rb-trash.stale").exists());
    match pct_prev {
        Some(v) => unsafe { std::env::set_var("SBX_TEST_DISK_FREE_PCT", v); },
        None => unsafe { std::env::remove_var("SBX_TEST_DISK_FREE_PCT"); },
    }

    // direct_has_sync + normalize_direct_layers keeps root base before custom overlays
    let direct_path = tmp.join("direct.json");
    let spec = serde_json::json!({
        "base": { "format": "rafs", "s3Url": "https://example.com/base.rafs", "sizeBytes": 100 },
        "layers": [{ "name": "repo", "phase": "sync", "targetDir": "/work/repo", "s3Url": "https://example.com/repo.tar.zst", "compression": "zstd" }]
    });
    std::fs::write(&direct_path, serde_json::to_vec(&spec).unwrap()).unwrap();
    assert!(crate::restore::direct_has_sync(&direct_path).unwrap());
    let empty_path = tmp.join("empty.json");
    std::fs::write(&empty_path, "{}").unwrap();
    assert!(!crate::restore::direct_has_sync(&empty_path).unwrap());
    let layers = crate::restore::normalize_direct_layers(&spec, &disk, None, "").unwrap();
    assert_eq!(layers.iter().map(|l| l.name.as_str()).collect::<Vec<_>>(), vec!["base", "repo"]);
    assert_eq!(layers[1].raw_target, "/work/repo");

    // copy_prefix_attrs copies directory mode from eager base
    let eager_base = disk.join("base/upper");
    let fb_root = disk.join("fb");
    std::fs::create_dir_all(eager_base.join("work/sub")).unwrap();
    std::fs::set_permissions(eager_base.join("work"), std::fs::Permissions::from_mode(0o750)).unwrap();
    std::fs::create_dir_all(fb_root.join("work/sub")).unwrap();
    crate::helpers::copy_prefix_attrs(&fb_root, "work/sub", Path::new(""), &eager_base);
    assert_eq!(std::fs::metadata(fb_root.join("work")).unwrap().permissions().mode() & 0o777, 0o750);
}

#[test]
fn test_upload_zero_stall_507_small_fallback_and_large_exit_75() {
    let tmp = TempDir::new("sbx-upload-507");
    let tok_file = tmp.join("tok");
    std::fs::write(&tok_file, "tok-u\n").unwrap();

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let s3_puts = Arc::new(AtomicUsize::new(0));
    let fin_modes = Arc::new(std::sync::Mutex::new(Vec::<serde_json::Value>::new()));
    let (sc, sp, fm) = (stop.clone(), s3_puts.clone(), fin_modes.clone());

    let srv = std::thread::spawn(move || {
        let send = |s: &mut std::net::TcpStream, code: u16, body: &str| {
            let msg = format!("HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            let _ = s.write_all(msg.as_bytes()).and_then(|_| s.flush());
        };
        while !sc.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                    let mut r = std::io::BufReader::new(&mut s);
                    let mut line = String::new();
                    if r.read_line(&mut line).unwrap_or(0) == 0 { continue; }
                    let mut parts = line.split_whitespace();
                    let (method, target) = (parts.next().unwrap_or("").to_string(), parts.next().unwrap_or("").to_string());
                    let (mut clen, mut chunked) = (0usize, false);
                    loop {
                        line.clear();
                        if r.read_line(&mut line).unwrap_or(0) == 0 || line.trim().is_empty() { break; }
                        if let Some((k, v)) = line.trim().split_once(':') {
                            if k.eq_ignore_ascii_case("content-length") { clen = v.trim().parse().unwrap_or(0); }
                            if k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked") { chunked = true; }
                        }
                    }
                    let mut body = Vec::new();
                    if chunked {
                        loop {
                            line.clear();
                            if r.read_line(&mut line).unwrap_or(0) == 0 { break; }
                            let sz = usize::from_str_radix(line.trim(), 16).unwrap_or(0);
                            if sz == 0 { let mut c = [0u8; 2]; let _ = r.read_exact(&mut c); break; }
                            let old = body.len();
                            body.resize(old + sz, 0);
                            let _ = r.read_exact(&mut body[old..]);
                            let mut c = [0u8; 2]; let _ = r.read_exact(&mut c);
                        }
                    } else if clen > 0 {
                        body.resize(clen, 0);
                        let _ = r.read_exact(&mut body);
                    }
                    drop(r);
                    if method == "POST" && target.starts_with("/presign/upload/local") {
                        send(&mut s, 200, &serde_json::json!({
                            "cachePutUrl": format!("http://127.0.0.1:{port}/cache-507/k"),
                            "key": "snapshots/s1.tar.zst",
                            "contentType": "application/zstd",
                        }).to_string());
                    } else if method == "PUT" && target.starts_with("/cache-507/") {
                        send(&mut s, 507, r#"{"error":"full"}"#);
                    } else if method == "POST" && target.starts_with("/presign/upload/init") {
                        send(&mut s, 200, &serde_json::json!({
                            "mode": "single",
                            "url": format!("http://127.0.0.1:{port}/s3-put/k"),
                            "contentType": "application/zstd",
                            "headers": { "If-None-Match": "*" },
                        }).to_string());
                    } else if method == "PUT" && target.starts_with("/s3-put/") {
                        sp.fetch_add(1, Ordering::Relaxed);
                        send(&mut s, 200, "");
                    } else if method == "POST" && target.starts_with("/presign/upload/finish") {
                        fm.lock().unwrap().push(serde_json::from_slice(&body).unwrap());
                        send(&mut s, 200, r#"{"ok":true}"#);
                    } else if method == "POST" && target.starts_with("/abort") {
                        send(&mut s, 200, r#"{"aborted":true}"#);
                    } else {
                        send(&mut s, 404, r#"{"error":"nf"}"#);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(std::time::Duration::from_millis(5)),
                Err(_) => break,
            }
        }
    });

    // Small payload (<= part_size_bytes) transparently falls back to presigned_single without writing local_keys.
    let keys_small = tmp.join("keys-small");
    let a1: Vec<String> = [
        "--url", &format!("http://127.0.0.1:{port}"), "--token-file", tok_file.to_str().unwrap(),
        "--id", "p1", "--compression", "zstd", "--part", "upper", "--part-size-bytes", "65536",
        "--local-keys-file", keys_small.to_str().unwrap(),
    ].iter().map(|s| s.to_string()).collect();
    crate::upload::run_upload_with_reader(&a1, Box::new(std::io::Cursor::new(vec![b'a'; 1024]))).unwrap();
    assert_eq!(s3_puts.load(Ordering::Relaxed), 1);
    assert!(!keys_small.exists());
    assert_eq!(fin_modes.lock().unwrap().len(), 1);
    assert!(fin_modes.lock().unwrap()[0].get("localFlushed").is_none());

    // Large payload (> part_size_bytes) exits 75 so caller retries with --sync-s3.
    let keys_big = tmp.join("keys-big");
    let a2: Vec<String> = [
        "--url", &format!("http://127.0.0.1:{port}"), "--token-file", tok_file.to_str().unwrap(),
        "--id", "p2", "--compression", "zstd", "--part", "upper", "--part-size-bytes", "4096",
        "--local-keys-file", keys_big.to_str().unwrap(),
    ].iter().map(|s| s.to_string()).collect();
    let err2 = crate::upload::run_upload_with_reader(&a2, Box::new(std::io::Cursor::new(vec![b'b'; 300 * 1024]))).unwrap_err();
    assert_eq!(err2.0, 75);
    assert!(!keys_big.exists());

    stop.store(true, Ordering::Relaxed);
    let _ = srv.join();
}

#[test]
fn test_pr189_helpers_merge_and_small_part_fallback_regressions() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::{atomic::{AtomicBool, Ordering}, Arc, Mutex};

    let tmp = TempDir::new("pr189-reg");

    // 1. realpath_lex_checked rejects dangling symlink loops and handles trailing ".." after symlink.
    let real_a = tmp.join("a");
    let real_b = real_a.join("b");
    std::fs::create_dir_all(&real_b).unwrap();
    let sym_b = tmp.join("sym_b");
    std::os::unix::fs::symlink(&real_b, &sym_b).unwrap();
    assert_eq!(crate::helpers::realpath_lex_checked(&sym_b.join("..")).unwrap(), real_a);
    let loop_p = tmp.join("loop");
    std::os::unix::fs::symlink(&loop_p, &loop_p).unwrap();
    assert!(crate::helpers::realpath_lex_checked(&loop_p).is_err());

    // 2. resolve_target_dir rejects ".." traversal components.
    assert!(crate::helpers::resolve_target_dir(&tmp, "app/../escape").is_err());
    assert_eq!(crate::helpers::resolve_target_dir(&tmp, "/app/sub").unwrap(), tmp.join("app/sub"));

    // 3. strip_egress_block preserves preceding newline on unterminated "# BEGIN sbx-nitro-egress" and removes terminated block.
    let hosts_raw = "-----END CERTIFICATE-----\n# BEGIN sbx-nitro-egress\n10.0.0.1 foo\n10.0.0.2 bar\n";
    let stripped = crate::helpers::strip_egress_block(hosts_raw);
    assert_eq!(stripped, hosts_raw);
    let term_raw = "127.0.0.1 localhost\n# BEGIN sbx-nitro-egress\n10.0.0.1 foo\n# END sbx-nitro-egress\n::1 localhost\n";
    let term_out = crate::helpers::strip_egress_block(term_raw);
    assert_eq!(term_out, "127.0.0.1 localhost\n::1 localhost\n");

    // 3b. direct_has_sync returns exit 2 on corrupt JSON.
    let corrupt_json = tmp.join("corrupt.json");
    std::fs::write(&corrupt_json, "{not-json").unwrap();
    assert_eq!(crate::restore::direct_has_sync(&corrupt_json).unwrap_err().0, 2);

    // 4. copy_reg_nofollow copies regular files, refuses symlinks/FIFOs, and enforces O_EXCL.
    let reg_src = tmp.join("reg.txt");
    let reg_dst = tmp.join("reg-copy.txt");
    std::fs::write(&reg_src, b"hello").unwrap();
    crate::merge::copy_reg_nofollow(&reg_src, &reg_dst).unwrap();
    assert_eq!(std::fs::read(&reg_dst).unwrap(), b"hello");
    assert!(crate::merge::copy_reg_nofollow(&reg_src, &reg_dst).is_err());
    let sym_src = tmp.join("sym-reg");
    std::os::unix::fs::symlink(&reg_src, &sym_src).unwrap();
    assert!(crate::merge::copy_reg_nofollow(&sym_src, &tmp.join("sym-dst")).is_err());
    let fifo_src = tmp.join("fifo-src");
    let fifo_c = CString::new(fifo_src.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
    assert!(crate::merge::copy_reg_nofollow(&fifo_src, &tmp.join("fifo-dst")).is_err());

    // 5. Signal-killed tar maps to 128 + signal and fails even when allow_warn is true.
    let killed = std::process::Command::new("sh").args(["-c", "kill -9 $$"]).status().unwrap();
    let killed_rc = crate::snapshot::exit_status_to_rc(killed);
    assert_eq!(killed_rc, 137);
    assert!(!crate::snapshot::tar_exit_ok(killed_rc, true));
    assert!(crate::snapshot::tar_exit_ok(1, true));
    assert!(!crate::snapshot::tar_exit_ok(1, false));
    assert!(!crate::snapshot::tar_exit_ok(2, true));

    // 5. part_size_bytes < 256 KiB with invalid cachePutUrl falls back preserving exact bytes (no dropped first_n).
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    let got_body = Arc::new(Mutex::new(Vec::<u8>::new()));
    let gb2 = got_body.clone();
    let srv = std::thread::spawn(move || {
        while !stop2.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                    let mut r = BufReader::new(s.try_clone().unwrap());
                    let mut req_line = String::new();
                    if r.read_line(&mut req_line).unwrap_or(0) == 0 { continue; }
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("").to_string();
                    let target = parts.next().unwrap_or("").to_string();
                    let (mut clen, mut chunked) = (0usize, false);
                    let mut line = String::new();
                    loop {
                        line.clear();
                        if r.read_line(&mut line).unwrap_or(0) == 0 || line.trim().is_empty() { break; }
                        if let Some((k, v)) = line.trim().split_once(':') {
                            if k.eq_ignore_ascii_case("content-length") { clen = v.trim().parse().unwrap_or(0); }
                            if k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked") { chunked = true; }
                        }
                    }
                    let mut body = Vec::new();
                    if chunked {
                        loop {
                            line.clear();
                            if r.read_line(&mut line).unwrap_or(0) == 0 { break; }
                            let sz = usize::from_str_radix(line.trim(), 16).unwrap_or(0);
                            if sz == 0 { let mut c = [0u8; 2]; let _ = r.read_exact(&mut c); break; }
                            let old = body.len();
                            body.resize(old + sz, 0);
                            let _ = r.read_exact(&mut body[old..]);
                            let mut c = [0u8; 2]; let _ = r.read_exact(&mut c);
                        }
                    } else if clen > 0 {
                        body.resize(clen, 0);
                        let _ = r.read_exact(&mut body);
                    }
                    drop(r);
                    let send = |sock: &mut std::net::TcpStream, st: u16, b: &str| {
                        let h = format!("HTTP/1.1 {st} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len());
                        let _ = sock.write_all(h.as_bytes());
                    };
                    if method == "POST" && target.starts_with("/presign/upload/local") {
                        send(&mut s, 200, r#"{"cachePutUrl":"ftp://invalid.local/k","key":"snapshots/s.tar.zst","contentType":"application/zstd"}"#);
                    } else if method == "POST" && target.starts_with("/presign/upload/init") {
                        send(&mut s, 200, &serde_json::json!({
                            "mode": "single",
                            "url": format!("http://127.0.0.1:{port}/s3-put/k"),
                            "contentType": "application/zstd",
                        }).to_string());
                    } else if method == "PUT" && target.starts_with("/s3-put/") {
                        *gb2.lock().unwrap() = body;
                        send(&mut s, 200, "");
                    } else if method == "POST" && target.starts_with("/presign/upload/finish") {
                        send(&mut s, 200, r#"{"ok":true}"#);
                    } else {
                        send(&mut s, 404, r#"{"error":"nf"}"#);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(std::time::Duration::from_millis(5)),
                Err(_) => break,
            }
        }
    });
    let tok_file = tmp.join("tok");
    std::fs::write(&tok_file, "tok-small").unwrap();
    let payload: Vec<u8> = (0..10000).map(|i| (i % 251) as u8).collect();
    let args: Vec<String> = [
        "--url", &format!("http://127.0.0.1:{port}"), "--token-file", tok_file.to_str().unwrap(),
        "--id", "p-small", "--compression", "zstd", "--part", "upper", "--part-size-bytes", "65536",
    ].iter().map(|s| s.to_string()).collect();
    crate::upload::run_upload_with_reader(&args, Box::new(std::io::Cursor::new(payload.clone()))).unwrap();
    assert_eq!(*got_body.lock().unwrap(), payload);
    stop.store(true, Ordering::Relaxed);
    let _ = srv.join();
}

/// Sleep and wake of the Docker directory alone, without the network: `docker_delta` with plain `tar`.
#[cfg(target_os = "linux")]
mod docker_delta_round_trip {
    use super::*;
    use crate::docker_delta::{after_restore, before_restore, known_to_differ, plan, Plan};
    use std::os::unix::fs::MetadataExt;
    use std::process::Command;

    const CAT: (&str, &[&str]) = ("cat", &[]);

    fn sh(script: String) -> bool {
        Command::new("sh").arg("-c").arg(script).status().unwrap().success()
    }

    /// Unpack `docker.tar` (and what a sleep sent) in a new disk, as a restore does.
    fn wake(tmp: &Path, name: &str, sent: Option<&Path>) -> Result<PathBuf, String> {
        let disk = tmp.join(name);
        std::fs::create_dir_all(disk.join("upper")).unwrap();
        let parts = ["docker", "delta"].map(String::from).into();
        let only_archive = before_restore(&disk, &disk, &parts).unwrap();
        assert!(sh(format!("tar --xattrs --xattrs-include='*' -xpf {0}/docker.tar -C {1}", tmp.display(), disk.display())));
        if let Some(s) = sent {
            let exclude = crate::docker_delta::GUARD_MEMBER;
            assert!(sh(format!("tar --anchored --exclude {exclude} -xpf {} -C {}", s.display(), disk.display())));
        }
        after_restore(&disk, &disk, only_archive, "d1")?;
        std::fs::write(disk.join("meta.json"), br#"{"has_docker":true,"docker_digest":"d1"}"#).unwrap();
        Ok(disk)
    }

    fn sleep(disk: &Path) -> Plan {
        plan(disk, &disk.join("docker"), &disk.join("meta.json").to_string_lossy(), CAT)
    }

    fn list(dir: &Path) -> String {
        let out = Command::new("sh")
            .arg("-c")
            .arg("find . -printf '%P|%y|%m|%U|%G|%s|%T@|%l\\n' | sort; find . -type f -exec sha256sum {} + | sort; getfattr -dhR -m- . 2>/dev/null")
            .current_dir(dir)
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn first(tmp: &Path) {
        let d = tmp.join("docker");
        std::fs::create_dir_all(d.join("overlay2/a/diff")).unwrap();
        std::fs::write(d.join("overlay2/a/diff/big"), det_bytes(7, 400_000)).unwrap();
        std::fs::write(d.join("overlay2/a/diff/one"), b"one").unwrap();
        std::fs::hard_link(d.join("overlay2/a/diff/one"), d.join("overlay2/a/diff/two")).unwrap();
        std::fs::write(d.join("db"), det_bytes(9, 4096)).unwrap();
        assert!(sh(format!("tar --xattrs --xattrs-include='*' -cf {0}/docker.tar -C {0} docker", tmp.display())));
    }

    #[test]
    fn what_changed_comes_back_and_is_a_whole_number_of_tar_records() {
        let tmp = TempDir::new("sbx-docker-delta-rt");
        first(&tmp);
        let one = wake(&tmp, "one", None).unwrap();
        assert!(matches!(sleep(&one), Plan::Same));
        assert!(!known_to_differ(&one, &one.join("docker")));

        let d = one.join("docker");
        std::fs::write(d.join("db"), det_bytes(10, 4096)).unwrap();
        std::fs::remove_file(d.join("overlay2/a/diff/two")).unwrap();
        // What is made in a setgid directory must not come back setgid.
        std::fs::set_permissions(d.join("overlay2/a"), std::fs::Permissions::from_mode(0o2755)).unwrap();
        std::fs::create_dir(d.join("overlay2/a/new")).unwrap();
        std::fs::set_permissions(d.join("overlay2/a/new"), std::fs::Permissions::from_mode(0o700)).unwrap();
        // tar puts symlinks to absolute paths in place last, and would lose this link between two of them.
        std::os::unix::fs::symlink("/etc/passwd", d.join("l1")).unwrap();
        std::fs::hard_link(d.join("l1"), d.join("l2")).unwrap();
        assert!(sh(format!("mkfifo {0}/p1 && ln {0}/p1 {0}/p2", d.display())));
        if unsafe { libc::geteuid() } == 0 {
            // Whiteouts are one inode with many names, which tar gives an inode each.
            let _ = Command::new("sh").arg("-c").arg("mknod w1 c 0 0 && ln w1 w2; setfattr -n trusted.overlay.opaque -v y overlay2").current_dir(&d).status();
        }
        assert!(known_to_differ(&one, &d));
        let Plan::Changed(sent) = sleep(&one) else { panic!("a small change was not sent as one") };
        // More than whole records, and tar leaves the end of the next archive unread: see `stage`.
        assert_eq!(std::fs::metadata(&sent.archive).unwrap().len() % 10240, 0);
        let two = wake(&tmp, "two", Some(&sent.archive)).unwrap();
        assert_eq!(list(&two.join("docker")), list(&d));
        assert_eq!(std::fs::symlink_metadata(two.join("docker/l1")).unwrap().ino(), std::fs::symlink_metadata(two.join("docker/l2")).unwrap().ino());
        drop(sent);
        assert!(!one.join(".sbx-docker-delta.out").exists());
        // Awake with a difference on top, the next one is still to the archive.
        assert!(matches!(sleep(&two), Plan::Changed(_)));
    }

    #[test]
    fn whatever_is_not_as_expected_sends_the_whole() {
        let tmp = TempDir::new("sbx-docker-delta-whole");
        first(&tmp);
        let whole = |disk: &Path, why: &str| match sleep(disk) {
            Plan::Whole(w) => assert!(w.contains(why), "{w}"),
            _ => panic!("expected the whole: {why}"),
        };
        let a = wake(&tmp, "a", None).unwrap();
        std::fs::write(a.join("meta.json"), br#"{"docker_digest":"d2"}"#).unwrap();
        whole(&a, "another archive");

        let b = wake(&tmp, "b", None).unwrap();
        std::fs::write(b.join("docker/new"), det_bytes(3, 300_000)).unwrap();
        whole(&b, "bytes changed");

        let c = wake(&tmp, "c", None).unwrap();
        let index = c.join(".sbx-docker-base");
        let raw = std::fs::read(&index).unwrap();
        std::fs::write(&index, &raw[..raw.len() - 1]).unwrap();
        whole(&c, "damaged");
        assert!(known_to_differ(&c, &c.join("docker")));
        std::fs::remove_file(&index).unwrap();
        assert!(matches!(sleep(&c), Plan::Unknown));

        // Something was there before the archive was unpacked: no index says that this is the archive.
        std::fs::create_dir_all(tmp.join("d/docker")).unwrap();
        std::fs::write(tmp.join("d/docker/left"), b"x").unwrap();
        let d = wake(&tmp, "d", None).unwrap();
        assert!(!d.join(".sbx-docker-base").exists());
        assert!(matches!(sleep(&d), Plan::Unknown));
    }

    #[test]
    fn a_difference_to_another_archive_is_refused() {
        let tmp = TempDir::new("sbx-docker-delta-other");
        first(&tmp);
        let a = wake(&tmp, "a", None).unwrap();
        std::fs::write(a.join("docker/db"), b"changed").unwrap();
        let Plan::Changed(sent) = sleep(&a) else { panic!("not a difference") };
        std::fs::write(tmp.join("docker/overlay2/a/diff/extra"), b"x").unwrap();
        assert!(sh(format!("tar -cf {0}/docker.tar -C {0} docker", tmp.display())));
        assert!(wake(&tmp, "b", Some(&sent.archive)).unwrap_err().contains("another Docker archive"));
        // tar without the exclude is an older sbx-nfs.
        std::fs::create_dir(tmp.join("old")).unwrap();
        assert!(!sh(format!("tar -xf {} -C {}/old 2>/dev/null", sent.archive.display(), tmp.display())));
    }
}
