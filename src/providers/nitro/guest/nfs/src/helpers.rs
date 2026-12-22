//! Internal path, metadata, and attribute helpers plus `sbx-nfs sync-ca`.

use crate::plan::{load_json_dict, lstat_raw};
use std::collections::VecDeque;
use std::ffi::{CString, OsString};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn normalize_lex(path: &Path) -> PathBuf {
    let mut has_root = false;
    let mut segs: Vec<OsString> = Vec::new();
    for c in path.components() {
        match c {
            Component::RootDir => {
                has_root = true;
                segs.clear();
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if let Some(last) = segs.last() {
                    if last != ".." {
                        segs.pop();
                    } else if !has_root {
                        segs.push(OsString::from(".."));
                    }
                } else if !has_root {
                    segs.push(OsString::from(".."));
                }
            }
            Component::Normal(s) => segs.push(s.to_os_string()),
            Component::Prefix(p) => segs.push(p.as_os_str().to_os_string()),
        }
    }
    let mut out = PathBuf::new();
    if has_root {
        out.push("/");
    }
    for s in segs {
        out.push(s);
    }
    if out.as_os_str().is_empty() {
        if has_root { PathBuf::from("/") } else { PathBuf::from(".") }
    } else {
        out
    }
}

/// Resolve symlinks left-to-right (including dangling symlinks and `..` segments),
/// returning `Err` on symlink loops (>40 hops). Matches Python's `posixpath._joinrealpath`.
pub fn realpath_lex_checked(path: &Path) -> Result<PathBuf, String> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/")).join(path)
    };
    let mut resolved = PathBuf::from("/");
    let mut rest: VecDeque<OsString> = VecDeque::new();
    for c in abs.components() {
        match c {
            Component::RootDir => {}
            Component::CurDir => {}
            Component::ParentDir => rest.push_back(OsString::from("..")),
            Component::Normal(s) => rest.push_back(s.to_os_string()),
            Component::Prefix(p) => rest.push_back(p.as_os_str().to_os_string()),
        }
    }
    let mut hops = 0u32;
    while let Some(seg) = rest.pop_front() {
        if seg == "." {
            continue;
        }
        if seg == ".." {
            resolved.pop();
            continue;
        }
        let cand = resolved.join(&seg);
        match fs::symlink_metadata(&cand) {
            Ok(md) if md.file_type().is_symlink() => {
                if hops >= 40 {
                    return Err(format!("symlink loop resolving {}", path.display()));
                }
                hops += 1;
                let target = fs::read_link(&cand).map_err(|e| format!("read_link {}: {e}", cand.display()))?;
                if target.is_absolute() {
                    resolved = PathBuf::from("/");
                }
                let mut push_front: Vec<OsString> = Vec::new();
                for tc in target.components() {
                    match tc {
                        Component::RootDir | Component::CurDir => {}
                        Component::ParentDir => push_front.push(OsString::from("..")),
                        Component::Normal(s) => push_front.push(s.to_os_string()),
                        Component::Prefix(p) => push_front.push(p.as_os_str().to_os_string()),
                    }
                }
                for item in push_front.into_iter().rev() {
                    rest.push_front(item);
                }
            }
            Ok(_) => {
                resolved = cand;
            }
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)) => {
                resolved = cand;
            }
            Err(e) => {
                return Err(format!("lstat {}: {e}", cand.display()));
            }
        }
    }
    Ok(normalize_lex(&resolved))
}

/// Resolve symlinks along existing prefixes while preserving non-existent trailing segments
/// (matching Python's `os.path.realpath`).
pub fn realpath_lex(path: &Path) -> PathBuf {
    realpath_lex_checked(path).unwrap_or_else(|_| normalize_lex(path))
}

pub fn resolve_target_dir(base_dir: &Path, raw_target: &str) -> Result<PathBuf, String> {
    let base_real = realpath_lex_checked(base_dir)?;
    let clean = raw_target.trim();
    if clean.is_empty() || clean == "/" || clean == "." {
        return Ok(base_real);
    }
    let rel = clean.trim_start_matches('/');
    if Path::new(rel).components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!("targetDir must not contain '..': {raw_target}"));
    }
    let joined_abs = normalize_lex(&base_real.join(rel));
    if joined_abs != base_real && !joined_abs.starts_with(&base_real) {
        return Err(format!("targetDir escapes root: {raw_target}"));
    }
    let joined_real = realpath_lex_checked(&joined_abs)?;
    if joined_real != base_real && !joined_real.starts_with(&base_real) {
        return Err(format!("targetDir escapes root via symlink: {raw_target}"));
    }
    Ok(joined_real)
}

pub fn read_toc_size_from_meta(meta_path: &str) -> Option<u64> {
    let data = load_json_dict(meta_path);
    for key in ["tocFetchHintBytes", "tocCompBytes", "tocSizeBytes"] {
        if let Some(v) = data.get(key) {
            if let Some(n) = v.as_u64().filter(|&n| n > 0) {
                return Some(n);
            }
        }
    }
    None
}

pub fn utc_iso_now() -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    unsafe {
        libc::gmtime_r(&secs, &mut tm);
    }
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    )
}

pub fn copy_prefix_attrs(fb_root: &Path, rel_prefix: &str, lazy_base: &Path, eager_base: &Path) {
    let mut cur_rel = PathBuf::new();
    for seg in rel_prefix
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty() && *s != "." && *s != "..")
    {
        cur_rel.push(seg);
        let dst = fb_root.join(&cur_rel);
        let Ok(dst_st) = lstat_raw(&dst) else { break };
        if (dst_st.st_mode as libc::mode_t & libc::S_IFMT) != libc::S_IFDIR {
            break;
        }
        for sr in [lazy_base, eager_base, Path::new("/")] {
            if sr.as_os_str().is_empty() {
                continue;
            }
            let cand = if sr == Path::new("/") {
                Path::new("/").join(&cur_rel)
            } else {
                sr.join(&cur_rel)
            };
            let Ok(st) = lstat_raw(&cand) else { continue };
            if (st.st_mode as libc::mode_t & libc::S_IFMT) == libc::S_IFDIR {
                if let Ok(cdst) = CString::new(dst.as_os_str().as_bytes()) {
                    unsafe {
                        libc::chown(cdst.as_ptr(), st.st_uid, st.st_gid);
                        libc::chmod(cdst.as_ptr(), (st.st_mode as libc::mode_t) & 0o7777);
                    }
                }
                break;
            }
        }
    }
}

fn path_lexists(p: &Path) -> bool {
    lstat_raw(p).is_ok()
}

fn write_atomic_nofollow_0644(root_real: &Path, dst: &Path, content: &str) -> Result<bool, String> {
    let parent = dst.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let Ok(pr) = realpath_lex_checked(parent) else {
        return Ok(false);
    };
    if pr != root_real && !pr.starts_with(root_real) {
        return Ok(false);
    }
    let base = dst.file_name().and_then(|n| n.to_str()).unwrap_or("tmp");
    for i in 0..16u64 {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        let tmp = parent.join(format!(".{base}.{}.{nanos:x}.{i}.tmp", std::process::id()));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)
        {
            Ok(mut f) => {
                let res = (|| -> std::io::Result<()> {
                    f.write_all(content.as_bytes())?;
                    unsafe { libc::fchmod(f.as_raw_fd(), 0o644); }
                    drop(f);
                    fs::rename(&tmp, dst)
                })();
                if let Err(e) = res {
                    let _ = fs::remove_file(&tmp);
                    return Err(format!("write {}: {e}", dst.display()));
                }
                return Ok(true);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("open temp for {}: {e}", dst.display())),
        }
    }
    Err(format!("could not create temp file for {}", dst.display()))
}

fn openssl_subject_hash(cert_pem: &str) -> Result<String, String> {
    let mut child = Command::new("openssl")
        .args(["x509", "-noout", "-subject_hash"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("spawn openssl: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(format!("{cert_pem}\n").as_bytes());
    }
    let out = child.wait_with_output().map_err(|e| format!("wait openssl: {e}"))?;
    if !out.status.success() {
        return Err("openssl x509 -subject_hash failed".into());
    }
    let h = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if h.len() != 8 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("invalid openssl subject_hash: {h:?}"));
    }
    Ok(h)
}

fn split_pem_certs(pem: &str) -> Vec<String> {
    let begin = "-----BEGIN CERTIFICATE-----";
    let end = "-----END CERTIFICATE-----";
    let mut certs = Vec::new();
    let mut pos = 0;
    while let Some(s) = pem[pos..].find(begin) {
        let start = pos + s;
        let Some(e) = pem[start..].find(end) else { break };
        let stop = start + e + end.len();
        certs.push(pem[start..stop].trim().to_string());
        pos = stop;
    }
    if certs.is_empty() && !pem.trim().is_empty() {
        certs.push(pem.trim().to_string());
    }
    certs
}

pub(crate) fn strip_egress_block(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(b_pos) = rest.find("# BEGIN sbx-nitro-egress") {
        let after_begin = &rest[b_pos..];
        if let Some(e_pos) = after_begin.find("# END sbx-nitro-egress") {
            let mut prefix_end = b_pos;
            if prefix_end > 0 && rest.as_bytes()[prefix_end - 1] == b'\n' {
                prefix_end -= 1;
            }
            out.push_str(&rest[..prefix_end]);
            let mut next = e_pos + "# END sbx-nitro-egress".len();
            if after_begin.as_bytes().get(next) == Some(&b'\r') {
                next += 1;
            }
            if after_begin.as_bytes().get(next) == Some(&b'\n') {
                next += 1;
            }
            out.push('\n');
            rest = &after_begin[next..];
        } else {
            out.push_str(rest);
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    out
}

pub fn run_sync_ca(args: &[String]) -> Result<(), (i32, String)> {
    if args.is_empty() || args.len() > 3 {
        return Err((2, "usage: sbx-nfs sync-ca <root> [src] [ca_hash]".into()));
    }
    let root = Path::new(&args[0]);
    let src = args.get(1).map(String::as_str).unwrap_or("");
    let pre_hash = args.get(2).map(String::as_str).unwrap_or("").trim().to_ascii_lowercase();

    let root_real = realpath_lex_checked(root).map_err(|_| (2, String::new()))?;
    let root_abs = normalize_lex(root);
    let in_root = |p: &Path| {
        realpath_lex_checked(p).is_ok_and(|r| r == root_real || r.starts_with(&root_real))
    };
    let has_escape = |p: &Path, check_leaf: bool| -> bool {
        let cur = normalize_lex(p);
        if check_leaf && path_lexists(&cur) && !in_root(&cur) {
            return true;
        }
        let mut parent_opt = cur.parent();
        while let Some(parent) = parent_opt {
            if normalize_lex(parent) == root_abs {
                break;
            }
            if path_lexists(parent) && !in_root(parent) {
                return true;
            }
            match parent.parent() {
                Some(nxt) if nxt != parent => parent_opt = Some(nxt),
                _ => break,
            }
        }
        false
    };

    let trusted = root.join("usr/local/share/ca-certificates/sbx-nitro-egress.crt");
    let certs_dir = root.join("etc/ssl/certs");
    let bundle = certs_dir.join("ca-certificates.crt");
    let pem_link = certs_dir.join("sbx-nitro-egress.pem");
    if has_escape(&certs_dir, true)
        || has_escape(&bundle, true)
        || has_escape(&trusted, true)
        || has_escape(&pem_link, false)
    {
        return Err((2, String::new()));
    }
    if !bundle.is_file() || !in_root(&certs_dir) || !in_root(&bundle) {
        return Err((if path_lexists(&bundle) && !in_root(&bundle) { 2 } else { 1 }, String::new()));
    }

    let old_pem = if trusted.is_file() {
        fs::read(&trusted).ok().map(|b| String::from_utf8_lossy(&b).trim().to_string()).unwrap_or_default()
    } else {
        String::new()
    };
    let new_pem = if !src.is_empty() && Path::new(src).is_file() {
        fs::read_to_string(src).map_err(|e| (1, format!("read {src}: {e}")))?.trim().to_string()
    } else {
        String::new()
    };

    let bundle_raw = fs::read(&bundle).map_err(|e| (1, format!("read {}: {e}", bundle.display())))?;
    let mut cleaned = strip_egress_block(&String::from_utf8_lossy(&bundle_raw));
    if !old_pem.is_empty() {
        cleaned = cleaned.replace(&format!("{old_pem}\n"), "").replace(&old_pem, "");
    }
    let trimmed = cleaned.trim_end_matches('\n');
    cleaned = if trimmed.is_empty() { String::new() } else { format!("{trimmed}\n") };

    if let Ok(rd) = fs::read_dir(&certs_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            let fname = ent.file_name().to_string_lossy().into_owned();
            if let Ok(st) = lstat_raw(&p) {
                let fmt = st.st_mode as libc::mode_t & libc::S_IFMT;
                if fmt == libc::S_IFLNK {
                    if let Ok(t) = fs::read_link(&p) {
                        let ts = t.to_string_lossy();
                        if ts == "sbx-nitro-egress.pem"
                            || ts.ends_with("/sbx-nitro-egress.pem")
                            || (ts.starts_with("sbx-nitro-egress-") && ts.ends_with(".pem"))
                        {
                            let _ = fs::remove_file(&p);
                        }
                    }
                } else if fname.starts_with("sbx-nitro-egress-") && fname.ends_with(".pem") {
                    let _ = fs::remove_file(&p);
                }
            }
        }
    }

    if !new_pem.is_empty() {
        let tdir = trusted.parent().unwrap();
        if has_escape(tdir, true) {
            return Err((2, String::new()));
        }
        fs::create_dir_all(tdir).map_err(|e| (1, format!("mkdir {}: {e}", tdir.display())))?;
        if !in_root(tdir) || !write_atomic_nofollow_0644(&root_real, &trusted, &format!("{new_pem}\n")).map_err(|e| (1, e))? {
            return Err((2, String::new()));
        }
        let certs = split_pem_certs(&new_pem);
        if path_lexists(&pem_link) {
            let _ = fs::remove_file(&pem_link);
        }
        std::os::unix::fs::symlink("../../../usr/local/share/ca-certificates/sbx-nitro-egress.crt", &pem_link)
            .map_err(|e| (1, format!("symlink {}: {e}", pem_link.display())))?;

        let valid_pre_hash = pre_hash.len() == 8 && pre_hash.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if certs.len() == 1 {
            let h = if valid_pre_hash {
                pre_hash
            } else {
                openssl_subject_hash(&certs[0]).map_err(|e| (1, e))?
            };
            if h.is_empty() {
                return Err((1, String::new()));
            }
            let mut n = 0usize;
            while path_lexists(&certs_dir.join(format!("{h}.{n}"))) {
                n += 1;
            }
            std::os::unix::fs::symlink("sbx-nitro-egress.pem", certs_dir.join(format!("{h}.{n}")))
                .map_err(|e| (1, e.to_string()))?;
        } else {
            for (idx, cert_pem) in certs.iter().enumerate() {
                let h = openssl_subject_hash(cert_pem).map_err(|e| (1, e))?;
                if h.is_empty() {
                    return Err((1, String::new()));
                }
                let part_name = format!("sbx-nitro-egress-{idx}.pem");
                let part_path = certs_dir.join(&part_name);
                if !write_atomic_nofollow_0644(&root_real, &part_path, &format!("{cert_pem}\n")).map_err(|e| (1, e))? {
                    return Err((2, String::new()));
                }
                let mut n = 0usize;
                while path_lexists(&certs_dir.join(format!("{h}.{n}"))) {
                    n += 1;
                }
                std::os::unix::fs::symlink(&part_name, certs_dir.join(format!("{h}.{n}")))
                    .map_err(|e| (1, e.to_string()))?;
            }
        }
        cleaned.push_str(&format!("\n# BEGIN sbx-nitro-egress\n{new_pem}\n# END sbx-nitro-egress\n"));
    } else {
        for p in [&trusted, &pem_link] {
            if path_lexists(p) {
                let _ = fs::remove_file(p);
            }
        }
    }

    if write_atomic_nofollow_0644(&root_real, &bundle, &cleaned).map_err(|e| (1, e))? {
        Ok(())
    } else {
        Err((2, String::new()))
    }
}
