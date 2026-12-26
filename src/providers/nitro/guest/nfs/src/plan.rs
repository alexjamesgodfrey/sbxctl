//! Snapshot planning, throwaway filtering, directory sizing, docker digest, and disk-fit checks.

use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::Mutex;

pub const EXIT_DISK_FULL: i32 = 28;
pub const DEFAULT_REBASE_DELTA_BYTES: u64 = 512 * 1024 * 1024;
pub const DEFAULT_MIN_REBASE_BYTES: u64 = 64 * 1024 * 1024;
pub const DEFAULT_REBASE_RATIO: f64 = 0.5;

pub const THROWAWAY_DIRS: &[&str] = &[
    "tmp",
    "var/tmp",
    "var/cache/apt/archives/partial",
    "var/lib/apt/lists",
    "var/log/journal",
];

pub fn is_throwaway_bytes(rel: &[u8]) -> bool {
    let clean = match rel.first() {
        Some(b'/') => {
            let mut i = 0;
            while i < rel.len() && rel[i] == b'/' {
                i += 1;
            }
            &rel[i..]
        }
        _ => rel,
    };
    if clean.starts_with(b"tmp/")
        || clean.starts_with(b"var/tmp/")
        || clean.starts_with(b"var/cache/apt/archives/partial/")
        || clean.starts_with(b"var/lib/apt/lists/")
        || clean.starts_with(b"var/log/journal/")
    {
        return true;
    }
    let apt_prefix = b"var/cache/apt/archives/";
    if let Some(rest) = clean.strip_prefix(apt_prefix) {
        return rest.ends_with(b".deb") && !rest.contains(&b'/');
    }
    false
}

pub fn is_throwaway_tree_bytes(rel: &[u8]) -> bool {
    let clean = match rel.first() {
        Some(b'/') => {
            let mut i = 0;
            while i < rel.len() && rel[i] == b'/' {
                i += 1;
            }
            &rel[i..]
        }
        _ => rel,
    };
    THROWAWAY_DIRS.iter().any(|d| d.as_bytes() == clean)
}

pub fn lstat_raw(path: &Path) -> std::io::Result<libc::stat> {
    let cstr = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in path"))?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::lstat(cstr.as_ptr(), &mut st) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(st)
}

pub fn load_json_dict(path: &str) -> serde_json::Map<String, Value> {
    if path.is_empty() || !Path::new(path).is_file() {
        return serde_json::Map::new();
    }
    let Ok(raw) = fs::read_to_string(path) else {
        return serde_json::Map::new();
    };
    if raw.trim().is_empty() {
        return serde_json::Map::new();
    }
    match serde_json::from_str::<Value>(&raw) {
        Ok(Value::Object(map)) => map,
        _ => serde_json::Map::new(),
    }
}

fn stat_mtime_ns(st: &libc::stat) -> i128 {
    (st.st_mtime as i128) * 1_000_000_000 + (st.st_mtime_nsec as i128)
}

fn walk_docker_rec(
    dir: &Path,
    rel_prefix: &[u8],
    entries: &mut Vec<Vec<u8>>,
    seen_inodes: &mut HashSet<(u64, u64)>,
    total_bytes: &mut u64,
) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    let mut names: Vec<Vec<u8>> = rd
        .flatten()
        .map(|e| e.file_name().as_bytes().to_vec())
        .collect();
    names.sort();
    for name in names {
        let full = dir.join(std::ffi::OsStr::from_bytes(&name));
        let rel = if rel_prefix.is_empty() {
            name.clone()
        } else {
            let mut r = Vec::with_capacity(rel_prefix.len() + 1 + name.len());
            r.extend_from_slice(rel_prefix);
            r.push(b'/');
            r.extend_from_slice(&name);
            r
        };
        let Ok(st) = lstat_raw(&full) else { continue };
        let fmt = st.st_mode as libc::mode_t & libc::S_IFMT;
        let kind = match fmt {
            libc::S_IFDIR => b'd',
            libc::S_IFLNK => b'l',
            libc::S_IFREG => b'f',
            _ => b'o',
        };
        let sz = st.st_size.max(0) as u64;
        let mtime_ns = stat_mtime_ns(&st);
        let mut line = Vec::with_capacity(rel.len() + 48);
        line.extend_from_slice(&rel);
        line.push(0);
        line.push(kind);
        line.push(0);
        line.extend_from_slice(sz.to_string().as_bytes());
        line.push(0);
        line.extend_from_slice(mtime_ns.to_string().as_bytes());
        line.push(b'\n');
        entries.push(line);

        if fmt == libc::S_IFREG {
            let add = if st.st_nlink > 1 {
                seen_inodes.insert((st.st_dev as u64, st.st_ino as u64))
            } else {
                true
            };
            if add {
                *total_bytes += sz;
            }
        } else if fmt == libc::S_IFDIR {
            walk_docker_rec(&full, &rel, entries, seen_inodes, total_bytes);
        }
    }
}

/// Single-pass walk of `docker_dir` computing both SHA-256 digest and hardlink-deduped byte size.
pub fn compute_docker_digest_and_bytes(docker_dir: &Path) -> (String, u64) {
    if !docker_dir.is_dir() {
        return (String::new(), 0);
    }
    if fs::read_dir(docker_dir).ok().and_then(|mut it| it.next()).is_none() {
        return (String::new(), 0);
    }
    let mut entries = Vec::new();
    let mut seen_inodes = HashSet::new();
    let mut total_bytes = 0u64;
    walk_docker_rec(docker_dir, b"", &mut entries, &mut seen_inodes, &mut total_bytes);
    if entries.is_empty() {
        return (String::new(), 0);
    }
    entries.sort();
    let mut hasher = Sha256::new();
    for line in &entries {
        hasher.update(line);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    (hex, total_bytes)
}

fn walk_measure_rec(
    dir: &Path,
    rel_prefix: &[u8],
    filter_throwaway: bool,
    seen_shared: &Mutex<HashSet<(u64, u64)>>,
) -> u64 {
    let Ok(rd) = fs::read_dir(dir) else { return 0 };
    let mut total = 0u64;
    let mut local_hardlinks = Vec::new();
    for ent in rd.flatten() {
        let name_os = ent.file_name();
        let name = name_os.as_bytes();
        let rel = if rel_prefix.is_empty() {
            name.to_vec()
        } else {
            let mut r = Vec::with_capacity(rel_prefix.len() + 1 + name.len());
            r.extend_from_slice(rel_prefix);
            r.push(b'/');
            r.extend_from_slice(name);
            r
        };
        let full = dir.join(&name_os);
        let Ok(st) = lstat_raw(&full) else { continue };
        let fmt = st.st_mode as libc::mode_t & libc::S_IFMT;
        if fmt == libc::S_IFDIR {
            if filter_throwaway && (is_throwaway_bytes(&rel) || is_throwaway_tree_bytes(&rel)) {
                continue;
            }
            total += walk_measure_rec(&full, &rel, filter_throwaway, seen_shared);
        } else if fmt == libc::S_IFREG {
            if filter_throwaway && is_throwaway_bytes(&rel) {
                continue;
            }
            let sz = st.st_size.max(0) as u64;
            if st.st_nlink > 1 {
                local_hardlinks.push(((st.st_dev as u64, st.st_ino as u64), sz));
            } else {
                total += sz;
            }
        }
    }
    if !local_hardlinks.is_empty() {
        let mut seen = seen_shared.lock().unwrap();
        for (key, sz) in local_hardlinks {
            if seen.insert(key) {
                total += sz;
            }
        }
    }
    total
}

pub fn measure_upper_bytes(upper_dir: &Path) -> u64 {
    measure_dir_bytes(upper_dir, true)
}

pub fn measure_dir_bytes(path: &Path, filter_throwaway: bool) -> u64 {
    if !path.is_dir() {
        return 0;
    }
    let Ok(rd) = fs::read_dir(path) else { return 0 };
    let seen_shared = Mutex::new(HashSet::<(u64, u64)>::new());
    let mut subdirs = Vec::new();
    let mut root_files_bytes = 0u64;
    let mut root_hardlinks = Vec::new();
    for ent in rd.flatten() {
        let name_os = ent.file_name();
        let name = name_os.as_bytes();
        let full = path.join(&name_os);
        let Ok(st) = lstat_raw(&full) else { continue };
        let fmt = st.st_mode as libc::mode_t & libc::S_IFMT;
        if fmt == libc::S_IFDIR {
            if filter_throwaway && (is_throwaway_bytes(name) || is_throwaway_tree_bytes(name)) {
                continue;
            }
            subdirs.push((full, name.to_vec()));
        } else if fmt == libc::S_IFREG {
            if filter_throwaway && is_throwaway_bytes(name) {
                continue;
            }
            let sz = st.st_size.max(0) as u64;
            if st.st_nlink > 1 {
                root_hardlinks.push(((st.st_dev as u64, st.st_ino as u64), sz));
            } else {
                root_files_bytes += sz;
            }
        }
    }
    if !root_hardlinks.is_empty() {
        let mut seen = seen_shared.lock().unwrap();
        for (key, sz) in root_hardlinks {
            if seen.insert(key) {
                root_files_bytes += sz;
            }
        }
    }
    if subdirs.len() <= 1 {
        return root_files_bytes
            + subdirs
                .into_iter()
                .map(|(d, rel)| walk_measure_rec(&d, &rel, filter_throwaway, &seen_shared))
                .sum::<u64>();
    }
    let workers = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).clamp(1, 8).min(subdirs.len());
    let queue = Mutex::new(subdirs);
    let partial_sum = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let q = &queue;
            let seen = &seen_shared;
            handles.push(s.spawn(move || {
                let mut acc = 0u64;
                loop {
                    let next = q.lock().unwrap().pop();
                    let Some((dir, rel)) = next else { break };
                    acc += walk_measure_rec(&dir, &rel, filter_throwaway, seen);
                }
                acc
            }));
        }
        handles.into_iter().map(|h| h.join().unwrap_or(0)).sum::<u64>()
    });
    root_files_bytes + partial_sum
}

pub fn disk_available_bytes(disk: &Path, backing: &str) -> Result<u64, String> {
    let mut target = disk.to_path_buf();
    while !target.as_os_str().is_empty() && !target.exists() {
        let Some(parent) = target.parent() else { break };
        if parent == target {
            break;
        }
        target = parent.to_path_buf();
    }
    let statvfs_avail = |p: &Path| -> Result<u64, String> {
        let c = CString::new(p.as_os_str().as_bytes()).map_err(|_| "NUL in path".to_string())?;
        let mut sv: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(c.as_ptr(), &mut sv) } != 0 {
            return Err(format!("statvfs {}: {}", p.display(), std::io::Error::last_os_error()));
        }
        Ok((sv.f_bavail as u64).saturating_mul(sv.f_frsize as u64))
    };
    let mut avail = statvfs_avail(&target)?;
    let env_backing = std::env::var("SBX_DISK_BACKING_DIR").unwrap_or_else(|_| "/sbx-disk-backing".into());
    let eff_backing = if !backing.is_empty() { backing } else { &env_backing };
    let back_path = Path::new(eff_backing);
    if !eff_backing.is_empty() && back_path.is_dir() {
        if let (Ok(st_b), Ok(st_t)) = (lstat_raw(back_path), lstat_raw(&target)) {
            if st_b.st_dev != st_t.st_dev {
                if let Ok(ba) = statvfs_avail(back_path) {
                    avail = avail.min(ba);
                }
            }
        }
    }
    Ok(avail)
}

pub fn check_disk_fit(disk: &Path, required_bytes: u64, backing: &str) -> Result<(), (i32, String)> {
    if required_bytes == 0 {
        return Ok(());
    }
    let avail = disk_available_bytes(disk, backing).map_err(|e| (1, e))?;
    if required_bytes > avail {
        let gib = (1024u64 * 1024 * 1024) as f64;
        return Err((
            EXIT_DISK_FULL,
            format!(
                "snapshot requires {:.2} GiB unpacked, but disk only has {:.2} GiB available (raise [nitro] disk_gib)",
                required_bytes as f64 / gib,
                avail as f64 / gib
            ),
        ));
    }
    Ok(())
}

pub fn disk_free_pct(disk: &Path) -> u64 {
    if let Ok(raw) = std::env::var("SBX_TEST_DISK_FREE_PCT") {
        if let Ok(pct) = raw.trim().parse::<u64>() {
            return pct;
        }
    }
    let mut target = disk.to_path_buf();
    while !target.as_os_str().is_empty() && !target.exists() {
        let Some(parent) = target.parent() else { break };
        if parent == target {
            break;
        }
        target = parent.to_path_buf();
    }
    let Ok(c) = CString::new(target.as_os_str().as_bytes()) else { return 100 };
    let mut sv: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut sv) } != 0 || sv.f_blocks == 0 {
        return 100;
    }
    ((sv.f_bavail as u128) * 100 / (sv.f_blocks as u128)) as u64
}

pub fn disk_nearly_full(path: &Path) -> bool {
    disk_available_bytes(path, "").is_ok_and(|b| b < 1024 * 1024)
}

pub struct PlanResult {
    pub kind: &'static str,
    pub reason: &'static str,
    pub needs_merge: bool,
    pub docker_mode: &'static str,
    pub docker_digest: String,
    pub upper_bytes: u64,
    pub docker_bytes: u64,
    pub base_bytes: u64,
}

#[allow(clippy::too_many_arguments)]
pub fn compute_plan(
    disk: &Path,
    meta_path: &str,
    upper_dir: Option<&Path>,
    docker_dir: Option<&Path>,
    base_dir: Option<&Path>,
    rebase_delta_bytes: u64,
    min_rebase_bytes: u64,
    rebase_ratio: f64,
) -> PlanResult {
    let meta = load_json_dict(meta_path);
    let has_base = meta.get("has_base").and_then(Value::as_bool).unwrap_or(false);
    let base_bytes = meta
        .get("base_bytes")
        .and_then(|v| v.as_u64().or_else(|| v.as_f64().map(|f| f as u64)))
        .unwrap_or(0);
    let has_docker = meta.get("has_docker").and_then(Value::as_bool).unwrap_or(false);
    let restore_docker_digest = meta
        .get("docker_digest")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    let eff_upper = upper_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(|| disk.join("upper"));
    let eff_docker = docker_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(|| disk.join("docker"));

    // Single-pass docker digest + bytes in parallel with upper bytes measurement.
    let (upper_bytes, (docker_digest, docker_bytes_all)) = std::thread::scope(|s| {
        let u_h = s.spawn(|| measure_upper_bytes(&eff_upper));
        let d_res = compute_docker_digest_and_bytes(&eff_docker);
        (u_h.join().unwrap_or(0), d_res)
    });

    let (kind, reason) = if !has_base {
        ("base", "initial")
    } else if upper_bytes >= rebase_delta_bytes {
        ("base", "large_delta")
    } else if base_bytes > 0
        && upper_bytes >= min_rebase_bytes.max((base_bytes as f64 * rebase_ratio) as u64)
    {
        ("base", "large_delta_ratio")
    } else {
        ("delta", "delta")
    };

    let docker_mode = if docker_digest.is_empty() {
        "none"
    } else if kind == "delta" && has_docker && docker_digest == restore_docker_digest {
        "inherit"
    } else {
        "new"
    };
    let mut needs_merge = kind == "base" && has_base;
    if kind == "base" && !needs_merge {
        let default_base = disk.join("base").join("upper");
        let base_upper = base_dir
            .map(Path::to_path_buf)
            .unwrap_or_else(|| default_base.clone());
        if base_upper.is_dir() {
            if base_dir.is_some() && base_upper != default_base {
                needs_merge = fs::read_dir(&base_upper)
                    .ok()
                    .and_then(|mut it| it.next())
                    .is_some();
            } else if measure_upper_bytes(&base_upper) > 0 {
                needs_merge = true;
            }
        }
    }

    PlanResult {
        kind,
        reason,
        needs_merge,
        docker_mode,
        docker_digest,
        upper_bytes,
        docker_bytes: if docker_mode == "new" { docker_bytes_all } else { 0 },
        base_bytes,
    }
}

#[derive(Serialize)]
struct PlanOutput {
    kind: &'static str,
    reason: &'static str,
    needs_merge: bool,
    docker_mode: &'static str,
    docker_digest: String,
    upper_bytes: u64,
    docker_bytes: u64,
}

fn sh_quote(s: &str) -> String {
    if s.is_empty() {
        return "''".into();
    }
    if s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b':' | b'@')) {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

fn next_arg<'a>(it: &mut impl Iterator<Item = &'a String>, flag: &str) -> Result<String, (i32, String)> {
    it.next().cloned().ok_or_else(|| (2, format!("sbx: missing value for {flag}")))
}

pub fn run_docker_digest(args: &[String]) -> Result<(), (i32, String)> {
    if args.len() != 1 {
        return Err((2, "usage: sbx-nfs docker-digest <dir>".into()));
    }
    let dir = Path::new(&args[0]);
    // A rollback keeps the directory when this is the digest of the archive it goes back to.
    if dir.parent().is_some_and(|disk| crate::docker_delta::known_to_differ(disk, dir)) {
        println!();
        return Ok(());
    }
    let (digest, _) = compute_docker_digest_and_bytes(dir);
    println!("{digest}");
    Ok(())
}

pub fn run_plan(args: &[String]) -> Result<(), (i32, String)> {
    let mut disk = String::new();
    let mut meta_path = String::new();
    let mut upper_dir = String::new();
    let mut docker_dir = String::new();
    let mut base_dir = String::new();
    let mut rebase_delta_bytes = DEFAULT_REBASE_DELTA_BYTES;
    let mut min_rebase_bytes = DEFAULT_MIN_REBASE_BYTES;
    let mut rebase_ratio = DEFAULT_REBASE_RATIO;
    let mut shell = false;

    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--disk" => disk = next_arg(&mut it, arg)?,
            "--meta" => meta_path = next_arg(&mut it, arg)?,
            "--upper-dir" => upper_dir = next_arg(&mut it, arg)?,
            "--docker-dir" => docker_dir = next_arg(&mut it, arg)?,
            "--base-dir" => base_dir = next_arg(&mut it, arg)?,
            "--rebase-delta-bytes" => {
                let v = next_arg(&mut it, arg)?;
                rebase_delta_bytes = v.parse().map_err(|_| (2, format!("sbx: invalid --rebase-delta-bytes {v:?}")))?;
            }
            "--min-rebase-bytes" => {
                let v = next_arg(&mut it, arg)?;
                min_rebase_bytes = v.parse().map_err(|_| (2, format!("sbx: invalid --min-rebase-bytes {v:?}")))?;
            }
            "--rebase-ratio" => {
                let v = next_arg(&mut it, arg)?;
                rebase_ratio = v.parse().map_err(|_| (2, format!("sbx: invalid --rebase-ratio {v:?}")))?;
            }
            "--shell" => shell = true,
            other => return Err((2, format!("sbx: unknown option {other:?}"))),
        }
    }
    if disk.is_empty() {
        return Err((2, "sbx: plan requires --disk".into()));
    }

    let p = compute_plan(
        Path::new(&disk),
        &meta_path,
        (!upper_dir.is_empty()).then(|| Path::new(&upper_dir)),
        (!docker_dir.is_empty()).then(|| Path::new(&docker_dir)),
        (!base_dir.is_empty()).then(|| Path::new(&base_dir)),
        rebase_delta_bytes,
        min_rebase_bytes,
        rebase_ratio,
    );
    let base_bytes = p.base_bytes;
    let out = PlanOutput {
        kind: p.kind,
        reason: p.reason,
        needs_merge: p.needs_merge,
        docker_mode: p.docker_mode,
        docker_digest: p.docker_digest,
        upper_bytes: p.upper_bytes,
        docker_bytes: p.docker_bytes,
    };
    if !shell {
        println!("{}", serde_json::to_string(&out).map_err(|e| (1, e.to_string()))?);
        return Ok(());
    }
    println!("SBX_KIND={}", sh_quote(out.kind));
    println!("SBX_REBASE_REASON={}", sh_quote(out.reason));
    println!("SBX_NEEDS_MERGE={}", u8::from(out.needs_merge));
    println!("SBX_DOCKER_MODE={}", sh_quote(out.docker_mode));
    println!("SBX_DOCKER_DIGEST={}", sh_quote(&out.docker_digest));
    println!("SBX_UPPER_BYTES={}", out.upper_bytes);
    println!("SBX_DOCKER_BYTES={}", out.docker_bytes);
    println!("SBX_BASE_BYTES={base_bytes}");
    Ok(())
}

pub fn run_check_fit(args: &[String]) -> Result<(), (i32, String)> {
    let mut disk = String::new();
    let mut backing = String::new();
    let mut direct_json = String::new();
    let mut restore_json = String::new();
    let mut skip_parts: HashSet<String> = HashSet::new();
    let mut skip_rafs = false;
    let mut phase = String::from("sync");
    let mut print_bytes = false;

    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--disk" => disk = next_arg(&mut it, arg)?,
            "--backing" => backing = next_arg(&mut it, arg)?,
            "--direct-json" => direct_json = next_arg(&mut it, arg)?,
            "--restore-json" => restore_json = next_arg(&mut it, arg)?,
            "--skip-part" => { skip_parts.insert(next_arg(&mut it, arg)?); }
            "--skip-rafs" => skip_rafs = true,
            "--phase" => {
                let p = next_arg(&mut it, arg)?;
                if !matches!(p.as_str(), "sync" | "async" | "all") {
                    return Err((2, format!("sbx: invalid --phase {p:?}")));
                }
                phase = p;
            }
            "--print-bytes" => print_bytes = true,
            other => return Err((2, format!("sbx: unknown option {other:?}"))),
        }
    }
    if disk.is_empty() {
        return Err((2, "sbx: check-fit requires --disk".into()));
    }

    let mut req_bytes = 0u64;
    if !direct_json.is_empty() && Path::new(&direct_json).is_file() && fs::metadata(&direct_json).is_ok_and(|m| m.len() > 0) {
        let spec = load_json_dict(&direct_json);
        if !spec.is_empty() {
            let layers = crate::restore::normalize_direct_layers(&Value::Object(spec), Path::new(&disk), None, "")
                .map_err(|e| (1, e))?;
            for l in layers {
                if (phase == "all" || l.phase == phase)
                    && !skip_parts.contains(&l.name)
                    && !(skip_rafs && l.format == "rafs")
                {
                    req_bytes = req_bytes.saturating_add(l.unpacked_bytes.max(l.size_bytes));
                }
            }
        }
    } else if !restore_json.is_empty() && Path::new(&restore_json).is_file() && fs::metadata(&restore_json).is_ok_and(|m| m.len() > 0) {
        let spec = load_json_dict(&restore_json);
        for p_name in ["base", "delta", "docker"] {
            if skip_parts.contains(p_name) {
                continue;
            }
            if let Some(ps) = spec.get(p_name).and_then(Value::as_object) {
                let fmt = ps.get("format").and_then(Value::as_str).unwrap_or("").trim().to_ascii_lowercase();
                if skip_rafs && fmt == "rafs" {
                    continue;
                }
                let unp = ps.get("unpackedBytes").and_then(|v| v.as_u64().or_else(|| v.as_f64().map(|f| f as u64))).unwrap_or(0);
                req_bytes = req_bytes.saturating_add(unp);
            }
        }
    }

    if print_bytes {
        println!("{req_bytes}");
        return Ok(());
    }
    check_disk_fit(Path::new(&disk), req_bytes, &backing)
}
