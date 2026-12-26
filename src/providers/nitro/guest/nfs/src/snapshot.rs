//! End-to-end snapshot orchestrator (`sbx-nfs snapshot`).
//!
//! Absorbs `launch-snapshot.sh`: CoW XFS reflink capture/pruning, in-process planning,
//! tar merge or RAFS virtual rebase, parallel `upper` + `docker` streaming uploads
//! (with exit-75 `--sync-s3` retry), `/commit`/`/abort`, and timing emission.

use crate::docker_delta;
use crate::helpers::utc_iso_now;
use crate::merge;
use crate::pack::{run_pack_with_sink, url_encode, PackArgs, PackMeta};
use crate::plan::{
    compute_plan, disk_free_pct, measure_dir_bytes, run_docker_digest, run_plan, DEFAULT_MIN_REBASE_BYTES,
    DEFAULT_REBASE_DELTA_BYTES, DEFAULT_REBASE_RATIO,
};
use crate::rafs::CompAlgo;
use crate::upload::{default_part_size, run_upload_stream, UploadArgs, LOCAL_WRITE_THROUGH_RETRY_EXIT};
use serde_json::{json, Value};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::FromRawFd;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

const DEFAULT_LAZY_MIN_BYTES: u64 = 64 * 1024 * 1024;
const UPPER_EXCLUDES: &[&str] = &[
    "--exclude=upper/tmp/*",
    "--exclude=upper/var/tmp/*",
    "--exclude=upper/var/cache/apt/archives/*.deb",
    "--exclude=upper/var/cache/apt/archives/partial/*",
    "--exclude=upper/var/lib/apt/lists/*",
    "--exclude=upper/var/log/journal/*",
];

struct SnapshotArgs {
    snap_id: String,
    disk: PathBuf,
    run_dir: PathBuf,
    nitro_dir: PathBuf,
    snapshot_dir: PathBuf,
    is_exit: bool,
    stop_first: bool,
    skip_health: bool,
}

fn next_val<'a>(it: &mut impl Iterator<Item = &'a String>, flag: &str) -> Result<String, (i32, String)> {
    it.next().cloned().ok_or_else(|| (2, format!("sbx: missing value for {flag}")))
}

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn env_u64_default(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(default)
}

fn read_trimmed(path: &Path) -> String {
    fs::read_to_string(path).map(|s| s.trim().to_string()).unwrap_or_default()
}

fn find_exec_in_path(name: &str) -> Option<PathBuf> {
    let paths = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&paths) {
        let p = dir.join(name);
        if let Ok(md) = fs::metadata(&p) {
            if md.is_file() && (md.permissions().mode() & 0o111) != 0 {
                return Some(p);
            }
        }
    }
    None
}

fn is_safe_snap_id(id: &str) -> bool {
    !id.is_empty() && id != "." && id != ".." && !id.starts_with('.') && !id.contains('/')
}

fn clean_stale_rb_trash(disk: &Path) {
    let Ok(rd) = fs::read_dir(disk) else { return };
    for ent in rd.flatten() {
        let name = ent.file_name();
        if name.as_bytes().starts_with(b".rb-trash.") {
            let p = ent.path();
            if p.is_symlink() || !p.is_dir() {
                let _ = fs::remove_file(&p);
            } else {
                let _ = fs::remove_dir_all(&p);
            }
        }
    }
}

pub(crate) fn prune_local_snapshots(disk: &Path, max_keep: usize, min_free_pct: u64) {
    let snaps_root = disk.join(".snapshots");
    if snaps_root.is_dir() {
        let mut entries: Vec<(SystemTime, PathBuf)> = Vec::new();
        if let Ok(rd) = fs::read_dir(&snaps_root) {
            for ent in rd.flatten() {
                let p = ent.path();
                let mtime = fs::symlink_metadata(&p)
                    .and_then(|m| m.modified())
                    .unwrap_or(SystemTime::UNIX_EPOCH);
                entries.push((mtime, p));
            }
        }
        // Oldest first (`ls -1tr`).
        entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let total = entries.len();
        let mut free_pct = disk_free_pct(disk);
        for (idx, (_, path)) in entries.into_iter().enumerate() {
            if (total - idx) <= max_keep && free_pct >= min_free_pct {
                break;
            }
            let _ = fs::remove_dir_all(&path);
            free_pct = disk_free_pct(disk);
        }
    }
    if disk_free_pct(disk) < min_free_pct {
        clean_stale_rb_trash(disk);
    }
}

fn apply_live_bg_priority() {
    #[cfg(unix)]
    unsafe {
        let _ = libc::setpriority(libc::PRIO_PROCESS, 0, 19);
    }
    #[cfg(target_os = "linux")]
    unsafe {
        // IOPRIO_WHO_PROCESS = 1, IOPRIO_CLASS_IDLE = 3 (shifted left 13 bits).
        let _ = libc::syscall(libc::SYS_ioprio_set, 1 as libc::c_long, 0 as libc::c_long, (3i64 << 13) as libc::c_long);
    }
}

fn dir_nonempty(dir: &Path) -> bool {
    fs::read_dir(dir).ok().and_then(|mut it| it.next()).is_some()
}

struct CowCapture {
    snap_dir: Option<PathBuf>,
    retain: bool,
    mode: &'static str,
    docker_failed: bool,
    upper_parent: PathBuf,
    upper_dir: PathBuf,
    docker_parent: PathBuf,
    docker_dir: PathBuf,
    cow_ms: u128,
}

fn cow_capture(disk: &Path, disk_fs: &str, snap_id: &str, pre_keep: usize, min_free_pct: u64) -> CowCapture {
    let default_upper = disk.join("upper");
    let default_docker = disk.join("docker");
    let mut out = CowCapture {
        snap_dir: None,
        retain: false,
        mode: "live_direct",
        docker_failed: false,
        upper_parent: disk.to_path_buf(),
        upper_dir: default_upper.clone(),
        docker_parent: disk.to_path_buf(),
        docker_dir: default_docker.clone(),
        cow_ms: 0,
    };
    if !is_safe_snap_id(snap_id) || disk_fs != "xfs" {
        return out;
    }

    let snap_path = disk.join(".snapshots").join(snap_id);
    prune_local_snapshots(disk, pre_keep, min_free_pct);
    let t0 = Instant::now();
    let _ = fs::remove_dir_all(&snap_path);
    if fs::create_dir_all(&snap_path).is_ok() {
        let snap_upper = snap_path.join("upper");
        let cp_ok = Command::new("cp")
            .args(["-a", "--reflink=always"])
            .arg(&default_upper)
            .arg(&snap_upper)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if cp_ok {
            out.upper_parent = snap_path.clone();
            out.upper_dir = snap_upper;
            out.snap_dir = Some(snap_path.clone());
            out.retain = true;
            out.mode = "xfs_reflink";
            if default_docker.is_dir() && dir_nonempty(&default_docker) {
                let tmp_dk = snap_path.join("docker.tmp");
                let dst_dk = snap_path.join("docker");
                let dk_ok = Command::new("cp")
                    .args(["-a", "--reflink=always"])
                    .arg(&default_docker)
                    .arg(&tmp_dk)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success())
                    && fs::rename(&tmp_dk, &dst_dk).is_ok();
                if dk_ok {
                    out.docker_parent = snap_path;
                    out.docker_dir = dst_dk;
                } else {
                    let _ = fs::remove_dir_all(&tmp_dk);
                    let _ = fs::remove_dir_all(&dst_dk);
                    out.docker_failed = true;
                }
            }
        } else {
            let _ = fs::remove_dir_all(&snap_path);
        }
    }
    out.cow_ms = t0.elapsed().as_millis();
    out
}

async fn poll_sidecar_health(client: &reqwest::Client, url: &str, token: &str, max_tries: usize) -> Result<(), String> {
    let health_url = format!("{}/health", url.trim_end_matches('/'));
    let mut tries = 0usize;
    loop {
        let attempt_to = match tries {
            0 => Duration::from_millis(100),
            1 => Duration::from_millis(150),
            2 => Duration::from_millis(300),
            _ => Duration::from_secs(3),
        };
        let (code, timed_out) = match tokio::time::timeout(
            attempt_to,
            client.get(&health_url).header("X-Sbx-Snapshot-Token", token).send(),
        )
        .await
        {
            Ok(Ok(resp)) => (resp.status().as_u16(), false),
            Ok(Err(_)) => (0, false),
            Err(_) => (0, true),
        };
        match code {
            200 => return Ok(()),
            0 | 502 | 503 | 504 => {
                let fast_retry = timed_out && tries < 3;
                tries += 1;
                if tries > max_tries {
                    return Err("snapshot sidecar did not become ready".into());
                }
                if !fast_retry {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
            _ => return Err("snapshot sidecar did not become ready".into()),
        }
    }
}

async fn abort_snapshot_best_effort(client: &reqwest::Client, url: &str, token: &str, enc_id: &str) {
    let abort_url = format!("{}/abort?id={enc_id}", url.trim_end_matches('/'));
    let _ = client
        .post(&abort_url)
        .timeout(Duration::from_secs(10))
        .header("X-Sbx-Snapshot-Token", token)
        .header("Content-Length", "0")
        .send()
        .await;
}

fn pick_compression() -> &'static str {
    if find_exec_in_path("zstd").is_some() {
        "zstd"
    } else {
        "gzip"
    }
}

fn compressor_cmd(comp: &str, is_live: bool) -> (&'static str, &'static [&'static str]) {
    if comp == "zstd" {
        if is_live {
            ("zstd", &["-T2", "-1", "-c"])
        } else {
            ("zstd", &["-T0", "-1", "-c"])
        }
    } else if find_exec_in_path("pigz").is_some() {
        if is_live {
            ("pigz", &["-p", "2", "-1", "-c"])
        } else {
            ("pigz", &["-1", "-c"])
        }
    } else {
        ("gzip", &["-1", "-c"])
    }
}

fn make_upload_args(
    url: &str,
    token_file: &Path,
    snap_id: &str,
    comp: &str,
    part: &str,
    format: &str,
    sync_s3: bool,
) -> UploadArgs {
    UploadArgs {
        url: url.to_string(),
        token_file: token_file.to_string_lossy().into_owned(),
        snap_id: snap_id.to_string(),
        compression: comp.to_string(),
        part: part.to_string(),
        format: format.to_string(),
        toc_meta_file: String::new(),
        part_size_bytes: default_part_size(),
        workers: crate::upload::DEFAULT_UPLOAD_WORKERS,
        timeout_secs: 60.0,
        proxy_only: false,
        sync_s3,
        local_keys_file: String::new(),
    }
}

struct ChildReader {
    stdout: std::process::ChildStdout,
}

impl Read for ChildReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stdout.read(buf)
    }
}

pub(crate) fn exit_status_to_rc(s: std::process::ExitStatus) -> i32 {
    s.code().unwrap_or_else(|| 128 + s.signal().unwrap_or(1))
}

pub(crate) fn tar_exit_ok(tar_rc: i32, allow_warn: bool) -> bool {
    tar_rc == 0 || (allow_warn && tar_rc == 1)
}

#[allow(clippy::too_many_arguments)]
async fn upload_tar_part_once(
    url: &str,
    token_file: &Path,
    snap_id: &str,
    comp: &str,
    part: &str,
    src_parent: &Path,
    is_live: bool,
    allow_warn: bool,
    before: Option<&Path>,
    sync_s3: bool,
) -> Result<Option<String>, (i32, String)> {
    // A compressed archive to send before this one: frames that follow each other are read as one.
    let before: Box<dyn Read + Send> = match before {
        Some(p) => Box::new(File::open(p).map_err(|e| (1, format!("open {}: {e}", p.display())))?),
        None => Box::new(io::empty()),
    };
    let mut tar_cmd = Command::new("tar");
    if cfg!(target_os = "linux") {
        tar_cmd.args([
            "--xattrs",
            "--xattrs-include=*",
            "--xattrs-exclude=security.selinux",
            "--numeric-owner",
            "--warning=no-file-changed",
            "--warning=no-file-removed",
        ]);
    } else {
        tar_cmd.arg("--numeric-owner");
    }
    if part == "upper" {
        tar_cmd.args(UPPER_EXCLUDES);
    }
    tar_cmd
        .args(["-cf", "-", "-C"])
        .arg(src_parent)
        .arg(part)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    let mut tar_child = tar_cmd
        .spawn()
        .map_err(|e| (1, format!("spawn tar for {part}: {e}")))?;
    let tar_stdout = tar_child.stdout.take().unwrap();

    let (comp_bin, comp_args) = compressor_cmd(comp, is_live);
    let mut comp_child = match Command::new(comp_bin)
        .args(comp_args)
        .stdin(Stdio::from(tar_stdout))
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            let _ = tar_child.kill();
            let _ = tar_child.wait();
            return Err((1, format!("spawn {comp_bin} for {part}: {e}")));
        }
    };
    let comp_stdout = comp_child.stdout.take().unwrap();

    let up_args = make_upload_args(url, token_file, snap_id, comp, part, "tar", sync_s3);
    let reader: Arc<Mutex<Box<dyn Read + Send>>> =
        Arc::new(Mutex::new(Box::new(before.chain(ChildReader { stdout: comp_stdout }))));
    let up_res = run_upload_stream(up_args, reader, None).await;

    // Ensure children terminate cleanly if upload aborted early (e.g. exit 75).
    if up_res.is_err() {
        let _ = comp_child.kill();
        let _ = tar_child.kill();
    }
    let (comp_rc, tar_rc) = tokio::task::spawn_blocking(move || {
        let c = comp_child.wait().ok().map(exit_status_to_rc).unwrap_or(1);
        let t = tar_child.wait().ok().map(exit_status_to_rc).unwrap_or(1);
        (c, t)
    })
    .await
    .unwrap_or((1, 1));

    if let Err((75, msg)) = up_res {
        return Err((LOCAL_WRITE_THROUGH_RETRY_EXIT, msg));
    }
    let put_rc = if up_res.is_ok() { 0 } else { 1 };
    let tar_ok = tar_exit_ok(tar_rc, allow_warn);
    if tar_ok && comp_rc == 0 && up_res.is_ok() {
        return Ok(up_res.unwrap());
    }
    if let Err((_, ref e)) = up_res {
        eprintln!("sbx: snapshot {part} upload error: {e}");
    }
    Err((1, format!("snapshot {part} upload failed (tar={tar_rc} compress={comp_rc} upload={put_rc})")))
}

#[allow(clippy::too_many_arguments)]
async fn upload_tar_part(
    url: &str,
    token_file: &Path,
    snap_id: &str,
    comp: &str,
    part: &str,
    src_parent: &Path,
    is_live: bool,
    allow_warn: bool,
    before: Option<&Path>,
) -> Result<Option<String>, String> {
    match upload_tar_part_once(url, token_file, snap_id, comp, part, src_parent, is_live, allow_warn, before, false).await {
        Ok(k) => Ok(k),
        Err((LOCAL_WRITE_THROUGH_RETRY_EXIT, _)) => {
            eprintln!("sbx: local blob-cache write-through rejected large {part} stream (code=75); retrying sync S3");
            upload_tar_part_once(url, token_file, snap_id, comp, part, src_parent, is_live, allow_warn, before, true)
                .await
                .map_err(|(_, m)| m)
        }
        Err((_, m)) => Err(m),
    }
}

fn make_rafs_pack_args(
    src_upper: &Path,
    base_dir: Option<&Path>,
    is_live: bool,
    allow_warn: bool,
    direct: Option<(&str, &Path, &str)>,
) -> PackArgs {
    let mut args = PackArgs {
        src: src_upper.to_string_lossy().into_owned(),
        base_dir: base_dir
            .filter(|p| p.is_dir())
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default(),
        compressor: CompAlgo::Lz4Block,
        threads: if is_live { 4 } else { 0 },
        exclude_throwaway: true,
        live: is_live || allow_warn,
        ..PackArgs::default()
    };
    if let Some((url, tok_file, snap_id)) = direct {
        args.upload_url = url.to_string();
        args.token_file = tok_file.to_string_lossy().into_owned();
        args.snap_id = snap_id.to_string();
        args.compression_label = "zstd".into();
    }
    args
}

fn make_cloexec_pipe() -> io::Result<(i32, i32)> {
    let mut fds = [0i32; 2];
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
        return Ok((fds[0], fds[1]));
    }
    #[cfg(not(target_os = "linux"))]
    {
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        for fd in fds {
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            if flags >= 0 {
                let _ = unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
            }
        }
        Ok((fds[0], fds[1]))
    }
}

async fn upload_rafs_pipe_once(
    url: &str,
    token_file: &Path,
    snap_id: &str,
    src_upper: &Path,
    base_dir: Option<&Path>,
    is_live: bool,
    allow_warn: bool,
    sync_s3: bool,
) -> Result<(Option<String>, Option<PackMeta>), (i32, String)> {
    let (rfd, wfd) = make_cloexec_pipe()
        .map_err(|e| (1, format!("pipe failed: {e}")))?;
    let rfile = unsafe { File::from_raw_fd(rfd) };
    let wfile = unsafe { File::from_raw_fd(wfd) };

    let meta_slot: Arc<Mutex<Option<PackMeta>>> = Arc::new(Mutex::new(None));
    let pack_meta_slot = meta_slot.clone();
    let pack_args = make_rafs_pack_args(src_upper, base_dir, is_live, allow_warn, None);
    let pack_jh = std::thread::spawn(move || {
        run_pack_with_sink(pack_args, Some(Box::new(wfile)), Some(pack_meta_slot))
    });

    let up_args = make_upload_args(url, token_file, snap_id, "zstd", "upper", "rafs", sync_s3);
    let reader: Arc<Mutex<Box<dyn Read + Send>>> = Arc::new(Mutex::new(Box::new(rfile)));
    let up_res = run_upload_stream(up_args, reader.clone(), Some(meta_slot.clone())).await;
    // Drop reader fd before joining pack thread so early upload failures unblock the packer via EPIPE.
    drop(reader);

    let pack_res = tokio::task::spawn_blocking(move || pack_jh.join())
        .await
        .map_err(|e| (1, format!("snapshot rafs pack join failed: {e}")))?
        .map_err(|_| (1, "snapshot rafs pack thread panicked".to_string()))?;

    match (up_res, pack_res) {
        (Err((75, msg)), _) => Err((LOCAL_WRITE_THROUGH_RETRY_EXIT, msg)),
        (Ok(local_key), Ok(pack_out)) => {
            let meta = meta_slot.lock().unwrap().clone().unwrap_or(pack_out.meta);
            Ok((local_key, Some(meta)))
        }
        (Err((_, umsg)), Ok(_)) => Err((1, format!("snapshot rafs upload failed ({umsg})"))),
        (Err((_, umsg)), Err(e)) if e.message.contains("Broken pipe") => {
            Err((1, format!("snapshot rafs upload failed ({umsg})")))
        }
        (_, Err(e)) => {
            let tail = e.message.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or(&e.message);
            Err((1, format!("snapshot rafs pack failed ({tail})")))
        }
    }
}

async fn upload_rafs_part(
    url: &str,
    token_file: &Path,
    snap_id: &str,
    src_upper: &Path,
    base_dir: Option<&Path>,
    is_live: bool,
    allow_warn: bool,
) -> Result<(Option<String>, Option<PackMeta>), String> {
    let direct_enabled = std::env::var("SBX_LAZY_DIRECT_UPLOAD").as_deref() != Ok("0");
    let mut skip_local = false;
    if direct_enabled {
        let direct_args = make_rafs_pack_args(
            src_upper,
            base_dir,
            is_live,
            allow_warn,
            Some((url, token_file, snap_id)),
        );
        let direct_res = tokio::task::spawn_blocking(move || run_pack_with_sink(direct_args, None, None))
            .await
            .map_err(|e| format!("snapshot rafs pack join failed: {e}"))?;
        match direct_res {
            Ok(res) => return Ok((res.local_key, Some(res.meta))),
            Err(e) if e.exit_code == LOCAL_WRITE_THROUGH_RETRY_EXIT => {
                eprintln!("sbx: local blob-cache write-through rejected large rafs object (code=75); retrying sync S3");
                return upload_rafs_pipe_once(url, token_file, snap_id, src_upper, base_dir, is_live, allow_warn, true)
                    .await
                    .map_err(|(_, m)| m);
            }
            Err(e) if e.exit_code == 76 => {
                skip_local = true;
            }
            Err(e) => {
                let tail = e.message.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or(&e.message);
                return Err(format!("snapshot rafs pack failed ({tail})"));
            }
        }
    }

    match upload_rafs_pipe_once(url, token_file, snap_id, src_upper, base_dir, is_live, allow_warn, skip_local).await {
        Ok(v) => Ok(v),
        Err((LOCAL_WRITE_THROUGH_RETRY_EXIT, _)) => {
            eprintln!("sbx: local blob-cache write-through rejected large rafs object (code=75); retrying sync S3");
            upload_rafs_pipe_once(url, token_file, snap_id, src_upper, base_dir, is_live, allow_warn, true)
                .await
                .map_err(|(_, m)| m)
        }
        Err((_, m)) => Err(m),
    }
}

fn parse_snapshot_args(args: &[String]) -> Result<SnapshotArgs, (i32, String)> {
    let run_default = env_nonempty("SBX_RUN_DIR").unwrap_or_else(|| "/run".into());
    let mut snap_id = String::new();
    let mut disk = env_nonempty("SBX_DISK_DIR").unwrap_or_else(|| "/sbx-disk".into());
    let mut run_dir: Option<String> = None;
    let mut nitro_dir: Option<String> = None;
    let mut snapshot_dir: Option<String> = None;
    let mut is_exit = false;
    let mut stop_first = false;
    let mut skip_health = false;

    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--id" => snap_id = next_val(&mut it, arg)?,
            "--disk" => disk = next_val(&mut it, arg)?,
            "--run-dir" => run_dir = Some(next_val(&mut it, arg)?),
            "--nitro-dir" => nitro_dir = Some(next_val(&mut it, arg)?),
            "--snapshot-dir" => snapshot_dir = Some(next_val(&mut it, arg)?),
            "--exit" => is_exit = true,
            "--stop-first" => stop_first = true,
            "--skip-health" => skip_health = true,
            other => return Err((2, format!("unknown snapshot option {other:?}"))),
        }
    }
    if snap_id.is_empty() {
        return Err((2, "snapshot requires --id".into()));
    }
    let eff_run = run_dir.unwrap_or(run_default);
    let eff_nitro = nitro_dir
        .or_else(|| env_nonempty("SBX_NITRO_DIR"))
        .unwrap_or_else(|| format!("{}/sbx-nitro", eff_run.trim_end_matches('/')));
    let eff_snap = snapshot_dir
        .or_else(|| env_nonempty("SBX_SNAPSHOT_DIR"))
        .unwrap_or_else(|| format!("{}/sbx-snapshot", eff_run.trim_end_matches('/')));
    Ok(SnapshotArgs {
        snap_id,
        disk: PathBuf::from(disk),
        run_dir: PathBuf::from(eff_run),
        nitro_dir: PathBuf::from(eff_nitro),
        snapshot_dir: PathBuf::from(eff_snap),
        is_exit,
        stop_first,
        skip_health,
    })
}

async fn run_snapshot_async(args: SnapshotArgs) -> Result<(), (i32, String)> {
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
    let t_total = Instant::now();
    let is_live = !args.is_exit && !args.stop_first;

    let enc_snap_id = url_encode(&args.snap_id);
    let url = read_trimmed(&args.nitro_dir.join("snapshot-url"));
    let token_file = args.snapshot_dir.join("token");
    let token = read_trimmed(&token_file);
    if url.is_empty() || token.is_empty() {
        return Err((1, "snapshot sidecar config missing".into()));
    }
    let disk_fs = {
        let s = read_trimmed(&args.run_dir.join("sbx-disk-fs"));
        if s.is_empty() { String::from("ext4") } else { s }
    };
    let disk_mode = {
        let s = read_trimmed(&args.nitro_dir.join("disk-mode"));
        if s.is_empty() { String::from("ebs") } else { s }
    };

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(5))
        .build()
        .map_err(|e| (1, format!("build HTTP client: {e}")))?;
    if !args.skip_health {
        poll_sidecar_health(&client, &url, &token, 1200)
            .await
            .map_err(|m| (1, m))?;
    }

    let _ = fs::create_dir_all(args.disk.join("upper"));
    let _ = fs::create_dir_all(args.disk.join("docker"));

    let mut sync_ms = 0u128;
    if !is_live && disk_mode != "ephemeral" {
        let t0 = Instant::now();
        match Command::new("sync").status() {
            Ok(_) => {}
            Err(_) => unsafe { libc::sync() },
        }
        sync_ms = t0.elapsed().as_millis();
    }

    let max_keep = env_u64_default("SBX_LOCAL_COW_SNAPSHOTS", 3) as usize;
    let min_free = env_u64_default("SBX_LOCAL_COW_MIN_FREE_PCT", 20);
    let mut cow = if is_live {
        cow_capture(&args.disk, &disk_fs, &args.snap_id, max_keep.saturating_sub(1), min_free)
    } else {
        CowCapture {
            snap_dir: None,
            retain: false,
            mode: "live_direct",
            docker_failed: false,
            upper_parent: args.disk.clone(),
            upper_dir: args.disk.join("upper"),
            docker_parent: args.disk.clone(),
            docker_dir: args.disk.join("docker"),
            cow_ms: 0,
        }
    };

    let lazy_base_mnt = read_trimmed(&args.run_dir.join("sbx-base-lazy-mount"));
    let eff_base_dir = if !lazy_base_mnt.is_empty() {
        PathBuf::from(&lazy_base_mnt)
    } else {
        args.disk.join("base").join("upper")
    };

    let meta_path = args.nitro_dir.join("restore-meta.json").to_string_lossy().into_owned();
    let t_plan = Instant::now();
    let mut plan = compute_plan(
        &args.disk,
        &meta_path,
        Some(&cow.upper_dir),
        Some(&cow.docker_dir),
        Some(&eff_base_dir),
        DEFAULT_REBASE_DELTA_BYTES,
        DEFAULT_MIN_REBASE_BYTES,
        DEFAULT_REBASE_RATIO,
    );
    let comp = pick_compression();
    let mut docker_delta: Option<docker_delta::Staged> = None;
    let mut docker_whole = String::new();
    if plan.kind == "delta" && plan.docker_mode != "none" {
        let found = if is_live {
            // The directory is in use, or a copy of it is read: no difference is made of it.
            if plan.docker_mode == "inherit" && docker_delta::known_to_differ(&args.disk, &args.disk.join("docker")) {
                docker_delta::Plan::Whole("it changed".into())
            } else {
                docker_delta::Plan::Unknown
            }
        } else {
            docker_delta::plan(&args.disk, &cow.docker_dir, &meta_path, compressor_cmd(comp, false))
        };
        match found {
            docker_delta::Plan::Unknown => {}
            docker_delta::Plan::Same => plan.docker_mode = "inherit",
            docker_delta::Plan::Changed(staged) => {
                plan.docker_mode = "inherit";
                docker_delta = Some(staged);
            }
            docker_delta::Plan::Whole(why) => {
                plan.docker_mode = "new";
                docker_whole = why;
            }
        }
        if plan.docker_mode == "inherit" {
            plan.docker_bytes = 0;
        } else if plan.docker_bytes == 0 {
            plan.docker_bytes = measure_dir_bytes(&cow.docker_dir, false);
        }
    }
    // Size and mtime are the same, the content is not: under the digest of the archive it came from, a
    // rollback would take one for the other, and the next difference would be to the wrong one.
    if plan.docker_mode == "new" && docker_delta::differs_under(&plan.docker_digest, &args.disk, &meta_path) {
        plan.docker_digest = docker_delta::digest_of_its_own(&plan.docker_digest, &args.snap_id);
    }
    let plan_ms = t_plan.elapsed().as_millis();

    if plan.needs_merge {
        cow.retain = false;
    }
    if plan.docker_mode == "new" && cow.docker_failed {
        cow.retain = false;
    }
    let allow_upper_warn = !(cow.mode == "xfs_reflink" && !plan.needs_merge);
    let allow_docker_warn = !(cow.mode == "xfs_reflink"
        && !plan.needs_merge
        && cow.snap_dir.as_deref() == Some(cow.docker_parent.as_path()));

    let req_fmt = env_nonempty("SBX_SNAPSHOT_FORMAT")
        .or_else(|| {
            let s = read_trimmed(&args.nitro_dir.join("snapshot-format"));
            (!s.is_empty()).then_some(s)
        })
        .unwrap_or_else(|| "auto".into());
    let min_lazy_bytes = env_u64_default("SBX_LAZY_MIN_BYTES", DEFAULT_LAZY_MIN_BYTES);
    let est_upper_bytes = plan
        .upper_bytes
        .saturating_add(if plan.needs_merge { plan.base_bytes } else { 0 });
    let mut upper_fmt = "tar";
    if plan.kind == "base" {
        if req_fmt == "rafs" {
            upper_fmt = "rafs";
        } else if req_fmt == "auto"
            && std::env::var("SBX_DISABLE_NFS").as_deref() != Ok("1")
            && (est_upper_bytes >= min_lazy_bytes || !lazy_base_mnt.is_empty())
        {
            upper_fmt = "rafs";
        }
    }

    let mut upper_bytes = plan.upper_bytes + docker_delta.as_ref().map_or(0, |d| d.unpacked_bytes);
    let mut upper_src = cow.upper_parent.clone();
    let mut rafs_base_dir: Option<PathBuf> = None;
    let mut stage_dir: Option<PathBuf> = None;
    let mut merge_ms = 0u128;

    let abort_cleanup = |stage: &Option<PathBuf>, cow_dir: &Option<PathBuf>| {
        if let Some(s) = stage {
            let _ = fs::remove_dir_all(s);
        }
        if let Some(c) = cow_dir {
            let _ = fs::remove_dir_all(c);
        }
    };

    if plan.needs_merge && upper_fmt == "rafs" {
        merge_ms = 0;
        if eff_base_dir.is_dir() {
            rafs_base_dir = Some(eff_base_dir.clone());
        }
    } else if plan.needs_merge {
        let stage = args.disk.join(format!(".merge-stage-{}", std::process::id()));
        let _ = fs::remove_dir_all(&stage);
        if let Err(e) = fs::create_dir_all(&stage) {
            abort_cleanup(&None, &cow.snap_dir);
            return Err((1, format!("create merge stage: {e}")));
        }
        let t_merge = Instant::now();
        match merge::merge_layers(
            &args.disk,
            &stage,
            Some(&cow.upper_dir),
            Some(&eff_base_dir),
            "trusted.overlay.opaque",
            "",
        ) {
            Ok((_, merged_bytes)) => {
                upper_bytes = merged_bytes;
                merge_ms = t_merge.elapsed().as_millis();
                upper_src = stage.clone();
                stage_dir = Some(stage);
            }
            Err(e) => {
                let _ = fs::remove_dir_all(&stage);
                abort_cleanup(&None, &cow.snap_dir);
                return Err((1, format!("merging base and delta failed: {e}")));
            }
        }
    }

    let mut local_keys: Vec<String> = Vec::new();
    let pack_meta: Option<PackMeta>;
    let upload_upper_ms: u128;
    let mut upload_docker_ms = 0u128;

    let upper_src_dir = upper_src.join("upper");
    if plan.docker_mode == "new" {
        let (u_url, u_tok, u_id, u_src, u_src_dir, u_base, u_fmt, u_comp) = (
            url.clone(),
            token_file.clone(),
            args.snap_id.clone(),
            upper_src.clone(),
            upper_src_dir.clone(),
            rafs_base_dir.clone(),
            upper_fmt,
            comp,
        );
        let u_jh = tokio::spawn(async move {
            let t0 = Instant::now();
            let res = if u_fmt == "rafs" {
                upload_rafs_part(&u_url, &u_tok, &u_id, &u_src_dir, u_base.as_deref(), is_live, allow_upper_warn).await
            } else {
                upload_tar_part(&u_url, &u_tok, &u_id, u_comp, "upper", &u_src, is_live, allow_upper_warn, None)
                    .await
                    .map(|k| (k, None))
            };
            (res, t0.elapsed().as_millis())
        });
        let (d_url, d_tok, d_id, d_parent, d_comp) = (
            url.clone(),
            token_file.clone(),
            args.snap_id.clone(),
            cow.docker_parent.clone(),
            comp,
        );
        let d_jh = tokio::spawn(async move {
            let t0 = Instant::now();
            let res = upload_tar_part(&d_url, &d_tok, &d_id, d_comp, "docker", &d_parent, is_live, allow_docker_warn, None).await;
            (res, t0.elapsed().as_millis())
        });
        let (u_join, d_join) = tokio::join!(u_jh, d_jh);
        let u_out = u_join.unwrap_or_else(|e| (Err(format!("upper upload task failed: {e}")), 0));
        let d_out = d_join.unwrap_or_else(|e| (Err(format!("docker upload task failed: {e}")), 0));
        upload_upper_ms = u_out.1;
        upload_docker_ms = d_out.1;
        match (u_out.0, d_out.0) {
            (Ok((uk, pm)), Ok(dk)) => {
                if let Some(k) = uk {
                    local_keys.push(k);
                }
                if let Some(k) = dk {
                    local_keys.push(k);
                }
                pack_meta = pm;
            }
            (u_res, d_res) => {
                abort_cleanup(&stage_dir, &cow.snap_dir);
                abort_snapshot_best_effort(&client, &url, &token, &enc_snap_id).await;
                let msg = u_res.err().or_else(|| d_res.err()).unwrap_or_else(|| "snapshot upload failed".into());
                return Err((1, msg));
            }
        }
    } else {
        let t0 = Instant::now();
        let u_res = if upper_fmt == "rafs" {
            upload_rafs_part(
                &url,
                &token_file,
                &args.snap_id,
                &upper_src_dir,
                rafs_base_dir.as_deref(),
                is_live,
                allow_upper_warn,
            )
            .await
        } else {
            upload_tar_part(
                &url,
                &token_file,
                &args.snap_id,
                comp,
                "upper",
                &upper_src,
                is_live,
                allow_upper_warn,
                docker_delta.as_ref().map(|d| d.archive.as_path()),
            )
            .await
            .map(|k| (k, None))
        };
        upload_upper_ms = t0.elapsed().as_millis();
        match u_res {
            Ok((uk, pm)) => {
                if let Some(k) = uk {
                    local_keys.push(k);
                }
                pack_meta = pm;
            }
            Err(msg) => {
                abort_cleanup(&stage_dir, &cow.snap_dir);
                abort_snapshot_best_effort(&client, &url, &token, &enc_snap_id).await;
                return Err((1, msg));
            }
        }
    }

    let docker_sent = match (&docker_delta, plan.docker_mode) {
        (Some(d), _) => format!("delta docker_delta_bytes={}", fs::metadata(&d.archive).map_or(0, |m| m.len())),
        (None, "new") if !docker_whole.is_empty() => format!("new docker_why={}", docker_whole.replace(char::is_whitespace, "_")),
        (None, mode) => mode.to_string(),
    };
    drop(docker_delta);
    if let Some(s) = stage_dir.take() {
        let _ = fs::remove_dir_all(&s);
    }

    if plan.needs_merge && upper_fmt == "rafs" {
        if let Some(ref pm) = pack_meta {
            upper_bytes = pm.unpacked_bytes;
        }
    }

    let mut commit_map = serde_json::Map::new();
    if !local_keys.is_empty() {
        commit_map.insert("localFlushedKeys".into(), json!(local_keys));
    }
    if let Some(ref pm) = pack_meta {
        let tsz = if pm.toc_fetch_hint_bytes > 0 {
            pm.toc_fetch_hint_bytes
        } else {
            pm.toc_size_bytes
        };
        if tsz > 0 {
            commit_map.insert("tocSizeBytes".into(), json!(tsz));
        }
    }
    let commit_body = if commit_map.is_empty() {
        Vec::new()
    } else {
        serde_json::to_vec(&Value::Object(commit_map)).unwrap()
    };

    let exit_q = if args.is_exit { "&exit=1" } else { "" };
    let commit_url = format!(
        "{}/commit?id={enc_snap_id}&kind={}&docker={}&docker_digest={}&unpacked_bytes={upper_bytes}&docker_unpacked_bytes={}{exit_q}",
        url.trim_end_matches('/'),
        plan.kind,
        plan.docker_mode,
        plan.docker_digest,
        plan.docker_bytes
    );

    let t_commit = Instant::now();
    let mut req = client
        .post(&commit_url)
        .timeout(Duration::from_secs(120))
        .header("X-Sbx-Snapshot-Token", &token)
        .header("Content-Length", commit_body.len().to_string());
    if !commit_body.is_empty() {
        req = req
            .header("Content-Type", "application/json")
            .body(commit_body);
    }
    let commit_resp = match req.send().await {
        Ok(resp) => {
            let st = resp.status().as_u16();
            let body = resp.bytes().await.unwrap_or_default();
            if st >= 300 {
                abort_cleanup(&stage_dir, &cow.snap_dir);
                abort_snapshot_best_effort(&client, &url, &token, &enc_snap_id).await;
                return Err((1, format!("snapshot commit failed (HTTP {st}: {})", String::from_utf8_lossy(&body[..body.len().min(250)]))));
            }
            body
        }
        Err(e) => {
            abort_cleanup(&stage_dir, &cow.snap_dir);
            abort_snapshot_best_effort(&client, &url, &token, &enc_snap_id).await;
            return Err((1, format!("snapshot commit failed: {e}")));
        }
    };

    if cow.retain {
        if let Some(ref cow_dir) = cow.snap_dir {
            if cow_dir.is_dir() {
                if disk_free_pct(&args.disk) < min_free {
                    prune_local_snapshots(&args.disk, 0, min_free);
                } else {
                    let disk_base_id = read_trimmed(&args.disk.join(".base-id"));
                    let meta = json!({
                        "snapId": args.snap_id,
                        "diskBaseId": disk_base_id,
                        "kind": plan.kind,
                        "dockerDigest": plan.docker_digest,
                        "fs": disk_fs,
                        "createdAt": utc_iso_now(),
                    });
                    let _ = crate::fetcher::write_atomic(
                        &cow_dir.join("meta.json").to_string_lossy(),
                        &serde_json::to_vec(&meta).unwrap(),
                        Some(0o644),
                    );
                    prune_local_snapshots(&args.disk, max_keep, min_free);
                }
            }
        }
    } else if let Some(ref cow_dir) = cow.snap_dir {
        let _ = fs::remove_dir_all(cow_dir);
    }

    if !commit_resp.is_empty() {
        let mut out = io::stdout();
        let _ = out.write_all(&commit_resp);
        if !commit_resp.ends_with(b"\n") {
            let _ = out.write_all(b"\n");
        }
        let _ = out.flush();
    }

    let commit_ms = t_commit.elapsed().as_millis();
    let total_ms = t_total.elapsed().as_millis();
    crate::emit_timing(&format!(
        "sbx-timing: phase=snapshot id={} exit={} live={} fs={disk_fs} cow={} cow_ms={} kind={} reason={} comp={comp} sync_ms={sync_ms} plan_ms={plan_ms} merge_ms={merge_ms} upload_upper_ms={upload_upper_ms} upload_docker_ms={upload_docker_ms} commit_ms={commit_ms} total_ms={total_ms} docker={docker_sent}",
        args.snap_id,
        u8::from(args.is_exit),
        u8::from(is_live),
        cow.mode,
        cow.cow_ms,
        plan.kind,
        plan.reason
    ));
    Ok(())
}

pub fn run_snapshot(args: &[String]) -> Result<(), (i32, String)> {
    match args.first().map(String::as_str) {
        Some("--plan") => return run_plan(&args[1..]),
        Some("--merge") => return crate::merge::run_merge(&args[1..]),
        Some("--docker-digest") => return run_docker_digest(&args[1..]),
        _ => {}
    }
    let parsed = parse_snapshot_args(args)?;
    // Apply nice 19 / idle I/O priority before spawning Tokio workers & RAFS compression threads.
    if !parsed.is_exit && !parsed.stop_first {
        apply_live_bg_priority();
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| (1, format!("tokio runtime: {e}")))?;
    let res = rt.block_on(run_snapshot_async(parsed));
    rt.shutdown_timeout(Duration::from_millis(50));
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn poll_sidecar_health_retries_fast_on_first_stalled_conn() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            // 1st connection: accept and stall without sending headers so attempt 0 times out at ~200ms.
            let (mut s1, _) = listener.accept().await.unwrap();
            let _hold = tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let _ = s1.read(&mut buf).await;
                tokio::time::sleep(Duration::from_secs(3)).await;
            });
            // 2nd connection: respond 200 OK immediately.
            let (mut s2, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = s2.read(&mut buf).await;
            let _ = s2
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
            let _ = s2.shutdown().await;
        });
        let client = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let t0 = Instant::now();
        poll_sidecar_health(&client, &format!("http://{addr}"), "tok", 10).await.unwrap();
        let elapsed = t0.elapsed();
        assert!(elapsed < Duration::from_millis(400), "expected fast recovery <400ms, got {elapsed:?}");
        srv.await.unwrap();
    }
}
