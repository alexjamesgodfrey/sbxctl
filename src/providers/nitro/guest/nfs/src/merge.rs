//! Overlayfs layer merger (`sbx-nfs merge`) for rebase snapshots.
//!
//! Hardlinks immutable `base` files first; uses `FICLONE` first on mutable `upper` files
//! (falling back to hardlink then copy); tracks exact hardlink-deduped byte size in one pass.

use crate::plan::{is_throwaway_bytes, is_throwaway_tree_bytes, lstat_raw};
use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

#[cfg(target_os = "linux")]
const FICLONE_IOCTL: libc::Ioctl = 0x4004_9409 as libc::Ioctl;

pub fn has_xattr_y(path: &Path, attr: &[u8]) -> bool {
    if attr.is_empty() {
        return false;
    }
    let Ok(cp) = CString::new(path.as_os_str().as_bytes()) else { return false };
    let Ok(ca) = CString::new(attr) else { return false };
    let mut buf = [0u8; 4];
    #[cfg(target_os = "linux")]
    let n = unsafe { libc::lgetxattr(cp.as_ptr(), ca.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
    #[cfg(target_os = "macos")]
    let n = unsafe { libc::getxattr(cp.as_ptr(), ca.as_ptr(), buf.as_mut_ptr().cast(), buf.len(), 0, libc::XATTR_NOFOLLOW) };
    n == 1 && buf[0] == b'y'
}

pub fn is_whiteout(path: &Path, st: &libc::stat, whiteout_xattr: &[u8]) -> bool {
    let fmt = st.st_mode as libc::mode_t & libc::S_IFMT;
    if fmt == libc::S_IFCHR {
        let rdev = st.st_rdev as u64;
        let major = ((rdev >> 8) & 0xfff) as u32 | (((rdev >> 32) & !0xfff) as u32);
        let minor = (rdev & 0xff) as u32 | (((rdev >> 12) & !0xff) as u32);
        if major == 0 && minor == 0 {
            return true;
        }
    }
    !whiteout_xattr.is_empty() && has_xattr_y(path, whiteout_xattr)
}

fn copy_xattrs(src: &Path, dst: &Path) {
    let Ok(csrc) = CString::new(src.as_os_str().as_bytes()) else { return };
    let Ok(cdst) = CString::new(dst.as_os_str().as_bytes()) else { return };
    let mut names_buf: Vec<u8> = Vec::new();
    let mut got: isize = 0;
    for _ in 0..8 {
        #[cfg(target_os = "linux")]
        let need = unsafe { libc::llistxattr(csrc.as_ptr(), std::ptr::null_mut(), 0) };
        #[cfg(target_os = "macos")]
        let need = unsafe { libc::listxattr(csrc.as_ptr(), std::ptr::null_mut(), 0, libc::XATTR_NOFOLLOW) };
        if need <= 0 {
            return;
        }
        names_buf.resize(need as usize, 0);
        #[cfg(target_os = "linux")]
        let n = unsafe { libc::llistxattr(csrc.as_ptr(), names_buf.as_mut_ptr().cast(), names_buf.len()) };
        #[cfg(target_os = "macos")]
        let n = unsafe { libc::listxattr(csrc.as_ptr(), names_buf.as_mut_ptr().cast(), names_buf.len(), libc::XATTR_NOFOLLOW) };
        if n >= 0 {
            got = n;
            break;
        }
        if io::Error::last_os_error().raw_os_error() != Some(libc::ERANGE) {
            return;
        }
    }
    if got <= 0 {
        return;
    }
    names_buf.truncate(got as usize);
    for name in names_buf.split(|&b| b == 0).filter(|n| !n.is_empty()) {
        if name == b"security.selinux" {
            continue;
        }
        let Ok(cname) = CString::new(name) else { continue };
        let mut val: Vec<u8> = Vec::new();
        let mut ok_val = false;
        for _ in 0..8 {
            #[cfg(target_os = "linux")]
            let vneed = unsafe { libc::lgetxattr(csrc.as_ptr(), cname.as_ptr(), std::ptr::null_mut(), 0) };
            #[cfg(target_os = "macos")]
            let vneed = unsafe { libc::getxattr(csrc.as_ptr(), cname.as_ptr(), std::ptr::null_mut(), 0, 0, libc::XATTR_NOFOLLOW) };
            if vneed < 0 {
                break;
            }
            if vneed == 0 {
                val.clear();
                ok_val = true;
                break;
            }
            val.resize(vneed as usize, 0);
            #[cfg(target_os = "linux")]
            let vgot = unsafe { libc::lgetxattr(csrc.as_ptr(), cname.as_ptr(), val.as_mut_ptr().cast(), val.len()) };
            #[cfg(target_os = "macos")]
            let vgot = unsafe { libc::getxattr(csrc.as_ptr(), cname.as_ptr(), val.as_mut_ptr().cast(), val.len(), 0, libc::XATTR_NOFOLLOW) };
            if vgot >= 0 {
                val.truncate(vgot as usize);
                ok_val = true;
                break;
            }
            if io::Error::last_os_error().raw_os_error() != Some(libc::ERANGE) {
                break;
            }
        }
        if !ok_val {
            continue;
        }
        #[cfg(target_os = "linux")]
        unsafe {
            libc::lsetxattr(cdst.as_ptr(), cname.as_ptr(), val.as_ptr().cast(), val.len(), 0);
        }
        #[cfg(target_os = "macos")]
        unsafe {
            libc::setxattr(cdst.as_ptr(), cname.as_ptr(), val.as_ptr().cast(), val.len(), 0, libc::XATTR_NOFOLLOW);
        }
    }
}

fn apply_owner_and_mode(st: &libc::stat, dst: &Path, is_symlink: bool) {
    let Ok(cdst) = CString::new(dst.as_os_str().as_bytes()) else { return };
    unsafe {
        libc::lchown(cdst.as_ptr(), st.st_uid, st.st_gid);
        if !is_symlink {
            libc::chmod(cdst.as_ptr(), (st.st_mode as libc::mode_t) & 0o7777);
        }
    }
}

fn apply_utime(st: &libc::stat, dst: &Path, is_symlink: bool) {
    let Ok(cdst) = CString::new(dst.as_os_str().as_bytes()) else { return };
    let times = [
        libc::timespec { tv_sec: st.st_atime, tv_nsec: st.st_atime_nsec },
        libc::timespec { tv_sec: st.st_mtime, tv_nsec: st.st_mtime_nsec },
    ];
    let flags = if is_symlink { libc::AT_SYMLINK_NOFOLLOW } else { 0 };
    unsafe {
        libc::utimensat(libc::AT_FDCWD, cdst.as_ptr(), times.as_ptr(), flags);
    }
}

fn copy_meta(src: &Path, dst: &Path, st: &libc::stat, is_symlink: bool, set_utime: bool) {
    apply_owner_and_mode(st, dst, is_symlink);
    copy_xattrs(src, dst);
    if set_utime {
        apply_utime(st, dst, is_symlink);
    }
}

fn remove_path_and_track(path: &Path, tracked_bytes: &mut HashMap<PathBuf, ((u64, u64), u64)>) {
    let Ok(st) = lstat_raw(path) else { return };
    let fmt = st.st_mode as libc::mode_t & libc::S_IFMT;
    if fmt == libc::S_IFDIR {
        let prefix = path.to_path_buf();
        tracked_bytes.retain(|k, _| !k.starts_with(&prefix));
        let _ = fs::remove_dir_all(path);
    } else {
        tracked_bytes.remove(path);
        let _ = fs::remove_file(path);
    }
}

#[cfg(target_os = "linux")]
fn try_ficlone(src: &Path, dst: &Path, supported: &mut bool) -> bool {
    if !*supported {
        return false;
    }
    let Ok(src_f) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(src)
    else {
        return false;
    };
    let Ok(dst_f) = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dst)
    else {
        return false;
    };
    let rc = unsafe { libc::ioctl(dst_f.as_raw_fd(), FICLONE_IOCTL, src_f.as_raw_fd()) };
    if rc == 0 {
        return true;
    }
    let err = io::Error::last_os_error();
    if matches!(
        err.raw_os_error(),
        Some(libc::EOPNOTSUPP) | Some(libc::EXDEV) | Some(libc::EINVAL) | Some(libc::ENOSYS)
    ) {
        *supported = false;
    }
    drop(dst_f);
    let _ = fs::remove_file(dst);
    false
}

#[cfg(not(target_os = "linux"))]
fn try_ficlone(_src: &Path, _dst: &Path, _supported: &mut bool) -> bool {
    false
}

fn try_hardlink(src: &Path, dst: &Path) -> bool {
    fs::hard_link(src, dst).is_ok()
}

pub(crate) fn copy_reg_nofollow(src: &Path, dst: &Path) -> io::Result<()> {
    let mut src_f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(src)?;
    let mut fst: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(src_f.as_raw_fd(), &mut fst) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if (fst.st_mode as libc::mode_t & libc::S_IFMT) != libc::S_IFREG {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "source changed to non-regular file"));
    }
    let mut dst_f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dst)?;
    if let Err(e) = io::copy(&mut src_f, &mut dst_f) {
        drop(dst_f);
        let _ = fs::remove_file(dst);
        return Err(e);
    }
    Ok(())
}

fn copy_entry(
    src: &Path,
    dst: &Path,
    st: &libc::stat,
    prefer_link: bool,
    ficlone_supported: &mut bool,
) -> io::Result<()> {
    let fmt = st.st_mode as libc::mode_t & libc::S_IFMT;
    if fmt == libc::S_IFLNK {
        if try_hardlink(src, dst) {
            return Ok(());
        }
        let target = fs::read_link(src)?;
        std::os::unix::fs::symlink(&target, dst)?;
        copy_meta(src, dst, st, true, true);
        return Ok(());
    }
    if fmt == libc::S_IFREG {
        if prefer_link {
            if try_hardlink(src, dst) {
                return Ok(());
            }
            if try_ficlone(src, dst, ficlone_supported) {
                copy_meta(src, dst, st, false, true);
                return Ok(());
            }
        } else {
            if try_ficlone(src, dst, ficlone_supported) {
                copy_meta(src, dst, st, false, true);
                return Ok(());
            }
            if try_hardlink(src, dst) {
                return Ok(());
            }
        }
        copy_reg_nofollow(src, dst)?;
        copy_meta(src, dst, st, false, true);
        return Ok(());
    }
    if try_hardlink(src, dst) {
        return Ok(());
    }
    let c_dst = CString::new(dst.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))?;
    if fmt == libc::S_IFIFO {
        if unsafe { libc::mkfifo(c_dst.as_ptr(), (st.st_mode as libc::mode_t) & 0o7777) } != 0 {
            return Err(io::Error::last_os_error());
        }
        copy_meta(src, dst, st, false, false);
    } else if fmt == libc::S_IFCHR || fmt == libc::S_IFBLK {
        if unsafe { libc::mknod(c_dst.as_ptr(), st.st_mode as libc::mode_t, st.st_rdev) } != 0 {
            return Err(io::Error::last_os_error());
        }
        copy_meta(src, dst, st, false, false);
    }
    Ok(())
}

pub fn merge_layers(
    disk: &Path,
    dest: &Path,
    upper_dir: Option<&Path>,
    base_dir: Option<&Path>,
    opaque_xattr: &str,
    whiteout_xattr: &str,
) -> Result<(PathBuf, u64), String> {
    let eff_upper = upper_dir.map(Path::to_path_buf).unwrap_or_else(|| disk.join("upper"));
    let eff_base = base_dir.map(Path::to_path_buf).unwrap_or_else(|| disk.join("base").join("upper"));
    let out_upper = dest.join("upper");
    fs::create_dir_all(&out_upper).map_err(|e| format!("mkdir {}: {e}", out_upper.display()))?;

    let mut dir_stats: HashMap<PathBuf, libc::stat> = HashMap::new();
    let mut hardlink_map: HashMap<(u64, u64), PathBuf> = HashMap::new();
    let mut tracked_bytes: HashMap<PathBuf, ((u64, u64), u64)> = HashMap::new();
    let mut ficlone_supported: bool;
    let opaque_b = opaque_xattr.as_bytes();
    let whiteout_b = whiteout_xattr.as_bytes();

    #[allow(clippy::too_many_arguments)]
    fn apply_layer_dir(
        src_dir: &Path,
        dst_dir: &Path,
        rel_prefix: &[u8],
        layer_tag: u64,
        prefer_link: bool,
        is_base: bool,
        opaque_b: &[u8],
        whiteout_b: &[u8],
        dir_stats: &mut HashMap<PathBuf, libc::stat>,
        hardlink_map: &mut HashMap<(u64, u64), PathBuf>,
        tracked_bytes: &mut HashMap<PathBuf, ((u64, u64), u64)>,
        ficlone_supported: &mut bool,
    ) -> Result<(), String> {
        let rd = match fs::read_dir(src_dir) {
            Ok(r) => r,
            Err(e) if !is_base && e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(format!("read_dir {}: {e}", src_dir.display())),
        };
        let mut names: Vec<Vec<u8>> = Vec::new();
        for ent_res in rd {
            match ent_res {
                Ok(ent) => names.push(ent.file_name().as_bytes().to_vec()),
                Err(e) if !is_base && e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(format!("readdir {}: {e}", src_dir.display())),
            }
        }
        names.sort();
        for name in names {
            let rel = if rel_prefix.is_empty() {
                name.clone()
            } else {
                let mut r = Vec::with_capacity(rel_prefix.len() + 1 + name.len());
                r.extend_from_slice(rel_prefix);
                r.push(b'/');
                r.extend_from_slice(&name);
                r
            };
            if is_throwaway_bytes(&rel) {
                continue;
            }
            let name_os = std::ffi::OsStr::from_bytes(&name);
            let src = src_dir.join(name_os);
            let dst = dst_dir.join(name_os);
            let st = match lstat_raw(&src) {
                Ok(s) => s,
                Err(e) if !is_base && e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(format!("lstat {}: {e}", src.display())),
            };
            let fmt = st.st_mode as libc::mode_t & libc::S_IFMT;
            if is_whiteout(&src, &st, whiteout_b) || fmt == libc::S_IFLNK {
                remove_path_and_track(&dst, tracked_bytes);
                match copy_entry(&src, &dst, &st, prefer_link, ficlone_supported) {
                    Ok(()) => {}
                    Err(e) if !is_base && e.kind() == io::ErrorKind::NotFound => continue,
                    Err(e) => return Err(format!("copy {} -> {}: {e}", src.display(), dst.display())),
                }
                continue;
            }
            if fmt == libc::S_IFDIR {
                if has_xattr_y(&src, opaque_b) {
                    remove_path_and_track(&dst, tracked_bytes);
                } else if let Ok(dst_st) = lstat_raw(&dst) {
                    if (dst_st.st_mode as libc::mode_t & libc::S_IFMT) != libc::S_IFDIR {
                        remove_path_and_track(&dst, tracked_bytes);
                    }
                }
                fs::create_dir_all(&dst).map_err(|e| format!("mkdir {}: {e}", dst.display()))?;
                if let Ok(cdst) = CString::new(dst.as_os_str().as_bytes()) {
                    unsafe { libc::chmod(cdst.as_ptr(), 0o755); }
                }
                copy_xattrs(&src, &dst);
                dir_stats.insert(dst.clone(), st);
                if is_throwaway_tree_bytes(&rel) {
                    if let Ok(existing_rd) = fs::read_dir(&dst) {
                        for ex in existing_rd.flatten() {
                            remove_path_and_track(&ex.path(), tracked_bytes);
                        }
                    }
                    continue;
                }
                apply_layer_dir(
                    &src, &dst, &rel, layer_tag, prefer_link, is_base, opaque_b, whiteout_b,
                    dir_stats, hardlink_map, tracked_bytes, ficlone_supported,
                )?;
            } else {
                remove_path_and_track(&dst, tracked_bytes);
                let src_key = (st.st_dev as u64, st.st_ino as u64);
                let linked_prev = if fmt == libc::S_IFREG && st.st_nlink > 1 {
                    hardlink_map.get(&src_key).is_some_and(|prev| fs::hard_link(prev, &dst).is_ok())
                } else {
                    false
                };
                if !linked_prev {
                    match copy_entry(&src, &dst, &st, prefer_link, ficlone_supported) {
                        Ok(()) => {
                            if fmt == libc::S_IFREG && st.st_nlink > 1 {
                                hardlink_map.insert(src_key, dst.clone());
                            }
                        }
                        Err(e) if !is_base && e.kind() == io::ErrorKind::NotFound => continue,
                        Err(e) => return Err(format!("copy {} -> {}: {e}", src.display(), dst.display())),
                    }
                }
                if fmt == libc::S_IFREG {
                    let sz = st.st_size.max(0) as u64;
                    let dedup_dev = (st.st_dev as u64) ^ (layer_tag << 63);
                    tracked_bytes.insert(dst, ((dedup_dev, st.st_ino as u64), sz));
                }
            }
        }
        Ok(())
    }

    // Immutable base: prefer hardlink (zero data copy, no extra inode/extent overhead).
    if eff_base.is_dir() {
        hardlink_map.clear();
        ficlone_supported = cfg!(target_os = "linux");
        apply_layer_dir(
            &eff_base, &out_upper, b"", 0, true, true, opaque_b, whiteout_b,
            &mut dir_stats, &mut hardlink_map, &mut tracked_bytes, &mut ficlone_supported,
        )?;
    }
    // Mutable upper: reset ficlone probe per pass so EXDEV on lazy-NFS base never disables FICLONE on XFS upper.
    if eff_upper.is_dir() {
        hardlink_map.clear();
        ficlone_supported = cfg!(target_os = "linux");
        apply_layer_dir(
            &eff_upper, &out_upper, b"", 1, false, false, opaque_b, whiteout_b,
            &mut dir_stats, &mut hardlink_map, &mut tracked_bytes, &mut ficlone_supported,
        )?;
    }

    let mut dirs: Vec<(PathBuf, libc::stat)> = dir_stats.into_iter().collect();
    dirs.sort_by(|a, b| b.0.as_os_str().len().cmp(&a.0.as_os_str().len()));
    for (p, st) in dirs {
        if let Ok(cst) = lstat_raw(&p) {
            if (cst.st_mode as libc::mode_t & libc::S_IFMT) == libc::S_IFDIR {
                apply_owner_and_mode(&st, &p, false);
                apply_utime(&st, &p, false);
            }
        }
    }

    let mut seen_inodes = HashSet::new();
    let mut total_bytes = 0u64;
    for (_, (ino_key, sz)) in tracked_bytes {
        if seen_inodes.insert(ino_key) {
            total_bytes += sz;
        }
    }
    Ok((out_upper, total_bytes))
}

fn next_arg<'a>(it: &mut impl Iterator<Item = &'a String>, flag: &str) -> Result<String, (i32, String)> {
    it.next().cloned().ok_or_else(|| (2, format!("sbx: missing value for {flag}")))
}

pub fn run_merge(args: &[String]) -> Result<(), (i32, String)> {
    let mut disk = String::new();
    let mut dest = String::new();
    let mut upper_dir = String::new();
    let mut base_dir = String::new();
    let mut opaque_xattr = String::from("trusted.overlay.opaque");
    let mut whiteout_xattr = String::new();
    let mut bytes_file = String::new();

    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--disk" => disk = next_arg(&mut it, arg)?,
            "--dest" => dest = next_arg(&mut it, arg)?,
            "--upper-dir" => upper_dir = next_arg(&mut it, arg)?,
            "--base-dir" => base_dir = next_arg(&mut it, arg)?,
            "--opaque-xattr" => opaque_xattr = next_arg(&mut it, arg)?,
            "--whiteout-xattr" => whiteout_xattr = next_arg(&mut it, arg)?,
            "--bytes-file" => bytes_file = next_arg(&mut it, arg)?,
            other => return Err((2, format!("sbx: unknown option {other:?}"))),
        }
    }
    if disk.is_empty() || dest.is_empty() {
        return Err((2, "sbx: merge requires --disk and --dest".into()));
    }
    let (_, merged_bytes) = merge_layers(
        Path::new(&disk),
        Path::new(&dest),
        (!upper_dir.is_empty()).then(|| Path::new(&upper_dir)),
        (!base_dir.is_empty()).then(|| Path::new(&base_dir)),
        &opaque_xattr,
        &whiteout_xattr,
    )
    .map_err(|e| (1, e))?;
    if !bytes_file.is_empty() {
        fs::write(&bytes_file, format!("{merged_bytes}\n"))
            .map_err(|e| (1, format!("write {bytes_file}: {e}")))?;
    }
    Ok(())
}
