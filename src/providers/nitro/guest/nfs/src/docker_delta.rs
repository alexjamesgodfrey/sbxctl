//! What changed in the Docker directory since the archive it was restored from.
//!
//! A sleep used to upload the whole directory whenever anything in it differed, and starting and
//! stopping dockerd is enough for that. Now the snapshot goes on naming the archive it was restored
//! from (`docker=inherit`, as when nothing changed), and the difference to it travels in front of
//! the root filesystem's own delta, which every sleep uploads anyway. There is no new object in S3
//! and no new field in the manifest, so references, forks and deletion work as they did. The
//! difference is always to the whole archive, never to another difference: there is no chain.
//!
//! How a change is found: a wake writes down every entry of the freshly unpacked archive with its
//! inode and ctime (`INDEX`). The kernel moves the ctime with every change of content, owner, mode,
//! xattr or link count, and no program can set it back, so an entry with the same inode and ctime is
//! the one that was unpacked. The sleep then does what the wake will do, in a scratch directory, and
//! compares. Anything unexpected means `Whole`: the directory is uploaded as before.
//!
//! An `sbx-nfs` that does not know of this must not wake without the difference. So the first member
//! is a hard link to a file that does not exist: `tar` fails on it there, and is told to pass it over here.

use crate::plan::{disk_available_bytes, load_json_dict, lstat_raw};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::ffi::{CString, OsStr};
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// On the disk: the entries of the unpacked archive, as they were before anything touched them.
const INDEX: &str = ".sbx-docker-base";
const INDEX_MAGIC: &[u8] = b"sbx-docker-base 1\n";
/// In the archive, and where a wake unpacks it, beside `upper`.
const DELTA_DIR: &str = ".sbx-docker-delta";
/// Where a sleep puts it together.
const STAGE_DIR: &str = ".sbx-docker-delta.out";
/// The member that stops an older `sbx-nfs`; `tar -x` here is given it as an `--exclude`.
pub const GUARD_MEMBER: &str = ".sbx-docker-delta/guard";
const GUARD_TARGET: &str = ".sbx-docker-delta/this-snapshot-needs-a-newer-sbx-nfs";

const TAR_RECORD: u64 = 10240;

/// Larger differences than this, or than a quarter of the directory, make a new whole archive.
const MAX_BYTES: u64 = 256 * 1024 * 1024;
const MAX_SHARE: u64 = 4;
const MIN_FREE: u64 = 64 * 1024 * 1024;
/// A file changed within a clock tick of the walk could keep its ctime: such an entry is not trusted.
const CLOCK_TICK: Duration = Duration::from_millis(10);

#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    /// Relative to the Docker directory; empty for the directory itself.
    path: Vec<u8>,
    kind: u8,
    mode: u32,
    uid: u32,
    gid: u32,
    size: u64,
    mtime_ns: i64,
    ctime_ns: i64,
    ino: u64,
    nlink: u64,
    rdev: u64,
    link: Vec<u8>,
}

fn to_ns(secs: i64, nanos: i64) -> i64 {
    secs.saturating_mul(1_000_000_000).saturating_add(nanos)
}

fn at(root: &Path, rel: &[u8]) -> PathBuf {
    if rel.is_empty() { root.to_path_buf() } else { root.join(OsStr::from_bytes(rel)) }
}

fn parent_of(rel: &[u8]) -> &[u8] {
    rel.iter().rposition(|&b| b == b'/').map_or(b"", |i| &rel[..i])
}

fn walk_rec(root: &Path, rel: Vec<u8>, dev: &mut Option<u64>, out: &mut Vec<Entry>) -> Result<(), String> {
    let full = at(root, &rel);
    let st = lstat_raw(&full).map_err(|e| format!("stat {}: {e}", full.display()))?;
    #[allow(clippy::unnecessary_cast)]
    let st_dev = st.st_dev as u64;
    if *dev.get_or_insert(st_dev) != st_dev {
        return Err(format!("{} is another filesystem", full.display()));
    }
    let kind = match st.st_mode & libc::S_IFMT {
        libc::S_IFDIR => b'd',
        libc::S_IFREG => b'f',
        libc::S_IFLNK => b'l',
        libc::S_IFCHR => b'c',
        libc::S_IFBLK => b'b',
        libc::S_IFIFO => b'p',
        // tar leaves sockets out, so an archive never holds one.
        _ => return Ok(()),
    };
    let link = if kind == b'l' {
        fs::read_link(&full).map_err(|e| format!("readlink {}: {e}", full.display()))?.as_os_str().as_bytes().to_vec()
    } else {
        Vec::new()
    };
    #[allow(clippy::unnecessary_cast)]
    out.push(Entry {
        path: rel.clone(),
        kind,
        mode: (st.st_mode & 0o7777) as u32,
        uid: st.st_uid,
        gid: st.st_gid,
        size: st.st_size.max(0) as u64,
        mtime_ns: to_ns(st.st_mtime as i64, st.st_mtime_nsec as i64),
        ctime_ns: to_ns(st.st_ctime as i64, st.st_ctime_nsec as i64),
        ino: st.st_ino as u64,
        nlink: st.st_nlink as u64,
        rdev: if matches!(kind, b'c' | b'b') { st.st_rdev as u64 } else { 0 },
        link,
    });
    if kind == b'd' {
        let mut names: Vec<Vec<u8>> = Vec::new();
        for ent in fs::read_dir(&full).map_err(|e| format!("read {}: {e}", full.display()))? {
            names.push(ent.map_err(|e| format!("read {}: {e}", full.display()))?.file_name().as_bytes().to_vec());
        }
        names.sort();
        for name in names {
            let mut child = Vec::with_capacity(rel.len() + 1 + name.len());
            if !rel.is_empty() {
                child.extend_from_slice(&rel);
                child.push(b'/');
            }
            child.extend_from_slice(&name);
            walk_rec(root, child, dev, out)?;
        }
    }
    Ok(())
}

/// Every entry, a directory before what is in it. Unlike the plan's walk, an unreadable entry is an error.
fn walk(root: &Path) -> Result<Vec<Entry>, String> {
    let mut out = Vec::new();
    walk_rec(root, Vec::new(), &mut None, &mut out)?;
    Ok(out)
}

/// The same for two directories that hold the same thing, on whichever disk they were unpacked.
fn fingerprint(entries: &[Entry]) -> String {
    let mut first: HashMap<u64, &[u8]> = HashMap::new();
    let mut h = Sha256::new();
    for e in entries {
        // tar gives device nodes and pipes that are one inode an inode each (whiteouts are made like
        // that), and now and then symlinks too.
        let same_as: &[u8] = if e.kind == b'f' && e.nlink > 1 { first.entry(e.ino).or_insert(&e.path) } else { b"" };
        for part in [&e.path[..], &e.link[..], same_as] {
            h.update((part.len() as u64).to_le_bytes());
            h.update(part);
        }
        let (size, mtime) = if e.kind == b'f' { (e.size, e.mtime_ns.div_euclid(1_000_000_000)) } else { (0, 0) };
        h.update([e.kind]);
        for n in [u64::from(e.mode), u64::from(e.uid), u64::from(e.gid), size, mtime as u64, e.rdev] {
            h.update(n.to_le_bytes());
        }
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

struct Index {
    /// The manifest's digest of the archive: a sleep may only inherit the archive this describes.
    digest: String,
    fingerprint: String,
    entries: Vec<Entry>,
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_le_bytes());
    out.extend_from_slice(b);
}

impl Index {
    fn write(&self, disk: &Path) -> Result<(), String> {
        let mut out = Vec::with_capacity(64 + self.entries.len() * 160);
        out.extend_from_slice(INDEX_MAGIC);
        put_bytes(&mut out, self.digest.as_bytes());
        put_bytes(&mut out, self.fingerprint.as_bytes());
        out.extend_from_slice(&(self.entries.len() as u64).to_le_bytes());
        for e in &self.entries {
            put_bytes(&mut out, &e.path);
            put_bytes(&mut out, &e.link);
            out.push(e.kind);
            for n in [e.mode, e.uid, e.gid] {
                out.extend_from_slice(&n.to_le_bytes());
            }
            for n in [e.size, e.mtime_ns as u64, e.ctime_ns as u64, e.ino, e.nlink, e.rdev] {
                out.extend_from_slice(&n.to_le_bytes());
            }
        }
        let sum = Sha256::digest(&out);
        out.extend_from_slice(&sum);
        crate::fetcher::write_atomic(&disk.join(INDEX).to_string_lossy(), &out, Some(0o600))
    }

    fn parse(raw: &[u8]) -> Option<Index> {
        let body = raw.len().checked_sub(32).map(|n| &raw[..n])?;
        if Sha256::digest(body).as_slice() != &raw[body.len()..] {
            return None;
        }
        let mut rest = body.strip_prefix(INDEX_MAGIC)?;
        let mut take = |n: usize| -> Option<&[u8]> {
            let (a, b) = rest.split_at_checked(n)?;
            rest = b;
            Some(a)
        };
        let mut bytes = |fixed: Option<usize>| -> Option<Vec<u8>> {
            let n = match fixed {
                Some(n) => n,
                None => u32::from_le_bytes(take(4)?.try_into().ok()?) as usize,
            };
            take(n).map(<[u8]>::to_vec)
        };
        let digest = String::from_utf8(bytes(None)?).ok()?;
        let fingerprint = String::from_utf8(bytes(None)?).ok()?;
        let count = u64::from_le_bytes(bytes(Some(8))?.try_into().ok()?);
        let mut entries = Vec::new();
        for _ in 0..count {
            let (path, link, kind) = (bytes(None)?, bytes(None)?, bytes(Some(1))?[0]);
            let mut small = [0u32; 3];
            for n in &mut small {
                *n = u32::from_le_bytes(bytes(Some(4))?.try_into().ok()?);
            }
            let mut big = [0u64; 6];
            for n in &mut big {
                *n = u64::from_le_bytes(bytes(Some(8))?.try_into().ok()?);
            }
            entries.push(Entry {
                path, link, kind,
                mode: small[0], uid: small[1], gid: small[2],
                size: big[0], mtime_ns: big[1] as i64, ctime_ns: big[2] as i64, ino: big[3], nlink: big[4], rdev: big[5],
            });
        }
        Some(Index { digest, fingerprint, entries })
    }
}

fn remove_any(path: &Path) -> Result<(), String> {
    let done = match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => Err(e),
        Ok(m) if m.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
    };
    done.map_err(|e| format!("remove {}: {e}", path.display()))
}

// ---- sleep ----

/// What a sleep sends of a Docker directory that was restored from an archive.
pub enum Plan {
    /// Not known what it was restored from: the plan's own digest decides, as before.
    Unknown,
    /// Exactly what the archive holds.
    Same,
    Changed(Staged),
    Whole(String),
}

/// The difference, compressed, to be sent before the root filesystem's archive. Removed when dropped.
pub struct Staged {
    dir: PathBuf,
    pub archive: PathBuf,
    /// Room a wake needs for it: once as it arrives and once in its place.
    pub unpacked_bytes: u64,
}

impl Drop for Staged {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

struct Difference<'a> {
    /// To write, a directory before what is in it.
    send: Vec<&'a Entry>,
    /// To remove first: what is gone, and what is there but is not a directory in both.
    gone: Vec<&'a [u8]>,
    bytes: u64,
}

fn difference<'a>(base: &'a [Entry], now: &'a [Entry]) -> Difference<'a> {
    let by_path: HashMap<&[u8], &Entry> = base.iter().map(|e| (&e.path[..], e)).collect();
    let now_kind: HashMap<&[u8], u8> = now.iter().map(|e| (&e.path[..], e.kind)).collect();
    let changed: HashSet<&[u8]> = now.iter().filter(|e| by_path.get(&e.path[..]) != Some(e)).map(|e| &e.path[..]).collect();
    let gone: Vec<&[u8]> = base
        .iter()
        .filter(|b| match now_kind.get(&b.path[..]) {
            None => true,
            Some(&k) => changed.contains(&b.path[..]) && !(k == b'd' && b.kind == b'd'),
        })
        .map(|b| &b.path[..])
        .collect();
    // Writing or removing a name moves its directory's mtime: the directory is written after it.
    let mut wanted = changed.clone();
    wanted.extend(changed.iter().chain(&gone).map(|p| parent_of(p)));
    let send: Vec<&Entry> = now.iter().filter(|e| wanted.contains(&e.path[..])).collect();
    let mut seen = HashSet::new();
    let bytes = send.iter().filter(|e| e.kind == b'f' && seen.insert(e.ino)).map(|e| e.size).sum();
    Difference { send, gone, bytes }
}

fn tar_header(name: &str, size: u64, link: Option<&str>) -> [u8; 512] {
    let mut h = [0u8; 512];
    let mut put = |off: usize, s: &[u8]| h[off..off + s.len()].copy_from_slice(s);
    put(0, name.as_bytes());
    put(100, b"0000600\0");
    put(108, b"0000000\0");
    put(116, b"0000000\0");
    put(124, format!("{size:011o}\0").as_bytes());
    put(136, b"00000000000\0");
    put(148, b"        ");
    put(156, if link.is_some() { b"1" } else { b"0" });
    put(157, link.unwrap_or("").as_bytes());
    put(257, b"ustar\x0000");
    let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    h
}

fn put_member(out: &mut impl Write, name: &str, size: u64, body: &mut impl Read) -> io::Result<()> {
    out.write_all(&tar_header(&format!("{DELTA_DIR}/{name}"), size, None))?;
    if io::copy(&mut body.take(size), out)? != size {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "a staged file is shorter than it was"));
    }
    out.write_all(&[0u8; 512][..((512 - size % 512) % 512) as usize])
}

/// Unpack the difference as a wake does, where only the directories it is put into exist, and compare.
fn rehearse(docker: &Path, scratch: &Path, files: &Path, diff: &Difference, base: &[Entry]) -> Result<(), String> {
    fs::create_dir(scratch).map_err(|e| format!("mkdir {}: {e}", scratch.display()))?;
    let base: HashMap<&[u8], &Entry> = base.iter().map(|e| (&e.path[..], e)).collect();
    for e in diff.send.iter().filter(|e| e.kind == b'd') {
        if let Some(b) = base.get(&e.path[..]).filter(|b| b.kind == b'd') {
            let p = at(scratch, &e.path);
            fs::create_dir_all(&p)
                .and_then(|()| std::os::unix::fs::lchown(&p, Some(b.uid), Some(b.gid)))
                .and_then(|()| fs::set_permissions(&p, fs::Permissions::from_mode(b.mode)))
                .map_err(|e| format!("make {}: {e}", p.display()))?;
        }
    }
    let kinds = base.iter().map(|(p, e)| (*p, e.kind)).collect();
    unpack(scratch, files, diff.send.iter().map(|e| &e.path[..]), &kinds)?;
    let sent: HashSet<&[u8]> = diff.send.iter().map(|e| &e.path[..]).collect();
    let got: Vec<Entry> = walk(scratch)?.into_iter().filter(|e| sent.contains(&e.path[..])).collect();
    let want: Vec<Entry> = diff.send.iter().map(|e| (*e).clone()).collect();
    if fingerprint(&got) != fingerprint(&want) {
        return Err("tar does not give back what it was given".into());
    }
    for (g, w) in got.iter().zip(&want) {
        if (g.mtime_ns != w.mtime_ns && w.kind != b'l') || xattrs(&at(scratch, &g.path))? != xattrs(&at(docker, &w.path))? {
            return Err(format!("tar does not give back {}", String::from_utf8_lossy(&w.path)));
        }
    }
    Ok(())
}

fn stage(disk: &Path, docker: &Path, index: &Index, now: &[Entry], diff: &Difference, comp: (&str, &[&str])) -> Result<Staged, String> {
    let dir = disk.join(STAGE_DIR);
    remove_any(&dir)?;
    fs::create_dir(&dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    let mut staged = Staged { archive: dir.join("archive"), unpacked_bytes: 0, dir };
    let (list, files, scratch) = (staged.dir.join("list"), staged.dir.join("files.tar"), staged.dir.join("scratch"));

    let mut names = Vec::new();
    for e in &diff.send {
        names.extend_from_slice(b"./");
        names.extend_from_slice(&e.path);
        names.push(0);
    }
    fs::write(&list, &names).map_err(|e| format!("write the list of changes: {e}"))?;
    let out = tar()
        .arg("-cf")
        .arg(&files)
        .arg("-C")
        .arg(docker)
        .args(["--no-recursion", "--no-unquote", "--null", "-T"])
        .arg(&list)
        .output()
        .map_err(|e| format!("tar: {e}"))?;
    if !out.status.success() || !out.stderr.is_empty() {
        return Err(format!("tar of the changes: {} {}", out.status, String::from_utf8_lossy(&out.stderr).trim()));
    }
    rehearse(docker, &scratch, &files, diff, &index.entries)?;
    remove_any(&scratch)?;
    // Something still writes there: what was read may be half of a change.
    if walk(docker)? != now {
        return Err("it changed while it was read".into());
    }

    let mut gone = Vec::new();
    for p in &diff.gone {
        gone.extend_from_slice(p);
        gone.push(0);
    }
    let head = json!({ "version": 1, "archive": index.digest, "base": index.fingerprint, "result": fingerprint(now) }).to_string();
    let files_len = fs::metadata(&files).map_err(|e| format!("stat the changes: {e}"))?.len();
    let out_file = File::create(&staged.archive).map_err(|e| format!("create the changes' archive: {e}"))?;
    let mut child = Command::new(comp.0)
        .args(comp.1)
        .stdin(Stdio::piped())
        .stdout(out_file)
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("{}: {e}", comp.0))?;
    let written = (|| -> io::Result<()> {
        let mut w = BufWriter::with_capacity(1 << 20, child.stdin.take().unwrap());
        w.write_all(&tar_header(GUARD_MEMBER, 0, Some(GUARD_TARGET)))?;
        put_member(&mut w, "head.json", head.len() as u64, &mut head.as_bytes())?;
        put_member(&mut w, "gone", gone.len() as u64, &mut &gone[..])?;
        put_member(&mut w, "sent", names.len() as u64, &mut &names[..])?;
        put_member(&mut w, "files.tar", files_len, &mut File::open(&files)?)?;
        // tar stops reading at the end marker, which the root filesystem's archive pads to a whole
        // record. What comes before it must be whole records too, or the padding is left in the pipe
        // and the decompressor dies of it.
        let sizes = [head.len() as u64, gone.len() as u64, names.len() as u64, files_len];
        let so_far = 512 + sizes.iter().map(|n| 512 + n.div_ceil(512) * 512).sum::<u64>() + 512;
        let pad = (TAR_RECORD - so_far % TAR_RECORD) % TAR_RECORD;
        put_member(&mut w, "pad", pad, &mut io::repeat(0))?;
        // No end-of-archive blocks: the root filesystem's archive goes on from here.
        w.flush()
    })();
    let done = child.wait().map_err(|e| format!("{}: {e}", comp.0))?;
    written.map_err(|e| format!("compress the changes: {e}"))?;
    if !done.success() {
        return Err(format!("{} of the changes: {done}", comp.0));
    }
    let _ = fs::remove_file(&files);
    staged.unpacked_bytes = files_len.saturating_mul(2);
    Ok(staged)
}

/// Decide what a sleep sends. `comp` is the command that compresses the root filesystem's archive.
pub fn plan(disk: &Path, docker: &Path, meta_path: &str, comp: (&str, &[&str])) -> Plan {
    let raw = match fs::read(disk.join(INDEX)) {
        Ok(raw) => raw,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Plan::Unknown,
        Err(e) => return Plan::Whole(format!("its index cannot be read: {e}")),
    };
    let Some(index) = Index::parse(&raw) else { return Plan::Whole("its index is damaged".into()) };
    let meta = load_json_dict(meta_path);
    if index.digest.is_empty() || meta.get("docker_digest").and_then(Value::as_str) != Some(&index.digest) {
        return Plan::Whole("its index is of another archive".into());
    }
    let now = match walk(docker) {
        Ok(now) => now,
        Err(e) => return Plan::Whole(e),
    };
    let diff = difference(&index.entries, &now);
    if diff.send.is_empty() && diff.gone.is_empty() {
        return Plan::Same;
    }
    let mut seen = HashSet::new();
    let total: u64 = now.iter().filter(|e| e.kind == b'f' && seen.insert(e.ino)).map(|e| e.size).sum();
    if diff.bytes > MAX_BYTES || diff.bytes > total / MAX_SHARE {
        return Plan::Whole(format!("{} of {total} bytes changed", diff.bytes));
    }
    match disk_available_bytes(disk, "") {
        Ok(free) if free >= diff.bytes.saturating_mul(3).saturating_add(MIN_FREE) => {}
        _ => return Plan::Whole("no room to put the changes together".into()),
    }
    match stage(disk, docker, &index, &now, &diff, comp) {
        Ok(s) => Plan::Changed(s),
        Err(e) => Plan::Whole(e),
    }
}

/// The index says that the directory is not what its archive holds. The plan's digest may not see it:
/// it goes by size and mtime. False when there is no index to ask.
pub fn known_to_differ(disk: &Path, docker: &Path) -> bool {
    let raw = match fs::read(disk.join(INDEX)) {
        Ok(raw) => raw,
        Err(e) => return e.kind() != io::ErrorKind::NotFound,
    };
    let (Some(index), Ok(now)) = (Index::parse(&raw), walk(docker)) else { return true };
    let diff = difference(&index.entries, &now);
    !(diff.send.is_empty() && diff.gone.is_empty())
}

/// Whether this is the digest of the archive the directory was restored from, though it holds something else now.
pub fn differs_under(digest: &str, disk: &Path, meta_path: &str) -> bool {
    !digest.is_empty()
        && load_json_dict(meta_path).get("docker_digest").and_then(Value::as_str) == Some(digest)
        && known_to_differ(disk, &disk.join("docker"))
}

pub fn digest_of_its_own(digest: &str, snap_id: &str) -> String {
    Sha256::digest(format!("{digest}\n{snap_id}")).iter().map(|b| format!("{b:02x}")).collect()
}

// ---- wake ----

/// Before the parts are unpacked: nothing of an earlier restore may be taken for this one's. True when the
/// Docker directory will hold its archive and nothing else, which is what an index has to be made of.
pub fn before_restore(disk: &Path, upper_parent: &Path, parts: &HashSet<String>) -> Result<bool, String> {
    if parts.contains("docker") || parts.contains("delta") {
        remove_any(&upper_parent.join(DELTA_DIR))?;
        remove_any(&disk.join(INDEX))?;
    }
    let empty = fs::read_dir(disk.join("docker")).map_or(true, |mut d| d.next().is_none());
    Ok(parts.contains("docker") && empty)
}

/// The digest the manifest gives the Docker archive, from the file written beside `restore.json`.
pub fn digest_beside(restore_json: Option<&Path>) -> String {
    let meta = restore_json.and_then(Path::parent).map(|d| d.join("restore-meta.json"));
    let meta = meta.map(|p| load_json_dict(&p.to_string_lossy())).unwrap_or_default();
    meta.get("docker_digest").and_then(Value::as_str).unwrap_or("").to_string()
}

fn tar() -> Command {
    let mut c = Command::new("tar");
    c.args(["--xattrs", "--xattrs-include=*", "--xattrs-exclude=security.selinux", "--numeric-owner"]).stdin(Stdio::null());
    c
}

/// Every xattr that tar is asked to keep, by name.
#[cfg(target_os = "linux")]
fn xattrs(path: &Path) -> Result<Vec<(CString, Vec<u8>)>, String> {
    let err = || format!("xattrs of {}: {}", path.display(), io::Error::last_os_error());
    let c = CString::new(path.as_os_str().as_bytes()).map_err(|_| "NUL in path".to_string())?;
    let mut buf = vec![0u8; 65536];
    let n = unsafe { libc::llistxattr(c.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
    if n < 0 {
        return if io::Error::last_os_error().raw_os_error() == Some(libc::ENOTSUP) { Ok(Vec::new()) } else { Err(err()) };
    }
    let names = buf[..n as usize].to_vec();
    let mut out = Vec::new();
    for name in names.split(|&b| b == 0).filter(|n| !n.is_empty() && *n != b"security.selinux") {
        let name = CString::new(name).map_err(|_| "NUL in xattr".to_string())?;
        let n = unsafe { libc::lgetxattr(c.as_ptr(), name.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            return Err(err());
        }
        out.push((name, buf[..n as usize].to_vec()));
    }
    out.sort();
    Ok(out)
}
#[cfg(not(target_os = "linux"))]
fn xattrs(_path: &Path) -> Result<Vec<(CString, Vec<u8>)>, String> {
    Ok(Vec::new())
}

fn strip_xattrs(path: &Path) -> Result<(), String> {
    for (_name, _) in xattrs(path)? {
        #[cfg(target_os = "linux")]
        {
            let c = CString::new(path.as_os_str().as_bytes()).map_err(|_| "NUL in path".to_string())?;
            if unsafe { libc::lremovexattr(c.as_ptr(), _name.as_ptr()) } != 0 {
                return Err(format!("remove an xattr of {}: {}", path.display(), io::Error::last_os_error()));
            }
        }
    }
    Ok(())
}

/// Deepest first. Only what the walk itself found is removed, so no name can lead elsewhere.
fn remove_gone(docker: &Path, gone: &[u8], kinds: &HashMap<&[u8], u8>) -> Result<(), String> {
    for rel in gone.split(|&b| b == 0).filter(|p| !p.is_empty()).rev() {
        let p = at(docker, rel);
        match kinds.get(rel) {
            Some(b'd') => fs::remove_dir(&p),
            Some(_) => fs::remove_file(&p),
            None => return Err(format!("{} is to be removed and is not there", p.display())),
        }
        .map_err(|e| format!("remove {}: {e}", p.display()))?;
    }
    Ok(())
}

fn unpack<'a>(root: &Path, files: &Path, sent: impl Iterator<Item = &'a [u8]>, kinds: &HashMap<&[u8], u8>) -> Result<(), String> {
    // A directory that is there: tar would add its xattrs to the ones it has, and what is made in a
    // setgid directory would inherit that. tar gives it its own mode and owner at the end.
    for rel in sent.filter(|rel| kinds.get(rel) == Some(&b'd')) {
        let p = at(root, rel);
        if fs::symlink_metadata(&p).is_ok_and(|m| m.is_dir()) {
            strip_xattrs(&p)?;
            fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).map_err(|e| format!("chmod {}: {e}", p.display()))?;
        }
    }
    // -P: else tar puts symlinks to absolute paths in place last, and loses hard links between them.
    // The names were made by `stage` and begin with "./".
    let out = tar()
        .args(["--delay-directory-restore", "-P", "-xpf"])
        .arg(files)
        .arg("-C")
        .arg(root)
        .output()
        .map_err(|e| format!("tar: {e}"))?;
    if !out.status.success() {
        return Err(format!("unpack the changes: {} {}", out.status, String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(())
}

fn apply(docker: &Path, staged: &Path, base: &[Entry]) -> Result<(), String> {
    let kinds: HashMap<&[u8], u8> = base.iter().map(|e| (&e.path[..], e.kind)).collect();
    let read = |name: &str| fs::read(staged.join(name)).map_err(|e| format!("read {name}: {e}"));
    remove_gone(docker, &read("gone")?, &kinds)?;
    let sent = read("sent")?;
    unpack(docker, &staged.join("files.tar"), sent.split(|&b| b == 0).filter_map(|n| n.strip_prefix(b"./")), &kinds)
}

/// After the parts are unpacked: write down what the Docker archive held, then put the difference on top.
/// `only_archive` is what `before_restore` said.
pub fn after_restore(disk: &Path, upper_parent: &Path, only_archive: bool, digest: &str) -> Result<(), String> {
    let staged = upper_parent.join(DELTA_DIR);
    let has_delta = fs::symlink_metadata(&staged).is_ok();
    if !has_delta && (!only_archive || digest.is_empty()) {
        return Ok(());
    }
    let docker = disk.join("docker");
    let res = (|| -> Result<(), String> {
        std::thread::sleep(CLOCK_TICK + Duration::from_millis(2));
        let start = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|e| e.to_string())?;
        let trusted_before = (start - CLOCK_TICK).as_nanos() as i64;
        let mut entries = walk(&docker)?;
        let print = fingerprint(&entries);
        for e in entries.iter_mut().filter(|e| e.ctime_ns >= trusted_before) {
            e.ctime_ns = 0;
        }
        let index = Index { digest: digest.to_string(), fingerprint: print, entries };
        index.write(disk)?;
        if !has_delta {
            return Ok(());
        }
        let head = load_json_dict(&staged.join("head.json").to_string_lossy());
        let field = |k: &str| head.get(k).and_then(Value::as_str).unwrap_or("");
        if head.get("version").and_then(Value::as_u64) != Some(1) {
            return Err("they are in a form this sbx-nfs does not know".into());
        }
        if field("base") != index.fingerprint || (!digest.is_empty() && field("archive") != digest) {
            return Err("they belong to another Docker archive than the one unpacked".into());
        }
        apply(&docker, &staged, &index.entries)?;
        if fingerprint(&walk(&docker)?) != field("result") {
            return Err("the Docker directory is not what it was when it slept".into());
        }
        remove_any(&staged)
    })();
    match res {
        Err(e) if has_delta => {
            // Said here too: the caller may try once more another way, and that error hides this one.
            let message = format!("the changes in /var/lib/docker could not be restored: {e}");
            eprintln!("sbx: {message}");
            Err(message)
        }
        Err(e) => {
            // Without an index the next sleep sends everything, as before.
            eprintln!("sbx: no index of the Docker directory: {e}");
            remove_any(&disk.join(INDEX))
        }
        Ok(()) => Ok(()),
    }
}
