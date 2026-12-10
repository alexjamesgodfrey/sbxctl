//! Multi-layer RAFS v6 VFS exposing each mounted part as `/<part>` with lazy opaque whiteout synthesis.

use crate::fetcher::ChunkFetcher;
use crate::rafs::{InodeMeta, RafsImage};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};
use tokio::task::JoinSet;

pub const VIRTUAL_ROOT_FID: u64 = 1;
const WHITEOUT_BIT: u64 = 1u64 << 47;
const FID_LOW_MASK: u64 = WHITEOUT_BIT - 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NfsErr {
    NoEnt = 2,
    Io = 5,
    NotDir = 20,
    IsDir = 21,
    Inval = 22,
    Rofs = 30,
    Stale = 70,
}

#[derive(Debug, Clone, Copy)]
pub struct VfsAttr {
    pub ftype: u32, // 1=REG,2=DIR,3=BLK,4=CHR,5=LNK,6=SOCK,7=FIFO
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub used: u64,
    pub rdev_major: u32,
    pub rdev_minor: u32,
    pub fsid: u64,
    pub fileid: u64,
    pub mtime_sec: u32,
    pub mtime_nsec: u32,
}

#[derive(Debug, Clone)]
pub struct VfsDirEntry {
    pub fileid: u64,
    pub name: Vec<u8>,
    pub cookie: u64,
    pub attr: Option<VfsAttr>,
}

struct OpaqueCacheEntry {
    hidden_names: Vec<Vec<u8>>,
    name_to_wh_fid: HashMap<Vec<u8>, u64>,
}

pub struct MountedPart {
    pub part_id: u16,
    pub part_name: String,
    pub mountpoint: String,
    pub rank: u32,
    pub image: Arc<RafsImage>,
    opaque_cache: Mutex<HashMap<u64, Arc<OpaqueCacheEntry>>>,
    next_wh_seq: Mutex<u64>,
}

struct InnerState {
    next_part_id: u16,
    by_id: HashMap<u16, Arc<MountedPart>>,
    by_name: HashMap<String, u16>,
    by_mount: HashMap<String, u16>,
}

#[derive(Clone)]
pub struct NfsVfs {
    generation: u64,
    fetcher: ChunkFetcher,
    allow_host_lower: bool,
    state: Arc<RwLock<InnerState>>,
}

impl NfsVfs {
    pub fn new(fetcher: ChunkFetcher, allow_host_lower: bool) -> Self {
        let now_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;
        Self {
            generation: if now_ns == 0 { 1 } else { now_ns },
            fetcher,
            allow_host_lower,
            state: Arc::new(RwLock::new(InnerState {
                next_part_id: 1,
                by_id: HashMap::new(),
                by_name: HashMap::new(),
                by_mount: HashMap::new(),
            })),
        }
    }

    pub fn fetcher(&self) -> &ChunkFetcher {
        &self.fetcher
    }

    pub fn mount_part(
        &self,
        part_name: String,
        mountpoint: String,
        image: RafsImage,
        rank: Option<u32>,
    ) -> u16 {
        let mut st = self.state.write().unwrap();
        if let Some(old_id) = st.by_name.remove(&part_name) {
            if let Some(old) = st.by_id.remove(&old_id) {
                st.by_mount.remove(&old.mountpoint);
            }
        }
        if let Some(old_id) = st.by_mount.remove(&mountpoint) {
            if let Some(old) = st.by_id.remove(&old_id) {
                st.by_name.remove(&old.part_name);
            }
        }
        let pid = st.next_part_id;
        st.next_part_id = st.next_part_id.wrapping_add(1).max(1);
        let eff_rank = rank.unwrap_or_else(|| if part_name == "base" { 0 } else { pid as u32 });
        let mounted = Arc::new(MountedPart {
            part_id: pid,
            part_name: part_name.clone(),
            mountpoint: mountpoint.clone(),
            rank: eff_rank,
            image: Arc::new(image),
            opaque_cache: Mutex::new(HashMap::new()),
            next_wh_seq: Mutex::new(1),
        });
        // Clear opaque whiteout caches on higher-ranked layers when a lower layer is mounted.
        for other in st.by_id.values() {
            if other.rank > eff_rank {
                other.opaque_cache.lock().unwrap().clear();
            }
        }
        st.by_id.insert(pid, mounted);
        st.by_name.insert(part_name, pid);
        st.by_mount.insert(mountpoint, pid);
        pid
    }

    pub fn unmount_by_mount_or_part(&self, target: &str) -> Vec<String> {
        let mut st = self.state.write().unwrap();
        let trimmed = target.trim_end_matches('/');
        let name_cand = trimmed.trim_start_matches('/');
        let pid_opt = st
            .by_mount
            .get(trimmed)
            .copied()
            .or_else(|| st.by_name.get(name_cand).copied())
            .or_else(|| {
                if trimmed.starts_with('/') {
                    st.by_mount
                        .iter()
                        .find(|(mp, _)| mp.ends_with(trimmed))
                        .map(|(_, &pid)| pid)
                } else {
                    None
                }
            });
        if let Some(pid) = pid_opt {
            if let Some(part) = st.by_id.remove(&pid) {
                st.by_name.remove(&part.part_name);
                st.by_mount.remove(&part.mountpoint);
                return vec![part.mountpoint.clone()];
            }
        }
        Vec::new()
    }

    pub fn unmount_all(&self, keep_base: bool) -> Vec<String> {
        let mut st = self.state.write().unwrap();
        let ids: Vec<u16> = st
            .by_id
            .iter()
            .filter_map(|(&id, p)| {
                if keep_base && p.part_name == "base" {
                    None
                } else {
                    Some(id)
                }
            })
            .collect();
        let mut removed = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(part) = st.by_id.remove(&id) {
                st.by_name.remove(&part.part_name);
                st.by_mount.remove(&part.mountpoint);
                removed.push(part.mountpoint.clone());
            }
        }
        removed
    }

    pub fn active_mountpoints(&self) -> Vec<String> {
        let st = self.state.read().unwrap();
        st.by_id.values().map(|p| p.mountpoint.clone()).collect()
    }

    pub fn fid_to_fh(&self, fid: u64) -> [u8; 16] {
        let mut buf = [0u8; 16];
        buf[..8].copy_from_slice(&self.generation.to_le_bytes());
        buf[8..16].copy_from_slice(&fid.to_le_bytes());
        buf
    }

    pub fn fh_to_fid(&self, fh: &[u8]) -> Result<u64, NfsErr> {
        if fh.len() != 16 {
            return Err(NfsErr::Stale);
        }
        let gen = u64::from_le_bytes(fh[..8].try_into().unwrap());
        if gen != self.generation {
            return Err(NfsErr::Stale);
        }
        Ok(u64::from_le_bytes(fh[8..16].try_into().unwrap()))
    }

    pub fn path_to_fid(&self, path: &[u8]) -> Result<u64, NfsErr> {
        let trimmed = std::str::from_utf8(path)
            .unwrap_or("")
            .trim_matches('/')
            .trim();
        if trimmed.is_empty() {
            return Ok(VIRTUAL_ROOT_FID);
        }
        let (first, rest) = match trimmed.split_once('/') {
            Some((a, b)) => (a, Some(b)),
            None => (trimmed, None),
        };
        let mut fid = self.lookup(VIRTUAL_ROOT_FID, first.as_bytes())?;
        if let Some(tail) = rest {
            for seg in tail.split('/') {
                if seg.is_empty() {
                    continue;
                }
                fid = self.lookup(fid, seg.as_bytes())?;
            }
        }
        Ok(fid)
    }

    #[inline]
    fn encode_nid(part_id: u16, nid: u64) -> u64 {
        ((part_id as u64) << 48) | (nid & FID_LOW_MASK)
    }

    #[inline]
    fn decode_fid(fid: u64) -> (u16, bool, u64) {
        let pid = (fid >> 48) as u16;
        let is_wh = (fid & WHITEOUT_BIT) != 0;
        let low = fid & FID_LOW_MASK;
        (pid, is_wh, low)
    }

    fn get_part(&self, part_id: u16) -> Result<Arc<MountedPart>, NfsErr> {
        self.state
            .read()
            .unwrap()
            .by_id
            .get(&part_id)
            .cloned()
            .ok_or(NfsErr::Stale)
    }

    fn meta_to_attr(part_id: u16, m: InodeMeta) -> VfsAttr {
        let fmt = m.mode & (libc::S_IFMT as u16);
        let ftype = match fmt as libc::mode_t {
            libc::S_IFREG => 1,
            libc::S_IFDIR => 2,
            libc::S_IFBLK => 3,
            libc::S_IFCHR => 4,
            libc::S_IFLNK => 5,
            libc::S_IFSOCK => 6,
            libc::S_IFIFO => 7,
            _ => 1,
        };
        VfsAttr {
            ftype,
            mode: (m.mode & 0o7777) as u32,
            nlink: m.nlink.max(1),
            uid: m.uid,
            gid: m.gid,
            size: m.size,
            used: m.size.div_ceil(512) * 512,
            rdev_major: m.rdev_major,
            rdev_minor: m.rdev_minor,
            fsid: part_id as u64,
            fileid: Self::encode_nid(part_id, m.nid),
            mtime_sec: m.mtime_sec,
            mtime_nsec: m.mtime_nsec,
        }
    }

    fn whiteout_attr(fid: u64, part_id: u16) -> VfsAttr {
        VfsAttr {
            ftype: 4, // NF3CHR
            mode: 0o000,
            nlink: 1,
            uid: 0,
            gid: 0,
            size: 0,
            used: 0,
            rdev_major: 0,
            rdev_minor: 0,
            fsid: part_id as u64,
            fileid: fid,
            mtime_sec: 0,
            mtime_nsec: 0,
        }
    }

    fn resolve_opaque_dir(&self, part: &Arc<MountedPart>, dir_nid: u64) -> Arc<OpaqueCacheEntry> {
        {
            let guard = part.opaque_cache.lock().unwrap();
            if let Some(hit) = guard.get(&dir_nid) {
                return hit.clone();
            }
        }

        // Compute relative path segments from root_nid via parent `..` dirents (bounded depth).
        let mut rel_parts: Vec<Vec<u8>> = Vec::new();
        let mut cur = dir_nid;
        for _ in 0..64 {
            if cur == part.image.root_nid {
                break;
            }
            let Ok(Some(parent)) = part.image.lookup_child(cur, b"..") else {
                break;
            };
            if parent.nid == cur {
                break;
            }
            let mut found_name = None;
            if let Ok(entries) = part.image.readdir(parent.nid) {
                for ent in entries {
                    if ent.nid == cur && ent.name != b"." && ent.name != b".." {
                        found_name = Some(ent.name);
                        break;
                    }
                }
            }
            let Some(seg) = found_name else {
                break;
            };
            rel_parts.push(seg);
            cur = parent.nid;
        }
        rel_parts.reverse();

        let existing: HashSet<Vec<u8>> = part
            .image
            .readdir(dir_nid)
            .map(|v| v.into_iter().map(|d| d.name).collect())
            .unwrap_or_default();

        let mut hidden: HashSet<Vec<u8>> = HashSet::new();

        // Collect child names at `rel_parts` in any lower mounted RAFS layer (`rank < part.rank`).
        let lowers: Vec<Arc<MountedPart>> = {
            let st = self.state.read().unwrap();
            st.by_id
                .values()
                .filter(|p| p.rank < part.rank)
                .cloned()
                .collect()
        };
        for lower in lowers {
            let mut lnid = lower.image.root_nid;
            let mut ok = true;
            for seg in &rel_parts {
                match lower.image.lookup_child(lnid, seg) {
                    Ok(Some(ent)) => lnid = ent.nid,
                    _ => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                if let Ok(lents) = lower.image.readdir(lnid) {
                    for ent in lents {
                        if ent.name != b"." && ent.name != b".." && !existing.contains(&ent.name) {
                            hidden.insert(ent.name);
                        }
                    }
                }
            }
        }

        // Also check host rootfs `/` when safe (outside `/sbx-*` & `/proc`/`/sys`/`/dev`).
        if self.allow_host_lower && !rel_parts.is_empty() {
            let first_ok = !rel_parts[0].starts_with(b"sbx-")
                && rel_parts[0] != b"proc"
                && rel_parts[0] != b"sys"
                && rel_parts[0] != b"dev";
            if first_ok {
                let mut host_p = String::from("/");
                for (i, seg) in rel_parts.iter().enumerate() {
                    if i > 0 {
                        host_p.push('/');
                    }
                    host_p.push_str(&String::from_utf8_lossy(seg));
                }
                if Path::new(&host_p).is_dir() {
                    if let Ok(rd) = std::fs::read_dir(&host_p) {
                        for entry in rd.flatten() {
                            use std::os::unix::ffi::OsStrExt;
                            let nb = entry.file_name().as_bytes().to_vec();
                            if !existing.contains(&nb) {
                                hidden.insert(nb);
                            }
                        }
                    }
                }
            }
        }

        let mut hidden_names: Vec<Vec<u8>> = hidden.into_iter().collect();
        hidden_names.sort();
        let mut name_to_wh_fid = HashMap::with_capacity(hidden_names.len());
        let mut seq_guard = part.next_wh_seq.lock().unwrap();
        for name in &hidden_names {
            let seq = *seq_guard;
            *seq_guard += 1;
            let wh_fid = ((part.part_id as u64) << 48) | WHITEOUT_BIT | seq;
            name_to_wh_fid.insert(name.clone(), wh_fid);
        }
        drop(seq_guard);

        let arc = Arc::new(OpaqueCacheEntry {
            hidden_names,
            name_to_wh_fid,
        });
        part.opaque_cache.lock().unwrap().insert(dir_nid, arc.clone());
        arc
    }

    pub fn getattr(&self, fid: u64) -> Result<VfsAttr, NfsErr> {
        if fid == VIRTUAL_ROOT_FID {
            return Ok(VfsAttr {
                ftype: 2,
                mode: 0o555,
                nlink: 2,
                uid: 0,
                gid: 0,
                size: 4096,
                used: 4096,
                rdev_major: 0,
                rdev_minor: 0,
                fsid: 0,
                fileid: VIRTUAL_ROOT_FID,
                mtime_sec: 0,
                mtime_nsec: 0,
            });
        }
        let (pid, is_wh, low) = Self::decode_fid(fid);
        let part = self.get_part(pid)?;
        if is_wh {
            return Ok(Self::whiteout_attr(fid, pid));
        }
        let meta = part.image.inode_meta(low).map_err(|_| NfsErr::NoEnt)?;
        Ok(Self::meta_to_attr(pid, meta))
    }

    pub fn lookup(&self, dir_fid: u64, name: &[u8]) -> Result<u64, NfsErr> {
        if dir_fid == VIRTUAL_ROOT_FID {
            if name == b"." || name == b".." {
                return Ok(VIRTUAL_ROOT_FID);
            }
            let s = std::str::from_utf8(name).map_err(|_| NfsErr::NoEnt)?;
            let st = self.state.read().unwrap();
            let pid = st.by_name.get(s).copied().ok_or(NfsErr::NoEnt)?;
            let part = st.by_id.get(&pid).ok_or(NfsErr::Stale)?;
            return Ok(Self::encode_nid(pid, part.image.root_nid));
        }
        let (pid, is_wh, dir_nid) = Self::decode_fid(dir_fid);
        if is_wh {
            return Err(NfsErr::NotDir);
        }
        let part = self.get_part(pid)?;
        if name == b"." {
            return Ok(dir_fid);
        }
        let child = part
            .image
            .lookup_child(dir_nid, name)
            .map_err(|_| NfsErr::NotDir)?;
        if let Some(ent) = child {
            return Ok(Self::encode_nid(pid, ent.nid));
        }
        if part.image.has_opaque_xattr(dir_nid) {
            let opq = self.resolve_opaque_dir(&part, dir_nid);
            if let Some(&wh_fid) = opq.name_to_wh_fid.get(name) {
                return Ok(wh_fid);
            }
        }
        Err(NfsErr::NoEnt)
    }

    pub fn readlink(&self, fid: u64) -> Result<Vec<u8>, NfsErr> {
        if fid == VIRTUAL_ROOT_FID {
            return Err(NfsErr::Inval);
        }
        let (pid, is_wh, nid) = Self::decode_fid(fid);
        if is_wh {
            return Err(NfsErr::Inval);
        }
        let part = self.get_part(pid)?;
        part.image.readlink(nid).map_err(|_| NfsErr::Inval)
    }

    pub fn readdir(
        &self,
        dir_fid: u64,
        start_after_cookie: u64,
        max_entries: usize,
        with_attrs: bool,
    ) -> Result<(Vec<VfsDirEntry>, bool), NfsErr> {
        if dir_fid == VIRTUAL_ROOT_FID {
            let st = self.state.read().unwrap();
            let mut list: Vec<(&str, u16, u64)> = st
                .by_id
                .values()
                .map(|p| (p.part_name.as_str(), p.part_id, p.image.root_nid))
                .collect();
            list.sort_by(|a, b| a.0.cmp(b.0));
            let start = start_after_cookie as usize;
            let mut entries = Vec::new();
            for (idx, (name, pid, rnid)) in list.iter().enumerate().skip(start) {
                if entries.len() >= max_entries {
                    return Ok((entries, false));
                }
                let cfid = Self::encode_nid(*pid, *rnid);
                let attr = if with_attrs {
                    self.getattr(cfid).ok()
                } else {
                    None
                };
                entries.push(VfsDirEntry {
                    fileid: cfid,
                    name: name.as_bytes().to_vec(),
                    cookie: (idx + 1) as u64,
                    attr,
                });
            }
            return Ok((entries, true));
        }

        let (pid, is_wh, dir_nid) = Self::decode_fid(dir_fid);
        if is_wh {
            return Err(NfsErr::NotDir);
        }
        let part = self.get_part(pid)?;
        let raw_entries = part.image.readdir(dir_nid).map_err(|_| NfsErr::NotDir)?;

        enum Item<'a> {
            Real(u64, &'a [u8]),
            Wh(u64, &'a [u8]),
        }

        let opq = if part.image.has_opaque_xattr(dir_nid) {
            Some(self.resolve_opaque_dir(&part, dir_nid))
        } else {
            None
        };

        let mut all_items: Vec<Item<'_>> =
            Vec::with_capacity(raw_entries.len() + opq.as_ref().map_or(0, |o| o.hidden_names.len()));
        for e in &raw_entries {
            all_items.push(Item::Real(e.nid, &e.name));
        }
        if let Some(ref o) = opq {
            for name in &o.hidden_names {
                if let Some(&wfid) = o.name_to_wh_fid.get(name) {
                    all_items.push(Item::Wh(wfid, name.as_slice()));
                }
            }
        }

        let start = start_after_cookie as usize;
        if start >= all_items.len() {
            return Ok((Vec::new(), true));
        }
        let mut out = Vec::with_capacity(max_entries.min(all_items.len() - start));
        for (idx, item) in all_items.iter().enumerate().skip(start) {
            if out.len() >= max_entries {
                return Ok((out, false));
            }
            let (fid, name, attr) = match *item {
                Item::Real(cnid, cname) => {
                    let fid = Self::encode_nid(pid, cnid);
                    let a = if with_attrs {
                        part.image
                            .inode_meta(cnid)
                            .ok()
                            .map(|m| Self::meta_to_attr(pid, m))
                    } else {
                        None
                    };
                    (fid, cname.to_vec(), a)
                }
                Item::Wh(wfid, wname) => {
                    let a = if with_attrs {
                        Some(Self::whiteout_attr(wfid, pid))
                    } else {
                        None
                    };
                    (wfid, wname.to_vec(), a)
                }
            };
            out.push(VfsDirEntry {
                fileid: fid,
                name,
                cookie: (idx + 1) as u64,
                attr,
            });
        }
        Ok((out, true))
    }

    pub async fn read(&self, fid: u64, offset: u64, count: u32) -> Result<(Vec<u8>, bool), NfsErr> {
        if fid == VIRTUAL_ROOT_FID {
            return Err(NfsErr::IsDir);
        }
        let (pid, is_wh, nid) = Self::decode_fid(fid);
        if is_wh {
            return Err(NfsErr::Inval);
        }
        let part = self.get_part(pid)?;
        let (plans, eof) = part
            .image
            .file_chunk_plans(nid, offset, count)
            .map_err(|e| {
                eprintln!("sbx-nfs: chunk plan err part={} nid={} offset={offset}: {e}", part.part_name, nid);
                NfsErr::Inval
            })?;
        if plans.is_empty() {
            return Ok((Vec::new(), eof));
        }

        if plans.len() == 1 {
            let p = &plans[0];
            let blk = self
                .fetcher
                .get_decompressed_block(
                    pid as u32,
                    &part.part_name,
                    p.blob_index,
                    p.fetch_offset,
                    p.fetch_size,
                    p.uncomp_chunk_len,
                    p.comp_algo,
                    p.compressed,
                )
                .await
                .map_err(|e| {
                    eprintln!("sbx-nfs: chunk read err part={} offset={}: {e}", part.part_name, p.fetch_offset);
                    NfsErr::Io
                })?;
            if p.slice_off + p.slice_len > blk.len() {
                return Err(NfsErr::Io);
            }
            return Ok((blk[p.slice_off..p.slice_off + p.slice_len].to_vec(), eof));
        }

        let mut results: Vec<Option<Vec<u8>>> = vec![None; plans.len()];
        let sem = Arc::new(tokio::sync::Semaphore::new(8));
        let mut js = JoinSet::new();
        for (idx, p) in plans.into_iter().enumerate() {
            let permit = sem.clone().acquire_owned().await.map_err(|_| NfsErr::Io)?;
            let fetcher = self.fetcher.clone();
            let pname = part.part_name.clone();
            js.spawn(async move {
                let _p = permit;
                let blk = fetcher
                    .get_decompressed_block(
                        pid as u32,
                        &pname,
                        p.blob_index,
                        p.fetch_offset,
                        p.fetch_size,
                        p.uncomp_chunk_len,
                        p.comp_algo,
                        p.compressed,
                    )
                    .await?;
                if p.slice_off + p.slice_len > blk.len() {
                    return Err("slice out of decompressed block".to_string());
                }
                Ok::<(usize, Vec<u8>), String>((idx, blk[p.slice_off..p.slice_off + p.slice_len].to_vec()))
            });
        }

        let mut total = 0usize;
        while let Some(joined) = js.join_next().await {
            let (idx, bytes) = joined.map_err(|_| NfsErr::Io)?.map_err(|_| NfsErr::Io)?;
            total += bytes.len();
            results[idx] = Some(bytes);
        }
        let mut out = Vec::with_capacity(total);
        for seg in results {
            out.extend_from_slice(&seg.ok_or(NfsErr::Io)?);
        }
        Ok((out, eof))
    }
}
