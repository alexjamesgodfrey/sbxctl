//! Multi-layer RAFS v6 VFS exposing each mounted part as `/<part>` with lazy opaque whiteout synthesis.

use crate::fetcher::ChunkFetcher;
use crate::rafs::{ChunkPlan, InodeMeta, RafsImage};
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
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

#[derive(Debug, Clone, Copy, Default)]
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

impl InnerState {
    fn remove_part(&mut self, pid: u16) -> Option<Arc<MountedPart>> {
        let part = self.by_id.remove(&pid)?;
        self.by_name.remove(&part.part_name);
        self.by_mount.remove(&part.mountpoint);
        Some(part)
    }
}

#[derive(Clone)]
pub struct NfsVfs {
    generation: u64,
    fetcher: ChunkFetcher,
    allow_host_lower: bool,
    state: Arc<RwLock<InnerState>>,
}

async fn fetch_plan_slice(
    fetcher: ChunkFetcher,
    pid: u16,
    part_name: &str,
    p: &ChunkPlan,
) -> Result<Vec<u8>, NfsErr> {
    let blk = fetcher
        .get_decompressed_block(pid as u32, part_name, &p.block)
        .await
        .map_err(|e| {
            eprintln!("sbx-nfs: chunk read err part={part_name} offset={}: {e}", p.block.fetch_offset);
            NfsErr::Io
        })?;
    blk.get(p.slice_off..p.slice_off + p.slice_len).map(<[u8]>::to_vec).ok_or(NfsErr::Io)
}

impl NfsVfs {
    pub fn new(fetcher: ChunkFetcher, allow_host_lower: bool) -> Self {
        let now_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;
        Self {
            generation: now_ns.max(1),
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
        if let Some(old) = st.by_name.get(&part_name).copied() {
            st.remove_part(old);
        }
        if let Some(old) = st.by_mount.get(&mountpoint).copied() {
            st.remove_part(old);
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
                trimmed
                    .starts_with('/')
                    .then(|| st.by_mount.iter().find(|(mp, _)| mp.ends_with(trimmed)).map(|(_, &id)| id))
                    .flatten()
            });
        let Some(removed) = pid_opt.and_then(|id| st.remove_part(id)) else {
            return Vec::new();
        };
        for other in st.by_id.values() {
            if other.rank > removed.rank {
                other.opaque_cache.lock().unwrap().clear();
            }
        }
        vec![removed.mountpoint.clone()]
    }

    pub fn unmount_all(&self, keep_base: bool) -> Vec<String> {
        let mut st = self.state.write().unwrap();
        let ids: Vec<u16> = st
            .by_id
            .iter()
            .filter_map(|(&id, p)| (!(keep_base && p.part_name == "base")).then_some(id))
            .collect();
        let mut removed = Vec::with_capacity(ids.len());
        let mut min_rank: Option<u32> = None;
        for id in ids {
            if let Some(p) = st.remove_part(id) {
                min_rank = Some(min_rank.map_or(p.rank, |r| r.min(p.rank)));
                removed.push(p.mountpoint.clone());
            }
        }
        if let Some(r) = min_rank {
            for other in st.by_id.values() {
                if other.rank > r {
                    other.opaque_cache.lock().unwrap().clear();
                }
            }
        }
        removed
    }

    pub fn active_mountpoints(&self) -> Vec<String> {
        self.state.read().unwrap().by_id.values().map(|p| p.mountpoint.clone()).collect()
    }

    pub fn fid_to_fh(&self, fid: u64) -> [u8; 16] {
        let mut buf = [0u8; 16];
        buf[..8].copy_from_slice(&self.generation.to_le_bytes());
        buf[8..16].copy_from_slice(&fid.to_le_bytes());
        buf
    }

    pub fn fh_to_fid(&self, fh: &[u8]) -> Result<u64, NfsErr> {
        if fh.len() != 16 || u64::from_le_bytes(fh[..8].try_into().unwrap()) != self.generation {
            return Err(NfsErr::Stale);
        }
        Ok(u64::from_le_bytes(fh[8..16].try_into().unwrap()))
    }

    pub fn path_to_fid(&self, path: &[u8]) -> Result<u64, NfsErr> {
        let mut fid = VIRTUAL_ROOT_FID;
        for seg in std::str::from_utf8(path).unwrap_or("").trim_matches('/').trim().split('/').filter(|s| !s.is_empty()) {
            fid = self.lookup(fid, seg.as_bytes())?;
        }
        Ok(fid)
    }

    #[inline]
    fn encode_nid(part_id: u16, nid: u64) -> u64 {
        ((part_id as u64) << 48) | (nid & FID_LOW_MASK)
    }

    #[inline]
    fn decode_fid(fid: u64) -> (u16, bool, u64) {
        ((fid >> 48) as u16, (fid & WHITEOUT_BIT) != 0, fid & FID_LOW_MASK)
    }

    fn get_part(&self, part_id: u16) -> Result<Arc<MountedPart>, NfsErr> {
        self.state.read().unwrap().by_id.get(&part_id).cloned().ok_or(NfsErr::Stale)
    }

    fn decode_real(&self, fid: u64, on_wh: NfsErr) -> Result<(u16, Arc<MountedPart>, u64), NfsErr> {
        let (pid, is_wh, nid) = Self::decode_fid(fid);
        if is_wh {
            return Err(on_wh);
        }
        Ok((pid, self.get_part(pid)?, nid))
    }

    fn meta_to_attr(part_id: u16, m: InodeMeta) -> VfsAttr {
        let ftype = match (m.mode & (libc::S_IFMT as u16)) as libc::mode_t {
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
        VfsAttr { ftype: 4, nlink: 1, fsid: part_id as u64, fileid: fid, ..Default::default() }
    }

    fn resolve_opaque_dir(&self, part: &Arc<MountedPart>, dir_nid: u64) -> Arc<OpaqueCacheEntry> {
        if let Some(hit) = part.opaque_cache.lock().unwrap().get(&dir_nid) {
            return hit.clone();
        }

        let mut rel_parts: Vec<Vec<u8>> = Vec::new();
        let mut visited: HashSet<u64> = HashSet::new();
        let mut cur = dir_nid;
        while cur != part.image.root_nid && rel_parts.len() < 256 {
            if !visited.insert(cur) {
                break;
            }
            let Ok(Some(parent)) = part.image.lookup_child(cur, b"..") else { break };
            if parent.nid == cur {
                break;
            }
            let found = part.image.readdir(parent.nid).ok().and_then(|ents| {
                ents.into_iter().find(|e| e.nid == cur && e.name != b"." && e.name != b"..").map(|e| e.name)
            });
            let Some(seg) = found else { break };
            rel_parts.push(seg);
            cur = parent.nid;
        }
        if cur != part.image.root_nid {
            let entry = Arc::new(OpaqueCacheEntry { hidden_names: Vec::new(), name_to_wh_fid: HashMap::new() });
            part.opaque_cache.lock().unwrap().insert(dir_nid, entry.clone());
            return entry;
        }
        rel_parts.reverse();

        let existing: HashSet<Vec<u8>> = part.image.readdir(dir_nid)
            .map(|v| v.into_iter().map(|d| d.name).collect())
            .unwrap_or_default();
        let mut hidden: HashSet<Vec<u8>> = HashSet::new();

        let lowers: Vec<Arc<MountedPart>> = self.state.read().unwrap().by_id.values()
            .filter(|p| p.rank < part.rank).cloned().collect();
        for lower in lowers {
            let mut lnid = lower.image.root_nid;
            if rel_parts.iter().all(|seg| match lower.image.lookup_child(lnid, seg) {
                Ok(Some(ent)) => { lnid = ent.nid; true }
                _ => false,
            }) {
                if let Ok(lents) = lower.image.readdir(lnid) {
                    for ent in lents {
                        if ent.name != b"." && ent.name != b".." && !existing.contains(&ent.name) {
                            hidden.insert(ent.name);
                        }
                    }
                }
            }
        }

        if self.allow_host_lower && !rel_parts.is_empty() {
            let top = rel_parts[0].as_slice();
            if !top.starts_with(b"sbx-") && !matches!(top, b"proc" | b"sys" | b"dev") {
                let mut host_p = PathBuf::from("/");
                for seg in &rel_parts {
                    host_p.push(OsStr::from_bytes(seg));
                }
                if let Ok(rd) = std::fs::read_dir(&host_p) {
                    for entry in rd.flatten() {
                        let nb = entry.file_name().as_bytes().to_vec();
                        if !existing.contains(&nb) {
                            hidden.insert(nb);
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
            name_to_wh_fid.insert(name.clone(), ((part.part_id as u64) << 48) | WHITEOUT_BIT | seq);
        }
        drop(seq_guard);

        let arc = Arc::new(OpaqueCacheEntry { hidden_names, name_to_wh_fid });
        part.opaque_cache.lock().unwrap().insert(dir_nid, arc.clone());
        arc
    }

    pub fn getattr(&self, fid: u64) -> Result<VfsAttr, NfsErr> {
        if fid == VIRTUAL_ROOT_FID {
            return Ok(VfsAttr {
                ftype: 2,
                mode: 0o555,
                nlink: 2,
                size: 4096,
                used: 4096,
                fileid: VIRTUAL_ROOT_FID,
                ..Default::default()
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
        let (pid, part, dir_nid) = self.decode_real(dir_fid, NfsErr::NotDir)?;
        if name == b"." {
            return Ok(dir_fid);
        }
        if let Some(ent) = part.image.lookup_child(dir_nid, name).map_err(|_| NfsErr::NotDir)? {
            return Ok(Self::encode_nid(pid, ent.nid));
        }
        if part.image.has_opaque_xattr(dir_nid) {
            if let Some(&wh_fid) = self.resolve_opaque_dir(&part, dir_nid).name_to_wh_fid.get(name) {
                return Ok(wh_fid);
            }
        }
        Err(NfsErr::NoEnt)
    }

    pub fn readlink(&self, fid: u64) -> Result<Vec<u8>, NfsErr> {
        if fid == VIRTUAL_ROOT_FID {
            return Err(NfsErr::Inval);
        }
        let (_pid, part, nid) = self.decode_real(fid, NfsErr::Inval)?;
        part.image.readlink(nid).map_err(|_| NfsErr::Inval)
    }

    pub fn readdir(
        &self,
        dir_fid: u64,
        start_after_cookie: u64,
        max_entries: usize,
        with_attrs: bool,
    ) -> Result<(Vec<VfsDirEntry>, bool), NfsErr> {
        let start = start_after_cookie as usize;
        if dir_fid == VIRTUAL_ROOT_FID {
            let st = self.state.read().unwrap();
            let mut list: Vec<(&str, u16, u64)> =
                st.by_id.values().map(|p| (p.part_name.as_str(), p.part_id, p.image.root_nid)).collect();
            list.sort_by(|a, b| a.0.cmp(b.0));
            let mut out = Vec::new();
            for (idx, &(name, pid, rnid)) in list.iter().enumerate().skip(start) {
                if out.len() >= max_entries {
                    return Ok((out, false));
                }
                let cfid = Self::encode_nid(pid, rnid);
                out.push(VfsDirEntry {
                    fileid: cfid,
                    name: name.as_bytes().to_vec(),
                    cookie: (idx + 1) as u64,
                    attr: with_attrs.then(|| self.getattr(cfid).ok()).flatten(),
                });
            }
            return Ok((out, true));
        }

        let (pid, part, dir_nid) = self.decode_real(dir_fid, NfsErr::NotDir)?;
        let raw_entries = part.image.readdir(dir_nid).map_err(|_| NfsErr::NotDir)?;
        let opq = part.image.has_opaque_xattr(dir_nid).then(|| self.resolve_opaque_dir(&part, dir_nid));
        let total = raw_entries.len() + opq.as_ref().map_or(0, |o| o.hidden_names.len());
        if start >= total {
            return Ok((Vec::new(), true));
        }
        let iter = raw_entries
            .iter()
            .map(|e| (false, e.nid, e.name.as_slice()))
            .chain(opq.iter().flat_map(|o| {
                o.hidden_names.iter().filter_map(|n| o.name_to_wh_fid.get(n).map(|&wf| (true, wf, n.as_slice())))
            }));

        let mut out = Vec::with_capacity(max_entries.min(total - start));
        for (idx, (is_wh, id_or_nid, name)) in iter.enumerate().skip(start) {
            if out.len() >= max_entries {
                return Ok((out, false));
            }
            let (fileid, attr) = if is_wh {
                (id_or_nid, with_attrs.then(|| Self::whiteout_attr(id_or_nid, pid)))
            } else {
                let fid = Self::encode_nid(pid, id_or_nid);
                let a = with_attrs.then(|| part.image.inode_meta(id_or_nid).ok().map(|m| Self::meta_to_attr(pid, m))).flatten();
                (fid, a)
            };
            out.push(VfsDirEntry { fileid, name: name.to_vec(), cookie: (idx + 1) as u64, attr });
        }
        Ok((out, true))
    }

    pub async fn read(&self, fid: u64, offset: u64, count: u32) -> Result<(Vec<u8>, bool), NfsErr> {
        if fid == VIRTUAL_ROOT_FID {
            return Err(NfsErr::IsDir);
        }
        let (pid, part, nid) = self.decode_real(fid, NfsErr::Inval)?;
        let (plans, eof) = part.image.file_chunk_plans(nid, offset, count).map_err(|e| {
            eprintln!("sbx-nfs: chunk plan err part={} nid={} offset={offset}: {e}", part.part_name, nid);
            NfsErr::Inval
        })?;
        if plans.is_empty() {
            return Ok((Vec::new(), eof));
        }
        self.fetcher.read_ahead(pid as u32, &part.part_name, &part.image, nid, offset, &plans);
        if plans.len() == 1 {
            return Ok((fetch_plan_slice(self.fetcher.clone(), pid, &part.part_name, &plans[0]).await?, eof));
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
                Ok::<(usize, Vec<u8>), NfsErr>((idx, fetch_plan_slice(fetcher, pid, &pname, &p).await?))
            });
        }
        let mut total = 0usize;
        while let Some(joined) = js.join_next().await {
            let (idx, bytes) = joined.map_err(|_| NfsErr::Io)??;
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
