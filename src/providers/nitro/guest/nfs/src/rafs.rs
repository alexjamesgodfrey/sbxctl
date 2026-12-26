//! Pure-Rust read-only RAFS v6 + `blob.meta` reader (zero upfront full-tree walk).

use std::borrow::Cow;
use std::collections::HashSet;
use std::io::{Cursor, Read};
use std::sync::OnceLock;

pub const EROFS_SUPER_OFFSET: usize = 1024;
pub const EROFS_SUPER_BLOCK_SIZE: usize = 128;
pub const EROFS_EXT_SUPER_BLOCK_SIZE: usize = 256;
pub const EROFS_SUPER_MAGIC_V1: u32 = 0xE0F5_E1E2;
pub const EROFS_INODE_SLOT_SIZE: usize = 32;
pub const RAFS_V6_BLOB_ENTRY_SIZE: usize = 256;
pub const RAFS_V6_DIRENT_SIZE: usize = 12;
pub const RAFS_V6_CHUNK_ADDR_SIZE: usize = 8;

pub const BLOB_CCT_MAGIC: u32 = 0xb10b_b10b;
pub const BLOB_CCT_HEADER_SIZE: usize = 4096;
pub const BLOB_CHUNK_V2_SIZE: usize = 24;
pub const BATCH_CTX_SIZE: usize = 40;

pub const BLOB_FEATURE_CHUNK_INFO_V2: u32 = 0x0004;
pub const BLOB_FEATURE_ZRAN: u32 = 0x0008;
pub const BLOB_FEATURE_BATCH: u32 = 0x0080;
pub const BLOB_FEATURE_ENCRYPTED: u32 = 0x0200;

pub const CHUNK_V2_FLAG_COMPRESSED: u64 = 0x1 << 56;
pub const CHUNK_V2_FLAG_ZRAN: u64 = 0x2 << 56;
pub const CHUNK_V2_FLAG_BATCH: u64 = 0x4 << 56;
pub const CHUNK_V2_FLAG_ENCRYPTED: u64 = 0x8 << 56;

pub const EROFS_INODE_LAYOUT_EXTENDED: u16 = 1;
pub const EROFS_INODE_FLAT_PLAIN: u16 = 0;
pub const EROFS_INODE_FLAT_INLINE: u16 = 2;
pub const EROFS_INODE_CHUNK_BASED: u16 = 4;

pub const EROFS_XATTR_IBODY_HDR_SIZE: usize = 12;
const EROFS_XATTR_ENTRY_SIZE: usize = 4;
const EROFS_XATTR_INDEX_TRUSTED: u8 = 4;

/// The most a snapshot's file index (`image.boot`) may unpack to, for its reader and its writer alike:
/// about 250 bytes a file, so two million files. A writer without the reader's limit makes
/// snapshots nothing can open.
pub const MAX_TOC_UNCOMP_BYTES: usize = 512 * 1024 * 1024;
pub const MAX_BLOB_META_UNCOMP_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_CHUNK_UNCOMP_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompAlgo {
    None = 0,
    Lz4Block = 1,
    GZip = 2,
    Zstd = 3,
}

impl CompAlgo {
    pub fn from_u32(v: u32) -> Result<Self, String> {
        match v {
            0 => Ok(Self::None),
            1 => Ok(Self::Lz4Block),
            2 => Ok(Self::GZip),
            3 => Ok(Self::Zstd),
            _ => Err(format!("unsupported RAFS compression algorithm {v}")),
        }
    }

    pub fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "none" => Ok(Self::None),
            "lz4_block" => Ok(Self::Lz4Block),
            "zstd" => Ok(Self::Zstd),
            _ => Err(format!("unsupported compressor: {s}")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Lz4Block => "lz4_block",
            Self::GZip => "gzip",
            Self::Zstd => "zstd",
        }
    }
}

#[derive(Debug, Clone)]
pub struct BlobDesc {
    pub chunk_count: u32,
    pub comp_algo: CompAlgo,
    pub features: u32,
    pub ci_compressor: CompAlgo,
    pub ci_offset: u64,
    pub ci_compressed_size: u64,
    pub ci_uncompressed_size: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct BlockRef {
    pub blob_index: u32,
    pub fetch_offset: u64,
    pub fetch_size: u32,
    pub uncomp_chunk_len: usize,
    pub comp_algo: CompAlgo,
    pub compressed: bool,
}

#[derive(Debug, Clone)]
pub struct ChunkPlan {
    pub block: BlockRef,
    pub slice_off: usize,
    pub slice_len: usize,
}

#[derive(Debug, Clone, Copy)]
pub struct InodeMeta {
    pub nid: u64,
    pub mode: u16,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub mtime_sec: u32,
    pub mtime_nsec: u32,
    pub rdev_major: u32,
    pub rdev_minor: u32,
}

pub const BOOT_HOT_MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;

const BOOT_HOT_DIRS: &[&[u8]] = &[
    b"etc",
    b"usr/local/share/ca-certificates",
    b"root/.t3",
    b"root/.claude",
    b"root/.codex",
    b"root/.ssh",
    b"var/lib/sbx",
    b"var/lib/rex",
    b"var/lib/tailscale",
    b"var/log",
];

fn starts_with_dir(path: &[u8], dir: &[u8]) -> bool {
    path.starts_with(dir) && path.get(dir.len()) == Some(&b'/')
}

/// Classify relative paths (without leading `/`) needed on cold sandbox boot so they can be
/// co-located in Tier-0 at blob offset 0 and prefetched in the background on `/mount-stack`.
pub fn is_boot_hot_rel(rel: &[u8], file_size: u64) -> bool {
    if file_size > BOOT_HOT_MAX_FILE_BYTES {
        return false;
    }
    let rel = rel.strip_prefix(b"/").unwrap_or(rel);
    BOOT_HOT_DIRS.iter().any(|&d| starts_with_dir(rel, d))
        || matches!(
            rel,
            b"root/.claude.json" | b"root/.gitconfig" | b"root/.bashrc" | b"root/.profile"
        )
        || (starts_with_dir(rel, b"home") && file_size <= 64 * 1024)
}

fn may_contain_boot_hot_dir(rel: &[u8]) -> bool {
    let rel = rel.strip_prefix(b"/").unwrap_or(rel);
    BOOT_HOT_DIRS
        .iter()
        .copied()
        .chain(std::iter::once(b"home".as_slice()))
        .any(|d| rel == d || starts_with_dir(d, rel) || starts_with_dir(rel, d))
}

#[derive(Debug, Clone)]
pub struct PrefetchSpan {
    pub start: u64,
    pub end: u64,
    pub blocks: Vec<BlockRef>,
}

#[derive(Debug, Clone)]
pub struct RafsDirent {
    pub nid: u64,
    pub name: Vec<u8>,
}

struct BlobMetaIndex {
    uncompressed: Vec<u8>,
    chunk_count: u32,
    has_batch: bool,
    batch_offset: usize,
    batch_count: u32,
}

impl BlobMetaIndex {
    /// The block a chunk lies in, where in it (its bytes unpacked), and how long the chunk is.
    fn block_of(&self, blob_index: u32, ci_index: u32, comp_algo: CompAlgo) -> Result<(BlockRef, usize, usize), String> {
        if ci_index >= self.chunk_count {
            return Err(format!("chunk info index {ci_index} >= {}", self.chunk_count));
        }
        let ci_off = (ci_index as usize) * BLOB_CHUNK_V2_SIZE;
        let (uncomp_info, comp_info, data) = (
            le_u64(&self.uncompressed, ci_off),
            le_u64(&self.uncompressed, ci_off + 8),
            le_u64(&self.uncompressed, ci_off + 16),
        );
        let flags = uncomp_info & (0xff << 56);
        if flags & (CHUNK_V2_FLAG_ZRAN | CHUNK_V2_FLAG_ENCRYPTED) != 0 {
            return Err(format!("unsupported chunk flags {flags:#x}"));
        }
        let chunk_uncomp_size = (((uncomp_info >> 32) & 0xff_ffff) as usize) + 1;
        let fetch_offset = comp_info & 0xff_ffff_ffff;
        let comp_size = ((comp_info >> 40) & 0xff_ffff) as u32;

        let (fetch_size, batch_off, uncomp_chunk_len, compressed) = if (flags & CHUNK_V2_FLAG_BATCH) != 0 {
            if !self.has_batch {
                return Err("batch chunk encountered without BATCH feature".into());
            }
            let batch_idx = (data >> 32) as u32;
            let off_in_batch = (data & 0xffff_ffff) as usize;
            if batch_idx >= self.batch_count {
                return Err(format!("batch index {batch_idx} >= {}", self.batch_count));
            }
            let boff = self.batch_offset + (batch_idx as usize) * BATCH_CTX_SIZE;
            let (b_comp_sz, b_uncomp_sz) = (
                le_u32(&self.uncompressed, boff),
                le_u32(&self.uncompressed, boff + 4) as usize,
            );
            if off_in_batch.checked_add(chunk_uncomp_size).is_none_or(|e| e > b_uncomp_sz) {
                return Err("batch chunk offset exceeds uncompressed_batch_size".into());
            }
            if b_uncomp_sz > MAX_CHUNK_UNCOMP_BYTES {
                return Err(format!("batch chunk size {b_uncomp_sz} exceeds cap {MAX_CHUNK_UNCOMP_BYTES}"));
            }
            (b_comp_sz, off_in_batch, b_uncomp_sz, (b_comp_sz as usize) != b_uncomp_sz)
        } else {
            (comp_size, 0, chunk_uncomp_size, (flags & CHUNK_V2_FLAG_COMPRESSED) != 0)
        };
        let block = BlockRef { blob_index, fetch_offset, fetch_size, uncomp_chunk_len, comp_algo, compressed };
        Ok((block, batch_off, chunk_uncomp_size))
    }
}

struct RawInode {
    off: usize,
    datalayout: u16,
    inode_size: usize,
    xattr_size: usize,
    mode: u16,
    size: u64,
    i_u: u32,
    uid: u32,
    gid: u32,
    nlink: u32,
    mtime_sec: u32,
    mtime_nsec: u32,
}

pub struct RafsImage {
    boot: Vec<u8>,
    pub block_size: usize,
    pub meta_offset: usize,
    pub root_nid: u64,
    pub chunk_size: u32,
    default_mtime_sec: u32,
    default_mtime_nsec: u32,
    pub blobs: Vec<BlobDesc>,
    blob_metas: Vec<Option<BlobMetaIndex>>,
    /// Every block of each blob in the order they lie in it, made when it is first asked for.
    blocks: OnceLock<Vec<Vec<BlockRef>>>,
}

#[inline]
pub(crate) fn le_u16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes(b[o..o + 2].try_into().unwrap())
}

#[inline]
pub(crate) fn le_u32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}

#[inline]
pub(crate) fn le_u64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

#[inline]
pub(crate) fn round_up(val: usize, align: usize) -> usize {
    val.div_ceil(align) * align
}

#[inline]
pub fn decode_linux_dev(raw: u32) -> (u32, u32) {
    ((raw >> 8) & 0xfff, (raw & 0xff) | ((raw >> 12) & !0xff))
}

pub(crate) fn decompress_bytes_capped<'a>(
    raw: Cow<'a, [u8]>,
    algo: CompAlgo,
    expected_len: Option<usize>,
    max_len: usize,
    label: &str,
) -> Result<Vec<u8>, String> {
    if let Some(exp) = expected_len {
        if exp > max_len {
            return Err(format!("{label} expected size {exp} exceeds cap {max_len}"));
        }
    }
    let out = match algo {
        CompAlgo::None => {
            if raw.len() > max_len {
                return Err(format!("uncompressed {label} size {} exceeds cap {max_len}", raw.len()));
            }
            if let Some(exp) = expected_len {
                if raw.len() != exp {
                    return Err(format!("uncompressed {label} size mismatch: {} != {exp}", raw.len()));
                }
            }
            return Ok(raw.into_owned());
        }
        CompAlgo::Zstd => {
            let dec = zstd::stream::Decoder::new(Cursor::new(raw.as_ref()))
                .map_err(|e| format!("zstd decoder init for {label}: {e}"))?;
            let mut out = Vec::with_capacity(expected_len.map_or(0, |n| n.min(1024 * 1024)));
            dec.take((max_len as u64).saturating_add(1))
                .read_to_end(&mut out)
                .map_err(|e| format!("zstd decode {label}: {e}"))?;
            if out.len() > max_len {
                return Err(format!("zstd output for {label} exceeds cap {max_len}"));
            }
            out
        }
        CompAlgo::Lz4Block => {
            let exp = expected_len.filter(|&n| n > 0)
                .ok_or_else(|| format!("lz4_block {label} requires uncompressed_size > 0"))?;
            return lz4_flex::block::decompress(&raw, exp)
                .map_err(|e| format!("lz4 decode {label}: {e}"));
        }
        CompAlgo::GZip => return Err(format!("unsupported GZip compression for {label}")),
    };
    if let Some(exp) = expected_len {
        if out.len() != exp {
            return Err(format!("zstd output size mismatch for {label}: {} != {exp}", out.len()));
        }
    }
    Ok(out)
}

pub(crate) fn combine_blob_meta(uncomp: Vec<u8>, header_bytes: &[u8]) -> Vec<u8> {
    let pad = (BLOB_CCT_HEADER_SIZE - (uncomp.len() % BLOB_CCT_HEADER_SIZE)) % BLOB_CCT_HEADER_SIZE;
    let mut combined = Vec::with_capacity(uncomp.len() + pad + header_bytes.len());
    combined.extend_from_slice(&uncomp);
    combined.resize(uncomp.len() + pad, 0);
    combined.extend_from_slice(header_bytes);
    combined
}

pub fn decompress_blob_meta(
    raw_ci: &[u8],
    header_bytes: &[u8],
    blob: &BlobDesc,
) -> Result<Vec<u8>, String> {
    if header_bytes.len() != BLOB_CCT_HEADER_SIZE {
        return Err(format!("invalid blob.meta header length {}", header_bytes.len()));
    }
    let ci_uncomp = usize::try_from(blob.ci_uncompressed_size)
        .map_err(|_| "blob.meta uncompressed size overflow".to_string())?;
    let uncomp = decompress_bytes_capped(
        Cow::Borrowed(raw_ci),
        blob.ci_compressor,
        Some(ci_uncomp),
        MAX_BLOB_META_UNCOMP_BYTES,
        "blob.meta",
    )?;
    Ok(combine_blob_meta(uncomp, header_bytes))
}

impl RafsImage {
    pub fn from_boot(boot: Vec<u8>, preseeded_blob_meta: Option<Vec<u8>>) -> Result<Self, String> {
        let min_len = EROFS_SUPER_OFFSET + EROFS_SUPER_BLOCK_SIZE + EROFS_EXT_SUPER_BLOCK_SIZE;
        if boot.len() < min_len {
            return Err(format!("image.boot too small: {}", boot.len()));
        }
        let sb = &boot[EROFS_SUPER_OFFSET..EROFS_SUPER_OFFSET + EROFS_SUPER_BLOCK_SIZE];
        let magic = le_u32(sb, 0);
        if magic != EROFS_SUPER_MAGIC_V1 {
            return Err(format!("invalid RAFS v6 magic: {magic:#x}"));
        }
        let block_size = match sb[12] {
            9 => 512usize,
            12 => 4096usize,
            other => return Err(format!("unsupported RAFS v6 blkszbits: {other}")),
        };
        let root_nid = le_u16(sb, 14) as u64;
        let build_time = le_u64(sb, 24) as u32;
        let build_time_nsec = le_u32(sb, 32);
        let meta_offset = (le_u32(sb, 40) as usize)
            .checked_mul(block_size)
            .filter(|&o| o <= boot.len())
            .ok_or_else(|| "meta_offset out of image.boot bounds".to_string())?;

        let ext = &boot[EROFS_SUPER_OFFSET + EROFS_SUPER_BLOCK_SIZE..min_len];
        let blob_table_offset = le_u64(ext, 8) as usize;
        let blob_table_size = le_u32(ext, 16) as usize;
        let chunk_size = le_u32(ext, 20);
        if chunk_size == 0 || !chunk_size.is_power_of_two() || (chunk_size as usize) < block_size {
            return Err(format!("invalid RAFS chunk_size: {chunk_size} (block_size={block_size})"));
        }
        if blob_table_size % RAFS_V6_BLOB_ENTRY_SIZE != 0
            || blob_table_offset.checked_add(blob_table_size).is_none_or(|e| e > boot.len())
        {
            return Err("invalid RAFS v6 blob table bounds".into());
        }

        let num_blobs = blob_table_size / RAFS_V6_BLOB_ENTRY_SIZE;
        let mut blobs = Vec::with_capacity(num_blobs);
        for i in 0..num_blobs {
            let off = blob_table_offset + i * RAFS_V6_BLOB_ENTRY_SIZE;
            let b = &boot[off..off + RAFS_V6_BLOB_ENTRY_SIZE];
            let features = le_u32(b, 84);
            if features & BLOB_FEATURE_CHUNK_INFO_V2 == 0 {
                return Err(format!("blob {i} lacks CHUNK_INFO_V2 feature ({features:#x})"));
            }
            if features & (BLOB_FEATURE_ZRAN | BLOB_FEATURE_ENCRYPTED) != 0 {
                return Err(format!("blob {i} uses unsupported ZRAN/ENCRYPTED feature ({features:#x})"));
            }
            blobs.push(BlobDesc {
                chunk_count: le_u32(b, 72),
                comp_algo: CompAlgo::from_u32(le_u32(b, 76))?,
                features,
                ci_compressor: CompAlgo::from_u32(le_u32(b, 108))?,
                ci_offset: le_u64(b, 112),
                ci_compressed_size: le_u64(b, 120),
                ci_uncompressed_size: le_u64(b, 128),
            });
        }

        let mut blob_metas: Vec<Option<BlobMetaIndex>> = (0..num_blobs).map(|_| None).collect();
        if let Some(bm) = preseeded_blob_meta {
            if num_blobs == 1 {
                blob_metas[0] = Some(Self::parse_blob_meta(&blobs[0], bm)?);
            }
        }

        Ok(Self {
            boot,
            block_size,
            meta_offset,
            root_nid,
            chunk_size,
            default_mtime_sec: build_time,
            default_mtime_nsec: build_time_nsec.min(999_999_999),
            blobs,
            blob_metas,
            blocks: OnceLock::new(),
        })
    }

    pub fn set_blob_meta(&mut self, blob_idx: usize, combined_meta: Vec<u8>) -> Result<(), String> {
        let blob = self.blobs.get(blob_idx).ok_or_else(|| format!("blob index {blob_idx} out of range"))?;
        self.blob_metas[blob_idx] = Some(Self::parse_blob_meta(blob, combined_meta)?);
        Ok(())
    }

    /// The blocks that begin in the bytes `from..to` of a blob.
    pub fn blocks_between(&self, blob_index: u32, from: u64, to: u64) -> &[BlockRef] {
        let all = self.blocks.get_or_init(|| {
            self.blobs.iter().zip(&self.blob_metas).enumerate().map(|(i, (blob, meta))| {
                let Some(meta) = meta else { return Vec::new() };
                let mut v: Vec<BlockRef> = (0..meta.chunk_count).filter_map(|c| Some(meta.block_of(i as u32, c, blob.comp_algo).ok()?.0)).collect();
                v.sort_by_key(|b| b.fetch_offset);
                v.dedup_by_key(|b| b.fetch_offset);
                v.shrink_to_fit();
                v
            }).collect()
        });
        let Some(v) = all.get(blob_index as usize) else { return &[] };
        let at = |off| v.partition_point(|b| b.fetch_offset < off);
        &v[at(from)..at(to.max(from))]
    }

    pub fn missing_blob_metas(&self) -> Vec<(usize, BlobDesc)> {
        self.blobs
            .iter()
            .enumerate()
            .filter_map(|(i, b)| (self.blob_metas[i].is_none() && b.chunk_count > 0).then(|| (i, b.clone())))
            .collect()
    }

    fn parse_blob_meta(blob: &BlobDesc, buf: Vec<u8>) -> Result<BlobMetaIndex, String> {
        if buf.len() < BLOB_CCT_HEADER_SIZE {
            return Err("blob.meta shorter than header".into());
        }
        let hdr_off = buf.len() - BLOB_CCT_HEADER_SIZE;
        let hdr = &buf[hdr_off..];
        let (m1, m2) = (le_u32(hdr, 0), le_u32(hdr, BLOB_CCT_HEADER_SIZE - 4));
        if m1 != BLOB_CCT_MAGIC || m2 != BLOB_CCT_MAGIC {
            return Err(format!("invalid blob.meta magic: {m1:#x} / {m2:#x}"));
        }
        let s_ci_uncomp = le_u64(hdr, 32) as usize;
        let zran_off = le_u64(hdr, 40) as usize;
        let zran_size = le_u64(hdr, 48) as usize;
        let zran_count = le_u32(hdr, 56);
        let has_batch = (blob.features & BLOB_FEATURE_BATCH) != 0;
        let chunk_count = if blob.chunk_count > 0 { blob.chunk_count } else { le_u32(hdr, 12) };
        let min_ci = (chunk_count as usize) * BLOB_CHUNK_V2_SIZE;
        if s_ci_uncomp > hdr_off || s_ci_uncomp < min_ci {
            return Err(format!("invalid blob.meta uncompressed table size {s_ci_uncomp} (need >= {min_ci})"));
        }
        if has_batch {
            let need = zran_off
                .checked_add((zran_count as usize) * BATCH_CTX_SIZE)
                .ok_or_else(|| "batch table overflow".to_string())?;
            if need > s_ci_uncomp || (zran_count as usize) * BATCH_CTX_SIZE > zran_size {
                return Err("batch context table out of blob.meta bounds".into());
            }
        }
        Ok(BlobMetaIndex {
            uncompressed: buf,
            chunk_count,
            has_batch,
            batch_offset: zran_off,
            batch_count: zran_count,
        })
    }

    fn raw_inode(&self, nid: u64) -> Result<RawInode, String> {
        let off = usize::try_from(nid)
            .ok()
            .and_then(|n| n.checked_mul(EROFS_INODE_SLOT_SIZE))
            .and_then(|s| self.meta_offset.checked_add(s))
            .filter(|&o| o.checked_add(32).is_some_and(|e| e <= self.boot.len()))
            .ok_or_else(|| format!("nid {nid} outside image.boot"))?;
        let i_format = le_u16(&self.boot, off);
        let extended = (i_format & EROFS_INODE_LAYOUT_EXTENDED) != 0;
        let inode_size = if extended { 64 } else { 32 };
        if off.checked_add(inode_size).is_none_or(|e| e > self.boot.len()) {
            return Err(format!("extended inode nid {nid} outside image.boot"));
        }
        let b = &self.boot[off..off + inode_size];
        let icount = le_u16(b, 2) as usize;
        let xattr_size = if icount > 0 {
            (icount - 1) * EROFS_XATTR_ENTRY_SIZE + EROFS_XATTR_IBODY_HDR_SIZE
        } else {
            0
        };
        let (size, uid, gid, nlink, mtime_sec, mtime_nsec) = if extended {
            (
                le_u64(b, 8),
                le_u32(b, 24),
                le_u32(b, 28),
                le_u32(b, 44),
                le_u64(b, 32) as u32,
                le_u32(b, 40).min(999_999_999),
            )
        } else {
            (
                le_u32(b, 8) as u64,
                le_u16(b, 24) as u32,
                le_u16(b, 26) as u32,
                le_u16(b, 6) as u32,
                self.default_mtime_sec,
                self.default_mtime_nsec,
            )
        };
        Ok(RawInode {
            off,
            datalayout: (i_format >> 1) & 0x7,
            inode_size,
            xattr_size,
            mode: le_u16(b, 4),
            size,
            i_u: le_u32(b, 16),
            uid,
            gid,
            nlink,
            mtime_sec,
            mtime_nsec,
        })
    }

    pub fn inode_meta(&self, nid: u64) -> Result<InodeMeta, String> {
        let ino = self.raw_inode(nid)?;
        let fmt = ino.mode & (libc::S_IFMT as u16);
        let (rdev_major, rdev_minor) =
            if fmt == (libc::S_IFCHR as u16) || fmt == (libc::S_IFBLK as u16) {
                decode_linux_dev(ino.i_u)
            } else {
                (0, 0)
            };
        Ok(InodeMeta {
            nid,
            mode: ino.mode,
            nlink: ino.nlink,
            uid: ino.uid,
            gid: ino.gid,
            size: ino.size,
            mtime_sec: ino.mtime_sec,
            mtime_nsec: ino.mtime_nsec,
            rdev_major,
            rdev_minor,
        })
    }

    pub fn has_opaque_xattr(&self, nid: u64) -> bool {
        let Ok(ino) = self.raw_inode(nid) else {
            return false;
        };
        let end = ino.off + ino.inode_size + ino.xattr_size;
        if ino.xattr_size <= EROFS_XATTR_IBODY_HDR_SIZE || end > self.boot.len() {
            return false;
        }
        let mut cur = ino.off + ino.inode_size + EROFS_XATTR_IBODY_HDR_SIZE;
        while cur + EROFS_XATTR_ENTRY_SIZE <= end {
            let name_len = self.boot[cur] as usize;
            let name_index = self.boot[cur + 1];
            let val_size = le_u16(&self.boot, cur + 2) as usize;
            let val_off = cur + EROFS_XATTR_ENTRY_SIZE + name_len;
            if val_off + val_size > end {
                break;
            }
            if name_index == EROFS_XATTR_INDEX_TRUSTED
                && &self.boot[cur + EROFS_XATTR_ENTRY_SIZE..val_off] == b"overlay.opaque"
                && &self.boot[val_off..val_off + val_size] == b"y"
            {
                return true;
            }
            let step = round_up(EROFS_XATTR_ENTRY_SIZE + name_len + val_size, EROFS_XATTR_ENTRY_SIZE);
            if step == 0 || cur + step >= end {
                break;
            }
            cur += step;
        }
        false
    }

    fn data_block_offset(&self, ino: &RawInode, block_index: usize) -> Result<usize, String> {
        let blocks_count = (ino.size as usize).div_ceil(self.block_size);
        let flat = |idx: usize| -> Result<usize, String> {
            (ino.i_u as usize)
                .checked_add(idx)
                .and_then(|blk| blk.checked_mul(self.block_size))
                .ok_or_else(|| "flat block offset overflow".to_string())
        };
        match ino.datalayout {
            EROFS_INODE_FLAT_PLAIN => flat(block_index),
            EROFS_INODE_FLAT_INLINE => {
                if block_index + 1 < blocks_count {
                    flat(block_index)
                } else if block_index + 1 == blocks_count {
                    ino.off
                        .checked_add(ino.inode_size + ino.xattr_size)
                        .ok_or_else(|| "inline block offset overflow".to_string())
                } else {
                    Err("block index out of range".into())
                }
            }
            other => Err(format!("unsupported datalayout {other} for flat block")),
        }
    }

    pub fn readlink(&self, nid: u64) -> Result<Vec<u8>, String> {
        let ino = self.raw_inode(nid)?;
        if (ino.mode & (libc::S_IFMT as u16)) != (libc::S_IFLNK as u16) {
            return Err(format!("nid {nid} is not a symlink"));
        }
        let size = usize::try_from(ino.size).map_err(|_| "readlink size overflow".to_string())?;
        let data_off = self.data_block_offset(&ino, 0)?;
        let end = data_off
            .checked_add(size)
            .filter(|&e| e <= self.boot.len())
            .ok_or_else(|| "readlink payload out of bounds".to_string())?;
        Ok(self.boot[data_off..end].to_vec())
    }

    fn dir_block_entries<'a>(
        &'a self,
        blk_off: usize,
        block_index: usize,
        blocks_count: usize,
        dir_size: usize,
    ) -> Result<Vec<(u64, &'a [u8])>, String> {
        if blk_off + RAFS_V6_DIRENT_SIZE > self.boot.len() {
            return Err("dirent block out of bounds".into());
        }
        let first_nameoff = le_u16(&self.boot, blk_off + 8) as usize;
        if first_nameoff >= self.block_size || first_nameoff % RAFS_V6_DIRENT_SIZE != 0 {
            return Err(format!("invalid e_nameoff {first_nameoff}"));
        }
        let count = first_nameoff / RAFS_V6_DIRENT_SIZE;
        if blk_off + count * RAFS_V6_DIRENT_SIZE > self.boot.len() {
            return Err("dirent header table out of bounds".into());
        }
        let tail_rem = dir_size % self.block_size;
        let blk_end = if block_index + 1 < blocks_count || tail_rem == 0 {
            self.block_size
        } else {
            tail_rem
        };
        if blk_off + blk_end > self.boot.len() {
            return Err("dirent block tail out of bounds".into());
        }
        let mut out = Vec::with_capacity(count);
        for idx in 0..count {
            let de_off = blk_off + idx * RAFS_V6_DIRENT_SIZE;
            let e_nid = le_u64(&self.boot, de_off);
            let e_nameoff = le_u16(&self.boot, de_off + 8) as usize;
            if e_nameoff >= blk_end {
                return Err("dirent name offset exceeds block limit".into());
            }
            let name_len = if idx + 1 < count {
                let next_off = le_u16(&self.boot, de_off + RAFS_V6_DIRENT_SIZE + 8) as usize;
                if next_off < e_nameoff || next_off > blk_end {
                    return Err("dirent next_nameoff invalid".into());
                }
                next_off - e_nameoff
            } else {
                let slice = &self.boot[blk_off + e_nameoff..blk_off + blk_end];
                slice.iter().position(|&b| b == 0).unwrap_or(slice.len())
            };
            let ent_name = &self.boot[blk_off + e_nameoff..blk_off + e_nameoff + name_len];
            if ent_name.is_empty() || ent_name.contains(&b'/') || ent_name.contains(&0) {
                return Err("invalid dirent name".into());
            }
            out.push((e_nid, ent_name));
        }
        Ok(out)
    }

    fn require_dir_inode(&self, nid: u64) -> Result<(RawInode, usize, usize), String> {
        let ino = self.raw_inode(nid)?;
        if (ino.mode & (libc::S_IFMT as u16)) != (libc::S_IFDIR as u16) {
            return Err(format!("nid {nid} is not a directory"));
        }
        let size = ino.size as usize;
        Ok((ino, size, size.div_ceil(self.block_size)))
    }

    pub fn readdir(&self, dir_nid: u64) -> Result<Vec<RafsDirent>, String> {
        let (ino, size, blocks_count) = self.require_dir_inode(dir_nid)?;
        let mut out = Vec::new();
        for blk_idx in 0..blocks_count {
            let blk_off = self.data_block_offset(&ino, blk_idx)?;
            for (nid, name) in self.dir_block_entries(blk_off, blk_idx, blocks_count, size)? {
                out.push(RafsDirent { nid, name: name.to_vec() });
            }
        }
        Ok(out)
    }

    pub fn lookup_child(&self, dir_nid: u64, target: &[u8]) -> Result<Option<RafsDirent>, String> {
        let (ino, size, blocks_count) = self.require_dir_inode(dir_nid)?;
        if size == 0 {
            return Ok(None);
        }
        let (mut lo, mut hi) = (0i64, (blocks_count as i64) - 1);
        while lo <= hi {
            let mid = lo + ((hi - lo) >> 1);
            let blk_off = self.data_block_offset(&ino, mid as usize)?;
            let entries = self.dir_block_entries(blk_off, mid as usize, blocks_count, size)?;
            if entries.is_empty() {
                break;
            }
            if let Some(&(nid, name)) = entries.iter().find(|e| e.1 == target) {
                return Ok(Some(RafsDirent { nid, name: name.to_vec() }));
            }
            if target == b"." || target == b".." {
                if mid == 0 {
                    return Ok(None);
                }
                hi = mid - 1;
                continue;
            }
            let mut non_dot = entries.iter().map(|e| e.1).filter(|&n| n != b"." && n != b"..");
            let Some(first) = non_dot.next() else {
                lo = mid + 1;
                continue;
            };
            let last = non_dot.last().unwrap_or(first);
            if target < first {
                hi = mid - 1;
            } else if target > last {
                lo = mid + 1;
            } else {
                return Ok(None);
            }
        }
        Ok(None)
    }

    pub fn file_chunk_plans(
        &self,
        nid: u64,
        offset: u64,
        count: u32,
    ) -> Result<(Vec<ChunkPlan>, bool), String> {
        let ino = self.raw_inode(nid)?;
        if (ino.mode & (libc::S_IFMT as u16)) != (libc::S_IFREG as u16) {
            return Err(format!("nid {nid} is not a regular file"));
        }
        if offset >= ino.size || count == 0 {
            return Ok((Vec::new(), offset >= ino.size));
        }
        let read_len = (ino.size - offset).min(count as u64);
        let end_off = offset + read_len;
        let eof = end_off >= ino.size;

        if ino.datalayout != EROFS_INODE_CHUNK_BASED {
            return Err(format!("unsupported datalayout {} on nid {nid}", ino.datalayout));
        }
        if (ino.i_u & 0x0020) == 0 {
            return Err("RAFS chunked inode without INDEXES flag is unsupported".into());
        }

        let chunk_size = self.chunk_size as u64;
        let total_chunks = ino.size.div_ceil(chunk_size);
        let meta_sz = ino.inode_size.checked_add(ino.xattr_size)
            .ok_or_else(|| format!("inode header size overflow on nid {nid}"))?;
        let addr_base = ino.off.checked_add(round_up(meta_sz, RAFS_V6_CHUNK_ADDR_SIZE))
            .ok_or_else(|| format!("chunk address base overflow on nid {nid}"))?;
        let table_bytes = usize::try_from(total_chunks)
            .ok()
            .and_then(|c| c.checked_mul(RAFS_V6_CHUNK_ADDR_SIZE))
            .ok_or_else(|| format!("chunk address table overflow on nid {nid}"))?;
        if addr_base.checked_add(table_bytes).is_none_or(|e| e > self.boot.len()) {
            return Err(format!("chunk address table out of bounds on nid {nid}"));
        }

        let first_idx = (offset / chunk_size) as usize;
        let last_idx = ((end_off - 1) / chunk_size) as usize;
        let mut plans = Vec::with_capacity(last_idx - first_idx + 1);

        for cidx in first_idx..=last_idx {
            let ca_off = addr_base + cidx * RAFS_V6_CHUNK_ADDR_SIZE;
            let (lo, hi) = (le_u16(&self.boot, ca_off) as u32, le_u16(&self.boot, ca_off + 2) as u32);
            let blob_index = (hi & 0xff)
                .checked_sub(1)
                .ok_or_else(|| format!("invalid 0 blob_index on nid {nid} chunk {cidx}"))?;
            let ci_index = (((hi >> 8) & 0xff) << 16) | lo;
            let blob = self.blobs.get(blob_index as usize)
                .ok_or_else(|| format!("blob index {blob_index} out of bounds"))?;
            let meta = self.blob_metas.get(blob_index as usize).and_then(|o| o.as_ref())
                .ok_or_else(|| format!("blob.meta not loaded for blob {blob_index}"))?;
            let (block, batch_off, chunk_uncomp_size) = meta.block_of(blob_index, ci_index, blob.comp_algo)?;

            let chunk_start = (cidx as u64) * chunk_size;
            let chunk_end = chunk_start.saturating_add(chunk_uncomp_size as u64);
            let seg_start = offset.max(chunk_start);
            let seg_end = end_off.min(chunk_end);
            if seg_end < seg_start {
                return Err(format!("invalid chunk span on nid {nid} chunk {cidx}: seg_end {seg_end} < seg_start {seg_start}"));
            }
            plans.push(ChunkPlan {
                block,
                slice_off: batch_off.checked_add((seg_start - chunk_start) as usize)
                    .ok_or_else(|| "slice_off overflow".to_string())?,
                slice_len: (seg_end - seg_start) as usize,
            });
        }

        Ok((plans, eof))
    }

    /// Walk only boot-hot subtrees in `image.boot` (unwrapping Option A single-child prefix dirs)
    /// and coalesce unique compressed blob-0 blocks into bounded byte spans for background prefetch.
    pub fn collect_boot_hot_spans(
        &self,
        max_total_bytes: u64,
        max_span_bytes: u64,
        max_gap_bytes: u64,
        max_spans: usize,
    ) -> Vec<PrefetchSpan> {
        if max_total_bytes == 0 || max_span_bytes == 0 || max_spans == 0 || self.blobs.is_empty() {
            return Vec::new();
        }
        let mut start_nid = self.root_nid;
        for _ in 0..4 {
            let Ok(entries) = self.readdir(start_nid) else { break };
            let real: Vec<RafsDirent> = entries.into_iter().filter(|d| d.name != b"." && d.name != b"..").collect();
            if real.len() != 1
                || matches!(real[0].name.as_slice(), b"etc" | b"usr" | b"root" | b"var" | b"home")
            {
                break;
            }
            let Ok(meta) = self.inode_meta(real[0].nid) else { break };
            if (meta.mode & (libc::S_IFMT as u16)) != (libc::S_IFDIR as u16) {
                break;
            }
            start_nid = real[0].nid;
        }

        let mut stack: Vec<(u64, Vec<u8>)> = vec![(start_nid, Vec::new())];
        let mut visited_dirs: HashSet<u64> = HashSet::from([start_nid]);
        let mut seen_offsets: HashSet<u64> = HashSet::new();
        let mut blocks: Vec<BlockRef> = Vec::new();

        while let Some((dir_nid, dir_rel)) = stack.pop() {
            let Ok(entries) = self.readdir(dir_nid) else { continue };
            for ent in entries {
                if ent.name == b"." || ent.name == b".." {
                    continue;
                }
                let child_rel = if dir_rel.is_empty() {
                    ent.name
                } else {
                    [dir_rel.as_slice(), b"/", ent.name.as_slice()].concat()
                };
                let Ok(meta) = self.inode_meta(ent.nid) else { continue };
                let fmt = meta.mode & (libc::S_IFMT as u16);
                if fmt == (libc::S_IFDIR as u16) {
                    if may_contain_boot_hot_dir(&child_rel) && visited_dirs.insert(ent.nid) {
                        stack.push((ent.nid, child_rel));
                    }
                } else if fmt == (libc::S_IFREG as u16)
                    && meta.size > 0
                    && is_boot_hot_rel(&child_rel, meta.size)
                {
                    if let Ok((plans, _)) = self.file_chunk_plans(ent.nid, 0, meta.size as u32) {
                        for p in plans {
                            if p.block.blob_index == 0
                                && p.block.fetch_size > 0
                                && seen_offsets.insert(p.block.fetch_offset)
                            {
                                blocks.push(p.block);
                            }
                        }
                    }
                }
            }
        }

        if blocks.is_empty() {
            return Vec::new();
        }
        blocks.sort_by_key(|b| (b.fetch_offset, b.fetch_size));

        let mut spans: Vec<PrefetchSpan> = Vec::with_capacity(max_spans);
        let mut cur_span: Option<PrefetchSpan> = None;
        let mut total_bytes: u64 = 0;

        for blk in blocks {
            let (b_start, b_len) = (blk.fetch_offset, blk.fetch_size as u64);
            let b_end = b_start + b_len - 1;
            if b_len > max_span_bytes {
                continue;
            }
            if let Some(ref mut cur) = cur_span {
                let gap = b_start.saturating_sub(cur.end + 1);
                let new_end = cur.end.max(b_end);
                let new_len = new_end - cur.start + 1;
                let delta = new_len.saturating_sub(cur.end - cur.start + 1);
                if gap <= max_gap_bytes && new_len <= max_span_bytes && total_bytes + delta <= max_total_bytes {
                    cur.end = new_end;
                    cur.blocks.push(blk);
                    total_bytes += delta;
                    continue;
                }
                spans.push(cur_span.take().unwrap());
                if spans.len() >= max_spans {
                    break;
                }
            }
            if spans.len() >= max_spans || total_bytes + b_len > max_total_bytes {
                break;
            }
            total_bytes += b_len;
            cur_span = Some(PrefetchSpan { start: b_start, end: b_end, blocks: vec![blk] });
        }
        if let Some(last) = cur_span.filter(|_| spans.len() < max_spans) {
            spans.push(last);
        }
        spans
    }
}
