//! Pure-Rust read-only RAFS v6 + `blob.meta` reader (zero upfront full-tree walk).

use std::collections::HashSet;
use std::io::{Cursor, Read};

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

const EROFS_XATTR_IBODY_HDR_SIZE: usize = 12;
const EROFS_XATTR_ENTRY_SIZE: usize = 4;
const EROFS_XATTR_INDEX_TRUSTED: u8 = 4;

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
            0 => Ok(CompAlgo::None),
            1 => Ok(CompAlgo::Lz4Block),
            2 => Ok(CompAlgo::GZip),
            3 => Ok(CompAlgo::Zstd),
            _ => Err(format!("unsupported RAFS compression algorithm {v}")),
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

#[derive(Debug, Clone)]
pub struct ChunkPlan {
    pub blob_index: u32,
    pub comp_algo: CompAlgo,
    pub fetch_offset: u64,
    pub fetch_size: u32,
    pub compressed: bool,
    pub slice_off: usize,
    pub slice_len: usize,
    pub uncomp_chunk_len: usize,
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

/// Classify relative paths (without leading `/`) needed on cold sandbox boot so they can be
/// co-located in Tier-0 at blob offset 0 and prefetched in the background on `/mount-stack`.
pub fn is_boot_hot_rel(rel: &[u8], file_size: u64) -> bool {
    if file_size > BOOT_HOT_MAX_FILE_BYTES {
        return false;
    }
    let rel = rel.strip_prefix(b"/").unwrap_or(rel);
    rel.starts_with(b"etc/")
        || rel.starts_with(b"usr/local/share/ca-certificates/")
        || rel.starts_with(b"root/.t3/")
        || rel.starts_with(b"root/.claude/")
        || rel.starts_with(b"root/.codex/")
        || rel.starts_with(b"root/.ssh/")
        || rel.starts_with(b"var/lib/sbx/")
        || rel.starts_with(b"var/lib/rex/")
        || rel.starts_with(b"var/lib/tailscale/")
        || rel.starts_with(b"var/log/")
        || matches!(
            rel,
            b"root/.claude.json" | b"root/.gitconfig" | b"root/.bashrc" | b"root/.profile"
        )
        || (rel.starts_with(b"home/") && file_size <= 64 * 1024)
}

fn may_contain_boot_hot_dir(rel: &[u8]) -> bool {
    let rel = rel.strip_prefix(b"/").unwrap_or(rel);
    matches!(
        rel,
        b"etc"
            | b"usr"
            | b"usr/local"
            | b"usr/local/share"
            | b"usr/local/share/ca-certificates"
            | b"root"
            | b"root/.t3"
            | b"root/.claude"
            | b"root/.codex"
            | b"root/.ssh"
            | b"var"
            | b"var/lib"
            | b"var/lib/sbx"
            | b"var/lib/rex"
            | b"var/lib/tailscale"
            | b"var/log"
            | b"home"
    ) || rel.starts_with(b"etc/")
        || rel.starts_with(b"usr/local/share/ca-certificates/")
        || rel.starts_with(b"root/.t3/")
        || rel.starts_with(b"root/.claude/")
        || rel.starts_with(b"root/.codex/")
        || rel.starts_with(b"root/.ssh/")
        || rel.starts_with(b"var/lib/sbx/")
        || rel.starts_with(b"var/lib/rex/")
        || rel.starts_with(b"var/lib/tailscale/")
        || rel.starts_with(b"var/log/")
        || rel.starts_with(b"home/")
}

#[derive(Debug, Clone)]
pub struct PrefetchBlock {
    pub blob_index: u32,
    pub fetch_offset: u64,
    pub fetch_size: u32,
    pub uncomp_chunk_len: usize,
    pub comp_algo: CompAlgo,
    pub compressed: bool,
}

#[derive(Debug, Clone)]
pub struct PrefetchSpan {
    pub start: u64,
    pub end: u64,
    pub blocks: Vec<PrefetchBlock>,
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
}

#[inline]
fn le_u16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes(b[o..o + 2].try_into().unwrap())
}

#[inline]
fn le_u32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}

#[inline]
fn le_u64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

#[inline]
fn round_up(val: usize, align: usize) -> usize {
    val.div_ceil(align) * align
}

#[inline]
pub fn decode_linux_dev(raw: u32) -> (u32, u32) {
    let major = (raw >> 8) & 0xfff;
    let minor = (raw & 0xff) | ((raw >> 12) & !0xff);
    (major, minor)
}

pub fn decompress_blob_meta(
    raw_ci: &[u8],
    header_bytes: &[u8],
    blob: &BlobDesc,
) -> Result<Vec<u8>, String> {
    if header_bytes.len() != BLOB_CCT_HEADER_SIZE {
        return Err(format!(
            "invalid blob.meta header length {}",
            header_bytes.len()
        ));
    }
    let uncomp = match blob.ci_compressor {
        CompAlgo::None => {
            if raw_ci.len() as u64 != blob.ci_uncompressed_size {
                return Err(format!(
                    "uncompressed blob.meta size mismatch: {} != {}",
                    raw_ci.len(),
                    blob.ci_uncompressed_size
                ));
            }
            raw_ci.to_vec()
        }
        CompAlgo::Zstd => {
            let mut dec = zstd::stream::Decoder::new(Cursor::new(raw_ci))
                .map_err(|e| format!("blob.meta zstd init: {e}"))?;
            let mut out = Vec::with_capacity(blob.ci_uncompressed_size as usize);
            dec.read_to_end(&mut out)
                .map_err(|e| format!("blob.meta zstd decode: {e}"))?;
            if out.len() as u64 != blob.ci_uncompressed_size {
                return Err(format!(
                    "blob.meta zstd size mismatch: {} != {}",
                    out.len(),
                    blob.ci_uncompressed_size
                ));
            }
            out
        }
        CompAlgo::Lz4Block => {
            lz4_flex::block::decompress(raw_ci, blob.ci_uncompressed_size as usize)
                .map_err(|e| format!("blob.meta lz4 decode: {e}"))?
        }
        CompAlgo::GZip => return Err("unsupported GZip ci_compressor in blob.meta".into()),
    };
    let pad = (4096 - (uncomp.len() % 4096)) % 4096;
    let mut combined = Vec::with_capacity(uncomp.len() + pad + BLOB_CCT_HEADER_SIZE);
    combined.extend_from_slice(&uncomp);
    combined.resize(uncomp.len() + pad, 0);
    combined.extend_from_slice(header_bytes);
    Ok(combined)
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
        let blkszbits = sb[12];
        let block_size: usize = match blkszbits {
            9 => 512,
            12 => 4096,
            other => return Err(format!("unsupported RAFS v6 blkszbits: {other}")),
        };
        let root_nid = le_u16(sb, 14) as u64;
        let build_time = le_u64(sb, 24) as u32;
        let build_time_nsec = le_u32(sb, 32);
        let meta_blkaddr = le_u32(sb, 40) as usize;
        let meta_offset = meta_blkaddr
            .checked_mul(block_size)
            .ok_or_else(|| "meta_blkaddr overflow".to_string())?;
        if meta_offset > boot.len() {
            return Err("meta_offset beyond image.boot".into());
        }

        let ext = &boot[EROFS_SUPER_OFFSET + EROFS_SUPER_BLOCK_SIZE
            ..EROFS_SUPER_OFFSET + EROFS_SUPER_BLOCK_SIZE + EROFS_EXT_SUPER_BLOCK_SIZE];
        let blob_table_offset = le_u64(ext, 8) as usize;
        let blob_table_size = le_u32(ext, 16) as usize;
        let chunk_size = le_u32(ext, 20);
        if chunk_size == 0 || !chunk_size.is_power_of_two() {
            return Err(format!("invalid RAFS chunk_size: {chunk_size}"));
        }
        if blob_table_size % RAFS_V6_BLOB_ENTRY_SIZE != 0
            || blob_table_offset
                .checked_add(blob_table_size)
                .is_none_or(|end| end > boot.len())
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
                return Err(format!(
                    "blob {i} uses unsupported ZRAN/ENCRYPTED feature ({features:#x})"
                ));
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
        })
    }

    pub fn set_blob_meta(&mut self, blob_idx: usize, combined_meta: Vec<u8>) -> Result<(), String> {
        let blob = self
            .blobs
            .get(blob_idx)
            .ok_or_else(|| format!("blob index {blob_idx} out of range"))?;
        let parsed = Self::parse_blob_meta(blob, combined_meta)?;
        self.blob_metas[blob_idx] = Some(parsed);
        Ok(())
    }

    pub fn missing_blob_metas(&self) -> Vec<(usize, BlobDesc)> {
        self.blobs
            .iter()
            .enumerate()
            .filter_map(|(i, b)| {
                if self.blob_metas[i].is_none() && b.chunk_count > 0 {
                    Some((i, b.clone()))
                } else {
                    None
                }
            })
            .collect()
    }

    fn parse_blob_meta(blob: &BlobDesc, buf: Vec<u8>) -> Result<BlobMetaIndex, String> {
        if buf.len() < BLOB_CCT_HEADER_SIZE {
            return Err("blob.meta shorter than header".into());
        }
        let hdr_off = buf.len() - BLOB_CCT_HEADER_SIZE;
        let hdr = &buf[hdr_off..];
        let magic1 = le_u32(hdr, 0);
        let magic2 = le_u32(hdr, BLOB_CCT_HEADER_SIZE - 4);
        if magic1 != BLOB_CCT_MAGIC || magic2 != BLOB_CCT_MAGIC {
            return Err(format!(
                "invalid blob.meta magic: {magic1:#x} / {magic2:#x}"
            ));
        }
        let ci_entries = le_u32(hdr, 12);
        let s_ci_uncomp = le_u64(hdr, 32) as usize;
        let zran_off = le_u64(hdr, 40) as usize;
        let zran_size = le_u64(hdr, 48) as usize;
        let zran_count = le_u32(hdr, 56);
        let has_batch = (blob.features & BLOB_FEATURE_BATCH) != 0;
        let chunk_count = if blob.chunk_count > 0 {
            blob.chunk_count
        } else {
            ci_entries
        };
        let min_ci = (chunk_count as usize) * BLOB_CHUNK_V2_SIZE;
        if s_ci_uncomp > hdr_off || s_ci_uncomp < min_ci {
            return Err(format!(
                "invalid blob.meta uncompressed table size {s_ci_uncomp} (need >= {min_ci})"
            ));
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

    #[inline]
    fn inode_offset(&self, nid: u64) -> Result<usize, String> {
        let slot_off = (nid as usize)
            .checked_mul(EROFS_INODE_SLOT_SIZE)
            .ok_or_else(|| "nid overflow".to_string())?;
        let off = self
            .meta_offset
            .checked_add(slot_off)
            .ok_or_else(|| "inode offset overflow".to_string())?;
        if off + 32 > self.boot.len() {
            return Err(format!("nid {nid} outside image.boot"));
        }
        Ok(off)
    }

    #[inline]
    fn inode_layout_parts(boot: &[u8], off: usize) -> (bool, u16, usize, usize) {
        let i_format = le_u16(boot, off);
        let extended = (i_format & EROFS_INODE_LAYOUT_EXTENDED) != 0;
        let inode_size = if extended { 64 } else { 32 };
        let icount = le_u16(boot, off + 2) as usize;
        let xattr_size = if icount > 0 {
            (icount - 1) * EROFS_XATTR_ENTRY_SIZE + EROFS_XATTR_IBODY_HDR_SIZE
        } else {
            0
        };
        (extended, (i_format >> 1) & 0x7, inode_size, xattr_size)
    }

    pub fn inode_meta(&self, nid: u64) -> Result<InodeMeta, String> {
        let off = self.inode_offset(nid)?;
        let (extended, _datalayout, inode_size, _xattr_size) =
            Self::inode_layout_parts(&self.boot, off);
        if off + inode_size > self.boot.len() {
            return Err(format!("extended inode nid {nid} outside image.boot"));
        }
        let b = &self.boot[off..off + inode_size];
        let mode = le_u16(b, 4);
        let (size, i_u, uid, gid, nlink, mtime_sec, mtime_nsec) = if extended {
            (
                le_u64(b, 8),
                le_u32(b, 16),
                le_u32(b, 24),
                le_u32(b, 28),
                le_u32(b, 44),
                le_u64(b, 32) as u32,
                le_u32(b, 40).min(999_999_999),
            )
        } else {
            (
                le_u32(b, 8) as u64,
                le_u32(b, 16),
                le_u16(b, 24) as u32,
                le_u16(b, 26) as u32,
                le_u16(b, 6) as u32,
                self.default_mtime_sec,
                self.default_mtime_nsec,
            )
        };
        let fmt = mode & (libc::S_IFMT as u16);
        let (rdev_major, rdev_minor) =
            if fmt == (libc::S_IFCHR as u16) || fmt == (libc::S_IFBLK as u16) {
                decode_linux_dev(i_u)
            } else {
                (0, 0)
            };
        Ok(InodeMeta {
            nid,
            mode,
            nlink,
            uid,
            gid,
            size,
            mtime_sec,
            mtime_nsec,
            rdev_major,
            rdev_minor,
        })
    }

    pub fn has_opaque_xattr(&self, nid: u64) -> bool {
        let Ok(off) = self.inode_offset(nid) else {
            return false;
        };
        let (_, _, inode_size, xattr_size) = Self::inode_layout_parts(&self.boot, off);
        if xattr_size <= EROFS_XATTR_IBODY_HDR_SIZE || off + inode_size + xattr_size > self.boot.len()
        {
            return false;
        }
        let mut cur = off + inode_size + EROFS_XATTR_IBODY_HDR_SIZE;
        let end = off + inode_size + xattr_size;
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

    fn data_block_offset(
        &self,
        inode_off: usize,
        inode_size: usize,
        xattr_size: usize,
        datalayout: u16,
        i_u: u32,
        total_size: u64,
        block_index: usize,
    ) -> Result<usize, String> {
        let blocks_count = (total_size as usize).div_ceil(self.block_size);
        let flat = |idx: usize| -> Result<usize, String> {
            (i_u as usize)
                .checked_add(idx)
                .and_then(|blk| blk.checked_mul(self.block_size))
                .ok_or_else(|| "flat block offset overflow".to_string())
        };
        match datalayout {
            EROFS_INODE_FLAT_PLAIN => flat(block_index),
            EROFS_INODE_FLAT_INLINE => {
                if block_index + 1 < blocks_count {
                    flat(block_index)
                } else if block_index + 1 == blocks_count {
                    inode_off
                        .checked_add(inode_size + xattr_size)
                        .ok_or_else(|| "inline block offset overflow".to_string())
                } else {
                    Err("block index out of range".into())
                }
            }
            other => Err(format!("unsupported datalayout {other} for flat block")),
        }
    }

    pub fn readlink(&self, nid: u64) -> Result<Vec<u8>, String> {
        let off = self.inode_offset(nid)?;
        let (extended, datalayout, inode_size, xattr_size) =
            Self::inode_layout_parts(&self.boot, off);
        if off + inode_size > self.boot.len() {
            return Err("readlink inode out of bounds".into());
        }
        let size = if extended {
            le_u64(&self.boot, off + 8) as usize
        } else {
            le_u32(&self.boot, off + 8) as usize
        };
        let i_u = le_u32(&self.boot, off + 16);
        let data_off = self.data_block_offset(
            off,
            inode_size,
            xattr_size,
            datalayout,
            i_u,
            size as u64,
            0,
        )?;
        if data_off + size > self.boot.len() {
            return Err("readlink payload out of bounds".into());
        }
        Ok(self.boot[data_off..data_off + size].to_vec())
    }

    fn dir_block_entries<'a>(
        &'a self,
        blk_off: usize,
        block_index: usize,
        blocks_count: usize,
        dir_size: usize,
    ) -> Result<Vec<(u64, u8, &'a [u8])>, String> {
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
        let blk_end = if block_index + 1 < blocks_count {
            self.block_size
        } else if dir_size % self.block_size == 0 {
            self.block_size
        } else {
            dir_size % self.block_size
        };
        if blk_off + blk_end > self.boot.len() {
            return Err("dirent block tail out of bounds".into());
        }
        let mut out = Vec::with_capacity(count);
        for idx in 0..count {
            let de_off = blk_off + idx * RAFS_V6_DIRENT_SIZE;
            let e_nid = le_u64(&self.boot, de_off);
            let e_nameoff = le_u16(&self.boot, de_off + 8) as usize;
            let e_file_type = self.boot[de_off + 10];
            if e_nameoff >= blk_end {
                return Err("dirent name offset exceeds block limit".into());
            }
            let name_len = if idx + 1 < count {
                let next_nameoff =
                    le_u16(&self.boot, blk_off + (idx + 1) * RAFS_V6_DIRENT_SIZE + 8) as usize;
                if next_nameoff < e_nameoff || next_nameoff > blk_end {
                    return Err("dirent next_nameoff invalid".into());
                }
                next_nameoff - e_nameoff
            } else {
                let slice = &self.boot[blk_off + e_nameoff..blk_off + blk_end];
                slice.iter().position(|&b| b == 0).unwrap_or(slice.len())
            };
            let name = &self.boot[blk_off + e_nameoff..blk_off + e_nameoff + name_len];
            out.push((e_nid, e_file_type, name));
        }
        Ok(out)
    }

    pub fn readdir(&self, dir_nid: u64) -> Result<Vec<RafsDirent>, String> {
        let off = self.inode_offset(dir_nid)?;
        let (extended, datalayout, inode_size, xattr_size) =
            Self::inode_layout_parts(&self.boot, off);
        if off + inode_size > self.boot.len() {
            return Err("readdir inode out of bounds".into());
        }
        let mode = le_u16(&self.boot, off + 4);
        if (mode & (libc::S_IFMT as u16)) != (libc::S_IFDIR as u16) {
            return Err(format!("nid {dir_nid} is not a directory"));
        }
        let size = if extended {
            le_u64(&self.boot, off + 8) as usize
        } else {
            le_u32(&self.boot, off + 8) as usize
        };
        if size == 0 {
            return Ok(Vec::new());
        }
        let i_u = le_u32(&self.boot, off + 16);
        let blocks_count = size.div_ceil(self.block_size);
        let mut out = Vec::new();
        for blk_idx in 0..blocks_count {
            let blk_off = self.data_block_offset(
                off,
                inode_size,
                xattr_size,
                datalayout,
                i_u,
                size as u64,
                blk_idx,
            )?;
            for (nid, _file_type, name) in
                self.dir_block_entries(blk_off, blk_idx, blocks_count, size)?
            {
                out.push(RafsDirent {
                    nid,
                    name: name.to_vec(),
                });
            }
        }
        Ok(out)
    }

    pub fn lookup_child(&self, dir_nid: u64, target: &[u8]) -> Result<Option<RafsDirent>, String> {
        let off = self.inode_offset(dir_nid)?;
        let (extended, datalayout, inode_size, xattr_size) =
            Self::inode_layout_parts(&self.boot, off);
        if off + inode_size > self.boot.len() {
            return Err("lookup inode out of bounds".into());
        }
        let mode = le_u16(&self.boot, off + 4);
        if (mode & (libc::S_IFMT as u16)) != (libc::S_IFDIR as u16) {
            return Err(format!("nid {dir_nid} is not a directory"));
        }
        let size = if extended {
            le_u64(&self.boot, off + 8) as usize
        } else {
            le_u32(&self.boot, off + 8) as usize
        };
        if size == 0 {
            return Ok(None);
        }
        let i_u = le_u32(&self.boot, off + 16);
        let blocks_count = size.div_ceil(self.block_size);

        let mut lo = 0i64;
        let mut hi = (blocks_count as i64) - 1;
        while lo <= hi {
            let mid = lo + ((hi - lo) >> 1);
            let blk_off = self.data_block_offset(
                off,
                inode_size,
                xattr_size,
                datalayout,
                i_u,
                size as u64,
                mid as usize,
            )?;
            let entries =
                self.dir_block_entries(blk_off, mid as usize, blocks_count, size)?;
            if entries.is_empty() {
                break;
            }
            // Linear check inside a block is immune to `.` / `..` sort position on block 0.
            if let Some(&(nid, _file_type, name)) = entries.iter().find(|e| e.2 == target) {
                return Ok(Some(RafsDirent {
                    nid,
                    name: name.to_vec(),
                }));
            }
            if target == b"." || target == b".." {
                if mid == 0 {
                    return Ok(None);
                }
                hi = mid - 1;
                continue;
            }
            let non_dot: Vec<&[u8]> = entries
                .iter()
                .map(|e| e.2)
                .filter(|&n| n != b"." && n != b"..")
                .collect();
            let Some(&first) = non_dot.first() else {
                lo = mid + 1;
                continue;
            };
            let &last = non_dot.last().unwrap();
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
        let off = self.inode_offset(nid)?;
        let (extended, datalayout, inode_size, xattr_size) =
            Self::inode_layout_parts(&self.boot, off);
        if off + inode_size > self.boot.len() {
            return Err("read inode out of bounds".into());
        }
        let mode = le_u16(&self.boot, off + 4);
        if (mode & (libc::S_IFMT as u16)) != (libc::S_IFREG as u16) {
            return Err(format!("nid {nid} is not a regular file"));
        }
        let file_size = if extended {
            le_u64(&self.boot, off + 8)
        } else {
            le_u32(&self.boot, off + 8) as u64
        };
        if offset >= file_size || count == 0 {
            return Ok((Vec::new(), offset >= file_size));
        }
        let avail = file_size - offset;
        let read_len = avail.min(count as u64);
        let end_off = offset + read_len;
        let eof = end_off >= file_size;

        if datalayout == EROFS_INODE_FLAT_PLAIN || datalayout == EROFS_INODE_FLAT_INLINE {
            return Err(format!(
                "unexpected flat regular file datalayout {datalayout} on nid {nid}"
            ));
        }
        if datalayout != EROFS_INODE_CHUNK_BASED {
            return Err(format!("unsupported datalayout {datalayout} on nid {nid}"));
        }

        let i_u = le_u32(&self.boot, off + 16);
        let chunk_size = self.chunk_size as u64;
        let total_chunks = file_size.div_ceil(chunk_size);
        let addr_base = off + round_up(inode_size + xattr_size, RAFS_V6_CHUNK_ADDR_SIZE);
        let addr_table_end = addr_base + (total_chunks as usize) * RAFS_V6_CHUNK_ADDR_SIZE;
        if addr_table_end > self.boot.len() {
            return Err(format!("chunk address table out of bounds on nid {nid}"));
        }

        // RAFS chunk-based inodes either store 4B block addrs (no INDEXES flag) or 8B chunk addrs.
        let has_indexes = (i_u & 0x0020) != 0;
        if !has_indexes {
            return Err("RAFS chunked inode without INDEXES flag is unsupported".into());
        }

        let first_idx = (offset / chunk_size) as usize;
        let last_idx = ((end_off - 1) / chunk_size) as usize;
        let mut plans = Vec::with_capacity(last_idx - first_idx + 1);

        for cidx in first_idx..=last_idx {
            let ca_off = addr_base + cidx * RAFS_V6_CHUNK_ADDR_SIZE;
            let lo = le_u16(&self.boot, ca_off) as u32;
            let hi = le_u16(&self.boot, ca_off + 2) as u32;
            let blob_raw = hi & 0xff;
            if blob_raw == 0 {
                return Err(format!("invalid 0 blob_index on nid {nid} chunk {cidx}"));
            }
            let blob_index = blob_raw - 1;
            let ci_index = (((hi >> 8) & 0xff) << 16) | lo;
            let blob = self
                .blobs
                .get(blob_index as usize)
                .ok_or_else(|| format!("blob index {blob_index} out of bounds"))?;
            let meta = self
                .blob_metas
                .get(blob_index as usize)
                .and_then(|o| o.as_ref())
                .ok_or_else(|| format!("blob.meta not loaded for blob {blob_index}"))?;
            if ci_index >= meta.chunk_count {
                return Err(format!(
                    "chunk info index {ci_index} >= {}",
                    meta.chunk_count
                ));
            }
            let ci_off = (ci_index as usize) * BLOB_CHUNK_V2_SIZE;
            let uncomp_info = le_u64(&meta.uncompressed, ci_off);
            let comp_info = le_u64(&meta.uncompressed, ci_off + 8);
            let data = le_u64(&meta.uncompressed, ci_off + 16);

            let flags = uncomp_info & (0xff << 56);
            if flags & (CHUNK_V2_FLAG_ZRAN | CHUNK_V2_FLAG_ENCRYPTED) != 0 {
                return Err(format!("unsupported chunk flags {flags:#x}"));
            }
            let chunk_uncomp_size = (((uncomp_info >> 32) & 0xff_ffff) as usize) + 1;
            let comp_off = comp_info & 0xff_ffff_ffff;
            let comp_size = ((comp_info >> 40) & 0xff_ffff) as u32;
            let is_batch = (flags & CHUNK_V2_FLAG_BATCH) != 0;
            let is_comp = (flags & CHUNK_V2_FLAG_COMPRESSED) != 0;

            let (fetch_offset, fetch_size, batch_off, decomp_target_len, compressed) = if is_batch {
                if !meta.has_batch {
                    return Err("batch chunk encountered without BATCH feature".into());
                }
                let batch_idx = (data >> 32) as u32;
                let off_in_batch = (data & 0xffff_ffff) as usize;
                if batch_idx >= meta.batch_count {
                    return Err(format!(
                        "batch index {batch_idx} >= {}",
                        meta.batch_count
                    ));
                }
                let boff = meta.batch_offset + (batch_idx as usize) * BATCH_CTX_SIZE;
                let b_comp_sz = le_u32(&meta.uncompressed, boff);
                let b_uncomp_sz = le_u32(&meta.uncompressed, boff + 4) as usize;
                if off_in_batch + chunk_uncomp_size > b_uncomp_sz {
                    return Err("batch chunk offset exceeds uncompressed_batch_size".into());
                }
                (comp_off, b_comp_sz, off_in_batch, b_uncomp_sz, (b_comp_sz as usize) != b_uncomp_sz)
            } else {
                (comp_off, comp_size, 0, chunk_uncomp_size, is_comp)
            };

            let chunk_start_in_file = (cidx as u64) * chunk_size;
            let seg_start = offset.max(chunk_start_in_file);
            let seg_end = end_off.min(chunk_start_in_file + chunk_uncomp_size as u64);
            let in_chunk_off = (seg_start - chunk_start_in_file) as usize;
            let seg_len = (seg_end - seg_start) as usize;

            plans.push(ChunkPlan {
                blob_index,
                comp_algo: blob.comp_algo,
                fetch_offset,
                fetch_size,
                compressed,
                slice_off: batch_off + in_chunk_off,
                slice_len: seg_len,
                uncomp_chunk_len: decomp_target_len,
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
            let Ok(entries) = self.readdir(start_nid) else {
                break;
            };
            let real: Vec<RafsDirent> = entries
                .into_iter()
                .filter(|d| d.name != b"." && d.name != b"..")
                .collect();
            if real.len() != 1 {
                break;
            }
            let only = &real[0];
            if matches!(
                only.name.as_slice(),
                b"etc" | b"usr" | b"root" | b"var" | b"home"
            ) {
                break;
            }
            let Ok(meta) = self.inode_meta(only.nid) else {
                break;
            };
            if (meta.mode & (libc::S_IFMT as u16)) != (libc::S_IFDIR as u16) {
                break;
            }
            start_nid = only.nid;
        }

        let mut stack: Vec<(u64, Vec<u8>)> = vec![(start_nid, Vec::new())];
        let mut visited_dirs: HashSet<u64> = HashSet::new();
        visited_dirs.insert(start_nid);
        let mut seen_offsets: HashSet<u64> = HashSet::new();
        let mut blocks: Vec<PrefetchBlock> = Vec::new();

        while let Some((dir_nid, dir_rel)) = stack.pop() {
            let Ok(entries) = self.readdir(dir_nid) else {
                continue;
            };
            for ent in entries {
                if ent.name == b"." || ent.name == b".." {
                    continue;
                }
                let mut child_rel =
                    Vec::with_capacity(dir_rel.len() + usize::from(!dir_rel.is_empty()) + ent.name.len());
                if !dir_rel.is_empty() {
                    child_rel.extend_from_slice(&dir_rel);
                    child_rel.push(b'/');
                }
                child_rel.extend_from_slice(&ent.name);

                let Ok(meta) = self.inode_meta(ent.nid) else {
                    continue;
                };
                let fmt = meta.mode & (libc::S_IFMT as u16);
                if fmt == (libc::S_IFDIR as u16) {
                    if may_contain_boot_hot_dir(&child_rel) && visited_dirs.insert(ent.nid) {
                        stack.push((ent.nid, child_rel));
                    }
                } else if fmt == (libc::S_IFREG as u16)
                    && meta.size > 0
                    && meta.size <= BOOT_HOT_MAX_FILE_BYTES
                    && is_boot_hot_rel(&child_rel, meta.size)
                {
                    let Ok((plans, _)) = self.file_chunk_plans(ent.nid, 0, meta.size as u32) else {
                        continue;
                    };
                    for p in plans {
                        if p.blob_index == 0
                            && p.fetch_size > 0
                            && seen_offsets.insert(p.fetch_offset)
                        {
                            blocks.push(PrefetchBlock {
                                blob_index: p.blob_index,
                                fetch_offset: p.fetch_offset,
                                fetch_size: p.fetch_size,
                                uncomp_chunk_len: p.uncomp_chunk_len,
                                comp_algo: p.comp_algo,
                                compressed: p.compressed,
                            });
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
            let b_start = blk.fetch_offset;
            let b_len = blk.fetch_size as u64;
            let b_end = b_start + b_len - 1;
            if b_len > max_span_bytes {
                continue;
            }
            if let Some(ref mut cur) = cur_span {
                let cur_len = cur.end - cur.start + 1;
                let gap = b_start.saturating_sub(cur.end + 1);
                let new_end = cur.end.max(b_end);
                let new_len = new_end - cur.start + 1;
                let delta = new_len.saturating_sub(cur_len);
                if gap <= max_gap_bytes
                    && new_len <= max_span_bytes
                    && total_bytes + delta <= max_total_bytes
                {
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
            cur_span = Some(PrefetchSpan {
                start: b_start,
                end: b_end,
                blocks: vec![blk],
            });
        }
        if let Some(last) = cur_span {
            if spans.len() < max_spans {
                spans.push(last);
            }
        }
        spans
    }
}
