//! 1-RTT `.rafs` EOF trailer (`rafs.blob.toc` / `image.boot` / `blob.meta`) parser.

use crate::rafs::{combine_blob_meta, decompress_bytes_capped, le_u32, le_u64, CompAlgo, MAX_TOC_UNCOMP_BYTES};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::HashMap;

pub const TAR_BLOCK: usize = 512;
pub const TOC_ENTRY_SIZE: usize = 128;
pub const TOC_ENTRY_NAME: &str = "rafs.blob.toc";
pub const DEFAULT_TOC_HINT_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_TOC_BYTES: usize = 65536;
pub const MAX_TOC_ENTRY_COMPRESSED: u64 = 128 * 1024 * 1024;
pub const MAX_TOC_ENTRY_UNCOMPRESSED: u64 = MAX_TOC_UNCOMP_BYTES as u64;

pub const TOC_FLAG_NONE: u32 = 0x0001;
pub const TOC_FLAG_ZSTD: u32 = 0x0002;
pub const TOC_FLAG_LZ4_BLOCK: u32 = 0x0004;

#[derive(Debug, Clone)]
pub struct TocEntry {
    pub flags: u32,
    pub digest: [u8; 32],
    pub compressed_offset: u64,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
}

#[derive(Debug, Clone)]
pub struct TocInfo {
    pub total_size: u64,
    pub entries: HashMap<String, TocEntry>,
}

#[derive(Debug, Clone)]
pub enum TailError {
    NeedMoreTail(usize),
    Invalid(String),
}

impl std::fmt::Display for TailError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TailError::NeedMoreTail(n) => write!(f, "need at least {n} tail bytes"),
            TailError::Invalid(s) => write!(f, "{s}"),
        }
    }
}

impl std::error::Error for TailError {}

fn verify_tar_header_checksum(hdr: &[u8]) -> Result<(), TailError> {
    if hdr.len() != TAR_BLOCK {
        return Err(TailError::Invalid(format!("expected 512-byte tar header, got {}", hdr.len())));
    }
    let raw = std::str::from_utf8(&hdr[148..156])
        .unwrap_or("")
        .trim_matches(|c: char| c == '\0' || c == ' ');
    let expected = u32::from_str_radix(raw, 8)
        .map_err(|_| TailError::Invalid("invalid tar header checksum field".into()))?;
    let actual: u32 = hdr
        .iter()
        .enumerate()
        .map(|(i, &b)| if (148..156).contains(&i) { 32 } else { b as u32 })
        .sum();
    if actual != expected {
        return Err(TailError::Invalid(format!("tar checksum mismatch: {actual} != {expected}")));
    }
    Ok(())
}

fn parse_tar_size(field: &[u8]) -> Result<u64, TailError> {
    if field.first() == Some(&0x80) {
        return Ok(field[1..].iter().fold(0u64, |acc, &b| (acc << 8) | b as u64));
    }
    let raw = std::str::from_utf8(field)
        .unwrap_or("")
        .trim_matches(|c: char| c == '\0' || c == ' ');
    if raw.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(raw, 8)
        .map_err(|_| TailError::Invalid(format!("invalid tar size field: {raw:?}")))
}

pub fn parse_rafs_toc_tail(tail: &[u8], total_size: u64) -> Result<TocInfo, TailError> {
    if total_size < TAR_BLOCK as u64 {
        return Err(TailError::Invalid(format!("rafs blob too small: {total_size}")));
    }
    if tail.len() < TAR_BLOCK {
        return Err(TailError::NeedMoreTail(TAR_BLOCK));
    }
    let hdr = &tail[tail.len() - TAR_BLOCK..];
    verify_tar_header_checksum(hdr)?;

    let name_end = hdr[..100].iter().position(|&b| b == 0).unwrap_or(100);
    let hdr_name = std::str::from_utf8(&hdr[..name_end])
        .map_err(|_| TailError::Invalid("invalid tar header name encoding".into()))?;
    let entry_sz = parse_tar_size(&hdr[124..136])? as usize;
    let mut entries = HashMap::new();

    if hdr_name == TOC_ENTRY_NAME {
        if entry_sz == 0 || entry_sz % TOC_ENTRY_SIZE != 0 || entry_sz > MAX_TOC_BYTES {
            return Err(TailError::Invalid(format!("invalid RAFS TOC size: {entry_sz}")));
        }
        let needed = entry_sz + TAR_BLOCK;
        if (needed as u64) > total_size {
            return Err(TailError::Invalid(format!("TOC exceeds blob size ({needed} > {total_size})")));
        }
        if tail.len() < needed {
            return Err(TailError::NeedMoreTail(needed));
        }
        let toc_data = &tail[tail.len() - needed..tail.len() - TAR_BLOCK];
        let data_limit = total_size - needed as u64;
        for ent in toc_data.chunks_exact(TOC_ENTRY_SIZE) {
            let flags = le_u32(ent, 0);
            if !matches!(flags & 0xF, TOC_FLAG_NONE | TOC_FLAG_ZSTD | TOC_FLAG_LZ4_BLOCK) {
                return Err(TailError::Invalid(format!("unsupported RAFS TOC compressor flags: {flags:#x}")));
            }
            let nb = &ent[8..24];
            let nend = nb.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
            let ename = std::str::from_utf8(&nb[..nend])
                .map_err(|_| TailError::Invalid("invalid TOC entry name encoding".into()))?
                .to_string();
            if ename.is_empty() || ename.as_bytes().contains(&0) || entries.contains_key(&ename) {
                return Err(TailError::Invalid(format!("invalid or duplicate TOC entry name: {ename:?}")));
            }
            let digest: [u8; 32] = ent[24..56].try_into().unwrap();
            let (coff, csz, usz) = (le_u64(ent, 56), le_u64(ent, 64), le_u64(ent, 72));
            if coff > data_limit || csz > data_limit - coff {
                return Err(TailError::Invalid(format!(
                    "TOC entry {ename:?} out of bounds: off={coff} size={csz} limit={data_limit}"
                )));
            }
            if ename != "image.blob" && (csz > MAX_TOC_ENTRY_COMPRESSED || usz > MAX_TOC_ENTRY_UNCOMPRESSED) {
                return Err(TailError::Invalid(format!("metadata TOC entry {ename:?} too large: csz={csz} usz={usz}")));
            }
            entries.insert(
                ename,
                TocEntry { flags, digest, compressed_offset: coff, compressed_size: csz, uncompressed_size: usz },
            );
        }
    } else if hdr_name == "image.boot" {
        if entry_sz == 0 || (entry_sz as u64) > MAX_TOC_ENTRY_COMPRESSED {
            return Err(TailError::Invalid(format!("invalid raw image.boot size: {entry_sz}")));
        }
        let needed = entry_sz + TAR_BLOCK;
        if (needed as u64) > total_size {
            return Err(TailError::Invalid(format!("raw image.boot exceeds blob size ({needed} > {total_size})")));
        }
        entries.insert(
            "image.boot".into(),
            TocEntry {
                flags: TOC_FLAG_NONE,
                digest: [0u8; 32],
                compressed_offset: total_size - needed as u64,
                compressed_size: entry_sz as u64,
                uncompressed_size: entry_sz as u64,
            },
        );
    } else {
        return Err(TailError::Invalid(format!("unsupported RAFS EOF trailer: {hdr_name:?}")));
    }

    if !entries.contains_key("image.boot") {
        return Err(TailError::Invalid("RAFS TOC missing image.boot".into()));
    }
    Ok(TocInfo { total_size, entries })
}

pub fn decompress_toc_slice(
    raw: &[u8],
    flags: u32,
    expected_len: u64,
    expected_sha256: &[u8; 32],
    label: &str,
) -> Result<Vec<u8>, String> {
    let algo = match flags & 0xF {
        TOC_FLAG_NONE => CompAlgo::None,
        TOC_FLAG_ZSTD => CompAlgo::Zstd,
        TOC_FLAG_LZ4_BLOCK => CompAlgo::Lz4Block,
        other => return Err(format!("unsupported compressor flags {other:#x} for {label}")),
    };
    if algo != CompAlgo::None && expected_len == 0 {
        return Err(format!("compressed {label} TOC entry missing uncompressed size"));
    }
    let exp_usize = if expected_len > 0 {
        Some(usize::try_from(expected_len).map_err(|_| format!("{label} size overflow"))?)
    } else {
        None
    };
    let out = decompress_bytes_capped(
        Cow::Borrowed(raw),
        algo,
        exp_usize,
        MAX_TOC_UNCOMP_BYTES,
        label,
    )?;
    if expected_sha256.iter().any(|&b| b != 0) && Sha256::digest(&out).as_slice() != expected_sha256 {
        return Err(format!("{label} SHA-256 mismatch"));
    }
    Ok(out)
}

fn extract_entry(
    tail: &[u8],
    tail_start: u64,
    ent: &TocEntry,
    label: &str,
    req_total_size: Option<u64>,
) -> Result<Option<Vec<u8>>, TailError> {
    if ent.compressed_offset < tail_start {
        return match req_total_size {
            Some(total_size) => Err(TailError::NeedMoreTail((total_size - ent.compressed_offset) as usize)),
            None => Ok(None),
        };
    }
    let rel = (ent.compressed_offset - tail_start) as usize;
    let csz = ent.compressed_size as usize;
    let Some(end) = rel.checked_add(csz).filter(|&e| e <= tail.len()) else {
        return match req_total_size {
            Some(_) => Err(TailError::Invalid(format!("truncated {label} slice in tail"))),
            None => Ok(None),
        };
    };
    decompress_toc_slice(&tail[rel..end], ent.flags, ent.uncompressed_size, &ent.digest, label)
        .map(Some)
        .map_err(TailError::Invalid)
}

/// Extract verified `image.boot` and optional 4K-aligned `<part>.blob.meta` from tail bytes.
pub fn extract_boot_and_meta(
    tail: &[u8],
    tail_start: u64,
    total_size: u64,
) -> Result<(Vec<u8>, Option<Vec<u8>>, TocInfo), TailError> {
    let info = parse_rafs_toc_tail(tail, total_size)?;
    let boot_ent = info.entries.get("image.boot").ok_or_else(|| TailError::Invalid("missing image.boot".into()))?;
    let boot_bytes = extract_entry(tail, tail_start, boot_ent, "image.boot", Some(total_size))?.unwrap();
    let blob_meta = match (info.entries.get("blob.meta"), info.entries.get("blob.meta.header")) {
        (Some(bm), Some(bh)) => match (
            extract_entry(tail, tail_start, bm, "blob.meta", None)?,
            extract_entry(tail, tail_start, bh, "blob.meta.header", None)?,
        ) {
            (Some(bm_data), Some(bh_data)) => Some(combine_blob_meta(bm_data, &bh_data)),
            _ => None,
        },
        _ => None,
    };
    Ok((boot_bytes, blob_meta, info))
}
