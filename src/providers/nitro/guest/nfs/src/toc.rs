//! 1-RTT `.nydus` EOF trailer (`rafs.blob.toc` / `image.boot` / `blob.meta`) parser.

use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{Cursor, Read};

pub const TAR_BLOCK: usize = 512;
pub const TOC_ENTRY_SIZE: usize = 128;
pub const TOC_ENTRY_NAME: &str = "rafs.blob.toc";
pub const DEFAULT_TOC_HINT_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_TOC_BYTES: usize = 65536;
pub const MAX_TOC_ENTRY_COMPRESSED: u64 = 128 * 1024 * 1024;
pub const MAX_TOC_ENTRY_UNCOMPRESSED: u64 = 512 * 1024 * 1024;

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

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(buf[off..off + 8].try_into().unwrap())
}

fn verify_tar_header_checksum(hdr: &[u8]) -> Result<(), TailError> {
    if hdr.len() != TAR_BLOCK {
        return Err(TailError::Invalid(format!(
            "expected 512-byte tar header, got {}",
            hdr.len()
        )));
    }
    let chksum_field = &hdr[148..156];
    let raw = std::str::from_utf8(chksum_field)
        .unwrap_or("")
        .trim_matches(|c: char| c == '\0' || c == ' ');
    let expected = u32::from_str_radix(raw, 8)
        .map_err(|_| TailError::Invalid("invalid tar header checksum field".into()))?;
    let mut actual: u32 = 0;
    for (i, &b) in hdr.iter().enumerate() {
        actual += if (148..156).contains(&i) { 32 } else { b as u32 };
    }
    if actual != expected {
        return Err(TailError::Invalid(format!(
            "tar checksum mismatch: {actual} != {expected}"
        )));
    }
    Ok(())
}

fn parse_tar_size(field: &[u8]) -> Result<u64, TailError> {
    if field.first() == Some(&0x80) {
        let mut out = 0u64;
        for &b in &field[1..] {
            out = (out << 8) | (b as u64);
        }
        return Ok(out);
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

pub fn parse_nydus_toc_tail(tail: &[u8], total_size: u64) -> Result<TocInfo, TailError> {
    if total_size < TAR_BLOCK as u64 {
        return Err(TailError::Invalid(format!(
            "nydus blob too small: {total_size}"
        )));
    }
    if tail.len() < TAR_BLOCK {
        return Err(TailError::NeedMoreTail(TAR_BLOCK));
    }
    let hdr = &tail[tail.len() - TAR_BLOCK..];
    verify_tar_header_checksum(hdr)?;

    let name_bytes = &hdr[..100];
    let name_end = name_bytes
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(name_bytes.len());
    let hdr_name = std::str::from_utf8(&name_bytes[..name_end])
        .map_err(|_| TailError::Invalid("invalid tar header name encoding".into()))?;
    let entry_sz = parse_tar_size(&hdr[124..136])? as usize;

    let mut entries = HashMap::new();

    if hdr_name == TOC_ENTRY_NAME {
        if entry_sz == 0 || entry_sz % TOC_ENTRY_SIZE != 0 || entry_sz > MAX_TOC_BYTES {
            return Err(TailError::Invalid(format!(
                "invalid Nydus TOC size: {entry_sz}"
            )));
        }
        let needed = entry_sz + TAR_BLOCK;
        if (needed as u64) > total_size {
            return Err(TailError::Invalid(format!(
                "TOC exceeds blob size ({needed} > {total_size})"
            )));
        }
        if tail.len() < needed {
            return Err(TailError::NeedMoreTail(needed));
        }
        let toc_start = tail.len() - needed;
        let toc_data = &tail[toc_start..tail.len() - TAR_BLOCK];
        let data_limit = total_size - needed as u64;
        for off in (0..entry_sz).step_by(TOC_ENTRY_SIZE) {
            let ent = &toc_data[off..off + TOC_ENTRY_SIZE];
            let flags = read_u32_le(ent, 0);
            let comp_bits = flags & 0xF;
            if comp_bits != TOC_FLAG_NONE
                && comp_bits != TOC_FLAG_ZSTD
                && comp_bits != TOC_FLAG_LZ4_BLOCK
            {
                return Err(TailError::Invalid(format!(
                    "unsupported Nydus TOC compressor flags: {flags:#x}"
                )));
            }
            let nb = &ent[8..24];
            let nend = nb.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
            let ename = std::str::from_utf8(&nb[..nend])
                .map_err(|_| TailError::Invalid("invalid TOC entry name encoding".into()))?
                .to_string();
            if ename.is_empty() || ename.as_bytes().contains(&0) || entries.contains_key(&ename) {
                return Err(TailError::Invalid(format!(
                    "invalid or duplicate TOC entry name: {ename:?}"
                )));
            }
            let mut digest = [0u8; 32];
            digest.copy_from_slice(&ent[24..56]);
            let coff = read_u64_le(ent, 56);
            let csz = read_u64_le(ent, 64);
            let usz = read_u64_le(ent, 72);
            if coff > data_limit || csz > data_limit - coff {
                return Err(TailError::Invalid(format!(
                    "TOC entry {ename:?} out of bounds: off={coff} size={csz} limit={data_limit}"
                )));
            }
            if ename != "image.blob"
                && (csz > MAX_TOC_ENTRY_COMPRESSED || usz > MAX_TOC_ENTRY_UNCOMPRESSED)
            {
                return Err(TailError::Invalid(format!(
                    "metadata TOC entry {ename:?} too large: csz={csz} usz={usz}"
                )));
            }
            entries.insert(
                ename,
                TocEntry {
                    flags,
                    digest,
                    compressed_offset: coff,
                    compressed_size: csz,
                    uncompressed_size: usz,
                },
            );
        }
    } else if hdr_name == "image.boot" {
        if entry_sz == 0 || (entry_sz as u64) > MAX_TOC_ENTRY_COMPRESSED {
            return Err(TailError::Invalid(format!(
                "invalid raw image.boot size: {entry_sz}"
            )));
        }
        let needed = entry_sz + TAR_BLOCK;
        if (needed as u64) > total_size {
            return Err(TailError::Invalid(format!(
                "raw image.boot exceeds blob size ({needed} > {total_size})"
            )));
        }
        let coff = total_size - needed as u64;
        entries.insert(
            "image.boot".into(),
            TocEntry {
                flags: TOC_FLAG_NONE,
                digest: [0u8; 32],
                compressed_offset: coff,
                compressed_size: entry_sz as u64,
                uncompressed_size: entry_sz as u64,
            },
        );
    } else {
        return Err(TailError::Invalid(format!(
            "unsupported Nydus EOF trailer: {hdr_name:?}"
        )));
    }

    if !entries.contains_key("image.boot") {
        return Err(TailError::Invalid("Nydus TOC missing image.boot".into()));
    }

    Ok(TocInfo {
        total_size,
        entries,
    })
}

pub fn decompress_toc_slice(
    raw: &[u8],
    flags: u32,
    expected_len: u64,
    expected_sha256: &[u8; 32],
    label: &str,
) -> Result<Vec<u8>, String> {
    let comp_bits = flags & 0xF;
    let out = match comp_bits {
        TOC_FLAG_NONE => {
            if expected_len > 0 && raw.len() as u64 != expected_len {
                return Err(format!(
                    "uncompressed {label} size mismatch: {} != {expected_len}",
                    raw.len()
                ));
            }
            raw.to_vec()
        }
        TOC_FLAG_ZSTD => {
            let mut dec = zstd::stream::Decoder::new(Cursor::new(raw))
                .map_err(|e| format!("zstd decoder init for {label}: {e}"))?;
            let mut out = Vec::with_capacity(expected_len as usize);
            dec.read_to_end(&mut out)
                .map_err(|e| format!("zstd decode {label}: {e}"))?;
            if expected_len > 0 && out.len() as u64 != expected_len {
                return Err(format!(
                    "zstd output size mismatch for {label}: {} != {expected_len}",
                    out.len()
                ));
            }
            out
        }
        TOC_FLAG_LZ4_BLOCK => {
            if expected_len == 0 {
                return Err(format!("lz4_block {label} requires uncompressed_size > 0"));
            }
            lz4_flex::block::decompress(raw, expected_len as usize)
                .map_err(|e| format!("lz4 decode {label}: {e}"))?
        }
        other => {
            return Err(format!(
                "unsupported compressor flags {other:#x} for {label}"
            ))
        }
    };

    if expected_sha256.iter().any(|&b| b != 0) {
        let actual: [u8; 32] = Sha256::digest(&out).into();
        if &actual != expected_sha256 {
            return Err(format!("{label} SHA-256 mismatch"));
        }
    }
    Ok(out)
}

/// Extract verified `image.boot` and optional 4K-aligned `<part>.blob.meta` from tail bytes.
pub fn extract_boot_and_meta(
    tail: &[u8],
    tail_start: u64,
    total_size: u64,
) -> Result<(Vec<u8>, Option<Vec<u8>>, TocInfo), TailError> {
    let info = parse_nydus_toc_tail(tail, total_size)?;
    let boot_ent = info
        .entries
        .get("image.boot")
        .ok_or_else(|| TailError::Invalid("missing image.boot".into()))?;
    if boot_ent.compressed_offset < tail_start {
        return Err(TailError::NeedMoreTail(
            (total_size - boot_ent.compressed_offset) as usize,
        ));
    }
    let rel = (boot_ent.compressed_offset - tail_start) as usize;
    let csz = boot_ent.compressed_size as usize;
    if rel.checked_add(csz).is_none_or(|end| end > tail.len()) {
        return Err(TailError::Invalid("truncated image.boot slice in tail".into()));
    }
    let boot_bytes = decompress_toc_slice(
        &tail[rel..rel + csz],
        boot_ent.flags,
        boot_ent.uncompressed_size,
        &boot_ent.digest,
        "image.boot",
    )
    .map_err(TailError::Invalid)?;

    let blob_meta = try_extract_blob_meta(tail, tail_start, &info)?;
    Ok((boot_bytes, blob_meta, info))
}

fn try_extract_blob_meta(
    tail: &[u8],
    tail_start: u64,
    info: &TocInfo,
) -> Result<Option<Vec<u8>>, TailError> {
    let Some(bm) = info.entries.get("blob.meta") else {
        return Ok(None);
    };
    let Some(bh) = info.entries.get("blob.meta.header") else {
        return Ok(None);
    };
    if bm.compressed_offset < tail_start || bh.compressed_offset < tail_start {
        return Ok(None);
    }
    let bm_rel = (bm.compressed_offset - tail_start) as usize;
    let bh_rel = (bh.compressed_offset - tail_start) as usize;
    if bm_rel
        .checked_add(bm.compressed_size as usize)
        .is_none_or(|e| e > tail.len())
        || bh_rel
            .checked_add(bh.compressed_size as usize)
            .is_none_or(|e| e > tail.len())
    {
        return Ok(None);
    }
    let bm_data = decompress_toc_slice(
        &tail[bm_rel..bm_rel + bm.compressed_size as usize],
        bm.flags,
        bm.uncompressed_size,
        &bm.digest,
        "blob.meta",
    )
    .map_err(TailError::Invalid)?;
    let bh_data = decompress_toc_slice(
        &tail[bh_rel..bh_rel + bh.compressed_size as usize],
        bh.flags,
        bh.uncompressed_size,
        &bh.digest,
        "blob.meta.header",
    )
    .map_err(TailError::Invalid)?;

    let pad_len = (4096 - (bm_data.len() % 4096)) % 4096;
    let mut combined = Vec::with_capacity(bm_data.len() + pad_len + bh_data.len());
    combined.extend_from_slice(&bm_data);
    combined.resize(bm_data.len() + pad_len, 0);
    combined.extend_from_slice(&bh_data);
    Ok(Some(combined))
}
