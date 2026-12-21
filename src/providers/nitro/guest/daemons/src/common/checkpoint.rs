use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use serde_json::Value;

use crate::common::{atomic_write_file, hmac_sha256_bytes, random_bytes, sha256_hex};

const MAGIC_V2: &[u8; 8] = b"SBXCHK2\0";
const NONCE_LEN: usize = 12;
const KEY_CTX_V2: &[u8] = b"sbx-checkpoint-gcm-v2";

fn derive_v2_key(hmac_key: &[u8]) -> Result<LessSafeKey, String> {
    let raw = hmac_sha256_bytes(hmac_key, KEY_CTX_V2);
    Ok(LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, &raw).map_err(|_| "failed to construct AES-256-GCM key".to_string())?,
    ))
}

pub fn checkpoint_shard_dir(state_file: &str) -> PathBuf {
    PathBuf::from(format!("{state_file}.d"))
}

pub fn checkpoint_item_path(state_file: &str, subdir: &str, item_id: &str) -> PathBuf {
    checkpoint_shard_dir(state_file)
        .join(subdir)
        .join(format!("{}.enc", sha256_hex(item_id.as_bytes())))
}

pub fn checkpoint_session_path(state_file: &str, session_id: &str) -> PathBuf {
    checkpoint_item_path(state_file, "sessions", session_id)
}

pub fn unlink_checkpoint_quiet(path: &Path) {
    let _ = fs::remove_file(path);
}

fn cleanup_tmps_matching(dir: &Path, prefix: Option<&str>) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        if let Some(name) = entry.file_name().to_str() {
            let hit = prefix.map_or_else(
                || name.starts_with('.') && name.contains(".tmp."),
                |p| name.starts_with(p),
            );
            if hit {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
}

pub fn cleanup_stale_tmps_in_dir(dir: &Path) {
    cleanup_tmps_matching(dir, None);
}

pub fn cleanup_stale_checkpoint_tmps(state_file: &str) {
    let p = Path::new(state_file);
    if let (Some(parent), Some(base)) = (
        p.parent().filter(|d| !d.as_os_str().is_empty()),
        p.file_name().and_then(|n| n.to_str()),
    ) {
        cleanup_tmps_matching(parent, Some(&format!(".{base}.tmp.")));
    }
}

pub fn write_checkpoint_atomic_opts(
    path: &Path,
    hmac_key: &[u8],
    obj: &Value,
    durable_sync: bool,
) -> Result<(), String> {
    let key = derive_v2_key(hmac_key)?;
    let nonce_bytes = random_bytes(NONCE_LEN);
    let mut aad_bytes = [0u8; 8 + NONCE_LEN];
    aad_bytes[..8].copy_from_slice(MAGIC_V2);
    aad_bytes[8..].copy_from_slice(&nonce_bytes);
    let mut buf = serde_json::to_vec(obj).map_err(|e| format!("serialize checkpoint: {e}"))?;
    let nonce = Nonce::try_assume_unique_for_key(&nonce_bytes).map_err(|_| "invalid GCM nonce".to_string())?;
    key.seal_in_place_append_tag(nonce, Aad::from(&aad_bytes[..]), &mut buf)
        .map_err(|_| "AES-GCM seal failed".to_string())?;
    let mut payload = Vec::with_capacity(aad_bytes.len() + buf.len());
    payload.extend_from_slice(&aad_bytes);
    payload.extend_from_slice(&buf);
    atomic_write_file(path, &payload, durable_sync, true).map_err(|e| format!("write {}: {e}", path.display()))
}

pub fn read_checkpoint(path: &Path, hmac_key: &[u8]) -> Option<Value> {
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .ok()?;
    let mut raw = Vec::new();
    f.read_to_end(&mut raw).ok()?;
    if raw.len() < 8 + NONCE_LEN + 16 || &raw[..8] != MAGIC_V2 {
        return None;
    }
    let key = derive_v2_key(hmac_key).ok()?;
    let aad_bytes = &raw[..8 + NONCE_LEN];
    let nonce_bytes = &raw[8..8 + NONCE_LEN];
    // Primary format: MAGIC_V2 || nonce || ct || tag (used by node_proxy and Rust writer).
    let mut ct_tag = raw[8 + NONCE_LEN..].to_vec();
    if let Ok(nonce) = Nonce::try_assume_unique_for_key(nonce_bytes) {
        if let Ok(pt) = key.open_in_place(nonce, Aad::from(aad_bytes), &mut ct_tag) {
            return serde_json::from_slice(pt).ok();
        }
    }
    // Legacy Python compatibility format: MAGIC_V2 || nonce || tag (16B) || ct.
    let mut legacy = Vec::with_capacity(raw.len() - (8 + NONCE_LEN));
    legacy.extend_from_slice(&raw[8 + NONCE_LEN + 16..]);
    legacy.extend_from_slice(&raw[8 + NONCE_LEN..8 + NONCE_LEN + 16]);
    let nonce = Nonce::try_assume_unique_for_key(nonce_bytes).ok()?;
    let pt = key.open_in_place(nonce, Aad::from(aad_bytes), &mut legacy).ok()?;
    serde_json::from_slice(pt).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn test_v2_checkpoint_roundtrip_and_tamper() {
        let dir = std::env::temp_dir().join(format!("sbx-ckpt-v2-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let p = dir.join("state.enc");
        let key = b"super-secret-hmac-key";
        let doc = json!({ "version": 2, "mode": "sharded", "epoch": "abc", "hello": "world" });
        write_checkpoint_atomic_opts(&p, key, &doc, true).unwrap();
        assert_eq!(fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(read_checkpoint(&p, key).unwrap(), doc);
        assert!(read_checkpoint(&p, b"wrong-key").is_none());
        assert_eq!(
            checkpoint_item_path("/tmp/s.enc", "sessions", "id1"),
            checkpoint_session_path("/tmp/s.enc", "id1")
        );
        assert!(checkpoint_item_path("/tmp/s.enc", "pending", "k1").to_string_lossy().contains("/pending/"));

        let mut bytes = fs::read(&p).unwrap();
        *bytes.last_mut().unwrap() ^= 0xff;
        fs::write(&p, &bytes).unwrap();
        assert!(read_checkpoint(&p, key).is_none());

        // Legacy Python SBXCHK2 layout: MAGIC_V2 || nonce || tag (16B) || ct.
        let derived = derive_v2_key(key).unwrap();
        let nonce_bytes = random_bytes(NONCE_LEN);
        let mut aad_bytes = [0u8; 8 + NONCE_LEN];
        aad_bytes[..8].copy_from_slice(MAGIC_V2);
        aad_bytes[8..].copy_from_slice(&nonce_bytes);
        let mut ct_tag = serde_json::to_vec(&doc).unwrap();
        let nonce = Nonce::try_assume_unique_for_key(&nonce_bytes).unwrap();
        derived.seal_in_place_append_tag(nonce, Aad::from(&aad_bytes[..]), &mut ct_tag).unwrap();
        let tag_start = ct_tag.len() - 16;
        let mut legacy = Vec::with_capacity(aad_bytes.len() + ct_tag.len());
        legacy.extend_from_slice(&aad_bytes);
        legacy.extend_from_slice(&ct_tag[tag_start..]);
        legacy.extend_from_slice(&ct_tag[..tag_start]);
        let legacy_path = dir.join("legacy.enc");
        fs::write(&legacy_path, &legacy).unwrap();
        assert_eq!(read_checkpoint(&legacy_path, key).unwrap(), doc);

        // Symlink refusal (O_NOFOLLOW).
        let link_path = dir.join("link.enc");
        std::os::unix::fs::symlink(&legacy_path, &link_path).unwrap();
        assert!(read_checkpoint(&link_path, key).is_none());
        let _ = fs::remove_dir_all(&dir);
    }
}
