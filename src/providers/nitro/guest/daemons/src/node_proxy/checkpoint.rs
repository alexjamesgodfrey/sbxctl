use crate::node_proxy::config::{log_line, random_hex, sha256_hex};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use subtle::ConstantTimeEq;

pub const CHECKPOINT_MAGIC_V1: &[u8; 8] = b"SBXCHK1\x00";
pub const CHECKPOINT_MAGIC_V2: &[u8; 8] = b"SBXCHK2\x00";
const GCM_NONCE_LEN: usize = 12;
const GCM_TAG_LEN: usize = 16;

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&k, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

fn derive_v2_gcm_key(master_key: &[u8]) -> [u8; 32] {
    hmac_sha256(master_key, b"sbx-checkpoint-gcm-v2")
}

fn derive_v1_keys(master_key: &[u8]) -> ([u8; 32], [u8; 32]) {
    let enc_key = hmac_sha256(master_key, b"sbx-checkpoint-enc-v1");
    let mac_key = hmac_sha256(master_key, b"sbx-checkpoint-mac-v1");
    (enc_key, mac_key)
}

fn ctr_xor_v1(enc_key: &[u8; 32], nonce: &[u8; 16], data: &[u8]) -> Vec<u8> {
    if data.is_empty() {
        return Vec::new();
    }
    let key = hmac::Key::new(hmac::HMAC_SHA256, enc_key);
    let mut out = Vec::with_capacity(data.len());
    let mut counter: u32 = 0;
    let mut offset = 0;
    while offset < data.len() {
        let mut msg = [0u8; 20];
        msg[..16].copy_from_slice(nonce);
        msg[16..20].copy_from_slice(&counter.to_be_bytes());
        let block = hmac::sign(&key, &msg);
        let take = (data.len() - offset).min(32);
        for i in 0..take {
            out.push(data[offset + i] ^ block.as_ref()[i]);
        }
        offset += take;
        counter = counter.wrapping_add(1);
    }
    out
}

/// Encrypts using SBXCHK2 AES-256-GCM format compatible with Python's `sbx_daemon_lib.py`:
/// layout = `SBXCHK2\x00` (8B) || nonce (12B) || tag (16B) || ciphertext, with AAD = magic || nonce.
pub fn encrypt_checkpoint(master_key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let gcm_key = derive_v2_gcm_key(master_key);
    let unbound = UnboundKey::new(&AES_256_GCM, &gcm_key)
        .map_err(|_| "invalid AES-256-GCM key".to_string())?;
    let key = LessSafeKey::new(unbound);

    let mut nonce_bytes = [0u8; GCM_NONCE_LEN];
    SystemRandom::new()
        .fill(&mut nonce_bytes)
        .map_err(|_| "RNG failure".to_string())?;

    let mut aad_bytes = Vec::with_capacity(8 + GCM_NONCE_LEN);
    aad_bytes.extend_from_slice(CHECKPOINT_MAGIC_V2);
    aad_bytes.extend_from_slice(&nonce_bytes);

    let mut in_out = plaintext.to_vec();
    let tag = key
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(&aad_bytes),
            &mut in_out,
        )
        .map_err(|_| "AES-256-GCM seal failed".to_string())?;

    let mut blob = Vec::with_capacity(8 + GCM_NONCE_LEN + GCM_TAG_LEN + in_out.len());
    blob.extend_from_slice(CHECKPOINT_MAGIC_V2);
    blob.extend_from_slice(&nonce_bytes);
    blob.extend_from_slice(tag.as_ref());
    blob.extend_from_slice(&in_out);
    Ok(blob)
}

/// Decrypts both SBXCHK2 (AES-256-GCM) and legacy SBXCHK1 (CTR-HMAC-SHA256) checkpoints.
pub fn decrypt_checkpoint(master_key: &[u8], blob: &[u8]) -> Result<Vec<u8>, String> {
    if blob.len() >= 8 && &blob[..8] == CHECKPOINT_MAGIC_V2 {
        let header_len = 8 + GCM_NONCE_LEN + GCM_TAG_LEN;
        if blob.len() < header_len {
            return Err("invalid checkpoint v2 format".into());
        }
        let mut nonce_bytes = [0u8; GCM_NONCE_LEN];
        nonce_bytes.copy_from_slice(&blob[8..8 + GCM_NONCE_LEN]);
        let tag = &blob[8 + GCM_NONCE_LEN..header_len];
        let ciphertext = &blob[header_len..];

        let mut aad_bytes = Vec::with_capacity(8 + GCM_NONCE_LEN);
        aad_bytes.extend_from_slice(CHECKPOINT_MAGIC_V2);
        aad_bytes.extend_from_slice(&nonce_bytes);

        let gcm_key = derive_v2_gcm_key(master_key);
        let unbound = UnboundKey::new(&AES_256_GCM, &gcm_key)
            .map_err(|_| "invalid AES-256-GCM key".to_string())?;
        let key = LessSafeKey::new(unbound);

        let mut buf = Vec::with_capacity(ciphertext.len() + GCM_TAG_LEN);
        buf.extend_from_slice(ciphertext);
        buf.extend_from_slice(tag);

        let plain = key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(&aad_bytes),
                &mut buf,
            )
            .map_err(|_| "checkpoint authentication failed".to_string())?;
        return Ok(plain.to_vec());
    }

    let header_v1 = 8 + 16 + 32;
    if blob.len() < header_v1 || &blob[..8] != CHECKPOINT_MAGIC_V1 {
        return Err("invalid checkpoint format".into());
    }
    let (enc_key, mac_key) = derive_v1_keys(master_key);
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&blob[8..24]);
    let tag = &blob[24..header_v1];
    let ciphertext = &blob[header_v1..];

    let mut mac_input = Vec::with_capacity(8 + 16 + ciphertext.len());
    mac_input.extend_from_slice(CHECKPOINT_MAGIC_V1);
    mac_input.extend_from_slice(&nonce);
    mac_input.extend_from_slice(ciphertext);
    let expected = hmac_sha256(&mac_key, &mac_input);
    if !bool::from(tag.ct_eq(&expected)) {
        return Err("checkpoint authentication failed".into());
    }
    Ok(ctr_xor_v1(&enc_key, &nonce, ciphertext))
}

pub fn checkpoint_shard_dir(state_file: &str) -> PathBuf {
    PathBuf::from(format!("{state_file}.d"))
}

pub fn checkpoint_session_path(state_file: &str, session_id: &str) -> PathBuf {
    let digest = sha256_hex(session_id.as_bytes());
    checkpoint_shard_dir(state_file)
        .join("sessions")
        .join(format!("{digest}.enc"))
}

pub fn unlink_checkpoint_quiet(path: &Path) {
    if !path.as_os_str().is_empty() {
        let _ = fs::remove_file(path);
    }
}

pub fn cleanup_stale_tmps_in_dir(dir: &Path) {
    if dir.as_os_str().is_empty() || !dir.is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if let Some(name) = entry.file_name().to_str() {
            if name.ends_with(".tmp") {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
}

pub fn cleanup_stale_checkpoint_tmps(path: &str) {
    if path.is_empty() {
        return;
    }
    let p = Path::new(path);
    let parent = p.parent().filter(|s| !s.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let Some(base) = p.file_name().and_then(|s| s.to_str()) else {
        return;
    };
    let prefix = format!("{base}.");
    let Ok(entries) = fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        if let Some(name) = entry.file_name().to_str() {
            if name.starts_with(&prefix) && name.ends_with(".tmp") {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
}

pub fn write_checkpoint_atomic_opts(
    path: &str,
    master_key: &[u8],
    payload: &serde_json::Value,
    sync_dir: bool,
) -> Result<(), String> {
    let p = Path::new(path);
    if let Some(parent) = p.parent().filter(|s| !s.as_os_str().is_empty()) {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        builder.mode(0o700);
        builder
            .create(parent)
            .map_err(|e| format!("create checkpoint parent failed: {e}"))?;
    }
    let raw = serde_json::to_vec(payload).map_err(|e| format!("checkpoint encode failed: {e}"))?;
    let enc = encrypt_checkpoint(master_key, &raw)?;
    let tmp = format!("{path}.{}.{}.tmp", std::process::id(), random_hex(4));
    let mut f = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)
        .map_err(|e| format!("open temp checkpoint failed: {e}"))?;
    let res = (|| -> Result<(), String> {
        f.write_all(&enc)
            .map_err(|e| format!("write temp checkpoint failed: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("fsync temp checkpoint failed: {e}"))?;
        drop(f);
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod temp checkpoint failed: {e}"))?;
        fs::rename(&tmp, p).map_err(|e| format!("rename checkpoint failed: {e}"))?;
        if sync_dir {
            if let Some(parent) = p.parent().filter(|s| !s.as_os_str().is_empty()) {
                if let Ok(dir_f) = fs::File::open(parent) {
                    let _ = dir_f.sync_all();
                }
            }
        }
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

#[allow(dead_code)]
pub fn write_checkpoint_atomic(
    path: &str,
    master_key: &[u8],
    payload: &serde_json::Value,
) -> Result<(), String> {
    write_checkpoint_atomic_opts(path, master_key, payload, true)
}

pub fn read_checkpoint(path: &str, master_key: &[u8]) -> Option<serde_json::Value> {
    if path.is_empty() || !Path::new(path).exists() {
        return None;
    }
    let res = (|| -> Result<serde_json::Value, String> {
        use std::io::Read;
        let mut f = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|e| format!("open checkpoint failed: {e}"))?;
        let mut blob = Vec::new();
        f.read_to_end(&mut blob)
            .map_err(|e| format!("read checkpoint failed: {e}"))?;
        let plain = decrypt_checkpoint(master_key, &blob)?;
        let val: serde_json::Value =
            serde_json::from_slice(&plain).map_err(|e| format!("invalid checkpoint json: {e}"))?;
        if val.is_object() {
            Ok(val)
        } else {
            Err("checkpoint root must be JSON object".into())
        }
    })();
    match res {
        Ok(v) => Some(v),
        Err(e) => {
            log_line(&format!("checkpoint load ignored: {e}"));
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encrypt_v1_for_test(master_key: &[u8], plaintext: &[u8]) -> Vec<u8> {
        let (enc_key, mac_key) = derive_v1_keys(master_key);
        let nonce = [0x42u8; 16];
        let ciphertext = ctr_xor_v1(&enc_key, &nonce, plaintext);
        let mut mac_in = Vec::new();
        mac_in.extend_from_slice(CHECKPOINT_MAGIC_V1);
        mac_in.extend_from_slice(&nonce);
        mac_in.extend_from_slice(&ciphertext);
        let tag = hmac_sha256(&mac_key, &mac_in);
        let mut out = Vec::new();
        out.extend_from_slice(CHECKPOINT_MAGIC_V1);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&tag);
        out.extend_from_slice(&ciphertext);
        out
    }

    #[test]
    fn test_v2_roundtrip_and_tamper() {
        let key = b"super-secret-hmac-key";
        let pt = br#"{"version":1,"sessions":[{"sessionId":"s1"}]}"#;
        let mut ct = encrypt_checkpoint(key, pt).expect("encrypt v2");
        assert_eq!(&ct[..8], CHECKPOINT_MAGIC_V2);
        let dec = decrypt_checkpoint(key, &ct).expect("decrypt v2");
        assert_eq!(dec, pt);

        // Tamper ciphertext byte
        let last = ct.len() - 1;
        ct[last] ^= 0xff;
        assert!(decrypt_checkpoint(key, &ct).is_err());

        // Wrong key
        let ct2 = encrypt_checkpoint(key, pt).expect("encrypt v2");
        assert!(decrypt_checkpoint(b"wrong-key", &ct2).is_err());
    }

    #[test]
    fn test_v1_compat_decrypt() {
        let key = b"legacy-key";
        let pt = br#"{"sessions":[]}"#;
        let blob = encrypt_v1_for_test(key, pt);
        let dec = decrypt_checkpoint(key, &blob).expect("decrypt v1");
        assert_eq!(dec, pt);
    }
}
