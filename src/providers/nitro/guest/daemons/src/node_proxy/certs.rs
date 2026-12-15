use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::net::IpAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose, SanType, SerialNumber, PKCS_ECDSA_P256_SHA256,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use time::{Duration as TimeDuration, OffsetDateTime};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use crate::common::{create_private_file_sync, log_line, mkdir_0700, random_bytes};
use crate::node_proxy::config::{is_valid_sni_host, CERT_CACHE_TTL_SECONDS, MAX_CERT_CACHE};

#[derive(Clone)]
struct CachedCertEntry {
    server_config: Arc<ServerConfig>,
    expires_at: Instant,
    seq: u64,
}

#[derive(Clone)]
struct ParsedCa {
    ca_der: Vec<u8>,
    issuer: Arc<Issuer<'static, KeyPair>>,
}

struct CertCacheInner {
    cas: HashMap<String, ParsedCa>,
    entries: HashMap<(String, String), CachedCertEntry>,
    seq: u64,
    inflight: HashMap<(String, String), Arc<tokio::sync::Mutex<()>>>,
}

pub struct CertManager {
    max_entries: usize,
    ttl: Duration,
    inner: Mutex<CertCacheInner>,
}

impl CertManager {
    pub fn new(work_dir: &Path) -> Result<Self, String> {
        for sub in ["cas", "leaves"] { mkdir_0700(&work_dir.join(sub))?; }
        Ok(Self {
            max_entries: MAX_CERT_CACHE,
            ttl: Duration::from_secs_f64(CERT_CACHE_TTL_SECONDS),
            inner: Mutex::new(CertCacheInner { cas: HashMap::new(), entries: HashMap::new(), seq: 0, inflight: HashMap::new() }),
        })
    }

    pub fn prune_unused_cas(&self, active_ca_fps: &HashSet<String>) -> usize {
        let mut inner = self.inner.lock().unwrap();
        let before = inner.cas.len();
        inner.cas.retain(|fp, _| active_ca_fps.contains(fp));
        inner.entries.retain(|(fp, _), _| active_ca_fps.contains(fp));
        before.saturating_sub(inner.cas.len())
    }

    pub async fn get_server_config(&self, ca_fp: &str, ca_cert_pem: &str, ca_key_pem: &str, host: &str) -> Result<Arc<ServerConfig>, String> {
        let host_lc = host.trim_end_matches('.').to_ascii_lowercase();
        let is_ip = host_lc.parse::<IpAddr>().is_ok();
        if !is_ip && !is_valid_sni_host(&host_lc) {
            return Err(format!("invalid TLS hostname: {host:?}"));
        }
        struct InflightGuard<'a>(&'a Mutex<CertCacheInner>, (String, String), Arc<tokio::sync::Mutex<()>>);
        impl Drop for InflightGuard<'_> {
            fn drop(&mut self) {
                if let Ok(mut inner) = self.0.lock() {
                    if inner.inflight.get(&self.1).is_some_and(|cur| Arc::ptr_eq(cur, &self.2) && Arc::strong_count(cur) <= 2) {
                        inner.inflight.remove(&self.1);
                    }
                }
            }
        }
        let cache_key = (ca_fp.to_string(), host_lc.clone());
        let inflight_cleanup = {
            let mut inner = self.inner.lock().unwrap();
            if let Some(cfg) = touch_and_get_cached(&mut inner, &cache_key) { return Ok(cfg); }
            let key_mutex = inner.inflight.entry(cache_key.clone()).or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))).clone();
            InflightGuard(&self.inner, cache_key.clone(), key_mutex)
        };
        let _inflight_guard = inflight_cleanup.2.lock().await;
        let parsed_ca = {
            let mut inner = self.inner.lock().unwrap();
            if let Some(cfg) = touch_and_get_cached(&mut inner, &cache_key) {
                return Ok(cfg);
            }
            if let Some(ca) = inner.cas.get(ca_fp).cloned() { ca } else {
                drop(inner);
                let ca = parse_ca(ca_cert_pem, ca_key_pem)?;
                let mut inner = self.inner.lock().unwrap();
                inner.cas.entry(ca_fp.to_string()).or_insert(ca).clone()
            }
        };

        let host_for_mint = host_lc.clone();
        let cfg = tokio::task::spawn_blocking(move || mint_leaf_server_config(&parsed_ca, &host_for_mint, is_ip))
            .await
            .map_err(|e| format!("leaf cert task join failed: {e}"))??;

        let mut inner = self.inner.lock().unwrap();
        inner.seq += 1;
        let seq = inner.seq;
        inner.entries.insert(cache_key, CachedCertEntry { server_config: cfg.clone(), expires_at: Instant::now() + self.ttl, seq });
        while inner.entries.len() > self.max_entries {
            let Some(oldest) = inner.entries.iter().min_by_key(|(_, e)| e.seq).map(|(k, _)| k.clone()) else { break };
            inner.entries.remove(&oldest);
        }
        Ok(cfg)
    }
}

fn touch_and_get_cached(inner: &mut CertCacheInner, cache_key: &(String, String)) -> Option<Arc<ServerConfig>> {
    let now = Instant::now();
    let expired = inner.entries.get(cache_key).is_some_and(|e| now >= e.expires_at);
    if expired { inner.entries.remove(cache_key); return None; }
    if !inner.entries.contains_key(cache_key) { return None; }
    inner.seq += 1;
    let seq = inner.seq;
    let entry = inner.entries.get_mut(cache_key).unwrap();
    entry.seq = seq;
    Some(entry.server_config.clone())
}

fn parse_ca(ca_cert_pem: &str, ca_key_pem: &str) -> Result<ParsedCa, String> {
    let mut reader = io::BufReader::new(ca_cert_pem.trim().as_bytes());
    let ca_cert = rustls_pemfile::certs(&mut reader).next()
        .ok_or_else(|| "no CERTIFICATE block in CA cert PEM".to_string())?
        .map_err(|e| format!("failed to parse CA cert PEM: {e}"))?;
    let ca_der = ca_cert.to_vec();
    let key_pair = parse_key_pair_pem(ca_key_pem)?;
    let issuer = Issuer::from_ca_cert_der(&CertificateDer::from(ca_der.as_slice()), key_pair)
        .map_err(|e| format!("failed to construct CA issuer: {e}"))?;
    Ok(ParsedCa { ca_der, issuer: Arc::new(issuer) })
}

fn parse_key_pair_pem(key_pem: &str) -> Result<KeyPair, String> {
    if let Ok(kp) = KeyPair::from_pem(key_pem.trim()) { return Ok(kp); }
    let mut reader = io::BufReader::new(key_pem.trim().as_bytes());
    while let Some(item) = rustls_pemfile::read_one(&mut reader).map_err(|e| format!("failed to parse CA private key PEM: {e}"))? {
        match item {
            rustls_pemfile::Item::Pkcs8Key(der) => return KeyPair::try_from(der.secret_pkcs8_der()).map_err(|e| format!("failed to parse PKCS#8 private key: {e}")),
            rustls_pemfile::Item::Sec1Key(der) => return KeyPair::try_from(wrap_sec1_p256_to_pkcs8(der.secret_sec1_der()).as_slice()).map_err(|e| format!("failed to parse SEC1 EC private key: {e}")),
            _ => {}
        }
    }
    Err("no supported private key found in PEM".into())
}

fn wrap_sec1_p256_to_pkcs8(sec1_der: &[u8]) -> Vec<u8> {
    const ALG_ID: &[u8] = &[0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    let push_tlv = |out: &mut Vec<u8>, tag: u8, body: &[u8]| {
        out.push(tag);
        if body.len() < 0x80 { out.push(body.len() as u8); }
        else if body.len() <= 0xff { out.extend_from_slice(&[0x81, body.len() as u8]); }
        else { out.extend_from_slice(&[0x82, (body.len() >> 8) as u8, (body.len() & 0xff) as u8]); }
        out.extend_from_slice(body);
    };
    let mut inner = Vec::with_capacity(3 + ALG_ID.len() + 4 + sec1_der.len());
    inner.extend_from_slice(&[0x02, 0x01, 0x00]);
    inner.extend_from_slice(ALG_ID);
    push_tlv(&mut inner, 0x04, sec1_der);
    let mut outer = Vec::with_capacity(4 + inner.len());
    push_tlv(&mut outer, 0x30, &inner);
    outer
}

fn mint_leaf_server_config(ca: &ParsedCa, host_lc: &str, is_ip: bool) -> Result<Arc<ServerConfig>, String> {
    let mut params = CertificateParams::default();
    params.subject_alt_names = vec![if is_ip {
        SanType::IpAddress(host_lc.parse().map_err(|_| format!("invalid IP SAN: {host_lc}"))?)
    } else {
        SanType::DnsName(host_lc.to_string().try_into().map_err(|e| format!("invalid DNS SAN {host_lc}: {e}"))?)
    }];
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, if host_lc.len() <= 64 { host_lc } else { "sbx-leaf" });
    params.distinguished_name = dn;
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature, KeyUsagePurpose::KeyEncipherment];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.use_authority_key_identifier_extension = true;
    params.key_identifier_method = KeyIdMethod::Sha256;
    let mut serial = random_bytes(15);
    serial[0] = (serial[0] & 0x7f) | 0x01;
    serial[14] |= 0x01;
    params.serial_number = Some(SerialNumber::from_slice(&serial));
    let now = OffsetDateTime::now_utc();
    params.not_before = now - TimeDuration::days(1);
    params.not_after = now + TimeDuration::days(30);

    let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|e| format!("leaf keygen failed: {e}"))?;
    let leaf_cert = params.signed_by(&leaf_key, ca.issuer.as_ref()).map_err(|e| format!("leaf cert sign failed: {e}"))?;
    let chain = vec![leaf_cert.der().clone(), CertificateDer::from(ca.ca_der.clone())];
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
    let mut server_cfg = ServerConfig::builder().with_no_client_auth().with_single_cert(chain, key_der)
        .map_err(|e| format!("rustls ServerConfig build failed: {e}"))?;
    server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(server_cfg))
}

pub fn ensure_egress_ca(ca_dir: &Path, cert_pem: Option<&str>, key_pem: Option<&str>) -> Result<(String, String), String> {
    mkdir_0700(ca_dir)?;
    if let (Some(c), Some(k)) = (cert_pem, key_pem) {
        if !c.trim().is_empty() && !k.trim().is_empty() { return Ok((format!("{}\n", c.trim()), format!("{}\n", k.trim()))); }
    }
    let (key_path, cert_path) = (ca_dir.join("egress-ca.key"), ca_dir.join("egress-ca.crt"));
    if !(key_path.exists() && cert_path.exists()) {
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "sbx-nitro cluster egress ca");
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        params.use_authority_key_identifier_extension = true;
        params.key_identifier_method = KeyIdMethod::Sha256;
        let now = OffsetDateTime::now_utc();
        params.not_before = now - TimeDuration::minutes(5);
        params.not_after = now + TimeDuration::days(3650);
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|e| format!("egress CA keygen failed: {e}"))?;
        let ca_cert = params.self_signed(&ca_key).map_err(|e| format!("egress CA self-sign failed: {e}"))?;
        create_private_file_sync(&cert_path, ca_cert.pem().as_bytes(), 0o644)?;
        create_private_file_sync(&key_path, ca_key.serialize_pem().as_bytes(), 0o600)?;
        log_line("node-proxy", &format!("generated cluster egress CA in {}", ca_dir.display()));
    }
    let c = fs::read_to_string(&cert_path).map_err(|e| format!("read {} failed: {e}", cert_path.display()))?;
    let k = fs::read_to_string(&key_path).map_err(|e| format!("read {} failed: {e}", key_path.display()))?;
    Ok((c, k))
}

fn take_slice<'a>(b: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    if b.len() < n { None } else { let (h, t) = b.split_at(n); *b = t; Some(h) }
}
fn take_u8_prefixed<'a>(b: &mut &'a [u8]) -> Option<&'a [u8]> {
    let n = *take_slice(b, 1)?.first()? as usize;
    take_slice(b, n)
}
fn take_u16_prefixed<'a>(b: &mut &'a [u8]) -> Option<&'a [u8]> {
    let h = take_slice(b, 2)?;
    take_slice(b, u16::from_be_bytes([h[0], h[1]]) as usize)
}

pub fn parse_tls_client_hello_sni(data: &[u8]) -> Option<Option<String>> {
    if data.len() < 5 { return None; }
    if data[0] != 0x16 { return Some(None); }
    let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    if rec_len == 0 || rec_len > 16_384 { return Some(None); }
    if data.len() < 5 + rec_len { return None; }
    let hs = data.get(5..5 + rec_len)?;
    if hs.len() < 4 || hs[0] != 0x01 { return Some(None); }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    let mut s = hs.get(4..(4 + hs_len).min(hs.len()))?;
    let Some(_) = (|| -> Option<()> { take_slice(&mut s, 34)?; take_u8_prefixed(&mut s)?; take_u16_prefixed(&mut s)?; take_u8_prefixed(&mut s)?; Some(()) })() else { return Some(None) };
    let Some(mut exts) = take_u16_prefixed(&mut s) else { return Some(None) };
    while let Some(hdr) = take_slice(&mut exts, 4) {
        let ext_type = u16::from_be_bytes([hdr[0], hdr[1]]);
        let Some(mut body) = take_slice(&mut exts, u16::from_be_bytes([hdr[2], hdr[3]]) as usize) else { return Some(None) };
        if ext_type == 0 {
            let Some(mut list) = take_u16_prefixed(&mut body) else { return Some(None) };
            while let Some(nt) = take_slice(&mut list, 1) {
                let Some(name_b) = take_u16_prefixed(&mut list) else { return Some(None) };
                if nt[0] == 0 {
                    return Some(std::str::from_utf8(name_b).ok().filter(|n| n.is_ascii()).map(|n| n.trim_end_matches('.').to_ascii_lowercase()));
                }
            }
            return Some(None);
        }
    }
    Some(None)
}

pub struct PrefixedStream { prefix: Vec<u8>, pos: usize, inner: TcpStream }

impl AsyncRead for PrefixedStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let avail = &self.prefix[self.pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> { Pin::new(&mut self.inner).poll_write(cx, buf) }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> { Pin::new(&mut self.inner).poll_flush(cx) }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> { Pin::new(&mut self.inner).poll_shutdown(cx) }
}

pub async fn peek_client_hello_sni(mut stream: TcpStream, timeout: Duration) -> Option<(Option<String>, PrefixedStream)> {
    let (mut buf, mut tmp, deadline) = (Vec::with_capacity(1024), [0u8; 4096], tokio::time::Instant::now() + timeout);
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline || buf.len() > 16_400 { return None; }
        match tokio::time::timeout(deadline - now, stream.read(&mut tmp)).await {
            Ok(Ok(n)) if n > 0 => {
                buf.extend_from_slice(&tmp[..n]);
                if let Some(sni) = parse_tls_client_hello_sni(&buf) { return Some((sni, PrefixedStream { prefix: buf, pos: 0, inner: stream })); }
            }
            _ => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::sha256_hex;
    use rustls::client::danger::ServerCertVerifier;
    use rustls::pki_types::ServerName;
    use rustls::RootCertStore;
    use std::process::Command;

    #[test]
    fn test_sni_host_san_validation() {
        assert!(is_valid_sni_host("s3.us-west-2.amazonaws.com"));
        for bad in ["a,DNS:github.com.amazonaws.com", "a\nDNS:github.com.amazonaws.com", "bad/CN=evil.amazonaws.com", "-bad.amazonaws.com", "bad..amazonaws.com", &format!("{}.amazonaws.com", "a".repeat(260))] {
            assert!(!is_valid_sni_host(bad), "should reject {bad:?}");
        }
    }

    #[test]
    fn test_client_hello_sni_parse() {
        let host = b"api.example.com";
        let mut sni_ext = ((3 + host.len()) as u16).to_be_bytes().to_vec();
        sni_ext.push(0);
        sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(host);
        let mut exts = 0u16.to_be_bytes().to_vec();
        exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext);
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0x11u8; 32]);
        body.push(0);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01, 1, 0]);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        let bl = body.len();
        let mut hs = vec![0x01, ((bl >> 16) & 0xff) as u8, ((bl >> 8) & 0xff) as u8, (bl & 0xff) as u8];
        hs.extend_from_slice(&body);
        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        assert_eq!(parse_tls_client_hello_sni(&rec[..3]), None);
        assert_eq!(parse_tls_client_hello_sni(&rec), Some(Some("api.example.com".into())));
    }

    #[tokio::test]
    async fn test_mint_leaf_from_openssl_sha1_ca_and_verify_webpki() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!("sbx-cert-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let (key_path, cert_path) = (dir.join("ca.key"), dir.join("ca.crt"));
        let status = Command::new("openssl").args([
            "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
            "-keyout", key_path.to_str().unwrap(), "-out", cert_path.to_str().unwrap(), "-days", "30", "-subj", "/CN=test-ca-sha1",
            "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0", "-addext", "keyUsage=critical,keyCertSign",
            "-addext", "subjectKeyIdentifier=hash", "-addext", "authorityKeyIdentifier=keyid:always,issuer",
        ]).output();
        let (ca_cert_pem, ca_key_pem) = match status {
            Ok(out) if out.status.success() => (fs::read_to_string(&cert_path).unwrap(), fs::read_to_string(&key_path).unwrap()),
            _ => ensure_egress_ca(&dir, None, None).unwrap(),
        };
        let ca_fp = sha256_hex(ca_cert_pem.trim().as_bytes());
        let cm = CertManager::new(&dir).unwrap();
        assert!(cm.get_server_config(&ca_fp, &ca_cert_pem, &ca_key_pem, "a,DNS:evil.com").await.is_err());
        let ca = parse_ca(&ca_cert_pem, &ca_key_pem).unwrap();
        let host = "s3.us-west-2.amazonaws.com";
        let _ = cm.get_server_config(&ca_fp, &ca_cert_pem, &ca_key_pem, host).await.expect("mint leaf");
        assert_eq!(fs::read_dir(dir.join("leaves")).unwrap().count(), 0);

        let mut params = CertificateParams::new(vec![host.to_string()]).unwrap();
        params.is_ca = IsCa::ExplicitNoCa;
        params.use_authority_key_identifier_extension = true;
        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let leaf_cert = params.signed_by(&leaf_key, ca.issuer.as_ref()).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(ca.ca_der.clone())).unwrap();
        let verifier = rustls::client::WebPkiServerVerifier::builder(Arc::new(roots)).build().unwrap();
        verifier.verify_server_cert(leaf_cert.der(), &[], &ServerName::try_from(host).unwrap(), &[], rustls::pki_types::UnixTime::now())
            .expect("webpki verify leaf signed by OpenSSL SHA-1 CA");
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_inflight_guard_cleans_up_on_success_error_and_concurrency() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!("sbx-inflight-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let (ca_cert_pem, ca_key_pem) = ensure_egress_ca(&dir, None, None).unwrap();
        let ca_fp = sha256_hex(ca_cert_pem.trim().as_bytes());
        let cm = CertManager::new(&dir).unwrap();

        assert!(cm.get_server_config(&ca_fp, "bad-pem", "bad-key", "err.example.com").await.is_err());
        assert!(cm.inner.lock().unwrap().inflight.is_empty(), "inflight leaked after error");

        let cfg = cm.get_server_config(&ca_fp, &ca_cert_pem, &ca_key_pem, "one.example.com").await.unwrap();
        assert!(cm.inner.lock().unwrap().inflight.is_empty(), "inflight leaked after success");
        drop(cfg);

        let (r1, r2) = tokio::join!(
            cm.get_server_config(&ca_fp, &ca_cert_pem, &ca_key_pem, "race.example.com"),
            cm.get_server_config(&ca_fp, &ca_cert_pem, &ca_key_pem, "race.example.com"),
        );
        assert!(Arc::ptr_eq(&r1.unwrap(), &r2.unwrap()));
        assert!(cm.inner.lock().unwrap().inflight.is_empty(), "inflight leaked after concurrent join");
        let _ = fs::remove_dir_all(&dir);
    }
}
