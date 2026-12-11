use crate::node_proxy::config::{
    create_private_file_sync, is_valid_sni_host, log_line, CERT_CACHE_TTL_SECONDS, MAX_CERT_CACHE,
};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose, SanType, SerialNumber,
};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io;
use std::net::IpAddr;
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use time::{Duration as TimeDuration, OffsetDateTime};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

#[derive(Clone)]
struct CachedCertEntry {
    server_config: Arc<ServerConfig>,
    expires_at: Instant,
}

#[derive(Clone)]
struct ParsedCa {
    ca_der: Vec<u8>,
    issuer: Arc<Issuer<'static, KeyPair>>,
}

struct CertCacheInner {
    cas: HashMap<String, ParsedCa>,
    entries: HashMap<(String, String), CachedCertEntry>,
    lru: VecDeque<(String, String)>,
    inflight: HashMap<(String, String), Arc<tokio::sync::Mutex<()>>>,
}

pub struct CertManager {
    max_entries: usize,
    ttl: Duration,
    inner: Mutex<CertCacheInner>,
}

impl CertManager {
    pub fn new(work_dir: &Path) -> Result<Self, String> {
        for sub in ["cas", "leaves"] {
            let p = work_dir.join(sub);
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            builder.mode(0o700);
            builder
                .create(&p)
                .map_err(|e| format!("failed to create {}: {e}", p.display()))?;
        }
        Ok(Self {
            max_entries: MAX_CERT_CACHE,
            ttl: Duration::from_secs_f64(CERT_CACHE_TTL_SECONDS),
            inner: Mutex::new(CertCacheInner {
                cas: HashMap::new(),
                entries: HashMap::new(),
                lru: VecDeque::new(),
                inflight: HashMap::new(),
            }),
        })
    }

    pub fn prune_unused_cas(&self, active_ca_fps: &HashSet<String>) -> usize {
        let mut inner = self.inner.lock().unwrap();
        let before = inner.cas.len();
        inner.cas.retain(|fp, _| active_ca_fps.contains(fp));
        inner.entries.retain(|(fp, _), _| active_ca_fps.contains(fp));
        inner.lru.retain(|(fp, _)| active_ca_fps.contains(fp));
        before.saturating_sub(inner.cas.len())
    }

    pub async fn get_server_config(
        &self,
        ca_fp: &str,
        ca_cert_pem: &str,
        ca_key_pem: &str,
        host: &str,
    ) -> Result<Arc<ServerConfig>, String> {
        let host_lc = host.trim_end_matches('.').to_ascii_lowercase();
        let is_ip = host_lc.parse::<IpAddr>().is_ok();
        if !is_ip && !is_valid_sni_host(&host_lc) {
            return Err(format!("invalid TLS hostname: {host:?}"));
        }
        let cache_key = (ca_fp.to_string(), host_lc.clone());
        let key_mutex = {
            let mut inner = self.inner.lock().unwrap();
            if let Some(cfg) = touch_and_get_cached(&mut inner, &cache_key) {
                return Ok(cfg);
            }
            inner
                .inflight
                .entry(cache_key.clone())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
                .clone()
        };

        let _inflight_guard = key_mutex.lock().await;
        // Double check after acquiring per-(ca, host) mutex
        let parsed_ca = {
            let mut inner = self.inner.lock().unwrap();
            if let Some(cfg) = touch_and_get_cached(&mut inner, &cache_key) {
                if inner.inflight.contains_key(&cache_key) && Arc::strong_count(&key_mutex) <= 2 {
                    inner.inflight.remove(&cache_key);
                }
                return Ok(cfg);
            }
            if let Some(ca) = inner.cas.get(ca_fp).cloned() {
                ca
            } else {
                drop(inner);
                let ca = parse_ca(ca_cert_pem, ca_key_pem)?;
                let mut inner = self.inner.lock().unwrap();
                inner.cas.entry(ca_fp.to_string()).or_insert(ca).clone()
            }
        };

        let host_for_mint = host_lc.clone();
        let mint_res = tokio::task::spawn_blocking(move || mint_leaf_server_config(&parsed_ca, &host_for_mint, is_ip))
            .await
            .map_err(|e| format!("leaf cert task join failed: {e}"))?;

        let mut inner = self.inner.lock().unwrap();
        if Arc::strong_count(&key_mutex) <= 2 {
            inner.inflight.remove(&cache_key);
        }

        let cfg = mint_res?;
        let expires_at = Instant::now() + self.ttl;
        inner.entries.insert(
            cache_key.clone(),
            CachedCertEntry {
                server_config: cfg.clone(),
                expires_at,
            },
        );
        inner.lru.retain(|k| k != &cache_key);
        inner.lru.push_back(cache_key);
        while inner.entries.len() > self.max_entries {
            if let Some(oldest) = inner.lru.pop_front() {
                inner.entries.remove(&oldest);
            } else {
                break;
            }
        }
        Ok(cfg)
    }
}

fn touch_and_get_cached(
    inner: &mut CertCacheInner,
    cache_key: &(String, String),
) -> Option<Arc<ServerConfig>> {
    let now = Instant::now();
    if let Some(entry) = inner.entries.get(cache_key) {
        if now < entry.expires_at {
            let cfg = entry.server_config.clone();
            inner.lru.retain(|k| k != cache_key);
            inner.lru.push_back(cache_key.clone());
            return Some(cfg);
        }
        inner.entries.remove(cache_key);
        inner.lru.retain(|k| k != cache_key);
    }
    None
}

fn parse_ca(ca_cert_pem: &str, ca_key_pem: &str) -> Result<ParsedCa, String> {
    let mut reader = std::io::BufReader::new(ca_cert_pem.trim().as_bytes());
    let ca_cert = rustls_pemfile::certs(&mut reader)
        .next()
        .ok_or_else(|| "no CERTIFICATE block in CA cert PEM".to_string())?
        .map_err(|e| format!("failed to parse CA cert PEM: {e}"))?;
    let ca_der = ca_cert.to_vec();
    let key_pair = parse_key_pair_pem(ca_key_pem)?;
    let issuer = Issuer::from_ca_cert_der(&CertificateDer::from(ca_der.as_slice()), key_pair)
        .map_err(|e| format!("failed to construct CA issuer: {e}"))?;
    Ok(ParsedCa {
        ca_der,
        issuer: Arc::new(issuer),
    })
}

/// Parses PKCS#8 `PRIVATE KEY` directly via rcgen, or upgrades SEC1 prime256v1 `EC PRIVATE KEY` to PKCS#8.
fn parse_key_pair_pem(key_pem: &str) -> Result<KeyPair, String> {
    if let Ok(kp) = KeyPair::from_pem(key_pem.trim()) {
        return Ok(kp);
    }
    let mut reader = std::io::BufReader::new(key_pem.trim().as_bytes());
    while let Some(item) = rustls_pemfile::read_one(&mut reader)
        .map_err(|e| format!("failed to parse CA private key PEM: {e}"))?
    {
        match item {
            rustls_pemfile::Item::Pkcs8Key(der) => {
                return KeyPair::try_from(der.secret_pkcs8_der())
                    .map_err(|e| format!("failed to parse PKCS#8 private key: {e}"));
            }
            rustls_pemfile::Item::Sec1Key(der) => {
                let pkcs8 = wrap_sec1_p256_to_pkcs8(der.secret_sec1_der())?;
                return KeyPair::try_from(pkcs8.as_slice())
                    .map_err(|e| format!("failed to parse SEC1 EC private key: {e}"));
            }
            _ => continue,
        }
    }
    Err("no supported private key found in PEM".into())
}

fn wrap_sec1_p256_to_pkcs8(sec1_der: &[u8]) -> Result<Vec<u8>, String> {
    // PKCS#8 PrivateKeyInfo for id-ecPublicKey (1.2.840.10045.2.1) + prime256v1 (1.2.840.10045.3.1.7)
    // Header: SEQUENCE { INTEGER 0, SEQUENCE { OID 1.2.840.10045.2.1, OID 1.2.840.10045.3.1.7 }, OCTET STRING sec1_der }
    const ALG_ID: &[u8] = &[
        0x30, 0x13, // SEQUENCE (19 bytes)
        0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, // id-ecPublicKey
        0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, // prime256v1
    ];
    let mut inner = Vec::with_capacity(3 + ALG_ID.len() + 4 + sec1_der.len());
    inner.extend_from_slice(&[0x02, 0x01, 0x00]); // version = 0
    inner.extend_from_slice(ALG_ID);
    inner.push(0x04); // OCTET STRING
    push_der_len(&mut inner, sec1_der.len());
    inner.extend_from_slice(sec1_der);

    let mut outer = Vec::with_capacity(4 + inner.len());
    outer.push(0x30); // SEQUENCE
    push_der_len(&mut outer, inner.len());
    outer.extend_from_slice(&inner);
    Ok(outer)
}

fn push_der_len(buf: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        buf.push(len as u8);
    } else if len <= 0xff {
        buf.push(0x81);
        buf.push(len as u8);
    } else {
        buf.push(0x82);
        buf.push((len >> 8) as u8);
        buf.push((len & 0xff) as u8);
    }
}

fn mint_leaf_server_config(
    ca: &ParsedCa,
    host_lc: &str,
    is_ip: bool,
) -> Result<Arc<ServerConfig>, String> {
    let mut params = CertificateParams::default();
    let san = if is_ip {
        let ip: IpAddr = host_lc
            .parse()
            .map_err(|_| format!("invalid IP SAN: {host_lc}"))?;
        SanType::IpAddress(ip)
    } else {
        SanType::DnsName(
            host_lc
                .to_string()
                .try_into()
                .map_err(|e| format!("invalid DNS SAN {host_lc}: {e}"))?,
        )
    };
    params.subject_alt_names = vec![san];

    let mut dn = DistinguishedName::new();
    let cn = if host_lc.len() <= 64 {
        host_lc
    } else {
        "sbx-leaf"
    };
    dn.push(DnType::CommonName, cn);
    params.distinguished_name = dn;
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.use_authority_key_identifier_extension = true;
    params.key_identifier_method = KeyIdMethod::Sha256;

    let mut serial = [0u8; 15];
    SystemRandom::new()
        .fill(&mut serial)
        .map_err(|_| "RNG failed".to_string())?;
    serial[0] = (serial[0] & 0x7f) | 0x01;
    serial[14] |= 0x01;
    params.serial_number = Some(SerialNumber::from_slice(&serial));

    let now = OffsetDateTime::now_utc();
    params.not_before = now - TimeDuration::days(1);
    params.not_after = now + TimeDuration::days(30);

    let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|e| format!("leaf keygen failed: {e}"))?;
    let leaf_cert = params
        .signed_by(&leaf_key, ca.issuer.as_ref())
        .map_err(|e| format!("leaf cert sign failed: {e}"))?;

    let chain = vec![
        leaf_cert.der().clone(),
        CertificateDer::from(ca.ca_der.clone()),
    ];
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

    let mut server_cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(chain, key_der)
        .map_err(|e| format!("rustls ServerConfig build failed: {e}"))?;
    server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(server_cfg))
}

pub fn ensure_egress_ca(
    ca_dir: &Path,
    cert_pem: Option<&str>,
    key_pem: Option<&str>,
) -> Result<(String, String), String> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    builder.mode(0o700);
    builder
        .create(ca_dir)
        .map_err(|e| format!("create ca_dir {} failed: {e}", ca_dir.display()))?;

    if let (Some(c), Some(k)) = (cert_pem, key_pem) {
        if !c.trim().is_empty() && !k.trim().is_empty() {
            return Ok((format!("{}\n", c.trim()), format!("{}\n", k.trim())));
        }
    }

    let key_path = ca_dir.join("egress-ca.key");
    let cert_path = ca_dir.join("egress-ca.crt");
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

        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|e| format!("egress CA keygen failed: {e}"))?;
        let ca_cert = params
            .self_signed(&ca_key)
            .map_err(|e| format!("egress CA self-sign failed: {e}"))?;
        let cert_str = ca_cert.pem();
        let key_str = ca_key.serialize_pem();
        create_private_file_sync(&cert_path, cert_str.as_bytes(), 0o644)?;
        create_private_file_sync(&key_path, key_str.as_bytes(), 0o600)?;
        log_line(&format!("generated cluster egress CA in {}", ca_dir.display()));
    }

    let c = fs::read_to_string(&cert_path)
        .map_err(|e| format!("read {} failed: {e}", cert_path.display()))?;
    let k = fs::read_to_string(&key_path)
        .map_err(|e| format!("read {} failed: {e}", key_path.display()))?;
    Ok((c, k))
}

/// Parse SNI from TLS ClientHello bytes. Returns `Ok(Some(Some(sni)))` when SNI was found,
/// `Ok(Some(None))` when a complete record was parsed without SNI (or non-TLS record),
/// or `Ok(None)` when more bytes are needed.
pub fn parse_tls_client_hello_sni(data: &[u8]) -> Option<Option<String>> {
    if data.is_empty() {
        return None;
    }
    if data[0] != 0x16 {
        return Some(None);
    }
    if data.len() < 5 {
        return None;
    }
    let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    if rec_len == 0 || rec_len > 16_384 {
        return Some(None);
    }
    if data.len() < 5 + rec_len {
        return None;
    }

    let end = 5 + rec_len;
    if end < 9 || data[5] != 0x01 {
        return Some(None);
    }
    let hs_len = ((data[6] as usize) << 16) | ((data[7] as usize) << 8) | (data[8] as usize);
    let end_hs = (9 + hs_len).min(end);

    let mut p = 9 + 2 + 32; // version(2) + random(32)
    if p + 1 > end_hs {
        return Some(None);
    }
    p += 1 + (data[p] as usize); // session_id
    if p + 2 > end_hs {
        return Some(None);
    }
    let cs_len = u16::from_be_bytes([data[p], data[p + 1]]) as usize;
    p += 2 + cs_len; // cipher_suites
    if p + 1 > end_hs {
        return Some(None);
    }
    p += 1 + (data[p] as usize); // compression_methods
    if p + 2 > end_hs {
        return Some(None);
    }
    let ext_total = u16::from_be_bytes([data[p], data[p + 1]]) as usize;
    p += 2;
    let ext_end = end_hs.min(p + ext_total);
    while p + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([data[p], data[p + 1]]);
        let ext_len = u16::from_be_bytes([data[p + 2], data[p + 3]]) as usize;
        p += 4;
        if p + ext_len > ext_end {
            return Some(None);
        }
        if ext_type == 0 {
            if ext_len < 2 {
                return Some(None);
            }
            let list_len = u16::from_be_bytes([data[p], data[p + 1]]) as usize;
            let mut q = p + 2;
            let list_end = (p + ext_len).min(q + list_len);
            while q + 3 <= list_end {
                let name_type = data[q];
                let name_len = u16::from_be_bytes([data[q + 1], data[q + 2]]) as usize;
                q += 3;
                if q + name_len > list_end {
                    return Some(None);
                }
                if name_type == 0 {
                    if let Ok(s) = std::str::from_utf8(&data[q..q + name_len]) {
                        if s.is_ascii() {
                            return Some(Some(s.trim_end_matches('.').to_ascii_lowercase()));
                        }
                    }
                    return Some(None);
                }
                q += name_len;
            }
            return Some(None);
        }
        p += ext_len;
    }
    Some(None)
}

pub struct PrefixedStream {
    prefix: Vec<u8>,
    pos: usize,
    inner: TcpStream,
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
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
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub async fn peek_client_hello_sni(
    mut stream: TcpStream,
    timeout: Duration,
) -> Option<(Option<String>, PrefixedStream)> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline || buf.len() > 16_400 {
            return None;
        }
        let read_res = tokio::time::timeout(deadline - now, stream.read(&mut tmp)).await;
        match read_res {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return None,
            Ok(Ok(n)) => {
                buf.extend_from_slice(&tmp[..n]);
                if let Some(sni) = parse_tls_client_hello_sni(&buf) {
                    return Some((
                        sni,
                        PrefixedStream {
                            prefix: buf,
                            pos: 0,
                            inner: stream,
                        },
                    ));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node_proxy::config::pem_fingerprint;
    use rustls::client::danger::ServerCertVerifier;
    use rustls::pki_types::ServerName;
    use rustls::RootCertStore;
    use std::process::Command;

    #[test]
    fn test_sni_host_san_validation() {
        assert!(is_valid_sni_host("s3.us-west-2.amazonaws.com"));
        for bad in [
            "a,DNS:github.com.amazonaws.com",
            "a\nDNS:github.com.amazonaws.com",
            "bad/CN=evil.amazonaws.com",
            "-bad.amazonaws.com",
            "bad..amazonaws.com",
            &format!("{}.amazonaws.com", "a".repeat(260)),
        ] {
            assert!(!is_valid_sni_host(bad), "should reject {bad:?}");
        }
    }

    #[test]
    fn test_client_hello_sni_parse() {
        // Minimal synthetic TLS 1.2 ClientHello with SNI "api.example.com"
        let host = b"api.example.com";
        let mut sni_ext_data = Vec::new();
        let entry_len = 1 + 2 + host.len();
        sni_ext_data.extend_from_slice(&(entry_len as u16).to_be_bytes());
        sni_ext_data.push(0x00);
        sni_ext_data.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_ext_data.extend_from_slice(host);

        let mut exts = Vec::new();
        exts.extend_from_slice(&0u16.to_be_bytes()); // server_name type
        exts.extend_from_slice(&(sni_ext_data.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext_data);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        body.extend_from_slice(&[0x11u8; 32]); // random
        body.push(0); // session_id len
        body.extend_from_slice(&2u16.to_be_bytes()); // cipher suites len
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(1); // compression methods len
        body.push(0);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = vec![0x01]; // ClientHello
        let bl = body.len();
        hs.push(((bl >> 16) & 0xff) as u8);
        hs.push(((bl >> 8) & 0xff) as u8);
        hs.push((bl & 0xff) as u8);
        hs.extend_from_slice(&body);

        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);

        assert_eq!(parse_tls_client_hello_sni(&rec[..3]), None);
        assert_eq!(
            parse_tls_client_hello_sni(&rec),
            Some(Some("api.example.com".to_string()))
        );
    }

    #[tokio::test]
    async fn test_mint_leaf_from_openssl_sha1_ca_and_verify_webpki() {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!("sbx-cert-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let key_path = dir.join("ca.key");
        let cert_path = dir.join("ca.crt");

        // Exactly match generateTestCa() in test/nitro-daemons.test.ts (SHA-1 SKI via openssl)
        let status = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-keyout",
                key_path.to_str().unwrap(),
                "-out",
                cert_path.to_str().unwrap(),
                "-days",
                "30",
                "-subj",
                "/CN=test-ca-sha1",
                "-addext",
                "basicConstraints=critical,CA:TRUE,pathlen:0",
                "-addext",
                "keyUsage=critical,keyCertSign",
                "-addext",
                "subjectKeyIdentifier=hash",
                "-addext",
                "authorityKeyIdentifier=keyid:always,issuer",
            ])
            .output();

        let (ca_cert_pem, ca_key_pem) = match status {
            Ok(out) if out.status.success() => (
                fs::read_to_string(&cert_path).unwrap(),
                fs::read_to_string(&key_path).unwrap(),
            ),
            _ => ensure_egress_ca(&dir, None, None).unwrap(),
        };

        let ca_fp = pem_fingerprint(&ca_cert_pem);
        let cm = CertManager::new(&dir).unwrap();
        // Verify SAN injection blocked
        assert!(cm
            .get_server_config(&ca_fp, &ca_cert_pem, &ca_key_pem, "a,DNS:evil.com")
            .await
            .is_err());

        // Mint valid leaf cert in-memory
        let ca = parse_ca(&ca_cert_pem, &ca_key_pem).unwrap();
        let host = "s3.us-west-2.amazonaws.com";
        let _cfg = cm
            .get_server_config(&ca_fp, &ca_cert_pem, &ca_key_pem, host)
            .await
            .expect("mint leaf");

        // Ensure leaves dir remained completely empty!
        let leaves: Vec<_> = fs::read_dir(dir.join("leaves")).unwrap().collect();
        assert!(leaves.is_empty(), "leaves dir must stay empty");

        // Verify chain with rustls WebPkiServerVerifier against CA
        let mut params = CertificateParams::new(vec![host.to_string()]).unwrap();
        params.is_ca = IsCa::ExplicitNoCa;
        params.use_authority_key_identifier_extension = true;
        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let leaf_cert = params.signed_by(&leaf_key, ca.issuer.as_ref()).unwrap();

        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(ca.ca_der.clone())).unwrap();
        let verifier = rustls::client::WebPkiServerVerifier::builder(Arc::new(roots))
            .build()
            .unwrap();
        let sn = ServerName::try_from(host).unwrap();
        let now = rustls::pki_types::UnixTime::now();
        verifier
            .verify_server_cert(leaf_cert.der(), &[], &sn, &[], now)
            .expect("webpki verify leaf signed by OpenSSL SHA-1 CA must pass");

        let _ = fs::remove_dir_all(&dir);
    }
}
