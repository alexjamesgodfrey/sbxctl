pub mod checkpoint;
pub mod http;
pub mod k8s_watch;
pub mod sigv4;

use aws_lc_rs::{hmac, rand::{SecureRandom, SystemRandom}};
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::future::Future;
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener as StdTcpListener};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use time::OffsetDateTime;
use tokio::net::TcpListener;

pub fn hex_lower(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if b.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(b.len() / 2);
    for pair in b.chunks_exact(2) {
        let hi = (pair[0] as char).to_digit(16)? as u8;
        let lo = (pair[1] as char).to_digit(16)? as u8;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

pub fn ct_eq_str(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

pub fn non_empty_trim(opt: Option<&str>) -> Option<String> {
    opt.map(str::trim).filter(|s| !s.is_empty()).map(str::to_string)
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex_lower(&Sha256::digest(data))
}

pub fn hmac_sha256_bytes(key: &[u8], data: &[u8]) -> [u8; 32] {
    let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), data);
    tag.as_ref().try_into().expect("HMAC-SHA256 is 32 bytes")
}

pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    SystemRandom::new().fill(&mut buf).expect("system CSPRNG failure");
    buf
}

pub fn random_hex(num_bytes: usize) -> String {
    hex_lower(&random_bytes(num_bytes))
}

pub fn now_unix_secs() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

pub fn utc_timestamp_now() -> String {
    let dt = OffsetDateTime::now_utc();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        dt.year(),
        dt.month() as u8,
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    )
}

pub fn log_line(prefix: &str, msg: &str) {
    if prefix.is_empty() {
        println!("{} {msg}", utc_timestamp_now());
    } else {
        println!("{} [{prefix}] {msg}", utc_timestamp_now());
    }
    let _ = std::io::stdout().flush();
}

pub fn load_json_config<T: DeserializeOwned>(path: &str) -> Result<T, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("failed to read config {path}: {e}"))?;
    serde_json::from_str(&raw).map_err(|e| format!("invalid JSON config {path}: {e}"))
}

pub fn load_secret_text(val: Option<&str>, file: Option<&str>) -> Option<String> {
    non_empty_trim(val).or_else(|| {
        let p = non_empty_trim(file)?;
        non_empty_trim(fs::read_to_string(p).ok().as_deref())
    })
}

pub fn load_hmac_key(val: Option<&str>, file: Option<&str>) -> Result<Vec<u8>, String> {
    if let Some(s) = non_empty_trim(val) {
        return Ok(s.into_bytes());
    }
    if let Some(p) = non_empty_trim(file) {
        let raw = fs::read_to_string(&p).map_err(|e| format!("failed to read key file {p}: {e}"))?;
        if let Some(trimmed) = non_empty_trim(Some(&raw)) {
            return Ok(trimmed.into_bytes());
        }
    }
    Err("hmac_key or hmac_key_file is required".to_string())
}

pub fn normalize_ip(raw: &str) -> String {
    let s = raw.trim();
    if s.is_empty() {
        return String::new();
    }
    match s.parse::<IpAddr>() {
        Ok(IpAddr::V6(v6)) => v6.to_ipv4_mapped().map(|v4| v4.to_string()).unwrap_or_else(|| v6.to_string()),
        Ok(IpAddr::V4(v4)) => v4.to_string(),
        Err(_) => s.to_string(),
    }
}

pub fn is_rfc1918_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 192 && o[1] == 168)
}

pub fn is_rfc1918_or_cgnat(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    is_rfc1918_ipv4(ip) || (o[0] == 100 && (64..=127).contains(&o[1]))
}

pub fn is_http_token_byte(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
            | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z'
    )
}

pub fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(is_http_token_byte)
}

pub fn mkdir_0700(path: &Path) -> Result<(), String> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|e| format!("failed to create {}: {e}", path.display()))
}

pub fn open_tmp_file_0600(path: &Path, create_new: bool) -> io::Result<fs::File> {
    let mut opts = OpenOptions::new();
    opts.write(true).mode(0o600);
    if create_new {
        opts.create_new(true);
    } else {
        opts.create(true).truncate(true);
    }
    opts.open(path)
}

pub fn atomic_write_file(path: &Path, content: &[u8], durable: bool, dir_0700: bool) -> io::Result<()> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    if dir_0700 {
        fs::DirBuilder::new().recursive(true).mode(0o700).create(parent)?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    } else {
        fs::create_dir_all(parent)?;
    }
    let base = path.file_name().and_then(|n| n.to_str()).unwrap_or("tmp");
    let tmp = parent.join(format!(".{base}.tmp.{}.{}", std::process::id(), random_hex(4)));
    let res = (|| -> io::Result<()> {
        let mut f = open_tmp_file_0600(&tmp, true)?;
        f.write_all(content)?;
        if durable {
            f.sync_all()?;
        }
        drop(f);
        fs::rename(&tmp, path)?;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

pub fn mtime_ns(meta: &fs::Metadata) -> u128 {
    ((meta.mtime() as i128) * 1_000_000_000 + meta.mtime_nsec() as i128).max(0) as u128
}

pub fn create_private_file_sync(path: &Path, content: &[u8], mode: u32) -> Result<(), String> {
    let mut f = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| format!("open {} failed: {e}", path.display()))?;
    f.write_all(content).map_err(|e| format!("write {} failed: {e}", path.display()))
}

pub fn write_ready_file(path: &Path, content: &[u8]) -> Result<(), String> {
    atomic_write_file(path, content, false, false).map_err(|e| format!("write ready_file {} failed: {e}", path.display()))
}

pub fn run_tokio<F: Future<Output = Result<(), String>>>(thread_name: &str, fut: F) -> Result<(), String> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name(thread_name)
        .build()
        .map_err(|e| format!("failed to start tokio runtime: {e}"))?
        .block_on(fut)
}

pub fn bind_tcp_listener(host: &str, port: u16) -> Result<(TcpListener, SocketAddr), String> {
    let clean_ip = host.trim_matches(|c| c == '[' || c == ']');
    let addr: SocketAddr = clean_ip
        .parse::<IpAddr>()
        .map(|ip| SocketAddr::new(ip, port))
        .or_else(|_| format!("{host}:{port}").parse())
        .map_err(|e| format!("invalid bind address {host}:{port}: {e}"))?;
    let std_sock = if port > 0 {
        let domain = if addr.is_ipv6() { socket2::Domain::IPV6 } else { socket2::Domain::IPV4 };
        let sock = socket2::Socket::new(domain, socket2::Type::STREAM, None)
            .map_err(|e| format!("socket({addr}) failed: {e}"))?;
        let _ = sock.set_reuse_address(true);
        sock.bind(&addr.into()).map_err(|e| format!("bind({addr}) failed: {e}"))?;
        sock.listen(1024).map_err(|e| format!("listen({addr}) failed: {e}"))?;
        StdTcpListener::from(sock)
    } else {
        StdTcpListener::bind(addr).map_err(|e| format!("bind({addr}) failed: {e}"))?
    };
    std_sock.set_nonblocking(true).map_err(|e| format!("set_nonblocking failed: {e}"))?;
    let listener = TcpListener::from_std(std_sock).map_err(|e| format!("TcpListener failed: {e}"))?;
    let local = listener.local_addr().map_err(|e| format!("local_addr failed: {e}"))?;
    Ok((listener, local))
}
