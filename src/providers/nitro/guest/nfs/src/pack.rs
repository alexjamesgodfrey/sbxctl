//! Multi-threaded single-pass streaming RAFS v6 packer (`sbx-nfs pack`).
//!
//! Streams file data batches and chunks straight into `--output` (or `-` for stdout)
//! while parallel worker threads compress chunks with LZ4-block or Zstd-1, then
//! appends `blob.meta`, `image.boot`, and `rafs.blob.toc` at EOF with zero temp files.

use crate::fetcher::write_atomic;
use crate::rafs::{
    is_boot_hot_rel, round_up, CompAlgo, BATCH_CTX_SIZE, BLOB_CCT_HEADER_SIZE, BLOB_CCT_MAGIC,
    BLOB_FEATURE_BATCH, BLOB_FEATURE_CHUNK_INFO_V2, CHUNK_V2_FLAG_BATCH,
    CHUNK_V2_FLAG_COMPRESSED, EROFS_EXT_SUPER_BLOCK_SIZE, EROFS_INODE_CHUNK_BASED,
    EROFS_INODE_FLAT_INLINE, EROFS_INODE_FLAT_PLAIN, EROFS_INODE_LAYOUT_EXTENDED,
    EROFS_SUPER_BLOCK_SIZE, EROFS_SUPER_MAGIC_V1, EROFS_SUPER_OFFSET, RAFS_V6_BLOB_ENTRY_SIZE,
    RAFS_V6_CHUNK_ADDR_SIZE, RAFS_V6_DIRENT_SIZE,
};
use crate::toc::{TOC_ENTRY_SIZE, TOC_FLAG_NONE, TOC_FLAG_ZSTD};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, IoSlice, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const BLOCK_SIZE: usize = 4096;
const SMALL_FILE_PACK_BYTES: u64 = 65_536;
const BOOT_HOT_MAX_TOTAL_BYTES: u64 = 8 * 1024 * 1024;
const STREAM_BUF_BYTES: usize = 256 * 1024;
const HTTP_CHUNK_BUF_BYTES: usize = 2 * 1024 * 1024;

const BLOB_FEATURE_ALIGNED: u32 = 0x0001;
const BLOB_FEATURE_CAP_TOC: u32 = 0x0002;
const BLOB_FEATURE_INLINED_FS_META: u32 = 0x0020;
const BLOB_FEATURE_RAFS_V6_BASE: u32 = 0x7000_0000;

const EROFS_FEATURE_COMPAT_MTIME: u32 = 0x4000_0000;
const EROFS_FEATURE_INCOMPAT_CHUNKED_FILE: u32 = 0x0004;
const EROFS_FEATURE_INCOMPAT_DEVICE_TABLE: u32 = 0x0008;

const THROWAWAY_PRUNE_DIRS: &[&[u8]] = &[
    b"tmp",
    b"var/tmp",
    b"var/cache/apt/archives/partial",
    b"var/lib/apt/lists",
    b"var/log/journal",
];

const EXCLUDED_XATTR_NAMES: &[&[u8]] = &[
    b"security.selinux",
    b"trusted.overlay.origin",
    b"trusted.overlay.impure",
    b"trusted.overlay.nlink",
    b"trusted.overlay.upper",
    b"system.posix_acl_access",
    b"system.posix_acl_default",
];

#[derive(Debug)]
pub struct PackError {
    pub exit_code: i32,
    pub message: String,
}

impl PackError {
    fn err(exit_code: i32, message: impl Into<String>) -> Self {
        Self { exit_code, message: message.into() }
    }
}

impl std::fmt::Display for PackError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl From<String> for PackError {
    fn from(message: String) -> Self {
        Self::err(1, message)
    }
}

pub struct PackArgs {
    pub src: String,
    pub base_dir: String,
    pub opaque_xattr: String,
    pub whiteout_xattr: String,
    pub output: String,
    pub prefix: String,
    pub compressor: CompAlgo,
    pub chunk_size: u32,
    pub batch_size: u32,
    pub threads: usize,
    pub exclude_throwaway: bool,
    pub live: bool,
    pub meta_out: String,
    pub upload_url: String,
    pub token_file: String,
    pub snap_id: String,
    pub local_keys_file: String,
    pub compression_label: String,
}

impl Default for PackArgs {
    fn default() -> Self {
        Self {
            src: String::new(),
            base_dir: String::new(),
            opaque_xattr: String::from("trusted.overlay.opaque"),
            whiteout_xattr: String::new(),
            output: String::new(),
            prefix: String::new(),
            compressor: CompAlgo::Lz4Block,
            chunk_size: 131_072,
            batch_size: 131_072,
            threads: 0,
            exclude_throwaway: false,
            live: false,
            meta_out: String::new(),
            upload_url: String::new(),
            token_file: String::new(),
            snap_id: String::new(),
            local_keys_file: String::new(),
            compression_label: String::from("zstd"),
        }
    }
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PackMeta {
    pub format: &'static str,
    pub compressor: &'static str,
    pub size_bytes: u64,
    pub unpacked_bytes: u64,
    pub toc_size_bytes: u64,
    pub toc_fetch_hint_bytes: u64,
    pub boot_compressed_bytes: u64,
    pub boot_uncompressed_bytes: u64,
    pub blob_data_bytes: u64,
    pub boot_hot_bytes: u64,
    pub pack_ms: u64,
}

pub struct PackResult {
    pub meta: PackMeta,
    pub local_key: Option<String>,
}

#[derive(Clone)]
struct XattrEntry {
    name_index: u8,
    suffix: Vec<u8>,
    value: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FileSource {
    Upper,
    Base,
}

enum InodeKind {
    Dir { children: Vec<(Vec<u8>, usize)> },
    Regular { source: FileSource, rel_path: PathBuf, actual_size: u64, dropped: bool, chunks: Vec<(u32, u32)> },
    Symlink { target: Vec<u8> },
    Device { dev_major: u32, dev_minor: u32 },
    EmptySpecial,
}

struct InodeRec {
    mode: u16,
    uid: u32,
    gid: u32,
    nlink: u32,
    mtime_sec: u64,
    mtime_nsec: u32,
    xattrs: Vec<XattrEntry>,
    kind: InodeKind,
}

struct BatchSubFile {
    ino_idx: usize,
    off_in_batch: usize,
    len: usize,
}

enum WorkKind {
    Batch { items: Vec<BatchSubFile> },
    SingleChunk { ino_idx: usize },
}

struct WorkItem {
    seq: u64,
    raw: Vec<u8>,
    kind: WorkKind,
}

struct CompletedWork {
    seq: u64,
    payload: Vec<u8>,
    uncomp_len: usize,
    compressed: bool,
    kind: WorkKind,
}

#[inline]
fn put_u16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_le_bytes());
}

#[inline]
fn put_u32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}

#[inline]
fn put_u64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}

fn blob_features(batch_count: u32) -> u32 {
    BLOB_FEATURE_ALIGNED
        | BLOB_FEATURE_CAP_TOC
        | BLOB_FEATURE_CHUNK_INFO_V2
        | BLOB_FEATURE_INLINED_FS_META
        | BLOB_FEATURE_RAFS_V6_BASE
        | if batch_count > 0 { BLOB_FEATURE_BATCH } else { 0 }
}

pub(crate) struct ParsedHttpUrl {
    pub(crate) host: String,
    pub(crate) host_header: String,
    pub(crate) port: u16,
    pub(crate) path_and_query: String,
}

pub(crate) fn parse_http_url(raw: &str) -> Result<ParsedHttpUrl, String> {
    let trimmed = raw.trim();
    let after_scheme = trimmed
        .get(..7)
        .filter(|s| s.eq_ignore_ascii_case("http://"))
        .map(|_| trimmed[7..].split('#').next().unwrap_or(""))
        .ok_or_else(|| format!("expected http:// URL, got {trimmed:?}"))?;
    let auth_end = after_scheme.find(['/', '?']).unwrap_or(after_scheme.len());
    let (authority, rest) = after_scheme.split_at(auth_end);
    if authority.is_empty() || authority.contains('@') {
        return Err(format!("invalid authority in URL {trimmed:?}"));
    }
    let path_and_query = if rest.is_empty() {
        String::from("/")
    } else if rest.starts_with('?') {
        format!("/{rest}")
    } else {
        rest.to_string()
    };

    let (host, fmt_host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let (h, tail) = after_open.split_once(']').ok_or_else(|| format!("unclosed IPv6 host in {trimmed:?}"))?;
        let port = match tail {
            "" => 80,
            _ => tail.strip_prefix(':').and_then(|p| p.parse::<u16>().ok())
                .ok_or_else(|| format!("invalid IPv6 authority in {trimmed:?}"))?,
        };
        (h.to_string(), format!("[{h}]"), port)
    } else if let Some((h, ps)) = authority.split_once(':') {
        let port = ps.parse::<u16>().map_err(|_| format!("invalid port in {trimmed:?}"))?;
        (h.to_string(), h.to_string(), port)
    } else {
        (authority.to_string(), authority.to_string(), 80)
    };
    if host.is_empty() {
        return Err(format!("missing host in {trimmed:?}"));
    }
    let host_header = if port == 80 { fmt_host } else { format!("{fmt_host}:{port}") };
    Ok(ParsedHttpUrl { host, host_header, port, path_and_query })
}

pub(crate) fn join_url_path(base_path: &str, rel_and_query: &str) -> String {
    let base_only = base_path.split('?').next().unwrap_or("/").trim_end_matches('/');
    if base_only.is_empty() { rel_and_query.to_string() } else { format!("{base_only}{rel_and_query}") }
}

pub(crate) fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn is_in_cluster_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_loopback()
                || a == 10
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 168)
                || (a == 100 && (64..=127).contains(&b))
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_in_cluster_ip(IpAddr::V4(v4));
            }
            v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00
        }
    }
}

fn connect_attempt_budgets(total: Duration) -> Vec<Duration> {
    let mut budgets = Vec::with_capacity(3);
    let mut used = Duration::ZERO;
    for step in [Duration::from_millis(150), Duration::from_millis(300)] {
        let rem = total.saturating_sub(used);
        if rem <= step {
            if !rem.is_zero() {
                budgets.push(rem);
            }
            return budgets;
        }
        budgets.push(step);
        used += step;
    }
    let rem = total.saturating_sub(used);
    if !rem.is_zero() {
        budgets.push(rem);
    }
    budgets
}

fn resolve_host_timeout(host: &str, port: u16, timeout: Duration) -> io::Result<Vec<SocketAddr>> {
    let clean = host.trim_matches(|c| c == '[' || c == ']');
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let clean_owned = clean.to_string();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let res = (clean_owned.as_str(), port)
            .to_socket_addrs()
            .map(|iter| iter.collect::<Vec<_>>());
        let _ = tx.send(res);
    });
    match rx.recv_timeout(timeout) {
        Ok(res) => res,
        Err(mpsc::RecvTimeoutError::Timeout) => {
            Err(io::Error::new(io::ErrorKind::TimedOut, format!("DNS timeout ({clean}:{port})")))
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            Err(io::Error::new(io::ErrorKind::Other, format!("DNS resolver aborted ({clean}:{port})")))
        }
    }
}

fn connect_tcp_addrs(addrs: Vec<SocketAddr>, connect_to: Duration, rw_to: Duration) -> io::Result<TcpStream> {
    let deadline = Instant::now() + connect_to;
    let total_addrs = addrs.len();
    let mut last_err = None;
    for (idx, addr) in addrs.into_iter().enumerate() {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            if last_err.is_none() {
                last_err = Some(io::Error::new(io::ErrorKind::TimedOut, format!("connect timeout ({addr})")));
            }
            break;
        }
        let left_addrs = (total_addrs - idx) as u32;
        let addr_to = (rem / left_addrs).max(Duration::from_millis(500)).min(rem);
        let addr_deadline = Instant::now() + addr_to;
        let attempt = |timeout: Duration| -> io::Result<TcpStream> {
            let s = TcpStream::connect_timeout(&addr, timeout)?;
            let _ = s.set_nodelay(true);
            let _ = s.set_read_timeout(Some(rw_to));
            let _ = s.set_write_timeout(Some(rw_to));
            Ok(s)
        };
        if is_in_cluster_ip(addr.ip()) && addr_to > Duration::from_millis(200) {
            for budget in connect_attempt_budgets(addr_to) {
                let left = addr_deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                match attempt(budget.min(left)) {
                    Ok(s) => return Ok(s),
                    Err(e) if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) => {
                        last_err = Some(e);
                    }
                    Err(e) => {
                        last_err = Some(e);
                        break;
                    }
                }
            }
        } else {
            match attempt(addr_to) {
                Ok(s) => return Ok(s),
                Err(e) => last_err = Some(e),
            }
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "no resolved addresses")))
}

pub(crate) fn connect_tcp_url(url: &ParsedHttpUrl, connect_to: Duration, rw_to: Duration) -> io::Result<TcpStream> {
    let addrs = resolve_host_timeout(&url.host, url.port, connect_to)?;
    connect_tcp_addrs(addrs, connect_to, rw_to)
}

pub(crate) fn write_slices_all(stream: &mut TcpStream, slices: &[&[u8]]) -> io::Result<()> {
    let mut iov: Vec<&[u8]> = slices.iter().copied().filter(|s| !s.is_empty()).collect();
    let mut idx = 0;
    while idx < iov.len() {
        let io_slices: Vec<IoSlice<'_>> = iov[idx..].iter().map(|s| IoSlice::new(s)).collect();
        match stream.write_vectored(&io_slices) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "socket write_vectored returned 0")),
            Ok(mut n) => {
                while idx < iov.len() && n > 0 {
                    if n >= iov[idx].len() {
                        n -= iov[idx].len();
                        idx += 1;
                    } else {
                        iov[idx] = &iov[idx][n..];
                        n = 0;
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub(crate) fn read_http_response(stream: TcpStream) -> io::Result<(u16, String)> {
    const MAX_RESP: usize = 1024 * 1024;
    let mut r = BufReader::new(stream);
    let mut line = String::new();
    if r.read_line(&mut line)? == 0 {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF reading HTTP status"));
    }
    let status = line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, format!("invalid HTTP status {:?}", line.trim())))?;

    let (mut content_len, mut chunked, mut hdr_bytes) = (None, false, line.len());
    loop {
        line.clear();
        let n = r.read_line(&mut line)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF reading HTTP headers"));
        }
        hdr_bytes += n;
        if hdr_bytes > 64 * 1024 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "HTTP response headers too large"));
        }
        let h = line.trim_end_matches(&['\r', '\n'][..]);
        if h.is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vl = v.trim();
            if kl == "content-length" {
                content_len = vl.parse().ok();
            } else if kl == "transfer-encoding" && vl.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
        }
    }

    let body = if status == 204 || content_len == Some(0) {
        Vec::new()
    } else if chunked {
        let mut out = Vec::new();
        loop {
            line.clear();
            if r.read_line(&mut line)? == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF reading HTTP chunk header"));
            }
            let sz = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP chunk size"))?;
            if sz == 0 {
                break;
            }
            if out.len().checked_add(sz).is_none_or(|n| n > MAX_RESP) {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "HTTP response exceeded cap"));
            }
            let old = out.len();
            out.resize(old + sz, 0);
            r.read_exact(&mut out[old..])?;
            let mut crlf = [0u8; 2];
            r.read_exact(&mut crlf)?;
        }
        out
    } else if let Some(cl) = content_len {
        if cl > MAX_RESP {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "HTTP body exceeds cap"));
        }
        let mut body = vec![0u8; cl];
        r.read_exact(&mut body)?;
        body
    } else {
        let mut body = Vec::new();
        r.take(MAX_RESP as u64).read_to_end(&mut body)?;
        body
    };
    Ok((status, String::from_utf8_lossy(&body).into_owned()))
}

pub(crate) fn http_post_json(
    base: &ParsedHttpUrl,
    rel_and_query: &str,
    token: &str,
    json_body: Option<&[u8]>,
    rw_to: Duration,
) -> io::Result<(u16, String)> {
    let mut stream = connect_tcp_url(base, Duration::from_millis(1500), rw_to)?;
    let target = join_url_path(&base.path_and_query, rel_and_query);
    let body = json_body.unwrap_or(&[]);
    let ct = if body.is_empty() { "" } else { "Content-Type: application/json\r\n" };
    let hdr = format!(
        "POST {target} HTTP/1.1\r\nHost: {}\r\nX-Sbx-Snapshot-Token: {token}\r\nConnection: close\r\n{ct}Content-Length: {}\r\n\r\n",
        base.host_header, body.len()
    );
    write_slices_all(&mut stream, &[hdr.as_bytes(), body])?;
    read_http_response(stream)
}

struct DirectUploadGuard {
    upload_base: ParsedHttpUrl,
    token: String,
    enc_id: String,
    data_key: String,
    disarmed: bool,
}

impl Drop for DirectUploadGuard {
    fn drop(&mut self) {
        if !self.disarmed {
            let _ = http_post_json(
                &self.upload_base,
                &format!("/abort?id={}&part=upper", self.enc_id),
                &self.token,
                None,
                Duration::from_secs(10),
            );
        }
    }
}

pub(crate) struct HttpChunkedWriter {
    pub(crate) stream: TcpStream,
    pub(crate) buf: Vec<u8>,
}

impl HttpChunkedWriter {
    fn emit_chunk(&mut self, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let hex_hdr = format!("{:x}\r\n", data.len());
        write_slices_all(&mut self.stream, &[hex_hdr.as_bytes(), data, b"\r\n"])
    }

    pub(crate) fn finish(mut self) -> io::Result<(u16, String)> {
        self.flush()?;
        self.stream.write_all(b"0\r\n\r\n")?;
        let _ = self.stream.flush();
        read_http_response(self.stream)
    }
}

impl Write for HttpChunkedWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        if self.buf.len() + data.len() >= HTTP_CHUNK_BUF_BYTES {
            self.flush()?;
            if data.len() >= HTTP_CHUNK_BUF_BYTES {
                self.emit_chunk(data)?;
                return Ok(data.len());
            }
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if !self.buf.is_empty() {
            let pending = std::mem::take(&mut self.buf);
            self.emit_chunk(&pending)?;
        }
        self.stream.flush()
    }
}

enum PackSink<'a> {
    Stdout(BufWriter<io::StdoutLock<'a>>),
    File(BufWriter<File>),
    Http(HttpChunkedWriter),
    Boxed(BufWriter<Box<dyn Write + Send>>),
}

impl Write for PackSink<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Stdout(w) => w.write(buf),
            Self::File(w) => w.write(buf),
            Self::Http(w) => w.write(buf),
            Self::Boxed(w) => w.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Stdout(w) => w.flush(),
            Self::File(w) => w.flush(),
            Self::Http(w) => w.flush(),
            Self::Boxed(w) => w.flush(),
        }
    }
}

struct CountingWriter<W: Write> {
    inner: W,
    bytes_written: u64,
    sink_io_failed: bool,
}

impl<W: Write> CountingWriter<W> {
    fn new(inner: W) -> Self {
        Self { inner, bytes_written: 0, sink_io_failed: false }
    }

    fn write_raw(&mut self, data: &[u8]) -> Result<(), String> {
        if let Err(e) = self.inner.write_all(data) {
            self.sink_io_failed = true;
            return Err(format!("write output: {e}"));
        }
        self.bytes_written += data.len() as u64;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), String> {
        self.inner.flush().map_err(|e| {
            self.sink_io_failed = true;
            format!("flush output: {e}")
        })
    }
}

fn normalize_prefix(raw: &str) -> Result<Vec<Vec<u8>>, String> {
    if raw.as_bytes().contains(&0) {
        return Err("prefix must not contain NUL bytes".into());
    }
    let trimmed = raw.trim_matches('/');
    if trimmed.is_empty() || trimmed == "." {
        return Ok(Vec::new());
    }
    trimmed
        .split('/')
        .map(|seg| {
            let valid = !seg.is_empty()
                && seg != "."
                && seg != ".."
                && seg.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'@' | b'+' | b'-'));
            if !valid {
                return Err(format!("unsafe prefix segment: {seg:?}"));
            }
            Ok(seg.as_bytes().to_vec())
        })
        .collect()
}

fn join_rel(prefix: &[u8], name: &[u8]) -> Vec<u8> {
    if prefix.is_empty() {
        name.to_vec()
    } else {
        [prefix, b"/", name].concat()
    }
}

fn lstat_path(path: &Path) -> io::Result<libc::stat> {
    let cstr = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::lstat(cstr.as_ptr(), &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(st)
}

#[cfg(target_os = "linux")]
unsafe fn sys_llistxattr(path: *const libc::c_char, list: *mut libc::c_char, size: libc::size_t) -> libc::ssize_t {
    libc::llistxattr(path, list, size)
}
#[cfg(target_os = "macos")]
unsafe fn sys_llistxattr(path: *const libc::c_char, list: *mut libc::c_char, size: libc::size_t) -> libc::ssize_t {
    libc::listxattr(path, list, size, libc::XATTR_NOFOLLOW)
}

#[cfg(target_os = "linux")]
unsafe fn sys_lgetxattr(p: *const libc::c_char, n: *const libc::c_char, v: *mut libc::c_void, sz: libc::size_t) -> libc::ssize_t {
    libc::lgetxattr(p, n, v, sz)
}
#[cfg(target_os = "macos")]
unsafe fn sys_lgetxattr(p: *const libc::c_char, n: *const libc::c_char, v: *mut libc::c_void, sz: libc::size_t) -> libc::ssize_t {
    libc::getxattr(p, n, v, sz, 0, libc::XATTR_NOFOLLOW)
}

fn read_xattrs(path: &Path) -> Vec<XattrEntry> {
    let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else { return Vec::new() };
    let mut list_buf: Vec<u8> = Vec::new();
    let mut got: isize = 0;
    for _ in 0..8 {
        let need = unsafe { sys_llistxattr(cpath.as_ptr(), std::ptr::null_mut(), 0) };
        if need <= 0 {
            return Vec::new();
        }
        list_buf.resize(need as usize, 0);
        let n = unsafe { sys_llistxattr(cpath.as_ptr(), list_buf.as_mut_ptr().cast(), list_buf.len()) };
        if n >= 0 {
            got = n;
            break;
        }
        if io::Error::last_os_error().raw_os_error() != Some(libc::ERANGE) {
            return Vec::new();
        }
    }
    if got <= 0 {
        return Vec::new();
    }
    list_buf.truncate(got as usize);

    let mut entries = Vec::new();
    for raw_name in list_buf.split(|&b| b == 0).filter(|n| !n.is_empty()) {
        if EXCLUDED_XATTR_NAMES.iter().any(|&ex| ex == raw_name) {
            continue;
        }
        let (name_index, suffix) = if let Some(r) = raw_name.strip_prefix(b"user.") {
            (1u8, r)
        } else if let Some(r) = raw_name.strip_prefix(b"trusted.") {
            (4u8, r)
        } else if let Some(r) = raw_name.strip_prefix(b"security.") {
            (6u8, r)
        } else {
            continue;
        };
        if suffix.is_empty() || suffix.len() > u8::MAX as usize {
            continue;
        }
        let Ok(cname) = CString::new(raw_name) else { continue };
        let mut value: Vec<u8> = Vec::new();
        let mut ok_val = false;
        for _ in 0..8 {
            let vneed = unsafe { sys_lgetxattr(cpath.as_ptr(), cname.as_ptr(), std::ptr::null_mut(), 0) };
            if vneed < 0 || vneed > u16::MAX as isize {
                break;
            }
            if vneed == 0 {
                value.clear();
                ok_val = true;
                break;
            }
            value.resize(vneed as usize, 0);
            let vgot = unsafe { sys_lgetxattr(cpath.as_ptr(), cname.as_ptr(), value.as_mut_ptr().cast(), value.len()) };
            if vgot >= 0 {
                value.truncate(vgot as usize);
                ok_val = true;
                break;
            }
            if io::Error::last_os_error().raw_os_error() != Some(libc::ERANGE) {
                break;
            }
        }
        if !ok_val {
            continue;
        }
        entries.push(XattrEntry { name_index, suffix: suffix.to_vec(), value });
    }
    entries.sort_by(|a, b| (a.name_index, &a.suffix).cmp(&(b.name_index, &b.suffix)));
    entries
}

fn merge_xattrs(base_path: &Path, upper_path: &Path) -> Vec<XattrEntry> {
    let mut map: BTreeMap<(u8, Vec<u8>), Vec<u8>> = BTreeMap::new();
    for x in read_xattrs(base_path) {
        map.insert((x.name_index, x.suffix), x.value);
    }
    for x in read_xattrs(upper_path) {
        map.insert((x.name_index, x.suffix), x.value);
    }
    map.into_iter()
        .map(|((name_index, suffix), value)| XattrEntry { name_index, suffix, value })
        .collect()
}

fn is_transient_live_err(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(libc::ENOENT) | Some(libc::ESTALE) | Some(libc::EACCES))
}

struct FdGuard(libc::c_int);
impl Drop for FdGuard {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe { libc::close(self.0); }
        }
    }
}

pub(crate) fn open_dir_nofollow(path: &Path) -> io::Result<OwnedFd> {
    let cpath = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    let fd = unsafe {
        libc::open(
            cpath.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub(crate) fn open_reg_under_root(root_fd: libc::c_int, rel: &Path) -> io::Result<File> {
    let mut comps = rel.components().peekable();
    let mut cur_guard: Option<FdGuard> = None;
    let mut cur_fd = root_fd;
    while let Some(comp) = comps.next() {
        let Component::Normal(seg) = comp else {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        };
        let cname = CString::new(seg.as_bytes())
            .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
        if comps.peek().is_some() {
            let next = unsafe {
                libc::openat(
                    cur_fd,
                    cname.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if next < 0 {
                return Err(io::Error::last_os_error());
            }
            cur_guard = Some(FdGuard(next));
            cur_fd = next;
        } else {
            let fd = unsafe {
                libc::openat(
                    cur_fd,
                    cname.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                )
            };
            drop(cur_guard);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let file = unsafe { File::from_raw_fd(fd) };
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(file.as_raw_fd(), &mut st) } != 0 {
                return Err(io::Error::last_os_error());
            }
            if (st.st_mode as libc::mode_t & libc::S_IFMT) != libc::S_IFREG {
                return Err(io::Error::from_raw_os_error(libc::ELOOP));
            }
            return Ok(file);
        }
    }
    Err(io::Error::from_raw_os_error(libc::EINVAL))
}

fn dev_major_minor(rdev: u64) -> (u32, u32) {
    (
        ((rdev >> 8) & 0xfff) as u32 | (((rdev >> 32) & !0xfff) as u32),
        (rdev & 0xff) as u32 | (((rdev >> 12) & !0xff) as u32),
    )
}

fn encode_linux_dev(major: u32, minor: u32) -> u32 {
    ((major & 0xfff) << 8) | (minor & 0xff) | ((minor & !0xff) << 12)
}

struct TreeBuilder {
    inodes: Vec<InodeRec>,
    hardlinks: HashMap<(u8, u64, u64), usize>,
    reg_files: Vec<(Vec<u8>, usize, u64)>,
    exclude_throwaway: bool,
    live: bool,
    opaque_xattr: Vec<u8>,
    whiteout_xattr: Vec<u8>,
}

impl TreeBuilder {
    fn alloc_inode(&mut self, rec: InodeRec) -> usize {
        let idx = self.inodes.len();
        self.inodes.push(rec);
        idx
    }

    fn read_dir_names(&self, dir_path: &Path, is_base: bool) -> Result<Vec<Vec<u8>>, String> {
        let rd = match fs::read_dir(dir_path) {
            Ok(r) => r,
            Err(e) if !is_base && self.live && is_transient_live_err(&e) => return Ok(Vec::new()),
            Err(e) => return Err(format!("read_dir {}: {e}", dir_path.display())),
        };
        let mut names = Vec::new();
        for ent_res in rd {
            match ent_res {
                Ok(ent) => {
                    let b = ent.file_name().into_vec();
                    if b != b"." && b != b".." {
                        names.push(b);
                    }
                }
                Err(e) if !is_base && self.live && is_transient_live_err(&e) => continue,
                Err(e) => return Err(format!("readdir entry {}: {e}", dir_path.display())),
            }
        }
        Ok(names)
    }

    fn walk_overlay_dir(
        &mut self,
        base_dir: Option<&Path>,
        upper_dir: Option<&Path>,
        dir_rel: &[u8],
        dir_idx: usize,
    ) -> Result<(), String> {
        let mut names = Vec::new();
        if let Some(bd) = base_dir {
            names.extend(self.read_dir_names(bd, true)?);
        }
        if let Some(ud) = upper_dir {
            names.extend(self.read_dir_names(ud, false)?);
        }
        names.sort();
        names.dedup();

        let mut children = Vec::with_capacity(names.len());
        for name in names {
            let child_rel = join_rel(dir_rel, &name);
            let name_os = std::ffi::OsStr::from_bytes(&name);
            let upper_path = upper_dir.map(|d| d.join(name_os));
            let base_path = base_dir.map(|d| d.join(name_os));

            let upper_st = match upper_path.as_ref() {
                Some(up) => match lstat_path(up) {
                    Ok(s) => Some(s),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                    Err(e) if self.live && is_transient_live_err(&e) => continue,
                    Err(e) => return Err(format!("lstat {}: {e}", up.display())),
                },
                None => None,
            };

            let (chosen_path, st, source, base_child_opt, upper_child_opt, is_wo) = if let Some(us) = upper_st {
                let up = upper_path.as_ref().unwrap();
                let upper_is_wo = crate::merge::is_whiteout(up, &us, &self.whiteout_xattr);
                let fmt = (us.st_mode as u16 & (libc::S_IFMT as u16)) as libc::mode_t;
                if upper_is_wo {
                    (up.clone(), us, FileSource::Upper, None, None, true)
                } else if fmt == libc::S_IFDIR {
                    let is_opaque = crate::merge::has_xattr_y(up, &self.opaque_xattr);
                    let bc = if is_opaque {
                        None
                    } else {
                        match base_path.as_ref() {
                            Some(bp) => match lstat_path(bp) {
                                Ok(bs) if (bs.st_mode as libc::mode_t & libc::S_IFMT) == libc::S_IFDIR => Some(bp.clone()),
                                Ok(_) => None,
                                Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                                Err(e) => return Err(format!("lstat {}: {e}", bp.display())),
                            },
                            None => None,
                        }
                    };
                    (up.clone(), us, FileSource::Upper, bc, Some(up.clone()), false)
                } else {
                    (up.clone(), us, FileSource::Upper, None, None, false)
                }
            } else {
                let Some(bp) = base_path.as_ref() else { continue };
                let bs = match lstat_path(bp) {
                    Ok(s) => s,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                    Err(e) => return Err(format!("lstat {}: {e}", bp.display())),
                };
                let base_is_wo = crate::merge::is_whiteout(bp, &bs, &self.whiteout_xattr);
                let fmt = (bs.st_mode as u16 & (libc::S_IFMT as u16)) as libc::mode_t;
                let bc = (!base_is_wo && fmt == libc::S_IFDIR).then(|| bp.clone());
                (bp.clone(), bs, FileSource::Base, bc, None, base_is_wo)
            };

            let raw_mode = st.st_mode as u16;
            let raw_fmt = (raw_mode & (libc::S_IFMT as u16)) as libc::mode_t;
            let (mode, fmt) = if is_wo && raw_fmt != libc::S_IFCHR {
                ((libc::S_IFCHR as u16) | 0o600, libc::S_IFCHR)
            } else {
                (raw_mode, raw_fmt)
            };
            if fmt == libc::S_IFSOCK
                || (self.exclude_throwaway
                    && fmt == libc::S_IFREG
                    && dir_rel == b"var/cache/apt/archives"
                    && name.ends_with(b".deb"))
            {
                continue;
            }
            let src_tag = if source == FileSource::Upper { 1u8 } else { 0u8 };
            if !is_wo && fmt != libc::S_IFDIR && st.st_nlink > 1 {
                if let Some(&existing) = self.hardlinks.get(&(src_tag, st.st_dev as u64, st.st_ino as u64)) {
                    children.push((name, existing));
                    continue;
                }
            }

            let mut reg_sz = None;
            let kind = if is_wo {
                InodeKind::Device { dev_major: 0, dev_minor: 0 }
            } else {
                match fmt {
                    libc::S_IFDIR => InodeKind::Dir { children: Vec::new() },
                    libc::S_IFREG => {
                        let sz = st.st_size.max(0) as u64;
                        reg_sz = Some(sz);
                        InodeKind::Regular {
                            source,
                            rel_path: PathBuf::from(std::ffi::OsString::from_vec(child_rel.clone())),
                            actual_size: sz,
                            dropped: false,
                            chunks: Vec::new(),
                        }
                    }
                    libc::S_IFLNK => match fs::read_link(&chosen_path) {
                        Ok(t) => InodeKind::Symlink { target: t.into_os_string().into_vec() },
                        Err(e) if source == FileSource::Upper && self.live && is_transient_live_err(&e) => continue,
                        Err(e) => return Err(format!("readlink {}: {e}", chosen_path.display())),
                    },
                    libc::S_IFCHR | libc::S_IFBLK => {
                        let (dev_major, dev_minor) = dev_major_minor(st.st_rdev as u64);
                        InodeKind::Device { dev_major, dev_minor }
                    }
                    _ => InodeKind::EmptySpecial,
                }
            };

            let xattrs = match (base_child_opt.as_deref(), upper_child_opt.as_deref()) {
                (Some(bp), Some(up)) => merge_xattrs(bp, up),
                _ => read_xattrs(&chosen_path),
            };
            let child_idx = self.alloc_inode(InodeRec {
                mode,
                uid: st.st_uid as u32,
                gid: st.st_gid as u32,
                nlink: if fmt == libc::S_IFDIR { 2 } else { 1 },
                mtime_sec: st.st_mtime.max(0) as u64,
                mtime_nsec: st.st_mtime_nsec.clamp(0, 999_999_999) as u32,
                xattrs,
                kind,
            });
            if fmt == libc::S_IFDIR {
                if !(self.exclude_throwaway && THROWAWAY_PRUNE_DIRS.iter().any(|&p| p == child_rel.as_slice())) {
                    self.walk_overlay_dir(base_child_opt.as_deref(), upper_child_opt.as_deref(), &child_rel, child_idx)?;
                }
            } else {
                if let Some(sz) = reg_sz.filter(|&s| s > 0) {
                    self.reg_files.push((child_rel, child_idx, sz));
                }
                if !is_wo && st.st_nlink > 1 {
                    self.hardlinks.insert((src_tag, st.st_dev as u64, st.st_ino as u64), child_idx);
                }
            }
            children.push((name, child_idx));
        }
        if let InodeKind::Dir { children: dst } = &mut self.inodes[dir_idx].kind {
            *dst = children;
        }
        Ok(())
    }
}

fn read_up_to(file: &mut File, buf: &mut Vec<u8>, max_len: usize) -> io::Result<()> {
    buf.clear();
    file.take(max_len as u64).read_to_end(buf)?;
    Ok(())
}

fn compress_block(raw: &[u8], comp: CompAlgo) -> Result<(Vec<u8>, bool), String> {
    let out = match comp {
        CompAlgo::None => return Ok((raw.to_vec(), false)),
        CompAlgo::Lz4Block => lz4_flex::block::compress(raw),
        CompAlgo::Zstd => zstd::bulk::compress(raw, 1).map_err(|e| format!("zstd compress: {e}"))?,
        CompAlgo::GZip => return Err("GZip compressor is unsupported for RAFS pack".into()),
    };
    Ok(if out.len() >= raw.len() { (raw.to_vec(), false) } else { (out, true) })
}

fn make_ustar_header(name: &str, size: u64) -> [u8; 512] {
    let mut h = [0u8; 512];
    let nb = name.as_bytes();
    h[..nb.len().min(100)].copy_from_slice(&nb[..nb.len().min(100)]);
    h[100..108].copy_from_slice(b"0000644\0");
    h[108..116].copy_from_slice(b"0000000\0");
    h[116..124].copy_from_slice(b"0000000\0");
    if size <= 0o77_777_777_777 {
        h[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
    } else {
        let mut v = size;
        for i in (125..136).rev() {
            h[i] = (v & 0xff) as u8;
            v >>= 8;
        }
        h[124] = 0x80;
    }
    h[136..148].copy_from_slice(b"00000000000\0");
    h[148..156].fill(b' ');
    h[156] = b'0';
    h[257..265].copy_from_slice(b"ustar  \0");
    let sum: u32 = h.iter().map(|&b| b as u32).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    h
}

fn push_toc_entry(buf: &mut Vec<u8>, flags: u32, name: &str, digest: &[u8; 32], coff: u64, csz: u64, usz: u64) {
    let mut e = [0u8; TOC_ENTRY_SIZE];
    put_u32(&mut e, 0, flags);
    let nb = name.as_bytes();
    e[8..8 + nb.len().min(16)].copy_from_slice(&nb[..nb.len().min(16)]);
    e[24..56].copy_from_slice(digest);
    put_u64(&mut e, 56, coff);
    put_u64(&mut e, 64, csz);
    put_u64(&mut e, 72, usz);
    buf.extend_from_slice(&e);
}

fn build_xattr_ibody(xattrs: &[XattrEntry]) -> Vec<u8> {
    if xattrs.is_empty() {
        return Vec::new();
    }
    let mut out = vec![0u8; 12];
    for x in xattrs {
        out.push(x.suffix.len() as u8);
        out.push(x.name_index);
        out.extend_from_slice(&(x.value.len() as u16).to_le_bytes());
        out.extend_from_slice(&x.suffix);
        out.extend_from_slice(&x.value);
        out.resize(round_up(out.len(), 4), 0);
    }
    out
}

fn build_dir_blocks(parent_nid: u64, self_nid: u64, children: &[(Vec<u8>, u64, u8)]) -> (Vec<u8>, bool) {
    let mut all_entries: Vec<(&[u8], u64, u8)> = Vec::with_capacity(children.len() + 2);
    all_entries.push((b".", self_nid, 2));
    all_entries.push((b"..", parent_nid, 2));
    all_entries.extend(children.iter().map(|(n, nid, ft)| (n.as_slice(), *nid, *ft)));

    let mut blocks = Vec::new();
    let mut idx = 0usize;
    while idx < all_entries.len() {
        let (mut count, mut names_bytes) = (0usize, 0usize);
        while idx + count < all_entries.len() {
            let nlen = all_entries[idx + count].0.len();
            if (count + 1) * RAFS_V6_DIRENT_SIZE + names_bytes + nlen > BLOCK_SIZE {
                break;
            }
            count += 1;
            names_bytes += nlen;
        }
        if count == 0 {
            count = 1;
            names_bytes = all_entries[idx].0.len().min(BLOCK_SIZE - RAFS_V6_DIRENT_SIZE);
        }
        let name_base = count * RAFS_V6_DIRENT_SIZE;
        let mut blk = vec![0u8; name_base];
        blk.reserve(names_bytes);
        let mut cur_off = name_base;
        for i in 0..count {
            let (name, nid, ft) = all_entries[idx + i];
            let rec_off = i * RAFS_V6_DIRENT_SIZE;
            put_u64(&mut blk, rec_off, nid);
            put_u16(&mut blk, rec_off + 8, cur_off as u16);
            blk[rec_off + 10] = ft;
            let take = name.len().min(BLOCK_SIZE - cur_off);
            blk.extend_from_slice(&name[..take]);
            cur_off += take;
        }
        blocks.push(blk);
        idx += count;
    }

    if blocks.len() == 1 {
        return (blocks.pop().unwrap(), true);
    }
    let last_idx = blocks.len() - 1;
    let mut flat = Vec::with_capacity(last_idx * BLOCK_SIZE + blocks[last_idx].len());
    for (i, mut b) in blocks.into_iter().enumerate() {
        if i < last_idx {
            b.resize(BLOCK_SIZE, 0);
        }
        flat.extend_from_slice(&b);
    }
    (flat, false)
}

fn dir_entry_file_type(mode: u16) -> u8 {
    match (mode & (libc::S_IFMT as u16)) as libc::mode_t {
        libc::S_IFREG => 1,
        libc::S_IFDIR => 2,
        libc::S_IFCHR => 3,
        libc::S_IFBLK => 4,
        libc::S_IFIFO => 5,
        libc::S_IFSOCK => 6,
        libc::S_IFLNK => 7,
        _ => 0,
    }
}

fn hex_64_pad(digest: &[u8; 32]) -> [u8; 64] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 64];
    for (i, &b) in digest.iter().enumerate() {
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0xf) as usize];
    }
    out
}

fn push_chunk_v1(buf: &mut Vec<u8>, comp: CompAlgo, compressed: bool, c_off: u64, c_end: u64, u_off_bytes: u64, u_size: u64, ci_idx: u32) {
    let mut rec = [0u8; 80];
    let comp_bits = match comp {
        CompAlgo::Lz4Block => 0x10u32,
        CompAlgo::Zstd => 0x20,
        CompAlgo::None | CompAlgo::GZip => 0,
    };
    put_u32(&mut rec, 36, comp_bits | u32::from(compressed));
    put_u64(&mut rec, 40, c_off);
    put_u64(&mut rec, 48, c_end);
    put_u64(&mut rec, 56, u_off_bytes);
    put_u64(&mut rec, 64, u_size);
    put_u32(&mut rec, 72, ci_idx);
    buf.extend_from_slice(&rec);
}

fn alloc_ext_block(external_blocks: &mut Vec<(usize, Vec<u8>)>, next_addr: &mut usize, data: Vec<u8>) -> u32 {
    let addr = *next_addr;
    *next_addr += data.len().div_ceil(BLOCK_SIZE);
    external_blocks.push((addr, data));
    addr as u32
}

#[allow(clippy::too_many_arguments)]
fn build_image_boot(
    inodes: &mut [InodeRec],
    root_idx: usize,
    chunk_size: u32,
    comp: CompAlgo,
    chunk_count: u32,
    batch_count: u32,
    blob_comp_size: u64,
    blob_uncomp_size: u64,
    ci_offset: u64,
    ci_comp_size: u64,
    ci_uncomp_size: u64,
    blob_digest: &[u8; 32],
    chunk_table_raw: &[u8],
) -> Result<Vec<u8>, String> {
    for rec in inodes.iter_mut() {
        rec.nlink = if matches!(rec.kind, InodeKind::Dir { .. }) { 2 } else { 0 };
    }
    let dir_child_refs: Vec<(usize, Vec<(Vec<u8>, usize)>)> = inodes
        .iter()
        .enumerate()
        .filter_map(|(pidx, rec)| {
            let InodeKind::Dir { children } = &rec.kind else { return None };
            let live = children
                .iter()
                .filter(|&&(_, cidx)| !matches!(&inodes[cidx].kind, InodeKind::Regular { dropped: true, .. }))
                .cloned()
                .collect();
            Some((pidx, live))
        })
        .collect();
    for (pidx, live_children) in dir_child_refs {
        let mut sub_dirs = 0u32;
        for &(_, cidx) in &live_children {
            if matches!(inodes[cidx].kind, InodeKind::Dir { .. }) {
                sub_dirs += 1;
            } else {
                inodes[cidx].nlink += 1;
            }
        }
        inodes[pidx].nlink = 2 + sub_dirs;
        if let InodeKind::Dir { children } = &mut inodes[pidx].kind {
            *children = live_children;
        }
    }

    let mut bfs_order = Vec::with_capacity(inodes.len());
    let mut visited = vec![false; inodes.len()];
    let mut parent_of = vec![root_idx; inodes.len()];
    visited[root_idx] = true;
    bfs_order.push(root_idx);
    let mut head = 0usize;
    while head < bfs_order.len() {
        let pidx = bfs_order[head];
        head += 1;
        if let InodeKind::Dir { children } = &inodes[pidx].kind {
            for &(_, cidx) in children {
                if !visited[cidx] {
                    visited[cidx] = true;
                    parent_of[cidx] = pidx;
                    bfs_order.push(cidx);
                }
            }
        }
    }

    let n = bfs_order.len();
    let mut xattr_blobs = Vec::with_capacity(n);
    let mut inline_sizes = Vec::with_capacity(n);
    let mut flat_payloads: Vec<Option<Vec<u8>>> = Vec::with_capacity(n);
    let mut flat_inline = Vec::with_capacity(n);
    for &idx in &bfs_order {
        let xb = build_xattr_ibody(&inodes[idx].xattrs);
        let xsz = xb.len();
        let (isz, payload, inl) = match &inodes[idx].kind {
            InodeKind::Regular { actual_size, .. } => {
                let nchunks = if *actual_size == 0 { 0 } else { actual_size.div_ceil(chunk_size as u64) as usize };
                (round_up(64 + xsz, RAFS_V6_CHUNK_ADDR_SIZE) + nchunks * RAFS_V6_CHUNK_ADDR_SIZE, None, false)
            }
            InodeKind::Symlink { target } if !target.is_empty() && 64 + xsz + target.len() <= BLOCK_SIZE => {
                (round_up(64 + xsz + target.len(), 32), Some(target.clone()), true)
            }
            InodeKind::Symlink { target } => {
                (64 + xsz, (!target.is_empty()).then(|| target.clone()), false)
            }
            InodeKind::Dir { children } => {
                let rough = (children.len() + 2) * RAFS_V6_DIRENT_SIZE
                    + children.iter().map(|(name, _)| name.len()).sum::<usize>()
                    + 3;
                if 64 + xsz + rough <= BLOCK_SIZE { (64 + xsz + rough, None, true) } else { (64 + xsz, None, false) }
            }
            InodeKind::Device { .. } | InodeKind::EmptySpecial => (64 + xsz, None, false),
        };
        xattr_blobs.push(xb);
        inline_sizes.push(isz);
        flat_payloads.push(payload);
        flat_inline.push(inl);
    }

    let meta_offset = 8192usize;
    let mut cur_meta_off = meta_offset + 32; // root_nid = 1 passes `offset > meta_offset`
    let mut nids = vec![0u64; inodes.len()];
    for pos in 0..n {
        let idx = bfs_order[pos];
        let isz = inline_sizes[pos];
        if flat_inline[pos] && matches!(inodes[idx].kind, InodeKind::Symlink { .. } | InodeKind::Dir { .. }) {
            if (cur_meta_off % BLOCK_SIZE) + isz > BLOCK_SIZE {
                cur_meta_off = round_up(cur_meta_off, BLOCK_SIZE);
            }
        } else {
            cur_meta_off = round_up(cur_meta_off, 32);
        }
        if (cur_meta_off + 64 + xattr_blobs[pos].len()) / BLOCK_SIZE != cur_meta_off / BLOCK_SIZE {
            cur_meta_off = round_up(cur_meta_off, BLOCK_SIZE);
        }
        nids[idx] = ((cur_meta_off - meta_offset) / 32) as u64;
        cur_meta_off = round_up(cur_meta_off + isz, 32);
    }

    let mut next_block_addr = round_up(cur_meta_off, BLOCK_SIZE) / BLOCK_SIZE;
    let mut external_blocks: Vec<(usize, Vec<u8>)> = Vec::new();
    let mut ext_i_u = vec![0u32; n];
    let mut dir_sizes = vec![0u64; n];

    for pos in 0..n {
        let idx = bfs_order[pos];
        match &inodes[idx].kind {
            InodeKind::Dir { children } => {
                let resolved: Vec<(Vec<u8>, u64, u8)> = children
                    .iter()
                    .map(|(name, cidx)| (name.clone(), nids[*cidx], dir_entry_file_type(inodes[*cidx].mode)))
                    .collect();
                let (dir_bytes, fits_single_blk) = build_dir_blocks(nids[parent_of[idx]], nids[idx], &resolved);
                dir_sizes[pos] = dir_bytes.len() as u64;
                if flat_inline[pos]
                    && fits_single_blk
                    && dir_bytes.len() <= inline_sizes[pos] - (64 + xattr_blobs[pos].len())
                {
                    flat_payloads[pos] = Some(dir_bytes);
                } else {
                    flat_inline[pos] = false;
                    ext_i_u[pos] = alloc_ext_block(&mut external_blocks, &mut next_block_addr, dir_bytes);
                }
            }
            InodeKind::Symlink { .. } if !flat_inline[pos] => {
                if let Some(payload) = flat_payloads[pos].take() {
                    ext_i_u[pos] = alloc_ext_block(&mut external_blocks, &mut next_block_addr, payload);
                }
            }
            _ => {}
        }
    }

    let total_boot_len = next_block_addr * BLOCK_SIZE;
    let has_blob = chunk_count > 0;
    let (ct_off, ct_len) = if has_blob && !chunk_table_raw.is_empty() {
        (total_boot_len as u64, chunk_table_raw.len())
    } else {
        (0, 0)
    };
    let boot_len_with_ct = round_up(total_boot_len + ct_len, BLOCK_SIZE);
    let mut boot = vec![0u8; boot_len_with_ct];
    if ct_len > 0 {
        boot[ct_off as usize..ct_off as usize + ct_len].copy_from_slice(chunk_table_raw);
    }

    let blob_id_hex = hex_64_pad(blob_digest);
    let sb = &mut boot[EROFS_SUPER_OFFSET..EROFS_SUPER_OFFSET + EROFS_SUPER_BLOCK_SIZE];
    put_u32(sb, 0, EROFS_SUPER_MAGIC_V1);
    put_u32(sb, 8, EROFS_FEATURE_COMPAT_MTIME);
    sb[12] = 12;
    put_u16(sb, 14, nids[root_idx] as u16);
    put_u64(sb, 16, n as u64);
    put_u32(sb, 36, (boot_len_with_ct / BLOCK_SIZE) as u32);
    put_u32(sb, 40, (meta_offset / BLOCK_SIZE) as u32);
    put_u32(sb, 80, EROFS_FEATURE_INCOMPAT_CHUNKED_FILE | EROFS_FEATURE_INCOMPAT_DEVICE_TABLE);
    if has_blob {
        put_u16(sb, 86, 1);
        put_u16(sb, 88, 11);
    }

    let has_xattrs = xattr_blobs.iter().any(|b| !b.is_empty());
    let ext = &mut boot[EROFS_SUPER_OFFSET + EROFS_SUPER_BLOCK_SIZE
        ..EROFS_SUPER_OFFSET + EROFS_SUPER_BLOCK_SIZE + EROFS_EXT_SUPER_BLOCK_SIZE];
    let ext_magic = match comp {
        CompAlgo::Lz4Block => 0x0100_0116u32,
        CompAlgo::Zstd => 0x0100_0194,
        CompAlgo::None | CompAlgo::GZip => 0x0100_0115,
    } | if has_xattrs { 0x20 } else { 0 };
    put_u32(ext, 0, ext_magic);
    put_u64(ext, 8, 4096);
    put_u32(ext, 16, if has_blob { RAFS_V6_BLOB_ENTRY_SIZE as u32 } else { 0 });
    put_u32(ext, 20, chunk_size);
    put_u64(ext, 24, ct_off);
    put_u64(ext, 32, ct_len as u64);

    if has_blob {
        let dev0 = &mut boot[1408..1408 + 128];
        dev0[0..64].copy_from_slice(&blob_id_hex);
        put_u32(dev0, 64, blob_uncomp_size.div_ceil(BLOCK_SIZE as u64) as u32);

        let b0 = &mut boot[4096..4096 + RAFS_V6_BLOB_ENTRY_SIZE];
        b0[0..64].copy_from_slice(&blob_id_hex);
        put_u32(b0, 68, chunk_size);
        put_u32(b0, 72, chunk_count);
        put_u32(b0, 76, comp as u32);
        put_u32(b0, 84, blob_features(batch_count));
        put_u64(b0, 88, blob_comp_size);
        put_u64(b0, 96, blob_uncomp_size);
        put_u32(b0, 108, CompAlgo::Zstd as u32);
        put_u64(b0, 112, ci_offset);
        put_u64(b0, 120, ci_comp_size);
        put_u64(b0, 128, ci_uncomp_size);
    }

    let chunk_bits_delta = chunk_size.trailing_zeros().saturating_sub(12) & 0x1f;
    for pos in 0..n {
        let idx = bfs_order[pos];
        let rec = &inodes[idx];
        let off = meta_offset + (nids[idx] as usize) * 32;
        let xb = &xattr_blobs[pos];
        let icount = if xb.is_empty() { 0 } else { (((xb.len() - 12) / 4) + 1) as u16 };
        let (datalayout, size, i_u, inline_bytes_opt, chunks_opt) = match &rec.kind {
            InodeKind::Regular { actual_size, chunks, .. } => (
                EROFS_INODE_CHUNK_BASED,
                *actual_size,
                0x20u32 | chunk_bits_delta,
                None,
                Some(chunks.as_slice()),
            ),
            InodeKind::Dir { .. } | InodeKind::Symlink { .. } => {
                let sz = match &rec.kind {
                    InodeKind::Dir { .. } => dir_sizes[pos],
                    InodeKind::Symlink { target } => target.len() as u64,
                    _ => 0,
                };
                if flat_inline[pos] {
                    (
                        EROFS_INODE_FLAT_INLINE,
                        sz,
                        ((off + 64 + xb.len()) / BLOCK_SIZE) as u32,
                        Some(flat_payloads[pos].as_deref().unwrap_or(&[])),
                        None,
                    )
                } else {
                    (EROFS_INODE_FLAT_PLAIN, sz, ext_i_u[pos], None, None)
                }
            }
            InodeKind::Device { dev_major, dev_minor } => {
                (EROFS_INODE_FLAT_PLAIN, 0, encode_linux_dev(*dev_major, *dev_minor), None, None)
            }
            InodeKind::EmptySpecial => (EROFS_INODE_FLAT_PLAIN, 0, 0, None, None),
        };

        let ibuf = &mut boot[off..off + 64];
        put_u16(ibuf, 0, EROFS_INODE_LAYOUT_EXTENDED | ((datalayout & 0x7) << 1));
        put_u16(ibuf, 2, icount);
        put_u16(ibuf, 4, rec.mode);
        put_u64(ibuf, 8, size);
        put_u32(ibuf, 16, i_u);
        put_u32(ibuf, 20, (idx + 1) as u32);
        put_u32(ibuf, 24, rec.uid);
        put_u32(ibuf, 28, rec.gid);
        put_u64(ibuf, 32, rec.mtime_sec);
        put_u32(ibuf, 40, rec.mtime_nsec);
        put_u32(ibuf, 44, rec.nlink);

        if !xb.is_empty() {
            boot[off + 64..off + 64 + xb.len()].copy_from_slice(xb);
        }
        if let Some(payload) = inline_bytes_opt {
            let p_off = off + 64 + xb.len();
            boot[p_off..p_off + payload.len()].copy_from_slice(payload);
        }
        if let Some(chunks) = chunks_opt {
            let ca_base = off + round_up(64 + xb.len(), RAFS_V6_CHUNK_ADDR_SIZE);
            for (ci_pos, &(ci_idx, u_off)) in chunks.iter().enumerate() {
                let ca = &mut boot[ca_base + ci_pos * RAFS_V6_CHUNK_ADDR_SIZE..ca_base + (ci_pos + 1) * RAFS_V6_CHUNK_ADDR_SIZE];
                put_u16(ca, 0, (ci_idx & 0xffff) as u16);
                put_u16(ca, 2, ((((ci_idx >> 16) & 0xff) as u16) << 8) | 1);
                put_u32(ca, 4, u_off);
            }
        }
    }

    for (blk_addr, data) in external_blocks {
        let off = blk_addr * BLOCK_SIZE;
        boot[off..off + data.len()].copy_from_slice(&data);
    }
    Ok(boot)
}

fn begin_direct_upload(args: &PackArgs, upload_url: &str) -> Result<(DirectUploadGuard, HttpChunkedWriter), PackError> {
    let upload_base = parse_http_url(upload_url)
        .map_err(|e| PackError::err(76, format!("direct upload URL unsupported: {e}")))?;
    let token = fs::read_to_string(&args.token_file)
        .map_err(|e| PackError::err(1, format!("read --token-file {:?}: {e}", args.token_file)))?
        .trim()
        .to_string();
    if token.is_empty() {
        return Err(PackError::err(1, "empty snapshot token file"));
    }
    let enc_id = url_encode(&args.snap_id);
    let comp_label = args.compression_label.trim();
    let comp_label = if comp_label.is_empty() { "zstd" } else { comp_label };
    let loc_path = format!("/presign/upload/local?id={enc_id}&compression={}&part=upper&format=rafs", url_encode(comp_label));
    let (loc_status, loc_body) = http_post_json(&upload_base, &loc_path, &token, None, Duration::from_secs(15))
        .map_err(|e| PackError::err(76, format!("POST /presign/upload/local failed: {e}")))?;
    if matches!(loc_status, 403 | 409 | 410) {
        return Err(PackError::err(1, format!("POST /presign/upload/local returned HTTP {loc_status}: {loc_body}")));
    }
    if loc_status != 200 {
        return Err(PackError::err(76, format!("POST /presign/upload/local returned HTTP {loc_status}: {loc_body}")));
    }
    let loc_json: serde_json::Value = serde_json::from_str(&loc_body)
        .map_err(|e| PackError::err(76, format!("invalid /presign/upload/local JSON: {e}")))?;
    // Create guard now so any subsequent failure before finish sends POST /abort.
    let mut guard = DirectUploadGuard { upload_base, token, enc_id, data_key: String::new(), disarmed: false };
    let cache_put_url = loc_json.get("cachePutUrl").and_then(|v| v.as_str()).filter(|s| !s.is_empty())
        .ok_or_else(|| PackError::err(76, "POST /presign/upload/local missing cachePutUrl"))?;
    let data_key = loc_json.get("key").and_then(|v| v.as_str()).filter(|s| !s.is_empty())
        .ok_or_else(|| PackError::err(76, "POST /presign/upload/local missing key"))?;
    if !data_key.ends_with(".rafs") {
        return Err(PackError::err(
            1,
            format!("snapshot-proxy does not support format=rafs (returned key={data_key:?}); update snapshot-proxy or use snapshot_format=tar"),
        ));
    }
    guard.data_key = data_key.to_string();

    let put_parsed = parse_http_url(cache_put_url)
        .map_err(|e| PackError::err(76, format!("cachePutUrl unsupported: {e}")))?;
    let ct = loc_json.get("contentType").and_then(|v| v.as_str()).filter(|s| !s.is_empty())
        .unwrap_or("application/octet-stream");
    let mut stream = connect_tcp_url(&put_parsed, Duration::from_millis(1500), Duration::from_secs(180))
        .map_err(|e| PackError::err(76, format!("local cache connect failed: {e}")))?;
    let hdr = format!(
        "PUT {} HTTP/1.1\r\nHost: {}\r\nContent-Type: {ct}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        put_parsed.path_and_query, put_parsed.host_header
    );
    stream.write_all(hdr.as_bytes()).map_err(|e| PackError::err(75, format!("write PUT headers: {e}")))?;
    Ok((guard, HttpChunkedWriter { stream, buf: Vec::with_capacity(HTTP_CHUNK_BUF_BYTES) }))
}

pub fn run_pack(args: PackArgs) -> Result<(), PackError> {
    run_pack_with_sink(args, None, None).map(|_| ())
}

pub fn run_pack_with_sink(
    args: PackArgs,
    custom_writer: Option<Box<dyn Write + Send>>,
    meta_slot: Option<Arc<Mutex<Option<PackMeta>>>>,
) -> Result<PackResult, PackError> {
    let t0 = Instant::now();
    if !args.chunk_size.is_power_of_two() || args.chunk_size < 4096 || args.chunk_size > 8 * 1024 * 1024 {
        return Err(PackError::err(1, format!("invalid --chunk-size {}", args.chunk_size)));
    }
    if args.batch_size != 0 && (!args.batch_size.is_power_of_two() || args.batch_size < 4096 || args.batch_size > args.chunk_size) {
        return Err(PackError::err(1, format!("invalid --batch-size {}", args.batch_size)));
    }

    let has_custom = custom_writer.is_some();
    let (upload_url_trimmed, output_trimmed) = (args.upload_url.trim().to_string(), args.output.trim().to_string());
    let direct_upload = !has_custom && !upload_url_trimmed.is_empty();
    if direct_upload && !output_trimmed.is_empty() {
        return Err(PackError::err(1, "cannot combine -o/--output with --upload-url"));
    }
    if !direct_upload && !has_custom && output_trimmed.is_empty() {
        return Err(PackError::err(1, "pack requires -o/--output or --upload-url"));
    }
    if has_custom {
        unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) };
    }
    let (mut direct_guard, direct_put_writer) = if direct_upload {
        if args.token_file.trim().is_empty() || args.snap_id.trim().is_empty() {
            return Err(PackError::err(1, "--upload-url requires --token-file and --snap-id"));
        }
        unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) };
        let (g, w) = begin_direct_upload(&args, &upload_url_trimmed)?;
        (Some(g), Some(w))
    } else {
        (None, None)
    };

    let src_real = fs::canonicalize(&args.src).map_err(|e| PackError::err(1, format!("canonicalize --src {:?}: {e}", args.src)))?;
    let src_st = lstat_path(&src_real).map_err(|e| PackError::err(1, format!("stat --src {:?}: {e}", src_real)))?;
    if (src_st.st_mode as u16 & (libc::S_IFMT as u16)) != (libc::S_IFDIR as u16) {
        return Err(PackError::err(1, format!("--src is not a directory: {:?}", args.src)));
    }
    let prefix_segs = normalize_prefix(&args.prefix).map_err(|e| PackError::err(1, e))?;
    let prefix_display = if prefix_segs.is_empty() {
        String::from("/")
    } else {
        prefix_segs.iter().map(|s| String::from_utf8_lossy(s)).collect::<Vec<_>>().join("/")
    };
    let threads = if args.threads == 0 {
        std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).clamp(1, 16)
    } else {
        args.threads.clamp(1, 32)
    };

    let base_real = if !args.base_dir.trim().is_empty() {
        let br = fs::canonicalize(&args.base_dir)
            .map_err(|e| PackError::err(1, format!("canonicalize --base-dir {:?}: {e}", args.base_dir)))?;
        let bst = lstat_path(&br).map_err(|e| PackError::err(1, format!("stat --base-dir {:?}: {e}", br)))?;
        if (bst.st_mode as u16 & (libc::S_IFMT as u16)) != (libc::S_IFDIR as u16) {
            return Err(PackError::err(1, format!("--base-dir is not a directory: {:?}", args.base_dir)));
        }
        Some(br)
    } else {
        None
    };

    let mut tb = TreeBuilder {
        inodes: Vec::new(),
        hardlinks: HashMap::new(),
        reg_files: Vec::new(),
        exclude_throwaway: args.exclude_throwaway,
        live: args.live,
        opaque_xattr: args.opaque_xattr.as_bytes().to_vec(),
        whiteout_xattr: args.whiteout_xattr.as_bytes().to_vec(),
    };
    let src_rec_idx = tb.alloc_inode(InodeRec {
        mode: src_st.st_mode as u16,
        uid: src_st.st_uid as u32,
        gid: src_st.st_gid as u32,
        nlink: 2,
        mtime_sec: src_st.st_mtime.max(0) as u64,
        mtime_nsec: src_st.st_mtime_nsec.clamp(0, 999_999_999) as u32,
        xattrs: read_xattrs(&src_real),
        kind: InodeKind::Dir { children: Vec::new() },
    });
    tb.walk_overlay_dir(base_real.as_deref(), Some(&src_real), b"", src_rec_idx).map_err(|e| PackError::err(1, e))?;

    let root_idx = prefix_segs.iter().rev().fold(src_rec_idx, |child_idx, seg| {
        tb.alloc_inode(InodeRec {
            mode: (libc::S_IFDIR as u16) | 0o755,
            uid: 0,
            gid: 0,
            nlink: 3,
            mtime_sec: 0,
            mtime_nsec: 0,
            xattrs: Vec::new(),
            kind: InodeKind::Dir { children: vec![(seg.clone(), child_idx)] },
        })
    });

    let (mut hot_candidates, mut tier1_small, mut tier1_large) = (Vec::new(), Vec::new(), Vec::new());
    for (rel, idx, sz) in tb.reg_files {
        if is_boot_hot_rel(&rel, sz) {
            hot_candidates.push((rel, idx, sz));
        } else if sz <= SMALL_FILE_PACK_BYTES {
            tier1_small.push((rel, idx));
        } else {
            tier1_large.push((rel, idx));
        }
    }
    hot_candidates.sort_by(|a, b| (a.0.starts_with(b"var/log/"), &a.0).cmp(&(b.0.starts_with(b"var/log/"), &b.0)));

    let (mut tier0_small, mut tier0_medium, mut boot_hot_bytes) = (Vec::new(), Vec::new(), 0u64);
    for (rel, idx, sz) in hot_candidates {
        if boot_hot_bytes + sz <= BOOT_HOT_MAX_TOTAL_BYTES {
            boot_hot_bytes += sz;
            if sz <= SMALL_FILE_PACK_BYTES { tier0_small.push((rel, idx)); } else { tier0_medium.push((rel, idx)); }
        } else if sz <= SMALL_FILE_PACK_BYTES {
            tier1_small.push((rel, idx));
        } else {
            tier1_large.push((rel, idx));
        }
    }
    for list in [&mut tier0_small, &mut tier0_medium, &mut tier1_small, &mut tier1_large] {
        list.sort_by(|a, b| a.0.cmp(&b.0));
    }

    let mut inodes = tb.inodes;
    let to_stdout = !direct_upload && !has_custom && output_trimmed == "-";
    let (out_path_final, tmp_file_path) = if direct_upload || has_custom || to_stdout {
        (None, None)
    } else {
        let p = PathBuf::from(&output_trimmed);
        if let Some(parent) = p.parent().filter(|d| !d.as_os_str().is_empty()) {
            fs::create_dir_all(parent).map_err(|e| PackError::err(1, format!("create output dir {}: {e}", parent.display())))?;
        }
        let tmp_p = p.with_extension(format!(
            "tmp.{}.{}",
            std::process::id(),
            std::time::UNIX_EPOCH.elapsed().map(|d| d.as_nanos()).unwrap_or(0)
        ));
        (Some(p), Some(tmp_p))
    };

    let stdout_handle;
    let sink: PackSink<'_> = if let Some(w) = custom_writer {
        PackSink::Boxed(BufWriter::with_capacity(STREAM_BUF_BYTES, w))
    } else if let Some(w) = direct_put_writer {
        PackSink::Http(w)
    } else if to_stdout {
        stdout_handle = io::stdout();
        PackSink::Stdout(BufWriter::with_capacity(STREAM_BUF_BYTES, stdout_handle.lock()))
    } else {
        let f = File::create(tmp_file_path.as_ref().unwrap()).map_err(|e| PackError::err(1, format!("create output file: {e}")))?;
        PackSink::File(BufWriter::with_capacity(STREAM_BUF_BYTES, f))
    };
    let mut cw = CountingWriter::new(sink);

    let pack_res: Result<(u64, u64, u64, u64, u64, u64), String> = (|| {
        let (chunk_size, batch_size, comp, is_live) = (args.chunk_size as usize, args.batch_size as usize, args.compressor, args.live);
        let jobs_for = |entries: &[(Vec<u8>, usize)]| -> Vec<(usize, FileSource, PathBuf)> {
            entries.iter().filter_map(|(_, idx)| match &inodes[*idx].kind {
                InodeKind::Regular { source, rel_path, .. } => Some((*idx, *source, rel_path.clone())),
                _ => None,
            }).collect()
        };
        let t0_small_jobs = jobs_for(&tier0_small);
        let mut t0_med_jobs = jobs_for(&tier0_medium);
        let t1_small_jobs = jobs_for(&tier1_small);
        let mut t1_large_jobs = jobs_for(&tier1_large);

        let (work_tx, work_rx) = mpsc::sync_channel::<WorkItem>(threads * 2);
        // The workers' alone, so it ends with the last of them: after a failed write, a feeder that
        // waits for room in it would else wait for ever.
        let work_rx = Arc::new(Mutex::new(work_rx));
        let (done_tx, done_rx) = mpsc::sync_channel::<Result<CompletedWork, String>>(threads * 2);
        let abort = Arc::new(AtomicBool::new(false));

        let (mut chunks_v2_raw, mut batch_ctxs_raw, mut chunk_table_raw) = (Vec::new(), Vec::new(), Vec::new());
        let (mut chunk_count, mut batch_count, mut u_off_blocks) = (0u32, 0u32, 0u64);
        let (mut dropped_inodes, mut size_updates) = (Vec::new(), Vec::new());

        std::thread::scope(|s| -> Result<(), String> {
            let done_tx_f = done_tx.clone();
            let abort_f = abort.clone();
            let src_real_feeder = src_real.clone();
            let base_real_feeder = base_real.clone();
            let feeder = s.spawn(move || -> Result<(Vec<usize>, Vec<(usize, u64)>), String> {
                let upper_root_fd = open_dir_nofollow(&src_real_feeder)
                    .map_err(|e| format!("open {}: {e}", src_real_feeder.display()))?;
                let base_root_fd = match base_real_feeder.as_ref() {
                    Some(br) => Some(open_dir_nofollow(br).map_err(|e| format!("open {}: {e}", br.display()))?),
                    None => None,
                };
                let (tx, mut seq, mut drops, mut updates) = (work_tx, 0u64, Vec::new(), Vec::new());
                let open_live = |source: FileSource, rel: &Path, ino_idx: usize, drops: &mut Vec<usize>| -> Result<Option<File>, String> {
                    let fd = match source {
                        FileSource::Upper => upper_root_fd.as_raw_fd(),
                        FileSource::Base => base_root_fd
                            .as_ref()
                            .ok_or_else(|| "missing base_root_fd".to_string())?
                            .as_raw_fd(),
                    };
                    match open_reg_under_root(fd, rel) {
                        Ok(f) => Ok(Some(f)),
                        Err(e)
                            if source == FileSource::Upper
                                && is_live
                                && (is_transient_live_err(&e)
                                    || matches!(e.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR) | Some(libc::ENXIO))) =>
                        {
                            drops.push(ino_idx);
                            Ok(None)
                        }
                        Err(e) => Err(format!("open {}: {e}", rel.display())),
                    }
                };
                let send = |seq: &mut u64, raw: Vec<u8>, kind: WorkKind| -> Result<(), String> {
                    if abort_f.load(Ordering::Relaxed) { return Err("pack aborted".into()); }
                    let s_id = *seq;
                    *seq += 1;
                    tx.send(WorkItem { seq: s_id, raw, kind }).map_err(|_| "worker channel closed".to_string())
                };
                let feed_small = |jobs: Vec<(usize, FileSource, PathBuf)>, overflow: &mut Vec<(usize, FileSource, PathBuf)>, seq: &mut u64, drops: &mut Vec<usize>, updates: &mut Vec<(usize, u64)>| -> Result<(), String> {
                    let (mut cur_raw, mut cur_items, mut tmp) = (Vec::with_capacity(batch_size.max(chunk_size)), Vec::new(), Vec::new());
                    let limit = if batch_size > 0 { batch_size } else { chunk_size };
                    for (ino_idx, source, rel) in jobs {
                        if abort_f.load(Ordering::Relaxed) { break; }
                        let Some(mut f) = open_live(source, &rel, ino_idx, drops)? else { continue };
                        read_up_to(&mut f, &mut tmp, limit + 1).map_err(|e| format!("read {}: {e}", rel.display()))?;
                        if tmp.is_empty() {
                            updates.push((ino_idx, 0));
                            continue;
                        }
                        if tmp.len() > limit {
                            overflow.push((ino_idx, source, rel));
                            continue;
                        }
                        updates.push((ino_idx, tmp.len() as u64));
                        if batch_size == 0 {
                            send(seq, std::mem::take(&mut tmp), WorkKind::SingleChunk { ino_idx })?;
                        } else {
                            if !cur_raw.is_empty() && cur_raw.len() + tmp.len() > batch_size {
                                send(seq, std::mem::take(&mut cur_raw), WorkKind::Batch { items: std::mem::take(&mut cur_items) })?;
                            }
                            cur_items.push(BatchSubFile { ino_idx, off_in_batch: cur_raw.len(), len: tmp.len() });
                            cur_raw.extend_from_slice(&tmp);
                        }
                    }
                    if !cur_raw.is_empty() {
                        send(seq, cur_raw, WorkKind::Batch { items: cur_items })?;
                    }
                    Ok(())
                };
                let feed_chunked = |jobs: Vec<(usize, FileSource, PathBuf)>, seq: &mut u64, drops: &mut Vec<usize>, updates: &mut Vec<(usize, u64)>| -> Result<(), String> {
                    for (ino_idx, source, rel) in jobs {
                        if abort_f.load(Ordering::Relaxed) { break; }
                        let Some(mut f) = open_live(source, &rel, ino_idx, drops)? else { continue };
                        let mut total_read = 0u64;
                        loop {
                            let mut buf = Vec::new();
                            read_up_to(&mut f, &mut buf, chunk_size).map_err(|e| format!("read {}: {e}", rel.display()))?;
                            if buf.is_empty() { break; }
                            let is_last = buf.len() < chunk_size;
                            total_read += buf.len() as u64;
                            send(seq, buf, WorkKind::SingleChunk { ino_idx })?;
                            if is_last { break; }
                        }
                        updates.push((ino_idx, total_read));
                    }
                    Ok(())
                };

                feed_small(t0_small_jobs, &mut t0_med_jobs, &mut seq, &mut drops, &mut updates)?;
                feed_chunked(t0_med_jobs, &mut seq, &mut drops, &mut updates)?;
                feed_small(t1_small_jobs, &mut t1_large_jobs, &mut seq, &mut drops, &mut updates)?;
                feed_chunked(t1_large_jobs, &mut seq, &mut drops, &mut updates)?;
                drop(tx);
                drop(done_tx_f);
                Ok((drops, updates))
            });

            let workers: Vec<_> = (0..threads).map(|_| {
                let (rx, tx_done, abort_w) = (work_rx.clone(), done_tx.clone(), abort.clone());
                s.spawn(move || {
                    while !abort_w.load(Ordering::Relaxed) {
                        let Ok(wi) = rx.lock().unwrap().recv() else { break };
                        let uncomp_len = wi.raw.len();
                        let res = compress_block(&wi.raw, comp).map(|(payload, compressed)| CompletedWork {
                            seq: wi.seq, payload, uncomp_len, compressed, kind: wi.kind,
                        });
                        if tx_done.send(res).is_err() { break; }
                    }
                })
            }).collect();
            drop(work_rx);
            drop(done_tx);

            let (mut next_seq, mut pending, mut stream_err) = (0u64, BTreeMap::new(), None);
            for item_res in done_rx {
                let cw_item = match item_res {
                    Ok(v) => v,
                    Err(e) => { stream_err = Some(e); abort.store(true, Ordering::Relaxed); break; }
                };
                pending.insert(cw_item.seq, cw_item);
                while let Some(done) = pending.remove(&next_seq) {
                    next_seq += 1;
                    let (comp_off, comp_len) = (cw.bytes_written, done.payload.len());
                    if let Err(e) = cw.write_raw(&done.payload) {
                        stream_err = Some(e);
                        abort.store(true, Ordering::Relaxed);
                        break;
                    }
                    let mut record_chunk = |ino_idx: usize, ulen: usize, flags: u64, cinfo: u64, data_f: u64, v1_off: u64, v1_end: u64| {
                        let ci_idx = chunk_count;
                        chunk_count += 1;
                        let u_off = u_off_blocks as u32;
                        u_off_blocks += (ulen as u64).div_ceil(BLOCK_SIZE as u64);
                        let uinfo = (u_off as u64) | ((((ulen as u64) - 1) & 0xff_ffff) << 32) | flags;
                        chunks_v2_raw.extend_from_slice(&uinfo.to_le_bytes());
                        chunks_v2_raw.extend_from_slice(&cinfo.to_le_bytes());
                        chunks_v2_raw.extend_from_slice(&data_f.to_le_bytes());
                        push_chunk_v1(&mut chunk_table_raw, comp, done.compressed, v1_off, v1_end, (u_off as u64) * (BLOCK_SIZE as u64), ulen as u64, ci_idx);
                        if let InodeKind::Regular { chunks, .. } = &mut inodes[ino_idx].kind {
                            chunks.push((ci_idx, u_off));
                        }
                    };
                    match done.kind {
                        WorkKind::Batch { items } => {
                            let bidx = batch_count;
                            batch_count += 1;
                            let mut bctx = [0u8; BATCH_CTX_SIZE];
                            put_u32(&mut bctx, 0, comp_len as u32);
                            put_u32(&mut bctx, 4, done.uncomp_len as u32);
                            batch_ctxs_raw.extend_from_slice(&bctx);
                            let bflag = CHUNK_V2_FLAG_BATCH | CHUNK_V2_FLAG_COMPRESSED;
                            for sf in items {
                                record_chunk(sf.ino_idx, sf.len, bflag, comp_off & 0xff_ffff_ffff, ((bidx as u64) << 32) | (sf.off_in_batch as u64), 0, comp_len as u64);
                            }
                        }
                        WorkKind::SingleChunk { ino_idx } => {
                            let cflag = if done.compressed { CHUNK_V2_FLAG_COMPRESSED } else { 0 };
                            let cinfo = (comp_off & 0xff_ffff_ffff) | (((comp_len as u64) & 0xff_ffff) << 40);
                            record_chunk(ino_idx, done.uncomp_len, cflag, cinfo, 0, comp_off, comp_off + comp_len as u64);
                        }
                    }
                }
                if stream_err.is_some() { break; }
            }

            if stream_err.is_some() { abort.store(true, Ordering::Relaxed); }
            for w in workers { let _ = w.join(); }
            let feeder_res = feeder.join().map_err(|_| "pack reader thread panicked".to_string())?;
            if let Some(e) = stream_err { return Err(e); }
            (dropped_inodes, size_updates) = feeder_res?;
            Ok(())
        })?;

        for ino_idx in dropped_inodes {
            if let InodeKind::Regular { dropped, actual_size, chunks, .. } = &mut inodes[ino_idx].kind {
                *dropped = true; *actual_size = 0; chunks.clear();
            }
        }
        for (ino_idx, actual) in size_updates {
            if let InodeKind::Regular { actual_size, .. } = &mut inodes[ino_idx].kind {
                *actual_size = actual;
            }
        }

        let (blob_comp_size, blob_uncomp_size) = (cw.bytes_written, u_off_blocks * (BLOCK_SIZE as u64));
        let mut toc_buf = Vec::with_capacity(4 * TOC_ENTRY_SIZE);
        let mut meta_start_off = None;

        let (ci_offset, ci_comp_size, ci_uncomp_size, blob_digest) = if chunk_count > 0 {
            push_toc_entry(&mut toc_buf, TOC_FLAG_NONE, "image.blob", &[0u8; 32], 0, blob_comp_size, blob_uncomp_size);
            cw.write_raw(&make_ustar_header("image.blob", blob_comp_size))?;

            let mut uncomp_meta = [chunks_v2_raw.as_slice(), batch_ctxs_raw.as_slice()].concat();
            uncomp_meta.shrink_to_fit();
            let (zran_off, zran_size) = (chunks_v2_raw.len() as u64, batch_ctxs_raw.len() as u64);
            let bm_digest: [u8; 32] = Sha256::digest(&uncomp_meta).into();
            let mut bid_h = Sha256::new();
            bid_h.update(bm_digest);
            bid_h.update(blob_comp_size.to_le_bytes());
            bid_h.update(blob_uncomp_size.to_le_bytes());
            let blob_id_digest: [u8; 32] = bid_h.finalize().into();
            let bm_comp = zstd::bulk::compress(&uncomp_meta, 1).map_err(|e| format!("compress blob.meta: {e}"))?;

            let bm_off = cw.bytes_written;
            meta_start_off = Some(bm_off);
            let mut bm_hdr = vec![0u8; BLOB_CCT_HEADER_SIZE];
            put_u32(&mut bm_hdr, 0, BLOB_CCT_MAGIC);
            put_u32(&mut bm_hdr, 4, blob_features(batch_count));
            put_u32(&mut bm_hdr, 8, CompAlgo::Zstd as u32);
            put_u32(&mut bm_hdr, 12, chunk_count);
            put_u64(&mut bm_hdr, 16, bm_off);
            put_u64(&mut bm_hdr, 24, bm_comp.len() as u64);
            put_u64(&mut bm_hdr, 32, uncomp_meta.len() as u64);
            if batch_count > 0 {
                put_u64(&mut bm_hdr, 40, zran_off);
                put_u64(&mut bm_hdr, 48, zran_size);
                put_u32(&mut bm_hdr, 56, batch_count);
            }
            put_u32(&mut bm_hdr, BLOB_CCT_HEADER_SIZE - 4, BLOB_CCT_MAGIC);
            let bh_digest: [u8; 32] = Sha256::digest(&bm_hdr).into();

            cw.write_raw(&bm_comp)?;
            let bh_off = cw.bytes_written;
            cw.write_raw(&bm_hdr)?;
            cw.write_raw(&make_ustar_header("blob.meta", (bm_comp.len() + BLOB_CCT_HEADER_SIZE) as u64))?;
            push_toc_entry(&mut toc_buf, TOC_FLAG_ZSTD, "blob.meta", &bm_digest, bm_off, bm_comp.len() as u64, uncomp_meta.len() as u64);
            push_toc_entry(&mut toc_buf, TOC_FLAG_NONE, "blob.meta.header", &bh_digest, bh_off, BLOB_CCT_HEADER_SIZE as u64, BLOB_CCT_HEADER_SIZE as u64);
            (bm_off, bm_comp.len() as u64, uncomp_meta.len() as u64, blob_id_digest)
        } else {
            (0, 0, 0, [0u8; 32])
        };

        let boot_bytes = build_image_boot(
            &mut inodes, root_idx, args.chunk_size, comp, chunk_count, batch_count,
            cw.bytes_written, blob_uncomp_size, ci_offset, ci_comp_size, ci_uncomp_size, &blob_digest, &chunk_table_raw,
        )?;
        let boot_digest: [u8; 32] = Sha256::digest(&boot_bytes).into();
        // Never write an index the reader refuses: the sandbox would sleep and not wake again.
        if boot_bytes.len() > crate::rafs::MAX_TOC_UNCOMP_BYTES {
            return Err(format!(
                "too many files for one snapshot: their index is {} bytes, the most is {}",
                boot_bytes.len(),
                crate::rafs::MAX_TOC_UNCOMP_BYTES
            ));
        }
        let boot_comp = zstd::bulk::compress(&boot_bytes, 1).map_err(|e| format!("compress image.boot: {e}"))?;
        let boot_off = cw.bytes_written;
        meta_start_off.get_or_insert(boot_off);
        cw.write_raw(&boot_comp)?;
        cw.write_raw(&make_ustar_header("image.boot", boot_comp.len() as u64))?;
        push_toc_entry(&mut toc_buf, TOC_FLAG_ZSTD, "image.boot", &boot_digest, boot_off, boot_comp.len() as u64, boot_bytes.len() as u64);

        cw.write_raw(&toc_buf)?;
        cw.write_raw(&make_ustar_header("rafs.blob.toc", toc_buf.len() as u64))?;
        if matches!(cw.inner, PackSink::Stdout(_) | PackSink::File(_) | PackSink::Boxed(_)) {
            cw.flush()?;
        }

        let unpacked_bytes: u64 = inodes
            .iter()
            .filter_map(|rec| match &rec.kind {
                InodeKind::Regular { actual_size, dropped: false, .. } => Some(*actual_size),
                _ => None,
            })
            .sum();
        let total_size = cw.bytes_written;
        Ok((total_size, total_size - meta_start_off.unwrap_or(total_size), boot_comp.len() as u64, boot_bytes.len() as u64, blob_uncomp_size, unpacked_bytes))
    })();

    let (total_size, toc_size_bytes, boot_comp_bytes, boot_uncomp_bytes, blob_data_bytes, unpacked_bytes) = match pack_res {
        Ok(v) => v,
        Err(e) => {
            let sink_failed = cw.sink_io_failed;
            drop(cw);
            if let Some(ref tmp_p) = tmp_file_path { let _ = fs::remove_file(tmp_p); }
            return Err(PackError::err(if direct_upload && sink_failed { 75 } else { 1 }, e));
        }
    };

    let elapsed_ms = t0.elapsed().as_millis() as u64;
    let meta = PackMeta {
        format: "rafs",
        compressor: args.compressor.as_str(),
        size_bytes: total_size,
        unpacked_bytes,
        toc_size_bytes,
        toc_fetch_hint_bytes: toc_size_bytes + BLOCK_SIZE as u64,
        boot_compressed_bytes: boot_comp_bytes,
        boot_uncompressed_bytes: boot_uncomp_bytes,
        blob_data_bytes,
        boot_hot_bytes,
        pack_ms: elapsed_ms,
    };
    // Populate meta_slot before dropping the sink so pipe readers see metadata at EOF.
    if let Some(slot) = &meta_slot {
        *slot.lock().unwrap() = Some(meta.clone());
    }

    match cw.inner {
        PackSink::Http(w) => match w.finish() {
            Ok((200 | 201, _)) => {}
            Ok((st, body)) if matches!(st, 408 | 413 | 500 | 502 | 503 | 507) => {
                return Err(PackError::err(75, format!("local PUT returned HTTP {st}: {body}")));
            }
            Ok((st, body)) => return Err(PackError::err(1, format!("local PUT returned HTTP {st}: {body}"))),
            Err(e) => return Err(PackError::err(75, format!("local PUT finish failed: {e}"))),
        },
        PackSink::File(_) => {
            if let (Some(tmp_p), Some(final_p)) = (tmp_file_path.as_ref(), out_path_final.as_ref()) {
                fs::rename(tmp_p, final_p).map_err(|e| {
                    let _ = fs::remove_file(tmp_p);
                    PackError::err(1, format!("rename output to {}: {e}", final_p.display()))
                })?;
            }
        }
        PackSink::Stdout(_) | PackSink::Boxed(_) => {}
    }

    let meta_json = serde_json::to_string(&meta).map_err(|e| PackError::err(1, format!("serialize meta JSON: {e}")))?;
    if !args.meta_out.trim().is_empty() {
        write_atomic(&args.meta_out, meta_json.as_bytes(), None).map_err(|e| PackError::err(1, e))?;
    }

    let mut local_key: Option<String> = None;
    if let Some(ref mut c) = direct_guard {
        let fin_body = serde_json::json!({
            "sizeBytes": total_size, "localFlushed": true, "key": c.data_key, "tocSizeBytes": toc_size_bytes,
        });
        let fin_bytes = serde_json::to_vec(&fin_body).map_err(|e| PackError::err(1, format!("serialize finish JSON: {e}")))?;
        let fin_path = format!("/presign/upload/finish?id={}&part=upper", c.enc_id);
        match http_post_json(&c.upload_base, &fin_path, &c.token, Some(&fin_bytes), Duration::from_secs(15)) {
            Ok((200, _)) => c.disarmed = true,
            Ok((st, body)) => return Err(PackError::err(1, format!("POST /presign/upload/finish returned HTTP {st}: {body}"))),
            Err(e) => return Err(PackError::err(1, format!("POST /presign/upload/finish failed: {e}"))),
        }
        if !args.local_keys_file.trim().is_empty() {
            if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&args.local_keys_file) {
                let _ = writeln!(f, "{}", c.data_key);
            }
        }
        local_key = Some(c.data_key.clone());
    }

    eprintln!(
        "sbx-timing: phase=rafs_pack mode={} comp={} threads={} size={} toc={} boot={} boot_hot={} prefix={} ms={elapsed_ms}",
        if direct_upload { "rust_direct" } else { "rust" },
        meta.compressor, threads, total_size, toc_size_bytes, boot_uncomp_bytes, boot_hot_bytes, prefix_display
    );
    if !to_stdout && !direct_upload && !has_custom {
        println!("{meta_json}");
    }
    Ok(PackResult { meta, local_key })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn connect_tcp_url_direct_ip_and_refused_fast_fail() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let url = ParsedHttpUrl {
            host: "127.0.0.1".into(),
            host_header: format!("127.0.0.1:{}", addr.port()),
            port: addr.port(),
            path_and_query: "/".into(),
        };
        let s = connect_tcp_url(&url, Duration::from_secs(2), Duration::from_secs(2)).unwrap();
        drop(s);
        unsafe { libc::shutdown(listener.as_raw_fd(), libc::SHUT_RDWR); }
        drop(listener);
        let t0 = Instant::now();
        let err = connect_tcp_url(&url, Duration::from_secs(5), Duration::from_secs(2)).unwrap_err();
        assert!(
            matches!(err.kind(), io::ErrorKind::ConnectionRefused | io::ErrorKind::TimedOut | io::ErrorKind::Other)
                || !err.to_string().is_empty()
        );
        assert!(t0.elapsed() < Duration::from_millis(500), "expected fast fail on ECONNREFUSED, took {:?}", t0.elapsed());
    }

    fn scratch(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    /// Takes so many bytes, then stalls, so that everything before it fills up, and fails.
    struct BreaksAfter(usize);
    impl Write for BreaksAfter {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            if self.0 < b.len() {
                std::thread::sleep(Duration::from_millis(100));
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            self.0 -= b.len();
            Ok(b.len())
        }
        fn flush(&mut self) -> io::Result<()> { Ok(()) }
    }

    #[test]
    fn a_failed_write_ends_the_pack_when_the_work_queue_is_full() {
        let dir = scratch("sbx-pack-broken-sink");
        for i in 0..600u32 {
            fs::write(dir.join(format!("f{i}")), vec![i as u8; 60_000]).unwrap();
        }
        fs::write(dir.join("big"), vec![7u8; 64 << 20]).unwrap();
        let (tx, rx) = mpsc::channel();
        let src = dir.to_string_lossy().into_owned();
        std::thread::spawn(move || {
            for i in 0..4 {
                let args = PackArgs { src: src.clone(), threads: 1, compressor: CompAlgo::None, ..Default::default() };
                let failed = run_pack_with_sink(args, Some(Box::new(BreaksAfter(i * 15_000_000))), None).is_err();
                tx.send(failed).unwrap();
            }
        });
        for i in 0..4 {
            assert_eq!(rx.recv_timeout(Duration::from_secs(20)), Ok(true), "pack {i} did not end");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_host_timeout_parses_ip_literals_and_bounds_dns() {
        let v4 = resolve_host_timeout("127.0.0.1", 8081, Duration::from_millis(100)).unwrap();
        assert_eq!(v4, vec![SocketAddr::new("127.0.0.1".parse().unwrap(), 8081)]);
        let v6 = resolve_host_timeout("[::1]", 8081, Duration::from_millis(100)).unwrap();
        assert_eq!(v6, vec![SocketAddr::new("::1".parse().unwrap(), 8081)]);
        let t0 = Instant::now();
        let res = resolve_host_timeout("nonexistent.invalid", 8081, Duration::from_millis(300));
        assert!(res.is_err());
        assert!(t0.elapsed() < Duration::from_secs(2), "DNS lookup exceeded bound: {:?}", t0.elapsed());
    }

    #[test]
    fn budgets_have_no_duplicates_and_multi_addr_reaches_second() {
        assert!(is_in_cluster_ip("::ffff:10.0.1.5".parse().unwrap()));
        assert!(!is_in_cluster_ip("::ffff:198.51.100.10".parse().unwrap()));
        assert_eq!(connect_attempt_budgets(Duration::from_millis(100)), vec![Duration::from_millis(100)]);
        assert_eq!(
            connect_attempt_budgets(Duration::from_millis(400)),
            vec![Duration::from_millis(150), Duration::from_millis(250)]
        );
        assert_eq!(
            connect_attempt_budgets(Duration::from_secs(2)),
            vec![Duration::from_millis(150), Duration::from_millis(300), Duration::from_millis(1550)]
        );

        let dead_l = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_addr = dead_l.local_addr().unwrap();
        unsafe { libc::shutdown(dead_l.as_raw_fd(), libc::SHUT_RDWR); }
        drop(dead_l);
        let live_l = TcpListener::bind("127.0.0.1:0").unwrap();
        let live_addr = live_l.local_addr().unwrap();
        let s = connect_tcp_addrs(vec![dead_addr, live_addr], Duration::from_secs(2), Duration::from_secs(2)).unwrap();
        assert_eq!(s.peer_addr().unwrap(), live_addr);
    }
}
