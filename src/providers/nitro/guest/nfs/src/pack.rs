//! Multi-threaded single-pass streaming RAFS v6 packer (`sbx-nfs pack`).
//!
//! Streams file data batches and chunks straight into `--output` (or `-` for stdout)
//! while parallel worker threads compress chunks with LZ4-block or Zstd-1, then
//! appends `blob.meta`, `image.boot`, and `rafs.blob.toc` at EOF with zero temp files.

use crate::rafs::{
    is_boot_hot_rel, CompAlgo, BATCH_CTX_SIZE, BLOB_CCT_HEADER_SIZE, BLOB_CCT_MAGIC,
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
use std::ffi::{CString, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, IoSlice, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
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
    fn fatal(message: impl Into<String>) -> Self {
        Self {
            exit_code: 1,
            message: message.into(),
        }
    }

    fn retry_sync(message: impl Into<String>) -> Self {
        Self {
            exit_code: 75,
            message: message.into(),
        }
    }

    fn fallback_pipe(message: impl Into<String>) -> Self {
        Self {
            exit_code: 76,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for PackError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl From<String> for PackError {
    fn from(message: String) -> Self {
        Self::fatal(message)
    }
}

pub struct PackArgs {
    pub src: String,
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

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PackMeta {
    format: &'static str,
    compressor: &'static str,
    size_bytes: u64,
    toc_size_bytes: u64,
    toc_fetch_hint_bytes: u64,
    boot_compressed_bytes: u64,
    boot_uncompressed_bytes: u64,
    blob_data_bytes: u64,
    boot_hot_bytes: u64,
    pack_ms: u64,
}

#[derive(Clone)]
struct XattrEntry {
    name_index: u8,
    suffix: Vec<u8>,
    value: Vec<u8>,
}

enum InodeKind {
    Dir { children: Vec<(Vec<u8>, usize)> },
    Regular {
        path: PathBuf,
        actual_size: u64,
        dropped: bool,
        chunks: Vec<(u32, u32)>,
    },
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

struct ParsedHttpUrl {
    host: String,
    host_header: String,
    port: u16,
    path_and_query: String,
}

fn parse_http_url(raw: &str) -> Result<ParsedHttpUrl, String> {
    let trimmed = raw.trim();
    if trimmed.len() < 7 || !trimmed[..7].eq_ignore_ascii_case("http://") {
        return Err(format!("expected http:// URL, got {trimmed:?}"));
    }
    let after_scheme = &trimmed[7..];
    let after_scheme = after_scheme.split('#').next().unwrap_or(after_scheme);
    let auth_end = after_scheme
        .find(['/', '?'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..auth_end];
    if authority.is_empty() || authority.contains('@') {
        return Err(format!("invalid authority in URL {trimmed:?}"));
    }
    let rest = &after_scheme[auth_end..];
    let path_and_query = if rest.is_empty() {
        String::from("/")
    } else if rest.starts_with('?') {
        format!("/{rest}")
    } else {
        rest.to_string()
    };

    let (host, fmt_host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((h, tail)) = after_open.split_once(']') else {
            return Err(format!("unclosed IPv6 host in {trimmed:?}"));
        };
        let port = if tail.is_empty() {
            80
        } else if let Some(ps) = tail.strip_prefix(':') {
            ps.parse::<u16>()
                .map_err(|_| format!("invalid port in {trimmed:?}"))?
        } else {
            return Err(format!("invalid IPv6 authority in {trimmed:?}"));
        };
        (h.to_string(), format!("[{h}]"), port)
    } else if let Some((h, ps)) = authority.split_once(':') {
        let port = ps
            .parse::<u16>()
            .map_err(|_| format!("invalid port in {trimmed:?}"))?;
        (h.to_string(), h.to_string(), port)
    } else {
        (authority.to_string(), authority.to_string(), 80)
    };
    if host.is_empty() {
        return Err(format!("missing host in {trimmed:?}"));
    }
    let host_header = if port == 80 {
        fmt_host
    } else {
        format!("{fmt_host}:{port}")
    };
    Ok(ParsedHttpUrl {
        host,
        host_header,
        port,
        path_and_query,
    })
}

fn join_url_path(base_path: &str, rel_and_query: &str) -> String {
    let base_only = base_path.split('?').next().unwrap_or("/").trim_end_matches('/');
    if base_only.is_empty() {
        rel_and_query.to_string()
    } else {
        format!("{base_only}{rel_and_query}")
    }
}

fn url_encode(s: &str) -> String {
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

fn connect_tcp_url(
    url: &ParsedHttpUrl,
    connect_timeout: Duration,
    rw_timeout: Duration,
) -> io::Result<TcpStream> {
    let addrs: Vec<std::net::SocketAddr> = (url.host.as_str(), url.port).to_socket_addrs()?.collect();
    let mut last_err: Option<io::Error> = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, connect_timeout) {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                let _ = stream.set_read_timeout(Some(rw_timeout));
                let _ = stream.set_write_timeout(Some(rw_timeout));
                return Ok(stream);
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "no resolved addresses")))
}

fn write_vectored_all(stream: &mut TcpStream, bufs: &mut [&[u8]]) -> io::Result<()> {
    let mut idx = 0;
    while idx < bufs.len() {
        while idx < bufs.len() && bufs[idx].is_empty() {
            idx += 1;
        }
        if idx >= bufs.len() {
            break;
        }
        let n_res = match bufs.len() - idx {
            1 => stream.write_vectored(&[IoSlice::new(bufs[idx])]),
            2 => stream.write_vectored(&[IoSlice::new(bufs[idx]), IoSlice::new(bufs[idx + 1])]),
            _ => stream.write_vectored(&[
                IoSlice::new(bufs[idx]),
                IoSlice::new(bufs[idx + 1]),
                IoSlice::new(bufs[idx + 2]),
            ]),
        };
        match n_res {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "socket write_vectored returned 0",
                ))
            }
            Ok(mut n) => {
                while idx < bufs.len() && n > 0 {
                    if n >= bufs[idx].len() {
                        n -= bufs[idx].len();
                        idx += 1;
                    } else {
                        bufs[idx] = &bufs[idx][n..];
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

fn decode_chunked_body_tail(
    stream: &mut TcpStream,
    initial: &[u8],
    cap: usize,
) -> io::Result<Vec<u8>> {
    let mut raw = initial.to_vec();
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut tmp = [0u8; 4096];

    let ensure_line = |raw: &mut Vec<u8>, pos: usize, stream: &mut TcpStream, scratch: &mut [u8]| -> io::Result<usize> {
        loop {
            if let Some(rel) = raw[pos..].windows(2).position(|w| w == b"\r\n") {
                return Ok(pos + rel);
            }
            if raw.len() - pos > 8192 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "oversized HTTP chunk header"));
            }
            let n = stream.read(scratch)?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF reading HTTP chunk header"));
            }
            raw.extend_from_slice(&scratch[..n]);
        }
    };

    loop {
        let crlf = ensure_line(&mut raw, pos, stream, &mut tmp)?;
        let line = std::str::from_utf8(&raw[pos..crlf])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 HTTP chunk size"))?;
        let hex = line.split(';').next().unwrap_or("").trim();
        let sz = usize::from_str_radix(hex, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP chunk size"))?;
        pos = crlf + 2;
        if sz == 0 {
            return Ok(out);
        }
        if out.len() + sz > cap {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "HTTP response exceeded cap"));
        }
        while raw.len() - pos < sz + 2 {
            let n = stream.read(&mut tmp)?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF reading HTTP chunk payload"));
            }
            raw.extend_from_slice(&tmp[..n]);
        }
        out.extend_from_slice(&raw[pos..pos + sz]);
        pos += sz + 2;
    }
}

fn read_http_response(stream: &mut TcpStream) -> io::Result<(u16, String)> {
    const MAX_RESP: usize = 1024 * 1024;
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let hdr_end = loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p;
        }
        if buf.len() > 64 * 1024 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "HTTP response headers too large"));
        }
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF reading HTTP headers"));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let head = std::str::from_utf8(&buf[..hdr_end])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 HTTP headers"))?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, format!("invalid HTTP status {status_line:?}")))?;

    let mut content_len: Option<usize> = None;
    let mut chunked = false;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vl = v.trim();
            if kl == "content-length" {
                content_len = vl.parse::<usize>().ok();
            } else if kl == "transfer-encoding" && vl.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
        }
    }

    let tail = &buf[hdr_end + 4..];
    let body = if status == 204 || content_len == Some(0) {
        Vec::new()
    } else if chunked {
        decode_chunked_body_tail(stream, tail, MAX_RESP)?
    } else if let Some(cl) = content_len {
        if cl > MAX_RESP {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "HTTP body exceeds cap"));
        }
        let mut body = Vec::with_capacity(cl);
        let take = tail.len().min(cl);
        body.extend_from_slice(&tail[..take]);
        while body.len() < cl {
            let need = (cl - body.len()).min(tmp.len());
            let n = stream.read(&mut tmp[..need])?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated HTTP body"));
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body
    } else {
        let mut body = tail.to_vec();
        while body.len() < MAX_RESP {
            let n = stream.read(&mut tmp)?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body
    };
    Ok((status, String::from_utf8_lossy(&body).into_owned()))
}

fn http_post_json(
    base: &ParsedHttpUrl,
    rel_and_query: &str,
    token: &str,
    json_body: Option<&[u8]>,
    connect_timeout: Duration,
    rw_timeout: Duration,
) -> io::Result<(u16, String)> {
    let mut stream = connect_tcp_url(base, connect_timeout, rw_timeout)?;
    let target = join_url_path(&base.path_and_query, rel_and_query);
    let body_bytes = json_body.unwrap_or(&[]);
    let mut hdr = format!(
        "POST {target} HTTP/1.1\r\nHost: {}\r\nX-Sbx-Snapshot-Token: {token}\r\nConnection: close\r\n",
        base.host_header
    );
    if !body_bytes.is_empty() {
        hdr.push_str("Content-Type: application/json\r\n");
    }
    hdr.push_str(&format!("Content-Length: {}\r\n\r\n", body_bytes.len()));
    let mut bufs: Vec<&[u8]> = if body_bytes.is_empty() {
        vec![hdr.as_bytes()]
    } else {
        vec![hdr.as_bytes(), body_bytes]
    };
    write_vectored_all(&mut stream, &mut bufs)?;
    read_http_response(&mut stream)
}

struct HttpChunkedWriter {
    stream: TcpStream,
    buf: Vec<u8>,
}

impl HttpChunkedWriter {
    fn emit_chunk(&mut self, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let hex_hdr = format!("{:x}\r\n", data.len());
        let mut slices = [hex_hdr.as_bytes(), data, b"\r\n"];
        write_vectored_all(&mut self.stream, &mut slices)
    }

    fn finish(mut self) -> io::Result<(u16, String)> {
        if !self.buf.is_empty() {
            let chunk = std::mem::take(&mut self.buf);
            self.emit_chunk(&chunk)?;
        }
        self.stream.write_all(b"0\r\n\r\n")?;
        let _ = self.stream.flush();
        read_http_response(&mut self.stream)
    }
}

impl Write for HttpChunkedWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        if self.buf.is_empty() && data.len() >= HTTP_CHUNK_BUF_BYTES {
            self.emit_chunk(data)?;
            return Ok(data.len());
        }
        if self.buf.len() + data.len() >= HTTP_CHUNK_BUF_BYTES {
            if !self.buf.is_empty() {
                let pending = std::mem::take(&mut self.buf);
                self.emit_chunk(&pending)?;
            }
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
}

impl Write for PackSink<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            PackSink::Stdout(w) => w.write(buf),
            PackSink::File(w) => w.write(buf),
            PackSink::Http(w) => w.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            PackSink::Stdout(w) => w.flush(),
            PackSink::File(w) => w.flush(),
            PackSink::Http(w) => w.flush(),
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
        Self {
            inner,
            bytes_written: 0,
            sink_io_failed: false,
        }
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
        if let Err(e) = self.inner.flush() {
            self.sink_io_failed = true;
            return Err(format!("flush output: {e}"));
        }
        Ok(())
    }
}

fn comp_algo_name(comp: CompAlgo) -> &'static str {
    match comp {
        CompAlgo::None => "none",
        CompAlgo::Lz4Block => "lz4_block",
        CompAlgo::Zstd => "zstd",
        CompAlgo::GZip => "gzip",
    }
}

fn normalize_prefix(raw: &str) -> Result<Vec<Vec<u8>>, String> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    if raw.as_bytes().contains(&0) {
        return Err("prefix must not contain NUL bytes".into());
    }
    let trimmed = raw.trim_matches('/');
    if trimmed.is_empty() || trimmed == "." {
        return Ok(Vec::new());
    }
    let mut segs = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || !seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'@' | b'+' | b'-'))
        {
            return Err(format!("unsafe prefix segment: {seg:?}"));
        }
        segs.push(seg.as_bytes().to_vec());
    }
    Ok(segs)
}

fn join_rel(prefix: &[u8], name: &[u8]) -> Vec<u8> {
    if prefix.is_empty() {
        name.to_vec()
    } else {
        let mut out = Vec::with_capacity(prefix.len() + 1 + name.len());
        out.extend_from_slice(prefix);
        out.push(b'/');
        out.extend_from_slice(name);
        out
    }
}

fn path_to_cstr(path: &Path) -> Option<CString> {
    CString::new(path.as_os_str().as_bytes()).ok()
}

fn lstat_path(path: &Path) -> io::Result<libc::stat> {
    let cstr = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::lstat(cstr.as_ptr(), &mut st) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(st)
}

fn read_xattrs(path: &Path) -> Vec<XattrEntry> {
    let Some(cpath) = path_to_cstr(path) else {
        return Vec::new();
    };
    let need = unsafe { libc::llistxattr(cpath.as_ptr(), std::ptr::null_mut(), 0) };
    if need <= 0 {
        return Vec::new();
    }
    let mut list_buf = vec![0u8; need as usize];
    let got = unsafe {
        libc::llistxattr(
            cpath.as_ptr(),
            list_buf.as_mut_ptr().cast(),
            list_buf.len(),
        )
    };
    if got <= 0 {
        return Vec::new();
    }
    list_buf.truncate(got as usize);

    let mut entries = Vec::new();
    for raw_name in list_buf.split(|&b| b == 0) {
        if raw_name.is_empty() {
            continue;
        }
        if EXCLUDED_XATTR_NAMES.iter().any(|&ex| ex == raw_name) {
            continue;
        }
        let (name_index, suffix) = if let Some(rest) = raw_name.strip_prefix(b"user.") {
            (1u8, rest)
        } else if let Some(rest) = raw_name.strip_prefix(b"trusted.") {
            (4u8, rest)
        } else if let Some(rest) = raw_name.strip_prefix(b"security.") {
            (6u8, rest)
        } else {
            continue;
        };
        if suffix.is_empty() || suffix.len() > u8::MAX as usize {
            continue;
        }
        let Ok(cname) = CString::new(raw_name) else {
            continue;
        };
        let vneed = unsafe {
            libc::lgetxattr(
                cpath.as_ptr(),
                cname.as_ptr(),
                std::ptr::null_mut(),
                0,
            )
        };
        if vneed < 0 || vneed > u16::MAX as isize {
            continue;
        }
        let mut val = vec![0u8; vneed as usize];
        if vneed > 0 {
            let vgot = unsafe {
                libc::lgetxattr(
                    cpath.as_ptr(),
                    cname.as_ptr(),
                    val.as_mut_ptr().cast(),
                    val.len(),
                )
            };
            if vgot < 0 {
                continue;
            }
            val.truncate(vgot as usize);
        }
        entries.push(XattrEntry {
            name_index,
            suffix: suffix.to_vec(),
            value: val,
        });
    }
    entries.sort_by(|a, b| (a.name_index, &a.suffix).cmp(&(b.name_index, &b.suffix)));
    entries
}

fn is_transient_live_err(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(libc::ENOENT) | Some(libc::ESTALE) | Some(libc::EACCES))
}

fn dev_major_minor(rdev: u64) -> (u32, u32) {
    let major = ((rdev >> 8) & 0xfff) as u32 | (((rdev >> 32) & !0xfff) as u32);
    let minor = (rdev & 0xff) as u32 | (((rdev >> 12) & !0xff) as u32);
    (major, minor)
}

fn encode_linux_dev(major: u32, minor: u32) -> u32 {
    ((major & 0xfff) << 8) | (minor & 0xff) | ((minor & !0xff) << 12)
}

struct TreeBuilder {
    inodes: Vec<InodeRec>,
    hardlinks: HashMap<(u64, u64), usize>,
    reg_files: Vec<(Vec<u8>, usize, u64)>,
    exclude_throwaway: bool,
    live: bool,
}

impl TreeBuilder {
    fn alloc_inode(&mut self, rec: InodeRec) -> usize {
        let idx = self.inodes.len();
        self.inodes.push(rec);
        idx
    }

    fn walk_dir(&mut self, dir_path: &Path, dir_rel: &[u8], dir_idx: usize) -> Result<(), String> {
        let rd = match fs::read_dir(dir_path) {
            Ok(r) => r,
            Err(e) if self.live && is_transient_live_err(&e) => return Ok(()),
            Err(e) => return Err(format!("read_dir {}: {e}", dir_path.display())),
        };
        let mut names: Vec<Vec<u8>> = Vec::new();
        for ent_res in rd {
            match ent_res {
                Ok(ent) => {
                    let b = ent.file_name().into_vec();
                    if b != b"." && b != b".." {
                        names.push(b);
                    }
                }
                Err(e) if self.live && is_transient_live_err(&e) => continue,
                Err(e) => return Err(format!("readdir entry {}: {e}", dir_path.display())),
            }
        }
        names.sort();

        let mut children: Vec<(Vec<u8>, usize)> = Vec::with_capacity(names.len());
        for name in names {
            let child_rel = join_rel(dir_rel, &name);
            let child_path = dir_path.join(OsString::from_vec(name.clone()));
            let st = match lstat_path(&child_path) {
                Ok(s) => s,
                Err(e) if self.live && is_transient_live_err(&e) => continue,
                Err(e) => return Err(format!("lstat {}: {e}", child_path.display())),
            };
            let mode = st.st_mode as u16;
            let fmt = mode & (libc::S_IFMT as u16);

            if fmt == (libc::S_IFSOCK as u16) {
                continue;
            }
            if self.exclude_throwaway
                && fmt == (libc::S_IFREG as u16)
                && dir_rel == b"var/cache/apt/archives"
                && name.ends_with(b".deb")
            {
                continue;
            }

            if fmt != (libc::S_IFDIR as u16) && st.st_nlink > 1 {
                if let Some(&existing_idx) = self.hardlinks.get(&(st.st_dev as u64, st.st_ino as u64)) {
                    children.push((name, existing_idx));
                    continue;
                }
            }

            let uid = st.st_uid as u32;
            let gid = st.st_gid as u32;
            let mtime_sec = st.st_mtime.max(0) as u64;
            let mtime_nsec = st.st_mtime_nsec.clamp(0, 999_999_999) as u32;
            let xattrs = read_xattrs(&child_path);

            let child_idx = if fmt == (libc::S_IFDIR as u16) {
                let idx = self.alloc_inode(InodeRec {
                    mode,
                    uid,
                    gid,
                    nlink: 2,
                    mtime_sec,
                    mtime_nsec,
                    xattrs,
                    kind: InodeKind::Dir {
                        children: Vec::new(),
                    },
                });
                let prune = self.exclude_throwaway
                    && THROWAWAY_PRUNE_DIRS.iter().any(|&p| p == child_rel.as_slice());
                if !prune {
                    self.walk_dir(&child_path, &child_rel, idx)?;
                }
                idx
            } else if fmt == (libc::S_IFREG as u16) {
                let stat_size = st.st_size.max(0) as u64;
                let idx = self.alloc_inode(InodeRec {
                    mode,
                    uid,
                    gid,
                    nlink: 1,
                    mtime_sec,
                    mtime_nsec,
                    xattrs,
                    kind: InodeKind::Regular {
                        path: child_path,
                        actual_size: stat_size,
                        dropped: false,
                        chunks: Vec::new(),
                    },
                });
                if stat_size > 0 {
                    self.reg_files.push((child_rel, idx, stat_size));
                }
                idx
            } else if fmt == (libc::S_IFLNK as u16) {
                let target = match fs::read_link(&child_path) {
                    Ok(t) => t.into_os_string().into_vec(),
                    Err(e) if self.live && is_transient_live_err(&e) => continue,
                    Err(e) => return Err(format!("readlink {}: {e}", child_path.display())),
                };
                self.alloc_inode(InodeRec {
                    mode,
                    uid,
                    gid,
                    nlink: 1,
                    mtime_sec,
                    mtime_nsec,
                    xattrs,
                    kind: InodeKind::Symlink { target },
                })
            } else if fmt == (libc::S_IFCHR as u16) || fmt == (libc::S_IFBLK as u16) {
                let (dev_major, dev_minor) = dev_major_minor(st.st_rdev as u64);
                self.alloc_inode(InodeRec {
                    mode,
                    uid,
                    gid,
                    nlink: 1,
                    mtime_sec,
                    mtime_nsec,
                    xattrs,
                    kind: InodeKind::Device {
                        dev_major,
                        dev_minor,
                    },
                })
            } else {
                self.alloc_inode(InodeRec {
                    mode,
                    uid,
                    gid,
                    nlink: 1,
                    mtime_sec,
                    mtime_nsec,
                    xattrs,
                    kind: InodeKind::EmptySpecial,
                })
            };

            if fmt != (libc::S_IFDIR as u16) && st.st_nlink > 1 {
                self.hardlinks
                    .insert((st.st_dev as u64, st.st_ino as u64), child_idx);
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
    let mut tmp = [0u8; 65_536];
    while buf.len() < max_len {
        let want = (max_len - buf.len()).min(tmp.len());
        match file.read(&mut tmp[..want]) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn compress_block(raw: &[u8], comp: CompAlgo) -> Result<(Vec<u8>, bool), String> {
    let out = match comp {
        CompAlgo::None => return Ok((raw.to_vec(), false)),
        CompAlgo::Lz4Block => lz4_flex::block::compress(raw),
        CompAlgo::Zstd => zstd::bulk::compress(raw, 1).map_err(|e| format!("zstd compress: {e}"))?,
        CompAlgo::GZip => return Err("GZip compressor is unsupported for RAFS pack".into()),
    };
    if out.len() >= raw.len() {
        Ok((raw.to_vec(), false))
    } else {
        Ok((out, true))
    }
}

fn make_ustar_header(name: &str, size: u64) -> [u8; 512] {
    let mut h = [0u8; 512];
    let nb = name.as_bytes();
    let nlen = nb.len().min(100);
    h[..nlen].copy_from_slice(&nb[..nlen]);
    h[100..108].copy_from_slice(b"0000644\0");
    h[108..116].copy_from_slice(b"0000000\0");
    h[116..124].copy_from_slice(b"0000000\0");
    if size <= 0o77_777_777_777 {
        h[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
    } else {
        // GNU tar / RAFS base-256 extension for entries >= 8 GiB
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

fn push_toc_entry(
    buf: &mut Vec<u8>,
    flags: u32,
    name: &str,
    digest: &[u8; 32],
    coff: u64,
    csz: u64,
    usz: u64,
) {
    let mut e = [0u8; TOC_ENTRY_SIZE];
    e[0..4].copy_from_slice(&flags.to_le_bytes());
    let nb = name.as_bytes();
    e[8..8 + nb.len().min(16)].copy_from_slice(&nb[..nb.len().min(16)]);
    e[24..56].copy_from_slice(digest);
    e[56..64].copy_from_slice(&coff.to_le_bytes());
    e[64..72].copy_from_slice(&csz.to_le_bytes());
    e[72..80].copy_from_slice(&usz.to_le_bytes());
    buf.extend_from_slice(&e);
}

#[inline]
fn round_up(val: usize, align: usize) -> usize {
    val.div_ceil(align) * align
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
        let pad = round_up(out.len(), 4) - out.len();
        out.resize(out.len() + pad, 0);
    }
    out
}

fn build_dir_blocks(
    parent_nid: u64,
    self_nid: u64,
    children: &[(Vec<u8>, u64, u8)],
) -> (Vec<u8>, bool) {
    let mut all_entries: Vec<(&[u8], u64, u8)> = Vec::with_capacity(children.len() + 2);
    all_entries.push((b".", self_nid, 2));
    all_entries.push((b"..", parent_nid, 2));
    for (name, nid, ft) in children {
        all_entries.push((name.as_slice(), *nid, *ft));
    }

    let mut blocks: Vec<Vec<u8>> = Vec::new();
    let mut idx = 0usize;
    while idx < all_entries.len() {
        let mut count = 0usize;
        let mut names_bytes = 0usize;
        while idx + count < all_entries.len() {
            let name_len = all_entries[idx + count].0.len();
            let hdr_bytes = (count + 1) * RAFS_V6_DIRENT_SIZE;
            // Require strictly < BLOCK_SIZE when a trailing NUL or next entry stays clear of ambiguity.
            let next_total = hdr_bytes + names_bytes + name_len;
            if next_total > BLOCK_SIZE {
                break;
            }
            count += 1;
            names_bytes += name_len;
        }
        if count == 0 {
            count = 1;
            names_bytes = all_entries[idx].0.len().min(BLOCK_SIZE - RAFS_V6_DIRENT_SIZE);
        }
        let name_base = count * RAFS_V6_DIRENT_SIZE;
        let mut blk = Vec::with_capacity(name_base + names_bytes);
        blk.resize(name_base, 0);
        let mut cur_name_off = name_base;
        for i in 0..count {
            let (name, nid, ft) = all_entries[idx + i];
            let rec_off = i * RAFS_V6_DIRENT_SIZE;
            blk[rec_off..rec_off + 8].copy_from_slice(&nid.to_le_bytes());
            blk[rec_off + 8..rec_off + 10].copy_from_slice(&(cur_name_off as u16).to_le_bytes());
            blk[rec_off + 10] = ft;
            let take = name.len().min(BLOCK_SIZE - cur_name_off);
            blk.extend_from_slice(&name[..take]);
            cur_name_off += take;
        }
        blocks.push(blk);
        idx += count;
    }

    if blocks.len() == 1 {
        return (blocks.pop().unwrap(), true);
    }
    let last_idx = blocks.len() - 1;
    let total_size = last_idx * BLOCK_SIZE + blocks[last_idx].len();
    let mut flat = Vec::with_capacity(total_size);
    for (i, mut b) in blocks.into_iter().enumerate() {
        if i < last_idx {
            b.resize(BLOCK_SIZE, 0);
        }
        flat.extend_from_slice(&b);
    }
    (flat, false)
}

fn dir_entry_file_type(mode: u16) -> u8 {
    match mode & (libc::S_IFMT as u16) {
        x if x == libc::S_IFREG as u16 => 1,
        x if x == libc::S_IFDIR as u16 => 2,
        x if x == libc::S_IFCHR as u16 => 3,
        x if x == libc::S_IFBLK as u16 => 4,
        x if x == libc::S_IFIFO as u16 => 5,
        x if x == libc::S_IFSOCK as u16 => 6,
        x if x == libc::S_IFLNK as u16 => 7,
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

fn push_chunk_v1(
    buf: &mut Vec<u8>,
    comp: CompAlgo,
    compressed: bool,
    c_off: u64,
    c_end: u64,
    u_off_bytes: u64,
    u_size: u64,
    ci_idx: u32,
) {
    let mut rec = [0u8; 80];
    let comp_bits: u32 = match comp {
        CompAlgo::Lz4Block => 0x10,
        CompAlgo::Zstd => 0x20,
        CompAlgo::None | CompAlgo::GZip => 0,
    };
    let flags = comp_bits | if compressed { 1 } else { 0 };
    rec[36..40].copy_from_slice(&flags.to_le_bytes());
    rec[40..48].copy_from_slice(&c_off.to_le_bytes());
    rec[48..56].copy_from_slice(&c_end.to_le_bytes());
    rec[56..64].copy_from_slice(&u_off_bytes.to_le_bytes());
    rec[64..72].copy_from_slice(&u_size.to_le_bytes());
    rec[72..76].copy_from_slice(&ci_idx.to_le_bytes());
    buf.extend_from_slice(&rec);
}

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
    // Recompute exact live link counts after any vanished --live files were marked dropped.
    for rec in inodes.iter_mut() {
        rec.nlink = match &rec.kind {
            InodeKind::Dir { .. } => 2,
            _ => 0,
        };
    }
    let dir_child_refs: Vec<(usize, Vec<(Vec<u8>, usize)>)> = inodes
        .iter()
        .enumerate()
        .filter_map(|(pidx, rec)| {
            if let InodeKind::Dir { children } = &rec.kind {
                let live_children: Vec<(Vec<u8>, usize)> = children
                    .iter()
                    .filter(|&&(_, cidx)| match &inodes[cidx].kind {
                        InodeKind::Regular { dropped, .. } => !*dropped,
                        _ => true,
                    })
                    .cloned()
                    .collect();
                Some((pidx, live_children))
            } else {
                None
            }
        })
        .collect();
    for (pidx, live_children) in dir_child_refs {
        let sub_dirs = live_children
            .iter()
            .filter(|(_, cidx)| matches!(inodes[*cidx].kind, InodeKind::Dir { .. }))
            .count() as u32;
        inodes[pidx].nlink = 2 + sub_dirs;
        for &(_, cidx) in &live_children {
            if !matches!(inodes[cidx].kind, InodeKind::Dir { .. }) {
                inodes[cidx].nlink += 1;
            }
        }
        if let InodeKind::Dir { children } = &mut inodes[pidx].kind {
            *children = live_children;
        }
    }

    // Order inodes with root first (root_nid = 0 always fits u16) followed by BFS traversal.
    let mut bfs_order = Vec::with_capacity(inodes.len());
    let mut visited = vec![false; inodes.len()];
    visited[root_idx] = true;
    bfs_order.push(root_idx);
    let mut head = 0usize;
    let mut parent_of = vec![root_idx; inodes.len()];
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

    let mut xattr_blobs: Vec<Vec<u8>> = Vec::with_capacity(bfs_order.len());
    let mut inline_sizes: Vec<usize> = Vec::with_capacity(bfs_order.len());
    let mut flat_payloads: Vec<Option<Vec<u8>>> = Vec::with_capacity(bfs_order.len());
    let mut flat_inline: Vec<bool> = Vec::with_capacity(bfs_order.len());
    for &idx in &bfs_order {
        let rec = &inodes[idx];
        let xb = build_xattr_ibody(&rec.xattrs);
        let xsz = xb.len();
        xattr_blobs.push(xb);
        match &rec.kind {
            InodeKind::Regular { actual_size, .. } => {
                let nchunks = if *actual_size == 0 {
                    0usize
                } else {
                    actual_size.div_ceil(chunk_size as u64) as usize
                };
                let sz = round_up(64 + xsz, RAFS_V6_CHUNK_ADDR_SIZE)
                    + nchunks * RAFS_V6_CHUNK_ADDR_SIZE;
                inline_sizes.push(sz);
                flat_payloads.push(None);
                flat_inline.push(false);
            }
            InodeKind::Symlink { target } => {
                let can_inline = !target.is_empty() && 64 + xsz + target.len() <= BLOCK_SIZE;
                if can_inline {
                    inline_sizes.push(round_up(64 + xsz + target.len(), 32));
                    flat_payloads.push(Some(target.clone()));
                    flat_inline.push(true);
                } else {
                    inline_sizes.push(64 + xsz);
                    flat_payloads.push(if target.is_empty() { None } else { Some(target.clone()) });
                    flat_inline.push(false);
                }
            }
            InodeKind::Dir { .. } => {
                // Placeholder size before computing exact nid offsets; dir slots will resolve in pass 2.
                inline_sizes.push(64 + xsz);
                flat_payloads.push(None);
                flat_inline.push(false);
            }
            InodeKind::Device { .. } | InodeKind::EmptySpecial => {
                inline_sizes.push(64 + xsz);
                flat_payloads.push(None);
                flat_inline.push(false);
            }
        }
    }

    // Pass 1: estimate dir sizes in bytes so we know whether each dir fits FLAT_INLINE cleanly.
    // All nids are resolved stably in a fixed-point loop (converges in 1-2 iterations because
    // dirent sizes only depend on name lengths + entry count, EXCEPT whether an inline dir crosses a 4K page boundary).
    let meta_offset = 8192usize;
    let mut nids = vec![0u64; inodes.len()];
    for pos in 0..bfs_order.len() {
        let idx = bfs_order[pos];
        let mut rough_dir_len = 0usize;
        if let InodeKind::Dir { children } = &inodes[idx].kind {
            let names_sum: usize = children.iter().map(|(n, _)| n.len()).sum();
            rough_dir_len = (children.len() + 2) * RAFS_V6_DIRENT_SIZE + names_sum + 3;
            let xsz = xattr_blobs[pos].len();
            flat_inline[pos] = 64 + xsz + rough_dir_len <= BLOCK_SIZE;
            if flat_inline[pos] {
                inline_sizes[pos] = 64 + xsz + rough_dir_len;
            }
        }
        let _ = rough_dir_len;
    }

    // Start at meta_offset + 32 (root_nid = 1) so RAFS v6 direct_v6's strict `offset > meta_offset` check passes.
    let mut cur_meta_off = meta_offset + 32;
    for pos in 0..bfs_order.len() {
        let idx = bfs_order[pos];
        let isz = inline_sizes[pos];
        let needs_in_block = match &inodes[idx].kind {
            InodeKind::Symlink { .. } | InodeKind::Dir { .. } if flat_inline[pos] => true,
            _ => false,
        };
        if needs_in_block {
            let off_in_blk = cur_meta_off % BLOCK_SIZE;
            if off_in_blk + isz > BLOCK_SIZE {
                cur_meta_off = round_up(cur_meta_off, BLOCK_SIZE);
            }
        } else {
            cur_meta_off = round_up(cur_meta_off, 32);
        }
        let off_after_hdr = cur_meta_off + 64 + xattr_blobs[pos].len();
        if off_after_hdr / BLOCK_SIZE != cur_meta_off / BLOCK_SIZE {
            // Keep inode header + xattrs within a single 4K page for safety.
            cur_meta_off = round_up(cur_meta_off, BLOCK_SIZE);
        }
        nids[idx] = ((cur_meta_off - meta_offset) / 32) as u64;
        cur_meta_off = round_up(cur_meta_off + isz, 32);
    }

    let mut next_block_addr = round_up(cur_meta_off, BLOCK_SIZE) / BLOCK_SIZE;
    let mut external_blocks: Vec<(usize /* blk_addr */, Vec<u8>)> = Vec::new();
    let mut dir_i_u: Vec<u32> = vec![0; bfs_order.len()];
    let mut dir_sizes: Vec<u64> = vec![0; bfs_order.len()];

    for pos in 0..bfs_order.len() {
        let idx = bfs_order[pos];
        if let InodeKind::Dir { children } = &inodes[idx].kind {
            let resolved: Vec<(Vec<u8>, u64, u8)> = children
                .iter()
                .map(|(name, cidx)| {
                    (
                        name.clone(),
                        nids[*cidx],
                        dir_entry_file_type(inodes[*cidx].mode),
                    )
                })
                .collect();
            let parent_nid = nids[parent_of[idx]];
            let self_nid = nids[idx];
            let (dir_bytes, fits_single_blk) = build_dir_blocks(parent_nid, self_nid, &resolved);
            dir_sizes[pos] = dir_bytes.len() as u64;
            if flat_inline[pos] && fits_single_blk {
                // Verify exact dir_bytes length matches reserved inline_sizes[pos].
                let reserved = inline_sizes[pos] - (64 + xattr_blobs[pos].len());
                if dir_bytes.len() <= reserved {
                    flat_payloads[pos] = Some(dir_bytes);
                    continue;
                }
            }
            flat_inline[pos] = false;
            let blk_addr = next_block_addr;
            let nblks = dir_bytes.len().div_ceil(BLOCK_SIZE);
            next_block_addr += nblks;
            dir_i_u[pos] = blk_addr as u32;
            external_blocks.push((blk_addr, dir_bytes));
        }
    }

    // Handle external symlink / non-inline flat blocks too.
    let mut ext_payload_i_u: Vec<u32> = vec![0; bfs_order.len()];
    for pos in 0..bfs_order.len() {
        let idx = bfs_order[pos];
        if let InodeKind::Symlink { .. } = &inodes[idx].kind {
            if !flat_inline[pos] {
                if let Some(payload) = flat_payloads[pos].take() {
                    let blk_addr = next_block_addr;
                    let nblks = payload.len().div_ceil(BLOCK_SIZE);
                    next_block_addr += nblks;
                    ext_payload_i_u[pos] = blk_addr as u32;
                    external_blocks.push((blk_addr, payload));
                }
            }
        }
    }

    let total_boot_len = next_block_addr * BLOCK_SIZE;
    let has_blob = chunk_count > 0;
    let ct_off = if has_blob && !chunk_table_raw.is_empty() {
        total_boot_len as u64
    } else {
        0
    };
    let ct_len = if ct_off > 0 { chunk_table_raw.len() } else { 0 };
    let boot_len_with_ct = round_up(total_boot_len + ct_len, BLOCK_SIZE);
    let total_boot_blocks = boot_len_with_ct / BLOCK_SIZE;
    let mut boot = vec![0u8; boot_len_with_ct];
    if ct_len > 0 {
        boot[ct_off as usize..ct_off as usize + ct_len].copy_from_slice(chunk_table_raw);
    }

    // Write EROFS superblock at 1024.
    let total_uncomp_blocks = blob_uncomp_size.div_ceil(BLOCK_SIZE as u64) as u32;
    let blob_id_hex = hex_64_pad(blob_digest);

    let sb = &mut boot[EROFS_SUPER_OFFSET..EROFS_SUPER_OFFSET + EROFS_SUPER_BLOCK_SIZE];
    sb[0..4].copy_from_slice(&EROFS_SUPER_MAGIC_V1.to_le_bytes());
    sb[8..12].copy_from_slice(&EROFS_FEATURE_COMPAT_MTIME.to_le_bytes());
    sb[12] = 12; // blkszbits = 4096
    sb[14..16].copy_from_slice(&(nids[root_idx] as u16).to_le_bytes());
    sb[16..24].copy_from_slice(&(bfs_order.len() as u64).to_le_bytes());
    sb[36..40].copy_from_slice(&(total_boot_blocks as u32).to_le_bytes());
    sb[40..44].copy_from_slice(&((meta_offset / BLOCK_SIZE) as u32).to_le_bytes());
    let incompat = EROFS_FEATURE_INCOMPAT_CHUNKED_FILE | EROFS_FEATURE_INCOMPAT_DEVICE_TABLE;
    sb[80..84].copy_from_slice(&incompat.to_le_bytes());
    if has_blob {
        sb[86..88].copy_from_slice(&1u16.to_le_bytes()); // extra_devices
        sb[88..90].copy_from_slice(&11u16.to_le_bytes()); // devt_slotoff = 11 * 128 = 1408
    }

    // Write RAFS extended superblock at 1152.
    let has_xattrs = xattr_blobs.iter().any(|b| !b.is_empty());
    let ext = &mut boot[EROFS_SUPER_OFFSET + EROFS_SUPER_BLOCK_SIZE
        ..EROFS_SUPER_OFFSET + EROFS_SUPER_BLOCK_SIZE + EROFS_EXT_SUPER_BLOCK_SIZE];
    let mut ext_magic: u32 = match comp {
        CompAlgo::None => 0x0100_0115,
        CompAlgo::Lz4Block => 0x0100_0116,
        CompAlgo::Zstd => 0x0100_0194,
        CompAlgo::GZip => 0x0100_0115,
    };
    if has_xattrs {
        ext_magic |= 0x20;
    }
    ext[0..4].copy_from_slice(&ext_magic.to_le_bytes());
    ext[8..16].copy_from_slice(&4096u64.to_le_bytes()); // blob_table_offset
    ext[16..20].copy_from_slice(&(if has_blob { RAFS_V6_BLOB_ENTRY_SIZE as u32 } else { 0u32 }).to_le_bytes());
    ext[20..24].copy_from_slice(&chunk_size.to_le_bytes());
    ext[24..32].copy_from_slice(&ct_off.to_le_bytes());
    ext[32..40].copy_from_slice(&(ct_len as u64).to_le_bytes());

    if has_blob {
        // Write devtable entry 0 at 1408 (11 * 128).
        let dev0 = &mut boot[1408..1408 + 128];
        dev0[0..64].copy_from_slice(&blob_id_hex);
        dev0[64..68].copy_from_slice(&total_uncomp_blocks.to_le_bytes());
        dev0[68..72].copy_from_slice(&0u32.to_le_bytes());

        // Write BlobDesc[0] at 4096.
        let b0 = &mut boot[4096..4096 + RAFS_V6_BLOB_ENTRY_SIZE];
        b0[0..64].copy_from_slice(&blob_id_hex);
        b0[68..72].copy_from_slice(&chunk_size.to_le_bytes());
        b0[72..76].copy_from_slice(&chunk_count.to_le_bytes());
        b0[76..80].copy_from_slice(&(comp as u32).to_le_bytes());
        b0[80..84].copy_from_slice(&0u32.to_le_bytes()); // blake3 digest tag matching ext_magic
        let features = BLOB_FEATURE_ALIGNED
            | BLOB_FEATURE_CAP_TOC
            | BLOB_FEATURE_CHUNK_INFO_V2
            | BLOB_FEATURE_INLINED_FS_META
            | BLOB_FEATURE_RAFS_V6_BASE
            | if batch_count > 0 { BLOB_FEATURE_BATCH } else { 0 };
        b0[84..88].copy_from_slice(&features.to_le_bytes());
        b0[88..96].copy_from_slice(&blob_comp_size.to_le_bytes());
        b0[96..104].copy_from_slice(&blob_uncomp_size.to_le_bytes());
        b0[108..112].copy_from_slice(&(CompAlgo::Zstd as u32).to_le_bytes());
        b0[112..120].copy_from_slice(&ci_offset.to_le_bytes());
        b0[120..128].copy_from_slice(&ci_comp_size.to_le_bytes());
        b0[128..136].copy_from_slice(&ci_uncomp_size.to_le_bytes());
    }

    // Write extended 64-byte inodes + inline payloads / chunk tables.
    let chunk_bits_delta = chunk_size.trailing_zeros().saturating_sub(12) & 0x1f;
    for pos in 0..bfs_order.len() {
        let idx = bfs_order[pos];
        let rec = &inodes[idx];
        let off = meta_offset + (nids[idx] as usize) * 32;
        let xb = &xattr_blobs[pos];
        let icount: u16 = if xb.is_empty() {
            0
        } else {
            (((xb.len() - 12) / 4) + 1) as u16
        };
        let (datalayout, size, i_u, inline_bytes_opt, chunks_opt) = match &rec.kind {
            InodeKind::Regular {
                actual_size,
                chunks,
                ..
            } => (
                EROFS_INODE_CHUNK_BASED,
                *actual_size,
                0x20u32 | chunk_bits_delta,
                None,
                Some(chunks.as_slice()),
            ),
            InodeKind::Dir { .. } => {
                if flat_inline[pos] {
                    let payload = flat_payloads[pos].as_deref().unwrap_or(&[]);
                    let blk_off_in_boot = off + 64 + xb.len();
                    let blk_idx = (blk_off_in_boot / BLOCK_SIZE) as u32;
                    (
                        EROFS_INODE_FLAT_INLINE,
                        dir_sizes[pos],
                        blk_idx,
                        Some(payload),
                        None,
                    )
                } else {
                    (
                        EROFS_INODE_FLAT_PLAIN,
                        dir_sizes[pos],
                        dir_i_u[pos],
                        None,
                        None,
                    )
                }
            }
            InodeKind::Symlink { target } => {
                if flat_inline[pos] {
                    let payload = flat_payloads[pos].as_deref().unwrap_or(&[]);
                    let blk_idx = ((off + 64 + xb.len()) / BLOCK_SIZE) as u32;
                    (
                        EROFS_INODE_FLAT_INLINE,
                        target.len() as u64,
                        blk_idx,
                        Some(payload),
                        None,
                    )
                } else {
                    (
                        EROFS_INODE_FLAT_PLAIN,
                        target.len() as u64,
                        ext_payload_i_u[pos],
                        None,
                        None,
                    )
                }
            }
            InodeKind::Device {
                dev_major,
                dev_minor,
            } => (
                EROFS_INODE_FLAT_PLAIN,
                0,
                encode_linux_dev(*dev_major, *dev_minor),
                None,
                None,
            ),
            InodeKind::EmptySpecial => (EROFS_INODE_FLAT_PLAIN, 0, 0, None, None),
        };

        let i_format = EROFS_INODE_LAYOUT_EXTENDED | ((datalayout & 0x7) << 1);
        let ino_num = (idx + 1) as u32;
        let ibuf = &mut boot[off..off + 64];
        ibuf[0..2].copy_from_slice(&i_format.to_le_bytes());
        ibuf[2..4].copy_from_slice(&icount.to_le_bytes());
        ibuf[4..6].copy_from_slice(&rec.mode.to_le_bytes());
        ibuf[8..16].copy_from_slice(&size.to_le_bytes());
        ibuf[16..20].copy_from_slice(&i_u.to_le_bytes());
        ibuf[20..24].copy_from_slice(&ino_num.to_le_bytes());
        ibuf[24..28].copy_from_slice(&rec.uid.to_le_bytes());
        ibuf[28..32].copy_from_slice(&rec.gid.to_le_bytes());
        ibuf[32..40].copy_from_slice(&rec.mtime_sec.to_le_bytes());
        ibuf[40..44].copy_from_slice(&rec.mtime_nsec.to_le_bytes());
        ibuf[44..48].copy_from_slice(&rec.nlink.to_le_bytes());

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
                let ca = &mut boot[ca_base + ci_pos * RAFS_V6_CHUNK_ADDR_SIZE
                    ..ca_base + (ci_pos + 1) * RAFS_V6_CHUNK_ADDR_SIZE];
                let lo = (ci_idx & 0xffff) as u16;
                let hi = ((((ci_idx >> 16) & 0xff) as u16) << 8) | 1u16;
                ca[0..2].copy_from_slice(&lo.to_le_bytes());
                ca[2..4].copy_from_slice(&hi.to_le_bytes());
                ca[4..8].copy_from_slice(&u_off.to_le_bytes());
            }
        }
    }

    for (blk_addr, data) in external_blocks {
        let off = blk_addr * BLOCK_SIZE;
        boot[off..off + data.len()].copy_from_slice(&data);
    }

    Ok(boot)
}

fn write_atomic_file(path: &str, data: &[u8]) -> Result<(), String> {
    let p = Path::new(path);
    if let Some(parent) = p.parent().filter(|d| !d.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    let tmp = p.with_extension(format!("tmp.{}.{}", std::process::id(), std::time::UNIX_EPOCH.elapsed().map(|d| d.as_nanos()).unwrap_or(0)));
    fs::write(&tmp, data).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    fs::rename(&tmp, p).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("rename {} -> {path}: {e}", tmp.display())
    })
}

pub fn run_pack(args: PackArgs) -> Result<(), PackError> {
    let t0 = Instant::now();
    if !args.chunk_size.is_power_of_two() || args.chunk_size < 4096 || args.chunk_size > 16 * 1024 * 1024 {
        return Err(PackError::fatal(format!("invalid --chunk-size {}", args.chunk_size)));
    }
    if args.batch_size != 0
        && (!args.batch_size.is_power_of_two()
            || args.batch_size < 4096
            || args.batch_size > args.chunk_size)
    {
        return Err(PackError::fatal(format!("invalid --batch-size {}", args.batch_size)));
    }

    let upload_url_trimmed = args.upload_url.trim().to_string();
    let direct_upload = !upload_url_trimmed.is_empty();
    let output_trimmed = args.output.trim().to_string();
    if direct_upload && !output_trimmed.is_empty() {
        return Err(PackError::fatal("cannot combine -o/--output with --upload-url"));
    }
    if !direct_upload && output_trimmed.is_empty() {
        return Err(PackError::fatal("pack requires -o/--output or --upload-url"));
    }
    if direct_upload {
        if args.token_file.trim().is_empty() || args.snap_id.trim().is_empty() {
            return Err(PackError::fatal("--upload-url requires --token-file and --snap-id"));
        }
        unsafe {
            libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        }
    }

    struct DirectUploadCtx {
        upload_base: ParsedHttpUrl,
        token: String,
        enc_id: String,
        data_key: String,
    }
    let mut direct_ctx: Option<DirectUploadCtx> = None;
    let mut direct_put_writer: Option<HttpChunkedWriter> = None;

    if direct_upload {
        let upload_base = parse_http_url(&upload_url_trimmed)
            .map_err(|e| PackError::fallback_pipe(format!("direct upload URL unsupported: {e}")))?;
        let token = fs::read_to_string(&args.token_file)
            .map_err(|e| PackError::fatal(format!("read --token-file {:?}: {e}", args.token_file)))?
            .trim()
            .to_string();
        if token.is_empty() {
            return Err(PackError::fatal("empty snapshot token file"));
        }
        let enc_id = url_encode(&args.snap_id);
        let comp_label = if args.compression_label.trim().is_empty() {
            "zstd"
        } else {
            args.compression_label.trim()
        };
        let loc_path = format!(
            "/presign/upload/local?id={enc_id}&compression={}&part=upper&format=rafs",
            url_encode(comp_label)
        );
        let (loc_status, loc_body) = http_post_json(
            &upload_base,
            &loc_path,
            &token,
            None,
            Duration::from_millis(1500),
            Duration::from_secs(15),
        )
        .map_err(|e| PackError::fallback_pipe(format!("POST /presign/upload/local failed: {e}")))?;

        if matches!(loc_status, 403 | 409 | 410) {
            return Err(PackError::fatal(format!(
                "POST /presign/upload/local returned HTTP {loc_status}: {loc_body}"
            )));
        }
        if loc_status != 200 {
            return Err(PackError::fallback_pipe(format!(
                "POST /presign/upload/local returned HTTP {loc_status}: {loc_body}"
            )));
        }
        let loc_json: serde_json::Value = serde_json::from_str(&loc_body).map_err(|e| {
            PackError::fallback_pipe(format!("invalid /presign/upload/local JSON: {e}"))
        })?;
        let Some(cache_put_url) = loc_json.get("cachePutUrl").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) else {
            let _ = http_post_json(
                &upload_base,
                &format!("/abort?id={enc_id}&part=upper"),
                &token,
                None,
                Duration::from_millis(1500),
                Duration::from_secs(10),
            );
            return Err(PackError::fallback_pipe("POST /presign/upload/local missing cachePutUrl"));
        };
        let Some(data_key) = loc_json.get("key").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) else {
            let _ = http_post_json(
                &upload_base,
                &format!("/abort?id={enc_id}&part=upper"),
                &token,
                None,
                Duration::from_millis(1500),
                Duration::from_secs(10),
            );
            return Err(PackError::fallback_pipe("POST /presign/upload/local missing key"));
        };
        if !data_key.ends_with(".rafs") {
            let _ = http_post_json(
                &upload_base,
                &format!("/abort?id={enc_id}&part=upper"),
                &token,
                None,
                Duration::from_millis(1500),
                Duration::from_secs(10),
            );
            return Err(PackError::fatal(format!(
                "refusing non-.rafs local key {data_key:?}"
            )));
        }
        let put_parsed = match parse_http_url(cache_put_url) {
            Ok(p) => p,
            Err(e) => {
                let _ = http_post_json(
                    &upload_base,
                    &format!("/abort?id={enc_id}&part=upper"),
                    &token,
                    None,
                    Duration::from_millis(1500),
                    Duration::from_secs(10),
                );
                return Err(PackError::fallback_pipe(format!("cachePutUrl unsupported: {e}")));
            }
        };
        let content_type = loc_json
            .get("contentType")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("application/octet-stream");
        let stream = match connect_tcp_url(&put_parsed, Duration::from_millis(1500), Duration::from_secs(180)) {
            Ok(s) => s,
            Err(e) => {
                let _ = http_post_json(
                    &upload_base,
                    &format!("/abort?id={enc_id}&part=upper"),
                    &token,
                    None,
                    Duration::from_millis(1500),
                    Duration::from_secs(10),
                );
                return Err(PackError::fallback_pipe(format!(
                    "local cache connect failed: {e}"
                )));
            }
        };
        let hdr = format!(
            "PUT {} HTTP/1.1\r\nHost: {}\r\nContent-Type: {content_type}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            put_parsed.path_and_query, put_parsed.host_header
        );
        let mut s_mut = stream;
        if let Err(e) = s_mut.write_all(hdr.as_bytes()) {
            let _ = http_post_json(
                &upload_base,
                &format!("/abort?id={enc_id}&part=upper"),
                &token,
                None,
                Duration::from_millis(1500),
                Duration::from_secs(10),
            );
            return Err(PackError::retry_sync(format!("write PUT headers: {e}")));
        }
        direct_put_writer = Some(HttpChunkedWriter {
            stream: s_mut,
            buf: Vec::with_capacity(HTTP_CHUNK_BUF_BYTES),
        });
        direct_ctx = Some(DirectUploadCtx {
            upload_base,
            token,
            enc_id,
            data_key: data_key.to_string(),
        });
    }

    let abort_direct_best_effort = |ctx_opt: &Option<DirectUploadCtx>| {
        if let Some(ref c) = ctx_opt {
            let _ = http_post_json(
                &c.upload_base,
                &format!("/abort?id={}&part=upper", c.enc_id),
                &c.token,
                None,
                Duration::from_millis(1500),
                Duration::from_secs(10),
            );
        }
    };

    let src_real = match fs::canonicalize(&args.src) {
        Ok(p) => p,
        Err(e) => {
            drop(direct_put_writer);
            abort_direct_best_effort(&direct_ctx);
            return Err(PackError::fatal(format!("canonicalize --src {:?}: {e}", args.src)));
        }
    };
    let src_st = match lstat_path(&src_real) {
        Ok(s) => s,
        Err(e) => {
            drop(direct_put_writer);
            abort_direct_best_effort(&direct_ctx);
            return Err(PackError::fatal(format!("stat --src {:?}: {e}", src_real)));
        }
    };
    if (src_st.st_mode as u16 & (libc::S_IFMT as u16)) != (libc::S_IFDIR as u16) {
        drop(direct_put_writer);
        abort_direct_best_effort(&direct_ctx);
        return Err(PackError::fatal(format!("--src is not a directory: {:?}", args.src)));
    }

    let prefix_segs = match normalize_prefix(&args.prefix) {
        Ok(s) => s,
        Err(e) => {
            drop(direct_put_writer);
            abort_direct_best_effort(&direct_ctx);
            return Err(PackError::fatal(e));
        }
    };
    let prefix_display = if prefix_segs.is_empty() {
        String::from("/")
    } else {
        prefix_segs
            .iter()
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect::<Vec<_>>()
            .join("/")
    };

    let threads = if args.threads == 0 {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(1, 16)
    } else {
        args.threads.clamp(1, 32)
    };

    // 1. Walk filesystem metadata.
    let mut tb = TreeBuilder {
        inodes: Vec::new(),
        hardlinks: HashMap::new(),
        reg_files: Vec::new(),
        exclude_throwaway: args.exclude_throwaway,
        live: args.live,
    };

    let src_rec_idx = tb.alloc_inode(InodeRec {
        mode: src_st.st_mode as u16,
        uid: src_st.st_uid as u32,
        gid: src_st.st_gid as u32,
        nlink: 2,
        mtime_sec: src_st.st_mtime.max(0) as u64,
        mtime_nsec: src_st.st_mtime_nsec.clamp(0, 999_999_999) as u32,
        xattrs: read_xattrs(&src_real),
        kind: InodeKind::Dir {
            children: Vec::new(),
        },
    });
    if let Err(e) = tb.walk_dir(&src_real, b"", src_rec_idx) {
        drop(direct_put_writer);
        abort_direct_best_effort(&direct_ctx);
        return Err(PackError::fatal(e));
    }

    let root_idx = if prefix_segs.is_empty() {
        src_rec_idx
    } else {
        let mut child_idx = src_rec_idx;
        let mut segs_rev = prefix_segs.clone();
        segs_rev.reverse();
        for seg in segs_rev {
            let p_idx = tb.alloc_inode(InodeRec {
                mode: (libc::S_IFDIR as u16) | 0o755,
                uid: 0,
                gid: 0,
                nlink: 3,
                mtime_sec: 0,
                mtime_nsec: 0,
                xattrs: Vec::new(),
                kind: InodeKind::Dir {
                    children: vec![(seg, child_idx)],
                },
            });
            child_idx = p_idx;
        }
        child_idx
    };

    // Partition into Tier-0 (boot-hot <= 8 MiB cumulative budget, with non-/var/log prioritized)
    // and Tier-1, preserving <=64 KiB small-file batching within each tier.
    let mut hot_candidates: Vec<(Vec<u8>, usize, u64)> = Vec::new();
    let mut tier1_small: Vec<(Vec<u8>, usize)> = Vec::new();
    let mut tier1_large: Vec<(Vec<u8>, usize)> = Vec::new();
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

    let mut tier0_small: Vec<(Vec<u8>, usize)> = Vec::new();
    let mut tier0_medium: Vec<(Vec<u8>, usize)> = Vec::new();
    let mut boot_hot_bytes: u64 = 0;
    for (rel, idx, sz) in hot_candidates {
        if boot_hot_bytes + sz <= BOOT_HOT_MAX_TOTAL_BYTES {
            boot_hot_bytes += sz;
            if sz <= SMALL_FILE_PACK_BYTES {
                tier0_small.push((rel, idx));
            } else {
                tier0_medium.push((rel, idx));
            }
        } else if sz <= SMALL_FILE_PACK_BYTES {
            tier1_small.push((rel, idx));
        } else {
            tier1_large.push((rel, idx));
        }
    }
    tier0_small.sort_by(|a, b| a.0.cmp(&b.0));
    tier0_medium.sort_by(|a, b| a.0.cmp(&b.0));
    tier1_small.sort_by(|a, b| a.0.cmp(&b.0));
    tier1_large.sort_by(|a, b| a.0.cmp(&b.0));

    let mut inodes = tb.inodes;

    // 2. Open streaming output target (-o -, temp file in out dir, or direct HTTP PUT).
    let to_stdout = !direct_upload && output_trimmed == "-";
    let (out_path_final, tmp_file_path): (Option<PathBuf>, Option<PathBuf>) =
        if direct_upload || to_stdout {
            (None, None)
        } else {
            let p = PathBuf::from(&output_trimmed);
            if let Some(parent) = p.parent().filter(|d| !d.as_os_str().is_empty()) {
                fs::create_dir_all(parent).map_err(|e| {
                    PackError::fatal(format!("create output dir {}: {e}", parent.display()))
                })?;
            }
            let tmp_p = p.with_extension(format!(
                "tmp.{}.{}",
                std::process::id(),
                std::time::UNIX_EPOCH
                    .elapsed()
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            ));
            (Some(p), Some(tmp_p))
        };

    let stdout_handle;
    let sink: PackSink<'_> = if let Some(w) = direct_put_writer.take() {
        PackSink::Http(w)
    } else if to_stdout {
        stdout_handle = io::stdout();
        PackSink::Stdout(BufWriter::with_capacity(STREAM_BUF_BYTES, stdout_handle.lock()))
    } else {
        let f = File::create(tmp_file_path.as_ref().unwrap())
            .map_err(|e| PackError::fatal(format!("create output file: {e}")))?;
        PackSink::File(BufWriter::with_capacity(STREAM_BUF_BYTES, f))
    };
    let mut cw = CountingWriter::new(sink);

    let pack_res: Result<(u64, u64, u64, u64, u64), String> = (|| {
        let chunk_size = args.chunk_size as usize;
        let batch_size = args.batch_size as usize;
        let comp = args.compressor;
        let is_live = args.live;

        let jobs_for = |entries: &[(Vec<u8>, usize)]| -> Vec<(usize, PathBuf)> {
            entries
                .iter()
                .filter_map(|(_, idx)| match &inodes[*idx].kind {
                    InodeKind::Regular { path, .. } => Some((*idx, path.clone())),
                    _ => None,
                })
                .collect()
        };
        let t0_small_jobs = jobs_for(&tier0_small);
        let mut t0_med_jobs = jobs_for(&tier0_medium);
        let t1_small_jobs = jobs_for(&tier1_small);
        let mut t1_large_jobs = jobs_for(&tier1_large);

        let (work_tx, work_rx) = mpsc::sync_channel::<WorkItem>(threads * 2);
        let work_rx = Mutex::new(work_rx);
        let (done_tx, done_rx) = mpsc::sync_channel::<Result<CompletedWork, String>>(threads * 2);
        let abort = Arc::new(AtomicBool::new(false));

        let mut chunks_v2_raw: Vec<u8> = Vec::new();
        let mut batch_ctxs_raw: Vec<u8> = Vec::new();
        let mut chunk_table_raw: Vec<u8> = Vec::new();
        let mut chunk_count: u32 = 0;
        let mut batch_count: u32 = 0;
        let mut u_off_blocks: u64 = 0;
        let mut dropped_inodes: Vec<usize> = Vec::new();
        let mut size_updates: Vec<(usize, u64)> = Vec::new();

        std::thread::scope(|s| -> Result<(), String> {
            let mut tx_opt = Some(work_tx);
            let done_tx_feeder = done_tx.clone();
            let abort_feeder = abort.clone();
            let feeder = s.spawn(move || -> Result<(Vec<usize>, Vec<(usize, u64)>), String> {
                let tx = tx_opt.take().unwrap();
                let mut seq: u64 = 0;
                let mut drops = Vec::new();
                let mut updates = Vec::new();

                let send_item = |seq_ref: &mut u64, item_raw: Vec<u8>, kind: WorkKind| -> Result<(), String> {
                    if abort_feeder.load(Ordering::Relaxed) {
                        return Err("pack aborted".into());
                    }
                    let s_id = *seq_ref;
                    *seq_ref += 1;
                    tx.send(WorkItem {
                        seq: s_id,
                        raw: item_raw,
                        kind,
                    })
                    .map_err(|_| "worker channel closed".to_string())
                };

                let feed_small_stage = |jobs: Vec<(usize, PathBuf)>,
                                        overflow: &mut Vec<(usize, PathBuf)>,
                                        seq_ref: &mut u64,
                                        drops_ref: &mut Vec<usize>,
                                        updates_ref: &mut Vec<(usize, u64)>|
                 -> Result<(), String> {
                    let mut cur_batch_raw: Vec<u8> = Vec::with_capacity(batch_size.max(chunk_size));
                    let mut cur_batch_items: Vec<BatchSubFile> = Vec::new();
                    let mut tmp_buf: Vec<u8> = Vec::new();
                    let small_limit = if batch_size > 0 { batch_size } else { chunk_size };

                    for (ino_idx, path) in jobs {
                        if abort_feeder.load(Ordering::Relaxed) {
                            break;
                        }
                        let mut f = match File::open(&path) {
                            Ok(f) => f,
                            Err(e) if is_live && is_transient_live_err(&e) => {
                                drops_ref.push(ino_idx);
                                continue;
                            }
                            Err(e) => return Err(format!("open {}: {e}", path.display())),
                        };
                        read_up_to(&mut f, &mut tmp_buf, small_limit + 1)
                            .map_err(|e| format!("read {}: {e}", path.display()))?;

                        if tmp_buf.is_empty() {
                            updates_ref.push((ino_idx, 0));
                            continue;
                        }
                        if tmp_buf.len() > small_limit {
                            overflow.push((ino_idx, path));
                            continue;
                        }
                        updates_ref.push((ino_idx, tmp_buf.len() as u64));
                        if batch_size == 0 {
                            send_item(
                                seq_ref,
                                std::mem::take(&mut tmp_buf),
                                WorkKind::SingleChunk { ino_idx },
                            )?;
                        } else {
                            if !cur_batch_raw.is_empty()
                                && cur_batch_raw.len() + tmp_buf.len() > batch_size
                            {
                                send_item(
                                    seq_ref,
                                    std::mem::take(&mut cur_batch_raw),
                                    WorkKind::Batch {
                                        items: std::mem::take(&mut cur_batch_items),
                                    },
                                )?;
                            }
                            let off_in_batch = cur_batch_raw.len();
                            let flen = tmp_buf.len();
                            cur_batch_raw.extend_from_slice(&tmp_buf);
                            cur_batch_items.push(BatchSubFile {
                                ino_idx,
                                off_in_batch,
                                len: flen,
                            });
                        }
                    }
                    if !cur_batch_raw.is_empty() {
                        send_item(
                            seq_ref,
                            cur_batch_raw,
                            WorkKind::Batch {
                                items: cur_batch_items,
                            },
                        )?;
                    }
                    Ok(())
                };

                let feed_chunked_stage = |jobs: Vec<(usize, PathBuf)>,
                                          seq_ref: &mut u64,
                                          drops_ref: &mut Vec<usize>,
                                          updates_ref: &mut Vec<(usize, u64)>|
                 -> Result<(), String> {
                    for (ino_idx, path) in jobs {
                        if abort_feeder.load(Ordering::Relaxed) {
                            break;
                        }
                        let mut total_read = 0u64;
                        let mut f = match File::open(&path) {
                            Ok(f) => f,
                            Err(e) if is_live && is_transient_live_err(&e) => {
                                drops_ref.push(ino_idx);
                                continue;
                            }
                            Err(e) => return Err(format!("open {}: {e}", path.display())),
                        };
                        loop {
                            let mut chunk_buf = Vec::new();
                            read_up_to(&mut f, &mut chunk_buf, chunk_size)
                                .map_err(|e| format!("read {}: {e}", path.display()))?;
                            if chunk_buf.is_empty() {
                                break;
                            }
                            total_read += chunk_buf.len() as u64;
                            send_item(seq_ref, chunk_buf, WorkKind::SingleChunk { ino_idx })?;
                        }
                        updates_ref.push((ino_idx, total_read));
                    }
                    Ok(())
                };

                // Stage A0+A1: Tier-0 boot-hot small batches then Tier-0 medium chunks at offset 0.
                feed_small_stage(t0_small_jobs, &mut t0_med_jobs, &mut seq, &mut drops, &mut updates)?;
                feed_chunked_stage(t0_med_jobs, &mut seq, &mut drops, &mut updates)?;
                // Stage B+C: Non-boot-hot small batches then remaining large chunks.
                feed_small_stage(t1_small_jobs, &mut t1_large_jobs, &mut seq, &mut drops, &mut updates)?;
                feed_chunked_stage(t1_large_jobs, &mut seq, &mut drops, &mut updates)?;

                drop(tx);
                drop(done_tx_feeder);
                Ok((drops, updates))
            });

            let mut workers = Vec::with_capacity(threads);
            for _ in 0..threads {
                let rx_ref = &work_rx;
                let tx_done = done_tx.clone();
                let abort_w = abort.clone();
                workers.push(s.spawn(move || {
                    loop {
                        if abort_w.load(Ordering::Relaxed) {
                            break;
                        }
                        let item = {
                            let guard = rx_ref.lock().unwrap();
                            guard.recv()
                        };
                        let Ok(wi) = item else { break };
                        let uncomp_len = wi.raw.len();
                        let res = compress_block(&wi.raw, comp).map(|(payload, compressed)| {
                            CompletedWork {
                                seq: wi.seq,
                                payload,
                                uncomp_len,
                                compressed,
                                kind: wi.kind,
                            }
                        });
                        if tx_done.send(res).is_err() {
                            break;
                        }
                    }
                }));
            }
            drop(done_tx);

            // Stage C (main thread): reorder by seq and stream straight to CountingWriter.
            let mut next_seq: u64 = 0;
            let mut pending: BTreeMap<u64, CompletedWork> = BTreeMap::new();
            let mut stream_err: Option<String> = None;

            for item_res in done_rx {
                let cw_item = match item_res {
                    Ok(v) => v,
                    Err(e) => {
                        stream_err = Some(e);
                        abort.store(true, Ordering::Relaxed);
                        break;
                    }
                };
                pending.insert(cw_item.seq, cw_item);
                while let Some(done) = pending.remove(&next_seq) {
                    next_seq += 1;
                    let comp_off = cw.bytes_written;
                    let comp_len = done.payload.len();
                    if let Err(e) = cw.write_raw(&done.payload) {
                        stream_err = Some(e);
                        abort.store(true, Ordering::Relaxed);
                        break;
                    }
                    match done.kind {
                        WorkKind::Batch { items } => {
                            let bidx = batch_count;
                            batch_count += 1;
                            let mut bctx = [0u8; BATCH_CTX_SIZE];
                            bctx[0..4].copy_from_slice(&(comp_len as u32).to_le_bytes());
                            bctx[4..8].copy_from_slice(&(done.uncomp_len as u32).to_le_bytes());
                            batch_ctxs_raw.extend_from_slice(&bctx);

                            // RAFS v6 direct batch readers require CHUNK_V2_FLAG_COMPRESSED on all batch chunks even if uncomp.
                            let bflag = CHUNK_V2_FLAG_BATCH | CHUNK_V2_FLAG_COMPRESSED;
                            for sf in items {
                                let ci_idx = chunk_count;
                                chunk_count += 1;
                                let u_off = u_off_blocks as u32;
                                u_off_blocks += (sf.len as u64).div_ceil(BLOCK_SIZE as u64);

                                let uncomp_info: u64 = (u_off as u64)
                                    | ((((sf.len as u64) - 1) & 0xff_ffff) << 32)
                                    | bflag;
                                let comp_info: u64 = comp_off & 0xff_ffff_ffff;
                                let data_field: u64 =
                                    ((bidx as u64) << 32) | (sf.off_in_batch as u64);

                                chunks_v2_raw.extend_from_slice(&uncomp_info.to_le_bytes());
                                chunks_v2_raw.extend_from_slice(&comp_info.to_le_bytes());
                                chunks_v2_raw.extend_from_slice(&data_field.to_le_bytes());
                                push_chunk_v1(
                                    &mut chunk_table_raw,
                                    comp,
                                    done.compressed,
                                    0,
                                    comp_len as u64,
                                    (u_off as u64) * (BLOCK_SIZE as u64),
                                    sf.len as u64,
                                    ci_idx,
                                );

                                if let InodeKind::Regular { chunks, .. } =
                                    &mut inodes[sf.ino_idx].kind
                                {
                                    chunks.push((ci_idx, u_off));
                                }
                            }
                        }
                        WorkKind::SingleChunk { ino_idx } => {
                            let ci_idx = chunk_count;
                            chunk_count += 1;
                            let u_off = u_off_blocks as u32;
                            u_off_blocks += (done.uncomp_len as u64).div_ceil(BLOCK_SIZE as u64);

                            let cflag = if done.compressed { CHUNK_V2_FLAG_COMPRESSED } else { 0 };
                            let uncomp_info: u64 = (u_off as u64)
                                | ((((done.uncomp_len as u64) - 1) & 0xff_ffff) << 32)
                                | cflag;
                            let comp_info: u64 = (comp_off & 0xff_ffff_ffff)
                                | (((comp_len as u64) & 0xff_ffff) << 40);

                            chunks_v2_raw.extend_from_slice(&uncomp_info.to_le_bytes());
                            chunks_v2_raw.extend_from_slice(&comp_info.to_le_bytes());
                            chunks_v2_raw.extend_from_slice(&0u64.to_le_bytes());
                            push_chunk_v1(
                                &mut chunk_table_raw,
                                comp,
                                done.compressed,
                                comp_off,
                                comp_off + (comp_len as u64),
                                (u_off as u64) * (BLOCK_SIZE as u64),
                                done.uncomp_len as u64,
                                ci_idx,
                            );

                            if let InodeKind::Regular { chunks, .. } = &mut inodes[ino_idx].kind {
                                chunks.push((ci_idx, u_off));
                            }
                        }
                    }
                }
                if stream_err.is_some() {
                    break;
                }
            }

            if stream_err.is_some() {
                abort.store(true, Ordering::Relaxed);
            }
            for w in workers {
                let _ = w.join();
            }
            let feeder_res = feeder
                .join()
                .map_err(|_| "pack reader thread panicked".to_string())?;
            if let Some(e) = stream_err {
                return Err(e);
            }
            let (drops, updates) = feeder_res?;
            dropped_inodes = drops;
            size_updates = updates;
            Ok(())
        })?;

        for ino_idx in dropped_inodes {
            if let InodeKind::Regular { dropped, actual_size, chunks, .. } = &mut inodes[ino_idx].kind {
                *dropped = true;
                *actual_size = 0;
                chunks.clear();
            }
        }
        for (ino_idx, actual) in size_updates {
            if let InodeKind::Regular { actual_size, .. } = &mut inodes[ino_idx].kind {
                *actual_size = actual;
            }
        }

        let blob_comp_size = cw.bytes_written;
        let blob_uncomp_size = u_off_blocks * (BLOCK_SIZE as u64);

        let mut toc_buf: Vec<u8> = Vec::with_capacity(4 * TOC_ENTRY_SIZE);
        let mut meta_start_off: Option<u64> = None;

        let (ci_offset, ci_comp_size, ci_uncomp_size, blob_digest) = if chunk_count > 0 {
            push_toc_entry(
                &mut toc_buf,
                TOC_FLAG_NONE,
                "image.blob",
                &[0u8; 32],
                0,
                blob_comp_size,
                blob_uncomp_size,
            );
            cw.write_raw(&make_ustar_header("image.blob", blob_comp_size))?;

            let mut uncomp_meta =
                Vec::with_capacity(chunks_v2_raw.len() + batch_ctxs_raw.len());
            uncomp_meta.extend_from_slice(&chunks_v2_raw);
            let zran_off = uncomp_meta.len() as u64;
            let zran_size = batch_ctxs_raw.len() as u64;
            uncomp_meta.extend_from_slice(&batch_ctxs_raw);
            let bm_digest: [u8; 32] = Sha256::digest(&uncomp_meta).into();
            let mut bid_hasher = Sha256::new();
            bid_hasher.update(bm_digest);
            bid_hasher.update(blob_comp_size.to_le_bytes());
            bid_hasher.update(blob_uncomp_size.to_le_bytes());
            let blob_id_digest: [u8; 32] = bid_hasher.finalize().into();
            let bm_comp = zstd::bulk::compress(&uncomp_meta, 1)
                .map_err(|e| format!("compress blob.meta: {e}"))?;

            let bm_off = cw.bytes_written;
            meta_start_off = Some(bm_off);
            let mut bm_hdr = vec![0u8; BLOB_CCT_HEADER_SIZE];
            let blob_features = BLOB_FEATURE_ALIGNED
                | BLOB_FEATURE_CAP_TOC
                | BLOB_FEATURE_CHUNK_INFO_V2
                | BLOB_FEATURE_INLINED_FS_META
                | BLOB_FEATURE_RAFS_V6_BASE
                | if batch_count > 0 { BLOB_FEATURE_BATCH } else { 0 };
            bm_hdr[0..4].copy_from_slice(&BLOB_CCT_MAGIC.to_le_bytes());
            bm_hdr[4..8].copy_from_slice(&blob_features.to_le_bytes());
            bm_hdr[8..12].copy_from_slice(&(CompAlgo::Zstd as u32).to_le_bytes());
            bm_hdr[12..16].copy_from_slice(&chunk_count.to_le_bytes());
            bm_hdr[16..24].copy_from_slice(&bm_off.to_le_bytes());
            bm_hdr[24..32].copy_from_slice(&(bm_comp.len() as u64).to_le_bytes());
            bm_hdr[32..40].copy_from_slice(&(uncomp_meta.len() as u64).to_le_bytes());
            if batch_count > 0 {
                bm_hdr[40..48].copy_from_slice(&zran_off.to_le_bytes());
                bm_hdr[48..56].copy_from_slice(&zran_size.to_le_bytes());
                bm_hdr[56..60].copy_from_slice(&batch_count.to_le_bytes());
            }
            bm_hdr[BLOB_CCT_HEADER_SIZE - 4..BLOB_CCT_HEADER_SIZE]
                .copy_from_slice(&BLOB_CCT_MAGIC.to_le_bytes());
            let bh_digest: [u8; 32] = Sha256::digest(&bm_hdr).into();

            cw.write_raw(&bm_comp)?;
            let bh_off = cw.bytes_written;
            cw.write_raw(&bm_hdr)?;
            cw.write_raw(&make_ustar_header(
                "blob.meta",
                (bm_comp.len() + BLOB_CCT_HEADER_SIZE) as u64,
            ))?;

            push_toc_entry(
                &mut toc_buf,
                TOC_FLAG_ZSTD,
                "blob.meta",
                &bm_digest,
                bm_off,
                bm_comp.len() as u64,
                uncomp_meta.len() as u64,
            );
            push_toc_entry(
                &mut toc_buf,
                TOC_FLAG_NONE,
                "blob.meta.header",
                &bh_digest,
                bh_off,
                BLOB_CCT_HEADER_SIZE as u64,
                BLOB_CCT_HEADER_SIZE as u64,
            );
            (
                bm_off,
                bm_comp.len() as u64,
                uncomp_meta.len() as u64,
                blob_id_digest,
            )
        } else {
            (0, 0, 0, [0u8; 32])
        };

        let boot_bytes = build_image_boot(
            &mut inodes,
            root_idx,
            args.chunk_size,
            comp,
            chunk_count,
            batch_count,
            cw.bytes_written,
            blob_uncomp_size,
            ci_offset,
            ci_comp_size,
            ci_uncomp_size,
            &blob_digest,
            &chunk_table_raw,
        )?;
        let boot_digest: [u8; 32] = Sha256::digest(&boot_bytes).into();
        let boot_comp = zstd::bulk::compress(&boot_bytes, 1)
            .map_err(|e| format!("compress image.boot: {e}"))?;
        let boot_off = cw.bytes_written;
        if meta_start_off.is_none() {
            meta_start_off = Some(boot_off);
        }
        cw.write_raw(&boot_comp)?;
        cw.write_raw(&make_ustar_header("image.boot", boot_comp.len() as u64))?;
        push_toc_entry(
            &mut toc_buf,
            TOC_FLAG_ZSTD,
            "image.boot",
            &boot_digest,
            boot_off,
            boot_comp.len() as u64,
            boot_bytes.len() as u64,
        );

        cw.write_raw(&toc_buf)?;
        cw.write_raw(&make_ustar_header("rafs.blob.toc", toc_buf.len() as u64))?;
        if let PackSink::Stdout(_) | PackSink::File(_) = cw.inner {
            cw.flush()?;
        }

        let total_size = cw.bytes_written;
        let toc_span = total_size - meta_start_off.unwrap_or(total_size);
        Ok((
            total_size,
            toc_span,
            boot_comp.len() as u64,
            boot_bytes.len() as u64,
            blob_uncomp_size,
        ))
    })();

    let (total_size, toc_size_bytes, boot_comp_bytes, boot_uncomp_bytes, blob_data_bytes) =
        match pack_res {
            Ok(v) => v,
            Err(e) => {
                let sink_failed = cw.sink_io_failed;
                drop(cw);
                if let Some(ref tmp_p) = tmp_file_path {
                    let _ = fs::remove_file(tmp_p);
                }
                abort_direct_best_effort(&direct_ctx);
                if direct_upload && sink_failed {
                    return Err(PackError::retry_sync(e));
                }
                return Err(PackError::fatal(e));
            }
        };

    match cw.inner {
        PackSink::Http(w) => match w.finish() {
            Ok((st, _)) if st == 200 || st == 201 => {}
            Ok((st, body)) if matches!(st, 408 | 413 | 500 | 502 | 503 | 507) => {
                abort_direct_best_effort(&direct_ctx);
                return Err(PackError::retry_sync(format!(
                    "local PUT returned HTTP {st}: {body}"
                )));
            }
            Ok((st, body)) => {
                abort_direct_best_effort(&direct_ctx);
                return Err(PackError::fatal(format!(
                    "local PUT returned HTTP {st}: {body}"
                )));
            }
            Err(e) => {
                abort_direct_best_effort(&direct_ctx);
                return Err(PackError::retry_sync(format!("local PUT finish failed: {e}")));
            }
        },
        PackSink::File(_) => {
            if let (Some(tmp_p), Some(final_p)) = (tmp_file_path.as_ref(), out_path_final.as_ref()) {
                fs::rename(tmp_p, final_p).map_err(|e| {
                    let _ = fs::remove_file(tmp_p);
                    PackError::fatal(format!("rename output to {}: {e}", final_p.display()))
                })?;
            }
        }
        PackSink::Stdout(_) => {}
    }

    let elapsed_ms = t0.elapsed().as_millis() as u64;
    let meta = PackMeta {
        format: "rafs",
        compressor: comp_algo_name(args.compressor),
        size_bytes: total_size,
        toc_size_bytes,
        toc_fetch_hint_bytes: toc_size_bytes + BLOCK_SIZE as u64,
        boot_compressed_bytes: boot_comp_bytes,
        boot_uncompressed_bytes: boot_uncomp_bytes,
        blob_data_bytes,
        boot_hot_bytes,
        pack_ms: elapsed_ms,
    };
    let meta_json = serde_json::to_string(&meta)
        .map_err(|e| {
            abort_direct_best_effort(&direct_ctx);
            PackError::fatal(format!("serialize meta JSON: {e}"))
        })?;
    if !args.meta_out.trim().is_empty() {
        if let Err(e) = write_atomic_file(&args.meta_out, meta_json.as_bytes()) {
            abort_direct_best_effort(&direct_ctx);
            return Err(PackError::fatal(e));
        }
    }

    if let Some(ref c) = direct_ctx {
        let fin_body = serde_json::json!({
            "sizeBytes": total_size,
            "localFlushed": true,
            "key": c.data_key,
            "tocSizeBytes": toc_size_bytes,
        });
        let fin_bytes = serde_json::to_vec(&fin_body)
            .map_err(|e| {
                abort_direct_best_effort(&direct_ctx);
                PackError::fatal(format!("serialize finish JSON: {e}"))
            })?;
        let fin_path = format!("/presign/upload/finish?id={}&part=upper", c.enc_id);
        match http_post_json(
            &c.upload_base,
            &fin_path,
            &c.token,
            Some(&fin_bytes),
            Duration::from_millis(1500),
            Duration::from_secs(15),
        ) {
            Ok((200, _)) => {}
            Ok((st, body)) => {
                abort_direct_best_effort(&direct_ctx);
                return Err(PackError::fatal(format!(
                    "POST /presign/upload/finish returned HTTP {st}: {body}"
                )));
            }
            Err(e) => {
                abort_direct_best_effort(&direct_ctx);
                return Err(PackError::fatal(format!(
                    "POST /presign/upload/finish failed: {e}"
                )));
            }
        }
        if !args.local_keys_file.trim().is_empty() {
            if let Ok(mut f) = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&args.local_keys_file)
            {
                let _ = writeln!(f, "{}", c.data_key);
            }
        }
    }

    eprintln!(
        "sbx-timing: phase=rafs_pack mode={} comp={} threads={} size={} toc={} boot={} boot_hot={} prefix={} ms={}",
        if direct_upload { "rust_direct" } else { "rust" },
        meta.compressor,
        threads,
        total_size,
        toc_size_bytes,
        boot_uncomp_bytes,
        boot_hot_bytes,
        prefix_display,
        elapsed_ms
    );
    if !to_stdout && !direct_upload {
        println!("{meta_json}");
    }
    Ok(())
}
