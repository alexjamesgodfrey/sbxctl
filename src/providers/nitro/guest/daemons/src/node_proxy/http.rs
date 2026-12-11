use crate::node_proxy::config::{
    is_http_token_byte, is_valid_header_name, now_unix_secs, sha256_hex, NodeProxyConfig,
    DEFAULT_HMAC_WINDOW_SECONDS, HEAD_LIMIT, MAX_LINE_BYTES, MAX_TRAILERS, STREAM_CHUNK,
};
use bytes::BytesMut;
use ring::hmac;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use std::collections::HashSet;
use std::fs;
use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

pub struct ParsedHttpRequest {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub has_chunked: bool,
    pub content_length: Option<usize>,
}

impl ParsedHttpRequest {
    pub fn header_first(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn header_all(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

pub struct ParsedHttpResponse {
    pub status_line: String,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub has_chunked: bool,
    pub content_length: Option<usize>,
}

pub enum UpstreamConn {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for UpstreamConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            UpstreamConn::Plain(s) => Pin::new(s).poll_read(cx, buf),
            UpstreamConn::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            UpstreamConn::Plain(s) => Pin::new(s).poll_write(cx, buf),
            UpstreamConn::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            UpstreamConn::Plain(s) => Pin::new(s).poll_flush(cx),
            UpstreamConn::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            UpstreamConn::Plain(s) => Pin::new(s).poll_shutdown(cx),
            UpstreamConn::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

pub fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Reads bytes into `buf` until `\r\n\r\n` is found. Returns index just past `\r\n\r\n`,
/// or `0` if EOF occurred before any bytes were present in `buf`.
pub async fn read_http_head_buf<R: AsyncRead + Unpin>(
    stream: &mut R,
    buf: &mut Vec<u8>,
    timeout: Duration,
) -> Result<usize, String> {
    read_http_head_bytes(stream, buf, Some(timeout)).await
}

pub async fn read_http_head_bytes<R: AsyncRead + Unpin>(
    stream: &mut R,
    buf: &mut Vec<u8>,
    timeout: Option<Duration>,
) -> Result<usize, String> {
    if let Some(pos) = find_subslice(buf, b"\r\n\r\n") {
        let end = pos + 4;
        if end > HEAD_LIMIT {
            return Err("HTTP head too long".into());
        }
        return Ok(end);
    }
    let mut tmp = [0u8; 8192];
    let deadline = timeout.map(|t| tokio::time::Instant::now() + t);
    loop {
        if buf.len() > HEAD_LIMIT {
            return Err("HTTP head too long".into());
        }
        let n = if let Some(dl) = deadline {
            let now = tokio::time::Instant::now();
            if now >= dl {
                return Err("timed out reading HTTP head".into());
            }
            tokio::time::timeout(dl - now, stream.read(&mut tmp))
                .await
                .map_err(|_| "timed out reading HTTP head".to_string())?
                .map_err(|e| format!("read error: {e}"))?
        } else {
            stream
                .read(&mut tmp)
                .await
                .map_err(|e| format!("read error: {e}"))?
        };
        if n == 0 {
            if buf.is_empty() {
                return Ok(0);
            }
            return Err("connection closed inside HTTP head".into());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_subslice(buf, b"\r\n\r\n") {
            let end = pos + 4;
            if end > HEAD_LIMIT {
                return Err("HTTP head too long".into());
            }
            return Ok(end);
        }
    }
}

pub fn parse_and_validate_http_request(head_bytes: &[u8]) -> Result<ParsedHttpRequest, String> {
    if head_bytes.len() < 4 || !head_bytes.ends_with(b"\r\n\r\n") {
        return Err("invalid HTTP head terminator".into());
    }
    let raw_str: String = head_bytes[..head_bytes.len() - 4]
        .iter()
        .map(|&b| b as char)
        .collect();
    let mut lines = raw_str.split("\r\n");
    let first = lines
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "empty HTTP start line".to_string())?;
    if first.contains('\r') || first.contains('\n') {
        return Err("bare CR/LF in HTTP start line".into());
    }
    let parts: Vec<&str> = first.split(' ').collect();
    if parts.len() != 3 {
        return Err("malformed request line".into());
    }
    let (method, target, version) = (parts[0], parts[1], parts[2]);
    if method.is_empty()
        || !method.bytes().all(is_http_token_byte)
        || target.is_empty()
        || (version != "HTTP/1.1" && version != "HTTP/1.0")
    {
        return Err("malformed request line".into());
    }
    if target.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("invalid character in request target".into());
    }
    if method.eq_ignore_ascii_case("CONNECT") {
        return Err("CONNECT not permitted".into());
    }

    let mut headers = Vec::new();
    for line in lines {
        if line.contains('\r') || line.contains('\n') {
            return Err("bare CR/LF in HTTP header".into());
        }
        let Some((k_raw, v_raw)) = line.split_once(':') else {
            return Err("invalid HTTP header syntax".into());
        };
        if !is_valid_header_name(k_raw) {
            return Err("invalid HTTP header syntax".into());
        }
        headers.push((k_raw.to_string(), v_raw.trim_matches(|c| c == ' ' || c == '\t').to_string()));
    }

    let host_count = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("Host"))
        .count();
    let is_http10 = version == "HTTP/1.0";
    if !is_http10 && host_count != 1 {
        return Err("HTTP/1.1 requires exactly one Host header".into());
    }
    if host_count > 1 {
        return Err("duplicate Host header".into());
    }

    let te_vals: Vec<&str> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("Transfer-Encoding"))
        .map(|(_, v)| v.as_str())
        .collect();
    let has_chunked = parse_transfer_encoding(&te_vals)?;

    let cl_vals: Vec<&str> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("Content-Length"))
        .map(|(_, v)| v.trim())
        .collect();
    if has_chunked && !cl_vals.is_empty() {
        return Err("conflicting Transfer-Encoding and Content-Length".into());
    }
    if cl_vals.len() > 1 {
        return Err("multiple Content-Length headers".into());
    }
    let content_length = if let Some(raw_cl) = cl_vals.first() {
        if raw_cl.is_empty() || !raw_cl.bytes().all(|b| b.is_ascii_digit()) {
            return Err("invalid Content-Length header".into());
        }
        Some(
            raw_cl
                .parse::<usize>()
                .map_err(|_| "invalid Content-Length header".to_string())?,
        )
    } else {
        None
    };

    Ok(ParsedHttpRequest {
        method: method.to_string(),
        target: target.to_string(),
        headers,
        has_chunked,
        content_length,
    })
}

pub fn parse_http_status_and_headers(head_bytes: &[u8]) -> Result<ParsedHttpResponse, String> {
    if head_bytes.len() < 4 || !head_bytes.ends_with(b"\r\n\r\n") {
        return Err("invalid HTTP response head".into());
    }
    let raw_str: String = head_bytes[..head_bytes.len() - 4]
        .iter()
        .map(|&b| b as char)
        .collect();
    let mut lines = raw_str.split("\r\n");
    let first = lines
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "empty HTTP status line".to_string())?;
    let mut parts = first.splitn(3, ' ');
    let _proto = parts.next();
    let code_str = parts.next().unwrap_or("");
    let status = code_str.parse::<u16>().unwrap_or(502);

    let mut headers = Vec::new();
    for line in lines {
        if line.contains('\r') || line.contains('\n') {
            return Err("bare CR/LF in upstream header".into());
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err("invalid upstream header".into());
        };
        if !is_valid_header_name(k) {
            return Err("invalid upstream header name".into());
        }
        headers.push((k.to_string(), v.trim_matches(|c| c == ' ' || c == '\t').to_string()));
    }

    let te_vals: Vec<&str> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("Transfer-Encoding"))
        .map(|(_, v)| v.as_str())
        .collect();
    let has_chunked = parse_transfer_encoding(&te_vals)?;
    let cl_vals: Vec<&str> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("Content-Length"))
        .map(|(_, v)| v.trim())
        .collect();
    if has_chunked && !cl_vals.is_empty() {
        return Err("upstream sent both Transfer-Encoding and Content-Length".into());
    }
    if cl_vals.len() > 1 {
        return Err("upstream sent multiple Content-Length headers".into());
    }
    let content_length = if let Some(raw_cl) = cl_vals.first() {
        if raw_cl.is_empty() || !raw_cl.bytes().all(|b| b.is_ascii_digit()) {
            return Err("upstream sent invalid Content-Length".into());
        }
        Some(
            raw_cl
                .parse::<usize>()
                .map_err(|_| "upstream sent invalid Content-Length".to_string())?,
        )
    } else {
        None
    };

    Ok(ParsedHttpResponse {
        status_line: first.to_string(),
        status,
        headers,
        has_chunked,
        content_length,
    })
}

fn parse_transfer_encoding(vals: &[&str]) -> Result<bool, String> {
    if vals.is_empty() {
        return Ok(false);
    }
    if vals.len() > 1 {
        return Err("multiple Transfer-Encoding headers".into());
    }
    let val = vals[0].trim().to_ascii_lowercase();
    if val.is_empty() {
        return Err("empty Transfer-Encoding header".into());
    }
    if val != "chunked" {
        return Err("unsupported Transfer-Encoding".into());
    }
    Ok(true)
}

pub fn connection_nominated_headers(headers: &[(String, String)]) -> HashSet<String> {
    let mut set = HashSet::new();
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("Connection") {
            for item in v.split(',') {
                let tok = item.trim().to_ascii_lowercase();
                if !tok.is_empty() && tok != "keep-alive" && tok != "close" {
                    set.insert(tok);
                }
            }
        }
    }
    set
}

pub fn precheck_admin_headers(
    ts_header: Option<&str>,
    sig_header: Option<&str>,
) -> Result<(), String> {
    let (Some(ts_raw), Some(sig_raw)) = (ts_header, sig_header) else {
        return Err("missing auth headers".into());
    };
    if sig_raw.trim().is_empty() {
        return Err("missing auth headers".into());
    }
    let ts_val: f64 = ts_raw
        .trim()
        .parse()
        .map_err(|_| "invalid timestamp".to_string())?;
    if !ts_val.is_finite() {
        return Err("invalid timestamp".into());
    }
    let now = now_unix_secs();
    if (now - ts_val).abs() > DEFAULT_HMAC_WINDOW_SECONDS {
        return Err("timestamp outside allowed window".into());
    }
    Ok(())
}

pub fn verify_admin_hmac(
    key: &[u8],
    method: &str,
    path_with_query: &str,
    raw_body: &[u8],
    ts_header: Option<&str>,
    sig_header: Option<&str>,
) -> Result<(), String> {
    precheck_admin_headers(ts_header, sig_header)?;
    let ts_str = ts_header.unwrap().trim();
    let sig_lc = sig_header.unwrap().trim().to_ascii_lowercase();
    let body_hash = sha256_hex(raw_body);
    let canonical = format!(
        "{}\n{}\n{}\n{}",
        method.to_ascii_uppercase(),
        path_with_query,
        ts_str,
        body_hash
    );
    let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let expected = crate::node_proxy::config::hex_lower(
        hmac::sign(&hmac_key, canonical.as_bytes()).as_ref(),
    );
    if sig_lc.len() != expected.len() || !bool::from(sig_lc.as_bytes().ct_eq(expected.as_bytes())) {
        return Err("invalid signature".into());
    }
    Ok(())
}

pub fn parse_https_host_header(raw: Option<&str>) -> (Option<String>, bool) {
    let mut s = raw.unwrap_or("").trim();
    if s.is_empty() {
        return (None, false);
    }
    if let Some((host_part, port_part)) = s.rsplit_once(':') {
        if host_part.contains(':') || port_part != "443" {
            return (None, true);
        }
        s = host_part;
    }
    let norm = s.trim_end_matches('.').to_ascii_lowercase();
    if norm.is_empty() {
        (None, false)
    } else {
        (Some(norm), false)
    }
}

pub async fn send_simple_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    status: u16,
    reason: &str,
    body: &[u8],
    content_type: &str,
    close: bool,
) -> io::Result<()> {
    let conn_hdr = if close { "close" } else { "keep-alive" };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: {conn_hdr}\r\n\r\n",
        body.len()
    );
    writer.write_all(head.as_bytes()).await?;
    if !body.is_empty() {
        writer.write_all(body).await?;
    }
    writer.flush().await
}

pub async fn send_json_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    status: u16,
    reason: &str,
    obj: serde_json::Value,
    close: bool,
) -> io::Result<()> {
    let body = serde_json::to_vec(&obj).unwrap_or_else(|_| b"{}".to_vec());
    send_simple_response(writer, status, reason, &body, "application/json", close).await
}

#[derive(Debug)]
pub enum BodyReadError {
    BadRequest(String),
    PayloadTooLarge(String),
    Io(String),
}

async fn read_line_from_buf<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    timeout: Duration,
) -> Result<Vec<u8>, BodyReadError> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut tmp = [0u8; 1024];
    loop {
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            if pos + 1 > MAX_LINE_BYTES {
                return Err(BodyReadError::BadRequest("chunk header line too long".into()));
            }
            let line = buf[..pos + 1].to_vec();
            buf.drain(..pos + 1);
            return Ok(line);
        }
        if buf.len() > MAX_LINE_BYTES {
            return Err(BodyReadError::BadRequest("chunk header line too long".into()));
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(BodyReadError::Io("timed out reading chunk line".into()));
        }
        let n = tokio::time::timeout(deadline - now, reader.read(&mut tmp))
            .await
            .map_err(|_| BodyReadError::Io("timed out reading chunk line".into()))?
            .map_err(|e| BodyReadError::Io(format!("read error: {e}")))?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(Vec::new());
            }
            return Err(BodyReadError::BadRequest("unexpected EOF in chunked body".into()));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

async fn read_exact_from_buf<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    count: usize,
    timeout: Duration,
) -> Result<Vec<u8>, BodyReadError> {
    let mut out = Vec::with_capacity(count);
    let take = buf.len().min(count);
    if take > 0 {
        out.extend_from_slice(&buf[..take]);
        buf.drain(..take);
    }
    let deadline = tokio::time::Instant::now() + timeout;
    let mut tmp = vec![0u8; STREAM_CHUNK.min(count.max(1))];
    while out.len() < count {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(BodyReadError::Io("timed out reading body".into()));
        }
        let need = (count - out.len()).min(tmp.len());
        let n = tokio::time::timeout(deadline - now, reader.read(&mut tmp[..need]))
            .await
            .map_err(|_| BodyReadError::Io("timed out reading body".into()))?
            .map_err(|e| BodyReadError::Io(format!("read error: {e}")))?;
        if n == 0 {
            return Err(BodyReadError::BadRequest("unexpected EOF inside body".into()));
        }
        out.extend_from_slice(&tmp[..n]);
    }
    Ok(out)
}

pub async fn read_body_bytes<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    req: &ParsedHttpRequest,
    max_bytes: usize,
    timeout: Duration,
) -> Result<Vec<u8>, BodyReadError> {
    if req.has_chunked {
        let mut out = Vec::new();
        loop {
            let line = read_line_from_buf(reader, buf, timeout).await?;
            if line.is_empty() {
                return Err(BodyReadError::BadRequest("unexpected EOF in chunked body".into()));
            }
            if !line.ends_with(b"\r\n") {
                return Err(BodyReadError::BadRequest("missing CRLF on chunk size line".into()));
            }
            let raw_size = std::str::from_utf8(&line[..line.len() - 2])
                .map_err(|_| BodyReadError::BadRequest("invalid chunk size".into()))?
                .split(';')
                .next()
                .unwrap_or("")
                .trim();
            let size = usize::from_str_radix(raw_size, 16)
                .map_err(|_| BodyReadError::BadRequest("invalid chunk size".into()))?;
            if size == 0 {
                let mut trailers = 0;
                loop {
                    let tr = read_line_from_buf(reader, buf, timeout).await?;
                    if tr.is_empty() {
                        return Err(BodyReadError::BadRequest("unexpected EOF in chunk trailers".into()));
                    }
                    if !tr.ends_with(b"\r\n") {
                        return Err(BodyReadError::BadRequest("missing CRLF in chunk trailers".into()));
                    }
                    if tr == b"\r\n" {
                        return Ok(out);
                    }
                    trailers += 1;
                    if trailers > MAX_TRAILERS {
                        return Err(BodyReadError::BadRequest("too many chunk trailers".into()));
                    }
                }
            }
            if out.len() + size > max_bytes {
                return Err(BodyReadError::PayloadTooLarge("request body too large".into()));
            }
            let chunk = read_exact_from_buf(reader, buf, size, timeout).await?;
            out.extend_from_slice(&chunk);
            let crlf = read_exact_from_buf(reader, buf, 2, timeout).await?;
            if crlf != b"\r\n" {
                return Err(BodyReadError::BadRequest("missing CRLF after chunk".into()));
            }
        }
    }

    let Some(cl) = req.content_length else {
        return Ok(Vec::new());
    };
    if cl > max_bytes {
        return Err(BodyReadError::PayloadTooLarge("request body too large".into()));
    }
    if cl == 0 {
        return Ok(Vec::new());
    }
    read_exact_from_buf(reader, buf, cl, timeout).await
}

pub async fn copy_exactly<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    writer: &mut W,
    mut count: usize,
    timeout: Option<Duration>,
) -> Result<(), String> {
    if count == 0 {
        return Ok(());
    }
    if !buf.is_empty() {
        let take = buf.len().min(count);
        writer
            .write_all(&buf[..take])
            .await
            .map_err(|e| format!("write error: {e}"))?;
        writer.flush().await.map_err(|e| format!("flush error: {e}"))?;
        buf.drain(..take);
        count -= take;
    }
    let mut tmp = vec![0u8; STREAM_CHUNK];
    while count > 0 {
        let want = tmp.len().min(count);
        let n = read_opt_timeout(reader, &mut tmp[..want], timeout).await?;
        if n == 0 {
            return Err("unexpected EOF inside body".into());
        }
        writer
            .write_all(&tmp[..n])
            .await
            .map_err(|e| format!("write error: {e}"))?;
        writer.flush().await.map_err(|e| format!("flush error: {e}"))?;
        count -= n;
    }
    Ok(())
}

pub async fn copy_chunked<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    writer: &mut W,
    timeout: Option<Duration>,
) -> Result<(), String> {
    let io_to = timeout.unwrap_or(Duration::from_secs(600));
    loop {
        let line = read_line_opt_timeout(reader, buf, timeout).await?;
        if line.is_empty() {
            return Err("unexpected EOF inside chunked body".into());
        }
        if !line.ends_with(b"\r\n") {
            return Err("missing CRLF on chunk size line".into());
        }
        let raw_size = std::str::from_utf8(&line[..line.len() - 2])
            .map_err(|_| "invalid chunk size".to_string())?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size =
            usize::from_str_radix(raw_size, 16).map_err(|_| "invalid chunk size".to_string())?;
        writer
            .write_all(&line)
            .await
            .map_err(|e| format!("write error: {e}"))?;
        if size == 0 {
            let mut trailers = 0;
            loop {
                let tr = read_line_opt_timeout(reader, buf, timeout).await?;
                if tr.is_empty() {
                    return Err("unexpected EOF in chunk trailers".into());
                }
                if !tr.ends_with(b"\r\n") {
                    return Err("missing CRLF in chunk trailers".into());
                }
                writer
                    .write_all(&tr)
                    .await
                    .map_err(|e| format!("write error: {e}"))?;
                if tr == b"\r\n" {
                    break;
                }
                trailers += 1;
                if trailers > MAX_TRAILERS {
                    return Err("too many chunk trailers".into());
                }
            }
            writer.flush().await.map_err(|e| format!("flush error: {e}"))?;
            return Ok(());
        }
        copy_exactly(reader, buf, writer, size, timeout).await?;
        let crlf = read_exact_from_buf(reader, buf, 2, io_to)
            .await
            .map_err(|_| "unexpected EOF after chunk".to_string())?;
        if crlf != b"\r\n" {
            return Err("missing CRLF after chunk".into());
        }
        writer
            .write_all(&crlf)
            .await
            .map_err(|e| format!("write error: {e}"))?;
        writer.flush().await.map_err(|e| format!("flush error: {e}"))?;
    }
}

async fn read_opt_timeout<R: AsyncRead + Unpin>(
    reader: &mut R,
    dst: &mut [u8],
    timeout: Option<Duration>,
) -> Result<usize, String> {
    if let Some(t) = timeout {
        tokio::time::timeout(t, reader.read(dst))
            .await
            .map_err(|_| "read timeout".to_string())?
            .map_err(|e| format!("read error: {e}"))
    } else {
        reader
            .read(dst)
            .await
            .map_err(|e| format!("read error: {e}"))
    }
}

async fn read_line_opt_timeout<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    timeout: Option<Duration>,
) -> Result<Vec<u8>, String> {
    read_line_from_buf(reader, buf, timeout.unwrap_or(Duration::from_secs(600)))
        .await
        .map_err(|e| match e {
            BodyReadError::BadRequest(s) | BodyReadError::PayloadTooLarge(s) | BodyReadError::Io(s) => s,
        })
}

pub async fn read_non100_response_head<R: AsyncRead + Unpin>(
    up_reader: &mut R,
    up_buf: &mut Vec<u8>,
    head_timeout: Option<Duration>,
) -> Result<Option<ParsedHttpResponse>, String> {
    loop {
        let head_end = read_http_head_bytes(up_reader, up_buf, head_timeout).await?;
        if head_end == 0 {
            return Ok(None);
        }
        let resp = parse_http_status_and_headers(&up_buf[..head_end])?;
        up_buf.drain(..head_end);
        if resp.status == 100 {
            continue;
        }
        return Ok(Some(resp));
    }
}

pub async fn stream_parsed_http_response<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    method: &str,
    parsed: &ParsedHttpResponse,
    extra_headers: &[(&str, &str)],
    up_reader: &mut R,
    up_buf: &mut Vec<u8>,
    client_writer: &mut W,
    body_timeout: Option<Duration>,
) -> Result<(bool, bool, bool), String> {
    let mut drop_headers: HashSet<String> = crate::node_proxy::config::GATEWAY_HOP_BY_HOP_HEADERS
        .iter()
        .map(|s| s.to_string())
        .collect();
    for h in connection_nominated_headers(&parsed.headers) {
        drop_headers.insert(h);
    }

    let no_body = method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&parsed.status)
        || parsed.status == 204
        || parsed.status == 304;
    let is_chunked = !no_body && parsed.has_chunked;
    let cl_len = parsed.content_length;

    let conn_hdr: String = parsed
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("Connection"))
        .map(|(_, v)| v.to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join(",");
    let is_http10 = parsed.status_line.starts_with("HTTP/1.0");
    let mut keep_alive =
        !conn_hdr.contains("close") && (!is_http10 || conn_hdr.contains("keep-alive"));

    let mut out_headers = Vec::with_capacity(parsed.headers.len() + extra_headers.len() + 1);
    for (k, v) in &parsed.headers {
        let kl = k.to_ascii_lowercase();
        if kl == "transfer-encoding" && !no_body && parsed.has_chunked {
            out_headers.push((k.clone(), "chunked".to_string()));
            continue;
        }
        if drop_headers.contains(&kl) {
            continue;
        }
        out_headers.push((k.clone(), v.clone()));
    }
    for &(k, v) in extra_headers {
        let kl = k.to_ascii_lowercase();
        if drop_headers.contains(&kl) || kl == "connection" {
            continue;
        }
        out_headers.push((k.to_string(), v.to_string()));
    }
    if !no_body && !is_chunked && cl_len.is_none() {
        keep_alive = false;
        out_headers.push(("Connection".into(), "close".into()));
    } else if !keep_alive {
        out_headers.push(("Connection".into(), "close".into()));
    }

    let mut raw_head = BytesMut::with_capacity(512);
    raw_head.extend_from_slice(parsed.status_line.as_bytes());
    raw_head.extend_from_slice(b"\r\n");
    for (k, v) in &out_headers {
        raw_head.extend_from_slice(k.as_bytes());
        raw_head.extend_from_slice(b": ");
        raw_head.extend_from_slice(v.as_bytes());
        raw_head.extend_from_slice(b"\r\n");
    }
    raw_head.extend_from_slice(b"\r\n");
    client_writer
        .write_all(&raw_head)
        .await
        .map_err(|e| format!("client write error: {e}"))?;
    client_writer
        .flush()
        .await
        .map_err(|e| format!("client flush error: {e}"))?;

    if no_body {
        let up_keep = keep_alive && up_buf.is_empty();
        return Ok((keep_alive, up_keep, true));
    }
    if is_chunked {
        copy_chunked(up_reader, up_buf, client_writer, body_timeout).await?;
        let up_keep = keep_alive && up_buf.is_empty();
        return Ok((keep_alive, up_keep, true));
    }
    if let Some(n) = cl_len {
        copy_exactly(up_reader, up_buf, client_writer, n, body_timeout).await?;
        let up_keep = keep_alive && up_buf.is_empty();
        return Ok((keep_alive, up_keep, true));
    }

    if !up_buf.is_empty() {
        client_writer
            .write_all(up_buf)
            .await
            .map_err(|e| format!("client write error: {e}"))?;
        client_writer
            .flush()
            .await
            .map_err(|e| format!("client flush error: {e}"))?;
        up_buf.clear();
    }
    let mut tmp = vec![0u8; STREAM_CHUNK];
    loop {
        let n = read_opt_timeout(up_reader, &mut tmp, body_timeout).await?;
        if n == 0 {
            break;
        }
        client_writer
            .write_all(&tmp[..n])
            .await
            .map_err(|e| format!("client write error: {e}"))?;
        client_writer
            .flush()
            .await
            .map_err(|e| format!("client flush error: {e}"))?;
    }
    Ok((false, false, true))
}

pub async fn forward_http_response<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    method: &str,
    up_reader: &mut R,
    up_buf: &mut Vec<u8>,
    client_writer: &mut W,
    head_timeout: Option<Duration>,
    body_timeout: Option<Duration>,
) -> Result<(bool, bool, bool), String> {
    let Some(parsed) = read_non100_response_head(up_reader, up_buf, head_timeout).await? else {
        return Ok((false, false, false));
    };
    stream_parsed_http_response(
        method,
        &parsed,
        &[],
        up_reader,
        up_buf,
        client_writer,
        body_timeout,
    )
    .await
}

#[derive(Debug)]
struct NoCertVerify;

impl ServerCertVerifier for NoCertVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

pub fn build_tls_client_config(cafile: Option<&str>, skip_verify: bool) -> Result<ClientConfig, String> {
    let mut cfg = if skip_verify {
        ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertVerify))
            .with_no_client_auth()
    } else if let Some(path) = cafile {
        let f = fs::File::open(Path::new(path))
            .map_err(|e| format!("failed to open CA file {path}: {e}"))?;
        let mut reader = std::io::BufReader::new(f);
        let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("failed to parse CA PEM {path}: {e}"))?;
        let mut store = RootCertStore::empty();
        for c in certs {
            store
                .add(c)
                .map_err(|e| format!("failed to add CA cert {path}: {e}"))?;
        }
        ClientConfig::builder()
            .with_root_certificates(store)
            .with_no_client_auth()
    } else {
        let mut store = RootCertStore::empty();
        store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Ok(f) = fs::File::open("/etc/ssl/certs/ca-certificates.crt") {
            let mut reader = std::io::BufReader::new(f);
            for cert in rustls_pemfile::certs(&mut reader).flatten() {
                let _ = store.add(cert);
            }
        }
        ClientConfig::builder()
            .with_root_certificates(store)
            .with_no_client_auth()
    };
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

async fn resolve_socket_addr(host: &str, port: u16) -> Result<SocketAddr, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let addr_str = format!("{host}:{port}");
    tokio::task::spawn_blocking(move || {
        addr_str
            .to_socket_addrs()
            .map_err(|e| format!("resolve {addr_str} failed: {e}"))?
            .next()
            .ok_or_else(|| format!("no address for {addr_str}"))
    })
    .await
    .map_err(|e| format!("resolve join error: {e}"))?
}

pub async fn open_upstream_for_host(
    cfg: &NodeProxyConfig,
    host: &str,
    default_upstream_tls: &Arc<ClientConfig>,
    skip_verify_tls: &Arc<ClientConfig>,
) -> Result<UpstreamConn, String> {
    let host_lc = host.to_ascii_lowercase();
    if let Some(ov) = cfg.upstream_overrides.get(&host_lc) {
        let target_host = ov
            .host
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("127.0.0.1");
        let target_port = ov.port.unwrap_or(443);
        let addr = resolve_socket_addr(target_host, target_port).await?;

        let tcp = tokio::time::timeout(Duration::from_secs(15), TcpStream::connect(addr))
            .await
            .map_err(|_| "upstream connect timeout".to_string())?
            .map_err(|e| format!("upstream connect error: {e}"))?;
        let _ = tcp.set_nodelay(true);
        if ov.tls {
            let tls_cfg = match ov.cafile.as_deref().filter(|s| !s.is_empty()) {
                Some(ca) => Arc::new(build_tls_client_config(Some(ca), false)?),
                None => skip_verify_tls.clone(),
            };
            let connector = TlsConnector::from(tls_cfg);
            let sni = ServerName::try_from(host.to_string())
                .map_err(|e| format!("invalid SNI {host}: {e}"))?;
            let tls = tokio::time::timeout(Duration::from_secs(15), connector.connect(sni, tcp))
                .await
                .map_err(|_| "upstream TLS handshake timeout".to_string())?
                .map_err(|e| format!("upstream TLS error: {e}"))?;
            return Ok(UpstreamConn::Tls(Box::new(tls)));
        }
        return Ok(UpstreamConn::Plain(tcp));
    }

    let addr = resolve_socket_addr(host, 443).await?;
    let tcp = tokio::time::timeout(Duration::from_secs(30), TcpStream::connect(addr))
        .await
        .map_err(|_| "upstream connect timeout".to_string())?
        .map_err(|e| format!("upstream connect error: {e}"))?;
    let _ = tcp.set_nodelay(true);
    let connector = TlsConnector::from(default_upstream_tls.clone());
    let sni = ServerName::try_from(host.to_string())
        .map_err(|e| format!("invalid SNI {host}: {e}"))?;
    let tls = tokio::time::timeout(Duration::from_secs(30), connector.connect(sni, tcp))
        .await
        .map_err(|_| "upstream TLS handshake timeout".to_string())?
        .map_err(|e| format!("upstream TLS error: {e}"))?;
    Ok(UpstreamConn::Tls(Box::new(tls)))
}
