#!/usr/bin/env python3
"""Nydus RAFS v6 single-object packer, boot extractor, auth proxy, and mount helper.

Replaces custom archive/FUSE tooling with Dragonfly Nydus (`nydus-image` + `nydusd`)
using `--blob-inline-meta --features blob-toc` so each snapshot/overlay remains a
single immutable S3 object compatible with sparse `blob-cache.py` Range proxying.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import ctypes
import ctypes.util
import hashlib
import http.client
import json
import os
import re
import shutil
import signal
import socket
import socketserver
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Optional

THROWAWAY_DIRS = (
    "tmp",
    "var/tmp",
    "var/cache/apt/archives/partial",
    "var/lib/apt/lists",
    "var/log/journal",
)

THROWAWAY_TAR_EXCLUDES = (
    "--exclude=./tmp/*",
    "--exclude=./var/tmp/*",
    "--exclude=./var/cache/apt/archives/*.deb",
    "--exclude=./var/cache/apt/archives/partial/*",
    "--exclude=./var/lib/apt/lists/*",
    "--exclude=./var/log/journal/*",
)

# Exclude per-pod / per-mount xattrs that are invalid across pods or carry binary values
# containing byte 0x0a (\n), which breaks nydus-image's tar-rs PAX extension parser
# (`malformed pax extension`). Notably, overlayfs `uuid=on` sets binary `trusted.overlay.origin`
# on every copied-up inode. `trusted.overlay.opaque` ("y") is preserved.
NYDUS_TAR_XATTR_EXCLUDES = (
    "--xattrs-exclude=security.selinux",
    "--xattrs-exclude=trusted.overlay.origin",
    "--xattrs-exclude=trusted.overlay.impure",
    "--xattrs-exclude=trusted.overlay.nlink",
    "--xattrs-exclude=trusted.overlay.upper",
    "--xattrs-exclude=system.posix_acl_access",
    "--xattrs-exclude=system.posix_acl_default",
)

MAX_TOC_BYTES = 65536
MAX_TOC_ENTRY_COMPRESSED = 64 * 1024 * 1024
MAX_TOC_ENTRY_UNCOMPRESSED = 256 * 1024 * 1024
DEFAULT_TOC_HINT_BYTES = 262144
DEFAULT_CHUNK_SIZE = 131072
DEFAULT_BATCH_SIZE = 131072
SMALL_FILE_PACK_BYTES = 65536
_THROWAWAY_PRUNE_DIRS = frozenset(THROWAWAY_DIRS)

TOC_FLAG_NONE = 0x1
TOC_FLAG_ZSTD = 0x2
TOC_FLAG_LZ4_BLOCK = 0x4

_PFX_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._@+-]+$")
_VALID_URL_SCHEMES = ("http", "https")
_PART_RE = re.compile(r"^[A-Za-z0-9._-]+$")


class NeedMoreTailError(ValueError):
    """Raised when the fetched EOF tail does not cover the full rafs.blob.toc table."""

    def __init__(self, needed_bytes: int, total_size: int) -> None:
        super().__init__(f"need at least {needed_bytes} tail bytes (total={total_size})")
        self.needed_bytes = needed_bytes
        self.total_size = total_size


def find_nydus_bin(name: str, explicit: Optional[str] = None) -> str:
    """Locate `nydusd` or `nydus-image` binary cleanly."""
    if name not in ("nydusd", "nydus-image"):
        raise ValueError(f"unsupported nydus binary name: {name}")
    env_key = "SBX_NYDUSD_BIN" if name == "nydusd" else "SBX_NYDUS_IMAGE_BIN"
    candidates: list[str] = []
    if explicit:
        candidates.append(explicit)
    env_val = os.environ.get(env_key, "").strip()
    if env_val:
        candidates.append(env_val)
    here = os.path.dirname(os.path.abspath(__file__))
    for d in (
        os.environ.get("SBX_RUNTIME_DIR", "").strip(),
        os.environ.get("SBX_RUN_DIR", "").strip(),
        here,
        "/usr/local/bin",
        "/usr/bin",
    ):
        if d:
            candidates.append(os.path.join(d, name))
    which_hit = shutil.which(name)
    if which_hit:
        candidates.append(which_hit)

    for cand in candidates:
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    raise FileNotFoundError(
        f"{name} binary not found (set {env_key} or install /usr/local/bin/{name})"
    )


def normalize_prefix(raw: str) -> str:
    """Validate and normalize an Option (A) archive subpath prefix (e.g. `work/repo`)."""
    if not raw:
        return ""
    if "\x00" in raw:
        raise ValueError("prefix must not contain NUL bytes")
    stripped = raw.strip("/")
    if not stripped or stripped == ".":
        return ""
    parts = stripped.split("/")
    for seg in parts:
        if not seg or seg in (".", "..") or not _PFX_SEGMENT_RE.match(seg):
            raise ValueError(f"unsafe prefix segment: {seg!r}")
    return "/".join(parts)


def _escape_sed_repl(text: str, delim: str = ",") -> str:
    return text.replace("\\", "\\\\").replace("&", "\\&").replace(delim, "\\" + delim)


def _validate_http_url(url: str, label: str = "url") -> str:
    u = str(url or "").strip()
    parsed = urllib.parse.urlsplit(u)
    if parsed.scheme not in _VALID_URL_SCHEMES or not parsed.netloc:
        raise ValueError(f"invalid {label}: {url!r}")
    return u


def _verify_tar_header_checksum(hdr512: bytes) -> None:
    if len(hdr512) != 512:
        raise ValueError("tar trailer must be exactly 512 bytes")
    if hdr512 == b"\x00" * 512:
        raise ValueError("unexpected zero tar trailer")
    raw_chk = hdr512[148:156].split(b"\x00", 1)[0].strip()
    if not raw_chk:
        raise ValueError("missing tar trailer checksum")
    try:
        expected = int(raw_chk, 8)
    except ValueError as exc:
        raise ValueError("invalid octal tar trailer checksum") from exc
    actual = sum(hdr512[:148]) + (8 * 32) + sum(hdr512[156:])
    if actual != expected:
        raise ValueError(f"tar trailer checksum mismatch ({actual} != {expected})")


def _parse_tar_size(field: bytes) -> int:
    raw = field.split(b"\x00", 1)[0].strip()
    if not raw:
        return 0
    if field[0] & 0x80:
        val = int.from_bytes(field[:12], "big") & ((1 << 95) - 1)
        return val
    return int(raw, 8)


def parse_nydus_toc_tail(tail_bytes: bytes, total_size: int) -> dict[str, Any]:
    """Parse Nydus `--blob-inline-meta` EOF tar trailer / `rafs.blob.toc`."""
    if total_size < 512:
        raise ValueError(f"nydus blob too small: {total_size} bytes")
    if len(tail_bytes) < 512:
        raise NeedMoreTailError(512, total_size)

    hdr = tail_bytes[-512:]
    _verify_tar_header_checksum(hdr)
    tflag = hdr[156:157]
    if tflag not in (b"0", b"\x00"):
        raise ValueError(f"unexpected Nydus trailer typeflag: {tflag!r}")
    try:
        hdr_name = hdr[:100].split(b"\x00", 1)[0].decode("ascii", "strict")
    except UnicodeDecodeError as exc:
        raise ValueError("non-ASCII Nydus trailer name") from exc
    entry_sz = _parse_tar_size(hdr[124:136])

    entries: dict[str, dict[str, Any]] = {}
    if hdr_name == "rafs.blob.toc":
        if entry_sz <= 0 or entry_sz > MAX_TOC_BYTES or entry_sz % 128 != 0:
            raise ValueError(f"invalid rafs.blob.toc size: {entry_sz}")
        if entry_sz + 512 > total_size:
            raise ValueError(f"rafs.blob.toc exceeds blob size ({entry_sz + 512} > {total_size})")
        if len(tail_bytes) < entry_sz + 512:
            raise NeedMoreTailError(entry_sz + 512, total_size)
        toc_data = tail_bytes[-(entry_sz + 512) : -512]
        data_limit = total_size - entry_sz - 512
        seen_names: set[str] = set()
        for off in range(0, entry_sz, 128):
            ent = toc_data[off : off + 128]
            flags, _res1, name_b, dig, coff, csz, usz = struct.unpack("<II16s32sQQQ", ent[:80])
            comp_bits = flags & 0xF
            if comp_bits not in (TOC_FLAG_NONE, TOC_FLAG_ZSTD, TOC_FLAG_LZ4_BLOCK):
                raise ValueError(f"unsupported Nydus TOC entry compressor flags: {flags:#x}")
            try:
                ename = name_b.rstrip(b"\x00").decode("ascii", "strict")
            except UnicodeDecodeError as exc:
                raise ValueError("invalid Nydus TOC entry name encoding") from exc
            if not ename or "\x00" in ename or ename in seen_names:
                raise ValueError(f"invalid or duplicate Nydus TOC entry name: {ename!r}")
            seen_names.add(ename)
            if coff > data_limit or csz > data_limit - coff:
                raise ValueError(
                    f"Nydus TOC entry {ename!r} out of bounds: coff={coff} csz={csz} limit={data_limit}"
                )
            if ename != "image.blob":
                if csz > MAX_TOC_ENTRY_COMPRESSED or usz > MAX_TOC_ENTRY_UNCOMPRESSED:
                    raise ValueError(
                        f"Nydus metadata TOC entry {ename!r} too large: csz={csz} usz={usz}"
                    )
            entries[ename] = {
                "name": ename,
                "flags": flags,
                "compressor": (
                    "zstd"
                    if comp_bits == TOC_FLAG_ZSTD
                    else ("lz4_block" if comp_bits == TOC_FLAG_LZ4_BLOCK else "none")
                ),
                "digestHex": dig.hex(),
                "compressedOffset": coff,
                "compressedSize": csz,
                "uncompressedSize": usz,
            }
        if "image.boot" not in entries:
            raise ValueError("Nydus rafs.blob.toc missing image.boot entry")
    elif hdr_name == "image.boot":
        if entry_sz <= 0 or entry_sz > MAX_TOC_ENTRY_COMPRESSED:
            raise ValueError(f"invalid raw image.boot size: {entry_sz}")
        if entry_sz + 512 > total_size:
            raise ValueError(f"raw image.boot exceeds blob size ({entry_sz + 512} > {total_size})")
        coff = total_size - 512 - entry_sz
        entries["image.boot"] = {
            "name": "image.boot",
            "flags": TOC_FLAG_NONE,
            "compressor": "none",
            "digestHex": "",
            "compressedOffset": coff,
            "compressedSize": entry_sz,
            "uncompressedSize": entry_sz,
        }
    else:
        raise ValueError(f"unsupported Nydus EOF trailer: {hdr_name!r}")

    meta_offsets = [v["compressedOffset"] for k, v in entries.items() if k != "image.blob"]
    meta_start = min(meta_offsets)
    toc_size_bytes = total_size - meta_start
    boot_ent = entries["image.boot"]
    blob_ent = entries.get("image.blob", {})
    return {
        "format": "nydus",
        "trailer": hdr_name,
        "sizeBytes": total_size,
        "metaStartOffset": meta_start,
        "tocSizeBytes": toc_size_bytes,
        "bootCompressedBytes": boot_ent["compressedSize"],
        "bootUncompressedBytes": boot_ent["uncompressedSize"],
        "blobDataBytes": int(blob_ent.get("uncompressedSize") or 0),
        "entries": entries,
    }


_LIBZSTD_LOCK = threading.Lock()
_LIBZSTD: Any = False


def _get_libzstd() -> Any:
    global _LIBZSTD
    if _LIBZSTD is not False:
        return _LIBZSTD
    with _LIBZSTD_LOCK:
        if _LIBZSTD is not False:
            return _LIBZSTD
        lib = None
        for cand in ("libzstd.so.1", ctypes.util.find_library("zstd")):
            if not cand:
                continue
            try:
                loaded = ctypes.CDLL(cand)
                loaded.ZSTD_decompress.argtypes = [
                    ctypes.c_void_p,
                    ctypes.c_size_t,
                    ctypes.c_void_p,
                    ctypes.c_size_t,
                ]
                loaded.ZSTD_decompress.restype = ctypes.c_size_t
                loaded.ZSTD_isError.argtypes = [ctypes.c_size_t]
                loaded.ZSTD_isError.restype = ctypes.c_uint
                lib = loaded
                break
            except OSError:
                continue
        _LIBZSTD = lib
        return lib


def _decompress_zstd(data: bytes, expected_len: int) -> bytes:
    if expected_len > 0:
        zstd_lib = _get_libzstd()
        if zstd_lib is not None:
            out_buf = ctypes.create_string_buffer(expected_len)
            rc = zstd_lib.ZSTD_decompress(out_buf, expected_len, data, len(data))
            if zstd_lib.ZSTD_isError(rc):
                raise ValueError(f"zstd decompress failed (libzstd rc={int(rc)})")
            if int(rc) != expected_len:
                raise ValueError(f"zstd output size mismatch: expected {expected_len}, got {int(rc)}")
            return out_buf.raw
    proc = subprocess.run(["zstd", "-d", "-q", "-c"], input=data, capture_output=True)
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", "replace").strip()
        raise ValueError(f"zstd decompress failed: {err}")
    out = proc.stdout
    if expected_len > 0 and len(out) != expected_len:
        raise ValueError(f"zstd output size mismatch: expected {expected_len}, got {len(out)}")
    return out


def _decompress_lz4_block(data: bytes, expected_len: int) -> bytes:
    """Decode raw LZ4 block bytes (used by RAFS TOC entries with TOC_FLAG_LZ4_BLOCK)."""
    out = bytearray()
    n = len(data)
    pos = 0
    while pos < n:
        token = data[pos]
        pos += 1
        lit_len = token >> 4
        if lit_len == 15:
            while pos < n:
                ext = data[pos]
                pos += 1
                lit_len += ext
                if ext != 255:
                    break
        if pos + lit_len > n:
            raise ValueError("lz4_block truncated literal")
        if lit_len:
            out.extend(data[pos : pos + lit_len])
            pos += lit_len
        if pos >= n:
            break
        if pos + 2 > n:
            raise ValueError("lz4_block missing match offset")
        offset = data[pos] | (data[pos + 1] << 8)
        pos += 2
        if offset == 0 or offset > len(out):
            raise ValueError(f"lz4_block invalid match offset {offset} (out={len(out)})")
        match_len = token & 0x0F
        if match_len == 15:
            while pos < n:
                ext = data[pos]
                pos += 1
                match_len += ext
                if ext != 255:
                    break
        match_len += 4
        if offset >= match_len:
            start = len(out) - offset
            out.extend(out[start : start + match_len])
        else:
            for _ in range(match_len):
                out.append(out[-offset])
    res = bytes(out)
    if expected_len > 0 and len(res) != expected_len:
        raise ValueError(f"lz4_block output size mismatch: expected {expected_len}, got {len(res)}")
    return res


def extract_blob_meta_from_tail(
    tail_bytes: bytes,
    tail_start: int,
    toc_info: dict[str, Any],
) -> Optional[bytes]:
    """Extract and validate `<part>.blob.meta` bytes directly from the 1-RTT EOF suffix tail."""
    entries = toc_info.get("entries") or {}
    bm_ent = entries.get("blob.meta")
    bh_ent = entries.get("blob.meta.header")
    if not isinstance(bm_ent, dict) or not isinstance(bh_ent, dict):
        return None
    parts: list[bytes] = []
    for label, ent in (("blob.meta", bm_ent), ("blob.meta.header", bh_ent)):
        coff = int(ent["compressedOffset"])
        csz = int(ent["compressedSize"])
        usz = int(ent["uncompressedSize"])
        if coff < tail_start:
            return None
        rel_off = coff - tail_start
        if rel_off + csz > len(tail_bytes):
            return None
        raw_slice = tail_bytes[rel_off : rel_off + csz]
        flags = int(ent["flags"]) & 0xF
        if flags == TOC_FLAG_ZSTD:
            dec = _decompress_zstd(raw_slice, usz)
        elif flags == TOC_FLAG_LZ4_BLOCK:
            dec = _decompress_lz4_block(raw_slice, usz)
        elif flags == TOC_FLAG_NONE:
            dec = raw_slice
            if usz > 0 and len(dec) != usz:
                raise ValueError(f"uncompressed {label} size mismatch: {len(dec)} != {usz}")
        else:
            return None
        dig_hex = str(ent.get("digestHex") or "")
        if dig_hex and dig_hex != ("00" * 32):
            actual_hex = hashlib.sha256(dec).hexdigest()
            if actual_hex != dig_hex:
                raise ValueError(f"{label} SHA-256 mismatch ({actual_hex} != {dig_hex})")
        parts.append(dec)
    bm_data, bh_data = parts
    pad_len = (4096 - (len(bm_data) % 4096)) % 4096
    return bm_data + (b"\x00" * pad_len) + bh_data


def extract_boot_from_tail(
    tail_bytes: bytes,
    tail_start: int,
    total_size: int,
    toc_info: Optional[dict[str, Any]] = None,
) -> tuple[bytes, dict[str, Any]]:
    """Extract and digest-verify `image.boot` from `tail_bytes` starting at `tail_start`."""
    info = toc_info or parse_nydus_toc_tail(tail_bytes, total_size)
    boot_ent = info["entries"]["image.boot"]
    coff = int(boot_ent["compressedOffset"])
    csz = int(boot_ent["compressedSize"])
    usz = int(boot_ent["uncompressedSize"])
    if coff < tail_start:
        raise NeedMoreTailError(total_size - coff, total_size)
    rel_off = coff - tail_start
    if rel_off + csz > len(tail_bytes):
        raise ValueError("truncated image.boot slice in tail buffer")
    comp_slice = tail_bytes[rel_off : rel_off + csz]
    flags = int(boot_ent["flags"]) & 0xF
    if flags == TOC_FLAG_ZSTD:
        boot_data = _decompress_zstd(comp_slice, usz)
    elif flags == TOC_FLAG_LZ4_BLOCK:
        boot_data = _decompress_lz4_block(comp_slice, usz)
    elif flags == TOC_FLAG_NONE:
        boot_data = comp_slice
        if usz > 0 and len(boot_data) != usz:
            raise ValueError(f"uncompressed image.boot size mismatch: {len(boot_data)} != {usz}")
    else:
        raise ValueError(f"unsupported image.boot compressor flags: {flags:#x}")

    dig_hex = str(boot_ent.get("digestHex") or "")
    if dig_hex and dig_hex != ("00" * 32):
        actual_hex = hashlib.sha256(boot_data).hexdigest()
        if actual_hex != dig_hex:
            raise ValueError(f"image.boot SHA-256 mismatch ({actual_hex} != {dig_hex})")
    return boot_data, info


def _ssl_context() -> ssl.SSLContext:
    ca_file = "/etc/ssl/certs/ca-certificates.crt"
    if os.path.isfile(ca_file):
        return ssl.create_default_context(cafile=ca_file)
    return ssl.create_default_context()


class _NoDelayHTTPConnection(http.client.HTTPConnection):
    def connect(self) -> None:
        super().connect()
        if self.sock is not None:
            self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)


class _NoDelayHTTPSConnection(http.client.HTTPSConnection):
    def connect(self) -> None:
        super().connect()
        if self.sock is not None:
            self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)


class _ConnPool:
    """Thread-local keep-alive HTTP/HTTPS connection pool."""

    def __init__(self) -> None:
        self._local = threading.local()
        self._ssl_ctx = _ssl_context()

    def _map(self) -> dict[tuple[str, str, int], http.client.HTTPConnection]:
        m = getattr(self._local, "conns", None)
        if m is None:
            m = {}
            self._local.conns = m
        return m

    def get(self, scheme: str, host: str, port: int, timeout: float) -> http.client.HTTPConnection:
        key = (scheme, host, port)
        conns = self._map()
        conn = conns.get(key)
        if conn is not None:
            conn.timeout = timeout
            if conn.sock is not None:
                try:
                    conn.sock.settimeout(timeout)
                except OSError:
                    pass
            return conn
        if scheme == "https":
            conn = _NoDelayHTTPSConnection(host, port=port, timeout=timeout, context=self._ssl_ctx)
        else:
            conn = _NoDelayHTTPConnection(host, port=port, timeout=timeout)
        conns[key] = conn
        return conn

    def drop(self, scheme: str, host: str, port: int) -> None:
        conn = self._map().pop((scheme, host, port), None)
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


_HTTP_POOL = _ConnPool()


def _parse_url_endpoint(url: str) -> tuple[str, str, int, str]:
    parsed = urllib.parse.urlsplit(_validate_http_url(url))
    scheme = parsed.scheme
    host = parsed.hostname or ""
    if not host:
        raise ValueError(f"missing hostname in URL: {url!r}")
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    return scheme, host, port, path


def parse_content_range(hdr_val: str) -> tuple[int, int, Optional[int]]:
    """Parse `Content-Range: bytes S-E/TOTAL` (or `*`)."""
    m = re.match(r"^\s*bytes\s+(\d+)-(\d+)/(\d+|\*)\s*$", hdr_val or "", re.IGNORECASE)
    if not m:
        raise ValueError(f"invalid Content-Range header: {hdr_val!r}")
    start = int(m.group(1))
    end = int(m.group(2))
    total = None if m.group(3) == "*" else int(m.group(3))
    if end < start or (total is not None and end >= total):
        raise ValueError(f"out-of-bounds Content-Range: {hdr_val!r}")
    return start, end, total


def http_request(
    method: str,
    url: str,
    *,
    headers: Optional[dict[str, str]] = None,
    timeout: float = 20.0,
    max_body_bytes: int = MAX_TOC_ENTRY_UNCOMPRESSED,
) -> tuple[int, dict[str, str], bytes]:
    """Perform an HTTP/1.1 request over the keep-alive pool with 1 stale-socket retry."""
    scheme, host, port, req_path = _parse_url_endpoint(url)
    req_hdrs = {"Accept-Encoding": "identity"}
    if headers:
        req_hdrs.update(headers)

    last_exc: Optional[Exception] = None
    for attempt in range(2):
        conn = _HTTP_POOL.get(scheme, host, port, timeout)
        try:
            conn.request(method, req_path, headers=req_hdrs)
            resp = conn.getresponse()
            cl_hdr = resp.getheader("Content-Length")
            if cl_hdr is not None and cl_hdr.strip().isdigit():
                cl_int = int(cl_hdr.strip())
                if cl_int > max_body_bytes:
                    _HTTP_POOL.drop(scheme, host, port)
                    raise ValueError(f"HTTP response exceeds cap ({cl_int} > {max_body_bytes})")
            chunks: list[bytes] = []
            seen = 0
            if method != "HEAD":
                while True:
                    piece = resp.read(262144)
                    if not piece:
                        break
                    seen += len(piece)
                    if seen > max_body_bytes:
                        _HTTP_POOL.drop(scheme, host, port)
                        raise ValueError(f"HTTP response body exceeded cap ({max_body_bytes})")
                    chunks.append(piece)
            else:
                resp.read()
            body = b"".join(chunks) if chunks else b""
            resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
            if resp.will_close or resp_hdrs.get("connection", "").lower() == "close":
                _HTTP_POOL.drop(scheme, host, port)
            return resp.status, resp_hdrs, body
        except (http.client.RemoteDisconnected, ConnectionResetError, BrokenPipeError, TimeoutError, OSError) as exc:
            _HTTP_POOL.drop(scheme, host, port)
            last_exc = exc
            if attempt == 0:
                continue
            raise
    assert last_exc is not None
    raise last_exc


def refresh_presigned_urls(
    refresh_url: str,
    refresh_token_file: str,
    *,
    prefer_pull_through: bool = True,
    timeout: float = 15.0,
) -> tuple[str, str]:
    """Fetch fresh primary + fallback URLs from sidecar `/presign/restore` using bearer token."""
    _validate_http_url(refresh_url, "refresh_url")
    if not refresh_token_file or not os.path.isfile(refresh_token_file):
        raise ValueError(f"refresh token file missing: {refresh_token_file!r}")
    token = open(refresh_token_file, "r", encoding="utf-8").read().strip()
    if not token:
        raise ValueError("empty refresh token file")
    status, _hdrs, body = http_request(
        "GET",
        refresh_url,
        headers={"X-Sbx-Snapshot-Token": token},
        timeout=timeout,
        max_body_bytes=1024 * 1024,
    )
    if status != 200:
        raise RuntimeError(f"refresh URL returned HTTP {status}")
    payload = json.loads(body.decode("utf-8"))
    if not isinstance(payload, dict):
        raise RuntimeError("refresh URL did not return JSON object")
    pt_url = str(payload.get("pullThroughUrl") or "").strip()
    cache_url = str(payload.get("cacheUrl") or "").strip()
    direct_url = str(payload.get("url") or "").strip()
    s3_url = str(payload.get("s3Url") or "").strip()
    fb_url = str(payload.get("fallbackUrl") or "").strip()

    if prefer_pull_through and pt_url:
        primary = pt_url
    else:
        primary = cache_url or pt_url or direct_url or s3_url
    if not primary:
        raise RuntimeError("refresh response did not contain any URL")
    _validate_http_url(primary, "refreshed primary URL")
    fallback = fb_url or (s3_url if s3_url and s3_url != primary else "")
    if fallback:
        _validate_http_url(fallback, "refreshed fallback URL")
    return primary, fallback


def _drain_pipe(stream: Any, limit: int = 65536) -> tuple[threading.Thread, list[bytes]]:
    chunks: list[bytes] = []

    def _reader() -> None:
        total = 0
        head_limit = limit // 4
        tail_buf = bytearray()
        truncated = False
        try:
            while True:
                data = stream.read(16384)
                if not data:
                    break
                if not truncated:
                    if total + len(data) <= limit:
                        chunks.append(data)
                        total += len(data)
                    else:
                        rem_head = max(0, head_limit - total)
                        if rem_head > 0:
                            chunks.append(data[:rem_head])
                        tail_buf.extend(data[rem_head:])
                        truncated = True
                else:
                    tail_buf.extend(data)
                    max_tail = max(1024, limit - head_limit - 32)
                    if len(tail_buf) > max_tail:
                        del tail_buf[: len(tail_buf) - max_tail]
        finally:
            try:
                stream.close()
            except Exception:
                pass
        if truncated:
            head_joined = b"".join(chunks)[:head_limit]
            chunks[:] = [head_joined, b"\n...[stderr truncated]...\n", bytes(tail_buf)]

    t = threading.Thread(target=_reader, daemon=True)
    t.start()
    return t, chunks


def _nydusd_subprocess_env() -> dict[str, str]:
    """Skip loading system TLS CAs in `nydusd` since it only talks to loopback HTTP proxy."""
    env = os.environ.copy()
    env["SSL_CERT_FILE"] = "/dev/null"
    env["SSL_CERT_DIR"] = "/nonexistent"
    return env


def _build_tiered_tar_filelist(src_real: str, exclude_throwaway: bool) -> list[str]:
    """Order tar entries: dirs/symlinks/specials -> small files (<=64 KiB) -> large files."""
    meta_entries: list[str] = ["."]
    small_files: list[str] = []
    large_files: list[str] = []

    for root, dnames, fnames in os.walk(src_real, topdown=True, followlinks=False):
        dnames.sort()
        fnames.sort()
        rel_root = os.path.relpath(root, src_real)
        if rel_root != ".":
            meta_entries.append("./" + rel_root)

        kept_dnames: list[str] = []
        for dn in dnames:
            full_d = os.path.join(root, dn)
            rel_d = dn if rel_root == "." else f"{rel_root}/{dn}"
            try:
                st_d = os.lstat(full_d)
            except FileNotFoundError:
                continue
            # Symlinks to directories appear in `dnames` under followlinks=False and must be emitted directly.
            if stat.S_ISLNK(st_d.st_mode) or not stat.S_ISDIR(st_d.st_mode):
                meta_entries.append("./" + rel_d)
                continue
            if exclude_throwaway and rel_d in _THROWAWAY_PRUNE_DIRS:
                meta_entries.append("./" + rel_d)
                continue
            kept_dnames.append(dn)
        dnames[:] = kept_dnames

        for fn in fnames:
            full = os.path.join(root, fn)
            rel_no_dot = fn if rel_root == "." else f"{rel_root}/{fn}"
            if exclude_throwaway and rel_root == "var/cache/apt/archives" and fn.endswith(".deb"):
                continue
            rel = "./" + rel_no_dot
            try:
                st = os.lstat(full)
            except FileNotFoundError:
                continue
            if stat.S_ISREG(st.st_mode):
                if st.st_size <= SMALL_FILE_PACK_BYTES:
                    small_files.append(rel)
                else:
                    large_files.append(rel)
            elif stat.S_ISSOCK(st.st_mode):
                # UNIX domain sockets cannot be packed into RAFS/tar archives cleanly.
                continue
            else:
                meta_entries.append(rel)

    small_files.sort()
    large_files.sort()
    return meta_entries + small_files + large_files


def _one_line(text: str, limit: int = 360) -> str:
    joined = " | ".join(line.strip() for line in text.replace("\r", "\n").split("\n") if line.strip())
    if len(joined) > limit:
        return joined[: max(0, limit - 3)] + "..."
    return joined


def _find_newline_xattr_names(src_real: str, rel_paths: list[str]) -> list[str]:
    bad_names: set[str] = set()
    for rel in rel_paths:
        full = src_real if rel == "." else os.path.join(src_real, rel.removeprefix("./"))
        try:
            names = os.listxattr(full, follow_symlinks=False)
        except (OSError, AttributeError):
            continue
        for raw_name in names:
            name = raw_name.decode("utf-8", "replace") if isinstance(raw_name, bytes) else raw_name
            if name == "trusted.overlay.opaque":
                continue
            try:
                val = os.getxattr(full, raw_name, follow_symlinks=False)
            except OSError:
                continue
            if b"\n" in val:
                bad_names.add(name)
    return sorted(bad_names)


def cmd_pack(args: argparse.Namespace) -> int:
    src_real = os.path.realpath(args.src)
    if not os.path.isdir(src_real):
        raise ValueError(f"--src is not an existing directory: {args.src!r}")
    out_path = os.path.abspath(args.output)
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    prefix = normalize_prefix(args.prefix or "")
    ni_bin = find_nydus_bin("nydus-image", args.nydus_image)

    chunk_hex = hex(int(args.chunk_size))
    batch_hex = hex(int(args.batch_size))
    compressor = str(getattr(args, "compressor", None) or "lz4_block")

    tmp_dir = tempfile.mkdtemp(prefix="sbx-nydus-pack-", dir=os.path.dirname(out_path) or None)
    tmp_out = os.path.join(tmp_dir, "out.nydus")
    t0 = time.monotonic()
    try:
        common_ni = [
            ni_bin,
            "create",
            "-t",
            "tar-rafs",
            "--fs-version",
            "6",
            "--compressor",
            compressor,
            "--chunk-size",
            chunk_hex,
            "--batch-size",
            batch_hex,
            "--blob-inline-meta",
            "--features",
            "blob-toc",
            "--whiteout-spec",
            "none",
            "--log-level",
            "warn",
            "-b",
            tmp_out,
        ]
        fifo_path = os.path.join(tmp_dir, "src.tar")
        flist_path = os.path.join(tmp_dir, "src.files.nul")
        extra_xattr_excludes: list[str] = []

        for attempt in range(2):
            for stale_path in (tmp_out, fifo_path, flist_path):
                try:
                    os.unlink(stale_path)
                except FileNotFoundError:
                    pass
            os.mkfifo(fifo_path, 0o600)
            ordered_paths = _build_tiered_tar_filelist(src_real, args.exclude_throwaway)
            with open(flist_path, "wb") as ff:
                ff.write(b"\x00".join(p.encode("utf-8") for p in ordered_paths) + b"\x00")
            # Always stream via tar-rafs with NYDUS_TAR_XATTR_EXCLUDES so pod SELinux
            # and per-mount binary xattrs (containing 0x0a) never break RAFS metadata,
            # while preserving trusted.overlay.opaque.
            tar_cmd = [
                "tar",
                "--format=pax",
                "--xattrs",
                "--xattrs-include=*",
                *NYDUS_TAR_XATTR_EXCLUDES,
                *extra_xattr_excludes,
                "--numeric-owner",
                "--no-recursion",
            ]
            if args.live:
                tar_cmd.extend(["--ignore-failed-read", "--warning=no-file-changed", "--warning=no-file-removed"])
            if args.exclude_throwaway:
                tar_cmd.extend(THROWAWAY_TAR_EXCLUDES)
            if prefix:
                esc_pfx = _escape_sed_repl(prefix, ",")
                tar_cmd.extend(["--transform", f"s,^\\./,{esc_pfx}/,S"])
            tar_cmd.extend(["-C", src_real, "--null", "-T", flist_path, "-cf", fifo_path])

            ni_proc = subprocess.Popen(
                [*common_ni, fifo_path],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            tar_proc = subprocess.Popen(tar_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            t_ni_o, b_ni_o = _drain_pipe(ni_proc.stdout)
            t_ni_e, b_ni_e = _drain_pipe(ni_proc.stderr)
            t_tar_o, b_tar_o = _drain_pipe(tar_proc.stdout)
            t_tar_e, b_tar_e = _drain_pipe(tar_proc.stderr)

            # Monitor both processes so early failure in either never deadlocks the FIFO.
            allowed_tar_rc = (0, 1) if args.live else (0,)
            while ni_proc.poll() is None or tar_proc.poll() is None:
                ni_rc = ni_proc.poll()
                tar_rc = tar_proc.poll()
                if tar_rc is not None and ni_rc is None and tar_rc not in allowed_tar_rc:
                    try:
                        ni_proc.terminate()
                    except OSError:
                        pass
                    break
                if ni_rc is not None and tar_rc is None:
                    try:
                        tar_proc.wait(timeout=0.5)
                    except subprocess.TimeoutExpired:
                        try:
                            tar_proc.terminate()
                        except OSError:
                            pass
                    break
                time.sleep(0.01)

            for p in (ni_proc, tar_proc):
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
            for t in (t_ni_o, t_ni_e, t_tar_o, t_tar_e):
                t.join(timeout=2)

            ni_out = b"".join(b_ni_o).decode("utf-8", "replace")
            ni_err = b"".join(b_ni_e).decode("utf-8", "replace")
            tar_out = b"".join(b_tar_o).decode("utf-8", "replace")
            tar_err = b"".join(b_tar_e).decode("utf-8", "replace")
            if ni_proc.returncode != 0:
                if attempt == 0 and "malformed pax extension" in (ni_err + ni_out).lower():
                    bad = [
                        n
                        for n in _find_newline_xattr_names(src_real, ordered_paths)
                        if f"--xattrs-exclude={n}" not in extra_xattr_excludes
                    ]
                    extra_xattr_excludes.extend(f"--xattrs-exclude={n}" for n in bad)
                    sys.stderr.write(
                        f"sbx: nydus pack retrying after malformed pax extension (excluding {bad or ['transient']})\n"
                    )
                    continue
                ni_msg = _one_line(ni_err or ni_out, 320)
                tar_msg = _one_line(tar_err, 200)
                raise RuntimeError(
                    f"nydus-image tar-rafs failed ({ni_proc.returncode}): {ni_msg} | tar: {tar_msg}"
                )
            if tar_proc.returncode not in allowed_tar_rc:
                raise RuntimeError(
                    f"tar stream failed ({tar_proc.returncode}): {_one_line(f'{tar_err} {tar_out}', 360)}"
                )
            break

        file_size = os.path.getsize(tmp_out)
        tail_read = min(file_size, 512 + MAX_TOC_BYTES)
        with open(tmp_out, "rb") as f:
            f.seek(file_size - tail_read)
            tail = f.read(tail_read)
        toc = parse_nydus_toc_tail(tail, file_size)
        os.replace(tmp_out, out_path)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    meta = {
        "format": "nydus",
        "compressor": compressor,
        "sizeBytes": toc["sizeBytes"],
        "tocSizeBytes": toc["tocSizeBytes"],
        "tocFetchHintBytes": toc["tocSizeBytes"] + 4096,
        "bootCompressedBytes": toc["bootCompressedBytes"],
        "bootUncompressedBytes": toc["bootUncompressedBytes"],
        "blobDataBytes": toc["blobDataBytes"],
        "packMs": elapsed_ms,
    }
    if args.meta_out:
        os.makedirs(os.path.dirname(os.path.abspath(args.meta_out)) or ".", exist_ok=True)
        with open(args.meta_out, "w", encoding="utf-8") as mf:
            json.dump(meta, mf, separators=(",", ":"))
    sys.stderr.write(
        f"sbx-timing: phase=nydus_pack size={meta['sizeBytes']} toc={meta['tocSizeBytes']} "
        f"boot={meta['bootUncompressedBytes']} prefix={prefix or '/'} ms={elapsed_ms}\n"
    )
    print(json.dumps(meta, separators=(",", ":")))
    return 0


def _read_config_fd_or_args(args: argparse.Namespace) -> dict[str, Any]:
    cfg: dict[str, Any] = {}
    if getattr(args, "config_fd", None) is not None and args.config_fd >= 0:
        with os.fdopen(args.config_fd, "r", encoding="utf-8", closefd=False) as cf:
            raw = cf.read()
        stripped = raw.strip()
        if stripped.startswith("{"):
            parsed = json.loads(stripped)
            if not isinstance(parsed, dict):
                raise ValueError("config JSON must be an object")
            cfg.update(parsed)
        else:
            for line in raw.splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                cfg[k.strip()] = v.strip()
    elif getattr(args, "config_file", None):
        raw = open(args.config_file, "r", encoding="utf-8").read()
        stripped = raw.strip()
        if stripped.startswith("{"):
            parsed = json.loads(stripped)
            if not isinstance(parsed, dict):
                raise ValueError("config JSON must be an object")
            cfg.update(parsed)
        else:
            for line in raw.splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                cfg[k.strip()] = v.strip()

    for attr, key in (
        ("url", "url"),
        ("fallback_url", "fallback_url"),
        ("refresh_url", "refresh_url"),
        ("refresh_token_file", "refresh_token_file"),
        ("local_file", "local_file"),
        ("toc_hint", "toc_hint"),
    ):
        val = getattr(args, attr, None)
        if val not in (None, "", 0):
            cfg[key] = val
    return cfg


def _is_auth_refresh_response(status: int, body: bytes) -> bool:
    if status in (401, 403):
        return True
    if status == 502 and body:
        return any(tok in body for tok in (b"HTTP 403", b"HTTP 401", b"ExpiredToken"))
    return False


def _fetch_tail_with_failover(
    cfg: dict[str, Any],
    *,
    range_spec: str,
    timeout: float = 20.0,
) -> tuple[int, dict[str, str], bytes, str, str]:
    primary = str(cfg.get("url") or "").strip()
    fallback = str(cfg.get("fallback_url") or "").strip()
    refresh_url = str(cfg.get("refresh_url") or "").strip()
    refresh_tok = str(cfg.get("refresh_token_file") or "").strip()
    if not primary and not fallback:
        raise ValueError("extract-boot requires --url / config url or --local-file")

    urls_to_try: list[tuple[str, bool]] = []
    if primary:
        urls_to_try.append((_validate_http_url(primary, "primary url"), True))
    if fallback and fallback != primary:
        urls_to_try.append((_validate_http_url(fallback, "fallback url"), False))

    last_err: Optional[Exception] = None
    for target_url, can_refresh in urls_to_try:
        for refresh_attempt in range(2):
            try:
                status, hdrs, body = http_request(
                    "GET",
                    target_url,
                    headers={"Range": range_spec},
                    timeout=timeout,
                    max_body_bytes=MAX_TOC_ENTRY_COMPRESSED + MAX_TOC_BYTES + 8192,
                )
                if _is_auth_refresh_response(status, body) and refresh_attempt == 0 and refresh_url and refresh_tok:
                    new_p, new_f = refresh_presigned_urls(refresh_url, refresh_tok)
                    cfg["url"] = new_p
                    if new_f:
                        cfg["fallback_url"] = new_f
                    target_url = new_p if can_refresh or not new_f else new_f
                    continue
                if status in (200, 206):
                    return status, hdrs, body, primary, fallback
                if status >= 500:
                    last_err = RuntimeError(f"HTTP {status} reading {range_spec}")
                    break
                raise RuntimeError(f"unexpected HTTP {status} reading {range_spec}")
            except (OSError, http.client.HTTPException, TimeoutError) as exc:
                last_err = exc
                break
    raise RuntimeError(f"failed fetching {range_spec}: {last_err}")


def _write_atomic_private(path: str, data: bytes) -> None:
    abs_out = os.path.abspath(path)
    parent = os.path.dirname(abs_out) or "."
    os.makedirs(parent, exist_ok=True)
    fd, tmp_p = tempfile.mkstemp(prefix=".sbx-tmp-", dir=parent)
    try:
        with os.fdopen(fd, "wb") as bf:
            bf.write(data)
        os.chmod(tmp_p, 0o600)
        os.replace(tmp_p, abs_out)
    finally:
        if os.path.exists(tmp_p):
            try:
                os.unlink(tmp_p)
            except OSError:
                pass


def _extract_boot_local(local_file: str, hint: int) -> tuple[bytes, Optional[bytes], dict[str, Any], int]:
    st = os.stat(local_file)
    total_size = st.st_size
    read_sz = min(total_size, max(hint, 16384))
    with open(local_file, "rb") as f:
        f.seek(total_size - read_sz)
        tail = f.read(read_sz)
    tail_start = total_size - len(tail)
    try:
        toc = parse_nydus_toc_tail(tail, total_size)
        boot_bytes, toc = extract_boot_from_tail(tail, tail_start, total_size, toc)
        blob_meta = extract_blob_meta_from_tail(tail, tail_start, toc)
        return boot_bytes, blob_meta, toc, 1
    except NeedMoreTailError as exc:
        need = min(total_size, max(exc.needed_bytes + 4096, read_sz * 2))
        with open(local_file, "rb") as f:
            f.seek(total_size - need)
            tail2 = f.read(need)
        tail2_start = total_size - len(tail2)
        toc = parse_nydus_toc_tail(tail2, total_size)
        boot_bytes, toc = extract_boot_from_tail(tail2, tail2_start, total_size, toc)
        blob_meta = extract_blob_meta_from_tail(tail2, tail2_start, toc)
        return boot_bytes, blob_meta, toc, 2


def _extract_boot_http(cfg: dict[str, Any], hint: int) -> tuple[bytes, Optional[bytes], dict[str, Any], int]:
    rtts = 0
    status, hdrs, tail, _p, _f = _fetch_tail_with_failover(cfg, range_spec=f"bytes=-{hint}")
    rtts += 1
    if status == 200:
        total_size = len(tail)
        tail_start = 0
    else:
        cr = hdrs.get("content-range", "")
        s, e, tot = parse_content_range(cr)
        if tot is None or e - s + 1 != len(tail):
            raise ValueError(f"invalid Content-Range for suffix GET: {cr!r} (got {len(tail)} bytes)")
        total_size = tot
        tail_start = s

    try:
        toc = parse_nydus_toc_tail(tail, total_size)
        boot_bytes, toc = extract_boot_from_tail(tail, tail_start, total_size, toc)
        blob_meta = extract_blob_meta_from_tail(tail, tail_start, toc)
        return boot_bytes, blob_meta, toc, rtts
    except NeedMoreTailError as exc:
        # Step 1 follow-up if initial tail didn't span rafs.blob.toc or metaStartOffset.
        need = min(total_size, max(exc.needed_bytes + 4096, hint * 2))
        if tail_start == 0:
            raise
        need_start = max(0, total_size - need)
        if need_start >= tail_start:
            need_start = 0
        span_end = tail_start - 1
        st2, h2, prefix_bytes, _p2, _f2 = _fetch_tail_with_failover(
            cfg, range_spec=f"bytes={need_start}-{span_end}"
        )
        rtts += 1
        if st2 == 200:
            full_tail = prefix_bytes
            tail_start = 0
        else:
            s2, e2, tot2 = parse_content_range(h2.get("content-range", ""))
            if tot2 != total_size or s2 != need_start or e2 != span_end or len(prefix_bytes) != (span_end - need_start + 1):
                raise ValueError("follow-up tail range mismatch")
            full_tail = prefix_bytes + tail
            tail_start = need_start
        toc = parse_nydus_toc_tail(full_tail, total_size)
        boot_bytes, toc = extract_boot_from_tail(full_tail, tail_start, total_size, toc)
        blob_meta = extract_blob_meta_from_tail(full_tail, tail_start, toc)
        return boot_bytes, blob_meta, toc, rtts


def _extract_boot_to_file_cfg(
    cfg: dict[str, Any],
    out_path: str,
    *,
    blob_meta_out: Optional[str] = None,
    include_url_in_meta: bool = False,
    meta_out: str = "",
) -> dict[str, Any]:
    t0 = time.monotonic()
    toc_hint = int(cfg.get("toc_hint") or 0)
    hint = max(toc_hint + 4096, 16384) if toc_hint > 0 else DEFAULT_TOC_HINT_BYTES
    local_file = str(cfg.get("local_file") or "").strip()

    if local_file:
        boot_bytes, blob_meta_bytes, toc, rtts = _extract_boot_local(local_file, hint)
    else:
        boot_bytes, blob_meta_bytes, toc, rtts = _extract_boot_http(cfg, hint)

    _write_atomic_private(out_path, boot_bytes)
    if blob_meta_out and blob_meta_bytes is not None:
        _write_atomic_private(blob_meta_out, blob_meta_bytes)

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    out_meta: dict[str, Any] = {
        "format": "nydus",
        "sizeBytes": toc["sizeBytes"],
        "tocSizeBytes": toc["tocSizeBytes"],
        "tocRtts": rtts,
        "bootBytes": len(boot_bytes),
        "blobMetaPreseeded": blob_meta_bytes is not None,
        "extractMs": elapsed_ms,
        **({"updatedUrl": cfg.get("url")} if include_url_in_meta and cfg.get("url") else {}),
    }
    if meta_out:
        _write_atomic_private(meta_out, json.dumps(out_meta, separators=(",", ":")).encode("utf-8"))
    sys.stderr.write(
        f"sbx-timing: phase=nydus_boot toc_rtts={rtts} toc_bytes={toc['tocSizeBytes']} "
        f"total_size={toc['sizeBytes']} boot_bytes={len(boot_bytes)} blob_meta_preseeded={int(blob_meta_bytes is not None)} ms={elapsed_ms}\n"
    )
    return out_meta


def _extract_boot_to_file(
    args: argparse.Namespace,
    out_path: str,
    *,
    blob_meta_out: Optional[str] = None,
    include_url_in_meta: bool = False,
) -> dict[str, Any]:
    cfg = _read_config_fd_or_args(args)
    return _extract_boot_to_file_cfg(
        cfg,
        out_path,
        blob_meta_out=blob_meta_out,
        include_url_in_meta=include_url_in_meta,
        meta_out=getattr(args, "meta_out", "") or "",
    )


def cmd_extract_boot(args: argparse.Namespace) -> int:
    out_meta = _extract_boot_to_file(args, args.out, include_url_in_meta=True)
    print(json.dumps(out_meta, separators=(",", ":")))
    return 0


def cmd_inspect(args: argparse.Namespace) -> int:
    if args.file:
        st = os.stat(args.file)
        tail_sz = min(st.st_size, 512 + MAX_TOC_BYTES)
        with open(args.file, "rb") as f:
            f.seek(st.st_size - tail_sz)
            tail = f.read(tail_sz)
        toc = parse_nydus_toc_tail(tail, st.st_size)
    elif args.url:
        cfg = {"url": args.url}
        status, hdrs, tail, _p, _f = _fetch_tail_with_failover(cfg, range_spec=f"bytes=-{512 + MAX_TOC_BYTES}")
        if status == 200:
            total_size = len(tail)
        else:
            s, e, tot = parse_content_range(hdrs.get("content-range", ""))
            if tot is None:
                raise ValueError("inspect requires total Content-Range length")
            total_size = tot
        toc = parse_nydus_toc_tail(tail, total_size)
    else:
        raise ValueError("inspect requires --file or --url")
    print(json.dumps(toc, indent=2))
    return 0


class _LayerState:
    """Thread-safe layer registry backing Nydus loopback auth/refresh HTTP proxy."""

    def __init__(self, initial_cfg: dict[str, Any], config_file: Optional[str]) -> None:
        self._lock = threading.Lock()
        self._refresh_locks: dict[str, threading.Lock] = {}
        self._config_file = config_file
        self._layers: dict[str, dict[str, Any]] = {}
        self.apply_config(initial_cfg)

    def _norm_layers(self, cfg: dict[str, Any]) -> dict[str, dict[str, Any]]:
        raw = cfg.get("layers") if isinstance(cfg.get("layers"), dict) else {}
        out: dict[str, dict[str, Any]] = {}
        for part, ent in raw.items():
            if not isinstance(part, str) or not _PART_RE.match(part) or not isinstance(ent, dict):
                continue
            url = str(ent.get("url") or "").strip()
            fb = str(ent.get("fallback_url") or "").strip()
            if url:
                _validate_http_url(url, f"layers[{part}].url")
            if fb:
                _validate_http_url(fb, f"layers[{part}].fallback_url")
            ref_u = str(ent.get("refresh_url") or "").strip()
            if ref_u:
                _validate_http_url(ref_u, f"layers[{part}].refresh_url")
            out[part] = {
                "url": url,
                "fallback_url": fb if fb != url else "",
                "refresh_url": ref_u,
                "refresh_token_file": str(ent.get("refresh_token_file") or "").strip(),
                "size_bytes": int(ent.get("size_bytes") or 0),
                "prefer_pull_through": bool(ent.get("prefer_pull_through", True)),
            }
        return out

    def apply_config(self, cfg: dict[str, Any]) -> None:
        norm = self._norm_layers(cfg)
        with self._lock:
            self._layers = norm
            for k in norm:
                self._refresh_locks.setdefault(k, threading.Lock())

    def merge_layers(self, new_cfg: dict[str, Any], *, keep_existing: bool = False) -> None:
        norm = self._norm_layers(new_cfg)
        with self._lock:
            merged: dict[str, dict[str, Any]] = dict(self._layers) if keep_existing else {}
            merged.update(norm)
            self._layers = merged
            for k in merged:
                self._refresh_locks.setdefault(k, threading.Lock())
            snapshot = {"layers": {k: dict(v) for k, v in merged.items()}}
        if self._config_file:
            _write_atomic_private(self._config_file, json.dumps(snapshot, separators=(",", ":")).encode("utf-8"))

    def reload_from_file(self) -> None:
        if not self._config_file or not os.path.isfile(self._config_file):
            return
        try:
            with open(self._config_file, "r", encoding="utf-8") as cf:
                cfg = json.load(cf)
            if isinstance(cfg, dict):
                self.apply_config(cfg)
        except Exception as exc:
            sys.stderr.write(f"sbx-nydus-proxy: reload failed: {exc}\n")

    def get_layer(self, part: str) -> Optional[dict[str, Any]]:
        with self._lock:
            ent = self._layers.get(part)
            return dict(ent) if ent is not None else None

    def set_size(self, part: str, size_bytes: int) -> None:
        if size_bytes <= 0:
            return
        with self._lock:
            ent = self._layers.get(part)
            if ent is not None and ent.get("size_bytes", 0) <= 0:
                ent["size_bytes"] = size_bytes

    def refresh_layer(self, part: str, prev_url: str) -> Optional[dict[str, Any]]:
        with self._lock:
            rlock = self._refresh_locks.setdefault(part, threading.Lock())
        with rlock:
            cur = self.get_layer(part)
            if cur is None:
                return None
            if cur["url"] and cur["url"] != prev_url:
                return cur
            ref_u = cur.get("refresh_url", "")
            tok_f = cur.get("refresh_token_file", "")
            if not ref_u or not tok_f:
                return None
            new_p, new_f = refresh_presigned_urls(
                ref_u,
                tok_f,
                prefer_pull_through=bool(cur.get("prefer_pull_through", True)),
            )
            with self._lock:
                ent = self._layers.get(part)
                if ent is not None:
                    ent["url"] = new_p
                    if new_f:
                        ent["fallback_url"] = new_f if new_f != new_p else ""
                    return dict(ent)
            return None


def _build_proxy_server(state: _LayerState, reload_flag: list[bool]) -> ThreadingHTTPServer:
    class _NydusProxyHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 30.0
        disable_nagle_algorithm = True

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _maybe_reload(self) -> None:
            if reload_flag[0]:
                reload_flag[0] = False
                state.reload_from_file()

        def _extract_part(self) -> Optional[str]:
            p = urllib.parse.urlsplit(self.path).path.lstrip("/")
            if p.startswith("blobs/"):
                p = p[len("blobs/") :]
            if not p or "/" in p or not _PART_RE.match(p):
                return None
            return p

        def _send_simple(self, code: int, msg: bytes = b"") -> None:
            self.send_response(code)
            self.send_header("Content-Length", str(len(msg)))
            self.end_headers()
            if msg and self.command != "HEAD":
                try:
                    self.wfile.write(msg)
                except BrokenPipeError:
                    pass

        def _forward(self, method: str) -> None:
            self._maybe_reload()
            part = self._extract_part()
            if not part:
                self._send_simple(404)
                return
            ent = state.get_layer(part)
            if not ent or (not ent["url"] and not ent["fallback_url"]):
                self._send_simple(404)
                return
            rng = self.headers.get("Range")
            if method == "HEAD" and ent["size_bytes"] > 0:
                self.send_response(200)
                self.send_header("Content-Length", str(ent["size_bytes"]))
                self.send_header("Accept-Ranges", "bytes")
                self.end_headers()
                return

            req_hdrs: dict[str, str] = {}
            if rng:
                req_hdrs["Range"] = rng

            targets: list[tuple[str, bool]] = []
            if ent["url"]:
                targets.append((ent["url"], True))
            if ent["fallback_url"] and ent["fallback_url"] != ent["url"]:
                targets.append((ent["fallback_url"], False))

            last_status = 502
            last_hdrs: dict[str, str] = {}
            last_body = b""
            for target_url, can_refresh in targets:
                cur_url = target_url
                for ref_try in range(2):
                    try:
                        status, rhdrs, body = http_request(
                            method,
                            cur_url,
                            headers=req_hdrs,
                            timeout=25.0,
                            max_body_bytes=64 * 1024 * 1024,
                        )
                    except (OSError, http.client.HTTPException, TimeoutError):
                        last_status = 502
                        break
                    if _is_auth_refresh_response(status, body) and ref_try == 0 and ent.get("refresh_url"):
                        try:
                            refreshed = state.refresh_layer(part, cur_url)
                            if refreshed and refreshed.get("url"):
                                cur_url = refreshed["url"] if can_refresh or not refreshed.get("fallback_url") else refreshed["fallback_url"]
                                continue
                        except Exception:
                            pass
                    if status in (200, 206):
                        if status == 206 and "content-range" in rhdrs:
                            try:
                                _s, _e, tot = parse_content_range(rhdrs["content-range"])
                                if tot:
                                    state.set_size(part, tot)
                            except ValueError:
                                pass
                        elif method == "HEAD" and status == 200 and rhdrs.get("content-length", "").isdigit():
                            state.set_size(part, int(rhdrs["content-length"]))
                        self.send_response(status)
                        if method == "HEAD":
                            cl = rhdrs.get("content-length") or str(ent["size_bytes"] or 0)
                            self.send_header("Content-Length", cl)
                        else:
                            self.send_header("Content-Length", str(len(body)))
                        if "content-range" in rhdrs:
                            self.send_header("Content-Range", rhdrs["content-range"])
                        if "etag" in rhdrs:
                            self.send_header("ETag", rhdrs["etag"])
                        self.send_header("Accept-Ranges", "bytes")
                        self.end_headers()
                        if method != "HEAD" and body:
                            try:
                                self.wfile.write(body)
                            except BrokenPipeError:
                                pass
                        return
                    last_status, last_hdrs, last_body = status, rhdrs, body
                    if status < 500:
                        break
            self.send_response(last_status)
            self.send_header("Content-Length", str(len(last_body) if method != "HEAD" else 0))
            if "content-range" in last_hdrs:
                self.send_header("Content-Range", last_hdrs["content-range"])
            self.end_headers()
            if method != "HEAD" and last_body:
                try:
                    self.wfile.write(last_body)
                except BrokenPipeError:
                    pass

        def do_HEAD(self) -> None:
            self._forward("HEAD")

        def do_GET(self) -> None:
            self._forward("GET")

    class _ReusableTCPServer(ThreadingHTTPServer):
        allow_reuse_address = True
        daemon_threads = True
        request_queue_size = 256

    return _ReusableTCPServer(("127.0.0.1", 0), _NydusProxyHandler)


def _close_inherited_fds(keep: set[int]) -> None:
    """Close inherited file descriptors (such as flock FD 8) before daemon loops run."""
    fds: list[int]
    try:
        fds = [int(name) for name in os.listdir("/proc/self/fd") if name.isdigit()]
    except OSError:
        fds = list(range(3, 1024))
    for fd in fds:
        if fd > 2 and fd not in keep:
            try:
                os.close(fd)
            except OSError:
                pass


def cmd_proxy(args: argparse.Namespace) -> int:
    cfg = _read_config_fd_or_args(args)
    state = _LayerState(cfg, args.config_file)
    reload_flag = [False]

    def _run_server(ready_wfd: Optional[int]) -> int:
        signal.signal(signal.SIGPIPE, signal.SIG_IGN)
        srv = _build_proxy_server(state, reload_flag)
        port = int(srv.server_address[1])

        def _on_hup(_sig: int, _frm: Any) -> None:
            reload_flag[0] = True

        def _on_term(_sig: int, _frm: Any) -> None:
            threading.Thread(target=srv.shutdown, daemon=True).start()

        signal.signal(signal.SIGHUP, _on_hup)
        signal.signal(signal.SIGTERM, _on_term)
        signal.signal(signal.SIGINT, _on_term)

        if args.port_file:
            os.makedirs(os.path.dirname(os.path.abspath(args.port_file)) or ".", exist_ok=True)
            with open(args.port_file, "w", encoding="utf-8") as pf:
                pf.write(f"{port}\n")
        if args.pid_file:
            os.makedirs(os.path.dirname(os.path.abspath(args.pid_file)) or ".", exist_ok=True)
            with open(args.pid_file, "w", encoding="utf-8") as pidf:
                pidf.write(f"{os.getpid()}\n")

        if ready_wfd is not None:
            os.write(ready_wfd, f"OK port={port} pid={os.getpid()}\n".encode("utf-8"))
            os.close(ready_wfd)
            dn = os.open("/dev/null", os.O_RDWR)
            try:
                os.dup2(dn, 0)
                os.dup2(dn, 1)
                os.dup2(dn, 2)
            finally:
                if dn > 2:
                    os.close(dn)
        else:
            sys.stderr.write(f"sbx-nydus-proxy: listening port={port} pid={os.getpid()}\n")
            sys.stderr.flush()

        try:
            srv.serve_forever(poll_interval=0.25)
        finally:
            srv.server_close()
        return 0

    if not args.daemon:
        return _run_server(None)

    r_fd, w_fd = os.pipe()
    os.set_inheritable(w_fd, True)
    pid = os.fork()
    if pid > 0:
        os.close(w_fd)
        chunks: list[bytes] = []
        while True:
            b = os.read(r_fd, 256)
            if not b:
                break
            chunks.append(b)
        os.close(r_fd)
        msg = b"".join(chunks).decode("utf-8", "replace").strip()
        if not msg.startswith("OK "):
            sys.stderr.write(f"sbx: nydus proxy daemon failed: {msg or 'no ready status'}\n")
            return 1
        return 0

    os.close(r_fd)
    os.setsid()
    _close_inherited_fds({0, 1, 2, w_fd})
    try:
        rc = _run_server(w_fd)
    except Exception as exc:
        try:
            os.write(w_fd, f"ERR {exc}\n".encode("utf-8"))
            os.close(w_fd)
        except OSError:
            pass
        os._exit(1)
    os._exit(rc)


def _read_mounted_paths() -> set[str]:
    mounted: set[str] = set()
    try:
        lines = open("/proc/mounts", "r", encoding="utf-8", errors="replace").read().splitlines()
    except OSError:
        return mounted
    for line in lines:
        fields = line.split(" ")
        if len(fields) >= 2:
            mp = fields[1].replace("\\040", " ").replace("\\011", "\t").replace("\\012", "\n").replace("\\134", "\\")
            mounted.add(mp)
    return mounted


def _is_mountpoint(path: str) -> bool:
    target = os.path.realpath(path)
    mounted = _read_mounted_paths()
    return target in mounted or path.rstrip("/") in mounted


def _fscache_capable() -> bool:
    try:
        st = os.stat("/dev/cachefiles")
        if not stat.S_ISCHR(st.st_mode):
            return False
        fs = open("/proc/filesystems", "r", encoding="utf-8").read()
        return bool(re.search(r"\berofs\b", fs))
    except OSError:
        return False


def _unix_http_put(sock_path: str, req_path: str, body_obj: dict[str, Any]) -> tuple[int, str]:
    payload = json.dumps(body_obj).encode("utf-8")
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(10.0)
    try:
        sock.connect(sock_path)
        req = (
            f"PUT {req_path} HTTP/1.1\r\n"
            f"Host: localhost\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {len(payload)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii") + payload
        sock.sendall(req)
        raw = bytearray()
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            raw.extend(chunk)
        head, _, body = bytes(raw).partition(b"\r\n\r\n")
        status_line = head.split(b"\r\n", 1)[0].decode("ascii", "replace")
        parts = status_line.split(" ", 2)
        code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 500
        return code, body.decode("utf-8", "replace")
    finally:
        sock.close()


def _mount_via_fscache(
    nydusd_bin: str,
    part: str,
    boot_path: str,
    mountpoint: str,
    proxy_url: str,
    cache_dir: str,
    pid_file: str,
    threads: int,
) -> bool:
    """Attempt EROFS-over-fscache via `nydusd singleton`; clean up completely if unsupported."""
    fs_dir = os.path.join(cache_dir, "fscache")
    os.makedirs(fs_dir, exist_ok=True)
    sock_path = os.path.join(cache_dir, f"{part}.apisock")
    if os.path.exists(sock_path):
        os.unlink(sock_path)
    tag = f"sbx-{part}-{os.getpid()}"
    domain = f"sbx_{part}_{os.getpid()}"
    proc = subprocess.Popen(
        [
            nydusd_bin,
            "singleton",
            "--fscache",
            fs_dir,
            "--fscache-tag",
            tag,
            "--fscache-threads",
            str(threads),
            "--apisock",
            sock_path,
            "--log-level",
            "warn",
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        env=_nydusd_subprocess_env(),
        start_new_session=True,
    )
    try:
        dl = time.monotonic() + 3.0
        while time.monotonic() < dl:
            if os.path.exists(sock_path):
                break
            if proc.poll() is not None:
                return False
            time.sleep(0.005)
        if not os.path.exists(sock_path):
            return False

        # Ensure bootstrap id uses `part` stem and register bootstrap blob via /api/v2/blobs
        boot_link = os.path.join(cache_dir, f"{part}.boot")
        if os.path.realpath(boot_path) != os.path.realpath(boot_link):
            shutil.copyfile(boot_path, boot_link)
        code, _resp = _unix_http_put(
            sock_path,
            "/api/v2/blobs",
            {
                "type": "bootstrap",
                "id": part,
                "domain_id": domain,
                "config": {
                    "version": 2,
                    "id": part,
                    "backend": {
                        "type": "http-proxy",
                        "http-proxy": {
                            "addr": proxy_url.rstrip("/"),
                            "path": "/blobs",
                            "timeout": 20,
                            "connect_timeout": 5,
                            "retry_limit": 2,
                        },
                    },
                    "cache": {
                        "type": "fscache",
                        "validate": False,
                        "fscache": {"work_dir": fs_dir},
                    },
                    "metadata_path": boot_link,
                },
            },
        )
        if code not in (200, 204):
            return False
        mres = subprocess.run(
            ["mount", "-t", "erofs", "-o", f"ro,fsid={part},domain_id={domain}", "none", mountpoint],
            capture_output=True,
            text=True,
        )
        if mres.returncode != 0 or not _is_mountpoint(mountpoint):
            return False
        with open(pid_file, "w", encoding="utf-8") as pf:
            pf.write(f"{proc.pid}\n")
        return True
    except Exception:
        return False
    finally:
        if not _is_mountpoint(mountpoint) and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()


def _clean_stale_cache_dir(cache_dir: str, keep_paths: Optional[set[str]] = None) -> None:
    """Remove stale filecache/bootstrap artifacts in `cache_dir` before mounting a layer."""
    if not os.path.isdir(cache_dir):
        return
    keep = {os.path.realpath(p) for p in (keep_paths or set()) if p}
    for name in os.listdir(cache_dir):
        cand = os.path.join(cache_dir, name)
        try:
            if os.path.realpath(cand) in keep:
                continue
        except OSError:
            pass
        if os.path.isdir(cand) and not os.path.islink(cand):
            shutil.rmtree(cand, ignore_errors=True)
        else:
            try:
                os.unlink(cand)
            except OSError:
                pass


def _mount_via_fuse(
    nydusd_bin: str,
    part: str,
    boot_path: str,
    mountpoint: str,
    proxy_url: str,
    cache_dir: str,
    pid_file: str,
    threads: int,
    prefetch_files: Optional[str] = None,
) -> None:
    os.makedirs(cache_dir, exist_ok=True)
    # nydusd derives blob_id from the bootstrap filename stem under --blob-inline-meta!
    boot_link = os.path.join(cache_dir, f"{part}.boot")
    if os.path.realpath(boot_path) != os.path.realpath(boot_link):
        if os.path.lexists(boot_link):
            os.unlink(boot_link)
        shutil.copyfile(boot_path, boot_link)

    cfg_path = os.path.join(cache_dir, f"{part}.nydusd.json")
    cfg_obj: dict[str, Any] = {
        "version": 2,
        "id": part,
        "backend": {
            "type": "http-proxy",
            "http-proxy": {
                "addr": proxy_url.rstrip("/"),
                "path": "/blobs",
                "timeout": 20,
                "connect_timeout": 5,
                "retry_limit": 2,
            },
        },
        "cache": {
            "type": "filecache",
            "validate": False,
            "filecache": {"work_dir": cache_dir},
        },
        "rafs": {
            "mode": "cached",
            "batch_size": 0,
            "validate": False,
            "enable_xattr": True,
            "iostats_files": False,
            "prefetch": {"enable": bool(prefetch_files), "threads": 2, "merging_size": 131072},
        },
    }
    with open(cfg_path, "w", encoding="utf-8") as cf:
        json.dump(cfg_obj, cf, separators=(",", ":"))
    os.chmod(cfg_path, 0o600)

    cmd = [
        nydusd_bin,
        "fuse",
        "--config",
        cfg_path,
        "--bootstrap",
        boot_link,
        "--mountpoint",
        mountpoint,
        "--fuse-threads",
        str(threads),
        "--failover-policy",
        "resend",
        "--log-level",
        "warn",
    ]
    if prefetch_files and os.path.isfile(prefetch_files):
        cmd.extend(["--prefetch-files", prefetch_files])

    err_log = os.path.join(cache_dir, f"{part}.stderr.log")
    err_f = open(err_log, "w+b")
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=err_f,
            env=_nydusd_subprocess_env(),
            start_new_session=True,
        )
    finally:
        err_f.close()

    dl = time.monotonic() + 15.0
    while time.monotonic() < dl:
        if _is_mountpoint(mountpoint):
            with open(pid_file, "w", encoding="utf-8") as pf:
                pf.write(f"{proc.pid}\n")
            return
        rc = proc.poll()
        if rc is not None:
            msg = open(err_log, "r", encoding="utf-8", errors="replace").read().strip()
            raise RuntimeError(f"nydusd fuse exited early ({rc}): {msg[-500:]}")
        time.sleep(0.001)

    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()
    msg = open(err_log, "r", encoding="utf-8", errors="replace").read().strip()
    raise RuntimeError(f"timed out waiting for nydusd mount at {mountpoint}: {msg[-500:]}")


class _UnixHTTPConnection(http.client.HTTPConnection):
    """HTTP/1.1 client over AF_UNIX domain socket."""

    def __init__(self, sock_path: str, timeout: float = 15.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self.sock_path = sock_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self.sock_path)
        self.sock = sock


class _SharedNydusd:
    """Single long-lived `nydusd fuse --apisock` process hosting `/base` and `/overlay*` sub-mounts."""

    def __init__(
        self,
        nydusd_bin: str,
        nydus_root: str,
        apisock: str,
        threads: int = 4,
        pid_file: str = "",
    ) -> None:
        self.nydusd_bin = os.path.abspath(nydusd_bin)
        self.nydus_root = os.path.abspath(nydus_root)
        self.apisock = os.path.abspath(apisock)
        self.pid_file = os.path.abspath(pid_file) if pid_file else ""
        self._lock = threading.Lock()
        self._mounted: set[str] = set()

        os.makedirs(self.nydus_root, exist_ok=True)
        os.makedirs(os.path.dirname(self.apisock) or ".", exist_ok=True)
        if os.path.exists(self.apisock):
            try:
                os.unlink(self.apisock)
            except OSError:
                pass
        if _is_mountpoint(self.nydus_root):
            subprocess.run(["umount", self.nydus_root], stderr=subprocess.DEVNULL)

        err_log = os.path.join(os.path.dirname(self.apisock) or "/tmp", f".shared-nydusd-{os.getpid()}.stderr.log")
        self._err_log = err_log
        err_f = open(err_log, "w+b")
        try:
            self.proc = subprocess.Popen(
                [
                    self.nydusd_bin,
                    "fuse",
                    "--mountpoint",
                    self.nydus_root,
                    "--apisock",
                    self.apisock,
                    "--fuse-threads",
                    str(max(1, min(16, int(threads)))),
                    "--failover-policy",
                    "resend",
                    "--log-level",
                    "error",
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=err_f,
                env=_nydusd_subprocess_env(),
                start_new_session=True,
            )
        finally:
            err_f.close()
        self.pid = int(self.proc.pid)

        dl = time.monotonic() + 15.0
        ready = False
        while time.monotonic() < dl:
            if self.proc.poll() is not None:
                msg = open(err_log, "r", encoding="utf-8", errors="replace").read().strip()
                raise RuntimeError(f"shared nydusd exited early ({self.proc.returncode}): {msg[-500:]}")
            if os.path.exists(self.apisock):
                try:
                    st, _ = self._api_call_raw("GET", "/api/v1/daemon", None, timeout=2.0)
                    if st == 200 and _is_mountpoint(self.nydus_root):
                        ready = True
                        break
                except OSError:
                    pass
            time.sleep(0.001)
        if not ready:
            self.shutdown()
            msg = open(err_log, "r", encoding="utf-8", errors="replace").read().strip() if os.path.exists(err_log) else ""
            raise RuntimeError(f"timed out waiting for shared nydusd apisock at {self.apisock}: {msg[-500:]}")

        if self.pid_file:
            _write_atomic_private(self.pid_file, f"{self.pid}\n".encode("utf-8"))

    def alive(self) -> bool:
        return self.proc.poll() is None

    def _api_call_raw(self, method: str, path: str, body: Optional[dict[str, Any]], timeout: float = 15.0) -> tuple[int, str]:
        conn = _UnixHTTPConnection(self.apisock, timeout=timeout)
        try:
            payload = json.dumps(body, separators=(",", ":")).encode("utf-8") if body is not None else None
            hdrs = {"Content-Type": "application/json"} if payload is not None else {}
            conn.request(method, path, body=payload, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read().decode("utf-8", "replace")
            return resp.status, data
        finally:
            conn.close()

    def _umount_vmp_locked(self, vmp: str) -> None:
        norm = "/" + vmp.lstrip("/")
        qpath = "/api/v1/mount?mountpoint=" + urllib.parse.quote(norm, safe="/")
        st, resp = self._api_call_raw("DELETE", qpath, None)
        if st not in (200, 204, 400, 404):
            raise RuntimeError(f"nydusd DELETE {norm} failed ({st}): {resp}")
        self._mounted.discard(norm)

    def mount_rafs(self, vmp: str, boot_path: str, config_obj: dict[str, Any]) -> None:
        norm = "/" + vmp.lstrip("/")
        qpath = "/api/v1/mount?mountpoint=" + urllib.parse.quote(norm, safe="/")
        body = {
            "source": boot_path,
            "fs_type": "rafs",
            "config": json.dumps(config_obj, separators=(",", ":")),
        }
        with self._lock:
            if not self.alive():
                raise RuntimeError("shared nydusd is no longer running")
            if norm in self._mounted:
                self._umount_vmp_locked(norm)
            st, resp = self._api_call_raw("POST", qpath, body)
            if st not in (200, 204):
                raise RuntimeError(f"nydusd POST {norm} failed ({st}): {resp}")
            self._mounted.add(norm)

    def umount_vmp(self, vmp: str) -> None:
        norm = "/" + vmp.lstrip("/")
        with self._lock:
            if not self.alive():
                self._mounted.discard(norm)
                return
            self._umount_vmp_locked(norm)

    def umount_all(self, keep_base: bool = False) -> list[str]:
        removed: list[str] = []
        with self._lock:
            if not self.alive():
                self._mounted.clear()
                return removed
            for norm in list(self._mounted):
                if keep_base and norm == "/base":
                    continue
                self._umount_vmp_locked(norm)
                removed.append(norm)
        return removed

    def unmount_except(self, keep_vmps: set[str]) -> None:
        with self._lock:
            if not self.alive():
                self._mounted.clear()
                return
            for norm in list(self._mounted):
                if norm not in keep_vmps:
                    self._umount_vmp_locked(norm)

    def shutdown(self) -> None:
        with self._lock:
            if self.alive():
                for norm in list(self._mounted):
                    try:
                        self._umount_vmp_locked(norm)
                    except Exception:
                        pass
            self._mounted.clear()
            if _is_mountpoint(self.nydus_root):
                subprocess.run(["umount", self.nydus_root], stderr=subprocess.DEVNULL)
                if _is_mountpoint(self.nydus_root):
                    subprocess.run(["umount", "-l", self.nydus_root], stderr=subprocess.DEVNULL)
            if self.proc.poll() is None:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait()
            for p in (self.apisock, self.pid_file, self._err_log):
                if p and os.path.exists(p):
                    try:
                        os.unlink(p)
                    except OSError:
                        pass


def _build_nydusd_config_dict(cache_dir: str, part: str, proxy_url: str, prefetch_files: Optional[str] = None) -> dict[str, Any]:
    return {
        "version": 2,
        "id": part,
        "backend": {
            "type": "http-proxy",
            "http-proxy": {
                "addr": proxy_url.rstrip("/"),
                "path": "/blobs",
                "timeout": 20,
                "connect_timeout": 5,
                "retry_limit": 2,
            },
        },
        "cache": {
            "type": "filecache",
            "validate": False,
            "filecache": {"work_dir": cache_dir},
        },
        "rafs": {
            "mode": "cached",
            "batch_size": 0,
            "validate": False,
            "enable_xattr": True,
            "iostats_files": False,
            "prefetch": {"enable": bool(prefetch_files), "threads": 2, "merging_size": 131072},
        },
    }


def _write_nydusd_config(cache_dir: str, part: str, proxy_url: str, prefetch_files: Optional[str] = None) -> str:
    cfg_path = os.path.join(cache_dir, f"{part}.nydusd.json")
    cfg_obj = _build_nydusd_config_dict(cache_dir, part, proxy_url, prefetch_files)
    _write_atomic_private(cfg_path, json.dumps(cfg_obj, separators=(",", ":")).encode("utf-8"))
    return cfg_path


def _mount_stack_in_process(
    state: _LayerState,
    proxy_port: int,
    req_obj: dict[str, Any],
    shared_nydusd: Optional[_SharedNydusd] = None,
) -> dict[str, Any]:
    raw_layers = req_obj.get("layers")
    if not isinstance(raw_layers, list) or not raw_layers:
        raise ValueError("mount-stack requires non-empty layers array")
    default_nydusd = str(req_obj.get("default_nydusd") or "").strip() or None
    proxy_url = f"http://127.0.0.1:{proxy_port}"
    fscache_ok = _fscache_capable()

    layer_specs: list[dict[str, Any]] = []
    proxy_layers: dict[str, dict[str, Any]] = {}
    for raw in raw_layers:
        if not isinstance(raw, dict):
            raise ValueError("each layer in mount-stack must be an object")
        part = str(raw.get("part") or "").strip()
        if not _PART_RE.match(part):
            raise ValueError(f"invalid layer part name: {part!r}")
        mountpoint = os.path.abspath(str(raw.get("mount") or ""))
        cache_dir = os.path.abspath(str(raw.get("cache_dir") or ""))
        pid_file = os.path.abspath(str(raw.get("pid_file") or ""))
        if not mountpoint or not cache_dir or not pid_file:
            raise ValueError(f"layer {part!r} missing mount, cache_dir, or pid_file")
        mode = str(raw.get("mode") or "auto").strip() or "auto"
        if mode not in ("auto", "fscache", "fuse"):
            raise ValueError(f"invalid mount mode {mode!r} for layer {part!r}")
        use_shared = bool(
            shared_nydusd is not None
            and shared_nydusd.alive()
            and mode != "fscache"
            and os.path.dirname(mountpoint) == shared_nydusd.nydus_root
        )
        nydusd_bin = "" if use_shared else find_nydus_bin("nydusd", str(raw.get("nydusd") or "").strip() or default_nydusd)
        threads = max(1, min(16, int(raw.get("threads") or 4)))
        boot_path = os.path.abspath(str(raw["boot"])) if raw.get("boot") else os.path.join(cache_dir, f"{part}.boot")
        blob_meta_path = os.path.join(cache_dir, f"{part}.blob.meta")
        cfg = {
            "url": str(raw.get("url") or "").strip(),
            "fallback_url": str(raw.get("fallback_url") or "").strip(),
            "refresh_url": str(raw.get("refresh_url") or "").strip(),
            "refresh_token_file": str(raw.get("refresh_token_file") or "").strip(),
            "local_file": str(raw.get("local_file") or "").strip(),
            "toc_hint": int(raw.get("toc_hint") or 0),
        }
        has_extract_src = bool(cfg["url"] or cfg["local_file"])
        size_bytes = int(raw.get("size_bytes") or 0)
        if cfg["url"] or cfg["fallback_url"]:
            proxy_layers[part] = {
                "url": cfg["url"],
                "fallback_url": cfg["fallback_url"],
                "refresh_url": cfg["refresh_url"],
                "refresh_token_file": cfg["refresh_token_file"],
                "size_bytes": size_bytes,
                "prefer_pull_through": bool(raw.get("prefer_pull_through", True)),
            }
        layer_specs.append({
            "part": part,
            "mountpoint": mountpoint,
            "cache_dir": cache_dir,
            "pid_file": pid_file,
            "nydusd_bin": nydusd_bin,
            "mode": mode,
            "threads": threads,
            "boot_path": boot_path,
            "blob_meta_path": blob_meta_path,
            "prefetch_files": str(raw.get("prefetch_files") or "").strip() or None,
            "cfg": cfg,
            "has_extract_src": has_extract_src,
            "use_shared": use_shared,
        })

    if proxy_layers:
        state.merge_layers({"layers": proxy_layers}, keep_existing=bool(req_obj.get("keep_existing")))

    if shared_nydusd is not None and shared_nydusd.alive() and not req_obj.get("keep_existing"):
        next_vmps = {
            "/" + os.path.basename(spec["mountpoint"])
            for spec in layer_specs
            if spec["use_shared"]
        }
        shared_nydusd.unmount_except(next_vmps)

    def _prep_layer(spec: dict[str, Any]) -> tuple[dict[str, Any], Optional[dict[str, Any]]]:
        if not spec["use_shared"]:
            os.makedirs(spec["mountpoint"], exist_ok=True)
        os.makedirs(spec["cache_dir"], exist_ok=True)
        os.makedirs(os.path.dirname(spec["pid_file"]) or ".", exist_ok=True)
        _clean_stale_cache_dir(
            spec["cache_dir"],
            keep_paths=set() if spec["has_extract_src"] else {spec["boot_path"]},
        )
        boot_meta: Optional[dict[str, Any]] = None
        if spec["has_extract_src"]:
            boot_meta = _extract_boot_to_file_cfg(
                spec["cfg"],
                spec["boot_path"],
                blob_meta_out=spec["blob_meta_path"],
                include_url_in_meta=False,
            )
            if isinstance(boot_meta.get("sizeBytes"), int) and int(boot_meta["sizeBytes"]) > 0:
                state.set_size(spec["part"], int(boot_meta["sizeBytes"]))
        elif not os.path.isfile(spec["boot_path"]):
            raise ValueError(f"layer {spec['part']!r}: --boot missing and no url/local_file")
        return spec, boot_meta

    prepared: list[tuple[dict[str, Any], Optional[dict[str, Any]]]] = []
    if len(layer_specs) == 1:
        prepared.append(_prep_layer(layer_specs[0]))
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(layer_specs))) as pool:
            futs = [pool.submit(_prep_layer, spec) for spec in layer_specs]
            for fut in futs:
                prepared.append(fut.result())

    spawned_fuse: list[tuple[dict[str, Any], subprocess.Popen[Any], str, Optional[dict[str, Any]]]] = []
    results: list[dict[str, Any]] = []
    max_rtts = 1

    try:
        for spec, boot_meta in prepared:
            if boot_meta and isinstance(boot_meta.get("tocRtts"), int):
                max_rtts = max(max_rtts, int(boot_meta["tocRtts"]))
            if spec["use_shared"] and shared_nydusd is not None:
                cache_dir = spec["cache_dir"]
                part = spec["part"]
                boot_link = os.path.join(cache_dir, f"{part}.boot")
                if os.path.realpath(spec["boot_path"]) != os.path.realpath(boot_link):
                    if os.path.lexists(boot_link):
                        os.unlink(boot_link)
                    shutil.copyfile(spec["boot_path"], boot_link)
                cfg_obj = _build_nydusd_config_dict(cache_dir, part, proxy_url, spec["prefetch_files"])
                vmp = "/" + os.path.basename(spec["mountpoint"])
                shared_nydusd.mount_rafs(vmp, boot_link, cfg_obj)
                _write_atomic_private(spec["pid_file"], f"{shared_nydusd.pid}\n".encode("utf-8"))
                results.append({
                    "part": part,
                    "mode": "fuse",
                    "sharedNydusd": True,
                    "mount": spec["mountpoint"],
                    "pid": shared_nydusd.pid,
                    "tocRtts": (boot_meta or {}).get("tocRtts", 1),
                    "sizeBytes": (boot_meta or {}).get("sizeBytes", 0),
                })
                continue
            used_fscache = False
            if spec["mode"] in ("auto", "fscache") and fscache_ok:
                if _mount_via_fscache(
                    spec["nydusd_bin"],
                    spec["part"],
                    spec["boot_path"],
                    spec["mountpoint"],
                    proxy_url,
                    spec["cache_dir"],
                    spec["pid_file"],
                    spec["threads"],
                ):
                    used_fscache = True
                    results.append({
                        "part": spec["part"],
                        "mode": "fscache",
                        "mount": spec["mountpoint"],
                        "tocRtts": (boot_meta or {}).get("tocRtts", 1),
                        "sizeBytes": (boot_meta or {}).get("sizeBytes", 0),
                    })
                elif spec["mode"] == "fscache":
                    raise RuntimeError(f"fscache mount requested for {spec['part']!r} but failed on this kernel/node")

            if not used_fscache:
                cache_dir = spec["cache_dir"]
                part = spec["part"]
                boot_link = os.path.join(cache_dir, f"{part}.boot")
                if os.path.realpath(spec["boot_path"]) != os.path.realpath(boot_link):
                    if os.path.lexists(boot_link):
                        os.unlink(boot_link)
                    shutil.copyfile(spec["boot_path"], boot_link)
                cfg_path = _write_nydusd_config(cache_dir, part, proxy_url, spec["prefetch_files"])
                cmd = [
                    spec["nydusd_bin"],
                    "fuse",
                    "--config",
                    cfg_path,
                    "--bootstrap",
                    boot_link,
                    "--mountpoint",
                    spec["mountpoint"],
                    "--fuse-threads",
                    str(spec["threads"]),
                    "--failover-policy",
                    "resend",
                    "--log-level",
                    "error",
                ]
                if spec["prefetch_files"] and os.path.isfile(spec["prefetch_files"]):
                    cmd.extend(["--prefetch-files", spec["prefetch_files"]])
                err_log = os.path.join(cache_dir, f"{part}.stderr.log")
                err_f = open(err_log, "w+b")
                try:
                    proc = subprocess.Popen(
                        cmd,
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=err_f,
                        env=_nydusd_subprocess_env(),
                        start_new_session=True,
                    )
                finally:
                    err_f.close()
                spawned_fuse.append((spec, proc, err_log, boot_meta))

        if spawned_fuse:
            pending = {
                id(item): (os.path.realpath(item[0]["mountpoint"]), item[0]["mountpoint"].rstrip("/"), item)
                for item in spawned_fuse
            }
            dl = time.monotonic() + 15.0
            while pending and time.monotonic() < dl:
                mounted_paths = _read_mounted_paths()
                done_keys: list[int] = []
                for k, (real_mp, raw_mp, (spec, proc, err_log, boot_meta)) in pending.items():
                    if real_mp in mounted_paths or raw_mp in mounted_paths:
                        _write_atomic_private(spec["pid_file"], f"{proc.pid}\n".encode("utf-8"))
                        results.append({
                            "part": spec["part"],
                            "mode": "fuse",
                            "mount": spec["mountpoint"],
                            "pid": proc.pid,
                            "tocRtts": (boot_meta or {}).get("tocRtts", 1),
                            "sizeBytes": (boot_meta or {}).get("sizeBytes", 0),
                        })
                        done_keys.append(k)
                        continue
                    rc = proc.poll()
                    if rc is not None:
                        msg = open(err_log, "r", encoding="utf-8", errors="replace").read().strip()
                        raise RuntimeError(f"nydusd fuse exited early ({rc}) for {spec['part']!r}: {msg[-500:]}")
                for k in done_keys:
                    del pending[k]
                if pending:
                    time.sleep(0.001)
            if pending:
                names = [v[2][0]["part"] for v in pending.values()]
                raise RuntimeError(f"timed out waiting for nydusd mounts: {names}")
    except Exception:
        for spec, proc, _err, _bm in spawned_fuse:
            mp = spec["mountpoint"]
            if _is_mountpoint(mp):
                subprocess.run(["umount", mp], stderr=subprocess.DEVNULL)
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    proc.kill()
        raise

    return {"ok": True, "port": proxy_port, "tocRtts": max_rtts, "mounts": results}


def _build_ctrl_unix_server(
    ctrl_sock: str,
    state: _LayerState,
    proxy_port: int,
    reload_flag: list[bool],
    shared_nydusd: Optional[_SharedNydusd] = None,
    on_shutdown: Optional[Callable[[], None]] = None,
) -> Any:
    unix_base = getattr(socketserver, "ThreadingUnixStreamServer", None)
    if unix_base is None:
        raise RuntimeError("ThreadingUnixStreamServer unavailable on this platform")

    os.makedirs(os.path.dirname(os.path.abspath(ctrl_sock)) or ".", exist_ok=True)
    if os.path.exists(ctrl_sock):
        os.unlink(ctrl_sock)

    class _NydusCtrlHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        disable_nagle_algorithm = False  # AF_UNIX sockets reject IPPROTO_TCP/TCP_NODELAY

        def address_string(self) -> str:
            return "unix"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, code: int, obj: dict[str, Any]) -> None:
            raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)

        def _read_json_body(self) -> dict[str, Any]:
            cl = int(self.headers.get("Content-Length") or "0")
            if cl < 0 or cl > 8 * 1024 * 1024:
                raise ValueError(f"invalid Content-Length: {cl}")
            if cl == 0:
                return {}
            raw = self.rfile.read(cl)
            obj = json.loads(raw.decode("utf-8"))
            if not isinstance(obj, dict):
                raise ValueError("JSON body must be an object")
            return obj

        def do_GET(self) -> None:
            path = urllib.parse.urlsplit(self.path).path
            if path == "/health":
                health_obj: dict[str, Any] = {"ok": True, "port": proxy_port, "pid": os.getpid()}
                if shared_nydusd is not None and shared_nydusd.alive():
                    health_obj["nydusRoot"] = shared_nydusd.nydus_root
                    health_obj["nydusdPid"] = shared_nydusd.pid
                self._send_json(200, health_obj)
                return
            self._send_json(404, {"error": "not found"})

        def do_POST(self) -> None:
            path = urllib.parse.urlsplit(self.path).path
            try:
                body = self._read_json_body()
                if path == "/reload":
                    reload_flag[0] = False
                    if body:
                        state.merge_layers(body, keep_existing=bool(body.get("keep_existing")))
                    else:
                        state.reload_from_file()
                    self._send_json(200, {"ok": True})
                    return
                if path == "/mount-stack":
                    if reload_flag[0]:
                        reload_flag[0] = False
                        state.reload_from_file()
                    res = _mount_stack_in_process(state, proxy_port, body, shared_nydusd=shared_nydusd)
                    self._send_json(200, res)
                    return
                if path == "/unmount-part":
                    if shared_nydusd is not None and shared_nydusd.alive():
                        vmp_raw = str(body.get("mountpoint") or body.get("part") or "").strip()
                        if vmp_raw:
                            shared_nydusd.umount_vmp(vmp_raw)
                        else:
                            shared_nydusd.umount_all(keep_base=bool(body.get("keep_base")))
                    self._send_json(200, {"ok": True})
                    return
                if path == "/shutdown":
                    self._send_json(200, {"ok": True})
                    if on_shutdown is not None:
                        threading.Thread(target=on_shutdown, daemon=True).start()
                    return
                self._send_json(404, {"error": "not found"})
            except Exception as exc:
                self._send_json(500, {"ok": False, "error": str(exc)})

    class _CtrlUnixServer(unix_base):  # type: ignore[misc,valid-type]
        daemon_threads = True
        request_queue_size = 256

    srv = _CtrlUnixServer(ctrl_sock, _NydusCtrlHandler)
    os.chmod(ctrl_sock, 0o600)
    return srv


def cmd_daemon(args: argparse.Namespace) -> int:
    cfg: dict[str, Any] = {}
    if args.config_file and os.path.isfile(args.config_file):
        raw = open(args.config_file, "r", encoding="utf-8").read().strip()
        if raw:
            cfg = json.loads(raw)
    elif args.config_fd is not None and args.config_fd >= 0:
        cfg = _read_config_fd_or_args(args)
    state = _LayerState(cfg, args.config_file or None)
    reload_flag = [False]
    ctrl_sock = os.path.abspath(args.control_sock)

    mount_req: Optional[dict[str, Any]] = None
    if args.mount_request:
        mount_req = json.load(open(args.mount_request, "r", encoding="utf-8"))
        if not isinstance(mount_req, dict):
            raise ValueError("--mount-request JSON must be an object")

    def _run_daemon(ready_wfd: Optional[int]) -> int:
        signal.signal(signal.SIGPIPE, signal.SIG_IGN)
        proxy_srv = _build_proxy_server(state, reload_flag)
        proxy_port = int(proxy_srv.server_address[1])
        proxy_thread = threading.Thread(target=proxy_srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        proxy_thread.start()

        ctrl_srv: Any = None
        shared_nydusd: Optional[_SharedNydusd] = None
        ctrl_serving = [False]
        stop_once = threading.Event()

        def _stop_all() -> None:
            if stop_once.is_set():
                return
            stop_once.set()
            if ctrl_srv is not None and ctrl_serving[0]:
                try:
                    ctrl_srv.shutdown()
                except Exception:
                    pass
            try:
                proxy_srv.shutdown()
            except Exception:
                pass

        def _on_hup(_sig: int, _frm: Any) -> None:
            reload_flag[0] = True

        def _on_term(_sig: int, _frm: Any) -> None:
            threading.Thread(target=_stop_all, daemon=True).start()

        signal.signal(signal.SIGHUP, _on_hup)
        signal.signal(signal.SIGTERM, _on_term)
        signal.signal(signal.SIGINT, _on_term)

        try:
            nydus_root_arg = str(getattr(args, "nydus_root", "") or "").strip()
            if nydus_root_arg and os.environ.get("SBX_DISABLE_FUSE") != "1" and os.path.exists("/dev/fuse"):
                nd_bin_cand = ""
                try:
                    nd_bin_cand = find_nydus_bin("nydusd", str(getattr(args, "nydusd", "") or ""))
                except FileNotFoundError:
                    nd_bin_cand = ""
                if nd_bin_cand:
                    cand_apisock = os.path.join(os.path.dirname(ctrl_sock) or "/tmp", "nd.sock")
                    if len(cand_apisock.encode("utf-8")) > 95:
                        h = hashlib.sha256(ctrl_sock.encode("utf-8")).hexdigest()[:12]
                        cand_apisock = f"/tmp/sbx-nd-{h}.sock"
                    shared_nydusd = _SharedNydusd(
                        nd_bin_cand,
                        nydus_root_arg,
                        cand_apisock,
                        threads=int(getattr(args, "fuse_threads", 4) or 4),
                        pid_file=str(getattr(args, "nydusd_pid_file", "") or ""),
                    )

            ctrl_srv = _build_ctrl_unix_server(
                ctrl_sock,
                state,
                proxy_port,
                reload_flag,
                shared_nydusd=shared_nydusd,
                on_shutdown=_stop_all,
            )
            if mount_req is not None:
                mount_res = _mount_stack_in_process(state, proxy_port, mount_req, shared_nydusd=shared_nydusd)
                if args.mount_response:
                    _write_atomic_private(args.mount_response, json.dumps(mount_res, separators=(",", ":")).encode("utf-8"))

            if args.port_file:
                _write_atomic_private(args.port_file, f"{proxy_port}\n".encode("utf-8"))
            if args.pid_file:
                _write_atomic_private(args.pid_file, f"{os.getpid()}\n".encode("utf-8"))

            if ready_wfd is not None:
                os.write(ready_wfd, f"OK port={proxy_port} pid={os.getpid()}\n".encode("utf-8"))
                os.close(ready_wfd)
                dn = os.open("/dev/null", os.O_RDWR)
                try:
                    os.dup2(dn, 0)
                    os.dup2(dn, 1)
                    os.dup2(dn, 2)
                finally:
                    if dn > 2:
                        os.close(dn)
            else:
                sys.stderr.write(f"sbx-nydus-daemon: proxy=127.0.0.1:{proxy_port} sock={ctrl_sock} pid={os.getpid()}\n")
                sys.stderr.flush()

            ctrl_serving[0] = True
            try:
                ctrl_srv.serve_forever(poll_interval=0.02)
            finally:
                ctrl_serving[0] = False
        finally:
            _stop_all()
            if shared_nydusd is not None:
                shared_nydusd.shutdown()
            proxy_srv.server_close()
            if ctrl_srv is not None:
                ctrl_srv.server_close()
            if os.path.exists(ctrl_sock):
                try:
                    os.unlink(ctrl_sock)
                except OSError:
                    pass
        return 0

    if not args.daemon:
        return _run_daemon(None)

    r_fd, w_fd = os.pipe()
    os.set_inheritable(w_fd, True)
    pid = os.fork()
    if pid > 0:
        os.close(w_fd)
        chunks: list[bytes] = []
        while True:
            b = os.read(r_fd, 256)
            if not b:
                break
            chunks.append(b)
        os.close(r_fd)
        msg = b"".join(chunks).decode("utf-8", "replace").strip()
        if not msg.startswith("OK "):
            sys.stderr.write(f"sbx: nydus daemon failed: {msg or 'no ready status'}\n")
            return 1
        return 0

    os.close(r_fd)
    os.setsid()
    _close_inherited_fds({0, 1, 2, w_fd})
    try:
        rc = _run_daemon(w_fd)
    except Exception as exc:
        try:
            os.write(w_fd, f"ERR {exc}\n".encode("utf-8"))
            os.close(w_fd)
        except OSError:
            pass
        os._exit(1)
    os._exit(rc)


def cmd_mount(args: argparse.Namespace) -> int:
    if not _PART_RE.match(args.part):
        raise ValueError(f"invalid --part name: {args.part!r}")
    mountpoint = os.path.abspath(args.mount)
    cache_dir = os.path.abspath(args.cache_dir)
    os.makedirs(mountpoint, exist_ok=True)
    os.makedirs(cache_dir, exist_ok=True)
    os.makedirs(os.path.dirname(os.path.abspath(args.pid_file)) or ".", exist_ok=True)
    nydusd_bin = find_nydus_bin("nydusd", args.nydusd)
    proxy_url = _validate_http_url(args.proxy_url, "--proxy-url")
    threads = max(1, min(16, int(args.threads)))

    boot_path = os.path.abspath(args.boot) if args.boot else os.path.join(cache_dir, f"{args.part}.boot")
    blob_meta_path = os.path.join(cache_dir, f"{args.part}.blob.meta")
    has_extract_src = bool(
        args.url or args.local_file or args.config_file or (args.config_fd is not None and args.config_fd >= 0)
    )
    _clean_stale_cache_dir(cache_dir, keep_paths=set() if has_extract_src else {boot_path})
    boot_meta: Optional[dict[str, Any]] = None
    if has_extract_src:
        boot_meta = _extract_boot_to_file(args, boot_path, blob_meta_out=blob_meta_path, include_url_in_meta=False)
    elif not os.path.isfile(boot_path):
        raise ValueError("--boot file missing and no --url/--config-fd/--local-file provided")

    t0 = time.monotonic()
    mode_used = "fuse"
    if args.mode in ("auto", "fscache") and _fscache_capable():
        if _mount_via_fscache(
            nydusd_bin,
            args.part,
            boot_path,
            mountpoint,
            proxy_url,
            cache_dir,
            os.path.abspath(args.pid_file),
            threads,
        ):
            mode_used = "fscache"
        elif args.mode == "fscache":
            raise RuntimeError("fscache mount requested but failed on this kernel/node")

    if mode_used != "fscache":
        _mount_via_fuse(
            nydusd_bin,
            args.part,
            boot_path,
            mountpoint,
            proxy_url,
            cache_dir,
            os.path.abspath(args.pid_file),
            threads,
            args.prefetch_files,
        )

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    sys.stderr.write(f"sbx-timing: phase=nydus_mount mode={mode_used} part={args.part} ms={elapsed_ms}\n")
    out = {
        "part": args.part,
        "mode": mode_used,
        "mount": mountpoint,
        "mountMs": elapsed_ms,
        **({"tocRtts": boot_meta["tocRtts"], "sizeBytes": boot_meta["sizeBytes"]} if boot_meta else {}),
    }
    print(json.dumps(out))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="sbx Nydus RAFS v6 snapshot/mount helper")
    sub = p.add_subparsers(dest="cmd", required=True)

    pk = sub.add_parser("pack", help="Pack directory into single --blob-inline-meta .nydus file")
    pk.add_argument("--src", required=True)
    pk.add_argument("-o", "--output", required=True)
    pk.add_argument("--prefix", default="")
    pk.add_argument("--exclude-throwaway", action="store_true")
    pk.add_argument("--live", action="store_true")
    pk.add_argument("--chunk-size", type=int, default=DEFAULT_CHUNK_SIZE)
    pk.add_argument("--batch-size", type=int, default=DEFAULT_BATCH_SIZE)
    pk.add_argument("--compressor", choices=("lz4_block", "zstd", "none"), default="lz4_block")
    pk.add_argument("--meta-out", default="")
    pk.add_argument("--nydus-image", default="")

    ins = sub.add_parser("inspect", help="Inspect Nydus inline-meta trailer TOC")
    ins.add_argument("--file", default="")
    ins.add_argument("--url", default="")

    eb = sub.add_parser("extract-boot", help="Fetch trailer in 1 RTT and extract verified image.boot")
    eb.add_argument("--out", required=True)
    eb.add_argument("--config-fd", type=int, default=-1)
    eb.add_argument("--url", default="")
    eb.add_argument("--fallback-url", default="")
    eb.add_argument("--local-file", default="")
    eb.add_argument("--refresh-url", default="")
    eb.add_argument("--refresh-token-file", default="")
    eb.add_argument("--toc-hint", type=int, default=0)
    eb.add_argument("--meta-out", default="")
    eb.add_argument("--part", default="")

    prx = sub.add_parser("proxy", help="Run loopback HTTP/1.1 Range proxy with auth refresh + SIGHUP reload")
    prx.add_argument("--config-fd", type=int, default=-1)
    prx.add_argument("--config-file", default="")
    prx.add_argument("--port-file", required=True)
    prx.add_argument("--pid-file", required=True)
    prx.add_argument("--daemon", action="store_true")

    mnt = sub.add_parser("mount", help="Mount extracted .boot via EROFS-fscache (auto) or cached nydusd FUSE")
    mnt.add_argument("--part", required=True)
    mnt.add_argument("--boot", default="")
    mnt.add_argument("--mount", required=True)
    mnt.add_argument("--proxy-url", required=True)
    mnt.add_argument("--cache-dir", required=True)
    mnt.add_argument("--pid-file", required=True)
    mnt.add_argument("--nydusd", default="")
    mnt.add_argument("--mode", choices=("auto", "fscache", "fuse"), default="auto")
    mnt.add_argument("--threads", type=int, default=4)
    mnt.add_argument("--prefetch-files", default="")
    mnt.add_argument("--config-fd", type=int, default=-1)
    mnt.add_argument("--config-file", default="")
    mnt.add_argument("--url", default="")
    mnt.add_argument("--fallback-url", default="")
    mnt.add_argument("--local-file", default="")
    mnt.add_argument("--refresh-url", default="")
    mnt.add_argument("--refresh-token-file", default="")
    mnt.add_argument("--toc-hint", type=int, default=0)
    mnt.add_argument("--meta-out", default="")

    dmn = sub.add_parser("daemon", help="Run combined loopback Range proxy + UNIX control socket daemon")
    dmn.add_argument("--control-sock", required=True)
    dmn.add_argument("--config-fd", type=int, default=-1)
    dmn.add_argument("--config-file", default="")
    dmn.add_argument("--port-file", required=True)
    dmn.add_argument("--pid-file", required=True)
    dmn.add_argument("--mount-request", default="")
    dmn.add_argument("--mount-response", default="")
    dmn.add_argument("--nydusd", default="")
    dmn.add_argument("--nydus-root", default="")
    dmn.add_argument("--nydusd-pid-file", default="")
    dmn.add_argument("--fuse-threads", type=int, default=4)
    dmn.add_argument("--daemon", action="store_true")

    return p


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.cmd == "pack":
        return cmd_pack(args)
    if args.cmd == "inspect":
        return cmd_inspect(args)
    if args.cmd == "extract-boot":
        return cmd_extract_boot(args)
    if args.cmd == "proxy":
        return cmd_proxy(args)
    if args.cmd == "daemon":
        return cmd_daemon(args)
    if args.cmd == "mount":
        return cmd_mount(args)
    parser.error(f"unknown command: {args.cmd}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
