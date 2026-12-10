"""Node-local immutable blob cache DaemonSet for AWS Nitro Sandboxes (Tier 2).

Stores immutable snapshot and overlay archives (`snapshots/<id>.tar.<ext>`,
`overlays/<id>.tar.<ext>`) on the node's fast local disk behind a Service with
`internalTrafficPolicy: Local`. Requests require short-lived HMAC-SHA256
capability query parameters signed by `<pod>-snapshot` or the control plane,
keeping AWS credentials out of sandboxes while serving same-node wakes straight
from node disk/page-cache via zero-copy `os.sendfile()`:

    GET  /health                                              -> 200 ok (probes)
    GET  /stats?exp=...&sig=...                               -> cache & pin stats (STATS HMAC over "_stats")
    HEAD /blobs/<key>?exp=...&sig=...                         -> 200 + Content-Length + X-Sbx-Pinned or 404
    GET  /blobs/<key>?exp=...&sig=...                         -> stream cached blob (Range + sendfile) or 404
    GET  /blobs/<key>?exp=...&sig=...&origin=<url>[&peer=<url>][&origin_exp=...&origin_sig=...]
                                                              -> pull-through singleflight fetch (peer -> origin) + cache + stream
    PUT  /blobs/<key>?exp=...&sig=...[&pin=pending_s3]        -> write immutable blob to cache with LRU eviction + optional pending_s3 pin
    POST /warm/<key>?exp=...&sig=...                          -> async warm from signed URL {"url": "...", "pin": true?}
    POST /pin/<key>?exp=...&sig=...                           -> pin cached blob {"kind": "user"|"pending_s3"}
    DELETE /pin/<key>?exp=...&sig=...[&kind=user|pending_s3]  -> remove pin kind (or all pins)

Python 3.12 standard library only (runs on public.ecr.aws/docker/library/python:3.12-slim-bookworm).
"""

from __future__ import annotations

from collections import OrderedDict
import base64
import concurrent.futures
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor
import errno
import hashlib
import hmac
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
import re
import selectors
import signal
import socket
import socketserver
import ssl
import sys
import threading
import time
import urllib.parse
import uuid


BLOB_KEY_RE = re.compile(r"^(?:snapshots|overlays)/[a-z0-9][a-z0-9._-]{0,120}\Z")
CONTENT_RANGE_RE = re.compile(r"^bytes\s+(\d+)-(\d+)/(\d+)\Z", re.I)
CONTENT_RANGE_STAR_RE = re.compile(r"^bytes\s+\*/(\d+)\Z", re.I)
SUFFIX_RANGE_RE = re.compile(r"^bytes=-(\d+)\Z", re.I)
EXPLICIT_RANGE_RE = re.compile(r"^bytes=(\d+)-(\d*)\Z", re.I)
HEX_CHUNK_RE = re.compile(rb"^[0-9a-fA-F]{1,16}\Z")
DIGITS_RE = re.compile(r"^\d+\Z")

STREAM_CHUNK = 1024 * 1024
PUT_STREAM_CHUNK = 4 * 1024 * 1024
SENDFILE_CHUNK = 64 * 1024 * 1024
DEFAULT_MAX_BYTES = 80 * 1024 * 1024 * 1024
DEFAULT_RANGE_THRESHOLD = 16 * 1024 * 1024
DEFAULT_RANGE_CHUNK = 8 * 1024 * 1024
DEFAULT_RANGE_WORKERS = 8
DEFAULT_SPARSE_WINDOW = 256 * 1024
DEFAULT_SPARSE_COALESCE = 2 * 1024 * 1024
DEFAULT_PEER_PORT = 8081
PEER_CONNECT_TIMEOUT = 0.3
PEER_READ_TIMEOUT = 15.0
MAX_WARM_BODY = 16 * 1024
MAX_LINE_BYTES = 8192
MAX_TRAILERS = 64
WARM_TIMEOUT = 30.0
PULL_THROUGH_TIMEOUT = 180.0
SOCKET_TIMEOUT_S = 60.0
UTIME_THROTTLE_S = 60.0
VALID_PIN_KINDS = ("user", "pending_s3")
RFC1918_NETWORKS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)


def log(*parts: object) -> None:
    print(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), *parts, flush=True)


def validate_blob_key(key: str) -> bool:
    return bool(key) and ".." not in key and bool(BLOB_KEY_RE.match(key))


def digest_for_key(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def _is_public_ip(raw: str) -> bool:
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_global and not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_origin_url(
    url: str,
    *,
    allow_insecure: bool = False,
    allow_private: bool = False,
    resolve_dns: bool = False,
) -> tuple[bool, str]:
    """Validate pull-through / warm origin URL against SSRF (scheme, host, private/IMDS IPs)."""
    if not url or len(url) > MAX_WARM_BODY:
        return False, "invalid origin url length"
    parsed = urllib.parse.urlsplit(url)
    try:
        parsed_port = parsed.port
    except ValueError:
        return False, "invalid origin port"
    if parsed_port is not None and not (1 <= parsed_port <= 65535):
        return False, "invalid origin port"
    allowed_schemes = ("https", "http") if allow_insecure else ("https",)
    if parsed.scheme not in allowed_schemes:
        return False, "origin url must use https"
    if parsed.username is not None or parsed.password is not None:
        return False, "origin url must not contain credentials"
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return False, "origin url missing hostname"
    if not allow_private:
        if host in ("localhost", "metadata.google.internal") or host.endswith(
            (".localhost", ".local", ".internal", ".cluster.local")
        ):
            return False, "origin host is not allowed"
        try:
            ipaddress.ip_address(host)
            is_ip = True
        except ValueError:
            is_ip = False
        if is_ip:
            if not _is_public_ip(host):
                return False, "origin ip is not public"
        elif resolve_dns:
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            try:
                infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            except OSError:
                return False, "origin hostname did not resolve"
            if not infos:
                return False, "origin hostname did not resolve"
            for info in infos:
                addr = info[4][0]
                if not _is_public_ip(addr):
                    return False, "origin resolved to non-public ip"
    return True, ""


class PayloadTooLargeError(Exception):
    pass


class InsufficientStorageError(Exception):
    pass


class _OriginValidationError(ValueError):
    pass


class _OriginHttpError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


class _OriginRangeUnsatisfiable(Exception):
    def __init__(self, total_size: int) -> None:
        super().__init__(f"unsatisfiable range for total={total_size}")
        self.total_size = total_size


class _OriginETagMismatch(Exception):
    pass


def resolve_origin_url(
    url: str,
    *,
    allow_insecure: bool = False,
    allow_private: bool = False,
) -> tuple[urllib.parse.SplitResult, str]:
    """Validate `url` and resolve DNS once, returning `(parsed, pinned_ip)`."""
    ok, reason = validate_origin_url(
        url,
        allow_insecure=allow_insecure,
        allow_private=allow_private,
        resolve_dns=False,
    )
    if not ok:
        raise _OriginValidationError(reason)
    parsed = urllib.parse.urlsplit(url)
    host = (parsed.hostname or "").strip().rstrip(".")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as e:
        raise _OriginValidationError("origin hostname did not resolve") from e
    if not infos:
        raise _OriginValidationError("origin hostname did not resolve")
    if not allow_private:
        for info in infos:
            addr = info[4][0]
            if not _is_public_ip(addr):
                raise _OriginValidationError("origin resolved to non-public ip")
    return parsed, str(infos[0][4][0])


class _PinnedHTTPMixin:
    """Connect TCP directly to a pre-validated pinned IP while preserving Host/SNI."""

    def _connect_pinned(self) -> None:
        sys.audit("http.client.connect", self, self.host, self.port)  # type: ignore[attr-defined]
        self.sock = self._create_connection(  # type: ignore[attr-defined]
            (self._pinned_ip, self.port),  # type: ignore[attr-defined]
            self.timeout,  # type: ignore[attr-defined]
            self.source_address,  # type: ignore[attr-defined]
        )
        try:
            self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError as e:
            if e.errno != errno.ENOPROTOOPT:
                raise
        if self._tunnel_host:  # type: ignore[attr-defined]
            self._tunnel()  # type: ignore[attr-defined]


class _PinnedHTTPConnection(_PinnedHTTPMixin, http.client.HTTPConnection):
    def __init__(self, host: str, port: int, pinned_ip: str, timeout: float) -> None:
        super().__init__(host, port, timeout=timeout)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        self._connect_pinned()


class _PinnedHTTPSConnection(_PinnedHTTPMixin, http.client.HTTPSConnection):
    def __init__(self, host: str, port: int, pinned_ip: str, timeout: float) -> None:
        super().__init__(host, port, timeout=timeout)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        self._connect_pinned()
        server_hostname = self._tunnel_host if self._tunnel_host else self.host
        raw_sock = self.sock
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=server_hostname)
        except Exception:
            if raw_sock is not None:
                try:
                    raw_sock.close()
                except OSError:
                    pass
            self.sock = None
            raise


def _close_conn_quietly(conn: http.client.HTTPConnection | None) -> None:
    if conn is not None:
        try:
            conn.close()
        except Exception:
            pass


def _conn_is_healthy(conn: http.client.HTTPConnection) -> bool:
    sock = getattr(conn, "sock", None)
    if sock is None:
        return False
    try:
        if sock.fileno() < 0:
            return False
    except OSError:
        return False
    pending_fn = getattr(sock, "pending", None)
    if pending_fn is not None:
        try:
            if pending_fn() > 0:
                return False
        except OSError:
            return False
    try:
        with selectors.DefaultSelector() as sel:
            sel.register(sock, selectors.EVENT_READ)
            if sel.select(0):
                return False
    except (OSError, ValueError):
        return False
    return True


_STALE_REUSE_EXCS = (
    http.client.RemoteDisconnected,
    http.client.BadStatusLine,
    http.client.CannotSendRequest,
    http.client.ResponseNotReady,
    BrokenPipeError,
    ConnectionResetError,
    EOFError,
    OSError,
)


class _OriginConnPool:
    """Thread-safe keep-alive HTTP/HTTPS connection pool keyed by (scheme, host, port, pinned_ip)."""

    def __init__(
        self,
        *,
        max_per_key: int = 16,
        max_total: int = 64,
        idle_ttl: float = 45.0,
    ) -> None:
        self._max_per_key = max(1, int(max_per_key))
        self._max_total = max(1, int(max_total))
        self._idle_ttl = max(0.5, float(idle_ttl))
        self._lock = threading.Lock()
        self._pool: dict[tuple[str, str, int, str], list[tuple[float, http.client.HTTPConnection]]] = {}
        self._total = 0
        self._reuses = 0
        self._misses = 0
        self._closed = False

    @staticmethod
    def _key(parsed: urllib.parse.SplitResult, pinned_ip: str) -> tuple[str, str, int, str]:
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").lower()
        default_port = 443 if scheme == "https" else 80
        port = parsed.port or default_port
        return (scheme, host, port, pinned_ip)

    def acquire(
        self,
        parsed: urllib.parse.SplitResult,
        pinned_ip: str,
        connect_timeout: float,
        read_timeout: float,
        *,
        allow_reuse: bool = True,
    ) -> tuple[http.client.HTTPConnection, bool]:
        key = self._key(parsed, pinned_ip)
        while allow_reuse:
            cand: http.client.HTTPConnection | None = None
            cand_ts = 0.0
            with self._lock:
                if self._closed:
                    break
                bucket = self._pool.get(key)
                if not bucket:
                    break
                cand_ts, cand = bucket.pop()
                self._total = max(0, self._total - 1)
                if not bucket:
                    self._pool.pop(key, None)
            now = time.monotonic()
            if (now - cand_ts) > self._idle_ttl or not _conn_is_healthy(cand):
                _close_conn_quietly(cand)
                continue
            try:
                cand.timeout = read_timeout
                if cand.sock is not None:
                    cand.sock.settimeout(read_timeout)
            except OSError:
                _close_conn_quietly(cand)
                continue
            with self._lock:
                self._reuses += 1
            return cand, True

        with self._lock:
            self._misses += 1
        conn = _open_origin_conn(parsed, pinned_ip, connect_timeout)
        try:
            conn.connect()
            conn.timeout = read_timeout
            if conn.sock is not None:
                conn.sock.settimeout(read_timeout)
        except BaseException:
            _close_conn_quietly(conn)
            raise
        return conn, False

    def release(self, parsed: urllib.parse.SplitResult, pinned_ip: str, conn: http.client.HTTPConnection) -> None:
        if getattr(conn, "sock", None) is None:
            _close_conn_quietly(conn)
            return
        key = self._key(parsed, pinned_ip)
        now = time.monotonic()
        to_close: list[http.client.HTTPConnection] = []
        with self._lock:
            if self._closed:
                to_close.append(conn)
            else:
                for k in list(self._pool.keys()):
                    b = self._pool[k]
                    fresh: list[tuple[float, http.client.HTTPConnection]] = []
                    for ts, c in b:
                        if (now - ts) > self._idle_ttl:
                            to_close.append(c)
                            self._total = max(0, self._total - 1)
                        else:
                            fresh.append((ts, c))
                    if fresh:
                        self._pool[k] = fresh
                    else:
                        self._pool.pop(k, None)
                bucket = self._pool.setdefault(key, [])
                while len(bucket) >= self._max_per_key:
                    _ts, evicted = bucket.pop(0)
                    self._total = max(0, self._total - 1)
                    to_close.append(evicted)
                while self._total >= self._max_total:
                    oldest_key: tuple[str, str, int, str] | None = None
                    oldest_ts = float("inf")
                    for k, b in self._pool.items():
                        if b and b[0][0] < oldest_ts:
                            oldest_ts = b[0][0]
                            oldest_key = k
                    if oldest_key is None:
                        break
                    b = self._pool[oldest_key]
                    _ts, evicted = b.pop(0)
                    if not b:
                        self._pool.pop(oldest_key, None)
                    self._total = max(0, self._total - 1)
                    to_close.append(evicted)
                bucket = self._pool.setdefault(key, [])
                bucket.append((now, conn))
                self._total += 1
        for c in to_close:
            _close_conn_quietly(c)

    def stats(self) -> tuple[int, int, int]:
        with self._lock:
            idle = sum(len(b) for b in self._pool.values())
            return self._reuses, self._misses, idle

    def close_all(self) -> None:
        to_close: list[http.client.HTTPConnection] = []
        with self._lock:
            self._closed = True
            for b in self._pool.values():
                for _ts, c in b:
                    to_close.append(c)
            self._pool.clear()
            self._total = 0
        for c in to_close:
            _close_conn_quietly(c)


def _send_range_get_with_pool(
    pool: _OriginConnPool | None,
    parsed: urllib.parse.SplitResult,
    pinned_ip: str,
    target: str,
    req_headers: dict[str, str],
    connect_timeout: float,
    read_timeout: float,
) -> tuple[http.client.HTTPConnection, http.client.HTTPResponse]:
    """Issue a Range GET using a pooled keep-alive socket, retrying once fresh on stale closure."""
    max_tries = 2 if pool is not None else 1
    for reuse_try in range(max_tries):
        if pool is not None:
            conn, reused = pool.acquire(
                parsed,
                pinned_ip,
                connect_timeout,
                read_timeout,
                allow_reuse=(reuse_try == 0),
            )
        else:
            conn = _open_origin_conn(parsed, pinned_ip, read_timeout)
            reused = False
        try:
            conn.request("GET", target, headers=req_headers)
            resp = conn.getresponse()
            return conn, resp
        except _STALE_REUSE_EXCS:
            _close_conn_quietly(conn)
            if reused and reuse_try == 0:
                continue
            raise
        except BaseException:
            _close_conn_quietly(conn)
            raise
    raise RuntimeError("unreachable")


class _InflightFetch:
    """Singleflight state shared by concurrent pull-through/warm callers for one key."""

    def __init__(self, key: str, pin_kind: str | None = None) -> None:
        self.key = key
        self.pin_kind = pin_kind
        self.event = threading.Event()
        self.ok = False
        self.status = 502
        self.error = ""
        self.size = 0
        self.source = ""


class _WindowFlight:
    """Singleflight state for one or more missing sparse windows being fetched from peer/origin."""

    def __init__(self) -> None:
        self.event = threading.Event()
        self.ok = False
        self.status = 502
        self.error = ""
        self.source = ""


class _SparseInitFlight:
    """Singleflight state for initial Range discovery & creation of a sparse blob."""

    def __init__(self, key: str) -> None:
        self.key = key
        self.event = threading.Event()
        self.ok = False
        self.status = 502
        self.error = ""
        self.entry: _SparseBlob | None = None
        self.source = ""
        self.unsatisfiable_total: int | None = None


class _SparseBlob:
    """Sparse NVMe file backed by a fixed-window presence bitmap for on-demand Range caching."""

    def __init__(
        self,
        digest: str,
        key: str,
        data_path: str,
        meta_path: str,
        total_size: int,
        window_size: int,
        *,
        fd: int = -1,
        bitmap: bytearray | None = None,
        tail_cached_from: int | None = None,
        etag: str = "",
    ) -> None:
        self.digest = digest
        self.key = key
        self.data_path = data_path
        self.meta_path = meta_path
        self.total_size = int(total_size)
        self.window_size = max(1, int(window_size))
        self.num_windows = (self.total_size + self.window_size - 1) // self.window_size if self.total_size > 0 else 0
        bmap_len = (self.num_windows + 7) // 8
        if bitmap is not None and len(bitmap) == bmap_len:
            self.bitmap = bytearray(bitmap)
        else:
            self.bitmap = bytearray(bmap_len)
        self.tail_cached_from = self.total_size if tail_cached_from is None else max(0, min(self.total_size, int(tail_cached_from)))
        self.etag = etag
        self.fd = fd
        self.superseded = False
        self.unlinked = False
        self.lock = threading.Lock()
        self.inflight_windows: dict[int, _WindowFlight] = {}
        self.active_ops = 0
        self.dirty_writes = 0
        self.present_windows = 0
        self.cached_bytes = 0
        self._recompute_counts()

    def close_fd(self) -> None:
        fd = self.fd
        if fd >= 0:
            self.fd = -1
            try:
                os.close(fd)
            except OSError:
                pass

    def _window_bounds(self, idx: int) -> tuple[int, int]:
        ws = idx * self.window_size
        we = min(self.total_size, ws + self.window_size)
        return ws, we

    def has_window(self, idx: int) -> bool:
        if idx < 0 or idx >= self.num_windows:
            return False
        return bool(self.bitmap[idx >> 3] & (1 << (idx & 7)))

    def _recompute_counts(self) -> None:
        present = 0
        cached = 0
        for idx in range(self.num_windows):
            ws, we = self._window_bounds(idx)
            if self.has_window(idx):
                present += 1
                cached += we - ws
            elif we > self.tail_cached_from:
                cached += we - max(ws, self.tail_cached_from)
        self.present_windows = present
        self.cached_bytes = cached

    def record_written_span(self, r_start: int, r_end: int) -> int:
        """Update bitmap and tail_cached_from for bytes `[r_start, r_end]`. Returns newly added cached_bytes."""
        if self.total_size <= 0 or r_end < r_start:
            return 0
        old_bytes = self.cached_bytes
        if r_end >= self.total_size - 1 and r_start < self.tail_cached_from:
            self.tail_cached_from = max(0, r_start)
        w0 = max(0, r_start // self.window_size)
        w1 = min(self.num_windows - 1, r_end // self.window_size)
        for idx in range(w0, w1 + 1):
            ws, we = self._window_bounds(idx)
            if r_start <= ws and (r_end + 1) >= we:
                self.bitmap[idx >> 3] |= 1 << (idx & 7)
        self._recompute_counts()
        self.dirty_writes += 1
        return max(0, self.cached_bytes - old_bytes)

    def covers_range(self, start: int, end: int) -> bool:
        if start > end:
            return True
        if start >= self.tail_cached_from:
            return True
        check_end = min(end, self.tail_cached_from - 1)
        w0 = start // self.window_size
        w1 = check_end // self.window_size
        for idx in range(w0, w1 + 1):
            if not self.has_window(idx):
                return False
        return True

    def is_complete(self) -> bool:
        if self.num_windows == 0:
            return True
        return self.present_windows >= self.num_windows or self.tail_cached_from == 0

    def to_meta_dict(self) -> dict[str, object]:
        return {
            "version": 1,
            "key": self.key,
            "digest": self.digest,
            "totalSize": self.total_size,
            "windowSize": self.window_size,
            "tailCachedFrom": self.tail_cached_from,
            "etag": self.etag,
            "bitmapB64": base64.b64encode(bytes(self.bitmap)).decode("ascii"),
        }


def _open_origin_conn(parsed: urllib.parse.SplitResult, pinned_ip: str, timeout: float) -> http.client.HTTPConnection:
    host = parsed.hostname or ""
    if parsed.scheme == "http":
        return _PinnedHTTPConnection(host, parsed.port or 80, pinned_ip, timeout=timeout)
    if parsed.scheme == "https":
        return _PinnedHTTPSConnection(host, parsed.port or 443, pinned_ip, timeout=timeout)
    raise ValueError(f"unsupported scheme: {parsed.scheme}")


def _url_target(parsed: urllib.parse.SplitResult) -> str:
    target = parsed.path or "/"
    if parsed.query:
        target = f"{target}?{parsed.query}"
    return target


def _pwrite_all(fd: int, data: bytes | bytearray | memoryview, offset: int, store: "BlobStore | None" = None) -> None:
    pos = 0
    view = memoryview(data)
    while pos < len(view):
        try:
            n = os.pwrite(fd, view[pos:], offset + pos)
        except OSError as e:
            if e.errno == errno.ENOSPC and store is not None and store.evict_for_enospc(len(view) - pos):
                continue
            raise
        if n <= 0:
            raise OSError("short pwrite on range chunk")
        pos += n


def _ftruncate_retry(fd: int, total: int, store: "BlobStore | None" = None) -> None:
    while True:
        try:
            os.ftruncate(fd, total)
            return
        except OSError as e:
            if e.errno == errno.ENOSPC and store is not None and store.evict_for_enospc(total):
                continue
            raise


def _fetch_and_pwrite_origin_range(
    parsed: urllib.parse.SplitResult,
    pinned_ip: str,
    start: int,
    end: int,
    total: int,
    fd: int,
    timeout: float,
    cancel_event: threading.Event,
    expected_etag: str = "",
    store: "BlobStore | None" = None,
) -> None:
    target = _url_target(parsed)
    expected = end - start + 1
    last_err: Exception | None = None
    for attempt in range(4):
        if cancel_event.is_set():
            raise RuntimeError("ranged origin fetch cancelled")
        conn: http.client.HTTPConnection | None = None
        released = False
        try:
            pool = store._origin_pool if store is not None else None
            conn, resp = _send_range_get_with_pool(
                pool,
                parsed,
                pinned_ip,
                target,
                {"Range": f"bytes={start}-{end}", "Connection": "keep-alive"},
                min(5.0, timeout),
                timeout,
            )
            if resp.status == 200 and start > 0:
                raise _OriginHttpError(502, "origin ignored Range header")
            if resp.status != 206:
                body = resp.read(256).decode("utf-8", errors="replace")[:200]
                if resp.status in (500, 502, 503, 504) and attempt < 3:
                    if cancel_event.wait(0.2 * (2**attempt)):
                        raise RuntimeError("ranged origin fetch cancelled")
                    continue
                raise _OriginHttpError(404 if resp.status == 404 else 502, f"origin HTTP {resp.status}: {body}")

            cr_hdr = resp.getheader("Content-Range")
            if cr_hdr is None:
                raise _OriginHttpError(502, f"missing Content-Range for {start}-{end}/{total}")
            m = CONTENT_RANGE_RE.match(cr_hdr.strip())
            if not m or int(m.group(1)) != start or int(m.group(2)) != end or int(m.group(3)) != total:
                raise _OriginHttpError(502, f"unexpected Content-Range {cr_hdr!r} for {start}-{end}/{total}")
            resp_etag = (resp.getheader("ETag") or "").strip()
            if expected_etag and resp_etag and resp_etag != expected_etag:
                raise _OriginHttpError(502, "origin ETag changed during download")

            written = 0
            while True:
                if cancel_event.is_set():
                    raise RuntimeError("ranged origin fetch cancelled")
                chunk = resp.read(STREAM_CHUNK)
                if not chunk:
                    break
                if written + len(chunk) > expected:
                    raise _OriginHttpError(502, f"oversized range {start}-{end}: > {expected}")
                _pwrite_all(fd, chunk, start + written, store=store)
                written += len(chunk)
            if written != expected:
                raise TimeoutError(f"short range {start}-{end}: got {written}, expected {expected}")
            if (
                store is not None
                and not resp.will_close
                and resp.isclosed()
                and getattr(conn, "sock", None) is not None
            ):
                store._origin_pool.release(parsed, pinned_ip, conn)
                released = True
            return
        except _OriginHttpError:
            raise
        except Exception as e:
            last_err = e
            if attempt < 3 and not cancel_event.is_set():
                if cancel_event.wait(0.2 * (2**attempt)):
                    raise RuntimeError("ranged origin fetch cancelled") from e
                continue
            break
        finally:
            if not released:
                _close_conn_quietly(conn)
    raise RuntimeError(f"range {start}-{end} failed: {last_err}")


def _stream_resp_to_file(resp: http.client.HTTPResponse, tmp_path: str, max_bytes: int) -> tuple[int, int | None]:
    """Stream an HTTP 200 response body to `tmp_path` enforcing `max_bytes` and `Content-Length` digits."""
    cl_raw = resp.getheader("Content-Length")
    expected_len: int | None = None
    if cl_raw is not None:
        cl_s = cl_raw.strip()
        if not DIGITS_RE.match(cl_s):
            raise _OriginHttpError(502, "invalid Content-Length")
        expected_len = int(cl_s)
        if expected_len > max_bytes:
            raise PayloadTooLargeError("blob exceeds max_bytes")
    size = 0
    with open(tmp_path, "wb") as out:
        while True:
            chunk = resp.read(STREAM_CHUNK)
            if not chunk:
                break
            size += len(chunk)
            if size > max_bytes:
                raise PayloadTooLargeError("blob exceeds max_bytes")
            out.write(chunk)
        out.flush()
    return size, expected_len


class BlobStore:
    """Thread-safe atomic immutable blob store with size-bounded LRU eviction and pinned tiers."""

    def __init__(
        self,
        cache_dir: str,
        max_bytes: int,
        hmac_key: bytes,
        *,
        max_pin_bytes: int | None = None,
        max_pending_s3_bytes: int | None = None,
        max_fs_fraction: float | None = None,
        pending_s3_ttl_seconds: float = 3600.0,
        drain_timeout_seconds: float = 110.0,
        peer_port: int = DEFAULT_PEER_PORT,
        allow_https_peer: bool = False,
        allow_loopback_peer: bool = False,
        allow_insecure_origin: bool = False,
        allow_private_origin: bool = False,
        range_threshold_bytes: int = DEFAULT_RANGE_THRESHOLD,
        range_chunk_bytes: int = DEFAULT_RANGE_CHUNK,
        range_workers: int = DEFAULT_RANGE_WORKERS,
        sparse_window_bytes: int = DEFAULT_SPARSE_WINDOW,
        sparse_coalesce_bytes: int = DEFAULT_SPARSE_COALESCE,
    ) -> None:
        self.cache_dir = cache_dir
        self.blobs_dir = os.path.join(cache_dir, "blobs")
        self.sparse_dir = os.path.join(cache_dir, "sparse")
        self.tmp_dir = os.path.join(cache_dir, "tmp")
        self.pins_path = os.path.join(cache_dir, "pins.json")
        os.makedirs(self.blobs_dir, exist_ok=True)
        os.makedirs(self.sparse_dir, exist_ok=True)
        os.makedirs(self.tmp_dir, exist_ok=True)
        effective_max = max(1, int(max_bytes))
        if max_fs_fraction is not None and 0.0 < float(max_fs_fraction) <= 1.0:
            try:
                stv = os.statvfs(self.cache_dir)
                fs_total = int(stv.f_blocks) * int(stv.f_frsize)
                if fs_total > 0:
                    fs_cap = max(1, int(fs_total * float(max_fs_fraction)))
                    if fs_cap < effective_max:
                        log(f"clamping max_bytes from {effective_max} to {fs_cap} ({max_fs_fraction:.2f} of fs={fs_total})")
                        effective_max = fs_cap
            except OSError as e:
                log("statvfs clamp skipped:", e)
        self.max_bytes = effective_max
        default_pin = self.max_bytes // 2
        self.max_pin_bytes = max(0, min(self.max_bytes, int(max_pin_bytes) if max_pin_bytes is not None else default_pin))
        self.max_pending_s3_bytes = max(
            0,
            min(self.max_bytes, int(max_pending_s3_bytes) if max_pending_s3_bytes is not None else default_pin),
        )
        self.pending_s3_ttl_seconds = max(0.0, float(pending_s3_ttl_seconds))
        self.drain_timeout_seconds = max(0.0, float(drain_timeout_seconds))
        self.peer_port = int(peer_port)
        self.allow_https_peer = bool(allow_https_peer)
        self.allow_loopback_peer = bool(allow_loopback_peer)
        self.hmac_key = hmac_key
        self.allow_insecure_origin = bool(allow_insecure_origin)
        self.allow_private_origin = bool(allow_private_origin)
        self.range_threshold_bytes = max(1, int(range_threshold_bytes))
        self.range_chunk_bytes = max(1, int(range_chunk_bytes))
        self.range_workers = max(1, int(range_workers))
        self.sparse_window_bytes = max(4096, int(sparse_window_bytes))
        self.sparse_coalesce_bytes = max(self.sparse_window_bytes, int(sparse_coalesce_bytes))
        self._lock = threading.Lock()
        self._pending_s3_cond = threading.Condition(self._lock)
        self._pins_io_lock = threading.Lock()
        self._pins_cond = threading.Condition(self._lock)
        self._pins_gen = 0
        self._pins_flushed_gen = 0
        self._pins_flush_count = 0
        self._last_pins_error_errno: int | None = None
        self._pins_stop = False
        self._pins_thread: threading.Thread | None = None
        self._shutting_down = False
        self._lru: OrderedDict[str, tuple[str, int]] = OrderedDict()
        self._lru_seq: dict[str, int] = {}
        self._sparse: OrderedDict[str, _SparseBlob] = OrderedDict()
        self._sparse_seq: dict[str, int] = {}
        self._access_seq = 0
        self._sparse_init: dict[str, _SparseInitFlight] = {}
        self._sparse_window_hits = 0
        self._sparse_window_misses = 0
        self._sparse_peer_hits = 0
        self._sparse_origin_hits = 0
        self._pins: dict[str, set[str]] = {}
        self._pending_s3_since: dict[str, float] = {}
        self._user_pin_order: OrderedDict[str, None] = OrderedDict()
        self._last_utime: dict[str, float] = {}
        self._total_bytes = 0
        self._reserved_bytes = 0
        self._etags: dict[str, str] = {}
        self._inflight: dict[str, _InflightFetch] = {}
        self._warm_inflight: dict[str, _InflightFetch] = {}
        self._warm_pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="blob-warm")
        self._origin_pool = _OriginConnPool()

        self._cleanup_tmp()
        self._load_pins()
        self._scan_existing()
        if self._pins_gen > 0:
            self.flush_pins_sync()
        self._pins_thread = threading.Thread(
            target=self._pin_flusher_loop,
            name="blob-pins-flush",
            daemon=True,
        )
        self._pins_thread.start()

    def _cleanup_tmp(self) -> None:
        try:
            with os.scandir(self.tmp_dir) as it:
                for entry in it:
                    try:
                        if entry.is_file(follow_symlinks=False):
                            os.unlink(entry.path)
                    except OSError:
                        pass
        except OSError:
            pass
        try:
            with os.scandir(self.cache_dir) as it:
                for entry in it:
                    if entry.name.startswith("pins.json.") and entry.name.endswith(".tmp"):
                        try:
                            if entry.is_file(follow_symlinks=False):
                                os.unlink(entry.path)
                        except OSError:
                            pass
        except OSError:
            pass
        for root, _dirs, files in os.walk(self.sparse_dir, followlinks=False):
            for name in files:
                if ".tmp" in name:
                    try:
                        os.unlink(os.path.join(root, name))
                    except OSError:
                        pass

    def _load_pins(self) -> None:
        if not os.path.isfile(self.pins_path):
            return
        try:
            with open(self.pins_path, encoding="utf-8") as f:
                data = json.load(f)
        except Exception as e:
            log("pins.json load ignored:", e)
            return
        raw_pins = data.get("pins") if isinstance(data, dict) and isinstance(data.get("pins"), dict) else data
        raw_since = data.get("pendingS3Since") if isinstance(data, dict) and isinstance(data.get("pendingS3Since"), dict) else {}
        if not isinstance(raw_pins, dict):
            return
        now = time.time()
        with self._lock:
            for digest, kinds in raw_pins.items():
                if not isinstance(digest, str) or not digest:
                    continue
                valid: set[str] = set()
                if isinstance(kinds, list):
                    for k in kinds:
                        if isinstance(k, str) and k in VALID_PIN_KINDS:
                            valid.add(k)
                elif isinstance(kinds, str) and kinds in VALID_PIN_KINDS:
                    valid.add(kinds)
                if valid:
                    self._pins[digest] = valid
                    if "user" in valid:
                        self._user_pin_order[digest] = None
                    if "pending_s3" in valid:
                        ts = raw_since.get(digest)
                        self._pending_s3_since[digest] = float(ts) if isinstance(ts, (int, float)) and ts > 0 else now

    def _mark_pins_dirty_locked(self) -> int:
        self._pins_gen += 1
        self._pins_cond.notify_all()
        return self._pins_gen

    def _snapshot_pins_if_dirty(self, min_gen: int | None = None) -> tuple[int, dict] | None:
        with self._lock:
            if min_gen is not None and self._pins_flushed_gen >= min_gen:
                return None
            if self._pins_flushed_gen >= self._pins_gen:
                return None
            gen = self._pins_gen
            payload = {
                "version": 2,
                "pins": {d: sorted(kinds) for d, kinds in self._pins.items() if kinds},
                "pendingS3Since": {
                    d: ts
                    for d, ts in self._pending_s3_since.items()
                    if d in self._pins and "pending_s3" in self._pins[d]
                },
            }
            return gen, payload

    def _write_pins_payload(self, payload: dict) -> bool:
        tmp = f"{self.pins_path}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
        try:
            raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            fd = os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
            try:
                view = memoryview(raw)
                written = 0
                while written < len(raw):
                    n = os.write(fd, view[written:])
                    if n <= 0:
                        raise OSError("short write saving pins.json")
                    written += n
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp, self.pins_path)
            self._last_pins_error_errno = None
            return True
        except OSError as e:
            self._last_pins_error_errno = e.errno
            log("pins.json save error:", e)
            try:
                os.unlink(tmp)
            except OSError:
                pass
            return False

    def _flush_pins_once(self, min_gen: int | None = None) -> bool:
        """Snapshot dirty pins under _lock, then write + fsync + replace outside _lock."""
        with self._pins_io_lock:
            snap = self._snapshot_pins_if_dirty(min_gen=min_gen)
            if snap is None:
                return False
            gen, payload = snap
            self._last_pins_error_errno = None
            ok = self._write_pins_payload(payload)
            with self._lock:
                if ok:
                    if gen > self._pins_flushed_gen:
                        self._pins_flushed_gen = gen
                    self._pins_flush_count += 1
                    self._last_pins_error_errno = None
                self._pins_cond.notify_all()
            return ok

    def ensure_pins_durable(self, target_gen: int) -> tuple[bool, int | None]:
        """Synchronously flush pins.json until flushed_gen >= target_gen or return (False, errno)."""
        if target_gen <= 0:
            return True, None
        while True:
            with self._lock:
                if self._pins_flushed_gen >= target_gen:
                    return True, None
            self._flush_pins_once(min_gen=target_gen)
            with self._lock:
                if self._pins_flushed_gen >= target_gen:
                    return True, None
                return False, self._last_pins_error_errno

    def flush_pins_sync(self) -> int:
        """Synchronously persist all pending pin mutations up to the current generation."""
        with self._lock:
            target_gen = self._pins_gen
        while True:
            with self._lock:
                if self._pins_flushed_gen >= target_gen:
                    return self._pins_flushed_gen
            if not self._flush_pins_once(min_gen=target_gen):
                with self._lock:
                    return self._pins_flushed_gen

    def _pin_flusher_loop(self) -> None:
        while True:
            with self._pins_cond:
                while not self._pins_stop and self._pins_flushed_gen >= self._pins_gen:
                    self._pins_cond.wait(timeout=1.0)
                stopping = self._pins_stop
                dirty = self._pins_flushed_gen < self._pins_gen
            if dirty:
                ok = self._flush_pins_once()
                if not ok:
                    with self._pins_cond:
                        if self._pins_stop:
                            return
                        if self._pins_flushed_gen < self._pins_gen:
                            self._pins_cond.wait(timeout=0.5)
                continue
            if stopping:
                return

    def _expire_stale_pending_s3_locked(self, now: float | None = None) -> int:
        if self.pending_s3_ttl_seconds <= 0 or not self._pending_s3_since:
            return 0
        cur = time.time() if now is None else now
        expired = [d for d, since in self._pending_s3_since.items() if (cur - since) >= self.pending_s3_ttl_seconds]
        if not expired:
            return 0
        for digest in expired:
            self._pending_s3_since.pop(digest, None)
            kinds = self._pins.get(digest)
            if kinds and "pending_s3" in kinds:
                kinds.discard("pending_s3")
                if not kinds:
                    self._pins.pop(digest, None)
                log("expired stale pending_s3 pin:", digest[:16])
        self._mark_pins_dirty_locked()
        self._pending_s3_cond.notify_all()
        return len(expired)

    def _pending_s3_count_locked(self) -> int:
        self._expire_stale_pending_s3_locked()
        return sum(1 for d in self._lru if "pending_s3" in (self._pins.get(d) or ()))

    def is_shutting_down(self) -> bool:
        with self._lock:
            return self._shutting_down

    def begin_shutdown(self) -> int:
        with self._lock:
            self._shutting_down = True
            self._pending_s3_cond.notify_all()
            return self._pending_s3_count_locked()

    def wait_for_pending_s3_drain(self, timeout: float | None = None) -> int:
        wait_limit = self.drain_timeout_seconds if timeout is None else max(0.0, float(timeout))
        deadline = time.monotonic() + wait_limit
        with self._pending_s3_cond:
            while True:
                left = self._pending_s3_count_locked()
                if left == 0:
                    return 0
                rem = deadline - time.monotonic()
                if rem <= 0:
                    return left
                self._pending_s3_cond.wait(timeout=min(0.5, rem))

    def _sparse_paths(self, digest: str) -> tuple[str, str]:
        d_dir = os.path.join(self.sparse_dir, digest[:2])
        return os.path.join(d_dir, f"{digest}.data"), os.path.join(d_dir, f"{digest}.meta")

    def _save_sparse_meta(self, entry: _SparseBlob) -> None:
        meta_dir = os.path.dirname(entry.meta_path)
        os.makedirs(meta_dir, exist_ok=True)
        tmp = f"{entry.meta_path}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
        try:
            raw = json.dumps(entry.to_meta_dict(), separators=(",", ":")).encode("utf-8")
            fd = os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
            try:
                view = memoryview(raw)
                written = 0
                while written < len(raw):
                    n = os.write(fd, view[written:])
                    if n <= 0:
                        raise OSError("short write saving sparse meta")
                    written += n
            finally:
                os.close(fd)
            os.replace(tmp, entry.meta_path)
            entry.dirty_writes = 0
        except OSError as e:
            log("sparse meta save error:", entry.meta_path, e)
            try:
                os.unlink(tmp)
            except OSError:
                pass

    def _unlink_sparse_files(self, data_path: str, meta_path: str) -> None:
        for p in (data_path, meta_path):
            try:
                os.unlink(p)
            except FileNotFoundError:
                pass
            except OSError as e:
                log("sparse evict error:", p, e)

    def _scan_existing(self) -> None:
        found: list[tuple[int, str, str, int]] = []
        for root, _dirs, files in os.walk(self.blobs_dir, followlinks=False):
            for name in files:
                path = os.path.join(root, name)
                try:
                    st = os.lstat(path)
                except OSError:
                    continue
                if os.path.isfile(path):
                    found.append((st.st_mtime_ns, name, path, st.st_size))
        found.sort(key=lambda item: item[0])

        sparse_found: list[tuple[int, _SparseBlob]] = []
        for root, _dirs, files in os.walk(self.sparse_dir, followlinks=False):
            data_names = set()
            meta_names = set()
            for name in files:
                if name.endswith(".data"):
                    data_names.add(name[:-5])
                elif name.endswith(".meta"):
                    meta_names.add(name[:-5])
            for orphan in data_names - meta_names:
                self._unlink_sparse_files(os.path.join(root, f"{orphan}.data"), "")
            for orphan in meta_names - data_names:
                self._unlink_sparse_files("", os.path.join(root, f"{orphan}.meta"))
            for digest in sorted(data_names & meta_names):
                dpath = os.path.join(root, f"{digest}.data")
                mpath = os.path.join(root, f"{digest}.meta")
                try:
                    with open(mpath, encoding="utf-8") as mf:
                        meta = json.load(mf)
                    st = os.lstat(dpath)
                    total_size = int(meta["totalSize"])
                    window_size = int(meta["windowSize"])
                    tail_from = int(meta.get("tailCachedFrom", total_size))
                    bitmap_raw = base64.b64decode(str(meta["bitmapB64"]), validate=True)
                    key = str(meta["key"])
                    etag = str(meta.get("etag") or "")
                    if not os.path.isfile(dpath) or st.st_size != total_size or total_size <= 0:
                        raise ValueError("stale sparse file size")
                    fd = os.open(dpath, os.O_RDWR)
                    entry = _SparseBlob(
                        digest,
                        key,
                        dpath,
                        mpath,
                        total_size,
                        window_size,
                        fd=fd,
                        bitmap=bytearray(bitmap_raw),
                        tail_cached_from=tail_from,
                        etag=etag,
                    )
                    sparse_found.append((st.st_mtime_ns, entry))
                except Exception:
                    self._unlink_sparse_files(dpath, mpath)
        sparse_found.sort(key=lambda item: item[0])

        with self._lock:
            for _mtime_ns, digest, path, size in found:
                self._access_seq += 1
                self._lru[digest] = (path, size)
                self._lru_seq[digest] = self._access_seq
                self._total_bytes += size
            for _mtime_ns, entry in sparse_found:
                if entry.digest in self._lru:
                    self._unlink_sparse_files(entry.data_path, entry.meta_path)
                    continue
                self._access_seq += 1
                self._sparse[entry.digest] = entry
                self._sparse_seq[entry.digest] = self._access_seq
                self._total_bytes += entry.cached_bytes
            pruned = False
            for digest in list(self._pins.keys()):
                if digest not in self._lru:
                    self._pins.pop(digest, None)
                    self._pending_s3_since.pop(digest, None)
                    self._user_pin_order.pop(digest, None)
                    pruned = True
            self._expire_stale_pending_s3_locked()
            self._evict_locked(reserve=0)
            if pruned:
                self._mark_pins_dirty_locked()

    def _evict_locked(self, reserve: int) -> None:
        self._expire_stale_pending_s3_locked()
        if self._total_bytes + self._reserved_bytes + reserve <= self.max_bytes:
            return
        to_evict_lru: list[tuple[str, str, int]] = []
        to_evict_sparse: list[tuple[str, _SparseBlob, int]] = []
        freed = 0
        lru_cand = sorted(
            [
                (self._lru_seq.get(d, 0), d, p, sz)
                for d, (p, sz) in self._lru.items()
                if not self._pins.get(d)
            ],
            key=lambda x: x[0],
        )
        sp_cand = sorted(
            [
                (self._sparse_seq.get(d, 0), d, sp, sp.cached_bytes)
                for d, sp in self._sparse.items()
                if sp.active_ops == 0 and not self._pins.get(d)
            ],
            key=lambda x: x[0],
        )
        li = 0
        si = 0
        while (self._total_bytes + self._reserved_bytes - freed + reserve > self.max_bytes) and (
            li < len(lru_cand) or si < len(sp_cand)
        ):
            pick_sparse = False
            if li >= len(lru_cand):
                pick_sparse = True
            elif si < len(sp_cand) and sp_cand[si][0] < lru_cand[li][0]:
                pick_sparse = True
            if pick_sparse:
                _seq, d, sp, sz = sp_cand[si]
                si += 1
                to_evict_sparse.append((d, sp, sz))
                freed += sz
            else:
                _seq, d, p, sz = lru_cand[li]
                li += 1
                to_evict_lru.append((d, p, sz))
                freed += sz
        for digest, path, size in to_evict_lru:
            self._lru.pop(digest, None)
            self._lru_seq.pop(digest, None)
            self._last_utime.pop(digest, None)
            self._etags.pop(digest, None)
            self._total_bytes = max(0, self._total_bytes - size)
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
            except OSError as e:
                log("cache evict error:", path, e)
        for digest, sp, size in to_evict_sparse:
            self._sparse.pop(digest, None)
            self._sparse_seq.pop(digest, None)
            self._total_bytes = max(0, self._total_bytes - size)
            sp.superseded = True
            sp.close_fd()
            if not sp.unlinked:
                sp.unlinked = True
                self._unlink_sparse_files(sp.data_path, sp.meta_path)

    def reserve_space(self, needed_bytes: int) -> int:
        if needed_bytes <= 0:
            return 0
        with self._lock:
            self._evict_locked(reserve=needed_bytes)
            self._reserved_bytes += needed_bytes
            return needed_bytes

    def reserve_sparse_space(self, needed_bytes: int) -> int:
        if needed_bytes <= 0:
            return 0
        with self._lock:
            self._evict_locked(reserve=needed_bytes)
            if self._total_bytes + self._reserved_bytes + needed_bytes > self.max_bytes:
                raise InsufficientStorageError("cache full: pinned blobs cannot be evicted")
            self._reserved_bytes += needed_bytes
            return needed_bytes

    def release_space(self, reserved_bytes: int) -> None:
        if reserved_bytes <= 0:
            return
        with self._lock:
            self._reserved_bytes = max(0, self._reserved_bytes - reserved_bytes)

    def evict_for_enospc(self, min_bytes: int = STREAM_CHUNK) -> bool:
        to_evict_lru: list[tuple[str, str, int]] = []
        to_evict_sparse: list[tuple[str, _SparseBlob, int]] = []
        freed = 0
        with self._lock:
            self._expire_stale_pending_s3_locked()
            for digest, (path, size) in self._lru.items():
                if self._pins.get(digest):
                    continue
                to_evict_lru.append((digest, path, size))
                freed += size
                if freed >= min_bytes:
                    break
            if freed < min_bytes:
                for digest, sp in self._sparse.items():
                    if sp.active_ops != 0 or self._pins.get(digest):
                        continue
                    to_evict_sparse.append((digest, sp, sp.cached_bytes))
                    freed += sp.cached_bytes
                    if freed >= min_bytes:
                        break
            for digest, path, size in to_evict_lru:
                self._lru.pop(digest, None)
                self._lru_seq.pop(digest, None)
                self._last_utime.pop(digest, None)
                self._etags.pop(digest, None)
                self._total_bytes = max(0, self._total_bytes - size)
                try:
                    os.unlink(path)
                except FileNotFoundError:
                    pass
                except OSError as e:
                    log("cache evict error:", path, e)
            for digest, sp, size in to_evict_sparse:
                self._sparse.pop(digest, None)
                self._sparse_seq.pop(digest, None)
                self._total_bytes = max(0, self._total_bytes - size)
                sp.superseded = True
                sp.close_fd()
                if not sp.unlinked:
                    sp.unlinked = True
                    self._unlink_sparse_files(sp.data_path, sp.meta_path)
        return bool(to_evict_lru or to_evict_sparse)

    def _pinned_bytes_locked(self, kind: str) -> int:
        total = 0
        for digest, kinds in self._pins.items():
            if kind in kinds:
                entry = self._lru.get(digest)
                if entry is not None:
                    total += entry[1]
        return total

    def _set_pin_locked(self, digest: str, kind: str, *, strict_cap: bool = True) -> bool:
        entry = self._lru.get(digest)
        if entry is None:
            return False
        blob_size = entry[1]
        kinds = self._pins.get(digest)
        if kinds and kind in kinds:
            if kind == "user":
                self._user_pin_order.move_to_end(digest)
            elif kind == "pending_s3":
                self._pending_s3_since[digest] = time.time()
                self._mark_pins_dirty_locked()
            return True
        if kind == "user":
            if blob_size > self.max_pin_bytes:
                if strict_cap:
                    raise InsufficientStorageError("blob exceeds max_pin_bytes")
                return False
            used = self._pinned_bytes_locked("user")
            while self._user_pin_order and used + blob_size > self.max_pin_bytes:
                old_digest, _ = self._user_pin_order.popitem(last=False)
                old_kinds = self._pins.get(old_digest)
                if old_kinds and "user" in old_kinds:
                    old_kinds.discard("user")
                    if not old_kinds:
                        self._pins.pop(old_digest, None)
                    old_entry = self._lru.get(old_digest)
                    if old_entry is not None:
                        used = max(0, used - old_entry[1])
            if used + blob_size > self.max_pin_bytes:
                if strict_cap:
                    raise InsufficientStorageError("user pin tier full")
                return False
            self._user_pin_order[digest] = None
            self._user_pin_order.move_to_end(digest)
        elif kind == "pending_s3":
            self._expire_stale_pending_s3_locked()
            if strict_cap and self._pinned_bytes_locked("pending_s3") + blob_size > self.max_pending_s3_bytes:
                raise InsufficientStorageError("pending_s3 pin tier full")
        self._pins.setdefault(digest, set()).add(kind)
        if kind == "pending_s3":
            self._pending_s3_since[digest] = time.time()
        self._mark_pins_dirty_locked()
        return True

    def _pin_label_locked(self, digest: str) -> str:
        self._expire_stale_pending_s3_locked()
        kinds = self._pins.get(digest)
        if not kinds:
            return "0"
        if "pending_s3" in kinds:
            return "pending_s3"
        if "user" in kinds:
            return "user"
        return "0"

    def pin_label(self, key: str) -> str:
        digest = digest_for_key(key)
        with self._lock:
            return self._pin_label_locked(digest)

    def _pin_with_state_locked(self, digest: str, kind: str, *, strict_cap: bool = True) -> tuple[bool, int, bool]:
        kinds = self._pins.get(digest)
        was_present = bool(kinds and kind in kinds)
        ok = self._set_pin_locked(digest, kind, strict_cap=strict_cap)
        return ok, self._pins_gen, bool(ok and not was_present)

    def try_pin_existing(self, key: str, kind: str | None) -> tuple[bool, int, bool]:
        """Atomically verify blob presence under _lock, touch LRU, and apply optional pin."""
        digest = digest_for_key(key)
        dst = self._dst_path(digest)
        with self._lock:
            if digest in self._lru:
                self._lru.move_to_end(digest)
            else:
                try:
                    st = os.stat(dst)
                except OSError:
                    return False, 0, False
                self._lru[digest] = (dst, st.st_size)
                self._total_bytes += st.st_size
            if not kind:
                return True, self._pins_gen, False
            return self._pin_with_state_locked(digest, kind, strict_cap=True)

    def pin_tracked(self, key: str, kind: str) -> tuple[bool, int, bool]:
        digest = digest_for_key(key)
        with self._lock:
            if digest not in self._lru:
                dst = self._dst_path(digest)
                try:
                    st = os.stat(dst)
                except OSError:
                    return False, 0, False
                self._lru[digest] = (dst, st.st_size)
                self._total_bytes += st.st_size
            return self._pin_with_state_locked(digest, kind, strict_cap=True)

    def pin(self, key: str, kind: str) -> bool:
        return self.pin_tracked(key, kind)[0]

    def unpin(self, key: str, kind: str | None = None) -> bool:
        digest = digest_for_key(key)
        with self._lock:
            kinds = self._pins.get(digest)
            if not kinds:
                return False
            if kind is None:
                self._pins.pop(digest, None)
                self._pending_s3_since.pop(digest, None)
                self._user_pin_order.pop(digest, None)
                self._mark_pins_dirty_locked()
                self._pending_s3_cond.notify_all()
                return True
            if kind not in kinds:
                return False
            kinds.discard(kind)
            if kind == "user":
                self._user_pin_order.pop(digest, None)
            if kind == "pending_s3":
                self._pending_s3_since.pop(digest, None)
            if not kinds:
                self._pins.pop(digest, None)
            self._mark_pins_dirty_locked()
            if kind == "pending_s3":
                self._pending_s3_cond.notify_all()
            return True

    def stat(self, key: str) -> tuple[int, str] | None:
        digest = digest_for_key(key)
        dst = self._dst_path(digest)
        try:
            st = os.stat(dst)
        except OSError:
            return None
        with self._lock:
            if digest not in self._lru:
                self._lru[digest] = (dst, st.st_size)
                self._total_bytes += st.st_size
            return st.st_size, self._pin_label_locked(digest)

    def stats(self) -> dict[str, int]:
        with self._lock:
            self._expire_stale_pending_s3_locked()
            pinned_bytes = 0
            pinned_count = 0
            pending_s3_bytes = 0
            pending_s3_count = 0
            for digest, (_path, size) in self._lru.items():
                kinds = self._pins.get(digest)
                if not kinds:
                    continue
                if "user" in kinds:
                    pinned_bytes += size
                    pinned_count += 1
                if "pending_s3" in kinds:
                    pending_s3_bytes += size
                    pending_s3_count += 1
            sparse_bytes = sum(sp.cached_bytes for sp in self._sparse.values())
            sparse_count = len(self._sparse)
            origin_reuses, origin_misses, origin_idle = self._origin_pool.stats()
            return {
                "bytes": self._total_bytes,
                "pinnedBytes": pinned_bytes,
                "pendingS3Bytes": pending_s3_bytes,
                "count": len(self._lru),
                "pinnedCount": pinned_count,
                "pendingS3Count": pending_s3_count,
                "sparseBytes": sparse_bytes,
                "sparseCount": sparse_count,
                "sparseWindowHits": self._sparse_window_hits,
                "sparseWindowMisses": self._sparse_window_misses,
                "sparsePeerHits": self._sparse_peer_hits,
                "sparseOriginHits": self._sparse_origin_hits,
                "originConnReuses": origin_reuses,
                "originConnMisses": origin_misses,
                "originConnIdle": origin_idle,
            }

    def validate_peer_url(
        self,
        peer_url: str,
        expected_key: str,
        peer_auth_exp: str = "",
        peer_auth_sig: str = "",
    ) -> tuple[bool, int, str]:
        """Validate intra-AZ peer blob-cache URL against SSRF and verify PEER binding + GET HMAC."""
        if not peer_url or len(peer_url) > MAX_WARM_BODY:
            return False, 400, "invalid peer url length"
        peer_hash = hashlib.sha256(peer_url.encode("utf-8")).hexdigest()
        if not self.verify_sig("PEER", expected_key, peer_hash, peer_auth_exp, peer_auth_sig):
            return False, 403, "invalid peer binding signature"
        parsed = urllib.parse.urlsplit(peer_url)
        allowed_schemes = ("http", "https") if self.allow_https_peer else ("http",)
        if parsed.scheme not in allowed_schemes:
            return False, 400, "peer url scheme not allowed"
        if parsed.username is not None or parsed.password is not None:
            return False, 400, "peer url must not contain credentials"
        try:
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except ValueError:
            return False, 400, "invalid peer port"
        if port != self.peer_port:
            return False, 400, f"peer port must be {self.peer_port}"
        if urllib.parse.unquote(parsed.path) != f"/blobs/{expected_key}":
            return False, 400, "peer path must match requested blob key"
        host = (parsed.hostname or "").strip()
        if not host:
            return False, 400, "peer url missing host"
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return False, 400, "peer host must be a literal IPv4 address"
        if not isinstance(ip, ipaddress.IPv4Address):
            return False, 400, "peer host must be a literal IPv4 address"
        if ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
            return False, 400, "peer ip is not allowed"
        if ip.is_loopback:
            if not self.allow_loopback_peer:
                return False, 400, "peer loopback ip is not allowed"
        elif not any(ip in net for net in RFC1918_NETWORKS):
            return False, 400, "peer ip must be RFC1918 private IPv4"
        pqs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        if "origin" in pqs or "peer" in pqs:
            return False, 400, "peer url must not include nested origin or peer"
        peer_exp = (pqs.get("exp") or [""])[0]
        peer_sig = (pqs.get("sig") or [""])[0]
        if not self.verify_sig("GET", expected_key, "", peer_exp, peer_sig):
            return False, 403, "invalid peer signature"
        return True, 200, ""

    def _dst_path(self, digest: str) -> str:
        return os.path.join(self.blobs_dir, digest[:2], digest)

    def verify_sig(self, op: str, key: str, origin_hash: str, exp_raw: str, sig: str) -> bool:
        if not exp_raw or not sig:
            return False
        try:
            exp = int(exp_raw)
        except ValueError:
            return False
        if exp < int(time.time()):
            return False
        msg = f"{op}\n{key}\n{origin_hash}\n{exp}".encode("utf-8")
        expected = hmac.new(self.hmac_key, msg, hashlib.sha256).hexdigest()
        return hmac.compare_digest(sig.lower(), expected)

    def open_for_read(self, key: str) -> tuple[object, int] | None:
        digest = digest_for_key(key)
        dst = self._dst_path(digest)
        try:
            f = open(dst, "rb")
        except FileNotFoundError:
            return None
        try:
            st = os.fstat(f.fileno())
        except OSError:
            f.close()
            return None
        now = time.time()
        do_utime = False
        with self._lock:
            self._access_seq += 1
            if digest in self._lru:
                self._lru.move_to_end(digest)
                self._lru_seq[digest] = self._access_seq
            else:
                try:
                    cur_st = os.lstat(dst)
                except OSError:
                    cur_st = None
                if cur_st is not None and cur_st.st_ino == st.st_ino and cur_st.st_dev == st.st_dev:
                    self._lru[digest] = (dst, st.st_size)
                    self._lru_seq[digest] = self._access_seq
                    self._total_bytes += st.st_size
                    self._evict_locked(reserve=0)
            if digest in self._user_pin_order:
                self._user_pin_order.move_to_end(digest)
            last = self._last_utime.get(digest, 0.0)
            if now - last > UTIME_THROTTLE_S:
                self._last_utime[digest] = now
                do_utime = True
        if do_utime:
            try:
                os.utime(dst, None)
            except OSError:
                pass
        return f, st.st_size

    def has(self, key: str) -> bool:
        return os.path.isfile(self._dst_path(digest_for_key(key)))

    def new_temp_path(self) -> str:
        return os.path.join(self.tmp_dir, f"{os.urandom(16).hex()}.tmp")

    def etag_for(self, key: str) -> str:
        digest = digest_for_key(key)
        with self._lock:
            et = self._etags.get(digest, "")
            if et:
                return et
            sp = self._sparse.get(digest)
            return sp.etag if sp else ""

    def commit_temp_tracked(
        self,
        key: str,
        tmp_path: str,
        size: int,
        reserved: int = 0,
        *,
        pin_kind: str | None = None,
        strict_pin_cap: bool = True,
        etag: str = "",
    ) -> tuple[bool, int, bool]:
        """Atomically publish tmp_path for immutable key. Returns (existed, pins_gen, added_pin)."""
        digest = digest_for_key(key)
        dst = self._dst_path(digest)
        existed = False
        pin_gen = 0
        added_pin = False
        with self._lock:
            if reserved > 0:
                self._reserved_bytes = max(0, self._reserved_bytes - reserved)
            if pin_kind == "user" and strict_pin_cap and size > self.max_pin_bytes:
                raise InsufficientStorageError("blob exceeds max_pin_bytes")
            if pin_kind == "pending_s3" and strict_pin_cap:
                self._expire_stale_pending_s3_locked()
                already_pending = "pending_s3" in (self._pins.get(digest) or ())
                if not already_pending and self._pinned_bytes_locked("pending_s3") + size > self.max_pending_s3_bytes:
                    raise InsufficientStorageError("pending_s3 pin tier full")
            if digest in self._lru:
                self._access_seq += 1
                self._lru.move_to_end(digest)
                self._lru_seq[digest] = self._access_seq
                if etag:
                    self._etags[digest] = etag
                existed = True
            else:
                sp_old = self._sparse.pop(digest, None)
                if sp_old is not None:
                    self._sparse_seq.pop(digest, None)
                    self._total_bytes = max(0, self._total_bytes - sp_old.cached_bytes)
                    sp_old.superseded = True
                    if not sp_old.unlinked:
                        sp_old.unlinked = True
                        self._unlink_sparse_files(sp_old.data_path, sp_old.meta_path)
                    if sp_old.active_ops == 0:
                        sp_old.close_fd()
                self._evict_locked(reserve=size)
                if self._total_bytes + size > self.max_bytes:
                    raise InsufficientStorageError("cache full: pinned blobs cannot be evicted")
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                try:
                    os.link(tmp_path, dst)
                except FileExistsError:
                    existed = True
                if not existed:
                    self._access_seq += 1
                    self._lru[digest] = (dst, size)
                    self._lru_seq[digest] = self._access_seq
                    self._total_bytes += size
                    self._last_utime[digest] = time.time()
                    if etag:
                        self._etags[digest] = etag
            pin_gen = self._pins_gen
            if pin_kind:
                _, pin_gen, added_pin = self._pin_with_state_locked(digest, pin_kind, strict_cap=strict_pin_cap)
        return existed, pin_gen, added_pin

    def commit_temp(
        self,
        key: str,
        tmp_path: str,
        size: int,
        reserved: int = 0,
        *,
        pin_kind: str | None = None,
        strict_pin_cap: bool = True,
        etag: str = "",
    ) -> bool:
        """Atomically publish tmp_path for immutable key. Returns True if already existed."""
        return self.commit_temp_tracked(
            key,
            tmp_path,
            size,
            reserved,
            pin_kind=pin_kind,
            strict_pin_cap=strict_pin_cap,
            etag=etag,
        )[0]

    def _download_peer_to_temp(
        self,
        peer_url: str,
        tmp_path: str,
        *,
        connect_timeout: float = PEER_CONNECT_TIMEOUT,
        read_timeout: float = PEER_READ_TIMEOUT,
        etag_box: list[str] | None = None,
    ) -> int | None:
        """Try fetching a cached blob from an intra-AZ peer blob-cache. Returns size or None on miss/error."""
        parsed = urllib.parse.urlsplit(peer_url)
        target = _url_target(parsed)
        pinned_ip = (parsed.hostname or "").strip()
        conn: http.client.HTTPConnection | None = None
        try:
            conn = _open_origin_conn(parsed, pinned_ip, connect_timeout)
            conn.connect()
            if conn.sock is not None:
                try:
                    conn.sock.settimeout(read_timeout)
                except OSError:
                    pass
            conn.request("GET", target)
            resp = conn.getresponse()
            if resp.status != 200:
                resp.read(256)
                log("peer miss:", parsed.netloc, parsed.path, f"status={resp.status}")
                return None
            if etag_box is not None:
                etag_box[0] = (resp.getheader("ETag") or "").strip()
            size, expected_len = _stream_resp_to_file(resp, tmp_path, self.max_bytes)
            if size == 0:
                log("peer miss:", parsed.netloc, parsed.path, "empty body")
                return None
            if expected_len is not None and size != expected_len:
                log("peer miss:", parsed.netloc, parsed.path, f"truncated {size}/{expected_len}")
                return None
            return size
        except PayloadTooLargeError:
            raise
        except Exception as e:
            log("peer miss:", parsed.netloc, parsed.path, e)
            return None
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def _download_origin_to_temp(
        self,
        url: str,
        tmp_path: str,
        timeout: float = WARM_TIMEOUT,
        pinned_ip: str | None = None,
        reserved_box: list[int] | None = None,
        etag_box: list[str] | None = None,
    ) -> int:
        """Download `url` to `tmp_path`, streaming chunk 0 directly with retry and parallel ranged GETs."""
        if pinned_ip is None:
            parsed, pinned_ip = resolve_origin_url(
                url,
                allow_insecure=self.allow_insecure_origin,
                allow_private=self.allow_private_origin,
            )
        else:
            parsed = urllib.parse.urlsplit(url)
        target = _url_target(parsed)
        chunk_bytes = self.range_chunk_bytes
        if reserved_box is None:
            reserved_box = [0]

        first_status = 0
        r_start = 0
        r_end = -1
        total = 0
        etag0 = ""
        last_err: Exception | None = None
        for attempt in range(4):
            conn: http.client.HTTPConnection | None = None
            fd = -1
            try:
                conn = _open_origin_conn(parsed, pinned_ip, timeout)
                conn.request("GET", target, headers={"Range": f"bytes=0-{chunk_bytes - 1}"})
                resp = conn.getresponse()
                first_status = resp.status
                if resp.status == 206:
                    cr = (resp.getheader("Content-Range") or "").strip()
                    m = CONTENT_RANGE_RE.match(cr)
                    if not m:
                        raise _OriginHttpError(502, "invalid Content-Range from origin")
                    r_start, r_end, total = int(m.group(1)), int(m.group(2)), int(m.group(3))
                    if total <= 0:
                        raise _OriginHttpError(502, "origin returned empty blob")
                    if total > self.max_bytes:
                        raise PayloadTooLargeError("blob exceeds max_bytes")
                    if r_start != 0 or r_end < r_start or r_end >= total:
                        raise _OriginHttpError(502, f"invalid initial Content-Range {r_start}-{r_end}/{total}")
                    etag0 = (resp.getheader("ETag") or "").strip()
                    expected_first = r_end - r_start + 1
                    if reserved_box[0] < total:
                        reserved_box[0] += self.reserve_space(total - reserved_box[0])
                    fd = os.open(tmp_path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
                    _ftruncate_retry(fd, total, store=self)
                    first_written = 0
                    while True:
                        chunk = resp.read(STREAM_CHUNK)
                        if not chunk:
                            break
                        if first_written + len(chunk) > self.max_bytes:
                            raise PayloadTooLargeError("blob exceeds max_bytes")
                        if first_written + len(chunk) > expected_first:
                            raise _OriginHttpError(502, f"oversized first range {r_start}-{r_end}")
                        _pwrite_all(fd, chunk, first_written, store=self)
                        first_written += len(chunk)
                    os.close(fd)
                    fd = -1
                    if first_written != expected_first:
                        raise TimeoutError(f"short first range {r_start}-{r_end}: got {first_written}, expected {expected_first}")
                    break
                if resp.status == 200:
                    if etag_box is not None:
                        etag_box[0] = (resp.getheader("ETag") or "").strip()
                    cl_raw = resp.getheader("Content-Length")
                    expected_len: int | None = None
                    if cl_raw is not None:
                        cl_s = cl_raw.strip()
                        if not DIGITS_RE.match(cl_s):
                            raise _OriginHttpError(502, "invalid origin Content-Length")
                        expected_len = int(cl_s)
                        if expected_len > self.max_bytes:
                            raise PayloadTooLargeError("blob exceeds max_bytes")
                        if reserved_box[0] < expected_len:
                            reserved_box[0] += self.reserve_space(expected_len - reserved_box[0])
                    size = 0
                    fd = os.open(tmp_path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
                    while True:
                        chunk = resp.read(STREAM_CHUNK)
                        if not chunk:
                            break
                        if size + len(chunk) > self.max_bytes:
                            raise PayloadTooLargeError("blob exceeds max_bytes")
                        if expected_len is None:
                            reserved_box[0] += self.reserve_space(len(chunk))
                        _pwrite_all(fd, chunk, size, store=self)
                        size += len(chunk)
                    os.close(fd)
                    fd = -1
                    if size == 0:
                        raise _OriginHttpError(502, "origin returned empty blob")
                    if expected_len is not None and size != expected_len:
                        raise TimeoutError(f"truncated origin stream {size}/{expected_len}")
                    return size
                body = resp.read(256).decode("utf-8", errors="replace")[:200]
                if resp.status in (500, 502, 503, 504) and attempt < 3:
                    time.sleep(0.2 * (2**attempt))
                    continue
                raise _OriginHttpError(404 if resp.status == 404 else 502, f"origin HTTP {resp.status}: {body}")
            except (PayloadTooLargeError, _OriginValidationError):
                raise
            except _OriginHttpError:
                raise
            except (TimeoutError, OSError, http.client.HTTPException) as e:
                last_err = e
                if attempt < 3:
                    time.sleep(0.2 * (2**attempt))
                    continue
                raise
            finally:
                if fd >= 0:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
        else:
            if last_err is not None:
                raise last_err

        assert first_status == 206
        if etag_box is not None and etag0:
            etag_box[0] = etag0
        if r_end + 1 >= total:
            return total

        cancel_event = threading.Event()
        if total <= self.range_threshold_bytes:
            fd = os.open(tmp_path, os.O_WRONLY)
            try:
                _fetch_and_pwrite_origin_range(
                    parsed,
                    pinned_ip,
                    r_end + 1,
                    total - 1,
                    total,
                    fd,
                    timeout,
                    cancel_event,
                    etag0,
                    store=self,
                )
            finally:
                os.close(fd)
            return total

        # Large object: stream remaining ranges directly via pwrite with bounded inflight work.
        ranges = [
            (start, min(start + chunk_bytes - 1, total - 1))
            for start in range(r_end + 1, total, chunk_bytes)
        ]
        max_workers = min(self.range_workers, len(ranges))
        max_inflight = max(max_workers * 2, 2)
        fd = os.open(tmp_path, os.O_WRONLY)
        try:
            with ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="blob-range") as pool:
                active: set[Future[None]] = set()
                idx = 0
                try:
                    while idx < len(ranges) or active:
                        while idx < len(ranges) and len(active) < max_inflight and not cancel_event.is_set():
                            s, e = ranges[idx]
                            active.add(
                                pool.submit(
                                    _fetch_and_pwrite_origin_range,
                                    parsed,
                                    pinned_ip,
                                    s,
                                    e,
                                    total,
                                    fd,
                                    timeout,
                                    cancel_event,
                                    etag0,
                                    store=self,
                                )
                            )
                            idx += 1
                        if not active:
                            break
                        done, active = concurrent.futures.wait(active, return_when=FIRST_COMPLETED)
                        for fut in done:
                            fut.result()
                except BaseException:
                    cancel_event.set()
                    for fut in active:
                        fut.cancel()
                    raise
        finally:
            os.close(fd)
        return total

    def _run_inflight(
        self,
        key: str,
        url: str,
        flight: _InflightFetch,
        *,
        phase: str,
        timeout: float,
        pinned_ip: str | None = None,
        inflight_map: dict[str, _InflightFetch] | None = None,
        peer_url: str = "",
    ) -> None:
        t0 = time.monotonic()
        tmp_path = ""
        size = 0
        reserved_box = [0]
        source = "none"
        try:
            if self.has(key):
                if flight.pin_kind:
                    try:
                        self.pin(key, flight.pin_kind)
                    except InsufficientStorageError as e:
                        log(f"{phase} pin skipped:", key, e)
                flight.ok = True
                flight.status = 200
                flight.source = "local"
                return
            tmp_path = self.new_temp_path()
            fetched_size: int | None = None
            etag_box = [""]
            if peer_url:
                fetched_size = self._download_peer_to_temp(peer_url, tmp_path, etag_box=etag_box)
                if fetched_size is not None:
                    size = fetched_size
                    source = "peer"
                else:
                    try:
                        os.unlink(tmp_path)
                    except OSError:
                        pass
            if fetched_size is None:
                if not url:
                    flight.status = 404
                    flight.error = "peer miss"
                    return
                size = self._download_origin_to_temp(
                    url,
                    tmp_path,
                    timeout=timeout,
                    pinned_ip=pinned_ip,
                    reserved_box=reserved_box,
                    etag_box=etag_box,
                )
                source = "origin"
            reserved = reserved_box[0]
            reserved_box[0] = 0
            self.commit_temp(key, tmp_path, size, reserved=reserved, pin_kind=flight.pin_kind, strict_pin_cap=False, etag=etag_box[0])
            flight.ok = True
            flight.status = 200
            flight.size = size
            flight.source = source
        except _OriginValidationError as e:
            flight.status = 400
            flight.error = str(e)
            log(f"{phase} error:", key, e)
        except PayloadTooLargeError as e:
            flight.status = 413
            flight.error = str(e)
            log(f"{phase} error:", key, e)
        except InsufficientStorageError as e:
            flight.status = 507
            flight.error = str(e)
            log(f"{phase} error:", key, e)
        except _OriginHttpError as e:
            flight.status = e.status
            flight.error = str(e)
            log(f"{phase} error:", key, e)
        except Exception as e:
            flight.status = 502
            flight.error = str(e)
            log(f"{phase} error:", key, e)
        finally:
            if reserved_box[0]:
                self.release_space(reserved_box[0])
            if tmp_path:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
            target_map = self._inflight if inflight_map is None else inflight_map
            with self._lock:
                if target_map.get(key) is flight:
                    del target_map[key]
            flight.event.set()
            ms = int((time.monotonic() - t0) * 1000)
            log(f"sbx-timing: phase={phase} source={source} key={key} bytes={size} ms={ms} ok={1 if flight.ok else 0}")

    def fetch_or_wait(
        self,
        key: str,
        url: str,
        pinned_ip: str | None = None,
        *,
        peer_url: str = "",
    ) -> tuple[tuple[object, int] | None, int, str, bool]:
        """Singleflight pull-through fetch (peer -> origin). Returns `(opened, status, error, was_cache_hit)`."""
        for _ in range(3):
            opened = self.open_for_read(key)
            if opened is not None:
                return opened, 200, "", True
            is_leader = False
            flight: _InflightFetch | None = None
            with self._lock:
                if not self.has(key):
                    flight = self._inflight.get(key)
                    if flight is None:
                        flight = _InflightFetch(key)
                        self._inflight[key] = flight
                        is_leader = True
            if flight is None:
                opened = self.open_for_read(key)
                if opened is not None:
                    return opened, 200, "", True
                # Rare race with eviction right after has(); retry bounded loop.
                continue
            if is_leader:
                self._run_inflight(
                    key,
                    url,
                    flight,
                    phase="pull_through",
                    timeout=PULL_THROUGH_TIMEOUT,
                    pinned_ip=pinned_ip,
                    inflight_map=self._inflight,
                    peer_url=peer_url,
                )
            else:
                if not flight.event.wait(timeout=PULL_THROUGH_TIMEOUT):
                    return None, 504, "timed out waiting for inflight fetch", False
            if flight.ok:
                opened = self.open_for_read(key)
                if opened is not None:
                    return opened, 200, "", False
                continue
            return None, flight.status, flight.error or "pull-through failed", False
        return None, 500, "cached blob evicted concurrently", False

    def warm(
        self,
        key: str,
        url: str,
        pinned_ip: str | None = None,
        *,
        pin_kind: str | None = None,
    ) -> str:
        with self._lock:
            digest = digest_for_key(key)
            if self.has(key):
                if digest not in self._lru:
                    dst = self._dst_path(digest)
                    try:
                        st = os.stat(dst)
                        self._lru[digest] = (dst, st.st_size)
                        self._total_bytes += st.st_size
                    except OSError:
                        pass
                if pin_kind:
                    try:
                        self._set_pin_locked(digest, pin_kind, strict_cap=False)
                    except InsufficientStorageError as e:
                        log("warm pin skipped:", key, e)
                return "present"
            existing = self._inflight.get(key) or self._warm_inflight.get(key)
            if existing is not None:
                if pin_kind and not existing.pin_kind:
                    existing.pin_kind = pin_kind
                return "warming"
            flight = _InflightFetch(key, pin_kind=pin_kind)
            self._warm_inflight[key] = flight
        try:
            self._warm_pool.submit(
                self._run_inflight,
                key,
                url,
                flight,
                phase="cache_warm",
                timeout=WARM_TIMEOUT,
                pinned_ip=pinned_ip,
                inflight_map=self._warm_inflight,
            )
        except Exception as e:
            with self._lock:
                if self._warm_inflight.get(key) is flight:
                    del self._warm_inflight[key]
            flight.status = 503
            flight.error = str(e)
            flight.event.set()
            raise
        return "warming"

    # ---------------------------------------------------------------- Sparse Block-Cached Range Proxy

    @staticmethod
    def _is_range_syntax(header: str | None) -> bool:
        if not header:
            return False
        val = header.strip()
        if SUFFIX_RANGE_RE.match(val):
            return True
        m = EXPLICIT_RANGE_RE.match(val)
        if not m:
            return False
        if m.group(2):
            return int(m.group(2)) >= int(m.group(1))
        return True

    def _touch_sparse_locked(self, digest: str, entry: _SparseBlob) -> None:
        self._access_seq += 1
        self._sparse_seq[digest] = self._access_seq
        if digest in self._sparse:
            self._sparse.move_to_end(digest)
        else:
            self._sparse[digest] = entry

    def _promote_sparse_locked(self, entry: _SparseBlob) -> bool:
        """Promote a complete idle _SparseBlob into self._lru. Caller holds self._lock and entry.lock."""
        digest = entry.digest
        dst = self._dst_path(digest)
        existed = digest in self._lru or os.path.isfile(dst)
        if not existed:
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            try:
                os.link(entry.data_path, dst)
            except FileExistsError:
                existed = True
            except OSError as e:
                log("sparse promote link error:", dst, e)
                return False
        self._sparse.pop(digest, None)
        self._sparse_seq.pop(digest, None)
        self._total_bytes = max(0, self._total_bytes - entry.cached_bytes)
        if digest not in self._lru:
            self._access_seq += 1
            self._lru[digest] = (dst, entry.total_size)
            self._lru_seq[digest] = self._access_seq
            self._total_bytes += entry.total_size
            self._last_utime[digest] = time.time()
        if entry.etag:
            self._etags[digest] = entry.etag
        entry.superseded = True
        entry.close_fd()
        if not entry.unlinked:
            entry.unlinked = True
            self._unlink_sparse_files(entry.data_path, entry.meta_path)
        self._evict_locked(reserve=0)
        return True

    def _release_sparse_entry(self, entry: _SparseBlob, *, try_promote: bool = False) -> None:
        with self._lock:
            entry.active_ops = max(0, entry.active_ops - 1)
            if entry.active_ops == 0:
                if entry.superseded:
                    entry.close_fd()
                    if not entry.unlinked:
                        entry.unlinked = True
                        self._unlink_sparse_files(entry.data_path, entry.meta_path)
                elif try_promote and self._sparse.get(entry.digest) is entry:
                    with entry.lock:
                        if entry.is_complete() and not entry.superseded:
                            self._save_sparse_meta(entry)
                            self._promote_sparse_locked(entry)

    def _maybe_promote_sparse(self, entry: _SparseBlob) -> bool:
        with self._lock:
            if self._sparse.get(entry.digest) is not entry or entry.active_ops != 0 or entry.superseded:
                return False
            with entry.lock:
                if not entry.is_complete() or entry.superseded:
                    return False
                self._save_sparse_meta(entry)
                return self._promote_sparse_locked(entry)

    def open_sparse_range_if_present(
        self, key: str, range_hdr: str
    ) -> tuple[object, int, int, int] | tuple[str, int] | None:
        """Serve a cached Range slice from sparse cache if all requested windows are present."""
        digest = digest_for_key(key)
        with self._lock:
            entry = self._sparse.get(digest)
            if entry is None or entry.superseded:
                return None
            parsed = parse_byte_range(range_hdr, entry.total_size)
            if parsed == "unsatisfiable":
                return ("unsatisfiable", entry.total_size)
            if not isinstance(parsed, tuple):
                return None
            entry.active_ops += 1
        start, end = parsed
        try:
            with entry.lock:
                if entry.superseded or not entry.covers_range(start, end):
                    return None
            try:
                f = open(entry.data_path, "rb")
            except FileNotFoundError:
                opened = self.open_for_read(key)
                if opened is None:
                    return None
                return opened[0], opened[1], start, end
            with self._lock:
                self._sparse_window_hits += 1
                if digest in self._sparse:
                    self._touch_sparse_locked(digest, entry)
            return f, entry.total_size, start, end
        finally:
            self._release_sparse_entry(entry)

    def _http_range_once(
        self,
        parsed: urllib.parse.SplitResult,
        pinned_ip: str,
        range_hdr: str,
        *,
        connect_timeout: float,
        read_timeout: float,
        expected_etag: str = "",
        allow_200: bool = True,
        max_resp_bytes: int | None = None,
    ) -> tuple[bytes, int, int, int, str]:
        cap_bytes = self.max_bytes if max_resp_bytes is None else min(self.max_bytes, max_resp_bytes)
        target = _url_target(parsed)
        req_headers = {"Range": range_hdr, "Connection": "keep-alive"}
        if expected_etag:
            req_headers["If-Match"] = expected_etag
        conn: http.client.HTTPConnection | None = None
        released = False
        try:
            conn, resp = _send_range_get_with_pool(
                self._origin_pool,
                parsed,
                pinned_ip,
                target,
                req_headers,
                connect_timeout,
                read_timeout,
            )
            if resp.status == 416:
                cr = (resp.getheader("Content-Range") or "").strip()
                resp.read(256)
                m_star = CONTENT_RANGE_STAR_RE.match(cr)
                total_star = int(m_star.group(1)) if m_star else 0
                raise _OriginRangeUnsatisfiable(total_star)
            if resp.status == 412:
                resp.read(256)
                raise _OriginETagMismatch("origin returned 412 Precondition Failed")
            if resp.status == 200 and not allow_200:
                resp.read(256)
                raise _OriginHttpError(502, "origin ignored Range header")
            if resp.status not in (200, 206):
                body = resp.read(256).decode("utf-8", errors="replace")[:200]
                raise _OriginHttpError(404 if resp.status == 404 else 502, f"origin HTTP {resp.status}: {body}")
            resp_etag = (resp.getheader("ETag") or "").strip()
            if expected_etag and resp_etag and resp_etag != expected_etag:
                raise _OriginETagMismatch("origin ETag changed during sparse fetch")
            if resp.status == 206:
                cr = (resp.getheader("Content-Range") or "").strip()
                m = CONTENT_RANGE_RE.match(cr)
                if not m:
                    raise _OriginHttpError(502, f"invalid Content-Range {cr!r}")
                rs, re_end, total = int(m.group(1)), int(m.group(2)), int(m.group(3))
                if total <= 0 or rs > re_end or re_end >= total:
                    raise _OriginHttpError(502, f"invalid Content-Range {cr!r}")
                if total > self.max_bytes:
                    raise PayloadTooLargeError("blob exceeds max_bytes")
                expected_len = re_end - rs + 1
                if expected_len > cap_bytes:
                    raise _OriginHttpError(502, f"upstream range {rs}-{re_end} exceeds buffer cap {cap_bytes}")
                chunks: list[bytes] = []
                got = 0
                while True:
                    chunk = resp.read(STREAM_CHUNK)
                    if not chunk:
                        break
                    got += len(chunk)
                    if got > expected_len:
                        raise _OriginHttpError(502, f"oversized range {rs}-{re_end}: > {expected_len}")
                    chunks.append(chunk)
                if got != expected_len:
                    raise TimeoutError(f"short range {rs}-{re_end}: got {got}, expected {expected_len}")
                if not resp.will_close and resp.isclosed() and getattr(conn, "sock", None) is not None:
                    self._origin_pool.release(parsed, pinned_ip, conn)
                    released = True
                return b"".join(chunks), rs, re_end, total, resp_etag
            # HTTP 200 (full small object returned)
            cl_raw = resp.getheader("Content-Length")
            if cl_raw is not None:
                cl_s = cl_raw.strip()
                if DIGITS_RE.match(cl_s) and int(cl_s) > cap_bytes:
                    raise _OriginHttpError(502, f"upstream 200 response {cl_s} exceeds sparse buffer cap {cap_bytes}")
            chunks = []
            got = 0
            while True:
                chunk = resp.read(STREAM_CHUNK)
                if not chunk:
                    break
                got += len(chunk)
                if got > cap_bytes:
                    raise _OriginHttpError(502, f"upstream 200 response exceeds sparse buffer cap {cap_bytes}")
                chunks.append(chunk)
            if got <= 0:
                raise _OriginHttpError(502, "origin returned empty blob")
            data = b"".join(chunks)
            if not resp.will_close and resp.isclosed() and getattr(conn, "sock", None) is not None:
                self._origin_pool.release(parsed, pinned_ip, conn)
                released = True
            return data, 0, got - 1, got, resp_etag
        finally:
            if not released:
                _close_conn_quietly(conn)

    def _fetch_upstream_range(
        self,
        origin_parsed: urllib.parse.SplitResult | None,
        pinned_ip: str | None,
        range_hdr: str,
        *,
        peer_url: str = "",
        expected_etag: str = "",
        allow_200_from_nonzero: bool = False,
        req_start: int = 0,
        max_resp_bytes: int | None = None,
    ) -> tuple[bytes, int, int, int, str, str]:
        if peer_url:
            p_parsed = urllib.parse.urlsplit(peer_url)
            peer_ip = (p_parsed.hostname or "").strip()
            try:
                data, rs, re_end, total, etag = self._http_range_once(
                    p_parsed,
                    peer_ip,
                    range_hdr,
                    connect_timeout=PEER_CONNECT_TIMEOUT,
                    read_timeout=min(PEER_READ_TIMEOUT, PULL_THROUGH_TIMEOUT),
                    expected_etag=expected_etag,
                    allow_200=allow_200_from_nonzero,
                    max_resp_bytes=max_resp_bytes,
                )
                return data, rs, re_end, total, etag, "peer"
            except (_OriginRangeUnsatisfiable, _OriginETagMismatch, PayloadTooLargeError):
                raise
            except Exception as e:
                log("peer range miss:", p_parsed.netloc, p_parsed.path, e)

        if origin_parsed is None or pinned_ip is None:
            raise _OriginHttpError(404, "peer range miss")

        last_err: Exception | None = None
        for attempt in range(4):
            try:
                data, rs, re_end, total, etag = self._http_range_once(
                    origin_parsed,
                    pinned_ip,
                    range_hdr,
                    connect_timeout=5.0,
                    read_timeout=PULL_THROUGH_TIMEOUT,
                    expected_etag=expected_etag,
                    allow_200=allow_200_from_nonzero,
                    max_resp_bytes=max_resp_bytes,
                )
                return data, rs, re_end, total, etag, "origin"
            except (_OriginRangeUnsatisfiable, _OriginETagMismatch, PayloadTooLargeError):
                raise
            except _OriginHttpError as e:
                if e.status in (500, 502, 503, 504) and attempt < 3:
                    time.sleep(0.2 * (2**attempt))
                    last_err = e
                    continue
                raise
            except Exception as e:
                last_err = e
                if attempt < 3:
                    time.sleep(0.2 * (2**attempt))
                    continue
                break
        raise _OriginHttpError(502, f"origin range failed: {last_err}")

    def _pwrite_sparse_entry(self, entry: _SparseBlob, offset: int, data: bytes) -> bool:
        with entry.lock:
            if entry.superseded or entry.fd < 0:
                return False
            _pwrite_all(entry.fd, data, offset, store=self)
            return True

    def _init_sparse_blob(
        self,
        key: str,
        digest: str,
        range_hdr: str,
        origin_parsed: urllib.parse.SplitResult | None,
        pinned_ip: str | None,
        peer_url: str,
        flight: _SparseInitFlight,
    ) -> None:
        sparse_buf_cap = max(self.sparse_coalesce_bytes, 4 * 1024 * 1024)
        tmp_data = ""
        pre_res = 0
        try:
            m_suf = SUFFIX_RANGE_RE.match(range_hdr.strip())
            if m_suf:
                suffix_n = int(m_suf.group(1))
                if suffix_n <= 0:
                    flight.status = 416
                    flight.unsatisfiable_total = 0
                    flight.error = "unsatisfiable range"
                    return
                fetch_n = min(suffix_n, sparse_buf_cap)
                upstream_range = f"bytes=-{fetch_n}"
                allow_200 = True
                req_start = 0
            else:
                m_exp = EXPLICIT_RANGE_RE.match(range_hdr.strip())
                if not m_exp:
                    flight.status = 400
                    flight.error = "invalid Range header"
                    return
                req_start = int(m_exp.group(1))
                req_end = int(m_exp.group(2)) if m_exp.group(2) else None
                w = self.sparse_window_bytes
                ws = (req_start // w) * w
                max_we = ws + self.sparse_coalesce_bytes - 1
                if req_end is not None:
                    we = min(max_we, max(ws + w - 1, ((req_end // w) + 1) * w - 1))
                else:
                    we = max_we
                upstream_range = f"bytes={ws}-{we}"
                allow_200 = req_start == 0
                fetch_n = we - ws + 1

            pre_res = self.reserve_sparse_space(min(self.max_bytes, fetch_n))
            data, rs, re_end, total_size, etag, src = self._fetch_upstream_range(
                origin_parsed,
                pinned_ip,
                upstream_range,
                peer_url=peer_url,
                allow_200_from_nonzero=allow_200,
                req_start=req_start,
                max_resp_bytes=sparse_buf_cap,
            )
            data_path, meta_path = self._sparse_paths(digest)
            parent = os.path.dirname(data_path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            tmp_data = f"{data_path}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
            fd = os.open(tmp_data, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
            entry_fd = -1
            try:
                _ftruncate_retry(fd, total_size, store=self)
                _pwrite_all(fd, data, rs, store=self)
            finally:
                os.close(fd)
            entry = _SparseBlob(
                digest,
                key,
                data_path,
                meta_path,
                total_size,
                self.sparse_window_bytes,
                etag=etag,
            )
            added = entry.record_written_span(rs, re_end)
            with self._lock:
                if pre_res > 0:
                    self._reserved_bytes = max(0, self._reserved_bytes - pre_res)
                    pre_res = 0
                if digest in self._lru:
                    try:
                        os.unlink(tmp_data)
                    except OSError:
                        pass
                    tmp_data = ""
                    flight.ok = True
                    flight.status = 200
                    flight.source = "local"
                    return
                existing = self._sparse.get(digest)
                if existing is not None:
                    try:
                        os.unlink(tmp_data)
                    except OSError:
                        pass
                    tmp_data = ""
                    flight.entry = existing
                else:
                    self._evict_locked(reserve=added)
                    if self._total_bytes + self._reserved_bytes + added > self.max_bytes:
                        raise InsufficientStorageError("cache full: pinned blobs cannot be evicted")
                    os.replace(tmp_data, data_path)
                    tmp_data = ""
                    entry_fd = os.open(data_path, os.O_RDWR)
                    entry.fd = entry_fd
                    self._save_sparse_meta(entry)
                    self._touch_sparse_locked(digest, entry)
                    self._total_bytes += added
                    flight.entry = entry
                self._sparse_window_misses += 1
                if src == "peer":
                    self._sparse_peer_hits += 1
                else:
                    self._sparse_origin_hits += 1
            if flight.entry is entry and entry.is_complete():
                self._maybe_promote_sparse(entry)
            flight.ok = True
            flight.status = 200
            flight.source = src
        except _OriginRangeUnsatisfiable as e:
            flight.status = 416
            flight.unsatisfiable_total = e.total_size
            flight.error = str(e)
        except PayloadTooLargeError as e:
            flight.status = 413
            flight.error = str(e)
        except InsufficientStorageError as e:
            flight.status = 507
            flight.error = str(e)
        except _OriginHttpError as e:
            flight.status = e.status
            flight.error = str(e)
        except Exception as e:
            flight.status = 502
            flight.error = str(e)
        finally:
            if pre_res > 0:
                self.release_space(pre_res)
            if tmp_data:
                try:
                    os.unlink(tmp_data)
                except OSError:
                    pass
            with self._lock:
                if self._sparse_init.get(digest) is flight:
                    del self._sparse_init[digest]
            flight.event.set()

    def fetch_range(
        self,
        key: str,
        range_hdr: str,
        origin_url: str,
        pinned_ip: str | None = None,
        *,
        peer_url: str = "",
    ) -> tuple[tuple[object, int, int, int] | None, int, str, str, int]:
        """Singleflight sparse Range fetch (`NVMe -> Peer -> Origin`).
        Returns `(opened_tuple_or_None, status, err_msg, source_label, unsat_total)`.
        `opened_tuple` is `(file_obj, total_size, start, end)`.
        """
        if not self._is_range_syntax(range_hdr):
            return None, 400, "invalid Range header", "none", 0
        digest = digest_for_key(key)
        origin_parsed = urllib.parse.urlsplit(origin_url) if origin_url else None
        sparse_buf_cap = max(self.sparse_coalesce_bytes, 4 * 1024 * 1024)

        for _attempt in range(8):
            opened = self.open_for_read(key)
            if opened is not None:
                f, total_size = opened
                parsed_r = parse_byte_range(range_hdr, total_size)
                if parsed_r == "unsatisfiable":
                    f.close()
                    return None, 416, "unsatisfiable range", "local", total_size
                if not isinstance(parsed_r, tuple):
                    f.close()
                    return None, 400, "invalid Range header", "local", 0
                return (f, total_size, parsed_r[0], parsed_r[1]), 200, "", "local", 0

            entry: _SparseBlob | None = None
            init_flight: _SparseInitFlight | None = None
            is_init_leader = False
            with self._lock:
                entry = self._sparse.get(digest)
                if entry is not None and not entry.superseded:
                    entry.active_ops += 1
                else:
                    entry = None
                    init_flight = self._sparse_init.get(digest)
                    if init_flight is None:
                        init_flight = _SparseInitFlight(key)
                        self._sparse_init[digest] = init_flight
                        is_init_leader = True

            if entry is None:
                assert init_flight is not None
                if is_init_leader:
                    self._init_sparse_blob(key, digest, range_hdr, origin_parsed, pinned_ip, peer_url, init_flight)
                else:
                    if not init_flight.event.wait(timeout=PULL_THROUGH_TIMEOUT):
                        return None, 504, "timed out waiting for sparse blob init", "none", 0
                if not init_flight.ok:
                    if not is_init_leader and (
                        init_flight.status == 416 or (init_flight.status == 404 and origin_parsed is not None)
                    ):
                        continue
                    return None, init_flight.status, init_flight.error, "none", int(init_flight.unsatisfiable_total or 0)
                entry = init_flight.entry
                init_src = init_flight.source
                if entry is None:
                    continue
                with self._lock:
                    if self._sparse.get(digest) is not entry or entry.superseded:
                        entry_active = False
                    else:
                        entry.active_ops += 1
                        entry_active = True
                if not entry_active:
                    continue
                try:
                    parsed_r = parse_byte_range(range_hdr, entry.total_size)
                    if parsed_r == "unsatisfiable":
                        return None, 416, "unsatisfiable range", "sparse", entry.total_size
                    if not isinstance(parsed_r, tuple):
                        return None, 400, "invalid Range header", "sparse", 0
                    start, end = parsed_r
                    with entry.lock:
                        covered_now = (not entry.superseded) and entry.covers_range(start, end)
                    if covered_now:
                        try:
                            f = open(entry.data_path, "rb")
                        except FileNotFoundError:
                            continue
                        with self._lock:
                            if not is_init_leader:
                                self._sparse_window_hits += 1
                            if digest in self._sparse:
                                self._touch_sparse_locked(digest, entry)
                        return (f, entry.total_size, start, end), 200, "", init_src or "origin", 0
                finally:
                    self._release_sparse_entry(entry)
                continue

            # `entry` is non-None and `entry.active_ops` was incremented above.
            try:
                parsed_r = parse_byte_range(range_hdr, entry.total_size)
                if parsed_r == "unsatisfiable":
                    return None, 416, "unsatisfiable range", "sparse", entry.total_size
                if not isinstance(parsed_r, tuple):
                    return None, 400, "invalid Range header", "sparse", 0
                start, end = parsed_r

                hit_file = None
                with entry.lock:
                    if not entry.superseded and entry.covers_range(start, end):
                        try:
                            hit_file = open(entry.data_path, "rb")
                        except FileNotFoundError:
                            hit_file = None
                if hit_file is not None:
                    with self._lock:
                        self._sparse_window_hits += 1
                        if digest in self._sparse:
                            self._touch_sparse_locked(digest, entry)
                    return (hit_file, entry.total_size, start, end), 200, "", "sparse", 0

                with entry.lock:
                    if entry.superseded:
                        continue
                    check_end = min(end, entry.tail_cached_from - 1) if entry.tail_cached_from <= end else end
                    w = entry.window_size
                    w0 = start // w
                    w1 = max(w0, check_end // w)
                    wait_flights: list[_WindowFlight] = []
                    missing_wins: list[int] = []
                    for idx in range(w0, w1 + 1):
                        if entry.has_window(idx):
                            continue
                        existing_wf = entry.inflight_windows.get(idx)
                        if existing_wf is not None:
                            if existing_wf not in wait_flights:
                                wait_flights.append(existing_wf)
                        else:
                            missing_wins.append(idx)

                    my_runs: list[tuple[list[int], _WindowFlight]] = []
                    if missing_wins:
                        cur_run: list[int] = [missing_wins[0]]
                        for idx in missing_wins[1:]:
                            run_span = ((idx + 1) - cur_run[0]) * w
                            if idx == cur_run[-1] + 1 and run_span <= self.sparse_coalesce_bytes:
                                cur_run.append(idx)
                            else:
                                wf = _WindowFlight()
                                for rw in cur_run:
                                    entry.inflight_windows[rw] = wf
                                my_runs.append((cur_run, wf))
                                cur_run = [idx]
                        wf = _WindowFlight()
                        for rw in cur_run:
                            entry.inflight_windows[rw] = wf
                        my_runs.append((cur_run, wf))
                    etag = entry.etag

                last_src = "sparse"
                etag_invalidated = False
                try:
                    for run_idx, (run_wins, wf) in enumerate(my_runs):
                        ws = run_wins[0] * entry.window_size
                        we = min(entry.total_size - 1, (run_wins[-1] + 1) * entry.window_size - 1)
                        run_res = 0
                        try:
                            run_res = self.reserve_sparse_space(we - ws + 1)
                            data, rs, re_end, r_total, resp_etag, src = self._fetch_upstream_range(
                                origin_parsed,
                                pinned_ip,
                                f"bytes={ws}-{we}",
                                peer_url=peer_url,
                                expected_etag=etag,
                                allow_200_from_nonzero=(ws == 0),
                                req_start=ws,
                                max_resp_bytes=sparse_buf_cap,
                            )
                            if r_total != entry.total_size or rs != ws or re_end != we:
                                raise _OriginETagMismatch(
                                    f"upstream range {rs}-{re_end}/{r_total} mismatched {ws}-{we}/{entry.total_size}"
                                )
                            if not self._pwrite_sparse_entry(entry, rs, data):
                                etag_invalidated = True
                                wf.ok = True
                                wf.status = 200
                                wf.event.set()
                                break
                            with entry.lock:
                                added = entry.record_written_span(rs, re_end)
                                if resp_etag and not entry.etag:
                                    entry.etag = resp_etag
                                    etag = resp_etag
                                should_save = entry.dirty_writes >= 16 or entry.is_complete()
                                for rw in run_wins:
                                    entry.inflight_windows.pop(rw, None)
                            if should_save:
                                self._save_sparse_meta(entry)
                            with self._lock:
                                if run_res > 0:
                                    self._reserved_bytes = max(0, self._reserved_bytes - run_res)
                                    run_res = 0
                                self._total_bytes += added
                                self._sparse_window_misses += len(run_wins)
                                if src == "peer":
                                    self._sparse_peer_hits += 1
                                else:
                                    self._sparse_origin_hits += 1
                                if digest in self._sparse:
                                    self._touch_sparse_locked(digest, entry)
                                self._evict_locked(reserve=0)
                            last_src = src
                            wf.ok = True
                            wf.status = 200
                            wf.source = src
                        except _OriginETagMismatch as e:
                            with entry.lock:
                                for rw in run_wins:
                                    entry.inflight_windows.pop(rw, None)
                            wf.ok = False
                            wf.status = 412
                            wf.error = str(e)
                            etag_invalidated = True
                        except _OriginHttpError as e:
                            with entry.lock:
                                for rw in run_wins:
                                    entry.inflight_windows.pop(rw, None)
                            wf.ok = False
                            wf.status = e.status
                            wf.error = str(e)
                        except PayloadTooLargeError as e:
                            with entry.lock:
                                for rw in run_wins:
                                    entry.inflight_windows.pop(rw, None)
                            wf.ok = False
                            wf.status = 413
                            wf.error = str(e)
                        except InsufficientStorageError as e:
                            with entry.lock:
                                for rw in run_wins:
                                    entry.inflight_windows.pop(rw, None)
                            wf.ok = False
                            wf.status = 507
                            wf.error = str(e)
                        except Exception as e:
                            with entry.lock:
                                for rw in run_wins:
                                    entry.inflight_windows.pop(rw, None)
                            wf.ok = False
                            wf.status = 502
                            wf.error = str(e)
                        finally:
                            if run_res > 0:
                                self.release_space(run_res)
                            wf.event.set()
                        if not wf.ok:
                            for rem_wins, rem_wf in my_runs[run_idx + 1 :]:
                                with entry.lock:
                                    for rw in rem_wins:
                                        entry.inflight_windows.pop(rw, None)
                                rem_wf.ok = False
                                rem_wf.status = wf.status
                                rem_wf.error = wf.error
                                rem_wf.event.set()
                            break
                finally:
                    for rem_wins, rem_wf in my_runs:
                        if not rem_wf.event.is_set():
                            with entry.lock:
                                for rw in rem_wins:
                                    entry.inflight_windows.pop(rw, None)
                            rem_wf.ok = False
                            rem_wf.status = 502
                            rem_wf.error = "aborted sparse range run"
                            rem_wf.event.set()

                if etag_invalidated:
                    with self._lock:
                        if self._sparse.get(digest) is entry:
                            self._sparse.pop(digest, None)
                            self._sparse_seq.pop(digest, None)
                            self._total_bytes = max(0, self._total_bytes - entry.cached_bytes)
                            entry.superseded = True
                    continue

                for run_wins, wf in my_runs:
                    if not wf.ok:
                        return None, wf.status, wf.error or "sparse range fetch failed", "none", 0

                for wf in wait_flights:
                    if not wf.event.wait(timeout=PULL_THROUGH_TIMEOUT):
                        return None, 504, "timed out waiting for inflight sparse window", "none", 0
                    if not wf.ok:
                        if wf.status == 412:
                            etag_invalidated = True
                            break
                        return None, wf.status, wf.error or "sparse range fetch failed", "none", 0
                    if wf.source:
                        last_src = wf.source
                if etag_invalidated:
                    continue

                with entry.lock:
                    now_covered = (not entry.superseded) and entry.covers_range(start, end)
                    complete_now = entry.is_complete()
                if now_covered:
                    try:
                        f = open(entry.data_path, "rb")
                    except FileNotFoundError:
                        continue
                    return (f, entry.total_size, start, end), 200, "", last_src, 0
            finally:
                self._release_sparse_entry(entry, try_promote=True)

        return None, 500, "sparse blob range retry exhausted", "none", 0

    def close(self) -> None:
        self._warm_pool.shutdown(wait=False)
        self._origin_pool.close_all()
        with self._lock:
            dirty_sparse = [sp for sp in self._sparse.values() if sp.dirty_writes > 0 and not sp.superseded]
            all_sparse = list(self._sparse.values())
        for sp in dirty_sparse:
            self._save_sparse_meta(sp)
        for sp in all_sparse:
            sp.close_fd()
        with self._pins_cond:
            self._pins_stop = True
            self._pins_cond.notify_all()
        t = self._pins_thread
        if t is not None and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=5.0)
        self.flush_pins_sync()


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 256

    def server_bind(self) -> None:
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = str(host)
        self.server_port = int(port)


def parse_byte_range(header: str, total_size: int) -> tuple[int, int] | str:
    """Parse HTTP Range header per RFC 9110. Returns `(start, end)`, `'unsatisfiable'`, or `'ignore'`."""
    val = header.strip()
    if len(val) < 6 or val[:6].lower() != "bytes=":
        return "ignore"
    spec = val[6:]
    if "," in spec or "-" not in spec:
        return "ignore"
    start_s, end_s = spec.split("-", 1)
    if (start_s and not DIGITS_RE.match(start_s)) or (end_s and not DIGITS_RE.match(end_s)):
        return "ignore"
    if start_s == "" and end_s == "":
        return "ignore"
    if start_s == "":
        suffix = int(end_s)
        if suffix <= 0 or total_size <= 0:
            return "unsatisfiable"
        return max(0, total_size - suffix), total_size - 1
    start = int(start_s)
    if end_s != "":
        end = int(end_s)
        if end < start:
            return "ignore"
    else:
        end = total_size - 1
    if total_size <= 0 or start >= total_size:
        return "unsatisfiable"
    return start, min(end, total_size - 1)


def make_handler(store: BlobStore) -> type[BaseHTTPRequestHandler]:
    class CacheHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = SOCKET_TIMEOUT_S
        disable_nagle_algorithm = True

        def log_message(self, fmt: str, *args: object) -> None:
            log("http", self.address_string(), fmt % args)

        def handle(self) -> None:
            try:
                super().handle()
            except (ConnectionResetError, BrokenPipeError, TimeoutError, socket.timeout):
                self.close_connection = True

        def _send_bytes(self, status: int, content_type: str, body: bytes) -> None:
            try:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                if self.close_connection:
                    self.send_header("Connection", "close")
                self.end_headers()
                if body:
                    self.wfile.write(body)
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, TimeoutError, socket.timeout):
                self.close_connection = True

        def _send_json(self, status: int, obj: object) -> None:
            self._send_bytes(status, "application/json", json.dumps(obj).encode("utf-8"))

        def _query(self) -> tuple[str, dict[str, list[str]]]:
            parsed = urllib.parse.urlsplit(self.path)
            return urllib.parse.unquote(parsed.path), urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

        def _iter_request_body(self, max_bytes: int | None = None, *, content_length_hint: list[int] | None = None):
            te_headers = self.headers.get_all("Transfer-Encoding") or []
            cl_headers = self.headers.get_all("Content-Length") or []
            if te_headers and cl_headers:
                raise ValueError("conflicting Transfer-Encoding and Content-Length headers")
            total = 0
            if te_headers:
                if any(not hdr.strip() for hdr in te_headers):
                    raise ValueError("empty Transfer-Encoding header")
                codings = [
                    tok.strip().lower()
                    for hdr in te_headers
                    for tok in hdr.split(",")
                    if tok.strip()
                ]
                if codings != ["chunked"]:
                    raise ValueError("unsupported Transfer-Encoding")
                while True:
                    line = self.rfile.readline(MAX_LINE_BYTES + 1)
                    if not line or len(line) > MAX_LINE_BYTES or not line.endswith(b"\r\n"):
                        raise ValueError("invalid or oversized chunked body line")
                    size_hex = line[:-2].split(b";", 1)[0].strip()
                    if not HEX_CHUNK_RE.match(size_hex):
                        raise ValueError("invalid chunk size")
                    size = int(size_hex, 16)
                    if size == 0:
                        for _ in range(MAX_TRAILERS + 1):
                            trailer = self.rfile.readline(MAX_LINE_BYTES + 1)
                            if not trailer or len(trailer) > MAX_LINE_BYTES or not trailer.endswith(b"\r\n"):
                                raise ValueError("invalid or truncated chunked trailer")
                            if trailer == b"\r\n":
                                return
                        raise ValueError("too many chunked trailers")
                    if max_bytes is not None and total + size > max_bytes:
                        raise PayloadTooLargeError("blob exceeds max_bytes")
                    remaining = size
                    while remaining > 0:
                        chunk = self.rfile.read(min(PUT_STREAM_CHUNK, remaining))
                        if not chunk:
                            raise ValueError("unexpected EOF inside chunk data")
                        remaining -= len(chunk)
                        total += len(chunk)
                        if max_bytes is not None and total > max_bytes:
                            raise PayloadTooLargeError("blob exceeds max_bytes")
                        yield chunk
                    crlf = self.rfile.read(2)
                    if crlf != b"\r\n":
                        raise ValueError("missing CRLF after chunk")
            else:
                if not cl_headers:
                    raise LookupError("Content-Length or chunked Transfer-Encoding required")
                if len(cl_headers) != 1:
                    raise ValueError("duplicate Content-Length headers")
                cl_str = cl_headers[0].strip()
                if not DIGITS_RE.match(cl_str):
                    raise ValueError("invalid Content-Length")
                remaining = int(cl_str)
                if max_bytes is not None and remaining > max_bytes:
                    raise PayloadTooLargeError("blob exceeds max_bytes")
                if content_length_hint is not None:
                    content_length_hint[0] = remaining
                while remaining > 0:
                    chunk = self.rfile.read(min(PUT_STREAM_CHUNK, remaining))
                    if not chunk:
                        raise ValueError("unexpected EOF in request body")
                    remaining -= len(chunk)
                    yield chunk

        def _verify_auth(self, op: str, key: str, qs: dict[str, list[str]], origin_hash: str = "") -> bool:
            exp = (qs.get("exp") or [""])[0]
            sig = (qs.get("sig") or [""])[0]
            if store.verify_sig(op, key, origin_hash, exp, sig):
                return True
            self.close_connection = True
            self._send_json(403, {"error": "forbidden"})
            return False

        def _verify_pull_through_auth(self, key: str, qs: dict[str, list[str]], origin: str) -> bool:
            exp = (qs.get("exp") or [""])[0]
            sig = (qs.get("sig") or [""])[0]
            origin_hash = hashlib.sha256(origin.encode("utf-8")).hexdigest()
            # Mode 1: GET signature directly covers origin_hash.
            if store.verify_sig("GET", key, origin_hash, exp, sig):
                return True
            # Mode 2: standard GET signature + WARM origin_exp/origin_sig (or warm_exp/warm_sig) covering origin_hash.
            if store.verify_sig("GET", key, "", exp, sig):
                o_exp = (qs.get("origin_exp") or qs.get("warm_exp") or [""])[0]
                o_sig = (qs.get("origin_sig") or qs.get("warm_sig") or [""])[0]
                if store.verify_sig("WARM", key, origin_hash, o_exp, o_sig):
                    return True
            self.close_connection = True
            self._send_json(403, {"error": "forbidden"})
            return False

        def _send_file_range(self, f, start: int, length: int) -> bool:
            """Stream `length` bytes from `f` starting at `start` using os.sendfile with buffered fallback."""
            self.wfile.flush()
            if length <= 0:
                return False
            can_sendfile = (
                hasattr(os, "sendfile")
                and hasattr(self.connection, "fileno")
                and not isinstance(self.connection, ssl.SSLSocket)
            )
            if can_sendfile:
                out_fd = self.connection.fileno()
                in_fd = f.fileno()
                offset = start
                remaining = length
                sent_total = 0
                sel: selectors.BaseSelector | None = None
                try:
                    deadline = time.monotonic() + SOCKET_TIMEOUT_S
                    while remaining > 0:
                        try:
                            n = os.sendfile(out_fd, in_fd, offset, min(SENDFILE_CHUNK, remaining))
                        except InterruptedError:
                            continue
                        except BlockingIOError:
                            wait_s = deadline - time.monotonic()
                            if wait_s <= 0:
                                raise TimeoutError("sendfile write stall timeout")
                            if sel is None:
                                sel = selectors.DefaultSelector()
                                sel.register(out_fd, selectors.EVENT_WRITE)
                            if not sel.select(timeout=min(wait_s, 1.0)) and time.monotonic() >= deadline:
                                raise TimeoutError("sendfile write stall timeout")
                            continue
                        if n == 0:
                            break
                        offset += n
                        remaining -= n
                        sent_total += n
                        deadline = time.monotonic() + SOCKET_TIMEOUT_S
                    if remaining > 0:
                        self.close_connection = True
                    return True
                except OSError as e:
                    if sent_total == 0 and e.errno in (errno.ENOSYS, errno.EINVAL, errno.ENOTSOCK, errno.EOPNOTSUPP):
                        pass
                    else:
                        raise
                finally:
                    if sel is not None:
                        sel.close()
            f.seek(start)
            remaining = length
            while remaining > 0:
                chunk = f.read(min(STREAM_CHUNK, remaining))
                if not chunk:
                    break
                self.wfile.write(chunk)
                remaining -= len(chunk)
            if remaining > 0:
                self.close_connection = True
            self.wfile.flush()
            return False

        def _send_head_status(self, status: int, headers: dict[str, str] | None = None) -> None:
            try:
                self.send_response(status)
                if headers:
                    for k, v in headers.items():
                        self.send_header(k, v)
                else:
                    self.send_header("Content-Length", "0")
                if self.close_connection:
                    self.send_header("Connection", "close")
                self.end_headers()
            except (BrokenPipeError, ConnectionResetError):
                self.close_connection = True

        def do_HEAD(self) -> None:
            path, qs = self._query()
            if path == "/health":
                self._send_head_status(200, {"Content-Type": "text/plain; charset=utf-8", "Content-Length": "3"})
                return
            if not path.startswith("/blobs/"):
                self._send_head_status(404)
                return
            key = path[len("/blobs/") :]
            if not validate_blob_key(key):
                self._send_head_status(400)
                return
            exp = (qs.get("exp") or [""])[0]
            sig = (qs.get("sig") or [""])[0]
            if not store.verify_sig("GET", key, "", exp, sig):
                self.close_connection = True
                self._send_head_status(403)
                return
            info = store.stat(key)
            if info is None:
                self._send_head_status(404)
                return
            size, pin_lbl = info
            head_hdrs = {
                "Content-Type": "application/octet-stream",
                "Accept-Ranges": "bytes",
                "Content-Length": str(size),
                "X-Sbx-Pinned": pin_lbl,
            }
            etag = store.etag_for(key)
            if etag:
                head_hdrs["ETag"] = etag
            self._send_head_status(200, head_hdrs)

        def do_GET(self) -> None:
            t0 = time.monotonic()
            path, qs = self._query()
            if path == "/health":
                self._send_bytes(200, "text/plain; charset=utf-8", b"ok\n")
                return
            if path == "/stats":
                if not self._verify_auth("STATS", "_stats", qs):
                    return
                if (qs.get("flush") or [""])[0].strip().lower() in ("1", "true"):
                    store.flush_pins_sync()
                self._send_json(200, store.stats())
                return
            if not path.startswith("/blobs/"):
                self._send_json(404, {"error": "not found"})
                return
            key = path[len("/blobs/") :]
            if not validate_blob_key(key):
                self._send_json(400, {"error": "invalid blob key"})
                return

            origin = (qs.get("origin") or [""])[0]
            peer = (qs.get("peer") or [""])[0]
            if origin:
                if not self._verify_pull_through_auth(key, qs, origin):
                    return
                ok_url, reason = validate_origin_url(
                    origin,
                    allow_insecure=store.allow_insecure_origin,
                    allow_private=store.allow_private_origin,
                    resolve_dns=False,
                )
                if not ok_url:
                    self._send_json(400, {"error": reason})
                    return
            else:
                if not self._verify_auth("GET", key, qs):
                    return

            if peer:
                peer_auth_exp = (qs.get("peer_exp") or [""])[0]
                peer_auth_sig = (qs.get("peer_sig") or [""])[0]
                ok_peer, peer_status, peer_reason = store.validate_peer_url(
                    peer,
                    key,
                    peer_auth_exp=peer_auth_exp,
                    peer_auth_sig=peer_auth_sig,
                )
                if not ok_peer:
                    self.close_connection = True
                    self._send_json(peer_status, {"error": peer_reason})
                    return

            range_hdr = self.headers.get("Range")
            opened = store.open_for_read(key)
            was_hit = opened is not None
            source_label = "local" if was_hit else "origin"

            if opened is None and range_hdr and store._is_range_syntax(range_hdr):
                if origin or peer:
                    pinned_ip: str | None = None
                    if origin:
                        try:
                            _parsed, pinned_ip = resolve_origin_url(
                                origin,
                                allow_insecure=store.allow_insecure_origin,
                                allow_private=store.allow_private_origin,
                            )
                        except _OriginValidationError as e:
                            self._send_json(400, {"error": str(e)})
                            return
                    sp_res, sp_status, sp_err, sp_src, unsat_total = store.fetch_range(
                        key, range_hdr, origin, pinned_ip=pinned_ip, peer_url=peer
                    )
                    if sp_status == 416:
                        self.send_response(416)
                        self.send_header("Content-Range", f"bytes */{unsat_total}")
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    if sp_res is None:
                        ms = int((time.monotonic() - t0) * 1000)
                        log(f"sbx-timing: phase=cache_get hit=0 pull=1 sparse=1 status={sp_status} key={key} ms={ms}")
                        self._send_json(sp_status, {"error": sp_err or "sparse range fetch failed"})
                        return
                    f, total_size, start, end = sp_res
                    length = end - start + 1
                    try:
                        self.send_response(206)
                        self.send_header("Content-Type", "application/octet-stream")
                        self.send_header("Accept-Ranges", "bytes")
                        self.send_header("Content-Range", f"bytes {start}-{end}/{total_size}")
                        self.send_header("Content-Length", str(length))
                        sp_etag = store.etag_for(key)
                        if sp_etag:
                            self.send_header("ETag", sp_etag)
                        self.send_header("X-Sbx-Cache-Source", sp_src)
                        self.end_headers()
                        used_sf = self._send_file_range(f, start, length)
                        ms = int((time.monotonic() - t0) * 1000)
                        log(
                            f"sbx-timing: phase=cache_get hit={1 if sp_src in ('local', 'sparse') else 0}"
                            f" pull={1 if sp_src in ('peer', 'origin') else 0} sparse=1 src={sp_src}"
                            f" sendfile={1 if used_sf else 0} key={key} bytes={length} range=1 ms={ms}"
                        )
                    except (BrokenPipeError, ConnectionResetError, TimeoutError, socket.timeout):
                        self.close_connection = True
                    finally:
                        f.close()
                    return

                sp_only = store.open_sparse_range_if_present(key, range_hdr)
                if isinstance(sp_only, tuple) and sp_only[0] == "unsatisfiable":
                    self.send_response(416)
                    self.send_header("Content-Range", f"bytes */{sp_only[1]}")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if isinstance(sp_only, tuple) and len(sp_only) == 4:
                    f, total_size, start, end = sp_only  # type: ignore[misc]
                    length = end - start + 1
                    try:
                        self.send_response(206)
                        self.send_header("Content-Type", "application/octet-stream")
                        self.send_header("Accept-Ranges", "bytes")
                        self.send_header("Content-Range", f"bytes {start}-{end}/{total_size}")
                        self.send_header("Content-Length", str(length))
                        sp_etag = store.etag_for(key)
                        if sp_etag:
                            self.send_header("ETag", sp_etag)
                        self.send_header("X-Sbx-Cache-Source", "sparse")
                        self.end_headers()
                        used_sf = self._send_file_range(f, start, length)
                        ms = int((time.monotonic() - t0) * 1000)
                        log(f"sbx-timing: phase=cache_get hit=1 sparse=1 sendfile={1 if used_sf else 0} key={key} bytes={length} range=1 ms={ms}")
                    except (BrokenPipeError, ConnectionResetError, TimeoutError, socket.timeout):
                        self.close_connection = True
                    finally:
                        f.close()
                    return

            if opened is None and (origin or peer):
                pinned_ip = None
                if origin:
                    try:
                        _parsed, pinned_ip = resolve_origin_url(
                            origin,
                            allow_insecure=store.allow_insecure_origin,
                            allow_private=store.allow_private_origin,
                        )
                    except _OriginValidationError as e:
                        self._send_json(400, {"error": str(e)})
                        return
                opened, status, err_msg, was_hit = store.fetch_or_wait(key, origin, pinned_ip=pinned_ip, peer_url=peer)
                source_label = "local" if was_hit else "origin"
                if opened is None:
                    ms = int((time.monotonic() - t0) * 1000)
                    log(f"sbx-timing: phase=cache_get hit=0 pull=1 status={status} key={key} ms={ms}")
                    self._send_json(status, {"error": err_msg or "pull-through failed"})
                    return

            if opened is None:
                ms = int((time.monotonic() - t0) * 1000)
                log(f"sbx-timing: phase=cache_get hit=0 key={key} ms={ms}")
                self._send_json(404, {"error": "not found"})
                return

            f, total_size = opened
            try:
                parsed_range: tuple[int, int] | str = "ignore"
                if range_hdr:
                    parsed_range = parse_byte_range(range_hdr, total_size)
                    if parsed_range == "unsatisfiable":
                        self.send_response(416)
                        self.send_header("Content-Range", f"bytes */{total_size}")
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                etag_out = store.etag_for(key)
                if isinstance(parsed_range, tuple):
                    start, end = parsed_range
                    length = end - start + 1
                    self.send_response(206)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Accept-Ranges", "bytes")
                    self.send_header("Content-Range", f"bytes {start}-{end}/{total_size}")
                    self.send_header("Content-Length", str(length))
                    if etag_out:
                        self.send_header("ETag", etag_out)
                    self.send_header("X-Sbx-Cache-Source", source_label)
                    self.end_headers()
                    used_sf = self._send_file_range(f, start, length)
                    ms = int((time.monotonic() - t0) * 1000)
                    log(
                        f"sbx-timing: phase=cache_get hit={1 if was_hit else 0} pull={1 if origin and not was_hit else 0}"
                        f" sendfile={1 if used_sf else 0} key={key} bytes={length} range=1 ms={ms}"
                    )
                else:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Accept-Ranges", "bytes")
                    self.send_header("Content-Length", str(total_size))
                    if etag_out:
                        self.send_header("ETag", etag_out)
                    self.send_header("X-Sbx-Cache-Source", source_label)
                    self.end_headers()
                    used_sf = self._send_file_range(f, 0, total_size)
                    ms = int((time.monotonic() - t0) * 1000)
                    log(
                        f"sbx-timing: phase=cache_get hit={1 if was_hit else 0} pull={1 if origin and not was_hit else 0}"
                        f" sendfile={1 if used_sf else 0} key={key} bytes={total_size} range=0 ms={ms}"
                    )
            except (BrokenPipeError, ConnectionResetError, TimeoutError, socket.timeout):
                self.close_connection = True
            finally:
                f.close()

        def do_PUT(self) -> None:
            t0 = time.monotonic()
            path, qs = self._query()
            if not path.startswith("/blobs/"):
                self.close_connection = True
                self._send_json(404, {"error": "not found"})
                return
            key = path[len("/blobs/") :]
            if not validate_blob_key(key):
                self.close_connection = True
                self._send_json(400, {"error": "invalid blob key"})
                return

            # Bind PUT pin mode strictly into HMAC operation: sandboxes may only request none or pending_s3.
            pin_raw = (qs.get("pin") or [""])[0].strip().lower()
            pin_kind: str | None = None
            required_op = "PUT"
            if pin_raw in ("", "0", "false"):
                pin_kind = None
                required_op = "PUT"
            elif pin_raw == "pending_s3":
                pin_kind = "pending_s3"
                required_op = "PUT:pending_s3"
            else:
                self.close_connection = True
                self._send_json(403, {"error": "forbidden pin mode"})
                return
            if not self._verify_auth(required_op, key, qs):
                return

            if pin_kind == "pending_s3" and store.is_shutting_down():
                self.close_connection = True
                self._send_json(503, {"error": "blob-cache shutting down"})
                return

            try:
                fast_hit, fast_gen, fast_added = store.try_pin_existing(key, pin_kind)
            except InsufficientStorageError as e:
                self.close_connection = True
                self._send_json(507, {"error": str(e)})
                return

            if fast_hit:
                try:
                    for _chunk in self._iter_request_body(max_bytes=store.max_bytes):
                        pass
                except PayloadTooLargeError as e:
                    if fast_added and pin_kind:
                        store.unpin(key, pin_kind)
                    self.close_connection = True
                    self._send_json(413, {"error": str(e)})
                    return
                except LookupError as e:
                    if fast_added and pin_kind:
                        store.unpin(key, pin_kind)
                    self.close_connection = True
                    self._send_json(411, {"error": str(e)})
                    return
                except ValueError as e:
                    if fast_added and pin_kind:
                        store.unpin(key, pin_kind)
                    self.close_connection = True
                    self._send_json(400, {"error": str(e)})
                    return
                except (BrokenPipeError, ConnectionResetError, TimeoutError, socket.timeout):
                    if fast_added and pin_kind:
                        store.unpin(key, pin_kind)
                    self.close_connection = True
                    return
                if pin_kind == "pending_s3":
                    durable, err_no = store.ensure_pins_durable(fast_gen)
                    if not durable:
                        if fast_added:
                            store.unpin(key, "pending_s3")
                        self.close_connection = True
                        status_code = 507 if err_no == errno.ENOSPC else 500
                        self._send_json(status_code, {"error": f"failed to persist pending_s3 pin (errno={err_no})"})
                        return
                ms = int((time.monotonic() - t0) * 1000)
                log(f"sbx-timing: phase=cache_put key={key} bytes=0 existed=1 ms={ms}")
                self._send_json(200, {"cached": True, "existed": True, "pinned": store.pin_label(key)})
                return

            tmp_path = store.new_temp_path()
            total = 0
            reserved = 0
            fd = -1
            cl_hint = [-1]
            try:
                it = self._iter_request_body(max_bytes=store.max_bytes, content_length_hint=cl_hint)
                first_chunk = next(it, None)
                if cl_hint[0] > 0:
                    reserved += store.reserve_space(cl_hint[0])
                fd = os.open(tmp_path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
                if first_chunk is not None:
                    if cl_hint[0] < 0:
                        reserved += store.reserve_space(len(first_chunk))
                    _pwrite_all(fd, first_chunk, total, store=store)
                    total += len(first_chunk)
                for chunk in it:
                    if cl_hint[0] < 0:
                        reserved += store.reserve_space(len(chunk))
                    _pwrite_all(fd, chunk, total, store=store)
                    total += len(chunk)
                os.close(fd)
                fd = -1
                if total == 0:
                    self._send_json(400, {"error": "empty blob"})
                    return
                r = reserved
                reserved = 0
                existed, pin_gen, added_pin = store.commit_temp_tracked(
                    key, tmp_path, total, reserved=r, pin_kind=pin_kind, strict_pin_cap=True
                )
                if pin_kind == "pending_s3":
                    durable, err_no = store.ensure_pins_durable(pin_gen)
                    if not durable:
                        if added_pin:
                            store.unpin(key, "pending_s3")
                        self.close_connection = True
                        status_code = 507 if err_no == errno.ENOSPC else 500
                        self._send_json(status_code, {"error": f"failed to persist pending_s3 pin (errno={err_no})"})
                        return
                ms = int((time.monotonic() - t0) * 1000)
                log(f"sbx-timing: phase=cache_put key={key} bytes={total} existed={1 if existed else 0} ms={ms}")
                self._send_json(200, {"cached": True, "existed": existed, "bytes": total, "pinned": store.pin_label(key)})
            except PayloadTooLargeError as e:
                self.close_connection = True
                self._send_json(413, {"error": str(e)})
            except InsufficientStorageError as e:
                self.close_connection = True
                self._send_json(507, {"error": str(e)})
            except LookupError as e:
                self.close_connection = True
                self._send_json(411, {"error": str(e)})
            except ValueError as e:
                self.close_connection = True
                self._send_json(400, {"error": str(e)})
            except (BrokenPipeError, ConnectionResetError, TimeoutError, socket.timeout):
                self.close_connection = True
            except Exception as e:
                self.close_connection = True
                self._send_json(500, {"error": str(e)})
            finally:
                if fd >= 0:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                if reserved > 0:
                    store.release_space(reserved)
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

        def _read_small_json_body(self) -> tuple[bool, bytes]:
            chunks: list[bytes] = []
            try:
                for chunk in self._iter_request_body(max_bytes=MAX_WARM_BODY):
                    chunks.append(chunk)
                return True, b"".join(chunks)
            except PayloadTooLargeError as e:
                self.close_connection = True
                self._send_json(413, {"error": str(e)})
                return False, b""
            except LookupError:
                return True, b""
            except ValueError as e:
                self.close_connection = True
                self._send_json(400, {"error": str(e)})
                return False, b""
            except (BrokenPipeError, ConnectionResetError, TimeoutError, socket.timeout):
                self.close_connection = True
                return False, b""

        def do_POST(self) -> None:
            path, qs = self._query()
            if path.startswith("/pin/"):
                key = path[len("/pin/") :]
                if not validate_blob_key(key):
                    self._send_json(400, {"error": "invalid blob key"})
                    return
                if not (qs.get("exp") or [""])[0] or not (qs.get("sig") or [""])[0]:
                    self.close_connection = True
                    self._send_json(403, {"error": "forbidden"})
                    return
                ok_read, raw = self._read_small_json_body()
                if not ok_read:
                    return
                raw_trimmed = raw.strip()
                if raw_trimmed:
                    try:
                        body = json.loads(raw_trimmed.decode("utf-8"))
                    except (UnicodeDecodeError, ValueError):
                        self._send_json(400, {"error": "invalid JSON body"})
                        return
                    if not isinstance(body, dict):
                        self._send_json(400, {"error": "JSON body must be an object"})
                        return
                    kind = body.get("kind", "user")
                else:
                    kind = "user"
                if not isinstance(kind, str) or kind not in VALID_PIN_KINDS:
                    self._send_json(400, {"error": "kind must be user or pending_s3"})
                    return
                if not self._verify_auth(f"PIN:{kind}", key, qs):
                    return
                try:
                    ok, pin_gen, added_pin = store.pin_tracked(key, kind)
                except InsufficientStorageError as e:
                    self._send_json(507, {"error": str(e)})
                    return
                if not ok:
                    self._send_json(404, {"error": "not found"})
                    return
                if kind == "pending_s3":
                    durable, err_no = store.ensure_pins_durable(pin_gen)
                    if not durable:
                        if added_pin:
                            store.unpin(key, "pending_s3")
                        status_code = 507 if err_no == errno.ENOSPC else 500
                        self._send_json(status_code, {"error": f"failed to persist pending_s3 pin (errno={err_no})"})
                        return
                self._send_json(200, {"key": key, "pinned": store.pin_label(key)})
                return

            if not path.startswith("/warm/"):
                self.close_connection = True
                self._send_json(404, {"error": "not found"})
                return
            key = path[len("/warm/") :]
            if not validate_blob_key(key):
                self.close_connection = True
                self._send_json(400, {"error": "invalid blob key"})
                return
            if not (qs.get("exp") or [""])[0] or not (qs.get("sig") or [""])[0]:
                self.close_connection = True
                self._send_json(403, {"error": "forbidden"})
                return
            ok_read, raw_body = self._read_small_json_body()
            if not ok_read:
                return
            try:
                body = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                self.close_connection = True
                self._send_json(400, {"error": "invalid JSON body"})
                return
            url = body.get("url") if isinstance(body, dict) else None
            if not isinstance(url, str) or not url:
                self.close_connection = True
                self._send_json(400, {"error": "url is required"})
                return
            raw_pin = body.get("pin") if isinstance(body, dict) else None
            if raw_pin in (None, False, 0, "0", "false", ""):
                pin_kind: str | None = None
                required_op = "WARM"
            elif raw_pin in (True, 1, "1", "true", "user"):
                pin_kind = "user"
                required_op = "WARM:pin"
            else:
                self._send_json(400, {"error": "pin must be boolean"})
                return
            origin_hash = hashlib.sha256(url.encode("utf-8")).hexdigest()
            if not self._verify_auth(required_op, key, qs, origin_hash=origin_hash):
                return

            try:
                _parsed, pinned_ip = resolve_origin_url(
                    url,
                    allow_insecure=store.allow_insecure_origin,
                    allow_private=store.allow_private_origin,
                )
            except _OriginValidationError as e:
                self.close_connection = True
                self._send_json(400, {"error": str(e)})
                return

            status_word = store.warm(key, url, pinned_ip=pinned_ip, pin_kind=pin_kind)
            self._send_json(200 if status_word == "present" else 202, {"status": status_word, "pinned": store.pin_label(key)})

        def do_DELETE(self) -> None:
            path, qs = self._query()
            if not path.startswith("/pin/"):
                self._send_json(404, {"error": "not found"})
                return
            key = path[len("/pin/") :]
            if not validate_blob_key(key):
                self._send_json(400, {"error": "invalid blob key"})
                return
            kind = (qs.get("kind") or [""])[0].strip()
            if kind and kind not in VALID_PIN_KINDS:
                self._send_json(400, {"error": "kind must be user or pending_s3"})
                return
            if not self._verify_auth(f"UNPIN:{kind or 'all'}", key, qs):
                return
            removed = store.unpin(key, kind or None)
            self._send_json(200, {"key": key, "unpinned": removed, "pinned": store.pin_label(key)})

    return CacheHandler


def _load_hmac_key(cfg: dict) -> bytes:
    key_str = cfg.get("hmac_key")
    if isinstance(key_str, str) and key_str:
        return key_str.encode("utf-8")
    key_file = cfg.get("hmac_key_file")
    if isinstance(key_file, str) and key_file:
        with open(key_file, encoding="utf-8") as f:
            raw = f.read().strip()
        if raw:
            return raw.encode("utf-8")
    raise RuntimeError("blob-cache requires hmac_key or hmac_key_file")


def run_server(cfg_path: str) -> None:
    with open(cfg_path, encoding="utf-8") as f:
        cfg = json.load(f)
    listen = str(cfg.get("listen") or "0.0.0.0")
    port_raw = cfg.get("port")
    port = 8081 if port_raw is None else int(port_raw)
    cache_dir = str(cfg.get("cache_dir") or "/cache")
    max_bytes = int(cfg.get("max_bytes") or DEFAULT_MAX_BYTES)
    max_pin_bytes = int(cfg["max_pin_bytes"]) if cfg.get("max_pin_bytes") is not None else None
    max_pending_s3_bytes = int(cfg["max_pending_s3_bytes"]) if cfg.get("max_pending_s3_bytes") is not None else None
    peer_port = int(cfg.get("peer_port") or DEFAULT_PEER_PORT)
    hmac_key = _load_hmac_key(cfg)

    store = BlobStore(
        cache_dir=cache_dir,
        max_bytes=max_bytes,
        hmac_key=hmac_key,
        max_pin_bytes=max_pin_bytes,
        max_pending_s3_bytes=max_pending_s3_bytes,
        max_fs_fraction=float(cfg["max_fs_fraction"]) if cfg.get("max_fs_fraction") is not None else None,
        pending_s3_ttl_seconds=float(cfg["pending_s3_ttl_seconds"]) if cfg.get("pending_s3_ttl_seconds") is not None else 3600.0,
        drain_timeout_seconds=float(cfg["drain_timeout_seconds"]) if cfg.get("drain_timeout_seconds") is not None else 110.0,
        peer_port=peer_port,
        allow_https_peer=bool(cfg.get("allow_https_peer", False)),
        allow_loopback_peer=bool(cfg.get("allow_loopback_peer", False)),
        allow_insecure_origin=bool(cfg.get("allow_insecure_origin", False)),
        allow_private_origin=bool(cfg.get("allow_private_origin", False)),
        range_threshold_bytes=int(cfg.get("range_threshold_bytes") or DEFAULT_RANGE_THRESHOLD),
        range_chunk_bytes=int(cfg.get("range_chunk_bytes") or DEFAULT_RANGE_CHUNK),
        range_workers=int(cfg.get("range_workers") or DEFAULT_RANGE_WORKERS),
        sparse_window_bytes=int(cfg.get("sparse_window_bytes") or DEFAULT_SPARSE_WINDOW),
        sparse_coalesce_bytes=int(cfg.get("sparse_coalesce_bytes") or DEFAULT_SPARSE_COALESCE),
    )
    server = ReusableThreadingHTTPServer((listen, port), make_handler(store))

    wake_r, wake_w = os.pipe()
    os.set_blocking(wake_w, False)
    stopping = threading.Event()
    shutdown_started = threading.Event()

    def _shutdown_watcher() -> None:
        try:
            data = os.read(wake_r, 1)
        except OSError:
            return
        if not data or stopping.is_set() or shutdown_started.is_set():
            return
        shutdown_started.set()
        log("received signal, shutting down")
        pending = store.begin_shutdown()
        if pending > 0:
            log(f"draining {pending} pending_s3 blobs before shutdown (timeout={store.drain_timeout_seconds}s)")
            left = store.wait_for_pending_s3_drain()
            if left > 0:
                log(f"pending_s3 drain timed out with {left} blobs still pinned")
            else:
                log("all pending_s3 blobs drained cleanly")
        store.flush_pins_sync()
        server.shutdown()

    threading.Thread(target=_shutdown_watcher, daemon=True, name="blob-shutdown").start()

    def handle_signal(_signum: int, _frame: object) -> None:
        try:
            os.write(wake_w, b"\x01")
        except OSError:
            pass

    signal.signal(signal.SIGTERM, handle_signal)
    signal.signal(signal.SIGINT, handle_signal)

    if cfg.get("ready_file"):
        with open(cfg["ready_file"], "w", encoding="utf-8") as f:
            f.write(f"{server.server_address[1]}\n")

    log("blob-cache ready", listen, server.server_address[1], cache_dir, f"max_bytes={max_bytes}")
    try:
        server.serve_forever(poll_interval=0.05)
    finally:
        stopping.set()
        for fd in (wake_w, wake_r):
            try:
                os.close(fd)
            except OSError:
                pass
        store.close()
        server.server_close()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: blob-cache.py <config.json>")
    run_server(sys.argv[1])
