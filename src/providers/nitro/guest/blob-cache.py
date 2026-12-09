"""Node-local immutable blob cache DaemonSet for AWS Nitro Sandboxes (Tier 2).

Stores immutable snapshot and overlay archives (`snapshots/<id>.tar.<ext>`,
`overlays/<id>.tar.<ext>`) on the node's fast local disk behind a Service with
`internalTrafficPolicy: Local`. Requests require short-lived HMAC-SHA256
capability query parameters signed by `<pod>-snapshot` or the control plane,
keeping AWS credentials out of sandboxes while serving same-node wakes straight
from node disk/page-cache via zero-copy `os.sendfile()`:

    GET  /health                                              -> 200 ok (probes)
    GET  /blobs/<key>?exp=...&sig=...                         -> stream cached blob (Range + sendfile) or 404
    GET  /blobs/<key>?exp=...&sig=...&origin=<url>[&origin_exp=...&origin_sig=...]
                                                              -> pull-through singleflight fetch + cache + stream
    PUT  /blobs/<key>?exp=...&sig=...                         -> write immutable blob to cache with LRU eviction
    POST /warm/<key>?exp=...&sig=...                          -> async warm from signed URL {"url": "..."}

Python 3.12 standard library only (runs on public.ecr.aws/docker/library/python:3.12-slim-bookworm).
"""

from __future__ import annotations

from collections import OrderedDict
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


BLOB_KEY_RE = re.compile(r"^(?:snapshots|overlays)/[a-z0-9][a-z0-9._-]{0,120}\Z")
CONTENT_RANGE_RE = re.compile(r"^bytes\s+(\d+)-(\d+)/(\d+)\Z", re.I)
HEX_CHUNK_RE = re.compile(rb"^[0-9a-fA-F]{1,16}\Z")
DIGITS_RE = re.compile(r"^\d+\Z")

STREAM_CHUNK = 1024 * 1024
SENDFILE_CHUNK = 64 * 1024 * 1024
DEFAULT_MAX_BYTES = 80 * 1024 * 1024 * 1024
DEFAULT_RANGE_THRESHOLD = 16 * 1024 * 1024
DEFAULT_RANGE_CHUNK = 8 * 1024 * 1024
DEFAULT_RANGE_WORKERS = 8
MAX_WARM_BODY = 16 * 1024
MAX_LINE_BYTES = 8192
MAX_TRAILERS = 64
WARM_TIMEOUT = 30.0
PULL_THROUGH_TIMEOUT = 180.0
SOCKET_TIMEOUT_S = 60.0
UTIME_THROTTLE_S = 60.0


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


class _OriginValidationError(ValueError):
    pass


class _OriginHttpError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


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


class _InflightFetch:
    """Singleflight state shared by concurrent pull-through/warm callers for one key."""

    def __init__(self, key: str) -> None:
        self.key = key
        self.event = threading.Event()
        self.ok = False
        self.status = 502
        self.error = ""
        self.size = 0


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
        try:
            conn = _open_origin_conn(parsed, pinned_ip, timeout)
            conn.request("GET", target, headers={"Range": f"bytes={start}-{end}"})
            resp = conn.getresponse()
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
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
    raise RuntimeError(f"range {start}-{end} failed: {last_err}")


class BlobStore:
    """Thread-safe atomic immutable blob store with size-bounded LRU eviction."""

    def __init__(
        self,
        cache_dir: str,
        max_bytes: int,
        hmac_key: bytes,
        *,
        allow_insecure_origin: bool = False,
        allow_private_origin: bool = False,
        range_threshold_bytes: int = DEFAULT_RANGE_THRESHOLD,
        range_chunk_bytes: int = DEFAULT_RANGE_CHUNK,
        range_workers: int = DEFAULT_RANGE_WORKERS,
    ) -> None:
        self.cache_dir = cache_dir
        self.blobs_dir = os.path.join(cache_dir, "blobs")
        self.tmp_dir = os.path.join(cache_dir, "tmp")
        self.max_bytes = max(1, int(max_bytes))
        self.hmac_key = hmac_key
        self.allow_insecure_origin = bool(allow_insecure_origin)
        self.allow_private_origin = bool(allow_private_origin)
        self.range_threshold_bytes = max(1, int(range_threshold_bytes))
        self.range_chunk_bytes = max(1, int(range_chunk_bytes))
        self.range_workers = max(1, int(range_workers))
        self._lock = threading.Lock()
        self._lru: OrderedDict[str, tuple[str, int]] = OrderedDict()
        self._last_utime: dict[str, float] = {}
        self._total_bytes = 0
        self._reserved_bytes = 0
        self._inflight: dict[str, _InflightFetch] = {}
        self._warm_inflight: dict[str, _InflightFetch] = {}
        self._warm_pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="blob-warm")

        os.makedirs(self.blobs_dir, exist_ok=True)
        os.makedirs(self.tmp_dir, exist_ok=True)
        self._cleanup_tmp()
        self._scan_existing()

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
        with self._lock:
            for _mtime_ns, digest, path, size in found:
                self._lru[digest] = (path, size)
                self._total_bytes += size
            self._evict_locked(reserve=0)

    def _evict_locked(self, reserve: int) -> None:
        while self._lru and (self._total_bytes + self._reserved_bytes + reserve > self.max_bytes):
            digest, (path, size) = self._lru.popitem(last=False)
            self._last_utime.pop(digest, None)
            self._total_bytes = max(0, self._total_bytes - size)
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
            except OSError as e:
                log("cache evict error:", path, e)

    def reserve_space(self, needed_bytes: int) -> int:
        if needed_bytes <= 0:
            return 0
        with self._lock:
            self._evict_locked(reserve=needed_bytes)
            self._reserved_bytes += needed_bytes
            return needed_bytes

    def release_space(self, reserved_bytes: int) -> None:
        if reserved_bytes <= 0:
            return
        with self._lock:
            self._reserved_bytes = max(0, self._reserved_bytes - reserved_bytes)

    def evict_for_enospc(self, min_bytes: int = STREAM_CHUNK) -> bool:
        freed = 0
        evicted_any = False
        with self._lock:
            while self._lru and (not evicted_any or freed < min_bytes):
                digest, (path, size) = self._lru.popitem(last=False)
                self._last_utime.pop(digest, None)
                self._total_bytes = max(0, self._total_bytes - size)
                freed += size
                evicted_any = True
                try:
                    os.unlink(path)
                except FileNotFoundError:
                    pass
                except OSError as e:
                    log("cache evict error:", path, e)
        return evicted_any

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
            if digest in self._lru:
                self._lru.move_to_end(digest)
            else:
                try:
                    cur_st = os.lstat(dst)
                except OSError:
                    cur_st = None
                if cur_st is not None and cur_st.st_ino == st.st_ino and cur_st.st_dev == st.st_dev:
                    self._lru[digest] = (dst, st.st_size)
                    self._total_bytes += st.st_size
                    self._evict_locked(reserve=0)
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

    def commit_temp(self, key: str, tmp_path: str, size: int, reserved: int = 0) -> bool:
        """Atomically publish tmp_path for immutable key. Returns True if already existed."""
        digest = digest_for_key(key)
        dst = self._dst_path(digest)
        existed = False
        try:
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            try:
                os.link(tmp_path, dst)
            except FileExistsError:
                existed = True
        except BaseException:
            self.release_space(reserved)
            raise
        with self._lock:
            if reserved > 0:
                self._reserved_bytes = max(0, self._reserved_bytes - reserved)
            if not existed and digest not in self._lru:
                self._evict_locked(reserve=size)
                self._lru[digest] = (dst, size)
                self._total_bytes += size
                self._last_utime[digest] = time.time()
            elif digest in self._lru:
                self._lru.move_to_end(digest)
        return existed

    def _download_origin_to_temp(
        self,
        url: str,
        tmp_path: str,
        timeout: float = WARM_TIMEOUT,
        pinned_ip: str | None = None,
        reserved_box: list[int] | None = None,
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
    ) -> None:
        t0 = time.monotonic()
        tmp_path = ""
        size = 0
        reserved_box = [0]
        try:
            if self.has(key):
                flight.ok = True
                flight.status = 200
                return
            tmp_path = self.new_temp_path()
            size = self._download_origin_to_temp(url, tmp_path, timeout=timeout, pinned_ip=pinned_ip, reserved_box=reserved_box)
            reserved = reserved_box[0]
            reserved_box[0] = 0
            self.commit_temp(key, tmp_path, size, reserved=reserved)
            flight.ok = True
            flight.status = 200
            flight.size = size
        except _OriginValidationError as e:
            flight.status = 400
            flight.error = str(e)
            log(f"{phase} error:", key, e)
        except PayloadTooLargeError as e:
            flight.status = 413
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
            log(f"sbx-timing: phase={phase} key={key} bytes={size} ms={ms} ok={1 if flight.ok else 0}")

    def fetch_or_wait(
        self,
        key: str,
        url: str,
        pinned_ip: str | None = None,
    ) -> tuple[tuple[object, int] | None, int, str, bool]:
        """Singleflight pull-through fetch. Returns `(opened, status, error, was_cache_hit)`."""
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

    def warm(self, key: str, url: str, pinned_ip: str | None = None) -> str:
        if self.has(key):
            return "present"
        with self._lock:
            if self.has(key):
                return "present"
            if key in self._inflight or key in self._warm_inflight:
                return "warming"
            flight = _InflightFetch(key)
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

    def close(self) -> None:
        self._warm_pool.shutdown(wait=False)


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 64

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
                        chunk = self.rfile.read(min(STREAM_CHUNK, remaining))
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
                    chunk = self.rfile.read(min(STREAM_CHUNK, remaining))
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

        def do_GET(self) -> None:
            t0 = time.monotonic()
            path, qs = self._query()
            if path == "/health":
                self._send_bytes(200, "text/plain; charset=utf-8", b"ok\n")
                return
            if not path.startswith("/blobs/"):
                self._send_json(404, {"error": "not found"})
                return
            key = path[len("/blobs/") :]
            if not validate_blob_key(key):
                self._send_json(400, {"error": "invalid blob key"})
                return

            origin = (qs.get("origin") or [""])[0]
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

            opened = store.open_for_read(key)
            was_hit = opened is not None
            if opened is None and origin:
                try:
                    _parsed, pinned_ip = resolve_origin_url(
                        origin,
                        allow_insecure=store.allow_insecure_origin,
                        allow_private=store.allow_private_origin,
                    )
                except _OriginValidationError as e:
                    self._send_json(400, {"error": str(e)})
                    return
                opened, status, err_msg, was_hit = store.fetch_or_wait(key, origin, pinned_ip=pinned_ip)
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
                range_hdr = self.headers.get("Range")
                parsed_range: tuple[int, int] | str = "ignore"
                if range_hdr:
                    parsed_range = parse_byte_range(range_hdr, total_size)
                    if parsed_range == "unsatisfiable":
                        self.send_response(416)
                        self.send_header("Content-Range", f"bytes */{total_size}")
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                if isinstance(parsed_range, tuple):
                    start, end = parsed_range
                    length = end - start + 1
                    self.send_response(206)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Accept-Ranges", "bytes")
                    self.send_header("Content-Range", f"bytes {start}-{end}/{total_size}")
                    self.send_header("Content-Length", str(length))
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
            if not self._verify_auth("PUT", key, qs):
                return

            if store.has(key):
                try:
                    for _chunk in self._iter_request_body(max_bytes=store.max_bytes):
                        pass
                except PayloadTooLargeError as e:
                    self.close_connection = True
                    self._send_json(413, {"error": str(e)})
                    return
                except LookupError as e:
                    self.close_connection = True
                    self._send_json(411, {"error": str(e)})
                    return
                except ValueError as e:
                    self.close_connection = True
                    self._send_json(400, {"error": str(e)})
                    return
                except (BrokenPipeError, ConnectionResetError, TimeoutError, socket.timeout):
                    self.close_connection = True
                    return
                ms = int((time.monotonic() - t0) * 1000)
                log(f"sbx-timing: phase=cache_put key={key} bytes=0 existed=1 ms={ms}")
                self._send_json(200, {"cached": True, "existed": True})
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
                existed = store.commit_temp(key, tmp_path, total, reserved=r)
                ms = int((time.monotonic() - t0) * 1000)
                log(f"sbx-timing: phase=cache_put key={key} bytes={total} existed={1 if existed else 0} ms={ms}")
                self._send_json(200, {"cached": True, "existed": existed, "bytes": total})
            except PayloadTooLargeError as e:
                self.close_connection = True
                self._send_json(413, {"error": str(e)})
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

        def do_POST(self) -> None:
            path, qs = self._query()
            if not path.startswith("/warm/"):
                self.close_connection = True
                self._send_json(404, {"error": "not found"})
                return
            key = path[len("/warm/") :]
            if not validate_blob_key(key):
                self.close_connection = True
                self._send_json(400, {"error": "invalid blob key"})
                return
            chunks: list[bytes] = []
            try:
                for chunk in self._iter_request_body(max_bytes=MAX_WARM_BODY):
                    chunks.append(chunk)
            except PayloadTooLargeError as e:
                self.close_connection = True
                self._send_json(413, {"error": str(e)})
                return
            except LookupError as e:
                self.close_connection = True
                self._send_json(411, {"error": str(e)})
                return
            except ValueError as e:
                self.close_connection = True
                self._send_json(400, {"error": str(e)})
                return
            except (BrokenPipeError, ConnectionResetError, TimeoutError, socket.timeout):
                self.close_connection = True
                return

            raw_body = b"".join(chunks)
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
            origin_hash = hashlib.sha256(url.encode("utf-8")).hexdigest()
            if not self._verify_auth("WARM", key, qs, origin_hash=origin_hash):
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

            status_word = store.warm(key, url, pinned_ip=pinned_ip)
            self._send_json(200 if status_word == "present" else 202, {"status": status_word})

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
    hmac_key = _load_hmac_key(cfg)

    store = BlobStore(
        cache_dir=cache_dir,
        max_bytes=max_bytes,
        hmac_key=hmac_key,
        allow_insecure_origin=bool(cfg.get("allow_insecure_origin", False)),
        allow_private_origin=bool(cfg.get("allow_private_origin", False)),
        range_threshold_bytes=int(cfg.get("range_threshold_bytes") or DEFAULT_RANGE_THRESHOLD),
        range_chunk_bytes=int(cfg.get("range_chunk_bytes") or DEFAULT_RANGE_CHUNK),
        range_workers=int(cfg.get("range_workers") or DEFAULT_RANGE_WORKERS),
    )
    server = ReusableThreadingHTTPServer((listen, port), make_handler(store))

    wake_r, wake_w = os.pipe()
    os.set_blocking(wake_w, False)
    stopping = threading.Event()

    def _shutdown_watcher() -> None:
        try:
            data = os.read(wake_r, 1)
        except OSError:
            return
        if not data or stopping.is_set():
            return
        log("received signal, shutting down")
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
