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
from concurrent.futures import ThreadPoolExecutor
import errno
import hashlib
import hmac
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
import re
import signal
import socket
import ssl
import sys
import threading
import time
import urllib.parse
import uuid


BLOB_KEY_RE = re.compile(r"^(?:snapshots|overlays)/[a-z0-9][a-z0-9._-]{0,120}$")
STREAM_CHUNK = 1024 * 1024
SENDFILE_CHUNK = 64 * 1024 * 1024
DEFAULT_MAX_BYTES = 80 * 1024 * 1024 * 1024
DEFAULT_RANGE_THRESHOLD = 16 * 1024 * 1024
DEFAULT_RANGE_CHUNK = 8 * 1024 * 1024
DEFAULT_RANGE_WORKERS = 8
MAX_WARM_BODY = 16 * 1024
WARM_TIMEOUT = 30.0
PULL_THROUGH_TIMEOUT = 180.0
UTIME_THROTTLE_S = 60.0
CONTENT_RANGE_RE = re.compile(r"^bytes\s+(\d+)-(\d+)/(\d+)$", re.I)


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
    """Validate pull-through origin URL against SSRF (scheme, host, private/IMDS IPs)."""
    if not url or len(url) > MAX_WARM_BODY:
        return False, "invalid origin url length"
    parsed = urllib.parse.urlsplit(url)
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


class _OriginHttpError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


class _InflightFetch:
    """Singleflight state shared by concurrent pull-through/warm callers for one key."""

    def __init__(self, key: str) -> None:
        self.key = key
        self.event = threading.Event()
        self.ok = False
        self.status = 502
        self.error = ""
        self.size = 0


def _open_origin_conn(parsed: urllib.parse.SplitResult, timeout: float) -> http.client.HTTPConnection:
    host = parsed.hostname or ""
    if parsed.scheme == "http":
        return http.client.HTTPConnection(host, parsed.port or 80, timeout=timeout)
    if parsed.scheme == "https":
        return http.client.HTTPSConnection(host, parsed.port or 443, timeout=timeout)
    raise ValueError(f"unsupported scheme: {parsed.scheme}")


def _url_target(parsed: urllib.parse.SplitResult) -> str:
    target = parsed.path or "/"
    if parsed.query:
        target = f"{target}?{parsed.query}"
    return target


def _fetch_origin_range(parsed: urllib.parse.SplitResult, start: int, end: int, timeout: float) -> bytes:
    target = _url_target(parsed)
    expected = end - start + 1
    last_err: Exception | None = None
    for attempt in range(4):
        conn: http.client.HTTPConnection | None = None
        try:
            conn = _open_origin_conn(parsed, timeout)
            conn.request("GET", target, headers={"Range": f"bytes={start}-{end}"})
            resp = conn.getresponse()
            if resp.status not in (200, 206):
                body = resp.read().decode("utf-8", errors="replace")[:200]
                if resp.status in (500, 502, 503, 504) and attempt < 3:
                    time.sleep(0.2 * (2**attempt))
                    continue
                raise _OriginHttpError(404 if resp.status == 404 else 502, f"origin HTTP {resp.status}: {body}")
            chunks: list[bytes] = []
            while True:
                chunk = resp.read(STREAM_CHUNK)
                if not chunk:
                    break
                chunks.append(chunk)
            data = b"".join(chunks)
            if len(data) != expected:
                raise TimeoutError(f"short range {start}-{end}: got {len(data)}, expected {expected}")
            return data
        except _OriginHttpError:
            raise
        except Exception as e:
            last_err = e
            if attempt < 3:
                time.sleep(0.2 * (2**attempt))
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
        self._warming: set[str] = set()
        self._inflight: dict[str, _InflightFetch] = {}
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
        while self._lru and (self._total_bytes + reserve > self.max_bytes):
            digest, (path, size) = self._lru.popitem(last=False)
            self._last_utime.pop(digest, None)
            self._total_bytes = max(0, self._total_bytes - size)
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
            except OSError as e:
                log("cache evict error:", path, e)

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
                self._lru[digest] = (dst, st.st_size)
                self._total_bytes += st.st_size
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
        return os.path.join(self.tmp_dir, f"{uuid.uuid4().hex}.tmp")

    def commit_temp(self, key: str, tmp_path: str, size: int) -> bool:
        """Atomically publish tmp_path for immutable key. Returns True if already existed."""
        digest = digest_for_key(key)
        dst = self._dst_path(digest)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        existed = False
        try:
            os.link(tmp_path, dst)
        except FileExistsError:
            existed = True
        with self._lock:
            if not existed and digest not in self._lru:
                self._evict_locked(reserve=size)
                self._lru[digest] = (dst, size)
                self._total_bytes += size
                self._last_utime[digest] = time.time()
            elif digest in self._lru:
                self._lru.move_to_end(digest)
        return existed

    def _download_origin_to_temp(self, url: str, tmp_path: str, timeout: float = WARM_TIMEOUT) -> int:
        """Download `url` to `tmp_path`, upgrading to parallel ranged GETs for large objects."""
        parsed = urllib.parse.urlsplit(url)
        target = _url_target(parsed)
        chunk_bytes = self.range_chunk_bytes
        conn = _open_origin_conn(parsed, timeout)
        try:
            conn.request("GET", target, headers={"Range": f"bytes=0-{chunk_bytes - 1}"})
            resp = conn.getresponse()
            if resp.status == 206:
                cr = (resp.getheader("Content-Range") or "").strip()
                m = CONTENT_RANGE_RE.match(cr)
                if m:
                    r_start, r_end, total = int(m.group(1)), int(m.group(2)), int(m.group(3))
                    if total <= 0:
                        raise _OriginHttpError(502, "origin returned empty blob")
                    if total > self.max_bytes:
                        raise PayloadTooLargeError("blob exceeds max_bytes")
                    first_chunks: list[bytes] = []
                    first_size = 0
                    while True:
                        chunk = resp.read(STREAM_CHUNK)
                        if not chunk:
                            break
                        first_size += len(chunk)
                        if first_size > self.max_bytes:
                            raise PayloadTooLargeError("blob exceeds max_bytes")
                        first_chunks.append(chunk)
                    first_data = b"".join(first_chunks)
                    expected_first = r_end - r_start + 1
                    if r_start != 0 or len(first_data) != expected_first:
                        raise RuntimeError(f"unexpected first range {r_start}-{r_end} len={len(first_data)}")
                    if r_end + 1 >= total:
                        with open(tmp_path, "wb") as out:
                            out.write(first_data)
                            out.flush()
                        return total
                    # Large object: pre-allocate and fetch remaining ranges concurrently via pwrite.
                    fd = os.open(tmp_path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
                    try:
                        os.ftruncate(fd, total)
                        written = 0
                        while written < len(first_data):
                            n = os.pwrite(fd, first_data[written:], written)
                            if n <= 0:
                                raise OSError("short pwrite on first chunk")
                            written += n
                        ranges = [
                            (start, min(start + chunk_bytes - 1, total - 1))
                            for start in range(r_end + 1, total, chunk_bytes)
                        ]
                        with ThreadPoolExecutor(
                            max_workers=min(self.range_workers, len(ranges)),
                            thread_name_prefix="blob-range",
                        ) as pool:
                            futs = [
                                (s, pool.submit(_fetch_origin_range, parsed, s, e, timeout))
                                for s, e in ranges
                            ]
                            for s, fut in futs:
                                data = fut.result()
                                pos = 0
                                while pos < len(data):
                                    n = os.pwrite(fd, data[pos:], s + pos)
                                    if n <= 0:
                                        raise OSError("short pwrite on range chunk")
                                    pos += n
                    finally:
                        os.close(fd)
                    return total
            elif resp.status == 200:
                cl_raw = resp.getheader("Content-Length")
                expected_len: int | None = None
                if cl_raw is not None:
                    try:
                        expected_len = int(cl_raw)
                    except ValueError:
                        expected_len = None
                    if expected_len is not None and expected_len > self.max_bytes:
                        raise PayloadTooLargeError("blob exceeds max_bytes")
                size = 0
                with open(tmp_path, "wb") as out:
                    while True:
                        chunk = resp.read(STREAM_CHUNK)
                        if not chunk:
                            break
                        size += len(chunk)
                        if size > self.max_bytes:
                            raise PayloadTooLargeError("blob exceeds max_bytes")
                        out.write(chunk)
                    out.flush()
                if size == 0:
                    raise _OriginHttpError(502, "origin returned empty blob")
                if expected_len is not None and size != expected_len:
                    raise TimeoutError(f"truncated origin stream {size}/{expected_len}")
                return size
            else:
                body = resp.read().decode("utf-8", errors="replace")[:200]
                raise _OriginHttpError(404 if resp.status == 404 else 502, f"origin HTTP {resp.status}: {body}")
        finally:
            try:
                conn.close()
            except Exception:
                pass
        raise _OriginHttpError(502, "invalid Content-Range from origin")

    def _run_inflight(self, key: str, url: str, flight: _InflightFetch, *, phase: str, timeout: float) -> None:
        t0 = time.monotonic()
        tmp_path = ""
        size = 0
        try:
            if self.has(key):
                flight.ok = True
                flight.status = 200
                return
            tmp_path = self.new_temp_path()
            size = self._download_origin_to_temp(url, tmp_path, timeout=timeout)
            self.commit_temp(key, tmp_path, size)
            flight.ok = True
            flight.status = 200
            flight.size = size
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
            if tmp_path:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
            with self._lock:
                self._warming.discard(key)
                if self._inflight.get(key) is flight:
                    del self._inflight[key]
            flight.event.set()
            ms = int((time.monotonic() - t0) * 1000)
            log(f"sbx-timing: phase={phase} key={key} bytes={size} ms={ms} ok={1 if flight.ok else 0}")

    def fetch_or_wait(self, key: str, url: str) -> tuple[tuple[object, int] | None, int, str, bool]:
        """Singleflight pull-through fetch. Returns `(opened, status, error, was_cache_hit)`."""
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
            # Rare race with eviction right after has(); retry once.
            return self.fetch_or_wait(key, url)
        if is_leader:
            self._run_inflight(key, url, flight, phase="pull_through", timeout=PULL_THROUGH_TIMEOUT)
        else:
            if not flight.event.wait(timeout=PULL_THROUGH_TIMEOUT):
                return None, 504, "timed out waiting for inflight fetch", False
        if flight.ok:
            opened = self.open_for_read(key)
            if opened is not None:
                return opened, 200, "", False
            return None, 500, "cached blob missing after commit", False
        return None, flight.status, flight.error or "pull-through failed", False

    def warm(self, key: str, url: str) -> str:
        if self.has(key):
            return "present"
        with self._lock:
            if self.has(key):
                return "present"
            if key in self._warming or key in self._inflight:
                return "warming"
            flight = _InflightFetch(key)
            self._warming.add(key)
            self._inflight[key] = flight
        self._warm_pool.submit(self._run_inflight, key, url, flight, phase="cache_warm", timeout=WARM_TIMEOUT)
        return "warming"

    def close(self) -> None:
        self._warm_pool.shutdown(wait=False)


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 64


def parse_byte_range(header: str, total_size: int) -> tuple[int, int] | None:
    """Parse HTTP Range header for bytes=start-end / bytes=start- / bytes=-suffix."""
    val = header.strip()
    if not val.startswith("bytes=") or "," in val:
        return None
    spec = val[len("bytes=") :].strip()
    if "-" not in spec:
        return None
    start_s, end_s = spec.split("-", 1)
    if start_s == "":
        if not end_s:
            return None
        try:
            suffix = int(end_s)
        except ValueError:
            return None
        if suffix <= 0 or total_size <= 0:
            return None
        start = max(0, total_size - suffix)
        return start, total_size - 1
    try:
        start = int(start_s)
        end = int(end_s) if end_s else total_size - 1
    except ValueError:
        return None
    if start < 0 or start >= total_size:
        return None
    end = min(end, total_size - 1)
    if end < start:
        return None
    return start, end


def make_handler(store: BlobStore) -> type[BaseHTTPRequestHandler]:
    class CacheHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: object) -> None:
            log("http", self.address_string(), fmt % args)

        def handle(self) -> None:
            try:
                super().handle()
            except (ConnectionResetError, BrokenPipeError):
                self.close_connection = True

        def _send_bytes(self, status: int, content_type: str, body: bytes) -> None:
            try:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if body:
                    self.wfile.write(body)
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError):
                self.close_connection = True

        def _send_json(self, status: int, obj: object) -> None:
            self._send_bytes(status, "application/json", json.dumps(obj).encode("utf-8"))

        def _query(self) -> tuple[str, dict[str, list[str]]]:
            parsed = urllib.parse.urlsplit(self.path)
            return urllib.parse.unquote(parsed.path), urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

        def _iter_request_body(self, max_bytes: int | None = None):
            te = (self.headers.get("Transfer-Encoding") or "").lower()
            total = 0
            if "chunked" in te:
                while True:
                    line = self.rfile.readline()
                    if not line:
                        raise ValueError("unexpected EOF in chunked body")
                    size_hex = line.split(b";", 1)[0].strip()
                    size = int(size_hex or b"0", 16)
                    if size == 0:
                        while True:
                            trailer = self.rfile.readline()
                            if trailer in (b"\r\n", b"\n", b""):
                                break
                        return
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
                cl_raw = self.headers.get("Content-Length")
                if cl_raw is None:
                    raise LookupError("Content-Length or chunked Transfer-Encoding required")
                remaining = int(cl_raw)
                if max_bytes is not None and remaining > max_bytes:
                    raise PayloadTooLargeError("blob exceeds max_bytes")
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
                try:
                    while remaining > 0:
                        try:
                            n = os.sendfile(out_fd, in_fd, offset, min(SENDFILE_CHUNK, remaining))
                        except InterruptedError:
                            continue
                        except BlockingIOError:
                            time.sleep(0.001)
                            continue
                        if n == 0:
                            break
                        offset += n
                        remaining -= n
                        sent_total += n
                    if remaining > 0:
                        self.close_connection = True
                    return True
                except OSError as e:
                    if sent_total == 0 and e.errno in (errno.ENOSYS, errno.EINVAL, errno.ENOTSOCK, errno.EOPNOTSUPP):
                        pass
                    else:
                        raise
            f.seek(start)
            remaining = length
            while remaining > 0:
                chunk = f.read(min(STREAM_CHUNK, remaining))
                if not chunk:
                    break
                self.wfile.write(chunk)
                remaining -= len(chunk)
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
                ok_dns, reason = validate_origin_url(
                    origin,
                    allow_insecure=store.allow_insecure_origin,
                    allow_private=store.allow_private_origin,
                    resolve_dns=True,
                )
                if not ok_dns:
                    self._send_json(400, {"error": reason})
                    return
                opened, status, err_msg, was_hit = store.fetch_or_wait(key, origin)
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
                if range_hdr:
                    parsed_range = parse_byte_range(range_hdr, total_size)
                    if parsed_range is None:
                        self.send_response(416)
                        self.send_header("Content-Range", f"bytes */{total_size}")
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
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
            except (BrokenPipeError, ConnectionResetError):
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
                ms = int((time.monotonic() - t0) * 1000)
                log(f"sbx-timing: phase=cache_put key={key} bytes=0 existed=1 ms={ms}")
                self._send_json(200, {"cached": True, "existed": True})
                return

            tmp_path = store.new_temp_path()
            total = 0
            try:
                with open(tmp_path, "wb") as out:
                    for chunk in self._iter_request_body(max_bytes=store.max_bytes):
                        out.write(chunk)
                        total += len(chunk)
                    out.flush()
                if total == 0:
                    self._send_json(400, {"error": "empty blob"})
                    return
                existed = store.commit_temp(key, tmp_path, total)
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
            except Exception as e:
                self.close_connection = True
                self._send_json(500, {"error": str(e)})
            finally:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

        def do_POST(self) -> None:
            path, qs = self._query()
            if not path.startswith("/warm/"):
                self._send_json(404, {"error": "not found"})
                return
            key = path[len("/warm/") :]
            if not validate_blob_key(key):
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

            raw_body = b"".join(chunks)
            try:
                body = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                self._send_json(400, {"error": "invalid JSON body"})
                return
            url = body.get("url") if isinstance(body, dict) else None
            if not isinstance(url, str) or not url:
                self._send_json(400, {"error": "url is required"})
                return
            origin_hash = hashlib.sha256(url.encode("utf-8")).hexdigest()
            if not self._verify_auth("WARM", key, qs, origin_hash=origin_hash):
                return

            ok_url, reason = validate_origin_url(
                url,
                allow_insecure=store.allow_insecure_origin,
                allow_private=store.allow_private_origin,
                resolve_dns=False,
            )
            if not ok_url:
                self._send_json(400, {"error": reason})
                return

            status_word = store.warm(key, url)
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
    port = int(cfg.get("port") or 8081)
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

    def handle_signal(signum: int, _frame: object) -> None:
        log("received signal", signum, "shutting down")
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, handle_signal)
    signal.signal(signal.SIGINT, handle_signal)

    if cfg.get("ready_file"):
        with open(cfg["ready_file"], "w", encoding="utf-8") as f:
            f.write(f"{server.server_address[1]}\n")

    log("blob-cache ready", listen, server.server_address[1], cache_dir, f"max_bytes={max_bytes}")
    try:
        server.serve_forever(poll_interval=0.05)
    finally:
        store.close()
        server.server_close()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: blob-cache.py <config.json>")
    run_server(sys.argv[1])
