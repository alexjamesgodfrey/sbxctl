"""Node-local immutable blob cache DaemonSet for AWS Nitro Sandboxes (Tier 2).

Stores immutable snapshot and overlay archives (`snapshots/<id>.tar.<ext>`,
`overlays/<id>.tar.<ext>`) on the node's fast local disk behind a Service with
`internalTrafficPolicy: Local`. Requests require short-lived HMAC-SHA256
capability query parameters signed by `<pod>-snapshot` or the control plane,
keeping AWS credentials out of sandboxes while serving same-node wakes straight
from node disk/page-cache via zero-copy `os.sendfile()`:

    GET  /health                                              -> 200 ok (probes)
    GET  /stats?exp=...&sig=...                               -> cache & pin stats (WARM HMAC over "_stats")
    HEAD /blobs/<key>?exp=...&sig=...                         -> 200 + Content-Length + X-Sbx-Pinned or 404
    GET  /blobs/<key>?exp=...&sig=...                         -> stream cached blob (Range + sendfile) or 404
    GET  /blobs/<key>?exp=...&sig=...&origin=<url>[&peer=<url>][&origin_exp=...&origin_sig=...]
                                                              -> pull-through singleflight fetch (peer -> origin) + cache + stream
    PUT  /blobs/<key>?exp=...&sig=...[&pin=1|user|pending_s3] -> write immutable blob to cache with LRU eviction + optional pin
    POST /warm/<key>?exp=...&sig=...                          -> async warm from signed URL {"url": "...", "pin": true?}
    POST /pin/<key>?exp=...&sig=...                           -> pin cached blob {"kind": "user"|"pending_s3"}
    DELETE /pin/<key>?exp=...&sig=...[&kind=user|pending_s3]  -> remove pin kind (or all pins)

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
DEFAULT_PEER_PORT = 8081
PEER_CONNECT_TIMEOUT = 0.3
PEER_READ_TIMEOUT = 15.0
MAX_WARM_BODY = 16 * 1024
WARM_TIMEOUT = 30.0
PULL_THROUGH_TIMEOUT = 180.0
UTIME_THROTTLE_S = 60.0
CONTENT_RANGE_RE = re.compile(r"^bytes\s+(\d+)-(\d+)/(\d+)$", re.I)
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


class InsufficientStorageError(Exception):
    pass


class _OriginHttpError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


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
    """Thread-safe atomic immutable blob store with size-bounded LRU eviction and pinned tiers."""

    def __init__(
        self,
        cache_dir: str,
        max_bytes: int,
        hmac_key: bytes,
        *,
        max_pin_bytes: int | None = None,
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
    ) -> None:
        self.cache_dir = cache_dir
        self.blobs_dir = os.path.join(cache_dir, "blobs")
        self.tmp_dir = os.path.join(cache_dir, "tmp")
        self.pins_path = os.path.join(cache_dir, "pins.json")
        os.makedirs(self.blobs_dir, exist_ok=True)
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
        self._lock = threading.Lock()
        self._pending_s3_cond = threading.Condition(self._lock)
        self._pins_io_lock = threading.Lock()
        self._pins_cond = threading.Condition(self._lock)
        self._pins_gen = 0
        self._pins_flushed_gen = 0
        self._pins_flush_count = 0
        self._pins_stop = False
        self._pins_thread: threading.Thread | None = None
        self._shutting_down = False
        self._lru: OrderedDict[str, tuple[str, int]] = OrderedDict()
        self._pins: dict[str, set[str]] = {}
        self._pending_s3_since: dict[str, float] = {}
        self._user_pin_order: OrderedDict[str, None] = OrderedDict()
        self._last_utime: dict[str, float] = {}
        self._total_bytes = 0
        self._warming: set[str] = set()
        self._inflight: dict[str, _InflightFetch] = {}
        self._warm_pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="blob-warm")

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
            return True
        except OSError as e:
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
            ok = self._write_pins_payload(payload)
            with self._lock:
                if ok:
                    if gen > self._pins_flushed_gen:
                        self._pins_flushed_gen = gen
                    self._pins_flush_count += 1
                self._pins_cond.notify_all()
            return ok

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
        expired: list[str] = []
        for digest, since in list(self._pending_s3_since.items()):
            if (cur - since) >= self.pending_s3_ttl_seconds:
                expired.append(digest)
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
        cnt = 0
        for digest in self._lru:
            kinds = self._pins.get(digest)
            if kinds and "pending_s3" in kinds:
                cnt += 1
        return cnt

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
        if self._total_bytes + reserve <= self.max_bytes:
            return
        to_evict: list[tuple[str, str, int]] = []
        freed = 0
        for digest, (path, size) in self._lru.items():
            if self._total_bytes - freed + reserve <= self.max_bytes:
                break
            if self._pins.get(digest):
                continue
            to_evict.append((digest, path, size))
            freed += size
        for digest, path, size in to_evict:
            self._lru.pop(digest, None)
            self._last_utime.pop(digest, None)
            self._total_bytes = max(0, self._total_bytes - size)
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
            except OSError as e:
                log("cache evict error:", path, e)

    def _user_pinned_bytes_locked(self) -> int:
        total = 0
        for digest, kinds in self._pins.items():
            if "user" in kinds:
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
            # Demote oldest user-pinned blobs (making them normal LRU entries, never deleting
            # pending_s3 pins) until the new user pin fits within max_pin_bytes.
            used = self._user_pinned_bytes_locked()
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

    def pin(self, key: str, kind: str) -> bool:
        digest = digest_for_key(key)
        with self._lock:
            if digest not in self._lru:
                dst = self._dst_path(digest)
                try:
                    st = os.stat(dst)
                except OSError:
                    return False
                self._lru[digest] = (dst, st.st_size)
                self._total_bytes += st.st_size
            return self._set_pin_locked(digest, kind, strict_cap=True)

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
            return {
                "bytes": self._total_bytes,
                "pinnedBytes": pinned_bytes,
                "pendingS3Bytes": pending_s3_bytes,
                "count": len(self._lru),
                "pinnedCount": pinned_count,
                "pendingS3Count": pending_s3_count,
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
        unquoted_path = urllib.parse.unquote(parsed.path)
        if unquoted_path != f"/blobs/{expected_key}":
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
            if digest in self._lru:
                self._lru.move_to_end(digest)
            else:
                self._lru[digest] = (dst, st.st_size)
                self._total_bytes += st.st_size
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
        return os.path.join(self.tmp_dir, f"{uuid.uuid4().hex}.tmp")

    def commit_temp(
        self,
        key: str,
        tmp_path: str,
        size: int,
        *,
        pin_kind: str | None = None,
        strict_pin_cap: bool = True,
    ) -> bool:
        """Atomically publish tmp_path for immutable key. Returns True if already existed."""
        digest = digest_for_key(key)
        dst = self._dst_path(digest)
        existed = False
        with self._lock:
            if pin_kind == "user" and strict_pin_cap and size > self.max_pin_bytes:
                raise InsufficientStorageError("blob exceeds max_pin_bytes")
            if digest in self._lru:
                self._lru.move_to_end(digest)
                existed = True
            else:
                self._evict_locked(reserve=size)
                if self._total_bytes + size > self.max_bytes:
                    raise InsufficientStorageError("cache full: pinned blobs cannot be evicted")
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                try:
                    os.link(tmp_path, dst)
                except FileExistsError:
                    existed = True
                if not existed:
                    self._lru[digest] = (dst, size)
                    self._total_bytes += size
                    self._last_utime[digest] = time.time()
            if pin_kind:
                self._set_pin_locked(digest, pin_kind, strict_cap=strict_pin_cap)
        return existed

    def _download_peer_to_temp(
        self,
        peer_url: str,
        tmp_path: str,
        *,
        connect_timeout: float = PEER_CONNECT_TIMEOUT,
        read_timeout: float = PEER_READ_TIMEOUT,
    ) -> int | None:
        """Try fetching a cached blob from an intra-AZ peer blob-cache. Returns size or None on miss/error."""
        parsed = urllib.parse.urlsplit(peer_url)
        target = _url_target(parsed)
        conn: http.client.HTTPConnection | None = None
        try:
            conn = _open_origin_conn(parsed, connect_timeout)
            conn.connect()
            if conn.sock is not None:
                try:
                    conn.sock.settimeout(read_timeout)
                except OSError:
                    pass
            conn.request("GET", target)
            resp = conn.getresponse()
            if resp.status != 200:
                resp.read()
                log("peer miss:", parsed.netloc, parsed.path, f"status={resp.status}")
                return None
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

    def _run_inflight(
        self,
        key: str,
        url: str,
        flight: _InflightFetch,
        *,
        phase: str,
        timeout: float,
        peer_url: str = "",
    ) -> None:
        t0 = time.monotonic()
        tmp_path = ""
        size = 0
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
            if peer_url:
                fetched_size = self._download_peer_to_temp(peer_url, tmp_path)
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
                size = self._download_origin_to_temp(url, tmp_path, timeout=timeout)
                source = "origin"
            self.commit_temp(key, tmp_path, size, pin_kind=flight.pin_kind, strict_pin_cap=False)
            flight.ok = True
            flight.status = 200
            flight.size = size
            flight.source = source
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
            log(f"sbx-timing: phase={phase} source={source} key={key} bytes={size} ms={ms} ok={1 if flight.ok else 0}")

    def fetch_or_wait(self, key: str, url: str, *, peer_url: str = "") -> tuple[tuple[object, int] | None, int, str, bool]:
        """Singleflight pull-through fetch (peer -> origin). Returns `(opened, status, error, was_cache_hit)`."""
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
            return self.fetch_or_wait(key, url, peer_url=peer_url)
        if is_leader:
            self._run_inflight(
                key,
                url,
                flight,
                phase="pull_through",
                timeout=PULL_THROUGH_TIMEOUT,
                peer_url=peer_url,
            )
        else:
            if not flight.event.wait(timeout=PULL_THROUGH_TIMEOUT):
                return None, 504, "timed out waiting for inflight fetch", False
        if flight.ok:
            opened = self.open_for_read(key)
            if opened is not None:
                return opened, 200, "", False
            return None, 500, "cached blob missing after commit", False
        return None, flight.status, flight.error or "pull-through failed", False

    def warm(self, key: str, url: str, *, pin_kind: str | None = None) -> str:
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
            existing = self._inflight.get(key)
            if existing is not None:
                if pin_kind and not existing.pin_kind:
                    existing.pin_kind = pin_kind
                return "warming"
            if key in self._warming:
                return "warming"
            flight = _InflightFetch(key, pin_kind=pin_kind)
            self._warming.add(key)
            self._inflight[key] = flight
        self._warm_pool.submit(self._run_inflight, key, url, flight, phase="cache_warm", timeout=WARM_TIMEOUT)
        return "warming"

    def close(self) -> None:
        self._warm_pool.shutdown(wait=False)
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

        def _send_head_status(self, status: int, headers: dict[str, str] | None = None) -> None:
            try:
                self.send_response(status)
                if headers:
                    for k, v in headers.items():
                        self.send_header(k, v)
                else:
                    self.send_header("Content-Length", "0")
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
            self._send_head_status(
                200,
                {
                    "Content-Type": "application/octet-stream",
                    "Accept-Ranges": "bytes",
                    "Content-Length": str(size),
                    "X-Sbx-Pinned": pin_lbl,
                },
            )

        def do_GET(self) -> None:
            t0 = time.monotonic()
            path, qs = self._query()
            if path == "/health":
                self._send_bytes(200, "text/plain; charset=utf-8", b"ok\n")
                return
            if path == "/stats":
                if not self._verify_auth("WARM", "_stats", qs):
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

            opened = store.open_for_read(key)
            was_hit = opened is not None
            if opened is None and (origin or peer):
                if origin:
                    ok_dns, reason = validate_origin_url(
                        origin,
                        allow_insecure=store.allow_insecure_origin,
                        allow_private=store.allow_private_origin,
                        resolve_dns=True,
                    )
                    if not ok_dns:
                        self._send_json(400, {"error": reason})
                        return
                opened, status, err_msg, was_hit = store.fetch_or_wait(key, origin, peer_url=peer)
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

            pin_raw = (qs.get("pin") or [""])[0].strip().lower()
            pin_kind: str | None = None
            if pin_raw in ("", "0", "false"):
                pin_kind = None
            elif pin_raw in ("1", "true", "user"):
                pin_kind = "user"
            elif pin_raw == "pending_s3":
                pin_kind = "pending_s3"
            else:
                self.close_connection = True
                self._send_json(400, {"error": "invalid pin kind"})
                return

            if pin_kind == "pending_s3" and store.is_shutting_down():
                self.close_connection = True
                self._send_json(503, {"error": "blob-cache shutting down"})
                return

            if store.has(key):
                try:
                    for _chunk in self._iter_request_body(max_bytes=store.max_bytes):
                        pass
                    if pin_kind:
                        store.pin(key, pin_kind)
                except PayloadTooLargeError as e:
                    self.close_connection = True
                    self._send_json(413, {"error": str(e)})
                    return
                except InsufficientStorageError as e:
                    self.close_connection = True
                    self._send_json(507, {"error": str(e)})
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
                self._send_json(200, {"cached": True, "existed": True, "pinned": store.pin_label(key)})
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
                existed = store.commit_temp(key, tmp_path, total, pin_kind=pin_kind, strict_pin_cap=True)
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
            if path.startswith("/pin/"):
                key = path[len("/pin/") :]
                if not validate_blob_key(key):
                    self._send_json(400, {"error": "invalid blob key"})
                    return
                if not self._verify_auth("WARM", key, qs):
                    return
                chunks: list[bytes] = []
                try:
                    for chunk in self._iter_request_body(max_bytes=MAX_WARM_BODY):
                        chunks.append(chunk)
                except PayloadTooLargeError as e:
                    self.close_connection = True
                    self._send_json(413, {"error": str(e)})
                    return
                except LookupError:
                    chunks = []
                except ValueError as e:
                    self.close_connection = True
                    self._send_json(400, {"error": str(e)})
                    return
                raw_body = b"".join(chunks).strip()
                if raw_body:
                    try:
                        body = json.loads(raw_body.decode("utf-8"))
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
                try:
                    ok = store.pin(key, kind)
                except InsufficientStorageError as e:
                    self._send_json(507, {"error": str(e)})
                    return
                if not ok:
                    self._send_json(404, {"error": "not found"})
                    return
                self._send_json(200, {"key": key, "pinned": store.pin_label(key)})
                return

            if not path.startswith("/warm/"):
                self._send_json(404, {"error": "not found"})
                return
            key = path[len("/warm/") :]
            if not validate_blob_key(key):
                self._send_json(400, {"error": "invalid blob key"})
                return
            chunks = []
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

            raw_pin = body.get("pin") if isinstance(body, dict) else None
            pin_kind = "user" if raw_pin in (True, 1, "1", "true", "user") else None
            status_word = store.warm(key, url, pin_kind=pin_kind)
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
            if not self._verify_auth("WARM", key, qs):
                return
            kind = (qs.get("kind") or [""])[0].strip()
            if kind and kind not in VALID_PIN_KINDS:
                self._send_json(400, {"error": "kind must be user or pending_s3"})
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
    port = int(cfg["port"]) if cfg.get("port") is not None else 8081
    cache_dir = str(cfg.get("cache_dir") or "/cache")
    max_bytes = int(cfg.get("max_bytes") or DEFAULT_MAX_BYTES)
    max_pin_bytes = int(cfg["max_pin_bytes"]) if cfg.get("max_pin_bytes") is not None else None
    peer_port = int(cfg.get("peer_port") or DEFAULT_PEER_PORT)
    hmac_key = _load_hmac_key(cfg)

    store = BlobStore(
        cache_dir=cache_dir,
        max_bytes=max_bytes,
        hmac_key=hmac_key,
        max_pin_bytes=max_pin_bytes,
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
    )
    server = ReusableThreadingHTTPServer((listen, port), make_handler(store))
    shutdown_started = threading.Event()

    def graceful_shutdown() -> None:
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

    def handle_signal(signum: int, _frame: object) -> None:
        log("received signal", signum, "shutting down")
        if not shutdown_started.is_set():
            shutdown_started.set()
            threading.Thread(target=graceful_shutdown, name="blob-cache-drain", daemon=True).start()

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
