"""Overlayfs snapshot layer helper for AWS Nitro Sandboxes."""

from __future__ import annotations

import argparse
from concurrent.futures import Future, ThreadPoolExecutor, as_completed
from contextlib import suppress
import errno
try:
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]
import hashlib
import http.client
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request


def _env_int(name: str, default: int) -> int:
    try:
        val = int(os.environ.get(name, "").strip() or 0)
        return val if val > 0 else default
    except ValueError:
        return default


STREAM_CHUNK = 262_144
EXIT_DISK_FULL = 28
LOCAL_WRITE_THROUGH_RETRY_EXIT = 75
DEFAULT_PART_SIZE = 16 * 1024 * 1024
DEFAULT_RANGE_THRESHOLD = _env_int("SBX_RANGE_THRESHOLD_BYTES", 16 * 1024 * 1024)
DEFAULT_RANGE_CHUNK = _env_int("SBX_RANGE_CHUNK_BYTES", 8 * 1024 * 1024)
DEFAULT_RANGE_WORKERS = _env_int("SBX_RANGE_WORKERS", 8)
DEFAULT_UPLOAD_WORKERS = 6
DEFAULT_READ_TIMEOUT = 20.0
DEFAULT_CONNECT_TIMEOUT = 5.0
DEFAULT_REBASE_DELTA_BYTES = 512 * 1024 * 1024
DEFAULT_MIN_REBASE_BYTES = 64 * 1024 * 1024
DEFAULT_REBASE_RATIO = 0.5
CONTENT_RANGE_RE = re.compile(r"^bytes\s+(\d+)-(\d+)/(\d+)\Z", re.I)
FICLONE_IOCTL = 0x40049409
THROWAWAY_DIRS = ("tmp", "var/tmp", "var/cache/apt/archives/partial", "var/lib/apt/lists", "var/log/journal")
_SKIP_XATTRS = frozenset(("security.selinux", b"security.selinux"))


class _RangeNotSupportedError(RuntimeError):
    pass


class DiskFullError(RuntimeError):
    pass


class _LocalConnectError(RuntimeError):
    pass


class _LocalRetryableUploadError(RuntimeError):
    pass


class HttpStatusError(RuntimeError):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


def _close_quiet(*objs: object) -> None:
    for obj in objs:
        if obj is not None:
            with suppress(Exception):
                obj.close()  # type: ignore[attr-defined]


def _load_json_dict(path: str) -> dict:
    if not path or not os.path.isfile(path):
        return {}
    try:
        with open(path, encoding="utf-8") as f:
            raw = f.read().strip()
        if raw and isinstance(obj := json.loads(raw), dict):
            return obj
    except (OSError, ValueError):
        pass
    return {}


def _read_text(path: str, encoding: str = "utf-8", *, errors: str = "strict", strip: bool = False) -> str:
    with open(path, encoding=encoding, errors=errors) as f:
        text = f.read()
    return text.strip() if strip else text


def _write_json_file(path: str, obj: object) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, separators=(",", ":"))


def _timing(**fields: object) -> None:
    print("sbx-timing:", " ".join(f"{k}={v}" for k, v in fields.items()), file=sys.stderr, flush=True)


def _emit_restore_timing(
    part: str, mode: str, comp: str, t0: float, dl_started: float,
    b_cnt: int, c_cnt: int, r_cnt: int, ttfb_ms: int, dl_ms: int,
) -> None:
    after_extract_ms = int((time.monotonic() - dl_started) * 1000)
    _timing(
        phase="restore_part", part=part, mode=mode, comp=comp, bytes=b_cnt, chunks=c_cnt, retries=r_cnt,
        s3_ttfb_ms=ttfb_ms, download_ms=dl_ms, extract_ms=max(0, after_extract_ms - dl_ms),
        total_ms=int((time.monotonic() - t0) * 1000),
    )


def is_throwaway(rel: str) -> bool:
    clean = rel.lstrip("/")
    if clean.startswith(("tmp/", "var/tmp/", "var/cache/apt/archives/partial/", "var/lib/apt/lists/", "var/log/journal/")):
        return True
    apt_prefix = "var/cache/apt/archives/"
    return clean.startswith(apt_prefix) and clean.endswith(".deb") and "/" not in clean[len(apt_prefix) :]


def _is_throwaway_tree(rel: str) -> bool:
    return rel.lstrip("/") in THROWAWAY_DIRS


# ---------------------------------------------------------------- HTTP pool & helpers


def _open_conn(scheme: str, host: str, port: int, timeout: float) -> http.client.HTTPConnection:
    return (http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection)(host, port, timeout=timeout)


def _set_sock_timeout(conn: http.client.HTTPConnection, timeout: float) -> None:
    if conn.sock is not None:
        with suppress(OSError):
            conn.sock.settimeout(timeout)


def _sleep_retry(attempt: int, *, base: float = 0.2, cancel_event: threading.Event | None = None, cancel_msg: str = "cancelled") -> None:
    backoff = base * (2 ** (attempt - 1))
    if cancel_event is not None:
        if cancel_event.wait(backoff):
            raise RuntimeError(cancel_msg)
    else:
        time.sleep(backoff)


class _ConnPool:
    def __init__(self) -> None:
        self._local = threading.local()

    def _map(self) -> dict[tuple[str, str, int], http.client.HTTPConnection]:
        if (conns := getattr(self._local, "conns", None)) is None:
            conns = {}
            self._local.conns = conns
        return conns

    def acquire(self, scheme: str, host: str, port: int, timeout: float) -> tuple[http.client.HTTPConnection, bool]:
        key, conns = (scheme, host, port), self._map()
        if (conn := conns.get(key)) is not None:
            conn.timeout = timeout
            if conn.sock is not None:
                try:
                    conn.sock.settimeout(timeout)
                except OSError:
                    self.drop(scheme, host, port)
                    conn = None
        if conn is None:
            conn = _open_conn(scheme, host, port, timeout)
            conns[key] = conn
            return conn, False
        return conn, True

    def drop(self, scheme: str, host: str, port: int) -> None:
        _close_quiet(self._map().pop((scheme, host, port), None))


_HTTP_POOL = _ConnPool()


def _url_parts(url: str) -> tuple[str, str, int, str, str]:
    parsed = urllib.parse.urlsplit(url)
    scheme, host = parsed.scheme or "http", parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if scheme == "https" else 80)
    target = f"{parsed.path or '/'}?{parsed.query}" if parsed.query else (parsed.path or "/")
    return scheme, host, port, parsed.netloc or host, target


def _pooled_retry(
    scheme: str, host: str, port: int, connect_timeout: float, read_timeout: float, *,
    max_retries: int, retry_base: float = 0.2, cancel_event: threading.Event | None = None,
    cancel_msg: str = "cancelled", eager_connect: bool = False, fn,
):
    last_err: Exception | None = None
    stale_retried, retries = False, 0
    while True:
        if cancel_event is not None and cancel_event.is_set():
            raise RuntimeError(cancel_msg)
        reused = False
        try:
            conn, reused = _HTTP_POOL.acquire(scheme, host, port, connect_timeout)
            if eager_connect and conn.sock is None:
                conn.timeout = connect_timeout
                conn.connect()
            _set_sock_timeout(conn, read_timeout)
            retry_5xx, result = fn(conn, retries)
            if not retry_5xx:
                return True, result, retries
        except (http.client.RemoteDisconnected, http.client.BadStatusLine, BrokenPipeError, ConnectionResetError) as e:
            _HTTP_POOL.drop(scheme, host, port)
            last_err = e
            if reused and not stale_retried:
                stale_retried = True
                continue
        except (TimeoutError, OSError, http.client.HTTPException) as e:
            _HTTP_POOL.drop(scheme, host, port)
            last_err = e
        if retries < max_retries and (cancel_event is None or not cancel_event.is_set()):
            retries += 1
            _sleep_retry(retries, base=retry_base, cancel_event=cancel_event, cancel_msg=cancel_msg)
            continue
        return False, last_err, retries


def _sidecar_json(method: str, base_url: str, path_and_query: str, token: str, body_obj: object | None = None, timeout: float = 15.0) -> tuple[int, dict]:
    scheme, host, port, _, base_path = _url_parts(base_url.rstrip("/"))
    target = f"{'' if base_path == '/' else base_path.rstrip('/')}{path_and_query}"
    body = json.dumps(body_obj).encode("utf-8") if body_obj is not None else b""
    headers = {"X-Sbx-Snapshot-Token": token, "Content-Length": str(len(body)), **({"Content-Type": "application/json"} if body_obj is not None else {})}

    def attempt(conn: http.client.HTTPConnection, retries: int) -> tuple[bool, tuple[int, dict] | None]:
        conn.request(method, target, body=body if body else None, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        if resp.will_close:
            _HTTP_POOL.drop(scheme, host, port)
        data: dict = {}
        if raw.strip():
            try:
                loaded = json.loads(raw.decode("utf-8"))
                if isinstance(loaded, dict):
                    data = loaded
            except ValueError:
                data = {"raw": raw.decode("utf-8", errors="replace")[:250]}
        if resp.status in (500, 502, 503, 504) and retries < 2:
            return True, None
        return False, (resp.status, data)

    ok, res, _ = _pooled_retry(scheme, host, port, timeout, timeout, max_retries=2, retry_base=0.15, fn=attempt)
    if ok:
        return res
    if res is not None:
        raise res
    raise RuntimeError(f"{method} {target} exhausted retries")


# ---------------------------------------------------------------- docker-digest & plan


def compute_docker_digest(docker_dir: str) -> str:
    if not os.path.isdir(docker_dir):
        return ""
    try:
        with os.scandir(docker_dir) as it:
            if next(it, None) is None:
                return ""
    except OSError:
        return ""

    entries: list[str] = []
    for root, dirs, files in os.walk(docker_dir, topdown=True, followlinks=False):
        dirs.sort()
        files.sort()
        rel_root = os.path.relpath(root, docker_dir)
        for name in dirs + files:
            rel = (name if rel_root == "." else f"{rel_root}/{name}").replace(os.sep, "/")
            try:
                st = os.lstat(os.path.join(root, name))
            except OSError:
                continue
            kind = "d" if stat.S_ISDIR(st.st_mode) else "l" if stat.S_ISLNK(st.st_mode) else "f" if stat.S_ISREG(st.st_mode) else "o"
            entries.append(f"{rel}\0{kind}\0{st.st_size}\0{st.st_mtime_ns}")
    if not entries:
        return ""
    entries.sort()
    h = hashlib.sha256()
    for line in entries:
        h.update(line.encode("utf-8", errors="surrogateescape") + b"\n")
    return h.hexdigest()


def _measure_dir_bytes(path: str, *, filter_throwaway: bool = False) -> int:
    if not os.path.isdir(path):
        return 0
    total, seen_inodes = 0, set()
    for root, dirs, files in os.walk(path, topdown=True, followlinks=False):
        rel_root = os.path.relpath(root, path)
        rel_prefix = "" if rel_root == "." else rel_root.replace(os.sep, "/")
        if filter_throwaway:
            dirs[:] = [d for d in dirs if not (is_throwaway(rel := f"{rel_prefix}/{d}" if rel_prefix else d) or _is_throwaway_tree(rel))]
        for f in files:
            if filter_throwaway and is_throwaway(f"{rel_prefix}/{f}" if rel_prefix else f):
                continue
            try:
                st = os.lstat(os.path.join(root, f))
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode):
                if st.st_nlink > 1:
                    if (key := (st.st_dev, st.st_ino)) in seen_inodes:
                        continue
                    seen_inodes.add(key)
                total += st.st_size
    return total


def measure_upper_bytes(upper_dir: str) -> int:
    return _measure_dir_bytes(upper_dir, filter_throwaway=True)


def measure_dir_bytes(path: str) -> int:
    return _measure_dir_bytes(path, filter_throwaway=False)


def _disk_available_bytes(disk: str, backing: str = "") -> int:
    target = disk
    while target and not os.path.exists(target):
        parent = os.path.dirname(target)
        if parent == target:
            break
        target = parent
    st_disk = os.statvfs(target)
    avail = st_disk.f_bavail * st_disk.f_frsize
    eff_backing = backing or os.environ.get("SBX_DISK_BACKING_DIR", "/sbx-disk-backing")
    if eff_backing and os.path.isdir(eff_backing):
        with suppress(OSError):
            if os.stat(eff_backing).st_dev != os.stat(target).st_dev:
                st_back = os.statvfs(eff_backing)
                avail = min(avail, st_back.f_bavail * st_back.f_frsize)
    return avail


def _check_disk_fit(disk: str, required_bytes: int, backing: str = "") -> None:
    if required_bytes <= 0:
        return
    avail = _disk_available_bytes(disk, backing)
    if required_bytes > avail:
        raise DiskFullError(f"snapshot requires {required_bytes / (1024 ** 3):.2f} GiB unpacked, but disk only has {avail / (1024 ** 3):.2f} GiB available (raise [nitro] disk_gib)")


def plan_snapshot(
    disk: str, meta_path: str | None, *, upper_dir: str | None = None, docker_dir: str | None = None, base_dir: str | None = None,
    rebase_delta_bytes: int = DEFAULT_REBASE_DELTA_BYTES, min_rebase_bytes: int = DEFAULT_MIN_REBASE_BYTES, rebase_ratio: float = DEFAULT_REBASE_RATIO,
) -> dict[str, object]:
    meta = _load_json_dict(meta_path or "")
    has_base, base_bytes = bool(meta.get("has_base") or False), int(meta.get("base_bytes") or 0)
    has_docker, restore_docker_digest = bool(meta.get("has_docker") or False), str(meta.get("docker_digest") or "")

    eff_upper = upper_dir or os.path.join(disk, "upper")
    eff_docker = docker_dir or os.path.join(disk, "docker")
    upper_bytes, docker_digest = measure_upper_bytes(eff_upper), compute_docker_digest(eff_docker)

    if not has_base:
        kind, reason = "base", "initial"
    elif upper_bytes >= rebase_delta_bytes:
        kind, reason = "base", "large_delta"
    elif base_bytes > 0 and upper_bytes >= max(min_rebase_bytes, int(base_bytes * rebase_ratio)):
        kind, reason = "base", "large_delta_ratio"
    else:
        kind, reason = "delta", "delta"

    docker_mode = "none" if not docker_digest else ("inherit" if kind == "delta" and has_docker and docker_digest == restore_docker_digest else "new")
    needs_merge = kind == "base" and has_base
    if kind == "base" and not needs_merge:
        default_base = os.path.join(disk, "base", "upper")
        base_upper = base_dir or default_base
        if os.path.isdir(base_upper):
            if base_dir and base_dir != default_base:
                with suppress(OSError), os.scandir(base_upper) as it:
                    needs_merge = next(it, None) is not None
            elif measure_upper_bytes(base_upper) > 0:
                needs_merge = True

    return {
        "kind": kind, "reason": reason, "needs_merge": needs_merge, "docker_mode": docker_mode,
        "docker_digest": docker_digest, "upper_bytes": upper_bytes,
        "docker_bytes": measure_dir_bytes(eff_docker) if docker_mode == "new" else 0,
    }


# ---------------------------------------------------------------- merge


def _remove_path(path: str) -> None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    shutil.rmtree(path) if stat.S_ISDIR(st.st_mode) else os.unlink(path)


def _copy_xattrs(src: str, dst: str) -> None:
    try:
        names = os.listxattr(src, follow_symlinks=False)
    except (OSError, AttributeError):
        return
    for name in names:
        if name not in _SKIP_XATTRS:
            with suppress(OSError):
                os.setxattr(dst, name, os.getxattr(src, name, follow_symlinks=False), follow_symlinks=False)


def _apply_owner_and_mode(src_st: os.stat_result, dst: str, *, is_symlink: bool = False) -> None:
    with suppress(OSError):
        os.lchown(dst, src_st.st_uid, src_st.st_gid)
    if not is_symlink:
        with suppress(OSError):
            os.chmod(dst, stat.S_IMODE(src_st.st_mode))


def _copy_meta(src: str, dst: str, st: os.stat_result, *, is_symlink: bool = False, set_utime: bool = True) -> None:
    _apply_owner_and_mode(st, dst, is_symlink=is_symlink)
    _copy_xattrs(src, dst)
    if set_utime:
        with suppress(OSError, NotImplementedError):
            os.utime(dst, ns=(st.st_atime_ns, st.st_mtime_ns), **({"follow_symlinks": False} if is_symlink else {}))


def _try_ficlone(src: str, dst: str, *, supported_flag: list[bool] | None = None) -> bool:
    if fcntl is None or (supported_flag is not None and not supported_flag[0]):
        return False
    src_fd = dst_fd = -1
    try:
        src_fd = os.open(src, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        dst_fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        fcntl.ioctl(dst_fd, FICLONE_IOCTL, src_fd)
        return True
    except OSError as e:
        if supported_flag is not None and e.errno in (getattr(errno, x, -1) for x in ("EOPNOTSUPP", "EXDEV", "EINVAL", "ENOSYS")):
            supported_flag[0] = False
        if dst_fd >= 0:
            with suppress(OSError):
                os.close(dst_fd)
            dst_fd = -1
        with suppress(OSError):
            os.unlink(dst)
        return False
    finally:
        for fd in (dst_fd, src_fd):
            if fd >= 0:
                with suppress(OSError):
                    os.close(fd)


def _copy_entry(src: str, dst: str, st: os.stat_result, *, ficlone_supported: list[bool] | None = None) -> None:
    mode = st.st_mode
    if stat.S_ISLNK(mode):
        try:
            return os.link(src, dst, follow_symlinks=False)
        except (OSError, NotImplementedError):
            os.symlink(os.readlink(src), dst)
            return _copy_meta(src, dst, st, is_symlink=True)
    if stat.S_ISREG(mode):
        if _try_ficlone(src, dst, supported_flag=ficlone_supported):
            return _copy_meta(src, dst, st)
        with suppress(OSError):
            return os.link(src, dst)
        shutil.copy2(src, dst, follow_symlinks=False)
        return _copy_meta(src, dst, st)
    with suppress(OSError):
        return os.link(src, dst)
    if stat.S_ISFIFO(mode):
        os.mkfifo(dst, stat.S_IMODE(mode))
        _copy_meta(src, dst, st, set_utime=False)
    elif stat.S_ISCHR(mode) or stat.S_ISBLK(mode):
        os.mknod(dst, mode, st.st_rdev)
        _copy_meta(src, dst, st, set_utime=False)


def merge_layers(
    disk: str, dest: str, *, upper_dir: str | None = None, base_dir: str | None = None,
    opaque_xattr: str = "trusted.overlay.opaque", whiteout_xattr: str = "",
) -> str:
    eff_upper, eff_base = upper_dir or os.path.join(disk, "upper"), base_dir or os.path.join(disk, "base", "upper")
    out_upper = os.path.join(dest, "upper")
    os.makedirs(out_upper, exist_ok=True)
    dir_stats: dict[str, os.stat_result] = {}
    hardlink_map: dict[tuple[int, int], str] = {}
    ficlone_supported = [fcntl is not None]

    def has_xattr_y(src: str, attr: str) -> bool:
        try:
            return os.getxattr(src, attr, follow_symlinks=False) == b"y"
        except (OSError, AttributeError):
            return False

    def is_whiteout(src: str, st: os.stat_result) -> bool:
        if stat.S_ISCHR(st.st_mode) and os.major(st.st_rdev) == 0 and os.minor(st.st_rdev) == 0:
            return True
        return bool(whiteout_xattr and has_xattr_y(src, whiteout_xattr))

    def copy_file_or_hardlink(src: str, dst: str, st: os.stat_result) -> None:
        if stat.S_ISREG(st.st_mode) and st.st_nlink > 1:
            if (prev := hardlink_map.get(key := (st.st_dev, st.st_ino))) is not None:
                with suppress(OSError):
                    return os.link(prev, dst)
            _copy_entry(src, dst, st, ficlone_supported=ficlone_supported)
            hardlink_map[key] = dst
            return
        _copy_entry(src, dst, st, ficlone_supported=ficlone_supported)

    def apply_layer_dir(src_dir: str, dst_dir: str, rel_prefix: str) -> None:
        try:
            entries = sorted(os.scandir(src_dir), key=lambda e: e.name)
        except FileNotFoundError:
            return
        for entry in entries:
            rel = f"{rel_prefix}/{entry.name}" if rel_prefix else entry.name
            if is_throwaway(rel):
                continue
            src, dst = entry.path, os.path.join(dst_dir, entry.name)
            try:
                st = os.lstat(src)
            except FileNotFoundError:
                continue
            if is_whiteout(src, st) or stat.S_ISLNK(st.st_mode):
                _remove_path(dst)
                with suppress(FileNotFoundError):
                    _copy_entry(src, dst, st)
                continue
            if stat.S_ISDIR(st.st_mode):
                if has_xattr_y(src, opaque_xattr):
                    _remove_path(dst)
                else:
                    with suppress(FileNotFoundError):
                        if not stat.S_ISDIR(os.lstat(dst).st_mode):
                            os.unlink(dst)
                os.makedirs(dst, exist_ok=True)
                with suppress(OSError):
                    os.chmod(dst, 0o755)
                _copy_xattrs(src, dst)
                dir_stats[dst] = st
                if _is_throwaway_tree(rel):
                    with suppress(OSError), os.scandir(dst) as it:
                        for existing in it:
                            _remove_path(existing.path)
                    continue
                apply_layer_dir(src, dst, rel)
            else:
                _remove_path(dst)
                with suppress(FileNotFoundError):
                    copy_file_or_hardlink(src, dst, st)

    for src_upper in (eff_base, eff_upper):
        if os.path.isdir(src_upper):
            hardlink_map.clear()
            apply_layer_dir(src_upper, out_upper, "")
    for path in sorted(dir_stats.keys(), key=len, reverse=True):
        if os.path.isdir(path) and not os.path.islink(path):
            st = dir_stats[path]
            _apply_owner_and_mode(st, path)
            with suppress(OSError):
                os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
    return out_upper


# ---------------------------------------------------------------- parallel restore


def _decompress_argv(compression: str) -> list[str]:
    if compression == "zstd":
        return ["zstd", "-d", "-T0", "-c"]
    if compression == "gzip":
        return ["pigz", "-d", "-c"] if shutil.which("pigz") else ["gzip", "-d", "-c"]
    raise ValueError(f"unsupported compression: {compression}")


def _clean_owned_dir(owned_dir: str) -> None:
    if not owned_dir or os.path.abspath(owned_dir) == os.sep:
        return
    if os.path.isdir(owned_dir):
        with os.scandir(owned_dir) as it:
            for entry in it:
                _remove_path(entry.path)
    os.makedirs(owned_dir, exist_ok=True)


_TAR_XATTR_ARGS: list[str] | None = None


def _tar_xattr_args() -> list[str]:
    global _TAR_XATTR_ARGS
    if _TAR_XATTR_ARGS is None:
        base_args = ["--xattrs", "--xattrs-include=*", "--xattrs-exclude=security.selinux"]
        if sys.platform.startswith("linux"):
            _TAR_XATTR_ARGS = base_args
        else:
            try:
                out = subprocess.run(["tar", "--version"], capture_output=True, text=True, timeout=5)
                _TAR_XATTR_ARGS = base_args if "GNU tar" in (out.stdout + out.stderr) else []
            except OSError:
                _TAR_XATTR_ARGS = []
    return _TAR_XATTR_ARGS


def _drain_stream(stream, buf: bytearray, limit: int = 65536) -> None:
    marker = b"\n...[stderr truncated]...\n"
    use_marker = limit > len(marker) + 16
    head_limit = (limit // 4) if use_marker else 0
    tail_limit = (limit - head_limit - len(marker)) if use_marker else max(0, limit)
    tail, truncated = bytearray(), False
    try:
        while chunk := stream.read(4096):
            if not truncated:
                if len(buf) + len(chunk) <= limit:
                    buf.extend(chunk)
                    continue
                truncated = True
                if head_limit > len(buf):
                    need_head = head_limit - len(buf)
                    buf.extend(chunk[:need_head])
                    overflow = chunk[need_head:]
                else:
                    overflow = bytes(buf[head_limit:]) + chunk
                    del buf[head_limit:]
                if tail_limit > 0:
                    tail.extend(overflow[-tail_limit:])
            elif tail_limit > 0:
                if len(chunk) >= tail_limit:
                    tail[:] = chunk[-tail_limit:]
                else:
                    tail.extend(chunk)
                    if len(tail) > tail_limit:
                        del tail[: len(tail) - tail_limit]
    except Exception:
        pass
    finally:
        if truncated:
            if use_marker:
                buf.extend(marker)
            if tail_limit > 0:
                buf.extend(tail)
        _close_quiet(stream)


class _ExtractPipeline:
    def __init__(self, decomp: subprocess.Popen[bytes], tar_proc: subprocess.Popen[bytes]) -> None:
        self.decomp, self.tar_proc = decomp, tar_proc
        self.decomp_err, self.tar_err, self.threads = bytearray(), bytearray(), []
        for stream, buf in ((decomp.stderr, self.decomp_err), (tar_proc.stderr, self.tar_err)):
            if stream is not None:
                t = threading.Thread(target=_drain_stream, args=(stream, buf), daemon=True, name="sbx-drain")
                t.start()
                self.threads.append(t)


def _start_extract_pipeline(compression: str, target_dir: str) -> _ExtractPipeline:
    os.makedirs(target_dir, exist_ok=True)
    try:
        decomp = subprocess.Popen(_decompress_argv(compression), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except OSError as e:
        raise RuntimeError(f"failed to start decompressor: {e}") from e
    try:
        tar_proc = subprocess.Popen(["tar", *_tar_xattr_args(), "--numeric-owner", "-xf", "-", "-C", target_dir], stdin=decomp.stdout, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    except OSError as e:
        _close_quiet(decomp.stdin, decomp.stdout, decomp.stderr)
        if decomp.poll() is None:
            with suppress(OSError):
                decomp.kill()
            with suppress(OSError):
                decomp.wait()
        raise RuntimeError(f"failed to start tar extractor: {e}") from e
    assert decomp.stdout is not None and decomp.stdin is not None
    decomp.stdout.close()
    return _ExtractPipeline(decomp, tar_proc)


def _finish_extract_pipeline(label: str, pipe: _ExtractPipeline) -> None:
    _close_quiet(pipe.decomp.stdin)
    tar_rc, decomp_rc = pipe.tar_proc.wait(), pipe.decomp.wait()
    for t in pipe.threads:
        t.join(timeout=2.0)
    tar_err, decomp_err = bytes(pipe.tar_err), bytes(pipe.decomp_err)
    warned_only = decomp_rc == 2 and tar_rc == 0 and bool(decomp_err.strip()) and all(b"trailing garbage ignored" in line for line in decomp_err.strip().splitlines())
    if tar_rc != 0 and any(msg in tar_err.lower() for msg in (b"no space left on device", b"disk quota exceeded")):
        raise DiskFullError(f"tar ({label}) ran out of disk space (exit {tar_rc}): {tar_err.decode(errors='replace').strip()}")
    if decomp_rc != 0 and not warned_only:
        raise RuntimeError(f"decompress ({label}) exit {decomp_rc}: {decomp_err.decode(errors='replace').strip()}")
    if tar_rc != 0:
        raise RuntimeError(f"tar ({label}) exit {tar_rc}: {tar_err.decode(errors='replace').strip()}")


def _kill_pipeline(pipe: _ExtractPipeline | None) -> None:
    if pipe is None:
        return
    _close_quiet(pipe.decomp.stdin)
    for proc in (pipe.tar_proc, pipe.decomp):
        if proc.poll() is None:
            with suppress(OSError):
                proc.kill()
            with suppress(OSError):
                proc.wait()
        _close_quiet(proc.stderr)
    for t in pipe.threads:
        t.join(timeout=1.0)


def _stream_url_to_tar(
    url: str, compression: str, target_dir: str, *, headers: dict[str, str] | None = None,
    connect_timeout: float, read_timeout: float, max_retries: int, label: str,
) -> tuple[int, int, int, int]:
    scheme, host, port, _, target = _url_parts(url)
    t0, sent, expected_len, initial_etag, retries, ttfb_ms, pipe, started_extract = time.monotonic(), 0, None, "", 0, -1, None, False
    try:
        while True:
            conn = resp = None
            req_headers = {**dict(headers or {}), **({"Range": f"bytes={sent}-"} if sent > 0 else {})}
            try:
                conn = _open_conn(scheme, host, port, min(connect_timeout, read_timeout))
                conn.request("GET", target, headers=req_headers)
                _set_sock_timeout(conn, read_timeout)
                resp = conn.getresponse()
                if (sent == 0 and resp.status != 200) or (sent > 0 and resp.status not in (200, 206)):
                    err_body = resp.read().decode("utf-8", errors="replace")[:300]
                    tag = f"GET {label}" if sent == 0 else f"GET {label} (resume {sent})"
                    raise HttpStatusError(resp.status, f"{tag} returned HTTP {resp.status}: {err_body}")
                resp_etag = (resp.getheader("ETag") or "").strip()
                if sent == 0:
                    initial_etag = resp_etag
                elif initial_etag and resp_etag and resp_etag != initial_etag:
                    raise RuntimeError(f"GET {label} ETag changed during resume")
                if sent > 0 and resp.status == 206 and (cr := (resp.getheader("Content-Range") or "").strip()) and not cr.lower().startswith(f"bytes {sent}-"):
                    raise RuntimeError(f"GET {label} (resume {sent}) unexpected Content-Range: {cr}")
                if ttfb_ms < 0:
                    ttfb_ms = int((time.monotonic() - t0) * 1000)
                if pipe is None:
                    eff_comp = (resp.getheader("X-Sbx-Compression") or compression or "zstd").strip()
                    if expected_len is None and (cl := resp.getheader("Content-Length")) is not None:
                        with suppress(ValueError):
                            expected_len = int(cl)
                    started_extract = True
                    pipe = _start_extract_pipeline(eff_comp, target_dir)

                skip, pipe_broken = (sent if (sent > 0 and resp.status == 200) else 0), False
                assert pipe.decomp.stdin is not None
                while chunk := resp.read(STREAM_CHUNK):
                    if skip > 0:
                        if len(chunk) <= skip:
                            skip -= len(chunk)
                            continue
                        chunk, skip = chunk[skip:], 0
                    try:
                        pipe.decomp.stdin.write(chunk)
                    except BrokenPipeError:
                        pipe_broken = True
                        break
                    sent += len(chunk)
                if not pipe_broken and expected_len is not None and sent < expected_len:
                    raise TimeoutError(f"truncated stream {sent}/{expected_len}")
                dl_ms = int((time.monotonic() - t0) * 1000)
                _finish_extract_pipeline(label, pipe)
                pipe = None
                return sent, retries, max(0, ttfb_ms), dl_ms
            except HttpStatusError as e:
                if e.status in (500, 502, 503, 504) and retries < max_retries and (sent == 0 or e.status != 500):
                    retries += 1
                    _sleep_retry(retries)
                    continue
                raise
            except (TimeoutError, OSError, http.client.HTTPException) as e:
                if retries < max_retries:
                    retries += 1
                    _sleep_retry(retries)
                    continue
                raise RuntimeError(f"GET {label} stalled/failed after {retries} retries: {e}") from e
            finally:
                _close_quiet(resp, conn)
    except Exception as e:
        if not started_extract:
            with suppress(Exception):
                setattr(e, "_sbx_no_extract", True)
        raise
    finally:
        _kill_pipeline(pipe)


def _fetch_url_range(
    url: str, start: int, end: int, *, connect_timeout: float, read_timeout: float,
    total_size: int, cancel_event: threading.Event | None = None, expected_etag: str = "",
) -> tuple[bytes, int, bool, str]:
    scheme, host, port, _, target = _url_parts(url)
    expected = end - start + 1

    def attempt(conn: http.client.HTTPConnection, retries: int) -> tuple[bool, tuple[bytes, int, bool, str] | None]:
        conn.request("GET", target, headers={"Range": f"bytes={start}-{end}"})
        resp = conn.getresponse()
        if resp.status == 200:
            if start > 0 or total_size <= 0 or total_size > expected:
                _HTTP_POOL.drop(scheme, host, port)
                raise _RangeNotSupportedError(f"range {start}-{end} returned HTTP 200 (Range ignored)")
        elif resp.status == 206:
            cr = (resp.getheader("Content-Range") or "").strip()
            if not (m := CONTENT_RANGE_RE.match(cr)):
                _HTTP_POOL.drop(scheme, host, port)
                raise RuntimeError(f"range {start}-{end} missing/invalid Content-Range: {cr!r}")
            cr_start, cr_end, cr_total = int(m.group(1)), int(m.group(2)), int(m.group(3))
            if cr_start != start or cr_end != end or (total_size > 0 and cr_total != total_size):
                _HTTP_POOL.drop(scheme, host, port)
                raise RuntimeError(f"range {start}-{end} unexpected Content-Range: {cr}")
        else:
            err_body = resp.read().decode("utf-8", errors="replace")[:250]
            if resp.will_close:
                _HTTP_POOL.drop(scheme, host, port)
            if resp.status in (500, 502, 503, 504) and retries < 3:
                return True, None
            raise HttpStatusError(resp.status, f"range {start}-{end} returned HTTP {resp.status}: {err_body}")

        resp_etag = (resp.getheader("ETag") or "").strip()
        if expected_etag and resp_etag and resp_etag != expected_etag:
            _HTTP_POOL.drop(scheme, host, port)
            raise RuntimeError(f"range {start}-{end} ETag changed across ranges")
        buf = bytearray()
        while True:
            if cancel_event is not None and cancel_event.is_set():
                _HTTP_POOL.drop(scheme, host, port)
                raise RuntimeError(f"range {start}-{end} cancelled")
            if not (chunk := resp.read(min(STREAM_CHUNK, expected - len(buf) + 1))):
                break
            if len(buf) + len(chunk) > expected:
                _HTTP_POOL.drop(scheme, host, port)
                raise RuntimeError(f"oversized range {start}-{end}: > {expected}")
            buf.extend(chunk)
        if resp.will_close:
            _HTTP_POOL.drop(scheme, host, port)
        data = bytes(buf)
        if resp.status == 200 and start == 0 and total_size > 0 and len(data) == total_size:
            return False, (data, retries, True, resp_etag)
        if len(data) != expected:
            raise TimeoutError(f"short range {start}-{end}: got {len(data)} bytes, expected {expected}")
        return False, (data, retries, False, resp_etag)

    ok, res, _ = _pooled_retry(
        scheme, host, port, min(connect_timeout, read_timeout), read_timeout,
        max_retries=3, cancel_event=cancel_event, cancel_msg=f"range {start}-{end} cancelled", fn=attempt,
    )
    if ok:
        return res
    raise RuntimeError(f"range {start}-{end} failed after retries: {res}")


def _restore_url_ranged(
    url: str, size_bytes: int, compression: str, target_dir: str, *,
    chunk_bytes: int, workers: int, connect_timeout: float, read_timeout: float, label: str,
) -> tuple[int, int, int, int, int]:
    t0 = time.monotonic()
    ranges = [(s, min(s + chunk_bytes - 1, size_bytes - 1)) for s in range(0, size_bytes, chunk_bytes)]
    max_workers = max(1, min(workers, len(ranges)))
    window, cancel_event, pipe, total_retries = max(max_workers + 2, 2), threading.Event(), None, 0
    try:
        with ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="s3-range") as pool:
            futures: dict[int, Future[tuple[bytes, int, bool, str]]] = {}
            next_submit = 0

            def fill(expected_etag: str = "") -> None:
                nonlocal next_submit
                while next_submit < len(ranges) and len(futures) < window:
                    s, e = ranges[next_submit]
                    futures[next_submit] = pool.submit(
                        _fetch_url_range, url, s, e, connect_timeout=connect_timeout, read_timeout=read_timeout,
                        total_size=size_bytes, cancel_event=cancel_event, expected_etag=expected_etag,
                    )
                    next_submit += 1

            try:
                fill()
                data0, r0, is_full, etag0 = futures.pop(0).result()
                total_retries += r0
                ttfb_ms = int((time.monotonic() - t0) * 1000)
                pipe = _start_extract_pipeline(compression, target_dir)
                assert pipe.decomp.stdin is not None
                pipe_broken = False
                try:
                    pipe.decomp.stdin.write(data0)
                except BrokenPipeError:
                    pipe_broken = True

                if is_full or len(ranges) == 1 or pipe_broken:
                    cancel_event.set()
                    for fut in futures.values():
                        fut.cancel()
                    dl_ms = int((time.monotonic() - t0) * 1000)
                    _finish_extract_pipeline(label, pipe)
                    pipe = None
                    return len(data0), 1, total_retries, ttfb_ms, dl_ms

                fill(etag0)
                for idx in range(1, len(ranges)):
                    chunk_data, r_cnt, _, chunk_etag = futures.pop(idx).result()
                    total_retries += r_cnt
                    if etag0 and chunk_etag and chunk_etag != etag0:
                        raise RuntimeError("origin ETag changed across ranges")
                    fill(etag0)
                    try:
                        pipe.decomp.stdin.write(chunk_data)
                    except BrokenPipeError:
                        cancel_event.set()
                        for fut in futures.values():
                            fut.cancel()
                        break
            except BaseException:
                cancel_event.set()
                for fut in futures.values():
                    fut.cancel()
                raise
        dl_ms = int((time.monotonic() - t0) * 1000)
        _finish_extract_pipeline(label, pipe)
        pipe = None
        return size_bytes, len(ranges), total_retries, ttfb_ms, dl_ms
    finally:
        cancel_event.set()
        _kill_pipeline(pipe)


def _trigger_cache_warm(warm_url: str, s3_url: str) -> None:
    with suppress(Exception):
        scheme, host, port, _, target = _url_parts(warm_url)
        body = json.dumps({"url": s3_url}).encode("utf-8")
        conn = _open_conn(scheme, host, port, 2.0)
        try:
            conn.request("POST", target, body=body, headers={"Content-Type": "application/json", "Content-Length": str(len(body))})
            conn.getresponse().read()
        finally:
            _close_quiet(conn)


def _start_warm_thread(warm_url: str, s3_url: str) -> threading.Thread | None:
    if not (warm_url and s3_url):
        return None
    t = threading.Thread(target=_trigger_cache_warm, args=(warm_url, s3_url), daemon=True)
    t.start()
    return t


def _restore_from_s3_url(
    url: str, compression: str, target_dir: str, *, part: str, size_bytes: int,
    range_threshold: int, range_chunk: int, range_workers: int, read_timeout: float,
    range_mode: str, single_mode: str, fallback_on_200: bool,
) -> tuple[int, int, int, int, str, int]:
    if size_bytes > range_threshold and range_chunk > 0:
        if fallback_on_200:
            try:
                b_cnt, c_cnt, r_cnt, ttfb_ms, dl_ms = _restore_url_ranged(
                    url, size_bytes, compression, target_dir, chunk_bytes=range_chunk, workers=range_workers,
                    connect_timeout=DEFAULT_CONNECT_TIMEOUT, read_timeout=read_timeout, label=f"s3:{part}",
                )
                return b_cnt, c_cnt, r_cnt, ttfb_ms, range_mode, dl_ms
            except _RangeNotSupportedError:
                pass
        else:
            b_cnt, c_cnt, r_cnt, ttfb_ms, dl_ms = _restore_url_ranged(
                url, size_bytes, compression, target_dir, chunk_bytes=range_chunk, workers=range_workers,
                connect_timeout=DEFAULT_CONNECT_TIMEOUT, read_timeout=read_timeout, label=f"s3:{part}",
            )
            return b_cnt, c_cnt, r_cnt, ttfb_ms, range_mode, dl_ms
    b_cnt, r_cnt, ttfb_ms, dl_ms = _stream_url_to_tar(
        url, compression, target_dir, connect_timeout=DEFAULT_CONNECT_TIMEOUT, read_timeout=read_timeout, max_retries=3, label=f"s3:{part}",
    )
    return b_cnt, 1, r_cnt, ttfb_ms, single_mode, dl_ms


def _restore_one(
    base_url: str, token: str, part: str, compression: str, target_dir: str, owned_dir: str, *,
    range_threshold: int = DEFAULT_RANGE_THRESHOLD, range_chunk: int = DEFAULT_RANGE_CHUNK,
    range_workers: int = DEFAULT_RANGE_WORKERS, read_timeout: float = DEFAULT_READ_TIMEOUT,
    proxy_only: bool = False, part_fmt: str = "tar", toc_hint_bytes: int = 0,
) -> None:
    os.makedirs(target_dir, exist_ok=True)
    t_total, s3_url, size_bytes, unpacked_bytes = time.monotonic(), None, 0, 0
    cache_url = cache_warm_url = None
    cache_missed, eff_comp, eff_fmt = False, compression, part_fmt or "tar"

    if not proxy_only:
        try:
            status, info = _sidecar_json("GET", base_url, f"/presign/restore?part={part}", token, timeout=15.0)
            if status == 200 and isinstance(info.get("url"), str):
                s3_url = str(info["url"])
                eff_comp = str(info.get("compression") or compression or "zstd")
                size_bytes, unpacked_bytes = int(info.get("sizeBytes") or 0), int(info.get("unpackedBytes") or 0)
                if isinstance(info.get("format"), str) and info["format"].strip():
                    eff_fmt = str(info["format"]).strip()
                elif str(info.get("key") or "").endswith(".rafs") or s3_url.split("?", 1)[0].endswith(".rafs"):
                    eff_fmt = "rafs"
                cache_url = str(info["cacheUrl"]) if isinstance(info.get("cacheUrl"), str) else None
                cache_warm_url = str(info["cacheWarmUrl"]) if isinstance(info.get("cacheWarmUrl"), str) else None
            elif status == 404:
                if (err_msg := str(info.get("error") or "")) and err_msg != "not found":
                    raise RuntimeError(f"GET /presign/restore?part={part} returned HTTP 404: {err_msg}")
            else:
                raise RuntimeError(f"GET /presign/restore?part={part} returned HTTP {status}: {info}")
        except RuntimeError:
            raise
        except Exception:
            s3_url = None
        if eff_fmt == "rafs":
            raise RuntimeError(f"cannot eagerly restore RAFS layer {part!r} without sbx-nfs or .tar.zst fallback")
        _check_disk_fit(target_dir, max(unpacked_bytes, size_bytes))
    elif eff_fmt == "rafs":
        raise RuntimeError(f"cannot eagerly restore RAFS layer {part!r} without sbx-nfs or .tar.zst fallback")

    if cache_url:
        try:
            b_cnt, r_cnt, ttfb_ms, dl_ms = _stream_url_to_tar(
                cache_url, eff_comp, target_dir, connect_timeout=2.0, read_timeout=read_timeout, max_retries=0, label=f"cache:{part}",
            )
            return _emit_restore_timing(part, "cache", eff_comp, t_total, t_total, b_cnt, 1, r_cnt, ttfb_ms, dl_ms)
        except DiskFullError:
            _clean_owned_dir(owned_dir)
            raise
        except HttpStatusError as e:
            if e.status == 404:
                cache_missed = True
            else:
                _clean_owned_dir(owned_dir)
        except Exception:
            _clean_owned_dir(owned_dir)

    if s3_url:
        warm_thread = _start_warm_thread(cache_warm_url or "", s3_url) if cache_missed else None
        t_dl_start = time.monotonic()
        try:
            b_cnt, c_cnt, r_cnt, ttfb_ms, mode, dl_ms = _restore_from_s3_url(
                s3_url, eff_comp, target_dir, part=part, size_bytes=size_bytes, range_threshold=range_threshold,
                range_chunk=range_chunk, range_workers=range_workers, read_timeout=read_timeout,
                range_mode="presigned_range", single_mode="presigned_single", fallback_on_200=False,
            )
            return _emit_restore_timing(part, mode, eff_comp, t_total, t_dl_start, b_cnt, c_cnt, r_cnt, ttfb_ms, dl_ms)
        except DiskFullError:
            _clean_owned_dir(owned_dir)
            raise
        except HttpStatusError as e:
            _clean_owned_dir(owned_dir)
            if e.status == 404:
                raise RuntimeError(f"S3 restore ({part}) returned HTTP 404") from e
        except Exception:
            _clean_owned_dir(owned_dir)
        finally:
            if warm_thread is not None:
                warm_thread.join(timeout=1.5)

    t_proxy = time.monotonic()
    b_cnt, r_cnt, ttfb_ms, dl_ms = _stream_url_to_tar(
        f"{base_url.rstrip('/')}/restore?part={part}", compression, target_dir,
        headers={"X-Sbx-Snapshot-Token": token}, connect_timeout=DEFAULT_CONNECT_TIMEOUT, read_timeout=read_timeout, max_retries=2, label=f"proxy:{part}",
    )
    _emit_restore_timing(part, "proxy", compression, t_total, t_proxy, b_cnt, 1, r_cnt, ttfb_ms, dl_ms)


def _move_dir_contents(src_dir: str, dst_dir: str) -> None:
    os.makedirs(dst_dir, exist_ok=True)
    with os.scandir(src_dir) as it:
        for entry in it:
            shutil.move(entry.path, os.path.join(dst_dir, entry.name))
    with suppress(OSError):
        os.rmdir(src_dir)


def _finalize_base_dir(disk: str, promote_docker: bool) -> None:
    os.makedirs(os.path.join(disk, "base", "upper"), exist_ok=True)
    if promote_docker:
        legacy_docker, dest_docker = os.path.join(disk, "base", "docker"), os.path.join(disk, "docker")
        if os.path.isdir(legacy_docker) and (not os.path.exists(dest_docker) or (os.path.isdir(dest_docker) and not os.listdir(dest_docker))):
            _move_dir_contents(legacy_docker, dest_docker)


def restore_layers(
    url: str, token_file: str, disk: str, restore_json_path: str, workers: int = 3, *, upper_parent: str = "",
    skip_parts: set[str] | None = None, range_threshold: int = DEFAULT_RANGE_THRESHOLD, range_chunk: int = DEFAULT_RANGE_CHUNK,
    range_workers: int = DEFAULT_RANGE_WORKERS, read_timeout: float = DEFAULT_READ_TIMEOUT, proxy_only: bool = False,
) -> None:
    token = _read_text(token_file, strip=True)
    spec = _load_json_dict(restore_json_path)
    eff_upper_parent = upper_parent or disk
    eff_upper_dir, skip = os.path.join(eff_upper_parent, "upper"), skip_parts or set()
    os.makedirs(eff_upper_dir, exist_ok=True)
    os.makedirs(os.path.join(disk, "docker"), exist_ok=True)

    _check_disk_fit(disk, sum(
        int(ps.get("unpackedBytes") or 0)
        for p_name in ("base", "delta", "docker")
        if p_name not in skip and isinstance(ps := spec.get(p_name), dict) and ps.get("compression")
    ))

    targets = {
        "base": (os.path.join(disk, "base"), os.path.join(disk, "base")),
        "delta": (eff_upper_parent, eff_upper_dir),
        "docker": (disk, os.path.join(disk, "docker")),
    }
    tasks = [
        (p, str(ps["compression"]), *targets[p], str(ps.get("format") or "tar"), int(ps.get("tocSizeBytes") or 0))
        for p in ("base", "delta", "docker")
        if p not in skip and isinstance(ps := spec.get(p), dict) and ps.get("compression")
    ]
    if tasks:
        if "base" in {t[0] for t in tasks}:
            os.makedirs(os.path.join(disk, "base"), exist_ok=True)
        with ThreadPoolExecutor(max_workers=max(1, min(workers, len(tasks)))) as pool:
            for fut in as_completed([
                pool.submit(
                    _restore_one, url, token, part, comp, target, owned,
                    range_threshold=range_threshold, range_chunk=range_chunk, range_workers=range_workers,
                    read_timeout=read_timeout, proxy_only=proxy_only, part_fmt=pfmt, toc_hint_bytes=ptoc,
                )
                for part, comp, target, owned, pfmt, ptoc in tasks
            ]):
                fut.result()
    if any(t[0] == "base" for t in tasks):
        _finalize_base_dir(disk, not spec.get("docker") and "docker" not in skip)


def _is_rafs_entry(entry: dict) -> bool:
    fmt = str(entry.get("format") or "").strip().lower()
    if fmt in ("rafs", "tar"):
        return fmt == "rafs"
    return any(str(entry.get(k) or "").strip().split("?", 1)[0].endswith(".rafs") for k in ("cacheUrl", "s3Url"))


def _build_pull_through_url(cache_url: str, s3_url: str, cache_warm_url: str = "", peer_url: str = "", peer_exp: object = "", peer_sig: str = "") -> str:
    if not cache_url or (not s3_url and not peer_url):
        return ""
    sep = "&" if "?" in cache_url else "?"
    params: list[tuple[str, str]] = []
    if s3_url:
        params.append(("origin", s3_url))
        if cache_warm_url:
            qs = urllib.parse.parse_qs(urllib.parse.urlsplit(cache_warm_url).query, keep_blank_values=True)
            w_exp, w_sig = (qs.get("exp") or [""])[0], (qs.get("sig") or [""])[0]
            if w_exp and w_sig:
                params.extend([("origin_exp", w_exp), ("origin_sig", w_sig)])
    if peer_url:
        params.append(("peer", peer_url))
        for k, v in (("peer_exp", str(peer_exp) if peer_exp else ""), ("peer_sig", peer_sig)):
            if v:
                params.append((k, v))
    return f"{cache_url}{sep}{urllib.parse.urlencode(params)}" if params else ""


def sync_egress_ca_py(root: str, src: str = "", pre_hash: str = "") -> int:
    root_real, pre_hash_lc = os.path.realpath(root), pre_hash.strip().lower()
    in_root = lambda p: (r := os.path.realpath(p)) == root_real or r.startswith(root_real + os.sep)

    def has_escape(p: str, check_leaf: bool = True) -> bool:
        cur = os.path.abspath(p)
        if check_leaf and os.path.lexists(cur) and not in_root(cur):
            return True
        parent = os.path.dirname(cur)
        while parent and os.path.abspath(parent) != os.path.abspath(root):
            if os.path.lexists(parent) and not in_root(parent):
                return True
            if (nxt := os.path.dirname(parent)) == parent:
                break
            parent = nxt
        return False

    def write_atomic_nofollow(dst: str, content: str) -> bool:
        parent, base = os.path.dirname(dst), os.path.basename(dst)
        if not in_root(parent):
            return False
        for _ in range(8):
            tmp = os.path.join(parent, f".{base}.{os.urandom(8).hex()}.tmp")
            try:
                fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o644)
            except FileExistsError:
                continue
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write(content)
                os.chmod(tmp, 0o644)
                os.replace(tmp, dst)
                return True
            except BaseException:
                with suppress(OSError):
                    os.unlink(tmp)
                raise
        raise RuntimeError(f"could not create temp file for {dst}")

    trusted = os.path.join(root, "usr", "local", "share", "ca-certificates", "sbx-nitro-egress.crt")
    certs_dir = os.path.join(root, "etc", "ssl", "certs")
    bundle, pem_link = os.path.join(certs_dir, "ca-certificates.crt"), os.path.join(certs_dir, "sbx-nitro-egress.pem")
    if any(has_escape(p) for p in (certs_dir, bundle, trusted)) or has_escape(pem_link, check_leaf=False):
        return 2
    if not os.path.isfile(bundle) or not in_root(certs_dir) or not in_root(bundle):
        return 2 if os.path.lexists(bundle) and not in_root(bundle) else 1

    old_pem = _read_text(trusted, errors="ignore", strip=True) if os.path.isfile(trusted) else ""
    new_pem = _read_text(src, strip=True) if (src and os.path.isfile(src)) else ""
    cleaned = re.sub(r"\n?# BEGIN sbx-nitro-egress\r?\n.*?# END sbx-nitro-egress\r?\n?", "\n", _read_text(bundle, errors="ignore"), flags=re.S)
    if old_pem:
        cleaned = cleaned.replace(old_pem + "\n", "").replace(old_pem, "")
    cleaned = (cleaned.rstrip("\n") + "\n") if cleaned.rstrip("\n") else ""

    for entry in os.listdir(certs_dir):
        p = os.path.join(certs_dir, entry)
        if os.path.islink(p):
            with suppress(OSError):
                t = os.readlink(p)
                if t == "sbx-nitro-egress.pem" or t.endswith("/sbx-nitro-egress.pem") or (t.startswith("sbx-nitro-egress-") and t.endswith(".pem")):
                    os.unlink(p)
        elif entry.startswith("sbx-nitro-egress-") and entry.endswith(".pem"):
            with suppress(OSError):
                os.unlink(p)

    if new_pem:
        if has_escape(tdir := os.path.dirname(trusted)):
            return 2
        os.makedirs(tdir, exist_ok=True)
        if not in_root(tdir) or not write_atomic_nofollow(trusted, new_pem + "\n"):
            return 2
        certs = [c.strip() for c in re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", new_pem, flags=re.S)]
        if not certs:
            certs = [new_pem]
        if os.path.lexists(pem_link):
            os.unlink(pem_link)
        os.symlink(os.path.relpath(trusted, certs_dir), pem_link)
        if len(certs) == 1:
            h = pre_hash_lc if re.fullmatch(r"[0-9a-f]{8}", pre_hash_lc) else subprocess.run(["openssl", "x509", "-noout", "-subject_hash", "-in", trusted], check=True, capture_output=True, text=True).stdout.strip()
            if not h:
                return 1
            n = 0
            while os.path.lexists(os.path.join(certs_dir, f"{h}.{n}")):
                n += 1
            os.symlink("sbx-nitro-egress.pem", os.path.join(certs_dir, f"{h}.{n}"))
        else:
            for idx, cert_pem in enumerate(certs):
                h = subprocess.run(["openssl", "x509", "-noout", "-subject_hash"], input=(cert_pem + "\n").encode("utf-8"), check=True, capture_output=True).stdout.decode("utf-8", errors="replace").strip()
                if not h:
                    return 1
                part_name = f"sbx-nitro-egress-{idx}.pem"
                part_path = os.path.join(certs_dir, part_name)
                if not write_atomic_nofollow(part_path, cert_pem + "\n"):
                    return 2
                n = 0
                while os.path.lexists(os.path.join(certs_dir, f"{h}.{n}")):
                    n += 1
                os.symlink(part_name, os.path.join(certs_dir, f"{h}.{n}"))
        cleaned += f"\n# BEGIN sbx-nitro-egress\n{new_pem}\n# END sbx-nitro-egress\n"
    else:
        for p in (trusted, pem_link):
            if os.path.lexists(p):
                os.unlink(p)
    return 0 if write_atomic_nofollow(bundle, cleaned) else 2


def _resolve_target_dir(base_dir: str, raw_target: str) -> str:
    base_real, clean = os.path.realpath(base_dir), (raw_target or "").strip()
    if not clean or clean in ("/", "."):
        return base_real
    joined_abs = os.path.abspath(os.path.join(base_real, clean.lstrip("/")))
    if joined_abs != base_real and not joined_abs.startswith(base_real + os.sep):
        raise ValueError(f"targetDir escapes root: {raw_target}")
    joined_real = os.path.realpath(joined_abs)
    if joined_real != base_real and not joined_real.startswith(base_real + os.sep):
        raise ValueError(f"targetDir escapes root via symlink: {raw_target}")
    return joined_real


def restore_direct_url(
    s3_url: str, compression: str, target_dir: str, *, part: str = "base", owned_dir: str = "", size_bytes: int = 0,
    cache_warm_url: str = "", range_threshold: int = DEFAULT_RANGE_THRESHOLD, range_chunk: int = DEFAULT_RANGE_CHUNK,
    range_workers: int = DEFAULT_RANGE_WORKERS, read_timeout: float = DEFAULT_READ_TIMEOUT,
) -> None:
    os.makedirs(target_dir, exist_ok=True)
    warm_thread = _start_warm_thread(cache_warm_url, s3_url)
    t_total = time.monotonic()

    def _run_single() -> tuple[int, int, int, int, str, int]:
        return _restore_from_s3_url(
            s3_url, compression, target_dir, part=part, size_bytes=0, range_threshold=0, range_chunk=0,
            range_workers=1, read_timeout=read_timeout, range_mode="direct_range", single_mode="direct_single", fallback_on_200=False,
        )

    try:
        if size_bytes > range_threshold and range_chunk > 0:
            try:
                b_cnt, c_cnt, r_cnt, ttfb_ms, dl_ms = _restore_url_ranged(
                    s3_url, size_bytes, compression, target_dir, chunk_bytes=range_chunk, workers=range_workers,
                    connect_timeout=DEFAULT_CONNECT_TIMEOUT, read_timeout=read_timeout, label=f"s3:{part}",
                )
                mode = "direct_range"
            except _RangeNotSupportedError:
                if owned_dir:
                    _clean_owned_dir(owned_dir)
                b_cnt, c_cnt, r_cnt, ttfb_ms, mode, dl_ms = _run_single()
        else:
            b_cnt, c_cnt, r_cnt, ttfb_ms, mode, dl_ms = _run_single()
        _emit_restore_timing(part, mode, compression, t_total, t_total, b_cnt, c_cnt, r_cnt, ttfb_ms, dl_ms)
    except Exception:
        if owned_dir:
            _clean_owned_dir(owned_dir)
        raise
    finally:
        if warm_thread is not None:
            warm_thread.join(timeout=1.5)


def _iter_manifest_entries(spec: dict) -> tuple[list[tuple[str, dict, bool]], set[str]]:
    entries: list[tuple[str, dict, bool]] = []
    seen: set[str] = set()
    if (raw_layers := spec.get("layers")) is not None:
        if not isinstance(raw_layers, list):
            raise ValueError("direct-restore layers must be a list")
        for idx, entry in enumerate(raw_layers):
            if not isinstance(entry, dict):
                raise ValueError(f"direct-restore layer[{idx}] must be an object")
            if not (name := str(entry.get("name") or "").strip()):
                raise ValueError(f"direct-restore layer[{idx}] missing name")
            if name in seen:
                raise ValueError(f"duplicate direct-restore layer name: {name}")
            seen.add(name)
            entries.append((name, entry, True))
    for lname in ("base", "delta", "docker"):
        if lname not in seen and isinstance(entry := spec.get(lname), dict) and (entry.get("cacheUrl") or entry.get("s3Url")):
            seen.add(lname)
            entries.append((lname, entry, False))
    return entries, seen


def _make_direct_layer(name: str, entry: dict, disk: str, root: str | None, eff_upper_parent: str, eff_upper_dir: str, disk_real: str, global_pt: bool, *, raw_layer: bool) -> dict[str, object]:
    phase = str(entry.get("phase") or "sync").strip().lower() if raw_layer else "sync"
    if raw_layer and phase != "sync":
        raise ValueError(f"direct-restore layer {name!r} has unsupported phase: {phase!r}")
    cache_url, s3_url = str(entry.get("cacheUrl") or ""), str(entry.get("s3Url") or "")
    if raw_layer and not cache_url and not s3_url:
        raise ValueError(f"direct-restore layer {name!r} missing cacheUrl and s3Url")
    comp, fmt = str(entry.get("compression") or "zstd").strip(), ("rafs" if _is_rafs_entry(entry) else "tar")
    if raw_layer and fmt != "rafs" and comp not in ("zstd", "gzip"):
        raise ValueError(f"direct-restore layer {name!r} has unsupported compression: {comp!r}")

    raw_target = str(entry.get("targetDir") or "") if raw_layer else ""
    if name == "delta" and raw_target in ("", ".", "/"):
        target_dir = eff_upper_parent
    elif name not in ("base", "delta", "docker"):
        target_dir = _resolve_target_dir(eff_upper_dir, raw_target)
    elif raw_target:
        target_dir = _resolve_target_dir(disk, raw_target)
    else:
        target_dir = os.path.join(disk, "base") if name == "base" else disk

    if name not in ("base", "delta", "docker"):
        owned_dir = ""
    elif raw_target not in ("", ".", "/"):
        owned_dir = target_dir if os.path.realpath(target_dir) != disk_real else ""
    elif name == "delta":
        owned_dir = eff_upper_dir
    elif name == "docker":
        owned_dir = os.path.join(disk, "docker")
    else:
        owned_dir = target_dir if os.path.realpath(target_dir) != disk_real else ""
    peer_url = str(entry.get("peerUrl") or "")
    return {
        "name": name, "phase": phase, "target_dir": target_dir, "owned_dir": owned_dir, "raw_target": raw_target,
        "root_dir": root or disk, "disk_dir": disk, "cache_url": cache_url, "s3_url": s3_url,
        "cache_warm_url": str(entry.get("cacheWarmUrl") or ""), "peer_url": peer_url,
        "peer_exp": str(entry.get("peerExp") or ""), "peer_sig": str(entry.get("peerSig") or ""),
        "fallback_cache_url": str(entry.get("fallbackCacheUrl") or ""), "fallback_s3_url": str(entry.get("fallbackS3Url") or ""),
        "fallback_compression": str(entry.get("fallbackCompression") or "zstd"), "fallback_size_bytes": int(entry.get("fallbackSizeBytes") or 0),
        "format": fmt, "toc_size_bytes": int(entry.get("tocSizeBytes") or 0), "compression": comp,
        "size_bytes": int(entry.get("sizeBytes") or 0), "unpacked_bytes": int(entry.get("unpackedBytes") or 0),
        "pull_through": bool(entry.get("pullThrough", global_pt or bool(peer_url))),
    }


def _normalize_direct_layers(spec: dict, disk: str, root: str | None, *, upper_parent: str = "") -> list[dict[str, object]]:
    global_pt, disk_real = bool(spec.get("pullThrough", False)), os.path.realpath(disk)
    eff_upper_parent = upper_parent or disk
    eff_upper_dir = os.path.join(eff_upper_parent, "upper")
    entries, _ = _iter_manifest_entries(spec)
    return [_make_direct_layer(name, entry, disk, root, eff_upper_parent, eff_upper_dir, disk_real, global_pt, raw_layer=raw) for name, entry, raw in entries]


def sync_lazy_layers(direct_path: str, out_path: str, *, snap_url: str = "", token_file: str = "", keep_existing: bool = False) -> None:
    d = _load_json_dict(direct_path)
    existing_layers = dict(prev["layers"]) if (keep_existing and isinstance((prev := _load_json_dict(out_path)).get("layers"), dict)) else {}
    global_pt, snap_base, has_tok = bool(d.get("pullThrough")), snap_url.strip().rstrip("/"), bool(token_file and os.path.isfile(token_file))
    layers: dict[str, object] = {"base": existing_layers["base"]} if (keep_existing and "base" in existing_layers) else {}

    candidates = [(pname, d[pname]) for pname in ("base", "delta", "docker") if isinstance(d.get(pname), dict)]
    candidates.extend((str(ent["name"]), ent) for ent in d.get("layers") or [] if isinstance(ent, dict) and ent.get("name"))
    for pname, ent in candidates:
        if not _is_rafs_entry(ent):
            continue
        c_url, s_url, w_url, p_url = str(ent.get("cacheUrl") or "").strip(), str(ent.get("s3Url") or "").strip(), str(ent.get("cacheWarmUrl") or "").strip(), str(ent.get("peerUrl") or "").strip()
        use_pt = bool(ent.get("pullThrough")) if "pullThrough" in ent else (global_pt or bool(p_url))
        primary = (_build_pull_through_url(c_url, s_url, w_url, p_url, ent.get("peerExp") or "", str(ent.get("peerSig") or "").strip()) if use_pt else "") or c_url or s_url
        if not primary:
            continue
        part_q = f"part={pname}" if pname in ("base", "delta", "docker") else f"part=layer&name={urllib.parse.quote(pname)}"
        ref_url = f"{snap_base}/presign/restore?{part_q}" if (snap_base and has_tok) else ""
        layers[pname] = {
            "url": primary, "fallback_url": s_url if (s_url and s_url != primary) else "",
            "refresh_url": ref_url, "refresh_token_file": token_file if ref_url else "", "size_bytes": int(ent.get("sizeBytes") or 0),
        }

    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    tmp_p = f"{out_path}.tmp.{os.getpid()}.{threading.get_ident()}"
    with suppress(OSError):
        os.unlink(tmp_p)
    tmp_fd = os.open(tmp_p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(tmp_fd, "w", encoding="utf-8") as f:
            tmp_fd = -1
            json.dump({"layers": layers}, f, separators=(",", ":"))
        os.chmod(tmp_p, 0o600)
        os.replace(tmp_p, out_path)
    except Exception:
        _close_quiet(tmp_fd)
        with suppress(OSError):
            os.unlink(tmp_p)
        raise


def _restore_direct_layer(layer: dict[str, object], *, range_threshold: int, range_chunk: int, range_workers: int, read_timeout: float) -> None:
    name, comp, target_dir, owned_dir = str(layer["name"]), str(layer["compression"]), str(layer["target_dir"]), str(layer["owned_dir"])
    cache_url, s3_url, warm_url, peer_url = str(layer["cache_url"]), str(layer["s3_url"]), str(layer["cache_warm_url"]), str(layer.get("peer_url") or "")
    fb_cache, fb_s3 = str(layer.get("fallback_cache_url") or ""), str(layer.get("fallback_s3_url") or "")

    if str(layer.get("format") or "tar") == "rafs":
        if not (fb_cache or fb_s3):
            raise RuntimeError(f"cannot eagerly restore RAFS layer {name!r} without sbx-nfs or .tar.zst fallback")
        return _restore_direct_layer(
            {**layer, "format": "tar", "cache_url": fb_cache, "s3_url": fb_s3, "cache_warm_url": "", "peer_url": "", "compression": str(layer.get("fallback_compression") or "zstd"), "size_bytes": int(layer.get("fallback_size_bytes") or 0), "pull_through": False},
            range_threshold=range_threshold, range_chunk=range_chunk, range_workers=range_workers, read_timeout=read_timeout,
        )

    os.makedirs(target_dir, exist_ok=True)
    t_total, tried_pull_through, restored_via_cache = time.monotonic(), False, False
    if cache_url:
        fetch_url, mode_label = cache_url, "cache"
        if bool(layer["pull_through"]) and (s3_url or peer_url):
            fetch_url = _build_pull_through_url(cache_url, s3_url, warm_url, peer_url, str(layer.get("peer_exp") or ""), str(layer.get("peer_sig") or ""))
            mode_label, tried_pull_through = "pull_through", True
        step_read_timeout = max(read_timeout, 180.0) if mode_label == "pull_through" else read_timeout
        try:
            b_cnt, r_cnt, ttfb_ms, dl_ms = _stream_url_to_tar(
                fetch_url, comp, target_dir, connect_timeout=0.5, read_timeout=step_read_timeout, max_retries=0, label=f"{mode_label}:{name}",
            )
            _emit_restore_timing(name, mode_label, comp, t_total, t_total, b_cnt, 1, r_cnt, ttfb_ms, dl_ms)
            restored_via_cache = True
        except DiskFullError:
            if owned_dir:
                _clean_owned_dir(owned_dir)
            raise
        except HttpStatusError as e:
            if owned_dir and e.status != 404 and not getattr(e, "_sbx_no_extract", False):
                _clean_owned_dir(owned_dir)
        except Exception as e:
            if owned_dir and not getattr(e, "_sbx_no_extract", False):
                _clean_owned_dir(owned_dir)

    if not restored_via_cache:
        if not s3_url:
            raise RuntimeError(f"direct restore ({name}) has no cacheUrl or s3Url")
        restore_direct_url(
            s3_url, comp, target_dir, part=name, owned_dir=owned_dir, size_bytes=int(layer["size_bytes"]),  # type: ignore[arg-type]
            cache_warm_url="" if tried_pull_through else warm_url, range_threshold=range_threshold, range_chunk=range_chunk, range_workers=range_workers, read_timeout=read_timeout,
        )


def restore_direct_manifest(
    disk: str, direct_json_path: str, *, root: str | None = None, phase: str = "sync", workers: int = 3, upper_parent: str = "",
    skip_parts: set[str] | None = None, range_threshold: int = DEFAULT_RANGE_THRESHOLD, range_chunk: int = DEFAULT_RANGE_CHUNK,
    range_workers: int = DEFAULT_RANGE_WORKERS, read_timeout: float = DEFAULT_READ_TIMEOUT,
) -> int:
    with open(direct_json_path, encoding="utf-8") as f:
        spec = json.load(f)
    if not isinstance(spec, dict):
        raise ValueError("direct-restore.json must be a JSON object")
    skip, eff_upper_parent = skip_parts or set(), upper_parent or disk
    selected = [l for l in _normalize_direct_layers(spec, disk, root, upper_parent=eff_upper_parent) if (phase == "all" or l["phase"] == phase) and str(l["name"]) not in skip]
    if not selected:
        return 0
    os.makedirs(os.path.join(eff_upper_parent, "upper"), exist_ok=True)
    os.makedirs(os.path.join(disk, "docker"), exist_ok=True)
    _check_disk_fit(disk, sum(max(int(l.get("unpacked_bytes") or 0), int(l.get("size_bytes") or 0)) for l in selected))

    core_names = {"base", "delta", "docker"}
    core_layers = [l for l in selected if str(l["name"]) in core_names]
    custom_layers = [l for l in selected if str(l["name"]) not in core_names]
    order_delta_first = any(str(l["name"]) == "delta" for l in core_layers) and bool(custom_layers)
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(selected))), thread_name_prefix="direct-layer") as pool:
        if order_delta_first:
            core_futs = {
                str(l["name"]): pool.submit(_restore_direct_layer, l, range_threshold=range_threshold, range_chunk=range_chunk, range_workers=range_workers, read_timeout=read_timeout)
                for l in core_layers
            }
            core_futs["delta"].result()
            custom_futs = [
                pool.submit(_restore_direct_layer, l, range_threshold=range_threshold, range_chunk=range_chunk, range_workers=range_workers, read_timeout=read_timeout)
                for l in custom_layers
            ]
            for name_k, fut in core_futs.items():
                if name_k != "delta":
                    fut.result()
            for fut in as_completed(custom_futs):
                fut.result()
        else:
            for fut in as_completed([
                pool.submit(_restore_direct_layer, layer, range_threshold=range_threshold, range_chunk=range_chunk, range_workers=range_workers, read_timeout=read_timeout)
                for layer in selected
            ]):
                fut.result()
    names = {str(l["name"]) for l in selected}
    if "base" in names and phase in ("sync", "all"):
        _finalize_base_dir(disk, "docker" not in names and "docker" not in skip)
    return len(selected)


# ---------------------------------------------------------------- parallel upload


def _read_exact_up_to(stream, limit: int) -> bytes:
    chunks, remaining = [], limit
    while remaining > 0 and (chunk := stream.read(min(STREAM_CHUNK, remaining))):
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _put_bytes_with_retry(
    url: str, data: bytes, content_type: str, *, connect_timeout: float, timeout: float,
    expect_etag: bool, max_retries: int = 3, extra_headers: dict[str, str] | None = None,
) -> tuple[str, int]:
    scheme, host, port, _, target = _url_parts(url)
    headers = {"Content-Type": content_type, "Content-Length": str(len(data)), **({str(k): str(v) for k, v in extra_headers.items()} if extra_headers else {})}

    def attempt(conn: http.client.HTTPConnection, retries: int) -> tuple[bool, tuple[str, int] | None]:
        conn.request("PUT", target, body=data, headers=headers)
        resp = conn.getresponse()
        body = resp.read()
        if resp.will_close:
            _HTTP_POOL.drop(scheme, host, port)
        if resp.status not in (200, 201):
            if resp.status in (500, 502, 503, 504) and retries < max_retries:
                return True, None
            raise HttpStatusError(resp.status, f"PUT {target.split('?', 1)[0]} HTTP {resp.status}: {body.decode(errors='replace')[:250]}")
        etag = (resp.getheader("ETag") or resp.getheader("etag") or "").strip()
        if expect_etag and not etag:
            raise RuntimeError("S3 UploadPart missing ETag")
        return False, (etag, retries)

    ok, res, retries_used = _pooled_retry(scheme, host, port, connect_timeout, timeout, max_retries=max_retries, eager_connect=True, fn=attempt)
    if ok:
        return res
    raise RuntimeError(f"direct PUT failed after {retries_used} retries: {res}")


def _send_chunked_http_body(conn: http.client.HTTPConnection, initial_chunks: list[bytes], stdin_stream) -> int:
    total = 0
    def send_chunk(data: bytes) -> None:
        nonlocal total
        view = memoryview(data)
        for off in range(0, len(view), STREAM_CHUNK):
            sub = bytes(view[off : off + STREAM_CHUNK])
            conn.send(f"{len(sub):x}\r\n".encode("ascii") + sub + b"\r\n")
        total += len(data)
    for buf in initial_chunks:
        if buf:
            send_chunk(buf)
    if stdin_stream is not None:
        while chunk := stdin_stream.read(STREAM_CHUNK):
            send_chunk(chunk)
    conn.send(b"0\r\n\r\n")
    return total


def _put_chunked(
    scheme: str, host: str, port: int, netloc: str, target: str, headers: dict[str, str],
    initial_chunks: list[bytes], stdin_stream, *, connect_timeout: float, timeout: float,
    ok_statuses: tuple[int, ...], err_builder, connect_err_cls=None,
) -> int:
    conn = _open_conn(scheme, host, port, connect_timeout)
    try:
        if connect_err_cls is not None:
            try:
                conn.connect()
            except Exception as e:
                raise connect_err_cls(f"local cache connect failed: {e}") from e
            _set_sock_timeout(conn, timeout)
        conn.putrequest("PUT", target, skip_host=True)
        conn.putheader("Host", netloc)
        for hk, hv in headers.items():
            conn.putheader(hk, hv)
        conn.putheader("Transfer-Encoding", "chunked")
        conn.endheaders()
        total = _send_chunked_http_body(conn, initial_chunks, stdin_stream)
        resp = conn.getresponse()
        body = resp.read()
        if resp.status not in ok_statuses:
            raise err_builder(resp.status, target, body)
        return total
    finally:
        _close_quiet(conn)


def _proxy_upload_stream(base_url: str, token: str, snap_id: str, compression: str, part: str, initial_chunks: list[bytes], stdin_stream, timeout: float, *, snap_format: str = "tar") -> int:
    scheme, host, port, netloc, base_path = _url_parts(base_url.rstrip("/"))
    fmt_q = f"&format={snap_format}" if snap_format == "rafs" else ""
    target = f"{'' if base_path == '/' else base_path.rstrip('/')}/upload?id={urllib.parse.quote(snap_id)}&compression={compression}&part={part}{fmt_q}"
    return _put_chunked(
        scheme, host, port, netloc, target, {"X-Sbx-Snapshot-Token": token}, initial_chunks, stdin_stream,
        connect_timeout=timeout, timeout=timeout, ok_statuses=tuple(range(200, 300)),
        err_builder=lambda st, _t, body: RuntimeError(f"PUT /upload returned HTTP {st}: {body.decode(errors='replace')[:250]}"),
    )


def _put_stream_chunked(url: str, content_type: str, initial_chunks: list[bytes], stdin_stream, *, connect_timeout: float = 1.0, timeout: float = 60.0) -> int:
    scheme, host, port, netloc, target = _url_parts(url)
    return _put_chunked(
        scheme, host, port, netloc, target, {"Content-Type": content_type}, initial_chunks, stdin_stream,
        connect_timeout=connect_timeout, timeout=timeout, ok_statuses=(200, 201),
        err_builder=lambda st, tgt, body: HttpStatusError(st, f"PUT {tgt.split('?', 1)[0]} HTTP {st}: {body.decode(errors='replace')[:250]}"),
        connect_err_cls=_LocalConnectError,
    )


def _abort_part_best_effort(base_url: str, token: str, snap_id: str, part: str) -> None:
    with suppress(Exception):
        _sidecar_json("POST", base_url, f"/abort?id={urllib.parse.quote(snap_id)}&part={part}", token, timeout=10.0)


def _read_toc_size_from_meta(meta_path: str) -> int | None:
    val = (data := _load_json_dict(meta_path)).get("tocFetchHintBytes") or data.get("tocCompBytes") or data.get("tocSizeBytes")
    return val if (isinstance(val, int) and not isinstance(val, bool) and val > 0) else None


def _assert_rafs_upload_key(snap_format: str, obj: dict[str, object]) -> None:
    if snap_format == "rafs" and isinstance(key := obj.get("key"), str) and not key.endswith(".rafs"):
        raise RuntimeError(f"snapshot-proxy does not support format=rafs (returned key={key!r}); update snapshot-proxy or use snapshot_format=tar")


def _content_type_for(obj: dict[str, object], snap_format: str, compression: str) -> str:
    return str(obj.get("contentType") or ("application/octet-stream" if snap_format == "rafs" else ("application/zstd" if compression == "zstd" else "application/gzip")))


def _finish_upload_part(url: str, token: str, snap_id: str, q_id: str, part: str, body_obj: dict[str, object], toc_meta_file: str) -> None:
    if toc_sz := _read_toc_size_from_meta(toc_meta_file):
        body_obj["tocSizeBytes"] = toc_sz
    fin_status, fin = _sidecar_json("POST", url, f"/presign/upload/finish?id={q_id}&part={part}", token, body_obj=body_obj, timeout=15.0)
    if fin_status != 200:
        _abort_part_best_effort(url, token, snap_id, part)
        raise RuntimeError(f"POST /presign/upload/finish returned HTTP {fin_status}: {fin}")


def upload_stream(
    url: str, token_file: str, snap_id: str, compression: str, part: str, *, snap_format: str = "tar", toc_meta_file: str = "",
    part_size_bytes: int = DEFAULT_PART_SIZE, workers: int = DEFAULT_UPLOAD_WORKERS, timeout: float = 60.0,
    proxy_only: bool = False, sync_s3: bool = False, local_keys_file: str = "", stdin_stream=None,
) -> dict[str, object]:
    token, stream, t0 = _read_text(token_file, strip=True), stdin_stream or sys.stdin.buffer, time.monotonic()
    first_chunk = _read_exact_up_to(stream, part_size_bytes + 1)
    if not first_chunk:
        raise RuntimeError("empty snapshot upload")
    q_id, fmt_q = urllib.parse.quote(snap_id), f"&format={snap_format}" if snap_format == "rafs" else ""

    def emit_and_return(mode_key: str, mode_log: str, size: int, parts: int, retries: int, **extra: object) -> dict[str, object]:
        _timing(phase="upload_part", id=snap_id, part=part, mode=mode_log, comp=compression, bytes=size, parts=parts, retries=retries, upload_ms=int((time.monotonic() - t0) * 1000))
        return {"mode": mode_key, "sizeBytes": size, "parts": parts, **extra}

    def upload_via_proxy(initial: list[bytes], body_stream, parts_cnt: int) -> dict[str, object]:
        total = _proxy_upload_stream(url, token, snap_id, compression, part, initial, body_stream, timeout, snap_format=snap_format)
        return emit_and_return("proxy", "proxy", total, parts_cnt, 0)

    if not proxy_only and not sync_s3:
        loc_status, loc = _sidecar_json("POST", url, f"/presign/upload/local?id={q_id}&compression={compression}&part={part}{fmt_q}", token, timeout=15.0)
        if loc_status in (403, 409, 410):
            raise RuntimeError(f"POST /presign/upload/local returned HTTP {loc_status}: {loc}")
        if loc_status == 200 and isinstance(loc.get("cachePutUrl"), str) and isinstance(loc.get("key"), str):
            _assert_rafs_upload_key(snap_format, loc)
            cache_put_url, data_key, content_type = str(loc["cachePutUrl"]), str(loc["key"]), _content_type_for(loc, snap_format, compression)
            local_ok, local_bytes = False, 0
            if len(first_chunk) <= part_size_bytes:
                try:
                    _put_bytes_with_retry(cache_put_url, first_chunk, content_type, connect_timeout=1.0, timeout=timeout, expect_etag=False, max_retries=0)
                    local_bytes, local_ok = len(first_chunk), True
                except Exception as e:
                    print(f"sbx: local blob-cache write-through failed ({e}), falling back to S3", file=sys.stderr, flush=True)
                    _abort_part_best_effort(url, token, snap_id, part)
            else:
                try:
                    local_bytes, local_ok = _put_stream_chunked(cache_put_url, content_type, [first_chunk], stream, connect_timeout=1.0, timeout=timeout), True
                except _LocalConnectError as e:
                    print(f"sbx: local blob-cache unreachable ({e}), falling back to S3", file=sys.stderr, flush=True)
                    _abort_part_best_effort(url, token, snap_id, part)
                except Exception as e:
                    print(f"sbx: local blob-cache write-through failed after streaming ({e}); requesting sync-s3 retry", file=sys.stderr, flush=True)
                    _abort_part_best_effort(url, token, snap_id, part)
                    raise _LocalRetryableUploadError(str(e)) from e
            if local_ok:
                _finish_upload_part(url, token, snap_id, q_id, part, {"sizeBytes": local_bytes, "localFlushed": True, "key": data_key}, toc_meta_file)
                if local_keys_file and data_key:
                    with open(local_keys_file, "a", encoding="utf-8") as f:
                        f.write(f"{data_key}\n")
                return emit_and_return("local-write-through", "local_write_through", local_bytes, 1, 0, key=data_key)

    if len(first_chunk) <= part_size_bytes:
        if proxy_only:
            return upload_via_proxy([first_chunk], None, 1)
        status, init = _sidecar_json("POST", url, f"/presign/upload/init?id={q_id}&compression={compression}&part={part}&mode=single{fmt_q}", token, timeout=15.0)
        if status == 404 and init.get("error") == "not found":
            return upload_via_proxy([first_chunk], None, 1)
        if status != 200 or not isinstance(init.get("url"), str):
            raise RuntimeError(f"POST /presign/upload/init returned HTTP {status}: {init}")
        try:
            _assert_rafs_upload_key(snap_format, init)
        except RuntimeError:
            _abort_part_best_effort(url, token, snap_id, part)
            raise
        try:
            _, retries = _put_bytes_with_retry(str(init["url"]), first_chunk, _content_type_for(init, snap_format, compression), connect_timeout=DEFAULT_CONNECT_TIMEOUT, timeout=timeout, expect_etag=False, extra_headers=init.get("headers") if isinstance(init.get("headers"), dict) else None)
        except Exception:
            _abort_part_best_effort(url, token, snap_id, part)
            return upload_via_proxy([first_chunk], None, 1)
        _finish_upload_part(url, token, snap_id, q_id, part, {"sizeBytes": len(first_chunk)}, toc_meta_file)
        return emit_and_return("presigned_single", "presigned_single", len(first_chunk), 1, retries)

    part1, carry = first_chunk[:part_size_bytes], bytearray(first_chunk[part_size_bytes:])
    if proxy_only:
        return upload_via_proxy([part1, bytes(carry)], stream, 0)
    status, init = _sidecar_json("POST", url, f"/presign/upload/init?id={q_id}&compression={compression}&part={part}&mode=multipart&parts=16{fmt_q}", token, timeout=15.0)
    if status == 404 and init.get("error") == "not found":
        return upload_via_proxy([part1, bytes(carry)], stream, 0)
    if status != 200 or not isinstance(init.get("partUrls"), dict):
        raise RuntimeError(f"POST /presign/upload/init (multipart) returned HTTP {status}: {init}")
    try:
        _assert_rafs_upload_key(snap_format, init)
    except RuntimeError:
        _abort_part_best_effort(url, token, snap_id, part)
        raise

    if (eff_part_size := int(init.get("partSizeBytes") or part_size_bytes)) != part_size_bytes:
        rebuf = bytearray(part1) + carry
        part_size_bytes = eff_part_size
        if len(rebuf) < part_size_bytes:
            rebuf.extend(_read_exact_up_to(stream, part_size_bytes - len(rebuf) + 1))
        part1, carry = bytes(rebuf[:part_size_bytes]), bytearray(rebuf[part_size_bytes:])

    content_type = _content_type_for(init, snap_format, compression)
    part_urls: dict[int, str] = {int(k): str(v) for k, v in dict(init["partUrls"]).items()}

    def ensure_part_url(pnum: int) -> str:
        if pnum not in part_urls:
            st_code, more = _sidecar_json("POST", url, f"/presign/upload/parts?id={q_id}&part={part}&start={pnum}&count=16", token, timeout=15.0)
            if st_code != 200 or not isinstance(more.get("partUrls"), dict):
                raise RuntimeError(f"POST /presign/upload/parts returned HTTP {st_code}: {more}")
            for k, v in dict(more["partUrls"]).items():
                part_urls[int(k)] = str(v)
            if pnum not in part_urls:
                raise RuntimeError(f"missing presigned URL for part {pnum}")
        return part_urls[pnum]

    max_workers = max(1, workers)
    sem, s3_reachable, fallback_lock = threading.BoundedSemaphore(max_workers), threading.Event(), threading.Lock()
    fell_back, fallback_parts, futures = False, [], []
    total_bytes, total_retries = len(part1) + len(carry), 0

    def upload_part_task(purl: str, pdata: bytes) -> tuple[str, int]:
        try:
            res = _put_bytes_with_retry(purl, pdata, content_type, connect_timeout=DEFAULT_CONNECT_TIMEOUT, timeout=timeout, expect_etag=True)
            with fallback_lock:
                if not fell_back and not s3_reachable.is_set():
                    s3_reachable.set()
                    fallback_parts.clear()
            return res
        finally:
            sem.release()

    def submit_part(pool: ThreadPoolExecutor, pnum: int, pdata: bytes) -> None:
        purl = ensure_part_url(pnum)
        sem.acquire()
        if not s3_reachable.is_set():
            with fallback_lock:
                if not fell_back and not s3_reachable.is_set():
                    fallback_parts.append(pdata)
        futures.append((pnum, pool.submit(upload_part_task, purl, pdata)))

    def drain_pending() -> None:
        for _, fut in futures:
            if not fut.done():
                with suppress(Exception):
                    fut.result()

    def fallback_to_proxy(cause: Exception | None = None) -> dict[str, object]:
        nonlocal fell_back
        with fallback_lock:
            if s3_reachable.is_set():
                raise cause if cause is not None else RuntimeError("S3 upload already reachable")
            fell_back = True
            buffered = list(fallback_parts)
            fallback_parts.clear()
        drain_pending()
        _abort_part_best_effort(url, token, snap_id, part)
        if carry:
            buffered.append(bytes(carry))
        return upload_via_proxy(buffered, stream, 0)

    def check_fut(fut: Future[tuple[str, int]]) -> Exception | None:
        try:
            fut.result()
            return None
        except Exception as exc:
            if not s3_reachable.is_set():
                return exc
            raise

    with ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="s3-mp") as pool:
        try:
            submit_part(pool, 1, part1)
            next_pnum = 2
            while True:
                if not s3_reachable.is_set() and len(fallback_parts) >= 2 and (err := check_fut(futures[0][1])) is not None:
                    return fallback_to_proxy(err)
                for _, fut in futures:
                    if fut.done() and (err := check_fut(fut)) is not None:
                        return fallback_to_proxy(err)
                if len(carry) >= part_size_bytes:
                    submit_part(pool, next_pnum, bytes(carry[:part_size_bytes]))
                    del carry[:part_size_bytes]
                    next_pnum += 1
                    continue
                if not (chunk := stream.read(STREAM_CHUNK)):
                    break
                carry.extend(chunk)
                total_bytes += len(chunk)
            if not s3_reachable.is_set() and (err := check_fut(futures[0][1])) is not None:
                return fallback_to_proxy(err)
            while len(carry) >= part_size_bytes:
                submit_part(pool, next_pnum, bytes(carry[:part_size_bytes]))
                del carry[:part_size_bytes]
                next_pnum += 1
            if carry:
                submit_part(pool, next_pnum, bytes(carry))
                carry.clear()
            uploaded_parts: list[dict[str, object]] = []
            for pnum, fut in futures:
                etag, r_cnt = fut.result()
                total_retries += r_cnt
                uploaded_parts.append({"partNumber": pnum, "etag": etag})
            uploaded_parts.sort(key=lambda item: int(item["partNumber"]))
        except Exception:
            drain_pending()
            _abort_part_best_effort(url, token, snap_id, part)
            raise

    _finish_upload_part(url, token, snap_id, q_id, part, {"sizeBytes": total_bytes, "parts": uploaded_parts}, toc_meta_file)
    return emit_and_return("presigned_multipart", "presigned_multipart", total_bytes, len(uploaded_parts), total_retries)


# ---------------------------------------------------------------- CLI


def _cmd_http_code(args: argparse.Namespace) -> int:
    hdrs = {"X-Sbx-Snapshot-Token": args.token} if args.token else {}
    try:
        with urllib.request.urlopen(urllib.request.Request(args.url, headers=hdrs), timeout=3) as r:
            print(r.status)
    except urllib.error.HTTPError as e:
        print(e.code)
    except Exception:
        print("000")
    return 0


def _cmd_http_post(args: argparse.Namespace) -> int:
    b = args.body.encode("utf-8") if args.body else b""
    hdrs = {"X-Sbx-Snapshot-Token": args.token, "Content-Length": str(len(b)), **({"Content-Type": "application/json"} if b else {})}
    with urllib.request.urlopen(urllib.request.Request(args.url, data=b, method="POST", headers=hdrs), timeout=120) as r:
        if r.status >= 300:
            return 1
        if data := r.read():
            sys.stdout.buffer.write(data)
            sys.stdout.buffer.flush()
    return 0


def _cmd_commit_body(args: argparse.Namespace) -> int:
    body: dict[str, object] = {}
    if args.local_keys and os.path.isfile(args.local_keys):
        if keys := [l.strip() for l in _read_text(args.local_keys).splitlines() if l.strip()]:
            body["localFlushedKeys"] = keys
    if tsz := _read_toc_size_from_meta(args.toc_meta):
        body["tocSizeBytes"] = tsz
    if body:
        print(json.dumps(body, separators=(",", ":")))
    return 0


def _cmd_copy_prefix_attrs(args: argparse.Namespace) -> int:
    cur_rel = ""
    for seg in [s for s in args.rel_prefix.strip("/").split("/") if s and s not in (".", "..")]:
        cur_rel = os.path.join(cur_rel, seg) if cur_rel else seg
        if not os.path.isdir(dst := os.path.join(args.fb_root, cur_rel)):
            break
        for sr in (args.lazy_base, args.eager_base, "/"):
            if not sr:
                continue
            cand = "/" + cur_rel if sr == "/" else os.path.join(sr, cur_rel)
            try:
                st = os.lstat(cand)
            except OSError:
                continue
            if stat.S_ISDIR(st.st_mode):
                for fn, fargs in ((os.chown, (dst, st.st_uid, st.st_gid)), (os.chmod, (dst, stat.S_IMODE(st.st_mode) | (st.st_mode & 0o7000)))):
                    with suppress(OSError):
                        fn(*fargs)
                break
    return 0


def _cmd_check_fit(args: argparse.Namespace) -> int:
    skip, req_bytes = set(args.skip_part or []), 0
    if args.direct_json and os.path.isfile(args.direct_json) and os.path.getsize(args.direct_json) > 0:
        if spec := _load_json_dict(args.direct_json):
            req_bytes = sum(
                max(int(l.get("unpacked_bytes") or 0), int(l.get("size_bytes") or 0))
                for l in _normalize_direct_layers(spec, args.disk, None)
                if (args.phase == "all" or l["phase"] == args.phase) and str(l["name"]) not in skip and not (args.skip_rafs and str(l.get("format") or "tar") == "rafs")
            )
    elif args.restore_json and os.path.isfile(args.restore_json) and os.path.getsize(args.restore_json) > 0:
        if spec := _load_json_dict(args.restore_json):
            req_bytes = sum(
                int(ps.get("unpackedBytes") or 0)
                for p_name in ("base", "delta", "docker")
                if p_name not in skip and isinstance(ps := spec.get(p_name), dict) and not (args.skip_rafs and str(ps.get("format") or "").strip().lower() == "rafs")
            )
    if args.print_bytes:
        print(req_bytes)
        return 0
    _check_disk_fit(args.disk, req_bytes, args.backing)
    return 0


def _cmd_merge(args: argparse.Namespace) -> int:
    out = merge_layers(args.disk, args.dest, upper_dir=args.upper_dir or None, base_dir=args.base_dir or None, opaque_xattr=args.opaque_xattr, whiteout_xattr=args.whiteout_xattr)
    if args.bytes_file:
        with open(args.bytes_file, "w", encoding="utf-8") as bf:
            bf.write(f"{measure_upper_bytes(out)}\n")
    return 0


def _cmd_write_cow_meta(args: argparse.Namespace) -> int:
    _write_json_file(args.out, {
        "snapId": args.snap_id, "diskBaseId": args.base_id, "kind": args.kind,
        "dockerDigest": args.docker_digest, "fs": args.fs, "createdAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    })
    return 0


def _cmd_plan(args: argparse.Namespace) -> int:
    res = plan_snapshot(args.disk, args.meta or None, upper_dir=args.upper_dir or None, docker_dir=args.docker_dir or None, base_dir=args.base_dir or None, rebase_delta_bytes=args.rebase_delta_bytes, min_rebase_bytes=args.min_rebase_bytes, rebase_ratio=args.rebase_ratio)
    if not args.shell:
        print(json.dumps(res))
        return 0
    for env_k, key, is_int in (
        ("SBX_KIND", "kind", False), ("SBX_REBASE_REASON", "reason", False), ("SBX_NEEDS_MERGE", "needs_merge", True),
        ("SBX_DOCKER_MODE", "docker_mode", False), ("SBX_DOCKER_DIGEST", "docker_digest", False),
        ("SBX_UPPER_BYTES", "upper_bytes", True), ("SBX_DOCKER_BYTES", "docker_bytes", True),
    ):
        print(f"{env_k}={int(bool(res[key])) if key == 'needs_merge' else int(res[key]) if is_int else shlex.quote(str(res[key]))}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="layer.py")
    sub = parser.add_subparsers(dest="cmd", required=True)

    def add_range_args(p: argparse.ArgumentParser) -> None:
        p.add_argument("--range-threshold-bytes", type=int, default=DEFAULT_RANGE_THRESHOLD)
        p.add_argument("--range-chunk-bytes", type=int, default=DEFAULT_RANGE_CHUNK)
        p.add_argument("--range-workers", type=int, default=DEFAULT_RANGE_WORKERS)
        p.add_argument("--read-timeout", type=float, default=DEFAULT_READ_TIMEOUT)

    sub_specs: dict[str, list[tuple[tuple[str, ...], dict]]] = {
        "docker-digest": [(("dir",), {})],
        "plan": [(("--disk",), {"required": True}), (("--meta",), {"default": ""}), (("--upper-dir",), {"default": ""}), (("--docker-dir",), {"default": ""}), (("--base-dir",), {"default": ""}), (("--rebase-delta-bytes",), {"type": int, "default": DEFAULT_REBASE_DELTA_BYTES}), (("--min-rebase-bytes",), {"type": int, "default": DEFAULT_MIN_REBASE_BYTES}), (("--rebase-ratio",), {"type": float, "default": DEFAULT_REBASE_RATIO}), (("--shell",), {"action": "store_true"})],
        "merge": [(("--disk",), {"required": True}), (("--dest",), {"required": True}), (("--upper-dir",), {"default": ""}), (("--base-dir",), {"default": ""}), (("--opaque-xattr",), {"default": "trusted.overlay.opaque"}), (("--whiteout-xattr",), {"default": ""}), (("--bytes-file",), {"default": ""})],
        "check-fit": [(("--disk",), {"required": True}), (("--backing",), {"default": ""}), (("--direct-json",), {"default": ""}), (("--restore-json",), {"default": ""}), (("--skip-part",), {"action": "append", "default": []}), (("--skip-rafs",), {"action": "store_true"}), (("--phase",), {"choices": ("sync", "async", "all"), "default": "sync"}), (("--print-bytes",), {"action": "store_true"})],
        "sync-lazy-layers": [(("--direct-json",), {"required": True}), (("--out",), {"required": True}), (("--snap-url",), {"default": ""}), (("--token-file",), {"default": ""}), (("--keep-existing",), {"action": "store_true"})],
        "sync-ca": [(("root",), {}), (("src",), {"nargs": "?", "default": ""}), (("ca_hash",), {"nargs": "?", "default": ""})],
        "restore": [(("--url",), {"required": True}), (("--token-file",), {"required": True}), (("--disk",), {"required": True}), (("--restore-json",), {"required": True}), (("--upper-parent",), {"default": ""}), (("--skip-part",), {"action": "append", "default": []}), (("--workers",), {"type": int, "default": 3}), (("--proxy-only",), {"action": "store_true"})],
        "restore-direct": [(("--disk",), {"required": True}), (("--direct-json",), {"required": True}), (("--root",), {"default": ""}), (("--upper-parent",), {"default": ""}), (("--skip-part",), {"action": "append", "default": []}), (("--phase",), {"choices": ("sync", "async", "all"), "default": "sync"}), (("--workers",), {"type": int, "default": 3})],
        "restore-url": [(("--url",), {"required": True}), (("--compression",), {"choices": ("zstd", "gzip"), "required": True}), (("--target-dir",), {"required": True}), (("--owned-dir",), {"default": ""}), (("--size-bytes",), {"type": int, "default": 0}), (("--part",), {"default": "base"}), (("--cache-warm-url",), {"default": ""})],
        "upload": [(("--url",), {"required": True}), (("--token-file",), {"required": True}), (("--id",), {"required": True}), (("--compression",), {"choices": ("zstd", "gzip"), "required": True}), (("--part",), {"choices": ("upper", "docker"), "default": "upper"}), (("--format",), {"choices": ("tar", "rafs"), "default": "tar"}), (("--toc-meta-file",), {"default": ""}), (("--part-size-bytes",), {"type": int, "default": DEFAULT_PART_SIZE}), (("--workers",), {"type": int, "default": DEFAULT_UPLOAD_WORKERS}), (("--timeout",), {"type": float, "default": 60.0}), (("--proxy-only",), {"action": "store_true"}), (("--sync-s3",), {"action": "store_true"}), (("--local-keys-file",), {"default": ""})],
        "http-code": [(("url",), {}), (("token",), {"nargs": "?", "default": ""})],
        "http-post": [(("url",), {}), (("token",), {}), (("body",), {"nargs": "?", "default": ""})],
        "url-encode": [(("value",), {})],
        "commit-body": [(("local_keys",), {"nargs": "?", "default": ""}), (("toc_meta",), {"nargs": "?", "default": ""})],
        "write-cow-meta": [(("out",), {}), (("snap_id",), {}), (("base_id",), {}), (("kind",), {}), (("docker_digest",), {}), (("fs",), {})],
        "copy-prefix-attrs": [(("fb_root",), {}), (("rel_prefix",), {}), (("lazy_base",), {}), (("eager_base",), {})],
        "safe-target-dir": [(("base_dir",), {}), (("raw_target",), {"nargs": "?", "default": ""})],
        "direct-has-sync": [(("direct_json",), {})],
    }
    for name, opts in sub_specs.items():
        sp = sub.add_parser(name)
        for flags, kw in opts:
            sp.add_argument(*flags, **kw)
        if name in ("restore", "restore-direct", "restore-url"):
            add_range_args(sp)

    args = parser.parse_args(argv)
    if args.cmd == "safe-target-dir":
        if args.raw_target and "/../" in f"/{args.raw_target}/":
            return 1
        try:
            print(_resolve_target_dir(args.base_dir, args.raw_target))
            return 0
        except (ValueError, OSError):
            return 1
    if args.cmd == "direct-has-sync":
        d = _load_json_dict(args.direct_json)
        return 0 if (any(d.get(k) is not None for k in ("base", "delta", "docker")) or any(isinstance(l, dict) and (l.get("phase") or "sync") == "sync" for l in (d.get("layers") or []))) else 1
    if args.cmd == "upload":
        try:
            upload_stream(args.url, args.token_file, args.id, args.compression, args.part, snap_format=args.format, toc_meta_file=args.toc_meta_file, part_size_bytes=args.part_size_bytes, workers=args.workers, timeout=args.timeout, proxy_only=args.proxy_only, sync_s3=args.sync_s3, local_keys_file=args.local_keys_file)
            return 0
        except _LocalRetryableUploadError as e:
            print(f"sbx: local write-through requires --sync-s3 retry: {e}", file=sys.stderr, flush=True)
            return LOCAL_WRITE_THROUGH_RETRY_EXIT

    handlers = {
        "http-code": lambda: _cmd_http_code(args),
        "http-post": lambda: _cmd_http_post(args),
        "url-encode": lambda: (sys.stdout.write(urllib.parse.quote(args.value, safe="")), 0)[1],
        "commit-body": lambda: _cmd_commit_body(args),
        "write-cow-meta": lambda: _cmd_write_cow_meta(args),
        "copy-prefix-attrs": lambda: _cmd_copy_prefix_attrs(args),
        "docker-digest": lambda: (print(compute_docker_digest(args.dir)), 0)[1],
        "sync-ca": lambda: sync_egress_ca_py(args.root, args.src, args.ca_hash),
        "plan": lambda: _cmd_plan(args),
        "merge": lambda: _cmd_merge(args),
        "check-fit": lambda: _cmd_check_fit(args),
        "sync-lazy-layers": lambda: (sync_lazy_layers(args.direct_json, args.out, snap_url=args.snap_url, token_file=args.token_file, keep_existing=args.keep_existing), 0)[1],
        "restore": lambda: (restore_layers(args.url, args.token_file, args.disk, args.restore_json, workers=args.workers, upper_parent=args.upper_parent, skip_parts=set(args.skip_part or []), range_threshold=args.range_threshold_bytes, range_chunk=args.range_chunk_bytes, range_workers=args.range_workers, read_timeout=args.read_timeout, proxy_only=args.proxy_only), 0)[1],
        "restore-direct": lambda: (restore_direct_manifest(args.disk, args.direct_json, root=args.root or None, phase=args.phase, workers=args.workers, upper_parent=args.upper_parent, skip_parts=set(args.skip_part or []), range_threshold=args.range_threshold_bytes, range_chunk=args.range_chunk_bytes, range_workers=args.range_workers, read_timeout=args.read_timeout), 0)[1],
        "restore-url": lambda: (restore_direct_url(args.url, args.compression, args.target_dir, part=args.part, owned_dir=args.owned_dir, size_bytes=args.size_bytes, cache_warm_url=args.cache_warm_url, range_threshold=args.range_threshold_bytes, range_chunk=args.range_chunk_bytes, range_workers=args.range_workers, read_timeout=args.read_timeout), 0)[1],
    }
    return handlers[args.cmd]() if args.cmd in handlers else 2


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except DiskFullError as e:
        print(f"sbx: {e}", file=sys.stderr, flush=True)
        raise SystemExit(EXIT_DISK_FULL)
