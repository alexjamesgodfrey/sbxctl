"""Overlayfs snapshot layer helper for AWS Nitro Sandboxes.

Python 3.12 standard library only. Handles:
  docker-digest  <dir>
  plan           --disk DIR --meta FILE [--rebase-delta-bytes ...]
  merge          --disk DIR --dest STAGE [--opaque-xattr trusted.overlay.opaque]
  restore        --url URL --token-file FILE --disk DIR --restore-json FILE [...]
  restore-direct --disk DIR --direct-json FILE [--root DIR] [--phase sync|async|all] [...]
  restore-url    --url S3_URL --compression zstd|gzip --target-dir DIR --size-bytes N [...]
  upload         --url URL --token-file FILE --id ID --compression zstd|gzip --part upper|docker [...]
"""

from __future__ import annotations

import argparse
from concurrent.futures import Future, ThreadPoolExecutor, as_completed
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
import tempfile
import threading
import time
import urllib.parse
import uuid


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
        return val if val > 0 else default
    except ValueError:
        return default


STREAM_CHUNK = 262_144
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


class _RangeNotSupportedError(RuntimeError):
    pass


FICLONE_IOCTL = 0x40049409


def _resolve_upper_parent(disk: str, upper_parent: str = "") -> str:
    """Return directory containing `upper/` (`disk/active` on btrfs, else `disk`)."""
    if upper_parent:
        return upper_parent
    active_dir = os.path.join(disk, "active")
    if os.path.isdir(active_dir) and not os.path.isdir(os.path.join(disk, "upper")):
        return active_dir
    return disk

# Directories whose children are disposable (kept as empty dirs in archives/merges).
THROWAWAY_DIRS = (
    "tmp",
    "var/tmp",
    "var/cache/apt/archives/partial",
    "var/lib/apt/lists",
    "var/log/journal",
)


def _timing(**fields: object) -> None:
    parts = " ".join(f"{k}={v}" for k, v in fields.items())
    print(f"sbx-timing: {parts}", file=sys.stderr, flush=True)


def is_throwaway(rel: str) -> bool:
    """Return True if a path relative to upper/ should be excluded from snapshots."""
    clean = rel.lstrip("/")
    if clean.startswith(("tmp/", "var/tmp/", "var/cache/apt/archives/partial/", "var/lib/apt/lists/", "var/log/journal/")):
        return True
    apt_prefix = "var/cache/apt/archives/"
    if clean.startswith(apt_prefix) and clean.endswith(".deb"):
        rest = clean[len(apt_prefix) :]
        if "/" not in rest:
            return True
    return False


def _is_throwaway_tree(rel: str) -> bool:
    """Return True when a directory itself stays empty (do not descend into it)."""
    return rel.lstrip("/") in THROWAWAY_DIRS


# ---------------------------------------------------------------- HTTP pool & helpers


class _ConnPool:
    """Thread-local HTTP/HTTPS keep-alive connection pool keyed by (scheme, host, port)."""

    def __init__(self) -> None:
        self._local = threading.local()

    def _map(self) -> dict[tuple[str, str, int], http.client.HTTPConnection]:
        conns = getattr(self._local, "conns", None)
        if conns is None:
            conns = {}
            self._local.conns = conns
        return conns

    @staticmethod
    def _new(scheme: str, host: str, port: int, timeout: float) -> http.client.HTTPConnection:
        if scheme == "https":
            return http.client.HTTPSConnection(host, port, timeout=timeout)
        return http.client.HTTPConnection(host, port, timeout=timeout)

    def acquire(self, scheme: str, host: str, port: int, timeout: float) -> tuple[http.client.HTTPConnection, bool]:
        key = (scheme, host, port)
        conns = self._map()
        conn = conns.get(key)
        if conn is not None:
            conn.timeout = timeout
            if conn.sock is not None:
                try:
                    conn.sock.settimeout(timeout)
                except OSError:
                    self.drop(scheme, host, port)
                    conn = None
        if conn is None:
            conn = self._new(scheme, host, port, timeout)
            conns[key] = conn
            return conn, False
        return conn, True

    def drop(self, scheme: str, host: str, port: int) -> None:
        conns = self._map()
        conn = conns.pop((scheme, host, port), None)
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


_HTTP_POOL = _ConnPool()


class HttpStatusError(RuntimeError):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


def _url_parts(url: str) -> tuple[str, str, int, str, str]:
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme or "http"
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if scheme == "https" else 80)
    target = parsed.path or "/"
    if parsed.query:
        target = f"{target}?{parsed.query}"
    return scheme, host, port, parsed.netloc or host, target


def _open_conn(scheme: str, host: str, port: int, timeout: float) -> http.client.HTTPConnection:
    if scheme == "https":
        return http.client.HTTPSConnection(host, port, timeout=timeout)
    return http.client.HTTPConnection(host, port, timeout=timeout)


def _sidecar_json(
    method: str,
    base_url: str,
    path_and_query: str,
    token: str,
    body_obj: object | None = None,
    timeout: float = 15.0,
) -> tuple[int, dict]:
    parsed = urllib.parse.urlsplit(base_url.rstrip("/"))
    scheme = parsed.scheme or "http"
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if scheme == "https" else 80)
    base_path = parsed.path.rstrip("/")
    target = f"{base_path}{path_and_query}"
    body = json.dumps(body_obj).encode("utf-8") if body_obj is not None else b""
    headers = {"X-Sbx-Snapshot-Token": token}
    if body_obj is not None:
        headers["Content-Type"] = "application/json"
    headers["Content-Length"] = str(len(body))

    stale_retried = False
    retries = 0
    last_err: Exception | None = None
    while True:
        reused = False
        try:
            conn, reused = _HTTP_POOL.acquire(scheme, host, port, timeout)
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
                retries += 1
                time.sleep(0.15 * (2 ** (retries - 1)))
                continue
            return resp.status, data
        except (http.client.RemoteDisconnected, http.client.BadStatusLine, BrokenPipeError, ConnectionResetError) as e:
            _HTTP_POOL.drop(scheme, host, port)
            if reused and not stale_retried:
                stale_retried = True
                continue
            last_err = e
            if retries < 2:
                retries += 1
                time.sleep(0.15 * (2 ** (retries - 1)))
                continue
            break
        except (TimeoutError, OSError, http.client.HTTPException) as e:
            _HTTP_POOL.drop(scheme, host, port)
            last_err = e
            if retries < 2:
                retries += 1
                time.sleep(0.15 * (2 ** (retries - 1)))
                continue
            break
    if last_err is not None:
        raise last_err
    raise RuntimeError(f"{method} {target} exhausted retries")


# ---------------------------------------------------------------- docker-digest


def compute_docker_digest(docker_dir: str) -> str:
    """Return a deterministic metadata digest of docker_dir, or '' if empty/missing."""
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
            full = os.path.join(root, name)
            rel = name if rel_root == "." else f"{rel_root}/{name}"
            rel = rel.replace(os.sep, "/")
            try:
                st = os.lstat(full)
            except OSError:
                continue
            if stat.S_ISDIR(st.st_mode):
                kind = "d"
            elif stat.S_ISLNK(st.st_mode):
                kind = "l"
            elif stat.S_ISREG(st.st_mode):
                kind = "f"
            else:
                kind = "o"
            entries.append(f"{rel}\0{kind}\0{st.st_size}\0{st.st_mtime_ns}")

    if not entries:
        return ""
    entries.sort()
    h = hashlib.sha256()
    for line in entries:
        h.update(line.encode("utf-8", errors="surrogateescape"))
        h.update(b"\n")
    return h.hexdigest()


# ---------------------------------------------------------------- plan


def measure_upper_bytes(upper_dir: str) -> int:
    """Sum regular file bytes under upper_dir excluding throwaway paths."""
    if not os.path.isdir(upper_dir):
        return 0
    total = 0
    for root, dirs, files in os.walk(upper_dir, topdown=True, followlinks=False):
        rel_root = os.path.relpath(root, upper_dir)
        rel_prefix = "" if rel_root == "." else rel_root.replace(os.sep, "/")
        kept_dirs: list[str] = []
        for d in dirs:
            rel = f"{rel_prefix}/{d}" if rel_prefix else d
            if is_throwaway(rel) or _is_throwaway_tree(rel):
                continue
            kept_dirs.append(d)
        dirs[:] = kept_dirs
        for f in files:
            rel = f"{rel_prefix}/{f}" if rel_prefix else f
            if is_throwaway(rel):
                continue
            try:
                st = os.lstat(os.path.join(root, f))
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode):
                total += st.st_size
    return total


def plan_snapshot(
    disk: str,
    meta_path: str | None,
    *,
    upper_dir: str | None = None,
    docker_dir: str | None = None,
    base_dir: str | None = None,
    rebase_delta_bytes: int = DEFAULT_REBASE_DELTA_BYTES,
    min_rebase_bytes: int = DEFAULT_MIN_REBASE_BYTES,
    rebase_ratio: float = DEFAULT_REBASE_RATIO,
) -> dict[str, object]:
    meta: dict[str, object] = {}
    if meta_path and os.path.isfile(meta_path):
        try:
            with open(meta_path, encoding="utf-8") as f:
                raw = f.read().strip()
            if raw:
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    meta = parsed
        except (OSError, ValueError):
            meta = {}

    has_base = bool(meta.get("has_base") or False)
    base_bytes = int(meta.get("base_bytes") or 0)
    has_docker = bool(meta.get("has_docker") or False)
    restore_docker_digest = str(meta.get("docker_digest") or "")

    eff_upper = upper_dir if upper_dir else os.path.join(_resolve_upper_parent(disk), "upper")
    eff_docker = docker_dir if docker_dir else os.path.join(disk, "docker")
    upper_bytes = measure_upper_bytes(eff_upper)
    docker_digest = compute_docker_digest(eff_docker)

    if not has_base:
        kind, reason = "base", "initial"
    elif upper_bytes >= rebase_delta_bytes:
        kind, reason = "base", "large_delta"
    elif base_bytes > 0 and upper_bytes >= max(min_rebase_bytes, int(base_bytes * rebase_ratio)):
        kind, reason = "base", "large_delta_ratio"
    else:
        kind, reason = "delta", "delta"

    if docker_digest == "":
        docker_mode = "none"
    elif kind == "delta" and has_docker and docker_digest == restore_docker_digest:
        docker_mode = "inherit"
    else:
        docker_mode = "new"

    needs_merge = kind == "base" and has_base
    if kind == "base" and not needs_merge:
        # Audit C4: never discard an existing base/upper layer when restore-meta.json is stale/missing.
        base_upper = base_dir if base_dir else os.path.join(disk, "base", "upper")
        if os.path.isdir(base_upper):
            if base_dir and base_dir != os.path.join(disk, "base", "upper"):
                try:
                    with os.scandir(base_upper) as it:
                        needs_merge = next(it, None) is not None
                except OSError:
                    needs_merge = False
            elif measure_upper_bytes(base_upper) > 0:
                needs_merge = True

    return {
        "kind": kind,
        "reason": reason,
        "needs_merge": needs_merge,
        "docker_mode": docker_mode,
        "docker_digest": docker_digest,
        "upper_bytes": upper_bytes,
    }


# ---------------------------------------------------------------- merge


def _remove_path(path: str) -> None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISDIR(st.st_mode):
        shutil.rmtree(path)
    else:
        os.unlink(path)


def _copy_xattrs(src: str, dst: str) -> None:
    try:
        names = os.listxattr(src, follow_symlinks=False)
    except (OSError, AttributeError):
        return
    for name in names:
        try:
            val = os.getxattr(src, name, follow_symlinks=False)
            os.setxattr(dst, name, val, follow_symlinks=False)
        except OSError:
            continue


def _apply_owner_and_mode(src_st: os.stat_result, dst: str, *, is_symlink: bool = False) -> None:
    try:
        os.lchown(dst, src_st.st_uid, src_st.st_gid)
    except OSError:
        pass
    if not is_symlink:
        try:
            os.chmod(dst, stat.S_IMODE(src_st.st_mode))
        except OSError:
            pass


def _try_ficlone(src: str, dst: str, *, supported_flag: list[bool] | None = None) -> bool:
    """Attempt Linux FICLONE reflink copy (zero-copy CoW on btrfs/xfs). Returns True on success."""
    if fcntl is None or (supported_flag is not None and not supported_flag[0]):
        return False
    src_fd = -1
    dst_fd = -1
    try:
        src_fd = os.open(src, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        dst_fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        fcntl.ioctl(dst_fd, FICLONE_IOCTL, src_fd)
        return True
    except OSError as e:
        if supported_flag is not None and e.errno in (
            getattr(errno, "EOPNOTSUPP", -1),
            getattr(errno, "EXDEV", -1),
            getattr(errno, "EINVAL", -1),
            getattr(errno, "ENOSYS", -1),
        ):
            supported_flag[0] = False
        if dst_fd >= 0:
            try:
                os.close(dst_fd)
            except OSError:
                pass
            dst_fd = -1
        try:
            os.unlink(dst)
        except OSError:
            pass
        return False
    finally:
        if dst_fd >= 0:
            try:
                os.close(dst_fd)
            except OSError:
                pass
        if src_fd >= 0:
            try:
                os.close(src_fd)
            except OSError:
                pass


def _copy_entry(src: str, dst: str, st: os.stat_result, *, ficlone_supported: list[bool] | None = None) -> None:
    mode = st.st_mode
    if stat.S_ISLNK(mode):
        try:
            os.link(src, dst, follow_symlinks=False)
            return
        except (OSError, NotImplementedError):
            os.symlink(os.readlink(src), dst)
            _apply_owner_and_mode(st, dst, is_symlink=True)
            _copy_xattrs(src, dst)
            try:
                os.utime(dst, ns=(st.st_atime_ns, st.st_mtime_ns), follow_symlinks=False)
            except (OSError, NotImplementedError):
                pass
            return

    if stat.S_ISREG(mode):
        # CoW fast path: FICLONE reflink (works across btrfs subvolumes and isolates from writes).
        if _try_ficlone(src, dst, supported_flag=ficlone_supported):
            _apply_owner_and_mode(st, dst)
            _copy_xattrs(src, dst)
            try:
                os.utime(dst, ns=(st.st_atime_ns, st.st_mtime_ns))
            except OSError:
                pass
            return
        # Same-FS fallback on non-reflink FS (e.g. ext4): hardlink avoids doubling disk usage.
        try:
            os.link(src, dst)
            return
        except OSError:
            pass
        shutil.copy2(src, dst, follow_symlinks=False)
        _apply_owner_and_mode(st, dst)
        _copy_xattrs(src, dst)
        try:
            os.utime(dst, ns=(st.st_atime_ns, st.st_mtime_ns))
        except OSError:
            pass
        return

    # Fast path for special files (whiteouts, fifos, device nodes): hardlink preserves mode/rdev/xattrs.
    try:
        os.link(src, dst)
        return
    except OSError:
        pass

    if stat.S_ISFIFO(mode):
        os.mkfifo(dst, stat.S_IMODE(mode))
        _apply_owner_and_mode(st, dst)
        _copy_xattrs(src, dst)
    elif stat.S_ISCHR(mode) or stat.S_ISBLK(mode):
        os.mknod(dst, mode, st.st_rdev)
        _apply_owner_and_mode(st, dst)
        _copy_xattrs(src, dst)


def merge_layers(
    disk: str,
    dest: str,
    *,
    upper_dir: str | None = None,
    base_dir: str | None = None,
    opaque_xattr: str = "trusted.overlay.opaque",
    whiteout_xattr: str = "",
) -> str:
    """Merge base_dir (default disk/base/upper) + upper_dir into dest/upper and return dest/upper."""
    eff_upper = upper_dir if upper_dir else os.path.join(_resolve_upper_parent(disk), "upper")
    eff_base = base_dir if base_dir else os.path.join(disk, "base", "upper")
    sources = [eff_base, eff_upper]

    out_upper = os.path.join(dest, "upper")
    os.makedirs(out_upper, exist_ok=True)
    dir_stats: dict[str, os.stat_result] = {}
    hardlink_map: dict[tuple[int, int], str] = {}
    ficlone_supported = [fcntl is not None]

    def is_whiteout(src: str, st: os.stat_result) -> bool:
        if stat.S_ISCHR(st.st_mode) and os.major(st.st_rdev) == 0 and os.minor(st.st_rdev) == 0:
            return True
        if whiteout_xattr:
            try:
                return os.getxattr(src, whiteout_xattr, follow_symlinks=False) == b"y"
            except (OSError, AttributeError):
                return False
        return False

    def is_opaque(src: str) -> bool:
        try:
            return os.getxattr(src, opaque_xattr, follow_symlinks=False) == b"y"
        except (OSError, AttributeError):
            return False

    def copy_file_or_hardlink(src: str, dst: str, st: os.stat_result) -> None:
        if stat.S_ISREG(st.st_mode) and st.st_nlink > 1:
            key = (st.st_dev, st.st_ino)
            prev_dst = hardlink_map.get(key)
            if prev_dst is not None:
                try:
                    os.link(prev_dst, dst)
                    return
                except OSError:
                    pass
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
            src = entry.path
            dst = os.path.join(dst_dir, entry.name)
            try:
                st = os.lstat(src)
            except FileNotFoundError:
                continue

            if is_whiteout(src, st):
                _remove_path(dst)
                try:
                    _copy_entry(src, dst, st)
                except FileNotFoundError:
                    continue
                continue

            if stat.S_ISLNK(st.st_mode):
                _remove_path(dst)
                try:
                    _copy_entry(src, dst, st)
                except FileNotFoundError:
                    continue
                continue

            if stat.S_ISDIR(st.st_mode):
                if is_opaque(src):
                    _remove_path(dst)
                else:
                    try:
                        dst_st = os.lstat(dst)
                        if not stat.S_ISDIR(dst_st.st_mode):
                            os.unlink(dst)
                    except FileNotFoundError:
                        pass
                os.makedirs(dst, exist_ok=True)
                try:
                    os.chmod(dst, 0o755)
                except OSError:
                    pass
                _copy_xattrs(src, dst)
                dir_stats[dst] = st
                if _is_throwaway_tree(rel):
                    # Keep the directory itself with clean empty contents.
                    try:
                        with os.scandir(dst) as it:
                            for existing in it:
                                _remove_path(existing.path)
                    except OSError:
                        pass
                    continue
                apply_layer_dir(src, dst, rel)
            else:
                _remove_path(dst)
                try:
                    copy_file_or_hardlink(src, dst, st)
                except FileNotFoundError:
                    continue

    for src_upper in sources:
        if os.path.isdir(src_upper):
            hardlink_map.clear()
            apply_layer_dir(src_upper, out_upper, "")

    for path in sorted(dir_stats.keys(), key=len, reverse=True):
        if os.path.isdir(path) and not os.path.islink(path):
            st = dir_stats[path]
            _apply_owner_and_mode(st, path)
            try:
                os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
            except OSError:
                pass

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
        if sys.platform.startswith("linux"):
            _TAR_XATTR_ARGS = ["--xattrs", "--xattrs-include=*"]
        else:
            try:
                out = subprocess.run(["tar", "--version"], capture_output=True, text=True, timeout=5)
                _TAR_XATTR_ARGS = ["--xattrs", "--xattrs-include=*"] if "GNU tar" in (out.stdout + out.stderr) else []
            except OSError:
                _TAR_XATTR_ARGS = []
    return _TAR_XATTR_ARGS


def _drain_stream(stream, buf: bytearray, limit: int = 65536) -> None:
    try:
        while True:
            chunk = stream.read(4096)
            if not chunk:
                break
            rem = limit - len(buf)
            if rem > 0:
                buf.extend(chunk[:rem])
    except Exception:
        pass
    finally:
        try:
            stream.close()
        except OSError:
            pass


class _ExtractPipeline:
    def __init__(self, decomp: subprocess.Popen[bytes], tar_proc: subprocess.Popen[bytes]) -> None:
        self.decomp = decomp
        self.tar_proc = tar_proc
        self.decomp_err = bytearray()
        self.tar_err = bytearray()
        self.threads: list[threading.Thread] = []
        for stream, buf in ((decomp.stderr, self.decomp_err), (tar_proc.stderr, self.tar_err)):
            if stream is not None:
                t = threading.Thread(target=_drain_stream, args=(stream, buf), daemon=True, name="sbx-drain")
                t.start()
                self.threads.append(t)


def _start_extract_pipeline(compression: str, target_dir: str) -> _ExtractPipeline:
    os.makedirs(target_dir, exist_ok=True)
    decomp = subprocess.Popen(
        _decompress_argv(compression),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    tar_proc = subprocess.Popen(
        ["tar", *_tar_xattr_args(), "--numeric-owner", "-xf", "-", "-C", target_dir],
        stdin=decomp.stdout,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    assert decomp.stdout is not None
    decomp.stdout.close()
    assert decomp.stdin is not None
    return _ExtractPipeline(decomp, tar_proc)


def _finish_extract_pipeline(label: str, pipe: _ExtractPipeline) -> None:
    if pipe.decomp.stdin is not None:
        try:
            pipe.decomp.stdin.close()
        except OSError:
            pass
    tar_rc = pipe.tar_proc.wait()
    decomp_rc = pipe.decomp.wait()
    for t in pipe.threads:
        t.join(timeout=2.0)
    tar_err = bytes(pipe.tar_err)
    decomp_err = bytes(pipe.decomp_err)
    # gzip exits 2 for a warning: bytes after the stream ("trailing garbage ignored", which macOS's
    # gzip says of what GNU gzip passes over), once tar has read every member. Not a failure.
    warned_only = decomp_rc == 2 and tar_rc == 0 and all(
        b"trailing garbage ignored" in line for line in decomp_err.strip().splitlines()
    ) and bool(decomp_err.strip())
    if decomp_rc != 0 and not warned_only:
        raise RuntimeError(f"decompress ({label}) exit {decomp_rc}: {decomp_err.decode(errors='replace').strip()}")
    if tar_rc != 0:
        raise RuntimeError(f"tar ({label}) exit {tar_rc}: {tar_err.decode(errors='replace').strip()}")


def _kill_pipeline(pipe: _ExtractPipeline | None) -> None:
    if pipe is None:
        return
    if pipe.decomp.stdin is not None:
        try:
            pipe.decomp.stdin.close()
        except OSError:
            pass
    for proc in (pipe.tar_proc, pipe.decomp):
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass
            try:
                proc.wait()
            except OSError:
                pass
        if proc.stderr is not None:
            try:
                proc.stderr.close()
            except OSError:
                pass
    for t in pipe.threads:
        t.join(timeout=1.0)


def _stream_url_to_tar(
    url: str,
    compression: str,
    target_dir: str,
    *,
    headers: dict[str, str] | None = None,
    connect_timeout: float,
    read_timeout: float,
    max_retries: int,
    label: str,
) -> tuple[int, int, int, int]:
    """Stream GET `url` directly into decompress | tar, resuming with Range on mid-stream stall.

    Returns `(bytes_total, retries, ttfb_ms, download_ms)`.
    """
    scheme, host, port, _netloc, target = _url_parts(url)
    t0 = time.monotonic()
    sent = 0
    expected_len: int | None = None
    initial_etag = ""
    retries = 0
    ttfb_ms = -1
    pipe: _ExtractPipeline | None = None

    try:
        while True:
            conn: http.client.HTTPConnection | None = None
            resp: http.client.HTTPResponse | None = None
            req_headers = dict(headers or {})
            if sent > 0:
                req_headers["Range"] = f"bytes={sent}-"
            try:
                conn = _open_conn(scheme, host, port, min(connect_timeout, read_timeout))
                conn.request("GET", target, headers=req_headers)
                if conn.sock is not None:
                    try:
                        conn.sock.settimeout(read_timeout)
                    except OSError:
                        pass
                resp = conn.getresponse()
                if sent == 0 and resp.status != 200:
                    err_body = resp.read().decode("utf-8", errors="replace")[:300]
                    raise HttpStatusError(resp.status, f"GET {label} returned HTTP {resp.status}: {err_body}")
                if sent > 0 and resp.status not in (200, 206):
                    err_body = resp.read().decode("utf-8", errors="replace")[:300]
                    raise HttpStatusError(resp.status, f"GET {label} (resume {sent}) returned HTTP {resp.status}: {err_body}")

                resp_etag = (resp.getheader("ETag") or "").strip()
                if sent == 0:
                    initial_etag = resp_etag
                elif initial_etag and resp_etag and resp_etag != initial_etag:
                    raise RuntimeError(f"GET {label} ETag changed during resume")

                if sent > 0 and resp.status == 206:
                    cr = (resp.getheader("Content-Range") or "").strip()
                    if cr and not cr.lower().startswith(f"bytes {sent}-"):
                        raise RuntimeError(f"GET {label} (resume {sent}) unexpected Content-Range: {cr}")

                if ttfb_ms < 0:
                    ttfb_ms = int((time.monotonic() - t0) * 1000)

                if pipe is None:
                    effective_comp = (resp.getheader("X-Sbx-Compression") or compression or "zstd").strip()
                    if expected_len is None:
                        cl = resp.getheader("Content-Length")
                        if cl is not None:
                            try:
                                expected_len = int(cl)
                            except ValueError:
                                expected_len = None
                    pipe = _start_extract_pipeline(effective_comp, target_dir)

                skip = sent if (sent > 0 and resp.status == 200) else 0
                assert pipe.decomp.stdin is not None
                pipe_broken = False
                while True:
                    chunk = resp.read(STREAM_CHUNK)
                    if not chunk:
                        break
                    if skip > 0:
                        if len(chunk) <= skip:
                            skip -= len(chunk)
                            continue
                        chunk = chunk[skip:]
                        skip = 0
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
                    time.sleep(0.2 * (2 ** (retries - 1)))
                    continue
                raise
            except (TimeoutError, OSError, http.client.HTTPException) as e:
                if retries < max_retries:
                    retries += 1
                    time.sleep(0.2 * (2 ** (retries - 1)))
                    continue
                raise RuntimeError(f"GET {label} stalled/failed after {retries} retries: {e}") from e
            finally:
                if resp is not None:
                    try:
                        resp.close()
                    except Exception:
                        pass
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
    finally:
        _kill_pipeline(pipe)


def _fetch_url_range(
    url: str,
    start: int,
    end: int,
    *,
    connect_timeout: float,
    read_timeout: float,
    total_size: int,
    cancel_event: threading.Event | None = None,
    expected_etag: str = "",
) -> tuple[bytes, int, bool, str]:
    """Fetch byte range [start, end] from presigned URL. Returns `(data, retries, is_full_body, etag)`."""
    scheme, host, port, _netloc, target = _url_parts(url)
    expected = end - start + 1
    last_err: Exception | None = None
    stale_retried = False
    retries = 0

    while True:
        if cancel_event is not None and cancel_event.is_set():
            raise RuntimeError(f"range {start}-{end} cancelled")
        reused = False
        try:
            conn, reused = _HTTP_POOL.acquire(scheme, host, port, min(connect_timeout, read_timeout))
            conn.request("GET", target, headers={"Range": f"bytes={start}-{end}"})
            if conn.sock is not None:
                try:
                    conn.sock.settimeout(read_timeout)
                except OSError:
                    pass
            resp = conn.getresponse()
            if resp.status == 200:
                if start > 0 or total_size <= 0 or total_size > expected:
                    _HTTP_POOL.drop(scheme, host, port)
                    raise _RangeNotSupportedError(f"range {start}-{end} returned HTTP 200 (Range ignored)")
            elif resp.status == 206:
                cr = (resp.getheader("Content-Range") or "").strip()
                m = CONTENT_RANGE_RE.match(cr)
                if not m:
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
                    retries += 1
                    backoff = 0.2 * (2 ** (retries - 1))
                    if cancel_event is not None:
                        if cancel_event.wait(backoff):
                            raise RuntimeError(f"range {start}-{end} cancelled")
                    else:
                        time.sleep(backoff)
                    continue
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
                chunk = resp.read(min(STREAM_CHUNK, expected - len(buf) + 1))
                if not chunk:
                    break
                if len(buf) + len(chunk) > expected:
                    _HTTP_POOL.drop(scheme, host, port)
                    raise RuntimeError(f"oversized range {start}-{end}: > {expected}")
                buf.extend(chunk)
            if resp.will_close:
                _HTTP_POOL.drop(scheme, host, port)
            data = bytes(buf)

            if resp.status == 200 and start == 0 and total_size > 0 and len(data) == total_size:
                return data, retries, True, resp_etag
            if len(data) != expected:
                raise TimeoutError(f"short range {start}-{end}: got {len(data)} bytes, expected {expected}")
            return data, retries, False, resp_etag
        except HttpStatusError:
            raise
        except (http.client.RemoteDisconnected, http.client.BadStatusLine, BrokenPipeError, ConnectionResetError) as e:
            _HTTP_POOL.drop(scheme, host, port)
            if reused and not stale_retried:
                stale_retried = True
                last_err = e
                continue
            last_err = e
            if retries < 3 and (cancel_event is None or not cancel_event.is_set()):
                retries += 1
                backoff = 0.2 * (2 ** (retries - 1))
                if cancel_event is not None:
                    if cancel_event.wait(backoff):
                        break
                else:
                    time.sleep(backoff)
                continue
            break
        except (TimeoutError, OSError, http.client.HTTPException) as e:
            _HTTP_POOL.drop(scheme, host, port)
            last_err = e
            if retries < 3 and (cancel_event is None or not cancel_event.is_set()):
                retries += 1
                backoff = 0.2 * (2 ** (retries - 1))
                if cancel_event is not None:
                    if cancel_event.wait(backoff):
                        break
                else:
                    time.sleep(backoff)
                continue
            break
    raise RuntimeError(f"range {start}-{end} failed after retries: {last_err}")


def _restore_url_ranged(
    url: str,
    size_bytes: int,
    compression: str,
    target_dir: str,
    *,
    chunk_bytes: int,
    workers: int,
    connect_timeout: float,
    read_timeout: float,
    label: str,
) -> tuple[int, int, int, int, int]:
    """Download `url` via parallel Range requests and extract. Returns `(bytes, chunks, retries, ttfb_ms, dl_ms)`.

    Launches chunks 0..window concurrently from startup so chunk 0 overlaps with subsequent chunks.
    """
    t0 = time.monotonic()
    ranges = [
        (start, min(start + chunk_bytes - 1, size_bytes - 1))
        for start in range(0, size_bytes, chunk_bytes)
    ]
    pipe: _ExtractPipeline | None = None
    total_retries = 0
    max_workers = max(1, min(workers, len(ranges)))
    window = max(max_workers + 2, 2)
    cancel_event = threading.Event()

    try:
        with ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="s3-range") as pool:
            futures: dict[int, Future[tuple[bytes, int, bool, str]]] = {}
            next_submit = 0
            try:
                while next_submit < len(ranges) and len(futures) < window:
                    s, e = ranges[next_submit]
                    futures[next_submit] = pool.submit(
                        _fetch_url_range,
                        url,
                        s,
                        e,
                        connect_timeout=connect_timeout,
                        read_timeout=read_timeout,
                        total_size=size_bytes,
                        cancel_event=cancel_event,
                    )
                    next_submit += 1

                # Wait for chunk 0 first so TTFB is accurate and early errors don't touch target_dir.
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

                while next_submit < len(ranges) and len(futures) < window:
                    s, e = ranges[next_submit]
                    futures[next_submit] = pool.submit(
                        _fetch_url_range,
                        url,
                        s,
                        e,
                        connect_timeout=connect_timeout,
                        read_timeout=read_timeout,
                        total_size=size_bytes,
                        cancel_event=cancel_event,
                        expected_etag=etag0,
                    )
                    next_submit += 1

                for idx in range(1, len(ranges)):
                    chunk_data, r_cnt, _, chunk_etag = futures.pop(idx).result()
                    total_retries += r_cnt
                    if etag0 and chunk_etag and chunk_etag != etag0:
                        raise RuntimeError("origin ETag changed across ranges")
                    while next_submit < len(ranges) and len(futures) < window:
                        s, e = ranges[next_submit]
                        futures[next_submit] = pool.submit(
                            _fetch_url_range,
                            url,
                            s,
                            e,
                            connect_timeout=connect_timeout,
                            read_timeout=read_timeout,
                            total_size=size_bytes,
                            cancel_event=cancel_event,
                            expected_etag=etag0,
                        )
                        next_submit += 1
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
    try:
        scheme, host, port, _netloc, target = _url_parts(warm_url)
        body = json.dumps({"url": s3_url}).encode("utf-8")
        conn = _open_conn(scheme, host, port, 2.0)
        try:
            conn.request(
                "POST",
                target,
                body=body,
                headers={"Content-Type": "application/json", "Content-Length": str(len(body))},
            )
            resp = conn.getresponse()
            resp.read()
        finally:
            conn.close()
    except Exception:
        pass


def _download_url_to_file(
    url: str,
    dest_path: str,
    *,
    headers: dict[str, str] | None = None,
    connect_timeout: float = DEFAULT_CONNECT_TIMEOUT,
    read_timeout: float = DEFAULT_READ_TIMEOUT,
    max_retries: int = 2,
    label: str = "download",
) -> int:
    scheme, host, port, _netloc, target = _url_parts(url)
    last_err: Exception | None = None
    for attempt in range(max_retries + 1):
        conn: http.client.HTTPConnection | None = None
        try:
            conn = _open_conn(scheme, host, port, min(connect_timeout, read_timeout))
            conn.request("GET", target, headers=dict(headers or {}))
            if conn.sock is not None:
                try:
                    conn.sock.settimeout(read_timeout)
                except OSError:
                    pass
            resp = conn.getresponse()
            if resp.status != 200:
                err_body = resp.read(512).decode("utf-8", errors="replace")
                raise HttpStatusError(resp.status, f"GET {label} returned HTTP {resp.status}: {err_body}")
            cl_hdr = resp.getheader("Content-Length")
            expected = int(cl_hdr) if cl_hdr and cl_hdr.isdigit() else None
            total = 0
            with open(dest_path, "wb") as out:
                while True:
                    chunk = resp.read(STREAM_CHUNK)
                    if not chunk:
                        break
                    out.write(chunk)
                    total += len(chunk)
            if expected is not None and total != expected:
                raise RuntimeError(f"GET {label} short read ({total} != {expected})")
            return total
        except HttpStatusError as e:
            if e.status < 500 and e.status != 429:
                raise
            last_err = e
        except Exception as e:
            last_err = e
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
        if attempt < max_retries:
            time.sleep(min(2.0, 0.2 * (2**attempt)))
    raise RuntimeError(f"GET {label} failed: {last_err}")


def _restore_one(
    base_url: str,
    token: str,
    part: str,
    compression: str,
    target_dir: str,
    owned_dir: str,
    *,
    range_threshold: int = DEFAULT_RANGE_THRESHOLD,
    range_chunk: int = DEFAULT_RANGE_CHUNK,
    range_workers: int = DEFAULT_RANGE_WORKERS,
    read_timeout: float = DEFAULT_READ_TIMEOUT,
    proxy_only: bool = False,
    part_fmt: str = "tar",
    toc_hint_bytes: int = 0,
) -> None:
    os.makedirs(target_dir, exist_ok=True)
    t_total = time.monotonic()
    s3_url: str | None = None
    size_bytes = 0
    cache_url: str | None = None
    cache_warm_url: str | None = None
    pull_through_url: str | None = None
    cache_missed = False
    eff_comp = compression
    eff_fmt = part_fmt or "tar"
    eff_toc = int(toc_hint_bytes or 0)

    if not proxy_only:
        try:
            status, info = _sidecar_json("GET", base_url, f"/presign/restore?part={part}", token, timeout=15.0)
            if status == 200 and isinstance(info.get("url"), str):
                s3_url = str(info["url"])
                eff_comp = str(info.get("compression") or compression or "zstd")
                size_bytes = int(info.get("sizeBytes") or 0)
                if isinstance(info.get("format"), str) and info["format"].strip():
                    eff_fmt = str(info["format"]).strip()
                elif str(info.get("key") or "").endswith(".sbximg") or s3_url.split("?", 1)[0].endswith(".sbximg"):
                    eff_fmt = "sbximg"
                if info.get("tocSizeBytes"):
                    eff_toc = int(info["tocSizeBytes"])
                if isinstance(info.get("cacheUrl"), str):
                    cache_url = str(info["cacheUrl"])
                if isinstance(info.get("cacheWarmUrl"), str):
                    cache_warm_url = str(info["cacheWarmUrl"])
                if isinstance(info.get("pullThroughUrl"), str):
                    pull_through_url = str(info["pullThroughUrl"])
            elif status == 404:
                err_msg = str(info.get("error") or "")
                if err_msg and err_msg != "not found":
                    raise RuntimeError(f"GET /presign/restore?part={part} returned HTTP 404: {err_msg}")
                # Older sidecar without /presign/restore: fall through to proxy.
            elif status != 404:
                raise RuntimeError(f"GET /presign/restore?part={part} returned HTTP {status}: {info}")
        except RuntimeError:
            raise
        except Exception:
            s3_url = None

    if eff_fmt == "sbximg":
        unpack_dest = os.path.join(target_dir, "upper") if part == "base" else target_dir
        primary = pull_through_url or cache_url or s3_url or ""
        fallback = s3_url if (s3_url and s3_url != primary) else ""
        if primary:
            try:
                unpack_sbximg_source(
                    primary,
                    unpack_dest,
                    fallback_url=fallback,
                    toc_hint_bytes=eff_toc,
                    workers=range_workers,
                    timeout=read_timeout,
                )
                total_ms = int((time.monotonic() - t_total) * 1000)
                _timing(
                    phase="restore_part",
                    part=part,
                    mode="sbximg_unpack",
                    comp=eff_comp,
                    bytes=size_bytes,
                    chunks=1,
                    retries=0,
                    total_ms=total_ms,
                )
                return
            except Exception:
                _clean_owned_dir(owned_dir)
        proxy_target = f"{base_url.rstrip('/')}/restore?part={part}"
        tmp_fd, tmp_path = tempfile.mkstemp(prefix=f"sbx-restore-{part}-", suffix=".sbximg")
        os.close(tmp_fd)
        try:
            dl_bytes = _download_url_to_file(
                proxy_target,
                tmp_path,
                headers={"X-Sbx-Snapshot-Token": token},
                connect_timeout=DEFAULT_CONNECT_TIMEOUT,
                read_timeout=read_timeout,
                label=f"proxy:{part}",
            )
            os.makedirs(unpack_dest, exist_ok=True)
            _load_sbximg().unpack_file(tmp_path, unpack_dest)
            total_ms = int((time.monotonic() - t_total) * 1000)
            _timing(
                phase="restore_part",
                part=part,
                mode="proxy_sbximg",
                comp=eff_comp,
                bytes=dl_bytes or size_bytes,
                chunks=1,
                retries=0,
                total_ms=total_ms,
            )
            return
        except Exception:
            _clean_owned_dir(owned_dir)
            raise
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    # Step A: Try node-local blob cache first.
    if cache_url:
        try:
            b_cnt, r_cnt, ttfb_ms, dl_ms = _stream_url_to_tar(
                cache_url,
                eff_comp,
                target_dir,
                connect_timeout=2.0,
                read_timeout=read_timeout,
                max_retries=0,
                label=f"cache:{part}",
            )
            total_ms = int((time.monotonic() - t_total) * 1000)
            extract_ms = max(0, total_ms - dl_ms)
            _timing(
                phase="restore_part",
                part=part,
                mode="cache",
                comp=eff_comp,
                bytes=b_cnt,
                chunks=1,
                retries=r_cnt,
                s3_ttfb_ms=ttfb_ms,
                download_ms=dl_ms,
                extract_ms=extract_ms,
                total_ms=total_ms,
            )
            return
        except HttpStatusError as e:
            if e.status == 404:
                cache_missed = True
            else:
                _clean_owned_dir(owned_dir)
        except Exception:
            _clean_owned_dir(owned_dir)

    # Step B: Direct presigned S3 (ranged when large, single GET otherwise).
    if s3_url:
        warm_thread: threading.Thread | None = None
        if cache_missed and cache_warm_url:
            warm_thread = threading.Thread(target=_trigger_cache_warm, args=(cache_warm_url, s3_url), daemon=True)
            warm_thread.start()
        t_dl_start = time.monotonic()
        try:
            if size_bytes > range_threshold and range_chunk > 0:
                b_cnt, c_cnt, r_cnt, ttfb_ms, dl_ms = _restore_url_ranged(
                    s3_url,
                    size_bytes,
                    eff_comp,
                    target_dir,
                    chunk_bytes=range_chunk,
                    workers=range_workers,
                    connect_timeout=DEFAULT_CONNECT_TIMEOUT,
                    read_timeout=read_timeout,
                    label=f"s3:{part}",
                )
                mode = "presigned_range"
            else:
                b_cnt, r_cnt, ttfb_ms, dl_ms = _stream_url_to_tar(
                    s3_url,
                    eff_comp,
                    target_dir,
                    connect_timeout=DEFAULT_CONNECT_TIMEOUT,
                    read_timeout=read_timeout,
                    max_retries=3,
                    label=f"s3:{part}",
                )
                c_cnt = 1
                mode = "presigned_single"

            after_extract_ms = int((time.monotonic() - t_dl_start) * 1000)
            extract_ms = max(0, after_extract_ms - dl_ms)
            total_ms = int((time.monotonic() - t_total) * 1000)
            _timing(
                phase="restore_part",
                part=part,
                mode=mode,
                comp=eff_comp,
                bytes=b_cnt,
                chunks=c_cnt,
                retries=r_cnt,
                s3_ttfb_ms=ttfb_ms,
                download_ms=dl_ms,
                extract_ms=extract_ms,
                total_ms=total_ms,
            )
            return
        except HttpStatusError as e:
            _clean_owned_dir(owned_dir)
            if e.status == 404:
                raise RuntimeError(f"S3 restore ({part}) returned HTTP 404") from e
        except Exception:
            _clean_owned_dir(owned_dir)
        finally:
            if warm_thread is not None:
                warm_thread.join(timeout=1.5)

    # Step C: Proxy fallback via snapshot sidecar.
    t_proxy = time.monotonic()
    proxy_target = f"{base_url.rstrip('/')}/restore?part={part}"
    b_cnt, r_cnt, ttfb_ms, dl_ms = _stream_url_to_tar(
        proxy_target,
        compression,
        target_dir,
        headers={"X-Sbx-Snapshot-Token": token},
        connect_timeout=DEFAULT_CONNECT_TIMEOUT,
        read_timeout=read_timeout,
        max_retries=2,
        label=f"proxy:{part}",
    )
    after_extract_ms = int((time.monotonic() - t_proxy) * 1000)
    extract_ms = max(0, after_extract_ms - dl_ms)
    total_ms = int((time.monotonic() - t_total) * 1000)
    _timing(
        phase="restore_part",
        part=part,
        mode="proxy",
        comp=compression,
        bytes=b_cnt,
        chunks=1,
        retries=r_cnt,
        s3_ttfb_ms=ttfb_ms,
        download_ms=dl_ms,
        extract_ms=extract_ms,
        total_ms=total_ms,
    )


def _move_dir_contents(src_dir: str, dst_dir: str) -> None:
    """Move entries from src_dir into dst_dir (works even when dst_dir is a btrfs subvolume)."""
    os.makedirs(dst_dir, exist_ok=True)
    with os.scandir(src_dir) as it:
        for entry in it:
            shutil.move(entry.path, os.path.join(dst_dir, entry.name))
    try:
        os.rmdir(src_dir)
    except OSError:
        pass


def restore_layers(
    url: str,
    token_file: str,
    disk: str,
    restore_json_path: str,
    workers: int = 3,
    *,
    upper_parent: str = "",
    skip_parts: set[str] | None = None,
    range_threshold: int = DEFAULT_RANGE_THRESHOLD,
    range_chunk: int = DEFAULT_RANGE_CHUNK,
    range_workers: int = DEFAULT_RANGE_WORKERS,
    read_timeout: float = DEFAULT_READ_TIMEOUT,
    proxy_only: bool = False,
) -> None:
    with open(token_file, encoding="utf-8") as f:
        token = f.read().strip()
    with open(restore_json_path, encoding="utf-8") as f:
        spec = json.load(f)

    eff_upper_parent = _resolve_upper_parent(disk, upper_parent)
    eff_upper_dir = os.path.join(eff_upper_parent, "upper")
    skip = skip_parts or set()

    base_spec = spec.get("base")
    delta_spec = spec.get("delta")
    docker_spec = spec.get("docker")
    os.makedirs(eff_upper_dir, exist_ok=True)
    os.makedirs(os.path.join(disk, "docker"), exist_ok=True)

    tasks: list[tuple[str, str, str, str, str, int]] = []
    has_base = isinstance(base_spec, dict) and bool(base_spec.get("compression")) and "base" not in skip
    if has_base:
        base_dir = os.path.join(disk, "base")
        os.makedirs(base_dir, exist_ok=True)
        tasks.append((
            "base",
            str(base_spec["compression"]),
            base_dir,
            base_dir,
            str(base_spec.get("format") or "tar"),
            int(base_spec.get("tocSizeBytes") or 0),
        ))
    if isinstance(delta_spec, dict) and delta_spec.get("compression") and "delta" not in skip:
        tasks.append((
            "delta",
            str(delta_spec["compression"]),
            eff_upper_parent,
            eff_upper_dir,
            str(delta_spec.get("format") or "tar"),
            int(delta_spec.get("tocSizeBytes") or 0),
        ))
    if isinstance(docker_spec, dict) and docker_spec.get("compression") and "docker" not in skip:
        tasks.append((
            "docker",
            str(docker_spec["compression"]),
            disk,
            os.path.join(disk, "docker"),
            str(docker_spec.get("format") or "tar"),
            int(docker_spec.get("tocSizeBytes") or 0),
        ))

    if tasks:
        max_workers = max(1, min(workers, len(tasks)))
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futs = [
                pool.submit(
                    _restore_one,
                    url,
                    token,
                    part,
                    comp,
                    target,
                    owned,
                    range_threshold=range_threshold,
                    range_chunk=range_chunk,
                    range_workers=range_workers,
                    read_timeout=read_timeout,
                    proxy_only=proxy_only,
                    part_fmt=pfmt,
                    toc_hint_bytes=ptoc,
                )
                for part, comp, target, owned, pfmt, ptoc in tasks
            ]
            for fut in as_completed(futs):
                fut.result()

    if has_base:
        os.makedirs(os.path.join(disk, "base", "upper"), exist_ok=True)
        # Backwards compatibility for v1 snapshots that archived upper/ and docker/ in one blob.
        if not docker_spec and "docker" not in skip:
            legacy_docker = os.path.join(disk, "base", "docker")
            dest_docker = os.path.join(disk, "docker")
            if os.path.isdir(legacy_docker):
                dest_empty = not os.path.exists(dest_docker) or (os.path.isdir(dest_docker) and not os.listdir(dest_docker))
                if dest_empty:
                    _move_dir_contents(legacy_docker, dest_docker)


def _build_pull_through_url(
    cache_url: str,
    s3_url: str,
    cache_warm_url: str = "",
    peer_url: str = "",
    peer_exp: str = "",
    peer_sig: str = "",
) -> str:
    """Append signed pull-through `origin` (and optional `peer` + `peer_exp`/`peer_sig`) params to `cache_url`."""
    if not cache_url or (not s3_url and not peer_url):
        return ""
    sep = "&" if "?" in cache_url else "?"
    params: list[tuple[str, str]] = []
    if s3_url:
        params.append(("origin", s3_url))
        if cache_warm_url:
            qs = urllib.parse.parse_qs(urllib.parse.urlsplit(cache_warm_url).query, keep_blank_values=True)
            w_exp = (qs.get("exp") or [""])[0]
            w_sig = (qs.get("sig") or [""])[0]
            if w_exp and w_sig:
                params.append(("origin_exp", w_exp))
                params.append(("origin_sig", w_sig))
    if peer_url:
        params.append(("peer", peer_url))
        if peer_exp:
            params.append(("peer_exp", peer_exp))
        if peer_sig:
            params.append(("peer_sig", peer_sig))
    return f"{cache_url}{sep}{urllib.parse.urlencode(params)}"


def _open_or_mkdir_nofollow(parent_fd: int, name: str, mode: int = 0o755) -> int:
    if not name or name in (".", "..") or "/" in name or "\x00" in name:
        raise ValueError(f"unsafe path component: {name!r}")
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        return os.open(name, flags, dir_fd=parent_fd)
    except FileNotFoundError:
        try:
            os.mkdir(name, mode & 0o777, dir_fd=parent_fd)
        except FileExistsError:
            pass
        return os.open(name, flags, dir_fd=parent_fd)


def _copy_file_to_dirfd(src_path: str, src_st: os.stat_result, dst_fd: int, name: str) -> None:
    tmp_name = f".sbx-tmp-{uuid.uuid4().hex}"
    mode = stat.S_IMODE(src_st.st_mode)
    out_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    src_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    out_fd = os.open(tmp_name, out_flags, mode, dir_fd=dst_fd)
    try:
        src_fd = os.open(src_path, src_flags)
        try:
            total = src_st.st_size
            copied = 0
            if hasattr(os, "copy_file_range") and total > 0:
                while copied < total:
                    try:
                        n = os.copy_file_range(src_fd, out_fd, min(4 * 1024 * 1024, total - copied))
                    except OSError as e:
                        if copied == 0 and e.errno in (errno.EXDEV, errno.ENOSYS, errno.EINVAL, errno.EOPNOTSUPP):
                            break
                        raise
                    if n <= 0:
                        break
                    copied += n
            if copied < total:
                while True:
                    chunk = os.read(src_fd, STREAM_CHUNK)
                    if not chunk:
                        break
                    view = memoryview(chunk)
                    pos = 0
                    while pos < len(view):
                        w = os.write(out_fd, view[pos:])
                        if w <= 0:
                            raise OSError("short write during merge copy")
                        pos += w
        finally:
            os.close(src_fd)
        os.fchmod(out_fd, mode)
        try:
            os.fchown(out_fd, src_st.st_uid, src_st.st_gid)
        except OSError:
            pass
        try:
            os.utime(out_fd, ns=(src_st.st_atime_ns, src_st.st_mtime_ns))
        except OSError:
            pass
        os.close(out_fd)
        out_fd = -1
        os.replace(tmp_name, name, src_dir_fd=dst_fd, dst_dir_fd=dst_fd)
    except BaseException:
        if out_fd >= 0:
            try:
                os.close(out_fd)
            except OSError:
                pass
        try:
            os.unlink(tmp_name, dir_fd=dst_fd)
        except OSError:
            pass
        raise


def _merge_dirfd_recursive(src_dir: str, dst_fd: int) -> None:
    with os.scandir(src_dir) as it:
        entries = sorted(it, key=lambda e: e.name)
    for entry in entries:
        if entry.name in (".", ".."):
            continue
        st = entry.stat(follow_symlinks=False)
        if stat.S_ISLNK(st.st_mode):
            target_link = os.readlink(entry.path)
            tmp_sym = f".sbx-sym-{uuid.uuid4().hex}"
            os.symlink(target_link, tmp_sym, dir_fd=dst_fd)
            try:
                try:
                    os.chown(tmp_sym, st.st_uid, st.st_gid, dir_fd=dst_fd, follow_symlinks=False)
                except OSError:
                    pass
                os.replace(tmp_sym, entry.name, src_dir_fd=dst_fd, dst_dir_fd=dst_fd)
            except BaseException:
                try:
                    os.unlink(tmp_sym, dir_fd=dst_fd)
                except OSError:
                    pass
                raise
        elif stat.S_ISDIR(st.st_mode):
            sub_fd = _open_or_mkdir_nofollow(dst_fd, entry.name, stat.S_IMODE(st.st_mode) or 0o755)
            try:
                _merge_dirfd_recursive(entry.path, sub_fd)
                try:
                    os.fchmod(sub_fd, stat.S_IMODE(st.st_mode))
                    os.fchown(sub_fd, st.st_uid, st.st_gid)
                except OSError:
                    pass
            finally:
                os.close(sub_fd)
        elif stat.S_ISREG(st.st_mode):
            _copy_file_to_dirfd(entry.path, st, dst_fd, entry.name)


def merge_staged_into_root(stage_dir: str, root_dir: str, raw_target: str = "/") -> None:
    """Safely merge staged overlay tree into `root_dir/raw_target` via dir_fd with O_NOFOLLOW | O_DIRECTORY."""
    root_real = os.path.realpath(root_dir)
    clean = (raw_target or "").strip()
    if clean in ("/", "."):
        clean = ""
    segs: list[str] = []
    if clean:
        for seg in clean.lstrip("/").split("/"):
            if not seg or seg == ".":
                continue
            if seg == ".." or "\x00" in seg:
                raise ValueError(f"targetDir escapes root: {raw_target}")
            segs.append(seg)
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    cur_fd = os.open(root_real, dir_flags)
    try:
        for seg in segs:
            nxt_fd = _open_or_mkdir_nofollow(cur_fd, seg, 0o755)
            os.close(cur_fd)
            cur_fd = nxt_fd
        _merge_dirfd_recursive(stage_dir, cur_fd)
    finally:
        os.close(cur_fd)


def _resolve_target_dir(base_dir: str, raw_target: str) -> str:
    """Safely resolve a layer targetDir inside `base_dir` (preventing traversal & symlink escape)."""
    base_real = os.path.realpath(base_dir)
    clean = (raw_target or "").strip()
    if not clean or clean in ("/", "."):
        return base_real
    rel = clean.lstrip("/")
    joined_abs = os.path.abspath(os.path.join(base_real, rel))
    if joined_abs != base_real and not joined_abs.startswith(base_real + os.sep):
        raise ValueError(f"targetDir escapes root: {raw_target}")
    joined_real = os.path.realpath(joined_abs)
    if joined_real != base_real and not joined_real.startswith(base_real + os.sep):
        raise ValueError(f"targetDir escapes root via symlink: {raw_target}")
    return joined_real


def restore_direct_url(
    s3_url: str,
    compression: str,
    target_dir: str,
    *,
    part: str = "base",
    owned_dir: str = "",
    size_bytes: int = 0,
    cache_warm_url: str = "",
    range_threshold: int = DEFAULT_RANGE_THRESHOLD,
    range_chunk: int = DEFAULT_RANGE_CHUNK,
    range_workers: int = DEFAULT_RANGE_WORKERS,
    read_timeout: float = DEFAULT_READ_TIMEOUT,
) -> None:
    """Restore a single archive directly from a presigned S3 URL (zero snapshot sidecar)."""
    os.makedirs(target_dir, exist_ok=True)
    warm_thread: threading.Thread | None = None
    if cache_warm_url:
        warm_thread = threading.Thread(target=_trigger_cache_warm, args=(cache_warm_url, s3_url), daemon=True)
        warm_thread.start()

    t_total = time.monotonic()
    try:
        if size_bytes > range_threshold and range_chunk > 0:
            try:
                b_cnt, c_cnt, r_cnt, ttfb_ms, dl_ms = _restore_url_ranged(
                    s3_url,
                    size_bytes,
                    compression,
                    target_dir,
                    chunk_bytes=range_chunk,
                    workers=range_workers,
                    connect_timeout=DEFAULT_CONNECT_TIMEOUT,
                    read_timeout=read_timeout,
                    label=f"s3:{part}",
                )
                mode = "direct_range"
            except _RangeNotSupportedError:
                if owned_dir:
                    _clean_owned_dir(owned_dir)
                b_cnt, r_cnt, ttfb_ms, dl_ms = _stream_url_to_tar(
                    s3_url,
                    compression,
                    target_dir,
                    connect_timeout=DEFAULT_CONNECT_TIMEOUT,
                    read_timeout=read_timeout,
                    max_retries=3,
                    label=f"s3:{part}",
                )
                c_cnt = 1
                mode = "direct_single"
        else:
            b_cnt, r_cnt, ttfb_ms, dl_ms = _stream_url_to_tar(
                s3_url,
                compression,
                target_dir,
                connect_timeout=DEFAULT_CONNECT_TIMEOUT,
                read_timeout=read_timeout,
                max_retries=3,
                label=f"s3:{part}",
            )
            c_cnt = 1
            mode = "direct_single"

        total_ms = int((time.monotonic() - t_total) * 1000)
        extract_ms = max(0, total_ms - dl_ms)
        _timing(
            phase="restore_part",
            part=part,
            mode=mode,
            comp=compression,
            bytes=b_cnt,
            chunks=c_cnt,
            retries=r_cnt,
            s3_ttfb_ms=ttfb_ms,
            download_ms=dl_ms,
            extract_ms=extract_ms,
            total_ms=total_ms,
        )
    except Exception:
        if owned_dir:
            _clean_owned_dir(owned_dir)
        raise
    finally:
        if warm_thread is not None:
            warm_thread.join(timeout=1.5)


def _normalize_direct_layers(
    spec: dict,
    disk: str,
    root: str | None,
    *,
    upper_parent: str = "",
) -> list[dict[str, object]]:
    """Normalize legacy `{base, delta, docker}` and generalized `layers: [...]` into a deduped list."""
    out: list[dict[str, object]] = []
    seen_names: set[str] = set()
    pull_through = bool(spec.get("pullThrough", False))
    disk_real = os.path.realpath(disk)
    eff_upper_parent = _resolve_upper_parent(disk, upper_parent)
    eff_upper_dir = os.path.join(eff_upper_parent, "upper")

    raw_layers = spec.get("layers")
    if raw_layers is not None:
        if not isinstance(raw_layers, list):
            raise ValueError("direct-restore layers must be a list")
        for idx, entry in enumerate(raw_layers):
            if not isinstance(entry, dict):
                raise ValueError(f"direct-restore layer[{idx}] must be an object")
            name = str(entry.get("name") or "").strip()
            if not name:
                raise ValueError(f"direct-restore layer[{idx}] missing name")
            if name in seen_names:
                raise ValueError(f"duplicate direct-restore layer name: {name}")
            phase = str(entry.get("phase") or "sync").strip().lower()
            if phase not in ("sync", "async"):
                raise ValueError(f"direct-restore layer {name!r} has invalid phase: {phase!r}")
            comp = str(entry.get("compression") or "zstd").strip()
            cache_url = str(entry.get("cacheUrl") or "")
            s3_url = str(entry.get("s3Url") or "")
            warm_url = str(entry.get("cacheWarmUrl") or "")
            peer_url = str(entry.get("peerUrl") or "")
            peer_exp = str(entry.get("peerExp") or "")
            peer_sig = str(entry.get("peerSig") or "")
            if not cache_url and not s3_url:
                raise ValueError(f"direct-restore layer {name!r} missing cacheUrl and s3Url")
            fmt = str(entry.get("format") or "").strip().lower()
            if fmt not in ("tar", "sbximg"):
                if any(u.split("?", 1)[0].endswith(".sbximg") for u in (cache_url, s3_url) if u):
                    fmt = "sbximg"
                else:
                    fmt = "tar"
            if fmt != "sbximg" and comp not in ("zstd", "gzip"):
                raise ValueError(f"direct-restore layer {name!r} has unsupported compression: {comp!r}")
            raw_target = str(entry.get("targetDir") or "")
            if phase == "async":
                target_dir = _resolve_target_dir(root or disk, raw_target)
                # Never wipe a live mounted root or pre-existing overlay target on retry.
                owned_dir = ""
            else:
                if name == "delta" and raw_target in ("", ".", "/"):
                    target_dir = eff_upper_parent
                elif name not in ("base", "delta", "docker"):
                    target_dir = _resolve_target_dir(eff_upper_dir, raw_target)
                elif raw_target:
                    target_dir = _resolve_target_dir(disk, raw_target)
                elif name == "base":
                    target_dir = os.path.join(disk, "base")
                else:
                    target_dir = disk
                if name not in ("base", "delta", "docker"):
                    owned_dir = ""
                elif os.path.realpath(target_dir) == disk_real and name not in ("delta", "docker"):
                    owned_dir = ""
                elif name == "base":
                    owned_dir = target_dir if os.path.realpath(target_dir) != disk_real else ""
                elif name == "delta":
                    owned_dir = eff_upper_dir
                elif name == "docker":
                    owned_dir = os.path.join(disk, "docker")
                else:
                    owned_dir = target_dir if os.path.realpath(target_dir) != disk_real else ""
            seen_names.add(name)
            out.append(
                {
                    "name": name,
                    "phase": phase,
                    "target_dir": target_dir,
                    "owned_dir": owned_dir,
                    "raw_target": raw_target,
                    "root_dir": root or disk,
                    "disk_dir": disk,
                    "cache_url": cache_url,
                    "s3_url": s3_url,
                    "cache_warm_url": warm_url,
                    "peer_url": peer_url,
                    "peer_exp": peer_exp,
                    "peer_sig": peer_sig,
                    "fallback_cache_url": str(entry.get("fallbackCacheUrl") or ""),
                    "fallback_s3_url": str(entry.get("fallbackS3Url") or ""),
                    "fallback_compression": str(entry.get("fallbackCompression") or "zstd"),
                    "fallback_size_bytes": int(entry.get("fallbackSizeBytes") or 0),
                    "format": fmt,
                    "toc_size_bytes": int(entry.get("tocSizeBytes") or 0),
                    "compression": comp,
                    "size_bytes": int(entry.get("sizeBytes") or 0),
                    "pull_through": bool(entry.get("pullThrough", pull_through or bool(peer_url))),
                }
            )

    for legacy_name in ("base", "delta", "docker"):
        if legacy_name in seen_names:
            continue
        entry = spec.get(legacy_name)
        if not isinstance(entry, dict):
            continue
        cache_url = str(entry.get("cacheUrl") or "")
        s3_url = str(entry.get("s3Url") or "")
        if not cache_url and not s3_url:
            continue
        comp = str(entry.get("compression") or "zstd").strip()
        fmt = str(entry.get("format") or "").strip().lower()
        if fmt not in ("tar", "sbximg"):
            if any(u.split("?", 1)[0].endswith(".sbximg") for u in (cache_url, s3_url) if u):
                fmt = "sbximg"
            else:
                fmt = "tar"
        if legacy_name == "base":
            target_dir = os.path.join(disk, "base")
            owned_dir = target_dir
        elif legacy_name == "delta":
            target_dir = eff_upper_parent
            owned_dir = eff_upper_dir
        else:
            target_dir = disk
            owned_dir = os.path.join(disk, "docker")
        seen_names.add(legacy_name)
        out.append(
            {
                "name": legacy_name,
                "phase": "sync",
                "target_dir": target_dir,
                "owned_dir": owned_dir,
                "cache_url": cache_url,
                "s3_url": s3_url,
                "cache_warm_url": str(entry.get("cacheWarmUrl") or ""),
                "peer_url": str(entry.get("peerUrl") or ""),
                "peer_exp": str(entry.get("peerExp") or ""),
                "peer_sig": str(entry.get("peerSig") or ""),
                "fallback_cache_url": str(entry.get("fallbackCacheUrl") or ""),
                "fallback_s3_url": str(entry.get("fallbackS3Url") or ""),
                "fallback_compression": str(entry.get("fallbackCompression") or "zstd"),
                "fallback_size_bytes": int(entry.get("fallbackSizeBytes") or 0),
                "format": fmt,
                "toc_size_bytes": int(entry.get("tocSizeBytes") or 0),
                "compression": comp,
                "size_bytes": int(entry.get("sizeBytes") or 0),
                "pull_through": bool(entry.get("pullThrough", pull_through or bool(entry.get("peerUrl")))),
            }
        )
    return out


def _load_sbximg():
    import importlib.util

    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sbximg.py")
    spec = importlib.util.spec_from_file_location("sbximg", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"sbximg.py not found next to layer.py ({path})")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def unpack_sbximg_source(
    source: str,
    target_dir: str,
    *,
    fallback_url: str = "",
    toc_hint_bytes: int = 0,
    workers: int = 4,
    timeout: float = 30.0,
) -> dict[str, int]:
    """Unpack an `.sbximg` file or URL (with optional fallback URL) into `target_dir`."""
    mod = _load_sbximg()
    hint = toc_hint_bytes if toc_hint_bytes > 0 else mod.DEFAULT_TOC_HINT_BYTES
    os.makedirs(target_dir, exist_ok=True)
    if os.path.isfile(source):
        return mod.unpack_file(source, target_dir)
    try:
        return mod.unpack_url(source, target_dir, toc_hint_bytes=hint, workers=workers, timeout=timeout)
    except Exception:
        if not fallback_url or fallback_url == source:
            raise
        if os.path.isfile(fallback_url):
            return mod.unpack_file(fallback_url, target_dir)
        return mod.unpack_url(fallback_url, target_dir, toc_hint_bytes=hint, workers=workers, timeout=timeout)


def _restore_direct_layer(
    layer: dict[str, object],
    *,
    range_threshold: int,
    range_chunk: int,
    range_workers: int,
    read_timeout: float,
) -> None:
    name = str(layer["name"])
    comp = str(layer["compression"])
    fmt = str(layer.get("format") or "tar")
    toc_hint = int(layer.get("toc_size_bytes") or 0)
    target_dir = str(layer["target_dir"])
    owned_dir = str(layer["owned_dir"])
    cache_url = str(layer["cache_url"])
    s3_url = str(layer["s3_url"])
    warm_url = str(layer["cache_warm_url"])
    peer_url = str(layer.get("peer_url") or "")
    peer_exp = str(layer.get("peer_exp") or "")
    peer_sig = str(layer.get("peer_sig") or "")
    fb_cache_url = str(layer.get("fallback_cache_url") or "")
    fb_s3_url = str(layer.get("fallback_s3_url") or "")
    fb_comp = str(layer.get("fallback_compression") or "zstd")
    size_bytes = int(layer["size_bytes"])  # type: ignore[arg-type]
    pull_through = bool(layer["pull_through"])
    is_async = str(layer.get("phase") or "sync") == "async"

    stage_dir = ""
    extract_dir = target_dir
    clean_dir = owned_dir
    if is_async:
        disk_dir = str(layer.get("disk_dir") or "")
        stage_parent: str | None = None
        if disk_dir and os.path.isdir(disk_dir) and os.access(disk_dir, os.W_OK):
            stage_parent = os.path.join(disk_dir, ".sbx-stage")
            os.makedirs(stage_parent, mode=0o700, exist_ok=True)
        stage_dir = tempfile.mkdtemp(prefix="sbx-async-stage-", dir=stage_parent)
        os.chmod(stage_dir, 0o700)
        extract_dir = stage_dir
        clean_dir = stage_dir
    else:
        os.makedirs(extract_dir, exist_ok=True)

    if fmt == "sbximg":
        if fb_cache_url or fb_s3_url:
            if stage_dir:
                shutil.rmtree(stage_dir, ignore_errors=True)
            fb_layer = dict(layer)
            fb_layer["format"] = "tar"
            fb_layer["cache_url"] = fb_cache_url
            fb_layer["s3_url"] = fb_s3_url
            fb_layer["cache_warm_url"] = ""
            fb_layer["peer_url"] = ""
            fb_layer["compression"] = fb_comp
            fb_layer["size_bytes"] = int(layer.get("fallback_size_bytes") or 0)
            fb_layer["pull_through"] = False
            _restore_direct_layer(
                fb_layer,
                range_threshold=range_threshold,
                range_chunk=range_chunk,
                range_workers=range_workers,
                read_timeout=read_timeout,
            )
            return
        unpack_dest = extract_dir if is_async else (os.path.join(target_dir, "upper") if name == "base" else target_dir)
        primary = cache_url or s3_url
        if cache_url and pull_through and (s3_url or peer_url):
            primary = _build_pull_through_url(cache_url, s3_url, warm_url, peer_url, peer_exp, peer_sig)
        t0 = time.monotonic()
        try:
            unpack_sbximg_source(
                primary,
                unpack_dest,
                fallback_url=s3_url if primary != s3_url else "",
                toc_hint_bytes=toc_hint,
                workers=range_workers,
                timeout=read_timeout,
            )
            if is_async:
                root_dir = str(layer.get("root_dir") or "")
                raw_target = str(layer.get("raw_target") or "/")
                if not root_dir:
                    raise RuntimeError("async sbximg restore missing root_dir")
                merge_staged_into_root(stage_dir, root_dir, raw_target)
        except Exception:
            if clean_dir:
                _clean_owned_dir(clean_dir)
            raise
        finally:
            if stage_dir:
                shutil.rmtree(stage_dir, ignore_errors=True)
        _timing(
            phase="restore_part",
            part=name,
            mode="sbximg_unpack",
            comp="zstd",
            bytes=size_bytes,
            chunks=1,
            retries=0,
            total_ms=int((time.monotonic() - t0) * 1000),
        )
        return
    t_total = time.monotonic()

    try:
        # Step A: Pull-through or direct blob-cache attempt (no sidecar required).
        tried_pull_through = False
        restored_via_cache = False
        if cache_url:
            fetch_url = cache_url
            mode_label = "cache"
            if pull_through and (s3_url or peer_url):
                fetch_url = _build_pull_through_url(cache_url, s3_url, warm_url, peer_url, peer_exp, peer_sig)
                mode_label = "pull_through"
                tried_pull_through = True
            step_read_timeout = max(read_timeout, 180.0) if mode_label == "pull_through" else read_timeout
            try:
                b_cnt, r_cnt, ttfb_ms, dl_ms = _stream_url_to_tar(
                    fetch_url,
                    comp,
                    extract_dir,
                    connect_timeout=0.5,
                    read_timeout=step_read_timeout,
                    max_retries=0,
                    label=f"{mode_label}:{name}",
                )
                total_ms = int((time.monotonic() - t_total) * 1000)
                extract_ms = max(0, total_ms - dl_ms)
                _timing(
                    phase="restore_part",
                    part=name,
                    mode=mode_label,
                    comp=comp,
                    bytes=b_cnt,
                    chunks=1,
                    retries=r_cnt,
                    s3_ttfb_ms=ttfb_ms,
                    download_ms=dl_ms,
                    extract_ms=extract_ms,
                    total_ms=total_ms,
                )
                restored_via_cache = True
            except Exception:
                if clean_dir:
                    _clean_owned_dir(clean_dir)

        if not restored_via_cache:
            # Step B: Direct presigned S3 (parallel ranged for large blobs, single stream otherwise).
            if not s3_url:
                raise RuntimeError(f"direct restore ({name}) has no cacheUrl or s3Url")

            restore_direct_url(
                s3_url,
                comp,
                extract_dir,
                part=name,
                owned_dir=clean_dir,
                size_bytes=size_bytes,
                cache_warm_url="" if tried_pull_through else warm_url,
                range_threshold=range_threshold,
                range_chunk=range_chunk,
                range_workers=range_workers,
                read_timeout=read_timeout,
            )

        if is_async:
            merge_staged_into_root(stage_dir, str(layer["root_dir"]), str(layer.get("raw_target") or "/"))
    finally:
        if stage_dir:
            shutil.rmtree(stage_dir, ignore_errors=True)


def restore_direct_manifest(
    disk: str,
    direct_json_path: str,
    *,
    root: str | None = None,
    phase: str = "sync",
    workers: int = 3,
    upper_parent: str = "",
    skip_parts: set[str] | None = None,
    range_threshold: int = DEFAULT_RANGE_THRESHOLD,
    range_chunk: int = DEFAULT_RANGE_CHUNK,
    range_workers: int = DEFAULT_RANGE_WORKERS,
    read_timeout: float = DEFAULT_READ_TIMEOUT,
) -> int:
    """Restore layers from `direct-restore.json` directly (zero snapshot sidecar). Returns count restored."""
    with open(direct_json_path, encoding="utf-8") as f:
        spec = json.load(f)
    if not isinstance(spec, dict):
        raise ValueError("direct-restore.json must be a JSON object")

    skip = skip_parts or set()
    eff_upper_parent = _resolve_upper_parent(disk, upper_parent)
    all_layers = _normalize_direct_layers(spec, disk, root, upper_parent=eff_upper_parent)
    selected = [l for l in all_layers if (phase == "all" or l["phase"] == phase) and str(l["name"]) not in skip]
    if not selected:
        return 0

    if phase in ("sync", "all"):
        os.makedirs(os.path.join(eff_upper_parent, "upper"), exist_ok=True)
        os.makedirs(os.path.join(disk, "docker"), exist_ok=True)

    max_workers = max(1, min(workers, len(selected)))
    with ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="direct-layer") as pool:
        futs = [
            pool.submit(
                _restore_direct_layer,
                layer,
                range_threshold=range_threshold,
                range_chunk=range_chunk,
                range_workers=range_workers,
                read_timeout=read_timeout,
            )
            for layer in selected
        ]
        for fut in as_completed(futs):
            fut.result()

    names = {str(l["name"]) for l in selected}
    if "base" in names and phase in ("sync", "all"):
        os.makedirs(os.path.join(disk, "base", "upper"), exist_ok=True)
        if "docker" not in names and "docker" not in skip:
            legacy_docker = os.path.join(disk, "base", "docker")
            dest_docker = os.path.join(disk, "docker")
            if os.path.isdir(legacy_docker):
                dest_empty = not os.path.exists(dest_docker) or (os.path.isdir(dest_docker) and not os.listdir(dest_docker))
                if dest_empty:
                    _move_dir_contents(legacy_docker, dest_docker)
    return len(selected)


# ---------------------------------------------------------------- parallel upload


def _read_exact_up_to(stream, limit: int) -> bytes:
    chunks: list[bytes] = []
    remaining = limit
    while remaining > 0:
        chunk = stream.read(min(STREAM_CHUNK, remaining))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _put_bytes_with_retry(
    url: str,
    data: bytes,
    content_type: str,
    *,
    connect_timeout: float,
    timeout: float,
    expect_etag: bool,
    max_retries: int = 3,
    extra_headers: dict[str, str] | None = None,
) -> tuple[str, int]:
    scheme, host, port, _netloc, target = _url_parts(url)
    headers = {"Content-Type": content_type, "Content-Length": str(len(data))}
    if extra_headers:
        headers.update({str(k): str(v) for k, v in extra_headers.items()})
    last_err: Exception | None = None
    stale_retried = False
    retries = 0

    while True:
        reused = False
        try:
            conn, reused = _HTTP_POOL.acquire(scheme, host, port, connect_timeout)
            if conn.sock is None:
                conn.timeout = connect_timeout
                conn.connect()
            if conn.sock is not None:
                try:
                    conn.sock.settimeout(timeout)
                except OSError:
                    pass
            conn.request("PUT", target, body=data, headers=headers)
            resp = conn.getresponse()
            body = resp.read()
            if resp.will_close:
                _HTTP_POOL.drop(scheme, host, port)
            if resp.status not in (200, 201):
                if resp.status in (500, 502, 503, 504) and retries < max_retries:
                    retries += 1
                    time.sleep(0.2 * (2 ** (retries - 1)))
                    continue
                raise HttpStatusError(resp.status, f"PUT {target.split('?', 1)[0]} HTTP {resp.status}: {body.decode(errors='replace')[:250]}")
            etag = (resp.getheader("ETag") or resp.getheader("etag") or "").strip()
            if expect_etag and not etag:
                raise RuntimeError("S3 UploadPart missing ETag")
            return etag, retries
        except HttpStatusError:
            raise
        except (http.client.RemoteDisconnected, http.client.BadStatusLine, BrokenPipeError, ConnectionResetError) as e:
            _HTTP_POOL.drop(scheme, host, port)
            if reused and not stale_retried:
                stale_retried = True
                last_err = e
                continue
            last_err = e
            if retries < max_retries:
                retries += 1
                time.sleep(0.2 * (2 ** (retries - 1)))
                continue
            break
        except (TimeoutError, OSError, http.client.HTTPException) as e:
            _HTTP_POOL.drop(scheme, host, port)
            last_err = e
            if retries < max_retries:
                retries += 1
                time.sleep(0.2 * (2 ** (retries - 1)))
                continue
            break
    raise RuntimeError(f"direct PUT failed after {retries} retries: {last_err}")


def _proxy_upload_stream(
    base_url: str,
    token: str,
    snap_id: str,
    compression: str,
    part: str,
    initial_chunks: list[bytes],
    stdin_stream,
    timeout: float,
    *,
    snap_format: str = "tar",
) -> int:
    parsed = urllib.parse.urlsplit(base_url.rstrip("/"))
    scheme = parsed.scheme or "http"
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if scheme == "https" else 80)
    base_path = parsed.path.rstrip("/")
    fmt_q = f"&format={snap_format}" if snap_format == "sbximg" else ""
    target = f"{base_path}/upload?id={urllib.parse.quote(snap_id)}&compression={compression}&part={part}{fmt_q}"
    total = 0

    conn = _open_conn(scheme, host, port, timeout)
    try:
        conn.putrequest("PUT", target, skip_host=True)
        conn.putheader("Host", parsed.netloc or host)
        conn.putheader("X-Sbx-Snapshot-Token", token)
        conn.putheader("Transfer-Encoding", "chunked")
        conn.endheaders()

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
            while True:
                chunk = stdin_stream.read(STREAM_CHUNK)
                if not chunk:
                    break
                send_chunk(chunk)
        conn.send(b"0\r\n\r\n")
        resp = conn.getresponse()
        body = resp.read()
        if resp.status >= 300:
            raise RuntimeError(f"PUT /upload returned HTTP {resp.status}: {body.decode(errors='replace')[:250]}")
        return total
    finally:
        conn.close()


def _abort_part_best_effort(base_url: str, token: str, snap_id: str, part: str) -> None:
    try:
        _sidecar_json("POST", base_url, f"/abort?id={urllib.parse.quote(snap_id)}&part={part}", token, timeout=10.0)
    except Exception:
        pass


LOCAL_WRITE_THROUGH_RETRY_EXIT = 75


class _LocalConnectError(RuntimeError):
    pass


class _LocalRetryableUploadError(RuntimeError):
    pass


def _put_stream_chunked(
    url: str,
    content_type: str,
    initial_chunks: list[bytes],
    stdin_stream,
    *,
    connect_timeout: float = 1.0,
    timeout: float = 60.0,
) -> int:
    scheme, host, port, netloc, target = _url_parts(url)
    total = 0
    conn = _open_conn(scheme, host, port, connect_timeout)
    try:
        try:
            conn.connect()
        except Exception as e:
            raise _LocalConnectError(f"local cache connect failed: {e}") from e
        if conn.sock is not None:
            try:
                conn.sock.settimeout(timeout)
            except OSError:
                pass
        conn.putrequest("PUT", target, skip_host=True)
        conn.putheader("Host", netloc)
        conn.putheader("Content-Type", content_type)
        conn.putheader("Transfer-Encoding", "chunked")
        conn.endheaders()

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
            while True:
                chunk = stdin_stream.read(STREAM_CHUNK)
                if not chunk:
                    break
                send_chunk(chunk)
        conn.send(b"0\r\n\r\n")
        resp = conn.getresponse()
        body = resp.read()
        if resp.status not in (200, 201):
            raise HttpStatusError(resp.status, f"PUT {target.split('?', 1)[0]} HTTP {resp.status}: {body.decode(errors='replace')[:250]}")
        return total
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _record_local_key(local_keys_file: str, key: str) -> None:
    if not local_keys_file or not key:
        return
    with open(local_keys_file, "a", encoding="utf-8") as f:
        f.write(f"{key}\n")


def _read_toc_size_from_meta(meta_path: str) -> int | None:
    if not meta_path or not os.path.isfile(meta_path):
        return None
    try:
        with open(meta_path, encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            return None
        val = data.get("tocFetchHintBytes") or data.get("tocCompBytes")
        if isinstance(val, int) and not isinstance(val, bool) and val > 0:
            return val
    except Exception:
        pass
    return None


def upload_stream(
    url: str,
    token_file: str,
    snap_id: str,
    compression: str,
    part: str,
    *,
    snap_format: str = "tar",
    toc_meta_file: str = "",
    part_size_bytes: int = DEFAULT_PART_SIZE,
    workers: int = DEFAULT_UPLOAD_WORKERS,
    timeout: float = 60.0,
    proxy_only: bool = False,
    sync_s3: bool = False,
    local_keys_file: str = "",
    stdin_stream=None,
) -> dict[str, object]:
    with open(token_file, encoding="utf-8") as f:
        token = f.read().strip()
    stream = stdin_stream or sys.stdin.buffer
    t0 = time.monotonic()

    first_chunk = _read_exact_up_to(stream, part_size_bytes + 1)
    if len(first_chunk) == 0:
        raise RuntimeError("empty snapshot upload")

    q_id = urllib.parse.quote(snap_id)
    fmt_q = f"&format={snap_format}" if snap_format == "sbximg" else ""

    # Fast path: write-through directly to node-local NVMe blob-cache (with async S3 flush by daemon).
    if not proxy_only and not sync_s3:
        loc_status, loc = _sidecar_json(
            "POST",
            url,
            f"/presign/upload/local?id={q_id}&compression={compression}&part={part}{fmt_q}",
            token,
            timeout=15.0,
        )
        if loc_status in (403, 409, 410):
            raise RuntimeError(f"POST /presign/upload/local returned HTTP {loc_status}: {loc}")
        if loc_status == 200 and isinstance(loc.get("cachePutUrl"), str) and isinstance(loc.get("key"), str):
            cache_put_url = str(loc["cachePutUrl"])
            data_key = str(loc["key"])
            content_type = str(loc.get("contentType") or ("application/zstd" if compression == "zstd" else "application/gzip"))
            local_ok = False
            local_bytes = 0
            if len(first_chunk) <= part_size_bytes:
                try:
                    _put_bytes_with_retry(
                        cache_put_url,
                        first_chunk,
                        content_type,
                        connect_timeout=1.0,
                        timeout=timeout,
                        expect_etag=False,
                        max_retries=0,
                    )
                    local_bytes = len(first_chunk)
                    local_ok = True
                except Exception as e:
                    print(f"sbx: local blob-cache write-through failed ({e}), falling back to S3", file=sys.stderr, flush=True)
                    _abort_part_best_effort(url, token, snap_id, part)
            else:
                try:
                    local_bytes = _put_stream_chunked(
                        cache_put_url,
                        content_type,
                        [first_chunk],
                        stream,
                        connect_timeout=1.0,
                        timeout=timeout,
                    )
                    local_ok = True
                except _LocalConnectError as e:
                    print(f"sbx: local blob-cache unreachable ({e}), falling back to S3", file=sys.stderr, flush=True)
                    _abort_part_best_effort(url, token, snap_id, part)
                except Exception as e:
                    print(
                        f"sbx: local blob-cache write-through failed after streaming ({e}); requesting sync-s3 retry",
                        file=sys.stderr,
                        flush=True,
                    )
                    _abort_part_best_effort(url, token, snap_id, part)
                    raise _LocalRetryableUploadError(str(e)) from e
            if local_ok:
                fin_body: dict[str, object] = {"sizeBytes": local_bytes, "localFlushed": True, "key": data_key}
                toc_sz = _read_toc_size_from_meta(toc_meta_file)
                if toc_sz:
                    fin_body["tocSizeBytes"] = toc_sz
                fin_status, fin = _sidecar_json(
                    "POST",
                    url,
                    f"/presign/upload/finish?id={q_id}&part={part}",
                    token,
                    body_obj=fin_body,
                    timeout=15.0,
                )
                if fin_status != 200:
                    _abort_part_best_effort(url, token, snap_id, part)
                    raise RuntimeError(f"POST /presign/upload/finish returned HTTP {fin_status}: {fin}")
                _record_local_key(local_keys_file, data_key)
                ms = int((time.monotonic() - t0) * 1000)
                _timing(
                    phase="upload_part",
                    id=snap_id,
                    part=part,
                    mode="local_write_through",
                    comp=compression,
                    bytes=local_bytes,
                    parts=1,
                    retries=0,
                    upload_ms=ms,
                )
                return {"mode": "local-write-through", "key": data_key, "sizeBytes": local_bytes, "parts": 1}

    # Single-PUT fast path (or proxy if <= part_size).
    if len(first_chunk) <= part_size_bytes:
        total_bytes = len(first_chunk)
        if proxy_only:
            _proxy_upload_stream(url, token, snap_id, compression, part, [first_chunk], None, timeout, snap_format=snap_format)
            ms = int((time.monotonic() - t0) * 1000)
            _timing(phase="upload_part", id=snap_id, part=part, mode="proxy", comp=compression, bytes=total_bytes, parts=1, retries=0, upload_ms=ms)
            return {"mode": "proxy", "sizeBytes": total_bytes, "parts": 1}

        status, init = _sidecar_json(
            "POST",
            url,
            f"/presign/upload/init?id={q_id}&compression={compression}&part={part}&mode=single{fmt_q}",
            token,
            timeout=15.0,
        )
        if status == 404 and init.get("error") == "not found":
            _proxy_upload_stream(url, token, snap_id, compression, part, [first_chunk], None, timeout, snap_format=snap_format)
            ms = int((time.monotonic() - t0) * 1000)
            _timing(phase="upload_part", id=snap_id, part=part, mode="proxy", comp=compression, bytes=total_bytes, parts=1, retries=0, upload_ms=ms)
            return {"mode": "proxy", "sizeBytes": total_bytes, "parts": 1}
        if status != 200 or not isinstance(init.get("url"), str):
            raise RuntimeError(f"POST /presign/upload/init returned HTTP {status}: {init}")

        s3_url = str(init["url"])
        content_type = str(
            init.get("contentType")
            or (
                "application/octet-stream"
                if snap_format == "sbximg"
                else ("application/zstd" if compression == "zstd" else "application/gzip")
            )
        )
        extra_headers = init.get("headers") if isinstance(init.get("headers"), dict) else None

        try:
            _, retries = _put_bytes_with_retry(
                s3_url,
                first_chunk,
                content_type,
                connect_timeout=DEFAULT_CONNECT_TIMEOUT,
                timeout=timeout,
                expect_etag=False,
                extra_headers=extra_headers,
            )
        except Exception:
            _abort_part_best_effort(url, token, snap_id, part)
            _proxy_upload_stream(url, token, snap_id, compression, part, [first_chunk], None, timeout, snap_format=snap_format)
            ms = int((time.monotonic() - t0) * 1000)
            _timing(phase="upload_part", id=snap_id, part=part, mode="proxy", comp=compression, bytes=total_bytes, parts=1, retries=0, upload_ms=ms)
            return {"mode": "proxy", "sizeBytes": total_bytes, "parts": 1}

        fin_body = {"sizeBytes": total_bytes}
        toc_sz = _read_toc_size_from_meta(toc_meta_file)
        if toc_sz:
            fin_body["tocSizeBytes"] = toc_sz
        fin_status, fin = _sidecar_json(
            "POST",
            url,
            f"/presign/upload/finish?id={q_id}&part={part}",
            token,
            body_obj=fin_body,
            timeout=15.0,
        )
        if fin_status != 200:
            _abort_part_best_effort(url, token, snap_id, part)
            raise RuntimeError(f"POST /presign/upload/finish returned HTTP {fin_status}: {fin}")

        ms = int((time.monotonic() - t0) * 1000)
        _timing(
            phase="upload_part",
            id=snap_id,
            part=part,
            mode="presigned_single",
            comp=compression,
            bytes=total_bytes,
            parts=1,
            retries=retries,
            upload_ms=ms,
        )
        return {"mode": "presigned_single", "sizeBytes": total_bytes, "parts": 1}

    # Multipart path (> part_size_bytes).
    part1 = first_chunk[:part_size_bytes]
    carry = bytearray(first_chunk[part_size_bytes:])
    if proxy_only:
        total_bytes = _proxy_upload_stream(url, token, snap_id, compression, part, [part1, bytes(carry)], stream, timeout, snap_format=snap_format)
        ms = int((time.monotonic() - t0) * 1000)
        _timing(phase="upload_part", id=snap_id, part=part, mode="proxy", comp=compression, bytes=total_bytes, parts=0, retries=0, upload_ms=ms)
        return {"mode": "proxy", "sizeBytes": total_bytes, "parts": 0}

    status, init = _sidecar_json(
        "POST",
        url,
        f"/presign/upload/init?id={q_id}&compression={compression}&part={part}&mode=multipart&parts=16{fmt_q}",
        token,
        timeout=15.0,
    )
    if status == 404 and init.get("error") == "not found":
        total_bytes = _proxy_upload_stream(url, token, snap_id, compression, part, [part1, bytes(carry)], stream, timeout, snap_format=snap_format)
        ms = int((time.monotonic() - t0) * 1000)
        _timing(phase="upload_part", id=snap_id, part=part, mode="proxy", comp=compression, bytes=total_bytes, parts=0, retries=0, upload_ms=ms)
        return {"mode": "proxy", "sizeBytes": total_bytes, "parts": 0}
    if status != 200 or not isinstance(init.get("partUrls"), dict):
        raise RuntimeError(f"POST /presign/upload/init (multipart) returned HTTP {status}: {init}")

    eff_part_size = int(init.get("partSizeBytes") or part_size_bytes)
    if eff_part_size != part_size_bytes:
        # Honor sidecar's configured partSizeBytes cleanly.
        rebuf = bytearray(part1)
        rebuf.extend(carry)
        part_size_bytes = eff_part_size
        if len(rebuf) < part_size_bytes:
            extra = _read_exact_up_to(stream, part_size_bytes - len(rebuf) + 1)
            rebuf.extend(extra)
        part1 = bytes(rebuf[:part_size_bytes])
        carry = bytearray(rebuf[part_size_bytes:])

    content_type = str(init.get("contentType") or ("application/zstd" if compression == "zstd" else "application/gzip"))
    part_urls: dict[int, str] = {int(k): str(v) for k, v in dict(init["partUrls"]).items()}

    def ensure_part_url(pnum: int) -> str:
        if pnum in part_urls:
            return part_urls[pnum]
        st_code, more = _sidecar_json(
            "POST",
            url,
            f"/presign/upload/parts?id={q_id}&part={part}&start={pnum}&count=16",
            token,
            timeout=15.0,
        )
        if st_code != 200 or not isinstance(more.get("partUrls"), dict):
            raise RuntimeError(f"POST /presign/upload/parts returned HTTP {st_code}: {more}")
        for k, v in dict(more["partUrls"]).items():
            part_urls[int(k)] = str(v)
        if pnum not in part_urls:
            raise RuntimeError(f"missing presigned URL for part {pnum}")
        return part_urls[pnum]

    max_workers = max(1, workers)
    sem = threading.BoundedSemaphore(max_workers)
    s3_reachable = threading.Event()
    fallback_lock = threading.Lock()
    fallback_parts: list[bytes] = []
    futures: list[tuple[int, Future[tuple[str, int]]]] = []
    total_bytes = len(part1) + len(carry)
    total_retries = 0

    def upload_part_task(pnum: int, purl: str, pdata: bytes) -> tuple[str, int]:
        try:
            etag, r_cnt = _put_bytes_with_retry(
                purl,
                pdata,
                content_type,
                connect_timeout=DEFAULT_CONNECT_TIMEOUT,
                timeout=timeout,
                expect_etag=True,
            )
            with fallback_lock:
                if not s3_reachable.is_set():
                    s3_reachable.set()
                    fallback_parts.clear()
            return etag, r_cnt
        finally:
            sem.release()

    def submit_part(pool: ThreadPoolExecutor, pnum: int, pdata: bytes) -> None:
        purl = ensure_part_url(pnum)
        sem.acquire()
        if not s3_reachable.is_set():
            with fallback_lock:
                if not s3_reachable.is_set():
                    fallback_parts.append(pdata)
        futures.append((pnum, pool.submit(upload_part_task, pnum, purl, pdata)))

    def fallback_to_proxy() -> dict[str, object]:
        with fallback_lock:
            buffered = list(fallback_parts)
            fallback_parts.clear()
        for _pnum, fut in futures:
            if not fut.done():
                try:
                    fut.result()
                except Exception:
                    pass
        _abort_part_best_effort(url, token, snap_id, part)
        if carry:
            buffered.append(bytes(carry))
        proxy_bytes = _proxy_upload_stream(url, token, snap_id, compression, part, buffered, stream, timeout, snap_format=snap_format)
        ms = int((time.monotonic() - t0) * 1000)
        _timing(phase="upload_part", id=snap_id, part=part, mode="proxy", comp=compression, bytes=proxy_bytes, parts=0, retries=0, upload_ms=ms)
        return {"mode": "proxy", "sizeBytes": proxy_bytes, "parts": 0}

    with ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="s3-mp") as pool:
        try:
            submit_part(pool, 1, part1)
            next_pnum = 2

            while True:
                if not s3_reachable.is_set() and len(fallback_parts) >= 2:
                    # Wait on part 1 before buffering more than 2 parts in memory.
                    try:
                        futures[0][1].result()
                    except Exception:
                        if not s3_reachable.is_set():
                            return fallback_to_proxy()
                        raise

                for _pnum, fut in futures:
                    if fut.done():
                        try:
                            fut.result()
                        except Exception:
                            if not s3_reachable.is_set():
                                return fallback_to_proxy()
                            raise

                if len(carry) >= part_size_bytes:
                    pdata = bytes(carry[:part_size_bytes])
                    del carry[:part_size_bytes]
                    submit_part(pool, next_pnum, pdata)
                    next_pnum += 1
                    continue

                chunk = stream.read(STREAM_CHUNK)
                if not chunk:
                    break
                carry.extend(chunk)
                total_bytes += len(chunk)

            if not s3_reachable.is_set():
                try:
                    futures[0][1].result()
                except Exception:
                    if not s3_reachable.is_set():
                        return fallback_to_proxy()
                    raise

            while len(carry) >= part_size_bytes:
                pdata = bytes(carry[:part_size_bytes])
                del carry[:part_size_bytes]
                submit_part(pool, next_pnum, pdata)
                next_pnum += 1

            if len(carry) > 0:
                submit_part(pool, next_pnum, bytes(carry))
                carry.clear()

            uploaded_parts: list[dict[str, object]] = []
            for pnum, fut in futures:
                etag, r_cnt = fut.result()
                total_retries += r_cnt
                uploaded_parts.append({"partNumber": pnum, "etag": etag})
            uploaded_parts.sort(key=lambda item: int(item["partNumber"]))
        except Exception:
            for _pnum, fut in futures:
                if not fut.done():
                    try:
                        fut.result()
                    except Exception:
                        pass
            _abort_part_best_effort(url, token, snap_id, part)
            raise

    fin_mp_body: dict[str, object] = {"sizeBytes": total_bytes, "parts": uploaded_parts}
    toc_sz_mp = _read_toc_size_from_meta(toc_meta_file)
    if toc_sz_mp:
        fin_mp_body["tocSizeBytes"] = toc_sz_mp
    fin_status, fin = _sidecar_json(
        "POST",
        url,
        f"/presign/upload/finish?id={q_id}&part={part}",
        token,
        body_obj=fin_mp_body,
        timeout=15.0,
    )
    if fin_status != 200:
        _abort_part_best_effort(url, token, snap_id, part)
        raise RuntimeError(f"POST /presign/upload/finish returned HTTP {fin_status}: {fin}")

    ms = int((time.monotonic() - t0) * 1000)
    _timing(
        phase="upload_part",
        id=snap_id,
        part=part,
        mode="presigned_multipart",
        comp=compression,
        bytes=total_bytes,
        parts=len(uploaded_parts),
        retries=total_retries,
        upload_ms=ms,
    )
    return {"mode": "presigned_multipart", "sizeBytes": total_bytes, "parts": len(uploaded_parts)}


# ---------------------------------------------------------------- CLI


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="layer.py")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_dd = sub.add_parser("docker-digest")
    p_dd.add_argument("dir")

    p_plan = sub.add_parser("plan")
    p_plan.add_argument("--disk", required=True)
    p_plan.add_argument("--meta", default="")
    p_plan.add_argument("--upper-dir", default="")
    p_plan.add_argument("--docker-dir", default="")
    p_plan.add_argument("--base-dir", default="")
    p_plan.add_argument("--rebase-delta-bytes", type=int, default=DEFAULT_REBASE_DELTA_BYTES)
    p_plan.add_argument("--min-rebase-bytes", type=int, default=DEFAULT_MIN_REBASE_BYTES)
    p_plan.add_argument("--rebase-ratio", type=float, default=DEFAULT_REBASE_RATIO)
    p_plan.add_argument("--shell", action="store_true")

    p_merge = sub.add_parser("merge")
    p_merge.add_argument("--disk", required=True)
    p_merge.add_argument("--dest", required=True)
    p_merge.add_argument("--upper-dir", default="")
    p_merge.add_argument("--base-dir", default="")
    p_merge.add_argument("--opaque-xattr", default="trusted.overlay.opaque")
    p_merge.add_argument("--whiteout-xattr", default="")

    p_psbx = sub.add_parser("pack-sbximg")
    p_psbx.add_argument("src_dir")
    p_psbx.add_argument("-o", "--out", required=True)
    p_psbx.add_argument("--meta-file", default="")
    p_psbx.add_argument("--exclude-throwaway", action="store_true")
    p_psbx.add_argument("--chunk-size", type=int, default=128 * 1024)
    p_psbx.add_argument("--level", type=int, default=1)
    p_psbx.add_argument("--workers", type=int, default=4)

    p_usbx = sub.add_parser("unpack-sbximg")
    p_usbx.add_argument("source")
    p_usbx.add_argument("dest_dir")
    p_usbx.add_argument("--fallback-url", default="")
    p_usbx.add_argument("--toc-hint-bytes", type=int, default=0)
    p_usbx.add_argument("--workers", type=int, default=4)
    p_usbx.add_argument("--timeout", type=float, default=30.0)

    p_restore = sub.add_parser("restore")
    p_restore.add_argument("--url", required=True)
    p_restore.add_argument("--token-file", required=True)
    p_restore.add_argument("--disk", required=True)
    p_restore.add_argument("--restore-json", required=True)
    p_restore.add_argument("--upper-parent", default="")
    p_restore.add_argument("--skip-part", action="append", default=[])
    p_restore.add_argument("--workers", type=int, default=3)
    p_restore.add_argument("--range-threshold-bytes", type=int, default=DEFAULT_RANGE_THRESHOLD)
    p_restore.add_argument("--range-chunk-bytes", type=int, default=DEFAULT_RANGE_CHUNK)
    p_restore.add_argument("--range-workers", type=int, default=DEFAULT_RANGE_WORKERS)
    p_restore.add_argument("--read-timeout", type=float, default=DEFAULT_READ_TIMEOUT)
    p_restore.add_argument("--proxy-only", action="store_true")

    p_rdir = sub.add_parser("restore-direct")
    p_rdir.add_argument("--disk", required=True)
    p_rdir.add_argument("--direct-json", required=True)
    p_rdir.add_argument("--root", default="")
    p_rdir.add_argument("--upper-parent", default="")
    p_rdir.add_argument("--skip-part", action="append", default=[])
    p_rdir.add_argument("--phase", choices=("sync", "async", "all"), default="sync")
    p_rdir.add_argument("--workers", type=int, default=3)
    p_rdir.add_argument("--range-threshold-bytes", type=int, default=DEFAULT_RANGE_THRESHOLD)
    p_rdir.add_argument("--range-chunk-bytes", type=int, default=DEFAULT_RANGE_CHUNK)
    p_rdir.add_argument("--range-workers", type=int, default=DEFAULT_RANGE_WORKERS)
    p_rdir.add_argument("--read-timeout", type=float, default=DEFAULT_READ_TIMEOUT)

    p_rurl = sub.add_parser("restore-url")
    p_rurl.add_argument("--url", required=True)
    p_rurl.add_argument("--compression", choices=("zstd", "gzip"), required=True)
    p_rurl.add_argument("--target-dir", required=True)
    p_rurl.add_argument("--owned-dir", default="")
    p_rurl.add_argument("--size-bytes", type=int, default=0)
    p_rurl.add_argument("--part", default="base")
    p_rurl.add_argument("--cache-warm-url", default="")
    p_rurl.add_argument("--range-threshold-bytes", type=int, default=DEFAULT_RANGE_THRESHOLD)
    p_rurl.add_argument("--range-chunk-bytes", type=int, default=DEFAULT_RANGE_CHUNK)
    p_rurl.add_argument("--range-workers", type=int, default=DEFAULT_RANGE_WORKERS)
    p_rurl.add_argument("--read-timeout", type=float, default=DEFAULT_READ_TIMEOUT)

    p_upload = sub.add_parser("upload")
    p_upload.add_argument("--url", required=True)
    p_upload.add_argument("--token-file", required=True)
    p_upload.add_argument("--id", required=True)
    p_upload.add_argument("--compression", choices=("zstd", "gzip"), required=True)
    p_upload.add_argument("--part", choices=("upper", "docker"), default="upper")
    p_upload.add_argument("--format", choices=("tar", "sbximg"), default="tar")
    p_upload.add_argument("--toc-meta-file", default="")
    p_upload.add_argument("--part-size-bytes", type=int, default=DEFAULT_PART_SIZE)
    p_upload.add_argument("--workers", type=int, default=DEFAULT_UPLOAD_WORKERS)
    p_upload.add_argument("--timeout", type=float, default=60.0)
    p_upload.add_argument("--proxy-only", action="store_true")
    p_upload.add_argument("--sync-s3", action="store_true")
    p_upload.add_argument("--local-keys-file", default="")

    p_mroot = sub.add_parser("merge-root")
    p_mroot.add_argument("--stage", required=True)
    p_mroot.add_argument("--root", required=True)
    p_mroot.add_argument("--target", default="/")

    args = parser.parse_args(argv)
    if args.cmd == "docker-digest":
        print(compute_docker_digest(args.dir))
        return 0

    if args.cmd == "plan":
        res = plan_snapshot(
            args.disk,
            args.meta or None,
            upper_dir=args.upper_dir or None,
            docker_dir=args.docker_dir or None,
            base_dir=args.base_dir or None,
            rebase_delta_bytes=args.rebase_delta_bytes,
            min_rebase_bytes=args.min_rebase_bytes,
            rebase_ratio=args.rebase_ratio,
        )
        if args.shell:
            print(f"SBX_KIND={shlex.quote(str(res['kind']))}")
            print(f"SBX_REBASE_REASON={shlex.quote(str(res['reason']))}")
            print(f"SBX_NEEDS_MERGE={1 if res['needs_merge'] else 0}")
            print(f"SBX_DOCKER_MODE={shlex.quote(str(res['docker_mode']))}")
            print(f"SBX_DOCKER_DIGEST={shlex.quote(str(res['docker_digest']))}")
            print(f"SBX_UPPER_BYTES={int(res['upper_bytes'])}")
        else:
            print(json.dumps(res))
        return 0

    if args.cmd == "merge":
        merge_layers(
            args.disk,
            args.dest,
            upper_dir=args.upper_dir or None,
            base_dir=args.base_dir or None,
            opaque_xattr=args.opaque_xattr,
            whiteout_xattr=args.whiteout_xattr,
        )
        return 0

    if args.cmd == "pack-sbximg":
        mod = _load_sbximg()
        if args.out == "-":
            res = mod.pack_dir(
                args.src_dir,
                sys.stdout.buffer,
                chunk_size=args.chunk_size,
                level=args.level,
                workers=args.workers,
                exclude_throwaway=bool(args.exclude_throwaway),
                meta_out=args.meta_file or None,
            )
            print(json.dumps(res, separators=(",", ":")), file=sys.stderr, flush=True)
        else:
            with open(args.out, "wb") as f:
                res = mod.pack_dir(
                    args.src_dir,
                    f,
                    chunk_size=args.chunk_size,
                    level=args.level,
                    workers=args.workers,
                    exclude_throwaway=bool(args.exclude_throwaway),
                    meta_out=args.meta_file or None,
                )
            print(json.dumps(res, separators=(",", ":")))
        return 0

    if args.cmd == "unpack-sbximg":
        res = unpack_sbximg_source(
            args.source,
            args.dest_dir,
            fallback_url=args.fallback_url,
            toc_hint_bytes=args.toc_hint_bytes,
            workers=args.workers,
            timeout=args.timeout,
        )
        print(json.dumps(res, separators=(",", ":")))
        return 0

    if args.cmd == "restore":
        restore_layers(
            args.url,
            args.token_file,
            args.disk,
            args.restore_json,
            workers=args.workers,
            upper_parent=args.upper_parent,
            skip_parts=set(args.skip_part or []),
            range_threshold=args.range_threshold_bytes,
            range_chunk=args.range_chunk_bytes,
            range_workers=args.range_workers,
            read_timeout=args.read_timeout,
            proxy_only=args.proxy_only,
        )
        return 0

    if args.cmd == "restore-direct":
        restore_direct_manifest(
            args.disk,
            args.direct_json,
            root=args.root or None,
            phase=args.phase,
            workers=args.workers,
            upper_parent=args.upper_parent,
            skip_parts=set(args.skip_part or []),
            range_threshold=args.range_threshold_bytes,
            range_chunk=args.range_chunk_bytes,
            range_workers=args.range_workers,
            read_timeout=args.read_timeout,
        )
        return 0

    if args.cmd == "restore-url":
        restore_direct_url(
            args.url,
            args.compression,
            args.target_dir,
            part=args.part,
            owned_dir=args.owned_dir,
            size_bytes=args.size_bytes,
            cache_warm_url=args.cache_warm_url,
            range_threshold=args.range_threshold_bytes,
            range_chunk=args.range_chunk_bytes,
            range_workers=args.range_workers,
            read_timeout=args.read_timeout,
        )
        return 0

    if args.cmd == "upload":
        try:
            upload_stream(
                args.url,
                args.token_file,
                args.id,
                args.compression,
                args.part,
                snap_format=args.format,
                toc_meta_file=args.toc_meta_file,
                part_size_bytes=args.part_size_bytes,
                workers=args.workers,
                timeout=args.timeout,
                proxy_only=args.proxy_only,
                sync_s3=args.sync_s3,
                local_keys_file=args.local_keys_file,
            )
        except _LocalRetryableUploadError as e:
            print(f"sbx: local write-through requires --sync-s3 retry: {e}", file=sys.stderr, flush=True)
            return LOCAL_WRITE_THROUGH_RETRY_EXIT
        return 0

    if args.cmd == "merge-root":
        merge_staged_into_root(args.stage, args.root, args.target)
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
