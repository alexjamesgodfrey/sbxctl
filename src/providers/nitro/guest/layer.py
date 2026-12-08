"""Overlayfs snapshot layer helper for AWS Nitro Sandboxes.

Python 3.12 standard library only. Handles:
  docker-digest   <dir>
  plan            --disk DIR --meta FILE [--rebase-delta-bytes ...]
  merge           --disk DIR --dest STAGE [--opaque-xattr trusted.overlay.opaque]
  stage-overlay   --disk DIR --root DIR --dest STAGE [--path DIR ...]
  restore         --url URL --token-file FILE --disk DIR --restore-json FILE [...]
  restore-overlay --target DIR --overlay-json FILE [--url URL] [--token-file FILE] [--direct-json FILE] [...]
  upload          --url URL --token-file FILE --id ID --compression zstd|gzip --part upper|docker [...]
"""

from __future__ import annotations

import argparse
from concurrent.futures import Future, ThreadPoolExecutor, as_completed
import hashlib
import http.client
import json
import os
import shlex
import shutil
import stat
import subprocess
import sys
import threading
import time
import urllib.parse


STREAM_CHUNK = 262_144
DEFAULT_PART_SIZE = 16 * 1024 * 1024
DEFAULT_RANGE_THRESHOLD = 16 * 1024 * 1024
DEFAULT_RANGE_CHUNK = 16 * 1024 * 1024
DEFAULT_RANGE_WORKERS = 4
DEFAULT_UPLOAD_WORKERS = 6
DEFAULT_READ_TIMEOUT = 20.0
DEFAULT_CONNECT_TIMEOUT = 5.0
DEFAULT_REBASE_DELTA_BYTES = 512 * 1024 * 1024
DEFAULT_MIN_REBASE_BYTES = 64 * 1024 * 1024
DEFAULT_REBASE_RATIO = 0.5

# Directories whose children are disposable (kept as empty dirs in archives/merges).
THROWAWAY_DIRS = (
    "tmp",
    "var/tmp",
    "var/cache/apt/archives/partial",
    "var/lib/apt/lists",
    "var/log/journal",
)

OVERLAY_VIRTUAL_MOUNTS = (
    "run",
    "proc",
    "sys",
    "dev",
    "sbx-disk",
    "sbx-disk-backing",
)

OVERLAY_EXCLUDED_TREES = (
    *OVERLAY_VIRTUAL_MOUNTS,
    "mnt",
    "media",
    "var/lib/docker",
    "var/log",
    "var/cache/apt",
)

OVERLAY_EXCLUDED_FILES = (
    "etc/hosts",
    "etc/resolv.conf",
    "etc/hostname",
    "usr/local/share/ca-certificates/sbx-nitro-egress.crt",
    "var/lib/sbx/sbx.env",
    "var/lib/sbx/setup-status",
    "var/lib/sbx/docker-running",
    "var/lib/sbx/unshallow-pending",
    "var/lib/sbx/served-ports",
    "var/lib/sbx/t3-providers",
    "var/lib/sbx/rex-agent-panes",
)

OVERLAY_EXCLUDED_PREFIXES = (
    "var/lib/sbx/ts-",
    "var/lib/sbx/ts2-",
    "var/lib/sbx/project-added",
    "var/lib/sbx/welcomed",
)


def _is_overlay_excluded(rel: str) -> bool:
    """Return True if a relative path should not be baked into an async overlay archive."""
    clean = rel.lstrip("/")
    if not clean:
        return False
    if is_throwaway(clean) or _is_throwaway_tree(clean):
        return True
    if clean in OVERLAY_EXCLUDED_FILES:
        return True
    if any(clean == tree or clean.startswith(f"{tree}/") for tree in OVERLAY_EXCLUDED_TREES):
        return True
    if any(clean.startswith(prefix) for prefix in OVERLAY_EXCLUDED_PREFIXES):
        return True
    return False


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
    for attempt in range(3):
        conn, reused = _HTTP_POOL.acquire(scheme, host, port, timeout)
        try:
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
            if resp.status in (500, 502, 503, 504) and attempt < 2:
                time.sleep(0.15 * (2**attempt))
                continue
            return resp.status, data
        except (http.client.RemoteDisconnected, http.client.BadStatusLine, BrokenPipeError, ConnectionResetError):
            _HTTP_POOL.drop(scheme, host, port)
            if reused and not stale_retried:
                stale_retried = True
                continue
            if attempt < 2:
                time.sleep(0.15 * (2**attempt))
                continue
            raise
        except (TimeoutError, OSError, http.client.HTTPException):
            _HTTP_POOL.drop(scheme, host, port)
            if attempt < 2:
                time.sleep(0.15 * (2**attempt))
                continue
            raise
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

    upper_bytes = measure_upper_bytes(os.path.join(disk, "upper"))
    docker_digest = compute_docker_digest(os.path.join(disk, "docker"))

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


def _copy_xattrs(src: str, dst: str, *, skip_prefix: str = "") -> None:
    try:
        names = os.listxattr(src, follow_symlinks=False)
    except (OSError, AttributeError):
        return
    for name in names:
        if skip_prefix and name.startswith(skip_prefix):
            continue
        try:
            val = os.getxattr(src, name, follow_symlinks=False)
            os.setxattr(dst, name, val, follow_symlinks=False)
        except OSError:
            continue


def _has_xattr_prefix(path: str, prefix: str) -> bool:
    if not prefix:
        return False
    try:
        names = os.listxattr(path, follow_symlinks=False)
    except (OSError, AttributeError):
        return False
    return any(name.startswith(prefix) for name in names)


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


def _copy_entry(src: str, dst: str, st: os.stat_result, *, strip_overlay_xattrs: bool = False) -> None:
    skip_prefix = "trusted.overlay." if strip_overlay_xattrs else ""
    must_copy = strip_overlay_xattrs and _has_xattr_prefix(src, skip_prefix)
    mode = st.st_mode
    if stat.S_ISLNK(mode):
        if not must_copy:
            try:
                os.link(src, dst, follow_symlinks=False)
                return
            except OSError:
                pass
        os.symlink(os.readlink(src), dst)
        _apply_owner_and_mode(st, dst, is_symlink=True)
        _copy_xattrs(src, dst, skip_prefix=skip_prefix)
        try:
            os.utime(dst, ns=(st.st_atime_ns, st.st_mtime_ns), follow_symlinks=False)
        except (OSError, NotImplementedError):
            pass
        return

    # Fast path: hardlink preserves content, mode, uid/gid, timestamps, device nodes, and xattrs.
    if not must_copy:
        try:
            os.link(src, dst)
            return
        except OSError:
            pass

    if stat.S_ISREG(mode):
        shutil.copyfile(src, dst, follow_symlinks=False)
        _apply_owner_and_mode(st, dst)
        _copy_xattrs(src, dst, skip_prefix=skip_prefix)
        try:
            os.utime(dst, ns=(st.st_atime_ns, st.st_mtime_ns))
        except OSError:
            pass
    elif stat.S_ISFIFO(mode):
        os.mkfifo(dst, stat.S_IMODE(mode))
        _apply_owner_and_mode(st, dst)
        _copy_xattrs(src, dst, skip_prefix=skip_prefix)
    elif stat.S_ISCHR(mode) or stat.S_ISBLK(mode):
        os.mknod(dst, mode, st.st_rdev)
        _apply_owner_and_mode(st, dst)
        _copy_xattrs(src, dst, skip_prefix=skip_prefix)


def merge_layers(
    disk: str,
    dest: str,
    *,
    opaque_xattr: str = "trusted.overlay.opaque",
    whiteout_xattr: str = "",
) -> str:
    """Merge disk/base/upper + disk/upper into dest/upper and return dest/upper."""
    sources = [os.path.join(disk, "base", "upper"), os.path.join(disk, "upper")]

    out_upper = os.path.join(dest, "upper")
    os.makedirs(out_upper, exist_ok=True)
    dir_times: dict[str, tuple[int, int]] = {}

    def is_whiteout(src: str, st: os.stat_result) -> bool:
        if stat.S_ISCHR(st.st_mode) and os.major(st.st_rdev) == 0 and os.minor(st.st_rdev) == 0:
            return True
        if whiteout_xattr:
            try:
                return os.getxattr(src, whiteout_xattr, follow_symlinks=False) == b"y"
            except OSError:
                return False
        return False

    def is_opaque(src: str) -> bool:
        try:
            return os.getxattr(src, opaque_xattr, follow_symlinks=False) == b"y"
        except OSError:
            return False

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
                _copy_entry(src, dst, st)
                continue

            if stat.S_ISLNK(st.st_mode):
                _remove_path(dst)
                _copy_entry(src, dst, st)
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
                _apply_owner_and_mode(st, dst)
                _copy_xattrs(src, dst)
                dir_times[dst] = (st.st_atime_ns, st.st_mtime_ns)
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
                _copy_entry(src, dst, st)

    for src_upper in sources:
        if os.path.isdir(src_upper):
            apply_layer_dir(src_upper, out_upper, "")

    for path in sorted(dir_times.keys(), key=len, reverse=True):
        if os.path.isdir(path) and not os.path.islink(path):
            try:
                os.utime(path, ns=dir_times[path])
            except OSError:
                pass

    return out_upper


def stage_overlay(
    disk: str,
    root_dir: str,
    dest: str,
    paths: list[str] | None = None,
) -> str:
    """Stage upper changes (or explicit root paths) into dest for an async overlay archive."""
    _clean_owned_dir(dest)
    dir_times: dict[str, tuple[int, int]] = {}

    def is_char_whiteout(st: os.stat_result) -> bool:
        return stat.S_ISCHR(st.st_mode) and os.major(st.st_rdev) == 0 and os.minor(st.st_rdev) == 0

    def is_virtual_or_throwaway(rel: str) -> bool:
        clean = rel.lstrip("/")
        if not clean:
            return False
        if is_throwaway(clean) or _is_throwaway_tree(clean):
            return True
        return any(clean == tree or clean.startswith(f"{tree}/") for tree in OVERLAY_VIRTUAL_MOUNTS)

    def copy_tree(src_dir: str, dst_dir: str, rel_prefix: str, exclude_fn) -> None:
        try:
            entries = sorted(os.scandir(src_dir), key=lambda e: e.name)
        except FileNotFoundError:
            return
        for entry in entries:
            rel = f"{rel_prefix}/{entry.name}" if rel_prefix else entry.name
            if exclude_fn(rel):
                continue
            src = entry.path
            dst = os.path.join(dst_dir, entry.name)
            try:
                st = os.lstat(src)
            except FileNotFoundError:
                continue
            if is_char_whiteout(st) or stat.S_ISSOCK(st.st_mode):
                continue
            if stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode):
                os.makedirs(dst, exist_ok=True)
                _apply_owner_and_mode(st, dst)
                _copy_xattrs(src, dst, skip_prefix="trusted.overlay.")
                dir_times[dst] = (st.st_atime_ns, st.st_mtime_ns)
                copy_tree(src, dst, rel, exclude_fn)
            else:
                _remove_path(dst)
                _copy_entry(src, dst, st, strip_overlay_xattrs=True)

    if paths:
        for raw_path in paths:
            stripped = raw_path.strip()
            if not stripped.startswith("/"):
                raise ValueError(f"overlay path must be absolute: {raw_path}")
            norm = os.path.normpath(stripped).lstrip("/")
            if not norm or norm == "." or norm == ".." or norm.startswith("../"):
                raise ValueError(f"invalid overlay path: {raw_path}")
            if any(norm == tree or norm.startswith(f"{tree}/") for tree in OVERLAY_VIRTUAL_MOUNTS):
                raise ValueError(f"overlay path cannot target runtime mount /{norm}")
            src = os.path.join(root_dir, norm)
            try:
                st = os.lstat(src)
            except FileNotFoundError as exc:
                raise FileNotFoundError(f"overlay path does not exist: /{norm}") from exc

            parts = [part for part in norm.split("/") if part]
            cur_src = root_dir
            cur_dst = dest
            for parent in parts[:-1]:
                cur_src = os.path.join(cur_src, parent)
                cur_dst = os.path.join(cur_dst, parent)
                os.makedirs(cur_dst, exist_ok=True)
                try:
                    p_st = os.lstat(cur_src)
                    if stat.S_ISDIR(p_st.st_mode):
                        _apply_owner_and_mode(p_st, cur_dst)
                        _copy_xattrs(cur_src, cur_dst, skip_prefix="trusted.overlay.")
                        dir_times[cur_dst] = (p_st.st_atime_ns, p_st.st_mtime_ns)
                except OSError:
                    pass

            target_dst = os.path.join(dest, norm)
            if is_char_whiteout(st) or stat.S_ISSOCK(st.st_mode):
                continue
            if stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode):
                os.makedirs(target_dst, exist_ok=True)
                _apply_owner_and_mode(st, target_dst)
                _copy_xattrs(src, target_dst, skip_prefix="trusted.overlay.")
                dir_times[target_dst] = (st.st_atime_ns, st.st_mtime_ns)
                copy_tree(src, target_dst, norm, is_virtual_or_throwaway)
            else:
                _remove_path(target_dst)
                _copy_entry(src, target_dst, st, strip_overlay_xattrs=True)
    else:
        upper_dir = os.path.join(disk, "upper")
        if os.path.isdir(upper_dir):
            copy_tree(upper_dir, dest, "", _is_overlay_excluded)

    for path in sorted(dir_times.keys(), key=len, reverse=True):
        if os.path.isdir(path) and not os.path.islink(path):
            try:
                os.utime(path, ns=dir_times[path])
            except OSError:
                pass
    return dest


# ---------------------------------------------------------------- parallel restore


def _decompress_argv(compression: str) -> list[str]:
    if compression == "zstd":
        return ["zstd", "-d", "-T0", "-c"]
    if compression == "gzip":
        return ["pigz", "-d", "-c"] if shutil.which("pigz") else ["gzip", "-d", "-c"]
    raise ValueError(f"unsupported compression: {compression}")


def _clean_owned_dir(owned_dir: str) -> None:
    if os.path.isdir(owned_dir):
        with os.scandir(owned_dir) as it:
            for entry in it:
                _remove_path(entry.path)
    os.makedirs(owned_dir, exist_ok=True)


def _start_extract_pipeline(compression: str, target_dir: str, *, overlay: bool = False) -> tuple[subprocess.Popen[bytes], subprocess.Popen[bytes]]:
    os.makedirs(target_dir, exist_ok=True)
    decomp = subprocess.Popen(
        _decompress_argv(compression),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    tar_argv = ["tar", "--xattrs", "--xattrs-include=*"]
    if overlay:
        tar_argv.extend(["--xattrs-exclude=trusted.overlay.*", "--no-overwrite-dir", "--keep-directory-symlink"])
    tar_argv.extend(["--numeric-owner", "-xf", "-", "-C", target_dir])
    tar_proc = subprocess.Popen(
        tar_argv,
        stdin=decomp.stdout,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    assert decomp.stdout is not None
    decomp.stdout.close()
    assert decomp.stdin is not None
    return decomp, tar_proc


def _finish_extract_pipeline(
    label: str,
    decomp: subprocess.Popen[bytes],
    tar_proc: subprocess.Popen[bytes],
) -> None:
    if decomp.stdin is not None:
        try:
            decomp.stdin.close()
        except OSError:
            pass
    _, tar_err = tar_proc.communicate()
    decomp_rc = decomp.wait()
    decomp_err = decomp.stderr.read() if decomp.stderr else b""
    if decomp_rc != 0:
        raise RuntimeError(f"decompress ({label}) exit {decomp_rc}: {decomp_err.decode(errors='replace').strip()}")
    if tar_proc.returncode != 0:
        raise RuntimeError(f"tar ({label}) exit {tar_proc.returncode}: {tar_err.decode(errors='replace').strip()}")


def _kill_pipeline(decomp: subprocess.Popen[bytes] | None, tar_proc: subprocess.Popen[bytes] | None) -> None:
    for proc in (tar_proc, decomp):
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait()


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
    overlay: bool = False,
) -> tuple[int, int, int, int]:
    """Stream GET `url` directly into decompress | tar, resuming with Range on mid-stream stall.

    Returns `(bytes_total, retries, ttfb_ms, download_ms)`.
    """
    scheme, host, port, _netloc, target = _url_parts(url)
    t0 = time.monotonic()
    sent = 0
    expected_len: int | None = None
    retries = 0
    ttfb_ms = -1
    decomp: subprocess.Popen[bytes] | None = None
    tar_proc: subprocess.Popen[bytes] | None = None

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

                if ttfb_ms < 0:
                    ttfb_ms = int((time.monotonic() - t0) * 1000)

                if decomp is None:
                    effective_comp = (resp.getheader("X-Sbx-Compression") or compression or "zstd").strip()
                    if expected_len is None:
                        cl = resp.getheader("Content-Length")
                        if cl is not None:
                            try:
                                expected_len = int(cl)
                            except ValueError:
                                expected_len = None
                    decomp, tar_proc = _start_extract_pipeline(effective_comp, target_dir, overlay=overlay)

                skip = sent if (sent > 0 and resp.status == 200) else 0
                assert decomp is not None and decomp.stdin is not None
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
                        decomp.stdin.write(chunk)
                    except BrokenPipeError:
                        break
                    sent += len(chunk)

                if expected_len is not None and sent < expected_len:
                    raise TimeoutError(f"truncated stream {sent}/{expected_len}")

                dl_ms = int((time.monotonic() - t0) * 1000)
                _finish_extract_pipeline(label, decomp, tar_proc)
                decomp = None
                tar_proc = None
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
        _kill_pipeline(decomp, tar_proc)


def _fetch_url_range(
    url: str,
    start: int,
    end: int,
    *,
    connect_timeout: float,
    read_timeout: float,
    total_size: int,
) -> tuple[bytes, int, bool]:
    """Fetch byte range [start, end] from presigned URL. Returns `(data, retries, is_full_body)`."""
    scheme, host, port, _netloc, target = _url_parts(url)
    expected = end - start + 1
    last_err: Exception | None = None
    stale_retried = False
    retries = 0

    for _attempt in range(4):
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
            if resp.status not in (200, 206):
                err_body = resp.read().decode("utf-8", errors="replace")[:250]
                if resp.will_close:
                    _HTTP_POOL.drop(scheme, host, port)
                if resp.status in (500, 502, 503, 504) and retries < 3:
                    retries += 1
                    time.sleep(0.2 * (2 ** (retries - 1)))
                    continue
                raise HttpStatusError(resp.status, f"range {start}-{end} returned HTTP {resp.status}: {err_body}")

            chunks: list[bytes] = []
            while True:
                chunk = resp.read(STREAM_CHUNK)
                if not chunk:
                    break
                chunks.append(chunk)
            if resp.will_close:
                _HTTP_POOL.drop(scheme, host, port)
            data = b"".join(chunks)

            if resp.status == 200 and start == 0 and total_size > 0 and len(data) == total_size:
                return data, retries, True
            if len(data) != expected:
                raise TimeoutError(f"short range {start}-{end}: got {len(data)} bytes, expected {expected}")
            return data, retries, False
        except HttpStatusError:
            raise
        except (http.client.RemoteDisconnected, http.client.BadStatusLine, BrokenPipeError, ConnectionResetError) as e:
            _HTTP_POOL.drop(scheme, host, port)
            if reused and not stale_retried:
                stale_retried = True
                continue
            last_err = e
            if retries < 3:
                retries += 1
                time.sleep(0.2 * (2 ** (retries - 1)))
                continue
            break
        except (TimeoutError, OSError, http.client.HTTPException) as e:
            _HTTP_POOL.drop(scheme, host, port)
            last_err = e
            if retries < 3:
                retries += 1
                time.sleep(0.2 * (2 ** (retries - 1)))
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
    overlay: bool = False,
) -> tuple[int, int, int, int, int]:
    """Download `url` via parallel Range requests and extract. Returns `(bytes, chunks, retries, ttfb_ms, dl_ms)`."""
    t0 = time.monotonic()
    ranges = [
        (start, min(start + chunk_bytes - 1, size_bytes - 1))
        for start in range(0, size_bytes, chunk_bytes)
    ]
    decomp: subprocess.Popen[bytes] | None = None
    tar_proc: subprocess.Popen[bytes] | None = None
    total_retries = 0
    window = max(workers + 2, 2)

    try:
        # Fetch chunk 0 first so TTFB is accurate and early errors don't touch target_dir.
        c0_start, c0_end = ranges[0]
        data0, r0, is_full = _fetch_url_range(
            url,
            c0_start,
            c0_end,
            connect_timeout=connect_timeout,
            read_timeout=read_timeout,
            total_size=size_bytes,
        )
        total_retries += r0
        ttfb_ms = int((time.monotonic() - t0) * 1000)
        decomp, tar_proc = _start_extract_pipeline(compression, target_dir, overlay=overlay)
        assert decomp.stdin is not None
        try:
            decomp.stdin.write(data0)
        except BrokenPipeError:
            pass

        if is_full or len(ranges) == 1:
            dl_ms = int((time.monotonic() - t0) * 1000)
            _finish_extract_pipeline(label, decomp, tar_proc)
            decomp = None
            tar_proc = None
            return len(data0), 1, total_retries, ttfb_ms, dl_ms

        with ThreadPoolExecutor(max_workers=max(1, workers), thread_name_prefix="s3-range") as pool:
            futures: dict[int, Future[tuple[bytes, int, bool]]] = {}
            next_submit = 1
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
                )
                next_submit += 1

            for idx in range(1, len(ranges)):
                chunk_data, r_cnt, _ = futures.pop(idx).result()
                total_retries += r_cnt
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
                    )
                    next_submit += 1
                try:
                    decomp.stdin.write(chunk_data)
                except BrokenPipeError:
                    pass

        dl_ms = int((time.monotonic() - t0) * 1000)
        _finish_extract_pipeline(label, decomp, tar_proc)
        decomp = None
        tar_proc = None
        return size_bytes, len(ranges), total_retries, ttfb_ms, dl_ms
    finally:
        _kill_pipeline(decomp, tar_proc)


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


def _wait_sidecar_health(base_url: str, timeout: float = 60.0) -> None:
    health_url = f"{base_url.rstrip('/')}/health"
    scheme, host, port, _netloc, target = _url_parts(health_url)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        conn: http.client.HTTPConnection | None = None
        try:
            conn = _open_conn(scheme, host, port, 2.0)
            conn.request("GET", target)
            resp = conn.getresponse()
            resp.read()
            if resp.status == 200:
                return
        except Exception:
            pass
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
        time.sleep(0.1)
    raise RuntimeError(f"snapshot sidecar did not become healthy within {timeout}s")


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
    clean_on_retry: bool = True,
    overlay: bool = False,
    direct_spec: dict | None = None,
    wait_sidecar: bool = False,
) -> None:
    os.makedirs(target_dir, exist_ok=True)
    t_total = time.monotonic()
    s3_url: str | None = None
    size_bytes = 0
    cache_url: str | None = None
    cache_warm_url: str | None = None
    cache_missed = False
    eff_comp = compression or "zstd"
    cache_attempted = False

    if direct_spec:
        if isinstance(direct_spec.get("s3Url"), str) and direct_spec["s3Url"]:
            s3_url = str(direct_spec["s3Url"])
        if isinstance(direct_spec.get("cacheUrl"), str) and direct_spec["cacheUrl"]:
            cache_url = str(direct_spec["cacheUrl"])
        if isinstance(direct_spec.get("cacheWarmUrl"), str) and direct_spec["cacheWarmUrl"]:
            cache_warm_url = str(direct_spec["cacheWarmUrl"])
        if direct_spec.get("compression"):
            eff_comp = str(direct_spec["compression"])
        if direct_spec.get("sizeBytes") is not None:
            size_bytes = int(direct_spec.get("sizeBytes") or 0)

    def fetch_presign() -> None:
        nonlocal s3_url, eff_comp, size_bytes, cache_url, cache_warm_url
        if not base_url or proxy_only:
            return
        if wait_sidecar:
            _wait_sidecar_health(base_url)
        try:
            status, info = _sidecar_json("GET", base_url, f"/presign/restore?part={part}", token, timeout=15.0)
            if status == 200 and isinstance(info.get("url"), str):
                s3_url = str(info["url"])
                eff_comp = str(info.get("compression") or eff_comp or "zstd")
                size_bytes = int(info.get("sizeBytes") or 0)
                if not cache_url and isinstance(info.get("cacheUrl"), str):
                    cache_url = str(info["cacheUrl"])
                if not cache_warm_url and isinstance(info.get("cacheWarmUrl"), str):
                    cache_warm_url = str(info["cacheWarmUrl"])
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

    if not direct_spec and not proxy_only and base_url:
        fetch_presign()

    # Step A: Try node-local blob cache first.
    if cache_url:
        cache_attempted = True
        try:
            b_cnt, r_cnt, ttfb_ms, dl_ms = _stream_url_to_tar(
                cache_url,
                eff_comp,
                target_dir,
                connect_timeout=2.0,
                read_timeout=read_timeout,
                max_retries=0,
                label=f"cache:{part}",
                overlay=overlay,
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
            elif clean_on_retry:
                _clean_owned_dir(owned_dir)
        except Exception:
            if clean_on_retry:
                _clean_owned_dir(owned_dir)

    if not s3_url and not proxy_only and base_url:
        fetch_presign()
        if cache_url and not cache_attempted:
            try:
                b_cnt, r_cnt, ttfb_ms, dl_ms = _stream_url_to_tar(
                    cache_url,
                    eff_comp,
                    target_dir,
                    connect_timeout=2.0,
                    read_timeout=read_timeout,
                    max_retries=0,
                    label=f"cache:{part}",
                    overlay=overlay,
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
                elif clean_on_retry:
                    _clean_owned_dir(owned_dir)
            except Exception:
                if clean_on_retry:
                    _clean_owned_dir(owned_dir)

    # Step B: Direct presigned S3 (ranged when large, single GET otherwise).
    if s3_url:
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
                    overlay=overlay,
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
                    overlay=overlay,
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
            if cache_missed and cache_warm_url:
                _trigger_cache_warm(cache_warm_url, s3_url)
            return
        except HttpStatusError as e:
            if clean_on_retry:
                _clean_owned_dir(owned_dir)
            if e.status == 404:
                raise RuntimeError(f"S3 restore ({part}) returned HTTP 404") from e
        except Exception:
            if clean_on_retry:
                _clean_owned_dir(owned_dir)

    if not base_url:
        raise RuntimeError(f"restore ({part}) failed without snapshot sidecar fallback")

    # Step C: Proxy fallback via snapshot sidecar.
    if wait_sidecar:
        _wait_sidecar_health(base_url)
    t_proxy = time.monotonic()
    proxy_target = f"{base_url.rstrip('/')}/restore?part={part}"
    b_cnt, r_cnt, ttfb_ms, dl_ms = _stream_url_to_tar(
        proxy_target,
        eff_comp,
        target_dir,
        headers={"X-Sbx-Snapshot-Token": token},
        connect_timeout=DEFAULT_CONNECT_TIMEOUT,
        read_timeout=read_timeout,
        max_retries=2,
        label=f"proxy:{part}",
        overlay=overlay,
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


def restore_layers(
    url: str,
    token_file: str,
    disk: str,
    restore_json_path: str,
    workers: int = 3,
    *,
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

    base_spec = spec.get("base")
    delta_spec = spec.get("delta")
    docker_spec = spec.get("docker")
    os.makedirs(os.path.join(disk, "upper"), exist_ok=True)
    os.makedirs(os.path.join(disk, "docker"), exist_ok=True)

    tasks: list[tuple[str, str, str, str]] = []
    has_base = isinstance(base_spec, dict) and bool(base_spec.get("compression"))
    if has_base:
        base_dir = os.path.join(disk, "base")
        os.makedirs(base_dir, exist_ok=True)
        tasks.append(("base", str(base_spec["compression"]), base_dir, base_dir))
    if isinstance(delta_spec, dict) and delta_spec.get("compression"):
        tasks.append(("delta", str(delta_spec["compression"]), disk, os.path.join(disk, "upper")))
    if isinstance(docker_spec, dict) and docker_spec.get("compression"):
        tasks.append(("docker", str(docker_spec["compression"]), disk, os.path.join(disk, "docker")))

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
                )
                for part, comp, target, owned in tasks
            ]
            for fut in as_completed(futs):
                fut.result()

    if has_base:
        os.makedirs(os.path.join(disk, "base", "upper"), exist_ok=True)
        # Backwards compatibility for v1 snapshots that archived upper/ and docker/ in one blob.
        if not docker_spec:
            legacy_docker = os.path.join(disk, "base", "docker")
            dest_docker = os.path.join(disk, "docker")
            if os.path.isdir(legacy_docker):
                dest_empty = not os.path.exists(dest_docker) or (os.path.isdir(dest_docker) and not os.listdir(dest_docker))
                if dest_empty:
                    if os.path.isdir(dest_docker):
                        os.rmdir(dest_docker)
                    shutil.move(legacy_docker, dest_docker)


def restore_overlay(
    url: str,
    token_file: str,
    target_dir: str,
    overlay_json_path: str,
    *,
    direct_json_path: str = "",
    range_threshold: int = DEFAULT_RANGE_THRESHOLD,
    range_chunk: int = DEFAULT_RANGE_CHUNK,
    range_workers: int = DEFAULT_RANGE_WORKERS,
    read_timeout: float = DEFAULT_READ_TIMEOUT,
    proxy_only: bool = False,
) -> None:
    """Download and extract an async overlay archive onto target_dir without deleting existing files."""
    with open(overlay_json_path, encoding="utf-8") as f:
        spec = json.load(f)
    compression = str(spec.get("compression") or "zstd")

    direct_spec: dict | None = None
    if direct_json_path and os.path.isfile(direct_json_path) and os.path.getsize(direct_json_path) > 0:
        with open(direct_json_path, encoding="utf-8") as f:
            loaded = json.load(f)
            if isinstance(loaded, dict):
                direct_spec = loaded

    token = ""
    if token_file and os.path.isfile(token_file):
        with open(token_file, encoding="utf-8") as f:
            token = f.read().strip()

    _restore_one(
        url,
        token,
        "overlay",
        compression,
        target_dir,
        target_dir,
        range_threshold=range_threshold,
        range_chunk=range_chunk,
        range_workers=range_workers,
        read_timeout=read_timeout,
        proxy_only=proxy_only,
        clean_on_retry=False,
        overlay=True,
        direct_spec=direct_spec,
        wait_sidecar=bool(url),
    )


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
) -> tuple[str, int]:
    scheme, host, port, _netloc, target = _url_parts(url)
    headers = {"Content-Type": content_type, "Content-Length": str(len(data))}
    last_err: Exception | None = None
    stale_retried = False
    retries = 0

    for _attempt in range(max_retries + 1):
        reused = False
        try:
            conn, reused = _HTTP_POOL.acquire(scheme, host, port, min(connect_timeout, timeout))
            conn.request("PUT", target, body=data, headers=headers)
            if conn.sock is not None:
                try:
                    conn.sock.settimeout(timeout)
                except OSError:
                    pass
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
) -> int:
    parsed = urllib.parse.urlsplit(base_url.rstrip("/"))
    scheme = parsed.scheme or "http"
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if scheme == "https" else 80)
    base_path = parsed.path.rstrip("/")
    target = f"{base_path}/upload?id={urllib.parse.quote(snap_id)}&compression={compression}&part={part}"
    total = 0

    conn = _open_conn(scheme, host, port, timeout)
    try:
        conn.putrequest("PUT", target)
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


def upload_stream(
    url: str,
    token_file: str,
    snap_id: str,
    compression: str,
    part: str,
    *,
    part_size_bytes: int = DEFAULT_PART_SIZE,
    workers: int = DEFAULT_UPLOAD_WORKERS,
    timeout: float = 60.0,
    proxy_only: bool = False,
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

    # Single-PUT fast path (or proxy if <= part_size).
    if len(first_chunk) <= part_size_bytes:
        total_bytes = len(first_chunk)
        if proxy_only:
            _proxy_upload_stream(url, token, snap_id, compression, part, [first_chunk], None, timeout)
            ms = int((time.monotonic() - t0) * 1000)
            _timing(phase="upload_part", id=snap_id, part=part, mode="proxy", comp=compression, bytes=total_bytes, parts=1, retries=0, upload_ms=ms)
            return {"mode": "proxy", "sizeBytes": total_bytes, "parts": 1}

        status, init = _sidecar_json(
            "POST",
            url,
            f"/presign/upload/init?id={q_id}&compression={compression}&part={part}&mode=single",
            token,
            timeout=15.0,
        )
        if status == 404 and init.get("error") == "not found":
            _proxy_upload_stream(url, token, snap_id, compression, part, [first_chunk], None, timeout)
            ms = int((time.monotonic() - t0) * 1000)
            _timing(phase="upload_part", id=snap_id, part=part, mode="proxy", comp=compression, bytes=total_bytes, parts=1, retries=0, upload_ms=ms)
            return {"mode": "proxy", "sizeBytes": total_bytes, "parts": 1}
        if status != 200 or not isinstance(init.get("url"), str):
            raise RuntimeError(f"POST /presign/upload/init returned HTTP {status}: {init}")

        s3_url = str(init["url"])
        content_type = str(init.get("contentType") or ("application/zstd" if compression == "zstd" else "application/gzip"))

        try:
            _, retries = _put_bytes_with_retry(
                s3_url,
                first_chunk,
                content_type,
                connect_timeout=DEFAULT_CONNECT_TIMEOUT,
                timeout=timeout,
                expect_etag=False,
            )
        except Exception:
            _abort_part_best_effort(url, token, snap_id, part)
            _proxy_upload_stream(url, token, snap_id, compression, part, [first_chunk], None, timeout)
            ms = int((time.monotonic() - t0) * 1000)
            _timing(phase="upload_part", id=snap_id, part=part, mode="proxy", comp=compression, bytes=total_bytes, parts=1, retries=0, upload_ms=ms)
            return {"mode": "proxy", "sizeBytes": total_bytes, "parts": 1}

        fin_status, fin = _sidecar_json(
            "POST",
            url,
            f"/presign/upload/finish?id={q_id}&part={part}",
            token,
            body_obj={"sizeBytes": total_bytes},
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
        total_bytes = _proxy_upload_stream(url, token, snap_id, compression, part, [part1, bytes(carry)], stream, timeout)
        ms = int((time.monotonic() - t0) * 1000)
        _timing(phase="upload_part", id=snap_id, part=part, mode="proxy", comp=compression, bytes=total_bytes, parts=0, retries=0, upload_ms=ms)
        return {"mode": "proxy", "sizeBytes": total_bytes, "parts": 0}

    status, init = _sidecar_json(
        "POST",
        url,
        f"/presign/upload/init?id={q_id}&compression={compression}&part={part}&mode=multipart&parts=16",
        token,
        timeout=15.0,
    )
    if status == 404 and init.get("error") == "not found":
        total_bytes = _proxy_upload_stream(url, token, snap_id, compression, part, [part1, bytes(carry)], stream, timeout)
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
        proxy_bytes = _proxy_upload_stream(url, token, snap_id, compression, part, buffered, stream, timeout)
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

    fin_status, fin = _sidecar_json(
        "POST",
        url,
        f"/presign/upload/finish?id={q_id}&part={part}",
        token,
        body_obj={"sizeBytes": total_bytes, "parts": uploaded_parts},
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
    p_plan.add_argument("--rebase-delta-bytes", type=int, default=DEFAULT_REBASE_DELTA_BYTES)
    p_plan.add_argument("--min-rebase-bytes", type=int, default=DEFAULT_MIN_REBASE_BYTES)
    p_plan.add_argument("--rebase-ratio", type=float, default=DEFAULT_REBASE_RATIO)
    p_plan.add_argument("--shell", action="store_true")

    p_merge = sub.add_parser("merge")
    p_merge.add_argument("--disk", required=True)
    p_merge.add_argument("--dest", required=True)
    p_merge.add_argument("--opaque-xattr", default="trusted.overlay.opaque")
    p_merge.add_argument("--whiteout-xattr", default="")

    p_stage_overlay = sub.add_parser("stage-overlay")
    p_stage_overlay.add_argument("--disk", required=True)
    p_stage_overlay.add_argument("--root", required=True)
    p_stage_overlay.add_argument("--dest", required=True)
    p_stage_overlay.add_argument("--path", action="append", default=[])

    p_restore = sub.add_parser("restore")
    p_restore.add_argument("--url", required=True)
    p_restore.add_argument("--token-file", required=True)
    p_restore.add_argument("--disk", required=True)
    p_restore.add_argument("--restore-json", required=True)
    p_restore.add_argument("--workers", type=int, default=3)
    p_restore.add_argument("--range-threshold-bytes", type=int, default=DEFAULT_RANGE_THRESHOLD)
    p_restore.add_argument("--range-chunk-bytes", type=int, default=DEFAULT_RANGE_CHUNK)
    p_restore.add_argument("--range-workers", type=int, default=DEFAULT_RANGE_WORKERS)
    p_restore.add_argument("--read-timeout", type=float, default=DEFAULT_READ_TIMEOUT)
    p_restore.add_argument("--proxy-only", action="store_true")

    p_restore_overlay = sub.add_parser("restore-overlay")
    p_restore_overlay.add_argument("--url", default="")
    p_restore_overlay.add_argument("--token-file", default="")
    p_restore_overlay.add_argument("--target", required=True)
    p_restore_overlay.add_argument("--overlay-json", required=True)
    p_restore_overlay.add_argument("--direct-json", default="")
    p_restore_overlay.add_argument("--range-threshold-bytes", type=int, default=DEFAULT_RANGE_THRESHOLD)
    p_restore_overlay.add_argument("--range-chunk-bytes", type=int, default=DEFAULT_RANGE_CHUNK)
    p_restore_overlay.add_argument("--range-workers", type=int, default=DEFAULT_RANGE_WORKERS)
    p_restore_overlay.add_argument("--read-timeout", type=float, default=DEFAULT_READ_TIMEOUT)
    p_restore_overlay.add_argument("--proxy-only", action="store_true")

    p_upload = sub.add_parser("upload")
    p_upload.add_argument("--url", required=True)
    p_upload.add_argument("--token-file", required=True)
    p_upload.add_argument("--id", required=True)
    p_upload.add_argument("--compression", choices=("zstd", "gzip"), required=True)
    p_upload.add_argument("--part", choices=("upper", "docker"), default="upper")
    p_upload.add_argument("--part-size-bytes", type=int, default=DEFAULT_PART_SIZE)
    p_upload.add_argument("--workers", type=int, default=DEFAULT_UPLOAD_WORKERS)
    p_upload.add_argument("--timeout", type=float, default=60.0)
    p_upload.add_argument("--proxy-only", action="store_true")

    args = parser.parse_args(argv)
    if args.cmd == "docker-digest":
        print(compute_docker_digest(args.dir))
        return 0

    if args.cmd == "plan":
        res = plan_snapshot(
            args.disk,
            args.meta or None,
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
        else:
            print(json.dumps(res))
        return 0

    if args.cmd == "merge":
        merge_layers(
            args.disk,
            args.dest,
            opaque_xattr=args.opaque_xattr,
            whiteout_xattr=args.whiteout_xattr,
        )
        return 0

    if args.cmd == "stage-overlay":
        stage_overlay(args.disk, args.root, args.dest, paths=args.path or None)
        return 0

    if args.cmd == "restore":
        restore_layers(
            args.url,
            args.token_file,
            args.disk,
            args.restore_json,
            workers=args.workers,
            range_threshold=args.range_threshold_bytes,
            range_chunk=args.range_chunk_bytes,
            range_workers=args.range_workers,
            read_timeout=args.read_timeout,
            proxy_only=args.proxy_only,
        )
        return 0

    if args.cmd == "restore-overlay":
        restore_overlay(
            args.url,
            args.token_file,
            args.target,
            args.overlay_json,
            direct_json_path=args.direct_json,
            range_threshold=args.range_threshold_bytes,
            range_chunk=args.range_chunk_bytes,
            range_workers=args.range_workers,
            read_timeout=args.read_timeout,
            proxy_only=args.proxy_only,
        )
        return 0

    if args.cmd == "upload":
        upload_stream(
            args.url,
            args.token_file,
            args.id,
            args.compression,
            args.part,
            part_size_bytes=args.part_size_bytes,
            workers=args.workers,
            timeout=args.timeout,
            proxy_only=args.proxy_only,
        )
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
