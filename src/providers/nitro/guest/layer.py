"""Overlayfs snapshot layer helper for AWS Nitro Sandboxes.

Python 3.12 standard library only. Handles:
  docker-digest <dir>
  plan          --disk DIR --meta FILE [--max-depth 5] [--rebase-delta-bytes ...]
  merge         --disk DIR --layers-count N --dest STAGE [--opaque-xattr trusted.overlay.opaque]
  restore       --url URL --token-file FILE --disk DIR --layers-json FILE [--workers 4]
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import http.client
import json
import os
import shlex
import shutil
import stat
import subprocess
import sys
import urllib.parse


STREAM_CHUNK = 262_144
DEFAULT_MAX_DEPTH = 5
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
    max_depth: int = DEFAULT_MAX_DEPTH,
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

    layer_count = int(meta.get("layer_count") or 0)
    depth = int(meta.get("depth") or 0)
    base_bytes = int(meta.get("base_bytes") or 0)
    cum_delta_bytes = int(meta.get("cum_delta_bytes") or 0)
    has_docker = bool(meta.get("has_docker") or False)
    restore_docker_digest = str(meta.get("docker_digest") or "")

    upper_bytes = measure_upper_bytes(os.path.join(disk, "upper"))
    docker_digest = compute_docker_digest(os.path.join(disk, "docker"))

    next_depth = depth + 1
    if layer_count == 0:
        kind, reason = "base", "initial"
    elif next_depth > max_depth:
        kind, reason = "base", "max_depth"
    elif upper_bytes >= rebase_delta_bytes:
        kind, reason = "base", "large_delta"
    elif base_bytes > 0 and upper_bytes >= max(min_rebase_bytes, base_bytes):
        kind, reason = "base", "delta_exceeds_base"
    elif base_bytes > 0 and cum_delta_bytes >= max(min_rebase_bytes, int(base_bytes * rebase_ratio)):
        kind, reason = "base", "cumulative_ratio"
    else:
        kind, reason = "delta", "incremental"

    if docker_digest == "":
        docker_mode = "none"
    elif kind == "delta" and has_docker and docker_digest == restore_docker_digest:
        docker_mode = "inherit"
    else:
        docker_mode = "new"

    needs_merge = kind == "base" and layer_count > 0
    return {
        "kind": kind,
        "reason": reason,
        "needs_merge": needs_merge,
        "docker_mode": docker_mode,
        "docker_digest": docker_digest,
        "upper_bytes": upper_bytes,
        "layer_count": layer_count,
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


def _copy_entry(src: str, dst: str, st: os.stat_result) -> None:
    mode = st.st_mode
    if stat.S_ISLNK(mode):
        try:
            os.link(src, dst, follow_symlinks=False)
            return
        except OSError:
            os.symlink(os.readlink(src), dst)
            _apply_owner_and_mode(st, dst, is_symlink=True)
            _copy_xattrs(src, dst)
            try:
                os.utime(dst, ns=(st.st_atime_ns, st.st_mtime_ns), follow_symlinks=False)
            except (OSError, NotImplementedError):
                pass
            return

    # Fast path: hardlink preserves content, mode, uid/gid, timestamps, device nodes, and xattrs.
    try:
        os.link(src, dst)
        return
    except OSError:
        pass

    if stat.S_ISREG(mode):
        shutil.copyfile(src, dst, follow_symlinks=False)
        _apply_owner_and_mode(st, dst)
        _copy_xattrs(src, dst)
        try:
            os.utime(dst, ns=(st.st_atime_ns, st.st_mtime_ns))
        except OSError:
            pass
    elif stat.S_ISFIFO(mode):
        os.mkfifo(dst, stat.S_IMODE(mode))
        _apply_owner_and_mode(st, dst)
        _copy_xattrs(src, dst)
    elif stat.S_ISCHR(mode) or stat.S_ISBLK(mode):
        os.mknod(dst, mode, st.st_rdev)
        _apply_owner_and_mode(st, dst)
        _copy_xattrs(src, dst)


def merge_layers(
    disk: str,
    layers_count: int,
    dest: str,
    *,
    opaque_xattr: str = "trusted.overlay.opaque",
    whiteout_xattr: str = "",
) -> str:
    """Merge layers 0..layers_count-1 + current upper into dest/upper and return dest/upper."""
    sources = [os.path.join(disk, "layers", str(i), "upper") for i in range(layers_count)]
    sources.append(os.path.join(disk, "upper"))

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


# ---------------------------------------------------------------- parallel restore


def _decompress_argv(compression: str) -> list[str]:
    if compression == "zstd":
        return ["zstd", "-d", "-c"]
    if compression == "gzip":
        return ["pigz", "-d", "-c"] if shutil.which("pigz") else ["gzip", "-d", "-c"]
    raise ValueError(f"unsupported compression: {compression}")


def _restore_one(base_url: str, token: str, query_str: str, compression: str, target_dir: str) -> None:
    os.makedirs(target_dir, exist_ok=True)
    parsed = urllib.parse.urlsplit(base_url)
    base_path = parsed.path.rstrip("/")
    req_path = f"{base_path}/restore?{query_str}"
    conn_cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    conn = conn_cls(parsed.hostname or "127.0.0.1", port, timeout=600)

    decomp: subprocess.Popen[bytes] | None = None
    tar_proc: subprocess.Popen[bytes] | None = None
    try:
        conn.request("GET", req_path, headers={"X-Sbx-Snapshot-Token": token})
        resp = conn.getresponse()
        if resp.status != 200:
            err_body = resp.read().decode("utf-8", errors="replace")[:300]
            raise RuntimeError(f"GET /restore?{query_str} returned HTTP {resp.status}: {err_body}")

        effective_comp = (resp.getheader("X-Sbx-Compression") or compression or "zstd").strip()
        decomp = subprocess.Popen(
            _decompress_argv(effective_comp),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        tar_proc = subprocess.Popen(
            ["tar", "--xattrs", "--xattrs-include=*", "--numeric-owner", "-xf", "-", "-C", target_dir],
            stdin=decomp.stdout,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        assert decomp.stdout is not None
        decomp.stdout.close()
        assert decomp.stdin is not None
        try:
            while True:
                chunk = resp.read(STREAM_CHUNK)
                if not chunk:
                    break
                decomp.stdin.write(chunk)
            decomp.stdin.close()
        except BrokenPipeError:
            pass

        _, tar_err = tar_proc.communicate()
        decomp_rc = decomp.wait()
        decomp_err = decomp.stderr.read() if decomp.stderr else b""
        if decomp_rc != 0:
            raise RuntimeError(f"decompress ({query_str}) exit {decomp_rc}: {decomp_err.decode(errors='replace').strip()}")
        if tar_proc.returncode != 0:
            raise RuntimeError(f"tar ({query_str}) exit {tar_proc.returncode}: {tar_err.decode(errors='replace').strip()}")
    finally:
        conn.close()
        for proc in (tar_proc, decomp):
            if proc is not None and proc.poll() is None:
                proc.kill()
                proc.wait()


def restore_layers(url: str, token_file: str, disk: str, layers_json_path: str, workers: int = 4) -> None:
    with open(token_file, encoding="utf-8") as f:
        token = f.read().strip()
    with open(layers_json_path, encoding="utf-8") as f:
        spec = json.load(f)

    layers = list(spec.get("layers") or [])
    docker_spec = spec.get("docker")
    tasks: list[tuple[str, str, str]] = []
    for item in layers:
        idx = int(item["index"])
        comp = str(item.get("compression") or "zstd")
        tasks.append((f"index={idx}", comp, os.path.join(disk, "layers", str(idx))))
    if isinstance(docker_spec, dict) and docker_spec.get("compression"):
        tasks.append(("docker=1", str(docker_spec["compression"]), disk))

    if tasks:
        max_workers = max(1, min(workers, len(tasks)))
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futs = [pool.submit(_restore_one, url, token, q, comp, target) for q, comp, target in tasks]
            for fut in as_completed(futs):
                fut.result()

    for item in layers:
        idx = int(item["index"])
        os.makedirs(os.path.join(disk, "layers", str(idx), "upper"), exist_ok=True)

    # Backwards compatibility for v1 snapshots that archived upper/ and docker/ in one blob.
    if layers and not docker_spec:
        legacy_docker = os.path.join(disk, "layers", "0", "docker")
        dest_docker = os.path.join(disk, "docker")
        if os.path.isdir(legacy_docker):
            dest_empty = not os.path.exists(dest_docker) or (os.path.isdir(dest_docker) and not os.listdir(dest_docker))
            if dest_empty:
                if os.path.isdir(dest_docker):
                    os.rmdir(dest_docker)
                shutil.move(legacy_docker, dest_docker)


# ---------------------------------------------------------------- CLI


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="layer.py")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_dd = sub.add_parser("docker-digest")
    p_dd.add_argument("dir")

    p_plan = sub.add_parser("plan")
    p_plan.add_argument("--disk", required=True)
    p_plan.add_argument("--meta", default="")
    p_plan.add_argument("--max-depth", type=int, default=DEFAULT_MAX_DEPTH)
    p_plan.add_argument("--rebase-delta-bytes", type=int, default=DEFAULT_REBASE_DELTA_BYTES)
    p_plan.add_argument("--min-rebase-bytes", type=int, default=DEFAULT_MIN_REBASE_BYTES)
    p_plan.add_argument("--rebase-ratio", type=float, default=DEFAULT_REBASE_RATIO)
    p_plan.add_argument("--shell", action="store_true")

    p_merge = sub.add_parser("merge")
    p_merge.add_argument("--disk", required=True)
    p_merge.add_argument("--layers-count", type=int, required=True)
    p_merge.add_argument("--dest", required=True)
    p_merge.add_argument("--opaque-xattr", default="trusted.overlay.opaque")
    p_merge.add_argument("--whiteout-xattr", default="")

    p_restore = sub.add_parser("restore")
    p_restore.add_argument("--url", required=True)
    p_restore.add_argument("--token-file", required=True)
    p_restore.add_argument("--disk", required=True)
    p_restore.add_argument("--layers-json", required=True)
    p_restore.add_argument("--workers", type=int, default=4)

    args = parser.parse_args(argv)
    if args.cmd == "docker-digest":
        print(compute_docker_digest(args.dir))
        return 0

    if args.cmd == "plan":
        res = plan_snapshot(
            args.disk,
            args.meta or None,
            max_depth=args.max_depth,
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
            print(f"SBX_LAYER_COUNT={int(res['layer_count'])}")
        else:
            print(json.dumps(res))
        return 0

    if args.cmd == "merge":
        merge_layers(
            args.disk,
            args.layers_count,
            args.dest,
            opaque_xattr=args.opaque_xattr,
            whiteout_xattr=args.whiteout_xattr,
        )
        return 0

    if args.cmd == "restore":
        restore_layers(args.url, args.token_file, args.disk, args.layers_json, workers=args.workers)
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
