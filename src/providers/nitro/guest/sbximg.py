"""SBXIMG1 packed-chunk image format builder, inspector, and unpacker for AWS Nitro Sandboxes.

Python 3.12 standard library only (uses ctypes -> libzstd with zstd CLI / raw fallback).

Binary layout (little-endian):
  [0..16)                  Header: magic("SBXIMG1\\0"), u16 version(1), u16 flags, u32 chunk_size
  [16..toc_offset)         Concatenated independent Zstd/raw chunks
  [toc_offset..end-64)     TOC payload (Zstd-compressed if FLAG_TOC_ZSTD)
  [end-64..end)            Fixed 64-byte Footer (toc_offset, sizes, sha256_lo, crc32, magic)
"""

from __future__ import annotations

import argparse
from collections import OrderedDict, deque
from concurrent.futures import Future, ThreadPoolExecutor
import ctypes
import ctypes.util
import errno
import hashlib
import http.client
import json
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
import zlib


MAGIC = b"SBXIMG1\x00"
FORMAT_VERSION = 1
TOC_MAGIC = 0x31434F54  # "TOC1"

FLAG_TOC_ZSTD = 0x0001
FLAG_CHUNK_CRC32 = 0x0002

INODE_FLAG_OPAQUE = 0x0001
INODE_FLAG_WHITEOUT = 0x0002

CHUNK_FLAG_ZSTD = 0x0001
CHUNK_IDX_ZERO = 0xFFFFFFFF

DEFAULT_CHUNK_SIZE = 128 * 1024  # 128 KiB
MIN_CHUNK_SIZE = 512
MAX_CHUNK_SIZE = 16 * 1024 * 1024
MAX_TOC_COMP_BYTES = 256 * 1024 * 1024
MAX_TOC_RAW_BYTES = 512 * 1024 * 1024
DEFAULT_TOC_HINT_BYTES = 512 * 1024
DEFAULT_COALESCE_BYTES = 2 * 1024 * 1024
DEFAULT_UNPACK_CACHE_BYTES = 32 * 1024 * 1024
MAX_UNPACK_WINDOW_BYTES = 4 * 1024 * 1024

DT_FIFO = 1
DT_CHR = 2
DT_DIR = 4
DT_BLK = 6
DT_REG = 8
DT_LNK = 10

HEADER_STRUCT = struct.Struct("<8sHHI")  # 16 bytes
FOOTER_STRUCT = struct.Struct("<QQQIIIIQII8s")  # 64 bytes
TOC_HDR_STRUCT = struct.Struct("<IIIIIIIIQQ")  # 48 bytes
INODE_STRUCT = struct.Struct("<QqIIIIIIIIIIQ")  # 64 bytes
DENTRY_STRUCT = struct.Struct("<IIHBBI")  # 16 bytes
XATTR_STRUCT = struct.Struct("<IHHII")  # 16 bytes
EXTENT_STRUCT = struct.Struct("<IIII")  # 16 bytes
CHUNK_STRUCT = struct.Struct("<QIIII")  # 24 bytes

CONTENT_RANGE_RE = re.compile(r"^bytes\s+(\d+)-(\d+)/(\d+|\*)\Z", re.I)

THROWAWAY_DIRS = (
    "tmp",
    "var/tmp",
    "var/cache/apt/archives/partial",
    "var/lib/apt/lists",
    "var/log/journal",
)


def is_throwaway(rel: str) -> bool:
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
    return rel.lstrip("/") in THROWAWAY_DIRS


def fnv1a_32(data: bytes) -> int:
    h = 0x811C9DC5
    for b in data:
        h = ((h ^ b) * 0x01000193) & 0xFFFFFFFF
    return h


def encode_portable_rdev(rdev: int) -> int:
    if rdev == 0:
        return 0
    maj = os.major(rdev)
    minr = os.minor(rdev)
    return ((maj & 0xFFF) << 20) | (minr & 0xFFFFF)


def decode_portable_rdev(val: int) -> int:
    if val == 0:
        return 0
    return os.makedev((val >> 20) & 0xFFF, val & 0xFFFFF)


# ---------------------------------------------------------------- Zstd backend (ctypes -> CLI -> raw)


class _ZstdLib:
    def __init__(self) -> None:
        self._lib = None
        self._has_cctx = False
        self._has_dctx = False
        self._local = threading.local()
        candidates = []
        found = ctypes.util.find_library("zstd")
        if found:
            candidates.append(found)
        candidates.extend(("libzstd.so.1", "libzstd.so", "libzstd.1.dylib", "libzstd.dylib"))
        for name in candidates:
            try:
                lib = ctypes.CDLL(name)
                if hasattr(lib, "ZSTD_compressBound") and hasattr(lib, "ZSTD_isError") and hasattr(lib, "ZSTD_getErrorName"):
                    self._configure(lib)
                    self._lib = lib
                    break
            except OSError:
                continue
        self._zstd_bin = shutil.which("zstd")

    def _configure(self, lib: ctypes.CDLL) -> None:
        lib.ZSTD_compressBound.argtypes = [ctypes.c_size_t]
        lib.ZSTD_compressBound.restype = ctypes.c_size_t
        lib.ZSTD_isError.argtypes = [ctypes.c_size_t]
        lib.ZSTD_isError.restype = ctypes.c_uint
        lib.ZSTD_getErrorName.argtypes = [ctypes.c_size_t]
        lib.ZSTD_getErrorName.restype = ctypes.c_char_p

        if hasattr(lib, "ZSTD_createCCtx") and hasattr(lib, "ZSTD_compressCCtx") and hasattr(lib, "ZSTD_freeCCtx"):
            lib.ZSTD_createCCtx.argtypes = []
            lib.ZSTD_createCCtx.restype = ctypes.c_void_p
            lib.ZSTD_freeCCtx.argtypes = [ctypes.c_void_p]
            lib.ZSTD_freeCCtx.restype = ctypes.c_size_t
            lib.ZSTD_compressCCtx.argtypes = [
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_size_t,
                ctypes.c_void_p,
                ctypes.c_size_t,
                ctypes.c_int,
            ]
            lib.ZSTD_compressCCtx.restype = ctypes.c_size_t
            self._has_cctx = True
        elif hasattr(lib, "ZSTD_compress"):
            lib.ZSTD_compress.argtypes = [
                ctypes.c_void_p,
                ctypes.c_size_t,
                ctypes.c_void_p,
                ctypes.c_size_t,
                ctypes.c_int,
            ]
            lib.ZSTD_compress.restype = ctypes.c_size_t

        if hasattr(lib, "ZSTD_createDCtx") and hasattr(lib, "ZSTD_decompressDCtx") and hasattr(lib, "ZSTD_freeDCtx"):
            lib.ZSTD_createDCtx.argtypes = []
            lib.ZSTD_createDCtx.restype = ctypes.c_void_p
            lib.ZSTD_freeDCtx.argtypes = [ctypes.c_void_p]
            lib.ZSTD_freeDCtx.restype = ctypes.c_size_t
            lib.ZSTD_decompressDCtx.argtypes = [
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_size_t,
                ctypes.c_void_p,
                ctypes.c_size_t,
            ]
            lib.ZSTD_decompressDCtx.restype = ctypes.c_size_t
            self._has_dctx = True
        elif hasattr(lib, "ZSTD_decompress"):
            lib.ZSTD_decompress.argtypes = [
                ctypes.c_void_p,
                ctypes.c_size_t,
                ctypes.c_void_p,
                ctypes.c_size_t,
            ]
            lib.ZSTD_decompress.restype = ctypes.c_size_t

    def available(self) -> bool:
        return self._lib is not None or self._zstd_bin is not None

    def _cctx(self) -> int | None:
        if not self._has_cctx or self._lib is None:
            return None
        ctx = getattr(self._local, "cctx", None)
        if not ctx:
            ctx = self._lib.ZSTD_createCCtx()
            self._local.cctx = ctx
        return ctx

    def _dctx(self) -> int | None:
        if not self._has_dctx or self._lib is None:
            return None
        ctx = getattr(self._local, "dctx", None)
        if not ctx:
            ctx = self._lib.ZSTD_createDCtx()
            self._local.dctx = ctx
        return ctx

    def compress(self, data: bytes, level: int = 1) -> bytes | None:
        if not data:
            return b""
        if self._lib is not None:
            bound = int(self._lib.ZSTD_compressBound(len(data)))
            dst = ctypes.create_string_buffer(bound)
            src = ctypes.create_string_buffer(data, len(data))
            cctx = self._cctx()
            if cctx:
                rc = int(self._lib.ZSTD_compressCCtx(cctx, dst, bound, src, len(data), int(level)))
            else:
                rc = int(self._lib.ZSTD_compress(dst, bound, src, len(data), int(level)))
            if self._lib.ZSTD_isError(rc):
                err = self._lib.ZSTD_getErrorName(rc)
                raise RuntimeError(f"zstd compress failed: {err.decode(errors='replace') if err else rc}")
            return dst.raw[:rc]
        if self._zstd_bin:
            proc = subprocess.run(
                [self._zstd_bin, f"-{max(1, min(19, int(level)))}", "-c", "-q"],
                input=data,
                capture_output=True,
                check=False,
            )
            if proc.returncode != 0:
                raise RuntimeError(f"zstd CLI compress failed ({proc.returncode}): {proc.stderr.decode(errors='replace')}")
            return proc.stdout
        return None

    def decompress(self, data: bytes, raw_size: int) -> bytes:
        if raw_size == 0:
            return b""
        if self._lib is not None:
            dst = ctypes.create_string_buffer(raw_size)
            src = ctypes.create_string_buffer(data, len(data))
            dctx = self._dctx()
            if dctx:
                rc = int(self._lib.ZSTD_decompressDCtx(dctx, dst, raw_size, src, len(data)))
            else:
                rc = int(self._lib.ZSTD_decompress(dst, raw_size, src, len(data)))
            if self._lib.ZSTD_isError(rc):
                err = self._lib.ZSTD_getErrorName(rc)
                raise RuntimeError(f"zstd decompress failed: {err.decode(errors='replace') if err else rc}")
            if rc != raw_size:
                raise RuntimeError(f"zstd decompress size mismatch: got {rc}, expected {raw_size}")
            return dst.raw[:rc]
        if self._zstd_bin:
            proc = subprocess.run(
                [self._zstd_bin, "-d", "-c", "-q"],
                input=data,
                capture_output=True,
                check=False,
            )
            if proc.returncode != 0:
                raise RuntimeError(f"zstd CLI decompress failed ({proc.returncode}): {proc.stderr.decode(errors='replace')}")
            if len(proc.stdout) != raw_size:
                raise RuntimeError(f"zstd CLI decompress size mismatch: got {len(proc.stdout)}, expected {raw_size}")
            return proc.stdout
        raise RuntimeError("zstd library and CLI unavailable to decompress chunk")


_ZSTD = _ZstdLib()


# ---------------------------------------------------------------- String/value interning & chunk compressor


class _InternTable:
    def __init__(self) -> None:
        self.buf = bytearray()
        self.offsets: dict[bytes, int] = {}

    def intern(self, data: bytes) -> tuple[int, int]:
        if not data:
            return 0, 0
        off = self.offsets.get(data)
        if off is None:
            off = len(self.buf)
            self.buf.extend(data)
            self.offsets[data] = off
        return off, len(data)


def _compress_chunk_task(raw: bytes, level: int) -> tuple[bytes, int, bytes, int, bool]:
    sha = hashlib.sha256(raw).digest()
    crc = zlib.crc32(raw) & 0xFFFFFFFF
    raw_len = len(raw)
    comp = _ZSTD.compress(raw, level=level)
    if comp is not None and len(comp) < raw_len:
        return sha, crc, comp, raw_len, True
    return sha, crc, raw, raw_len, False


def _write_all(stream, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(view):
        n = stream.write(view[written:])
        if n is None:
            written = len(view)
            break
        if n <= 0:
            raise OSError("short write to sbximg output stream")
        written += n


# ---------------------------------------------------------------- Packing


def _collect_xattrs(path: str) -> list[tuple[bytes, bytes]]:
    try:
        names = sorted(os.listxattr(path, follow_symlinks=False))
    except (OSError, AttributeError):
        return []
    out: list[tuple[bytes, bytes]] = []
    for name in names:
        try:
            val = os.getxattr(path, name, follow_symlinks=False)
        except OSError:
            continue
        name_b = name.encode("utf-8", errors="surrogateescape") if isinstance(name, str) else bytes(name)
        out.append((name_b, bytes(val)))
    return out


def pack_dir(
    src_dir: str,
    out_stream,
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    level: int = 1,
    workers: int = 4,
    exclude_throwaway: bool = True,
    meta_out: str | None = None,
) -> dict[str, int]:
    """Pack directory `src_dir` into SBXIMG1 format on `out_stream` in a single forward pass."""
    if chunk_size < MIN_CHUNK_SIZE or chunk_size > MAX_CHUNK_SIZE:
        raise ValueError(f"invalid chunk_size: {chunk_size}")
    if not os.path.isdir(src_dir):
        raise FileNotFoundError(f"source directory not found: {src_dir}")
    src_dir = os.path.realpath(src_dir)

    t0 = time.monotonic()
    pack_flags = FLAG_CHUNK_CRC32 | (FLAG_TOC_ZSTD if _ZSTD.available() else 0)
    header = HEADER_STRUCT.pack(MAGIC, FORMAT_VERSION, pack_flags, chunk_size)
    _write_all(out_stream, header)
    current_offset = len(header)

    strings = _InternTable()
    xattr_vals = _InternTable()

    # Inode records stored as mutable lists for compact O(1) patching:
    # [size, mtime_ns, mode, uid, gid, nlink, rdev, first_child, child_count, first_xattr, xattr_count, flags]
    inodes: list[list[int]] = []
    # For directories: temporary list of (name_bytes, dtype, child_ino) before flattening sorted dentries
    dir_children: dict[int, list[tuple[bytes, int, int]]] = {}
    # xattrs per inode index (0-based): flattened in inode order into xattr table
    inode_xattrs: list[list[tuple[int, int, int, int]]] = []
    # extents: mutable list of [chunk_idx, in_chunk_off, length, reserved]
    extents: list[list[int]] = []
    # chunks: list of (file_offset, comp_size, raw_size, crc32, flags)
    chunks: list[tuple[int, int, int, int, int]] = []
    chunk_dedup: dict[bytes, int] = {}
    dedup_saved = 0
    total_logical_bytes = 0

    seen_hardlinks: dict[tuple[int, int], int] = {}
    max_workers = max(1, int(workers))
    max_inflight = max(max_workers * 4, 4)
    pending_queue: deque[tuple[Future[tuple[bytes, int, bytes, int, bool]], list[tuple[int, int]]]] = deque()
    small_buf = bytearray()
    small_targets: list[tuple[int, int]] = []

    def drain_one(pool: ThreadPoolExecutor) -> None:
        nonlocal current_offset, dedup_saved
        fut, targets = pending_queue.popleft()
        sha, crc, payload, raw_len, is_zstd = fut.result()
        cidx = chunk_dedup.get(sha)
        if cidx is None:
            cidx = len(chunks)
            chunk_dedup[sha] = cidx
            _write_all(out_stream, payload)
            chunks.append((current_offset, len(payload), raw_len, crc, CHUNK_FLAG_ZSTD if is_zstd else 0))
            current_offset += len(payload)
        else:
            dedup_saved += 1
        for ext_idx, in_off in targets:
            extents[ext_idx][0] = cidx
            extents[ext_idx][1] = in_off

    def submit_chunk(pool: ThreadPoolExecutor, raw: bytes, targets: list[tuple[int, int]]) -> None:
        while len(pending_queue) >= max_inflight:
            drain_one(pool)
        fut = pool.submit(_compress_chunk_task, raw, level)
        pending_queue.append((fut, targets))

    def flush_small(pool: ThreadPoolExecutor) -> None:
        if not small_buf:
            return
        raw = bytes(small_buf)
        targets = list(small_targets)
        small_buf.clear()
        small_targets.clear()
        submit_chunk(pool, raw, targets)

    def alloc_inode(st: os.stat_result, path: str, *, force_mode: int | None = None) -> int:
        x_list = _collect_xattrs(path)
        flags = 0
        encoded_xattrs: list[tuple[int, int, int, int]] = []
        for n_b, v_b in x_list:
            if n_b == b"trusted.overlay.opaque" and v_b == b"y":
                flags |= INODE_FLAG_OPAQUE
            n_off, n_len = strings.intern(n_b)
            v_off, v_len = xattr_vals.intern(v_b)
            encoded_xattrs.append((n_off, n_len, v_off, v_len))

        mode = force_mode if force_mode is not None else st.st_mode
        rdev_enc = 0
        if stat.S_ISCHR(mode) or stat.S_ISBLK(mode):
            rdev_enc = encode_portable_rdev(st.st_rdev)
            if stat.S_ISCHR(mode) and rdev_enc == 0:
                flags |= INODE_FLAG_WHITEOUT

        ino = len(inodes) + 1
        init_nlink = 2 if stat.S_ISDIR(mode) else 0
        inodes.append(
            [
                st.st_size if stat.S_ISREG(mode) else 0,
                int(st.st_mtime_ns),
                int(mode),
                int(st.st_uid),
                int(st.st_gid),
                init_nlink,
                rdev_enc,
                0,
                0,
                0,
                0,
                flags,
            ]
        )
        inode_xattrs.append(encoded_xattrs)
        return ino

    root_st = os.lstat(src_dir)
    root_ino = alloc_inode(root_st, src_dir)
    dir_children[root_ino] = []

    with ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="sbximg-z") as pool:

        def walk_dir(cur_path: str, parent_ino: int, rel_prefix: str) -> None:
            nonlocal total_logical_bytes
            try:
                entries = sorted(os.scandir(cur_path), key=lambda e: os.fsencode(e.name))
            except FileNotFoundError:
                return
            child_list = dir_children.setdefault(parent_ino, [])

            for entry in entries:
                name_b = os.fsencode(entry.name)
                if name_b in (b".", b"..") or len(name_b) > 65535:
                    continue
                rel = f"{rel_prefix}/{entry.name}" if rel_prefix else entry.name
                if exclude_throwaway and is_throwaway(rel):
                    continue
                full = entry.path
                try:
                    st = os.lstat(full)
                except FileNotFoundError:
                    continue

                mode = st.st_mode
                if stat.S_ISSOCK(mode):
                    continue

                if stat.S_ISDIR(mode):
                    c_ino = alloc_inode(st, full)
                    dir_children[c_ino] = []
                    inodes[parent_ino - 1][5] += 1  # parent nlink++
                    child_list.append((name_b, DT_DIR, c_ino))
                    if exclude_throwaway and _is_throwaway_tree(rel):
                        continue
                    walk_dir(full, c_ino, rel)
                    continue

                # Non-directory: preserve hardlinks when st_nlink > 1.
                hl_key = (st.st_dev, st.st_ino)
                if st.st_nlink > 1 and hl_key in seen_hardlinks:
                    c_ino = seen_hardlinks[hl_key]
                    inodes[c_ino - 1][5] += 1
                    c_mode = inodes[c_ino - 1][2]
                    if stat.S_ISLNK(c_mode):
                        dtype = DT_LNK
                    elif stat.S_ISCHR(c_mode):
                        dtype = DT_CHR
                    elif stat.S_ISBLK(c_mode):
                        dtype = DT_BLK
                    elif stat.S_ISFIFO(c_mode):
                        dtype = DT_FIFO
                    else:
                        dtype = DT_REG
                    child_list.append((name_b, dtype, c_ino))
                    continue

                if stat.S_ISLNK(mode):
                    try:
                        target_raw = os.fsencode(os.readlink(full))
                    except FileNotFoundError:
                        continue
                    c_ino = alloc_inode(st, full)
                    t_off, t_len = strings.intern(target_raw)
                    inodes[c_ino - 1][0] = t_len
                    inodes[c_ino - 1][7] = t_off
                    inodes[c_ino - 1][8] = t_len
                    inodes[c_ino - 1][5] = 1
                    if st.st_nlink > 1:
                        seen_hardlinks[hl_key] = c_ino
                    child_list.append((name_b, DT_LNK, c_ino))
                    continue

                if stat.S_ISFIFO(mode) or stat.S_ISCHR(mode) or stat.S_ISBLK(mode):
                    c_ino = alloc_inode(st, full)
                    inodes[c_ino - 1][5] = 1
                    if st.st_nlink > 1:
                        seen_hardlinks[hl_key] = c_ino
                    dtype = DT_FIFO if stat.S_ISFIFO(mode) else (DT_CHR if stat.S_ISCHR(mode) else DT_BLK)
                    child_list.append((name_b, dtype, c_ino))
                    continue

                if not stat.S_ISREG(mode):
                    continue

                open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                try:
                    fd = os.open(full, open_flags)
                except OSError as exc:
                    if exc.errno in (errno.ENOENT, errno.ELOOP, errno.ENXIO, errno.ENOTDIR):
                        continue
                    raise
                try:
                    fst = os.fstat(fd)
                    if not stat.S_ISREG(fst.st_mode):
                        os.close(fd)
                        continue
                    hl_key = (fst.st_dev, fst.st_ino)
                    if fst.st_nlink > 1 and hl_key in seen_hardlinks:
                        os.close(fd)
                        c_ino = seen_hardlinks[hl_key]
                        inodes[c_ino - 1][5] += 1
                        child_list.append((name_b, DT_REG, c_ino))
                        continue
                    f = os.fdopen(fd, "rb")
                except Exception:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                    continue

                c_ino = alloc_inode(fst, full)
                inodes[c_ino - 1][5] = 1
                if fst.st_nlink > 1:
                    seen_hardlinks[hl_key] = c_ino
                child_list.append((name_b, DT_REG, c_ino))

                ext_start = len(extents)
                actual_size = 0
                try:
                    first = f.read(chunk_size)
                    if not first:
                        actual_size = 0
                    else:
                        second = f.read(chunk_size)
                        if not second:
                            actual_size = len(first)
                            total_logical_bytes += actual_size
                            if first.count(0) == actual_size:
                                extents.append([CHUNK_IDX_ZERO, 0, actual_size, 0])
                            else:
                                if len(small_buf) + actual_size > chunk_size and small_buf:
                                    flush_small(pool)
                                in_off = len(small_buf)
                                small_buf.extend(first)
                                ext_idx = len(extents)
                                extents.append([0, in_off, actual_size, 0])
                                small_targets.append((ext_idx, in_off))
                        else:
                            for blk in (first, second):
                                actual_size += len(blk)
                                total_logical_bytes += len(blk)
                                if blk.count(0) == len(blk):
                                    extents.append([CHUNK_IDX_ZERO, 0, len(blk), 0])
                                else:
                                    ext_idx = len(extents)
                                    extents.append([0, 0, len(blk), 0])
                                    submit_chunk(pool, blk, [(ext_idx, 0)])
                            while True:
                                block = f.read(chunk_size)
                                if not block:
                                    break
                                actual_size += len(block)
                                total_logical_bytes += len(block)
                                if block.count(0) == len(block):
                                    extents.append([CHUNK_IDX_ZERO, 0, len(block), 0])
                                else:
                                    ext_idx = len(extents)
                                    extents.append([0, 0, len(block), 0])
                                    submit_chunk(pool, block, [(ext_idx, 0)])
                finally:
                    f.close()

                inodes[c_ino - 1][0] = actual_size
                inodes[c_ino - 1][7] = ext_start if len(extents) > ext_start else 0
                inodes[c_ino - 1][8] = len(extents) - ext_start

        walk_dir(src_dir, root_ino, "")
        flush_small(pool)
        while pending_queue:
            drain_one(pool)

    # Flatten dentries (sorted lexicographically per directory) and xattrs into TOC tables.
    dentries: list[tuple[int, int, int, int, int]] = []
    for ino_idx in range(len(inodes)):
        ino_num = ino_idx + 1
        ino_rec = inodes[ino_idx]
        if stat.S_ISDIR(ino_rec[2]):
            children = dir_children.get(ino_num, [])
            children.sort(key=lambda item: item[0])
            ino_rec[7] = len(dentries)
            ino_rec[8] = len(children)
            for name_b, dtype, child_ino in children:
                n_off, n_len = strings.intern(name_b)
                dentries.append((child_ino, n_off, n_len, dtype, fnv1a_32(name_b)))

    flat_xattrs: list[tuple[int, int, int, int]] = []
    for ino_idx in range(len(inodes)):
        xlist = inode_xattrs[ino_idx]
        inodes[ino_idx][9] = len(flat_xattrs) if xlist else 0
        inodes[ino_idx][10] = len(xlist)
        flat_xattrs.extend(xlist)

    toc_hdr = TOC_HDR_STRUCT.pack(
        TOC_MAGIC,
        len(inodes),
        len(dentries),
        len(flat_xattrs),
        len(extents),
        len(chunks),
        len(strings.buf),
        len(xattr_vals.buf),
        total_logical_bytes,
        0,
    )

    toc_parts: list[bytes] = [toc_hdr]
    toc_parts.extend(
        INODE_STRUCT.pack(
            rec[0], rec[1], rec[2], rec[3], rec[4], rec[5], rec[6], rec[7], rec[8], rec[9], rec[10], rec[11], 0
        )
        for rec in inodes
    )
    toc_parts.extend(DENTRY_STRUCT.pack(c_ino, n_off, n_len, dtype, 0, nhash) for c_ino, n_off, n_len, dtype, nhash in dentries)
    toc_parts.extend(XATTR_STRUCT.pack(n_off, n_len, 0, v_off, v_len) for n_off, n_len, v_off, v_len in flat_xattrs)
    toc_parts.extend(EXTENT_STRUCT.pack(c_idx, in_off, length, 0) for c_idx, in_off, length, _ in extents)
    toc_parts.extend(CHUNK_STRUCT.pack(foff, csz, rsz, crc, flg) for foff, csz, rsz, crc, flg in chunks)
    toc_parts.append(bytes(strings.buf))
    toc_parts.append(bytes(xattr_vals.buf))
    toc_raw = b"".join(toc_parts)

    toc_offset = current_offset
    toc_flags = FLAG_CHUNK_CRC32
    toc_payload = toc_raw
    if pack_flags & FLAG_TOC_ZSTD:
        comp_toc = _ZSTD.compress(toc_raw, level=level)
        if comp_toc is not None and len(comp_toc) < len(toc_raw):
            toc_payload = comp_toc
            toc_flags |= FLAG_TOC_ZSTD

    _write_all(out_stream, toc_payload)
    toc_sha256_lo = int.from_bytes(hashlib.sha256(toc_payload).digest()[:8], "little")
    footer_head = struct.pack(
        "<QQQIIIIQI",
        toc_offset,
        len(toc_payload),
        len(toc_raw),
        chunk_size,
        toc_flags,
        len(inodes),
        len(chunks),
        toc_sha256_lo,
        FORMAT_VERSION,
    )
    footer_crc32 = zlib.crc32(footer_head) & 0xFFFFFFFF
    footer = footer_head + struct.pack("<I8s", footer_crc32, MAGIC)
    file_size = toc_offset + len(toc_payload) + len(footer)
    toc_fetch_hint = len(toc_payload) + len(footer)
    summary = {
        "fileSizeBytes": file_size,
        "tocOffset": toc_offset,
        "tocCompBytes": len(toc_payload),
        "tocRawBytes": len(toc_raw),
        "tocFetchHintBytes": toc_fetch_hint,
        "inodeCount": len(inodes),
        "dentryCount": len(dentries),
        "extentCount": len(extents),
        "chunkCount": len(chunks),
        "dedupSavedChunks": dedup_saved,
        "totalLogicalBytes": total_logical_bytes,
        "chunkSize": chunk_size,
        "packMs": int((time.monotonic() - t0) * 1000),
    }
    if meta_out:
        parent = os.path.dirname(meta_out)
        if parent:
            os.makedirs(parent, exist_ok=True)
        tmp_meta = f"{meta_out}.{os.getpid()}.tmp"
        with open(tmp_meta, "w", encoding="utf-8") as mf:
            json.dump(summary, mf, separators=(",", ":"))
            mf.write("\n")
        os.replace(tmp_meta, meta_out)
    _write_all(out_stream, footer)
    if hasattr(out_stream, "flush"):
        out_stream.flush()
    return summary


# ---------------------------------------------------------------- TOC Parser & Reader


def parse_footer(buf: bytes) -> dict[str, int]:
    if len(buf) != FOOTER_STRUCT.size:
        raise ValueError(f"invalid footer length {len(buf)}")
    (
        toc_offset,
        toc_comp_size,
        toc_raw_size,
        chunk_size,
        flags,
        inode_count,
        chunk_count,
        toc_sha256_lo,
        version,
        footer_crc32,
        magic,
    ) = FOOTER_STRUCT.unpack(buf)
    if magic != MAGIC:
        raise ValueError("invalid SBXIMG1 footer magic")
    if version != FORMAT_VERSION:
        raise ValueError(f"unsupported SBXIMG1 version: {version}")
    calc_crc = zlib.crc32(buf[:52]) & 0xFFFFFFFF
    if calc_crc != footer_crc32:
        raise ValueError(f"SBXIMG1 footer CRC32 mismatch ({calc_crc:#x} != {footer_crc32:#x})")
    if (
        toc_offset < HEADER_STRUCT.size
        or chunk_size < MIN_CHUNK_SIZE
        or chunk_size > MAX_CHUNK_SIZE
        or toc_comp_size == 0
        or toc_comp_size > MAX_TOC_COMP_BYTES
        or toc_raw_size < TOC_HDR_STRUCT.size
        or toc_raw_size > MAX_TOC_RAW_BYTES
        or inode_count == 0
    ):
        raise ValueError("invalid SBXIMG1 footer dimensions")
    return {
        "tocOffset": toc_offset,
        "tocCompBytes": toc_comp_size,
        "tocRawBytes": toc_raw_size,
        "chunkSize": chunk_size,
        "flags": flags,
        "inodeCount": inode_count,
        "chunkCount": chunk_count,
        "tocSha256Lo": toc_sha256_lo,
        "version": version,
    }


def decode_toc(toc_payload: bytes, footer: dict[str, int]) -> dict[str, object]:
    chunk_size = int(footer.get("chunkSize", 0))
    toc_comp_size = int(footer.get("tocCompBytes", 0))
    toc_raw_size = int(footer.get("tocRawBytes", 0))
    if chunk_size < MIN_CHUNK_SIZE or chunk_size > MAX_CHUNK_SIZE:
        raise ValueError(f"invalid TOC chunkSize: {chunk_size}")
    if toc_comp_size <= 0 or toc_comp_size > MAX_TOC_COMP_BYTES:
        raise ValueError(f"invalid TOC compressed size: {toc_comp_size}")
    if toc_raw_size < TOC_HDR_STRUCT.size or toc_raw_size > MAX_TOC_RAW_BYTES:
        raise ValueError(f"invalid TOC raw size: {toc_raw_size}")
    if len(toc_payload) != toc_comp_size:
        raise ValueError(f"TOC payload length mismatch: {len(toc_payload)} != {toc_comp_size}")
    calc_lo = int.from_bytes(hashlib.sha256(toc_payload).digest()[:8], "little")
    if calc_lo != footer["tocSha256Lo"]:
        raise ValueError("SBXIMG1 TOC SHA-256 mismatch")

    if footer["flags"] & FLAG_TOC_ZSTD:
        toc_raw = _ZSTD.decompress(toc_payload, toc_raw_size)
    else:
        if len(toc_payload) != toc_raw_size:
            raise ValueError("uncompressed TOC length mismatch")
        toc_raw = toc_payload

    if len(toc_raw) < TOC_HDR_STRUCT.size:
        raise ValueError("TOC shorter than header")
    (
        toc_magic,
        inode_count,
        dentry_count,
        xattr_count,
        extent_count,
        chunk_count,
        str_size,
        xval_size,
        total_logical_bytes,
        _reserved,
    ) = TOC_HDR_STRUCT.unpack_from(toc_raw, 0)
    if toc_magic != TOC_MAGIC:
        raise ValueError(f"invalid TOC magic: {toc_magic:#x}")
    if inode_count != footer["inodeCount"] or chunk_count != footer["chunkCount"]:
        raise ValueError("TOC header counts do not match footer")

    expected_len = (
        TOC_HDR_STRUCT.size
        + inode_count * INODE_STRUCT.size
        + dentry_count * DENTRY_STRUCT.size
        + xattr_count * XATTR_STRUCT.size
        + extent_count * EXTENT_STRUCT.size
        + chunk_count * CHUNK_STRUCT.size
        + str_size
        + xval_size
    )
    if expected_len != len(toc_raw):
        raise ValueError(f"TOC size mismatch: expected {expected_len}, got {len(toc_raw)}")

    off = TOC_HDR_STRUCT.size
    inodes = [INODE_STRUCT.unpack_from(toc_raw, off + i * INODE_STRUCT.size) for i in range(inode_count)]
    off += inode_count * INODE_STRUCT.size
    dentries = [DENTRY_STRUCT.unpack_from(toc_raw, off + i * DENTRY_STRUCT.size) for i in range(dentry_count)]
    off += dentry_count * DENTRY_STRUCT.size
    xattrs = [XATTR_STRUCT.unpack_from(toc_raw, off + i * XATTR_STRUCT.size) for i in range(xattr_count)]
    off += xattr_count * XATTR_STRUCT.size
    extents = [EXTENT_STRUCT.unpack_from(toc_raw, off + i * EXTENT_STRUCT.size) for i in range(extent_count)]
    off += extent_count * EXTENT_STRUCT.size
    chunks = [CHUNK_STRUCT.unpack_from(toc_raw, off + i * CHUNK_STRUCT.size) for i in range(chunk_count)]
    off += chunk_count * CHUNK_STRUCT.size
    strings = toc_raw[off : off + str_size]
    off += str_size
    xattr_values = toc_raw[off : off + xval_size]

    # Strict bounds validation against malformed TOCs.
    if inode_count == 0 or not stat.S_ISDIR(inodes[0][2]):
        raise ValueError("TOC root inode 1 must be a directory")

    toc_offset = int(footer["tocOffset"])
    for foff, csz, rsz, _crc, _flg in chunks:
        if foff < HEADER_STRUCT.size or csz == 0 or foff + csz > toc_offset or rsz > chunk_size:
            raise ValueError("invalid chunk descriptor in TOC")

    for rec in inodes:
        mode = rec[2]
        first_c, cnt_c = rec[7], rec[8]
        first_x, cnt_x = rec[9], rec[10]
        if first_x + cnt_x > xattr_count:
            raise ValueError("xattr range out of bounds")
        if stat.S_ISDIR(mode):
            if first_c + cnt_c > dentry_count:
                raise ValueError("dentry range out of bounds")
        elif stat.S_ISREG(mode):
            if first_c + cnt_c > extent_count:
                raise ValueError("extent range out of bounds")
        elif stat.S_ISLNK(mode):
            if first_c + cnt_c > str_size:
                raise ValueError("symlink target out of bounds")

    for c_ino, n_off, n_len, _dt, _res, _nh in dentries:
        if c_ino == 0 or c_ino > inode_count:
            raise ValueError("dentry child_ino out of bounds")
        if n_off + n_len > str_size:
            raise ValueError("dentry name out of bounds")
        name_b = strings[n_off : n_off + n_len]
        if not name_b or name_b in (b".", b"..") or b"/" in name_b or b"\x00" in name_b:
            raise ValueError("unsafe dentry name in TOC")

    # Validate per-directory child name uniqueness, root non-child invariant, single-parent dirs, and acyclicity.
    in_degree: dict[int, int] = {}
    for ino_idx, rec in enumerate(inodes):
        if not stat.S_ISDIR(rec[2]):
            continue
        cur_ino = ino_idx + 1
        fc, cc = rec[7], rec[8]
        seen_names: set[bytes] = set()
        for d_idx in range(fc, fc + cc):
            c_ino, n_off, n_len, _dt, _res, _nh = dentries[d_idx]
            if c_ino == 1:
                raise ValueError("root inode 1 cannot appear as a child dentry")
            name_b = strings[n_off : n_off + n_len]
            if name_b in seen_names:
                raise ValueError(f"duplicate dentry name in dir inode {cur_ino}")
            seen_names.add(name_b)
            if stat.S_ISDIR(inodes[c_ino - 1][2]):
                deg = in_degree.get(c_ino, 0) + 1
                if deg > 1:
                    raise ValueError(f"directory has multiple parents at inode {c_ino}")
                in_degree[c_ino] = deg

    # 3-color iterative DFS (0=unvisited, 1=visiting, 2=done) across all directory inodes.
    color: dict[int, int] = {}
    for ino_idx, rec in enumerate(inodes):
        if not stat.S_ISDIR(rec[2]):
            continue
        start_ino = ino_idx + 1
        if color.get(start_ino, 0) != 0:
            continue
        dfs: list[tuple[int, int]] = [(start_ino, 0)]
        while dfs:
            cur_ino, state = dfs.pop()
            if state == 1:
                color[cur_ino] = 2
                continue
            st_c = color.get(cur_ino, 0)
            if st_c == 2:
                continue
            if st_c == 1:
                raise ValueError(f"directory cycle at inode {cur_ino}")
            color[cur_ino] = 1
            dfs.append((cur_ino, 1))
            d_rec = inodes[cur_ino - 1]
            fc, cc = d_rec[7], d_rec[8]
            for d_idx in range(fc, fc + cc):
                c_ino = dentries[d_idx][0]
                if stat.S_ISDIR(inodes[c_ino - 1][2]):
                    cs = color.get(c_ino, 0)
                    if cs == 1:
                        raise ValueError(f"directory cycle to inode {c_ino}")
                    if cs == 0:
                        dfs.append((c_ino, 0))

    for n_off, n_len, _flg, v_off, v_len in xattrs:
        if n_off + n_len > str_size or v_off + v_len > xval_size:
            raise ValueError("xattr name/val out of bounds")

    for c_idx, in_off, length, _res in extents:
        if c_idx != CHUNK_IDX_ZERO:
            if c_idx >= chunk_count:
                raise ValueError("extent chunk_idx out of bounds")
            raw_sz = chunks[c_idx][2]
            if in_off + length > raw_sz:
                raise ValueError("extent offset/length exceeds chunk raw_size")

    return {
        "footer": footer,
        "chunkSize": footer["chunkSize"],
        "flags": footer["flags"],
        "totalLogicalBytes": total_logical_bytes,
        "inodes": inodes,
        "dentries": dentries,
        "xattrs": xattrs,
        "extents": extents,
        "chunks": chunks,
        "strings": strings,
        "xattrValues": xattr_values,
    }


def _http_range_get(
    url: str,
    range_spec: str,
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 15.0,
) -> tuple[bytes, int, int | None]:
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme or "http"
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if scheme == "https" else 80)
    target = parsed.path or "/"
    if parsed.query:
        target = f"{target}?{parsed.query}"
    req_headers = dict(headers or {})
    req_headers["Range"] = range_spec

    last_err: Exception | None = None
    for attempt in range(3):
        conn = http.client.HTTPSConnection(host, port, timeout=timeout) if scheme == "https" else http.client.HTTPConnection(host, port, timeout=timeout)
        try:
            conn.request("GET", target, headers=req_headers)
            resp = conn.getresponse()
            body = resp.read()
            if resp.status not in (200, 206):
                if resp.status in (500, 502, 503, 504) and attempt < 2:
                    time.sleep(0.1 * (2**attempt))
                    continue
                raise RuntimeError(f"Range GET {range_spec} failed with HTTP {resp.status}: {body[:200].decode(errors='replace')}")
            total_size: int | None = None
            r_start = 0
            if resp.status == 206:
                cr = (resp.getheader("Content-Range") or "").strip()
                m = CONTENT_RANGE_RE.match(cr)
                if not m:
                    raise RuntimeError(f"Range GET {range_spec} returned 206 without valid Content-Range: {cr!r}")
                r_start = int(m.group(1))
                r_end = int(m.group(2))
                if m.group(3) != "*":
                    total_size = int(m.group(3))
                if r_end < r_start or len(body) != (r_end - r_start + 1):
                    raise RuntimeError(
                        f"Range GET {range_spec} Content-Range mismatch ({cr!r}, body={len(body)})"
                    )
            else:
                r_start = 0
                total_size = len(body)
            return body, r_start, total_size
        except Exception as e:
            last_err = e
            if attempt < 2:
                time.sleep(0.1 * (2**attempt))
                continue
            break
        finally:
            try:
                conn.close()
            except Exception:
                pass
    raise RuntimeError(f"Range GET {range_spec} failed: {last_err}")


def read_toc_from_file(path: str) -> tuple[dict[str, object], int]:
    st = os.stat(path)
    file_size = st.st_size
    if file_size < HEADER_STRUCT.size + FOOTER_STRUCT.size:
        raise ValueError(f"file too small to be SBXIMG1: {file_size}")
    with open(path, "rb") as f:
        hdr = f.read(HEADER_STRUCT.size)
        magic, ver, _flags, _cs = HEADER_STRUCT.unpack(hdr)
        if magic != MAGIC or ver != FORMAT_VERSION:
            raise ValueError("invalid SBXIMG1 header")
        f.seek(file_size - FOOTER_STRUCT.size)
        footer = parse_footer(f.read(FOOTER_STRUCT.size))
        if footer["tocOffset"] + footer["tocCompBytes"] + FOOTER_STRUCT.size != file_size:
            raise ValueError("SBXIMG1 TOC offset/size does not match file size")
        f.seek(footer["tocOffset"])
        toc_payload = f.read(footer["tocCompBytes"])
    return decode_toc(toc_payload, footer), file_size


def read_toc_from_url(
    url: str,
    *,
    toc_hint_bytes: int = DEFAULT_TOC_HINT_BYTES,
    headers: dict[str, str] | None = None,
    timeout: float = 15.0,
) -> tuple[dict[str, object], int]:
    hint = max(FOOTER_STRUCT.size, int(toc_hint_bytes or DEFAULT_TOC_HINT_BYTES))
    suffix, r_start, total_size = _http_range_get(url, f"bytes=-{hint}", headers=headers, timeout=timeout)
    if len(suffix) < FOOTER_STRUCT.size:
        raise ValueError("suffix response shorter than footer")
    footer = parse_footer(suffix[-FOOTER_STRUCT.size :])
    toc_offset = footer["tocOffset"]
    toc_comp = footer["tocCompBytes"]
    file_size = toc_offset + toc_comp + FOOTER_STRUCT.size
    if total_size is not None and total_size != file_size:
        raise ValueError(f"remote file size mismatch: {total_size} != {file_size}")
    suffix_start = file_size - len(suffix)
    if suffix_start < 0 or r_start != suffix_start:
        raise ValueError(f"suffix range start mismatch: got {r_start}, expected {suffix_start}")
    if toc_offset >= suffix_start:
        rel = toc_offset - suffix_start
        if rel + toc_comp > len(suffix) - FOOTER_STRUCT.size:
            raise ValueError("TOC payload truncated in suffix response")
        toc_payload = suffix[rel : rel + toc_comp]
    else:
        missing_end = suffix_start - 1
        expected_prefix = missing_end - toc_offset + 1
        prefix, p_start, p_total = _http_range_get(url, f"bytes={toc_offset}-{missing_end}", headers=headers, timeout=timeout)
        if p_total is not None and p_total != file_size:
            raise ValueError(f"prefix file size mismatch: {p_total} != {file_size}")
        if p_start != toc_offset:
            if p_start == 0 and len(prefix) >= toc_offset + expected_prefix:
                prefix = prefix[toc_offset : toc_offset + expected_prefix]
            else:
                raise ValueError(f"prefix range start mismatch: got {p_start}, expected {toc_offset}")
        if len(prefix) != expected_prefix:
            raise ValueError(f"short TOC prefix fetch: got {len(prefix)}, expected {expected_prefix}")
        needed_from_suffix = toc_comp - len(prefix)
        if needed_from_suffix < 0 or needed_from_suffix > len(suffix) - FOOTER_STRUCT.size:
            raise ValueError("TOC prefix/suffix splice out of bounds")
        toc_payload = prefix + suffix[:needed_from_suffix]
    return decode_toc(toc_payload, footer), file_size


def _toc_summary(toc: dict[str, object], file_size: int) -> dict[str, int]:
    footer = toc["footer"]
    assert isinstance(footer, dict)
    return {
        "fileSizeBytes": file_size,
        "tocOffset": int(footer["tocOffset"]),
        "tocCompBytes": int(footer["tocCompBytes"]),
        "tocRawBytes": int(footer["tocRawBytes"]),
        "tocFetchHintBytes": int(footer["tocCompBytes"]) + FOOTER_STRUCT.size,
        "inodeCount": int(footer["inodeCount"]),
        "dentryCount": len(toc["dentries"]),  # type: ignore[arg-type]
        "extentCount": len(toc["extents"]),  # type: ignore[arg-type]
        "chunkCount": int(footer["chunkCount"]),
        "totalLogicalBytes": int(toc["totalLogicalBytes"]),  # type: ignore[arg-type]
        "chunkSize": int(toc["chunkSize"]),  # type: ignore[arg-type]
        "flags": int(toc["flags"]),  # type: ignore[arg-type]
    }


def inspect_file(path: str) -> dict[str, int]:
    toc, file_size = read_toc_from_file(path)
    return _toc_summary(toc, file_size)


def inspect_url(url: str, *, toc_hint_bytes: int = DEFAULT_TOC_HINT_BYTES, headers: dict[str, str] | None = None, timeout: float = 15.0) -> dict[str, int]:
    toc, file_size = read_toc_from_url(url, toc_hint_bytes=toc_hint_bytes, headers=headers, timeout=timeout)
    return _toc_summary(toc, file_size)


# ---------------------------------------------------------------- Unpacking (FUSE-less fallback)


def _decode_chunk(raw_payload: bytes, chunk_desc: tuple[int, int, int, int, int], verify_crc: bool) -> bytes:
    _foff, csz, rsz, crc, flg = chunk_desc
    if len(raw_payload) != csz:
        raise ValueError(f"chunk length mismatch: {len(raw_payload)} != {csz}")
    raw = _ZSTD.decompress(raw_payload, rsz) if (flg & CHUNK_FLAG_ZSTD) else raw_payload
    if len(raw) != rsz:
        raise ValueError(f"chunk decompressed length mismatch: {len(raw)} != {rsz}")
    if verify_crc:
        got_crc = zlib.crc32(raw) & 0xFFFFFFFF
        if got_crc != crc:
            raise ValueError(f"chunk CRC32 mismatch ({got_crc:#x} != {crc:#x})")
    return raw


def _apply_meta_and_xattrs_fd(
    target: int | str,
    rec: tuple[int, ...],
    xattrs: list[tuple[int, int, int, int, int]],
    strings: bytes,
    xvals: bytes,
    *,
    dir_fd: int | None = None,
    is_symlink: bool = False,
) -> None:
    _, mtime_ns, mode, uid, gid, _nlink, _rdev, _fc, _cc, fx, cx, _flg, _res = rec
    if isinstance(target, int):
        try:
            os.fchown(target, uid, gid)
        except OSError:
            pass
        if not is_symlink:
            try:
                os.fchmod(target, stat.S_IMODE(mode))
            except OSError:
                pass
        for i in range(fx, fx + cx):
            n_off, n_len, _xf, v_off, v_len = xattrs[i]
            name = strings[n_off : n_off + n_len].decode("utf-8", errors="surrogateescape")
            val = xvals[v_off : v_off + v_len]
            try:
                os.setxattr(target, name, val)
            except (OSError, AttributeError, ValueError):
                pass
        try:
            os.utime(target, ns=(mtime_ns, mtime_ns))
        except (OSError, NotImplementedError, ValueError):
            pass
        return

    try:
        os.chown(target, uid, gid, dir_fd=dir_fd, follow_symlinks=False)
    except OSError:
        pass
    if not is_symlink:
        try:
            os.chmod(target, stat.S_IMODE(mode), dir_fd=dir_fd)
        except (OSError, NotImplementedError):
            pass
    elif cx > 0 and dir_fd is not None and sys.platform.startswith("linux"):
        proc_path = f"/proc/self/fd/{dir_fd}/{target}"
        for i in range(fx, fx + cx):
            n_off, n_len, _xf, v_off, v_len = xattrs[i]
            name = strings[n_off : n_off + n_len].decode("utf-8", errors="surrogateescape")
            val = xvals[v_off : v_off + v_len]
            try:
                os.setxattr(proc_path, name, val, follow_symlinks=False)
            except (OSError, AttributeError):
                pass
    if not is_symlink and cx > 0 and dir_fd is None:
        for i in range(fx, fx + cx):
            n_off, n_len, _xf, v_off, v_len = xattrs[i]
            name = strings[n_off : n_off + n_len].decode("utf-8", errors="surrogateescape")
            val = xvals[v_off : v_off + v_len]
            try:
                os.setxattr(target, name, val, follow_symlinks=False)
            except (OSError, AttributeError):
                pass
    try:
        os.utime(target, ns=(mtime_ns, mtime_ns), dir_fd=dir_fd, follow_symlinks=False)
    except (OSError, NotImplementedError, ValueError):
        pass


class _DictChunkReader:
    def __init__(self, chunk_map: dict[int, bytes]) -> None:
        self._map = chunk_map

    def get(self, cid: int) -> bytes:
        return self._map[cid]

    def close(self) -> None:
        self._map.clear()


class _FileChunkReader:
    def __init__(
        self,
        src_path: str,
        chunks: list[tuple[int, int, int, int, int]],
        verify_crc: bool,
        *,
        max_cache_bytes: int = DEFAULT_UNPACK_CACHE_BYTES,
    ) -> None:
        self._f = open(src_path, "rb")
        self._chunks = chunks
        self._verify_crc = verify_crc
        self._max_cache_bytes = max(1, int(max_cache_bytes))
        self._lru: OrderedDict[int, bytes] = OrderedDict()
        self._cache_bytes = 0

    def get(self, cid: int) -> bytes:
        hit = self._lru.get(cid)
        if hit is not None:
            self._lru.move_to_end(cid)
            return hit
        desc = self._chunks[cid]
        self._f.seek(desc[0])
        comp = self._f.read(desc[1])
        raw = _decode_chunk(comp, desc, self._verify_crc)
        self._insert(cid, raw)
        return raw

    def _insert(self, cid: int, raw: bytes) -> None:
        if cid in self._lru:
            self._lru.move_to_end(cid)
            return
        rlen = len(raw)
        while self._lru and (self._cache_bytes + rlen > self._max_cache_bytes):
            _old_k, old_v = self._lru.popitem(last=False)
            self._cache_bytes -= len(old_v)
        self._lru[cid] = raw
        self._cache_bytes += rlen

    def close(self) -> None:
        try:
            self._f.close()
        finally:
            self._lru.clear()
            self._cache_bytes = 0


class _UrlChunkReader:
    def __init__(
        self,
        url: str,
        chunks: list[tuple[int, int, int, int, int]],
        needed_ids: list[int],
        verify_crc: bool,
        *,
        headers: dict[str, str] | None = None,
        workers: int = 4,
        timeout: float = 30.0,
        max_cache_bytes: int = DEFAULT_UNPACK_CACHE_BYTES,
    ) -> None:
        self._url = url
        self._chunks = chunks
        self._verify_crc = verify_crc
        self._headers = headers
        self._timeout = timeout
        self._max_cache_bytes = max(1, int(max_cache_bytes))
        self._lru: OrderedDict[int, bytes] = OrderedDict()
        self._cache_bytes = 0
        self._spans: list[tuple[int, int, list[int]]] = []
        self._chunk_to_span: dict[int, int] = {}
        self._high_water_span = 0
        self._pending: dict[int, Future[list[tuple[int, bytes]]]] = {}
        self._workers = max(1, min(8, int(workers)))

        if needed_ids:
            cur_ids: list[int] = [needed_ids[0]]
            span_start = chunks[needed_ids[0]][0]
            span_end = span_start + chunks[needed_ids[0]][1]
            for cid in needed_ids[1:]:
                foff, csz, _, _, _ = chunks[cid]
                if foff == span_end and (foff + csz - span_start) <= DEFAULT_COALESCE_BYTES:
                    cur_ids.append(cid)
                    span_end = foff + csz
                else:
                    s_idx = len(self._spans)
                    self._spans.append((span_start, span_end - 1, cur_ids))
                    for item in cur_ids:
                        self._chunk_to_span[item] = s_idx
                    cur_ids = [cid]
                    span_start = foff
                    span_end = foff + csz
            s_idx = len(self._spans)
            self._spans.append((span_start, span_end - 1, cur_ids))
            for item in cur_ids:
                self._chunk_to_span[item] = s_idx

        max_w = max(1, min(self._workers, max(1, len(self._spans))))
        self._pool: ThreadPoolExecutor | None = (
            ThreadPoolExecutor(max_workers=max_w, thread_name_prefix="sbximg-get")
            if max_w > 1 and len(self._spans) > 1
            else None
        )

    def _fetch_span(self, s: int, e: int, ids: list[int]) -> list[tuple[int, bytes]]:
        body, r_start, _ = _http_range_get(self._url, f"bytes={s}-{e}", headers=self._headers, timeout=self._timeout)
        expected = e - s + 1
        if r_start != s:
            if r_start == 0 and len(body) >= s + expected:
                body = body[s : s + expected]
            else:
                raise RuntimeError(f"range start mismatch for {s}-{e}: got {r_start}")
        if len(body) != expected:
            raise RuntimeError(f"short coalesced range {s}-{e}: got {len(body)}, expected {expected}")
        decoded: list[tuple[int, bytes]] = []
        for cid in ids:
            desc = self._chunks[cid]
            rel = desc[0] - s
            decoded.append((cid, _decode_chunk(body[rel : rel + desc[1]], desc, self._verify_crc)))
        return decoded

    def _store_items(self, items: list[tuple[int, bytes]], keep_last: int | None = None) -> None:
        for cid, raw in items:
            if cid in self._lru:
                self._lru.move_to_end(cid)
                continue
            rlen = len(raw)
            while self._lru and (self._cache_bytes + rlen > self._max_cache_bytes):
                if keep_last is not None and len(self._lru) == 1 and keep_last in self._lru:
                    break
                _old_k, old_v = self._lru.popitem(last=False)
                self._cache_bytes -= len(old_v)
            self._lru[cid] = raw
            self._cache_bytes += rlen
        if keep_last is not None and keep_last in self._lru:
            self._lru.move_to_end(keep_last)

    def _harvest_done(self) -> None:
        done_keys = [k for k, fut in self._pending.items() if fut.done()]
        for k in done_keys:
            res = self._pending.pop(k).result()
            self._store_items(res)

    def _schedule_lookahead(self, from_span: int) -> None:
        if self._pool is None:
            return
        max_inflight = self._workers
        cand = from_span + 1
        while len(self._pending) < max_inflight and cand < len(self._spans):
            if cand not in self._pending:
                first_cid = self._spans[cand][2][0]
                if first_cid not in self._lru:
                    self._pending[cand] = self._pool.submit(self._fetch_span, *self._spans[cand])
            cand += 1

    def get(self, cid: int) -> bytes:
        hit = self._lru.get(cid)
        if hit is not None:
            self._lru.move_to_end(cid)
            return hit

        self._harvest_done()
        hit = self._lru.get(cid)
        if hit is not None:
            self._lru.move_to_end(cid)
            return hit

        s_idx = self._chunk_to_span[cid]
        if s_idx in self._pending:
            self._schedule_lookahead(s_idx)
            res = self._pending.pop(s_idx).result()
            self._store_items(res, keep_last=cid)
            return self._lru[cid]

        if s_idx < self._high_water_span:
            desc = self._chunks[cid]
            res = self._fetch_span(desc[0], desc[0] + desc[1] - 1, [cid])
            self._store_items(res, keep_last=cid)
            return self._lru[cid]

        self._high_water_span = max(self._high_water_span, s_idx + 1)
        if self._pool is not None:
            self._pending[s_idx] = self._pool.submit(self._fetch_span, *self._spans[s_idx])
            self._schedule_lookahead(s_idx)
            res = self._pending.pop(s_idx).result()
        else:
            res = self._fetch_span(*self._spans[s_idx])
        self._store_items(res, keep_last=cid)
        return self._lru[cid]

    def close(self) -> None:
        try:
            for fut in self._pending.values():
                fut.cancel()
            self._pending.clear()
        finally:
            if self._pool is not None:
                self._pool.shutdown(wait=True)
                self._pool = None
            self._lru.clear()
            self._cache_bytes = 0


def _collect_needed_chunk_ids(toc: dict[str, object]) -> list[int]:
    inodes: list[tuple[int, ...]] = toc["inodes"]  # type: ignore[assignment]
    extents: list[tuple[int, ...]] = toc["extents"]  # type: ignore[assignment]
    needed: set[int] = set()
    for rec in inodes:
        if stat.S_ISREG(rec[2]):
            fc, cc = rec[7], rec[8]
            for i in range(fc, fc + cc):
                cidx = extents[i][0]
                if cidx != CHUNK_IDX_ZERO:
                    needed.add(cidx)
    return sorted(needed)


def _dir_open_flags() -> int:
    return os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)


def _rmtree_dir_fd(parent_fd: int, name: str) -> None:
    dflags = _dir_open_flags()
    stack: list[tuple[int, str, int, list[tuple[str, bool]] | None]] = []
    dfd = os.open(name, dflags, dir_fd=parent_fd)
    stack.append((parent_fd, name, dfd, None))
    while stack:
        pfd, dname, cur_fd, entries = stack[-1]
        if entries is None:
            items: list[tuple[str, bool]] = []
            with os.scandir(cur_fd) as it:
                for ent in it:
                    if ent.name in (".", ".."):
                        continue
                    items.append((ent.name, ent.is_dir(follow_symlinks=False)))
            stack[-1] = (pfd, dname, cur_fd, items)
            continue
        if entries:
            ename, is_dir = entries.pop()
            if is_dir:
                sub_fd = os.open(ename, dflags, dir_fd=cur_fd)
                stack.append((cur_fd, ename, sub_fd, None))
            else:
                os.unlink(ename, dir_fd=cur_fd)
            continue
        os.close(cur_fd)
        stack.pop()
        os.rmdir(dname, dir_fd=pfd)


def _remove_existing_at(parent_fd: int, name: str) -> None:
    try:
        os.unlink(name, dir_fd=parent_fd)
    except FileNotFoundError:
        return
    except (IsADirectoryError, PermissionError, OSError) as exc:
        if isinstance(exc, FileNotFoundError):
            return
        # On Linux EISDIR/EPERM and on macOS EPERM indicate a directory; confirm via O_DIRECTORY | O_NOFOLLOW.
        try:
            _rmtree_dir_fd(parent_fd, name)
        except (NotADirectoryError, OSError) as r_exc:
            if r_exc.errno == errno.ENOENT:
                return
            raise exc


def _open_or_mkdir_dir_fd(parent_fd: int, name: str) -> int:
    dflags = _dir_open_flags()
    try:
        return os.open(name, dflags, dir_fd=parent_fd)
    except OSError as exc:
        if exc.errno in (errno.ENOTDIR, errno.ELOOP):
            _remove_existing_at(parent_fd, name)
            os.mkdir(name, 0o755, dir_fd=parent_fd)
            return os.open(name, dflags, dir_fd=parent_fd)
        if exc.errno == errno.ENOENT:
            try:
                os.mkdir(name, 0o755, dir_fd=parent_fd)
            except FileExistsError:
                pass
            return os.open(name, dflags, dir_fd=parent_fd)
        raise


def _write_all_fd(fd: int, buf: memoryview | bytes) -> None:
    view = memoryview(buf)
    off = 0
    total = len(view)
    while off < total:
        n = os.write(fd, view[off:])
        if n <= 0:
            raise OSError("short write to unpacked file")
        off += n


def _unpack_with_fetcher(toc: dict[str, object], target_dir: str, chunk_provider) -> None:
    inodes: list[tuple[int, ...]] = toc["inodes"]  # type: ignore[assignment]
    dentries: list[tuple[int, ...]] = toc["dentries"]  # type: ignore[assignment]
    xattrs: list[tuple[int, int, int, int, int]] = toc["xattrs"]  # type: ignore[assignment]
    extents: list[tuple[int, ...]] = toc["extents"]  # type: ignore[assignment]
    strings: bytes = toc["strings"]  # type: ignore[assignment]
    xvals: bytes = toc["xattrValues"]  # type: ignore[assignment]

    if hasattr(chunk_provider, "get"):
        reader = chunk_provider
    else:
        needed = _collect_needed_chunk_ids(toc)
        reader = _DictChunkReader(chunk_provider(needed))

    os.makedirs(target_dir, exist_ok=True)
    dflags = _dir_open_flags()
    root_fd = os.open(target_dir, dflags)

    # Iterative DFS traversal anchored on root_fd with dir_fd + O_NOFOLLOW so symlinks inside
    # pre-existing or unpacked directories can never redirect extraction outside target_dir.
    created_rel: dict[int, tuple[str, ...]] = {}
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    reg_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow

    def safe_child_name(name_b: bytes) -> str:
        name = name_b.decode("utf-8", errors="surrogateescape")
        if not name or name in (".", "..") or "/" in name or "\x00" in name:
            raise ValueError(f"unsafe dentry name in SBXIMG1: {name!r}")
        return name

    def open_rel_parent_fd(parts: tuple[str, ...]) -> tuple[int, str]:
        cur_fd = os.dup(root_fd)
        try:
            for seg in parts[:-1]:
                nxt = os.open(seg, dflags, dir_fd=cur_fd)
                os.close(cur_fd)
                cur_fd = nxt
            return cur_fd, parts[-1]
        except Exception:
            os.close(cur_fd)
            raise

    stack: list[list[object]] = []
    try:
        # Stack frame: [dir_fd, dir_ino, next_dentry_idx, end_dentry_idx, rel_parts]
        root_rec = inodes[0]
        stack.append([root_fd, 1, root_rec[7], root_rec[7] + root_rec[8], ()])

        while stack:
            frame = stack[-1]
            cur_fd = frame[0]  # type: ignore[assignment]
            dir_ino = frame[1]  # type: ignore[assignment]
            idx = frame[2]  # type: ignore[assignment]
            end_idx = frame[3]  # type: ignore[assignment]
            rel_parts = frame[4]  # type: ignore[assignment]

            if idx >= end_idx:  # type: ignore[operator]
                dir_rec = inodes[dir_ino - 1]  # type: ignore[operator]
                _apply_meta_and_xattrs_fd(cur_fd, dir_rec, xattrs, strings, xvals)  # type: ignore[arg-type]
                if cur_fd != root_fd:
                    os.close(cur_fd)  # type: ignore[arg-type]
                stack.pop()
                continue

            frame[2] = idx + 1  # type: ignore[operator]
            c_ino, n_off, n_len, _dt, _res, _nh = dentries[idx]  # type: ignore[index]
            name = safe_child_name(strings[n_off : n_off + n_len])
            c_rec = inodes[c_ino - 1]
            c_mode = c_rec[2]

            if stat.S_ISDIR(c_mode):
                sub_fd = _open_or_mkdir_dir_fd(cur_fd, name)  # type: ignore[arg-type]
                try:
                    os.fchmod(sub_fd, 0o755)
                except OSError:
                    pass
                stack.append([sub_fd, c_ino, c_rec[7], c_rec[7] + c_rec[8], (*rel_parts, name)])  # type: ignore[misc]
                continue

            if c_ino in created_rel:
                _remove_existing_at(cur_fd, name)  # type: ignore[arg-type]
                src_pfd, src_name = open_rel_parent_fd(created_rel[c_ino])
                try:
                    os.link(src_name, name, src_dir_fd=src_pfd, dst_dir_fd=cur_fd)  # type: ignore[arg-type]
                finally:
                    os.close(src_pfd)
                continue

            _remove_existing_at(cur_fd, name)  # type: ignore[arg-type]

            if stat.S_ISLNK(c_mode):
                t_off, t_len = c_rec[7], c_rec[8]
                target_b = strings[t_off : t_off + t_len]
                os.symlink(target_b.decode("utf-8", errors="surrogateescape"), name, dir_fd=cur_fd)  # type: ignore[arg-type]
                _apply_meta_and_xattrs_fd(name, c_rec, xattrs, strings, xvals, dir_fd=cur_fd, is_symlink=True)  # type: ignore[arg-type]
            elif stat.S_ISREG(c_mode):
                e_fc, e_cc = c_rec[7], c_rec[8]
                out_fd = os.open(name, reg_flags, 0o600, dir_fd=cur_fd)  # type: ignore[arg-type]
                try:
                    total_written = 0
                    saw_zero_tail = False
                    for e_idx in range(e_fc, e_fc + e_cc):
                        cidx, in_off, length, _ = extents[e_idx]
                        if cidx == CHUNK_IDX_ZERO:
                            if length > 0:
                                os.lseek(out_fd, length, os.SEEK_CUR)
                                total_written += length
                                saw_zero_tail = True
                        else:
                            chunk_raw = reader.get(cidx)
                            _write_all_fd(out_fd, memoryview(chunk_raw)[in_off : in_off + length])
                            total_written += length
                            saw_zero_tail = False
                    if saw_zero_tail and total_written > 0:
                        os.ftruncate(out_fd, total_written)
                    _apply_meta_and_xattrs_fd(out_fd, c_rec, xattrs, strings, xvals)
                finally:
                    os.close(out_fd)
            elif stat.S_ISFIFO(c_mode):
                os.mkfifo(name, stat.S_IMODE(c_mode), dir_fd=cur_fd)  # type: ignore[arg-type]
                _apply_meta_and_xattrs_fd(name, c_rec, xattrs, strings, xvals, dir_fd=cur_fd)  # type: ignore[arg-type]
            elif stat.S_ISCHR(c_mode) or stat.S_ISBLK(c_mode):
                native_rdev = decode_portable_rdev(c_rec[6])
                os.mknod(name, c_mode, native_rdev, dir_fd=cur_fd)  # type: ignore[arg-type]
                _apply_meta_and_xattrs_fd(name, c_rec, xattrs, strings, xvals, dir_fd=cur_fd)  # type: ignore[arg-type]

            created_rel[c_ino] = (*rel_parts, name)  # type: ignore[misc]
    finally:
        for frame in stack:
            cfd = frame[0]
            if isinstance(cfd, int) and cfd != root_fd:
                try:
                    os.close(cfd)
                except OSError:
                    pass
        try:
            os.close(root_fd)
        except OSError:
            pass
        if hasattr(reader, "close"):
            reader.close()


def unpack_file(src_path: str, target_dir: str) -> dict[str, int]:
    toc, file_size = read_toc_from_file(src_path)
    chunks: list[tuple[int, int, int, int, int]] = toc["chunks"]  # type: ignore[assignment]
    verify_crc = bool(int(toc["flags"]) & FLAG_CHUNK_CRC32)  # type: ignore[arg-type]
    reader = _FileChunkReader(src_path, chunks, verify_crc)
    _unpack_with_fetcher(toc, target_dir, reader)
    return _toc_summary(toc, file_size)


def unpack_url(
    url: str,
    target_dir: str,
    *,
    toc_hint_bytes: int = DEFAULT_TOC_HINT_BYTES,
    headers: dict[str, str] | None = None,
    workers: int = 4,
    timeout: float = 30.0,
) -> dict[str, int]:
    toc, file_size = read_toc_from_url(url, toc_hint_bytes=toc_hint_bytes, headers=headers, timeout=timeout)
    chunks: list[tuple[int, int, int, int, int]] = toc["chunks"]  # type: ignore[assignment]
    verify_crc = bool(int(toc["flags"]) & FLAG_CHUNK_CRC32)  # type: ignore[arg-type]
    needed_ids = _collect_needed_chunk_ids(toc)
    reader = _UrlChunkReader(
        url,
        chunks,
        needed_ids,
        verify_crc,
        headers=headers,
        workers=workers,
        timeout=timeout,
    )
    _unpack_with_fetcher(toc, target_dir, reader)
    return _toc_summary(toc, file_size)


# ---------------------------------------------------------------- CLI


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sbximg.py")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_pack = sub.add_parser("pack")
    p_pack.add_argument("--src", required=True)
    p_pack.add_argument("--out", "-o", required=True, help="Output file path or '-' for stdout")
    p_pack.add_argument("--chunk-size", type=int, default=DEFAULT_CHUNK_SIZE)
    p_pack.add_argument("--level", type=int, default=1)
    p_pack.add_argument("--workers", type=int, default=4)
    p_pack.add_argument("--no-exclude-throwaway", action="store_true")
    p_pack.add_argument("--meta-out", default="")

    p_unpack = sub.add_parser("unpack")
    g_u = p_unpack.add_mutually_exclusive_group(required=True)
    g_u.add_argument("--src", default="")
    g_u.add_argument("--url", default="")
    p_unpack.add_argument("--target-dir", required=True)
    p_unpack.add_argument("--toc-hint-bytes", type=int, default=DEFAULT_TOC_HINT_BYTES)
    p_unpack.add_argument("--workers", type=int, default=4)
    p_unpack.add_argument("--timeout", type=float, default=30.0)

    p_insp = sub.add_parser("inspect")
    g_i = p_insp.add_mutually_exclusive_group(required=True)
    g_i.add_argument("--src", default="")
    g_i.add_argument("--url", default="")
    p_insp.add_argument("--toc-hint-bytes", type=int, default=DEFAULT_TOC_HINT_BYTES)
    p_insp.add_argument("--timeout", type=float, default=15.0)

    args = parser.parse_args(argv)
    if args.cmd == "pack":
        if args.out == "-":
            res = pack_dir(
                args.src,
                sys.stdout.buffer,
                chunk_size=args.chunk_size,
                level=args.level,
                workers=args.workers,
                exclude_throwaway=not args.no_exclude_throwaway,
                meta_out=args.meta_out or None,
            )
            print(json.dumps(res, separators=(",", ":")), file=sys.stderr, flush=True)
        else:
            with open(args.out, "wb") as f:
                res = pack_dir(
                    args.src,
                    f,
                    chunk_size=args.chunk_size,
                    level=args.level,
                    workers=args.workers,
                    exclude_throwaway=not args.no_exclude_throwaway,
                    meta_out=args.meta_out or None,
                )
            print(json.dumps(res, separators=(",", ":")))
        return 0

    if args.cmd == "unpack":
        if args.src:
            res = unpack_file(args.src, args.target_dir)
        else:
            res = unpack_url(
                args.url,
                args.target_dir,
                toc_hint_bytes=args.toc_hint_bytes,
                workers=args.workers,
                timeout=args.timeout,
            )
        print(json.dumps(res, separators=(",", ":")))
        return 0

    if args.cmd == "inspect":
        if args.src:
            res = inspect_file(args.src)
        else:
            res = inspect_url(args.url, toc_hint_bytes=args.toc_hint_bytes, timeout=args.timeout)
        print(json.dumps(res, separators=(",", ":")))
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
