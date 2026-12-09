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
from collections import deque
from concurrent.futures import Future, ThreadPoolExecutor
import ctypes
import ctypes.util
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
DEFAULT_TOC_HINT_BYTES = 512 * 1024
DEFAULT_COALESCE_BYTES = 2 * 1024 * 1024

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
    if chunk_size < 512 or chunk_size > 16 * 1024 * 1024:
        raise ValueError(f"invalid chunk_size: {chunk_size}")
    if not os.path.isdir(src_dir):
        raise FileNotFoundError(f"source directory not found: {src_dir}")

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

                c_ino = alloc_inode(st, full)
                inodes[c_ino - 1][5] = 1
                child_list.append((name_b, DT_REG, c_ino))

                try:
                    f = open(full, "rb")
                except FileNotFoundError:
                    inodes[c_ino - 1][0] = 0
                    continue
                if st.st_nlink > 1:
                    seen_hardlinks[hl_key] = c_ino

                ext_start = len(extents)
                actual_size = 0
                try:
                    if st.st_size <= chunk_size:
                        data = f.read()
                        actual_size = len(data)
                        if actual_size == 0:
                            pass
                        elif actual_size <= chunk_size:
                            total_logical_bytes += actual_size
                            if data.count(0) == actual_size:
                                extents.append([CHUNK_IDX_ZERO, 0, actual_size, 0])
                            else:
                                if len(small_buf) + actual_size > chunk_size and small_buf:
                                    flush_small(pool)
                                in_off = len(small_buf)
                                small_buf.extend(data)
                                ext_idx = len(extents)
                                extents.append([0, in_off, actual_size, 0])
                                small_targets.append((ext_idx, in_off))
                        else:
                            # File grew past chunk_size while open: stream cleanly on chunk boundaries.
                            for off in range(0, actual_size, chunk_size):
                                sl = data[off : off + chunk_size]
                                total_logical_bytes += len(sl)
                                if sl.count(0) == len(sl):
                                    extents.append([CHUNK_IDX_ZERO, 0, len(sl), 0])
                                else:
                                    ext_idx = len(extents)
                                    extents.append([0, 0, len(sl), 0])
                                    submit_chunk(pool, sl, [(ext_idx, 0)])
                    else:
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
    if toc_offset < HEADER_STRUCT.size or chunk_size == 0 or inode_count == 0:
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
    if len(toc_payload) != footer["tocCompBytes"]:
        raise ValueError(f"TOC payload length mismatch: {len(toc_payload)} != {footer['tocCompBytes']}")
    calc_lo = int.from_bytes(hashlib.sha256(toc_payload).digest()[:8], "little")
    if calc_lo != footer["tocSha256Lo"]:
        raise ValueError("SBXIMG1 TOC SHA-256 mismatch")

    if footer["flags"] & FLAG_TOC_ZSTD:
        toc_raw = _ZSTD.decompress(toc_payload, footer["tocRawBytes"])
    else:
        if len(toc_payload) != footer["tocRawBytes"]:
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
                if m:
                    r_start = int(m.group(1))
                    if m.group(3) != "*":
                        total_size = int(m.group(3))
            else:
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
    if toc_offset >= suffix_start:
        rel = toc_offset - suffix_start
        toc_payload = suffix[rel : rel + toc_comp]
    else:
        missing_end = suffix_start - 1
        prefix, _, _ = _http_range_get(url, f"bytes={toc_offset}-{missing_end}", headers=headers, timeout=timeout)
        needed_from_suffix = toc_comp - len(prefix)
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


def _apply_meta_and_xattrs(
    dst: str,
    rec: tuple[int, ...],
    xattrs: list[tuple[int, int, int, int, int]],
    strings: bytes,
    xvals: bytes,
    *,
    is_symlink: bool = False,
) -> None:
    _, mtime_ns, mode, uid, gid, _nlink, _rdev, _fc, _cc, fx, cx, _flg, _res = rec
    try:
        os.lchown(dst, uid, gid)
    except OSError:
        pass
    if not is_symlink:
        try:
            os.chmod(dst, stat.S_IMODE(mode))
        except OSError:
            pass
    for i in range(fx, fx + cx):
        n_off, n_len, _xf, v_off, v_len = xattrs[i]
        name = strings[n_off : n_off + n_len].decode("utf-8", errors="surrogateescape")
        val = xvals[v_off : v_off + v_len]
        try:
            os.setxattr(dst, name, val, follow_symlinks=False)
        except (OSError, AttributeError):
            pass
    try:
        os.utime(dst, ns=(mtime_ns, mtime_ns), follow_symlinks=False)
    except (OSError, NotImplementedError):
        pass


def _unpack_with_fetcher(toc: dict[str, object], target_dir: str, needed_chunks_fn) -> None:
    inodes: list[tuple[int, ...]] = toc["inodes"]  # type: ignore[assignment]
    dentries: list[tuple[int, ...]] = toc["dentries"]  # type: ignore[assignment]
    xattrs: list[tuple[int, ...]] = toc["xattrs"]  # type: ignore[assignment]
    extents: list[tuple[int, ...]] = toc["extents"]  # type: ignore[assignment]
    chunks: list[tuple[int, int, int, int, int]] = toc["chunks"]  # type: ignore[assignment]
    strings: bytes = toc["strings"]  # type: ignore[assignment]
    xvals: bytes = toc["xattrValues"]  # type: ignore[assignment]

    os.makedirs(target_dir, exist_ok=True)
    needed_chunk_ids: set[int] = set()
    for rec in inodes:
        if stat.S_ISREG(rec[2]):
            fc, cc = rec[7], rec[8]
            for i in range(fc, fc + cc):
                cidx = extents[i][0]
                if cidx != CHUNK_IDX_ZERO:
                    needed_chunk_ids.add(cidx)

    chunk_cache: dict[int, bytes] = needed_chunks_fn(sorted(needed_chunk_ids))

    # Depth-first traversal creating dirs, hardlink targets, files, symlinks, and specials;
    # directory perms/mtimes/xattrs applied bottom-up after populating children.
    created_paths: dict[int, str] = {}
    dir_meta_queue: list[tuple[str, tuple[int, ...]]] = []

    def safe_child_path(parent_dir: str, name_b: bytes) -> str:
        name = name_b.decode("utf-8", errors="surrogateescape")
        if not name or name in (".", "..") or "/" in name or "\x00" in name:
            raise ValueError(f"unsafe dentry name in SBXIMG1: {name!r}")
        return os.path.join(parent_dir, name)

    def extract_dir(ino: int, dst_dir: str) -> None:
        rec = inodes[ino - 1]
        dir_meta_queue.append((dst_dir, rec))
        fc, cc = rec[7], rec[8]
        for idx in range(fc, fc + cc):
            c_ino, n_off, n_len, _dt, _res, _nh = dentries[idx]
            name_b = strings[n_off : n_off + n_len]
            dst = safe_child_path(dst_dir, name_b)
            c_rec = inodes[c_ino - 1]
            c_mode = c_rec[2]

            if stat.S_ISDIR(c_mode):
                os.makedirs(dst, exist_ok=True)
                os.chmod(dst, 0o755)
                extract_dir(c_ino, dst)
                continue

            if c_ino in created_paths:
                if os.path.lexists(dst):
                    os.unlink(dst)
                os.link(created_paths[c_ino], dst)
                continue

            if os.path.lexists(dst):
                if os.path.isdir(dst) and not os.path.islink(dst):
                    shutil.rmtree(dst)
                else:
                    os.unlink(dst)

            if stat.S_ISLNK(c_mode):
                t_off, t_len = c_rec[7], c_rec[8]
                target_b = strings[t_off : t_off + t_len]
                os.symlink(target_b.decode("utf-8", errors="surrogateescape"), dst)
                _apply_meta_and_xattrs(dst, c_rec, xattrs, strings, xvals, is_symlink=True)
            elif stat.S_ISREG(c_mode):
                e_fc, e_cc = c_rec[7], c_rec[8]
                with open(dst, "wb") as out:
                    for e_idx in range(e_fc, e_fc + e_cc):
                        cidx, in_off, length, _ = extents[e_idx]
                        if cidx == CHUNK_IDX_ZERO:
                            out.write(b"\x00" * length)
                        else:
                            chunk_raw = chunk_cache[cidx]
                            out.write(chunk_raw[in_off : in_off + length])
                _apply_meta_and_xattrs(dst, c_rec, xattrs, strings, xvals)
            elif stat.S_ISFIFO(c_mode):
                os.mkfifo(dst, stat.S_IMODE(c_mode))
                _apply_meta_and_xattrs(dst, c_rec, xattrs, strings, xvals)
            elif stat.S_ISCHR(c_mode) or stat.S_ISBLK(c_mode):
                native_rdev = decode_portable_rdev(c_rec[6])
                os.mknod(dst, c_mode, native_rdev)
                _apply_meta_and_xattrs(dst, c_rec, xattrs, strings, xvals)

            created_paths[c_ino] = dst

    extract_dir(1, target_dir)
    for dpath, drec in reversed(dir_meta_queue):
        _apply_meta_and_xattrs(dpath, drec, xattrs, strings, xvals)


def unpack_file(src_path: str, target_dir: str) -> dict[str, int]:
    toc, file_size = read_toc_from_file(src_path)
    chunks: list[tuple[int, int, int, int, int]] = toc["chunks"]  # type: ignore[assignment]
    verify_crc = bool(int(toc["flags"]) & FLAG_CHUNK_CRC32)  # type: ignore[arg-type]

    def load_chunks(chunk_ids: list[int]) -> dict[int, bytes]:
        out: dict[int, bytes] = {}
        with open(src_path, "rb") as f:
            for cid in chunk_ids:
                desc = chunks[cid]
                f.seek(desc[0])
                out[cid] = _decode_chunk(f.read(desc[1]), desc, verify_crc)
        return out

    _unpack_with_fetcher(toc, target_dir, load_chunks)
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

    def load_chunks(chunk_ids: list[int]) -> dict[int, bytes]:
        if not chunk_ids:
            return {}
        spans: list[tuple[int, int, list[int]]] = []
        cur_ids: list[int] = [chunk_ids[0]]
        span_start = chunks[chunk_ids[0]][0]
        span_end = span_start + chunks[chunk_ids[0]][1]
        for cid in chunk_ids[1:]:
            foff, csz, _, _, _ = chunks[cid]
            if foff == span_end and (foff + csz - span_start) <= DEFAULT_COALESCE_BYTES:
                cur_ids.append(cid)
                span_end = foff + csz
            else:
                spans.append((span_start, span_end - 1, cur_ids))
                cur_ids = [cid]
                span_start = foff
                span_end = foff + csz
        spans.append((span_start, span_end - 1, cur_ids))

        out: dict[int, bytes] = {}

        def fetch_span(span: tuple[int, int, list[int]]) -> list[tuple[int, bytes]]:
            s, e, ids = span
            body, _, _ = _http_range_get(url, f"bytes={s}-{e}", headers=headers, timeout=timeout)
            expected = e - s + 1
            if len(body) != expected:
                raise RuntimeError(f"short coalesced range {s}-{e}: got {len(body)}, expected {expected}")
            decoded: list[tuple[int, bytes]] = []
            for cid in ids:
                desc = chunks[cid]
                rel = desc[0] - s
                decoded.append((cid, _decode_chunk(body[rel : rel + desc[1]], desc, verify_crc)))
            return decoded

        with ThreadPoolExecutor(max_workers=max(1, min(workers, len(spans))), thread_name_prefix="sbximg-get") as pool:
            for res in pool.map(fetch_span, spans):
                for cid, raw in res:
                    out[cid] = raw
        return out

    _unpack_with_fetcher(toc, target_dir, load_chunks)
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
