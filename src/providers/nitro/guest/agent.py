#!/usr/bin/env python3
"""In-pod direct agent daemon (`sbx-agent`) for AWS Nitro Sandboxes."""

from __future__ import annotations

from contextlib import suppress
import errno
import fcntl
import json
import os
import re
import shlex
import signal
import stat
import sys
import time

_HEAVY_LOADED = False


def _load_heavy_imports() -> None:
    global _HEAVY_LOADED, argparse, asyncio, base64, gzip, hashlib, hmac, io, math, select, shutil, socket, ssl, subprocess, tarfile, tempfile, urllib, uuid
    if _HEAVY_LOADED:
        return
    import argparse as _argparse
    import asyncio as _asyncio
    import base64 as _base64
    import gzip as _gzip
    import hashlib as _hashlib
    import hmac as _hmac
    import io as _io
    import math as _math
    import select as _select
    import shutil as _shutil
    import socket as _socket
    import ssl as _ssl
    import subprocess as _subprocess
    import tarfile as _tarfile
    import tempfile as _tempfile
    import urllib.parse as _urllib_parse  # noqa: F401
    import uuid as _uuid

    argparse, asyncio, base64, gzip, hashlib, hmac, io, math = _argparse, _asyncio, _base64, _gzip, _hashlib, _hmac, _io, _math
    select, shutil, socket, ssl, subprocess, tarfile, tempfile = _select, _shutil, _socket, _ssl, _subprocess, _tarfile, _tempfile
    urllib, uuid = sys.modules["urllib"], _uuid
    _HEAVY_LOADED = True

CHUNK = 65_536
HEAD_LIMIT = 131_072
MAX_BODY = 64 * 1024 * 1024
MAX_CLAIM_DECOMPRESSED = 128 * 1024 * 1024
MAX_CLAIM_FILES = 4096
CLAIM_STREAM_DEADLINE_SECONDS = 600.0
DEFAULT_EXEC_KEEPALIVE_SECONDS = 20.0

HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}\Z")
HEX_CHUNK_RE = re.compile(rb"^[0-9a-fA-F]+\Z")
DIGITS_RE = re.compile(r"^[0-9]+\Z")
HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+\Z")
ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\Z")
SNAP_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
BOOT_FLAG_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}\Z")
EXPORT_LINE_RE = re.compile(r"^export\s+([A-Za-z_][A-Za-z0-9_]*)=(.*)\Z")
USER_SPEC_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}(?::[A-Za-z0-9_][A-Za-z0-9._-]{0,63})?\Z")
_EXEC_AS_USER_PY = (
    "import base64, grp, json, os, pwd, shutil, sys\n"
    "cfg = json.loads(base64.b64decode(sys.argv[1]).decode('utf-8'))\n"
    "orig_path = os.environ.get('PATH')\n"
    "parts = cfg['user'].split(':', 1)\n"
    "u_part, g_part = parts[0], (parts[1] if len(parts) > 1 else None)\n"
    "pw = None\n"
    "try:\n"
    "    uid = int(u_part)\n"
    "    try: pw = pwd.getpwuid(uid)\n"
    "    except KeyError: pw = None\n"
    "except ValueError:\n"
    "    try: pw = pwd.getpwnam(u_part)\n"
    "    except KeyError:\n"
    "        sys.stderr.write(f'sbx: unknown user: {u_part}\\n'); sys.exit(126)\n"
    "    uid = pw.pw_uid\n"
    "if g_part is not None:\n"
    "    try: gid = int(g_part)\n"
    "    except ValueError:\n"
    "        try: gid = grp.getgrnam(g_part).gr_gid\n"
    "        except KeyError:\n"
    "            sys.stderr.write(f'sbx: unknown group: {g_part}\\n'); sys.exit(126)\n"
    "elif pw is not None:\n"
    "    gid = pw.pw_gid\n"
    "else:\n"
    "    gid = uid\n"
    "if uid < 0 or gid < 0:\n"
    "    sys.stderr.write(f\"sbx: invalid negative uid/gid for user {cfg['user']}\\n\"); sys.exit(126)\n"
    "if os.geteuid() == 0:\n"
    "    if g_part is not None or pw is None:\n"
    "        os.setgroups([gid])\n"
    "    else:\n"
    "        try: os.initgroups(pw.pw_name, gid)\n"
    "        except OSError: os.setgroups([gid])\n"
    "    os.setgid(gid)\n"
    "    os.setuid(uid)\n"
    "elif uid != os.getuid() or (g_part is not None and gid != os.getgid()):\n"
    "    sys.stderr.write(f\"sbx: cannot switch to user {cfg['user']} without root privileges\\n\"); sys.exit(126)\n"
    "env = dict(os.environ)\n"
    "if pw is not None:\n"
    "    env['USER'] = pw.pw_name\n"
    "    env['LOGNAME'] = pw.pw_name\n"
    "    env['HOME'] = pw.pw_dir\n"
    "else:\n"
    "    env.pop('USER', None)\n"
    "    env.pop('LOGNAME', None)\n"
    "    env['HOME'] = '/'\n"
    "for k, v in (cfg.get('env') or {}).items():\n"
    "    env[k] = v\n"
    "if cfg.get('cwd'):\n"
    "    os.chdir(cfg['cwd'])\n"
    "argv = cfg['cmd']\n"
    "exe = shutil.which(argv[0], path=orig_path) if argv and os.sep not in argv[0] else argv[0]\n"
    "os.execvpe(exe or argv[0], argv, env)\n"
)
INTERNAL_SBX_ENV_KEYS = frozenset({
    "SBX_RUN_DIR", "SBX_NITRO_DIR", "SBX_SNAPSHOT_DIR",
    "SBX_ROOT_DIR", "SBX_DISK_DIR", "SBX_RUNTIME_DIR", "SBX_STREAM_FD",
    "SBX_SNAPSHOT_WARM_URL",
})


def log(*parts: object) -> None:
    print(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "[sbx-agent]", *parts, flush=True)


def _j(obj: object) -> str:
    return json.dumps(obj, separators=(",", ":"))


def _unlink_quiet(path: str) -> None:
    with suppress(OSError):
        if os.path.lexists(path):
            os.unlink(path)


def _close_quiet_fd(fd: int | None) -> None:
    if fd is not None and fd >= 0:
        with suppress(OSError):
            os.close(fd)


def _read_text_or(path: str, default: str = "") -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read().strip() or default
    except OSError:
        return default


def _write_all(fd: int, data: bytes, err_msg: str) -> None:
    view, written = memoryview(data), 0
    while written < len(data):
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError(err_msg)
        written += n


def _in_tree(p: str, root_real: str, *, resolve: bool = False) -> bool:
    cur = os.path.realpath(p) if resolve else p
    return cur == root_real or cur.startswith(root_real + os.sep)


def _clean_child_env(*extra_drop: str) -> dict[str, str]:
    drop = INTERNAL_SBX_ENV_KEYS | set(extra_drop)
    return {k: v for k, v in os.environ.items() if not k.startswith("SBX_AGENT_") and k not in drop}


def _find_bin(name: str, fallbacks: tuple[str, ...]) -> str:
    for d in os.environ.get("PATH", "").split(os.pathsep):
        if d:
            cand = os.path.join(d, name)
            if os.path.isfile(cand) and os.access(cand, os.X_OK):
                return cand
    for cand in fallbacks:
        if os.path.exists(cand):
            return cand
    return name


def _find_chroot_bin() -> str:
    return _find_bin("chroot", ("/usr/sbin/chroot", "/sbin/chroot"))


def _find_nsenter_bin() -> str:
    return _find_bin("nsenter", ("/usr/bin/nsenter", "/bin/nsenter"))


def _enter_sandbox_argv(run_dir: str, root_dir: str, cmd: list[str]) -> tuple[str, list[str]]:
    root_ns = os.path.join(run_dir, "sbx-ns", "mnt")
    chrooted = os.path.join(run_dir, "sbx-root-chroot")
    if not os.path.exists(chrooted) and os.path.exists(root_ns):
        nsenter_bin = _find_nsenter_bin()
        return nsenter_bin, [nsenter_bin, f"--mount={root_ns}", "--", *cmd]
    chroot_bin = _find_chroot_bin()
    return chroot_bin, [chroot_bin, root_dir, *cmd]


def _open_fifo_writer_retry(fifo: str, timeout_s: float, *, step: float = 0.01, abort_fn=None) -> int | None:
    deadline = time.monotonic() + timeout_s
    open_flags = os.O_WRONLY | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
    while True:
        if abort_fn and abort_fn():
            return None
        fd = -1
        try:
            fd = os.open(fifo, open_flags)
            flags = fcntl.fcntl(fd, fcntl.F_GETFL)
            fcntl.fcntl(fd, fcntl.F_SETFL, flags & ~os.O_NONBLOCK)
            return fd
        except OSError as e:
            _close_quiet_fd(fd)
            if e.errno == errno.ENXIO and time.monotonic() < deadline:
                time.sleep(step)
                continue
            return None


async def _write_fifo_nonblock_retry(path: str, data: bytes, timeout_s: float = 10.0, *, abort_fn=None) -> None:
    _load_heavy_imports()
    deadline = time.monotonic() + timeout_s
    open_flags = os.O_WRONLY | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
    while True:
        if abort_fn and abort_fn():
            raise RuntimeError("claim aborted")
        fd = -1
        try:
            fd = os.open(path, open_flags)
            flags = fcntl.fcntl(fd, fcntl.F_GETFL)
            fcntl.fcntl(fd, fcntl.F_SETFL, flags & ~os.O_NONBLOCK)
        except OSError as e:
            _close_quiet_fd(fd)
            if e.errno == errno.ENXIO and time.monotonic() < deadline:
                await asyncio.sleep(0.01)
                continue
            if e.errno == errno.ENXIO:
                raise TimeoutError("timed out opening FIFO writer (no reader)") from e
            raise
        try:
            await asyncio.to_thread(_write_all, fd, data, "short FIFO write")
            return
        finally:
            _close_quiet_fd(fd)


# ---------------------------------------------------------------- TLS cert & HTTP/WS helpers


def generate_ephemeral_tls_context(tls_dir: str) -> tuple[ssl.SSLContext, str]:
    _load_heavy_imports()
    os.makedirs(tls_dir, mode=0o700, exist_ok=True)
    key_path, cert_path = os.path.join(tls_dir, "agent.key"), os.path.join(tls_dir, "agent.crt")
    done = subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-keyout", key_path, "-out", cert_path, "-days", "7", "-subj", "/CN=sbx-agent",
            "-addext", "subjectAltName=DNS:sbx-agent,DNS:localhost,IP:127.0.0.1",
            "-addext", "basicConstraints=critical,CA:FALSE", "-addext", "extendedKeyUsage=serverAuth",
        ],
        capture_output=True,
    )
    if done.returncode != 0:
        raise RuntimeError(f"openssl cert generation failed: {done.stderr.decode(errors='replace').strip()[-300:]}")
    for p in (key_path, cert_path):
        os.chmod(p, 0o600)
    with open(cert_path, encoding="utf-8") as f:
        cert_sha256 = hashlib.sha256(ssl.PEM_cert_to_DER_cert(f.read())).hexdigest()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    try:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    except (ValueError, ssl.SSLError):
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_alpn_protocols(["http/1.1"])
    ctx.load_cert_chain(cert_path, key_path)
    return ctx, cert_sha256


async def read_http_head(reader: asyncio.StreamReader, *, timeout: float = 30.0) -> bytes:
    _load_heavy_imports()
    try:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=timeout)
    except asyncio.IncompleteReadError as e:
        if e.partial:
            raise ValueError("connection closed inside HTTP head") from e
        return b""
    except asyncio.LimitOverrunError as e:
        raise ValueError("HTTP head too long") from e
    if len(head) > HEAD_LIMIT:
        raise ValueError("HTTP head too long")
    return head


def parse_http_head(head: bytes) -> tuple[str, list[tuple[str, str]]]:
    lines = head[:-4].decode("latin-1").split("\r\n")
    if not lines or not lines[0]:
        raise ValueError("empty HTTP start line")
    if "\r" in lines[0] or "\n" in lines[0]:
        raise ValueError("bare CR/LF in HTTP start line")
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if "\r" in line or "\n" in line:
            raise ValueError("bare CR/LF in HTTP header")
        k_raw, sep, v_raw = line.partition(":")
        if not sep or not HEADER_NAME_RE.match(k_raw):
            raise ValueError("invalid HTTP header syntax")
        headers.append((k_raw, v_raw.strip(" \t")))
    return lines[0], headers


def get_headers(headers: list[tuple[str, str]], name: str) -> list[str]:
    target = name.lower()
    return [v for k, v in headers if k.lower() == target]


def get_header(headers: list[tuple[str, str]], name: str) -> str | None:
    vals = get_headers(headers, name)
    return vals[0] if vals else None


async def _readline_crlf(reader: asyncio.StreamReader, timeout: float, eof_msg: str, label: str) -> bytes:
    line = await asyncio.wait_for(reader.readline(), timeout=timeout)
    if not line:
        raise ValueError(eof_msg)
    if len(line) > 8192:
        raise ValueError(f"{label} too long")
    if not line.endswith(b"\r\n"):
        raise ValueError(f"missing CRLF on {label}" if label == "chunk size line" else f"missing CRLF in {label}")
    return line


async def read_body_bytes(reader: asyncio.StreamReader, headers: list[tuple[str, str]], max_bytes: int, *, timeout: float = 60.0) -> bytes:
    _load_heavy_imports()
    raw_tes, cl_vals = get_headers(headers, "Transfer-Encoding"), [v.strip() for v in get_headers(headers, "Content-Length")]
    if len(raw_tes) > 1:
        raise ValueError("multiple Transfer-Encoding headers")
    has_te = bool(raw_tes)
    if has_te:
        te_val = raw_tes[0].strip().lower()
        if not te_val:
            raise ValueError("empty Transfer-Encoding header")
        if te_val != "chunked":
            raise ValueError("unsupported Transfer-Encoding")
    if has_te and cl_vals:
        raise ValueError("conflicting Transfer-Encoding and Content-Length")
    if has_te:
        chunks: list[bytes] = []
        total = 0
        while True:
            line = await _readline_crlf(reader, timeout, "unexpected EOF in chunked body", "chunk size line")
            size_tok = line.split(b";", 1)[0].strip()
            if not HEX_CHUNK_RE.match(size_tok):
                raise ValueError("invalid chunk size")
            size = int(size_tok, 16)
            if size == 0:
                for _ in range(65):
                    if await _readline_crlf(reader, timeout, "unexpected EOF in chunk trailers", "chunk trailers") == b"\r\n":
                        return b"".join(chunks)
                raise ValueError("too many chunk trailers")
            total += size
            if total > max_bytes:
                raise ValueError("request body too large")
            chunks.append(await asyncio.wait_for(reader.readexactly(size), timeout=timeout))
            if await asyncio.wait_for(reader.readexactly(2), timeout=timeout) != b"\r\n":
                raise ValueError("missing CRLF after chunk")
    if not cl_vals:
        return b""
    if len(cl_vals) > 1 or not DIGITS_RE.match(cl_vals[0]):
        raise ValueError("invalid Content-Length")
    length = int(cl_vals[0])
    if length > max_bytes:
        raise ValueError("request body too large")
    return b"" if length == 0 else await asyncio.wait_for(reader.readexactly(length), timeout=timeout)


async def send_json(writer: asyncio.StreamWriter, status: int, reason: str, obj: object, close: bool = False) -> None:
    body = _j(obj).encode("utf-8")
    head = (
        f"HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\nConnection: {'close' if close else 'keep-alive'}\r\n\r\n"
    ).encode("latin-1")
    writer.write(head + body)
    await writer.drain()


async def send_chunk(writer: asyncio.StreamWriter, data: bytes) -> None:
    if data:
        writer.write(f"{len(data):x}\r\n".encode("ascii") + data + b"\r\n")
        await writer.drain()


async def send_final_chunk(writer: asyncio.StreamWriter) -> None:
    writer.write(b"0\r\n\r\n")
    await writer.drain()


def close_writer(writer: asyncio.StreamWriter | None) -> None:
    if writer is not None:
        with suppress(Exception):
            writer.close()


# ---------------------------------------------------------------- Claim & rollback staging


def _write_file_mode(path: str, data: bytes, mode: int, *, mask_perms: bool = False) -> None:
    _load_heavy_imports()
    if os.path.islink(path):
        raise ValueError(f"refusing to write through symlink: {path}")
    eff_mode = (mode & 0o777) if mask_perms else (mode & 0o7777)
    if parent := os.path.dirname(path):
        os.makedirs(parent, exist_ok=True)
    tmp = f"{path}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
    fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), eff_mode)
    try:
        _write_all(fd, data, f"short write on {tmp}")
        os.close(fd)
        fd = -1
        os.chmod(tmp, eff_mode)
        os.replace(tmp, path)
    except Exception:
        _close_quiet_fd(fd)
        _unlink_quiet(tmp)
        raise


def safe_join_bundle(base: str, rel: str) -> str:
    if not isinstance(rel, str) or "\x00" in rel or "\\" in rel:
        raise ValueError(f"invalid bundle path: {rel!r}")
    parts = [p for p in rel.lstrip("/").split("/") if p]
    if not parts:
        raise ValueError("empty path in bundle")
    if any(p in (".", "..") for p in parts):
        raise ValueError(f"invalid traversal segment in bundle path: {rel!r}")
    base_real = os.path.realpath(base)
    cur = base_real
    for seg in parts[:-1]:
        cur = os.path.join(cur, seg)
        if os.path.islink(cur):
            raise ValueError(f"symlink intermediate directory forbidden in bundle: {rel!r}")
    target = os.path.join(base_real, *parts)
    if os.path.islink(target):
        raise ValueError(f"symlink target forbidden in bundle: {rel!r}")
    dst = os.path.realpath(target)
    if not dst.startswith(base_real + os.sep):
        raise ValueError(f"bundle path escapes base: {rel!r}")
    return dst


def _decompress_bounded_gzip(raw_bytes: bytes, max_bytes: int = MAX_CLAIM_DECOMPRESSED) -> bytes:
    _load_heavy_imports()
    out = bytearray()
    with gzip.GzipFile(fileobj=io.BytesIO(raw_bytes), mode="rb") as gz:
        while chunk := gz.read(min(CHUNK, max_bytes - len(out) + 1)):
            out.extend(chunk)
            if len(out) > max_bytes:
                raise ValueError(f"compressed bundle exceeds {max_bytes} byte limit")
    return bytes(out)


def _normalize_boot_flag_name(raw_flag: str) -> str:
    s = raw_flag.strip().removeprefix("/run/sbx/")
    if not BOOT_FLAG_RE.match(s) or s in (".", ".."):
        raise ValueError(f"invalid bootFlag: {raw_flag!r}")
    return s


def _normalize_snapshot_format(raw_fmt: object, *, strip: bool = False) -> str:
    if raw_fmt is None or (isinstance(raw_fmt, str) and (not raw_fmt.strip() if strip else raw_fmt == "")):
        return "auto"
    val = raw_fmt.strip() if (strip and isinstance(raw_fmt, str)) else raw_fmt
    if isinstance(val, str) and val in ("auto", "tar", "rafs"):
        return val
    raise ValueError(f"invalid snapshotFormat: {raw_fmt!r}")


def _build_env_artifacts(raw_env: object, *, strict: bool) -> tuple[dict[str, str], str]:
    raw_env = {} if raw_env is None else raw_env
    if not isinstance(raw_env, dict):
        if strict:
            raise ValueError("env must be a JSON object")
        return {}, ""
    env_out, lines = {}, []
    for k, v in raw_env.items():
        if not isinstance(k, str) or not ENV_KEY_RE.fullmatch(k) or k.startswith("SBX_AGENT_"):
            if strict:
                raise ValueError(f"invalid env key: {k!r}")
            continue
        sv = str(v)
        env_out[k] = sv
        lines.append(f"export {k}={shlex.quote(sv)}\n")
    return env_out, "".join(lines)


def _write_claim_files(base_dir: str, env_map: dict[str, str], env_sh: str, cmd: list) -> None:
    _write_file_mode(os.path.join(base_dir, "sbx-claim-env.sh"), env_sh.encode("utf-8"), 0o600)
    _write_file_mode(os.path.join(base_dir, "sbx-claim-env.json"), (_j(env_map) + "\n").encode("utf-8"), 0o600)
    _write_file_mode(os.path.join(base_dir, "sbx-claim-command.json"), (_j(cmd) + "\n").encode("utf-8"), 0o600)


def _unpack_bundle_b64(
    bundle_b64: str, bundle_dir: str, bundle_root_dir: str, cmd: list, boot_flag: str = "",
    *, strict: bool = False, clean_ws: bool | None = None, reject_backslash: bool = False,
) -> None:
    _load_heavy_imports()
    os.makedirs(bundle_dir, exist_ok=True)
    ws = strict if clean_ws is None else clean_ws
    b64_validate = True if reject_backslash else strict
    raw_bytes = base64.b64decode("".join(bundle_b64.split()) if ws else bundle_b64, validate=b64_validate)
    if strict and not raw_bytes:
        raise ValueError("empty bundleB64")
    if raw_bytes[:2] == b"\x1f\x8b":
        data = _decompress_bounded_gzip(raw_bytes, MAX_CLAIM_DECOMPRESSED)
    elif len(raw_bytes) > MAX_CLAIM_DECOMPRESSED:
        raise ValueError(f"bundle exceeds {MAX_CLAIM_DECOMPRESSED} byte limit")
    else:
        data = raw_bytes

    file_count = total_extracted = 0

    def place_bundle_file(guest_path: str, content: bytes, mode: int) -> None:
        nonlocal file_count
        file_count += 1
        if file_count > MAX_CLAIM_FILES:
            raise ValueError(f"bundle exceeds {MAX_CLAIM_FILES} file limit")
        if not isinstance(guest_path, str) or "\x00" in guest_path or (reject_backslash and "\\" in guest_path):
            raise ValueError(f"invalid bundle path: {guest_path!r}")
        raw_parts = [seg for seg in guest_path.replace("\\", "/").split("/") if seg]
        if not raw_parts or any(seg in (".", "..") for seg in raw_parts):
            raise ValueError(f"bundle path contains traversal segment: {guest_path!r}")
        norm = "/" + "/".join(raw_parts)
        if norm == "/run/sbx" or norm.startswith("/run/sbx/"):
            dst = safe_join_bundle(bundle_dir, norm[len("/run/sbx/") :] if norm.startswith("/run/sbx/") else "")
        else:
            os.makedirs(bundle_root_dir, exist_ok=True)
            dst = safe_join_bundle(bundle_root_dir, norm)
        _write_file_mode(dst, content, mode & 0o777, mask_perms=True)

    unpacked = False
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tf:
            if members := tf.getmembers():
                for m in members:
                    if m.isdir():
                        continue
                    if not m.isfile():
                        raise ValueError(f"non-regular entry forbidden in bundle: {m.name}")
                    if (fobj := tf.extractfile(m)) is None:
                        continue
                    rem = MAX_CLAIM_DECOMPRESSED - total_extracted
                    if len(content := fobj.read(rem + 1)) > rem:
                        raise ValueError(f"extracted bundle exceeds {MAX_CLAIM_DECOMPRESSED} byte limit")
                    total_extracted += len(content)
                    place_bundle_file(m.name, content, m.mode or 0o644)
                unpacked = True
    except (tarfile.TarError, EOFError, OSError):
        unpacked = False

    if not unpacked:
        for line in data.decode("utf-8").splitlines():
            if not line:
                continue
            parts = line.split("\0", 2)
            if len(parts) != 3:
                raise ValueError("malformed compact bundle entry")
            fpath, mode_s, content_b64 = parts
            decoded = base64.b64decode(content_b64, validate=b64_validate)
            total_extracted += len(decoded)
            if total_extracted > MAX_CLAIM_DECOMPRESSED:
                raise ValueError(f"extracted bundle exceeds {MAX_CLAIM_DECOMPRESSED} byte limit")
            place_bundle_file(fpath, decoded, int(mode_s, 8) if mode_s else 0o644)

    if strict and file_count == 0:
        raise ValueError("bundleB64 contained no files")

    boot_flags: set[str] = {_normalize_boot_flag_name(boot_flag.strip())} if boot_flag.strip() else set()
    for match in re.findall(r"/run/sbx/(go-[A-Za-z0-9._-]+)", " ".join(str(x) for x in cmd)):
        boot_flags.add(_normalize_boot_flag_name(match))
    for flag_name in boot_flags:
        place_bundle_file(f"/run/sbx/{flag_name}", b"", 0o644)


def _parse_json_or_dict(val: object, field_name: str) -> tuple[dict | None, str]:
    if val is None or val == "":
        return None, ""
    if isinstance(val, dict):
        return val, _j(val)
    if isinstance(val, str):
        if not (s := val.strip()):
            return None, ""
        parsed = json.loads(s)
        if not isinstance(parsed, dict):
            raise ValueError(f"{field_name} must decode to a JSON object")
        return parsed, s
    raise ValueError(f"{field_name} must be a JSON object or JSON string")


def _extract_base_id_from_direct(direct_obj: dict | None, snap_key_id: str) -> str:
    if not isinstance(direct_obj, dict):
        return ""
    if explicit := str(direct_obj.get("baseId") or "").strip():
        return explicit

    def _id_from_url(u: str) -> str:
        if not u:
            return ""
        import urllib.parse as _urllib_parse
        parsed = _urllib_parse.urlsplit(u)
        if key := (_urllib_parse.parse_qs(parsed.query).get("key") or [""])[0]:
            m = re.search(r"(?:^|/)([^/]+?)(?:\.tar(?:\.[A-Za-z0-9]+)?|\.rafs)$", key)
            return m.group(1) if m else key
        m = re.search(r"/([^/]+?)(?:\.tar(?:\.[A-Za-z0-9]+)?|\.rafs)$", parsed.path)
        return m.group(1) if m else ""

    base = direct_obj.get("base")
    if not isinstance(base, dict):
        base = next((l for l in (direct_obj.get("layers") or []) if isinstance(l, dict) and l.get("name") == "base"), None)
    if isinstance(base, dict):
        if bid := (str(base.get("id") or "").strip() or _id_from_url(str(base.get("cacheUrl") or "")) or _id_from_url(str(base.get("s3Url") or ""))):
            return bid
    has_delta = isinstance(direct_obj.get("delta"), dict) or any(isinstance(l, dict) and l.get("name") == "delta" for l in (direct_obj.get("layers") or []))
    return snap_key_id if (not has_delta and snap_key_id) else ""


def stage_rollback_payload(payload: dict, stage_dir: str) -> tuple[dict[str, str], dict[str, object]]:
    _load_heavy_imports()
    if not isinstance(payload, dict):
        raise ValueError("rollback payload must be a JSON object")
    snapshot_id = payload.get("snapshotId")
    if snapshot_id is not None and not isinstance(snapshot_id, str):
        raise ValueError("snapshotId must be a string")
    snapshot_id_s = (snapshot_id or "").strip()

    snap_key_raw = payload.get("snapKeyId")
    if snap_key_raw is not None and not isinstance(snap_key_raw, str):
        raise ValueError("snapKeyId must be a string")
    snap_key_id = (snap_key_raw or "").strip() or (snapshot_id_s[len("nitro:s3:") :].strip() if snapshot_id_s.startswith("nitro:s3:") else "")
    if snap_key_id and not SNAP_KEY_RE.fullmatch(snap_key_id):
        raise ValueError(f"invalid snapKeyId: {snap_key_id}")

    direct_obj, direct_str = _parse_json_or_dict(payload.get("directRestoreJson"), "directRestoreJson")
    restore_obj, restore_str = _parse_json_or_dict(payload.get("restoreJson"), "restoreJson")
    meta_obj, meta_str = _parse_json_or_dict(payload.get("restoreMetaJson"), "restoreMetaJson")
    staged_env, env_sh = _build_env_artifacts(payload.get("env"), strict=True)

    raw_cmd = payload.get("command")
    if raw_cmd is None:
        cmd = ["bash", "/run/sbx/boot.sh"]
    elif isinstance(raw_cmd, list) and raw_cmd and all(isinstance(x, str) and x for x in raw_cmd):
        cmd = list(raw_cmd)
    else:
        raise ValueError("command must be a non-empty string array")

    bundle_b64 = payload.get("bundleB64")
    if bundle_b64 is not None and not isinstance(bundle_b64, str):
        raise ValueError("bundleB64 must be a string")
    bundle_b64_s, boot_flag = (bundle_b64 or "").strip(), str(payload.get("bootFlag") or "")

    has_base = has_delta = has_docker = False
    base_bytes = base_unpacked_bytes = 0
    if isinstance(direct_obj, dict):
        parts_map: dict[str, dict] = {p: direct_obj[p] for p in ("base", "delta", "docker") if isinstance(direct_obj.get(p), dict)}
        for layer in direct_obj.get("layers") or []:
            if isinstance(layer, dict) and str(layer.get("phase") or "sync") == "sync":
                if (lname := str(layer.get("name") or "")) in ("base", "delta", "docker") and lname not in parts_map:
                    parts_map[lname] = layer
        has_base, has_delta, has_docker = "base" in parts_map, "delta" in parts_map, "docker" in parts_map
        if has_base:
            base_bytes, base_unpacked_bytes = int(parts_map["base"].get("sizeBytes") or 0), int(parts_map["base"].get("unpackedBytes") or 0)
        if not restore_str and parts_map:
            restore_obj = {
                k: {
                    "compression": str(v.get("compression") or "zstd"),
                    **({"unpackedBytes": int(v["unpackedBytes"])} if int(v.get("unpackedBytes") or 0) > 0 else {}),
                    **({"format": "rafs"} if str(v.get("format") or "").strip().lower() == "rafs" or any(str(v.get(u) or "").split("?", 1)[0].endswith(".rafs") for u in ("cacheUrl", "s3Url")) else {}),
                    **({"tocSizeBytes": int(v["tocSizeBytes"])} if int(v.get("tocSizeBytes") or 0) > 0 else {}),
                }
                for k, v in parts_map.items()
            }
            restore_str = _j(restore_obj)
    elif isinstance(restore_obj, dict):
        has_base, has_delta, has_docker = (isinstance(restore_obj.get(k), dict) for k in ("base", "delta", "docker"))

    docker_digest = str(payload.get("dockerDigest") or "").strip() or (str(meta_obj.get("docker_digest") or "").strip() if isinstance(meta_obj, dict) else "")
    if not meta_str:
        meta_obj = {"has_base": has_base, "base_bytes": base_bytes, "base_unpacked_bytes": base_unpacked_bytes, "has_docker": has_docker, "docker_digest": docker_digest}
        meta_str = _j(meta_obj)
    elif isinstance(meta_obj, dict):
        has_base, has_docker = bool(meta_obj.get("has_base", has_base)), bool(meta_obj.get("has_docker", has_docker))

    target_base_id = str(payload.get("targetBaseId") or payload.get("baseId") or "").strip() or _extract_base_id_from_direct(direct_obj, snap_key_id)
    tmp_stage = f"{stage_dir}.tmp.{os.getpid()}.{int(time.monotonic() * 1e6)}"
    os.makedirs(tmp_stage, mode=0o700, exist_ok=True)
    try:
        if bundle_b64_s:
            _unpack_bundle_b64(bundle_b64_s, os.path.join(tmp_stage, "sbx-bundle"), os.path.join(tmp_stage, "sbx-bundle-root"), cmd, boot_flag=boot_flag, strict=True)
            _write_file_mode(os.path.join(tmp_stage, "sbx-bundle-ready"), b"1\n", 0o600)
        _write_claim_files(tmp_stage, staged_env, env_sh, cmd)
        _write_file_mode(os.path.join(tmp_stage, "direct-restore.json"), direct_str.encode("utf-8"), 0o400)
        _write_file_mode(os.path.join(tmp_stage, "restore.json"), restore_str.encode("utf-8"), 0o644)
        _write_file_mode(os.path.join(tmp_stage, "restore-meta.json"), meta_str.encode("utf-8"), 0o644)
        snap_tok = payload.get("snapshotToken") if payload.get("snapshotToken") is not None else payload.get("token")
        if snap_tok is not None and str(snap_tok):
            _write_file_mode(os.path.join(tmp_stage, "token"), str(snap_tok).encode("utf-8"), 0o400)
        norm_fmt = _normalize_snapshot_format(payload.get("snapshotFormat"), strip=True) if "snapshotFormat" in payload else None
        for fname, val in (
            ("exit-id", payload.get("exitId")), ("snapshot-url", payload.get("snapshotUrl")),
            ("restore-compression", payload.get("restoreCompression")), ("snapshot-format", norm_fmt),
            ("hosts", payload.get("hosts")), ("egress-ca.crt", payload.get("egressCaCrt")), ("egress-ca.hash", payload.get("egressCaHash")),
        ):
            if val is not None:
                _write_file_mode(os.path.join(tmp_stage, fname), str(val).encode("utf-8"), 0o644)
        rollback_meta: dict[str, object] = {
            "snapshotId": snapshot_id_s, "snapKeyId": snap_key_id, "targetBaseId": target_base_id,
            "boot": str(payload.get("boot") or ""), "hasBase": has_base, "hasDelta": has_delta,
            "hasDocker": has_docker, "dockerDigest": docker_digest,
        }
        _write_file_mode(os.path.join(tmp_stage, "rollback-meta.json"), (_j(rollback_meta) + "\n").encode("utf-8"), 0o600)
        if os.path.exists(stage_dir):
            shutil.rmtree(stage_dir)
        os.replace(tmp_stage, stage_dir)
        return staged_env, rollback_meta
    except Exception:
        shutil.rmtree(tmp_stage, ignore_errors=True)
        raise


def stage_claim_payload(payload: dict, run_dir: str) -> tuple[dict[str, object], dict[str, str]]:
    _load_heavy_imports()
    os.makedirs(run_dir, exist_ok=True)
    snap_fmt = _normalize_snapshot_format(payload.get("snapshotFormat"), strip=False)
    nitro_fields = [
        ("disk-mode", str(payload.get("diskMode") or "ephemeral")),
        ("disk-gib", str(payload.get("diskGib") if payload.get("diskGib") is not None else 30)),
        ("hosts", str(payload.get("hosts") or "")), ("egress-ca.crt", str(payload.get("egressCaCrt") or "")),
        ("egress-ca.hash", str(payload.get("egressCaHash") or "")), ("snapshot-url", str(payload.get("snapshotUrl") or "")),
        ("exit-id", str(payload.get("exitId") or "")), ("restore-compression", str(payload.get("restoreCompression") or "")),
        ("snapshot-format", snap_fmt), ("restore.json", str(payload.get("restoreJson") or "")),
        ("restore-meta.json", str(payload.get("restoreMetaJson") or "")),
        ("timeout-seconds", str(payload.get("timeoutSeconds") if payload.get("timeoutSeconds") is not None else 0)),
    ]
    snap_fields = [
        ("token", str(payload.get("token") or "")),
        ("direct-restore.json", str(payload.get("directRestoreJson") or "")),
        ("dataset-mounts.json", str(payload.get("datasetMountsJson") or "")),
    ]
    cached_env, env_sh = _build_env_artifacts(payload.get("env"), strict=False)
    cmd = payload.get("command") or []
    cmd = cmd if isinstance(cmd, list) else []

    bundle_b64 = str(payload.get("bundleB64") or "")
    stage_bundle = stage_bundle_root = ""
    if bundle_b64:
        stage_bundle = tempfile.mkdtemp(prefix=".sbx-claim-bundle-", dir=run_dir)
        stage_bundle_root = tempfile.mkdtemp(prefix=".sbx-claim-broot-", dir=run_dir)
        try:
            _unpack_bundle_b64(bundle_b64, stage_bundle, stage_bundle_root, cmd, boot_flag=str(payload.get("bootFlag") or ""), strict=False, clean_ws=False, reject_backslash=True)
        except BaseException:
            for d in (stage_bundle, stage_bundle_root):
                shutil.rmtree(d, ignore_errors=True)
            raise
    staged: dict[str, object] = {
        "nitro_fields": nitro_fields, "snap_fields": snap_fields, "env_sh": env_sh, "cmd": cmd,
        "bundle_b64": bundle_b64, "stage_bundle": stage_bundle, "stage_bundle_root": stage_bundle_root,
    }
    return staged, cached_env


def cleanup_staged_claim(staged: dict[str, object] | None) -> None:
    _load_heavy_imports()
    if not staged:
        return
    for key in ("stage_bundle", "stage_bundle_root"):
        if d := str(staged.get(key) or ""):
            shutil.rmtree(d, ignore_errors=True)


def promote_staged_claim(staged: dict[str, object], cached_env: dict[str, str], nitro_dir: str, snapshot_dir: str, run_dir: str) -> dict[str, str]:
    _load_heavy_imports()
    stage_bundle, stage_bundle_root = str(staged.get("stage_bundle") or ""), str(staged.get("stage_bundle_root") or "")
    try:
        os.makedirs(nitro_dir, exist_ok=True)
        os.makedirs(snapshot_dir, mode=0o700, exist_ok=True)
        os.chmod(snapshot_dir, 0o700)
        for fname, val in staged["nitro_fields"]:  # type: ignore[attr-defined]
            _write_file_mode(os.path.join(nitro_dir, fname), val.encode("utf-8"), 0o644)
        for fname, val in staged["snap_fields"]:  # type: ignore[attr-defined]
            _write_file_mode(os.path.join(snapshot_dir, fname), val.encode("utf-8"), 0o400)
        _write_claim_files(run_dir, cached_env, str(staged["env_sh"]), list(staged["cmd"]))  # type: ignore[arg-type]
        bundle_dir, bundle_root_dir, ready_file = os.path.join(run_dir, "sbx-bundle"), os.path.join(run_dir, "sbx-bundle-root"), os.path.join(run_dir, "sbx-bundle-ready")
        shutil.rmtree(bundle_dir, ignore_errors=True)
        shutil.rmtree(bundle_root_dir, ignore_errors=True)
        if staged.get("bundle_b64"):
            os.replace(stage_bundle, bundle_dir)
            os.replace(stage_bundle_root, bundle_root_dir)
            _write_file_mode(ready_file, b"1\n", 0o600)
        else:
            _unlink_quiet(ready_file)
    except BaseException:
        cleanup_staged_claim(staged)
        raise
    return cached_env


def unpack_claim_payload(payload: dict, nitro_dir: str, snapshot_dir: str, run_dir: str) -> dict[str, str]:
    staged, cached_env = stage_claim_payload(payload, run_dir)
    return promote_staged_claim(staged, cached_env, nitro_dir, snapshot_dir, run_dir)


def load_claim_env_file(sh_path: str, json_path: str | None = None) -> dict[str, str]:
    if json_path and os.path.isfile(json_path):
        try:
            with open(json_path, encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                return {str(k): str(v) for k, v in data.items() if isinstance(k, str) and ENV_KEY_RE.fullmatch(k) and not k.startswith("SBX_AGENT_")}
        except (OSError, ValueError):
            pass
    out: dict[str, str] = {}
    if not os.path.isfile(sh_path):
        return out
    with suppress(OSError), open(sh_path, encoding="utf-8") as f:
        for line in f:
            if m := EXPORT_LINE_RE.match(line.strip()):
                key, val_raw = m.group(1), m.group(2)
                if key.startswith("SBX_AGENT_"):
                    continue
                try:
                    parts = shlex.split(val_raw)
                    out[key] = parts[0] if parts else ""
                except ValueError:
                    out[key] = val_raw
    return out


def _write_fifo_blocking(path: str, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY)
    try:
        _write_all(fd, data, "short FIFO write")
    finally:
        os.close(fd)


# ---------------------------------------------------------------- Agent Server


class SbxAgent:
    def __init__(
        self, *, token_hash: str, run_dir: str, nitro_dir: str, snapshot_dir: str, root_dir: str,
        pod_name: str, no_chroot: bool = False, cert_sha256: str = "", port: int = 19222,
    ) -> None:
        _load_heavy_imports()
        self.token_hash, self.run_dir, self.nitro_dir, self.snapshot_dir, self.root_dir = token_hash.lower(), run_dir, nitro_dir, snapshot_dir, root_dir
        self.pod_name, self.no_chroot, self.cert_sha256, self.port = pod_name, no_chroot, cert_sha256, int(port)
        self.claim_lock, self.rollback_lock = asyncio.Lock(), asyncio.Lock()
        self.claimed = self._deferred_pending = self._claim_aborted = self._claim_started = self.rolling_back = False
        self._claim_gen = 0
        self._reserve_token: str | None = None
        self._start_event = asyncio.Event()
        self._deferred_task: asyncio.Task[None] | None = None
        self.claim_env: dict[str, str] = {}
        self._claim_env_stat: tuple[tuple[int, int, int] | None, tuple[int, int, int] | None] | None = None
        try:
            self.exec_keepalive_s = float(os.environ.get("SBX_AGENT_EXEC_KEEPALIVE_SECONDS", str(DEFAULT_EXEC_KEEPALIVE_SECONDS)))
        except ValueError:
            self.exec_keepalive_s = DEFAULT_EXEC_KEEPALIVE_SECONDS

    def verify_bearer(self, auth_header: str | None) -> bool:
        if not auth_header:
            return False
        scheme, sep, token = auth_header.strip().partition(" ")
        if not sep or scheme.lower() != "bearer" or not (tok := token.strip()):
            return False
        return hmac.compare_digest(hashlib.sha256(tok.encode("utf-8")).hexdigest(), self.token_hash)

    def current_state(self) -> str:
        if os.path.exists(os.path.join(self.run_dir, "sbx-root-ready")):
            return "ready"
        return "booting" if (self.claimed or os.path.exists(os.path.join(self.run_dir, "sbx-claimed"))) else "standby"

    def _effective_claim_env(self) -> dict[str, str]:
        sh_path, json_path = os.path.join(self.run_dir, "sbx-claim-env.sh"), os.path.join(self.run_dir, "sbx-claim-env.json")
        def stat_sig(p: str) -> tuple[int, int, int] | None:
            try:
                st = os.stat(p)
                return (st.st_ino, st.st_mtime_ns, st.st_size)
            except OSError:
                return None

        sigs = (stat_sig(json_path), stat_sig(sh_path))
        if sigs != (None, None) and sigs != self._claim_env_stat:
            prev_json, prev_sh = self._claim_env_stat or (None, None)
            use_json = json_path if (sigs[0] is not None and (sigs[0] != prev_json or sigs[1] == prev_sh)) else None
            self.claim_env = load_claim_env_file(sh_path, use_json)
            self._claim_env_stat = sigs
        elif sigs == (None, None) and not self.claim_env:
            self.claim_env = load_claim_env_file(sh_path, json_path)
        return dict(self.claim_env)

    def _signal_launcher_rollback(self) -> None:
        pid_file, target_pid = os.path.join(self.run_dir, "sbx-launcher.pid"), None
        if os.path.isfile(pid_file):
            with suppress(ValueError):
                if (parsed := int(_read_text_or(pid_file) or "0")) > 0:
                    target_pid = parsed
        elif os.getppid() == 1:
            target_pid = 1
        if target_pid is not None and target_pid != os.getpid():
            with suppress(ProcessLookupError):
                os.kill(target_pid, signal.SIGUSR1)

    async def handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while head := await read_http_head(reader):
                try:
                    first, headers = parse_http_head(head)
                    parts = first.split(" ")
                    if len(parts) != 3 or parts[2] not in ("HTTP/1.1", "HTTP/1.0"):
                        raise ValueError("malformed request line")
                except ValueError as e:
                    await send_json(writer, 400, "Bad Request", {"error": str(e)}, close=True)
                    break
                method, raw_target = parts[0].upper(), parts[1]
                if not self.verify_bearer(get_header(headers, "Authorization")):
                    await send_json(writer, 401, "Unauthorized", {"error": "unauthorized"}, close=True)
                    break
                parsed = urllib.parse.urlsplit(raw_target)
                path, qs = parsed.path, urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
                raw_body = b""
                if method == "POST" and path in ("/v1/claim", "/v1/start", "/v1/abort-claim", "/v1/rollback", "/v1/exec"):
                    try:
                        raw_body = await read_body_bytes(reader, headers, MAX_BODY)
                    except ValueError as e:
                        await send_json(writer, 400, "Bad Request", {"error": str(e)}, close=True)
                        break
                stream = (qs.get("stream") or [""])[0] in ("1", "true", "yes")

                if method == "GET" and path == "/v1/health":
                    health: dict[str, object] = {"ok": True, "state": self.current_state(), "pod": self.pod_name, **({"certSha256": self.cert_sha256} if self.cert_sha256 else {})}
                    await send_json(writer, 200, "OK", health)
                elif method == "POST" and path == "/v1/claim":
                    if not await self._handle_claim(raw_body, stream, writer):
                        break
                elif method == "POST" and path == "/v1/start":
                    await self._handle_start(writer)
                elif method == "POST" and path == "/v1/abort-claim":
                    await self._handle_abort_claim(writer)
                elif method == "POST" and path == "/v1/rollback":
                    if not await self._handle_rollback(raw_body, stream, writer):
                        break
                elif method == "POST" and path == "/v1/exec":
                    if not await self._handle_exec(raw_body, reader, writer):
                        break
                elif method == "PUT" and path == "/v1/files":
                    if not await self._handle_file_put(headers, qs, reader, writer):
                        break
                elif method == "GET" and path == "/v1/files":
                    if not await self._handle_file_get(qs, writer):
                        break
                elif method == "GET" and path == "/v1/tunnel":
                    await self._handle_tunnel(head, qs, reader, writer)
                    break
                else:
                    await send_json(writer, 404, "Not Found", {"error": "not found"})
                if (get_header(headers, "Connection") or "").lower() == "close":
                    break
        except (ConnectionError, ssl.SSLError, TimeoutError, OSError):
            pass
        except Exception as e:
            log("handler error:", e)
        finally:
            close_writer(writer)

    def _cleanup_aborted_claim_files(self) -> None:
        for rel in ("sbx-standby-claimed", "sbx-boot-stream.fifo", "sbx-claim-env.sh", "sbx-claim-env.json", "sbx-claim-command.json", "sbx-bundle-ready"):
            _unlink_quiet(os.path.join(self.run_dir, rel))
        for rel_dir in ("sbx-bundle", "sbx-bundle-root", "sbx-claimed"):
            shutil.rmtree(os.path.join(self.run_dir, rel_dir), ignore_errors=True)

    def _reset_claim_locked(self, expected_gen: int | None = None, *, aborted: bool = True) -> bool:
        if expected_gen is not None and self._claim_gen != expected_gen:
            return False
        self._claim_gen += 1
        self._claim_aborted = aborted
        self._deferred_pending = False
        self._reserve_token = None
        self._claim_started = False
        self.claimed = False
        self.claim_env = {}
        self._claim_env_stat = None
        self._start_event.set()
        self._start_event = asyncio.Event()
        cur_task = asyncio.current_task()
        if self._deferred_task is not None and self._deferred_task is not cur_task:
            self._deferred_task.cancel()
        self._deferred_task = None
        self._cleanup_aborted_claim_files()
        return True

    async def _reset_claim_async(self, expected_gen: int | None = None) -> None:
        async with self.claim_lock:
            self._reset_claim_locked(expected_gen, aborted=True)

    async def _handle_start(self, writer: asyncio.StreamWriter) -> None:
        async with self.claim_lock:
            if not self.claimed:
                return await send_json(writer, 409, "Conflict", {"error": "not claimed"})
            self._claim_aborted = self._deferred_pending = False
            self._claim_started = True
            self._start_event.set()
        await send_json(writer, 200, "OK", {"started": True})

    async def _handle_abort_claim(self, writer: asyncio.StreamWriter) -> None:
        async with self.claim_lock:
            if self.claimed and not self._deferred_pending and self._reserve_token is None:
                return await send_json(writer, 409, "Conflict", {"error": "claim already started"})
            was_claimed = self.claimed
            self._reset_claim_locked(aborted=True)
        await send_json(writer, 200, "OK", {"aborted": was_claimed})

    async def _handle_claim(self, raw_body: bytes, stream: bool, writer: asyncio.StreamWriter) -> bool:
        try:
            payload = json.loads(raw_body.decode("utf-8")) if raw_body.strip() else {}
            if not isinstance(payload, dict):
                raise ValueError("claim payload must be a JSON object")
        except Exception as e:
            await send_json(writer, 400, "Bad Request", {"error": f"invalid claim payload: {e}"})
            return True

        reserve_only, reserve_token, defer_start = bool(payload.get("reserveOnly")), payload.get("reserveToken"), bool(payload.get("deferStart"))
        if reserve_token is not None and (not isinstance(reserve_token, str) or not reserve_token):
            await send_json(writer, 400, "Bad Request", {"error": "reserveToken must be a non-empty string"})
            return True
        if reserve_only and not reserve_token:
            await send_json(writer, 400, "Bad Request", {"error": "reserveOnly requires reserveToken"})
            return True

        claimed_dir = os.path.join(self.run_dir, "sbx-claimed")
        async with self.claim_lock:
            if not reserve_only and reserve_token and self.claimed and self._reserve_token is not None and hmac.compare_digest(reserve_token, self._reserve_token):
                self._reserve_token = None
            else:
                if self.claimed:
                    await send_json(writer, 409, "Conflict", {"error": "already claimed"})
                    return True
                try:
                    os.makedirs(self.run_dir, exist_ok=True)
                    os.mkdir(claimed_dir)
                except FileExistsError:
                    self.claimed = True
                    await send_json(writer, 409, "Conflict", {"error": "already claimed"})
                    return True
                self.claimed = True
                if reserve_only:
                    self._reserve_token, self._deferred_pending, self._claim_aborted, self._claim_started = reserve_token, False, False, False
                    self._start_event = asyncio.Event()
                    await send_json(writer, 200, "OK", {"reserved": True})
                    return True
            self._claim_gen += 1
            my_gen = self._claim_gen
            self._claim_aborted, self._claim_started, self._deferred_pending = False, not defer_start, defer_start
            self._start_event = asyncio.Event()
            if not defer_start:
                self._start_event.set()
            claim_start_event = self._start_event

        def is_aborted() -> bool:
            return self._claim_gen != my_gen or self._claim_aborted

        try:
            staged, staged_env = await asyncio.to_thread(stage_claim_payload, payload, self.run_dir)
        except Exception as e:
            async with self.claim_lock:
                self._reset_claim_locked(my_gen, aborted=True)
            await send_json(writer, 400, "Bad Request", {"error": f"invalid claim payload: {e}"})
            return True

        async with self.claim_lock:
            if is_aborted():
                cleanup_staged_claim(staged)
                await send_json(writer, 409, "Conflict", {"error": "claim aborted"})
                return True
            try:
                self.claim_env = promote_staged_claim(staged, staged_env, self.nitro_dir, self.snapshot_dir, self.run_dir)
                self._claim_env_stat = None
            except Exception as e:
                self._reset_claim_locked(my_gen, aborted=True)
                await send_json(writer, 500, "Internal Server Error", {"error": f"failed to stage claim payload: {e}"}, close=True)
                return False

        claim_fifo, disk_ready, deadline = os.path.join(self.run_dir, "sbx-claim-fifo"), os.path.join(self.run_dir, "sbx-standby-disk-ready"), time.monotonic() + 60.0
        while True:
            if is_aborted():
                await send_json(writer, 409, "Conflict", {"error": "claim aborted"})
                return True
            with suppress(FileNotFoundError):
                if stat.S_ISFIFO(os.stat(claim_fifo).st_mode) and os.path.exists(disk_ready):
                    break
            if time.monotonic() > deadline:
                async with self.claim_lock:
                    self._reset_claim_locked(my_gen, aborted=True)
                await send_json(writer, 504, "Gateway Timeout", {"error": "claim fifo / standby disk did not become ready"}, close=True)
                return False
            await asyncio.sleep(0.01)

        async with self.claim_lock:
            if is_aborted():
                await send_json(writer, 409, "Conflict", {"error": "claim aborted"})
                return True
            _write_file_mode(os.path.join(self.run_dir, "sbx-standby-claimed"), b"", 0o600)

        if not stream:
            if defer_start:
                async def _wait_and_go() -> None:
                    try:
                        await asyncio.wait_for(claim_start_event.wait(), timeout=60.0)
                    except TimeoutError:
                        async with self.claim_lock:
                            self._reset_claim_locked(my_gen, aborted=True)
                        return
                    except asyncio.CancelledError:
                        return
                    async with self.claim_lock:
                        if is_aborted():
                            return
                        self._deferred_pending, self._claim_started = False, True
                    try:
                        await _write_fifo_nonblock_retry(claim_fifo, b"go\n", 10.0, abort_fn=is_aborted)
                    except Exception as e:
                        log("deferred claim FIFO write failed:", e)
                        async with self.claim_lock:
                            self._reset_claim_locked(my_gen, aborted=True)
                self._deferred_task = asyncio.create_task(_wait_and_go())
                await send_json(writer, 200, "OK", {"claimed": True, "deferred": True})
                return True
            try:
                await _write_fifo_nonblock_retry(claim_fifo, b"go\n", 10.0, abort_fn=is_aborted)
            except Exception as e:
                was_aborted = is_aborted()
                async with self.claim_lock:
                    self._reset_claim_locked(my_gen, aborted=True)
                if was_aborted:
                    await send_json(writer, 409, "Conflict", {"error": "claim aborted"})
                    return True
                await send_json(writer, 500, "Internal Server Error", {"error": f"claim signal failed: {e}"}, close=True)
                return False
            await send_json(writer, 200, "OK", {"claimed": True})
            return True

        return await self._stream_boot_fifo(
            writer, os.path.join(self.run_dir, "sbx-boot-stream.fifo"), os.path.join(self.run_dir, "sbx-root-failed"),
            total_deadline=time.monotonic() + CLAIM_STREAM_DEADLINE_SECONDS,
            trigger_fn=lambda: _write_fifo_nonblock_retry(claim_fifo, b"go\n", 10.0, abort_fn=is_aborted),
            trigger_err_prefix="S:failed:", timeout_prefix="boot stream", default_fail_reason="boot failed",
            defer_start=defer_start, start_event=claim_start_event, abort_fn=is_aborted,
            reset_claim_fn=lambda: self._reset_claim_async(my_gen),
        )

    async def _stream_boot_fifo(
        self, writer: asyncio.StreamWriter, stream_fifo: str, failed_marker: str, *,
        total_deadline: float, trigger_fn, trigger_err_prefix: str, timeout_prefix: str, default_fail_reason: str,
        defer_start: bool = False, start_event: asyncio.Event | None = None, abort_fn=None, reset_claim_fn=None,
    ) -> bool:
        try:
            os.makedirs(self.run_dir, exist_ok=True)
            _unlink_quiet(stream_fifo)
            os.mkfifo(stream_fifo, 0o600)
            os.chmod(stream_fifo, 0o600)
        except OSError as e:
            if reset_claim_fn is not None:
                await reset_claim_fn()
            await send_json(writer, 500, "Internal Server Error", {"error": f"cannot create boot stream fifo: {e}"}, close=True)
            return False

        writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nTransfer-Encoding: chunked\r\nCache-Control: no-cache\r\n\r\n")
        await writer.drain()

        if defer_start:
            await send_chunk(writer, b"S:claimed\n")
            wait_deadline = time.monotonic() + 60.0
            ev = start_event or self._start_event
            is_claim_aborted = abort_fn or (lambda: self._claim_aborted)
            async def _fail_deferred(msg: bytes, *, clear_claim: bool) -> bool:
                if clear_claim:
                    if reset_claim_fn is not None:
                        await reset_claim_fn()
                    else:
                        async with self.claim_lock:
                            self._reset_claim_locked(aborted=True)
                if not writer.is_closing():
                    with suppress(OSError):
                        await send_chunk(writer, msg)
                        await send_final_chunk(writer)
                return False

            while not ev.is_set():
                if is_claim_aborted() or writer.is_closing():
                    return await _fail_deferred(b"S:failed:claim aborted\n", clear_claim=True)
                if os.path.exists(failed_marker):
                    return await _fail_deferred(f"S:failed:{_read_text_or(failed_marker, 'boot failed')}\n".encode("utf-8"), clear_claim=False)
                if time.monotonic() > wait_deadline:
                    return await _fail_deferred(b"S:failed:deferred start timeout\n", clear_claim=True)
                with suppress(TimeoutError):
                    await asyncio.wait_for(asyncio.shield(ev.wait()), timeout=0.05)
            if is_claim_aborted():
                return await _fail_deferred(b"S:failed:claim aborted\n", clear_claim=False)

        open_task = asyncio.create_task(asyncio.to_thread(os.open, stream_fifo, os.O_RDONLY))

        async def _cleanup_pending_stream_fifo() -> None:
            if not open_task.done():
                with suppress(OSError):
                    os.close(os.open(stream_fifo, os.O_WRONLY | os.O_NONBLOCK))
            _unlink_quiet(stream_fifo)
            with suppress(Exception):
                if isinstance(leaked_fd := await asyncio.wait_for(open_task, timeout=1.0), int):
                    os.close(leaked_fd)

        try:
            await trigger_fn()
        except Exception as e:
            if reset_claim_fn is not None:
                await reset_claim_fn()
            await send_chunk(writer, f"{trigger_err_prefix}{e}\n".encode("utf-8"))
            await send_final_chunk(writer)
            await _cleanup_pending_stream_fifo()
            return False

        fd: int | None = None
        try:
            while not open_task.done():
                if os.path.exists(failed_marker):
                    reason = _read_text_or(failed_marker, default_fail_reason)
                    line = reason if reason.startswith("S:failed") else f"{trigger_err_prefix}{reason}"
                elif time.monotonic() > total_deadline:
                    line = f"{trigger_err_prefix}{timeout_prefix} open timeout"
                else:
                    try:
                        fd = await asyncio.wait_for(asyncio.shield(open_task), timeout=0.05)
                        break
                    except TimeoutError:
                        continue
                await send_chunk(writer, f"{line}\n".encode("utf-8"))
                await send_final_chunk(writer)
                await _cleanup_pending_stream_fifo()
                return not writer.is_closing()
        except BaseException:
            await _cleanup_pending_stream_fifo()
            raise

        fd = fd if fd is not None else await open_task
        loop, queue = asyncio.get_running_loop(), asyncio.Queue()
        os.set_blocking(fd, False)

        def on_readable() -> None:
            try:
                if not (chunk := os.read(fd, 8192)):
                    loop.remove_reader(fd)
                    queue.put_nowait(None)
                else:
                    queue.put_nowait(chunk)
            except BlockingIOError:
                return
            except OSError:
                loop.remove_reader(fd)
                queue.put_nowait(None)

        loop.add_reader(fd, on_readable)
        buf, clean_done, finished = bytearray(), False, False
        try:
            while not finished:
                rem = total_deadline - time.monotonic()
                try:
                    item = None if rem <= 0 else await asyncio.wait_for(queue.get(), timeout=rem)
                    if rem <= 0:
                        raise TimeoutError
                except TimeoutError:
                    await send_chunk(writer, f"{trigger_err_prefix}{timeout_prefix} read timeout\n".encode("utf-8"))
                    clean_done = True
                    break
                if item is None:
                    if buf:
                        await send_chunk(writer, bytes(buf))
                    clean_done = True
                    break
                buf.extend(item)
                while (nl := buf.find(b"\n")) >= 0:
                    line_bytes = bytes(buf[: nl + 1])
                    del buf[: nl + 1]
                    await send_chunk(writer, line_bytes)
                    stripped = line_bytes.decode("utf-8", errors="replace").strip()
                    if stripped in ("S:ready", "S:failed") or stripped.startswith("S:failed:"):
                        finished = clean_done = True
                        break
            await send_final_chunk(writer)
        finally:
            with suppress(Exception):
                loop.remove_reader(fd)
            _close_quiet_fd(fd)
            _unlink_quiet(stream_fifo)
        return clean_done and not writer.is_closing()

    async def _handle_rollback(self, raw_body: bytes, stream: bool, writer: asyncio.StreamWriter) -> bool:
        stage_dir = os.path.join(self.run_dir, "sbx-rollback-stage")
        req_file = os.path.join(self.run_dir, "sbx-rollback-req")
        failed_marker = os.path.join(self.run_dir, "sbx-rollback-failed")
        stream_fifo = os.path.join(self.run_dir, "sbx-boot-stream.fifo")

        lock_path = os.path.join(self.run_dir, "sbx-disk.lock")
        async with self.rollback_lock:
            if self.rolling_back or os.path.exists(req_file):
                await send_json(writer, 409, "Conflict", {"error": "rollback already in progress"})
                return True
            if os.path.exists(lock_path):
                lfd = -1
                try:
                    lfd = os.open(lock_path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
                    try:
                        fcntl.flock(lfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except OSError as e:
                        if e.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EACCES):
                            await send_json(writer, 409, "Conflict", {"error": "disk operation in progress"})
                            return True
                        raise
                    with suppress(OSError):
                        fcntl.flock(lfd, fcntl.LOCK_UN)
                finally:
                    _close_quiet_fd(lfd)
            self.rolling_back = True

        try:
            try:
                if not raw_body.strip():
                    raise ValueError("empty rollback body")
                staged_env, rollback_meta = await asyncio.to_thread(stage_rollback_payload, json.loads(raw_body.decode("utf-8")), stage_dir)
            except Exception as e:
                await send_json(writer, 400, "Bad Request", {"error": f"invalid rollback payload: {e}"})
                return True

            _unlink_quiet(failed_marker)
            def _trigger_rollback_sync() -> None:
                _write_file_mode(req_file, (_j(rollback_meta) + "\n").encode("utf-8"), 0o600)
                self.claim_env, self._claim_env_stat = staged_env, None
                self._signal_launcher_rollback()

            if not stream:
                _trigger_rollback_sync()
                await send_json(writer, 200, "OK", {"rollingBack": True})
                return True

            try:
                rollback_timeout = float(os.environ.get("SBX_ROLLBACK_STREAM_TIMEOUT") or "600.0")
            except ValueError:
                rollback_timeout = 600.0

            async def _trigger_rb() -> None:
                _trigger_rollback_sync()

            return await self._stream_boot_fifo(
                writer, stream_fifo, failed_marker, total_deadline=time.monotonic() + max(0.05, rollback_timeout),
                trigger_fn=_trigger_rb, trigger_err_prefix="S:failed: rollback: ", timeout_prefix="boot stream", default_fail_reason="rollback failed",
            )
        finally:
            self.rolling_back = False

    async def _handle_exec(self, raw_body: bytes, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> bool:
        try:
            try:
                body = json.loads(raw_body.decode("utf-8")) if raw_body.strip() else {}
                if not isinstance(body, dict):
                    raise ValueError("exec body must be JSON object")
            except Exception as e:
                raise ValueError(f"invalid json: {e}") from e
            cmd = body.get("cmd")
            if not isinstance(cmd, list) or not cmd or not all(isinstance(x, str) for x in cmd):
                raise ValueError("cmd must be a non-empty string array")
            in_sandbox = body.get("inSandbox", True)
            if not isinstance(in_sandbox, bool):
                raise ValueError("inSandbox must be boolean")
            stdin_bytes: bytes | None = None
            if (stdin_b64 := body.get("stdinB64")) is not None:
                if not isinstance(stdin_b64, str):
                    raise ValueError("stdinB64 must be string")
                try:
                    stdin_bytes = base64.b64decode(stdin_b64)
                except Exception as e:
                    raise ValueError(f"invalid stdinB64: {e}") from e
            req_env = body.get("env") or {}
            if not isinstance(req_env, dict):
                raise ValueError("env must be object")
            req_user = body.get("user")
            if req_user is not None:
                if not isinstance(req_user, str) or not USER_SPEC_RE.fullmatch(req_user):
                    raise ValueError(f"invalid user: {req_user!r}")
            cwd = body.get("cwd")
            if cwd is not None and not isinstance(cwd, str):
                raise ValueError("cwd must be string")
            timeout_s: float | None = None
            if (timeout_ms := body.get("timeoutMs")) is not None:
                if not isinstance(timeout_ms, (int, float)) or isinstance(timeout_ms, bool) or not math.isfinite(timeout_ms) or timeout_ms < 0:
                    raise ValueError("timeoutMs must be non-negative number")
                timeout_s = float(timeout_ms) / 1000.0 if timeout_ms > 0 else None
        except ValueError as e:
            await send_json(writer, 400, "Bad Request", {"error": str(e)}, close=True)
            return False

        use_chroot = in_sandbox and not self.no_chroot
        if use_chroot:
            ready_file, failed_file, deadline = os.path.join(self.run_dir, "sbx-root-ready"), os.path.join(self.run_dir, "sbx-root-failed"), time.monotonic() + 600.0
            while not os.path.exists(ready_file):
                if os.path.exists(failed_file):
                    await send_json(writer, 503, "Service Unavailable", {"error": _read_text_or(failed_file, "sandbox boot failed")}, close=True)
                    return False
                if time.monotonic() > deadline:
                    await send_json(writer, 504, "Gateway Timeout", {"error": "sandbox filesystem was never mounted"}, close=True)
                    return False
                await asyncio.sleep(0.01)

        clean_req_env = {k: str(v) for k, v in req_env.items() if isinstance(k, str) and k and not k.startswith("SBX_AGENT_")}
        child_env = _clean_child_env()
        child_env.update(self._effective_claim_env())
        if req_user is None:
            child_env.update(clean_req_env)

        if req_user is not None:
            wrap_cfg = {"user": req_user, "cmd": list(cmd), "env": clean_req_env, **({"cwd": cwd} if cwd else {})}
            wrap_b64 = base64.b64encode(_j(wrap_cfg).encode("utf-8")).decode("ascii")
            inner = ["python3", "-I", "-c", _EXEC_AS_USER_PY, wrap_b64]
            if use_chroot:
                _, argv = _enter_sandbox_argv(self.run_dir, self.root_dir, inner)
                proc_cwd = None
            else:
                argv, proc_cwd = inner, None
        elif use_chroot:
            inner = ["sh", "-c", 'cd -- "$1" && shift && exec "$@"', "--", cwd, *cmd] if cwd else list(cmd)
            _, argv = _enter_sandbox_argv(self.run_dir, self.root_dir, inner)
            proc_cwd = None
        else:
            argv, proc_cwd = list(cmd), cwd or None

        writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\nCache-Control: no-cache\r\n\r\n")
        await writer.drain()

        class _ExecProtocol(asyncio.subprocess.SubprocessStreamProtocol):
            def __init__(self, limit: int, lp: asyncio.AbstractEventLoop) -> None:
                super().__init__(limit=limit, loop=lp)
                self.exit_event = asyncio.Event()

            def process_exited(self) -> None:
                super().process_exited()
                self.exit_event.set()

        loop = asyncio.get_running_loop()
        try:
            transport, sub_proto = await loop.subprocess_exec(
                lambda: _ExecProtocol(asyncio.streams._DEFAULT_LIMIT, loop),  # type: ignore[attr-defined]
                *argv, stdin=asyncio.subprocess.PIPE if stdin_bytes is not None else asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, env=child_env, cwd=proc_cwd, start_new_session=True,
            )
            proc = asyncio.subprocess.Process(transport, sub_proto, loop)
        except Exception as e:
            await send_chunk(writer, (_j({"t": "e", "d": base64.b64encode(f"{e}\n".encode("utf-8")).decode("ascii")}) + "\n").encode("utf-8"))
            await send_chunk(writer, (_j({"t": "x", "code": 127}) + "\n").encode("utf-8"))
            await send_final_chunk(writer)
            return not writer.is_closing()

        write_lock, keep_alive = asyncio.Lock(), True

        def _kill_proc_group() -> None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                with suppress(ProcessLookupError):
                    proc.kill()

        async def feed_stdin() -> None:
            if stdin_bytes is None or proc.stdin is None:
                return
            with suppress(BrokenPipeError, ConnectionResetError, OSError):
                view = memoryview(stdin_bytes)
                for off in range(0, len(stdin_bytes), CHUNK):
                    proc.stdin.write(view[off : off + CHUNK])
                    await proc.stdin.drain()
                proc.stdin.close()

        async def stream_pipe(stream_obj: asyncio.StreamReader | None, tag: str) -> None:
            while stream_obj is not None and (data := await stream_obj.read(16_384)):
                line = (_j({"t": tag, "d": base64.b64encode(data).decode("ascii")}) + "\n").encode("utf-8")
                async with write_lock:
                    await send_chunk(writer, line)

        async def watch_disconnect() -> None:
            nonlocal keep_alive
            while True:
                if writer.is_closing():
                    raise ConnectionResetError("client writer closing")
                try:
                    if not await reader.read(1):
                        raise ConnectionResetError("client closed connection")
                except (ConnectionError, ssl.SSLError, OSError) as e:
                    raise ConnectionResetError(f"client disconnected: {e}") from e
                keep_alive = False
                await asyncio.Future()

        async def send_keepalives() -> None:
            if self.exec_keepalive_s <= 0:
                return await asyncio.Future()
            while True:
                await asyncio.sleep(self.exec_keepalive_s)
                async with write_lock:
                    await send_chunk(writer, b'{"t":"k"}\n')

        t_wait, t_in, t_out, t_err = (asyncio.create_task(c) for c in (sub_proto.exit_event.wait(), feed_stdin(), stream_pipe(proc.stdout, "o"), stream_pipe(proc.stderr, "e")))
        t_disc, t_ka = asyncio.create_task(watch_disconnect()), asyncio.create_task(send_keepalives())
        work_tasks = {t_wait, t_in, t_out, t_err}
        pending: set[asyncio.Task[object]] = set(work_tasks) | {t_disc, t_ka}
        deadline, timed_out = (time.monotonic() + timeout_s) if timeout_s is not None else None, False
        pipe_deadline: float | None = None
        try:
            while work_tasks & pending:
                now = time.monotonic()
                eff_dl = deadline if pipe_deadline is None else (pipe_deadline if deadline is None else min(deadline, pipe_deadline))
                wait_timeout = None if eff_dl is None else max(0.0, eff_dl - now)
                if wait_timeout is not None and wait_timeout <= 0:
                    if t_wait.done() and pipe_deadline is not None and (deadline is None or pipe_deadline <= deadline):
                        break
                    raise TimeoutError
                done, pending = await asyncio.wait(pending, timeout=wait_timeout, return_when=asyncio.FIRST_COMPLETED)
                if not done:
                    if t_wait.done() and pipe_deadline is not None and (deadline is None or pipe_deadline <= deadline):
                        break
                    raise TimeoutError
                for task in done:
                    if task in (t_disc, t_ka):
                        raise task.exception() or ConnectionResetError("client disconnected")
                    if (exc := task.exception()) is not None:
                        raise exc
                if t_wait.done() and pipe_deadline is None:
                    pipe_deadline = time.monotonic() + 0.25
        except TimeoutError:
            timed_out = True
            _kill_proc_group()
            for t in (t_wait, t_disc, t_ka):
                t.cancel()
            await proc.wait()
            try:
                await asyncio.wait_for(asyncio.gather(t_in, t_out, t_err, return_exceptions=True), timeout=1.0)
            except TimeoutError:
                for t in (t_in, t_out, t_err):
                    t.cancel()
                await asyncio.gather(t_in, t_out, t_err, return_exceptions=True)
            await asyncio.gather(t_wait, t_disc, t_ka, return_exceptions=True)
        except (ConnectionError, BrokenPipeError, ssl.SSLError, OSError, asyncio.CancelledError):
            _kill_proc_group()
            for t in (t_disc, t_ka, t_in, t_out, t_err):
                t.cancel()
            await proc.wait()
            await asyncio.gather(t_wait, t_disc, t_ka, t_in, t_out, t_err, return_exceptions=True)
            return False
        finally:
            if to_drain := [t for t in (t_in, t_out, t_err) if not t.done()]:
                for t in to_drain:
                    t.cancel()
                with suppress(Exception):
                    if proc.stdin is not None and not proc.stdin.is_closing():
                        proc.stdin.close()
                if (tr := getattr(proc, "_transport", None)) is not None:
                    for pipe_fd in (0, 1, 2):
                        with suppress(Exception):
                            if (pt := tr.get_pipe_transport(pipe_fd)) is not None:
                                pt.close()
                await asyncio.gather(*to_drain, return_exceptions=True)
            if to_cancel := [t for t in (t_disc, t_ka) if not t.done()]:
                for t in to_cancel:
                    t.cancel()
                await asyncio.gather(*to_cancel, return_exceptions=True)

        raw_rc = proc.returncode
        exit_code = 124 if timed_out else (1 if raw_rc is None else (128 + abs(raw_rc) if raw_rc < 0 else raw_rc))
        final_obj: dict[str, object] = {"t": "x", "code": exit_code, **({"timedOut": True} if timed_out else {})}
        async with write_lock:
            await send_chunk(writer, (_j(final_obj) + "\n").encode("utf-8"))
            await send_final_chunk(writer)
        return keep_alive and not writer.is_closing()

    async def _handle_file_put(
        self,
        headers: list[tuple[str, str]],
        qs: dict[str, list[str]],
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> bool:
        path = (qs.get("path") or [""])[0]
        if not path or "\x00" in path:
            await send_json(writer, 400, "Bad Request", {"error": "invalid path"}, close=True)
            return False
        mode_s = (qs.get("mode") or [""])[0]
        if mode_s and not re.fullmatch(r"[0-7]{3,4}", mode_s):
            await send_json(writer, 400, "Bad Request", {"error": f"invalid mode: {mode_s!r}"}, close=True)
            return False
        mkdir_flag = (qs.get("mkdir") or ["1"])[0] not in ("0", "false", "no")
        req_user = (qs.get("user") or [None])[0]
        if req_user is not None and not USER_SPEC_RE.fullmatch(req_user):
            await send_json(writer, 400, "Bad Request", {"error": f"invalid user: {req_user!r}"}, close=True)
            return False
        upload_op = (qs.get("op") or [""])[0]
        upload_id = (qs.get("uploadId") or [""])[0]
        if upload_op:
            if upload_op not in ("append", "commit", "abort") or not re.fullmatch(r"[A-Za-z0-9_-]{8,64}", upload_id):
                await send_json(writer, 400, "Bad Request", {"error": "invalid upload op or uploadId"}, close=True)
                return False
            tmp_path = f"{path}.sbx-tmp-{upload_id}"
            raw_tes = get_headers(headers, "Transfer-Encoding")
            cl_vals = [v.strip() for v in get_headers(headers, "Content-Length")]
            has_te = bool(raw_tes)
            if len(raw_tes) > 1 or (has_te and raw_tes[0].strip().lower() != "chunked") or (has_te and cl_vals):
                await send_json(writer, 400, "Bad Request", {"error": "unsupported framing headers"}, close=True)
                return False
            op_py = (
                "import json, os, sys\n"
                "cfg = json.loads(sys.argv[1])\n"
                "op, p, tmp = cfg['op'], cfg['path'], cfg['tmp']\n"
                "if op == 'abort':\n"
                "    try: os.unlink(tmp)\n"
                "    except OSError: pass\n"
                "    sys.stdout.write('0')\n"
                "elif op == 'commit':\n"
                "    if cfg.get('mode'):\n"
                "        os.chmod(tmp, int(cfg['mode'], 8))\n"
                "    st = os.stat(tmp)\n"
                "    os.replace(tmp, p)\n"
                "    sys.stdout.write(str(st.st_size))\n"
                "else:\n"
                "    if cfg.get('mkdir'):\n"
                "        d = os.path.dirname(p)\n"
                "        if d: os.makedirs(d, exist_ok=True)\n"
                "    total = 0\n"
                "    with open(tmp, 'ab') as f:\n"
                "        while True:\n"
                "            chunk = sys.stdin.buffer.read(65536)\n"
                "            if not chunk: break\n"
                "            f.write(chunk); total += len(chunk)\n"
                "    sys.stdout.write(str(total))\n"
            )
            cfg_json = _j({"op": upload_op, "path": path, "tmp": tmp_path, "mkdir": mkdir_flag, "mode": mode_s or None})
            if req_user is not None:
                wrap_cfg = {"user": req_user, "cmd": ["python3", "-I", "-c", op_py, cfg_json], "env": {}}
                wrap_b64 = base64.b64encode(_j(wrap_cfg).encode("utf-8")).decode("ascii")
                inner = ["python3", "-I", "-c", _EXEC_AS_USER_PY, wrap_b64]
            else:
                inner = ["python3", "-I", "-c", op_py, cfg_json]
            use_chroot = os.path.exists(os.path.join(self.run_dir, "sbx-root-chroot")) or os.path.exists(os.path.join(self.run_dir, "sbx-ns", "mnt"))
            _, argv = _enter_sandbox_argv(self.run_dir, self.root_dir, inner) if use_chroot else ("", inner)
            proc = await asyncio.create_subprocess_exec(
                argv[0], *argv[1:],
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=_clean_child_env(),
            )
            assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
            stdout_task = asyncio.create_task(proc.stdout.read())
            stderr_task = asyncio.create_task(proc.stderr.read())
            pipe_failed = False
            try:
                if upload_op == "append":
                    if has_te:
                        while True:
                            line = await _readline_crlf(reader, 120.0, "unexpected EOF in chunked body", "chunk size line")
                            size_tok = line.split(b";", 1)[0].strip()
                            if not HEX_CHUNK_RE.match(size_tok):
                                raise ValueError("invalid chunk size")
                            sz = int(size_tok, 16)
                            if sz == 0:
                                for _ in range(65):
                                    if await _readline_crlf(reader, 120.0, "unexpected EOF in chunk trailers", "chunk trailers") == b"\r\n":
                                        break
                                break
                            rem = sz
                            while rem > 0:
                                part = await asyncio.wait_for(reader.readexactly(min(65536, rem)), timeout=120.0)
                                if not pipe_failed:
                                    try:
                                        proc.stdin.write(part)
                                        await proc.stdin.drain()
                                    except (BrokenPipeError, ConnectionResetError):
                                        pipe_failed = True
                                rem -= len(part)
                            if await asyncio.wait_for(reader.readexactly(2), timeout=120.0) != b"\r\n":
                                raise ValueError("missing CRLF after chunk")
                    elif cl_vals:
                        if len(cl_vals) > 1 or not DIGITS_RE.match(cl_vals[0]):
                            raise ValueError("invalid Content-Length")
                        rem = int(cl_vals[0])
                        while rem > 0:
                            part = await asyncio.wait_for(reader.readexactly(min(65536, rem)), timeout=120.0)
                            if not pipe_failed:
                                try:
                                    proc.stdin.write(part)
                                    await proc.stdin.drain()
                                except (BrokenPipeError, ConnectionResetError):
                                    pipe_failed = True
                            rem -= len(part)
                with suppress(BrokenPipeError, ConnectionResetError, OSError):
                    proc.stdin.close()
                out_b, err_b = await asyncio.gather(stdout_task, stderr_task)
                rc = await proc.wait()
                if rc != 0 or pipe_failed:
                    await send_json(writer, 500, "Internal Server Error", {"error": err_b.decode("utf-8", "replace").strip() or f"exit {rc}"}, close=True)
                    return False
                await send_json(writer, 200, "OK", {"path": path, "size": int(out_b.decode("ascii", "ignore") or "0")})
                return True
            except BaseException as e:
                with suppress(Exception):
                    proc.kill()
                for t in (stdout_task, stderr_task):
                    if not t.done():
                        t.cancel()
                await asyncio.gather(stdout_task, stderr_task, return_exceptions=True)
                await proc.wait()
                await send_json(writer, 400, "Bad Request", {"error": str(e)}, close=True)
                return False
        raw_tes = get_headers(headers, "Transfer-Encoding")
        cl_vals = [v.strip() for v in get_headers(headers, "Content-Length")]
        has_te = bool(raw_tes)
        if len(raw_tes) > 1 or (has_te and raw_tes[0].strip().lower() != "chunked") or (has_te and cl_vals):
            await send_json(writer, 400, "Bad Request", {"error": "unsupported framing headers"}, close=True)
            return False
        writer_py = (
            "import json, os, sys, uuid\n"
            "cfg = json.loads(sys.argv[1])\n"
            "p = cfg['path']\n"
            "if cfg.get('mkdir'):\n"
            "    d = os.path.dirname(p)\n"
            "    if d: os.makedirs(d, exist_ok=True)\n"
            "tmp = f'{p}.sbx-tmp-{uuid.uuid4().hex[:12]}'\n"
            "total = 0\n"
            "try:\n"
            "    with open(tmp, 'wb') as f:\n"
            "        while True:\n"
            "            chunk = sys.stdin.buffer.read(65536)\n"
            "            if not chunk: break\n"
            "            f.write(chunk); total += len(chunk)\n"
            "    if cfg.get('mode'):\n"
            "        os.chmod(tmp, int(cfg['mode'], 8))\n"
            "    os.replace(tmp, p)\n"
            "    sys.stdout.write(str(total))\n"
            "except BaseException:\n"
            "    try: os.unlink(tmp)\n"
            "    except OSError: pass\n"
            "    raise\n"
        )
        cfg_json = _j({"path": path, "mkdir": mkdir_flag, "mode": mode_s or None})
        if req_user is not None:
            wrap_cfg = {"user": req_user, "cmd": ["python3", "-I", "-c", writer_py, cfg_json], "env": {}}
            wrap_b64 = base64.b64encode(_j(wrap_cfg).encode("utf-8")).decode("ascii")
            inner = ["python3", "-I", "-c", _EXEC_AS_USER_PY, wrap_b64]
        else:
            inner = ["python3", "-I", "-c", writer_py, cfg_json]
        use_chroot = os.path.exists(os.path.join(self.run_dir, "sbx-root-chroot")) or os.path.exists(os.path.join(self.run_dir, "sbx-ns", "mnt"))
        if use_chroot:
            _, argv = _enter_sandbox_argv(self.run_dir, self.root_dir, inner)
        else:
            argv = inner
        proc = await asyncio.create_subprocess_exec(
            argv[0], *argv[1:],
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=_clean_child_env(),
        )
        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
        stdout_task = asyncio.create_task(proc.stdout.read())
        stderr_task = asyncio.create_task(proc.stderr.read())
        pipe_failed = False
        total = 0
        try:
            if has_te:
                while True:
                    line = await _readline_crlf(reader, 120.0, "unexpected EOF in chunked body", "chunk size line")
                    size_tok = line.split(b";", 1)[0].strip()
                    if not HEX_CHUNK_RE.match(size_tok):
                        raise ValueError("invalid chunk size")
                    sz = int(size_tok, 16)
                    if sz == 0:
                        for _ in range(65):
                            if await _readline_crlf(reader, 120.0, "unexpected EOF in chunk trailers", "chunk trailers") == b"\r\n":
                                break
                        break
                    rem = sz
                    while rem > 0:
                        part = await asyncio.wait_for(reader.readexactly(min(65536, rem)), timeout=120.0)
                        if not pipe_failed:
                            try:
                                proc.stdin.write(part)
                                await proc.stdin.drain()
                            except (BrokenPipeError, ConnectionResetError):
                                pipe_failed = True
                        rem -= len(part)
                        total += len(part)
                    if await asyncio.wait_for(reader.readexactly(2), timeout=120.0) != b"\r\n":
                        raise ValueError("missing CRLF after chunk")
            elif cl_vals:
                if len(cl_vals) > 1 or not DIGITS_RE.match(cl_vals[0]):
                    raise ValueError("invalid Content-Length")
                rem = int(cl_vals[0])
                while rem > 0:
                    part = await asyncio.wait_for(reader.readexactly(min(65536, rem)), timeout=120.0)
                    if not pipe_failed:
                        try:
                            proc.stdin.write(part)
                            await proc.stdin.drain()
                        except (BrokenPipeError, ConnectionResetError):
                            pipe_failed = True
                    rem -= len(part)
                    total += len(part)
            with suppress(BrokenPipeError, ConnectionResetError, OSError):
                proc.stdin.close()
            out_b, err_b = await asyncio.gather(stdout_task, stderr_task)
            rc = await proc.wait()
            if rc != 0 or pipe_failed:
                await send_json(writer, 500, "Internal Server Error", {"error": err_b.decode("utf-8", "replace").strip() or f"exit {rc}"}, close=True)
                return False
            await send_json(writer, 200, "OK", {"path": path, "size": total})
            return True
        except BaseException as e:
            with suppress(Exception):
                proc.kill()
            for t in (stdout_task, stderr_task):
                if not t.done():
                    t.cancel()
            await asyncio.gather(stdout_task, stderr_task, return_exceptions=True)
            await proc.wait()
            await send_json(writer, 400, "Bad Request", {"error": str(e)}, close=True)
            return False

    async def _handle_file_get(self, qs: dict[str, list[str]], writer: asyncio.StreamWriter) -> bool:
        path = (qs.get("path") or [""])[0]
        if not path or "\x00" in path:
            await send_json(writer, 400, "Bad Request", {"error": "invalid path"}, close=True)
            return False
        req_user = (qs.get("user") or [None])[0]
        if req_user is not None and not USER_SPEC_RE.fullmatch(req_user):
            await send_json(writer, 400, "Bad Request", {"error": f"invalid user: {req_user!r}"}, close=True)
            return False
        reader_py = (
            "import os, sys\n"
            "p = sys.argv[1]\n"
            "if os.path.isdir(p): sys.exit(67)\n"
            "if not os.path.exists(p): sys.exit(66)\n"
            "with open(p, 'rb') as f:\n"
            "    while True:\n"
            "        c = f.read(65536)\n"
            "        if not c: break\n"
            "        sys.stdout.buffer.write(c)\n"
        )
        if req_user is not None:
            wrap_cfg = {"user": req_user, "cmd": ["python3", "-I", "-c", reader_py, path], "env": {}}
            wrap_b64 = base64.b64encode(_j(wrap_cfg).encode("utf-8")).decode("ascii")
            inner = ["python3", "-I", "-c", _EXEC_AS_USER_PY, wrap_b64]
        else:
            inner = ["python3", "-I", "-c", reader_py, path]
        use_chroot = os.path.exists(os.path.join(self.run_dir, "sbx-root-chroot")) or os.path.exists(os.path.join(self.run_dir, "sbx-ns", "mnt"))
        if use_chroot:
            _, argv = _enter_sandbox_argv(self.run_dir, self.root_dir, inner)
        else:
            argv = inner
        proc = await asyncio.create_subprocess_exec(
            argv[0], *argv[1:],
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=_clean_child_env(),
        )
        assert proc.stdout is not None and proc.stderr is not None
        try:
            first = await proc.stdout.read(65536)
            if not first:
                err_b = await proc.stderr.read()
                rc = await proc.wait()
                if rc == 66:
                    await send_json(writer, 404, "Not Found", {"error": f"no such file: {path}"})
                    return True
                if rc == 67:
                    await send_json(writer, 400, "Bad Request", {"error": f"path is a directory: {path}"})
                    return True
                if rc != 0:
                    await send_json(writer, 500, "Internal Server Error", {"error": err_b.decode("utf-8", "replace").strip() or f"exit {rc}"}, close=True)
                    return False
            head = (
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: application/octet-stream\r\n"
                "Transfer-Encoding: chunked\r\n"
                "Connection: close\r\n\r\n"
            ).encode("latin-1")
            writer.write(head)
            await writer.drain()
            if first:
                writer.write(f"{len(first):x}\r\n".encode("ascii") + first + b"\r\n")
                await writer.drain()
            while True:
                chunk = await proc.stdout.read(65536)
                if not chunk:
                    break
                writer.write(f"{len(chunk):x}\r\n".encode("ascii") + chunk + b"\r\n")
                await writer.drain()
            err_b = await proc.stderr.read()
            rc = await proc.wait()
            if rc != 0:
                log(f"file GET {path} failed mid-stream (rc={rc}): {err_b.decode('utf-8', 'replace').strip()}")
                return False
            writer.write(b"0\r\n\r\n")
            await writer.drain()
            return False
        finally:
            if proc.returncode is None:
                with suppress(Exception):
                    proc.kill()
                await proc.wait()

    async def _handle_tunnel(
        self, head: bytes, qs: dict[str, list[str]], ws_reader: asyncio.StreamReader, ws_writer: asyncio.StreamWriter,
    ) -> None:
        try:
            port = int((qs.get("port") or [""])[0])
        except ValueError:
            return await send_json(ws_writer, 400, "Bad Request", {"error": "invalid port"}, close=True)
        if not (1 <= port <= 65535):
            return await send_json(ws_writer, 400, "Bad Request", {"error": "port out of range (1..65535)"}, close=True)
        if port == self.port:
            return await send_json(ws_writer, 403, "Forbidden", {"error": "cannot tunnel to agent control port"}, close=True)
        try:
            from websockets.exceptions import InvalidState
            from websockets.frames import Frame, Opcode
            from websockets.http11 import Request
            from websockets.protocol import State
            from websockets.server import ServerProtocol
        except ImportError:
            return await send_json(ws_writer, 503, "Service Unavailable", {"error": "websockets package not installed"}, close=True)

        proto = ServerProtocol(max_size=MAX_BODY, extensions=None)
        proto.receive_data(head)
        reqs = proto.events_received()
        if not reqs or not isinstance(reqs[0], Request):
            return await send_json(ws_writer, 400, "Bad Request", {"error": "invalid WebSocket upgrade request"}, close=True)
        resp = proto.accept(reqs[0])
        if resp.status_code != 101:
            proto.send_response(resp)
            for chunk in proto.data_to_send():
                if chunk:
                    ws_writer.write(chunk)
            await ws_writer.drain()
            return
        try:
            tcp_reader, tcp_writer = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port, limit=CHUNK * 2), timeout=5.0)
        except Exception as e:
            return await send_json(ws_writer, 502, "Bad Gateway", {"error": f"cannot connect to 127.0.0.1:{port}: {e}"}, close=True)

        ws_write_lock = asyncio.Lock()

        async def _write_ws_locked(chunks: list[bytes]) -> bool:
            eof = False
            for chunk in chunks:
                if chunk:
                    ws_writer.write(chunk)
                else:
                    eof = True
            await ws_writer.drain()
            if eof and ws_writer.can_write_eof():
                ws_writer.write_eof()
            return eof

        proto.send_response(resp)
        async with ws_write_lock:
            await _write_ws_locked(proto.data_to_send())

        async def ws_to_tcp() -> None:
            try:
                while chunk := await ws_reader.read(CHUNK):
                    async with ws_write_lock:
                        proto.receive_data(chunk)
                        eof = await _write_ws_locked(proto.data_to_send())
                        events = proto.events_received()
                        st = proto.state
                    for ev in events:
                        if isinstance(ev, Frame) and ev.opcode in (Opcode.CONT, Opcode.TEXT, Opcode.BINARY) and ev.data:
                            tcp_writer.write(ev.data)
                            await tcp_writer.drain()
                    if eof or st is not State.OPEN:
                        break
                else:
                    async with ws_write_lock:
                        proto.receive_eof()
                        await _write_ws_locked(proto.data_to_send())
            except (ConnectionError, ssl.SSLError, OSError, ValueError, InvalidState, asyncio.CancelledError):
                pass
            finally:
                with suppress(Exception):
                    if tcp_writer.can_write_eof():
                        tcp_writer.write_eof()

        async def tcp_to_ws() -> None:
            try:
                while data := await tcp_reader.read(CHUNK):
                    async with ws_write_lock:
                        if proto.state is not State.OPEN:
                            return
                        proto.send_binary(data)
                        if await _write_ws_locked(proto.data_to_send()):
                            return
                async with ws_write_lock:
                    if proto.state is State.OPEN:
                        proto.send_close(1000)
                        await _write_ws_locked(proto.data_to_send())
            except (ConnectionError, ssl.SSLError, OSError, InvalidState, asyncio.CancelledError):
                pass

        t1, t2 = asyncio.create_task(ws_to_tcp()), asyncio.create_task(tcp_to_ws())
        try:
            done, pending = await asyncio.wait([t1, t2], return_when=asyncio.FIRST_COMPLETED)
            if pending:
                try:
                    await asyncio.wait_for(asyncio.gather(*pending, return_exceptions=True), timeout=0.5)
                except TimeoutError:
                    for p in pending:
                        p.cancel()
                    await asyncio.gather(*pending, return_exceptions=True)
            for d in done:
                _ = d.exception() if not d.cancelled() else None
        finally:
            close_writer(tcp_writer)
            close_writer(ws_writer)


# ---------------------------------------------------------------- Launch CLI helpers


def _load_json_dict(path: str) -> dict:
    if not path or not os.path.isfile(path):
        return {}
    try:
        with open(path, encoding="utf-8") as f:
            return obj if isinstance(obj := json.load(f), dict) else {}
    except Exception:
        return {}


def _proc_stat_after_comm(proc_dir: str, pid: int) -> list[str]:
    with open(f"{proc_dir}/{pid}/stat", "r", encoding="utf-8", errors="ignore") as f:
        raw = f.read()
    rparen = raw.rfind(")")
    return raw[rparen + 2 :].split() if rparen > 0 else []


def _ns_id(path: str) -> tuple[int, int] | None:
    try:
        st = os.stat(path)
        return (st.st_dev, st.st_ino)
    except OSError:
        return None


def find_guest_targets(
    root_real: str,
    exclude: set[int],
    child_pid: int = 0,
    proc_dir: str = "/proc",
    root_ns_path: str | None = None,
) -> set[int]:
    targets: set[int] = set()
    ppid_children: dict[int, list[int]] = {}
    root_ns_id = _ns_id(root_ns_path) if root_ns_path else None
    pod_ns_id = _ns_id(f"{proc_dir}/self/ns/mnt") if root_ns_id is not None else None
    check_mnt_ns = root_ns_id is not None and root_ns_id != pod_ns_id
    for name in os.listdir(proc_dir):
        if not name.isdigit() or (pid := int(name)) in exclude:
            continue
        with suppress(OSError, ValueError):
            if len(rest := _proc_stat_after_comm(proc_dir, pid)) >= 2:
                ppid_children.setdefault(int(rest[1]), []).append(pid)
        if check_mnt_ns and _ns_id(f"{proc_dir}/{pid}/ns/mnt") == root_ns_id:
            targets.add(pid)
            continue
        for attr in ("root", "cwd", "exe"):
            with suppress(OSError):
                link_path = f"{proc_dir}/{pid}/{attr}"
                target = os.readlink(link_path)
                if attr == "exe" and target.endswith(" (deleted)"):
                    target = target[:-10]
                if not target.startswith("/") or "/../" in target or target.endswith("/.."):
                    target = os.path.realpath(link_path)
                if _in_tree(target, root_real):
                    targets.add(pid)
                    break

    visited: set[int] = set()
    stack = list(targets) + ([child_pid] if child_pid > 0 and child_pid not in exclude and os.path.exists(f"{proc_dir}/{child_pid}") else [])
    while stack:
        if (p := stack.pop()) in visited or p in exclude:
            continue
        visited.add(p)
        targets.add(p)
        stack.extend(ppid_children.get(p, []))
    return targets


def _run_stop_guest_pids_cli(root_dir: str, self_pid: int, agent_pid: int, child_pid: int) -> None:
    root_real, exclude = os.path.realpath(root_dir), {1, self_pid, agent_pid, os.getpid()}
    root_ns_path = os.path.join(os.environ.get("SBX_RUN_DIR") or "/run", "sbx-ns", "mnt")

    def alive(pids: set[int]) -> set[int]:
        out: set[int] = set()
        for p in pids:
            with suppress(OSError):
                os.kill(p, 0)
                if not ((rest := _proc_stat_after_comm("/proc", p)) and rest[0].startswith("Z")):
                    out.add(p)
        return out

    if not (pids := find_guest_targets(root_real, exclude, child_pid=child_pid, root_ns_path=root_ns_path)):
        return
    for p in pids:
        with suppress(OSError):
            os.kill(p, signal.SIGTERM)

    try:
        grace_s = max(0.1, min(10.0, float(os.environ.get("SBX_STOP_GRACE_SECS") or "2.0")))
    except ValueError:
        grace_s = 2.0
    deadline, tries = time.monotonic() + grace_s, 0
    while time.monotonic() < deadline:
        if not alive(pids | find_guest_targets(root_real, exclude, child_pid=child_pid, root_ns_path=root_ns_path)):
            return
        time.sleep(0.01 if tries < 10 else 0.05)
        tries += 1

    k_deadline = time.monotonic() + 1.0
    while time.monotonic() < k_deadline:
        if not (still := alive(find_guest_targets(root_real, exclude, child_pid=child_pid, root_ns_path=root_ns_path) | pids)):
            return
        for p in still:
            with suppress(OSError):
                os.kill(p, signal.SIGKILL)
        time.sleep(0.02)


def _run_stream_claim_cli(claim_fifo: str, stream_fifo: str, failed_file: str) -> None:
    _load_heavy_imports()
    rfd = os.open(stream_fifo, os.O_RDONLY | os.O_NONBLOCK)
    try:
        _write_fifo_blocking(claim_fifo, b"go\n")
        buf, deadline, done = b"", time.monotonic() + CLAIM_STREAM_DEADLINE_SECONDS, False
        while not done and time.monotonic() < deadline:
            if not select.select([rfd], [], [], 0.2)[0]:
                if os.path.exists(failed_file):
                    # launch.sh's die() writes "sbx: why" here before it sends "why" down the stream: the same words either way.
                    sys.stdout.write(f"S:failed: {_read_text_or(failed_file, 'boot failed').removeprefix('sbx: ')}\n")
                    sys.stdout.flush()
                    done = True
                continue
            while True:
                try:
                    chunk = os.read(rfd, 65536)
                except OSError as e:
                    if e.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                        break
                    raise
                if not chunk:
                    done = True
                    break
                buf += chunk
                while b"\n" in buf:
                    line_b, buf = buf.split(b"\n", 1)
                    line = line_b.decode("utf-8", errors="replace").rstrip("\r")
                    sys.stdout.write(line + "\n")
                    sys.stdout.flush()
                    if line in ("S:ready", "S:failed") or line.startswith("S:failed:"):
                        done = True
                        break
                if done:
                    break
    finally:
        os.close(rfd)
        _unlink_quiet(stream_fifo)


def _run_spawn_guest_cli(fifo: str, root: str, env_json: str, env_sh: str, cmd: list[str]) -> None:
    if not cmd:
        raise SystemExit("sbx-agent --spawn-guest: missing command")
    run_dir = os.environ.get("SBX_RUN_DIR") or (os.path.dirname(env_json) if env_json else "") or "/run"
    enter_bin, enter_argv = _enter_sandbox_argv(run_dir, root, cmd)
    keep = _clean_child_env("SBX_DISK_BACKING_DIR", "SBX_PROC_FILESYSTEMS", "SBX_STANDBY_BIN_DIR", "SBX_TEST_DISK_FREE_PCT")
    os.environ.clear()
    os.environ.update(keep)
    os.environ.update(load_claim_env_file(env_sh, env_json))
    _close_quiet_fd(8)
    if fifo:
        if (fd := _open_fifo_writer_retry(fifo, 2.0, step=0.01)) is not None:
            if fd != 9:
                os.dup2(fd, 9)
                os.close(fd)
            os.set_inheritable(9, True)
            os.environ["SBX_STREAM_FD"] = "9"
        else:
            os.environ.pop("SBX_STREAM_FD", None)
            _unlink_quiet(fifo)
    os.execvp(enter_bin, enter_argv)


def _run_install_bundle_cli(root_dir: str, src_sbx: str, src_root: str) -> None:
    root_real = os.path.realpath(root_dir)

    def safe_makedirs(dst_dir: str) -> None:
        rel = os.path.relpath(os.path.abspath(dst_dir), root_real)
        if rel == ".":
            return
        if rel == ".." or rel.startswith(".." + os.sep):
            raise ValueError(f"path escapes root: {dst_dir}")
        cur = root_real
        for seg in rel.split(os.sep):
            cur = os.path.join(cur, seg)
            if os.path.islink(cur):
                raise ValueError(f"symlink component in root: {cur}")
            os.makedirs(cur, exist_ok=True)
        if not _in_tree(cur, root_real, resolve=True):
            raise ValueError(f"dir resolved outside root: {dst_dir}")

    def copy_tree(src_base: str, dst_base: str, base_mode: int | None = None) -> None:
        if not os.path.isdir(src_base):
            return
        safe_makedirs(dst_base)
        if base_mode is not None:
            os.chmod(dst_base, base_mode)
        for cur_dir, dirs, files in os.walk(src_base):
            rel_dir = os.path.relpath(cur_dir, src_base)
            dst_dir = dst_base if rel_dir == "." else os.path.join(dst_base, rel_dir)
            safe_makedirs(dst_dir)
            for d in dirs:
                safe_makedirs(os.path.join(dst_dir, d))
            for fname in files:
                sfile = os.path.join(cur_dir, fname)
                if os.path.islink(sfile) or not os.path.isfile(sfile):
                    continue
                dfile = os.path.join(dst_dir, fname)
                if os.path.islink(dfile):
                    os.unlink(dfile)
                mode = os.stat(sfile).st_mode & 0o777
                fd = os.open(dfile, os.O_CREAT | os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW, mode)
                try:
                    with os.fdopen(fd, "wb") as out_f, open(sfile, "rb") as in_f:
                        while chunk := in_f.read(262144):
                            out_f.write(chunk)
                except BaseException:
                    _close_quiet_fd(fd)
                    raise
                os.chmod(dfile, mode)

    copy_tree(src_sbx, os.path.join(root_real, "run", "sbx"), 0o700)
    copy_tree(src_root, root_real, None)


def _run_extract_base_id_cli(direct_path: str, meta_path: str, fallback_id: str) -> None:
    if bid := (str(_load_json_dict(meta_path).get("base_id") or "").strip() or _extract_base_id_from_direct(_load_json_dict(direct_path), fallback_id)):
        print(bid)


def _run_rollback_meta_cli(rb_path: str, snaps_dir: str, direct_path: str, meta_path: str) -> None:
    d = _load_json_dict(rb_path)
    snap_key, fallback = str(d.get("snapKeyId") or ""), str(d.get("targetBaseId") or "")
    for k, v in (("snap_key_id", snap_key), ("target_base_id", fallback), ("target_docker_digest", str(d.get("dockerDigest") or ""))):
        print(f"{k}={shlex.quote(v)}")
    for k, fld in (("has_base", "hasBase"), ("has_delta", "hasDelta"), ("has_docker", "hasDocker")):
        print(f"{k}={1 if d.get(fld) else 0}")
    if snap_key and not snap_key.startswith(".") and "/" not in snap_key and snap_key not in (".", ".."):
        if cd := _load_json_dict(os.path.join(snaps_dir, snap_key, "meta.json")):
            print(f"cow_base_id={shlex.quote(str(cd.get('diskBaseId') or ''))}\ncow_kind={shlex.quote(str(cd.get('kind') or ''))}\nhas_cow_meta=1")
    bid = str(_load_json_dict(meta_path).get("base_id") or "").strip() or _extract_base_id_from_direct(_load_json_dict(direct_path), fallback)
    print(f"stage_base_id={shlex.quote(bid)}\nhas_rb_base_id=1")


def _run_unpack_claim_cli(payload_path: str) -> None:
    _load_heavy_imports()
    os.umask(0o077)
    run_dir = os.environ.get("SBX_RUN_DIR", "/run")
    nitro_dir = os.environ.get("SBX_NITRO_DIR", os.path.join(run_dir, "sbx-nitro"))
    snapshot_dir = os.environ.get("SBX_SNAPSHOT_DIR", os.path.join(run_dir, "sbx-snapshot"))
    raw = sys.stdin.read() if payload_path == "-" else open(payload_path, encoding="utf-8").read()
    payload = json.loads(raw) if raw.strip() else {}
    if not isinstance(payload, dict):
        raise SystemExit("sbx-agent --unpack-claim: payload must be a JSON object")
    unpack_claim_payload(payload, nitro_dir, snapshot_dir, run_dir)


def _precompile_self(run_dir: str) -> None:
    import py_compile
    src = __file__
    if not src.endswith(".py") or not os.path.isfile(src) or not os.path.isdir(run_dir):
        return
    dst = os.path.join(run_dir, "agent.pyc")
    tmp = os.path.join(run_dir, f".agent.{os.getpid()}.pyc.tmp")
    try:
        py_compile.compile(src, cfile=tmp, doraise=True)
        os.chmod(tmp, 0o644)
        os.replace(tmp, dst)
    except Exception:
        _unlink_quiet(tmp)


async def run_agent(args: argparse.Namespace) -> None:
    _load_heavy_imports()
    os.umask(0o077)
    expected_hash = os.environ.pop("SBX_AGENT_TOKEN_HASH", "").strip()
    if not HEX64_RE.match(expected_hash):
        raise SystemExit("sbx-agent: SBX_AGENT_TOKEN_HASH env var must be a 64-character hex SHA-256 digest")

    run_dir = os.environ.get("SBX_RUN_DIR", "/run")
    nitro_dir = os.environ.get("SBX_NITRO_DIR", os.path.join(run_dir, "sbx-nitro"))
    snapshot_dir = os.environ.get("SBX_SNAPSHOT_DIR", os.path.join(run_dir, "sbx-snapshot"))
    root_dir = os.environ.get("SBX_ROOT_DIR", "/sbx-root")
    pod_name = os.environ.get("POD_NAME") or os.environ.get("HOSTNAME") or socket.gethostname()
    listen = args.listen if args.listen is not None else os.environ.get("SBX_AGENT_LISTEN", "0.0.0.0")
    port = args.port if args.port is not None else int(os.environ.get("SBX_AGENT_PORT", "19222"))

    ssl_ctx, cert_sha256 = (None, "") if args.insecure_test else generate_ephemeral_tls_context(os.path.join(run_dir, "sbx-agent-tls"))
    agent = SbxAgent(
        token_hash=expected_hash, run_dir=run_dir, nitro_dir=nitro_dir, snapshot_dir=snapshot_dir,
        root_dir=root_dir, pod_name=pod_name, no_chroot=bool(args.no_chroot), cert_sha256=cert_sha256, port=port,
    )
    server = await asyncio.start_server(agent.handle_client, listen, port, ssl=ssl_ctx, limit=HEAD_LIMIT)
    agent.port = actual_port = server.sockets[0].getsockname()[1]

    stop_event, loop = asyncio.Event(), asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        with suppress(NotImplementedError):
            loop.add_signal_handler(sig, stop_event.set)
    if args.ready_file:
        ready_obj = {"port": actual_port, "tls": ssl_ctx is not None, "pod": pod_name, **({"certSha256": cert_sha256} if cert_sha256 else {})}
        _write_file_mode(args.ready_file, _j(ready_obj).encode("utf-8"), 0o600)

    log("ready", f"{listen}:{actual_port}", f"tls={'on' if ssl_ctx else 'off'}", f"pod={pod_name}")
    precompile_task = asyncio.create_task(asyncio.to_thread(_precompile_self, run_dir))
    try:
        await stop_event.wait()
    finally:
        if not precompile_task.done():
            precompile_task.cancel()
        await asyncio.gather(precompile_task, return_exceptions=True)
        server.close()
        await server.wait_closed()


def _run_stream_fail_cli(fifo: str, msg: str) -> None:
    if (fd := _open_fifo_writer_retry(fifo, 1.0, step=0.02)) is not None:
        try:
            os.write(fd, f"S:failed: {msg}\n".encode("utf-8", errors="replace"))
        finally:
            os.close(fd)


def _run_mounts_under_cli(mode: str, root_norm: str) -> int:
    mps: list[str] = []
    with open("/proc/mounts", encoding="utf-8", errors="replace") as f:
        for line in f:
            if len(parts := line.split()) < 2:
                continue
            mp = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), parts[1])
            if mode == "check" and (mp == root_norm or mp.startswith(root_norm + "/")):
                return 0
            if mode == "list" and mp.startswith(root_norm + "/"):
                mps.append(mp)
    if mode == "check":
        return 1
    for mp in sorted(mps, key=lambda p: (p.count("/"), len(p)), reverse=True):
        sys.stdout.buffer.write(mp.encode("utf-8", errors="surrogateescape") + b"\0")
    return 0


def _run_read_cmd_cli(json_path: str) -> None:
    with open(json_path, encoding="utf-8") as f:
        for x in json.load(f):
            sys.stdout.buffer.write(str(x).encode("utf-8") + b"\0")


def main() -> None:
    argc = len(sys.argv)
    cmd = sys.argv[1] if argc > 1 else ""
    if cmd == "--spawn-guest":
        rest = sys.argv[2:]
        if len(rest) < 4:
            raise SystemExit("sbx-agent: --spawn-guest expects FIFO ROOT ENV_JSON ENV_SH [--] CMD...")
        fifo, root, env_json, env_sh = rest[:4]
        return _run_spawn_guest_cli(fifo, root, env_json, env_sh, rest[5:] if len(rest) > 4 and rest[4] == "--" else rest[4:])
    if cmd == "--install-bundle" and argc == 5:
        return _run_install_bundle_cli(sys.argv[2], sys.argv[3], sys.argv[4])
    if cmd == "--stop-guest-pids" and argc == 6:
        return _run_stop_guest_pids_cli(sys.argv[2], int(sys.argv[3] or 0), int(sys.argv[4] or 0), int(sys.argv[5] or 0))
    if cmd == "--mounts-under" and argc == 4:
        raise SystemExit(_run_mounts_under_cli(sys.argv[2], sys.argv[3]))
    if cmd == "--rollback-meta" and argc == 6:
        return _run_rollback_meta_cli(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5])
    if cmd == "--extract-base-id" and argc in (4, 5):
        return _run_extract_base_id_cli(sys.argv[2], sys.argv[3], sys.argv[4] if argc == 5 else "")
    if cmd == "--read-cmd" and argc == 3:
        return _run_read_cmd_cli(sys.argv[2])
    if cmd == "--stream-fail" and argc == 4:
        return _run_stream_fail_cli(sys.argv[2], sys.argv[3])

    _load_heavy_imports()
    parser = argparse.ArgumentParser(description="sbx in-pod direct agent daemon")
    parser.add_argument("--listen", default=None)
    parser.add_argument("--port", type=int, default=None)
    parser.add_argument("--insecure-test", action="store_true")
    parser.add_argument("--no-chroot", action="store_true")
    parser.add_argument("--ready-file", default=None)
    parser.add_argument("--unpack-claim", default=None, metavar="PATH")
    parser.add_argument("--stream-claim", nargs=3, default=None, metavar=("CLAIM_FIFO", "STREAM_FIFO", "FAILED_FILE"))
    parser.add_argument("--install-bundle", nargs=3, default=None, metavar=("ROOT", "SRC_SBX", "SRC_ROOT"))
    parser.add_argument("--stop-guest-pids", nargs=4, default=None, metavar=("ROOT", "SELF_PID", "AGENT_PID", "CHILD_PID"))
    parser.add_argument("--extract-base-id", nargs="+", default=None, metavar="PATH")
    parser.add_argument("--rollback-meta", nargs=4, default=None, metavar=("RB_JSON", "SNAPS_DIR", "DIRECT_JSON", "META_JSON"))
    parser.add_argument("--stream-fail", nargs=2, default=None, metavar=("FIFO", "MSG"))
    parser.add_argument("--mounts-under", nargs=2, default=None, metavar=("MODE", "ROOT_NORM"))
    parser.add_argument("--read-cmd", default=None, metavar="JSON_PATH")
    args = parser.parse_args()

    if args.extract_base_id is not None:
        if len(args.extract_base_id) not in (2, 3):
            parser.error("--extract-base-id expects 2 or 3 arguments: DIRECT_JSON META_JSON [FALLBACK_ID]")
        return _run_extract_base_id_cli(args.extract_base_id[0], args.extract_base_id[1], args.extract_base_id[2] if len(args.extract_base_id) > 2 else "")
    if args.stop_guest_pids is not None:
        r_dir, s_pid, a_pid, c_pid = args.stop_guest_pids
        return _run_stop_guest_pids_cli(r_dir, int(s_pid or 0), int(a_pid or 0), int(c_pid or 0))
    if args.mounts_under is not None:
        raise SystemExit(_run_mounts_under_cli(*args.mounts_under))
    for attr, fn, multi in (
        ("unpack_claim", _run_unpack_claim_cli, False), ("stream_claim", _run_stream_claim_cli, True),
        ("install_bundle", _run_install_bundle_cli, True), ("rollback_meta", _run_rollback_meta_cli, True),
        ("stream_fail", _run_stream_fail_cli, True), ("read_cmd", _run_read_cmd_cli, False),
    ):
        if (val := getattr(args, attr)) is not None:
            return fn(*val) if multi else fn(val)
    asyncio.run(run_agent(args))


if __name__ == "__main__":
    main()
