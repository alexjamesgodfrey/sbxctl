#!/usr/bin/env python3
"""In-pod direct agent daemon (`sbx-agent`) for AWS Nitro Sandboxes.

Runs outside `chroot "$ROOT"` as a background child of PID 1 (`launch.sh`), listening on
`0.0.0.0:${SBX_AGENT_PORT:-19222}` with an ephemeral ECDSA P-256 self-signed TLS certificate
generated at startup via `openssl`.

Authentication on EVERY endpoint:
  - Reads `SBX_AGENT_TOKEN_HASH` (64-char hex SHA-256 of per-pod token) at startup and
    immediately removes `SBX_AGENT_*` vars from child environments so untrusted sandbox code
    never inherits them.
  - Validates `Authorization: Bearer <token>` via constant-time `hmac.compare_digest`
    comparing `sha256(token).hexdigest()` against `SBX_AGENT_TOKEN_HASH`.

Endpoints:
  - GET  /v1/health            -> 200 {"ok": true, "state": "standby"|"booting"|"ready", "pod": "...", "certSha256": "..."}
  - POST /v1/claim[?stream=1] -> atomic claim (409 if already claimed), unpacks claimPayload &
                                  bundleB64, signals sbx-claim-fifo, optionally streams live
                                  S:/E:/P: lines from sbx-boot-stream.fifo
  - POST /v1/rollback[?stream=1] -> atomic in-pod rollback (409 if rollback already in flight),
                                  validates & stages payload non-destructively, signals PID 1,
                                  streams live S:/E:/P: lines from sbx-boot-stream.fifo
  - POST /v1/exec              -> streams NDJSON {"t":"o"|"e","d":"<b64>"} & {"t":"x","code":N}
  - GET  /v1/tunnel?port=N     -> RFC 6455 WebSocket upgrade bridging binary WS frames <-> 127.0.0.1:N

Also supports `--unpack-claim <payload.json>` CLI mode for reuse from `launch.sh`.

Python 3.12 standard library + `openssl` CLI only (zero external deps, single-file script).
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import gzip
import hashlib
import hmac
import io
import json
import math
import os
import posixpath
import re
import shlex
import shutil
import signal
import socket
import ssl
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.parse
import uuid


CHUNK = 65_536
HEAD_LIMIT = 131_072
MAX_BODY = 64 * 1024 * 1024
MAX_CLAIM_DECOMPRESSED = 128 * 1024 * 1024
MAX_CLAIM_FILES = 4096
CLAIM_STREAM_DEADLINE_SECONDS = 600.0
DEFAULT_EXEC_KEEPALIVE_SECONDS = 20.0
WS_MAGIC_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}\Z")
HEX_CHUNK_RE = re.compile(rb"^[0-9a-fA-F]+\Z")
DIGITS_RE = re.compile(r"^[0-9]+\Z")
HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+\Z")
ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\Z")
SNAP_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
BOOT_FLAG_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}\Z")
EXPORT_LINE_RE = re.compile(r"^export\s+([A-Za-z_][A-Za-z0-9_]*)=(.*)\Z")
INTERNAL_SBX_ENV_KEYS = frozenset({
    "SBX_RUN_DIR",
    "SBX_NITRO_DIR",
    "SBX_SNAPSHOT_DIR",
    "SBX_ROOT_DIR",
    "SBX_DISK_DIR",
    "SBX_RUNTIME_DIR",
    "SBX_STREAM_FD",
})


def log(*parts: object) -> None:
    print(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "[sbx-agent]", *parts, flush=True)


# ---------------------------------------------------------------- TLS cert helper


def generate_ephemeral_tls_context(tls_dir: str) -> tuple[ssl.SSLContext, str]:
    os.makedirs(tls_dir, mode=0o700, exist_ok=True)
    key_path = os.path.join(tls_dir, "agent.key")
    cert_path = os.path.join(tls_dir, "agent.crt")
    done = subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            key_path,
            "-out",
            cert_path,
            "-days",
            "7",
            "-subj",
            "/CN=sbx-agent",
            "-addext",
            "subjectAltName=DNS:sbx-agent,DNS:localhost,IP:127.0.0.1",
            "-addext",
            "basicConstraints=critical,CA:FALSE",
            "-addext",
            "extendedKeyUsage=serverAuth",
        ],
        capture_output=True,
    )
    if done.returncode != 0:
        raise RuntimeError(f"openssl cert generation failed: {done.stderr.decode(errors='replace').strip()[-300:]}")
    os.chmod(key_path, 0o600)
    os.chmod(cert_path, 0o600)
    with open(cert_path, encoding="utf-8") as f:
        cert_pem = f.read()
    cert_sha256 = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert_pem)).hexdigest()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    try:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    except (ValueError, ssl.SSLError):
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_alpn_protocols(["http/1.1"])
    ctx.load_cert_chain(cert_path, key_path)
    return ctx, cert_sha256


# ---------------------------------------------------------------- HTTP/1.1 & WebSocket helpers


async def read_http_head(reader: asyncio.StreamReader, *, timeout: float = 30.0) -> bytes:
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
    text = head[:-4].decode("latin-1")
    lines = text.split("\r\n")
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


def get_header(headers: list[tuple[str, str]], name: str) -> str | None:
    target = name.lower()
    for k, v in headers:
        if k.lower() == target:
            return v
    return None


def get_headers(headers: list[tuple[str, str]], name: str) -> list[str]:
    target = name.lower()
    return [v for k, v in headers if k.lower() == target]


async def read_body_bytes(
    reader: asyncio.StreamReader,
    headers: list[tuple[str, str]],
    max_bytes: int,
    *,
    timeout: float = 60.0,
) -> bytes:
    raw_tes = get_headers(headers, "Transfer-Encoding")
    cl_vals = [v.strip() for v in get_headers(headers, "Content-Length")]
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
            line = await asyncio.wait_for(reader.readline(), timeout=timeout)
            if not line:
                raise ValueError("unexpected EOF in chunked body")
            if len(line) > 8192:
                raise ValueError("chunk size line too long")
            if not line.endswith(b"\r\n"):
                raise ValueError("missing CRLF on chunk size line")
            size_tok = line.split(b";", 1)[0].strip()
            if not HEX_CHUNK_RE.match(size_tok):
                raise ValueError("invalid chunk size")
            size = int(size_tok, 16)
            if size == 0:
                trailers = 0
                while True:
                    tr = await asyncio.wait_for(reader.readline(), timeout=timeout)
                    if not tr:
                        raise ValueError("unexpected EOF in chunk trailers")
                    if len(tr) > 8192:
                        raise ValueError("chunk trailer line too long")
                    if not tr.endswith(b"\r\n"):
                        raise ValueError("missing CRLF in chunk trailers")
                    if tr == b"\r\n":
                        return b"".join(chunks)
                    trailers += 1
                    if trailers > 64:
                        raise ValueError("too many chunk trailers")
            total += size
            if total > max_bytes:
                raise ValueError("request body too large")
            data = await asyncio.wait_for(reader.readexactly(size), timeout=timeout)
            chunks.append(data)
            crlf = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
            if crlf != b"\r\n":
                raise ValueError("missing CRLF after chunk")
    if not cl_vals:
        return b""
    if len(cl_vals) > 1 or not DIGITS_RE.match(cl_vals[0]):
        raise ValueError("invalid Content-Length")
    length = int(cl_vals[0])
    if length > max_bytes:
        raise ValueError("request body too large")
    if length == 0:
        return b""
    return await asyncio.wait_for(reader.readexactly(length), timeout=timeout)


async def send_json(
    writer: asyncio.StreamWriter,
    status: int,
    reason: str,
    obj: object,
    close: bool = False,
) -> None:
    body = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    conn = "close" if close else "keep-alive"
    head = (
        f"HTTP/1.1 {status} {reason}\r\n"
        "Content-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: {conn}\r\n\r\n"
    ).encode("latin-1")
    writer.write(head + body)
    await writer.drain()


async def send_chunk(writer: asyncio.StreamWriter, data: bytes) -> None:
    if not data:
        return
    writer.write(f"{len(data):x}\r\n".encode("ascii") + data + b"\r\n")
    await writer.drain()


async def send_final_chunk(writer: asyncio.StreamWriter) -> None:
    writer.write(b"0\r\n\r\n")
    await writer.drain()


def close_writer(writer: asyncio.StreamWriter | None) -> None:
    if writer is not None:
        try:
            writer.close()
        except Exception:
            pass


# ---- RFC 6455 WebSocket Framing ----


def encode_ws_frame(opcode: int, payload: bytes, fin: bool = True) -> bytes:
    """Build an unmasked server->client RFC 6455 frame."""
    first = (0x80 if fin else 0x00) | (opcode & 0x0F)
    n = len(payload)
    if n < 126:
        header = struct.pack("!BB", first, n)
    elif n < 65536:
        header = struct.pack("!BBH", first, 126, n)
    else:
        header = struct.pack("!BBQ", first, 127, n)
    return header + payload


def _xor_ws_mask(mask_key: bytes, payload: bytes) -> bytes:
    """Chunked 64 KiB C-speed big-int XOR unmasking."""
    if not payload:
        return b""
    out = bytearray()
    mv = memoryview(payload)
    for off in range(0, len(payload), CHUNK):
        seg = mv[off : off + CHUNK]
        n = len(seg)
        full_mask = (mask_key * ((n >> 2) + 1))[:n]
        out.extend(
            (int.from_bytes(seg, "little") ^ int.from_bytes(full_mask, "little")).to_bytes(n, "little")
        )
    return bytes(out)


async def read_ws_frame(
    reader: asyncio.StreamReader,
    *,
    require_masked: bool = False,
) -> tuple[bool, int, bytes] | None:
    """Read one RFC 6455 frame. Returns (fin, opcode, unmasked_payload) or None on EOF."""
    try:
        hdr = await reader.readexactly(2)
    except asyncio.IncompleteReadError:
        return None
    b0, b1 = hdr[0], hdr[1]
    if b0 & 0x70:
        raise ValueError("non-zero WebSocket RSV bits")
    fin = bool(b0 & 0x80)
    opcode = b0 & 0x0F
    masked = bool(b1 & 0x80)
    if require_masked and not masked:
        raise ValueError("client WebSocket frame must be masked")
    length = b1 & 0x7F
    if length == 126:
        length = struct.unpack("!H", await reader.readexactly(2))[0]
    elif length == 127:
        length = struct.unpack("!Q", await reader.readexactly(8))[0]
    if opcode >= 0x8:
        if not fin:
            raise ValueError("fragmented WebSocket control frame")
        if length > 125:
            raise ValueError("WebSocket control frame exceeds 125 bytes")
    if length > MAX_BODY:
        raise ValueError("WebSocket frame too large")
    mask_key = await reader.readexactly(4) if masked else b""
    payload = await reader.readexactly(length) if length > 0 else b""
    if masked and payload:
        payload = _xor_ws_mask(mask_key, payload)
    return fin, opcode, payload


# ---------------------------------------------------------------- Claim unpacking (matches launch.sh --claim)


def _write_file_mode(path: str, data: bytes, mode: int, *, mask_perms: bool = False) -> None:
    if os.path.islink(path):
        raise ValueError(f"refusing to write through symlink: {path}")
    eff_mode = (mode & 0o777) if mask_perms else (mode & 0o7777)
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = f"{path}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp, flags, eff_mode)
    try:
        view = memoryview(data)
        written = 0
        while written < len(data):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError(f"short write on {tmp}")
            written += n
        os.close(fd)
        fd = -1
        os.chmod(tmp, eff_mode)
        os.replace(tmp, path)
    except Exception:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def safe_join_bundle(base: str, rel: str) -> str:
    """Resolve `rel` safely inside `base` without path/symlink escape or colliding with `base` itself."""
    if not isinstance(rel, str) or "\x00" in rel or "\\" in rel:
        raise ValueError(f"invalid bundle path: {rel!r}")
    clean = rel.lstrip("/")
    if not clean:
        raise ValueError("empty path in bundle")
    parts = [p for p in clean.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        raise ValueError(f"invalid traversal segment in bundle path: {rel!r}")
    base_real = os.path.realpath(base)
    cur = base_real
    for seg in parts[:-1]:
        cur = os.path.join(cur, seg)
        if os.path.islink(cur):
            raise ValueError(f"symlink intermediate directory forbidden in bundle: {rel!r}")
    target_candidate = os.path.join(base_real, *parts)
    if os.path.islink(target_candidate):
        raise ValueError(f"symlink target forbidden in bundle: {rel!r}")
    dst = os.path.realpath(target_candidate)
    if dst == base_real or not dst.startswith(base_real + os.sep):
        raise ValueError(f"bundle path escapes base: {rel!r}")
    return dst


def _decompress_bounded_gzip(raw_bytes: bytes, max_bytes: int = MAX_CLAIM_DECOMPRESSED) -> bytes:
    out = bytearray()
    with gzip.GzipFile(fileobj=io.BytesIO(raw_bytes), mode="rb") as gz:
        while True:
            rem = max_bytes - len(out)
            chunk = gz.read(min(CHUNK, rem + 1))
            if not chunk:
                break
            out.extend(chunk)
            if len(out) > max_bytes:
                raise ValueError(f"compressed bundle exceeds {max_bytes} byte limit")
    return bytes(out)


def _normalize_boot_flag_name(raw_flag: str) -> str:
    s = raw_flag.strip()
    if s.startswith("/run/sbx/"):
        s = s[len("/run/sbx/") :]
    if not BOOT_FLAG_RE.match(s) or s in (".", ".."):
        raise ValueError(f"invalid bootFlag: {raw_flag!r}")
    return s


def _unpack_bundle_b64(
    bundle_b64: str,
    bundle_dir: str,
    bundle_root_dir: str,
    cmd: list,
    boot_flag: str = "",
    *,
    strict: bool = False,
) -> None:
    os.makedirs(bundle_dir, exist_ok=True)
    cleaned_b64 = "".join(bundle_b64.split())
    raw_bytes = base64.b64decode(cleaned_b64, validate=strict)
    if strict and not raw_bytes:
        raise ValueError("empty bundleB64")
    if raw_bytes[:2] == b"\x1f\x8b":
        data = _decompress_bounded_gzip(raw_bytes, MAX_CLAIM_DECOMPRESSED)
    else:
        if len(raw_bytes) > MAX_CLAIM_DECOMPRESSED:
            raise ValueError(f"bundle exceeds {MAX_CLAIM_DECOMPRESSED} byte limit")
        data = raw_bytes

    file_count = 0

    def place_bundle_file(guest_path: str, content: bytes, mode: int) -> None:
        nonlocal file_count
        file_count += 1
        if file_count > MAX_CLAIM_FILES:
            raise ValueError(f"bundle exceeds {MAX_CLAIM_FILES} file limit")
        if "\x00" in guest_path:
            raise ValueError(f"invalid NUL in bundle path: {guest_path!r}")
        raw_parts = [seg for seg in guest_path.replace("\\", "/").split("/") if seg]
        if not raw_parts or any(seg in (".", "..") for seg in raw_parts):
            raise ValueError(f"bundle path contains traversal segment: {guest_path!r}")
        norm = "/" + "/".join(raw_parts)
        if norm == "/run/sbx" or norm.startswith("/run/sbx/"):
            rel = norm[len("/run/sbx/") :] if norm.startswith("/run/sbx/") else ""
            dst = safe_join_bundle(bundle_dir, rel)
        else:
            os.makedirs(bundle_root_dir, exist_ok=True)
            dst = safe_join_bundle(bundle_root_dir, norm)
        _write_file_mode(dst, content, mode & 0o777, mask_perms=True)

    unpacked = False
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tf:
            members = tf.getmembers()
            if members:
                for m in members:
                    if m.isdir():
                        continue
                    if not m.isfile():
                        raise ValueError(f"non-regular entry forbidden in bundle: {m.name}")
                    fobj = tf.extractfile(m)
                    if fobj is None:
                        continue
                    place_bundle_file(m.name, fobj.read(), m.mode or 0o644)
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
            mode = int(mode_s, 8) if mode_s else 0o644
            place_bundle_file(fpath, base64.b64decode(content_b64, validate=strict), mode)

    if strict and file_count == 0:
        raise ValueError("bundleB64 contained no files")

    boot_flags: set[str] = set()
    explicit_flag = boot_flag.strip()
    if explicit_flag:
        boot_flags.add(_normalize_boot_flag_name(explicit_flag))
    cmd_text = " ".join(str(x) for x in cmd)
    for match in re.findall(r"/run/sbx/(go-[A-Za-z0-9._-]+)", cmd_text):
        boot_flags.add(_normalize_boot_flag_name(match))
    for flag_name in boot_flags:
        place_bundle_file(f"/run/sbx/{flag_name}", b"", 0o644)


def _parse_json_or_dict(val: object, field_name: str) -> tuple[dict | None, str]:
    """Accept a JSON object dict or JSON-encoded string (or empty/None). Returns (dict_or_none, raw_json_str)."""
    if val is None or val == "":
        return None, ""
    if isinstance(val, dict):
        return val, json.dumps(val, separators=(",", ":"))
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return None, ""
        parsed = json.loads(s)
        if not isinstance(parsed, dict):
            raise ValueError(f"{field_name} must decode to a JSON object")
        return parsed, s
    raise ValueError(f"{field_name} must be a JSON object or JSON string")


def _extract_base_id_from_direct(direct_obj: dict | None, snap_key_id: str) -> str:
    if not isinstance(direct_obj, dict):
        return ""
    explicit = str(direct_obj.get("baseId") or "").strip()
    if explicit:
        return explicit

    def _id_from_url(u: str) -> str:
        if not u:
            return ""
        parsed = urllib.parse.urlsplit(u)
        qs = urllib.parse.parse_qs(parsed.query)
        key = (qs.get("key") or [""])[0]
        if key:
            m = re.search(r"(?:^|/)([^/]+?)\.tar(?:\.[A-Za-z0-9]+)?$", key)
            return m.group(1) if m else key
        m = re.search(r"/([^/]+?)\.tar(?:\.[A-Za-z0-9]+)?$", parsed.path)
        return m.group(1) if m else ""

    base = direct_obj.get("base")
    if not isinstance(base, dict):
        for layer in direct_obj.get("layers") or []:
            if isinstance(layer, dict) and layer.get("name") == "base":
                base = layer
                break
    if isinstance(base, dict):
        bid = str(base.get("id") or "").strip()
        if bid:
            return bid
        bid = _id_from_url(str(base.get("cacheUrl") or "")) or _id_from_url(str(base.get("s3Url") or ""))
        if bid:
            return bid

    has_delta = isinstance(direct_obj.get("delta"), dict) or any(
        isinstance(l, dict) and l.get("name") == "delta" for l in (direct_obj.get("layers") or [])
    )
    if not has_delta and snap_key_id:
        return snap_key_id
    return ""


def stage_rollback_payload(payload: dict, stage_dir: str) -> tuple[dict[str, str], dict[str, object]]:
    """Strictly validate and stage a rollback payload into `stage_dir` without touching the live sandbox."""
    if not isinstance(payload, dict):
        raise ValueError("rollback payload must be a JSON object")

    snapshot_id = payload.get("snapshotId")
    if snapshot_id is not None and not isinstance(snapshot_id, str):
        raise ValueError("snapshotId must be a string")
    snapshot_id_s = (snapshot_id or "").strip()

    snap_key_raw = payload.get("snapKeyId")
    if snap_key_raw is not None and not isinstance(snap_key_raw, str):
        raise ValueError("snapKeyId must be a string")
    snap_key_id = (snap_key_raw or "").strip()
    if not snap_key_id and snapshot_id_s.startswith("nitro:s3:"):
        snap_key_id = snapshot_id_s[len("nitro:s3:") :].strip()
    if snap_key_id and not SNAP_KEY_RE.fullmatch(snap_key_id):
        raise ValueError(f"invalid snapKeyId: {snap_key_id}")

    direct_obj, direct_str = _parse_json_or_dict(payload.get("directRestoreJson"), "directRestoreJson")
    restore_obj, restore_str = _parse_json_or_dict(payload.get("restoreJson"), "restoreJson")
    meta_obj, meta_str = _parse_json_or_dict(payload.get("restoreMetaJson"), "restoreMetaJson")

    # Validate env strictly: every key must match ^[A-Za-z_][A-Za-z0-9_]*$ and never SBX_AGENT_*.
    raw_env = payload.get("env")
    if raw_env is None:
        raw_env = {}
    if not isinstance(raw_env, dict):
        raise ValueError("env must be a JSON object")
    staged_env: dict[str, str] = {}
    env_lines: list[str] = []
    for k, v in raw_env.items():
        if not isinstance(k, str) or not ENV_KEY_RE.fullmatch(k) or k.startswith("SBX_AGENT_"):
            raise ValueError(f"invalid env key: {k!r}")
        sv = str(v)
        staged_env[k] = sv
        env_lines.append(f"export {k}={shlex.quote(sv)}\n")

    raw_cmd = payload.get("command")
    if raw_cmd is None:
        cmd = ["bash", "/run/sbx/boot.sh"]
    else:
        if not isinstance(raw_cmd, list) or not raw_cmd or not all(isinstance(x, str) and x for x in raw_cmd):
            raise ValueError("command must be a non-empty string array")
        cmd = list(raw_cmd)

    bundle_b64 = payload.get("bundleB64")
    if bundle_b64 is not None and not isinstance(bundle_b64, str):
        raise ValueError("bundleB64 must be a string")
    bundle_b64_s = (bundle_b64 or "").strip()

    boot_flag = str(payload.get("bootFlag") or "")

    # Derive restore.json and restore-meta.json from directRestoreJson if caller omitted them.
    has_base = False
    has_delta = False
    has_docker = False
    base_bytes = 0
    if isinstance(direct_obj, dict):
        parts_map: dict[str, dict] = {}
        for pname in ("base", "delta", "docker"):
            p = direct_obj.get(pname)
            if isinstance(p, dict):
                parts_map[pname] = p
        for layer in direct_obj.get("layers") or []:
            if isinstance(layer, dict) and str(layer.get("phase") or "sync") == "sync":
                lname = str(layer.get("name") or "")
                if lname in ("base", "delta", "docker") and lname not in parts_map:
                    parts_map[lname] = layer
        has_base = "base" in parts_map
        has_delta = "delta" in parts_map
        has_docker = "docker" in parts_map
        if has_base:
            base_bytes = int(parts_map["base"].get("sizeBytes") or 0)
        if not restore_str and parts_map:
            synth_restore = {
                k: {"compression": str(v.get("compression") or "zstd")} for k, v in parts_map.items()
            }
            restore_obj = synth_restore
            restore_str = json.dumps(synth_restore, separators=(",", ":"))
    elif isinstance(restore_obj, dict):
        has_base = isinstance(restore_obj.get("base"), dict)
        has_delta = isinstance(restore_obj.get("delta"), dict)
        has_docker = isinstance(restore_obj.get("docker"), dict)

    docker_digest = str(payload.get("dockerDigest") or "").strip()
    if not docker_digest and isinstance(meta_obj, dict):
        docker_digest = str(meta_obj.get("docker_digest") or "").strip()
    if not meta_str:
        synth_meta = {
            "has_base": has_base,
            "base_bytes": base_bytes,
            "has_docker": has_docker,
            "docker_digest": docker_digest,
        }
        meta_obj = synth_meta
        meta_str = json.dumps(synth_meta, separators=(",", ":"))
    else:
        if isinstance(meta_obj, dict):
            has_base = bool(meta_obj.get("has_base", has_base))
            has_docker = bool(meta_obj.get("has_docker", has_docker))

    target_base_id = str(payload.get("targetBaseId") or payload.get("baseId") or "").strip()
    if not target_base_id:
        target_base_id = _extract_base_id_from_direct(direct_obj, snap_key_id)

    tmp_stage = f"{stage_dir}.tmp.{os.getpid()}.{int(time.monotonic() * 1e6)}"
    os.makedirs(tmp_stage, mode=0o700, exist_ok=True)
    try:
        if bundle_b64_s:
            _unpack_bundle_b64(
                bundle_b64_s,
                os.path.join(tmp_stage, "sbx-bundle"),
                os.path.join(tmp_stage, "sbx-bundle-root"),
                cmd,
                boot_flag=boot_flag,
                strict=True,
            )
            _write_file_mode(os.path.join(tmp_stage, "sbx-bundle-ready"), b"1\n", 0o600)

        _write_file_mode(os.path.join(tmp_stage, "sbx-claim-env.sh"), "".join(env_lines).encode("utf-8"), 0o600)
        _write_file_mode(
            os.path.join(tmp_stage, "sbx-claim-env.json"),
            (json.dumps(staged_env, separators=(",", ":")) + "\n").encode("utf-8"),
            0o600,
        )
        _write_file_mode(
            os.path.join(tmp_stage, "sbx-claim-command.json"),
            (json.dumps(cmd, separators=(",", ":")) + "\n").encode("utf-8"),
            0o600,
        )
        _write_file_mode(os.path.join(tmp_stage, "direct-restore.json"), direct_str.encode("utf-8"), 0o400)
        _write_file_mode(os.path.join(tmp_stage, "restore.json"), restore_str.encode("utf-8"), 0o644)
        _write_file_mode(os.path.join(tmp_stage, "restore-meta.json"), meta_str.encode("utf-8"), 0o644)

        snap_tok = payload.get("snapshotToken")
        if snap_tok is None:
            snap_tok = payload.get("token")
        if snap_tok is not None and str(snap_tok):
            _write_file_mode(os.path.join(tmp_stage, "token"), str(snap_tok).encode("utf-8"), 0o400)

        if "snapshotFormat" in payload:
            raw_fmt = payload.get("snapshotFormat")
            if raw_fmt is None or (isinstance(raw_fmt, str) and not raw_fmt.strip()):
                norm_fmt: str | None = "auto"
            elif isinstance(raw_fmt, str) and raw_fmt.strip() in ("auto", "tar", "rafs"):
                norm_fmt = raw_fmt.strip()
            else:
                raise ValueError(f"invalid snapshotFormat: {raw_fmt!r}")
        else:
            norm_fmt = None

        optional_nitro = [
            ("exit-id", payload.get("exitId")),
            ("snapshot-url", payload.get("snapshotUrl")),
            ("restore-compression", payload.get("restoreCompression")),
            ("snapshot-format", norm_fmt),
            ("hosts", payload.get("hosts")),
            ("egress-ca.crt", payload.get("egressCaCrt")),
            ("egress-ca.hash", payload.get("egressCaHash")),
        ]
        for fname, val in optional_nitro:
            if val is not None:
                _write_file_mode(os.path.join(tmp_stage, fname), str(val).encode("utf-8"), 0o644)

        rollback_meta: dict[str, object] = {
            "snapshotId": snapshot_id_s,
            "snapKeyId": snap_key_id,
            "targetBaseId": target_base_id,
            "boot": str(payload.get("boot") or ""),
            "hasBase": has_base,
            "hasDelta": has_delta,
            "hasDocker": has_docker,
            "dockerDigest": docker_digest,
        }
        _write_file_mode(
            os.path.join(tmp_stage, "rollback-meta.json"),
            (json.dumps(rollback_meta, separators=(",", ":")) + "\n").encode("utf-8"),
            0o600,
        )

        if os.path.exists(stage_dir):
            shutil.rmtree(stage_dir)
        os.replace(tmp_stage, stage_dir)
        return staged_env, rollback_meta
    except Exception:
        shutil.rmtree(tmp_stage, ignore_errors=True)
        raise


def unpack_claim_payload(payload: dict, nitro_dir: str, snapshot_dir: str, run_dir: str) -> dict[str, str]:
    """Write claim files and unpack bundleB64 safely (used by /v1/claim and launch.sh --claim)."""
    os.makedirs(run_dir, exist_ok=True)
    snap_fmt_raw = payload.get("snapshotFormat")
    if snap_fmt_raw is None or snap_fmt_raw == "":
        snap_fmt = "auto"
    elif isinstance(snap_fmt_raw, str) and snap_fmt_raw in ("auto", "rafs", "tar"):
        snap_fmt = snap_fmt_raw
    else:
        raise ValueError(f"invalid snapshotFormat: {snap_fmt_raw!r}")

    nitro_fields = [
        ("disk-mode", str(payload.get("diskMode") or "ephemeral")),
        ("disk-gib", str(payload.get("diskGib") if payload.get("diskGib") is not None else 30)),
        ("hosts", str(payload.get("hosts") or "")),
        ("egress-ca.crt", str(payload.get("egressCaCrt") or "")),
        ("egress-ca.hash", str(payload.get("egressCaHash") or "")),
        ("snapshot-url", str(payload.get("snapshotUrl") or "")),
        ("exit-id", str(payload.get("exitId") or "")),
        ("restore-compression", str(payload.get("restoreCompression") or "")),
        ("snapshot-format", snap_fmt),
        ("restore.json", str(payload.get("restoreJson") or "")),
        ("restore-meta.json", str(payload.get("restoreMetaJson") or "")),
        ("timeout-seconds", str(payload.get("timeoutSeconds") if payload.get("timeoutSeconds") is not None else 0)),
    ]
    snap_fields = [
        ("token", str(payload.get("token") or "")),
        ("direct-restore.json", str(payload.get("directRestoreJson") or "")),
    ]

    env_map = payload.get("env") or {}
    cached_env: dict[str, str] = {}
    env_lines: list[str] = []
    if isinstance(env_map, dict):
        for k, v in env_map.items():
            if not isinstance(k, str) or not ENV_KEY_RE.fullmatch(k) or k.startswith("SBX_AGENT_"):
                continue
            sv = str(v)
            cached_env[k] = sv
            env_lines.append(f"export {k}={shlex.quote(sv)}\n")

    cmd = payload.get("command") or []
    if not isinstance(cmd, list):
        cmd = []

    bundle_b64 = str(payload.get("bundleB64") or "")
    stage_bundle = ""
    stage_bundle_root = ""
    if bundle_b64:
        stage_bundle = tempfile.mkdtemp(prefix=".sbx-claim-bundle-", dir=run_dir)
        stage_bundle_root = tempfile.mkdtemp(prefix=".sbx-claim-broot-", dir=run_dir)
        try:
            raw_bytes = base64.b64decode(bundle_b64, validate=True)
            if raw_bytes[:2] == b"\x1f\x8b":
                data = _decompress_bounded_gzip(raw_bytes, MAX_CLAIM_DECOMPRESSED)
            else:
                if len(raw_bytes) > MAX_CLAIM_DECOMPRESSED:
                    raise ValueError(f"bundle exceeds {MAX_CLAIM_DECOMPRESSED} byte limit")
                data = raw_bytes

            file_count = 0
            total_extracted = 0

            def place_bundle_file(guest_path: str, content: bytes, mode: int) -> None:
                nonlocal file_count
                file_count += 1
                if file_count > MAX_CLAIM_FILES:
                    raise ValueError(f"bundle exceeds {MAX_CLAIM_FILES} file limit")
                if not isinstance(guest_path, str) or "\x00" in guest_path or "\\" in guest_path:
                    raise ValueError(f"invalid bundle path: {guest_path!r}")
                raw_parts = [p for p in guest_path.split("/") if p]
                if not raw_parts or any(p in (".", "..") for p in raw_parts):
                    raise ValueError(f"invalid traversal segment in bundle path: {guest_path!r}")
                norm = "/" + "/".join(raw_parts)
                if norm == "/run/sbx" or norm.startswith("/run/sbx/"):
                    rel = norm[len("/run/sbx/") :] if norm.startswith("/run/sbx/") else ""
                    dst = safe_join_bundle(stage_bundle, rel)
                else:
                    dst = safe_join_bundle(stage_bundle_root, norm)
                _write_file_mode(dst, content, mode & 0o777, mask_perms=True)

            unpacked = False
            try:
                with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tf:
                    members = tf.getmembers()
                    if members:
                        for m in members:
                            if m.isdir():
                                continue
                            if not m.isfile():
                                raise ValueError(f"non-regular entry forbidden in claim tar: {m.name}")
                            fobj = tf.extractfile(m)
                            if fobj is None:
                                continue
                            remaining = MAX_CLAIM_DECOMPRESSED - total_extracted
                            content = fobj.read(remaining + 1)
                            if len(content) > remaining:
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
                    mode = int(mode_s, 8) if mode_s else 0o644
                    decoded = base64.b64decode(content_b64, validate=True)
                    total_extracted += len(decoded)
                    if total_extracted > MAX_CLAIM_DECOMPRESSED:
                        raise ValueError(f"extracted bundle exceeds {MAX_CLAIM_DECOMPRESSED} byte limit")
                    place_bundle_file(fpath, decoded, mode)

            boot_flags: set[str] = set()
            explicit_flag = str(payload.get("bootFlag") or "").strip()
            if explicit_flag:
                boot_flags.add(_normalize_boot_flag_name(explicit_flag))
            cmd_text = " ".join(str(x) for x in cmd)
            for match in re.findall(r"/run/sbx/(go-[A-Za-z0-9._-]+)", cmd_text):
                boot_flags.add(_normalize_boot_flag_name(match))
            for flag_name in boot_flags:
                place_bundle_file(f"/run/sbx/{flag_name}", b"", 0o644)
        except BaseException:
            shutil.rmtree(stage_bundle, ignore_errors=True)
            shutil.rmtree(stage_bundle_root, ignore_errors=True)
            raise

    try:
        os.makedirs(nitro_dir, exist_ok=True)
        os.makedirs(snapshot_dir, mode=0o700, exist_ok=True)
        os.chmod(snapshot_dir, 0o700)
        for fname, val in nitro_fields:
            _write_file_mode(os.path.join(nitro_dir, fname), val.encode("utf-8"), 0o644)
        for fname, val in snap_fields:
            _write_file_mode(os.path.join(snapshot_dir, fname), val.encode("utf-8"), 0o400)
        _write_file_mode(os.path.join(run_dir, "sbx-claim-env.sh"), "".join(env_lines).encode("utf-8"), 0o600)
        _write_file_mode(
            os.path.join(run_dir, "sbx-claim-env.json"),
            (json.dumps(cached_env, separators=(",", ":")) + "\n").encode("utf-8"),
            0o600,
        )
        _write_file_mode(
            os.path.join(run_dir, "sbx-claim-command.json"),
            (json.dumps(cmd, separators=(",", ":")) + "\n").encode("utf-8"),
            0o600,
        )
        bundle_dir = os.path.join(run_dir, "sbx-bundle")
        bundle_root_dir = os.path.join(run_dir, "sbx-bundle-root")
        ready_file = os.path.join(run_dir, "sbx-bundle-ready")
        if bundle_b64:
            shutil.rmtree(bundle_dir, ignore_errors=True)
            shutil.rmtree(bundle_root_dir, ignore_errors=True)
            os.replace(stage_bundle, bundle_dir)
            os.replace(stage_bundle_root, bundle_root_dir)
            _write_file_mode(ready_file, b"1\n", 0o600)
        else:
            shutil.rmtree(bundle_dir, ignore_errors=True)
            shutil.rmtree(bundle_root_dir, ignore_errors=True)
            if os.path.lexists(ready_file):
                os.unlink(ready_file)
    except BaseException:
        if stage_bundle:
            shutil.rmtree(stage_bundle, ignore_errors=True)
        if stage_bundle_root:
            shutil.rmtree(stage_bundle_root, ignore_errors=True)
        raise

    return cached_env


def load_claim_env_file(sh_path: str, json_path: str | None = None) -> dict[str, str]:
    if json_path and os.path.isfile(json_path):
        try:
            with open(json_path, encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                return {
                    str(k): str(v)
                    for k, v in data.items()
                    if isinstance(k, str) and ENV_KEY_RE.fullmatch(k) and not k.startswith("SBX_AGENT_")
                }
        except (OSError, ValueError):
            pass
    out: dict[str, str] = {}
    if not os.path.isfile(sh_path):
        return out
    try:
        with open(sh_path, encoding="utf-8") as f:
            for line in f:
                m = EXPORT_LINE_RE.match(line.strip())
                if not m:
                    continue
                key, val_raw = m.group(1), m.group(2)
                if key.startswith("SBX_AGENT_"):
                    continue
                try:
                    parts = shlex.split(val_raw)
                    out[key] = parts[0] if parts else ""
                except ValueError:
                    out[key] = val_raw
    except OSError:
        pass
    return out


def _write_fifo_blocking(path: str, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY)
    try:
        view = memoryview(data)
        written = 0
        while written < len(data):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short FIFO write")
            written += n
    finally:
        os.close(fd)


# ---------------------------------------------------------------- Agent Server


class SbxAgent:
    def __init__(
        self,
        *,
        token_hash: str,
        run_dir: str,
        nitro_dir: str,
        snapshot_dir: str,
        root_dir: str,
        pod_name: str,
        no_chroot: bool = False,
        cert_sha256: str = "",
        port: int = 19222,
    ) -> None:
        self.token_hash = token_hash.lower()
        self.run_dir = run_dir
        self.nitro_dir = nitro_dir
        self.snapshot_dir = snapshot_dir
        self.root_dir = root_dir
        self.pod_name = pod_name
        self.no_chroot = no_chroot
        self.cert_sha256 = cert_sha256
        self.port = int(port)
        self.claim_lock = asyncio.Lock()
        self.claimed = False
        self._reserve_token: str | None = None
        self._deferred_pending = False
        self._claim_aborted = False
        self._start_event = asyncio.Event()
        self._claim_started = False
        self._deferred_task: asyncio.Task[None] | None = None
        self.rollback_lock = asyncio.Lock()
        self.rolling_back = False
        self.claim_env: dict[str, str] = {}
        self._claim_env_stat: tuple[tuple[int, int, int] | None, tuple[int, int, int] | None] | None = None
        try:
            self.exec_keepalive_s = float(
                os.environ.get("SBX_AGENT_EXEC_KEEPALIVE_SECONDS", str(DEFAULT_EXEC_KEEPALIVE_SECONDS))
            )
        except ValueError:
            self.exec_keepalive_s = DEFAULT_EXEC_KEEPALIVE_SECONDS

    def verify_bearer(self, auth_header: str | None) -> bool:
        if not auth_header:
            return False
        scheme, sep, token = auth_header.strip().partition(" ")
        if not sep or scheme.lower() != "bearer":
            return False
        tok = token.strip()
        if not tok:
            return False
        got_hash = hashlib.sha256(tok.encode("utf-8")).hexdigest()
        return hmac.compare_digest(got_hash, self.token_hash)

    def current_state(self) -> str:
        if os.path.exists(os.path.join(self.run_dir, "sbx-root-ready")):
            return "ready"
        if self.claimed or os.path.exists(os.path.join(self.run_dir, "sbx-claimed")):
            return "booting"
        return "standby"

    def _effective_claim_env(self) -> dict[str, str]:
        sh_path = os.path.join(self.run_dir, "sbx-claim-env.sh")
        json_path = os.path.join(self.run_dir, "sbx-claim-env.json")

        def stat_sig(p: str) -> tuple[int, int, int] | None:
            try:
                st = os.stat(p)
                return (st.st_ino, st.st_mtime_ns, st.st_size)
            except OSError:
                return None

        sigs = (stat_sig(json_path), stat_sig(sh_path))
        if sigs != (None, None) and sigs != self._claim_env_stat:
            prev_json, prev_sh = self._claim_env_stat or (None, None)
            if sigs[0] is not None and (sigs[0] != prev_json or sigs[1] == prev_sh):
                self.claim_env = load_claim_env_file(sh_path, json_path)
            else:
                self.claim_env = load_claim_env_file(sh_path, None)
            self._claim_env_stat = sigs
        elif sigs == (None, None) and not self.claim_env:
            self.claim_env = load_claim_env_file(sh_path, json_path)
        return dict(self.claim_env)

    def _signal_launcher_rollback(self) -> None:
        pid_file = os.path.join(self.run_dir, "sbx-launcher.pid")
        target_pid: int | None = None
        if os.path.isfile(pid_file):
            try:
                with open(pid_file, encoding="utf-8") as f:
                    raw = f.read().strip()
                parsed = int(raw)
                if parsed > 0:
                    target_pid = parsed
            except (OSError, ValueError):
                target_pid = None
        elif os.getppid() == 1:
            target_pid = 1
        if target_pid is not None and target_pid != os.getpid():
            try:
                os.kill(target_pid, signal.SIGUSR1)
            except ProcessLookupError:
                pass

    async def handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                head = await read_http_head(reader)
                if not head:
                    break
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
                path = parsed.path
                qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

                if method == "GET" and path == "/v1/health":
                    health: dict[str, object] = {
                        "ok": True,
                        "state": self.current_state(),
                        "pod": self.pod_name,
                    }
                    if self.cert_sha256:
                        health["certSha256"] = self.cert_sha256
                    await send_json(writer, 200, "OK", health)
                elif method == "POST" and path == "/v1/claim":
                    try:
                        raw_body = await read_body_bytes(reader, headers, MAX_BODY)
                    except ValueError as e:
                        await send_json(writer, 400, "Bad Request", {"error": str(e)}, close=True)
                        break
                    stream = (qs.get("stream") or [""])[0] in ("1", "true", "yes")
                    keep = await self._handle_claim(raw_body, stream, writer)
                    if not keep:
                        break
                elif method == "POST" and path == "/v1/start":
                    try:
                        await read_body_bytes(reader, headers, MAX_BODY)
                    except ValueError as e:
                        await send_json(writer, 400, "Bad Request", {"error": str(e)}, close=True)
                        break
                    await self._handle_start(writer)
                elif method == "POST" and path == "/v1/abort-claim":
                    try:
                        await read_body_bytes(reader, headers, MAX_BODY)
                    except ValueError as e:
                        await send_json(writer, 400, "Bad Request", {"error": str(e)}, close=True)
                        break
                    await self._handle_abort_claim(writer)
                elif method == "POST" and path == "/v1/rollback":
                    try:
                        raw_body = await read_body_bytes(reader, headers, MAX_BODY)
                    except ValueError as e:
                        await send_json(writer, 400, "Bad Request", {"error": str(e)}, close=True)
                        break
                    stream = (qs.get("stream") or [""])[0] in ("1", "true", "yes")
                    keep = await self._handle_rollback(raw_body, stream, writer)
                    if not keep:
                        break
                elif method == "POST" and path == "/v1/exec":
                    try:
                        raw_body = await read_body_bytes(reader, headers, MAX_BODY)
                    except ValueError as e:
                        await send_json(writer, 400, "Bad Request", {"error": str(e)}, close=True)
                        break
                    keep = await self._handle_exec(raw_body, reader, writer)
                    if not keep:
                        break
                elif method == "GET" and path == "/v1/tunnel":
                    await self._handle_tunnel(headers, qs, reader, writer)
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
        for rel in (
            "sbx-standby-claimed",
            "sbx-boot-stream.fifo",
            "sbx-claim-env.sh",
            "sbx-claim-env.json",
            "sbx-claim-command.json",
            "sbx-bundle-ready",
        ):
            p = os.path.join(self.run_dir, rel)
            try:
                if os.path.lexists(p):
                    os.unlink(p)
            except OSError:
                pass
        for rel_dir in ("sbx-bundle", "sbx-bundle-root"):
            shutil.rmtree(os.path.join(self.run_dir, rel_dir), ignore_errors=True)
        claimed_dir = os.path.join(self.run_dir, "sbx-claimed")
        try:
            shutil.rmtree(claimed_dir, ignore_errors=True)
        except OSError:
            pass

    async def _handle_start(self, writer: asyncio.StreamWriter) -> None:
        async with self.claim_lock:
            if not self.claimed:
                await send_json(writer, 409, "Conflict", {"error": "not claimed"})
                return
            self._claim_aborted = False
            self._deferred_pending = False
            self._claim_started = True
            self._start_event.set()
        await send_json(writer, 200, "OK", {"started": True})

    async def _handle_abort_claim(self, writer: asyncio.StreamWriter) -> None:
        async with self.claim_lock:
            if self.claimed and not self._deferred_pending and self._reserve_token is None:
                await send_json(writer, 409, "Conflict", {"error": "claim already started"})
                return
            was_claimed = self.claimed
            self._claim_aborted = True
            self._deferred_pending = False
            self._reserve_token = None
            self._claim_started = False
            self.claimed = False
            self.claim_env = {}
            self._start_event.set()
            if self._deferred_task is not None:
                self._deferred_task.cancel()
                self._deferred_task = None
            if was_claimed:
                self._cleanup_aborted_claim_files()
        await send_json(writer, 200, "OK", {"aborted": was_claimed})

    async def _handle_claim(self, raw_body: bytes, stream: bool, writer: asyncio.StreamWriter) -> bool:
        try:
            payload = json.loads(raw_body.decode("utf-8")) if raw_body.strip() else {}
            if not isinstance(payload, dict):
                raise ValueError("claim payload must be a JSON object")
        except Exception as e:
            await send_json(writer, 400, "Bad Request", {"error": f"invalid claim payload: {e}"})
            return True

        reserve_only = bool(payload.get("reserveOnly"))
        reserve_token = payload.get("reserveToken")
        if reserve_token is not None and (not isinstance(reserve_token, str) or not reserve_token):
            await send_json(writer, 400, "Bad Request", {"error": "reserveToken must be a non-empty string"})
            return True
        if reserve_only and not reserve_token:
            await send_json(writer, 400, "Bad Request", {"error": "reserveOnly requires reserveToken"})
            return True
        defer_start = bool(payload.get("deferStart"))

        claimed_dir = os.path.join(self.run_dir, "sbx-claimed")
        created_claimed_dir = False
        async with self.claim_lock:
            if (
                not reserve_only
                and reserve_token
                and self.claimed
                and self._reserve_token is not None
                and hmac.compare_digest(reserve_token, self._reserve_token)
            ):
                self._reserve_token = None
            else:
                if self.claimed:
                    await send_json(writer, 409, "Conflict", {"error": "already claimed"})
                    return True
                try:
                    os.makedirs(self.run_dir, exist_ok=True)
                    os.mkdir(claimed_dir)
                    created_claimed_dir = True
                except FileExistsError:
                    self.claimed = True
                    await send_json(writer, 409, "Conflict", {"error": "already claimed"})
                    return True
                self.claimed = True
                if reserve_only:
                    self._reserve_token = reserve_token
                    self._deferred_pending = False
                    self._claim_aborted = False
                    self._claim_started = False
                    self._start_event.clear()
                    await send_json(writer, 200, "OK", {"reserved": True})
                    return True
            self._claim_aborted = False
            self._claim_started = not defer_start
            self._deferred_pending = defer_start
            if defer_start:
                self._start_event.clear()
            else:
                self._start_event.set()

        try:
            cached_env = await asyncio.to_thread(
                unpack_claim_payload, payload, self.nitro_dir, self.snapshot_dir, self.run_dir
            )
            self.claim_env = cached_env
        except Exception as e:
            async with self.claim_lock:
                self.claimed = False
                self._deferred_pending = False
                self._reserve_token = None
                if created_claimed_dir:
                    try:
                        os.rmdir(claimed_dir)
                    except OSError:
                        pass
            await send_json(writer, 400, "Bad Request", {"error": f"invalid claim payload: {e}"})
            return True

        claim_fifo = os.path.join(self.run_dir, "sbx-claim-fifo")
        disk_ready = os.path.join(self.run_dir, "sbx-standby-disk-ready")
        deadline = time.monotonic() + 60.0
        while True:
            if self._claim_aborted:
                return True
            try:
                st = os.stat(claim_fifo)
                if stat.S_ISFIFO(st.st_mode) and os.path.exists(disk_ready):
                    break
            except FileNotFoundError:
                pass
            if time.monotonic() > deadline:
                await send_json(writer, 504, "Gateway Timeout", {"error": "claim fifo / standby disk did not become ready"}, close=True)
                return False
            await asyncio.sleep(0.01)

        if self._claim_aborted:
            return True
        _write_file_mode(os.path.join(self.run_dir, "sbx-standby-claimed"), b"", 0o600)

        if not stream:
            if defer_start:
                async def _wait_and_go() -> None:
                    try:
                        await asyncio.wait_for(self._start_event.wait(), timeout=60.0)
                    except TimeoutError:
                        return
                    if self._claim_aborted:
                        return
                    async with self.claim_lock:
                        self._deferred_pending = False
                        self._claim_started = True
                    await asyncio.wait_for(asyncio.to_thread(_write_fifo_blocking, claim_fifo, b"go\n"), timeout=10.0)

                self._deferred_task = asyncio.create_task(_wait_and_go())
                await send_json(writer, 200, "OK", {"claimed": True, "deferred": True})
                return True
            try:
                await asyncio.wait_for(asyncio.to_thread(_write_fifo_blocking, claim_fifo, b"go\n"), timeout=10.0)
            except Exception as e:
                await send_json(writer, 500, "Internal Server Error", {"error": f"claim signal failed: {e}"}, close=True)
                return False
            await send_json(writer, 200, "OK", {"claimed": True})
            return True

        stream_fifo = os.path.join(self.run_dir, "sbx-boot-stream.fifo")
        failed_marker = os.path.join(self.run_dir, "sbx-root-failed")

        async def _trigger_claim() -> None:
            await asyncio.wait_for(asyncio.to_thread(_write_fifo_blocking, claim_fifo, b"go\n"), timeout=10.0)

        return await self._stream_boot_fifo(
            writer,
            stream_fifo,
            failed_marker,
            total_deadline=time.monotonic() + CLAIM_STREAM_DEADLINE_SECONDS,
            trigger_fn=_trigger_claim,
            trigger_err_prefix="S:failed:",
            timeout_prefix="boot stream",
            default_fail_reason="boot failed",
            defer_start=defer_start,
        )

    async def _stream_boot_fifo(
        self,
        writer: asyncio.StreamWriter,
        stream_fifo: str,
        failed_marker: str,
        *,
        total_deadline: float,
        trigger_fn,
        trigger_err_prefix: str,
        timeout_prefix: str,
        default_fail_reason: str,
        defer_start: bool = False,
    ) -> bool:
        try:
            os.makedirs(self.run_dir, exist_ok=True)
            if os.path.lexists(stream_fifo):
                os.unlink(stream_fifo)
            os.mkfifo(stream_fifo, 0o600)
            os.chmod(stream_fifo, 0o600)
        except OSError as e:
            await send_json(writer, 500, "Internal Server Error", {"error": f"cannot create boot stream fifo: {e}"}, close=True)
            return False

        writer.write(
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"Cache-Control: no-cache\r\n\r\n"
        )
        await writer.drain()

        if defer_start:
            await send_chunk(writer, b"S:claimed\n")
            wait_deadline = time.monotonic() + 60.0
            while not self._start_event.is_set():
                if self._claim_aborted or writer.is_closing():
                    async with self.claim_lock:
                        self._deferred_pending = False
                        self.claimed = False
                        self._cleanup_aborted_claim_files()
                    if not writer.is_closing():
                        try:
                            await send_chunk(writer, b"S:failed:claim aborted\n")
                            await send_final_chunk(writer)
                        except OSError:
                            pass
                    return False
                if os.path.exists(failed_marker):
                    try:
                        with open(failed_marker, encoding="utf-8", errors="replace") as f:
                            reason = f.read().strip() or "boot failed"
                    except OSError:
                        reason = "boot failed"
                    await send_chunk(writer, f"S:failed:{reason}\n".encode("utf-8"))
                    await send_final_chunk(writer)
                    return False
                if time.monotonic() > wait_deadline:
                    async with self.claim_lock:
                        self._deferred_pending = False
                        self.claimed = False
                        self._cleanup_aborted_claim_files()
                    await send_chunk(writer, b"S:failed:deferred start timeout\n")
                    await send_final_chunk(writer)
                    return False
                try:
                    await asyncio.wait_for(asyncio.shield(self._start_event.wait()), timeout=0.05)
                except TimeoutError:
                    continue
            if self._claim_aborted:
                if not writer.is_closing():
                    try:
                        await send_chunk(writer, b"S:failed:claim aborted\n")
                        await send_final_chunk(writer)
                    except OSError:
                        pass
                return False

        open_task = asyncio.create_task(asyncio.to_thread(os.open, stream_fifo, os.O_RDONLY))

        async def _cleanup_pending_stream_fifo() -> None:
            if not open_task.done():
                try:
                    wfd = os.open(stream_fifo, os.O_WRONLY | os.O_NONBLOCK)
                    os.close(wfd)
                except OSError:
                    pass
            try:
                if os.path.lexists(stream_fifo):
                    os.unlink(stream_fifo)
            except OSError:
                pass
            try:
                leaked_fd = await asyncio.wait_for(open_task, timeout=1.0)
                if isinstance(leaked_fd, int):
                    os.close(leaked_fd)
            except Exception:
                pass

        try:
            await trigger_fn()
        except Exception as e:
            await send_chunk(writer, f"{trigger_err_prefix}{e}\n".encode("utf-8"))
            await send_final_chunk(writer)
            await _cleanup_pending_stream_fifo()
            return False

        fd: int | None = None
        try:
            while not open_task.done():
                if os.path.exists(failed_marker):
                    try:
                        with open(failed_marker, encoding="utf-8", errors="replace") as f:
                            reason = f.read().strip() or default_fail_reason
                    except OSError:
                        reason = default_fail_reason
                    line = reason if reason.startswith("S:failed") else f"{trigger_err_prefix}{reason}"
                    await send_chunk(writer, f"{line}\n".encode("utf-8"))
                    await send_final_chunk(writer)
                    await _cleanup_pending_stream_fifo()
                    return not writer.is_closing()
                if time.monotonic() > total_deadline:
                    await send_chunk(writer, f"{trigger_err_prefix}{timeout_prefix} open timeout\n".encode("utf-8"))
                    await send_final_chunk(writer)
                    await _cleanup_pending_stream_fifo()
                    return not writer.is_closing()
                try:
                    fd = await asyncio.wait_for(asyncio.shield(open_task), timeout=0.05)
                    break
                except TimeoutError:
                    continue
        except BaseException:
            await _cleanup_pending_stream_fifo()
            raise

        if fd is None:
            fd = await open_task

        loop = asyncio.get_running_loop()
        queue: asyncio.Queue[bytes | None] = asyncio.Queue()
        os.set_blocking(fd, False)

        def on_readable() -> None:
            try:
                chunk = os.read(fd, 8192)
                if not chunk:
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
        buf = bytearray()
        clean_done = False
        try:
            finished = False
            while not finished:
                rem = total_deadline - time.monotonic()
                if rem <= 0:
                    await send_chunk(writer, f"{trigger_err_prefix}{timeout_prefix} read timeout\n".encode("utf-8"))
                    clean_done = True
                    break
                try:
                    item = await asyncio.wait_for(queue.get(), timeout=rem)
                except TimeoutError:
                    await send_chunk(writer, f"{trigger_err_prefix}{timeout_prefix} read timeout\n".encode("utf-8"))
                    clean_done = True
                    break
                if item is None:
                    if buf:
                        await send_chunk(writer, bytes(buf))
                        buf.clear()
                    clean_done = True
                    break
                buf.extend(item)
                while True:
                    nl = buf.find(b"\n")
                    if nl < 0:
                        break
                    line_bytes = bytes(buf[: nl + 1])
                    del buf[: nl + 1]
                    await send_chunk(writer, line_bytes)
                    stripped = line_bytes.decode("utf-8", errors="replace").strip()
                    if stripped in ("S:ready", "S:failed") or stripped.startswith("S:failed:"):
                        finished = True
                        clean_done = True
                        break
            await send_final_chunk(writer)
        finally:
            try:
                loop.remove_reader(fd)
            except Exception:
                pass
            try:
                os.close(fd)
            except OSError:
                pass
            try:
                if os.path.lexists(stream_fifo):
                    os.unlink(stream_fifo)
            except OSError:
                pass
        return clean_done and not writer.is_closing()

    async def _handle_rollback(self, raw_body: bytes, stream: bool, writer: asyncio.StreamWriter) -> bool:
        stage_dir = os.path.join(self.run_dir, "sbx-rollback-stage")
        req_file = os.path.join(self.run_dir, "sbx-rollback-req")
        failed_marker = os.path.join(self.run_dir, "sbx-rollback-failed")
        stream_fifo = os.path.join(self.run_dir, "sbx-boot-stream.fifo")

        async with self.rollback_lock:
            if self.rolling_back or os.path.exists(req_file):
                await send_json(writer, 409, "Conflict", {"error": "rollback already in progress"})
                return True
            self.rolling_back = True

        try:
            try:
                if not raw_body.strip():
                    raise ValueError("empty rollback body")
                payload = json.loads(raw_body.decode("utf-8"))
                staged_env, rollback_meta = await asyncio.to_thread(stage_rollback_payload, payload, stage_dir)
            except Exception as e:
                await send_json(writer, 400, "Bad Request", {"error": f"invalid rollback payload: {e}"})
                return True

            try:
                if os.path.lexists(failed_marker):
                    os.unlink(failed_marker)
            except OSError:
                pass

            def _trigger_rollback_sync() -> None:
                tmp_req = f"{req_file}.tmp.{os.getpid()}"
                try:
                    _write_file_mode(
                        tmp_req,
                        (json.dumps(rollback_meta, separators=(",", ":")) + "\n").encode("utf-8"),
                        0o600,
                    )
                    os.replace(tmp_req, req_file)
                    self.claim_env = staged_env
                    self._claim_env_stat = None
                    self._signal_launcher_rollback()
                except Exception:
                    try:
                        if os.path.lexists(tmp_req):
                            os.unlink(tmp_req)
                    except OSError:
                        pass
                    raise

            if not stream:
                _trigger_rollback_sync()
                await send_json(writer, 200, "OK", {"rollingBack": True})
                return True

            try:
                rollback_timeout = float(os.environ.get("SBX_ROLLBACK_STREAM_TIMEOUT") or "600.0")
            except ValueError:
                rollback_timeout = 600.0

            async def _trigger_rollback() -> None:
                _trigger_rollback_sync()

            return await self._stream_boot_fifo(
                writer,
                stream_fifo,
                failed_marker,
                total_deadline=time.monotonic() + max(0.05, rollback_timeout),
                trigger_fn=_trigger_rollback,
                trigger_err_prefix="S:failed: rollback: ",
                timeout_prefix="boot stream",
                default_fail_reason="rollback failed",
            )
        finally:
            self.rolling_back = False

    async def _handle_exec(
        self,
        raw_body: bytes,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> bool:
        try:
            body = json.loads(raw_body.decode("utf-8")) if raw_body.strip() else {}
            if not isinstance(body, dict):
                raise ValueError("exec body must be JSON object")
        except Exception as e:
            await send_json(writer, 400, "Bad Request", {"error": f"invalid json: {e}"}, close=True)
            return False

        cmd = body.get("cmd")
        if not isinstance(cmd, list) or not cmd or not all(isinstance(x, str) for x in cmd):
            await send_json(writer, 400, "Bad Request", {"error": "cmd must be a non-empty string array"}, close=True)
            return False

        in_sandbox = body.get("inSandbox", True)
        if not isinstance(in_sandbox, bool):
            await send_json(writer, 400, "Bad Request", {"error": "inSandbox must be boolean"}, close=True)
            return False

        stdin_b64 = body.get("stdinB64")
        stdin_bytes: bytes | None = None
        if stdin_b64 is not None:
            if not isinstance(stdin_b64, str):
                await send_json(writer, 400, "Bad Request", {"error": "stdinB64 must be string"}, close=True)
                return False
            try:
                stdin_bytes = base64.b64decode(stdin_b64)
            except Exception as e:
                await send_json(writer, 400, "Bad Request", {"error": f"invalid stdinB64: {e}"}, close=True)
                return False

        req_env = body.get("env") or {}
        if not isinstance(req_env, dict):
            await send_json(writer, 400, "Bad Request", {"error": "env must be object"}, close=True)
            return False

        cwd = body.get("cwd")
        if cwd is not None and not isinstance(cwd, str):
            await send_json(writer, 400, "Bad Request", {"error": "cwd must be string"}, close=True)
            return False

        timeout_ms = body.get("timeoutMs")
        timeout_s: float | None = None
        if timeout_ms is not None:
            if (
                not isinstance(timeout_ms, (int, float))
                or isinstance(timeout_ms, bool)
                or not math.isfinite(timeout_ms)
                or timeout_ms < 0
            ):
                await send_json(writer, 400, "Bad Request", {"error": "timeoutMs must be non-negative number"}, close=True)
                return False
            if timeout_ms > 0:
                timeout_s = float(timeout_ms) / 1000.0

        use_chroot = in_sandbox and not self.no_chroot
        if use_chroot:
            ready_file = os.path.join(self.run_dir, "sbx-root-ready")
            failed_file = os.path.join(self.run_dir, "sbx-root-failed")
            deadline = time.monotonic() + 600.0
            while not os.path.exists(ready_file):
                if os.path.exists(failed_file):
                    try:
                        with open(failed_file, encoding="utf-8", errors="replace") as f:
                            msg = f.read().strip()
                    except OSError:
                        msg = "sandbox boot failed"
                    await send_json(writer, 503, "Service Unavailable", {"error": msg}, close=True)
                    return False
                if time.monotonic() > deadline:
                    await send_json(
                        writer,
                        504,
                        "Gateway Timeout",
                        {"error": "sandbox filesystem was never mounted"},
                        close=True,
                    )
                    return False
                await asyncio.sleep(0.01)

        child_env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith("SBX_AGENT_") and k not in INTERNAL_SBX_ENV_KEYS
        }
        child_env.update(self._effective_claim_env())
        for k, v in req_env.items():
            if isinstance(k, str) and k and not k.startswith("SBX_AGENT_"):
                child_env[k] = str(v)

        if use_chroot:
            if cwd:
                argv = ["chroot", self.root_dir, "sh", "-c", 'cd -- "$1" && shift && exec "$@"', "--", cwd, *cmd]
            else:
                argv = ["chroot", self.root_dir, *cmd]
            proc_cwd = None
        else:
            argv = list(cmd)
            proc_cwd = cwd or None

        writer.write(
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: application/x-ndjson\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"Cache-Control: no-cache\r\n\r\n"
        )
        await writer.drain()

        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdin=asyncio.subprocess.PIPE if stdin_bytes is not None else asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=child_env,
                cwd=proc_cwd,
                start_new_session=True,
            )
        except Exception as e:
            err_line = json.dumps({"t": "e", "d": base64.b64encode(f"{e}\n".encode("utf-8")).decode("ascii")}) + "\n"
            exit_line = json.dumps({"t": "x", "code": 127}) + "\n"
            await send_chunk(writer, err_line.encode("utf-8"))
            await send_chunk(writer, exit_line.encode("utf-8"))
            await send_final_chunk(writer)
            return not writer.is_closing()

        write_lock = asyncio.Lock()
        keep_alive = True

        def _kill_proc_group() -> None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass

        async def feed_stdin() -> None:
            if stdin_bytes is None or proc.stdin is None:
                return
            try:
                view = memoryview(stdin_bytes)
                for off in range(0, len(stdin_bytes), CHUNK):
                    proc.stdin.write(view[off : off + CHUNK])
                    await proc.stdin.drain()
                proc.stdin.close()
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass

        async def stream_pipe(stream_obj: asyncio.StreamReader | None, tag: str) -> None:
            if stream_obj is None:
                return
            while True:
                data = await stream_obj.read(16_384)
                if not data:
                    break
                line = (
                    json.dumps(
                        {"t": tag, "d": base64.b64encode(data).decode("ascii")},
                        separators=(",", ":"),
                    )
                    + "\n"
                ).encode("utf-8")
                async with write_lock:
                    await send_chunk(writer, line)

        async def watch_disconnect() -> None:
            nonlocal keep_alive
            while True:
                if writer.is_closing():
                    raise ConnectionResetError("client writer closing")
                try:
                    extra = await reader.read(1)
                except (ConnectionError, ssl.SSLError, OSError) as e:
                    raise ConnectionResetError(f"client disconnected: {e}") from e
                if not extra:
                    raise ConnectionResetError("client closed connection")
                keep_alive = False
                await asyncio.Future()

        async def send_keepalives() -> None:
            if self.exec_keepalive_s <= 0:
                await asyncio.Future()
                return
            while True:
                await asyncio.sleep(self.exec_keepalive_s)
                async with write_lock:
                    await send_chunk(writer, b'{"t":"k"}\n')

        t_wait = asyncio.create_task(proc.wait())
        t_in = asyncio.create_task(feed_stdin())
        t_out = asyncio.create_task(stream_pipe(proc.stdout, "o"))
        t_err = asyncio.create_task(stream_pipe(proc.stderr, "e"))
        t_disc = asyncio.create_task(watch_disconnect())
        t_ka = asyncio.create_task(send_keepalives())

        work_tasks = {t_wait, t_in, t_out, t_err}
        pending: set[asyncio.Task[object]] = set(work_tasks) | {t_disc, t_ka}
        deadline = (time.monotonic() + timeout_s) if timeout_s is not None else None
        timed_out = False
        disconnected = False
        try:
            while work_tasks & pending:
                wait_timeout: float | None = None
                if deadline is not None:
                    wait_timeout = deadline - time.monotonic()
                    if wait_timeout <= 0:
                        raise TimeoutError
                done, pending = await asyncio.wait(
                    pending,
                    timeout=wait_timeout,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                if not done:
                    raise TimeoutError
                for task in done:
                    if task is t_disc or task is t_ka:
                        exc = task.exception()
                        if exc is not None:
                            raise exc
                        raise ConnectionResetError("client disconnected")
                    exc = task.exception()
                    if exc is not None:
                        raise exc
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
            disconnected = True
            _kill_proc_group()
            for t in (t_disc, t_ka, t_in, t_out, t_err):
                t.cancel()
            await proc.wait()
            await asyncio.gather(t_wait, t_disc, t_ka, t_in, t_out, t_err, return_exceptions=True)
            return False
        finally:
            to_cancel = [t for t in (t_disc, t_ka) if not t.done()]
            for t in to_cancel:
                t.cancel()
            if to_cancel:
                await asyncio.gather(*to_cancel, return_exceptions=True)

        if disconnected:
            return False
        raw_rc = proc.returncode
        if timed_out:
            exit_code = 124
        elif raw_rc is None:
            exit_code = 1
        elif raw_rc < 0:
            exit_code = 128 + abs(raw_rc)
        else:
            exit_code = raw_rc
        final_obj: dict[str, object] = {"t": "x", "code": exit_code}
        if timed_out:
            final_obj["timedOut"] = True
        async with write_lock:
            await send_chunk(writer, (json.dumps(final_obj, separators=(",", ":")) + "\n").encode("utf-8"))
            await send_final_chunk(writer)
        return keep_alive and not writer.is_closing()

    async def _handle_tunnel(
        self,
        headers: list[tuple[str, str]],
        qs: dict[str, list[str]],
        ws_reader: asyncio.StreamReader,
        ws_writer: asyncio.StreamWriter,
    ) -> None:
        raw_port = (qs.get("port") or [""])[0]
        try:
            port = int(raw_port)
        except ValueError:
            await send_json(ws_writer, 400, "Bad Request", {"error": "invalid port"}, close=True)
            return
        if port < 1 or port > 65535:
            await send_json(ws_writer, 400, "Bad Request", {"error": "port out of range (1..65535)"}, close=True)
            return
        if port == self.port:
            await send_json(ws_writer, 403, "Forbidden", {"error": "cannot tunnel to agent control port"}, close=True)
            return

        upgrade = (get_header(headers, "Upgrade") or "").strip().lower()
        conn_hdr = ",".join(get_headers(headers, "Connection")).lower()
        ws_key = (get_header(headers, "Sec-WebSocket-Key") or "").strip()
        if upgrade != "websocket" or "upgrade" not in conn_hdr or not ws_key:
            await send_json(ws_writer, 400, "Bad Request", {"error": "WebSocket upgrade headers required"}, close=True)
            return

        try:
            tcp_reader, tcp_writer = await asyncio.wait_for(
                asyncio.open_connection("127.0.0.1", port, limit=CHUNK * 2),
                timeout=5.0,
            )
        except Exception as e:
            await send_json(
                ws_writer, 502, "Bad Gateway", {"error": f"cannot connect to 127.0.0.1:{port}: {e}"}, close=True
            )
            return

        try:
            accept = base64.b64encode(
                hashlib.sha1((ws_key + WS_MAGIC_GUID).encode("ascii")).digest()
            ).decode("ascii")
        except UnicodeEncodeError:
            await send_json(ws_writer, 400, "Bad Request", {"error": "invalid WebSocket key"}, close=True)
            close_writer(tcp_writer)
            return
        ws_writer.write(
            (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
            ).encode("latin-1")
        )
        await ws_writer.drain()

        ws_write_lock = asyncio.Lock()

        async def ws_to_tcp() -> None:
            try:
                while True:
                    frame = await read_ws_frame(ws_reader, require_masked=True)
                    if frame is None:
                        break
                    _fin, opcode, payload = frame
                    if opcode in (0x0, 0x1, 0x2):
                        if payload:
                            tcp_writer.write(payload)
                            await tcp_writer.drain()
                    elif opcode == 0x9:
                        async with ws_write_lock:
                            ws_writer.write(encode_ws_frame(0xA, payload))
                            await ws_writer.drain()
                    elif opcode == 0x8:
                        async with ws_write_lock:
                            ws_writer.write(encode_ws_frame(0x8, payload[:2] if len(payload) >= 2 else b"\x03\xe8"))
                            await ws_writer.drain()
                        break
                    elif opcode == 0xA:
                        continue
                    else:
                        raise ValueError(f"unsupported WebSocket opcode {opcode}")
            except (ConnectionError, ssl.SSLError, OSError, ValueError, asyncio.CancelledError):
                pass
            finally:
                try:
                    if tcp_writer.can_write_eof():
                        tcp_writer.write_eof()
                except Exception:
                    pass

        async def tcp_to_ws() -> None:
            try:
                while True:
                    data = await tcp_reader.read(CHUNK)
                    if not data:
                        async with ws_write_lock:
                            ws_writer.write(encode_ws_frame(0x8, b"\x03\xe8"))
                            await ws_writer.drain()
                        break
                    async with ws_write_lock:
                        ws_writer.write(encode_ws_frame(0x2, data))
                        await ws_writer.drain()
            except (ConnectionError, ssl.SSLError, OSError, asyncio.CancelledError):
                pass

        t1 = asyncio.create_task(ws_to_tcp())
        t2 = asyncio.create_task(tcp_to_ws())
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


# ---------------------------------------------------------------- Main entrypoint


def _run_unpack_claim_cli(payload_path: str) -> None:
    os.umask(0o077)
    run_dir = os.environ.get("SBX_RUN_DIR", "/run")
    nitro_dir = os.environ.get("SBX_NITRO_DIR", os.path.join(run_dir, "sbx-nitro"))
    snapshot_dir = os.environ.get("SBX_SNAPSHOT_DIR", os.path.join(run_dir, "sbx-snapshot"))
    if payload_path == "-":
        raw = sys.stdin.read()
    else:
        with open(payload_path, encoding="utf-8") as f:
            raw = f.read()
    payload = json.loads(raw) if raw.strip() else {}
    if not isinstance(payload, dict):
        raise SystemExit("sbx-agent --unpack-claim: payload must be a JSON object")
    unpack_claim_payload(payload, nitro_dir, snapshot_dir, run_dir)


async def run_agent(args: argparse.Namespace) -> None:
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

    ssl_ctx: ssl.SSLContext | None = None
    cert_sha256 = ""
    if not args.insecure_test:
        tls_dir = os.path.join(run_dir, "sbx-agent-tls")
        ssl_ctx, cert_sha256 = generate_ephemeral_tls_context(tls_dir)

    agent = SbxAgent(
        token_hash=expected_hash,
        run_dir=run_dir,
        nitro_dir=nitro_dir,
        snapshot_dir=snapshot_dir,
        root_dir=root_dir,
        pod_name=pod_name,
        no_chroot=bool(args.no_chroot),
        cert_sha256=cert_sha256,
        port=port,
    )

    server = await asyncio.start_server(agent.handle_client, listen, port, ssl=ssl_ctx, limit=HEAD_LIMIT)
    actual_port = server.sockets[0].getsockname()[1]
    agent.port = actual_port

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass

    if args.ready_file:
        tmp_ready = f"{args.ready_file}.{os.getpid()}.tmp"
        ready_obj: dict[str, object] = {"port": actual_port, "tls": ssl_ctx is not None, "pod": pod_name}
        if cert_sha256:
            ready_obj["certSha256"] = cert_sha256
        with open(tmp_ready, "w", encoding="utf-8") as f:
            json.dump(ready_obj, f)
        os.replace(tmp_ready, args.ready_file)

    log("ready", f"{listen}:{actual_port}", f"tls={'on' if ssl_ctx else 'off'}", f"pod={pod_name}")
    try:
        await stop_event.wait()
    finally:
        server.close()
        await server.wait_closed()


def main() -> None:
    parser = argparse.ArgumentParser(description="sbx in-pod direct agent daemon")
    parser.add_argument("--listen", default=None, help="listen address (default SBX_AGENT_LISTEN or 0.0.0.0)")
    parser.add_argument("--port", type=int, default=None, help="listen port (default SBX_AGENT_PORT or 19222)")
    parser.add_argument("--insecure-test", action="store_true", help="disable TLS (unit tests only)")
    parser.add_argument("--no-chroot", action="store_true", help="run exec directly without chroot (unit tests only)")
    parser.add_argument("--ready-file", default=None, help="write JSON readiness file once listening")
    parser.add_argument("--unpack-claim", default=None, metavar="PATH", help="unpack claim payload JSON and exit")
    args = parser.parse_args()
    if args.unpack_claim is not None:
        _run_unpack_claim_cli(args.unpack_claim)
        return
    asyncio.run(run_agent(args))


if __name__ == "__main__":
    main()
