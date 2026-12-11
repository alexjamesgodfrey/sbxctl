#!/usr/bin/env python3
"""Shared stdlib helpers for Nitro node daemons (snapshot-daemon & node-proxy)."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Iterator
import ctypes
import ctypes.util
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import hmac
import http.client
import ipaddress
import json
import math
import os
import re
import select
import signal
import socketserver
import ssl
import struct
import threading
import time
import urllib.parse
import uuid


CHECKPOINT_MAGIC = b"SBXCHK1\x00"
CHECKPOINT_MAGIC_V2 = b"SBXCHK2\x00"
_GCM_NONCE_LEN = 12
_GCM_TAG_LEN = 16
_EVP_CTRL_GCM_SET_IVLEN = 0x9
_EVP_CTRL_GCM_GET_TAG = 0x10
_EVP_CTRL_GCM_SET_TAG = 0x11
DEFAULT_HMAC_WINDOW_SECONDS = 60.0
DEFAULT_STREAM_CHUNK = 262_144
ASYNC_CHUNK = 65_536
ASYNC_HEAD_LIMIT = 131_072
MAX_SYNC_LINE_BYTES = 8192
MAX_SYNC_TRAILERS = 64

HEX_CHUNK_RE = re.compile(rb"^[0-9a-fA-F]+\Z")
DIGITS_RE = re.compile(r"^[0-9]+\Z")
HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+\Z")
TOKEN_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+\Z")
HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)


def log_with(tag: str, *parts: object) -> None:
    print(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), f"[{tag}]", *parts, flush=True)


def make_logger(tag: str) -> Callable[..., None]:
    def _log(*parts: object) -> None:
        log_with(tag, *parts)

    return _log


def normalize_ip(raw: str | None) -> str:
    if not raw:
        return ""
    s = raw.strip()
    try:
        ip = ipaddress.ip_address(s)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            return str(ip.ipv4_mapped)
        return str(ip)
    except ValueError:
        return s


def load_text(cfg: dict, val_field: str, file_field: str) -> str | None:
    raw = cfg.get(val_field)
    if isinstance(raw, str) and raw.strip():
        return raw.strip()
    path = cfg.get(file_field)
    if isinstance(path, str) and path.strip():
        try:
            with open(path.strip(), encoding="utf-8") as f:
                data = f.read().strip()
            if data:
                return data
        except OSError:
            return None
    return None


def load_secret_key(cfg: dict, key_field: str, file_field: str) -> bytes | None:
    text = load_text(cfg, key_field, file_field)
    return text.encode("utf-8") if text else None


# ---------------------------------------------------------------- Admin HMAC Auth


def precheck_admin_headers(
    ts_header: str | None,
    sig_header: str | None,
    *,
    window_s: float = DEFAULT_HMAC_WINDOW_SECONDS,
    now: float | None = None,
) -> tuple[bool, str]:
    """Validate HMAC header presence and finite timestamp window before reading request bodies."""
    if not ts_header or not sig_header:
        return False, "missing auth headers"
    try:
        ts_val = float(ts_header.strip())
    except ValueError:
        return False, "invalid timestamp"
    if not math.isfinite(ts_val):
        return False, "invalid timestamp"
    cur = time.time() if now is None else now
    if abs(cur - ts_val) > window_s:
        return False, "timestamp outside allowed window"
    return True, ""


def verify_admin_hmac(
    key: bytes,
    method: str,
    path_with_query: str,
    raw_body: bytes,
    ts_header: str | None,
    sig_header: str | None,
    now: float | None = None,
    *,
    window_s: float = DEFAULT_HMAC_WINDOW_SECONDS,
) -> tuple[bool, str]:
    ok, err = precheck_admin_headers(ts_header, sig_header, window_s=window_s, now=now)
    if not ok:
        return False, err
    assert ts_header is not None and sig_header is not None
    body_hash = hashlib.sha256(raw_body).hexdigest()
    canonical = f"{method.upper()}\n{path_with_query}\n{ts_header.strip()}\n{body_hash}".encode("utf-8")
    expected = hmac.new(key, canonical, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig_header.strip().lower(), expected):
        return False, "invalid signature"
    return True, ""


# ---------------------------------------------------------------- Encrypted tmpfs checkpoint


def _load_libcrypto_gcm():
    candidates: list[str] = []
    found = ctypes.util.find_library("crypto")
    if found:
        candidates.append(found)
    candidates.extend(["libcrypto.so.3", "libcrypto.so.1.1", "libcrypto.dylib"])
    seen: set[str] = set()
    for cand in candidates:
        if not cand or cand in seen:
            continue
        seen.add(cand)
        try:
            lib = ctypes.CDLL(cand)
            needed = (
                "EVP_CIPHER_CTX_new",
                "EVP_CIPHER_CTX_free",
                "EVP_aes_256_gcm",
                "EVP_EncryptInit_ex",
                "EVP_EncryptUpdate",
                "EVP_EncryptFinal_ex",
                "EVP_DecryptInit_ex",
                "EVP_DecryptUpdate",
                "EVP_DecryptFinal_ex",
                "EVP_CIPHER_CTX_ctrl",
            )
            if not all(hasattr(lib, sym) for sym in needed):
                continue
            int_ptr = ctypes.POINTER(ctypes.c_int)
            lib.EVP_CIPHER_CTX_new.argtypes = []
            lib.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
            lib.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
            lib.EVP_CIPHER_CTX_free.restype = None
            lib.EVP_aes_256_gcm.argtypes = []
            lib.EVP_aes_256_gcm.restype = ctypes.c_void_p
            lib.EVP_CIPHER_CTX_ctrl.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
            lib.EVP_CIPHER_CTX_ctrl.restype = ctypes.c_int

            lib.EVP_EncryptInit_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
            lib.EVP_EncryptInit_ex.restype = ctypes.c_int
            lib.EVP_EncryptUpdate.argtypes = [ctypes.c_void_p, ctypes.c_void_p, int_ptr, ctypes.c_char_p, ctypes.c_int]
            lib.EVP_EncryptUpdate.restype = ctypes.c_int
            lib.EVP_EncryptFinal_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, int_ptr]
            lib.EVP_EncryptFinal_ex.restype = ctypes.c_int

            lib.EVP_DecryptInit_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
            lib.EVP_DecryptInit_ex.restype = ctypes.c_int
            lib.EVP_DecryptUpdate.argtypes = [ctypes.c_void_p, ctypes.c_void_p, int_ptr, ctypes.c_char_p, ctypes.c_int]
            lib.EVP_DecryptUpdate.restype = ctypes.c_int
            lib.EVP_DecryptFinal_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, int_ptr]
            lib.EVP_DecryptFinal_ex.restype = ctypes.c_int

            cipher = lib.EVP_aes_256_gcm()
            if not cipher:
                continue
            return lib, cipher
        except OSError:
            continue
    return None, None


_LIBCRYPTO, _AES_256_GCM = _load_libcrypto_gcm()
_HAS_LIBCRYPTO_GCM = _LIBCRYPTO is not None and _AES_256_GCM is not None


def _derive_checkpoint_keys(master_key: bytes) -> tuple[bytes, bytes]:
    enc_key = hmac.new(master_key, b"sbx-checkpoint-enc-v1", hashlib.sha256).digest()
    mac_key = hmac.new(master_key, b"sbx-checkpoint-mac-v1", hashlib.sha256).digest()
    return enc_key, mac_key


def _derive_checkpoint_gcm_key(master_key: bytes) -> bytes:
    return hmac.new(master_key, b"sbx-checkpoint-gcm-v2", hashlib.sha256).digest()


def _ctr_xor(enc_key: bytes, nonce: bytes, data: bytes) -> bytes:
    if not data:
        return b""
    total = len(data)
    n_blocks = (total + 31) // 32
    keystream = b"".join(
        hmac.new(enc_key, nonce + struct.pack(">I", counter), hashlib.sha256).digest()
        for counter in range(n_blocks)
    )[:total]
    return (int.from_bytes(data, "big") ^ int.from_bytes(keystream, "big")).to_bytes(total, "big")


def _gcm_encrypt(key: bytes, plaintext: bytes) -> bytes:
    assert _LIBCRYPTO is not None and _AES_256_GCM is not None
    nonce = os.urandom(_GCM_NONCE_LEN)
    aad = CHECKPOINT_MAGIC_V2 + nonce
    ctx = _LIBCRYPTO.EVP_CIPHER_CTX_new()
    if not ctx:
        raise RuntimeError("EVP_CIPHER_CTX_new failed")
    try:
        out_len = ctypes.c_int(0)
        if _LIBCRYPTO.EVP_EncryptInit_ex(ctx, _AES_256_GCM, None, None, None) != 1:
            raise RuntimeError("EVP_EncryptInit_ex cipher failed")
        if _LIBCRYPTO.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_GCM_SET_IVLEN, _GCM_NONCE_LEN, None) != 1:
            raise RuntimeError("EVP_CIPHER_CTX_ctrl ivlen failed")
        key_buf = ctypes.create_string_buffer(key, len(key))
        nonce_buf = ctypes.create_string_buffer(nonce, len(nonce))
        if _LIBCRYPTO.EVP_EncryptInit_ex(ctx, None, None, key_buf, nonce_buf) != 1:
            raise RuntimeError("EVP_EncryptInit_ex key/iv failed")
        aad_buf = ctypes.create_string_buffer(aad, len(aad))
        if _LIBCRYPTO.EVP_EncryptUpdate(ctx, None, ctypes.byref(out_len), aad_buf, len(aad)) != 1:
            raise RuntimeError("EVP_EncryptUpdate aad failed")
        out_buf = ctypes.create_string_buffer(len(plaintext) + 16)
        n1 = 0
        if plaintext:
            in_buf = ctypes.create_string_buffer(plaintext, len(plaintext))
            if _LIBCRYPTO.EVP_EncryptUpdate(ctx, out_buf, ctypes.byref(out_len), in_buf, len(plaintext)) != 1:
                raise RuntimeError("EVP_EncryptUpdate data failed")
            n1 = out_len.value
        tail_ptr = ctypes.c_void_p((ctypes.cast(out_buf, ctypes.c_void_p).value or 0) + n1)
        if _LIBCRYPTO.EVP_EncryptFinal_ex(ctx, tail_ptr, ctypes.byref(out_len)) != 1:
            raise RuntimeError("EVP_EncryptFinal_ex failed")
        total = n1 + out_len.value
        tag_buf = ctypes.create_string_buffer(_GCM_TAG_LEN)
        if _LIBCRYPTO.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_GCM_GET_TAG, _GCM_TAG_LEN, tag_buf) != 1:
            raise RuntimeError("EVP_CIPHER_CTX_ctrl get tag failed")
        return CHECKPOINT_MAGIC_V2 + nonce + tag_buf.raw + out_buf.raw[:total]
    finally:
        _LIBCRYPTO.EVP_CIPHER_CTX_free(ctx)


def _gcm_decrypt(key: bytes, blob: bytes) -> bytes:
    if not _HAS_LIBCRYPTO_GCM:
        raise ValueError("libcrypto AES-256-GCM unavailable")
    assert _LIBCRYPTO is not None and _AES_256_GCM is not None
    header_len = len(CHECKPOINT_MAGIC_V2) + _GCM_NONCE_LEN + _GCM_TAG_LEN
    if len(blob) < header_len or blob[: len(CHECKPOINT_MAGIC_V2)] != CHECKPOINT_MAGIC_V2:
        raise ValueError("invalid checkpoint v2 format")
    nonce_off = len(CHECKPOINT_MAGIC_V2)
    tag_off = nonce_off + _GCM_NONCE_LEN
    nonce = blob[nonce_off:tag_off]
    tag = blob[tag_off:header_len]
    ciphertext = blob[header_len:]
    aad = CHECKPOINT_MAGIC_V2 + nonce

    ctx = _LIBCRYPTO.EVP_CIPHER_CTX_new()
    if not ctx:
        raise RuntimeError("EVP_CIPHER_CTX_new failed")
    try:
        out_len = ctypes.c_int(0)
        if _LIBCRYPTO.EVP_DecryptInit_ex(ctx, _AES_256_GCM, None, None, None) != 1:
            raise RuntimeError("EVP_DecryptInit_ex cipher failed")
        if _LIBCRYPTO.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_GCM_SET_IVLEN, _GCM_NONCE_LEN, None) != 1:
            raise RuntimeError("EVP_CIPHER_CTX_ctrl ivlen failed")
        key_buf = ctypes.create_string_buffer(key, len(key))
        nonce_buf = ctypes.create_string_buffer(nonce, len(nonce))
        if _LIBCRYPTO.EVP_DecryptInit_ex(ctx, None, None, key_buf, nonce_buf) != 1:
            raise RuntimeError("EVP_DecryptInit_ex key/iv failed")
        aad_buf = ctypes.create_string_buffer(aad, len(aad))
        if _LIBCRYPTO.EVP_DecryptUpdate(ctx, None, ctypes.byref(out_len), aad_buf, len(aad)) != 1:
            raise RuntimeError("EVP_DecryptUpdate aad failed")
        out_buf = ctypes.create_string_buffer(len(ciphertext) + 16)
        n1 = 0
        if ciphertext:
            in_buf = ctypes.create_string_buffer(ciphertext, len(ciphertext))
            if _LIBCRYPTO.EVP_DecryptUpdate(ctx, out_buf, ctypes.byref(out_len), in_buf, len(ciphertext)) != 1:
                raise RuntimeError("EVP_DecryptUpdate data failed")
            n1 = out_len.value
        tag_buf = ctypes.create_string_buffer(tag, _GCM_TAG_LEN)
        if _LIBCRYPTO.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_GCM_SET_TAG, _GCM_TAG_LEN, tag_buf) != 1:
            raise ValueError("EVP_CIPHER_CTX_ctrl set tag failed")
        tail_ptr = ctypes.c_void_p((ctypes.cast(out_buf, ctypes.c_void_p).value or 0) + n1)
        if _LIBCRYPTO.EVP_DecryptFinal_ex(ctx, tail_ptr, ctypes.byref(out_len)) != 1:
            raise ValueError("checkpoint authentication failed")
        return out_buf.raw[: n1 + out_len.value]
    finally:
        _LIBCRYPTO.EVP_CIPHER_CTX_free(ctx)


def encrypt_checkpoint(master_key: bytes, plaintext: bytes) -> bytes:
    if _HAS_LIBCRYPTO_GCM:
        return _gcm_encrypt(_derive_checkpoint_gcm_key(master_key), plaintext)
    enc_key, mac_key = _derive_checkpoint_keys(master_key)
    nonce = os.urandom(16)
    ciphertext = _ctr_xor(enc_key, nonce, plaintext)
    tag = hmac.new(mac_key, CHECKPOINT_MAGIC + nonce + ciphertext, hashlib.sha256).digest()
    return CHECKPOINT_MAGIC + nonce + tag + ciphertext


def decrypt_checkpoint(master_key: bytes, blob: bytes) -> bytes:
    if len(blob) >= len(CHECKPOINT_MAGIC_V2) and blob[: len(CHECKPOINT_MAGIC_V2)] == CHECKPOINT_MAGIC_V2:
        return _gcm_decrypt(_derive_checkpoint_gcm_key(master_key), blob)
    header_len = len(CHECKPOINT_MAGIC) + 16 + 32
    if len(blob) < header_len or blob[: len(CHECKPOINT_MAGIC)] != CHECKPOINT_MAGIC:
        raise ValueError("invalid checkpoint format")
    enc_key, mac_key = _derive_checkpoint_keys(master_key)
    nonce = blob[len(CHECKPOINT_MAGIC) : len(CHECKPOINT_MAGIC) + 16]
    tag = blob[len(CHECKPOINT_MAGIC) + 16 : header_len]
    ciphertext = blob[header_len:]
    expected_tag = hmac.new(mac_key, CHECKPOINT_MAGIC + nonce + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("checkpoint authentication failed")
    return _ctr_xor(enc_key, nonce, ciphertext)


def checkpoint_shard_dir(state_file: str) -> str:
    return f"{state_file}.d"


def checkpoint_item_path(state_file: str, kind: str, item_id: str) -> str:
    sub = "sessions" if kind == "session" else "pending"
    digest = hashlib.sha256(item_id.encode("utf-8")).hexdigest()
    return os.path.join(checkpoint_shard_dir(state_file), sub, f"{digest}.enc")


def unlink_checkpoint_quiet(path: str) -> None:
    if not path:
        return
    try:
        os.unlink(path)
    except OSError:
        pass


def cleanup_stale_tmps_in_dir(dir_path: str) -> None:
    if not dir_path or not os.path.isdir(dir_path):
        return
    try:
        entries = os.listdir(dir_path)
    except OSError:
        return
    for name in entries:
        if name.endswith(".tmp"):
            try:
                os.unlink(os.path.join(dir_path, name))
            except OSError:
                pass


def cleanup_stale_checkpoint_tmps(path: str) -> None:
    if not path:
        return
    parent = os.path.dirname(path) or "."
    prefix = os.path.basename(path) + "."
    try:
        entries = os.listdir(parent)
    except OSError:
        return
    for name in entries:
        if name.startswith(prefix) and name.endswith(".tmp"):
            try:
                os.unlink(os.path.join(parent, name))
            except OSError:
                pass


def write_checkpoint_atomic(path: str, master_key: bytes, payload: dict, *, fsync: bool = True) -> None:
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, mode=0o700, exist_ok=True)
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    enc = encrypt_checkpoint(master_key, raw)
    tmp = f"{path}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp, flags, 0o600)
    try:
        view = memoryview(enc)
        written = 0
        while written < len(enc):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short checkpoint write")
            written += n
        if fsync:
            os.fsync(fd)
        os.close(fd)
        fd = -1
        os.chmod(tmp, 0o600)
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


def read_checkpoint(
    path: str,
    master_key: bytes,
    *,
    log_fn: Callable[..., None] | None = None,
) -> dict | None:
    if not path or not os.path.exists(path):
        return None
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
        f = None
        try:
            f = os.fdopen(fd, "rb")
            fd = -1
            with f:
                blob = f.read()
        finally:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
        raw = decrypt_checkpoint(master_key, blob)
        obj = json.loads(raw.decode("utf-8"))
        return obj if isinstance(obj, dict) else None
    except Exception as e:
        if log_fn is not None:
            log_fn("checkpoint load ignored:", e)
        return None


# ---------------------------------------------------------------- Node-Scoped K8s Pod Watch


def is_k8s_pod_watch_enabled(cfg: dict) -> bool:
    watch_cfg = cfg.get("k8s_watch") if isinstance(cfg.get("k8s_watch"), dict) else {}
    host = str(watch_cfg.get("host") or os.environ.get("KUBERNETES_SERVICE_HOST") or "").strip()
    node_name = str(watch_cfg.get("node_name") or os.environ.get("NODE_NAME") or "").strip()
    return bool(host and node_name)


def should_evict_session_for_pod_event(
    sess_name: str,
    sess_uid: str,
    sess_ip: str,
    event_type: str,
    pod_name: str,
    pod_uid: str,
    norm_ip: str,
    phase: str,
) -> bool:
    """Shared pod-watch eviction predicate handling missing podUid, IP reuse, and delayed DELETED."""
    matches_name = bool(pod_name and sess_name == pod_name)
    matches_ip = bool(norm_ip and sess_ip == norm_ip)
    if not (matches_name or matches_ip):
        return False
    if event_type == "DELETED" or phase in ("Succeeded", "Failed"):
        if pod_uid and sess_uid:
            return pod_uid == sess_uid
        if pod_name and sess_name:
            return matches_name
        return True
    if pod_uid and sess_uid and pod_uid != sess_uid:
        return True
    if matches_ip and pod_name and sess_name and pod_name != sess_name:
        return True
    if matches_ip and pod_uid and not sess_uid and not matches_name:
        return True
    if matches_name and norm_ip and sess_ip and norm_ip != sess_ip:
        return True
    return False


def start_k8s_pod_watch(
    state: object,
    stop_event: threading.Event,
    cfg: dict,
    *,
    log_fn: Callable[..., None] | None = None,
    namespace_override: str | None = None,
    label_selector: str | None = None,
    on_pod_event: Callable[[str, dict], None] | None = None,
    on_pod_list: Callable[[list[dict]], None] | None = None,
    evict_sessions: bool = True,
) -> threading.Thread | None:
    watch_cfg = cfg.get("k8s_watch") if isinstance(cfg.get("k8s_watch"), dict) else {}
    host = str(watch_cfg.get("host") or os.environ.get("KUBERNETES_SERVICE_HOST") or "").strip()
    node_name = str(watch_cfg.get("node_name") or os.environ.get("NODE_NAME") or "").strip()
    if not host or not node_name:
        return None
    port = int(watch_cfg.get("port") or os.environ.get("KUBERNETES_SERVICE_PORT") or 443)
    scheme = str(watch_cfg.get("scheme") or "https")
    token_file = str(watch_cfg.get("token_file") or "/var/run/secrets/kubernetes.io/serviceaccount/token")
    ca_file = str(watch_cfg.get("ca_file") or "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")
    ns_file = str(watch_cfg.get("namespace_file") or "/var/run/secrets/kubernetes.io/serviceaccount/namespace")
    namespace = str(namespace_override or watch_cfg.get("namespace") or os.environ.get("POD_NAMESPACE") or "").strip()

    def _log(*parts: object) -> None:
        if log_fn is not None:
            log_fn(*parts)

    def _read_ns() -> str:
        if namespace:
            return namespace
        try:
            with open(ns_file, encoding="utf-8") as f:
                return f.read().strip() or "default"
        except OSError:
            return "default"

    def _read_token() -> str:
        if watch_cfg.get("token"):
            return str(watch_cfg["token"])
        try:
            with open(token_file, encoding="utf-8") as f:
                return f.read().strip()
        except OSError:
            return ""

    def _make_conn(timeout: float) -> http.client.HTTPConnection:
        if scheme == "http":
            return http.client.HTTPConnection(host, port, timeout=timeout)
        ctx = ssl.create_default_context(cafile=ca_file if os.path.exists(ca_file) else None)
        return http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)

    def worker() -> None:
        ns = _read_ns()
        field_sel = urllib.parse.quote(f"spec.nodeName={node_name}", safe="")
        label_q = f"&labelSelector={urllib.parse.quote(label_selector, safe='')}" if label_selector else ""
        backoff = 0.5
        rv = ""
        need_list = True
        while not stop_event.is_set():
            conn: http.client.HTTPConnection | None = None
            try:
                tok = _read_token()
                headers = {"Accept": "application/json"}
                if tok:
                    headers["Authorization"] = f"Bearer {tok}"

                if need_list or not rv:
                    list_started_mono = time.monotonic()
                    conn = _make_conn(timeout=15.0)
                    list_path = f"/api/v1/namespaces/{ns}/pods?fieldSelector={field_sel}{label_q}"
                    conn.request("GET", list_path, headers=headers)
                    resp = conn.getresponse()
                    body = resp.read()
                    conn.close()
                    conn = None
                    if resp.status != 200:
                        raise RuntimeError(f"k8s pod list HTTP {resp.status}")
                    listed = json.loads(body.decode("utf-8"))
                    rv = str((listed.get("metadata") or {}).get("resourceVersion") or "")
                    raw_items = [p for p in (listed.get("items") or []) if isinstance(p, dict)]
                    live_pods: list[tuple[str, str, str]] = []
                    for pod in raw_items:
                        if on_pod_event is not None:
                            on_pod_event("ADDED", pod)
                        if evict_sessions:
                            meta = pod.get("metadata") or {}
                            st = pod.get("status") or {}
                            p_name = str(meta.get("name") or "")
                            p_uid = str(meta.get("uid") or "")
                            p_ip = str(st.get("podIP") or "")
                            p_phase = str(st.get("phase") or "")
                            state.evict_for_pod_event("MODIFIED", p_name, p_uid, p_ip, p_phase)  # type: ignore[attr-defined]
                            if p_phase not in ("Succeeded", "Failed"):
                                live_pods.append((p_name, p_uid, p_ip))
                    if on_pod_list is not None:
                        on_pod_list(raw_items)
                    if evict_sessions:
                        reconcile = getattr(state, "reconcile_live_pods", None)
                        if callable(reconcile):
                            reconcile(live_pods, list_started_mono)
                    need_list = False

                watch_path = (
                    f"/api/v1/namespaces/{ns}/pods?watch=true&fieldSelector={field_sel}{label_q}"
                    f"&allowWatchBookmarks=true&timeoutSeconds=240"
                )
                if rv:
                    watch_path += f"&resourceVersion={urllib.parse.quote(rv, safe='')}"
                conn = _make_conn(timeout=300.0)
                conn.request("GET", watch_path, headers=headers)
                wresp = conn.getresponse()
                if wresp.status != 200:
                    wresp.read()
                    if wresp.status == 410:
                        rv = ""
                        need_list = True
                        continue
                    raise RuntimeError(f"k8s pod watch HTTP {wresp.status}")
                while not stop_event.is_set():
                    line = wresp.readline()
                    if not line:
                        break
                    text = line.decode("utf-8", errors="replace").strip()
                    if not text:
                        continue
                    try:
                        ev = json.loads(text)
                    except ValueError:
                        continue
                    ev_type = str(ev.get("type") or "")
                    obj = ev.get("object")
                    if ev_type == "BOOKMARK":
                        backoff = 0.5
                        if isinstance(obj, dict):
                            new_rv = str((obj.get("metadata") or {}).get("resourceVersion") or "")
                            if new_rv:
                                rv = new_rv
                        continue
                    if ev_type == "ERROR":
                        code = obj.get("code") if isinstance(obj, dict) else None
                        if code == 410:
                            _log("k8s pod-watch resourceVersion expired (410), re-listing")
                            backoff = 0.5
                            rv = ""
                            need_list = True
                            break
                        _log("k8s pod-watch error event:", obj)
                        need_list = True
                        stop_event.wait(backoff)
                        backoff = min(backoff * 2.0, 10.0)
                        break
                    backoff = 0.5
                    if not isinstance(obj, dict):
                        continue
                    meta = obj.get("metadata") or {}
                    new_rv = str(meta.get("resourceVersion") or "")
                    if new_rv:
                        rv = new_rv
                    if on_pod_event is not None:
                        on_pod_event(ev_type, obj)
                    if evict_sessions:
                        st = obj.get("status") or {}
                        state.evict_for_pod_event(  # type: ignore[attr-defined]
                            ev_type,
                            str(meta.get("name") or ""),
                            str(meta.get("uid") or ""),
                            str(st.get("podIP") or ""),
                            str(st.get("phase") or ""),
                        )
            except Exception as e:
                need_list = True
                if not stop_event.is_set():
                    _log("k8s pod-watch error (retrying):", e)
                    stop_event.wait(backoff)
                    backoff = min(backoff * 2.0, 10.0)
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass

    t = threading.Thread(target=worker, name="k8s-pod-watch", daemon=True)
    t.start()
    _log("started node-scoped k8s pod watch for node", node_name)
    return t


# ---------------------------------------------------------------- Sync HTTP Helpers


class PayloadTooLargeError(ValueError):
    """Raised when an HTTP request body exceeds the configured byte limit."""


def _header_values(headers: object, name: str) -> list[str]:
    get_all = getattr(headers, "get_all", None)
    if callable(get_all):
        vals = get_all(name)
        return [str(v) for v in vals] if vals else []
    if hasattr(headers, "get"):
        val = headers.get(name)  # type: ignore[attr-defined]
        return [str(val)] if val is not None else []
    return []


def _read_bounded_sync_line(rfile: object, limit: int = MAX_SYNC_LINE_BYTES) -> bytes:
    line = rfile.readline(limit + 1)  # type: ignore[attr-defined]
    if len(line) > limit and not line.endswith(b"\n"):
        raise ValueError("HTTP chunk line exceeds max length")
    return line


def _parse_transfer_encoding(raw_vals: list[str]) -> bool:
    if not raw_vals:
        return False
    if len(raw_vals) > 1:
        raise ValueError("multiple Transfer-Encoding headers")
    val = raw_vals[0].strip().lower()
    if not val:
        raise ValueError("empty Transfer-Encoding header")
    if val != "chunked":
        raise ValueError("unsupported Transfer-Encoding")
    return True


def iter_sync_http_body(
    rfile: object,
    headers: object,
    *,
    max_bytes: int | None = None,
    require_length: bool = False,
    stream_chunk: int = DEFAULT_STREAM_CHUNK,
) -> Iterator[bytes]:
    """Stream a sync BaseHTTPRequestHandler body safely without negative/unbounded reads."""
    te_vals = _header_values(headers, "Transfer-Encoding")
    cl_vals = _header_values(headers, "Content-Length")

    has_te = _parse_transfer_encoding(te_vals)
    has_cl = len(cl_vals) > 0
    if has_te and has_cl:
        raise ValueError("conflicting Transfer-Encoding and Content-Length")

    if has_te:
        total = 0
        while True:
            line = _read_bounded_sync_line(rfile)
            if not line:
                raise ValueError("unexpected EOF in chunked body")
            if not line.endswith(b"\r\n"):
                raise ValueError("missing CRLF on chunk size line")
            size_tok = line.split(b";", 1)[0].strip()
            if not HEX_CHUNK_RE.match(size_tok):
                raise ValueError("invalid chunk size")
            chunk_size = int(size_tok, 16)
            if chunk_size == 0:
                trailers = 0
                while True:
                    trailer = _read_bounded_sync_line(rfile)
                    if not trailer:
                        raise ValueError("unexpected EOF in chunk trailers")
                    if not trailer.endswith(b"\r\n"):
                        raise ValueError("missing CRLF in chunk trailers")
                    if trailer == b"\r\n":
                        return
                    trailers += 1
                    if trailers > MAX_SYNC_TRAILERS:
                        raise ValueError("too many chunk trailers")
            total += chunk_size
            if max_bytes is not None and total > max_bytes:
                raise PayloadTooLargeError("payload too large")
            remaining = chunk_size
            while remaining > 0:
                to_read = min(stream_chunk, remaining)
                buf = rfile.read(to_read)  # type: ignore[attr-defined]
                if not buf:
                    raise ValueError("unexpected EOF inside chunk")
                yield buf
                remaining -= len(buf)
            crlf = rfile.read(2)  # type: ignore[attr-defined]
            if crlf != b"\r\n":
                raise ValueError("missing CRLF after chunk")

    if has_cl:
        if len(cl_vals) > 1:
            raise ValueError("multiple Content-Length headers")
        raw_cl = cl_vals[0].strip()
        if not DIGITS_RE.match(raw_cl):
            raise ValueError("invalid Content-Length")
        length = int(raw_cl)
        if max_bytes is not None and length > max_bytes:
            raise PayloadTooLargeError("payload too large")
        remaining = length
        while remaining > 0:
            to_read = min(stream_chunk, remaining)
            buf = rfile.read(to_read)  # type: ignore[attr-defined]
            if not buf:
                raise ValueError("unexpected EOF inside request body")
            yield buf
            remaining -= len(buf)
        return

    if require_length:
        raise ValueError("Content-Length required")


def read_sync_http_body(
    rfile: object,
    headers: object,
    *,
    max_bytes: int,
    require_length: bool = False,
) -> bytes:
    return b"".join(iter_sync_http_body(rfile, headers, max_bytes=max_bytes, require_length=require_length))


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128

    def server_bind(self) -> None:
        # Skip HTTPServer's socket.getfqdn() reverse-DNS lookup (can hang on macOS/offline hosts).
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = str(host)
        self.server_port = int(port)


def install_signal_pipe_shutdown(on_signal: Callable[[int], None]) -> Callable[[], None]:
    """Use signal.set_wakeup_fd + a pipe watcher thread for async-signal-safe server shutdown."""
    wake_r, wake_w = os.pipe()
    os.set_blocking(wake_r, False)
    os.set_blocking(wake_w, False)
    closed = threading.Event()
    prev_wakeup = signal.set_wakeup_fd(wake_w, warn_on_full_buffer=False)

    def _noop_handler(_signum: int, _frame: object) -> None:
        return None

    signal.signal(signal.SIGTERM, _noop_handler)
    signal.signal(signal.SIGINT, _noop_handler)

    def _watcher() -> None:
        while not closed.is_set():
            try:
                readable, _, _ = select.select([wake_r], [], [], 0.25)
            except (OSError, ValueError):
                break
            if not readable:
                continue
            try:
                data = os.read(wake_r, 64)
            except BlockingIOError:
                continue
            except OSError:
                break
            if not data:
                break
            on_signal(int(data[0]))
            break

    t = threading.Thread(target=_watcher, name="signal-shutdown", daemon=True)
    t.start()

    def stop() -> None:
        if closed.is_set():
            return
        closed.set()
        try:
            signal.set_wakeup_fd(prev_wakeup if prev_wakeup >= 0 else -1)
        except Exception:
            pass
        for fd in (wake_w, wake_r):
            try:
                os.close(fd)
            except OSError:
                pass

    return stop


# ---------------------------------------------------------------- Async HTTP/1.1 Helpers


async def read_async_http_head(
    reader: asyncio.StreamReader,
    *,
    limit: int = ASYNC_HEAD_LIMIT,
    timeout: float | None = 30.0,
) -> bytes:
    try:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=timeout)
    except asyncio.IncompleteReadError as e:
        if e.partial:
            raise ValueError("connection closed inside HTTP head") from e
        return b""
    except asyncio.LimitOverrunError as e:
        raise ValueError("HTTP head too long") from e
    if len(head) > limit:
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


def validate_http_request(
    first: str,
    headers: list[tuple[str, str]],
    *,
    allow_connect: bool = False,
) -> tuple[str, str, str]:
    """Validate RFC 9112 HTTP/1.x request-line & framing headers to block request smuggling."""
    parts = first.split(" ")
    if len(parts) != 3:
        raise ValueError("malformed request line")
    method, target, version = parts
    if not TOKEN_RE.match(method) or not target or version not in ("HTTP/1.1", "HTTP/1.0"):
        raise ValueError("malformed request line")
    if any(ord(c) <= 0x20 or ord(c) == 0x7F for c in target):
        raise ValueError("invalid character in request target")
    if method == "CONNECT" and not allow_connect:
        raise ValueError("CONNECT not permitted")

    hosts = get_headers(headers, "Host")
    if version == "HTTP/1.1" and len(hosts) != 1:
        raise ValueError("HTTP/1.1 requires exactly one Host header")
    if len(hosts) > 1:
        raise ValueError("duplicate Host header")

    has_te = _parse_transfer_encoding(get_headers(headers, "Transfer-Encoding"))
    cls = [v.strip() for v in get_headers(headers, "Content-Length")]
    if has_te and cls:
        raise ValueError("conflicting Transfer-Encoding and Content-Length")
    if len(cls) > 1:
        raise ValueError("multiple Content-Length headers")
    if cls and not DIGITS_RE.match(cls[0]):
        raise ValueError("invalid Content-Length header")
    return method, target, version


async def _read_async_line(
    reader: asyncio.StreamReader,
    *,
    limit: int = MAX_SYNC_LINE_BYTES,
    timeout: float | None = 30.0,
) -> bytes:
    line = await asyncio.wait_for(reader.readline(), timeout=timeout)
    if len(line) > limit:
        raise ValueError("chunk header line too long")
    return line


async def read_async_body_bytes(
    reader: asyncio.StreamReader,
    headers: list[tuple[str, str]],
    max_bytes: int,
    *,
    timeout: float | None = 60.0,
) -> bytes:
    has_te = _parse_transfer_encoding(get_headers(headers, "Transfer-Encoding"))
    cls = [v.strip() for v in get_headers(headers, "Content-Length")]
    if has_te and cls:
        raise ValueError("conflicting Transfer-Encoding and Content-Length")
    if has_te:
        chunks: list[bytes] = []
        total = 0
        while True:
            line = await _read_async_line(reader, timeout=timeout)
            if not line:
                raise ValueError("unexpected EOF in chunked body")
            if not line.endswith(b"\r\n"):
                raise ValueError("missing CRLF on chunk size line")
            size_tok = line.split(b";", 1)[0].strip()
            if not HEX_CHUNK_RE.match(size_tok):
                raise ValueError("invalid chunk size")
            size = int(size_tok, 16)
            if size == 0:
                trailers = 0
                while True:
                    trailer = await _read_async_line(reader, timeout=timeout)
                    if not trailer:
                        raise ValueError("unexpected EOF in chunk trailers")
                    if not trailer.endswith(b"\r\n"):
                        raise ValueError("missing CRLF in chunk trailers")
                    if trailer == b"\r\n":
                        return b"".join(chunks)
                    trailers += 1
                    if trailers > MAX_SYNC_TRAILERS:
                        raise ValueError("too many chunk trailers")
            total += size
            if total > max_bytes:
                raise PayloadTooLargeError("request body too large")
            data = await asyncio.wait_for(reader.readexactly(size), timeout=timeout)
            chunks.append(data)
            crlf = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
            if crlf != b"\r\n":
                raise ValueError("missing CRLF after chunk")
    if not cls:
        return b""
    if len(cls) > 1 or not DIGITS_RE.match(cls[0]):
        raise ValueError("invalid Content-Length")
    length = int(cls[0])
    if length > max_bytes:
        raise PayloadTooLargeError("request body too large")
    if length == 0:
        return b""
    return await asyncio.wait_for(reader.readexactly(length), timeout=timeout)


async def copy_async_exactly(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    count: int,
    *,
    timeout: float | None = 120.0,
) -> None:
    while count > 0:
        data = await asyncio.wait_for(reader.read(min(ASYNC_CHUNK, count)), timeout=timeout)
        if not data:
            raise ValueError("unexpected EOF inside body")
        writer.write(data)
        await writer.drain()
        count -= len(data)


async def copy_async_chunked(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    *,
    timeout: float | None = 120.0,
) -> None:
    """Stream chunked HTTP body with strict chunk parsing and immediate flush."""
    while True:
        line = await _read_async_line(reader, timeout=timeout)
        if not line:
            raise ValueError("unexpected EOF inside chunked body")
        if not line.endswith(b"\r\n"):
            raise ValueError("missing CRLF on chunk size line")
        size_tok = line.split(b";", 1)[0].strip()
        if not HEX_CHUNK_RE.match(size_tok):
            raise ValueError("invalid chunk size")
        size = int(size_tok, 16)
        writer.write(line)
        if size == 0:
            trailers = 0
            while True:
                trailer = await _read_async_line(reader, timeout=timeout)
                if not trailer:
                    raise ValueError("unexpected EOF in chunk trailers")
                if not trailer.endswith(b"\r\n"):
                    raise ValueError("missing CRLF in chunk trailers")
                writer.write(trailer)
                if trailer == b"\r\n":
                    break
                trailers += 1
                if trailers > MAX_SYNC_TRAILERS:
                    raise ValueError("too many chunk trailers")
            await writer.drain()
            return
        remaining = size
        while remaining > 0:
            data = await asyncio.wait_for(reader.read(min(ASYNC_CHUNK, remaining)), timeout=timeout)
            if not data:
                raise ValueError("unexpected EOF inside chunk payload")
            writer.write(data)
            await writer.drain()
            remaining -= len(data)
        crlf = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
        if crlf != b"\r\n":
            raise ValueError("missing CRLF after chunk")
        writer.write(crlf)
        await writer.drain()


async def pump_raw(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            data = await reader.read(ASYNC_CHUNK)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (ConnectionError, ssl.SSLError, OSError, asyncio.CancelledError):
        pass
    finally:
        try:
            if writer.can_write_eof():
                writer.write_eof()
        except Exception:
            pass


def close_async_writer(writer: asyncio.StreamWriter | None) -> None:
    if writer is not None:
        try:
            writer.close()
        except Exception:
            pass


async def send_simple_response(
    writer: asyncio.StreamWriter,
    status: int,
    reason: str,
    body: bytes,
    content_type: str = "text/plain; charset=utf-8",
    close: bool = True,
) -> None:
    conn_hdr = "close" if close else "keep-alive"
    head = (
        f"HTTP/1.1 {status} {reason}\r\n"
        f"Content-Type: {content_type}\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: {conn_hdr}\r\n\r\n"
    ).encode("latin-1")
    writer.write(head + body)
    await writer.drain()


async def send_json_response(
    writer: asyncio.StreamWriter,
    status: int,
    reason: str,
    obj: object,
    close: bool = False,
) -> None:
    body = json.dumps(obj).encode("utf-8")
    await send_simple_response(writer, status, reason, body, content_type="application/json", close=close)


def _connection_nominated_headers(headers: list[tuple[str, str]]) -> set[str]:
    nominated: set[str] = set()
    for val in get_headers(headers, "Connection"):
        for item in val.split(","):
            tok = item.strip().lower()
            if tok and tok not in ("keep-alive", "close"):
                nominated.add(tok)
    return nominated


async def forward_http_response(
    method: str,
    up_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
    *,
    strip_headers: set[str] | frozenset[str] = frozenset(),
    head_timeout: float | None = 30.0,
    body_timeout: float | None = 120.0,
) -> tuple[bool, bool]:
    """Stream upstream HTTP response to client. Returns (keep_alive, headers_sent)."""
    while True:
        resp_head = await read_async_http_head(up_reader, timeout=head_timeout)
        if not resp_head:
            return False, False
        status_line, resp_headers = parse_http_head(resp_head)
        parts = status_line.split(" ", 2)
        status_code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 502
        if status_code == 100:
            continue
        break

    has_te = _parse_transfer_encoding(get_headers(resp_headers, "Transfer-Encoding"))
    cl_vals = [v.strip() for v in get_headers(resp_headers, "Content-Length")]
    if has_te and cl_vals:
        raise ValueError("upstream sent both Transfer-Encoding and Content-Length")
    if len(cl_vals) > 1 or (cl_vals and not DIGITS_RE.match(cl_vals[0])):
        raise ValueError("upstream sent invalid Content-Length")

    conn_hdr = ",".join(get_headers(resp_headers, "Connection")).lower()
    no_body = method.upper() == "HEAD" or (100 <= status_code < 200) or status_code in (204, 304)
    drop_headers = HOP_BY_HOP_HEADERS | _connection_nominated_headers(resp_headers) | {h.lower() for h in strip_headers}

    out_headers: list[tuple[str, str]] = []
    for k, v in resp_headers:
        kl = k.lower()
        if kl == "transfer-encoding" and not no_body and has_te:
            out_headers.append((k, "chunked"))
            continue
        if kl in drop_headers:
            continue
        out_headers.append((k, v))

    is_chunked = (not no_body) and has_te
    cl_len = int(cl_vals[0]) if cl_vals else None
    keep_alive = "close" not in conn_hdr
    if not no_body and not is_chunked and cl_len is None:
        keep_alive = False
        out_headers.append(("Connection", "close"))
    elif not keep_alive:
        out_headers.append(("Connection", "close"))

    raw_resp_head = "\r\n".join([status_line, *(f"{k}: {v}" for k, v in out_headers), "", ""]).encode("latin-1")
    client_writer.write(raw_resp_head)
    await client_writer.drain()

    if no_body:
        return keep_alive, True
    if is_chunked:
        await copy_async_chunked(up_reader, client_writer, timeout=body_timeout)
        return keep_alive, True
    if cl_len is not None:
        await copy_async_exactly(up_reader, client_writer, cl_len, timeout=body_timeout)
        return keep_alive, True
    while True:
        data = await asyncio.wait_for(up_reader.read(ASYNC_CHUNK), timeout=body_timeout)
        if not data:
            break
        client_writer.write(data)
        await client_writer.drain()
    return False, True
