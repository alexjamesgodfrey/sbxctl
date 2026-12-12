#!/usr/bin/env python3
"""Shared stdlib helpers for Nitro snapshot-daemon."""
from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import suppress
import ctypes
import ctypes.util
from http.server import ThreadingHTTPServer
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
import threading
import time
import urllib.parse
import uuid

CHECKPOINT_MAGIC_V2 = b"SBXCHK2\x00"
_GCM_NONCE_LEN, _GCM_TAG_LEN = 12, 16
_EVP_CTRL_GCM_SET_IVLEN, _EVP_CTRL_GCM_GET_TAG, _EVP_CTRL_GCM_SET_TAG = 0x9, 0x10, 0x11
DEFAULT_HMAC_WINDOW_SECONDS = 60.0
DEFAULT_STREAM_CHUNK = 262_144
MAX_SYNC_LINE_BYTES = 8192
MAX_SYNC_TRAILERS = 64

HEX_CHUNK_RE = re.compile(rb"^[0-9a-fA-F]+\Z")
DIGITS_RE = re.compile(r"^[0-9]+\Z")


def close_quiet(*objs: object) -> None:
    for obj in objs:
        if obj is not None:
            with suppress(Exception):
                obj.close()  # type: ignore[attr-defined]


def read_text_opt(path: str, default: str = "") -> str:
    try:
        with open(path, encoding="utf-8") as f:
            return f.read().strip() or default
    except OSError:
        return default


def open_http_conn(scheme: str, host: str, port: int, timeout: float, *, ssl_context: ssl.SSLContext | None = None) -> http.client.HTTPConnection:
    if scheme == "https":
        if ssl_context is None and (ca_file := os.environ.get("AWS_CA_BUNDLE", "").strip()):
            ssl_context = ssl.create_default_context(cafile=ca_file)
        return http.client.HTTPSConnection(host, port, timeout=timeout, context=ssl_context)
    return http.client.HTTPConnection(host, port, timeout=timeout)


def log_with(tag: str, *parts: object) -> None:
    print(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), f"[{tag}]", *parts, flush=True)


def make_logger(tag: str) -> Callable[..., None]:
    return lambda *parts: log_with(tag, *parts)


def normalize_ip(raw: str | None) -> str:
    s = (raw or "").strip()
    if not s:
        return ""
    try:
        ip = ipaddress.ip_address(s)
        return str(ip.ipv4_mapped) if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None else str(ip)
    except ValueError:
        return s


def load_text(cfg: dict, val_field: str, file_field: str) -> str | None:
    raw = cfg.get(val_field)
    if isinstance(raw, str) and raw.strip():
        return raw.strip()
    path = cfg.get(file_field)
    return (read_text_opt(path.strip()) or None) if isinstance(path, str) and path.strip() else None


def load_secret_key(cfg: dict, key_field: str, file_field: str) -> bytes | None:
    text = load_text(cfg, key_field, file_field)
    return text.encode("utf-8") if text else None


def precheck_admin_headers(
    ts_header: str | None, sig_header: str | None, *, window_s: float = DEFAULT_HMAC_WINDOW_SECONDS, now: float | None = None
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
    if abs((time.time() if now is None else now) - ts_val) > window_s:
        return False, "timestamp outside allowed window"
    return True, ""


def verify_admin_hmac(
    key: bytes, method: str, path_with_query: str, raw_body: bytes, ts_header: str | None, sig_header: str | None, now: float | None = None, *, window_s: float = DEFAULT_HMAC_WINDOW_SECONDS
) -> tuple[bool, str]:
    ok, err = precheck_admin_headers(ts_header, sig_header, window_s=window_s, now=now)
    if not ok:
        return False, err
    assert ts_header is not None and sig_header is not None
    canonical = f"{method.upper()}\n{path_with_query}\n{ts_header.strip()}\n{hashlib.sha256(raw_body).hexdigest()}".encode("utf-8")
    expected = hmac.new(key, canonical, hashlib.sha256).hexdigest()
    return (True, "") if hmac.compare_digest(sig_header.strip().lower(), expected) else (False, "invalid signature")


def _load_libcrypto_gcm():
    cands = [
        "/opt/homebrew/opt/openssl@3/lib/libcrypto.dylib", "/opt/homebrew/lib/libcrypto.dylib", "/usr/local/opt/openssl@3/lib/libcrypto.dylib",
        ctypes.util.find_library("crypto") or "", "libcrypto.so.3", "libcrypto.so.1.1", "libcrypto.dylib",
    ]
    vp, ci, cp, ip = ctypes.c_void_p, ctypes.c_int, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int)
    sigs = {
        "EVP_CIPHER_CTX_new": ([], vp), "EVP_CIPHER_CTX_free": ([vp], None), "EVP_aes_256_gcm": ([], vp), "EVP_CIPHER_CTX_ctrl": ([vp, ci, ci, vp], ci),
        "EVP_EncryptInit_ex": ([vp, vp, vp, cp, cp], ci), "EVP_EncryptUpdate": ([vp, vp, ip, cp, ci], ci), "EVP_EncryptFinal_ex": ([vp, vp, ip], ci),
        "EVP_DecryptInit_ex": ([vp, vp, vp, cp, cp], ci), "EVP_DecryptUpdate": ([vp, vp, ip, cp, ci], ci), "EVP_DecryptFinal_ex": ([vp, vp, ip], ci),
    }
    for cand in dict.fromkeys(c for c in cands if c):
        with suppress(OSError):
            lib = ctypes.CDLL(cand)
            if not all(hasattr(lib, sym) for sym in sigs):
                continue
            for sym, (argtypes, restype) in sigs.items():
                fn = getattr(lib, sym)
                fn.argtypes, fn.restype = argtypes, restype
            cipher = lib.EVP_aes_256_gcm()
            if cipher:
                return lib, cipher
    return None, None


_LIBCRYPTO, _AES_256_GCM = _load_libcrypto_gcm()
_HAS_LIBCRYPTO_GCM = _LIBCRYPTO is not None and _AES_256_GCM is not None


def _derive_checkpoint_gcm_key(master_key: bytes) -> bytes:
    return hmac.new(master_key, b"sbx-checkpoint-gcm-v2", hashlib.sha256).digest()


def _gcm_crypt(encrypt: bool, key: bytes, nonce: bytes, aad: bytes, data: bytes, tag: bytes = b"") -> tuple[bytes, bytes]:
    assert _LIBCRYPTO is not None and _AES_256_GCM is not None
    op = "Encrypt" if encrypt else "Decrypt"
    init_fn, upd_fn, fin_fn = (
        (_LIBCRYPTO.EVP_EncryptInit_ex, _LIBCRYPTO.EVP_EncryptUpdate, _LIBCRYPTO.EVP_EncryptFinal_ex)
        if encrypt
        else (_LIBCRYPTO.EVP_DecryptInit_ex, _LIBCRYPTO.EVP_DecryptUpdate, _LIBCRYPTO.EVP_DecryptFinal_ex)
    )
    ctx = _LIBCRYPTO.EVP_CIPHER_CTX_new()
    if not ctx:
        raise RuntimeError("EVP_CIPHER_CTX_new failed")

    def chk(rc: int, msg: str, exc: type[Exception] = RuntimeError) -> None:
        if rc != 1:
            raise exc(msg)

    try:
        out_len = ctypes.c_int(0)
        chk(init_fn(ctx, _AES_256_GCM, None, None, None), f"EVP_{op}Init_ex cipher failed")
        chk(_LIBCRYPTO.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_GCM_SET_IVLEN, _GCM_NONCE_LEN, None), "EVP_CIPHER_CTX_ctrl ivlen failed")
        chk(init_fn(ctx, None, None, ctypes.create_string_buffer(key, len(key)), ctypes.create_string_buffer(nonce, len(nonce))), f"EVP_{op}Init_ex key/iv failed")
        chk(upd_fn(ctx, None, ctypes.byref(out_len), ctypes.create_string_buffer(aad, len(aad)), len(aad)), f"EVP_{op}Update aad failed")
        out_buf = ctypes.create_string_buffer(len(data) + 16)
        n1 = 0
        if data:
            chk(upd_fn(ctx, out_buf, ctypes.byref(out_len), ctypes.create_string_buffer(data, len(data)), len(data)), f"EVP_{op}Update data failed")
            n1 = out_len.value
        if not encrypt:
            chk(_LIBCRYPTO.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_GCM_SET_TAG, _GCM_TAG_LEN, ctypes.create_string_buffer(tag, _GCM_TAG_LEN)), "EVP_CIPHER_CTX_ctrl set tag failed", ValueError)
        tail_ptr = ctypes.c_void_p((ctypes.cast(out_buf, ctypes.c_void_p).value or 0) + n1)
        chk(fin_fn(ctx, tail_ptr, ctypes.byref(out_len)), "checkpoint authentication failed" if not encrypt else "EVP_EncryptFinal_ex failed", RuntimeError if encrypt else ValueError)
        result = out_buf.raw[: n1 + out_len.value]
        if encrypt:
            tag_buf = ctypes.create_string_buffer(_GCM_TAG_LEN)
            chk(_LIBCRYPTO.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_GCM_GET_TAG, _GCM_TAG_LEN, tag_buf), "EVP_CIPHER_CTX_ctrl get tag failed")
            return result, tag_buf.raw
        return result, b""
    finally:
        _LIBCRYPTO.EVP_CIPHER_CTX_free(ctx)


def encrypt_checkpoint(master_key: bytes, plaintext: bytes) -> bytes:
    if not _HAS_LIBCRYPTO_GCM:
        raise RuntimeError("libcrypto AES-256-GCM unavailable")
    nonce = os.urandom(_GCM_NONCE_LEN)
    ct, tag = _gcm_crypt(True, _derive_checkpoint_gcm_key(master_key), nonce, CHECKPOINT_MAGIC_V2 + nonce, plaintext)
    return CHECKPOINT_MAGIC_V2 + nonce + tag + ct


def decrypt_checkpoint(master_key: bytes, blob: bytes) -> bytes:
    if not _HAS_LIBCRYPTO_GCM:
        raise ValueError("libcrypto AES-256-GCM unavailable")
    hdr_len = len(CHECKPOINT_MAGIC_V2) + _GCM_NONCE_LEN + _GCM_TAG_LEN
    if len(blob) < hdr_len or blob[: len(CHECKPOINT_MAGIC_V2)] != CHECKPOINT_MAGIC_V2:
        raise ValueError("invalid checkpoint v2 format")
    nonce_off = len(CHECKPOINT_MAGIC_V2)
    nonce = blob[nonce_off : nonce_off + _GCM_NONCE_LEN]
    return _gcm_crypt(False, _derive_checkpoint_gcm_key(master_key), nonce, CHECKPOINT_MAGIC_V2 + nonce, blob[hdr_len:], blob[nonce_off + _GCM_NONCE_LEN : hdr_len])[0]


def checkpoint_shard_dir(state_file: str) -> str:
    return f"{state_file}.d"


def checkpoint_item_path(state_file: str, kind: str, item_id: str) -> str:
    sub = "sessions" if kind == "session" else "pending"
    return os.path.join(checkpoint_shard_dir(state_file), sub, f"{hashlib.sha256(item_id.encode('utf-8')).hexdigest()}.enc")


def unlink_checkpoint_quiet(path: str) -> None:
    if path:
        with suppress(OSError):
            os.unlink(path)


def _unlink_matching(dir_path: str, prefix: str = "") -> None:
    if not dir_path or not os.path.isdir(dir_path):
        return
    with suppress(OSError):
        for name in os.listdir(dir_path):
            if name.endswith(".tmp") and (not prefix or name.startswith(prefix)):
                unlink_checkpoint_quiet(os.path.join(dir_path, name))


def cleanup_stale_tmps_in_dir(dir_path: str) -> None:
    _unlink_matching(dir_path)


def cleanup_stale_checkpoint_tmps(path: str) -> None:
    if path:
        _unlink_matching(os.path.dirname(path) or ".", os.path.basename(path) + ".")


def write_checkpoint_atomic(path: str, master_key: bytes, payload: dict, *, fsync: bool = True) -> None:
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, mode=0o700, exist_ok=True)
    enc = encrypt_checkpoint(master_key, json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    tmp = f"{path}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
    fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            fd = -1
            f.write(enc)
            f.flush()
            if fsync:
                os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except Exception:
        if fd >= 0:
            with suppress(OSError):
                os.close(fd)
        unlink_checkpoint_quiet(tmp)
        raise


def read_checkpoint(path: str, master_key: bytes, *, log_fn: Callable[..., None] | None = None) -> dict | None:
    if not path or not os.path.exists(path):
        return None
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)), "rb") as f:
            blob = f.read()
        obj = json.loads(decrypt_checkpoint(master_key, blob).decode("utf-8"))
        return obj if isinstance(obj, dict) else None
    except Exception as e:
        if log_fn is not None:
            log_fn("checkpoint load ignored:", e)
        return None


def _watch_host_and_node(cfg: dict) -> tuple[dict, str, str]:
    watch_cfg = cfg.get("k8s_watch") if isinstance(cfg.get("k8s_watch"), dict) else {}
    return watch_cfg, str(watch_cfg.get("host") or os.environ.get("KUBERNETES_SERVICE_HOST") or "").strip(), str(watch_cfg.get("node_name") or os.environ.get("NODE_NAME") or "").strip()


def is_k8s_pod_watch_enabled(cfg: dict) -> bool:
    _, host, node_name = _watch_host_and_node(cfg)
    return bool(host and node_name)


def should_evict_session_for_pod_event(sess_name: str, sess_uid: str, sess_ip: str, event_type: str, pod_name: str, pod_uid: str, norm_ip: str, phase: str) -> bool:
    """Shared pod-watch eviction predicate handling missing podUid, IP reuse, and delayed DELETED."""
    matches_name, matches_ip = bool(pod_name and sess_name == pod_name), bool(norm_ip and sess_ip == norm_ip)
    if not (matches_name or matches_ip):
        return False
    if event_type == "DELETED" or phase in ("Succeeded", "Failed"):
        return pod_uid == sess_uid if (pod_uid and sess_uid) else (matches_name if (pod_name and sess_name) else True)
    return bool(
        (pod_uid and sess_uid and pod_uid != sess_uid)
        or (matches_ip and pod_name and sess_name and pod_name != sess_name)
        or (matches_ip and pod_uid and not sess_uid and not matches_name)
        or (matches_name and norm_ip and sess_ip and norm_ip != sess_ip)
    )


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
    watch_cfg, host, node_name = _watch_host_and_node(cfg)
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

    def _make_conn(timeout: float) -> http.client.HTTPConnection:
        ctx = ssl.create_default_context(cafile=ca_file) if scheme == "https" else None
        return open_http_conn(scheme, host, port, timeout, ssl_context=ctx)

    def _dispatch_pod(ev_type: str, pod: dict, live_pods: list[tuple[str, str, str]] | None = None) -> None:
        if on_pod_event is not None:
            on_pod_event(ev_type, pod)
        if evict_sessions:
            meta, st = pod.get("metadata") or {}, pod.get("status") or {}
            args = (str(meta.get("name") or ""), str(meta.get("uid") or ""), str(st.get("podIP") or ""), str(st.get("phase") or ""))
            state.evict_for_pod_event(ev_type if live_pods is None else "MODIFIED", *args)  # type: ignore[attr-defined]
            if live_pods is not None and args[3] not in ("Succeeded", "Failed"):
                live_pods.append(args[:3])

    def worker() -> None:
        ns = namespace or read_text_opt(ns_file, "default")
        field_sel = urllib.parse.quote(f"spec.nodeName={node_name}", safe="")
        label_q = f"&labelSelector={urllib.parse.quote(label_selector, safe='')}" if label_selector else ""
        backoff, rv, need_list = 0.5, "", True
        while not stop_event.is_set():
            conn: http.client.HTTPConnection | None = None
            try:
                tok = str(watch_cfg["token"]) if watch_cfg.get("token") else read_text_opt(token_file)
                headers = {"Accept": "application/json", **({"Authorization": f"Bearer {tok}"} if tok else {})}
                if need_list or not rv:
                    list_started = time.monotonic()
                    conn = _make_conn(15.0)
                    conn.request("GET", f"/api/v1/namespaces/{ns}/pods?fieldSelector={field_sel}{label_q}", headers=headers)
                    resp = conn.getresponse()
                    body = resp.read()
                    close_quiet(conn)
                    conn = None
                    if resp.status != 200:
                        raise RuntimeError(f"k8s pod list HTTP {resp.status}")
                    listed = json.loads(body.decode("utf-8"))
                    rv = str((listed.get("metadata") or {}).get("resourceVersion") or "")
                    items = [p for p in (listed.get("items") or []) if isinstance(p, dict)]
                    live_pods: list[tuple[str, str, str]] = []
                    for pod in items:
                        _dispatch_pod("ADDED", pod, live_pods)
                    if on_pod_list is not None:
                        on_pod_list(items)
                    if evict_sessions and callable(reconcile := getattr(state, "reconcile_live_pods", None)):
                        reconcile(live_pods, list_started)
                    need_list = False

                watch_path = f"/api/v1/namespaces/{ns}/pods?watch=true&fieldSelector={field_sel}{label_q}&allowWatchBookmarks=true&timeoutSeconds=240" + (f"&resourceVersion={urllib.parse.quote(rv, safe='')}" if rv else "")
                conn = _make_conn(300.0)
                conn.request("GET", watch_path, headers=headers)
                wresp = conn.getresponse()
                if wresp.status != 200:
                    wresp.read()
                    if wresp.status == 410:
                        rv, need_list = "", True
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
                    ev_type, obj = str(ev.get("type") or ""), ev.get("object")
                    if ev_type == "BOOKMARK":
                        backoff = 0.5
                        if isinstance(obj, dict) and (new_rv := str((obj.get("metadata") or {}).get("resourceVersion") or "")):
                            rv = new_rv
                    elif ev_type == "ERROR":
                        if isinstance(obj, dict) and obj.get("code") == 410:
                            _log("k8s pod-watch resourceVersion expired (410), re-listing")
                            backoff, rv, need_list = 0.5, "", True
                            break
                        _log("k8s pod-watch error event:", obj)
                        need_list = True
                        stop_event.wait(backoff)
                        backoff = min(backoff * 2.0, 10.0)
                        break
                    else:
                        backoff = 0.5
                        if not isinstance(obj, dict):
                            continue
                        if new_rv := str((obj.get("metadata") or {}).get("resourceVersion") or ""):
                            rv = new_rv
                        _dispatch_pod(ev_type, obj)
            except Exception as e:
                need_list = True
                if not stop_event.is_set():
                    _log("k8s pod-watch error (retrying):", e)
                    stop_event.wait(backoff)
                    backoff = min(backoff * 2.0, 10.0)
            finally:
                close_quiet(conn)

    t = threading.Thread(target=worker, name="k8s-pod-watch", daemon=True)
    t.start()
    _log("started node-scoped k8s pod watch for node", node_name)
    return t


class PayloadTooLargeError(ValueError):
    """Raised when an HTTP request body exceeds the configured byte limit."""


def _header_values(headers: object, name: str) -> list[str]:
    if callable(get_all := getattr(headers, "get_all", None)):
        return [str(v) for v in (get_all(name) or [])]
    if hasattr(headers, "get"):
        val = headers.get(name)  # type: ignore[attr-defined]
        return [str(val)] if val is not None else []
    return []


def _stream_exact(rfile: object, remaining: int, stream_chunk: int, eof_msg: str) -> Iterator[bytes]:
    while remaining > 0:
        buf = rfile.read(min(stream_chunk, remaining))  # type: ignore[attr-defined]
        if not buf:
            raise ValueError(eof_msg)
        yield buf
        remaining -= len(buf)


def iter_sync_http_body(rfile: object, headers: object, *, max_bytes: int | None = None, require_length: bool = False, stream_chunk: int = DEFAULT_STREAM_CHUNK) -> Iterator[bytes]:
    """Stream a sync BaseHTTPRequestHandler body safely without negative/unbounded reads."""
    def read_line() -> bytes:
        line = rfile.readline(MAX_SYNC_LINE_BYTES + 1)  # type: ignore[attr-defined]
        if len(line) > MAX_SYNC_LINE_BYTES and not line.endswith(b"\n"):
            raise ValueError("HTTP chunk line exceeds max length")
        return line

    te_vals, cl_vals = _header_values(headers, "Transfer-Encoding"), _header_values(headers, "Content-Length")
    if len(te_vals) > 1:
        raise ValueError("multiple Transfer-Encoding headers")
    has_te = False
    if te_vals:
        te = te_vals[0].strip().lower()
        if not te:
            raise ValueError("empty Transfer-Encoding header")
        if te != "chunked":
            raise ValueError("unsupported Transfer-Encoding")
        has_te = True
    if has_te and cl_vals:
        raise ValueError("conflicting Transfer-Encoding and Content-Length")

    if has_te:
        total = 0
        while True:
            line = read_line()
            if not line:
                raise ValueError("unexpected EOF in chunked body")
            if not line.endswith(b"\r\n"):
                raise ValueError("missing CRLF on chunk size line")
            size_tok = line.split(b";", 1)[0].strip()
            if not HEX_CHUNK_RE.match(size_tok):
                raise ValueError("invalid chunk size")
            chunk_size = int(size_tok, 16)
            if chunk_size == 0:
                for _ in range(MAX_SYNC_TRAILERS + 1):
                    trailer = read_line()
                    if not trailer:
                        raise ValueError("unexpected EOF in chunk trailers")
                    if not trailer.endswith(b"\r\n"):
                        raise ValueError("missing CRLF in chunk trailers")
                    if trailer == b"\r\n":
                        return
                raise ValueError("too many chunk trailers")
            total += chunk_size
            if max_bytes is not None and total > max_bytes:
                raise PayloadTooLargeError("payload too large")
            yield from _stream_exact(rfile, chunk_size, stream_chunk, "unexpected EOF inside chunk")
            if rfile.read(2) != b"\r\n":  # type: ignore[attr-defined]
                raise ValueError("missing CRLF after chunk")
    elif cl_vals:
        if len(cl_vals) > 1:
            raise ValueError("multiple Content-Length headers")
        raw_cl = cl_vals[0].strip()
        if not DIGITS_RE.match(raw_cl):
            raise ValueError("invalid Content-Length")
        length = int(raw_cl)
        if max_bytes is not None and length > max_bytes:
            raise PayloadTooLargeError("payload too large")
        yield from _stream_exact(rfile, length, stream_chunk, "unexpected EOF inside request body")
    elif require_length:
        raise ValueError("Content-Length required")


def read_sync_http_body(rfile: object, headers: object, *, max_bytes: int, require_length: bool = False) -> bytes:
    return b"".join(iter_sync_http_body(rfile, headers, max_bytes=max_bytes, require_length=require_length))


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128

    def server_bind(self) -> None:
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name, self.server_port = str(host), int(port)


def install_signal_pipe_shutdown(on_signal: Callable[[int], None]) -> Callable[[], None]:
    """Use signal.set_wakeup_fd + a pipe watcher thread for async-signal-safe server shutdown."""
    wake_r, wake_w = os.pipe()
    os.set_blocking(wake_r, False)
    os.set_blocking(wake_w, False)
    closed = threading.Event()
    prev_wakeup = signal.set_wakeup_fd(wake_w, warn_on_full_buffer=False)
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda _s, _f: None)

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

    threading.Thread(target=_watcher, name="signal-shutdown", daemon=True).start()

    def stop() -> None:
        if closed.is_set():
            return
        closed.set()
        with suppress(Exception):
            signal.set_wakeup_fd(prev_wakeup if prev_wakeup >= 0 else -1)
        for fd in (wake_w, wake_r):
            with suppress(OSError):
                os.close(fd)

    return stop
