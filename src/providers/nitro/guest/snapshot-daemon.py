#!/usr/bin/env python3
"""Multi-tenant Snapshot Proxy DaemonSet for AWS Nitro Sandboxes."""
from __future__ import annotations

from collections import OrderedDict
from collections.abc import Callable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager, suppress
from datetime import datetime, timezone
import hashlib
import hmac
import http.client
from http.server import BaseHTTPRequestHandler
import ipaddress
import json
import os
import re
import select
import shutil
import socket
import sys
import threading
import time
import urllib.parse
import uuid
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape as xml_escape

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

import sbx_daemon_lib as lib

SNAP_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,80}\Z")
POD_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?\Z")
BOOT_ID_RE = re.compile(r"^[a-z0-9_]{1,32}\Z")
ETAG_RE = re.compile(r'^"?[A-Za-z0-9._-]{1,128}"?\Z')
STREAM_CHUNK = 262_144
WRITEBACK_STREAM_CHUNK = 1024 * 1024
DEFAULT_PART_SIZE = 16 * 1024 * 1024
DEFAULT_WRITEBACK_MULTIPART_THRESHOLD = 16 * 1024 * 1024
DEFAULT_WRITEBACK_PART_SIZE = 8 * 1024 * 1024
DEFAULT_RANGE_THRESHOLD = 32 * 1024 * 1024
DEFAULT_RANGE_CHUNK = 16 * 1024 * 1024
DEFAULT_READ_TIMEOUT = 20.0
MAX_PENDING_LOCAL_PER_SESSION = 64
MAX_PRESIGNED_PER_SESSION = 64
MAX_COMMITTED_PER_SESSION = 256
PROXY_UPLOAD_WORKERS = 4
PROXY_UPLOAD_INFLIGHT = 4
PROXY_RESTORE_WORKERS = 4
PROXY_RESTORE_WINDOW = 6
MAX_JSON_BODY = 16 * 1024 * 1024
PRESIGN_TTL_SECONDS = 900
MAX_TTL_SECONDS = 30 * 86_400
DEFAULT_TTL_SECONDS = 86_400
EVICTED_HISTORY_MAX = 4096
EVICTED_HISTORY_TTL = 3600.0
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
POD_IDENTITY_HTTP_HOSTS = frozenset({"169.254.170.23", "169.254.170.2", "fd00:ec2::23"})

log = lib.make_logger("snapshot-daemon")


def aws_encode(value: str, encode_slash: bool = True) -> str:
    return urllib.parse.quote(value, safe="" if encode_slash else "/")


def parse_iso_epoch(raw: str | None) -> float | None:
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00")).timestamp() if raw else None
    except ValueError:
        return None


def _xml_text(root: ET.Element, tag: str) -> str:
    for el in root.iter():
        if (el.tag.endswith(f"}}{tag}") or el.tag == tag) and el.text:
            return el.text.strip()
    return ""


def _parse_int(raw: object, default: int = 0) -> int:
    try:
        return int(raw) if raw is not None else default  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return default


def _int_field(d: dict, camel: str, snake: str) -> int:
    return _parse_int(d.get(camel) if d.get(camel) is not None else d.get(snake), 0)


def _field(d: dict, *keys: str, default: str = "") -> str:
    for k in keys:
        if (v := d.get(k)) is not None and (s := str(v).strip()):
            return s
    return default


def _layer_fmt(entry: dict, dk: str) -> str:
    fmt = entry.get("format")
    return str(fmt).strip() if isinstance(fmt, str) and fmt.strip() else ("rafs" if str(dk).endswith(".rafs") else "tar")


def _rafs_meta(fmt: str, toc_sz: int, *, camel: bool = True) -> dict[str, object]:
    if fmt != "rafs":
        return {}
    toc_k = "tocSizeBytes" if camel else "toc_size_bytes"
    return {"format": "rafs", **({toc_k: toc_sz} if toc_sz > 0 else {})}


def _qp(qs: dict[str, list[str]], key: str, default: str = "") -> str:
    return (qs.get(key) or [default])[0]


def _pos_int(val: object, name: str) -> int | None:
    if val is None:
        return None
    if not isinstance(val, int) or isinstance(val, bool) or val <= 0:
        raise ValueError(f"{name} must be a positive integer")
    return val


def _parse_json_obj(raw: bytes) -> dict:
    if not raw.strip():
        return {}
    parsed = json.loads(raw.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("JSON body must be an object")
    return parsed


# ---------------------------------------------------------------- AWS credentials & S3 client


def _validate_pod_identity_uri(uri: str) -> urllib.parse.SplitResult:
    parsed = urllib.parse.urlsplit(uri)
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise RuntimeError("Pod Identity URI missing host")
    if parsed.scheme == "https":
        return parsed
    if parsed.scheme != "http":
        raise RuntimeError(f"Pod Identity URI scheme not allowed: {parsed.scheme}")
    if host == "localhost" or host in POD_IDENTITY_HTTP_HOSTS:
        return parsed
    try:
        ip = ipaddress.ip_address(host)
    except ValueError as e:
        raise RuntimeError(f"Pod Identity http URI must target loopback or link-local endpoint, got {host}") from e
    if ip.is_loopback or str(ip) in POD_IDENTITY_HTTP_HOSTS:
        return parsed
    raise RuntimeError(f"Pod Identity http URI host not permitted: {host}")


class CredentialProvider:
    """Thread-safe shared AWS credential fetcher supporting EKS Pod Identity, IRSA, and env."""

    def __init__(self, region: str) -> None:
        self.region = region
        self._lock = threading.Lock()
        self._cached: tuple[str, str, str | None, float | None] | None = None
        self._last_fetch: float = 0.0
        self._generation = 0

    def has_source(self) -> bool:
        if os.environ.get("AWS_CONTAINER_CREDENTIALS_FULL_URI", "").strip():
            return True
        if os.environ.get("AWS_WEB_IDENTITY_TOKEN_FILE", "").strip() and os.environ.get("AWS_ROLE_ARN", "").strip():
            return True
        if os.environ.get("AWS_ACCESS_KEY_ID", "").strip() and os.environ.get("AWS_SECRET_ACCESS_KEY", "").strip():
            return True
        return False

    def warm(self, attempts: int = 4) -> tuple[bool, int, str]:
        t0, last_err = time.monotonic(), ""
        for i in range(attempts):
            try:
                self.get(force_refresh=(i > 0))
                return True, int((time.monotonic() - t0) * 1000), ""
            except Exception as e:
                last_err = str(e)
                if i + 1 < attempts:
                    time.sleep(0.2 * (2**i))
        return False, int((time.monotonic() - t0) * 1000), last_err

    def get_versioned(self, *, force_refresh: bool = False, refresh_if_generation: int | None = None, min_ttl: float = 300.0, force_cooldown: float = 60.0) -> tuple[str, str, str | None, int]:
        with self._lock:
            now, mono_now = time.time(), time.monotonic()
            need_refresh = force_refresh and (refresh_if_generation is None or self._generation == refresh_if_generation)
            if self._cached is not None:
                ak, sk, tok, exp = self._cached
                fresh = exp is None or exp - now > min_ttl
                if fresh and (not need_refresh or (force_cooldown > 0.0 and mono_now - self._last_fetch < force_cooldown)):
                    return ak, sk, tok, self._generation
            ak, sk, tok, exp = self._fetch()
            self._cached = (ak, sk, tok, exp)
            self._last_fetch = time.monotonic()
            self._generation += 1
            return ak, sk, tok, self._generation

    def get(self, force_refresh: bool = False, *, min_ttl: float = 300.0, force_cooldown: float = 60.0) -> tuple[str, str, str | None]:
        return self.get_versioned(force_refresh=force_refresh, min_ttl=min_ttl, force_cooldown=force_cooldown)[:3]

    def _fetch(self) -> tuple[str, str, str | None, float | None]:
        if full_uri := os.environ.get("AWS_CONTAINER_CREDENTIALS_FULL_URI", "").strip():
            return self._fetch_pod_identity(full_uri)
        web_token_file, role_arn = os.environ.get("AWS_WEB_IDENTITY_TOKEN_FILE", "").strip(), os.environ.get("AWS_ROLE_ARN", "").strip()
        if web_token_file and role_arn:
            return self._fetch_irsa(web_token_file, role_arn)
        ak, sk = os.environ.get("AWS_ACCESS_KEY_ID", "").strip(), os.environ.get("AWS_SECRET_ACCESS_KEY", "").strip()
        if ak and sk:
            return ak, sk, os.environ.get("AWS_SESSION_TOKEN", "").strip() or None, None
        raise RuntimeError("no AWS credentials found (Pod Identity, IRSA, or env)")

    def _http_fetch(self, scheme: str, host: str, port: int | None, method: str, path: str, *, body: bytes | None = None, headers: dict[str, str] | None = None, label: str) -> bytes:
        conn = lib.open_http_conn(scheme, host, port or (80 if scheme == "http" else 443), 5.0)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            raw = resp.read()
            if resp.status != 200:
                raise RuntimeError(f"{label} returned HTTP {resp.status}: {raw.decode(errors='replace')[:200]}")
            return raw
        finally:
            lib.close_quiet(conn)

    def _fetch_pod_identity(self, uri: str) -> tuple[str, str, str | None, float | None]:
        parsed = _validate_pod_identity_uri(uri)
        token_file = os.environ.get("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE", "").strip()
        auth_token = open(token_file, encoding="utf-8").read().strip() if token_file else os.environ.get("AWS_CONTAINER_AUTHORIZATION_TOKEN", "").strip()
        path = f"{parsed.path or '/'}?{parsed.query}" if parsed.query else (parsed.path or "/")
        data = json.loads(self._http_fetch(parsed.scheme, parsed.hostname or "", parsed.port, "GET", path, headers={"Authorization": auth_token} if auth_token else {}, label="Pod Identity").decode("utf-8"))
        ak, sk = data.get("AccessKeyId", ""), data.get("SecretAccessKey", "")
        if not ak or not sk:
            raise RuntimeError("Pod Identity response missing AccessKeyId/SecretAccessKey")
        return ak, sk, data.get("Token") or None, parse_iso_epoch(data.get("Expiration"))

    def _fetch_irsa(self, token_file: str, role_arn: str) -> tuple[str, str, str | None, float | None]:
        with open(token_file, encoding="utf-8") as f:
            web_token = f.read().strip()
        parsed = urllib.parse.urlsplit(os.environ.get("AWS_STS_ENDPOINT_URL", "").strip() or f"https://sts.{self.region}.amazonaws.com/")
        form = urllib.parse.urlencode({"Action": "AssumeRoleWithWebIdentity", "Version": "2011-06-15", "RoleArn": role_arn, "RoleSessionName": "sbx-snapshot-daemon", "WebIdentityToken": web_token}).encode("utf-8")
        root = ET.fromstring(self._http_fetch(parsed.scheme, parsed.hostname or "", parsed.port, "POST", parsed.path or "/", body=form, headers={"Content-Type": "application/x-www-form-urlencoded"}, label="STS AssumeRoleWithWebIdentity"))
        ak, sk = _xml_text(root, "AccessKeyId"), _xml_text(root, "SecretAccessKey")
        if not ak or not sk:
            raise RuntimeError("STS AssumeRoleWithWebIdentity missing Credentials")
        return ak, sk, _xml_text(root, "SessionToken") or None, parse_iso_epoch(_xml_text(root, "Expiration") or None)


class S3Error(RuntimeError):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


class S3ConflictError(S3Error):
    pass


def _s3_err(status: int, prefix: str, body: bytes = b"", limit: int = 250) -> S3Error:
    return S3Error(status, f"{prefix}: {body.decode(errors='replace')[:limit]}" if body else prefix)


def _is_expired_token(text: str) -> bool:
    return any(t in text for t in ("ExpiredToken", "InvalidToken", "RequestExpired"))


def _set_sock_timeout(conn: http.client.HTTPConnection, timeout: float) -> None:
    if conn.sock is not None:
        with suppress(OSError):
            conn.sock.settimeout(timeout)


def _err_status(err: Exception, *, conflict_attr: bool = True) -> int:
    if isinstance(err, lib.PayloadTooLargeError):
        return 413
    if isinstance(err, LookupError):
        return 411
    if conflict_attr and isinstance(err, S3ConflictError):
        return err.status
    return 400 if isinstance(err, ValueError) else 502


class S3Client:
    """Minimal SigV4 S3 REST client using Python stdlib only, with keep-alive pooling & presigning."""

    def __init__(self, bucket: str, region: str, creds: CredentialProvider, endpoint: str | None = None, unsigned_payload: bool | None = None) -> None:
        self.bucket, self.region, self.creds = bucket, region, creds
        if endpoint:
            parsed = urllib.parse.urlsplit(endpoint.rstrip("/"))
            self.scheme = parsed.scheme or "https"
            self.host_header, self.hostname = parsed.netloc, parsed.hostname or ""
            self.port = parsed.port or (80 if self.scheme == "http" else 443)
            self.base_path, self.path_style = parsed.path.rstrip("/"), True
        else:
            self.scheme = "https"
            self.host_header = self.hostname = f"{bucket}.s3.{region}.amazonaws.com"
            self.port, self.base_path, self.path_style = 443, "", False
        self.unsigned_payload = (self.scheme == "https") if unsigned_payload is None else bool(unsigned_payload)
        self._local = threading.local()

    def _new_conn(self, timeout: float) -> http.client.HTTPConnection:
        return lib.open_http_conn(self.scheme, self.hostname, self.port, timeout)

    def _get_conn(self, timeout: float) -> tuple[http.client.HTTPConnection, bool]:
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            conn.timeout = timeout
            if conn.sock is not None:
                try:
                    conn.sock.settimeout(timeout)
                    return conn, True
                except OSError:
                    self._drop_conn()
            else:
                return conn, True
        conn = self._new_conn(timeout)
        self._local.conn = conn
        return conn, False

    def _drop_conn(self) -> None:
        conn = getattr(self._local, "conn", None)
        self._local.conn = None
        lib.close_quiet(conn)

    def _uri_for(self, key: str) -> str:
        encoded = aws_encode(key.lstrip("/"), encode_slash=False)
        return f"{self.base_path}/{aws_encode(self.bucket)}/{encoded}" if self.path_style else f"/{encoded}"

    @staticmethod
    def _canonical_query(query: list[tuple[str, str]]) -> str:
        return "&".join(f"{k}={v}" for k, v in sorted((aws_encode(k), aws_encode(v)) for k, v in query))

    def _sigv4_compute(
        self, method: str, canonical_uri: str, canonical_query: str, hdr_map: dict[str, str], payload_hash: str, sk: str, amz_date: str, date_stamp: str,
    ) -> tuple[list[tuple[str, str]], str, str, str]:
        sorted_hdrs = sorted(hdr_map.items())
        signed_headers = ";".join(k for k, _ in sorted_hdrs)
        canonical_headers = "".join(f"{k}:{v}\n" for k, v in sorted_hdrs)
        canonical_req = f"{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
        scope = f"{date_stamp}/{self.region}/s3/aws4_request"
        sts = f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{hashlib.sha256(canonical_req.encode('utf-8')).hexdigest()}"
        key = ("AWS4" + sk).encode("utf-8")
        for part in (date_stamp, self.region, "s3", "aws4_request"):
            key = hmac.new(key, part.encode("utf-8"), hashlib.sha256).digest()
        sig = hmac.new(key, sts.encode("utf-8"), hashlib.sha256).hexdigest()
        return sorted_hdrs, signed_headers, scope, sig

    def _signed_headers(self, method: str, canonical_uri: str, query: list[tuple[str, str]], extra_headers: dict[str, str], payload_hash: str, ak: str, sk: str, session_token: str | None) -> dict[str, str]:
        amz_date = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        hdrs: dict[str, str] = {"host": self.host_header, "x-amz-content-sha256": payload_hash, "x-amz-date": amz_date}
        if session_token:
            hdrs["x-amz-security-token"] = session_token
        for k, v in extra_headers.items():
            hdrs[k.lower()] = v.strip()
        sorted_hdrs, signed_str, scope, sig = self._sigv4_compute(method, canonical_uri, self._canonical_query(query), hdrs, payload_hash, sk, amz_date, amz_date[:8])
        out = {k: v for k, v in sorted_hdrs if k != "host"}
        out["Host"] = self.host_header
        out["Authorization"] = f"AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders={signed_str}, Signature={sig}"
        return out

    def presign(self, method: str, key: str, query: list[tuple[str, str]] | None = None, expires: int = PRESIGN_TTL_SECONDS, signed_headers: dict[str, str] | None = None) -> str:
        ak, sk, tok = self.creds.get(min_ttl=max(300.0, float(expires) + 60.0))
        amz_date = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        scope = f"{amz_date[:8]}/{self.region}/s3/aws4_request"
        canonical_uri = self._uri_for(key)
        hdr_map: dict[str, str] = {"host": self.host_header}
        for k, v in (signed_headers or {}).items():
            if kl := k.strip().lower():
                hdr_map[kl] = " ".join(v.strip().split())
        signed_str = ";".join(sorted(hdr_map))
        params = list(query or []) + [
            ("X-Amz-Algorithm", "AWS4-HMAC-SHA256"), ("X-Amz-Credential", f"{ak}/{scope}"),
            ("X-Amz-Date", amz_date), ("X-Amz-Expires", str(int(expires))), ("X-Amz-SignedHeaders", signed_str),
        ]
        if tok:
            params.append(("X-Amz-Security-Token", tok))
        cq = self._canonical_query(params)
        _, _, _, sig = self._sigv4_compute(method, canonical_uri, cq, hdr_map, "UNSIGNED-PAYLOAD", sk, amz_date, amz_date[:8])
        return f"{self.scheme}://{self.host_header}{canonical_uri}?{cq}&X-Amz-Signature={sig}"

    def _release_conn(self, conn: http.client.HTTPConnection, use_pool: bool, will_close: bool) -> None:
        if use_pool and will_close:
            self._drop_conn()
        elif not use_pool:
            lib.close_quiet(conn)

    def _open(
        self, method: str, key: str, query: list[tuple[str, str]] | None = None, body: bytes | bytearray | memoryview = b"",
        extra_headers: dict[str, str] | None = None, timeout: float = 120.0, use_pool: bool = True, unsigned: bool = False, ambiguous_retry: list[bool] | None = None,
        allow_head_403_refresh: bool = True,
    ) -> tuple[http.client.HTTPConnection, http.client.HTTPResponse]:
        q, hdrs = query or [], extra_headers or {}
        payload_hash = "UNSIGNED-PAYLOAD" if (unsigned and len(body) > 0) else (EMPTY_SHA256 if len(body) == 0 else hashlib.sha256(body).hexdigest())
        canonical_uri = self._uri_for(key)
        cq = self._canonical_query(q)
        target = f"{canonical_uri}?{cq}" if cq else canonical_uri
        refreshed, refresh_gen, refresh_cooldown, stale_retried, last_err, attempt = False, None, 0.0, False, None, 0
        while attempt < 3:
            ak, sk, tok, cur_gen = self.creds.get_versioned(force_refresh=refreshed, refresh_if_generation=refresh_gen, force_cooldown=refresh_cooldown)
            signed = self._signed_headers(method, canonical_uri, q, hdrs, payload_hash, ak, sk, tok)
            if len(body) > 0:
                signed["Content-Length"] = str(len(body))
            conn, reused = self._get_conn(timeout) if use_pool else (self._new_conn(timeout), False)
            try:
                conn.request(method, target, body=body if len(body) > 0 else None, headers=signed)
                resp = conn.getresponse()
                if resp.status in (500, 502, 503, 504) and attempt < 2:
                    resp.read()
                    self._release_conn(conn, use_pool, True)
                    time.sleep(0.25 * (2**attempt))
                    attempt += 1
                    continue
                if resp.status == 403 and not refreshed:
                    text = resp.read().decode(errors="replace")
                    self._release_conn(conn, use_pool, resp.will_close)
                    if _is_expired_token(text):
                        refreshed, refresh_gen, refresh_cooldown = True, cur_gen, 0.0
                        continue
                    if method == "HEAD" and not text and allow_head_403_refresh:
                        _, _, _, next_gen = self.creds.get_versioned(force_refresh=True, refresh_if_generation=cur_gen, force_cooldown=60.0)
                        if next_gen != cur_gen:
                            refreshed, refresh_gen, refresh_cooldown = True, cur_gen, 60.0
                            continue
                    raise S3Error(403, f"S3 {method} {key} HTTP 403: {text[:250]}")
                return conn, resp
            except S3Error:
                raise
            except (OSError, http.client.HTTPException) as e:
                self._release_conn(conn, use_pool, True)
                is_stale = isinstance(e, (http.client.RemoteDisconnected, http.client.BadStatusLine, BrokenPipeError, ConnectionResetError))
                if ambiguous_retry is not None and (not is_stale or not reused or len(body) > 0):
                    ambiguous_retry[0] = True
                if is_stale and reused and not stale_retried:
                    stale_retried = True
                    continue
                last_err = e
                if attempt < 2:
                    time.sleep(0.25 * (2**attempt))
                    attempt += 1
                    continue
                raise S3Error(502, f"S3 {method} {key} failed: {e}") from e
        raise S3Error(502, f"S3 {method} {key} failed: {last_err}")

    def _request(
        self, method: str, key: str, query: list[tuple[str, str]] | None = None, body: bytes | bytearray | memoryview = b"",
        extra_headers: dict[str, str] | None = None, timeout: float = 120.0, unsigned: bool = False, ambiguous_retry: list[bool] | None = None,
        allow_head_403_refresh: bool = True,
    ) -> tuple[int, http.client.HTTPMessage, bytes]:
        last_err: Exception | None = None
        for attempt in range(3):
            _, resp = self._open(method, key, query=query, body=body, extra_headers=extra_headers, timeout=timeout, use_pool=True, unsigned=unsigned, ambiguous_retry=ambiguous_retry, allow_head_403_refresh=allow_head_403_refresh)
            try:
                data, status, hdrs = resp.read(), resp.status, resp.headers
                if resp.will_close:
                    self._drop_conn()
                return status, hdrs, data
            except (TimeoutError, OSError, http.client.HTTPException) as e:
                self._drop_conn()
                last_err = e
                if method in ("GET", "HEAD") and attempt < 2:
                    time.sleep(0.2 * (2**attempt))
                    continue
                raise S3Error(502, f"S3 {method} {key} read failed: {e}") from e
        raise S3Error(502, f"S3 {method} {key} read failed: {last_err}")

    def head_object(self, key: str, *, allow_403_refresh: bool = True) -> int | None:
        status, hdrs, _ = self._request("HEAD", key, timeout=15.0, allow_head_403_refresh=allow_403_refresh)
        if status != 200:
            raise _s3_err(status, f"S3 HEAD {key} returned HTTP {status}")
        return _parse_int(hdrs.get("Content-Length") or hdrs.get("content-length"), -1) if (hdrs.get("Content-Length") or hdrs.get("content-length")) is not None else None

    def object_exists(self, key: str) -> bool:
        try:
            self.head_object(key, allow_403_refresh=False)
            return True
        except S3Error as e:
            if e.status in (403, 404):
                return False
            raise

    def get_stream(self, key: str, start_byte: int = 0, read_timeout: float = DEFAULT_READ_TIMEOUT) -> tuple[http.client.HTTPConnection, http.client.HTTPResponse]:
        conn, resp = self._open("GET", key, extra_headers={"Range": f"bytes={start_byte}-"} if start_byte > 0 else None, timeout=read_timeout, use_pool=False)
        if resp.status != (206 if start_byte > 0 else 200):
            body = resp.read()
            lib.close_quiet(conn)
            raise _s3_err(resp.status if resp.status != 200 else 502, f"S3 GET {key} (start={start_byte}) returned HTTP {resp.status}", body)
        _set_sock_timeout(conn, read_timeout)
        return conn, resp

    def get_range(self, key: str, start: int, end: int, read_timeout: float = DEFAULT_READ_TIMEOUT) -> tuple[bytes, int]:
        expected, last_err = end - start + 1, None
        for attempt in range(4):
            conn, resp = self._open("GET", key, extra_headers={"Range": f"bytes={start}-{end}"}, timeout=read_timeout, use_pool=True)
            try:
                if resp.status not in (200, 206):
                    err_body = resp.read()
                    self._release_conn(conn, True, resp.will_close)
                    if resp.status in (500, 502, 503, 504) and attempt < 3:
                        time.sleep(0.2 * (2**attempt))
                        continue
                    raise _s3_err(resp.status, f"S3 GET {key} range {start}-{end} returned HTTP {resp.status}", err_body, limit=200)
                _set_sock_timeout(conn, read_timeout)
                data = resp.read()
                self._release_conn(conn, True, resp.will_close)
                if resp.status == 200 and start == 0 and len(data) >= expected:
                    return data[:expected], attempt
                if len(data) != expected:
                    raise TimeoutError(f"short range read {len(data)} != {expected}")
                return data, attempt
            except S3Error:
                raise
            except (TimeoutError, OSError, http.client.HTTPException) as e:
                self._drop_conn()
                last_err = e
                if attempt < 3:
                    time.sleep(0.2 * (2**attempt))
                    continue
                raise S3Error(502, f"S3 GET {key} range {start}-{end} failed: {e}") from e
        raise S3Error(502, f"S3 GET {key} range {start}-{end} failed: {last_err}")

    def put_object(self, key: str, data: bytes, content_type: str, if_none_match: bool = False) -> None:
        hdrs = {"Content-Type": content_type, **({"If-None-Match": "*"} if if_none_match else {})}
        ambiguous = [False]
        status, _, body = self._request("PUT", key, body=data, extra_headers=hdrs, unsigned=self.unsigned_payload and len(data) >= 4096, ambiguous_retry=ambiguous if if_none_match else None)
        if status in (409, 412):
            if if_none_match and ambiguous[0]:
                with suppress(S3Error):
                    gs, _, gb = self._request("GET", key, timeout=15.0)
                    if gs == 200 and gb == data:
                        return
            raise S3ConflictError(409, f"S3 key already exists: {key}")
        if status not in (200, 201):
            raise _s3_err(status, f"S3 PUT {key} returned HTTP {status}", body)

    def put_object_stream(self, key: str, stream, content_length: int, content_type: str, *, chunk_size: int = WRITEBACK_STREAM_CHUNK, timeout: float = 120.0, if_none_match: bool = False) -> int:
        canonical_uri = self._uri_for(key)
        ak, sk, tok = self.creds.get()
        hdrs = {"Content-Type": content_type, **({"If-None-Match": "*"} if if_none_match else {})}
        signed = self._signed_headers("PUT", canonical_uri, [], hdrs, "UNSIGNED-PAYLOAD", ak, sk, tok)
        signed["Content-Length"] = str(content_length)
        conn = self._new_conn(timeout)
        try:
            conn.putrequest("PUT", canonical_uri, skip_host=True, skip_accept_encoding=True)
            for hk, hv in signed.items():
                conn.putheader(hk, hv)
            conn.endheaders()
            sent = 0
            while sent < content_length:
                chunk = stream.read(min(chunk_size, content_length - sent))
                if not chunk:
                    raise TimeoutError(f"truncated cache read for {key}: {sent}/{content_length}")
                conn.send(chunk)
                sent += len(chunk)
            resp = conn.getresponse()
            body = resp.read()
            if resp.status == 403:
                text = body.decode(errors="replace")
                if _is_expired_token(text):
                    self.creds.get(force_refresh=True, force_cooldown=0.0)
                raise S3Error(403, f"S3 PUT {key} HTTP 403: {text[:250]}")
            if resp.status in (409, 412):
                raise S3ConflictError(409, f"S3 key already exists: {key}")
            if resp.status not in (200, 201):
                raise _s3_err(resp.status, f"S3 PUT {key} returned HTTP {resp.status}", body)
            return sent
        except (S3Error, TimeoutError):
            raise
        except (OSError, http.client.HTTPException) as e:
            raise S3Error(502, f"S3 PUT {key} stream failed: {e}") from e
        finally:
            lib.close_quiet(conn)

    def create_multipart(self, key: str, content_type: str) -> str:
        status, _, body = self._request("POST", key, query=[("uploads", "")], extra_headers={"Content-Type": content_type})
        if status != 200:
            raise _s3_err(status, f"S3 CreateMultipartUpload {key} HTTP {status}", body)
        if uid := _xml_text(ET.fromstring(body), "UploadId"):
            return uid
        raise S3Error(502, f"S3 CreateMultipartUpload {key} missing UploadId")

    def upload_part(self, key: str, upload_id: str, part_number: int, data: bytes | bytearray | memoryview) -> str:
        status, hdrs, body = self._request("PUT", key, query=[("partNumber", str(part_number)), ("uploadId", upload_id)], body=data, timeout=180.0, unsigned=self.unsigned_payload)
        if status != 200:
            raise _s3_err(status, f"S3 UploadPart {key} part {part_number} HTTP {status}", body)
        etag = (hdrs.get("ETag") or hdrs.get("etag") or "").strip()
        if not etag:
            raise S3Error(502, f"S3 UploadPart {key} part {part_number} missing ETag")
        return etag

    def complete_multipart(self, key: str, upload_id: str, parts: list[tuple[int, str]]) -> None:
        xml_parts = "".join(f"<Part><PartNumber>{num}</PartNumber><ETag>{xml_escape(etag)}</ETag></Part>" for num, etag in parts)
        status, _, body = self._request("POST", key, query=[("uploadId", upload_id)], body=f"<CompleteMultipartUpload>{xml_parts}</CompleteMultipartUpload>".encode("utf-8"), extra_headers={"Content-Type": "application/xml", "If-None-Match": "*"})
        if status in (409, 412):
            raise S3ConflictError(409, f"S3 key already exists: {key}")
        if status != 200:
            raise _s3_err(status, f"S3 CompleteMultipartUpload {key} HTTP {status}", body)
        if body.strip():
            root = ET.fromstring(body)
            if root.tag.endswith("}Error") or root.tag == "Error" or any(el.tag.endswith("}Error") or el.tag == "Error" for el in root.iter()):
                codes = {el.text.strip() for el in root.iter() if (el.tag.endswith("}Code") or el.tag == "Code") and el.text}
                if codes & {"PreconditionFailed", "ConditionalRequestConflict"}:
                    raise S3ConflictError(409, f"S3 key already exists: {key}")
                raise _s3_err(502, f"S3 CompleteMultipartUpload {key} failed", body)

    def abort_multipart(self, key: str, upload_id: str) -> None:
        status, _, body = self._request("DELETE", key, query=[("uploadId", upload_id)], timeout=30.0)
        if status not in (200, 204, 404):
            raise _s3_err(status, f"S3 AbortMultipartUpload {key} HTTP {status}", body)


# ---------------------------------------------------------------- Multi-tenant session state


def _resolve_cache_url(raw_url: str | None) -> str | None:
    if not raw_url:
        return None
    stripped = raw_url.strip().rstrip("/")
    parsed = urllib.parse.urlsplit(raw_url.strip())
    if parsed.scheme != "http" or not parsed.hostname:
        return stripped
    try:
        ipaddress.ip_address(parsed.hostname)
        return stripped
    except ValueError:
        pass
    try:
        resolved = socket.gethostbyname(parsed.hostname)
        host_fmt = f"[{resolved}]" if ":" in resolved else resolved
        netloc = f"{host_fmt}:{parsed.port}" if parsed.port else host_fmt
        return urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path.rstrip("/"), "", ""))
    except OSError:
        return stripped


def _normalize_restore_layer(raw: object) -> dict | None:
    if not isinstance(raw, dict) or not (dk := _field(raw, "dataKey", "data_key")):
        return None
    toc_sz = _int_field(raw, "tocSizeBytes", "toc_size_bytes")
    return {
        "id": _field(raw, "id"), "data_key": dk, "compression": _field(raw, "compression", default="zstd"),
        "size_bytes": _int_field(raw, "sizeBytes", "size_bytes"), "unpacked_bytes": _int_field(raw, "unpackedBytes", "unpacked_bytes"),
        **({"format": "rafs"} if _layer_fmt(raw, dk) == "rafs" else {}),
        **({"toc_size_bytes": toc_sz} if toc_sz > 0 else {}),
    }


def _normalize_restore_docker(raw: object) -> dict | None:
    if not isinstance(raw, dict) or not (key := _field(raw, "key", "dataKey", "data_key")):
        return None
    out: dict[str, object] = {
        "key": key, "compression": _field(raw, "compression", default="zstd"),
        "size_bytes": _int_field(raw, "sizeBytes", "size_bytes"), "unpacked_bytes": _int_field(raw, "unpackedBytes", "unpacked_bytes"),
    }
    for k in ("owner", "digest"):
        if raw.get(k):
            out[k] = str(raw[k])
    return out


def _normalize_restore_layers(raw: object) -> dict[str, dict]:
    items = raw.items() if isinstance(raw, dict) else ((e.get("name"), e) for e in raw if isinstance(e, dict)) if isinstance(raw, list) else ()
    return {name: norm for k, v in items if (name := str(k or "").strip()) and (norm := _normalize_restore_layer(v))}


def _build_pull_through_url(cache_get: str, cache_warm: str, s3_url: str) -> str | None:
    if not (cache_get and cache_warm and s3_url):
        return None
    qs = urllib.parse.parse_qs(urllib.parse.urlsplit(cache_warm).query, keep_blank_values=False)
    origin_exp, origin_sig = _qp(qs, "exp"), _qp(qs, "sig")
    if not origin_exp or not origin_sig:
        return None
    sep = "&" if "?" in cache_get else "?"
    return f"{cache_get}{sep}{urllib.parse.urlencode({'origin': s3_url, 'origin_exp': origin_exp, 'origin_sig': origin_sig})}"


def _upload_target(snap_id: str, part: str, compression: str, fmt: str) -> tuple[str, str]:
    ext = "zst" if compression == "zstd" else "gz"
    if part == "upper" and fmt == "rafs":
        return f"snapshots/{snap_id}.rafs", "application/octet-stream"
    return (
        f"snapshots/{snap_id}.tar.{ext}" if part == "upper" else f"snapshots/{snap_id}.docker.tar.{ext}",
        "application/zstd" if compression == "zstd" else "application/gzip",
    )


class CacheBlobMissingError(RuntimeError):
    """Raised when local blob-cache returns 404 for a queued pending_s3 write-back blob."""


def _abort_upload_entries(s3: S3Client, entries: list[dict], unpin_fn=None, log_prefix: str = "abort error:") -> None:
    unpin_keys: set[str] = set()
    for entry in entries:
        if entry.get("upload_id"):
            try:
                s3.abort_multipart(entry["data_key"], entry["upload_id"])
            except Exception as e:
                log(log_prefix, e)
        elif (entry.get("local_flushed") or entry.get("mode") == "local-write-through") and entry.get("data_key"):
            unpin_keys.add(str(entry["data_key"]))
    if unpin_fn:
        for dkey in sorted(unpin_keys):
            try:
                unpin_fn(dkey, kind="pending_s3")
            except Exception as e:
                log(f"{log_prefix} unpin error:", dkey, e)


class TenantSession:
    """Isolated per-sandbox snapshot session."""

    def __init__(self, session_id: str, spec: dict, s3: S3Client, expires_at: float, *, restored: bool = False, unpin_fn=None) -> None:
        self.session_id, self.s3, self._unpin_fn = session_id, s3, unpin_fn
        self.pod_name = _field(spec, "podName", "pod_name", "pod")
        self.pod_uid = _field(spec, "podUid", "pod_uid")
        self.pod_ip = lib.normalize_ip(_field(spec, "podIp", "pod_ip"))
        self.boot = _field(spec, "boot")
        self.sandbox = _field(spec, "sandbox", default=self.pod_name)
        self.image = _field(spec, "image")
        self.arch = _field(spec, "arch", default="arm64")
        self.bucket = _field(spec, "bucket", default=s3.bucket)
        self.region = _field(spec, "region", default=s3.region)
        self.token = _field(spec, "token")
        self.exit_id = _field(spec, "exitId", "exit_id")
        self.expires_at = expires_at
        self.created_mono = 0.0 if restored else time.monotonic()
        self.raw_spec = {**spec, "sessionId": session_id, "podIp": self.pod_ip, "podName": self.pod_name, "expiresAt": expires_at}
        self.restore_base = _normalize_restore_layer(spec.get("restoreBase") or spec.get("restore_base"))
        self.restore_delta = _normalize_restore_layer(spec.get("restoreDelta") or spec.get("restore_delta"))
        self.restore_docker = _normalize_restore_docker(spec.get("restoreDocker") or spec.get("restore_docker"))
        self.restore_layers = _normalize_restore_layers(spec.get("restoreLayers") or spec.get("restore_layers"))

        self.lock = threading.Lock()
        self.evicted = False
        self.uploading: set[tuple[str, str]] = set()
        self.upload_aborts: dict[tuple[str, str], threading.Event] = {}
        self.presigned: dict[tuple[str, str], dict] = {}
        self.pending: dict[str, dict[str, dict]] = {}
        self.committing: set[str] = set()
        self.committed: dict[str, dict] = {}

    def is_expired(self, now: float | None = None) -> bool:
        return (time.time() if now is None else now) >= self.expires_at

    def validate_id(self, snap_id: str) -> tuple[int, str] | None:
        if not snap_id or not SNAP_ID_RE.match(snap_id):
            return 400, "invalid snapshot id"
        allowed = (self.exit_id and snap_id == self.exit_id) or (self.pod_name and self.boot and snap_id.startswith(f"{self.pod_name}-{self.boot}-"))
        return None if allowed else (403, "snapshot id does not belong to this sandbox")

    def abort_all_pending(self) -> None:
        with self.lock:
            self.evicted = True
            snaps, presigned = list(self.pending.values()), list(self.presigned.values())
            for ev in self.upload_aborts.values():
                ev.set()
            self.pending.clear()
            self.presigned.clear()
            self.uploading.intersection_update(self.upload_aborts.keys())
        _abort_upload_entries(self.s3, [e for pm in snaps for e in pm.values()] + presigned, unpin_fn=self._unpin_fn, log_prefix=f"abort pending error: {self.session_id}")


class DaemonState:
    def __init__(self, cfg: dict, creds: CredentialProvider, hmac_key: bytes) -> None:
        self.cfg, self.creds, self.hmac_key = cfg, creds, hmac_key
        self.boot_id = uuid.uuid4().hex[:16]
        self.default_region = str(cfg.get("region") or os.environ.get("AWS_REGION") or "us-east-1")
        self.default_bucket = str(cfg.get("bucket") or "")
        self.s3_endpoint = cfg.get("s3_endpoint")
        self.unsigned_payload = cfg.get("unsigned_payload")
        self.allow_any_peer_ip = bool(cfg.get("allow_any_peer_ip", False))
        self.require_pod_uid = bool(cfg.get("require_pod_uid", lib.is_k8s_pod_watch_enabled(cfg)))
        self.state_file = str(cfg.get("state_file") or "").strip() or None
        self.part_size = int(cfg.get("part_size_bytes") or DEFAULT_PART_SIZE)
        self.writeback_multipart_threshold = max(1, int(cfg.get("writeback_multipart_threshold_bytes") or min(self.part_size, DEFAULT_WRITEBACK_MULTIPART_THRESHOLD)))
        self.writeback_part_size = max(1, int(cfg.get("writeback_part_size_bytes") or min(self.part_size, DEFAULT_WRITEBACK_PART_SIZE)))
        self.read_timeout = float(cfg.get("read_timeout_seconds") or DEFAULT_READ_TIMEOUT)
        self.range_threshold = int(cfg.get("range_threshold_bytes") or DEFAULT_RANGE_THRESHOLD)
        self.range_chunk = int(cfg.get("range_chunk_bytes") or DEFAULT_RANGE_CHUNK)

        self.cache_key = lib.load_secret_key(cfg, "cache_key", "cache_key_file") or lib.load_secret_key(cfg, "blob_cache_key", "blob_cache_key_file")
        raw_cache_url = cfg.get("cache_url") or cfg.get("blob_cache_url")
        self.cache_url: str | None = raw_cache_url.strip().rstrip("/") if (self.cache_key and isinstance(raw_cache_url, str) and raw_cache_url.strip()) else None
        self._local_blob_cache_ip: str | None = None
        self._local_blob_cache_pod: str | None = None
        self.node_name = str(cfg.get("node_name") or os.environ.get("NODE_NAME") or "").strip()
        self.async_s3_writeback = bool(cfg.get("async_s3_writeback", True)) and bool(self.cache_url and self.cache_key)
        self.writeback_retry_base = float(cfg.get("writeback_retry_base_seconds") or 0.5)
        self.writeback_requeue_seconds = float(cfg.get("writeback_requeue_seconds") or 30.0)

        self._index_lock = self.lock = threading.Lock()
        self._writeback_lock = threading.Lock()
        self._commit_lock = threading.Lock()
        self._commit_cond = threading.Condition(self._commit_lock)
        self._manifest_lock = threading.Lock()
        self._ckpt_locks_guard = threading.Lock()
        self._ckpt_locks: dict[tuple[str, str], list[object]] = {}
        self._ckpt_epoch = uuid.uuid4().hex
        self._manifest_ready = False
        self._shutting_down = False
        self._active_commits = 0
        self._s3_clients: dict[tuple[str, str], S3Client] = {}
        self.sessions_by_id: dict[str, TenantSession] = {}
        self.sessions_by_ip: dict[str, TenantSession] = {}
        self.sessions_by_token_hash: dict[str, TenantSession] = {}
        self._evicted_tokens: OrderedDict[str, float] = OrderedDict()
        self._pending_flushes: OrderedDict[str, dict] = OrderedDict()
        self._flush_futures: dict[str, Future] = {}
        self._flush_pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="s3-writeback")

    def _idx_lock(self): return getattr(self, "_index_lock", None) or self.lock
    def _wb_lock(self): return getattr(self, "_writeback_lock", None) or self.lock
    @staticmethod
    def _token_hash(token: str) -> str: return hashlib.sha256(token.encode("utf-8")).hexdigest()

    @contextmanager
    def _ckpt_item_lock(self, kind: str, item_id: str) -> Iterator[None]:
        key = (kind, item_id)
        with self._ckpt_locks_guard:
            rec = self._ckpt_locks.setdefault(key, [threading.Lock(), 0])
            rec[1] = int(rec[1]) + 1
            lock = rec[0]
        lock.acquire()  # type: ignore[union-attr]
        try:
            yield
        finally:
            lock.release()  # type: ignore[union-attr]
            with self._ckpt_locks_guard:
                if (cur := self._ckpt_locks.get(key)) is not None:
                    cur[1] = int(cur[1]) - 1
                    if int(cur[1]) <= 0:
                        self._ckpt_locks.pop(key, None)

    def _remove_session_index_locked(self, sess: TenantSession) -> None:
        self.sessions_by_id.pop(sess.session_id, None)
        if self.sessions_by_ip.get(sess.pod_ip) is sess:
            self.sessions_by_ip.pop(sess.pod_ip, None)
        tok_hash = self._token_hash(sess.token)
        if self.sessions_by_token_hash.get(tok_hash) is sess:
            self.sessions_by_token_hash.pop(tok_hash, None)

    def _insert_session_index_locked(self, sess: TenantSession) -> None:
        tok_hash = self._token_hash(sess.token)
        self.sessions_by_id[sess.session_id] = self.sessions_by_ip[sess.pod_ip] = self.sessions_by_token_hash[tok_hash] = sess
        self._evicted_tokens.pop(tok_hash, None)

    def _evict_session_locked(self, sess: TenantSession) -> None:
        self._remove_session_index_locked(sess)
        self._record_evicted(sess)

    def begin_shutdown(self) -> None:
        with self._commit_cond:
            self._shutting_down = True
            self._commit_cond.notify_all()

    def is_shutting_down(self) -> bool:
        with self._commit_lock:
            return self._shutting_down

    def try_begin_commit(self) -> bool:
        with self._commit_cond:
            if self._shutting_down:
                return False
            self._active_commits += 1
            return True

    def end_commit(self) -> None:
        with self._commit_cond:
            self._active_commits = max(0, self._active_commits - 1)
            if self._active_commits == 0:
                self._commit_cond.notify_all()

    def wait_active_commits(self, timeout: float = 30.0) -> int:
        deadline = time.monotonic() + max(0.0, float(timeout))
        with self._commit_cond:
            while self._active_commits > 0 and (rem := deadline - time.monotonic()) > 0:
                self._commit_cond.wait(timeout=min(0.25, rem))
            return self._active_commits

    def get_s3(self, bucket: str, region: str) -> S3Client:
        key = (bucket, region)
        with self.lock:
            if key not in self._s3_clients:
                self._s3_clients[key] = S3Client(bucket, region, self.creds, self.s3_endpoint, self.unsigned_payload)
            return self._s3_clients[key]

    def resolve_cache_url(self) -> None:
        if resolved := _resolve_cache_url(self.cache_url):
            self.cache_url = resolved

    def _internal_cache_base_url(self) -> str | None:
        with self.lock:
            base, local_ip = self.cache_url, self._local_blob_cache_ip
        if not base or not local_ip:
            return base
        parsed = urllib.parse.urlsplit(base)
        scheme = parsed.scheme or "http"
        port = parsed.port or (443 if scheme == "https" else 80)
        return f"{scheme}://{'[' + local_ip + ']' if ':' in local_ip else local_ip}:{port}"

    def _extract_pod_info(self, pod_obj: object) -> tuple[dict, str, str, str, str] | None:
        if not isinstance(pod_obj, dict):
            return None
        meta, spec, st = pod_obj.get("metadata") or {}, pod_obj.get("spec") or {}, pod_obj.get("status") or {}
        if self.node_name and (pn := str(spec.get("nodeName") or "").strip()) and pn != self.node_name:
            return None
        return meta, str(meta.get("name") or "").strip(), str(st.get("podIP") or "").strip(), str(st.get("phase") or "").strip(), str(meta.get("deletionTimestamp") or "")

    def update_local_blob_cache_pod(self, ev_type: str, pod_obj: dict) -> None:
        if not (info := self._extract_pod_info(pod_obj)):
            return
        _, p_name, p_ip, p_phase, _ = info
        with self.lock:
            if ev_type == "DELETED" or p_phase in ("Succeeded", "Failed"):
                if (p_name and self._local_blob_cache_pod == p_name) or (not self._local_blob_cache_pod and p_ip and self._local_blob_cache_ip == p_ip):
                    self._local_blob_cache_ip = self._local_blob_cache_pod = None
            elif p_ip:
                self._local_blob_cache_ip = p_ip
                if p_name:
                    self._local_blob_cache_pod = p_name

    def reconcile_local_blob_cache_pods(self, pods: list[dict]) -> None:
        chosen_name = chosen_ip = fallback_name = fallback_ip = None
        for pod_obj in pods:
            if not (info := self._extract_pod_info(pod_obj)):
                continue
            _, p_name, p_ip, p_phase, del_ts = info
            if p_phase in ("Succeeded", "Failed") or not p_ip:
                continue
            if not del_ts:
                chosen_name, chosen_ip = p_name or None, p_ip
                break
            if fallback_ip is None:
                fallback_name, fallback_ip = p_name or None, p_ip
        with self.lock:
            self._local_blob_cache_ip = chosen_ip or fallback_ip
            self._local_blob_cache_pod = chosen_name if chosen_ip else (fallback_name if fallback_ip else None)

    def sign_cache_route(self, route: str, op: str, key: str, expires: int = PRESIGN_TTL_SECONDS, origin_url: str = "", extra_query: str = "", base_url: str | None = None) -> str | None:
        base = (base_url or self.cache_url or "").rstrip("/")
        if not base or not self.cache_key:
            return None
        exp = int(time.time()) + int(expires)
        origin_hash = hashlib.sha256(origin_url.encode("utf-8")).hexdigest() if origin_url else ""
        sig = hmac.new(self.cache_key, f"{op}\n{key}\n{origin_hash}\n{exp}".encode("utf-8"), hashlib.sha256).hexdigest()
        url = f"{base}/{route}/{aws_encode(key.lstrip('/'), encode_slash=False)}?exp={exp}&sig={sig}"
        return f"{url}&{extra_query}" if extra_query else url

    def sign_cache_url(self, op: str, key: str, expires: int = PRESIGN_TTL_SECONDS, origin_url: str = "") -> str | None:
        return self.sign_cache_route("warm" if op == "WARM" else "blobs", op, key, expires=expires, origin_url=origin_url)

    def _cache_http(self, method: str, route: str, op: str, key: str, *, origin_url: str = "", extra_query: str = "", body: bytes | None = None, timeout: float = 5.0) -> tuple[http.client.HTTPConnection, http.client.HTTPResponse]:
        direct_base = self._internal_cache_base_url()
        bases = ([direct_base] if direct_base else []) + ([self.cache_url] if self.cache_url and self.cache_url != direct_base else [])
        if not bases:
            raise RuntimeError("blob-cache not configured")
        for idx, base in enumerate(bases):
            url = self.sign_cache_route(route, op, key, expires=PRESIGN_TTL_SECONDS, origin_url=origin_url, extra_query=extra_query, base_url=base)
            if not url:
                raise RuntimeError("blob-cache not configured")
            parsed = urllib.parse.urlsplit(url)
            target = f"{parsed.path or '/'}?{parsed.query}" if parsed.query else (parsed.path or "/")
            conn = lib.open_http_conn(parsed.scheme or "http", parsed.hostname or "", parsed.port or (443 if parsed.scheme == "https" else 80), timeout)
            try:
                conn.request(method, target, body=body, headers={"Content-Type": "application/json", "Content-Length": str(len(body))} if body is not None else {})
                return conn, conn.getresponse()
            except Exception:
                lib.close_quiet(conn)
                if idx + 1 == len(bases):
                    raise
        raise RuntimeError("blob-cache not configured")

    def _cache_call_status(self, label: str, method: str, route: str, op: str, key: str, **kw) -> tuple[int, http.client.HTTPResponse | None]:
        conn = None
        try:
            conn, resp = self._cache_http(method, route, op, key, **kw)
            resp.read()
            return resp.status, resp
        except Exception as e:
            log(f"cache {label} error:", key, e)
            return 0, None
        finally:
            lib.close_quiet(conn)

    def head_cache_blob(self, key: str, timeout: float = 5.0) -> tuple[bool, int | None, str]:
        if not self.cache_url or not self.cache_key:
            return False, None, ""
        st, resp = self._cache_call_status("head", "HEAD", "blobs", "GET", key, timeout=timeout)
        if st != 200 or resp is None:
            return False, None, ""
        cl = resp.getheader("Content-Length")
        return True, _parse_int(cl, -1) if cl is not None else None, (resp.getheader("X-Sbx-Pinned") or "0").strip()

    def pin_cache_blob(self, key: str, kind: str = "pending_s3", timeout: float = 5.0) -> bool:
        if not self.cache_url or not self.cache_key:
            return False
        st, _ = self._cache_call_status("pin", "POST", "pin", f"PIN:{kind}", key, body=json.dumps({"kind": kind}).encode("utf-8"), timeout=timeout)
        if st and st != 200:
            log("cache pin status:", key, st)
        return st == 200

    def unpin_cache_blob(self, key: str, kind: str = "pending_s3", timeout: float = 5.0) -> bool:
        if not self.cache_url or not self.cache_key:
            return False
        extra, op = (f"kind={urllib.parse.quote(kind, safe='')}" if kind else ""), f"UNPIN:{kind or 'all'}"
        for attempt in range(3):
            st, _ = self._cache_call_status("unpin", "DELETE", "pin", op, key, extra_query=extra, timeout=timeout)
            if st == 200:
                return True
            if st:
                log("cache unpin status:", key, st)
            if attempt < 2:
                time.sleep(0.15 * (2**attempt))
        return False

    def _open_cache_blob_stream(self, key: str, timeout: float = 30.0) -> tuple[http.client.HTTPConnection, http.client.HTTPResponse, int | None]:
        conn, resp = self._cache_http("GET", "blobs", "GET", key, timeout=timeout)
        try:
            if resp.status != 200:
                body = resp.read().decode("utf-8", errors="replace")[:200]
                if resp.status == 404:
                    raise CacheBlobMissingError(f"blob-cache GET {key} returned HTTP 404: {body}")
                raise RuntimeError(f"blob-cache GET {key} returned HTTP {resp.status}: {body}")
            cl_raw = resp.getheader("Content-Length")
            cl_val = _parse_int(cl_raw, -1) if cl_raw is not None else None
            return conn, resp, None if cl_val == -1 else cl_val
        except Exception:
            lib.close_quiet(conn)
            raise

    def is_writeback_pending(self, key: str) -> bool:
        with self._wb_lock():
            return key in self._pending_flushes or key in self._flush_futures

    def safe_unpin_cache_blob(self, key: str, kind: str = "pending_s3", timeout: float = 5.0) -> bool:
        if self.is_writeback_pending(key):
            return False
        return self.unpin_cache_blob(key, kind=kind, timeout=timeout)

    def stage_s3_writebacks(self, items: list[dict]) -> list[str]:
        staged: list[str] = []
        with self._wb_lock():
            now = time.time()
            for raw in items:
                key = str(raw["key"])
                if key not in self._pending_flushes:
                    self._pending_flushes[key] = {
                        "key": key, "bucket": str(raw["bucket"]), "region": str(raw["region"]),
                        "contentType": str(raw["contentType"]), "sizeBytes": int(raw["sizeBytes"]), "enqueuedAt": now, "attempts": 0,
                        "staged": True,
                    }
                    staged.append(key)
        for key in staged:
            self._sync_pending_checkpoint(key)
        return staged

    def rollback_s3_writebacks(self, keys: list[str]) -> None:
        if not keys:
            return
        with self._wb_lock():
            removed = [k for k in keys if k not in self._flush_futures and self._pending_flushes.pop(k, None) is not None]
        for key in removed:
            self._sync_pending_checkpoint(key)

    def _submit_writeback_locked(self, key: str) -> bool:
        if (f := self._flush_futures.get(key)) is None or f.done():
            self._flush_futures[key] = self._flush_pool.submit(self._run_s3_writeback, key)
            return True
        return False

    def start_s3_writebacks(self, keys: list[str]) -> None:
        if not keys:
            return
        with self._wb_lock():
            for key in keys:
                if (item := self._pending_flushes.get(key)) is not None:
                    item.pop("staged", None)
                    self._submit_writeback_locked(key)

    def requeue_stalled_writebacks(self) -> int:
        if self.is_shutting_down():
            return 0
        now, requeued = time.time(), 0
        with self._wb_lock():
            for key, item in list(self._pending_flushes.items()):
                if item.get("staged"):
                    continue
                if now >= float(item.get("nextRetryAt") or 0.0) and ((f := self._flush_futures.get(key)) is None or f.done()):
                    item.pop("nextRetryAt", None)
                    if self._submit_writeback_locked(key):
                        requeued += 1
        if requeued:
            log(f"requeued {requeued} stalled s3_writeback job(s)")
        return requeued

    def _flush_blob_once(self, item: dict) -> int:
        key, s3 = str(item["key"]), self.get_s3(str(item["bucket"]), str(item["region"]))
        ct = str(item.get("contentType") or "application/octet-stream")
        conn, resp, expected_len = self._open_cache_blob_stream(key, timeout=max(30.0, self.read_timeout))
        upload_id: str | None = None
        try:
            if expected_len == 0:
                raise RuntimeError(f"empty blob from cache: {key}")
            if expected_len is not None and expected_len <= self.writeback_multipart_threshold:
                return s3.put_object_stream(key, resp, expected_len, ct, chunk_size=WRITEBACK_STREAM_CHUNK, timeout=120.0, if_none_match=True)
            part_size, part_buf, parts, next_part_num, total_bytes = self.writeback_part_size, bytearray(), [], 0, 0

            def upload_part_buf() -> None:
                nonlocal upload_id, next_part_num
                upload_id = upload_id or s3.create_multipart(key, ct)
                next_part_num += 1
                with memoryview(part_buf) as mv:
                    parts.append((next_part_num, s3.upload_part(key, upload_id, next_part_num, mv)))
                part_buf.clear()

            while chunk := resp.read(min(WRITEBACK_STREAM_CHUNK, max(1, part_size - len(part_buf)))):
                part_buf.extend(chunk)
                total_bytes += len(chunk)
                if len(part_buf) >= part_size:
                    upload_part_buf()
            if total_bytes == 0:
                raise RuntimeError(f"empty blob from cache: {key}")
            if expected_len is not None and total_bytes != expected_len:
                raise TimeoutError(f"truncated cache read for {key}: {total_bytes}/{expected_len}")
            if upload_id is None:
                s3.put_object(key, bytes(part_buf), ct, if_none_match=True)
            else:
                if part_buf:
                    upload_part_buf()
                s3.complete_multipart(key, upload_id, parts)
                upload_id = None
            return total_bytes
        except Exception:
            if upload_id is not None:
                with suppress(Exception):
                    s3.abort_multipart(key, upload_id)
            raise
        finally:
            lib.close_quiet(resp, conn)

    def _finish_writeback(self, key: str, *, pop_pending: bool = True, last_err: str | None = None) -> None:
        with self._wb_lock():
            if pop_pending:
                self._pending_flushes.pop(key, None)
            elif key in self._pending_flushes and last_err is not None:
                self._pending_flushes[key]["lastError"] = last_err
                self._pending_flushes[key]["nextRetryAt"] = time.time() + self.writeback_requeue_seconds
            self._flush_futures.pop(key, None)
        self._sync_pending_checkpoint(key)

    def _run_s3_writeback(self, key: str) -> None:
        t0, max_attempts, last_err = time.monotonic(), 6, ""
        for attempt in range(1, max_attempts + 1):
            with self._wb_lock():
                cur = self._pending_flushes.get(key)
                if cur is None:
                    self._flush_futures.pop(key, None)
                    return
                cur["attempts"] = attempt
                item = dict(cur)
            try:
                written = self._flush_blob_once(item)
                unpinned = self.unpin_cache_blob(key, kind="pending_s3")
                self._finish_writeback(key)
                log(f"sbx-timing: phase=s3_writeback key={key} bytes={written} attempts={attempt} unpinned={1 if unpinned else 0} ms={int((time.monotonic() - t0) * 1000)} ok=1")
                return
            except CacheBlobMissingError as e:
                log(f"ERROR: s3_writeback dropping permanently missing blob {key}: {e}")
                self._finish_writeback(key)
                log(f"sbx-timing: phase=s3_writeback key={key} attempts={attempt} ms={int((time.monotonic() - t0) * 1000)} ok=0 dropped=404 err={e}")
                return
            except S3ConflictError as e:
                expected_sz = int(item.get("sizeBytes") or 0)
                try:
                    existing_sz = self.get_s3(str(item["bucket"]), str(item["region"])).head_object(key)
                except Exception as he:
                    last_err = f"412 verify failed ({e}): {he}"
                    log(f"s3_writeback conflict HEAD check failed for {key}: {he}")
                else:
                    if existing_sz is not None and (expected_sz <= 0 or existing_sz == expected_sz):
                        unpinned = self.unpin_cache_blob(key, kind="pending_s3")
                        self._finish_writeback(key)
                        log(f"sbx-timing: phase=s3_writeback key={key} bytes={existing_sz} attempts={attempt} unpinned={1 if unpinned else 0} dedup=412 ok=1")
                        return
                    log(f"ERROR: s3_writeback size conflict for {key}: expected={expected_sz} existing={existing_sz}")
                    self._finish_writeback(key)
                    return
            except Exception as e:
                last_err = str(e)
                log(f"s3_writeback attempt {attempt}/{max_attempts} failed for {key}: {e}")
                with self._wb_lock():
                    if key in self._pending_flushes:
                        self._pending_flushes[key]["lastError"] = last_err
                if attempt < max_attempts:
                    time.sleep(min(16.0, self.writeback_retry_base * (2 ** (attempt - 1))))
        self._finish_writeback(key, pop_pending=False, last_err=last_err)
        log(f"sbx-timing: phase=s3_writeback key={key} attempts={max_attempts} ms={int((time.monotonic() - t0) * 1000)} ok=0 err={last_err}")

    def pending_uploads_snapshot(self) -> list[dict]:
        with self._wb_lock():
            return [dict(v) for v in self._pending_flushes.values()]

    def drain_pending_uploads(self, timeout: float = 110.0) -> int:
        deadline, submitted = time.monotonic() + timeout, set()
        while True:
            with self._wb_lock():
                now = time.time()
                for pkey, pitem in list(self._pending_flushes.items()):
                    if pitem.get("staged"):
                        continue
                    if float(pitem.get("nextRetryAt") or 0.0) <= now or pkey not in submitted:
                        submitted.add(pkey)
                        pitem.pop("nextRetryAt", None)
                        self._submit_writeback_locked(pkey)
                futs = [f for f in self._flush_futures.values() if not f.done()]
            if not futs or deadline - time.monotonic() <= 0:
                break
            for fut in futs:
                if (rem := deadline - time.monotonic()) <= 0:
                    break
                try:
                    fut.result(timeout=rem)
                except Exception as e:
                    log("drain_pending_uploads worker error:", e)
        self._flush_pool.shutdown(wait=False)
        with self._wb_lock():
            left = len(self._pending_flushes)
        if left:
            log(f"drain_pending_uploads finished with {left} still pending")
        return left

    def warm_cache_blob(self, s3: S3Client, key: str, timeout: float = 1.0) -> str:
        if not self.cache_url or not self.cache_key:
            return "skip"
        try:
            s3_url = s3.presign("GET", key, expires=PRESIGN_TTL_SECONDS)
            st, _ = self._cache_call_status("warm notify", "POST", "warm", "WARM", key, origin_url=s3_url, body=json.dumps({"url": s3_url}).encode("utf-8"), timeout=timeout)
            return "ok" if st in (200, 202) else "err"
        except Exception as e:
            log("cache warm notify error:", key, e)
            return "err"

    def _record_evicted(self, session: TenantSession) -> None:
        session.evicted = True
        th = self._token_hash(session.token)
        self._evicted_tokens[th] = time.time()
        self._evicted_tokens.move_to_end(th)
        while len(self._evicted_tokens) > EVICTED_HISTORY_MAX:
            self._evicted_tokens.popitem(last=False)

    def _was_evicted(self, token: str) -> bool:
        th = self._token_hash(token) if token else ""
        with self.lock:
            ts = self._evicted_tokens.get(th)
            return ts is not None and time.time() - ts <= EVICTED_HISTORY_TTL

    def _build_session(self, session_id: str, spec: dict, explicit_expires_at: float | None = None, *, restored: bool = False) -> TenantSession:
        pod_ip = lib.normalize_ip(_field(spec, "podIp", "pod_ip"))
        token, pod_name, pod_uid = _field(spec, "token"), _field(spec, "podName", "pod_name", "pod"), _field(spec, "podUid", "pod_uid")
        boot = _field(spec, "boot")
        bucket = _field(spec, "bucket", default=self.default_bucket)
        region = _field(spec, "region", default=self.default_region)
        for cond, msg in (
            (not pod_ip, "podIp is required"), (not token, "token is required"),
            (not pod_name or not POD_NAME_RE.match(pod_name), "podName must be a valid Kubernetes pod name"),
            (self.require_pod_uid and not pod_uid, "podUid is required"),
            (not boot or not BOOT_ID_RE.match(boot), "boot is required and must be 1..32 lowercase alphanumeric/underscore characters"),
            (not bucket, "bucket is required"),
        ):
            if cond:
                raise ValueError(msg)
        if explicit_expires_at is not None:
            expires_at = float(explicit_expires_at)
        else:
            raw_ttl = spec.get("ttlSeconds") if spec.get("ttlSeconds") is not None else spec.get("ttl_seconds")
            expires_at = time.time() + max(1, min(DEFAULT_TTL_SECONDS if raw_ttl is None else int(raw_ttl), MAX_TTL_SECONDS))
        return TenantSession(session_id, spec, self.get_s3(bucket, region), expires_at, restored=restored, unpin_fn=self.safe_unpin_cache_blob)

    def _ensure_manifest(self) -> str | None:
        if not self.state_file:
            return None
        with self._manifest_lock:
            if self._manifest_ready:
                return self._ckpt_epoch
            try:
                lib.write_checkpoint_atomic(self.state_file, self.hmac_key, {"version": 2, "mode": "sharded", "epoch": self._ckpt_epoch, "savedAt": time.time()})
                self._manifest_ready = True
                return self._ckpt_epoch
            except Exception as e:
                log("checkpoint manifest save failed:", e)
                return None

    def _sync_checkpoint_shard(self, kind: str, item_id: str, get_payload: Callable[[str], dict | None]) -> None:
        if not self.state_file:
            return
        with self._ckpt_item_lock(kind, item_id):
            if not (epoch := self._ensure_manifest()):
                return
            path = lib.checkpoint_item_path(self.state_file, kind, item_id)
            if (payload := get_payload(epoch)) is None:
                lib.unlink_checkpoint_quiet(path)
                return
            try:
                lib.write_checkpoint_atomic(path, self.hmac_key, payload)
            except Exception as e:
                log(f"{kind} checkpoint save failed:", item_id, e)

    def _sync_session_checkpoint(self, sid: str) -> None:
        def build(epoch: str) -> dict | None:
            now = time.time()
            with self._idx_lock():
                sess = self.sessions_by_id.get(sid)
            if sess is None or sess.is_expired(now):
                return None
            with sess.lock:
                committed = dict(sess.committed) if sess.committed else {}
            return {"version": 2, "epoch": epoch, "savedAt": now, "session": dict(sess.raw_spec), "committed": committed}
        self._sync_checkpoint_shard("session", sid, build)

    def _sync_pending_checkpoint(self, key: str) -> None:
        def build(epoch: str) -> dict | None:
            with self._wb_lock():
                item = dict(cur) if (cur := self._pending_flushes.get(key)) is not None else None
            return None if item is None else {"version": 2, "epoch": epoch, "savedAt": time.time(), "pending": item}
        self._sync_checkpoint_shard("pending", key, build)

    def _iter_valid_shards(self, dir_path: str, epoch: str) -> Iterator[tuple[str, dict]]:
        if not os.path.isdir(dir_path):
            return
        for fname in sorted(os.listdir(dir_path)):
            if fname.endswith(".enc"):
                fpath = os.path.join(dir_path, fname)
                shard = lib.read_checkpoint(fpath, self.hmac_key, log_fn=log)
                if shard and shard.get("version") == 2 and shard.get("epoch") == epoch:
                    yield fpath, shard
                else:
                    lib.unlink_checkpoint_quiet(fpath)

    def load_checkpoint(self) -> int:
        if not self.state_file:
            return 0
        lib.cleanup_stale_checkpoint_tmps(self.state_file)
        shard_dir = lib.checkpoint_shard_dir(self.state_file)
        sessions_dir, pending_dir = os.path.join(shard_dir, "sessions"), os.path.join(shard_dir, "pending")
        lib.cleanup_stale_tmps_in_dir(sessions_dir)
        lib.cleanup_stale_tmps_in_dir(pending_dir)

        data = lib.read_checkpoint(self.state_file, self.hmac_key, log_fn=log)
        epoch = str(data.get("epoch") or "").strip() if data and data.get("version") == 2 and data.get("mode") == "sharded" else ""
        if not epoch:
            shutil.rmtree(shard_dir, ignore_errors=True)
            return 0
        with self._manifest_lock:
            self._ckpt_epoch, self._manifest_ready = epoch, True

        now, loaded_sessions = time.time(), []
        for fpath, shard in self._iter_valid_shards(sessions_dir, epoch):
            item = shard.get("session")
            sid = str(item.get("sessionId") or "").strip() if isinstance(item, dict) else ""
            exp = item.get("expiresAt") if isinstance(item, dict) else None
            if not isinstance(item, dict) or not sid or not isinstance(exp, (int, float)) or exp <= now:
                lib.unlink_checkpoint_quiet(fpath)
                continue
            try:
                sess = self._build_session(sid, item, explicit_expires_at=float(exp), restored=True)
            except Exception as e:
                log("skipping invalid checkpoint session:", sid, e)
                continue
            if isinstance(saved_comm := shard.get("committed"), dict):
                sess.committed.update({k: v for k, v in saved_comm.items() if isinstance(k, str) and isinstance(v, dict)})
            loaded_sessions.append(sess)

        with self._idx_lock():
            for sess in loaded_sessions:
                self._insert_session_index_locked(sess)
        restored = len(loaded_sessions)

        resumed_keys: list[str] = []
        if self.cache_url and self.cache_key:
            loaded_pending = []
            for fpath, shard in self._iter_valid_shards(pending_dir, epoch):
                p = shard.get("pending")
                if isinstance(p, dict) and (pkey := _field(p, "key")) and (pbucket := _field(p, "bucket", default=self.default_bucket)) and (pregion := _field(p, "region", default=self.default_region)):
                    loaded_pending.append({
                        "key": pkey, "bucket": pbucket, "region": pregion, "contentType": str(p.get("contentType") or "application/octet-stream"),
                        "sizeBytes": int(p.get("sizeBytes") or 0), "enqueuedAt": float(p.get("enqueuedAt") or now), "attempts": int(p.get("attempts") or 0),
                    })
                else:
                    lib.unlink_checkpoint_quiet(fpath)
            with self._wb_lock():
                for rec in loaded_pending:
                    self._pending_flushes[str(rec["key"])] = rec
                    resumed_keys.append(str(rec["key"]))
            self.start_s3_writebacks(resumed_keys)
        if restored:
            log(f"restored {restored} active sessions from encrypted checkpoint")
        if resumed_keys:
            log(f"resumed {len(resumed_keys)} pending S3 write-back uploads from encrypted checkpoint")
        return restored

    def _apply_sessions_locked(self, built: list[TenantSession], replace: bool = False) -> tuple[list[str], list[TenantSession], int]:
        evicted: list[TenantSession] = []
        sync_sids: list[str] = []
        seen_sync: set[str] = set()
        mark = lambda sid: None if sid in seen_sync else (seen_sync.add(sid), sync_sids.append(sid))[0]
        if replace:
            new_ids = {s.session_id for s in built}
            for sid, old in list(self.sessions_by_id.items()):
                if sid not in new_ids:
                    self._evict_session_locked(old)
                    evicted.append(old)
                    mark(sid)
        for sess in built:
            if (old_id := self.sessions_by_id.get(sess.session_id)) is not None:
                self._remove_session_index_locked(old_id)
                if old_id.token != sess.token:
                    self._record_evicted(old_id)
                    evicted.append(old_id)
                else:
                    with old_id.lock:
                        sess.committed.update(old_id.committed)
            if (old_ip := self.sessions_by_ip.get(sess.pod_ip)) is not None and old_ip.session_id != sess.session_id:
                self._evict_session_locked(old_ip)
                evicted.append(old_ip)
                mark(old_ip.session_id)
            self._insert_session_index_locked(sess)
            mark(sess.session_id)
        return sync_sids, evicted, len(self.sessions_by_id)

    def _finalize_mutations(self, sync_sids: list[str], evicted: list[TenantSession]) -> None:
        for sid in sync_sids:
            self._sync_session_checkpoint(sid)
        for sess in evicted:
            threading.Thread(target=sess.abort_all_pending, daemon=True).start()

    def upsert_session(self, session_id: str, spec: dict) -> tuple[TenantSession, int]:
        sess = self._build_session(session_id, spec)
        with self._idx_lock():
            sync_sids, evicted, count = self._apply_sessions_locked([sess])
        self._finalize_mutations(sync_sids, evicted)
        return sess, count

    def bulk_sessions(self, specs: list[dict], replace: bool = False) -> tuple[int, int]:
        built: list[TenantSession] = []
        for item in specs:
            if not isinstance(item, dict):
                raise ValueError("each session must be an object")
            if not (sid := str(item.get("sessionId") or "").strip()):
                raise ValueError("sessionId is required in bulk payload")
            built.append(self._build_session(sid, item))
        with self._idx_lock():
            sync_sids, evicted, total = self._apply_sessions_locked(built, replace=replace)
        self._finalize_mutations(sync_sids, evicted)
        return len(built), total

    def _evict_where(self, pred: Callable[[TenantSession], bool], on_evict: Callable[[TenantSession], None] | None = None) -> int:
        with self._idx_lock():
            evicted = [s for s in list(self.sessions_by_id.values()) if pred(s)]
            for sess in evicted:
                self._evict_session_locked(sess)
        self._finalize_mutations([s.session_id for s in evicted], evicted)
        if on_evict is not None:
            for sess in evicted:
                on_evict(sess)
        return len(evicted)

    def delete_session(self, session_id: str) -> bool:
        return self._evict_where(lambda s: s.session_id == session_id) > 0

    def evict_for_pod_event(self, event_type: str, pod_name: str, pod_uid: str, pod_ip: str, phase: str) -> int:
        norm_ip = lib.normalize_ip(pod_ip)
        return self._evict_where(
            lambda s: lib.should_evict_session_for_pod_event(s.pod_name, s.pod_uid, s.pod_ip, event_type, pod_name, pod_uid, norm_ip, phase),
            lambda s: log("pod-watch evicted session:", s.session_id, f"event={event_type}", f"phase={phase}"),
        )

    def reconcile_live_pods(self, live_pods: list[tuple[str, str, str]], listed_before_mono: float | None = None) -> int:
        live_uids = {u for _, u, _ in live_pods if u}
        live_names = {n for n, _, _ in live_pods if n}
        live_ips = {lib.normalize_ip(i) for _, _, i in live_pods if i}
        def is_dead(s: TenantSession) -> bool:
            if listed_before_mono is not None and s.created_mono > listed_before_mono:
                return False
            if s.pod_uid:
                return s.pod_uid not in live_uids
            if s.pod_name:
                return s.pod_name not in live_names
            return (s.pod_ip not in live_ips) if s.pod_ip else True
        return self._evict_where(is_dead, lambda s: log("pod-watch reconciled missing pod:", s.session_id, s.pod_name))

    def reap_expired(self) -> int:
        now = time.time()
        return self._evict_where(lambda s: s.is_expired(now), lambda s: log("reaped expired session:", s.session_id))

    def abort_all(self) -> None:
        with self._idx_lock():
            all_sessions = list(self.sessions_by_id.values())
        for sess in all_sessions:
            sess.abort_all_pending()

    def authenticate_sandbox(self, token: str, peer_ip: str, *, cold_retryable: bool) -> tuple[TenantSession | None, int, str]:
        if not token:
            return None, 403, "forbidden"
        now, norm_ip, tok_hash = time.time(), lib.normalize_ip(peer_ip), self._token_hash(token)
        matched_by_token = matched_by_ip = expired_match = None
        with self._idx_lock():
            if (cand_tok := self.sessions_by_token_hash.get(tok_hash)) is not None and hmac.compare_digest(token, cand_tok.token):
                if cand_tok.is_expired(now):
                    expired_match = cand_tok
                else:
                    matched_by_token = cand_tok
            if (cand_ip := self.sessions_by_ip.get(norm_ip)) is not None:
                if cand_ip.is_expired(now):
                    expired_match = expired_match or cand_ip
                else:
                    matched_by_ip = cand_ip
        if matched_by_token is not None:
            return (None, 403, "forbidden") if not self.allow_any_peer_ip and matched_by_token.pod_ip != norm_ip else (matched_by_token, 200, "")
        if matched_by_ip is not None:
            return None, 403, "forbidden"
        if expired_match is not None:
            self.reap_expired()
            return None, 410, "Session Unknown"
        if self._was_evicted(token) or not cold_retryable:
            return None, 410, "Session Unknown"
        return None, 503, "session not registered yet"

    def check_health_session(self, token: str, peer_ip: str) -> tuple[int, str]:
        if token:
            sess, status, err = self.authenticate_sandbox(token, peer_ip, cold_retryable=True)
            return (200, "ok\n") if sess is not None else (status, err)
        norm_ip, now = lib.normalize_ip(peer_ip), time.time()
        with self._idx_lock():
            sess = self.sessions_by_ip.get(norm_ip)
            if (sess is not None and not sess.is_expired(now)) or (self.allow_any_peer_ip and any(not s.is_expired(now) for s in self.sessions_by_id.values())):
                return 200, "ok\n"
        return 503, "session not registered yet"

    def active_count(self) -> int:
        now = time.time()
        with self._idx_lock():
            return sum(1 for s in self.sessions_by_id.values() if not s.is_expired(now))


def start_k8s_pod_watch(state: DaemonState, stop_event: threading.Event, cfg: dict) -> threading.Thread | None:
    app_watch = lib.start_k8s_pod_watch(state, stop_event, cfg, log_fn=log)
    watch_cfg = cfg.get("k8s_watch") if isinstance(cfg.get("k8s_watch"), dict) else {}
    cache_ns = str(watch_cfg.get("blob_cache_namespace") or "").strip()
    if cache_ns and state.cache_url:
        lib.start_k8s_pod_watch(
            state, stop_event, cfg, log_fn=log, namespace_override=cache_ns, label_selector="sbxctl.dev/role=blob-cache",
            on_pod_event=state.update_local_blob_cache_pod, on_pod_list=state.reconcile_local_blob_cache_pods, evict_sessions=False,
        )
    return app_watch


# ---------------------------------------------------------------- HTTP Servers


def _check_s3_snap_available(sess: TenantSession, data_key: str, snap_id: str) -> None:
    if sess.s3.object_exists(data_key) or sess.s3.object_exists(f"snapshots/{snap_id}.json"):
        raise S3ConflictError(409, f"snapshot already exists in S3: {snap_id}")


class _BaseHttpHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 60.0
    _log_tag = "http"

    def log_message(self, fmt: str, *args: object) -> None:
        log(self._log_tag, self.address_string(), fmt % args)

    def handle(self) -> None:
        try:
            super().handle()
        except (ConnectionResetError, BrokenPipeError, TimeoutError, socket.timeout):
            self.close_connection = True

    def _send_bytes(self, status: int, content_type: str, body: bytes, *, extra_headers: dict[str, str] | None = None) -> None:
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            has_connection = False
            for k, v in (extra_headers or {}).items():
                if k.lower() == "connection":
                    has_connection = True
                self.send_header(k, v)
            if self.close_connection and not has_connection:
                self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, TimeoutError, socket.timeout):
            self.close_connection = True

    def finish(self) -> None:
        super().finish()
        if self.close_connection:
            with suppress(OSError, ValueError, TypeError, AttributeError):
                self.connection.shutdown(socket.SHUT_WR)
                for _ in range(8):
                    if not select.select([self.connection], [], [], 0.0)[0]:
                        break
                    if not self.connection.recv(8192):
                        break

    def _send_json(self, status: int, obj: object, extra_headers: dict[str, str] | None = None) -> None:
        self._send_bytes(status, "application/json", json.dumps(obj).encode("utf-8"), extra_headers=extra_headers)

    def _fail(self, status: int, msg: str, *, close: bool = False, extra_headers: dict[str, str] | None = None) -> None:
        if close:
            self.close_connection = True
        self._send_json(status, {"error": msg}, extra_headers=extra_headers)


def make_sandbox_handler(daemon: DaemonState) -> type[BaseHTTPRequestHandler]:
    class SandboxHandler(_BaseHttpHandler):
        _log_tag = "data"

        def _peer_ip(self) -> str:
            return lib.normalize_ip(self.client_address[0] if self.client_address else "")

        def _query(self) -> tuple[str, dict[str, list[str]]]:
            parsed = urllib.parse.urlsplit(self.path)
            return parsed.path, urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

        def _auth(self, *, cold_retryable: bool) -> TenantSession | None:
            sess, status, err = daemon.authenticate_sandbox(self.headers.get("X-Sbx-Snapshot-Token", ""), self._peer_ip(), cold_retryable=cold_retryable)
            if sess is not None:
                return sess
            self._fail(status, err, close=True, extra_headers={"Retry-After": "1"} if status == 503 else None)
            return None

        def _validate_upload_opts(self, compression: str, part: str, fmt: str) -> str | None:
            if compression not in ("zstd", "gzip"):
                return "compression must be zstd or gzip"
            if part not in ("upper", "docker"):
                return "part must be upper or docker"
            if fmt not in ("tar", "rafs"):
                return "format must be tar or rafs"
            return "rafs format is only supported for part=upper" if (fmt == "rafs" and part != "upper") else None

        def _resolve_restore_part(self, sess: TenantSession, qs: dict[str, list[str]]) -> tuple[str, str, str, int, str, int, int] | None:
            part = "docker" if _qp(qs, "docker") == "1" else _qp(qs, "part", "base")
            if part == "docker":
                if not (rd := sess.restore_docker):
                    return self._fail(404, "no restore docker archive configured")  # type: ignore[return-value]
                return (part, str(rd["key"]), str(rd.get("compression") or "zstd"), int(rd.get("size_bytes") or 0), "tar", 0, int(rd.get("unpacked_bytes") or 0))
            if part in ("base", "delta", "layer"):
                if part == "layer":
                    lname = _qp(qs, "name").strip()
                    layer = sess.restore_layers.get(lname) if lname else None
                    err_msg = f"no restore layer {lname!r} configured"
                    label = f"layer:{lname}"
                else:
                    layer = sess.restore_base if part == "base" else sess.restore_delta
                    err_msg = "no restore snapshot configured" if part == "base" else "no restore delta archive configured"
                    label = part
                if not layer:
                    return self._fail(404, err_msg)  # type: ignore[return-value]
                dk = str(layer["data_key"])
                return (label, dk, str(layer.get("compression") or "zstd"), int(layer.get("size_bytes") or 0), _layer_fmt(layer, dk), int(layer.get("toc_size_bytes") or 0), int(layer.get("unpacked_bytes") or 0))
            self._fail(400, "part must be base, delta, docker, or layer")
            return None

        def _require_length_headers(self) -> None:
            if not lib._header_values(self.headers, "Transfer-Encoding") and self.headers.get("Content-Length") is None:
                raise LookupError("Content-Length or chunked Transfer-Encoding required")

        def _iter_request_body(self):
            self._require_length_headers()
            return lib.iter_sync_http_body(self.rfile, self.headers, require_length=True, stream_chunk=STREAM_CHUNK)

        def _read_json_body(self) -> dict:
            self._require_length_headers()
            return _parse_json_obj(lib.read_sync_http_body(self.rfile, self.headers, max_bytes=MAX_JSON_BODY, require_length=True))

        def _read_optional_json_body(self) -> dict:
            te_vals = lib._header_values(self.headers, "Transfer-Encoding")
            cl_vals = lib._header_values(self.headers, "Content-Length")
            if not te_vals and (not cl_vals or (len(cl_vals) == 1 and cl_vals[0].strip() in ("", "0"))):
                return {}
            return self._read_json_body()

        def do_GET(self) -> None:
            path, qs = self._query()
            if path == "/livez":
                return self._send_bytes(200, "text/plain; charset=utf-8", b"ok\n")
            if path == "/readyz":
                if not daemon.creds.has_source():
                    return self._fail(503, "no AWS credentials configured (Pod Identity, IRSA, or env)")
                return self._send_bytes(200, "text/plain; charset=utf-8", b"ok\n")
            if path == "/health":
                if _qp(qs, "probe") == "1" or (self.headers.get("User-Agent") or "").lower().startswith("kube-probe/"):
                    return self._send_bytes(200, "text/plain; charset=utf-8", b"ok\n")
                st, msg = daemon.check_health_session(self.headers.get("X-Sbx-Snapshot-Token", ""), self._peer_ip())
                return self._send_bytes(200, "text/plain; charset=utf-8", b"ok\n") if st == 200 else self._fail(st, msg, extra_headers={"Retry-After": "1"} if st == 503 else None)
            if path in ("/presign/restore", "/restore"):
                if (sess := self._auth(cold_retryable=True)) is not None:
                    (self._handle_presign_restore if path == "/presign/restore" else self._handle_proxy_restore)(sess, qs)
                return
            self._fail(404, "not found")

        def _handle_presign_restore(self, sess: TenantSession, qs: dict[str, list[str]]) -> None:
            if not (resolved := self._resolve_restore_part(sess, qs)):
                return
            part, restore_key, restore_comp, size_bytes, restore_fmt, toc_size_bytes, unpacked_bytes = resolved
            if size_bytes <= 0:
                try:
                    if (headed := sess.s3.head_object(restore_key)) is not None:
                        size_bytes = headed
                except S3Error as e:
                    if e.status == 404:
                        return self._fail(404, str(e))
                    log("presign restore HEAD warning:", restore_key, e)
            try:
                s3_url = sess.s3.presign("GET", restore_key, expires=PRESIGN_TTL_SECONDS)
            except Exception as e:
                return self._fail(502, str(e))
            resp: dict[str, object] = {
                "part": part, "key": restore_key, "compression": restore_comp, "sizeBytes": size_bytes, "url": s3_url,
                **({"unpackedBytes": unpacked_bytes} if unpacked_bytes > 0 else {}),
                **_rafs_meta(restore_fmt, toc_size_bytes),
            }
            if (cg := daemon.sign_cache_url("GET", restore_key, expires=PRESIGN_TTL_SECONDS)) and (cw := daemon.sign_cache_url("WARM", restore_key, expires=PRESIGN_TTL_SECONDS, origin_url=s3_url)):
                resp["cacheUrl"], resp["cacheWarmUrl"] = cg, cw
                if pt := _build_pull_through_url(cg, cw, s3_url):
                    resp["pullThroughUrl"] = pt
            self._send_json(200, resp)

        def _send_restore_head(self, comp: str, content_len: int | str | None) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("X-Sbx-Compression", comp)
            if content_len is not None:
                self.send_header("Content-Length", str(content_len))
            else:
                self.close_connection = True
                self.send_header("Connection", "close")
            self.end_headers()

        def _handle_proxy_restore(self, sess: TenantSession, qs: dict[str, list[str]]) -> None:
            if not (resolved := self._resolve_restore_part(sess, qs)):
                return
            _, restore_key, restore_comp, size_bytes, _, _, _ = resolved
            headers_sent = False

            def handle_err(e: Exception, s3_not_found: bool = False) -> None:
                if not headers_sent:
                    self._fail(404 if s3_not_found else 502, str(e))
                else:
                    self.close_connection = True

            if size_bytes > daemon.range_threshold:
                cs = max(1, daemon.range_chunk)
                ranges = [(s, min(s + cs - 1, size_bytes - 1)) for s in range(0, size_bytes, cs)]
                try:
                    with ThreadPoolExecutor(max_workers=PROXY_RESTORE_WORKERS, thread_name_prefix="s3-get") as pool:
                        futures: dict[int, Future[tuple[bytes, int]]] = {}
                        next_sub = 0
                        def fill() -> None:
                            nonlocal next_sub
                            while next_sub < len(ranges) and len(futures) < PROXY_RESTORE_WINDOW:
                                futures[next_sub] = pool.submit(sess.s3.get_range, restore_key, *ranges[next_sub], daemon.read_timeout)
                                next_sub += 1
                        fill()
                        for idx in range(len(ranges)):
                            data, _ = futures.pop(idx).result()
                            if not headers_sent:
                                self._send_restore_head(restore_comp, size_bytes)
                                headers_sent = True
                            fill()
                            self.wfile.write(data)
                        self.wfile.flush()
                except S3Error as e:
                    handle_err(e, e.status == 404)
                except (BrokenPipeError, ConnectionResetError):
                    self.close_connection = True
                except Exception as e:
                    handle_err(e)
                return

            sent, expected_len, retries = 0, None, 0
            while True:
                conn = resp = None
                try:
                    conn, resp = sess.s3.get_stream(restore_key, start_byte=sent, read_timeout=daemon.read_timeout)
                    if not headers_sent:
                        cl = resp.headers.get("Content-Length")
                        expected_len = int(cl) if cl is not None else None
                        self._send_restore_head(restore_comp, cl)
                        headers_sent = True
                    while chunk := resp.read(STREAM_CHUNK):
                        self.wfile.write(chunk)
                        sent += len(chunk)
                    if expected_len is not None and sent < expected_len:
                        raise TimeoutError(f"truncated stream {sent}/{expected_len}")
                    self.wfile.flush()
                    return
                except S3Error as e:
                    return handle_err(e, e.status == 404)
                except (BrokenPipeError, ConnectionResetError):
                    self.close_connection = True
                    return
                except (TimeoutError, OSError, http.client.HTTPException) as e:
                    if retries < 3:
                        retries += 1
                        time.sleep(0.2 * (2 ** (retries - 1)))
                        continue
                    return handle_err(e)
                finally:
                    lib.close_quiet(resp, conn)

        def _claim_upload_slot(self, sess: TenantSession, snap_id: str, part: str, abort_ev: threading.Event | None = None, *, check_local_limit: bool = False, close: bool = False) -> bool:
            upload_key = (snap_id, part)
            with sess.lock:
                if sess.evicted:
                    self._fail(410, "Session Unknown", close=close)
                    return False
                if len(sess.presigned) >= MAX_PRESIGNED_PER_SESSION:
                    self._fail(429, "too many active presigned uploads in session", close=close)
                    return False
                if check_local_limit:
                    local_inflight = sum(1 for e in sess.presigned.values() if e.get("mode") == "local-write-through") + sum(1 for pm in sess.pending.values() for e in pm.values() if e.get("local_flushed"))
                    if local_inflight >= MAX_PENDING_LOCAL_PER_SESSION:
                        self._fail(429, "too many uncommitted local uploads in session", close=close)
                        return False
                if snap_id in sess.committed or snap_id in sess.committing or upload_key in sess.uploading or part in sess.pending.get(snap_id, {}) or upload_key in sess.presigned:
                    self._fail(409, "snapshot id already exists", close=close)
                    return False
                sess.uploading.add(upload_key)
                if abort_ev is not None:
                    sess.upload_aborts[upload_key] = abort_ev
            return True

        def _abort_s3_multipart_quiet(self, sess: TenantSession, data_key: str, upload_id: str | None) -> None:
            if upload_id is not None:
                with suppress(Exception):
                    sess.s3.abort_multipart(data_key, upload_id)

        def do_PUT(self) -> None:
            if (sess := self._auth(cold_retryable=False)) is None:
                return
            path, qs = self._query()
            if path != "/upload":
                return self._fail(404, "not found", close=True)
            snap_id, compression, part, fmt = _qp(qs, "id"), _qp(qs, "compression"), _qp(qs, "part", "upper"), _qp(qs, "format", "tar") or "tar"
            if err := sess.validate_id(snap_id):
                return self._fail(err[0], err[1], close=True)
            if msg := self._validate_upload_opts(compression, part, fmt):
                return self._fail(400, msg, close=True)
            upload_key, abort_ev = (snap_id, part), threading.Event()
            if not self._claim_upload_slot(sess, snap_id, part, abort_ev, close=True):
                return

            data_key, content_type = _upload_target(snap_id, part, compression, fmt)
            buf, futures, next_part_num, upload_id, total_bytes = bytearray(), [], 0, None, 0
            sem = threading.BoundedSemaphore(PROXY_UPLOAD_INFLIGHT)

            def check_aborted() -> None:
                if sess.evicted:
                    raise S3ConflictError(410, "Session Unknown")
                if abort_ev.is_set():
                    raise S3ConflictError(409, "upload aborted")

            def submit_part(pool: ThreadPoolExecutor, uid: str, pnum: int, data: bytes) -> None:
                sem.acquire()
                def task() -> str:
                    try:
                        return sess.s3.upload_part(data_key, uid, pnum, data)
                    finally:
                        sem.release()
                futures.append((pnum, pool.submit(task)))

            def check_failed() -> None:
                check_aborted()
                for _, fut in futures:
                    if fut.done():
                        fut.result()

            try:
                check_aborted()
                _check_s3_snap_available(sess, data_key, snap_id)
                with ThreadPoolExecutor(max_workers=PROXY_UPLOAD_WORKERS, thread_name_prefix="s3-put") as pool:
                    for chunk in self._iter_request_body():
                        check_aborted()
                        buf.extend(chunk)
                        total_bytes += len(chunk)
                        while len(buf) >= daemon.part_size:
                            check_failed()
                            upload_id = upload_id or sess.s3.create_multipart(data_key, content_type)
                            part_data = bytes(buf[: daemon.part_size])
                            del buf[: daemon.part_size]
                            next_part_num += 1
                            submit_part(pool, upload_id, next_part_num, part_data)
                    check_aborted()
                    if total_bytes == 0:
                        self._abort_s3_multipart_quiet(sess, data_key, upload_id)
                        return self._fail(400, "empty snapshot upload")
                    parts: list[tuple[int, str]] = []
                    if upload_id is None:
                        sess.s3.put_object(data_key, bytes(buf), content_type, if_none_match=True)
                    else:
                        if buf:
                            check_failed()
                            submit_part(pool, upload_id, next_part_num + 1, bytes(buf))
                        parts = sorted(((pnum, fut.result()) for pnum, fut in futures), key=lambda x: x[0])

                with sess.lock:
                    check_aborted()
                    sess.pending.setdefault(snap_id, {})[part] = {
                        "id": snap_id, "part": part, "compression": compression, "format": fmt, "data_key": data_key,
                        "size_bytes": total_bytes, "upload_id": upload_id, "parts": parts, "verified_by_proxy": True,
                    }
                self._send_json(200, {"id": snap_id, "part": part, "sizeBytes": total_bytes})
            except Exception as e:
                self._abort_s3_multipart_quiet(sess, data_key, upload_id)
                self._fail(_err_status(e), str(e), close=True)
            finally:
                with sess.lock:
                    if sess.upload_aborts.get(upload_key) is abort_ev:
                        sess.upload_aborts.pop(upload_key, None)
                        sess.uploading.discard(upload_key)

        def do_POST(self) -> None:
            if (sess := self._auth(cold_retryable=False)) is None:
                return
            path, qs = self._query()
            if path == "/presign/upload/local":
                return self._handle_presign_upload_local(sess, qs)
            routes = {"/abort": self._handle_abort, "/commit": self._handle_commit, "/presign/upload/init": self._handle_presign_upload_init, "/presign/upload/parts": self._handle_presign_upload_parts, "/presign/upload/finish": self._handle_presign_upload_finish}
            if path not in routes:
                return self._fail(404, "not found", close=True)
            snap_id = _qp(qs, "id")
            if err := sess.validate_id(snap_id):
                return self._fail(err[0], err[1], close=True)
            routes[path](sess, snap_id, qs)

        def _handle_abort(self, sess: TenantSession, snap_id: str, qs: dict[str, list[str]]) -> None:
            part_filter = _qp(qs, "part")
            if part_filter and part_filter not in ("upper", "docker"):
                return self._fail(400, "part must be upper or docker", close=True)
            to_abort, had_inflight = [], False
            with sess.lock:
                targets = (part_filter,) if part_filter else ("upper", "docker")
                if part_filter:
                    if (pm := sess.pending.get(snap_id)) and part_filter in pm:
                        to_abort.append(pm.pop(part_filter))
                        if not pm:
                            sess.pending.pop(snap_id, None)
                elif pm := sess.pending.pop(snap_id, None):
                    to_abort.extend(pm.values())
                for p in targets:
                    key = (snap_id, p)
                    if pe := sess.presigned.pop(key, None):
                        to_abort.append(pe)
                    if (ev := sess.upload_aborts.get(key)) is not None:
                        ev.set()
                        had_inflight = True
                    else:
                        sess.uploading.discard(key)
            _abort_upload_entries(sess.s3, to_abort, unpin_fn=daemon.safe_unpin_cache_blob, log_prefix="abort error:")
            self._send_json(200, {"aborted": bool(to_abort or had_inflight)})

        def _handle_presign_upload_local(self, sess: TenantSession, qs: dict[str, list[str]]) -> None:
            try:
                body = self._read_optional_json_body()
            except Exception as e:
                return self._fail(400, str(e), close=True)
            if daemon.is_shutting_down():
                return self._fail(503, "snapshot proxy shutting down")
            if not daemon.async_s3_writeback or not daemon.cache_url or not daemon.cache_key:
                return self._fail(501, "local write-through cache not configured")
            snap_id = _qp(qs, "id") or _field(body, "id", "snap_id", "snapId")
            compression = _qp(qs, "compression") or _field(body, "compression", default="zstd")
            part = _qp(qs, "part") or _field(body, "part", default="upper")
            fmt = _qp(qs, "format") or _field(body, "format", default="tar")
            if err := sess.validate_id(snap_id):
                return self._fail(err[0], err[1])
            if msg := self._validate_upload_opts(compression, part, fmt):
                return self._fail(400, msg)
            data_key, content_type = _upload_target(snap_id, part, compression, fmt)
            ok_exists, _, _ = daemon.head_cache_blob(data_key, timeout=2.0)
            if ok_exists:
                return self._fail(409, f"snapshot already exists in local cache: {snap_id}")
            if not (cache_put_url := daemon.sign_cache_route("blobs", "PUT:pending_s3", data_key, expires=PRESIGN_TTL_SECONDS, extra_query="pin=pending_s3")):
                return self._fail(501, "local write-through cache not configured")
            if not self._claim_upload_slot(sess, snap_id, part, check_local_limit=True):
                return
            with sess.lock:
                sess.presigned[(snap_id, part)] = {"id": snap_id, "part": part, "mode": "local-write-through", "compression": compression, "format": fmt, "data_key": data_key, "content_type": content_type, "upload_id": None}
            self._send_json(200, {"mode": "local-write-through", "id": snap_id, "part": part, "key": data_key, "contentType": content_type, "cachePutUrl": cache_put_url})

        def _handle_presign_upload_init(self, sess: TenantSession, snap_id: str, qs: dict[str, list[str]]) -> None:
            compression, part, mode, fmt = _qp(qs, "compression"), _qp(qs, "part", "upper"), _qp(qs, "mode", "single"), _qp(qs, "format", "tar") or "tar"
            if msg := self._validate_upload_opts(compression, part, fmt):
                return self._fail(400, msg)
            if mode not in ("single", "multipart"):
                return self._fail(400, "mode must be single or multipart")
            try:
                count = min(max(1, int(_qp(qs, "parts", "16"))), 64)
            except ValueError:
                return self._fail(400, "invalid parts count")
            upload_key = (snap_id, part)
            if not self._claim_upload_slot(sess, snap_id, part):
                return
            data_key, content_type = _upload_target(snap_id, part, compression, fmt)
            upload_id: str | None = None
            try:
                _check_s3_snap_available(sess, data_key, snap_id)
                resp: dict[str, object] = {"mode": mode, "id": snap_id, "part": part, "key": data_key, "contentType": content_type, "partSizeBytes": daemon.part_size}
                if mode == "single":
                    resp["url"] = sess.s3.presign("PUT", data_key, expires=PRESIGN_TTL_SECONDS, signed_headers={"If-None-Match": "*"})
                    resp["headers"] = {"If-None-Match": "*"}
                else:
                    upload_id = sess.s3.create_multipart(data_key, content_type)
                    resp["uploadId"] = upload_id
                    resp["partUrls"] = {str(n): sess.s3.presign("PUT", data_key, query=[("partNumber", str(n)), ("uploadId", upload_id)], expires=PRESIGN_TTL_SECONDS) for n in range(1, count + 1)}
                with sess.lock:
                    if sess.evicted:
                        raise S3ConflictError(410, "Session Unknown")
                    sess.presigned[upload_key] = {"id": snap_id, "part": part, "mode": mode, "compression": compression, "format": fmt, "data_key": data_key, "upload_id": upload_id}
                self._send_json(200, resp)
            except Exception as e:
                self._abort_s3_multipart_quiet(sess, data_key, upload_id)
                with sess.lock:
                    sess.presigned.pop(upload_key, None)
                    sess.uploading.discard(upload_key)
                self._fail(e.status if isinstance(e, S3ConflictError) else 502, str(e))

        def _handle_presign_upload_parts(self, sess: TenantSession, snap_id: str, qs: dict[str, list[str]]) -> None:
            part = _qp(qs, "part", "upper")
            if part not in ("upper", "docker"):
                return self._fail(400, "part must be upper or docker")
            try:
                start, count = int(_qp(qs, "start", "1")), int(_qp(qs, "count", "16"))
            except ValueError:
                return self._fail(400, "invalid start or count")
            if not (1 <= start <= 10000 and 1 <= count <= 64):
                return self._fail(400, "start/count out of range")
            with sess.lock:
                if sess.evicted:
                    return self._fail(410, "Session Unknown")
                entry = sess.presigned.get((snap_id, part))
            if not entry:
                return self._fail(404, "no active presigned upload for id/part")
            if entry["mode"] != "multipart" or not entry.get("upload_id"):
                return self._fail(400, "upload is not multipart")
            self._send_json(200, {"partUrls": {str(n): sess.s3.presign("PUT", entry["data_key"], query=[("partNumber", str(n)), ("uploadId", entry["upload_id"])], expires=PRESIGN_TTL_SECONDS) for n in range(start, min(10000, start + count - 1) + 1)}})

        def _handle_presign_upload_finish(self, sess: TenantSession, snap_id: str, qs: dict[str, list[str]]) -> None:
            part = _qp(qs, "part", "upper")
            if part not in ("upper", "docker"):
                return self._fail(400, "part must be upper or docker", close=True)
            try:
                body = self._read_json_body()
                size_bytes = _pos_int(body.get("sizeBytes"), "sizeBytes")
                if size_bytes is None:
                    raise ValueError("sizeBytes must be a positive integer")
                toc_size_bytes = _pos_int(body.get("tocSizeBytes"), "tocSizeBytes")
            except Exception as e:
                return self._fail(_err_status(e, conflict_attr=False), str(e), close=True)
            upload_key = (snap_id, part)
            with sess.lock:
                if sess.evicted:
                    return self._fail(410, "Session Unknown")
                if not (raw_entry := sess.presigned.get(upload_key)):
                    return self._fail(404, "no active presigned upload for id/part")
                entry = dict(raw_entry)

            mode, parts = entry["mode"], []
            if mode == "multipart":
                raw_parts = body.get("parts")
                if not isinstance(raw_parts, list) or not raw_parts:
                    return self._fail(400, "parts list required for multipart upload")
                seen: set[int] = set()
                for item in raw_parts:
                    if not isinstance(item, dict):
                        return self._fail(400, "invalid part entry")
                    pnum, etag = item.get("partNumber"), item.get("etag")
                    etag_str = etag.strip() if isinstance(etag, str) else ""
                    if not isinstance(pnum, int) or isinstance(pnum, bool) or not (1 <= pnum <= 10000) or pnum in seen or not ETAG_RE.match(etag_str):
                        return self._fail(400, "invalid partNumber or etag")
                    seen.add(pnum)
                    parts.append((pnum, etag_str))
                parts.sort(key=lambda pair: pair[0])
            elif mode == "local-write-through":
                ok, actual_size, _ = daemon.head_cache_blob(entry["data_key"])
                if not ok:
                    return self._fail(400, "uploaded object missing in local cache")
                if actual_size is not None and (actual_size <= 0 or actual_size != size_bytes):
                    return self._fail(400, f"sizeBytes mismatch with local cache object ({size_bytes} != {actual_size})")
            else:
                try:
                    actual_size = sess.s3.head_object(entry["data_key"])
                except S3Error as e:
                    return self._fail(400 if e.status in (403, 404) else 502, "uploaded object missing in S3" if e.status in (403, 404) else str(e))
                if actual_size is not None and (actual_size <= 0 or actual_size != size_bytes):
                    return self._fail(400, f"sizeBytes mismatch with S3 object ({size_bytes} != {actual_size})")

            with sess.lock:
                if sess.evicted:
                    return self._fail(410, "Session Unknown")
                if upload_key not in sess.presigned:
                    return self._fail(409, "upload already finalized or aborted")
                sess.presigned.pop(upload_key, None)
                sess.uploading.discard(upload_key)
                sess.pending.setdefault(snap_id, {})[part] = {
                    "id": snap_id, "part": part, "compression": entry["compression"], "format": _layer_fmt(entry, entry["data_key"]),
                    "data_key": entry["data_key"], "size_bytes": size_bytes, "upload_id": entry.get("upload_id"), "parts": parts,
                    "verified_by_proxy": False, "local_flushed": mode == "local-write-through",
                    **({"toc_size_bytes": toc_size_bytes} if toc_size_bytes is not None else {}),
                }
            self._send_json(200, {"id": snap_id, "part": part, "sizeBytes": size_bytes})

        def _handle_commit(self, sess: TenantSession, snap_id: str, qs: dict[str, list[str]]) -> None:
            try:
                body = self._read_optional_json_body()
            except Exception as e:
                return self._fail(400, str(e), close=True)
            is_exit, kind = _qp(qs, "exit") == "1", _qp(qs, "kind", "base")
            docker_mode_raw, docker_digest = _qp(qs, "docker"), _qp(qs, "docker_digest")
            pos_q = lambda k: max(0, _parse_int(_qp(qs, k).strip(), 0))
            if kind not in ("base", "delta"):
                return self._fail(400, "kind must be base or delta")
            if kind == "delta" and not sess.restore_base:
                return self._fail(400, "delta commit requires restore_base")
            if docker_mode_raw and docker_mode_raw not in ("none", "inherit", "new"):
                return self._fail(400, "docker must be none, inherit, or new")
            if not daemon.try_begin_commit():
                return self._fail(503, "snapshot proxy shutting down")
            try:
                self._handle_commit_inner(sess, snap_id, body, kind, docker_mode_raw, docker_digest, is_exit, upper_unpacked_bytes=pos_q("unpacked_bytes"), docker_unpacked_bytes=pos_q("docker_unpacked_bytes"))
            finally:
                daemon.end_commit()

        def _check_session_commit_state(self, sess: TenantSession, snap_id: str, is_exit: bool) -> bool:
            if sess.evicted:
                self._fail(410, "Session Unknown")
                return False
            if snap_id in sess.committed:
                self._send_json(200, sess.committed[snap_id]) if is_exit else self._fail(409, "snapshot already committed")
                return False
            return True

        def _parse_local_flushed_keys(self, snap_id: str, body: dict) -> dict[str, tuple[str, str, str]] | None:
            if (raw_local_keys := body.get("localFlushedKeys")) is None:
                return {}
            if not isinstance(raw_local_keys, list):
                self._fail(400, "localFlushedKeys must be a list")
                return None
            allowed = {
                f"snapshots/{snap_id}.tar.zst": ("upper", "zstd", "tar"), f"snapshots/{snap_id}.tar.gz": ("upper", "gzip", "tar"),
                f"snapshots/{snap_id}.rafs": ("upper", "zstd", "rafs"),
                f"snapshots/{snap_id}.docker.tar.zst": ("docker", "zstd", "tar"), f"snapshots/{snap_id}.docker.tar.gz": ("docker", "gzip", "tar"),
            }
            explicit: dict[str, tuple[str, str, str]] = {}
            for raw_k in raw_local_keys:
                if not isinstance(raw_k, str) or not (k := raw_k.strip()):
                    return self._fail(400, "localFlushedKeys entries must be non-empty strings")  # type: ignore[return-value]
                if (mapped := allowed.get(k)) is None:
                    return self._fail(403, f"localFlushedKeys key does not belong to snapshot {snap_id}: {k}")  # type: ignore[return-value]
                p_name, comp_n, fmt_n = mapped
                if p_name in explicit and explicit[p_name][0] != k:
                    return self._fail(400, f"duplicate localFlushedKeys for part {p_name}")  # type: ignore[return-value]
                explicit[p_name] = (k, comp_n, fmt_n)
            return explicit

        def _build_commit_manifest(
            self, sess: TenantSession, snap_id: str, kind: str, upper_entry: dict, docker_entry: dict | None,
            docker_mode: str, docker_digest: str, now: str, upper_unpacked_bytes: int, docker_unpacked_bytes: int,
        ) -> tuple[dict[str, object], str, str]:
            upper_fmt, upper_toc_sz = _layer_fmt(upper_entry, upper_entry["data_key"]), int(upper_entry.get("toc_size_bytes") or 0)
            manifest: dict[str, object] = {
                "version": 2, "kind": kind, "id": snap_id, "image": sess.image, "arch": sess.arch, "compression": upper_entry["compression"],
                "dataKey": upper_entry["data_key"], "sizeBytes": int(upper_entry["size_bytes"]), "sandbox": sess.sandbox, "createdAt": now,
                **({"unpackedBytes": upper_unpacked_bytes} if upper_unpacked_bytes > 0 else {}),
                **_rafs_meta(upper_fmt, upper_toc_sz),
                **({"cacheNode": daemon.node_name} if daemon.node_name else {}),
            }
            base_id = ""
            if kind == "delta" and (rb := sess.restore_base) is not None:
                base_id = str(rb["id"])
                manifest["base"] = {
                    "id": base_id, "dataKey": rb["data_key"], "compression": rb["compression"], "sizeBytes": int(rb.get("size_bytes") or 0),
                    **({"unpackedBytes": int(rb["unpacked_bytes"])} if int(rb.get("unpacked_bytes") or 0) > 0 else {}),
                    **_rafs_meta(_layer_fmt(rb, rb["data_key"]), int(rb.get("toc_size_bytes") or 0)),
                }
            docker_owner = ""
            if docker_mode == "new" and docker_entry is not None:
                docker_owner = snap_id
                manifest.update({"dockerKey": docker_entry["data_key"], "dockerCompression": docker_entry["compression"], "dockerSizeBytes": int(docker_entry["size_bytes"]), "dockerOwner": docker_owner})
                if docker_unpacked_bytes > 0:
                    manifest["dockerUnpackedBytes"] = docker_unpacked_bytes
                if docker_digest:
                    manifest["dockerDigest"] = docker_digest
            elif docker_mode == "inherit" and (rd := sess.restore_docker) is not None:
                docker_owner = str(rd.get("owner") or "")
                manifest.update({"dockerKey": str(rd["key"]), "dockerCompression": str(rd.get("compression") or upper_entry["compression"]), "dockerSizeBytes": int(rd.get("size_bytes") or 0)})
                if int(rd.get("unpacked_bytes") or 0) > 0:
                    manifest["dockerUnpackedBytes"] = int(rd["unpacked_bytes"])
                if docker_owner:
                    manifest["dockerOwner"] = docker_owner
                if rd.get("digest"):
                    manifest["dockerDigest"] = str(rd["digest"])
            return manifest, base_id, docker_owner

        def _handle_commit_inner(
            self, sess: TenantSession, snap_id: str, body: dict, kind: str, docker_mode_raw: str, docker_digest: str, is_exit: bool, *, upper_unpacked_bytes: int = 0, docker_unpacked_bytes: int = 0,
        ) -> None:
            try:
                commit_toc_size = _pos_int(body.get("tocSizeBytes"), "tocSizeBytes")
            except ValueError as e:
                return self._fail(400, str(e))
            if (keys_to_head := self._parse_local_flushed_keys(snap_id, body)) is None:
                return
            resume_exit_only = False
            resume_exit_at = ""
            resume_res: dict[str, object] = {}
            with sess.lock:
                if not self._check_session_commit_state(sess, snap_id, is_exit):
                    return
                if snap_id in sess.committing:
                    return self._fail(409, "commit already in progress")
                pend_map = sess.pending.get(snap_id) or {}
                pend_upper = pend_map.get("upper")
                if pend_upper is not None and pend_upper.get("manifest_written"):
                    if not is_exit:
                        return self._fail(400, "manifest already committed for exit snapshot; retry with exit=1")
                    resume_exit_only = True
                    resume_exit_at = str(pend_upper.get("exit_created_at") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
                    resume_res = dict(pend_upper.get("commit_res") or {"snapshot": f"nitro:s3:{snap_id}"})
                else:
                    for p_name, (dkey, _, _) in keys_to_head.items():
                        pend_e = pend_map.get(p_name)
                        pres_e = sess.presigned.get((snap_id, p_name))
                        valid_pend = pend_e is not None and (pend_e.get("local_flushed") or pend_e.get("mode") == "local-write-through") and pend_e.get("data_key") == dkey
                        valid_pres = pres_e is not None and pres_e.get("mode") == "local-write-through" and pres_e.get("data_key") == dkey
                        if not (valid_pend or valid_pres):
                            return self._fail(400, f"localFlushedKeys key was not presigned as local-write-through: {dkey}")
                    for p_name, p_entry in pend_map.items():
                        if p_entry.get("local_flushed"):
                            dk_p = str(p_entry["data_key"])
                            keys_to_head.setdefault(p_name, (dk_p, str(p_entry["compression"]), _layer_fmt(p_entry, dk_p)))
                    if keys_to_head and (not daemon.cache_url or not daemon.cache_key):
                        return self._fail(501, "local write-through cache not configured")
                sess.committing.add(snap_id)

            if resume_exit_only:
                try:
                    sess.s3.put_object(
                        f"exits/{sess.pod_name}/{sess.boot}.json",
                        json.dumps({"snapshot": f"nitro:s3:{snap_id}", "createdAt": resume_exit_at}).encode("utf-8"),
                        "application/json",
                        if_none_match=True,
                    )
                    with sess.lock:
                        sess.pending.pop(snap_id, None)
                        sess.committed[snap_id] = resume_res
                        while len(sess.committed) > MAX_COMMITTED_PER_SESSION:
                            sess.committed.pop(next(iter(sess.committed)))
                    daemon._sync_session_checkpoint(sess.session_id)
                    return self._send_json(200, resume_res)
                except Exception as e:
                    if isinstance(e, (S3ConflictError, ValueError)):
                        with sess.lock:
                            sess.pending.pop(snap_id, None)
                    else:
                        log("exit commit retry error:", snap_id, repr(e))
                    return self._fail(_err_status(e), str(e))
                finally:
                    with sess.lock:
                        sess.committing.discard(snap_id)

            try:
                verified_local: dict[str, tuple[str, str, str, int]] = {}
                for p_name, (dkey, comp_n, fmt_n) in keys_to_head.items():
                    ok_head, cl_val, pinned = daemon.head_cache_blob(dkey, timeout=5.0)
                    if not ok_head or cl_val is None or cl_val <= 0:
                        return self._fail(404, f"local blob not found in cache: {dkey}")
                    if pinned != "pending_s3" and not daemon.pin_cache_blob(dkey, kind="pending_s3", timeout=5.0):
                        return self._fail(507, f"could not pin local blob pending_s3: {dkey}")
                    verified_local[p_name] = (dkey, comp_n, fmt_n, cl_val)

                with sess.lock:
                    if not self._check_session_commit_state(sess, snap_id, is_exit):
                        return
                    parts_map = {p_k: dict(p_v) for p_k, p_v in (sess.pending.get(snap_id) or {}).items()}
                    for p_name, (dkey, comp_n, fmt_n, cl_val) in verified_local.items():
                        if (existing := parts_map.get(p_name)) is not None:
                            if existing["data_key"] != dkey:
                                return self._fail(400, f"localFlushedKeys mismatch for part {p_name}")
                            existing["local_flushed"] = True
                            existing.setdefault("format", fmt_n)
                            if int(existing.get("size_bytes") or 0) <= 0:
                                existing["size_bytes"] = cl_val
                        else:
                            parts_map[p_name] = {"id": snap_id, "part": p_name, "compression": comp_n, "format": fmt_n, "data_key": dkey, "size_bytes": cl_val, "upload_id": None, "parts": [], "verified_by_proxy": False, "local_flushed": True}
                    if "upper" not in parts_map:
                        return self._fail(404, "no pending upload for id")
                    if commit_toc_size is not None and not parts_map["upper"].get("toc_size_bytes"):
                        parts_map["upper"]["toc_size_bytes"] = commit_toc_size
                    docker_mode = docker_mode_raw or ("new" if "docker" in parts_map else "none")
                    if docker_mode == "new" and "docker" not in parts_map:
                        return self._fail(400, "docker=new requires a pending docker upload")
                    if docker_mode == "inherit" and not sess.restore_docker:
                        return self._fail(400, "docker=inherit requires a restored docker archive")

                upper_entry = parts_map["upper"]
                docker_entry = parts_map.get("docker") if docker_mode == "new" else None
                discarded_docker = parts_map.get("docker") if docker_mode != "new" else None
                uncompleted = [e for e in (upper_entry, docker_entry) if e is not None]
                completed_entries: set[str] = set()
                staged_wb_keys: list[str] = []
                manifest_written = False
                saved_exit_at = ""
                saved_commit_res: dict[str, object] = {}

                def cleanup_failed_commit(exc: Exception) -> None:
                    (daemon.start_s3_writebacks if manifest_written else daemon.rollback_s3_writebacks)(staged_wb_keys)
                    if manifest_written and is_exit and not isinstance(exc, (S3ConflictError, ValueError)):
                        retry_entry = {
                            "id": snap_id, "part": "upper", "compression": upper_entry["compression"],
                            "format": _layer_fmt(upper_entry, upper_entry["data_key"]), "data_key": upper_entry["data_key"],
                            "size_bytes": int(upper_entry["size_bytes"]), "upload_id": None, "parts": [],
                            "verified_by_proxy": True, "local_flushed": False, "manifest_written": True,
                            "exit_created_at": saved_exit_at, "commit_res": saved_commit_res,
                        }
                        with sess.lock:
                            sess.pending[snap_id] = {"upper": retry_entry}
                            for p_done in ("upper", "docker"):
                                sess.presigned.pop((snap_id, p_done), None)
                                if (snap_id, p_done) not in sess.upload_aborts:
                                    sess.uploading.discard((snap_id, p_done))
                        if discarded_docker is not None:
                            _abort_upload_entries(sess.s3, [discarded_docker], unpin_fn=daemon.safe_unpin_cache_blob, log_prefix="discard docker:")
                        return
                    unrecoverable = manifest_written or isinstance(exc, (S3ConflictError, ValueError))
                    if not unrecoverable:
                        return
                    for e in uncompleted:
                        if e.get("upload_id") and e["part"] not in completed_entries:
                            self._abort_s3_multipart_quiet(sess, e["data_key"], e["upload_id"])
                        elif not manifest_written and e.get("local_flushed"):
                            daemon.safe_unpin_cache_blob(str(e["data_key"]), kind="pending_s3")
                    with sess.lock:
                        sess.pending.pop(snap_id, None)
                        for p_done in ("upper", "docker"):
                            sess.presigned.pop((snap_id, p_done), None)
                            if (snap_id, p_done) not in sess.upload_aborts:
                                sess.uploading.discard((snap_id, p_done))

                try:
                    if any(not e.get("local_flushed") and e.get("upload_id") for e in uncompleted) and sess.s3.object_exists(f"snapshots/{snap_id}.json"):
                        raise S3ConflictError(409, f"S3 key already exists: snapshots/{snap_id}.json")
                    if is_exit and not sess.boot:
                        raise ValueError("session missing boot id for exit record")
                    for e in uncompleted:
                        if not e.get("local_flushed") and e.get("upload_id"):
                            sess.s3.complete_multipart(e["data_key"], e["upload_id"], e["parts"])
                            with sess.lock:
                                if (pend_cur := (sess.pending.get(snap_id) or {}).get(e["part"])) is not None:
                                    pend_cur["upload_id"] = None
                        completed_entries.add(e["part"])
                        if not e.get("local_flushed") and not e.get("verified_by_proxy"):
                            if (headed := sess.s3.head_object(e["data_key"])) is not None and (headed <= 0 or headed != int(e["size_bytes"])):
                                raise ValueError(f"sizeBytes mismatch with S3 object for {e['part']} ({e['size_bytes']} != {headed})")
                    with sess.lock:
                        if sess.evicted:
                            raise S3ConflictError(410, "Session Unknown")

                    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                    manifest, base_id, docker_owner = self._build_commit_manifest(sess, snap_id, kind, upper_entry, docker_entry, docker_mode, docker_digest, now, upper_unpacked_bytes, docker_unpacked_bytes)
                    wb_items = [
                        {
                            "bucket": sess.bucket, "region": sess.region, "key": str(e["data_key"]), "sizeBytes": int(e["size_bytes"]),
                            "contentType": "application/octet-stream" if _layer_fmt(e, e["data_key"]) == "rafs" else ("application/zstd" if e["compression"] == "zstd" else "application/gzip"),
                        }
                        for e in uncompleted if e.get("local_flushed")
                    ]
                    staged_wb_keys = daemon.stage_s3_writebacks(wb_items)
                    for ref_id in sorted({r for r in (base_id, docker_owner) if r and r != snap_id}):
                        sess.s3.put_object(f"refs/{ref_id}/{snap_id}", b"", "application/octet-stream", if_none_match=False)
                    sess.s3.put_object(f"snapshots/{snap_id}.json", json.dumps(manifest).encode("utf-8"), "application/json", if_none_match=True)
                    manifest_written = True
                    full_id = f"nitro:s3:{snap_id}"
                    flushed_keys = [str(e["data_key"]) for e in uncompleted if e.get("local_flushed")]
                    res: dict[str, object] = {
                        "snapshot": full_id, "sizeBytes": int(upper_entry["size_bytes"]), "kind": kind, "dataKey": upper_entry["data_key"],
                        **_rafs_meta(_layer_fmt(upper_entry, upper_entry["data_key"]), int(upper_entry.get("toc_size_bytes") or 0)),
                        **({"base": {"id": manifest["base"]["id"], "dataKey": manifest["base"]["dataKey"]}} if isinstance(manifest.get("base"), dict) else {}),  # type: ignore[index]
                        **({"dockerKey": manifest["dockerKey"]} if "dockerKey" in manifest else {}),
                        **({"localFlushedKeys": flushed_keys} if flushed_keys else {}),
                    }
                    saved_exit_at, saved_commit_res = now, res
                    if is_exit:
                        sess.s3.put_object(f"exits/{sess.pod_name}/{sess.boot}.json", json.dumps({"snapshot": full_id, "createdAt": now}).encode("utf-8"), "application/json", if_none_match=True)

                    if flushed_keys:
                        daemon.start_s3_writebacks(flushed_keys)
                    for e in uncompleted:
                        if not e.get("local_flushed"):
                            daemon.warm_cache_blob(sess.s3, str(e["data_key"]), timeout=1.0)
                    with sess.lock:
                        sess.pending.pop(snap_id, None)
                        for p_done in ("upper", "docker"):
                            sess.presigned.pop((snap_id, p_done), None)
                            if (snap_id, p_done) not in sess.upload_aborts:
                                sess.uploading.discard((snap_id, p_done))
                        sess.committed[snap_id] = res
                        while len(sess.committed) > MAX_COMMITTED_PER_SESSION:
                            sess.committed.pop(next(iter(sess.committed)))
                    if discarded_docker is not None:
                        _abort_upload_entries(sess.s3, [discarded_docker], unpin_fn=daemon.safe_unpin_cache_blob, log_prefix="discard docker:")
                    daemon._sync_session_checkpoint(sess.session_id)
                    self._send_json(200, res)
                except Exception as e:
                    if not isinstance(e, (S3ConflictError, ValueError)):
                        log("commit error:", snap_id, repr(e))
                    cleanup_failed_commit(e)
                    self._fail(_err_status(e), str(e))
            finally:
                with sess.lock:
                    sess.committing.discard(snap_id)

    return SandboxHandler


def make_admin_handler(daemon: DaemonState) -> type[BaseHTTPRequestHandler]:
    class AdminHandler(_BaseHttpHandler):
        _log_tag = "admin"

        def _dispatch(self, method: str) -> None:
            ts_hdr, sig_hdr = self.headers.get("X-Sbx-Timestamp"), self.headers.get("X-Sbx-Signature")
            ok_pre, err_pre = lib.precheck_admin_headers(ts_hdr, sig_hdr)
            if not ok_pre:
                return self._fail(401, err_pre, close=True)
            try:
                raw_body = lib.read_sync_http_body(self.rfile, self.headers, max_bytes=MAX_JSON_BODY)
            except Exception as e:
                return self._fail(413 if isinstance(e, lib.PayloadTooLargeError) else 400, str(e), close=True)
            ok, err = lib.verify_admin_hmac(daemon.hmac_key, method, self.path, raw_body, ts_hdr, sig_hdr)
            if not ok:
                return self._fail(401, err, close=True)

            path = urllib.parse.urlsplit(self.path).path
            if method == "GET" and path == "/admin/health":
                return self._send_json(200, {"ok": True, "bootId": daemon.boot_id, "sessions": daemon.active_count(), "hasCredentialsSource": daemon.creds.has_source()})
            if method == "GET" and path == "/admin/pending-uploads":
                pending = daemon.pending_uploads_snapshot()
                return self._send_json(200, {"pending": pending, "count": len(pending)})
            if method == "POST" and path == "/admin/sessions/bulk":
                try:
                    body = json.loads(raw_body.decode("utf-8")) if raw_body.strip() else {}
                except ValueError as e:
                    return self._fail(400, f"invalid json: {e}")
                if isinstance(body, list):
                    specs, replace = body, False
                elif isinstance(body, dict) and isinstance(body.get("sessions"), list):
                    specs, replace = body["sessions"], bool(body.get("replace", False))
                else:
                    return self._fail(400, "expected {sessions: [...]} or [...] ")
                try:
                    added, total = daemon.bulk_sessions(specs, replace=replace)
                    return self._send_json(200, {"ok": True, "count": added, "sessions": total})
                except ValueError as e:
                    return self._fail(400, str(e))
            if path.startswith("/admin/sessions/"):
                session_id = urllib.parse.unquote(path[len("/admin/sessions/") :]).strip()
                if not session_id or "/" in session_id:
                    return self._fail(400, "invalid sessionId")
                if method == "PUT":
                    try:
                        _, count = daemon.upsert_session(session_id, _parse_json_obj(raw_body))
                        return self._send_json(200, {"ok": True, "sessionId": session_id, "sessions": count})
                    except ValueError as e:
                        return self._fail(400, str(e))
                if method == "DELETE":
                    return self._send_json(200, {"ok": True, "sessionId": session_id, "deleted": daemon.delete_session(session_id)})
            self._fail(404, "not found")

        def do_GET(self) -> None: self._dispatch("GET")
        def do_PUT(self) -> None: self._dispatch("PUT")
        def do_POST(self) -> None: self._dispatch("POST")
        def do_DELETE(self) -> None: self._dispatch("DELETE")

    return AdminHandler


def run_daemon(cfg_path: str) -> None:
    with open(cfg_path, encoding="utf-8") as f:
        cfg = json.load(f)
    if not (hmac_key := lib.load_secret_key(cfg, "hmac_key", "hmac_key_file")):
        raise SystemExit("snapshot-daemon: hmac_key or hmac_key_file is required")
    creds = CredentialProvider(str(cfg.get("region") or os.environ.get("AWS_REGION") or "us-east-1"))
    daemon = DaemonState(cfg, creds, hmac_key)
    daemon.load_checkpoint()

    listen, admin_listen = str(cfg.get("listen") or "0.0.0.0"), str(cfg.get("admin_listen") or cfg.get("listen") or "0.0.0.0")
    port = int(cfg.get("port") if cfg.get("port") is not None else 8080)
    admin_port = int(cfg.get("admin_port") if cfg.get("admin_port") is not None else 8081)
    data_server = lib.ReusableThreadingHTTPServer((listen, port), make_sandbox_handler(daemon))
    admin_server = lib.ReusableThreadingHTTPServer((admin_listen, admin_port), make_admin_handler(daemon))
    stop_event = threading.Event()

    def on_signal(signum: int) -> None:
        log("received signal", signum, "shutting down")
        daemon.begin_shutdown()
        stop_event.set()
        for srv in (data_server, admin_server):
            threading.Thread(target=srv.shutdown, daemon=True).start()

    stop_sig = lib.install_signal_pipe_shutdown(on_signal)

    def bg_warm() -> None:
        warm_ok, creds_ms, warm_err = creds.warm()
        log(f"creds warmup ok={1 if warm_ok else 0} ms={creds_ms}")
        if not warm_ok:
            log("creds warmup warning:", warm_err)
        daemon.resolve_cache_url()

    threading.Thread(target=bg_warm, name="bg-warm", daemon=True).start()
    reaper_interval = float(cfg.get("reaper_interval_seconds") or 30.0)
    def reaper() -> None:
        while not stop_event.wait(reaper_interval):
            try:
                daemon.reap_expired()
                daemon.requeue_stalled_writebacks()
            except Exception as e:
                log("reaper error:", e)
    threading.Thread(target=reaper, name="ttl-reaper", daemon=True).start()
    start_k8s_pod_watch(daemon, stop_event, cfg)

    actual_data_port, actual_admin_port = data_server.server_address[1], admin_server.server_address[1]
    threading.Thread(target=admin_server.serve_forever, name="admin-http", daemon=True).start()
    if isinstance(ready_file := cfg.get("ready_file"), str) and ready_file:
        tmp_ready = f"{ready_file}.{os.getpid()}.tmp"
        with open(tmp_ready, "w", encoding="utf-8") as f:
            json.dump({"port": actual_data_port, "adminPort": actual_admin_port, "bootId": daemon.boot_id}, f)
        os.replace(tmp_ready, ready_file)

    log("ready", f"data={listen}:{actual_data_port}", f"admin={admin_listen}:{actual_admin_port}", f"bootId={daemon.boot_id}", f"sessions={daemon.active_count()}")
    try:
        data_server.serve_forever()
    finally:
        daemon.begin_shutdown()
        stop_event.set()
        stop_sig()
        admin_server.shutdown()
        raw_drain = cfg.get("drain_timeout_seconds")
        deadline = time.monotonic() + max(0.0, min(105.0, float(raw_drain if raw_drain is not None else 105.0)))
        if (left := daemon.wait_active_commits(timeout=min(30.0, max(0.0, deadline - time.monotonic())))) > 0:
            log(f"shutdown proceeding with {left} active commit(s) still running")
        left = daemon.drain_pending_uploads(timeout=max(0.0, deadline - time.monotonic()))
        daemon.abort_all()
        data_server.server_close()
        admin_server.server_close()
        if left > 0:
            sys.stdout.flush()
            sys.stderr.flush()
            os._exit(0)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: snapshot-daemon.py <config.json>")
    run_daemon(sys.argv[1])
