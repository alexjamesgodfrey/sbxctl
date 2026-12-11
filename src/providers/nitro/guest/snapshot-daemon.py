#!/usr/bin/env python3
"""Multi-tenant Snapshot Proxy DaemonSet for AWS Nitro Sandboxes.

Replaces per-sandbox `<pod>-snapshot` companion pods with one shared daemon per node:
- Sandbox data port (default :8080): serves /health, /presign/restore, /restore, /upload,
  /presign/upload/{init,parts,finish}, /commit, /abort with dual authentication
  (constant-time X-Sbx-Snapshot-Token AND peer_ip == session.podIp) and strict per-session
  S3 key / snap_id scoping.
- Admin port (default :8081): HMAC-SHA256 authenticated session CRUD:
    GET    /admin/health
    PUT    /admin/sessions/{sessionId}
    POST   /admin/sessions/bulk
    DELETE /admin/sessions/{sessionId}
- Single shared warm EKS Pod Identity CredentialProvider reused across all sessions.
- Authenticated encrypted tmpfs crash-recovery checkpoint (mode 0600, stdlib only).
- Background 30s TTL reaper + optional node-scoped K8s Pod watch eviction thread.

Python 3.12 standard library only (runs on public.ecr.aws/docker/library/python:3.12-slim-bookworm).
"""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import hmac
import http.client
from http.server import BaseHTTPRequestHandler
import ipaddress
import json
import os
import re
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
from sbx_daemon_lib import (  # noqa: F401 - re-exported for unit tests
    CHECKPOINT_MAGIC,
    decrypt_checkpoint,
    encrypt_checkpoint,
    verify_admin_hmac,
)


SNAP_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,80}\Z")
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
PROXY_UPLOAD_WORKERS = 4
PROXY_UPLOAD_INFLIGHT = 4
PROXY_RESTORE_WORKERS = 4
PROXY_RESTORE_WINDOW = 6
MAX_JSON_BODY = 16 * 1024 * 1024
PRESIGN_TTL_SECONDS = 900
MAX_TTL_SECONDS = 86_400
DEFAULT_TTL_SECONDS = 86_400
EVICTED_HISTORY_MAX = 4096
EVICTED_HISTORY_TTL = 3600.0
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()

POD_IDENTITY_HTTP_HOSTS = frozenset({"169.254.170.23", "169.254.170.2", "fd00:ec2::23"})

log = lib.make_logger("snapshot-daemon")


def aws_encode(value: str, encode_slash: bool = True) -> str:
    return urllib.parse.quote(value, safe="" if encode_slash else "/")


def parse_iso_epoch(raw: str | None) -> float | None:
    if not raw:
        return None
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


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
        self._generation = 0

    def warm(self, attempts: int = 4) -> tuple[bool, int, str]:
        t0 = time.monotonic()
        last_err = ""
        for i in range(attempts):
            try:
                self.get(force_refresh=(i > 0))
                return True, int((time.monotonic() - t0) * 1000), ""
            except Exception as e:
                last_err = str(e)
                if i + 1 < attempts:
                    time.sleep(0.2 * (2**i))
        return False, int((time.monotonic() - t0) * 1000), last_err

    def get_versioned(
        self,
        *,
        force_refresh: bool = False,
        refresh_if_generation: int | None = None,
    ) -> tuple[str, str, str | None, int]:
        with self._lock:
            now = time.time()
            need_refresh = force_refresh and (
                refresh_if_generation is None or self._generation == refresh_if_generation
            )
            if not need_refresh and self._cached is not None:
                ak, sk, tok, exp = self._cached
                if exp is None or exp - now > 300:
                    return ak, sk, tok, self._generation
            ak, sk, tok, exp = self._fetch()
            self._cached = (ak, sk, tok, exp)
            self._generation += 1
            return ak, sk, tok, self._generation

    def get(self, force_refresh: bool = False) -> tuple[str, str, str | None]:
        ak, sk, tok, _ = self.get_versioned(force_refresh=force_refresh)
        return ak, sk, tok

    def _fetch(self) -> tuple[str, str, str | None, float | None]:
        full_uri = os.environ.get("AWS_CONTAINER_CREDENTIALS_FULL_URI", "").strip()
        if full_uri:
            return self._fetch_pod_identity(full_uri)
        web_token_file = os.environ.get("AWS_WEB_IDENTITY_TOKEN_FILE", "").strip()
        role_arn = os.environ.get("AWS_ROLE_ARN", "").strip()
        if web_token_file and role_arn:
            return self._fetch_irsa(web_token_file, role_arn)
        ak = os.environ.get("AWS_ACCESS_KEY_ID", "").strip()
        sk = os.environ.get("AWS_SECRET_ACCESS_KEY", "").strip()
        if ak and sk:
            tok = os.environ.get("AWS_SESSION_TOKEN", "").strip() or None
            return ak, sk, tok, None
        raise RuntimeError("no AWS credentials found (Pod Identity, IRSA, or env)")

    def _fetch_pod_identity(self, uri: str) -> tuple[str, str, str | None, float | None]:
        parsed = _validate_pod_identity_uri(uri)
        token_file = os.environ.get("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE", "").strip()
        if token_file:
            with open(token_file, encoding="utf-8") as f:
                auth_token = f.read().strip()
        else:
            auth_token = os.environ.get("AWS_CONTAINER_AUTHORIZATION_TOKEN", "").strip()
        headers = {"Authorization": auth_token} if auth_token else {}
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        conn = self._connect(parsed.scheme, parsed.hostname or "", parsed.port, timeout=5.0)
        try:
            conn.request("GET", path, headers=headers)
            resp = conn.getresponse()
            body = resp.read()
            if resp.status != 200:
                raise RuntimeError(f"Pod Identity returned HTTP {resp.status}: {body.decode(errors='replace')[:200]}")
            data = json.loads(body.decode("utf-8"))
        finally:
            conn.close()
        ak = data.get("AccessKeyId", "")
        sk = data.get("SecretAccessKey", "")
        if not ak or not sk:
            raise RuntimeError("Pod Identity response missing AccessKeyId/SecretAccessKey")
        return ak, sk, data.get("Token") or None, parse_iso_epoch(data.get("Expiration"))

    def _fetch_irsa(self, token_file: str, role_arn: str) -> tuple[str, str, str | None, float | None]:
        with open(token_file, encoding="utf-8") as f:
            web_token = f.read().strip()
        sts_url = os.environ.get("AWS_STS_ENDPOINT_URL", "").strip() or f"https://sts.{self.region}.amazonaws.com/"
        parsed = urllib.parse.urlsplit(sts_url)
        form = urllib.parse.urlencode(
            {
                "Action": "AssumeRoleWithWebIdentity",
                "Version": "2011-06-15",
                "RoleArn": role_arn,
                "RoleSessionName": "sbx-snapshot-daemon",
                "WebIdentityToken": web_token,
            }
        ).encode("utf-8")
        conn = self._connect(parsed.scheme, parsed.hostname or "", parsed.port, timeout=5.0)
        try:
            path = parsed.path or "/"
            conn.request("POST", path, body=form, headers={"Content-Type": "application/x-www-form-urlencoded"})
            resp = conn.getresponse()
            body = resp.read()
            if resp.status != 200:
                raise RuntimeError(f"STS AssumeRoleWithWebIdentity HTTP {resp.status}: {body.decode(errors='replace')[:200]}")
            root = ET.fromstring(body)
        finally:
            conn.close()
        ak = self._xml_text(root, "AccessKeyId")
        sk = self._xml_text(root, "SecretAccessKey")
        tok = self._xml_text(root, "SessionToken") or None
        exp = parse_iso_epoch(self._xml_text(root, "Expiration") or None)
        if not ak or not sk:
            raise RuntimeError("STS AssumeRoleWithWebIdentity missing Credentials")
        return ak, sk, tok, exp

    @staticmethod
    def _xml_text(root: ET.Element, tag: str) -> str:
        for el in root.iter():
            if el.tag.endswith(f"}}{tag}") or el.tag == tag:
                return (el.text or "").strip()
        return ""

    @staticmethod
    def _connect(scheme: str, host: str, port: int | None, timeout: float) -> http.client.HTTPConnection:
        if scheme == "http":
            return http.client.HTTPConnection(host, port or 80, timeout=timeout)
        return http.client.HTTPSConnection(host, port or 443, timeout=timeout)


class S3Error(RuntimeError):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


class S3ConflictError(S3Error):
    pass


class S3Client:
    """Minimal SigV4 S3 REST client using Python stdlib only, with keep-alive pooling & presigning."""

    def __init__(
        self,
        bucket: str,
        region: str,
        creds: CredentialProvider,
        endpoint: str | None = None,
        unsigned_payload: bool | None = None,
    ) -> None:
        self.bucket = bucket
        self.region = region
        self.creds = creds
        if endpoint:
            parsed = urllib.parse.urlsplit(endpoint.rstrip("/"))
            self.scheme = parsed.scheme or "https"
            self.host_header = parsed.netloc
            self.hostname = parsed.hostname or ""
            self.port = parsed.port or (80 if self.scheme == "http" else 443)
            self.base_path = parsed.path.rstrip("/")
            self.path_style = True
        else:
            self.scheme = "https"
            self.host_header = f"{bucket}.s3.{region}.amazonaws.com"
            self.hostname = self.host_header
            self.port = 443
            self.base_path = ""
            self.path_style = False
        self.unsigned_payload = (self.scheme == "https") if unsigned_payload is None else bool(unsigned_payload)
        self._local = threading.local()

    def _new_conn(self, timeout: float) -> http.client.HTTPConnection:
        if self.scheme == "http":
            return http.client.HTTPConnection(self.hostname, self.port, timeout=timeout)
        return http.client.HTTPSConnection(self.hostname, self.port, timeout=timeout)

    def _get_conn(self, timeout: float) -> tuple[http.client.HTTPConnection, bool]:
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            conn.timeout = timeout
            if conn.sock is not None:
                try:
                    conn.sock.settimeout(timeout)
                except OSError:
                    self._drop_conn()
                    conn = None
        if conn is None:
            conn = self._new_conn(timeout)
            self._local.conn = conn
            return conn, False
        return conn, True

    def _drop_conn(self) -> None:
        conn = getattr(self._local, "conn", None)
        self._local.conn = None
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    def _uri_for(self, key: str) -> str:
        clean = key.lstrip("/")
        encoded = aws_encode(clean, encode_slash=False)
        if self.path_style:
            return f"{self.base_path}/{aws_encode(self.bucket)}/{encoded}"
        return f"/{encoded}"

    @staticmethod
    def _signing_key(sk: str, date_stamp: str, region: str) -> bytes:
        def sign(key_bytes: bytes, msg: str) -> bytes:
            return hmac.new(key_bytes, msg.encode("utf-8"), hashlib.sha256).digest()

        k_date = sign(("AWS4" + sk).encode("utf-8"), date_stamp)
        k_region = sign(k_date, region)
        k_service = sign(k_region, "s3")
        return sign(k_service, "aws4_request")

    def _signed_headers(
        self,
        method: str,
        canonical_uri: str,
        query: list[tuple[str, str]],
        extra_headers: dict[str, str],
        payload_hash: str,
        ak: str,
        sk: str,
        session_token: str | None,
    ) -> dict[str, str]:
        now = datetime.now(timezone.utc)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = amz_date[:8]

        headers: dict[str, str] = {
            "host": self.host_header,
            "x-amz-content-sha256": payload_hash,
            "x-amz-date": amz_date,
        }
        if session_token:
            headers["x-amz-security-token"] = session_token
        for k, v in extra_headers.items():
            headers[k.lower()] = v.strip()

        sorted_keys = sorted(headers.keys())
        canonical_headers = "".join(f"{k}:{headers[k]}\n" for k in sorted_keys)
        signed_headers = ";".join(sorted_keys)

        sorted_query = sorted((aws_encode(k), aws_encode(v)) for k, v in query)
        canonical_query = "&".join(f"{k}={v}" for k, v in sorted_query)

        canonical_request = "\n".join(
            [
                method,
                canonical_uri,
                canonical_query,
                canonical_headers,
                signed_headers,
                payload_hash,
            ]
        )
        scope = f"{date_stamp}/{self.region}/s3/aws4_request"
        string_to_sign = "\n".join(
            [
                "AWS4-HMAC-SHA256",
                amz_date,
                scope,
                hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
            ]
        )

        k_signing = self._signing_key(sk, date_stamp, self.region)
        signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

        out = {k: headers[k] for k in sorted_keys if k != "host"}
        out["Host"] = self.host_header
        out["Authorization"] = (
            f"AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
        )
        return out

    def presign(
        self,
        method: str,
        key: str,
        query: list[tuple[str, str]] | None = None,
        expires: int = PRESIGN_TTL_SECONDS,
        signed_headers: dict[str, str] | None = None,
    ) -> str:
        ak, sk, tok = self.creds.get()
        now = datetime.now(timezone.utc)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = amz_date[:8]
        scope = f"{date_stamp}/{self.region}/s3/aws4_request"
        canonical_uri = self._uri_for(key)

        hdr_map: dict[str, str] = {"host": self.host_header}
        if signed_headers:
            for k, v in signed_headers.items():
                kl = k.strip().lower()
                if kl:
                    hdr_map[kl] = " ".join(v.strip().split())
        sorted_hdrs = sorted(hdr_map.items())
        signed_headers_str = ";".join(k for k, _ in sorted_hdrs)
        canonical_headers = "".join(f"{k}:{v}\n" for k, v in sorted_hdrs)

        params: list[tuple[str, str]] = list(query or [])
        params.extend(
            [
                ("X-Amz-Algorithm", "AWS4-HMAC-SHA256"),
                ("X-Amz-Credential", f"{ak}/{scope}"),
                ("X-Amz-Date", amz_date),
                ("X-Amz-Expires", str(int(expires))),
                ("X-Amz-SignedHeaders", signed_headers_str),
            ]
        )
        if tok:
            params.append(("X-Amz-Security-Token", tok))

        sorted_query = sorted((aws_encode(k), aws_encode(v)) for k, v in params)
        canonical_query = "&".join(f"{k}={v}" for k, v in sorted_query)
        canonical_request = "\n".join(
            [
                method,
                canonical_uri,
                canonical_query,
                canonical_headers,
                signed_headers_str,
                "UNSIGNED-PAYLOAD",
            ]
        )
        string_to_sign = "\n".join(
            [
                "AWS4-HMAC-SHA256",
                amz_date,
                scope,
                hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
            ]
        )
        k_signing = self._signing_key(sk, date_stamp, self.region)
        signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
        return f"{self.scheme}://{self.host_header}{canonical_uri}?{canonical_query}&X-Amz-Signature={signature}"

    def _open(
        self,
        method: str,
        key: str,
        query: list[tuple[str, str]] | None = None,
        body: bytes | bytearray | memoryview = b"",
        extra_headers: dict[str, str] | None = None,
        timeout: float = 120.0,
        use_pool: bool = True,
        unsigned: bool = False,
        ambiguous_retry: list[bool] | None = None,
    ) -> tuple[http.client.HTTPConnection, http.client.HTTPResponse]:
        q = query or []
        hdrs = extra_headers or {}
        if unsigned and len(body) > 0:
            payload_hash = "UNSIGNED-PAYLOAD"
        else:
            payload_hash = EMPTY_SHA256 if len(body) == 0 else hashlib.sha256(body).hexdigest()
        canonical_uri = self._uri_for(key)
        canonical_query = "&".join(f"{k}={v}" for k, v in sorted((aws_encode(k), aws_encode(v)) for k, v in q))
        request_target = f"{canonical_uri}?{canonical_query}" if canonical_query else canonical_uri

        refreshed = False
        refresh_gen: int | None = None
        stale_retried = False
        last_err: Exception | None = None
        attempt = 0
        while attempt < 3:
            ak, sk, tok, cur_gen = self.creds.get_versioned(
                force_refresh=refreshed,
                refresh_if_generation=refresh_gen,
            )
            signed = self._signed_headers(method, canonical_uri, q, hdrs, payload_hash, ak, sk, tok)
            if len(body) > 0:
                signed["Content-Length"] = str(len(body))
            if use_pool:
                conn, reused = self._get_conn(timeout)
            else:
                conn, reused = self._new_conn(timeout), False
            try:
                conn.request(method, request_target, body=body if len(body) > 0 else None, headers=signed)
                resp = conn.getresponse()
                if resp.status in (500, 502, 503, 504) and attempt < 2:
                    resp.read()
                    if use_pool:
                        self._drop_conn()
                    else:
                        conn.close()
                    time.sleep(0.25 * (2**attempt))
                    attempt += 1
                    continue
                if resp.status == 403 and not refreshed:
                    err_body = resp.read()
                    if use_pool:
                        if resp.will_close:
                            self._drop_conn()
                    else:
                        conn.close()
                    text = err_body.decode(errors="replace")
                    if any(tok_err in text for tok_err in ("ExpiredToken", "InvalidToken", "RequestExpired")):
                        refreshed = True
                        refresh_gen = cur_gen
                        continue
                    raise S3Error(403, f"S3 {method} {key} HTTP 403: {text[:250]}")
                return conn, resp
            except S3Error:
                raise
            except (
                http.client.RemoteDisconnected,
                http.client.BadStatusLine,
                BrokenPipeError,
                ConnectionResetError,
            ) as e:
                if use_pool:
                    self._drop_conn()
                else:
                    try:
                        conn.close()
                    except Exception:
                        pass
                if ambiguous_retry is not None and not reused:
                    ambiguous_retry[0] = True
                elif ambiguous_retry is not None and reused and len(body) > 0:
                    ambiguous_retry[0] = True
                if reused and not stale_retried:
                    stale_retried = True
                    continue
                last_err = e
                if attempt < 2:
                    time.sleep(0.25 * (2**attempt))
                    attempt += 1
                    continue
                raise S3Error(502, f"S3 {method} {key} failed: {e}") from e
            except (OSError, http.client.HTTPException) as e:
                if use_pool:
                    self._drop_conn()
                else:
                    try:
                        conn.close()
                    except Exception:
                        pass
                if ambiguous_retry is not None:
                    ambiguous_retry[0] = True
                last_err = e
                if attempt < 2:
                    time.sleep(0.25 * (2**attempt))
                    attempt += 1
                    continue
                raise S3Error(502, f"S3 {method} {key} failed: {e}") from e
        raise S3Error(502, f"S3 {method} {key} failed: {last_err}")

    def _request(
        self,
        method: str,
        key: str,
        query: list[tuple[str, str]] | None = None,
        body: bytes | bytearray | memoryview = b"",
        extra_headers: dict[str, str] | None = None,
        timeout: float = 120.0,
        unsigned: bool = False,
        ambiguous_retry: list[bool] | None = None,
    ) -> tuple[int, http.client.HTTPMessage, bytes]:
        last_err: Exception | None = None
        for attempt in range(3):
            conn, resp = self._open(
                method,
                key,
                query=query,
                body=body,
                extra_headers=extra_headers,
                timeout=timeout,
                use_pool=True,
                unsigned=unsigned,
                ambiguous_retry=ambiguous_retry,
            )
            try:
                data = resp.read()
                status = resp.status
                hdrs = resp.headers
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

    def head_object(self, key: str) -> int | None:
        status, hdrs, _ = self._request("HEAD", key, timeout=15.0)
        if status == 404:
            raise S3Error(404, f"S3 HEAD {key} returned HTTP 404")
        if status != 200:
            raise S3Error(status, f"S3 HEAD {key} returned HTTP {status}")
        cl = hdrs.get("Content-Length") or hdrs.get("content-length")
        if cl is not None:
            try:
                return int(cl)
            except ValueError:
                return None
        return None

    def object_exists(self, key: str) -> bool:
        """Return True if an object under a readable prefix (e.g. snapshots/*) exists.

        SnapshotRole intentionally omits s3:ListBucket; without it, AWS S3 returns
        HTTP 403 rather than 404 on HeadObject for missing keys. Treat both 403
        and 404 as non-existent here and rely on atomic If-None-Match: * writes.
        """
        try:
            self.head_object(key)
            return True
        except S3Error as e:
            if e.status in (403, 404):
                return False
            raise

    def get_stream(
        self,
        key: str,
        start_byte: int = 0,
        read_timeout: float = DEFAULT_READ_TIMEOUT,
    ) -> tuple[http.client.HTTPConnection, http.client.HTTPResponse]:
        hdrs = {"Range": f"bytes={start_byte}-"} if start_byte > 0 else None
        conn, resp = self._open("GET", key, extra_headers=hdrs, timeout=read_timeout, use_pool=False)
        expected_status = 206 if start_byte > 0 else 200
        if resp.status != expected_status:
            body = resp.read()
            conn.close()
            raise S3Error(
                resp.status if resp.status != 200 else 502,
                f"S3 GET {key} (start={start_byte}) returned HTTP {resp.status}: {body.decode(errors='replace')[:250]}",
            )
        if conn.sock is not None:
            try:
                conn.sock.settimeout(read_timeout)
            except OSError:
                pass
        return conn, resp

    def get_range(
        self,
        key: str,
        start: int,
        end: int,
        read_timeout: float = DEFAULT_READ_TIMEOUT,
    ) -> tuple[bytes, int]:
        expected = end - start + 1
        last_err: Exception | None = None
        for attempt in range(4):
            conn, resp = self._open(
                "GET",
                key,
                extra_headers={"Range": f"bytes={start}-{end}"},
                timeout=read_timeout,
                use_pool=True,
            )
            try:
                if resp.status not in (200, 206):
                    err_body = resp.read()
                    if resp.will_close:
                        self._drop_conn()
                    if resp.status in (500, 502, 503, 504) and attempt < 3:
                        time.sleep(0.2 * (2**attempt))
                        continue
                    raise S3Error(
                        resp.status,
                        f"S3 GET {key} range {start}-{end} returned HTTP {resp.status}: {err_body.decode(errors='replace')[:200]}",
                    )
                if conn.sock is not None:
                    try:
                        conn.sock.settimeout(read_timeout)
                    except OSError:
                        pass
                chunks: list[bytes] = []
                while True:
                    chunk = resp.read(STREAM_CHUNK)
                    if not chunk:
                        break
                    chunks.append(chunk)
                if resp.will_close:
                    self._drop_conn()
                data = b"".join(chunks)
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
        hdrs = {"Content-Type": content_type}
        if if_none_match:
            hdrs["If-None-Match"] = "*"
        use_unsigned = self.unsigned_payload and len(data) >= 4096
        ambiguous = [False]
        status, _, body = self._request(
            "PUT",
            key,
            body=data,
            extra_headers=hdrs,
            timeout=120.0,
            unsigned=use_unsigned,
            ambiguous_retry=ambiguous if if_none_match else None,
        )
        if status in (409, 412):
            # Audit 2.1: if an If-None-Match retry raced after a TCP drop on an earlier attempt that
            # actually succeeded, confirm whether S3 already holds our exact bytes before failing 409.
            if if_none_match and ambiguous[0]:
                try:
                    g_status, _, g_body = self._request("GET", key, timeout=15.0)
                    if g_status == 200 and g_body == data:
                        return
                except S3Error:
                    pass
            raise S3ConflictError(409, f"S3 key already exists: {key}")
        if status not in (200, 201):
            raise S3Error(status, f"S3 PUT {key} returned HTTP {status}: {body.decode(errors='replace')[:250]}")

    def put_object_stream(
        self,
        key: str,
        stream,
        content_length: int,
        content_type: str,
        *,
        chunk_size: int = WRITEBACK_STREAM_CHUNK,
        timeout: float = 120.0,
    ) -> int:
        """Stream a known-length PutObject to S3 in bounded chunks without buffering the full object."""
        canonical_uri = self._uri_for(key)
        ak, sk, tok = self.creds.get()
        signed = self._signed_headers(
            "PUT",
            canonical_uri,
            [],
            {"Content-Type": content_type},
            "UNSIGNED-PAYLOAD",
            ak,
            sk,
            tok,
        )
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
                if any(tok_err in text for tok_err in ("ExpiredToken", "InvalidToken", "RequestExpired")):
                    self.creds.get(force_refresh=True)
                raise S3Error(403, f"S3 PUT {key} HTTP 403: {text[:250]}")
            if resp.status in (409, 412):
                raise S3ConflictError(409, f"S3 key already exists: {key}")
            if resp.status not in (200, 201):
                raise S3Error(resp.status, f"S3 PUT {key} returned HTTP {resp.status}: {body.decode(errors='replace')[:250]}")
            return sent
        except (S3Error, TimeoutError):
            raise
        except (OSError, http.client.HTTPException) as e:
            raise S3Error(502, f"S3 PUT {key} stream failed: {e}") from e
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def create_multipart(self, key: str, content_type: str) -> str:
        status, _, body = self._request("POST", key, query=[("uploads", "")], extra_headers={"Content-Type": content_type})
        if status != 200:
            raise S3Error(status, f"S3 CreateMultipartUpload {key} HTTP {status}: {body.decode(errors='replace')[:250]}")
        root = ET.fromstring(body)
        for el in root.iter():
            if el.tag.endswith("}UploadId") or el.tag == "UploadId":
                if el.text:
                    return el.text.strip()
        raise S3Error(502, f"S3 CreateMultipartUpload {key} missing UploadId")

    def upload_part(self, key: str, upload_id: str, part_number: int, data: bytes | bytearray | memoryview) -> str:
        status, hdrs, body = self._request(
            "PUT",
            key,
            query=[("partNumber", str(part_number)), ("uploadId", upload_id)],
            body=data,
            timeout=180.0,
            unsigned=self.unsigned_payload,
        )
        if status != 200:
            raise S3Error(status, f"S3 UploadPart {key} part {part_number} HTTP {status}: {body.decode(errors='replace')[:250]}")
        etag = hdrs.get("ETag") or hdrs.get("etag") or ""
        if not etag:
            raise S3Error(502, f"S3 UploadPart {key} part {part_number} missing ETag")
        return etag.strip()

    def complete_multipart(self, key: str, upload_id: str, parts: list[tuple[int, str]]) -> None:
        part_xml = "".join(
            f"<Part><PartNumber>{num}</PartNumber><ETag>{xml_escape(etag)}</ETag></Part>"
            for num, etag in parts
        )
        payload = f"<CompleteMultipartUpload>{part_xml}</CompleteMultipartUpload>".encode("utf-8")
        status, _, body = self._request(
            "POST",
            key,
            query=[("uploadId", upload_id)],
            body=payload,
            extra_headers={"Content-Type": "application/xml", "If-None-Match": "*"},
            timeout=120.0,
        )
        if status in (409, 412):
            raise S3ConflictError(409, f"S3 key already exists: {key}")
        if status != 200:
            raise S3Error(status, f"S3 CompleteMultipartUpload {key} HTTP {status}: {body.decode(errors='replace')[:250]}")
        if body.strip():
            root = ET.fromstring(body)
            if root.tag.endswith("}Error") or root.tag == "Error" or any(
                el.tag.endswith("}Error") or el.tag == "Error" for el in root.iter()
            ):
                codes = {
                    el.text.strip()
                    for el in root.iter()
                    if (el.tag.endswith("}Code") or el.tag == "Code") and el.text
                }
                if codes & {"PreconditionFailed", "ConditionalRequestConflict"}:
                    raise S3ConflictError(409, f"S3 key already exists: {key}")
                raise S3Error(502, f"S3 CompleteMultipartUpload {key} failed: {body.decode(errors='replace')[:250]}")

    def abort_multipart(self, key: str, upload_id: str) -> None:
        status, _, body = self._request("DELETE", key, query=[("uploadId", upload_id)], timeout=30.0)
        if status not in (200, 204, 404):
            raise S3Error(status, f"S3 AbortMultipartUpload {key} HTTP {status}: {body.decode(errors='replace')[:250]}")


# ---------------------------------------------------------------- Multi-tenant session state


def _resolve_cache_url(raw_url: str | None) -> str | None:
    if not raw_url:
        return None
    parsed = urllib.parse.urlsplit(raw_url.strip())
    if parsed.scheme != "http" or not parsed.hostname:
        return raw_url.strip().rstrip("/")
    host = parsed.hostname
    try:
        ipaddress.ip_address(host)
        return raw_url.strip().rstrip("/")
    except ValueError:
        pass
    try:
        resolved = socket.gethostbyname(host)
        host_fmt = f"[{resolved}]" if ":" in resolved else resolved
        netloc = f"{host_fmt}:{parsed.port}" if parsed.port else host_fmt
        return urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path.rstrip("/"), "", ""))
    except OSError:
        return raw_url.strip().rstrip("/")


def _normalize_restore_layer(raw: object) -> dict | None:
    if not isinstance(raw, dict):
        return None
    data_key = raw.get("dataKey") or raw.get("data_key")
    if not isinstance(data_key, str) or not data_key.strip():
        return None
    dk = data_key.strip()
    fmt = raw.get("format")
    fmt_str = str(fmt).strip() if isinstance(fmt, str) and fmt.strip() else ("rafs" if dk.endswith(".rafs") else "tar")
    toc_raw = raw.get("tocSizeBytes") if raw.get("tocSizeBytes") is not None else raw.get("toc_size_bytes")
    try:
        toc_sz = int(toc_raw) if toc_raw is not None else 0
    except (TypeError, ValueError):
        toc_sz = 0
    out: dict = {
        "id": str(raw.get("id") or ""),
        "data_key": dk,
        "compression": str(raw.get("compression") or "zstd"),
        "size_bytes": int(raw.get("sizeBytes") if raw.get("sizeBytes") is not None else (raw.get("size_bytes") or 0)),
    }
    if fmt_str == "rafs":
        out["format"] = "rafs"
    if toc_sz > 0:
        out["toc_size_bytes"] = toc_sz
    return out


def _normalize_restore_docker(raw: object) -> dict | None:
    if not isinstance(raw, dict):
        return None
    key = raw.get("key") or raw.get("dataKey") or raw.get("data_key")
    if not isinstance(key, str) or not key.strip():
        return None
    out: dict[str, object] = {
        "key": key.strip(),
        "compression": str(raw.get("compression") or "zstd"),
        "size_bytes": int(raw.get("sizeBytes") if raw.get("sizeBytes") is not None else (raw.get("size_bytes") or 0)),
    }
    if raw.get("owner"):
        out["owner"] = str(raw["owner"])
    if raw.get("digest"):
        out["digest"] = str(raw["digest"])
    return out


def _normalize_restore_layers(raw: object) -> dict[str, dict]:
    out: dict[str, dict] = {}
    if isinstance(raw, dict):
        for k, v in raw.items():
            name = str(k or "").strip()
            norm = _normalize_restore_layer(v)
            if name and norm:
                out[name] = norm
    elif isinstance(raw, list):
        for entry in raw:
            if not isinstance(entry, dict):
                continue
            name = str(entry.get("name") or "").strip()
            norm = _normalize_restore_layer(entry)
            if name and norm:
                out[name] = norm
    return out


def _build_pull_through_url(cache_get: str, cache_warm: str, s3_url: str) -> str | None:
    if not (cache_get and cache_warm and s3_url):
        return None
    qs = urllib.parse.parse_qs(urllib.parse.urlsplit(cache_warm).query, keep_blank_values=False)
    origin_exp = (qs.get("exp") or [""])[0]
    origin_sig = (qs.get("sig") or [""])[0]
    if not origin_exp or not origin_sig:
        return None
    sep = "&" if "?" in cache_get else "?"
    params = urllib.parse.urlencode(
        {
            "origin": s3_url,
            "origin_exp": origin_exp,
            "origin_sig": origin_sig,
        }
    )
    return f"{cache_get}{sep}{params}"


class CacheBlobMissingError(RuntimeError):
    """Raised when local blob-cache returns 404 for a queued pending_s3 write-back blob."""


def _abort_upload_entries(s3: S3Client, entries: list[dict], unpin_fn=None, log_prefix: str = "abort error:") -> None:
    """Abort S3 multipart uploads and unpin any local write-through pending_s3 blobs."""
    unpin_keys: set[str] = set()
    for entry in entries:
        if entry.get("upload_id"):
            try:
                s3.abort_multipart(entry["data_key"], entry["upload_id"])
            except Exception as e:
                log(log_prefix, e)
        elif entry.get("local_flushed") or entry.get("mode") == "local-write-through":
            dkey = str(entry.get("data_key") or "")
            if dkey:
                unpin_keys.add(dkey)
    if unpin_fn:
        for dkey in sorted(unpin_keys):
            try:
                unpin_fn(dkey, kind="pending_s3")
            except Exception as e:
                log(f"{log_prefix} unpin error:", dkey, e)


class TenantSession:
    """Isolated per-sandbox snapshot session."""

    def __init__(
        self,
        session_id: str,
        spec: dict,
        s3: S3Client,
        expires_at: float,
        *,
        restored: bool = False,
        unpin_fn=None,
    ) -> None:
        self.session_id = session_id
        self.s3 = s3
        self._unpin_fn = unpin_fn
        self.pod_name = str(spec.get("podName") or spec.get("pod_name") or spec.get("pod") or "").strip()
        self.pod_uid = str(spec.get("podUid") or spec.get("pod_uid") or "").strip()
        self.pod_ip = lib.normalize_ip(str(spec.get("podIp") or spec.get("pod_ip") or ""))
        self.boot = str(spec.get("boot") or "").strip()
        self.sandbox = str(spec.get("sandbox") or self.pod_name).strip()
        self.image = str(spec.get("image") or "").strip()
        self.arch = str(spec.get("arch") or "arm64").strip()
        self.bucket = str(spec.get("bucket") or s3.bucket).strip()
        self.region = str(spec.get("region") or s3.region).strip()
        self.token = str(spec.get("token") or "").strip()
        self.exit_id = str(spec.get("exitId") or spec.get("exit_id") or "").strip()
        self.expires_at = expires_at
        self.created_mono = 0.0 if restored else time.monotonic()
        self.raw_spec = dict(spec)
        self.raw_spec["sessionId"] = session_id
        self.raw_spec["podIp"] = self.pod_ip
        self.raw_spec["podName"] = self.pod_name
        self.raw_spec["expiresAt"] = expires_at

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
        self.committed: dict[str, dict] = {}

    def is_expired(self, now: float | None = None) -> bool:
        return (time.time() if now is None else now) >= self.expires_at

    def validate_id(self, snap_id: str) -> tuple[int, str] | None:
        if not snap_id or not SNAP_ID_RE.match(snap_id):
            return 400, "invalid snapshot id"
        allowed_exit = bool(self.exit_id and snap_id == self.exit_id)
        allowed_prefix = bool(self.pod_name and self.boot and snap_id.startswith(f"{self.pod_name}-{self.boot}-"))
        if not (allowed_exit or allowed_prefix):
            return 403, "snapshot id does not belong to this sandbox"
        return None

    def abort_all_pending(self) -> None:
        with self.lock:
            self.evicted = True
            snaps = list(self.pending.values())
            presigned = list(self.presigned.values())
            for abort_ev in self.upload_aborts.values():
                abort_ev.set()
            self.pending.clear()
            self.presigned.clear()
            self.uploading.difference_update(set(self.uploading) - set(self.upload_aborts.keys()))
        all_entries = [entry for parts_map in snaps for entry in parts_map.values()] + presigned
        _abort_upload_entries(self.s3, all_entries, unpin_fn=self._unpin_fn, log_prefix=f"abort pending error: {self.session_id}")


class DaemonState:
    def __init__(self, cfg: dict, creds: CredentialProvider, hmac_key: bytes) -> None:
        self.cfg = cfg
        self.creds = creds
        self.hmac_key = hmac_key
        self.boot_id = uuid.uuid4().hex[:16]
        self.default_region = str(cfg.get("region") or os.environ.get("AWS_REGION") or "us-east-1")
        self.default_bucket = str(cfg.get("bucket") or "")
        self.s3_endpoint = cfg.get("s3_endpoint")
        self.unsigned_payload = cfg.get("unsigned_payload")
        self.allow_any_peer_ip = bool(cfg.get("allow_any_peer_ip", False))
        self.require_pod_uid = bool(cfg.get("require_pod_uid", lib.is_k8s_pod_watch_enabled(cfg)))
        self.state_file = str(cfg.get("state_file") or "").strip() or None
        self.part_size = int(cfg.get("part_size_bytes") or DEFAULT_PART_SIZE)
        self.writeback_multipart_threshold = max(
            1,
            int(cfg.get("writeback_multipart_threshold_bytes") or min(self.part_size, DEFAULT_WRITEBACK_MULTIPART_THRESHOLD)),
        )
        self.writeback_part_size = max(
            1,
            int(cfg.get("writeback_part_size_bytes") or min(self.part_size, DEFAULT_WRITEBACK_PART_SIZE)),
        )
        self.read_timeout = float(cfg.get("read_timeout_seconds") or DEFAULT_READ_TIMEOUT)
        self.range_threshold = int(cfg.get("range_threshold_bytes") or DEFAULT_RANGE_THRESHOLD)
        self.range_chunk = int(cfg.get("range_chunk_bytes") or DEFAULT_RANGE_CHUNK)

        self.cache_key = (
            lib.load_secret_key(cfg, "cache_key", "cache_key_file")
            or lib.load_secret_key(cfg, "blob_cache_key", "blob_cache_key_file")
        )
        raw_cache_url = cfg.get("cache_url") or cfg.get("blob_cache_url")
        self.cache_url: str | None = (
            raw_cache_url.strip().rstrip("/")
            if (self.cache_key and isinstance(raw_cache_url, str) and raw_cache_url.strip())
            else None
        )
        self._local_blob_cache_ip: str | None = None
        self._local_blob_cache_pod: str | None = None
        self.node_name = str(cfg.get("node_name") or os.environ.get("NODE_NAME") or "").strip()
        self.async_s3_writeback = bool(cfg.get("async_s3_writeback", True)) and bool(self.cache_url and self.cache_key)
        self.writeback_retry_base = float(cfg.get("writeback_retry_base_seconds") or 0.5)
        self.writeback_requeue_seconds = float(cfg.get("writeback_requeue_seconds") or 30.0)

        self._index_lock = threading.Lock()
        self.lock = self._index_lock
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

    def _idx_lock(self):
        return getattr(self, "_index_lock", None) or self.lock

    def _wb_lock(self):
        return getattr(self, "_writeback_lock", None) or self.lock

    @staticmethod
    def _token_hash(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    @contextmanager
    def _ckpt_item_lock(self, kind: str, item_id: str) -> Iterator[None]:
        key = (kind, item_id)
        with self._ckpt_locks_guard:
            rec = self._ckpt_locks.get(key)
            if rec is None:
                rec = [threading.Lock(), 0]
                self._ckpt_locks[key] = rec
            rec[1] = int(rec[1]) + 1
            lock = rec[0]
        lock.acquire()  # type: ignore[union-attr]
        try:
            yield
        finally:
            lock.release()  # type: ignore[union-attr]
            with self._ckpt_locks_guard:
                cur = self._ckpt_locks.get(key)
                if cur is not None:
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
        self.sessions_by_id[sess.session_id] = sess
        self.sessions_by_ip[sess.pod_ip] = sess
        self.sessions_by_token_hash[tok_hash] = sess
        self._evicted_tokens.pop(tok_hash, None)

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
            while self._active_commits > 0:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    break
                self._commit_cond.wait(timeout=min(0.25, rem))
            return self._active_commits

    def get_s3(self, bucket: str, region: str) -> S3Client:
        key = (bucket, region)
        with self.lock:
            client = self._s3_clients.get(key)
            if client is None:
                client = S3Client(
                    bucket=bucket,
                    region=region,
                    creds=self.creds,
                    endpoint=self.s3_endpoint,
                    unsigned_payload=self.unsigned_payload,
                )
                self._s3_clients[key] = client
            return client

    def resolve_cache_url(self) -> None:
        if not self.cache_url:
            return
        resolved = _resolve_cache_url(self.cache_url)
        if resolved:
            self.cache_url = resolved

    def _internal_cache_base_url(self) -> str | None:
        with self.lock:
            base = self.cache_url
            local_ip = self._local_blob_cache_ip
        if not base:
            return None
        if local_ip:
            parsed = urllib.parse.urlsplit(base)
            scheme = parsed.scheme or "http"
            port = parsed.port or (443 if scheme == "https" else 80)
            host_fmt = f"[{local_ip}]" if ":" in local_ip else local_ip
            return f"{scheme}://{host_fmt}:{port}"
        return base

    def update_local_blob_cache_pod(self, ev_type: str, pod_obj: dict) -> None:
        meta = pod_obj.get("metadata") or {}
        spec = pod_obj.get("spec") or {}
        st = pod_obj.get("status") or {}
        pod_node = str(spec.get("nodeName") or "").strip()
        if self.node_name and pod_node and pod_node != self.node_name:
            return
        p_name = str(meta.get("name") or "").strip()
        p_ip = str(st.get("podIP") or "").strip()
        p_phase = str(st.get("phase") or "").strip()
        # Keep tracking the terminating local blob-cache pod's Pod IP even when Ready=False
        # (internalTrafficPolicy: Local ClusterIP drops unready endpoints during node drain).
        with self.lock:
            if ev_type == "DELETED" or p_phase in ("Succeeded", "Failed"):
                if (p_name and self._local_blob_cache_pod == p_name) or (not self._local_blob_cache_pod and p_ip and self._local_blob_cache_ip == p_ip):
                    self._local_blob_cache_ip = None
                    self._local_blob_cache_pod = None
            elif p_ip:
                self._local_blob_cache_ip = p_ip
                if p_name:
                    self._local_blob_cache_pod = p_name

    def reconcile_local_blob_cache_pods(self, pods: list[dict]) -> None:
        chosen_name: str | None = None
        chosen_ip: str | None = None
        fallback_name: str | None = None
        fallback_ip: str | None = None
        for pod_obj in pods:
            if not isinstance(pod_obj, dict):
                continue
            meta = pod_obj.get("metadata") or {}
            spec = pod_obj.get("spec") or {}
            st = pod_obj.get("status") or {}
            pod_node = str(spec.get("nodeName") or "").strip()
            if self.node_name and pod_node and pod_node != self.node_name:
                continue
            p_phase = str(st.get("phase") or "").strip()
            p_ip = str(st.get("podIP") or "").strip()
            p_name = str(meta.get("name") or "").strip()
            if p_phase in ("Succeeded", "Failed") or not p_ip:
                continue
            if not meta.get("deletionTimestamp"):
                chosen_name = p_name or None
                chosen_ip = p_ip
                break
            if fallback_ip is None:
                fallback_name = p_name or None
                fallback_ip = p_ip
        with self.lock:
            if chosen_ip:
                self._local_blob_cache_ip = chosen_ip
                self._local_blob_cache_pod = chosen_name
            elif fallback_ip:
                self._local_blob_cache_ip = fallback_ip
                self._local_blob_cache_pod = fallback_name
            else:
                self._local_blob_cache_ip = None
                self._local_blob_cache_pod = None

    def sign_cache_route(
        self,
        route: str,
        op: str,
        key: str,
        expires: int = PRESIGN_TTL_SECONDS,
        origin_url: str = "",
        extra_query: str = "",
        base_url: str | None = None,
    ) -> str | None:
        base = (base_url or self.cache_url or "").rstrip("/")
        if not base or not self.cache_key:
            return None
        exp = int(time.time()) + int(expires)
        origin_hash = hashlib.sha256(origin_url.encode("utf-8")).hexdigest() if origin_url else ""
        msg = f"{op}\n{key}\n{origin_hash}\n{exp}".encode("utf-8")
        sig = hmac.new(self.cache_key, msg, hashlib.sha256).hexdigest()
        encoded_key = aws_encode(key.lstrip("/"), encode_slash=False)
        url = f"{base}/{route}/{encoded_key}?exp={exp}&sig={sig}"
        if extra_query:
            url = f"{url}&{extra_query}"
        return url

    def sign_cache_url(self, op: str, key: str, expires: int = PRESIGN_TTL_SECONDS, origin_url: str = "") -> str | None:
        route = "warm" if op == "WARM" else "blobs"
        return self.sign_cache_route(route, op, key, expires=expires, origin_url=origin_url)

    def _cache_http(
        self,
        method: str,
        route: str,
        op: str,
        key: str,
        *,
        origin_url: str = "",
        extra_query: str = "",
        body: bytes | None = None,
        timeout: float = 5.0,
    ) -> tuple[http.client.HTTPConnection, http.client.HTTPResponse]:
        direct_base = self._internal_cache_base_url()
        fallback_base = self.cache_url
        bases = [direct_base] if direct_base else []
        if fallback_base and fallback_base != direct_base:
            bases.append(fallback_base)
        if not bases:
            raise RuntimeError("blob-cache not configured")

        last_err: Exception | None = None
        for idx, base in enumerate(bases):
            url = self.sign_cache_route(
                route,
                op,
                key,
                expires=PRESIGN_TTL_SECONDS,
                origin_url=origin_url,
                extra_query=extra_query,
                base_url=base,
            )
            if not url:
                raise RuntimeError("blob-cache not configured")
            parsed = urllib.parse.urlsplit(url)
            host = parsed.hostname or ""
            target = parsed.path or "/"
            if parsed.query:
                target = f"{target}?{parsed.query}"
            conn = (
                http.client.HTTPSConnection(host, parsed.port or 443, timeout=timeout)
                if parsed.scheme == "https"
                else http.client.HTTPConnection(host, parsed.port or 80, timeout=timeout)
            )
            try:
                headers = {"Content-Type": "application/json", "Content-Length": str(len(body))} if body is not None else {}
                conn.request(method, target, body=body, headers=headers)
                return conn, conn.getresponse()
            except Exception as e:
                try:
                    conn.close()
                except Exception:
                    pass
                last_err = e
                if idx + 1 < len(bases):
                    continue
                raise
        assert last_err is not None
        raise last_err

    def head_cache_blob(self, key: str, timeout: float = 5.0) -> tuple[bool, int | None, str]:
        if not self.cache_url or not self.cache_key:
            return False, None, ""
        conn: http.client.HTTPConnection | None = None
        try:
            conn, resp = self._cache_http("HEAD", "blobs", "GET", key, timeout=timeout)
            resp.read()
            if resp.status != 200:
                return False, None, ""
            cl_raw = resp.getheader("Content-Length")
            cl_val: int | None = None
            if cl_raw is not None:
                try:
                    cl_val = int(cl_raw)
                except ValueError:
                    cl_val = None
            pinned = (resp.getheader("X-Sbx-Pinned") or "0").strip()
            return True, cl_val, pinned
        except Exception as e:
            log("cache head error:", key, e)
            return False, None, ""
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def pin_cache_blob(self, key: str, kind: str = "pending_s3", timeout: float = 5.0) -> bool:
        if not self.cache_url or not self.cache_key:
            return False
        body = json.dumps({"kind": kind}).encode("utf-8")
        conn: http.client.HTTPConnection | None = None
        try:
            conn, resp = self._cache_http("POST", "pin", f"PIN:{kind}", key, body=body, timeout=timeout)
            resp.read()
            if resp.status == 200:
                return True
            log("cache pin status:", key, resp.status)
            return False
        except Exception as e:
            log("cache pin error:", key, e)
            return False
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def unpin_cache_blob(self, key: str, kind: str = "pending_s3", timeout: float = 5.0) -> bool:
        if not self.cache_url or not self.cache_key:
            return False
        extra = f"kind={urllib.parse.quote(kind, safe='')}" if kind else ""
        op = f"UNPIN:{kind or 'all'}"
        for attempt in range(3):
            conn: http.client.HTTPConnection | None = None
            try:
                conn, resp = self._cache_http("DELETE", "pin", op, key, extra_query=extra, timeout=timeout)
                resp.read()
                if resp.status == 200:
                    return True
                log("cache unpin status:", key, resp.status)
            except Exception as e:
                log("cache unpin error:", key, e)
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
            if attempt < 2:
                time.sleep(0.15 * (2**attempt))
        return False

    def _open_cache_blob_stream(
        self,
        key: str,
        timeout: float = 30.0,
    ) -> tuple[http.client.HTTPConnection, http.client.HTTPResponse, int | None]:
        conn, resp = self._cache_http("GET", "blobs", "GET", key, timeout=timeout)
        try:
            if resp.status != 200:
                body = resp.read().decode("utf-8", errors="replace")[:200]
                conn.close()
                if resp.status == 404:
                    raise CacheBlobMissingError(f"blob-cache GET {key} returned HTTP 404: {body}")
                raise RuntimeError(f"blob-cache GET {key} returned HTTP {resp.status}: {body}")
            cl_raw = resp.getheader("Content-Length")
            cl_val: int | None = None
            if cl_raw is not None:
                try:
                    cl_val = int(cl_raw)
                except ValueError:
                    cl_val = None
            return conn, resp, cl_val
        except Exception:
            try:
                conn.close()
            except Exception:
                pass
            raise

    def stage_s3_writebacks(self, items: list[dict]) -> list[str]:
        staged: list[str] = []
        with self._wb_lock():
            now = time.time()
            for raw in items:
                key = str(raw["key"])
                if key in self._pending_flushes:
                    continue
                self._pending_flushes[key] = {
                    "key": key,
                    "bucket": str(raw["bucket"]),
                    "region": str(raw["region"]),
                    "contentType": str(raw["contentType"]),
                    "sizeBytes": int(raw["sizeBytes"]),
                    "enqueuedAt": now,
                    "attempts": 0,
                }
                staged.append(key)
        for key in staged:
            self._sync_pending_checkpoint(key)
        return staged

    def rollback_s3_writebacks(self, keys: list[str]) -> None:
        if not keys:
            return
        removed: list[str] = []
        with self._wb_lock():
            for key in keys:
                if key not in self._flush_futures and key in self._pending_flushes:
                    self._pending_flushes.pop(key, None)
                    removed.append(key)
        for key in removed:
            self._sync_pending_checkpoint(key)

    def start_s3_writebacks(self, keys: list[str]) -> None:
        if not keys:
            return
        with self._wb_lock():
            for key in keys:
                if key not in self._pending_flushes:
                    continue
                existing_fut = self._flush_futures.get(key)
                if existing_fut is not None and not existing_fut.done():
                    continue
                self._flush_futures[key] = self._flush_pool.submit(self._run_s3_writeback, key)

    def requeue_stalled_writebacks(self) -> int:
        now = time.time()
        requeued = 0
        with self._commit_lock:
            if self._shutting_down:
                return 0
        with self._wb_lock():
            for key, item in list(self._pending_flushes.items()):
                fut = self._flush_futures.get(key)
                if fut is not None and not fut.done():
                    continue
                next_at = float(item.get("nextRetryAt") or 0.0)
                if now < next_at:
                    continue
                item.pop("nextRetryAt", None)
                self._flush_futures[key] = self._flush_pool.submit(self._run_s3_writeback, key)
                requeued += 1
        if requeued:
            log(f"requeued {requeued} stalled s3_writeback job(s)")
        return requeued

    def _flush_blob_once(self, item: dict) -> int:
        key = str(item["key"])
        s3 = self.get_s3(str(item["bucket"]), str(item["region"]))
        content_type = str(item.get("contentType") or "application/octet-stream")
        conn, resp, expected_len = self._open_cache_blob_stream(key, timeout=max(30.0, self.read_timeout))
        upload_id: str | None = None
        try:
            if expected_len == 0:
                raise RuntimeError(f"empty blob from cache: {key}")
            if expected_len is not None and expected_len <= self.writeback_multipart_threshold:
                return s3.put_object_stream(
                    key,
                    resp,
                    expected_len,
                    content_type,
                    chunk_size=WRITEBACK_STREAM_CHUNK,
                    timeout=120.0,
                )

            part_size = self.writeback_part_size
            part_buf = bytearray()
            parts: list[tuple[int, str]] = []
            next_part_num = 0
            total_bytes = 0
            while True:
                to_read = min(WRITEBACK_STREAM_CHUNK, max(1, part_size - len(part_buf)))
                chunk = resp.read(to_read)
                if not chunk:
                    break
                part_buf.extend(chunk)
                total_bytes += len(chunk)
                if len(part_buf) >= part_size:
                    if upload_id is None:
                        upload_id = s3.create_multipart(key, content_type)
                    next_part_num += 1
                    with memoryview(part_buf) as mv:
                        etag = s3.upload_part(key, upload_id, next_part_num, mv)
                    parts.append((next_part_num, etag))
                    part_buf.clear()

            if total_bytes == 0:
                raise RuntimeError(f"empty blob from cache: {key}")
            if expected_len is not None and total_bytes != expected_len:
                raise TimeoutError(f"truncated cache read for {key}: {total_bytes}/{expected_len}")

            if upload_id is None:
                s3.put_object(key, bytes(part_buf), content_type, if_none_match=False)
            else:
                if len(part_buf) > 0:
                    next_part_num += 1
                    with memoryview(part_buf) as mv:
                        etag = s3.upload_part(key, upload_id, next_part_num, mv)
                    parts.append((next_part_num, etag))
                    part_buf.clear()
                s3.complete_multipart(key, upload_id, parts)
                upload_id = None
            return total_bytes
        except Exception:
            if upload_id is not None:
                try:
                    s3.abort_multipart(key, upload_id)
                except Exception:
                    pass
            raise
        finally:
            try:
                resp.close()
            except Exception:
                pass
            try:
                conn.close()
            except Exception:
                pass

    def _run_s3_writeback(self, key: str) -> None:
        t0 = time.monotonic()
        max_attempts = 6
        last_err = ""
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
                with self._wb_lock():
                    self._pending_flushes.pop(key, None)
                    self._flush_futures.pop(key, None)
                self._sync_pending_checkpoint(key)
                ms = int((time.monotonic() - t0) * 1000)
                log(
                    f"sbx-timing: phase=s3_writeback key={key} bytes={written}"
                    f" attempts={attempt} unpinned={1 if unpinned else 0} ms={ms} ok=1"
                )
                return
            except CacheBlobMissingError as e:
                last_err = str(e)
                log(f"ERROR: s3_writeback dropping permanently missing blob {key}: {e}")
                with self._wb_lock():
                    self._pending_flushes.pop(key, None)
                    self._flush_futures.pop(key, None)
                self._sync_pending_checkpoint(key)
                ms = int((time.monotonic() - t0) * 1000)
                log(f"sbx-timing: phase=s3_writeback key={key} attempts={attempt} ms={ms} ok=0 dropped=404 err={last_err}")
                return
            except Exception as e:
                last_err = str(e)
                log(f"s3_writeback attempt {attempt}/{max_attempts} failed for {key}: {e}")
                with self._wb_lock():
                    if key in self._pending_flushes:
                        self._pending_flushes[key]["lastError"] = last_err
                if attempt < max_attempts:
                    backoff = min(16.0, self.writeback_retry_base * (2 ** (attempt - 1)))
                    time.sleep(backoff)
        with self._wb_lock():
            if key in self._pending_flushes:
                self._pending_flushes[key]["lastError"] = last_err
                self._pending_flushes[key]["nextRetryAt"] = time.time() + self.writeback_requeue_seconds
            self._flush_futures.pop(key, None)
        self._sync_pending_checkpoint(key)
        ms = int((time.monotonic() - t0) * 1000)
        log(f"sbx-timing: phase=s3_writeback key={key} attempts={max_attempts} ms={ms} ok=0 err={last_err}")

    def pending_uploads_snapshot(self) -> list[dict]:
        with self._wb_lock():
            return [dict(v) for v in self._pending_flushes.values()]

    def drain_pending_uploads(self, timeout: float = 110.0) -> int:
        deadline = time.monotonic() + timeout
        submitted_during_drain: set[str] = set()
        while True:
            with self._wb_lock():
                # Start any unsubmitted or backoff-waiting item at least once during shutdown drain.
                now = time.time()
                for pkey, pitem in list(self._pending_flushes.items()):
                    fut = self._flush_futures.get(pkey)
                    if fut is None or fut.done():
                        ready = float(pitem.get("nextRetryAt") or 0.0) <= now or pkey not in submitted_during_drain
                        if ready:
                            submitted_during_drain.add(pkey)
                            pitem.pop("nextRetryAt", None)
                            self._flush_futures[pkey] = self._flush_pool.submit(self._run_s3_writeback, pkey)
                futs = [f for f in self._flush_futures.values() if not f.done()]
            if not futs:
                break
            remaining = max(0.0, deadline - time.monotonic())
            if remaining <= 0:
                break
            for fut in futs:
                rem = max(0.0, deadline - time.monotonic())
                if rem <= 0:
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
        conn: http.client.HTTPConnection | None = None
        try:
            s3_url = s3.presign("GET", key, expires=PRESIGN_TTL_SECONDS)
            body = json.dumps({"url": s3_url}).encode("utf-8")
            conn, resp = self._cache_http("POST", "warm", "WARM", key, origin_url=s3_url, body=body, timeout=timeout)
            resp.read()
            return "ok" if resp.status in (200, 202) else "err"
        except Exception as e:
            log("cache warm notify error:", key, e)
            return "err"
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def _record_evicted(self, session: TenantSession) -> None:
        session.evicted = True
        now = time.time()
        tok_hash = hashlib.sha256(session.token.encode("utf-8")).hexdigest()
        self._evicted_tokens[tok_hash] = now
        self._evicted_tokens.move_to_end(tok_hash)
        while len(self._evicted_tokens) > EVICTED_HISTORY_MAX:
            self._evicted_tokens.popitem(last=False)

    def _was_evicted(self, token: str) -> bool:
        now = time.time()
        tok_hash = hashlib.sha256(token.encode("utf-8")).hexdigest() if token else ""
        with self.lock:
            ts = self._evicted_tokens.get(tok_hash)
            if ts is not None and now - ts <= EVICTED_HISTORY_TTL:
                return True
        return False

    def _build_session(
        self,
        session_id: str,
        spec: dict,
        explicit_expires_at: float | None = None,
        *,
        restored: bool = False,
    ) -> TenantSession:
        pod_ip = lib.normalize_ip(str(spec.get("podIp") or spec.get("pod_ip") or ""))
        token = str(spec.get("token") or "").strip()
        pod_name = str(spec.get("podName") or spec.get("pod_name") or spec.get("pod") or "").strip()
        pod_uid = str(spec.get("podUid") or spec.get("pod_uid") or "").strip()
        boot = str(spec.get("boot") or "").strip()
        bucket = str(spec.get("bucket") or self.default_bucket).strip()
        region = str(spec.get("region") or self.default_region).strip()
        if not pod_ip:
            raise ValueError("podIp is required")
        if not token:
            raise ValueError("token is required")
        if not pod_name:
            raise ValueError("podName is required")
        if self.require_pod_uid and not pod_uid:
            raise ValueError("podUid is required")
        if not boot or not BOOT_ID_RE.match(boot):
            raise ValueError("boot is required and must be 1..32 lowercase alphanumeric/underscore characters")
        if not bucket:
            raise ValueError("bucket is required")
        if explicit_expires_at is not None:
            expires_at = float(explicit_expires_at)
        else:
            raw_ttl = spec.get("ttlSeconds") if spec.get("ttlSeconds") is not None else spec.get("ttl_seconds")
            ttl = DEFAULT_TTL_SECONDS if raw_ttl is None else int(raw_ttl)
            ttl = max(1, min(ttl, MAX_TTL_SECONDS))
            expires_at = time.time() + ttl
        s3 = self.get_s3(bucket, region)
        return TenantSession(session_id, spec, s3, expires_at, restored=restored, unpin_fn=self.unpin_cache_blob)

    def _ensure_manifest(self) -> str | None:
        if not self.state_file:
            return None
        with self._manifest_lock:
            if self._manifest_ready:
                return self._ckpt_epoch
            payload = {
                "version": 2,
                "mode": "sharded",
                "epoch": self._ckpt_epoch,
                "savedAt": time.time(),
            }
            try:
                lib.write_checkpoint_atomic(self.state_file, self.hmac_key, payload)
                self._manifest_ready = True
                return self._ckpt_epoch
            except Exception as e:
                log("checkpoint manifest save failed:", e)
                return None

    def _sync_session_checkpoint(self, sid: str) -> None:
        if not self.state_file:
            return
        with self._ckpt_item_lock("session", sid):
            epoch = self._ensure_manifest()
            if not epoch:
                return
            path = lib.checkpoint_item_path(self.state_file, "session", sid)
            now = time.time()
            with self._idx_lock():
                sess = self.sessions_by_id.get(sid)
            if sess is None or sess.is_expired(now):
                lib.unlink_checkpoint_quiet(path)
                return
            with sess.lock:
                committed = dict(sess.committed) if sess.committed else {}
            payload = {
                "version": 2,
                "epoch": epoch,
                "savedAt": now,
                "session": dict(sess.raw_spec),
                "committed": committed,
            }
            try:
                lib.write_checkpoint_atomic(path, self.hmac_key, payload)
            except Exception as e:
                log("session checkpoint save failed:", sid, e)

    def _sync_pending_checkpoint(self, key: str) -> None:
        if not self.state_file:
            return
        with self._ckpt_item_lock("pending", key):
            epoch = self._ensure_manifest()
            if not epoch:
                return
            path = lib.checkpoint_item_path(self.state_file, "pending", key)
            with self._wb_lock():
                cur = self._pending_flushes.get(key)
                item = dict(cur) if cur is not None else None
            if item is None:
                lib.unlink_checkpoint_quiet(path)
                return
            payload = {
                "version": 2,
                "epoch": epoch,
                "savedAt": time.time(),
                "pending": item,
            }
            try:
                lib.write_checkpoint_atomic(path, self.hmac_key, payload)
            except Exception as e:
                log("pending checkpoint save failed:", key, e)

    def checkpoint_session(self, sid: str) -> None:
        self._sync_session_checkpoint(sid)

    def checkpoint(self) -> None:
        if not self.state_file:
            return
        self._ensure_manifest()
        with self._idx_lock():
            sids = list(self.sessions_by_id.keys())
        with self._wb_lock():
            pkeys = list(self._pending_flushes.keys())
        for sid in sids:
            self._sync_session_checkpoint(sid)
        for pkey in pkeys:
            self._sync_pending_checkpoint(pkey)

    def load_checkpoint(self) -> int:
        if not self.state_file:
            return 0
        lib.cleanup_stale_checkpoint_tmps(self.state_file)
        shard_dir = lib.checkpoint_shard_dir(self.state_file)
        sessions_dir = os.path.join(shard_dir, "sessions")
        pending_dir = os.path.join(shard_dir, "pending")
        lib.cleanup_stale_tmps_in_dir(sessions_dir)
        lib.cleanup_stale_tmps_in_dir(pending_dir)

        data = lib.read_checkpoint(self.state_file, self.hmac_key, log_fn=log)
        if not data:
            if os.path.exists(shard_dir):
                shutil.rmtree(shard_dir, ignore_errors=True)
            return 0

        now = time.time()
        restored = 0
        resumed_keys: list[str] = []
        is_sharded = data.get("version") == 2 and data.get("mode") == "sharded"
        migrated_from_v1 = False

        if is_sharded:
            epoch = str(data.get("epoch") or "").strip()
            if not epoch:
                shutil.rmtree(shard_dir, ignore_errors=True)
                return 0
            with self._manifest_lock:
                self._ckpt_epoch = epoch
                self._manifest_ready = True

            sess_files: list[str] = []
            if os.path.isdir(sessions_dir):
                for fname in sorted(os.listdir(sessions_dir)):
                    if fname.endswith(".enc"):
                        sess_files.append(os.path.join(sessions_dir, fname))
            loaded_sessions: list[TenantSession] = []
            for fpath in sess_files:
                shard = lib.read_checkpoint(fpath, self.hmac_key, log_fn=log)
                if not shard or shard.get("version") != 2 or shard.get("epoch") != epoch:
                    lib.unlink_checkpoint_quiet(fpath)
                    continue
                item = shard.get("session")
                if not isinstance(item, dict):
                    lib.unlink_checkpoint_quiet(fpath)
                    continue
                sid = str(item.get("sessionId") or "").strip()
                exp = item.get("expiresAt")
                if not sid or not isinstance(exp, (int, float)) or exp <= now:
                    lib.unlink_checkpoint_quiet(fpath)
                    continue
                try:
                    sess = self._build_session(sid, item, explicit_expires_at=float(exp), restored=True)
                except Exception as e:
                    log("skipping invalid checkpoint session:", sid, e)
                    continue
                saved_comm = shard.get("committed")
                if isinstance(saved_comm, dict):
                    for snap_id, res in saved_comm.items():
                        if isinstance(snap_id, str) and isinstance(res, dict):
                            sess.committed[snap_id] = res
                loaded_sessions.append(sess)

            with self._idx_lock():
                for sess in loaded_sessions:
                    self._insert_session_index_locked(sess)
                    restored += 1

            pend_files: list[str] = []
            if os.path.isdir(pending_dir) and self.cache_url and self.cache_key:
                for fname in sorted(os.listdir(pending_dir)):
                    if fname.endswith(".enc"):
                        pend_files.append(os.path.join(pending_dir, fname))
            loaded_pending: list[dict] = []
            for fpath in pend_files:
                shard = lib.read_checkpoint(fpath, self.hmac_key, log_fn=log)
                if not shard or shard.get("version") != 2 or shard.get("epoch") != epoch:
                    lib.unlink_checkpoint_quiet(fpath)
                    continue
                p = shard.get("pending")
                if not isinstance(p, dict):
                    lib.unlink_checkpoint_quiet(fpath)
                    continue
                pkey = str(p.get("key") or "").strip()
                pbucket = str(p.get("bucket") or self.default_bucket).strip()
                pregion = str(p.get("region") or self.default_region).strip()
                if not pkey or not pbucket or not pregion:
                    lib.unlink_checkpoint_quiet(fpath)
                    continue
                loaded_pending.append(
                    {
                        "key": pkey,
                        "bucket": pbucket,
                        "region": pregion,
                        "contentType": str(p.get("contentType") or "application/octet-stream"),
                        "sizeBytes": int(p.get("sizeBytes") or 0),
                        "enqueuedAt": float(p.get("enqueuedAt") or now),
                        "attempts": int(p.get("attempts") or 0),
                    }
                )
            with self._wb_lock():
                for rec in loaded_pending:
                    pkey = str(rec["key"])
                    self._pending_flushes[pkey] = rec
                    resumed_keys.append(pkey)
        else:
            raw_sessions = data.get("sessions")
            raw_pending = data.get("pendingUploads")
            raw_committed = data.get("committed") if isinstance(data.get("committed"), dict) else {}
            loaded_v1_sessions: list[TenantSession] = []
            if isinstance(raw_sessions, list):
                for item in raw_sessions:
                    if not isinstance(item, dict):
                        continue
                    sid = str(item.get("sessionId") or "").strip()
                    exp = item.get("expiresAt")
                    if not sid or not isinstance(exp, (int, float)) or exp <= now:
                        continue
                    try:
                        sess = self._build_session(sid, item, explicit_expires_at=float(exp), restored=True)
                    except Exception as e:
                        log("skipping invalid checkpoint session:", sid, e)
                        continue
                    saved_comm = raw_committed.get(sid)
                    if isinstance(saved_comm, dict):
                        for snap_id, res in saved_comm.items():
                            if isinstance(snap_id, str) and isinstance(res, dict):
                                sess.committed[snap_id] = res
                    loaded_v1_sessions.append(sess)
            with self._idx_lock():
                for sess in loaded_v1_sessions:
                    self._insert_session_index_locked(sess)
                    restored += 1
            if isinstance(raw_pending, list) and self.cache_url and self.cache_key:
                with self._wb_lock():
                    for p in raw_pending:
                        if not isinstance(p, dict):
                            continue
                        pkey = str(p.get("key") or "").strip()
                        pbucket = str(p.get("bucket") or self.default_bucket).strip()
                        pregion = str(p.get("region") or self.default_region).strip()
                        if not pkey or not pbucket or not pregion:
                            continue
                        self._pending_flushes[pkey] = {
                            "key": pkey,
                            "bucket": pbucket,
                            "region": pregion,
                            "contentType": str(p.get("contentType") or "application/octet-stream"),
                            "sizeBytes": int(p.get("sizeBytes") or 0),
                            "enqueuedAt": float(p.get("enqueuedAt") or now),
                            "attempts": int(p.get("attempts") or 0),
                        }
                        resumed_keys.append(pkey)
            migrated_from_v1 = bool(restored or resumed_keys)

        if migrated_from_v1:
            self.checkpoint()

        for pkey in resumed_keys:
            with self._wb_lock():
                if pkey in self._pending_flushes and pkey not in self._flush_futures:
                    self._flush_futures[pkey] = self._flush_pool.submit(self._run_s3_writeback, pkey)
        if restored:
            log(f"restored {restored} active sessions from encrypted checkpoint")
        if resumed_keys:
            log(f"resumed {len(resumed_keys)} pending S3 write-back uploads from encrypted checkpoint")
        return restored

    def upsert_session(self, session_id: str, spec: dict) -> tuple[TenantSession, int]:
        sess = self._build_session(session_id, spec)
        evicted: list[TenantSession] = []
        sync_sids: list[str] = [session_id]
        with self._idx_lock():
            old_same_id = self.sessions_by_id.get(session_id)
            if old_same_id is not None:
                self._remove_session_index_locked(old_same_id)
                if old_same_id.token != sess.token:
                    self._record_evicted(old_same_id)
                    evicted.append(old_same_id)
                else:
                    with old_same_id.lock:
                        sess.committed.update(old_same_id.committed)
            old_same_ip = self.sessions_by_ip.get(sess.pod_ip)
            if old_same_ip is not None and old_same_ip.session_id != session_id:
                self._remove_session_index_locked(old_same_ip)
                self._record_evicted(old_same_ip)
                evicted.append(old_same_ip)
                sync_sids.append(old_same_ip.session_id)
            self._insert_session_index_locked(sess)
            count = len(self.sessions_by_id)
        for sid in sync_sids:
            self._sync_session_checkpoint(sid)
        for old in evicted:
            threading.Thread(target=old.abort_all_pending, daemon=True).start()
        return sess, count

    def bulk_sessions(self, specs: list[dict], replace: bool = False) -> tuple[int, int]:
        built: list[TenantSession] = []
        for item in specs:
            if not isinstance(item, dict):
                raise ValueError("each session must be an object")
            sid = str(item.get("sessionId") or "").strip()
            if not sid:
                raise ValueError("sessionId is required in bulk payload")
            built.append(self._build_session(sid, item))
        evicted: list[TenantSession] = []
        sync_sids: list[str] = []
        seen_sync: set[str] = set()
        def _mark_sync(sid: str) -> None:
            if sid not in seen_sync:
                seen_sync.add(sid)
                sync_sids.append(sid)

        with self._idx_lock():
            if replace:
                new_ids = {s.session_id for s in built}
                for sid, old in list(self.sessions_by_id.items()):
                    if sid not in new_ids:
                        self._remove_session_index_locked(old)
                        self._record_evicted(old)
                        evicted.append(old)
                        _mark_sync(sid)
            for sess in built:
                old_same_id = self.sessions_by_id.get(sess.session_id)
                if old_same_id is not None:
                    self._remove_session_index_locked(old_same_id)
                    if old_same_id.token != sess.token:
                        self._record_evicted(old_same_id)
                        evicted.append(old_same_id)
                    else:
                        with old_same_id.lock:
                            sess.committed.update(old_same_id.committed)
                old_same_ip = self.sessions_by_ip.get(sess.pod_ip)
                if old_same_ip is not None and old_same_ip.session_id != sess.session_id:
                    self._remove_session_index_locked(old_same_ip)
                    self._record_evicted(old_same_ip)
                    evicted.append(old_same_ip)
                    _mark_sync(old_same_ip.session_id)
                self._insert_session_index_locked(sess)
                _mark_sync(sess.session_id)
            total = len(self.sessions_by_id)
        for sid in sync_sids:
            self._sync_session_checkpoint(sid)
        for old in evicted:
            threading.Thread(target=old.abort_all_pending, daemon=True).start()
        return len(built), total

    def delete_session(self, session_id: str) -> bool:
        removed: TenantSession | None = None
        with self._idx_lock():
            removed = self.sessions_by_id.get(session_id)
            if removed is not None:
                self._remove_session_index_locked(removed)
                self._record_evicted(removed)
        if removed is not None:
            self._sync_session_checkpoint(session_id)
            threading.Thread(target=removed.abort_all_pending, daemon=True).start()
            return True
        return False

    def evict_for_pod_event(self, event_type: str, pod_name: str, pod_uid: str, pod_ip: str, phase: str) -> int:
        to_evict: list[TenantSession] = []
        norm_ip = lib.normalize_ip(pod_ip)
        with self._idx_lock():
            for sid, sess in list(self.sessions_by_id.items()):
                if lib.should_evict_session_for_pod_event(
                    sess.pod_name, sess.pod_uid, sess.pod_ip, event_type, pod_name, pod_uid, norm_ip, phase
                ):
                    self._remove_session_index_locked(sess)
                    self._record_evicted(sess)
                    to_evict.append(sess)
        for sess in to_evict:
            self._sync_session_checkpoint(sess.session_id)
            log("pod-watch evicted session:", sess.session_id, f"event={event_type}", f"phase={phase}")
            threading.Thread(target=sess.abort_all_pending, daemon=True).start()
        return len(to_evict)

    def reconcile_live_pods(
        self,
        live_pods: list[tuple[str, str, str]],
        listed_before_mono: float | None = None,
    ) -> int:
        live_uids = {uid for _, uid, _ in live_pods if uid}
        live_names = {name for name, _, _ in live_pods if name}
        live_ips = {lib.normalize_ip(ip) for _, _, ip in live_pods if ip}
        to_evict: list[TenantSession] = []
        with self._idx_lock():
            for sid, sess in list(self.sessions_by_id.items()):
                if listed_before_mono is not None and sess.created_mono > listed_before_mono:
                    continue
                still_live = False
                if sess.pod_uid:
                    still_live = sess.pod_uid in live_uids
                elif sess.pod_name:
                    still_live = sess.pod_name in live_names
                elif sess.pod_ip:
                    still_live = sess.pod_ip in live_ips
                if not still_live:
                    self._remove_session_index_locked(sess)
                    self._record_evicted(sess)
                    to_evict.append(sess)
        for sess in to_evict:
            self._sync_session_checkpoint(sess.session_id)
            log("pod-watch reconciled missing pod:", sess.session_id, sess.pod_name)
            threading.Thread(target=sess.abort_all_pending, daemon=True).start()
        return len(to_evict)

    def reap_expired(self) -> int:
        now = time.time()
        expired: list[TenantSession] = []
        with self._idx_lock():
            for sid, sess in list(self.sessions_by_id.items()):
                if sess.is_expired(now):
                    self._remove_session_index_locked(sess)
                    self._record_evicted(sess)
                    expired.append(sess)
        for sess in expired:
            self._sync_session_checkpoint(sess.session_id)
            log("reaped expired session:", sess.session_id)
            threading.Thread(target=sess.abort_all_pending, daemon=True).start()
        return len(expired)

    def abort_all(self) -> None:
        with self._idx_lock():
            all_sessions = list(self.sessions_by_id.values())
        for sess in all_sessions:
            sess.abort_all_pending()

    def authenticate_sandbox(
        self,
        token: str,
        peer_ip: str,
        *,
        cold_retryable: bool,
    ) -> tuple[TenantSession | None, int, str]:
        """Authenticate sandbox request with dual (token + peer_ip) enforcement."""
        if not token:
            return None, 403, "forbidden"
        now = time.time()
        norm_ip = lib.normalize_ip(peer_ip)
        tok_hash = self._token_hash(token)
        matched_by_token: TenantSession | None = None
        matched_by_ip: TenantSession | None = None
        expired_match: TenantSession | None = None

        with self._idx_lock():
            cand_tok = self.sessions_by_token_hash.get(tok_hash)
            if cand_tok is not None and hmac.compare_digest(token, cand_tok.token):
                if cand_tok.is_expired(now):
                    expired_match = cand_tok
                else:
                    matched_by_token = cand_tok
            cand_ip = self.sessions_by_ip.get(norm_ip)
            if cand_ip is not None:
                if cand_ip.is_expired(now):
                    expired_match = expired_match or cand_ip
                else:
                    matched_by_ip = cand_ip

        if matched_by_token is not None:
            if not self.allow_any_peer_ip and matched_by_token.pod_ip != norm_ip:
                return None, 403, "forbidden"
            return matched_by_token, 200, ""

        if matched_by_ip is not None:
            return None, 403, "forbidden"

        if expired_match is not None:
            self.reap_expired()
            return None, 410, "Session Unknown"

        if self._was_evicted(token):
            return None, 410, "Session Unknown"

        if cold_retryable:
            return None, 503, "session not registered yet"
        return None, 410, "Session Unknown"

    def check_health_session(self, token: str, peer_ip: str) -> tuple[int, str]:
        if token:
            sess, status, err = self.authenticate_sandbox(token, peer_ip, cold_retryable=True)
            return (200, "ok\n") if sess is not None else (status, err)
        norm_ip = lib.normalize_ip(peer_ip)
        now = time.time()
        with self._idx_lock():
            sess = self.sessions_by_ip.get(norm_ip)
            if sess is not None and not sess.is_expired(now):
                return 200, "ok\n"
            if self.allow_any_peer_ip and any(not s.is_expired(now) for s in self.sessions_by_id.values()):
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
            state,
            stop_event,
            cfg,
            log_fn=log,
            namespace_override=cache_ns,
            label_selector="sbxctl.dev/role=blob-cache",
            on_pod_event=state.update_local_blob_cache_pod,
            on_pod_list=state.reconcile_local_blob_cache_pods,
            evict_sessions=False,
        )
    return app_watch


# ---------------------------------------------------------------- HTTP Servers


def _check_s3_snap_available(sess: TenantSession, data_key: str, snap_id: str) -> None:
    if sess.s3.object_exists(data_key) or sess.s3.object_exists(f"snapshots/{snap_id}.json"):
        raise S3ConflictError(409, f"snapshot already exists in S3: {snap_id}")


def make_sandbox_handler(daemon: DaemonState) -> type[BaseHTTPRequestHandler]:
    class SandboxHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 60.0

        def log_message(self, fmt: str, *args: object) -> None:
            log("data", self.address_string(), fmt % args)

        def handle(self) -> None:
            try:
                super().handle()
            except (ConnectionResetError, BrokenPipeError, TimeoutError, socket.timeout):
                self.close_connection = True

        def _send_bytes(
            self,
            status: int,
            content_type: str,
            body: bytes,
            *,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            try:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                if extra_headers:
                    for k, v in extra_headers.items():
                        self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, TimeoutError, socket.timeout):
                self.close_connection = True

        def _send_json(self, status: int, obj: object, extra_headers: dict[str, str] | None = None) -> None:
            self._send_bytes(status, "application/json", json.dumps(obj).encode("utf-8"), extra_headers=extra_headers)

        def _peer_ip(self) -> str:
            return lib.normalize_ip(self.client_address[0] if self.client_address else "")

        def _query(self) -> tuple[str, dict[str, list[str]]]:
            parsed = urllib.parse.urlsplit(self.path)
            return parsed.path, urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

        def _auth(self, *, cold_retryable: bool) -> TenantSession | None:
            token = self.headers.get("X-Sbx-Snapshot-Token", "")
            sess, status, err = daemon.authenticate_sandbox(token, self._peer_ip(), cold_retryable=cold_retryable)
            if sess is not None:
                return sess
            self.close_connection = True
            extra = {"Retry-After": "1"} if status == 503 else None
            self._send_json(status, {"error": err}, extra_headers=extra)
            return None

        def _resolve_restore_part(
            self, sess: TenantSession, qs: dict[str, list[str]]
        ) -> tuple[str, str, str, int, str, int] | None:
            part = "docker" if (qs.get("docker") or [""])[0] == "1" else (qs.get("part") or ["base"])[0]
            if part == "docker":
                if not sess.restore_docker:
                    self._send_json(404, {"error": "no restore docker archive configured"})
                    return None
                return (
                    part,
                    str(sess.restore_docker["key"]),
                    str(sess.restore_docker.get("compression") or "zstd"),
                    int(sess.restore_docker.get("size_bytes") or 0),
                    "tar",
                    0,
                )
            if part == "delta":
                if not sess.restore_delta:
                    self._send_json(404, {"error": "no restore delta archive configured"})
                    return None
                dk = str(sess.restore_delta["data_key"])
                fmt = str(sess.restore_delta.get("format") or ("rafs" if dk.endswith(".rafs") else "tar"))
                return (
                    part,
                    dk,
                    str(sess.restore_delta.get("compression") or "zstd"),
                    int(sess.restore_delta.get("size_bytes") or 0),
                    fmt,
                    int(sess.restore_delta.get("toc_size_bytes") or 0),
                )
            if part == "base":
                if not sess.restore_base:
                    self._send_json(404, {"error": "no restore snapshot configured"})
                    return None
                dk = str(sess.restore_base["data_key"])
                fmt = str(sess.restore_base.get("format") or ("rafs" if dk.endswith(".rafs") else "tar"))
                return (
                    part,
                    dk,
                    str(sess.restore_base.get("compression") or "zstd"),
                    int(sess.restore_base.get("size_bytes") or 0),
                    fmt,
                    int(sess.restore_base.get("toc_size_bytes") or 0),
                )
            if part == "layer":
                layer_name = (qs.get("name") or [""])[0].strip()
                layer = sess.restore_layers.get(layer_name) if layer_name else None
                if not layer:
                    self._send_json(404, {"error": f"no restore layer {layer_name!r} configured"})
                    return None
                dk = str(layer["data_key"])
                fmt = str(layer.get("format") or ("rafs" if dk.endswith(".rafs") else "tar"))
                return (
                    f"layer:{layer_name}",
                    dk,
                    str(layer.get("compression") or "zstd"),
                    int(layer.get("size_bytes") or 0),
                    fmt,
                    int(layer.get("toc_size_bytes") or 0),
                )
            self._send_json(400, {"error": "part must be base, delta, docker, or layer"})
            return None

        def _iter_request_body(self):
            te_vals = lib._header_values(self.headers, "Transfer-Encoding")
            cl = self.headers.get("Content-Length")
            if not te_vals and cl is None:
                raise LookupError("Content-Length or chunked Transfer-Encoding required")
            return lib.iter_sync_http_body(
                self.rfile,
                self.headers,
                require_length=True,
                stream_chunk=STREAM_CHUNK,
            )

        def _read_json_body(self) -> dict:
            te_vals = lib._header_values(self.headers, "Transfer-Encoding")
            cl = self.headers.get("Content-Length")
            if not te_vals and cl is None:
                raise LookupError("Content-Length or chunked Transfer-Encoding required")
            raw = lib.read_sync_http_body(
                self.rfile,
                self.headers,
                max_bytes=MAX_JSON_BODY,
                require_length=True,
            )
            if not raw.strip():
                return {}
            parsed = json.loads(raw.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("JSON body must be an object")
            return parsed

        def do_GET(self) -> None:
            path, qs = self._query()
            if path in ("/livez", "/readyz"):
                self._send_bytes(200, "text/plain; charset=utf-8", b"ok\n")
                return
            if path == "/health":
                ua = (self.headers.get("User-Agent") or "").lower()
                if (qs.get("probe") or [""])[0] == "1" or ua.startswith("kube-probe/"):
                    self._send_bytes(200, "text/plain; charset=utf-8", b"ok\n")
                    return
                token = self.headers.get("X-Sbx-Snapshot-Token", "")
                status, msg = daemon.check_health_session(token, self._peer_ip())
                if status == 200:
                    self._send_bytes(200, "text/plain; charset=utf-8", b"ok\n")
                else:
                    extra = {"Retry-After": "1"} if status == 503 else None
                    self._send_json(status, {"error": msg}, extra_headers=extra)
                return

            if path == "/presign/restore":
                sess = self._auth(cold_retryable=True)
                if sess is None:
                    return
                self._handle_presign_restore(sess, qs)
                return
            if path == "/restore":
                sess = self._auth(cold_retryable=True)
                if sess is None:
                    return
                self._handle_proxy_restore(sess, qs)
                return
            self._send_json(404, {"error": "not found"})

        def _handle_presign_restore(self, sess: TenantSession, qs: dict[str, list[str]]) -> None:
            resolved = self._resolve_restore_part(sess, qs)
            if resolved is None:
                return
            part, restore_key, restore_comp, size_bytes, restore_fmt, toc_size_bytes = resolved
            if size_bytes <= 0:
                try:
                    headed = sess.s3.head_object(restore_key)
                    if headed is not None:
                        size_bytes = headed
                except S3Error as e:
                    if e.status == 404:
                        self._send_json(404, {"error": str(e)})
                        return
                    log("presign restore HEAD warning:", restore_key, e)
            try:
                s3_url = sess.s3.presign("GET", restore_key, expires=PRESIGN_TTL_SECONDS)
            except Exception as e:
                self._send_json(502, {"error": str(e)})
                return
            resp: dict[str, object] = {
                "part": part,
                "key": restore_key,
                "compression": restore_comp,
                "sizeBytes": size_bytes,
                "url": s3_url,
            }
            if restore_fmt == "rafs":
                resp["format"] = "rafs"
                if toc_size_bytes > 0:
                    resp["tocSizeBytes"] = toc_size_bytes
            cache_get = daemon.sign_cache_url("GET", restore_key, expires=PRESIGN_TTL_SECONDS)
            cache_warm = daemon.sign_cache_url("WARM", restore_key, expires=PRESIGN_TTL_SECONDS, origin_url=s3_url)
            if cache_get and cache_warm:
                resp["cacheUrl"] = cache_get
                resp["cacheWarmUrl"] = cache_warm
                pt_url = _build_pull_through_url(cache_get, cache_warm, s3_url)
                if pt_url:
                    resp["pullThroughUrl"] = pt_url
            self._send_json(200, resp)

        def _handle_proxy_restore(self, sess: TenantSession, qs: dict[str, list[str]]) -> None:
            resolved = self._resolve_restore_part(sess, qs)
            if resolved is None:
                return
            _part, restore_key, restore_comp, size_bytes, _restore_fmt, _toc_sz = resolved

            if size_bytes > daemon.range_threshold:
                chunk_size = max(1, daemon.range_chunk)
                ranges = [(s, min(s + chunk_size - 1, size_bytes - 1)) for s in range(0, size_bytes, chunk_size)]
                headers_sent = False
                try:
                    with ThreadPoolExecutor(max_workers=PROXY_RESTORE_WORKERS, thread_name_prefix="s3-get") as pool:
                        futures: dict[int, Future[tuple[bytes, int]]] = {}
                        next_submit = 0
                        while next_submit < len(ranges) and len(futures) < PROXY_RESTORE_WINDOW:
                            s, e = ranges[next_submit]
                            futures[next_submit] = pool.submit(sess.s3.get_range, restore_key, s, e, daemon.read_timeout)
                            next_submit += 1
                        for idx in range(len(ranges)):
                            data, _ = futures.pop(idx).result()
                            if not headers_sent:
                                self.send_response(200)
                                self.send_header("Content-Type", "application/octet-stream")
                                self.send_header("X-Sbx-Compression", restore_comp)
                                self.send_header("Content-Length", str(size_bytes))
                                self.end_headers()
                                headers_sent = True
                            while next_submit < len(ranges) and len(futures) < PROXY_RESTORE_WINDOW:
                                s, e = ranges[next_submit]
                                futures[next_submit] = pool.submit(
                                    sess.s3.get_range, restore_key, s, e, daemon.read_timeout
                                )
                                next_submit += 1
                            self.wfile.write(data)
                        self.wfile.flush()
                    return
                except S3Error as e:
                    if not headers_sent:
                        self._send_json(404 if e.status == 404 else 502, {"error": str(e)})
                    else:
                        self.close_connection = True
                    return
                except (BrokenPipeError, ConnectionResetError):
                    self.close_connection = True
                    return
                except Exception as e:
                    if not headers_sent:
                        self._send_json(502, {"error": str(e)})
                    else:
                        self.close_connection = True
                    return

            sent = 0
            expected_len: int | None = None
            retries = 0
            headers_sent = False
            while True:
                conn = None
                resp = None
                try:
                    conn, resp = sess.s3.get_stream(restore_key, start_byte=sent, read_timeout=daemon.read_timeout)
                    if not headers_sent:
                        self.send_response(200)
                        self.send_header("Content-Type", "application/octet-stream")
                        self.send_header("X-Sbx-Compression", restore_comp)
                        cl = resp.headers.get("Content-Length")
                        if cl is not None:
                            expected_len = int(cl)
                            self.send_header("Content-Length", cl)
                        else:
                            self.close_connection = True
                            self.send_header("Connection", "close")
                        self.end_headers()
                        headers_sent = True
                    while True:
                        chunk = resp.read(STREAM_CHUNK)
                        if not chunk:
                            break
                        self.wfile.write(chunk)
                        sent += len(chunk)
                    if expected_len is not None and sent < expected_len:
                        raise TimeoutError(f"truncated stream {sent}/{expected_len}")
                    self.wfile.flush()
                    return
                except S3Error as e:
                    if not headers_sent:
                        self._send_json(404 if e.status == 404 else 502, {"error": str(e)})
                    else:
                        self.close_connection = True
                    return
                except (BrokenPipeError, ConnectionResetError):
                    self.close_connection = True
                    return
                except (TimeoutError, OSError, http.client.HTTPException) as e:
                    if retries < 3:
                        retries += 1
                        time.sleep(0.2 * (2 ** (retries - 1)))
                        continue
                    if not headers_sent:
                        self._send_json(502, {"error": str(e)})
                    else:
                        self.close_connection = True
                    return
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

        def do_PUT(self) -> None:
            sess = self._auth(cold_retryable=False)
            if sess is None:
                return
            path, qs = self._query()
            if path != "/upload":
                self.close_connection = True
                self._send_json(404, {"error": "not found"})
                return
            snap_id = (qs.get("id") or [""])[0]
            compression = (qs.get("compression") or [""])[0]
            part = (qs.get("part") or ["upper"])[0]
            fmt = (qs.get("format") or ["tar"])[0] or "tar"
            err = sess.validate_id(snap_id)
            if err:
                self.close_connection = True
                self._send_json(err[0], {"error": err[1]})
                return
            if compression not in ("zstd", "gzip"):
                self.close_connection = True
                self._send_json(400, {"error": "compression must be zstd or gzip"})
                return
            if part not in ("upper", "docker"):
                self.close_connection = True
                self._send_json(400, {"error": "part must be upper or docker"})
                return
            if fmt not in ("tar", "rafs"):
                self.close_connection = True
                self._send_json(400, {"error": "format must be tar or rafs"})
                return
            if fmt == "rafs" and part != "upper":
                self.close_connection = True
                self._send_json(400, {"error": "rafs format is only supported for part=upper"})
                return

            upload_key = (snap_id, part)
            abort_ev = threading.Event()
            with sess.lock:
                if sess.evicted:
                    self.close_connection = True
                    self._send_json(410, {"error": "Session Unknown"})
                    return
                if (
                    snap_id in sess.committed
                    or upload_key in sess.uploading
                    or part in sess.pending.get(snap_id, {})
                    or upload_key in sess.presigned
                ):
                    self.close_connection = True
                    self._send_json(409, {"error": "snapshot id already exists"})
                    return
                sess.uploading.add(upload_key)
                sess.upload_aborts[upload_key] = abort_ev

            ext = "zst" if compression == "zstd" else "gz"
            if part == "upper" and fmt == "rafs":
                data_key = f"snapshots/{snap_id}.rafs"
                content_type = "application/octet-stream"
            else:
                data_key = f"snapshots/{snap_id}.tar.{ext}" if part == "upper" else f"snapshots/{snap_id}.docker.tar.{ext}"
                content_type = "application/zstd" if compression == "zstd" else "application/gzip"
            buf = bytearray()
            futures: list[tuple[int, Future[str]]] = []
            next_part_num = 0
            upload_id: str | None = None
            total_bytes = 0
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
                for _pnum, fut in futures:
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
                            if upload_id is None:
                                upload_id = sess.s3.create_multipart(data_key, content_type)
                            part_data = bytes(buf[: daemon.part_size])
                            del buf[: daemon.part_size]
                            next_part_num += 1
                            submit_part(pool, upload_id, next_part_num, part_data)

                    check_aborted()
                    if total_bytes == 0:
                        if upload_id is not None:
                            try:
                                sess.s3.abort_multipart(data_key, upload_id)
                            except Exception:
                                pass
                        self._send_json(400, {"error": "empty snapshot upload"})
                        return

                    parts: list[tuple[int, str]] = []
                    if upload_id is None:
                        sess.s3.put_object(data_key, bytes(buf), content_type, if_none_match=True)
                    else:
                        if len(buf) > 0:
                            check_failed()
                            next_part_num += 1
                            submit_part(pool, upload_id, next_part_num, bytes(buf))
                        parts = [(pnum, fut.result()) for pnum, fut in futures]
                        parts.sort(key=lambda item: item[0])

                with sess.lock:
                    if sess.evicted:
                        raise S3ConflictError(410, "Session Unknown")
                    if abort_ev.is_set():
                        raise S3ConflictError(409, "upload aborted")
                    sess.pending.setdefault(snap_id, {})[part] = {
                        "id": snap_id,
                        "part": part,
                        "compression": compression,
                        "format": fmt,
                        "data_key": data_key,
                        "size_bytes": total_bytes,
                        "upload_id": upload_id,
                        "parts": parts,
                        "verified_by_proxy": True,
                    }
                self._send_json(200, {"id": snap_id, "part": part, "sizeBytes": total_bytes})
            except LookupError as e:
                self.close_connection = True
                self._send_json(411, {"error": str(e)})
            except S3ConflictError as e:
                if upload_id is not None:
                    try:
                        sess.s3.abort_multipart(data_key, upload_id)
                    except Exception:
                        pass
                self.close_connection = True
                self._send_json(409 if e.status == 409 else e.status, {"error": str(e)})
            except lib.PayloadTooLargeError as e:
                if upload_id is not None:
                    try:
                        sess.s3.abort_multipart(data_key, upload_id)
                    except Exception:
                        pass
                self.close_connection = True
                self._send_json(413, {"error": str(e)})
            except ValueError as e:
                if upload_id is not None:
                    try:
                        sess.s3.abort_multipart(data_key, upload_id)
                    except Exception:
                        pass
                self.close_connection = True
                self._send_json(400, {"error": str(e)})
            except Exception as e:
                if upload_id is not None:
                    try:
                        sess.s3.abort_multipart(data_key, upload_id)
                    except Exception:
                        pass
                self.close_connection = True
                self._send_json(502, {"error": str(e)})
            finally:
                with sess.lock:
                    if sess.upload_aborts.get(upload_key) is abort_ev:
                        sess.upload_aborts.pop(upload_key, None)
                        sess.uploading.discard(upload_key)

        def do_POST(self) -> None:
            sess = self._auth(cold_retryable=False)
            if sess is None:
                return
            path, qs = self._query()
            if path not in (
                "/abort",
                "/commit",
                "/presign/upload/local",
                "/presign/upload/init",
                "/presign/upload/parts",
                "/presign/upload/finish",
            ):
                self._send_json(404, {"error": "not found"})
                return

            if path == "/presign/upload/local":
                self._handle_presign_upload_local(sess, qs)
                return

            snap_id = (qs.get("id") or [""])[0]
            err = sess.validate_id(snap_id)
            if err:
                self._send_json(err[0], {"error": err[1]})
                return

            if path == "/abort":
                self._handle_abort(sess, snap_id, qs)
                return
            if path == "/presign/upload/init":
                self._handle_presign_upload_init(sess, snap_id, qs)
                return
            if path == "/presign/upload/parts":
                self._handle_presign_upload_parts(sess, snap_id, qs)
                return
            if path == "/presign/upload/finish":
                self._handle_presign_upload_finish(sess, snap_id, qs)
                return
            self._handle_commit(sess, snap_id, qs)

        def _handle_abort(self, sess: TenantSession, snap_id: str, qs: dict[str, list[str]]) -> None:
            part_filter = (qs.get("part") or [""])[0]
            if part_filter and part_filter not in ("upper", "docker"):
                self._send_json(400, {"error": "part must be upper or docker"})
                return
            to_abort: list[dict] = []
            had_inflight = False
            with sess.lock:
                targets = (part_filter,) if part_filter else ("upper", "docker")
                if part_filter:
                    parts_map = sess.pending.get(snap_id)
                    if parts_map and part_filter in parts_map:
                        to_abort.append(parts_map.pop(part_filter))
                        if not parts_map:
                            sess.pending.pop(snap_id, None)
                else:
                    parts_map = sess.pending.pop(snap_id, None)
                    if parts_map:
                        to_abort.extend(parts_map.values())
                for p in targets:
                    key = (snap_id, p)
                    p_entry = sess.presigned.pop(key, None)
                    if p_entry:
                        to_abort.append(p_entry)
                    abort_ev = sess.upload_aborts.get(key)
                    if abort_ev is not None:
                        abort_ev.set()
                        had_inflight = True
                    else:
                        sess.uploading.discard(key)
            _abort_upload_entries(sess.s3, to_abort, unpin_fn=daemon.unpin_cache_blob, log_prefix="abort error:")
            self._send_json(200, {"aborted": bool(to_abort or had_inflight)})

        def _read_optional_json_body(self) -> dict:
            te = (self.headers.get("Transfer-Encoding") or "").lower()
            cl_raw = self.headers.get("Content-Length")
            if "chunked" not in te and (cl_raw is None or cl_raw.strip() in ("", "0")):
                return {}
            return self._read_json_body()

        def _handle_presign_upload_local(self, sess: TenantSession, qs: dict[str, list[str]]) -> None:
            try:
                body = self._read_optional_json_body()
            except Exception as e:
                self._send_json(400, {"error": str(e)})
                return
            if daemon.is_shutting_down():
                self._send_json(503, {"error": "snapshot proxy shutting down"})
                return
            if not daemon.async_s3_writeback or not daemon.cache_url or not daemon.cache_key:
                self._send_json(501, {"error": "local write-through cache not configured"})
                return
            snap_id = (qs.get("id") or [""])[0] or str(body.get("id") or body.get("snap_id") or body.get("snapId") or "")
            compression = (qs.get("compression") or [""])[0] or str(body.get("compression") or "zstd")
            part = (qs.get("part") or [""])[0] or str(body.get("part") or "upper")
            fmt = (qs.get("format") or [""])[0] or str(body.get("format") or "tar")
            err = sess.validate_id(snap_id)
            if err:
                self._send_json(err[0], {"error": err[1]})
                return
            if compression not in ("zstd", "gzip"):
                self._send_json(400, {"error": "compression must be zstd or gzip"})
                return
            if part not in ("upper", "docker"):
                self._send_json(400, {"error": "part must be upper or docker"})
                return
            if fmt not in ("tar", "rafs"):
                self._send_json(400, {"error": "format must be tar or rafs"})
                return
            if fmt == "rafs" and part != "upper":
                self._send_json(400, {"error": "rafs format is only supported for part=upper"})
                return

            upload_key = (snap_id, part)
            with sess.lock:
                local_inflight = sum(
                    1
                    for e in sess.presigned.values()
                    if e.get("mode") == "local-write-through"
                ) + sum(
                    1
                    for pm in sess.pending.values()
                    for e in pm.values()
                    if e.get("local_flushed")
                )
                if local_inflight >= MAX_PENDING_LOCAL_PER_SESSION:
                    self._send_json(429, {"error": "too many uncommitted local uploads in session"})
                    return
                if (
                    snap_id in sess.committed
                    or upload_key in sess.uploading
                    or part in sess.pending.get(snap_id, {})
                    or upload_key in sess.presigned
                ):
                    self._send_json(409, {"error": "snapshot id already exists"})
                    return
                ext = "zst" if compression == "zstd" else "gz"
                if part == "upper" and fmt == "rafs":
                    data_key = f"snapshots/{snap_id}.rafs"
                    content_type = "application/octet-stream"
                else:
                    data_key = f"snapshots/{snap_id}.tar.{ext}" if part == "upper" else f"snapshots/{snap_id}.docker.tar.{ext}"
                    content_type = "application/zstd" if compression == "zstd" else "application/gzip"
                cache_put_url = daemon.sign_cache_route(
                    "blobs",
                    "PUT:pending_s3",
                    data_key,
                    expires=PRESIGN_TTL_SECONDS,
                    extra_query="pin=pending_s3",
                )
                if not cache_put_url:
                    self._send_json(501, {"error": "local write-through cache not configured"})
                    return
                sess.uploading.add(upload_key)
                sess.presigned[upload_key] = {
                    "id": snap_id,
                    "part": part,
                    "mode": "local-write-through",
                    "compression": compression,
                    "format": fmt,
                    "data_key": data_key,
                    "content_type": content_type,
                    "upload_id": None,
                }
            self._send_json(
                200,
                {
                    "mode": "local-write-through",
                    "id": snap_id,
                    "part": part,
                    "key": data_key,
                    "contentType": content_type,
                    "cachePutUrl": cache_put_url,
                },
            )

        def _handle_presign_upload_init(self, sess: TenantSession, snap_id: str, qs: dict[str, list[str]]) -> None:
            compression = (qs.get("compression") or [""])[0]
            part = (qs.get("part") or ["upper"])[0]
            mode = (qs.get("mode") or ["single"])[0]
            fmt = (qs.get("format") or ["tar"])[0] or "tar"
            if compression not in ("zstd", "gzip"):
                self._send_json(400, {"error": "compression must be zstd or gzip"})
                return
            if part not in ("upper", "docker"):
                self._send_json(400, {"error": "part must be upper or docker"})
                return
            if mode not in ("single", "multipart"):
                self._send_json(400, {"error": "mode must be single or multipart"})
                return
            if fmt not in ("tar", "rafs"):
                self._send_json(400, {"error": "format must be tar or rafs"})
                return
            if fmt == "rafs" and part != "upper":
                self._send_json(400, {"error": "rafs format is only supported for part=upper"})
                return
            try:
                count = min(max(1, int((qs.get("parts") or ["16"])[0])), 64)
            except ValueError:
                self._send_json(400, {"error": "invalid parts count"})
                return

            upload_key = (snap_id, part)
            with sess.lock:
                if sess.evicted:
                    self._send_json(410, {"error": "Session Unknown"})
                    return
                if (
                    snap_id in sess.committed
                    or upload_key in sess.uploading
                    or part in sess.pending.get(snap_id, {})
                    or upload_key in sess.presigned
                ):
                    self._send_json(409, {"error": "snapshot id already exists"})
                    return
                sess.uploading.add(upload_key)

            ext = "zst" if compression == "zstd" else "gz"
            if part == "upper" and fmt == "rafs":
                data_key = f"snapshots/{snap_id}.rafs"
                content_type = "application/octet-stream"
            else:
                data_key = f"snapshots/{snap_id}.tar.{ext}" if part == "upper" else f"snapshots/{snap_id}.docker.tar.{ext}"
                content_type = "application/zstd" if compression == "zstd" else "application/gzip"
            upload_id: str | None = None
            try:
                _check_s3_snap_available(sess, data_key, snap_id)
                resp: dict[str, object] = {
                    "mode": mode,
                    "id": snap_id,
                    "part": part,
                    "key": data_key,
                    "contentType": content_type,
                    "partSizeBytes": daemon.part_size,
                }
                if mode == "single":
                    resp["url"] = sess.s3.presign(
                        "PUT",
                        data_key,
                        expires=PRESIGN_TTL_SECONDS,
                        signed_headers={"If-None-Match": "*"},
                    )
                    resp["headers"] = {"If-None-Match": "*"}
                else:
                    upload_id = sess.s3.create_multipart(data_key, content_type)
                    resp["uploadId"] = upload_id
                    resp["partUrls"] = {
                        str(n): sess.s3.presign(
                            "PUT",
                            data_key,
                            query=[("partNumber", str(n)), ("uploadId", upload_id)],
                            expires=PRESIGN_TTL_SECONDS,
                        )
                        for n in range(1, count + 1)
                    }
                with sess.lock:
                    if sess.evicted:
                        raise S3ConflictError(410, "Session Unknown")
                    sess.presigned[upload_key] = {
                        "id": snap_id,
                        "part": part,
                        "mode": mode,
                        "compression": compression,
                        "format": fmt,
                        "data_key": data_key,
                        "upload_id": upload_id,
                    }
                self._send_json(200, resp)
            except S3ConflictError as e:
                if upload_id is not None:
                    try:
                        sess.s3.abort_multipart(data_key, upload_id)
                    except Exception:
                        pass
                with sess.lock:
                    sess.presigned.pop(upload_key, None)
                    sess.uploading.discard(upload_key)
                self._send_json(409 if e.status == 409 else e.status, {"error": str(e)})
            except Exception as e:
                if upload_id is not None:
                    try:
                        sess.s3.abort_multipart(data_key, upload_id)
                    except Exception:
                        pass
                with sess.lock:
                    sess.presigned.pop(upload_key, None)
                    sess.uploading.discard(upload_key)
                self._send_json(502, {"error": str(e)})

        def _handle_presign_upload_parts(self, sess: TenantSession, snap_id: str, qs: dict[str, list[str]]) -> None:
            part = (qs.get("part") or ["upper"])[0]
            if part not in ("upper", "docker"):
                self._send_json(400, {"error": "part must be upper or docker"})
                return
            try:
                start = int((qs.get("start") or ["1"])[0])
                count = int((qs.get("count") or ["16"])[0])
            except ValueError:
                self._send_json(400, {"error": "invalid start or count"})
                return
            if start < 1 or start > 10000 or count < 1 or count > 64:
                self._send_json(400, {"error": "start/count out of range"})
                return
            with sess.lock:
                if sess.evicted:
                    self._send_json(410, {"error": "Session Unknown"})
                    return
                entry = sess.presigned.get((snap_id, part))
            if not entry:
                self._send_json(404, {"error": "no active presigned upload for id/part"})
                return
            if entry["mode"] != "multipart" or not entry.get("upload_id"):
                self._send_json(400, {"error": "upload is not multipart"})
                return
            end = min(10000, start + count - 1)
            part_urls = {
                str(n): sess.s3.presign(
                    "PUT",
                    entry["data_key"],
                    query=[("partNumber", str(n)), ("uploadId", entry["upload_id"])],
                    expires=PRESIGN_TTL_SECONDS,
                )
                for n in range(start, end + 1)
            }
            self._send_json(200, {"partUrls": part_urls})

        def _handle_presign_upload_finish(self, sess: TenantSession, snap_id: str, qs: dict[str, list[str]]) -> None:
            part = (qs.get("part") or ["upper"])[0]
            if part not in ("upper", "docker"):
                self._send_json(400, {"error": "part must be upper or docker"})
                return
            try:
                body = self._read_json_body()
            except lib.PayloadTooLargeError as e:
                self._send_json(413, {"error": str(e)})
                return
            except LookupError as e:
                self._send_json(411, {"error": str(e)})
                return
            except Exception as e:
                self._send_json(400, {"error": str(e)})
                return
            size_bytes = body.get("sizeBytes")
            if not isinstance(size_bytes, int) or isinstance(size_bytes, bool) or size_bytes <= 0:
                self._send_json(400, {"error": "sizeBytes must be a positive integer"})
                return
            toc_size_bytes = body.get("tocSizeBytes")
            if toc_size_bytes is not None and (not isinstance(toc_size_bytes, int) or isinstance(toc_size_bytes, bool) or toc_size_bytes <= 0):
                self._send_json(400, {"error": "tocSizeBytes must be a positive integer"})
                return
            upload_key = (snap_id, part)
            with sess.lock:
                if sess.evicted:
                    self._send_json(410, {"error": "Session Unknown"})
                    return
                entry = sess.presigned.get(upload_key)
                if not entry:
                    self._send_json(404, {"error": "no active presigned upload for id/part"})
                    return
                entry = dict(entry)

            mode = entry["mode"]
            parts: list[tuple[int, str]] = []
            if mode == "multipart":
                raw_parts = body.get("parts")
                if not isinstance(raw_parts, list) or not raw_parts:
                    self._send_json(400, {"error": "parts list required for multipart upload"})
                    return
                seen_nums: set[int] = set()
                for item in raw_parts:
                    if not isinstance(item, dict):
                        self._send_json(400, {"error": "invalid part entry"})
                        return
                    pnum = item.get("partNumber")
                    etag = item.get("etag")
                    etag_str = etag.strip() if isinstance(etag, str) else ""
                    if (
                        not isinstance(pnum, int)
                        or isinstance(pnum, bool)
                        or pnum < 1
                        or pnum > 10000
                        or pnum in seen_nums
                        or not ETAG_RE.match(etag_str)
                    ):
                        self._send_json(400, {"error": "invalid partNumber or etag"})
                        return
                    seen_nums.add(pnum)
                    parts.append((pnum, etag_str))
                parts.sort(key=lambda pair: pair[0])
            elif mode == "local-write-through":
                present, actual_size, _pinned = daemon.head_cache_blob(entry["data_key"])
                if not present:
                    self._send_json(400, {"error": "uploaded object missing in local cache"})
                    return
                if actual_size is not None and (actual_size <= 0 or actual_size != size_bytes):
                    self._send_json(
                        400,
                        {"error": f"sizeBytes mismatch with local cache object ({size_bytes} != {actual_size})"},
                    )
                    return
            else:
                try:
                    actual_size = sess.s3.head_object(entry["data_key"])
                except S3Error as e:
                    if e.status in (403, 404):
                        self._send_json(400, {"error": "uploaded object missing in S3"})
                        return
                    self._send_json(502, {"error": str(e)})
                    return
                if actual_size is not None:
                    if actual_size <= 0 or actual_size != size_bytes:
                        self._send_json(
                            400,
                            {"error": f"sizeBytes mismatch with S3 object ({size_bytes} != {actual_size})"},
                        )
                        return

            with sess.lock:
                if sess.evicted:
                    self._send_json(410, {"error": "Session Unknown"})
                    return
                if upload_key not in sess.presigned:
                    self._send_json(409, {"error": "upload already finalized or aborted"})
                    return
                local_flushed = mode == "local-write-through" or bool(body.get("localFlushed"))
                sess.presigned.pop(upload_key, None)
                sess.uploading.discard(upload_key)
                sess.pending.setdefault(snap_id, {})[part] = {
                    "id": snap_id,
                    "part": part,
                    "compression": entry["compression"],
                    "format": entry.get("format") or ("rafs" if str(entry["data_key"]).endswith(".rafs") else "tar"),
                    "data_key": entry["data_key"],
                    "size_bytes": size_bytes,
                    **({"toc_size_bytes": toc_size_bytes} if toc_size_bytes is not None else {}),
                    "upload_id": entry.get("upload_id"),
                    "parts": parts,
                    "verified_by_proxy": False,
                    "local_flushed": local_flushed,
                }
            self._send_json(200, {"id": snap_id, "part": part, "sizeBytes": size_bytes})

        def _handle_commit(self, sess: TenantSession, snap_id: str, qs: dict[str, list[str]]) -> None:
            try:
                body = self._read_optional_json_body()
            except Exception as e:
                self._send_json(400, {"error": str(e)})
                return

            is_exit = (qs.get("exit") or [""])[0] == "1"
            kind = (qs.get("kind") or ["base"])[0]
            docker_mode_raw = (qs.get("docker") or [""])[0]
            docker_digest = (qs.get("docker_digest") or [""])[0]
            if kind not in ("base", "delta"):
                self._send_json(400, {"error": "kind must be base or delta"})
                return
            if kind == "delta" and not sess.restore_base:
                self._send_json(400, {"error": "delta commit requires restore_base"})
                return
            if docker_mode_raw and docker_mode_raw not in ("none", "inherit", "new"):
                self._send_json(400, {"error": "docker must be none, inherit, or new"})
                return

            if not daemon.try_begin_commit():
                self._send_json(503, {"error": "snapshot proxy shutting down"})
                return
            try:
                self._handle_commit_inner(sess, snap_id, body, kind, docker_mode_raw, docker_digest, is_exit)
            finally:
                daemon.end_commit()

        def _handle_commit_inner(
            self,
            sess: TenantSession,
            snap_id: str,
            body: dict,
            kind: str,
            docker_mode_raw: str,
            docker_digest: str,
            is_exit: bool,
        ) -> None:
            allowed_local_keys = {
                f"snapshots/{snap_id}.tar.zst": ("upper", "zstd", "tar"),
                f"snapshots/{snap_id}.tar.gz": ("upper", "gzip", "tar"),
                f"snapshots/{snap_id}.rafs": ("upper", "zstd", "rafs"),
                f"snapshots/{snap_id}.docker.tar.zst": ("docker", "zstd", "tar"),
                f"snapshots/{snap_id}.docker.tar.gz": ("docker", "gzip", "tar"),
            }
            commit_toc_size = body.get("tocSizeBytes")
            if commit_toc_size is not None and (not isinstance(commit_toc_size, int) or isinstance(commit_toc_size, bool) or commit_toc_size <= 0):
                self._send_json(400, {"error": "tocSizeBytes must be a positive integer"})
                return
            raw_local_keys = body.get("localFlushedKeys")
            explicit_local: dict[str, tuple[str, str, str]] = {}
            if raw_local_keys is not None:
                if not isinstance(raw_local_keys, list):
                    self._send_json(400, {"error": "localFlushedKeys must be a list"})
                    return
                for raw_k in raw_local_keys:
                    if not isinstance(raw_k, str) or not raw_k.strip():
                        self._send_json(400, {"error": "localFlushedKeys entries must be non-empty strings"})
                        return
                    k = raw_k.strip()
                    mapped = allowed_local_keys.get(k)
                    if mapped is None:
                        self._send_json(403, {"error": f"localFlushedKeys key does not belong to snapshot {snap_id}: {k}"})
                        return
                    part_name, comp_name, fmt_name = mapped
                    if part_name in explicit_local and explicit_local[part_name][0] != k:
                        self._send_json(400, {"error": f"duplicate localFlushedKeys for part {part_name}"})
                        return
                    explicit_local[part_name] = (k, comp_name, fmt_name)

            keys_to_head: dict[str, tuple[str, str, str]] = dict(explicit_local)
            with sess.lock:
                if sess.evicted:
                    self._send_json(410, {"error": "Session Unknown"})
                    return
                if snap_id in sess.committed:
                    if is_exit:
                        self._send_json(200, sess.committed[snap_id])
                        return
                    self._send_json(409, {"error": "snapshot already committed"})
                    return
                existing_pending = sess.pending.get(snap_id) or {}
                for p_name, p_entry in existing_pending.items():
                    if p_entry.get("local_flushed"):
                        dk_p = str(p_entry["data_key"])
                        fmt_p = str(p_entry.get("format") or ("rafs" if dk_p.endswith(".rafs") else "tar"))
                        keys_to_head.setdefault(p_name, (dk_p, str(p_entry["compression"]), fmt_p))

            if keys_to_head and (not daemon.cache_url or not daemon.cache_key):
                self._send_json(501, {"error": "local write-through cache not configured"})
                return

            verified_local: dict[str, tuple[str, str, str, int]] = {}
            for p_name, (dkey, comp_name, fmt_name) in keys_to_head.items():
                ok_head, cl_val, pinned = daemon.head_cache_blob(dkey, timeout=5.0)
                if not ok_head or cl_val is None or cl_val <= 0:
                    self._send_json(404, {"error": f"local blob not found in cache: {dkey}"})
                    return
                if pinned != "pending_s3":
                    if not daemon.pin_cache_blob(dkey, kind="pending_s3", timeout=5.0):
                        self._send_json(507, {"error": f"could not pin local blob pending_s3: {dkey}"})
                        return
                verified_local[p_name] = (dkey, comp_name, fmt_name, cl_val)

            with sess.lock:
                if sess.evicted:
                    self._send_json(410, {"error": "Session Unknown"})
                    return
                if snap_id in sess.committed:
                    if is_exit:
                        self._send_json(200, sess.committed[snap_id])
                        return
                    self._send_json(409, {"error": "snapshot already committed"})
                    return
                parts_map = dict(sess.pending.get(snap_id) or {})
                for p_name, (dkey, comp_name, fmt_name, cl_val) in verified_local.items():
                    existing = parts_map.get(p_name)
                    if existing is not None:
                        if existing["data_key"] != dkey:
                            self._send_json(400, {"error": f"localFlushedKeys mismatch for part {p_name}"})
                            return
                        existing["local_flushed"] = True
                        if "format" not in existing:
                            existing["format"] = fmt_name
                        if int(existing.get("size_bytes") or 0) <= 0:
                            existing["size_bytes"] = cl_val
                    else:
                        parts_map[p_name] = {
                            "id": snap_id,
                            "part": p_name,
                            "compression": comp_name,
                            "format": fmt_name,
                            "data_key": dkey,
                            "size_bytes": cl_val,
                            "upload_id": None,
                            "parts": [],
                            "verified_by_proxy": False,
                            "local_flushed": True,
                        }
                    sess.presigned.pop((snap_id, p_name), None)
                    sess.uploading.discard((snap_id, p_name))

                if "upper" not in parts_map:
                    self._send_json(404, {"error": "no pending upload for id"})
                    return
                if commit_toc_size is not None and not parts_map["upper"].get("toc_size_bytes"):
                    parts_map["upper"]["toc_size_bytes"] = commit_toc_size
                docker_mode = docker_mode_raw or ("new" if "docker" in parts_map else "none")
                if docker_mode == "new" and "docker" not in parts_map:
                    self._send_json(400, {"error": "docker=new requires a pending docker upload"})
                    return
                if docker_mode == "inherit" and not sess.restore_docker:
                    self._send_json(400, {"error": "docker=inherit requires a restored docker archive"})
                    return
                sess.pending.pop(snap_id, None)

            upper_entry = parts_map["upper"]
            docker_entry = parts_map.get("docker") if docker_mode == "new" else None
            completed_entries: set[str] = set()
            uncompleted = [e for e in (upper_entry, docker_entry) if e is not None]
            staged_wb_keys: list[str] = []
            manifest_written = False

            def cleanup_failed_commit() -> None:
                if not manifest_written:
                    daemon.rollback_s3_writebacks(staged_wb_keys)
                else:
                    daemon.start_s3_writebacks(staged_wb_keys)
                for entry in uncompleted:
                    if entry.get("upload_id") and entry["part"] not in completed_entries:
                        try:
                            sess.s3.abort_multipart(entry["data_key"], entry["upload_id"])
                        except Exception:
                            pass
                    elif not manifest_written and entry.get("local_flushed"):
                        daemon.unpin_cache_blob(str(entry["data_key"]), kind="pending_s3")

            try:
                if any(not e.get("local_flushed") and e.get("upload_id") for e in uncompleted):
                    if sess.s3.object_exists(f"snapshots/{snap_id}.json"):
                        raise S3ConflictError(409, f"S3 key already exists: snapshots/{snap_id}.json")
                if is_exit and not sess.boot:
                    raise ValueError("session missing boot id for exit record")

                for entry in uncompleted:
                    if not entry.get("local_flushed") and entry.get("upload_id"):
                        sess.s3.complete_multipart(entry["data_key"], entry["upload_id"], entry["parts"])
                    completed_entries.add(entry["part"])
                    if not entry.get("local_flushed") and not entry.get("verified_by_proxy"):
                        headed = sess.s3.head_object(entry["data_key"])
                        if headed is not None:
                            if headed <= 0 or headed != int(entry["size_bytes"]):
                                raise ValueError(
                                    f"sizeBytes mismatch with S3 object for {entry['part']} ({entry['size_bytes']} != {headed})"
                                )

                with sess.lock:
                    if sess.evicted:
                        raise S3ConflictError(410, "Session Unknown")

                now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                upper_size = int(upper_entry["size_bytes"])
                upper_fmt = str(upper_entry.get("format") or ("rafs" if str(upper_entry["data_key"]).endswith(".rafs") else "tar"))
                upper_toc_sz = int(upper_entry.get("toc_size_bytes") or 0)
                manifest: dict[str, object] = {
                    "version": 2,
                    "kind": kind,
                    "id": snap_id,
                    "image": sess.image,
                    "arch": sess.arch,
                    "compression": upper_entry["compression"],
                    "dataKey": upper_entry["data_key"],
                    "sizeBytes": upper_size,
                    "sandbox": sess.sandbox,
                    "createdAt": now,
                }
                if upper_fmt == "rafs":
                    manifest["format"] = "rafs"
                    if upper_toc_sz > 0:
                        manifest["tocSizeBytes"] = upper_toc_sz
                if daemon.node_name:
                    manifest["cacheNode"] = daemon.node_name
                base_id = ""
                if kind == "delta" and sess.restore_base is not None:
                    base_id = str(sess.restore_base["id"])
                    base_ref: dict[str, object] = {
                        "id": base_id,
                        "dataKey": sess.restore_base["data_key"],
                        "compression": sess.restore_base["compression"],
                        "sizeBytes": int(sess.restore_base.get("size_bytes") or 0),
                    }
                    rb_fmt = str(sess.restore_base.get("format") or ("rafs" if str(sess.restore_base["data_key"]).endswith(".rafs") else "tar"))
                    if rb_fmt == "rafs":
                        base_ref["format"] = "rafs"
                        rb_toc = int(sess.restore_base.get("toc_size_bytes") or 0)
                        if rb_toc > 0:
                            base_ref["tocSizeBytes"] = rb_toc
                    manifest["base"] = base_ref

                docker_owner = ""
                if docker_mode == "new" and docker_entry is not None:
                    docker_owner = snap_id
                    manifest["dockerKey"] = docker_entry["data_key"]
                    manifest["dockerCompression"] = docker_entry["compression"]
                    manifest["dockerSizeBytes"] = int(docker_entry["size_bytes"])
                    manifest["dockerOwner"] = docker_owner
                    if docker_digest:
                        manifest["dockerDigest"] = docker_digest
                elif docker_mode == "inherit" and sess.restore_docker is not None:
                    rd = sess.restore_docker
                    docker_owner = str(rd.get("owner") or "")
                    manifest["dockerKey"] = str(rd["key"])
                    manifest["dockerCompression"] = str(rd.get("compression") or upper_entry["compression"])
                    manifest["dockerSizeBytes"] = int(rd.get("size_bytes") or 0)
                    if docker_owner:
                        manifest["dockerOwner"] = docker_owner
                    if rd.get("digest"):
                        manifest["dockerDigest"] = str(rd["digest"])

                wb_items = [
                    {
                        "bucket": sess.bucket,
                        "region": sess.region,
                        "key": str(entry["data_key"]),
                        "contentType": (
                            "application/octet-stream"
                            if entry.get("format") == "rafs" or str(entry["data_key"]).endswith(".rafs")
                            else ("application/zstd" if entry["compression"] == "zstd" else "application/gzip")
                        ),
                        "sizeBytes": int(entry["size_bytes"]),
                    }
                    for entry in uncompleted
                    if entry.get("local_flushed")
                ]
                staged_wb_keys = daemon.stage_s3_writebacks(wb_items)

                ref_ids: set[str] = set()
                if base_id and base_id != snap_id:
                    ref_ids.add(base_id)
                if docker_owner and docker_owner != snap_id:
                    ref_ids.add(docker_owner)
                for ref_id in sorted(ref_ids):
                    sess.s3.put_object(f"refs/{ref_id}/{snap_id}", b"", "application/octet-stream", if_none_match=False)

                sess.s3.put_object(
                    f"snapshots/{snap_id}.json",
                    json.dumps(manifest).encode("utf-8"),
                    "application/json",
                    if_none_match=True,
                )
                manifest_written = True

                full_id = f"nitro:s3:{snap_id}"
                if is_exit:
                    exit_record = {"snapshot": full_id, "createdAt": now}
                    sess.s3.put_object(
                        f"exits/{sess.pod_name}/{sess.boot}.json",
                        json.dumps(exit_record).encode("utf-8"),
                        "application/json",
                        if_none_match=True,
                    )

                flushed_keys = [str(entry["data_key"]) for entry in uncompleted if entry.get("local_flushed")]
                if flushed_keys:
                    daemon.start_s3_writebacks(flushed_keys)
                for entry in uncompleted:
                    if not entry.get("local_flushed"):
                        daemon.warm_cache_blob(sess.s3, str(entry["data_key"]), timeout=1.0)

                res: dict[str, object] = {
                    "snapshot": full_id,
                    "sizeBytes": upper_size,
                    "kind": kind,
                    "dataKey": upper_entry["data_key"],
                }
                if upper_fmt == "rafs":
                    res["format"] = "rafs"
                    if upper_toc_sz > 0:
                        res["tocSizeBytes"] = upper_toc_sz
                if "base" in manifest and isinstance(manifest["base"], dict):
                    res["base"] = {
                        "id": manifest["base"]["id"],
                        "dataKey": manifest["base"]["dataKey"],
                    }
                if "dockerKey" in manifest:
                    res["dockerKey"] = manifest["dockerKey"]
                if flushed_keys:
                    res["localFlushedKeys"] = flushed_keys
                with sess.lock:
                    sess.committed[snap_id] = res
                daemon.checkpoint_session(sess.session_id)
                self._send_json(200, res)
            except S3ConflictError as e:
                cleanup_failed_commit()
                self._send_json(409 if e.status == 409 else e.status, {"error": str(e)})
            except ValueError as e:
                cleanup_failed_commit()
                self._send_json(400, {"error": str(e)})
            except Exception as e:
                log("commit error:", snap_id, repr(e))
                cleanup_failed_commit()
                self._send_json(502, {"error": str(e)})

    return SandboxHandler


def make_admin_handler(daemon: DaemonState) -> type[BaseHTTPRequestHandler]:
    class AdminHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 60.0

        def log_message(self, fmt: str, *args: object) -> None:
            log("admin", self.address_string(), fmt % args)

        def handle(self) -> None:
            try:
                super().handle()
            except (ConnectionResetError, BrokenPipeError, TimeoutError, socket.timeout):
                self.close_connection = True

        def _send_json(self, status: int, obj: object) -> None:
            body = json.dumps(obj).encode("utf-8")
            try:
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, TimeoutError, socket.timeout):
                self.close_connection = True

        def _dispatch(self, method: str) -> None:
            ts_hdr = self.headers.get("X-Sbx-Timestamp")
            sig_hdr = self.headers.get("X-Sbx-Signature")
            ok_pre, err_pre = lib.precheck_admin_headers(ts_hdr, sig_hdr)
            if not ok_pre:
                self.close_connection = True
                self._send_json(401, {"error": err_pre})
                return

            try:
                raw_body = lib.read_sync_http_body(self.rfile, self.headers, max_bytes=MAX_JSON_BODY)
            except lib.PayloadTooLargeError as e:
                self.close_connection = True
                self._send_json(413, {"error": str(e)})
                return
            except Exception as e:
                self.close_connection = True
                self._send_json(400, {"error": str(e)})
                return

            ok, err = lib.verify_admin_hmac(
                daemon.hmac_key,
                method,
                self.path,
                raw_body,
                ts_hdr,
                sig_hdr,
            )
            if not ok:
                self.close_connection = True
                self._send_json(401, {"error": err})
                return

            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path

            if method == "GET" and path == "/admin/health":
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "bootId": daemon.boot_id,
                        "sessions": daemon.active_count(),
                    },
                )
                return

            if method == "GET" and path == "/admin/pending-uploads":
                pending = daemon.pending_uploads_snapshot()
                self._send_json(200, {"pending": pending, "count": len(pending)})
                return

            if method == "POST" and path == "/admin/sessions/bulk":
                try:
                    body = json.loads(raw_body.decode("utf-8")) if raw_body.strip() else {}
                except ValueError as e:
                    self._send_json(400, {"error": f"invalid json: {e}"})
                    return
                if isinstance(body, list):
                    specs, replace = body, False
                elif isinstance(body, dict) and isinstance(body.get("sessions"), list):
                    specs = body["sessions"]
                    replace = bool(body.get("replace", False))
                else:
                    self._send_json(400, {"error": "expected {sessions: [...]} or [...] "})
                    return
                try:
                    added, total = daemon.bulk_sessions(specs, replace=replace)
                except ValueError as e:
                    self._send_json(400, {"error": str(e)})
                    return
                self._send_json(200, {"ok": True, "count": added, "sessions": total})
                return

            if path.startswith("/admin/sessions/"):
                session_id = urllib.parse.unquote(path[len("/admin/sessions/") :]).strip()
                if not session_id or "/" in session_id:
                    self._send_json(400, {"error": "invalid sessionId"})
                    return
                if method == "PUT":
                    try:
                        body = json.loads(raw_body.decode("utf-8")) if raw_body.strip() else {}
                    except ValueError as e:
                        self._send_json(400, {"error": f"invalid json: {e}"})
                        return
                    if not isinstance(body, dict):
                        self._send_json(400, {"error": "body must be JSON object"})
                        return
                    try:
                        _, count = daemon.upsert_session(session_id, body)
                    except ValueError as e:
                        self._send_json(400, {"error": str(e)})
                        return
                    self._send_json(200, {"ok": True, "sessionId": session_id, "sessions": count})
                    return
                if method == "DELETE":
                    deleted = daemon.delete_session(session_id)
                    self._send_json(200, {"ok": True, "sessionId": session_id, "deleted": deleted})
                    return

            self._send_json(404, {"error": "not found"})

        def do_GET(self) -> None:
            self._dispatch("GET")

        def do_PUT(self) -> None:
            self._dispatch("PUT")

        def do_POST(self) -> None:
            self._dispatch("POST")

        def do_DELETE(self) -> None:
            self._dispatch("DELETE")

    return AdminHandler


# ---------------------------------------------------------------- Main entrypoint


def run_daemon(cfg_path: str) -> None:
    with open(cfg_path, encoding="utf-8") as f:
        cfg = json.load(f)
    hmac_key = lib.load_secret_key(cfg, "hmac_key", "hmac_key_file")
    if not hmac_key:
        raise SystemExit("snapshot-daemon: hmac_key or hmac_key_file is required")

    default_region = str(cfg.get("region") or os.environ.get("AWS_REGION") or "us-east-1")
    creds = CredentialProvider(default_region)
    daemon = DaemonState(cfg, creds, hmac_key)
    daemon.load_checkpoint()

    listen = str(cfg.get("listen") or "0.0.0.0")
    port = int(cfg.get("port") if cfg.get("port") is not None else 8080)
    admin_listen = str(cfg.get("admin_listen") or listen)
    admin_port = int(cfg.get("admin_port") if cfg.get("admin_port") is not None else 8081)

    data_server = lib.ReusableThreadingHTTPServer((listen, port), make_sandbox_handler(daemon))
    admin_server = lib.ReusableThreadingHTTPServer((admin_listen, admin_port), make_admin_handler(daemon))
    stop_event = threading.Event()

    def on_signal(signum: int) -> None:
        log("received signal", signum, "shutting down")
        daemon.begin_shutdown()
        stop_event.set()
        threading.Thread(target=data_server.shutdown, daemon=True).start()
        threading.Thread(target=admin_server.shutdown, daemon=True).start()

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

    actual_data_port = data_server.server_address[1]
    actual_admin_port = admin_server.server_address[1]
    admin_thread = threading.Thread(target=admin_server.serve_forever, name="admin-http", daemon=True)
    admin_thread.start()

    ready_file = cfg.get("ready_file")
    if isinstance(ready_file, str) and ready_file:
        tmp_ready = f"{ready_file}.{os.getpid()}.tmp"
        with open(tmp_ready, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "port": actual_data_port,
                    "adminPort": actual_admin_port,
                    "bootId": daemon.boot_id,
                },
                f,
            )
        os.replace(tmp_ready, ready_file)

    log(
        "ready",
        f"data={listen}:{actual_data_port}",
        f"admin={admin_listen}:{actual_admin_port}",
        f"bootId={daemon.boot_id}",
        f"sessions={daemon.active_count()}",
    )
    try:
        data_server.serve_forever()
    finally:
        daemon.begin_shutdown()
        stop_event.set()
        stop_sig()
        admin_server.shutdown()
        raw_drain = cfg.get("drain_timeout_seconds")
        # Share one shutdown budget (capped at 105s) across commit wait + S3 writeback drain
        # so snapshot-daemon finishes before blob-cache (110s) and K8s SIGKILL (120s).
        total_budget = min(105.0, float(raw_drain if raw_drain is not None else 105.0))
        shutdown_deadline = time.monotonic() + max(0.0, total_budget)
        commit_wait = min(30.0, max(0.0, shutdown_deadline - time.monotonic()))
        left_commits = daemon.wait_active_commits(timeout=commit_wait)
        if left_commits > 0:
            log(f"shutdown proceeding with {left_commits} active commit(s) still running")
        drain_timeout = max(0.0, shutdown_deadline - time.monotonic())
        daemon.drain_pending_uploads(timeout=drain_timeout)
        daemon.abort_all()
        data_server.server_close()
        admin_server.server_close()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: snapshot-daemon.py <config.json>")
    run_daemon(sys.argv[1])
