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
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import hmac
import http.client
from http.server import BaseHTTPRequestHandler
import ipaddress
import json
import os
import re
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
DEFAULT_PART_SIZE = 16 * 1024 * 1024
DEFAULT_RANGE_THRESHOLD = 32 * 1024 * 1024
DEFAULT_RANGE_CHUNK = 16 * 1024 * 1024
DEFAULT_READ_TIMEOUT = 20.0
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
        body: bytes = b"",
        extra_headers: dict[str, str] | None = None,
        timeout: float = 120.0,
        use_pool: bool = True,
        unsigned: bool = False,
    ) -> tuple[http.client.HTTPConnection, http.client.HTTPResponse]:
        q = query or []
        hdrs = extra_headers or {}
        if unsigned and body:
            payload_hash = "UNSIGNED-PAYLOAD"
        else:
            payload_hash = EMPTY_SHA256 if not body else hashlib.sha256(body).hexdigest()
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
            if body:
                signed["Content-Length"] = str(len(body))
            if use_pool:
                conn, reused = self._get_conn(timeout)
            else:
                conn, reused = self._new_conn(timeout), False
            try:
                conn.request(method, request_target, body=body if body else None, headers=signed)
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
        body: bytes = b"",
        extra_headers: dict[str, str] | None = None,
        timeout: float = 120.0,
        unsigned: bool = False,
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
        status, _, body = self._request("PUT", key, body=data, extra_headers=hdrs, timeout=120.0, unsigned=use_unsigned)
        if status in (409, 412):
            raise S3ConflictError(409, f"S3 key already exists: {key}")
        if status not in (200, 201):
            raise S3Error(status, f"S3 PUT {key} returned HTTP {status}: {body.decode(errors='replace')[:250]}")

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

    def upload_part(self, key: str, upload_id: str, part_number: int, data: bytes) -> str:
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
    return {
        "id": str(raw.get("id") or ""),
        "data_key": data_key.strip(),
        "compression": str(raw.get("compression") or "zstd"),
        "size_bytes": int(raw.get("sizeBytes") if raw.get("sizeBytes") is not None else (raw.get("size_bytes") or 0)),
    }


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
    ) -> None:
        self.session_id = session_id
        self.s3 = s3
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
        for parts_map in snaps:
            for entry in parts_map.values():
                if entry.get("upload_id"):
                    try:
                        self.s3.abort_multipart(entry["data_key"], entry["upload_id"])
                    except Exception as e:
                        log("abort pending error:", self.session_id, e)
        for entry in presigned:
            if entry.get("upload_id"):
                try:
                    self.s3.abort_multipart(entry["data_key"], entry["upload_id"])
                except Exception as e:
                    log("abort presigned error:", self.session_id, e)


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

        self.lock = threading.RLock()
        self._s3_clients: dict[tuple[str, str], S3Client] = {}
        self.sessions_by_id: dict[str, TenantSession] = {}
        self.sessions_by_ip: dict[str, TenantSession] = {}
        self._evicted_tokens: OrderedDict[str, float] = OrderedDict()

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

    def sign_cache_url(self, op: str, key: str, expires: int = PRESIGN_TTL_SECONDS, origin_url: str = "") -> str | None:
        if not self.cache_url or not self.cache_key:
            return None
        exp = int(time.time()) + int(expires)
        origin_hash = hashlib.sha256(origin_url.encode("utf-8")).hexdigest() if origin_url else ""
        msg = f"{op}\n{key}\n{origin_hash}\n{exp}".encode("utf-8")
        sig = hmac.new(self.cache_key, msg, hashlib.sha256).hexdigest()
        route = "warm" if op == "WARM" else "blobs"
        encoded_key = aws_encode(key.lstrip("/"), encode_slash=False)
        return f"{self.cache_url}/{route}/{encoded_key}?exp={exp}&sig={sig}"

    def warm_cache_blob(self, s3: S3Client, key: str, timeout: float = 1.0) -> str:
        if not self.cache_url or not self.cache_key:
            return "skip"
        conn: http.client.HTTPConnection | None = None
        try:
            s3_url = s3.presign("GET", key, expires=PRESIGN_TTL_SECONDS)
            warm_url = self.sign_cache_url("WARM", key, expires=PRESIGN_TTL_SECONDS, origin_url=s3_url)
            if not warm_url:
                return "skip"
            parsed = urllib.parse.urlsplit(warm_url)
            host = parsed.hostname or ""
            target = parsed.path or "/"
            if parsed.query:
                target = f"{target}?{parsed.query}"
            body = json.dumps({"url": s3_url}).encode("utf-8")
            conn = (
                http.client.HTTPSConnection(host, parsed.port or 443, timeout=timeout)
                if parsed.scheme == "https"
                else http.client.HTTPConnection(host, parsed.port or 80, timeout=timeout)
            )
            conn.request(
                "POST",
                target,
                body=body,
                headers={"Content-Type": "application/json", "Content-Length": str(len(body))},
            )
            resp = conn.getresponse()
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
        return TenantSession(session_id, spec, s3, expires_at, restored=restored)

    def _checkpoint_locked(self) -> None:
        if not self.state_file:
            return
        sessions_data = []
        committed_data: dict[str, dict[str, dict]] = {}
        for s in self.sessions_by_id.values():
            if s.is_expired():
                continue
            sessions_data.append(s.raw_spec)
            with s.lock:
                if s.committed:
                    committed_data[s.session_id] = dict(s.committed)
        payload: dict[str, object] = {
            "version": 1,
            "savedAt": time.time(),
            "sessions": sessions_data,
        }
        if committed_data:
            payload["committed"] = committed_data
        try:
            lib.write_checkpoint_atomic(self.state_file, self.hmac_key, payload)
        except Exception as e:
            log("checkpoint save failed:", e)

    def checkpoint(self) -> None:
        with self.lock:
            self._checkpoint_locked()

    def load_checkpoint(self) -> int:
        if not self.state_file:
            return 0
        lib.cleanup_stale_checkpoint_tmps(self.state_file)
        data = lib.read_checkpoint(self.state_file, self.hmac_key, log_fn=log)
        if not data:
            return 0
        raw_sessions = data.get("sessions")
        if not isinstance(raw_sessions, list):
            return 0
        raw_committed = data.get("committed") if isinstance(data.get("committed"), dict) else {}
        now = time.time()
        restored = 0
        with self.lock:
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
                self.sessions_by_id[sid] = sess
                self.sessions_by_ip[sess.pod_ip] = sess
                restored += 1
        if restored:
            log(f"restored {restored} active sessions from encrypted checkpoint")
        return restored

    def upsert_session(self, session_id: str, spec: dict) -> tuple[TenantSession, int]:
        sess = self._build_session(session_id, spec)
        evicted: list[TenantSession] = []
        with self.lock:
            old_same_id = self.sessions_by_id.get(session_id)
            if old_same_id is not None:
                if self.sessions_by_ip.get(old_same_id.pod_ip) is old_same_id:
                    self.sessions_by_ip.pop(old_same_id.pod_ip, None)
                if old_same_id.token != sess.token:
                    self._record_evicted(old_same_id)
                    evicted.append(old_same_id)
                else:
                    with old_same_id.lock:
                        sess.committed.update(old_same_id.committed)
            old_same_ip = self.sessions_by_ip.get(sess.pod_ip)
            if old_same_ip is not None and old_same_ip.session_id != session_id:
                self.sessions_by_id.pop(old_same_ip.session_id, None)
                self._record_evicted(old_same_ip)
                evicted.append(old_same_ip)
            self.sessions_by_id[session_id] = sess
            self.sessions_by_ip[sess.pod_ip] = sess
            tok_hash = hashlib.sha256(sess.token.encode("utf-8")).hexdigest()
            self._evicted_tokens.pop(tok_hash, None)
            self._checkpoint_locked()
            count = len(self.sessions_by_id)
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
        with self.lock:
            if replace:
                new_ids = {s.session_id for s in built}
                for sid, old in list(self.sessions_by_id.items()):
                    if sid not in new_ids:
                        self.sessions_by_id.pop(sid, None)
                        if self.sessions_by_ip.get(old.pod_ip) is old:
                            self.sessions_by_ip.pop(old.pod_ip, None)
                        self._record_evicted(old)
                        evicted.append(old)
            for sess in built:
                old_same_id = self.sessions_by_id.get(sess.session_id)
                if old_same_id is not None:
                    if self.sessions_by_ip.get(old_same_id.pod_ip) is old_same_id:
                        self.sessions_by_ip.pop(old_same_id.pod_ip, None)
                    if old_same_id.token != sess.token:
                        self._record_evicted(old_same_id)
                        evicted.append(old_same_id)
                    else:
                        with old_same_id.lock:
                            sess.committed.update(old_same_id.committed)
                old_same_ip = self.sessions_by_ip.get(sess.pod_ip)
                if old_same_ip is not None and old_same_ip.session_id != sess.session_id:
                    self.sessions_by_id.pop(old_same_ip.session_id, None)
                    self._record_evicted(old_same_ip)
                    evicted.append(old_same_ip)
                self.sessions_by_id[sess.session_id] = sess
                self.sessions_by_ip[sess.pod_ip] = sess
                tok_hash = hashlib.sha256(sess.token.encode("utf-8")).hexdigest()
                self._evicted_tokens.pop(tok_hash, None)
            self._checkpoint_locked()
            total = len(self.sessions_by_id)
        for old in evicted:
            threading.Thread(target=old.abort_all_pending, daemon=True).start()
        return len(built), total

    def delete_session(self, session_id: str) -> bool:
        removed: TenantSession | None = None
        with self.lock:
            removed = self.sessions_by_id.pop(session_id, None)
            if removed is not None:
                if self.sessions_by_ip.get(removed.pod_ip) is removed:
                    self.sessions_by_ip.pop(removed.pod_ip, None)
                self._record_evicted(removed)
                self._checkpoint_locked()
        if removed is not None:
            threading.Thread(target=removed.abort_all_pending, daemon=True).start()
            return True
        return False

    def evict_for_pod_event(self, event_type: str, pod_name: str, pod_uid: str, pod_ip: str, phase: str) -> int:
        to_evict: list[TenantSession] = []
        norm_ip = lib.normalize_ip(pod_ip)
        with self.lock:
            for sid, sess in list(self.sessions_by_id.items()):
                if lib.should_evict_session_for_pod_event(
                    sess.pod_name, sess.pod_uid, sess.pod_ip, event_type, pod_name, pod_uid, norm_ip, phase
                ):
                    self.sessions_by_id.pop(sid, None)
                    if self.sessions_by_ip.get(sess.pod_ip) is sess:
                        self.sessions_by_ip.pop(sess.pod_ip, None)
                    self._record_evicted(sess)
                    to_evict.append(sess)
            if to_evict:
                self._checkpoint_locked()
        for sess in to_evict:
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
        with self.lock:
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
                    self.sessions_by_id.pop(sid, None)
                    if self.sessions_by_ip.get(sess.pod_ip) is sess:
                        self.sessions_by_ip.pop(sess.pod_ip, None)
                    self._record_evicted(sess)
                    to_evict.append(sess)
            if to_evict:
                self._checkpoint_locked()
        for sess in to_evict:
            log("pod-watch reconciled missing pod:", sess.session_id, sess.pod_name)
            threading.Thread(target=sess.abort_all_pending, daemon=True).start()
        return len(to_evict)

    def reap_expired(self) -> int:
        now = time.time()
        expired: list[TenantSession] = []
        with self.lock:
            for sid, sess in list(self.sessions_by_id.items()):
                if sess.is_expired(now):
                    self.sessions_by_id.pop(sid, None)
                    if self.sessions_by_ip.get(sess.pod_ip) is sess:
                        self.sessions_by_ip.pop(sess.pod_ip, None)
                    self._record_evicted(sess)
                    expired.append(sess)
            if expired:
                self._checkpoint_locked()
        for sess in expired:
            log("reaped expired session:", sess.session_id)
            threading.Thread(target=sess.abort_all_pending, daemon=True).start()
        return len(expired)

    def abort_all(self) -> None:
        with self.lock:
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
        matched_by_token: TenantSession | None = None
        matched_by_ip: TenantSession | None = None
        expired_match: TenantSession | None = None

        with self.lock:
            for sess in self.sessions_by_id.values():
                if hmac.compare_digest(token, sess.token):
                    if sess.is_expired(now):
                        expired_match = sess
                    else:
                        matched_by_token = sess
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
        with self.lock:
            sess = self.sessions_by_ip.get(norm_ip)
            if sess is not None and not sess.is_expired(now):
                return 200, "ok\n"
            if self.allow_any_peer_ip and any(not s.is_expired(now) for s in self.sessions_by_id.values()):
                return 200, "ok\n"
        return 503, "session not registered yet"

    def active_count(self) -> int:
        now = time.time()
        with self.lock:
            return sum(1 for s in self.sessions_by_id.values() if not s.is_expired(now))


def start_k8s_pod_watch(state: DaemonState, stop_event: threading.Event, cfg: dict) -> threading.Thread | None:
    return lib.start_k8s_pod_watch(state, stop_event, cfg, log_fn=log)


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
        ) -> tuple[str, str, str, int] | None:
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
                )
            if part == "delta":
                if not sess.restore_delta:
                    self._send_json(404, {"error": "no restore delta archive configured"})
                    return None
                return (
                    part,
                    str(sess.restore_delta["data_key"]),
                    str(sess.restore_delta.get("compression") or "zstd"),
                    int(sess.restore_delta.get("size_bytes") or 0),
                )
            if part == "base":
                if not sess.restore_base:
                    self._send_json(404, {"error": "no restore snapshot configured"})
                    return None
                return (
                    part,
                    str(sess.restore_base["data_key"]),
                    str(sess.restore_base.get("compression") or "zstd"),
                    int(sess.restore_base.get("size_bytes") or 0),
                )
            self._send_json(400, {"error": "part must be base, delta, or docker"})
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
            part, restore_key, restore_comp, size_bytes = resolved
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
            cache_get = daemon.sign_cache_url("GET", restore_key, expires=PRESIGN_TTL_SECONDS)
            cache_warm = daemon.sign_cache_url("WARM", restore_key, expires=PRESIGN_TTL_SECONDS, origin_url=s3_url)
            if cache_get and cache_warm:
                resp["cacheUrl"] = cache_get
                resp["cacheWarmUrl"] = cache_warm
            self._send_json(200, resp)

        def _handle_proxy_restore(self, sess: TenantSession, qs: dict[str, list[str]]) -> None:
            resolved = self._resolve_restore_part(sess, qs)
            if resolved is None:
                return
            _part, restore_key, restore_comp, size_bytes = resolved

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
                "/presign/upload/init",
                "/presign/upload/parts",
                "/presign/upload/finish",
            ):
                self._send_json(404, {"error": "not found"})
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
            for entry in to_abort:
                if entry.get("upload_id"):
                    try:
                        sess.s3.abort_multipart(entry["data_key"], entry["upload_id"])
                    except Exception as e:
                        log("abort error:", e)
            self._send_json(200, {"aborted": bool(to_abort or had_inflight)})

        def _handle_presign_upload_init(self, sess: TenantSession, snap_id: str, qs: dict[str, list[str]]) -> None:
            compression = (qs.get("compression") or [""])[0]
            part = (qs.get("part") or ["upper"])[0]
            mode = (qs.get("mode") or ["single"])[0]
            if compression not in ("zstd", "gzip"):
                self._send_json(400, {"error": "compression must be zstd or gzip"})
                return
            if part not in ("upper", "docker"):
                self._send_json(400, {"error": "part must be upper or docker"})
                return
            if mode not in ("single", "multipart"):
                self._send_json(400, {"error": "mode must be single or multipart"})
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
                sess.presigned.pop(upload_key, None)
                sess.uploading.discard(upload_key)
                sess.pending.setdefault(snap_id, {})[part] = {
                    "id": snap_id,
                    "part": part,
                    "compression": entry["compression"],
                    "data_key": entry["data_key"],
                    "size_bytes": size_bytes,
                    "upload_id": entry.get("upload_id"),
                    "parts": parts,
                    "verified_by_proxy": False,
                }
            self._send_json(200, {"id": snap_id, "part": part, "sizeBytes": size_bytes})

        def _handle_commit(self, sess: TenantSession, snap_id: str, qs: dict[str, list[str]]) -> None:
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
                parts_map = sess.pending.get(snap_id)
                if not parts_map or "upper" not in parts_map:
                    self._send_json(404, {"error": "no pending upload for id"})
                    return
                docker_mode = docker_mode_raw or ("new" if "docker" in parts_map else "none")
                if docker_mode == "new" and "docker" not in parts_map:
                    self._send_json(400, {"error": "docker=new requires a pending docker upload"})
                    return
                if docker_mode == "inherit" and not sess.restore_docker:
                    self._send_json(400, {"error": "docker=inherit requires a restored docker archive"})
                    return
                sess.pending.pop(snap_id)

            upper_entry = parts_map["upper"]
            docker_entry = parts_map.get("docker") if docker_mode == "new" else None
            completed_entries: set[str] = set()
            uncompleted = [e for e in (upper_entry, docker_entry) if e is not None]
            try:
                if any(e.get("upload_id") for e in uncompleted):
                    if sess.s3.object_exists(f"snapshots/{snap_id}.json"):
                        raise S3ConflictError(409, f"S3 key already exists: snapshots/{snap_id}.json")
                if is_exit and not sess.boot:
                    raise ValueError("session missing boot id for exit record")

                for entry in uncompleted:
                    if entry.get("upload_id"):
                        sess.s3.complete_multipart(entry["data_key"], entry["upload_id"], entry["parts"])
                    completed_entries.add(entry["part"])
                    if not entry.get("verified_by_proxy"):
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
                base_id = ""
                if kind == "delta" and sess.restore_base is not None:
                    base_id = str(sess.restore_base["id"])
                    manifest["base"] = {
                        "id": base_id,
                        "dataKey": sess.restore_base["data_key"],
                        "compression": sess.restore_base["compression"],
                        "sizeBytes": int(sess.restore_base.get("size_bytes") or 0),
                    }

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

                full_id = f"nitro:s3:{snap_id}"
                if is_exit:
                    exit_record = {"snapshot": full_id, "createdAt": now}
                    sess.s3.put_object(
                        f"exits/{sess.pod_name}/{sess.boot}.json",
                        json.dumps(exit_record).encode("utf-8"),
                        "application/json",
                        if_none_match=True,
                    )

                daemon.warm_cache_blob(sess.s3, upper_entry["data_key"], timeout=1.0)
                if docker_entry is not None:
                    daemon.warm_cache_blob(sess.s3, docker_entry["data_key"], timeout=1.0)

                res = {"snapshot": full_id, "sizeBytes": upper_size, "kind": kind}
                with sess.lock:
                    sess.committed[snap_id] = res
                daemon.checkpoint()
                self._send_json(200, res)
            except S3ConflictError as e:
                for entry in uncompleted:
                    if entry.get("upload_id") and entry["part"] not in completed_entries:
                        try:
                            sess.s3.abort_multipart(entry["data_key"], entry["upload_id"])
                        except Exception:
                            pass
                self._send_json(409 if e.status == 409 else e.status, {"error": str(e)})
            except ValueError as e:
                for entry in uncompleted:
                    if entry.get("upload_id") and entry["part"] not in completed_entries:
                        try:
                            sess.s3.abort_multipart(entry["data_key"], entry["upload_id"])
                        except Exception:
                            pass
                self._send_json(400, {"error": str(e)})
            except Exception as e:
                for entry in uncompleted:
                    if entry.get("upload_id") and entry["part"] not in completed_entries:
                        try:
                            sess.s3.abort_multipart(entry["data_key"], entry["upload_id"])
                        except Exception:
                            pass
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
        stop_event.set()
        stop_sig()
        admin_server.shutdown()
        daemon.abort_all()
        data_server.server_close()
        admin_server.server_close()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: snapshot-daemon.py <config.json>")
    run_daemon(sys.argv[1])
