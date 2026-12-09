"""Snapshot sidecar for AWS Nitro Sandboxes: presigns & proxies archives between sandbox and S3.

Runs in its own pod next to the sandbox behind the per-sandbox NetworkPolicy, authenticating to
S3 with EKS Pod Identity (or IRSA / env fallback) so zero AWS credentials ever enter the sandbox
microVM. Exposes a small HTTP/1.1 API on loopback/ClusterIP protected by a per-boot token:

    GET  /health                                              -> 200 ok
    GET  /presign/restore[?part=base|delta|docker]            -> presigned S3 GET + optional cache URLs
    GET  /restore[?part=base|delta|docker]                    -> stream S3 base, delta, or docker archive
    POST /presign/upload/init?id=ID&compression=...&part=...&mode=single|multipart
                                                              -> presigned PUT / multipart part URLs
    POST /presign/upload/parts?id=ID&part=...&start=N&count=M -> additional presigned part URLs
    POST /presign/upload/finish?id=ID&part=...                -> register completed presigned upload
    PUT  /upload?id=ID&compression=zstd|gzip[&part=...]       -> proxy upload (parallel multipart) to S3
    POST /commit?id=ID[&kind=base|delta][&docker=none|inherit|new][&docker_digest=H][&exit=1]
                                                              -> finalize + write refs/manifest/exit + warm cache
    POST /abort?id=ID[&part=upper|docker]                     -> abort uncommitted multipart uploads

Python 3.12 standard library only (runs on public.ecr.aws/docker/library/python:3.12-slim-bookworm).
"""

from __future__ import annotations

from concurrent.futures import Future, ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import hashlib
import hmac
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
import re
import signal
import socket
import socketserver
import sys
import threading
import time
import urllib.parse
import xml.etree.ElementTree as ET


SNAP_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,80}$")
STREAM_CHUNK = 262_144
DEFAULT_PART_SIZE = 16 * 1024 * 1024
DEFAULT_RANGE_THRESHOLD = 32 * 1024 * 1024
DEFAULT_RANGE_CHUNK = 16 * 1024 * 1024
DEFAULT_READ_TIMEOUT = 20.0
PROXY_UPLOAD_WORKERS = 4
PROXY_UPLOAD_INFLIGHT = 4
PROXY_RESTORE_WORKERS = 4
PROXY_RESTORE_WINDOW = 6
MAX_JSON_BODY = 4 * 1024 * 1024
PRESIGN_TTL_SECONDS = 900
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()


def log(*parts: object) -> None:
    print(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), *parts, flush=True)


def aws_encode(value: str, encode_slash: bool = True) -> str:
    return urllib.parse.quote(value, safe="" if encode_slash else "/")


def parse_iso_epoch(raw: str | None) -> float | None:
    if not raw:
        return None
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


# ---------------------------------------------------------------- AWS credentials


class CredentialProvider:
    """Thread-safe AWS credential fetcher supporting EKS Pod Identity, IRSA, and env."""

    def __init__(self, region: str) -> None:
        self.region = region
        self._lock = threading.Lock()
        self._cached: tuple[str, str, str | None, float | None] | None = None

    def is_warm(self) -> bool:
        with self._lock:
            if self._cached is None:
                return False
            exp = self._cached[3]
            return exp is None or exp - time.time() > 60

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

    def get(self, force_refresh: bool = False) -> tuple[str, str, str | None]:
        with self._lock:
            now = time.time()
            if not force_refresh and self._cached is not None:
                ak, sk, tok, exp = self._cached
                if exp is None or exp - now > 300:
                    return ak, sk, tok
            ak, sk, tok, exp = self._fetch()
            self._cached = (ak, sk, tok, exp)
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
        parsed = urllib.parse.urlsplit(uri)
        token_file = os.environ.get("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE", "").strip()
        auth_token = ""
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
                "RoleSessionName": "sbx-snapshot",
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


# ---------------------------------------------------------------- SigV4 S3 client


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
        """Generate an AWS SigV4 query-string presigned URL valid for `expires` seconds."""
        ak, sk, tok = self.creds.get()
        now = datetime.now(timezone.utc)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = amz_date[:8]
        scope = f"{date_stamp}/{self.region}/s3/aws4_request"
        canonical_uri = self._uri_for(key)

        hdr_items: dict[str, str] = {"host": self.host_header}
        if signed_headers:
            for hk, hv in signed_headers.items():
                hdr_items[hk.lower()] = hv.strip()
        sorted_hdr_keys = sorted(hdr_items.keys())
        canonical_headers = "".join(f"{k}:{hdr_items[k]}\n" for k in sorted_hdr_keys)
        signed_headers_str = ";".join(sorted_hdr_keys)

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
        stale_retried = False
        last_err: Exception | None = None
        attempt = 0
        while attempt < 3:
            ak, sk, tok = self.creds.get(force_refresh=refreshed)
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

    def get_stream(
        self,
        key: str,
        start_byte: int = 0,
        read_timeout: float = DEFAULT_READ_TIMEOUT,
    ) -> tuple[http.client.HTTPConnection, http.client.HTTPResponse]:
        hdrs = {"Range": f"bytes={start_byte}-"} if start_byte > 0 else None
        conn, resp = self._open(
            "GET",
            key,
            extra_headers=hdrs,
            timeout=read_timeout,
            use_pool=False,
        )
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
        """Fetch inclusive byte range [start, end] with per-read timeout and retry."""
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
                got = 0
                while True:
                    chunk = resp.read(STREAM_CHUNK)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    got += len(chunk)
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
        status, _, body = self._request(
            "PUT",
            key,
            body=data,
            extra_headers=hdrs,
            timeout=120.0,
            unsigned=use_unsigned,
        )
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
            f"<Part><PartNumber>{num}</PartNumber><ETag>{etag}</ETag></Part>"
            for num, etag in parts
        )
        payload = f"<CompleteMultipartUpload>{part_xml}</CompleteMultipartUpload>".encode("utf-8")
        status, _, body = self._request(
            "POST",
            key,
            query=[("uploadId", upload_id)],
            body=payload,
            extra_headers={"Content-Type": "application/xml"},
            timeout=120.0,
        )
        if status != 200:
            raise S3Error(status, f"S3 CompleteMultipartUpload {key} HTTP {status}: {body.decode(errors='replace')[:250]}")
        if body.strip():
            root = ET.fromstring(body)
            if root.tag.endswith("}Error") or root.tag == "Error" or any(el.tag.endswith("}Error") or el.tag == "Error" for el in root.iter()):
                raise S3Error(502, f"S3 CompleteMultipartUpload {key} failed: {body.decode(errors='replace')[:250]}")

    def abort_multipart(self, key: str, upload_id: str) -> None:
        status, _, body = self._request("DELETE", key, query=[("uploadId", upload_id)], timeout=30.0)
        if status not in (200, 204, 404):
            raise S3Error(status, f"S3 AbortMultipartUpload {key} HTTP {status}: {body.decode(errors='replace')[:250]}")


# ---------------------------------------------------------------- HTTP sidecar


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
        netloc = f"{resolved}:{parsed.port}" if parsed.port else resolved
        return urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path.rstrip("/"), "", ""))
    except OSError:
        return raw_url.strip().rstrip("/")


def _load_cache_key(cfg: dict) -> bytes | None:
    key_str = cfg.get("cache_key")
    if isinstance(key_str, str) and key_str.strip():
        return key_str.strip().encode("utf-8")
    key_file = cfg.get("cache_key_file")
    if isinstance(key_file, str) and key_file:
        try:
            with open(key_file, encoding="utf-8") as f:
                raw = f.read().strip()
            if raw:
                return raw.encode("utf-8")
        except OSError:
            return None
    return None


class SnapshotState:
    def __init__(self, cfg: dict, s3: S3Client) -> None:
        self.cfg = cfg
        self.s3 = s3
        self.lock = threading.Lock()
        self.uploading: set[tuple[str, str]] = set()
        self.presigned: dict[tuple[str, str], dict] = {}
        self.pending: dict[str, dict[str, dict]] = {}
        self.committed: dict[str, dict] = {}
        self.cache_key = _load_cache_key(cfg)
        raw_cache_url = cfg.get("cache_url")
        self.cache_url: str | None = (
            raw_cache_url.strip().rstrip("/")
            if (self.cache_key and isinstance(raw_cache_url, str) and raw_cache_url.strip())
            else None
        )
        self.read_timeout = float(cfg.get("read_timeout_seconds") or DEFAULT_READ_TIMEOUT)
        self.range_threshold = int(cfg.get("range_threshold_bytes") or DEFAULT_RANGE_THRESHOLD)
        self.range_chunk = int(cfg.get("range_chunk_bytes") or DEFAULT_RANGE_CHUNK)

        rb = cfg.get("restore_base")
        if isinstance(rb, dict) and rb.get("data_key"):
            rb_key = str(rb["data_key"])
            rb_fmt = str(rb.get("format") or ("nydus" if rb_key.endswith(".nydus") else "tar"))
            self.restore_base: dict | None = {
                "id": str(rb.get("id") or cfg.get("restore_id") or ""),
                "data_key": rb_key,
                "compression": str(rb.get("compression") or "zstd"),
                "size_bytes": int(rb.get("size_bytes") or 0),
                **({"format": "nydus"} if rb_fmt == "nydus" else {}),
                **({"toc_size_bytes": int(rb.get("toc_size_bytes") or rb.get("tocSizeBytes") or 0)} if (rb.get("toc_size_bytes") or rb.get("tocSizeBytes")) else {}),
            }
        elif cfg.get("restore_key"):
            rk = str(cfg["restore_key"])
            rk_fmt = str(cfg.get("restore_format") or ("nydus" if rk.endswith(".nydus") else "tar"))
            self.restore_base = {
                "id": str(cfg.get("restore_id") or ""),
                "data_key": rk,
                "compression": str(cfg.get("restore_compression") or "zstd"),
                "size_bytes": int(cfg.get("restore_size_bytes") or 0),
                **({"format": "nydus"} if rk_fmt == "nydus" else {}),
            }
        else:
            self.restore_base = None

        rdel = cfg.get("restore_delta")
        if isinstance(rdel, dict) and rdel.get("data_key"):
            rd_key = str(rdel["data_key"])
            rd_fmt = str(rdel.get("format") or ("nydus" if rd_key.endswith(".nydus") else "tar"))
            self.restore_delta: dict | None = {
                "id": str(rdel.get("id") or ""),
                "data_key": rd_key,
                "compression": str(rdel.get("compression") or "zstd"),
                "size_bytes": int(rdel.get("size_bytes") or 0),
                **({"format": "nydus"} if rd_fmt == "nydus" else {}),
                **({"toc_size_bytes": int(rdel.get("toc_size_bytes") or rdel.get("tocSizeBytes") or 0)} if (rdel.get("toc_size_bytes") or rdel.get("tocSizeBytes")) else {}),
            }
        else:
            self.restore_delta = None

        rd = cfg.get("restore_docker")
        self.restore_docker: dict | None = rd if isinstance(rd, dict) and rd.get("key") else None

        self.restore_layers: dict[str, dict] = {}
        raw_layers = cfg.get("restore_layers")
        if isinstance(raw_layers, dict):
            for k, v in raw_layers.items():
                lname = str(k or "").strip()
                if lname and isinstance(v, dict) and (v.get("data_key") or v.get("dataKey")):
                    dk = str(v.get("data_key") or v.get("dataKey"))
                    lfmt = str(v.get("format") or ("nydus" if dk.endswith(".nydus") else "tar"))
                    self.restore_layers[lname] = {
                        "id": str(v.get("id") or ""),
                        "data_key": dk,
                        "compression": str(v.get("compression") or "zstd"),
                        "size_bytes": int(v.get("size_bytes") or v.get("sizeBytes") or 0),
                        **({"format": "nydus"} if lfmt == "nydus" else {}),
                        **({"toc_size_bytes": int(v.get("toc_size_bytes") or v.get("tocSizeBytes") or 0)} if (v.get("toc_size_bytes") or v.get("tocSizeBytes")) else {}),
                    }
        elif isinstance(raw_layers, list):
            for v in raw_layers:
                if isinstance(v, dict) and v.get("name") and (v.get("data_key") or v.get("dataKey")):
                    lname = str(v.get("name") or "").strip()
                    dk = str(v.get("data_key") or v.get("dataKey"))
                    lfmt = str(v.get("format") or ("nydus" if dk.endswith(".nydus") else "tar"))
                    if lname:
                        self.restore_layers[lname] = {
                            "id": str(v.get("id") or ""),
                            "data_key": dk,
                            "compression": str(v.get("compression") or "zstd"),
                            "size_bytes": int(v.get("size_bytes") or v.get("sizeBytes") or 0),
                            **({"format": "nydus"} if lfmt == "nydus" else {}),
                            **({"toc_size_bytes": int(v.get("toc_size_bytes") or v.get("tocSizeBytes") or 0)} if (v.get("toc_size_bytes") or v.get("tocSizeBytes")) else {}),
                        }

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

    def warm_cache_blob(self, key: str, timeout: float = 1.0) -> str:
        """Ask the Tier 2 node cache to asynchronously fetch `key` from S3."""
        if not self.cache_url or not self.cache_key:
            return "skip"
        conn: http.client.HTTPConnection | None = None
        try:
            s3_url = self.s3.presign("GET", key, expires=PRESIGN_TTL_SECONDS)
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

    def validate_id(self, snap_id: str) -> str | None:
        if not snap_id or not SNAP_ID_RE.match(snap_id):
            return "invalid snapshot id"
        pod = self.cfg["pod"]
        if snap_id != self.cfg["exit_id"] and not snap_id.startswith(f"{pod}-"):
            return "snapshot id does not belong to this sandbox"
        return None

    def abort_all_pending(self) -> None:
        with self.lock:
            snaps = list(self.pending.values())
            presigned = list(self.presigned.values())
            self.pending.clear()
            self.presigned.clear()
            self.uploading.clear()
        for parts_map in snaps:
            for entry in parts_map.values():
                if entry.get("upload_id"):
                    try:
                        self.s3.abort_multipart(entry["data_key"], entry["upload_id"])
                    except Exception as e:
                        log("abort pending error:", e)
        for entry in presigned:
            if entry.get("upload_id"):
                try:
                    self.s3.abort_multipart(entry["data_key"], entry["upload_id"])
                except Exception as e:
                    log("abort presigned error:", e)


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 64

    def server_bind(self) -> None:
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = str(host)
        self.server_port = int(port)


def make_handler(state: SnapshotState) -> type[BaseHTTPRequestHandler]:
    token_expected = str(state.cfg["token"])
    part_size = int(state.cfg.get("part_size_bytes") or DEFAULT_PART_SIZE)

    class SnapshotHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: object) -> None:
            log("http", self.address_string(), fmt % args)

        def handle(self) -> None:
            try:
                super().handle()
            except (ConnectionResetError, BrokenPipeError):
                self.close_connection = True

        def _send_bytes(self, status: int, content_type: str, body: bytes) -> None:
            try:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if body:
                    self.wfile.write(body)
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError):
                self.close_connection = True

        def _send_json(self, status: int, obj: object) -> None:
            self._send_bytes(status, "application/json", json.dumps(obj).encode("utf-8"))

        def _check_auth(self) -> bool:
            got = self.headers.get("X-Sbx-Snapshot-Token", "")
            if hmac.compare_digest(got, token_expected):
                return True
            self.close_connection = True
            self._send_json(403, {"error": "forbidden"})
            return False

        def _query(self) -> tuple[str, dict[str, list[str]]]:
            parsed = urllib.parse.urlsplit(self.path)
            return parsed.path, urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

        def _resolve_restore_part(self, qs: dict[str, list[str]]) -> tuple[str, str, str, int, str, int] | None:
            part = "docker" if (qs.get("docker") or [""])[0] == "1" else (qs.get("part") or ["base"])[0]
            if part == "docker":
                if not state.restore_docker:
                    self._send_json(404, {"error": "no restore docker archive configured"})
                    return None
                return (
                    part,
                    str(state.restore_docker["key"]),
                    str(state.restore_docker.get("compression") or "zstd"),
                    int(state.restore_docker.get("size_bytes") or 0),
                    "tar",
                    0,
                )
            if part == "delta":
                if not state.restore_delta:
                    self._send_json(404, {"error": "no restore delta archive configured"})
                    return None
                dk = str(state.restore_delta["data_key"])
                return (
                    part,
                    dk,
                    str(state.restore_delta.get("compression") or "zstd"),
                    int(state.restore_delta.get("size_bytes") or 0),
                    str(state.restore_delta.get("format") or ("nydus" if dk.endswith(".nydus") else "tar")),
                    int(state.restore_delta.get("toc_size_bytes") or 0),
                )
            if part == "base":
                if not state.restore_base:
                    self._send_json(404, {"error": "no restore snapshot configured"})
                    return None
                dk = str(state.restore_base["data_key"])
                return (
                    part,
                    dk,
                    str(state.restore_base.get("compression") or "zstd"),
                    int(state.restore_base.get("size_bytes") or 0),
                    str(state.restore_base.get("format") or ("nydus" if dk.endswith(".nydus") else "tar")),
                    int(state.restore_base.get("toc_size_bytes") or 0),
                )
            if part == "layer":
                layer_name = (qs.get("name") or [""])[0].strip()
                layer = state.restore_layers.get(layer_name) if layer_name else None
                if not layer:
                    self._send_json(404, {"error": f"no restore layer {layer_name!r} configured"})
                    return None
                dk = str(layer["data_key"])
                return (
                    f"layer:{layer_name}",
                    dk,
                    str(layer.get("compression") or "zstd"),
                    int(layer.get("size_bytes") or 0),
                    str(layer.get("format") or ("nydus" if dk.endswith(".nydus") else "tar")),
                    int(layer.get("toc_size_bytes") or 0),
                )
            self._send_json(400, {"error": "part must be base, delta, docker, or layer"})
            return None

        def _read_request_bytes(self, max_bytes: int = MAX_JSON_BODY) -> bytes:
            chunks: list[bytes] = []
            total = 0
            for chunk in self._iter_request_body():
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError("request body too large")
                chunks.append(chunk)
            return b"".join(chunks)

        def _read_json_body(self) -> dict:
            raw = self._read_request_bytes()
            if not raw.strip():
                return {}
            parsed = json.loads(raw.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("JSON body must be an object")
            return parsed

        def do_GET(self) -> None:
            path, qs = self._query()
            if path == "/health":
                self._send_bytes(200, "text/plain; charset=utf-8", b"ok\n")
                return
            if not self._check_auth():
                return
            if path == "/presign/restore":
                self._handle_presign_restore(qs)
                return
            if path != "/restore":
                self._send_json(404, {"error": "not found"})
                return
            self._handle_proxy_restore(qs)

        def _handle_presign_restore(self, qs: dict[str, list[str]]) -> None:
            resolved = self._resolve_restore_part(qs)
            if resolved is None:
                return
            part, restore_key, restore_comp, size_bytes, restore_fmt, toc_size_bytes = resolved
            head_ms = 0
            if size_bytes <= 0:
                t_head = time.monotonic()
                try:
                    headed = state.s3.head_object(restore_key)
                    if headed is not None:
                        size_bytes = headed
                except S3Error as e:
                    if e.status == 404:
                        self._send_json(404, {"error": str(e)})
                        return
                    log("presign restore HEAD warning:", restore_key, e)
                head_ms = int((time.monotonic() - t_head) * 1000)
            try:
                s3_url = state.s3.presign("GET", restore_key, expires=PRESIGN_TTL_SECONDS)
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
            if restore_fmt == "nydus":
                resp["format"] = "nydus"
                if toc_size_bytes > 0:
                    resp["tocSizeBytes"] = toc_size_bytes
            cache_get = state.sign_cache_url("GET", restore_key, expires=PRESIGN_TTL_SECONDS)
            cache_warm = state.sign_cache_url("WARM", restore_key, expires=PRESIGN_TTL_SECONDS, origin_url=s3_url)
            if cache_get and cache_warm:
                resp["cacheUrl"] = cache_get
                resp["cacheWarmUrl"] = cache_warm
                warm_qs = urllib.parse.parse_qs(urllib.parse.urlsplit(cache_warm).query, keep_blank_values=False)
                origin_exp = (warm_qs.get("exp") or [""])[0]
                origin_sig = (warm_qs.get("sig") or [""])[0]
                if origin_exp and origin_sig and s3_url:
                    sep = "&" if "?" in cache_get else "?"
                    resp["pullThroughUrl"] = f"{cache_get}{sep}" + urllib.parse.urlencode(
                        {"origin": s3_url, "origin_exp": origin_exp, "origin_sig": origin_sig}
                    )
            log(f"sbx-timing: phase=presign_restore part={part} head_ms={head_ms} size_bytes={size_bytes} cache={1 if cache_get else 0}")
            self._send_json(200, resp)

        def _handle_proxy_restore(self, qs: dict[str, list[str]]) -> None:
            resolved = self._resolve_restore_part(qs)
            if resolved is None:
                return
            part, restore_key, restore_comp, size_bytes, _restore_fmt, _toc_sz = resolved
            t0 = time.monotonic()

            if size_bytes > state.range_threshold:
                chunk_size = max(1, state.range_chunk)
                ranges = [
                    (start, min(start + chunk_size - 1, size_bytes - 1))
                    for start in range(0, size_bytes, chunk_size)
                ]
                retries = 0
                headers_sent = False
                try:
                    with ThreadPoolExecutor(max_workers=PROXY_RESTORE_WORKERS, thread_name_prefix="s3-get") as pool:
                        futures: dict[int, Future[tuple[bytes, int]]] = {}
                        next_submit = 0
                        while next_submit < len(ranges) and len(futures) < PROXY_RESTORE_WINDOW:
                            s, e = ranges[next_submit]
                            futures[next_submit] = pool.submit(
                                state.s3.get_range, restore_key, s, e, state.read_timeout
                            )
                            next_submit += 1

                        ttfb_ms = 0
                        for idx in range(len(ranges)):
                            data, r_retries = futures.pop(idx).result()
                            retries += r_retries
                            if not headers_sent:
                                ttfb_ms = int((time.monotonic() - t0) * 1000)
                                self.send_response(200)
                                self.send_header("Content-Type", "application/octet-stream")
                                self.send_header("X-Sbx-Compression", restore_comp)
                                self.send_header("Content-Length", str(size_bytes))
                                self.end_headers()
                                headers_sent = True
                            while next_submit < len(ranges) and len(futures) < PROXY_RESTORE_WINDOW:
                                s, e = ranges[next_submit]
                                futures[next_submit] = pool.submit(
                                    state.s3.get_range, restore_key, s, e, state.read_timeout
                                )
                                next_submit += 1
                            self.wfile.write(data)
                        self.wfile.flush()
                    dl_ms = int((time.monotonic() - t0) * 1000)
                    log(
                        f"sbx-timing: phase=proxy_restore part={part} mode=range s3_ttfb_ms={ttfb_ms}"
                        f" download_ms={dl_ms} bytes={size_bytes} retries={retries}"
                    )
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

            # Single stream with per-chunk read timeout & byte-range resume on mid-stream stall.
            sent = 0
            expected_len: int | None = None
            retries = 0
            headers_sent = False
            ttfb_ms = 0
            while True:
                conn = None
                resp = None
                try:
                    conn, resp = state.s3.get_stream(
                        restore_key,
                        start_byte=sent,
                        read_timeout=state.read_timeout,
                    )
                    if not headers_sent:
                        ttfb_ms = int((time.monotonic() - t0) * 1000)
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
                    dl_ms = int((time.monotonic() - t0) * 1000)
                    log(
                        f"sbx-timing: phase=proxy_restore part={part} mode=stream s3_ttfb_ms={ttfb_ms}"
                        f" download_ms={dl_ms} bytes={sent} retries={retries}"
                    )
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
                        log(f"proxy restore stream retry {retries} for {part} at offset {sent}: {e}")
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

        def _iter_request_body(self):
            te = (self.headers.get("Transfer-Encoding") or "").lower()
            if "chunked" in te:
                while True:
                    line = self.rfile.readline()
                    if not line:
                        raise ValueError("unexpected EOF in chunked body")
                    size_hex = line.split(b";", 1)[0].strip()
                    size = int(size_hex or b"0", 16)
                    if size == 0:
                        while True:
                            trailer = self.rfile.readline()
                            if trailer in (b"\r\n", b"\n", b""):
                                break
                        return
                    remaining = size
                    while remaining > 0:
                        chunk = self.rfile.read(min(STREAM_CHUNK, remaining))
                        if not chunk:
                            raise ValueError("unexpected EOF inside chunk data")
                        remaining -= len(chunk)
                        yield chunk
                    crlf = self.rfile.read(2)
                    if crlf != b"\r\n":
                        raise ValueError("missing CRLF after chunk")
            else:
                cl_raw = self.headers.get("Content-Length")
                if cl_raw is None:
                    raise LookupError("Content-Length or chunked Transfer-Encoding required")
                remaining = int(cl_raw)
                while remaining > 0:
                    chunk = self.rfile.read(min(STREAM_CHUNK, remaining))
                    if not chunk:
                        raise ValueError("unexpected EOF in request body")
                    remaining -= len(chunk)
                    yield chunk

        def do_PUT(self) -> None:
            if not self._check_auth():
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
            err = state.validate_id(snap_id)
            if err:
                self.close_connection = True
                self._send_json(400, {"error": err})
                return
            if compression not in ("zstd", "gzip"):
                self.close_connection = True
                self._send_json(400, {"error": "compression must be zstd or gzip"})
                return
            if part not in ("upper", "docker"):
                self.close_connection = True
                self._send_json(400, {"error": "part must be upper or docker"})
                return
            if fmt not in ("tar", "nydus"):
                self.close_connection = True
                self._send_json(400, {"error": "format must be tar or nydus"})
                return
            if fmt == "nydus" and part != "upper":
                self.close_connection = True
                self._send_json(400, {"error": "nydus format is only supported for part=upper"})
                return

            upload_key = (snap_id, part)
            with state.lock:
                if (
                    snap_id in state.committed
                    or upload_key in state.uploading
                    or part in state.pending.get(snap_id, {})
                    or upload_key in state.presigned
                ):
                    self.close_connection = True
                    self._send_json(409, {"error": "snapshot id already exists"})
                    return
                state.uploading.add(upload_key)

            t0 = time.monotonic()
            ext = "zst" if compression == "zstd" else "gz"
            if part == "upper" and fmt == "nydus":
                data_key = f"snapshots/{snap_id}.nydus"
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

            def submit_part(pool: ThreadPoolExecutor, uid: str, pnum: int, data: bytes) -> None:
                sem.acquire()

                def task() -> str:
                    try:
                        return state.s3.upload_part(data_key, uid, pnum, data)
                    finally:
                        sem.release()

                futures.append((pnum, pool.submit(task)))

            def check_failed() -> None:
                for _pnum, fut in futures:
                    if fut.done():
                        fut.result()

            try:
                with ThreadPoolExecutor(max_workers=PROXY_UPLOAD_WORKERS, thread_name_prefix="s3-put") as pool:
                    for chunk in self._iter_request_body():
                        buf.extend(chunk)
                        total_bytes += len(chunk)
                        while len(buf) >= part_size:
                            check_failed()
                            if upload_id is None:
                                upload_id = state.s3.create_multipart(data_key, content_type)
                            part_data = bytes(buf[:part_size])
                            del buf[:part_size]
                            next_part_num += 1
                            submit_part(pool, upload_id, next_part_num, part_data)

                    if total_bytes == 0:
                        if upload_id is not None:
                            try:
                                state.s3.abort_multipart(data_key, upload_id)
                            except Exception:
                                pass
                        self._send_json(400, {"error": "empty snapshot upload"})
                        return

                    parts: list[tuple[int, str]] = []
                    if upload_id is None:
                        state.s3.put_object(data_key, bytes(buf), content_type, if_none_match=True)
                    else:
                        if len(buf) > 0:
                            check_failed()
                            next_part_num += 1
                            submit_part(pool, upload_id, next_part_num, bytes(buf))
                        parts = [(pnum, fut.result()) for pnum, fut in futures]
                        parts.sort(key=lambda item: item[0])

                with state.lock:
                    state.pending.setdefault(snap_id, {})[part] = {
                        "id": snap_id,
                        "part": part,
                        "compression": compression,
                        "format": fmt,
                        "data_key": data_key,
                        "size_bytes": total_bytes,
                        "upload_id": upload_id,
                        "parts": parts,
                    }
                upload_ms = int((time.monotonic() - t0) * 1000)
                log(
                    f"sbx-timing: phase=proxy_upload id={snap_id} part={part}"
                    f" upload_ms={upload_ms} parts={len(parts) or 1} bytes={total_bytes}"
                )
                self._send_json(200, {"id": snap_id, "part": part, "sizeBytes": total_bytes})
            except LookupError as e:
                self.close_connection = True
                self._send_json(411, {"error": str(e)})
            except S3ConflictError as e:
                self.close_connection = True
                self._send_json(409, {"error": str(e)})
            except ValueError as e:
                if upload_id is not None:
                    try:
                        state.s3.abort_multipart(data_key, upload_id)
                    except Exception:
                        pass
                self.close_connection = True
                self._send_json(400, {"error": str(e)})
            except Exception as e:
                if upload_id is not None:
                    try:
                        state.s3.abort_multipart(data_key, upload_id)
                    except Exception:
                        pass
                self.close_connection = True
                self._send_json(502, {"error": str(e)})
            finally:
                with state.lock:
                    state.uploading.discard(upload_key)

        def do_POST(self) -> None:
            if not self._check_auth():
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
            err = state.validate_id(snap_id)
            if err:
                self._send_json(400, {"error": err})
                return

            if path == "/abort":
                self._handle_abort(snap_id, qs)
                return
            if path == "/presign/upload/init":
                self._handle_presign_upload_init(snap_id, qs)
                return
            if path == "/presign/upload/parts":
                self._handle_presign_upload_parts(snap_id, qs)
                return
            if path == "/presign/upload/finish":
                self._handle_presign_upload_finish(snap_id, qs)
                return
            self._handle_commit(snap_id, qs)

        def _handle_abort(self, snap_id: str, qs: dict[str, list[str]]) -> None:
            part_filter = (qs.get("part") or [""])[0]
            if part_filter and part_filter not in ("upper", "docker"):
                self._send_json(400, {"error": "part must be upper or docker"})
                return
            to_abort: list[dict] = []
            with state.lock:
                if part_filter:
                    parts_map = state.pending.get(snap_id)
                    if parts_map and part_filter in parts_map:
                        to_abort.append(parts_map.pop(part_filter))
                        if not parts_map:
                            state.pending.pop(snap_id, None)
                    p_entry = state.presigned.pop((snap_id, part_filter), None)
                    if p_entry:
                        to_abort.append(p_entry)
                    state.uploading.discard((snap_id, part_filter))
                else:
                    parts_map = state.pending.pop(snap_id, None)
                    if parts_map:
                        to_abort.extend(parts_map.values())
                    for p in ("upper", "docker"):
                        p_entry = state.presigned.pop((snap_id, p), None)
                        if p_entry:
                            to_abort.append(p_entry)
                        state.uploading.discard((snap_id, p))
            for entry in to_abort:
                if entry.get("upload_id"):
                    try:
                        state.s3.abort_multipart(entry["data_key"], entry["upload_id"])
                    except Exception as e:
                        log("abort error:", e)
            self._send_json(200, {"aborted": bool(to_abort)})

        def _handle_presign_upload_init(self, snap_id: str, qs: dict[str, list[str]]) -> None:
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
            if fmt not in ("tar", "nydus"):
                self._send_json(400, {"error": "format must be tar or nydus"})
                return
            if fmt == "nydus" and part != "upper":
                self._send_json(400, {"error": "nydus format is only supported for part=upper"})
                return
            try:
                count = min(max(1, int((qs.get("parts") or ["16"])[0])), 64)
            except ValueError:
                self._send_json(400, {"error": "invalid parts count"})
                return

            upload_key = (snap_id, part)
            with state.lock:
                if (
                    snap_id in state.committed
                    or upload_key in state.uploading
                    or part in state.pending.get(snap_id, {})
                    or upload_key in state.presigned
                ):
                    self._send_json(409, {"error": "snapshot id already exists"})
                    return
                state.uploading.add(upload_key)

            ext = "zst" if compression == "zstd" else "gz"
            if part == "upper" and fmt == "nydus":
                data_key = f"snapshots/{snap_id}.nydus"
                content_type = "application/octet-stream"
            else:
                data_key = f"snapshots/{snap_id}.tar.{ext}" if part == "upper" else f"snapshots/{snap_id}.docker.tar.{ext}"
                content_type = "application/zstd" if compression == "zstd" else "application/gzip"
            upload_id: str | None = None
            try:
                resp: dict[str, object] = {
                    "mode": mode,
                    "id": snap_id,
                    "part": part,
                    "key": data_key,
                    "contentType": content_type,
                    "partSizeBytes": part_size,
                }
                if mode == "single":
                    resp["url"] = state.s3.presign(
                        "PUT",
                        data_key,
                        expires=PRESIGN_TTL_SECONDS,
                        signed_headers={"If-None-Match": "*"},
                    )
                    resp["headers"] = {"If-None-Match": "*"}
                else:
                    upload_id = state.s3.create_multipart(data_key, content_type)
                    resp["uploadId"] = upload_id
                    resp["partUrls"] = {
                        str(n): state.s3.presign(
                            "PUT",
                            data_key,
                            query=[("partNumber", str(n)), ("uploadId", upload_id)],
                            expires=PRESIGN_TTL_SECONDS,
                        )
                        for n in range(1, count + 1)
                    }
                with state.lock:
                    state.presigned[upload_key] = {
                        "id": snap_id,
                        "part": part,
                        "mode": mode,
                        "compression": compression,
                        "format": fmt,
                        "data_key": data_key,
                        "upload_id": upload_id,
                    }
                self._send_json(200, resp)
            except Exception as e:
                if upload_id is not None:
                    try:
                        state.s3.abort_multipart(data_key, upload_id)
                    except Exception:
                        pass
                with state.lock:
                    state.presigned.pop(upload_key, None)
                    state.uploading.discard(upload_key)
                self._send_json(502, {"error": str(e)})

        def _handle_presign_upload_parts(self, snap_id: str, qs: dict[str, list[str]]) -> None:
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
            with state.lock:
                entry = state.presigned.get((snap_id, part))
            if not entry:
                self._send_json(404, {"error": "no active presigned upload for id/part"})
                return
            if entry["mode"] != "multipart" or not entry.get("upload_id"):
                self._send_json(400, {"error": "upload is not multipart"})
                return
            end = min(10000, start + count - 1)
            part_urls = {
                str(n): state.s3.presign(
                    "PUT",
                    entry["data_key"],
                    query=[("partNumber", str(n)), ("uploadId", entry["upload_id"])],
                    expires=PRESIGN_TTL_SECONDS,
                )
                for n in range(start, end + 1)
            }
            self._send_json(200, {"partUrls": part_urls})

        def _handle_presign_upload_finish(self, snap_id: str, qs: dict[str, list[str]]) -> None:
            part = (qs.get("part") or ["upper"])[0]
            if part not in ("upper", "docker"):
                self._send_json(400, {"error": "part must be upper or docker"})
                return
            try:
                body = self._read_json_body()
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
            with state.lock:
                entry = state.presigned.get(upload_key)
                if not entry:
                    self._send_json(404, {"error": "no active presigned upload for id/part"})
                    return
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
                        if (
                            not isinstance(pnum, int)
                            or isinstance(pnum, bool)
                            or pnum < 1
                            or pnum > 10000
                            or pnum in seen_nums
                            or not isinstance(etag, str)
                            or not etag.strip()
                        ):
                            self._send_json(400, {"error": "invalid partNumber or etag"})
                            return
                        seen_nums.add(pnum)
                        parts.append((pnum, etag.strip()))
                    parts.sort(key=lambda pair: pair[0])

                state.presigned.pop(upload_key, None)
                state.uploading.discard(upload_key)
                state.pending.setdefault(snap_id, {})[part] = {
                    "id": snap_id,
                    "part": part,
                    "compression": entry["compression"],
                    "format": entry.get("format") or ("nydus" if str(entry["data_key"]).endswith(".nydus") else "tar"),
                    "data_key": entry["data_key"],
                    "size_bytes": size_bytes,
                    **({"toc_size_bytes": toc_size_bytes} if toc_size_bytes is not None else {}),
                    "upload_id": entry.get("upload_id"),
                    "parts": parts,
                }
            self._send_json(200, {"id": snap_id, "part": part, "sizeBytes": size_bytes})

        def _handle_commit(self, snap_id: str, qs: dict[str, list[str]]) -> None:
            commit_toc_size = None
            te = (self.headers.get("Transfer-Encoding") or "").lower()
            cl_raw = self.headers.get("Content-Length")
            if "chunked" in te or (cl_raw is not None and cl_raw.strip() not in ("", "0")):
                try:
                    cbody = self._read_json_body()
                except Exception as e:
                    self._send_json(400, {"error": str(e)})
                    return
                commit_toc_size = cbody.get("tocSizeBytes")
                if commit_toc_size is not None and (not isinstance(commit_toc_size, int) or isinstance(commit_toc_size, bool) or commit_toc_size <= 0):
                    self._send_json(400, {"error": "tocSizeBytes must be a positive integer"})
                    return
            is_exit = (qs.get("exit") or [""])[0] == "1"
            kind = (qs.get("kind") or ["base"])[0]
            docker_mode_raw = (qs.get("docker") or [""])[0]
            docker_digest = (qs.get("docker_digest") or [""])[0]
            if kind not in ("base", "delta"):
                self._send_json(400, {"error": "kind must be base or delta"})
                return
            if kind == "delta" and not state.restore_base:
                self._send_json(400, {"error": "delta commit requires restore_base"})
                return
            if docker_mode_raw and docker_mode_raw not in ("none", "inherit", "new"):
                self._send_json(400, {"error": "docker must be none, inherit, or new"})
                return

            with state.lock:
                if snap_id in state.committed:
                    if is_exit:
                        self._send_json(200, state.committed[snap_id])
                        return
                    self._send_json(409, {"error": "snapshot already committed"})
                    return
                parts_map = state.pending.get(snap_id)
                if not parts_map or "upper" not in parts_map:
                    self._send_json(404, {"error": "no pending upload for id"})
                    return
                docker_mode = docker_mode_raw or ("new" if "docker" in parts_map else "none")
                if docker_mode == "new" and "docker" not in parts_map:
                    self._send_json(400, {"error": "docker=new requires a pending docker upload"})
                    return
                if docker_mode == "inherit" and not state.restore_docker:
                    self._send_json(400, {"error": "docker=inherit requires a restored docker archive"})
                    return
                state.pending.pop(snap_id)

            t_commit = time.monotonic()
            upper_entry = parts_map["upper"]
            docker_entry = parts_map.get("docker") if docker_mode == "new" else None
            completed_entries: set[str] = set()
            uncompleted = [e for e in (upper_entry, docker_entry) if e is not None]
            complete_ms = 0
            refs_ms = 0
            manifest_ms = 0
            exit_ms = 0
            try:
                t_step = time.monotonic()
                for entry in uncompleted:
                    if entry.get("upload_id"):
                        state.s3.complete_multipart(entry["data_key"], entry["upload_id"], entry["parts"])
                    completed_entries.add(entry["part"])
                complete_ms = int((time.monotonic() - t_step) * 1000)

                now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                upper_size = int(upper_entry["size_bytes"])
                upper_fmt = str(upper_entry.get("format") or ("nydus" if str(upper_entry["data_key"]).endswith(".nydus") else "tar"))
                upper_toc_sz = int(upper_entry.get("toc_size_bytes") or commit_toc_size or 0)
                manifest: dict[str, object] = {
                    "version": 2,
                    "kind": kind,
                    "id": snap_id,
                    "image": state.cfg["image"],
                    "arch": state.cfg["arch"],
                    "compression": upper_entry["compression"],
                    "dataKey": upper_entry["data_key"],
                    "sizeBytes": upper_size,
                    "sandbox": state.cfg["sandbox"],
                    "createdAt": now,
                }
                if upper_fmt == "nydus":
                    manifest["format"] = "nydus"
                    if upper_toc_sz > 0:
                        manifest["tocSizeBytes"] = upper_toc_sz
                base_id = ""
                if kind == "delta" and state.restore_base is not None:
                    base_id = str(state.restore_base["id"])
                    base_ref: dict[str, object] = {
                        "id": base_id,
                        "dataKey": state.restore_base["data_key"],
                        "compression": state.restore_base["compression"],
                        "sizeBytes": int(state.restore_base.get("size_bytes") or 0),
                    }
                    rb_fmt = str(state.restore_base.get("format") or ("nydus" if str(state.restore_base["data_key"]).endswith(".nydus") else "tar"))
                    if rb_fmt == "nydus":
                        base_ref["format"] = "nydus"
                        rb_toc = int(state.restore_base.get("toc_size_bytes") or 0)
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
                elif docker_mode == "inherit" and state.restore_docker is not None:
                    rd = state.restore_docker
                    docker_owner = str(rd.get("owner") or "")
                    manifest["dockerKey"] = str(rd["key"])
                    manifest["dockerCompression"] = str(rd.get("compression") or upper_entry["compression"])
                    manifest["dockerSizeBytes"] = int(rd.get("size_bytes") or 0)
                    if docker_owner:
                        manifest["dockerOwner"] = docker_owner
                    if rd.get("digest"):
                        manifest["dockerDigest"] = str(rd["digest"])

                # Write base/docker ref markers before publishing the snapshot manifest so concurrent GC stays safe.
                t_step = time.monotonic()
                ref_ids: set[str] = set()
                if base_id and base_id != snap_id:
                    ref_ids.add(base_id)
                if docker_owner and docker_owner != snap_id:
                    ref_ids.add(docker_owner)
                for ref_id in sorted(ref_ids):
                    state.s3.put_object(f"refs/{ref_id}/{snap_id}", b"", "application/octet-stream", if_none_match=False)
                refs_ms = int((time.monotonic() - t_step) * 1000)

                t_step = time.monotonic()
                state.s3.put_object(
                    f"snapshots/{snap_id}.json",
                    json.dumps(manifest).encode("utf-8"),
                    "application/json",
                    if_none_match=True,
                )
                manifest_ms = int((time.monotonic() - t_step) * 1000)

                full_id = f"nitro:s3:{snap_id}"
                if is_exit:
                    t_step = time.monotonic()
                    exit_record = {"snapshot": full_id, "createdAt": now}
                    state.s3.put_object(
                        f"exits/{state.cfg['pod']}/{state.cfg['boot']}.json",
                        json.dumps(exit_record).encode("utf-8"),
                        "application/json",
                        if_none_match=True,
                    )
                    exit_ms = int((time.monotonic() - t_step) * 1000)
                t_warm = time.monotonic()
                warm_results: list[str] = [state.warm_cache_blob(upper_entry["data_key"], timeout=1.0)]
                if docker_entry is not None:
                    warm_results.append(state.warm_cache_blob(docker_entry["data_key"], timeout=1.0))
                warm_ms = int((time.monotonic() - t_warm) * 1000)
                cache_warm_state = "ok" if "ok" in warm_results else ("err" if "err" in warm_results else "skip")

                res: dict[str, object] = {"snapshot": full_id, "sizeBytes": upper_size, "kind": kind, "dataKey": upper_entry["data_key"]}
                if upper_fmt == "nydus":
                    res["format"] = "nydus"
                    if upper_toc_sz > 0:
                        res["tocSizeBytes"] = upper_toc_sz
                with state.lock:
                    state.committed[snap_id] = res
                commit_ms = int((time.monotonic() - t_commit) * 1000)
                log(
                    f"sbx-timing: phase=commit id={snap_id} kind={kind} complete_ms={complete_ms}"
                    f" refs_ms={refs_ms} manifest_ms={manifest_ms} exit_ms={exit_ms}"
                    f" warm_ms={warm_ms} cache_warm={cache_warm_state} commit_ms={commit_ms}"
                )
                self._send_json(200, res)
            except S3ConflictError as e:
                for entry in uncompleted:
                    if entry.get("upload_id") and entry["part"] not in completed_entries:
                        try:
                            state.s3.abort_multipart(entry["data_key"], entry["upload_id"])
                        except Exception:
                            pass
                self._send_json(409, {"error": str(e)})
            except Exception as e:
                for entry in uncompleted:
                    if entry.get("upload_id") and entry["part"] not in completed_entries:
                        try:
                            state.s3.abort_multipart(entry["data_key"], entry["upload_id"])
                        except Exception:
                            pass
                self._send_json(502, {"error": str(e)})

    return SnapshotHandler


def run_server(cfg_path: str) -> None:
    with open(cfg_path, encoding="utf-8") as f:
        cfg = json.load(f)
    creds = CredentialProvider(cfg["region"])
    s3 = S3Client(
        cfg["bucket"],
        cfg["region"],
        creds,
        endpoint=cfg.get("s3_endpoint"),
        unsigned_payload=cfg.get("unsigned_payload"),
    )
    state = SnapshotState(cfg, s3)
    listen = cfg.get("listen", "0.0.0.0")
    port = int(cfg.get("port", 8080))
    server = ReusableThreadingHTTPServer((listen, port), make_handler(state))

    def handle_signal(signum: int, _frame: object) -> None:
        log("received signal", signum, "shutting down")
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, handle_signal)
    signal.signal(signal.SIGINT, handle_signal)

    def bg_warm() -> None:
        warm_ok, creds_ms, warm_err = creds.warm()
        log(f"sbx-timing: phase=creds_warmup creds_ms={creds_ms} ok={1 if warm_ok else 0}")
        if not warm_ok:
            log("creds warmup warning:", warm_err)
        state.resolve_cache_url()

    threading.Thread(target=bg_warm, name="bg-warm", daemon=True).start()

    if cfg.get("ready_file"):
        with open(cfg["ready_file"], "w", encoding="utf-8") as f:
            f.write(f"{server.server_address[1]}\n")

    log("snapshot ready", listen, server.server_address[1], cfg["bucket"], f"cache={'on' if state.cache_url else 'off'}")
    try:
        server.serve_forever()
    finally:
        state.abort_all_pending()
        server.server_close()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: snapshot.py <config.json>")
    run_server(sys.argv[1])
