"""Snapshot sidecar for AWS Nitro Sandboxes: streams archives between the sandbox pod and S3.

Runs in its own pod next to the sandbox behind the per-sandbox NetworkPolicy, authenticating to
S3 with EKS Pod Identity (or IRSA / env fallback) so zero AWS credentials ever enter the sandbox
microVM. Exposes a small HTTP/1.1 API on loopback/ClusterIP protected by a per-boot token:

    GET  /health                                        -> 200 ok
    GET  /restore[?index=N|docker=1]                    -> stream S3 layer or docker archive
    PUT  /upload?id=ID&compression=zstd|gzip[&part=...] -> stream archive to S3 (upper or docker)
    POST /commit?id=ID[&kind=base|delta][&docker=none|inherit|new][&docker_digest=H][&exit=1]
                                                        -> finalize + write refs/manifest/exit record
    POST /abort?id=ID                                   -> abort uncommitted multipart uploads

Python 3.12 standard library only (runs on public.ecr.aws/docker/library/python:3.12-slim-bookworm).
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import signal
import sys
import threading
import time
import urllib.parse
import xml.etree.ElementTree as ET


SNAP_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,80}$")
STREAM_CHUNK = 262_144
DEFAULT_PART_SIZE = 16 * 1024 * 1024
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
        conn = self._connect(parsed.scheme, parsed.hostname or "", parsed.port, timeout=10)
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
        conn = self._connect(parsed.scheme, parsed.hostname or "", parsed.port, timeout=10)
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
    """Minimal SigV4 S3 REST client using Python stdlib only."""

    def __init__(self, bucket: str, region: str, creds: CredentialProvider, endpoint: str | None = None) -> None:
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

    def _uri_for(self, key: str) -> str:
        clean = key.lstrip("/")
        encoded = aws_encode(clean, encode_slash=False)
        if self.path_style:
            return f"{self.base_path}/{aws_encode(self.bucket)}/{encoded}"
        return f"/{encoded}"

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

        def sign(key_bytes: bytes, msg: str) -> bytes:
            return hmac.new(key_bytes, msg.encode("utf-8"), hashlib.sha256).digest()

        k_date = sign(("AWS4" + sk).encode("utf-8"), date_stamp)
        k_region = sign(k_date, self.region)
        k_service = sign(k_region, "s3")
        k_signing = sign(k_service, "aws4_request")
        signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

        out = {k: headers[k] for k in sorted_keys if k != "host"}
        out["Host"] = self.host_header
        out["Authorization"] = (
            f"AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
        )
        return out

    def _open(
        self,
        method: str,
        key: str,
        query: list[tuple[str, str]] | None = None,
        body: bytes = b"",
        extra_headers: dict[str, str] | None = None,
        timeout: float = 120.0,
    ) -> tuple[http.client.HTTPConnection, http.client.HTTPResponse]:
        q = query or []
        hdrs = extra_headers or {}
        payload_hash = EMPTY_SHA256 if not body else hashlib.sha256(body).hexdigest()
        canonical_uri = self._uri_for(key)
        canonical_query = "&".join(f"{k}={v}" for k, v in sorted((aws_encode(k), aws_encode(v)) for k, v in q))
        request_target = f"{canonical_uri}?{canonical_query}" if canonical_query else canonical_uri

        refreshed = False
        last_err: Exception | None = None
        for attempt in range(3):
            ak, sk, tok = self.creds.get(force_refresh=refreshed)
            signed = self._signed_headers(method, canonical_uri, q, hdrs, payload_hash, ak, sk, tok)
            if body:
                signed["Content-Length"] = str(len(body))
            conn = (
                http.client.HTTPConnection(self.hostname, self.port, timeout=timeout)
                if self.scheme == "http"
                else http.client.HTTPSConnection(self.hostname, self.port, timeout=timeout)
            )
            try:
                conn.request(method, request_target, body=body if body else None, headers=signed)
                resp = conn.getresponse()
                if resp.status in (500, 502, 503, 504) and attempt < 2:
                    resp.read()
                    conn.close()
                    time.sleep(0.25 * (2**attempt))
                    continue
                if resp.status == 403 and not refreshed:
                    err_body = resp.read()
                    conn.close()
                    text = err_body.decode(errors="replace")
                    if any(tok_err in text for tok_err in ("ExpiredToken", "InvalidToken", "RequestExpired")):
                        refreshed = True
                        continue
                    raise S3Error(403, f"S3 {method} {key} HTTP 403: {text[:250]}")
                return conn, resp
            except S3Error:
                raise
            except (OSError, http.client.HTTPException) as e:
                conn.close()
                last_err = e
                if attempt < 2:
                    time.sleep(0.25 * (2**attempt))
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
    ) -> tuple[int, http.client.HTTPMessage, bytes]:
        conn, resp = self._open(method, key, query=query, body=body, extra_headers=extra_headers, timeout=timeout)
        try:
            data = resp.read()
            return resp.status, resp.headers, data
        finally:
            conn.close()

    def get_stream(self, key: str) -> tuple[http.client.HTTPConnection, http.client.HTTPResponse]:
        conn, resp = self._open("GET", key, timeout=120.0)
        if resp.status != 200:
            body = resp.read()
            conn.close()
            raise S3Error(resp.status, f"S3 GET {key} returned HTTP {resp.status}: {body.decode(errors='replace')[:250]}")
        return conn, resp

    def put_object(self, key: str, data: bytes, content_type: str, if_none_match: bool = False) -> None:
        hdrs = {"Content-Type": content_type}
        if if_none_match:
            hdrs["If-None-Match"] = "*"
        status, _, body = self._request("PUT", key, body=data, extra_headers=hdrs, timeout=120.0)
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


class SnapshotState:
    def __init__(self, cfg: dict, s3: S3Client) -> None:
        self.cfg = cfg
        self.s3 = s3
        self.lock = threading.Lock()
        self.uploading: set[tuple[str, str]] = set()
        self.pending: dict[str, dict[str, dict]] = {}
        self.committed: dict[str, dict] = {}

        raw_layers = cfg.get("restore_layers")
        if isinstance(raw_layers, list) and raw_layers:
            self.restore_layers: list[dict] = [
                {
                    "id": str(layer.get("id") or cfg.get("restore_id") or ""),
                    "data_key": str(layer["data_key"]),
                    "compression": str(layer.get("compression") or "zstd"),
                    "size_bytes": int(layer.get("size_bytes") or 0),
                }
                for layer in raw_layers
            ]
        elif cfg.get("restore_key"):
            self.restore_layers = [
                {
                    "id": str(cfg.get("restore_id") or ""),
                    "data_key": str(cfg["restore_key"]),
                    "compression": str(cfg.get("restore_compression") or "zstd"),
                    "size_bytes": int(cfg.get("restore_size_bytes") or 0),
                }
            ]
        else:
            self.restore_layers = []

        rd = cfg.get("restore_docker")
        self.restore_docker: dict | None = rd if isinstance(rd, dict) and rd.get("key") else None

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
            self.pending.clear()
        for parts_map in snaps:
            for entry in parts_map.values():
                if entry.get("upload_id"):
                    try:
                        self.s3.abort_multipart(entry["data_key"], entry["upload_id"])
                    except Exception as e:
                        log("abort pending error:", e)


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def make_handler(state: SnapshotState) -> type[BaseHTTPRequestHandler]:
    token_expected = str(state.cfg["token"])
    part_size = int(state.cfg.get("part_size_bytes") or DEFAULT_PART_SIZE)

    class SnapshotHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: object) -> None:
            log("http", self.address_string(), fmt % args)

        def _send_bytes(self, status: int, content_type: str, body: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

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

        def do_GET(self) -> None:
            path, qs = self._query()
            if path == "/health":
                self._send_bytes(200, "text/plain; charset=utf-8", b"ok\n")
                return
            if not self._check_auth():
                return
            if path != "/restore":
                self._send_json(404, {"error": "not found"})
                return
            if (qs.get("docker") or [""])[0] == "1":
                if not state.restore_docker:
                    self._send_json(404, {"error": "no restore docker archive configured"})
                    return
                restore_key = str(state.restore_docker["key"])
                restore_comp = str(state.restore_docker.get("compression") or "zstd")
            else:
                if not state.restore_layers:
                    self._send_json(404, {"error": "no restore snapshot configured"})
                    return
                raw_idx = (qs.get("index") or ["0"])[0]
                try:
                    idx = int(raw_idx)
                except ValueError:
                    self._send_json(400, {"error": "invalid layer index"})
                    return
                if idx < 0 or idx >= len(state.restore_layers):
                    self._send_json(404, {"error": "restore layer index out of range"})
                    return
                layer = state.restore_layers[idx]
                restore_key = layer["data_key"]
                restore_comp = layer["compression"]
            try:
                conn, resp = state.s3.get_stream(restore_key)
            except S3Error as e:
                self._send_json(404 if e.status == 404 else 502, {"error": str(e)})
                return
            try:
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("X-Sbx-Compression", restore_comp)
                cl = resp.headers.get("Content-Length")
                if cl is not None:
                    self.send_header("Content-Length", cl)
                else:
                    self.close_connection = True
                    self.send_header("Connection", "close")
                self.end_headers()
                while True:
                    chunk = resp.read(STREAM_CHUNK)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError):
                self.close_connection = True
            finally:
                resp.close()
                conn.close()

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

            upload_key = (snap_id, part)
            with state.lock:
                if snap_id in state.committed or upload_key in state.uploading or part in state.pending.get(snap_id, {}):
                    self.close_connection = True
                    self._send_json(409, {"error": "snapshot id already exists"})
                    return
                state.uploading.add(upload_key)

            ext = "zst" if compression == "zstd" else "gz"
            data_key = f"snapshots/{snap_id}.tar.{ext}" if part == "upper" else f"snapshots/{snap_id}.docker.tar.{ext}"
            content_type = "application/zstd" if compression == "zstd" else "application/gzip"
            buf = bytearray()
            parts: list[tuple[int, str]] = []
            upload_id: str | None = None
            total_bytes = 0

            try:
                for chunk in self._iter_request_body():
                    buf.extend(chunk)
                    total_bytes += len(chunk)
                    while len(buf) >= part_size:
                        if upload_id is None:
                            upload_id = state.s3.create_multipart(data_key, content_type)
                        part_data = bytes(buf[:part_size])
                        del buf[:part_size]
                        part_num = len(parts) + 1
                        etag = state.s3.upload_part(data_key, upload_id, part_num, part_data)
                        parts.append((part_num, etag))

                if total_bytes == 0:
                    if upload_id is not None:
                        try:
                            state.s3.abort_multipart(data_key, upload_id)
                        except Exception:
                            pass
                    self._send_json(400, {"error": "empty snapshot upload"})
                    return

                if upload_id is None:
                    state.s3.put_object(data_key, bytes(buf), content_type, if_none_match=True)
                elif len(buf) > 0:
                    part_num = len(parts) + 1
                    etag = state.s3.upload_part(data_key, upload_id, part_num, bytes(buf))
                    parts.append((part_num, etag))

                with state.lock:
                    state.pending.setdefault(snap_id, {})[part] = {
                        "id": snap_id,
                        "part": part,
                        "compression": compression,
                        "data_key": data_key,
                        "size_bytes": total_bytes,
                        "upload_id": upload_id,
                        "parts": parts,
                    }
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
            snap_id = (qs.get("id") or [""])[0]
            err = state.validate_id(snap_id)
            if err:
                self._send_json(400, {"error": err})
                return

            if path == "/abort":
                with state.lock:
                    parts_map = state.pending.pop(snap_id, None)
                if parts_map:
                    for entry in parts_map.values():
                        if entry.get("upload_id"):
                            try:
                                state.s3.abort_multipart(entry["data_key"], entry["upload_id"])
                            except Exception as e:
                                log("abort error:", e)
                self._send_json(200, {"aborted": parts_map is not None})
                return

            if path != "/commit":
                self._send_json(404, {"error": "not found"})
                return

            is_exit = (qs.get("exit") or [""])[0] == "1"
            kind = (qs.get("kind") or ["base"])[0]
            docker_mode_raw = (qs.get("docker") or [""])[0]
            docker_digest = (qs.get("docker_digest") or [""])[0]
            if kind not in ("base", "delta"):
                self._send_json(400, {"error": "kind must be base or delta"})
                return
            if kind == "delta" and not state.restore_layers:
                self._send_json(400, {"error": "delta commit requires restore_layers"})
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

            upper_entry = parts_map["upper"]
            docker_entry = parts_map.get("docker") if docker_mode == "new" else None
            completed_entries: set[str] = set()
            uncompleted = [e for e in (upper_entry, docker_entry) if e is not None]
            try:
                for entry in uncompleted:
                    if entry.get("upload_id"):
                        state.s3.complete_multipart(entry["data_key"], entry["upload_id"], entry["parts"])
                    completed_entries.add(entry["part"])

                now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                upper_size = int(upper_entry["size_bytes"])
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
                if kind == "base":
                    ancestors: list[dict[str, object]] = []
                    depth = 0
                    manifest["baseId"] = snap_id
                    manifest["depth"] = 0
                    manifest["ancestors"] = []
                    manifest["baseSizeBytes"] = upper_size
                    manifest["cumulativeDeltaBytes"] = 0
                else:
                    ancestors = [
                        {
                            "id": layer["id"],
                            "dataKey": layer["data_key"],
                            "compression": layer["compression"],
                            "sizeBytes": int(layer.get("size_bytes") or 0),
                        }
                        for layer in state.restore_layers
                    ]
                    depth = len(ancestors)
                    manifest["parent"] = ancestors[-1]["id"]
                    manifest["baseId"] = str(state.cfg.get("restore_base_id") or ancestors[0]["id"])
                    manifest["depth"] = depth
                    manifest["ancestors"] = ancestors
                    manifest["baseSizeBytes"] = int(state.cfg.get("restore_base_bytes") or ancestors[0]["sizeBytes"] or 0)
                    manifest["cumulativeDeltaBytes"] = int(state.cfg.get("restore_cum_delta_bytes") or 0) + upper_size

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

                # Write parent/docker ref markers before publishing the snapshot manifest so concurrent GC stays safe.
                ref_ids = {str(a["id"]) for a in ancestors if a.get("id") and str(a["id"]) != snap_id}
                if docker_owner and docker_owner != snap_id:
                    ref_ids.add(docker_owner)
                for ref_id in sorted(ref_ids):
                    state.s3.put_object(f"refs/{ref_id}/{snap_id}", b"", "application/octet-stream", if_none_match=False)

                state.s3.put_object(
                    f"snapshots/{snap_id}.json",
                    json.dumps(manifest).encode("utf-8"),
                    "application/json",
                    if_none_match=True,
                )
                full_id = f"nitro:s3:{snap_id}"
                if is_exit:
                    exit_record = {"snapshot": full_id, "createdAt": now}
                    state.s3.put_object(
                        f"exits/{state.cfg['pod']}/{state.cfg['boot']}.json",
                        json.dumps(exit_record).encode("utf-8"),
                        "application/json",
                        if_none_match=True,
                    )
                res = {"snapshot": full_id, "sizeBytes": upper_size, "kind": kind, "depth": depth}
                with state.lock:
                    state.committed[snap_id] = res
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
    s3 = S3Client(cfg["bucket"], cfg["region"], creds, endpoint=cfg.get("s3_endpoint"))
    state = SnapshotState(cfg, s3)
    listen = cfg.get("listen", "0.0.0.0")
    port = int(cfg.get("port", 8080))
    server = ReusableThreadingHTTPServer((listen, port), make_handler(state))

    def handle_signal(signum: int, _frame: object) -> None:
        log("received signal", signum, "shutting down")
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, handle_signal)
    signal.signal(signal.SIGINT, handle_signal)

    if cfg.get("ready_file"):
        with open(cfg["ready_file"], "w", encoding="utf-8") as f:
            f.write(f"{server.server_address[1]}\n")

    log("snapshot ready", listen, server.server_address[1], cfg["bucket"])
    try:
        server.serve_forever()
    finally:
        state.abort_all_pending()
        server.server_close()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: snapshot.py <config.json>")
    run_server(sys.argv[1])
