#!/usr/bin/env python3
"""Multi-tenant Node Proxy DaemonSet for AWS Nitro Sandboxes.

Serves FOUR ports from one lean Python 3.12 stdlib `asyncio` process (+ `openssl` CLI for leaf cert minting):

  1. :8443 — AWS/GitHub Edge TLS listener
     - Raw TCP accept -> peer_ip session lookup & non-blocking TLS SNI peek BEFORE handshake
     - Per-connection leaf cert minted OFF the event loop with bounded LRU cache & immediate leaf file cleanup
     - Enforces HTTP Host == SNI (prevents domain fronting) and aws.deny policy (e.g. aws.bedrock = false)
     - Per-sandbox AWS Credentials cache keyed by (sessionId, roleArn) via projected OIDC
       sts:AssumeRoleWithWebIdentity (RoleSessionName=sbx-<sandbox>) or staticKeys, enforcing
       per-boot placeholderAkid match on SigV4 Credential=
     - Per-sandbox GitHub token swap from session.edge.github.people

  2. :8444 — Egress MITM TLS listener
     - Pre-TLS peer_ip lookup -> fail-closed if unknown or egress.routes empty
     - Uses stable cluster Egress CA with bounded (ca_fp, host) leaf cert cache
     - Verifies SNI and HTTP Host are in session.egress.routes (421 otherwise)
     - Injects configured secret headers upstream

  3. :8445 — Admin HTTP API (HMAC-SHA256 authenticated via hmac_key_file)
     - GET    /admin/health
     - PUT    /admin/sessions/{sessionId}
     - PATCH  /admin/sessions/{sessionId}/people/{person}
     - POST   /admin/sessions/bulk
     - DELETE /admin/sessions/{sessionId}

  4. :8082 — Node Agent Gateway (HMAC-SHA256 authenticated via separate agent_hmac_key_file)
     - Routes /pods/{podIp}/v1/{rest} -> https://{podIp}:19222/v1/{rest}
     - Allows ONLY RFC 1918 / RFC 6598 private pod IPs (and loopback only when explicit allow_loopback_target=True)
     - Supports optional X-Sbx-Agent-Cert-Sha256 TLS pinning, streaming HTTP, and safe RFC 6455 WebSocket upgrade
     - Forwards X-Sbx-Agent-Auth as Authorization (or passes Authorization directly)

Python 3.12 standard library + `openssl` CLI only.
"""

from __future__ import annotations

import asyncio
import base64
from collections import OrderedDict
from contextlib import nullcontext
import datetime as dt
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import posixpath
import re
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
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


CHUNK = lib.ASYNC_CHUNK
HEAD_LIMIT = lib.ASYNC_HEAD_LIMIT
MAX_ADMIN_BODY = 16 * 1024 * 1024
MAX_GATEWAY_BODY = 64 * 1024 * 1024
MAX_SIGV4_BUFFER = 64 * 1024 * 1024
MAX_TTL_SECONDS = 86_400
DEFAULT_TTL_SECONDS = 86_400
MAX_CERT_CACHE = 512
CERT_CACHE_TTL_SECONDS = 20 * 86_400

HOP_BY_HOP = lib.HOP_BY_HOP_HEADERS | {"expect"}
RFC1918_NETS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)
CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")

PRESIGNED_RE = re.compile(r"(?:^|&)X-Amz-Credential=([^%/&]+)", re.I)
AUTH_RE = re.compile(
    r"Credential=([^/]+)/(\d{8})/([^/]+)/([^/]+)/aws4_request,\s*SignedHeaders=([^,]+),\s*Signature=([0-9a-f]+)\Z"
)
PERSON_RE = re.compile(r"sbx-gh-([a-z_][a-z0-9_-]{0,31})\Z")
SAFE_PERSON_KEY_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}\Z")
AWS_REGION_RE = re.compile(r"^[a-z0-9-]{1,32}\Z")
AWS_SERVICE_RE = re.compile(r"^[a-z0-9-]{1,64}\Z")
PAYLOAD_HASH_RE = re.compile(r"^(?:[0-9a-fA-F]{64}|UNSIGNED-PAYLOAD)\Z")
SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}\Z")
STS_NS = {"s": "https://sts.amazonaws.com/doc/2011-06-15/"}
GATEWAY_PATH_RE = re.compile(r"^/pods/([^/]+)/v1(/.*)?\Z")
HOSTNAME_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\Z"
)

log = lib.make_logger("node-proxy")


def run_openssl(*args: str, stdin: bytes | None = None) -> bytes:
    done = subprocess.run(["openssl", *args], input=stdin, capture_output=True)
    if done.returncode != 0:
        raise RuntimeError(f"openssl {args[0]}: {done.stderr.decode(errors='replace').strip()[-300:]}")
    return done.stdout


def pem_fingerprint(pem: str) -> str:
    return hashlib.sha256(pem.strip().encode("utf-8")).hexdigest()


def ensure_egress_ca(directory: str, cert_pem: str | None, key_pem: str | None) -> tuple[str, str]:
    os.makedirs(directory, mode=0o700, exist_ok=True)
    if cert_pem and key_pem:
        return cert_pem.strip() + "\n", key_pem.strip() + "\n"
    key_path = os.path.join(directory, "egress-ca.key")
    cert_path = os.path.join(directory, "egress-ca.crt")
    if not (os.path.exists(key_path) and os.path.exists(cert_path)):
        run_openssl(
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
            "3650",
            "-subj",
            "/CN=sbx-nitro cluster egress ca",
            "-addext",
            "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext",
            "keyUsage=critical,keyCertSign",
            "-addext",
            "subjectKeyIdentifier=hash",
            "-addext",
            "authorityKeyIdentifier=keyid:always,issuer",
        )
        os.chmod(key_path, 0o600)
    with open(cert_path, encoding="utf-8") as f:
        c = f.read()
    with open(key_path, encoding="utf-8") as f:
        k = f.read()
    return c, k


def is_valid_sni_host(host: str) -> bool:
    return bool(host) and len(host) <= 253 and bool(HOSTNAME_RE.fullmatch(host))


def _is_aws_host(host: str) -> bool:
    h = host.rstrip(".").lower()
    return (
        h == "amazonaws.com"
        or h.endswith(".amazonaws.com")
        or h.endswith(".amazonaws.com.cn")
        or h.endswith(".aws.amazon.com")
    )


def _has_ctl_or_crlf(val: str) -> bool:
    return any(ord(c) < 0x20 and c != "\t" or ord(c) == 0x7F for c in val)


def _parse_tls_client_hello_sni(data: bytes) -> tuple[bool, str | None]:
    """Parse SNI from TLS ClientHello bytes.

    Returns `(complete, sni)`: `complete=False` when more bytes are needed.
    """
    if not data:
        return False, None
    if data[0] != 0x16:
        return True, None
    if len(data) < 5:
        return False, None
    rec_len = int.from_bytes(data[3:5], "big")
    if rec_len == 0 or rec_len > 16_384:
        return True, None
    if len(data) < 5 + rec_len:
        return False, None

    end = 5 + rec_len
    if end < 9 or data[5] != 0x01:
        return True, None
    hs_len = int.from_bytes(data[6:9], "big")
    if 9 + hs_len > end:
        end_hs = end
    else:
        end_hs = 9 + hs_len

    p = 9 + 2 + 32  # client_version(2) + random(32)
    if p + 1 > end_hs:
        return True, None
    p += 1 + data[p]  # session_id
    if p + 2 > end_hs:
        return True, None
    p += 2 + int.from_bytes(data[p : p + 2], "big")  # cipher_suites
    if p + 1 > end_hs:
        return True, None
    p += 1 + data[p]  # compression_methods
    if p + 2 > end_hs:
        return True, None
    ext_total = int.from_bytes(data[p : p + 2], "big")
    p += 2
    ext_end = min(end_hs, p + ext_total)
    while p + 4 <= ext_end:
        ext_type = int.from_bytes(data[p : p + 2], "big")
        ext_len = int.from_bytes(data[p + 2 : p + 4], "big")
        p += 4
        if p + ext_len > ext_end:
            return True, None
        if ext_type == 0:
            if ext_len < 2:
                return True, None
            list_len = int.from_bytes(data[p : p + 2], "big")
            q = p + 2
            list_end = min(p + ext_len, q + list_len)
            while q + 3 <= list_end:
                name_type = data[q]
                name_len = int.from_bytes(data[q + 1 : q + 3], "big")
                q += 3
                if q + name_len > list_end:
                    return True, None
                if name_type == 0:
                    try:
                        return True, data[q : q + name_len].decode("ascii").rstrip(".").lower()
                    except UnicodeDecodeError:
                        return True, None
                q += name_len
            return True, None
        p += ext_len
    return True, None


async def peek_tls_sni_async(
    loop: asyncio.AbstractEventLoop,
    sock: socket.socket,
    *,
    timeout: float = 10.0,
) -> str | None:
    """Non-blocking peek of TLS ClientHello SNI via loop reader without consuming socket bytes."""
    fd = sock.fileno()
    if fd < 0:
        return None
    deadline = loop.time() + timeout
    while True:
        try:
            data = sock.recv(16_384, socket.MSG_PEEK)
        except BlockingIOError:
            data = None
        except OSError:
            return None

        if data is not None:
            if not data:
                return None
            complete, sni = _parse_tls_client_hello_sni(data)
            if complete:
                return sni
            prev_len = len(data)
        else:
            prev_len = 0

        rem = deadline - loop.time()
        if rem <= 0:
            return None

        waiter: asyncio.Future[None] = loop.create_future()

        def _on_readable() -> None:
            loop.remove_reader(fd)
            if not waiter.done():
                waiter.set_result(None)

        loop.add_reader(fd, _on_readable)
        try:
            await asyncio.wait_for(waiter, timeout=rem)
        except (TimeoutError, asyncio.CancelledError):
            loop.remove_reader(fd)
            return None
        finally:
            try:
                loop.remove_reader(fd)
            except Exception:
                pass

        # Avoid spinning if socket remained readable without advancing ClientHello length.
        if prev_len > 0:
            try:
                nxt = sock.recv(16_384, socket.MSG_PEEK)
            except BlockingIOError:
                continue
            except OSError:
                return None
            if len(nxt) == prev_len:
                await asyncio.sleep(0.005)


def _parse_https_host_header(raw: str | None) -> tuple[str | None, bool]:
    s = (raw or "").strip()
    if not s:
        return None, False
    if ":" in s:
        host_part, port_part = s.rsplit(":", 1)
        if ":" in host_part or port_part != "443":
            return None, True
        s = host_part
    norm = s.rstrip(".").lower()
    return (norm or None), False


class CertManager:
    """Bounded LRU in-RAM cache of minted leaf SSLContexts keyed by (ca_sha256, host)."""

    def __init__(self, work_dir: str, *, max_entries: int = MAX_CERT_CACHE, ttl_seconds: float = CERT_CACHE_TTL_SECONDS) -> None:
        self.work_dir = work_dir
        self.max_entries = max(1, max_entries)
        self.ttl_seconds = float(ttl_seconds)
        os.makedirs(os.path.join(work_dir, "cas"), mode=0o700, exist_ok=True)
        os.makedirs(os.path.join(work_dir, "leaves"), mode=0o700, exist_ok=True)
        self._lock = threading.Lock()
        self._ca_files: dict[str, tuple[str, str]] = {}
        self._contexts: OrderedDict[tuple[str, str], tuple[ssl.SSLContext, float]] = OrderedDict()
        self._inflight: dict[tuple[str, str], list[object]] = {}
        self._active_mints: dict[str, int] = {}
        self._pending_prune: set[str] = set()

    @staticmethod
    def _atomic_write_file(path: str, content: bytes, mode: int) -> None:
        tmp = f"{path}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(tmp, flags, mode)
        try:
            view = memoryview(content)
            written = 0
            while written < len(content):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError("short file write")
                written += n
            os.close(fd)
            fd = -1
            os.chmod(tmp, mode)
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

    def _ensure_ca_files_locked(self, ca_fp: str, ca_cert_pem: str, ca_key_pem: str) -> tuple[str, str]:
        existing = self._ca_files.get(ca_fp)
        if existing is not None and os.path.exists(existing[0]) and os.path.exists(existing[1]):
            return existing
        cert_path = os.path.join(self.work_dir, "cas", f"{ca_fp[:24]}.crt")
        key_path = os.path.join(self.work_dir, "cas", f"{ca_fp[:24]}.key")
        if not os.path.exists(cert_path):
            self._atomic_write_file(cert_path, ca_cert_pem.encode("utf-8"), 0o644)
        if not os.path.exists(key_path):
            self._atomic_write_file(key_path, ca_key_pem.encode("utf-8"), 0o600)
        self._ca_files[ca_fp] = (cert_path, key_path)
        return cert_path, key_path

    def prune_unused_cas(self, active_ca_fps: set[str]) -> int:
        to_unlink: list[str] = []
        removed = 0
        with self._lock:
            for active_fp in active_ca_fps:
                self._pending_prune.discard(active_fp)
            for key in list(self._contexts.keys()):
                if key[0] not in active_ca_fps:
                    self._contexts.pop(key, None)
            for fp in list(self._ca_files.keys()):
                if fp in active_ca_fps:
                    continue
                if self._active_mints.get(fp, 0) > 0:
                    self._pending_prune.add(fp)
                    continue
                cert_path, key_path = self._ca_files.pop(fp)
                to_unlink.extend((cert_path, key_path))
                removed += 1
        for path in to_unlink:
            try:
                os.unlink(path)
            except OSError:
                pass
        return removed

    def get_context(self, ca_fp: str, ca_cert_pem: str, ca_key_pem: str, host: str) -> ssl.SSLContext:
        host_lc = host.rstrip(".").lower()
        is_ip = False
        try:
            ipaddress.ip_address(host_lc)
            is_ip = True
        except ValueError:
            if not is_valid_sni_host(host_lc):
                raise ValueError(f"invalid TLS hostname: {host!r}")
        cache_key = (ca_fp, host_lc)
        now = time.monotonic()
        with self._lock:
            entry = self._contexts.get(cache_key)
            if entry is not None:
                ctx, expires_mono = entry
                if now < expires_mono:
                    self._contexts.move_to_end(cache_key)
                    return ctx
                self._contexts.pop(cache_key, None)
            holder = self._inflight.get(cache_key)
            if holder is None:
                holder = [threading.Lock(), 0]
                self._inflight[cache_key] = holder
            holder[1] += 1  # type: ignore[operator]

        key_lock = holder[0]  # type: ignore[assignment]
        try:
            with key_lock:
                now = time.monotonic()
                with self._lock:
                    entry = self._contexts.get(cache_key)
                    if entry is not None:
                        ctx, expires_mono = entry
                        if now < expires_mono:
                            self._contexts.move_to_end(cache_key)
                            return ctx
                        self._contexts.pop(cache_key, None)
                    ca_cert_path, ca_key_path = self._ensure_ca_files_locked(ca_fp, ca_cert_pem, ca_key_pem)
                    self._pending_prune.discard(ca_fp)
                    self._active_mints[ca_fp] = self._active_mints.get(ca_fp, 0) + 1

                tag = hashlib.sha256(f"{ca_fp}:{host_lc}".encode("utf-8")).hexdigest()[:24]
                uniq = f"{tag}.{uuid.uuid4().hex[:8]}"
                leaf_key = os.path.join(self.work_dir, "leaves", f"{uniq}.key")
                leaf_crt = os.path.join(self.work_dir, "leaves", f"{uniq}.crt")
                leaf_ext = os.path.join(self.work_dir, "leaves", f"{uniq}.ext")

                ctx: ssl.SSLContext | None = None
                try:
                    subj = f"/CN={host_lc}" if len(host_lc) <= 64 else "/CN=sbx-leaf"
                    req = run_openssl(
                        "req",
                        "-new",
                        "-newkey",
                        "ec",
                        "-pkeyopt",
                        "ec_paramgen_curve:prime256v1",
                        "-nodes",
                        "-keyout",
                        leaf_key,
                        "-subj",
                        subj,
                    )
                    os.chmod(leaf_key, 0o600)
                    san = f"IP:{host_lc}" if is_ip else f"DNS:{host_lc}"
                    with open(leaf_ext, "w", encoding="utf-8") as f:
                        f.write(
                            f"subjectAltName={san}\n"
                            "basicConstraints=critical,CA:FALSE\n"
                            "keyUsage=digitalSignature,keyEncipherment\n"
                            "extendedKeyUsage=serverAuth\n"
                            "subjectKeyIdentifier=hash\n"
                            "authorityKeyIdentifier=keyid,issuer\n"
                        )
                    serial_hex = "0x" + format(int.from_bytes(os.urandom(15), "big") | 1, "x")
                    signed = run_openssl(
                        "x509",
                        "-req",
                        "-CA",
                        ca_cert_path,
                        "-CAkey",
                        ca_key_path,
                        "-set_serial",
                        serial_hex,
                        "-days",
                        "30",
                        "-extfile",
                        leaf_ext,
                        stdin=req,
                    )
                    with open(leaf_crt, "wb") as f:
                        f.write(signed)
                        f.write(b"\n")
                        f.write(ca_cert_pem.encode("utf-8"))
                    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                    ctx.set_alpn_protocols(["http/1.1"])
                    ctx.load_cert_chain(leaf_crt, leaf_key)
                finally:
                    for tmp_file in (leaf_crt, leaf_key, leaf_ext):
                        try:
                            os.unlink(tmp_file)
                        except OSError:
                            pass
                    stale_ca_files: tuple[str, str] | None = None
                    with self._lock:
                        rem = self._active_mints.get(ca_fp, 1) - 1
                        if rem <= 0:
                            self._active_mints.pop(ca_fp, None)
                        else:
                            self._active_mints[ca_fp] = rem
                        if ca_fp in self._pending_prune:
                            if rem <= 0:
                                self._pending_prune.discard(ca_fp)
                                stale_ca_files = self._ca_files.pop(ca_fp, None)
                        elif ctx is not None:
                            self._contexts[cache_key] = (ctx, time.monotonic() + self.ttl_seconds)
                            self._contexts.move_to_end(cache_key)
                            while len(self._contexts) > self.max_entries:
                                self._contexts.popitem(last=False)
                    if stale_ca_files is not None:
                        for path in stale_ca_files:
                            try:
                                os.unlink(path)
                            except OSError:
                                pass
                assert ctx is not None
                return ctx
        finally:
            with self._lock:
                holder[1] -= 1  # type: ignore[operator]
                if holder[1] == 0 and self._inflight.get(cache_key) is holder:
                    self._inflight.pop(cache_key, None)


# ---------------------------------------------------------------- SigV4 & AWS STS Credentials


def _hmac_bytes(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _enc(s: str) -> str:
    return urllib.parse.quote(s, safe="-_.~")


def canonical_query(raw: str) -> str:
    pairs = []
    for part in raw.split("&") if raw else []:
        if not part:
            continue
        k, _, v = part.partition("=")
        pairs.append((_enc(urllib.parse.unquote(k)), _enc(urllib.parse.unquote(v))))
    return "&".join(f"{k}={v}" for k, v in sorted(pairs))


def canonical_uri(raw_path: str, service: str) -> str:
    if service == "s3":
        return raw_path or "/"
    path = posixpath.normpath(raw_path) if raw_path else "/"
    if raw_path.endswith("/") and path != "/":
        path += "/"
    if path.startswith("//"):
        path = "/" + path.lstrip("/")
    return urllib.parse.quote(path, safe="/~")


def sign_sigv4(
    method: str,
    raw_path: str,
    raw_query: str,
    headers_lower: dict[str, str],
    signed: list[str],
    payload_hash: str,
    service: str,
    region: str,
    akid: str,
    secret: str,
) -> str:
    amz_date = headers_lower["x-amz-date"]
    date = amz_date[:8]
    canon_headers = "".join(f"{h}:{' '.join(headers_lower[h].strip().split())}\n" for h in signed)
    creq = "\n".join(
        [
            method,
            canonical_uri(raw_path, service),
            canonical_query(raw_query),
            canon_headers,
            ";".join(signed),
            payload_hash,
        ]
    )
    scope = f"{date}/{region}/{service}/aws4_request"
    sts = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(creq.encode("utf-8")).hexdigest()])
    k = _hmac_bytes(
        _hmac_bytes(_hmac_bytes(_hmac_bytes(("AWS4" + secret).encode("utf-8"), date), region), service),
        "aws4_request",
    )
    sig = hmac.new(k, sts.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"AWS4-HMAC-SHA256 Credential={akid}/{scope}, SignedHeaders={';'.join(signed)}, Signature={sig}"


def parse_assume_role(xml_text: str) -> tuple[str, str, str, dt.datetime]:
    root = ET.fromstring(xml_text)
    c = root.find(".//s:Credentials", STS_NS)
    if c is None:
        for el in root.iter():
            if el.tag.endswith("}Credentials") or el.tag == "Credentials":
                c = el
                break
    if c is None:
        raise RuntimeError(f"no credentials in STS response: {xml_text[:300]}")

    def get(tag: str) -> str:
        val = c.findtext(f"s:{tag}", namespaces=STS_NS)
        if val is not None:
            return val.strip()
        for child in c:
            if child.tag.endswith(f"}}{tag}") or child.tag == tag:
                return (child.text or "").strip()
        return ""

    ak, sk, tok, exp_raw = get("AccessKeyId"), get("SecretAccessKey"), get("SessionToken"), get("Expiration")
    if not ak or not sk:
        raise RuntimeError("STS response missing AccessKeyId/SecretAccessKey")
    exp = (
        dt.datetime.fromisoformat(exp_raw.replace("Z", "+00:00"))
        if exp_raw
        else dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=1)
    )
    return ak, sk, tok, exp


class SandboxAwsCredentials:
    """Per-(sessionId, roleArn) AWS credentials cache."""

    def __init__(
        self,
        *,
        sandbox: str,
        region: str,
        role_arn: str | None,
        static_keys: dict | None,
        identity_token_file: str,
        sts_endpoint: str | None = None,
    ) -> None:
        self.role_arn = role_arn.strip() if role_arn else None
        self.region = region or "us-east-1"
        self.session_name = re.sub(r"[^\w+=,.@-]", "-", f"sbx-{sandbox or 'edge'}")[:64]
        self.identity_token_file = identity_token_file
        self.sts_endpoint = sts_endpoint
        self.lock = asyncio.Lock()
        self._creds: tuple[str, str, str | None, dt.datetime | None] | None = None
        if not self.role_arn and isinstance(static_keys, dict) and static_keys.get("accessKeyId") and static_keys.get("secretAccessKey"):
            self._creds = (
                str(static_keys["accessKeyId"]),
                str(static_keys["secretAccessKey"]),
                str(static_keys.get("sessionToken") or "") or None,
                None,
            )

    async def get(self) -> tuple[str, str, str | None]:
        if self.role_arn:
            async with self.lock:
                cur = self._creds
                if (
                    cur is None
                    or cur[3] is None
                    or dt.datetime.now(dt.timezone.utc) > cur[3] - dt.timedelta(minutes=10)
                ):
                    self._creds = await asyncio.to_thread(self._assume_sync)
        cur = self._creds
        if cur is None or not cur[0] or not cur[1]:
            raise RuntimeError("no AWS credentials configured for this sandbox")
        return cur[0], cur[1], cur[2]

    def _assume_sync(self) -> tuple[str, str, str | None, dt.datetime]:
        assert self.role_arn is not None
        with open(self.identity_token_file, encoding="utf-8") as f:
            web_token = f.read().strip()
        sts_url = self.sts_endpoint or f"https://sts.{self.region}.amazonaws.com/"
        parsed = urllib.parse.urlsplit(sts_url)
        form = urllib.parse.urlencode(
            {
                "Action": "AssumeRoleWithWebIdentity",
                "Version": "2011-06-15",
                "RoleArn": self.role_arn,
                "RoleSessionName": self.session_name,
                "WebIdentityToken": web_token,
                "DurationSeconds": "3600",
            }
        ).encode("utf-8")
        conn: http.client.HTTPConnection
        if parsed.scheme == "http":
            conn = http.client.HTTPConnection(parsed.hostname or "", parsed.port or 80, timeout=10.0)
        else:
            conn = http.client.HTTPSConnection(parsed.hostname or "", parsed.port or 443, timeout=10.0)
        try:
            path = parsed.path or "/"
            if parsed.query:
                path = f"{path}?{parsed.query}"
            conn.request(
                "POST",
                path,
                body=form,
                headers={"Content-Type": "application/x-www-form-urlencoded", "Content-Length": str(len(form))},
            )
            resp = conn.getresponse()
            body = resp.read().decode("utf-8", errors="replace")
            if resp.status != 200:
                log("STS AssumeRoleWithWebIdentity failed", self.role_arn, resp.status, body[:400])
                raise RuntimeError(f"STS AssumeRoleWithWebIdentity HTTP {resp.status}")
        finally:
            conn.close()
        ak, sk, tok, exp = parse_assume_role(body)
        log("assumed", self.role_arn, "as", self.session_name, "until", exp.isoformat())
        return ak, sk, tok, exp


# ---------------------------------------------------------------- Multi-tenant Session Model


class EdgeConfig:
    def __init__(
        self,
        raw: dict,
        sandbox: str,
        identity_token_file: str,
        sts_endpoint: str | None,
    ) -> None:
        self.ca_cert_pem = str(raw.get("caCertPem") or raw.get("ca_cert_pem") or "").strip()
        self.ca_key_pem = str(raw.get("caKeyPem") or raw.get("ca_key_pem") or "").strip()
        if self.ca_cert_pem:
            self.ca_cert_pem += "\n"
        if self.ca_key_pem:
            self.ca_key_pem += "\n"
        self.ca_fp = pem_fingerprint(self.ca_cert_pem) if self.ca_cert_pem else ""

        raw_intercept = raw.get("intercept") or []
        self.intercept: list[str] = [
            str(d).strip().lower().lstrip(".") for d in raw_intercept if isinstance(d, str) and d.strip()
        ]

        aws_raw = raw.get("aws")
        self.placeholder_akid = ""
        self.aws_role_arn: str | None = None
        self.aws_creds: SandboxAwsCredentials | None = None
        self.aws_deny: list[str] = []
        if isinstance(aws_raw, dict):
            self.placeholder_akid = str(aws_raw.get("placeholderAkid") or "AKIASBXPLACEHOLDER00").strip()
            self.aws_role_arn = str(aws_raw.get("roleArn") or "").strip() or None
            deny_raw = aws_raw.get("deny") or []
            if isinstance(deny_raw, list):
                self.aws_deny = [
                    str(s).strip().lower() for s in deny_raw if isinstance(s, str) and s.strip()
                ]
            static_keys = aws_raw.get("staticKeys") if isinstance(aws_raw.get("staticKeys"), dict) else None
            if self.aws_role_arn or static_keys:
                self.aws_creds = SandboxAwsCredentials(
                    sandbox=sandbox,
                    region=str(aws_raw.get("region") or "us-east-1"),
                    role_arn=self.aws_role_arn,
                    static_keys=static_keys,
                    identity_token_file=identity_token_file,
                    sts_endpoint=sts_endpoint,
                )

        gh_raw = raw.get("github") if isinstance(raw.get("github"), dict) else {}
        self.github_domains: list[str] = [
            str(d).strip().lower().lstrip(".")
            for d in (gh_raw.get("domains") or [])
            if isinstance(d, str) and d.strip()
        ]
        self.github_people: dict[str, dict[str, str]] = {}
        people_raw = gh_raw.get("people") if isinstance(gh_raw.get("people"), dict) else {}
        for person, info in people_raw.items():
            if not (isinstance(person, str) and SAFE_PERSON_KEY_RE.match(person) and isinstance(info, dict) and info.get("token")):
                continue
            tok_s = str(info["token"])
            login_s = str(info.get("login") or "x-access-token")
            if _has_ctl_or_crlf(tok_s) or _has_ctl_or_crlf(login_s):
                raise ValueError(f"invalid control characters in GitHub credential for {person}")
            self.github_people[person] = {"token": tok_s, "login": login_s}

    def is_intercepted(self, host: str) -> bool:
        h = host.rstrip(".").lower()
        if h.endswith((".eks.amazonaws.com", ".eks.amazonaws.com.cn")):
            return False
        return any(h == d or h.endswith("." + d) for d in self.intercept)

    def on_github(self, host: str) -> bool:
        h = host.rstrip(".").lower()
        return any(h == d or h.endswith("." + d) for d in self.github_domains)

    def is_denied_aws(self, service: str | None, host: str) -> str | None:
        if not self.aws_deny:
            return None
        svc = (service or "").strip().lower()
        h = host.rstrip(".").lower()
        aws_host = _is_aws_host(h)
        for denied in self.aws_deny:
            if svc and (svc == denied or svc.startswith(f"{denied}-") or svc.startswith(f"{denied}.")):
                return denied
            if aws_host and (
                h.startswith(f"{denied}.")
                or h.startswith(f"{denied}-")
                or f".{denied}." in h
                or f".{denied}-" in h
            ):
                return denied
        return None

    def github_auth(self, auth: str) -> tuple[str | None, str | None]:
        scheme, _, value = auth.strip().partition(" ")
        if scheme.lower() == "basic":
            try:
                user, _, password = base64.b64decode(value).decode("utf-8").partition(":")
            except (ValueError, UnicodeDecodeError):
                return None, None
            m = PERSON_RE.fullmatch(password) or PERSON_RE.fullmatch(user)
            if not m:
                return None, None
            person = m.group(1)
            entry = self.github_people.get(person)
            if not entry or not entry.get("token"):
                return None, person
            login = entry.get("login") or "x-access-token"
            token = entry["token"]
            return "Basic " + base64.b64encode(f"{login}:{token}".encode("utf-8")).decode("ascii"), person
        if scheme.lower() in ("bearer", "token"):
            m = PERSON_RE.fullmatch(value.strip())
            if not m:
                return None, None
            person = m.group(1)
            entry = self.github_people.get(person)
            if not entry or not entry.get("token"):
                return None, person
            return f"{scheme} {entry['token']}", person
        return None, None


class ProxySession:
    def __init__(
        self,
        session_id: str,
        spec: dict,
        expires_at: float,
        identity_token_file: str,
        sts_endpoint: str | None,
        *,
        restored: bool = False,
    ) -> None:
        self.session_id = session_id
        self.pod_name = str(spec.get("podName") or spec.get("pod_name") or "").strip()
        self.pod_uid = str(spec.get("podUid") or spec.get("pod_uid") or "").strip()
        self.pod_ip = lib.normalize_ip(str(spec.get("podIp") or spec.get("pod_ip") or ""))
        self.sandbox = str(spec.get("sandbox") or self.pod_name or session_id).strip()
        self.expires_at = expires_at
        self.created_mono = 0.0 if restored else time.monotonic()
        self.raw_spec = json.loads(json.dumps(spec))
        self.raw_spec["sessionId"] = session_id
        self.raw_spec["podIp"] = self.pod_ip
        self.raw_spec["podName"] = self.pod_name
        self.raw_spec["expiresAt"] = expires_at

        edge_raw = spec.get("edge")
        self.edge: EdgeConfig | None = (
            EdgeConfig(edge_raw, self.sandbox, identity_token_file, sts_endpoint)
            if isinstance(edge_raw, dict)
            else None
        )

        self.egress_routes: dict[str, list[tuple[str, str]]] = {}
        egress_raw = spec.get("egress")
        if isinstance(egress_raw, dict):
            routes_raw = egress_raw.get("routes")
            if isinstance(routes_raw, dict):
                for dom, hdrs in routes_raw.items():
                    if not isinstance(dom, str) or not dom.strip() or not isinstance(hdrs, list):
                        continue
                    pairs: list[tuple[str, str]] = []
                    for item in hdrs:
                        if isinstance(item, (list, tuple)) and len(item) == 2:
                            hk, hv = str(item[0]), str(item[1])
                            if not lib.HEADER_NAME_RE.match(hk) or _has_ctl_or_crlf(hv):
                                raise ValueError(f"invalid egress header for {dom}")
                            pairs.append((hk, hv))
                    self.egress_routes[dom.strip().lower().rstrip(".")] = pairs

    def is_expired(self, now: float | None = None) -> bool:
        return (time.time() if now is None else now) >= self.expires_at


def aws_error_bytes(code: str, message: str) -> bytes:
    return (
        f"<ErrorResponse><Error><Type>Sender</Type><Code>{code}</Code>"
        f"<Message>{xml_escape(message)}</Message></Error><RequestId>sbx-edge</RequestId></ErrorResponse>"
    ).encode("utf-8")


# ---------------------------------------------------------------- NodeProxy Core


class NodeProxy:
    def __init__(self, cfg: dict) -> None:
        self.boot_id = uuid.uuid4().hex[:16]
        self.hmac_key = lib.load_secret_key(cfg, "hmac_key", "hmac_key_file")
        if not self.hmac_key:
            raise SystemExit("node-proxy: hmac_key or hmac_key_file is required")
        self.agent_hmac_key = lib.load_secret_key(cfg, "agent_hmac_key", "agent_hmac_key_file")
        if not self.agent_hmac_key:
            raise SystemExit("node-proxy: agent_hmac_key or agent_hmac_key_file is required")

        self.state_file = str(cfg.get("state_file") or "").strip() or None
        self.identity_token_file = str(
            cfg.get("identity_token_file")
            or os.environ.get("SBX_IDENTITY_TOKEN_FILE")
            or "/var/run/sbx-identity/token"
        )
        self.sts_endpoint = str(cfg.get("sts_endpoint") or "").strip() or None
        self.allow_loopback_target = bool(cfg.get("allow_loopback_target", False))
        self.require_pod_uid = bool(cfg.get("require_pod_uid", lib.is_k8s_pod_watch_enabled(cfg)))
        self.gateway_target_port = int(cfg.get("gateway_target_port") or 19222)
        self.gateway_target_tls = bool(cfg.get("gateway_target_tls", True))
        self.upstream_overrides: dict[str, dict] = {
            k.lower(): v for k, v in (cfg.get("upstream_overrides") or {}).items() if isinstance(v, dict)
        }

        ca_dir = str(cfg.get("ca_dir") or "").strip() or tempfile.mkdtemp(prefix="sbx-node-proxy-ca-")
        egress_cert_in = lib.load_text(cfg, "egress_ca_cert", "egress_ca_cert_file")
        egress_key_in = lib.load_text(cfg, "egress_ca_key", "egress_ca_key_file")
        self.egress_ca_cert_pem, self.egress_ca_key_pem = ensure_egress_ca(ca_dir, egress_cert_in, egress_key_in)
        self.egress_ca_fp = pem_fingerprint(self.egress_ca_cert_pem)

        self.certs = CertManager(ca_dir)
        self.upstream_ssl = ssl.create_default_context()
        self.upstream_ssl.minimum_version = ssl.TLSVersion.TLSv1_2
        self.upstream_ssl.set_alpn_protocols(["http/1.1"])
        self.gateway_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.gateway_ssl.minimum_version = ssl.TLSVersion.TLSv1_2
        self.gateway_ssl.check_hostname = False
        self.gateway_ssl.verify_mode = ssl.CERT_NONE
        self.gateway_ssl.set_alpn_protocols(["http/1.1"])

        self._state_lock = threading.RLock()
        self._checkpoint_lock = threading.Lock()
        self.sessions_by_id: dict[str, ProxySession] = {}
        self.sessions_by_ip: dict[str, ProxySession] = {}

    # ---- Session CRUD & Checkpoint ----

    def _build_session(
        self,
        session_id: str,
        spec: dict,
        explicit_expires_at: float | None = None,
        *,
        restored: bool = False,
    ) -> ProxySession:
        pod_ip = lib.normalize_ip(str(spec.get("podIp") or spec.get("pod_ip") or ""))
        if not pod_ip:
            raise ValueError("podIp is required")
        pod_uid = str(spec.get("podUid") or spec.get("pod_uid") or "").strip()
        if self.require_pod_uid and not pod_uid:
            raise ValueError("podUid is required")
        if explicit_expires_at is not None:
            expires_at = float(explicit_expires_at)
        else:
            raw_ttl = spec.get("ttlSeconds") if spec.get("ttlSeconds") is not None else spec.get("ttl_seconds")
            ttl = DEFAULT_TTL_SECONDS if raw_ttl is None else int(raw_ttl)
            ttl = max(1, min(ttl, MAX_TTL_SECONDS))
            expires_at = time.time() + ttl
        return ProxySession(session_id, spec, expires_at, self.identity_token_file, self.sts_endpoint, restored=restored)

    def _active_ca_fps_locked(self) -> set[str]:
        active = {self.egress_ca_fp}
        for s in self.sessions_by_id.values():
            if s.edge is not None and s.edge.ca_fp:
                active.add(s.edge.ca_fp)
        return active

    def _snapshot_checkpoint_locked(self) -> dict | None:
        if not self.state_file:
            return None
        return {
            "version": 1,
            "savedAt": time.time(),
            "sessions": [json.loads(json.dumps(s.raw_spec)) for s in self.sessions_by_id.values() if not s.is_expired()],
        }

    def _write_checkpoint_locked(self, payload: dict | None) -> None:
        # Caller must hold _checkpoint_lock and must NOT hold _state_lock.
        if not self.state_file or payload is None:
            return
        try:
            lib.write_checkpoint_atomic(self.state_file, self.hmac_key, payload)
        except Exception as e:
            log("checkpoint save failed:", e)

    def save_checkpoint(self) -> None:
        with self._checkpoint_lock:
            with self._state_lock:
                payload = self._snapshot_checkpoint_locked()
            self._write_checkpoint_locked(payload)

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
        now = time.time()
        restored = 0
        with self._state_lock:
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
                self.sessions_by_id[sid] = sess
                self.sessions_by_ip[sess.pod_ip] = sess
                restored += 1
        if restored:
            log(f"restored {restored} active sessions from encrypted checkpoint")
        return restored

    def upsert_session(self, session_id: str, spec: dict, *, checkpoint: bool = True) -> int:
        sess = self._build_session(session_id, spec)
        lock_ctx = self._checkpoint_lock if checkpoint else nullcontext()
        replaced = False
        active_fps: set[str] | None = None
        with lock_ctx:
            with self._state_lock:
                old_same_id = self.sessions_by_id.get(session_id)
                if old_same_id is not None:
                    replaced = True
                    if self.sessions_by_ip.get(old_same_id.pod_ip) is old_same_id:
                        self.sessions_by_ip.pop(old_same_id.pod_ip, None)
                old_same_ip = self.sessions_by_ip.get(sess.pod_ip)
                if old_same_ip is not None and old_same_ip.session_id != session_id:
                    replaced = True
                    self.sessions_by_id.pop(old_same_ip.session_id, None)
                self.sessions_by_id[session_id] = sess
                self.sessions_by_ip[sess.pod_ip] = sess
                count = len(self.sessions_by_id)
                active_fps = self._active_ca_fps_locked() if replaced else None
                payload = self._snapshot_checkpoint_locked() if checkpoint else None
            if checkpoint:
                self._write_checkpoint_locked(payload)
        if active_fps is not None:
            self.certs.prune_unused_cas(active_fps)
        return count

    def patch_person(self, session_id: str, person: str, token: str | None, login: str | None, *, checkpoint: bool = True) -> bool:
        if not SAFE_PERSON_KEY_RE.match(person):
            raise ValueError("invalid person name")
        if token is not None and _has_ctl_or_crlf(token):
            raise ValueError("invalid token")
        if login is not None and _has_ctl_or_crlf(login):
            raise ValueError("invalid login")
        lock_ctx = self._checkpoint_lock if checkpoint else nullcontext()
        with lock_ctx:
            with self._state_lock:
                sess = self.sessions_by_id.get(session_id)
                if sess is None or sess.is_expired():
                    return False
                if sess.edge is None:
                    return False
                if token:
                    entry = {"token": token, "login": login or "x-access-token"}
                    sess.edge.github_people[person] = entry
                    edge_raw = sess.raw_spec.setdefault("edge", {})
                    gh_raw = edge_raw.setdefault("github", {})
                    gh_raw.setdefault("people", {})[person] = entry
                else:
                    sess.edge.github_people.pop(person, None)
                    edge_raw = sess.raw_spec.get("edge")
                    if isinstance(edge_raw, dict) and isinstance(edge_raw.get("github"), dict):
                        people = edge_raw["github"].get("people")
                        if isinstance(people, dict):
                            people.pop(person, None)
                payload = self._snapshot_checkpoint_locked() if checkpoint else None
            if checkpoint:
                self._write_checkpoint_locked(payload)
        return True

    def bulk_sessions(self, specs: list[dict], replace: bool = False, *, checkpoint: bool = True) -> tuple[int, int]:
        built: list[ProxySession] = []
        for item in specs:
            if not isinstance(item, dict):
                raise ValueError("each session must be an object")
            sid = str(item.get("sessionId") or "").strip()
            if not sid:
                raise ValueError("sessionId is required in bulk payload")
            built.append(self._build_session(sid, item))
        lock_ctx = self._checkpoint_lock if checkpoint else nullcontext()
        pruned = False
        active_fps: set[str] | None = None
        with lock_ctx:
            with self._state_lock:
                if replace:
                    new_ids = {s.session_id for s in built}
                    for sid, old in list(self.sessions_by_id.items()):
                        if sid not in new_ids:
                            pruned = True
                            self.sessions_by_id.pop(sid, None)
                            if self.sessions_by_ip.get(old.pod_ip) is old:
                                self.sessions_by_ip.pop(old.pod_ip, None)
                for sess in built:
                    old_same_id = self.sessions_by_id.get(sess.session_id)
                    if old_same_id is not None:
                        pruned = True
                        if self.sessions_by_ip.get(old_same_id.pod_ip) is old_same_id:
                            self.sessions_by_ip.pop(old_same_id.pod_ip, None)
                    old_same_ip = self.sessions_by_ip.get(sess.pod_ip)
                    if old_same_ip is not None and old_same_ip.session_id != sess.session_id:
                        pruned = True
                        self.sessions_by_id.pop(old_same_ip.session_id, None)
                    self.sessions_by_id[sess.session_id] = sess
                    self.sessions_by_ip[sess.pod_ip] = sess
                total = len(self.sessions_by_id)
                active_fps = self._active_ca_fps_locked() if pruned else None
                payload = self._snapshot_checkpoint_locked() if checkpoint else None
            if checkpoint:
                self._write_checkpoint_locked(payload)
        if active_fps is not None:
            self.certs.prune_unused_cas(active_fps)
        return len(built), total

    def delete_session(self, session_id: str, *, checkpoint: bool = True) -> bool:
        lock_ctx = self._checkpoint_lock if checkpoint else nullcontext()
        active_fps: set[str] | None = None
        removed: ProxySession | None = None
        with lock_ctx:
            with self._state_lock:
                removed = self.sessions_by_id.pop(session_id, None)
                if removed is not None:
                    if self.sessions_by_ip.get(removed.pod_ip) is removed:
                        self.sessions_by_ip.pop(removed.pod_ip, None)
                    active_fps = self._active_ca_fps_locked()
                payload = (self._snapshot_checkpoint_locked() if removed is not None and checkpoint else None)
            if removed is not None and checkpoint:
                self._write_checkpoint_locked(payload)
        if active_fps is not None:
            self.certs.prune_unused_cas(active_fps)
        return removed is not None

    def lookup_by_ip(self, peer_ip: str) -> ProxySession | None:
        norm = lib.normalize_ip(peer_ip)
        now = time.time()
        with self._state_lock:
            sess = self.sessions_by_ip.get(norm)
            if sess is None or sess.is_expired(now):
                return None
            return sess

    def is_session_still_active(self, sess: ProxySession) -> bool:
        now = time.time()
        with self._state_lock:
            cur = self.sessions_by_id.get(sess.session_id)
            return cur is sess and not sess.is_expired(now)

    def reap_expired(self) -> int:
        now = time.time()
        reaped = 0
        payload: dict | None = None
        active_fps: set[str] | None = None
        with self._checkpoint_lock:
            with self._state_lock:
                for sid, sess in list(self.sessions_by_id.items()):
                    if sess.is_expired(now):
                        self.sessions_by_id.pop(sid, None)
                        if self.sessions_by_ip.get(sess.pod_ip) is sess:
                            self.sessions_by_ip.pop(sess.pod_ip, None)
                        reaped += 1
                if reaped:
                    active_fps = self._active_ca_fps_locked()
                    payload = self._snapshot_checkpoint_locked()
            if reaped:
                self._write_checkpoint_locked(payload)
                log(f"reaped {reaped} expired sessions")
        if active_fps is not None:
            self.certs.prune_unused_cas(active_fps)
        return reaped

    def evict_for_pod_event(self, event_type: str, pod_name: str, pod_uid: str, pod_ip: str, phase: str) -> int:
        norm_ip = lib.normalize_ip(pod_ip)
        evicted = 0
        payload: dict | None = None
        active_fps: set[str] | None = None
        with self._checkpoint_lock:
            with self._state_lock:
                for sid, sess in list(self.sessions_by_id.items()):
                    if lib.should_evict_session_for_pod_event(
                        sess.pod_name, sess.pod_uid, sess.pod_ip, event_type, pod_name, pod_uid, norm_ip, phase
                    ):
                        self.sessions_by_id.pop(sid, None)
                        if self.sessions_by_ip.get(sess.pod_ip) is sess:
                            self.sessions_by_ip.pop(sess.pod_ip, None)
                        evicted += 1
                        log("pod-watch evicted session:", sid, f"event={event_type}", f"phase={phase}")
                if evicted:
                    active_fps = self._active_ca_fps_locked()
                    payload = self._snapshot_checkpoint_locked()
            if evicted:
                self._write_checkpoint_locked(payload)
        if active_fps is not None:
            self.certs.prune_unused_cas(active_fps)
        return evicted

    def reconcile_live_pods(
        self,
        live_pods: list[tuple[str, str, str]],
        listed_before_mono: float | None = None,
    ) -> int:
        live_uids = {uid for _, uid, _ in live_pods if uid}
        live_names = {name for name, _, _ in live_pods if name}
        live_ips = {lib.normalize_ip(ip) for _, _, ip in live_pods if ip}
        evicted = 0
        payload: dict | None = None
        active_fps: set[str] | None = None
        with self._checkpoint_lock:
            with self._state_lock:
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
                        evicted += 1
                        log("pod-watch reconciled missing pod:", sid, sess.pod_name)
                if evicted:
                    active_fps = self._active_ca_fps_locked()
                    payload = self._snapshot_checkpoint_locked()
            if evicted:
                self._write_checkpoint_locked(payload)
        if active_fps is not None:
            self.certs.prune_unused_cas(active_fps)
        return evicted

    def active_count(self) -> int:
        now = time.time()
        with self._state_lock:
            return sum(1 for s in self.sessions_by_id.values() if not s.is_expired(now))

    # ---- Upstream Connector (supports test overrides, real TLS by default) ----

    async def _open_upstream(self, host: str) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        override = self.upstream_overrides.get(host.lower())
        if override is not None:
            target_host = str(override.get("host") or "127.0.0.1")
            target_port = int(override.get("port") or 443)
            use_tls = bool(override.get("tls", False))
            if use_tls:
                cafile = override.get("cafile")
                ctx = ssl.create_default_context(cafile=cafile) if cafile else ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                if not cafile:
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                ctx.set_alpn_protocols(["http/1.1"])
                return await asyncio.wait_for(
                    asyncio.open_connection(target_host, target_port, ssl=ctx, server_hostname=host, limit=HEAD_LIMIT),
                    timeout=15.0,
                )
            return await asyncio.wait_for(
                asyncio.open_connection(target_host, target_port, limit=HEAD_LIMIT),
                timeout=15.0,
            )
        return await asyncio.wait_for(
            asyncio.open_connection(host, 443, ssl=self.upstream_ssl, server_hostname=host, limit=HEAD_LIMIT),
            timeout=30.0,
        )

    async def _upgrade_accepted_tls(
        self,
        sock: socket.socket,
        leaf_ctx: ssl.SSLContext,
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter] | None:
        loop = asyncio.get_running_loop()
        reader = asyncio.StreamReader(limit=HEAD_LIMIT)
        proto = asyncio.StreamReaderProtocol(reader)
        try:
            transport, _ = await asyncio.wait_for(
                loop.connect_accepted_socket(lambda: proto, sock, ssl=leaf_ctx, ssl_handshake_timeout=10.0),
                timeout=12.0,
            )
        except Exception:
            try:
                sock.close()
            except OSError:
                pass
            return None
        return reader, asyncio.StreamWriter(transport, proto, reader, loop)

    # ---- Port 1 (:8443) — Edge TLS Proxy ----

    async def handle_edge_socket(self, sock: socket.socket, peer: tuple) -> None:
        writer: asyncio.StreamWriter | None = None
        try:
            peer_ip = lib.normalize_ip(peer[0] if peer else "")
            session = self.lookup_by_ip(peer_ip)
            # Fail-closed BEFORE peeking / TLS handshake
            if (
                session is None
                or session.edge is None
                or not session.edge.intercept
                or not session.edge.ca_cert_pem
                or not session.edge.ca_key_pem
            ):
                sock.close()
                return

            edge = session.edge
            loop = asyncio.get_running_loop()
            sni_host = await peek_tls_sni_async(loop, sock, timeout=10.0)
            if not sni_host or not is_valid_sni_host(sni_host) or not edge.is_intercepted(sni_host):
                sock.close()
                return

            try:
                leaf_ctx = await asyncio.to_thread(
                    self.certs.get_context,
                    edge.ca_fp,
                    edge.ca_cert_pem,
                    edge.ca_key_pem,
                    sni_host,
                )
            except Exception as e:
                log("edge cert mint failed:", sni_host, e)
                sock.close()
                return

            upgraded = await self._upgrade_accepted_tls(sock, leaf_ctx)
            if upgraded is None:
                return
            reader, writer = upgraded

            while True:
                head = await lib.read_async_http_head(reader)
                if not head:
                    break
                if not self.is_session_still_active(session):
                    await lib.send_simple_response(writer, 403, "Forbidden", b"sbx edge: session evicted\n", close=True)
                    break

                try:
                    first, headers = lib.parse_http_head(head)
                    method, raw_target, _ = lib.validate_http_request(first, headers, allow_connect=False)
                except ValueError as e:
                    await lib.send_simple_response(writer, 400, "Bad Request", f"malformed request: {e}\n".encode("utf-8"), close=True)
                    break

                if not (raw_target.startswith("/") or (method == "OPTIONS" and raw_target == "*")):
                    await lib.send_simple_response(writer, 400, "Bad Request", b"absolute request-target not permitted\n", close=True)
                    break

                host, bad_port = _parse_https_host_header(lib.get_header(headers, "Host"))
                if bad_port:
                    await lib.send_simple_response(
                        writer, 400, "Bad Request", b"sbx edge: invalid Host port\n", close=True
                    )
                    break
                if not host or host != sni_host or not edge.is_intercepted(host):
                    await lib.send_simple_response(
                        writer,
                        421,
                        "Misdirected Request",
                        f"sbx edge: host {host!r} does not match SNI {sni_host!r} or allowlist\n".encode("utf-8"),
                        close=True,
                    )
                    break

                raw_path, _, raw_query = raw_target.partition("?")
                auth = lib.get_header(headers, "Authorization") or ""
                m = AUTH_RE.search(auth)
                sigv4_service = m.group(4) if m is not None else None
                denied_svc = edge.is_denied_aws(sigv4_service, host)
                if denied_svc is not None:
                    await lib.send_simple_response(
                        writer,
                        403,
                        "Forbidden",
                        aws_error_bytes("SbxEdgeServiceOff", f"AWS service {denied_svc} is disabled in this sandbox"),
                        content_type="text/xml",
                        close=True,
                    )
                    break

                presigned = PRESIGNED_RE.search(raw_query)
                if (
                    not edge.on_github(host)
                    and edge.placeholder_akid
                    and presigned
                    and hmac.compare_digest(presigned.group(1), edge.placeholder_akid)
                ):
                    await lib.send_simple_response(
                        writer,
                        501,
                        "Not Implemented",
                        b"sbx edge: presigned URLs made inside the sandbox are not supported yet\n",
                        close=True,
                    )
                    break

                drop_hdrs = HOP_BY_HOP | lib._connection_nominated_headers(headers)
                out_headers: list[tuple[str, str]] = [("Host", host)] + [
                    (k, v) for k, v in headers if k.lower() not in drop_hdrs and k.lower() != "host"
                ]
                is_chunked = any(v.strip().lower() == "chunked" for v in lib.get_headers(headers, "Transfer-Encoding"))
                cl_raw = lib.get_header(headers, "Content-Length")
                buffered_body: bytes | None = None

                if edge.on_github(host):
                    if auth:
                        swapped, person = edge.github_auth(auth)
                        if person and not swapped:
                            await lib.send_simple_response(
                                writer,
                                401,
                                "Unauthorized",
                                (
                                    f"sbx edge: no GitHub token for {person} here; "
                                    "they connect with `sbx up` from their machine, signed in to gh\n"
                                ).encode("utf-8"),
                                close=True,
                            )
                            break
                        if swapped:
                            out_headers = [(k, v) for k, v in out_headers if k.lower() != "authorization"]
                            out_headers.append(("Authorization", swapped))
                elif m is not None:
                    req_akid = m.group(1)
                    if edge.placeholder_akid and hmac.compare_digest(req_akid, edge.placeholder_akid):
                        if not _is_aws_host(host):
                            await lib.send_simple_response(
                                writer,
                                403,
                                "Forbidden",
                                aws_error_bytes("SbxEdgeForbiddenHost", "AWS SigV4 signing requires an AWS endpoint host"),
                                content_type="text/xml",
                                close=True,
                            )
                            break
                        if edge.aws_creds is None:
                            await lib.send_simple_response(
                                writer,
                                503,
                                "Service Unavailable",
                                aws_error_bytes("SbxEdgeCredentialsUnavailable", "no AWS credentials configured"),
                                content_type="text/xml",
                                close=True,
                            )
                            break
                        _, _, region, service, signed_hdrs, _ = m.groups()
                        if not AWS_REGION_RE.match(region) or not AWS_SERVICE_RE.match(service):
                            await lib.send_simple_response(
                                writer,
                                400,
                                "Bad Request",
                                aws_error_bytes("InvalidParameterValue", "invalid AWS region or service in SigV4 scope"),
                                content_type="text/xml",
                                close=True,
                            )
                            break
                        payload_hash = lib.get_header(headers, "x-amz-content-sha256")
                        if payload_hash and payload_hash.startswith("STREAMING-AWS4-HMAC-SHA256"):
                            await lib.send_simple_response(
                                writer,
                                501,
                                "Not Implemented",
                                b"sbx edge: signed streaming uploads are not supported\n",
                                close=True,
                            )
                            break
                        if payload_hash and not PAYLOAD_HASH_RE.match(payload_hash.strip()):
                            await lib.send_simple_response(
                                writer,
                                400,
                                "Bad Request",
                                aws_error_bytes("InvalidParameterValue", "invalid x-amz-content-sha256 header"),
                                content_type="text/xml",
                                close=True,
                            )
                            break
                        try:
                            akid, secret, tok = await edge.aws_creds.get()
                        except Exception as e:
                            log("edge aws creds error:", session.session_id, e)
                            await lib.send_simple_response(
                                writer,
                                503,
                                "Service Unavailable",
                                aws_error_bytes("SbxEdgeCredentialsUnavailable", "sbx edge could not obtain AWS credentials"),
                                content_type="text/xml",
                                close=True,
                            )
                            break
                        if not payload_hash:
                            try:
                                buffered_body = await lib.read_async_body_bytes(reader, headers, MAX_SIGV4_BUFFER)
                            except lib.PayloadTooLargeError:
                                await lib.send_simple_response(writer, 413, "Payload Too Large", b"payload too large\n", close=True)
                                break
                            payload_hash = hashlib.sha256(buffered_body).hexdigest()
                            out_headers = [(k, v) for k, v in out_headers if k.lower() != "content-length"]
                            out_headers.append(("Content-Length", str(len(buffered_body))))
                        else:
                            payload_hash = payload_hash.strip()
                        out_headers = [
                            (k, v)
                            for k, v in out_headers
                            if k.lower() not in ("authorization", "x-amz-security-token", "x-amz-date")
                        ]
                        out_headers.append(("X-Amz-Date", dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")))
                        if tok:
                            out_headers.append(("X-Amz-Security-Token", tok))
                        lower_map: dict[str, str] = {}
                        for k, v in out_headers:
                            kl = k.lower()
                            norm_v = " ".join(v.strip().split())
                            lower_map[kl] = f"{lower_map[kl]},{norm_v}" if kl in lower_map else norm_v
                        lower_map["host"] = host
                        signed = {h.strip().lower() for h in signed_hdrs.split(";") if h.strip()} - drop_hdrs
                        signed |= {"host", "x-amz-date"}
                        if tok:
                            signed.add("x-amz-security-token")
                        signed_list = sorted(h for h in signed if h in lower_map)
                        auth_val = sign_sigv4(
                            method,
                            raw_path,
                            raw_query,
                            lower_map,
                            signed_list,
                            payload_hash,
                            service,
                            region,
                            akid,
                            secret,
                        )
                        out_headers.append(("Authorization", auth_val))
                    elif req_akid.startswith("AKIASBX"):
                        await lib.send_simple_response(
                            writer,
                            403,
                            "Forbidden",
                            aws_error_bytes("InvalidClientTokenId", "placeholder access key id does not match this sandbox session"),
                            content_type="text/xml",
                            close=True,
                        )
                        break

                if buffered_body is None and is_chunked:
                    out_headers.append(("Transfer-Encoding", "chunked"))
                out_headers.append(("Connection", "close"))

                up_reader: asyncio.StreamReader | None = None
                up_writer: asyncio.StreamWriter | None = None
                headers_sent = False
                try:
                    up_reader, up_writer = await self._open_upstream(host)
                    req_head = "\r\n".join(
                        [f"{method} {raw_target} HTTP/1.1", *(f"{k}: {v}" for k, v in out_headers), "", ""]
                    ).encode("latin-1")
                    up_writer.write(req_head)
                    if buffered_body is not None:
                        if buffered_body:
                            up_writer.write(buffered_body)
                        await up_writer.drain()
                    else:
                        await up_writer.drain()
                        if is_chunked:
                            await lib.copy_async_chunked(reader, up_writer, timeout=300.0)
                        elif cl_raw:
                            await lib.copy_async_exactly(reader, up_writer, int(cl_raw), timeout=300.0)
                    keep, headers_sent = await lib.forward_http_response(
                        method, up_reader, writer, head_timeout=300.0, body_timeout=300.0
                    )
                    if not keep or (lib.get_header(headers, "Connection") or "").lower() == "close":
                        break
                except Exception as e:
                    log("edge upstream error:", host, raw_path[:80], e)
                    if not headers_sent:
                        await lib.send_simple_response(
                            writer, 502, "Bad Gateway", f"sbx edge: upstream error: {e}\n".encode("utf-8"), close=True
                        )
                    break
                finally:
                    lib.close_async_writer(up_writer)
        except (ConnectionError, ssl.SSLError, TimeoutError, OSError):
            pass
        except Exception as e:
            log("edge conn error:", e)
        finally:
            if writer is not None:
                lib.close_async_writer(writer)
            else:
                try:
                    sock.close()
                except OSError:
                    pass

    # ---- Port 2 (:8444) — Egress MITM Listener ----

    async def handle_egress_socket(self, sock: socket.socket, peer: tuple) -> None:
        writer: asyncio.StreamWriter | None = None
        try:
            peer_ip = lib.normalize_ip(peer[0] if peer else "")
            session = self.lookup_by_ip(peer_ip)
            # Fail-closed BEFORE peeking / TLS handshake
            if session is None or not session.egress_routes:
                sock.close()
                return

            loop = asyncio.get_running_loop()
            sni_host = await peek_tls_sni_async(loop, sock, timeout=10.0)
            if not sni_host or not is_valid_sni_host(sni_host) or sni_host not in session.egress_routes:
                sock.close()
                return

            try:
                leaf_ctx = await asyncio.to_thread(
                    self.certs.get_context,
                    self.egress_ca_fp,
                    self.egress_ca_cert_pem,
                    self.egress_ca_key_pem,
                    sni_host,
                )
            except Exception as e:
                log("egress cert mint failed:", sni_host, e)
                sock.close()
                return

            upgraded = await self._upgrade_accepted_tls(sock, leaf_ctx)
            if upgraded is None:
                return
            reader, writer = upgraded

            while True:
                head = await lib.read_async_http_head(reader)
                if not head:
                    break
                if not self.is_session_still_active(session):
                    await lib.send_simple_response(writer, 403, "Forbidden", b"sbx egress: session evicted\n", close=True)
                    break

                try:
                    first, headers = lib.parse_http_head(head)
                    method, raw_target, _ = lib.validate_http_request(first, headers, allow_connect=False)
                except ValueError as e:
                    await lib.send_simple_response(writer, 400, "Bad Request", f"malformed request: {e}\n".encode("utf-8"), close=True)
                    break

                if not (raw_target.startswith("/") or (method == "OPTIONS" and raw_target == "*")):
                    await lib.send_simple_response(writer, 400, "Bad Request", b"absolute request-target not permitted\n", close=True)
                    break

                host, bad_port = _parse_https_host_header(lib.get_header(headers, "Host"))
                if bad_port:
                    await lib.send_simple_response(
                        writer, 400, "Bad Request", b"sbx egress: invalid Host port\n", close=True
                    )
                    break
                injected = session.egress_routes.get(host) if host else None
                if injected is None or host != sni_host:
                    await lib.send_simple_response(
                        writer,
                        421,
                        "Misdirected Request",
                        b"sbx egress: host not in session routes or mismatches SNI\n",
                        close=True,
                    )
                    break

                inject_names = {k.lower() for k, _ in injected}
                drop_hdrs = HOP_BY_HOP | lib._connection_nominated_headers(headers)
                is_chunked = any(v.strip().lower() == "chunked" for v in lib.get_headers(headers, "Transfer-Encoding"))
                cl_raw = lib.get_header(headers, "Content-Length")
                out_headers = [("Host", host)] + [
                    (k, v)
                    for k, v in headers
                    if k.lower() not in inject_names and k.lower() not in drop_hdrs and k.lower() != "host"
                ]
                for k, v in injected:
                    out_headers.append((k, v))
                if is_chunked:
                    out_headers.append(("Transfer-Encoding", "chunked"))
                out_headers.append(("Connection", "close"))

                up_reader: asyncio.StreamReader | None = None
                up_writer: asyncio.StreamWriter | None = None
                headers_sent = False
                try:
                    up_reader, up_writer = await self._open_upstream(host)
                    req_head = "\r\n".join(
                        [f"{method} {raw_target} HTTP/1.1", *(f"{k}: {v}" for k, v in out_headers), "", ""]
                    ).encode("latin-1")
                    up_writer.write(req_head)
                    await up_writer.drain()
                    if is_chunked:
                        await lib.copy_async_chunked(reader, up_writer, timeout=300.0)
                    elif cl_raw:
                        await lib.copy_async_exactly(reader, up_writer, int(cl_raw), timeout=300.0)
                    keep, headers_sent = await lib.forward_http_response(
                        method, up_reader, writer, head_timeout=300.0, body_timeout=300.0
                    )
                    if not keep or (lib.get_header(headers, "Connection") or "").lower() == "close":
                        break
                except Exception as e:
                    log("egress upstream error:", host, e)
                    if not headers_sent:
                        await lib.send_simple_response(
                            writer, 502, "Bad Gateway", f"sbx egress: upstream error: {e}\n".encode("utf-8"), close=True
                        )
                    break
                finally:
                    lib.close_async_writer(up_writer)
        except (ConnectionError, ssl.SSLError, TimeoutError, OSError):
            pass
        except Exception as e:
            log("egress conn error:", e)
        finally:
            if writer is not None:
                lib.close_async_writer(writer)
            else:
                try:
                    sock.close()
                except OSError:
                    pass

    # ---- Port 3 (:8445) — Admin HTTP API ----

    async def handle_admin(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                head = await lib.read_async_http_head(reader)
                if not head:
                    break
                try:
                    first, headers = lib.parse_http_head(head)
                    method_raw, raw_target, _ = lib.validate_http_request(first, headers, allow_connect=False)
                except ValueError as e:
                    await lib.send_json_response(writer, 400, "Bad Request", {"error": str(e)}, close=True)
                    break
                method = method_raw.upper()
                parsed = urllib.parse.urlsplit(raw_target)
                path = parsed.path

                if method == "GET" and path in ("/livez", "/readyz"):
                    await lib.send_simple_response(writer, 200, "OK", b"ok\n", close=False)
                    if (lib.get_header(headers, "Connection") or "").lower() == "close":
                        break
                    continue

                ts_hdr = lib.get_header(headers, "X-Sbx-Timestamp")
                sig_hdr = lib.get_header(headers, "X-Sbx-Signature")
                ok_pre, err_pre = lib.precheck_admin_headers(ts_hdr, sig_hdr)
                if not ok_pre:
                    await lib.send_json_response(writer, 401, "Unauthorized", {"error": err_pre}, close=True)
                    break

                try:
                    raw_body = await lib.read_async_body_bytes(reader, headers, MAX_ADMIN_BODY)
                except lib.PayloadTooLargeError as e:
                    await lib.send_json_response(writer, 413, "Payload Too Large", {"error": str(e)}, close=True)
                    break
                except ValueError as e:
                    await lib.send_json_response(writer, 400, "Bad Request", {"error": str(e)}, close=True)
                    break

                ok, err = lib.verify_admin_hmac(
                    self.hmac_key,
                    method,
                    raw_target,
                    raw_body,
                    ts_hdr,
                    sig_hdr,
                )
                if not ok:
                    await lib.send_json_response(writer, 401, "Unauthorized", {"error": err}, close=True)
                    break

                if method == "GET" and path == "/admin/health":
                    await lib.send_json_response(
                        writer,
                        200,
                        "OK",
                        {
                            "ok": True,
                            "bootId": self.boot_id,
                            "sessions": self.active_count(),
                            "egressCaSha256": self.egress_ca_fp,
                        },
                    )
                elif method == "POST" and path == "/admin/sessions/bulk":
                    try:
                        body = json.loads(raw_body.decode("utf-8")) if raw_body.strip() else {}
                    except ValueError as e:
                        await lib.send_json_response(writer, 400, "Bad Request", {"error": f"invalid json: {e}"})
                        continue
                    if isinstance(body, list):
                        specs, replace = body, False
                    elif isinstance(body, dict) and isinstance(body.get("sessions"), list):
                        specs = body["sessions"]
                        replace = bool(body.get("replace", False))
                    else:
                        await lib.send_json_response(writer, 400, "Bad Request", {"error": "expected {sessions: [...]} or [...]"})
                        continue
                    try:
                        added, total = await asyncio.to_thread(self.bulk_sessions, specs, replace=replace)
                    except ValueError as e:
                        await lib.send_json_response(writer, 400, "Bad Request", {"error": str(e)})
                        continue
                    await lib.send_json_response(writer, 200, "OK", {"ok": True, "count": added, "sessions": total})
                elif path.startswith("/admin/sessions/"):
                    suffix = path[len("/admin/sessions/") :]
                    if "/people/" in suffix and method in ("PATCH", "DELETE"):
                        sid_raw, _, person_raw = suffix.partition("/people/")
                        session_id = urllib.parse.unquote(sid_raw).strip()
                        person = urllib.parse.unquote(person_raw).strip()
                        if not session_id or not person or "/" in person or not SAFE_PERSON_KEY_RE.match(person):
                            await lib.send_json_response(writer, 400, "Bad Request", {"error": "invalid sessionId or person"})
                            continue
                        token_val: str | None = None
                        login_val: str | None = None
                        if method == "PATCH":
                            try:
                                body = json.loads(raw_body.decode("utf-8")) if raw_body.strip() else {}
                            except ValueError as e:
                                await lib.send_json_response(writer, 400, "Bad Request", {"error": f"invalid json: {e}"})
                                continue
                            if not isinstance(body, dict):
                                await lib.send_json_response(writer, 400, "Bad Request", {"error": "body must be object"})
                                continue
                            token_val = str(body.get("token") or "").strip() or None
                            login_val = str(body.get("login") or "").strip() or None
                        try:
                            updated = await asyncio.to_thread(self.patch_person, session_id, person, token_val, login_val)
                        except ValueError as e:
                            await lib.send_json_response(writer, 400, "Bad Request", {"error": str(e)})
                            continue
                        if not updated:
                            await lib.send_json_response(writer, 404, "Not Found", {"error": "session or edge config not found"})
                            continue
                        await lib.send_json_response(
                            writer, 200, "OK", {"ok": True, "sessionId": session_id, "person": person}
                        )
                    elif "/" not in suffix:
                        session_id = urllib.parse.unquote(suffix).strip()
                        if not session_id:
                            await lib.send_json_response(writer, 400, "Bad Request", {"error": "invalid sessionId"})
                            continue
                        if method == "PUT":
                            try:
                                body = json.loads(raw_body.decode("utf-8")) if raw_body.strip() else {}
                            except ValueError as e:
                                await lib.send_json_response(writer, 400, "Bad Request", {"error": f"invalid json: {e}"})
                                continue
                            if not isinstance(body, dict):
                                await lib.send_json_response(writer, 400, "Bad Request", {"error": "body must be object"})
                                continue
                            try:
                                count = await asyncio.to_thread(self.upsert_session, session_id, body)
                            except ValueError as e:
                                await lib.send_json_response(writer, 400, "Bad Request", {"error": str(e)})
                                continue
                            await lib.send_json_response(
                                writer, 200, "OK", {"ok": True, "sessionId": session_id, "sessions": count}
                            )
                        elif method == "DELETE":
                            deleted = await asyncio.to_thread(self.delete_session, session_id)
                            await lib.send_json_response(
                                writer, 200, "OK", {"ok": True, "sessionId": session_id, "deleted": deleted}
                            )
                        else:
                            await lib.send_json_response(writer, 405, "Method Not Allowed", {"error": "method not allowed"})
                    else:
                        await lib.send_json_response(writer, 404, "Not Found", {"error": "not found"})
                else:
                    await lib.send_json_response(writer, 404, "Not Found", {"error": "not found"})

                if (lib.get_header(headers, "Connection") or "").lower() == "close":
                    break
        except (ConnectionError, TimeoutError, OSError):
            pass
        except Exception as e:
            log("admin conn error:", e)
        finally:
            lib.close_async_writer(writer)

    # ---- Port 4 (:8082) — Node Agent Gateway ----

    def _validate_target_pod_ip(self, raw_ip: str) -> tuple[bool, int, str]:
        try:
            ip = ipaddress.IPv4Address(raw_ip)
        except ValueError:
            return False, 400, "invalid IPv4 podIp"
        if ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
            return False, 403, f"forbidden target podIp: {raw_ip}"
        if ip.is_loopback:
            if self.allow_loopback_target:
                return True, 200, ""
            return False, 403, f"forbidden loopback podIp: {raw_ip}"
        if any(ip in net for net in RFC1918_NETS) or ip in CGNAT_NET:
            return True, 200, ""
        return False, 403, f"forbidden non-private podIp: {raw_ip}"

    async def handle_gateway(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                head = await lib.read_async_http_head(reader)
                if not head:
                    break
                try:
                    first, headers = lib.parse_http_head(head)
                    method_raw, raw_target, _ = lib.validate_http_request(first, headers, allow_connect=False)
                except ValueError as e:
                    await lib.send_json_response(writer, 400, "Bad Request", {"error": str(e)}, close=True)
                    break
                method = method_raw.upper()
                parsed = urllib.parse.urlsplit(raw_target)
                path = parsed.path

                if method == "GET" and path in ("/livez", "/readyz"):
                    await lib.send_simple_response(writer, 200, "OK", b"ok\n", close=False)
                    if (lib.get_header(headers, "Connection") or "").lower() == "close":
                        break
                    continue

                upgrade_hdr = (lib.get_header(headers, "Upgrade") or "").strip().lower()
                is_ws = upgrade_hdr == "websocket"
                if is_ws:
                    conn_hdr = ",".join(lib.get_headers(headers, "Connection")).lower()
                    ws_key = (lib.get_header(headers, "Sec-WebSocket-Key") or "").strip()
                    has_body_hdr = bool(lib.get_headers(headers, "Content-Length") or lib.get_headers(headers, "Transfer-Encoding"))
                    if method != "GET" or "upgrade" not in conn_hdr or not ws_key or has_body_hdr:
                        await lib.send_json_response(writer, 400, "Bad Request", {"error": "invalid websocket upgrade request"}, close=True)
                        break

                ts_hdr = lib.get_header(headers, "X-Sbx-Timestamp")
                sig_hdr = lib.get_header(headers, "X-Sbx-Signature")
                ok_pre, err_pre = lib.precheck_admin_headers(ts_hdr, sig_hdr)
                if not ok_pre:
                    await lib.send_json_response(writer, 401, "Unauthorized", {"error": err_pre}, close=True)
                    break

                if is_ws:
                    raw_body = b""
                else:
                    try:
                        raw_body = await lib.read_async_body_bytes(reader, headers, MAX_GATEWAY_BODY)
                    except lib.PayloadTooLargeError as e:
                        await lib.send_json_response(writer, 413, "Payload Too Large", {"error": str(e)}, close=True)
                        break
                    except ValueError as e:
                        await lib.send_json_response(writer, 400, "Bad Request", {"error": str(e)}, close=True)
                        break

                ok, err = lib.verify_admin_hmac(
                    self.agent_hmac_key,
                    method,
                    raw_target,
                    raw_body,
                    ts_hdr,
                    sig_hdr,
                )
                if not ok:
                    await lib.send_json_response(writer, 401, "Unauthorized", {"error": err}, close=True)
                    break

                if method == "GET" and path == "/health":
                    await lib.send_json_response(writer, 200, "OK", {"ok": True, "bootId": self.boot_id})
                    if (lib.get_header(headers, "Connection") or "").lower() == "close":
                        break
                    continue

                m = GATEWAY_PATH_RE.match(path)
                if not m:
                    await lib.send_json_response(writer, 404, "Not Found", {"error": "expected /pods/{podIp}/v1/{rest}"})
                    continue
                pod_ip = m.group(1)
                rest = m.group(2) or ""
                if ".." in rest or "\r" in rest or "\n" in rest:
                    await lib.send_json_response(writer, 400, "Bad Request", {"error": "invalid target path"})
                    continue
                valid_ip, ip_status, ip_err = self._validate_target_pod_ip(pod_ip)
                if not valid_ip:
                    await lib.send_json_response(
                        writer, ip_status, "Forbidden" if ip_status == 403 else "Bad Request", {"error": ip_err}
                    )
                    continue

                expected_fp = (lib.get_header(headers, "X-Sbx-Agent-Cert-Sha256") or "").strip().lower()
                if expected_fp and not SHA256_HEX_RE.match(expected_fp):
                    await lib.send_json_response(
                        writer, 400, "Bad Request", {"error": "invalid X-Sbx-Agent-Cert-Sha256"}
                    )
                    continue

                target_path = f"/v1{rest}"
                if parsed.query:
                    target_path = f"{target_path}?{parsed.query}"

                agent_auth = lib.get_header(headers, "X-Sbx-Agent-Auth")
                caller_auth = lib.get_header(headers, "Authorization")
                fwd_auth = agent_auth if agent_auth is not None else caller_auth

                skip_hdrs = {
                    "host",
                    "x-sbx-timestamp",
                    "x-sbx-signature",
                    "x-sbx-agent-auth",
                    "x-sbx-agent-cert-sha256",
                    "authorization",
                    "transfer-encoding",
                    "content-length",
                }
                if not is_ws:
                    skip_hdrs |= lib.HOP_BY_HOP_HEADERS | lib._connection_nominated_headers(headers)

                fwd_headers: list[tuple[str, str]] = [("Host", f"{pod_ip}:{self.gateway_target_port}")]
                if fwd_auth:
                    fwd_headers.append(("Authorization", fwd_auth))
                for k, v in headers:
                    if k.lower() in skip_hdrs:
                        continue
                    fwd_headers.append((k, v))
                if not is_ws:
                    if raw_body or method in ("POST", "PUT", "PATCH"):
                        fwd_headers.append(("Content-Length", str(len(raw_body))))
                    fwd_headers.append(("Connection", "close"))

                up_reader: asyncio.StreamReader | None = None
                up_writer: asyncio.StreamWriter | None = None
                headers_sent = False
                try:
                    if self.gateway_target_tls:
                        up_reader, up_writer = await asyncio.wait_for(
                            asyncio.open_connection(
                                pod_ip,
                                self.gateway_target_port,
                                ssl=self.gateway_ssl,
                                server_hostname="sbx-agent",
                                limit=HEAD_LIMIT,
                            ),
                            timeout=10.0,
                        )
                        if expected_fp:
                            sslobj = up_writer.get_extra_info("ssl_object")
                            der = sslobj.getpeercert(binary_form=True) if sslobj is not None else None
                            actual_fp = hashlib.sha256(der).hexdigest() if der else ""
                            if not actual_fp or not hmac.compare_digest(actual_fp, expected_fp):
                                await lib.send_json_response(
                                    writer,
                                    502,
                                    "Bad Gateway",
                                    {"error": "pod agent TLS certificate fingerprint mismatch"},
                                    close=True,
                                )
                                break
                    else:
                        up_reader, up_writer = await asyncio.wait_for(
                            asyncio.open_connection(pod_ip, self.gateway_target_port, limit=HEAD_LIMIT),
                            timeout=10.0,
                        )

                    req_head = "\r\n".join(
                        [f"{method} {target_path} HTTP/1.1", *(f"{k}: {v}" for k, v in fwd_headers), "", ""]
                    ).encode("latin-1")
                    up_writer.write(req_head)
                    if raw_body:
                        up_writer.write(raw_body)
                    await up_writer.drain()

                    if is_ws:
                        resp_head = await lib.read_async_http_head(up_reader, timeout=60.0)
                        if not resp_head:
                            await lib.send_json_response(
                                writer, 502, "Bad Gateway", {"error": "empty upgrade response from pod agent"}, close=True
                            )
                            break
                        status_line, resp_headers = lib.parse_http_head(resp_head)
                        sp = status_line.split(" ", 2)
                        sc = int(sp[1]) if len(sp) >= 2 and sp[1].isdigit() else 502
                        headers_sent = True
                        writer.write(resp_head)
                        await writer.drain()
                        if sc == 101:
                            t1 = asyncio.create_task(lib.pump_raw(reader, up_writer))
                            t2 = asyncio.create_task(lib.pump_raw(up_reader, writer))
                            done, pending = await asyncio.wait([t1, t2], return_when=asyncio.FIRST_COMPLETED)
                            if pending:
                                _done2, still_pending = await asyncio.wait(pending, timeout=0.5)
                                for p in still_pending:
                                    p.cancel()
                                if still_pending:
                                    await asyncio.gather(*still_pending, return_exceptions=True)
                            for d in done:
                                _ = d.exception() if not d.cancelled() else None
                        else:
                            cl = lib.get_header(resp_headers, "Content-Length")
                            if cl and lib.DIGITS_RE.match(cl.strip()):
                                await lib.copy_async_exactly(up_reader, writer, int(cl.strip()), timeout=60.0)
                        break

                    keep, headers_sent = await lib.forward_http_response(
                        method, up_reader, writer, head_timeout=600.0, body_timeout=None
                    )
                    if not keep or (lib.get_header(headers, "Connection") or "").lower() == "close":
                        break
                except Exception as e:
                    log("gateway forward error:", pod_ip, target_path, e)
                    if not headers_sent:
                        await lib.send_json_response(
                            writer, 502, "Bad Gateway", {"error": f"agent gateway error: {e}"}, close=True
                        )
                    break
                finally:
                    lib.close_async_writer(up_writer)
        except (ConnectionError, TimeoutError, OSError):
            pass
        except Exception as e:
            log("gateway conn error:", e)
        finally:
            lib.close_async_writer(writer)


def start_k8s_pod_watch(proxy: NodeProxy, stop_event: threading.Event, cfg: dict) -> threading.Thread | None:
    return lib.start_k8s_pod_watch(proxy, stop_event, cfg, log_fn=log)


def _bind_listening_socket(listen: str, port: int) -> socket.socket:
    family = socket.AF_INET6 if ":" in listen else socket.AF_INET
    srv = socket.socket(family, socket.SOCK_STREAM)
    try:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if family == socket.AF_INET6:
            try:
                srv.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            except OSError:
                pass
        srv.bind((listen, port))
        srv.listen(256)
        srv.setblocking(False)
        return srv
    except Exception:
        srv.close()
        raise


async def _accept_raw_loop(
    srv_sock: socket.socket,
    handler,
    active_tasks: set[asyncio.Task[None]],
    stop_async: asyncio.Event,
) -> None:
    loop = asyncio.get_running_loop()
    while not stop_async.is_set():
        try:
            client_sock, peer = await loop.sock_accept(srv_sock)
        except asyncio.CancelledError:
            break
        except OSError:
            if stop_async.is_set():
                break
            await asyncio.sleep(0.05)
            continue
        client_sock.setblocking(False)
        try:
            client_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        task = asyncio.create_task(handler(client_sock, peer))
        active_tasks.add(task)
        task.add_done_callback(active_tasks.discard)


# ---------------------------------------------------------------- Main entrypoint


async def run_node_proxy(cfg_path: str) -> None:
    with open(cfg_path, encoding="utf-8") as f:
        cfg = json.load(f)

    proxy = NodeProxy(cfg)
    proxy.load_checkpoint()

    listen = str(cfg.get("listen") or "0.0.0.0")
    edge_port = int(cfg.get("edge_port") if cfg.get("edge_port") is not None else 8443)
    egress_port = int(cfg.get("egress_port") if cfg.get("egress_port") is not None else 8444)
    admin_listen = str(cfg.get("admin_listen") or listen)
    admin_port = int(cfg.get("admin_port") if cfg.get("admin_port") is not None else 8445)
    gateway_listen = str(cfg.get("gateway_listen") or listen)
    gateway_port = int(cfg.get("gateway_port") if cfg.get("gateway_port") is not None else 8082)

    edge_sock = _bind_listening_socket(listen, edge_port)
    egress_sock = _bind_listening_socket(listen, egress_port)
    admin_srv = await asyncio.start_server(proxy.handle_admin, admin_listen, admin_port, ssl=None, limit=HEAD_LIMIT)
    gw_srv = await asyncio.start_server(proxy.handle_gateway, gateway_listen, gateway_port, ssl=None, limit=HEAD_LIMIT)

    actual_edge_port = edge_sock.getsockname()[1]
    actual_egress_port = egress_sock.getsockname()[1]
    actual_admin_port = admin_srv.sockets[0].getsockname()[1]
    actual_gw_port = gw_srv.sockets[0].getsockname()[1]

    stop_event = threading.Event()
    stop_async = asyncio.Event()
    active_tls_tasks: set[asyncio.Task[None]] = set()

    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, lambda: (stop_event.set(), stop_async.set()))
        except NotImplementedError:
            pass

    reaper_interval = float(cfg.get("reaper_interval_seconds") or 30.0)

    async def reaper_task() -> None:
        while not stop_async.is_set():
            try:
                await asyncio.wait_for(stop_async.wait(), timeout=reaper_interval)
                break
            except TimeoutError:
                await asyncio.to_thread(proxy.reap_expired)

    edge_accept = asyncio.create_task(_accept_raw_loop(edge_sock, proxy.handle_edge_socket, active_tls_tasks, stop_async))
    egress_accept = asyncio.create_task(_accept_raw_loop(egress_sock, proxy.handle_egress_socket, active_tls_tasks, stop_async))
    reaper = asyncio.create_task(reaper_task())
    start_k8s_pod_watch(proxy, stop_event, cfg)

    ready_file = cfg.get("ready_file")
    if isinstance(ready_file, str) and ready_file:
        tmp_ready = f"{ready_file}.{os.getpid()}.tmp"
        with open(tmp_ready, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "edgePort": actual_edge_port,
                    "egressPort": actual_egress_port,
                    "adminPort": actual_admin_port,
                    "gatewayPort": actual_gw_port,
                    "bootId": proxy.boot_id,
                    "egressCaSha256": proxy.egress_ca_fp,
                },
                f,
            )
        os.replace(tmp_ready, ready_file)

    log(
        "ready",
        f"edge={listen}:{actual_edge_port}",
        f"egress={listen}:{actual_egress_port}",
        f"admin={admin_listen}:{actual_admin_port}",
        f"gateway={gateway_listen}:{actual_gw_port}",
        f"bootId={proxy.boot_id}",
        f"sessions={proxy.active_count()}",
    )

    try:
        await stop_async.wait()
    finally:
        stop_event.set()
        reaper.cancel()
        edge_accept.cancel()
        egress_accept.cancel()
        for t in list(active_tls_tasks):
            t.cancel()
        for s in (edge_sock, egress_sock):
            try:
                s.close()
            except OSError:
                pass
        for srv in (admin_srv, gw_srv):
            srv.close()
        await asyncio.gather(
            edge_accept,
            egress_accept,
            *(srv.wait_closed() for srv in (admin_srv, gw_srv)),
            *list(active_tls_tasks),
            return_exceptions=True,
        )


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: node-proxy.py <config.json>")
    asyncio.run(run_node_proxy(sys.argv[1]))
