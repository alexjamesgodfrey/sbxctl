"""Multi-tenant Node Proxy DaemonSet for AWS Nitro Sandboxes.

Serves FOUR ports from one lean Python 3.12 stdlib `asyncio` process (+ `openssl` CLI for leaf cert minting):

  1. :8443 — AWS/GitHub Edge TLS listener
     - Raw TCP accept (ssl=None) -> peer_ip session lookup BEFORE TLS handshake (fail-closed)
     - Per-connection sni_callback bound to session's profile CA & intercept allowlist
     - Enforces HTTP Host == SNI (prevents domain fronting)
     - Per-sandbox AWS Credentials cache keyed by (sessionId, roleArn) via projected OIDC
       sts:AssumeRoleWithWebIdentity (RoleSessionName=sbx-<sandbox>) or staticKeys, enforcing
       per-boot placeholderAkid match on SigV4 Credential=
     - Per-sandbox GitHub token swap from session.edge.github.people

  2. :8444 — Egress MITM TLS listener
     - Pre-TLS peer_ip lookup -> fail-closed if unknown or egress.routes empty
     - Uses stable cluster Egress CA with in-RAM (ca_fp, host) leaf cert cache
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
     - Blocks loopback/link-local/IMDS podIp targets (unless explicit test config allow_loopback_target)
     - Supports standard HTTP, zero-buffering chunked streaming (/v1/claim?stream=1, /v1/exec),
       and transparent RFC 6455 WebSocket upgrade proxying (/v1/tunnel?port=N)
     - Forwards X-Sbx-Agent-Auth as Authorization (or passes Authorization directly)

Also includes:
  - Authenticated encrypted tmpfs crash-recovery checkpoint (mode 0600, stdlib only)
  - Background 30s TTL reaper
  - Optional node-scoped K8s Pod watch eviction thread

Python 3.12 standard library + `openssl` CLI only.
"""

from __future__ import annotations

import asyncio
import base64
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
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape as xml_escape


CHUNK = 65_536
HEAD_LIMIT = 131_072
MAX_ADMIN_BODY = 16 * 1024 * 1024
MAX_GATEWAY_BODY = 64 * 1024 * 1024
MAX_SIGV4_BUFFER = 64 * 1024 * 1024
MAX_TTL_SECONDS = 86_400
DEFAULT_TTL_SECONDS = 86_400
HMAC_WINDOW_SECONDS = 60.0
CHECKPOINT_MAGIC = b"SBXCHK1\x00"

HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "te",
    "trailer",
    "upgrade",
    "expect",
}

PRESIGNED_RE = re.compile(r"(?:^|&)X-Amz-Credential=([^%/&]+)", re.I)
AUTH_RE = re.compile(
    r"Credential=([^/]+)/(\d{8})/([^/]+)/([^/]+)/aws4_request,\s*SignedHeaders=([^,]+),\s*Signature=([0-9a-f]+)"
)
PERSON_RE = re.compile(r"sbx-gh-([a-z_][a-z0-9_-]{0,31})")
STS_NS = {"s": "https://sts.amazonaws.com/doc/2011-06-15/"}
GATEWAY_PATH_RE = re.compile(r"^/pods/([^/]+)/v1(/.*)?$")


def log(*parts: object) -> None:
    print(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "[node-proxy]", *parts, flush=True)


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


def load_key(cfg: dict, val_field: str, file_field: str) -> bytes | None:
    txt = load_text(cfg, val_field, file_field)
    return txt.encode("utf-8") if txt else None


# ---------------------------------------------------------------- Admin HMAC Auth


def verify_admin_hmac(
    key: bytes,
    method: str,
    path_with_query: str,
    raw_body: bytes,
    ts_header: str | None,
    sig_header: str | None,
    now: float | None = None,
) -> tuple[bool, str]:
    if not ts_header or not sig_header:
        return False, "missing auth headers"
    try:
        ts_val = float(ts_header.strip())
    except ValueError:
        return False, "invalid timestamp"
    cur = time.time() if now is None else now
    if abs(cur - ts_val) > HMAC_WINDOW_SECONDS:
        return False, "timestamp outside allowed window"
    body_hash = hashlib.sha256(raw_body).hexdigest()
    canonical = f"{method.upper()}\n{path_with_query}\n{ts_header.strip()}\n{body_hash}".encode("utf-8")
    expected = hmac.new(key, canonical, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig_header.strip().lower(), expected):
        return False, "invalid signature"
    return True, ""


# ---------------------------------------------------------------- Encrypted tmpfs checkpoint


def _derive_checkpoint_keys(master_key: bytes) -> tuple[bytes, bytes]:
    enc_key = hmac.new(master_key, b"sbx-checkpoint-enc-v1", hashlib.sha256).digest()
    mac_key = hmac.new(master_key, b"sbx-checkpoint-mac-v1", hashlib.sha256).digest()
    return enc_key, mac_key


def _ctr_xor(enc_key: bytes, nonce: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    offset = 0
    counter = 0
    while offset < len(data):
        block = hmac.new(enc_key, nonce + struct.pack(">I", counter), hashlib.sha256).digest()
        n = min(len(block), len(data) - offset)
        for i in range(n):
            out[offset + i] = data[offset + i] ^ block[i]
        offset += n
        counter += 1
    return bytes(out)


def encrypt_checkpoint(master_key: bytes, plaintext: bytes) -> bytes:
    enc_key, mac_key = _derive_checkpoint_keys(master_key)
    nonce = os.urandom(16)
    ciphertext = _ctr_xor(enc_key, nonce, plaintext)
    tag = hmac.new(mac_key, CHECKPOINT_MAGIC + nonce + ciphertext, hashlib.sha256).digest()
    return CHECKPOINT_MAGIC + nonce + tag + ciphertext


def decrypt_checkpoint(master_key: bytes, blob: bytes) -> bytes:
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


def write_checkpoint_atomic(path: str, master_key: bytes, payload: dict) -> None:
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, mode=0o700, exist_ok=True)
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    enc = encrypt_checkpoint(master_key, raw)
    tmp = f"{path}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
    fd = os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
    try:
        os.write(fd, enc)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def read_checkpoint(path: str, master_key: bytes) -> dict | None:
    if not path or not os.path.exists(path):
        return None
    try:
        with open(path, "rb") as f:
            blob = f.read()
        raw = decrypt_checkpoint(master_key, blob)
        obj = json.loads(raw.decode("utf-8"))
        return obj if isinstance(obj, dict) else None
    except Exception as e:
        log("checkpoint load ignored:", e)
        return None


# ---------------------------------------------------------------- OpenSSL Cert Manager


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


HOSTNAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$")


def is_valid_sni_host(host: str) -> bool:
    return bool(host) and len(host) <= 253 and bool(HOSTNAME_RE.fullmatch(host))


class CertManager:
    """In-RAM cache of minted leaf SSLContexts keyed by (ca_sha256, host)."""

    def __init__(self, work_dir: str) -> None:
        self.work_dir = work_dir
        os.makedirs(os.path.join(work_dir, "cas"), mode=0o700, exist_ok=True)
        os.makedirs(os.path.join(work_dir, "leaves"), mode=0o700, exist_ok=True)
        self._lock = threading.Lock()
        self._ca_files: dict[str, tuple[str, str]] = {}
        self._contexts: dict[tuple[str, str], ssl.SSLContext] = {}
        # Tiny self-signed fallback cert for initial SSLContext before sni_callback swaps it
        self._dummy_key, self._dummy_cert = self._make_dummy_cert()

    def _make_dummy_cert(self) -> tuple[str, str]:
        key_p = os.path.join(self.work_dir, "dummy.key")
        cert_p = os.path.join(self.work_dir, "dummy.crt")
        if not (os.path.exists(key_p) and os.path.exists(cert_p)):
            run_openssl(
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-keyout",
                key_p,
                "-out",
                cert_p,
                "-days",
                "30",
                "-subj",
                "/CN=sbx-unmatched",
            )
            os.chmod(key_p, 0o600)
        return key_p, cert_p

    def make_sni_wrapper_context(self, sni_callback) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self._dummy_cert, self._dummy_key)
        ctx.set_alpn_protocols(["http/1.1"])
        ctx.sni_callback = sni_callback
        return ctx

    def _ensure_ca_files(self, ca_fp: str, ca_cert_pem: str, ca_key_pem: str) -> tuple[str, str]:
        existing = self._ca_files.get(ca_fp)
        if existing is not None:
            return existing
        cert_path = os.path.join(self.work_dir, "cas", f"{ca_fp[:24]}.crt")
        key_path = os.path.join(self.work_dir, "cas", f"{ca_fp[:24]}.key")
        if not os.path.exists(cert_path):
            with open(cert_path, "w", encoding="utf-8") as f:
                f.write(ca_cert_pem)
        if not os.path.exists(key_path):
            fd = os.open(key_path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
            try:
                os.write(fd, ca_key_pem.encode("utf-8"))
            finally:
                os.close(fd)
            os.chmod(key_path, 0o600)
        self._ca_files[ca_fp] = (cert_path, key_path)
        return cert_path, key_path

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
        ctx = self._contexts.get(cache_key)
        if ctx is not None:
            return ctx
        with self._lock:
            ctx = self._contexts.get(cache_key)
            if ctx is not None:
                return ctx
            ca_cert_path, ca_key_path = self._ensure_ca_files(ca_fp, ca_cert_pem, ca_key_pem)
            tag = hashlib.sha256(f"{ca_fp}:{host_lc}".encode("utf-8")).hexdigest()[:28]
            leaf_key = os.path.join(self.work_dir, "leaves", f"{tag}.key")
            leaf_crt = os.path.join(self.work_dir, "leaves", f"{tag}.crt")
            leaf_ext = os.path.join(self.work_dir, "leaves", f"{tag}.ext")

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
            ctx.set_alpn_protocols(["http/1.1"])
            ctx.load_cert_chain(leaf_crt, leaf_key)
            self._contexts[cache_key] = ctx
            return ctx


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
        # Also allow non-namespaced XML (e.g. minimal mock STS servers)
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
        if self.role_arn:
            self.akid: str | None = None
            self.secret: str | None = None
            self.token: str | None = None
            self.expires = dt.datetime.fromtimestamp(0, dt.timezone.utc)
        elif isinstance(static_keys, dict) and static_keys.get("accessKeyId") and static_keys.get("secretAccessKey"):
            self.akid = str(static_keys["accessKeyId"])
            self.secret = str(static_keys["secretAccessKey"])
            self.token = str(static_keys.get("sessionToken") or "") or None
            self.expires = None
        else:
            self.akid = None
            self.secret = None
            self.token = None
            self.expires = None

    async def get(self) -> tuple[str, str, str | None]:
        if self.role_arn:
            async with self.lock:
                if self.expires is None or dt.datetime.now(dt.timezone.utc) > self.expires - dt.timedelta(minutes=10):
                    await asyncio.to_thread(self._assume_sync)
        if not self.akid or not self.secret:
            raise RuntimeError("no AWS credentials configured for this sandbox")
        return self.akid, self.secret, self.token

    def _assume_sync(self) -> None:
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
                raise RuntimeError(f"AssumeRoleWithWebIdentity failed ({resp.status}): {body[:400]}")
        finally:
            conn.close()
        self.akid, self.secret, self.token, self.expires = parse_assume_role(body)
        log("assumed", self.role_arn, "as", self.session_name, "until", self.expires.isoformat())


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
        self.aws_enabled = isinstance(aws_raw, dict) and bool(
            aws_raw.get("roleArn") or aws_raw.get("staticKeys") or aws_raw.get("placeholderAkid")
        )
        self.placeholder_akid = ""
        self.aws_role_arn: str | None = None
        self.aws_creds: SandboxAwsCredentials | None = None
        if isinstance(aws_raw, dict):
            self.placeholder_akid = str(aws_raw.get("placeholderAkid") or "AKIASBXPLACEHOLDER00").strip()
            self.aws_role_arn = str(aws_raw.get("roleArn") or "").strip() or None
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
            if isinstance(person, str) and isinstance(info, dict) and info.get("token"):
                self.github_people[person] = {
                    "token": str(info["token"]),
                    "login": str(info.get("login") or "x-access-token"),
                }

    def is_intercepted(self, host: str) -> bool:
        h = host.rstrip(".").lower()
        return any(h == d or h.endswith("." + d) for d in self.intercept)

    def on_github(self, host: str) -> bool:
        h = host.rstrip(".").lower()
        return any(h == d or h.endswith("." + d) for d in self.github_domains)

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
    ) -> None:
        self.session_id = session_id
        self.pod_name = str(spec.get("podName") or spec.get("pod_name") or "").strip()
        self.pod_uid = str(spec.get("podUid") or spec.get("pod_uid") or "").strip()
        self.pod_ip = normalize_ip(str(spec.get("podIp") or spec.get("pod_ip") or ""))
        self.sandbox = str(spec.get("sandbox") or self.pod_name or session_id).strip()
        self.expires_at = expires_at
        self.raw_spec = json.loads(json.dumps(spec))
        self.raw_spec["sessionId"] = session_id
        self.raw_spec["podIp"] = self.pod_ip
        self.raw_spec["podName"] = self.pod_name
        self.raw_spec["expiresAt"] = expires_at

        edge_raw = spec.get("edge")
        self.edge: EdgeConfig | None = (
            EdgeConfig(edge_raw, self.sandbox, identity_token_file, sts_endpoint)
            if isinstance(edge_raw, dict) and edge_raw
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
                            pairs.append((str(item[0]), str(item[1])))
                    self.egress_routes[dom.strip().lower().rstrip(".")] = pairs

    def is_expired(self, now: float | None = None) -> bool:
        return (time.time() if now is None else now) >= self.expires_at


# ---------------------------------------------------------------- HTTP/1.1 Async Helpers


async def read_http_head(reader: asyncio.StreamReader) -> bytes:
    try:
        return await reader.readuntil(b"\r\n\r\n")
    except asyncio.IncompleteReadError as e:
        if e.partial:
            raise ValueError("connection closed inside HTTP head") from e
        return b""
    except asyncio.LimitOverrunError as e:
        raise ValueError("HTTP head too long") from e


def parse_http_head(head: bytes) -> tuple[str, list[tuple[str, str]]]:
    lines = head[:-4].decode("latin-1").split("\r\n")
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        k, sep, v = line.partition(":")
        if sep:
            headers.append((k.strip(), v.strip()))
    return lines[0], headers


def get_header(headers: list[tuple[str, str]], name: str) -> str | None:
    target = name.lower()
    for k, v in headers:
        if k.lower() == target:
            return v
    return None


async def read_body_bytes(reader: asyncio.StreamReader, headers: list[tuple[str, str]], max_bytes: int) -> bytes:
    te = (get_header(headers, "Transfer-Encoding") or "").lower()
    if "chunked" in te:
        chunks: list[bytes] = []
        total = 0
        while True:
            line = await reader.readline()
            if not line:
                raise ValueError("unexpected EOF in chunked body")
            size = int(line.split(b";", 1)[0].strip() or b"0", 16)
            if size == 0:
                while True:
                    trailer = await reader.readline()
                    if trailer in (b"\r\n", b"\n", b""):
                        break
                return b"".join(chunks)
            total += size
            if total > max_bytes:
                raise ValueError("request body too large")
            data = await reader.readexactly(size)
            chunks.append(data)
            crlf = await reader.readexactly(2)
            if crlf != b"\r\n":
                raise ValueError("missing CRLF after chunk")
    cl_raw = get_header(headers, "Content-Length")
    if not cl_raw:
        return b""
    length = int(cl_raw)
    if length < 0 or length > max_bytes:
        raise ValueError("invalid or oversized Content-Length")
    if length == 0:
        return b""
    return await reader.readexactly(length)


async def copy_exactly(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, count: int) -> None:
    while count > 0:
        data = await reader.read(min(CHUNK, count))
        if not data:
            raise ValueError("unexpected EOF inside body")
        writer.write(data)
        await writer.drain()
        count -= len(data)


async def copy_chunked(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """Stream chunked HTTP body with immediate flush/drain after every chunk (zero buffering)."""
    while True:
        line = await reader.readline()
        if not line:
            raise ValueError("unexpected EOF inside chunked body")
        size = int(line.split(b";", 1)[0].strip() or b"0", 16)
        writer.write(line)
        if size == 0:
            while True:
                trailer = await reader.readline()
                writer.write(trailer)
                if trailer in (b"\r\n", b"\n", b""):
                    break
            await writer.drain()
            return
        # Read chunk data + trailing \r\n and immediately drain so streaming lines arrive live
        remaining = size + 2
        while remaining > 0:
            data = await reader.read(min(CHUNK, remaining))
            if not data:
                raise ValueError("unexpected EOF inside chunk payload")
            writer.write(data)
            await writer.drain()
            remaining -= len(data)


async def pump_raw(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            data = await reader.read(CHUNK)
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


def close_writer(writer: asyncio.StreamWriter | None) -> None:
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


def aws_error_bytes(code: str, message: str) -> bytes:
    return (
        f"<ErrorResponse><Error><Type>Sender</Type><Code>{code}</Code>"
        f"<Message>{xml_escape(message)}</Message></Error><RequestId>sbx-edge</RequestId></ErrorResponse>"
    ).encode("utf-8")


async def forward_http_response(
    method: str,
    up_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
) -> bool:
    """Read upstream HTTP response and stream it cleanly to client. Returns True if connection can stay open."""
    while True:
        resp_head = await read_http_head(up_reader)
        if not resp_head:
            return False
        status_line, resp_headers = parse_http_head(resp_head)
        parts = status_line.split(" ", 2)
        status_code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 502
        if status_code == 100:
            # Skip interim 100 Continue
            continue
        break

    te = (get_header(resp_headers, "Transfer-Encoding") or "").lower()
    cl_raw = get_header(resp_headers, "Content-Length")
    conn_hdr = (get_header(resp_headers, "Connection") or "").lower()
    no_body = method.upper() == "HEAD" or (100 <= status_code < 200) or status_code in (204, 304)

    out_headers: list[tuple[str, str]] = []
    for k, v in resp_headers:
        kl = k.lower()
        if kl in ("connection", "keep-alive", "proxy-connection", "te", "trailer", "upgrade"):
            continue
        if kl == "transfer-encoding" and "chunked" not in v.lower():
            continue
        out_headers.append((k, v))

    keep_alive = "close" not in conn_hdr
    if not no_body and "chunked" not in te and cl_raw is None:
        keep_alive = False
        out_headers.append(("Connection", "close"))
    elif not keep_alive:
        out_headers.append(("Connection", "close"))

    raw_resp_head = "\r\n".join([status_line, *(f"{k}: {v}" for k, v in out_headers), "", ""]).encode("latin-1")
    client_writer.write(raw_resp_head)
    await client_writer.drain()

    if no_body:
        return keep_alive
    if "chunked" in te:
        await copy_chunked(up_reader, client_writer)
        return keep_alive
    if cl_raw is not None:
        await copy_exactly(up_reader, client_writer, int(cl_raw))
        return keep_alive
    # Close-delimited body
    while True:
        data = await up_reader.read(CHUNK)
        if not data:
            break
        client_writer.write(data)
        await client_writer.drain()
    return False


# ---------------------------------------------------------------- NodeProxy Core


class NodeProxy:
    def __init__(self, cfg: dict) -> None:
        self.cfg = cfg
        self.boot_id = uuid.uuid4().hex[:16]
        self.hmac_key = load_key(cfg, "hmac_key", "hmac_key_file")
        if not self.hmac_key:
            raise SystemExit("node-proxy: hmac_key or hmac_key_file is required")
        self.agent_hmac_key = load_key(cfg, "agent_hmac_key", "agent_hmac_key_file")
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
        self.gateway_target_port = int(cfg.get("gateway_target_port") or 19222)
        self.gateway_target_tls = bool(cfg.get("gateway_target_tls", True))
        self.upstream_overrides: dict[str, dict] = {
            k.lower(): v for k, v in (cfg.get("upstream_overrides") or {}).items() if isinstance(v, dict)
        }

        ca_dir = str(cfg.get("ca_dir") or "").strip() or tempfile.mkdtemp(prefix="sbx-node-proxy-ca-")
        egress_cert_in = load_text(cfg, "egress_ca_cert", "egress_ca_cert_file")
        egress_key_in = load_text(cfg, "egress_ca_key", "egress_ca_key_file")
        self.egress_ca_cert_pem, self.egress_ca_key_pem = ensure_egress_ca(ca_dir, egress_cert_in, egress_key_in)
        self.egress_ca_fp = pem_fingerprint(self.egress_ca_cert_pem)

        self.certs = CertManager(ca_dir)
        self.upstream_ssl = ssl.create_default_context()
        self.upstream_ssl.set_alpn_protocols(["http/1.1"])
        self.gateway_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.gateway_ssl.check_hostname = False
        self.gateway_ssl.verify_mode = ssl.CERT_NONE
        self.gateway_ssl.set_alpn_protocols(["http/1.1"])

        self._state_lock = threading.RLock()
        self.sessions_by_id: dict[str, ProxySession] = {}
        self.sessions_by_ip: dict[str, ProxySession] = {}

    # ---- Session CRUD & Checkpoint ----

    def _build_session(self, session_id: str, spec: dict, explicit_expires_at: float | None = None) -> ProxySession:
        pod_ip = normalize_ip(str(spec.get("podIp") or spec.get("pod_ip") or ""))
        if not pod_ip:
            raise ValueError("podIp is required")
        if explicit_expires_at is not None:
            expires_at = float(explicit_expires_at)
        else:
            raw_ttl = spec.get("ttlSeconds") if spec.get("ttlSeconds") is not None else spec.get("ttl_seconds")
            ttl = DEFAULT_TTL_SECONDS if raw_ttl is None else int(raw_ttl)
            ttl = max(1, min(ttl, MAX_TTL_SECONDS))
            expires_at = time.time() + ttl
        return ProxySession(session_id, spec, expires_at, self.identity_token_file, self.sts_endpoint)

    def _checkpoint_locked(self) -> None:
        if not self.state_file:
            return
        payload = {
            "version": 1,
            "savedAt": time.time(),
            "sessions": [s.raw_spec for s in self.sessions_by_id.values() if not s.is_expired()],
        }
        try:
            write_checkpoint_atomic(self.state_file, self.hmac_key, payload)
        except Exception as e:
            log("checkpoint save failed:", e)

    def load_checkpoint(self) -> int:
        if not self.state_file:
            return 0
        data = read_checkpoint(self.state_file, self.hmac_key)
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
                    sess = self._build_session(sid, item, explicit_expires_at=float(exp))
                except Exception as e:
                    log("skipping invalid checkpoint session:", sid, e)
                    continue
                self.sessions_by_id[sid] = sess
                self.sessions_by_ip[sess.pod_ip] = sess
                restored += 1
        if restored:
            log(f"restored {restored} active sessions from encrypted checkpoint")
        return restored

    def upsert_session(self, session_id: str, spec: dict) -> int:
        sess = self._build_session(session_id, spec)
        with self._state_lock:
            old_same_id = self.sessions_by_id.get(session_id)
            if old_same_id is not None and self.sessions_by_ip.get(old_same_id.pod_ip) is old_same_id:
                self.sessions_by_ip.pop(old_same_id.pod_ip, None)
            old_same_ip = self.sessions_by_ip.get(sess.pod_ip)
            if old_same_ip is not None and old_same_ip.session_id != session_id:
                self.sessions_by_id.pop(old_same_ip.session_id, None)
            self.sessions_by_id[session_id] = sess
            self.sessions_by_ip[sess.pod_ip] = sess
            self._checkpoint_locked()
            return len(self.sessions_by_id)

    def patch_person(self, session_id: str, person: str, token: str | None, login: str | None) -> bool:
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
            self._checkpoint_locked()
            return True

    def bulk_sessions(self, specs: list[dict], replace: bool = False) -> tuple[int, int]:
        built: list[ProxySession] = []
        for item in specs:
            if not isinstance(item, dict):
                raise ValueError("each session must be an object")
            sid = str(item.get("sessionId") or "").strip()
            if not sid:
                raise ValueError("sessionId is required in bulk payload")
            built.append(self._build_session(sid, item))
        with self._state_lock:
            if replace:
                new_ids = {s.session_id for s in built}
                for sid, old in list(self.sessions_by_id.items()):
                    if sid not in new_ids:
                        self.sessions_by_id.pop(sid, None)
                        if self.sessions_by_ip.get(old.pod_ip) is old:
                            self.sessions_by_ip.pop(old.pod_ip, None)
            for sess in built:
                old_same_id = self.sessions_by_id.get(sess.session_id)
                if old_same_id is not None and self.sessions_by_ip.get(old_same_id.pod_ip) is old_same_id:
                    self.sessions_by_ip.pop(old_same_id.pod_ip, None)
                old_same_ip = self.sessions_by_ip.get(sess.pod_ip)
                if old_same_ip is not None and old_same_ip.session_id != sess.session_id:
                    self.sessions_by_id.pop(old_same_ip.session_id, None)
                self.sessions_by_id[sess.session_id] = sess
                self.sessions_by_ip[sess.pod_ip] = sess
            self._checkpoint_locked()
            return len(built), len(self.sessions_by_id)

    def delete_session(self, session_id: str) -> bool:
        with self._state_lock:
            removed = self.sessions_by_id.pop(session_id, None)
            if removed is not None:
                if self.sessions_by_ip.get(removed.pod_ip) is removed:
                    self.sessions_by_ip.pop(removed.pod_ip, None)
                self._checkpoint_locked()
                return True
            return False

    def lookup_by_ip(self, peer_ip: str) -> ProxySession | None:
        norm = normalize_ip(peer_ip)
        now = time.time()
        with self._state_lock:
            sess = self.sessions_by_ip.get(norm)
            if sess is None:
                return None
            if sess.is_expired(now):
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
        with self._state_lock:
            for sid, sess in list(self.sessions_by_id.items()):
                if sess.is_expired(now):
                    self.sessions_by_id.pop(sid, None)
                    if self.sessions_by_ip.get(sess.pod_ip) is sess:
                        self.sessions_by_ip.pop(sess.pod_ip, None)
                    reaped += 1
            if reaped:
                self._checkpoint_locked()
        if reaped:
            log(f"reaped {reaped} expired sessions")
        return reaped

    def evict_for_pod_event(self, event_type: str, pod_name: str, pod_uid: str, pod_ip: str, phase: str) -> int:
        norm_ip = normalize_ip(pod_ip)
        evicted = 0
        with self._state_lock:
            for sid, sess in list(self.sessions_by_id.items()):
                matches_pod = (pod_name and sess.pod_name == pod_name) or (norm_ip and sess.pod_ip == norm_ip)
                if not matches_pod:
                    continue
                should_evict = False
                if event_type == "DELETED" or phase in ("Succeeded", "Failed"):
                    should_evict = not pod_uid or not sess.pod_uid or pod_uid == sess.pod_uid
                elif pod_uid and sess.pod_uid and pod_uid != sess.pod_uid:
                    should_evict = True
                if should_evict:
                    self.sessions_by_id.pop(sid, None)
                    if self.sessions_by_ip.get(sess.pod_ip) is sess:
                        self.sessions_by_ip.pop(sess.pod_ip, None)
                    evicted += 1
                    log("pod-watch evicted session:", sid, f"event={event_type}", f"phase={phase}")
            if evicted:
                self._checkpoint_locked()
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

    # ---- Port 1 (:8443) — AWS/GitHub Edge Listener ----

    async def handle_edge(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            peer = writer.get_extra_info("peername")
            peer_ip = normalize_ip(peer[0] if peer else "")
            session = self.lookup_by_ip(peer_ip)
            # Fail-closed BEFORE TLS handshake
            if (
                session is None
                or session.edge is None
                or not session.edge.intercept
                or not session.edge.ca_cert_pem
                or not session.edge.ca_key_pem
            ):
                close_writer(writer)
                return

            edge = session.edge
            selected_sni: list[str | None] = [None]

            def sni_cb(sslobj: ssl.SSLObject, server_name: str | None, _ctx: ssl.SSLContext):
                if not server_name:
                    return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
                host = server_name.rstrip(".").lower()
                if not is_valid_sni_host(host) or not edge.is_intercepted(host):
                    return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
                try:
                    sslobj.context = self.certs.get_context(edge.ca_fp, edge.ca_cert_pem, edge.ca_key_pem, host)
                    selected_sni[0] = host
                    return None
                except Exception as e:
                    log("edge cert mint failed:", host, e)
                    return ssl.ALERT_DESCRIPTION_INTERNAL_ERROR

            wrapper_ctx = self.certs.make_sni_wrapper_context(sni_cb)
            try:
                await writer.start_tls(wrapper_ctx, ssl_handshake_timeout=10.0)
            except (ssl.SSLError, ConnectionError, TimeoutError, OSError):
                close_writer(writer)
                return

            sni_host = selected_sni[0]
            if not sni_host:
                close_writer(writer)
                return

            while True:
                head = await read_http_head(reader)
                if not head:
                    break
                if not self.is_session_still_active(session):
                    await send_simple_response(writer, 403, "Forbidden", b"sbx edge: session evicted\n", close=True)
                    break

                first, headers = parse_http_head(head)
                parts = first.split(" ")
                if len(parts) < 3:
                    await send_simple_response(writer, 400, "Bad Request", b"malformed request line\n", close=True)
                    break
                method, raw_target = parts[0], parts[1]
                host = (get_header(headers, "Host") or "").split(":")[0].rstrip(".").lower()

                # Strict anti-domain-fronting: HTTP Host MUST match TLS SNI and session intercept allowlist
                if not host or host != sni_host or not edge.is_intercepted(host):
                    await send_simple_response(
                        writer,
                        421,
                        "Misdirected Request",
                        f"sbx edge: host {host!r} does not match SNI {sni_host!r} or allowlist\n".encode("utf-8"),
                        close=True,
                    )
                    break

                raw_path, _, raw_query = raw_target.partition("?")
                auth = get_header(headers, "Authorization") or ""
                presigned = PRESIGNED_RE.search(raw_query)
                if (
                    not edge.on_github(host)
                    and edge.placeholder_akid
                    and presigned
                    and hmac.compare_digest(presigned.group(1), edge.placeholder_akid)
                ):
                    await send_simple_response(
                        writer,
                        501,
                        "Not Implemented",
                        b"sbx edge: presigned URLs made inside the sandbox are not supported yet\n",
                        close=True,
                    )
                    break

                # Build outbound headers (preserve Content-Length / Transfer-Encoding cleanly)
                out_headers: list[tuple[str, str]] = [
                    (k, v) for k, v in headers if k.lower() not in HOP_BY_HOP
                ]
                te = (get_header(headers, "Transfer-Encoding") or "").lower()
                cl_raw = get_header(headers, "Content-Length")
                buffered_body: bytes | None = None

                m = AUTH_RE.search(auth)
                if edge.on_github(host):
                    if auth:
                        swapped, person = edge.github_auth(auth)
                        if person and not swapped:
                            # Drain request body if small before sending error
                            await send_simple_response(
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
                        if edge.aws_creds is None:
                            await send_simple_response(
                                writer,
                                503,
                                "Service Unavailable",
                                aws_error_bytes("SbxEdgeCredentialsUnavailable", "no AWS credentials configured"),
                                content_type="text/xml",
                                close=True,
                            )
                            break
                        _, _, region, service, signed_hdrs, _ = m.groups()
                        payload_hash = get_header(headers, "x-amz-content-sha256")
                        if payload_hash and payload_hash.startswith("STREAMING-AWS4-HMAC-SHA256"):
                            await send_simple_response(
                                writer,
                                501,
                                "Not Implemented",
                                b"sbx edge: signed streaming uploads are not supported\n",
                                close=True,
                            )
                            break
                        try:
                            akid, secret, tok = await edge.aws_creds.get()
                        except Exception as e:
                            log("edge aws creds error:", session.session_id, e)
                            await send_simple_response(
                                writer,
                                503,
                                "Service Unavailable",
                                aws_error_bytes("SbxEdgeCredentialsUnavailable", f"sbx edge could not get AWS credentials: {e}"),
                                content_type="text/xml",
                                close=True,
                            )
                            break
                        if not payload_hash:
                            buffered_body = await read_body_bytes(reader, headers, MAX_SIGV4_BUFFER)
                            payload_hash = hashlib.sha256(buffered_body).hexdigest()
                            out_headers = [(k, v) for k, v in out_headers if k.lower() != "content-length"]
                            out_headers.append(("Content-Length", str(len(buffered_body))))
                        out_headers = [
                            (k, v)
                            for k, v in out_headers
                            if k.lower() not in ("authorization", "x-amz-security-token", "x-amz-date")
                        ]
                        out_headers.append(("X-Amz-Date", dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")))
                        if tok:
                            out_headers.append(("X-Amz-Security-Token", tok))
                        lower_map = {k.lower(): v for k, v in out_headers}
                        lower_map["host"] = host
                        signed = set(signed_hdrs.split(";")) - HOP_BY_HOP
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
                        # Reject mismatched sbx placeholder AKIDs (e.g. another sandbox's placeholder)
                        await send_simple_response(
                            writer,
                            403,
                            "Forbidden",
                            aws_error_bytes("InvalidClientTokenId", "placeholder access key id does not match this sandbox session"),
                            content_type="text/xml",
                            close=True,
                        )
                        break

                if buffered_body is None and "chunked" in te:
                    out_headers.append(("Transfer-Encoding", "chunked"))
                out_headers.append(("Connection", "close"))

                up_reader: asyncio.StreamReader | None = None
                up_writer: asyncio.StreamWriter | None = None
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
                        if "chunked" in te:
                            await copy_chunked(reader, up_writer)
                        elif cl_raw:
                            await copy_exactly(reader, up_writer, int(cl_raw))
                    keep = await forward_http_response(method, up_reader, writer)
                    if not keep or (get_header(headers, "Connection") or "").lower() == "close":
                        break
                except Exception as e:
                    log("edge upstream error:", host, raw_path[:80], e)
                    await send_simple_response(
                        writer, 502, "Bad Gateway", f"sbx edge: upstream error: {e}\n".encode("utf-8"), close=True
                    )
                    break
                finally:
                    close_writer(up_writer)
        except Exception as e:
            log("edge conn error:", e)
        finally:
            close_writer(writer)

    # ---- Port 2 (:8444) — Egress MITM Listener ----

    async def handle_egress(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            peer = writer.get_extra_info("peername")
            peer_ip = normalize_ip(peer[0] if peer else "")
            session = self.lookup_by_ip(peer_ip)
            # Fail-closed BEFORE TLS handshake
            if session is None or not session.egress_routes:
                close_writer(writer)
                return

            selected_sni: list[str | None] = [None]

            def sni_cb(sslobj: ssl.SSLObject, server_name: str | None, _ctx: ssl.SSLContext):
                if not server_name:
                    return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
                host = server_name.rstrip(".").lower()
                if not is_valid_sni_host(host) or host not in session.egress_routes:
                    return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
                try:
                    sslobj.context = self.certs.get_context(
                        self.egress_ca_fp, self.egress_ca_cert_pem, self.egress_ca_key_pem, host
                    )
                    selected_sni[0] = host
                    return None
                except Exception as e:
                    log("egress cert mint failed:", host, e)
                    return ssl.ALERT_DESCRIPTION_INTERNAL_ERROR

            wrapper_ctx = self.certs.make_sni_wrapper_context(sni_cb)
            try:
                await writer.start_tls(wrapper_ctx, ssl_handshake_timeout=10.0)
            except (ssl.SSLError, ConnectionError, TimeoutError, OSError):
                close_writer(writer)
                return

            sni_host = selected_sni[0]
            if not sni_host:
                close_writer(writer)
                return

            while True:
                head = await read_http_head(reader)
                if not head:
                    break
                if not self.is_session_still_active(session):
                    await send_simple_response(writer, 403, "Forbidden", b"sbx egress: session evicted\n", close=True)
                    break

                first, headers = parse_http_head(head)
                parts = first.split(" ")
                if len(parts) < 3:
                    await send_simple_response(writer, 400, "Bad Request", b"malformed request line\n", close=True)
                    break
                method, raw_target = parts[0], parts[1]
                host = (get_header(headers, "Host") or "").split(":")[0].rstrip(".").lower()
                injected = session.egress_routes.get(host)
                if injected is None or host != sni_host:
                    await send_simple_response(
                        writer,
                        421,
                        "Misdirected Request",
                        b"sbx egress: host not in session routes or mismatches SNI\n",
                        close=True,
                    )
                    break

                inject_names = {k.lower() for k, _ in injected}
                te = (get_header(headers, "Transfer-Encoding") or "").lower()
                cl_raw = get_header(headers, "Content-Length")
                out_headers = [
                    (k, v)
                    for k, v in headers
                    if k.lower() not in inject_names and k.lower() not in ("connection", "keep-alive", "proxy-connection")
                ]
                for k, v in injected:
                    out_headers.append((k, v))
                out_headers.append(("Connection", "close"))

                up_reader: asyncio.StreamReader | None = None
                up_writer: asyncio.StreamWriter | None = None
                try:
                    up_reader, up_writer = await self._open_upstream(host)
                    req_head = "\r\n".join(
                        [f"{method} {raw_target} HTTP/1.1", *(f"{k}: {v}" for k, v in out_headers), "", ""]
                    ).encode("latin-1")
                    up_writer.write(req_head)
                    await up_writer.drain()
                    if "chunked" in te:
                        await copy_chunked(reader, up_writer)
                    elif cl_raw:
                        await copy_exactly(reader, up_writer, int(cl_raw))
                    keep = await forward_http_response(method, up_reader, writer)
                    if not keep or (get_header(headers, "Connection") or "").lower() == "close":
                        break
                except Exception as e:
                    log("egress upstream error:", host, e)
                    await send_simple_response(
                        writer, 502, "Bad Gateway", f"sbx egress: upstream error: {e}\n".encode("utf-8"), close=True
                    )
                    break
                finally:
                    close_writer(up_writer)
        except Exception as e:
            log("egress conn error:", e)
        finally:
            close_writer(writer)

    # ---- Port 3 (:8445) — Admin HTTP API ----

    async def handle_admin(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                head = await read_http_head(reader)
                if not head:
                    break
                first, headers = parse_http_head(head)
                parts = first.split(" ")
                if len(parts) < 3:
                    await send_json_response(writer, 400, "Bad Request", {"error": "malformed request"}, close=True)
                    break
                method, raw_target = parts[0].upper(), parts[1]
                parsed = urllib.parse.urlsplit(raw_target)
                path = parsed.path

                if method == "GET" and path in ("/livez", "/readyz"):
                    await send_simple_response(writer, 200, "OK", b"ok\n", close=False)
                    if (get_header(headers, "Connection") or "").lower() == "close":
                        break
                    continue

                try:
                    raw_body = await read_body_bytes(reader, headers, MAX_ADMIN_BODY)
                except ValueError as e:
                    await send_json_response(writer, 400, "Bad Request", {"error": str(e)}, close=True)
                    break

                ok, err = verify_admin_hmac(
                    self.hmac_key,
                    method,
                    raw_target,
                    raw_body,
                    get_header(headers, "X-Sbx-Timestamp"),
                    get_header(headers, "X-Sbx-Signature"),
                )
                if not ok:
                    await send_json_response(writer, 401, "Unauthorized", {"error": err}, close=True)
                    break

                if method == "GET" and path == "/admin/health":
                    await send_json_response(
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
                        await send_json_response(writer, 400, "Bad Request", {"error": f"invalid json: {e}"})
                        continue
                    if isinstance(body, list):
                        specs, replace = body, False
                    elif isinstance(body, dict) and isinstance(body.get("sessions"), list):
                        specs = body["sessions"]
                        replace = bool(body.get("replace", False))
                    else:
                        await send_json_response(writer, 400, "Bad Request", {"error": "expected {sessions: [...]} or [...]"})
                        continue
                    try:
                        added, total = self.bulk_sessions(specs, replace=replace)
                    except ValueError as e:
                        await send_json_response(writer, 400, "Bad Request", {"error": str(e)})
                        continue
                    await send_json_response(writer, 200, "OK", {"ok": True, "count": added, "sessions": total})
                elif path.startswith("/admin/sessions/"):
                    suffix = path[len("/admin/sessions/") :]
                    if "/people/" in suffix and method in ("PATCH", "DELETE"):
                        sid_raw, _, person_raw = suffix.partition("/people/")
                        session_id = urllib.parse.unquote(sid_raw).strip()
                        person = urllib.parse.unquote(person_raw).strip()
                        if not session_id or not person or "/" in person:
                            await send_json_response(writer, 400, "Bad Request", {"error": "invalid sessionId or person"})
                            continue
                        token_val: str | None = None
                        login_val: str | None = None
                        if method == "PATCH":
                            try:
                                body = json.loads(raw_body.decode("utf-8")) if raw_body.strip() else {}
                            except ValueError as e:
                                await send_json_response(writer, 400, "Bad Request", {"error": f"invalid json: {e}"})
                                continue
                            if not isinstance(body, dict):
                                await send_json_response(writer, 400, "Bad Request", {"error": "body must be object"})
                                continue
                            token_val = str(body.get("token") or "").strip() or None
                            login_val = str(body.get("login") or "").strip() or None
                        updated = self.patch_person(session_id, person, token_val, login_val)
                        if not updated:
                            await send_json_response(writer, 404, "Not Found", {"error": "session or edge config not found"})
                            continue
                        await send_json_response(
                            writer, 200, "OK", {"ok": True, "sessionId": session_id, "person": person}
                        )
                    elif "/" not in suffix:
                        session_id = urllib.parse.unquote(suffix).strip()
                        if not session_id:
                            await send_json_response(writer, 400, "Bad Request", {"error": "invalid sessionId"})
                            continue
                        if method == "PUT":
                            try:
                                body = json.loads(raw_body.decode("utf-8")) if raw_body.strip() else {}
                            except ValueError as e:
                                await send_json_response(writer, 400, "Bad Request", {"error": f"invalid json: {e}"})
                                continue
                            if not isinstance(body, dict):
                                await send_json_response(writer, 400, "Bad Request", {"error": "body must be object"})
                                continue
                            try:
                                count = self.upsert_session(session_id, body)
                            except ValueError as e:
                                await send_json_response(writer, 400, "Bad Request", {"error": str(e)})
                                continue
                            await send_json_response(
                                writer, 200, "OK", {"ok": True, "sessionId": session_id, "sessions": count}
                            )
                        elif method == "DELETE":
                            deleted = self.delete_session(session_id)
                            await send_json_response(
                                writer, 200, "OK", {"ok": True, "sessionId": session_id, "deleted": deleted}
                            )
                        else:
                            await send_json_response(writer, 405, "Method Not Allowed", {"error": "method not allowed"})
                    else:
                        await send_json_response(writer, 404, "Not Found", {"error": "not found"})
                else:
                    await send_json_response(writer, 404, "Not Found", {"error": "not found"})

                if (get_header(headers, "Connection") or "").lower() == "close":
                    break
        except Exception as e:
            log("admin conn error:", e)
        finally:
            close_writer(writer)

    # ---- Port 4 (:8082) — Node Agent Gateway ----

    def _validate_target_pod_ip(self, raw_ip: str) -> tuple[bool, int, str]:
        try:
            ip = ipaddress.IPv4Address(raw_ip)
        except ValueError:
            return False, 400, "invalid IPv4 podIp"
        # Always block link-local / IMDS (169.254.0.0/16), multicast, reserved, unspecified
        if ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
            return False, 403, f"forbidden target podIp: {raw_ip}"
        if ip.is_loopback and not self.allow_loopback_target:
            return False, 403, f"forbidden loopback podIp: {raw_ip}"
        return True, 200, ""

    async def handle_gateway(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                head = await read_http_head(reader)
                if not head:
                    break
                first, headers = parse_http_head(head)
                parts = first.split(" ")
                if len(parts) < 3:
                    await send_json_response(writer, 400, "Bad Request", {"error": "malformed request"}, close=True)
                    break
                method, raw_target = parts[0].upper(), parts[1]
                parsed = urllib.parse.urlsplit(raw_target)
                path = parsed.path

                if method == "GET" and path in ("/livez", "/readyz"):
                    await send_simple_response(writer, 200, "OK", b"ok\n", close=False)
                    if (get_header(headers, "Connection") or "").lower() == "close":
                        break
                    continue

                is_ws = (get_header(headers, "Upgrade") or "").strip().lower() == "websocket"
                if is_ws:
                    raw_body = b""
                else:
                    try:
                        raw_body = await read_body_bytes(reader, headers, MAX_GATEWAY_BODY)
                    except ValueError as e:
                        await send_json_response(writer, 400, "Bad Request", {"error": str(e)}, close=True)
                        break

                ok, err = verify_admin_hmac(
                    self.agent_hmac_key,
                    method,
                    raw_target,
                    raw_body,
                    get_header(headers, "X-Sbx-Timestamp"),
                    get_header(headers, "X-Sbx-Signature"),
                )
                if not ok:
                    await send_json_response(writer, 401, "Unauthorized", {"error": err}, close=True)
                    break

                if method == "GET" and path == "/health":
                    await send_json_response(writer, 200, "OK", {"ok": True, "bootId": self.boot_id})
                    if (get_header(headers, "Connection") or "").lower() == "close":
                        break
                    continue

                m = GATEWAY_PATH_RE.match(path)
                if not m:
                    await send_json_response(writer, 404, "Not Found", {"error": "expected /pods/{podIp}/v1/{rest}"})
                    continue
                pod_ip = m.group(1)
                rest = m.group(2) or ""
                if ".." in rest or "\r" in rest or "\n" in rest:
                    await send_json_response(writer, 400, "Bad Request", {"error": "invalid target path"})
                    continue
                valid_ip, ip_status, ip_err = self._validate_target_pod_ip(pod_ip)
                if not valid_ip:
                    await send_json_response(
                        writer, ip_status, "Forbidden" if ip_status == 403 else "Bad Request", {"error": ip_err}
                    )
                    continue

                target_path = f"/v1{rest}"
                if parsed.query:
                    target_path = f"{target_path}?{parsed.query}"

                # Forward X-Sbx-Agent-Auth as Authorization (K8s pods/proxy strips Authorization)
                agent_auth = get_header(headers, "X-Sbx-Agent-Auth")
                caller_auth = get_header(headers, "Authorization")
                fwd_auth = agent_auth if agent_auth is not None else caller_auth

                skip_hdrs = {
                    "host",
                    "x-sbx-timestamp",
                    "x-sbx-signature",
                    "x-sbx-agent-auth",
                    "authorization",
                    "transfer-encoding",
                    "content-length",
                }
                if not is_ws:
                    skip_hdrs |= {"connection", "keep-alive", "proxy-connection", "upgrade"}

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
                        resp_head = await read_http_head(up_reader)
                        if not resp_head:
                            await send_json_response(
                                writer, 502, "Bad Gateway", {"error": "empty upgrade response from pod agent"}, close=True
                            )
                            break
                        status_line, resp_headers = parse_http_head(resp_head)
                        sp = status_line.split(" ", 2)
                        sc = int(sp[1]) if len(sp) >= 2 and sp[1].isdigit() else 502
                        writer.write(resp_head)
                        await writer.drain()
                        if sc == 101:
                            t1 = asyncio.create_task(pump_raw(reader, up_writer))
                            t2 = asyncio.create_task(pump_raw(up_reader, writer))
                            done, pending = await asyncio.wait([t1, t2], return_when=asyncio.FIRST_COMPLETED)
                            for p in pending:
                                p.cancel()
                            await asyncio.gather(*pending, return_exceptions=True)
                            for d in done:
                                _ = d.exception() if not d.cancelled() else None
                        else:
                            # Non-101 response to WS request: drain any response body
                            cl = get_header(resp_headers, "Content-Length")
                            if cl:
                                await copy_exactly(up_reader, writer, int(cl))
                        break

                    keep = await forward_http_response(method, up_reader, writer)
                    if not keep or (get_header(headers, "Connection") or "").lower() == "close":
                        break
                except Exception as e:
                    log("gateway forward error:", pod_ip, target_path, e)
                    await send_json_response(
                        writer, 502, "Bad Gateway", {"error": f"agent gateway error: {e}"}, close=True
                    )
                    break
                finally:
                    close_writer(up_writer)
        except Exception as e:
            log("gateway conn error:", e)
        finally:
            close_writer(writer)


# ---------------------------------------------------------------- Node-scoped K8s Pod Watch


def start_k8s_pod_watch(proxy: NodeProxy, stop_event: threading.Event, cfg: dict) -> threading.Thread | None:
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
    namespace = str(watch_cfg.get("namespace") or os.environ.get("POD_NAMESPACE") or "").strip()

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
        backoff = 0.5
        while not stop_event.is_set():
            conn: http.client.HTTPConnection | None = None
            try:
                tok = _read_token()
                headers = {"Accept": "application/json"}
                if tok:
                    headers["Authorization"] = f"Bearer {tok}"
                conn = _make_conn(timeout=15.0)
                conn.request("GET", f"/api/v1/namespaces/{ns}/pods?fieldSelector={field_sel}", headers=headers)
                resp = conn.getresponse()
                body = resp.read()
                conn.close()
                conn = None
                if resp.status != 200:
                    raise RuntimeError(f"k8s pod list HTTP {resp.status}")
                listed = json.loads(body.decode("utf-8"))
                rv = str((listed.get("metadata") or {}).get("resourceVersion") or "")
                for pod in listed.get("items") or []:
                    meta = pod.get("metadata") or {}
                    st = pod.get("status") or {}
                    proxy.evict_for_pod_event(
                        "MODIFIED",
                        str(meta.get("name") or ""),
                        str(meta.get("uid") or ""),
                        str(st.get("podIP") or ""),
                        str(st.get("phase") or ""),
                    )

                watch_path = (
                    f"/api/v1/namespaces/{ns}/pods?watch=true&fieldSelector={field_sel}"
                    f"&allowWatchBookmarks=true&timeoutSeconds=240"
                )
                if rv:
                    watch_path += f"&resourceVersion={urllib.parse.quote(rv, safe='')}"
                conn = _make_conn(timeout=300.0)
                conn.request("GET", watch_path, headers=headers)
                wresp = conn.getresponse()
                if wresp.status != 200:
                    wresp.read()
                    raise RuntimeError(f"k8s pod watch HTTP {wresp.status}")
                backoff = 0.5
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
                    if ev_type == "BOOKMARK":
                        continue
                    obj = ev.get("object")
                    if not isinstance(obj, dict):
                        continue
                    meta = obj.get("metadata") or {}
                    st = obj.get("status") or {}
                    proxy.evict_for_pod_event(
                        ev_type,
                        str(meta.get("name") or ""),
                        str(meta.get("uid") or ""),
                        str(st.get("podIP") or ""),
                        str(st.get("phase") or ""),
                    )
            except Exception as e:
                if not stop_event.is_set():
                    log("k8s pod-watch error (retrying):", e)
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
    log("started node-scoped k8s pod watch for node", node_name)
    return t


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

    # All 4 listeners accept raw TCP; edge and egress upgrade to TLS ONLY AFTER peer_ip lookup!
    edge_srv = await asyncio.start_server(proxy.handle_edge, listen, edge_port, ssl=None, limit=HEAD_LIMIT)
    egress_srv = await asyncio.start_server(proxy.handle_egress, listen, egress_port, ssl=None, limit=HEAD_LIMIT)
    admin_srv = await asyncio.start_server(proxy.handle_admin, admin_listen, admin_port, ssl=None, limit=HEAD_LIMIT)
    gw_srv = await asyncio.start_server(proxy.handle_gateway, gateway_listen, gateway_port, ssl=None, limit=HEAD_LIMIT)

    actual_edge_port = edge_srv.sockets[0].getsockname()[1]
    actual_egress_port = egress_srv.sockets[0].getsockname()[1]
    actual_admin_port = admin_srv.sockets[0].getsockname()[1]
    actual_gw_port = gw_srv.sockets[0].getsockname()[1]

    stop_event = threading.Event()
    stop_async = asyncio.Event()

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
                proxy.reap_expired()

    reaper = asyncio.create_task(reaper_task())
    start_k8s_pod_watch(proxy, stop_event, cfg)

    ready_file = cfg.get("ready_file")
    if isinstance(ready_file, str) and ready_file:
        tmp_ready = f"{ready_file}.tmp"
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
        for srv in (edge_srv, egress_srv, admin_srv, gw_srv):
            srv.close()
        await asyncio.gather(*(srv.wait_closed() for srv in (edge_srv, egress_srv, admin_srv, gw_srv)), return_exceptions=True)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: node-proxy.py <config.json>")
    asyncio.run(run_node_proxy(sys.argv[1]))
