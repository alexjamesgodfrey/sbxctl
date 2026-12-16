"""sbx edge sidecar: AWS credentials at the network boundary.

Runs in a sidecar of the sandbox (a Modal sidecar container, or the provider's equivalent) that
holds the AWS credentials: preferably an IAM role it assumes with the identity token the
provider gives the sidecar (so no AWS key is stored anywhere), or static keys from a provider
secret. The main container never has either: its SDKs sign requests with placeholder keys, and this process

  1. receives connections for intercepted domains (default *.amazonaws.com): the main
     container resolves those names to this sidecar (libnss_sbx + /etc/hosts);
  2. terminates TLS for those hosts with certificates from a name-constrained CA that the
     main container trusts;
  3. throws away the placeholder SigV4 signature, re-signs the request with the real keys,
     and forwards it to the real AWS endpoint.

Not supported yet (the request fails with 501 and a message): presigned URLs, and S3's
signed streaming uploads (STREAMING-AWS4-HMAC-SHA256-PAYLOAD), which current SDKs only use over plain HTTP.

It also gives each person their own GitHub token (SBX_GITHUB_DOMAINS, plugins/github): a request
to GitHub whose credentials are a person's placeholder (sbx-gh-<account>) leaves with that
person's token instead. Tokens come from the environment (SBX_GH_TOKEN_<ACCOUNT>, from provider
secrets) or from /run/edge/people/<account>.json, written when someone connects.
"""

from __future__ import annotations

import socket

_EARLY_SOCK: socket.socket | None = None
if __name__ == "__main__":
    _s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        _s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        _s.bind(("0.0.0.0", 443))
        _s.listen(128)
        _EARLY_SOCK = _s
    except OSError:
        _s.close()

import asyncio
import base64
import datetime as dt
import json
import hashlib
import hmac
import logging
import os
import posixpath
import re
import ssl
import tempfile
import xml.etree.ElementTree as ET
from urllib.parse import quote, unquote

from aiohttp import ClientSession, ClientTimeout, TCPConnector, web
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

log = logging.getLogger("edge")
logging.basicConfig(level=logging.INFO, format="%(asctime)s edge %(message)s")

INTERCEPT = [d.strip().lower().lstrip(".") for d in os.environ.get("SBX_INTERCEPT", "amazonaws.com").split(",") if d.strip()]
HOP = {"connection", "keep-alive", "proxy-connection", "transfer-encoding", "te", "trailer", "upgrade", "expect"}
# The access key id the sandbox is given. Only requests signed with it are re-signed as the
# sandbox's role. Anything signed with another key (credentials the sandbox obtained for itself,
# e.g. from sts:AssumeRole, or a URL presigned by AWS such as an ECR layer download) is real
# already and passes through untouched.
PLACEHOLDER_AKID = os.environ.get("SBX_PLACEHOLDER_AKID", "AKIASBXPLACEHOLDER00")
PRESIGNED_RE = re.compile(r"(?:^|&)X-Amz-Credential=([^%/&]+)", re.I)
AUTH_RE = re.compile(r"Credential=([^/]+)/(\d{8})/([^/]+)/([^/]+)/aws4_request,\s*SignedHeaders=([^,]+),\s*Signature=([0-9a-f]+)")


GITHUB = [d.strip().lower().lstrip(".") for d in os.environ.get("SBX_GITHUB_DOMAINS", "").split(",") if d.strip()]
PERSON_RE = re.compile(r"sbx-gh-([a-z_][a-z0-9_-]{0,31})")


def on_github(host: str) -> bool:
    host = host.rstrip(".").lower()
    return any(host == d or host.endswith("." + d) for d in GITHUB)


def person_token(person: str) -> tuple[str | None, str]:
    try:
        with open(f"/run/edge/people/{person}.json") as f:
            found = json.load(f)
        return found["token"], found.get("login") or "x-access-token"
    except (OSError, ValueError, KeyError):
        pass
    key = re.sub(r"[^A-Z0-9]", "_", person.upper())
    return os.environ.get(f"SBX_GH_TOKEN_{key}"), os.environ.get(f"SBX_GH_LOGIN_{key}") or "x-access-token"


def github_auth(auth: str) -> tuple[str | None, str | None]:
    """The Authorization to send for a person's placeholder: (header, person). (None, person)
    when that person's token is not here; (None, None) when it holds no placeholder."""
    scheme, _, value = auth.strip().partition(" ")
    if scheme.lower() == "basic":
        try:
            user, _, password = base64.b64decode(value).decode().partition(":")
        except ValueError:
            return None, None
        m = PERSON_RE.fullmatch(password) or PERSON_RE.fullmatch(user)
        if not m:
            return None, None
        token, login = person_token(m.group(1))
        return (("Basic " + base64.b64encode(f"{login}:{token}".encode()).decode()) if token else None), m.group(1)
    if scheme.lower() in ("bearer", "token"):
        m = PERSON_RE.fullmatch(value.strip())
        if not m:
            return None, None
        token, _ = person_token(m.group(1))
        return (f"{scheme} {token}" if token else None), m.group(1)
    return None, None


# AWS services the edge signs nothing for (SBX_AWS_DENY, by the service names requests are signed
# for, or their hosts begin with): Amazon Bedrock unless the profile asks for it.
DENY = [d.strip().lower() for d in os.environ.get("SBX_AWS_DENY", "").split(",") if d.strip()]


def denied(host: str, service: str = "") -> bool:
    host = host.rstrip(".").lower()
    service = service.lower()
    return any(service.startswith(d) or host.startswith(d + ".") or host.startswith(d + "-") for d in DENY)


def intercepted(host: str) -> bool:
    host = host.rstrip(".").lower()
    # EKS cluster Kubernetes API servers (<id>.<cell>.<region>.eks.amazonaws.com) present a
    # cluster-private CA and bearer-token auth (not SigV4), so never edge-intercept them.
    if host.endswith((".eks.amazonaws.com", ".eks.amazonaws.com.cn")):
        return False
    return any(host == d or host.endswith("." + d) for d in INTERCEPT)


def my_ip() -> str:
    try:
        return socket.gethostbyname(socket.gethostname())
    except OSError:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))
        return s.getsockname()[0]


# ---------------------------------------------------------------- TLS

class Certs:
    def __init__(self, ca_key_pem: str, ca_cert_pem: str) -> None:
        self.ca_key = serialization.load_pem_private_key(ca_key_pem.encode(), None)
        self.ca_cert = x509.load_pem_x509_certificate(ca_cert_pem.encode())
        self.ctx: dict[str, ssl.SSLContext] = {}
        self.dir = tempfile.mkdtemp(prefix="edge-certs-")

    def context_for(self, host: str) -> ssl.SSLContext:
        host = host.lower()
        if host in self.ctx:
            return self.ctx[host]
        key = ec.generate_private_key(ec.SECP256R1())
        now = dt.datetime.now(dt.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            # CommonName is capped at 64 chars (long S3 bucket hosts exceed it); the SAN is what counts.
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)] if len(host) <= 64 else []))
            .issuer_name(self.ca_cert.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(hours=1))
            .not_valid_after(now + dt.timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(self.ca_key, hashes.SHA256())
        )
        base = os.path.join(self.dir, re.sub(r"[^a-z0-9.-]", "_", host))
        with open(base + ".pem", "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
            f.write(self.ca_cert.public_bytes(serialization.Encoding.PEM))
        with open(base + ".key", "wb") as f:
            f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.set_alpn_protocols(["http/1.1"])
        ctx.load_cert_chain(base + ".pem", base + ".key")
        self.ctx[host] = ctx
        return ctx

    def server_context(self) -> ssl.SSLContext:
        base = self.context_for(INTERCEPT[0])  # default cert when SNI is missing

        def sni(sslobj: ssl.SSLObject, name: str | None, _ctx: ssl.SSLContext) -> None:
            if name and intercepted(name):
                try:
                    sslobj.context = self.context_for(name)
                except Exception as e:  # noqa: BLE001
                    log.warning("cert for %s failed: %s", name, e)

        base.sni_callback = sni
        return base


# ---------------------------------------------------------------- SigV4

def _hmac(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode(), hashlib.sha256).digest()


def _enc(s: str) -> str:
    return quote(s, safe="-_.~")


def canonical_query(raw: str) -> str:
    pairs = []
    for part in raw.split("&") if raw else []:
        if not part:
            continue
        k, _, v = part.partition("=")
        pairs.append((_enc(unquote(k)), _enc(unquote(v))))
    return "&".join(f"{k}={v}" for k, v in sorted(pairs))


def canonical_uri(raw_path: str, service: str) -> str:
    if service == "s3":
        return raw_path or "/"
    path = posixpath.normpath(raw_path) if raw_path else "/"
    if raw_path.endswith("/") and path != "/":
        path += "/"
    if path.startswith("//"):
        path = "/" + path.lstrip("/")
    return quote(path, safe="/~")


def sign(method: str, raw_path: str, raw_query: str, headers: dict[str, str], signed: list[str],
         payload_hash: str, service: str, region: str, akid: str, secret: str) -> str:
    amz_date = headers["x-amz-date"]
    date = amz_date[:8]
    canon_headers = "".join(f"{h}:{' '.join(headers[h].strip().split())}\n" for h in signed)
    creq = "\n".join([method, canonical_uri(raw_path, service), canonical_query(raw_query), canon_headers, ";".join(signed), payload_hash])
    scope = f"{date}/{region}/{service}/aws4_request"
    sts = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(creq.encode()).hexdigest()])
    k = _hmac(_hmac(_hmac(_hmac(("AWS4" + secret).encode(), date), region), service), "aws4_request")
    sig = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
    return f"AWS4-HMAC-SHA256 Credential={akid}/{scope}, SignedHeaders={';'.join(signed)}, Signature={sig}"


# ---------------------------------------------------------------- proxy

def aws_error(status: int, code: str, message: str) -> web.Response:
    """An error shaped like AWS's, so SDKs and the CLI print the message."""
    from xml.sax.saxutils import escape  # noqa: PLC0415

    body = (f"<ErrorResponse><Error><Type>Sender</Type><Code>{code}</Code>"
            f"<Message>{escape(message)}</Message></Error><RequestId>sbx-edge</RequestId></ErrorResponse>")
    return web.Response(status=status, text=body, content_type="text/xml")


STS_NS = {"s": "https://sts.amazonaws.com/doc/2011-06-15/"}


def parse_assume_role(xml_text: str) -> tuple[str, str, str, dt.datetime]:
    """Credentials from an AssumeRoleWithWebIdentity response."""
    root = ET.fromstring(xml_text)
    c = root.find(".//s:Credentials", STS_NS)
    if c is None:
        raise RuntimeError(f"no credentials in STS response: {xml_text[:300]}")
    get = lambda tag: c.findtext(f"s:{tag}", namespaces=STS_NS)  # noqa: E731
    exp = dt.datetime.fromisoformat(get("Expiration").replace("Z", "+00:00"))
    return get("AccessKeyId"), get("SecretAccessKey"), get("SessionToken"), exp


class Credentials:
    """Either static keys from the environment, or (preferred) an IAM role assumed with this
    sidecar's OIDC identity token, refreshed before it expires. No long-lived AWS key exists."""

    def __init__(self) -> None:
        self.role = os.environ.get("AWS_ROLE_ARN") or None
        self.region = os.environ.get("AWS_REGION", "us-east-1")
        self.session_name = re.sub(r"[^\w+=,.@-]", "-", f"sbx-{os.environ.get('SBX_NAME', 'edge')}")[:64]
        self.lock = asyncio.Lock()
        if self.role:
            self.akid = self.secret = self.token = None
            self.expires = dt.datetime.fromtimestamp(0, dt.timezone.utc)
        else:
            self.akid = os.environ["AWS_ACCESS_KEY_ID"]
            self.secret = os.environ["AWS_SECRET_ACCESS_KEY"]
            self.token = os.environ.get("AWS_SESSION_TOKEN") or None
            self.expires = None

    async def get(self, session: ClientSession) -> tuple[str, str, str | None]:
        if self.role:
            async with self.lock:
                if dt.datetime.now(dt.timezone.utc) > self.expires - dt.timedelta(minutes=10):
                    await self._assume(session)
        return self.akid, self.secret, self.token  # type: ignore[return-value]

    async def _assume(self, session: ClientSession) -> None:
        # The provider says where this sidecar's identity token is: a file it keeps fresh
        # (SBX_IDENTITY_TOKEN_FILE), or Modal's own variables.
        path = os.environ.get("SBX_IDENTITY_TOKEN_FILE") or os.environ.get("MODAL_IDENTITY_TOKEN_FILE")
        token = open(path).read().strip() if path and os.path.exists(path) else os.environ["MODAL_IDENTITY_TOKEN"]
        form = {
            "Action": "AssumeRoleWithWebIdentity", "Version": "2011-06-15", "RoleArn": self.role,
            "RoleSessionName": self.session_name, "WebIdentityToken": token, "DurationSeconds": "3600",
        }
        async with session.post(f"https://sts.{self.region}.amazonaws.com/", data=form) as r:
            body = await r.text()
            if r.status != 200:
                raise RuntimeError(f"AssumeRoleWithWebIdentity failed ({r.status}): {body[:400]}")
        self.akid, self.secret, self.token, self.expires = parse_assume_role(body)
        log.info("assumed %s as %s until %s", self.role, self.session_name, self.expires.isoformat())


class Gateway:
    def __init__(self) -> None:
        self.creds = Credentials()
        self.session: ClientSession | None = None

    async def start(self) -> None:
        self.session = ClientSession(
            connector=TCPConnector(limit=256, ttl_dns_cache=60),
            timeout=ClientTimeout(total=None, sock_connect=30),
            auto_decompress=False,
        )

    async def handle(self, request: web.Request) -> web.StreamResponse:
        host = (request.headers.get("Host") or request.host or "").split(":")[0].lower()
        if not intercepted(host):
            return web.Response(status=421, text=f"sbx edge: {host} is not an intercepted host\n")
        if denied(host):
            return aws_error(403, "SbxEdgeServiceOff", f"sbx edge: {host} is off for this sandbox (Amazon Bedrock is used only where a profile sets aws.bedrock = true)")
        raw = request.raw_path
        raw_path, _, raw_query = raw.partition("?")
        auth = request.headers.get("Authorization", "")
        presigned = PRESIGNED_RE.search(raw_query)
        if presigned and presigned.group(1) == PLACEHOLDER_AKID:
            return web.Response(status=501, text="sbx edge: presigned URLs made inside the sandbox are not supported yet\n")

        out = {k: v for k, v in request.headers.items() if k.lower() not in HOP}
        body: object = request.content if request.body_exists else None

        m = AUTH_RE.search(auth)
        if on_github(host):
            m = None
            if auth:
                swapped, person = github_auth(auth)
                if person and not swapped:
                    return web.Response(status=401, text=f"sbx edge: no GitHub token for {person} here; they connect with `sbx up` from their machine, signed in to gh\n")
                if swapped:
                    for k in list(out):
                        if k.lower() == "authorization":
                            del out[k]
                    out["Authorization"] = swapped
            service = "github"
        elif m and m.group(1) == PLACEHOLDER_AKID:
            _, _, region, service, signed_hdrs, _ = m.groups()
            if denied(host, service):
                return aws_error(403, "SbxEdgeServiceOff", f"sbx edge: {service} is off for this sandbox (Amazon Bedrock is used only where a profile sets aws.bedrock = true)")
            payload_hash = request.headers.get("x-amz-content-sha256")
            if payload_hash and payload_hash.startswith("STREAMING-AWS4-HMAC-SHA256"):
                return web.Response(status=501, text="sbx edge: signed streaming uploads are not supported; use HTTPS (the default) so the SDK sends unsigned trailers\n")
            try:
                akid, secret, token = await self.creds.get(self.session)  # type: ignore[arg-type]
            except Exception as e:  # noqa: BLE001
                log.warning("credentials unavailable: %s", e)
                return aws_error(503, "SbxEdgeCredentialsUnavailable", f"sbx edge could not get AWS credentials: {e}")
            if not payload_hash:
                data = await request.read()
                payload_hash = hashlib.sha256(data).hexdigest()
                body = data
            for k in list(out):
                if k.lower() in ("authorization", "x-amz-security-token", "x-amz-date"):
                    del out[k]
            out["X-Amz-Date"] = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            if token:
                out["X-Amz-Security-Token"] = token
            lower = {k.lower(): v for k, v in out.items()}
            lower["host"] = host
            signed = set(signed_hdrs.split(";")) - HOP
            signed |= {"host", "x-amz-date"}
            if token:
                signed.add("x-amz-security-token")
            signed = sorted(h for h in signed if h in lower)
            out["Authorization"] = sign(request.method, raw_path, raw_query, lower, signed, payload_hash, service, region, akid, secret)
        else:
            service = "passthrough" if (m or presigned) else "-"

        assert self.session is not None
        try:
            async with self.session.request(
                request.method, f"https://{host}{raw}", headers=out, data=body,
                allow_redirects=False, skip_auto_headers={"Accept-Encoding", "User-Agent", "Content-Type"},
            ) as up:
                resp = web.StreamResponse(status=up.status, reason=up.reason)
                for k, v in up.headers.items():
                    if k.lower() not in HOP:
                        resp.headers.add(k, v)
                await resp.prepare(request)
                async for chunk in up.content.iter_any():
                    await resp.write(chunk)
                await resp.write_eof()
                log.info("%s %s %s%s -> %s", service, request.method, host, raw_path[:80], up.status)
                return resp
        except Exception as e:  # noqa: BLE001
            log.warning("upstream error %s %s: %s", host, raw_path[:80], e)
            return web.Response(status=502, text=f"sbx edge: upstream error: {e}\n")


async def main() -> None:
    ip = my_ip()
    certs = Certs(os.environ["SBX_CA_KEY"], os.environ["SBX_CA_CERT"])

    gw = Gateway()
    await gw.start()
    app = web.Application(client_max_size=0)
    app.router.add_route("*", "/{tail:.*}", gw.handle)
    # Bodies go on as they came: a compressed one (git sends gzip) is forwarded still compressed.
    runner = web.AppRunner(app, access_log=None, handle_signals=True, auto_decompress=False)
    await runner.setup()
    if _EARLY_SOCK is not None:
        _EARLY_SOCK.setblocking(False)
        await web.SockSite(runner, _EARLY_SOCK, ssl_context=certs.server_context()).start()
    else:
        await web.TCPSite(runner, "0.0.0.0", 443, ssl_context=certs.server_context()).start()
    await web.TCPSite(runner, "127.0.0.1", 8080).start()  # plain HTTP for local health checks only
    if "github.com" in GITHUB:
        async def _warm_github() -> None:
            try:
                certs.context_for("github.com")
                assert gw.session is not None
                async with gw.session.head("https://github.com/", allow_redirects=False):
                    pass
            except Exception:  # noqa: BLE001
                pass

        asyncio.create_task(_warm_github())
    log.info("ready ip=%s intercept=%s", ip, INTERCEPT)
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main())
