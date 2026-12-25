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

With a role per person (SBX_AWS_ROLE_PER_PERSON, an ARN with {person}), the keys are the
sandbox's maker's: their own role, assumed at STS with the control plane's identity of the
sandbox. A sandbox acts as its maker only (everyone in it has sudo, so nothing here tells people
apart): the account of someone let in signs with the visitor placeholder, which is refused.

Not supported yet (the request fails with 501 and a message): presigned URLs, and S3's
signed streaming uploads (STREAMING-AWS4-HMAC-SHA256-PAYLOAD), which current SDKs only use over plain HTTP.

It also holds the maker's own GitHub token (SBX_GITHUB_DOMAINS, plugins/github, per person): a
request to GitHub whose credentials are the maker's placeholder (sbx-gh-<account>) leaves with
their token, from the environment (SBX_GH_TOKEN_<ACCOUNT>, their provider secret). Anyone else's
placeholder (someone let in to another's sandbox) is refused: a sandbox acts as its maker only.

And it holds other services' tokens for the sandbox, got by token exchange (SBX_EDGE_EXCHANGES,
EdgeExchange in sbxctl's plugin API): it asks the control plane for the sandbox's identity token
(SBX_IDENTITY_URL, with its own SBX_EDGE_TOKEN, which the sandbox never has), trades it at the
service's RFC 8693 token endpoint for the service's own short-lived token, and puts that in the
header of every request to the exchange's domains, in place of what the sandbox sent. Tokens are
kept in memory only, refreshed before they run out, and never logged. They are the maker's only:
a request whose header holds a placeholder (an unsigned JWT, `<b64>.<b64>.placeholder`) naming
anyone else in its `sbx_person` is refused. An exchange may name a `resource` (RFC 8693's, sent
with the exchange: which of the service's tokens) and a `basicUser`, for a service that takes the
token as a Basic password too (GitHub, from an identity broker, plugins/github `broker`): only a
request whose Authorization holds a placeholder (`sbx-gh-<account>` as git's password or gh's
token, or an unsigned JWT one) gets the token, as Basic <basicUser>:<token> when it sent Basic and
with the scheme it sent (`token`, `Bearer`) otherwise; anything else goes as it was. When the
service refuses the exchange, the sandbox's request is answered 403 with its error_description
(what the person should do, such as link their account), and asked again within a minute.

With the one store of sandbox secrets (sbxctl's [sandbox_secrets] store), no provider gives this
process a secret. It fetches what its sandbox is given from the control plane when it starts
(SBX_SECRETS_URL, with SBX_EDGE_TOKEN, which names them: SBX_EDGE_SECRETS), before it serves
anything (its CA is one of them; asked again quickly for two minutes at most, then it stops and
says why), again every few minutes and whenever a service refuses what it added, so that a
rotated value is used, and again within a minute after a fetch that failed. Values are kept in memory only, never written anywhere and never logged:
its CA, the maker's GitHub token, static AWS keys, and the headers of rules with a secret
(SBX_EDGE_HEADERS: a domain, its headers with $KEY from the secret, and the secret), which it
adds to requests to that domain itself, in place of the provider.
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
import time
import xml.etree.ElementTree as ET
from urllib.parse import quote, unquote

from aiohttp import ClientSession, ClientTimeout, TCPConnector, web
from cryptography import x509
from yarl import URL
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


def secret_value(key: str) -> str | None:
    """A key of the sandbox's secrets: from the one store (fetched, in memory), else as a provider
    gave it, in the environment."""
    if STORE is not None:
        found = STORE.value(key)
        if found is not None:
            return found
    return os.environ.get(key) or None


def person_token(person: str) -> tuple[str | None, str]:
    """The GitHub token of the account a placeholder names: the maker's only (a sandbox acts as
    its maker), from their secret (SBX_GH_TOKEN_<ACCOUNT>)."""
    key = re.sub(r"[^A-Z0-9]", "_", person.upper())
    return secret_value(f"SBX_GH_TOKEN_{key}"), secret_value(f"SBX_GH_LOGIN_{key}") or "x-access-token"


def github_auth(auth: str) -> tuple[str | None, str | None]:
    """The Authorization to send for a placeholder: (header, person). (None, person) when that
    person's token is not here (a visitor's: refused); (None, None) when it holds no placeholder."""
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


# A host name as the edge sends to it: letters, digits, - and _, in labels (S3 bucket hosts have _).
HOST_RE = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,62})(?:\.[a-z0-9_](?:[a-z0-9_-]{0,62}))*\.?")


def good_target(method: str, raw: str) -> bool:
    """Only a path is a target here (origin-form), or `OPTIONS *`: never a URL of its own
    (`GET pany://api.acme.com/...`), which would send what the edge adds to another host."""
    return raw.startswith("/") or (method == "OPTIONS" and raw == "*")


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
        # The default certificate, for when SNI is missing. An edge that intercepts no names has one
        # too (its own name): it stays up all the same.
        base = self.context_for(INTERCEPT[0] if INTERCEPT else "edge")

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
            # None at all (SBX_AWS_OFF: an edge for exchanges only): nothing is signed.
            self.akid = os.environ.get("AWS_ACCESS_KEY_ID") or None
            self.secret = os.environ.get("AWS_SECRET_ACCESS_KEY") or None
            self.token = os.environ.get("AWS_SESSION_TOKEN") or None
            self.expires = None

    async def get(self, session: ClientSession) -> tuple[str, str, str | None]:
        if not self.role and STORE is not None and STORE.on:
            # Static keys from the one store: as it holds them now (they may have been rotated).
            self.akid, self.secret, self.token = (secret_value("AWS_ACCESS_KEY_ID"), secret_value("AWS_SECRET_ACCESS_KEY"),
                                                  secret_value("AWS_SESSION_TOKEN"))
        if not self.role and not (self.akid and self.secret):
            raise RuntimeError("this sandbox has no AWS access")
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


# ---------------------------------------------------------------- a role per person

STS_AUDIENCE = "sts.amazonaws.com"


def sts_why(status: int, text: str) -> str:
    """What STS said, its error code and message only (they hold nothing secret)."""
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return f"HTTP {status}"
    code = next((e.text for e in root.iter() if e.tag.endswith("Code")), None)
    message = next((e.text for e in root.iter() if e.tag.endswith("Message")), None)
    return f"HTTP {status}" + (f": {code}" if code else "") + (f": {message[:300]}" if message else "")


# How long a refusal (the control plane gave no identity, STS refused the role, a service refused
# the exchange) is remembered, so every request doesn't ask again.
REFUSAL_SECONDS = 45.0
# What the account of someone let in to another's sandbox signs AWS requests with: never anyone's role.
VISITOR_AKID = "AKIASBXVISITOR000000"
# What a visitor is told, for AWS, GitHub and exchanges alike.
NOT_YOUR_SANDBOX = ("a sandbox acts as its maker only: your own credentials are not used in someone else's sandbox "
                    "(everyone in it has sudo); use a sandbox of your own")


class RoleRefused(Exception):
    """STS would not let the maker assume their role (they have none, or it trusts not them)."""


class MakerRole:
    """A role per person (SBX_AWS_ROLE_PER_PERSON, with {person}), which in a sandbox is its
    maker's only: everyone in it has sudo, so nothing here tells people apart. Assumed with the
    control plane's identity of this sandbox (audience sts.amazonaws.com, with the edge's own
    token), kept in memory and assumed again when a fifth of its life is left."""

    def __init__(self) -> None:
        self.template = os.environ.get("SBX_AWS_ROLE_PER_PERSON") or None
        # Asked for: then it is that or nothing, never the shared credentials instead.
        self.asked = self.template is not None
        self.region = os.environ.get("AWS_REGION", "us-east-1")
        # STS's regional endpoint, unless told another (a test's).
        self.sts = os.environ.get("SBX_STS_ENDPOINT") or f"https://sts.{self.region}.amazonaws.com/"
        self.sandbox = os.environ.get("SBX_NAME", "edge")
        self.url = os.environ.get("SBX_IDENTITY_URL", "")
        self.token = os.environ.get("SBX_EDGE_TOKEN", "")
        if self.template and (not self.url or not self.token):
            log.warning("a role per person is off: no SBX_IDENTITY_URL or SBX_EDGE_TOKEN")
            self.template = None
        self.owner = token_owner(self.token)
        self.held: tuple[str, str, str, float, float] | None = None
        self.lock = asyncio.Lock()
        # The last refusal: (until, what was raised).
        self.refused: tuple[float, Exception] | None = None

    @property
    def on(self) -> bool:
        return self.template is not None

    @property
    def role(self) -> str:
        return self.template.replace("{person}", self.owner)  # type: ignore[union-attr]

    @property
    def session_name(self) -> str:
        return re.sub(r"[^\w+=,.@-]", "-", f"sbx-{self.owner}-{self.sandbox}")[:64]

    async def get(self, session: ClientSession) -> tuple[str, str, str]:
        held = self.held
        if held and time.monotonic() < held[4]:
            return held[0], held[1], held[2]
        async with self.lock:
            held = self.held
            if held and time.monotonic() < held[4]:
                return held[0], held[1], held[2]
            if self.refused and time.monotonic() < self.refused[0]:
                raise self.refused[1]
            try:
                await self._assume(session)
            except (RoleRefused, RuntimeError) as e:
                self.refused = (time.monotonic() + REFUSAL_SECONDS, e)
                raise
            self.refused = None
            held = self.held
            return held[0], held[1], held[2]  # type: ignore[index]

    async def _assume(self, session: ClientSession) -> None:
        who = self.owner
        async with session.post(
            self.url, json={"audience": STS_AUDIENCE}, headers={"Authorization": f"Bearer {self.token}"},
            allow_redirects=False, timeout=ClientTimeout(total=20),
        ) as r:
            text = await r.text()
            if r.status != 200:
                raise RuntimeError(f"the control plane gave no identity token for {who} ({_why(r.status, text)})")
            identity = json.loads(text)["token"]
        role = self.role
        form = {
            "Action": "AssumeRoleWithWebIdentity", "Version": "2011-06-15", "RoleArn": role,
            "RoleSessionName": self.session_name, "WebIdentityToken": identity, "DurationSeconds": "3600",
        }
        async with session.post(self.sts, data=form, timeout=ClientTimeout(total=20)) as r:
            body = await r.text()
            if r.status != 200:
                why = sts_why(r.status, body)
                if r.status in (400, 403):
                    raise RoleRefused(f"{who} has no AWS role here: STS refused {role} ({why})")
                raise RuntimeError(f"STS gave no credentials for {who} ({why})")
        akid, secret, token, expires = parse_assume_role(body)
        life = max((expires - dt.datetime.now(dt.timezone.utc)).total_seconds(), 60.0)
        now = time.monotonic()
        self.held = (akid, secret, token, now + life, now + life * 0.8)
        log.info("assumed %s as %s for %ds", role, self.session_name, int(life))


# ---------------------------------------------------------------- token exchange

TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
JWT_TYPE = "urn:ietf:params:oauth:token-type:jwt"
# A request whose body is at most this is read whole, so it can be sent again after a 401.
MAX_RETRY_BODY = 1 << 20
PERSON_NAME_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
PLACEHOLDER_RE = re.compile(r"(?:^|\s)([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.placeholder\s*$")


def _b64json(part: str) -> dict:
    found = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    return found if isinstance(found, dict) else {}


def placeholder_person(value: str) -> str | None:
    """The person a placeholder in a header names (its `sbx_person`), or None."""
    m = PLACEHOLDER_RE.search(value or "")
    if not m:
        return None
    try:
        person = _b64json(m.group(2)).get("sbx_person")
    except (ValueError, TypeError):
        return None
    return person if isinstance(person, str) and PERSON_NAME_RE.fullmatch(person) else None


def token_owner(edge_token: str) -> str:
    """Whom an edge token acts for (its `owner`). Read, not checked: the control plane checks it."""
    try:
        owner = _b64json(edge_token.split(".")[1]).get("owner")
    except (ValueError, TypeError, IndexError):
        return ""
    return owner if isinstance(owner, str) else ""


class NotTheMaker(Exception):
    """A placeholder naming someone other than the sandbox's maker: a visitor (NOT_YOUR_SANDBOX)."""


def load_exchanges() -> list[dict]:
    raw = os.environ.get("SBX_EDGE_EXCHANGES", "").strip()
    if not raw:
        return []
    found = []
    for one in json.loads(raw):
        found.append({
            "id": str(one["id"]),
            "domains": [d.strip().lower().strip(".") for d in one["domains"] if d.strip()],
            "tokenEndpoint": str(one["tokenEndpoint"]),
            "audience": str(one["audience"]),
            "header": str(one.get("header") or "Authorization"),
            "format": str(one.get("format") or "Bearer {token}"),
            "resource": str(one["resource"]) if one.get("resource") else None,
            "basicUser": str(one["basicUser"]) if one.get("basicUser") else None,
        })
    return found


def _why(status: int, text: str) -> str:
    """What a failed answer says, without anything that could be a token: its error fields only."""
    try:
        body = json.loads(text)
    except ValueError:
        return f"HTTP {status}"
    if not isinstance(body, dict):
        return f"HTTP {status}"
    said = [str(body[k])[:500] for k in ("error", "error_description") if isinstance(body.get(k), str)]
    return f"HTTP {status}" + (f": {' '.join(said)}" if said else "")


class ExchangeRefused(RuntimeError):
    """The service refused the exchange (a 4xx, such as invalid_grant): what it said is for the
    person to act on, and is not asked again in a hurry."""


# After a refusal, how long the background refresh waits at most before asking again: a person who
# hasn't linked their account doesn't make every sandbox ask each minute. A request asks again once
# REFUSAL_SECONDS have passed, so one who just linked theirs is served within a minute.
REFUSED_BACKOFF_MAX = 300.0
# How soon after a 401 made the edge get a new token another 401 may: a service that keeps
# refusing does not make every request trade the identity again.
RENEW_AFTER_401 = 30.0


def placeholder_auth(value: str) -> tuple[str | None, str | None]:
    """For an exchange with basicUser: how the sandbox sent a placeholder in Authorization ("Basic",
    or the word before a token: "token", "Bearer") and whose it is (None for an unsigned JWT
    placeholder naming no one). (None, None) when it sent no placeholder."""
    scheme, _, rest = (value or "").strip().partition(" ")
    rest = rest.strip()
    if not scheme or not rest:
        return None, None
    if scheme.lower() == "basic":
        try:
            user, _, password = base64.b64decode(rest, validate=True).decode().partition(":")
        except ValueError:
            return None, None
        m = PERSON_RE.fullmatch(password) or PERSON_RE.fullmatch(user)
        if m:
            return "Basic", m.group(1)
        if PLACEHOLDER_RE.search(password):
            return "Basic", placeholder_person(password)
        return None, None
    m = PERSON_RE.fullmatch(rest)
    if m:
        return scheme, m.group(1)
    if PLACEHOLDER_RE.search(rest) and " " not in rest:
        return scheme, placeholder_person(rest)
    return None, None


class TokenSource:
    """One exchange's token: the sandbox's identity from the control plane, traded at the service.
    Kept in memory, refreshed in the background at 80% of its life, and at once after a 401."""

    def __init__(self, exchange: dict, identity_url: str, edge_token: str) -> None:
        self.exchange = exchange
        self.id = exchange["id"]
        self.identity_url = identity_url
        self.edge_token = edge_token
        self.token: str | None = None
        self.expires_at = 0.0
        self.refresh_at = 0.0
        # How long before it runs out a token is no longer handed out.
        self.margin = 15.0
        self.lock = asyncio.Lock()
        # The last refusal: (until, what was raised), so a request doesn't ask again.
        self.refused: tuple[float, Exception] | None = None
        # When a 401 last made it get a new token.
        self.renewed_for_401 = float("-inf")

    def header_value(self, token: str, form: str | None = None) -> str:
        """The header for this token: as the sandbox sent its placeholder (`form`, with basicUser),
        else the exchange's format."""
        user = self.exchange.get("basicUser")
        if user and form:
            if form.lower() == "basic":
                return "Basic " + base64.b64encode(f"{user}:{token}".encode()).decode()
            return f"{form} {token}"
        return self.exchange["format"].replace("{token}", token)

    def _good(self) -> bool:
        return self.token is not None and time.monotonic() < self.expires_at - self.margin

    async def _fetch(self, session: ClientSession) -> None:
        async with session.post(
            self.identity_url, json={"audience": self.exchange["audience"]},
            headers={"Authorization": f"Bearer {self.edge_token}"}, allow_redirects=False,
            timeout=ClientTimeout(total=20),
        ) as r:
            text = await r.text()
            if r.status != 200:
                raise RuntimeError(f"the control plane gave no identity token ({_why(r.status, text)})")
            identity = json.loads(text)["token"]
        form = {"grant_type": TOKEN_EXCHANGE, "subject_token": identity, "subject_token_type": JWT_TYPE}
        if self.exchange.get("resource"):
            form["resource"] = self.exchange["resource"]
        async with session.post(self.exchange["tokenEndpoint"], data=form, allow_redirects=False, timeout=ClientTimeout(total=20)) as r:
            text = await r.text()
            if r.status != 200:
                why = f"{self.exchange['tokenEndpoint']} refused the exchange ({_why(r.status, text)})"
                raise (ExchangeRefused if 400 <= r.status < 500 else RuntimeError)(why)
            answer = json.loads(text)
        token = answer.get("access_token")
        if not isinstance(token, str) or not token or any(c in token for c in "\r\n\0"):
            raise RuntimeError(f"{self.exchange['tokenEndpoint']} answered with no access_token")
        life = float(answer.get("expires_in") or 300)
        now = time.monotonic()
        self.token = token
        self.expires_at = now + life
        self.refresh_at = now + life * 0.8
        self.margin = min(15.0, life * 0.1)
        log.info("exchange %s: token for the maker for %ds", self.id, int(life))

    async def get(self, session: ClientSession) -> str:
        if self._good():
            return self.token  # type: ignore[return-value]
        async with self.lock:
            if not self._good():
                if self.refused and time.monotonic() < self.refused[0]:
                    raise self.refused[1]
                try:
                    await self._fetch(session)
                except Exception as e:  # noqa: BLE001
                    self.refused = (time.monotonic() + REFUSAL_SECONDS, e)
                    raise
                self.refused = None
            return self.token  # type: ignore[return-value]

    async def renew(self, session: ClientSession, stale: str | None = None) -> str:
        """A new token, unless another was got since `stale` was handed out; with no `stale` (the
        background refresh), unless the one held is not yet due (another got it meanwhile).

        After a 401 (`stale`): a refusal still remembered is that refusal, a token got for a 401
        moments ago (RENEW_AFTER_401) is not got again, and a new one the same as `stale` is no new
        token: each raises, so the request is not sent again."""
        async with self.lock:
            if stale is not None and self.token != stale and self._good():
                return self.token  # type: ignore[return-value]
            if stale is None and self._good() and time.monotonic() < self.refresh_at:
                return self.token  # type: ignore[return-value]
            if stale is not None:
                if self.refused and time.monotonic() < self.refused[0]:
                    raise self.refused[1]
                if time.monotonic() - self.renewed_for_401 < RENEW_AFTER_401:
                    raise RuntimeError("a new token was got for a 401 moments ago; not again yet")
                self.renewed_for_401 = time.monotonic()
            try:
                await self._fetch(session)
            except Exception as e:  # noqa: BLE001
                self.refused = (time.monotonic() + REFUSAL_SECONDS, e)
                raise
            self.refused = None
            if stale is not None and self.token == stale:
                raise RuntimeError(f"{self.exchange['tokenEndpoint']} gave the same token again")
            return self.token  # type: ignore[return-value]

    async def run(self, session: ClientSession) -> None:
        """Get the token now (the edge starts warm), then again at 80% of each one's life."""
        backoff = 2.0
        while True:
            wait = self.refresh_at - time.monotonic()
            if wait > 0:
                await asyncio.sleep(min(wait, 60))
                continue
            try:
                await self.renew(session)
                backoff = 2.0
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001
                log.warning("exchange %s: %s (again in %ds)", self.id, e, int(backoff))
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2, REFUSED_BACKOFF_MAX if isinstance(e, ExchangeRefused) else 60.0)


class Exchanges:
    """Every exchange's token, the maker's: from the boot's edge token, warm and refreshed in the
    background. A sandbox acts as its maker only."""

    def __init__(self) -> None:
        self.exchanges = load_exchanges()
        self.url = os.environ.get("SBX_IDENTITY_URL", "")
        self.token = os.environ.get("SBX_EDGE_TOKEN", "")
        if self.exchanges and (not self.url or not self.token):
            log.warning("exchanges %s are off: no SBX_IDENTITY_URL or SBX_EDGE_TOKEN", ",".join(e["id"] for e in self.exchanges))
            self.exchanges = []
        self.owner = token_owner(self.token)
        self.sources: dict[str, TokenSource] = {one["id"]: TokenSource(one, self.url, self.token) for one in self.exchanges}

    def makers(self) -> list[TokenSource]:
        return [self.sources[one["id"]] for one in self.exchanges]

    def exchange_for(self, host: str) -> dict | None:
        host = host.rstrip(".").lower()
        return next((one for one in self.exchanges if any(host == d or host.endswith("." + d) for d in one["domains"])), None)

    def source(self, exchange: dict, person: str | None) -> TokenSource:
        """The maker's source. A placeholder naming anyone else is a visitor's: NotTheMaker."""
        if person and person != self.owner:
            raise NotTheMaker(person)
        return self.sources[exchange["id"]]


# ---------------------------------------------------------------- the one store of sandbox secrets

# How long a fetch that was asked for because a service refused what was added waits after the
# last try: a service that keeps refusing doesn't make every request ask the control plane.
ON_DEMAND_SECONDS = 30.0
# At start, how long the edge keeps asking for its CA (it serves nothing without one) before it
# gives up and says why. A wake's first ask is answered (control/sandbox-secrets.ts takes a
# waking sandbox's edge), so this is for a control plane that is briefly out of reach.
FIRST_SECONDS = 120.0
# After a failed fetch, how soon it is tried again: quickly at first, then less often.
RETRY_FIRST, RETRY_MAX = 1.0, 60.0
# When GitHub says the maker's token runs out within this many days, it is said here (once in a while).
GITHUB_WARN_DAYS = 14


class StoreSecrets:
    """The sandbox's secrets from the one store, fetched from the control plane with the edge's
    token: at start, every `refresh` seconds (the control plane says how often), and when a
    service refuses what was added. Kept in memory only; what they hold is never logged.

    A failed fetch is tried again soon, with a growing wait (never only at the next refresh), and
    what went wrong is kept (`error`) so that a request that needs a secret is told it."""

    def __init__(self) -> None:
        self.url = os.environ.get("SBX_SECRETS_URL", "")
        self.token = os.environ.get("SBX_EDGE_TOKEN", "")
        try:
            names = json.loads(os.environ.get("SBX_EDGE_SECRETS") or "[]")
        except ValueError:
            names = []
        self.names: list[str] = [n for n in names if isinstance(n, str)] if isinstance(names, list) else []
        self.on = bool(self.url and self.names)
        if self.on and not self.token:
            log.warning("sandbox secrets are off: no SBX_EDGE_TOKEN to fetch them with")
            self.on = False
        self.secrets: dict[str, dict[str, str]] = {}
        # Which secret holds its CA (SBX_CA_SECRET): its key and certificate are taken from that one.
        self.ca_secret = os.environ.get("SBX_CA_SECRET", "")
        self.refresh = 300.0
        # The last fetch that worked, and the last one tried (worked or not).
        self.fetched_at: float | None = None
        self.tried_at = float("-inf")
        # Why the last fetch failed; None when it worked.
        self.error: str | None = None
        self.lock = asyncio.Lock()

    def value(self, key: str) -> str | None:
        for fields in self.secrets.values():
            if key in fields and isinstance(fields[key], str):
                return fields[key]
        return None

    def secret(self, name: str) -> dict[str, str] | None:
        return self.secrets.get(name)

    def ca(self) -> tuple[str | None, str | None]:
        """Its CA's key and certificate, from the one secret that holds them."""
        held = self.secrets.get(self.ca_secret) if self.ca_secret else None
        if held is None:
            held = next((f for f in self.secrets.values() if "SBX_CA_KEY" in f and "SBX_CA_CERT" in f), {})
        return held.get("SBX_CA_KEY"), held.get("SBX_CA_CERT")

    def why_not(self, name: str) -> str:
        """Why a secret is not here: the control plane gave it to no edge, or the last fetch failed."""
        if self.error is not None:
            return f"{name} is not here: the sandbox's secrets could not be fetched from the control plane ({self.error}); the edge tries again within a minute"
        return f"{name} is not here (the control plane gave it to no edge, or it is not kept)"

    async def fetch(self, session: ClientSession, why: str = "") -> None:
        async with self.lock:
            await self._fetch(session, why)

    async def _fetch(self, session: ClientSession, why: str) -> None:
        self.tried_at = time.monotonic()
        try:
            await self._ask(session, why)
        except Exception as e:  # noqa: BLE001
            self.error = str(e) or type(e).__name__
            raise
        self.error = None

    async def _ask(self, session: ClientSession, why: str) -> None:
        async with session.post(
            self.url, json={}, headers={"Authorization": f"Bearer {self.token}"},
            allow_redirects=False, timeout=ClientTimeout(total=20),
        ) as r:
            text = await r.text()
            if r.status in (401, 403):
                # Refused (its maker taken off the team, the sandbox gone): nothing it held is used
                # any more, but the CA it serves with.
                keep = {self.ca_secret} if self.ca_secret else set()
                dropped = sorted(n for n in self.secrets if n not in keep)
                self.secrets = {n: f for n, f in self.secrets.items() if n in keep}
                raise RuntimeError(f"the control plane refused ({_why(r.status, text)})" + (f"; dropped {', '.join(dropped)}" if dropped else ""))
            if r.status != 200:
                raise RuntimeError(f"the control plane gave no secrets ({_why(r.status, text)})")
            answer = json.loads(text)
        got = answer.get("secrets") if isinstance(answer, dict) else None
        if not isinstance(got, dict):
            raise RuntimeError("the control plane answered with no secrets")
        self.secrets = {name: {k: v for k, v in fields.items() if isinstance(v, str)}
                        for name, fields in got.items() if isinstance(name, str) and isinstance(fields, dict)}
        self.fetched_at = time.monotonic()
        every = answer.get("refreshSeconds")
        if isinstance(every, (int, float)) and every >= 30:
            self.refresh = float(every)
        missing = [m for m in answer.get("missing") or [] if isinstance(m, str)]
        refused = answer.get("refused") if isinstance(answer.get("refused"), dict) else {}
        # Names only: never what they hold.
        log.info("sandbox secrets: fetched %s from the control plane%s%s%s", ", ".join(sorted(self.secrets)) or "none",
                 f" ({why})" if why else "", f"; not kept: {', '.join(missing)}" if missing else "",
                 f"; refused: {', '.join(f'{k} ({v})' for k, v in refused.items())}" if refused else "")

    async def again(self, session: ClientSession, why: str) -> bool:
        """Fetch again now, unless that was tried moments ago: True when it was, and worked."""
        async with self.lock:
            if time.monotonic() - self.tried_at < ON_DEMAND_SECONDS:
                return False
            try:
                await self._fetch(session, why)
            except Exception as e:  # noqa: BLE001
                log.warning("sandbox secrets: %s", e)
                return False
            return True

    async def first(self, session: ClientSession, within: float = FIRST_SECONDS) -> bool:
        """At start: until the control plane answers, quickly and for `within` seconds at most.
        True when it did."""
        backoff = RETRY_FIRST
        deadline = time.monotonic() + within
        while True:
            try:
                await self.fetch(session, "at start")
                return True
            except Exception as e:  # noqa: BLE001
                left = deadline - time.monotonic()
                if left <= 0:
                    log.warning("sandbox secrets: %s; tried for %ds", e, int(within))
                    return False
                wait = min(backoff, left)
                log.warning("sandbox secrets: %s (again in %ss)", e, f"{wait:.0f}" if wait >= 1 else f"{wait:.1f}")
                await asyncio.sleep(wait)
                backoff = min(backoff * 2, 5.0)

    def due(self) -> float:
        """Seconds until the next fetch: at the next refresh after one that worked; soon after one
        that failed (run() waits its own backoff)."""
        if self.error is not None or self.fetched_at is None:
            return 0.0
        return self.fetched_at + self.refresh - time.monotonic()

    async def run(self, session: ClientSession) -> None:
        backoff = RETRY_FIRST
        while True:
            wait = self.due()
            if wait > 0:
                await asyncio.sleep(min(wait, 60))
                continue
            try:
                await self.fetch(session)
                backoff = RETRY_FIRST
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001
                log.warning("sandbox secrets: %s (again in %ds)", e, int(backoff))
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2, RETRY_MAX)


STORE: StoreSecrets | None = None

HEADER_KEY_RE = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)")


def load_header_rules() -> list[dict]:
    """The rules whose headers the edge adds (SBX_EDGE_HEADERS): a domain, its headers, a secret."""
    raw = os.environ.get("SBX_EDGE_HEADERS", "").strip()
    if not raw:
        return []
    found = []
    for one in json.loads(raw):
        headers = one.get("headers") or {}
        if not isinstance(headers, dict):
            continue
        found.append({"domain": str(one["domain"]).lower().strip("."), "secret": str(one["secret"]),
                      "headers": {str(k): str(v) for k, v in headers.items()}})
    return found


def header_rule(rules: list[dict], host: str) -> list[dict]:
    """The rules for this host: its exact domain, as the provider's own rules match."""
    host = host.rstrip(".").lower()
    return [r for r in rules if r["domain"] == host]


class MissingKey(Exception):
    """A header's $KEY that the secret does not hold (or the secret is not here)."""


def headers_of(rules: list[dict]) -> dict[str, str]:
    """The headers to send, with each $KEY filled from its rule's secret."""
    out: dict[str, str] = {}
    for rule in rules:
        fields = STORE.secret(rule["secret"]) if STORE is not None else None
        if fields is None:
            raise MissingKey(STORE.why_not(rule["secret"]) if STORE is not None else f"{rule['secret']} is not here")
        for name, template in rule["headers"].items():
            def fill(m: re.Match) -> str:
                if m.group(1) not in fields:
                    raise MissingKey(f"{rule['secret']} has no {m.group(1)}")
                return fields[m.group(1)]
            value = HEADER_KEY_RE.sub(fill, template)
            if any(c in value for c in "\r\n\0"):
                raise MissingKey(f"{rule['secret']} holds a value no header can carry")
            out[name] = value
    return out


def github_expiry(said: str | None, now: float | None = None) -> int | None:
    """Days until a token runs out, from GitHub's github-authentication-token-expiration header
    ("2027-03-17 00:00:00 UTC"), or None."""
    if not said:
        return None
    try:
        at = dt.datetime.fromisoformat(said.replace(" UTC", "+00:00").replace(" ", "T", 1))
    except ValueError:
        return None
    current = dt.datetime.fromtimestamp(now if now is not None else time.time(), dt.timezone.utc)
    return int((at - current).total_seconds() // 86400)


class Gateway:
    def __init__(self) -> None:
        self.creds = Credentials()
        self.maker_role = MakerRole()
        self.session: ClientSession | None = None
        self.exchanges = Exchanges()
        self.header_rules = load_header_rules()
        self.github_warned = float("-inf")

    def upstream_of(self, host: str) -> str:
        return f"https://{host}"

    def note_github_expiry(self, said: str | None) -> None:
        """Say, now and then, that the maker's GitHub token runs out soon (GitHub says when)."""
        days = github_expiry(said)
        if days is None or days >= GITHUB_WARN_DAYS or time.monotonic() - self.github_warned < 6 * 3600:
            return
        self.github_warned = time.monotonic()
        log.warning("github: the maker's token runs out %s: they keep a new one with `sbx github token --stdin`",
                    "today" if days <= 0 else f"in {days} day{'s' if days != 1 else ''}")

    async def start(self) -> None:
        self.session = ClientSession(
            connector=TCPConnector(limit=256, ttl_dns_cache=60),
            timeout=ClientTimeout(total=None, sock_connect=30),
            auto_decompress=False,
            # Nothing it reads itself (the store, identity tokens, STS, token exchanges) is
            # decompressed (auto_decompress is off, for what it passes through), so it asks for
            # none: aiohttp would otherwise send "gzip, deflate", and a CDN in front of the
            # control plane (CloudFront) answers that compressed, which r.text() can't read. A
            # request it passes on keeps the Accept-Encoding the sandbox's client sent.
            headers={"Accept-Encoding": "identity"},
        )

    async def handle(self, request: web.Request) -> web.StreamResponse:
        said_host = (request.headers.get("Host") or "").strip()
        host, colon, port = said_host.partition(":")
        host = host.lower()
        raw = request.raw_path
        # Where it goes is the Host's name and the target's path, and nothing else: a URL as the
        # target, or a Host that is no name (`evil.com?.github.com`), would take what the edge adds
        # (the maker's GitHub token, a rule's secret) to another host.
        if not good_target(request.method, raw):
            return web.Response(status=400, text="sbx edge: a request's target is a path here (origin-form), not a URL\n")
        if not HOST_RE.fullmatch(host):
            return web.Response(status=400, text=f"sbx edge: {host!r} is not a host name\n")
        # The edge listens on 443 only: no other port (`api.linear.app:1@evil.com`) is a Host here.
        if colon and port != "443":
            return web.Response(status=400, text="sbx edge: the Host's port is 443 here, or none\n")
        if not intercepted(host):
            return web.Response(status=421, text=f"sbx edge: {host} is not an intercepted host\n")
        if denied(host):
            return aws_error(403, "SbxEdgeServiceOff", f"sbx edge: {host} is off for this sandbox (Amazon Bedrock is used only where a profile sets aws.bedrock = true)")
        raw_path, _, raw_query = raw.partition("?")
        auth = request.headers.get("Authorization", "")
        presigned = PRESIGNED_RE.search(raw_query)
        if presigned and presigned.group(1) == PLACEHOLDER_AKID:
            return web.Response(status=501, text="sbx edge: presigned URLs made inside the sandbox are not supported yet\n")

        out = {k: v for k, v in request.headers.items() if k.lower() not in HOP and k.lower() != "host"}
        # The Host it was checked as, and nothing more.
        out["Host"] = f"{host}:443" if colon else host
        body: object = request.content if request.body_exists else None

        m = AUTH_RE.search(auth)
        exchange = self.exchanges.exchange_for(host)
        # With basicUser, only a request that sent a placeholder gets the token (as GitHub's swap
        # does): a token of the sandbox's own, or none, goes as it was.
        form = None
        if exchange is not None and exchange.get("basicUser"):
            form, _ = placeholder_auth(request.headers.get(exchange["header"], ""))
            if form is None:
                exchange = None
        retry = None
        rules = header_rule(self.header_rules, host)
        if rules and exchange is None:
            # A rule's headers, from its secret in the one store: whatever the sandbox sent in them goes.
            m = None
            try:
                adding = headers_of(rules)
            except MissingKey as e:
                return web.Response(status=503, text=f"sbx edge: no headers for {host} here: {e}\n")
            for k in list(out):
                if k.lower() in {h.lower() for h in adding}:
                    del out[k]
            out.update(adding)
            retryable = not request.body_exists
            if request.body_exists and request.content_length is not None and request.content_length <= MAX_RETRY_BODY:
                body = await request.read()
                retryable = True
            if retryable:
                async def retry() -> bool:
                    # Refused: the secret may have been rotated since it was fetched.
                    if STORE is None or not await STORE.again(self.session, f"{host} refused it"):  # type: ignore[arg-type]
                        return False
                    try:
                        fresh = headers_of(rules)
                    except MissingKey:
                        return False
                    if all(out.get(k) == v for k, v in fresh.items()):
                        return False
                    out.update(fresh)
                    return True
            service = "headers"
        elif exchange is not None:
            # Another service's token, by exchange: whatever the sandbox put in the header goes,
            # after saying whose it is.
            m = None
            name = exchange["header"]
            person = placeholder_auth(request.headers.get(name, ""))[1] if form else placeholder_person(request.headers.get(name, ""))
            try:
                source = self.exchanges.source(exchange, person)
            except NotTheMaker:
                return web.Response(status=403, text=f"sbx edge: no {exchange['id']} token for {person} here: {NOT_YOUR_SANDBOX}\n")
            for k in list(out):
                if k.lower() == name.lower():
                    del out[k]
            try:
                attached = await source.get(self.session)  # type: ignore[arg-type]
            except ExchangeRefused as e:
                # Refused: what the service said (link your account, say) is the person's to act on.
                log.warning("exchange %s: %s", source.id, e)
                return web.Response(status=403, text=f"sbx edge: no {source.id} token for this sandbox: {e}\n")
            except Exception as e:  # noqa: BLE001
                log.warning("exchange %s: %s", source.id, e)
                return web.Response(status=503, text=f"sbx edge: no {source.id} token for this sandbox: {e}\n")
            out[name] = source.header_value(attached, form)
            # A body small enough to keep is kept, so the request can go again after a 401.
            retryable = not request.body_exists
            if request.body_exists and request.content_length is not None and request.content_length <= MAX_RETRY_BODY:
                body = await request.read()
                retryable = True
            if retryable:
                async def retry() -> bool:
                    try:
                        fresh = await source.renew(self.session, attached)  # type: ignore[arg-type]
                    except Exception as e:  # noqa: BLE001
                        log.warning("exchange %s: %s", source.id, e)
                        return False
                    out[name] = source.header_value(fresh, form)
                    return True
            service = f"exchange:{source.id}"
        elif on_github(host):
            m = None
            if auth:
                swapped, person = github_auth(auth)
                if person and not swapped:
                    if STORE is not None and STORE.on and person == self.exchanges.owner:
                        # Not kept, or not fetched: only the first is the maker's to fix.
                        if STORE.error is not None:
                            return web.Response(status=503, text=f"sbx edge: your GitHub token is not here: the sandbox's secrets could not be fetched from the control plane ({STORE.error}); the edge tries again within a minute\n")
                        return web.Response(status=403, text=f"sbx edge: you keep no GitHub token for your sandboxes yet: keep a fine-grained one with `sbx github token --stdin` (on your machine); this sandbox picks it up within minutes\n")
                    return web.Response(status=403, text=f"sbx edge: no GitHub token for {person} here: {NOT_YOUR_SANDBOX}\n")
                if swapped:
                    for k in list(out):
                        if k.lower() == "authorization":
                            del out[k]
                    out["Authorization"] = swapped
                    retryable = not request.body_exists
                    if request.body_exists and request.content_length is not None and request.content_length <= MAX_RETRY_BODY:
                        body = await request.read()
                        retryable = True
                    if retryable and STORE is not None and STORE.on:
                        async def retry() -> bool:
                            # Refused: the maker may have kept a new token since it was fetched.
                            if not await STORE.again(self.session, "GitHub refused the token"):  # type: ignore[union-attr, arg-type]
                                return False
                            fresh, _ = github_auth(auth)
                            if not fresh or fresh == out.get("Authorization"):
                                return False
                            out["Authorization"] = fresh
                            return True
            service = "github"
        elif m and self.maker_role.asked and m.group(1) == VISITOR_AKID:
            # The account of someone let in to another's sandbox: their own role is for their own.
            return aws_error(403, "SbxEdgeNotYourSandbox", f"sbx edge: your AWS role is not available in someone else's sandbox: {NOT_YOUR_SANDBOX}")
        elif m and self.maker_role.asked and m.group(1).startswith("AKIASBX") and m.group(1) != PLACEHOLDER_AKID:
            return aws_error(403, "InvalidClientTokenId", "sbx edge: placeholder access key id does not match this sandbox")
        elif m and m.group(1) == PLACEHOLDER_AKID:
            _, _, region, service, signed_hdrs, _ = m.groups()
            if denied(host, service):
                return aws_error(403, "SbxEdgeServiceOff", f"sbx edge: {service} is off for this sandbox (Amazon Bedrock is used only where a profile sets aws.bedrock = true)")
            payload_hash = request.headers.get("x-amz-content-sha256")
            if payload_hash and payload_hash.startswith("STREAMING-AWS4-HMAC-SHA256"):
                return web.Response(status=501, text="sbx edge: signed streaming uploads are not supported; use HTTPS (the default) so the SDK sends unsigned trailers\n")
            if self.maker_role.asked and not self.maker_role.on:
                return aws_error(503, "SbxEdgeCredentialsUnavailable", "sbx edge: a role per person is off here (the edge has no identity from a control plane), and no other credentials stand in for it")
            try:
                if self.maker_role.on:
                    akid, secret, token = await self.maker_role.get(self.session)  # type: ignore[arg-type]
                else:
                    akid, secret, token = await self.creds.get(self.session)  # type: ignore[arg-type]
            except RoleRefused as e:
                log.warning("credentials refused: %s", e)
                return aws_error(403, "SbxEdgeNoRole", f"sbx edge: {e}")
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
        session = self.session
        url = URL(f"{self.upstream_of(host)}{raw if raw != '*' else ''}", encoded=True)
        if url.raw_host != URL(self.upstream_of(host), encoded=True).raw_host:
            return web.Response(status=400, text=f"sbx edge: {raw[:80]!r} does not go to {host}\n")

        async def send():
            return await session.request(
                request.method, url, headers=out, data=body,
                allow_redirects=False, skip_auto_headers={"Accept-Encoding", "User-Agent", "Content-Type"},
            )

        try:
            up = await send()
            # A token we attached that the service no longer takes: a new one, and once more.
            if up.status == 401 and retry is not None and await retry():
                up.release()
                up = await send()
            if service == "github":
                self.note_github_expiry(up.headers.get("github-authentication-token-expiration"))
            try:
                resp = web.StreamResponse(status=up.status, reason=up.reason)
                for k, v in up.headers.items():
                    if k.lower() not in HOP:
                        resp.headers.add(k, v)
                await resp.prepare(request)
                async for chunk in up.content.iter_any():
                    await resp.write(chunk)
                await resp.write_eof()
            finally:
                up.release()
            log.info("%s %s %s%s -> %s", service, request.method, host, raw_path[:80], up.status)
            return resp
        except Exception as e:  # noqa: BLE001
            log.warning("upstream error %s %s: %s", host, raw_path[:80], e)
            return web.Response(status=502, text=f"sbx edge: upstream error: {e}\n")


async def main() -> None:
    global STORE
    ip = my_ip()
    STORE = StoreSecrets()
    gw = Gateway()
    await gw.start()
    ca_key, ca_cert = os.environ.get("SBX_CA_KEY"), os.environ.get("SBX_CA_CERT")
    if STORE.on and (not ca_key or not ca_cert):
        # Its CA is in the one store: nothing is served (no TLS) until it is fetched, which a
        # wake's first ask is. Asked again quickly for a while, then it says why and stops, so a
        # sandbox's HTTPS fails (and its boot says so) rather than hanging.
        await STORE.first(gw.session)  # type: ignore[arg-type]
        ca_key, ca_cert = STORE.ca()
    if not ca_key or not ca_cert:
        if STORE.on and STORE.error is not None:
            raise SystemExit(f"sbx edge: no CA to serve with: the sandbox's secrets could not be fetched from the control plane ({STORE.error})")
        raise SystemExit("sbx edge: no CA to serve with (SBX_CA_KEY and SBX_CA_CERT): `sbx init` makes it")
    certs = Certs(ca_key, ca_cert)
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
    # The maker's role is assumed now (a role per person), so the sandbox's first request finds
    # its credentials waiting; a failure is said, and tried again on use.
    if gw.maker_role.on and gw.maker_role.owner:
        async def _warm_role() -> None:
            try:
                await gw.maker_role.get(gw.session)  # type: ignore[arg-type]
            except Exception as e:  # noqa: BLE001
                log.warning("role per person: %s", e)

        asyncio.create_task(_warm_role())
    # Exchanged tokens are got now, so the sandbox's first request finds one waiting.
    refreshing = [asyncio.create_task(source.run(gw.session)) for source in gw.exchanges.makers()]  # type: ignore[arg-type]  # noqa: F841
    # The one store's secrets, fetched again every few minutes: a rotated one is used.
    if STORE.on:
        refreshing.append(asyncio.create_task(STORE.run(gw.session)))  # type: ignore[arg-type]
    log.info("ready ip=%s intercept=%s", ip, INTERCEPT)
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main())
