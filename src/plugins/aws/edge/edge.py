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

With a role per person (SBX_AWS_ROLE_PER_PERSON, an ARN with {person}), the keys are each
person's: a request signed with a person's placeholder access key id (person_akid) is re-signed
with their role's credentials, assumed at STS with the control plane's identity of the sandbox
for them; one signed with the sandbox's own placeholder, with the maker's.

Not supported yet (the request fails with 501 and a message): presigned URLs, and S3's
signed streaming uploads (STREAMING-AWS4-HMAC-SHA256-PAYLOAD), which current SDKs only use over plain HTTP.

It also gives each person their own GitHub token (SBX_GITHUB_DOMAINS, plugins/github): a request
to GitHub whose credentials are a person's placeholder (sbx-gh-<account>) leaves with that
person's token instead. Tokens come from the environment (SBX_GH_TOKEN_<ACCOUNT>, from provider
secrets) or from /run/edge/people/<account>.json, written when someone connects.

And it holds other services' tokens for the sandbox, got by token exchange (SBX_EDGE_EXCHANGES,
EdgeExchange in sbxctl's plugin API): it asks the control plane for the sandbox's identity token
(SBX_IDENTITY_URL, with its own SBX_EDGE_TOKEN, which the sandbox never has), trades it at the
service's RFC 8693 token endpoint for the service's own short-lived token, and puts that in the
header of every request to the exchange's domains, in place of what the sandbox sent. Tokens are
kept in memory only, refreshed before they run out, and never logged. Each person is themselves:
a request whose header holds a person's placeholder (an unsigned JWT, `<b64>.<b64>.placeholder`,
whose `sbx_person` names them) is sent with that person's token, got with the edge token they were
given when they connected (/run/edge/people/<person>.edge-token); anything else with the maker's.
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
            # None at all (SBX_AWS_OFF: an edge for exchanges only): nothing is signed.
            self.akid = os.environ.get("AWS_ACCESS_KEY_ID") or None
            self.secret = os.environ.get("AWS_SECRET_ACCESS_KEY") or None
            self.token = os.environ.get("AWS_SESSION_TOKEN") or None
            self.expires = None

    async def get(self, session: ClientSession) -> tuple[str, str, str | None]:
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


def person_akid(person: str) -> str:
    """The placeholder access key id a person's account signs with when each has a role of their
    own: AKIASBX and 13 hex digits of a hash of their name (the aws plugin and its guest
    person.sh make the same). Not a secret: it only says whose role to sign with."""
    return "AKIASBX" + hashlib.sha256(f"sbx-aws-person:{person}".encode()).hexdigest()[:13].upper()


def sts_why(status: int, text: str) -> str:
    """What STS said, its error code and message only (they hold nothing secret)."""
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return f"HTTP {status}"
    code = next((e.text for e in root.iter() if e.tag.endswith("Code")), None)
    message = next((e.text for e in root.iter() if e.tag.endswith("Message")), None)
    return f"HTTP {status}" + (f": {code}" if code else "") + (f": {message[:300]}" if message else "")


class RoleRefused(Exception):
    """STS would not let this person assume their role (they have none, or it trusts not them)."""


class PersonCredentials:
    """A role per person (SBX_AWS_ROLE_PER_PERSON, with {person}): each person's credentials,
    assumed with the control plane's identity of this sandbox for them (audience
    sts.amazonaws.com), kept in memory per person and assumed again when a fifth of their life
    is left. The maker's with the edge's own token; anyone else's with the edge token they were
    given when they connected (/run/edge/people/<person>.edge-token)."""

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
        self.held: dict[str, tuple[str, str, str, float, float]] = {}
        self.locks: dict[str, asyncio.Lock] = {}

    @property
    def on(self) -> bool:
        return self.template is not None

    def people(self) -> list[str]:
        """The maker and everyone given an edge token here."""
        found = [self.owner] if self.owner else []
        try:
            for name in os.listdir(PEOPLE_DIR):
                if name.endswith(".edge-token") and PERSON_NAME_RE.fullmatch(name[: -len(".edge-token")]):
                    found.append(name[: -len(".edge-token")])
        except OSError:
            pass
        return found

    def person_of(self, akid: str) -> str | None:
        """Whose placeholder `akid` is: the sandbox's own is the maker's."""
        if akid == PLACEHOLDER_AKID:
            return self.owner or None
        found = {p for p in self.people() if hmac.compare_digest(person_akid(p), akid)}
        # Two people whose placeholders are the same: neither, rather than either.
        return found.pop() if len(found) == 1 else None

    def role_of(self, person: str) -> str:
        return self.template.replace("{person}", person)  # type: ignore[union-attr]

    def session_name(self, person: str) -> str:
        return re.sub(r"[^\w+=,.@-]", "-", f"sbx-{person}-{self.sandbox}")[:64]

    async def get(self, session: ClientSession, person: str) -> tuple[str, str, str]:
        held = self.held.get(person)
        if held and time.monotonic() < held[4]:
            return held[0], held[1], held[2]
        lock = self.locks.setdefault(person, asyncio.Lock())
        async with lock:
            held = self.held.get(person)
            if held and time.monotonic() < held[4]:
                return held[0], held[1], held[2]
            await self._assume(session, person)
            held = self.held[person]
            return held[0], held[1], held[2]

    async def _assume(self, session: ClientSession, person: str) -> None:
        edge_token = self.token if person == self.owner else person_edge_token(person)
        async with session.post(
            self.url, json={"audience": STS_AUDIENCE}, headers={"Authorization": f"Bearer {edge_token}"},
            allow_redirects=False, timeout=ClientTimeout(total=20),
        ) as r:
            text = await r.text()
            if r.status != 200:
                raise RuntimeError(f"the control plane gave no identity token for {person} ({_why(r.status, text)})")
            identity = json.loads(text)["token"]
        role = self.role_of(person)
        form = {
            "Action": "AssumeRoleWithWebIdentity", "Version": "2011-06-15", "RoleArn": role,
            "RoleSessionName": self.session_name(person), "WebIdentityToken": identity, "DurationSeconds": "3600",
        }
        async with session.post(self.sts, data=form, timeout=ClientTimeout(total=20)) as r:
            body = await r.text()
            if r.status != 200:
                why = sts_why(r.status, body)
                if r.status in (400, 403):
                    raise RoleRefused(f"{person} has no AWS role here: STS refused {role} ({why})")
                raise RuntimeError(f"STS gave no credentials for {person} ({why})")
        akid, secret, token, expires = parse_assume_role(body)
        life = max((expires - dt.datetime.now(dt.timezone.utc)).total_seconds(), 60.0)
        now = time.monotonic()
        self.held[person] = (akid, secret, token, now + life, now + life * 0.8)
        log.info("assumed %s as %s for %ds", role, self.session_name(person), int(life))


# ---------------------------------------------------------------- token exchange

TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
JWT_TYPE = "urn:ietf:params:oauth:token-type:jwt"
# A request whose body is at most this is read whole, so it can be sent again after a 401.
MAX_RETRY_BODY = 1 << 20
PEOPLE_DIR = os.environ.get("SBX_EDGE_PEOPLE_DIR", "/run/edge/people")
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


class NoIdentity(Exception):
    """A person with no edge token here: they have not connected to this sandbox."""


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
    said = [str(body[k])[:200] for k in ("error", "error_description") if isinstance(body.get(k), str)]
    return f"HTTP {status}" + (f": {' '.join(said)}" if said else "")


class TokenSource:
    """One exchange's token: the sandbox's identity from the control plane, traded at the service.
    Kept in memory, refreshed in the background at 80% of its life, and at once after a 401."""

    def __init__(self, exchange: dict, identity_url: str, edge_token, person: str = "", lazy: bool = False) -> None:
        self.exchange = exchange
        self.id = exchange["id"]
        self.identity_url = identity_url
        # The edge token, or how to read it (a person's file, which a new connection replaces).
        self.edge_token = edge_token
        self.person = person
        # Not refreshed in the background (someone let in, who may have gone): got again on use
        # once 80% of its life has passed.
        self.lazy = lazy
        self.token: str | None = None
        self.expires_at = 0.0
        self.refresh_at = 0.0
        # How long before it runs out a token is no longer handed out.
        self.margin = 15.0
        self.lock = asyncio.Lock()

    def header_value(self, token: str) -> str:
        return self.exchange["format"].replace("{token}", token)

    def _good(self) -> bool:
        return self.token is not None and time.monotonic() < (self.refresh_at if self.lazy else self.expires_at - self.margin)

    async def _fetch(self, session: ClientSession) -> None:
        edge_token = self.edge_token() if callable(self.edge_token) else self.edge_token
        async with session.post(
            self.identity_url, json={"audience": self.exchange["audience"]},
            headers={"Authorization": f"Bearer {edge_token}"}, allow_redirects=False,
            timeout=ClientTimeout(total=20),
        ) as r:
            text = await r.text()
            if r.status != 200:
                raise RuntimeError(f"the control plane gave no identity token ({_why(r.status, text)})")
            identity = json.loads(text)["token"]
        form = {"grant_type": TOKEN_EXCHANGE, "subject_token": identity, "subject_token_type": JWT_TYPE}
        async with session.post(self.exchange["tokenEndpoint"], data=form, allow_redirects=False, timeout=ClientTimeout(total=20)) as r:
            text = await r.text()
            if r.status != 200:
                raise RuntimeError(f"{self.exchange['tokenEndpoint']} refused the exchange ({_why(r.status, text)})")
            answer = json.loads(text)
        token = answer.get("access_token")
        if not isinstance(token, str) or not token:
            raise RuntimeError(f"{self.exchange['tokenEndpoint']} answered with no access_token")
        life = float(answer.get("expires_in") or 300)
        now = time.monotonic()
        self.token = token
        self.expires_at = now + life
        self.refresh_at = now + life * 0.8
        self.margin = min(15.0, life * 0.1)
        log.info("exchange %s: token for %s for %ds", self.id, self.person or "the maker", int(life))

    async def get(self, session: ClientSession) -> str:
        if self._good():
            return self.token  # type: ignore[return-value]
        async with self.lock:
            if not self._good():
                await self._fetch(session)
            return self.token  # type: ignore[return-value]

    async def renew(self, session: ClientSession, stale: str | None = None) -> str:
        """A new token, unless another was got since `stale` was handed out."""
        async with self.lock:
            if stale is not None and self.token != stale and self._good():
                return self.token  # type: ignore[return-value]
            await self._fetch(session)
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
                backoff = min(backoff * 2, 60.0)


def person_edge_token(person: str) -> str:
    try:
        with open(os.path.join(PEOPLE_DIR, f"{person}.edge-token")) as f:
            token = f.read().strip()
    except OSError:
        token = ""
    if not token:
        raise NoIdentity(person)
    return token


class Exchanges:
    """Every exchange's tokens, one source per (exchange, person): the maker's from the boot's edge
    token, warm and refreshed in the background; anyone else's from the edge token they were given."""

    def __init__(self) -> None:
        self.exchanges = load_exchanges()
        self.url = os.environ.get("SBX_IDENTITY_URL", "")
        self.token = os.environ.get("SBX_EDGE_TOKEN", "")
        if self.exchanges and (not self.url or not self.token):
            log.warning("exchanges %s are off: no SBX_IDENTITY_URL or SBX_EDGE_TOKEN", ",".join(e["id"] for e in self.exchanges))
            self.exchanges = []
        self.owner = token_owner(self.token)
        self.sources: dict[tuple[str, str], TokenSource] = {
            (one["id"], self.owner): TokenSource(one, self.url, self.token, self.owner) for one in self.exchanges
        }

    def makers(self) -> list[TokenSource]:
        return [self.sources[(one["id"], self.owner)] for one in self.exchanges]

    def exchange_for(self, host: str) -> dict | None:
        host = host.rstrip(".").lower()
        return next((one for one in self.exchanges if any(host == d or host.endswith("." + d) for d in one["domains"])), None)

    def source(self, exchange: dict, person: str | None) -> TokenSource:
        """The source for `person` (the maker when None or the maker). NoIdentity when that
        person has no edge token here."""
        if not person or person == self.owner:
            return self.sources[(exchange["id"], self.owner)]
        person_edge_token(person)  # NoIdentity now, not at the first fetch
        key = (exchange["id"], person)
        if key not in self.sources:
            self.sources[key] = TokenSource(exchange, self.url, lambda: person_edge_token(person), person, lazy=True)
        return self.sources[key]


class Gateway:
    def __init__(self) -> None:
        self.creds = Credentials()
        self.people = PersonCredentials()
        self.session: ClientSession | None = None
        self.exchanges = Exchanges()

    def upstream_of(self, host: str) -> str:
        return f"https://{host}"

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
        if presigned and (presigned.group(1) == PLACEHOLDER_AKID or (self.people.on and self.people.person_of(presigned.group(1)))):
            return web.Response(status=501, text="sbx edge: presigned URLs made inside the sandbox are not supported yet\n")

        out = {k: v for k, v in request.headers.items() if k.lower() not in HOP}
        body: object = request.content if request.body_exists else None

        m = AUTH_RE.search(auth)
        exchange = self.exchanges.exchange_for(host)
        retry = None
        if exchange is not None:
            # Another service's token, by exchange: whatever the sandbox put in the header goes,
            # after saying whose it is.
            m = None
            name = exchange["header"]
            person = placeholder_person(request.headers.get(name, ""))
            try:
                source = self.exchanges.source(exchange, person)
            except NoIdentity:
                return web.Response(status=401, text=f"sbx edge: {person} has no {exchange['id']} identity in this sandbox yet: connect to it from your machine (`sbx up NAME` or `sbx ssh NAME`), which gives the edge yours\n")
            for k in list(out):
                if k.lower() == name.lower():
                    del out[k]
            try:
                attached = await source.get(self.session)  # type: ignore[arg-type]
            except Exception as e:  # noqa: BLE001
                log.warning("exchange %s: %s", source.id, e)
                return web.Response(status=503, text=f"sbx edge: no {source.id} token for this sandbox: {e}\n")
            out[name] = source.header_value(attached)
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
                    out[name] = source.header_value(fresh)
                    return True
            service = f"exchange:{source.id}"
        elif on_github(host):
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
        elif m and self.people.on and m.group(1).startswith("AKIASBX") and not self.people.person_of(m.group(1)):
            # A person's placeholder from someone not (or no longer) let in to this sandbox.
            return aws_error(403, "InvalidClientTokenId", "sbx edge: this placeholder access key id is no one's in this sandbox: whoever it was connects again from their machine (`sbx up NAME` or `sbx ssh NAME`)")
        elif m and (m.group(1) == PLACEHOLDER_AKID or (self.people.on and self.people.person_of(m.group(1)))):
            _, _, region, service, signed_hdrs, _ = m.groups()
            if denied(host, service):
                return aws_error(403, "SbxEdgeServiceOff", f"sbx edge: {service} is off for this sandbox (Amazon Bedrock is used only where a profile sets aws.bedrock = true)")
            payload_hash = request.headers.get("x-amz-content-sha256")
            if payload_hash and payload_hash.startswith("STREAMING-AWS4-HMAC-SHA256"):
                return web.Response(status=501, text="sbx edge: signed streaming uploads are not supported; use HTTPS (the default) so the SDK sends unsigned trailers\n")
            if self.people.asked and not self.people.on:
                return aws_error(503, "SbxEdgeCredentialsUnavailable", "sbx edge: a role per person is off here (the edge has no identity from a control plane), and no other credentials stand in for it")
            try:
                if self.people.on:
                    person = self.people.person_of(m.group(1))
                    akid, secret, token = await self.people.get(self.session, person)  # type: ignore[arg-type]
                else:
                    akid, secret, token = await self.creds.get(self.session)  # type: ignore[arg-type]
            except NoIdentity as e:
                return aws_error(401, "SbxEdgeNoIdentity", f"sbx edge: {e} has no identity in this sandbox yet: connect to it from your machine (`sbx up NAME` or `sbx ssh NAME`), which gives the edge yours")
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

        async def send():
            return await session.request(
                request.method, f"{self.upstream_of(host)}{raw}", headers=out, data=body,
                allow_redirects=False, skip_auto_headers={"Accept-Encoding", "User-Agent", "Content-Type"},
            )

        try:
            up = await send()
            # A token we attached that the service no longer takes: a new one, and once more.
            if up.status == 401 and retry is not None and await retry():
                up.release()
                up = await send()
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
    # The maker's role is assumed now (a role per person), so the sandbox's first request finds
    # its credentials waiting; a failure is said, and tried again on use.
    if gw.people.on and gw.people.owner:
        async def _warm_role() -> None:
            try:
                await gw.people.get(gw.session, gw.people.owner)  # type: ignore[arg-type]
            except Exception as e:  # noqa: BLE001
                log.warning("role per person: %s", e)

        asyncio.create_task(_warm_role())
    # Exchanged tokens are got now, so the sandbox's first request finds one waiting.
    refreshing = [asyncio.create_task(source.run(gw.session)) for source in gw.exchanges.makers()]  # type: ignore[arg-type]  # noqa: F841
    log.info("ready ip=%s intercept=%s", ip, INTERCEPT)
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main())
