"""The edge re-signer must produce exactly the signature botocore would with the real keys."""

import asyncio
import datetime as dt
import hashlib
import importlib.util
import sys
from pathlib import Path
from unittest import mock
from urllib.parse import urlsplit

import pytest
from aiohttp import web
from botocore.auth import S3SigV4Auth, SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials

spec = importlib.util.spec_from_file_location("edge", Path(__file__).with_name("edge.py"))
edge = importlib.util.module_from_spec(spec)
sys.modules["edge"] = edge
spec.loader.exec_module(edge)

AK, SK, TOKEN = "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "FQoGZXIvYXdzEJr//////////session"
FIXED = dt.datetime(2026, 11, 20, 12, 0, 0)

CASES = [
    ("sts", "us-east-1", "POST", "https://sts.amazonaws.com/", b"Action=GetCallerIdentity&Version=2011-06-15",
     {"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"}),
    ("s3", "us-west-2", "GET", "https://s3.us-west-2.amazonaws.com/my-bucket?list-type=2&prefix=a%20b%2Fc&max-keys=10", b"", {}),
    ("s3", "us-west-2", "PUT", "https://bucket.s3.us-west-2.amazonaws.com/dir/file%20name%2B%E2%9C%93.txt", b"hello", {"Content-Type": "text/plain"}),
    ("lambda", "us-west-2", "GET", "https://lambda.us-west-2.amazonaws.com/2015-03-31/functions/arn%3Aaws%3Alambda%3Aus-west-2%3A123%3Afunction%3Afoo/configuration", b"", {}),
    ("eks", "us-west-2", "GET", "https://eks.us-west-2.amazonaws.com/clusters/sbx-bench/access-entries/arn%3Aaws%3Aiam%3A%3A822547338935%3Arole%2Fsbx-control-bench", b"", {}),
    ("eks", "us-west-2", "GET", "https://eks.us-west-2.amazonaws.com/clusters/sbx-bench/access-entries/arn%3Aaws%3Aiam%3A%3A822547338935%3Auser%2Fcole", b"", {}),
    ("bedrock", "us-west-2", "POST", "https://bedrock-runtime.us-west-2.amazonaws.com/model/anthropic.claude-3-5-sonnet-20241022-v2%3A0/invoke", b"{}", {"Content-Type": "application/json"}),
    ("dynamodb", "us-west-2", "POST", "https://dynamodb.us-west-2.amazonaws.com/", b'{"TableName":"t"}',
     {"Content-Type": "application/x-amz-json-1.0", "X-Amz-Target": "DynamoDB_20120810.DescribeTable"}),
    ("execute-api", "us-west-2", "GET", "https://abc.execute-api.us-west-2.amazonaws.com/prod/a//b/../c?x=1&x=0&y=", b"", {}),
]


def botocore_sign(service, region, method, url, body, headers, token):
    creds = Credentials(AK, SK, token)
    req = AWSRequest(method=method, url=url, data=body, headers=dict(headers))
    auth = (S3SigV4Auth if service == "s3" else SigV4Auth)(creds, service, region)
    with mock.patch("botocore.auth.datetime") as m:
        m.datetime.utcnow.return_value = FIXED
        m.datetime.now.return_value = FIXED
        auth.add_auth(req)
    return req


@pytest.mark.parametrize("token", [None, TOKEN])
@pytest.mark.parametrize("case", CASES, ids=[c[0] + "-" + c[2] for c in CASES])
def test_matches_botocore(case, token):
    service, region, method, url, body, headers = case
    ref = botocore_sign(service, region, method, url, body, headers, token)

    parts = urlsplit(url)
    signed_line = ref.headers["Authorization"].split("SignedHeaders=")[1].split(",")[0]
    signed = signed_line.split(";")
    lower = {k.lower(): v for k, v in ref.headers.items()}
    lower["host"] = parts.netloc
    payload = lower.get("x-amz-content-sha256") or __import__("hashlib").sha256(body).hexdigest()
    ours = edge.sign(method, parts.path, parts.query, lower, signed, payload, service, region, AK, SK)
    assert ours == ref.headers["Authorization"]


def test_intercept_matching(monkeypatch):
    monkeypatch.setattr(edge, "INTERCEPT", ["amazonaws.com"])
    assert edge.intercepted("sts.amazonaws.com.")
    assert edge.intercepted("bucket.s3.us-west-2.amazonaws.com")
    assert edge.intercepted("eks.us-west-2.amazonaws.com")
    assert edge.intercepted("eks-fips.us-west-2.amazonaws.com")
    assert edge.intercepted("oidc.eks.us-west-2.amazonaws.com")
    assert edge.intercepted("eks.amazonaws.com")
    assert edge.intercepted("amazonaws.com")
    assert not edge.intercepted("131ef0b40f71f0a30f6d9c39080652de.gr7.us-west-2.eks.amazonaws.com")
    assert not edge.intercepted("131EF0B40F71F0A30F6D9C39080652DE.GR7.US-WEST-2.EKS.AMAZONAWS.COM.")
    assert not edge.intercepted("abcd1234.gr7.cn-north-1.eks.amazonaws.com.cn")
    assert not edge.intercepted("notamazonaws.com")
    assert not edge.intercepted("github.com")


def test_upstream_url_preserves_encoded_path_and_query():
    cases = [
        "/clusters/sbx-bench/access-entries/arn%3Aaws%3Aiam%3A%3A822547338935%3Arole%2Fsbx-control-bench",
        "/model/anthropic.claude-3-5-sonnet-20241022-v2%3A0/invoke",
        "/2015-03-31/functions/arn%3Aaws%3Alambda%3Aus-west-2%3A123%3Afunction%3Afoo/configuration",
        "/my-bucket?list-type=2&prefix=a%20b%2Fc&max-keys=10",
        "/prod/a//b/../c?x=1&x=0&y=",
        "/dir/file+name%2b%3a%2f.txt?foo=a%2Fb%3Ac&bar=1+2&empty=",
        "/a/b%23c?x=1#frag",
    ]
    for raw in cases:
        rp, _, rq = raw.partition("?")
        assert edge.upstream_url("eks.us-west-2.amazonaws.com", rp, rq).raw_path_qs == raw
    assert edge.upstream_url("eks.us-west-2.amazonaws.com", "", "").raw_path_qs == "/"


def test_gateway_preserves_wire_request_target_and_signature(monkeypatch):
    monkeypatch.setattr(edge, "INTERCEPT", ["amazonaws.com"])
    monkeypatch.setattr(edge, "DENY", [])
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", AK)
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", SK)
    monkeypatch.setenv("AWS_SESSION_TOKEN", TOKEN)
    monkeypatch.delenv("AWS_ROLE_ARN", raising=False)

    async def send_raw(port: int, raw_target: str, headers: dict[str, str]) -> bytes:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        lines = [f"GET {raw_target} HTTP/1.1"] + [f"{k}: {v}" for k, v in headers.items()] + ["Connection: close", "", ""]
        writer.write("\r\n".join(lines).encode("latin-1"))
        await writer.drain()
        data = await reader.read()
        writer.close()
        await writer.wait_closed()
        return data

    async def run():
        captured: list[tuple[str, dict[str, str]]] = []

        async def handle_upstream(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                head = await reader.readuntil(b"\r\n\r\n")
                lines = head.decode("latin-1").split("\r\n")
                hdrs: dict[str, str] = {}
                for line in lines[1:]:
                    if line:
                        k, _, v = line.partition(":")
                        hdrs[k.strip().lower()] = v.strip()
                captured.append((lines[0], hdrs))
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        up_srv = await asyncio.start_server(handle_upstream, "127.0.0.1", 0)
        upstream_port = up_srv.sockets[0].getsockname()[1]
        real_upstream = edge.upstream_url
        monkeypatch.setattr(
            edge,
            "upstream_url",
            lambda host, rp, rq: real_upstream("127.0.0.1", rp, rq, scheme="http", port=upstream_port),
        )

        gw = edge.Gateway()
        await gw.start()
        app = web.Application()
        app.router.add_route("*", "/{tail:.*}", gw.handle)
        runner = web.AppRunner(app, access_log=None, auto_decompress=False)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        gw_port = runner.addresses[0][1]

        try:
            target = "/clusters/sbx-bench/access-entries/arn%3Aaws%3Aiam%3A%3A822547338935%3Arole%2Fsbx-control-bench"
            host = "eks.us-west-2.amazonaws.com"
            empty_sha = hashlib.sha256(b"").hexdigest()

            # 1. Passthrough real credentials: request-target and Authorization must arrive verbatim.
            real_req = AWSRequest(method="GET", url=f"https://{host}{target}", data=b"", headers={"Host": host, "X-Amz-Content-SHA256": empty_sha})
            SigV4Auth(Credentials("ASIAREALKEY", "realsecret", "realtoken"), "eks", "us-west-2").add_auth(real_req)
            resp1 = await send_raw(gw_port, target, dict(real_req.headers))
            assert resp1.startswith(b"HTTP/1.1 200")

            # 2. Re-signed placeholder request: upstream must receive verbatim target and valid real SigV4.
            ph_req = AWSRequest(method="GET", url=f"https://{host}{target}", data=b"", headers={"Host": host, "X-Amz-Content-SHA256": empty_sha})
            SigV4Auth(Credentials(edge.PLACEHOLDER_AKID, "placeholder", None), "eks", "us-west-2").add_auth(ph_req)
            resp2 = await send_raw(gw_port, target, dict(ph_req.headers))
            assert resp2.startswith(b"HTTP/1.1 200")

            assert len(captured) == 2
            line1, hdrs1 = captured[0]
            assert line1 == f"GET {target} HTTP/1.1"
            assert hdrs1["authorization"] == real_req.headers["Authorization"]

            line2, hdrs2 = captured[1]
            assert line2 == f"GET {target} HTTP/1.1"
            wired_target = line2.split(" ")[1]
            wired_ts = dt.datetime.strptime(hdrs2["x-amz-date"], "%Y%m%dT%H%M%SZ")
            ref_req = AWSRequest(method="GET", url=f"https://{host}{wired_target}", data=b"", headers={"Host": host, "X-Amz-Content-SHA256": empty_sha})
            with mock.patch("botocore.auth.datetime") as m:
                m.datetime.utcnow.return_value = wired_ts
                m.datetime.now.return_value = wired_ts
                SigV4Auth(Credentials(AK, SK, TOKEN), "eks", "us-west-2").add_auth(ref_req)
            assert hdrs2["x-amz-security-token"] == TOKEN
            assert hdrs2["authorization"] == ref_req.headers["Authorization"]
        finally:
            if gw.session is not None:
                await gw.session.close()
            await runner.cleanup()
            up_srv.close()
            await up_srv.wait_closed()

    asyncio.run(run())


def test_parse_assume_role():
    xml = """<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleWithWebIdentityResult>
    <Credentials>
      <AccessKeyId>ASIAEXAMPLE</AccessKeyId>
      <SecretAccessKey>secret/example</SecretAccessKey>
      <SessionToken>session-token</SessionToken>
      <Expiration>2026-11-30T20:00:00Z</Expiration>
    </Credentials>
  </AssumeRoleWithWebIdentityResult>
</AssumeRoleWithWebIdentityResponse>"""
    akid, secret, token, exp = edge.parse_assume_role(xml)
    assert (akid, secret, token) == ("ASIAEXAMPLE", "secret/example", "session-token")
    assert exp.isoformat() == "2026-11-30T20:00:00+00:00"


def test_only_the_placeholder_key_is_resigned():
    """Requests signed with a real key (assumed-role credentials, AWS-presigned URLs) pass through."""
    assert edge.PLACEHOLDER_AKID == "AKIASBXPLACEHOLDER00"
    q = "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=ASIAREALKEY%2F20261202%2Fus-west-2%2Fs3%2Faws4_request&X-Amz-Signature=ab"
    assert edge.PRESIGNED_RE.search(q).group(1) == "ASIAREALKEY"
    assert edge.PRESIGNED_RE.search("list-type=2&prefix=X-Amz-Credential") is None
    mine = q.replace("ASIAREALKEY", edge.PLACEHOLDER_AKID).lower().replace("akiasbxplaceholder00", edge.PLACEHOLDER_AKID)
    assert edge.PRESIGNED_RE.search(mine).group(1) == edge.PLACEHOLDER_AKID
    header = "AWS4-HMAC-SHA256 Credential=ASIAREALKEY/20261202/us-west-2/sts/aws4_request, SignedHeaders=host;x-amz-date, Signature=abc123"
    assert edge.AUTH_RE.search(header).group(1) != edge.PLACEHOLDER_AKID
