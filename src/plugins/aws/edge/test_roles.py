"""A role per person (SBX_AWS_ROLE_PER_PERSON), which in a sandbox is its maker's only: requests
signed with the sandbox's placeholder are re-signed with the maker's role's credentials, assumed at
STS with the control plane's identity of the sandbox; the visitor placeholder (someone let in to
another's sandbox) is refused, as is any other placeholder.

A control plane, STS and an AWS service stand in, in this process.
Runs with `python3 -m unittest` (or pytest) in this directory; needs aiohttp and cryptography.
"""

import base64
import importlib
import json
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

from aiohttp import ClientSession, web
from aiohttp.test_utils import TestServer

sys.path.insert(0, str(Path(__file__).parent))


def b64(value: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("=")


def edge_token(person: str) -> str:
    return f"v1.{b64({'profile': 'team', 'sandbox': 'api', 'owner': person, 'bootId': 'b', 'use': 'edge'})}.sig-{person}"


class World:
    """The control plane's identity route, STS, and an AWS service, as one fake server."""

    def __init__(self) -> None:
        self.identity_asks: list[dict] = []
        self.assumed: list[dict] = []
        self.seen: list[dict] = []

    async def identity(self, request: web.Request) -> web.Response:
        body = await request.json()
        self.identity_asks.append(body)
        auth = request.headers.get("Authorization", "")
        person = next((p for p in ("ada", "bo", "eve") if auth == f"Bearer {edge_token(p)}"), None)
        if person is None:
            return web.json_response({"error": "not the edge"}, status=403)
        return web.json_response({"token": f"jwt-{person}", "expires_in": 300})

    async def sts(self, request: web.Request) -> web.Response:
        form = dict(await request.post())
        self.assumed.append(form)
        who = form["WebIdentityToken"].removeprefix("jwt-")
        if who == "eve":
            return web.Response(status=403, content_type="text/xml", text="<ErrorResponse><Error><Code>AccessDenied</Code><Message>Not authorized to perform sts:AssumeRoleWithWebIdentity</Message></Error></ErrorResponse>")
        return web.Response(content_type="text/xml", text=(
            '<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleWithWebIdentityResult><Credentials>'
            f"<AccessKeyId>ASIA{who.upper()}</AccessKeyId><SecretAccessKey>secret-{who}</SecretAccessKey><SessionToken>session-{who}</SessionToken>"
            "<Expiration>2099-01-01T00:00:00Z</Expiration></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>"))

    async def upstream(self, request: web.Request) -> web.Response:
        self.seen.append({"auth": request.headers.get("Authorization", ""), "token": request.headers.get("X-Amz-Security-Token")})
        return web.json_response({"ok": True})

    def app(self) -> web.Application:
        app = web.Application()
        app.router.add_post("/v1/sandbox/identity-token", self.identity)
        app.router.add_post("/sts", self.sts)
        app.router.add_route("*", "/api/{tail:.*}", self.upstream)
        return app


class RolesTest(unittest.IsolatedAsyncioTestCase):
    maker = "ada"

    async def asyncSetUp(self) -> None:
        self.world = World()
        self.fake = TestServer(self.world.app())
        await self.fake.start_server()
        base = str(self.fake.make_url("")).rstrip("/")
        env = {
            "SBX_INTERCEPT": "amazonaws.com",
            "SBX_NAME": "api",
            "AWS_REGION": "us-west-2",
            "SBX_AWS_ROLE_PER_PERSON": "arn:aws:iam::123456789012:role/people/{person}-dev",
            "SBX_EDGE_TOKEN": edge_token(self.maker),
            "SBX_IDENTITY_URL": f"{base}/v1/sandbox/identity-token",
            "SBX_STS_ENDPOINT": f"{base}/sts",
        }
        self.env = mock.patch.dict(os.environ, env)
        self.env.start()
        for k in ("AWS_ROLE_ARN", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "SBX_EDGE_EXCHANGES"):
            os.environ.pop(k, None)
        import edge

        self.edge = importlib.reload(edge)
        self.gw = self.edge.Gateway()
        await self.gw.start()
        self.gw.upstream_of = lambda host: base + "/api"
        app = web.Application()
        app.router.add_route("*", "/{tail:.*}", self.gw.handle)
        self.proxy = TestServer(app)
        await self.proxy.start_server()
        self.client = ClientSession()

    async def asyncTearDown(self) -> None:
        await self.client.close()
        await self.gw.session.close()
        await self.proxy.close()
        await self.fake.close()
        self.env.stop()

    async def ask(self, akid: str):
        auth = f"AWS4-HMAC-SHA256 Credential={akid}/20260101/us-west-2/sts/aws4_request, SignedHeaders=host;x-amz-date, Signature=00ab"
        async with self.client.get(self.proxy.make_url("/?Action=GetCallerIdentity"), headers={"Host": "sts.us-west-2.amazonaws.com", "Authorization": auth, "X-Amz-Date": "20260101T000000Z"}) as r:
            return r.status, await r.text()

    async def test_the_sandbox_signs_as_its_makers_role(self) -> None:
        status, _ = await self.ask("AKIASBXPLACEHOLDER00")
        self.assertEqual(status, 200)
        self.assertIn("Credential=ASIAADA/", self.world.seen[-1]["auth"])
        self.assertEqual(self.world.seen[-1]["token"], "session-ada")
        self.assertEqual({a["audience"] for a in self.world.identity_asks}, {"sts.amazonaws.com"})
        self.assertEqual([(a["RoleArn"], a["RoleSessionName"]) for a in self.world.assumed], [("arn:aws:iam::123456789012:role/people/ada-dev", "sbx-ada-api")])
        # Kept: no more STS calls.
        await self.ask("AKIASBXPLACEHOLDER00")
        self.assertEqual(len(self.world.assumed), 1)

    async def test_a_visitor_never_gets_a_role_here_and_is_told_why(self) -> None:
        status, text = await self.ask(self.edge.VISITOR_AKID)
        self.assertEqual(status, 403)
        self.assertIn("SbxEdgeNotYourSandbox", text)
        self.assertIn("use a sandbox of your own", text)
        # Any other placeholder: refused too. Nothing was asked for, signed or sent.
        status, text = await self.ask("AKIASBXSOMETHINGELSE")
        self.assertEqual(status, 403)
        self.assertIn("InvalidClientTokenId", text)
        self.assertEqual((self.world.identity_asks, self.world.assumed, self.world.seen), ([], [], []))
        # A key that is not a placeholder (real credentials the sandbox got itself) passes as it is.
        status, _ = await self.ask("ASIAREALKEY000000000")
        self.assertEqual(status, 200)
        self.assertIn("Credential=ASIAREALKEY000000000/", self.world.seen[-1]["auth"])


class RefusedRoleTest(RolesTest):
    """A maker whom STS refuses (eve): told why, with nothing secret, and remembered."""

    maker = "eve"

    async def test_the_sandbox_signs_as_its_makers_role(self) -> None:
        status, text = await self.ask("AKIASBXPLACEHOLDER00")
        self.assertEqual(status, 403)
        self.assertIn("SbxEdgeNoRole", text)
        self.assertIn("eve has no AWS role here", text)
        self.assertIn("AccessDenied", text)
        self.assertNotIn("jwt-eve", text)
        self.assertEqual(self.world.seen, [])
        # Asked again at once: remembered, neither the control plane nor STS asked.
        asked = (len(self.world.identity_asks), len(self.world.assumed))
        status, _ = await self.ask("AKIASBXPLACEHOLDER00")
        self.assertEqual(status, 403)
        self.assertEqual((len(self.world.identity_asks), len(self.world.assumed)), asked)


if __name__ == "__main__":
    unittest.main()
