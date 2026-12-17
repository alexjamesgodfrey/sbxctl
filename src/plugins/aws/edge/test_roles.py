"""A role per person (SBX_AWS_ROLE_PER_PERSON): each person's requests, signed with their own
placeholder access key id, are re-signed with their own role's credentials, assumed at STS with
the control plane's identity of the sandbox for them; the sandbox's own placeholder is the maker's.

A control plane, STS and an AWS service stand in, in this process.
Runs with `python3 -m unittest` (or pytest) in this directory; needs aiohttp and cryptography.
"""

import base64
import importlib
import json
import os
import sys
import tempfile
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
    async def asyncSetUp(self) -> None:
        self.world = World()
        self.people = tempfile.mkdtemp(prefix="edge-people-")
        self.fake = TestServer(self.world.app())
        await self.fake.start_server()
        base = str(self.fake.make_url("")).rstrip("/")
        env = {
            "SBX_INTERCEPT": "amazonaws.com",
            "SBX_NAME": "api",
            "AWS_REGION": "us-west-2",
            "SBX_AWS_ROLE_PER_PERSON": "arn:aws:iam::123456789012:role/people/{person}-dev",
            "SBX_EDGE_TOKEN": edge_token("ada"),
            "SBX_IDENTITY_URL": f"{base}/v1/sandbox/identity-token",
            "SBX_STS_ENDPOINT": f"{base}/sts",
            "SBX_EDGE_PEOPLE_DIR": self.people,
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

    def let_in(self, person: str) -> None:
        Path(self.people, f"{person}.edge-token").write_text(edge_token(person))

    async def ask(self, akid: str):
        auth = f"AWS4-HMAC-SHA256 Credential={akid}/20260101/us-west-2/sts/aws4_request, SignedHeaders=host;x-amz-date, Signature=00ab"
        async with self.client.get(self.proxy.make_url("/?Action=GetCallerIdentity"), headers={"Host": "sts.us-west-2.amazonaws.com", "Authorization": auth, "X-Amz-Date": "20260101T000000Z"}) as r:
            return r.status, await r.text()

    async def test_each_person_signs_as_their_own_role(self) -> None:
        self.assertEqual(self.edge.person_akid("ada"), "AKIASBXA4399D9AD8B97")
        # The sandbox's own placeholder: the maker's role.
        status, _ = await self.ask("AKIASBXPLACEHOLDER00")
        self.assertEqual(status, 200)
        self.assertIn("Credential=ASIAADA/", self.world.seen[-1]["auth"])
        self.assertEqual(self.world.seen[-1]["token"], "session-ada")
        # Someone let in, with their own placeholder: their role, not the maker's.
        self.let_in("bo")
        status, _ = await self.ask(self.edge.person_akid("bo"))
        self.assertEqual(status, 200)
        self.assertIn("Credential=ASIABO/", self.world.seen[-1]["auth"])
        self.assertEqual(self.world.seen[-1]["token"], "session-bo")
        # The identity is asked for STS, the roles are each person's, the sessions named for them.
        self.assertEqual({a["audience"] for a in self.world.identity_asks}, {"sts.amazonaws.com"})
        self.assertEqual([(a["RoleArn"], a["RoleSessionName"]) for a in self.world.assumed], [
            ("arn:aws:iam::123456789012:role/people/ada-dev", "sbx-ada-api"),
            ("arn:aws:iam::123456789012:role/people/bo-dev", "sbx-bo-api"),
        ])
        # Kept: no more STS calls for either.
        await self.ask("AKIASBXPLACEHOLDER00")
        await self.ask(self.edge.person_akid("bo"))
        self.assertEqual(len(self.world.assumed), 2)

    async def test_no_one_signs_as_someone_not_here_and_a_refusal_is_said(self) -> None:
        # A placeholder of someone not let in: refused, and nothing is signed or sent.
        status, text = await self.ask(self.edge.person_akid("cy"))
        self.assertEqual(status, 403)
        self.assertIn("InvalidClientTokenId", text)
        self.assertEqual(self.world.seen, [])
        # Someone let in whom STS refuses: told why, with nothing secret.
        self.let_in("eve")
        status, text = await self.ask(self.edge.person_akid("eve"))
        self.assertEqual(status, 403)
        self.assertIn("SbxEdgeNoRole", text)
        self.assertIn("eve has no AWS role here", text)
        self.assertIn("AccessDenied", text)
        self.assertNotIn("jwt-eve", text)
        self.assertEqual(self.world.seen, [])
        # A key that is not a placeholder (real credentials the sandbox got itself) passes as it is.
        status, _ = await self.ask("ASIAREALKEY000000000")
        self.assertEqual(status, 200)
        self.assertIn("Credential=ASIAREALKEY000000000/", self.world.seen[-1]["auth"])


if __name__ == "__main__":
    unittest.main()
