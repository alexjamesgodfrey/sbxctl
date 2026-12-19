"""The edge's exchanged tokens (SBX_EDGE_EXCHANGES): got from the control plane's identity token
by RFC 8693 token exchange, put on the requests to the exchange's hosts in place of what the
sandbox sent, refreshed in the background, and got again once after a 401.

A control plane, a token endpoint and an upstream service stand in, in this process.
Runs with `python3 -m unittest` (or pytest) in this directory; needs aiohttp and cryptography.
"""

import asyncio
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
    """An edge token as the control plane signs them (its signature is the control plane's to check)."""
    return f"v1.{b64({'profile': 'team', 'sandbox': 'api', 'owner': person, 'bootId': 'b', 'use': 'edge'})}.sig-{person}"


def placeholder(person: str) -> str:
    return f"Bearer {b64({'alg': 'none'})}.{b64({'sbx_person': person})}.placeholder"


EDGE_TOKEN = edge_token("ada")


class World:
    """The control plane, the service's token endpoint, and the service, as one fake server."""

    def __init__(self, life: int = 900) -> None:
        self.life = life
        self.identity_asks: list[dict] = []
        self.exchanges: list[dict] = []
        self.seen: list[dict] = []
        self.refuse: set[str] = set()
        self.issued = 0
        # What the token endpoint says to every exchange instead of a token (a broker's refusal).
        self.refusal: dict | None = None

    async def identity(self, request: web.Request) -> web.Response:
        self.identity_asks.append({"auth": request.headers.get("Authorization"), "body": await request.json()})
        auth = request.headers.get("Authorization", "")
        person = next((p for p in ("ada", "bo") if auth == f"Bearer {edge_token(p)}"), None)
        if person is None:
            return web.json_response({"error": "not the edge"}, status=403)
        return web.json_response({"token": f"jwt-{person}-{len(self.identity_asks)}", "expires_in": 300})

    async def exchange(self, request: web.Request) -> web.Response:
        form = dict(await request.post())
        self.exchanges.append(form)
        if form.get("grant_type") != "urn:ietf:params:oauth:grant-type:token-exchange" or form.get("subject_token_type") != "urn:ietf:params:oauth:token-type:jwt":
            return web.json_response({"error": "invalid_request"}, status=400)
        if self.refusal is not None:
            return web.json_response(self.refusal, status=400)
        self.issued += 1
        person = form["subject_token"].split("-")[1]
        prefix = "agent" if person == "ada" else f"agent-{person}"
        return web.json_response({"access_token": f"{prefix}-{self.issued}", "issued_token_type": "urn:ietf:params:oauth:token-type:access_token", "token_type": "Bearer", "expires_in": self.life})

    async def upstream(self, request: web.Request) -> web.Response:
        body = await request.read()
        auth = request.headers.get("Authorization")
        self.seen.append({"auth": auth, "all": request.headers.getall("Authorization", []), "body": body, "path": request.path_qs})
        if auth in self.refuse:
            return web.Response(status=401, text="expired")
        return web.json_response({"ok": True, "auth": auth, "body": len(body)})

    def app(self) -> web.Application:
        app = web.Application(client_max_size=0)
        app.router.add_post("/v1/sandbox/identity-token", self.identity)
        app.router.add_post("/token", self.exchange)
        app.router.add_route("*", "/api/{tail:.*}", self.upstream)
        return app


class Base(unittest.IsolatedAsyncioTestCase):
    # The exchange the edge is given, with the token endpoint's address filled in.
    exchange = {"id": "acme", "domains": ["acme.test"], "audience": "https://auth.acme.test"}
    intercept = "amazonaws.com,acme.test"

    async def asyncSetUp(self) -> None:
        self.world = World()
        self.fake = TestServer(self.world.app())
        await self.fake.start_server()
        base = str(self.fake.make_url("")).rstrip("/")
        env = {
            "SBX_INTERCEPT": self.intercept,
            "SBX_EDGE_EXCHANGES": json.dumps([{**self.exchange, "tokenEndpoint": f"{base}/token"}]),
            "SBX_EDGE_TOKEN": EDGE_TOKEN,
            "SBX_IDENTITY_URL": f"{base}/v1/sandbox/identity-token",
            "AWS_ACCESS_KEY_ID": "AKIDEXAMPLE",
            "AWS_SECRET_ACCESS_KEY": "secret",
        }
        self.env = mock.patch.dict(os.environ, env)
        self.env.start()
        import edge

        self.edge = importlib.reload(edge)
        self.gw = self.edge.Gateway()
        await self.gw.start()
        # The service is the fake: the edge sends there what it would send to https://<host>.
        self.gw.upstream_of = lambda host: base + "/api"
        app = web.Application(client_max_size=0)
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

    async def ask(self, method: str = "GET", host: str = "api.acme.test", **kwargs):
        async with self.client.request(method, self.proxy.make_url("/x?y=1"), headers={"Host": host, **kwargs.pop("headers", {})}, **kwargs) as r:
            return r.status, await r.text()


class ExchangeTest(Base):
    async def test_the_sandbox_header_is_replaced_by_the_exchanged_token(self) -> None:
        status, _ = await self.ask(headers={"Authorization": "Bearer sbx-placeholder"})
        self.assertEqual(status, 200)
        self.assertEqual(self.world.seen[-1]["all"], ["Bearer agent-1"])
        self.assertEqual(self.world.seen[-1]["path"], "/api/x?y=1")
        self.assertEqual(self.world.identity_asks, [{"auth": f"Bearer {EDGE_TOKEN}", "body": {"audience": "https://auth.acme.test"}}])
        self.assertEqual(self.world.exchanges[0]["subject_token"], "jwt-ada-1")
        # Cached: a second request needs no new exchange.
        await self.ask()
        self.assertEqual(self.world.seen[-1]["auth"], "Bearer agent-1")
        self.assertEqual(len(self.world.exchanges), 1)

    async def test_hosts_outside_the_exchange_get_nothing(self) -> None:
        ex = self.gw.exchanges
        self.assertIsNone(ex.exchange_for("acme.test.evil.example"))
        self.assertIsNone(ex.exchange_for("sts.amazonaws.com"))
        self.assertIsNotNone(ex.exchange_for("acme.test"))
        self.assertIsNotNone(ex.exchange_for("auth.acme.test"))

    async def test_the_maker_only(self) -> None:
        # The maker's placeholder, or none: the maker's token.
        await self.ask(headers={"Authorization": placeholder("ada")})
        self.assertEqual(self.world.seen[-1]["auth"], "Bearer agent-1")
        # Anyone else's placeholder (someone let in to the maker's sandbox): refused, saying why,
        # and nothing is asked for or sent.
        status, text = await self.ask(headers={"Authorization": placeholder("bo")})
        self.assertEqual(status, 403)
        self.assertIn("no acme token for bo here", text)
        self.assertIn("use a sandbox of your own", text)
        self.assertEqual(len(self.world.seen), 1)
        self.assertEqual(len(self.world.exchanges), 1)
        # A name that is no name is the maker's (and reads no file).
        self.assertIsNone(self.edge.placeholder_person(placeholder("../etc/passwd")))

    async def test_a_refusal_is_remembered(self) -> None:
        # The control plane refuses the edge's token: the first request asks, the next doesn't.
        self.gw.exchanges.sources["acme"].edge_token = edge_token("cy")
        self.gw.exchanges.sources["acme"].token = None
        status, _ = await self.ask()
        self.assertEqual(status, 503)
        asked = len(self.world.identity_asks)
        status, text = await self.ask()
        self.assertEqual(status, 503)
        self.assertIn("gave no identity token", text)
        self.assertEqual(len(self.world.identity_asks), asked)

    async def test_a_401_gets_a_new_token_and_the_request_goes_once_more(self) -> None:
        await self.ask()
        self.world.refuse.add("Bearer agent-1")
        status, _ = await self.ask("POST", data=b"x" * 1000)
        self.assertEqual(status, 200)
        self.assertEqual([s["auth"] for s in self.world.seen[-2:]], ["Bearer agent-1", "Bearer agent-2"])
        self.assertEqual(self.world.seen[-1]["body"], b"x" * 1000)

    async def test_only_once(self) -> None:
        await self.ask()
        self.world.refuse.update({"Bearer agent-1", "Bearer agent-2", "Bearer agent-3"})
        status, _ = await self.ask()
        self.assertEqual(status, 401)
        self.assertEqual(len(self.world.exchanges), 2)

    async def test_401s_dont_trade_again_and_again(self) -> None:
        await self.ask()
        self.world.refuse.update({"Bearer agent-1", "Bearer agent-2", "Bearer agent-3"})
        await self.ask()
        self.assertEqual(len(self.world.exchanges), 2)
        # Another 401 at once: no new exchange, and the request is not sent again.
        seen = len(self.world.seen)
        status, _ = await self.ask()
        self.assertEqual(status, 401)
        self.assertEqual(len(self.world.exchanges), 2)
        self.assertEqual(len(self.world.seen), seen + 1)

    async def test_the_same_token_again_is_not_sent_again(self) -> None:
        await self.ask()
        self.world.refuse.add("Bearer agent-1")
        # The token endpoint gives the token it gave before.
        self.world.issued = 0
        seen = len(self.world.seen)
        status, _ = await self.ask()
        self.assertEqual(status, 401)
        self.assertEqual(len(self.world.exchanges), 2)
        self.assertEqual(len(self.world.seen), seen + 1)

    async def test_a_remembered_refusal_holds_after_a_401(self) -> None:
        await self.ask()
        source = self.gw.exchanges.sources["acme"]
        source.refused = (float("inf"), self.edge.ExchangeRefused("no"))
        self.world.refuse.add("Bearer agent-1")
        status, _ = await self.ask()
        self.assertEqual(status, 401)
        self.assertEqual(len(self.world.exchanges), 1)

    async def test_a_body_too_big_to_keep_is_not_sent_again(self) -> None:
        await self.ask()
        self.world.refuse.add("Bearer agent-1")
        big = b"y" * ((1 << 20) + 1)
        status, _ = await self.ask("PUT", data=big)
        self.assertEqual(status, 401)
        self.assertEqual(len(self.world.exchanges), 1)

    async def test_the_background_refresh_runs_at_80_percent(self) -> None:
        self.world.life = 1
        task = asyncio.create_task(self.gw.exchanges.makers()[0].run(self.gw.session))
        try:
            await asyncio.sleep(0.2)
            self.assertEqual(len(self.world.exchanges), 1)  # warm at start
            await asyncio.sleep(1.0)
            self.assertGreaterEqual(len(self.world.exchanges), 2)
        finally:
            task.cancel()

    async def test_without_a_token_the_request_is_refused_and_says_why(self) -> None:
        self.gw.exchanges.makers()[0].edge_token = "v1.not-the-edge"
        status, text = await self.ask(headers={"Authorization": "Bearer sbx-placeholder"})
        self.assertEqual(status, 503)
        self.assertIn("no acme token", text)
        self.assertEqual(self.world.seen, [])

    async def test_tokens_are_never_logged(self) -> None:
        with self.assertLogs("edge", level="DEBUG") as logs:
            await self.ask()
            self.world.refuse.add("Bearer agent-1")
            await self.ask()
        said = "\n".join(logs.output)
        self.assertNotIn("agent-", said)
        self.assertNotIn("jwt-", said)
        self.assertNotIn("sig-", said)
        self.assertNotIn(EDGE_TOKEN, said)
        self.assertEqual(self.gw.exchanges.owner, "ada")


def basic(user: str, password: str) -> str:
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


class GithubBrokerTest(Base):
    """GitHub from an identity broker (plugins/github `broker`): the exchange asks for resource
    github, and the placeholders git and gh send are rebuilt as GitHub takes them."""

    exchange = {"id": "github", "domains": ["github.com", "githubusercontent.com"], "audience": "https://auth.example.com",
                "resource": "github", "basicUser": "x-access-token"}
    intercept = "amazonaws.com,github.com,githubusercontent.com"

    async def test_git_basic_is_rebuilt_with_the_brokers_token(self) -> None:
        status, _ = await self.ask(host="github.com", headers={"Authorization": basic("x-access-token", "sbx-gh-ada")})
        self.assertEqual(status, 200)
        self.assertEqual(self.world.seen[-1]["all"], [basic("x-access-token", "agent-1")])
        self.assertEqual(self.world.exchanges[0]["resource"], "github")
        self.assertEqual(self.world.identity_asks[0]["body"], {"audience": "https://auth.example.com"})

    async def test_gh_keeps_its_scheme(self) -> None:
        await self.ask(host="api.github.com", headers={"Authorization": "token sbx-gh-ada"})
        self.assertEqual(self.world.seen[-1]["auth"], "token agent-1")
        await self.ask(host="api.github.com", headers={"Authorization": "Bearer sbx-gh-ada"})
        self.assertEqual(self.world.seen[-1]["auth"], "Bearer agent-1")
        # One exchange for both: cached for the maker.
        self.assertEqual(len(self.world.exchanges), 1)

    async def test_without_a_placeholder_the_request_goes_as_it_was(self) -> None:
        await self.ask(host="raw.githubusercontent.com")
        self.assertIsNone(self.world.seen[-1]["auth"])
        await self.ask(host="api.github.com", headers={"Authorization": "Bearer ghs_its_own"})
        self.assertEqual(self.world.seen[-1]["auth"], "Bearer ghs_its_own")
        self.assertEqual(self.world.exchanges, [])

    async def test_a_visitor_gets_nothing(self) -> None:
        status, text = await self.ask(host="github.com", headers={"Authorization": basic("x-access-token", "sbx-gh-bo")})
        self.assertEqual(status, 403)
        self.assertIn("no github token for bo here", text)
        self.assertEqual(self.world.seen, [])
        self.assertEqual(self.world.exchanges, [])

    async def test_the_brokers_refusal_reaches_the_sandbox_and_is_not_kept_long(self) -> None:
        self.world.refusal = {"error": "invalid_grant", "error_description": "ada has not linked a GitHub account: link it at https://auth.example.com/settings"}
        status, text = await self.ask(host="api.github.com", headers={"Authorization": "token sbx-gh-ada"})
        self.assertEqual(status, 403)
        self.assertIn("invalid_grant ada has not linked a GitHub account: link it at https://auth.example.com/settings", text)
        self.assertEqual(self.world.seen, [])
        # Remembered for a while only: once it has passed, the next request asks again and,
        # linked now, is served.
        asked = len(self.world.exchanges)
        await self.ask(host="api.github.com", headers={"Authorization": "token sbx-gh-ada"})
        self.assertEqual(len(self.world.exchanges), asked)
        self.world.refusal = None
        source = self.gw.exchanges.sources["github"]
        source.refused = (0.0, source.refused[1])
        status, _ = await self.ask(host="api.github.com", headers={"Authorization": "token sbx-gh-ada"})
        self.assertEqual(status, 200)
        self.assertEqual(self.world.seen[-1]["auth"], "token agent-1")

    async def test_a_401_from_github_gets_a_new_token_in_the_same_form(self) -> None:
        await self.ask(host="github.com", headers={"Authorization": basic("x-access-token", "sbx-gh-ada")})
        self.world.refuse.add(basic("x-access-token", "agent-1"))
        status, _ = await self.ask("POST", host="github.com", headers={"Authorization": basic("x-access-token", "sbx-gh-ada")}, data=b"pack")
        self.assertEqual(status, 200)
        self.assertEqual(self.world.seen[-1]["auth"], basic("x-access-token", "agent-2"))

    async def test_placeholder_forms(self) -> None:
        pa = self.edge.placeholder_auth
        self.assertEqual(pa(basic("x-access-token", "sbx-gh-ada")), ("Basic", "ada"))
        self.assertEqual(pa(basic("sbx-gh-ada", "")), ("Basic", "ada"))
        self.assertEqual(pa("token sbx-gh-ada"), ("token", "ada"))
        self.assertEqual(pa(placeholder("ada")), ("Bearer", "ada"))
        self.assertEqual(pa("token ghp_real"), (None, None))
        self.assertEqual(pa(basic("x-access-token", "ghp_real")), (None, None))
        self.assertEqual(pa("Basic !!notbase64"), (None, None))
        self.assertEqual(pa(""), (None, None))


class Parsing(unittest.TestCase):
    def test_defaults_and_errors(self) -> None:
        with mock.patch.dict(os.environ, {"SBX_EDGE_EXCHANGES": json.dumps([{"id": "s", "domains": [".Example.COM"], "tokenEndpoint": "https://e/t", "audience": "a"}])}):
            import edge

            edge = importlib.reload(edge)
            [one] = edge.load_exchanges()
            self.assertEqual(one["domains"], ["example.com"])
            self.assertEqual((one["header"], one["format"]), ("Authorization", "Bearer {token}"))
            self.assertEqual(edge._why(400, '{"error":"invalid_grant","error_description":"no delegation","access_token":"leak"}'), "HTTP 400: invalid_grant no delegation")
            self.assertEqual(edge._why(500, "<html>token</html>"), "HTTP 500")


if __name__ == "__main__":
    unittest.main()
