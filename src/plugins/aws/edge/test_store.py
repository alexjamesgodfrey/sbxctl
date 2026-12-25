"""The edge with the one store of sandbox secrets (SBX_SECRETS_URL, SBX_EDGE_SECRETS): what its
sandbox is given is fetched from the control plane with the edge's token, kept in memory, used for
the maker's GitHub token and for the headers of rules with a secret (SBX_EDGE_HEADERS), fetched
again when a service refuses it, and never logged.

A control plane and an upstream service stand in, in this process.
Runs with `python3 -m unittest` (or pytest) in this directory; needs aiohttp and cryptography.
"""

import asyncio
import base64
import importlib
import json
import logging
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

from aiohttp import ClientSession, web
from aiohttp.test_utils import TestServer

sys.path.insert(0, str(Path(__file__).parent))

EDGE_TOKEN = "v1.eyJvd25lciI6ImFkYSJ9.sig"


def basic(user: str, password: str) -> str:
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


class World:
    """The control plane's secrets route, and the services the edge sends to."""

    def __init__(self) -> None:
        self.asks: list[dict] = []
        self.token = "github_pat_first"
        self.key = "lin-1"
        self.seen: list[dict] = []
        self.refuse: set[str] = set()
        self.status = 200
        # As CloudFront does in front of the control plane: a client that accepts gzip gets it.
        self.compress = False
        # Refusals to give before answering (a control plane that is briefly out of reach).
        self.fail_first = 0

    async def secrets(self, request: web.Request) -> web.Response:
        self.asks.append({"auth": request.headers.get("Authorization"), "body": await request.json()})
        if request.headers.get("Authorization") != f"Bearer {EDGE_TOKEN}":
            return web.json_response({"error": "not the edge"}, status=401)
        if self.fail_first > 0:
            self.fail_first -= 1
            return web.json_response({"error": "not yet"}, status=503)
        if self.status != 200:
            return web.json_response({"error": "ada may no longer use profile team"}, status=self.status)
        answer = web.json_response({
            "secrets": {
                "sbx-github-ada": {"SBX_GH_TOKEN_ADA": self.token, "SBX_GH_LOGIN_ADA": "ada-gh"},
                "p.ada.linear": {"LINEAR_KEY": self.key},
                "sbx-edge-ca": {"SBX_CA_KEY": "ca-key", "SBX_CA_CERT": "ca-cert"},
                "p.ada.other": {"SBX_CA_KEY": "not-the-ca", "SBX_CA_CERT": "not-the-ca"},
            },
            "missing": ["sbx-gone"],
            "refreshSeconds": 300,
        })
        self.asks[-1]["accept_encoding"] = request.headers.get("Accept-Encoding")
        if self.compress and "gzip" in (request.headers.get("Accept-Encoding") or ""):
            answer.enable_compression(web.ContentCoding.gzip)
        return answer

    async def upstream(self, request: web.Request) -> web.Response:
        auth = request.headers.get("Authorization")
        self.seen.append({"auth": auth, "path": request.path_qs, "host": request.headers.get("Host")})
        if auth in self.refuse:
            return web.Response(status=401, text="bad credentials")
        return web.json_response({"ok": True}, headers={"github-authentication-token-expiration": "2000-01-01 00:00:00 UTC"})

    def app(self) -> web.Application:
        app = web.Application()
        app.router.add_post("/v1/sandbox/secrets", self.secrets)
        app.router.add_route("*", "/api/{tail:.*}", self.upstream)
        return app


class StoreTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.world = World()
        self.fake = TestServer(self.world.app())
        await self.fake.start_server()
        base = str(self.fake.make_url("")).rstrip("/")
        env = {
            "SBX_INTERCEPT": "github.com,api.linear.app",
            "SBX_GITHUB_DOMAINS": "github.com",
            "SBX_EDGE_TOKEN": EDGE_TOKEN,
            "SBX_SECRETS_URL": f"{base}/v1/sandbox/secrets",
            "SBX_EDGE_SECRETS": json.dumps(["sbx-github-ada", "p.ada.linear", "sbx-edge-ca"]),
            "SBX_EDGE_HEADERS": json.dumps([{"domain": "api.linear.app", "headers": {"Authorization": "Bearer $LINEAR_KEY"}, "secret": "p.ada.linear"}]),
            "SBX_AWS_OFF": "1",
            "SBX_CA_SECRET": "sbx-edge-ca",
        }
        self.env = mock.patch.dict(os.environ, env)
        self.env.start()
        for key in [k for k in os.environ if k.startswith("SBX_GH_TOKEN_")]:
            del os.environ[key]
        import edge

        self.edge = importlib.reload(edge)
        self.edge.STORE = self.edge.StoreSecrets()
        self.gw = self.edge.Gateway()
        await self.gw.start()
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

    async def send_raw(self, target: str, host: str, auth: str | None = None) -> tuple[int, str]:
        """A request as the sandbox could write it, target and Host as given."""
        reader, writer = await asyncio.open_connection(self.proxy.host, self.proxy.port)
        writer.write(f"GET {target} HTTP/1.1\r\nHost: {host}\r\n{f'Authorization: {auth}' + chr(13) + chr(10) if auth else ''}Connection: close\r\n\r\n".encode())
        await writer.drain()
        said = (await reader.read()).decode(errors="replace")
        writer.close()
        head, _, body = said.partition("\r\n\r\n")
        return int(head.split(" ")[1]), body

    async def send(self, host: str, auth: str | None = None) -> tuple[int, str]:
        headers = {"Host": host, **({"Authorization": auth} if auth else {})}
        async with self.client.get(self.proxy.make_url("/x"), headers=headers) as r:
            return r.status, await r.text()

    async def test_fetched_with_the_edge_token_and_kept_in_memory_only(self) -> None:
        with self.assertLogs("edge", level="INFO") as logs:
            await self.edge.STORE.first(self.gw.session)
        self.assertEqual(self.world.asks[0]["auth"], f"Bearer {EDGE_TOKEN}")
        self.assertEqual(self.edge.secret_value("SBX_GH_TOKEN_ADA"), "github_pat_first")
        # Not put where the sandbox or another process could read it.
        self.assertNotIn("SBX_GH_TOKEN_ADA", os.environ)
        said = "\n".join(logs.output)
        self.assertIn("sbx-github-ada", said)
        self.assertIn("not kept: sbx-gone", said)
        self.assertNotIn("github_pat_first", said)
        self.assertNotIn("lin-1", said)

    async def test_a_control_plane_behind_a_compressing_cdn_is_read(self) -> None:
        # The edge reads what it fetches itself as text, undecompressed: it must not ask for gzip.
        self.world.compress = True
        await self.edge.STORE.first(self.gw.session)
        self.assertEqual(self.world.asks[0]["accept_encoding"], "identity")
        self.assertEqual(self.edge.secret_value("SBX_GH_TOKEN_ADA"), "github_pat_first")

    async def test_the_makers_github_token_is_swapped_in_and_a_visitors_refused(self) -> None:
        await self.edge.STORE.first(self.gw.session)
        status, _ = await self.send("api.github.com", "Bearer sbx-gh-ada")
        self.assertEqual(status, 200)
        self.assertEqual(self.world.seen[-1]["auth"], "Bearer github_pat_first")
        status, said = await self.send("github.com", basic("x-access-token", "sbx-gh-bo"))
        self.assertEqual(status, 403)
        self.assertIn("a sandbox acts as its maker only", said)

    async def test_a_rule_with_a_secret_gets_its_headers_from_the_store(self) -> None:
        await self.edge.STORE.first(self.gw.session)
        status, _ = await self.send("api.linear.app", "Bearer whatever-the-sandbox-sent")
        self.assertEqual(status, 200)
        self.assertEqual(self.world.seen[-1]["auth"], "Bearer lin-1")
        # Another host of the same domain is not the rule's.
        self.assertEqual(self.edge.header_rule(self.gw.header_rules, "eu.api.linear.app"), [])

    async def test_a_refused_token_is_fetched_again_once_and_the_request_sent_again(self) -> None:
        await self.edge.STORE.first(self.gw.session)
        self.edge.STORE.tried_at -= 60
        self.world.refuse.add("Bearer github_pat_first")
        self.world.token = "github_pat_second"
        status, _ = await self.send("api.github.com", "Bearer sbx-gh-ada")
        self.assertEqual(status, 200)
        self.assertEqual([s["auth"] for s in self.world.seen], ["Bearer github_pat_first", "Bearer github_pat_second"])
        # A refusal moments later does not ask the control plane again.
        asks = len(self.world.asks)
        self.world.refuse.add("Bearer github_pat_second")
        status, _ = await self.send("api.github.com", "Bearer sbx-gh-ada")
        self.assertEqual(status, 401)
        self.assertEqual(len(self.world.asks), asks)

    async def test_the_ca_comes_from_its_own_secret_and_a_refusal_drops_all_else(self) -> None:
        await self.edge.STORE.first(self.gw.session)
        self.assertEqual(self.edge.STORE.ca(), ("ca-key", "ca-cert"))
        # The maker was taken off the team: the control plane refuses, and nothing of theirs is used.
        self.world.status = 403
        self.edge.STORE.tried_at -= 60
        self.assertFalse(await self.edge.STORE.again(self.gw.session, "refused"))
        self.assertIsNone(self.edge.secret_value("SBX_GH_TOKEN_ADA"))
        self.assertEqual(self.edge.STORE.ca(), ("ca-key", "ca-cert"))
        status, said = await self.send("api.github.com", "Bearer sbx-gh-ada")
        self.assertEqual(status, 503)
        self.assertIn("may no longer use profile team", said)

    async def test_a_value_no_header_can_carry_is_refused(self) -> None:
        await self.edge.STORE.first(self.gw.session)
        self.edge.STORE.secrets["p.ada.linear"] = {"LINEAR_KEY": "x\r\nX-Evil: 1"}
        status, said = await self.send("api.linear.app")
        self.assertEqual(status, 503)
        self.assertIn("no header can carry", said)

    async def test_a_maker_with_no_token_kept_is_told_how_to_keep_one(self) -> None:
        self.world.token = ""
        await self.edge.STORE.first(self.gw.session)
        self.edge.STORE.secrets.pop("sbx-github-ada")
        status, said = await self.send("api.github.com", "Bearer sbx-gh-ada")
        self.assertEqual(status, 403)
        self.assertIn("sbx github token --stdin", said)
        # Someone else's placeholder is still not theirs to use here.
        status, said = await self.send("api.github.com", "Bearer sbx-gh-bo")
        self.assertIn("a sandbox acts as its maker only", said)

    async def test_no_secret_no_header(self) -> None:
        # Nothing fetched yet: the rule's secret is not here, and nothing is sent without it.
        status, said = await self.send("api.linear.app")
        self.assertEqual(status, 503)
        self.assertIn("p.ada.linear is not here", said)
        self.assertEqual(self.world.seen, [])

    async def test_github_says_when_the_makers_token_runs_out(self) -> None:
        await self.edge.STORE.first(self.gw.session)
        with self.assertLogs("edge", level="WARNING") as logs:
            await self.send("api.github.com", "Bearer sbx-gh-ada")
        self.assertTrue(any("runs out today" in line for line in logs.output))
        self.assertEqual(self.edge.github_expiry("2026-01-11 00:00:00 UTC", now=1_767_225_600.0), 10)
        self.assertIsNone(self.edge.github_expiry(None))

    async def test_a_url_as_the_target_or_a_host_that_is_no_name_is_refused(self) -> None:
        await self.edge.STORE.first(self.gw.session)
        # aiohttp takes an absolute-form target; sent on, `https://api.github.com` + it would
        # dial api.github.company with the maker's token.
        for target, host in [("pany://api.github.com/user", "api.github.com"), ("http://evil.example/user", "api.github.com"),
                             ("/user", "evil.example?.github.com"), ("/user", "evil.example#.github.com"), ("/user", "evil.example/.github.com")]:
            status, said = await self.send_raw(target, host, "Bearer sbx-gh-ada")
            self.assertEqual(status, 400, (target, host, said))
        self.assertEqual(self.world.seen, [])
        # A Host with a port other than the edge's own: refused, not sent on as it was.
        for host in ["api.github.com:1@evil.example", "api.github.com:8443", "api.github.com:"]:
            status, said = await self.send_raw("/user", host, "Bearer sbx-gh-ada")
            self.assertEqual(status, 400, (host, said))
        self.assertEqual(self.world.seen, [])
        # :443 is the edge's, and the Host sent on is the one checked.
        status, _ = await self.send_raw("/user", "API.GitHub.com:443", "Bearer sbx-gh-ada")
        self.assertEqual(status, 200)
        self.assertEqual(self.world.seen[-1]["host"], "api.github.com:443")
        status, _ = await self.send_raw("/user", "api.github.com", "Bearer sbx-gh-ada")
        self.assertEqual(self.world.seen[-1]["host"], "api.github.com")
        # A path is sent as it is, to the host it names.
        status, _ = await self.send_raw("//evil.example/user", "api.github.com", "Bearer sbx-gh-ada")
        self.assertEqual(status, 200)
        self.assertEqual(self.world.seen[-1]["auth"], "Bearer github_pat_first")
        self.assertEqual(self.world.seen[-1]["path"], "/api//evil.example/user")

    async def test_at_start_it_asks_again_quickly_and_gives_up_in_time(self) -> None:
        self.world.fail_first = 2
        self.assertTrue(await self.edge.STORE.first(self.gw.session, within=10))
        self.assertEqual(len(self.world.asks), 3)
        self.assertIsNone(self.edge.STORE.error)
        # One that never answers: it gives up when it said, and says why.
        self.world.fail_first = 1000
        store = self.edge.StoreSecrets()
        started = asyncio.get_running_loop().time()
        self.assertFalse(await store.first(self.gw.session, within=1.5))
        self.assertLess(asyncio.get_running_loop().time() - started, 3)
        self.assertIn("HTTP 503", store.error)

    async def test_a_failed_fetch_is_tried_again_soon_not_at_the_next_refresh(self) -> None:
        await self.edge.STORE.first(self.gw.session)
        self.assertGreater(self.edge.STORE.due(), 200)
        self.world.status = 403
        self.edge.STORE.tried_at -= 60
        self.assertFalse(await self.edge.STORE.again(self.gw.session, "refused"))
        self.assertEqual(self.edge.STORE.due(), 0.0)
        # And a request that needs what it lost is told why.
        status, said = await self.send("api.linear.app")
        self.assertEqual(status, 503)
        self.assertIn("could not be fetched from the control plane", said)
        status, said = await self.send("api.github.com", "Bearer sbx-gh-ada")
        self.assertEqual(status, 503)
        self.assertIn("could not be fetched from the control plane", said)
        self.assertNotIn("sbx github token --stdin", said)
        # The control plane takes it again: the next fetch puts everything back.
        self.world.status = 200
        task = asyncio.create_task(self.edge.STORE.run(self.gw.session))
        for _ in range(100):
            if self.edge.STORE.error is None:
                break
            await asyncio.sleep(0.05)
        task.cancel()
        self.assertIsNone(self.edge.STORE.error)
        self.assertEqual(self.edge.secret_value("SBX_GH_TOKEN_ADA"), "github_pat_first")

    async def test_without_the_store_it_is_as_before(self) -> None:
        with mock.patch.dict(os.environ, {"SBX_SECRETS_URL": "", "SBX_GH_TOKEN_ADA": "from-env"}):
            store = self.edge.StoreSecrets()
            self.assertFalse(store.on)
            self.edge.STORE = store
            self.assertEqual(self.edge.secret_value("SBX_GH_TOKEN_ADA"), "from-env")


class NoNames(unittest.TestCase):
    def test_an_edge_that_intercepts_no_names_has_a_certificate_to_serve_with(self) -> None:
        """It ended with an IndexError as it started (found 2026-12-25), and a sandbox whose boot
        looked for it a moment later failed."""
        with mock.patch.object(sys, "argv", ["edge"]):
            edge = importlib.import_module("edge")
        pem = edge.serialization
        ca_key = edge.ec.generate_private_key(edge.ec.SECP256R1())
        name = edge.x509.Name([edge.x509.NameAttribute(edge.NameOID.COMMON_NAME, "test CA")])
        now = edge.dt.datetime.now(edge.dt.timezone.utc)
        ca = (edge.x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(ca_key.public_key())
              .serial_number(1).not_valid_before(now).not_valid_after(now + edge.dt.timedelta(days=1))
              .sign(ca_key, edge.hashes.SHA256()))
        key = ca_key.private_bytes(pem.Encoding.PEM, pem.PrivateFormat.PKCS8, pem.NoEncryption()).decode()
        certs = edge.Certs(key, ca.public_bytes(pem.Encoding.PEM).decode())
        for names, default in (([], "edge"), (["example.com"], "example.com")):
            with mock.patch.object(edge, "INTERCEPT", names):
                self.assertIs(certs.server_context(), certs.ctx[default])


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    unittest.main()
