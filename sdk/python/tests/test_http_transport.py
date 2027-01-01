from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import httpx

from sbxctl import AsyncSandbox, Image, Sandbox
from sbxctl._http_transport import (
    AsyncHttpControlTransport,
    SyncHttpControlTransport,
    _format_s3_flag,
    resolve_control_url,
    resolve_guest_profile,
)
from sbxctl.errors import (
    SbxConfigError,
    SbxNotAwakeError,
    SbxNotFoundError,
    SbxTimeoutError,
    SbxUnsupportedError,
)


def _ndjson(*events: dict) -> bytes:
    return "".join(json.dumps(e) + "\n" for e in events).encode("utf-8")


class HttpControlTransportTests(unittest.TestCase):
    def test_resolve_control_url_and_guest_profile(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            guest_cfg = Path(td) / "guest.json"
            guest_cfg.write_text(json.dumps({"v": 1, "api": "https://ctrl.example.com/", "profile": "evals"}), encoding="utf-8")

            # Explicit wins over env and guest config
            self.assertEqual(
                resolve_control_url(
                    "https://explicit.example.com/",
                    env={"SBX_CONTROL_URL": "https://env.example.com/", "SBX_GUEST_CONFIG": str(guest_cfg)},
                ),
                "https://explicit.example.com",
            )
            # Env wins over guest config
            self.assertEqual(
                resolve_control_url(env={"SBX_CONTROL_URL": "https://env.example.com/", "SBX_GUEST_CONFIG": str(guest_cfg)}),
                "https://env.example.com",
            )
            # Guest config auto-selected when binary/SBX_BIN unset
            with mock.patch.dict(os.environ, {"SBX_CONTROL_URL": "", "SBX_BIN": ""}, clear=False):
                self.assertEqual(
                    resolve_control_url(env={"SBX_GUEST_CONFIG": str(guest_cfg)}),
                    "https://ctrl.example.com",
                )
                self.assertEqual(resolve_guest_profile(env={"SBX_GUEST_CONFIG": str(guest_cfg)}), "evals")
                # Explicit binary suppresses guest config auto-selection
                self.assertIsNone(resolve_control_url(env={"SBX_GUEST_CONFIG": str(guest_cfg)}, binary="/usr/local/bin/sbx"))

    def test_auth_precedence_and_oidc_refresh(self) -> None:
        url = "https://ctrl.example.com"
        digest = hashlib.sha256(url.encode("utf-8")).hexdigest()[:16]
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td) / "state"
            tok_dir = state_dir / "control"
            tok_dir.mkdir(parents=True)
            kept_file = tok_dir / f"{digest}.json"
            guest_tok = Path(td) / "guest-token"
            guest_tok.write_text("guest-tok-123\n", encoding="utf-8")

            seen: list[httpx.Request] = []

            def handler(request: httpx.Request) -> httpx.Response:
                seen.append(request)
                if request.url.path == "/.well-known/openid-configuration":
                    return httpx.Response(200, json={"token_endpoint": "https://issuer.example.com/oauth/token"})
                if request.url.path == "/oauth/token":
                    return httpx.Response(
                        200,
                        json={
                            "id_token": "refreshed-id-tok",
                            "access_token": "refreshed-access-tok",
                            "refresh_token": "rt-2",
                            "expires_in": 3600,
                        },
                    )
                if request.url.path == "/v1":
                    return httpx.Response(200, json={"name": "sbxctl", "version": "0.5.119", "profiles": ["dev"], "defaultProfile": "dev", "signIn": {"kind": "oidc"}})
                if request.url.path == "/v1/me":
                    return httpx.Response(200, json={"person": "alice", "email": "alice@example.com", "admin": False, "signedIn": True})
                return httpx.Response(404, json={"error": "not found"})

            mock_t = httpx.MockTransport(handler)

            # 1. Explicit token beats SBX_TOKEN, kept file, and guest token
            t1 = SyncHttpControlTransport(
                url=url,
                token="explicit-tok",
                state_dir=state_dir,
                env={"SBX_TOKEN": "env-tok", "SBX_GUEST_TOKEN_FILE": str(guest_tok)},
                transport=mock_t,
            )
            try:
                t1.call("ping")
            finally:
                t1.close()
            self.assertEqual(seen[-1].headers["authorization"], "Bearer explicit-tok")

            # 2. SBX_TOKEN + SBX_ACCESS_TOKEN beats kept file and guest token
            t2 = SyncHttpControlTransport(
                url=url,
                state_dir=state_dir,
                env={"SBX_TOKEN": "env-tok", "SBX_ACCESS_TOKEN": "env-acc", "SBX_GUEST_TOKEN_FILE": str(guest_tok)},
                transport=mock_t,
            )
            try:
                t2.call("ping")
            finally:
                t2.close()
            self.assertEqual(seen[-1].headers["authorization"], "Bearer env-tok")
            self.assertEqual(seen[-1].headers["x-sbx-access-token"], "env-acc")

            # 3. Kept file triggers OIDC refresh when near expiry and writes mode 0o600
            kept_file.write_text(
                json.dumps({
                    "url": url,
                    "issuer": "https://issuer.example.com",
                    "clientId": "sbx",
                    "token": "expired-tok",
                    "refreshToken": "rt-1",
                    "expiresAt": time.time() - 10,
                }),
                encoding="utf-8",
            )
            t3 = SyncHttpControlTransport(
                url=url,
                state_dir=state_dir,
                env={"SBX_TOKEN": "", "SBX_GUEST_TOKEN_FILE": str(guest_tok)},
                transport=mock_t,
            )
            try:
                t3.call("ping")
            finally:
                t3.close()
            self.assertEqual(seen[-1].headers["authorization"], "Bearer refreshed-id-tok")
            self.assertEqual(seen[-1].headers["x-sbx-access-token"], "refreshed-access-tok")
            updated = json.loads(kept_file.read_text(encoding="utf-8"))
            self.assertEqual(updated["refreshToken"], "rt-2")
            self.assertEqual(stat.S_IMODE(kept_file.stat().st_mode), 0o600)

            # 4. Guest token fallback when no kept file exists
            kept_file.unlink()
            t4 = SyncHttpControlTransport(
                url=url,
                state_dir=state_dir,
                env={"SBX_TOKEN": "", "SBX_GUEST_TOKEN_FILE": str(guest_tok)},
                transport=mock_t,
            )
            try:
                t4.call("ping")
            finally:
                t4.close()
            self.assertEqual(seen[-1].headers["authorization"], "Bearer guest-tok-123")

    def test_sync_rpc_files_streaming_and_errors(self) -> None:
        files: dict[str, bytes] = {}
        seen_argv: list[list[str]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            path = request.url.path
            if path == "/v1":
                return httpx.Response(200, json={"name": "sbxctl", "version": "0.5.119", "profiles": ["dev"], "defaultProfile": "dev", "signIn": None})
            if path == "/v1/files" and request.method == "PUT":
                remote = request.url.params["path"]
                body = request.read()
                files[remote] = body
                return httpx.Response(200, json={"ok": True, "path": remote, "size": len(body)})
            if path == "/v1/files" and request.method == "GET":
                remote = request.url.params["path"]
                if remote not in files:
                    return httpx.Response(404, json={"error": f"no such file: {remote}"})
                return httpx.Response(200, content=files[remote], headers={"content-type": "application/octet-stream"})
            if path == "/v1/run":
                body = json.loads(request.read().decode("utf-8"))
                argv = body["argv"]
                seen_argv.append(argv)
                if argv[0] == "_image" and argv[1] == "build":
                    return httpx.Response(200, content=_ndjson({"out": json.dumps({"imageId": "img-123", "provider": "fake", "hash": "abc", "cached": False})}, {"exit": 0}))
                if argv[0] == "_image" and argv[1] == "rm":
                    return httpx.Response(200, content=_ndjson({"out": json.dumps({"imageId": argv[2], "removed": True})}, {"exit": 0}))
                if "up" in argv:
                    return httpx.Response(200, content=_ndjson({"out": json.dumps({"sandbox": {"name": "box1", "profile": "dev", "status": "awake", "kind": "dev", "repo": None, "branch": None, "workdir": "/work", "owner": "alice", "provider": "fake", "createdAt": "2026-01-01T00:00:00Z", "wokeAt": None, "sleptAt": None}, "urls": []})}, {"exit": 0}))
                if "reserve" in argv:
                    return httpx.Response(200, content=_ndjson({"out": json.dumps({"id": "res-1", "by": "alice", "slots": 2, "ready": 2, "expires": "2026-01-01T01:00:00Z", "cpu": 4, "memoryMiB": 8192, "image": "img-123", "warm": False})}, {"exit": 0}))
                if argv[0] == "run":
                    return httpx.Response(200, content=_ndjson({}, {"out": "hi "}, {"err": "note\n"}, {"out": "world"}, {"exit": 0}))
                return httpx.Response(501, json={"error": "not implemented"})
            return httpx.Response(404, json={"error": "nope"})

        with tempfile.TemporaryDirectory() as td:
            transport = SyncHttpControlTransport(
                url="http://127.0.0.1:8321",
                state_dir=td,
                env={"SBX_TOKEN": "", "SBX_GUEST_TOKEN_FILE": str(Path(td) / "no-token")},
                transport=httpx.MockTransport(handler),
            )
            try:
                ping = transport.call("ping")
                self.assertEqual(ping["capabilities"], ["file.stream"])
                self.assertEqual(transport.call("version")["version"], "0.5.119")
                self.assertEqual(transport.call("profile.list")["default"], "dev")

                # Binary upload/download round-trip
                raw = b"\x00\x01\x02hello\xff"
                self.assertEqual(
                    transport.call("file.write", {"name": "box1", "path": "/tmp/b.bin", "contentBase64": base64.b64encode(raw).decode("ascii")})["size"],
                    len(raw),
                )
                got = transport.call("file.read", {"name": "box1", "path": "/tmp/b.bin"})
                self.assertEqual(base64.b64decode(got["contentBase64"]), raw)

                # Streaming write (file.write.open/chunk/close) + streaming read (file.read.stream)
                hid = transport.call("file.write.open", {"name": "box1", "path": "/tmp/s.bin"})["handleId"]
                part1 = b"A" * 5000
                part2 = b"\x00B" * 3000
                transport.call("file.write.chunk", {"handleId": hid, "seq": 0, "dataBase64": base64.b64encode(part1).decode("ascii")})
                transport.call("file.write.chunk", {"handleId": hid, "seq": 1, "dataBase64": base64.b64encode(part2).decode("ascii")})
                closed = transport.call("file.write.close", {"handleId": hid})
                self.assertEqual(closed["size"], len(part1) + len(part2))
                self.assertFalse(closed["aborted"])

                chunks = list(transport.stream("file.read.stream", {"name": "box1", "path": "/tmp/s.bin", "chunkSize": 4096}))
                self.assertEqual(chunks[-1], ("result", {"path": "/tmp/s.bin", "size": len(part1) + len(part2)}))
                rebuilt = b"".join(base64.b64decode(d) for k, (sname, d) in chunks[:-1] if k == "chunk" and sname == "data")
                self.assertEqual(rebuilt, part1 + part2)

                # Exec (sync + streaming + binary stdin wrapping)
                exec_res = transport.call("sandbox.exec", {"name": "box1", "command": "cat", "stdinBase64": base64.b64encode(b"\x00\xff").decode("ascii")})
                self.assertEqual(exec_res, {"code": 0, "stdout": "hi world", "stderr": "note\n"})
                self.assertIn("base64 -d | bash -c", seen_argv[-1][-1])
                streamed = list(transport.stream("sandbox.exec", {"name": "box1", "command": "echo hi"}))
                self.assertEqual(
                    streamed,
                    [
                        ("chunk", ("stdout", "hi ")),
                        ("chunk", ("stderr", "note\n")),
                        ("chunk", ("stdout", "world")),
                        ("result", {"code": 0, "stdout": "hi world", "stderr": "note\n"}),
                    ],
                )

                # Image build + up with image spec + numeric ttl normalization + reserve + image rm
                up_res = transport.call("sandbox.up", {"name": "box1", "image": {"base": "debian:bookworm", "commands": ["echo hi"]}, "ttl": 3600})
                self.assertEqual(up_res["sandbox"]["name"], "box1")
                self.assertIn("--image-id", seen_argv[-1])
                self.assertIn("img-123", seen_argv[-1])
                ttl_idx = seen_argv[-1].index("--ttl")
                self.assertEqual(seen_argv[-1][ttl_idx + 1], "3600s")
                res_created = transport.call("reserve.create", {"count": 2, "ttl": 1800, "image": {"base": "debian:bookworm"}})
                self.assertEqual(res_created["id"], "res-1")
                res_ttl_idx = seen_argv[-1].index("--ttl")
                self.assertEqual(seen_argv[-1][res_ttl_idx + 1], "1800s")
                self.assertTrue(transport.call("image.rm", {"imageId": "img-123"})["removed"])

                # Error mappings
                with self.assertRaises(SbxNotFoundError):
                    transport.call("file.read", {"name": "box1", "path": "/tmp/missing"})
                with self.assertRaises(SbxUnsupportedError):
                    transport.call("dataset.push", {"localDir": ".", "target": "s3://b/p"})
            finally:
                transport.close()

    def test_http_error_status_mapping_and_sandbox_auto_selection(self) -> None:
        def make_err(status: int, msg: str) -> SyncHttpControlTransport:
            return SyncHttpControlTransport(
                url="http://127.0.0.1:8321",
                transport=httpx.MockTransport(lambda _r: httpx.Response(status, json={"error": msg})),
            )

        for status, exc_cls in (
            (401, SbxConfigError),
            (403, SbxConfigError),
            (404, SbxNotFoundError),
            (504, SbxTimeoutError),
            (501, SbxUnsupportedError),
        ):
            t = make_err(status, f"status {status}")
            try:
                with self.assertRaises(exc_cls):
                    t.call("version")
            finally:
                t.close()

        def timeout_handler(_r: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout("timed out")

        tt = SyncHttpControlTransport(url="http://127.0.0.1:8321", transport=httpx.MockTransport(timeout_handler))
        try:
            with self.assertRaises(SbxTimeoutError):
                tt.call("version")
        finally:
            tt.close()

        asleep_t = make_err(500, "box1 is asleep")
        try:
            with self.assertRaises(SbxNotAwakeError):
                asleep_t.call("file.read", {"name": "box1", "path": "/tmp/a"})
        finally:
            asleep_t.close()

        # Sandbox & AsyncSandbox select HTTP transport automatically when control_url or guest config is set
        sbx = Sandbox(control_url="http://127.0.0.1:8321", token="tok")
        self.assertIsInstance(sbx._new_transport(), SyncHttpControlTransport)
        asbx = sbx._new_async_delegate()
        self.assertIsInstance(asbx._new_transport(), AsyncHttpControlTransport)

        with tempfile.TemporaryDirectory() as td:
            guest_cfg = Path(td) / "guest.json"
            guest_cfg.write_text(json.dumps({"v": 1, "api": "http://127.0.0.1:8321", "profile": "auto-prof"}), encoding="utf-8")
            with mock.patch.dict(os.environ, {"SBX_GUEST_CONFIG": str(guest_cfg), "SBX_CONTROL_URL": "", "SBX_BIN": ""}, clear=False):
                auto = Sandbox()
                tr = auto._new_transport()
                try:
                    self.assertIsInstance(tr, SyncHttpControlTransport)
                    self.assertEqual(auto.profile, "auto-prof")
                finally:
                    tr.close()

    def test_sync_sandbox_end_to_end_http_streams_and_guest_token_ping(self) -> None:
        files: dict[str, bytes] = {}
        hit_paths: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            path = request.url.path
            hit_paths.append(path)
            if path == "/v1":
                return httpx.Response(200, json={"name": "sbxctl", "version": "0.5.119", "profiles": ["dev"], "defaultProfile": "dev", "signIn": {"kind": "oidc"}})
            if path == "/v1/me":
                return httpx.Response(401, json={"error": "that token can't be read"})
            if path == "/v1/files" and request.method == "PUT":
                remote = request.url.params["path"]
                body = request.read()
                files[remote] = body
                return httpx.Response(200, json={"ok": True, "path": remote, "size": len(body)})
            if path == "/v1/files" and request.method == "GET":
                remote = request.url.params["path"]
                if remote not in files:
                    return httpx.Response(404, json={"error": f"no such file: {remote}"})
                return httpx.Response(200, content=files[remote], headers={"content-type": "application/octet-stream"})
            if path == "/v1/run":
                return httpx.Response(200, content=_ndjson({"out": "hi"}, {"err": "warn\n"}, {"out": "\n"}, {"exit": 0}))
            return httpx.Response(404, json={"error": "nope"})

        with tempfile.TemporaryDirectory() as td:
            sbx = Sandbox(profile="dev", control_url="http://127.0.0.1:8321", token="v1.guest.token", state_dir=td)
            sbx._transport = SyncHttpControlTransport(
                url="http://127.0.0.1:8321",
                token="v1.guest.token",
                state_dir=td,
                env={"SBX_TOKEN": "", "SBX_GUEST_TOKEN_FILE": str(Path(td) / "no-token")},
                transport=httpx.MockTransport(handler),
            )
            try:
                ping = sbx.ping()
                self.assertTrue(ping["ok"])
                self.assertNotIn("/v1/me", hit_paths)

                inst = sbx.instance("box1")
                inst.write_file("/workspace/small.txt", "hello world")
                self.assertEqual(inst.read_file("/workspace/small.txt"), "hello world")

                large = b"\x00\x01\xfe\xff" * 300_000  # 1,200,000 B (>1 MiB streaming path)
                inst.write_bytes("/workspace/large.bin", large)
                self.assertEqual(inst.read_bytes("/workspace/large.bin"), large)

                out_chunks: list[str] = []
                err_chunks: list[str] = []
                res = inst.run(["echo", "hi"], on_stdout=out_chunks.append, on_stderr=err_chunks.append)
                self.assertEqual(res.code, 0)
                self.assertEqual(res.stdout, "hi\n")
                self.assertEqual(res.stderr, "warn\n")
                self.assertEqual(out_chunks, ["hi", "\n"])
                self.assertEqual(err_chunks, ["warn\n"])
                self.assertEqual(list(inst.stream("echo hi")), ["hi", "\n"])
            finally:
                sbx.close()

    def test_s3_flag_idle_timeout_tags_and_write_close_on_early_500(self) -> None:
        self.assertEqual(
            _format_s3_flag({"bucket": "my-bkt", "key": "/ds/data.rafs", "mountPath": "/data", "readOnly": True, "format": "rafs", "secret": "aws-ro"}),
            "s3://my-bkt/ds/data.rafs:/data:ro:format=rafs:secret=aws-ro",
        )
        self.assertEqual(
            _format_s3_flag({"bucket": "my-bkt", "prefix": "sub/", "mountPath": "/out", "readOnly": False}),
            "s3://my-bkt/sub/:/out:rw",
        )

        seen_argv: list[list[str]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/v1/files" and request.method == "PUT":
                return httpx.Response(500, json={"error": "boom"})
            if request.url.path == "/v1/run":
                argv = json.loads(request.read().decode("utf-8"))["argv"]
                seen_argv.append(argv)
                if argv[0] == "ls":
                    return httpx.Response(200, content=_ndjson({"out": json.dumps({"sandboxes": []})}, {"exit": 0}))
                return httpx.Response(200, content=_ndjson({"out": json.dumps({"ok": True})}, {"exit": 0}))
            return httpx.Response(404, json={"error": "nope"})

        transport = SyncHttpControlTransport(url="http://127.0.0.1:8321", transport=httpx.MockTransport(handler))
        try:
            transport.call("sandbox.up", {"name": "box1", "idleTimeout": "15m"})
            idx = seen_argv[-1].index("--idle-minutes")
            self.assertEqual(seen_argv[-1][idx + 1], "15")

            transport.call("sandbox.up", {"name": "box1", "idleTimeout": "300s"})
            idx = seen_argv[-1].index("--idle-minutes")
            self.assertEqual(seen_argv[-1][idx + 1], "5")

            transport.call("sandbox.plan", {"name": "box1", "idleTimeout": "0"})
            idx = seen_argv[-1].index("--idle-minutes")
            self.assertEqual(seen_argv[-1][idx + 1], "0")

            transport.call("sandbox.list", {"tags": {"env": None, "team": "ml"}})
            self.assertIn("--tag", seen_argv[-1])
            pairs = [seen_argv[-1][i + 1] for i, tok in enumerate(seen_argv[-1]) if tok == "--tag"]
            self.assertEqual(pairs, ["env", "team=ml"])

            # Early HTTP 500 with full queue must fail promptly without deadlocking
            hid = transport.call("file.write.open", {"name": "box1", "path": "/tmp/fail.bin"})["handleId"]
            chunk_b64 = base64.b64encode(b"x" * 16).decode("ascii")
            with self.assertRaises(Exception):
                for seq in range(8):
                    transport.call("file.write.chunk", {"handleId": hid, "seq": seq, "dataBase64": chunk_b64})
                transport.call("file.write.close", {"handleId": hid})
        finally:
            transport.close()


class AsyncHttpControlTransportTests(unittest.IsolatedAsyncioTestCase):
    async def test_async_streaming_and_exec(self) -> None:
        files: dict[str, bytes] = {}

        async def handler(request: httpx.Request) -> httpx.Response:
            path = request.url.path
            if path == "/v1":
                return httpx.Response(200, json={"name": "sbxctl", "version": "0.5.119", "profiles": ["dev"], "defaultProfile": "dev", "signIn": None})
            if path == "/v1/files" and request.method == "PUT":
                remote = request.url.params["path"]
                body = await request.aread()
                files[remote] = body
                return httpx.Response(200, json={"ok": True, "path": remote, "size": len(body)})
            if path == "/v1/files" and request.method == "GET":
                remote = request.url.params["path"]
                if remote not in files:
                    return httpx.Response(404, json={"error": "no such file"})
                return httpx.Response(200, content=files[remote], headers={"content-type": "application/octet-stream"})
            if path == "/v1/run":
                return httpx.Response(200, content=_ndjson({"out": "ok"}, {"err": "e"}, {"exit": 0}))
            return httpx.Response(404, json={"error": "nope"})

        with tempfile.TemporaryDirectory() as td:
            transport = AsyncHttpControlTransport(
                url="http://127.0.0.1:8321",
                state_dir=td,
                env={"SBX_TOKEN": "", "SBX_GUEST_TOKEN_FILE": str(Path(td) / "no-token")},
                transport=httpx.MockTransport(handler),
            )
            try:
                self.assertEqual((await transport.call("ping"))["transport"], "http")
                hid = (await transport.call("file.write.open", {"name": "box1", "path": "/tmp/a.bin"}))["handleId"]
                payload = b"\x00\x01\xff" * 2048
                await transport.call("file.write.chunk", {"handleId": hid, "seq": 0, "dataBase64": base64.b64encode(payload).decode("ascii")})
                closed = await transport.call("file.write.close", {"handleId": hid})
                self.assertEqual(closed["size"], len(payload))

                collected = bytearray()
                result_ev = None
                async for kind, ev_payload in transport.stream("file.read.stream", {"name": "box1", "path": "/tmp/a.bin", "chunkSize": 4096}):
                    if kind == "chunk":
                        stream_name, data = ev_payload
                        self.assertEqual(stream_name, "data")
                        collected.extend(base64.b64decode(data))
                    elif kind == "result":
                        result_ev = ev_payload
                    else:
                        self.fail(f"unexpected event kind: {kind}")
                self.assertEqual(bytes(collected), payload)
                self.assertEqual(result_ev, {"path": "/tmp/a.bin", "size": len(payload)})

                streamed = [ev async for ev in transport.stream("sandbox.exec", {"name": "box1", "command": "echo ok"})]
                self.assertEqual(
                    streamed,
                    [
                        ("chunk", ("stdout", "ok")),
                        ("chunk", ("stderr", "e")),
                        ("result", {"code": 0, "stdout": "ok", "stderr": "e"}),
                    ],
                )
            finally:
                await transport.aclose()

    async def test_async_sandbox_end_to_end_http_streams_and_guest_token_ping(self) -> None:
        files: dict[str, bytes] = {}
        hit_paths: list[str] = []

        async def handler(request: httpx.Request) -> httpx.Response:
            path = request.url.path
            hit_paths.append(path)
            if path == "/v1":
                return httpx.Response(200, json={"name": "sbxctl", "version": "0.5.119", "profiles": ["dev"], "defaultProfile": "dev", "signIn": {"kind": "oidc"}})
            if path == "/v1/me":
                return httpx.Response(401, json={"error": "that token can't be read"})
            if path == "/v1/files" and request.method == "PUT":
                remote = request.url.params["path"]
                body = await request.aread()
                files[remote] = body
                return httpx.Response(200, json={"ok": True, "path": remote, "size": len(body)})
            if path == "/v1/files" and request.method == "GET":
                remote = request.url.params["path"]
                if remote not in files:
                    return httpx.Response(404, json={"error": f"no such file: {remote}"})
                return httpx.Response(200, content=files[remote], headers={"content-type": "application/octet-stream"})
            if path == "/v1/run":
                return httpx.Response(200, content=_ndjson({"out": "hi"}, {"err": "warn\n"}, {"out": "\n"}, {"exit": 0}))
            return httpx.Response(404, json={"error": "nope"})

        with tempfile.TemporaryDirectory() as td:
            sbx = AsyncSandbox(profile="dev", control_url="http://127.0.0.1:8321", token="v1.guest.token", state_dir=td)
            sbx._transport = AsyncHttpControlTransport(
                url="http://127.0.0.1:8321",
                token="v1.guest.token",
                state_dir=td,
                env={"SBX_TOKEN": "", "SBX_GUEST_TOKEN_FILE": str(Path(td) / "no-token")},
                transport=httpx.MockTransport(handler),
            )
            try:
                ping = await sbx.ping()
                self.assertTrue(ping["ok"])
                self.assertNotIn("/v1/me", hit_paths)

                inst = sbx.instance("box1")
                await inst.write_file("/workspace/small.txt", "hello world")
                self.assertEqual(await inst.read_file("/workspace/small.txt"), "hello world")

                large = b"\x00\x01\xfe\xff" * 300_000  # 1,200,000 B (>1 MiB streaming path)
                await inst.write_bytes("/workspace/large.bin", large)
                self.assertEqual(await inst.read_bytes("/workspace/large.bin"), large)

                out_chunks: list[str] = []
                err_chunks: list[str] = []
                res = await inst.run(["echo", "hi"], on_stdout=out_chunks.append, on_stderr=err_chunks.append)
                self.assertEqual(res.code, 0)
                self.assertEqual(res.stdout, "hi\n")
                self.assertEqual(res.stderr, "warn\n")
                self.assertEqual(out_chunks, ["hi", "\n"])
                self.assertEqual(err_chunks, ["warn\n"])
                streamed = [c async for c in inst.stream("echo hi")]
                self.assertEqual(streamed, ["hi", "\n"])
            finally:
                await sbx.aclose()

    async def test_async_logs_setup_and_write_close_on_early_500(self) -> None:
        async def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/v1/files" and request.method == "PUT":
                return httpx.Response(500, json={"error": "boom"})
            if request.url.path == "/v1/run":
                argv = json.loads((await request.aread()).decode("utf-8"))["argv"]
                if argv[0] == "logs":
                    return httpx.Response(200, content=_ndjson({"out": "boot ok\n"}, {"exit": 0}))
                if argv[0] == "setup":
                    return httpx.Response(200, content=_ndjson({"out": "ready\n"}, {"err": "note\n"}, {"exit": 0}))
            return httpx.Response(404, json={"error": "nope"})

        transport = AsyncHttpControlTransport(url="http://127.0.0.1:8321", transport=httpx.MockTransport(handler))
        try:
            logs_res = await transport.call("sandbox.logs", {"name": "box1", "lines": 50})
            self.assertEqual(logs_res, {"sandbox": "box1", "logs": "boot ok\n"})

            setup_res = await transport.call("sandbox.setup", {"name": "box1"})
            self.assertEqual(setup_res, {"sandbox": "box1", "exitCode": 0, "output": "ready\nnote\n"})

            hid = (await transport.call("file.write.open", {"name": "box1", "path": "/tmp/fail.bin"}))["handleId"]
            chunk_b64 = base64.b64encode(b"x" * 16).decode("ascii")
            with self.assertRaises(Exception):
                for seq in range(8):
                    await transport.call("file.write.chunk", {"handleId": hid, "seq": seq, "dataBase64": chunk_b64})
                await transport.call("file.write.close", {"handleId": hid})
        finally:
            await transport.aclose()


if __name__ == "__main__":
    unittest.main()
