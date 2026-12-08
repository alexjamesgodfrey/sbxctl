from __future__ import annotations

import asyncio
import concurrent.futures
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sbxctl._transport import AsyncBridgeTransport, SyncBridgeTransport
from sbxctl.errors import SbxBridgeError, SbxNotFoundError, SbxTimeoutError

_FAKE_BRIDGE_SCRIPT = r"""
import json, os, sys, threading, time

lock = threading.Lock()
cancelled = set()

def send(obj):
    with lock:
        sys.stdout.write(json.dumps(obj) + "\n")
        sys.stdout.flush()

def handle(req):
    rid = req["id"]
    method = req["method"]
    params = req.get("params") or {}
    if method == "ping":
        send({"jsonrpc": "2.0", "id": rid, "result": {"ok": True}})
    elif method == "delay":
        ms = params.get("ms", 10)
        time.sleep(ms / 1000.0)
        if rid in cancelled:
            return
        send({"jsonrpc": "2.0", "id": rid, "result": {"tag": params.get("tag"), "ms": ms}})
    elif method == "big":
        size = int(params.get("size", 200000))
        send({"jsonrpc": "2.0", "id": rid, "result": {"blob": "x" * size}})
    elif method == "stream_echo":
        for i in range(int(params.get("count", 3))):
            if rid in cancelled:
                return
            send({"jsonrpc": "2.0", "method": "stream", "params": {"id": rid, "stream": "stdout", "data": f"c{i}\n"}})
            time.sleep(0.01)
        send({"jsonrpc": "2.0", "id": rid, "result": {"code": 0, "stdout": "done", "stderr": ""}})
    elif method == "err":
        send({"jsonrpc": "2.0", "id": rid, "error": {"code": -32001, "message": "missing item", "data": {"kind": "not_found"}}})
    elif method == "crash":
        sys.stderr.write("fatal bridge stderr detail\n")
        sys.stderr.flush()
        os._exit(2)
    elif method == "shutdown":
        send({"jsonrpc": "2.0", "id": rid, "result": {"ok": True}})
        sys.exit(0)

threads = []
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    if "id" not in msg:
        if msg.get("method") == "cancel":
            cancelled.add((msg.get("params") or {}).get("id"))
        continue
    t = threading.Thread(target=handle, args=(msg,), daemon=True)
    t.start()
    threads.append(t)
"""


class TransportTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.script = Path(self._tmp.name) / "fake_bridge.py"
        self.script.write_text(_FAKE_BRIDGE_SCRIPT, encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _sync_transport(self, **kwargs) -> SyncBridgeTransport:
        return SyncBridgeTransport(**kwargs)

    def test_sync_multiplexing_streaming_large_frame_timeout_and_crash_recovery(self) -> None:
        with mock.patch("sbxctl._transport.resolve_bridge_command", return_value=[sys.executable, "-u", str(self.script)]):
            tr = self._sync_transport()
            try:
                # Out-of-order concurrent calls
                with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
                    f_slow = ex.submit(tr.call, "delay", {"ms": 120, "tag": "slow"})
                    f_fast = ex.submit(tr.call, "delay", {"ms": 5, "tag": "fast"})
                    self.assertEqual(f_fast.result()["tag"], "fast")
                    self.assertEqual(f_slow.result()["tag"], "slow")

                # Large > 256 KiB payload
                big = tr.call("big", {"size": 262144})
                self.assertEqual(len(big["blob"]), 262144)

                # Streaming chunks + final result
                chunks = []
                final = None
                for kind, payload in tr.stream("stream_echo", {"count": 4}):
                    if kind == "chunk":
                        chunks.append(payload)
                    elif kind == "result":
                        final = payload
                self.assertEqual([d for _s, d in chunks], ["c0\n", "c1\n", "c2\n", "c3\n"])
                self.assertEqual(final["code"], 0)

                # Typed error mapping
                with self.assertRaises(SbxNotFoundError):
                    tr.call("err")

                # Timeout raises SbxTimeoutError
                with self.assertRaises(SbxTimeoutError):
                    tr.call("delay", {"ms": 1000}, timeout=0.05)

                # Crash propagates SbxBridgeError with stderr detail, then recovers cleanly
                with self.assertRaises(SbxBridgeError) as ctx:
                    tr.call("crash")
                self.assertIn("fatal bridge stderr detail", str(ctx.exception))

                # Auto-restart on next call
                self.assertEqual(tr.call("ping"), {"ok": True})
            finally:
                tr.close()

            with self.assertRaises(SbxBridgeError):
                tr.call("ping")

    def test_async_multiplexing_large_frame_and_cancellation(self) -> None:
        async def run_all() -> None:
            with mock.patch("sbxctl._transport.resolve_bridge_command", return_value=[sys.executable, "-u", str(self.script)]):
                tr = AsyncBridgeTransport()
                try:
                    # Out-of-order concurrent calls
                    slow_task = asyncio.create_task(tr.call("delay", {"ms": 120, "tag": "slow"}))
                    fast_task = asyncio.create_task(tr.call("delay", {"ms": 5, "tag": "fast"}))
                    self.assertEqual((await fast_task)["tag"], "fast")
                    self.assertEqual((await slow_task)["tag"], "slow")

                    # Large > 256 KiB frame (must NOT hit asyncio StreamReader 64 KiB LimitOverrunError!)
                    big = await tr.call("big", {"size": 300000})
                    self.assertEqual(len(big["blob"]), 300000)

                    # Streaming
                    chunks = []
                    res = None
                    async for kind, payload in tr.stream("stream_echo", {"count": 3}):
                        if kind == "chunk":
                            chunks.append(payload[1])
                        elif kind == "result":
                            res = payload
                    self.assertEqual(chunks, ["c0\n", "c1\n", "c2\n"])
                    self.assertEqual(res["code"], 0)

                    # Timeout
                    with self.assertRaises(SbxTimeoutError):
                        await tr.call("delay", {"ms": 1000}, timeout=0.05)

                    # Crash + auto-restart
                    with self.assertRaises(SbxBridgeError) as ctx:
                        await tr.call("crash")
                    self.assertIn("fatal bridge stderr detail", str(ctx.exception))
                    self.assertEqual(await tr.call("ping"), {"ok": True})
                finally:
                    await tr.aclose()

                with self.assertRaises(SbxBridgeError):
                    await tr.call("ping")

        asyncio.run(run_all())


if __name__ == "__main__":
    unittest.main()
