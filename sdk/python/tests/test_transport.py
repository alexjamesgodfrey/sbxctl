from __future__ import annotations

import asyncio
import concurrent.futures
import json
import random
import sys
import tempfile
import time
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


class _Chunks:
    """A bridge's stdout that comes in exactly these chunks, then ends."""

    def __init__(self, chunks, wrap=lambda c: c) -> None:
        self._chunks = iter(chunks)
        self._wrap = wrap

    def read(self, _size: int):
        return self._wrap(next(self._chunks, b""))

    def close(self) -> None:
        pass


async def _soon(chunk: bytes) -> bytes:
    return chunk


def _split(data: bytes, size: int) -> list[bytes]:
    return [data[i : i + size] for i in range(0, len(data), size)]


class FramingTests(unittest.TestCase):
    """Which messages come out must not depend on where the chunks of the pipe end."""

    def _both(self, chunks: list[bytes]) -> list[list[bytes]]:
        def finished(stdout: _Chunks) -> mock.Mock:
            return mock.Mock(stdout=stdout, stdin=None, stderr=None, returncode=0, poll=lambda: 0)

        seen: list[list[bytes]] = [[], []]
        tr = SyncBridgeTransport()
        with mock.patch.object(tr, "_dispatch_line", lambda _gen, line: seen[0].append(line)):
            tr._stdout_loop(finished(_Chunks(chunks)), 0)
        tr.close()
        atr = AsyncBridgeTransport()
        with mock.patch.object(atr, "_dispatch_line", lambda _gen, line: seen[1].append(line)):
            asyncio.run(atr._stdout_loop(finished(_Chunks(chunks, _soon)), 0))
        return seen

    def _expect(self, chunks: list[bytes]) -> None:
        want = [line for line in b"".join(chunks).split(b"\n") if line.strip()]
        self.assertEqual(self._both(chunks), [want, want])

    def test_chunk_edges(self) -> None:
        self._expect([])
        self._expect([b"one", b"\n", b"two\n", b"\nthree", b"\n\n"])  # a newline first, last and alone
        self._expect([b"a\nb\n\n  \nc\nd", b"d\ne\n"])  # many in one chunk, empty ones among them
        self._expect([b"left over", b" and more\nthe peer ended in the mid"])
        text = '{"a":"\u00e9\u4e16\U0001f680"}\n\n{"b":1}\n{"cut'.encode()
        for size in range(1, len(text) + 1):  # 1: a byte at a time, characters split
            self._expect(_split(text, size))

    def test_random_splits(self) -> None:
        rng = random.Random(36)
        for _ in range(300):
            data = bytes(rng.choice(b"ab \r\n\n\xc3\xa9") for _ in range(rng.randrange(200)))
            chunks = []
            while data:
                n = rng.randrange(1, 40)
                chunks.append(data[:n])
                data = data[n:]
            self._expect(chunks)

    def test_a_large_message_does_not_take_the_square_of_its_size(self) -> None:
        # Searched from its start at each chunk, this is 300 GB to look through: most of a minute.
        chunk = b"x" * 4096
        start = time.monotonic()
        seen = self._both([chunk] * 12_000 + [b"\n"])
        self.assertEqual([[len(line) for line in lines] for lines in seen], [[4096 * 12_000]] * 2)
        self.assertLess(time.monotonic() - start, 5)


if __name__ == "__main__":
    unittest.main()
