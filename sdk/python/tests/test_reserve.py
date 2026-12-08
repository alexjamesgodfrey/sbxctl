from __future__ import annotations

import asyncio
import unittest

from sbxctl import AsyncSandbox, Sandbox, SbxUnsupportedError


class _MockTransport:
    def __init__(self, unsupported: bool = False) -> None:
        self.unsupported = unsupported
        self.calls: list[tuple[str, dict]] = []
        self.released: list[dict] = []

    def call(self, method: str, params=None, **_kwargs):
        params = dict(params or {})
        self.calls.append((method, params))
        if self.unsupported:
            raise SbxUnsupportedError("reserve is disabled")
        if method == "reserve.create":
            return {
                "profile": params.get("profile", "nitro"),
                "id": "res-abc",
                "by": "alice",
                "slots": params["count"],
                "ready": params["count"] if params.get("wait") else 0,
                "expires": "2099-01-01T01:00:00Z",
                "cpu": 4,
                "memoryMiB": 8192,
                "image": "ecr.test/sbx:1",
                "ttlSeconds": 3600,
                "max": 16,
            }
        if method == "reserve.list":
            return {
                "profile": params.get("profile", "nitro"),
                "max": 16,
                "held": 4,
                "reservations": [
                    {
                        "id": "res-abc",
                        "by": "alice",
                        "slots": 4,
                        "ready": 2,
                        "expires": "2099-01-01T01:00:00Z",
                        "cpu": 4,
                        "memoryMiB": 8192,
                        "image": "ecr.test/sbx:1",
                    }
                ],
            }
        if method == "reserve.rm":
            self.released.append(params)
            return {
                "profile": params.get("profile", "nitro"),
                "removed": ["res-abc"] if params.get("all") else list(params.get("ids", [])),
                "slots": 4,
            }
        raise AssertionError(f"unexpected call: {method}")

    def close(self) -> None:
        pass


class _AsyncMockTransport(_MockTransport):
    async def call(self, method: str, params=None, **kwargs):
        return super().call(method, params, **kwargs)

    async def aclose(self) -> None:
        pass


class ReserveTests(unittest.TestCase):
    def test_sync_reservation_context_manager_and_errors(self) -> None:
        sbx = Sandbox(profile="nitro-work")
        tr = _MockTransport()
        sbx._transport = tr  # type: ignore[assignment]

        with sbx.reserve(4, ttl="1h", wait=True) as res:
            self.assertEqual(res.id, "res-abc")
            self.assertEqual(res.slots, 4)
            self.assertEqual(res.ready, 4)
            self.assertEqual(res.cpu, 4.0)
            self.assertEqual(res.memory_mib, 8192)
            refreshed = res.refresh()
            self.assertEqual(refreshed.ready, 2)

        self.assertEqual(tr.released, [{"all": False, "ids": ["res-abc"], "profile": "nitro-work"}])

        listed = sbx.reservations()
        self.assertEqual(listed.held, 4)
        self.assertEqual(listed.reservations[0].id, "res-abc")

        rel = sbx.release_reservation(all=True)
        self.assertEqual(rel.removed, ("res-abc",))
        self.assertEqual(rel.slots, 4)

        sbx_bad = Sandbox(profile="modal")
        sbx_bad._transport = _MockTransport(unsupported=True)  # type: ignore[assignment]
        with self.assertRaises(SbxUnsupportedError):
            sbx_bad.reserve(2)

    def test_async_reservation_context_manager(self) -> None:
        async def go() -> None:
            sbx = AsyncSandbox(profile="nitro-work")
            tr = _AsyncMockTransport()
            sbx._transport = tr  # type: ignore[assignment]

            async with await sbx.reserve(4, ttl="30m") as res:
                self.assertEqual(res.id, "res-abc")
                self.assertEqual(res.slots, 4)
                refreshed = await res.refresh()
                self.assertEqual(refreshed.ready, 2)

            self.assertEqual(tr.released, [{"all": False, "ids": ["res-abc"], "profile": "nitro-work"}])

        asyncio.run(go())


if __name__ == "__main__":
    unittest.main()
