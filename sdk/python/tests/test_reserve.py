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
            res_id = "res-key" if params.get("key") else "res-abc"
            res = {
                "profile": params.get("profile", "nitro"),
                "id": res_id,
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
            if params.get("warm"):
                res["warm"] = True
            if params.get("key") is not None:
                res["key"] = params["key"]
            return res
        if method == "reserve.list":
            item = {
                "id": "res-key" if params.get("key") else "res-abc",
                "by": "alice",
                "slots": 4,
                "ready": 2,
                "expires": "2099-01-01T01:00:00Z",
                "cpu": 4,
                "memoryMiB": 8192,
                "image": "ecr.test/sbx:1",
            }
            if params.get("key") is not None:
                item["key"] = params["key"]
                item["warm"] = True
            return {
                "profile": params.get("profile", "nitro"),
                "max": 16,
                "held": 4,
                "reservations": [item],
            }
        if method == "reserve.rm":
            self.released.append(params)
            removed = ["res-abc"] if params.get("all") else (["res-key"] if params.get("key") else list(params.get("ids", [])))
            return {
                "profile": params.get("profile", "nitro"),
                "removed": removed,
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

    def test_warm_and_key_reservations_sync_and_async(self) -> None:
        sbx = Sandbox(profile="nitro-work")
        tr = _MockTransport()
        sbx._transport = tr  # type: ignore[assignment]

        with sbx.reserve(4, warm=True, key="eval-1", wait=True) as res:
            self.assertTrue(res.warm)
            self.assertEqual(res.key, "eval-1")
            self.assertEqual(
                tr.calls[0],
                ("reserve.create", {"count": 4, "wait": True, "warm": True, "key": "eval-1", "noImage": False, "profile": "nitro-work"}),
            )
            listed = sbx.reservations(key="eval-1")
            self.assertEqual(listed.reservations[0].key, "eval-1")
            self.assertTrue(listed.reservations[0].warm)
            self.assertEqual(tr.calls[1], ("reserve.list", {"profile": "nitro-work", "key": "eval-1"}))

        self.assertEqual(tr.released, [{"all": False, "ids": ["res-key"], "profile": "nitro-work"}])
        rel_key = sbx.release_reservation(key="eval-1")
        self.assertEqual(rel_key.removed, ("res-key",))
        self.assertEqual(tr.released[-1], {"all": False, "key": "eval-1", "profile": "nitro-work"})

        with self.assertRaises(ValueError):
            sbx.release_reservation("r1", key="eval-1")
        with self.assertRaises(ValueError):
            sbx.release_reservation(all=True, key="eval-1")
        with self.assertRaises(ValueError):
            sbx.release_reservation()

        async def go() -> None:
            asbx = AsyncSandbox(profile="nitro-work")
            atr = _AsyncMockTransport()
            asbx._transport = atr  # type: ignore[assignment]
            async with await asbx.reserve(4, warm=True, key="eval-1") as ares:
                self.assertTrue(ares.warm)
                self.assertEqual(ares.key, "eval-1")
                alisted = await asbx.reservations(key="eval-1")
                self.assertEqual(alisted.reservations[0].key, "eval-1")
                arel = await asbx.release_reservation(key="eval-1")
                self.assertEqual(arel.removed, ("res-key",))

        asyncio.run(go())


if __name__ == "__main__":
    unittest.main()
