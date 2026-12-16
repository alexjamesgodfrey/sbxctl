from __future__ import annotations

import asyncio
import unittest
from contextlib import asynccontextmanager, contextmanager
from unittest.mock import AsyncMock, MagicMock, patch

from sbxctl import AsyncSandbox, Mount, Sandbox
from sbxctl._pool import PoolStats


class _FakeReservation:
    def __init__(self, count: int) -> None:
        self.count = count
        self.released = False

    def release(self) -> None:
        self.released = True


class _FakeAsyncReservation:
    def __init__(self, count: int) -> None:
        self.count = count
        self.released = False

    async def release(self) -> None:
        self.released = True


class _FakePool:
    def __init__(self, *, size: int = 1, on_run=None, mounts=()) -> None:
        self.size = size
        self.mounts = tuple(mounts)
        self.started = False
        self.closed = False
        self.on_run = on_run
        self.acquire_calls: list[dict] = []
        self.run_python_calls: list[tuple] = []

    def start(self) -> _FakePool:
        self.started = True
        return self

    def close(self) -> None:
        self.closed = True

    def stats(self) -> PoolStats:
        return PoolStats(
            pool_id="fake-pool",
            target_size=self.size,
            max_size=self.size,
            ready=self.size if self.started and not self.closed else 0,
            busy=0,
            creating=0,
            closed=self.closed,
        )

    @contextmanager
    def acquire(self, *, timeout=None, discard_on_error=None):
        self.acquire_calls.append({"timeout": timeout, "discard_on_error": discard_on_error})
        box = MagicMock()
        box.name = "pool-box-1"

        def _run_python(fn, *args, **kwargs):
            self.run_python_calls.append((fn, args, kwargs))
            if self.on_run is not None:
                return self.on_run(fn, *args, **kwargs)
            return fn(*args)

        box.run_python.side_effect = _run_python
        yield box


class _FakeAsyncPool:
    def __init__(self, *, size: int = 1, on_run=None, mounts=()) -> None:
        self.size = size
        self.mounts = tuple(mounts)
        self.started = False
        self.closed = False
        self.on_run = on_run
        self.acquire_calls: list[dict] = []
        self.run_python_calls: list[tuple] = []

    async def start(self) -> _FakeAsyncPool:
        self.started = True
        return self

    async def close(self) -> None:
        self.closed = True

    def stats(self) -> PoolStats:
        return PoolStats(
            pool_id="fake-pool",
            target_size=self.size,
            max_size=self.size,
            ready=self.size if self.started and not self.closed else 0,
            busy=0,
            creating=0,
            closed=self.closed,
        )

    @asynccontextmanager
    async def acquire(self, *, timeout=None, discard_on_error=None):
        self.acquire_calls.append({"timeout": timeout, "discard_on_error": discard_on_error})
        box = MagicMock()
        box.name = "async-pool-box-1"

        async def _run_python(fn, *args, **kwargs):
            self.run_python_calls.append((fn, args, kwargs))
            if self.on_run is not None:
                return self.on_run(fn, *args, **kwargs)
            res = fn(*args)
            if asyncio.iscoroutine(res):
                return await res
            return res

        box.run_python = AsyncMock(side_effect=_run_python)
        box.write_bytes = AsyncMock()
        box.read_bytes = AsyncMock()
        box.upload = AsyncMock()
        box.upload_dir = AsyncMock()
        box.write_file = AsyncMock()
        yield box


class TestSandboxOrchestration(unittest.TestCase):
    def test_lazy_init_direct_call_forbidden_and_local_works(self) -> None:
        sbx = Sandbox(name="test-sbx")
        self.assertIsNone(sbx._transport)

        @sbx.function
        def add(a: int, b: int) -> int:
            return a + b

        self.assertEqual(sbx.functions, (add,))
        with self.assertRaises(TypeError) as ctx:
            add(1, 2)
        self.assertIn(".remote(", str(ctx.exception))
        self.assertIn(".local(", str(ctx.exception))

        self.assertEqual(add.local(2, 3), 5)
        self.assertIsNone(sbx._transport)

    def test_sync_sandbox_run_with_and_reuse_across_runs(self) -> None:
        created_pools: list[_FakePool] = []
        created_res: list[_FakeReservation] = []
        transports: list[MagicMock] = []

        def _new_transport() -> MagicMock:
            t = MagicMock()
            transports.append(t)
            return t

        def _reserve(count: int, **kwargs) -> _FakeReservation:
            r = _FakeReservation(count)
            created_res.append(r)
            return r

        def _pool(**kwargs) -> _FakePool:
            p = _FakePool(
                size=kwargs["size"],
                mounts=kwargs.get("mounts") or (),
                on_run=lambda fn, *a, **kw: fn(*a),
            )
            created_pools.append(p)
            return p

        sbx = Sandbox(
            profile="nitro",
            name="eval-sbx",
            reserve=2,
            mounts=[Mount.from_text("v=1", "/work/.env")],
            discard_on_error=True,
        )

        @sbx.function(pool_size=3)
        def eval_one(x: int) -> int:
            return x * 10

        tuned = eval_one.with_options(timeout=99, discard_on_error=False)
        self.assertIsNot(tuned, eval_one)
        self.assertIsNone(tuned.pool_stats())

        with patch.object(sbx, "_new_transport", side_effect=_new_transport), patch.object(
            sbx, "reserve", side_effect=_reserve
        ), patch.object(sbx, "pool", side_effect=_pool):
            # First run via `with sbx.run():`
            with sbx.run():
                self.assertEqual(len(created_res), 1)
                self.assertEqual(created_res[0].count, 2)
                self.assertFalse(created_res[0].released)
                self.assertEqual(len(created_pools), 1)
                self.assertIsNotNone(eval_one.pool_stats())
                self.assertEqual(eval_one.pool_stats().ready, 3)  # type: ignore[union-attr]

                self.assertEqual(eval_one.remote(4), 40)
                self.assertEqual(eval_one.map([1, 2, 3]), [10, 20, 30])
                self.assertEqual(eval_one.starmap([(5,), (6,)]), [50, 60])
                self.assertEqual(eval_one.spawn(7).result(), 70)
                self.assertEqual(tuned.remote(8), 80)

                self.assertEqual(created_pools[0].acquire_calls[-1]["discard_on_error"], True)
                self.assertEqual(created_pools[1].acquire_calls[-1]["discard_on_error"], False)
                self.assertEqual(created_pools[1].run_python_calls[0][2]["timeout"], 99)

            self.assertTrue(created_res[0].released)
            self.assertTrue(all(p.closed for p in created_pools))
            self.assertIsNone(sbx._transport)

            # Second run using `with sbx:` reuses the same module-level Sandbox cleanly
            with sbx:
                self.assertEqual(len(created_res), 2)
                self.assertEqual(eval_one.remote(9), 90)

            self.assertTrue(created_res[1].released)
            self.assertTrue(all(p.closed for p in created_pools))
            self.assertIsNone(sbx._transport)

    def test_sync_prewarm_false_and_lazy_fallback_outside_run(self) -> None:
        created_pools: list[_FakePool] = []

        def _pool(**kw) -> _FakePool:
            p = _FakePool(size=kw["size"], mounts=kw.get("mounts") or ())
            created_pools.append(p)
            return p

        sbx = Sandbox(profile="local", name="lazy-sbx")

        @sbx.function(pool_size=2)
        def double(x: int) -> int:
            return x * 2

        with patch.object(sbx, "_new_transport", return_value=MagicMock()), patch.object(
            sbx, "pool", side_effect=_pool
        ):
            with sbx.run(prewarm=False):
                self.assertEqual(len(created_pools), 0)
                self.assertEqual(double.remote(5), 10)
                self.assertEqual(len(created_pools), 1)
                self.assertTrue(created_pools[0].started)
            self.assertTrue(created_pools[0].closed)

            # Calling outside `with sbx.run():` works lazily and `sbx.close()` tears down
            self.assertEqual(double.remote(6), 12)
            self.assertEqual(len(created_pools), 2)
            self.assertFalse(created_pools[1].closed)
            sbx.close()
            self.assertTrue(created_pools[1].closed)

    def test_startup_failure_rolls_back_reservation_pool_and_transport(self) -> None:
        res = _FakeReservation(2)
        shared_pool = _FakePool(size=2)
        tr = MagicMock()

        sbx = Sandbox(name="rollback-sbx", reserve=2, pool_size=2)

        @sbx.function(pool_size=1)
        def f(x: int) -> int:
            return x

        with patch.object(sbx, "_new_transport", return_value=tr), patch.object(
            sbx, "reserve", return_value=res
        ), patch.object(sbx, "pool", side_effect=[shared_pool, RuntimeError("prewarm failed")]):
            with self.assertRaises(RuntimeError):
                with sbx.run():
                    pass

        self.assertTrue(res.released)
        self.assertTrue(shared_pool.closed)
        self.assertIsNone(sbx._shared_pool)
        self.assertIsNone(sbx._reservation)
        self.assertIsNone(sbx._transport)

    def test_dual_sync_sandbox_with_async_run_and_aio_methods(self) -> None:
        created_pools: list[_FakeAsyncPool] = []
        created_res: list[_FakeAsyncReservation] = []

        fake_async_delegate = MagicMock()
        fake_async_delegate.aclose = AsyncMock()
        fake_async_delegate._shared_pool = None

        async def _delegate_start(**kwargs) -> None:
            r = _FakeAsyncReservation(kwargs["reserve"])
            created_res.append(r)
            fake_async_delegate.reservation = r

        fake_async_delegate._start = AsyncMock(side_effect=_delegate_start)
        fake_async_delegate._stop = AsyncMock()

        def _pool(**kwargs) -> _FakeAsyncPool:
            p = _FakeAsyncPool(size=kwargs["size"], mounts=kwargs.get("mounts") or ())
            created_pools.append(p)
            return p

        fake_async_delegate.pool.side_effect = _pool

        sbx = Sandbox(name="dual-sbx", reserve=1)

        @sbx.function(pool_size=2)
        def triple(x: int) -> int:
            return x * 3

        async def go() -> None:
            with patch.object(sbx, "_new_async_delegate", return_value=fake_async_delegate):
                async with sbx.run():
                    self.assertEqual(len(created_res), 1)
                    self.assertEqual(len(created_pools), 1)
                    self.assertTrue(created_pools[0].started)

                    self.assertEqual(await triple.remote.aio(4), 12)
                    self.assertEqual(await triple.map.aio([1, 2]), [3, 6])
                    self.assertEqual(await triple.starmap.aio([(5,)]), [15])
                    call = await triple.spawn.aio(6)
                    self.assertEqual(await call.result(), 18)

                self.assertTrue(created_pools[0].closed)
                fake_async_delegate.aclose.assert_awaited_once()
                self.assertIsNone(sbx._async_delegate)

        asyncio.run(go())

    def test_async_sandbox_run_explicit_remote_and_teardown(self) -> None:
        created_pools: list[_FakeAsyncPool] = []
        fake_tr = MagicMock()
        fake_tr.aclose = AsyncMock()

        sbx = AsyncSandbox(name="async-sbx")
        self.assertIsNone(sbx._transport)

        @sbx.function(pool_size=2)
        async def square(x: int) -> int:
            return x * x

        with self.assertRaises(TypeError):
            square(5)

        def _pool(**kw) -> _FakeAsyncPool:
            p = _FakeAsyncPool(size=kw["size"], mounts=kw.get("mounts") or ())
            created_pools.append(p)
            return p

        async def go() -> None:
            self.assertEqual(await square.local(5), 25)
            self.assertIsNone(sbx._transport)

            with patch.object(sbx, "_new_transport", return_value=fake_tr), patch.object(
                sbx, "pool", side_effect=_pool
            ):
                async with sbx.run():
                    self.assertEqual(len(created_pools), 1)
                    self.assertTrue(created_pools[0].started)
                    self.assertEqual(await square.remote(7), 49)
                    self.assertEqual(await square.map([2, 3]), [4, 9])

                self.assertTrue(created_pools[0].closed)
                self.assertIsNone(sbx._transport)

        asyncio.run(go())

    def test_reserve_warm_and_reserve_key_propagation_sync_and_async(self) -> None:
        reserve_calls: list[dict] = []
        pool_calls: list[dict] = []
        created_pools: list[_FakePool] = []

        def _reserve(count: int, **kwargs) -> _FakeReservation:
            reserve_calls.append({"count": count, **kwargs})
            return _FakeReservation(count)

        def _pool(**kwargs) -> _FakePool:
            pool_calls.append(kwargs)
            p = _FakePool(size=kwargs["size"], mounts=kwargs.get("mounts") or ())
            created_pools.append(p)
            return p

        sbx = Sandbox(name="keyed-sbx", reserve=2, reserve_warm=True, reserve_key="eval-1", pool_size=2)
        tr = MagicMock()
        tr.call.return_value = {"sandbox": {"name": "keyed-sbx", "profile": "nitro", "status": "awake"}}

        @sbx.function(pool_size=1)
        def fn(x: int) -> int:
            return x + 1

        with patch.object(sbx, "_new_transport", return_value=tr), patch.object(
            sbx, "reserve", side_effect=_reserve
        ), patch.object(sbx, "pool", side_effect=_pool):
            with sbx.run():
                self.assertEqual(reserve_calls[-1]["warm"], True)
                self.assertEqual(reserve_calls[-1]["key"], "eval-1")
                self.assertTrue(all(p.get("reserve_key") == "eval-1" for p in pool_calls))
            with sbx.run(reserve=1, reserve_warm=False, reserve_key="override-k"):
                self.assertEqual(reserve_calls[-1]["warm"], False)
                self.assertEqual(reserve_calls[-1]["key"], "override-k")
                self.assertEqual(pool_calls[-1]["reserve_key"], "override-k")

        with patch.object(sbx, "_new_transport", return_value=tr):
            sbx.up("keyed-up", reserve_key="eval-1")
            method, params = tr.call.call_args[0]
            self.assertEqual(method, "sandbox.up")
            self.assertEqual(params["reserveKey"], "eval-1")
            ephem_fn = fn.with_options(pool_size=None, reserve_key="fn-k")
            self.assertEqual(ephem_fn.reserve_key, "fn-k")

        async_reserve_calls: list[dict] = []
        async_pool_calls: list[dict] = []

        async def _areserve(count: int, **kwargs) -> _FakeAsyncReservation:
            async_reserve_calls.append({"count": count, **kwargs})
            return _FakeAsyncReservation(count)

        def _apool(**kwargs) -> _FakeAsyncPool:
            async_pool_calls.append(kwargs)
            return _FakeAsyncPool(size=kwargs["size"], mounts=kwargs.get("mounts") or ())

        asbx = AsyncSandbox(name="async-keyed", reserve=2, reserve_warm=True, reserve_key="eval-async", pool_size=2)
        atr = MagicMock()
        atr.call = AsyncMock(return_value={"sandbox": {"name": "async-keyed", "profile": "nitro", "status": "awake"}})
        atr.aclose = AsyncMock()

        async def go() -> None:
            with patch.object(asbx, "_new_transport", return_value=atr), patch.object(
                asbx, "reserve", side_effect=_areserve
            ), patch.object(asbx, "pool", side_effect=_apool):
                async with asbx.run():
                    self.assertEqual(async_reserve_calls[-1]["warm"], True)
                    self.assertEqual(async_reserve_calls[-1]["key"], "eval-async")
                    self.assertEqual(async_pool_calls[-1]["reserve_key"], "eval-async")
            with patch.object(asbx, "_new_transport", return_value=atr):
                await asbx.up("async-keyed-up", reserve_key="eval-async")
                method, params = atr.call.call_args[0]
                self.assertEqual(method, "sandbox.up")
                self.assertEqual(params["reserveKey"], "eval-async")

        asyncio.run(go())

    def test_clone_propagation_sync_async_pool_and_remote_fn(self) -> None:
        sbx = Sandbox(name="thin-sbx", clone="thin")
        tr = MagicMock()
        tr.call.return_value = {"sandbox": {"name": "thin-sbx", "profile": "local", "status": "awake"}}

        with patch.object(sbx, "_new_transport", return_value=tr):
            box = sbx.up("thin-box")
            method, params = tr.call.call_args[0]
            self.assertEqual(method, "sandbox.up")
            self.assertEqual(params["clone"], "thin")

            sbx.up("override-box", clone="blobless")
            _, params = tr.call.call_args[0]
            self.assertEqual(params["clone"], "blobless")

            sbx.spawn(name="spawn-thin", clone="thin")
            _, params = tr.call.call_args[0]
            self.assertEqual(params["clone"], "thin")

            with sbx.ephemeral(name="ephem-full", clone="full", on_exit="keep"):
                _, params = tr.call.call_args[0]
                self.assertEqual(params["clone"], "full")

            box.up(clone="thin")
            _, params = tr.call.call_args[0]
            self.assertEqual(params["clone"], "thin")

            box.fork("fork-thin", snapshot_id="snap-1", clone="blobless")
            method, params = tr.call.call_args[0]
            self.assertEqual(method, "sandbox.up")
            self.assertEqual(params["clone"], "blobless")
            self.assertEqual(params["snapshot"], "snap-1")

        # RemoteFunction + with_options
        @sbx.function(clone="thin", pool_size=None)
        def fn(x: int) -> int:
            return x + 1

        self.assertEqual(fn.clone, "thin")
        fn2 = fn.with_options(clone="blobless")
        self.assertEqual(fn2.clone, "blobless")

        # SandboxPool forwarding (both with clone="thin" and omitted when None)
        calls_with: list[dict] = []

        class _StrictClient:
            def _up_raw(self, name: str, **kwargs):
                calls_with.append({"name": name, **kwargs})
                inst = MagicMock()
                inst.name = name
                inst.profile = kwargs.get("profile") or "local"
                return inst

            up = _up_raw

        pool_thin = sbx.pool(size=1, clone="thin")
        pool_thin._client = _StrictClient()  # type: ignore[assignment]
        pool_thin._boot_one(state="ready")
        self.assertEqual(calls_with[-1]["clone"], "thin")

        calls_none: list[dict] = []

        class _StrictNoCloneClient:
            def up(self, name: str, *, profile=None, provider=None, repo=None, branch=None, snapshot=None, tags=None, wait_setup=False, pair=False, open=False):
                calls_none.append({"name": name})
                inst = MagicMock()
                inst.name = name
                inst.profile = profile or "local"
                return inst

        pool_none = Sandbox().pool(size=1)
        pool_none._client = _StrictNoCloneClient()  # type: ignore[assignment]
        pool_none._boot_one(state="ready")
        self.assertEqual(len(calls_none), 1)

        # AsyncSandbox forwarding
        asbx = AsyncSandbox(name="ath-sbx", clone="thin")
        atr = MagicMock()
        atr.call = AsyncMock(return_value={"sandbox": {"name": "ath-sbx", "profile": "local", "status": "awake"}})
        atr.aclose = AsyncMock()

        async def go() -> None:
            with patch.object(asbx, "_new_transport", return_value=atr):
                abox = await asbx.up("ath-box")
                method, params = atr.call.call_args[0]
                self.assertEqual(method, "sandbox.up")
                self.assertEqual(params["clone"], "thin")

                await asbx.up("ath-override", clone="blobless")
                _, params = atr.call.call_args[0]
                self.assertEqual(params["clone"], "blobless")

                await abox.up(clone="thin")
                _, params = atr.call.call_args[0]
                self.assertEqual(params["clone"], "thin")

        asyncio.run(go())


if __name__ == "__main__":
    unittest.main()
