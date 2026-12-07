from __future__ import annotations

import asyncio
import unittest
from contextlib import asynccontextmanager, contextmanager
from unittest.mock import AsyncMock, MagicMock, patch

from sbxctl import App, AsyncApp, Mount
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


class TestApp(unittest.TestCase):
    def test_direct_call_forbidden_and_local_works_without_client(self) -> None:
        app = App(name="test-app")

        @app.function
        def add(a: int, b: int) -> int:
            return a + b

        self.assertEqual(app.functions, (add,))
        with self.assertRaises(TypeError) as ctx:
            add(1, 2)
        self.assertIn(".remote(", str(ctx.exception))
        self.assertIn(".local(", str(ctx.exception))

        self.assertEqual(add.local(2, 3), 5)
        self.assertIsNone(app.client)

    def test_sync_app_run_reserve_prewarm_with_options_and_teardown(self) -> None:
        created_pools: list[_FakePool] = []
        created_res: list[_FakeReservation] = []

        fake_client = MagicMock()
        fake_client.closed = False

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

        fake_client.reserve.side_effect = _reserve
        fake_client.pool.side_effect = _pool

        app = App(
            name="eval-app",
            profile="nitro",
            reserve=2,
            mounts=[Mount.from_text("v=1", "/work/.env")],
            discard_on_error=True,
        )

        @app.function(pool_size=3)
        def eval_one(x: int) -> int:
            return x * 10

        tuned = eval_one.with_options(timeout=99, discard_on_error=False)
        self.assertIsNot(tuned, eval_one)
        self.assertIsNone(tuned.pool_stats())

        with patch.object(app, "_new_sync_client", return_value=fake_client):
            with app.run():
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
            fake_client.close.assert_called_once()
            self.assertIsNone(app.client)

    def test_sync_app_prewarm_false_and_lazy_fallback_outside_run(self) -> None:
        created_pools: list[_FakePool] = []
        fake_client = MagicMock()

        def _pool(**kw) -> _FakePool:
            p = _FakePool(size=kw["size"], mounts=kw.get("mounts") or ())
            created_pools.append(p)
            return p

        fake_client.pool.side_effect = _pool

        app = App(name="lazy-app", profile="local")

        @app.function(pool_size=2)
        def double(x: int) -> int:
            return x * 2

        with patch.object(app, "_new_sync_client", return_value=fake_client):
            with app.run(prewarm=False):
                self.assertEqual(len(created_pools), 0)
                self.assertEqual(double.remote(5), 10)
                self.assertEqual(len(created_pools), 1)
                self.assertTrue(created_pools[0].started)
            self.assertTrue(created_pools[0].closed)

            # Calling outside app.run() works lazily and app.close() tears down
            self.assertEqual(double.remote(6), 12)
            self.assertEqual(len(created_pools), 2)
            self.assertFalse(created_pools[1].closed)
            app.close()
            self.assertTrue(created_pools[1].closed)

    def test_app_startup_failure_rolls_back_reservation_and_pool(self) -> None:
        res = _FakeReservation(2)
        app_pool = _FakePool(size=2)
        fake_client = MagicMock()
        fake_client.reserve.return_value = res
        fake_client.pool.side_effect = [app_pool, RuntimeError("prewarm failed")]

        app = App(name="rollback-app", reserve=2, pool_size=2)

        @app.function(pool_size=1)
        def f(x: int) -> int:
            return x

        with patch.object(app, "_new_sync_client", return_value=fake_client):
            with self.assertRaises(RuntimeError):
                with app.run():
                    pass

        self.assertTrue(res.released)
        self.assertTrue(app_pool.closed)
        fake_client.close.assert_called_once()

    def test_dual_sync_app_with_async_context_and_aio_methods(self) -> None:
        created_pools: list[_FakeAsyncPool] = []
        created_res: list[_FakeAsyncReservation] = []

        fake_async_client = MagicMock()
        fake_async_client.aclose = AsyncMock()

        async def _reserve(count: int, **kwargs) -> _FakeAsyncReservation:
            r = _FakeAsyncReservation(count)
            created_res.append(r)
            return r

        def _pool(**kwargs) -> _FakeAsyncPool:
            p = _FakeAsyncPool(size=kwargs["size"], mounts=kwargs.get("mounts") or ())
            created_pools.append(p)
            return p

        fake_async_client.reserve = AsyncMock(side_effect=_reserve)
        fake_async_client.pool.side_effect = _pool

        app = App(name="dual-app", reserve=1)

        @app.function(pool_size=2)
        def triple(x: int) -> int:
            return x * 3

        async def go() -> None:
            with patch.object(app, "_new_async_client", return_value=fake_async_client):
                async with app.run():
                    self.assertEqual(len(created_res), 1)
                    self.assertEqual(len(created_pools), 1)
                    self.assertTrue(created_pools[0].started)

                    self.assertEqual(await triple.remote.aio(4), 12)
                    self.assertEqual(await triple.map.aio([1, 2]), [3, 6])
                    self.assertEqual(await triple.starmap.aio([(5,)]), [15])
                    call = await triple.spawn.aio(6)
                    self.assertEqual(await call.result(), 18)

                self.assertTrue(created_res[0].released)
                self.assertTrue(created_pools[0].closed)
                fake_async_client.aclose.assert_awaited_once()

        asyncio.run(go())

    def test_async_app_run_explicit_remote_and_teardown(self) -> None:
        created_pools: list[_FakeAsyncPool] = []
        fake_async_client = MagicMock()
        fake_async_client.aclose = AsyncMock()
        fake_async_client.pool.side_effect = (
            lambda **kw: created_pools.append(_FakeAsyncPool(size=kw["size"], mounts=kw.get("mounts") or ()))
            or created_pools[-1]
        )

        app = AsyncApp(name="async-app", pool_size=None)

        @app.function(pool_size=2)
        async def square(x: int) -> int:
            return x * x

        with self.assertRaises(TypeError):
            square(5)

        async def go() -> None:
            self.assertEqual(await square.local(5), 25)
            with patch.object(app, "_new_async_client", return_value=fake_async_client):
                async with app.run():
                    self.assertEqual(len(created_pools), 1)
                    self.assertTrue(created_pools[0].started)
                    self.assertEqual(await square.remote(7), 49)
                    self.assertEqual(await square.map([2, 3]), [4, 9])

                self.assertTrue(created_pools[0].closed)
                fake_async_client.aclose.assert_awaited_once()

        asyncio.run(go())


if __name__ == "__main__":
    unittest.main()
