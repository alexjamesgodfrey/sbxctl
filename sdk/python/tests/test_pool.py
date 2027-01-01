from __future__ import annotations

import asyncio
import concurrent.futures
import threading
import time
import unittest

from sbxctl import Mount
from sbxctl._pool import AsyncSandboxPool, SandboxPool
from sbxctl.errors import SbxPoolExhaustedError
from sbxctl.types import ExecResult, SandboxInfo


class _MemoryBox:
    def __init__(self, client: _MemoryClient, name: str, profile: str = "test", tags: dict[str, str] | None = None) -> None:
        self.client = client
        self.name = name
        self.profile = profile
        self.status = "awake"
        self.tag_map = dict(tags or {})
        self.removed = False
        self.slept_count = 0
        self.mounted: list[tuple[str, str]] = []

    def run(self, command: str) -> ExecResult:
        with self.client.lock:
            self.client.runs.append((self.name, command))
            if command in self.client.failing_reset_cmds or self.name in self.client.failing_reset_boxes:
                return ExecResult(code=1, stdout="", stderr="reset failed")
        return ExecResult(code=0, stdout="", stderr="")

    def tags(self, *, set: dict[str, str] | None = None, remove=None) -> dict[str, str]:
        with self.client.lock:
            if set:
                self.tag_map.update(set)
            if remove:
                for k in remove:
                    self.tag_map.pop(k, None)
            if self.name in self.client.boxes:
                b = self.client.boxes[self.name]
                b.tag_map = dict(self.tag_map)
            return dict(self.tag_map)

    def upload(self, local_path, remote_path: str, *, mode=None, mkdir: bool = True, exclude=(), clean: bool = False, timeout=None) -> int:
        with self.client.lock:
            self.mounted.append(("upload", remote_path))
            self.client.mount_ops.append((self.name, "upload", remote_path))
        return 1

    def upload_dir(self, local_dir, remote_dir: str, *, exclude=(), mkdir: bool = True, clean: bool = False, timeout=None) -> int:
        with self.client.lock:
            self.mounted.append(("upload_dir", remote_dir))
            self.client.mount_ops.append((self.name, "upload_dir", remote_dir))
        return 1

    def write_bytes(self, remote_path: str, data: bytes, *, mode=None, mkdir: bool = True, timeout=None) -> None:
        with self.client.lock:
            self.mounted.append(("write_bytes", remote_path))
            self.client.mount_ops.append((self.name, "write_bytes", remote_path))

    def write_file(self, remote_path: str, text: str, *, encoding: str = "utf-8", mode=None, mkdir: bool = True, timeout=None) -> None:
        with self.client.lock:
            self.mounted.append(("write_file", remote_path))
            self.client.mount_ops.append((self.name, "write_file", remote_path))

    def sleep(self) -> SandboxInfo:
        with self.client.lock:
            self.status = "asleep"
            self.slept_count += 1
        return self.to_info()

    def rm(self, *, force: bool = False, keep_snapshot: bool = False) -> None:
        with self.client.lock:
            self.removed = True
            self.status = "removed"
            self.client.removed.append(self.name)
            self.client.boxes.pop(self.name, None)

    def to_info(self) -> SandboxInfo:
        return SandboxInfo(
            name=self.name,
            profile=self.profile,
            status=self.status,
            kind="dev",
            repo=None,
            branch=None,
            workdir="/work",
            owner="tester",
            provider="mem",
            created_at="2026-12-07T00:00:00Z",
            woke_at="2026-12-07T00:00:00Z",
            slept_at=None,
            tags=dict(self.tag_map),
        )


class _MemoryClient:
    def __init__(self, *, boot_delay: float = 0.01) -> None:
        self.lock = threading.Lock()
        self.boot_delay = boot_delay
        self.boxes: dict[str, _MemoryBox] = {}
        self.up_calls: list[str] = []
        self.removed: list[str] = []
        self.runs: list[tuple[str, str]] = []
        self.fail_on_boot_number: int | None = None
        self.failing_reset_cmds: set[str] = set()
        self.failing_reset_boxes: set[str] = set()
        self.mount_ops: list[tuple[str, str, str]] = []

    def up(self, name: str, *, profile=None, tags=None, **_kwargs) -> _MemoryBox:
        if self.boot_delay:
            time.sleep(self.boot_delay)
        with self.lock:
            self.up_calls.append(name)
            if self.fail_on_boot_number is not None and len(self.up_calls) == self.fail_on_boot_number:
                raise RuntimeError("simulated boot failure")
            existing = self.boxes.get(name)
            if existing is not None:
                existing.status = "awake"
                if tags:
                    existing.tag_map.update(tags)
                return existing
            box = _MemoryBox(self, name, profile=profile or "test", tags=dict(tags or {}))
            self.boxes[name] = box
            return box

    def ls(self, *, profile=None, tags=None, **_kwargs) -> tuple[SandboxInfo, ...]:
        with self.lock:
            out = []
            for b in self.boxes.values():
                if profile and b.profile != profile:
                    continue
                if isinstance(tags, dict):
                    if not all(b.tag_map.get(k) == v for k, v in tags.items()):
                        continue
                out.append(b.to_info())
            return tuple(out)

    def instance(self, name: str, *, profile=None, info=None) -> _MemoryBox:
        with self.lock:
            if name in self.boxes:
                return self.boxes[name]
            box = _MemoryBox(self, name, profile=profile or "test", tags=(info.tags if info else None))
            self.boxes[name] = box
            return box


class _AsyncBoxAdapter:
    def __init__(self, sync_box: _MemoryBox) -> None:
        self._b = sync_box

    @property
    def name(self) -> str:
        return self._b.name

    @property
    def profile(self) -> str:
        return self._b.profile

    async def run(self, command: str) -> ExecResult:
        await asyncio.sleep(0)
        return self._b.run(command)

    async def tags(self, *, set=None, remove=None) -> dict[str, str]:
        await asyncio.sleep(0)
        return self._b.tags(set=set, remove=remove)

    async def sleep(self) -> SandboxInfo:
        await asyncio.sleep(0)
        return self._b.sleep()

    async def rm(self, *, force: bool = False, keep_snapshot: bool = False) -> None:
        await asyncio.sleep(0)
        self._b.rm(force=force, keep_snapshot=keep_snapshot)

    async def upload(self, local_path, remote_path: str, *, mode=None, mkdir: bool = True, exclude=(), clean: bool = False, timeout=None) -> int:
        await asyncio.sleep(0)
        return self._b.upload(local_path, remote_path, mode=mode, mkdir=mkdir, exclude=exclude, clean=clean, timeout=timeout)

    async def upload_dir(self, local_dir, remote_dir: str, *, exclude=(), mkdir: bool = True, clean: bool = False, timeout=None) -> int:
        await asyncio.sleep(0)
        return self._b.upload_dir(local_dir, remote_dir, exclude=exclude, mkdir=mkdir, clean=clean, timeout=timeout)

    async def write_bytes(self, remote_path: str, data: bytes, *, mode=None, mkdir: bool = True, timeout=None) -> None:
        await asyncio.sleep(0)
        self._b.write_bytes(remote_path, data, mode=mode, mkdir=mkdir, timeout=timeout)

    async def write_file(self, remote_path: str, text: str, *, encoding: str = "utf-8", mode=None, mkdir: bool = True, timeout=None) -> None:
        await asyncio.sleep(0)
        self._b.write_file(remote_path, text, encoding=encoding, mode=mode, mkdir=mkdir, timeout=timeout)


class _AsyncMemoryClient:
    def __init__(self, *, boot_delay: float = 0.01) -> None:
        self.sync = _MemoryClient(boot_delay=0.0)
        self.boot_delay = boot_delay

    async def up(self, name: str, **kwargs) -> _AsyncBoxAdapter:
        if self.boot_delay:
            await asyncio.sleep(self.boot_delay)
        return _AsyncBoxAdapter(self.sync.up(name, **kwargs))

    async def ls(self, **kwargs) -> tuple[SandboxInfo, ...]:
        await asyncio.sleep(0)
        return self.sync.ls(**kwargs)

    def instance(self, name: str, *, profile=None, info=None) -> _AsyncBoxAdapter:
        return _AsyncBoxAdapter(self.sync.instance(name, profile=profile, info=info))


class PoolTests(unittest.TestCase):
    def test_sync_pool_preboot_fast_acquire_reset_and_teardown(self) -> None:
        client = _MemoryClient(boot_delay=0.02)
        with SandboxPool(
            client,  # type: ignore[arg-type]
            size=3,
            max_size=4,
            reset_cmd="reset-ws",
            on_release="reuse",
            on_exit="rm",
            name="eval-pool",
        ) as pool:
            st = pool.stats()
            self.assertEqual((st.ready, st.busy, st.target_size), (3, 0, 3))

            # Acquire must be nearly instant (<5ms local queue pop; 50ms generous for CI jitter)
            t0 = time.monotonic()
            with pool.acquire() as box1:
                dt = time.monotonic() - t0
                self.assertLess(dt, 0.05)
                self.assertEqual(pool.stats().busy, 1)
                self.assertEqual(pool.stats().ready, 2)
                name1 = box1.name

            # Reset command ran and box1 returned to ready
            self.assertIn((name1, "reset-ws"), client.runs)
            self.assertEqual(pool.stats().ready, 3)

            # Failing reset_cmd removes sandbox and replenishes a replacement
            client.failing_reset_boxes.add(name1)
            borrowed = []
            while True:
                candidate = pool.checkout()
                if candidate.name == name1:
                    box_bad = candidate
                    break
                borrowed.append(candidate)
            for other in borrowed:
                pool.release(other)
            pool.release(box_bad)
            self.assertIn(name1, client.removed)

            # Wait briefly for replenish to bring ready back to 3
            deadline = time.monotonic() + 2.0
            while pool.stats().ready < 3 and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(pool.stats().ready, 3)

        self.assertTrue(pool.stats().closed)
        self.assertEqual(len(client.boxes), 0)

    def test_sync_pool_max_size_exhaustion_on_release_rm_and_sleep(self) -> None:
        client = _MemoryClient(boot_delay=0.01)
        with SandboxPool(
            client,  # type: ignore[arg-type]
            size=1,
            max_size=2,
            on_release="rm",
            on_exit="rm",
        ) as pool:
            b1 = pool.checkout()
            b2 = pool.checkout()  # burst up to max_size=2
            self.assertEqual(pool.stats().busy, 2)
            with self.assertRaises(SbxPoolExhaustedError):
                pool.checkout(timeout=0.05)

            pool.release(b1)
            self.assertIn(b1.name, client.removed)
            b3 = pool.checkout(timeout=1.0)
            pool.release(b2)
            pool.release(b3)

        # on_release="sleep" + on_exit="keep" + resume
        client2 = _MemoryClient(boot_delay=0.005)
        with SandboxPool(
            client2,  # type: ignore[arg-type]
            size=2,
            on_exit="keep",
            name="resumable",
        ) as p1:
            kept_names = sorted(client2.boxes.keys())
            self.assertEqual(len(kept_names), 2)

        with SandboxPool(
            client2,  # type: ignore[arg-type]
            size=2,
            on_exit="rm",
            name="resumable",
            resume=True,
        ) as p2:
            # Adopted existing 2 sandboxes instead of creating 2 more
            self.assertEqual(len(client2.up_calls), 2)
            self.assertEqual(p2.stats().ready, 2)
        self.assertEqual(len(client2.boxes), 0)

    def test_sync_pool_partial_startup_rollback_and_concurrency(self) -> None:
        bad_client = _MemoryClient(boot_delay=0.005)
        bad_client.fail_on_boot_number = 2
        pool = SandboxPool(bad_client, size=3)  # type: ignore[arg-type]
        with self.assertRaises(RuntimeError):
            pool.start()
        self.assertEqual(len(bad_client.boxes), 0)

        fast_client = _MemoryClient(boot_delay=0.01)
        with SandboxPool(fast_client, size=2, max_size=4) as p:  # type: ignore[arg-type]
            def worker(idx: int) -> str:
                with p.acquire(timeout=2.0) as b:
                    time.sleep(0.015)
                    return f"{idx}:{b.name}"

            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
                out = list(ex.map(worker, range(8)))
            self.assertEqual(len(out), 8)
        self.assertEqual(len(fast_client.boxes), 0)

    def test_async_pool_lifecycle_exhaustion_and_resume(self) -> None:
        async def go() -> None:
            client = _AsyncMemoryClient(boot_delay=0.01)
            async with AsyncSandboxPool(
                client,  # type: ignore[arg-type]
                size=2,
                max_size=2,
                reset_cmd="clean",
                on_release="reuse",
                on_exit="rm",
                name="async-pool",
            ) as pool:
                b1 = await pool.checkout()
                b2 = await pool.checkout()
                with self.assertRaises(SbxPoolExhaustedError):
                    await pool.checkout(timeout=0.05)

                async def release_soon() -> None:
                    await asyncio.sleep(0.03)
                    await pool.release(b1)

                t = asyncio.create_task(release_soon())
                b3 = await pool.checkout(timeout=1.0)
                await t
                self.assertEqual(b3.name, b1.name)
                await pool.release(b2)
                await pool.release(b3)

            self.assertEqual(len(client.sync.boxes), 0)

            # on_exit="sleep" sleeps ready sandboxes on close
            client2 = _AsyncMemoryClient(boot_delay=0.005)
            async with AsyncSandboxPool(
                client2,  # type: ignore[arg-type]
                size=2,
                on_exit="sleep",
                name="sleep-pool",
            ):
                pass
            self.assertEqual(len(client2.sync.boxes), 2)
            self.assertTrue(all(b.status == "asleep" for b in client2.sync.boxes.values()))

            # Resume wakes asleep sandboxes
            async with AsyncSandboxPool(
                client2,  # type: ignore[arg-type]
                size=2,
                on_exit="rm",
                name="sleep-pool",
                resume=True,
            ) as resumed:
                self.assertEqual(resumed.stats().ready, 2)
                self.assertTrue(all(b.status == "awake" for b in client2.sync.boxes.values()))
            self.assertEqual(len(client2.sync.boxes), 0)

        asyncio.run(go())

    def test_sync_pool_discard_on_error_and_mounts(self) -> None:
        client = _MemoryClient(boot_delay=0.005)
        with SandboxPool(
            client,  # type: ignore[arg-type]
            size=2,
            reset_cmd="reset-ws",
            on_release="reuse",
            on_exit="rm",
            discard_on_error=True,
            mounts=[Mount.from_text("ENV=1", "/work/.env")],
        ) as pool:
            # Mounts applied once per booted sandbox
            self.assertEqual(len(client.mount_ops), 2)
            self.assertEqual(all(op[2] == "/work/.env" for op in client.mount_ops), True)

            # Exception inside acquire discards sandbox, skips reset_cmd, and replenishes with mounts
            with self.assertRaises(ValueError):
                with pool.acquire() as bad_box:
                    bad_name = bad_box.name
                    raise ValueError("corrupted sandbox")

            self.assertIn(bad_name, client.removed)
            self.assertNotIn((bad_name, "reset-ws"), client.runs)
            deadline = time.monotonic() + 2.0
            while pool.stats().ready < 2 and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(pool.stats().ready, 2)
            self.assertEqual(len(client.mount_ops), 3)

            # Per-acquire override discard_on_error=False keeps and resets sandbox even on exception
            with self.assertRaises(RuntimeError):
                with pool.acquire(discard_on_error=False) as kept_box:
                    kept_name = kept_box.name
                    raise RuntimeError("harmless error")

            self.assertNotIn(kept_name, client.removed)
            self.assertIn((kept_name, "reset-ws"), client.runs)

    def test_async_pool_discard_on_error_and_mounts(self) -> None:
        async def go() -> None:
            client = _AsyncMemoryClient(boot_delay=0.005)
            async with AsyncSandboxPool(
                client,  # type: ignore[arg-type]
                size=2,
                reset_cmd="reset-ws",
                on_release="reuse",
                on_exit="rm",
                discard_on_error=False,
                mounts=[Mount.from_text("A=B", "/work/cfg")],
            ) as pool:
                self.assertEqual(len(client.sync.mount_ops), 2)

                with self.assertRaises(ValueError):
                    async with pool.acquire(discard_on_error=True) as bad_box:
                        bad_name = bad_box.name
                        raise ValueError("dirty async")

                self.assertIn(bad_name, client.sync.removed)
                deadline = time.monotonic() + 2.0
                while pool.stats().ready < 2 and time.monotonic() < deadline:
                    await asyncio.sleep(0.01)
                self.assertEqual(pool.stats().ready, 2)
                self.assertEqual(len(client.sync.mount_ops), 3)

        asyncio.run(go())

    def test_pool_builds_image_once_and_partitions_creation_mounts(self) -> None:
        from sbxctl import BuiltImage, Image

        built_calls: list[Image] = []
        up_calls: list[dict[str, object]] = []
        sync_client = _MemoryClient(boot_delay=0.005)
        orig_up = sync_client.up

        def fake_build_image(img: Image, *, profile=None, provider=None) -> BuiltImage:
            built_calls.append(img)
            return BuiltImage(image_id="im-pooled-1", provider="modal", hash="h1", cached=False)

        def recording_up(name: str, **kwargs):
            up_calls.append({"name": name, **kwargs})
            return orig_up(name, **{k: v for k, v in kwargs.items() if k not in ("image", "volumes", "s3_mounts")})

        sync_client.build_image = fake_build_image  # type: ignore[attr-defined]
        sync_client.up = recording_up  # type: ignore[method-assign]

        img = Image.from_registry("python:3.12-slim").apt_install("jq")
        with SandboxPool(
            sync_client,  # type: ignore[arg-type]
            size=3,
            image=img,
            mounts=[
                Mount.from_volume("weights", "/mnt/weights", read_only=True),
                Mount.from_s3("s3://acme-data/ds.rafs", "/mnt/ds", read_only=True),
                Mount.from_text("cfg", "/work/cfg"),
            ],
            on_exit="rm",
        ) as pool:
            self.assertEqual(pool.stats().ready, 3)

        # Built ONCE for all 3 pool workers
        self.assertEqual(len(built_calls), 1)
        self.assertEqual(len(up_calls), 3)
        for call in up_calls:
            self.assertEqual(call["image"], "im-pooled-1")
            self.assertEqual(call["volumes"], [{"name": "weights", "mountPath": "/mnt/weights", "readOnly": True}])
            self.assertEqual(call["s3_mounts"], [{"bucket": "acme-data", "mountPath": "/mnt/ds", "readOnly": True, "prefix": "ds.rafs", "key": "ds.rafs"}])
        # Only the upload mount (not volume/s3) is applied post-boot
        self.assertEqual(len(sync_client.mount_ops), 3)


if __name__ == "__main__":
    unittest.main()
