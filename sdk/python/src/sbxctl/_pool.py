"""Warm sandbox pools (`SandboxPool` and `AsyncSandboxPool`) for sub-second acquisition."""

from __future__ import annotations

import asyncio
import concurrent.futures
import contextlib
import re
import secrets
import threading
import time
from collections import deque
from typing import TYPE_CHECKING, Any, AsyncIterator, Iterator, Mapping, Optional, Sequence

from ._image import Image
from ._mounts import MountSpec, apply_mounts_async, apply_mounts_sync, normalize_mounts, partition_mounts
from .errors import SbxPoolExhaustedError
from .types import BuiltImage, PoolStats

if TYPE_CHECKING:
    from ._async_client import AsyncSandbox, AsyncSandboxInstance
    from ._client import Sandbox, SandboxInstance

_VALID_ON_RELEASE = ("reuse", "rm", "sleep")
_VALID_ON_EXIT = ("rm", "sleep", "keep")
_TAG_POOL = "sbx-pool"
_TAG_STATE = "sbx-pool-state"


def _sanitize_prefix(prefix: str) -> str:
    cleaned = re.sub(r"[^a-z0-9-]+", "-", prefix.lower()).strip("-")
    if not cleaned:
        cleaned = "pool"
    return cleaned[:20].rstrip("-") or "pool"


def _make_sandbox_name(prefix: str) -> str:
    return f"{_sanitize_prefix(prefix)}-{secrets.token_hex(4)}"


def _validate_pool_args(size: int, max_size: Optional[int], on_release: str, on_exit: str, max_concurrency: int) -> None:
    if size < 0:
        raise ValueError(f"pool size must be >= 0, got {size}")
    if max_size is not None and max_size < max(1, size):
        raise ValueError(f"pool max_size ({max_size}) must be >= max(1, size) ({max(1, size)})")
    if on_release not in _VALID_ON_RELEASE:
        raise ValueError(f"on_release must be one of {_VALID_ON_RELEASE}, got {on_release!r}")
    if on_exit not in _VALID_ON_EXIT:
        raise ValueError(f"on_exit must be one of {_VALID_ON_EXIT}, got {on_exit!r}")
    if max_concurrency < 1:
        raise ValueError(f"max_concurrency must be >= 1, got {max_concurrency}")


class SandboxPool:
    """Synchronous pool maintaining warm sandboxes for low-latency `acquire()`."""

    def __init__(
        self,
        client: Sandbox,
        *,
        size: int = 2,
        max_size: Optional[int] = None,
        profile: Optional[str] = None,
        provider: Optional[str] = None,
        repo: Optional[str] = None,
        branch: Optional[str] = None,
        clone: Optional[str] = None,
        snapshot: Optional[str] = None,
        image: Optional[Image | BuiltImage | str] = None,
        reserve_key: Optional[str] = None,
        cpu: Optional[float | int | str] = None,
        memory: Optional[int | str] = None,
        gpu: Optional[str] = None,
        timeout: Optional[str | int | float] = None,
        sandbox_timeout: Optional[str | int | float] = None,
        idle_timeout: Optional[str | int | float] = None,
        workdir: Optional[str] = None,
        block_network: Optional[bool] = None,
        egress_allow: Optional[Sequence[str]] = None,
        ephemeral: Optional[bool] = None,
        no_snapshot: Optional[bool] = None,
        ttl: Optional[str | int] = None,
        wait_setup: bool = False,
        on_release: str = "reuse",
        on_exit: str = "rm",
        reset_cmd: Optional[str] = None,
        replenish: bool = True,
        max_concurrency: int = 8,
        discard_on_error: bool = False,
        mounts: Optional[Sequence[MountSpec]] = None,
        tags: Optional[Mapping[str, str]] = None,
        name: Optional[str] = None,
        resume: bool = False,
        prefix: str = "pool",
    ) -> None:
        if timeout is not None and sandbox_timeout is not None:
            raise ValueError("pass either timeout or sandbox_timeout, not both")
        _validate_pool_args(size, max_size, on_release, on_exit, max_concurrency)
        self._client = client
        self.size = size
        self.max_size = max_size
        self.profile = profile
        self.provider = provider
        self.repo = repo
        self.branch = branch
        self.clone = clone
        self.snapshot = snapshot
        self.image = image
        self._resolved_image: Optional[str] = image.image_id if isinstance(image, BuiltImage) else (image if isinstance(image, str) else None)
        self.reserve_key = reserve_key
        self.cpu = cpu
        self.memory = memory
        self.gpu = gpu
        self.timeout = timeout if timeout is not None else sandbox_timeout
        self.idle_timeout = idle_timeout
        self.workdir = workdir
        self.block_network = block_network
        self.egress_allow = tuple(egress_allow) if egress_allow is not None else None
        self.ephemeral = ephemeral
        self.no_snapshot = no_snapshot
        self.ttl = ttl
        self.wait_setup = wait_setup
        self.on_release = on_release
        self.on_exit = on_exit
        self.reset_cmd = reset_cmd
        self.replenish = replenish
        self.max_concurrency = max_concurrency
        self.discard_on_error = discard_on_error
        self.mounts = normalize_mounts(mounts)
        self._base_tags = {str(k): str(v) for k, v in (tags or {}).items() if k not in (_TAG_POOL, _TAG_STATE)}
        self.pool_id = name or f"pool-{secrets.token_hex(4)}"
        self.resume = resume
        self.prefix = prefix

        self._cond = threading.Condition()
        self._ready: deque[SandboxInstance] = deque()
        self._busy: dict[str, SandboxInstance] = {}
        self._creating = 0
        self._started = False
        self._closed = False
        self._executor: Optional[concurrent.futures.ThreadPoolExecutor] = None
        self._bg_futures: set[concurrent.futures.Future[Any]] = set()

    def _get_executor(self) -> concurrent.futures.ThreadPoolExecutor:
        if self._executor is None:
            self._executor = concurrent.futures.ThreadPoolExecutor(
                max_workers=max(2, self.max_concurrency + 2),
                thread_name_prefix=f"sbx-pool-{self.pool_id[:8]}",
            )
        return self._executor

    def _boot_tags(self, state: str) -> dict[str, str]:
        return {**self._base_tags, _TAG_POOL: self.pool_id, _TAG_STATE: state}

    def _boot_one(self, *, state: str) -> SandboxInstance:
        sb_name = _make_sandbox_name(self.prefix)
        up_fn = getattr(self._client, "_up_raw", self._client.up)
        volumes, s3_mounts, upload_mounts = partition_mounts(self.mounts)
        eff_image = self._resolved_image if self._resolved_image is not None else self.image
        box = up_fn(
            sb_name,
            profile=self.profile,
            provider=self.provider,
            repo=self.repo,
            branch=self.branch,
            snapshot=self.snapshot,
            tags=self._boot_tags(state),
            wait_setup=self.wait_setup,
            pair=False,
            open=False,
            **({"clone": self.clone} if self.clone is not None else {}),
            **({"image": eff_image} if eff_image is not None else {}),
            **({"volumes": volumes} if volumes else {}),
            **({"s3_mounts": s3_mounts} if s3_mounts else {}),
            **({"reserve_key": self.reserve_key} if self.reserve_key is not None else {}),
            **({"cpu": self.cpu} if self.cpu is not None else {}),
            **({"memory": self.memory} if self.memory is not None else {}),
            **({"gpu": self.gpu} if self.gpu is not None else {}),
            **({"timeout": self.timeout} if self.timeout is not None else {}),
            **({"idle_timeout": self.idle_timeout} if self.idle_timeout is not None else {}),
            **({"workdir": self.workdir} if self.workdir is not None else {}),
            **({"block_network": self.block_network} if self.block_network is not None else {}),
            **({"egress_allow": self.egress_allow} if self.egress_allow is not None else {}),
            **({"ephemeral": self.ephemeral} if self.ephemeral is not None else {}),
            **({"no_snapshot": self.no_snapshot} if self.no_snapshot is not None else {}),
            **({"ttl": self.ttl} if self.ttl is not None else {}),
        )
        if upload_mounts:
            try:
                apply_mounts_sync(box, upload_mounts)
            except BaseException:
                self._dispose_box(box, "rm")
                raise
        return box

    def _wake_one(self, existing: SandboxInstance, *, state: str) -> SandboxInstance:
        up_fn = getattr(self._client, "_up_raw", self._client.up)
        box = up_fn(
            existing.name,
            profile=existing.profile,
            tags={_TAG_STATE: state},
            wait_setup=self.wait_setup,
            pair=False,
            open=False,
            **({"reserve_key": self.reserve_key} if self.reserve_key is not None else {}),
        )
        if self.mounts:
            apply_mounts_sync(box, self.mounts)
        return box

    def _sync_state_tag(self, box: SandboxInstance) -> None:
        with self._cond:
            if self._closed:
                return
            state = "busy" if box.name in self._busy else "ready"
        try:
            box.tags(set={_TAG_STATE: state})
        except Exception:
            pass

    def _spawn_bg(self, fn: Any, *args: Any) -> None:
        with self._cond:
            if self._closed:
                return
            ex = self._get_executor()
            fut = ex.submit(fn, *args)
            self._bg_futures.add(fut)

            def _done(f: concurrent.futures.Future[Any]) -> None:
                with self._cond:
                    self._bg_futures.discard(f)
                    self._cond.notify_all()

            fut.add_done_callback(_done)

    def _dispose_box(self, box: SandboxInstance, action: str) -> None:
        if action == "keep":
            return
        try:
            if action == "sleep":
                box.sleep()
            else:
                box.rm(force=True)
        except Exception:
            pass

    def start(self) -> SandboxPool:
        """Pre-boot (or resume) initial warm sandboxes up to `self.size`."""
        with self._cond:
            if self._closed:
                raise SbxPoolExhaustedError("pool is closed")
            if self._started:
                return self
            self._started = True

        if isinstance(self.image, Image) and self._resolved_image is None:
            built = self._client.build_image(self.image, profile=self.profile, provider=self.provider)
            self._resolved_image = built.image_id

        adopted_awake: list[SandboxInstance] = []
        to_wake: list[SandboxInstance] = []
        if self.resume:
            existing = self._client.ls(profile=self.profile, tags={_TAG_POOL: self.pool_id})
            for info in existing:
                if info.tags.get(_TAG_STATE) == "busy":
                    continue
                if info.status == "awake":
                    adopted_awake.append(self._client.instance(info.name, profile=info.profile, info=info))
                elif info.status in ("asleep", "new"):
                    to_wake.append(self._client.instance(info.name, profile=info.profile, info=info))

        with self._cond:
            for box in adopted_awake:
                if len(self._ready) < self.size:
                    self._ready.append(box)
            wake_needed = min(len(to_wake), max(0, self.size - len(self._ready)))
            to_wake = to_wake[:wake_needed]
            boot_needed = max(0, self.size - len(self._ready) - wake_needed)
            total_new = wake_needed + boot_needed
            if total_new == 0:
                self._cond.notify_all()
                return self
            self._creating += total_new

        created_here: list[SandboxInstance] = []
        ex = self._get_executor()
        futs: list[concurrent.futures.Future[SandboxInstance]] = []
        for box in to_wake:
            futs.append(ex.submit(self._wake_one, box, state="ready"))
        for _ in range(boot_needed):
            futs.append(ex.submit(self._boot_one, state="ready"))

        first_error: Optional[BaseException] = None
        for fut in concurrent.futures.as_completed(futs):
            try:
                box = fut.result()
                created_here.append(box)
            except BaseException as exc:
                if first_error is None:
                    first_error = exc

        if first_error is not None:
            # Clean up everything started in this batch and re-raise.
            with self._cond:
                self._creating = max(0, self._creating - total_new)
                self._started = False
                self._cond.notify_all()
            for box in created_here:
                self._dispose_box(box, "rm")
            raise first_error

        with self._cond:
            self._creating = max(0, self._creating - total_new)
            if self._closed:
                dispose_action = self.on_exit
            else:
                dispose_action = ""
                for box in created_here:
                    if len(self._ready) < self.size:
                        self._ready.append(box)
                    else:
                        dispose_action = "rm"
                        self._spawn_bg(self._dispose_box, box, "rm")
                self._cond.notify_all()
                return self

        for box in created_here:
            self._dispose_box(box, dispose_action)
        raise SbxPoolExhaustedError("pool was closed during startup")

    def _schedule_replenish(self) -> None:
        if not self.replenish:
            return
        to_start = 0
        with self._cond:
            if self._closed:
                return
            current_non_busy = len(self._ready) + self._creating
            headroom_limit = self.max_size - len(self._busy) if self.max_size is not None else self.size
            want = min(self.size, max(0, headroom_limit))
            if current_non_busy < want:
                to_start = want - current_non_busy
                self._creating += to_start
        for _ in range(to_start):
            self._spawn_bg(self._replenish_one)

    def _replenish_one(self) -> None:
        box: Optional[SandboxInstance] = None
        try:
            with self._cond:
                if self._closed:
                    self._creating = max(0, self._creating - 1)
                    self._cond.notify_all()
                    return
            box = self._boot_one(state="ready")
            with self._cond:
                self._creating = max(0, self._creating - 1)
                if self._closed:
                    action = self.on_exit
                elif self.max_size is not None and (len(self._ready) + len(self._busy)) >= self.max_size:
                    action = "rm"
                elif len(self._ready) >= self.size:
                    action = "rm"
                else:
                    action = ""
                    self._ready.append(box)
                self._cond.notify_all()
            if action:
                self._dispose_box(box, action)
        except Exception:
            with self._cond:
                self._creating = max(0, self._creating - 1)
                self._cond.notify_all()

    def checkout(self, *, timeout: Optional[float] = None) -> SandboxInstance:
        """Acquire a sandbox manually. Caller must call `release(box)` when finished."""
        with self._cond:
            need_start = not self._started and not self._closed
        if need_start:
            self.start()

        deadline = None if timeout is None else time.monotonic() + timeout
        boot_on_demand = False

        with self._cond:
            while True:
                if self._closed:
                    raise SbxPoolExhaustedError("pool is closed")
                if self._ready:
                    box = self._ready.popleft()
                    self._busy[box.name] = box
                    self._cond.notify_all()
                    self._spawn_bg(self._sync_state_tag, box)
                    return box

                total = len(self._ready) + len(self._busy) + self._creating
                if self.max_size is None or total < self.max_size:
                    self._creating += 1
                    boot_on_demand = True
                    break

                if deadline is not None:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise SbxPoolExhaustedError(
                            f"timed out after {timeout}s waiting for a sandbox in pool {self.pool_id}"
                        )
                    self._cond.wait(timeout=remaining)
                else:
                    self._cond.wait()

        if boot_on_demand:
            box: Optional[SandboxInstance] = None
            try:
                box = self._boot_one(state="busy")
            except BaseException:
                with self._cond:
                    self._creating = max(0, self._creating - 1)
                    self._cond.notify_all()
                raise

            with self._cond:
                self._creating = max(0, self._creating - 1)
                if self._closed:
                    action = self.on_exit
                    self._cond.notify_all()
                else:
                    action = ""
                    self._busy[box.name] = box
                    self._cond.notify_all()
            if action:
                self._dispose_box(box, action)
                raise SbxPoolExhaustedError("pool closed while booting on-demand sandbox")
            self._schedule_replenish()
            return box

        raise SbxPoolExhaustedError(f"pool {self.pool_id} is exhausted")

    def release(self, box: SandboxInstance, *, broken: bool = False) -> None:
        """Return a checked-out sandbox to the pool (or dispose of it per `on_release`)."""
        with self._cond:
            self._busy.pop(box.name, None)
            closed = self._closed

        if closed:
            self._dispose_box(box, self.on_exit)
            with self._cond:
                self._cond.notify_all()
            return

        if broken or self.on_release == "rm":
            self._dispose_box(box, "rm")
            self._schedule_replenish()
            with self._cond:
                self._cond.notify_all()
            return

        if self.on_release == "sleep":
            self._dispose_box(box, "sleep")
            self._schedule_replenish()
            with self._cond:
                self._cond.notify_all()
            return

        # `on_release == "reuse"`
        if self.reset_cmd:
            try:
                res = box.run(self.reset_cmd)
                if res.code != 0:
                    raise RuntimeError(f"reset_cmd exited {res.code}")
            except Exception:
                self._dispose_box(box, "rm")
                self._schedule_replenish()
                with self._cond:
                    self._cond.notify_all()
                return

        excess = False
        reclosed_action = ""
        with self._cond:
            if self._closed:
                reclosed_action = self.on_exit
            elif len(self._ready) >= self.size:
                excess = True
            else:
                self._ready.append(box)
            self._cond.notify_all()

        if reclosed_action:
            self._dispose_box(box, reclosed_action)
        elif excess:
            self._dispose_box(box, "rm")
        else:
            self._spawn_bg(self._sync_state_tag, box)
        self._schedule_replenish()

    @contextlib.contextmanager
    def acquire(
        self,
        *,
        timeout: Optional[float] = None,
        discard_on_error: Optional[bool] = None,
    ) -> Iterator[SandboxInstance]:
        """Borrow a warm sandbox and automatically return/dispose on context exit."""
        box = self.checkout(timeout=timeout)
        should_discard = self.discard_on_error if discard_on_error is None else discard_on_error
        broken = False
        try:
            yield box
        except BaseException:
            if should_discard:
                broken = True
            raise
        finally:
            self.release(box, broken=broken)

    def stats(self) -> PoolStats:
        with self._cond:
            return PoolStats(
                pool_id=self.pool_id,
                target_size=self.size,
                max_size=self.max_size,
                ready=len(self._ready),
                busy=len(self._busy),
                creating=self._creating,
                closed=self._closed,
            )

    def close(self) -> None:
        with self._cond:
            if self._closed:
                return
            self._closed = True
            self._cond.notify_all()
            while self._creating > 0 or self._bg_futures:
                bg = list(self._bg_futures)
                if not bg:
                    self._cond.wait(timeout=0.5)
                    continue
                self._cond.release()
                try:
                    for fut in bg:
                        try:
                            fut.result(timeout=30.0)
                        except Exception:
                            pass
                finally:
                    self._cond.acquire()
            ready = list(self._ready)
            busy = list(self._busy.values())
            self._ready.clear()
            self._busy.clear()

        all_boxes = ready + busy
        if all_boxes and self.on_exit != "keep":
            ex = self._get_executor()
            futs = [ex.submit(self._dispose_box, b, self.on_exit) for b in all_boxes]
            for f in futs:
                try:
                    f.result()
                except Exception:
                    pass

        if self._executor is not None:
            self._executor.shutdown(wait=True)
            self._executor = None

    def __enter__(self) -> SandboxPool:
        return self.start()

    def __exit__(self, *_args: object) -> None:
        self.close()


class AsyncSandboxPool:
    """Asynchronous pool maintaining warm sandboxes for sub-second `acquire()`."""

    def __init__(
        self,
        client: AsyncSandbox,
        *,
        size: int = 2,
        max_size: Optional[int] = None,
        profile: Optional[str] = None,
        provider: Optional[str] = None,
        repo: Optional[str] = None,
        branch: Optional[str] = None,
        clone: Optional[str] = None,
        snapshot: Optional[str] = None,
        image: Optional[Image | BuiltImage | str] = None,
        reserve_key: Optional[str] = None,
        cpu: Optional[float | int | str] = None,
        memory: Optional[int | str] = None,
        gpu: Optional[str] = None,
        timeout: Optional[str | int | float] = None,
        sandbox_timeout: Optional[str | int | float] = None,
        idle_timeout: Optional[str | int | float] = None,
        workdir: Optional[str] = None,
        block_network: Optional[bool] = None,
        egress_allow: Optional[Sequence[str]] = None,
        ephemeral: Optional[bool] = None,
        no_snapshot: Optional[bool] = None,
        ttl: Optional[str | int] = None,
        wait_setup: bool = False,
        on_release: str = "reuse",
        on_exit: str = "rm",
        reset_cmd: Optional[str] = None,
        replenish: bool = True,
        max_concurrency: int = 8,
        discard_on_error: bool = False,
        mounts: Optional[Sequence[MountSpec]] = None,
        tags: Optional[Mapping[str, str]] = None,
        name: Optional[str] = None,
        resume: bool = False,
        prefix: str = "pool",
    ) -> None:
        if timeout is not None and sandbox_timeout is not None:
            raise ValueError("pass either timeout or sandbox_timeout, not both")
        _validate_pool_args(size, max_size, on_release, on_exit, max_concurrency)
        self._client = client
        self.size = size
        self.max_size = max_size
        self.profile = profile
        self.provider = provider
        self.repo = repo
        self.branch = branch
        self.clone = clone
        self.snapshot = snapshot
        self.image = image
        self._resolved_image: Optional[str] = image.image_id if isinstance(image, BuiltImage) else (image if isinstance(image, str) else None)
        self.reserve_key = reserve_key
        self.cpu = cpu
        self.memory = memory
        self.gpu = gpu
        self.timeout = timeout if timeout is not None else sandbox_timeout
        self.idle_timeout = idle_timeout
        self.workdir = workdir
        self.block_network = block_network
        self.egress_allow = tuple(egress_allow) if egress_allow is not None else None
        self.ephemeral = ephemeral
        self.no_snapshot = no_snapshot
        self.ttl = ttl
        self.wait_setup = wait_setup
        self.on_release = on_release
        self.on_exit = on_exit
        self.reset_cmd = reset_cmd
        self.replenish = replenish
        self.max_concurrency = max_concurrency
        self.discard_on_error = discard_on_error
        self.mounts = normalize_mounts(mounts)
        self._base_tags = {str(k): str(v) for k, v in (tags or {}).items() if k not in (_TAG_POOL, _TAG_STATE)}
        self.pool_id = name or f"pool-{secrets.token_hex(4)}"
        self.resume = resume
        self.prefix = prefix

        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._cond: Optional[asyncio.Condition] = None
        self._sem: Optional[asyncio.Semaphore] = None
        self._ready: deque[AsyncSandboxInstance] = deque()
        self._busy: dict[str, AsyncSandboxInstance] = {}
        self._creating = 0
        self._started = False
        self._closed = False
        self._tasks: set[asyncio.Task[Any]] = set()

    def _ensure_primitives(self) -> asyncio.Condition:
        loop = asyncio.get_running_loop()
        if self._loop is None:
            self._loop = loop
            self._cond = asyncio.Condition()
            self._sem = asyncio.Semaphore(self.max_concurrency)
        assert self._cond is not None
        return self._cond

    def _boot_tags(self, state: str) -> dict[str, str]:
        return {**self._base_tags, _TAG_POOL: self.pool_id, _TAG_STATE: state}

    async def _boot_one(self, *, state: str) -> AsyncSandboxInstance:
        assert self._sem is not None
        sb_name = _make_sandbox_name(self.prefix)
        async with self._sem:
            up_fn = getattr(self._client, "_up_raw", self._client.up)
            volumes, s3_mounts, upload_mounts = partition_mounts(self.mounts)
            eff_image = self._resolved_image if self._resolved_image is not None else self.image
            box = await up_fn(
                sb_name,
                profile=self.profile,
                provider=self.provider,
                repo=self.repo,
                branch=self.branch,
                snapshot=self.snapshot,
                tags=self._boot_tags(state),
                wait_setup=self.wait_setup,
                pair=False,
                open=False,
                **({"clone": self.clone} if self.clone is not None else {}),
                **({"image": eff_image} if eff_image is not None else {}),
                **({"volumes": volumes} if volumes else {}),
                **({"s3_mounts": s3_mounts} if s3_mounts else {}),
                **({"reserve_key": self.reserve_key} if self.reserve_key is not None else {}),
                **({"cpu": self.cpu} if self.cpu is not None else {}),
                **({"memory": self.memory} if self.memory is not None else {}),
                **({"gpu": self.gpu} if self.gpu is not None else {}),
                **({"timeout": self.timeout} if self.timeout is not None else {}),
                **({"idle_timeout": self.idle_timeout} if self.idle_timeout is not None else {}),
                **({"workdir": self.workdir} if self.workdir is not None else {}),
                **({"block_network": self.block_network} if self.block_network is not None else {}),
                **({"egress_allow": self.egress_allow} if self.egress_allow is not None else {}),
                **({"ephemeral": self.ephemeral} if self.ephemeral is not None else {}),
                **({"no_snapshot": self.no_snapshot} if self.no_snapshot is not None else {}),
                **({"ttl": self.ttl} if self.ttl is not None else {}),
            )
            if upload_mounts:
                try:
                    await apply_mounts_async(box, upload_mounts)
                except BaseException:
                    await self._dispose_box(box, "rm")
                    raise
            return box

    async def _wake_one(self, existing: AsyncSandboxInstance, *, state: str) -> AsyncSandboxInstance:
        assert self._sem is not None
        async with self._sem:
            up_fn = getattr(self._client, "_up_raw", self._client.up)
            box = await up_fn(
                existing.name,
                profile=existing.profile,
                tags={_TAG_STATE: state},
                wait_setup=self.wait_setup,
                pair=False,
                open=False,
                **({"reserve_key": self.reserve_key} if self.reserve_key is not None else {}),
            )
            if self.mounts:
                await apply_mounts_async(box, self.mounts)
            return box

    async def _sync_state_tag(self, box: AsyncSandboxInstance) -> None:
        if self._closed:
            return
        state = "busy" if box.name in self._busy else "ready"
        try:
            await box.tags(set={_TAG_STATE: state})
        except Exception:
            pass

    def _spawn_bg(self, coro: Any) -> None:
        if self._closed:
            if asyncio.iscoroutine(coro):
                coro.close()
            return
        task = asyncio.create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _dispose_box(self, box: AsyncSandboxInstance, action: str) -> None:
        if action == "keep":
            return
        try:
            if action == "sleep":
                await box.sleep()
            else:
                await box.rm(force=True)
        except Exception:
            pass

    async def start(self) -> AsyncSandboxPool:
        cond = self._ensure_primitives()
        async with cond:
            if self._closed:
                raise SbxPoolExhaustedError("pool is closed")
            if self._started:
                return self
            self._started = True

        if isinstance(self.image, Image) and self._resolved_image is None:
            built = await self._client.build_image(self.image, profile=self.profile, provider=self.provider)
            self._resolved_image = built.image_id

        adopted_awake: list[AsyncSandboxInstance] = []
        to_wake: list[AsyncSandboxInstance] = []
        if self.resume:
            existing = await self._client.ls(profile=self.profile, tags={_TAG_POOL: self.pool_id})
            for info in existing:
                if info.tags.get(_TAG_STATE) == "busy":
                    continue
                if info.status == "awake":
                    adopted_awake.append(self._client.instance(info.name, profile=info.profile, info=info))
                elif info.status in ("asleep", "new"):
                    to_wake.append(self._client.instance(info.name, profile=info.profile, info=info))

        async with cond:
            for box in adopted_awake:
                if len(self._ready) < self.size:
                    self._ready.append(box)
            wake_needed = min(len(to_wake), max(0, self.size - len(self._ready)))
            to_wake = to_wake[:wake_needed]
            boot_needed = max(0, self.size - len(self._ready) - wake_needed)
            total_new = wake_needed + boot_needed
            if total_new == 0:
                cond.notify_all()
                return self
            self._creating += total_new

        coros = [self._wake_one(b, state="ready") for b in to_wake] + [
            self._boot_one(state="ready") for _ in range(boot_needed)
        ]
        results = await asyncio.gather(*coros, return_exceptions=True)
        created_here: list[AsyncSandboxInstance] = []
        first_error: Optional[BaseException] = None
        for r in results:
            if isinstance(r, BaseException):
                if first_error is None:
                    first_error = r
            else:
                created_here.append(r)

        if first_error is not None:
            async with cond:
                self._creating = max(0, self._creating - total_new)
                self._started = False
                cond.notify_all()
            await asyncio.gather(*(self._dispose_box(b, "rm") for b in created_here), return_exceptions=True)
            raise first_error

        dispose_boxes: list[tuple[AsyncSandboxInstance, str]] = []
        async with cond:
            self._creating = max(0, self._creating - total_new)
            if self._closed:
                for b in created_here:
                    dispose_boxes.append((b, self.on_exit))
                cond.notify_all()
                raise_closed = True
            else:
                raise_closed = False
                for b in created_here:
                    if len(self._ready) < self.size:
                        self._ready.append(b)
                    else:
                        dispose_boxes.append((b, "rm"))
                cond.notify_all()

        for b, action in dispose_boxes:
            self._spawn_bg(self._dispose_box(b, action))
        if raise_closed:
            raise SbxPoolExhaustedError("pool was closed during startup")
        return self

    async def _schedule_replenish(self) -> None:
        if not self.replenish or self._closed:
            return
        cond = self._ensure_primitives()
        to_start = 0
        async with cond:
            if self._closed:
                return
            current_non_busy = len(self._ready) + self._creating
            headroom_limit = self.max_size - len(self._busy) if self.max_size is not None else self.size
            want = min(self.size, max(0, headroom_limit))
            if current_non_busy < want:
                to_start = want - current_non_busy
                self._creating += to_start
        for _ in range(to_start):
            self._spawn_bg(self._replenish_one())

    async def _replenish_one(self) -> None:
        cond = self._ensure_primitives()
        box: Optional[AsyncSandboxInstance] = None
        try:
            async with cond:
                if self._closed:
                    self._creating = max(0, self._creating - 1)
                    cond.notify_all()
                    return
            box = await self._boot_one(state="ready")
            action = ""
            async with cond:
                self._creating = max(0, self._creating - 1)
                if self._closed:
                    action = self.on_exit
                elif self.max_size is not None and (len(self._ready) + len(self._busy)) >= self.max_size:
                    action = "rm"
                elif len(self._ready) >= self.size:
                    action = "rm"
                else:
                    self._ready.append(box)
                cond.notify_all()
            if action:
                await self._dispose_box(box, action)
        except Exception:
            async with cond:
                self._creating = max(0, self._creating - 1)
                cond.notify_all()

    async def checkout(self, *, timeout: Optional[float] = None) -> AsyncSandboxInstance:
        cond = self._ensure_primitives()
        async with cond:
            need_start = not self._started and not self._closed
        if need_start:
            await self.start()

        deadline = None if timeout is None else time.monotonic() + timeout
        boot_on_demand = False

        async with cond:
            while True:
                if self._closed:
                    raise SbxPoolExhaustedError("pool is closed")
                if self._ready:
                    box = self._ready.popleft()
                    self._busy[box.name] = box
                    cond.notify_all()
                    self._spawn_bg(self._sync_state_tag(box))
                    return box

                total = len(self._ready) + len(self._busy) + self._creating
                if self.max_size is None or total < self.max_size:
                    self._creating += 1
                    boot_on_demand = True
                    break

                if deadline is not None:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise SbxPoolExhaustedError(
                            f"timed out after {timeout}s waiting for a sandbox in pool {self.pool_id}"
                        )
                    try:
                        await asyncio.wait_for(cond.wait(), timeout=remaining)
                    except (asyncio.TimeoutError, TimeoutError):
                        raise SbxPoolExhaustedError(
                            f"timed out after {timeout}s waiting for a sandbox in pool {self.pool_id}"
                        ) from None
                else:
                    await cond.wait()

        if boot_on_demand:
            box: Optional[AsyncSandboxInstance] = None
            try:
                box = await self._boot_one(state="busy")
            except BaseException:
                async with cond:
                    self._creating = max(0, self._creating - 1)
                    cond.notify_all()
                raise

            action = ""
            async with cond:
                self._creating = max(0, self._creating - 1)
                if self._closed:
                    action = self.on_exit
                    cond.notify_all()
                else:
                    self._busy[box.name] = box
                    cond.notify_all()
            if action:
                await self._dispose_box(box, action)
                raise SbxPoolExhaustedError("pool closed while booting on-demand sandbox")
            await self._schedule_replenish()
            return box

        raise SbxPoolExhaustedError(f"pool {self.pool_id} is exhausted")

    async def release(self, box: AsyncSandboxInstance, *, broken: bool = False) -> None:
        cond = self._ensure_primitives()
        async with cond:
            self._busy.pop(box.name, None)
            closed = self._closed

        if closed:
            await self._dispose_box(box, self.on_exit)
            async with cond:
                cond.notify_all()
            return

        if broken or self.on_release == "rm":
            await self._dispose_box(box, "rm")
            await self._schedule_replenish()
            async with cond:
                cond.notify_all()
            return

        if self.on_release == "sleep":
            await self._dispose_box(box, "sleep")
            await self._schedule_replenish()
            async with cond:
                cond.notify_all()
            return

        if self.reset_cmd:
            try:
                res = await box.run(self.reset_cmd)
                if res.code != 0:
                    raise RuntimeError(f"reset_cmd exited {res.code}")
            except Exception:
                await self._dispose_box(box, "rm")
                await self._schedule_replenish()
                async with cond:
                    cond.notify_all()
                return

        excess = False
        reclosed_action = ""
        async with cond:
            if self._closed:
                reclosed_action = self.on_exit
            elif len(self._ready) >= self.size:
                excess = True
            else:
                self._ready.append(box)
            cond.notify_all()

        if reclosed_action:
            await self._dispose_box(box, reclosed_action)
        elif excess:
            await self._dispose_box(box, "rm")
        else:
            self._spawn_bg(self._sync_state_tag(box))
        await self._schedule_replenish()

    @contextlib.asynccontextmanager
    async def acquire(
        self,
        *,
        timeout: Optional[float] = None,
        discard_on_error: Optional[bool] = None,
    ) -> AsyncIterator[AsyncSandboxInstance]:
        box = await self.checkout(timeout=timeout)
        should_discard = self.discard_on_error if discard_on_error is None else discard_on_error
        broken = False
        try:
            yield box
        except BaseException:
            if should_discard:
                broken = True
            raise
        finally:
            await self.release(box, broken=broken)

    def stats(self) -> PoolStats:
        return PoolStats(
            pool_id=self.pool_id,
            target_size=self.size,
            max_size=self.max_size,
            ready=len(self._ready),
            busy=len(self._busy),
            creating=self._creating,
            closed=self._closed,
        )

    async def close(self) -> None:
        cond = self._ensure_primitives()
        async with cond:
            if self._closed:
                return
            self._closed = True
            cond.notify_all()
            while self._creating > 0:
                try:
                    await asyncio.wait_for(cond.wait(), timeout=0.5)
                except (asyncio.TimeoutError, TimeoutError):
                    break
            while self._tasks:
                batch = list(self._tasks)
                await asyncio.gather(*batch, return_exceptions=True)
            ready = list(self._ready)
            busy = list(self._busy.values())
            self._ready.clear()
            self._busy.clear()

        all_boxes = ready + busy
        if all_boxes and self.on_exit != "keep":
            await asyncio.gather(*(self._dispose_box(b, self.on_exit) for b in all_boxes), return_exceptions=True)

    async def __aenter__(self) -> AsyncSandboxPool:
        return await self.start()

    async def __aexit__(self, *_args: object) -> None:
        await self.close()
