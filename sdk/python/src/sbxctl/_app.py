"""Modal-style `App` and `AsyncApp` orchestrators eliminating deeply nested context managers."""

from __future__ import annotations

import asyncio
import atexit
import threading
import weakref
from pathlib import Path
from typing import Any, Callable, Mapping, Optional, Sequence, TypeVar, overload

from ._async_client import AsyncReservation, AsyncSbx
from ._client import Reservation, Sbx
from ._mounts import MountSpec, normalize_mounts
from ._pool import AsyncSandboxPool, SandboxPool
from ._remote import AsyncRemoteFunction, RemoteFunction

T = TypeVar("T")


class _AppRunContext:
    """Dual sync/async context manager returned by `App.run(...)`."""

    def __init__(
        self,
        app: App,
        *,
        reserve: Optional[int],
        reserve_ttl: Optional[str | int],
        reserve_wait: Optional[bool],
        reserve_no_image: Optional[bool],
        prewarm: bool,
    ) -> None:
        self._app = app
        self._reserve = app.reserve_count if reserve is None else reserve
        self._reserve_ttl = app.reserve_ttl if reserve_ttl is None else reserve_ttl
        self._reserve_wait = app.reserve_wait if reserve_wait is None else reserve_wait
        self._reserve_no_image = app.reserve_no_image if reserve_no_image is None else reserve_no_image
        self._prewarm = prewarm

    def __enter__(self) -> App:
        self._app._start_sync(
            reserve=self._reserve,
            reserve_ttl=self._reserve_ttl,
            reserve_wait=self._reserve_wait,
            reserve_no_image=self._reserve_no_image,
            prewarm=self._prewarm,
        )
        return self._app

    def __exit__(self, *_args: object) -> None:
        self._app._stop_sync()

    async def __aenter__(self) -> App:
        await self._app._start_async(
            reserve=self._reserve,
            reserve_ttl=self._reserve_ttl,
            reserve_wait=self._reserve_wait,
            reserve_no_image=self._reserve_no_image,
            prewarm=self._prewarm,
        )
        return self._app

    async def __aexit__(self, *_args: object) -> None:
        await self._app._stop_async()


class _AsyncAppRunContext:
    """Async context manager returned by `AsyncApp.run(...)`."""

    def __init__(
        self,
        app: AsyncApp,
        *,
        reserve: Optional[int],
        reserve_ttl: Optional[str | int],
        reserve_wait: Optional[bool],
        reserve_no_image: Optional[bool],
        prewarm: bool,
    ) -> None:
        self._app = app
        self._reserve = app.reserve_count if reserve is None else reserve
        self._reserve_ttl = app.reserve_ttl if reserve_ttl is None else reserve_ttl
        self._reserve_wait = app.reserve_wait if reserve_wait is None else reserve_wait
        self._reserve_no_image = app.reserve_no_image if reserve_no_image is None else reserve_no_image
        self._prewarm = prewarm

    async def __aenter__(self) -> AsyncApp:
        await self._app._start(
            reserve=self._reserve,
            reserve_ttl=self._reserve_ttl,
            reserve_wait=self._reserve_wait,
            reserve_no_image=self._reserve_no_image,
            prewarm=self._prewarm,
        )
        return self._app

    async def __aexit__(self, *_args: object) -> None:
        await self._app._stop()


class App:
    """Modal-style application owning defaults, optional reservation, warm pools, and `@app.function`s.

    Example::

        app = sbxctl.App("eval", profile="nitro-work", reserve=8, mounts=[("./src", "/work/src")])

        @app.function(pool_size=4, reset_cmd="git checkout -- .", discard_on_error=True)
        def eval_episode(seed: int) -> dict:
            ...

        with app.run():
            results = eval_episode.map(range(16))
    """

    def __init__(
        self,
        name: str = "sbx-app",
        *,
        profile: Optional[str] = None,
        provider: Optional[str] = None,
        binary: Optional[str | Path] = None,
        cwd: Optional[str | Path] = None,
        env: Optional[Mapping[str, str]] = None,
        config_dir: Optional[str | Path] = None,
        state_dir: Optional[str | Path] = None,
        timeout: Optional[float] = None,
        on_stderr: Optional[Callable[[str], None]] = None,
        reserve: Optional[int] = None,
        reserve_ttl: Optional[str | int] = None,
        reserve_wait: bool = True,
        reserve_no_image: bool = False,
        pool_size: Optional[int] = None,
        pool_max_size: Optional[int] = None,
        repo: Optional[str] = None,
        branch: Optional[str] = None,
        snapshot: Optional[str] = None,
        wait_setup: bool = False,
        reset_cmd: Optional[str] = None,
        on_release: str = "reuse",
        pool_on_exit: str = "rm",
        replenish: bool = True,
        discard_on_error: bool = False,
        mounts: Optional[Sequence[MountSpec]] = None,
        tags: Optional[Mapping[str, str]] = None,
        packages: Sequence[str] = (),
        setup_cmd: Optional[str | Sequence[str]] = None,
        remote_env: Optional[Mapping[str, str]] = None,
        python: str = "python3",
        serializer: str = "pickle",
        max_concurrency: int = 8,
    ) -> None:
        self.name = name
        self.profile = profile
        self.provider = provider
        self._binary = binary
        self._cwd = cwd
        self._env = dict(env) if env is not None else None
        self._config_dir = config_dir
        self._state_dir = state_dir
        self._timeout = timeout
        self._on_stderr = on_stderr

        self.reserve_count = reserve
        self.reserve_ttl = reserve_ttl
        self.reserve_wait = reserve_wait
        self.reserve_no_image = reserve_no_image

        self.pool_size = pool_size
        self.pool_max_size = pool_max_size
        self.repo = repo
        self.branch = branch
        self.snapshot = snapshot
        self.wait_setup = wait_setup
        self.reset_cmd = reset_cmd
        self.on_release = on_release
        self.pool_on_exit = pool_on_exit
        self.replenish = replenish
        self.discard_on_error = discard_on_error
        self.mounts = normalize_mounts(mounts)
        self.tags = dict(tags) if tags else None
        self.packages = tuple(packages)
        self.setup_cmd = setup_cmd
        self.remote_env = dict(remote_env) if remote_env else None
        self.python = python
        self.serializer = serializer
        self.max_concurrency = max_concurrency

        self._lock = threading.Lock()
        self._functions: list[RemoteFunction[Any]] = []
        self._sync_client: Optional[Sbx] = None
        self._async_client: Optional[AsyncSbx] = None
        self._sync_pool: Optional[SandboxPool] = None
        self._async_pool: Optional[AsyncSandboxPool] = None
        self._sync_reservation: Optional[Reservation] = None
        self._async_reservation: Optional[AsyncReservation] = None
        self._tracked_sync_pools: list[SandboxPool] = []
        self._tracked_async_pools: list[AsyncSandboxPool] = []

        self_ref = weakref.ref(self)

        def _cleanup_at_exit() -> None:
            inst = self_ref()
            if inst is not None:
                try:
                    inst.close()
                except Exception:
                    pass

        self._atexit_cb = _cleanup_at_exit
        atexit.register(self._atexit_cb)

    @property
    def functions(self) -> tuple[RemoteFunction[Any], ...]:
        return tuple(self._functions)

    @property
    def client(self) -> Optional[Sbx]:
        return self._sync_client

    @property
    def async_client(self) -> Optional[AsyncSbx]:
        return self._async_client

    @property
    def reservation(self) -> Optional[Reservation | AsyncReservation]:
        return self._sync_reservation or self._async_reservation

    @property
    def pool(self) -> Optional[SandboxPool | AsyncSandboxPool]:
        return self._sync_pool or self._async_pool

    def _new_sync_client(self) -> Sbx:
        return Sbx(
            profile=self.profile,
            provider=self.provider,
            binary=self._binary,
            cwd=self._cwd,
            env=self._env,
            config_dir=self._config_dir,
            state_dir=self._state_dir,
            timeout=self._timeout,
            on_stderr=self._on_stderr,
        )

    def _new_async_client(self) -> AsyncSbx:
        return AsyncSbx(
            profile=self.profile,
            provider=self.provider,
            binary=self._binary,
            cwd=self._cwd,
            env=self._env,
            config_dir=self._config_dir,
            state_dir=self._state_dir,
            timeout=self._timeout,
            on_stderr=self._on_stderr,
        )

    def _ensure_sync_client(self) -> Sbx:
        with self._lock:
            if self._sync_client is None:
                self._sync_client = self._new_sync_client()
            return self._sync_client

    def _ensure_async_client(self) -> AsyncSbx:
        if self._async_client is None:
            self._async_client = self._new_async_client()
        return self._async_client

    def _track_sync_pool(self, pool: SandboxPool) -> None:
        with self._lock:
            if pool not in self._tracked_sync_pools:
                self._tracked_sync_pools.append(pool)

    def _track_async_pool(self, pool: AsyncSandboxPool) -> None:
        if pool not in self._tracked_async_pools:
            self._tracked_async_pools.append(pool)

    def _start_sync(
        self,
        *,
        reserve: Optional[int],
        reserve_ttl: Optional[str | int],
        reserve_wait: bool,
        reserve_no_image: bool,
        prewarm: bool,
    ) -> None:
        client = self._ensure_sync_client()
        try:
            if reserve is not None and reserve > 0:
                self._sync_reservation = client.reserve(
                    reserve,
                    ttl=reserve_ttl,
                    wait=reserve_wait,
                    no_image=reserve_no_image,
                    profile=self.profile,
                )
            if self.pool_size is not None and self.pool_size > 0:
                p = client.pool(
                    size=self.pool_size,
                    max_size=self.pool_max_size,
                    profile=self.profile,
                    provider=self.provider,
                    repo=self.repo,
                    branch=self.branch,
                    snapshot=self.snapshot,
                    wait_setup=self.wait_setup,
                    on_release=self.on_release,
                    on_exit=self.pool_on_exit,
                    reset_cmd=self.reset_cmd,
                    replenish=self.replenish,
                    max_concurrency=self.max_concurrency,
                    discard_on_error=self.discard_on_error,
                    mounts=self.mounts,
                    tags=self.tags,
                    prefix=self.name,
                )
                p.start()
                self._sync_pool = p
            if prewarm:
                for fn in self._functions:
                    fn.prewarm()
        except BaseException:
            self._stop_sync()
            raise

    def _stop_sync(self) -> None:
        with self._lock:
            fn_pools = list(self._tracked_sync_pools)
            self._tracked_sync_pools.clear()
            app_pool = self._sync_pool
            self._sync_pool = None
            res = self._sync_reservation
            self._sync_reservation = None
            client = self._sync_client
            self._sync_client = None

        for p in fn_pools:
            try:
                p.close()
            except Exception:
                pass
        for fn in self._functions:
            try:
                fn.close()
            except Exception:
                pass
        if app_pool is not None:
            try:
                app_pool.close()
            except Exception:
                pass
        if res is not None:
            try:
                res.release()
            except Exception:
                pass
        if client is not None:
            try:
                client.close()
            except Exception:
                pass

    async def _start_async(
        self,
        *,
        reserve: Optional[int],
        reserve_ttl: Optional[str | int],
        reserve_wait: bool,
        reserve_no_image: bool,
        prewarm: bool,
    ) -> None:
        client = self._ensure_async_client()
        try:
            if reserve is not None and reserve > 0:
                self._async_reservation = await client.reserve(
                    reserve,
                    ttl=reserve_ttl,
                    wait=reserve_wait,
                    no_image=reserve_no_image,
                    profile=self.profile,
                )
            if self.pool_size is not None and self.pool_size > 0:
                p = client.pool(
                    size=self.pool_size,
                    max_size=self.pool_max_size,
                    profile=self.profile,
                    provider=self.provider,
                    repo=self.repo,
                    branch=self.branch,
                    snapshot=self.snapshot,
                    wait_setup=self.wait_setup,
                    on_release=self.on_release,
                    on_exit=self.pool_on_exit,
                    reset_cmd=self.reset_cmd,
                    replenish=self.replenish,
                    max_concurrency=self.max_concurrency,
                    discard_on_error=self.discard_on_error,
                    mounts=self.mounts,
                    tags=self.tags,
                    prefix=self.name,
                )
                await p.start()
                self._async_pool = p
            if prewarm:
                for fn in self._functions:
                    await fn.aprewarm()
        except BaseException:
            await self._stop_async()
            raise

    async def _stop_async(self) -> None:
        fn_pools = list(self._tracked_async_pools)
        self._tracked_async_pools.clear()
        app_pool = self._async_pool
        self._async_pool = None
        res = self._async_reservation
        self._async_reservation = None
        client = self._async_client
        self._async_client = None

        for p in fn_pools:
            try:
                await p.close()
            except Exception:
                pass
        for fn in self._functions:
            try:
                await fn.aclose()
            except Exception:
                pass
        if app_pool is not None:
            try:
                await app_pool.close()
            except Exception:
                pass
        if res is not None:
            try:
                await res.release()
            except Exception:
                pass
        if client is not None:
            try:
                await client.aclose()
            except Exception:
                pass

    def run(
        self,
        *,
        reserve: Optional[int] = None,
        reserve_ttl: Optional[str | int] = None,
        reserve_wait: Optional[bool] = None,
        reserve_no_image: Optional[bool] = None,
        prewarm: bool = True,
    ) -> _AppRunContext:
        """Start reservation/pools cleanly for a flat `with app.run():` or `async with app.run():` block."""
        return _AppRunContext(
            self,
            reserve=reserve,
            reserve_ttl=reserve_ttl,
            reserve_wait=reserve_wait,
            reserve_no_image=reserve_no_image,
            prewarm=prewarm,
        )

    def close(self) -> None:
        self._stop_sync()
        try:
            atexit.unregister(self._atexit_cb)
        except Exception:
            pass

    async def aclose(self) -> None:
        await self._stop_async()
        self._stop_sync()
        try:
            atexit.unregister(self._atexit_cb)
        except Exception:
            pass

    @overload
    def function(self, _fn: Callable[..., T], /) -> RemoteFunction[T]: ...

    @overload
    def function(
        self,
        _fn: None = None,
        /,
        *,
        profile: Optional[str] = None,
        provider: Optional[str] = None,
        repo: Optional[str] = None,
        branch: Optional[str] = None,
        snapshot: Optional[str] = None,
        tags: Optional[Mapping[str, str]] = None,
        wait_setup: Optional[bool] = None,
        on_exit: str = "rm",
        pool: Optional[SandboxPool] = None,
        sandbox: Any = None,
        pool_size: Optional[int] = None,
        pool_max_size: Optional[int] = None,
        reset_cmd: Optional[str] = None,
        on_release: Optional[str] = None,
        pool_on_exit: Optional[str] = None,
        replenish: Optional[bool] = None,
        discard_on_error: Optional[bool] = None,
        pool_name: Optional[str] = None,
        pool_resume: bool = False,
        max_concurrency: Optional[int] = None,
        mounts: Optional[Sequence[MountSpec]] = None,
        packages: Sequence[str] = (),
        setup_cmd: Optional[str | Sequence[str]] = None,
        files: Optional[Mapping[str, bytes | str | Path]] = None,
        cwd: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
        timeout: Optional[float] = None,
        serializer: Optional[str] = None,
        python: Optional[str] = None,
        stream_stdout: bool = False,
        on_stdout: Optional[Callable[[str], None]] = None,
        acquire_timeout: Optional[float] = None,
    ) -> Callable[[Callable[..., T]], RemoteFunction[T]]: ...

    def function(
        self,
        _fn: Optional[Callable[..., T]] = None,
        /,
        *,
        profile: Optional[str] = None,
        provider: Optional[str] = None,
        repo: Optional[str] = None,
        branch: Optional[str] = None,
        snapshot: Optional[str] = None,
        tags: Optional[Mapping[str, str]] = None,
        wait_setup: Optional[bool] = None,
        on_exit: str = "rm",
        pool: Optional[SandboxPool] = None,
        sandbox: Any = None,
        pool_size: Optional[int] = None,
        pool_max_size: Optional[int] = None,
        reset_cmd: Optional[str] = None,
        on_release: Optional[str] = None,
        pool_on_exit: Optional[str] = None,
        replenish: Optional[bool] = None,
        discard_on_error: Optional[bool] = None,
        pool_name: Optional[str] = None,
        pool_resume: bool = False,
        max_concurrency: Optional[int] = None,
        mounts: Optional[Sequence[MountSpec]] = None,
        packages: Sequence[str] = (),
        setup_cmd: Optional[str | Sequence[str]] = None,
        files: Optional[Mapping[str, bytes | str | Path]] = None,
        cwd: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
        timeout: Optional[float] = None,
        serializer: Optional[str] = None,
        python: Optional[str] = None,
        stream_stdout: bool = False,
        on_stdout: Optional[Callable[[str], None]] = None,
        acquire_timeout: Optional[float] = None,
    ) -> Any:
        merged_mounts = (*self.mounts, *normalize_mounts(mounts))
        merged_tags = {**(self.tags or {}), **(tags or {})} or None
        merged_packages = tuple(dict.fromkeys([*self.packages, *packages]))
        merged_setup: Optional[str | Sequence[str]] = setup_cmd if setup_cmd is not None else self.setup_cmd
        merged_env = {**(self.remote_env or {}), **(env or {})} or None

        def _wrap(fn: Callable[..., T]) -> RemoteFunction[T]:
            wrapped = RemoteFunction(
                None,
                fn,
                app=self,
                profile=self.profile if profile is None else profile,
                provider=self.provider if provider is None else provider,
                repo=self.repo if repo is None else repo,
                branch=self.branch if branch is None else branch,
                snapshot=self.snapshot if snapshot is None else snapshot,
                tags=merged_tags,
                wait_setup=self.wait_setup if wait_setup is None else wait_setup,
                on_exit=on_exit,
                pool=pool,
                sandbox=sandbox,
                pool_size=pool_size,
                pool_max_size=pool_max_size,
                reset_cmd=self.reset_cmd if reset_cmd is None else reset_cmd,
                on_release=self.on_release if on_release is None else on_release,
                pool_on_exit=self.pool_on_exit if pool_on_exit is None else pool_on_exit,
                replenish=self.replenish if replenish is None else replenish,
                discard_on_error=self.discard_on_error if discard_on_error is None else discard_on_error,
                pool_name=pool_name,
                pool_resume=pool_resume,
                max_concurrency=self.max_concurrency if max_concurrency is None else max_concurrency,
                mounts=merged_mounts,
                pool_boot_mounts=self.mounts if mounts is None and pool_size is None and self.pool_size else (),
                packages=merged_packages,
                setup_cmd=merged_setup,
                files=files,
                cwd=cwd,
                env=merged_env,
                timeout=timeout,
                serializer=self.serializer if serializer is None else serializer,
                python=self.python if python is None else python,
                stream_stdout=stream_stdout,
                on_stdout=on_stdout,
                acquire_timeout=acquire_timeout,
            )
            self._functions.append(wrapped)
            return wrapped

        if _fn is not None:
            return _wrap(_fn)
        return _wrap


class AsyncApp:
    """Pure-async Modal-style application where `@app.function` returns native `AsyncRemoteFunction`."""

    def __init__(
        self,
        name: str = "sbx-app",
        *,
        profile: Optional[str] = None,
        provider: Optional[str] = None,
        binary: Optional[str | Path] = None,
        cwd: Optional[str | Path] = None,
        env: Optional[Mapping[str, str]] = None,
        config_dir: Optional[str | Path] = None,
        state_dir: Optional[str | Path] = None,
        timeout: Optional[float] = None,
        on_stderr: Optional[Callable[[str], None]] = None,
        reserve: Optional[int] = None,
        reserve_ttl: Optional[str | int] = None,
        reserve_wait: bool = True,
        reserve_no_image: bool = False,
        pool_size: Optional[int] = None,
        pool_max_size: Optional[int] = None,
        repo: Optional[str] = None,
        branch: Optional[str] = None,
        snapshot: Optional[str] = None,
        wait_setup: bool = False,
        reset_cmd: Optional[str] = None,
        on_release: str = "reuse",
        pool_on_exit: str = "rm",
        replenish: bool = True,
        discard_on_error: bool = False,
        mounts: Optional[Sequence[MountSpec]] = None,
        tags: Optional[Mapping[str, str]] = None,
        packages: Sequence[str] = (),
        setup_cmd: Optional[str | Sequence[str]] = None,
        remote_env: Optional[Mapping[str, str]] = None,
        python: str = "python3",
        serializer: str = "pickle",
        max_concurrency: int = 8,
    ) -> None:
        self.name = name
        self.profile = profile
        self.provider = provider
        self._binary = binary
        self._cwd = cwd
        self._env = dict(env) if env is not None else None
        self._config_dir = config_dir
        self._state_dir = state_dir
        self._timeout = timeout
        self._on_stderr = on_stderr

        self.reserve_count = reserve
        self.reserve_ttl = reserve_ttl
        self.reserve_wait = reserve_wait
        self.reserve_no_image = reserve_no_image

        self.pool_size = pool_size
        self.pool_max_size = pool_max_size
        self.repo = repo
        self.branch = branch
        self.snapshot = snapshot
        self.wait_setup = wait_setup
        self.reset_cmd = reset_cmd
        self.on_release = on_release
        self.pool_on_exit = pool_on_exit
        self.replenish = replenish
        self.discard_on_error = discard_on_error
        self.mounts = normalize_mounts(mounts)
        self.tags = dict(tags) if tags else None
        self.packages = tuple(packages)
        self.setup_cmd = setup_cmd
        self.remote_env = dict(remote_env) if remote_env else None
        self.python = python
        self.serializer = serializer
        self.max_concurrency = max_concurrency

        self._functions: list[AsyncRemoteFunction[Any]] = []
        self._client: Optional[AsyncSbx] = None
        self._pool: Optional[AsyncSandboxPool] = None
        self._reservation: Optional[AsyncReservation] = None
        self._tracked_pools: list[AsyncSandboxPool] = []

    @property
    def functions(self) -> tuple[AsyncRemoteFunction[Any], ...]:
        return tuple(self._functions)

    @property
    def client(self) -> Optional[AsyncSbx]:
        return self._client

    @property
    def pool(self) -> Optional[AsyncSandboxPool]:
        return self._pool

    @property
    def reservation(self) -> Optional[AsyncReservation]:
        return self._reservation

    def _new_async_client(self) -> AsyncSbx:
        return AsyncSbx(
            profile=self.profile,
            provider=self.provider,
            binary=self._binary,
            cwd=self._cwd,
            env=self._env,
            config_dir=self._config_dir,
            state_dir=self._state_dir,
            timeout=self._timeout,
            on_stderr=self._on_stderr,
        )

    def _ensure_async_client(self) -> AsyncSbx:
        if self._client is None:
            self._client = self._new_async_client()
        return self._client

    def _track_async_pool(self, pool: AsyncSandboxPool) -> None:
        if pool not in self._tracked_pools:
            self._tracked_pools.append(pool)

    async def _start(
        self,
        *,
        reserve: Optional[int],
        reserve_ttl: Optional[str | int],
        reserve_wait: bool,
        reserve_no_image: bool,
        prewarm: bool,
    ) -> None:
        client = self._ensure_async_client()
        try:
            if reserve is not None and reserve > 0:
                self._reservation = await client.reserve(
                    reserve,
                    ttl=reserve_ttl,
                    wait=reserve_wait,
                    no_image=reserve_no_image,
                    profile=self.profile,
                )
            if self.pool_size is not None and self.pool_size > 0:
                p = client.pool(
                    size=self.pool_size,
                    max_size=self.pool_max_size,
                    profile=self.profile,
                    provider=self.provider,
                    repo=self.repo,
                    branch=self.branch,
                    snapshot=self.snapshot,
                    wait_setup=self.wait_setup,
                    on_release=self.on_release,
                    on_exit=self.pool_on_exit,
                    reset_cmd=self.reset_cmd,
                    replenish=self.replenish,
                    max_concurrency=self.max_concurrency,
                    discard_on_error=self.discard_on_error,
                    mounts=self.mounts,
                    tags=self.tags,
                    prefix=self.name,
                )
                await p.start()
                self._pool = p
            if prewarm:
                for fn in self._functions:
                    await fn.aprewarm()
        except BaseException:
            await self._stop()
            raise

    async def _stop(self) -> None:
        fn_pools = list(self._tracked_pools)
        self._tracked_pools.clear()
        app_pool = self._pool
        self._pool = None
        res = self._reservation
        self._reservation = None
        client = self._client
        self._client = None

        for p in fn_pools:
            try:
                await p.close()
            except Exception:
                pass
        for fn in self._functions:
            try:
                await fn.aclose()
            except Exception:
                pass
        if app_pool is not None:
            try:
                await app_pool.close()
            except Exception:
                pass
        if res is not None:
            try:
                await res.release()
            except Exception:
                pass
        if client is not None:
            try:
                await client.aclose()
            except Exception:
                pass

    def run(
        self,
        *,
        reserve: Optional[int] = None,
        reserve_ttl: Optional[str | int] = None,
        reserve_wait: Optional[bool] = None,
        reserve_no_image: Optional[bool] = None,
        prewarm: bool = True,
    ) -> _AsyncAppRunContext:
        return _AsyncAppRunContext(
            self,
            reserve=reserve,
            reserve_ttl=reserve_ttl,
            reserve_wait=reserve_wait,
            reserve_no_image=reserve_no_image,
            prewarm=prewarm,
        )

    async def aclose(self) -> None:
        await self._stop()

    @overload
    def function(self, _fn: Callable[..., Any], /) -> AsyncRemoteFunction[Any]: ...

    @overload
    def function(
        self,
        _fn: None = None,
        /,
        *,
        profile: Optional[str] = None,
        provider: Optional[str] = None,
        repo: Optional[str] = None,
        branch: Optional[str] = None,
        snapshot: Optional[str] = None,
        tags: Optional[Mapping[str, str]] = None,
        wait_setup: Optional[bool] = None,
        on_exit: str = "rm",
        pool: Optional[AsyncSandboxPool] = None,
        sandbox: Any = None,
        pool_size: Optional[int] = None,
        pool_max_size: Optional[int] = None,
        reset_cmd: Optional[str] = None,
        on_release: Optional[str] = None,
        pool_on_exit: Optional[str] = None,
        replenish: Optional[bool] = None,
        discard_on_error: Optional[bool] = None,
        pool_name: Optional[str] = None,
        pool_resume: bool = False,
        max_concurrency: Optional[int] = None,
        mounts: Optional[Sequence[MountSpec]] = None,
        packages: Sequence[str] = (),
        setup_cmd: Optional[str | Sequence[str]] = None,
        files: Optional[Mapping[str, bytes | str | Path]] = None,
        cwd: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
        timeout: Optional[float] = None,
        serializer: Optional[str] = None,
        python: Optional[str] = None,
        stream_stdout: bool = False,
        on_stdout: Optional[Callable[[str], Any]] = None,
        acquire_timeout: Optional[float] = None,
    ) -> Callable[[Callable[..., Any]], AsyncRemoteFunction[Any]]: ...

    def function(
        self,
        _fn: Optional[Callable[..., Any]] = None,
        /,
        *,
        profile: Optional[str] = None,
        provider: Optional[str] = None,
        repo: Optional[str] = None,
        branch: Optional[str] = None,
        snapshot: Optional[str] = None,
        tags: Optional[Mapping[str, str]] = None,
        wait_setup: Optional[bool] = None,
        on_exit: str = "rm",
        pool: Optional[AsyncSandboxPool] = None,
        sandbox: Any = None,
        pool_size: Optional[int] = None,
        pool_max_size: Optional[int] = None,
        reset_cmd: Optional[str] = None,
        on_release: Optional[str] = None,
        pool_on_exit: Optional[str] = None,
        replenish: Optional[bool] = None,
        discard_on_error: Optional[bool] = None,
        pool_name: Optional[str] = None,
        pool_resume: bool = False,
        max_concurrency: Optional[int] = None,
        mounts: Optional[Sequence[MountSpec]] = None,
        packages: Sequence[str] = (),
        setup_cmd: Optional[str | Sequence[str]] = None,
        files: Optional[Mapping[str, bytes | str | Path]] = None,
        cwd: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
        timeout: Optional[float] = None,
        serializer: Optional[str] = None,
        python: Optional[str] = None,
        stream_stdout: bool = False,
        on_stdout: Optional[Callable[[str], Any]] = None,
        acquire_timeout: Optional[float] = None,
    ) -> Any:
        merged_mounts = (*self.mounts, *normalize_mounts(mounts))
        merged_tags = {**(self.tags or {}), **(tags or {})} or None
        merged_packages = tuple(dict.fromkeys([*self.packages, *packages]))
        merged_setup: Optional[str | Sequence[str]] = setup_cmd if setup_cmd is not None else self.setup_cmd
        merged_env = {**(self.remote_env or {}), **(env or {})} or None

        def _wrap(fn: Callable[..., Any]) -> AsyncRemoteFunction[Any]:
            wrapped = AsyncRemoteFunction(
                None,
                fn,
                app=self,
                profile=self.profile if profile is None else profile,
                provider=self.provider if provider is None else provider,
                repo=self.repo if repo is None else repo,
                branch=self.branch if branch is None else branch,
                snapshot=self.snapshot if snapshot is None else snapshot,
                tags=merged_tags,
                wait_setup=self.wait_setup if wait_setup is None else wait_setup,
                on_exit=on_exit,
                pool=pool,
                sandbox=sandbox,
                pool_size=pool_size,
                pool_max_size=pool_max_size,
                reset_cmd=self.reset_cmd if reset_cmd is None else reset_cmd,
                on_release=self.on_release if on_release is None else on_release,
                pool_on_exit=self.pool_on_exit if pool_on_exit is None else pool_on_exit,
                replenish=self.replenish if replenish is None else replenish,
                discard_on_error=self.discard_on_error if discard_on_error is None else discard_on_error,
                pool_name=pool_name,
                pool_resume=pool_resume,
                max_concurrency=self.max_concurrency if max_concurrency is None else max_concurrency,
                mounts=merged_mounts,
                pool_boot_mounts=self.mounts if mounts is None and pool_size is None and self.pool_size else (),
                packages=merged_packages,
                setup_cmd=merged_setup,
                files=files,
                cwd=cwd,
                env=merged_env,
                timeout=timeout,
                serializer=self.serializer if serializer is None else serializer,
                python=self.python if python is None else python,
                stream_stdout=stream_stdout,
                on_stdout=on_stdout,
                acquire_timeout=acquire_timeout,
            )
            self._functions.append(wrapped)
            return wrapped

        if _fn is not None:
            return _wrap(_fn)
        return _wrap
