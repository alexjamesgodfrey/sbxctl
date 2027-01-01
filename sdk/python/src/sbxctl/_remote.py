"""Remote Python function serialization, execution runner, and Modal-style `@sbx.function` decorators."""

from __future__ import annotations

import ast
import asyncio
import base64
import concurrent.futures
import functools
import importlib
import inspect
import json
import pickle
import secrets
import textwrap
import threading
from pathlib import Path
from typing import (
    TYPE_CHECKING,
    Any,
    Callable,
    Generic,
    Iterable,
    Mapping,
    Optional,
    Protocol,
    Sequence,
    TypeVar,
    overload,
)

from ._mounts import Mount, MountSpec, apply_mounts_async, apply_mounts_sync, normalize_mounts
from .errors import SbxCommandError, SbxRemoteError, SbxSerializationError

if TYPE_CHECKING:
    from .types import ExecResult, PoolStats

T = TypeVar("T")

_PICKLE_PROTOCOL = 4


def _effective_reserve_key(fn_key: Optional[str], client: Any) -> Optional[str]:
    """Resolve reserve_key: explicit function key -> active sbx.run() override -> client default."""
    if fn_key is not None:
        return fn_key
    run_key = getattr(client, "_run_reserve_key", None)
    if isinstance(run_key, str):
        return run_key
    client_key = getattr(client, "reserve_key", None)
    return client_key if isinstance(client_key, str) else None

_REMOTE_RUNNER = r"""
import asyncio, base64, importlib, inspect, json, os, pickle, shutil, subprocess, sys, traceback

_line = sys.stdin.buffer.readline()
if not _line:
    raise RuntimeError("sbx remote runner received empty stdin payload")
_req = json.loads(base64.b64decode(_line.strip()).decode("utf-8"))
_nonce = _req["nonce"]
_ser = _req["serializer"]
_bundle = _req["bundle"]

def _deser(raw_val):
    if _ser == "json":
        return raw_val
    return pickle.loads(base64.b64decode(raw_val))

def _emit(envelope):
    payload = base64.b64encode(json.dumps(envelope).encode("utf-8")).decode("ascii")
    sys.stdout.write(f"\n__SBX_PY_RESULT_{_nonce}__:{payload}\n")
    sys.stdout.flush()

try:
    for _cmd in _req.get("setup_cmds") or []:
        _p = subprocess.run(["bash", "-lc", _cmd], stdout=sys.stderr, stderr=sys.stderr)
        if _p.returncode != 0:
            raise RuntimeError(f"setup command failed with exit code {_p.returncode}: {_cmd}")

    _pkgs = _req.get("packages") or []
    if _pkgs:
        _uv = shutil.which("uv")
        if _uv:
            _cmd = [_uv, "pip", "install", "--system", "--quiet", *_pkgs]
        else:
            _cmd = [sys.executable, "-m", "pip", "install", "--quiet", *_pkgs]
        _p = subprocess.run(_cmd, stdout=sys.stderr, stderr=sys.stderr)
        if _p.returncode != 0:
            raise RuntimeError(f"package installation failed ({' '.join(_cmd)}) with exit code {_p.returncode}")

    _args = _deser(_req["args"])
    _kwargs = _deser(_req["kwargs"])

    if _bundle["kind"] == "import":
        _obj = importlib.import_module(_bundle["module"])
        for _part in _bundle["qualname"].split("."):
            _obj = getattr(_obj, _part)
        _target = _obj
    else:
        _ns = {"__builtins__": __builtins__, "__name__": "__sbx_remote__"}
        for _alias, _modname in _bundle.get("modules", []):
            _ns[_alias] = importlib.import_module(_modname)
        for _alias, _modname, _qual in _bundle.get("imports", []):
            _m = importlib.import_module(_modname)
            for _part in _qual.split("."):
                _m = getattr(_m, _part)
            _ns[_alias] = _m
        for _k, _v in _bundle.get("globals", []):
            _ns[_k] = _deser(_v)
        for _h in _bundle.get("helpers") or []:
            _h_nls = [(_k, _deser(_v)) for _k, _v in _h.get("nonlocals", [])]
            if _h_nls:
                _hp = ", ".join(k for k, _ in _h_nls)
                _hi = "\n".join(("    " + ln if ln else "") for ln in _h["source"].splitlines())
                _hw = f"def __sbx_build_helper__({_hp}):\n{_hi}\n    return {_h['entry']}\n"
                exec(compile(_hw, "<sbx-remote-helper>", "exec"), _ns)
                _ns[_h["bind"]] = _ns["__sbx_build_helper__"](*[v for _, v in _h_nls])
            else:
                exec(compile(_h["source"], "<sbx-remote-helper>", "exec"), _ns)
                if _h["entry"] != _h["bind"]:
                    _ns[_h["bind"]] = _ns[_h["entry"]]
        _nl_pairs = [(_k, _deser(_v)) for _k, _v in _bundle.get("nonlocals", [])]
        if _nl_pairs:
            _param_str = ", ".join(k for k, _ in _nl_pairs)
            _indented = "\n".join(("    " + ln if ln else "") for ln in _bundle["source"].splitlines())
            _wrapped = f"def __sbx_build__({_param_str}):\n{_indented}\n    return {_bundle['entry']}\n"
            exec(compile(_wrapped, "<sbx-remote>", "exec"), _ns)
            _target = _ns["__sbx_build__"](*[v for _, v in _nl_pairs])
        else:
            exec(compile(_bundle["source"], "<sbx-remote>", "exec"), _ns)
            _target = _ns[_bundle["entry"]]

    if inspect.iscoroutinefunction(_target):
        _val = asyncio.run(_target(*_args, **_kwargs))
    else:
        _val = _target(*_args, **_kwargs)
    sys.stdout.flush()
    sys.stderr.flush()
    _serialized = base64.b64encode(pickle.dumps(_val, protocol=4)).decode("ascii") if _ser != "json" else _val
    _emit({"ok": True, "value": _serialized})
except Exception as _exc:
    sys.stdout.flush()
    sys.stderr.flush()
    _tb = traceback.format_exc()
    _emit({
        "ok": False,
        "exc_type": type(_exc).__name__,
        "exc_message": str(_exc),
        "traceback": _tb,
    })
"""


def _unwrap_callable(fn: Any) -> Callable[..., Any]:
    """Unwrap RemoteFunction/AsyncRemoteFunction wrappers if a remote fn references another."""
    seen: set[int] = set()
    cur = fn
    while id(cur) not in seen:
        seen.add(id(cur))
        raw = getattr(cur, "fn", None)
        if callable(raw) and hasattr(cur, "remote"):
            cur = raw
            continue
        break
    return cur


def _strip_decorators_and_parse(fn: Callable[..., Any]) -> tuple[str, str]:
    """Extract clean Python source for `fn` without decorators, returning `(source, entry_name)`."""
    try:
        raw_src = inspect.getsource(fn)
    except (OSError, TypeError) as exc:
        raise SbxSerializationError(f"cannot inspect source of {fn!r}: {exc}") from exc

    dedented = textwrap.dedent(raw_src)
    try:
        tree = ast.parse(dedented)
    except SyntaxError as exc:
        # Handle inline lambda passed cleanly on a line if possible.
        raise SbxSerializationError(f"cannot parse source of {fn!r}: {exc}") from exc

    if len(tree.body) == 1 and isinstance(tree.body[0], (ast.FunctionDef, ast.AsyncFunctionDef)):
        node = tree.body[0]
        node.decorator_list = []
        ast.fix_missing_locations(tree)
        return ast.unparse(tree), node.name

    # If the source contained a lambda call expression like `f = sbx.function(lambda x: x + 1)`
    if fn.__name__ == "<lambda>":
        lambdas = [n for n in ast.walk(tree) if isinstance(n, ast.Lambda)]
        if len(lambdas) == 1:
            lam_src = ast.unparse(lambdas[0])
            return f"__sbx_lambda__ = {lam_src}", "__sbx_lambda__"

    raise SbxSerializationError(
        f"unable to extract standalone function AST for {fn!r}; define it with `def` or `async def`"
    )


def _ser_value(val: Any, serializer: str, label: str) -> Any:
    if serializer == "json":
        try:
            json.dumps(val)
        except TypeError as exc:
            raise SbxSerializationError(f"{label} is not JSON-serializable: {exc}") from exc
        return val
    if serializer == "pickle":
        try:
            raw = pickle.dumps(val, protocol=_PICKLE_PROTOCOL)
        except Exception as exc:
            raise SbxSerializationError(f"{label} is not picklable: {exc}") from exc
        return base64.b64encode(raw).decode("ascii")
    raise SbxSerializationError(f"unknown serializer {serializer!r}: expected 'pickle' or 'json'")


def _deser_result(raw: Any, serializer: str) -> Any:
    if serializer == "json":
        return raw
    return pickle.loads(base64.b64decode(raw))


def _same_origin(a: Callable[..., Any], b: Callable[..., Any]) -> bool:
    if getattr(a, "__module__", None) == getattr(b, "__module__", None):
        return True
    try:
        return inspect.getsourcefile(a) == inspect.getsourcefile(b)
    except Exception:
        return False


def serialize_callable(fn: Callable[..., Any], *, serializer: str = "pickle") -> dict[str, Any]:
    """Package `fn` plus its referenced imports, globals, helpers, and closure nonlocals."""
    fn = _unwrap_callable(fn)
    if not callable(fn):
        raise SbxSerializationError(f"expected a callable, got {fn!r}")

    try:
        source, entry = _strip_decorators_and_parse(fn)
    except SbxSerializationError:
        mod = getattr(fn, "__module__", None)
        qual = getattr(fn, "__qualname__", None)
        if mod and mod != "__main__" and qual and "<locals>" not in qual:
            return {"kind": "import", "module": mod, "qualname": qual}
        raise

    modules: dict[str, str] = {}
    imports: dict[str, tuple[str, str]] = {}
    data_globals: dict[str, Any] = {}
    helpers: list[dict[str, Any]] = []
    visited_helpers: set[int] = {id(fn)}

    def _get_closure_vars(func: Callable[..., Any]):
        try:
            return inspect.getclosurevars(func)
        except (TypeError, ValueError):
            return None

    def _visit_func(func: Callable[..., Any]) -> list[tuple[str, Any]]:
        """Collect imports/globals/helpers used by `func`; return serialized non-function nonlocals of `func`."""
        cv = _get_closure_vars(func)
        if cv is None:
            return []

        func_nonlocals: list[tuple[str, Any]] = []

        def _handle_symbol(name: str, val: Any, *, is_nonlocal: bool) -> None:
            unwrapped = _unwrap_callable(val)
            if inspect.ismodule(unwrapped):
                modules[name] = unwrapped.__name__
                return
            if inspect.isfunction(unwrapped):
                if id(unwrapped) in visited_helpers:
                    return
                if (not is_nonlocal) and not (_same_origin(fn, unwrapped) or getattr(unwrapped, "__module__", None) == "__main__"):
                    mod = getattr(unwrapped, "__module__", None)
                    qual = getattr(unwrapped, "__qualname__", None)
                    if mod and mod != "__main__" and qual and "<locals>" not in qual:
                        imports[name] = (mod, qual)
                        return
                visited_helpers.add(id(unwrapped))
                h_nls = _visit_func(unwrapped)
                h_src, h_entry = _strip_decorators_and_parse(unwrapped)
                helpers.append(
                    {
                        "bind": name,
                        "entry": h_entry,
                        "source": h_src,
                        "nonlocals": h_nls,
                    }
                )
                return
            if callable(unwrapped) and getattr(unwrapped, "__module__", None) and getattr(unwrapped, "__qualname__", None):
                mod = unwrapped.__module__
                qual = unwrapped.__qualname__
                if mod != "builtins" and mod != "__main__" and "<locals>" not in qual and not _same_origin(fn, unwrapped):
                    imports[name] = (mod, qual)
                    return
            if is_nonlocal:
                func_nonlocals.append((name, _ser_value(val, serializer, f"closure variable {name!r}")))
            elif name not in data_globals:
                data_globals[name] = _ser_value(val, serializer, f"global {name!r}")

        for g_name, g_val in cv.globals.items():
            if g_name in modules or g_name in imports or g_name in data_globals:
                continue
            _handle_symbol(g_name, g_val, is_nonlocal=False)

        for nl_name, nl_val in cv.nonlocals.items():
            _handle_symbol(nl_name, nl_val, is_nonlocal=True)

        return func_nonlocals

    nonlocals = _visit_func(fn)

    return {
        "kind": "source",
        "source": source,
        "entry": entry,
        "modules": sorted(modules.items()),
        "imports": [(k, mod, qual) for k, (mod, qual) in sorted(imports.items())],
        "globals": list(data_globals.items()),
        "helpers": helpers,
        "nonlocals": nonlocals,
    }


def build_remote_invocation(
    fn: Callable[..., Any],
    args: tuple[Any, ...],
    kwargs: Mapping[str, Any],
    *,
    serializer: str = "pickle",
    packages: Sequence[str] = (),
    setup_cmd: Optional[str | Sequence[str]] = None,
    env: Optional[Mapping[str, str]] = None,
    python: str = "python3",
) -> tuple[str, str, str]:
    """Return `(shell_command, stdin_payload, nonce)` for running `fn` inside a sandbox."""
    if serializer not in ("pickle", "json"):
        raise SbxSerializationError(f"unsupported serializer {serializer!r}; expected 'pickle' or 'json'")
    nonce = secrets.token_hex(12)
    bundle = serialize_callable(fn, serializer=serializer)
    payload_obj = {
        "nonce": nonce,
        "serializer": serializer,
        "bundle": bundle,
        "args": _ser_value(args, serializer, "positional arguments"),
        "kwargs": _ser_value(dict(kwargs), serializer, "keyword arguments"),
        "packages": list(packages),
        "setup_cmds": ([setup_cmd] if isinstance(setup_cmd, str) else list(setup_cmd)) if setup_cmd else [],
    }
    encoded_stdin = base64.b64encode(json.dumps(payload_obj, separators=(",", ":")).encode("utf-8")).decode("ascii") + "\n"

    env_prefix = ""
    if env:
        assignments = " ".join(f"{k}={_sh_quote(str(v))}" for k, v in env.items())
        env_prefix = f"env {assignments} "
    cmd = f"{env_prefix}{_sh_quote(python)} -u -c {_sh_quote(_REMOTE_RUNNER)}"
    return cmd, encoded_stdin, nonce


def _sh_quote(value: str) -> str:
    return "'" + value.replace("'", "'\"'\"'") + "'"


def parse_remote_output(
    result: ExecResult,
    *,
    nonce: str,
    serializer: str,
    sandbox_name: str,
    command: str,
) -> Any:
    """Extract framed return value or raise `SbxRemoteError` / `SbxCommandError`."""
    marker = f"__SBX_PY_RESULT_{nonce}__:"
    clean_lines: list[str] = []
    framed_b64: Optional[str] = None
    for line in result.stdout.splitlines(keepends=True):
        if line.startswith(marker):
            framed_b64 = line[len(marker) :].strip()
        else:
            clean_lines.append(line)
    clean_stdout = "".join(clean_lines)

    if framed_b64 is not None:
        envelope = json.loads(base64.b64decode(framed_b64).decode("utf-8"))
        if envelope.get("ok"):
            return _deser_result(envelope["value"], serializer)
        raise SbxRemoteError(
            str(envelope.get("exc_type", "Exception")),
            str(envelope.get("exc_message", "")),
            remote_traceback=str(envelope.get("traceback", "")),
            sandbox=sandbox_name,
            stdout=clean_stdout,
            stderr=result.stderr,
        )

    if result.code != 0:
        raise SbxCommandError(
            f"remote Python execution failed in {sandbox_name} (exit {result.code}): {(result.stderr or clean_stdout).strip()}",
            code=result.code,
            stdout=clean_stdout,
            stderr=result.stderr,
            command=command,
            sandbox=sandbox_name,
            result=result,
        )
    raise SbxCommandError(
        f"remote Python execution in {sandbox_name} produced no result marker",
        code=result.code,
        stdout=clean_stdout,
        stderr=result.stderr,
        command=command,
        sandbox=sandbox_name,
        result=result,
    )


def make_stdout_filter(nonce: str, on_stdout: Callable[[str], None]) -> Any:
    """Wrap an `on_stdout` callback so internal result marker lines are never exposed."""
    marker = f"__SBX_PY_RESULT_{nonce}__:"
    buf = ""

    def _handle(chunk: str) -> None:
        nonlocal buf
        buf += chunk
        while "\n" in buf:
            idx = buf.index("\n")
            line = buf[: idx + 1]
            buf = buf[idx + 1 :]
            if not line.startswith(marker):
                on_stdout(line)
        if buf and not marker.startswith(buf) and not buf.startswith(marker):
            on_stdout(buf)
            buf = ""

    def _flush() -> None:
        nonlocal buf
        if buf and not buf.startswith(marker):
            on_stdout(buf)
        buf = ""

    _handle.flush = _flush  # type: ignore[attr-defined]
    return _handle


class _SyncTarget(Protocol):
    name: str

    def write_bytes(
        self,
        path: str,
        data: bytes,
        *,
        mode: Optional[str] = None,
        mkdir: bool = True,
        timeout: Optional[float] = None,
    ) -> int: ...

    def run_python(
        self,
        fn: Callable[..., Any],
        *args: Any,
        serializer: str = "pickle",
        packages: Sequence[str] = (),
        setup_cmd: Optional[str | Sequence[str]] = None,
        cwd: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
        timeout: Optional[float] = None,
        python: str = "python3",
        on_stdout: Optional[Callable[[str], None]] = None,
        **kwargs: Any,
    ) -> Any: ...


class FunctionCall(Generic[T]):
    """Background handle returned by `RemoteFunction.spawn(...)`."""

    def __init__(self, future: concurrent.futures.Future[T]) -> None:
        self._future = future

    def done(self) -> bool:
        return self._future.done()

    def result(self, timeout: Optional[float] = None) -> T:
        return self._future.result(timeout=timeout)

    def exception(self, timeout: Optional[float] = None) -> Optional[BaseException]:
        return self._future.exception(timeout=timeout)


class AsyncFunctionCall(Generic[T]):
    """Awaitable handle returned by `AsyncRemoteFunction.spawn(...)`."""

    def __init__(self, task: asyncio.Task[T]) -> None:
        self._task = task

    def done(self) -> bool:
        return self._task.done()

    def cancel(self) -> bool:
        return self._task.cancel()

    async def result(self, timeout: Optional[float] = None) -> T:
        if timeout is not None:
            return await asyncio.wait_for(asyncio.shield(self._task), timeout=timeout)
        return await self._task

    def __await__(self):
        return self._task.__await__()


class _DualMethod:
    """Wrapper providing `method(...)` synchronously and `await method.aio(...)` asynchronously."""

    def __init__(self, sync_fn: Callable[..., Any], async_fn: Callable[..., Any]) -> None:
        self._sync_fn = sync_fn
        self._async_fn = async_fn
        functools.update_wrapper(self, sync_fn)

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        return self._sync_fn(*args, **kwargs)

    @property
    def aio(self) -> Callable[..., Any]:
        return self._async_fn


class RemoteFunction(Generic[T]):
    """Modal-style remote function wrapper bound to a `Sandbox` client."""

    def __init__(
        self,
        client: Any,
        fn: Callable[..., T],
        *,
        profile: Optional[str] = None,
        provider: Optional[str] = None,
        repo: Optional[str] = None,
        branch: Optional[str] = None,
        clone: Optional[str] = None,
        snapshot: Optional[str] = None,
        image: Optional[Any] = None,
        reserve_key: Optional[str] = None,
        cpu: Optional[float | int | str] = None,
        memory: Optional[int | str] = None,
        gpu: Optional[str] = None,
        sandbox_timeout: Optional[str | int | float] = None,
        idle_timeout: Optional[str | int | float] = None,
        workdir: Optional[str] = None,
        block_network: Optional[bool] = None,
        egress_allow: Optional[Sequence[str]] = None,
        ephemeral: Optional[bool] = None,
        no_snapshot: Optional[bool] = None,
        ttl: Optional[str | int] = None,
        tags: Optional[Mapping[str, str]] = None,
        wait_setup: bool = False,
        on_exit: str = "rm",
        pool: Any = None,
        instance: Any = None,
        pool_size: Optional[int] = None,
        pool_max_size: Optional[int] = None,
        reset_cmd: Optional[str] = None,
        on_release: str = "reuse",
        pool_on_exit: str = "rm",
        replenish: bool = True,
        discard_on_error: bool = False,
        pool_name: Optional[str] = None,
        pool_resume: bool = False,
        max_concurrency: int = 8,
        mounts: Optional[Sequence[MountSpec]] = None,
        pool_boot_mounts: Optional[Sequence[Mount]] = None,
        packages: Sequence[str] = (),
        setup_cmd: Optional[str | Sequence[str]] = None,
        files: Optional[Mapping[str, bytes | str | Path]] = None,
        cwd: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
        timeout: Optional[float] = None,
        serializer: str = "pickle",
        python: str = "python3",
        stream_stdout: bool = False,
        on_stdout: Optional[Callable[[str], None]] = None,
        acquire_timeout: Optional[float] = None,
    ) -> None:
        self._client = client
        self.fn = fn
        self.__wrapped__ = fn
        self.__name__ = getattr(fn, "__name__", "remote_fn")
        self.__doc__ = getattr(fn, "__doc__", None)
        self.profile = profile
        self.provider = provider
        self.repo = repo
        self.branch = branch
        self.clone = clone
        self.snapshot = snapshot
        self.image = image
        self.reserve_key = reserve_key
        self.cpu = cpu
        self.memory = memory
        self.gpu = gpu
        self.sandbox_timeout = sandbox_timeout
        self.idle_timeout = idle_timeout
        self.workdir = workdir
        self.block_network = block_network
        self.egress_allow = tuple(egress_allow) if egress_allow is not None else None
        self.ephemeral = ephemeral
        self.no_snapshot = no_snapshot
        self.ttl = ttl
        self.tags = dict(tags) if tags else None
        self.wait_setup = wait_setup
        self.on_exit = on_exit
        self.pool = pool
        self.instance = instance
        self.pool_size = pool_size
        self.pool_max_size = pool_max_size
        self.reset_cmd = reset_cmd
        self.on_release = on_release
        self.pool_on_exit = pool_on_exit
        self.replenish = replenish
        self.discard_on_error = discard_on_error
        self.pool_name = pool_name
        self.pool_resume = pool_resume
        self.max_concurrency = max_concurrency
        self.mounts = normalize_mounts(mounts)
        self._pool_boot_mounts = tuple(pool_boot_mounts) if pool_boot_mounts else ()
        self.packages = tuple(packages)
        self.setup_cmd = setup_cmd
        self.files = dict(files) if files else None
        self.cwd = cwd
        self.env = dict(env) if env else None
        self.timeout = timeout
        self.serializer = serializer
        self.python = python
        self.stream_stdout = stream_stdout
        self.on_stdout = on_stdout
        self.acquire_timeout = acquire_timeout

        self._pool_lock = threading.Lock()
        self._own_sync_pool: Any = None
        self._own_async_pool: Any = None
        self._async_pool_lock: Optional[asyncio.Lock] = None

    def with_options(self, **overrides: Any) -> RemoteFunction[T]:
        """Return a new `RemoteFunction` copy with updated execution/sandbox/pool settings."""
        opts: dict[str, Any] = {
            "profile": self.profile,
            "provider": self.provider,
            "repo": self.repo,
            "branch": self.branch,
            "clone": self.clone,
            "snapshot": self.snapshot,
            "image": self.image,
            "reserve_key": self.reserve_key,
            "cpu": self.cpu,
            "memory": self.memory,
            "gpu": self.gpu,
            "sandbox_timeout": self.sandbox_timeout,
            "idle_timeout": self.idle_timeout,
            "workdir": self.workdir,
            "block_network": self.block_network,
            "egress_allow": self.egress_allow,
            "ephemeral": self.ephemeral,
            "no_snapshot": self.no_snapshot,
            "ttl": self.ttl,
            "tags": self.tags,
            "wait_setup": self.wait_setup,
            "on_exit": self.on_exit,
            "pool": self.pool,
            "instance": self.instance,
            "pool_size": self.pool_size,
            "pool_max_size": self.pool_max_size,
            "reset_cmd": self.reset_cmd,
            "on_release": self.on_release,
            "pool_on_exit": self.pool_on_exit,
            "replenish": self.replenish,
            "discard_on_error": self.discard_on_error,
            "pool_name": self.pool_name,
            "pool_resume": self.pool_resume,
            "max_concurrency": self.max_concurrency,
            "mounts": self.mounts,
            "pool_boot_mounts": self._pool_boot_mounts,
            "packages": self.packages,
            "setup_cmd": self.setup_cmd,
            "files": self.files,
            "cwd": self.cwd,
            "env": self.env,
            "timeout": self.timeout,
            "serializer": self.serializer,
            "python": self.python,
            "stream_stdout": self.stream_stdout,
            "on_stdout": self.on_stdout,
            "acquire_timeout": self.acquire_timeout,
        }
        opts.update(overrides)
        if "mounts" in overrides:
            opts["pool_boot_mounts"] = ()
        return RemoteFunction(self._client, self.fn, **opts)

    def _effective_on_stdout(self) -> Optional[Callable[[str], None]]:
        if self.on_stdout is not None:
            return self.on_stdout
        if self.stream_stdout:
            return lambda chunk: print(chunk, end="", flush=True)
        return None

    def _sync_client(self) -> Any:
        if self._client is not None:
            return self._client
        raise RuntimeError(f"RemoteFunction {self.__name__!r} has no Sandbox client bound")

    def _register_sync_pool(self, pool: Any) -> None:
        if self._client is not None and hasattr(self._client, "_track_owned_pool"):
            self._client._track_owned_pool(pool)

    def _register_async_pool(self, pool: Any) -> None:
        if self._client is not None and hasattr(self._client, "_track_async_pool"):
            self._client._track_async_pool(pool)
        elif hasattr(self._client, "_track_owned_pool"):
            self._client._track_owned_pool(pool)

    def _ensure_own_sync_pool(self) -> Any:
        assert self.pool_size is not None and self.pool_size > 0
        with self._pool_lock:
            if self._own_sync_pool is not None and not self._own_sync_pool.stats().closed:
                return self._own_sync_pool
            client = self._sync_client()
            eff_key = _effective_reserve_key(self.reserve_key, client)
            pool = client.pool(
                size=self.pool_size,
                max_size=self.pool_max_size,
                profile=self.profile,
                provider=self.provider,
                repo=self.repo,
                branch=self.branch,
                snapshot=self.snapshot,
                **({"clone": self.clone} if self.clone is not None else {}),
                **({"image": self.image} if self.image is not None else {}),
                **({"reserve_key": eff_key} if eff_key is not None else {}),
                **({"cpu": self.cpu} if self.cpu is not None else {}),
                **({"memory": self.memory} if self.memory is not None else {}),
                **({"gpu": self.gpu} if self.gpu is not None else {}),
                **({"timeout": self.sandbox_timeout} if self.sandbox_timeout is not None else {}),
                **({"idle_timeout": self.idle_timeout} if self.idle_timeout is not None else {}),
                **({"workdir": self.workdir} if self.workdir is not None else {}),
                **({"block_network": self.block_network} if self.block_network is not None else {}),
                **({"egress_allow": self.egress_allow} if self.egress_allow is not None else {}),
                **({"ephemeral": self.ephemeral} if self.ephemeral is not None else {}),
                **({"no_snapshot": self.no_snapshot} if self.no_snapshot is not None else {}),
                **({"ttl": self.ttl} if self.ttl is not None else {}),
                wait_setup=self.wait_setup,
                on_release=self.on_release,
                on_exit=self.pool_on_exit,
                reset_cmd=self.reset_cmd,
                replenish=self.replenish,
                max_concurrency=self.max_concurrency,
                discard_on_error=self.discard_on_error,
                mounts=self.mounts,
                tags=self.tags,
                name=self.pool_name,
                resume=self.pool_resume,
                prefix=self.__name__,
            )
            pool.start()
            self._own_sync_pool = pool
            self._register_sync_pool(pool)
            return pool

    def prewarm(self) -> Optional[PoolStats]:
        """Synchronously boot this function's implicit pool if `pool_size` is configured."""
        if self.pool is not None or self.pool_size is None or self.pool_size <= 0:
            return None
        return self._ensure_own_sync_pool().stats()

    async def aprewarm(self) -> Optional[PoolStats]:
        """Asynchronously boot this function's implicit pool if `pool_size` is configured."""
        if self.pool is not None or self.pool_size is None or self.pool_size <= 0:
            return None
        pool = await self._ensure_own_async_pool()
        return pool.stats()

    def pool_stats(self) -> Optional[PoolStats]:
        if self.pool is not None:
            return self.pool.stats()
        if self._own_sync_pool is not None:
            return self._own_sync_pool.stats()
        if self._own_async_pool is not None:
            return self._own_async_pool.stats()
        return None

    def close(self) -> None:
        with self._pool_lock:
            p = self._own_sync_pool
            self._own_sync_pool = None
        if p is not None:
            p.close()

    async def aclose(self) -> None:
        p = self._own_async_pool
        self._own_async_pool = None
        if p is not None:
            await p.aclose() if hasattr(p, "aclose") else await p.close()

    def _run_in_sandbox(
        self,
        box: _SyncTarget,
        args: tuple[Any, ...],
        kwargs: Mapping[str, Any],
        *,
        timeout: Optional[float],
        extra_mounts: Sequence[Mount],
    ) -> T:
        if extra_mounts or self.files:
            apply_mounts_sync(box, extra_mounts, self.files, timeout=self.timeout)  # type: ignore[arg-type]
        return box.run_python(
            self.fn,
            *args,
            serializer=self.serializer,
            packages=self.packages,
            setup_cmd=self.setup_cmd,
            cwd=self.cwd,
            env=self.env,
            timeout=self.timeout if timeout is None else timeout,
            python=self.python,
            on_stdout=self._effective_on_stdout(),
            **kwargs,
        )

    def _extra_mounts_for_pool(self, pool_mounts: Sequence[Mount]) -> tuple[Mount, ...]:
        booted = set(pool_mounts) | set(self._pool_boot_mounts)
        return tuple(m for m in self.mounts if m not in booted)

    def _remote_sync(self, *args: Any, **kwargs: Any) -> T:
        if self.pool is not None:
            extra = self._extra_mounts_for_pool(getattr(self.pool, "mounts", ()))
            with self.pool.acquire(timeout=self.acquire_timeout, discard_on_error=self.discard_on_error) as box:
                return self._run_in_sandbox(box, args, kwargs, timeout=None, extra_mounts=extra)

        if self.pool_size is not None and self.pool_size > 0:
            pool = self._ensure_own_sync_pool()
            with pool.acquire(timeout=self.acquire_timeout, discard_on_error=self.discard_on_error) as box:
                return self._run_in_sandbox(box, args, kwargs, timeout=None, extra_mounts=())

        client = self._sync_client()

        if self.instance is not None:
            box = client.instance(self.instance) if isinstance(self.instance, str) else self.instance
            if box.status != "awake":
                box.up(wait_setup=self.wait_setup)
            return self._run_in_sandbox(box, args, kwargs, timeout=None, extra_mounts=self.mounts)

        shared_pool = getattr(client, "_shared_pool", None)
        if shared_pool is not None:
            extra = self._extra_mounts_for_pool(getattr(shared_pool, "mounts", ()))
            with shared_pool.acquire(timeout=self.acquire_timeout, discard_on_error=self.discard_on_error) as box:
                return self._run_in_sandbox(box, args, kwargs, timeout=None, extra_mounts=extra)

        eff_key = _effective_reserve_key(self.reserve_key, client)
        with client.ephemeral(
            profile=self.profile,
            provider=self.provider,
            repo=self.repo,
            branch=self.branch,
            snapshot=self.snapshot,
            tags=self.tags,
            wait_setup=self.wait_setup,
            mounts=self.mounts,
            on_exit=self.on_exit,
            **({"clone": self.clone} if self.clone is not None else {}),
            **({"image": self.image} if self.image is not None else {}),
            **({"reserve_key": eff_key} if eff_key is not None else {}),
            **({"cpu": self.cpu} if self.cpu is not None else {}),
            **({"memory": self.memory} if self.memory is not None else {}),
            **({"gpu": self.gpu} if self.gpu is not None else {}),
            **({"timeout": self.sandbox_timeout} if self.sandbox_timeout is not None else {}),
            **({"idle_timeout": self.idle_timeout} if self.idle_timeout is not None else {}),
            **({"workdir": self.workdir} if self.workdir is not None else {}),
            **({"block_network": self.block_network} if self.block_network is not None else {}),
            **({"egress_allow": self.egress_allow} if self.egress_allow is not None else {}),
            **({"ephemeral": self.ephemeral} if self.ephemeral is not None else {}),
            **({"no_snapshot": self.no_snapshot} if self.no_snapshot is not None else {}),
            **({"ttl": self.ttl} if self.ttl is not None else {}),
        ) as box:
            return self._run_in_sandbox(box, args, kwargs, timeout=None, extra_mounts=())

    async def _ensure_own_async_pool(self) -> Any:
        assert self.pool_size is not None and self.pool_size > 0
        if self._async_pool_lock is None:
            self._async_pool_lock = asyncio.Lock()
        async with self._async_pool_lock:
            if self._own_async_pool is not None and not self._own_async_pool.stats().closed:
                return self._own_async_pool
            client = self._sync_client()
            aclient = client._ensure_async_delegate()
            eff_key = _effective_reserve_key(self.reserve_key, client)
            pool = aclient.pool(
                size=self.pool_size,
                max_size=self.pool_max_size,
                profile=self.profile,
                provider=self.provider,
                repo=self.repo,
                branch=self.branch,
                snapshot=self.snapshot,
                **({"clone": self.clone} if self.clone is not None else {}),
                **({"image": self.image} if self.image is not None else {}),
                **({"reserve_key": eff_key} if eff_key is not None else {}),
                **({"cpu": self.cpu} if self.cpu is not None else {}),
                **({"memory": self.memory} if self.memory is not None else {}),
                **({"gpu": self.gpu} if self.gpu is not None else {}),
                **({"timeout": self.sandbox_timeout} if self.sandbox_timeout is not None else {}),
                **({"idle_timeout": self.idle_timeout} if self.idle_timeout is not None else {}),
                **({"workdir": self.workdir} if self.workdir is not None else {}),
                **({"block_network": self.block_network} if self.block_network is not None else {}),
                **({"egress_allow": self.egress_allow} if self.egress_allow is not None else {}),
                **({"ephemeral": self.ephemeral} if self.ephemeral is not None else {}),
                **({"no_snapshot": self.no_snapshot} if self.no_snapshot is not None else {}),
                **({"ttl": self.ttl} if self.ttl is not None else {}),
                wait_setup=self.wait_setup,
                on_release=self.on_release,
                on_exit=self.pool_on_exit,
                reset_cmd=self.reset_cmd,
                replenish=self.replenish,
                max_concurrency=self.max_concurrency,
                discard_on_error=self.discard_on_error,
                mounts=self.mounts,
                tags=self.tags,
                name=self.pool_name,
                resume=self.pool_resume,
                prefix=self.__name__,
            )
            await pool.start()
            self._own_async_pool = pool
            self._register_async_pool(pool)
            return pool

    async def _run_in_async_sandbox(
        self,
        box: Any,
        args: tuple[Any, ...],
        kwargs: Mapping[str, Any],
        *,
        extra_mounts: Sequence[Mount],
    ) -> T:
        if extra_mounts or self.files:
            await apply_mounts_async(box, extra_mounts, self.files, timeout=self.timeout)
        return await box.run_python(
            self.fn,
            *args,
            serializer=self.serializer,
            packages=self.packages,
            setup_cmd=self.setup_cmd,
            cwd=self.cwd,
            env=self.env,
            timeout=self.timeout,
            python=self.python,
            on_stdout=self._effective_on_stdout(),
            **kwargs,
        )

    async def _remote_aio(self, *args: Any, **kwargs: Any) -> T:
        # When bound to a lazy `Sandbox` running asynchronously (no sync transport/pool active), use its AsyncSandbox delegate natively.
        client = self._sync_client()
        if (
            self.pool is None
            and self.instance is None
            and hasattr(client, "_ensure_async_delegate")
            and (
                getattr(client, "_async_delegate", None) is not None
                or (
                    getattr(client, "_transport", None) is None
                    and getattr(client, "_shared_pool", None) is None
                    and self._own_sync_pool is None
                )
            )
        ):
            aclient = client._ensure_async_delegate()
            if self.pool_size is not None and self.pool_size > 0:
                apool = await self._ensure_own_async_pool()
                async with apool.acquire(timeout=self.acquire_timeout, discard_on_error=self.discard_on_error) as box:
                    return await self._run_in_async_sandbox(box, args, kwargs, extra_mounts=())
            shared_apool = getattr(aclient, "_shared_pool", None)
            if shared_apool is not None:
                extra = self._extra_mounts_for_pool(getattr(shared_apool, "mounts", ()))
                async with shared_apool.acquire(timeout=self.acquire_timeout, discard_on_error=self.discard_on_error) as box:
                    return await self._run_in_async_sandbox(box, args, kwargs, extra_mounts=extra)
            eff_key = _effective_reserve_key(self.reserve_key, client)
            async with aclient.ephemeral(
                profile=self.profile,
                provider=self.provider,
                repo=self.repo,
                branch=self.branch,
                snapshot=self.snapshot,
                tags=self.tags,
                wait_setup=self.wait_setup,
                mounts=self.mounts,
                on_exit=self.on_exit,
                **({"clone": self.clone} if self.clone is not None else {}),
                **({"image": self.image} if self.image is not None else {}),
                **({"reserve_key": eff_key} if eff_key is not None else {}),
                **({"cpu": self.cpu} if self.cpu is not None else {}),
                **({"memory": self.memory} if self.memory is not None else {}),
                **({"gpu": self.gpu} if self.gpu is not None else {}),
                **({"timeout": self.sandbox_timeout} if self.sandbox_timeout is not None else {}),
                **({"idle_timeout": self.idle_timeout} if self.idle_timeout is not None else {}),
                **({"workdir": self.workdir} if self.workdir is not None else {}),
                **({"block_network": self.block_network} if self.block_network is not None else {}),
                **({"egress_allow": self.egress_allow} if self.egress_allow is not None else {}),
                **({"ephemeral": self.ephemeral} if self.ephemeral is not None else {}),
                **({"no_snapshot": self.no_snapshot} if self.no_snapshot is not None else {}),
                **({"ttl": self.ttl} if self.ttl is not None else {}),
            ) as box:
                return await self._run_in_async_sandbox(box, args, kwargs, extra_mounts=())

        return await asyncio.to_thread(self._remote_sync, *args, **kwargs)

    @property
    def remote(self) -> _DualMethod:
        return _DualMethod(self._remote_sync, self._remote_aio)

    def __call__(self, *args: Any, **kwargs: Any) -> T:
        raise TypeError(
            f"RemoteFunction {self.__name__!r} cannot be called directly; "
            f"use {self.__name__}.remote(...) to run in a sandbox or {self.__name__}.local(...) to run locally"
        )

    def local(self, *args: Any, **kwargs: Any) -> T:
        res = self.fn(*args, **kwargs)
        if inspect.iscoroutine(res):
            return asyncio.run(res)
        return res

    def _spawn_sync(self, *args: Any, **kwargs: Any) -> FunctionCall[T]:
        executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        fut = executor.submit(self._remote_sync, *args, **kwargs)
        fut.add_done_callback(lambda _f: executor.shutdown(wait=False))
        return FunctionCall(fut)

    async def _spawn_aio(self, *args: Any, **kwargs: Any) -> AsyncFunctionCall[T]:
        return AsyncFunctionCall(asyncio.create_task(self._remote_aio(*args, **kwargs)))

    @property
    def spawn(self) -> _DualMethod:
        return _DualMethod(self._spawn_sync, self._spawn_aio)

    def _map_sync(
        self,
        *iterables: Iterable[Any],
        max_concurrency: int = 8,
        return_exceptions: bool = False,
    ) -> list[Any]:
        if not iterables:
            return []
        call_args = list(zip(*iterables))
        return self._starmap_sync(call_args, max_concurrency=max_concurrency, return_exceptions=return_exceptions)

    async def _map_aio(
        self,
        *iterables: Iterable[Any],
        max_concurrency: int = 8,
        return_exceptions: bool = False,
    ) -> list[Any]:
        if not iterables:
            return []
        return await self._starmap_aio(
            list(zip(*iterables)),
            max_concurrency=max_concurrency,
            return_exceptions=return_exceptions,
        )

    @property
    def map(self) -> _DualMethod:
        return _DualMethod(self._map_sync, self._map_aio)

    def _starmap_sync(
        self,
        iterable: Iterable[tuple[Any, ...]],
        *,
        max_concurrency: int = 8,
        return_exceptions: bool = False,
    ) -> list[Any]:
        items = [tuple(x) for x in iterable]
        if not items:
            return []
        workers = max(1, min(max_concurrency, len(items)))
        results: list[Any] = [None] * len(items)
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
            future_map = {ex.submit(self._remote_sync, *item): idx for idx, item in enumerate(items)}
            try:
                for fut in concurrent.futures.as_completed(future_map):
                    idx = future_map[fut]
                    try:
                        results[idx] = fut.result()
                    except Exception as exc:
                        if return_exceptions:
                            results[idx] = exc
                        else:
                            raise
            except Exception:
                for f in future_map:
                    f.cancel()
                raise
        return results

    async def _starmap_aio(
        self,
        iterable: Iterable[tuple[Any, ...]],
        *,
        max_concurrency: int = 8,
        return_exceptions: bool = False,
    ) -> list[Any]:
        items = [tuple(x) for x in iterable]
        if not items:
            return []
        sem = asyncio.Semaphore(max(1, max_concurrency))

        async def _one(item: tuple[Any, ...]) -> Any:
            async with sem:
                return await self._remote_aio(*item)

        return list(await asyncio.gather(*(_one(item) for item in items), return_exceptions=return_exceptions))

    @property
    def starmap(self) -> _DualMethod:
        return _DualMethod(self._starmap_sync, self._starmap_aio)


class AsyncRemoteFunction(Generic[T]):
    """Modal-style asynchronous remote function wrapper bound to an `AsyncSandbox` client."""

    def __init__(
        self,
        client: Any,
        fn: Callable[..., Any],
        *,
        profile: Optional[str] = None,
        provider: Optional[str] = None,
        repo: Optional[str] = None,
        branch: Optional[str] = None,
        clone: Optional[str] = None,
        snapshot: Optional[str] = None,
        image: Optional[Any] = None,
        reserve_key: Optional[str] = None,
        cpu: Optional[float | int | str] = None,
        memory: Optional[int | str] = None,
        gpu: Optional[str] = None,
        sandbox_timeout: Optional[str | int | float] = None,
        idle_timeout: Optional[str | int | float] = None,
        workdir: Optional[str] = None,
        block_network: Optional[bool] = None,
        egress_allow: Optional[Sequence[str]] = None,
        ephemeral: Optional[bool] = None,
        no_snapshot: Optional[bool] = None,
        ttl: Optional[str | int] = None,
        tags: Optional[Mapping[str, str]] = None,
        wait_setup: bool = False,
        on_exit: str = "rm",
        pool: Any = None,
        instance: Any = None,
        pool_size: Optional[int] = None,
        pool_max_size: Optional[int] = None,
        reset_cmd: Optional[str] = None,
        on_release: str = "reuse",
        pool_on_exit: str = "rm",
        replenish: bool = True,
        discard_on_error: bool = False,
        pool_name: Optional[str] = None,
        pool_resume: bool = False,
        max_concurrency: int = 8,
        mounts: Optional[Sequence[MountSpec]] = None,
        pool_boot_mounts: Optional[Sequence[Mount]] = None,
        packages: Sequence[str] = (),
        setup_cmd: Optional[str | Sequence[str]] = None,
        files: Optional[Mapping[str, bytes | str | Path]] = None,
        cwd: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
        timeout: Optional[float] = None,
        serializer: str = "pickle",
        python: str = "python3",
        stream_stdout: bool = False,
        on_stdout: Optional[Callable[[str], Any]] = None,
        acquire_timeout: Optional[float] = None,
    ) -> None:
        self._client = client
        self.fn = fn
        self.__wrapped__ = fn
        self.__name__ = getattr(fn, "__name__", "remote_fn")
        self.__doc__ = getattr(fn, "__doc__", None)
        self.profile = profile
        self.provider = provider
        self.repo = repo
        self.branch = branch
        self.clone = clone
        self.snapshot = snapshot
        self.image = image
        self.reserve_key = reserve_key
        self.cpu = cpu
        self.memory = memory
        self.gpu = gpu
        self.sandbox_timeout = sandbox_timeout
        self.idle_timeout = idle_timeout
        self.workdir = workdir
        self.block_network = block_network
        self.egress_allow = tuple(egress_allow) if egress_allow is not None else None
        self.ephemeral = ephemeral
        self.no_snapshot = no_snapshot
        self.ttl = ttl
        self.tags = dict(tags) if tags else None
        self.wait_setup = wait_setup
        self.on_exit = on_exit
        self.pool = pool
        self.instance = instance
        self.pool_size = pool_size
        self.pool_max_size = pool_max_size
        self.reset_cmd = reset_cmd
        self.on_release = on_release
        self.pool_on_exit = pool_on_exit
        self.replenish = replenish
        self.discard_on_error = discard_on_error
        self.pool_name = pool_name
        self.pool_resume = pool_resume
        self.max_concurrency = max_concurrency
        self.mounts = normalize_mounts(mounts)
        self._pool_boot_mounts = tuple(pool_boot_mounts) if pool_boot_mounts else ()
        self.packages = tuple(packages)
        self.setup_cmd = setup_cmd
        self.files = dict(files) if files else None
        self.cwd = cwd
        self.env = dict(env) if env else None
        self.timeout = timeout
        self.serializer = serializer
        self.python = python
        self.stream_stdout = stream_stdout
        self.on_stdout = on_stdout
        self.acquire_timeout = acquire_timeout

        self._pool_lock: Optional[asyncio.Lock] = None
        self._own_pool: Any = None

    def with_options(self, **overrides: Any) -> AsyncRemoteFunction[T]:
        """Return a new `AsyncRemoteFunction` copy with updated execution/sandbox/pool settings."""
        opts: dict[str, Any] = {
            "profile": self.profile,
            "provider": self.provider,
            "repo": self.repo,
            "branch": self.branch,
            "clone": self.clone,
            "snapshot": self.snapshot,
            "image": self.image,
            "reserve_key": self.reserve_key,
            "cpu": self.cpu,
            "memory": self.memory,
            "gpu": self.gpu,
            "sandbox_timeout": self.sandbox_timeout,
            "idle_timeout": self.idle_timeout,
            "workdir": self.workdir,
            "block_network": self.block_network,
            "egress_allow": self.egress_allow,
            "ephemeral": self.ephemeral,
            "no_snapshot": self.no_snapshot,
            "ttl": self.ttl,
            "tags": self.tags,
            "wait_setup": self.wait_setup,
            "on_exit": self.on_exit,
            "pool": self.pool,
            "instance": self.instance,
            "pool_size": self.pool_size,
            "pool_max_size": self.pool_max_size,
            "reset_cmd": self.reset_cmd,
            "on_release": self.on_release,
            "pool_on_exit": self.pool_on_exit,
            "replenish": self.replenish,
            "discard_on_error": self.discard_on_error,
            "pool_name": self.pool_name,
            "pool_resume": self.pool_resume,
            "max_concurrency": self.max_concurrency,
            "mounts": self.mounts,
            "pool_boot_mounts": self._pool_boot_mounts,
            "packages": self.packages,
            "setup_cmd": self.setup_cmd,
            "files": self.files,
            "cwd": self.cwd,
            "env": self.env,
            "timeout": self.timeout,
            "serializer": self.serializer,
            "python": self.python,
            "stream_stdout": self.stream_stdout,
            "on_stdout": self.on_stdout,
            "acquire_timeout": self.acquire_timeout,
        }
        opts.update(overrides)
        if "mounts" in overrides:
            opts["pool_boot_mounts"] = ()
        return AsyncRemoteFunction(self._client, self.fn, **opts)

    def _effective_on_stdout(self) -> Optional[Callable[[str], Any]]:
        if self.on_stdout is not None:
            return self.on_stdout
        if self.stream_stdout:
            return lambda chunk: print(chunk, end="", flush=True)
        return None

    def _async_client(self) -> Any:
        if self._client is not None:
            return self._client
        raise RuntimeError(f"AsyncRemoteFunction {self.__name__!r} has no AsyncSandbox client bound")

    async def _ensure_own_pool(self) -> Any:
        assert self.pool_size is not None and self.pool_size > 0
        if self._pool_lock is None:
            self._pool_lock = asyncio.Lock()
        async with self._pool_lock:
            if self._own_pool is not None and not self._own_pool.stats().closed:
                return self._own_pool
            client = self._async_client()
            eff_key = _effective_reserve_key(self.reserve_key, client)
            pool = client.pool(
                size=self.pool_size,
                max_size=self.pool_max_size,
                profile=self.profile,
                provider=self.provider,
                repo=self.repo,
                branch=self.branch,
                snapshot=self.snapshot,
                **({"clone": self.clone} if self.clone is not None else {}),
                **({"image": self.image} if self.image is not None else {}),
                **({"reserve_key": eff_key} if eff_key is not None else {}),
                **({"cpu": self.cpu} if self.cpu is not None else {}),
                **({"memory": self.memory} if self.memory is not None else {}),
                **({"gpu": self.gpu} if self.gpu is not None else {}),
                **({"timeout": self.sandbox_timeout} if self.sandbox_timeout is not None else {}),
                **({"idle_timeout": self.idle_timeout} if self.idle_timeout is not None else {}),
                **({"workdir": self.workdir} if self.workdir is not None else {}),
                **({"block_network": self.block_network} if self.block_network is not None else {}),
                **({"egress_allow": self.egress_allow} if self.egress_allow is not None else {}),
                **({"ephemeral": self.ephemeral} if self.ephemeral is not None else {}),
                **({"no_snapshot": self.no_snapshot} if self.no_snapshot is not None else {}),
                **({"ttl": self.ttl} if self.ttl is not None else {}),
                wait_setup=self.wait_setup,
                on_release=self.on_release,
                on_exit=self.pool_on_exit,
                reset_cmd=self.reset_cmd,
                replenish=self.replenish,
                max_concurrency=self.max_concurrency,
                discard_on_error=self.discard_on_error,
                mounts=self.mounts,
                tags=self.tags,
                name=self.pool_name,
                resume=self.pool_resume,
                prefix=self.__name__,
            )
            await pool.start()
            self._own_pool = pool
            if hasattr(client, "_track_owned_pool"):
                client._track_owned_pool(pool)
            return pool

    async def aprewarm(self) -> Optional[PoolStats]:
        if self.pool is not None or self.pool_size is None or self.pool_size <= 0:
            return None
        pool = await self._ensure_own_pool()
        return pool.stats()

    def pool_stats(self) -> Optional[PoolStats]:
        if self.pool is not None:
            return self.pool.stats()
        if self._own_pool is not None:
            return self._own_pool.stats()
        return None

    async def aclose(self) -> None:
        p = self._own_pool
        self._own_pool = None
        if p is not None:
            await p.close()

    def _extra_mounts_for_pool(self, pool_mounts: Sequence[Mount]) -> tuple[Mount, ...]:
        booted = set(pool_mounts) | set(self._pool_boot_mounts)
        return tuple(m for m in self.mounts if m not in booted)

    async def _run_in_sandbox(
        self,
        box: Any,
        args: tuple[Any, ...],
        kwargs: Mapping[str, Any],
        *,
        timeout: Optional[float],
        extra_mounts: Sequence[Mount],
    ) -> T:
        if extra_mounts or self.files:
            await apply_mounts_async(box, extra_mounts, self.files, timeout=self.timeout)
        return await box.run_python(
            self.fn,
            *args,
            serializer=self.serializer,
            packages=self.packages,
            setup_cmd=self.setup_cmd,
            cwd=self.cwd,
            env=self.env,
            timeout=self.timeout if timeout is None else timeout,
            python=self.python,
            on_stdout=self._effective_on_stdout(),
            **kwargs,
        )

    async def remote(self, *args: Any, **kwargs: Any) -> T:
        if self.pool is not None:
            extra = self._extra_mounts_for_pool(getattr(self.pool, "mounts", ()))
            async with self.pool.acquire(timeout=self.acquire_timeout, discard_on_error=self.discard_on_error) as box:
                return await self._run_in_sandbox(box, args, kwargs, timeout=None, extra_mounts=extra)

        if self.pool_size is not None and self.pool_size > 0:
            pool = await self._ensure_own_pool()
            async with pool.acquire(timeout=self.acquire_timeout, discard_on_error=self.discard_on_error) as box:
                return await self._run_in_sandbox(box, args, kwargs, timeout=None, extra_mounts=())

        client = self._async_client()

        if self.instance is not None:
            box = client.instance(self.instance) if isinstance(self.instance, str) else self.instance
            if box.status != "awake":
                await box.up(wait_setup=self.wait_setup)
            return await self._run_in_sandbox(box, args, kwargs, timeout=None, extra_mounts=self.mounts)

        shared_pool = getattr(client, "_shared_pool", None)
        if shared_pool is not None:
            extra = self._extra_mounts_for_pool(getattr(shared_pool, "mounts", ()))
            async with shared_pool.acquire(timeout=self.acquire_timeout, discard_on_error=self.discard_on_error) as box:
                return await self._run_in_sandbox(box, args, kwargs, timeout=None, extra_mounts=extra)

        eff_key = _effective_reserve_key(self.reserve_key, client)
        async with client.ephemeral(
            profile=self.profile,
            provider=self.provider,
            repo=self.repo,
            branch=self.branch,
            snapshot=self.snapshot,
            tags=self.tags,
            wait_setup=self.wait_setup,
            mounts=self.mounts,
            on_exit=self.on_exit,
            **({"clone": self.clone} if self.clone is not None else {}),
            **({"image": self.image} if self.image is not None else {}),
            **({"reserve_key": eff_key} if eff_key is not None else {}),
            **({"cpu": self.cpu} if self.cpu is not None else {}),
            **({"memory": self.memory} if self.memory is not None else {}),
            **({"gpu": self.gpu} if self.gpu is not None else {}),
            **({"timeout": self.sandbox_timeout} if self.sandbox_timeout is not None else {}),
            **({"idle_timeout": self.idle_timeout} if self.idle_timeout is not None else {}),
            **({"workdir": self.workdir} if self.workdir is not None else {}),
            **({"block_network": self.block_network} if self.block_network is not None else {}),
            **({"egress_allow": self.egress_allow} if self.egress_allow is not None else {}),
            **({"ephemeral": self.ephemeral} if self.ephemeral is not None else {}),
            **({"no_snapshot": self.no_snapshot} if self.no_snapshot is not None else {}),
            **({"ttl": self.ttl} if self.ttl is not None else {}),
        ) as box:
            return await self._run_in_sandbox(box, args, kwargs, timeout=None, extra_mounts=())

    def __call__(self, *args: Any, **kwargs: Any) -> T:
        raise TypeError(
            f"AsyncRemoteFunction {self.__name__!r} cannot be called directly; "
            f"use `await {self.__name__}.remote(...)` to run in a sandbox or `await {self.__name__}.local(...)` to run locally"
        )

    async def local(self, *args: Any, **kwargs: Any) -> T:
        res = self.fn(*args, **kwargs)
        if inspect.isawaitable(res):
            return await res
        return res

    def spawn(self, *args: Any, **kwargs: Any) -> AsyncFunctionCall[T]:
        return AsyncFunctionCall(asyncio.create_task(self.remote(*args, **kwargs)))

    async def map(
        self,
        *iterables: Iterable[Any],
        max_concurrency: int = 8,
        return_exceptions: bool = False,
    ) -> list[Any]:
        if not iterables:
            return []
        return await self.starmap(
            list(zip(*iterables)),
            max_concurrency=max_concurrency,
            return_exceptions=return_exceptions,
        )

    async def starmap(
        self,
        iterable: Iterable[tuple[Any, ...]],
        *,
        max_concurrency: int = 8,
        return_exceptions: bool = False,
    ) -> list[Any]:
        items = [tuple(x) for x in iterable]
        if not items:
            return []
        sem = asyncio.Semaphore(max(1, max_concurrency))

        async def _one(item: tuple[Any, ...]) -> Any:
            async with sem:
                return await self.remote(*item)

        return list(await asyncio.gather(*(_one(item) for item in items), return_exceptions=return_exceptions))
