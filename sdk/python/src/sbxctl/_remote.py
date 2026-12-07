"""Remote Python function serialization, execution runner, and Modal-style `@sbx.function` decorators."""

from __future__ import annotations

import ast
import asyncio
import base64
import concurrent.futures
import importlib
import inspect
import json
import pickle
import secrets
import textwrap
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

from .errors import SbxCommandError, SbxRemoteError, SbxSerializationError

if TYPE_CHECKING:
    from .types import ExecResult

T = TypeVar("T")

_PICKLE_PROTOCOL = 4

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


class RemoteFunction(Generic[T]):
    """Modal-style remote function wrapper bound to an `Sbx` client."""

    def __init__(
        self,
        client: Any,
        fn: Callable[..., T],
        *,
        profile: Optional[str] = None,
        provider: Optional[str] = None,
        repo: Optional[str] = None,
        branch: Optional[str] = None,
        tags: Optional[Mapping[str, str]] = None,
        wait_setup: bool = False,
        on_exit: str = "rm",
        pool: Any = None,
        sandbox: Any = None,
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
        self.tags = dict(tags) if tags else None
        self.wait_setup = wait_setup
        self.on_exit = on_exit
        self.pool = pool
        self.sandbox = sandbox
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

    def _effective_on_stdout(self) -> Optional[Callable[[str], None]]:
        if self.on_stdout is not None:
            return self.on_stdout
        if self.stream_stdout:
            return lambda chunk: print(chunk, end="", flush=True)
        return None

    def _upload_files(self, box: _SyncTarget) -> None:
        if not self.files:
            return
        for remote_path, content in self.files.items():
            if isinstance(content, Path):
                data = content.read_bytes()
            elif isinstance(content, str):
                data = content.encode("utf-8")
            else:
                data = bytes(content)
            box.write_bytes(remote_path, data)

    def _run_in_sandbox(self, box: _SyncTarget, args: tuple[Any, ...], kwargs: Mapping[str, Any], *, timeout: Optional[float]) -> T:
        self._upload_files(box)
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

    def remote(self, *args: Any, **kwargs: Any) -> T:
        if self.pool is not None:
            with self.pool.acquire(timeout=self.acquire_timeout) as box:
                return self._run_in_sandbox(box, args, kwargs, timeout=None)

        if self.sandbox is not None:
            box = self._client.sandbox(self.sandbox) if isinstance(self.sandbox, str) else self.sandbox
            if box.status != "awake":
                box.up(wait_setup=self.wait_setup)
            return self._run_in_sandbox(box, args, kwargs, timeout=None)

        with self._client.ephemeral(
            profile=self.profile,
            provider=self.provider,
            repo=self.repo,
            branch=self.branch,
            tags=self.tags,
            wait_setup=self.wait_setup,
            on_exit=self.on_exit,
        ) as box:
            return self._run_in_sandbox(box, args, kwargs, timeout=None)

    def __call__(self, *args: Any, **kwargs: Any) -> T:
        return self.remote(*args, **kwargs)

    def local(self, *args: Any, **kwargs: Any) -> T:
        res = self.fn(*args, **kwargs)
        if inspect.iscoroutine(res):
            return asyncio.run(res)
        return res

    def spawn(self, *args: Any, **kwargs: Any) -> FunctionCall[T]:
        executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        fut = executor.submit(self.remote, *args, **kwargs)
        fut.add_done_callback(lambda _f: executor.shutdown(wait=False))
        return FunctionCall(fut)

    def map(
        self,
        *iterables: Iterable[Any],
        max_concurrency: int = 8,
        return_exceptions: bool = False,
    ) -> list[Any]:
        if not iterables:
            return []
        call_args = list(zip(*iterables))
        return self.starmap(call_args, max_concurrency=max_concurrency, return_exceptions=return_exceptions)

    def starmap(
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
            future_map = {ex.submit(self.remote, *item): idx for idx, item in enumerate(items)}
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


class AsyncRemoteFunction(Generic[T]):
    """Modal-style remote function wrapper bound to an `AsyncSbx` client."""

    def __init__(
        self,
        client: Any,
        fn: Callable[..., Any],
        *,
        profile: Optional[str] = None,
        provider: Optional[str] = None,
        repo: Optional[str] = None,
        branch: Optional[str] = None,
        tags: Optional[Mapping[str, str]] = None,
        wait_setup: bool = False,
        on_exit: str = "rm",
        pool: Any = None,
        sandbox: Any = None,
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
        self.tags = dict(tags) if tags else None
        self.wait_setup = wait_setup
        self.on_exit = on_exit
        self.pool = pool
        self.sandbox = sandbox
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

    def _effective_on_stdout(self) -> Optional[Callable[[str], Any]]:
        if self.on_stdout is not None:
            return self.on_stdout
        if self.stream_stdout:
            return lambda chunk: print(chunk, end="", flush=True)
        return None

    async def _upload_files(self, box: Any) -> None:
        if not self.files:
            return
        for remote_path, content in self.files.items():
            if isinstance(content, Path):
                data = content.read_bytes()
            elif isinstance(content, str):
                data = content.encode("utf-8")
            else:
                data = bytes(content)
            await box.write_bytes(remote_path, data)

    async def _run_in_sandbox(self, box: Any, args: tuple[Any, ...], kwargs: Mapping[str, Any], *, timeout: Optional[float]) -> T:
        await self._upload_files(box)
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
            async with self.pool.acquire(timeout=self.acquire_timeout) as box:
                return await self._run_in_sandbox(box, args, kwargs, timeout=None)

        if self.sandbox is not None:
            box = self._client.sandbox(self.sandbox) if isinstance(self.sandbox, str) else self.sandbox
            if box.status != "awake":
                await box.up(wait_setup=self.wait_setup)
            return await self._run_in_sandbox(box, args, kwargs, timeout=None)

        async with self._client.ephemeral(
            profile=self.profile,
            provider=self.provider,
            repo=self.repo,
            branch=self.branch,
            tags=self.tags,
            wait_setup=self.wait_setup,
            on_exit=self.on_exit,
        ) as box:
            return await self._run_in_sandbox(box, args, kwargs, timeout=None)

    async def __call__(self, *args: Any, **kwargs: Any) -> T:
        return await self.remote(*args, **kwargs)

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
