"""Persistent multiplexed stdio transports for `sbx bridge --stdio` (sync and async)."""

from __future__ import annotations

import asyncio
import atexit
import os
import queue
import subprocess
import threading
import time
import weakref
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, AsyncIterator, Callable, Iterator, Mapping, Optional

from ._binary import resolve_bridge_command
from ._protocol import decode_frame, encode_notification, encode_request, next_request_id, rpc_error_to_exception
from .errors import SbxBridgeError, SbxError, SbxTimeoutError


def _merged_env(extra: Optional[Mapping[str, str]]) -> Optional[dict[str, str]]:
    if not extra:
        return None
    env = os.environ.copy()
    env.update({str(k): str(v) for k, v in extra.items()})
    return env


def _read_unbuffered(stream: Any, size: int = 65536) -> bytes:
    """Read up to `size` bytes as soon as available without stdio buffering delays."""
    while True:
        try:
            data = stream.read(size)
            return data if data is not None else b""
        except InterruptedError:
            continue
        except (ValueError, OSError):
            return b""


@dataclass
class _PendingSyncCall:
    event: threading.Event = field(default_factory=threading.Event)
    result: Any = None
    error: Optional[Exception] = None


class SyncBridgeTransport:
    """Thread-safe, lazy-started multiplexed stdio client for `sbx bridge --stdio`."""

    def __init__(
        self,
        *,
        binary: Optional[str | Path] = None,
        cwd: Optional[str | Path] = None,
        env: Optional[Mapping[str, str]] = None,
        on_stderr: Optional[Callable[[str], None]] = None,
        default_timeout: Optional[float] = None,
    ) -> None:
        self._binary = binary
        self._cwd = str(cwd) if cwd is not None else None
        self._env = dict(env) if env is not None else None
        self._on_stderr = on_stderr
        self._default_timeout = default_timeout

        self._state_lock = threading.RLock()
        self._write_lock = threading.Lock()
        self._proc: Optional[subprocess.Popen[bytes]] = None
        self._generation = 0
        self._closed = False
        self._stderr_tail: deque[str] = deque(maxlen=200)
        self._pending_calls: dict[int, _PendingSyncCall] = {}
        self._pending_streams: dict[int, queue.Queue[tuple[str, Any, Any]]] = {}
        self._stdout_thread: Optional[threading.Thread] = None
        self._stderr_thread: Optional[threading.Thread] = None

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
    def is_running(self) -> bool:
        with self._state_lock:
            return self._proc is not None and self._proc.poll() is None

    def _ensure_started(self) -> tuple[subprocess.Popen[bytes], int]:
        with self._state_lock:
            if self._closed:
                raise SbxBridgeError("sbx bridge client is closed")
            if self._proc is not None and self._proc.poll() is None:
                return self._proc, self._generation

            cmd = resolve_bridge_command(self._binary)
            try:
                proc = subprocess.Popen(
                    cmd,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    bufsize=0,
                    cwd=self._cwd,
                    env=_merged_env(self._env),
                )
            except OSError as exc:
                raise SbxBridgeError(f"failed to start sbx bridge ({cmd[0]}): {exc}") from exc

            self._generation += 1
            gen = self._generation
            self._proc = proc
            self._stderr_tail.clear()

            t_err = threading.Thread(target=self._stderr_loop, args=(proc, gen), daemon=True, name=f"sbx-bridge-err-{gen}")
            t_out = threading.Thread(target=self._stdout_loop, args=(proc, gen), daemon=True, name=f"sbx-bridge-out-{gen}")
            self._stderr_thread = t_err
            self._stdout_thread = t_out
            t_err.start()
            t_out.start()
            return proc, gen

    def _stderr_loop(self, proc: subprocess.Popen[bytes], gen: int) -> None:
        pipe = proc.stderr
        if pipe is None:
            return
        buf = bytearray()
        while True:
            chunk = _read_unbuffered(pipe, 65536)
            if not chunk:
                break
            buf.extend(chunk)
            while True:
                idx = buf.find(b"\n")
                if idx < 0:
                    break
                line = bytes(buf[:idx]).decode("utf-8", errors="replace").rstrip("\r")
                del buf[: idx + 1]
                self._record_stderr_line(gen, line)
        if buf:
            self._record_stderr_line(gen, bytes(buf).decode("utf-8", errors="replace").rstrip("\r"))

    def _record_stderr_line(self, gen: int, line: str) -> None:
        with self._state_lock:
            if gen == self._generation:
                self._stderr_tail.append(line)
        cb = self._on_stderr
        if cb is not None:
            try:
                cb(line)
            except Exception:
                pass

    def _stdout_loop(self, proc: subprocess.Popen[bytes], gen: int) -> None:
        pipe = proc.stdout
        buf = bytearray()
        exit_reason: Optional[str] = None
        try:
            while pipe is not None:
                chunk = _read_unbuffered(pipe, 65536)
                if not chunk:
                    break
                searched = len(buf)  # what is left over has no newline: search only the new chunk
                buf.extend(chunk)
                while True:
                    idx = buf.find(b"\n", searched)
                    searched = 0
                    if idx < 0:
                        break
                    raw_line = bytes(buf[:idx])
                    del buf[: idx + 1]
                    if not raw_line.strip():
                        continue
                    self._dispatch_line(gen, raw_line)
            if buf.strip():
                self._dispatch_line(gen, bytes(buf))
        except Exception as exc:
            exit_reason = str(exc)

        # Let stderr drain briefly if the child exited unexpectedly.
        t_err = None
        with self._state_lock:
            if gen == self._generation:
                t_err = self._stderr_thread
        if t_err is not None and t_err.is_alive():
            t_err.join(timeout=0.15)

        rc = proc.poll()
        if rc is None:
            try:
                rc = proc.wait(timeout=0.1)
            except Exception:
                rc = proc.poll()
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except Exception:
                    pass
        with self._state_lock:
            if gen != self._generation:
                return
            stderr_summary = "\n".join(list(self._stderr_tail)[-10:]).strip()
            detail = exit_reason or (f"exited with code {rc}" if rc is not None else "closed stdout")
            msg = f"sbx bridge stopped unexpectedly ({detail})"
            if stderr_summary:
                msg = f"{msg}\n{stderr_summary}"
            err = SbxBridgeError(msg)
            self._fail_pending(err)
            if self._proc is proc:
                self._proc = None

    def _dispatch_line(self, gen: int, raw_line: bytes) -> None:
        try:
            frame = decode_frame(raw_line)
        except SbxBridgeError as exc:
            with self._state_lock:
                if gen == self._generation:
                    self._fail_pending(exc)
            return

        method = frame.get("method")
        if method == "stream":
            params = frame.get("params") or {}
            req_id = params.get("id")
            if isinstance(req_id, int):
                with self._state_lock:
                    q = self._pending_streams.get(req_id) if gen == self._generation else None
                if q is not None:
                    q.put(("chunk", str(params.get("stream", "stdout")), str(params.get("data", ""))))
            return

        if "id" not in frame:
            return
        req_id = frame.get("id")
        if not isinstance(req_id, int):
            return

        with self._state_lock:
            if gen != self._generation:
                return
            call_waiter = self._pending_calls.pop(req_id, None)
            stream_q = self._pending_streams.pop(req_id, None) if call_waiter is None else None

        if "error" in frame and frame["error"] is not None:
            exc: Exception = rpc_error_to_exception(frame["error"])
            if call_waiter is not None:
                call_waiter.error = exc
                call_waiter.event.set()
            elif stream_q is not None:
                stream_q.put(("error", exc, None))
            return

        result = frame.get("result")
        if call_waiter is not None:
            call_waiter.result = result
            call_waiter.event.set()
        elif stream_q is not None:
            stream_q.put(("done", result, None))

    def _fail_pending(self, err: Exception) -> None:
        calls = list(self._pending_calls.values())
        self._pending_calls.clear()
        streams = list(self._pending_streams.values())
        self._pending_streams.clear()
        for waiter in calls:
            waiter.error = err
            waiter.event.set()
        for q in streams:
            q.put(("error", err, None))

    def _write_bytes(self, proc: subprocess.Popen[bytes], payload: bytes) -> None:
        stdin = proc.stdin
        if stdin is None:
            raise SbxBridgeError("sbx bridge stdin is closed")
        with self._write_lock:
            try:
                stdin.write(payload)
                stdin.flush()
            except (BrokenPipeError, OSError, ValueError) as exc:
                raise SbxBridgeError(f"failed writing to sbx bridge: {exc}") from exc

    def _send_cancel_best_effort(self, proc: subprocess.Popen[bytes], req_id: int) -> None:
        try:
            self._write_bytes(proc, encode_notification("cancel", {"id": req_id}))
        except Exception:
            pass

    def call(self, method: str, params: Optional[Mapping[str, Any]] = None, *, timeout: Optional[float] = None) -> Any:
        eff_timeout = self._default_timeout if timeout is None else timeout
        proc, gen = self._ensure_started()
        req_id = next_request_id()
        waiter = _PendingSyncCall()
        with self._state_lock:
            if self._closed:
                raise SbxBridgeError("sbx bridge client is closed")
            if self._proc is not proc or self._generation != gen:
                raise SbxBridgeError("sbx bridge restarted during call")
            self._pending_calls[req_id] = waiter

        try:
            self._write_bytes(proc, encode_request(req_id, method, params))
        except Exception:
            with self._state_lock:
                self._pending_calls.pop(req_id, None)
            raise

        if not waiter.event.wait(timeout=eff_timeout):
            with self._state_lock:
                self._pending_calls.pop(req_id, None)
            self._send_cancel_best_effort(proc, req_id)
            raise SbxTimeoutError(f"sbx {method} timed out after {eff_timeout}s")

        if waiter.error is not None:
            raise waiter.error
        return waiter.result

    def stream(
        self,
        method: str,
        params: Optional[Mapping[str, Any]] = None,
        *,
        timeout: Optional[float] = None,
    ) -> Iterator[tuple[str, Any]]:
        """Send a streaming RPC request and yield `('chunk', stream_name, data)` then `('result', result)`."""
        eff_timeout = self._default_timeout if timeout is None else timeout
        deadline = time.monotonic() + eff_timeout if eff_timeout is not None else None
        proc, gen = self._ensure_started()
        req_id = next_request_id()
        q: queue.Queue[tuple[str, Any, Any]] = queue.Queue()
        with self._state_lock:
            if self._closed:
                raise SbxBridgeError("sbx bridge client is closed")
            if self._proc is not proc or self._generation != gen:
                raise SbxBridgeError("sbx bridge restarted during stream")
            self._pending_streams[req_id] = q

        finished = False
        try:
            self._write_bytes(proc, encode_request(req_id, method, params))
            while True:
                remaining = None if deadline is None else max(0.0, deadline - time.monotonic())
                try:
                    kind, a, b = q.get(timeout=remaining)
                except queue.Empty:
                    self._send_cancel_best_effort(proc, req_id)
                    raise SbxTimeoutError(f"sbx {method} timed out after {eff_timeout}s") from None
                if kind == "chunk":
                    yield ("chunk", (a, b))
                elif kind == "error":
                    finished = True
                    raise a
                elif kind == "done":
                    finished = True
                    yield ("result", a)
                    return
        finally:
            with self._state_lock:
                self._pending_streams.pop(req_id, None)
            if not finished and proc.poll() is None:
                self._send_cancel_best_effort(proc, req_id)

    def close(self) -> None:
        proc: Optional[subprocess.Popen[bytes]] = None
        t_out: Optional[threading.Thread] = None
        t_err: Optional[threading.Thread] = None
        with self._state_lock:
            if self._closed:
                return
            self._closed = True
            proc = self._proc
            t_out = self._stdout_thread
            t_err = self._stderr_thread

        if proc is not None and proc.poll() is None:
            try:
                req_id = next_request_id()
                waiter = _PendingSyncCall()
                with self._state_lock:
                    self._pending_calls[req_id] = waiter
                self._write_bytes(proc, encode_request(req_id, "shutdown", {}))
                waiter.event.wait(timeout=1.5)
            except Exception:
                pass
            try:
                if proc.stdin is not None:
                    proc.stdin.close()
            except Exception:
                pass
            try:
                proc.wait(timeout=1.5)
            except subprocess.TimeoutExpired:
                proc.terminate()
                try:
                    proc.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=1.0)

        with self._state_lock:
            self._fail_pending(SbxBridgeError("sbx bridge closed"))
            self._proc = None

        cur = threading.current_thread()
        if t_out is not None and t_out is not cur and t_out.is_alive():
            t_out.join(timeout=0.5)
        if t_err is not None and t_err is not cur and t_err.is_alive():
            t_err.join(timeout=0.5)

        if proc is not None:
            for stream in (proc.stdout, proc.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except Exception:
                        pass

        try:
            atexit.unregister(self._atexit_cb)
        except Exception:
            pass


@dataclass
class _AsyncStreamState:
    queue: asyncio.Queue[tuple[str, Any, Any]]


class AsyncBridgeTransport:
    """Asyncio multiplexed stdio client for `sbx bridge --stdio`."""

    def __init__(
        self,
        *,
        binary: Optional[str | Path] = None,
        cwd: Optional[str | Path] = None,
        env: Optional[Mapping[str, str]] = None,
        on_stderr: Optional[Callable[[str], None]] = None,
        default_timeout: Optional[float] = None,
    ) -> None:
        self._binary = binary
        self._cwd = str(cwd) if cwd is not None else None
        self._env = dict(env) if env is not None else None
        self._on_stderr = on_stderr
        self._default_timeout = default_timeout

        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._start_lock: Optional[asyncio.Lock] = None
        self._write_lock: Optional[asyncio.Lock] = None
        self._proc: Optional[asyncio.subprocess.Process] = None
        self._generation = 0
        self._closed = False
        self._stderr_tail: deque[str] = deque(maxlen=200)
        self._pending_calls: dict[int, asyncio.Future[Any]] = {}
        self._pending_streams: dict[int, _AsyncStreamState] = {}
        self._stdout_task: Optional[asyncio.Task[None]] = None
        self._stderr_task: Optional[asyncio.Task[None]] = None

    @property
    def is_running(self) -> bool:
        return self._proc is not None and self._proc.returncode is None

    def _ensure_loop_primitives(self) -> asyncio.AbstractEventLoop:
        loop = asyncio.get_running_loop()
        if self._loop is None:
            self._loop = loop
            self._start_lock = asyncio.Lock()
            self._write_lock = asyncio.Lock()
        elif self._loop is not loop:
            raise SbxBridgeError("AsyncBridgeTransport cannot be shared across different running event loops")
        return loop

    async def _ensure_started(self) -> tuple[asyncio.subprocess.Process, int]:
        self._ensure_loop_primitives()
        assert self._start_lock is not None
        async with self._start_lock:
            if self._closed:
                raise SbxBridgeError("sbx async bridge client is closed")
            if self._proc is not None and self._proc.returncode is None:
                return self._proc, self._generation

            cmd = resolve_bridge_command(self._binary)
            try:
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdin=asyncio.subprocess.PIPE,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    cwd=self._cwd,
                    env=_merged_env(self._env),
                )
            except OSError as exc:
                raise SbxBridgeError(f"failed to start sbx bridge ({cmd[0]}): {exc}") from exc

            self._generation += 1
            gen = self._generation
            self._proc = proc
            self._stderr_tail.clear()
            self._stderr_task = asyncio.create_task(self._stderr_loop(proc, gen))
            self._stdout_task = asyncio.create_task(self._stdout_loop(proc, gen))
            return proc, gen

    async def _stderr_loop(self, proc: asyncio.subprocess.Process, gen: int) -> None:
        pipe = proc.stderr
        if pipe is None:
            return
        buf = bytearray()
        try:
            while True:
                chunk = await pipe.read(65536)
                if not chunk:
                    break
                buf.extend(chunk)
                while True:
                    idx = buf.find(b"\n")
                    if idx < 0:
                        break
                    line = bytes(buf[:idx]).decode("utf-8", errors="replace").rstrip("\r")
                    del buf[: idx + 1]
                    self._record_stderr_line(gen, line)
            if buf:
                self._record_stderr_line(gen, bytes(buf).decode("utf-8", errors="replace").rstrip("\r"))
        except asyncio.CancelledError:
            raise
        except Exception:
            pass

    def _record_stderr_line(self, gen: int, line: str) -> None:
        if gen == self._generation:
            self._stderr_tail.append(line)
        cb = self._on_stderr
        if cb is not None:
            try:
                cb(line)
            except Exception:
                pass

    async def _stdout_loop(self, proc: asyncio.subprocess.Process, gen: int) -> None:
        pipe = proc.stdout
        buf = bytearray()
        exit_reason: Optional[str] = None
        try:
            while pipe is not None:
                chunk = await pipe.read(65536)
                if not chunk:
                    break
                searched = len(buf)  # what is left over has no newline: search only the new chunk
                buf.extend(chunk)
                while True:
                    idx = buf.find(b"\n", searched)
                    searched = 0
                    if idx < 0:
                        break
                    raw_line = bytes(buf[:idx])
                    del buf[: idx + 1]
                    if not raw_line.strip():
                        continue
                    self._dispatch_line(gen, raw_line)
            if buf.strip():
                self._dispatch_line(gen, bytes(buf))
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            exit_reason = str(exc)

        if gen != self._generation:
            return

        if self._stderr_task is not None and not self._stderr_task.done():
            try:
                await asyncio.wait_for(asyncio.shield(self._stderr_task), timeout=0.15)
            except Exception:
                pass

        rc = proc.returncode
        if rc is None:
            try:
                rc = await asyncio.wait_for(proc.wait(), timeout=0.1)
            except Exception:
                rc = proc.returncode
        stderr_summary = "\n".join(list(self._stderr_tail)[-10:]).strip()
        detail = exit_reason or (f"exited with code {rc}" if rc is not None else "closed stdout")
        msg = f"sbx bridge stopped unexpectedly ({detail})"
        if stderr_summary:
            msg = f"{msg}\n{stderr_summary}"
        self._fail_pending(SbxBridgeError(msg))
        if self._proc is proc:
            self._proc = None

    def _dispatch_line(self, gen: int, raw_line: bytes) -> None:
        if gen != self._generation:
            return
        try:
            frame = decode_frame(raw_line)
        except SbxBridgeError as exc:
            self._fail_pending(exc)
            return

        method = frame.get("method")
        if method == "stream":
            params = frame.get("params") or {}
            req_id = params.get("id")
            if isinstance(req_id, int):
                st = self._pending_streams.get(req_id)
                if st is not None:
                    st.queue.put_nowait(("chunk", str(params.get("stream", "stdout")), str(params.get("data", ""))))
            return

        if "id" not in frame:
            return
        req_id = frame.get("id")
        if not isinstance(req_id, int):
            return

        fut = self._pending_calls.pop(req_id, None)
        st = self._pending_streams.pop(req_id, None) if fut is None else None

        if "error" in frame and frame["error"] is not None:
            exc = rpc_error_to_exception(frame["error"])
            if fut is not None and not fut.done():
                fut.set_exception(exc)
            elif st is not None:
                st.queue.put_nowait(("error", exc, None))
            return

        result = frame.get("result")
        if fut is not None and not fut.done():
            fut.set_result(result)
        elif st is not None:
            st.queue.put_nowait(("done", result, None))

    def _fail_pending(self, err: Exception) -> None:
        calls = list(self._pending_calls.values())
        self._pending_calls.clear()
        streams = list(self._pending_streams.values())
        self._pending_streams.clear()
        for fut in calls:
            if not fut.done():
                fut.set_exception(err)
        for st in streams:
            st.queue.put_nowait(("error", err, None))

    async def _write_bytes(self, proc: asyncio.subprocess.Process, payload: bytes) -> None:
        stdin = proc.stdin
        if stdin is None:
            raise SbxBridgeError("sbx bridge stdin is closed")
        assert self._write_lock is not None
        async with self._write_lock:
            try:
                stdin.write(payload)
                await stdin.drain()
            except (BrokenPipeError, ConnectionResetError, OSError) as exc:
                raise SbxBridgeError(f"failed writing to sbx bridge: {exc}") from exc

    def _send_cancel_soon(self, proc: asyncio.subprocess.Process, req_id: int) -> None:
        try:
            asyncio.create_task(self._send_cancel_best_effort(proc, req_id))
        except Exception:
            pass

    async def _send_cancel_best_effort(self, proc: asyncio.subprocess.Process, req_id: int) -> None:
        try:
            if proc.returncode is None:
                await self._write_bytes(proc, encode_notification("cancel", {"id": req_id}))
        except Exception:
            pass

    async def call(
        self,
        method: str,
        params: Optional[Mapping[str, Any]] = None,
        *,
        timeout: Optional[float] = None,
    ) -> Any:
        loop = self._ensure_loop_primitives()
        eff_timeout = self._default_timeout if timeout is None else timeout
        proc, gen = await self._ensure_started()
        req_id = next_request_id()
        fut: asyncio.Future[Any] = loop.create_future()
        if gen != self._generation or self._closed:
            raise SbxBridgeError("sbx bridge restarted or closed during call")
        self._pending_calls[req_id] = fut

        try:
            await self._write_bytes(proc, encode_request(req_id, method, params))
            if eff_timeout is not None:
                return await asyncio.wait_for(fut, timeout=eff_timeout)
            return await fut
        except (asyncio.TimeoutError, TimeoutError):
            self._pending_calls.pop(req_id, None)
            await self._send_cancel_best_effort(proc, req_id)
            raise SbxTimeoutError(f"sbx {method} timed out after {eff_timeout}s") from None
        except asyncio.CancelledError:
            self._pending_calls.pop(req_id, None)
            self._send_cancel_soon(proc, req_id)
            raise
        except Exception:
            self._pending_calls.pop(req_id, None)
            raise

    async def stream(
        self,
        method: str,
        params: Optional[Mapping[str, Any]] = None,
        *,
        timeout: Optional[float] = None,
    ) -> AsyncIterator[tuple[str, Any]]:
        self._ensure_loop_primitives()
        eff_timeout = self._default_timeout if timeout is None else timeout
        deadline = time.monotonic() + eff_timeout if eff_timeout is not None else None
        proc, gen = await self._ensure_started()
        req_id = next_request_id()
        st = _AsyncStreamState(queue=asyncio.Queue())
        if gen != self._generation or self._closed:
            raise SbxBridgeError("sbx bridge restarted or closed during stream")
        self._pending_streams[req_id] = st

        finished = False
        try:
            await self._write_bytes(proc, encode_request(req_id, method, params))
            while True:
                if deadline is not None:
                    remaining = max(0.0, deadline - time.monotonic())
                    try:
                        kind, a, b = await asyncio.wait_for(st.queue.get(), timeout=remaining)
                    except (asyncio.TimeoutError, TimeoutError):
                        await self._send_cancel_best_effort(proc, req_id)
                        raise SbxTimeoutError(f"sbx {method} timed out after {eff_timeout}s") from None
                else:
                    kind, a, b = await st.queue.get()

                if kind == "chunk":
                    yield ("chunk", (a, b))
                elif kind == "error":
                    finished = True
                    raise a
                elif kind == "done":
                    finished = True
                    yield ("result", a)
                    return
        finally:
            self._pending_streams.pop(req_id, None)
            if not finished and proc.returncode is None:
                self._send_cancel_soon(proc, req_id)

    async def aclose(self) -> None:
        if self._closed:
            return
        self._closed = True
        proc = self._proc
        if proc is not None and proc.returncode is None:
            try:
                await asyncio.wait_for(self._call_shutdown(proc), timeout=1.5)
            except Exception:
                pass
            try:
                if proc.stdin is not None:
                    proc.stdin.close()
            except Exception:
                pass
            try:
                await asyncio.wait_for(proc.wait(), timeout=1.5)
            except (asyncio.TimeoutError, TimeoutError):
                proc.terminate()
                try:
                    await asyncio.wait_for(proc.wait(), timeout=1.0)
                except (asyncio.TimeoutError, TimeoutError):
                    proc.kill()
                    await proc.wait()

        self._fail_pending(SbxBridgeError("sbx async bridge closed"))
        self._proc = None
        for task in (self._stdout_task, self._stderr_task):
            if task is not None and not task.done():
                task.cancel()
                try:
                    await task
                except (asyncio.CancelledError, Exception):
                    pass

    async def _call_shutdown(self, proc: asyncio.subprocess.Process) -> None:
        loop = self._ensure_loop_primitives()
        req_id = next_request_id()
        fut: asyncio.Future[Any] = loop.create_future()
        self._pending_calls[req_id] = fut
        try:
            await self._write_bytes(proc, encode_request(req_id, "shutdown", {}))
            await fut
        finally:
            self._pending_calls.pop(req_id, None)
