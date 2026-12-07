from __future__ import annotations

import asyncio
import json as json_mod
import subprocess
import sys
import unittest

from sbxctl import AsyncSandbox, Sandbox, SbxRemoteError, SbxSerializationError
from sbxctl._remote import (
    _REMOTE_RUNNER,
    build_remote_invocation,
    make_stdout_filter,
    parse_remote_output,
)
from sbxctl.types import ExecResult

_MODULE_SCALE = 3


def _module_helper(x: int) -> int:
    return x * _MODULE_SCALE


def _recursive_fact(n: int) -> int:
    if n <= 1:
        return 1
    return n * _recursive_fact(n - 1)


def _eval_locally_via_runner(fn, *args, serializer="pickle", packages=(), setup_cmd=None, env=None, **kwargs):
    """Run `_REMOTE_RUNNER` locally via a subprocess python3 to test serialization & framing accurately."""
    cmd, stdin_payload, nonce = build_remote_invocation(
        fn,
        args,
        kwargs,
        serializer=serializer,
        packages=packages,
        setup_cmd=setup_cmd,
        env=env,
        python=sys.executable,
    )
    proc = subprocess.run(
        ["bash", "-c", cmd],
        input=stdin_payload,
        text=True,
        capture_output=True,
    )
    return parse_remote_output(
        ExecResult(code=proc.returncode, stdout=proc.stdout, stderr=proc.stderr),
        nonce=nonce,
        serializer=serializer,
        sandbox_name="local-sub",
        command=getattr(fn, "__name__", "fn"),
    )


class _DummyBox:
    def __init__(self, name: str = "dummy-box") -> None:
        self.name = name
        self.status = "awake"
        self.uploaded: dict[str, bytes] = {}
        self.calls: list[dict] = []

    def write_bytes(self, path: str, data: bytes, **_kwargs) -> int:
        self.uploaded[path] = data
        return len(data)

    def run_python(
        self,
        fn,
        *args,
        serializer="pickle",
        packages=(),
        setup_cmd=None,
        cwd=None,
        env=None,
        timeout=None,
        python=sys.executable,
        on_stdout=None,
        **kwargs,
    ):
        self.calls.append({"fn": fn, "args": args, "kwargs": kwargs})
        cmd, stdin_payload, nonce = build_remote_invocation(
            fn,
            args,
            kwargs,
            serializer=serializer,
            packages=packages,
            setup_cmd=setup_cmd,
            env=env,
            python=sys.executable,
        )
        proc = subprocess.run(["bash", "-c", cmd], input=stdin_payload, text=True, capture_output=True)
        res = ExecResult(code=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)
        if on_stdout is not None:
            filt = make_stdout_filter(nonce, on_stdout)
            filt(proc.stdout)
            filt.flush()
        return parse_remote_output(
            res,
            nonce=nonce,
            serializer=serializer,
            sandbox_name=self.name,
            command=getattr(fn, "__name__", "fn"),
        )


class RemoteFunctionTests(unittest.TestCase):
    def test_serialization_helpers_closures_imports_and_async(self) -> None:
        sbx = Sandbox()

        @sbx.function
        def compute(x: int, factor: int = 2) -> int:
            return _module_helper(x) * factor + int(json_mod.loads("1"))

        self.assertEqual(compute.local(5, factor=4), 61)
        self.assertEqual(_eval_locally_via_runner(compute, 5, factor=4), 61)

        # Recursive module helper
        @sbx.function
        def fact(n: int) -> int:
            return _recursive_fact(n)

        self.assertEqual(_eval_locally_via_runner(fact, 5), 120)

        # Closure nonlocals
        offset = 100

        @sbx.function(serializer="json")
        def add_offset(v: int) -> int:
            return v + offset

        self.assertEqual(_eval_locally_via_runner(add_offset, 7, serializer="json"), 107)

        # async def remote function executed inside runner via asyncio.run
        @sbx.function
        async def async_add(a: int, b: int) -> int:
            await asyncio.sleep(0)
            return a + b

        self.assertEqual(_eval_locally_via_runner(async_add, 19, 23), 42)
        self.assertEqual(async_add.local(19, 23), 42)

    def test_stdout_isolation_and_remote_exception(self) -> None:
        captured: list[str] = []
        box = _DummyBox()
        sbx = Sandbox()

        @sbx.function(instance=box, on_stdout=captured.append)
        def noisy(val: int) -> int:
            print("hello without newline", end="")
            print("\nsecond line")
            return val + 1

        self.assertEqual(noisy.remote(9), 10)
        joined = "".join(captured)
        self.assertIn("hello without newline", joined)
        self.assertIn("second line", joined)
        self.assertNotIn("__SBX_PY_RESULT_", joined)

        @sbx.function(instance=box)
        def explode(msg: str) -> None:
            print("before error")
            raise ValueError(msg)

        with self.assertRaises(TypeError):
            explode("kaboom")

        with self.assertRaises(SbxRemoteError) as ctx:
            explode.remote("kaboom")
        self.assertEqual(ctx.exception.exc_type, "ValueError")
        self.assertEqual(ctx.exception.exc_message, "kaboom")
        self.assertIn("ValueError: kaboom", ctx.exception.remote_traceback)
        self.assertIn("before error", ctx.exception.stdout)

    def test_unpicklable_global_raises_serialization_error(self) -> None:
        bad = (i for i in range(3))

        def uses_gen() -> int:
            return sum(bad)

        with self.assertRaises(SbxSerializationError):
            build_remote_invocation(uses_gen, (), {})

    def test_map_starmap_spawn_and_files_on_target_sandbox(self) -> None:
        box = _DummyBox("target-1")
        sbx = Sandbox()

        @sbx.function(instance=box, files={"/tmp/a.txt": "hello"}, env={"FOO": "bar"})
        def run_case(x: int, y: int) -> tuple[int, str]:
            import os
            return x + y, os.environ.get("FOO", "")

        self.assertEqual(run_case.remote(3, 4), (7, "bar"))
        self.assertEqual(box.uploaded["/tmp/a.txt"], b"hello")
        self.assertEqual(run_case.map([1, 2, 3], [10, 20, 30]), [(11, "bar"), (22, "bar"), (33, "bar")])
        self.assertEqual(run_case.starmap([(2, 5), (6, 7)]), [(7, "bar"), (13, "bar")])

        handle = run_case.spawn(8, 9)
        self.assertEqual(handle.result(timeout=10), (17, "bar"))
        self.assertTrue(handle.done())

    def test_async_remote_function_map_and_spawn(self) -> None:
        async def go() -> None:
            asbx = AsyncSandbox()

            class _AsyncDummyBox:
                name = "adummy"
                status = "awake"

                async def write_bytes(self, *_a, **_kw) -> int:
                    return 0

                async def run_python(
                    self,
                    fn,
                    *args,
                    serializer="pickle",
                    packages=(),
                    setup_cmd=None,
                    cwd=None,
                    env=None,
                    timeout=None,
                    python=sys.executable,
                    on_stdout=None,
                    **kwargs,
                ):
                    return _eval_locally_via_runner(
                        fn,
                        *args,
                        serializer=serializer,
                        packages=packages,
                        setup_cmd=setup_cmd,
                        env=env,
                        **kwargs,
                    )

            @asbx.function(instance=_AsyncDummyBox())
            async def mul(a: int, b: int) -> int:
                await asyncio.sleep(0)
                return a * b

            with self.assertRaises(TypeError):
                mul(6, 7)

            self.assertEqual(await mul.remote(6, 7), 42)
            self.assertEqual(await mul.local(6, 7), 42)
            self.assertEqual(await mul.map([2, 3, 4], [5, 6, 7]), [10, 18, 28])
            call = mul.spawn(9, 9)
            self.assertEqual(await call, 81)

        asyncio.run(go())


if __name__ == "__main__":
    unittest.main()
