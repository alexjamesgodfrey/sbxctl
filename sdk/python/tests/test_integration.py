from __future__ import annotations

import asyncio
import json
import os
import tempfile
import unittest
from pathlib import Path

from sbxctl import (
    AsyncSbx,
    Sbx,
    SbxCommandError,
    SbxNotFoundError,
    SbxRemoteError,
    SbxUnsupportedError,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
HELPER_TS = REPO_ROOT / "test" / "bridge-local-provider.ts"


class PythonBridgeIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.cfg_dir = root / "config"
        self.state_dir = root / "state"
        self.provider_dir = root / "provider-fs"
        self.cfg_dir.mkdir(parents=True)
        (self.cfg_dir / "sbxctl.config.ts").write_text(
            f'import {{ defineConfig }} from "sbxctl"\n'
            f"import {{ localProvider }} from {json.dumps(str(HELPER_TS))}\n"
            f"export default defineConfig({{\n"
            f"  profiles: {{\n"
            f"    local: {{ provider: localProvider({{ baseDir: {json.dumps(str(self.provider_dir))}, withMockReserve: true }}), plugins: [] }},\n"
            f"    plain: {{ provider: localProvider({{ baseDir: {json.dumps(str(root / 'plain-fs'))}, name: 'plain', withMockReserve: false }}), plugins: [] }},\n"
            f"  }},\n"
            f"}})\n",
            encoding="utf-8",
        )
        self.env = {
            **os.environ,
            "SBX_CONFIG_DIR": str(self.cfg_dir),
            "SBX_STATE_DIR": str(self.state_dir),
            "SBX_NO_PIN": "1",
            "SBX_REPO": "off",
        }

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_sync_end_to_end_lifecycle_files_snapshots_pool_reserve_and_remote_fn(self) -> None:
        base_env = {k: v for k, v in self.env.items() if k not in ("SBX_CONFIG_DIR", "SBX_STATE_DIR")}
        with Sbx(
            profile="local",
            cwd=REPO_ROOT,
            env=base_env,
            config_dir=self.cfg_dir,
            state_dir=self.state_dir,
        ) as sbx:
            ver = sbx.version()
            self.assertEqual(ver.name, "sbxctl")
            profs = sbx.profiles()
            self.assertIn("local", [p.name for p in profs.profiles])
            self.assertTrue(sbx.doctor().ready)

            # Up + tags + run (string and list args) + stream
            box = sbx.up("py-box", tags={"env": "test"}, wait_setup=True)
            self.assertEqual(box.status, "awake")
            res = box.run("printf 'ok\\n'", check=True)
            self.assertEqual(res.stdout, "ok\n")
            res_seq = box.run(["printf", "%s\n", "seq ok"], check=True)
            self.assertEqual(res_seq.stdout, "seq ok\n")

            with self.assertRaises(SbxCommandError):
                box.run("exit 7", check=True)

            streamed = list(box.stream("printf 's1\\n'; printf 's2\\n'"))
            self.assertEqual("".join(streamed), "s1\ns2\n")

            # Binary files + >64 KiB boundary payload
            payload = bytes(range(256)) * 1024  # 256 KiB binary bytes including NUL
            written = box.write_bytes("dir/big.bin", payload, mode="0640")
            self.assertEqual(written, len(payload))
            self.assertEqual(box.read_bytes("dir/big.bin"), payload)
            self.assertTrue(box.exists("dir/big.bin"))
            st = box.stat("dir/big.bin")
            self.assertTrue(st.is_file)
            self.assertEqual(st.size, len(payload))
            self.assertEqual([e.name for e in box.list_dir("dir")], ["big.bin"])
            with self.assertRaises(SbxNotFoundError):
                box.read_bytes("dir/nope.bin")

            # Snapshot, mutate, restore (verifying disk rollback!), fork
            box.write_file("version.txt", "v1")
            snap1 = box.snapshot()
            box.write_file("version.txt", "v2")
            self.assertEqual(box.read_file("version.txt"), "v2")
            box.restore(snap1.snapshot_id)
            self.assertEqual(box.read_file("version.txt"), "v1")

            forked = box.fork("py-fork")
            self.assertEqual(forked.read_file("version.txt"), "v1")
            forked.write_file("version.txt", "fork-only")
            self.assertEqual(box.read_file("version.txt"), "v1")

            # Sleep + wake
            slept = box.sleep()
            self.assertEqual(slept.status, "asleep")
            box.wake()
            self.assertEqual(box.status, "awake")

            # Mock reserve (including int TTL seconds) & unsupported check on plain profile
            with sbx.reserve(count=4, ttl=3600, wait=True) as reservation:
                self.assertEqual(reservation.slots, 4)
                self.assertEqual(reservation.ready, 4)
                self.assertEqual(sbx.reservations().held, 4)
            self.assertEqual(sbx.reservations().held, 0)

            with self.assertRaises(SbxUnsupportedError):
                sbx.reserve(count=1, profile="plain")

            # Ephemeral context manager cleans up
            with sbx.ephemeral() as eph:
                eph_name = eph.name
                self.assertEqual(eph.run("echo hi", check=True).stdout.strip(), "hi")
            self.assertIsNone(sbx.get(eph_name))

            # @sbx.function targeting warm pool running REAL Python code inside sandboxes!
            scale = 10

            def helper(v: int) -> int:
                return v * scale

            with sbx.pool(size=2, max_size=4, on_release="reuse", on_exit="rm") as pool:
                streamed_lines: list[str] = []

                @sbx.function(pool=pool, on_stdout=streamed_lines.append)
                def compute(x: int) -> int:
                    print(f"computing {x}")
                    return helper(x) + 1

                self.assertEqual(compute.remote(3), 31)
                self.assertIn("computing 3\n", "".join(streamed_lines))
                self.assertEqual(compute.map([1, 2, 3, 4], max_concurrency=4), [11, 21, 31, 41])

                @sbx.function(pool=pool)
                def fail_fn() -> None:
                    raise RuntimeError("boom inside sandbox")

                with self.assertRaises(SbxRemoteError) as rerr:
                    fail_fn()
                self.assertEqual(rerr.exception.exc_type, "RuntimeError")
                self.assertEqual(rerr.exception.exc_message, "boom inside sandbox")

            sbx.rm("py-box", "py-fork", force=True)
            self.assertEqual(sbx.ls(), ())

    def test_async_end_to_end_pool_and_remote_functions(self) -> None:
        async def go() -> None:
            async with AsyncSbx(profile="local", cwd=REPO_ROOT, env=self.env) as sbx:
                box = await sbx.spawn(prefix="abox", tags={"mode": "async"})
                self.assertEqual(box.status, "awake")

                big = bytes([1, 0, 254, 255]) * 60000  # 240 KiB
                await box.write_bytes("blob.bin", big)
                self.assertEqual(await box.read_bytes("blob.bin"), big)

                chunks = [c async for c in box.stream("printf 'hello '; printf 'async\\n'")]
                self.assertEqual("".join(chunks), "hello async\n")

                async with sbx.pool(size=2, max_size=3, on_exit="rm") as pool:
                    @sbx.function(pool=pool)
                    async def async_square(x: int) -> int:
                        await asyncio.sleep(0)
                        return x * x

                    self.assertEqual(await async_square(9), 81)
                    self.assertEqual(await async_square.map([2, 3, 4, 5]), [4, 9, 16, 25])
                    call = async_square.spawn(11)
                    self.assertEqual(await call, 121)

                await box.rm(force=True)

        asyncio.run(go())


if __name__ == "__main__":
    unittest.main()
