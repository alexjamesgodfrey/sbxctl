from __future__ import annotations

import asyncio
import json
import os
import tempfile
import unittest
from pathlib import Path

from sbxctl import (
    AsyncSandbox,
    AsyncSandboxInstance,
    Mount,
    Reservation,
    Sandbox,
    SandboxInstance,
    SbxCommandError,
    SbxError,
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
        with Sandbox(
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
            self.assertIsInstance(box, SandboxInstance)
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

                with self.assertRaises(TypeError):
                    fail_fn()

                with self.assertRaises(SbxRemoteError) as rerr:
                    fail_fn.remote()
                self.assertEqual(rerr.exception.exc_type, "RuntimeError")
                self.assertEqual(rerr.exception.exc_message, "boom inside sandbox")

            sbx.rm("py-box", "py-fork", force=True)
            self.assertEqual(sbx.ls(), ())

    def test_async_end_to_end_pool_and_remote_functions(self) -> None:
        async def go() -> None:
            async with AsyncSandbox(profile="local", cwd=REPO_ROOT, env=self.env) as sbx:
                box = await sbx.spawn(prefix="abox", tags={"mode": "async"})
                self.assertIsInstance(box, AsyncSandboxInstance)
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

                    with self.assertRaises(TypeError):
                        async_square(9)

                    self.assertEqual(await async_square.remote(9), 81)
                    self.assertEqual(await async_square.map([2, 3, 4, 5]), [4, 9, 16, 25])
                    call = async_square.spawn(11)
                    self.assertEqual(await call, 121)

                await box.rm(force=True)

        asyncio.run(go())

    def test_sync_upload_download_dir_mounts_and_checkpoint(self) -> None:
        base_env = {k: v for k, v in self.env.items() if k not in ("SBX_CONFIG_DIR", "SBX_STATE_DIR")}
        with tempfile.TemporaryDirectory() as tmp_local:
            local_root = Path(tmp_local)
            src_dir = local_root / "src_tree"
            (src_dir / "nested").mkdir(parents=True)
            (src_dir / ".git").mkdir()
            (src_dir / "__pycache__").mkdir()
            (src_dir / "hello.txt").write_text("hello world\n", encoding="utf-8")
            (src_dir / "nested" / "data.bin").write_bytes(b"\x00\xff\x10\x20")
            (src_dir / ".git" / "HEAD").write_text("ref: main\n", encoding="utf-8")
            (src_dir / "__pycache__" / "mod.pyc").write_bytes(b"\x01\x02")
            (src_dir / "ignore.log").write_text("skip", encoding="utf-8")

            with Sandbox(
                profile="local",
                cwd=REPO_ROOT,
                env=base_env,
                config_dir=self.cfg_dir,
                state_dir=self.state_dir,
            ) as sbx:
                box = sbx.up("dir-ckpt-box")

                # Upload directory with exclusions via directory-aware upload()
                uploaded_count = box.upload(src_dir, "workspace/tree", exclude=[".git", "__pycache__", "*.log"])
                self.assertEqual(uploaded_count, 2)
                self.assertEqual(box.read_file("workspace/tree/hello.txt"), "hello world\n")
                self.assertEqual(box.read_bytes("workspace/tree/nested/data.bin"), b"\x00\xff\x10\x20")
                self.assertEqual(
                    box.run("test ! -e workspace/tree/.git && test ! -e workspace/tree/__pycache__ && test ! -e workspace/tree/ignore.log").code,
                    0,
                )

                # Mutate remote directory and upload_dir(..., clean=True) replaces stale files
                box.write_file("workspace/tree/stale.txt", "old")
                box.upload_dir(src_dir, "workspace/tree", exclude=[".git", "__pycache__", "*.log"], clean=True)
                self.assertEqual(box.run("test ! -e workspace/tree/stale.txt").code, 0)

                # Modify & download_dir back locally
                box.write_file("workspace/tree/from_box.txt", "synced-back")
                dl_dir = local_root / "downloaded"
                dl_count = box.download_dir("workspace/tree", dl_dir)
                self.assertEqual(dl_count, 3)
                self.assertEqual((dl_dir / "hello.txt").read_text(encoding="utf-8"), "hello world\n")
                self.assertEqual((dl_dir / "nested" / "data.bin").read_bytes(), b"\x00\xff\x10\x20")
                self.assertEqual((dl_dir / "from_box.txt").read_text(encoding="utf-8"), "synced-back")

                # Error handling for missing or non-directory download_dir targets
                with self.assertRaises(SbxNotFoundError):
                    box.download_dir("workspace/missing-dir", local_root / "nope")
                with self.assertRaises(SbxError):
                    box.download_dir("workspace/tree/hello.txt", local_root / "not-a-dir")

                # Checkpoint restore_on="always" rolls back even on clean exit
                box.write_file("ckpt.txt", "before")
                with box.checkpoint(restore_on="always") as snap1:
                    self.assertTrue(bool(snap1.snapshot_id))
                    box.write_file("ckpt.txt", "during")
                    self.assertEqual(box.read_file("ckpt.txt"), "during")
                self.assertEqual(box.read_file("ckpt.txt"), "before")

                # Checkpoint restore_on="error" keeps on success, rolls back on exception
                with box.checkpoint(restore_on="error"):
                    box.write_file("ckpt.txt", "committed")
                self.assertEqual(box.read_file("ckpt.txt"), "committed")

                with self.assertRaises(RuntimeError):
                    with box.checkpoint(restore_on="error"):
                        box.write_file("ckpt.txt", "bad-mutation")
                        raise RuntimeError("abort trial")
                self.assertEqual(box.read_file("ckpt.txt"), "committed")

                box.rm(force=True)
                self.assertEqual(sbx.ls(), ())

    def test_unified_sandbox_run_and_async_sandbox_run_end_to_end(self) -> None:
        base_env = {k: v for k, v in self.env.items() if k not in ("SBX_CONFIG_DIR", "SBX_STATE_DIR")}
        with tempfile.TemporaryDirectory() as tmp_local:
            fixtures = Path(tmp_local) / "fixtures"
            fixtures.mkdir()
            (fixtures / "factor.txt").write_text("3", encoding="utf-8")

            sbx = Sandbox(
                profile="local",
                name="sdk-e2e-sbx",
                reserve=2,
                mounts=[
                    Mount.from_local_dir(fixtures, "fixtures"),
                    Mount.from_text("OFFSET=1\n", "cfg.env"),
                ],
                cwd=REPO_ROOT,
                env=base_env,
                config_dir=self.cfg_dir,
                state_dir=self.state_dir,
            )

            @sbx.function(pool_size=2, reset_cmd="rm -f dirty.txt", discard_on_error=True)
            def compute_with_mount(x: int, *, crash: bool = False) -> tuple[int, bool]:
                from pathlib import Path

                had_dirty = Path("dirty.txt").exists()
                Path("dirty.txt").write_text("dirty", encoding="utf-8")
                if crash:
                    raise ValueError("discard me")
                factor = int(Path("fixtures/factor.txt").read_text(encoding="utf-8").strip())
                offset = int(Path("cfg.env").read_text(encoding="utf-8").strip().split("=")[1])
                return (x * factor + offset, had_dirty)

            with self.assertRaises(TypeError):
                compute_with_mount(5)

            with sbx.run():
                self.assertIsInstance(sbx.reservation, Reservation)
                self.assertEqual(sbx.reservation.slots, 2)  # type: ignore[union-attr]
                st = compute_with_mount.pool_stats()
                self.assertIsNotNone(st)
                self.assertEqual(st.ready, 2)  # type: ignore[union-attr]

                self.assertEqual(compute_with_mount.remote(4), (13, False))
                self.assertEqual(compute_with_mount.map([1, 2, 3, 4]), [(4, False), (7, False), (10, False), (13, False)])

                # Derived tuned handle
                tuned = compute_with_mount.with_options(timeout=30)
                self.assertEqual(tuned.remote(5), (16, False))

                # Can also run imperative lifecycle operations on the same unified Sandbox client
                inst = sbx.up("imperative-in-run")
                self.assertIsInstance(inst, SandboxInstance)
                self.assertEqual(inst.read_file("cfg.env"), "OFFSET=1\n")
                inst.rm(force=True)

                # Error triggers discard_on_error=True; sandbox is destroyed and replenished cleanly
                with self.assertRaises(SbxRemoteError) as rerr:
                    compute_with_mount.remote(9, crash=True)
                self.assertEqual(rerr.exception.exc_type, "ValueError")

                # Next calls succeed with clean mounted workspace (pool size restored by replenish)
                self.assertEqual(compute_with_mount.map([6, 7]), [(19, False), (22, False)])

            # Run exit removes all pools/sandboxes and releases reservations
            with Sandbox(
                profile="local",
                cwd=REPO_ROOT,
                env=base_env,
                config_dir=self.cfg_dir,
                state_dir=self.state_dir,
            ) as verify_sbx:
                self.assertEqual(verify_sbx.ls(), ())
                self.assertEqual(verify_sbx.reservations().held, 0)

            # AsyncSandbox end-to-end
            async_sbx = AsyncSandbox(
                profile="local",
                name="sdk-async-e2e",
                mounts=[Mount.from_text("9", "num.txt")],
                cwd=REPO_ROOT,
                env=base_env,
                config_dir=self.cfg_dir,
                state_dir=self.state_dir,
            )

            @async_sbx.function(pool_size=2)
            async def async_mul(x: int) -> int:
                from pathlib import Path

                base = int(Path("num.txt").read_text(encoding="utf-8").strip())
                return x * base

            async def run_async_sbx() -> None:
                async with async_sbx.run():
                    self.assertEqual(await async_mul.remote(3), 27)
                    self.assertEqual(await async_mul.map([1, 2, 3]), [9, 18, 27])

            asyncio.run(run_async_sbx())

            with Sandbox(
                profile="local",
                cwd=REPO_ROOT,
                env=base_env,
                config_dir=self.cfg_dir,
                state_dir=self.state_dir,
            ) as verify_async_sbx:
                self.assertEqual(verify_async_sbx.ls(), ())

    def test_exec_env_user_binary_stdin_resources_and_resize(self) -> None:
        base_env = {k: v for k, v in self.env.items() if k not in ("SBX_CONFIG_DIR", "SBX_STATE_DIR")}
        current_uid = str(os.getuid())
        with Sandbox(
            profile="local",
            cwd=REPO_ROOT,
            env=base_env,
            config_dir=self.cfg_dir,
            state_dir=self.state_dir,
        ) as sbx:
            box = sbx.up("m1-box", cpu=2, memory="4G")
            self.assertIsNotNone(box.info)
            self.assertIsNotNone(box.info.resources)  # type: ignore[union-attr]
            self.assertEqual(box.info.resources.cpu, 2.0)  # type: ignore[union-attr]
            self.assertEqual(box.info.resources.memory_mib, 4096)  # type: ignore[union-attr]

            # tags() must preserve resources on self.info
            box.tags(set={"k": "v"})
            self.assertEqual(box.info.resources.memory_mib, 4096)  # type: ignore[union-attr]

            # env, user (current uid works even when non-root), and raw binary stdin
            raw_stdin = b"\x00\xff\xfe\x01hello\x00world"
            res = box.run(
                "python3 -c 'import hashlib, os, sys; data = sys.stdin.buffer.read(); print(os.environ[\"EVAL_KEY\"], hashlib.sha256(data).hexdigest())'",
                env={"EVAL_KEY": "ok-val"},
                user=current_uid,
                stdin=raw_stdin,
                check=True,
            )
            import hashlib

            self.assertEqual(res.stdout.strip(), f"ok-val {hashlib.sha256(raw_stdin).hexdigest()}")

            # stream() supports env + binary stdin
            chunks = list(
                box.stream(
                    "python3 -c 'import os, sys; print(os.environ[\"S_KEY\"], len(sys.stdin.buffer.read()))'",
                    env={"S_KEY": "streamed"},
                    stdin=raw_stdin,
                    check=True,
                )
            )
            self.assertEqual("".join(chunks).strip(), f"streamed {len(raw_stdin)}")

            # file.* with user=
            box.write_bytes("u/test.bin", raw_stdin, user=current_uid)
            self.assertEqual(box.read_bytes("u/test.bin", user=current_uid), raw_stdin)
            self.assertTrue(box.stat("u/test.bin", user=current_uid).is_file)
            self.assertEqual([e.name for e in box.list_dir("u", user=current_uid)], ["test.bin"])
            self.assertTrue(box.rm_file("u/test.bin", user=current_uid))

            # resize() updates SandboxInfo and returns ResizeResult
            resized = box.resize(cpu=4, memory="8G", wake=False)
            self.assertTrue(resized.changed)
            self.assertEqual(resized.resources.cpu, 4.0)
            self.assertEqual(resized.resources.memory_mib, 8192)
            self.assertEqual(box.info.resources.cpu, 4.0)  # type: ignore[union-attr]
            self.assertEqual(box.info.resources.memory_mib, 8192)  # type: ignore[union-attr]

            # Pool & RemoteFunction forward cpu/memory cleanly
            with sbx.pool(size=1, cpu=2, memory=2048, on_exit="rm") as pool:
                with pool.acquire() as worker:
                    self.assertEqual(worker.info.resources.cpu, 2.0)  # type: ignore[union-attr]
                    self.assertEqual(worker.info.resources.memory_mib, 2048)  # type: ignore[union-attr]

            @sbx.function(cpu=2, memory="2G")
            def get_ok() -> str:
                return "ok"

            self.assertEqual(get_ok.remote(), "ok")
            box.rm(force=True)

    def test_streaming_files_and_ephemeral_ttl(self) -> None:
        base_env = {k: v for k, v in self.env.items() if k not in ("SBX_CONFIG_DIR", "SBX_STATE_DIR")}
        with tempfile.TemporaryDirectory() as td:
            local = Path(td)
            src = local / "large.bin"
            dst = local / "downloaded.bin"
            payload = (bytes(range(256)) * 9000) + b"tail-bytes"  # >2.2 MiB
            src.write_bytes(payload)

            with Sandbox(
                profile="local",
                cwd=REPO_ROOT,
                env=base_env,
                config_dir=self.cfg_dir,
                state_dir=self.state_dir,
            ) as sbx:
                box = sbx.up("m2-box", ephemeral=True, ttl="15m")
                self.assertTrue(box.info.ephemeral)  # type: ignore[union-attr]
                self.assertIsNotNone(box.info.expires_at)  # type: ignore[union-attr]
                # Ephemeral sandboxes are hidden from default ls()
                self.assertEqual(sbx.ls(), ())
                self.assertEqual([s.name for s in sbx.ls(include_ephemeral=True)], ["m2-box"])

                # Streaming upload/download (>1 MiB auto-streams)
                self.assertEqual(box.upload(src, "large.bin"), len(payload))
                self.assertEqual(box.download("large.bin", dst), len(payload))
                self.assertEqual(dst.read_bytes(), payload)

                # Explicit iter_bytes & upload_stream
                import io

                self.assertEqual(box.upload_stream(io.BytesIO(payload), "streamed.bin"), len(payload))
                self.assertEqual(b"".join(box.iter_bytes("streamed.bin")), payload)

                # Ephemeral context manager defaults to ephemeral=True when on_exit="rm"
                with sbx.ephemeral(ttl="5m") as eph:
                    self.assertTrue(eph.info.ephemeral)  # type: ignore[union-attr]
                self.assertEqual([s.name for s in sbx.ls(include_ephemeral=True)], ["m2-box"])

            # Closing Sandbox (bridge EOF) auto-reaps owned ephemeral m2-box
            with Sandbox(
                profile="local",
                cwd=REPO_ROOT,
                env=base_env,
                config_dir=self.cfg_dir,
                state_dir=self.state_dir,
            ) as verify_sbx:
                self.assertEqual(verify_sbx.ls(include_ephemeral=True), ())

    def test_overrides_and_gpu_plan_and_resize(self) -> None:
        base_env = {k: v for k, v in self.env.items() if k not in ("SBX_CONFIG_DIR", "SBX_STATE_DIR")}
        with Sandbox(
            profile="local",
            cwd=REPO_ROOT,
            env=base_env,
            config_dir=self.cfg_dir,
            state_dir=self.state_dir,
        ) as sbx:
            planned = sbx.plan(
                "ov-plan",
                timeout="4h",
                idle_timeout=0,
                workdir="/task/app",
            )
            self.assertEqual(planned["resources"]["timeoutHours"], 4)
            self.assertEqual(planned["resources"]["idleMinutes"], 0)
            self.assertEqual(planned["guest"]["env"]["SBX_WORKDIR"], "/task/app")

            # Local test provider lacks "gpu" capability -> raises SbxUnsupportedError
            from sbxctl.errors import SbxUnsupportedError

            with self.assertRaises(SbxUnsupportedError):
                sbx.plan("ov-gpu", gpu="T4:2")

            # Passing block_network + egress_allow fails clearly
            with self.assertRaises(Exception):
                sbx.plan("bad-eg", block_network=True, egress_allow=["example.com"])

            box = sbx.up("ov-live", timeout=1800, idle_timeout=0, workdir="/task/live")
            self.assertEqual(box.workdir, "/task/live")
            self.assertTrue(box.run("pwd").ok)
            box.rm(force=True)


if __name__ == "__main__":
    unittest.main()
