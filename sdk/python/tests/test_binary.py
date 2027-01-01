from __future__ import annotations

import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import sbxctl._binary as binary_mod
from sbxctl.errors import SbxBinaryNotFoundError


class BinaryResolutionTests(unittest.TestCase):
    def test_explicit_executable_and_ts_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            exe = root / "my-sbx"
            exe.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
            exe.chmod(0o755)
            self.assertEqual(
                binary_mod.resolve_bridge_command(exe),
                [str(exe), "bridge", "--stdio"],
            )

            non_exec = root / "no-exec"
            non_exec.write_text("hi", encoding="utf-8")
            non_exec.chmod(0o644)
            with self.assertRaises(SbxBinaryNotFoundError):
                binary_mod.resolve_bridge_command(non_exec)

            ts = root / "cli.ts"
            ts.write_text("console.log('hi')", encoding="utf-8")
            with mock.patch("shutil.which", return_value="/usr/local/bin/bun"):
                self.assertEqual(
                    binary_mod.resolve_bridge_command(ts),
                    ["/usr/local/bin/bun", str(ts), "bridge", "--stdio"],
                )

    def test_env_var_and_bundled_and_path_priority(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pkg_file = root / "pkg" / "sbxctl" / "_binary.py"
            pkg_file.parent.mkdir(parents=True)
            pkg_file.write_text("", encoding="utf-8")
            bin_dir = pkg_file.parent / "_bin"
            bin_dir.mkdir()
            bundled = bin_dir / "sbx"
            bundled.write_text("#!/bin/sh\n", encoding="utf-8")
            bundled.chmod(stat.S_IRWXU)

            env_bin = root / "env-sbx"
            env_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            env_bin.chmod(0o755)

            # SBX_BIN beats bundled _bin/sbx
            with (
                mock.patch.object(binary_mod, "__file__", str(pkg_file)),
                mock.patch.dict(os.environ, {"SBX_BIN": str(env_bin)}, clear=False),
            ):
                self.assertEqual(
                    binary_mod.resolve_bridge_command(),
                    [str(env_bin), "bridge", "--stdio"],
                )

            # Bundled _bin/sbx beats PATH
            clean_env = {k: v for k, v in os.environ.items() if k != "SBX_BIN"}
            with (
                mock.patch.object(binary_mod, "__file__", str(pkg_file)),
                mock.patch.dict(os.environ, clean_env, clear=True),
                mock.patch("shutil.which", return_value="/usr/bin/sbx"),
            ):
                self.assertEqual(
                    binary_mod.resolve_bridge_command(),
                    [str(bundled), "bridge", "--stdio"],
                )

            # Without bundled binary, falls back to PATH `sbx`
            bundled.unlink()
            with (
                mock.patch.object(binary_mod, "__file__", str(pkg_file)),
                mock.patch.dict(os.environ, clean_env, clear=True),
                mock.patch("shutil.which", side_effect=lambda n: "/usr/bin/sbx" if n == "sbx" else None),
            ):
                self.assertEqual(
                    binary_mod.resolve_bridge_command(),
                    ["/usr/bin/sbx", "bridge", "--stdio"],
                )

    def test_dev_checkout_and_missing_error(self) -> None:
        # From current repo checkout with bun on PATH
        cmd = binary_mod.resolve_bridge_command()
        self.assertTrue(len(cmd) >= 3)
        self.assertEqual(cmd[-2:], ["bridge", "--stdio"])

        with tempfile.TemporaryDirectory() as td:
            fake_mod = Path(td) / "sub" / "_binary.py"
            fake_mod.parent.mkdir(parents=True)
            fake_mod.write_text("", encoding="utf-8")
            with (
                mock.patch.object(binary_mod, "__file__", str(fake_mod)),
                mock.patch.object(Path, "cwd", return_value=Path(td)),
                mock.patch.dict(os.environ, {"PATH": ""}, clear=True),
                mock.patch("shutil.which", return_value=None),
            ):
                with self.assertRaises(SbxBinaryNotFoundError):
                    binary_mod.resolve_bridge_command()

    def test_guest_cli_detection_raises_actionable_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            guest_sbx = root / "sbx"
            guest_sbx.write_text(
                "#!/bin/sh\necho \"sbx (inside a sandbox): the sandbox's own sbx\"\n",
                encoding="utf-8",
            )
            guest_sbx.chmod(0o755)
            fake_mod = root / "sub" / "_binary.py"
            fake_mod.parent.mkdir(parents=True)
            fake_mod.write_text("", encoding="utf-8")
            clean_env = {k: v for k, v in os.environ.items() if k != "SBX_BIN"}
            with (
                mock.patch.object(binary_mod, "__file__", str(fake_mod)),
                mock.patch.object(binary_mod, "is_in_sandbox", return_value=False),
                mock.patch.dict(os.environ, clean_env, clear=True),
                mock.patch("shutil.which", side_effect=lambda n: str(guest_sbx) if n == "sbx" else None),
            ):
                with self.assertRaises(SbxBinaryNotFoundError) as ctx:
                    binary_mod.resolve_bridge_command()
                msg = str(ctx.exception)
                self.assertIn("control_url", msg)
                self.assertIn("SBX_CONTROL_URL", msg)


if __name__ == "__main__":
    unittest.main()
