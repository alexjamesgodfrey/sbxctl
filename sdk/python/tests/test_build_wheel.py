from __future__ import annotations

import base64
import hashlib
import importlib.util
import stat
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

BUILD_SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "build_wheel.py"


class BuildWheelTests(unittest.TestCase):
    def test_build_wheel_structure_permissions_and_record_hashes(self) -> None:
        spec = importlib.util.spec_from_file_location("build_wheel", BUILD_SCRIPT)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dummy_bin = root / "sbx-linux-x64"
            dummy_bin.write_bytes(b"#!/bin/sh\necho sbx\n")
            out_dir = root / "dist"

            wheel_path = mod.build_wheel(
                binary_path=dummy_bin,
                target="linux-x64",
                out_dir=out_dir,
            )
            self.assertTrue(wheel_path.is_file())
            self.assertTrue(wheel_path.name.endswith("-py3-none-manylinux_2_17_x86_64.manylinux2014_x86_64.whl"))

            with zipfile.ZipFile(wheel_path, "r") as zf:
                names = set(zf.namelist())
                self.assertIn("sbxctl/__init__.py", names)
                self.assertIn("sbxctl/py.typed", names)
                self.assertIn("sbxctl/_bin/sbx", names)
                self.assertNotIn("sbxctl/_bin/.gitkeep", names)

                # Verify executable mode on _bin/sbx
                bin_info = zf.getinfo("sbxctl/_bin/sbx")
                posix_mode = (bin_info.external_attr >> 16) & 0o777
                self.assertEqual(posix_mode, 0o755)
                self.assertEqual(zf.read("sbxctl/_bin/sbx"), dummy_bin.read_bytes())

                # Verify WHEEL & METADATA
                dist_info = next(n.split("/")[0] for n in names if n.endswith(".dist-info/WHEEL"))
                wheel_txt = zf.read(f"{dist_info}/WHEEL").decode("utf-8")
                self.assertIn("Root-Is-Purelib: false", wheel_txt)
                self.assertIn("Tag: py3-none-manylinux_2_17_x86_64", wheel_txt)
                self.assertIn("Tag: py3-none-manylinux2014_x86_64", wheel_txt)
                meta_txt = zf.read(f"{dist_info}/METADATA").decode("utf-8")
                self.assertIn("Requires-Dist: httpx>=0.27", meta_txt)

                # Verify every RECORD SHA256 digest and byte size
                record_lines = zf.read(f"{dist_info}/RECORD").decode("utf-8").splitlines()
                recorded_names = set()
                for line in record_lines:
                    arcname, digest, size = line.split(",")
                    recorded_names.add(arcname)
                    if arcname == f"{dist_info}/RECORD":
                        self.assertEqual((digest, size), ("", ""))
                    else:
                        data = zf.read(arcname)
                        expected_b64 = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
                        self.assertEqual(digest, f"sha256={expected_b64}")
                        self.assertEqual(int(size), len(data))
                self.assertEqual(recorded_names, names)

    def test_build_sdist_contents_and_pkg_info(self) -> None:
        spec = importlib.util.spec_from_file_location("build_wheel", BUILD_SCRIPT)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "dist"
            sdist_path = mod.build_sdist(out_dir=out_dir)
            self.assertTrue(sdist_path.is_file())
            self.assertTrue(sdist_path.name.startswith("sbxctl-") and sdist_path.name.endswith(".tar.gz"))
            with tarfile.open(sdist_path, "r:gz") as tf:
                names = set(tf.getnames())
                top = sdist_path.name[:-len(".tar.gz")]
                self.assertIn(f"{top}/PKG-INFO", names)
                self.assertIn(f"{top}/pyproject.toml", names)
                self.assertIn(f"{top}/README.md", names)
                self.assertIn(f"{top}/src/sbxctl/__init__.py", names)
                self.assertFalse(any("/_bin/" in n for n in names))
                pkg_info = tf.extractfile(f"{top}/PKG-INFO")
                assert pkg_info is not None
                meta_txt = pkg_info.read().decode("utf-8")
                self.assertIn("Requires-Dist: httpx>=0.27", meta_txt)


if __name__ == "__main__":
    unittest.main()
