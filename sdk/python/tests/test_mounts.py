from __future__ import annotations

import io
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

from sbxctl import Mount
from sbxctl._mounts import (
    apply_mounts_async,
    apply_mounts_sync,
    normalize_mounts,
    pack_directory_tar_gz,
    unpack_directory_tar_gz,
)


def _make_tar_gz(add_entries_fn) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        add_entries_fn(tf)
    return buf.getvalue()


class TestMounts(unittest.TestCase):
    def test_mount_constructors_and_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sub = root / "pkg"
            sub.mkdir()
            f = sub / "mod.py"
            f.write_text("x = 1\n", encoding="utf-8")

            m_dir = Mount.from_local_dir(sub, "/work/pkg", exclude=["__pycache__"], clean=True)
            self.assertEqual(m_dir.kind, "dir")
            self.assertEqual(m_dir.remote_path, "/work/pkg")
            self.assertEqual(m_dir.local_path, sub)
            self.assertEqual(m_dir.exclude, ("__pycache__",))
            self.assertTrue(m_dir.clean)

            m_file = Mount.from_local_file(f, "/work/mod.py", mode="0640")
            self.assertEqual(m_file.kind, "file")
            self.assertEqual(m_file.mode, "0640")

            self.assertEqual(Mount.from_path(sub, "/work/p").kind, "dir")
            self.assertEqual(Mount.from_path(f, "/work/f").kind, "file")

            m_bytes = Mount.from_bytes(b"\x00\x01\x02", "/tmp/raw.bin", mode="0600")
            self.assertEqual(m_bytes.kind, "bytes")
            self.assertEqual(m_bytes.data, b"\x00\x01\x02")
            self.assertEqual(m_bytes.mode, "0600")

            m_text = Mount.from_text("hello", "/tmp/hi.txt")
            self.assertEqual(m_text.data, b"hello")

            with self.assertRaises(FileNotFoundError):
                Mount.from_local_dir(root / "missing-dir", "/work/m")
            with self.assertRaises(FileNotFoundError):
                Mount.from_local_file(sub, "/work/not-a-file")
            with self.assertRaises(FileNotFoundError):
                Mount.from_path(root / "nope", "/work/nope")
            with self.assertRaises(ValueError):
                Mount.from_bytes(b"a", "")

            # Creation-time volume & S3 mounts
            from sbxctl._mounts import partition_mounts

            m_vol = Mount.from_volume("weights", "/mnt/weights", read_only=True, sub_path="v1")
            self.assertEqual(m_vol.kind, "volume")
            self.assertEqual(m_vol.name, "weights")
            self.assertTrue(m_vol.read_only)
            self.assertEqual(m_vol.sub_path, "v1")

            m_s3_prefix = Mount.from_s3("s3://acme-data/evals/v1/", "/mnt/evals", read_only=True, format="auto")
            self.assertEqual(m_s3_prefix.kind, "s3")
            self.assertEqual(m_s3_prefix.bucket, "acme-data")
            self.assertEqual(m_s3_prefix.prefix, "evals/v1")
            self.assertIsNone(m_s3_prefix.key)

            m_s3_rafs = Mount.from_s3("s3://acme-data/evals/v1.rafs", "/mnt/rafs", read_only=True)
            self.assertEqual(m_s3_rafs.key, "evals/v1.rafs")

            with self.assertRaises(ValueError):
                Mount.from_volume("", "/mnt/w")
            with self.assertRaises(ValueError):
                Mount.from_volume("w", "relative")
            with self.assertRaises(ValueError):
                Mount.from_s3("https://acme-data/evals", "/mnt/e")
            with self.assertRaises(ValueError):
                Mount.from_s3("s3://acme-data/evals", "relative")

            vols, s3s, uploads = partition_mounts([m_vol, m_s3_rafs, m_bytes])
            self.assertEqual(vols, [{"name": "weights", "mountPath": "/mnt/weights", "readOnly": True, "subPath": "v1"}])
            self.assertEqual(s3s, [{"bucket": "acme-data", "mountPath": "/mnt/rafs", "readOnly": True, "prefix": "evals/v1.rafs", "key": "evals/v1.rafs"}])
            self.assertEqual(uploads, (m_bytes,))

    def test_normalize_mounts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            d = root / "dir"
            d.mkdir()
            f = root / "file.txt"
            f.write_text("hi", encoding="utf-8")

            self.assertEqual(normalize_mounts(None), ())
            self.assertEqual(normalize_mounts([]), ())

            explicit = Mount.from_text("abc", "/tmp/abc.txt")
            res = normalize_mounts([explicit, (d, "/work/d"), (str(f), "/work/f.txt")])
            self.assertEqual(len(res), 3)
            self.assertEqual(res[0], explicit)
            self.assertEqual(res[1].kind, "dir")
            self.assertEqual(res[1].remote_path, "/work/d")
            self.assertEqual(res[2].kind, "file")
            self.assertEqual(res[2].remote_path, "/work/f.txt")

            with self.assertRaises(TypeError):
                normalize_mounts(["invalid"])  # type: ignore[list-item]

    def test_pack_directory_tar_gz_excludes_and_empty_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "src"
            (src / "sub" / "empty").mkdir(parents=True)
            (src / ".git" / "objects").mkdir(parents=True)
            (src / "__pycache__").mkdir()
            (src / "a.py").write_text("print(1)\n", encoding="utf-8")
            (src / "sub" / "b.txt").write_text("hello\n", encoding="utf-8")
            (src / "skip.pyc").write_bytes(b"\x00")
            (src / ".git" / "objects" / "ab").write_text("git\n", encoding="utf-8")
            (src / "__pycache__" / "a.cpython-312.pyc").write_bytes(b"\x01")

            archive, count = pack_directory_tar_gz(src, exclude=[".git", "__pycache__", "*.pyc"])
            self.assertEqual(count, 2)

            out = Path(tmp) / "out"
            extracted = unpack_directory_tar_gz(archive, out)
            self.assertEqual(extracted, 2)
            self.assertEqual((out / "a.py").read_text(encoding="utf-8"), "print(1)\n")
            self.assertEqual((out / "sub" / "b.txt").read_text(encoding="utf-8"), "hello\n")
            self.assertTrue((out / "sub" / "empty").is_dir())
            self.assertFalse((out / ".git").exists())
            self.assertFalse((out / "__pycache__").exists())
            self.assertFalse((out / "skip.pyc").exists())

            with self.assertRaises(FileNotFoundError):
                pack_directory_tar_gz(Path(tmp) / "does-not-exist")

    def test_unpack_rejects_traversal_and_unsafe_links(self) -> None:
        def make_bad_name(name: str) -> bytes:
            def _add(tf: tarfile.TarFile) -> None:
                info = tarfile.TarInfo(name)
                data = b"pwn"
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))

            return _make_tar_gz(_add)

        def make_bad_link(name: str, target: str, link_type: bytes) -> bytes:
            def _add(tf: tarfile.TarFile) -> None:
                info = tarfile.TarInfo(name)
                info.type = link_type
                info.linkname = target
                tf.addfile(info)

            return _make_tar_gz(_add)

        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "dest"
            for bad_path in ["../escape.txt", "/abs/escape.txt", "a\\b.txt", "sub/../../escape.txt"]:
                archive = make_bad_name(bad_path)
                with self.assertRaises(ValueError, msg=bad_path):
                    unpack_directory_tar_gz(archive, dest)

            for link_name, target, ltype in [
                ("sym_abs", "/etc/passwd", tarfile.SYMTYPE),
                ("sym_esc", "../../etc/passwd", tarfile.SYMTYPE),
                ("sub/hard_esc", "../outside", tarfile.LNKTYPE),
                ("fifo_node", "", tarfile.FIFOTYPE),
            ]:
                archive = make_bad_link(link_name, target, ltype)
                with self.assertRaises(ValueError, msg=f"{link_name}->{target}"):
                    unpack_directory_tar_gz(archive, dest)

    def test_apply_mounts_sync_and_async(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            d = root / "d"
            d.mkdir()
            f = root / "f.txt"
            f.write_text("file-data", encoding="utf-8")

            mounts = [
                Mount.from_local_dir(d, "/work/d", exclude=[".git"], clean=True),
                Mount.from_local_file(f, "/work/f.txt", mode="0644"),
                Mount.from_bytes(b"xyz", "/work/raw.bin", mode="0600"),
            ]
            files = {
                "/work/from_path": f,
                "/work/from_str": "hello",
                "/work/from_bytes": b"bytes",
            }

            sync_box = MagicMock()
            apply_mounts_sync(sync_box, mounts, files, timeout=15)
            sync_box.upload_dir.assert_called_once_with(d, "/work/d", exclude=(".git",), clean=True, timeout=15)
            sync_box.upload.assert_any_call(f, "/work/f.txt", mode="0644", timeout=15)
            sync_box.upload.assert_any_call(f, "/work/from_path", timeout=15)
            sync_box.write_bytes.assert_any_call("/work/raw.bin", b"xyz", mode="0600", timeout=15)
            sync_box.write_bytes.assert_any_call("/work/from_str", b"hello", timeout=15)
            sync_box.write_bytes.assert_any_call("/work/from_bytes", b"bytes", timeout=15)

            import asyncio

            async def _run() -> None:
                async_box = MagicMock()
                async_box.upload_dir = AsyncMock()
                async_box.upload = AsyncMock()
                async_box.write_bytes = AsyncMock()
                async_box.write_file = AsyncMock()
                await apply_mounts_async(async_box, mounts, files, timeout=20)
                async_box.upload_dir.assert_awaited_once_with(d, "/work/d", exclude=(".git",), clean=True, timeout=20)
                async_box.upload.assert_any_await(f, "/work/f.txt", mode="0644", timeout=20)
                async_box.upload.assert_any_await(f, "/work/from_path", timeout=20)
                async_box.write_bytes.assert_any_await("/work/raw.bin", b"xyz", mode="0600", timeout=20)
                async_box.write_bytes.assert_any_await("/work/from_str", b"hello", timeout=20)
                async_box.write_bytes.assert_any_await("/work/from_bytes", b"bytes", timeout=20)

            asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
