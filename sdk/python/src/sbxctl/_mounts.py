"""Local file/directory/bytes mount descriptors and tar.gz directory sync helpers."""

from __future__ import annotations

import asyncio
import fnmatch
import io
import os
import posixpath
import sys
import tarfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Any, Literal, Mapping, Optional, Sequence

if TYPE_CHECKING:
    from ._async_client import AsyncSandboxInstance
    from ._client import SandboxInstance


@dataclass(frozen=True)
class Mount:
    """Declarative upload or creation-time mount entry applied to a sandbox or pool."""

    kind: Literal["dir", "file", "bytes", "volume", "s3"]
    remote_path: str
    local_path: Optional[Path] = None
    data: Optional[bytes] = None
    exclude: tuple[str, ...] = ()
    mode: Optional[str] = None
    clean: bool = False
    name: Optional[str] = None
    sub_path: Optional[str] = None
    read_only: bool = True
    bucket: Optional[str] = None
    prefix: Optional[str] = None
    key: Optional[str] = None
    secret: Optional[str] = None
    format: Optional[Literal["auto", "rafs", "raw"]] = None

    @classmethod
    def from_local_dir(
        cls,
        local_path: str | Path,
        remote_path: str,
        *,
        exclude: Sequence[str] = (),
        clean: bool = False,
    ) -> Mount:
        p = Path(local_path).expanduser()
        if not p.is_dir():
            raise FileNotFoundError(f"local directory does not exist: {local_path}")
        if not remote_path:
            raise ValueError("remote_path must not be empty")
        return cls(
            kind="dir",
            remote_path=remote_path,
            local_path=p,
            exclude=tuple(exclude),
            clean=clean,
        )

    @classmethod
    def from_local_file(
        cls,
        local_path: str | Path,
        remote_path: str,
        *,
        mode: Optional[str] = None,
    ) -> Mount:
        p = Path(local_path).expanduser()
        if not p.is_file():
            raise FileNotFoundError(f"local file does not exist: {local_path}")
        if not remote_path:
            raise ValueError("remote_path must not be empty")
        return cls(
            kind="file",
            remote_path=remote_path,
            local_path=p,
            mode=mode,
        )

    @classmethod
    def from_path(
        cls,
        local_path: str | Path,
        remote_path: str,
        *,
        exclude: Sequence[str] = (),
        mode: Optional[str] = None,
        clean: bool = False,
    ) -> Mount:
        p = Path(local_path).expanduser()
        if p.is_dir():
            return cls.from_local_dir(p, remote_path, exclude=exclude, clean=clean)
        if p.is_file():
            return cls.from_local_file(p, remote_path, mode=mode)
        raise FileNotFoundError(f"local path does not exist: {local_path}")

    @classmethod
    def from_bytes(
        cls,
        data: bytes | bytearray | memoryview,
        remote_path: str,
        *,
        mode: Optional[str] = None,
    ) -> Mount:
        if not remote_path:
            raise ValueError("remote_path must not be empty")
        return cls(
            kind="bytes",
            remote_path=remote_path,
            data=bytes(data),
            mode=mode,
        )

    @classmethod
    def from_text(
        cls,
        text: str,
        remote_path: str,
        *,
        encoding: str = "utf-8",
        mode: Optional[str] = None,
    ) -> Mount:
        return cls.from_bytes(text.encode(encoding), remote_path, mode=mode)

    @classmethod
    def from_volume(
        cls,
        name: str,
        remote_path: str,
        *,
        read_only: bool = True,
        sub_path: Optional[str] = None,
    ) -> Mount:
        cleaned = name.strip()
        if not cleaned:
            raise ValueError("volume name must not be empty")
        if not remote_path or not remote_path.startswith("/"):
            raise ValueError(f"volume remote_path must be absolute, got {remote_path!r}")
        return cls(
            kind="volume",
            name=cleaned,
            remote_path=remote_path,
            read_only=bool(read_only),
            sub_path=sub_path,
        )

    @classmethod
    def from_s3(
        cls,
        uri: str,
        remote_path: str,
        *,
        read_only: bool = True,
        secret: Optional[str] = None,
        format: Optional[Literal["auto", "rafs", "raw"]] = None,
    ) -> Mount:
        cleaned = uri.strip()
        if not cleaned.startswith("s3://"):
            raise ValueError(f"S3 mount URI must start with s3://, got {uri!r}")
        if not remote_path or not remote_path.startswith("/"):
            raise ValueError(f"S3 mount remote_path must be absolute, got {remote_path!r}")
        rest = cleaned[len("s3://") :]
        slash = rest.find("/")
        bucket = (rest if slash < 0 else rest[:slash]).strip()
        path = "" if slash < 0 else rest[slash + 1 :].lstrip("/")
        if not bucket:
            raise ValueError(f"S3 mount URI missing bucket name: {uri!r}")
        key = path if path.endswith(".rafs") else None
        prefix = path.rstrip("/") if path else None
        return cls(
            kind="s3",
            remote_path=remote_path,
            bucket=bucket,
            prefix=prefix or None,
            key=key,
            read_only=bool(read_only),
            secret=secret,
            format=format,
        )


def partition_mounts(
    mounts: Sequence[Mount],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], tuple[Mount, ...]]:
    """Split `mounts` into `(volume_specs, s3_specs, upload_mounts)`."""
    volumes: list[dict[str, Any]] = []
    s3_mounts: list[dict[str, Any]] = []
    uploads: list[Mount] = []
    for m in mounts:
        if m.kind == "volume":
            assert m.name is not None
            entry: dict[str, Any] = {
                "name": m.name,
                "mountPath": m.remote_path,
                "readOnly": m.read_only,
            }
            if m.sub_path is not None:
                entry["subPath"] = m.sub_path
            volumes.append(entry)
        elif m.kind == "s3":
            assert m.bucket is not None
            s3_entry: dict[str, Any] = {
                "bucket": m.bucket,
                "mountPath": m.remote_path,
                "readOnly": m.read_only,
            }
            if m.prefix is not None:
                s3_entry["prefix"] = m.prefix
            if m.key is not None:
                s3_entry["key"] = m.key
            if m.secret is not None:
                s3_entry["secret"] = m.secret
            if m.format is not None:
                s3_entry["format"] = m.format
            s3_mounts.append(s3_entry)
        else:
            uploads.append(m)
    return volumes, s3_mounts, tuple(uploads)


MountSpec = Mount | tuple[str | Path, str]


def normalize_mounts(mounts: Optional[Sequence[MountSpec]]) -> tuple[Mount, ...]:
    """Convert raw `Mount` or `(local_path, remote_path)` pairs into validated `Mount` objects."""
    if not mounts:
        return ()
    out: list[Mount] = []
    for item in mounts:
        if isinstance(item, Mount):
            out.append(item)
        elif isinstance(item, tuple) and len(item) == 2:
            local_path, remote_path = item
            out.append(Mount.from_path(local_path, remote_path))
        else:
            raise TypeError(f"expected Mount or (local_path, remote_path) tuple, got {item!r}")
    return tuple(out)


def merge_mounts(base: Sequence[Mount], extra: Optional[Sequence[MountSpec]] = None) -> tuple[Mount, ...]:
    """Combine `base` mounts with optional `extra` mount specs, preserving order without duplicates."""
    if not extra:
        return tuple(base)
    return tuple(dict.fromkeys((*base, *normalize_mounts(extra))))


def _matches_exclude(rel_posix: str, exclude: Sequence[str]) -> bool:
    if not exclude:
        return False
    parts = PurePosixPath(rel_posix).parts
    for raw_pat in exclude:
        pat = raw_pat.strip("/")
        if not pat:
            continue
        if fnmatch.fnmatch(rel_posix, pat) or any(fnmatch.fnmatch(seg, pat) for seg in parts):
            return True
    return False


def pack_directory_tar_gz(local_dir: Path, *, exclude: Sequence[str] = ()) -> tuple[bytes, int]:
    """Pack `local_dir` into an in-memory gzipped tar archive, returning `(tar_gz_bytes, file_count)`."""
    root = Path(local_dir).expanduser().resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"local directory does not exist: {local_dir}")

    buf = io.BytesIO()
    file_count = 0
    # 9, the default, takes twice as long as 6 to save 1% of the bytes.
    with tarfile.open(fileobj=buf, mode="w:gz", compresslevel=6) as tf:
        for dirpath, dirnames, filenames in os.walk(root):
            cur_dir = Path(dirpath)
            rel_dir = cur_dir.relative_to(root)
            rel_dir_posix = "" if rel_dir == Path(".") else rel_dir.as_posix()

            # Prune excluded directories in-place so os.walk skips their subtrees.
            kept_dirs: list[str] = []
            for d in sorted(dirnames):
                rel_d = d if not rel_dir_posix else f"{rel_dir_posix}/{d}"
                if not _matches_exclude(rel_d, exclude):
                    kept_dirs.append(d)
            dirnames[:] = kept_dirs

            # Preserve empty subdirectories as well.
            for d in kept_dirs:
                full_d = cur_dir / d
                rel_d = d if not rel_dir_posix else f"{rel_dir_posix}/{d}"
                if not full_d.is_symlink():
                    tf.add(full_d, arcname=rel_d, recursive=False)

            for fname in sorted(filenames):
                rel_f = fname if not rel_dir_posix else f"{rel_dir_posix}/{fname}"
                if _matches_exclude(rel_f, exclude):
                    continue
                full_f = cur_dir / fname
                tf.add(full_f, arcname=rel_f, recursive=False)
                file_count += 1

    return buf.getvalue(), file_count


def unpack_directory_tar_gz(archive_bytes: bytes, local_dir: Path) -> int:
    """Validate and safely unpack a gzipped tar archive into `local_dir`, returning extracted file count."""
    dest_root = Path(local_dir).expanduser().resolve()
    dest_root.mkdir(parents=True, exist_ok=True)
    file_count = 0

    with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:gz") as tf:
        members = tf.getmembers()
        safe_members: list[tarfile.TarInfo] = []
        for member in members:
            raw_name = member.name
            if not raw_name or raw_name in (".", "./"):
                continue
            if raw_name.startswith("/") or "\\" in raw_name:
                raise ValueError(f"unsafe archive member path: {raw_name!r}")
            posix = PurePosixPath(raw_name)
            if ".." in posix.parts or posix.is_absolute():
                raise ValueError(f"archive member escapes destination: {raw_name!r}")
            target_path = (dest_root / raw_name).resolve()
            if target_path != dest_root and not target_path.is_relative_to(dest_root):
                raise ValueError(f"archive member resolves outside destination: {raw_name!r}")

            if member.issym() or member.islnk():
                link_target = member.linkname
                if not link_target or link_target.startswith("/"):
                    raise ValueError(f"unsafe archive link target in {raw_name!r}: {link_target!r}")
                if member.issym():
                    link_parent = posixpath.dirname(raw_name)
                    resolved_link = (dest_root / posixpath.normpath(posixpath.join(link_parent, link_target))).resolve()
                else:
                    resolved_link = (dest_root / posixpath.normpath(link_target)).resolve()
                if resolved_link != dest_root and not resolved_link.is_relative_to(dest_root):
                    raise ValueError(f"archive link escapes destination: {raw_name!r} -> {link_target!r}")
            elif not (member.isdir() or member.isreg()):
                raise ValueError(f"unsupported special tar entry type in archive: {raw_name!r}")

            safe_members.append(member)
            if member.isreg():
                file_count += 1

        if sys.version_info >= (3, 12):
            tf.extractall(dest_root, members=safe_members, filter="data")
        else:
            tf.extractall(dest_root, members=safe_members)

    return file_count


def apply_mounts_sync(
    box: SandboxInstance,
    mounts: Sequence[Mount],
    files: Optional[Mapping[str, bytes | str | Path]] = None,
    *,
    timeout: Optional[float] = None,
) -> None:
    """Apply `mounts` (and optional `files` dict) onto `box` synchronously."""
    for m in mounts:
        if m.kind == "dir":
            assert m.local_path is not None
            box.upload_dir(m.local_path, m.remote_path, exclude=m.exclude, clean=m.clean, timeout=timeout)
        elif m.kind == "file":
            assert m.local_path is not None
            box.upload(m.local_path, m.remote_path, mode=m.mode, timeout=timeout)
        elif m.kind == "bytes":
            assert m.data is not None
            box.write_bytes(m.remote_path, m.data, mode=m.mode, timeout=timeout)

    if files:
        for remote_path, content in files.items():
            if isinstance(content, Path):
                box.upload(content, remote_path, timeout=timeout)
            elif isinstance(content, str):
                box.write_bytes(remote_path, content.encode("utf-8"), timeout=timeout)
            else:
                box.write_bytes(remote_path, bytes(content), timeout=timeout)


async def apply_mounts_async(
    box: AsyncSandboxInstance,
    mounts: Sequence[Mount],
    files: Optional[Mapping[str, bytes | str | Path]] = None,
    *,
    timeout: Optional[float] = None,
) -> None:
    """Apply `mounts` (and optional `files` dict) onto `box` asynchronously."""
    for m in mounts:
        if m.kind == "dir":
            assert m.local_path is not None
            await box.upload_dir(m.local_path, m.remote_path, exclude=m.exclude, clean=m.clean, timeout=timeout)
        elif m.kind == "file":
            assert m.local_path is not None
            await box.upload(m.local_path, m.remote_path, mode=m.mode, timeout=timeout)
        elif m.kind == "bytes":
            assert m.data is not None
            await box.write_bytes(m.remote_path, m.data, mode=m.mode, timeout=timeout)

    if files:
        for remote_path, content in files.items():
            if isinstance(content, Path):
                await box.upload(content, remote_path, timeout=timeout)
            elif isinstance(content, str):
                await box.write_bytes(remote_path, content.encode("utf-8"), timeout=timeout)
            else:
                await box.write_bytes(remote_path, bytes(content), timeout=timeout)
