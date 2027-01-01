#!/usr/bin/env python3
"""Build a self-contained PEP 427 platform wheel for `sbxctl` bundling an `sbx` binary."""

from __future__ import annotations

import argparse
import base64
import hashlib
import re
import tarfile
import zipfile
from io import BytesIO
from pathlib import Path

SDK_ROOT = Path(__file__).resolve().parent.parent
SRC_PKG = SDK_ROOT / "src" / "sbxctl"
REPO_ROOT = SDK_ROOT.parent.parent

TARGET_PLATFORM_TAGS = {
    "linux-x64": "manylinux_2_17_x86_64.manylinux2014_x86_64",
    "linux-arm64": "manylinux_2_17_aarch64.manylinux2014_aarch64",
    "darwin-arm64": "macosx_11_0_arm64",
    "darwin-x64": "macosx_10_15_x86_64",
}


def _read_version() -> str:
    text = (SRC_PKG / "_version.py").read_text(encoding="utf-8")
    m = re.search(r'^__version__\s*=\s*["\']([^"\']+)["\']', text, re.M)
    if not m:
        raise RuntimeError("could not find __version__ in _version.py")
    return m.group(1)


def _read_dependencies() -> list[str]:
    pyproject = SDK_ROOT / "pyproject.toml"
    raw = pyproject.read_text(encoding="utf-8")
    try:
        import tomllib

        data = tomllib.loads(raw)
        deps = data.get("project", {}).get("dependencies", [])
        return [str(d) for d in deps]
    except ModuleNotFoundError:
        m = re.search(r'^dependencies\s*=\s*\[(.*?)\]', raw, re.M | re.S)
        if not m:
            return []
        return re.findall(r'["\']([^"\']+)["\']', m.group(1))


def _metadata_text(version: str) -> str:
    readme_file = SDK_ROOT / "README.md"
    readme_body = readme_file.read_text(encoding="utf-8") if readme_file.is_file() else ""
    metadata_lines = [
        "Metadata-Version: 2.1",
        "Name: sbxctl",
        f"Version: {version}",
        "Summary: Python SDK for sbxctl: programmatic sandboxes, warm pools, snapshots, and remote functions",
        "Requires-Python: >=3.10",
        "License: MIT",
        *(f"Requires-Dist: {dep}" for dep in _read_dependencies()),
    ]
    if readme_body:
        metadata_lines.append("Description-Content-Type: text/markdown")
        return "\n".join(metadata_lines) + "\n\n" + readme_body
    return "\n".join(metadata_lines) + "\n"


def _record_digest(data: bytes) -> str:
    digest = hashlib.sha256(data).digest()
    encoded = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return f"sha256={encoded}"


def build_wheel(
    *,
    binary_path: Path,
    target: str | None = None,
    platform_tag: str | None = None,
    out_dir: Path | None = None,
) -> Path:
    if not binary_path.is_file():
        raise FileNotFoundError(f"sbx binary not found: {binary_path}")

    resolved_tag = platform_tag
    if not resolved_tag:
        if target and target in TARGET_PLATFORM_TAGS:
            resolved_tag = TARGET_PLATFORM_TAGS[target]
        else:
            for k, v in TARGET_PLATFORM_TAGS.items():
                if k in binary_path.name:
                    resolved_tag = v
                    break
    if not resolved_tag:
        raise ValueError("specify --target or --platform-tag (could not infer platform tag from binary filename)")

    version = _read_version()
    dest_dir = out_dir or (SDK_ROOT / "dist")
    dest_dir.mkdir(parents=True, exist_ok=True)
    wheel_name = f"sbxctl-{version}-py3-none-{resolved_tag}.whl"
    wheel_path = dest_dir / wheel_name

    dist_info = f"sbxctl-{version}.dist-info"
    records: list[str] = []

    def add_bytes(zf: zipfile.ZipFile, arcname: str, data: bytes, mode: int = 0o644) -> None:
        info = zipfile.ZipInfo(arcname, date_time=(2026, 1, 1, 0, 0, 0))
        info.create_system = 3  # UNIX permissions preserved cleanly by pip/uv
        info.external_attr = (0o100000 | mode) << 16
        zf.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED)
        records.append(f"{arcname},{_record_digest(data)},{len(data)}")

    with zipfile.ZipFile(wheel_path, "w") as zf:
        for path in sorted(SRC_PKG.rglob("*")):
            if not path.is_file():
                continue
            if "__pycache__" in path.parts or path.suffix in (".pyc", ".pyo"):
                continue
            rel = path.relative_to(SRC_PKG)
            if rel.parts[0] == "_bin":
                continue
            add_bytes(zf, f"sbxctl/{rel.as_posix()}", path.read_bytes(), mode=0o644)

        bin_name = "sbx.exe" if "win" in resolved_tag else "sbx"
        add_bytes(zf, f"sbxctl/_bin/{bin_name}", binary_path.read_bytes(), mode=0o755)

        add_bytes(zf, f"{dist_info}/METADATA", _metadata_text(version).encode("utf-8"))

        tags = resolved_tag.split(".")
        wheel_meta = [
            "Wheel-Version: 1.0",
            "Generator: sbxctl-build-wheel",
            "Root-Is-Purelib: false",
            *(f"Tag: py3-none-{t}" for t in tags),
        ]
        add_bytes(zf, f"{dist_info}/WHEEL", ("\n".join(wheel_meta) + "\n").encode("utf-8"))
        add_bytes(zf, f"{dist_info}/top_level.txt", b"sbxctl\n")

        records.append(f"{dist_info}/RECORD,,")
        info = zipfile.ZipInfo(f"{dist_info}/RECORD", date_time=(2026, 1, 1, 0, 0, 0))
        info.create_system = 3
        info.external_attr = (0o100644) << 16
        zf.writestr(info, ("\n".join(records) + "\n").encode("utf-8"), compress_type=zipfile.ZIP_DEFLATED)

    return wheel_path


def build_sdist(*, out_dir: Path | None = None) -> Path:
    """Build a PEP 517 source distribution tarball (`sbxctl-<version>.tar.gz`)."""
    version = _read_version()
    dest_dir = out_dir or (SDK_ROOT / "dist")
    dest_dir.mkdir(parents=True, exist_ok=True)
    top = f"sbxctl-{version}"
    sdist_path = dest_dir / f"{top}.tar.gz"

    def add_tar_bytes(tf: tarfile.TarFile, relpath: str, data: bytes, mode: int = 0o644) -> None:
        info = tarfile.TarInfo(name=f"{top}/{relpath}")
        info.size = len(data)
        info.mode = mode
        info.mtime = 1767225600  # 2026-01-01T00:00:00Z
        info.uid = 0
        info.gid = 0
        info.uname = ""
        info.gname = ""
        tf.addfile(info, BytesIO(data))

    with tarfile.open(sdist_path, "w:gz", format=tarfile.PAX_FORMAT) as tf:
        add_tar_bytes(tf, "PKG-INFO", _metadata_text(version).encode("utf-8"))
        for fname in ("pyproject.toml", "README.md", "LICENSE"):
            fpath = SDK_ROOT / fname
            if fpath.is_file():
                add_tar_bytes(tf, fname, fpath.read_bytes())
        for path in sorted(SRC_PKG.rglob("*")):
            if not path.is_file():
                continue
            if "__pycache__" in path.parts or path.suffix in (".pyc", ".pyo"):
                continue
            rel = path.relative_to(SRC_PKG)
            if rel.parts[0] == "_bin":
                continue
            add_tar_bytes(tf, f"src/sbxctl/{rel.as_posix()}", path.read_bytes())

    return sdist_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build a platform wheel bundling an sbx executable, or an sdist tarball")
    parser.add_argument("--binary", type=Path, help="Path to compiled sbx binary (default: repo dist/sbx-<target>)")
    parser.add_argument("--target", choices=sorted(TARGET_PLATFORM_TAGS), help="sbx target name")
    parser.add_argument("--platform-tag", help="Explicit PEP 427 wheel platform tag")
    parser.add_argument("--sdist", action="store_true", help="Build a PEP 517 source distribution tarball instead of a wheel")
    parser.add_argument("--out-dir", type=Path, help="Output directory (default: sdk/python/dist)")
    args = parser.parse_args(argv)

    if args.sdist:
        sdist = build_sdist(out_dir=args.out_dir)
        print(sdist)
        return 0

    binary = args.binary
    if binary is None:
        if not args.target:
            parser.error("pass either --binary, --target, or --sdist")
        binary = REPO_ROOT / "dist" / f"sbx-{args.target}"

    wheel = build_wheel(
        binary_path=binary,
        target=args.target,
        platform_tag=args.platform_tag,
        out_dir=args.out_dir,
    )
    print(wheel)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
