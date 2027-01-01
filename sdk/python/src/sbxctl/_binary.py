"""Resolve the command used to launch `sbx bridge --stdio`."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Optional

from .errors import SbxBinaryNotFoundError


def is_in_sandbox() -> bool:
    """Return True when running inside an sbx sandbox guest environment."""
    return Path("/run/sbx/config.json").is_file() or Path("/run/sbx/guest.json").is_file()


def _is_guest_cli(exe: str) -> bool:
    """Detect the stripped-down in-sandbox guest `sbx` CLI (which lacks `bridge`)."""
    p = Path(exe)
    if not p.is_file():
        return False
    try:
        proc = subprocess.run(
            [exe, "--help"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=5,
            check=False,
        )
        out = (proc.stdout + proc.stderr).decode("utf-8", errors="replace")
        if "sbx (inside a sandbox)" in out:
            return True
        if is_in_sandbox() and "bridge" not in out:
            return True
    except (OSError, subprocess.SubprocessError):
        return False
    return False


def _is_executable(path: Path) -> bool:
    return path.is_file() and (os.name == "nt" or os.access(path, os.X_OK))


def _find_dev_checkout(start: Path) -> Optional[Path]:
    """Walk ancestors of `start` looking for a source checkout (`src/cli.ts` + `package.json`)."""
    cur = start.resolve()
    for candidate in (cur, *cur.parents):
        cli = candidate / "src" / "cli.ts"
        pkg = candidate / "package.json"
        if cli.is_file() and pkg.is_file():
            return cli
    return None


def resolve_bridge_command(binary: Optional[str | Path] = None) -> list[str]:
    """Return argv to start the bridge subprocess, raising `SbxBinaryNotFoundError` if unavailable.

    Search order:
    1. Explicit `binary` argument (or `"bun /path/to/src/cli.ts"` if given a `.ts` file).
    2. `SBX_BIN` environment variable.
    3. Bundled binary inside package `_bin/sbx` (or `_bin/sbx.exe` on Windows).
    4. `sbx` or `sbxctl` found on `PATH`.
    5. Source checkout (`bun <repo>/src/cli.ts`), when running from the `sbxctl` repo with `bun` installed.
    """
    if binary is not None:
        raw = str(binary).strip()
        if not raw:
            raise SbxBinaryNotFoundError("explicit binary path must not be empty")
        p = Path(raw)
        if p.suffix == ".ts" and p.is_file():
            bun = shutil.which("bun")
            if not bun:
                raise SbxBinaryNotFoundError(f"cannot run {p}: `bun` was not found on PATH")
            return [bun, str(p), "bridge", "--stdio"]
        if p.exists() or os.sep in raw or (os.altsep and os.altsep in raw):
            if not _is_executable(p):
                raise SbxBinaryNotFoundError(f"sbx binary at {p} does not exist or is not executable")
            return [str(p), "bridge", "--stdio"]
        found = shutil.which(raw)
        if not found:
            raise SbxBinaryNotFoundError(f"sbx binary {raw!r} was not found on PATH")
        return [found, "bridge", "--stdio"]

    env_bin = os.environ.get("SBX_BIN", "").strip()
    if env_bin:
        return resolve_bridge_command(env_bin)

    bin_dir = Path(__file__).resolve().parent / "_bin"
    bundled_names = ("sbx.exe", "sbx") if os.name == "nt" else ("sbx",)
    for name in bundled_names:
        candidate = bin_dir / name
        if _is_executable(candidate):
            return [str(candidate), "bridge", "--stdio"]

    for name in ("sbx", "sbxctl"):
        on_path = shutil.which(name)
        if on_path:
            if _is_guest_cli(on_path):
                raise SbxBinaryNotFoundError(
                    f"{on_path} is the in-sandbox guest `sbx` CLI (it has no `bridge` subcommand). "
                    "Pass `control_url=...` (or set `SBX_CONTROL_URL`) to connect over HTTP, "
                    "or set `SBX_BIN` / `binary=` to a full `sbx` CLI binary."
                )
            return [on_path, "bridge", "--stdio"]

    bun = shutil.which("bun")
    if bun:
        # Look upward from both the package source path (editable/PYTHONPATH installs) and CWD.
        for origin in (Path(__file__).resolve(), Path.cwd()):
            cli_ts = _find_dev_checkout(origin)
            if cli_ts is not None:
                return [bun, str(cli_ts), "bridge", "--stdio"]

    raise SbxBinaryNotFoundError(
        "could not locate `sbx` binary: install a wheel with bundled `_bin/sbx`, set `SBX_BIN`, "
        "put `sbx` on PATH, or run from a source checkout with `bun` installed"
    )
