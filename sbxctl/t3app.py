"""Answer T3 Code's "Add the backend at …?" prompt for a workspace sbx just paired.

T3 always asks before saving a backend from a `t3code://pair` link, and offers no API or setting
to skip it: saved environments are written only by its own window and encrypted with the Keychain.
So, with [t3] auto_confirm, sbx presses Confirm through the macOS accessibility API, only in the
prompt whose text names the exact origin of the workspace being paired.

The work is done by a small Swift helper (assets/t3confirm.swift), compiled on first use and cached.
It uses live accessibility handles: T3's window changes constantly (timers, titles), which breaks
AppleScript's name-path references. It needs Accessibility permission for the app that runs sbx
(T3 Code itself when an agent runs it; your terminal otherwise). Without it, you confirm by hand.
"""

from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path

from .config import STATE_DIR

SOURCE = Path(__file__).parents[1] / "src" / "plugins" / "t3" / "t3confirm.swift"


def _helper() -> Path | None:
    digest = hashlib.sha256(SOURCE.read_bytes()).hexdigest()[:12]
    binary = STATE_DIR / "bin" / f"t3confirm-{digest}"
    if binary.exists():
        return binary
    binary.parent.mkdir(parents=True, exist_ok=True)
    r = subprocess.run(["swiftc", "-O", str(SOURCE), "-o", str(binary)], capture_output=True, text=True, check=False)
    return binary if r.returncode == 0 else None


def confirm_pairing(origin: str, timeout: float = 45) -> str:
    """Press Confirm in T3's prompt for `origin`: "clicked", "not-found", "not-trusted" or an error."""
    helper = _helper()
    if helper is None:
        return "swiftc unavailable (install Xcode command line tools)"
    r = subprocess.run([str(helper), origin.rstrip("/"), str(int(timeout))],
                       capture_output=True, text=True, timeout=timeout + 30, check=False)
    out = r.stdout.strip()
    return "clicked" if out == "pressed" else (out or r.stderr.strip()[:200])
