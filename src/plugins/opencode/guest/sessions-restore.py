#!/usr/bin/env python3
"""Take a stored OpenCode session back (stdin: {"id", "cwd", "native"}) with OpenCode's own import."""
import json, os, subprocess, sys, tempfile

got = json.load(sys.stdin)
with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as out:
    out.write(got["native"])
try:
    done = subprocess.run(["opencode", "session", "import", "--directory", got["cwd"], out.name], cwd=got["cwd"], capture_output=True, text=True, timeout=90)
finally:
    os.unlink(out.name)
if done.returncode != 0:
    sys.exit((done.stderr or done.stdout).strip().splitlines()[-1] if (done.stderr or done.stdout).strip() else "opencode session import failed")
print(f"in {got['cwd']}: opencode -s {got['id']}")
