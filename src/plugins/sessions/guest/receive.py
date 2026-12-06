#!/usr/bin/env python3
"""Put the sessions sbx hands over (stdin: {"files": {"<relative path>": "<text>"}}) under
/var/lib/sbx/knowledge/sessions, in place of what was there. Readable by everyone in the sandbox."""
import json, os, shutil, sys

ROOT = os.environ.get("SBX_SESSIONS_DIR", "/var/lib/sbx/knowledge/sessions")
files = json.load(sys.stdin).get("files", {})
fresh = ROOT + ".new"
shutil.rmtree(fresh, ignore_errors=True)
os.makedirs(fresh, mode=0o755)
for name, text in files.items():
    path = os.path.realpath(os.path.join(fresh, name))
    if not path.startswith(os.path.realpath(fresh) + os.sep):
        continue
    os.makedirs(os.path.dirname(path), mode=0o755, exist_ok=True)
    with open(path, "w", encoding="utf-8") as out:
        out.write(text)
    os.chmod(path, 0o644)
shutil.rmtree(ROOT, ignore_errors=True)
os.makedirs(os.path.dirname(ROOT), exist_ok=True)
os.rename(fresh, ROOT)
print(len(files))
