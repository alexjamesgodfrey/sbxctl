#!/usr/bin/env python3
"""Take a stored Claude Code session back (stdin: {"id", "cwd", "native"}): its transcript goes
where Claude Code looks for the sessions of that directory. The format is Claude Code's own and
may change between its versions."""
import json, os, re, sys

got = json.load(sys.stdin)
sid, cwd = str(got["id"]), str(got["cwd"])
if not re.fullmatch(r"[A-Za-z0-9._-]+", sid):
    sys.exit(f"not a session id: {sid!r}")
home = os.environ.get("SBX_SESSION_HOME", "/root")
folder = os.path.join(home, ".claude", "projects", re.sub(r"[^A-Za-z0-9]", "-", cwd))
os.makedirs(folder, exist_ok=True)
with open(os.path.join(folder, sid + ".jsonl"), "w", encoding="utf-8") as out:
    out.write(got["native"])
print(f"in {cwd}: claude --resume {sid}")
