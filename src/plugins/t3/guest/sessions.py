#!/usr/bin/env python3
"""T3's threads, for the profile's knowledge store (see SessionSource in core/knowledge.ts).

stdin: {"<id>": "<updatedAt>"} for the threads already stored. stdout: one JSON object per
thread that is new or changed, with what `t3 thread show` prints for it."""
import glob, json, os, subprocess, sys

known = json.load(sys.stdin) if not sys.stdin.isatty() else {}
BASE = ["--base-dir", "/root/.t3"]


def t3(*args):
    done = subprocess.run(["t3", *args, *BASE], capture_output=True, text=True, timeout=60)
    return done.stdout if done.returncode == 0 else None


seen = set()
for project in dict.fromkeys([os.environ.get("SBX_WORKDIR", "")] + sorted(p.rstrip("/") for p in glob.glob("/work/*/"))):
    if not project:
        continue
    try:
        threads = json.loads(t3("thread", "list", "--json", "--project", project) or "[]")
    except ValueError:
        continue
    for thread in threads:
        tid = thread.get("threadId")
        updated = thread.get("updatedAt") or thread.get("createdAt") or ""
        if not tid or tid in seen or known.get(tid) == updated:
            continue
        seen.add(tid)
        shown = t3("thread", "show", tid, "--messages", "1000")
        if not shown or not shown.strip():
            continue
        print(json.dumps({"id": tid, "title": thread.get("title") or tid, "updatedAt": updated, "createdAt": thread.get("createdAt") or "", "cwd": project, "transcript": shown}))
