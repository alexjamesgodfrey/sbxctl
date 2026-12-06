#!/usr/bin/env python3
"""OpenCode's sessions, for the profile's knowledge store (see SessionSource in core/knowledge.ts).

stdin: {"<id>": "<updatedAt>"} for the sessions already stored. stdout: one JSON object per
session that is new or changed: what the person and OpenCode said, and OpenCode's own export of
it, which `opencode session import` takes back."""
import glob, json, os, subprocess, sys
from datetime import datetime, timezone

known = json.load(sys.stdin) if not sys.stdin.isatty() else {}
LIMIT = 2_000_000


def opencode(cwd, *args):
    done = subprocess.run(["opencode", *args], cwd=cwd, capture_output=True, text=True, timeout=90)
    return done.stdout if done.returncode == 0 else None


def when(ms):
    return datetime.fromtimestamp(ms / 1000, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if isinstance(ms, (int, float)) else ""


seen = set()
# OpenCode lists the sessions of the directory it is asked from: the repos.
for project in dict.fromkeys([os.environ.get("SBX_WORKDIR", "")] + sorted(p.rstrip("/") for p in glob.glob("/work/*/"))):
    if not project or not os.path.isdir(project):
        continue
    try:
        listed = json.loads(opencode(project, "session", "list", "--format", "json", "-n", "200") or "[]")
    except ValueError:
        continue
    for session in listed:
        sid, updated = session.get("id"), when(session.get("updated"))
        if not sid or sid in seen or known.get(sid) == updated:
            continue
        seen.add(sid)
        native = opencode(project, "session", "export", sid)
        try:
            exported = json.loads(native or "")
        except ValueError:
            continue
        turns, size = [], 0
        for message in exported.get("messages", []):
            kind = message.get("type")
            if kind == "user":
                said = message.get("text") or ""
            elif kind == "assistant":
                said = "\n\n".join(p.get("text", "") for p in message.get("content") or [] if isinstance(p, dict) and p.get("type") == "text" and isinstance(p.get("text"), str))
            else:
                continue
            said = said.strip()
            if not said or size > LIMIT:
                continue
            turns.append(f"## {'User' if kind == 'user' else 'OpenCode'}\n\n{said}")
            size += len(said)
        if not turns:
            continue
        first = turns[0].split("\n\n", 1)[1].strip().splitlines()[0]
        print(json.dumps({"id": sid, "title": first[:120], "updatedAt": updated, "createdAt": when(session.get("created")), "cwd": session.get("directory") or project, "transcript": "\n\n".join(turns) + "\n", "native": native}))
