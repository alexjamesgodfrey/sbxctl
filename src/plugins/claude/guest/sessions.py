#!/usr/bin/env python3
"""Claude Code's sessions, for the profile's knowledge store (see SessionSource in core/knowledge.ts).

stdin: {"<id>": "<updatedAt>"} for the sessions already stored. stdout: one JSON object per
session that is new or changed: what the person and Claude said, without tool calls, and the
session file itself, which Claude Code can go on from."""
import glob, json, os, sys
from datetime import datetime, timezone

known = json.load(sys.stdin) if not sys.stdin.isatty() else {}
LIMIT = 2_000_000
# Root (the sandbox itself, T3) and each person. The variable is for tests.
HOMES = [h for pattern in os.environ.get("SBX_SESSION_HOMES", "/root:/home/*").split(":") for h in glob.glob(pattern)]


def said(content):
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n\n".join(p.get("text", "") for p in content if isinstance(p, dict) and p.get("type") == "text")
    return ""


for path in sorted(p for home in HOMES for p in glob.glob(os.path.join(home, ".claude/projects/*/*.jsonl"))):
    sid = os.path.basename(path)[: -len(".jsonl")]
    updated = datetime.fromtimestamp(os.path.getmtime(path), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if known.get(sid) == updated:
        continue
    title = created = cwd = ""
    with open(path, encoding="utf-8", errors="replace") as whole:
        native = whole.read(8_000_000)
        cut = bool(whole.read(1))
    turns, size = [], 0
    with open(path, encoding="utf-8", errors="replace") as lines:
        for line in lines:
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if not isinstance(row, dict):
                continue
            cwd = cwd or row.get("cwd") or ""
            if row.get("type") == "custom-title":
                title = row.get("customTitle") or title
            if row.get("type") not in ("user", "assistant") or row.get("isSidechain"):
                continue
            text = said((row.get("message") or {}).get("content")).strip()
            if not text or size > LIMIT:
                continue
            created = created or row.get("timestamp") or ""
            who = "User" if row["type"] == "user" else "Claude"
            turns.append(f"## {who}\n\n{text}")
            size += len(text)
    if not turns:
        continue
    first = turns[0].split("\n\n", 1)[1].strip().splitlines()[0]
    print(json.dumps({"id": sid, "title": title or first[:120], "updatedAt": updated, "createdAt": created, "cwd": cwd, "transcript": "\n\n".join(turns) + "\n", "native": native, **({"nativeCut": True} if cut else {})}))
