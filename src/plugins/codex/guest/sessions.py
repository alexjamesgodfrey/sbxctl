#!/usr/bin/env python3
"""Codex's sessions, for the profile's knowledge store (see SessionSource in core/knowledge.ts).

stdin: {"<id>": "<updatedAt>"} for the sessions already stored. stdout: one JSON object per
session that is new or changed: what the person and Codex said, without tool calls."""
import glob, json, os, sys
from datetime import datetime, timezone

known = json.load(sys.stdin) if not sys.stdin.isatty() else {}
LIMIT = 2_000_000
# Root (the sandbox itself, T3) and each person. The variable is for tests.
HOMES = [h for pattern in os.environ.get("SBX_SESSION_HOMES", "/root:/home/*").split(":") for h in glob.glob(pattern)]

paths = [p for home in HOMES for p in glob.glob(os.path.join(home, ".codex/sessions/**/rollout-*.jsonl"), recursive=True)]
for path in sorted(paths):
    updated = datetime.fromtimestamp(os.path.getmtime(path), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    sid = created = cwd = ""
    turns, size = [], 0
    with open(path, encoding="utf-8", errors="replace") as lines:
        for line in lines:
            try:
                row = json.loads(line)
            except ValueError:
                continue
            payload = row.get("payload") if isinstance(row, dict) else None
            if not isinstance(payload, dict):
                continue
            if row.get("type") == "session_meta":
                sid = payload.get("id") or payload.get("session_id") or sid
                cwd = payload.get("cwd") or cwd
                created = payload.get("timestamp") or row.get("timestamp") or created
                if known.get(sid) == updated:
                    break
                continue
            if row.get("type") != "response_item" or payload.get("type") != "message" or payload.get("role") not in ("user", "assistant"):
                continue
            parts = payload.get("content") if isinstance(payload.get("content"), list) else []
            text = "\n\n".join(p.get("text", "") for p in parts if isinstance(p, dict) and isinstance(p.get("text"), str)).strip()
            # What Codex puts in the person's mouth (its environment, its instructions) is not a turn.
            if not text or text.startswith("<") or size > LIMIT:
                continue
            who = "User" if payload["role"] == "user" else "Codex"
            turns.append(f"## {who}\n\n{text}")
            size += len(text)
    sid = sid or os.path.basename(path)[len("rollout-") : -len(".jsonl")]
    if not turns or known.get(sid) == updated:
        continue
    first = turns[0].split("\n\n", 1)[1].strip().splitlines()[0]
    print(json.dumps({"id": sid, "title": first[:120], "updatedAt": updated, "createdAt": created, "cwd": cwd, "transcript": "\n\n".join(turns) + "\n"}))
