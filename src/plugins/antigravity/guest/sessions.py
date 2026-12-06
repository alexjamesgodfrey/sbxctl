#!/usr/bin/env python3
"""Antigravity's conversations, for the profile's knowledge store (see SessionSource in
core/knowledge.ts): from its own log of each (transcript.jsonl), in T3's profile for it and in
each account's ~/.gemini.

stdin: {"<id>": "<updatedAt>"} for the conversations already stored. stdout: one JSON object
per conversation that is new or changed: what the person and Antigravity said. Antigravity has
no way to take a conversation back, so nothing else of it is kept."""
import glob, json, os, re, sys
from datetime import datetime, timezone

known = json.load(sys.stdin) if not sys.stdin.isatty() else {}
LIMIT = 2_000_000
# Where conversations are kept; the variable is for tests.
ROOTS = os.environ.get("SBX_SESSION_ROOTS", "/root/.t3/userdata/providers/antigravity/*/antigravity-acp:/root/.gemini/antigravity-cli:/home/*/.gemini/antigravity-cli").split(":")

for path in sorted(p for root in ROOTS for p in glob.glob(os.path.join(root, "brain/*/.system_generated/logs/transcript.jsonl"))):
    sid = path.split("/brain/")[1].split("/")[0]
    updated = datetime.fromtimestamp(os.path.getmtime(path), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if known.get(sid) == updated:
        continue
    created = ""
    turns, size = [], 0
    with open(path, encoding="utf-8", errors="replace") as lines:
        for line in lines:
            try:
                step = json.loads(line)
            except ValueError:
                continue
            if not isinstance(step, dict) or not isinstance(step.get("content"), str):
                continue
            who = "User" if step.get("type") == "USER_INPUT" else "Antigravity" if step.get("source") == "MODEL" else ""
            said = step["content"].strip()
            if who == "User":
                # Antigravity wraps what the person wrote, and adds what they did not write after it.
                asked = re.search(r"<USER_REQUEST>(.*?)</USER_REQUEST>", said, re.S)
                said = (asked.group(1) if asked else said).strip()
            if not who or not said or size > LIMIT:
                continue
            created = created or step.get("created_at") or ""
            turns.append(f"## {who}\n\n{said}")
            size += len(said)
    if not any(t.startswith("## User") for t in turns):
        continue
    first = next(t for t in turns if t.startswith("## User")).split("\n\n", 1)[1].strip().splitlines()[0]
    print(json.dumps({"id": sid, "title": first[:120], "updatedAt": updated, "createdAt": created, "transcript": "\n\n".join(turns) + "\n"}))
