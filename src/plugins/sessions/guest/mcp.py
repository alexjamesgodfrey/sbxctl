#!/usr/bin/env python3
"""An MCP server (stdio) for the sessions sbx put in this sandbox: earlier work on this repo,
from other sandboxes and other people, as plain files under /var/lib/sbx/knowledge/sessions.

It reads files and nothing else: no network, no credentials. `index.jsonl` there has one line
per session; `<file>` in each line is its transcript, next to it."""
import json, os, sys

ROOT = os.environ.get("SBX_SESSIONS_DIR", "/var/lib/sbx/knowledge/sessions")


def entries():
    try:
        with open(os.path.join(ROOT, "index.jsonl"), encoding="utf-8") as lines:
            return [json.loads(line) for line in lines if line.strip()]
    except (OSError, ValueError):
        return []


def body(entry):
    path = os.path.realpath(os.path.join(ROOT, entry.get("file", "")))
    if not path.startswith(os.path.realpath(ROOT) + os.sep):
        return ""
    try:
        with open(path, encoding="utf-8", errors="replace") as text:
            return text.read()
    except OSError:
        return ""


def brief(entry):
    return {k: entry.get(k, "") for k in ("id", "title", "harness", "sandbox", "person", "updatedAt")}


def search(query, limit=20):
    words = [w for w in str(query).lower().split() if w]
    found = []
    for entry in entries():
        text = body(entry)
        low = (entry.get("title", "") + "\n" + text).lower()
        if not words or not all(w in low for w in words):
            continue
        at = text.lower().find(words[0])
        found.append({**brief(entry), "snippet": " ".join(text[max(0, at - 80) : at + 200].split()) if at >= 0 else ""})
        if len(found) >= limit:
            break
    return found


def read(session, max_chars=60000):
    matches = [e for e in entries() if e.get("id") == session] or [e for e in entries() if str(e.get("id", "")).startswith(str(session))]
    if len(matches) != 1:
        return {"error": f"{len(matches)} sessions match {session!r}; search_sessions lists ids"}
    text = body(matches[0])
    return {**brief(matches[0]), "transcript": text[:max_chars], "truncated": len(text) > max_chars}


TOOLS = [
    {
        "name": "search_sessions",
        "description": "Find earlier agent sessions about this repository (from other sandboxes and people) whose title or transcript has every word of the query. An empty query lists the newest.",
        "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}, "limit": {"type": "integer"}}, "required": ["query"]},
    },
    {
        "name": "read_session",
        "description": "Read one earlier session's transcript by its id (or the start of it): what was asked and answered, without tool calls.",
        "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}, "max_chars": {"type": "integer"}}, "required": ["id"]},
    },
]


def answer(request):
    method, params = request.get("method"), request.get("params") or {}
    if method == "initialize":
        return {"protocolVersion": params.get("protocolVersion", "2024-11-05"), "capabilities": {"tools": {}}, "serverInfo": {"name": "sbx-sessions", "version": "1"}}
    if method == "tools/list":
        return {"tools": TOOLS}
    if method == "tools/call":
        args = params.get("arguments") or {}
        if params.get("name") == "search_sessions":
            result = search(args.get("query", ""), int(args.get("limit") or 20))
        elif params.get("name") == "read_session":
            result = read(args.get("id", ""), int(args.get("max_chars") or 60000))
        else:
            raise ValueError(f"no tool {params.get('name')!r}")
        return {"content": [{"type": "text", "text": json.dumps(result, indent=1)}]}
    if method == "ping":
        return {}
    raise ValueError(f"no method {method!r}")


for line in sys.stdin:
    try:
        request = json.loads(line)
    except ValueError:
        continue
    if not isinstance(request, dict) or "id" not in request:
        continue  # a notification: nothing to answer
    try:
        reply = {"jsonrpc": "2.0", "id": request["id"], "result": answer(request)}
    except Exception as error:  # the client is told, the server goes on
        reply = {"jsonrpc": "2.0", "id": request["id"], "error": {"code": -32601 if "no method" in str(error) else -32602, "message": str(error)}}
    sys.stdout.write(json.dumps(reply) + "\n")
    sys.stdout.flush()
