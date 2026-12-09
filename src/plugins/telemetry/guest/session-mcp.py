#!/usr/bin/env python3
"""An MCP server (stdio) for the control-plane Session Search API: full-text search,
listing, and reading of indexed coding-agent session transcripts across sandboxes,
harnesses, branches, and teammates."""
from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

BASE_URL = os.environ.get("SBX_SESSION_SEARCH_URL", "").strip().rstrip("/")
TOKEN_FILE = os.environ.get("SBX_TELEMETRY_TOKEN_FILE", "/run/sbx/telemetry/token")
DIRECT_TOKEN = os.environ.get("SBX_SESSION_SEARCH_TOKEN", "").strip()


def read_token() -> tuple[str | None, str | None]:
    if DIRECT_TOKEN:
        return DIRECT_TOKEN, None
    try:
        with open(TOKEN_FILE, "r", encoding="utf-8") as f:
            tok = f.read().strip()
        return (tok, None) if tok else (None, f"telemetry token file {TOKEN_FILE} is empty")
    except PermissionError:
        return None, f"permission denied reading {TOKEN_FILE}; session search requires root or SBX_SESSION_SEARCH_TOKEN"
    except OSError as err:
        return None, f"cannot read telemetry token from {TOKEN_FILE}: {err.strerror or err}"


def api_get(path: str, params: dict[str, Any] | None = None) -> Any:
    if not BASE_URL:
        return {"error": "SBX_SESSION_SEARCH_URL is not configured (set [telemetry] url or [control] url)"}
    token, tok_err = read_token()
    if not token:
        return {"error": tok_err or "missing session search bearer token"}
    qs = ""
    if params:
        clean = {k: str(v) for k, v in params.items() if v is not None and str(v).strip() != ""}
        if clean:
            qs = "?" + urllib.parse.urlencode(clean)
    url = f"{BASE_URL}{path}{qs}"
    req = urllib.request.Request(
        url,
        method="GET",
        headers={
            "accept": "application/json",
            "authorization": f"Bearer {token}",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=20.0) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as err:
        body = ""
        try:
            body = err.read().decode("utf-8", errors="replace").strip()
        except Exception:
            pass
        if body:
            try:
                parsed = json.loads(body)
                if isinstance(parsed, dict) and "error" in parsed:
                    return parsed
            except ValueError:
                pass
        return {"error": f"control plane returned HTTP {err.code}" + (f": {body[:240]}" if body else "")}
    except urllib.error.URLError as err:
        return {"error": f"could not reach control plane at {BASE_URL}: {err.reason}"}
    except Exception as err:
        return {"error": f"session search request failed: {err}"}


def search_sessions(args: dict[str, Any]) -> Any:
    q = str(args.get("query") or "").strip()
    if not q:
        return {"error": "query is required"}
    return api_get(
        "/v1/sessions/search",
        {
            "q": q,
            "repo": args.get("repo"),
            "person": args.get("person"),
            "sandbox": args.get("sandbox"),
            "harness": args.get("harness"),
            "branch": args.get("branch"),
            "since": args.get("since"),
            "limit": args.get("limit") if args.get("limit") is not None else 20,
        },
    )


def list_sessions(args: dict[str, Any]) -> Any:
    return api_get(
        "/v1/sessions",
        {
            "repo": args.get("repo"),
            "person": args.get("person"),
            "sandbox": args.get("sandbox"),
            "harness": args.get("harness"),
            "branch": args.get("branch"),
            "since": args.get("since"),
            "limit": args.get("limit") if args.get("limit") is not None else 20,
        },
    )


def read_session(args: dict[str, Any]) -> Any:
    sid = str(args.get("id") or "").strip()
    if not sid:
        return {"error": "id is required"}
    quoted = urllib.parse.quote(sid, safe="")
    return api_get(
        f"/v1/sessions/{quoted}",
        {
            "sandbox": args.get("sandbox"),
            "harness": args.get("harness"),
            "maxChars": args.get("max_chars") if args.get("max_chars") is not None else 60000,
        },
    )


TOOLS = [
    {
        "name": "search_sessions",
        "description": "Full-text search across indexed coding-agent session transcripts in this profile (across sandboxes, harnesses, branches, and teammates).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Search terms or quoted phrases"},
                "repo": {"type": "string", "description": "Filter by repo (owner/name or git URL)"},
                "person": {"type": "string", "description": "Filter by sandbox owner"},
                "sandbox": {"type": "string", "description": "Filter by sandbox name"},
                "harness": {"type": "string", "description": "Filter by harness (claude, codex, opencode, t3, antigravity)"},
                "branch": {"type": "string", "description": "Filter by git branch"},
                "since": {"type": "string", "description": "Only sessions updated since ISO timestamp or relative duration (e.g. 2h, 7d)"},
                "limit": {"type": "integer", "description": "Max results (1-100, default 20)"},
            },
            "required": ["query"],
        },
    },
    {
        "name": "list_sessions",
        "description": "List indexed coding-agent sessions in this profile, newest first, optionally filtered by repo, person, sandbox, harness, branch, or time.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo": {"type": "string"},
                "person": {"type": "string"},
                "sandbox": {"type": "string"},
                "harness": {"type": "string"},
                "branch": {"type": "string"},
                "since": {"type": "string"},
                "limit": {"type": "integer"},
            },
        },
    },
    {
        "name": "read_session",
        "description": "Read the full transcript of an indexed session by its id (or unique id prefix).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "id": {"type": "string", "description": "Session id or unique prefix"},
                "sandbox": {"type": "string", "description": "Optional sandbox name to disambiguate"},
                "harness": {"type": "string", "description": "Optional harness name to disambiguate"},
                "max_chars": {"type": "integer", "description": "Maximum transcript characters to return (default 60000)"},
            },
            "required": ["id"],
        },
    },
]


def answer(request: dict[str, Any]) -> dict[str, Any]:
    method = request.get("method")
    params = request.get("params") or {}
    if method == "initialize":
        return {
            "protocolVersion": params.get("protocolVersion", "2024-11-05"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "sbx-session-search", "version": "1"},
        }
    if method == "tools/list":
        return {"tools": TOOLS}
    if method == "tools/call":
        args = params.get("arguments") or {}
        if not isinstance(args, dict):
            raise ValueError("arguments must be an object")
        name = params.get("name")
        if name == "search_sessions":
            result = search_sessions(args)
        elif name == "list_sessions":
            result = list_sessions(args)
        elif name == "read_session":
            result = read_session(args)
        else:
            raise ValueError(f"no tool {name!r}")
        return {"content": [{"type": "text", "text": json.dumps(result, indent=1)}]}
    if method == "ping":
        return {}
    raise ValueError(f"no method {method!r}")


def main() -> int:
    for line in sys.stdin:
        try:
            request = json.loads(line)
        except ValueError:
            continue
        if not isinstance(request, dict) or "id" not in request:
            continue
        try:
            reply: dict[str, Any] = {"jsonrpc": "2.0", "id": request["id"], "result": answer(request)}
        except Exception as error:
            reply = {
                "jsonrpc": "2.0",
                "id": request["id"],
                "error": {
                    "code": -32601 if "no method" in str(error) else -32602,
                    "message": str(error),
                },
            }
        sys.stdout.write(json.dumps(reply) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
