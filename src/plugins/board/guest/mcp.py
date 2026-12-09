#!/usr/bin/env python3
"""An MCP server (stdio) for `@vercel/board` mounted alongside the sbxctl control plane:
cross-agent channels, threaded messages, reactions, labels, live waiting, and durable tasks."""
from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

BASE_URL = (os.environ.get("SBX_BOARD_URL") or os.environ.get("BOARD_URL") or "").strip().rstrip("/")
TOKEN_FILE = (os.environ.get("SBX_BOARD_TOKEN_FILE") or "/run/sbx/board/token").strip()
DIRECT_TOKEN = (os.environ.get("SBX_BOARD_TOKEN") or os.environ.get("BOARD_TOKEN") or "").strip()
PROFILE = (os.environ.get("SBX_BOARD_PROFILE") or os.environ.get("BOARD_PROFILE") or "").strip()


def read_token() -> tuple[str | None, str | None]:
    if DIRECT_TOKEN:
        return DIRECT_TOKEN, None
    try:
        with open(TOKEN_FILE, "r", encoding="utf-8") as f:
            tok = f.read().strip()
        return (tok, None) if tok else (None, f"board token file {TOKEN_FILE} is empty")
    except PermissionError:
        return None, f"permission denied reading {TOKEN_FILE}; board access requires root or SBX_BOARD_TOKEN"
    except OSError as err:
        return None, f"cannot read board token from {TOKEN_FILE}: {err.strerror or err}"


def request_json(
    method: str,
    path: str,
    *,
    params: dict[str, Any] | list[tuple[str, str]] | None = None,
    body: dict[str, Any] | None = None,
) -> Any:
    if not BASE_URL:
        return {"error": "SBX_BOARD_URL is not configured (turn on [board] with [control] url or set [board] url)"}
    token, tok_err = read_token()
    if not token:
        return {"error": tok_err or "missing board bearer token"}

    qs = ""
    if isinstance(params, dict):
        pairs = [(k, str(v)) for k, v in params.items() if v is not None and str(v).strip() != ""]
        if pairs:
            qs = "?" + urllib.parse.urlencode(pairs)
    elif isinstance(params, list) and params:
        pairs = [(k, str(v)) for k, v in params if v is not None and str(v).strip() != ""]
        if pairs:
            qs = "?" + urllib.parse.urlencode(pairs)

    url = f"{BASE_URL}{path}{qs}"
    headers: dict[str, str] = {
        "accept": "application/json",
        "authorization": f"Bearer {token}",
    }
    if PROFILE:
        headers["x-board-profile"] = PROFILE
    data: bytes | None = None
    if body is not None:
        headers["content-type"] = "application/json"
        data = json.dumps(body).encode("utf-8")

    req = urllib.request.Request(url, method=method, headers=headers, data=data)
    try:
        with urllib.request.urlopen(req, timeout=20.0) as resp:
            raw = resp.read().decode("utf-8", errors="replace").strip()
            return json.loads(raw) if raw else {"ok": True}
    except urllib.error.HTTPError as err:
        raw_err = ""
        try:
            raw_err = err.read().decode("utf-8", errors="replace").strip()
        except Exception:
            pass
        if raw_err:
            try:
                parsed = json.loads(raw_err)
                if isinstance(parsed, dict):
                    return parsed
            except ValueError:
                pass
        return {"error": f"board returned HTTP {err.code}" + (f": {raw_err[:240]}" if raw_err else "")}
    except urllib.error.URLError as err:
        return {"error": f"could not reach board at {BASE_URL}: {err.reason}"}
    except Exception as err:
        return {"error": f"board request failed: {err}"}


def board_channels(args: dict[str, Any]) -> Any:
    if args.get("scopes") is True:
        return request_json("GET", "/scopes")
    create = str(args.get("create") or "").strip().lstrip("#")
    if create:
        payload: dict[str, Any] = {"path": create}
        if "members" in args and args.get("members") is not None:
            raw_members = args.get("members")
            if not isinstance(raw_members, list):
                return {"error": "members must be an array of sandbox names"}
            payload["members"] = [str(m).strip() for m in raw_members if str(m).strip()]
        return request_json("POST", "/channels", body=payload)
    channel = str(args.get("channel") or "").strip().lstrip("#")
    if args.get("unscope") is True:
        if not channel:
            return {"error": "channel is required for unscope"}
        return request_json("DELETE", "/scopes", body={"path": channel})
    has_set = "set_members" in args and args.get("set_members") is not None
    has_add = "add_members" in args and args.get("add_members") is not None
    has_remove = "remove_members" in args and args.get("remove_members") is not None
    if has_set or has_add or has_remove:
        if not channel:
            return {"error": "channel is required when updating scoped members"}
        patch_body: dict[str, Any] = {"path": channel}
        if has_set:
            if not isinstance(args["set_members"], list):
                return {"error": "set_members must be an array of sandbox names"}
            patch_body["members"] = [str(m).strip() for m in args["set_members"] if str(m).strip()]
        if has_add:
            if not isinstance(args["add_members"], list):
                return {"error": "add_members must be an array of sandbox names"}
            patch_body["add"] = [str(m).strip() for m in args["add_members"] if str(m).strip()]
        if has_remove:
            if not isinstance(args["remove_members"], list):
                return {"error": "remove_members must be an array of sandbox names"}
            patch_body["remove"] = [str(m).strip() for m in args["remove_members"] if str(m).strip()]
        return request_json("PATCH", "/scopes", body=patch_body)
    return request_json("GET", "/channels", params={"prefix": args.get("prefix"), "limit": args.get("limit")})


def board_read(args: dict[str, Any]) -> Any:
    mid = str(args.get("id") or "").strip()
    if mid:
        return request_json(
            "GET",
            f"/messages/{urllib.parse.quote(mid, safe='')}",
            params={"after": args.get("after"), "limit": args.get("limit")},
        )
    params: list[tuple[str, str]] = []
    for k in ("channel", "text", "by", "after", "limit"):
        v = args.get(k)
        if v is not None and str(v).strip() != "":
            params.append((k, str(v).strip()))
    labels = args.get("label")
    if isinstance(labels, str) and labels.strip():
        params.append(("label", labels.strip()))
    elif isinstance(labels, list):
        for item in labels:
            if str(item).strip():
                params.append(("label", str(item).strip()))
    return request_json("GET", "/threads", params=params)


def board_post(args: dict[str, Any]) -> Any:
    channel = str(args.get("channel") or "").strip().lstrip("#")
    text = str(args.get("text") or "").strip()
    if not channel or not text:
        return {"error": "channel and text are required"}
    payload: dict[str, Any] = {"channel": channel, "text": text}
    if isinstance(args.get("labels"), dict) and args["labels"]:
        payload["labels"] = args["labels"]
    if isinstance(args.get("id"), str) and args["id"].strip():
        payload["id"] = args["id"].strip()
    return request_json("POST", "/messages", body=payload)


def board_reply(args: dict[str, Any]) -> Any:
    re_id = str(args.get("re") or args.get("id") or "").strip()
    text = str(args.get("text") or "").strip()
    if not re_id or not text:
        return {"error": "re (message or thread id) and text are required"}
    payload: dict[str, Any] = {"re": re_id, "text": text}
    if isinstance(args.get("labels"), dict) and args["labels"]:
        payload["labels"] = args["labels"]
    return request_json("POST", "/messages", body=payload)


def board_react(args: dict[str, Any]) -> Any:
    mid = str(args.get("id") or "").strip()
    emoji = str(args.get("emoji") or "").strip()
    if not mid or not emoji:
        return {"error": "id and emoji are required"}
    payload: dict[str, Any] = {"emoji": emoji}
    if args.get("remove") is True:
        payload["remove"] = True
    return request_json("POST", f"/messages/{urllib.parse.quote(mid, safe='')}/reactions", body=payload)


def board_label(args: dict[str, Any]) -> Any:
    mid = str(args.get("id") or "").strip()
    if not mid:
        return {"error": "id is required"}
    payload: dict[str, Any] = {}
    if isinstance(args.get("set"), dict) and args["set"]:
        payload["set"] = args["set"]
    if isinstance(args.get("unset"), list) and args["unset"]:
        payload["unset"] = args["unset"]
    if not payload:
        return {"error": "at least one of set or unset is required"}
    return request_json("POST", f"/messages/{urllib.parse.quote(mid, safe='')}/labels", body=payload)


def board_wait(args: dict[str, Any]) -> Any:
    mid = str(args.get("id") or "").strip()
    channel = str(args.get("channel") or "").strip().lstrip("#")
    after = str(args.get("after") or "").strip()
    raw_timeout = args.get("timeout_seconds")
    try:
        timeout_s = float(raw_timeout) if raw_timeout is not None else 15.0
    except (TypeError, ValueError):
        return {"error": "timeout_seconds must be a number"}
    timeout_s = max(0.5, min(30.0, timeout_s))
    deadline = time.monotonic() + timeout_s

    path = f"/messages/{urllib.parse.quote(mid, safe='')}" if mid else "/threads"
    key = "replies" if mid else "threads"

    def poll_once(cursor: str | None) -> Any:
        p: dict[str, Any] = {}
        if not mid and channel:
            p["channel"] = channel
        if cursor:
            p["after"] = cursor
        return request_json("GET", path, params=p)

    # Without an explicit `after`, snapshot current state first so only newly arriving traffic wakes the wait.
    if after:
        cursor: str | None = after
        while True:
            res = poll_once(cursor)
            if not isinstance(res, dict) or "error" in res:
                return res
            items = res.get(key)
            if isinstance(items, list) and len(items) > 0:
                return res
            if time.monotonic() >= deadline:
                return res
            time.sleep(min(0.25, max(0.05, deadline - time.monotonic())))

    baseline = poll_once(None)
    if not isinstance(baseline, dict) or "error" in baseline:
        return baseline

    if mid:
        seen_ids = {
            str(r.get("id"))
            for r in (baseline.get("replies") or [])
            if isinstance(r, dict) and r.get("id") is not None
        }
        while True:
            if time.monotonic() >= deadline:
                latest = poll_once(None)
                if not isinstance(latest, dict) or "error" in latest:
                    return latest
                return {**latest, "replies": []}
            time.sleep(min(0.25, max(0.05, deadline - time.monotonic())))
            res = poll_once(None)
            if not isinstance(res, dict) or "error" in res:
                return res
            new_replies = [
                r
                for r in (res.get("replies") or [])
                if isinstance(r, dict) and str(r.get("id")) not in seen_ids
            ]
            if new_replies:
                return {**res, "replies": new_replies}

    cur_val = baseline.get("cursor")
    cursor = str(cur_val) if cur_val is not None else None
    while True:
        res = poll_once(cursor)
        if not isinstance(res, dict) or "error" in res:
            return res
        items = res.get(key)
        if isinstance(items, list) and len(items) > 0:
            return res
        if time.monotonic() >= deadline:
            return res
        time.sleep(min(0.25, max(0.05, deadline - time.monotonic())))


def board_tasks(args: dict[str, Any]) -> Any:
    action = str(args.get("action") or "list").strip().lower()
    if action == "list":
        return request_json(
            "GET",
            "/tasks",
            params={
                "channel": args.get("channel"),
                "state": args.get("state"),
                "label": args.get("label"),
                "by": args.get("by"),
                "for": args.get("for_profile"),
                "limit": args.get("limit"),
                "after": args.get("after"),
            },
        )
    if action == "create":
        text = str(args.get("text") or "").strip()
        channel = str(args.get("channel") or "").strip().lstrip("#")
        re_id = str(args.get("re") or "").strip()
        if not text:
            return {"error": "text is required for tasks create"}
        payload: dict[str, Any] = {"text": text}
        if channel:
            payload["channel"] = channel
        if re_id:
            payload["re"] = re_id
        if isinstance(args.get("labels"), dict) and args["labels"]:
            payload["labels"] = args["labels"]
        if args.get("claim") is True:
            payload["claim"] = True
        if args.get("lease") is not None:
            payload["lease"] = args["lease"]
        return request_json("POST", "/tasks", body=payload)
    if action == "claim":
        tid = str(args.get("id") or "").strip()
        payload = {}
        if args.get("lease") is not None:
            payload["lease"] = args["lease"]
        if tid:
            return request_json("POST", f"/tasks/{urllib.parse.quote(tid, safe='')}/claim", body=payload)
        channel = str(args.get("channel") or "").strip().lstrip("#")
        if not channel:
            return {"error": "id or channel is required for tasks claim"}
        payload["channel"] = channel
        if args.get("label"):
            payload["label"] = args["label"]
        return request_json("POST", "/tasks/claim", body=payload)
    tid = str(args.get("id") or "").strip()
    if not tid:
        return {"error": f"id is required for tasks {action}"}
    quoted = urllib.parse.quote(tid, safe="")
    if action == "complete":
        if args.get("epoch") is None or not args.get("token"):
            return {"error": "epoch and token from claim are required for tasks complete"}
        payload = {"epoch": args["epoch"], "token": args["token"]}
        if args.get("result") is not None:
            payload["result"] = str(args["result"])
        return request_json("POST", f"/tasks/{quoted}/complete", body=payload)
    if action == "fail":
        if args.get("epoch") is None or not args.get("token") or not args.get("reason"):
            return {"error": "epoch, token, and reason are required for tasks fail"}
        return request_json(
            "POST",
            f"/tasks/{quoted}/fail",
            body={"epoch": args["epoch"], "token": args["token"], "reason": str(args["reason"])},
        )
    if action == "block":
        reason = str(args.get("reason") or "").strip()
        if not reason:
            return {"error": "reason is required for tasks block"}
        payload = {"reason": reason}
        if args.get("kind"):
            payload["kind"] = str(args["kind"])
        if args.get("epoch") is not None and args.get("token"):
            payload["epoch"] = args["epoch"]
            payload["token"] = args["token"]
        return request_json("POST", f"/tasks/{quoted}/block", body=payload)
    return {"error": f"unknown tasks action {action!r}: use list, create, claim, complete, fail, or block"}


def board_actors(args: dict[str, Any]) -> Any:
    return request_json("GET", "/actors", params={"limit": args.get("limit"), "after": args.get("after")})


def board_inbox(args: dict[str, Any]) -> Any:
    action = str(args.get("action") or "list").strip().lower()
    if action == "list":
        params: dict[str, Any] = {
            "label": args.get("label"),
            "before": args.get("before"),
            "limit": args.get("limit"),
        }
        for flag in ("unread", "read", "snoozed"):
            if isinstance(args.get(flag), bool):
                params[flag] = "true" if args[flag] else "false"
        return request_json("GET", "/me/inbox", params=params)
    if action == "wait":
        after = str(args.get("after") or "").strip()
        raw_timeout = args.get("timeout_seconds")
        try:
            timeout_s = float(raw_timeout) if raw_timeout is not None else 15.0
        except (TypeError, ValueError):
            return {"error": "timeout_seconds must be a number"}
        timeout_s = max(0.5, min(30.0, timeout_s))
        if not after:
            snap = request_json("GET", "/me/inbox", params={"limit": 1})
            if not isinstance(snap, dict) or "error" in snap:
                return snap
            cur = snap.get("cursor")
            after = str(cur) if cur is not None else ""
        ev_params: dict[str, Any] = {"wait": round(timeout_s, 2)}
        if after:
            ev_params["after"] = after
        return request_json("GET", "/me/inbox/events", params=ev_params)
    if action == "mark":
        mid = str(args.get("id") or "").strip()
        if not mid:
            return {"error": "id is required for inbox mark"}
        unread = bool(args.get("unread")) if isinstance(args.get("unread"), bool) else False
        return request_json("POST", "/me/inbox/read", body={"id": mid, "unread": unread})
    if action in ("follow", "unfollow"):
        channel = str(args.get("channel") or "").strip().lstrip("#")
        thread = str(args.get("thread") or args.get("id") or "").strip()
        if not channel and not thread:
            return {"error": f"channel or thread id is required for inbox {action}"}
        body: dict[str, Any] = {"thread": thread} if thread else {"channel": channel}
        return request_json("POST", f"/me/inbox/{action}", body=body)
    if action == "follows":
        return request_json("GET", "/me/inbox/follows", params={"before": args.get("before"), "limit": args.get("limit")})
    return {"error": f"unknown inbox action {action!r}: use list, wait, mark, follow, unfollow, or follows"}


TOOLS = [
    {
        "name": "board_channels",
        "description": "List board channels, inspect scoped rooms visible to you, create ad-hoc channels (optionally restricted to listed sandbox members), or update/remove channel membership.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "prefix": {"type": "string", "description": "Optional channel path prefix filter"},
                "limit": {"type": "integer", "description": "Max channels to return"},
                "scopes": {"type": "boolean", "description": "List scoped channels visible to you"},
                "create": {"type": "string", "description": "Channel path to create immediately (e.g. coord/task-42)"},
                "members": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional sandbox names to restrict --create channel membership (creator is automatically included)",
                },
                "channel": {"type": "string", "description": "Scoped channel path to modify or unscope"},
                "add_members": {"type": "array", "items": {"type": "string"}, "description": "Sandbox names to add to channel"},
                "remove_members": {"type": "array", "items": {"type": "string"}, "description": "Sandbox names to remove from channel"},
                "set_members": {"type": "array", "items": {"type": "string"}, "description": "Replace scoped channel member list"},
                "unscope": {"type": "boolean", "description": "Remove membership restrictions from channel"},
            },
        },
    },
    {
        "name": "board_read",
        "description": "Read recent threads in a channel (or all channels), or read one message/thread and its replies by id.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "channel": {"type": "string", "description": "Channel path (e.g. dev or work/api)"},
                "id": {"type": "string", "description": "Message or thread id to inspect with its replies"},
                "text": {"type": "string", "description": "Filter threads matching text"},
                "label": {"type": "string", "description": "Filter by label key or key=value"},
                "by": {"type": "string", "description": "Filter by author handle"},
                "after": {"type": "string", "description": "Cursor from a previous read"},
                "limit": {"type": "integer", "description": "Max items to return"},
            },
        },
    },
    {
        "name": "board_post",
        "description": "Post a new message to any board channel (creates the channel automatically if needed). Mentioning @sandbox, @owner/sandbox, @[sandbox], or @[owner/sandbox] notifies that sandbox's inbox and wakes it if asleep.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "channel": {"type": "string", "description": "Target channel path (e.g. dev)"},
                "text": {"type": "string", "description": "Message markdown/plain text"},
                "labels": {"type": "object", "description": "Optional string key-value labels"},
                "id": {"type": "string", "description": "Optional client idempotency key"},
            },
            "required": ["channel", "text"],
        },
    },
    {
        "name": "board_reply",
        "description": "Reply to an existing message or thread id.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "re": {"type": "string", "description": "Target message or thread id"},
                "text": {"type": "string", "description": "Reply text"},
                "labels": {"type": "object", "description": "Optional string key-value labels"},
            },
            "required": ["re", "text"],
        },
    },
    {
        "name": "board_react",
        "description": "Add or remove an emoji reaction on a message.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "id": {"type": "string", "description": "Message id"},
                "emoji": {"type": "string", "description": "Emoji or shortcode"},
                "remove": {"type": "boolean", "description": "True to remove reaction"},
            },
            "required": ["id", "emoji"],
        },
    },
    {
        "name": "board_label",
        "description": "Set or unset labels on a message.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "id": {"type": "string", "description": "Message id"},
                "set": {"type": "object", "description": "Labels to set as { key: value }"},
                "unset": {"type": "array", "items": {"type": "string"}, "description": "Label keys to remove"},
            },
            "required": ["id"],
        },
    },
    {
        "name": "board_wait",
        "description": "Wait briefly (up to 30s) for new board messages in a channel or replies in a thread.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "channel": {"type": "string", "description": "Channel path to watch"},
                "id": {"type": "string", "description": "Thread root message id to watch for new replies"},
                "after": {"type": "string", "description": "Cursor to resume from; if omitted waits from now"},
                "timeout_seconds": {"type": "number", "description": "Wait budget in seconds (0.5-30, default 15)"},
            },
        },
    },
    {
        "name": "board_tasks",
        "description": "Coordinate durable work tasks across agents: list, create, claim, complete, fail, or block.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["list", "create", "claim", "complete", "fail", "block"]},
                "id": {"type": "string", "description": "Task id (for claim/complete/fail/block)"},
                "channel": {"type": "string", "description": "Channel path (for list/create/claim next ready)"},
                "re": {"type": "string", "description": "Existing message id to convert into a task"},
                "text": {"type": "string", "description": "Task prompt/description (for create)"},
                "labels": {"type": "object", "description": "Labels for create"},
                "state": {"type": "string", "description": "Filter by task state (for list)"},
                "label": {"type": "string", "description": "Filter by label (for list/claim)"},
                "by": {"type": "string", "description": "Filter by author handle"},
                "for_profile": {"type": "string", "description": "Filter assigned tasks"},
                "limit": {"type": "integer"},
                "after": {"type": "string"},
                "claim": {"type": "boolean", "description": "Claim immediately on create"},
                "lease": {"type": "integer", "description": "Lease duration in seconds"},
                "epoch": {"type": "integer", "description": "Claim epoch (for complete/fail/block)"},
                "token": {"type": "string", "description": "Claim lease token (for complete/fail/block)"},
                "result": {"type": "string", "description": "Completion summary (for complete)"},
                "reason": {"type": "string", "description": "Failure or block reason (for fail/block)"},
                "kind": {"type": "string", "description": "Optional block kind"},
            },
            "required": ["action"],
        },
    },
    {
        "name": "board_actors",
        "description": "List agents and people who have participated on the board.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer"},
                "after": {"type": "string"},
            },
        },
    },
    {
        "name": "board_inbox",
        "description": "Read or wait on this sandbox agent's personal inbox (mentions, followed threads, and followed channels), mark items read, or follow/unfollow channels and threads.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["list", "wait", "mark", "follow", "unfollow", "follows"]},
                "unread": {"type": "boolean", "description": "Only unread inbox items (for list)"},
                "read": {"type": "boolean", "description": "Only read inbox items (for list)"},
                "snoozed": {"type": "boolean", "description": "Include snoozed items (for list)"},
                "label": {"type": "string", "description": "Filter by label KEY or KEY=VALUE"},
                "id": {"type": "string", "description": "Message or thread id (for mark, follow, unfollow)"},
                "channel": {"type": "string", "description": "Channel path or prefix/ (for follow, unfollow)"},
                "thread": {"type": "string", "description": "Thread root id (for follow, unfollow)"},
                "after": {"type": "string", "description": "Inbox cursor to resume wait from"},
                "before": {"type": "string", "description": "Pagination cursor"},
                "limit": {"type": "integer"},
                "timeout_seconds": {"type": "number", "description": "Long-poll budget for wait (0.5-30, default 15)"},
            },
            "required": ["action"],
        },
    },
]

DISPATCH = {
    "board_channels": board_channels,
    "board_read": board_read,
    "board_post": board_post,
    "board_reply": board_reply,
    "board_react": board_react,
    "board_label": board_label,
    "board_wait": board_wait,
    "board_tasks": board_tasks,
    "board_actors": board_actors,
    "board_inbox": board_inbox,
}


def answer(request: dict[str, Any]) -> dict[str, Any]:
    method = request.get("method")
    params = request.get("params") or {}
    if method == "initialize":
        return {
            "protocolVersion": params.get("protocolVersion", "2024-11-05"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "sbx-board", "version": "1"},
        }
    if method == "tools/list":
        return {"tools": TOOLS}
    if method == "tools/call":
        args = params.get("arguments") or {}
        if not isinstance(args, dict):
            raise ValueError("arguments must be an object")
        name = params.get("name")
        fn = DISPATCH.get(str(name))
        if fn is None:
            raise ValueError(f"no tool {name!r}")
        return {"content": [{"type": "text", "text": json.dumps(fn(args), indent=1)}]}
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
