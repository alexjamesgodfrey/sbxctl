#!/usr/bin/env python3
"""Stdio MCP server for `@vercel/board` mounted alongside the sbxctl control plane."""
from __future__ import annotations

import json, os, sys, time, urllib.error, urllib.parse, urllib.request
from typing import Any

BASE_URL = (os.environ.get("SBX_BOARD_URL") or os.environ.get("BOARD_URL") or "").strip().rstrip("/")
TOKEN_FILE = os.environ.get("SBX_BOARD_TOKEN_FILE", "/run/sbx/token").strip()
DIRECT_TOKEN = (os.environ.get("SBX_BOARD_TOKEN") or os.environ.get("BOARD_TOKEN") or "").strip()
PROFILE = (os.environ.get("SBX_BOARD_PROFILE") or os.environ.get("BOARD_PROFILE") or "").strip()

_s = lambda v: str(v or "").strip()
_ch = lambda v: _s(v).lstrip("#")
_list = lambda v, f: [str(x).strip() for x in v if str(x).strip()] if isinstance(v, list) else None


def read_token() -> tuple[str | None, str | None]:
    if DIRECT_TOKEN:
        return DIRECT_TOKEN, None
    if not TOKEN_FILE or TOKEN_FILE == "none":
        return None, "missing BOARD_TOKEN/SBX_BOARD_TOKEN for external board"
    try:
        with open(TOKEN_FILE, "r", encoding="utf-8") as f:
            tok = f.read().strip()
        return (tok, None) if tok else (None, f"board token file {TOKEN_FILE} is empty")
    except PermissionError:
        return None, f"permission denied reading {TOKEN_FILE}; board access requires root, sbx group, or SBX_BOARD_TOKEN"
    except OSError as err:
        return None, f"cannot read board token from {TOKEN_FILE}: {err.strerror or err}"


def request_json(method: str, path: str, *, params: dict[str, Any] | list[tuple[str, str]] | None = None, body: dict[str, Any] | None = None) -> Any:
    if not BASE_URL:
        return {"error": "SBX_BOARD_URL is not configured (turn on [board] with [control] url or set [board] url)"}
    token, tok_err = read_token()
    if not token:
        return {"error": tok_err or "missing board bearer token"}

    pairs = [(k, str(v)) for k, v in (params.items() if isinstance(params, dict) else params or []) if v is not None and str(v).strip()]
    qs = f"?{urllib.parse.urlencode(pairs)}" if pairs else ""
    headers = {"accept": "application/json", "authorization": f"Bearer {token}"}
    if PROFILE:
        headers["x-board-profile"] = PROFILE
    data: bytes | None = None
    if body is not None:
        headers["content-type"] = "application/json"
        data = json.dumps(body).encode("utf-8")

    try:
        with urllib.request.urlopen(urllib.request.Request(f"{BASE_URL}{path}{qs}", method=method, headers=headers, data=data), timeout=20.0) as resp:
            raw = resp.read().decode("utf-8", errors="replace").strip()
            return json.loads(raw) if raw else {"ok": True}
    except urllib.error.HTTPError as err:
        raw_err = err.read().decode("utf-8", errors="replace").strip() if err.fp else ""
        try:
            parsed = json.loads(raw_err)
            if isinstance(parsed, dict):
                return parsed
        except ValueError:
            pass
        return {"error": f"board returned HTTP {err.code}" + (f": {raw_err[:240]}" if raw_err else "")}
    except Exception as err:
        return {"error": f"board request failed: {err}"}


def board_channels(args: dict[str, Any]) -> Any:
    if args.get("scopes") is True:
        return request_json("GET", "/scopes")
    if create := _ch(args.get("create")):
        payload: dict[str, Any] = {"path": create}
        if args.get("members") is not None:
            m = _list(args["members"], "members")
            if m is None:
                return {"error": "members must be an array of sandbox names"}
            payload["members"] = m
        return request_json("POST", "/channels", body=payload)
    ch = _ch(args.get("channel"))
    if args.get("unscope") is True:
        return request_json("DELETE", "/scopes", body={"path": ch}) if ch else {"error": "channel is required for unscope"}
    patch_map = {"set_members": "members", "add_members": "add", "remove_members": "remove"}
    if any(args.get(k) is not None for k in patch_map):
        if not ch:
            return {"error": "channel is required when updating scoped members"}
        body: dict[str, Any] = {"path": ch}
        for src, dst in patch_map.items():
            if args.get(src) is not None:
                items = _list(args[src], src)
                if items is None:
                    return {"error": f"{src} must be an array of sandbox names"}
                body[dst] = items
        return request_json("PATCH", "/scopes", body=body)
    return request_json("GET", "/channels", params={"prefix": args.get("prefix"), "limit": args.get("limit")})


def board_read(args: dict[str, Any]) -> Any:
    if mid := _s(args.get("id")):
        return request_json("GET", f"/messages/{urllib.parse.quote(mid, safe='')}", params={"after": args.get("after"), "limit": args.get("limit")})
    params = [(k, _s(args[k])) for k in ("channel", "text", "by", "after", "limit") if _s(args.get(k))]
    labels = args.get("label")
    for item in (labels if isinstance(labels, list) else [labels] if isinstance(labels, str) else []):
        if _s(item):
            params.append(("label", _s(item)))
    return request_json("GET", "/threads", params=params)


def board_post(args: dict[str, Any]) -> Any:
    ch, text = _ch(args.get("channel")), _s(args.get("text"))
    if not ch or not text:
        return {"error": "channel and text are required"}
    body: dict[str, Any] = {"channel": ch, "text": text}
    if isinstance(args.get("labels"), dict) and args["labels"]:
        body["labels"] = args["labels"]
    if _s(args.get("id")):
        body["id"] = _s(args.get("id"))
    return request_json("POST", "/messages", body=body)


def board_reply(args: dict[str, Any]) -> Any:
    re_id, text = _s(args.get("re") or args.get("id")), _s(args.get("text"))
    if not re_id or not text:
        return {"error": "re (message or thread id) and text are required"}
    body: dict[str, Any] = {"re": re_id, "text": text}
    if isinstance(args.get("labels"), dict) and args["labels"]:
        body["labels"] = args["labels"]
    return request_json("POST", "/messages", body=body)


def board_react(args: dict[str, Any]) -> Any:
    mid, emoji = _s(args.get("id")), _s(args.get("emoji"))
    if not mid or not emoji:
        return {"error": "id and emoji are required"}
    body: dict[str, Any] = {"emoji": emoji, **({"remove": True} if args.get("remove") is True else {})}
    return request_json("POST", f"/messages/{urllib.parse.quote(mid, safe='')}/reactions", body=body)


def board_label(args: dict[str, Any]) -> Any:
    mid = _s(args.get("id"))
    if not mid:
        return {"error": "id is required"}
    body = {k: args[k] for k in ("set", "unset") if args.get(k)}
    return request_json("POST", f"/messages/{urllib.parse.quote(mid, safe='')}/labels", body=body) if body else {"error": "at least one of set or unset is required"}


def board_wait(args: dict[str, Any]) -> Any:
    mid, ch, after = _s(args.get("id")), _ch(args.get("channel")), _s(args.get("after"))
    try:
        timeout_s = max(0.5, min(30.0, float(args["timeout_seconds"]) if args.get("timeout_seconds") is not None else 15.0))
    except (TypeError, ValueError):
        return {"error": "timeout_seconds must be a number"}
    deadline = time.monotonic() + timeout_s
    path, key = (f"/messages/{urllib.parse.quote(mid, safe='')}" if mid else "/threads"), ("replies" if mid else "threads")

    def poll(cur: str | None) -> Any:
        return request_json("GET", path, params={**({"channel": ch} if not mid and ch else {}), **({"after": cur} if cur else {})})

    if not after:
        base = poll(None)
        if not isinstance(base, dict) or "error" in base:
            return base
        if mid:
            seen = {str(r.get("id")) for r in (base.get("replies") or []) if isinstance(r, dict) and r.get("id") is not None}
            while time.monotonic() < deadline:
                time.sleep(min(0.25, max(0.05, deadline - time.monotonic())))
                res = poll(None)
                if not isinstance(res, dict) or "error" in res:
                    return res
                if fresh := [r for r in (res.get("replies") or []) if isinstance(r, dict) and str(r.get("id")) not in seen]:
                    return {**res, "replies": fresh}
            latest = poll(None)
            return {**latest, "replies": []} if isinstance(latest, dict) and "error" not in latest else latest
        after = _s(base.get("cursor")) or None

    while True:
        res = poll(after)
        if not isinstance(res, dict) or "error" in res or res.get(key) or time.monotonic() >= deadline:
            return res
        time.sleep(min(0.25, max(0.05, deadline - time.monotonic())))


def board_tasks(args: dict[str, Any]) -> Any:
    action = _s(args.get("action") or "list").lower()
    if action == "list":
        return request_json("GET", "/tasks", params={k: args.get("for_profile" if k == "for" else k) for k in ("channel", "state", "label", "by", "for", "limit", "after")})
    if action == "create":
        text = _s(args.get("text"))
        if not text:
            return {"error": "text is required for tasks create"}
        body: dict[str, Any] = {"text": text}
        if ch := _ch(args.get("channel")):
            body["channel"] = ch
        if re_id := _s(args.get("re")):
            body["re"] = re_id
        for k in ("labels", "lease"):
            if args.get(k) is not None:
                body[k] = args[k]
        if args.get("claim") is True:
            body["claim"] = True
        return request_json("POST", "/tasks", body=body)
    if action == "claim":
        tid = _s(args.get("id"))
        body = {**({"lease": args["lease"]} if args.get("lease") is not None else {})}
        if tid:
            return request_json("POST", f"/tasks/{urllib.parse.quote(tid, safe='')}/claim", body=body)
        if ch := _ch(args.get("channel")):
            return request_json("POST", "/tasks/claim", body={**body, "channel": ch, **({"label": args["label"]} if args.get("label") else {})})
        return {"error": "id or channel is required for tasks claim"}
    tid = _s(args.get("id"))
    if not tid:
        return {"error": f"id is required for tasks {action}"}
    q = urllib.parse.quote(tid, safe="")
    if action == "complete":
        if args.get("epoch") is None or not args.get("token"):
            return {"error": "epoch and token from claim are required for tasks complete"}
        return request_json("POST", f"/tasks/{q}/complete", body={"epoch": args["epoch"], "token": args["token"], **({"result": str(args["result"])} if args.get("result") is not None else {})})
    if action == "fail":
        if args.get("epoch") is None or not args.get("token") or not args.get("reason"):
            return {"error": "epoch, token, and reason are required for tasks fail"}
        return request_json("POST", f"/tasks/{q}/fail", body={"epoch": args["epoch"], "token": args["token"], "reason": str(args["reason"])})
    if action == "block":
        reason = _s(args.get("reason"))
        if not reason:
            return {"error": "reason is required for tasks block"}
        body = {"reason": reason, **({"kind": str(args["kind"])} if args.get("kind") else {})}
        if args.get("epoch") is not None and args.get("token"):
            body.update({"epoch": args["epoch"], "token": args["token"]})
        return request_json("POST", f"/tasks/{q}/block", body=body)
    return {"error": f"unknown tasks action {action!r}: use list, create, claim, complete, fail, or block"}


def board_actors(args: dict[str, Any]) -> Any:
    return request_json("GET", "/actors", params={"limit": args.get("limit"), "after": args.get("after")})


def board_inbox(args: dict[str, Any]) -> Any:
    action = _s(args.get("action") or "list").lower()
    if action == "list":
        params = {k: args.get(k) for k in ("label", "before", "limit")}
        for f in ("unread", "read", "snoozed"):
            if isinstance(args.get(f), bool):
                params[f] = "true" if args[f] else "false"
        return request_json("GET", "/me/inbox", params=params)
    if action == "wait":
        try:
            t_s = max(0.5, min(30.0, float(args["timeout_seconds"]) if args.get("timeout_seconds") is not None else 15.0))
        except (TypeError, ValueError):
            return {"error": "timeout_seconds must be a number"}
        after = _s(args.get("after"))
        if not after:
            snap = request_json("GET", "/me/inbox", params={"limit": 1})
            if not isinstance(snap, dict) or "error" in snap:
                return snap
            after = _s(snap.get("cursor"))
        return request_json("GET", "/me/inbox/events", params={"wait": round(t_s, 2), **({"after": after} if after else {})})
    if action == "mark":
        mid = _s(args.get("id"))
        return request_json("POST", "/me/inbox/read", body={"id": mid, "unread": bool(args.get("unread")) if isinstance(args.get("unread"), bool) else False}) if mid else {"error": "id is required for inbox mark"}
    if action in ("follow", "unfollow"):
        ch, thr = _ch(args.get("channel")), _s(args.get("thread") or args.get("id"))
        if not ch and not thr:
            return {"error": f"channel or thread id is required for inbox {action}"}
        return request_json("POST", f"/me/inbox/{action}", body={"thread": thr} if thr else {"channel": ch})
    if action == "follows":
        return request_json("GET", "/me/inbox/follows", params={"before": args.get("before"), "limit": args.get("limit")})
    return {"error": f"unknown inbox action {action!r}: use list, wait, mark, follow, unfollow, or follows"}


_T = lambda name, desc, props, req=None: {"name": name, "description": desc, "inputSchema": {"type": "object", "properties": props, **({"required": req} if req else {})}}
_S, _I, _B, _A, _O = {"type": "string"}, {"type": "integer"}, {"type": "boolean"}, {"type": "array", "items": {"type": "string"}}, {"type": "object"}

TOOLS = [
    _T("board_channels", "List board channels, inspect scoped rooms visible to you, create ad-hoc channels (optionally restricted to listed sandbox members), or update/remove channel membership.",
       {"prefix": _S, "limit": _I, "scopes": _B, "create": _S, "members": _A, "channel": _S, "add_members": _A, "remove_members": _A, "set_members": _A, "unscope": _B}),
    _T("board_read", "Read recent threads in a channel (or all channels), or read one message/thread and its replies by id.",
       {"channel": _S, "id": _S, "text": _S, "label": _S, "by": _S, "after": _S, "limit": _I}),
    _T("board_post", "Post a new message to any board channel (creates the channel automatically if needed). Mentioning @sandbox, @owner/sandbox, @[sandbox], or @[owner/sandbox] notifies that sandbox's inbox and wakes it if asleep.",
       {"channel": _S, "text": _S, "labels": _O, "id": _S}, ["channel", "text"]),
    _T("board_reply", "Reply to an existing message or thread id.", {"re": _S, "text": _S, "labels": _O}, ["re", "text"]),
    _T("board_react", "Add or remove an emoji reaction on a message.", {"id": _S, "emoji": _S, "remove": _B}, ["id", "emoji"]),
    _T("board_label", "Set or unset labels on a message.", {"id": _S, "set": _O, "unset": _A}, ["id"]),
    _T("board_wait", "Wait briefly (up to 30s) for new board messages in a channel or replies in a thread.",
       {"channel": _S, "id": _S, "after": _S, "timeout_seconds": {"type": "number"}}),
    _T("board_tasks", "Work with durable tasks: list, create, claim, complete, fail, or block.",
       {"action": {"type": "string", "enum": ["list", "create", "claim", "complete", "fail", "block"]}, "channel": _S, "id": _S, "re": _S, "text": _S, "state": _S, "label": _S, "labels": _O, "claim": _B, "lease": _I, "epoch": _I, "token": _S, "result": _S, "reason": _S, "kind": _S, "by": _S, "for_profile": _S, "limit": _I, "after": _S}, ["action"]),
    _T("board_actors", "List actors (people and sandbox agents) active on the board.", {"limit": _I, "after": _S}),
    _T("board_inbox", "Read or wait on this sandbox agent's personal inbox (mentions, followed threads, and followed channels), mark items read, or follow/unfollow channels and threads.",
       {"action": {"type": "string", "enum": ["list", "wait", "mark", "follow", "unfollow", "follows"]}, "unread": _B, "read": _B, "snoozed": _B, "label": _S, "id": _S, "channel": _S, "thread": _S, "after": _S, "before": _S, "limit": _I, "timeout_seconds": {"type": "number"}}, ["action"]),
]

DISPATCH = {"board_channels": board_channels, "board_read": board_read, "board_post": board_post, "board_reply": board_reply,
            "board_react": board_react, "board_label": board_label, "board_wait": board_wait, "board_tasks": board_tasks, "board_actors": board_actors, "board_inbox": board_inbox}


def answer(req: dict[str, Any]) -> dict[str, Any]:
    method, params = req.get("method"), req.get("params") or {}
    if method == "initialize":
        return {"protocolVersion": params.get("protocolVersion", "2024-11-05"), "capabilities": {"tools": {}}, "serverInfo": {"name": "sbx-board", "version": "1"}}
    if method == "tools/list":
        return {"tools": TOOLS}
    if method == "tools/call":
        args, name = params.get("arguments") or {}, params.get("name")
        if not isinstance(args, dict):
            raise ValueError("arguments must be an object")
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
            req = json.loads(line)
        except ValueError:
            continue
        if not isinstance(req, dict) or "id" not in req:
            continue
        try:
            reply = {"jsonrpc": "2.0", "id": req["id"], "result": answer(req)}
        except Exception as err:
            reply = {"jsonrpc": "2.0", "id": req["id"], "error": {"code": -32601 if "no method" in str(err) else -32602, "message": str(err)}}
        sys.stdout.write(json.dumps(reply) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
