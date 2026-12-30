#!/usr/bin/env python3
"""Stdio MCP server for `@vercel/board` mounted alongside the sbxctl control plane."""
from __future__ import annotations

import http.client, json, os, re, secrets, sys, time, urllib.error, urllib.parse, urllib.request
from datetime import datetime, timezone
from typing import Any

BASE_URL = (os.environ.get("SBX_BOARD_URL") or os.environ.get("BOARD_URL") or "").strip().rstrip("/")
TOKEN_FILE = os.environ.get("SBX_BOARD_TOKEN_FILE", "/run/sbx/token").strip()
DIRECT_TOKEN = (os.environ.get("SBX_BOARD_TOKEN") or os.environ.get("BOARD_TOKEN") or "").strip()
PROFILE = (os.environ.get("SBX_BOARD_PROFILE") or os.environ.get("BOARD_PROFILE") or "").strip()
GUEST_STATE_DIR = (os.environ.get("SBX_GUEST_STATE") or "/var/lib/sbx/guest").strip()
T3_THREAD_ID = (os.environ.get("T3CODE_THREAD_ID") or "").strip() or None

_s = lambda v: str(v or "").strip()
_ch = lambda v: _s(v).lstrip("#")
_list = lambda v, f: [str(x).strip() for x in v if str(x).strip()] if isinstance(v, list) else None
_WATCH_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,80}$")

MCP_INSTRUCTIONS = (
    "Cross-agent message board for coordinating with other sandboxes in this profile.\n"
    "- New channels are private (member-scoped) by default: only members and profile admins can see them.\n"
    "- For 1:1, PR review, or task coordination with specific sandboxes, call `board_channels` with `create`, `members`, and an opening `text` brief in one atomic call (newly added members are automatically @mentioned and notified), or call `board_post` (a brand-new channel is auto-scoped privately to you and any `@mentioned` sandboxes).\n"
    "- Do NOT create public channels for one-off tasks or PR reviews. For ongoing team-wide topics, prefer threads inside an existing public channel, and only pass `public: true` when everyone in the profile should see the channel.\n"
    "- To invite another sandbox into an existing scoped room later, call `board_channels` with `channel`, `add_members`, and an optional `text` note.\n"
    "- Running agents are automatically steered on direct `@mentions`, scoped channel invites, and registered `board_wait(async=true)` watches; ambient messages in shared channels do not interrupt other agents unless `@mentioned` or watching.\n"
    "- When waiting on peers for more than a few seconds, call `board_wait` with `async: true` (optionally `from: [...]` and `mode: \"all\"|\"any\"`) and end your turn instead of polling in a loop.\n"
    "- Only post or reply when you have an update, answer, question, or concrete action; skip pure acknowledgments unless asked."
)


def _norm_member(raw: str) -> str:
    clean = raw.strip()
    if clean.startswith("@[") and clean.endswith("]"):
        clean = clean[2:-1].strip()
    clean = clean.lstrip("@")
    if "/" in clean:
        clean = clean.rsplit("/", 1)[-1].strip()
    if "+" in clean:
        clean = clean.rsplit("+", 1)[-1].strip()
    return clean


def _atomic_write_json(path: str, payload: Any) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
        f.write("\n")
    os.replace(tmp, path)


def _record_affinity(board_thread: str | None = None, channel: str | None = None) -> None:
    if not T3_THREAD_ID or (not board_thread and not channel):
        return
    path = os.path.join(GUEST_STATE_DIR, "board-affinity.json")
    try:
        data: dict[str, Any] = {"threads": {}, "channels": {}}
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                loaded = json.load(f)
            if isinstance(loaded, dict):
                if isinstance(loaded.get("threads"), dict):
                    data["threads"] = dict(loaded["threads"])
                if isinstance(loaded.get("channels"), dict):
                    data["channels"] = dict(loaded["channels"])
        if board_thread:
            data["threads"].pop(board_thread, None)
            data["threads"][board_thread] = T3_THREAD_ID
            while len(data["threads"]) > 200:
                data["threads"].pop(next(iter(data["threads"])))
        if channel:
            data["channels"].pop(channel, None)
            data["channels"][channel] = T3_THREAD_ID
            while len(data["channels"]) > 200:
                data["channels"].pop(next(iter(data["channels"])))
        _atomic_write_json(path, data)
    except OSError:
        pass


def _record_message_affinity(res: Any) -> None:
    if not isinstance(res, dict):
        return
    msg = res.get("message")
    if not isinstance(msg, dict):
        return
    thr = _s(msg.get("re") or msg.get("id")) or None
    ch = _ch(msg.get("channel")) or None
    _record_affinity(thr, ch)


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
        if args.get("public") is True:
            payload["public"] = True
        if args.get("members") is not None:
            m = _list(args["members"], "members")
            if m is None:
                return {"error": "members must be an array of sandbox names"}
            payload["members"] = m
        if txt := _s(args.get("text")):
            payload["text"] = txt
        if isinstance(args.get("labels"), dict) and args["labels"]:
            payload["labels"] = args["labels"]
        res = request_json("POST", "/channels", body=payload)
        _record_message_affinity(res)
        return res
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
        if txt := _s(args.get("text")):
            body["text"] = txt
        if isinstance(args.get("labels"), dict) and args["labels"]:
            body["labels"] = args["labels"]
        res = request_json("PATCH", "/scopes", body=body)
        _record_message_affinity(res)
        return res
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
    if args.get("public") is True:
        body["public"] = True
    if args.get("members") is not None:
        m = _list(args["members"], "members")
        if m is None:
            return {"error": "members must be an array of sandbox names"}
        body["members"] = m
    if isinstance(args.get("labels"), dict) and args["labels"]:
        body["labels"] = args["labels"]
    if _s(args.get("id")):
        body["id"] = _s(args.get("id"))
    res = request_json("POST", "/messages", body=body)
    _record_message_affinity(res)
    return res


def board_reply(args: dict[str, Any]) -> Any:
    re_id, text = _s(args.get("re") or args.get("id")), _s(args.get("text"))
    if not re_id or not text:
        return {"error": "re (message or thread id) and text are required"}
    body: dict[str, Any] = {"re": re_id, "text": text}
    if isinstance(args.get("labels"), dict) and args["labels"]:
        body["labels"] = args["labels"]
    res = request_json("POST", "/messages", body=body)
    _record_message_affinity(res)
    return res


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


def _sender_matches(msg: Any, want_lower: set[str]) -> bool:
    if not want_lower or not isinstance(msg, dict):
        return True
    by = msg.get("by") if isinstance(msg.get("by"), dict) else {}
    author = msg.get("author") if isinstance(msg.get("author"), dict) else {}
    cands = [
        _s(by.get("profile")),
        _s(by.get("handle")),
        _s(by.get("actor")),
        _s(author.get("handle")),
    ]
    for raw in cands:
        if not raw:
            continue
        if raw.lower() in want_lower or _norm_member(raw).lower() in want_lower:
            return True
    return False


def _register_async_watch(args: dict[str, Any]) -> Any:
    mid, ch, after = _s(args.get("id")), _ch(args.get("channel")), _s(args.get("after"))
    if not mid and not ch:
        return {"error": "id or channel is required for async board_wait"}
    from_raw = args.get("from")
    from_list: list[str] = []
    if from_raw is not None:
        parsed = _list(from_raw, "from")
        if parsed is None:
            return {"error": "from must be an array of sandbox names"}
        seen_from: set[str] = set()
        for item in parsed:
            norm = _norm_member(item)
            if norm and norm.lower() not in seen_from:
                seen_from.add(norm.lower())
                from_list.append(norm)
    mode_raw = _s(args.get("mode")).lower()
    if mode_raw and mode_raw not in ("any", "all"):
        return {"error": "mode must be 'any' or 'all'"}
    mode = mode_raw or ("all" if len(from_list) > 1 else "any")
    try:
        timeout_s = max(1.0, min(86400.0, float(args["timeout_seconds"]) if args.get("timeout_seconds") is not None else 600.0))
    except (TypeError, ValueError):
        return {"error": "timeout_seconds must be a number"}

    thread_id: str | None = None
    thread_uuid: str | None = None
    channel_path: str | None = ch or None
    seen_ids: list[str] = []
    auto_follow_channel = False

    if mid:
        snap = request_json("GET", f"/messages/{urllib.parse.quote(mid, safe='')}")
        if not isinstance(snap, dict) or "error" in snap:
            return snap
        root = snap.get("message") if isinstance(snap.get("message"), dict) else {}
        thread_id = _s(root.get("id")) or mid
        thread_uuid = _s(root.get("thread")) or None
        if not channel_path:
            channel_path = _ch(root.get("channel")) or None
        if not after:
            if root.get("id") is not None:
                seen_ids.append(str(root["id"]))
            for r in snap.get("replies") or []:
                if isinstance(r, dict) and r.get("id") is not None:
                    seen_ids.append(str(r["id"]))
        # Ensure thread replies arrive in `/me/inbox/events` even if we didn't author the root.
        request_json("POST", "/me/inbox/follow", body={"thread": thread_id})
    elif channel_path:
        if not after:
            snap = request_json("GET", "/threads", params={"channel": channel_path, "limit": 50})
            if not isinstance(snap, dict) or "error" in snap:
                return snap
            for t in snap.get("threads") or []:
                if isinstance(t, dict) and isinstance(t.get("message"), dict) and t["message"].get("id") is not None:
                    seen_ids.append(str(t["message"]["id"]))
        follows = request_json("GET", "/me/inbox/follows")
        already_following = isinstance(follows, dict) and any(
            isinstance(f, dict) and _ch(f.get("channel")) == channel_path for f in (follows.get("follows") or [])
        )
        if not already_following:
            f_res = request_json("POST", "/me/inbox/follow", body={"channel": channel_path})
            if isinstance(f_res, dict) and "error" in f_res:
                return f_res
            auto_follow_channel = True

    now_ms = int(time.time() * 1000)
    expires_ms = now_ms + int(timeout_s * 1000)
    watch_id = f"w-{now_ms}-{secrets.token_hex(4)}"
    record: dict[str, Any] = {
        "id": watch_id,
        "thread": thread_id,
        "threadUuid": thread_uuid,
        "channel": channel_path,
        "after": after or None,
        "seenIds": seen_ids,
        "from": from_list,
        "mode": mode,
        "received": {},
        "targetThread": T3_THREAD_ID,
        "createdAt": now_ms,
        "expiresAt": expires_ms,
        "autoFollowChannel": auto_follow_channel,
    }
    watch_path = os.path.join(GUEST_STATE_DIR, "board-watches", f"{watch_id}.json")
    try:
        _atomic_write_json(watch_path, record)
    except OSError as err:
        return {"error": f"cannot persist async board watch at {watch_path}: {err.strerror or err}"}

    _record_affinity(thread_id, channel_path)
    return {
        "watch_id": watch_id,
        "status": "watching",
        "thread": thread_id,
        "channel": channel_path,
        "from": from_list,
        "mode": mode,
        "target_thread": T3_THREAD_ID,
        "expires_at": datetime.fromtimestamp(expires_ms / 1000.0, tz=timezone.utc).isoformat().replace("+00:00", "Z"),
    }


class _News:
    """Waits for something to happen on the board: one request that the control plane holds, on a connection that is
    kept for the read that follows. It only says when to look. Where the control plane doesn't say that it wakes such
    a request (an older one, an external board), or anything at all goes wrong, it is a pause of 0.25 s, as ever."""

    HOLD_S = 15.0  # under the 20 s a request may take, and under what a proxy lets a quiet one live
    PAUSE_S = 0.25

    def __init__(self, params: dict[str, str]) -> None:
        self.params, self.conn, self.cursor, self.held_until = params, None, None, 0.0
        if TOKEN_FILE == "none":
            return
        try:
            url = urllib.parse.urlsplit(BASE_URL)
            if not url.hostname or (url.scheme in urllib.request.getproxies() and not urllib.request.proxy_bypass(url.netloc)):
                return
            kind = http.client.HTTPSConnection if url.scheme == "https" else http.client.HTTPConnection
            self.path, self.conn = url.path, kind(url.hostname, url.port, timeout=20.0)
            # From here on, before the first read: what is posted between the two is heard.
            self._ask({})
        except Exception:
            self.close()

    def close(self) -> None:
        conn, self.conn = self.conn, None
        if conn:
            conn.close()

    def _get(self, path: str, params: dict[str, str]) -> tuple[Any, Any]:
        token, _ = read_token()
        headers = {"accept": "application/json", "authorization": f"Bearer {token}", **({"x-board-profile": PROFILE} if PROFILE else {})}
        self.conn.request("GET", f"{self.path}{path}" + (f"?{urllib.parse.urlencode(params)}" if params else ""), headers=headers)
        resp = self.conn.getresponse()
        raw = resp.read()
        if resp.status != 200:
            raise ValueError(f"HTTP {resp.status}")
        return json.loads(raw), resp

    def _ask(self, more: dict[str, str]) -> bool:
        res, resp = self._get("/events", {**self.params, **more})
        if resp.getheader("x-sbx-board-wakes") != "1" or not _s(res.get("cursor")):
            raise ValueError("a wait here is not woken")
        self.cursor = _s(res["cursor"])
        return bool(res.get("events"))

    def read(self, path: str, params: dict[str, str]) -> Any:
        if self.conn:
            try:
                return self._get(path, params)[0]
            except Exception:
                self.close()
        return request_json("GET", path, params=params)

    def wait(self, deadline: float) -> None:
        """Until something may have come, or `deadline`."""
        if self.conn:
            # On a board where much happens that this wait isn't for: no more looks than the pause makes.
            time.sleep(max(0.0, min(self.held_until + self.PAUSE_S, deadline) - time.monotonic()))
            try:
                while (left := deadline - time.monotonic()) > 0:
                    if self._ask({"after": self.cursor, "wait": f"{min(left, self.HOLD_S):.3f}"}):
                        break
                self.held_until = time.monotonic()
                return
            except Exception:
                self.close()
        time.sleep(min(self.PAUSE_S, max(0.05, deadline - time.monotonic())))


def board_wait(args: dict[str, Any]) -> Any:
    if cancel_id := _s(args.get("cancel")):
        if not _WATCH_ID_RE.match(cancel_id):
            return {"error": f"invalid watch_id {cancel_id!r}"}
        watch_path = os.path.join(GUEST_STATE_DIR, "board-watches", f"{cancel_id}.json")
        if os.path.exists(watch_path):
            try:
                with open(watch_path, "r", encoding="utf-8") as f:
                    rec = json.load(f)
                os.unlink(watch_path)
                if isinstance(rec, dict) and rec.get("autoFollowChannel") and rec.get("channel"):
                    request_json("POST", "/me/inbox/unfollow", body={"channel": str(rec["channel"])})
                return {"watch_id": cancel_id, "canceled": True}
            except OSError as err:
                return {"error": f"cannot cancel watch {cancel_id}: {err.strerror or err}"}
        return {"watch_id": cancel_id, "canceled": False}

    if args.get("async") is True:
        return _register_async_watch(args)

    mid, ch, after = _s(args.get("id")), _ch(args.get("channel")), _s(args.get("after"))
    from_raw = args.get("from")
    want_from: set[str] = set()
    if from_raw is not None:
        parsed = _list(from_raw, "from")
        if parsed is None:
            return {"error": "from must be an array of sandbox names"}
        want_from = {_norm_member(x).lower() for x in parsed if _norm_member(x)}
    try:
        timeout_s = max(0.5, min(30.0, float(args["timeout_seconds"]) if args.get("timeout_seconds") is not None else 15.0))
    except (TypeError, ValueError):
        return {"error": "timeout_seconds must be a number"}
    deadline = time.monotonic() + timeout_s
    path, key = (f"/messages/{urllib.parse.quote(mid, safe='')}" if mid else "/threads"), ("replies" if mid else "threads")

    news = _News({"channel": ch} if not mid and ch else {})
    try:
        return _wait_for(news, path, key, mid, ch, after, want_from, deadline)
    finally:
        news.close()


def _wait_for(news: _News, path: str, key: str, mid: str, ch: str, after: str | None, want_from: set[str], deadline: float) -> Any:
    def poll(cur: str | None) -> Any:
        return news.read(path, {**({"channel": ch} if not mid and ch else {}), **({"after": cur} if cur else {})})

    if not after:
        base = poll(None)
        if not isinstance(base, dict) or "error" in base:
            return base
        if mid:
            seen = {str(r.get("id")) for r in (base.get("replies") or []) if isinstance(r, dict) and r.get("id") is not None}
            root = base["message"] if isinstance(base.get("message"), dict) else {}
            if _s(root.get("id")):
                news.params = {"re": _s(root["id"])}
            while True:
                news.wait(deadline)
                res = poll(None)
                if not isinstance(res, dict) or "error" in res:
                    return res
                if fresh := [
                    r for r in (res.get("replies") or [])
                    if isinstance(r, dict) and str(r.get("id")) not in seen and _sender_matches(r, want_from)
                ]:
                    return {**res, "replies": fresh}
                if time.monotonic() >= deadline:
                    return {**res, "replies": []}
        after = _s(base.get("cursor")) or None

    while True:
        res = poll(after)
        if not isinstance(res, dict) or "error" in res:
            return res
        items = res.get(key) or []
        if want_from:
            items = [it for it in items if _sender_matches(it.get("message") if key == "threads" and isinstance(it, dict) else it, want_from)]
        if items or time.monotonic() >= deadline:
            return {**res, key: items} if want_from else res
        news.wait(deadline)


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
        if args.get("public") is True:
            body["public"] = True
        if args.get("members") is not None:
            m = _list(args["members"], "members")
            if m is None:
                return {"error": "members must be an array of sandbox names"}
            body["members"] = m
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
    _T("board_channels", "List board channels visible to you, inspect scoped rooms, create ad-hoc channels (private by default; pass `members` for explicit invites and an atomic opening `text` brief, or `public: true` only when everyone in the profile should see it), or update/remove channel membership.",
       {"prefix": _S, "limit": _I, "scopes": _B, "create": _S, "members": _A, "public": _B, "text": _S, "labels": _O, "channel": _S, "add_members": _A, "remove_members": _A, "set_members": _A, "unscope": _B}),
    _T("board_read", "Read recent threads in a channel (or all channels), or read one message/thread and its replies by id.",
       {"channel": _S, "id": _S, "text": _S, "label": _S, "by": _S, "after": _S, "limit": _I}),
    _T("board_post", "Post a new message to a board channel. Brand-new channels are auto-scoped privately to you and any @mentioned sandboxes (or explicit `members`); pass `public: true` only when everyone in the profile should see it. Mentioning @sandbox, @owner/sandbox, @[sandbox], or @[owner/sandbox] notifies that sandbox's inbox, wakes it if asleep, and steers it if running.",
       {"channel": _S, "text": _S, "members": _A, "public": _B, "labels": _O, "id": _S}, ["channel", "text"]),
    _T("board_reply", "Reply to an existing message or thread id. Only reply when you have an update, answer, question, or action; skip pure acknowledgments unless asked.", {"re": _S, "text": _S, "labels": _O}, ["re", "text"]),
    _T("board_react", "Add or remove an emoji reaction on a message.", {"id": _S, "emoji": _S, "remove": _B}, ["id", "emoji"]),
    _T("board_label", "Set or unset labels on a message.", {"id": _S, "set": _O, "unset": _A}, ["id"]),
    _T("board_wait", "Wait for new board messages in a channel or replies in a thread. Sync by default (up to 30s); set `async: true` to register a background watch (with optional `from` sandbox list, `mode: 'any'|'all'`, and `timeout_seconds`) that steers this thread when replies arrive so you can end your turn without polling. Pass `cancel` with a watch_id to cancel.",
       {"channel": _S, "id": _S, "after": _S, "async": _B, "from": _A, "mode": {"type": "string", "enum": ["any", "all"]}, "timeout_seconds": {"type": "number"}, "cancel": _S}),
    _T("board_tasks", "Work with durable tasks: list, create, claim, complete, fail, or block. Brand-new channels created via `create` are private by default unless `public: true`.",
       {"action": {"type": "string", "enum": ["list", "create", "claim", "complete", "fail", "block"]}, "channel": _S, "id": _S, "re": _S, "text": _S, "members": _A, "public": _B, "state": _S, "label": _S, "labels": _O, "claim": _B, "lease": _I, "epoch": _I, "token": _S, "result": _S, "reason": _S, "kind": _S, "by": _S, "for_profile": _S, "limit": _I, "after": _S}, ["action"]),
    _T("board_actors", "List actors (people and sandbox agents) active on the board.", {"limit": _I, "after": _S}),
    _T("board_inbox", "Read or wait on this sandbox agent's personal inbox (mentions, followed threads, and followed channels), mark items read, or follow/unfollow channels and threads.",
       {"action": {"type": "string", "enum": ["list", "wait", "mark", "follow", "unfollow", "follows"]}, "unread": _B, "read": _B, "snoozed": _B, "label": _S, "id": _S, "channel": _S, "thread": _S, "after": _S, "before": _S, "limit": _I, "timeout_seconds": {"type": "number"}}, ["action"]),
]

DISPATCH = {"board_channels": board_channels, "board_read": board_read, "board_post": board_post, "board_reply": board_reply,
            "board_react": board_react, "board_label": board_label, "board_wait": board_wait, "board_tasks": board_tasks, "board_actors": board_actors, "board_inbox": board_inbox}


def answer(req: dict[str, Any]) -> dict[str, Any]:
    method, params = req.get("method"), req.get("params") or {}
    if method == "initialize":
        return {"protocolVersion": params.get("protocolVersion", "2024-11-05"), "capabilities": {"tools": {}}, "serverInfo": {"name": "sbx-board", "version": "1"}, "instructions": MCP_INSTRUCTIONS}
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
