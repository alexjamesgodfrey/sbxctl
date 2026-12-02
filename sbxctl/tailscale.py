"""Tailscale API: mint one-off tagged auth keys and remove devices.

The OAuth client secret stays on the broker host. Each sandbox only ever sees a single-use,
short-lived auth key, which is spent on its first `tailscale up`.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

API = "https://api.tailscale.com/api/v2"


def _ts(cfg: dict, ts: dict | None) -> dict:
    """The tailnet section to use: the profile's main one, or an extra tailnet's."""
    return ts if ts is not None else cfg["tailscale"]


def _creds(cfg: dict, ts: dict | None = None) -> dict:
    path = Path(_ts(cfg, ts)["oauth_file"]).expanduser()
    if not path.exists():
        raise SystemExit(f"Tailscale OAuth client file missing: {path} (see README: Tailscale setup)")
    return json.loads(path.read_text())


def _token(cfg: dict, ts: dict | None = None) -> str:
    c = _creds(cfg, ts)
    body = urllib.parse.urlencode({"client_id": c["client_id"], "client_secret": c["client_secret"]}).encode()
    with urllib.request.urlopen(urllib.request.Request(f"{API}/oauth/token", data=body), timeout=30) as r:
        return json.load(r)["access_token"]


def _call(cfg: dict, method: str, path: str, payload: dict | None = None, ts: dict | None = None) -> dict:
    req = urllib.request.Request(
        f"{API}{path}",
        method=method,
        data=json.dumps(payload).encode() if payload is not None else None,
        headers={"Authorization": f"Bearer {_token(cfg, ts)}", "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=30) as r:
        raw = r.read()
        return json.loads(raw) if raw else {}


def mint_auth_key(cfg: dict, workspace: str, ts: dict | None = None) -> str:
    out = _call(
        cfg,
        "POST",
        "/tailnet/-/keys",
        {
            "capabilities": {
                "devices": {
                    "create": {
                        "reusable": False,
                        "ephemeral": False,
                        "preauthorized": True,
                        "tags": [_ts(cfg, ts)["tag"]],
                    }
                }
            },
            "expirySeconds": 900,
            "description": f"sbx {workspace}"[:50],
        },
        ts=ts,
    )
    return out["key"]


def delete_device(cfg: dict, node_id: str, ts: dict | None = None) -> None:
    _call(cfg, "DELETE", f"/device/{node_id}", ts=ts)


def check_can_mint(cfg: dict, ts: dict | None = None) -> None:
    """Mint a key for the tailnet's tag and delete it straight away; raises if not allowed."""
    tag = _ts(cfg, ts)["tag"]
    try:
        out = _call(cfg, "POST", "/tailnet/-/keys", {
            "capabilities": {"devices": {"create": {"reusable": False, "ephemeral": True, "preauthorized": False,
                                                    "tags": [tag]}}},
            "expirySeconds": 60, "description": "sbx doctor check"}, ts=ts)
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"can't create keys for {tag}: HTTP {e.code} {e.read().decode()[:200]}") from None
    _call(cfg, "DELETE", f"/tailnet/-/keys/{out['id']}", ts=ts)
