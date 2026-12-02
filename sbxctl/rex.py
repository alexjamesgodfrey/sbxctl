"""Show workspaces as hosts in Rex.app on the broker host (the Mac running Rex).

Rex.app's sidebar lists the hosts in its own host list, which it keeps in its preferences
(`RexSync.servers` in the com.superlogical.rex domain) and mirrors into the Rex home. `rex hosts add`
only writes the home list, which this Rex version does not import into the app, and registering the
same host both ways makes the app's mirror fail with a label conflict. So sbx writes the app's list
directly, using the record shape the app itself writes for hosts added with "Add Remote Host…",
and leaves the mirroring to the app.

This relies on Rex.app's private preferences and may need updating when Rex changes them. Every
failure only warns: Rex is a convenience, not part of a workspace's lifecycle.
"""

from __future__ import annotations

import json
import plistlib
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

DOMAIN = "com.superlogical.rex"
KEY = "RexSync.servers"


def _say(msg: str) -> None:
    print(f"sbx: {msg}", file=sys.stderr, flush=True)


def label(cfg: dict, workspace: str) -> str:
    """Same as the workspace's tailnet device name, e.g. work-api."""
    from .config import hostname  # noqa: PLC0415

    return hostname(cfg, workspace)


def _cli(cfg: dict) -> str | None:
    path = Path(cfg["rex"]["cli"]).expanduser()
    return str(path) if path.exists() else None


def _run(cli: str, *args: str, timeout: int = 30) -> subprocess.CompletedProcess:
    return subprocess.run([cli, *args], capture_output=True, text=True, timeout=timeout, check=False)


# ---------------------------------------------------------------- Rex.app's host list

def _read_app_list() -> dict:
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "rex.plist"
        r = subprocess.run(["defaults", "export", DOMAIN, str(path)], capture_output=True, check=False)
        if r.returncode != 0:
            raise RuntimeError("Rex.app preferences not found (is Rex.app installed and opened once?)")
        prefs = plistlib.loads(path.read_bytes())
    raw = prefs.get(KEY)
    if raw is None:
        return {"formatVersion": 1, "records": []}
    data = json.loads(raw)
    if data.get("formatVersion") != 1 or not isinstance(data.get("records"), list):
        raise RuntimeError(f"unrecognised {KEY} format (Rex.app changed it); not touching it")
    return data


def _write_app_list(data: dict) -> None:
    blob = json.dumps(data, separators=(",", ":")).encode()
    subprocess.run(["defaults", "write", DOMAIN, KEY, "-data", blob.hex()], check=True, capture_output=True)


APP_NAME = "Rex"


def _app_running() -> bool:
    r = subprocess.run(["pgrep", "-x", APP_NAME], capture_output=True, check=False)
    return r.returncode == 0


def _edit_app_list(cfg: dict, edit) -> bool:
    """Apply `edit(data) -> changed` to Rex.app's host list.

    Rex.app keeps the list in memory and saves it on quit, so a running app would neither see the
    change nor keep it. With [rex] app_relaunch, quit it first and relaunch it in the background
    afterwards. Its terminals live in Rex's servers, not the app, and keep running."""
    running = _app_running()
    if running and not cfg["rex"]["app_relaunch"]:
        data = _read_app_list()
        if edit(data):
            _write_app_list(data)
            _say("Rex.app is running; relaunch it to see the host change ([rex] app_relaunch is off)")
        return False
    if running:
        subprocess.run(["osascript", "-e", f'tell application "{APP_NAME}" to quit'], capture_output=True, check=False)
        deadline = time.time() + 30
        while _app_running() and time.time() < deadline:
            time.sleep(0.5)
        if _app_running():
            _say("Rex.app didn't quit; host list unchanged")
            return False
    data = _read_app_list()
    changed = edit(data)
    if changed:
        _write_app_list(data)
    if running:
        subprocess.run(["open", "-g", "-a", APP_NAME], capture_output=True, check=False)
    return changed


def _server_ids(cli: str, endpoint: str) -> tuple[str | None, str | None]:
    """The host and instance ids the app records for a server, read from the server itself."""
    r = _run(cli, "-S", endpoint, "whoami", "--json")
    try:
        d = json.loads(r.stdout)
    except json.JSONDecodeError:
        return None, None
    return d.get("host_id") or d.get("host"), d.get("instance_id") or d.get("instance")


def app_connected(cli: str, endpoint: str) -> bool:
    r = _run(cli, "-S", endpoint, "client", "ls", "--json")
    try:
        clients = json.loads(r.stdout or "[]")
        clients = clients if isinstance(clients, list) else clients.get("clients", [])
    except json.JSONDecodeError:
        return " app " in r.stdout
    return any((c.get("info") or {}).get("kind") == "app" or c.get("kind") == "app" for c in clients)


def ensure_host(cfg: dict, workspace: str, endpoint: str, wait: float = 60) -> None:
    name = label(cfg, workspace)
    cli = _cli(cfg)
    if cli and app_connected(cli, endpoint):
        return  # already in Rex.app and connected
    host_id, instance_id = _server_ids(cli, endpoint) if cli else (None, None)

    def edit(data: dict) -> bool:
        records = data["records"]
        existing = next((r for r in records if r.get("name", "").lower() == name.lower()), None)
        if existing is None:
            rec = {
                "acceptsAnonymousClients": False,
                "icon": cfg["rex"]["icon"] or "globe",
                "id": str(uuid.uuid4()).upper(),
                "locators": [endpoint],
                "name": name,
                "preferredURL": endpoint,
            }
            if host_id:
                rec["lastHostID"] = host_id
            if instance_id:
                rec["lastInstanceID"] = instance_id
            records.append(rec)
            return True
        if existing.get("preferredURL") != endpoint or endpoint not in existing.get("locators", []):
            existing["preferredURL"] = endpoint
            existing["locators"] = [endpoint] + [x for x in existing.get("locators", []) if x != endpoint]
            return True
        return False

    try:
        if _edit_app_list(cfg, edit):
            _say(f"Rex host {name} added to Rex.app ({endpoint})")
    except Exception as e:  # noqa: BLE001
        _say(f"can't update Rex.app's hosts ({e}); add {endpoint} with Rex → Add Remote Host…")
        return
    if cli and wait and _app_running():
        deadline = time.time() + wait
        while time.time() < deadline:
            if app_connected(cli, endpoint):
                _say(f"Rex.app is connected to {name}")
                return
            time.sleep(3)
        _say(f"Rex.app hasn't connected to {name} within {int(wait)}s")


def remove_host(cfg: dict, workspace: str) -> None:
    remove_hosts(cfg, [workspace])


def remove_hosts(cfg: dict, workspaces: list[str]) -> None:
    """Remove several workspaces' hosts with a single Rex.app relaunch."""
    names = {label(cfg, w).lower() for w in workspaces}

    def edit(data: dict) -> bool:
        before = len(data["records"])
        data["records"] = [r for r in data["records"] if r.get("name", "").lower() not in names]
        return len(data["records"]) != before

    try:
        if _edit_app_list(cfg, edit):
            _say(f"Rex hosts removed from Rex.app: {', '.join(sorted(names))}")
    except Exception as e:  # noqa: BLE001
        _say(f"can't update Rex.app's hosts ({e}); remove {', '.join(sorted(names))} in Rex yourself")
    # The app mirrors its list into the Rex home; drop the home copies too, if any were made.
    cli = _cli(cfg)
    if cli:
        for n in names:
            _run(cli, "hosts", "remove", n)
