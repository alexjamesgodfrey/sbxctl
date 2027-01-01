"""HTTP control-plane transports for `sbx serve` powered by `httpx` (sync and async)."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import queue
import re
import shlex
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, AsyncIterator, Callable, Iterator, Mapping, Optional

import httpx

from .errors import (
    SbxBridgeError,
    SbxConfigError,
    SbxError,
    SbxNotAwakeError,
    SbxNotFoundError,
    SbxTimeoutError,
    SbxUnsupportedError,
)


def _env_get(name: str, env: Optional[Mapping[str, str]] = None) -> str:
    if env is not None and name in env:
        return str(env[name]).strip()
    return os.environ.get(name, "").strip()


def _guest_config_path(env: Optional[Mapping[str, str]] = None) -> Optional[Path]:
    explicit = _env_get("SBX_GUEST_CONFIG", env)
    candidates = [Path(explicit)] if explicit else [Path("/run/sbx/guest.json"), Path("/run/sbx/config.json")]
    for path in candidates:
        if path.is_file():
            return path
    return None


def _read_guest_config(env: Optional[Mapping[str, str]] = None) -> Optional[dict[str, Any]]:
    path = _guest_config_path(env)
    if path is None:
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def resolve_control_url(
    control_url: Optional[str] = None,
    *,
    env: Optional[Mapping[str, str]] = None,
    binary: Optional[str | Path] = None,
) -> Optional[str]:
    """Resolve the control-plane base URL, or None to use local stdio bridge.

    Precedence:
    1. Explicit `control_url`.
    2. `SBX_CONTROL_URL` environment variable.
    3. Guest config (`/run/sbx/guest.json` or `/run/sbx/config.json`, overridable via
       `SBX_GUEST_CONFIG`) when neither `binary` nor `SBX_BIN` is set.
    """
    if control_url is not None and str(control_url).strip():
        return str(control_url).strip().rstrip("/")
    env_url = _env_get("SBX_CONTROL_URL", env)
    if env_url:
        return env_url.rstrip("/")
    if binary is None and not _env_get("SBX_BIN", env):
        cfg = _read_guest_config(env)
        if cfg:
            for key in ("api", "controlUrl", "control_url"):
                val = cfg.get(key)
                if isinstance(val, str) and val.strip():
                    return val.strip().rstrip("/")
    return None


def resolve_guest_profile(env: Optional[Mapping[str, str]] = None) -> Optional[str]:
    """Return the sandbox's profile name from guest config, if present."""
    cfg = _read_guest_config(env)
    if cfg:
        prof = cfg.get("profile")
        if isinstance(prof, str) and prof.strip():
            return prof.strip()
    return None


def _kept_token_path(url: str, *, state_dir: Optional[str | Path] = None, env: Optional[Mapping[str, str]] = None) -> Path:
    raw_state = (
        str(state_dir).strip()
        if state_dir is not None and str(state_dir).strip()
        else (_env_get("SBX_STATE_DIR", env) or "~/.local/state/sbx")
    )
    digest = hashlib.sha256(url.encode("utf-8")).hexdigest()[:16]
    return Path(raw_state).expanduser() / "control" / f"{digest}.json"


def _read_kept(path: Path, url: str) -> Optional[dict[str, Any]]:
    try:
        kept = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None
    if isinstance(kept, dict) and kept.get("url") == url and isinstance(kept.get("token"), str):
        return kept
    return None


def _write_kept(path: Path, kept: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    data = (json.dumps(dict(kept), indent=2) + "\n").encode("utf-8")
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _jwt_exp(token: str) -> Optional[float]:
    parts = token.split(".")
    if len(parts) < 2:
        return None
    payload = parts[1] + "=" * (-len(parts[1]) % 4)
    try:
        obj = json.loads(base64.urlsafe_b64decode(payload.encode("ascii")).decode("utf-8"))
        exp = obj.get("exp")
        return float(exp) if isinstance(exp, (int, float)) else None
    except Exception:
        return None


def _needs_refresh(kept: Mapping[str, Any]) -> bool:
    exp = kept.get("expiresAt")
    return (
        isinstance(exp, (int, float))
        and (float(exp) - time.time() <= 60.0)
        and bool(kept.get("refreshToken"))
        and bool(kept.get("issuer"))
        and bool(kept.get("clientId"))
    )


def _apply_refresh_response(url: str, kept: Mapping[str, Any], answer: Mapping[str, Any], token_endpoint: str) -> Optional[dict[str, Any]]:
    if answer.get("error"):
        return None
    new_token = answer.get("id_token") or answer.get("access_token")
    if not isinstance(new_token, str) or not new_token:
        return None
    updated = dict(kept)
    updated["url"] = url
    updated["token"] = new_token
    updated["tokenEndpoint"] = token_endpoint
    if answer.get("id_token") and answer.get("access_token"):
        updated["accessToken"] = answer["access_token"]
    elif not answer.get("id_token"):
        updated.pop("accessToken", None)
    if answer.get("refresh_token"):
        updated["refreshToken"] = answer["refresh_token"]
    exp = _jwt_exp(new_token)
    if exp is None and isinstance(answer.get("expires_in"), (int, float)):
        exp = time.time() + float(answer["expires_in"])
    if exp is not None:
        updated["expiresAt"] = exp
    return updated


def _read_guest_token(env: Optional[Mapping[str, str]] = None) -> Optional[str]:
    tok_file = _env_get("SBX_GUEST_TOKEN_FILE", env) or "/run/sbx/token"
    p = Path(tok_file)
    try:
        raw = p.read_text(encoding="utf-8").strip()
        return raw or None
    except OSError:
        return None


def _classify_message_error(message: str) -> SbxError:
    lower = message.lower()
    if any(k in lower for k in ("no configuration:", "not trusted", "changed since you trusted", "not signed in", "unauthorized", "forbidden")):
        return SbxConfigError(message)
    if any(k in lower for k in ("is asleep", "not awake")):
        return SbxNotAwakeError(message)
    if "timed out" in lower or "timeout" in lower:
        return SbxTimeoutError(message)
    if any(k in lower for k in ("does not support", "not supported", "unsupported", "unknown rpc method", "no such command")):
        return SbxUnsupportedError(message)
    if any(k in lower for k in ("no such file", "no such directory", "not found", "no sandbox named", "no sandbox called", "no snapshot", "does not exist")):
        return SbxNotFoundError(message)
    return SbxError(message)


def _http_error(response: httpx.Response, *, body_text: Optional[str] = None) -> SbxError:
    status = response.status_code
    message = ""
    raw = body_text
    if raw is None:
        try:
            raw = response.text
        except Exception:
            raw = ""
    if raw:
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict) and parsed.get("error"):
                message = str(parsed["error"])
        except Exception:
            message = raw.strip()[:500]
    if not message:
        message = f"control plane answered HTTP {status}"
    if status in (401, 403):
        return SbxConfigError(message)
    if status == 404:
        return SbxNotFoundError(message)
    if status in (408, 504):
        return SbxTimeoutError(message)
    if status == 501:
        return SbxUnsupportedError(message)
    return _classify_message_error(message)


def _encode_exec_stdin(command: str, params: Mapping[str, Any]) -> tuple[str, Optional[str]]:
    stdin_text = params.get("stdin")
    stdin_b64 = params.get("stdinBase64")
    if stdin_text is not None and stdin_b64 is not None:
        raise SbxError("pass either stdin or stdinBase64, not both")
    if stdin_text is not None:
        return command, str(stdin_text)
    if stdin_b64 is not None:
        raw = base64.b64decode(str(stdin_b64).encode("ascii"))
        try:
            decoded = raw.decode("utf-8")
            if "\x00" not in decoded:
                return command, decoded
        except UnicodeDecodeError:
            pass
        wrapped = f"base64 -d | bash -c {shlex.quote(command)}"
        return wrapped, base64.b64encode(raw).decode("ascii")
    return command, None


def _build_exec_argv(params: Mapping[str, Any]) -> tuple[list[str], Optional[str]]:
    name = str(params["name"])
    command, stdin = _encode_exec_stdin(str(params["command"]), params)
    argv: list[str] = ["run", name]
    if params.get("cwd") is not None:
        argv.extend(["--cwd", str(params["cwd"])])
    if params.get("timeoutSeconds") is not None:
        argv.extend(["--timeout", str(params["timeoutSeconds"])])
    if params.get("user") is not None:
        argv.extend(["--user", str(params["user"])])
    env_map = params.get("env")
    if isinstance(env_map, Mapping):
        for k, v in env_map.items():
            argv.extend(["--env", f"{k}={v}"])
    if stdin is not None:
        argv.append("--stdin")
    argv.extend(["--", command])
    return argv, stdin


def _provider_prefix(params: Mapping[str, Any]) -> list[str]:
    prov = params.get("provider")
    return ["--provider", str(prov)] if prov else []


_DURATION_RE = re.compile(
    r"^\s*(\d+(?:\.\d+)?)\s*(s|sec|secs|second|seconds|m|min|mins|minute|minutes|h|hr|hrs|hour|hours|d|day|days)?\s*$",
    re.IGNORECASE,
)


def _parse_duration_seconds(raw: Any) -> float:
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        return float(raw)
    text = str(raw).strip()
    m = _DURATION_RE.match(text)
    if not m:
        raise SbxError(f"invalid duration: {raw!r}")
    value = float(m.group(1))
    unit = (m.group(2) or "s").lower()
    if unit.startswith("m"):
        return value * 60.0
    if unit.startswith("h"):
        return value * 3600.0
    if unit.startswith("d"):
        return value * 86400.0
    return value


def _format_minutes(minutes: float) -> str:
    if minutes == 0:
        return "0"
    if float(minutes).is_integer():
        return str(int(minutes))
    return f"{minutes:g}"


def _format_duration_param(val: Any) -> str:
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        n = float(val)
        return f"{int(n)}s" if n.is_integer() else f"{n}s"
    return str(val)


def _format_volume_flag(vol: Mapping[str, Any]) -> str:
    spec = f"{vol['name']}:{vol['mountPath']}"
    if vol.get("readOnly"):
        spec += ":ro"
    if vol.get("subPath"):
        spec += f":subPath={vol['subPath']}"
    return spec


def _format_s3_flag(mount: Mapping[str, Any]) -> str:
    bucket = str(mount["bucket"])
    key_or_prefix = str(mount.get("key") or mount.get("prefix") or "").lstrip("/")
    uri = f"s3://{bucket}/{key_or_prefix}" if key_or_prefix else f"s3://{bucket}"
    spec = f"{uri}:{mount['mountPath']}"
    if mount.get("readOnly") is False:
        spec += ":rw"
    elif mount.get("readOnly") is True:
        spec += ":ro"
    fmt = mount.get("format")
    if fmt:
        spec += f":format={fmt}"
    secret = mount.get("secret")
    if secret:
        spec += f":secret={secret}"
    return spec


def _build_up_argv(params: Mapping[str, Any], *, image_id: Optional[str]) -> list[str]:
    argv = [*_provider_prefix(params), "up", str(params["name"]), "--no-open"]
    if params.get("repo"):
        argv.extend(["--repo", str(params["repo"])])
    if params.get("branch"):
        argv.extend(["--branch", str(params["branch"])])
    if params.get("clone"):
        argv.extend(["--clone", str(params["clone"])])
    if params.get("snapshot") is not None:
        argv.extend(["--snapshot", str(params["snapshot"])])
    if image_id is not None:
        argv.extend(["--image-id", image_id])
    for vol in params.get("volumes") or ():
        argv.extend(["--volume", _format_volume_flag(vol)])
    for s3m in params.get("s3Mounts") or ():
        argv.extend(["--s3-mount", _format_s3_flag(s3m)])
    if params.get("reserveKey") is not None:
        argv.extend(["--reserve-key", str(params["reserveKey"])])
    if params.get("cpu") is not None:
        argv.extend(["--cpu", str(params["cpu"])])
    if params.get("memoryMiB") is not None:
        argv.extend(["--memory", f"{int(params['memoryMiB'])}Mi"])
    elif params.get("memory") is not None:
        argv.extend(["--memory", str(params["memory"])])
    if params.get("gpu") is not None:
        argv.extend(["--gpu", str(params["gpu"])])
    if params.get("timeoutSeconds") is not None:
        argv.extend(["--timeout", _format_duration_param(params["timeoutSeconds"])])
    elif params.get("timeout") is not None:
        argv.extend(["--timeout", str(params["timeout"])])
    if params.get("idleMinutes") is not None:
        argv.extend(["--idle-minutes", str(params["idleMinutes"])])
    elif params.get("idleTimeoutSeconds") is not None:
        argv.extend(["--idle-minutes", str(float(params["idleTimeoutSeconds"]) / 60.0)])
    elif params.get("idleTimeout") is not None:
        argv.extend(["--idle-minutes", _format_minutes(_parse_duration_seconds(params["idleTimeout"]) / 60.0)])
    if params.get("workdir") is not None:
        argv.extend(["--workdir", str(params["workdir"])])
    if params.get("blockNetwork"):
        argv.append("--block-network")
    for host in params.get("egressAllow") or ():
        argv.extend(["--egress-allow", str(host)])
    if params.get("ephemeral"):
        argv.append("--ephemeral")
    if params.get("noSnapshot"):
        argv.append("--no-snapshot")
    if params.get("ttlSeconds") is not None:
        argv.extend(["--ttl", _format_duration_param(params["ttlSeconds"])])
    elif params.get("ttl") is not None:
        argv.extend(["--ttl", _format_duration_param(params["ttl"])])
    tags = params.get("tags")
    if isinstance(tags, Mapping):
        for k, v in tags.items():
            argv.extend(["--tag", f"{k}={v}"])
    if params.get("waitSetup"):
        argv.append("--wait-setup")
    if params.get("pair"):
        argv.append("--pair")
    argv.append("--json")
    return argv


def _build_plan_argv(params: Mapping[str, Any], *, image_id: Optional[str]) -> list[str]:
    argv = [*_provider_prefix(params), "plan", str(params["name"])]
    if params.get("repo"):
        argv.extend(["--repo", str(params["repo"])])
    if image_id is not None:
        argv.extend(["--image-id", image_id])
    for vol in params.get("volumes") or ():
        argv.extend(["--volume", _format_volume_flag(vol)])
    for s3m in params.get("s3Mounts") or ():
        argv.extend(["--s3-mount", _format_s3_flag(s3m)])
    if params.get("gpu") is not None:
        argv.extend(["--gpu", str(params["gpu"])])
    if params.get("timeoutSeconds") is not None:
        argv.extend(["--timeout", _format_duration_param(params["timeoutSeconds"])])
    elif params.get("timeout") is not None:
        argv.extend(["--timeout", str(params["timeout"])])
    if params.get("idleMinutes") is not None:
        argv.extend(["--idle-minutes", str(params["idleMinutes"])])
    elif params.get("idleTimeoutSeconds") is not None:
        argv.extend(["--idle-minutes", str(float(params["idleTimeoutSeconds"]) / 60.0)])
    elif params.get("idleTimeout") is not None:
        argv.extend(["--idle-minutes", _format_minutes(_parse_duration_seconds(params["idleTimeout"]) / 60.0)])
    if params.get("workdir") is not None:
        argv.extend(["--workdir", str(params["workdir"])])
    if params.get("blockNetwork"):
        argv.append("--block-network")
    for host in params.get("egressAllow") or ():
        argv.extend(["--egress-allow", str(host)])
    argv.append("--json")
    return argv


def _parse_json_output(stdout: str, method: str) -> Any:
    text = stdout.strip()
    if not text:
        raise SbxBridgeError(f"{method}: control plane returned empty output")
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        for line in reversed(text.splitlines()):
            line = line.strip()
            if line.startswith("{") or line.startswith("["):
                try:
                    return json.loads(line)
                except json.JSONDecodeError:
                    continue
        raise SbxBridgeError(f"{method}: control plane returned non-JSON output: {text[:300]}")


def _build_file_params(params: Mapping[str, Any], *, is_write: bool) -> dict[str, str]:
    q: dict[str, str] = {"name": str(params["name"]), "path": str(params["path"])}
    if params.get("profile"):
        q["profile"] = str(params["profile"])
    if params.get("provider"):
        q["provider"] = str(params["provider"])
    if params.get("user") is not None:
        q["user"] = str(params["user"])
    if params.get("timeoutSeconds") is not None:
        q["timeout"] = str(params["timeoutSeconds"])
    if is_write:
        if params.get("mode") is not None:
            q["mode"] = str(params["mode"])
        if params.get("mkdir") is not None:
            q["mkdir"] = "true" if params["mkdir"] else "false"
    return q


def _stat_script(path: str) -> str:
    return (
        f"p={shlex.quote(path)}\n"
        'if [ -d "$p" ]; then printf \'dir|0\\n\'\n'
        'elif [ -f "$p" ]; then printf \'file|%s\\n\' "$(wc -c < "$p" | tr -d \' \')"\n'
        'elif [ -e "$p" ] || [ -L "$p" ]; then printf \'other|0\\n\'\n'
        "else printf 'missing|0\\n'\n"
        "fi"
    )


def _parse_stat(path: str, res: Mapping[str, Any]) -> dict[str, Any]:
    if int(res["code"]) != 0:
        raise _classify_message_error((res["stderr"] or res["stdout"]).strip() or f"stat failed (exit {res['code']})")
    line = str(res["stdout"]).strip().splitlines()[-1] if str(res["stdout"]).strip() else "missing|0"
    kind, _, size_str = line.partition("|")
    return {
        "path": path,
        "exists": kind != "missing",
        "isFile": kind == "file",
        "isDir": kind == "dir",
        "size": int(size_str) if size_str.isdigit() else 0,
    }


def _list_script(path: str) -> str:
    return (
        f"p={shlex.quote(path)}\n"
        'if [ ! -e "$p" ]; then exit 66; fi\n'
        'if [ ! -d "$p" ]; then exit 67; fi\n'
        'for f in "$p"/* "$p"/.[!.]* "$p"/..?*; do\n'
        '  [ -e "$f" ] || [ -L "$f" ] || continue\n'
        '  n=${f##*/}\n'
        '  if [ -d "$f" ]; then\n'
        "    printf 'd\\t0\\t%s\\n' \"$n\"\n"
        '  elif [ -f "$f" ]; then\n'
        "    printf 'f\\t%s\\t%s\\n' \"$(wc -c < \"$f\" | tr -d ' ')\" \"$n\"\n"
        "  else\n"
        "    printf 'o\\t0\\t%s\\n' \"$n\"\n"
        "  fi\n"
        "done"
    )


def _parse_list(name: str, path: str, res: Mapping[str, Any]) -> dict[str, Any]:
    code = int(res["code"])
    if code == 66:
        raise SbxNotFoundError(f"no such directory in {name}: {path}")
    if code == 67:
        raise SbxError(f"path in {name} is not a directory: {path}")
    if code != 0:
        raise _classify_message_error((res["stderr"] or res["stdout"]).strip() or f"list failed (exit {code})")
    entries: list[dict[str, Any]] = []
    for raw in str(res["stdout"]).split("\n"):
        if not raw:
            continue
        parts = raw.split("\t", 2)
        if len(parts) != 3:
            continue
        kind, size_str, entry_name = parts
        entries.append({"name": entry_name, "isDir": kind == "d", "size": int(size_str) if size_str.isdigit() else 0})
    entries.sort(key=lambda e: e["name"])
    return {"path": path, "entries": entries}


def _rm_script(path: str, recursive: bool) -> str:
    flag = "rf" if recursive else "f"
    return (
        f"p={shlex.quote(path)}\n"
        'if [ ! -e "$p" ] && [ ! -L "$p" ]; then printf \'0\\n\'; exit 0; fi\n'
        f'rm -{flag} "$p" && printf \'1\\n\''
    )


def _build_simple_cli_argv(method: str, params: Mapping[str, Any]) -> tuple[list[str], Optional[str]]:
    pf = _provider_prefix(params)
    if method == "profile.show":
        argv = ["profile", "settings"]
        if params.get("profile"):
            argv.append(str(params["profile"]))
        argv.append("--json")
        return argv, None
    if method == "doctor":
        return [*pf, "doctor", "--json"], None
    if method == "sandbox.list":
        argv = ["ls"]
        if params.get("local"):
            argv.append("--local")
        if params.get("includeEphemeral"):
            argv.append("--all")
        raw_tags = params.get("tag") or params.get("tags")
        if isinstance(raw_tags, Mapping):
            for k, v in raw_tags.items():
                argv.extend(["--tag", str(k) if v is None else f"{k}={v}"])
        elif isinstance(raw_tags, (list, tuple)):
            for t in raw_tags:
                argv.extend(["--tag", str(t)])
        elif isinstance(raw_tags, str) and raw_tags:
            argv.extend(["--tag", raw_tags])
        argv.append("--json")
        return argv, None
    if method == "sandbox.get":
        argv = ["ls"]
        if params.get("local"):
            argv.append("--local")
        argv.extend(["--all", "--json"])
        return argv, None
    if method == "sandbox.check":
        return [*pf, "ls", "--all", "--json"], None
    if method == "sandbox.sleep":
        return ["sleep", str(params["name"]), "--json"], None
    if method == "sandbox.rm":
        names = list(params.get("names") or ([params["name"]] if params.get("name") else []))
        argv = ["rm", *[str(n) for n in names]]
        if params.get("force"):
            argv.append("--force")
        if params.get("keepSnapshot"):
            argv.append("--keep-snapshot")
        argv.append("--json")
        return argv, None
    if method == "sandbox.snapshot":
        return ["snapshot", str(params["name"]), "--json"], None
    if method == "sandbox.snapshots":
        return ["snapshot", str(params["name"]), "--ls", "--json"], None
    if method == "sandbox.restore":
        argv = ["restore", str(params["name"])]
        if params.get("snapshotId") is not None:
            argv.append(str(params["snapshotId"]))
        if params.get("wake") is False:
            argv.append("--no-wake")
        if params.get("waitSetup"):
            argv.append("--wait-setup")
        argv.append("--json")
        return argv, None
    if method == "sandbox.resize":
        argv = ["resize", str(params["name"])]
        if params.get("cpu") is not None:
            argv.extend(["--cpu", str(params["cpu"])])
        if params.get("memoryMiB") is not None:
            argv.extend(["--memory", f"{int(params['memoryMiB'])}Mi"])
        elif params.get("memory") is not None:
            argv.extend(["--memory", str(params["memory"])])
        if params.get("gpu") is not None:
            argv.extend(["--gpu", str(params["gpu"])])
        if params.get("reset"):
            argv.append("--reset")
        if params.get("wake") is False:
            argv.append("--no-wake")
        if params.get("waitSetup"):
            argv.append("--wait-setup")
        argv.extend(["--no-open", "--json"])
        return argv, None
    if method == "sandbox.url":
        return ["url", str(params["name"]), "--json"], None
    if method == "sandbox.inspect":
        return ["inspect", str(params["name"]), "--json"], None
    if method == "sandbox.activity":
        return ["activity", str(params["name"]), "--json"], None
    if method == "sandbox.logs":
        argv = ["logs", str(params["name"])]
        if params.get("lines") is not None:
            argv.extend(["-n", str(int(params["lines"]))])
        return argv, None
    if method == "sandbox.setup":
        return ["setup", str(params["name"])], None
    if method == "sandbox.tag":
        argv = ["tag", str(params["name"])]
        set_map = params.get("set")
        if isinstance(set_map, Mapping):
            for k, v in set_map.items():
                argv.append(f"{k}={v}")
        for k in params.get("remove") or ():
            argv.extend(["--rm", str(k)])
        argv.append("--json")
        return argv, None
    if method == "reserve.list":
        argv = [*pf, "reserve", "ls"]
        if params.get("key") is not None:
            argv.extend(["--key", str(params["key"])])
        argv.append("--json")
        return argv, None
    if method == "reserve.rm":
        argv = [*pf, "reserve", "rm"]
        if params.get("all"):
            argv.append("--all")
        elif params.get("key") is not None:
            argv.extend(["--key", str(params["key"])])
        else:
            argv.extend([str(i) for i in (params.get("ids") or ())])
        argv.append("--json")
        return argv, None
    if method == "command.run":
        cmd_words = str(params["command"]).strip().split()
        argv = [*pf, *cmd_words]
        values = params.get("values")
        if isinstance(values, Mapping):
            for k, v in values.items():
                if v is True:
                    argv.append(f"--{k}")
                elif v is not False and v is not None:
                    argv.extend([f"--{k}", str(v)])
        for a in params.get("args") or ():
            argv.append(str(a))
        return argv, None
    raise SbxUnsupportedError(f"unknown RPC method \"{method}\"")


def _parse_ndjson_event(line: str) -> Optional[dict[str, Any]]:
    text = line.strip()
    if not text:
        return None
    try:
        ev = json.loads(text)
    except json.JSONDecodeError as exc:
        raise SbxBridgeError(f"invalid NDJSON line from control plane: {exc}") from exc
    return ev if isinstance(ev, dict) else None


class _StreamAborted(Exception):
    pass


@dataclass
class _SyncWriteHandle:
    path: str
    q: queue.Queue[Optional[bytes]] = field(default_factory=lambda: queue.Queue(maxsize=4))
    next_seq: int = 0
    received: int = 0
    aborted: bool = False
    error: Optional[Exception] = None
    result: Optional[dict[str, Any]] = None
    thread: Optional[threading.Thread] = None


@dataclass
class _AsyncWriteHandle:
    path: str
    q: asyncio.Queue[Optional[bytes]] = field(default_factory=lambda: asyncio.Queue(maxsize=4))
    next_seq: int = 0
    received: int = 0
    aborted: bool = False
    error: Optional[Exception] = None
    result: Optional[dict[str, Any]] = None
    task: Optional[asyncio.Task[None]] = None


class SyncHttpControlTransport:
    """Thread-safe synchronous HTTP transport for `sbx serve` backed by `httpx`."""

    def __init__(
        self,
        *,
        url: str,
        token: Optional[str] = None,
        state_dir: Optional[str | Path] = None,
        env: Optional[Mapping[str, str]] = None,
        on_stderr: Optional[Callable[[str], None]] = None,
        default_timeout: Optional[float] = None,
        client: Optional[httpx.Client] = None,
        transport: Optional[httpx.BaseTransport] = None,
    ) -> None:
        self._url = url.strip().rstrip("/")
        self._explicit_token = token.strip() if token else None
        self._state_dir = state_dir
        self._env = dict(env) if env is not None else None
        self._on_stderr = on_stderr
        self._default_timeout = default_timeout
        self._owns_client = client is None
        self._client = client or httpx.Client(base_url=self._url, timeout=default_timeout or 120.0, transport=transport)
        self._closed = False
        self._lock = threading.RLock()
        self._writes: dict[str, _SyncWriteHandle] = {}

    @property
    def url(self) -> str:
        return self._url

    @property
    def is_running(self) -> bool:
        return not self._closed

    def _timeout(self, timeout: Optional[float]) -> Optional[float]:
        return timeout if timeout is not None else self._default_timeout

    def _auth_headers(self) -> dict[str, str]:
        if self._explicit_token:
            return {"Authorization": f"Bearer {self._explicit_token}"}
        env_tok = _env_get("SBX_TOKEN", self._env)
        if env_tok:
            headers = {"Authorization": f"Bearer {env_tok}"}
            access = _env_get("SBX_ACCESS_TOKEN", self._env)
            if access:
                headers["X-Sbx-Access-Token"] = access
            return headers
        kept_path = _kept_token_path(self._url, state_dir=self._state_dir, env=self._env)
        kept = _read_kept(kept_path, self._url)
        if kept is not None:
            if _needs_refresh(kept):
                refreshed = self._refresh_kept(kept_path, kept)
                if refreshed is not None:
                    kept = refreshed
            headers = {"Authorization": f"Bearer {kept['token']}"}
            access = kept.get("accessToken")
            if isinstance(access, str) and access:
                headers["X-Sbx-Access-Token"] = access
            return headers
        guest_tok = _read_guest_token(self._env)
        if guest_tok:
            return {"Authorization": f"Bearer {guest_tok}"}
        return {}

    def _refresh_kept(self, path: Path, kept: dict[str, Any]) -> Optional[dict[str, Any]]:
        try:
            endpoint = kept.get("tokenEndpoint")
            if not isinstance(endpoint, str) or not endpoint:
                issuer = str(kept["issuer"]).rstrip("/")
                disc = self._client.get(f"{issuer}/.well-known/openid-configuration", timeout=20.0)
                if disc.status_code >= 400:
                    return None
                endpoint = disc.json().get("token_endpoint")
            if not isinstance(endpoint, str) or not endpoint:
                return None
            resp = self._client.post(
                endpoint,
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": str(kept["refreshToken"]),
                    "client_id": str(kept["clientId"]),
                },
                headers={"Accept": "application/json"},
                timeout=20.0,
            )
            if resp.status_code >= 400:
                return None
            updated = _apply_refresh_response(self._url, kept, resp.json(), endpoint)
            if updated is not None:
                _write_kept(path, updated)
            return updated
        except Exception:
            return None

    def _request_json(self, method: str, path: str, *, timeout: Optional[float] = None) -> Any:
        try:
            resp = self._client.request(method, path, headers=self._auth_headers(), timeout=self._timeout(timeout))
        except httpx.TimeoutException as exc:
            raise SbxTimeoutError(f"{method} {path} timed out: {exc}") from exc
        except httpx.HTTPError as exc:
            raise SbxBridgeError(f"could not reach control plane at {self._url}: {exc}") from exc
        if resp.status_code >= 400:
            raise _http_error(resp)
        return resp.json()

    def _run_ndjson(
        self,
        argv: list[str],
        *,
        profile: Optional[str] = None,
        stdin: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"argv": argv}
        if profile:
            payload["profile"] = profile
        if stdin is not None:
            payload["stdin"] = stdin
        out_parts: list[str] = []
        err_parts: list[str] = []
        exit_code: Optional[int] = None
        last_sandbox: Any = None
        last_urls: Any = None
        try:
            with self._client.stream(
                "POST",
                "/v1/run",
                json=payload,
                headers=self._auth_headers(),
                timeout=self._timeout(timeout),
            ) as resp:
                if resp.status_code >= 400:
                    body = resp.read().decode("utf-8", errors="replace")
                    raise _http_error(resp, body_text=body)
                for line in resp.iter_lines():
                    ev = _parse_ndjson_event(line)
                    if not ev:
                        continue
                    if "out" in ev:
                        out_parts.append(str(ev["out"]))
                    if "err" in ev:
                        chunk = str(ev["err"])
                        err_parts.append(chunk)
                        if self._on_stderr is not None:
                            for el in chunk.splitlines():
                                try:
                                    self._on_stderr(el)
                                except Exception:
                                    pass
                    if "sandbox" in ev:
                        last_sandbox = ev["sandbox"]
                    if "urls" in ev:
                        last_urls = ev["urls"]
                    if "error" in ev:
                        raise _classify_message_error(str(ev["error"]))
                    if "exit" in ev:
                        exit_code = int(ev["exit"])
        except httpx.TimeoutException as exc:
            raise SbxTimeoutError(f"POST /v1/run timed out: {exc}") from exc
        except httpx.HTTPError as exc:
            raise SbxBridgeError(f"could not reach control plane at {self._url}: {exc}") from exc
        return {
            "code": 0 if exit_code is None else exit_code,
            "stdout": "".join(out_parts),
            "stderr": "".join(err_parts),
            "sandbox": last_sandbox,
            "urls": last_urls,
        }

    def _run_checked_json(self, method: str, argv: list[str], params: Mapping[str, Any], *, stdin: Optional[str] = None, timeout: Optional[float] = None) -> Any:
        res = self._run_ndjson(argv, profile=params.get("profile"), stdin=stdin, timeout=timeout)
        if res["code"] != 0:
            msg = (res["stderr"] or res["stdout"]).strip() or f"{method} failed (exit {res['code']})"
            raise _classify_message_error(msg)
        return _parse_json_output(res["stdout"], method)

    def _resolve_image_id(self, params: Mapping[str, Any], timeout: Optional[float]) -> Optional[str]:
        raw_img = params.get("image")
        if raw_img is None:
            return None
        if isinstance(raw_img, str):
            return raw_img
        if isinstance(raw_img, Mapping):
            build_params: dict[str, Any] = dict(raw_img)
            if params.get("profile"):
                build_params["profile"] = params["profile"]
            if params.get("provider"):
                build_params["provider"] = params["provider"]
            built = self.call("image.build", build_params, timeout=timeout)
            return str(built["imageId"])
        raise SbxError("image must be an image ID string or { base?, commands? } object")

    def call(
        self,
        method: str,
        params: Optional[Mapping[str, Any]] = None,
        *,
        timeout: Optional[float] = None,
    ) -> Any:
        if self._closed:
            raise SbxBridgeError("sbx HTTP control client is closed")
        p = dict(params or {})

        if method == "ping":
            about = self._request_json("GET", "/v1", timeout=timeout)
            headers = self._auth_headers()
            is_sandbox_token = headers.get("Authorization", "").startswith("Bearer v1.")
            if not is_sandbox_token and (about.get("signIn") is not None or headers):
                self._request_json("GET", "/v1/me", timeout=timeout)
            return {
                "ok": True,
                "protocolVersion": 1,
                "name": str(about.get("name", "sbxctl")),
                "version": str(about.get("version", "")),
                "capabilities": ["file.stream"],
                "transport": "http",
            }
        if method == "version":
            about = self._request_json("GET", "/v1", timeout=timeout)
            return {
                "protocolVersion": 1,
                "name": str(about.get("name", "sbxctl")),
                "version": str(about.get("version", "")),
                "commit": None,
                "pinned": False,
            }
        if method == "config.reload":
            return {"reloaded": True}
        if method == "profile.list":
            about = self._request_json("GET", "/v1", timeout=timeout)
            default_prof = about.get("defaultProfile")
            profiles = [{"name": str(name), "default": name == default_prof} for name in (about.get("profiles") or ())]
            return {"profiles": profiles, "default": default_prof}
        if method == "dataset.push":
            raise SbxUnsupportedError(
                "dataset_push uploads from the local filesystem; use local sbx CLI/bridge or run `sbx dataset push` locally"
            )
        if method == "image.build":
            spec = {k: p[k] for k in ("base", "commands") if p.get(k) is not None}
            return self._run_checked_json(method, [*_provider_prefix(p), "_image", "build"], p, stdin=json.dumps(spec), timeout=timeout)
        if method == "image.rm":
            return self._run_checked_json(method, [*_provider_prefix(p), "_image", "rm", str(p["imageId"])], p, timeout=timeout)
        if method == "file.read":
            try:
                resp = self._client.get(
                    "/v1/files",
                    params=_build_file_params(p, is_write=False),
                    headers=self._auth_headers(),
                    timeout=self._timeout(timeout),
                )
            except httpx.TimeoutException as exc:
                raise SbxTimeoutError(f"GET /v1/files timed out: {exc}") from exc
            except httpx.HTTPError as exc:
                raise SbxBridgeError(f"could not reach control plane at {self._url}: {exc}") from exc
            if resp.status_code >= 400:
                raise _http_error(resp)
            raw = resp.content
            return {"path": str(p["path"]), "contentBase64": base64.b64encode(raw).decode("ascii"), "size": len(raw)}
        if method == "file.write":
            raw = base64.b64decode(str(p["contentBase64"]).encode("ascii"))
            headers = {**self._auth_headers(), "Content-Type": "application/octet-stream"}
            try:
                resp = self._client.put(
                    "/v1/files",
                    params=_build_file_params(p, is_write=True),
                    headers=headers,
                    content=raw,
                    timeout=self._timeout(timeout),
                )
            except httpx.TimeoutException as exc:
                raise SbxTimeoutError(f"PUT /v1/files timed out: {exc}") from exc
            except httpx.HTTPError as exc:
                raise SbxBridgeError(f"could not reach control plane at {self._url}: {exc}") from exc
            if resp.status_code >= 400:
                raise _http_error(resp)
            data = resp.json()
            return {"path": str(p["path"]), "size": int(data.get("size", len(raw)))}
        if method == "file.write.open":
            hid = uuid.uuid4().hex
            entry = _SyncWriteHandle(path=str(p["path"]))
            query = _build_file_params(p, is_write=True)
            headers = {**self._auth_headers(), "Content-Type": "application/octet-stream"}
            eff_timeout = self._timeout(timeout)

            def _gen() -> Iterator[bytes]:
                while True:
                    chunk = entry.q.get()
                    if entry.aborted:
                        raise _StreamAborted()
                    if chunk is None:
                        return
                    if chunk:
                        yield chunk

            def _worker() -> None:
                try:
                    resp = self._client.put("/v1/files", params=query, headers=headers, content=_gen(), timeout=eff_timeout)
                    if resp.status_code >= 400:
                        entry.error = _http_error(resp)
                        return
                    data = resp.json()
                    entry.result = {"path": entry.path, "size": int(data.get("size", entry.received)), "aborted": False}
                except _StreamAborted:
                    return
                except httpx.TimeoutException as exc:
                    entry.error = SbxTimeoutError(f"PUT /v1/files timed out: {exc}")
                except httpx.HTTPError as exc:
                    entry.error = SbxBridgeError(f"could not reach control plane at {self._url}: {exc}")
                except Exception as exc:
                    entry.error = exc

            t = threading.Thread(target=_worker, daemon=True, name=f"sbx-http-put-{hid[:8]}")
            entry.thread = t
            with self._lock:
                self._writes[hid] = entry
            t.start()
            return {"handleId": hid}
        if method == "file.write.chunk":
            hid = str(p["handleId"])
            with self._lock:
                entry = self._writes.get(hid)
            if entry is None:
                raise SbxNotFoundError(f"no open file write handle: {hid}")
            if entry.error is not None:
                raise entry.error
            seq = int(p["seq"])
            if seq != entry.next_seq:
                raise SbxError(f"expected chunk seq {entry.next_seq}, got {seq}")
            chunk = base64.b64decode(str(p["dataBase64"]).encode("ascii"))
            while True:
                if entry.error is not None:
                    raise entry.error
                if entry.thread is not None and not entry.thread.is_alive():
                    if entry.error is not None:
                        raise entry.error
                    raise SbxBridgeError("file write worker exited unexpectedly")
                try:
                    entry.q.put(chunk, timeout=0.1)
                    break
                except queue.Full:
                    continue
            entry.next_seq += 1
            entry.received += len(chunk)
            return {"ok": True, "received": entry.received}
        if method == "file.write.close":
            hid = str(p["handleId"])
            with self._lock:
                entry = self._writes.pop(hid, None)
            if entry is None:
                raise SbxNotFoundError(f"no open file write handle: {hid}")
            abort = bool(p.get("abort", False))
            if abort:
                entry.aborted = True
                try:
                    entry.q.put_nowait(None)
                except queue.Full:
                    try:
                        entry.q.get_nowait()
                    except queue.Empty:
                        pass
                    try:
                        entry.q.put_nowait(None)
                    except queue.Full:
                        pass
                if entry.thread is not None:
                    entry.thread.join(timeout=5.0)
                return {"path": entry.path, "size": 0, "aborted": True}
            while True:
                if entry.error is not None:
                    raise entry.error
                if entry.thread is not None and not entry.thread.is_alive():
                    break
                try:
                    entry.q.put(None, timeout=0.1)
                    break
                except queue.Full:
                    continue
            if entry.thread is not None:
                entry.thread.join(timeout=(timeout or 600.0))
            if entry.error is not None:
                raise entry.error
            return entry.result or {"path": entry.path, "size": entry.received, "aborted": False}
        if method == "sandbox.exec":
            argv, stdin = _build_exec_argv(p)
            res = self._run_ndjson(argv, profile=p.get("profile"), stdin=stdin, timeout=timeout)
            return {"code": res["code"], "stdout": res["stdout"], "stderr": res["stderr"]}
        if method == "file.stat":
            res = self.call("sandbox.exec", {"name": p["name"], "command": _stat_script(str(p["path"])), "user": p.get("user"), "profile": p.get("profile"), "timeoutSeconds": p.get("timeoutSeconds", 60)}, timeout=timeout)
            return _parse_stat(str(p["path"]), res)
        if method == "file.list":
            res = self.call("sandbox.exec", {"name": p["name"], "command": _list_script(str(p["path"])), "user": p.get("user"), "profile": p.get("profile"), "timeoutSeconds": p.get("timeoutSeconds", 60)}, timeout=timeout)
            return _parse_list(str(p["name"]), str(p["path"]), res)
        if method == "file.rm":
            res = self.call("sandbox.exec", {"name": p["name"], "command": _rm_script(str(p["path"]), bool(p.get("recursive"))), "user": p.get("user"), "profile": p.get("profile"), "timeoutSeconds": p.get("timeoutSeconds", 60)}, timeout=timeout)
            if int(res["code"]) != 0:
                raise _classify_message_error((res["stderr"] or res["stdout"]).strip() or f"rm failed (exit {res['code']})")
            removed = str(res["stdout"]).strip().splitlines()[-1] == "1" if str(res["stdout"]).strip() else False
            return {"path": str(p["path"]), "removed": removed}
        if method == "sandbox.up":
            image_id = self._resolve_image_id(p, timeout)
            argv = _build_up_argv(p, image_id=image_id)
            return self._run_checked_json(method, argv, p, timeout=timeout)
        if method == "sandbox.plan":
            image_id = self._resolve_image_id(p, timeout)
            argv = _build_plan_argv(p, image_id=image_id)
            return self._run_checked_json(method, argv, p, timeout=timeout)
        if method == "reserve.create":
            image_id = self._resolve_image_id(p, timeout)
            argv = [*_provider_prefix(p), "reserve", "--count", str(int(p["count"]))]
            if p.get("ttl") is not None:
                argv.extend(["--ttl", _format_duration_param(p["ttl"])])
            if p.get("wait"):
                argv.append("--wait")
            if p.get("warm"):
                argv.append("--warm")
            if p.get("key") is not None:
                argv.extend(["--key", str(p["key"])])
            if image_id is not None:
                argv.extend(["--image-id", image_id])
            if p.get("noImage"):
                argv.append("--no-image")
            argv.append("--json")
            return self._run_checked_json(method, argv, p, timeout=timeout)
        if method == "sandbox.get":
            argv, stdin = _build_simple_cli_argv(method, p)
            data = self._run_checked_json(method, argv, p, stdin=stdin, timeout=timeout)
            target = str(p["name"])
            for item in data.get("sandboxes") or ():
                if isinstance(item, Mapping) and item.get("name") == target:
                    return {"sandbox": item}
            return {"sandbox": None}
        if method == "sandbox.rm":
            argv, stdin = _build_simple_cli_argv(method, p)
            res = self._run_ndjson(argv, profile=p.get("profile"), stdin=stdin, timeout=timeout)
            if res["code"] != 0:
                raise _classify_message_error((res["stderr"] or res["stdout"]).strip() or f"rm failed (exit {res['code']})")
            names = list(p.get("names") or ([p["name"]] if p.get("name") else []))
            return {"removed": names}
        if method == "sandbox.logs":
            argv, stdin = _build_simple_cli_argv(method, p)
            res = self._run_ndjson(argv, profile=p.get("profile"), stdin=stdin, timeout=timeout)
            if res["code"] != 0:
                raise _classify_message_error((res["stderr"] or res["stdout"]).strip() or f"logs failed (exit {res['code']})")
            return {"sandbox": str(p["name"]), "logs": res["stdout"]}
        if method == "sandbox.setup":
            argv, stdin = _build_simple_cli_argv(method, p)
            res = self._run_ndjson(argv, profile=p.get("profile"), stdin=stdin, timeout=timeout)
            return {"sandbox": str(p["name"]), "exitCode": res["code"], "output": res["stdout"] + res["stderr"]}
        if method == "command.run":
            argv, stdin = _build_simple_cli_argv(method, p)
            res = self._run_ndjson(argv, profile=p.get("profile"), stdin=stdin, timeout=timeout)
            if res["code"] != 0:
                raise _classify_message_error((res["stderr"] or res["stdout"]).strip() or f"command failed (exit {res['code']})")
            parsed = None
            if res["stdout"].strip():
                try:
                    parsed = json.loads(res["stdout"].strip())
                except json.JSONDecodeError:
                    parsed = None
            return {"exitCode": res["code"], "output": res["stdout"], "json": parsed}

        argv, stdin = _build_simple_cli_argv(method, p)
        return self._run_checked_json(method, argv, p, stdin=stdin, timeout=timeout)

    def stream(
        self,
        method: str,
        params: Optional[Mapping[str, Any]] = None,
        *,
        timeout: Optional[float] = None,
    ) -> Iterator[tuple[str, Any]]:
        if self._closed:
            raise SbxBridgeError("sbx HTTP control client is closed")
        p = dict(params or {})

        if method == "file.read.stream":
            chunk_size = max(4096, min(1024 * 1024, int(p.get("chunkSize") or 256 * 1024)))
            total = 0
            try:
                with self._client.stream(
                    "GET",
                    "/v1/files",
                    params=_build_file_params(p, is_write=False),
                    headers=self._auth_headers(),
                    timeout=self._timeout(timeout),
                ) as resp:
                    if resp.status_code >= 400:
                        body = resp.read().decode("utf-8", errors="replace")
                        raise _http_error(resp, body_text=body)
                    for chunk in resp.iter_bytes(chunk_size):
                        if chunk:
                            total += len(chunk)
                            yield ("chunk", ("data", base64.b64encode(chunk).decode("ascii")))
            except httpx.TimeoutException as exc:
                raise SbxTimeoutError(f"GET /v1/files timed out: {exc}") from exc
            except httpx.HTTPError as exc:
                raise SbxBridgeError(f"could not reach control plane at {self._url}: {exc}") from exc
            yield ("result", {"path": str(p["path"]), "size": total})
            return

        if method == "sandbox.exec":
            argv, stdin = _build_exec_argv(p)
            payload: dict[str, Any] = {"argv": argv}
            if p.get("profile"):
                payload["profile"] = p["profile"]
            if stdin is not None:
                payload["stdin"] = stdin
            out_parts: list[str] = []
            err_parts: list[str] = []
            exit_code: Optional[int] = None
            try:
                with self._client.stream(
                    "POST",
                    "/v1/run",
                    json=payload,
                    headers=self._auth_headers(),
                    timeout=self._timeout(timeout),
                ) as resp:
                    if resp.status_code >= 400:
                        body = resp.read().decode("utf-8", errors="replace")
                        raise _http_error(resp, body_text=body)
                    for line in resp.iter_lines():
                        ev = _parse_ndjson_event(line)
                        if not ev:
                            continue
                        if "out" in ev:
                            chunk = str(ev["out"])
                            out_parts.append(chunk)
                            yield ("chunk", ("stdout", chunk))
                        if "err" in ev:
                            chunk = str(ev["err"])
                            err_parts.append(chunk)
                            yield ("chunk", ("stderr", chunk))
                        if "error" in ev:
                            raise _classify_message_error(str(ev["error"]))
                        if "exit" in ev:
                            exit_code = int(ev["exit"])
            except httpx.TimeoutException as exc:
                raise SbxTimeoutError(f"POST /v1/run timed out: {exc}") from exc
            except httpx.HTTPError as exc:
                raise SbxBridgeError(f"could not reach control plane at {self._url}: {exc}") from exc
            yield ("result", {"code": 0 if exit_code is None else exit_code, "stdout": "".join(out_parts), "stderr": "".join(err_parts)})
            return

        raise SbxUnsupportedError(f"streaming RPC method not supported over HTTP: {method}")

    def close(self) -> None:
        self._closed = True
        with self._lock:
            writes = list(self._writes.values())
            self._writes.clear()
        for entry in writes:
            entry.aborted = True
            try:
                entry.q.put_nowait(None)
            except queue.Full:
                pass
        if self._owns_client:
            self._client.close()


class AsyncHttpControlTransport:
    """Asynchronous HTTP transport for `sbx serve` backed by `httpx.AsyncClient`."""

    def __init__(
        self,
        *,
        url: str,
        token: Optional[str] = None,
        state_dir: Optional[str | Path] = None,
        env: Optional[Mapping[str, str]] = None,
        on_stderr: Optional[Callable[[str], None]] = None,
        default_timeout: Optional[float] = None,
        client: Optional[httpx.AsyncClient] = None,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ) -> None:
        self._url = url.strip().rstrip("/")
        self._explicit_token = token.strip() if token else None
        self._state_dir = state_dir
        self._env = dict(env) if env is not None else None
        self._on_stderr = on_stderr
        self._default_timeout = default_timeout
        self._owns_client = client is None
        self._client = client or httpx.AsyncClient(base_url=self._url, timeout=default_timeout or 120.0, transport=transport)
        self._closed = False
        self._writes: dict[str, _AsyncWriteHandle] = {}

    @property
    def url(self) -> str:
        return self._url

    @property
    def is_running(self) -> bool:
        return not self._closed

    def _timeout(self, timeout: Optional[float]) -> Optional[float]:
        return timeout if timeout is not None else self._default_timeout

    async def _auth_headers(self) -> dict[str, str]:
        if self._explicit_token:
            return {"Authorization": f"Bearer {self._explicit_token}"}
        env_tok = _env_get("SBX_TOKEN", self._env)
        if env_tok:
            headers = {"Authorization": f"Bearer {env_tok}"}
            access = _env_get("SBX_ACCESS_TOKEN", self._env)
            if access:
                headers["X-Sbx-Access-Token"] = access
            return headers
        kept_path = _kept_token_path(self._url, state_dir=self._state_dir, env=self._env)
        kept = _read_kept(kept_path, self._url)
        if kept is not None:
            if _needs_refresh(kept):
                refreshed = await self._refresh_kept(kept_path, kept)
                if refreshed is not None:
                    kept = refreshed
            headers = {"Authorization": f"Bearer {kept['token']}"}
            access = kept.get("accessToken")
            if isinstance(access, str) and access:
                headers["X-Sbx-Access-Token"] = access
            return headers
        guest_tok = _read_guest_token(self._env)
        if guest_tok:
            return {"Authorization": f"Bearer {guest_tok}"}
        return {}

    async def _refresh_kept(self, path: Path, kept: dict[str, Any]) -> Optional[dict[str, Any]]:
        try:
            endpoint = kept.get("tokenEndpoint")
            if not isinstance(endpoint, str) or not endpoint:
                issuer = str(kept["issuer"]).rstrip("/")
                disc = await self._client.get(f"{issuer}/.well-known/openid-configuration", timeout=20.0)
                if disc.status_code >= 400:
                    return None
                endpoint = disc.json().get("token_endpoint")
            if not isinstance(endpoint, str) or not endpoint:
                return None
            resp = await self._client.post(
                endpoint,
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": str(kept["refreshToken"]),
                    "client_id": str(kept["clientId"]),
                },
                headers={"Accept": "application/json"},
                timeout=20.0,
            )
            if resp.status_code >= 400:
                return None
            updated = _apply_refresh_response(self._url, kept, resp.json(), endpoint)
            if updated is not None:
                _write_kept(path, updated)
            return updated
        except Exception:
            return None

    async def _request_json(self, method: str, path: str, *, timeout: Optional[float] = None) -> Any:
        headers = await self._auth_headers()
        try:
            resp = await self._client.request(method, path, headers=headers, timeout=self._timeout(timeout))
        except httpx.TimeoutException as exc:
            raise SbxTimeoutError(f"{method} {path} timed out: {exc}") from exc
        except httpx.HTTPError as exc:
            raise SbxBridgeError(f"could not reach control plane at {self._url}: {exc}") from exc
        if resp.status_code >= 400:
            raise _http_error(resp)
        return resp.json()

    async def _run_ndjson(
        self,
        argv: list[str],
        *,
        profile: Optional[str] = None,
        stdin: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"argv": argv}
        if profile:
            payload["profile"] = profile
        if stdin is not None:
            payload["stdin"] = stdin
        headers = await self._auth_headers()
        out_parts: list[str] = []
        err_parts: list[str] = []
        exit_code: Optional[int] = None
        last_sandbox: Any = None
        last_urls: Any = None
        try:
            async with self._client.stream(
                "POST",
                "/v1/run",
                json=payload,
                headers=headers,
                timeout=self._timeout(timeout),
            ) as resp:
                if resp.status_code >= 400:
                    body = (await resp.aread()).decode("utf-8", errors="replace")
                    raise _http_error(resp, body_text=body)
                async for line in resp.aiter_lines():
                    ev = _parse_ndjson_event(line)
                    if not ev:
                        continue
                    if "out" in ev:
                        out_parts.append(str(ev["out"]))
                    if "err" in ev:
                        chunk = str(ev["err"])
                        err_parts.append(chunk)
                        if self._on_stderr is not None:
                            for el in chunk.splitlines():
                                try:
                                    self._on_stderr(el)
                                except Exception:
                                    pass
                    if "sandbox" in ev:
                        last_sandbox = ev["sandbox"]
                    if "urls" in ev:
                        last_urls = ev["urls"]
                    if "error" in ev:
                        raise _classify_message_error(str(ev["error"]))
                    if "exit" in ev:
                        exit_code = int(ev["exit"])
        except httpx.TimeoutException as exc:
            raise SbxTimeoutError(f"POST /v1/run timed out: {exc}") from exc
        except httpx.HTTPError as exc:
            raise SbxBridgeError(f"could not reach control plane at {self._url}: {exc}") from exc
        return {
            "code": 0 if exit_code is None else exit_code,
            "stdout": "".join(out_parts),
            "stderr": "".join(err_parts),
            "sandbox": last_sandbox,
            "urls": last_urls,
        }

    async def _run_checked_json(self, method: str, argv: list[str], params: Mapping[str, Any], *, stdin: Optional[str] = None, timeout: Optional[float] = None) -> Any:
        res = await self._run_ndjson(argv, profile=params.get("profile"), stdin=stdin, timeout=timeout)
        if res["code"] != 0:
            msg = (res["stderr"] or res["stdout"]).strip() or f"{method} failed (exit {res['code']})"
            raise _classify_message_error(msg)
        return _parse_json_output(res["stdout"], method)

    async def _resolve_image_id(self, params: Mapping[str, Any], timeout: Optional[float]) -> Optional[str]:
        raw_img = params.get("image")
        if raw_img is None:
            return None
        if isinstance(raw_img, str):
            return raw_img
        if isinstance(raw_img, Mapping):
            build_params: dict[str, Any] = dict(raw_img)
            if params.get("profile"):
                build_params["profile"] = params["profile"]
            if params.get("provider"):
                build_params["provider"] = params["provider"]
            built = await self.call("image.build", build_params, timeout=timeout)
            return str(built["imageId"])
        raise SbxError("image must be an image ID string or { base?, commands? } object")

    async def call(
        self,
        method: str,
        params: Optional[Mapping[str, Any]] = None,
        *,
        timeout: Optional[float] = None,
    ) -> Any:
        if self._closed:
            raise SbxBridgeError("sbx HTTP control client is closed")
        p = dict(params or {})

        if method == "ping":
            about = await self._request_json("GET", "/v1", timeout=timeout)
            headers = await self._auth_headers()
            is_sandbox_token = headers.get("Authorization", "").startswith("Bearer v1.")
            if not is_sandbox_token and (about.get("signIn") is not None or headers):
                await self._request_json("GET", "/v1/me", timeout=timeout)
            return {
                "ok": True,
                "protocolVersion": 1,
                "name": str(about.get("name", "sbxctl")),
                "version": str(about.get("version", "")),
                "capabilities": ["file.stream"],
                "transport": "http",
            }
        if method == "version":
            about = await self._request_json("GET", "/v1", timeout=timeout)
            return {
                "protocolVersion": 1,
                "name": str(about.get("name", "sbxctl")),
                "version": str(about.get("version", "")),
                "commit": None,
                "pinned": False,
            }
        if method == "config.reload":
            return {"reloaded": True}
        if method == "profile.list":
            about = await self._request_json("GET", "/v1", timeout=timeout)
            default_prof = about.get("defaultProfile")
            profiles = [{"name": str(name), "default": name == default_prof} for name in (about.get("profiles") or ())]
            return {"profiles": profiles, "default": default_prof}
        if method == "dataset.push":
            raise SbxUnsupportedError(
                "dataset_push uploads from the local filesystem; use local sbx CLI/bridge or run `sbx dataset push` locally"
            )
        if method == "image.build":
            spec = {k: p[k] for k in ("base", "commands") if p.get(k) is not None}
            return await self._run_checked_json(method, [*_provider_prefix(p), "_image", "build"], p, stdin=json.dumps(spec), timeout=timeout)
        if method == "image.rm":
            return await self._run_checked_json(method, [*_provider_prefix(p), "_image", "rm", str(p["imageId"])], p, timeout=timeout)
        if method == "file.read":
            headers = await self._auth_headers()
            try:
                resp = await self._client.get(
                    "/v1/files",
                    params=_build_file_params(p, is_write=False),
                    headers=headers,
                    timeout=self._timeout(timeout),
                )
            except httpx.TimeoutException as exc:
                raise SbxTimeoutError(f"GET /v1/files timed out: {exc}") from exc
            except httpx.HTTPError as exc:
                raise SbxBridgeError(f"could not reach control plane at {self._url}: {exc}") from exc
            if resp.status_code >= 400:
                raise _http_error(resp)
            raw = resp.content
            return {"path": str(p["path"]), "contentBase64": base64.b64encode(raw).decode("ascii"), "size": len(raw)}
        if method == "file.write":
            raw = base64.b64decode(str(p["contentBase64"]).encode("ascii"))
            headers = {**(await self._auth_headers()), "Content-Type": "application/octet-stream"}
            try:
                resp = await self._client.put(
                    "/v1/files",
                    params=_build_file_params(p, is_write=True),
                    headers=headers,
                    content=raw,
                    timeout=self._timeout(timeout),
                )
            except httpx.TimeoutException as exc:
                raise SbxTimeoutError(f"PUT /v1/files timed out: {exc}") from exc
            except httpx.HTTPError as exc:
                raise SbxBridgeError(f"could not reach control plane at {self._url}: {exc}") from exc
            if resp.status_code >= 400:
                raise _http_error(resp)
            data = resp.json()
            return {"path": str(p["path"]), "size": int(data.get("size", len(raw)))}
        if method == "file.write.open":
            hid = uuid.uuid4().hex
            entry = _AsyncWriteHandle(path=str(p["path"]))
            query = _build_file_params(p, is_write=True)
            headers = {**(await self._auth_headers()), "Content-Type": "application/octet-stream"}
            eff_timeout = self._timeout(timeout)

            async def _gen() -> AsyncIterator[bytes]:
                while True:
                    chunk = await entry.q.get()
                    if entry.aborted:
                        raise _StreamAborted()
                    if chunk is None:
                        return
                    if chunk:
                        yield chunk

            async def _worker() -> None:
                try:
                    resp = await self._client.put("/v1/files", params=query, headers=headers, content=_gen(), timeout=eff_timeout)
                    if resp.status_code >= 400:
                        entry.error = _http_error(resp)
                        return
                    data = resp.json()
                    entry.result = {"path": entry.path, "size": int(data.get("size", entry.received)), "aborted": False}
                except (asyncio.CancelledError, _StreamAborted):
                    return
                except httpx.TimeoutException as exc:
                    entry.error = SbxTimeoutError(f"PUT /v1/files timed out: {exc}")
                except httpx.HTTPError as exc:
                    entry.error = SbxBridgeError(f"could not reach control plane at {self._url}: {exc}")
                except Exception as exc:
                    entry.error = exc

            entry.task = asyncio.create_task(_worker())
            self._writes[hid] = entry
            return {"handleId": hid}
        if method == "file.write.chunk":
            hid = str(p["handleId"])
            entry = self._writes.get(hid)
            if entry is None:
                raise SbxNotFoundError(f"no open file write handle: {hid}")
            if entry.error is not None:
                raise entry.error
            seq = int(p["seq"])
            if seq != entry.next_seq:
                raise SbxError(f"expected chunk seq {entry.next_seq}, got {seq}")
            chunk = base64.b64decode(str(p["dataBase64"]).encode("ascii"))
            while True:
                if entry.error is not None:
                    raise entry.error
                if entry.task is not None and entry.task.done():
                    if entry.error is not None:
                        raise entry.error
                    raise SbxBridgeError("file write worker exited unexpectedly")
                try:
                    await asyncio.wait_for(entry.q.put(chunk), timeout=0.1)
                    break
                except asyncio.TimeoutError:
                    continue
            entry.next_seq += 1
            entry.received += len(chunk)
            return {"ok": True, "received": entry.received}
        if method == "file.write.close":
            hid = str(p["handleId"])
            entry = self._writes.pop(hid, None)
            if entry is None:
                raise SbxNotFoundError(f"no open file write handle: {hid}")
            abort = bool(p.get("abort", False))
            if abort:
                entry.aborted = True
                if entry.task is not None:
                    entry.task.cancel()
                    try:
                        await entry.task
                    except (asyncio.CancelledError, Exception):
                        pass
                return {"path": entry.path, "size": 0, "aborted": True}
            while True:
                if entry.error is not None:
                    raise entry.error
                if entry.task is not None and entry.task.done():
                    break
                try:
                    await asyncio.wait_for(entry.q.put(None), timeout=0.1)
                    break
                except asyncio.TimeoutError:
                    continue
            if entry.task is not None:
                await entry.task
            if entry.error is not None:
                raise entry.error
            return entry.result or {"path": entry.path, "size": entry.received, "aborted": False}
        if method == "sandbox.exec":
            argv, stdin = _build_exec_argv(p)
            res = await self._run_ndjson(argv, profile=p.get("profile"), stdin=stdin, timeout=timeout)
            return {"code": res["code"], "stdout": res["stdout"], "stderr": res["stderr"]}
        if method == "file.stat":
            res = await self.call("sandbox.exec", {"name": p["name"], "command": _stat_script(str(p["path"])), "user": p.get("user"), "profile": p.get("profile"), "timeoutSeconds": p.get("timeoutSeconds", 60)}, timeout=timeout)
            return _parse_stat(str(p["path"]), res)
        if method == "file.list":
            res = await self.call("sandbox.exec", {"name": p["name"], "command": _list_script(str(p["path"])), "user": p.get("user"), "profile": p.get("profile"), "timeoutSeconds": p.get("timeoutSeconds", 60)}, timeout=timeout)
            return _parse_list(str(p["name"]), str(p["path"]), res)
        if method == "file.rm":
            res = await self.call("sandbox.exec", {"name": p["name"], "command": _rm_script(str(p["path"]), bool(p.get("recursive"))), "user": p.get("user"), "profile": p.get("profile"), "timeoutSeconds": p.get("timeoutSeconds", 60)}, timeout=timeout)
            if int(res["code"]) != 0:
                raise _classify_message_error((res["stderr"] or res["stdout"]).strip() or f"rm failed (exit {res['code']})")
            removed = str(res["stdout"]).strip().splitlines()[-1] == "1" if str(res["stdout"]).strip() else False
            return {"path": str(p["path"]), "removed": removed}
        if method == "sandbox.up":
            image_id = await self._resolve_image_id(p, timeout)
            argv = _build_up_argv(p, image_id=image_id)
            return await self._run_checked_json(method, argv, p, timeout=timeout)
        if method == "sandbox.plan":
            image_id = await self._resolve_image_id(p, timeout)
            argv = _build_plan_argv(p, image_id=image_id)
            return await self._run_checked_json(method, argv, p, timeout=timeout)
        if method == "reserve.create":
            image_id = await self._resolve_image_id(p, timeout)
            argv = [*_provider_prefix(p), "reserve", "--count", str(int(p["count"]))]
            if p.get("ttl") is not None:
                argv.extend(["--ttl", _format_duration_param(p["ttl"])])
            if p.get("wait"):
                argv.append("--wait")
            if p.get("warm"):
                argv.append("--warm")
            if p.get("key") is not None:
                argv.extend(["--key", str(p["key"])])
            if image_id is not None:
                argv.extend(["--image-id", image_id])
            if p.get("noImage"):
                argv.append("--no-image")
            argv.append("--json")
            return await self._run_checked_json(method, argv, p, timeout=timeout)
        if method == "sandbox.get":
            argv, stdin = _build_simple_cli_argv(method, p)
            data = await self._run_checked_json(method, argv, p, stdin=stdin, timeout=timeout)
            target = str(p["name"])
            for item in data.get("sandboxes") or ():
                if isinstance(item, Mapping) and item.get("name") == target:
                    return {"sandbox": item}
            return {"sandbox": None}
        if method == "sandbox.rm":
            argv, stdin = _build_simple_cli_argv(method, p)
            res = await self._run_ndjson(argv, profile=p.get("profile"), stdin=stdin, timeout=timeout)
            if res["code"] != 0:
                raise _classify_message_error((res["stderr"] or res["stdout"]).strip() or f"rm failed (exit {res['code']})")
            names = list(p.get("names") or ([p["name"]] if p.get("name") else []))
            return {"removed": names}
        if method == "sandbox.logs":
            argv, stdin = _build_simple_cli_argv(method, p)
            res = await self._run_ndjson(argv, profile=p.get("profile"), stdin=stdin, timeout=timeout)
            if res["code"] != 0:
                raise _classify_message_error((res["stderr"] or res["stdout"]).strip() or f"logs failed (exit {res['code']})")
            return {"sandbox": str(p["name"]), "logs": res["stdout"]}
        if method == "sandbox.setup":
            argv, stdin = _build_simple_cli_argv(method, p)
            res = await self._run_ndjson(argv, profile=p.get("profile"), stdin=stdin, timeout=timeout)
            return {"sandbox": str(p["name"]), "exitCode": res["code"], "output": res["stdout"] + res["stderr"]}
        if method == "command.run":
            argv, stdin = _build_simple_cli_argv(method, p)
            res = await self._run_ndjson(argv, profile=p.get("profile"), stdin=stdin, timeout=timeout)
            if res["code"] != 0:
                raise _classify_message_error((res["stderr"] or res["stdout"]).strip() or f"command failed (exit {res['code']})")
            parsed = None
            if res["stdout"].strip():
                try:
                    parsed = json.loads(res["stdout"].strip())
                except json.JSONDecodeError:
                    parsed = None
            return {"exitCode": res["code"], "output": res["stdout"], "json": parsed}

        argv, stdin = _build_simple_cli_argv(method, p)
        return await self._run_checked_json(method, argv, p, stdin=stdin, timeout=timeout)

    async def stream(
        self,
        method: str,
        params: Optional[Mapping[str, Any]] = None,
        *,
        timeout: Optional[float] = None,
    ) -> AsyncIterator[tuple[str, Any]]:
        if self._closed:
            raise SbxBridgeError("sbx HTTP control client is closed")
        p = dict(params or {})

        if method == "file.read.stream":
            chunk_size = max(4096, min(1024 * 1024, int(p.get("chunkSize") or 256 * 1024)))
            headers = await self._auth_headers()
            total = 0
            try:
                async with self._client.stream(
                    "GET",
                    "/v1/files",
                    params=_build_file_params(p, is_write=False),
                    headers=headers,
                    timeout=self._timeout(timeout),
                ) as resp:
                    if resp.status_code >= 400:
                        body = (await resp.aread()).decode("utf-8", errors="replace")
                        raise _http_error(resp, body_text=body)
                    async for chunk in resp.aiter_bytes(chunk_size):
                        if chunk:
                            total += len(chunk)
                            yield ("chunk", ("data", base64.b64encode(chunk).decode("ascii")))
            except httpx.TimeoutException as exc:
                raise SbxTimeoutError(f"GET /v1/files timed out: {exc}") from exc
            except httpx.HTTPError as exc:
                raise SbxBridgeError(f"could not reach control plane at {self._url}: {exc}") from exc
            yield ("result", {"path": str(p["path"]), "size": total})
            return

        if method == "sandbox.exec":
            argv, stdin = _build_exec_argv(p)
            payload: dict[str, Any] = {"argv": argv}
            if p.get("profile"):
                payload["profile"] = p["profile"]
            if stdin is not None:
                payload["stdin"] = stdin
            headers = await self._auth_headers()
            out_parts: list[str] = []
            err_parts: list[str] = []
            exit_code: Optional[int] = None
            try:
                async with self._client.stream(
                    "POST",
                    "/v1/run",
                    json=payload,
                    headers=headers,
                    timeout=self._timeout(timeout),
                ) as resp:
                    if resp.status_code >= 400:
                        body = (await resp.aread()).decode("utf-8", errors="replace")
                        raise _http_error(resp, body_text=body)
                    async for line in resp.aiter_lines():
                        ev = _parse_ndjson_event(line)
                        if not ev:
                            continue
                        if "out" in ev:
                            chunk = str(ev["out"])
                            out_parts.append(chunk)
                            yield ("chunk", ("stdout", chunk))
                        if "err" in ev:
                            chunk = str(ev["err"])
                            err_parts.append(chunk)
                            yield ("chunk", ("stderr", chunk))
                        if "error" in ev:
                            raise _classify_message_error(str(ev["error"]))
                        if "exit" in ev:
                            exit_code = int(ev["exit"])
            except httpx.TimeoutException as exc:
                raise SbxTimeoutError(f"POST /v1/run timed out: {exc}") from exc
            except httpx.HTTPError as exc:
                raise SbxBridgeError(f"could not reach control plane at {self._url}: {exc}") from exc
            yield ("result", {"code": 0 if exit_code is None else exit_code, "stdout": "".join(out_parts), "stderr": "".join(err_parts)})
            return

        raise SbxUnsupportedError(f"streaming RPC method not supported over HTTP: {method}")

    async def aclose(self) -> None:
        self._closed = True
        writes = list(self._writes.values())
        self._writes.clear()
        for entry in writes:
            entry.aborted = True
            if entry.task is not None:
                entry.task.cancel()
        if self._owns_client:
            await self._client.aclose()

    close = aclose
