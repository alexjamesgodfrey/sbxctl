"""Broker configuration, organised by profile.

A profile is one work context (e.g. "work", "personal"). Everything that touches credentials or the
network is per profile: the Modal workspace and environment (and so the Modal Secrets and the edge
CA in it), the AWS role, the GitHub token, the tailnet tag and hostnames. Everything else (model
gateway, sizing, editor, Rex, git author) has a shared default that a profile may override.

~/.config/sbx/config.toml:

    default_profile = "work"

    [defaults.tailscale]              # shared by every profile unless overridden
    tailnet = "example.ts.net"

    [defaults.models]
    anthropic_base_url = "https://gateway-host.example.ts.net:8318"

    [profiles.work.modal]
    profile = "acme"                  # a profile in ~/.modal.toml
    environment = "dev"

    [profiles.work.aws]
    enabled = true
    role_arn = "arn:aws:iam::123456789012:role/sbx-acme-dev"

Resolution: DEFAULTS ← [defaults] ← [profiles.<name>], then derived values (tailnet tag, hostname
prefix, per-profile paths) are filled in where left empty. A resolved profile is a plain dict with
the same shape as DEFAULTS plus "profile" and "_dir".
"""

from __future__ import annotations

import copy
import os
import re
import subprocess
import tomllib
from pathlib import Path

CONFIG_DIR = Path(os.environ.get("SBX_CONFIG_DIR", "~/.config/sbx")).expanduser()
STATE_DIR = Path(os.environ.get("SBX_STATE_DIR", "~/.local/state/sbx")).expanduser()
PROFILE_RE = re.compile(r"^[a-z][a-z0-9-]{0,19}$")
PANE_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,23}$")

DEFAULTS: dict = {
    "modal": {
        "profile": "",          # required: a profile in ~/.modal.toml
        "environment": "dev",
        "app": "sbx",
    },
    "sandbox": {
        # "auto": match the T3 desktop app on the broker host (`~/.t3/bin/t3 --version`), since the
        # app and server are released together. Or pin an exact npm version of `t3`.
        "t3_version": "auto",
        "cpu": 4.0,
        "memory": 8192,
        "timeout_hours": 24,
        "idle_minutes": 30,
        "keep_snapshots": 2,
        "region": "",
        # "" is Modal's default (gVisor); "vm" is a full virtual machine with its own kernel.
        "runtime": "",
        # Docker in every workspace (installed if missing, dockerd started on every boot, running
        # containers stopped for sleep and started again on wake). Needs, and implies, runtime "vm".
        "docker": False,
    },
    # "tailscale": the sandbox joins your tailnet and T3 serves over Tailscale HTTPS.
    # "tunnel": Modal's public TLS tunnel, limited to network.tunnel_allow_cidrs (for testing).
    "network": {
        "mode": "tailscale",
        "tunnel_allow_cidrs": [],
    },
    "tailscale": {
        "tailnet": "",           # required with network.mode "tailscale", e.g. "example.ts.net"
        "tag": "",               # default: tag:<profile>-sandbox
        "hostname_prefix": "",   # default: <profile>-   (also the Rex host label prefix)
        # JSON {"client_id": ..., "client_secret": ...}: OAuth client with Auth Keys + Devices Core
        # write for this profile's tag. One client may cover several profiles' tags.
        "oauth_file": "~/.config/sbx/tailscale-oauth.json",
    },
    # Agents available in a profile's workspaces. Turning one off removes its CLI from the
    # sandbox, disables its T3 provider and Rex pane, and skips its credentials; on again restores it.
    "agents": {
        "claude": True,
        "codex": True,
    },
    # Optional second tailnet the sandbox also joins (e.g. a company tailnet), with its own tag and
    # OAuth client, for SSH to hosts there via Tailscale SSH (no keys in the sandbox). Each `ssh`
    # entry {alias, host, user} becomes a `Host <alias>` in the sandbox's ~/.ssh/config.
    "extra_tailnet": {
        "name": "",
        "tailnet": "",
        "tag": "",
        "oauth_file": "",
        "ssh": [],
    },
    # Model access over the tailnet, through `sbx gateway` next to the cliproxy. Each forward
    # "host:port" is reachable inside the sandbox at the same name, so TLS verifies normally.
    "models": {
        "anthropic_base_url": "",
        "openai_base_url": "",
        "tailnet_forwards": [],
        # How Codex authenticates: "gateway" (the cliproxy via openai_base_url) or "api-key" (straight
        # to api.openai.com; the key is a Modal Secret added at the egress, never inside the sandbox).
        "codex_auth": "gateway",
        "openai_secret": "sbx-openai",
    },
    # Only used where `sbx gateway` runs (next to the cliproxy).
    "gateway": {
        "upstream": "http://127.0.0.1:8317",
        "port": 8318,
        "key_file": "~/.config/sbx/model-key",
    },
    # Neovim in every workspace, `vim`/`vi` pointing at it, config copied from this host each boot.
    "editor": {
        "nvim": True,
        "nvim_version": "0.12.4",
        "nvim_config": "~/.config/nvim",
    },
    # Open pairing links in the T3 Code app on this Mac, and answer its "Add the backend?" prompt
    # for that exact workspace through macOS accessibility (needs Accessibility permission).
    "t3": {
        "auto_pair": True,
        "auto_confirm": True,
    },
    # Repos cloned into /work on a workspace's first boot (besides --repo), each added as a T3
    # project: "owner/name" (GitHub) or a full git URL.
    "workspace": {
        "repo": "",       # main repo for `sbx up NAME` without --repo ("owner/name" or a git URL)
        "repos": [],
    },
    # Per-repo settings, keyed by the repo's directory name under /work (the last part of its
    # URL), for any workspace that has that repo:
    #   [repo.app]
    #   panes = [{ label = "dev", command = "./dev.sh" }]
    # panes: Rex terminals in the workspace's session, each a shell in the repo with `command`
    # typed in. They are started on every boot, after the setup scripts. A repo can also have a
    # setup script next to the profile's: profiles/<profile>/repos/<name>/setup.sh.
    "repo": {},
    # First boot of a new workspace: a Rex session named after the workspace (the enabled agents
    # stacked on the left, nvim in the repo on the right), plus a T3 thread per enabled agent, all
    # sent `prompt`.
    "welcome": {
        "enabled": True,
        "prompt": "hello world",
        "threads": True,
        "claude_model": "claude-opus-5-5",
        "codex_model": "gpt-6.2-sol",
    },
    "github": {
        "enabled": False,
        "secret": "sbx-github",
    },
    # Commit author inside workspaces. "auto": the broker host's `git config --global user.name/email`.
    "git": {
        "name": "auto",
        "email": "auto",
    },
    "aws": {
        "enabled": False,
        # Preferred: an IAM role trusting Modal's OIDC issuer (`sbx aws-setup`). If empty, static
        # keys come from the Modal Secret below (`sbx secret aws`).
        "role_arn": "",
        "secret": "sbx-aws",
        "region": "us-west-2",
        "intercept": ["amazonaws.com"],
    },
    "edge": {
        "ca_secret": "sbx-edge-ca",
        # MiB reserved for the edge sidecar on the "vm" runtime, where sidecars must be sized.
        "memory": 512,
    },
    # Each workspace runs a Rex server on its tailnet name at `port`, and is added to Rex.app.
    "rex": {
        "enabled": True,
        "cli": "/Applications/Rex.app/Contents/Helpers/Rex Server.rex/Contents/MacOS/rex",
        "port": 8443,
        "icon": "globe",
        "channel": "preview",
        # Rex.app only rereads its host list at launch, so adding or removing a workspace quits it
        # and relaunches it in the background (terminals keep running in Rex's servers).
        "app_relaunch": True,
    },
    # Extra Modal header-injection rules: [[egress.header]] domain=, secret=, headers={...}
    "egress": {"header": []},
}


def _merge(base: dict, over: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def load(path: Path | None = None) -> dict:
    """The raw config: {"default_profile", "defaults", "profiles", "_path"}."""
    path = path or CONFIG_DIR / "config.toml"
    user = tomllib.loads(path.read_text()) if path.exists() else {}
    profiles = user.get("profiles", {})
    for name in profiles:
        if not PROFILE_RE.match(name):
            raise SystemExit(f"{path}: profile name {name!r} must be lowercase letters, digits, dashes (max 20)")
    default = user.get("default_profile") or (next(iter(profiles)) if profiles else "")
    return {"default_profile": default, "defaults": user.get("defaults", {}), "profiles": profiles, "_path": str(path)}


def profile_names(root: dict) -> list[str]:
    return list(root["profiles"])


def resolve(root: dict, name: str) -> dict:
    """One profile's effective settings."""
    if name not in root["profiles"]:
        known = ", ".join(root["profiles"]) or "none"
        raise SystemExit(f"unknown profile {name!r} (configured: {known}; see `sbx profile ls`)")
    cfg = _merge(_merge(DEFAULTS, root["defaults"]), root["profiles"][name])
    cfg["profile"] = name
    cfg["_dir"] = str(CONFIG_DIR / "profiles" / name)
    cfg["_path"] = root["_path"]
    ts = cfg["tailscale"]
    ts["tag"] = ts["tag"] or f"tag:{name}-sandbox"
    ts["hostname_prefix"] = ts["hostname_prefix"] if ts["hostname_prefix"] != "" else f"{name}-"
    if not cfg["modal"]["profile"]:
        raise SystemExit(f"profile {name!r} needs [profiles.{name}.modal] profile = \"<a profile in ~/.modal.toml>\"")
    if cfg["network"]["mode"] == "tailscale" and not ts["tailnet"]:
        raise SystemExit(f"profile {name!r} needs a tailnet: [defaults.tailscale] tailnet = \"<name>.ts.net\"")
    sb = cfg["sandbox"]
    if sb["docker"]:
        if sb["runtime"] not in ("", "vm"):
            raise SystemExit(f"profile {name!r}: [sandbox] docker = true needs runtime = \"vm\", not {sb['runtime']!r}")
        sb["runtime"] = "vm"
    for repo, settings in cfg["repo"].items():
        for pane in settings.get("panes", []):
            if not PANE_LABEL_RE.match(str(pane.get("label", ""))) or not str(pane.get("command", "")).strip():
                raise SystemExit(f"profile {name!r}: [repo.{repo}] panes need a label (letters, digits, - and _) "
                                 f"and a command, got {pane!r}")
    return cfg


def profile_dir(cfg: dict) -> Path:
    return Path(cfg["_dir"])


def setup_script_path(cfg: dict) -> Path:
    """The profile's setup script, run in every workspace on every boot (edit freely)."""
    return profile_dir(cfg) / "setup.sh"


def repo_setup_script_path(cfg: dict, repo: str) -> Path:
    """A repo's setup script (`repo` is its directory name under /work): run in that repo, after
    the profile's script, in every workspace of the profile that has the repo."""
    return profile_dir(cfg) / "repos" / repo / "setup.sh"


def repo_panes(cfg: dict, repo: str) -> list[dict]:
    """The Rex panes configured for a repo: [{label, command}]."""
    return [{"label": str(p["label"]), "command": str(p["command"]).strip()}
            for p in cfg["repo"].get(repo, {}).get("panes", [])]


def ca_cert_path(cfg: dict) -> Path:
    """The edge CA certificate for this profile (its key lives only in the profile's Modal workspace)."""
    return profile_dir(cfg) / "edge-ca.crt"


def hostname(cfg: dict, workspace: str) -> str:
    """Tailnet device name, and the Rex host label."""
    return f"{cfg['tailscale']['hostname_prefix']}{workspace}"


def t3_version(cfg: dict) -> str:
    """The T3 server version for sandboxes: pinned, or the broker host's desktop app version."""
    v = cfg["sandbox"]["t3_version"]
    if v != "auto":
        return v
    cli = Path("~/.t3/bin/t3").expanduser()
    try:
        out = subprocess.run([str(cli), "--version"], capture_output=True, text=True, timeout=60, check=True).stdout
    except (OSError, subprocess.SubprocessError) as e:
        raise SystemExit(f"t3_version = \"auto\" needs the T3 desktop CLI at {cli} ({e}); pin [sandbox] t3_version instead")
    return out.split()[-1].lstrip("v")


def git_identity(cfg: dict) -> tuple[str, str]:
    def get(key: str, value: str) -> str:
        if value != "auto":
            return value
        r = subprocess.run(["git", "config", "--global", f"user.{key}"], capture_output=True, text=True, check=False)
        return r.stdout.strip()

    return get("name", cfg["git"]["name"]), get("email", cfg["git"]["email"])


def apply_modal_env(cfg: dict) -> None:
    """Must run before `import modal`: the SDK reads its profile at import time, so one process
    serves one profile. Overrides any MODAL_PROFILE in the shell."""
    os.environ["MODAL_PROFILE"] = cfg["modal"]["profile"]
    os.environ["MODAL_ENVIRONMENT"] = cfg["modal"]["environment"]
