"""sbxctl command line, also installed as the short alias `sbx`.

Every command runs in one profile (a work context with its own Modal workspace, AWS role, GitHub
token and tailnet tag). Commands on an existing workspace use that workspace's profile; otherwise
`--profile`, else `default_profile` from ~/.config/sbx/config.toml.

  sbx up NAME [--repo URL] [--branch B] [-p PROFILE]   create (in PROFILE) or wake
  sbx sleep|rm|pair|logs NAME, sbx run NAME -- CMD     act on a workspace
  sbx ls                                               all workspaces, every profile
  sbx reap                                             sleep idle workspaces (launchd, every minute)

  sbx profile ls | sbx profile show NAME               configured profiles, resolved settings
  sbx doctor [-p PROFILE]                              check a profile is ready
  sbx init -p PROFILE                                  edge CA for the profile's Modal workspace
  sbx secret github -p PROFILE                         GitHub token (stdin) → Modal Secret
  sbx aws-setup -p PROFILE --aws-profile NAME          OIDC provider + role for the profile
  sbx gateway                                          model gateway (where the cliproxy runs)
"""

from __future__ import annotations

import argparse
import base64
import json
import subprocess
import sys
from pathlib import Path

from . import config
from .state import Store

WORKSPACE_COMMANDS = {"up", "sleep", "rm", "pair", "logs", "run", "setup"}


def say(msg: str) -> None:
    print(f"sbx: {msg}", file=sys.stderr, flush=True)


def _modal(cfg: dict):
    config.apply_modal_env(cfg)
    import modal  # noqa: PLC0415  (profile must be set first)

    return modal


def _put_secret(cfg: dict, name: str, values: dict[str, str]) -> None:
    modal = _modal(cfg)
    modal.Secret.objects.delete(name, allow_missing=True)
    modal.Secret.objects.create(name, values)
    say(f"Modal Secret {name} set in {cfg['modal']['profile']}/{cfg['modal']['environment']} (keys: {', '.join(values)})")


# ---------------------------------------------------------------- profile selection

def pick_profile(root: dict, args: argparse.Namespace) -> str:
    """An existing workspace's own profile wins; else --profile; else default_profile."""
    if args.command in WORKSPACE_COMMANDS:
        ws = Store().get(args.name)
        if ws is not None:
            if args.profile and args.profile != ws.profile:
                raise SystemExit(f"{args.name} belongs to profile {ws.profile}, not {args.profile}")
            return ws.profile
    name = args.profile or root["default_profile"]
    if not name:
        raise SystemExit("no profile given and no default_profile in the config (see `sbx profile ls`)")
    return name


# ---------------------------------------------------------------- commands without Modal

def cmd_ls(root: dict) -> None:
    rows = Store().all()
    if not rows:
        print("no workspaces")
        return
    from datetime import datetime  # noqa: PLC0415

    print(f"{'NAME':<18} {'PROFILE':<12} {'STATUS':<8} {'SINCE':<12} REPO")
    for ws in rows:
        when = ws.woke_at if ws.status == "awake" else (ws.slept_at or ws.created_at)
        since = datetime.fromtimestamp(when).strftime("%m-%d %H:%M") if when else "-"
        repo = (ws.repo or "-") + (f"@{ws.branch}" if ws.branch else "")
        print(f"{ws.name:<18} {ws.profile:<12} {ws.status:<8} {since:<12} {repo}")


def cmd_profile(root: dict, args: argparse.Namespace) -> None:
    if args.action == "ls":
        counts: dict[str, int] = {}
        for ws in Store().all():
            counts[ws.profile] = counts.get(ws.profile, 0) + 1
        print(f"{'PROFILE':<14} {'MODAL':<28} {'TAG':<26} {'AWS':<5} {'GITHUB':<7} WORKSPACES")
        for name in config.profile_names(root):
            cfg = config.resolve(root, name)
            mark = "*" if name == root["default_profile"] else " "
            modal = f"{cfg['modal']['profile']}/{cfg['modal']['environment']}"
            print(f"{mark}{name:<13} {modal:<28} {cfg['tailscale']['tag']:<26} "
                  f"{'on' if cfg['aws']['enabled'] else 'off':<5} {'on' if cfg['github']['enabled'] else 'off':<7} {counts.get(name, 0)}")
        print("\n* default profile")
        return
    cfg = config.resolve(root, args.name)
    shown = {k: v for k, v in cfg.items() if not k.startswith("_") and k != "gateway"}
    print(json.dumps(shown, indent=2))


def cmd_doctor(cfg: dict) -> None:
    """Check that a profile can create workspaces; print what's missing and how to fix it."""
    name, ok = cfg["profile"], True

    def check(label: str, good: bool, fix: str = "") -> None:
        nonlocal ok
        ok &= good
        print(f"  {'ok ' if good else 'FIX'}  {label}" + ("" if good or not fix else f"\n         → {fix}"))

    agents = ", ".join(a for a, on in cfg["agents"].items() if on) or "none"
    print(f"profile {name}: Modal {cfg['modal']['profile']}/{cfg['modal']['environment']}, tag {cfg['tailscale']['tag']}, agents {agents}")
    try:
        modal = _modal(cfg)
        secrets = {s.name for s in modal.Secret.objects.list()}
        check("Modal credentials work", True)
    except Exception as e:  # noqa: BLE001
        secrets = set()
        check("Modal credentials work", False, f"`modal token new --profile {cfg['modal']['profile']}` ({e})")
    check("edge CA", config.ca_cert_path(cfg).exists() and cfg["edge"]["ca_secret"] in secrets,
          f"`sbx init -p {name}`")
    if cfg["github"]["enabled"]:
        check("GitHub token", cfg["github"]["secret"] in secrets, f"`sbx secret github -p {name}`")
    else:
        print("  --   GitHub off  (enable: `sbx secret github -p NAME`, then github.enabled = true)")
    if cfg["models"]["codex_auth"] == "api-key":
        check("OpenAI API key (Codex)", cfg["models"]["openai_secret"] in secrets, f"`sbx secret openai -p {name}`")
    if cfg["aws"]["enabled"]:
        if cfg["aws"]["role_arn"]:
            check(f"AWS role {cfg['aws']['role_arn'].rsplit('/', 1)[-1]}", True)
        else:
            check("AWS static keys secret", cfg["aws"]["secret"] in secrets, f"`sbx aws-setup -p {name} --aws-profile …`")
    else:
        print("  --   AWS off  (enable: `sbx aws-setup -p NAME --aws-profile …`)")
    if cfg["network"]["mode"] == "tailscale":
        oauth = Path(cfg["tailscale"]["oauth_file"]).expanduser()
        try:
            from . import tailscale  # noqa: PLC0415

            tailscale.check_can_mint(cfg)
            check(f"Tailscale OAuth client can add {cfg['tailscale']['tag']} devices", True)
        except BaseException as e:  # noqa: BLE001
            check(f"Tailscale OAuth client can add {cfg['tailscale']['tag']} devices", False,
                  f"{oauth}: OAuth client with Auth Keys + Devices Core write for {cfg['tailscale']['tag']} ({e})")
    script = config.setup_script_path(cfg)
    print(f"  --   setup script: {script if script.exists() else 'none (create ' + str(script) + ')'}")
    repos_dir = config.profile_dir(cfg) / "repos"
    repo_scripts = sorted(p.parent.name for p in repos_dir.glob("*/setup.sh")) if repos_dir.is_dir() else []
    print(f"  --   repo setup scripts: {', '.join(repo_scripts) if repo_scripts else 'none'}  ({repos_dir}/<repo>/setup.sh)")
    for repo, settings in cfg["repo"].items():
        if settings.get("panes"):
            print(f"  --   repo panes: {repo}: {', '.join(p['label'] for p in settings['panes'])}")
    sb = cfg["sandbox"]
    print(f"  --   sandbox: {sb['cpu']:g} CPU, {sb['memory']} MiB, runtime {sb['runtime'] or 'default'}"
          f"{', Docker' if sb['docker'] else ''}")
    xt = cfg["extra_tailnet"]
    if xt["name"]:
        try:
            from . import tailscale  # noqa: PLC0415

            tailscale.check_can_mint(cfg, ts=xt)
            check(f"{xt['name']} tailnet OAuth client can add {xt['tag']} devices", True)
        except BaseException as e:  # noqa: BLE001
            check(f"{xt['name']} tailnet OAuth client can add {xt['tag']} devices", False,
                  f"{xt['oauth_file']}: OAuth client in {xt['tailnet']} with Auth Keys + Devices Core write for {xt['tag']} ({e})")
    url = cfg["models"]["anthropic_base_url"]
    if url:
        r = subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "8", f"{url}/v1/models"],
                           capture_output=True, text=True, check=False)
        check(f"model gateway {url}", r.stdout == "200", "is `sbx gateway` running next to the cliproxy?")
    else:
        print("  --   no model gateway (agents need their own login)")
    print(f"\n{'ready' if ok else 'not ready'}. Remember the tailnet policy: {cfg['tailscale']['tag']} needs a tagOwner and a grant to the gateway port.")


# ---------------------------------------------------------------- commands with Modal

def cmd_init(cfg: dict, args: argparse.Namespace) -> None:
    from . import ca  # noqa: PLC0415

    cert_path = config.ca_cert_path(cfg)
    if cert_path.exists() and not args.rotate_ca:
        say(f"edge CA for {cfg['profile']} exists ({cert_path}); --rotate-ca to replace it")
        return
    key_pem, cert_pem = ca.generate(cfg["aws"]["intercept"])
    _put_secret(cfg, cfg["edge"]["ca_secret"], {"SBX_CA_KEY": key_pem, "SBX_CA_CERT": cert_pem})
    cert_path.parent.mkdir(parents=True, exist_ok=True)
    cert_path.write_text(cert_pem)
    say(f"edge CA certificate at {cert_path}; the private key exists only in the Modal Secret")


def _github_whoami(token: str) -> tuple[str, str]:
    import urllib.error  # noqa: PLC0415
    import urllib.request  # noqa: PLC0415

    req = urllib.request.Request("https://api.github.com/user", headers={
        "Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json", "User-Agent": "sbx"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.load(r)["login"], r.headers.get("X-OAuth-Scopes", "")
    except urllib.error.HTTPError as e:
        raise SystemExit(f"GitHub rejected the token ({e.code}); nothing was stored") from None


def cmd_secret(cfg: dict, args: argparse.Namespace) -> None:
    if args.kind == "github":
        if args.from_profile:
            # The other profile's Modal workspace reads its token in a short-lived sandbox (secret values
            # can't be read through Modal's API) and pipes it here; it is never printed or stored.
            r = subprocess.run([sys.executable, "-m", "sbxctl.cli", "-p", args.from_profile, "_export-github-token"],
                               capture_output=True, text=True, check=False)
            token = r.stdout.strip()
            if r.returncode != 0 or not token:
                raise SystemExit(f"couldn't read the GitHub token from profile {args.from_profile}: {r.stderr.strip()[-300:]}")
        else:
            token = sys.stdin.readline().strip() if not sys.stdin.isatty() else __import__("getpass").getpass("GitHub token: ")
        if not token:
            raise SystemExit("no token on stdin")
        login, scopes = _github_whoami(token)
        say(f"token works for GitHub user {login}; scopes: {scopes or '(fine-grained)'}")
        basic = base64.b64encode(f"{login}:{token}".encode()).decode()  # git over HTTPS: user:token
        _put_secret(cfg, cfg["github"]["secret"], {"GITHUB_TOKEN": token, "GITHUB_BASIC": basic, "GITHUB_LOGIN": login})
    elif args.kind == "openai":
        key = sys.stdin.readline().strip() if not sys.stdin.isatty() else __import__("getpass").getpass("OpenAI API key: ")
        if not key:
            raise SystemExit("no key on stdin")
        import urllib.error  # noqa: PLC0415
        import urllib.request  # noqa: PLC0415

        req = urllib.request.Request("https://api.openai.com/v1/models", headers={"Authorization": f"Bearer {key}"})
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                models = sorted(m["id"] for m in json.load(r)["data"])
        except urllib.error.HTTPError as e:
            raise SystemExit(f"OpenAI rejected the key ({e.code}); nothing was stored") from None
        codexy = [m for m in models if "codex" in m or m.startswith(("gpt-5", "gpt-6"))]
        say(f"key works; {len(models)} models, e.g. {', '.join(codexy[-6:]) or ', '.join(models[-6:])}")
        _put_secret(cfg, cfg["models"]["openai_secret"], {"OPENAI_API_KEY": key})
    elif args.kind == "aws":
        out = subprocess.run(
            ["aws", "configure", "export-credentials", "--profile", args.aws_profile, "--format", "process"],
            capture_output=True, text=True, check=False,
        )
        if out.returncode != 0:
            raise SystemExit(f"aws export-credentials failed: {out.stderr.strip()}")
        c = json.loads(out.stdout)
        if c.get("SessionToken"):
            say("warning: these are session credentials and will expire; prefer `sbx aws-setup` (a role, no keys)")
        values = {"AWS_ACCESS_KEY_ID": c["AccessKeyId"], "AWS_SECRET_ACCESS_KEY": c["SecretAccessKey"]}
        if c.get("SessionToken"):
            values["AWS_SESSION_TOKEN"] = c["SessionToken"]
        _put_secret(cfg, cfg["aws"]["secret"], values)


def cmd_export_github_token(cfg: dict) -> None:
    """Internal: print this profile's GitHub token to stdout (for `secret github --from-profile`)."""
    modal = _modal(cfg)
    app = modal.App.lookup(cfg["modal"]["app"], create_if_missing=True)
    sb = modal.Sandbox.create("printenv", "GITHUB_TOKEN", app=app, image=modal.Image.debian_slim(),
                              secrets=[modal.Secret.from_name(cfg["github"]["secret"])], timeout=120)
    try:
        sb.wait()
        sys.stdout.write(sb.stdout.read().strip())
    finally:
        sb.terminate()


def cmd_aws_setup(cfg: dict, args: argparse.Namespace) -> None:
    from . import awssetup  # noqa: PLC0415

    awssetup.setup(cfg, args.aws_profile, args.policy_arn, args.role_name)


def _reap_all(root: dict) -> None:
    """One process per profile (Modal's SDK serves one profile per process)."""
    profiles = sorted({ws.profile for ws in Store().all() if ws.status == "awake"})
    for name in profiles:
        r = subprocess.run([sys.executable, "-m", "sbxctl.cli", "--profile", name, "reap"], check=False)
        if r.returncode != 0:
            say(f"reap for profile {name} exited {r.returncode}")


def _prog() -> str:
    """`sbx` when run through the short alias, else `sbxctl`."""
    name = Path(sys.argv[0]).name
    return name if name in ("sbx", "sbxctl") else "sbxctl"


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog=_prog(), description="Sleepable Modal dev sandboxes for T3 Code and Rex")
    p.add_argument("-p", "--profile", help="work context (default: the workspace's own, else default_profile)")
    # Also accept -p after the subcommand (`sbx doctor -p work`).
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-p", "--profile", default=argparse.SUPPRESS, help="work context (default: the workspace's own, else default_profile)")
    sub = p.add_subparsers(dest="command", required=True)
    _add = sub.add_parser
    sub.add_parser = lambda *a, **k: _add(*a, parents=[common], **k)  # type: ignore[method-assign]

    s = sub.add_parser("up", help="create or wake a workspace")
    s.add_argument("name")
    s.add_argument("--repo")
    s.add_argument("--branch")
    s.add_argument("--pair", action="store_true", help="pair it with T3 Code again (opens the app link)")
    s.add_argument("--no-open", action="store_true", help="print pairing links instead of opening T3 Code")

    s = sub.add_parser("sleep", help="snapshot and stop a workspace")
    s.add_argument("name")

    s = sub.add_parser("rm", help="delete workspaces, their snapshots, tailnet devices and Rex hosts")
    s.add_argument("name")
    s.add_argument("more", nargs="*", help="more workspaces in the same profile")
    s.add_argument("--keep-snapshot", action="store_true")
    s.add_argument("--force", action="store_true", help="remove even with unarchived threads")

    sub.add_parser("ls", help="list workspaces in every profile")

    s = sub.add_parser("pair", help="pair a workspace with T3 Code (opens the app link)")
    s.add_argument("name")
    s.add_argument("--no-open", action="store_true", help="only print the links")

    s = sub.add_parser("logs", help="boot, t3 and tailscaled logs")
    s.add_argument("name")
    s.add_argument("-n", type=int, default=60)

    s = sub.add_parser("run", help="run a command in a workspace")
    s.add_argument("name")
    s.add_argument("cmd", nargs=argparse.REMAINDER)

    s = sub.add_parser("setup", help="re-run the setup scripts (the profile's, then each repo's) on a running workspace")
    s.add_argument("name")

    sub.add_parser("reap", help="sleep idle workspaces (all profiles unless --profile)")

    s = sub.add_parser("profile", help="list profiles or show one's resolved settings")
    ps = s.add_subparsers(dest="action", required=True)
    ps.add_parser("ls")
    pp = ps.add_parser("show")
    pp.add_argument("name")

    sub.add_parser("doctor", help="check that a profile is ready to create workspaces")

    s = sub.add_parser("init", help="create the profile's edge CA (key stored only in its Modal workspace)")
    s.add_argument("--rotate-ca", action="store_true")

    s = sub.add_parser("secret", help="store a credential as a Modal Secret in the profile's workspace")
    s.add_argument("kind", choices=["github", "aws", "openai"])
    s.add_argument("--aws-profile", default="", help="for `aws`: local AWS profile to read static keys from")
    s.add_argument("--from-profile", default="", help="for `github`: copy the token from another profile")
    sub.add_parser("_export-github-token", help=argparse.SUPPRESS)

    s = sub.add_parser("aws-setup", help="create/update the profile's AWS role (Modal OIDC, no stored keys)")
    s.add_argument("--aws-profile", required=True, help="local AWS profile with IAM admin in the target account")
    s.add_argument("--policy-arn", action="append", default=[], help="managed policy to attach (repeatable; default AdministratorAccess)")
    s.add_argument("--role-name", default="", help="default: sbx-<modal profile>-<modal environment>")

    sub.add_parser("gateway", help="run the model gateway (next to the cliproxy)")

    args = p.parse_args(argv)
    root = config.load()

    if args.command == "gateway":
        from . import gateway  # noqa: PLC0415

        g = config._merge(config.DEFAULTS, root["defaults"])["gateway"]
        return gateway.serve(g["upstream"], Path(g["key_file"]).expanduser(), int(g["port"]))
    if args.command == "ls":
        return cmd_ls(root)
    if args.command == "profile":
        return cmd_profile(root, args)
    if args.command == "reap" and not args.profile:
        return _reap_all(root)
    if args.command == "secret" and args.kind == "aws" and not args.aws_profile:
        raise SystemExit("`sbx secret aws` needs --aws-profile")

    cfg = config.resolve(root, pick_profile(root, args))
    if args.command == "doctor":
        return cmd_doctor(cfg)
    if args.command == "init":
        return cmd_init(cfg, args)
    if args.command == "secret":
        return cmd_secret(cfg, args)
    if args.command == "_export-github-token":
        return cmd_export_github_token(cfg)
    if args.command == "aws-setup":
        return cmd_aws_setup(cfg, args)

    _modal(cfg)
    from .broker import Broker  # noqa: PLC0415

    b = Broker(cfg)
    if args.command == "up":
        b.up(args.name, args.repo, args.branch, args.pair, False if args.no_open else None)
    elif args.command == "sleep":
        b.sleep(args.name)
    elif args.command == "rm":
        b.rm_many([args.name, *args.more], args.keep_snapshot, args.force)
    elif args.command == "pair":
        b.pair(args.name, False if args.no_open else None)
    elif args.command == "logs":
        b.logs(args.name, args.n)
    elif args.command == "run":
        cmd = args.cmd[1:] if args.cmd and args.cmd[0] == "--" else args.cmd
        sys.exit(b.run(args.name, cmd))
    elif args.command == "setup":
        sys.exit(b.setup(args.name))
    elif args.command == "reap":
        b.reap()


if __name__ == "__main__":
    main()
