"""Workspace lifecycle: up (create or wake), sleep (snapshot + stop), rm, reap (idle sweep)."""

from __future__ import annotations

import json
import re
import secrets
import shlex
import sys
import time
from datetime import datetime
from pathlib import Path
from urllib.parse import quote

import modal
import modal.experimental

from . import images, rex, tailscale
from .config import git_identity, hostname, repo_panes, repo_setup_script_path, setup_script_path, t3_version
from .state import Store, Workspace

# The in-sandbox half of each integration lives with its (future) plugin under src/.
SRC = Path(__file__).parents[1] / "src"
PLUGINS = SRC / "plugins"
T3_PORT = 3773


def wait_then_boot(boot_id: str) -> str:
    """Main process: wait for the broker to upload /run/sbx/{env,boot.sh}, then hand over to boot.sh.

    /run is not a tmpfs under Modal, so it is captured in snapshots; the per-boot id keeps a
    stale flag from the previous boot from starting things early."""
    return f"mkdir -p /run/sbx; while [ ! -e /run/sbx/go-{boot_id} ]; do sleep 0.2; done; exec bash /run/sbx/boot.sh"
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,30}$")

# Static Go binaries (terraform providers, etc.) skip NSS, so common endpoints also go in /etc/hosts.
AWS_REGIONAL = [
    "sts", "s3", "ec2", "ecr", "api.ecr", "ecs", "eks", "lambda", "logs", "monitoring", "events", "states",
    "dynamodb", "sqs", "sns", "kms", "secretsmanager", "ssm", "rds", "elasticloadbalancing", "autoscaling",
    "application-autoscaling", "cloudformation", "batch", "athena", "glue", "elasticfilesystem", "codebuild",
    "apigateway", "acm", "servicediscovery", "bedrock", "bedrock-runtime", "api.sagemaker", "runtime.sagemaker",
    "oidc", "portal.sso", "sso", "xray", "email",
]
AWS_GLOBAL = ["sts.amazonaws.com", "s3.amazonaws.com", "iam.amazonaws.com", "route53.amazonaws.com",
              "cloudfront.amazonaws.com", "organizations.us-east-1.amazonaws.com"]


def aws_static_hosts(region: str) -> list[str]:
    return AWS_GLOBAL + [f"{svc}.{region}.amazonaws.com" for svc in AWS_REGIONAL]


def say(msg: str) -> None:
    print(f"sbx: {msg}", file=sys.stderr, flush=True)


def repo_url(spec: str) -> str:
    """"owner/name" → https://github.com/owner/name; full URLs pass through."""
    return spec if "://" in spec or spec.startswith("git@") else f"https://github.com/{spec.strip('/')}"


def repo_dirname(repo: str | None) -> str:
    if not repo:
        return "work"
    base = repo.rstrip("/").rsplit("/", 1)[-1].rsplit(":", 1)[-1]
    return base[:-4] if base.endswith(".git") else base


class Broker:
    def __init__(self, cfg: dict) -> None:
        self.cfg = cfg
        self.st = Store()
        self._app: modal.App | None = None

    # ------------------------------------------------------------ helpers

    @property
    def app(self) -> modal.App:
        if self._app is None:
            self._app = modal.App.lookup(self.cfg["modal"]["app"], create_if_missing=True)
        return self._app

    def _sandbox(self, ws: Workspace) -> modal.Sandbox | None:
        if not ws.sandbox_id:
            return None
        try:
            sb = modal.Sandbox.from_id(ws.sandbox_id)
        except Exception:  # noqa: BLE001
            return None
        return sb if sb.poll() is None else None

    @staticmethod
    def _exec(sb: modal.Sandbox, cmd: str, timeout: int = 120, stdin: str | None = None) -> tuple[int, str, str]:
        # Bytes mode: terminal captures and tools can emit invalid UTF-8, which must not crash sbx.
        p = sb.exec("bash", "-c", cmd, timeout=timeout, text=False)
        if stdin is not None:
            p.stdin.write(stdin.encode())
            p.stdin.write_eof()
            p.stdin.drain()
        out, err = p.stdout.read(), p.stderr.read()
        p.wait()
        return p.returncode, out.decode(errors="replace"), err.decode(errors="replace")

    def _put(self, sb: modal.Sandbox, path: str, content: str, mode: str = "600") -> None:
        rc, _, err = self._exec(sb, f"umask 077; mkdir -p {shlex.quote(str(Path(path).parent))}; cat > {shlex.quote(path)}; chmod {mode} {shlex.quote(path)}", stdin=content)
        if rc != 0:
            raise RuntimeError(f"writing {path} failed: {err}")

    def _secret(self, name: str) -> modal.Secret:
        return modal.Secret.from_name(name)

    def _policy(self) -> modal.experimental.OutboundPolicy | None:
        cfg = self.cfg
        rules: list[dict] = []
        if cfg["github"]["enabled"]:
            s = cfg["github"]["secret"]
            rules += [
                # git over HTTPS wants Basic user:token; the API and raw content take the token directly.
                {"domain": "github.com", "secret": s, "headers": {"Authorization": "Basic $GITHUB_BASIC"}},
                {"domain": "api.github.com", "secret": s, "headers": {"Authorization": "Bearer $GITHUB_TOKEN"}},
                {"domain": "uploads.github.com", "secret": s, "headers": {"Authorization": "Bearer $GITHUB_TOKEN"}},
                {"domain": "raw.githubusercontent.com", "secret": s, "headers": {"Authorization": "Bearer $GITHUB_TOKEN"}},
            ]
        if cfg["models"]["codex_auth"] == "api-key" and cfg["agents"]["codex"]:
            rules.append({"domain": "api.openai.com", "secret": cfg["models"]["openai_secret"],
                          "headers": {"Authorization": "Bearer $OPENAI_API_KEY"}})
        rules += cfg["egress"]["header"]
        if not rules:
            return None
        policy = modal.experimental.OutboundPolicy()
        for r in rules:
            policy = policy.with_header_replacement(
                domain=r["domain"],
                headers=r["headers"],
                secret=self._secret(r["secret"]) if r.get("secret") else None,
            )
        return policy

    def _env(self, ws: Workspace, authkey: str | None, authkey2: str | None = None) -> dict[str, str]:
        cfg = self.cfg
        env = {
            "SBX_NAME": ws.name,
            "SBX_REPO": ws.repo or "",
            "SBX_EXTRA_REPOS": " ".join(repo_url(r) for r in cfg["workspace"]["repos"]),
            "SBX_BRANCH": ws.branch or "",
            "SBX_WORKDIR": ws.workdir,
            "SBX_NETWORK": cfg["network"]["mode"],
            "SBX_T3_VERSION": t3_version(cfg),
            "SBX_REX": "1" if cfg["rex"]["enabled"] and cfg["network"]["mode"] == "tailscale" else "0",
            "SBX_REX_PORT": str(cfg["rex"]["port"]),
            "SBX_WELCOME": "1" if cfg["welcome"]["enabled"] else "0",
            "SBX_WELCOME_PROMPT": cfg["welcome"]["prompt"],
            "SBX_WELCOME_THREADS": "1" if cfg["welcome"]["threads"] else "0",
            "SBX_CLAUDE_MODEL": cfg["welcome"]["claude_model"],
            "SBX_CODEX_MODEL": cfg["welcome"]["codex_model"],
            "SBX_NVIM": "1" if cfg["editor"]["nvim"] else "0",
            "SBX_NVIM_VERSION": cfg["editor"]["nvim_version"],
            "SBX_GIT_NAME": git_identity(cfg)[0],
            "SBX_GIT_EMAIL": git_identity(cfg)[1],
            "SBX_TS_HOSTNAME": hostname(cfg, ws.name),
            "SBX_TS_TAG": cfg["tailscale"]["tag"],
            "SBX_TAILNET_FORWARDS": " ".join(cfg["models"]["tailnet_forwards"]),
            "SBX_OPENAI_BASE_URL": cfg["models"]["openai_base_url"],
            "SBX_CODEX_AUTH": cfg["models"]["codex_auth"],
            "SBX_AGENTS": " ".join(a["label"] for a in self._agents()),
            "SBX_T3_PROVIDERS": " ".join(a["t3Provider"] for a in self._agents()),
            "SBX_T3_LABEL": hostname(cfg, ws.name),
            "SBX_REPO_DIRS": " ".join(f"/work/{r}" for r in self._repos(ws)),
            "SBX_EDITOR_LABEL": "nvim",
            "SBX_EDITOR_COMMAND": "nvim .",
            "SBX_DOCKER": "1" if cfg["sandbox"]["docker"] else "0",
            "SBX_EDGE": "1" if cfg["aws"]["enabled"] else "0",
            "SBX_INTERCEPT": ",".join(cfg["aws"]["intercept"]),
            "SBX_EDGE_HOSTS": " ".join(aws_static_hosts(cfg["aws"]["region"])) if cfg["aws"]["enabled"] else "",
        }
        if authkey:
            env["TS_AUTHKEY"] = authkey
        xt = cfg["extra_tailnet"]
        if cfg["network"]["mode"] == "tailscale" and xt["name"] and not getattr(self, "_skip_ts2", False):
            env.update({
                "SBX_TS2_NAME": xt["name"],
                "SBX_TS2_TAG": xt["tag"],
                "SBX_TS2_HOSTNAME": hostname(cfg, ws.name),
                # "alias=host=user" per SSH target
                "SBX_TS2_SSH": " ".join(f"{t['alias']}={t['host']}={t['user']}" for t in xt["ssh"]),
            })
            if authkey2:
                env["TS2_AUTHKEY"] = authkey2
        return env

    def _container_env(self) -> dict[str, str]:
        """Process environment for the main container: placeholders and trust settings only."""
        cfg = self.cfg
        # Modal adds its egress CA (GitHub header injection) and the edge CA is baked in, both in the
        # system bundle. Node and Bun ignore that bundle unless told, so point them at it.
        bundle = "/etc/ssl/certs/ca-certificates.crt"
        # IS_SANDBOX=1: Claude Code refuses --dangerously-skip-permissions (T3's full-access mode) as
        # root unless told it runs in a sandbox, which it does.
        env = {"GIT_TERMINAL_PROMPT": "0", "T3CODE_SERVER_BROWSER_SANDBOX": "0", "IS_SANDBOX": "1",
               "NODE_USE_SYSTEM_CA": "1", "NODE_EXTRA_CA_CERTS": bundle}
        if cfg["github"]["enabled"]:
            env["GH_TOKEN"] = "sbx-placeholder"
        if cfg["models"]["codex_auth"] == "api-key" and cfg["agents"]["codex"]:
            env["OPENAI_API_KEY"] = "sbx-placeholder"
        if cfg["models"]["anthropic_base_url"] and cfg["agents"]["claude"]:
            env["ANTHROPIC_BASE_URL"] = cfg["models"]["anthropic_base_url"]
            env["ANTHROPIC_AUTH_TOKEN"] = "sbx-placeholder"
        if cfg["aws"]["enabled"]:
            env.update({
                "AWS_ACCESS_KEY_ID": "AKIASBXPLACEHOLDER00",
                "AWS_SECRET_ACCESS_KEY": "sbx-placeholder-not-a-real-secret",
                "AWS_REGION": cfg["aws"]["region"],
                "AWS_DEFAULT_REGION": cfg["aws"]["region"],
                "AWS_CA_BUNDLE": bundle,
                "REQUESTS_CA_BUNDLE": bundle,
                "SSL_CERT_FILE": bundle,
            })
        return env

    def _url(self, ws: Workspace, sb: modal.Sandbox) -> str:
        if self.cfg["network"]["mode"] == "tunnel":
            return sb.tunnels()[T3_PORT].url
        _, out, _ = self._exec(sb, "cat /var/lib/sbx/ts-dns-name 2>/dev/null")
        host = out.strip() or f"{hostname(self.cfg, ws.name)}.{self.cfg['tailscale']['tailnet']}"
        return f"https://{host}"

    # ------------------------------------------------------------ commands

    def up(self, name: str, repo: str | None, branch: str | None, pair: bool, open_app: bool | None = None) -> None:
        if not NAME_RE.match(name):
            raise SystemExit("workspace names are lowercase letters, digits and dashes (max 31)")
        ws = self.st.get(name)
        if ws is None and self.cfg["network"]["mode"] == "tailscale":
            tailscale._creds(self.cfg)  # fail before creating anything if the profile can't join its tailnet
        if ws is None:
            repo = repo_url(repo or self.cfg["workspace"]["repo"]) if (repo or self.cfg["workspace"]["repo"]) else None
            ws = self.st.create(name, self.cfg["profile"], repo, branch, f"/work/{repo_dirname(repo)}")
            say(f"created workspace {name} in profile {self.cfg['profile']}")
        elif ws.profile != self.cfg["profile"]:
            raise SystemExit(f"{name} belongs to profile {ws.profile}, not {self.cfg['profile']}")
        elif repo and repo_url(repo) != ws.repo:
            raise SystemExit(f"{name} already exists for {ws.repo}; pick another name or `sbx rm {name}`")

        sb = self._sandbox(ws)
        if sb is not None:
            say(f"{name} is already awake")
            if pair:
                self.pair(name, open_app)
            self._print_info(ws, sb)
            return
        if ws.status == "awake":
            say(f"{name}'s sandbox stopped without a snapshot; restoring the last one")

        cfg, t0 = self.cfg, time.time()
        first_boot = ws.snapshot_id is None
        image = modal.Image.from_id(ws.snapshot_id) if ws.snapshot_id else images.dev_image(cfg)

        authkey = authkey2 = None
        if cfg["network"]["mode"] == "tailscale" and not ws.ts_registered:
            authkey = tailscale.mint_auth_key(cfg, name)
        xt = cfg["extra_tailnet"]
        self._skip_ts2 = False
        if cfg["network"]["mode"] == "tailscale" and xt["name"] and not ws.ts2_registered:
            # The extra tailnet is optional: without it the workspace still works, minus SSH there.
            try:
                authkey2 = tailscale.mint_auth_key(cfg, name, ts=xt)
            except BaseException as e:  # noqa: BLE001
                self._skip_ts2 = True
                say(f"skipping the {xt['name']} tailnet for now ({str(e).splitlines()[0][:160]}); "
                    f"`ssh master` won't work until it's set up and {name} is woken again")

        kwargs: dict = dict(
            app=self.app,
            name=f"ws-{name}",
            image=image,
            env=self._container_env(),
            timeout=int(cfg["sandbox"]["timeout_hours"] * 3600),
            cpu=float(cfg["sandbox"]["cpu"]),
            memory=int(cfg["sandbox"]["memory"]),
            _experimental_outbound_policy=self._policy(),
        )
        if cfg["sandbox"]["region"]:
            kwargs["region"] = cfg["sandbox"]["region"]
        if cfg["sandbox"]["runtime"]:
            kwargs["runtime"] = cfg["sandbox"]["runtime"]
            if cfg["sandbox"]["runtime"] == "vm" and cfg["aws"]["enabled"]:
                # On VMs a sidecar's memory comes out of a reserve declared up front.
                kwargs["experimental_options"] = {"vm_sidecar_memory_reserve_mib": int(cfg["edge"]["memory"])}
        if cfg["network"]["mode"] == "tunnel":
            kwargs["encrypted_ports"] = [T3_PORT]
            if cfg["network"]["tunnel_allow_cidrs"]:
                kwargs["inbound_cidr_allowlist"] = cfg["network"]["tunnel_allow_cidrs"]

        boot_id = secrets.token_hex(6)
        say(f"{'creating' if first_boot else 'waking'} {name}")
        sb = self._create_sandbox(wait_then_boot(boot_id), kwargs, show_build=first_boot)
        self.st.update(name, sandbox_id=sb.object_id, status="awake", woke_at=time.time())

        try:
            if cfg["aws"]["enabled"]:
                self._start_edge(sb, name)
            env = self._env(ws, authkey, authkey2)
            files = self._guest_files(ws)
            files["/run/sbx/env"] = ("".join(f"{k}={shlex.quote(v)}\n" for k, v in env.items()), "600")
            self._exec(sb, "rm -rf /run/sbx/* && mkdir -p /run/sbx")
            self._put_many(sb, files)
            self._exec(sb, f"touch /run/sbx/go-{boot_id}")
            self._wait_ready(sb)
        except BaseException:
            self._record_tailnet_device(name, sb)  # so `sbx rm` can remove it even after a failed boot
            say(f"boot failed; sandbox {sb.object_id} left running for inspection (`sbx logs {name}`, `sbx rm {name}`)")
            raise

        self._record_tailnet_device(name, sb)
        say(f"{name} ready in {time.time() - t0:.0f}s")
        if pair or first_boot:
            if cfg["network"]["mode"] == "tailscale":
                # T3 connects right after its prompt is confirmed; a new node's HTTPS certificate
                # may still be on its way.
                self._warm_tls(self._url(ws, sb))
            self.pair(name, open_app)
        self._register_rex(ws, sb)
        self._print_info(self.st.get(name), sb)  # type: ignore[arg-type]

    def _rex_endpoint(self, ws: Workspace, sb: modal.Sandbox) -> str | None:
        if not (self.cfg["rex"]["enabled"] and self.cfg["network"]["mode"] == "tailscale"):
            return None
        return f"{self._url(ws, sb)}:{self.cfg['rex']['port']}"

    @staticmethod
    def _create_sandbox(cmd: str, kwargs: dict, show_build: bool, wait: float = 120) -> modal.Sandbox:
        """Sandbox names are unique among live sandboxes, and Modal can take a moment to release the
        name after the previous sandbox stopped (e.g. waking right after a sleep): retry briefly."""
        from modal.exception import AlreadyExistsError  # noqa: PLC0415

        deadline, told = time.time() + wait, False
        while True:
            try:
                if show_build:
                    with modal.enable_output():  # show the image build the first time
                        return modal.Sandbox.create("bash", "-c", cmd, **kwargs)
                return modal.Sandbox.create("bash", "-c", cmd, **kwargs)
            except AlreadyExistsError:
                if time.time() > deadline:
                    raise
                if not told:
                    say("the previous sandbox is still shutting down; waiting for it")
                    told = True
                time.sleep(3)

    def _register_rex(self, ws: Workspace, sb: modal.Sandbox) -> None:
        endpoint = self._rex_endpoint(ws, sb)
        if endpoint:
            self._warm_tls(endpoint)
            rex.ensure_host(self.cfg, ws.name, endpoint)

    @staticmethod
    def _warm_tls(url: str, timeout: float = 90) -> None:
        """Tailscale Serve fetches a new node's certificate on the first HTTPS request, and
        handshakes fail until it arrives. Wait here so the first real client doesn't hit that."""
        import subprocess  # noqa: PLC0415

        deadline = time.time() + timeout
        while time.time() < deadline:
            # Only a real HTTPS response counts: a new node can hang (not just fail) mid-issuance.
            r = subprocess.run(["curl", "-s", "-o", "/dev/null", "--max-time", "10", url], check=False)
            if r.returncode == 0:
                return
            time.sleep(3)
        say(f"warning: {url} still has no valid certificate; the first connection may fail")

    def _repos(self, ws: Workspace) -> list[str]:
        """Directory names under /work of the workspace's repos: its own first, then the profile's."""
        names = [Path(ws.workdir).name] if ws.repo else []
        for r in self.cfg["workspace"]["repos"]:
            n = repo_dirname(repo_url(r))
            if n not in names:
                names.append(n)
        return names

    def _setup_scripts(self, ws: Workspace) -> list[tuple[str, Path]]:
        """(path in the sandbox, local script) for the profile's setup script and each repo's."""
        found = []
        if setup_script_path(self.cfg).exists():
            found.append(("/run/sbx/setup/profile.sh", setup_script_path(self.cfg)))
        for repo in self._repos(ws):
            script = repo_setup_script_path(self.cfg, repo)
            if script.exists():
                found.append((f"/run/sbx/setup/repo/{repo}.sh", script))
        return found

    def _agents(self) -> list[dict]:
        """The enabled agents, in the order of the first-boot layout (top to bottom)."""
        w = self.cfg["welcome"]
        known = [
            {"id": "codex", "label": "codex", "name": "Codex", "command": f"codex -m {w['codex_model']}", "t3Provider": "codex", "model": w["codex_model"]},
            {"id": "claude", "label": "claude", "name": "Claude", "command": f"claude --model {w['claude_model']}", "t3Provider": "claudeAgent", "model": w["claude_model"]},
        ]
        return [a for a in known if self.cfg["agents"][a["label"]]]

    def _put_many(self, sb: modal.Sandbox, files: dict[str, tuple[str, str]]) -> None:
        """Write several files in one round trip: {path: (content, mode)}."""
        import base64  # noqa: PLC0415

        script = ["set -e", "umask 077"]
        for path, (content, mode) in files.items():
            q = shlex.quote(path)
            script += [f"mkdir -p {shlex.quote(str(Path(path).parent))}",
                       f"base64 -d > {q} <<'SBX_B64'", base64.encodebytes(content.encode()).decode().rstrip("\n"), "SBX_B64",
                       f"chmod {mode} {q}"]
        rc, _, err = self._exec(sb, "bash -s", stdin="\n".join(script) + "\n")
        if rc != 0:
            raise RuntimeError(f"writing {len(files)} files failed: {err[-400:]}")

    def _setup_files(self, ws: Workspace) -> dict[str, tuple[str, str]]:
        """The setup scripts that apply to this workspace, and their runner."""
        scripts = self._setup_scripts(ws)
        if not scripts:
            return {}
        files = {"/run/sbx/run-setup.sh": ((PLUGINS / "workspace/guest/run-setup.sh").read_text(), "700")}
        for dest, script in scripts:
            files[dest] = (script.read_text(), "700")
        return files

    def _guest_files(self, ws: Workspace) -> dict[str, tuple[str, str]]:
        """Everything uploaded to /run/sbx on a boot: the runner, and the boot, post, stop and off
        steps of each enabled integration (see src/core/guest/runner.sh)."""
        cfg = self.cfg
        tailnet = cfg["network"]["mode"] == "tailscale"
        xt = cfg["extra_tailnet"]
        on = {
            "aws": cfg["aws"]["enabled"],
            "tailscale": tailnet,
            "tailscale-ssh": tailnet and bool(xt["name"]) and not getattr(self, "_skip_ts2", False),
            "docker": cfg["sandbox"]["docker"],
            "nvim": cfg["editor"]["nvim"],
            "workspace": True,
            "claude": cfg["agents"]["claude"],
            "codex": cfg["agents"]["codex"],
            "rex": cfg["rex"]["enabled"] and tailnet,
            "t3": True,
        }
        # (kind, order, plugin, file under src/plugins/<plugin>/guest/, name of the step)
        steps = [
            ("boot", 10, "aws", "boot.sh", "aws"), ("off", 0, "aws", "off.sh", "aws"),
            ("boot", 20, "tailscale", "boot.sh", "tailscale"), ("stop", 50, "tailscale", "stop.sh", "tailscale"),
            ("boot", 25, "tailscale-ssh", "boot.sh", "tailscale-ssh"), ("off", 0, "tailscale-ssh", "off.sh", "tailscale-ssh"),
            ("boot", 30, "docker", "boot.sh", "docker"), ("stop", 40, "docker", "stop.sh", "docker"),
            ("boot", 50, "nvim", "boot.sh", "nvim"),
            ("boot", 60, "workspace", "boot.sh", "workspace"), ("post", 10, "workspace", "post-setup.sh", "setup"),
            ("boot", 65, "claude", "boot.sh", "claude"), ("off", 0, "claude", "off.sh", "claude"),
            ("boot", 66, "codex", "boot.sh", "codex"), ("off", 0, "codex", "off.sh", "codex"),
            ("boot", 70, "rex", "boot.sh", "rex"), ("stop", 30, "rex", "stop.sh", "rex"),
            ("stop", 20, "rex", "stop-panes.sh", "rex-panes"),
            ("post", 20, "rex", "post-welcome.sh", "rex-welcome"), ("post", 30, "rex", "post-panes.sh", "rex-panes"),
            ("boot", 80, "t3", "boot.sh", "t3"), ("stop", 10, "t3", "stop.sh", "t3"),
            ("post", 25, "t3", "post-welcome.sh", "t3-welcome"),
        ]
        files = {
            "/run/sbx/boot.sh": ((SRC / "core/guest/runner.sh").read_text(), "700"),
            "/run/sbx/stop.sh": ((SRC / "core/guest/stop.sh").read_text(), "700"),
            "/run/sbx/agents.json": (json.dumps(self._agents()), "600"),
        }
        for kind, order, plugin, name, step in steps:
            if not on[plugin]:
                continue
            dest = f"/run/sbx/off.d/{step}.sh" if kind == "off" else f"/run/sbx/{kind}.d/{order:02d}-{step}.sh"
            files[dest] = ((PLUGINS / plugin / "guest" / name).read_text(), "700")
        if on["docker"]:
            files["/run/sbx/docker.sh"] = ((PLUGINS / "docker/guest/docker.sh").read_text(), "700")
        if on["nvim"]:
            files.update(self._editor_files())
        files.update(self._setup_files(ws))
        panes = [{**p, "cwd": f"/work/{repo}"} for repo in self._repos(ws) for p in repo_panes(cfg, repo)]
        if panes and on["rex"]:
            files["/run/sbx/panes.json"] = (json.dumps(panes), "600")
            files["/run/sbx/panes.sh"] = ((PLUGINS / "rex/guest/panes.sh").read_text(), "700")
        return files

    def setup(self, name: str) -> int:
        """Upload the current setup scripts to a running workspace and run them now."""
        ws = self._need(name)
        sb = self._need_awake(ws)
        files = self._setup_files(ws)
        self._exec(sb, "rm -rf /run/sbx/setup /run/sbx/run-setup.sh")
        if files:
            self._put_many(sb, files)
        else:
            raise SystemExit(f"no setup script applies to {name}: create {setup_script_path(self.cfg)} (profile) or "
                             f"{repo_setup_script_path(self.cfg, (self._repos(ws) or ['<repo>'])[0])} (repo)")
        rc, _, _ = self._exec(sb, "/run/sbx/run-setup.sh", timeout=1800)
        _, log, _ = self._exec(sb, "awk '/^===== sbx setup/{buf=\"\"} {buf=buf $0 \"\\n\"} END{printf \"%s\", buf}' /var/log/sbx-setup.log")
        print(log.rstrip())
        say(f"setup on {name} {'succeeded' if rc == 0 else f'failed (exit {rc})'}; full log: /var/log/sbx-setup.log")
        return rc

    def _editor_files(self) -> dict[str, tuple[str, str]]:
        """nvim.sh and a copy of this host's nvim config (without .git)."""
        import base64  # noqa: PLC0415
        import io  # noqa: PLC0415
        import tarfile  # noqa: PLC0415

        files = {"/run/sbx/nvim.sh": ((PLUGINS / "nvim/guest/nvim.sh").read_text(), "700")}
        src = Path(self.cfg["editor"]["nvim_config"]).expanduser().resolve()
        if not src.is_dir():
            say(f"no nvim config at {src}; workspaces get plain nvim")
            return files
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            tar.add(src, arcname=".", filter=lambda t: None if "/.git" in f"/{t.name}" else t)
        files["/run/sbx/nvim-config.tgz.b64"] = (base64.b64encode(buf.getvalue()).decode(), "600")
        return files

    def _record_tailnet_device(self, name: str, sb: modal.Sandbox) -> None:
        if self.cfg["network"]["mode"] != "tailscale":
            return
        try:
            _, node, _ = self._exec(sb, "cat /var/lib/sbx/ts-node-id 2>/dev/null", timeout=30)
        except Exception:  # noqa: BLE001
            return
        if node.strip():
            self.st.update(name, ts_registered=True, ts_node_id=node.strip())
        if self.cfg["extra_tailnet"]["name"]:
            try:
                _, node2, _ = self._exec(sb, "cat /var/lib/sbx/ts2-node-id 2>/dev/null", timeout=30)
            except Exception:  # noqa: BLE001
                return
            if node2.strip():
                self.st.update(name, ts2_registered=True, ts2_node_id=node2.strip())

    def _start_edge(self, sb: modal.Sandbox, name: str) -> None:
        aws = self.cfg["aws"]
        img = images.edge_image()
        img.build(self.app)
        env = {"SBX_INTERCEPT": ",".join(aws["intercept"]), "SBX_NAME": name, "AWS_REGION": aws["region"]}
        secrets = [self._secret(self.cfg["edge"]["ca_secret"])]
        if aws["role_arn"]:
            # The sidecar trades its own Modal OIDC token for short-lived role credentials.
            env["AWS_ROLE_ARN"] = aws["role_arn"]
        else:
            secrets.append(self._secret(aws["secret"]))
        sb._experimental_sidecars.create(
            "python3", "/opt/sbx/edge.py",
            name="edge",
            image=img,
            secrets=secrets,
            env=env,
            include_oidc_identity_token=bool(aws["role_arn"]),
            **({"experimental_memory_reserve_consume_mib": int(self.cfg["edge"]["memory"])}
               if self.cfg["sandbox"]["runtime"] == "vm" else {}),
        )

    def _wait_ready(self, sb: modal.Sandbox, timeout: int = 600) -> None:
        deadline, last = time.time() + timeout, ""
        while time.time() < deadline:
            _, out, _ = self._exec(sb, "cat /run/sbx/state 2>/dev/null", timeout=30)
            s = out.strip()
            if s and s != last:
                say(f"  {s}")
                last = s
            if s == "ready":
                return
            if s.startswith("failed"):
                _, log, _ = self._exec(sb, "tail -40 /var/log/sbx-boot.log; echo ---; tail -40 /var/log/t3.log 2>/dev/null")
                raise SystemExit(f"boot {s}\n{log}")
            if sb.poll() is not None:
                raise SystemExit("sandbox exited during boot")
            time.sleep(1)
        raise SystemExit("timed out waiting for the sandbox to boot")

    def _desktop_sessions(self, sb: modal.Sandbox) -> int:
        _, out, _ = self._exec(sb, "t3 auth session list --base-dir /root/.t3 2>/dev/null | grep -c '| desktop |'", timeout=30)
        return int(out.strip() or 0)

    def pair(self, name: str, open_app: bool | None = None, _retry: bool = True) -> None:
        """Mint a pairing link and, on the Mac running T3 Code, open it so T3 adds the environment."""
        ws = self._need(name)
        sb = self._need_awake(ws)
        sessions_before = self._desktop_sessions(sb)
        flag = "--tailscale" if self.cfg["network"]["mode"] == "tailscale" else ""
        rc, out, err = self._exec(sb, f"t3 pair {flag} --ttl 15m --label 'sbx {name}' --base-dir /root/.t3 2>&1")
        url = re.search(r"^Pairing URL:\s*(\S+)", out, re.M)
        if rc != 0 or not url:
            say(f"pairing failed:\n{out}{err}")
            return
        pairing_url = url.group(1)
        if self.cfg["network"]["mode"] == "tunnel":
            # The server only knows its loopback address; point the link at the Modal tunnel instead.
            pairing_url = re.sub(r"^https?://[^/#?]+", sb.tunnels()[T3_PORT].url, pairing_url)
        app_link = f"t3code://pair?pairingUrl={quote(pairing_url, safe='')}"

        if open_app is None:
            open_app = bool(self.cfg["t3"]["auto_pair"])
        if open_app and sys.platform == "darwin" and self._open_url(app_link):
            if self.cfg["t3"]["auto_confirm"]:
                from . import t3app  # noqa: PLC0415

                origin = re.match(r"^https?://[^/#?]+", pairing_url).group(0)
                result = t3app.confirm_pairing(origin)
                if result == "clicked":
                    # Confirming only starts T3's pairing; make sure it actually connected.
                    deadline = time.time() + 30
                    while time.time() < deadline:
                        if self._desktop_sessions(sb) > sessions_before:
                            say(f"added {hostname(self.cfg, name)} to T3 Code (confirmed its prompt for {origin})")
                            return
                        time.sleep(3)
                    if _retry:
                        say("T3 Code didn't finish pairing; trying once more")
                        return self.pair(name, open_app, _retry=False)
                    say("T3 Code confirmed the prompt but didn't pair; run `sbx pair " + name + "`")
                    return
                if result != "not-found":  # e.g. no Accessibility permission
                    say(f"couldn't confirm T3 Code's prompt automatically ({result})")
            say(f"opened the pairing link in T3 Code; confirm there and {name} appears as {hostname(self.cfg, name)}")
            print(f"\nIf T3 Code didn't add it, paste this into Add environment (valid 15 minutes):\n  {pairing_url}")
            return
        print(f"\nPair this workspace in T3 Code (valid 15 minutes): open\n  {app_link}\nor paste into Add environment:\n  {pairing_url}")

    @staticmethod
    def _open_url(url: str) -> bool:
        import subprocess  # noqa: PLC0415

        return subprocess.run(["open", url], capture_output=True, check=False).returncode == 0

    def _print_info(self, ws: Workspace, sb: modal.Sandbox) -> None:
        print(f"\n{ws.name}: {self._url(ws, sb)}  ({ws.repo or 'empty'} → {ws.workdir})")
        endpoint = self._rex_endpoint(ws, sb)
        if endpoint:
            print(f"  Rex host {hostname(self.cfg, ws.name)}: {endpoint}")

    def sleep(self, name: str, reason: str = "") -> None:
        ws = self._need(name)
        sb = self._sandbox(ws)
        if sb is None:
            say(f"{name} is not running")
            if ws.status == "awake":
                self.st.update(name, status="asleep" if ws.snapshot_id else "crashed", sandbox_id=None)
            return
        t0 = time.time()
        say(f"sleeping {name}{f' ({reason})' if reason else ''}")
        self._archive_threads(ws, sb)
        t1 = time.time()
        self._exec(sb, "[ -x /run/sbx/stop.sh ] && /run/sbx/stop.sh; rm -rf /run/sbx/*", timeout=180)
        t2 = time.time()
        img = sb.snapshot_filesystem(timeout=600, ttl=None)
        t3 = time.time()
        # No waiting for Modal to finish stopping it (about 30 s on the "vm" runtime): a wake that
        # comes before the name is free again retries in _create_sandbox.
        sb.terminate()
        history = [h for h in [ws.snapshot_id, *ws.snapshot_history] if h]
        keep = max(0, int(self.cfg["sandbox"]["keep_snapshots"]) - 1)
        for old in history[keep:]:
            try:
                modal.experimental.image_delete(old)
            except Exception as e:  # noqa: BLE001
                say(f"could not delete old snapshot {old}: {e}")
        self.st.update(name, status="asleep", sandbox_id=None, snapshot_id=img.object_id,
                       snapshot_history=history[:keep], slept_at=time.time())
        parts = {"transcripts": t1 - t0, "stopping": t2 - t1, "snapshot": t3 - t2}
        detail = ", ".join(f"{k} {v:.0f}s" for k, v in parts.items() if v >= 3)
        say(f"{name} asleep (snapshot {img.object_id}, {time.time() - t0:.0f}s{': ' + detail if detail else ''})")

    def _archive_threads(self, ws: Workspace, sb: modal.Sandbox) -> None:
        """Copy thread transcripts to the broker host, so they survive `sbx rm`."""
        rc, out, _ = self._exec(sb, f"t3 thread list --json --project {shlex.quote(ws.workdir)} --base-dir /root/.t3", timeout=60)
        if rc != 0:
            return
        try:
            threads = json.loads(out)
        except json.JSONDecodeError:
            return
        from .config import STATE_DIR

        dest = STATE_DIR / "archive" / ws.name
        dest.mkdir(parents=True, exist_ok=True)
        (dest / "threads.json").write_text(out)
        for t in threads:
            tid = t.get("threadId")
            if not tid:
                continue
            rc, show, _ = self._exec(sb, f"t3 thread show {shlex.quote(tid)} --base-dir /root/.t3 2>&1", timeout=60)
            if rc == 0:
                (dest / f"{tid}.txt").write_text(show)

    def rm_many(self, names: list[str], keep_snapshot: bool = False, force: bool = False) -> None:
        for n in names:
            self.rm(n, keep_snapshot, force, rex_host=False)
        rex.remove_hosts(self.cfg, names)

    def rm(self, name: str, keep_snapshot: bool = False, force: bool = False, rex_host: bool = True) -> None:
        ws = self._need(name)
        sb = self._sandbox(ws)
        if not force:
            # Once the sandbox is gone, T3 can never archive its threads (its server is what archives),
            # and they linger in the sidebar as an offline environment. Archive them first.
            if sb is None:
                raise SystemExit(f"{name} is asleep, so sbx can't check for unarchived threads. "
                                 f"`sbx up {name}`, archive its threads in T3, then `sbx rm {name}` "
                                 f"(or `sbx rm --force {name}`).")
            open_threads = self._open_threads(ws, sb)
            if open_threads:
                titles = ", ".join(repr(t.get("title") or t.get("threadId")) for t in open_threads[:5])
                raise SystemExit(f"{name} still has {len(open_threads)} unarchived thread(s) in T3 ({titles}). "
                                 f"Archive them in T3 first, or `sbx rm --force {name}`.")
        if sb is not None:
            self._archive_threads(ws, sb)
            sb.terminate()
        if rex_host:
            rex.remove_host(self.cfg, name)
        if not keep_snapshot:
            for img in [ws.snapshot_id, *ws.snapshot_history]:
                if img:
                    try:
                        modal.experimental.image_delete(img)
                    except Exception as e:  # noqa: BLE001
                        say(f"could not delete snapshot {img}: {e}")
        if ws.ts_node_id:
            try:
                tailscale.delete_device(self.cfg, ws.ts_node_id)
            except Exception as e:  # noqa: BLE001
                say(f"remove {hostname(self.cfg, name)} from the tailnet by hand ({e})")
        xt = self.cfg["extra_tailnet"]
        if ws.ts2_node_id and xt["name"]:
            try:
                tailscale.delete_device(self.cfg, ws.ts2_node_id, ts=xt)
            except Exception as e:  # noqa: BLE001
                say(f"remove {hostname(self.cfg, name)} from the {xt['name']} tailnet by hand ({e})")
        self.st.delete(name)
        say(f"removed {name} (transcripts kept in ~/.local/state/sbx/archive/{name}). "
            f"In T3: Settings → Connections → remove {hostname(self.cfg, name)}.")

    def logs(self, name: str, lines: int) -> None:
        sb = self._need_awake(self._need(name))
        _, out, _ = self._exec(sb, f"tail -n {lines} /var/log/sbx-boot.log; echo '--- t3'; tail -n {lines} /var/log/t3.log; echo '--- tailscaled'; tail -n 20 /var/log/tailscaled.log 2>/dev/null")
        print(out)

    def run(self, name: str, cmd: list[str]) -> int:
        sb = self._need_awake(self._need(name))
        rc, out, err = self._exec(sb, shlex.join(cmd), timeout=600)
        sys.stdout.write(out)
        sys.stderr.write(err)
        return rc

    def reap(self) -> None:
        """Sleep workspaces that have been idle, or that are close to Modal's lifetime limit."""
        idle = float(self.cfg["sandbox"]["idle_minutes"]) * 60
        limit = float(self.cfg["sandbox"]["timeout_hours"]) * 3600 - 30 * 60
        now = time.time()
        for ws in self.st.all():
            if ws.status != "awake" or ws.profile != self.cfg["profile"]:
                continue
            sb = self._sandbox(ws)
            if sb is None:
                say(f"{ws.name}: sandbox gone without a snapshot; marking crashed")
                self.st.update(ws.name, status="crashed" if not ws.snapshot_id else "asleep", sandbox_id=None)
                continue
            if ws.woke_at and now - ws.woke_at > limit:
                self.sleep(ws.name, "lifetime limit")
                continue
            last = self._last_activity(ws, sb)
            if last is not None and now - max(last, ws.woke_at or 0) > idle:
                self.sleep(ws.name, f"idle {int((now - last) / 60)}m")

    def _open_threads(self, ws: Workspace, sb: modal.Sandbox) -> list[dict]:
        rc, out, _ = self._exec(sb, f"t3 thread list --json --project {shlex.quote(ws.workdir)} --base-dir /root/.t3", timeout=60)
        try:
            return [t for t in json.loads(out) if not t.get("archivedAt")] if rc == 0 else []
        except json.JSONDecodeError:
            return []

    def _last_activity(self, ws: Workspace, sb: modal.Sandbox) -> float | None:
        rc, out, _ = self._exec(sb, f"t3 thread list --json --project {shlex.quote(ws.workdir)} --base-dir /root/.t3", timeout=60)
        if rc != 0:
            return None
        try:
            threads = json.loads(out)
        except json.JSONDecodeError:
            return None
        if any(t.get("status") == "running" or t.get("pendingBackgroundTasks") for t in threads):
            return time.time()
        stamps = [datetime.fromisoformat(t["updatedAt"].replace("Z", "+00:00")).timestamp() for t in threads if t.get("updatedAt")]
        return max(stamps) if stamps else (ws.woke_at or time.time())

    # ------------------------------------------------------------ lookups

    def _need(self, name: str) -> Workspace:
        ws = self.st.get(name)
        if ws is None:
            raise SystemExit(f"no workspace named {name}")
        if ws.profile != self.cfg["profile"]:
            raise SystemExit(f"{name} belongs to profile {ws.profile}, not {self.cfg['profile']}")
        return ws

    def _need_awake(self, ws: Workspace) -> modal.Sandbox:
        sb = self._sandbox(ws)
        if sb is None:
            raise SystemExit(f"{ws.name} is asleep; `sbx up {ws.name}` first")
        return sb
