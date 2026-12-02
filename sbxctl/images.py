"""Container images: one generic dev image for every workspace, plus the edge sidecar."""

from __future__ import annotations

from pathlib import Path

import modal

from .config import ca_cert_path, t3_version

PLUGINS = Path(__file__).parents[1] / "src" / "plugins"


def dev_image(cfg: dict) -> modal.Image:
    """Generic: nothing about any particular repo. Agents install project deps themselves,
    and the workspace snapshot keeps whatever they installed."""
    t3 = t3_version(cfg)
    img = (
        modal.Image.debian_slim(python_version="3.12")
        .apt_install(
            "git", "curl", "wget", "ca-certificates", "gnupg", "procps", "psmisc", "jq", "iproute2",
            "dnsutils", "less", "vim-tiny", "openssh-client", "ripgrep", "fd-find", "unzip", "zip",
            "build-essential", "pkg-config", "socat", "sqlite3", "tmux", "lsof",
        )
        .run_commands(
            # Node 24 (T3 server, Claude Code, Codex)
            "curl -fsSL https://deb.nodesource.com/setup_24.x | bash -",
            "apt-get install -y nodejs",
            # GitHub CLI
            "curl -fsSL https://cli.github.com/packages/githubcli-archive-keyring.gpg -o /usr/share/keyrings/githubcli-archive-keyring.gpg",
            'echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/githubcli-archive-keyring.gpg] https://cli.github.com/packages stable main" > /etc/apt/sources.list.d/github-cli.list',
            "apt-get update && apt-get install -y gh",
            # AWS CLI v2
            "curl -fsSL https://awscli.amazonaws.com/awscli-exe-linux-x86_64.zip -o /tmp/aws.zip && cd /tmp && unzip -q aws.zip && ./aws/install && rm -rf /tmp/aws /tmp/aws.zip",
            # Tailscale
            "curl -fsSL https://tailscale.com/install.sh | sh",
            # uv, bun
            "curl -LsSf https://astral.sh/uv/install.sh | env UV_INSTALL_DIR=/usr/local/bin sh",
            "curl -fsSL https://bun.sh/install | BUN_INSTALL=/usr/local bash",
            # Agents and the T3 server
            f"npm i -g t3@{t3} @anthropic-ai/claude-code @openai/codex",
            "ln -sf /usr/bin/fdfind /usr/local/bin/fd",
            # Neovim (boot's nvim.sh keeps the version current and links vim/vi to it)
            f"mkdir -p /opt/nvim && curl -fsSL https://github.com/neovim/neovim/releases/download/v{cfg['editor']['nvim_version']}/nvim-linux-x86_64.tar.gz | tar -xz -C /opt/nvim --strip-components=1",
            "for n in nvim vim vi; do ln -sf /opt/nvim/bin/nvim /usr/local/bin/$n; done",
            # Rex server (the binary only; boot.sh runs it and publishes it on the tailnet)
            f"curl -fsSL https://pkgs.superlogical.com/rex/install.sh | sh -s -- --tarball --channel {cfg['rex']['channel']}",
            "git config --system init.defaultBranch main",
            "git config --system advice.detachedHead false",
        )
    )
    # Name-service module that points intercepted domains at the edge sidecar (see nss_sbx.c).
    img = img.add_local_file(PLUGINS / "aws" / "nss_sbx.c", "/opt/sbx/nss_sbx.c", copy=True).run_commands(
        "gcc -shared -fPIC -O2 -Wall -o /usr/lib/x86_64-linux-gnu/libnss_sbx.so.2 /opt/sbx/nss_sbx.c",
        "sed -i -E 's/^hosts:.*/hosts:          files sbx dns/' /etc/nsswitch.conf",
    )
    if cfg["sandbox"]["docker"]:
        img = img.add_local_file(PLUGINS / "docker" / "guest" / "docker.sh", "/opt/sbx/docker.sh", copy=True).run_commands(
            "bash /opt/sbx/docker.sh install"
        )
    ca = ca_cert_path(cfg)
    if ca.exists():
        img = img.add_local_file(ca, "/usr/local/share/ca-certificates/sbx-edge.crt", copy=True).run_commands(
            "update-ca-certificates"
        )
    return img


def edge_image() -> modal.Image:
    return (
        modal.Image.debian_slim(python_version="3.12")
        .pip_install("aiohttp>=3.10", "cryptography>=43")
        .add_local_file(PLUGINS / "aws" / "edge" / "edge.py", "/opt/sbx/edge.py", copy=True)
    )
