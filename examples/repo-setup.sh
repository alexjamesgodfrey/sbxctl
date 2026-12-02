#!/usr/bin/env bash
# ~/.config/sbx/profiles/<profile>/repos/<repo>/setup.sh: runs as root in /work/<repo> on every boot
# of a workspace that has the repo, after the profile's setup.sh and before the repo's panes start.
# Installs survive sleep and wake, so skip each step once it is done. Output goes to
# /var/log/sbx-setup.log; a failure never stops the workspace. Apply edits now with: sbx setup <name>
set -euo pipefail

# A toolchain the repo needs, on the default PATH so agents find it too.
if ! command -v cargo >/dev/null; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
  for tool in cargo rustc rustup; do ln -sf "/root/.cargo/bin/$tool" "/usr/local/bin/$tool"; done
fi

# Dependencies (quick when nothing changed).
[ -f uv.lock ] && uv sync --frozen
[ -f bun.lock ] && bun install --frozen-lockfile

# A service the repo's dev server expects, in Docker ([sandbox] docker = true in config.toml, or
# docker() in sbxctl.config.ts). Containers that were running before a sleep are started again on wake.
# docker inspect dev-db >/dev/null 2>&1 || docker run -d --name dev-db -p 127.0.0.1:5432:5432 -e POSTGRES_PASSWORD=dev postgres:17
