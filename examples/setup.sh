#!/usr/bin/env bash
# ~/.config/sbx/profiles/<profile>/setup.sh: runs as root, in /root, in every workspace of the
# profile on every boot, once the workspace is ready (the repos, the tailnets, Docker and T3 are
# up). Keep steps idempotent. Output goes to /var/log/sbx-setup.log; a failure never stops the
# workspace. Apply edits now with: sbx setup <name>
#
# Available: SBX_NAME, SBX_WORKDIR (the main repo), SBX_REPO, and the rest of SBX_* settings.
set -euo pipefail

# Example: a tool from its installer, skipped once installed.
if ! command -v just >/dev/null; then
  curl -fsSL https://just.systems/install.sh | bash -s -- --to /usr/local/bin
fi

# Example: a file from a host on the extra tailnet (`ssh <alias>`, from [extra_tailnet] ssh in
# config.toml or tailscaleSsh({ ssh }) in sbxctl.config.ts).
# mkdir -p /root/.config/tool && ssh -o BatchMode=yes build 'cat ~/.config/tool/config' > /root/.config/tool/config

# Example: project dependencies in the main repo.
# cd "$SBX_WORKDIR" && npm ci
