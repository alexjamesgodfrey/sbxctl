#!/usr/bin/env bash
# <repo>/.sbxctl/setup.sh: what this repo needs to be ready to work in.
#
# sbx runs it as root in the repo's checkout, in every workspace of this repo's profile, on every
# boot and before the repo's panes start. It is the script as checked out in the workspace, so a
# preview of a branch runs that branch's version. Installs stay in the workspace's snapshot:
# write each step so that it is quick once done.
#
# Output goes to /var/log/sbx-setup.log; a failure never stops the workspace. Inside, SBX_NAME is
# the workspace's name, SBX_KIND is "dev" or "preview", and SBX_URL_<PORT NAME> is where each
# published port is reached. `sbx setup NAME` runs it again in a running workspace.
set -euo pipefail

bun install --frozen-lockfile
[ -f .env ] || cp .env.example .env
echo "ready"
