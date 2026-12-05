#!/usr/bin/env bash
# Neovim and lazygit at the configured versions, with your config. Not fatal.
set -uo pipefail
[ -f /var/lib/sbx/sbx.env ] && { set -a; . /var/lib/sbx/sbx.env; set +a; }
/run/sbx/lazyvim.sh
