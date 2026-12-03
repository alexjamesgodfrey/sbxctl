#!/usr/bin/env bash
# Neovim at the configured version with your config. Not fatal.
set -uo pipefail
[ -f /var/lib/sbx/sbx.env ] && { set -a; . /var/lib/sbx/sbx.env; set +a; }
/run/sbx/nvim.sh
