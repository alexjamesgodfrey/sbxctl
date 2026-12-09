#!/usr/bin/env bash
set -euo pipefail

TOKEN_FILE="${SBX_BOARD_TOKEN_FILE:-/run/sbx/board/token}"
if [ -z "${BOARD_TOKEN:-}" ] && [ -r "$TOKEN_FILE" ]; then
  BOARD_TOKEN=$(tr -d '\r\n' < "$TOKEN_FILE")
  export BOARD_TOKEN
fi
if [ -z "${BOARD_URL:-}" ] && [ -n "${SBX_BOARD_URL:-}" ]; then
  export BOARD_URL="$SBX_BOARD_URL"
fi
if [ -z "${BOARD_PROFILE:-}" ] && [ -n "${SBX_BOARD_PROFILE:-}" ]; then
  export BOARD_PROFILE="$SBX_BOARD_PROFILE"
fi

REAL_VB="${SBX_VB_BIN:-}"
if [ -z "$REAL_VB" ]; then
  self_path=$(readlink -f "$0" 2>/dev/null || printf '%s' "$0")
  OLD_IFS=$IFS
  IFS=:
  for dir in ${PATH:-}; do
    [ -n "$dir" ] || continue
    cand="$dir/vb"
    [ -x "$cand" ] || continue
    cand_real=$(readlink -f "$cand" 2>/dev/null || printf '%s' "$cand")
    if [ "$cand" != "/usr/local/bin/vb" ] && [ "$cand_real" != "$self_path" ]; then
      REAL_VB="$cand"
      break
    fi
  done
  IFS=$OLD_IFS
fi

if [ -z "$REAL_VB" ]; then
  for cand in /usr/bin/vb /usr/local/lib/node_modules/@vercel/board/dist/cli.mjs /usr/lib/node_modules/@vercel/board/dist/cli.mjs; do
    if [ -x "$cand" ]; then
      REAL_VB="$cand"
      break
    fi
  done
fi

if [ -z "$REAL_VB" ] || [ ! -x "$REAL_VB" ]; then
  echo "vb-wrap: could not find @vercel/board \`vb\` binary (rebuild image with [board] cli = true or set SBX_VB_BIN)" >&2
  exit 127
fi

exec "$REAL_VB" "$@"
