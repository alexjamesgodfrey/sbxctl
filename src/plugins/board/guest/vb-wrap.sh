#!/usr/bin/env bash
set -euo pipefail

TOKEN_FILE="${SBX_BOARD_TOKEN_FILE-/run/sbx/token}"
if [ -z "${BOARD_TOKEN:-}" ] && [ -n "$TOKEN_FILE" ] && [ "$TOKEN_FILE" != "none" ] && [ -r "$TOKEN_FILE" ]; then
  BOARD_TOKEN=$(tr -d '\r\n' < "$TOKEN_FILE")
  export BOARD_TOKEN
fi
[ -n "${BOARD_URL:-}" ] || [ -z "${SBX_BOARD_URL:-}" ] || export BOARD_URL="$SBX_BOARD_URL"
[ -n "${BOARD_PROFILE:-}" ] || [ -z "${SBX_BOARD_PROFILE:-}" ] || export BOARD_PROFILE="$SBX_BOARD_PROFILE"

REAL_VB="${SBX_VB_BIN:-}"
if [ -z "$REAL_VB" ]; then
  self=$(readlink -f "$0" 2>/dev/null || printf '%s' "$0")
  IFS=:
  for dir in ${PATH:-}; do
    cand="$dir/vb"
    if [ -n "$dir" ] && [ -x "$cand" ] && [ "$cand" != "/usr/local/bin/vb" ] && [ "$(readlink -f "$cand" 2>/dev/null || printf '%s' "$cand")" != "$self" ]; then
      REAL_VB="$cand"; break
    fi
  done
  unset IFS
fi
for cand in ${REAL_VB:+"$REAL_VB"} /usr/bin/vb /usr/local/lib/node_modules/@vercel/board/dist/cli.mjs /usr/lib/node_modules/@vercel/board/dist/cli.mjs; do
  [ -x "$cand" ] && exec "$cand" "$@"
done

echo "vb-wrap: could not find @vercel/board \`vb\` binary (rebuild image with [board] cli = true or set SBX_VB_BIN)" >&2
exit 127
