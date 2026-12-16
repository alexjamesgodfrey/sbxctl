#!/usr/bin/env bash
# Antigravity's MCP servers for one account: the servers sbx's plugins registered
# (/run/sbx/mcp.json) are written into HOME/.gemini/config/mcp_config.json, which `agy` reads and
# T3 links into the profile it keeps for Antigravity. The ones sbx put there on an earlier boot
# and that are no longer registered are taken out; any you added yourself (`agy mcp add`) are
# left alone.
#   mcp.sh HOME [ACCOUNT]     ACCOUNT: who the files belong to, when not root
set -euo pipefail
home=$1
owner=${2:-}
want=${SBX_MCP_JSON:-/run/sbx/mcp.json}
[ -f "$want" ] || exit 0
dir="$home/.gemini/config"
config="$dir/mcp_config.json"
managed="$dir/sbx-mcp.json"
was='[]'
[ -r "$managed" ] && { IFS= read -r -d '' was < "$managed" || true; }
[ -n "$was" ] || was='[]'
# Nothing registered and nothing of ours to take out: leave the account as it is.
IFS= read -r -d '' _want_raw < "$want" || true
_want_compact=${_want_raw//[[:space:]]/}
{ [ -n "$_want_compact" ] && [ "$_want_compact" != '[]' ]; } || [ "$was" != '[]' ] || exit 0
mkdir -p "$dir"
# `agy` leaves an empty file here until a server is added.
[ -s "$config" ] || echo '{}' > "$config"
jq --slurpfile want "$want" --argjson was "$was" '
  ($want[0] | map({key: .name, value: (
      if .url then {serverUrl: .url} + (if .headers then {headers: .headers} else {} end)
      else {command: .command, args: (.args // [])} + (if .env then {env: .env} else {} end) end)}) | from_entries) as $servers
  | .mcpServers = (((.mcpServers // {}) | with_entries(select(.key as $k | ($was | index($k)) | not))) + $servers)' "$config" > "$config.sbx-tmp"
mv "$config.sbx-tmp" "$config"
jq 'map(.name)' "$want" > "$managed"
if [ -n "$owner" ]; then
  chown "$owner:$owner" "$home/.gemini" "$dir" "$config" "$managed"
  chmod 600 "$config"
fi
