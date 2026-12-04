#!/usr/bin/env bash
# Claude Code's MCP servers for one account: the servers sbx's plugins registered
# (/run/sbx/mcp.json) are written into HOME/.claude.json. The ones sbx put there on an earlier
# boot and that are no longer registered are taken out; any you added yourself are left alone.
#   mcp.sh HOME [ACCOUNT]     ACCOUNT: who the files belong to, when not root
set -euo pipefail
home=$1
owner=${2:-}
want=${SBX_MCP_JSON:-/run/sbx/mcp.json}
[ -f "$want" ] || exit 0
config="$home/.claude.json"
managed="$home/.claude/sbx-mcp.json"
mkdir -p "$home/.claude"
[ -s "$config" ] || echo '{}' > "$config"
was=$(cat "$managed" 2>/dev/null || echo '[]')
jq --slurpfile want "$want" --argjson was "$was" '
  ($want[0] | map({key: .name, value: (
      if .url then {type: "http", url: .url} + (if .headers then {headers: .headers} else {} end)
      else {type: "stdio", command: .command, args: (.args // [])} + (if .env then {env: .env} else {} end) end)}) | from_entries) as $servers
  | .mcpServers = (((.mcpServers // {}) | with_entries(select(.key as $k | ($was | index($k)) | not))) + $servers)
  | if (.mcpServers | length) == 0 then del(.mcpServers) else . end' "$config" > "$config.sbx-tmp"
mv "$config.sbx-tmp" "$config"
jq 'map(.name)' "$want" > "$managed"
if [ -n "$owner" ]; then
  chown "$owner:$owner" "$config" "$managed" "$home/.claude"
  chmod 600 "$config"
fi
