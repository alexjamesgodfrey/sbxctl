#!/usr/bin/env bash
# Codex's MCP servers in one config.toml: the servers sbx's plugins registered (/run/sbx/mcp.json),
# as a block of its own at the end of the file. The block is replaced each time; what is outside
# it is left alone by this script (Codex's boot step writes the file anew when sbx sets its model
# provider, so nothing added by hand outlasts that).
#   mcp.sh CONFIG [ACCOUNT]     ACCOUNT: who the file belongs to, when not root
set -euo pipefail
config=$1
owner=${2:-}
want=${SBX_MCP_JSON:-/run/sbx/mcp.json}
[ -f "$want" ] || exit 0
mkdir -p "$(dirname "$config")"
[ -f "$config" ] || : > "$config"
# Without the block of an earlier boot, and without the blank lines that were before it.
if grep -q '^# >>> sbx mcp servers' "$config" 2>/dev/null; then
  awk '/^# >>> sbx mcp servers/ { skip = 1 }
       !skip { lines[++n] = $0 }
       /^# <<< sbx mcp servers/ { skip = 0 }
       END { while (n > 0 && lines[n] == "") n--; for (i = 1; i <= n; i++) print lines[i] }' "$config" > "$config.sbx-tmp"
else
  cp "$config" "$config.sbx-tmp"
fi
block=$(jq -r '.[] |
  if .url then
    "[mcp_servers.\(.name)]\nurl = \(.url | @json)"
    + (if .headers then "\nhttp_headers = { " + ([.headers | to_entries[] | "\(.key | @json) = \(.value | @json)"] | join(", ")) + " }" else "" end)
  else
    "[mcp_servers.\(.name)]\ncommand = \(.command | @json)\nargs = \((.args // []) | @json)"
    + (if .env then "\n[mcp_servers.\(.name).env]\n" + ([.env | to_entries[] | "\(.key | @json) = \(.value | @json)"] | join("\n")) else "" end)
  end' "$want")
if [ -n "$block" ]; then
  {
    [ -s "$config.sbx-tmp" ] && echo
    echo "# >>> sbx mcp servers (rewritten on every boot; add your own as [mcp.servers.NAME] in sbx's config)"
    printf '%s\n' "$block"
    echo "# <<< sbx mcp servers"
  } >> "$config.sbx-tmp"
fi
mv "$config.sbx-tmp" "$config"
if [ -n "$owner" ]; then
  chown "$owner:$owner" "$config"
  chmod 600 "$config"
fi
