#!/usr/bin/env bash
# OpenCode's config for one account, HOME/.config/opencode/opencode.json: the model and providers
# sbx sets (/run/sbx/opencode/config.json) and the MCP servers sbx's plugins registered
# (/run/sbx/mcp.json). What sbx put there on an earlier boot and no longer sets is taken out;
# what you added yourself is left alone.
#   config.sh HOME [ACCOUNT]     ACCOUNT: who the files belong to, when not root
set -euo pipefail
home=$1
owner=${2:-}
want=${SBX_OPENCODE_JSON:-/run/sbx/opencode/config.json}
mcp=${SBX_MCP_JSON:-/run/sbx/mcp.json}
[ -f "$want" ] || exit 0
dir="$home/.config/opencode"
config="$dir/opencode.json"
managed="$dir/sbx-managed.json"
mkdir -p "$dir"
[ -s "$config" ] || echo '{"$schema": "https://opencode.ai/config.json"}' > "$config"
was=$(cat "$managed" 2>/dev/null || echo '{}')
servers=$(cat "$mcp" 2>/dev/null || echo '[]')
jq --slurpfile want "$want" --argjson mcp "$servers" --argjson was "$was" '
  def without($names): with_entries(select(.key as $k | (($names // []) | index($k)) | not));
  ($want[0]) as $s
  | ($mcp | map({key: .name, value: (
      if .url then {type: "remote", url: .url} + (if .headers then {headers: .headers} else {} end)
      else {type: "local", command: ([.command] + (.args // []))} + (if .env then {environment: .env} else {} end) end)}) | from_entries) as $servers
  | .provider = (((.provider // {}) | without($was.providers)) + ($s.provider // {}))
  | if (.provider | length) == 0 then del(.provider) else . end
  | .mcp = ((.mcp // {}) | .servers = (((.servers // {}) | without($was.mcp)) + $servers))
  | if (.mcp.servers | length) == 0 then .mcp |= del(.servers) else . end
  | if (.mcp | length) == 0 then del(.mcp) else . end
  | if $s.model then .model = $s.model elif $was.model and .model == $was.model then del(.model) else . end
  | if $s.enabled_providers then .enabled_providers = $s.enabled_providers elif $was.enabled_providers then del(.enabled_providers) else . end' \
  "$config" > "$config.sbx-tmp"
mv "$config.sbx-tmp" "$config"
jq -n --slurpfile want "$want" --argjson mcp "$servers" \
  '{providers: (($want[0].provider // {}) | keys), mcp: ($mcp | map(.name)), model: ($want[0].model // null), enabled_providers: ($want[0].enabled_providers != null)}' > "$managed"
if [ -n "$owner" ]; then
  chown -R "$owner:$owner" "$home/.config/opencode"
  chmod 600 "$config"
fi
