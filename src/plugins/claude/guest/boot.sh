# Claude Code: on PATH, pointed at the model proxy on the tailnet with the token it accepts from
# sandboxes, and past its first-run prompts for every repo under /work.
[ -L /opt/sbx/disabled/claude ] && mv /opt/sbx/disabled/claude /usr/bin/claude
if [ ! -e /opt/sbx/.claude-ok ] || ! command -v claude >/dev/null 2>&1; then
  ensure_npm_harness claude @anthropic-ai/claude-code
fi
if [ -n "${ANTHROPIC_BASE_URL:-}" ]; then
  mkdir -p /root/.claude
  [ -f /root/.claude/settings.json ] || echo '{}' > /root/.claude/settings.json
  jq --arg u "$ANTHROPIC_BASE_URL" '.env.ANTHROPIC_BASE_URL=$u | .env.ANTHROPIC_AUTH_TOKEN="sbx-placeholder"' \
    /root/.claude/settings.json > /root/.claude/settings.json.tmp && mv /root/.claude/settings.json.tmp /root/.claude/settings.json
fi
# With an API key added at the egress, the sandbox sends a placeholder as its key: said to Claude
# Code where it reads its settings, and marked as a key the person agreed to, so that it is not
# asked about at a first prompt nobody is there to answer.
if [ "${ANTHROPIC_API_KEY:-}" = sbx-placeholder ]; then
  mkdir -p /root/.claude
  [ -f /root/.claude/settings.json ] || echo '{}' > /root/.claude/settings.json
  jq 'del(.env.ANTHROPIC_BASE_URL, .env.ANTHROPIC_AUTH_TOKEN) | .env.ANTHROPIC_API_KEY="sbx-placeholder"' \
    /root/.claude/settings.json > /root/.claude/settings.json.tmp && mv /root/.claude/settings.json.tmp /root/.claude/settings.json
  { cat /root/.claude.json 2>/dev/null || echo '{}'; } | jq '.customApiKeyResponses.approved = ((.customApiKeyResponses.approved // []) + ["sbx-placeholder"] | unique)' \
    > /root/.claude.json.tmp && mv /root/.claude.json.tmp /root/.claude.json
fi
# This must happen before anything starts claude (T3 does, as it comes up): a claude that finds
# no config writes a fresh one, which would discard these settings.
dirs_raw=""
for _d in /work/*/ ${SBX_REPO_DIRS:-}; do
  _d=${_d%/}
  [ -n "$_d" ] && [ "$_d" != "/work/*" ] || continue
  case $'\n'"$dirs_raw"$'\n' in *$'\n'"$_d"$'\n'*) continue ;; esac
  dirs_raw+="${dirs_raw:+$'\n'}$_d"
done
_mcp_want=${SBX_MCP_JSON:-/run/sbx/mcp.json}
if [ -f "$_mcp_want" ] && [ ! -f /root/.claude/sbx-mcp.json ] && [ "${ANTHROPIC_API_KEY:-}" != sbx-placeholder ]; then
  mkdir -p /root/.claude
  _claude_jq='
    ($dirs_raw | split("\n") | map(select(length > 0))) as $dirs
    | ($want[0] | map({key: .name, value: (
        if .url then {type: "http", url: .url} + (if .headers then {headers: .headers} else {} end)
        else {type: "stdio", command: .command, args: (.args // [])} + (if .env then {env: .env} else {} end) end)}) | from_entries) as $servers
    | .hasCompletedOnboarding = true
    | .projects = ((.projects // {}) + ([$dirs[] | {(.): {hasTrustDialogAccepted: true, hasCompletedProjectOnboarding: true}}] | add // {}))
    | .mcpServers = ((.mcpServers // {}) + $servers)
    | if (.mcpServers | length) == 0 then del(.mcpServers) else . end'
  if [ -s /root/.claude.json ]; then
    jq --arg dirs_raw "$dirs_raw" --slurpfile want "$_mcp_want" "$_claude_jq" /root/.claude.json > /root/.claude.json.tmp && mv /root/.claude.json.tmp /root/.claude.json
  else
    jq -n --arg dirs_raw "$dirs_raw" --slurpfile want "$_mcp_want" "$_claude_jq" > /root/.claude.json.tmp && mv /root/.claude.json.tmp /root/.claude.json
  fi
  jq 'map(.name)' "$_mcp_want" > /root/.claude/sbx-mcp.json || echo "[sbx] warning: could not write Claude's MCP servers"
else
  { [ -s /root/.claude.json ] && cat /root/.claude.json || echo '{}'; } | jq --arg dirs_raw "$dirs_raw" '
    ($dirs_raw | split("\n") | map(select(length > 0))) as $dirs
    | .hasCompletedOnboarding = true
    | .projects = ((.projects // {}) + ([$dirs[] | {(.): {hasTrustDialogAccepted: true, hasCompletedProjectOnboarding: true}}] | add // {}))' \
    > /root/.claude.json.tmp && mv /root/.claude.json.tmp /root/.claude.json
  # The MCP servers the profile's plugins registered.
  /run/sbx/claude/mcp.sh /root || echo "[sbx] warning: could not write Claude's MCP servers"
fi
