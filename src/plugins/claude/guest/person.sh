# A person's Claude Code starts past its first-run prompts, trusting the repos under /work. Its
# model settings come from the environment. Sourced by ssh's person.sh with $person and $home.
if [ "${_sbx_pristine:-0}" = "1" ] && [ ! -s "$home/.claude.json" ] && [ -s /root/.claude.json ] && [ -f /root/.claude/sbx-mcp.json ]; then
  install -d -o "$person" -g "$person" -m 700 "$home/.claude"
  install -o "$person" -g "$person" -m 600 /root/.claude.json "$home/.claude.json"
  install -o "$person" -g "$person" -m 600 /root/.claude/sbx-mcp.json "$home/.claude/sbx-mcp.json"
else
  dirs_raw=$({ ls -d /work/*/ 2>/dev/null || true; printf '%s\n' ${SBX_REPO_DIRS:-}; } | sed 's:/$::' | awk 'NF && !seen[$0]++')
  { cat "$home/.claude.json" 2>/dev/null || echo '{}'; } | jq --arg dirs_raw "$dirs_raw" '
    ($dirs_raw | split("\n") | map(select(length > 0))) as $dirs
    | .hasCompletedOnboarding = true
    | .projects = ((.projects // {}) + ([$dirs[] | {(.): {hasTrustDialogAccepted: true, hasCompletedProjectOnboarding: true}}] | add // {}))' \
    > "$home/.claude.json.tmp" && install -o "$person" -g "$person" -m 600 "$home/.claude.json.tmp" "$home/.claude.json"
  rm -f "$home/.claude.json.tmp"
  /run/sbx/claude/mcp.sh "$home" "$person"
fi
