# Core helpers available to every first-boot welcome script (/run/sbx/welcome.sh).
# Plugins add their own helpers in /run/sbx/welcome.d/*.sh (sourced below).
#
# Environment already loaded from /var/lib/sbx/sbx.env:
#   SBX_NAME, SBX_WORKDIR, SBX_REPO, SBX_BRANCH, SBX_REPO_DIRS, SBX_AGENTS,
#   SBX_WELCOME_PROMPT, SBX_EDITOR_LABEL, SBX_EDITOR_COMMAND, SBX_OWNER
#
# Files available:
#   /run/sbx/agents.json   [{id, name, command, model?, signIn?}, ...]
#   /run/sbx/tags.json     {key: value, ...}

sbx_log() {
  echo "[welcome] $*" >&2
}

# Print each enabled agent ID (one per line).
sbx_agents() {
  jq -r '.[].id' /run/sbx/agents.json 2>/dev/null || true
}

# Print one field of an agent entry from /run/sbx/agents.json (e.g. command, name, model).
sbx_agent_field() {
  local id="$1" field="$2"
  jq -r --arg id "$id" --arg f "$field" '.[] | select(.id == $id) | .[$f] // empty' /run/sbx/agents.json 2>/dev/null
}

# Print the interactive command for an agent, with the welcome prompt appended.
# Pass an explicit second argument to override the prompt, or "" to omit it.
sbx_agent_cmd() {
  local id="$1"
  local base prompt
  base=$(sbx_agent_field "$id" command)
  [ -n "$base" ] || return 1
  if [ $# -ge 2 ]; then
    prompt="$2"
  else
    prompt="${SBX_WELCOME_PROMPT:-hello world}"
  fi
  if [ -n "$prompt" ]; then
    printf '%s %q\n' "$base" "$prompt"
  else
    printf '%s\n' "$base"
  fi
}

# True when an editor plugin registered SBX_EDITOR_COMMAND.
sbx_has_editor() {
  [ -n "${SBX_EDITOR_COMMAND:-}" ]
}

# Fallback when the rex plugin is not enabled (overridden by /run/sbx/welcome.d/10-rex.sh).
sbx_rex_ready() {
  return 1
}

# Source plugin-contributed welcome helpers (Rex, T3, or external plugins).
for _sbx_wlib in /run/sbx/welcome.d/*.sh; do
  [ -r "$_sbx_wlib" ] && . "$_sbx_wlib"
done
unset _sbx_wlib
