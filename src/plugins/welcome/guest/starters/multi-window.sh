#!/usr/bin/env bash
# Separate Rex windows: editor, agents, and shell (one pane per repo in $SBX_REPO_DIRS).
#
#   [editor]   full-screen editor (if enabled)
#   [agents]   enabled agents stacked
#   [shell]    interactive shell per repo
sbx_rex_ready || { sbx_log "no rex server"; exit 0; }
sbx_rex_session_exists && { sbx_log "rex session $SBX_NAME exists"; exit 0; }

mapfile -t agents < <(sbx_agents)
if sbx_has_editor; then
  sbx_window_new "editor" "${SBX_EDITOR_LABEL:-editor}" "$SBX_EDITOR_COMMAND" >/dev/null || exit 1
fi

if [ ${#agents[@]} -gt 0 ]; then
  first="${agents[0]}"
  anchor=$(sbx_window_new "agents" "$first" "$(sbx_agent_cmd "$first")")
  [ -n "$anchor" ] || exit 1
  for id in "${agents[@]:1}"; do
    sbx_pane_split "$anchor" below "$id" "$(sbx_agent_cmd "$id")" >/dev/null
  done
  sbx_track_agents "${agents[@]}"
fi

# Shell window: one pane per repo directory, falling back to $SBX_WORKDIR.
dirs=()
for d in ${SBX_REPO_DIRS:-}; do
  [ -d "$d" ] && dirs+=("$d")
done
[ ${#dirs[@]} -gt 0 ] || dirs=("$SBX_WORKDIR")
first_dir="${dirs[0]}"
shell_anchor=$(sbx_window_new "shell" "$(basename "$first_dir")" "" "$first_dir")
[ -n "$shell_anchor" ] || exit 1
for d in "${dirs[@]:1}"; do
  sbx_pane_split "$shell_anchor" right "$(basename "$d")" "" "$d" >/dev/null
done

sbx_log "multi-window layout ready (${SBX_EDITOR_COMMAND:+editor }${agents[*]:+agents(${agents[*]}) }shell(${#dirs[@]}))"
