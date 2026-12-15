#!/usr/bin/env bash
# Agents-only layout: enabled agents side-by-side or in a 2-column grid, no editor.
#
#   ┌ agent 1 ┬ agent 2 ┐
#   ├ agent 3 ┼ agent 4 ┤
#   └─────────┴─────────┘
sbx_rex_ready || { sbx_log "no rex server"; exit 0; }
sbx_rex_session_exists && { sbx_log "rex session $SBX_NAME exists"; exit 0; }

mapfile -t agents < <(sbx_agents)
if [ ${#agents[@]} -eq 0 ]; then
  sbx_pane_new "shell" >/dev/null || exit 1
  sbx_log "agents-only layout ready (no agents; shell only)"
  exit 0
fi

left=$(sbx_pane_new "${agents[0]}" "$(sbx_agent_cmd "${agents[0]}")")
[ -n "$left" ] || exit 1
right=""
if [ ${#agents[@]} -ge 2 ]; then
  right=$(sbx_pane_split "$left" right "${agents[1]}" "$(sbx_agent_cmd "${agents[1]}")")
fi
for ((i = 2; i < ${#agents[@]}; i++)); do
  id="${agents[$i]}"
  if (( i % 2 == 0 )); then
    left=$(sbx_pane_split "$left" below "$id" "$(sbx_agent_cmd "$id")")
  else
    right=$(sbx_pane_split "${right:-$left}" below "$id" "$(sbx_agent_cmd "$id")")
  fi
done

sbx_track_agents "${agents[@]}"
sbx_log "agents-only layout ready (${agents[*]})"
