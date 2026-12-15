#!/usr/bin/env bash
# Default layout: enabled agents stacked on the left, full-height editor on the right.
#
#   ┌ agent 1 ┬              ┐
#   ├ agent 2 ┤    editor    │
#   └─────────┴──────────────┘
sbx_rex_ready || { sbx_log "no rex server"; exit 0; }
sbx_rex_session_exists && { sbx_log "rex session $SBX_NAME exists"; exit 0; }

mapfile -t agents < <(sbx_agents)
if [ ${#agents[@]} -eq 0 ] && ! sbx_has_editor; then
  sbx_log "no agents and no editor: nothing to lay out"
  exit 0
fi

if [ ${#agents[@]} -gt 0 ]; then
  first="${agents[0]}"
  anchor=$(sbx_pane_new "$first" "$(sbx_agent_cmd "$first")")
else
  anchor=$(sbx_pane_new "${SBX_EDITOR_LABEL:-editor}" "$SBX_EDITOR_COMMAND")
fi
[ -n "$anchor" ] || exit 1

if [ ${#agents[@]} -gt 0 ] && sbx_has_editor; then
  sbx_pane_split "$anchor" right "${SBX_EDITOR_LABEL:-editor}" "$SBX_EDITOR_COMMAND" >/dev/null
fi
for id in "${agents[@]:1}"; do
  sbx_pane_split "$anchor" below "$id" "$(sbx_agent_cmd "$id")" >/dev/null
done

[ ${#agents[@]} -gt 0 ] && sbx_track_agents "${agents[@]}"
sbx_log "default layout ready (${agents[*]:-no agents}${SBX_EDITOR_COMMAND:+ + ${SBX_EDITOR_LABEL:-editor}})"
