#!/usr/bin/env bash
# Editor-first layout: large editor on the left, primary agent + shell stacked on the right.
#
#   ┌                ┬ agent ┐
#   │     editor     ├───────┤
#   └────────────────┴ shell ┘
sbx_rex_ready || { sbx_log "no rex server"; exit 0; }
sbx_rex_session_exists && { sbx_log "rex session $SBX_NAME exists"; exit 0; }

first_agent=$(sbx_agents | head -n1)
if sbx_has_editor; then
  left=$(sbx_pane_new "${SBX_EDITOR_LABEL:-editor}" "$SBX_EDITOR_COMMAND")
else
  left=$(sbx_pane_new "shell")
fi
[ -n "$left" ] || exit 1

if [ -n "$first_agent" ]; then
  right=$(sbx_pane_split "$left" right "$first_agent" "$(sbx_agent_cmd "$first_agent")" "$SBX_WORKDIR" 35)
  [ -n "$right" ] && sbx_pane_split "$right" below "shell" "" "$SBX_WORKDIR" 40 >/dev/null
  sbx_track_agents "$first_agent"
else
  sbx_pane_split "$left" right "shell" "" "$SBX_WORKDIR" 35 >/dev/null
fi
sbx_log "editor-focus layout ready (${SBX_EDITOR_LABEL:-shell}${first_agent:+ + $first_agent} + shell)"
