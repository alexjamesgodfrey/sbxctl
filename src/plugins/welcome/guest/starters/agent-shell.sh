#!/usr/bin/env bash
# Lightweight layout: primary agent on the left, interactive shell on the right (no editor).
#
#   ┌         ┬         ┐
#   │  agent  │  shell  │
#   └─────────┴─────────┘
sbx_rex_ready || { sbx_log "no rex server"; exit 0; }
sbx_rex_session_exists && { sbx_log "rex session $SBX_NAME exists"; exit 0; }

first_agent=$(sbx_agents | head -n1)
if [ -n "$first_agent" ]; then
  left=$(sbx_pane_new "$first_agent" "$(sbx_agent_cmd "$first_agent")")
  [ -n "$left" ] || exit 1
  sbx_pane_split "$left" right "shell" >/dev/null
  sbx_track_agents "$first_agent"
  sbx_log "agent-shell layout ready ($first_agent + shell)"
else
  sbx_pane_new "shell" >/dev/null || exit 1
  sbx_log "agent-shell layout ready (no agents; shell only)"
fi
