#!/usr/bin/env bash
# Full terminal IDE: editor + lazygit on the left, primary agent + shell on the right.
#
#   ┌  editor  ┬  agent  ┐
#   ├──────────┼─────────┤
#   │ lazygit  │  shell  │
#   └──────────┴─────────┘
sbx_rex_ready || { sbx_log "no rex server"; exit 0; }
sbx_rex_session_exists && { sbx_log "rex session $SBX_NAME exists"; exit 0; }

first_agent=$(sbx_agents | head -n1)
if sbx_has_editor; then
  tl=$(sbx_pane_new "${SBX_EDITOR_LABEL:-editor}" "$SBX_EDITOR_COMMAND")
else
  tl=$(sbx_pane_new "shell")
fi
[ -n "$tl" ] || exit 1

if [ -n "$first_agent" ]; then
  tr=$(sbx_pane_split "$tl" right "$first_agent" "$(sbx_agent_cmd "$first_agent")" "$SBX_WORKDIR" 40)
  sbx_track_agents "$first_agent"
else
  tr=$(sbx_pane_split "$tl" right "shell" "" "$SBX_WORKDIR" 40)
fi

if command -v lg >/dev/null 2>&1; then
  sbx_pane_split "$tl" below "lazygit" "lg" "$SBX_WORKDIR" 35 >/dev/null
else
  sbx_pane_split "$tl" below "git" "git status; exec bash -l" "$SBX_WORKDIR" 35 >/dev/null
fi

if [ -n "$tr" ] && [ -n "$first_agent" ]; then
  sbx_pane_split "$tr" below "shell" "" "$SBX_WORKDIR" 35 >/dev/null
fi
sbx_log "workbench layout ready"
