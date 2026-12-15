#!/usr/bin/env bash
# Minimal layout: creates the named Rex session with a single interactive shell, no agents or editor.
#
#   ┌                   ┐
#   │       shell       │
#   └───────────────────┘
sbx_rex_ready || { sbx_log "no rex server"; exit 0; }
sbx_rex_session_exists && { sbx_log "rex session $SBX_NAME exists"; exit 0; }

sbx_pane_new "shell" >/dev/null || exit 1
sbx_log "clean-shell layout ready"
