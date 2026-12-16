# Rex helpers for first-boot welcome scripts (contributed by the rex plugin).
export REX_SERVER="${REX_SERVER:-unix:///run/rex/server.sock}"

sbx_rex_ready() {
  local sock="${REX_SERVER#unix://}"
  [ "$sock" != "$REX_SERVER" ] || return 1
  if [ ! -S "$sock" ] && [ "${SBX_REX:-0}" = 1 ]; then
    for _ in $(seq 1 200); do [ -S "$sock" ] && break; sleep 0.02; done
  fi
  [ -S "$sock" ]
}

sbx_rex_session_exists() {
  local session="${1:-$SBX_NAME}"
  rex session ls 2>/dev/null | awk 'NR>1{print $1}' | grep -qx "$session"
}

sbx_rex_reset() {
  local session="${1:-$SBX_NAME}"
  sbx_rex_ready || return 0
  if sbx_rex_session_exists "$session"; then
    rex session kill "$session" >/dev/null 2>&1 || true
    sbx_log "killed existing rex session $session"
  fi
}

# Create the sandbox's Rex session with one initial block and print its block ID.
# Usage: sbx_pane_new LABEL [CMD] [CWD] [WINDOW]
sbx_pane_new() {
  local label="$1" cmd="${2:-}" cwd="${3:-$SBX_WORKDIR}" window="${4:-main}"
  local out anchor
  if [ -n "$cmd" ]; then
    out=$(rex new "$SBX_NAME" --window "$window" --cwd "$cwd" --keep-open --json -- bash -lc "$cmd") || out=""
  else
    out=$(rex new "$SBX_NAME" --window "$window" --cwd "$cwd" --json) || out=""
  fi
  anchor=$(jq -r '.initial_windows[0].block_ids[0] // empty' <<<"$out" 2>/dev/null)
  if [ -z "$anchor" ]; then
    sbx_log "rex new failed: $out"
    return 1
  fi
  rex block rename "$anchor" "$label" >/dev/null 2>&1 || true
  printf '%s\n' "$anchor"
}

# Split an existing block in the sandbox's Rex session and print the new block ID.
# Usage: sbx_pane_split ANCHOR DIRECTION LABEL [CMD] [CWD] [RATIO]
sbx_pane_split() {
  local anchor="$1" dir="$2" label="$3" cmd="${4:-}" cwd="${5:-$SBX_WORKDIR}" ratio="${6:-}"
  local args=(-s "$SBX_NAME" -b "$anchor" --split "$dir" --cwd "$cwd" --label "$label" --focus=false --json)
  [ -n "$ratio" ] && args+=(--ratio "$ratio")
  local out bid
  if [ -n "$cmd" ]; then
    out=$(rex split "${args[@]}" --keep-open -- bash -lc "$cmd") || out=""
  else
    out=$(rex split "${args[@]}") || out=""
  fi
  bid=$(jq -r '.block_ids[0] // empty' <<<"$out" 2>/dev/null)
  if [ -z "$bid" ]; then
    sbx_log "rex split ($label) failed: $out"
    return 1
  fi
  printf '%s\n' "$bid"
}

# Create a new window in the sandbox's Rex session (or create the session if needed) and print its block ID.
# Usage: sbx_window_new WINDOW LABEL [CMD] [CWD]
sbx_window_new() {
  local window="$1" label="$2" cmd="${3:-}" cwd="${4:-$SBX_WORKDIR}"
  if ! sbx_rex_session_exists "$SBX_NAME"; then
    sbx_pane_new "$label" "$cmd" "$cwd" "$window"
    return $?
  fi
  local out bid
  if [ -n "$cmd" ]; then
    out=$(rex window new -s "$SBX_NAME" "$window" --cwd "$cwd" --keep-open --focus=false --json -- bash -lc "$cmd") || out=""
  else
    out=$(rex window new -s "$SBX_NAME" "$window" --cwd "$cwd" --focus=false --json) || out=""
  fi
  bid=$(jq -r '.block_ids[0] // empty' <<<"$out" 2>/dev/null)
  if [ -z "$bid" ]; then
    sbx_log "rex window new ($window) failed: $out"
    return 1
  fi
  rex block rename "$bid" "$label" >/dev/null 2>&1 || true
  printf '%s\n' "$bid"
}

# Record which pane labels belong to agents so boot.sh can close panes whose agent was later disabled.
# Usage: sbx_track_agents LABEL...
sbx_track_agents() {
  mkdir -p /var/lib/sbx
  printf '%s\n' "$@" > /var/lib/sbx/rex-agent-panes
}
