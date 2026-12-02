#!/usr/bin/env bash
# First boot only: the workspace's Rex session, so a new workspace opens ready to use.
#
#   ┌ agent 1 ┬              ┐   Left: the enabled agents, stacked, each started with the
#   ├ agent 2 ┤   editor     │   welcome prompt. Right: the editor in the repo, full height.
#   └─────────┴──────────────┘   (Repo panes are added under the editor by post-panes.)
#
# The agents come from /run/sbx/agents.json ([{id, command}, ...]; the id labels the pane) and the editor from
# SBX_EDITOR_COMMAND, so this script knows no agent or editor by name. Failures are logged,
# never fatal.
set -uo pipefail
exec >>/var/log/sbx-welcome.log 2>&1
[ -f /var/lib/sbx/sbx.env ] && { set -a; . /var/lib/sbx/sbx.env; set +a; }
[ "${SBX_WELCOME:-0}" = 1 ] || exit 0
[ -e /var/lib/sbx/welcomed ] || [ -e /var/lib/sbx/welcomed-rex ] && exit 0
echo "[welcome] $(date -u +%FT%TZ) rex layout"
[ -S /run/rex/server.sock ] || { echo "[welcome] no rex server"; exit 0; }
export REX_SERVER=unix:///run/rex/server.sock
SESSION="$SBX_NAME"; WD="$SBX_WORKDIR"; PROMPT="${SBX_WELCOME_PROMPT:-hello world}"
EDITOR_CMD="${SBX_EDITOR_COMMAND:-}"; EDITOR_LABEL="${SBX_EDITOR_LABEL:-editor}"

mapfile -t labels < <(jq -r '.[].id' /run/sbx/agents.json 2>/dev/null)
agent_cmd() { echo "$(jq -r --arg l "$1" '.[] | select(.id == $l) | .command' /run/sbx/agents.json) $(printf %q "$PROMPT")"; }

if rex session ls 2>/dev/null | awk 'NR>1{print $1}' | grep -qx "$SESSION"; then
  echo "[welcome] rex session $SESSION exists"
elif [ ${#labels[@]} -eq 0 ] && [ -z "$EDITOR_CMD" ]; then
  echo "[welcome] no agents and no editor: nothing to lay out"
else
  if [ ${#labels[@]} -gt 0 ]; then
    first=${labels[0]}; first_cmd=$(agent_cmd "$first")
  else
    first=$EDITOR_LABEL; first_cmd=$EDITOR_CMD
  fi
  out=$(rex new "$SESSION" --window main --cwd "$WD" --keep-open --json -- bash -lc "$first_cmd") || out=""
  anchor=$(jq -r '.initial_windows[0].block_ids[0] // empty' <<<"$out")
  if [ -n "$anchor" ]; then
    rex block rename "$anchor" "$first" >/dev/null 2>&1 || true
    if [ ${#labels[@]} -gt 0 ] && [ -n "$EDITOR_CMD" ]; then
      rex split -s "$SESSION" -b "$anchor" --split right --cwd "$WD" --label "$EDITOR_LABEL" --keep-open --focus=false -- bash -lc "$EDITOR_CMD" >/dev/null
    fi
    for label in "${labels[@]:1}"; do
      rex split -s "$SESSION" -b "$anchor" --split below --cwd "$WD" --label "$label" --keep-open --focus=false -- \
        bash -lc "$(agent_cmd "$label")" >/dev/null
    done
    printf '%s\n' "${labels[@]}" > /var/lib/sbx/rex-agent-panes
    echo "[welcome] rex layout ready (${labels[*]:-no agents}${EDITOR_CMD:+ + $EDITOR_LABEL})"
  else
    echo "[welcome] rex new failed: $out"
  fi
fi
touch /var/lib/sbx/welcomed-rex
