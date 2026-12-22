#!/usr/bin/env bash
# The repo panes from the config ([repo.<name>] panes = [{label, command}]), listed in
# /run/sbx/panes.json.
#
#   panes.sh         every boot, after the setup scripts and the first-boot welcome: each pane is
#                    a shell in the sandbox's Rex session with its command typed in, so you can
#                    stop it and run it again by hand. Rex restores panes as plain shells after a
#                    wake, which is why this runs on every boot. A busy pane is left alone.
#   panes.sh stop    before sleep: Ctrl-C whatever the panes are running and wait for it to exit.
set -uo pipefail
MODE=${1:-start}
exec >>/var/log/sbx-panes.log 2>&1
echo "[panes] $(date -u +%FT%TZ) $MODE"
[ -f /var/lib/sbx/sbx.env ] && { set -a; . /var/lib/sbx/sbx.env; set +a; }
if [ "$MODE" = start ] && [ "${SBX_REX:-0}" = 1 ] && [ -s /run/sbx/panes.json ] && [ ! -S /run/rex/server.sock ]; then
  for _ in $(seq 1 200); do [ -S /run/rex/server.sock ] && break; sleep 0.02; done
fi
[ "${SBX_REX:-0}" = 1 ] && [ -S /run/rex/server.sock ] && [ -s /run/sbx/panes.json ] || { echo "[panes] nothing to do"; exit 0; }
export REX_SERVER=unix:///run/rex/server.sock
SESSION="$SBX_NAME"

block_of() { rex block ls -s "$SESSION" 2>/dev/null | awk -v l="$1" 'NR>1 && $4==l {print $2; exit}'; }
last_block() { rex block ls -s "$SESSION" 2>/dev/null | awk 'NR>1 {id=$2} END {print id}'; }
has_session() { rex session ls 2>/dev/null | awk 'NR>1 {print $1}' | grep -qx "$SESSION"; }
busy() {  # the pane's shell has something running under it
  local pid p line rest
  pid=$(rex block call process -b "$1" 2>/dev/null | jq -r '.child.pid // empty')
  [ -n "$pid" ] || return 1
  for p in $(pgrep -P "$pid" 2>/dev/null); do
    if [ -r "/proc/$p/stat" ]; then
      IFS= read -r line < "/proc/$p/stat" 2>/dev/null || continue
      rest="${line##*) }"
      case "${rest%% *}" in ""|Z|X) continue ;; esac
    fi
    return 0
  done
  return 1
}

if [ "$MODE" = stop ]; then
  sent=()
  while read -r label; do
    b=$(block_of "$label")
    [ -n "$b" ] && busy "$b" && rex send -b "$b" $'\003' && sent+=("$b") && echo "[panes] $label: sent Ctrl-C"
  done < <(jq -r '.[].label' /run/sbx/panes.json)
  for _ in $(seq 1 300); do
    left=0
    for b in "${sent[@]:-}"; do [ -n "$b" ] && busy "$b" && left=1; done
    [ "$left" = 0 ] && break
    sleep 0.05
  done
  echo "[panes] stopped"
  exit 0
fi

prev=""
while read -r pane; do
  label=$(jq -r .label <<<"$pane"); cmd=$(jq -r .command <<<"$pane"); dir=$(jq -r .cwd <<<"$pane")
  [ -d "$dir" ] || { echo "[panes] $label: no $dir, skipped"; continue; }
  b=$(block_of "$label")
  if [ -z "$b" ]; then
    if ! has_session; then
      out=$(rex new "$SESSION" --window main --cwd "$dir" --json) || out=""
      b=$(jq -r '.initial_windows[0].block_ids[0] // empty' <<<"$out")
      [ -n "$b" ] && rex block rename "$b" "$label" >/dev/null 2>&1
    else
      # The first pane goes under the editor (the right-hand column), the rest beside the previous one.
      if [ -n "$prev" ]; then anchor=$prev; split=right
      else anchor=$(block_of "${SBX_EDITOR_LABEL:-nvim}"); split=below; [ -n "$anchor" ] || anchor=$(last_block); fi
      rex split -s "$SESSION" -b "$anchor" --split "$split" --cwd "$dir" --label "$label" --focus=false >/dev/null
    fi
    b=$(block_of "$label")
    [ -n "$b" ] || { echo "[panes] $label: could not create the pane"; continue; }
    echo "[panes] $label: created"
  fi
  prev=$b
  if busy "$b"; then
    echo "[panes] $label: busy, left alone"
    continue
  fi
  cwd=$(rex block call process -b "$b" 2>/dev/null | jq -r '.child.cwd // empty')
  [ "$cwd" = "$dir" ] || cmd="cd $(printf %q "$dir") && $cmd"
  rex send -b "$b" "$cmd"$'\n' && echo "[panes] $label: started: $cmd"
done < <(jq -c '.[]' /run/sbx/panes.json)
echo "[panes] done"
