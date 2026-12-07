# The panes of the sandbox's Rex session, each under its label (`pane:dev`), so the sleep rule
# can leave one out by name. A pane is in use when it is typed into or prints something, which
# its terminal device records.
#
# The editor's pane is in use only when it is typed into. An editor redraws by itself (a clock in
# the status line does every minute), and a sandbox whose editor was merely open would never be
# idle.
[ -S /run/rex/server.sock ] || exit 0
export REX_SERVER=unix:///run/rex/server.sock
rex block ls -s "$SBX_NAME" --json 2>/dev/null | jq -r '.blocks[]? | "\(.block_id) \(.label // "" | gsub("[^A-Za-z0-9._-]"; "-"))"' | while read -r id label; do
  pid=$(rex block call process -b "$id" 2>/dev/null | jq -r '.child.pid // empty')
  tty=$(readlink "/proc/${pid:-none}/fd/0" 2>/dev/null) || continue
  case $tty in /dev/pts/*) ;; *) continue ;; esac
  read -r typed printed < <(stat -c '%X %Y' "$tty" 2>/dev/null) || continue
  if [ -n "$label" ] && [ "$label" = "${SBX_EDITOR_LABEL:-}" ]; then printed=$typed; fi
  echo "pane:${label:-${tty##*/}} $(( typed > printed ? typed : printed )) $tty"
done
