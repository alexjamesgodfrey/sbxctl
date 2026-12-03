#!/usr/bin/env bash
# What is in use in this workspace, one source per line:
#
#   <source> busy       in use right now
#   <source> <epoch>    last used at that second
#
# The sources are the plugins' probes, /run/sbx/activity.d/<name>.sh. A probe prints `busy` or an
# epoch second, reported under its own name, or nothing when it can't tell. A probe that knows
# several things prints whole lines instead: `<source> <busy|epoch> [<terminal device>]`.
#
# Every terminal is a source too, `tty:<N>`: when it was last typed into or printed to. A probe
# that knows a terminal by a better name gives its device as the third field, and the terminal is
# reported under that name only.
#
# This only says what is in use. What to do about it is the sleep plugin's part.
set -uo pipefail
[ -f /var/lib/sbx/sbx.env ] && { set -a; . /var/lib/sbx/sbx.env; set +a; }

probed=$(
  for probe in /run/sbx/activity.d/*.sh; do
    [ -f "$probe" ] || continue
    name=$(basename "$probe" .sh)
    timeout 20 bash "$probe" 2>/dev/null | awk -v name="$name" 'NF == 1 { print name, $1 } NF > 1 { print $1, $2, $3 }'
  done
)

named=$(awk 'NF == 3 { print $3 }' <<<"$probed")
for tty in /dev/pts/[0-9]*; do
  [ -e "$tty" ] || continue
  grep -qxF "$tty" <<<"$named" && continue
  # The kernel keeps when a terminal was last read from (typing) and last written to (output).
  # gVisor doesn't, so there a terminal looks unused since it was opened.
  read -r typed printed < <(stat -c '%X %Y' "$tty" 2>/dev/null) || continue
  echo "tty:${tty##*/} $(( typed > printed ? typed : printed ))"
done
awk '$2 == "busy" || $2 ~ /^[0-9]+$/ { print $1, $2 }' <<<"$probed"
