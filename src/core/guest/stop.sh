#!/usr/bin/env bash
# Before the sleep snapshot: the plugins' stop steps, in order, so everything shuts down cleanly.
# Each step is timed in /var/log/sbx-stop.log. One stop at a time: when the broker and the
# sandbox itself decide to sleep at the same moment, the second waits for the first and is done.
NO_SYNC=0
if [ "${SBX_STOP_NO_SYNC:-0}" = "1" ] || [ "${1:-}" = "--no-sync" ]; then
  NO_SYNC=1
  export SBX_STOP_NO_SYNC=1
fi
exec 9>/run/sbx/stop.lock
flock 9
[ -e /run/sbx/stopped ] && { echo stopped; exit 0; }
touch /run/sbx/stopping
for step in /run/sbx/stop.d/*.sh; do
  [ -f "$step" ] || continue
  name=$(basename "$step" .sh)
  echo "$(date -u +%FT%TZ) ${name#*-}" >> /var/log/sbx-stop.log
  bash "$step" 9>&-
done
[ "$NO_SYNC" = "1" ] || sync
echo "$(date -u +%FT%TZ) stopped" >> /var/log/sbx-stop.log
touch /run/sbx/stopped
echo stopped
