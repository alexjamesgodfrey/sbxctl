#!/usr/bin/env bash
# Before the sleep snapshot: the plugins' stop steps, in order, so everything shuts down cleanly.
# Each step is timed in /var/log/sbx-stop.log.
touch /run/sbx/stopping
for step in /run/sbx/stop.d/*.sh; do
  [ -f "$step" ] || continue
  name=$(basename "$step" .sh)
  echo "$(date -u +%FT%TZ) ${name#*-}" >> /var/log/sbx-stop.log
  bash "$step"
done
sync
echo "$(date -u +%FT%TZ) stopped" >> /var/log/sbx-stop.log
echo stopped
