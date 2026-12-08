#!/usr/bin/env bash
# Start the in-sandbox telemetry daemon detached from the boot runner.
[ -f /var/lib/sbx/sbx.env ] && { set -a; . /var/lib/sbx/sbx.env; set +a; }
[ -f /run/sbx/telemetry/daemon.py ] || exit 0
if [ -f /run/sbx/telemetry/daemon.pid ]; then
  old_pid=$(cat /run/sbx/telemetry/daemon.pid 2>/dev/null || true)
  [ -n "$old_pid" ] && kill -0 "$old_pid" 2>/dev/null && exit 0
fi
setsid nohup python3 /run/sbx/telemetry/daemon.py >/dev/null 2>&1 &
