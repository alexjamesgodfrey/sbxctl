#!/usr/bin/env bash
# Flush final telemetry state before the sandbox snapshots and sleeps.
if [ -f /run/sbx/telemetry/daemon.pid ]; then
  pid=$(cat /run/sbx/telemetry/daemon.pid 2>/dev/null || true)
  if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
    kill -TERM "$pid" 2>/dev/null || true
    for _ in $(seq 1 50); do
      kill -0 "$pid" 2>/dev/null || break
      sleep 0.1
    done
    kill -0 "$pid" 2>/dev/null && kill -KILL "$pid" 2>/dev/null || true
  fi
fi
