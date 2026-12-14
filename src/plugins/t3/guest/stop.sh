# Capture pre-sleep thread status while statev2.sqlite is up, unless beforeSleep already saved it.
if [ ! -e /run/sbx/t3-sleep-status-saved ] && [ -x /usr/local/bin/sbx ] && [ -f /run/sbx/t3/sleep-status.py ]; then
  if command -v timeout >/dev/null 2>&1; then
    timeout 6 /usr/local/bin/sbx t3 report-sleep-status >/dev/null 2>&1 || true
  else
    /usr/local/bin/sbx t3 report-sleep-status >/dev/null 2>&1 || true
  fi
fi
# The T3 server stops first, so no thread is mid-write when the snapshot is taken.
pkill -TERM -f 't3 serve' 2>/dev/null
for _ in $(seq 1 100); do pgrep -f 't3 serve' >/dev/null || break; sleep 0.2; done
pkill -KILL -f 't3 serve' 2>/dev/null
tailscale serve --https=443 off >/dev/null 2>&1 || true
