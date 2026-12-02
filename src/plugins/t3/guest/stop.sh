# The T3 server stops first, so no thread is mid-write when the snapshot is taken.
pkill -TERM -f 't3 serve' 2>/dev/null
for _ in $(seq 1 100); do pgrep -f 't3 serve' >/dev/null || break; sleep 0.2; done
pkill -KILL -f 't3 serve' 2>/dev/null
tailscale serve --https=443 off >/dev/null 2>&1 || true
