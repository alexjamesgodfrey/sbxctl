# The T3 server stops first, so no thread is mid-write when the snapshot is taken.
pkill -TERM -f 't3 __service-launcher' 2>/dev/null || true
for _ in $(seq 1 50); do pgrep -f 't3 __service-launcher' >/dev/null || break; sleep 0.2; done
pkill -TERM -f 't3 serve' 2>/dev/null || true
for _ in $(seq 1 50); do pgrep -f 't3 serve' >/dev/null || break; sleep 0.2; done
pkill -KILL -f 't3 __service-launcher' 2>/dev/null || true
pkill -KILL -f 't3 serve' 2>/dev/null || true
tailscale serve --https=443 off >/dev/null 2>&1 || true
