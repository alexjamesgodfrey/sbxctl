# Every tailscaled (the main tailnet and any extra one) logs out cleanly before the snapshot.
pkill -TERM tailscaled 2>/dev/null
for _ in $(seq 1 50); do pgrep tailscaled >/dev/null || break; sleep 0.2; done
