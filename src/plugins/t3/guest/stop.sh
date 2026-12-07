# Stop every running T3 server (shared root or per-person) cleanly before snapshot so SQLite
# checkpoints cleanly, then remove stale boot PID/runtime markers.
pids=$(pgrep -f '[t]3 serve' 2>/dev/null || true)
if [ -n "$pids" ]; then
  kill -TERM $pids 2>/dev/null || true
  for _ in $(seq 1 100); do
    pgrep -f '[t]3 serve' >/dev/null || break
    sleep 0.2
  done
  rem=$(pgrep -f '[t]3 serve' 2>/dev/null || true)
  [ -n "$rem" ] && kill -KILL $rem 2>/dev/null || true
fi
for pid_file in /home/*/.t3/ssh-launch/sbx-boot.pid; do
  [ -f "$pid_file" ] || continue
  launch_dir=$(dirname "$pid_file")
  rm -f "$pid_file" "$launch_dir/sbx-boot.token-consumed"
done
for runtime_file in /home/*/.t3/userdata/server-runtime.json; do
  [ -f "$runtime_file" ] || continue
  runtime_pid=$(python3 -c 'import json,sys
try:
 print(json.load(open(sys.argv[1])).get("pid",""))
except Exception:
 pass' "$runtime_file" 2>/dev/null || true)
  if [ -z "$runtime_pid" ] || ! kill -0 "$runtime_pid" 2>/dev/null; then
    rm -f "$runtime_file"
  fi
done
tailscale serve --https=443 off >/dev/null 2>&1 || true
