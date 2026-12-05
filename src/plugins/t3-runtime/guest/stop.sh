# Gracefully stop any pre-started per-user t3 serve before snapshot so SQLite WAL checkpoints cleanly.
for pid_file in /home/*/.t3/ssh-launch/sbx-boot.pid; do
  [ -f "$pid_file" ] || continue
  launch_dir=$(dirname "$pid_file")
  t3_home=$(dirname "$launch_dir")
  pid=$(cat "$pid_file" 2>/dev/null || true)
  if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
    args=$(ps -ww -o args= -p "$pid" 2>/dev/null || true)
    case "$args" in
      *" serve --host 127.0.0.1 --port "[0-9]*)
        kill -TERM "$pid" 2>/dev/null || true
        for _ in $(seq 1 50); do
          kill -0 "$pid" 2>/dev/null || break
          sleep 0.1
        done
        ;;
    esac
  fi
  runtime_file="$t3_home/userdata/server-runtime.json"
  if [ -f "$runtime_file" ] && [ -n "$pid" ]; then
    runtime_pid=$(python3 -c 'import json,sys
try:
 print(json.load(open(sys.argv[1])).get("pid",""))
except Exception:
 pass' "$runtime_file" 2>/dev/null || true)
    [ "$runtime_pid" = "$pid" ] && rm -f "$runtime_file"
  fi
  rm -f "$pid_file" "$launch_dir/sbx-boot.token-consumed"
done
