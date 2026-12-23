# The T3 server stops first, so no thread is mid-write when the snapshot is taken.
alive_match() {
  local p line rest
  for p in $(pgrep -f "$1" 2>/dev/null); do
    [ "$p" = "$$" ] && continue
    IFS= read -r line < "/proc/$p/stat" 2>/dev/null || continue
    rest="${line##*) }"
    case "${rest%% *}" in ""|Z|X) ;; *) return 0 ;; esac
  done
  return 1
}
_t3_pidfile="${SBX_T3_PIDFILE:-/run/sbx/t3-serve.pid}"
if [ -r "$_t3_pidfile" ]; then
  IFS= read -r _t3_pid < "$_t3_pidfile" || _t3_pid=""
  [ -n "$_t3_pid" ] && kill -TERM "$_t3_pid" 2>/dev/null || true
fi
pkill -TERM -f 't3 __service-launcher' 2>/dev/null || true
pkill -TERM -f 't3 serve' 2>/dev/null || true
_max=200
[ "${SBX_STOP_ROLLBACK:-0}" = "1" ] && _max=10
for _ in $(seq 1 "$_max"); do
  alive_match 't3 __service-launcher' || alive_match 't3 serve' || break
  sleep 0.05
done
alive_match 't3 __service-launcher' && pkill -KILL -f 't3 __service-launcher' 2>/dev/null || true
alive_match 't3 serve' && pkill -KILL -f 't3 serve' 2>/dev/null || true
command -v tailscale >/dev/null 2>&1 && tailscale serve --https=443 off >/dev/null 2>&1 || true
