# Every tailscaled (the main tailnet and any extra one) logs out cleanly before the snapshot.
pkill -TERM tailscaled 2>/dev/null || true
alive_ts() {
  local p line rest
  for p in $(pgrep -x tailscaled 2>/dev/null); do
    IFS= read -r line < "/proc/$p/stat" 2>/dev/null || continue
    rest="${line##*) }"
    case "${rest%% *}" in ""|Z|X) ;; *) return 0 ;; esac
  done
  return 1
}
_max=200
[ "${SBX_STOP_ROLLBACK:-0}" = "1" ] && _max=20
for _ in $(seq 1 "$_max"); do alive_ts || break; sleep 0.05; done
alive_ts && pkill -KILL -x tailscaled 2>/dev/null || true
