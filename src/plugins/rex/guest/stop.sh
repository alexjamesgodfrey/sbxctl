# Rex saves its sessions on SIGTERM, so they are restored on the next wake. (`rex server stop`
# can't find a server that uses --state-dir.)
pkill -TERM -f 'rex server run' 2>/dev/null || true
[ "${SBX_STOP_ROLLBACK:-0}" = "1" ] && exit 0
alive_rex() {
  local p line rest
  for p in $(pgrep -x rex 2>/dev/null); do
    IFS= read -r line < "/proc/$p/stat" 2>/dev/null || continue
    rest="${line##*) }"
    case "${rest%% *}" in ""|Z|X) ;; *) return 0 ;; esac
  done
  return 1
}
for _ in $(seq 1 200); do alive_rex || break; sleep 0.05; done
alive_rex && pkill -KILL -f 'rex server run' 2>/dev/null || true
