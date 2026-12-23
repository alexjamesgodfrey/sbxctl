# The start command: in use while it runs; after that, last used when it ended.
status=/var/lib/sbx/start/status
[ -f "$status" ] || exit 0
pid=$(cat /run/sbx/start/pid 2>/dev/null)
if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
  if [ -r "/proc/${pid}/stat" ]; then
    IFS= read -r _st < "/proc/${pid}/stat" 2>/dev/null || _st=""
    _rest="${_st##*) }"
    case "${_rest%% *}" in ""|Z|X) ;; *) echo busy; exit 0 ;; esac
  else
    echo busy
    exit 0
  fi
fi
sed -n 's/.*"endedAt":\([0-9][0-9]*\).*/\1/p' "$status"
