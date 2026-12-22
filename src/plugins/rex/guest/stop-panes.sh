# Ctrl-C what the repo panes run (e.g. a dev server), while the network and Docker are still up.
[ "${SBX_STOP_ROLLBACK:-0}" = "1" ] && exit 0
[ -x /run/sbx/panes.sh ] && /run/sbx/panes.sh stop
true
