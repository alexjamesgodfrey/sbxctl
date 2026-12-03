#!/usr/bin/env bash
# The sleep plugin's watchdog. Every SBX_SLEEP_CHECK_SECONDS it asks verdict.sh whether the
# workspace should sleep and, when the sandbox may sleep by itself (SBX_SLEEP_SELF=1), does it
# with /run/sbx/sleep.sh. Otherwise the broker's `sbx reap` asks the same question and acts.
#
# /var/log/sbx-sleep.log gets a line each time the answer changes, not one per check.
set -uo pipefail
exec >>/var/log/sbx-sleep.log 2>&1
[ -f /var/lib/sbx/sbx.env ] && { set -a; . /var/lib/sbx/sbx.env; set +a; }
say() { echo "$(date -u +%FT%TZ) $*"; }
minutes() { echo "$(( $1 / 60 ))m"; }

say "watching: sleeps after $(minutes "$SBX_SLEEP_IDLE_SECONDS") without use${SBX_SLEEP_IGNORE:+, not counting $SBX_SLEEP_IGNORE}$([ "${SBX_SLEEP_SELF:-0}" = 1 ] || echo "; the broker's \`sbx reap\` does the sleeping")"
previous=""
while [ ! -e /run/sbx/stopping ]; do
  sleep "${SBX_SLEEP_CHECK_SECONDS:-60}"
  [ -e /run/sbx/stopping ] && break
  date +%s > /run/sbx/sleep/heartbeat   # the broker leaves the sleeping to a watchdog that is alive
  read -r state seconds source < <(/run/sbx/sleep/verdict.sh) || continue
  case $state in
    busy) summary="in use: $source"; reason="" ;;
    idle) summary="unused since: $source"; reason="" ;;
    sleep) summary="idle"; reason="idle $(minutes "$seconds") (last use: $source)" ;;
    lifetime) summary="lifetime"; reason="lifetime limit (awake $(minutes "$seconds"))" ;;
    *) continue ;;
  esac
  [ "$summary" = "$previous" ] || say "${reason:-$summary}"
  previous=$summary
  if [ -n "$reason" ] && [ "${SBX_SLEEP_SELF:-0}" = 1 ]; then
    exec /run/sbx/sleep.sh "$reason" >/dev/null
  fi
done
