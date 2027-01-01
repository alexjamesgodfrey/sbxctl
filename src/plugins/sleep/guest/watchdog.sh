#!/usr/bin/env bash
# The sleep plugin's watchdog. Every SBX_SLEEP_CHECK_SECONDS it asks verdict.sh whether the
# sandbox should sleep and, when it should, puts it to sleep with /run/sbx/sleep.sh.
#
# /var/log/sbx-sleep.log gets a line each time the answer changes, not one per check.
set -uo pipefail
exec >>/var/log/sbx-sleep.log 2>&1
[ -f /var/lib/sbx/sbx.env ] && { set -a; . /var/lib/sbx/sbx.env; set +a; }
say() { echo "$(date -u +%FT%TZ) $*"; }
minutes() { echo "$(( $1 / 60 ))m"; }

say "watching: sleeps after $(minutes "$SBX_SLEEP_IDLE_SECONDS") without use${SBX_SLEEP_IGNORE:+, not counting $SBX_SLEEP_IGNORE}"
previous=""
while [ ! -e /run/sbx/stopping ] && [ -x /run/sbx/sleep/verdict.sh ]; do
  sleep "${SBX_SLEEP_CHECK_SECONDS:-60}"
  if [ -e /run/sbx/stopping ] || [ ! -x /run/sbx/sleep/verdict.sh ]; then break; fi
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
  if [ -n "$reason" ]; then
    if [ "${SBX_EPHEMERAL:-0}" = "1" ]; then
      say "ephemeral sandbox: exiting without snapshot ($reason)"
      touch /run/sbx/stopping /run/sbx/sbx-skip-exit
      kill -TERM "$(cat /run/sbx/pid 2>/dev/null || echo 1)" 2>/dev/null || exit 0
      exit 0
    fi
    exec /run/sbx/sleep.sh "$reason" >/dev/null
  fi
done
