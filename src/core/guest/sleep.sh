#!/usr/bin/env bash
# Put this sandbox to sleep from the inside: stop everything cleanly, then end the instance's
# main process. The provider snapshots the filesystem as the instance exits, and the broker takes
# that snapshot over the next time it looks (`sbx up`, `sbx reap`). No other machine has to be on.
#
#   /run/sbx/sleep.sh [REASON]
#
# On a provider that doesn't snapshot an instance when it exits this refuses: exiting would lose
# everything since the last snapshot.
set -uo pipefail
[ -f /var/lib/sbx/sbx.env ] && { set -a; . /var/lib/sbx/sbx.env; set +a; }
if [ "${SBX_EXIT_SNAPSHOT:-0}" != 1 ]; then
  echo "this sandbox's instance is not snapshotted when it exits; sleep it from the broker host: sbx sleep ${SBX_NAME:-NAME}" >&2
  exit 1
fi
# Stopping ends whatever this was started from (a terminal, the T3 server): carry on detached.
if [ "${SBX_SLEEP_DETACHED:-0}" != 1 ]; then
  SBX_SLEEP_DETACHED=1 setsid nohup "$0" "$@" >/dev/null 2>&1 &
  echo "going to sleep${1:+ ($1)}"
  exit 0
fi
mkdir /run/sbx/sleeping 2>/dev/null || exit 0   # already on its way
echo "$(date -u +%FT%TZ) going to sleep${1:+: $1}" >> /var/log/sbx-sleep.log
/run/sbx/stop.sh >/dev/null 2>&1
sync
echo "$(date -u +%FT%TZ) stopped; exiting" >> /var/log/sbx-sleep.log
sync
kill -TERM "$(cat /run/sbx/pid)"
