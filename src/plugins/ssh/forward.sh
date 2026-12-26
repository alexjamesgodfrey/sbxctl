# The forwarder of one sandbox (`sbx ssh-forward`) while its ssh runs, which is nearly always. A
# shell and not an sbx, because all it does then is wait: an sbx takes 20 MB for that, and 50 after
# a reconnect. When ssh ends it asks sbx once what to do next, and waits again.
#
#   sh forward.sh PIDFILE NEXT SBX...
#
# NEXT is the file that says how to connect (forward.ts, writeNext); SBX... is the command that
# writes it. Whoever ends this ends its process group, ssh and all.
pidfile=$1 nextfile=$2
shift 2
umask 077
holder() { { tr -dc 0-9 <"$pidfile"; } 2>/dev/null; }
log() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*"; }
leave() {
  if [ "$(holder)" = "$$" ]; then rm -f "$pidfile"; fi
  exit "$1"
}
child=
# In the background and waited for, so that a signal is acted on at once.
attend() {
  "$@" &
  child=$!
  wait "$child"
  code=$?
  child=
}
stop() {
  [ -z "$child" ] || kill "$child" 2>/dev/null
  leave 0
}
trap stop TERM INT HUP

# Another one that runs has the pid file.
superfluous() {
  held=$(holder)
  [ -n "$held" ] && [ "$held" != "$$" ] && kill -0 "$held" 2>/dev/null
}
if superfluous; then exit 0; fi
# Taken by a link, which only one of two that start at once can make; by a rename where the file is
# of one that is over (its machine was turned off, say) or links can't be made.
[ -z "$held" ] || rm -f "$pidfile"
printf '{ "pid": %s }\n' "$$" >"$pidfile.tmp-$$"
if ! ln "$pidfile.tmp-$$" "$pidfile" 2>/dev/null; then
  if superfluous; then
    rm -f "$pidfile.tmp-$$"
    exit 0
  fi
  mv -f "$pidfile.tmp-$$" "$pidfile"
fi
rm -f "$pidfile.tmp-$$"

# Read at once and taken away: what it says is for one connection.
take() {
  next=$(cat "$nextfile" 2>/dev/null)
  rm -f "$nextfile"
}

failed=0
take # `sbx up` leaves the first one
while :; do
  if superfluous; then exit 0; fi
  if [ -z "$next" ]; then
    # sbx loads during the last two seconds of the pause, so that a reconnect takes no longer for it.
    attend env SBX_FORWARD_NEXT="$nextfile" "$@"
    take
  fi
  if [ -z "$next" ]; then
    # An sbx from before this script, installed since: it is the forwarder itself.
    [ "$code" -ne 0 ] || exec "$@"
    # Something is wrong with sbx or its configuration, and it said what. Not for ever: the next
    # `sbx up` starts a forwarder again.
    failed=$((failed + 1))
    [ "$failed" -lt 20 ] || leave 1
    attend sleep 13
    continue
  fi
  failed=0 asleep=
  eval "$next"
  next=
  [ -z "$asleep" ] || leave 0
  log "forwarding $summary"
  began=$(date +%s)
  attend connection
  log "ssh ended (exit $code)"
  # What another `sbx up` left meanwhile is old by now.
  rm -f "$nextfile"
  # One that fails at once (a port taken, say) waits longer before the next try: 10 seconds, else 2.
  if [ $(($(date +%s) - began)) -lt 10 ]; then attend sleep 8; fi
done
