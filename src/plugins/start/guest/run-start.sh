#!/usr/bin/env bash
# The profile's start command ([start] command): run once on every boot, after the setup scripts,
# in the main repo's directory. It is what a sandbox that wakes on a schedule is woken for.
#
#   /var/lib/sbx/start/status     one line of JSON: the run, whether it is running or done, how it ended
#   /var/lib/sbx/start/out/       what the command leaves to be kept ($SBX_OUT); emptied before each run
#   /var/log/sbx-start.log        this run's output; the run before it is sbx-start.log.1
#   /run/sbx/start/collected      the run whose result was stored outside the sandbox (plugins/start)
#
# After a wake nobody asked for by hand (a schedule's), the sandbox goes to sleep once the command
# has ended and its result was collected, unless something else in it is in use by then.
set -uo pipefail
[ -f /var/lib/sbx/sbx.env ] && { set -a; . /var/lib/sbx/sbx.env; set +a; }
dir=/var/lib/sbx/start
out=$dir/out
log=/var/log/sbx-start.log
mkdir -p "$dir" /run/sbx/start
[ -f "$log" ] && mv -f "$log" "$log.1"
rm -rf "$out"
mkdir -p "$out"
rm -f /run/sbx/start/collected
run="$(date -u +%Y%m%dT%H%M%SZ)-$(od -An -N3 -tx1 /dev/urandom | tr -d ' \n')"
started=$(date +%s)
unattended=false
[ "${SBX_START_UNATTENDED:-0}" = 1 ] && unattended=true
status() {  # STATE [EXIT ENDED TIMED_OUT]
  local ended=""
  [ $# -gt 1 ] && ended=",\"exit\":$2,\"endedAt\":$3,\"timedOut\":$4"
  printf '{"run":"%s","state":"%s","startedAt":%s,"unattended":%s%s}\n' "$run" "$1" "$started" "$unattended" "$ended" > "$dir/status.tmp"
  mv -f "$dir/status.tmp" "$dir/status"
}
status running
echo $$ > /run/sbx/start/pid

cd "${SBX_WORKDIR:-/root}" 2>/dev/null || cd /root
export SBX_OUT=$out SBX_RUN=$run
limit=${SBX_START_TIMEOUT_SECONDS:-0}
# In a session of its own, so that the command and everything it started can be ended together.
setsid bash -lc "$SBX_START_COMMAND" >"$log" 2>&1 </dev/null &
child=$!
pid_alive() {
  local p="${1:-}" st rest
  [ -n "$p" ] && kill -0 "$p" 2>/dev/null || return 1
  if [ -r "/proc/${p}/stat" ]; then
    IFS= read -r st < "/proc/${p}/stat" 2>/dev/null || return 1
    rest="${st##*) }"
    case "${rest%% *}" in ""|Z|X) return 1 ;; esac
  fi
  return 0
}
timed=false
if [ "$limit" -gt 0 ]; then
  while pid_alive "$child"; do
    if [ $(( $(date +%s) - started )) -ge "$limit" ]; then
      timed=true
      echo "[sbx] the start command ran for more than $(( limit / 60 )) minutes: ending it" >> "$log"
      kill -TERM -- "-$child" 2>/dev/null
      for _ in $(seq 200); do pid_alive "$child" || break; sleep 0.1; done
      kill -KILL -- "-$child" 2>/dev/null
      break
    fi
    sleep 0.2
  done
fi
wait "$child"
rc=$?
[ "$timed" = true ] && rc=124
ended=$(date +%s)
echo "[sbx] $(date -u +%FT%TZ) the start command ended: exit $rc after $(( ended - started ))s" >> "$log"
status "done" "$rc" "$ended" "$timed"
rm -f /run/sbx/start/pid

# A wake someone asked for by hand is theirs: it sleeps by the usual rule, when nothing is in use.
[ "$unattended" = true ] || exit 0

# Wait for the result to be stored outside, by whatever acts on the schedules (`sbx wake --due`).
for _ in $(seq $(( ${SBX_START_COLLECT_SECONDS:-180} * 5 ))); do
  [ "$(cat /run/sbx/start/collected 2>/dev/null)" = "$run" ] && break
  [ -e /run/sbx/stopping ] && exit 0
  sleep 0.2
done
[ -e /run/sbx/stopping ] && exit 0

# Stay up when something else is in use: a thread that runs, someone who came in since.
others=$(
  /run/sbx/activity.sh 2>/dev/null | awk -v ended="$ended" -v ignore="${SBX_SLEEP_IGNORE:-}" '
    function ignored(source,   i, p) {
      for (i = 1; i <= count; i++) {
        p = patterns[i]
        if (p == source) return 1
        if (substr(p, length(p)) == "*" && index(source, substr(p, 1, length(p) - 1)) == 1) return 1
      }
      return 0
    }
    BEGIN { count = split(ignore, patterns, " ") }
    $1 == "start" || ignored($1) { next }
    $2 == "busy" || ($2 ~ /^[0-9]+$/ && $2 + 0 > ended + 5) { printf "%s ", $1 }'
)
if [ -n "$others" ]; then
  echo "$(date -u +%FT%TZ) the start command ended (exit $rc); staying awake: in use: $others" >> /var/log/sbx-sleep.log
  exit 0
fi
exec /run/sbx/sleep.sh "the start command ended (exit $rc)" >/dev/null
