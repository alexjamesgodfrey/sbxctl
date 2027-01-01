#!/usr/bin/env bash
# The sleep plugin's rule, applied to what /run/sbx/activity.sh reports. Prints one line,
# `<state> <seconds> <source>`:
#
#   busy 0 <source>            <source> is in use right now
#   idle <seconds> <source>    unused for <seconds>, not long enough yet; <source> was used last
#   sleep <seconds> <source>   unused for long enough: time to sleep
#   lifetime <seconds> -       awake for <seconds>, close to the provider's limit: time to sleep
#
# With --sources (for `sbx activity`): first what /run/sbx/activity.sh reported, then the line
# above as `verdict: <state> <seconds> <source> <idle seconds it sleeps after>`.
#
# Settings (from the plugin's options): SBX_SLEEP_IDLE_SECONDS, SBX_SLEEP_IGNORE (sources that
# don't count; a trailing * matches any ending), SBX_SLEEP_LIFETIME_SECONDS (0: no limit).
set -uo pipefail
[ -f /var/lib/sbx/sbx.env ] && { set -a; . /var/lib/sbx/sbx.env; set +a; }
mkdir -p /run/sbx/sleep
# Sample activity before `now` so any timestamp emitted during probing cannot outrun `now`.
sources=$(/run/sbx/activity.sh)
now=$(date +%s)
booted=$(cat /run/sbx/booted 2>/dev/null || echo "$now")

# Something that was busy counts as used until the moment it stopped being busy.
verdict=$(
  { printf '%s\n' "$sources"; cat /run/sbx/sleep/was-busy 2>/dev/null; } | awk \
    -v now="$now" -v booted="$booted" -v idle="${SBX_SLEEP_IDLE_SECONDS:-1800}" \
    -v life="${SBX_SLEEP_LIFETIME_SECONDS:-0}" -v ignore="${SBX_SLEEP_IGNORE:-}" '
    function ignored(source,   i, p) {
      for (i = 1; i <= count; i++) {
        p = patterns[i]
        if (p == source) return 1
        if (substr(p, length(p)) == "*" && index(source, substr(p, 1, length(p) - 1)) == 1) return 1
      }
      return 0
    }
    BEGIN { count = split(ignore, patterns, " "); last = booted + 0; from = "woke" }
    ignored($1) { next }
    $2 == "busy" { if (busy == "") busy = $1; next }
    $2 ~ /^[0-9]+$/ && $2 + 0 > last && $2 + 0 <= now + 60 { last = $2 + 0; from = $1 }
    END {
      if (life + 0 > 0 && now - booted >= life + 0) print "lifetime", now - booted, "-"
      else if (busy != "") print "busy", 0, busy
      else if (idle + 0 <= 0) print "idle", now - last, from
      else print (now - last >= idle + 0 ? "sleep" : "idle"), now - last, from
    }'
)
case $verdict in busy\ *) echo "${verdict##* } $now" > /run/sbx/sleep/was-busy ;; esac
if [ "${1:-}" = --sources ]; then printf '%s\nverdict: %s %s\n' "$sources" "$verdict" "${SBX_SLEEP_IDLE_SECONDS:-1800}"; else echo "$verdict"; fi
