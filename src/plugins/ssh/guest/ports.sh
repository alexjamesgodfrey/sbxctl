# A published port is in use when something connects to the app behind it: a browser with the
# preview open, a client of the dev server. A connection that ended within the last minute still
# shows (the kernel keeps it that long), so one request between two looks is not missed, and the
# time of the last one seen is remembered for the looks after.
mkdir -p /run/sbx/ports
for entry in ${SBX_PORTS:-}; do
  IFS=: read -r name _ _ local <<<"$entry"
  if ss -Htn state connected "( sport = :$local or dport = :$local )" 2>/dev/null | grep -q .; then
    date +%s > "/run/sbx/ports/$name"
  fi
  [ -s "/run/sbx/ports/$name" ] && echo "port:$name $(cat "/run/sbx/ports/$name")"
done
true
