# A published port is in use while something is connected to the app behind it: a browser with
# the preview open, a client talking to the dev server.
for entry in ${SBX_PORTS:-}; do
  IFS=: read -r name _ _ local <<<"$entry"
  ss -Htn state established "( sport = :$local )" 2>/dev/null | grep -q . && echo "port:$name $(date +%s)"
done
true
