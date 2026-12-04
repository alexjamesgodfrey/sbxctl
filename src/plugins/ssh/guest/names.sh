# Names for the published ports ([ssh] names): on people's machines each is
# https://<port>.<sandbox>.localhost:<names port>, through portless there. The same address has to
# lead to the app from inside the sandbox, for a program that is told its own address and calls
# itself at it. So portless runs here too, on the same port, with a CA the sandbox trusts (the
# system bundle, which is what its programs read). glibc does not resolve *.localhost: the names go
# in /etc/hosts.
#
# In the background, so it overlaps the steps after it; runner.sh waits for it before "ready".
# Nothing here fails the boot. With names off again, what an earlier boot left is taken away.
names_state=/var/lib/sbx/names
names_ca=/usr/local/share/ca-certificates/sbx-names.crt
names_hosts() { grep -v ' # sbx-names$' /etc/hosts > /run/sbx/hosts.names; cat /run/sbx/hosts.names > /etc/hosts; rm -f /run/sbx/hosts.names; }
if [ -n "${SBX_NAMES_PORT:-}" ] && [ -n "${SBX_PORTS:-}" ]; then
  (
    export PORTLESS_STATE_DIR=$names_state PORTLESS_PORT=$SBX_NAMES_PORT PORTLESS_SYNC_HOSTS=0
    mkdir -p "$names_state"
    if ! command -v portless >/dev/null 2>&1; then
      npm install -g "portless@${SBX_NAMES_PORTLESS:-0.12.0}" >>/var/log/sbx-names.log 2>&1 \
        || { echo "[sbx] warning: could not install portless: the published ports have no names inside the sandbox (see /var/log/sbx-names.log)"; exit 0; }
    fi
    names_hosts
    for entry in $SBX_PORTS; do
      IFS=: read -r name _ _ local <<<"$entry"
      echo "127.0.0.1 $name.$SBX_NAME.localhost # sbx-names" >> /etc/hosts
      portless alias "$name.$SBX_NAME" "$local" >>/var/log/sbx-names.log 2>&1
    done
    # Nothing of an earlier boot runs any more: a pid it left is some other process's by now.
    rm -f "$names_state/proxy.pid"
    portless proxy start >>/var/log/sbx-names.log 2>&1 \
      || echo "[sbx] warning: portless did not start: the published ports have no names inside the sandbox (see /var/log/sbx-names.log)"
    if [ -f "$names_state/ca.pem" ] && ! cmp -s "$names_state/ca.pem" "$names_ca"; then
      cp "$names_state/ca.pem" "$names_ca" && update-ca-certificates >/dev/null 2>&1
    fi
    echo "[sbx] names: $(for entry in $SBX_PORTS; do printf 'https://%s.%s.localhost%s ' "${entry%%:*}" "$SBX_NAME" "$([ "$SBX_NAMES_PORT" = 443 ] || echo ":$SBX_NAMES_PORT")"; done)"
  ) &
  echo $! > /run/sbx/bg/names.pid
elif [ -d "$names_state" ]; then
  PORTLESS_STATE_DIR=$names_state portless proxy stop >/dev/null 2>&1 || true
  names_hosts
  rm -rf "$names_state"
  [ -f "$names_ca" ] && rm -f "$names_ca" && update-ca-certificates --fresh >/dev/null 2>&1
fi
