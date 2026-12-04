# Names for the published ports (the portless plugin): on people's machines each is
# https://<port>.<sandbox>.localhost:<portless port>, through portless there. The same address has
# to lead to the app from inside the sandbox, for a program that is told its own address and calls
# itself at it. So portless runs here too, on the same port. Started as root, it puts its CA in
# the system bundle by itself, which is what the sandbox's programs read. glibc does not resolve
# *.localhost: the names go in /etc/hosts.
#
# In the background, so it overlaps the steps after it; runner.sh waits for it before "ready".
# Nothing here fails the boot. What it leaves is taken away by the plugin's off step.
if [ -n "${SBX_PORTLESS_NAMES:-}" ]; then
  (
    state=/var/lib/sbx/portless
    log=/var/log/sbx-portless.log
    export PORTLESS_STATE_DIR=$state PORTLESS_PORT=$SBX_PORTLESS_PORT PORTLESS_SYNC_HOSTS=0
    mkdir -p "$state"
    if ! command -v portless >/dev/null 2>&1; then
      npm install -g "portless@$SBX_PORTLESS_VERSION" >>"$log" 2>&1 \
        || { echo "[sbx] warning: could not install portless: the published ports have no names inside the sandbox (see $log)"; exit 0; }
    fi
    grep -v ' # sbx-portless$' /etc/hosts > /run/sbx/hosts.portless; cat /run/sbx/hosts.portless > /etc/hosts; rm -f /run/sbx/hosts.portless
    for entry in $SBX_PORTLESS_NAMES; do
      echo "127.0.0.1 ${entry%%:*}.$SBX_NAME.localhost # sbx-portless" >> /etc/hosts
      portless alias "${entry%%:*}.$SBX_NAME" "${entry##*:}" >>"$log" 2>&1
    done
    # Nothing of an earlier boot runs any more: a pid it left is some other process's by now.
    rm -f "$state/proxy.pid"
    portless proxy start >>"$log" 2>&1 \
      || echo "[sbx] warning: portless did not start: the published ports have no names inside the sandbox (see $log)"
    echo "[sbx] portless: $(for entry in $SBX_PORTLESS_NAMES; do printf 'https://%s.%s.localhost%s ' "${entry%%:*}" "$SBX_NAME" "$([ "$SBX_PORTLESS_PORT" = 443 ] || echo ":$SBX_PORTLESS_PORT")"; done)"
  ) &
  echo $! > /run/sbx/bg/portless.pid
fi
