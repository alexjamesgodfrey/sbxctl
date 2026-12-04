# sbx-parallel: boot
# T3 server: on the version the broker asks for, with a provider per enabled agent, supervised
# until the broker asks us to stop, and with every repo added as a project in post-project.
T3_BIN=""
if [ -n "${SBX_T3_VERSION:-}" ]; then
  T3_RT="/root/.t3/runtime/versions/${SBX_T3_VERSION}"
  if [ -f "$T3_RT/.install-complete" ] && [ "$(cat "$T3_RT/.install-complete" 2>/dev/null)" = "$SBX_T3_VERSION" ] && [ -x "$T3_RT/t3" ]; then
    T3_BIN="$T3_RT/t3"
  elif [ "$(t3 --version 2>/dev/null | awk '{print $2}')" != "v${SBX_T3_VERSION}" ]; then
    state "installing t3 ${SBX_T3_VERSION}"
    npm i -g "t3@${SBX_T3_VERSION}" >/var/log/t3-install.log 2>&1 || fail "t3 install"
    t3 --version >/dev/null 2>&1 || true
    [ -x "$T3_RT/t3" ] && T3_BIN="$T3_RT/t3"
  fi
elif ! command -v t3 >/dev/null 2>&1; then
  state "installing t3"
  npm i -g t3 >/var/log/t3-install.log 2>&1 || fail "t3 install"
  t3 --version >/dev/null 2>&1 || true
fi
: "${T3_BIN:=t3}"

# A provider per enabled agent. Providers this did enable on an earlier boot and whose agent is
# gone are disabled; providers you added yourself are left alone.
mkdir -p /root/.t3/userdata
[ -f /root/.t3/userdata/settings.json ] || echo '{}' > /root/.t3/userdata/settings.json
T3_ON=$(printf '%s\n' ${SBX_T3_PROVIDERS:-} | jq -R 'select(length > 0)' | jq -s .)
T3_MANAGED=$({ cat /var/lib/sbx/t3-providers 2>/dev/null || printf 'claudeAgent\ncodex\n'; } | jq -R 'select(length > 0)' | jq -s .)
jq --argjson on "$T3_ON" --argjson managed "$T3_MANAGED" '
  (.providerInstances // {}) as $cur
  | .providerInstances = ($cur
      + ([($managed - $on)[] | . as $p | {($p): (($cur[$p] // {driver: $p}) + {enabled: false})}] | add // {})
      + ([$on[] | . as $p | {($p): (($cur[$p] // {driver: $p}) + {enabled: true})}] | add // {}))' \
  /root/.t3/userdata/settings.json > /root/.t3/userdata/settings.json.tmp \
  && mv /root/.t3/userdata/settings.json.tmp /root/.t3/userdata/settings.json
{ jq -r '.[]' <<<"$T3_MANAGED"; jq -r '.[]' <<<"$T3_ON"; } | sort -u > /var/lib/sbx/t3-providers
echo "[sbx] t3 providers: ${SBX_T3_PROVIDERS:-none}"

export T3CODE_SERVER_BROWSER_SANDBOX=0
# Name the environment after the sandbox in T3 (otherwise every one is "modal").
export T3CODE_ENVIRONMENT_LABEL="${SBX_T3_LABEL:-$SBX_NAME}"
T3_HOST=127.0.0.1; T3_EXTRA=()
[ "${SBX_NETWORK:-}" = tailscale ] && T3_EXTRA+=(--tailscale-serve)
rm -f /run/sbx/t3-healthy /run/sbx/t3-failed
mkdir -p /work
log_off=$(( $( [ -f /var/log/t3.log ] && wc -c < /var/log/t3.log || echo 0 ) + 1 ))
state starting-t3
setsid bash -c 'cd /work 2>/dev/null || cd /root; host="$1"; shift; while [ ! -e /run/sbx/stopping ]; do "$1" serve --host "$host" --port 3773 --base-dir /root/.t3 --no-browser "${@:2}" >>/var/log/t3.log 2>&1; [ -e /run/sbx/stopping ] && break; [ -e /run/sbx/t3-healthy ] || { touch /run/sbx/t3-failed; break; }; echo "[sbx] t3 exited; restarting"; sleep 2; done' _ "$T3_HOST" "$T3_BIN" "${T3_EXTRA[@]}" 3>&- </dev/null >/dev/null 2>&1 &
for _ in $(seq 1 1500); do (exec 4<>/dev/tcp/127.0.0.1/3773) 2>/dev/null && break; [ -e /run/sbx/t3-failed ] && break; sleep 0.02; done
T3_CODE=""
for _ in $(seq 1 300); do
  [ -e /run/sbx/t3-failed ] && fail "t3 exited (see /var/log/t3.log)"
  T3_CODE=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:3773/ || true)
  [ "$T3_CODE" = 200 ] && break
  sleep 0.02
done
[ "$T3_CODE" = 200 ] || fail "t3 not healthy"
touch /run/sbx/t3-healthy
pair_url=""
for _ in $(seq 1 50); do
  pair_url=$(tail -c +"$log_off" /var/log/t3.log 2>/dev/null | sed -n 's/^Pairing URL:[[:space:]]*//p' | tail -n1)
  [ -n "$pair_url" ] && break
  sleep 0.01
done
if [ -n "$pair_url" ]; then
  install -m 600 /dev/null /run/sbx/t3-pair-url
  printf '%s\n' "$pair_url" > /run/sbx/t3-pair-url
  type secret_event >/dev/null 2>&1 && secret_event "$pair_url"
fi
event "t3:ready"
