# T3 server: on the version the broker asks for, with a provider per enabled agent, supervised
# until the broker asks us to stop, and with every repo added as a project.
if [ -n "${SBX_T3_VERSION:-}" ] && [ "$(t3 --version 2>/dev/null | awk '{print $2}')" != "v${SBX_T3_VERSION}" ]; then
  state "installing t3 ${SBX_T3_VERSION}"
  npm i -g "t3@${SBX_T3_VERSION}" >/var/log/t3-install.log 2>&1 || fail "t3 install"
elif ! command -v t3 >/dev/null 2>&1; then
  state "installing t3"
  npm i -g t3 >/var/log/t3-install.log 2>&1 || fail "t3 install"
fi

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
# Name the environment after the workspace in T3 (otherwise every sandbox is "modal").
export T3CODE_ENVIRONMENT_LABEL="${SBX_T3_LABEL:-$SBX_NAME}"
T3_HOST=127.0.0.1; T3_EXTRA=()
[ "${SBX_NETWORK:-}" = tunnel ] && T3_HOST=0.0.0.0
[ "${SBX_NETWORK:-}" = tailscale ] && T3_EXTRA+=(--tailscale-serve)
rm -f /run/sbx/t3-healthy /run/sbx/t3-failed
state starting-t3
(cd "$SBX_WORKDIR" 2>/dev/null || cd /root
 while [ ! -e /run/sbx/stopping ]; do
   t3 serve --host "$T3_HOST" --port 3773 --base-dir /root/.t3 --no-browser \
     "${T3_EXTRA[@]}" "$SBX_WORKDIR" >>/var/log/t3.log 2>&1
   [ -e /run/sbx/stopping ] && break
   # Died before it ever came up: that is a failed boot, not something to retry forever.
   [ -e /run/sbx/t3-healthy ] || { touch /run/sbx/t3-failed; break; }
   echo "[sbx] t3 exited; restarting"
   sleep 2
 done) &
T3_CODE=""
for _ in $(seq 1 300); do
  T3_CODE=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:3773/ || true)
  [ "$T3_CODE" = 200 ] && break
  [ -e /run/sbx/t3-failed ] && fail "t3 exited (see /var/log/t3.log)"
  sleep 0.5
done
[ "$T3_CODE" = 200 ] || fail "t3 not healthy"
touch /run/sbx/t3-healthy

if [ ! -e /var/lib/sbx/project-added ]; then
  t3 project add "$SBX_WORKDIR" --title "$SBX_NAME" --base-dir /root/.t3 && touch /var/lib/sbx/project-added \
    || echo "[sbx] warning: could not add the project"
fi
for d in ${SBX_REPO_DIRS:-}; do
  [ "$d" = "$SBX_WORKDIR" ] && continue
  m="/var/lib/sbx/project-added-$(basename "$d")"
  [ -d "$d/.git" ] && [ ! -e "$m" ] && { t3 project add "$d" --title "$(basename "$d")" --base-dir /root/.t3 >/dev/null && touch "$m" \
    || echo "[sbx] warning: could not add project $d"; }
done
