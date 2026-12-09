# sbx-parallel: boot
# T3 server: on the version the broker asks for, with a provider per enabled agent, supervised
# until the broker asks us to stop, and with every repo added as a project in post-project.
T3_BIN=""
if [ -n "${SBX_T3_VERSION:-}" ]; then
  T3_OPT="/opt/t3/runtime/versions/${SBX_T3_VERSION}"
  T3_RT="/root/.t3/runtime/versions/${SBX_T3_VERSION}"
  if [ -f "$T3_OPT/.install-complete" ] && [ "$(cat "$T3_OPT/.install-complete" 2>/dev/null)" = "$SBX_T3_VERSION" ] && [ -x "$T3_OPT/t3" ]; then
    T3_BIN="$T3_OPT/t3"
  elif [ -f "$T3_RT/.install-complete" ] && [ "$(cat "$T3_RT/.install-complete" 2>/dev/null)" = "$SBX_T3_VERSION" ] && [ -x "$T3_RT/t3" ]; then
    T3_BIN="$T3_RT/t3"
  elif [ "$(t3 --version 2>/dev/null | awk '{print $2}')" = "v${SBX_T3_VERSION}" ]; then
    T3_BIN="t3"
  else
    state "installing t3 ${SBX_T3_VERSION}"
    if (
      set -euo pipefail
      arch=$(uname -m)
      case "$arch" in
        x86_64|amd64) plat=linux-x64 ;;
        aarch64|arm64) plat=linux-arm64 ;;
        *) exit 1 ;;
      esac
      tmp=$(mktemp -d)
      trap 'rm -rf "$tmp"' EXIT
      base="${SBX_T3_RELEASE_BASE_URL:-https://github.com/pingdotgg/t3code/releases/download}"
      base="${base%/}"
      tar="t3-${SBX_T3_VERSION}-${plat}.tar.gz"
      curl -fsSL --connect-timeout 20 --max-time 120 "${base}/v${SBX_T3_VERSION}/SHA256SUMS" -o "$tmp/SHA256SUMS"
      expected=$(grep -E "^[0-9a-fA-F]{64}[[:space:]]+\*?${tar}$" "$tmp/SHA256SUMS" | head -n1 | tr -s '[:space:]' ' ' | cut -d' ' -f1 || true)
      [ -n "$expected" ]
      curl -fsSL --connect-timeout 20 --max-time 300 "${base}/v${SBX_T3_VERSION}/$tar" -o "$tmp/$tar"
      printf '%s  %s\n' "$expected" "$tmp/$tar" | sha256sum -c -
      rm -rf "$T3_OPT"; mkdir -p "$T3_OPT"
      tar -xzf "$tmp/$tar" -C "$T3_OPT" --strip-components=1 --no-same-owner
      if [ "${SBX_T3_STRIP_CLIENT:-0}" = "1" ]; then
        rm -rf "$T3_OPT/client"; mkdir -p "$T3_OPT/client"
        printf '<!doctype html><title>t3</title>\n' > "$T3_OPT/client/index.html"
      fi
      printf '%s\n' "$SBX_T3_VERSION" > "$T3_OPT/.install-complete"
      "$T3_OPT/t3" --version >/dev/null
      printf '%s\n' '#!/bin/sh' "exec /opt/t3/runtime/versions/${SBX_T3_VERSION}/t3 \"\$@\"" > /usr/local/bin/t3
      chmod 755 /usr/local/bin/t3
      mkdir -p /opt/t3/template "$tmp/tpl"
      T3CODE_NO_BROWSER=1 "$T3_OPT/t3" auth session list --base-dir "$tmp/tpl" >/dev/null
      command -v sqlite3 >/dev/null 2>&1 && sqlite3 "$tmp/tpl/userdata/statev2.sqlite" "PRAGMA wal_checkpoint(TRUNCATE);" >/dev/null 2>&1 || true
      cp "$tmp/tpl/userdata/statev2.sqlite" "/opt/t3/template/statev2-${SBX_T3_VERSION}.sqlite"
      chmod 644 "/opt/t3/template/statev2-${SBX_T3_VERSION}.sqlite"
      chmod -R a+rX /opt/t3
    ) >/var/log/t3-install.log 2>&1 && [ -x "$T3_OPT/t3" ]; then
      T3_BIN="$T3_OPT/t3"
    else
      npm i -g "t3@${SBX_T3_VERSION}" >>/var/log/t3-install.log 2>&1 || fail "t3 install"
      t3 --version >/dev/null 2>&1 || true
      [ -x "$T3_RT/t3" ] && T3_BIN="$T3_RT/t3"
    fi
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
if [ -n "${SBX_T3_VERSION:-}" ] && [ ! -e /root/.t3/userdata/statev2.sqlite ] && [ -f "/opt/t3/template/statev2-${SBX_T3_VERSION}.sqlite" ]; then
  install -m 600 "/opt/t3/template/statev2-${SBX_T3_VERSION}.sqlite" /root/.t3/userdata/statev2.sqlite
fi
[ -f /root/.t3/userdata/settings.json ] || echo '{}' > /root/.t3/userdata/settings.json
T3_MANAGED_RAW=$(cat /var/lib/sbx/t3-providers 2>/dev/null || printf 'claudeAgent\ncodex\n')
jq --arg on_raw "${SBX_T3_PROVIDERS:-}" --arg managed_raw "$T3_MANAGED_RAW" '
  ($on_raw | gsub("\t|\n"; " ") | split(" ") | map(select(length > 0))) as $on
  | ($managed_raw | gsub("\t|\n"; " ") | split(" ") | map(select(length > 0))) as $managed
  | (.providerInstances // {}) as $cur
  | .providerInstances = ($cur
      + ([($managed - $on)[] | . as $p | {($p): (($cur[$p] // {driver: $p}) + {enabled: false})}] | add // {})
      + ([$on[] | . as $p | {($p): (($cur[$p] // {driver: $p}) + {enabled: true})}] | add // {}))' \
  /root/.t3/userdata/settings.json > /root/.t3/userdata/settings.json.tmp \
  && mv /root/.t3/userdata/settings.json.tmp /root/.t3/userdata/settings.json
{ printf '%s\n' "$T3_MANAGED_RAW"; printf '%s\n' ${SBX_T3_PROVIDERS:-}; } | awk 'NF && !seen[$0]++' | sort > /var/lib/sbx/t3-providers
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
if [ "${SBX_T3_WANT_PAIR:-1}" = "1" ] && [ -z "${T3CODE_RELAY_URL:-}" ]; then
  pair_url=""
  for _ in $(seq 1 15); do
    if [ -f /var/log/t3.log ]; then
      while IFS= read -r _line || [ -n "$_line" ]; do
        case "$_line" in
          "Pairing URL:"*)
            _rest="${_line#Pairing URL:}"
            pair_url="${_rest#"${_rest%%[![:space:]]*}"}"
            ;;
        esac
      done < <(tail -c +"$log_off" /var/log/t3.log 2>/dev/null)
    fi
    [ -n "$pair_url" ] && break
    sleep 0.02
  done
  if [ -n "$pair_url" ]; then
    type secret_event >/dev/null 2>&1 && secret_event "$pair_url"
    if [ -z "${SBX_STREAM_FD:-}" ]; then
      install -m 600 /dev/null /run/sbx/t3-pair-url
      printf '%s\n' "$pair_url" > /run/sbx/t3-pair-url
    fi
  fi
fi
event "t3:ready"
