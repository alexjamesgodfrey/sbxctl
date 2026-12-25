# sbx-parallel: boot
# T3 server: on the version the broker asks for, with a provider per enabled agent, supervised
# until the broker asks us to stop, and with every repo added as a project in post-project.
#
# The aws plugin's boot step trusts the edge's current CA in the background and holds
# /run/sbx/aws-edge-wait while it does. What talks through the edge (GitHub, AWS) before that is
# done gets the old CA: a curl here fails, and the T3 server, which reads the CA bundle once when it
# starts, would fail every such call for as long as it runs. So wait for it, a minute at most; with
# the aws plugin off, or the CA already settled, there is no flag and no wait.
t3_wait_edge() {
  [ -f /run/sbx/aws-edge-ca-baked ] && return 0
  local n=$(( ${1:-60} * 20 ))
  while [ -f /run/sbx/aws-edge-wait ]; do [ "$n" -gt 0 ] || return 1; n=$((n - 1)); sleep 0.05; done
}
t3_runtime_ok() {
  local _v=""
  [ -r "$1/.install-complete" ] && [ -x "$1/t3" ] && { IFS= read -r _v < "$1/.install-complete" || [ -n "$_v" ]; } && [ "$_v" = "$2" ]
}
t3_ver_newer() {
  [ -n "$1" ] && [ -n "$2" ] && [ "$1" != "$2" ] || return 1
  command -v python3 >/dev/null 2>&1 || return 1
  python3 - "$1" "$2" <<'PY' 2>/dev/null
import sys
def parse(v):
    v = v.split("+", 1)[0]
    core, sep, pre = v.partition("-")
    nums = [int(x) for x in core.split(".")]
    if len(nums) != 3:
        raise ValueError
    parts = pre.split(".") if sep else []
    track = parts[0] if parts and parts[0] in ("s3", "nightly", "preview", "alpha", "beta", "rc") else ("stable" if not parts else "other")
    if track == "other":
        raise ValueError
    key = (tuple(nums), 1 if not parts else 0, [(0, int(p)) if p.isdigit() else (1, p) for p in parts])
    return track, key
ta, ka = parse(sys.argv[1])
tb, kb = parse(sys.argv[2])
sys.exit(0 if ta == tb and ka > kb else 1)
PY
}
t3_write_wrapper() {
  local fallback="${1//\'/\'\\\'\'}" tmp="/usr/local/bin/.t3.tmp.$$"
  cat > "$tmp" <<EOF
#!/bin/sh
_t3_v=""
if [ -r /root/.t3/runtime/service-state.json ]; then
  _t3_v=\$(sed -n 's/.*"activeVersion"[[:space:]]*:[[:space:]]*"\\([^"]*\\)".*/\\1/p' /root/.t3/runtime/service-state.json 2>/dev/null | head -n1)
fi
if [ -n "\$_t3_v" ] && [ -x "/root/.t3/runtime/versions/\$_t3_v/t3" ]; then
  exec "/root/.t3/runtime/versions/\$_t3_v/t3" "\$@"
fi
exec '$fallback' "\$@"
EOF
  chmod 755 "$tmp" && mv "$tmp" /usr/local/bin/t3
}
t3_install_standalone() {
  local ver="$1" base="${2%/}" T3_OPT="/opt/t3/runtime/versions/${1}"
  t3_wait_edge || true
  (
    set -euo pipefail
    arch=$(uname -m)
    case "$arch" in
      x86_64|amd64) plat=linux-x64 ;;
      aarch64|arm64) plat=linux-arm64 ;;
      *) exit 1 ;;
    esac
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    tar="t3-${ver}-${plat}.tar.gz"
    curl -fsSL --connect-timeout 20 --max-time 120 "${base}/v${ver}/SHA256SUMS" -o "$tmp/SHA256SUMS"
    expected=$(grep -E "^[0-9a-fA-F]{64}[[:space:]]+\*?${tar}$" "$tmp/SHA256SUMS" | head -n1 | tr -s '[:space:]' ' ' | cut -d' ' -f1 || true)
    [ -n "$expected" ]
    curl -fsSL --connect-timeout 20 --max-time 300 "${base}/v${ver}/$tar" -o "$tmp/$tar"
    printf '%s  %s\n' "$expected" "$tmp/$tar" | sha256sum -c -
    rm -rf "$T3_OPT"; mkdir -p "$T3_OPT"
    tar -xzf "$tmp/$tar" -C "$T3_OPT" --strip-components=1 --no-same-owner
    if [ "${SBX_T3_STRIP_CLIENT:-0}" = "1" ]; then
      rm -rf "$T3_OPT/client"; mkdir -p "$T3_OPT/client"
      printf '<!doctype html><title>t3</title>\n' > "$T3_OPT/client/index.html"
    fi
    printf '%s\n' "$ver" > "$T3_OPT/.install-complete"
    "$T3_OPT/t3" --version >/dev/null
    mkdir -p /opt/t3/template "$tmp/tpl"
    T3CODE_NO_BROWSER=1 "$T3_OPT/t3" auth session list --base-dir "$tmp/tpl" >/dev/null
    command -v sqlite3 >/dev/null 2>&1 && sqlite3 "$tmp/tpl/userdata/statev2.sqlite" "PRAGMA wal_checkpoint(TRUNCATE);" >/dev/null 2>&1 || true
    cp "$tmp/tpl/userdata/statev2.sqlite" "/opt/t3/template/statev2-${ver}.sqlite"
    chmod 644 "/opt/t3/template/statev2-${ver}.sqlite"
    if [ "${T3_CUSTOM_FEED:-0}" = "1" ]; then
      printf '%s\n' "$base" > /opt/t3/release-base-url
    else
      rm -f /opt/t3/release-base-url
    fi
    chmod -R a+rX /opt/t3
  )
}
t3_resolve_feed_version() {
  local base="${1%/}" arch manifest ver
  arch=$(uname -m)
  case "$arch" in
    x86_64|amd64) manifest=latest-linux.yml ;;
    aarch64|arm64) manifest=latest-linux-arm64.yml ;;
    *) return 1 ;;
  esac
  t3_wait_edge || true
  ver=$(curl -fsSL --connect-timeout 20 --max-time 60 "${base}/${manifest}" | sed -n 's/^version:[[:space:]]*//p' | head -n1 | tr -d "'\r\"" | awk '{print $1}' || true)
  [[ "$ver" =~ ^[A-Za-z0-9._-]+$ ]] || return 1
  printf '%s' "$ver"
}
t3_env_line() {
  local k="$1" v="${2//$'\r'/}"
  v="${v//$'\n'/ }"
  case "$v" in
    *"'"*) printf '%s="%s"\n' "$k" "${v//\"/}" ;;
    *) printf "%s='%s'\n" "$k" "$v" ;;
  esac
}
t3_write_service_env() {
  local env_file="/root/.t3/service.env" tmp="/root/.t3/.service.env.tmp.$$"
  mkdir -p /root/.t3
  {
    if [ -f "$env_file" ]; then
      grep -Ev '^[[:space:]]*(export[[:space:]]+)?(T3CODE_HOST|T3CODE_PORT|T3CODE_NO_BROWSER|T3CODE_TAILSCALE_SERVE|T3CODE_SERVER_BROWSER_SANDBOX|T3CODE_ENVIRONMENT_LABEL|T3CODE_RELAY_URL|T3CODE_RELEASE_BASE_URL)=' "$env_file" || true
    fi
    t3_env_line T3CODE_HOST "${T3_HOST:-127.0.0.1}"
    t3_env_line T3CODE_PORT "3773"
    t3_env_line T3CODE_NO_BROWSER "true"
    t3_env_line T3CODE_TAILSCALE_SERVE "$T3_TAILSCALE_SERVE"
    t3_env_line T3CODE_SERVER_BROWSER_SANDBOX "${T3CODE_SERVER_BROWSER_SANDBOX:-0}"
    t3_env_line T3CODE_ENVIRONMENT_LABEL "$T3CODE_ENVIRONMENT_LABEL"
    if [ -n "${T3CODE_RELAY_URL:-}" ]; then
      t3_env_line T3CODE_RELAY_URL "$T3CODE_RELAY_URL"
    fi
    if [ "$T3_CUSTOM_FEED" = "1" ]; then
      t3_env_line T3CODE_RELEASE_BASE_URL "$T3_BASE"
    fi
  } > "$tmp"
  chmod 600 "$tmp"
  mv "$tmp" "$env_file"
}

T3_DEFAULT_BASE="https://github.com/pingdotgg/t3code/releases/download"
T3_BASE="${SBX_T3_RELEASE_BASE_URL:-$T3_DEFAULT_BASE}"
T3_BASE="${T3_BASE%/}"
T3_CUSTOM_FEED=0
[ -n "${SBX_T3_RELEASE_BASE_URL:-}" ] && [ "$T3_BASE" != "$T3_DEFAULT_BASE" ] && T3_CUSTOM_FEED=1

T3_STATE_FILE="/root/.t3/runtime/service-state.json"
T3_STATE_VER=""
T3_STATE_STATUS=""
if [ -f "$T3_STATE_FILE" ]; then
  T3_STATE_VER=$(jq -r '.activeVersion // empty' "$T3_STATE_FILE" 2>/dev/null || true)
  T3_STATE_STATUS=$(jq -r '.update.status // empty' "$T3_STATE_FILE" 2>/dev/null || true)
fi

T3_TARGET_VER=""
T3_KEEP_STATE=0
if [ "$T3_STATE_STATUS" = "pending" ] && [ -n "$T3_STATE_VER" ] && t3_runtime_ok "/root/.t3/runtime/versions/${T3_STATE_VER}" "$T3_STATE_VER"; then
  T3_TARGET_VER="$T3_STATE_VER"
  T3_KEEP_STATE=1
elif [ -n "${SBX_T3_VERSION:-}" ]; then
  if [ -n "$T3_STATE_VER" ] && t3_runtime_ok "/root/.t3/runtime/versions/${T3_STATE_VER}" "$T3_STATE_VER" && t3_ver_newer "$T3_STATE_VER" "$SBX_T3_VERSION"; then
    T3_TARGET_VER="$T3_STATE_VER"
    T3_KEEP_STATE=1
  else
    T3_TARGET_VER="$SBX_T3_VERSION"
  fi
elif [ "$T3_CUSTOM_FEED" = "1" ]; then
  T3_CUR_VER=""
  if [ -n "$T3_STATE_VER" ] && { t3_runtime_ok "/root/.t3/runtime/versions/${T3_STATE_VER}" "$T3_STATE_VER" || t3_runtime_ok "/opt/t3/runtime/versions/${T3_STATE_VER}" "$T3_STATE_VER"; }; then
    T3_CUR_VER="$T3_STATE_VER"
  elif [ -r /opt/t3/installed-version ]; then
    IFS= read -r T3_CUR_VER < /opt/t3/installed-version || true
  elif command -v t3 >/dev/null 2>&1; then
    T3_CUR_VER=$(t3 --version 2>/dev/null | awk '{print $NF}' | sed 's/^v//' || true)
  fi
  T3_RECORDED_BASE=""
  if [ -r /root/.t3/runtime/release-base-url ]; then
    IFS= read -r T3_RECORDED_BASE < /root/.t3/runtime/release-base-url || true
  elif [ -r /opt/t3/release-base-url ]; then
    IFS= read -r T3_RECORDED_BASE < /opt/t3/release-base-url || true
  fi
  if [ -n "$T3_CUR_VER" ] && { t3_runtime_ok "/root/.t3/runtime/versions/${T3_CUR_VER}" "$T3_CUR_VER" || t3_runtime_ok "/opt/t3/runtime/versions/${T3_CUR_VER}" "$T3_CUR_VER"; } && {
    [ "$T3_RECORDED_BASE" = "$T3_BASE" ] || { [ "$T3_BASE" = "https://downloads.bpafreereceipts.com/desktop" ] && [[ "$T3_CUR_VER" == *-s3.* ]]; }
  }; then
    T3_TARGET_VER="$T3_CUR_VER"
    [ -n "$T3_STATE_VER" ] && [ "$T3_STATE_VER" = "$T3_TARGET_VER" ] && T3_KEEP_STATE=1
  else
    state "resolving t3 version"
    T3_TARGET_VER=$(t3_resolve_feed_version "$T3_BASE") || fail "t3 version"
  fi
else
  if [ -n "$T3_STATE_VER" ] && { t3_runtime_ok "/root/.t3/runtime/versions/${T3_STATE_VER}" "$T3_STATE_VER" || t3_runtime_ok "/opt/t3/runtime/versions/${T3_STATE_VER}" "$T3_STATE_VER"; }; then
    T3_TARGET_VER="$T3_STATE_VER"
    T3_KEEP_STATE=1
  elif [ -r /opt/t3/installed-version ]; then
    IFS= read -r T3_CUR_VER < /opt/t3/installed-version || true
    if [ -n "$T3_CUR_VER" ] && { t3_runtime_ok "/root/.t3/runtime/versions/${T3_CUR_VER}" "$T3_CUR_VER" || t3_runtime_ok "/opt/t3/runtime/versions/${T3_CUR_VER}" "$T3_CUR_VER"; }; then
      T3_TARGET_VER="$T3_CUR_VER"
    fi
  elif command -v t3 >/dev/null 2>&1; then
    T3_CUR_VER=$(t3 --version 2>/dev/null | awk '{print $NF}' | sed 's/^v//' || true)
    if [ -n "$T3_CUR_VER" ] && { t3_runtime_ok "/root/.t3/runtime/versions/${T3_CUR_VER}" "$T3_CUR_VER" || t3_runtime_ok "/opt/t3/runtime/versions/${T3_CUR_VER}" "$T3_CUR_VER"; }; then
      T3_TARGET_VER="$T3_CUR_VER"
    fi
  fi
fi

T3_BIN=""
T3_USE_LAUNCHER=0
if [ -n "$T3_TARGET_VER" ]; then
  T3_OPT="/opt/t3/runtime/versions/${T3_TARGET_VER}"
  T3_RT="/root/.t3/runtime/versions/${T3_TARGET_VER}"
  if ! t3_runtime_ok "$T3_RT" "$T3_TARGET_VER" && ! t3_runtime_ok "$T3_OPT" "$T3_TARGET_VER"; then
    state "installing t3 ${T3_TARGET_VER}"
    if ! t3_install_standalone "$T3_TARGET_VER" "$T3_BASE" >/var/log/t3-install.log 2>&1; then
      [ "$T3_CUSTOM_FEED" = "1" ] && fail "t3 install"
      npm i -g "t3@${T3_TARGET_VER}" >>/var/log/t3-install.log 2>&1 || fail "t3 install"
      t3 --version >/dev/null 2>&1 || true
    fi
  fi
  if ! t3_runtime_ok "$T3_RT" "$T3_TARGET_VER" && t3_runtime_ok "$T3_OPT" "$T3_TARGET_VER"; then
    mkdir -p /root/.t3/runtime/versions
    rm -rf "$T3_RT"
    ln -s "$T3_OPT" "$T3_RT"
  fi
  if t3_runtime_ok "$T3_RT" "$T3_TARGET_VER"; then
    T3_USE_LAUNCHER=1
    T3_BIN="$T3_RT/t3"
    T3_WRAPPER_FALLBACK="$T3_BIN"
    [ -x "$T3_OPT/t3" ] && T3_WRAPPER_FALLBACK="$T3_OPT/t3"
    if [ ! -x /usr/local/bin/t3 ] || ! grep -qF "exec '${T3_WRAPPER_FALLBACK//\'/\'\\\'\'}'" /usr/local/bin/t3 2>/dev/null; then
      t3_write_wrapper "$T3_WRAPPER_FALLBACK"
    fi
    mkdir -p /root/.t3/runtime
    if [ "$T3_CUSTOM_FEED" = "1" ]; then
      printf '%s\n' "$T3_BASE" > /root/.t3/runtime/release-base-url
    else
      rm -f /root/.t3/runtime/release-base-url
    fi
    if [ "$T3_KEEP_STATE" != "1" ] && [ "$T3_STATE_VER" != "$T3_TARGET_VER" ]; then
      T3_PROTO=3
      [ -f "$T3_STATE_FILE" ] && T3_PROTO=$(jq -r 'if (.protocol == 3 or .protocol == 4) then .protocol else 3 end' "$T3_STATE_FILE" 2>/dev/null || echo 3)
      [ -n "$T3_PROTO" ] || T3_PROTO=3
      T3_STATE_TMP="${T3_STATE_FILE}.tmp.$$"
      printf '{\n  "protocol": %s,\n  "activeVersion": "%s"\n}\n' "$T3_PROTO" "$T3_TARGET_VER" > "$T3_STATE_TMP"
      chmod 600 "$T3_STATE_TMP"
      mv "$T3_STATE_TMP" "$T3_STATE_FILE"
    fi
  elif [ -x "$T3_OPT/t3" ]; then
    T3_BIN="$T3_OPT/t3"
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
[ -d /root/.t3/userdata/secrets ] && chmod 700 /root/.t3/userdata/secrets
if [ -n "${T3_TARGET_VER:-}" ] && [ ! -e /root/.t3/userdata/statev2.sqlite ] && [ -f "/opt/t3/template/statev2-${T3_TARGET_VER}.sqlite" ]; then
  install -m 600 "/opt/t3/template/statev2-${T3_TARGET_VER}.sqlite" /root/.t3/userdata/statev2.sqlite
fi
# What T3 found out about the image's agents when the image was made; it looks again when one changed.
for _t3_known in /opt/t3/template/caches/*.json; do
  [ -f "$_t3_known" ] && [ ! -e "/root/.t3/caches/${_t3_known##*/}" ] && install -D -m 600 "$_t3_known" "/root/.t3/caches/${_t3_known##*/}"
done
_t3_fast=0
if [ ! -f /root/.t3/userdata/settings.json ] && [ ! -f /var/lib/sbx/t3-providers ]; then
  _t3_fast=1
  for _p in ${SBX_T3_PROVIDERS:-}; do
    [[ "$_p" =~ ^[A-Za-z0-9_-]+$ ]] || { _t3_fast=0; break; }
  done
fi
if [ "$_t3_fast" = 1 ]; then
  _t3_on=" "
  for _p in ${SBX_T3_PROVIDERS:-}; do _t3_on+="$_p "; done
  _t3_entries=""
  _t3_sep=""
  _t3_seen=" "
  for _p in claudeAgent codex; do
    case "$_t3_on" in
      *" $_p "*) ;;
      *) _t3_entries+="${_t3_sep}\"${_p}\":{\"driver\":\"${_p}\",\"enabled\":false}"; _t3_sep="," ;;
    esac
  done
  for _p in ${SBX_T3_PROVIDERS:-}; do
    case "$_t3_seen" in *" $_p "*) continue ;; esac
    _t3_seen+="$_p "
    _t3_entries+="${_t3_sep}\"${_p}\":{\"driver\":\"${_p}\",\"enabled\":true}"
    _t3_sep=","
  done
  printf '{"providerInstances":{%s}}\n' "$_t3_entries" > /root/.t3/userdata/settings.json.tmp \
    && mv /root/.t3/userdata/settings.json.tmp /root/.t3/userdata/settings.json
  mkdir -p /var/lib/sbx
  _t3_prov_list=""
  _t3_seen=" "
  for _p in claudeAgent codex ${SBX_T3_PROVIDERS:-}; do
    case "$_t3_seen" in *" $_p "*) continue ;; esac
    _t3_seen+="$_p "
    _t3_prov_list+="${_p}"$'\n'
  done
  printf '%s' "$_t3_prov_list" > /var/lib/sbx/t3-providers
else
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
  mkdir -p /var/lib/sbx
  { printf '%s\n' "$T3_MANAGED_RAW"; printf '%s\n' ${SBX_T3_PROVIDERS:-}; } | awk 'NF && !seen[$0]++' | sort > /var/lib/sbx/t3-providers
fi
echo "[sbx] t3 providers: ${SBX_T3_PROVIDERS:-none}"

export T3CODE_SERVER_BROWSER_SANDBOX=0
export T3CODE_SHELL_ENVIRONMENT_PREPARED="${T3CODE_SHELL_ENVIRONMENT_PREPARED:-1}"
[ -d /opt/t3/compile-cache ] && export NODE_COMPILE_CACHE="${NODE_COMPILE_CACHE:-/opt/t3/compile-cache}"
# Name the environment after the sandbox in T3 (otherwise every one is "modal").
export T3CODE_ENVIRONMENT_LABEL="${SBX_T3_LABEL:-$SBX_NAME}"
T3_HOST=127.0.0.1; T3_EXTRA=(); T3_TAILSCALE_SERVE=false
[ "${SBX_NETWORK:-}" = tailscale ] && { T3_EXTRA+=(--tailscale-serve); T3_TAILSCALE_SERVE=true; }
[ "$T3_CUSTOM_FEED" = "1" ] && export T3CODE_RELEASE_BASE_URL="$T3_BASE"
[ "$T3_USE_LAUNCHER" = "1" ] && t3_write_service_env
rm -f /run/sbx/t3-healthy /run/sbx/t3-failed /run/sbx/t3-serve.pid
mkdir -p /work
log_off=$(( $( [ -f /var/log/t3.log ] && wc -c < /var/log/t3.log || echo 0 ) + 1 ))
T3_EDGE_LATE=0
if ! t3_wait_edge 60; then
  T3_EDGE_LATE=1
  echo "[sbx] warning: the edge CA is still being refreshed after 60s; starting t3 now, and again once it is done if the CA changed"
fi
T3_CA_SUM=""
[ "$T3_EDGE_LATE" = 1 ] && T3_CA_SUM=$(cksum < /etc/ssl/certs/ca-certificates.crt 2>/dev/null || true)
state starting-t3
if [ "$T3_USE_LAUNCHER" = "1" ] && [ "${SBX_T3_DIRECT_SERVE:-0}" != "1" ]; then
  setsid bash -c 'cd /work 2>/dev/null || cd /root; fallback="$1"; while [ ! -e /run/sbx/stopping ]; do ver=$(jq -r ".activeVersion // empty" /root/.t3/runtime/service-state.json 2>/dev/null || true); bin="$fallback"; [ -n "$ver" ] && [ -x "/root/.t3/runtime/versions/$ver/t3" ] && bin="/root/.t3/runtime/versions/$ver/t3"; T3CODE_HOME=/root/.t3 "$bin" __service-launcher >>/var/log/t3.log 2>&1 & echo $! > /run/sbx/t3-serve.pid; wait $!; [ -e /run/sbx/stopping ] && break; [ -e /run/sbx/t3-healthy ] || { touch /run/sbx/t3-failed; break; }; echo "[sbx] t3 exited; restarting"; sleep 2; done' _ "$T3_BIN" 3>&- </dev/null >/dev/null 2>&1 &
else
  setsid bash -c 'cd /work 2>/dev/null || cd /root; host="$1"; shift; while [ ! -e /run/sbx/stopping ]; do "$1" serve --host "$host" --port 3773 --base-dir /root/.t3 --no-browser "${@:2}" >>/var/log/t3.log 2>&1 & echo $! > /run/sbx/t3-serve.pid; wait $!; [ -e /run/sbx/stopping ] && break; [ -e /run/sbx/t3-healthy ] || { touch /run/sbx/t3-failed; break; }; echo "[sbx] t3 exited; restarting"; sleep 2; done' _ "$T3_HOST" "$T3_BIN" "${T3_EXTRA[@]}" 3>&- </dev/null >/dev/null 2>&1 &
fi
t3_await_ready() {
  for _ in $(seq 1 1500); do (exec 4<>/dev/tcp/127.0.0.1/3773) 2>/dev/null && break; [ -e /run/sbx/t3-failed ] && break; sleep 0.02; done
  T3_CODE=""
  for _ in $(seq 1 300); do
    [ -e /run/sbx/t3-failed ] && return 1
    T3_CODE=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:3773/ || true)
    [ "$T3_CODE" = 200 ] && break
    sleep 0.02
  done
  [ "$T3_CODE" = 200 ] || return 2
  touch /run/sbx/t3-healthy
  # T3 started before the edge CA was settled: restart its server if the CA changed meanwhile.
  [ "$T3_EDGE_LATE" = 1 ] && setsid bash /run/sbx/t3/ca-watch.sh "$T3_CA_SUM" 3>&- </dev/null >>/var/log/sbx-boot.log 2>&1 &
}
if [ "${SBX_T3_BG_READY:-0}" = "1" ]; then
  (
    [ -n "${SBX_STREAM_FD:-}" ] && eval "exec ${SBX_STREAM_FD}>&-" 2>/dev/null || true
    t3_await_ready >>/var/log/sbx-boot.log 2>&1 || true
  ) 3>&- </dev/null >/dev/null 2>&1 &
else
  if ! t3_await_ready; then
    case $? in
      1) fail "t3 exited (see /var/log/t3.log)" ;;
      *) fail "t3 not healthy" ;;
    esac
  fi
fi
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
