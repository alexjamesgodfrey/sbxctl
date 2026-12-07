# Ensure the pinned T3 runtime and pre-migrated SQLite template exist under /opt/t3 before
# serial boot completes and ssh starts per-person setup.
if [ -n "${SBX_T3_VERSION:-}" ]; then
  T3_OPT="/opt/t3/runtime/versions/${SBX_T3_VERSION}"
  if [ -f "$T3_OPT/.install-complete" ] && [ "$(cat "$T3_OPT/.install-complete" 2>/dev/null)" = "$SBX_T3_VERSION" ] && [ -x "$T3_OPT/t3" ]; then
    :
  elif [ "$(t3 --version 2>/dev/null | awk '{print $2}')" = "v${SBX_T3_VERSION}" ]; then
    :
  else
    state "installing t3 ${SBX_T3_VERSION}"
    if ! (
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
    ) >/var/log/t3-install.log 2>&1; then
      npm i -g "t3@${SBX_T3_VERSION}" >>/var/log/t3-install.log 2>&1 || fail "t3 install"
      t3 --version >/dev/null 2>&1 || true
    fi
  fi
elif ! command -v t3 >/dev/null 2>&1; then
  state "installing t3"
  npm i -g t3 >/var/log/t3-install.log 2>&1 || fail "t3 install"
  t3 --version >/dev/null 2>&1 || true
fi
