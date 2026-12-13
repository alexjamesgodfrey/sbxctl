# A cached image can lag npm. Stage and run the CLI before replacing its link:
# npm can succeed even when the platform-specific executable failed to download.
refresh_npm_harness() {
  local cli=$1 package=$2 current latest stage log="/var/log/$1-install.log"
  if command -v "$cli" >/dev/null 2>&1; then
    if [ "${SBX_FIRST_BOOT:-0}" != 1 ]; then
      # Some older snapshots have the npm wrapper but no Codex executable.
      if [ "$cli" != codex ] || timeout 8 codex --version >/dev/null 2>&1; then return 0; fi
    fi
    current=$(timeout 8 "$cli" --version 2>/dev/null | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
    latest=$(timeout 12 npm view --prefer-online "$package@latest" version 2>"$log")
    [ -n "$current" ] && [ "$current" = "$latest" ] && return 0
  fi
  state "installing $cli"
  mkdir -p /opt/sbx
  stage=$(mktemp -d "/opt/sbx/$cli.XXXXXXXX") || return 1
  if {
    chmod 755 "$stage" &&
    timeout 90 npm i -g --prefix "$stage" --prefer-online --fetch-retries=1 --include=optional "$package@latest" &&
    timeout 10 "$stage/bin/$cli" --version &&
    ln -sfn "$stage/bin/$cli" "/usr/bin/$cli"
  } >>"$log" 2>&1; then
    return 0
  fi
  rm -rf "$stage"
  echo "[sbx] warning: could not install the latest $cli (see $log)"
}
