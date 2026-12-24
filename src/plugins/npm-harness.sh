# A cached image can lag npm. Stage and run the CLI before replacing its link:
# npm can succeed even when the platform-specific executable failed to download.
install_npm_harness() {
  local cli=$1 package=$2 log="/var/log/$1-install.log"
  if declare -F state >/dev/null 2>&1; then state "installing $cli"; fi
  mkdir -p /opt/sbx
  if (
    stage=$(mktemp -d "/opt/sbx/$cli.XXXXXXXX") || exit 1
    trap 'rm -rf "$stage"' EXIT
    chmod 755 "$stage" &&
    timeout 90 npm i -g --prefix "$stage" --cache "$stage/.npm" --prefer-online --fetch-retries=1 --include=optional "$package@latest" &&
    timeout 10 "$stage/bin/$cli" --version &&
    rm -rf "$stage/.npm" &&
    [ ! -e /run/sbx/stopping ] &&
    ln -sfn "$stage/bin/$cli" "/usr/bin/$cli" &&
    stage=""
  ) >>"$log" 2>&1; then
    return 0
  fi
  echo "[sbx] warning: could not install the latest $cli (see $log)" | tee -a "$log"
}

# During boot: only install if the CLI is missing (or Codex's platform binary is broken).
# Refreshing an already-installed CLI to @latest runs in the background after ready
# (post.d/*-refresh.sh) so first boots never wait on npm.
ensure_npm_harness() {
  local cli=$1 package=$2
  if command -v "$cli" >/dev/null 2>&1; then
    # Some older snapshots have the npm wrapper but no Codex executable.
    if [ "$cli" != codex ] || timeout 8 codex --version >/dev/null 2>&1; then return 0; fi
  fi
  install_npm_harness "$cli" "$package"
}

# After ready (post.d/*-refresh.sh): on first boot, check npm and swap in @latest atomically.
refresh_npm_harness() {
  local cli=$1 package=$2 current latest log="/var/log/$1-install.log"
  [ "${SBX_FIRST_BOOT:-0}" = 1 ] || return 0
  [ ! -e /run/sbx/stopping ] || return 0
  if command -v "$cli" >/dev/null 2>&1; then
    current=$(timeout 8 "$cli" --version 2>/dev/null | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
    latest=$(timeout 12 npm view --prefer-online "$package@latest" version 2>"$log")
    [ -n "$current" ] && [ "$current" = "$latest" ] && return 0
  fi
  [ ! -e /run/sbx/stopping ] || return 0
  install_npm_harness "$cli" "$package"
}
