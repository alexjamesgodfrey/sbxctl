# Refresh OpenCode to the latest release in the background on first boot (post.d/*-refresh.sh)
# so a cached image layer stays current without delaying sandbox ready.
[ "${SBX_FIRST_BOOT:-0}" = 1 ] || exit 0
[ "${SBX_OPENCODE_VERSION:-latest}" = latest ] || exit 0
[ ! -e /run/sbx/stopping ] || exit 0
(
  h=$(mktemp -d) || exit 1
  tmp=$(mktemp /usr/local/bin/.opencode.XXXXXX) || { rm -rf "$h"; exit 1; }
  trap 'rm -rf "$h" "$tmp"' EXIT
  a=$(uname -m | sed 's/x86_64/x64/;s/aarch64/arm64/')
  curl -fsSL --max-time 90 "https://github.com/anomalyco/opencode/releases/$SBX_OPENCODE_RELEASE/opencode-linux-$a.tar.gz" -o "$h/release.tar.gz" &&
  tar -xzf "$h/release.tar.gz" -C "$h" opencode &&
  timeout 10 "$h/opencode" --version &&
  [ ! -e /run/sbx/stopping ] &&
  install -m 755 "$h/opencode" "$tmp" &&
  mv -f "$tmp" /usr/local/bin/opencode
) >/var/log/opencode-install.log 2>&1 || echo "[sbx] warning: could not refresh opencode $SBX_OPENCODE_VERSION (see /var/log/opencode-install.log)" >>/var/log/opencode-install.log
