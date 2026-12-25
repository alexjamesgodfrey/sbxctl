# Refresh OpenCode to the latest release in the background on first boot (post.d/*-refresh.sh)
# so a cached image layer stays current without delaying sandbox ready.
[ "${SBX_FIRST_BOOT:-0}" = 1 ] || exit 0
[ "${SBX_OPENCODE_VERSION:-latest}" = latest ] || exit 0
[ ! -e /run/sbx/stopping ] || exit 0
(
  h=$(mktemp -d) || exit 1
  tmp=$(mktemp /usr/local/bin/.opencode.XXXXXX) || { rm -rf "$h"; exit 1; }
  trap 'rm -rf "$h" "$tmp"' EXIT
  # The one that is here may be the latest: its 271 MB are not fetched again, nor written, which the
  # next sleep would save. The latest release's page is at an address that ends in its version.
  latest=$(curl -fsSI --max-time 10 -o /dev/null -w '%{redirect_url}' https://github.com/anomalyco/opencode/releases/latest | sed -n 's#.*/tag/v\([0-9][0-9.]*\)$#\1#p')
  installed=$(HOME="$h" timeout 10 opencode --version 2>/dev/null)
  if [ -n "$latest" ] && [ "${installed##*v}" = "$latest" ]; then
    echo "$latest is the latest"
    exit 0
  fi
  a=$(uname -m | sed 's/x86_64/x64/;s/aarch64/arm64/')
  curl -fsSL --max-time 90 "https://github.com/anomalyco/opencode/releases/$SBX_OPENCODE_RELEASE/opencode-linux-$a.tar.gz" -o "$h/release.tar.gz" &&
  tar -xzf "$h/release.tar.gz" -C "$h" opencode &&
  timeout 10 "$h/opencode" --version &&
  [ ! -e /run/sbx/stopping ] &&
  install -m 755 "$h/opencode" "$tmp" &&
  mv -f "$tmp" /usr/local/bin/opencode
) >/var/log/opencode-install.log 2>&1 || echo "[sbx] warning: could not refresh opencode $SBX_OPENCODE_VERSION (see /var/log/opencode-install.log)" >>/var/log/opencode-install.log
