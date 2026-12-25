# Refresh Antigravity (`agy`) to the latest release in the background on first boot
# (post.d/*-refresh.sh) so a cached image layer stays current without delaying sandbox ready.
[ "${SBX_FIRST_BOOT:-0}" = 1 ] || exit 0
[ ! -e /run/sbx/stopping ] || exit 0
(
  h=$(mktemp -d) || exit 1
  tmp=$(mktemp /usr/local/bin/.agy.XXXXXX) || { rm -rf "$h"; exit 1; }
  trap 'rm -rf "$h" "$tmp"' EXIT
  mkdir "$h/bin" &&
  curl -fsSL --max-time 20 https://antigravity.google/cli/install.sh -o "$h/install.sh" || exit 1
  # The one that is here may be the latest: its 377 MB are not fetched again, nor written, which the
  # next sleep would save. Where that can't be told, the installer has its way.
  base=$(sed -n 's/^DOWNLOAD_BASE_URL="\(https:[^"]*\)"$/\1/p' "$h/install.sh")
  latest=$([ -n "$base" ] && curl -fsSL --max-time 10 "$base/manifests/linux_$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/').json" | jq -r '.version // empty')
  if [ -n "$latest" ] && [ "$(HOME="$h" timeout 10 agy --version 2>/dev/null)" = "$latest" ]; then
    echo "$latest is the latest"
    exit 0
  fi
  HOME="$h" timeout 90 bash "$h/install.sh" --dir "$h/bin" &&
  HOME="$h" timeout 10 "$h/bin/agy" --version &&
  [ ! -e /run/sbx/stopping ] &&
  install -m 755 "$h/bin/agy" "$tmp" &&
  mv -f "$tmp" /usr/local/bin/agy
) >/var/log/antigravity-install.log 2>&1 || echo "[sbx] warning: could not refresh antigravity (see /var/log/antigravity-install.log)" >>/var/log/antigravity-install.log
