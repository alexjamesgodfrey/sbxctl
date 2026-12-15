# Refresh Antigravity (`agy`) to the latest release in the background on first boot
# (post.d/*-refresh.sh) so a cached image layer stays current without delaying sandbox ready.
[ "${SBX_FIRST_BOOT:-0}" = 1 ] || exit 0
[ ! -e /run/sbx/stopping ] || exit 0
(
  h=$(mktemp -d) || exit 1
  tmp=$(mktemp /usr/local/bin/.agy.XXXXXX) || { rm -rf "$h"; exit 1; }
  trap 'rm -rf "$h" "$tmp"' EXIT
  mkdir "$h/bin" &&
  curl -fsSL --max-time 20 https://antigravity.google/cli/install.sh -o "$h/install.sh" &&
  HOME="$h" timeout 90 bash "$h/install.sh" --dir "$h/bin" &&
  HOME="$h" timeout 10 "$h/bin/agy" --version &&
  [ ! -e /run/sbx/stopping ] &&
  install -m 755 "$h/bin/agy" "$tmp" &&
  mv -f "$tmp" /usr/local/bin/agy
) >/var/log/antigravity-install.log 2>&1 || echo "[sbx] warning: could not refresh antigravity (see /var/log/antigravity-install.log)" >>/var/log/antigravity-install.log
