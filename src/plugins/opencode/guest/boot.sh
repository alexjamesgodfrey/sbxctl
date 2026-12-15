# sbx-parallel: harnesses
# OpenCode: on PATH, at the release sbx asks for, with your providers and model and the
# registered MCP servers in root's config.
# Refreshing an already-installed `latest` binary runs in the background after ready
# (post-refresh.sh) so first boots never wait on GitHub downloads.
[ -e /opt/sbx/disabled/opencode ] && mv /opt/sbx/disabled/opencode /usr/local/bin/opencode
update_opencode=0
if [ "$SBX_OPENCODE_VERSION" = latest ]; then
  command -v opencode >/dev/null 2>&1 || update_opencode=1
else
  installed=$(opencode --version 2>/dev/null | awk '{print $NF}')
  [ "${installed#v}" = "$SBX_OPENCODE_VERSION" ] || update_opencode=1
fi
if [ "$update_opencode" = 1 ]; then
  state "installing opencode ${SBX_OPENCODE_VERSION}"
  (
    h=$(mktemp -d) || exit 1
    tmp=$(mktemp /usr/local/bin/.opencode.XXXXXX) || { rm -rf "$h"; exit 1; }
    trap 'rm -rf "$h" "$tmp"' EXIT
    a=$(uname -m | sed 's/x86_64/x64/;s/aarch64/arm64/')
    curl -fsSL --max-time 90 "https://github.com/anomalyco/opencode/releases/$SBX_OPENCODE_RELEASE/opencode-linux-$a.tar.gz" -o "$h/release.tar.gz" &&
    tar -xzf "$h/release.tar.gz" -C "$h" opencode &&
    timeout 10 "$h/opencode" --version &&
    install -m 755 "$h/opencode" "$tmp" &&
    mv -f "$tmp" /usr/local/bin/opencode
  ) >/var/log/opencode-install.log 2>&1 || echo "[sbx] warning: could not install opencode $SBX_OPENCODE_VERSION (see /var/log/opencode-install.log)"
fi
/run/sbx/opencode/config.sh /root || echo "[sbx] warning: could not write OpenCode's config"
