# sbx-parallel: agents
# OpenCode: on PATH, at the release sbx asks for, with your providers and model and the
# registered MCP servers in root's config.
[ -e /opt/sbx/disabled/opencode ] && mv /opt/sbx/disabled/opencode /usr/local/bin/opencode
# `opencode --version` says "opencode v2.4.4".
if [ -n "${SBX_OPENCODE_VERSION:-}" ] && [ "$(opencode --version 2>/dev/null | awk '{print $NF}')" != "v${SBX_OPENCODE_VERSION}" ]; then
  state "installing opencode ${SBX_OPENCODE_VERSION}"
  a=$(uname -m | sed 's/x86_64/x64/;s/aarch64/arm64/')
  curl -fsSL "https://github.com/anomalyco/opencode/releases/download/v${SBX_OPENCODE_VERSION}/opencode-linux-$a.tar.gz" 2>/var/log/opencode-install.log \
    | tar -xz -C /usr/local/bin opencode 2>>/var/log/opencode-install.log \
    || echo "[sbx] warning: opencode did not install (see /var/log/opencode-install.log)"
fi
/run/sbx/opencode/config.sh /root || echo "[sbx] warning: could not write OpenCode's config"
