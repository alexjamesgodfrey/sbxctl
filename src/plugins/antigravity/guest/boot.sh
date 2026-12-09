# sbx-parallel: agents
# Antigravity: Google's CLI on PATH as `agy`, where T3 finds it, and the registered MCP servers
# in root's config. Nobody is signed in by this: a person does that themselves.
[ -e /opt/sbx/disabled/agy ] && mv /opt/sbx/disabled/agy /usr/local/bin/agy
if ! command -v agy >/dev/null 2>&1; then
  state "installing antigravity"
  h=$(mktemp -d)
  curl -fsSL https://antigravity.google/cli/install.sh 2>/var/log/antigravity-install.log | HOME=$h bash -s -- --dir /usr/local/bin >>/var/log/antigravity-install.log 2>&1
  rm -rf "$h"
  [ -x /usr/local/bin/agy ] || echo "[sbx] warning: antigravity did not install (see /var/log/antigravity-install.log)"
fi
/run/sbx/antigravity/mcp.sh /root || echo "[sbx] warning: could not write Antigravity's MCP servers"
