# sbx-parallel: agents
# browse (https://opencode.ai/browse) for the agents. Its command and its MCP server use the
# browser of a person's own machine, lent to the sandbox while that person is connected: see
# browse.py, which is what `browse` is here.
if [ -n "${SBX_BROWSE_VERSION:-}" ] && [ -x /opt/browse/bin/browse ] && [ "$(/opt/browse/bin/browse version 2>/dev/null)" != "$SBX_BROWSE_VERSION" ]; then
  rm -f /opt/browse/bin/browse
fi
if [ ! -x /opt/browse/bin/browse ]; then
  state "installing browse"
  { curl -fsSL https://opencode.ai/browse/install | OPENCODE_BROWSER_HOME=/opt/browse bash -s -- --no-setup ${SBX_BROWSE_VERSION:+--version "$SBX_BROWSE_VERSION"} \
      && chmod -R a+rX /opt/browse; } >/var/log/browse-install.log 2>&1 \
    || echo "[sbx] warning: browse did not install (see /var/log/browse-install.log)"
fi
install -m 755 /run/sbx/browse/browse.py /usr/local/bin/browse
# For browse.py, whoever runs it: the sandbox's name, and whose browser the sandbox itself uses.
jq -n --arg sandbox "${SBX_NAME:-}" --arg owner "${SBX_BROWSE_OWNER:-}" '{sandbox: $sandbox, owner: $owner}' > /etc/sbx-browse.json
chmod 644 /etc/sbx-browse.json
