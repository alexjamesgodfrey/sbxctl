# A person's Antigravity has the registered MCP servers. Its sign-in is their own: `agy` asks
# for it the first time. Sourced by ssh's person.sh with $person and $home.
if [ "${_sbx_pristine:-0}" = "1" ] && [ ! -s "$home/.gemini/config/mcp_config.json" ] && [ -s /root/.gemini/config/mcp_config.json ] && [ -f /root/.gemini/config/sbx-mcp.json ]; then
  install -d -o "$person" -g "$person" -m 700 "$home/.gemini" "$home/.gemini/config"
  install -o "$person" -g "$person" -m 600 /root/.gemini/config/mcp_config.json "$home/.gemini/config/mcp_config.json"
  install -o "$person" -g "$person" -m 600 /root/.gemini/config/sbx-mcp.json "$home/.gemini/config/sbx-mcp.json"
else
  /run/sbx/antigravity/mcp.sh "$home" "$person"
fi
