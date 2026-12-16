# A person's Codex uses the sandbox's model provider: the settings root has, unless they made
# their own. Sourced by ssh's person.sh with $person and $home.
_codex_copied=0
if [ -f /root/.codex/config.toml ]; then
  if [ ! -f "$home/.codex/config.toml" ] || head -1 "$home/.codex/config.toml" | grep -q '^model_provider = "sbx'; then
    install -d -o "$person" -g "$person" -m 700 "$home/.codex"
    install -o "$person" -g "$person" -m 600 /root/.codex/config.toml "$home/.codex/config.toml"
    _codex_copied=1
  fi
fi
# The registered MCP servers, also in a config of their own making.
if [ "$_codex_copied" != 1 ]; then
  install -d -o "$person" -g "$person" -m 700 "$home/.codex"
  /run/sbx/codex/mcp.sh "$home/.codex/config.toml" "$person"
fi
