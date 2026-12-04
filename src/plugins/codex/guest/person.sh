# A person's Codex uses the sandbox's model provider: the settings root has, unless they made
# their own. Sourced by ssh's person.sh with $person and $home.
if [ -f /root/.codex/config.toml ]; then
  if [ ! -f "$home/.codex/config.toml" ] || head -1 "$home/.codex/config.toml" | grep -q '^model_provider = "sbx'; then
    install -d -o "$person" -g "$person" -m 700 "$home/.codex"
    install -o "$person" -g "$person" -m 600 /root/.codex/config.toml "$home/.codex/config.toml"
  fi
fi
# The registered MCP servers, also in a config of their own making.
install -d -o "$person" -g "$person" -m 700 "$home/.codex"
/run/sbx/codex/mcp.sh "$home/.codex/config.toml" "$person"
