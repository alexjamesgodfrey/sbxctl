# A person's OpenCode has the sandbox's providers, model and MCP servers, next to their own
# settings. Sourced by ssh's person.sh with $person and $home.
if [ "${_sbx_pristine:-0}" = "1" ] && [ ! -s "$home/.config/opencode/opencode.json" ] && [ -s /root/.config/opencode/opencode.json ] && [ -f /root/.config/opencode/sbx-managed.json ]; then
  install -d -o "$person" -g "$person" -m 700 "$home/.config" "$home/.config/opencode"
  install -o "$person" -g "$person" -m 600 /root/.config/opencode/opencode.json "$home/.config/opencode/opencode.json"
  install -o "$person" -g "$person" -m 600 /root/.config/opencode/sbx-managed.json "$home/.config/opencode/sbx-managed.json"
else
  install -d -o "$person" -g "$person" -m 700 "$home/.config"
  /run/sbx/opencode/config.sh "$home" "$person"
fi
