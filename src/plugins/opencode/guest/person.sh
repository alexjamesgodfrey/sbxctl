# A person's OpenCode has the sandbox's providers, model and MCP servers, next to their own
# settings. Sourced by ssh's person.sh with $person and $home.
install -d -o "$person" -g "$person" -m 700 "$home/.config"
/run/sbx/opencode/config.sh "$home" "$person"
