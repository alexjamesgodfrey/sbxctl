# sbx-parallel: harnesses
# Antigravity: Google's CLI on PATH as `agy`, where T3 finds it, and the registered MCP servers
# in root's config. Nobody is signed in by this: a person does that themselves.
# Refreshing an already-installed binary runs in the background after ready (post-refresh.sh)
# so first boots never wait on the installer download.
[ -e /opt/sbx/disabled/agy ] && mv /opt/sbx/disabled/agy /usr/local/bin/agy
if ! command -v agy >/dev/null 2>&1; then
  state "installing antigravity"
  (
    h=$(mktemp -d) || exit 1
    tmp=$(mktemp /usr/local/bin/.agy.XXXXXX) || { rm -rf "$h"; exit 1; }
    trap 'rm -rf "$h" "$tmp"' EXIT
    mkdir "$h/bin" &&
    curl -fsSL --max-time 20 https://antigravity.google/cli/install.sh -o "$h/install.sh" &&
    HOME="$h" timeout 90 bash "$h/install.sh" --dir "$h/bin" &&
    HOME="$h" timeout 10 "$h/bin/agy" --version &&
    install -m 755 "$h/bin/agy" "$tmp" &&
    mv -f "$tmp" /usr/local/bin/agy
  ) >/var/log/antigravity-install.log 2>&1 || echo "[sbx] warning: could not install the latest antigravity (see /var/log/antigravity-install.log)"
fi
/run/sbx/antigravity/mcp.sh /root || echo "[sbx] warning: could not write Antigravity's MCP servers"
