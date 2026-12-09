# sbx-parallel: agents
# Codex: on PATH, configured for its model provider (the model proxy on the tailnet, or OpenAI with
# the key added outside the sandbox), and trusting every repo under /work.
[ -L /opt/sbx/disabled/codex ] && mv /opt/sbx/disabled/codex /usr/bin/codex
if ! command -v codex >/dev/null 2>&1; then
  state "installing codex"
  npm i -g @openai/codex >/var/log/codex-install.log 2>&1 || echo "[sbx] warning: codex did not install (see /var/log/codex-install.log)"
fi
# A sandbox from an image, or a snapshot, where npm left out Codex's own program for this platform
# (see the image step): put it in now, once. Looked for as a directory, which costs nothing.
codex_dir=$(dirname "$(dirname "$(readlink -f "$(command -v codex 2>/dev/null)" 2>/dev/null)")" 2>/dev/null)
if [ -f "$codex_dir/package.json" ] && ! ls -d "$codex_dir"/node_modules/@openai/codex-linux-* >/dev/null 2>&1; then
  state "repairing codex"
  npm i -g --force @openai/codex >/var/log/codex-install.log 2>&1 || echo "[sbx] warning: codex could not be repaired (see /var/log/codex-install.log)"
fi
mkdir -p /root/.codex
if [ "${SBX_CODEX_AUTH:-proxy}" = api-key ]; then
  # Straight to OpenAI: Codex sends the placeholder OPENAI_API_KEY and the sandbox's egress layer
  # replaces the Authorization header with the real key.
  cat > /root/.codex/config.toml <<CODEX
model_provider = "sbx-openai"
[model_providers.sbx-openai]
name = "OpenAI API (key added at the sbx egress)"
base_url = "https://api.openai.com/v1"
wire_api = "responses"
env_key = "OPENAI_API_KEY"
requires_openai_auth = false
supports_websockets = false
CODEX
elif [ -n "${SBX_OPENAI_BASE_URL:-}" ]; then
  cat > /root/.codex/config.toml <<CODEX
model_provider = "sbx"
[model_providers.sbx]
name = "model proxy (tailnet)"
base_url = "${SBX_OPENAI_BASE_URL}"
wire_api = "responses"
requires_openai_auth = false
supports_websockets = false
experimental_bearer_token = "sbx-placeholder"
CODEX
fi
# The MCP servers the profile's plugins registered, in a block of their own.
/run/sbx/codex/mcp.sh /root/.codex/config.toml || echo "[sbx] warning: could not write Codex's MCP servers"
if [ -f /root/.codex/config.toml ]; then
  for d in $({ ls -d /work/*/ 2>/dev/null || true; printf '%s\n' ${SBX_REPO_DIRS:-}; } | sed 's:/$::' | awk 'NF && !seen[$0]++'); do
    grep -qF "[projects.\"$d\"]" /root/.codex/config.toml || printf '\n[projects."%s"]\ntrust_level = "trusted"\n' "$d" >> /root/.codex/config.toml
  done
fi
