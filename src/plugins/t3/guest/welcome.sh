# T3 helpers for first-boot welcome scripts (contributed by the t3 plugin).
# Usage: sbx_t3_thread PROVIDER_OR_AGENT [PROMPT] [TITLE]
sbx_t3_thread() {
  local target="$1"
  local prompt="${2:-${SBX_WELCOME_PROMPT:-hello world}}"
  local title="${3:-}"
  local provider="$target" model="" name="$target"
  if [ -r /run/sbx/t3/agents.json ]; then
    local row
    row=$(jq -c --arg t "$target" '.[] | select(.provider == $t or (.name | ascii_downcase) == ($t | ascii_downcase))' /run/sbx/t3/agents.json 2>/dev/null | head -n1)
    if [ -n "$row" ]; then
      name=$(jq -r '.name // empty' <<<"$row")
      provider=$(jq -r '.provider // empty' <<<"$row")
      model=$(jq -r '.model // empty' <<<"$row")
    fi
  fi
  [ -n "$provider" ] || return 1
  [ -n "$title" ] || title="Hello from $name"
  # Wait briefly for background post-project.sh so threads land in the titled project.
  for _ in $(seq 1 150); do
    [ -e /var/lib/sbx/project-added ] || [ ! -f /run/sbx/t3-project.pid ] && break
    sleep 0.1
  done
  t3 thread start "$SBX_WORKDIR" "$prompt" --provider "$provider" ${model:+--model "$model"} \
    --title "$title" --base-dir /root/.t3
}
