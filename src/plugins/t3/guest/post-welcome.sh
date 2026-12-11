#!/usr/bin/env bash
# First boot only: one T3 thread per enabled agent that T3 has a provider for, each sent the
# welcome prompt. They come from /run/sbx/t3/agents.json ([{name, provider, model}, ...]).
# Failures are logged, never fatal.
set -uo pipefail
exec >>/var/log/sbx-welcome.log 2>&1
[ -f /var/lib/sbx/sbx.env ] && { set -a; . /var/lib/sbx/sbx.env; set +a; }
[ "${SBX_WELCOME:-0}" = 1 ] && [ "${SBX_WELCOME_THREADS:-1}" = 1 ] || exit 0
[ -e /var/lib/sbx/welcomed ] || [ -e /var/lib/sbx/welcomed-t3 ] && exit 0
# Wait briefly for background post-project.sh so welcome threads land in the titled project.
for _ in $(seq 1 150); do
  [ -e /var/lib/sbx/project-added ] || [ ! -f /run/sbx/t3-project.pid ] && break
  sleep 0.1
done
echo "[welcome] $(date -u +%FT%TZ) t3 threads"
PROMPT="${SBX_WELCOME_PROMPT:-hello world}"
while read -r agent; do
  name=$(jq -r .name <<<"$agent"); provider=$(jq -r '.provider // empty' <<<"$agent"); model=$(jq -r '.model // empty' <<<"$agent")
  [ -n "$provider" ] || continue
  t3 thread start "$SBX_WORKDIR" "$PROMPT" --provider "$provider" ${model:+--model "$model"} \
    --title "Hello from $name" --base-dir /root/.t3 && echo "[welcome] $name thread started"
done < <(jq -c '.[]' /run/sbx/t3/agents.json 2>/dev/null)
touch /var/lib/sbx/welcomed-t3
echo "[welcome] done"
