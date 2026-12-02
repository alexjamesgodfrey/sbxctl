#!/usr/bin/env bash
# First boot only: one T3 thread per enabled agent, each sent the welcome prompt. The agents come
# from /run/sbx/agents.json ([{name, t3Provider, model}, ...]). Failures are logged, never fatal.
set -uo pipefail
exec >>/var/log/sbx-welcome.log 2>&1
[ -f /var/lib/sbx/sbx.env ] && { set -a; . /var/lib/sbx/sbx.env; set +a; }
[ "${SBX_WELCOME:-0}" = 1 ] && [ "${SBX_WELCOME_THREADS:-1}" = 1 ] || exit 0
[ -e /var/lib/sbx/welcomed ] || [ -e /var/lib/sbx/welcomed-t3 ] && exit 0
echo "[welcome] $(date -u +%FT%TZ) t3 threads"
PROMPT="${SBX_WELCOME_PROMPT:-hello world}"
while read -r agent; do
  name=$(jq -r .name <<<"$agent"); provider=$(jq -r '.t3Provider // empty' <<<"$agent"); model=$(jq -r '.model // empty' <<<"$agent")
  [ -n "$provider" ] || continue
  t3 thread start "$SBX_WORKDIR" "$PROMPT" --provider "$provider" ${model:+--model "$model"} \
    --title "Hello from $name" --base-dir /root/.t3 && echo "[welcome] $name thread started"
done < <(jq -c '.[]' /run/sbx/agents.json 2>/dev/null)
touch /var/lib/sbx/welcomed-t3
echo "[welcome] done"
