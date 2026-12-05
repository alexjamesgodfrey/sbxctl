#!/usr/bin/env bash
set -euo pipefail

home=${1:?usage: enable-t3.sh HOME [OWNER]}
owner=${2:-}
userdata="$home/.t3/userdata"
settings="$userdata/settings.json"
tmp="$settings.tmp.$$"

if [ -n "$owner" ]; then
  install -d -o "$owner" -g "$owner" -m 700 "$home/.t3" "$userdata"
else
  install -d -m 700 "$home/.t3" "$userdata"
fi

{ cat "$settings" 2>/dev/null || echo '{}'; } | jq '
  .providerInstances = ((.providerInstances // {}) |
    if (.antigravity | type) == "object" and .antigravity.enabled == false then
      .
    else
      . + {
        antigravity: (
          ((.antigravity // {}) | if type == "object" then . else {} end)
          + {driver: "antigravity", enabled: true}
        )
      }
    end
  )
' > "$tmp"

if [ -n "$owner" ]; then
  install -o "$owner" -g "$owner" -m 600 "$tmp" "$settings"
else
  install -m 600 "$tmp" "$settings"
fi
rm -f "$tmp"
