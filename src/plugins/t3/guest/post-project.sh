#!/usr/bin/env bash
# Add every configured repo as a T3 project after boot, without delaying `ready`.
set -uo pipefail
[ -f /var/lib/sbx/sbx.env ] && { set -a; . /var/lib/sbx/sbx.env; set +a; }
T3_BIN=t3
if [ -n "${SBX_T3_VERSION:-}" ]; then
  if [ -x "/opt/t3/runtime/versions/${SBX_T3_VERSION}/t3" ]; then
    T3_BIN="/opt/t3/runtime/versions/${SBX_T3_VERSION}/t3"
  elif [ -x "/root/.t3/runtime/versions/${SBX_T3_VERSION}/t3" ]; then
    T3_BIN="/root/.t3/runtime/versions/${SBX_T3_VERSION}/t3"
  fi
fi
if [ ! -e /var/lib/sbx/project-added ]; then
  mkdir -p "$SBX_WORKDIR"
  "$T3_BIN" project add "$SBX_WORKDIR" --title "$SBX_NAME" --base-dir /root/.t3 && touch /var/lib/sbx/project-added \
    || echo "[sbx] warning: could not add the project"
fi
for d in ${SBX_REPO_DIRS:-}; do
  [ "$d" = "$SBX_WORKDIR" ] && continue
  m="/var/lib/sbx/project-added-$(basename "$d")"
  [ -d "$d/.git" ] && [ ! -e "$m" ] && { "$T3_BIN" project add "$d" --title "$(basename "$d")" --base-dir /root/.t3 >/dev/null && touch "$m" \
    || echo "[sbx] warning: could not add project $d"; }
done
true
