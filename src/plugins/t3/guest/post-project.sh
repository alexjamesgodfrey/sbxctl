#!/usr/bin/env bash
# Add every configured repo as a T3 project in the background after boot, without delaying `ready`
# or later post-boot steps such as repo panes.
set -uo pipefail
(
  exec >>/var/log/sbx-boot.log 2>&1
  echo $$ > /run/sbx/t3-project.pid
  trap 'rm -f /run/sbx/t3-project.pid' EXIT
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
) </dev/null >/dev/null 2>&1 &
true
