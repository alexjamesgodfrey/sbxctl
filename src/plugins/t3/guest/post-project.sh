#!/usr/bin/env bash
# Add every configured repo as a T3 project in the background after boot, without delaying `ready`
# or later post-boot steps such as repo panes.
set -uo pipefail
(
  exec >>/var/log/sbx-boot.log 2>&1
  echo $$ > /run/sbx/t3-project.pid
  trap 'rm -f /run/sbx/t3-project.pid' EXIT
  [ -f /var/lib/sbx/sbx.env ] && { set -a; . /var/lib/sbx/sbx.env; set +a; }
  T3_BIN=""
  T3_STATE_VER=$(sed -n 's/.*"activeVersion"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' /root/.t3/runtime/service-state.json 2>/dev/null | head -n1 || true)
  if [ -n "$T3_STATE_VER" ] && [ -x "/root/.t3/runtime/versions/${T3_STATE_VER}/t3" ]; then
    T3_BIN="/root/.t3/runtime/versions/${T3_STATE_VER}/t3"
  elif [ -n "${SBX_T3_VERSION:-}" ]; then
    if [ -x "/opt/t3/runtime/versions/${SBX_T3_VERSION}/t3" ]; then
      T3_BIN="/opt/t3/runtime/versions/${SBX_T3_VERSION}/t3"
    elif [ -x "/root/.t3/runtime/versions/${SBX_T3_VERSION}/t3" ]; then
      T3_BIN="/root/.t3/runtime/versions/${SBX_T3_VERSION}/t3"
    fi
  fi
  : "${T3_BIN:=t3}"
  for _ in $(seq 1 300); do
    [ -e /run/sbx/t3-healthy ] && break
    curl -fsS --max-time 1 http://127.0.0.1:3773/.well-known/t3/environment >/dev/null 2>&1 && break
    [ -e /run/sbx/t3-failed ] && break
    sleep 0.05
  done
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
