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
add_projects() {
  local base=$1 owner=${2:-} suffix=${3:-}
  local main_marker="/var/lib/sbx/project-added${suffix}"
  local cmd=("$T3_BIN")
  if [ -n "$owner" ] && [ "$owner" != "root" ]; then
    cmd=(sudo -u "$owner" "$T3_BIN")
  fi
  if [ ! -e "$main_marker" ]; then
    mkdir -p "$SBX_WORKDIR"
    "${cmd[@]}" project add "$SBX_WORKDIR" --title "$SBX_NAME" --base-dir "$base" && touch "$main_marker" \
      || echo "[sbx] warning: could not add the project"
  fi
  for d in ${SBX_REPO_DIRS:-}; do
    [ "$d" = "$SBX_WORKDIR" ] && continue
    local m="/var/lib/sbx/project-added${suffix}-$(basename "$d")"
    [ -d "$d/.git" ] && [ ! -e "$m" ] && { "${cmd[@]}" project add "$d" --title "$(basename "$d")" --base-dir "$base" >/dev/null && touch "$m" \
      || echo "[sbx] warning: could not add project $d"; }
  done
}
if [ "${SBX_T3_PER_PERSON:-0}" = "1" ]; then
  for base in /home/*/.t3; do
    [ -d "$base" ] || continue
    owner=$(stat -c '%U' "$base" 2>/dev/null || true)
    [ -n "$owner" ] && [ "$owner" != "root" ] && [ "$owner" != "UNKNOWN" ] || continue
    if [ ! -f "$base/userdata/server-runtime.json" ] && [ -f "$base/ssh-launch/sbx-boot.pid" ]; then
      pid=$(cat "$base/ssh-launch/sbx-boot.pid" 2>/dev/null || true)
      if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
        for _ in $(seq 1 75); do
          [ -f "$base/userdata/server-runtime.json" ] && break
          kill -0 "$pid" 2>/dev/null || break
          sleep 0.2
        done
      fi
    fi
    [ -f "$base/userdata/server-runtime.json" ] || [ -f "$base/userdata/statev2.sqlite" ] || continue
    add_projects "$base" "$owner" "-$owner"
  done
else
  add_projects "/root/.t3"
fi
true
