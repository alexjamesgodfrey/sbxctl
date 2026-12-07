# Seed runtime symlink, pre-migrated SQLite template, per-person provider settings, and
# pre-start t3 serve for this person. Sourced by ssh's person.sh with $person and $home set.
ver=${SBX_T3_VERSION:-}
t3_bin=""
if [ -n "$ver" ] && [ -f "/opt/t3/runtime/versions/$ver/.install-complete" ] && [ "$(cat "/opt/t3/runtime/versions/$ver/.install-complete" 2>/dev/null)" = "$ver" ] && [ -x "/opt/t3/runtime/versions/$ver/t3" ]; then
  t3_bin="/opt/t3/runtime/versions/$ver/t3"
elif command -v t3 >/dev/null 2>&1; then
  t3_bin=$(command -v t3)
fi
[ -n "$t3_bin" ] || return 0 2>/dev/null || exit 0

t3_home="$home/.t3"
userdata="$t3_home/userdata"
launch_dir="$t3_home/ssh-launch"
install -d -o "$person" -g "$person" -m 700 "$t3_home" "$userdata"

# Symlink the baked runtime into ~/.t3/runtime/versions/<ver> so upstream T3 Desktop's
# SSH launcher finds `.install-complete` and `t3` without downloading again.
if [ -n "$ver" ] && [ -f "/opt/t3/runtime/versions/$ver/.install-complete" ] && [ "$(cat "/opt/t3/runtime/versions/$ver/.install-complete" 2>/dev/null)" = "$ver" ] && [ -x "/opt/t3/runtime/versions/$ver/t3" ]; then
  if [ ! -e "$t3_home/runtime/versions/$ver" ]; then
    install -d -o "$person" -g "$person" -m 700 "$t3_home/runtime" "$t3_home/runtime/versions"
    ln -sfn "/opt/t3/runtime/versions/$ver" "$t3_home/runtime/versions/$ver"
    chown -h "$person:$person" "$t3_home/runtime/versions/$ver"
  fi
fi

tpl="/opt/t3/template/statev2-${ver}.sqlite"
if [ -n "$ver" ] && [ ! -e "$userdata/statev2.sqlite" ] && [ -f "$tpl" ]; then
  install -o "$person" -g "$person" -m 600 "$tpl" "$userdata/statev2.sqlite"
fi

# A provider per enabled agent for this person; providers they added themselves are left alone.
if [ ! -f "$userdata/settings.json" ]; then
  printf '{}\n' > "$userdata/settings.json"
  chown "$person:$person" "$userdata/settings.json"
  chmod 600 "$userdata/settings.json"
fi
T3_ON=$(printf '%s\n' ${SBX_T3_PROVIDERS:-} | jq -R 'select(length > 0)' | jq -s .)
T3_MANAGED=$({ cat "/var/lib/sbx/t3-providers-$person" 2>/dev/null || printf 'claudeAgent\ncodex\n'; } | jq -R 'select(length > 0)' | jq -s .)
jq --argjson on "$T3_ON" --argjson managed "$T3_MANAGED" '
  (.providerInstances // {}) as $cur
  | .providerInstances = ($cur
      + ([($managed - $on)[] | . as $p | {($p): (($cur[$p] // {driver: $p}) + {enabled: false})}] | add // {})
      + ([$on[] | . as $p | {($p): (($cur[$p] // {driver: $p}) + {enabled: true})}] | add // {}))' \
  "$userdata/settings.json" > "$userdata/settings.json.tmp" \
  && install -o "$person" -g "$person" -m 600 "$userdata/settings.json.tmp" "$userdata/settings.json" \
  && rm -f "$userdata/settings.json.tmp"
mkdir -p /var/lib/sbx
{ jq -r '.[]' <<<"$T3_MANAGED"; jq -r '.[]' <<<"$T3_ON"; } | sort -u > "/var/lib/sbx/t3-providers-$person"

[ "${SBX_T3_PRESTART:-1}" = "1" ] || return 0 2>/dev/null || exit 0

_t3_rt_uid=$(id -u "$person")
_t3_rt_pid_live() {
  local p=${1:-}
  [ -n "$p" ] && kill -0 "$p" 2>/dev/null || return 1
  local p_uid=""
  p_uid=$(ps -o uid= -p "$p" 2>/dev/null | tr -d '[:space:]' || true)
  [ "$p_uid" = "$_t3_rt_uid" ] || return 1
  local args=""
  args=$(ps -ww -o args= -p "$p" 2>/dev/null || true)
  case "$args" in
    *" serve --host 127.0.0.1 --port "[0-9]*) return 0 ;;
  esac
  return 1
}

runtime_pid=""
if [ -f "$userdata/server-runtime.json" ]; then
  runtime_pid=$(python3 -c 'import json,sys
try:
 print(json.load(open(sys.argv[1])).get("pid",""))
except Exception:
 pass' "$userdata/server-runtime.json" 2>/dev/null || true)
fi
if _t3_rt_pid_live "$runtime_pid"; then
  return 0 2>/dev/null || exit 0
fi

existing_boot_pid=$(cat "$launch_dir/sbx-boot.pid" 2>/dev/null || true)
if _t3_rt_pid_live "$existing_boot_pid"; then
  return 0 2>/dev/null || exit 0
fi

install -d -o "$person" -g "$person" -m 700 "$launch_dir"
rm -f "$launch_dir/sbx-boot.log" "$launch_dir/sbx-boot.pid" "$launch_dir/sbx-boot.token-consumed"

env_file="/run/sbx/t3-env-${person}"
{
  cat /run/sbx/ssh/environment 2>/dev/null || true
  cat "/run/sbx/ssh/people/$person.env" 2>/dev/null || true
} > "$env_file.tmp"
chmod 600 "$env_file.tmp"
mv "$env_file.tmp" "$env_file"

python3 /run/sbx/t3/launch.py \
  "$person" \
  "$home" \
  "$env_file" \
  "$t3_bin" \
  "$t3_home" \
  "$launch_dir/sbx-boot.pid" \
  "$launch_dir/sbx-boot.log"
