# Seed pre-migrated SQLite template and pre-start baked t3 serve for this person.
# Sourced by ssh's person.sh with $person and $home set (as root).
ver=${SBX_T3_RUNTIME_VERSION:-}
[ -n "$ver" ] || return 0 2>/dev/null || exit 0
t3_bin="/opt/t3/runtime/versions/$ver/t3"
[ -x "$t3_bin" ] || return 0 2>/dev/null || exit 0

t3_home="$home/.t3"
userdata="$t3_home/userdata"
launch_dir="$t3_home/ssh-launch"
install -d -o "$person" -g "$person" -m 700 "$t3_home" "$userdata"

tpl="/opt/t3/template/statev2-${ver}.sqlite"
if [ ! -e "$userdata/statev2.sqlite" ] && [ -f "$tpl" ]; then
  install -o "$person" -g "$person" -m 600 "$tpl" "$userdata/statev2.sqlite"
fi

[ "${SBX_T3_RUNTIME_PRESTART:-1}" = "1" ] || return 0 2>/dev/null || exit 0

_t3_rt_pid_live() {
  local p=${1:-}
  [ -n "$p" ] && kill -0 "$p" 2>/dev/null || return 1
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

env_file="/run/sbx/t3-runtime-${person}.env"
{
  cat /run/sbx/ssh/environment 2>/dev/null || true
  cat "/run/sbx/ssh/people/$person.env" 2>/dev/null || true
} > "$env_file.tmp"
chmod 600 "$env_file.tmp"
mv "$env_file.tmp" "$env_file"

python3 /run/sbx/t3-runtime/launch.py \
  "$person" \
  "$home" \
  "$env_file" \
  "$t3_bin" \
  "$t3_home" \
  "$launch_dir/sbx-boot.pid" \
  "$launch_dir/sbx-boot.log"
