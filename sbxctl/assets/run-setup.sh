#!/usr/bin/env bash
# Runs the setup scripts the broker uploaded to /run/sbx/setup, with a log and a status record:
# the profile's script first (in /root), then each repo's script in its own directory under /work.
# A failing script doesn't stop the ones after it; the exit status is the last failure's.
# Used at boot and by `sbx setup NAME`.
set -uo pipefail
log=/var/log/sbx-setup.log
{ echo; echo "===== sbx setup $(date -u +%FT%TZ)"; } >>"$log"
# Same environment at boot and from `sbx setup`: the workspace's SBX_* settings.
[ -f /var/lib/sbx/sbx.env ] && { set -a; . /var/lib/sbx/sbx.env; set +a; }
rc=0
run() {  # LABEL DIR SCRIPT
  echo "----- $1" >>"$log"
  ( cd "$2" && bash "$3" ) >>"$log" 2>&1
  local r=$?
  echo "----- $1: exit $r" >>"$log"
  [ $r -eq 0 ] || rc=$r
}
[ -f /run/sbx/setup/profile.sh ] && run "profile" /root /run/sbx/setup/profile.sh
for script in /run/sbx/setup/repo/*.sh; do
  [ -f "$script" ] || continue
  name=$(basename "$script" .sh)
  [ -d "/work/$name" ] && run "repo $name" "/work/$name" "$script"
done
echo "===== exit $rc" >>"$log"
echo "$rc $(date -u +%FT%TZ)" > /var/lib/sbx/setup-status
exit $rc
