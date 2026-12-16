#!/usr/bin/env bash
# Runs the sandbox's setup scripts, with a log and a status record:
#
#   /run/sbx/setup/profile.sh            yours, uploaded by the broker: in /root
#   /work/<repo>/.sbxctl/setup.sh        the repo's own, as checked out here: in /work/<repo>.
#                                        Only for the repos named in SBX_OWN_SETUP: the one whose
#                                        sandbox config the profile comes from, and was trusted
#   /run/sbx/setup/repo/<repo>.sh        yours for that repo, uploaded by the broker: in /work/<repo>
#
# A failing script doesn't stop the ones after it; the exit status is the last failure's. When
# there was no script to run it says so on its last line of output and records nothing. Used at
# boot and by `sbx setup NAME`.
set -uo pipefail
# Same environment at boot and from `sbx setup`: the sandbox's SBX_* settings.
[ -f /var/lib/sbx/sbx.env ] && { set -a; . /var/lib/sbx/sbx.env; set +a; }
if [ "${1:-}" = "--check" ]; then
  [ -f /run/sbx/setup/profile.sh ] && exit 1
  for dir in ${SBX_REPO_DIRS:-}; do
    [ -d "$dir" ] || continue
    name=$(basename "$dir")
    case " ${SBX_OWN_SETUP:-} " in
      *" $name "*) [ -f "$dir/.sbxctl/setup.sh" ] && exit 1 ;;
    esac
    [ -f "/run/sbx/setup/repo/$name.sh" ] && exit 1
  done
  rm -f /var/lib/sbx/setup-status
  exit 0
fi
log=/var/log/sbx-setup.log
{ echo; echo "===== sbx setup $(date -u +%FT%TZ)"; } >>"$log"
rc=0
ran=0
run() {  # LABEL DIR SCRIPT
  echo "----- $1" >>"$log"
  ( cd "$2" && bash "$3" ) >>"$log" 2>&1
  local r=$?
  echo "----- $1: exit $r" >>"$log"
  ran=$((ran + 1))
  [ $r -eq 0 ] || rc=$r
}
[ -f /run/sbx/setup/profile.sh ] && run "profile" /root /run/sbx/setup/profile.sh
for dir in ${SBX_REPO_DIRS:-}; do
  [ -d "$dir" ] || continue
  name=$(basename "$dir")
  case " ${SBX_OWN_SETUP:-} " in
    *" $name "*) [ -f "$dir/.sbxctl/setup.sh" ] && run "repo $name (its own .sbxctl/setup.sh)" "$dir" "$dir/.sbxctl/setup.sh" ;;
  esac
  [ -f "/run/sbx/setup/repo/$name.sh" ] && run "repo $name" "$dir" "/run/sbx/setup/repo/$name.sh"
done
if [ "$ran" = 0 ]; then
  echo "no setup script applies" >>"$log"
  rm -f /var/lib/sbx/setup-status
  echo "sbx-setup: nothing to run"
  exit 0
fi
echo "===== exit $rc" >>"$log"
echo "$rc $(date -u +%FT%TZ)" > /var/lib/sbx/setup-status
exit $rc
