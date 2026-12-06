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
#
# A sandbox made from a baked image (`sbx image bake`) has the effects of the scripts that ran
# when it was baked. Its first run skips exactly those: a script with the same content as one that
# succeeded then (/var/lib/sbx/baked-setup). One that is new or has changed since runs.
set -uo pipefail
log=/var/log/sbx-setup.log
{ echo; echo "===== sbx setup $(date -u +%FT%TZ)"; } >>"$log"
# Same environment at boot and from `sbx setup`: the sandbox's SBX_* settings.
[ -f /var/lib/sbx/sbx.env ] && { set -a; . /var/lib/sbx/sbx.env; set +a; }
rc=0
ran=0
baked=/var/lib/sbx/baked-setup
done_now=/var/lib/sbx/setup-ran
: > "$done_now.new"
run() {  # LABEL DIR SCRIPT
  local sum r
  sum=$(sha256sum "$3" | cut -d' ' -f1)
  ran=$((ran + 1))
  if grep -qxF "$sum" "$baked" 2>/dev/null; then
    echo "----- $1: ran when this sandbox's image was baked, and is unchanged: not run again" >>"$log"
    echo "$sum" >> "$done_now.new"
    return
  fi
  echo "----- $1" >>"$log"
  ( cd "$2" && bash "$3" ) >>"$log" 2>&1
  r=$?
  echo "----- $1: exit $r" >>"$log"
  if [ $r -eq 0 ]; then echo "$sum" >> "$done_now.new"; else rc=$r; fi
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
rm -f "$baked"
mv "$done_now.new" "$done_now"
if [ "$ran" = 0 ]; then
  echo "no setup script applies" >>"$log"
  rm -f /var/lib/sbx/setup-status "$done_now"
  echo "sbx-setup: nothing to run"
  exit 0
fi
echo "===== exit $rc" >>"$log"
echo "$rc $(date -u +%FT%TZ)" > /var/lib/sbx/setup-status
exit $rc
