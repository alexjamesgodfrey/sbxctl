#!/usr/bin/env bash
# Runs the profile's setup script (uploaded to /run/sbx/setup.sh) with a log and a status record.
# Used at boot and by `sbx setup NAME`.
set -uo pipefail
log=/var/log/sbx-setup.log
{ echo; echo "===== sbx setup $(date -u +%FT%TZ)"; } >>"$log"
# Same environment at boot and from `sbx setup`: the workspace's SBX_* settings.
[ -f /var/lib/sbx/sbx.env ] && { set -a; . /var/lib/sbx/sbx.env; set +a; }
( cd /root && bash /run/sbx/setup.sh ) >>"$log" 2>&1
rc=$?
echo "===== exit $rc" >>"$log"
echo "$rc $(date -u +%FT%TZ)" > /var/lib/sbx/setup-status
exit $rc
