# portless is no longer in the profile: what its boot step left in the sandbox is taken away.
# This runs at the start of a boot, so no proxy of an earlier one is running.
grep -v ' # sbx-portless$' /etc/hosts > /run/sbx/hosts.portless; cat /run/sbx/hosts.portless > /etc/hosts
rm -rf /run/sbx/hosts.portless /var/lib/sbx/portless
# The CA portless put in the system bundle when it started.
ca=/usr/local/share/ca-certificates/portless-ca.crt
if [ -f "$ca" ]; then
  rm -f "$ca"
  update-ca-certificates --fresh >/dev/null 2>&1
fi
exit 0
