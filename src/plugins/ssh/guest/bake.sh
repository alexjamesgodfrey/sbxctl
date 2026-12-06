# People's accounts: whoever baked the image has one here, with their key. An image has none;
# each person gets theirs when they first connect to a sandbox made from it.
for person in $(getent group sbx | cut -d: -f4 | tr ',' ' '); do
  pkill -KILL -u "$person" 2>/dev/null
  userdel -r "$person" >/dev/null 2>&1 || userdel "$person" || exit 1
  rm -rf "/home/$person" "/etc/sudoers.d/sbx-$person"
done
[ -z "$(getent group sbx | cut -d: -f4)" ] || { echo "accounts are left: $(getent group sbx | cut -d: -f4)"; exit 1; }
# Sockets that led to people's own machines.
rm -rf /run/sbx-lend
# The host keys are a sandbox's own: the boot step makes them when there are none.
rm -f /etc/ssh/ssh_host_*
exit 0
