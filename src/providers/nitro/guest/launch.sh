#!/usr/bin/env bash
# What a sandbox's pod runs, around sbxctl's own command. A pod's root filesystem is lost when the
# pod stops; its disk (/sbx-disk, an EBS volume) is not. So the places where work and installed
# tools live are kept on the disk and mounted where programs expect them:
#
#   launch.sh COMMAND...   mount them, trust the egress proxy's certificate, name the sidecars,
#                          then run COMMAND and exit with its code
#   launch.sh --save       write to the disk what is not kept there as it changes (the accounts)
#
# A sandbox that sleeps and wakes therefore keeps these directories and the accounts made in it,
# and gets everything else from its image again.
set -u

DISK=/sbx-disk/persist
KEPT="/work /root /home /opt /usr/local /var/lib/sbx /var/lib/docker /var/lib/tailscale /var/log /etc/ssh /etc/sudoers.d /etc/tailscale"
ACCOUNTS="passwd group shadow gshadow"

save() {
  mkdir -p "$DISK/.accounts" || return 1
  for f in $ACCOUNTS; do [ -f "/etc/$f" ] && cp -p "/etc/$f" "$DISK/.accounts/$f"; done
  sync
}

if [ "${1:-}" = "--save" ]; then
  save
  exit
fi

# A container here has no /dev/fd and friends, which bash needs for <(...).
for pair in fd:/proc/self/fd stdin:/proc/self/fd/0 stdout:/proc/self/fd/1 stderr:/proc/self/fd/2; do
  [ -e "/dev/${pair%%:*}" ] || ln -s "${pair#*:}" "/dev/${pair%%:*}" 2>/dev/null || true
done

keep() {
  local target="$1" store="$DISK${1}" seen="$DISK/.kept${1//\//_}"
  # First boot: the disk starts with what the image has there.
  if [ ! -e "$seen" ]; then
    mkdir -p "$store" "$DISK/.kept"
    [ -d "$target" ] && [ ! -L "$target" ] && cp -a "$target/." "$store/" 2>/dev/null
    touch "$seen"
  fi
  mkdir -p "$target" 2>/dev/null || true
  mountpoint -q "$target" 2>/dev/null && return 0
  mount --bind "$store" "$target" 2>/dev/null && return 0
  # Where mounting is not allowed, a link does for most programs.
  [ -L "$target" ] || { rm -rf "$target" && ln -s "$store" "$target"; } 2>/dev/null || true
}

if mkdir -p "$DISK" 2>/dev/null; then
  for dir in $KEPT; do keep "$dir"; done
  for f in $ACCOUNTS; do [ -f "$DISK/.accounts/$f" ] && cat "$DISK/.accounts/$f" > "/etc/$f"; done
fi

# The certificate only: the proxy's key never comes here.
if [ -s /run/sbx-nitro/egress-ca.crt ]; then
  mkdir -p /usr/local/share/ca-certificates
  cp /run/sbx-nitro/egress-ca.crt /usr/local/share/ca-certificates/sbx-nitro-egress.crt
  update-ca-certificates >/dev/null 2>&1 || true
fi

if [ -s /run/sbx-nitro/hosts ]; then
  { grep -v '# sbx-nitro$' /etc/hosts; cat /run/sbx-nitro/hosts; } > /etc/hosts.sbx-tmp 2>/dev/null
  cat /etc/hosts.sbx-tmp > /etc/hosts 2>/dev/null || true
  rm -f /etc/hosts.sbx-tmp
fi

child=""
trap '[ -n "$child" ] && kill -TERM "$child" 2>/dev/null || true' TERM INT
"$@" &
child=$!
wait "$child"
code=$?
# A signal ends `wait` before the command has ended: what it writes on its way out is kept too.
while kill -0 "$child" 2>/dev/null; do
  wait "$child"
  code=$?
done
save
exit "$code"
