#!/bin/bash
# The main process of an instance on exe.dev, started by the provider on every wake:
#
#   launch.sh COMMAND [ARG...]
#
# An exe.dev VM has no main process of ours: it runs until something pauses it. sbxctl's contract
# is that an instance lives exactly as long as its main process, and that a sandbox ends that
# process to put itself to sleep. So this runs the command, and when it ends in a sandbox's VM,
# has the VM paused: first the VMs of its sidecars, then itself. It asks exe.dev through an
# integration that holds a key for nothing but that; there is no key in this VM.
#
# /var/lib/sbx-exe/boot (written by the provider) says which instance this is:
#   ROLE=sandbox|sidecar  BOOT=<id of this wake>  VM=<this VM>  PAUSE_URL=<the pause integration>
#   COMPANIONS="<sidecar VMs>"
# /var/lib/sbx-exe/env is the instance's environment; /etc/sbx-image.env is what the image set.
set -u
D=/var/lib/sbx-exe
exec >>/var/log/sbx-exe.log 2>&1
# What a container runtime puts in /dev and exe.dev's init doesn't; bash's <(...) needs /dev/fd.
# The provider makes these when the VM comes up; here again for a VM that booted without it.
[ -e /dev/fd ] || ln -s /proc/self/fd /dev/fd
[ -e /dev/stdin ] || ln -s /proc/self/fd/0 /dev/stdin
[ -e /dev/stdout ] || ln -s /proc/self/fd/1 /dev/stdout
[ -e /dev/stderr ] || ln -s /proc/self/fd/2 /dev/stderr
ROLE=sandbox BOOT= VM= PAUSE_URL= COMPANIONS=
. "$D/boot"
set -a
[ -f /etc/sbx-image.env ] && . /etc/sbx-image.env
[ -f "$D/env" ] && . "$D/env"
set +a
cd /
echo "$(date -u +%FT%TZ) $ROLE $VM boot $BOOT: $1"
# For the provider, looking in from outside: which process the launcher is and in which boot of the
# VM (a pid on the disk says nothing once the VM was booted again), and that an instance has run
# here at all, which is what tells a sandbox from a VM whose creation never finished.
echo "$$ $(cat /proc/sys/kernel/random/boot_id 2>/dev/null)" > "$D/launcher"
: > "$D/launched"

if [ "$ROLE" = sidecar ]; then
  # A sidecar that stops is started again: the sandbox next to it can't.
  while :; do
    "$@"
    echo "$(date -u +%FT%TZ) the sidecar's command ended ($?); starting it again"
    sleep 2
  done
fi

"$@" &
main=$!
echo "$main" > "$D/main.pid"
echo "$BOOT" > "$D/instance"
wait "$main"
echo "$(date -u +%FT%TZ) the main process ended ($?): this instance is over"
rm -f "$D/main.pid"
sync
[ -n "$PAUSE_URL" ] || exit 0
for target in $COMPANIONS "$VM"; do
  # A new integration can take a while to answer; the broker pauses the VM if this never does.
  for _ in $(seq 1 40); do
    python3 /opt/sbx-exe/guest.py pause "$PAUSE_URL" "$target" && break
    sleep 3
  done
done
