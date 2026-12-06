#!/usr/bin/env bash
# What a sandbox's pod runs, around sbxctl's own command.
#
# A pod's own filesystem is lost when the pod stops; its disk (/sbx-disk, an EBS volume) is not.
# So the sandbox does not live in the pod's filesystem but in one layered over it: the image
# underneath, and on the disk everything written since. A sandbox that sleeps and wakes finds its
# whole filesystem as it left it, as on a provider that snapshots one. Only /run starts empty, as
# after a boot.
#
#   launch.sh COMMAND...        make that filesystem, then run COMMAND in it and exit with its code
#   launch.sh --in COMMAND...   run COMMAND in it, once it is there: how the provider runs commands
set -u

DISK=/sbx-disk
ROOT=/sbx-root
# In the pod's own /run, which is not the sandbox's.
READY=/run/sbx-root-ready

if [ "${1:-}" = "--in" ]; then
  shift
  tries=0
  until [ -e "$READY" ]; do
    tries=$((tries + 1))
    [ "$tries" -gt 1200 ] && { echo "sbx: this sandbox's filesystem was never mounted" >&2; exit 70; }
    sleep 0.05
  done
  exec chroot "$ROOT" "$@"
fi

die() {
  echo "sbx: $*" >&2
  exit 70
}

# A container here has no /dev/fd and friends, which bash needs for <(...).
for pair in fd:/proc/self/fd stdin:/proc/self/fd/0 stdout:/proc/self/fd/1 stderr:/proc/self/fd/2; do
  [ -e "/dev/${pair%%:*}" ] || ln -s "${pair#*:}" "/dev/${pair%%:*}" 2>/dev/null || true
done

mkdir -p "$DISK/upper" "$DISK/work" "$DISK/docker" "$ROOT" || die "the disk is not writable"
mount -t overlay overlay -o "lowerdir=/,upperdir=$DISK/upper,workdir=$DISK/work" "$ROOT" || die "could not layer the filesystem over the disk"
# What is not a file of the image comes along as it is in the pod.
for dir in proc sys dev; do
  mount --rbind "/$dir" "$ROOT/$dir" || die "could not bring /$dir along"
done
mount -t tmpfs -o mode=755 tmpfs "$ROOT/run" || die "could not make /run"
mkdir -p "$ROOT/run/sbx-nitro" && mount --bind /run/sbx-nitro "$ROOT/run/sbx-nitro" || die "could not bring /run/sbx-nitro along"
# The cluster writes these three for the pod.
for file in hosts resolv.conf hostname; do
  [ -e "/etc/$file" ] && { mount --bind "/etc/$file" "$ROOT/etc/$file" || die "could not bring /etc/$file along"; }
done
# Docker keeps layered filesystems of its own, which can't sit on this one: straight on the disk.
mkdir -p "$ROOT/var/lib/docker" && mount --bind "$DISK/docker" "$ROOT/var/lib/docker" || die "could not mount Docker's directory"

# The egress proxy's certificate for this boot, never its key. One from an earlier boot goes.
trusted="$ROOT/usr/local/share/ca-certificates/sbx-nitro-egress.crt"
if [ -s /run/sbx-nitro/egress-ca.crt ]; then
  mkdir -p "${trusted%/*}" && cp /run/sbx-nitro/egress-ca.crt "$trusted"
  chroot "$ROOT" update-ca-certificates >/dev/null 2>&1 || true
elif [ -e "$trusted" ]; then
  rm -f "$trusted"
  chroot "$ROOT" update-ca-certificates --fresh >/dev/null 2>&1 || true
fi

# The sidecars, and the domains the egress proxy answers for, by name.
if [ -s /run/sbx-nitro/hosts ]; then
  { grep -v '# sbx-nitro$' /etc/hosts; cat /run/sbx-nitro/hosts; } > /run/sbx-hosts 2>/dev/null
  cat /run/sbx-hosts > /etc/hosts 2>/dev/null || true
fi

: > "$READY"

child=""
trap '[ -n "$child" ] && kill -TERM "$child" 2>/dev/null || true' TERM INT
chroot "$ROOT" "$@" &
child=$!
wait "$child"
code=$?
# A signal ends `wait` before the command has ended: what it writes on its way out is kept too.
while kill -0 "$child" 2>/dev/null; do
  wait "$child"
  code=$?
done
sync
exit "$code"
