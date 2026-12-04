#!/usr/bin/env bash
# Entrypoint wrapper for AWS Nitro Sandboxes (EKS, ECS, EC2).
# Runs inside the sandbox microVM before sbxctl's main runner command:
#   1. Ensures /dev/{fd,stdin,stdout,stderr} symlinks exist (needed by bash process substitution).
#   2. Persists mutable state directories (/work, /root, /home, /var/lib/sbx, /var/lib/docker,
#      /var/log, /etc/tailscale, /etc/ssh) onto /sbx-disk/persist so EBS/ext4 snapshots preserve them.
#   3. Trusts the public egress CA certificate (never the key) if provided at /run/sbx-nitro/egress-ca.crt.
#   4. Installs /run/sbx-nitro/hosts entries (# sbx-nitro) into /etc/hosts for sidecars and egress.
#   5. Runs the sbxctl main command (`"$@"`), forwards TERM/INT, and flushes disk (`sync`) on exit.
set -u

for pair in "fd:/proc/self/fd" "stdin:/proc/self/fd/0" "stdout:/proc/self/fd/1" "stderr:/proc/self/fd/2"; do
  name="${pair%%:*}"
  target="${pair#*:}"
  [ -e "/dev/$name" ] || ln -s "$target" "/dev/$name" 2>/dev/null || true
done

if [ -d /sbx-disk ] || mkdir -p /sbx-disk 2>/dev/null; then
  PERSIST_ROOT="/sbx-disk/persist"
  mkdir -p "$PERSIST_ROOT" 2>/dev/null || true

  persist_dir() {
    local target="$1"
    local rel="${target#/}"
    local store="$PERSIST_ROOT/$rel"
    local marker="$store/.sbx-persist-init"

    if [ ! -e "$marker" ]; then
      mkdir -p "$store"
      if [ -d "$target" ] && [ ! -L "$target" ]; then
        cp -a "$target/." "$store/" 2>/dev/null || true
      fi
      touch "$marker" 2>/dev/null || true
    fi

    mkdir -p "$(dirname "$target")" "$target" 2>/dev/null || true
    if mountpoint -q "$target" 2>/dev/null; then
      return 0
    fi
    if mount --bind "$store" "$target" 2>/dev/null; then
      return 0
    fi
    # Fallback when CAP_SYS_ADMIN / mount is disallowed inside an unprivileged sandbox.
    if [ ! -L "$target" ]; then
      rm -rf "$target" 2>/dev/null || true
      ln -s "$store" "$target" 2>/dev/null || true
    fi
  }

  for dir in /work /root /home /var/lib/sbx /var/lib/docker /var/log /etc/tailscale /etc/ssh; do
    persist_dir "$dir"
  done
fi

if [ -s /run/sbx-nitro/egress-ca.crt ]; then
  mkdir -p /usr/local/share/ca-certificates
  cp /run/sbx-nitro/egress-ca.crt /usr/local/share/ca-certificates/sbx-nitro-egress.crt
  update-ca-certificates >/dev/null 2>&1 || true
fi

if [ -f /run/sbx-nitro/hosts ]; then
  if [ -f /etc/hosts ]; then
    grep -v '# sbx-nitro$' /etc/hosts > /etc/hosts.sbx-tmp 2>/dev/null || true
    cat /etc/hosts.sbx-tmp > /etc/hosts 2>/dev/null || true
    rm -f /etc/hosts.sbx-tmp
  fi
  cat /run/sbx-nitro/hosts >> /etc/hosts 2>/dev/null || true
fi

child=""
forward_signal() {
  if [ -n "$child" ]; then
    kill -TERM "$child" 2>/dev/null || true
  fi
}
trap forward_signal TERM INT

"$@" &
child=$!
wait "$child"
code=$?
sync || true
exit "$code"
