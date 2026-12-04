#!/usr/bin/env bash
# Entrypoint wrapper for AWS Nitro Sandboxes (EKS, ECS, EC2).
# Runs inside the sandbox microVM before sbxctl's main runner command:
#   1. Ensures /dev/{fd,stdin,stdout,stderr} symlinks exist (needed by bash process substitution).
#   2. Restores an optional S3 presigned snapshot tarball (`SBX_SNAPSHOT_GET_URL`) into /sbx-disk
#      and unsets presigned URL environment variables before running user commands.
#   3. Persists mutable state directories (/work, /root, /home, /var/lib/sbx, /var/lib/docker,
#      /var/log, /etc/tailscale, /etc/ssh) onto /sbx-disk/persist so EBS/ext4/S3 snapshots keep them.
#   4. Trusts the public egress CA certificate (never the key) if provided at /run/sbx-nitro/egress-ca.crt.
#   5. Installs /run/sbx-nitro/hosts entries (# sbx-nitro) into /etc/hosts for sidecars and egress.
#   6. Runs the sbxctl main command (`"$@"`), forwards TERM/INT, flushes disk (`sync`), and
#      uploads an optional self-sleep exit snapshot (`SBX_EXIT_SNAPSHOT_PUT_URL`) on exit.
set -u

_SBX_SNAP_GET="${SBX_SNAPSHOT_GET_URL:-}"
_SBX_EXIT_PUT="${SBX_EXIT_SNAPSHOT_PUT_URL:-}"
unset SBX_SNAPSHOT_GET_URL SBX_EXIT_SNAPSHOT_PUT_URL

_sbx_http_get() {
  local url="$1" dest="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 2 -o "$dest" "$url"
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c '
import sys, urllib.request
with urllib.request.urlopen(sys.argv[1], timeout=300) as r, open(sys.argv[2], "wb") as f:
    while True:
        chunk = r.read(1048576)
        if not chunk:
            break
        f.write(chunk)
' "$url" "$dest"
  else
    return 1
  fi
}

_sbx_http_put() {
  local url="$1" src="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 2 -X PUT -T "$src" "$url"
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c '
import sys, urllib.request
with open(sys.argv[2], "rb") as f:
    data = f.read()
req = urllib.request.Request(sys.argv[1], data=data, method="PUT", headers={"Content-Length": str(len(data))})
with urllib.request.urlopen(req, timeout=300) as r:
    if r.status >= 300:
        sys.exit(1)
' "$url" "$src"
  else
    return 1
  fi
}

for pair in "fd:/proc/self/fd" "stdin:/proc/self/fd/0" "stdout:/proc/self/fd/1" "stderr:/proc/self/fd/2"; do
  name="${pair%%:*}"
  target="${pair#*:}"
  [ -e "/dev/$name" ] || ln -s "$target" "/dev/$name" 2>/dev/null || true
done

if [ -d /sbx-disk ] || mkdir -p /sbx-disk 2>/dev/null; then
  if [ -n "$_SBX_SNAP_GET" ]; then
    if _sbx_http_get "$_SBX_SNAP_GET" /tmp/.sbx-snap-in.tar.gz 2>/dev/null; then
      tar -xzf /tmp/.sbx-snap-in.tar.gz -C /sbx-disk 2>/dev/null || true
    fi
    rm -f /tmp/.sbx-snap-in.tar.gz
  fi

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

if [ -n "$_SBX_EXIT_PUT" ] && [ ! -f /run/sbx-nitro/skip-exit-snapshot ] && [ -d /sbx-disk/persist ]; then
  if tar -czf /tmp/.sbx-snap-out.tar.gz -C /sbx-disk persist 2>/dev/null; then
    _sbx_http_put "$_SBX_EXIT_PUT" /tmp/.sbx-snap-out.tar.gz 2>/dev/null || true
  fi
  rm -f /tmp/.sbx-snap-out.tar.gz
fi

exit "$code"
