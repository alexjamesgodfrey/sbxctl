#!/usr/bin/env bash
# What a sandbox's pod runs, around sbxctl's own command.
#
# A pod's own filesystem is lost when the pod stops; /sbx-disk (an ephemeral EBS volume while awake)
# holds everything written on top of its image (upper/ and docker/). On wake from an S3 snapshot,
# launch.sh streams the archive from the <pod>-snapshot sidecar into /sbx-disk before mounting
# overlayfs. On `sbx sleep` (`--snapshot ID`), self-sleep, or lifetime exit, it streams upper/ and
# docker/ back out to the sidecar. Only /run starts empty, as after a boot.
#
#   launch.sh COMMAND...        restore if asked, mount overlayfs, run COMMAND, upload exit snapshot
#   launch.sh --in COMMAND...   run COMMAND inside the mounted filesystem
#   launch.sh --snapshot ID     stream /sbx-disk/upper and /sbx-disk/docker to the snapshot sidecar
set -u

DISK=/sbx-disk
ROOT=/sbx-root
# In the pod's own /run, which is not the sandbox's (never bind-mounted into $ROOT).
READY=/run/sbx-root-ready
FAILED=/run/sbx-root-failed

if [ "${1:-}" = "--in" ]; then
  shift
  tries=0
  until [ -e "$READY" ]; do
    if [ -e "$FAILED" ]; then
      cat "$FAILED" >&2
      exit 70
    fi
    tries=$((tries + 1))
    [ "$tries" -gt 12000 ] && { echo "sbx: this sandbox's filesystem was never mounted" >&2; exit 70; }
    sleep 0.05
  done
  exec chroot "$ROOT" "$@"
fi

die() {
  echo "sbx: $*" >&2
  echo "sbx: $*" > "$FAILED"
  exit 70
}

_sbx_http_health() {
  local url="$1"
  if command -v curl >/dev/null 2>&1; then
    curl -fsS --connect-timeout 2 --max-time 5 "$url" >/dev/null 2>&1
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c 'import sys, urllib.request
with urllib.request.urlopen(sys.argv[1], timeout=5) as r:
    sys.exit(0 if r.status == 200 else 1)' "$url" >/dev/null 2>&1
  else
    return 1
  fi
}

_sbx_http_get() {
  local url="$1" token="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsS --connect-timeout 5 -H "X-Sbx-Snapshot-Token: $token" "$url"
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c 'import sys, urllib.request
req = urllib.request.Request(sys.argv[1], headers={"X-Sbx-Snapshot-Token": sys.argv[2]})
with urllib.request.urlopen(req, timeout=600) as r:
    if r.status >= 300:
        sys.exit(1)
    while True:
        chunk = r.read(262144)
        if not chunk:
            break
        sys.stdout.buffer.write(chunk)
    sys.stdout.buffer.flush()' "$url" "$token"
  else
    return 1
  fi
}

_sbx_http_put() {
  local url="$1" token="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsS --connect-timeout 5 -H "Expect:" -H "X-Sbx-Snapshot-Token: $token" -T - "$url" >/dev/null
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c 'import http.client, sys, urllib.parse
u = urllib.parse.urlsplit(sys.argv[1])
conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=600)
conn.putrequest("PUT", f"{u.path}?{u.query}" if u.query else u.path)
conn.putheader("Host", u.netloc)
conn.putheader("Transfer-Encoding", "chunked")
conn.putheader("X-Sbx-Snapshot-Token", sys.argv[2])
conn.endheaders()
while True:
    chunk = sys.stdin.buffer.read(262144)
    if not chunk:
        break
    conn.send(f"{len(chunk):x}\r\n".encode("ascii") + chunk + b"\r\n")
conn.send(b"0\r\n\r\n")
resp = conn.getresponse()
body = resp.read()
if resp.status >= 300:
    sys.stderr.write(body.decode(errors="replace") + "\n")
    sys.exit(1)' "$url" "$token"
  else
    return 1
  fi
}

_sbx_http_post() {
  local url="$1" token="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsS --connect-timeout 5 -H "X-Sbx-Snapshot-Token: $token" -X POST -d "" "$url" >/dev/null
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c 'import sys, urllib.request
req = urllib.request.Request(sys.argv[1], data=b"", method="POST", headers={"X-Sbx-Snapshot-Token": sys.argv[2], "Content-Length": "0"})
with urllib.request.urlopen(req, timeout=120) as r:
    if r.status >= 300:
        sys.exit(1)' "$url" "$token"
  else
    return 1
  fi
}

_sbx_pick_compression() {
  if command -v zstd >/dev/null 2>&1; then
    echo "zstd"
  else
    echo "gzip"
  fi
}

_sbx_compress() {
  if [ "$1" = "zstd" ]; then
    zstd -T0 -1 -c
  elif command -v pigz >/dev/null 2>&1; then
    pigz -1 -c
  else
    gzip -1 -c
  fi
}

_sbx_decompress() {
  if [ "$1" = "zstd" ]; then
    zstd -d -c
  else
    gzip -d -c
  fi
}

_sbx_find_mkfs() {
  local cand
  for cand in mkfs.ext4 /sbin/mkfs.ext4 /usr/sbin/mkfs.ext4; do
    if command -v "$cand" >/dev/null 2>&1; then
      command -v "$cand"
      return 0
    fi
    if [ -x "$cand" ]; then
      echo "$cand"
      return 0
    fi
  done
  return 1
}

_sbx_upload_snapshot() {
  local snap_id="$1" is_exit="${2:-0}"
  local url token comp exit_q=""
  url=$(cat /run/sbx-nitro/snapshot-url 2>/dev/null || true)
  token=$(cat /run/sbx-snapshot/token 2>/dev/null || true)
  [ -n "$url" ] && [ -n "$token" ] || { echo "sbx: snapshot sidecar config missing" >&2; return 1; }
  [ "$is_exit" = "1" ] && exit_q="&exit=1"
  mkdir -p "$DISK/upper" "$DISK/docker"
  sync

  local SBX_KIND="" SBX_REBASE_REASON="" SBX_NEEDS_MERGE=0 SBX_DOCKER_MODE="" SBX_DOCKER_DIGEST="" SBX_LAYER_COUNT=0
  local plan_out=""
  plan_out=$(python3 /run/sbx-nitro/layer.py plan --disk "$DISK" --meta /run/sbx-nitro/restore-meta.json --shell) || {
    echo "sbx: could not plan snapshot" >&2
    return 1
  }
  eval "$plan_out"

  local -a excludes=(
    "--exclude=upper/tmp/*"
    "--exclude=upper/var/tmp/*"
    "--exclude=upper/var/cache/apt/archives/*.deb"
    "--exclude=upper/var/cache/apt/archives/partial/*"
    "--exclude=upper/var/lib/apt/lists/*"
    "--exclude=upper/var/log/journal/*"
  )

  comp=$(_sbx_pick_compression)
  local upper_src="$DISK"
  local stage=""
  if [ "$SBX_NEEDS_MERGE" = "1" ]; then
    stage="$DISK/.merge-stage-$$"
    rm -rf "$stage"
    mkdir -p "$stage"
    if ! python3 /run/sbx-nitro/layer.py merge --disk "$DISK" --layers-count "$SBX_LAYER_COUNT" --dest "$stage"; then
      rm -rf "$stage"
      echo "sbx: merging snapshot layers failed" >&2
      return 1
    fi
    upper_src="$stage"
  fi

  tar --xattrs --xattrs-include='*' --numeric-owner --warning=no-file-changed --warning=no-file-removed "${excludes[@]}" -cf - -C "$upper_src" upper \
    | _sbx_compress "$comp" \
    | _sbx_http_put "${url}/upload?id=${snap_id}&compression=${comp}&part=upper" "$token"
  local rc=("${PIPESTATUS[@]}")
  [ -n "$stage" ] && rm -rf "$stage"
  local tar_rc="${rc[0]:-1}" comp_rc="${rc[1]:-1}" put_rc="${rc[2]:-1}"
  if { [ "$tar_rc" -ne 0 ] && [ "$tar_rc" -ne 1 ]; } || [ "$comp_rc" -ne 0 ] || [ "$put_rc" -ne 0 ]; then
    _sbx_http_post "${url}/abort?id=${snap_id}" "$token" >/dev/null 2>&1 || true
    echo "sbx: snapshot upper upload failed (tar=$tar_rc compress=$comp_rc upload=$put_rc)" >&2
    return 1
  fi

  if [ "$SBX_DOCKER_MODE" = "new" ]; then
    tar --xattrs --xattrs-include='*' --numeric-owner --warning=no-file-changed --warning=no-file-removed -cf - -C "$DISK" docker \
      | _sbx_compress "$comp" \
      | _sbx_http_put "${url}/upload?id=${snap_id}&compression=${comp}&part=docker" "$token"
    rc=("${PIPESTATUS[@]}")
    tar_rc="${rc[0]:-1}"; comp_rc="${rc[1]:-1}"; put_rc="${rc[2]:-1}"
    if { [ "$tar_rc" -ne 0 ] && [ "$tar_rc" -ne 1 ]; } || [ "$comp_rc" -ne 0 ] || [ "$put_rc" -ne 0 ]; then
      _sbx_http_post "${url}/abort?id=${snap_id}" "$token" >/dev/null 2>&1 || true
      echo "sbx: snapshot docker upload failed (tar=$tar_rc compress=$comp_rc upload=$put_rc)" >&2
      return 1
    fi
  fi

  if ! _sbx_http_post "${url}/commit?id=${snap_id}&kind=${SBX_KIND}&docker=${SBX_DOCKER_MODE}&docker_digest=${SBX_DOCKER_DIGEST}${exit_q}" "$token"; then
    _sbx_http_post "${url}/abort?id=${snap_id}" "$token" >/dev/null 2>&1 || true
    echo "sbx: snapshot commit failed" >&2
    return 1
  fi
}

if [ "${1:-}" = "--snapshot" ]; then
  snap_id="${2:-}"
  [ -n "$snap_id" ] || { echo "sbx: missing snapshot id" >&2; exit 1; }
  [ -e "$READY" ] || { echo "sbx: this sandbox's filesystem was never mounted" >&2; exit 1; }
  _sbx_upload_snapshot "$snap_id" 0 || exit 1
  : > /run/sbx-skip-exit
  exit 0
fi

# A container here has no /dev/fd and friends, which bash needs for <(...).
for pair in fd:/proc/self/fd stdin:/proc/self/fd/0 stdout:/proc/self/fd/1 stderr:/proc/self/fd/2; do
  [ -e "/dev/${pair%%:*}" ] || ln -s "${pair#*:}" "/dev/${pair%%:*}" 2>/dev/null || true
done

mkdir -p "$DISK" "$ROOT" || die "the disk is not writable"

disk_mode=$(cat /run/sbx-nitro/disk-mode 2>/dev/null || echo "ebs")
if [ "$disk_mode" = "ephemeral" ] && [ -d /sbx-disk-backing ]; then
  disk_gib=$(cat /run/sbx-nitro/disk-gib 2>/dev/null || echo "30")
  mkfs_bin=$(_sbx_find_mkfs || true)
  if [ -n "$mkfs_bin" ] && truncate -s "${disk_gib}G" /sbx-disk-backing/disk.img 2>/dev/null \
    && "$mkfs_bin" -q -F -E lazy_itable_init=1,lazy_journal_init=1 /sbx-disk-backing/disk.img >/dev/null 2>&1 \
    && mount -o loop /sbx-disk-backing/disk.img "$DISK" 2>/dev/null; then
    :
  else
    rm -f /sbx-disk-backing/disk.img 2>/dev/null || true
    mount --bind /sbx-disk-backing "$DISK" || die "the disk is not writable"
  fi
fi

lowerdir="/"
if [ -s /run/sbx-nitro/restore-layers.json ]; then
  snap_url=$(cat /run/sbx-nitro/snapshot-url 2>/dev/null || true)
  [ -n "$snap_url" ] && [ -e /run/sbx-snapshot/token ] || die "snapshot sidecar config missing for restore"
  tries=0
  until _sbx_http_health "${snap_url}/health"; do
    tries=$((tries + 1))
    [ "$tries" -gt 900 ] && die "snapshot sidecar did not become ready"
    sleep 0.2
  done
  python3 /run/sbx-nitro/layer.py restore --url "$snap_url" --token-file /run/sbx-snapshot/token --disk "$DISK" --layers-json /run/sbx-nitro/restore-layers.json \
    || die "could not restore snapshot from S3"
  layer_count=$(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1])).get("layers") or []))' /run/sbx-nitro/restore-layers.json 2>/dev/null || echo 0)
  i=0
  while [ "$i" -lt "$layer_count" ]; do
    lowerdir="$DISK/layers/$i/upper:${lowerdir}"
    i=$((i + 1))
  done
elif [ -s /run/sbx-nitro/restore-compression ]; then
  restore_comp=$(cat /run/sbx-nitro/restore-compression)
  snap_url=$(cat /run/sbx-nitro/snapshot-url 2>/dev/null || true)
  snap_token=$(cat /run/sbx-snapshot/token 2>/dev/null || true)
  [ -n "$snap_url" ] && [ -n "$snap_token" ] || die "snapshot sidecar config missing for restore"
  tries=0
  until _sbx_http_health "${snap_url}/health"; do
    tries=$((tries + 1))
    [ "$tries" -gt 900 ] && die "snapshot sidecar did not become ready"
    sleep 0.2
  done
  _sbx_http_get "${snap_url}/restore" "$snap_token" \
    | _sbx_decompress "$restore_comp" \
    | tar --xattrs --xattrs-include='*' --numeric-owner -xf - -C "$DISK"
  rc=("${PIPESTATUS[@]}")
  [ "${rc[0]:-1}" -eq 0 ] && [ "${rc[1]:-1}" -eq 0 ] && [ "${rc[2]:-1}" -eq 0 ] \
    || die "could not restore snapshot from S3 (get=${rc[0]:-1} decompress=${rc[1]:-1} tar=${rc[2]:-1})"
fi

mkdir -p "$DISK/upper" "$DISK/work" "$DISK/docker" || die "the restored disk is missing directories"
mount -t overlay overlay -o "lowerdir=${lowerdir},upperdir=$DISK/upper,workdir=$DISK/work" "$ROOT" || die "could not layer the filesystem over the disk"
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

if [ -e "$READY" ] && [ ! -e /run/sbx-skip-exit ] && [ -s /run/sbx-nitro/snapshot-url ] && [ -s /run/sbx-nitro/exit-id ]; then
  if [ -x "$ROOT/run/sbx/stop.sh" ] && [ ! -e "$ROOT/run/sbx/stopped" ]; then
    timeout 60 chroot "$ROOT" /run/sbx/stop.sh >/dev/null 2>&1 || true
    rm -rf "$ROOT/run/sbx/"* 2>/dev/null || true
    sync
  fi
  snap_url=$(cat /run/sbx-nitro/snapshot-url 2>/dev/null || true)
  if [ -n "$snap_url" ] && _sbx_http_health "${snap_url}/health"; then
    exit_id=$(cat /run/sbx-nitro/exit-id 2>/dev/null || true)
    [ -n "$exit_id" ] && _sbx_upload_snapshot "$exit_id" 1 || true
  fi
fi

exit "$code"
