#!/usr/bin/env bash
# What a sandbox's pod runs, around sbxctl's own command.
#
# A pod's own filesystem is lost when the pod stops; /sbx-disk (ephemeral local disk by default,
# or an opt-in ephemeral EBS volume) holds everything written on top of its image (upper/ and
# docker/). On wake from an S3 snapshot, launch.sh restores layers into /sbx-disk (via Tier 2
# node-local blob cache, direct presigned S3, or sidecar proxy fallback) before mounting
# overlayfs. On `sbx sleep` (`--snapshot ID`), self-sleep, or lifetime exit, it archives upper/
# and docker/ directly to S3 + node cache via presigned URLs (or proxy fallback).
#
#   launch.sh COMMAND...        restore if asked, mount overlayfs, run COMMAND, upload exit snapshot
#   launch.sh --in COMMAND...   run COMMAND inside the mounted filesystem
#   launch.sh --snapshot ID     stream /sbx-disk/upper and /sbx-disk/docker to S3/sidecar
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
    [ "$tries" -gt 60000 ] && { echo "sbx: this sandbox's filesystem was never mounted" >&2; exit 70; }
    sleep 0.01
  done
  exec chroot "$ROOT" "$@"
fi

sync_egress_ca() {
  python3 - "$1" "${2:-}" <<'SBX_SYNC_CA'
import os, re, subprocess, sys

root = sys.argv[1]
src = sys.argv[2] if len(sys.argv) > 2 else ""
trusted = os.path.join(root, "usr", "local", "share", "ca-certificates", "sbx-nitro-egress.crt")
certs_dir = os.path.join(root, "etc", "ssl", "certs")
bundle = os.path.join(certs_dir, "ca-certificates.crt")
pem_link = os.path.join(certs_dir, "sbx-nitro-egress.pem")

if not os.path.isfile(bundle):
    sys.exit(1)

old_pem = ""
if os.path.isfile(trusted):
    with open(trusted, "r", encoding="utf-8", errors="ignore") as f:
        old_pem = f.read().strip()

new_pem = ""
if src and os.path.isfile(src):
    with open(src, "r", encoding="utf-8") as f:
        new_pem = f.read().strip()

with open(bundle, "r", encoding="utf-8", errors="ignore") as f:
    text = f.read()

cleaned = re.sub(r"\n?# BEGIN sbx-nitro-egress\r?\n.*?# END sbx-nitro-egress\r?\n?", "\n", text, flags=re.S)
if old_pem:
    cleaned = cleaned.replace(old_pem + "\n", "").replace(old_pem, "")
cleaned = cleaned.rstrip("\n")
cleaned = (cleaned + "\n") if cleaned else ""

for entry in os.listdir(certs_dir):
    p = os.path.join(certs_dir, entry)
    if os.path.islink(p):
        try:
            target = os.readlink(p)
        except OSError:
            continue
        if target == "sbx-nitro-egress.pem" or target.endswith("/sbx-nitro-egress.pem"):
            os.unlink(p)

if new_pem:
    tdir = os.path.dirname(trusted)
    os.makedirs(tdir, exist_ok=True)
    tmp_t = os.path.join(tdir, f".sbx-nitro-egress.{os.getpid()}.tmp")
    with open(tmp_t, "w", encoding="utf-8") as f:
        f.write(new_pem + "\n")
    os.chmod(tmp_t, 0o644)
    os.replace(tmp_t, trusted)

    h = subprocess.run(["openssl", "x509", "-noout", "-subject_hash", "-in", trusted], check=True, capture_output=True, text=True).stdout.strip()
    if not h:
        sys.exit(1)
    if os.path.lexists(pem_link):
        os.unlink(pem_link)
    os.symlink(os.path.relpath(trusted, certs_dir), pem_link)
    n = 0
    while os.path.lexists(os.path.join(certs_dir, f"{h}.{n}")):
        n += 1
    os.symlink("sbx-nitro-egress.pem", os.path.join(certs_dir, f"{h}.{n}"))
    cleaned += f"\n# BEGIN sbx-nitro-egress\n{new_pem}\n# END sbx-nitro-egress\n"
else:
    if os.path.lexists(trusted):
        os.unlink(trusted)
    if os.path.lexists(pem_link):
        os.unlink(pem_link)

tmp_b = os.path.join(certs_dir, f".ca-certificates.{os.getpid()}.tmp")
with open(tmp_b, "w", encoding="utf-8") as f:
    f.write(cleaned)
os.chmod(tmp_b, 0o644)
os.replace(tmp_b, bundle)
SBX_SYNC_CA
}

if [ "${1:-}" = "--sync-ca" ]; then
  shift
  sync_egress_ca "${1:?missing root}" "${2:-}"
  exit $?
fi

die() {
  echo "sbx: $*" >&2
  echo "sbx: $*" > "$FAILED"
  exit 70
}

_sbx_now_ms() {
  local ms
  ms=$(date +%s%3N 2>/dev/null || true)
  if [[ "$ms" =~ ^[0-9]+$ ]]; then
    echo "$ms"
  else
    echo "$(($(date +%s) * 1000))"
  fi
}

_sbx_timing() {
  echo "sbx-timing: $*" >&2
  if [ "$$" -ne 1 ] && [ -w /proc/1/fd/2 ]; then
    echo "sbx-timing: $*" > /proc/1/fd/2 2>/dev/null || true
  fi
}

_sbx_http_health() {
  local url="$1"
  if command -v curl >/dev/null 2>&1; then
    curl -fsS --connect-timeout 1 --max-time 3 "$url" >/dev/null 2>&1
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c 'import sys, urllib.request
with urllib.request.urlopen(sys.argv[1], timeout=3) as r:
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
    zstd -d -T0 -c
  elif command -v pigz >/dev/null 2>&1; then
    pigz -d -c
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
  local t_total_start t_step
  local sync_ms=0 plan_ms=0 merge_ms=0 upload_upper_ms=0 upload_docker_ms=0 commit_ms=0 total_ms=0
  t_total_start=$(_sbx_now_ms)

  url=$(cat /run/sbx-nitro/snapshot-url 2>/dev/null || true)
  token=$(cat /run/sbx-snapshot/token 2>/dev/null || true)
  [ -n "$url" ] && [ -n "$token" ] && [ -s /run/sbx-snapshot/token ] || { echo "sbx: snapshot sidecar config missing" >&2; return 1; }
  [ "$is_exit" = "1" ] && exit_q="&exit=1"
  mkdir -p "$DISK/upper" "$DISK/docker"

  local disk_mode
  disk_mode=$(cat /run/sbx-nitro/disk-mode 2>/dev/null || echo "ebs")
  if [ "$disk_mode" != "ephemeral" ]; then
    t_step=$(_sbx_now_ms)
    sync
    sync_ms=$(( $(_sbx_now_ms) - t_step ))
  fi

  local SBX_KIND="" SBX_REBASE_REASON="" SBX_NEEDS_MERGE=0 SBX_DOCKER_MODE="" SBX_DOCKER_DIGEST=""
  local plan_out=""
  t_step=$(_sbx_now_ms)
  plan_out=$(python3 /run/sbx-nitro/layer.py plan --disk "$DISK" --meta /run/sbx-nitro/restore-meta.json --shell) || {
    echo "sbx: could not plan snapshot" >&2
    return 1
  }
  eval "$plan_out"
  plan_ms=$(( $(_sbx_now_ms) - t_step ))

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
    t_step=$(_sbx_now_ms)
    if ! python3 /run/sbx-nitro/layer.py merge --disk "$DISK" --dest "$stage"; then
      rm -rf "$stage"
      echo "sbx: merging base and delta failed" >&2
      return 1
    fi
    merge_ms=$(( $(_sbx_now_ms) - t_step ))
    upper_src="$stage"
  fi

  t_step=$(_sbx_now_ms)
  tar --xattrs --xattrs-include='*' --numeric-owner --warning=no-file-changed --warning=no-file-removed "${excludes[@]}" -cf - -C "$upper_src" upper \
    | _sbx_compress "$comp" \
    | python3 /run/sbx-nitro/layer.py upload --url "$url" --token-file /run/sbx-snapshot/token --id "$snap_id" --compression "$comp" --part upper
  local rc=("${PIPESTATUS[@]}")
  upload_upper_ms=$(( $(_sbx_now_ms) - t_step ))
  [ -n "$stage" ] && rm -rf "$stage"
  local tar_rc="${rc[0]:-1}" comp_rc="${rc[1]:-1}" put_rc="${rc[2]:-1}"
  if { [ "$tar_rc" -ne 0 ] && [ "$tar_rc" -ne 1 ]; } || [ "$comp_rc" -ne 0 ] || [ "$put_rc" -ne 0 ]; then
    _sbx_http_post "${url}/abort?id=${snap_id}" "$token" >/dev/null 2>&1 || true
    echo "sbx: snapshot upper upload failed (tar=$tar_rc compress=$comp_rc upload=$put_rc)" >&2
    return 1
  fi

  if [ "$SBX_DOCKER_MODE" = "new" ]; then
    t_step=$(_sbx_now_ms)
    tar --xattrs --xattrs-include='*' --numeric-owner --warning=no-file-changed --warning=no-file-removed -cf - -C "$DISK" docker \
      | _sbx_compress "$comp" \
      | python3 /run/sbx-nitro/layer.py upload --url "$url" --token-file /run/sbx-snapshot/token --id "$snap_id" --compression "$comp" --part docker
    rc=("${PIPESTATUS[@]}")
    upload_docker_ms=$(( $(_sbx_now_ms) - t_step ))
    tar_rc="${rc[0]:-1}"; comp_rc="${rc[1]:-1}"; put_rc="${rc[2]:-1}"
    if { [ "$tar_rc" -ne 0 ] && [ "$tar_rc" -ne 1 ]; } || [ "$comp_rc" -ne 0 ] || [ "$put_rc" -ne 0 ]; then
      _sbx_http_post "${url}/abort?id=${snap_id}" "$token" >/dev/null 2>&1 || true
      echo "sbx: snapshot docker upload failed (tar=$tar_rc compress=$comp_rc upload=$put_rc)" >&2
      return 1
    fi
  fi

  t_step=$(_sbx_now_ms)
  if ! _sbx_http_post "${url}/commit?id=${snap_id}&kind=${SBX_KIND}&docker=${SBX_DOCKER_MODE}&docker_digest=${SBX_DOCKER_DIGEST}${exit_q}" "$token"; then
    _sbx_http_post "${url}/abort?id=${snap_id}" "$token" >/dev/null 2>&1 || true
    echo "sbx: snapshot commit failed" >&2
    return 1
  fi
  commit_ms=$(( $(_sbx_now_ms) - t_step ))
  total_ms=$(( $(_sbx_now_ms) - t_total_start ))
  _sbx_timing "phase=snapshot id=$snap_id exit=$is_exit kind=$SBX_KIND reason=$SBX_REBASE_REASON comp=$comp sync_ms=$sync_ms plan_ms=$plan_ms merge_ms=$merge_ms upload_upper_ms=$upload_upper_ms upload_docker_ms=$upload_docker_ms commit_ms=$commit_ms total_ms=$total_ms"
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

t_boot_start=$(_sbx_now_ms)
mkfs_ms=0
health_wait_ms=0
health_tries=0
restore_ms=0
overlay_ms=0

mkdir -p "$DISK" "$ROOT" || die "the disk is not writable"

disk_mode=$(cat /run/sbx-nitro/disk-mode 2>/dev/null || echo "ebs")
if [ "$disk_mode" = "ephemeral" ] && [ -d /sbx-disk-backing ]; then
  disk_gib=$(cat /run/sbx-nitro/disk-gib 2>/dev/null || echo "30")
  mkfs_bin=$(_sbx_find_mkfs || true)
  t_mkfs=$(_sbx_now_ms)
  if [ -n "$mkfs_bin" ] && truncate -s "${disk_gib}G" /sbx-disk-backing/disk.img 2>/dev/null \
    && "$mkfs_bin" -q -F -O ^has_journal -E lazy_itable_init=1 /sbx-disk-backing/disk.img >/dev/null 2>&1 \
    && mount -o loop,noatime /sbx-disk-backing/disk.img "$DISK" 2>/dev/null; then
    mkfs_ms=$(( $(_sbx_now_ms) - t_mkfs ))
  else
    rm -f /sbx-disk-backing/disk.img 2>/dev/null || true
    mount --bind /sbx-disk-backing "$DISK" || die "the disk is not writable"
    mkfs_ms=$(( $(_sbx_now_ms) - t_mkfs ))
  fi
fi

lowerdir="/"
if [ -s /run/sbx-nitro/restore.json ]; then
  snap_url=$(cat /run/sbx-nitro/snapshot-url 2>/dev/null || true)
  [ -n "$snap_url" ] && [ -e /run/sbx-snapshot/token ] || die "snapshot sidecar config missing for restore"
  t_health=$(_sbx_now_ms)
  until _sbx_http_health "${snap_url}/health"; do
    health_tries=$((health_tries + 1))
    [ "$health_tries" -gt 3600 ] && die "snapshot sidecar did not become ready"
    sleep 0.05
  done
  health_wait_ms=$(( $(_sbx_now_ms) - t_health ))
  t_restore=$(_sbx_now_ms)
  python3 /run/sbx-nitro/layer.py restore --url "$snap_url" --token-file /run/sbx-snapshot/token --disk "$DISK" --restore-json /run/sbx-nitro/restore.json \
    || die "could not restore snapshot from S3"
  restore_ms=$(( $(_sbx_now_ms) - t_restore ))
  [ -d "$DISK/base/upper" ] && lowerdir="$DISK/base/upper:/"
elif [ -s /run/sbx-nitro/restore-compression ]; then
  restore_comp=$(cat /run/sbx-nitro/restore-compression)
  snap_url=$(cat /run/sbx-nitro/snapshot-url 2>/dev/null || true)
  snap_token=$(cat /run/sbx-snapshot/token 2>/dev/null || true)
  [ -n "$snap_url" ] && [ -n "$snap_token" ] || die "snapshot sidecar config missing for restore"
  t_health=$(_sbx_now_ms)
  until _sbx_http_health "${snap_url}/health"; do
    health_tries=$((health_tries + 1))
    [ "$health_tries" -gt 3600 ] && die "snapshot sidecar did not become ready"
    sleep 0.05
  done
  health_wait_ms=$(( $(_sbx_now_ms) - t_health ))
  t_restore=$(_sbx_now_ms)
  _sbx_http_get "${snap_url}/restore" "$snap_token" \
    | _sbx_decompress "$restore_comp" \
    | tar --xattrs --xattrs-include='*' --numeric-owner -xf - -C "$DISK"
  rc=("${PIPESTATUS[@]}")
  restore_ms=$(( $(_sbx_now_ms) - t_restore ))
  [ "${rc[0]:-1}" -eq 0 ] && [ "${rc[1]:-1}" -eq 0 ] && [ "${rc[2]:-1}" -eq 0 ] \
    || die "could not restore snapshot from S3 (get=${rc[0]:-1} decompress=${rc[1]:-1} tar=${rc[2]:-1})"
fi

t_overlay=$(_sbx_now_ms)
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
if [ -s /run/sbx-nitro/egress-ca.crt ] || [ -e "$trusted" ]; then
  if ! sync_egress_ca "$ROOT" /run/sbx-nitro/egress-ca.crt 2>/dev/null; then
    if [ -s /run/sbx-nitro/egress-ca.crt ]; then
      mkdir -p "${trusted%/*}" && cp /run/sbx-nitro/egress-ca.crt "$trusted"
      chroot "$ROOT" update-ca-certificates >/dev/null 2>&1 || true
    elif [ -e "$trusted" ]; then
      rm -f "$trusted"
      chroot "$ROOT" update-ca-certificates --fresh >/dev/null 2>&1 || true
    fi
  fi
fi

# The sidecars, and the domains the egress proxy answers for, by name.
if [ -s /run/sbx-nitro/hosts ]; then
  { grep -v '# sbx-nitro$' /etc/hosts; cat /run/sbx-nitro/hosts; } > /run/sbx-hosts 2>/dev/null
  cat /run/sbx-hosts > /etc/hosts 2>/dev/null || true
fi

overlay_ms=$(( $(_sbx_now_ms) - t_overlay ))
: > "$READY"
boot_ready_ms=$(( $(_sbx_now_ms) - t_boot_start ))
_sbx_timing "phase=boot mkfs_ms=$mkfs_ms health_wait_ms=$health_wait_ms health_tries=$health_tries restore_ms=$restore_ms overlay_ms=$overlay_ms boot_ready_ms=$boot_ready_ms"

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
[ "$disk_mode" != "ephemeral" ] && sync

if [ -e "$READY" ] && [ ! -e /run/sbx-skip-exit ] && [ -s /run/sbx-nitro/snapshot-url ] && [ -s /run/sbx-nitro/exit-id ]; then
  snap_url=$(cat /run/sbx-nitro/snapshot-url 2>/dev/null || true)
  if [ -n "$snap_url" ] && _sbx_http_health "${snap_url}/health"; then
    if [ -x "$ROOT/run/sbx/stop.sh" ] && [ ! -e "$ROOT/run/sbx/stopped" ]; then
      timeout 60 chroot "$ROOT" /run/sbx/stop.sh >/dev/null 2>&1 || true
      rm -rf "$ROOT/run/sbx/"* 2>/dev/null || true
      [ "$disk_mode" != "ephemeral" ] && sync
    fi
    exit_id=$(cat /run/sbx-nitro/exit-id 2>/dev/null || true)
    [ -n "$exit_id" ] && _sbx_upload_snapshot "$exit_id" 1 || true
  fi
fi

exit "$code"
