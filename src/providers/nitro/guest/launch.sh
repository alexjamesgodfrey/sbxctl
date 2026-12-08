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
#   launch.sh [--stop-first] --snapshot ID
#                               stop guest services (if --stop-first) and stream /sbx-disk/upper + docker
#   launch.sh --restore DISK RESTORE_JSON SNAP_URL TOKEN_FILE [LAYER_PY]
#                               restore layers using fast cache path with layer.py fallback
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
  echo "sbx: $*" > "$FAILED" 2>/dev/null || true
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

_sbx_stream_cache_part() {
  local part="$1" cache_url="$2" comp="$3" size_bytes="$4" target_dir="$5"
  local t_p0 total_p_ms rc
  t_p0=$(_sbx_now_ms)
  mkdir -p "$target_dir"
  curl -fsS --connect-timeout 2 --speed-limit 1 --speed-time 30 --max-time 180 "$cache_url" 2>/dev/null \
    | _sbx_decompress "$comp" \
    | tar --xattrs --xattrs-include='*' --numeric-owner -xf - -C "$target_dir"
  rc=("${PIPESTATUS[@]}")
  [ "${rc[0]:-1}" -eq 0 ] && [ "${rc[1]:-1}" -eq 0 ] && [ "${rc[2]:-1}" -eq 0 ] || return 1
  total_p_ms=$(( $(_sbx_now_ms) - t_p0 ))
  _sbx_timing "phase=restore_part part=$part mode=cache comp=$comp bytes=$size_bytes chunks=1 retries=0 fast=1 total_ms=$total_p_ms"
}

_sbx_fast_restore_cache() {
  local disk="$1" restore_json="$2" snap_url="$3" token_file="$4"
  command -v curl >/dev/null 2>&1 && command -v jq >/dev/null 2>&1 || return 1
  local snap_token has_base has_delta has_docker
  snap_token=$(cat "$token_file" 2>/dev/null || true)
  [ -n "$snap_token" ] || return 1

  IFS='|' read -r has_base has_delta has_docker < <(
    jq -r '[
      (if .base.compression then "1" else "" end),
      (if .delta.compression then "1" else "" end),
      (if .docker.compression then "1" else "" end)
    ] | join("|")' "$restore_json" 2>/dev/null || true
  )
  [ "$has_base" = "1" ] || return 1

  local rf_tmp
  rf_tmp=$(mktemp -d "${TMPDIR:-/tmp}/sbx-restore.XXXXXX") || return 1

  local t_h code
  t_h=$(_sbx_now_ms)
  while true; do
    code=$(curl -s --connect-timeout 0.5 --max-time 3 -H "X-Sbx-Snapshot-Token: $snap_token" \
      -o "${rf_tmp}/base.json" -w "%{http_code}" "${snap_url}/presign/restore?part=base" 2>/dev/null || true)
    [ -n "$code" ] || code="000"
    case "$code" in
      200)
        fast_sidecar_ready=1
        break
        ;;
      000|502|503|504)
        health_tries=$((health_tries + 1))
        [ "$health_tries" -gt 3600 ] && { rm -rf "$rf_tmp"; die "snapshot sidecar did not become ready"; }
        sleep 0.05
        ;;
      *)
        health_wait_ms=$(( $(_sbx_now_ms) - t_h ))
        fast_sidecar_ready=1
        t_restore=$(_sbx_now_ms)
        rm -rf "$rf_tmp"
        return 1
        ;;
    esac
  done
  health_wait_ms=$(( $(_sbx_now_ms) - t_h ))
  t_restore=$(_sbx_now_ms)

  local -a presign_pids=()
  local presign_pid
  if [ "$has_delta" = "1" ]; then
    curl -fsS --connect-timeout 2 --max-time 10 -H "X-Sbx-Snapshot-Token: $snap_token" \
      -o "${rf_tmp}/delta.json" "${snap_url}/presign/restore?part=delta" 2>/dev/null &
    presign_pids+=($!)
  fi
  if [ "$has_docker" = "1" ]; then
    curl -fsS --connect-timeout 2 --max-time 10 -H "X-Sbx-Snapshot-Token: $snap_token" \
      -o "${rf_tmp}/docker.json" "${snap_url}/presign/restore?part=docker" 2>/dev/null &
    presign_pids+=($!)
  fi
  if [ "${#presign_pids[@]}" -gt 0 ]; then
    local presign_failed=0
    for presign_pid in "${presign_pids[@]}"; do
      wait "$presign_pid" || presign_failed=1
    done
    if [ "$presign_failed" -ne 0 ]; then
      rm -rf "$rf_tmp"
      return 1
    fi
  fi

  local -a parts=("base")
  [ "$has_delta" = "1" ] && parts+=("delta")
  [ "$has_docker" = "1" ] && parts+=("docker")

  local p c_url c_comp c_bytes target
  local -a part_urls=() part_comps=() part_bytes=() part_targets=()
  for p in "${parts[@]}"; do
    c_url="" c_comp="" c_bytes="0"
    IFS='|' read -r c_url c_comp c_bytes < <(
      jq -r '[(.cacheUrl // ""), (.compression // ""), ((.sizeBytes // 0) | tostring)] | join("|")' "${rf_tmp}/${p}.json" 2>/dev/null || true
    )
    if [ -z "$c_url" ] || { [ "$c_comp" != "zstd" ] && [ "$c_comp" != "gzip" ]; }; then
      rm -rf "$rf_tmp"
      return 1
    fi
    target="$disk"
    [ "$p" = "base" ] && target="$disk/base"
    part_urls+=("$c_url")
    part_comps+=("$c_comp")
    part_bytes+=("$c_bytes")
    part_targets+=("$target")
  done

  local i
  local -a stream_pids=()
  mkdir -p "$disk/upper" "$disk/docker" "$disk/base"
  for i in "${!parts[@]}"; do
    _sbx_stream_cache_part "${parts[$i]}" "${part_urls[$i]}" "${part_comps[$i]}" "${part_bytes[$i]}" "${part_targets[$i]}" &
    stream_pids+=($!)
  done

  local stream_failed=0 spid
  for spid in "${stream_pids[@]}"; do
    wait "$spid" || stream_failed=1
  done
  rm -rf "$rf_tmp"

  if [ "$stream_failed" -ne 0 ]; then
    rm -rf "$disk/base" "$disk/upper" "$disk/docker"
    mkdir -p "$disk/upper" "$disk/docker"
    return 1
  fi

  mkdir -p "$disk/base/upper"
  if [ "$has_docker" != "1" ] && [ -d "$disk/base/docker" ]; then
    if [ -z "$(ls -A "$disk/docker" 2>/dev/null)" ]; then
      rmdir "$disk/docker" 2>/dev/null || true
      mv "$disk/base/docker" "$disk/docker"
    fi
  fi
  return 0
}

_sbx_restore_layers() {
  local disk="$1" restore_json="$2" snap_url="$3" token_file="$4" layer_py="${5:-/run/sbx-nitro/layer.py}"
  health_wait_ms=0
  health_tries=0
  restore_ms=0
  local fast_sidecar_ready=0 t_restore=0 t_health=0
  if _sbx_fast_restore_cache "$disk" "$restore_json" "$snap_url" "$token_file"; then
    restore_ms=$(( $(_sbx_now_ms) - t_restore ))
    return 0
  fi
  if [ "$fast_sidecar_ready" -eq 0 ]; then
    t_health=$(_sbx_now_ms)
    until _sbx_http_health "${snap_url}/health"; do
      health_tries=$((health_tries + 1))
      [ "$health_tries" -gt 3600 ] && die "snapshot sidecar did not become ready"
      sleep 0.05
    done
    health_wait_ms=$(( $(_sbx_now_ms) - t_health ))
    t_restore=$(_sbx_now_ms)
  fi
  [ "$t_restore" -eq 0 ] && t_restore=$(_sbx_now_ms)
  python3 "$layer_py" restore --url "$snap_url" --token-file "$token_file" --disk "$disk" --restore-json "$restore_json" \
    || die "could not restore snapshot from S3"
  restore_ms=$(( $(_sbx_now_ms) - t_restore ))
}

stop_first=0
if [ "${1:-}" = "--stop-first" ]; then
  stop_first=1
  shift
fi

if [ "${1:-}" = "--snapshot" ]; then
  snap_id="${2:-}"
  [ -n "$snap_id" ] || { echo "sbx: missing snapshot id" >&2; exit 1; }
  [ -e "$READY" ] || { echo "sbx: this sandbox's filesystem was never mounted" >&2; exit 1; }
  if [ "$stop_first" = "1" ]; then
    if [ -x "$ROOT/run/sbx/stop.sh" ]; then
      timeout 180 chroot "$ROOT" /run/sbx/stop.sh >/dev/null 2>&1 || true
    fi
    rm -rf "$ROOT/run/sbx/"* 2>/dev/null || true
  fi
  _sbx_upload_snapshot "$snap_id" 0 || exit 1
  : > /run/sbx-skip-exit
  exit 0
fi

if [ "${1:-}" = "--restore" ]; then
  shift
  _sbx_restore_layers "${1:?missing disk}" "${2:?missing restore.json}" "${3:?missing snap_url}" "${4:?missing token_file}" "${5:-/run/sbx-nitro/layer.py}"
  exit $?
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
  _sbx_restore_layers "$DISK" /run/sbx-nitro/restore.json "$snap_url" /run/sbx-snapshot/token /run/sbx-nitro/layer.py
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
