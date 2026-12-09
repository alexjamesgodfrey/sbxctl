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

DISK="${SBX_DISK_DIR:-/sbx-disk}"
ROOT="${SBX_ROOT_DIR:-/sbx-root}"
RUN_DIR="${SBX_RUN_DIR:-/run}"
NITRO_DIR="${SBX_NITRO_DIR:-${RUN_DIR}/sbx-nitro}"
RUNTIME_DIR="${SBX_RUNTIME_DIR:-/run/sbx-runtime}"
SNAPSHOT_DIR="${SBX_SNAPSHOT_DIR:-${RUN_DIR}/sbx-snapshot}"
# In the pod's own /run, which is not the sandbox's (never bind-mounted into $ROOT).
READY="${RUN_DIR}/sbx-root-ready"
FAILED="${RUN_DIR}/sbx-root-failed"
OVERLAY_STATUS_DIR="${SBX_OVERLAY_STATUS_DIR:-${RUN_DIR}/sbx-overlay-status}"
_sbx_agent_pid=""
_sbx_stream_fd_open=0
_sbx_bundle_installed=0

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
  if [ -f "${RUN_DIR}/sbx-claim-env.sh" ]; then
    set -a
    . "${RUN_DIR}/sbx-claim-env.sh"
    set +a
  fi
  unset SBX_AGENT_TOKEN_HASH
  exec chroot "$ROOT" "$@"
fi

sync_egress_ca() {
  local root="$1" src="${2:-}" ca_hash="${3:-}"
  local trusted="${root}/usr/local/share/ca-certificates/sbx-nitro-egress.crt"
  local certs_dir="${root}/etc/ssl/certs"
  local bundle="${certs_dir}/ca-certificates.crt"
  local pem_link="${certs_dir}/sbx-nitro-egress.pem"

  local ca_safe=1
  local _chk
  for _chk in \
    "${root}/usr" "${root}/usr/local" "${root}/usr/local/share" "${root}/usr/local/share/ca-certificates" \
    "${root}/etc" "${root}/etc/ssl" "${root}/etc/ssl/certs" "$bundle" "$trusted"; do
    if [ -L "$_chk" ]; then
      ca_safe=0
      break
    fi
  done

  if [ "$ca_safe" -eq 1 ] && [ -f "$bundle" ]; then
    # Fast path 1: unchanged cert already installed and linked -> 0ms (skip python3 + openssl).
    if [ -n "$src" ] && [ -s "$src" ] && [ -s "$trusted" ] && [ -L "$pem_link" ]; then
      if cmp -s "$src" "$trusted" 2>/dev/null && grep -q '^# BEGIN sbx-nitro-egress$' "$bundle" 2>/dev/null; then
        if [[ "$ca_hash" =~ ^[0-9a-f]{8}$ ]]; then
          local _hl _found=0
          for _hl in "${certs_dir}/${ca_hash}".*; do
            if [ -L "$_hl" ]; then
              _found=1
              break
            fi
          done
          [ "$_found" -eq 1 ] && return 0
        else
          return 0
        fi
      fi
    fi

    # Fast path 2: fresh install with precomputed 8-hex subject hash -> pure bash (no python3 / openssl).
    if [ -n "$src" ] && [ -s "$src" ] && [[ "$ca_hash" =~ ^[0-9a-f]{8}$ ]] \
      && [ ! -e "$trusted" ] && [ ! -L "$trusted" ] \
      && ! grep -q '^# BEGIN sbx-nitro-egress$' "$bundle" 2>/dev/null; then
      local hash_lc="$ca_hash"
      local tmp_t tmp_b n=0
      mkdir -p "${trusted%/*}" || return 1
      [ -L "${trusted%/*}" ] && return 2
      tmp_t="${trusted%/*}/.sbx-nitro-egress.${RANDOM}-${RANDOM}-$$.tmp"
      ( set -C; cat "$src" > "$tmp_t" ) && [ ! -L "$tmp_t" ] && chmod 644 "$tmp_t" && mv -f "$tmp_t" "$trusted" || { rm -f "$tmp_t"; return 1; }
      rm -f "$pem_link"
      ln -s "../../../usr/local/share/ca-certificates/sbx-nitro-egress.crt" "$pem_link" || return 1
      while [ -e "${certs_dir}/${hash_lc}.${n}" ] || [ -L "${certs_dir}/${hash_lc}.${n}" ]; do
        n=$((n + 1))
      done
      ln -s "sbx-nitro-egress.pem" "${certs_dir}/${hash_lc}.${n}" || return 1
      tmp_b="${certs_dir}/.ca-certificates.${RANDOM}-${RANDOM}-$$.tmp"
      (
        set -C
        {
          cat "$bundle"
          printf '\n# BEGIN sbx-nitro-egress\n'
          cat "$src"
          printf '\n# END sbx-nitro-egress\n'
        } > "$tmp_b"
      ) && [ ! -L "$tmp_b" ] && chmod 644 "$tmp_b" && mv -f "$tmp_b" "$bundle" || { rm -f "$tmp_b"; return 1; }
      return 0
    fi
  fi

  if ! command -v python3 >/dev/null 2>&1; then
    [ "$ca_safe" -eq 0 ] && return 2
    return 1
  fi
  python3 - "$root" "$src" "$ca_hash" <<'SBX_SYNC_CA'
import os, re, subprocess, sys

root = sys.argv[1]
src = sys.argv[2] if len(sys.argv) > 2 else ""
pre_hash = sys.argv[3].strip().lower() if len(sys.argv) > 3 else ""
root_real = os.path.realpath(root)

def in_root(p: str) -> bool:
    r = os.path.realpath(p)
    return r == root_real or r.startswith(root_real + os.sep)

def check_no_escape(p: str, check_leaf: bool = True) -> None:
    cur = os.path.abspath(p)
    if check_leaf and os.path.lexists(cur) and not in_root(cur):
        sys.exit(2)
    parent = os.path.dirname(cur)
    while parent and os.path.abspath(parent) != os.path.abspath(root):
        if os.path.lexists(parent) and not in_root(parent):
            sys.exit(2)
        nxt = os.path.dirname(parent)
        if nxt == parent:
            break
        parent = nxt

def write_atomic_nofollow(dst: str, content: str) -> None:
    parent = os.path.dirname(dst)
    base = os.path.basename(dst)
    if not in_root(parent):
        sys.exit(2)
    for _ in range(8):
        tmp = os.path.join(parent, f".{base}.{os.urandom(8).hex()}.tmp")
        try:
            fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o644)
        except FileExistsError:
            continue
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(content)
            os.chmod(tmp, 0o644)
            os.replace(tmp, dst)
            return
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
    sys.exit(1)

trusted = os.path.join(root, "usr", "local", "share", "ca-certificates", "sbx-nitro-egress.crt")
certs_dir = os.path.join(root, "etc", "ssl", "certs")
bundle = os.path.join(certs_dir, "ca-certificates.crt")
pem_link = os.path.join(certs_dir, "sbx-nitro-egress.pem")

check_no_escape(certs_dir)
check_no_escape(bundle)
check_no_escape(trusted)
check_no_escape(pem_link, check_leaf=False)

if not os.path.isfile(bundle) or not in_root(certs_dir) or not in_root(bundle):
    sys.exit(2 if os.path.lexists(bundle) and not in_root(bundle) else 1)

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
    check_no_escape(tdir)
    os.makedirs(tdir, exist_ok=True)
    if not in_root(tdir):
        sys.exit(2)
    write_atomic_nofollow(trusted, new_pem + "\n")

    if re.fullmatch(r"[0-9a-f]{8}", pre_hash):
        h = pre_hash
    else:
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

write_atomic_nofollow(bundle, cleaned)
SBX_SYNC_CA
}

if [ "${1:-}" = "--sync-ca" ]; then
  shift
  sync_egress_ca "${1:?missing root}" "${2:-}" "${3:-}"
  exit $?
fi

_sbx_runtime_file() {
  local name="$1" script_dir=""
  script_dir=$(dirname "$0" 2>/dev/null || true)
  if [ -f "${RUNTIME_DIR}/${name}" ]; then
    printf '%s\n' "${RUNTIME_DIR}/${name}"
  elif [ -f "${NITRO_DIR}/${name}" ]; then
    printf '%s\n' "${NITRO_DIR}/${name}"
  elif [ -f "${SBX_STANDBY_BIN_DIR:-/run/sbx-standby-bin}/${name}" ]; then
    printf '%s\n' "${SBX_STANDBY_BIN_DIR:-/run/sbx-standby-bin}/${name}"
  elif [ -n "$script_dir" ] && [ -f "${script_dir}/${name}" ]; then
    printf '%s\n' "${script_dir}/${name}"
  else
    printf '%s\n' "${NITRO_DIR}/${name}"
  fi
}

_sbx_copy_runtime_bin() {
  local name="$1" mode="${2:-644}" required="${3:-1}" src="" script_dir=""
  script_dir=$(dirname "$0" 2>/dev/null || true)
  if [ -f "${RUNTIME_DIR}/${name}" ]; then
    src="${RUNTIME_DIR}/${name}"
  elif [ -f "${SBX_STANDBY_BIN_DIR:-/run/sbx-standby-bin}/${name}" ]; then
    src="${SBX_STANDBY_BIN_DIR:-/run/sbx-standby-bin}/${name}"
  elif [ -f "${NITRO_DIR}/${name}" ]; then
    return 0
  elif [ -n "$script_dir" ] && [ -f "${script_dir}/${name}" ]; then
    src="${script_dir}/${name}"
  fi
  if [ -n "$src" ]; then
    if [ "$src" != "${NITRO_DIR}/${name}" ]; then
      cp "$src" "${NITRO_DIR}/${name}" || return 1
    fi
    chmod "$mode" "${NITRO_DIR}/${name}" || return 1
    return 0
  fi
  [ "$required" = "1" ] && return 1
  return 0
}

_sbx_start_agent() {
  [ -n "${SBX_AGENT_TOKEN_HASH:-}" ] || return 0
  command -v python3 >/dev/null 2>&1 || return 0
  local agent_py=""
  agent_py=$(_sbx_runtime_file agent.py)
  [ -f "$agent_py" ] || return 0
  SBX_RUN_DIR="$RUN_DIR" \
  SBX_NITRO_DIR="$NITRO_DIR" \
  SBX_SNAPSHOT_DIR="$SNAPSHOT_DIR" \
  SBX_ROOT_DIR="$ROOT" \
  SBX_DISK_DIR="$DISK" \
  SBX_RUNTIME_DIR="$RUNTIME_DIR" \
  python3 "$agent_py" </dev/null >>"${RUN_DIR}/sbx-agent.log" 2>&1 &
  _sbx_agent_pid=$!
}

_sbx_stream_fail() {
  local msg="$1"
  if [ "${_sbx_stream_fd_open:-0}" = "1" ]; then
    printf 'S:failed: %s\n' "$msg" >&9 2>/dev/null || true
    exec 9>&- 2>/dev/null || true
    unset SBX_STREAM_FD
    _sbx_stream_fd_open=0
  elif [ -p "${RUN_DIR}/sbx-boot-stream.fifo" ]; then
    (
      exec 9>"${RUN_DIR}/sbx-boot-stream.fifo" 2>/dev/null || exit 0
      printf 'S:failed: %s\n' "$msg" >&9 2>/dev/null || true
    ) &
    local wp=$!
    ( sleep 2; kill "$wp" 2>/dev/null || true ) &
    local kp=$!
    wait "$wp" 2>/dev/null || true
    kill "$kp" 2>/dev/null || true
  fi
}

die() {
  echo "sbx: $*" >&2
  echo "sbx: $*" > "$FAILED" 2>/dev/null || true
  _sbx_stream_fail "$*"
  [ -n "${_sbx_agent_pid:-}" ] && kill -TERM "$_sbx_agent_pid" 2>/dev/null || true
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

_sbx_http_health_code() {
  local url="$1" token="${2:-}"
  if command -v curl >/dev/null 2>&1; then
    if [ -n "$token" ]; then
      curl -s --connect-timeout 1 --max-time 3 -H "X-Sbx-Snapshot-Token: $token" -o /dev/null -w "%{http_code}" "$url" 2>/dev/null || echo "000"
    else
      curl -s --connect-timeout 1 --max-time 3 -o /dev/null -w "%{http_code}" "$url" 2>/dev/null || echo "000"
    fi
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c 'import sys, urllib.request, urllib.error
hdrs = {"X-Sbx-Snapshot-Token": sys.argv[2]} if len(sys.argv) > 2 and sys.argv[2] else {}
req = urllib.request.Request(sys.argv[1], headers=hdrs)
try:
    with urllib.request.urlopen(req, timeout=3) as r:
        print(r.status)
except urllib.error.HTTPError as e:
    print(e.code)
except Exception:
    print("000")' "$url" "$token" 2>/dev/null || echo "000"
  else
    echo "000"
  fi
}

_sbx_http_health() {
  local code
  code=$(_sbx_http_health_code "$1" "${2:-}")
  [ "$code" = "200" ]
}

_sbx_wait_snapshot_health() {
  local url="$1" token="${2:-}" max_tries="${3:-3600}"
  local tries=0 code
  while true; do
    code=$(_sbx_http_health_code "${url}/health" "$token")
    case "$code" in
      200)
        health_tries=$(( ${health_tries:-0} + tries ))
        return 0
        ;;
      000|502|503|504)
        tries=$((tries + 1))
        if [ "$tries" -gt "$max_tries" ]; then
          health_tries=$(( ${health_tries:-0} + tries ))
          return 1
        fi
        sleep 0.05
        ;;
      *)
        health_tries=$(( ${health_tries:-0} + tries ))
        return 1
        ;;
    esac
  done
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
  local url="$1" token="$2" json_body="${3:-}"
  if command -v curl >/dev/null 2>&1; then
    if [ -n "$json_body" ]; then
      curl -fsS --connect-timeout 5 -H "X-Sbx-Snapshot-Token: $token" -H "Content-Type: application/json" -X POST -d "$json_body" "$url"
    else
      curl -fsS --connect-timeout 5 -H "X-Sbx-Snapshot-Token: $token" -X POST -d "" "$url"
    fi
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c 'import sys, urllib.request
body = sys.argv[3].encode("utf-8") if len(sys.argv) > 3 and sys.argv[3] else b""
hdrs = {"X-Sbx-Snapshot-Token": sys.argv[2], "Content-Length": str(len(body))}
if body:
    hdrs["Content-Type"] = "application/json"
req = urllib.request.Request(sys.argv[1], data=body, method="POST", headers=hdrs)
with urllib.request.urlopen(req, timeout=120) as r:
    if r.status >= 300:
        sys.exit(1)
    data = r.read()
    if data:
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()' "$url" "$token" "$json_body"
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

_SBX_TAR_XATTRS=(--xattrs --xattrs-include='*')
_SBX_TAR_WARN=(--warning=no-file-changed --warning=no-file-removed)
case "${OSTYPE:-}" in
  darwin*)
    if ! tar --version 2>&1 | grep -q "GNU tar"; then
      _SBX_TAR_XATTRS=()
      _SBX_TAR_WARN=()
    fi
    ;;
esac

_sbx_tar_extract() {
  local target_dir="$1"
  if [ "${#_SBX_TAR_XATTRS[@]}" -gt 0 ]; then
    tar "${_SBX_TAR_XATTRS[@]}" --numeric-owner -xf - -C "$target_dir"
  else
    tar --numeric-owner -xf - -C "$target_dir"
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

_sbx_wait_async_overlays() {
  local status_dir="${1:-$OVERLAY_STATUS_DIR}"
  [ -e "${status_dir}/overlay-async" ] || return 0
  local wait_limit="${SBX_ASYNC_OVERLAY_WAIT_S:-60}"
  local waited=0 max_ticks=$((wait_limit * 10))
  while [ ! -e "${status_dir}/overlay-ready" ] && [ ! -e "${status_dir}/overlay-failed" ]; do
    [ "$waited" -ge "$max_ticks" ] && { echo "sbx: async overlay restore timed out before snapshot" >&2; return 1; }
    waited=$((waited + 1))
    sleep 0.1
  done
  [ -e "${status_dir}/overlay-failed" ] && { echo "sbx: async overlay restore failed" >&2; return 1; }
  return 0
}

_sbx_upload_part_archive() {
  local layer_py="$1" url="$2" snap_id="$3" comp="$4" part="$5" src_dir="$6" local_keys_file="$7"
  shift 7
  local -a extra_tar=("$@")
  local -a lpy_local_args=()
  [ -n "$local_keys_file" ] && lpy_local_args=(--local-keys-file "$local_keys_file")
  local -a tar_flags=("${_SBX_TAR_XATTRS[@]}" --numeric-owner "${_SBX_TAR_WARN[@]}" "${extra_tar[@]}")

  tar "${tar_flags[@]}" -cf - -C "$src_dir" "$part" \
    | _sbx_compress "$comp" \
    | python3 "$layer_py" upload --url "$url" --token-file "${SNAPSHOT_DIR}/token" --id "$snap_id" --compression "$comp" --part "$part" "${lpy_local_args[@]}"
  local rc=("${PIPESTATUS[@]}")
  local tar_rc="${rc[0]:-1}" comp_rc="${rc[1]:-1}" put_rc="${rc[2]:-1}"
  if [ "$put_rc" -eq 75 ]; then
    echo "sbx: local blob-cache write-through rejected large $part stream (code=75); retrying sync S3" >&2
    tar "${tar_flags[@]}" -cf - -C "$src_dir" "$part" \
      | _sbx_compress "$comp" \
      | python3 "$layer_py" upload --url "$url" --token-file "${SNAPSHOT_DIR}/token" --id "$snap_id" --compression "$comp" --part "$part" --sync-s3
    rc=("${PIPESTATUS[@]}")
    tar_rc="${rc[0]:-1}"; comp_rc="${rc[1]:-1}"; put_rc="${rc[2]:-1}"
  fi
  if { [ "$tar_rc" -ne 0 ] && [ "$tar_rc" -ne 1 ]; } || [ "$comp_rc" -ne 0 ] || [ "$put_rc" -ne 0 ]; then
    echo "sbx: snapshot $part upload failed (tar=$tar_rc compress=$comp_rc upload=$put_rc)" >&2
    return 1
  fi
  return 0
}

_sbx_upload_snapshot() {
  local snap_id="$1" is_exit="${2:-0}"
  local url token comp exit_q=""
  local t_total_start t_step
  local sync_ms=0 plan_ms=0 merge_ms=0 upload_upper_ms=0 upload_docker_ms=0 commit_ms=0 total_ms=0
  t_total_start=$(_sbx_now_ms)
  _sbx_wait_async_overlays || return 1

  url=$(cat "${NITRO_DIR}/snapshot-url" 2>/dev/null || true)
  token=$(cat "${SNAPSHOT_DIR}/token" 2>/dev/null || true)
  [ -n "$url" ] && [ -n "$token" ] && [ -s "${SNAPSHOT_DIR}/token" ] || { echo "sbx: snapshot sidecar config missing" >&2; return 1; }
  local layer_py
  layer_py=$(_sbx_runtime_file layer.py)
  _sbx_wait_snapshot_health "$url" "$token" 1200 || { echo "sbx: snapshot sidecar did not become ready" >&2; return 1; }
  [ "$is_exit" = "1" ] && exit_q="&exit=1"
  mkdir -p "$DISK/upper" "$DISK/docker"

  local disk_mode
  disk_mode=$(cat "${NITRO_DIR}/disk-mode" 2>/dev/null || echo "ebs")
  if [ "$disk_mode" != "ephemeral" ]; then
    t_step=$(_sbx_now_ms)
    sync
    sync_ms=$(( $(_sbx_now_ms) - t_step ))
  fi

  local SBX_KIND="" SBX_REBASE_REASON="" SBX_NEEDS_MERGE=0 SBX_DOCKER_MODE="" SBX_DOCKER_DIGEST=""
  local plan_out=""
  t_step=$(_sbx_now_ms)
  plan_out=$(python3 "$layer_py" plan --disk "$DISK" --meta "${NITRO_DIR}/restore-meta.json" --shell) || {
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
    if ! python3 "$layer_py" merge --disk "$DISK" --dest "$stage"; then
      rm -rf "$stage"
      echo "sbx: merging base and delta failed" >&2
      return 1
    fi
    merge_ms=$(( $(_sbx_now_ms) - t_step ))
    upper_src="$stage"
  fi

  local local_keys_file=""
  local_keys_file=$(mktemp "${TMPDIR:-/tmp}/sbx-local-keys.XXXXXX" 2>/dev/null || true)

  t_step=$(_sbx_now_ms)
  if ! _sbx_upload_part_archive "$layer_py" "$url" "$snap_id" "$comp" upper "$upper_src" "$local_keys_file" "${excludes[@]}"; then
    upload_upper_ms=$(( $(_sbx_now_ms) - t_step ))
    [ -n "$stage" ] && rm -rf "$stage"
    [ -n "$local_keys_file" ] && rm -f "$local_keys_file"
    _sbx_http_post "${url}/abort?id=${snap_id}" "$token" >/dev/null 2>&1 || true
    return 1
  fi
  upload_upper_ms=$(( $(_sbx_now_ms) - t_step ))
  [ -n "$stage" ] && rm -rf "$stage"

  if [ "$SBX_DOCKER_MODE" = "new" ]; then
    t_step=$(_sbx_now_ms)
    if ! _sbx_upload_part_archive "$layer_py" "$url" "$snap_id" "$comp" docker "$DISK" "$local_keys_file"; then
      upload_docker_ms=$(( $(_sbx_now_ms) - t_step ))
      [ -n "$local_keys_file" ] && rm -f "$local_keys_file"
      _sbx_http_post "${url}/abort?id=${snap_id}" "$token" >/dev/null 2>&1 || true
      return 1
    fi
    upload_docker_ms=$(( $(_sbx_now_ms) - t_step ))
  fi

  local commit_body=""
  if [ -n "$local_keys_file" ] && [ -s "$local_keys_file" ]; then
    commit_body=$(python3 -c 'import json, sys
keys = [line.strip() for line in open(sys.argv[1], encoding="utf-8") if line.strip()]
if keys:
    print(json.dumps({"localFlushedKeys": keys}, separators=(",", ":")))' "$local_keys_file" 2>/dev/null || true)
  fi
  [ -n "$local_keys_file" ] && rm -f "$local_keys_file"

  local commit_resp=""
  t_step=$(_sbx_now_ms)
  if ! commit_resp=$(_sbx_http_post "${url}/commit?id=${snap_id}&kind=${SBX_KIND}&docker=${SBX_DOCKER_MODE}&docker_digest=${SBX_DOCKER_DIGEST}${exit_q}" "$token" "$commit_body"); then
    _sbx_http_post "${url}/abort?id=${snap_id}" "$token" >/dev/null 2>&1 || true
    echo "sbx: snapshot commit failed" >&2
    return 1
  fi
  [ -n "$commit_resp" ] && printf '%s\n' "$commit_resp"
  commit_ms=$(( $(_sbx_now_ms) - t_step ))
  total_ms=$(( $(_sbx_now_ms) - t_total_start ))
  _sbx_timing "phase=snapshot id=$snap_id exit=$is_exit kind=$SBX_KIND reason=$SBX_REBASE_REASON comp=$comp sync_ms=$sync_ms plan_ms=$plan_ms merge_ms=$merge_ms upload_upper_ms=$upload_upper_ms upload_docker_ms=$upload_docker_ms commit_ms=$commit_ms total_ms=$total_ms"
}

_sbx_stream_cache_part() {
  local part="$1" cache_url="$2" comp="$3" size_bytes="$4" target_dir="$5" mode="${6:-cache}"
  local t_p0 total_p_ms rc connect_to="2" max_time="${SBX_RESTORE_MAX_TIME:-900}" speed_time="30"
  if [ "$mode" = "cache" ] || [ "$mode" = "pull_through" ]; then
    connect_to="0.25"
  fi
  if [ "$mode" = "pull_through" ]; then
    speed_time="${SBX_PULL_THROUGH_SPEED_TIME:-180}"
  fi
  t_p0=$(_sbx_now_ms)
  mkdir -p "$target_dir"
  curl -fsS --connect-timeout "$connect_to" --speed-limit 1 --speed-time "$speed_time" --max-time "$max_time" "$cache_url" 2>/dev/null \
    | _sbx_decompress "$comp" \
    | _sbx_tar_extract "$target_dir"
  rc=("${PIPESTATUS[@]}")
  [ "${rc[0]:-1}" -eq 0 ] && [ "${rc[1]:-1}" -eq 0 ] && [ "${rc[2]:-1}" -eq 0 ] || return 1
  total_p_ms=$(( $(_sbx_now_ms) - t_p0 ))
  _sbx_timing "phase=restore_part part=$part mode=$mode comp=$comp bytes=$size_bytes chunks=1 retries=0 fast=1 total_ms=$total_p_ms"
}

_sbx_safe_target_dir() {
  local base_dir="$1" raw_target="$2"
  if [ -z "$raw_target" ] || [ "$raw_target" = "/" ] || [ "$raw_target" = "." ]; then
    if command -v python3 >/dev/null 2>&1; then
      python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$base_dir"
      return $?
    fi
    (cd "$base_dir" 2>/dev/null && pwd -P) || printf '%s\n' "${base_dir%/}"
    return 0
  fi
  case "/$raw_target/" in
    *"/../"*) return 1 ;;
  esac
  local rel="${raw_target#/}"
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$base_dir" "$rel" <<'SBX_SAFE_TARGET'
import os, sys
base_real = os.path.realpath(sys.argv[1])
rel = sys.argv[2]
joined_abs = os.path.abspath(os.path.join(base_real, rel))
if joined_abs != base_real and not joined_abs.startswith(base_real + os.sep):
    sys.exit(1)
joined_real = os.path.realpath(joined_abs)
if joined_real != base_real and not joined_real.startswith(base_real + os.sep):
    sys.exit(1)
print(joined_real)
SBX_SAFE_TARGET
    return $?
  fi
  local base_canon
  base_canon=$( (cd "$base_dir" 2>/dev/null && pwd -P) || printf '%s\n' "${base_dir%/}" )
  local cur="$base_canon" seg
  local -a segs=()
  IFS='/' read -r -a segs <<< "$rel"
  for seg in "${segs[@]}"; do
    [ -n "$seg" ] && [ "$seg" != "." ] || continue
    cur="${cur}/${seg}"
    [ -L "$cur" ] && return 1
  done
  printf '%s\n' "${cur}"
}

_sbx_clean_dir_safe() {
  local dir="${1:-}" disk_arg="${2:-$DISK}"
  [ -n "$dir" ] || return 0
  local d_norm="${dir%/}"
  [ -n "$d_norm" ] || return 0
  local disk_canon="" global_disk_canon=""
  [ -e "$disk_arg" ] && disk_canon=$(_sbx_safe_target_dir "$disk_arg" "/" 2>/dev/null || printf '%s' "${disk_arg%/}")
  [ -e "$DISK" ] && global_disk_canon=$(_sbx_safe_target_dir "$DISK" "/" 2>/dev/null || printf '%s' "${DISK%/}")
  case "$d_norm" in
    "/"|"${ROOT%/}"|"${DISK%/}"|"${disk_arg%/}"|"$disk_canon"|"$global_disk_canon") return 0 ;;
  esac
  rm -rf "$dir"
  mkdir -p "$dir"
}

_sbx_direct_part() {
  local p="$1" c_url="$2" s_url="$3" w_url="$4" pt_url="$5" comp="$6" bytes="$7" target="$8" clean_dir="$9" layer_py="${10:-}" pull_through="${11:-0}"
  local tried_cache=0
  if [ "$pull_through" = "1" ] && [ -n "$pt_url" ]; then
    tried_cache=1
    if _sbx_stream_cache_part "$p" "$pt_url" "$comp" "$bytes" "$target" "pull_through"; then
      return 0
    fi
  elif [ -n "$c_url" ]; then
    tried_cache=1
    if _sbx_stream_cache_part "$p" "$c_url" "$comp" "$bytes" "$target" "cache"; then
      return 0
    fi
  fi

  # Clean ONLY this part's owned directory on cache failure; never touch sibling parts or live roots.
  if [ "$tried_cache" -eq 1 ]; then
    _sbx_clean_dir_safe "$clean_dir" "$DISK"
  fi

  if [ -n "$s_url" ]; then
    local range_thresh="${SBX_RANGE_THRESHOLD_BYTES:-16777216}"
    if [ "${bytes:-0}" -gt "$range_thresh" ] 2>/dev/null \
      && [ -n "$layer_py" ] && [ -f "$layer_py" ] \
      && command -v python3 >/dev/null 2>&1; then
      local -a lpy_args=(restore-url --url "$s_url" --compression "$comp" --target-dir "$target" --size-bytes "$bytes" --part "$p")
      [ -n "$clean_dir" ] && lpy_args+=(--owned-dir "$clean_dir")
      if [ "$pull_through" != "1" ] && [ -n "$w_url" ]; then
        lpy_args+=(--cache-warm-url "$w_url")
      fi
      python3 "$layer_py" "${lpy_args[@]}" && return 0
      return 1
    fi
    if [ "$pull_through" != "1" ] && [ -n "$w_url" ]; then
      local warm_body
      warm_body=$(jq -cn --arg u "$s_url" '{url:$u}' 2>/dev/null || true)
      [ -n "$warm_body" ] && curl -s -X POST --connect-timeout 0.5 --max-time 2 -H "Content-Type: application/json" -d "$warm_body" "$w_url" </dev/null >/dev/null 2>&1 &
    fi
    _sbx_stream_cache_part "$p" "$s_url" "$comp" "$bytes" "$target" "direct_s3" && return 0
  fi
  return 1
}

_sbx_direct_has_sync() {
  local direct_json="$1"
  [ -s "$direct_json" ] || return 1
  if command -v jq >/dev/null 2>&1; then
    local cnt
    cnt=$(jq -r '
      (
        [ .base, .delta, .docker ] | map(select(. != null)) | length
      ) + (
        [ (.layers // [])[] | select((.phase // "sync") == "sync") ] | length
      )
    ' "$direct_json" 2>/dev/null || echo "0")
    [ "${cnt:-0}" -gt 0 ] 2>/dev/null
    return $?
  fi
  command -v python3 >/dev/null 2>&1 || return 1
  python3 -c 'import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
sync = sum(1 for k in ("base", "delta", "docker") if d.get(k) is not None)
sync += sum(1 for l in (d.get("layers") or []) if isinstance(l, dict) and (l.get("phase") or "sync") == "sync")
sys.exit(0 if sync > 0 else 1)' "$direct_json" 2>/dev/null
}

_sbx_direct_has_async() {
  local direct_json="$1"
  [ -s "$direct_json" ] || return 1
  if command -v jq >/dev/null 2>&1; then
    local cnt
    cnt=$(jq -r '[ (.layers // [])[] | select((.phase // "sync") == "async") ] | length' "$direct_json" 2>/dev/null || echo "0")
    [ "${cnt:-0}" -gt 0 ] 2>/dev/null
    return $?
  fi
  command -v python3 >/dev/null 2>&1 || return 1
  python3 -c 'import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
cnt = sum(1 for l in (d.get("layers") or []) if isinstance(l, dict) and (l.get("phase") or "sync") == "async")
sys.exit(0 if cnt > 0 else 1)' "$direct_json" 2>/dev/null
}

_sbx_parse_direct_layers() {
  local direct_json="$1" phase_filter="$2"
  jq -r --arg want "$phase_filter" '
    def qs_param($url; $k):
      try ($url | capture("[?&]" + $k + "=(?<v>[^&]+)") | .v) catch "";
    def build_pt($c; $s; $w; $peer; $pexp; $psig):
      if ($c != "") and (($s != "") or ($peer != "")) then
        ($c
          + (if ($c | contains("?")) then "&" else "?" end)
          + (
              [
                (if $s != "" then "origin=" + ($s | @uri) else empty end),
                (if $s != "" then (qs_param($w; "exp") as $e | if $e != "" then "origin_exp=" + ($e | @uri) else empty end) else empty end),
                (if $s != "" then (qs_param($w; "sig") as $g | if $g != "" then "origin_sig=" + ($g | @uri) else empty end) else empty end),
                (if $peer != "" then "peer=" + ($peer | @uri) else empty end),
                (if $peer != "" and $pexp != "" then "peer_exp=" + ($pexp | @uri) else empty end),
                (if $peer != "" and $psig != "" then "peer_sig=" + ($psig | @uri) else empty end)
              ] | join("&")
            )
        )
      else "" end;
    . as $root |
    ($root.pullThrough // false) as $global_pt |
    ([($root.layers // [])[] | select((.phase // "sync") == $want) | (.name // "")]) as $layer_names |
    (
      [
        (if $want == "sync" then
          (["base", "delta", "docker"][] as $p |
            select($root[$p] != null and ($layer_names | index($p) | not)) |
            $root[$p] + { name: $p, phase: "sync" })
        else empty end),
        (($root.layers // [])[] | select((.phase // "sync") == $want))
      ]
    )[] |
    (.cacheUrl // "") as $c |
    (.s3Url // "") as $s |
    (.cacheWarmUrl // "") as $w |
    (.peerUrl // "") as $peer |
    ((.peerExp // "") | tostring) as $pexp |
    (.peerSig // "") as $psig |
    ((if has("pullThrough") then .pullThrough else ($global_pt or ($peer != "")) end) | if . then "1" else "0" end) as $pt |
    [
      (.name // ""),
      $c,
      $s,
      $w,
      (if $pt == "1" then build_pt($c; $s; $w; $peer; $pexp; $psig) else "" end),
      (.compression // "zstd"),
      ((.sizeBytes // 0) | tostring),
      (.targetDir // ""),
      $pt
    ] | join("|")
  ' "$direct_json" 2>/dev/null || true
}

_sbx_direct_restore() {
  local disk="$1" snap_url="$2" direct_json="$3" layer_py="${4:-$(_sbx_runtime_file layer.py)}"
  [ -s "$direct_json" ] || return 1
  command -v curl >/dev/null 2>&1 && command -v jq >/dev/null 2>&1 || return 1

  local -a parts=() part_cache_urls=() part_s3_urls=() part_warm_urls=() part_pt_urls=() part_comps=() part_bytes=() part_targets=() part_clean_dirs=() part_pts=()
  local p c_url s_url w_url pt_url c_comp c_bytes raw_target pt_flag target clean_dir disk_real
  local has_docker="0" has_base="0"
  disk_real=$(_sbx_safe_target_dir "$disk" "/") || return 1
  while IFS='|' read -r p c_url s_url w_url pt_url c_comp c_bytes raw_target pt_flag; do
    [ -n "$p" ] || continue
    [ "$c_comp" = "zstd" ] || [ "$c_comp" = "gzip" ] || return 1
    [ -n "$c_url" ] || [ -n "$s_url" ] || return 1
    if [ -n "$raw_target" ]; then
      target=$(_sbx_safe_target_dir "$disk_real" "$raw_target") || return 1
    elif [ "$p" = "base" ]; then
      target="$disk_real/base"
    else
      target="$disk_real"
    fi
    if [ "$target" = "$disk_real" ] && [ "$p" != "delta" ] && [ "$p" != "docker" ]; then
      clean_dir=""
    elif [ "$p" = "base" ]; then
      clean_dir="$target"
    elif [ "$p" = "docker" ]; then
      clean_dir="$disk_real/docker"
    elif [ "$p" = "delta" ]; then
      clean_dir="$disk_real/upper"
    else
      clean_dir="$target"
    fi
    [ "$p" = "base" ] && has_base="1"
    [ "$p" = "docker" ] && has_docker="1"
    parts+=("$p")
    part_cache_urls+=("$c_url")
    part_s3_urls+=("$s_url")
    part_warm_urls+=("$w_url")
    part_pt_urls+=("$pt_url")
    part_comps+=("$c_comp")
    part_bytes+=("${c_bytes:-0}")
    part_targets+=("$target")
    part_clean_dirs+=("$clean_dir")
    part_pts+=("${pt_flag:-0}")
  done < <(_sbx_parse_direct_layers "$direct_json" "sync")

  if [ "${#parts[@]}" -eq 0 ]; then
    if _sbx_direct_has_async "$direct_json"; then
      health_wait_ms=0
      health_tries=0
      t_restore=$(_sbx_now_ms)
      return 0
    fi
    return 1
  fi

  health_wait_ms=0
  health_tries=0
  t_restore=$(_sbx_now_ms)
  mkdir -p "$disk/upper" "$disk/docker"
  [ "$has_base" = "1" ] && mkdir -p "$disk/base"

  local stream_failed=0 i spid
  local -a stream_pids=()
  for i in "${!parts[@]}"; do
    _sbx_direct_part "${parts[$i]}" "${part_cache_urls[$i]}" "${part_s3_urls[$i]}" "${part_warm_urls[$i]}" \
      "${part_pt_urls[$i]}" "${part_comps[$i]}" "${part_bytes[$i]}" "${part_targets[$i]}" "${part_clean_dirs[$i]}" \
      "$layer_py" "${part_pts[$i]}" &
    stream_pids+=($!)
  done
  for spid in "${stream_pids[@]}"; do
    wait "$spid" || stream_failed=1
  done
  if [ "$stream_failed" -eq 0 ]; then
    [ "$has_base" = "1" ] && mkdir -p "$disk/base/upper"
    if [ "$has_docker" != "1" ] && [ -d "$disk/base/docker" ]; then
      if [ -z "$(ls -A "$disk/docker" 2>/dev/null)" ]; then
        rmdir "$disk/docker" 2>/dev/null || true
        mv "$disk/base/docker" "$disk/docker"
      fi
    fi
    return 0
  fi

  for i in "${!parts[@]}"; do
    _sbx_clean_dir_safe "${part_clean_dirs[$i]}" "$disk"
  done
  return 1
}

_sbx_start_async_overlays() {
  local root_dir="$1" direct_json="$2" layer_py="${3:-$(_sbx_runtime_file layer.py)}" status_dir="${4:-${OVERLAY_STATUS_DIR}}"
  _sbx_direct_has_async "$direct_json" || return 0
  mkdir -p "$status_dir"
  rm -f "${status_dir}/overlay-ready" "${status_dir}/overlay-failed"
  : > "${status_dir}/overlay-async"

  if ! command -v curl >/dev/null 2>&1 || ! command -v jq >/dev/null 2>&1; then
    if [ -n "$layer_py" ] && [ -f "$layer_py" ] && command -v python3 >/dev/null 2>&1; then
      _sbx_run_py_async() {
        local t_a0 total_a_ms
        t_a0=$(_sbx_now_ms)
        if python3 "$layer_py" restore-direct --disk "$DISK" --root "$root_dir" --direct-json "$direct_json" --phase async; then
          total_a_ms=$(( $(_sbx_now_ms) - t_a0 ))
          : > "${status_dir}/overlay-ready"
          _sbx_timing "phase=overlay_async status=ready total_ms=$total_a_ms"
          return 0
        else
          total_a_ms=$(( $(_sbx_now_ms) - t_a0 ))
          printf 'overlay async restore failed\n' > "${status_dir}/overlay-failed"
          _sbx_timing "phase=overlay_async status=failed total_ms=$total_a_ms"
          return 1
        fi
      }
      if [ "${SBX_ASYNC_WAIT:-0}" = "1" ]; then
        _sbx_run_py_async
        return $?
      fi
      ( trap '' HUP; _sbx_run_py_async; rc=$?; rm -f "${RUN_DIR}/sbx-async-overlay.pid"; exit "$rc" ) </dev/null &
      echo "$!" > "${RUN_DIR}/sbx-async-overlay.pid" 2>/dev/null || true
      return 0
    fi
    printf 'overlay async restore missing curl/jq and layer.py\n' > "${status_dir}/overlay-failed"
    return 1
  fi

  if [ -z "$layer_py" ] || [ ! -f "$layer_py" ] || ! command -v python3 >/dev/null 2>&1; then
    printf 'overlay async restore missing layer.py/python3 for safe merge\n' > "${status_dir}/overlay-failed"
    _sbx_timing "phase=overlay_async status=failed layers=0 total_ms=0"
    return 1
  fi

  local expected_cnt
  expected_cnt=$(jq -r '[ (.layers // [])[] | select((.phase // "sync") == "async") ] | length' "$direct_json" 2>/dev/null || echo "0")

  local -a parts=() part_cache_urls=() part_s3_urls=() part_warm_urls=() part_pt_urls=() part_comps=() part_bytes=() part_raw_targets=() part_pts=()
  local p c_url s_url w_url pt_url c_comp c_bytes raw_target pt_flag parse_failed=0
  while IFS='|' read -r p c_url s_url w_url pt_url c_comp c_bytes raw_target pt_flag; do
    if [ -z "$p" ] || { [ "$c_comp" != "zstd" ] && [ "$c_comp" != "gzip" ]; } || { [ -z "$c_url" ] && [ -z "$s_url" ]; }; then
      parse_failed=1
      break
    fi
    if ! _sbx_safe_target_dir "$root_dir" "$raw_target" >/dev/null; then
      parse_failed=1
      break
    fi
    parts+=("$p")
    part_cache_urls+=("$c_url")
    part_s3_urls+=("$s_url")
    part_warm_urls+=("$w_url")
    part_pt_urls+=("$pt_url")
    part_comps+=("$c_comp")
    part_bytes+=("${c_bytes:-0}")
    part_raw_targets+=("$raw_target")
    part_pts+=("${pt_flag:-0}")
  done < <(_sbx_parse_direct_layers "$direct_json" "async")

  if [ "$parse_failed" -ne 0 ] || [ "${#parts[@]}" -eq 0 ] || [ "${#parts[@]}" -ne "${expected_cnt:-0}" ]; then
    printf 'overlay async manifest validation failed\n' > "${status_dir}/overlay-failed"
    _sbx_timing "phase=overlay_async status=failed layers=${#parts[@]} total_ms=0"
    return 1
  fi

  _sbx_async_one_layer() {
    local part="$1" c_url="$2" s_url="$3" w_url="$4" pt_url="$5" comp="$6" bytes="$7" r_target="$8" pt="$9" sparent="${10}"
    local stage_dir rc=0
    stage_dir=$(mktemp -d "${sparent}/async-layer.XXXXXX") || return 1
    chmod 700 "$stage_dir" 2>/dev/null || true
    _sbx_direct_part "$part" "$c_url" "$s_url" "$w_url" "$pt_url" "$comp" "$bytes" "$stage_dir" "$stage_dir" "$layer_py" "$pt" || rc=$?
    if [ "$rc" -eq 0 ]; then
      python3 "$layer_py" merge-root --stage "$stage_dir" --root "$root_dir" --target "$r_target" || rc=$?
    fi
    rm -rf "$stage_dir" 2>/dev/null || true
    return "$rc"
  }

  _sbx_run_async_worker() {
    local t_a0 total_a_ms i spid failed=0 stage_parent=""
    local -a pids=()
    if [ -d "$DISK" ] && [ -w "$DISK" ]; then
      stage_parent="${DISK}/.sbx-stage"
    elif [ -d "$RUN_DIR" ] && [ -w "$RUN_DIR" ]; then
      stage_parent="${RUN_DIR}/.sbx-stage"
    else
      stage_parent="${TMPDIR:-/tmp}"
    fi
    mkdir -p "$stage_parent" 2>/dev/null || true
    chmod 700 "$stage_parent" 2>/dev/null || true
    t_a0=$(_sbx_now_ms)
    for i in "${!parts[@]}"; do
      _sbx_async_one_layer "${parts[$i]}" "${part_cache_urls[$i]}" "${part_s3_urls[$i]}" "${part_warm_urls[$i]}" \
        "${part_pt_urls[$i]}" "${part_comps[$i]}" "${part_bytes[$i]}" "${part_raw_targets[$i]}" \
        "${part_pts[$i]}" "$stage_parent" &
      pids+=($!)
    done
    for spid in "${pids[@]}"; do
      wait "$spid" || failed=1
    done
    total_a_ms=$(( $(_sbx_now_ms) - t_a0 ))
    if [ "$failed" -eq 0 ]; then
      : > "${status_dir}/overlay-ready"
      _sbx_timing "phase=overlay_async status=ready layers=${#parts[@]} total_ms=$total_a_ms"
      return 0
    else
      printf 'overlay async restore failed\n' > "${status_dir}/overlay-failed"
      _sbx_timing "phase=overlay_async status=failed layers=${#parts[@]} total_ms=$total_a_ms"
      return 1
    fi
  }

  if [ "${SBX_ASYNC_WAIT:-0}" = "1" ]; then
    _sbx_run_async_worker
    return $?
  fi
  ( trap '' HUP; _sbx_run_async_worker; rc=$?; rm -f "${RUN_DIR}/sbx-async-overlay.pid"; exit "$rc" ) </dev/null &
  echo "$!" > "${RUN_DIR}/sbx-async-overlay.pid" 2>/dev/null || true
  return 0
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
    _sbx_stream_cache_part "${parts[$i]}" "${part_urls[$i]}" "${part_comps[$i]}" "${part_bytes[$i]}" "${part_targets[$i]}" "cache" &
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
  local disk="$1" restore_json="$2" snap_url="$3" token_file="$4" layer_py="${5:-$(_sbx_runtime_file layer.py)}" direct_json="${6:-${SNAPSHOT_DIR}/direct-restore.json}"
  health_wait_ms=0
  health_tries=0
  restore_ms=0
  local fast_sidecar_ready=0 t_restore=0 t_health=0 snap_token=""
  if [ -s "$direct_json" ]; then
    if _sbx_direct_restore "$disk" "$snap_url" "$direct_json" "$layer_py"; then
      restore_ms=$(( $(_sbx_now_ms) - t_restore ))
      return 0
    fi
    if [ -n "$layer_py" ] && [ -f "$layer_py" ] && command -v python3 >/dev/null 2>&1; then
      t_restore=$(_sbx_now_ms)
      if python3 "$layer_py" restore-direct --disk "$disk" --direct-json "$direct_json" --phase sync; then
        restore_ms=$(( $(_sbx_now_ms) - t_restore ))
        return 0
      fi
    fi
  elif _sbx_fast_restore_cache "$disk" "$restore_json" "$snap_url" "$token_file"; then
    restore_ms=$(( $(_sbx_now_ms) - t_restore ))
    return 0
  fi
  [ -n "$snap_url" ] && [ -e "$token_file" ] || die "could not restore snapshot from S3"
  snap_token=$(cat "$token_file" 2>/dev/null || true)
  if [ "$fast_sidecar_ready" -eq 0 ]; then
    t_health=$(_sbx_now_ms)
    _sbx_wait_snapshot_health "$snap_url" "$snap_token" 3600 || die "snapshot sidecar did not become ready"
    health_wait_ms=$(( $(_sbx_now_ms) - t_health ))
    t_restore=$(_sbx_now_ms)
  fi
  [ "$t_restore" -eq 0 ] && t_restore=$(_sbx_now_ms)
  python3 "$layer_py" restore --url "$snap_url" --token-file "$token_file" --disk "$disk" --restore-json "$restore_json" \
    || die "could not restore snapshot from S3"
  restore_ms=$(( $(_sbx_now_ms) - t_restore ))
}

_sbx_claim_cleanup() {
  local f
  for f in disk-mode disk-gib hosts egress-ca.crt egress-ca.hash snapshot-url exit-id restore-compression restore.json restore-meta.json timeout-seconds; do
    rm -f "${NITRO_DIR}/${f}" 2>/dev/null || true
  done
  rm -f "${SNAPSHOT_DIR}/token" "${SNAPSHOT_DIR}/direct-restore.json" \
    "${RUN_DIR}/sbx-claim-env.sh" "${RUN_DIR}/sbx-claim-command.json" "${RUN_DIR}/sbx-bundle-ready" 2>/dev/null || true
  rm -rf "${RUN_DIR}/sbx-bundle" "${RUN_DIR}/sbx-bundle-root" 2>/dev/null || true
  rmdir "${RUN_DIR}/sbx-claimed" 2>/dev/null || true
}

_sbx_claim() {
  local stream_mode=0
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --stream) stream_mode=1 ;;
      *) echo "sbx: unknown --claim option: $1" >&2; exit 2 ;;
    esac
    shift
  done
  mkdir "${RUN_DIR}/sbx-claimed" 2>/dev/null || { echo "sbx: standby pod already claimed" >&2; exit 2; }
  mkdir -p "$NITRO_DIR" "$SNAPSHOT_DIR" && chmod 700 "$SNAPSHOT_DIR" || {
    rmdir "${RUN_DIR}/sbx-claimed" 2>/dev/null || true
    exit 1
  }

  local agent_py=""
  agent_py=$(_sbx_runtime_file agent.py)
  if command -v python3 >/dev/null 2>&1 && [ -f "$agent_py" ] && grep -q -- '--unpack-claim' "$agent_py" 2>/dev/null; then
    SBX_RUN_DIR="$RUN_DIR" \
    SBX_NITRO_DIR="$NITRO_DIR" \
    SBX_SNAPSHOT_DIR="$SNAPSHOT_DIR" \
    python3 "$agent_py" --unpack-claim - || { _sbx_claim_cleanup; exit 1; }
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c '
import base64
import gzip
import io
import json
import os
import re
import shlex
import shutil
import sys
import tarfile
import tempfile

nitro_dir, snapshot_dir, run_dir = sys.argv[1:4]
raw = sys.stdin.read()
payload = json.loads(raw) if raw.strip() else {}
if not isinstance(payload, dict):
    raise SystemExit("sbx: invalid standby claim payload")

def write_file(path: str, data: bytes, mode: int) -> None:
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    if os.path.lexists(path):
        os.unlink(path)
    fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW, mode)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    os.chmod(path, mode)

nitro_fields = [
    ("disk-mode", str(payload.get("diskMode") or "ephemeral")),
    ("disk-gib", str(payload.get("diskGib") if payload.get("diskGib") is not None else 30)),
    ("hosts", str(payload.get("hosts") or "")),
    ("egress-ca.crt", str(payload.get("egressCaCrt") or "")),
    ("egress-ca.hash", str(payload.get("egressCaHash") or "")),
    ("snapshot-url", str(payload.get("snapshotUrl") or "")),
    ("exit-id", str(payload.get("exitId") or "")),
    ("restore-compression", str(payload.get("restoreCompression") or "")),
    ("restore.json", str(payload.get("restoreJson") or "")),
    ("restore-meta.json", str(payload.get("restoreMetaJson") or "")),
    ("timeout-seconds", str(payload.get("timeoutSeconds") if payload.get("timeoutSeconds") is not None else 0)),
]
snap_fields = [
    ("token", str(payload.get("token") or "")),
    ("direct-restore.json", str(payload.get("directRestoreJson") or "")),
]

env_map = payload.get("env") or {}
env_lines = []
if isinstance(env_map, dict):
    for k, v in env_map.items():
        if isinstance(k, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k) and not k.startswith("SBX_AGENT_"):
            env_lines.append(f"export {k}={shlex.quote(str(v))}\n")

cmd = payload.get("command") or []
if not isinstance(cmd, list):
    cmd = []

# Stage and validate entire bundleB64 BEFORE touching NITRO_DIR / SNAPSHOT_DIR / live bundle dirs.
bundle_b64 = str(payload.get("bundleB64") or "")
stage_bundle = ""
stage_bundle_root = ""
if bundle_b64:
    stage_bundle = tempfile.mkdtemp(prefix=".sbx-claim-bundle-", dir=run_dir)
    stage_bundle_root = tempfile.mkdtemp(prefix=".sbx-claim-broot-", dir=run_dir)
    try:
        raw_bytes = base64.b64decode(bundle_b64, validate=True)
        data = gzip.decompress(raw_bytes) if raw_bytes[:2] == b"\x1f\x8b" else raw_bytes

        def safe_join(base: str, rel: str) -> str:
            clean = rel.lstrip("/")
            if not clean:
                raise ValueError("empty path in bundle")
            base_real = os.path.realpath(base)
            dst_abs = os.path.abspath(os.path.join(base_real, clean))
            if dst_abs == base_real or not dst_abs.startswith(base_real + os.sep):
                raise ValueError(f"bundle path escapes base: {rel}")
            dst_real = os.path.realpath(dst_abs)
            if dst_real == base_real or not dst_real.startswith(base_real + os.sep):
                raise ValueError(f"bundle path escapes base: {rel}")
            return dst_real

        def place_bundle_file(guest_path: str, content: bytes, mode: int) -> None:
            norm = "/" + guest_path.lstrip("/")
            if norm.startswith("/run/sbx/"):
                dst = safe_join(stage_bundle, norm[len("/run/sbx/"):])
            else:
                dst = safe_join(stage_bundle_root, norm)
            write_file(dst, content, mode & 0o777)

        unpacked = False
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tf:
                members = tf.getmembers()
                if members:
                    for m in members:
                        if m.isdir() or not m.isfile():
                            continue
                        fobj = tf.extractfile(m)
                        if fobj is None:
                            continue
                        place_bundle_file(m.name, fobj.read(), m.mode or 0o644)
                    unpacked = True
        except (tarfile.TarError, EOFError, OSError):
            unpacked = False

        if not unpacked:
            for line in data.decode("utf-8").splitlines():
                if not line:
                    continue
                parts = line.split("\0", 2)
                if len(parts) != 3:
                    raise ValueError("malformed compact bundle entry")
                fpath, mode_s, content_b64 = parts
                mode = int(mode_s, 8) if mode_s else 0o644
                place_bundle_file(fpath, base64.b64decode(content_b64, validate=True), mode)

        boot_flags: set[str] = set()
        explicit_flag = str(payload.get("bootFlag") or "").strip()
        if explicit_flag:
            boot_flags.add(explicit_flag)
        cmd_text = " ".join(str(x) for x in cmd)
        for match in re.findall(r"/run/sbx/(go-[A-Za-z0-9_.-]+)", cmd_text):
            boot_flags.add(f"/run/sbx/{match}")
        for flag_path in boot_flags:
            place_bundle_file(flag_path, b"", 0o644)
    except BaseException:
        shutil.rmtree(stage_bundle, ignore_errors=True)
        shutil.rmtree(stage_bundle_root, ignore_errors=True)
        raise

try:
    for fname, val in nitro_fields:
        write_file(os.path.join(nitro_dir, fname), val.encode("utf-8"), 0o644)
    for fname, val in snap_fields:
        write_file(os.path.join(snapshot_dir, fname), val.encode("utf-8"), 0o400)
    write_file(os.path.join(run_dir, "sbx-claim-env.sh"), "".join(env_lines).encode("utf-8"), 0o600)
    write_file(
        os.path.join(run_dir, "sbx-claim-command.json"),
        (json.dumps(cmd, separators=(",", ":")) + "\n").encode("utf-8"),
        0o600,
    )
    bundle_dir = os.path.join(run_dir, "sbx-bundle")
    bundle_root_dir = os.path.join(run_dir, "sbx-bundle-root")
    ready_file = os.path.join(run_dir, "sbx-bundle-ready")
    if bundle_b64:
        shutil.rmtree(bundle_dir, ignore_errors=True)
        shutil.rmtree(bundle_root_dir, ignore_errors=True)
        os.replace(stage_bundle, bundle_dir)
        os.replace(stage_bundle_root, bundle_root_dir)
        write_file(ready_file, b"1\n", 0o600)
    else:
        shutil.rmtree(bundle_dir, ignore_errors=True)
        shutil.rmtree(bundle_root_dir, ignore_errors=True)
        if os.path.lexists(ready_file):
            os.unlink(ready_file)
except BaseException:
    if stage_bundle:
        shutil.rmtree(stage_bundle, ignore_errors=True)
    if stage_bundle_root:
        shutil.rmtree(stage_bundle_root, ignore_errors=True)
    raise
' "$NITRO_DIR" "$SNAPSHOT_DIR" "$RUN_DIR" || { _sbx_claim_cleanup; exit 1; }
  else
    command -v jq >/dev/null 2>&1 || { _sbx_claim_cleanup; echo "sbx: python3 and jq missing for standby claim" >&2; exit 1; }
    local claim_tmp key b64 dst
    claim_tmp=$(mktemp "${TMPDIR:-/tmp}/sbx-claim.XXXXXX") || { _sbx_claim_cleanup; exit 1; }
    chmod 600 "$claim_tmp" || { rm -f "$claim_tmp"; _sbx_claim_cleanup; exit 1; }
    cat > "$claim_tmp" || { rm -f "$claim_tmp"; _sbx_claim_cleanup; exit 1; }
    jq -e 'type == "object"' "$claim_tmp" >/dev/null 2>&1 || { rm -f "$claim_tmp"; _sbx_claim_cleanup; echo "sbx: invalid standby claim JSON" >&2; exit 1; }
    if [ -n "$(jq -r '.bundleB64 // ""' "$claim_tmp" 2>/dev/null || true)" ]; then
      rm -f "$claim_tmp"
      _sbx_claim_cleanup
      echo "sbx: python3 is required to unpack inline bundleB64 during standby claim" >&2
      exit 1
    fi

    (
      umask 077
      jq -r '(.env // {}) | to_entries[] | select((.key | test("^[A-Za-z_][A-Za-z0-9_]*$")) and (.key | startswith("SBX_AGENT_") | not)) | "export " + .key + "=" + (.value | tostring | @sh)' "$claim_tmp" > "${RUN_DIR}/sbx-claim-env.sh"
      jq -c '.command // []' "$claim_tmp" > "${RUN_DIR}/sbx-claim-command.json"
    ) || { rm -f "$claim_tmp"; _sbx_claim_cleanup; exit 1; }

    local f
    for f in disk-mode disk-gib hosts egress-ca.crt egress-ca.hash snapshot-url exit-id restore-compression restore.json restore-meta.json timeout-seconds; do
      : > "${NITRO_DIR}/${f}"
    done
    (
      umask 077
      : > "${SNAPSHOT_DIR}/token"
      : > "${SNAPSHOT_DIR}/direct-restore.json"
    )

    while IFS='|' read -r key b64; do
      [ -n "$key" ] && [ -n "$b64" ] || continue
      case "$key" in
        token|direct-restore.json)
          dst="${SNAPSHOT_DIR}/${key}"
          printf '%s' "$b64" | base64 -d > "$dst"
          chmod 400 "$dst"
          ;;
        *)
          dst="${NITRO_DIR}/${key}"
          printf '%s' "$b64" | base64 -d > "$dst"
          ;;
      esac
    done < <(
      jq -r '
        [
          ["disk-mode", (.diskMode // "ephemeral")],
          ["disk-gib", ((.diskGib // 30) | tostring)],
          ["hosts", (.hosts // "")],
          ["egress-ca.crt", (.egressCaCrt // "")],
          ["egress-ca.hash", (.egressCaHash // "")],
          ["snapshot-url", (.snapshotUrl // "")],
          ["exit-id", (.exitId // "")],
          ["restore-compression", (.restoreCompression // "")],
          ["restore.json", (.restoreJson // "")],
          ["restore-meta.json", (.restoreMetaJson // "")],
          ["timeout-seconds", ((.timeoutSeconds // 0) | tostring)],
          ["token", (.token // "")],
          ["direct-restore.json", (.directRestoreJson // "")]
        ][] | select(.[1] != "") | [.[0], (.[1] | @base64)] | join("|")
      ' "$claim_tmp"
    ) || { rm -f "$claim_tmp"; _sbx_claim_cleanup; exit 1; }

    rm -f "$claim_tmp"
  fi

  local claim_wait=0
  until [ -p "${RUN_DIR}/sbx-claim-fifo" ] && [ -e "${RUN_DIR}/sbx-standby-disk-ready" ]; do
    claim_wait=$((claim_wait + 1))
    [ "$claim_wait" -gt 6000 ] && { _sbx_claim_cleanup; echo "sbx: standby pod disk did not become ready" >&2; exit 1; }
    sleep 0.01
  done
  if [ "$stream_mode" -eq 1 ]; then
    rm -f "${RUN_DIR}/sbx-boot-stream.fifo"
    mkfifo -m 600 "${RUN_DIR}/sbx-boot-stream.fifo" || { echo "sbx: cannot create boot stream fifo" >&2; exit 1; }
  fi
  : > "${RUN_DIR}/sbx-standby-claimed"
  printf 'go\n' > "${RUN_DIR}/sbx-claim-fifo"
  if [ "$stream_mode" -eq 1 ]; then
    local sline=""
    while IFS= read -r sline || [ -n "$sline" ]; do
      printf '%s\n' "$sline"
      case "$sline" in
        S:ready|S:failed|S:failed:*) break ;;
      esac
    done < "${RUN_DIR}/sbx-boot-stream.fifo"
    rm -f "${RUN_DIR}/sbx-boot-stream.fifo" 2>/dev/null || true
  fi
}

_sbx_mount_root() {
  local ldir="${1:-/}"
  mkdir -p "$DISK/upper" "$DISK/work" "$DISK/docker" || return 1
  mount -t overlay overlay -o "lowerdir=${ldir},upperdir=$DISK/upper,workdir=$DISK/work" "$ROOT" || return 1
  local dir file
  for dir in proc sys dev; do
    mount --rbind "/$dir" "$ROOT/$dir" || return 1
    mount --make-rslave "$ROOT/$dir" || true
  done
  mount -t tmpfs -o mode=755 tmpfs "$ROOT/run" || return 1
  mkdir -p "$OVERLAY_STATUS_DIR" && chmod 755 "$OVERLAY_STATUS_DIR" || return 1
  mkdir -p "$ROOT/run/sbx-nitro" || return 1
  mount --bind "$OVERLAY_STATUS_DIR" "$ROOT/run/sbx-nitro" || return 1
  mount -o remount,ro,bind "$ROOT/run/sbx-nitro" || return 1
  for file in hosts resolv.conf hostname; do
    [ -e "/etc/$file" ] && { mount --bind "/etc/$file" "$ROOT/etc/$file" || return 1; }
  done
  mkdir -p "$ROOT/var/lib/docker" && mount --bind "$DISK/docker" "$ROOT/var/lib/docker" || return 1
}

_sbx_is_mounted() {
  local m="${1%/}"
  if command -v mountpoint >/dev/null 2>&1; then
    mountpoint -q "$m" 2>/dev/null
    return $?
  fi
  grep -qE "[[:space:]]${m}([[:space:]]|\$)" /proc/mounts 2>/dev/null
}

_sbx_umount_root() {
  umount "$ROOT/var/lib/docker" 2>/dev/null || true
  local file dir attempt=0
  for file in hosts resolv.conf hostname; do
    umount "$ROOT/etc/$file" 2>/dev/null || true
  done
  umount "$ROOT/run/sbx-nitro" 2>/dev/null || true
  umount "$ROOT/run" 2>/dev/null || true
  for dir in dev sys proc; do
    umount "$ROOT/$dir" 2>/dev/null || umount -l "$ROOT/$dir" 2>/dev/null || true
  done
  while [ "$attempt" -lt 20 ]; do
    if umount "$ROOT" 2>/dev/null || ! _sbx_is_mounted "$ROOT"; then
      return 0
    fi
    attempt=$((attempt + 1))
    sleep 0.05
  done
  ! _sbx_is_mounted "$ROOT"
}

_sbx_prewarm_t3() {
  local bin
  for bin in /usr/local/bin/t3 /usr/bin/t3 /opt/t3/t3 /opt/t3/runtime/versions/*/t3 /root/.t3/runtime/versions/*/t3 /usr/sbin/sshd; do
    [ -f "$bin" ] && cat "$bin" >/dev/null 2>&1 || true
  done
}

_sbx_install_bundle() {
  [ -e "${RUN_DIR}/sbx-bundle-ready" ] || return 0
  if [ -d "${RUN_DIR}/sbx-bundle" ]; then
    mkdir -p "$ROOT/run/sbx" && chmod 700 "$ROOT/run/sbx"
    cp -a "${RUN_DIR}/sbx-bundle/." "$ROOT/run/sbx/" 2>/dev/null || true
    rm -rf "${RUN_DIR}/sbx-bundle" 2>/dev/null || true
  fi
  if [ -d "${RUN_DIR}/sbx-bundle-root" ]; then
    cp -a "${RUN_DIR}/sbx-bundle-root/." "$ROOT/" 2>/dev/null || true
    rm -rf "${RUN_DIR}/sbx-bundle-root" 2>/dev/null || true
  fi
  rm -f "${RUN_DIR}/sbx-bundle-ready" 2>/dev/null || true
  _sbx_bundle_installed=1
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
      unset SBX_AGENT_TOKEN_HASH
      timeout 180 chroot "$ROOT" /run/sbx/stop.sh >/dev/null 2>&1 || true
    fi
    rm -rf "$ROOT/run/sbx/"* 2>/dev/null || true
  fi
  _sbx_upload_snapshot "$snap_id" 0 || exit 1
  : > "${RUN_DIR}/sbx-skip-exit"
  exit 0
fi

if [ "${1:-}" = "--claim" ]; then
  shift
  _sbx_claim "$@"
  exit $?
fi

if [ "${1:-}" = "--restore" ]; then
  shift
  _sbx_restore_layers "${1:?missing disk}" "${2:?missing restore.json}" "${3:-}" "${4:?missing token_file}" "${5:-$(_sbx_runtime_file layer.py)}" "${6:-${SNAPSHOT_DIR}/direct-restore.json}"
  exit $?
fi

if [ "${1:-}" = "--restore-async" ]; then
  shift
  _sbx_start_async_overlays "${1:?missing root}" "${2:?missing direct-restore.json}" "${3:-$(_sbx_runtime_file layer.py)}" "${4:-${OVERLAY_STATUS_DIR}}"
  exit $?
fi

# A container here has no /dev/fd and friends, which bash needs for <(...).
for pair in fd:/proc/self/fd stdin:/proc/self/fd/0 stdout:/proc/self/fd/1 stderr:/proc/self/fd/2; do
  [ -e "/dev/${pair%%:*}" ] || ln -s "${pair#*:}" "/dev/${pair%%:*}" 2>/dev/null || true
done

standby_timeout_s=0
if [ "${1:-}" = "--standby" ] || [ "${1:-}" = "--cold-agent" ]; then
  wait_mode="$1"
  if [ "$wait_mode" = "--standby" ]; then
    standby_ttl="${2:?missing standby ttl}"
    standby_gib="${3:-30}"
  else
    standby_ttl="0"
    standby_gib="${2:-30}"
  fi
  mkdir -p "$NITRO_DIR" "$SNAPSHOT_DIR" "$DISK" "$ROOT" "${RUN_DIR}" || die "cannot initialize standby runtime"
  chmod 700 "$SNAPSHOT_DIR"
  _sbx_copy_runtime_bin "launch.sh" 755 1 || die "missing launch.sh in runtime directory"
  _sbx_copy_runtime_bin "layer.py" 644 1 || die "missing layer.py in runtime directory"
  _sbx_copy_runtime_bin "agent.py" 644 0 || true

  rm -f "${RUN_DIR}/sbx-claim-fifo"
  mkfifo -m 600 "${RUN_DIR}/sbx-claim-fifo" || die "cannot create standby claim fifo"

  _sbx_start_agent
  unset SBX_AGENT_TOKEN_HASH

  standby_mkfs_ms=0
  t_standby_mkfs=$(_sbx_now_ms)
  mkfs_bin=$(_sbx_find_mkfs || true)
  if [ -d /sbx-disk-backing ]; then
    if [ -n "$mkfs_bin" ] && truncate -s "${standby_gib}G" /sbx-disk-backing/disk.img 2>/dev/null \
      && "$mkfs_bin" -q -F -m 0 -E lazy_itable_init=1,lazy_journal_init=1,nodiscard -O ^has_journal /sbx-disk-backing/disk.img >/dev/null 2>&1 \
      && mount -o loop,noatime /sbx-disk-backing/disk.img "$DISK" 2>/dev/null; then
      standby_mkfs_ms=$(( $(_sbx_now_ms) - t_standby_mkfs ))
    else
      rm -f /sbx-disk-backing/disk.img 2>/dev/null || true
      mount --bind /sbx-disk-backing "$DISK" || die "standby disk is not writable"
      standby_mkfs_ms=$(( $(_sbx_now_ms) - t_standby_mkfs ))
    fi
  fi
  mkdir -p "$DISK/upper" "$DISK/work" "$DISK/docker" || die "standby disk directories missing"

  # Pre-mount overlayfs + bind mounts before claim so fresh claims skip mount latency completely.
  standby_premount_ms=0
  t_standby_premount=$(_sbx_now_ms)
  if _sbx_mount_root "/" >/dev/null 2>&1; then
    : > "${RUN_DIR}/sbx-standby-premounted"
    standby_premount_ms=$(( $(_sbx_now_ms) - t_standby_premount ))
  else
    _sbx_umount_root || true
  fi
  _sbx_prewarm_t3 </dev/null >/dev/null 2>&1 &
  if [ "$wait_mode" = "--cold-agent" ]; then
    _sbx_timing "phase=cold_agent_ready mkfs_ms=$standby_mkfs_ms premount_ms=$standby_premount_ms"
  else
    _sbx_timing "phase=standby_ready mkfs_ms=$standby_mkfs_ms premount_ms=$standby_premount_ms"
  fi

  (
    exec 3<>"${RUN_DIR}/sbx-claim-fifo"
    claim_sig=""
    if [ "$standby_ttl" -gt 0 ] 2>/dev/null; then
      IFS= read -r -t "$standby_ttl" -u 3 claim_sig || exit 1
    else
      IFS= read -r -u 3 claim_sig || exit 1
    fi
    [ "$claim_sig" = "go" ]
  ) &
  standby_wait_pid=$!
  trap 'kill -TERM "$standby_wait_pid" 2>/dev/null || true; [ -n "${_sbx_agent_pid:-}" ] && kill -TERM "$_sbx_agent_pid" 2>/dev/null || true; wait "$standby_wait_pid" 2>/dev/null || true; exit 0' TERM INT
  : > "${RUN_DIR}/sbx-standby-disk-ready"
  if ! wait "$standby_wait_pid"; then
    [ -n "${_sbx_agent_pid:-}" ] && kill -TERM "$_sbx_agent_pid" 2>/dev/null || true
    exit 0
  fi
  trap - TERM INT

  standby_cmd=()
  if command -v jq >/dev/null 2>&1; then
    while IFS= read -r -d '' _sbx_arg; do
      standby_cmd+=("$_sbx_arg")
    done < <(jq -j '.[] | tostring + "\u0000"' "${RUN_DIR}/sbx-claim-command.json")
  elif command -v python3 >/dev/null 2>&1; then
    while IFS= read -r -d '' _sbx_arg; do
      standby_cmd+=("$_sbx_arg")
    done < <(python3 -c 'import json, sys
for item in json.load(open(sys.argv[1], encoding="utf-8")):
    sys.stdout.buffer.write(str(item).encode("utf-8") + b"\x00")' "${RUN_DIR}/sbx-claim-command.json")
  else
    die "jq and python3 missing for standby command"
  fi
  [ "${#standby_cmd[@]}" -gt 0 ] || die "missing standby claim command"
  set -- "${standby_cmd[@]}"
  standby_timeout_s=$(cat "${NITRO_DIR}/timeout-seconds" 2>/dev/null || echo "0")
fi

t_boot_start=$(_sbx_now_ms)
mkfs_ms=0
health_wait_ms=0
health_tries=0
restore_ms=0
overlay_ms=0

mkdir -p "$DISK" "$ROOT" || die "the disk is not writable"

disk_mode=$(cat "${NITRO_DIR}/disk-mode" 2>/dev/null || echo "ebs")
if [ ! -e "${RUN_DIR}/sbx-standby-disk-ready" ] && [ "$disk_mode" = "ephemeral" ] && [ -d /sbx-disk-backing ]; then
  disk_gib=$(cat "${NITRO_DIR}/disk-gib" 2>/dev/null || echo "30")
  mkfs_bin=$(_sbx_find_mkfs || true)
  t_mkfs=$(_sbx_now_ms)
  if [ -n "$mkfs_bin" ] && truncate -s "${disk_gib}G" /sbx-disk-backing/disk.img 2>/dev/null \
    && "$mkfs_bin" -q -F -m 0 -E lazy_itable_init=1,lazy_journal_init=1,nodiscard -O ^has_journal /sbx-disk-backing/disk.img >/dev/null 2>&1 \
    && mount -o loop,noatime /sbx-disk-backing/disk.img "$DISK" 2>/dev/null; then
    mkfs_ms=$(( $(_sbx_now_ms) - t_mkfs ))
  else
    rm -f /sbx-disk-backing/disk.img 2>/dev/null || true
    mount --bind /sbx-disk-backing "$DISK" || die "the disk is not writable"
    mkfs_ms=$(( $(_sbx_now_ms) - t_mkfs ))
  fi
fi

needs_sync_restore=0
if [ -s "${NITRO_DIR}/restore.json" ] || [ -s "${NITRO_DIR}/restore-compression" ]; then
  needs_sync_restore=1
elif [ -s "${SNAPSHOT_DIR}/direct-restore.json" ] && _sbx_direct_has_sync "${SNAPSHOT_DIR}/direct-restore.json"; then
  needs_sync_restore=1
fi

if [ "$needs_sync_restore" -eq 1 ] && [ -e "${RUN_DIR}/sbx-standby-premounted" ]; then
  _sbx_umount_root || die "could not unmount standby root before restore"
  rm -f "${RUN_DIR}/sbx-standby-premounted"
  rm -rf "$DISK/upper" "$DISK/work"
  mkdir -p "$DISK/upper" "$DISK/work" "$DISK/docker" || die "could not reset standby overlay directories"
fi

lowerdir="/"
_sbx_layer_py=$(_sbx_runtime_file layer.py)
if [ -s "${NITRO_DIR}/restore.json" ]; then
  snap_url=$(cat "${NITRO_DIR}/snapshot-url" 2>/dev/null || true)
  if [ ! -s "${SNAPSHOT_DIR}/direct-restore.json" ]; then
    [ -e "${SNAPSHOT_DIR}/token" ] && [ -n "$snap_url" ] || die "snapshot sidecar config missing for restore"
  fi
  _sbx_restore_layers "$DISK" "${NITRO_DIR}/restore.json" "$snap_url" "${SNAPSHOT_DIR}/token" "$_sbx_layer_py" "${SNAPSHOT_DIR}/direct-restore.json"
  [ -d "$DISK/base/upper" ] && lowerdir="$DISK/base/upper:/"
elif [ -s "${NITRO_DIR}/restore-compression" ]; then
  restore_comp=$(cat "${NITRO_DIR}/restore-compression")
  snap_url=$(cat "${NITRO_DIR}/snapshot-url" 2>/dev/null || true)
  snap_token=$(cat "${SNAPSHOT_DIR}/token" 2>/dev/null || true)
  [ -n "$snap_url" ] && [ -n "$snap_token" ] || die "snapshot sidecar config missing for restore"
  t_health=$(_sbx_now_ms)
  _sbx_wait_snapshot_health "$snap_url" "$snap_token" 3600 || die "snapshot sidecar did not become ready"
  health_wait_ms=$(( $(_sbx_now_ms) - t_health ))
  t_restore=$(_sbx_now_ms)
  _sbx_http_get "${snap_url}/restore" "$snap_token" \
    | _sbx_decompress "$restore_comp" \
    | _sbx_tar_extract "$DISK"
  rc=("${PIPESTATUS[@]}")
  restore_ms=$(( $(_sbx_now_ms) - t_restore ))
  [ "${rc[0]:-1}" -eq 0 ] && [ "${rc[1]:-1}" -eq 0 ] && [ "${rc[2]:-1}" -eq 0 ] \
    || die "could not restore snapshot from S3 (get=${rc[0]:-1} decompress=${rc[1]:-1} tar=${rc[2]:-1})"
elif [ "$needs_sync_restore" -eq 1 ]; then
  snap_url=$(cat "${NITRO_DIR}/snapshot-url" 2>/dev/null || true)
  _sbx_restore_layers "$DISK" "${NITRO_DIR}/restore.json" "$snap_url" "${SNAPSHOT_DIR}/token" "$_sbx_layer_py" "${SNAPSHOT_DIR}/direct-restore.json"
  [ -d "$DISK/base/upper" ] && lowerdir="$DISK/base/upper:/"
fi

t_overlay=$(_sbx_now_ms)
if [ ! -e "${RUN_DIR}/sbx-standby-premounted" ]; then
  _sbx_mount_root "$lowerdir" || die "could not layer the filesystem over the disk"
fi
_sbx_install_bundle
if [ "$_sbx_bundle_installed" = "1" ] && [ -f "$ROOT/run/sbx/boot.sh" ]; then
  case "${1:-}:${2:-}:${3:-}" in
    bash:-c:*/run/sbx/go-*"/run/sbx/boot.sh"*|sh:-c:*/run/sbx/go-*"/run/sbx/boot.sh"*)
      set -- bash /run/sbx/boot.sh
      ;;
  esac
fi

# The egress proxy's certificate for this boot, never its key. One from an earlier boot goes.
trusted="$ROOT/usr/local/share/ca-certificates/sbx-nitro-egress.crt"
egress_ca_hash=$(cat "${NITRO_DIR}/egress-ca.hash" 2>/dev/null || true)
if [ -s "${NITRO_DIR}/egress-ca.crt" ] || [ -e "$trusted" ]; then
  ca_rc=0
  sync_egress_ca "$ROOT" "${NITRO_DIR}/egress-ca.crt" "$egress_ca_hash" 2>/dev/null || ca_rc=$?
  if [ "$ca_rc" -eq 1 ]; then
    ca_fallback_safe=1
    for _chk in \
      "${ROOT}/usr" "${ROOT}/usr/local" "${ROOT}/usr/local/share" "${ROOT}/usr/local/share/ca-certificates" \
      "${ROOT}/etc" "${ROOT}/etc/ssl" "${ROOT}/etc/ssl/certs" "${ROOT}/etc/ssl/certs/ca-certificates.crt" "$trusted"; do
      if [ -L "$_chk" ]; then
        ca_fallback_safe=0
        break
      fi
    done
    if [ "$ca_fallback_safe" -eq 1 ]; then
      if [ -s "${NITRO_DIR}/egress-ca.crt" ]; then
        mkdir -p "${trusted%/*}" && cp "${NITRO_DIR}/egress-ca.crt" "$trusted"
        chroot "$ROOT" update-ca-certificates >/dev/null 2>&1 || true
      elif [ -e "$trusted" ]; then
        rm -f "$trusted"
        chroot "$ROOT" update-ca-certificates --fresh >/dev/null 2>&1 || true
      fi
    fi
  fi
fi

# The sidecars, and the domains the egress proxy answers for, by name.
if [ -s "${NITRO_DIR}/hosts" ]; then
  { grep -v '# sbx-nitro$' /etc/hosts; cat "${NITRO_DIR}/hosts"; } > "${RUN_DIR}/sbx-hosts" 2>/dev/null
  cat "${RUN_DIR}/sbx-hosts" > /etc/hosts 2>/dev/null || true
fi

# Launch any phase="async" overlays in the background alongside guest boot.
rm -f "${OVERLAY_STATUS_DIR}/overlay-async" "${OVERLAY_STATUS_DIR}/overlay-ready" "${OVERLAY_STATUS_DIR}/overlay-failed" 2>/dev/null || true
if [ -s "${SNAPSHOT_DIR}/direct-restore.json" ]; then
  _sbx_start_async_overlays "$ROOT" "${SNAPSHOT_DIR}/direct-restore.json" "$_sbx_layer_py" "$OVERLAY_STATUS_DIR"
fi

# Start in-pod agent on direct cold pods too (if not already started by --standby / --cold-agent).
if [ -z "${_sbx_agent_pid:-}" ] && [ -n "${SBX_AGENT_TOKEN_HASH:-}" ]; then
  _sbx_start_agent
fi
unset SBX_AGENT_TOKEN_HASH

overlay_ms=$(( $(_sbx_now_ms) - t_overlay ))
: > "$READY"
boot_ready_ms=$(( $(_sbx_now_ms) - t_boot_start ))
_sbx_timing "phase=boot mkfs_ms=$mkfs_ms health_wait_ms=$health_wait_ms health_tries=$health_tries restore_ms=$restore_ms overlay_ms=$overlay_ms boot_ready_ms=$boot_ready_ms"

timeout_pid=""
if [ "${standby_timeout_s:-0}" -gt 0 ] 2>/dev/null; then
  ( sleep "$standby_timeout_s"; kill -TERM $$ 2>/dev/null || true ) &
  timeout_pid=$!
fi

child=""
trap '[ -n "$child" ] && kill -TERM "$child" 2>/dev/null || true' TERM INT
_sbx_stream_fd_open=0
if [ -p "${RUN_DIR}/sbx-boot-stream.fifo" ] && command -v python3 >/dev/null 2>&1; then
  (
    if [ -f "${RUN_DIR}/sbx-claim-env.sh" ]; then
      set -a
      . "${RUN_DIR}/sbx-claim-env.sh"
      set +a
    fi
    unset SBX_AGENT_TOKEN_HASH
    exec python3 -c '
import errno, fcntl, os, sys, time
fifo, root = sys.argv[1], sys.argv[2]
cmd = sys.argv[3:]
fd = None
deadline = time.monotonic() + 0.5
while True:
    try:
        fd = os.open(fifo, os.O_WRONLY | os.O_NONBLOCK)
        break
    except OSError as e:
        if e.errno == errno.ENXIO and time.monotonic() < deadline:
            time.sleep(0.01)
            continue
        fd = None
        break
if fd is not None:
    flags = fcntl.fcntl(fd, fcntl.F_GETFL)
    fcntl.fcntl(fd, fcntl.F_SETFL, flags & ~os.O_NONBLOCK)
    if fd != 9:
        os.dup2(fd, 9)
        os.close(fd)
    os.set_inheritable(9, True)
    os.environ["SBX_STREAM_FD"] = "9"
else:
    os.environ.pop("SBX_STREAM_FD", None)
    try:
        os.unlink(fifo)
    except OSError:
        pass
os.environ.pop("SBX_AGENT_TOKEN_HASH", None)
os.execvp("chroot", ["chroot", root, *cmd])
' "${RUN_DIR}/sbx-boot-stream.fifo" "$ROOT" "$@"
  ) &
  child=$!
elif [ -p "${RUN_DIR}/sbx-boot-stream.fifo" ]; then
  exec 9>"${RUN_DIR}/sbx-boot-stream.fifo"
  export SBX_STREAM_FD=9
  _sbx_stream_fd_open=1
  (
    if [ -f "${RUN_DIR}/sbx-claim-env.sh" ]; then
      set -a
      . "${RUN_DIR}/sbx-claim-env.sh"
      set +a
    fi
    unset SBX_AGENT_TOKEN_HASH
    exec chroot "$ROOT" "$@"
  ) &
  child=$!
  exec 9>&-
  unset SBX_STREAM_FD
  _sbx_stream_fd_open=0
else
  (
    if [ -f "${RUN_DIR}/sbx-claim-env.sh" ]; then
      set -a
      . "${RUN_DIR}/sbx-claim-env.sh"
      set +a
    fi
    unset SBX_AGENT_TOKEN_HASH
    exec chroot "$ROOT" "$@"
  ) &
  child=$!
fi
wait "$child"
code=$?
# A signal ends `wait` before the command has ended: what it writes on its way out is kept too.
while kill -0 "$child" 2>/dev/null; do
  wait "$child"
  code=$?
done
[ -n "$timeout_pid" ] && kill "$timeout_pid" 2>/dev/null || true
[ "$disk_mode" != "ephemeral" ] && sync

if [ -e "$READY" ] && [ ! -e "${RUN_DIR}/sbx-skip-exit" ] && [ -s "${NITRO_DIR}/snapshot-url" ] && [ -s "${NITRO_DIR}/exit-id" ]; then
  snap_url=$(cat "${NITRO_DIR}/snapshot-url" 2>/dev/null || true)
  snap_token=$(cat "${SNAPSHOT_DIR}/token" 2>/dev/null || true)
  if [ -n "$snap_url" ] && _sbx_http_health "${snap_url}/health" "$snap_token"; then
    if [ -x "$ROOT/run/sbx/stop.sh" ] && [ ! -e "$ROOT/run/sbx/stopped" ]; then
      unset SBX_AGENT_TOKEN_HASH
      timeout 60 chroot "$ROOT" /run/sbx/stop.sh >/dev/null 2>&1 || true
      rm -rf "$ROOT/run/sbx/"* 2>/dev/null || true
      [ "$disk_mode" != "ephemeral" ] && sync
    fi
    exit_id=$(cat "${NITRO_DIR}/exit-id" 2>/dev/null || true)
    [ -n "$exit_id" ] && _sbx_upload_snapshot "$exit_id" 1 || true
  fi
fi

[ -n "${_sbx_agent_pid:-}" ] && kill -TERM "$_sbx_agent_pid" 2>/dev/null || true
exit "$code"
