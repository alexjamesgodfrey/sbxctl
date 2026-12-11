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
LAZY_NYDUS_ROOT="${SBX_LAZY_NYDUS_ROOT:-${RUN_DIR}/nydus-root}"
LAZY_BASE_DIR="${SBX_LAZY_BASE_DIR:-${LAZY_NYDUS_ROOT}/base}"
LAZY_OVERLAY_PREFIX="${SBX_LAZY_OVERLAY_PREFIX:-${LAZY_NYDUS_ROOT}/overlay}"
LAZY_PIDS_FILE="${RUN_DIR}/sbx-lazy.pids"
NYDUS_PROXY_PID_FILE="${RUN_DIR}/nydus-proxy.pid"
NYDUS_PROXY_PORT_FILE="${RUN_DIR}/nydus-proxy.port"
NYDUS_LAYERS_FILE="${RUN_DIR}/nydus-layers.json"
NYDUS_CTRL_SOCK="${RUN_DIR}/nydus-ctrl.sock"
NYDUSD_SHARED_PID_FILE="${RUN_DIR}/nydusd-shared.pid"
# In the pod's own /run, which is not the sandbox's (never bind-mounted into $ROOT).
READY="${RUN_DIR}/sbx-root-ready"
FAILED="${RUN_DIR}/sbx-root-failed"
OVERLAY_STATUS_DIR="${SBX_OVERLAY_STATUS_DIR:-${RUN_DIR}/sbx-overlay-status}"
DISK_FS=""
UPPER_PARENT=""
UPPER_DIR=""
WORK_DIR=""
DOCKER_DIR=""
_sbx_agent_pid=""
_sbx_bundle_installed=0
_sbx_rollback_requested=0
_sbx_term_requested=0
_sbx_lock_held=0
child=""
code=0
timeout_pid=""

_sbx_refresh_disk_vars() {
  if [ -s "${RUN_DIR}/sbx-disk-fs" ]; then
    DISK_FS=$(cat "${RUN_DIR}/sbx-disk-fs" 2>/dev/null || echo "ext4")
  elif [ -d "$DISK/active" ] && [ ! -d "$DISK/upper" ]; then
    DISK_FS="btrfs"
  else
    DISK_FS="${DISK_FS:-ext4}"
  fi
  if [ "$DISK_FS" = "btrfs" ]; then
    UPPER_PARENT="$DISK/active"
    UPPER_DIR="$DISK/active/upper"
    WORK_DIR="$DISK/active/work"
    DOCKER_DIR="$DISK/docker"
  else
    UPPER_PARENT="$DISK"
    UPPER_DIR="$DISK/upper"
    WORK_DIR="$DISK/work"
    DOCKER_DIR="$DISK/docker"
  fi
}

_sbx_refresh_disk_vars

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
  local msg="$1" fifo="${RUN_DIR}/sbx-boot-stream.fifo"
  if [ -p "$fifo" ]; then
    if command -v python3 >/dev/null 2>&1; then
      python3 - "$fifo" "$msg" <<'SBX_STREAM_FAIL' >/dev/null 2>&1 || true
import errno, fcntl, os, sys, time
fifo, msg = sys.argv[1], sys.argv[2]
deadline = time.monotonic() + 1.0
fd = None
while time.monotonic() < deadline:
    try:
        fd = os.open(fifo, os.O_WRONLY | os.O_NONBLOCK)
        break
    except OSError as e:
        if e.errno != errno.ENXIO:
            break
        time.sleep(0.02)
if fd is not None:
    try:
        flags = fcntl.fcntl(fd, fcntl.F_GETFL)
        fcntl.fcntl(fd, fcntl.F_SETFL, flags & ~os.O_NONBLOCK)
        os.write(fd, f"S:failed: {msg}\n".encode("utf-8", errors="replace"))
    finally:
        os.close(fd)
SBX_STREAM_FAIL
    else
      (
        exec 9>"$fifo" 2>/dev/null || exit 0
        printf 'S:failed: %s\n' "$msg" >&9 2>/dev/null || true
      ) &
      local wp=$! tries=0
      while kill -0 "$wp" 2>/dev/null && [ "$tries" -lt 40 ]; do
        sleep 0.05
        tries=$((tries + 1))
      done
      kill "$wp" 2>/dev/null || true
      wait "$wp" 2>/dev/null || true
    fi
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
  local url="$1" token="${2:-}" code=""
  if command -v curl >/dev/null 2>&1; then
    if [ -n "$token" ]; then
      code=$(curl -s --connect-timeout 1 --max-time 3 -H "X-Sbx-Snapshot-Token: $token" -o /dev/null -w "%{http_code}" "$url" 2>/dev/null || true)
    else
      code=$(curl -s --connect-timeout 1 --max-time 3 -o /dev/null -w "%{http_code}" "$url" 2>/dev/null || true)
    fi
    printf '%s\n' "${code:-000}"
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
  local comp="$1" is_live="${2:-0}"
  if [ "$comp" = "zstd" ]; then
    if [ "$is_live" = "1" ]; then
      _sbx_run_bg 1 zstd -T2 -1 -c
    else
      zstd -T0 -1 -c
    fi
  elif command -v pigz >/dev/null 2>&1; then
    if [ "$is_live" = "1" ]; then
      _sbx_run_bg 1 pigz -p 2 -1 -c
    else
      pigz -1 -c
    fi
  else
    _sbx_run_bg "$is_live" gzip -1 -c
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

_SBX_TAR_XATTRS=(--xattrs --xattrs-include='*' --xattrs-exclude='security.selinux')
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

_sbx_find_bin() {
  local name="$1" cand
  for cand in "$name" "/sbin/${name}" "/usr/sbin/${name}" "/bin/${name}" "/usr/bin/${name}"; do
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

_sbx_find_mkfs() {
  _sbx_find_bin mkfs.ext4
}

_sbx_kernel_has_fs() {
  local fs="$1"
  local proc_fs="${SBX_PROC_FILESYSTEMS:-/proc/filesystems}"
  if [ -r "$proc_fs" ] && grep -qw "$fs" "$proc_fs" 2>/dev/null; then
    return 0
  fi
  if command -v modprobe >/dev/null 2>&1 && modprobe "$fs" >/dev/null 2>&1; then
    [ -r "$proc_fs" ] && grep -qw "$fs" "$proc_fs" 2>/dev/null && return 0
  fi
  return 1
}

_sbx_empty_dir() {
  local dir="$1"
  [ -n "$dir" ] && [ "$dir" != "/" ] && [ "$dir" != "$ROOT" ] && [ "$dir" != "$DISK" ] && [ "$dir" != "$UPPER_PARENT" ] || return 0
  mkdir -p "$dir" 2>/dev/null || return 1
  find "$dir" -mindepth 1 -maxdepth 1 -exec rm -rf -- {} + 2>/dev/null || true
}

_sbx_move_dir_contents() {
  local src="$1" dst="$2" entry
  [ -d "$src" ] || return 0
  mkdir -p "$dst"
  while IFS= read -r -d '' entry; do
    mv "$entry" "$dst/" 2>/dev/null || true
  done < <(find "$src" -mindepth 1 -maxdepth 1 -print0 2>/dev/null)
  rmdir "$src" 2>/dev/null || true
}

_sbx_smoke_test_overlay() {
  local upper="$1" work="$2"
  local probe_dir="${RUN_DIR}/sbx-ovl-probe-$$"
  mkdir -p "$probe_dir" || return 1
  if mount -t overlay overlay -o "lowerdir=/,upperdir=${upper},workdir=${work}" "$probe_dir" >/dev/null 2>&1; then
    if umount "$probe_dir" >/dev/null 2>&1; then
      rmdir "$probe_dir" 2>/dev/null || true
      _sbx_empty_dir "$work"
      return 0
    fi
    umount -l "$probe_dir" >/dev/null 2>&1 || true
    rmdir "$probe_dir" 2>/dev/null || true
    _sbx_empty_dir "$work"
    return 1
  fi
  rmdir "$probe_dir" 2>/dev/null || true
  _sbx_empty_dir "$work"
  return 1
}

_sbx_init_disk() {
  local gib="${1:-30}"
  local backing="${SBX_DISK_BACKING_DIR:-/sbx-disk-backing}"
  local img="${backing}/disk.img"

  mkdir -p "$DISK" "$ROOT" "$RUN_DIR" || return 1

  if [ ! -d "$backing" ]; then
    if [ ! -s "${RUN_DIR}/sbx-disk-fs" ]; then
      printf '%s\n' "ext4" > "${RUN_DIR}/sbx-disk-fs"
    fi
    _sbx_refresh_disk_vars
    mkdir -p "$UPPER_DIR" "$WORK_DIR" "$DOCKER_DIR" || return 1
    return 0
  fi

  # Tier A: btrfs (preferred — <10ms atomic subvolume CoW snapshots)
  local mkfs_btrfs btrfs_bin
  mkfs_btrfs=$(_sbx_find_bin mkfs.btrfs || true)
  btrfs_bin=$(_sbx_find_bin btrfs || true)
  if [ -n "$mkfs_btrfs" ] && [ -n "$btrfs_bin" ] && _sbx_kernel_has_fs btrfs; then
    rm -f "$img" 2>/dev/null || true
    if truncate -s "${gib}G" "$img" 2>/dev/null \
      && { "$mkfs_btrfs" -q -f -K -O no-holes,free-space-tree "$img" >/dev/null 2>&1 || "$mkfs_btrfs" -f -K -O no-holes,free-space-tree "$img" >/dev/null 2>&1 || "$mkfs_btrfs" -f "$img" >/dev/null 2>&1; } \
      && mount -o loop,noatime,compress=no,space_cache=v2 "$img" "$DISK" 2>/dev/null; then
      # OverlayFS requires upperdir and workdir inside the SAME btrfs subvolume to avoid EXDEV.
      if "$btrfs_bin" subvolume create "$DISK/active" >/dev/null 2>&1 \
        && "$btrfs_bin" subvolume create "$DISK/docker" >/dev/null 2>&1 \
        && mkdir -p "$DISK/active/upper" "$DISK/active/work" \
        && _sbx_smoke_test_overlay "$DISK/active/upper" "$DISK/active/work"; then
        printf '%s\n' "btrfs" > "${RUN_DIR}/sbx-disk-fs"
        _sbx_refresh_disk_vars
        return 0
      fi
      umount "$DISK" 2>/dev/null || umount -l "$DISK" 2>/dev/null || true
    fi
    rm -f "$img" 2>/dev/null || true
  fi

  # Tier B: xfs with reflinks (secondary CoW fallback)
  local mkfs_xfs
  mkfs_xfs=$(_sbx_find_bin mkfs.xfs || true)
  if [ -n "$mkfs_xfs" ] && _sbx_kernel_has_fs xfs; then
    rm -f "$img" 2>/dev/null || true
    if truncate -s "${gib}G" "$img" 2>/dev/null \
      && "$mkfs_xfs" -q -f -K -m reflink=1,crc=1 "$img" >/dev/null 2>&1 \
      && mount -o loop,noatime "$img" "$DISK" 2>/dev/null; then
      if mkdir -p "$DISK/upper" "$DISK/work" "$DISK/docker" \
        && _sbx_smoke_test_overlay "$DISK/upper" "$DISK/work"; then
        printf '%s\n' "xfs" > "${RUN_DIR}/sbx-disk-fs"
        _sbx_refresh_disk_vars
        return 0
      fi
      umount "$DISK" 2>/dev/null || umount -l "$DISK" 2>/dev/null || true
    fi
    rm -f "$img" 2>/dev/null || true
  fi

  # Tier C: ext4 (universal fallback)
  local mkfs_ext4
  mkfs_ext4=$(_sbx_find_mkfs || true)
  if [ -n "$mkfs_ext4" ]; then
    rm -f "$img" 2>/dev/null || true
    if truncate -s "${gib}G" "$img" 2>/dev/null \
      && "$mkfs_ext4" -q -F -m 0 -E lazy_itable_init=1,lazy_journal_init=1,nodiscard -O ^has_journal "$img" >/dev/null 2>&1 \
      && mount -o loop,noatime "$img" "$DISK" 2>/dev/null; then
      if mkdir -p "$DISK/upper" "$DISK/work" "$DISK/docker" \
        && _sbx_smoke_test_overlay "$DISK/upper" "$DISK/work"; then
        printf '%s\n' "ext4" > "${RUN_DIR}/sbx-disk-fs"
        _sbx_refresh_disk_vars
        return 0
      fi
      umount "$DISK" 2>/dev/null || umount -l "$DISK" 2>/dev/null || true
    fi
    rm -f "$img" 2>/dev/null || true
  fi

  # Tier D: bind mount fallback
  rm -f "$img" 2>/dev/null || true
  mount --bind "$backing" "$DISK" || return 1
  printf '%s\n' "bind" > "${RUN_DIR}/sbx-disk-fs"
  _sbx_refresh_disk_vars
  mkdir -p "$UPPER_DIR" "$WORK_DIR" "$DOCKER_DIR" || return 1
  return 0
}

_sbx_bg_prefix_init() {
  _sbx_bg_cmd=()
  if command -v ionice >/dev/null 2>&1 && ionice -c3 true >/dev/null 2>&1; then
    _sbx_bg_cmd+=(ionice -c3)
  fi
  if command -v nice >/dev/null 2>&1 && nice -n 19 true >/dev/null 2>&1; then
    _sbx_bg_cmd+=(nice -n 19)
  fi
}

_sbx_run_bg() {
  local is_live="$1"
  shift
  if [ "$is_live" = "1" ] && [ -n "${_sbx_bg_cmd[*]+set}" ] && [ "${#_sbx_bg_cmd[@]}" -gt 0 ]; then
    "${_sbx_bg_cmd[@]}" "$@"
  else
    "$@"
  fi
}

_sbx_lock_acquire() {
  [ "$_sbx_lock_held" = "1" ] && return 0
  command -v flock >/dev/null 2>&1 || return 0
  mkdir -p "$RUN_DIR" 2>/dev/null || true
  exec 8>"${RUN_DIR}/sbx-disk.lock" || return 1
  if ! flock -w "${1:-30}" 8; then
    { exec 8>&-; } 2>/dev/null || true
    return 1
  fi
  _sbx_lock_held=1
}

_sbx_lock_release() {
  if [ "$_sbx_lock_held" = "1" ]; then
    { exec 8>&-; } 2>/dev/null || true
    _sbx_lock_held=0
  fi
}

_sbx_url_encode() {
  local s="$1"
  if [[ "$s" =~ ^[A-Za-z0-9_.-]+$ ]]; then
    printf '%s' "$s"
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c 'import sys, urllib.parse; sys.stdout.write(urllib.parse.quote(sys.argv[1], safe=""))' "$s"
  else
    printf '%s' "$s"
  fi
}

_sbx_disk_free_pct() {
  local dir="$1"
  if [ -n "${SBX_TEST_DISK_FREE_PCT:-}" ]; then
    echo "$SBX_TEST_DISK_FREE_PCT"
    return 0
  fi
  local pct
  pct=$(df -Pk "$dir" 2>/dev/null | awk 'NR==2 && $2 > 0 { printf "%d", ($4 * 100) / $2 }')
  if [[ "$pct" =~ ^[0-9]+$ ]]; then
    echo "$pct"
  else
    echo "100"
  fi
}

_sbx_btrfs_del_subvol() {
  local btrfs_bin="$1" target="$2"
  [ -n "$btrfs_bin" ] && [ -e "$target" ] || return 1
  if "$btrfs_bin" subvolume delete "$target" >/dev/null 2>&1; then
    "$btrfs_bin" filesystem sync "$DISK" >/dev/null 2>&1 || true
    return 0
  fi
  return 1
}

_sbx_delete_local_snapshot() {
  local snap_dir="$1"
  [ -n "$snap_dir" ] && [ -e "$snap_dir" ] || return 0
  if [ "$DISK_FS" = "btrfs" ]; then
    local btrfs_bin
    btrfs_bin=$(_sbx_find_bin btrfs || true)
    if [ -n "$btrfs_bin" ]; then
      _sbx_btrfs_del_subvol "$btrfs_bin" "$snap_dir/active" || true
      _sbx_btrfs_del_subvol "$btrfs_bin" "$snap_dir/docker" || true
    fi
  fi
  rm -rf "$snap_dir" 2>/dev/null || true
}

_sbx_prune_local_snapshots() {
  local max_keep="${1:-${SBX_LOCAL_COW_SNAPSHOTS:-3}}"
  local min_free="${SBX_LOCAL_COW_MIN_FREE_PCT:-20}"
  local snaps_root="$DISK/.snapshots"
  [ -d "$snaps_root" ] || return 0

  local -a entries=()
  local entry
  while IFS= read -r entry; do
    [ -n "$entry" ] && entries+=("$entry")
  done < <(ls -1tr "$snaps_root" 2>/dev/null || true)

  local total="${#entries[@]}" idx=0 free_pct
  free_pct=$(_sbx_disk_free_pct "$DISK")
  while [ "$idx" -lt "$total" ]; do
    local remaining=$((total - idx))
    if [ "$remaining" -le "$max_keep" ] && [ "$free_pct" -ge "$min_free" ]; then
      break
    fi
    _sbx_delete_local_snapshot "${snaps_root}/${entries[$idx]}"
    idx=$((idx + 1))
    free_pct=$(_sbx_disk_free_pct "$DISK")
  done
}

_sbx_extract_base_id() {
  local direct_json="${1:-}" meta_json="${2:-}" fallback_id="${3:-}"
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$direct_json" "$meta_json" "$fallback_id" <<'SBX_BASE_ID' 2>/dev/null || true
import json, os, re, sys, urllib.parse

direct_p, meta_p, fallback = sys.argv[1:4]
def load(p):
    if p and os.path.isfile(p):
        try:
            with open(p, encoding="utf-8") as f:
                d = json.load(f)
            return d if isinstance(d, dict) else {}
        except Exception:
            return {}
    return {}

def id_from_url(u):
    if not u:
        return ""
    parsed = urllib.parse.urlsplit(u)
    qs = urllib.parse.parse_qs(parsed.query)
    key = (qs.get("key") or [""])[0]
    if key:
        m = re.search(r"(?:^|/)([^/]+?)(?:\.tar(?:\.[A-Za-z0-9]+)?|\.nydus)$", key)
        return m.group(1) if m else key
    m = re.search(r"/([^/]+?)(?:\.tar(?:\.[A-Za-z0-9]+)?|\.nydus)$", parsed.path)
    return m.group(1) if m else ""

d = load(direct_p)
m = load(meta_p)
bid = str(m.get("base_id") or d.get("baseId") or "").strip()
if not bid:
    base = d.get("base")
    if not isinstance(base, dict):
        for l in (d.get("layers") or []):
            if isinstance(l, dict) and l.get("name") == "base":
                base = l
                break
    if isinstance(base, dict):
        bid = str(base.get("id") or "").strip()
        if not bid:
            bid = id_from_url(str(base.get("cacheUrl") or "")) or id_from_url(str(base.get("s3Url") or ""))
if not bid and fallback:
    has_delta = isinstance(d.get("delta"), dict) or any(
        isinstance(l, dict) and l.get("name") == "delta" for l in (d.get("layers") or [])
    )
    if not has_delta:
        bid = fallback
if bid:
    print(bid)
SBX_BASE_ID
  fi
}

_sbx_record_base_id() {
  local bid
  bid=$(_sbx_extract_base_id "${1:-}" "${2:-}" "${3:-}")
  if [ -n "$bid" ]; then
    printf '%s\n' "$bid" > "$DISK/.base-id" 2>/dev/null || true
  elif [ ! -d "$DISK/base/upper" ] && ! _sbx_lazy_base_alive; then
    rm -f "$DISK/.base-id" 2>/dev/null || true
  fi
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

_sbx_stop_async_overlays() {
  local pid=""
  if [ -s "${RUN_DIR}/sbx-async-overlay.pid" ]; then
    pid=$(cat "${RUN_DIR}/sbx-async-overlay.pid" 2>/dev/null || true)
  fi
  if [[ "$pid" =~ ^[0-9]+$ ]] && [ "$pid" -gt 1 ]; then
    if [ -d /proc ] && command -v python3 >/dev/null 2>&1; then
      python3 - "$pid" <<'SBX_KILL_ASYNC' 2>/dev/null || true
import os, signal, sys, time

root_pid = int(sys.argv[1])
self_pid = os.getpid()

def descendants() -> set[int]:
    children: dict[int, list[int]] = {}
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        p = int(name)
        if p in (1, self_pid):
            continue
        try:
            with open(f"/proc/{p}/stat", "r", encoding="utf-8", errors="ignore") as f:
                raw = f.read()
            rparen = raw.rfind(")")
            if rparen > 0:
                rest = raw[rparen + 2 :].split()
                if len(rest) >= 2:
                    children.setdefault(int(rest[1]), []).append(p)
        except OSError:
            pass
    out: set[int] = set()
    stack = [root_pid]
    while stack:
        cur = stack.pop()
        if cur in out or cur in (1, self_pid):
            continue
        if os.path.exists(f"/proc/{cur}"):
            out.add(cur)
            stack.extend(children.get(cur, []))
    return out

def alive(pids: set[int]) -> set[int]:
    out = set()
    for p in pids:
        try:
            os.kill(p, 0)
            with open(f"/proc/{p}/stat", "r", encoding="utf-8", errors="ignore") as f:
                raw = f.read()
            rparen = raw.rfind(")")
            if rparen > 0 and raw[rparen + 2 : rparen + 3] == "Z":
                continue
            out.add(p)
        except OSError:
            pass
    return out

targets = descendants()
for p in targets:
    try:
        os.kill(p, signal.SIGTERM)
    except OSError:
        pass
deadline = time.monotonic() + 2.0
while time.monotonic() < deadline and alive(targets | descendants()):
    time.sleep(0.05)
still = alive(targets | descendants())
for p in still:
    try:
        os.kill(p, signal.SIGKILL)
    except OSError:
        pass
k_deadline = time.monotonic() + 0.5
while time.monotonic() < k_deadline and alive(still | descendants()):
    time.sleep(0.02)
SBX_KILL_ASYNC
    else
      kill -TERM "$pid" 2>/dev/null || true
    fi
    wait "$pid" 2>/dev/null || true
  fi
  rm -f "${RUN_DIR}/sbx-async-overlay.pgid" "${RUN_DIR}/sbx-async-overlay.pid" 2>/dev/null || true
}

_sbx_upload_part_archive() {
  local layer_py="$1" url="$2" snap_id="$3" comp="$4" part="$5" src_dir="$6" local_keys_file="$7" is_live="${8:-0}" allow_tar_warn="${9:-1}"
  shift 9
  local -a extra_tar=("$@")
  local -a lpy_local_args=()
  [ -n "$local_keys_file" ] && lpy_local_args=(--local-keys-file "$local_keys_file")
  local -a tar_flags=(${_SBX_TAR_XATTRS[@]+"${_SBX_TAR_XATTRS[@]}"} --numeric-owner ${_SBX_TAR_WARN[@]+"${_SBX_TAR_WARN[@]}"} ${extra_tar[@]+"${extra_tar[@]}"})

  _sbx_run_bg "$is_live" tar "${tar_flags[@]}" -cf - -C "$src_dir" "$part" \
    | _sbx_compress "$comp" "$is_live" \
    | _sbx_run_bg "$is_live" python3 "$layer_py" upload --url "$url" --token-file "${SNAPSHOT_DIR}/token" --id "$snap_id" --compression "$comp" --part "$part" ${lpy_local_args[@]+"${lpy_local_args[@]}"}
  local rc=("${PIPESTATUS[@]}")
  local tar_rc="${rc[0]:-1}" comp_rc="${rc[1]:-1}" put_rc="${rc[2]:-1}"
  if [ "$put_rc" -eq 75 ]; then
    echo "sbx: local blob-cache write-through rejected large $part stream (code=75); retrying sync S3" >&2
    _sbx_run_bg "$is_live" tar "${tar_flags[@]}" -cf - -C "$src_dir" "$part" \
      | _sbx_compress "$comp" "$is_live" \
      | _sbx_run_bg "$is_live" python3 "$layer_py" upload --url "$url" --token-file "${SNAPSHOT_DIR}/token" --id "$snap_id" --compression "$comp" --part "$part" --sync-s3
    rc=("${PIPESTATUS[@]}")
    tar_rc="${rc[0]:-1}"; comp_rc="${rc[1]:-1}"; put_rc="${rc[2]:-1}"
  fi
  local tar_ok=0
  if [ "$tar_rc" -eq 0 ] || { [ "$allow_tar_warn" = "1" ] && [ "$tar_rc" -eq 1 ]; }; then
    tar_ok=1
  fi
  if [ "$tar_ok" -ne 1 ] || [ "$comp_rc" -ne 0 ] || [ "$put_rc" -ne 0 ]; then
    echo "sbx: snapshot $part upload failed (tar=$tar_rc compress=$comp_rc upload=$put_rc)" >&2
    return 1
  fi
  return 0
}

_sbx_upload_part_nydus() {
  local nydus_py="$1" layer_py="$2" url="$3" snap_id="$4" src_upper="$5" local_keys_file="$6" toc_meta_file="$7" is_live="${8:-0}" allow_warn="${9:-1}"
  local -a lpy_local_args=()
  [ -n "$local_keys_file" ] && lpy_local_args=(--local-keys-file "$local_keys_file")
  local -a toc_args=()
  [ -n "$toc_meta_file" ] && toc_args=(--toc-meta-file "$toc_meta_file")

  local sbx_nfs_bin=""
  if [ "${SBX_DISABLE_NFS:-0}" != "1" ] && [ "${SBX_NYDUS_PACKER:-auto}" != "python" ] && declare -F _sbx_find_sbx_nfs >/dev/null 2>&1; then
    sbx_nfs_bin=$(_sbx_find_sbx_nfs || true)
  fi

  if [ -n "$sbx_nfs_bin" ]; then
    local pack_threads=0
    [ "$is_live" = "1" ] && pack_threads=4
    local -a rust_pack_args=(--src "$src_upper" --exclude-throwaway --compressor lz4_block --threads "$pack_threads")
    { [ "$is_live" = "1" ] || [ "$allow_warn" = "1" ]; } && rust_pack_args+=(--live)
    [ -n "$toc_meta_file" ] && rust_pack_args+=(--meta-out "$toc_meta_file")

    local pack_err_file=""
    pack_err_file=$(mktemp "${TMPDIR:-/tmp}/sbx-nydus-pack-err.XXXXXX" 2>/dev/null || true)
    local rc=() pack_rc=1 put_rc=1 skip_pipe=0

    if [ "${SBX_NYDUS_DIRECT_UPLOAD:-1}" != "0" ]; then
      local -a direct_args=(--upload-url "$url" --token-file "${SNAPSHOT_DIR}/token" --snap-id "$snap_id" --compression-label zstd)
      [ -n "$local_keys_file" ] && direct_args+=(--local-keys-file "$local_keys_file")
      local direct_rc=0
      if [ -n "$pack_err_file" ]; then
        _sbx_run_bg "$is_live" "$sbx_nfs_bin" pack "${rust_pack_args[@]}" "${direct_args[@]}" 2>"$pack_err_file" || direct_rc=$?
      else
        _sbx_run_bg "$is_live" "$sbx_nfs_bin" pack "${rust_pack_args[@]}" "${direct_args[@]}" || direct_rc=$?
      fi
      if [ "$direct_rc" -eq 0 ]; then
        if [ -n "$pack_err_file" ] && [ -s "$pack_err_file" ]; then
          grep -E '^sbx-timing:' "$pack_err_file" >&2 || true
        fi
        [ -n "$pack_err_file" ] && rm -f "$pack_err_file" 2>/dev/null || true
        return 0
      elif [ "$direct_rc" -eq 75 ]; then
        echo "sbx: local blob-cache write-through rejected large nydus object (code=75); retrying sync S3" >&2
        if ! command -v python3 >/dev/null 2>&1 || [ -z "$layer_py" ] || [ ! -f "$layer_py" ]; then
          [ -n "$pack_err_file" ] && rm -f "$pack_err_file" 2>/dev/null || true
          echo "sbx: python3/layer.py missing for nydus sync-s3 retry" >&2
          return 1
        fi
        if [ -n "$pack_err_file" ]; then
          : > "$pack_err_file" 2>/dev/null || true
          _sbx_run_bg "$is_live" "$sbx_nfs_bin" pack "${rust_pack_args[@]}" -o - 2>"$pack_err_file" \
            | _sbx_run_bg "$is_live" python3 "$layer_py" upload --url "$url" --token-file "${SNAPSHOT_DIR}/token" --id "$snap_id" --compression zstd --part upper --format nydus ${toc_args[@]+"${toc_args[@]}"} --sync-s3
        else
          _sbx_run_bg "$is_live" "$sbx_nfs_bin" pack "${rust_pack_args[@]}" -o - \
            | _sbx_run_bg "$is_live" python3 "$layer_py" upload --url "$url" --token-file "${SNAPSHOT_DIR}/token" --id "$snap_id" --compression zstd --part upper --format nydus ${toc_args[@]+"${toc_args[@]}"} --sync-s3
        fi
        rc=("${PIPESTATUS[@]}")
        pack_rc="${rc[0]:-1}"
        put_rc="${rc[1]:-1}"
        skip_pipe=1
      elif [ "$direct_rc" -eq 76 ]; then
        if [ -n "$pack_err_file" ]; then
          : > "$pack_err_file" 2>/dev/null || true
        fi
      else
        local pack_err_tail=""
        if [ -n "$pack_err_file" ] && [ -s "$pack_err_file" ]; then
          cat "$pack_err_file" >&2
          pack_err_tail=$(awk 'NF { line = $0 } END { print line }' "$pack_err_file" 2>/dev/null || true)
        fi
        [ -n "$pack_err_file" ] && rm -f "$pack_err_file" 2>/dev/null || true
        if [ -n "$pack_err_tail" ]; then
          echo "sbx: snapshot nydus pack failed (${pack_err_tail})" >&2
        else
          echo "sbx: snapshot nydus pack failed" >&2
        fi
        return 1
      fi
    fi

    if [ "$skip_pipe" -eq 0 ]; then
      if ! command -v python3 >/dev/null 2>&1 || [ -z "$layer_py" ] || [ ! -f "$layer_py" ]; then
        [ -n "$pack_err_file" ] && rm -f "$pack_err_file" 2>/dev/null || true
        echo "sbx: python3/layer.py missing for nydus snapshot upload fallback" >&2
        return 1
      fi
      if [ -n "$pack_err_file" ]; then
        _sbx_run_bg "$is_live" "$sbx_nfs_bin" pack "${rust_pack_args[@]}" -o - 2>"$pack_err_file" \
          | _sbx_run_bg "$is_live" python3 "$layer_py" upload --url "$url" --token-file "${SNAPSHOT_DIR}/token" --id "$snap_id" --compression zstd --part upper --format nydus ${toc_args[@]+"${toc_args[@]}"} ${lpy_local_args[@]+"${lpy_local_args[@]}"}
      else
        _sbx_run_bg "$is_live" "$sbx_nfs_bin" pack "${rust_pack_args[@]}" -o - \
          | _sbx_run_bg "$is_live" python3 "$layer_py" upload --url "$url" --token-file "${SNAPSHOT_DIR}/token" --id "$snap_id" --compression zstd --part upper --format nydus ${toc_args[@]+"${toc_args[@]}"} ${lpy_local_args[@]+"${lpy_local_args[@]}"}
      fi
      rc=("${PIPESTATUS[@]}")
      pack_rc="${rc[0]:-1}"
      put_rc="${rc[1]:-1}"

      if [ "$put_rc" -eq 75 ]; then
        echo "sbx: local blob-cache write-through rejected large nydus object (code=75); retrying sync S3" >&2
        if [ -n "$pack_err_file" ]; then
          : > "$pack_err_file" 2>/dev/null || true
          _sbx_run_bg "$is_live" "$sbx_nfs_bin" pack "${rust_pack_args[@]}" -o - 2>"$pack_err_file" \
            | _sbx_run_bg "$is_live" python3 "$layer_py" upload --url "$url" --token-file "${SNAPSHOT_DIR}/token" --id "$snap_id" --compression zstd --part upper --format nydus ${toc_args[@]+"${toc_args[@]}"} --sync-s3
        else
          _sbx_run_bg "$is_live" "$sbx_nfs_bin" pack "${rust_pack_args[@]}" -o - \
            | _sbx_run_bg "$is_live" python3 "$layer_py" upload --url "$url" --token-file "${SNAPSHOT_DIR}/token" --id "$snap_id" --compression zstd --part upper --format nydus ${toc_args[@]+"${toc_args[@]}"} --sync-s3
        fi
        rc=("${PIPESTATUS[@]}")
        pack_rc="${rc[0]:-1}"
        put_rc="${rc[1]:-1}"
      fi
    fi

    if [ "$pack_rc" -ne 0 ]; then
      local pack_err_tail=""
      if [ -n "$pack_err_file" ] && [ -s "$pack_err_file" ]; then
        cat "$pack_err_file" >&2
        pack_err_tail=$(awk 'NF { line = $0 } END { print line }' "$pack_err_file" 2>/dev/null || true)
      fi
      [ -n "$pack_err_file" ] && rm -f "$pack_err_file" 2>/dev/null || true
      if [ -n "$pack_err_tail" ]; then
        echo "sbx: snapshot nydus pack failed (${pack_err_tail})" >&2
      else
        echo "sbx: snapshot nydus pack failed" >&2
      fi
      return 1
    fi
    if [ -n "$pack_err_file" ] && [ -s "$pack_err_file" ]; then
      grep -E '^sbx-timing:' "$pack_err_file" >&2 || true
    fi
    [ -n "$pack_err_file" ] && rm -f "$pack_err_file" 2>/dev/null || true
    if [ "$put_rc" -ne 0 ]; then
      echo "sbx: snapshot nydus upload failed (upload=$put_rc)" >&2
      return 1
    fi
    return 0
  fi

  [ -n "$nydus_py" ] && [ -f "$nydus_py" ] && command -v python3 >/dev/null 2>&1 || {
    echo "sbx: nydus.py missing for nydus snapshot pack" >&2
    return 1
  }
  local ni_bin=""
  ni_bin=$(_sbx_find_nydus_image || true)
  [ -n "$ni_bin" ] || {
    echo "sbx: nydus-image binary not found for nydus snapshot pack" >&2
    return 1
  }
  local -a pack_args=(--src "$src_upper" --exclude-throwaway --nydus-image "$ni_bin")
  { [ "$is_live" = "1" ] || [ "$allow_warn" = "1" ]; } && pack_args+=(--live)
  [ -n "$toc_meta_file" ] && pack_args+=(--meta-out "$toc_meta_file")

  local pack_parent="${TMPDIR:-/tmp}"
  [ -d "$DISK" ] && [ -w "$DISK" ] && pack_parent="$DISK"
  local tmp_nydus="" pack_err_file=""
  tmp_nydus=$(mktemp "${pack_parent}/.sbx-pack-$$.XXXXXX") || return 1
  pack_err_file=$(mktemp "${TMPDIR:-/tmp}/sbx-nydus-pack-err.XXXXXX" 2>/dev/null || true)
  if [ -n "$pack_err_file" ]; then
    if ! _sbx_run_bg "$is_live" python3 "$nydus_py" pack "${pack_args[@]}" -o "$tmp_nydus" >/dev/null 2>"$pack_err_file"; then
      local pack_err_tail=""
      if [ -s "$pack_err_file" ]; then
        cat "$pack_err_file" >&2
        pack_err_tail=$(awk 'NF { line = $0 } END { print line }' "$pack_err_file" 2>/dev/null || true)
      fi
      rm -f "$tmp_nydus" "$pack_err_file" 2>/dev/null || true
      if [ -n "$pack_err_tail" ]; then
        echo "sbx: snapshot nydus pack failed (${pack_err_tail})" >&2
      else
        echo "sbx: snapshot nydus pack failed" >&2
      fi
      return 1
    fi
    if [ -s "$pack_err_file" ]; then
      grep -E '^sbx-timing:' "$pack_err_file" >&2 || true
    fi
    rm -f "$pack_err_file" 2>/dev/null || true
  elif ! _sbx_run_bg "$is_live" python3 "$nydus_py" pack "${pack_args[@]}" -o "$tmp_nydus" >/dev/null; then
    rm -f "$tmp_nydus" 2>/dev/null || true
    echo "sbx: snapshot nydus pack failed" >&2
    return 1
  fi

  local put_rc=0
  _sbx_run_bg "$is_live" python3 "$layer_py" upload --url "$url" --token-file "${SNAPSHOT_DIR}/token" --id "$snap_id" --compression zstd --part upper --format nydus ${toc_args[@]+"${toc_args[@]}"} ${lpy_local_args[@]+"${lpy_local_args[@]}"} < "$tmp_nydus" || put_rc=$?
  if [ "$put_rc" -eq 75 ]; then
    echo "sbx: local blob-cache write-through rejected large nydus object (code=75); retrying sync S3" >&2
    put_rc=0
    _sbx_run_bg "$is_live" python3 "$layer_py" upload --url "$url" --token-file "${SNAPSHOT_DIR}/token" --id "$snap_id" --compression zstd --part upper --format nydus ${toc_args[@]+"${toc_args[@]}"} --sync-s3 < "$tmp_nydus" || put_rc=$?
  fi
  rm -f "$tmp_nydus" 2>/dev/null || true
  if [ "$put_rc" -ne 0 ]; then
    echo "sbx: snapshot nydus upload failed (upload=$put_rc)" >&2
    return 1
  fi
  return 0
}

_sbx_upload_snapshot() {
  local snap_id="$1" is_exit="${2:-0}" stop_first_flag="${3:-0}"
  local is_live=0
  if [ "$is_exit" != "1" ] && [ "$stop_first_flag" != "1" ]; then
    is_live=1
  fi
  _sbx_refresh_disk_vars
  local -a _sbx_bg_cmd=()
  [ "$is_live" = "1" ] && _sbx_bg_prefix_init

  local url token comp exit_q="" enc_snap_id=""
  local t_total_start t_step
  local sync_ms=0 cow_ms=0 plan_ms=0 merge_ms=0 upload_upper_ms=0 upload_docker_ms=0 commit_ms=0 total_ms=0
  t_total_start=$(_sbx_now_ms)
  _sbx_wait_async_overlays || return 1

  enc_snap_id=$(_sbx_url_encode "$snap_id")
  url=$(cat "${NITRO_DIR}/snapshot-url" 2>/dev/null || true)
  token=$(cat "${SNAPSHOT_DIR}/token" 2>/dev/null || true)
  [ -n "$url" ] && [ -n "$token" ] && [ -s "${SNAPSHOT_DIR}/token" ] || { echo "sbx: snapshot sidecar config missing" >&2; return 1; }
  local layer_py
  layer_py=$(_sbx_runtime_file layer.py)
  _sbx_wait_snapshot_health "$url" "$token" 1200 || { echo "sbx: snapshot sidecar did not become ready" >&2; return 1; }
  [ "$is_exit" = "1" ] && exit_q="&exit=1"
  mkdir -p "$UPPER_DIR" "$DOCKER_DIR"

  local disk_mode
  disk_mode=$(cat "${NITRO_DIR}/disk-mode" 2>/dev/null || echo "ebs")
  if [ "$is_live" != "1" ] && [ "$disk_mode" != "ephemeral" ]; then
    t_step=$(_sbx_now_ms)
    sync
    sync_ms=$(( $(_sbx_now_ms) - t_step ))
  fi

  # Non-freezing point-in-time CoW capture on btrfs/xfs for live snapshots.
  local cow_snap_dir="" cow_retain=0 cow_mode="live_direct" cow_docker_failed=0
  local snap_upper_parent="$UPPER_PARENT" snap_upper_dir="$UPPER_DIR"
  local snap_docker_parent="$DISK" snap_docker_dir="$DOCKER_DIR"
  local _safe_cow_snap_id="$snap_id"
  case "$_safe_cow_snap_id" in
    ""|"."|".."|.*|*/*) _safe_cow_snap_id="" ;;
  esac
  if [ "$is_live" = "1" ] && [ -n "$_safe_cow_snap_id" ]; then
    local max_keep="${SBX_LOCAL_COW_SNAPSHOTS:-3}"
    local pre_keep=$(( max_keep > 1 ? max_keep - 1 : 0 ))
    if [ "$DISK_FS" = "btrfs" ]; then
      local btrfs_bin
      btrfs_bin=$(_sbx_find_bin btrfs || true)
      if [ -n "$btrfs_bin" ] && [ -d "$DISK/active" ]; then
        _sbx_prune_local_snapshots "$pre_keep"
        t_step=$(_sbx_now_ms)
        cow_snap_dir="$DISK/.snapshots/${_safe_cow_snap_id}"
        _sbx_delete_local_snapshot "$cow_snap_dir"
        mkdir -p "$cow_snap_dir"
        if "$btrfs_bin" subvolume snapshot -r "$DISK/active" "$cow_snap_dir/active" >/dev/null 2>&1; then
          snap_upper_parent="$cow_snap_dir/active"
          snap_upper_dir="$cow_snap_dir/active/upper"
          cow_retain=1
          cow_mode="btrfs_cow"
          if [ -d "$DISK/docker" ]; then
            if "$btrfs_bin" subvolume snapshot -r "$DISK/docker" "$cow_snap_dir/docker" >/dev/null 2>&1; then
              snap_docker_parent="$cow_snap_dir"
              snap_docker_dir="$cow_snap_dir/docker"
            else
              cow_docker_failed=1
            fi
          fi
        else
          _sbx_delete_local_snapshot "$cow_snap_dir"
          cow_snap_dir=""
        fi
        cow_ms=$(( $(_sbx_now_ms) - t_step ))
      fi
    elif [ "$DISK_FS" = "xfs" ]; then
      _sbx_prune_local_snapshots "$pre_keep"
      t_step=$(_sbx_now_ms)
      cow_snap_dir="$DISK/.snapshots/${_safe_cow_snap_id}"
      _sbx_delete_local_snapshot "$cow_snap_dir"
      mkdir -p "$cow_snap_dir"
      if cp -a --reflink=always "$UPPER_DIR" "$cow_snap_dir/upper" >/dev/null 2>&1; then
        snap_upper_parent="$cow_snap_dir"
        snap_upper_dir="$cow_snap_dir/upper"
        cow_retain=1
        cow_mode="xfs_reflink"
        if [ -d "$DOCKER_DIR" ] && [ -n "$(ls -A "$DOCKER_DIR" 2>/dev/null)" ]; then
          if cp -a --reflink=always "$DOCKER_DIR" "$cow_snap_dir/docker.tmp" >/dev/null 2>&1 \
            && mv "$cow_snap_dir/docker.tmp" "$cow_snap_dir/docker"; then
            snap_docker_parent="$cow_snap_dir"
            snap_docker_dir="$cow_snap_dir/docker"
          else
            rm -rf "$cow_snap_dir/docker.tmp" "$cow_snap_dir/docker" 2>/dev/null || true
            cow_docker_failed=1
          fi
        fi
      else
        _sbx_delete_local_snapshot "$cow_snap_dir"
        cow_snap_dir=""
      fi
      cow_ms=$(( $(_sbx_now_ms) - t_step ))
    fi
  fi

  local eff_base_dir="$DISK/base/upper"
  if [ -s "${RUN_DIR}/sbx-base-lazy-mount" ]; then
    local lazy_base_mnt
    lazy_base_mnt=$(cat "${RUN_DIR}/sbx-base-lazy-mount" 2>/dev/null || true)
    [ -n "$lazy_base_mnt" ] && eff_base_dir="$lazy_base_mnt"
  fi

  local SBX_KIND="" SBX_REBASE_REASON="" SBX_NEEDS_MERGE=0 SBX_DOCKER_MODE="" SBX_DOCKER_DIGEST="" SBX_UPPER_BYTES=0
  local plan_out=""
  t_step=$(_sbx_now_ms)
  plan_out=$(_sbx_run_bg "$is_live" python3 "$layer_py" plan --disk "$DISK" --upper-dir "$snap_upper_dir" --docker-dir "$snap_docker_dir" --base-dir "$eff_base_dir" --meta "${NITRO_DIR}/restore-meta.json" --shell) || {
    [ -n "$cow_snap_dir" ] && _sbx_delete_local_snapshot "$cow_snap_dir"
    echo "sbx: could not plan snapshot" >&2
    return 1
  }
  eval "$plan_out"
  plan_ms=$(( $(_sbx_now_ms) - t_step ))

  if [ "$SBX_NEEDS_MERGE" = "1" ]; then
    # Merged/rebased CoW captures only hold the unmerged delta upperdir; do not retain as a Tier-1 snapshot.
    cow_retain=0
  fi
  if [ "$SBX_DOCKER_MODE" = "new" ] && [ "$cow_docker_failed" = "1" ]; then
    cow_retain=0
  fi

  local allow_upper_warn=1 allow_docker_warn=1
  if [ "$cow_mode" = "btrfs_cow" ] && [ "$SBX_NEEDS_MERGE" != "1" ]; then
    allow_upper_warn=0
    [ "$snap_docker_parent" = "$cow_snap_dir" ] && allow_docker_warn=0
  fi

  local -a excludes=(
    "--exclude=upper/tmp/*"
    "--exclude=upper/var/tmp/*"
    "--exclude=upper/var/cache/apt/archives/*.deb"
    "--exclude=upper/var/cache/apt/archives/partial/*"
    "--exclude=upper/var/lib/apt/lists/*"
    "--exclude=upper/var/log/journal/*"
  )

  comp=$(_sbx_pick_compression)
  local upper_src="$snap_upper_parent"
  local stage=""
  if [ "$SBX_NEEDS_MERGE" = "1" ]; then
    stage="$DISK/.merge-stage-$$"
    rm -rf "$stage"
    mkdir -p "$stage"
    t_step=$(_sbx_now_ms)
    if ! _sbx_run_bg "$is_live" python3 "$layer_py" merge --disk "$DISK" --upper-dir "$snap_upper_dir" --base-dir "$eff_base_dir" --dest "$stage"; then
      rm -rf "$stage"
      [ -n "$cow_snap_dir" ] && _sbx_delete_local_snapshot "$cow_snap_dir"
      echo "sbx: merging base and delta failed" >&2
      return 1
    fi
    merge_ms=$(( $(_sbx_now_ms) - t_step ))
    upper_src="$stage"
  fi

  local req_fmt="${SBX_SNAPSHOT_FORMAT:-}"
  [ -n "$req_fmt" ] || req_fmt=$(tr -d ' \t\r\n' < "${NITRO_DIR}/snapshot-format" 2>/dev/null || true)
  [ -n "$req_fmt" ] || req_fmt="auto"
  local min_nydus_bytes="${SBX_NYDUS_MIN_BYTES:-67108864}"
  local nydus_py="" upper_fmt="tar"
  nydus_py=$(_sbx_runtime_file nydus.py)
  if [ "$SBX_KIND" = "base" ]; then
    if [ "$req_fmt" = "nydus" ]; then
      upper_fmt="nydus"
    elif [ "$req_fmt" = "auto" ]; then
      if _sbx_find_sbx_nfs >/dev/null 2>&1 || { [ -n "$nydus_py" ] && [ -f "$nydus_py" ] && _sbx_find_nydus_image >/dev/null 2>&1; }; then
        if [ "${SBX_UPPER_BYTES:-0}" -ge "$min_nydus_bytes" ] 2>/dev/null || [ -s "${RUN_DIR}/sbx-base-lazy-mount" ]; then
          upper_fmt="nydus"
        fi
      fi
    fi
  fi

  local local_keys_file="" toc_meta_file=""
  local_keys_file=$(mktemp "${TMPDIR:-/tmp}/sbx-local-keys.XXXXXX" 2>/dev/null || true)
  [ "$upper_fmt" = "nydus" ] && toc_meta_file=$(mktemp "${TMPDIR:-/tmp}/sbx-toc-meta.XXXXXX" 2>/dev/null || true)

  t_step=$(_sbx_now_ms)
  local upper_upload_ok=0
  if [ "$upper_fmt" = "nydus" ]; then
    _sbx_upload_part_nydus "$nydus_py" "$layer_py" "$url" "$snap_id" "$upper_src/upper" "$local_keys_file" "$toc_meta_file" "$is_live" "$allow_upper_warn" && upper_upload_ok=1
  else
    _sbx_upload_part_archive "$layer_py" "$url" "$snap_id" "$comp" upper "$upper_src" "$local_keys_file" "$is_live" "$allow_upper_warn" ${excludes[@]+"${excludes[@]}"} && upper_upload_ok=1
  fi
  if [ "$upper_upload_ok" -ne 1 ]; then
    upload_upper_ms=$(( $(_sbx_now_ms) - t_step ))
    [ -n "$stage" ] && rm -rf "$stage"
    [ -n "$local_keys_file" ] && rm -f "$local_keys_file"
    [ -n "$toc_meta_file" ] && rm -f "$toc_meta_file"
    [ -n "$cow_snap_dir" ] && _sbx_delete_local_snapshot "$cow_snap_dir"
    _sbx_http_post "${url}/abort?id=${enc_snap_id}" "$token" >/dev/null 2>&1 || true
    return 1
  fi
  upload_upper_ms=$(( $(_sbx_now_ms) - t_step ))
  [ -n "$stage" ] && rm -rf "$stage"

  if [ "$SBX_DOCKER_MODE" = "new" ]; then
    t_step=$(_sbx_now_ms)
    if ! _sbx_upload_part_archive "$layer_py" "$url" "$snap_id" "$comp" docker "$snap_docker_parent" "$local_keys_file" "$is_live" "$allow_docker_warn"; then
      upload_docker_ms=$(( $(_sbx_now_ms) - t_step ))
      [ -n "$local_keys_file" ] && rm -f "$local_keys_file"
      [ -n "$toc_meta_file" ] && rm -f "$toc_meta_file"
      [ -n "$cow_snap_dir" ] && _sbx_delete_local_snapshot "$cow_snap_dir"
      _sbx_http_post "${url}/abort?id=${enc_snap_id}" "$token" >/dev/null 2>&1 || true
      return 1
    fi
    upload_docker_ms=$(( $(_sbx_now_ms) - t_step ))
  fi

  local commit_body=""
  if command -v python3 >/dev/null 2>&1; then
    commit_body=$(python3 - "${local_keys_file:-}" "${toc_meta_file:-}" <<'SBX_COMMIT_BODY' 2>/dev/null || true
import json, os, sys
lk_path, tm_path = sys.argv[1:3]
body = {}
if lk_path and os.path.isfile(lk_path):
    keys = [line.strip() for line in open(lk_path, encoding="utf-8") if line.strip()]
    if keys:
        body["localFlushedKeys"] = keys
if tm_path and os.path.isfile(tm_path):
    try:
        meta = json.load(open(tm_path, encoding="utf-8"))
        if isinstance(meta, dict):
            tsz = meta.get("tocFetchHintBytes") or meta.get("tocSizeBytes")
            if isinstance(tsz, int) and not isinstance(tsz, bool) and tsz > 0:
                body["tocSizeBytes"] = tsz
    except Exception:
        pass
if body:
    print(json.dumps(body, separators=(",", ":")))
SBX_COMMIT_BODY
)
  fi
  [ -n "$local_keys_file" ] && rm -f "$local_keys_file"
  [ -n "$toc_meta_file" ] && rm -f "$toc_meta_file"

  local commit_resp=""
  t_step=$(_sbx_now_ms)
  if ! commit_resp=$(_sbx_http_post "${url}/commit?id=${enc_snap_id}&kind=${SBX_KIND}&docker=${SBX_DOCKER_MODE}&docker_digest=${SBX_DOCKER_DIGEST}${exit_q}" "$token" "$commit_body"); then
    [ -n "$cow_snap_dir" ] && _sbx_delete_local_snapshot "$cow_snap_dir"
    _sbx_http_post "${url}/abort?id=${enc_snap_id}" "$token" >/dev/null 2>&1 || true
    echo "sbx: snapshot commit failed" >&2
    return 1
  fi

  if [ "$cow_retain" = "1" ] && [ -n "$cow_snap_dir" ] && [ -d "$cow_snap_dir" ]; then
    local free_pct min_free="${SBX_LOCAL_COW_MIN_FREE_PCT:-20}"
    free_pct=$(_sbx_disk_free_pct "$DISK")
    if [ "$free_pct" -lt "$min_free" ]; then
      _sbx_prune_local_snapshots 0
    else
      local disk_base_id=""
      disk_base_id=$(cat "$DISK/.base-id" 2>/dev/null || true)
      if command -v python3 >/dev/null 2>&1; then
        python3 -c 'import json, sys, time
out = {
  "snapId": sys.argv[2],
  "diskBaseId": sys.argv[3],
  "kind": sys.argv[4],
  "dockerDigest": sys.argv[5],
  "fs": sys.argv[6],
  "createdAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
}
with open(sys.argv[1], "w", encoding="utf-8") as f:
    json.dump(out, f, separators=(",", ":"))
    f.write("\n")' "$cow_snap_dir/meta.json" "$snap_id" "$disk_base_id" "$SBX_KIND" "$SBX_DOCKER_DIGEST" "$DISK_FS" 2>/dev/null || true
      fi
      _sbx_prune_local_snapshots "${SBX_LOCAL_COW_SNAPSHOTS:-3}"
    fi
  elif [ -n "$cow_snap_dir" ]; then
    _sbx_delete_local_snapshot "$cow_snap_dir"
  fi

  [ -n "$commit_resp" ] && printf '%s\n' "$commit_resp"
  commit_ms=$(( $(_sbx_now_ms) - t_step ))
  total_ms=$(( $(_sbx_now_ms) - t_total_start ))
  _sbx_timing "phase=snapshot id=$snap_id exit=$is_exit live=$is_live fs=$DISK_FS cow=$cow_mode cow_ms=$cow_ms kind=$SBX_KIND reason=$SBX_REBASE_REASON comp=$comp sync_ms=$sync_ms plan_ms=$plan_ms merge_ms=$merge_ms upload_upper_ms=$upload_upper_ms upload_docker_ms=$upload_docker_ms commit_ms=$commit_ms total_ms=$total_ms"
}

_sbx_fuse_available() {
  [ "${SBX_DISABLE_FUSE:-0}" != "1" ] || return 1
  local proc_fs="${SBX_PROC_FILESYSTEMS:-/proc/filesystems}"
  if [ -r "$proc_fs" ]; then
    grep -qw fuse "$proc_fs" 2>/dev/null || return 1
  fi
  if [ ! -c /dev/fuse ] && [ ! -e /dev/fuse ] && [ -z "${SBX_PROC_FILESYSTEMS:-}" ] && command -v mknod >/dev/null 2>&1; then
    mknod -m 666 /dev/fuse c 10 229 2>/dev/null || true
  fi
  [ -c /dev/fuse ] && [ -r /dev/fuse ] && [ -w /dev/fuse ] || return 1
  if [ -z "${SBX_PROC_FILESYSTEMS:-}" ]; then
    (exec 9<>/dev/fuse) 2>/dev/null || return 1
  fi
  return 0
}

_sbx_find_sbx_nfs() {
  if [ -n "${SBX_NFS_BIN:-}" ] && [ -x "$SBX_NFS_BIN" ]; then
    printf '%s\n' "$SBX_NFS_BIN"
    return 0
  fi
  local cand
  for cand in "${RUNTIME_DIR}/sbx-nfs" "${RUN_DIR}/sbx-nfs" "/usr/local/bin/sbx-nfs" "/usr/bin/sbx-nfs"; do
    if [ -x "$cand" ]; then
      printf '%s\n' "$cand"
      return 0
    fi
  done
  cand=$(command -v sbx-nfs 2>/dev/null || true)
  [ -n "$cand" ] && [ -x "$cand" ] && { printf '%s\n' "$cand"; return 0; }
  return 1
}

_sbx_nfs_available() {
  [ "${SBX_DISABLE_NFS:-0}" != "1" ] || return 1
  local proc_fs="${SBX_PROC_FILESYSTEMS:-/proc/filesystems}"
  [ -r "$proc_fs" ] && grep -qw nfs "$proc_fs" 2>/dev/null || return 1
  _sbx_find_sbx_nfs >/dev/null 2>&1
}

_sbx_lazy_backend() {
  local pref="${SBX_LAZY_BACKEND:-auto}"
  if [ "$pref" != "fuse" ] && _sbx_nfs_available; then
    printf 'nfs\n'
    return 0
  fi
  if [ "$pref" != "nfs" ] && _sbx_fuse_available && _sbx_find_nydusd >/dev/null 2>&1; then
    printf 'fuse\n'
    return 0
  fi
  return 1
}

_sbx_find_nydusd() {
  if [ -n "${SBX_NYDUSD_BIN:-}" ] && [ -x "$SBX_NYDUSD_BIN" ]; then
    printf '%s\n' "$SBX_NYDUSD_BIN"
    return 0
  fi
  local cand
  for cand in "${RUNTIME_DIR}/nydusd" "${RUN_DIR}/nydusd" "/usr/local/bin/nydusd" "/usr/bin/nydusd"; do
    if [ -x "$cand" ]; then
      printf '%s\n' "$cand"
      return 0
    fi
  done
  cand=$(command -v nydusd 2>/dev/null || true)
  [ -n "$cand" ] && [ -x "$cand" ] && { printf '%s\n' "$cand"; return 0; }
  return 1
}

_sbx_find_nydus_image() {
  if [ -n "${SBX_NYDUS_IMAGE_BIN:-}" ] && [ -x "$SBX_NYDUS_IMAGE_BIN" ]; then
    printf '%s\n' "$SBX_NYDUS_IMAGE_BIN"
    return 0
  fi
  local cand
  for cand in "${RUNTIME_DIR}/nydus-image" "${RUN_DIR}/nydus-image" "/usr/local/bin/nydus-image" "/usr/bin/nydus-image"; do
    if [ -x "$cand" ]; then
      printf '%s\n' "$cand"
      return 0
    fi
  done
  cand=$(command -v nydus-image 2>/dev/null || true)
  [ -n "$cand" ] && [ -x "$cand" ] && { printf '%s\n' "$cand"; return 0; }
  return 1
}

_sbx_is_path_mounted() {
  local mp="${1%/}"
  [ -n "$mp" ] || return 1
  if command -v mountpoint >/dev/null 2>&1; then
    mountpoint -q "$mp" 2>/dev/null && return 0
  fi
  if [ -r /proc/mounts ]; then
    awk -v m="$mp" '$2 == m { found=1; exit } END { exit !found }' /proc/mounts 2>/dev/null && return 0
  fi
  return 1
}

_sbx_sync_nydus_layers_json() {
  local direct_json="$1" snap_url="${2:-}" tok_file="${3:-}" keep_existing="${4:-0}"
  [ -n "$direct_json" ] && [ -s "$direct_json" ] && command -v python3 >/dev/null 2>&1 || return 1
  python3 - "$direct_json" "$snap_url" "$tok_file" "$NYDUS_LAYERS_FILE" "$keep_existing" <<'SBX_SYNC_NYDUS'
import json, os, re, sys, urllib.parse
direct_p, snap_url, tok_f, out_p, keep_raw = sys.argv[1:6]
keep = keep_raw == "1"
d = json.load(open(direct_p, encoding="utf-8"))
existing_layers = {}
if keep and os.path.isfile(out_p):
    try:
        prev = json.load(open(out_p, encoding="utf-8"))
        if isinstance(prev, dict) and isinstance(prev.get("layers"), dict):
            existing_layers = dict(prev["layers"])
    except Exception:
        pass

global_pt = bool(d.get("pullThrough"))
snap_base = snap_url.strip().rstrip("/")
has_tok = bool(tok_f and os.path.isfile(tok_f))

def qs_param(url, key):
    if not url:
        return ""
    return urllib.parse.parse_qs(urllib.parse.urlsplit(url).query).get(key, [""])[0]

def build_pt(c_url, s_url, w_url, peer_url, p_exp, p_sig):
    if not c_url or (not s_url and not peer_url):
        return ""
    params = {}
    if s_url:
        params["origin"] = s_url
        oe = qs_param(w_url, "exp")
        og = qs_param(w_url, "sig")
        if oe:
            params["origin_exp"] = oe
        if og:
            params["origin_sig"] = og
    if peer_url:
        params["peer"] = peer_url
        if p_exp:
            params["peer_exp"] = str(p_exp)
        if p_sig:
            params["peer_sig"] = p_sig
    if not params:
        return ""
    sep = "&" if "?" in c_url else "?"
    return c_url + sep + urllib.parse.urlencode(params)

def is_nydus(ent):
    fmt = str(ent.get("format") or "").strip().lower()
    if fmt == "nydus":
        return True
    if fmt == "tar":
        return False
    urls = (ent.get("cacheUrl") or "") + " " + (ent.get("s3Url") or "")
    return bool(re.search(r"\.nydus(\?|$|\s)", urls))

layers = {}
if keep and "base" in existing_layers:
    layers["base"] = existing_layers["base"]

candidates = []
for pname in ("base", "delta", "docker"):
    ent = d.get(pname)
    if isinstance(ent, dict):
        candidates.append((pname, ent))
for ent in (d.get("layers") or []):
    if isinstance(ent, dict) and ent.get("name"):
        candidates.append((str(ent["name"]), ent))

for pname, ent in candidates:
    if not is_nydus(ent):
        continue
    c_url = str(ent.get("cacheUrl") or "").strip()
    s_url = str(ent.get("s3Url") or "").strip()
    w_url = str(ent.get("cacheWarmUrl") or "").strip()
    peer_url = str(ent.get("peerUrl") or "").strip()
    p_exp = ent.get("peerExp") or ""
    p_sig = str(ent.get("peerSig") or "").strip()
    use_pt = bool(ent.get("pullThrough")) if "pullThrough" in ent else (global_pt or bool(peer_url))
    pt_url = build_pt(c_url, s_url, w_url, peer_url, p_exp, p_sig) if use_pt else ""
    primary = pt_url or c_url or s_url
    fallback = s_url if (s_url and s_url != primary) else ""
    ref_url = ""
    if snap_base and has_tok:
        if pname in ("base", "delta", "docker"):
            ref_url = f"{snap_base}/presign/restore?part={pname}"
        else:
            ref_url = f"{snap_base}/presign/restore?part=layer&name={urllib.parse.quote(pname)}"
    if primary:
        layers[pname] = {
            "url": primary,
            "fallback_url": fallback,
            "refresh_url": ref_url,
            "refresh_token_file": tok_f if ref_url else "",
            "size_bytes": int(ent.get("sizeBytes") or 0),
        }

os.makedirs(os.path.dirname(out_p) or ".", exist_ok=True)
tmp_p = out_p + f".tmp.{os.getpid()}"
with open(tmp_p, "w", encoding="utf-8") as f:
    json.dump({"layers": layers}, f, separators=(",", ":"))
os.chmod(tmp_p, 0o600)
os.replace(tmp_p, out_p)
SBX_SYNC_NYDUS
}

_sbx_ensure_nydus_proxy() {
  local nydus_py="${1:-$(_sbx_runtime_file nydus.py)}"
  local backend="" sbx_nfs_bin=""
  backend=$(_sbx_lazy_backend 2>/dev/null || true)
  if [ "$backend" = "nfs" ]; then
    sbx_nfs_bin=$(_sbx_find_sbx_nfs || true)
  fi
  if [ -z "$backend" ]; then
    [ -n "$nydus_py" ] && [ -f "$nydus_py" ] || return 1
  fi
  if [ -s "$NYDUS_PROXY_PID_FILE" ]; then
    local existing_pid=""
    existing_pid=$(cat "$NYDUS_PROXY_PID_FILE" 2>/dev/null || true)
    if _sbx_pid_alive "$existing_pid" && [ -S "$NYDUS_CTRL_SOCK" ] && [ -s "$NYDUS_PROXY_PORT_FILE" ]; then
      if [ -s "$NYDUS_LAYERS_FILE" ]; then
        if ! (command -v curl >/dev/null 2>&1 && curl -fsS --unix-socket "$NYDUS_CTRL_SOCK" -X POST -H "Content-Type: application/json" -d '{}' "http://localhost/reload" >/dev/null 2>&1); then
          kill -HUP "$existing_pid" 2>/dev/null || true
        fi
      fi
      cat "$NYDUS_PROXY_PORT_FILE" 2>/dev/null || true
      return 0
    fi
  fi
  rm -f "$NYDUS_PROXY_PID_FILE" "$NYDUS_PROXY_PORT_FILE" "$NYDUS_CTRL_SOCK" "$NYDUSD_SHARED_PID_FILE" 2>/dev/null || true
  if [ -n "$sbx_nfs_bin" ]; then
    mkdir -p "$LAZY_NYDUS_ROOT" 2>/dev/null || true
    "$sbx_nfs_bin" daemon --control-sock "$NYDUS_CTRL_SOCK" --config-file "$NYDUS_LAYERS_FILE" --port-file "$NYDUS_PROXY_PORT_FILE" --pid-file "$NYDUS_PROXY_PID_FILE" --daemon 8>&- || return 1
  else
    [ -n "$nydus_py" ] && [ -f "$nydus_py" ] || return 1
    local -a nydus_root_args=()
    if _sbx_fuse_available; then
      local nd_bin=""
      nd_bin=$(_sbx_find_nydusd || true)
      if [ -n "$nd_bin" ]; then
        mkdir -p "$LAZY_NYDUS_ROOT" 2>/dev/null || true
        nydus_root_args=(--nydusd "$nd_bin" --nydus-root "$LAZY_NYDUS_ROOT" --nydusd-pid-file "$NYDUSD_SHARED_PID_FILE")
      fi
    fi
    python3 "$nydus_py" daemon --control-sock "$NYDUS_CTRL_SOCK" --config-file "$NYDUS_LAYERS_FILE" --port-file "$NYDUS_PROXY_PORT_FILE" --pid-file "$NYDUS_PROXY_PID_FILE" ${nydus_root_args[@]+"${nydus_root_args[@]}"} --daemon 8>&- || return 1
  fi
  [ -s "$NYDUS_PROXY_PORT_FILE" ] || return 1
  cat "$NYDUS_PROXY_PORT_FILE" 2>/dev/null || true
}

_sbx_mount_lazy_layer() {
  local nydus_py="$1" nydusd_bin="$2" part="$3" mountpoint="$4" proxy_url="$5" primary_url="$6" fallback_url="${7:-}" toc_hint="${8:-0}" pid_file="$9" refresh_url="${10:-}" refresh_token_file="${11:-}"
  local backend=""
  backend=$(_sbx_lazy_backend 2>/dev/null || true)
  case "$mountpoint" in
    "${LAZY_NYDUS_ROOT}/"*)
      [ "$backend" = "nfs" ] && { mkdir -p "$mountpoint" || return 1; }
      ;;
    *) mkdir -p "$mountpoint" || return 1 ;;
  esac
  local toc_num=0
  case "${toc_hint:-0}" in
    ''|*[!0-9]*) toc_num=0 ;;
    *) toc_num="${toc_hint:-0}" ;;
  esac
  if [ -S "$NYDUS_CTRL_SOCK" ] && command -v curl >/dev/null 2>&1 && command -v jq >/dev/null 2>&1; then
    local req_json=""
    req_json=$(printf '%s\n' \
      "$part" \
      "$mountpoint" \
      "${RUN_DIR}/nydus-cache/${part}" \
      "$pid_file" \
      "$nydusd_bin" \
      "${SBX_NYDUS_MODE:-auto}" \
      "$primary_url" \
      "$fallback_url" \
      "$refresh_url" \
      "$refresh_token_file" | jq -Rsc --argjson toc_hint "$toc_num" \
      'split("\n") | {keep_existing: true, layers: [{part: .[0], mount: .[1], cache_dir: .[2], pid_file: .[3], nydusd: .[4], mode: .[5], url: .[6], fallback_url: .[7], refresh_url: .[8], refresh_token_file: .[9], toc_hint: $toc_hint}]}') || req_json=""
    if [ -n "$req_json" ] && printf '%s' "$req_json" | curl -fsS --unix-socket "$NYDUS_CTRL_SOCK" -H "Content-Type: application/json" --data-binary @- "http://localhost/mount-stack" >/dev/null 2>&1; then
      return 0
    fi
  fi
  [ "$backend" = "nfs" ] && return 1
  [ -n "$nydus_py" ] && [ -f "$nydus_py" ] && [ -n "$nydusd_bin" ] || return 1
  local -a toc_args=()
  [ "${toc_hint:-0}" -gt 0 ] 2>/dev/null && toc_args=(--toc-hint "$toc_hint")
  python3 "$nydus_py" mount \
    --part "$part" \
    --mount "$mountpoint" \
    --proxy-url "$proxy_url" \
    --cache-dir "${RUN_DIR}/nydus-cache/${part}" \
    --pid-file "$pid_file" \
    --nydusd "$nydusd_bin" \
    --mode "${SBX_NYDUS_MODE:-auto}" \
    ${toc_args[@]+"${toc_args[@]}"} \
    --config-fd 3 8>&- >/dev/null 3<<SBX_LAZY_CFG
url=${primary_url}
${fallback_url:+fallback_url=${fallback_url}}
${refresh_url:+refresh_url=${refresh_url}}
${refresh_token_file:+refresh_token_file=${refresh_token_file}}
${toc_hint:+toc_hint=${toc_hint}}
SBX_LAZY_CFG
}

_sbx_copy_prefix_attrs() {
  local fb_root="$1" rel_prefix="$2" disk_dir="${3:-$DISK}"
  [ -n "$fb_root" ] && [ -n "$rel_prefix" ] || return 0
  command -v python3 >/dev/null 2>&1 || return 0
  python3 - "$fb_root" "$rel_prefix" "${LAZY_BASE_DIR}" "${disk_dir}/base/upper" <<'SBX_PFX_ATTRS' 2>/dev/null || true
import os, stat, sys
fb_root, rel_prefix, lazy_base, eager_base = sys.argv[1:5]
segs = [s for s in rel_prefix.strip("/").split("/") if s and s not in (".", "..")]
cur_rel = ""
for seg in segs:
    cur_rel = os.path.join(cur_rel, seg) if cur_rel else seg
    dst = os.path.join(fb_root, cur_rel)
    if not os.path.isdir(dst):
        break
    for src_root in (lazy_base, eager_base, "/"):
        if not src_root:
            continue
        cand = "/" + cur_rel if src_root == "/" else os.path.join(src_root, cur_rel)
        try:
            st = os.lstat(cand)
        except OSError:
            continue
        if stat.S_ISDIR(st.st_mode):
            try:
                os.chown(dst, st.st_uid, st.st_gid)
            except OSError:
                pass
            try:
                os.chmod(dst, stat.S_IMODE(st.st_mode) | (st.st_mode & 0o7000))
            except OSError:
                pass
            break
SBX_PFX_ATTRS
}

_sbx_pid_alive() {
  local p="${1:-}"
  [ -n "$p" ] && [[ "$p" =~ ^[0-9]+$ ]] && [ "$p" -gt 1 ] || return 1
  kill -0 "$p" 2>/dev/null || return 1
  if [ -r "/proc/${p}/stat" ]; then
    local st rest
    st=$(cat "/proc/${p}/stat" 2>/dev/null || true)
    rest="${st##*) }"
    [ "${rest%% *}" = "Z" ] && return 1
  fi
  return 0
}

_sbx_is_lazy_mp_live() {
  local mp="${1:-}"
  [ -n "$mp" ] || return 1
  case "$mp" in
    "${LAZY_NYDUS_ROOT}/"*)
      _sbx_is_path_mounted "$mp" && return 0
      _sbx_is_path_mounted "$LAZY_NYDUS_ROOT" && [ -d "$mp" ]
      ;;
    *)
      _sbx_is_path_mounted "$mp"
      ;;
  esac
}

_sbx_lazy_base_alive() {
  [ -s "${RUN_DIR}/sbx-base-lazy-mount" ] || return 1
  local mp=""
  mp=$(cat "${RUN_DIR}/sbx-base-lazy-mount" 2>/dev/null || true)
  _sbx_is_lazy_mp_live "$mp" || return 1
  [ -s "$LAZY_PIDS_FILE" ] || return 1
  local lp lmp lb found=0
  while IFS='|' read -r lp lmp lb; do
    if [ "${lb:-0}" = "1" ] && [ "${lmp%/}" = "${mp%/}" ] && _sbx_pid_alive "$lp"; then
      found=1
      break
    fi
  done < "$LAZY_PIDS_FILE"
  [ "$found" -eq 1 ]
}

_sbx_hup_lazy_mounts() {
  if [ -s "${SNAPSHOT_DIR}/direct-restore.json" ] && [ -s "$NYDUS_PROXY_PID_FILE" ]; then
    local sn_url="" tok_f="${SNAPSHOT_DIR}/token"
    sn_url=$(cat "${NITRO_DIR}/snapshot-url" 2>/dev/null || true)
    _sbx_sync_nydus_layers_json "${SNAPSHOT_DIR}/direct-restore.json" "$sn_url" "$tok_f" 1 >/dev/null 2>&1 || true
  fi
  if [ -s "$NYDUS_PROXY_PID_FILE" ]; then
    local ppid=""
    ppid=$(cat "$NYDUS_PROXY_PID_FILE" 2>/dev/null || true)
    _sbx_pid_alive "$ppid" && kill -HUP "$ppid" 2>/dev/null || true
  fi
}

_sbx_umount_lazy_mounts() {
  local skip_base="${1:-0}"
  local -a pids=() mps=() is_bases=()
  if [ -s "$LAZY_PIDS_FILE" ]; then
    local lp lmp lb
    while IFS='|' read -r lp lmp lb; do
      [ -n "$lmp" ] || continue
      pids+=("$lp")
      mps+=("$lmp")
      is_bases+=("${lb:-0}")
    done < "$LAZY_PIDS_FILE"
  fi
  local -a kept=()
  local idx tries um_ok pid mp ib
  for (( idx=${#mps[@]}-1; idx>=0; idx-- )); do
    pid="${pids[$idx]}"
    mp="${mps[$idx]}"
    ib="${is_bases[$idx]}"
    if [ "$skip_base" = "1" ] && [ "$ib" = "1" ]; then
      kept=("${pid}|${mp}|${ib}" ${kept[@]+"${kept[@]}"})
      continue
    fi
    case "$mp" in
      "${LAZY_NYDUS_ROOT}/"*)
        if [ -S "$NYDUS_CTRL_SOCK" ] && command -v curl >/dev/null 2>&1; then
          local vmp_name="${mp##*/}"
          curl -fsS --unix-socket "$NYDUS_CTRL_SOCK" -X POST -H "Content-Type: application/json" \
            -d "{\"mountpoint\":\"/${vmp_name}\"}" "http://localhost/unmount-part" >/dev/null 2>&1 || true
        fi
        if _sbx_is_path_mounted "$mp"; then
          umount "$mp" >/dev/null 2>&1 || umount -l "$mp" >/dev/null 2>&1 || true
        fi
        continue
        ;;
    esac
    um_ok=0
    for tries in 1 2 3 4 5 6 7 8 9 10; do
      if ! _sbx_is_path_mounted "$mp"; then
        um_ok=1
        break
      fi
      if umount "$mp" >/dev/null 2>&1; then
        um_ok=1
        break
      fi
      sleep 0.05
    done
    if [ "$um_ok" != "1" ] && [ -n "$pid" ] && ! _sbx_pid_alive "$pid"; then
      umount -l "$mp" >/dev/null 2>&1 || true
    fi
    if _sbx_pid_alive "$pid"; then
      kill -TERM "$pid" 2>/dev/null || true
      local ktry=0
      while _sbx_pid_alive "$pid" && [ "$ktry" -lt 20 ]; do
        sleep 0.02
        ktry=$((ktry + 1))
      done
      _sbx_pid_alive "$pid" && kill -KILL "$pid" 2>/dev/null || true
    fi
    if [ "$um_ok" != "1" ] && _sbx_is_path_mounted "$mp"; then
      umount "$mp" >/dev/null 2>&1 || umount -l "$mp" >/dev/null 2>&1 || true
    fi
  done
  if [ "${#kept[@]}" -gt 0 ]; then
    printf '%s\n' "${kept[@]}" > "$LAZY_PIDS_FILE"
  else
    rm -f "$LAZY_PIDS_FILE" 2>/dev/null || true
  fi
  if [ "$skip_base" != "1" ]; then
    if [ -S "$NYDUS_CTRL_SOCK" ] && command -v curl >/dev/null 2>&1; then
      curl -fsS --unix-socket "$NYDUS_CTRL_SOCK" -X POST -H "Content-Type: application/json" -d '{}' "http://localhost/shutdown" >/dev/null 2>&1 || true
    fi
    if [ -s "$NYDUS_PROXY_PID_FILE" ]; then
      local ppid="" ptry=0
      ppid=$(cat "$NYDUS_PROXY_PID_FILE" 2>/dev/null || true)
      if _sbx_pid_alive "$ppid"; then
        while _sbx_pid_alive "$ppid" && [ "$ptry" -lt 10 ]; do
          sleep 0.02
          ptry=$((ptry + 1))
        done
        if _sbx_pid_alive "$ppid"; then
          kill -TERM "$ppid" 2>/dev/null || true
          ptry=0
          while _sbx_pid_alive "$ppid" && [ "$ptry" -lt 20 ]; do
            sleep 0.02
            ptry=$((ptry + 1))
          done
          _sbx_pid_alive "$ppid" && kill -KILL "$ppid" 2>/dev/null || true
        fi
      fi
    fi
    if _sbx_is_path_mounted "$LAZY_NYDUS_ROOT"; then
      umount "$LAZY_NYDUS_ROOT" >/dev/null 2>&1 || umount -l "$LAZY_NYDUS_ROOT" >/dev/null 2>&1 || true
    fi
    if [ -s "$NYDUSD_SHARED_PID_FILE" ]; then
      local spid="" stry=0
      spid=$(cat "$NYDUSD_SHARED_PID_FILE" 2>/dev/null || true)
      if _sbx_pid_alive "$spid"; then
        kill -TERM "$spid" 2>/dev/null || true
        while _sbx_pid_alive "$spid" && [ "$stry" -lt 20 ]; do
          sleep 0.02
          stry=$((stry + 1))
        done
        _sbx_pid_alive "$spid" && kill -KILL "$spid" 2>/dev/null || true
      fi
    fi
    rm -f "${RUN_DIR}/sbx-base-lazy-mount" "$NYDUS_PROXY_PID_FILE" "$NYDUS_PROXY_PORT_FILE" "$NYDUS_LAYERS_FILE" "$NYDUS_CTRL_SOCK" "$NYDUSD_SHARED_PID_FILE" 2>/dev/null || true
    rm -rf "$DISK/lazy-fallback" "${RUN_DIR}/nydus-cache" "${RUN_DIR}/nydus-boots" 2>/dev/null || true
  else
    rm -rf "$DISK/lazy-fallback" 2>/dev/null || true
    if [ -d "${RUN_DIR}/nydus-cache" ]; then
      local nc_entry
      for nc_entry in "${RUN_DIR}/nydus-cache"/*; do
        [ -e "$nc_entry" ] || continue
        [ "${nc_entry##*/}" = "base" ] && continue
        rm -rf "$nc_entry" 2>/dev/null || true
      done
    fi
  fi
  rm -f "${RUN_DIR}/sbx-lazy-overlay-mounts" "${RUN_DIR}/sbx-lazy-mounted.names" "${RUN_DIR}"/sbx-lazy-*.pid "${RUN_DIR}"/sbx-lazy-*.mode 2>/dev/null || true
}

_sbx_build_lowerdir() {
  local -a ovls=() parts=()
  if [ -s "${RUN_DIR}/sbx-lazy-overlay-mounts" ]; then
    local omp
    while IFS= read -r omp; do
      [ -n "$omp" ] && [ -d "$omp" ] && ovls+=("$omp")
    done < "${RUN_DIR}/sbx-lazy-overlay-mounts"
  fi
  local i
  for (( i=${#ovls[@]}-1; i>=0; i-- )); do
    parts+=("${ovls[$i]}")
  done
  local base_lazy=""
  if [ -s "${RUN_DIR}/sbx-base-lazy-mount" ]; then
    base_lazy=$(cat "${RUN_DIR}/sbx-base-lazy-mount" 2>/dev/null || true)
  fi
  if [ -n "$base_lazy" ] && [ -d "$base_lazy" ]; then
    parts+=("$base_lazy")
  elif [ -d "$DISK/base/upper" ]; then
    parts+=("$DISK/base/upper")
  fi
  parts+=("/")
  local joined="" part
  for part in ${parts[@]+"${parts[@]}"}; do
    joined="${joined:+${joined}:}${part}"
  done
  printf '%s\n' "$joined"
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
    if [ -d "$base_dir" ]; then
      (CDPATH="" cd -P -- "$base_dir" 2>/dev/null && pwd -P) && return 0
    fi
    if command -v python3 >/dev/null 2>&1; then
      python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$base_dir"
      return $?
    fi
    printf '%s\n' "${base_dir%/}"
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
  for seg in ${segs[@]+"${segs[@]}"}; do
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
  local disk_canon="" global_disk_canon="" upper_parent_canon=""
  [ -e "$disk_arg" ] && disk_canon=$(_sbx_safe_target_dir "$disk_arg" "/" 2>/dev/null || printf '%s' "${disk_arg%/}")
  [ -e "$DISK" ] && global_disk_canon=$(_sbx_safe_target_dir "$DISK" "/" 2>/dev/null || printf '%s' "${DISK%/}")
  [ -n "${UPPER_PARENT:-}" ] && [ -e "$UPPER_PARENT" ] && upper_parent_canon=$(_sbx_safe_target_dir "$UPPER_PARENT" "/" 2>/dev/null || printf '%s' "${UPPER_PARENT%/}")
  case "$d_norm" in
    "/"|"${ROOT%/}"|"${DISK%/}"|"${disk_arg%/}"|"$disk_canon"|"$global_disk_canon"|"${UPPER_PARENT%/}"|"$upper_parent_canon") return 0 ;;
  esac
  _sbx_empty_dir "$dir"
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

  # Clean ONLY this part's owned directory contents on cache failure; preserve subvolumes and never touch sibling parts or live roots.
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
      python3 "$layer_py" ${lpy_args[@]+"${lpy_args[@]}"} && return 0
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
  local fuse_ok=0
  _sbx_lazy_backend >/dev/null 2>&1 && fuse_ok=1
  if command -v jq >/dev/null 2>&1; then
    local cnt
    cnt=$(jq -r --argjson fuse "$fuse_ok" '
      def is_nydus: ((.format // "") == "nydus") or ((((.cacheUrl // "") + " " + (.s3Url // "")) | test("\\.nydus(\\?|$|\\s)")));
      (
        [ .base, .delta, .docker ] | map(select(. != null)) | length
      ) + (
        [ (.layers // [])[] | select(((.phase // "sync") == "sync") or ($fuse == 1 and is_nydus)) ] | length
      )
    ' "$direct_json" 2>/dev/null || echo "0")
    [ "${cnt:-0}" -gt 0 ] 2>/dev/null
    return $?
  fi
  command -v python3 >/dev/null 2>&1 || return 1
  python3 -c 'import json, re, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
fuse_ok = sys.argv[2] == "1"
def is_nydus(l):
    return (l.get("format") == "nydus") or bool(re.search(r"\.nydus(\?|$|\s)", (l.get("cacheUrl") or "") + " " + (l.get("s3Url") or "")))
sync = sum(1 for k in ("base", "delta", "docker") if d.get(k) is not None)
sync += sum(1 for l in (d.get("layers") or []) if isinstance(l, dict) and ((l.get("phase") or "sync") == "sync" or (fuse_ok and is_nydus(l))))
sys.exit(0 if sync > 0 else 1)' "$direct_json" "$fuse_ok" 2>/dev/null
}

_sbx_direct_has_async() {
  local direct_json="$1"
  [ -s "$direct_json" ] || return 1
  local mounted_file="${RUN_DIR}/sbx-lazy-mounted.names"
  local mounted_nl=""
  [ -s "$mounted_file" ] && mounted_nl=$(cat "$mounted_file" 2>/dev/null || true)
  if command -v jq >/dev/null 2>&1; then
    local cnt
    cnt=$(jq -r --arg mounted "$mounted_nl" '
      ($mounted | split("\n") | map(select(length > 0))) as $m |
      [ (.layers // [])[] | select(((.phase // "sync") == "async") and ((.name // "") as $n | ($m | index($n) | not))) ] | length
    ' "$direct_json" 2>/dev/null || echo "0")
    [ "${cnt:-0}" -gt 0 ] 2>/dev/null
    return $?
  fi
  command -v python3 >/dev/null 2>&1 || return 1
  python3 -c 'import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
mounted = set(x for x in sys.argv[2].splitlines() if x)
cnt = sum(1 for l in (d.get("layers") or []) if isinstance(l, dict) and (l.get("phase") or "sync") == "async" and (l.get("name") or "") not in mounted)
sys.exit(0 if cnt > 0 else 1)' "$direct_json" "$mounted_nl" 2>/dev/null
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
    (.format // (if (($c + " " + $s) | test("\\.nydus(\\?|$|\\s)")) then "nydus" else "tar" end)) as $fmt |
    ((.tocSizeBytes // 0) | tostring) as $toc |
    (.fallbackCacheUrl // "") as $fb_c |
    (.fallbackS3Url // "") as $fb_s |
    (.fallbackCompression // "zstd") as $fb_comp |
    ((.fallbackSizeBytes // 0) | tostring) as $fb_bytes |
    [
      (.name // ""),
      $c,
      $s,
      $w,
      (if $pt == "1" then build_pt($c; $s; $w; $peer; $pexp; $psig) else "" end),
      (.compression // "zstd"),
      ((.sizeBytes // 0) | tostring),
      (.targetDir // ""),
      $pt,
      $fmt,
      $toc,
      $fb_c,
      $fb_s,
      $fb_comp,
      $fb_bytes
    ] | join("|")
  ' "$direct_json" 2>/dev/null || true
}

_sbx_direct_restore() {
  local disk="$1" snap_url="$2" direct_json="$3" layer_py="${4:-$(_sbx_runtime_file layer.py)}"
  [ -s "$direct_json" ] || return 1
  command -v curl >/dev/null 2>&1 && command -v jq >/dev/null 2>&1 || return 1

  local upper_parent="$disk" upper_dir="$disk/upper"
  if [ "$disk" = "$DISK" ]; then
    _sbx_refresh_disk_vars
    upper_parent="$UPPER_PARENT"
    upper_dir="$UPPER_DIR"
  elif [ -d "$disk/active" ] && [ ! -d "$disk/upper" ]; then
    upper_parent="$disk/active"
    upper_dir="$disk/active/upper"
  fi

  local nydusd_bin="" nydus_py_direct="" lazy_backend="" lazy_ok=0
  lazy_backend=$(_sbx_lazy_backend 2>/dev/null || true)
  if [ -n "$lazy_backend" ]; then
    lazy_ok=1
    [ "$lazy_backend" = "fuse" ] && nydusd_bin=$(_sbx_find_nydusd || true)
  fi
  nydus_py_direct=$(_sbx_runtime_file nydus.py)

  local -a parts=() part_cache_urls=() part_s3_urls=() part_warm_urls=() part_pt_urls=() part_comps=() part_bytes=() part_targets=() part_raw_targets=() part_clean_dirs=() part_pts=() part_fmts=() part_tocs=() part_fb_cs=() part_fb_ss=() part_fb_comps=() part_fb_bytes=() part_lazy_mps=() part_from_async=()
  local p c_url s_url w_url pt_url c_comp c_bytes raw_target pt_flag c_fmt c_toc fb_c fb_s fb_comp fb_bytes target clean_dir lazy_mp disk_real upper_parent_real upper_dir_real
  local has_docker="0" has_base="0" has_nydus=0 skipped_any="0" ovl_idx=0
  local eff_snap_url="$snap_url" eff_tok_file="${SNAPSHOT_DIR}/token"
  [ -n "$eff_snap_url" ] || eff_snap_url=$(cat "${NITRO_DIR}/snapshot-url" 2>/dev/null || true)
  disk_real=$(_sbx_safe_target_dir "$disk" "/") || return 1
  if [ "$upper_parent" = "$disk" ]; then
    upper_parent_real="$disk_real"
  else
    upper_parent_real=$(_sbx_safe_target_dir "$upper_parent" "/" 2>/dev/null || printf '%s' "$upper_parent")
  fi
  upper_dir_real="$upper_parent_real/upper"

  _collect_direct_line() {
    local from_async="$1"
    [ -n "$p" ] || return 0
    if [ "$c_fmt" != "nydus" ]; then
      [ "$c_comp" = "zstd" ] || [ "$c_comp" = "gzip" ] || return 2
    fi
    [ -n "$c_url" ] || [ -n "$s_url" ] || return 2
    if [ "$p" = "base" ] && [ "${SBX_SKIP_BASE_RESTORE:-0}" = "1" ]; then
      skipped_any="1"
      return 0
    fi
    if [ "$p" = "delta" ] && [ "${SBX_SKIP_DELTA_RESTORE:-0}" = "1" ]; then
      skipped_any="1"
      return 0
    fi
    if [ "$p" = "docker" ] && [ "${SBX_SKIP_DOCKER_RESTORE:-0}" = "1" ]; then
      skipped_any="1"
      return 0
    fi
    if [ "$p" = "delta" ] && { [ -z "$raw_target" ] || [ "$raw_target" = "." ] || [ "$raw_target" = "/" ]; }; then
      target="$upper_parent_real"
      clean_dir="$upper_dir_real"
    elif [ "$p" != "base" ] && [ "$p" != "delta" ] && [ "$p" != "docker" ]; then
      target=$(_sbx_safe_target_dir "$upper_dir_real" "${raw_target:-/}") || return 2
      clean_dir=""
    elif [ -n "$raw_target" ]; then
      target=$(_sbx_safe_target_dir "$disk_real" "$raw_target") || return 2
      if [ "$p" = "base" ]; then
        clean_dir="$disk_real/base"
        [ "$target" != "$disk_real" ] && clean_dir="$target"
      elif [ "$p" = "docker" ]; then
        clean_dir="$disk_real/docker"
      elif [ "$target" != "$disk_real" ]; then
        clean_dir="$target"
      else
        clean_dir=""
      fi
    elif [ "$p" = "base" ]; then
      target="$disk_real/base"
      clean_dir="$disk_real/base"
    elif [ "$p" = "docker" ]; then
      target="$disk_real"
      clean_dir="$disk_real/docker"
    elif [ "$p" = "delta" ]; then
      target="$upper_parent_real"
      clean_dir="$upper_dir_real"
    else
      target="$disk_real"
      clean_dir=""
    fi
    [ "$p" = "base" ] && has_base="1"
    [ "$p" = "docker" ] && has_docker="1"
    lazy_mp=""
    if [ "$c_fmt" = "nydus" ]; then
      has_nydus=1
      if [ "$p" = "base" ]; then
        lazy_mp="$LAZY_BASE_DIR"
      else
        ovl_idx=$((ovl_idx + 1))
        if [ "$ovl_idx" -eq 1 ]; then
          lazy_mp="$LAZY_OVERLAY_PREFIX"
        else
          lazy_mp="${LAZY_OVERLAY_PREFIX}-${ovl_idx}"
        fi
      fi
    fi
    parts+=("$p")
    part_cache_urls+=("$c_url")
    part_s3_urls+=("$s_url")
    part_warm_urls+=("$w_url")
    part_pt_urls+=("$pt_url")
    part_comps+=("$c_comp")
    part_bytes+=("${c_bytes:-0}")
    part_targets+=("$target")
    part_raw_targets+=("$raw_target")
    part_clean_dirs+=("$clean_dir")
    part_pts+=("${pt_flag:-0}")
    part_fmts+=("${c_fmt:-tar}")
    part_tocs+=("${c_toc:-0}")
    part_fb_cs+=("$fb_c")
    part_fb_ss+=("$fb_s")
    part_fb_comps+=("${fb_comp:-zstd}")
    part_fb_bytes+=("${fb_bytes:-0}")
    part_lazy_mps+=("$lazy_mp")
    part_from_async+=("$from_async")
  }

  local parse_rc=0
  while IFS='|' read -r p c_url s_url w_url pt_url c_comp c_bytes raw_target pt_flag c_fmt c_toc fb_c fb_s fb_comp fb_bytes; do
    _collect_direct_line 0 || { parse_rc=1; break; }
  done < <(_sbx_parse_direct_layers "$direct_json" "sync")
  [ "$parse_rc" -eq 0 ] || return 1

  if [ "$lazy_ok" -eq 1 ]; then
    while IFS='|' read -r p c_url s_url w_url pt_url c_comp c_bytes raw_target pt_flag c_fmt c_toc fb_c fb_s fb_comp fb_bytes; do
      [ "$c_fmt" = "nydus" ] || continue
      _collect_direct_line 1 || { parse_rc=1; break; }
    done < <(_sbx_parse_direct_layers "$direct_json" "async")
    [ "$parse_rc" -eq 0 ] || return 1
  fi

  if [ "${#parts[@]}" -eq 0 ]; then
    if [ "$skipped_any" = "1" ] || _sbx_direct_has_async "$direct_json"; then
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
  mkdir -p "$upper_dir" "$disk/docker"

  local proxy_port=""
  if [ "$has_nydus" -eq 1 ] && [ "$lazy_ok" -eq 1 ]; then
    if _sbx_sync_nydus_layers_json "$direct_json" "$eff_snap_url" "$eff_tok_file" "${SBX_SKIP_BASE_RESTORE:-0}"; then
      proxy_port=$(_sbx_ensure_nydus_proxy "$nydus_py_direct" || true)
    fi
  fi

  local i stream_failed=0 spid
  local -a stream_pids=()
  rm -f "${RUN_DIR}"/sbx-lazy-*.pid "${RUN_DIR}"/sbx-lazy-*.mode "${RUN_DIR}/sbx-lazy-mounted.names" "${RUN_DIR}/sbx-lazy-overlay-mounts" 2>/dev/null || true

  for i in "${!parts[@]}"; do
    rm -f "${RUN_DIR}/sbx-lazy-${i}.pid" "${RUN_DIR}/sbx-lazy-${i}.mode" 2>/dev/null || true
    if [ "${part_fmts[$i]}" = "nydus" ]; then
      (
        { exec 8>&-; } 2>/dev/null || true
        idx="$i"
        lp_name="${parts[$idx]}"
        lp_c="${part_cache_urls[$idx]}"
        lp_s="${part_s3_urls[$idx]}"
        lp_w="${part_warm_urls[$idx]}"
        lp_pt="${part_pt_urls[$idx]}"
        lp_pt_flag="${part_pts[$idx]}"
        lp_toc="${part_tocs[$idx]}"
        lp_fb_c="${part_fb_cs[$idx]}"
        lp_fb_s="${part_fb_ss[$idx]}"
        lp_fb_comp="${part_fb_comps[$idx]}"
        lp_fb_bytes="${part_fb_bytes[$idx]}"
        lp_raw_t="${part_raw_targets[$idx]}"
        lp_mp="${part_lazy_mps[$idx]}"
        lp_bytes="${part_bytes[$idx]}"
        lp_is_base=0
        [ "$lp_name" = "base" ] && lp_is_base=1

        lp_prefix=""
        if [ "$lp_is_base" -eq 0 ] && [ -n "$lp_raw_t" ] && [ "$lp_raw_t" != "." ] && [ "$lp_raw_t" != "/" ]; then
          lp_prefix="${lp_raw_t#/}"
        fi
        lp_primary="$lp_s"
        if [ "$lp_pt_flag" = "1" ] && [ -n "$lp_pt" ]; then
          lp_primary="$lp_pt"
        elif [ -n "$lp_c" ]; then
          lp_primary="$lp_c"
        fi
        lp_fallback=""
        [ -n "$lp_s" ] && [ "$lp_s" != "$lp_primary" ] && lp_fallback="$lp_s"
        lp_refresh=""
        lp_tok=""
        if [ -n "$eff_snap_url" ] && [ -s "$eff_tok_file" ]; then
          if [ "$lp_is_base" -eq 1 ]; then
            lp_refresh="${eff_snap_url%/}/presign/restore?part=base"
            lp_tok="$eff_tok_file"
          elif [ "$lp_name" = "delta" ] || [ "$lp_name" = "docker" ]; then
            lp_refresh="${eff_snap_url%/}/presign/restore?part=${lp_name}"
            lp_tok="$eff_tok_file"
          else
            lp_refresh="${eff_snap_url%/}/presign/restore?part=layer&name=${lp_name}"
            lp_tok="$eff_tok_file"
          fi
        fi

        if [ "$lazy_ok" -eq 1 ] && [ -n "$proxy_port" ] && [ -n "$lp_mp" ] && { [ "$lazy_backend" = "nfs" ] || { [ -n "$nydusd_bin" ] && [ -n "$nydus_py_direct" ] && [ -f "$nydus_py_direct" ]; }; }; then
          if _sbx_mount_lazy_layer "$nydus_py_direct" "$nydusd_bin" "$lp_name" "$lp_mp" "http://127.0.0.1:${proxy_port}" "$lp_primary" "$lp_fallback" "$lp_toc" "${RUN_DIR}/sbx-lazy-${idx}.pid" "$lp_refresh" "$lp_tok"; then
            printf 'lazy|%s|%s\n' "$lp_mp" "$lp_is_base" > "${RUN_DIR}/sbx-lazy-${idx}.mode"
            exit 0
          fi
        fi

        # Fallback: lazyfs unavailable or mount failed -> eager restore (.tar.zst fallback or error)
        if [ "$lp_is_base" -eq 1 ]; then
          mkdir -p "$disk/base"
          if [ -n "$lp_fb_c" ] || [ -n "$lp_fb_s" ]; then
            _sbx_direct_part "base" "$lp_fb_c" "$lp_fb_s" "" "" "$lp_fb_comp" "$lp_fb_bytes" "$disk/base" "$disk/base" "$layer_py" 0 || exit 1
          else
            echo "sbx: cannot restore nydus base layer without sbx-nfs or /dev/fuse + nydusd or .tar.zst fallback" >&2
            exit 1
          fi
          printf 'eager_base\n' > "${RUN_DIR}/sbx-lazy-${idx}.mode"
          exit 0
        else
          fb_root="$disk/lazy-fallback/${idx}"
          fb_dest="$fb_root"
          [ -n "$lp_prefix" ] && fb_dest="${fb_root}/${lp_prefix}"
          rm -rf "$fb_root" && mkdir -p "$fb_dest"
          _sbx_copy_prefix_attrs "$fb_root" "$lp_prefix" "$disk"
          if [ -n "$lp_fb_c" ] || [ -n "$lp_fb_s" ]; then
            _sbx_direct_part "$lp_name" "$lp_fb_c" "$lp_fb_s" "" "" "$lp_fb_comp" "$lp_fb_bytes" "$fb_dest" "$fb_root" "$layer_py" 0 || exit 1
          else
            echo "sbx: cannot restore nydus layer ${lp_name} without sbx-nfs or /dev/fuse + nydusd or .tar.zst fallback" >&2
            exit 1
          fi
          printf 'fallback_dir|%s\n' "$fb_root" > "${RUN_DIR}/sbx-lazy-${idx}.mode"
          exit 0
        fi
      ) &
      stream_pids+=($!)
    else
      [ "${parts[$i]}" = "base" ] && mkdir -p "$disk/base"
      _sbx_direct_part "${parts[$i]}" "${part_cache_urls[$i]}" "${part_s3_urls[$i]}" "${part_warm_urls[$i]}" \
        "${part_pt_urls[$i]}" "${part_comps[$i]}" "${part_bytes[$i]}" "${part_targets[$i]}" "${part_clean_dirs[$i]}" \
        "$layer_py" "${part_pts[$i]}" &
      stream_pids+=($!)
    fi
  done
  for spid in ${stream_pids[@]+"${stream_pids[@]}"}; do
    wait "$spid" || stream_failed=1
  done

  local base_is_lazy=0
  local m_line m_kind m_val1 m_val2 f_pid
  for i in "${!parts[@]}"; do
    if [ "${part_fmts[$i]}" = "nydus" ] && [ -s "${RUN_DIR}/sbx-lazy-${i}.mode" ]; then
      IFS='|' read -r m_kind m_val1 m_val2 < "${RUN_DIR}/sbx-lazy-${i}.mode" || true
      if [ "$m_kind" = "lazy" ]; then
        f_pid=$(cat "${RUN_DIR}/sbx-lazy-${i}.pid" 2>/dev/null || true)
        printf '%s|%s|%s\n' "$f_pid" "$m_val1" "${m_val2:-0}" >> "$LAZY_PIDS_FILE"
        if [ "${m_val2:-0}" = "1" ]; then
          printf '%s\n' "$m_val1" > "${RUN_DIR}/sbx-base-lazy-mount"
          base_is_lazy=1
        else
          printf '%s\n' "$m_val1" >> "${RUN_DIR}/sbx-lazy-overlay-mounts"
        fi
        [ "${part_from_async[$i]}" = "1" ] && printf '%s\n' "${parts[$i]}" >> "${RUN_DIR}/sbx-lazy-mounted.names"
      elif [ "$m_kind" = "fallback_dir" ]; then
        printf '%s\n' "$m_val1" >> "${RUN_DIR}/sbx-lazy-overlay-mounts"
        [ "${part_from_async[$i]}" = "1" ] && printf '%s\n' "${parts[$i]}" >> "${RUN_DIR}/sbx-lazy-mounted.names"
      fi
    fi
    rm -f "${RUN_DIR}/sbx-lazy-${i}.pid" "${RUN_DIR}/sbx-lazy-${i}.mode" 2>/dev/null || true
  done

  if [ "$stream_failed" -eq 0 ]; then
    if [ "$has_base" = "1" ] && [ "$base_is_lazy" -eq 0 ]; then
      mkdir -p "$disk/base/upper"
      if [ "$has_docker" != "1" ] && [ "${SBX_SKIP_DOCKER_RESTORE:-0}" != "1" ] && [ -d "$disk/base/docker" ]; then
        if [ -z "$(ls -A "$disk/docker" 2>/dev/null)" ]; then
          _sbx_move_dir_contents "$disk/base/docker" "$disk/docker"
        fi
      fi
    fi
    return 0
  fi

  _sbx_umount_lazy_mounts "${SBX_SKIP_BASE_RESTORE:-0}"
  for i in "${!parts[@]}"; do
    _sbx_clean_dir_safe "${part_clean_dirs[$i]}" "$disk"
  done
  return 1
}

_sbx_start_async_overlays() {
  local root_dir="$1" direct_json="$2" layer_py="${3:-$(_sbx_runtime_file layer.py)}" status_dir="${4:-${OVERLAY_STATUS_DIR}}"
  if [ -n "$status_dir" ] && [ "$status_dir" != "/" ]; then
    rm -f "${status_dir}/overlay-async" "${status_dir}/overlay-ready" "${status_dir}/overlay-failed" 2>/dev/null || true
  fi
  if [ -s "${RUN_DIR}/sbx-lazy-mounted.names" ]; then
    if ! _sbx_direct_has_async "$direct_json"; then
      mkdir -p "$status_dir"
      : > "${status_dir}/overlay-async"
      : > "${status_dir}/overlay-ready"
      return 0
    fi
  else
    _sbx_direct_has_async "$direct_json" || return 0
  fi
  mkdir -p "$status_dir"
  : > "${status_dir}/overlay-async"

  local -a skip_args=()
  if [ -s "${RUN_DIR}/sbx-lazy-mounted.names" ]; then
    local sn
    while IFS= read -r sn; do
      [ -n "$sn" ] && skip_args+=(--skip-part "$sn")
    done < "${RUN_DIR}/sbx-lazy-mounted.names"
  fi

  if ! command -v curl >/dev/null 2>&1 || ! command -v jq >/dev/null 2>&1; then
    if [ -n "$layer_py" ] && [ -f "$layer_py" ] && command -v python3 >/dev/null 2>&1; then
      _sbx_run_py_async() {
        local t_a0 total_a_ms
        t_a0=$(_sbx_now_ms)
        if python3 "$layer_py" restore-direct --disk "$DISK" --root "$root_dir" --direct-json "$direct_json" --phase async ${skip_args[@]+"${skip_args[@]}"}; then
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
      (
        { exec 8>&-; } 2>/dev/null || true
        trap '' HUP
        _sbx_run_py_async
        rc=$?
        rm -f "${RUN_DIR}/sbx-async-overlay.pid"
        exit "$rc"
      ) </dev/null &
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

  local -a parts=() part_cache_urls=() part_s3_urls=() part_warm_urls=() part_pt_urls=() part_comps=() part_bytes=() part_raw_targets=() part_pts=() part_fmts=() part_tocs=() part_fb_cs=() part_fb_ss=() part_fb_comps=() part_fb_bytes=()
  local p c_url s_url w_url pt_url c_comp c_bytes raw_target pt_flag c_fmt c_toc fb_c fb_s fb_comp fb_bytes parse_failed=0
  while IFS='|' read -r p c_url s_url w_url pt_url c_comp c_bytes raw_target pt_flag c_fmt c_toc fb_c fb_s fb_comp fb_bytes; do
    if [ -n "$p" ] && [ -s "${RUN_DIR}/sbx-lazy-mounted.names" ] && grep -qxF "$p" "${RUN_DIR}/sbx-lazy-mounted.names" 2>/dev/null; then
      continue
    fi
    if [ -z "$p" ] || { [ "$c_fmt" != "nydus" ] && [ "$c_comp" != "zstd" ] && [ "$c_comp" != "gzip" ]; } || { [ -z "$c_url" ] && [ -z "$s_url" ]; }; then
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
    part_fmts+=("${c_fmt:-tar}")
    part_tocs+=("${c_toc:-0}")
    part_fb_cs+=("$fb_c")
    part_fb_ss+=("$fb_s")
    part_fb_comps+=("${fb_comp:-zstd}")
    part_fb_bytes+=("${fb_bytes:-0}")
  done < <(_sbx_parse_direct_layers "$direct_json" "async")

  if [ "$parse_failed" -ne 0 ]; then
    printf 'overlay async manifest validation failed\n' > "${status_dir}/overlay-failed"
    _sbx_timing "phase=overlay_async status=failed layers=${#parts[@]} total_ms=0"
    return 1
  fi
  if [ "${#parts[@]}" -eq 0 ]; then
    : > "${status_dir}/overlay-ready"
    _sbx_timing "phase=overlay_async status=ready layers=0 total_ms=0"
    return 0
  fi

  _sbx_async_one_layer() {
    local part="$1" c_url="$2" s_url="$3" w_url="$4" pt_url="$5" comp="$6" bytes="$7" r_target="$8" pt="$9" sparent="${10}" fmt="${11:-tar}" toc="${12:-0}" fb_c="${13:-}" fb_s="${14:-}" fb_comp="${15:-zstd}" fb_bytes="${16:-0}"
    local stage_dir rc=0
    stage_dir=$(mktemp -d "${sparent}/async-layer.XXXXXX") || return 1
    chmod 700 "$stage_dir" 2>/dev/null || true
    if [ "$fmt" = "nydus" ]; then
      if [ -n "$fb_c" ] || [ -n "$fb_s" ]; then
        _sbx_direct_part "$part" "$fb_c" "$fb_s" "" "" "$fb_comp" "$fb_bytes" "$stage_dir" "$stage_dir" "$layer_py" 0 || rc=$?
      else
        echo "sbx: async nydus layer ${part} requires sbx-nfs, /dev/fuse, or .tar.zst fallback" >&2
        rc=1
      fi
    else
      _sbx_direct_part "$part" "$c_url" "$s_url" "$w_url" "$pt_url" "$comp" "$bytes" "$stage_dir" "$stage_dir" "$layer_py" "$pt" || rc=$?
    fi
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
    trap 'for spid in ${pids[@]+"${pids[@]}"}; do kill -TERM "$spid" 2>/dev/null || true; done; wait; exit 143' TERM INT
    t_a0=$(_sbx_now_ms)
    for i in "${!parts[@]}"; do
      _sbx_async_one_layer "${parts[$i]}" "${part_cache_urls[$i]}" "${part_s3_urls[$i]}" "${part_warm_urls[$i]}" \
        "${part_pt_urls[$i]}" "${part_comps[$i]}" "${part_bytes[$i]}" "${part_raw_targets[$i]}" \
        "${part_pts[$i]}" "$stage_parent" "${part_fmts[$i]}" "${part_tocs[$i]}" \
        "${part_fb_cs[$i]}" "${part_fb_ss[$i]}" "${part_fb_comps[$i]}" "${part_fb_bytes[$i]}" &
      pids+=($!)
    done
    for spid in ${pids[@]+"${pids[@]}"}; do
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
  (
    { exec 8>&-; } 2>/dev/null || true
    trap '' HUP
    _sbx_run_async_worker
    rc=$?
    rm -f "${RUN_DIR}/sbx-async-overlay.pid"
    exit "$rc"
  ) </dev/null &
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
        if [ "$health_tries" -gt 3600 ]; then
          rm -rf "$rf_tmp"
          [ "${SBX_RESTORE_RETURN_ON_ERR:-0}" = "1" ] && return 1 || die "snapshot sidecar did not become ready"
        fi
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

  local upper_parent="$disk" upper_dir="$disk/upper"
  if [ "$disk" = "$DISK" ]; then
    _sbx_refresh_disk_vars
    upper_parent="$UPPER_PARENT"
    upper_dir="$UPPER_DIR"
  elif [ -d "$disk/active" ] && [ ! -d "$disk/upper" ]; then
    upper_parent="$disk/active"
    upper_dir="$disk/active/upper"
  fi

  local -a parts=()
  [ "${SBX_SKIP_BASE_RESTORE:-0}" != "1" ] && parts+=("base")
  [ "$has_delta" = "1" ] && parts+=("delta")
  [ "$has_docker" = "1" ] && [ "${SBX_SKIP_DOCKER_RESTORE:-0}" != "1" ] && parts+=("docker")
  if [ "${#parts[@]}" -eq 0 ]; then
    rm -rf "$rf_tmp"
    return 0
  fi

  local p c_url s_url pt_url c_comp c_bytes c_fmt c_toc target
  local -a part_urls=() part_s3_urls=() part_pt_urls=() part_comps=() part_bytes=() part_targets=() part_fmts=() part_tocs=()
  local lazy_ok=0 lazy_backend="" nydusd_bin="" nydus_py_fast="" base_is_lazy=0 has_nydus=0
  lazy_backend=$(_sbx_lazy_backend 2>/dev/null || true)
  if [ -n "$lazy_backend" ]; then
    lazy_ok=1
    [ "$lazy_backend" = "fuse" ] && nydusd_bin=$(_sbx_find_nydusd || true)
  fi
  nydus_py_fast=$(_sbx_runtime_file nydus.py)
  for p in "${parts[@]}"; do
    c_url="" s_url="" pt_url="" c_comp="" c_bytes="0" c_fmt="tar" c_toc="0"
    IFS='|' read -r c_url s_url pt_url c_comp c_bytes c_fmt c_toc < <(
      jq -r '[(.cacheUrl // ""), (.url // ""), (.pullThroughUrl // ""), (.compression // ""), ((.sizeBytes // 0) | tostring), (.format // "tar"), ((.tocSizeBytes // 0) | tostring)] | join("|")' "${rf_tmp}/${p}.json" 2>/dev/null || true
    )
    if [ "$c_fmt" != "nydus" ] && { [ -z "$c_url" ] || { [ "$c_comp" != "zstd" ] && [ "$c_comp" != "gzip" ]; }; }; then
      rm -rf "$rf_tmp"
      return 1
    fi
    if [ "$c_fmt" = "nydus" ] && [ -z "$pt_url" ] && [ -z "$c_url" ] && [ -z "$s_url" ]; then
      rm -rf "$rf_tmp"
      return 1
    fi
    [ "$c_fmt" = "nydus" ] && has_nydus=1
    target="$disk"
    [ "$p" = "base" ] && target="$disk/base"
    [ "$p" = "delta" ] && target="$upper_parent"
    part_urls+=("$c_url")
    part_s3_urls+=("$s_url")
    part_pt_urls+=("$pt_url")
    part_comps+=("$c_comp")
    part_bytes+=("$c_bytes")
    part_targets+=("$target")
    part_fmts+=("$c_fmt")
    part_tocs+=("$c_toc")
  done

  local fast_proxy_port=""
  if [ "$has_nydus" -eq 1 ] && [ "$lazy_ok" -eq 1 ] && command -v python3 >/dev/null 2>&1; then
    python3 - "$NYDUS_LAYERS_FILE" "${snap_url%/}/presign/restore?part=base" "$token_file" "${SBX_SKIP_BASE_RESTORE:-0}" "${parts[@]}" -- "${part_fmts[@]}" -- "${part_pt_urls[@]}" -- "${part_urls[@]}" -- "${part_s3_urls[@]}" -- "${part_bytes[@]}" <<'SBX_FAST_NYDUS_LAYERS'
import json, os, sys
out_p, ref_base, tok_f, keep_raw = sys.argv[1:5]
rest = sys.argv[5:]
groups = []
cur = []
for tok in rest:
    if tok == "--":
        groups.append(cur)
        cur = []
    else:
        cur.append(tok)
groups.append(cur)
pnames, fmts, pts, curls, surls, bts = groups
layers = {}
if keep_raw == "1" and os.path.isfile(out_p):
    try:
        prev = json.load(open(out_p, encoding="utf-8"))
        if isinstance(prev, dict) and isinstance(prev.get("layers"), dict):
            layers.update(prev["layers"])
    except Exception:
        pass
for pname, fmt, pt, cu, su, sb in zip(pnames, fmts, pts, curls, surls, bts):
    if fmt != "nydus":
        continue
    prim = pt or cu or su
    fall = su if (su and su != prim) else ""
    ref = f"{ref_base}" if (pname == "base" and ref_base and tok_f) else ""
    layers[pname] = {
        "url": prim,
        "fallback_url": fall,
        "refresh_url": ref,
        "refresh_token_file": tok_f if ref else "",
        "size_bytes": int(sb or 0),
    }
os.makedirs(os.path.dirname(out_p) or ".", exist_ok=True)
tmp_p = out_p + f".tmp.{os.getpid()}"
with open(tmp_p, "w", encoding="utf-8") as f:
    json.dump({"layers": layers}, f, separators=(",", ":"))
os.chmod(tmp_p, 0o600)
os.replace(tmp_p, out_p)
SBX_FAST_NYDUS_LAYERS
    fast_proxy_port=$(_sbx_ensure_nydus_proxy "$nydus_py_fast" || true)
  fi

  local i
  local -a stream_pids=()
  mkdir -p "$upper_dir" "$disk/docker" "$disk/base"
  for i in "${!parts[@]}"; do
    if [ "${part_fmts[$i]}" = "nydus" ]; then
      (
        { exec 8>&-; } 2>/dev/null || true
        idx="$i"
        fp="${parts[$idx]}"
        fc="${part_urls[$idx]}"
        fs="${part_s3_urls[$idx]}"
        fpt="${part_pt_urls[$idx]}"
        ftoc="${part_tocs[$idx]}"
        fprim="${fpt:-${fc:-$fs}}"
        ffall=""
        [ -n "$fs" ] && [ "$fs" != "$fprim" ] && ffall="$fs"
        if [ "$fp" = "base" ] && [ "$lazy_ok" -eq 1 ] && [ -n "$fast_proxy_port" ] && { [ "$lazy_backend" = "nfs" ] || { [ -n "$nydusd_bin" ] && [ -n "$nydus_py_fast" ] && [ -f "$nydus_py_fast" ]; }; }; then
          if _sbx_mount_lazy_layer "$nydus_py_fast" "$nydusd_bin" "base" "$LAZY_BASE_DIR" "http://127.0.0.1:${fast_proxy_port}" "$fprim" "$ffall" "$ftoc" "${RUN_DIR}/sbx-lazy-fast-${idx}.pid" "${snap_url%/}/presign/restore?part=base" "$token_file"; then
            printf 'lazy|%s|1\n' "$LAZY_BASE_DIR" > "${RUN_DIR}/sbx-lazy-fast-${idx}.mode"
            exit 0
          fi
        fi
        echo "sbx: nydus fast restore part ${fp} requires sbx-nfs or /dev/fuse + nydusd" >&2
        exit 1
      ) &
      stream_pids+=($!)
    else
      _sbx_stream_cache_part "${parts[$i]}" "${part_urls[$i]}" "${part_comps[$i]}" "${part_bytes[$i]}" "${part_targets[$i]}" "cache" &
      stream_pids+=($!)
    fi
  done

  local stream_failed=0 spid
  for spid in ${stream_pids[@]+"${stream_pids[@]}"}; do
    wait "$spid" || stream_failed=1
  done
  rm -rf "$rf_tmp"

  local f_kind f_mp f_ib f_pid
  for i in "${!parts[@]}"; do
    if [ "${part_fmts[$i]}" = "nydus" ] && [ -s "${RUN_DIR}/sbx-lazy-fast-${i}.mode" ]; then
      IFS='|' read -r f_kind f_mp f_ib < "${RUN_DIR}/sbx-lazy-fast-${i}.mode" || true
      if [ "$f_kind" = "lazy" ] && [ "$stream_failed" -eq 0 ]; then
        f_pid=$(cat "${RUN_DIR}/sbx-lazy-fast-${i}.pid" 2>/dev/null || true)
        printf '%s|%s|%s\n' "$f_pid" "$f_mp" "${f_ib:-1}" >> "$LAZY_PIDS_FILE"
        if [ "${f_ib:-1}" = "1" ]; then
          printf '%s\n' "$f_mp" > "${RUN_DIR}/sbx-base-lazy-mount"
          base_is_lazy=1
        fi
      fi
    fi
    rm -f "${RUN_DIR}/sbx-lazy-fast-${i}.pid" "${RUN_DIR}/sbx-lazy-fast-${i}.mode" 2>/dev/null || true
  done

  if [ "$stream_failed" -ne 0 ]; then
    _sbx_umount_lazy_mounts "${SBX_SKIP_BASE_RESTORE:-0}"
    [ "${SBX_SKIP_BASE_RESTORE:-0}" != "1" ] && rm -rf "$disk/base"
    _sbx_empty_dir "$upper_dir"
    [ "${SBX_SKIP_DOCKER_RESTORE:-0}" != "1" ] && _sbx_empty_dir "$disk/docker"
    return 1
  fi

  [ "${SBX_SKIP_BASE_RESTORE:-0}" != "1" ] && [ "$base_is_lazy" -eq 0 ] && mkdir -p "$disk/base/upper"
  if [ "$has_docker" != "1" ] && [ "${SBX_SKIP_DOCKER_RESTORE:-0}" != "1" ] && [ -d "$disk/base/docker" ]; then
    if [ -z "$(ls -A "$disk/docker" 2>/dev/null)" ]; then
      _sbx_move_dir_contents "$disk/base/docker" "$disk/docker"
    fi
  fi
  return 0
}

_sbx_restore_json_can_fallback() {
  local restore_json="$1"
  [ -s "$restore_json" ] || return 1
  if command -v jq >/dev/null 2>&1; then
    local fuse_ok=0
    _sbx_lazy_backend >/dev/null 2>&1 && fuse_ok=1
    jq -e --argjson fuse "$fuse_ok" '
      type == "object" and
      ((.base != null) or (.delta != null) or (.docker != null)) and
      ($fuse == 1 or (((.base.format // "tar") != "nydus") and ((.delta.format // "tar") != "nydus")))
    ' "$restore_json" >/dev/null 2>&1
    return $?
  fi
  local trimmed
  trimmed=$(tr -d '[:space:]' < "$restore_json" 2>/dev/null || true)
  [ -n "$trimmed" ] && [ "$trimmed" != "{}" ]
}

_sbx_restore_layers() {
  local disk="$1" restore_json="$2" snap_url="$3" token_file="$4" layer_py="${5:-$(_sbx_runtime_file layer.py)}" direct_json="${6:-${SNAPSHOT_DIR}/direct-restore.json}"
  health_wait_ms=0
  health_tries=0
  restore_ms=0
  local fast_sidecar_ready=0 t_restore=0 t_health=0 snap_token=""
  local -a lpy_common_args=()
  if [ "$disk" = "$DISK" ]; then
    _sbx_refresh_disk_vars
    lpy_common_args+=(--upper-parent "$UPPER_PARENT")
  fi
  [ "${SBX_SKIP_BASE_RESTORE:-0}" = "1" ] && lpy_common_args+=(--skip-part base)
  [ "${SBX_SKIP_DOCKER_RESTORE:-0}" = "1" ] && lpy_common_args+=(--skip-part docker)

  if [ -s "$direct_json" ]; then
    if _sbx_direct_restore "$disk" "$snap_url" "$direct_json" "$layer_py"; then
      restore_ms=$(( $(_sbx_now_ms) - t_restore ))
      return 0
    fi
    if [ -n "$layer_py" ] && [ -f "$layer_py" ] && command -v python3 >/dev/null 2>&1; then
      t_restore=$(_sbx_now_ms)
      if python3 "$layer_py" restore-direct --disk "$disk" --direct-json "$direct_json" --phase sync ${lpy_common_args[@]+"${lpy_common_args[@]}"}; then
        restore_ms=$(( $(_sbx_now_ms) - t_restore ))
        return 0
      fi
    fi
  elif [ -s "$restore_json" ] && _sbx_fast_restore_cache "$disk" "$restore_json" "$snap_url" "$token_file"; then
    restore_ms=$(( $(_sbx_now_ms) - t_restore ))
    return 0
  fi
  _sbx_restore_json_can_fallback "$restore_json" || { [ "${SBX_RESTORE_RETURN_ON_ERR:-0}" = "1" ] && return 1 || die "could not restore snapshot from S3"; }
  [ -n "$snap_url" ] && [ -e "$token_file" ] || { [ "${SBX_RESTORE_RETURN_ON_ERR:-0}" = "1" ] && return 1 || die "could not restore snapshot from S3"; }
  snap_token=$(cat "$token_file" 2>/dev/null || true)
  if [ "$fast_sidecar_ready" -eq 0 ]; then
    t_health=$(_sbx_now_ms)
    _sbx_wait_snapshot_health "$snap_url" "$snap_token" 3600 || { [ "${SBX_RESTORE_RETURN_ON_ERR:-0}" = "1" ] && return 1 || die "snapshot sidecar did not become ready"; }
    health_wait_ms=$(( $(_sbx_now_ms) - t_health ))
    t_restore=$(_sbx_now_ms)
  fi
  [ "$t_restore" -eq 0 ] && t_restore=$(_sbx_now_ms)
  python3 "$layer_py" restore --url "$snap_url" --token-file "$token_file" --disk "$disk" --restore-json "$restore_json" ${lpy_common_args[@]+"${lpy_common_args[@]}"} \
    || { [ "${SBX_RESTORE_RETURN_ON_ERR:-0}" = "1" ] && return 1 || die "could not restore snapshot from S3"; }
  restore_ms=$(( $(_sbx_now_ms) - t_restore ))
}

_sbx_claim_cleanup() {
  local f
  for f in disk-mode disk-gib hosts egress-ca.crt egress-ca.hash snapshot-url exit-id restore-compression snapshot-format restore.json restore-meta.json timeout-seconds; do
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
    ("snapshot-format", str(payload.get("snapshotFormat") or "auto") if str(payload.get("snapshotFormat") or "") in ("auto", "nydus", "tar") else "auto"),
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
clean_env: dict[str, str] = {}
if isinstance(env_map, dict):
    for k, v in env_map.items():
        if isinstance(k, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k) and not k.startswith("SBX_AGENT_"):
            val = str(v)
            clean_env[k] = val
            env_lines.append(f"export {k}={shlex.quote(val)}\n")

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
        os.path.join(run_dir, "sbx-claim-env.json"),
        (json.dumps(clean_env, separators=(",", ":")) + "\n").encode("utf-8"),
        0o600,
    )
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
      jq -c '(.env // {}) | with_entries(select((.key | test("^[A-Za-z_][A-Za-z0-9_]*$")) and (.key | startswith("SBX_AGENT_") | not)) | .value |= tostring)' "$claim_tmp" > "${RUN_DIR}/sbx-claim-env.json"
      jq -c '.command // []' "$claim_tmp" > "${RUN_DIR}/sbx-claim-command.json"
    ) || { rm -f "$claim_tmp"; _sbx_claim_cleanup; exit 1; }

    local f
    for f in disk-mode disk-gib hosts egress-ca.crt egress-ca.hash snapshot-url exit-id restore-compression snapshot-format restore.json restore-meta.json timeout-seconds; do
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
          ["snapshot-format", ((.snapshotFormat // "auto") | if . == "" then "auto" else . end)],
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
    mkfifo -m 600 "${RUN_DIR}/sbx-boot-stream.fifo" || { rmdir "${RUN_DIR}/sbx-claimed" 2>/dev/null || true; echo "sbx: cannot create boot stream fifo" >&2; exit 1; }
  fi
  : > "${RUN_DIR}/sbx-standby-claimed"
  if [ "$stream_mode" -eq 1 ] && command -v python3 >/dev/null 2>&1; then
    python3 - "${RUN_DIR}/sbx-claim-fifo" "${RUN_DIR}/sbx-boot-stream.fifo" "$FAILED" <<'SBX_CLAIM_STREAM'
import errno, os, select, sys, time

claim_fifo, stream_fifo, failed_file = sys.argv[1:4]
rfd = os.open(stream_fifo, os.O_RDONLY | os.O_NONBLOCK)
try:
    wfd = os.open(claim_fifo, os.O_WRONLY)
    try:
        os.write(wfd, b"go\n")
    finally:
        os.close(wfd)

    buf = b""
    deadline = time.monotonic() + 600.0
    done = False
    while not done and time.monotonic() < deadline:
        rlist, _, _ = select.select([rfd], [], [], 0.2)
        if not rlist:
            if os.path.exists(failed_file):
                try:
                    msg = open(failed_file, "r", encoding="utf-8", errors="replace").read().strip()
                except OSError:
                    msg = "boot failed"
                sys.stdout.write(f"S:failed: {msg}\n")
                sys.stdout.flush()
                done = True
            continue
        while True:
            try:
                chunk = os.read(rfd, 65536)
            except OSError as e:
                if e.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    break
                raise
            if not chunk:
                done = True
                break
            buf += chunk
            while b"\n" in buf:
                line_b, buf = buf.split(b"\n", 1)
                line = line_b.decode("utf-8", errors="replace").rstrip("\r")
                sys.stdout.write(line + "\n")
                sys.stdout.flush()
                if line == "S:ready" or line == "S:failed" or line.startswith("S:failed:"):
                    done = True
                    break
            if done:
                break
finally:
    os.close(rfd)
    try:
        os.unlink(stream_fifo)
    except OSError:
        pass
SBX_CLAIM_STREAM
  else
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
  fi
}

_sbx_mount_root() {
  local ldir="${1:-/}"
  _sbx_refresh_disk_vars
  mkdir -p "$UPPER_DIR" "$WORK_DIR" "$DOCKER_DIR" || return 1
  mount -t overlay overlay -o "lowerdir=${ldir},upperdir=${UPPER_DIR},workdir=${WORK_DIR}" "$ROOT" || return 1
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
  mkdir -p "$ROOT/var/lib/docker" && mount --bind "$DOCKER_DIR" "$ROOT/var/lib/docker" || return 1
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

_sbx_is_root_mounted() {
  if command -v mountpoint >/dev/null 2>&1; then
    mountpoint -q "$ROOT" 2>/dev/null && return 0
    [ -d "$ROOT/var/lib/docker" ] && mountpoint -q "$ROOT/var/lib/docker" 2>/dev/null && return 0
  fi
  if [ -r /proc/mounts ]; then
    local root_norm="${ROOT%/}"
    case "$root_norm" in
      ""|*" "*|*$'\t'*|*$'\n'*|*"\\"*) ;;
      *) grep -qF "$root_norm" /proc/mounts 2>/dev/null || return 1 ;;
    esac
    if command -v python3 >/dev/null 2>&1; then
      python3 - "$root_norm" <<'SBX_CHK_MNT' 2>/dev/null
import re, sys
root_norm = sys.argv[1]
def unesc(s: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), s)
with open("/proc/mounts", "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        parts = line.split()
        if len(parts) < 2:
            continue
        mp = unesc(parts[1])
        if mp == root_norm or mp.startswith(root_norm + "/"):
            sys.exit(0)
sys.exit(1)
SBX_CHK_MNT
      return $?
    elif awk -v r="$root_norm" '$2 == r || index($2, r "/") == 1 { found = 1; exit } END { exit !found }' /proc/mounts 2>/dev/null; then
      return 0
    fi
  fi
  return 1
}

_sbx_umount_root_strict() {
  local root_norm="${ROOT%/}"
  # Unmount nested mounts under $ROOT/ deepest-first (never lazy umount!).
  if [ -r /proc/mounts ]; then
    local _need_list=1 _simple_path=0
    case "$root_norm" in
      ""|*" "*|*$'\t'*|*$'\n'*|*"\\"*) ;;
      *)
        _simple_path=1
        grep -qF "${root_norm}/" /proc/mounts 2>/dev/null || _need_list=0
        ;;
    esac
    if [ "$_need_list" = "1" ]; then
      local mp
      while IFS= read -r -d '' mp; do
        [ -n "$mp" ] || continue
        umount "$mp" 2>/dev/null || true
      done < <(
        if [ "$_simple_path" = "1" ] && ! grep -F "${root_norm}/" /proc/mounts 2>/dev/null | grep -q '\\'; then
          awk -v r="$root_norm" 'index($2, r "/") == 1 { t=$2; d=gsub(/\//, "/", t); printf "%06d\t%06d\t%s\n", d, length($2), $2 }' /proc/mounts 2>/dev/null | sort -r | cut -f3- | tr '\n' '\0'
        elif command -v python3 >/dev/null 2>&1; then
          python3 - "$root_norm" <<'SBX_LIST_MNT' 2>/dev/null
import re, sys
root_norm = sys.argv[1]
def unesc(s: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), s)
mps = []
with open("/proc/mounts", "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        parts = line.split()
        if len(parts) < 2:
            continue
        mp = unesc(parts[1])
        if mp.startswith(root_norm + "/"):
            mps.append(mp)
mps.sort(key=lambda p: (p.count("/"), len(p)), reverse=True)
for mp in mps:
    sys.stdout.buffer.write(mp.encode("utf-8", errors="surrogateescape") + b"\0")
SBX_LIST_MNT
        else
          awk -v r="$root_norm" 'index($2, r "/") == 1 { print length($2) "\t" $2 }' /proc/mounts 2>/dev/null | sort -rn | cut -f2- | tr '\n' '\0'
        fi
      )
    fi
  fi
  umount "$ROOT/var/lib/docker" 2>/dev/null || true
  local file dir
  for file in hosts resolv.conf hostname; do
    umount "$ROOT/etc/$file" 2>/dev/null || true
  done
  umount "$ROOT/run/sbx-nitro" 2>/dev/null || true
  umount "$ROOT/run" 2>/dev/null || true
  for dir in dev sys proc; do
    umount "$ROOT/$dir" 2>/dev/null || true
  done
  umount "$ROOT" 2>/dev/null || true
  ! _sbx_is_root_mounted
}

_sbx_sync_ca_and_hosts() {
  local trusted="$ROOT/usr/local/share/ca-certificates/sbx-nitro-egress.crt"
  local egress_ca_hash
  egress_ca_hash=$(cat "${NITRO_DIR}/egress-ca.hash" 2>/dev/null || true)
  if [ -s "${NITRO_DIR}/egress-ca.crt" ] || [ -e "$trusted" ]; then
    local ca_rc=0
    sync_egress_ca "$ROOT" "${NITRO_DIR}/egress-ca.crt" "$egress_ca_hash" 2>/dev/null || ca_rc=$?
    if [ "$ca_rc" -eq 1 ]; then
      local ca_fallback_safe=1 _chk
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
          env -u SBX_AGENT_TOKEN_HASH chroot "$ROOT" update-ca-certificates >/dev/null 2>&1 || true
        elif [ -e "$trusted" ]; then
          rm -f "$trusted"
          env -u SBX_AGENT_TOKEN_HASH chroot "$ROOT" update-ca-certificates --fresh >/dev/null 2>&1 || true
        fi
      fi
    fi
  fi
  if [ -s "${NITRO_DIR}/hosts" ]; then
    { grep -v '# sbx-nitro$' /etc/hosts 2>/dev/null || true; cat "${NITRO_DIR}/hosts"; } > "${RUN_DIR}/sbx-hosts" 2>/dev/null
    cat "${RUN_DIR}/sbx-hosts" > /etc/hosts 2>/dev/null || true
  elif [ -f /etc/hosts ] && grep -q '# sbx-nitro$' /etc/hosts 2>/dev/null; then
    grep -v '# sbx-nitro$' /etc/hosts > "${RUN_DIR}/sbx-hosts" 2>/dev/null || true
    cat "${RUN_DIR}/sbx-hosts" > /etc/hosts 2>/dev/null || true
  fi
}

_sbx_prewarm_t3() {
  local bin
  for bin in /usr/local/bin/t3 /usr/bin/t3 /opt/t3/t3 /opt/t3/runtime/versions/*/t3 /root/.t3/runtime/versions/*/t3 /usr/sbin/sshd; do
    [ -f "$bin" ] && cat "$bin" >/dev/null 2>&1 || true
  done
}

_sbx_install_bundle() {
  [ -e "${RUN_DIR}/sbx-bundle-ready" ] || return 0
  if [ ! -e "${RUN_DIR}/sbx-bundle-root" ] && [ ! -L "${RUN_DIR}/sbx-bundle-root" ] \
    && [ -d "$ROOT" ] && [ ! -L "$ROOT" ] \
    && [ ! -L "$ROOT/run" ] && { [ ! -e "$ROOT/run" ] || [ -d "$ROOT/run" ]; } \
    && [ ! -L "$ROOT/run/sbx" ] && { [ ! -e "$ROOT/run/sbx" ] || [ -d "$ROOT/run/sbx" ]; }; then
    local _fast_bundle=1 _bf="" _bdst=""
    if [ -e "${RUN_DIR}/sbx-bundle" ] || [ -L "${RUN_DIR}/sbx-bundle" ]; then
      if [ -L "${RUN_DIR}/sbx-bundle" ] || [ ! -d "${RUN_DIR}/sbx-bundle" ]; then
        _fast_bundle=0
      else
        for _bf in "${RUN_DIR}/sbx-bundle"/* "${RUN_DIR}/sbx-bundle"/.*; do
          case "${_bf##*/}" in .|..) continue ;; esac
          [ -e "$_bf" ] || [ -L "$_bf" ] || continue
          if [ -L "$_bf" ] || [ ! -f "$_bf" ]; then
            _fast_bundle=0
            break
          fi
          _bdst="$ROOT/run/sbx/${_bf##*/}"
          if [ -L "$_bdst" ] || { [ -e "$_bdst" ] && [ ! -f "$_bdst" ]; }; then
            _fast_bundle=0
            break
          fi
        done
      fi
    fi
    if [ "$_fast_bundle" = "1" ]; then
      if [ -d "${RUN_DIR}/sbx-bundle" ]; then
        mkdir -p "$ROOT/run/sbx" && chmod 700 "$ROOT/run/sbx" || return 1
        for _bf in "${RUN_DIR}/sbx-bundle"/* "${RUN_DIR}/sbx-bundle"/.*; do
          case "${_bf##*/}" in .|..) continue ;; esac
          [ -e "$_bf" ] || continue
          cp -pf "$_bf" "$ROOT/run/sbx/${_bf##*/}" || return 1
        done
      fi
      rm -rf "${RUN_DIR}/sbx-bundle" "${RUN_DIR}/sbx-bundle-ready" 2>/dev/null || true
      _sbx_bundle_installed=1
      return 0
    fi
  fi
  local bundle_rc=0
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$ROOT" "${RUN_DIR}/sbx-bundle" "${RUN_DIR}/sbx-bundle-root" <<'SBX_INST_BUNDLE' || bundle_rc=$?
import os, shutil, sys

root_dir, src_sbx, src_root = sys.argv[1:4]
root_real = os.path.realpath(root_dir)

def in_root(p: str) -> bool:
    r = os.path.realpath(p)
    return r == root_real or r.startswith(root_real + os.sep)

def safe_makedirs(dst_dir: str) -> None:
    rel = os.path.relpath(os.path.abspath(dst_dir), root_real)
    if rel == ".":
        return
    if rel == ".." or rel.startswith(".." + os.sep):
        raise ValueError(f"path escapes root: {dst_dir}")
    cur = root_real
    for seg in rel.split(os.sep):
        cur = os.path.join(cur, seg)
        if os.path.islink(cur):
            raise ValueError(f"symlink component in root: {cur}")
        os.makedirs(cur, exist_ok=True)
    if not in_root(cur):
        raise ValueError(f"dir resolved outside root: {dst_dir}")

def copy_tree(src_base: str, dst_base: str, base_mode: int | None = None) -> None:
    if not os.path.isdir(src_base):
        return
    safe_makedirs(dst_base)
    if base_mode is not None:
        os.chmod(dst_base, base_mode)
    for cur_dir, dirs, files in os.walk(src_base):
        rel_dir = os.path.relpath(cur_dir, src_base)
        dst_dir = dst_base if rel_dir == "." else os.path.join(dst_base, rel_dir)
        safe_makedirs(dst_dir)
        for d in dirs:
            safe_makedirs(os.path.join(dst_dir, d))
        for fname in files:
            sfile = os.path.join(cur_dir, fname)
            if os.path.islink(sfile) or not os.path.isfile(sfile):
                continue
            dfile = os.path.join(dst_dir, fname)
            if os.path.islink(dfile):
                os.unlink(dfile)
            st = os.stat(sfile)
            mode = st.st_mode & 0o777
            fd = os.open(dfile, os.O_CREAT | os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW, mode)
            try:
                with os.fdopen(fd, "wb") as out_f, open(sfile, "rb") as in_f:
                    shutil.copyfileobj(in_f, out_f, 262144)
            except BaseException:
                try:
                    os.close(fd)
                except OSError:
                    pass
                raise
            os.chmod(dfile, mode)

copy_tree(src_sbx, os.path.join(root_real, "run", "sbx"), 0o700)
copy_tree(src_root, root_real, None)
SBX_INST_BUNDLE
    rm -rf "${RUN_DIR}/sbx-bundle" "${RUN_DIR}/sbx-bundle-root" 2>/dev/null || true
    [ "$bundle_rc" -eq 0 ] || return 1
  else
    if [ -d "${RUN_DIR}/sbx-bundle" ]; then
      mkdir -p "$ROOT/run/sbx" && chmod 700 "$ROOT/run/sbx"
      cp -a "${RUN_DIR}/sbx-bundle/." "$ROOT/run/sbx/" 2>/dev/null || true
      rm -rf "${RUN_DIR}/sbx-bundle" 2>/dev/null || true
    fi
    if [ -d "${RUN_DIR}/sbx-bundle-root" ]; then
      cp -a "${RUN_DIR}/sbx-bundle-root/." "$ROOT/" 2>/dev/null || true
      rm -rf "${RUN_DIR}/sbx-bundle-root" 2>/dev/null || true
    fi
  fi
  rm -f "${RUN_DIR}/sbx-bundle-ready" 2>/dev/null || true
  _sbx_bundle_installed=1
}

_sbx_claim_cmd=()
_sbx_read_claim_command() {
  _sbx_claim_cmd=()
  if command -v jq >/dev/null 2>&1; then
    while IFS= read -r -d '' _sbx_arg; do
      _sbx_claim_cmd+=("$_sbx_arg")
    done < <(jq -j '.[] | tostring + "\u0000"' "${RUN_DIR}/sbx-claim-command.json")
  elif command -v python3 >/dev/null 2>&1; then
    while IFS= read -r -d '' _sbx_arg; do
      _sbx_claim_cmd+=("$_sbx_arg")
    done < <(python3 -c 'import json,sys; [sys.stdout.buffer.write(str(x).encode("utf-8")+b"\0") for x in json.load(open(sys.argv[1]))]' "${RUN_DIR}/sbx-claim-command.json")
  else
    die "jq and python3 missing for standby command"
  fi
}

_sbx_maybe_rewrite_boot_cmd() {
  if [ "$_sbx_bundle_installed" = "1" ] && [ -f "$ROOT/run/sbx/boot.sh" ]; then
    case "${1:-}:${2:-}:${3:-}" in
      bash:-c:*/run/sbx/go-*"/run/sbx/boot.sh"*|sh:-c:*/run/sbx/go-*"/run/sbx/boot.sh"*)
        return 0
        ;;
    esac
  fi
  return 1
}

_sbx_stop_timeout() {
  if [ -n "${timeout_pid:-}" ]; then
    kill "$timeout_pid" 2>/dev/null || true
    wait "$timeout_pid" 2>/dev/null || true
    timeout_pid=""
  fi
}

_sbx_start_timeout() {
  local secs="${1:-0}"
  _sbx_stop_timeout
  if [ "${secs:-0}" -gt 0 ] 2>/dev/null; then
    ( sleep "$secs"; kill -TERM $$ 2>/dev/null || true ) &
    timeout_pid=$!
  fi
}

_sbx_stop_guest_pids() {
  local main_child="${1:-}"
  if [ -x "$ROOT/run/sbx/stop.sh" ] && [ -n "$main_child" ]; then
    env -u SBX_AGENT_TOKEN_HASH timeout 5 chroot "$ROOT" /run/sbx/stop.sh >/dev/null 2>&1 || true
  fi
  if [ -d /proc ] && command -v python3 >/dev/null 2>&1; then
    python3 - "$ROOT" "$$" "${_sbx_agent_pid:-0}" "${main_child:-0}" "$LAZY_PIDS_FILE" "$NYDUS_PROXY_PID_FILE" <<'SBX_KILL_GUEST' 2>/dev/null || true
import os, signal, sys, time

root_real = os.path.realpath(sys.argv[1])
self_pid = int(sys.argv[2])
agent_pid = int(sys.argv[3] or "0")
child_pid = int(sys.argv[4] or "0")
lazyfs_pids_file = sys.argv[5] if len(sys.argv) > 5 else ""
nydus_proxy_pid_file = sys.argv[6] if len(sys.argv) > 6 else ""
helper_pid = os.getpid()
exclude = {1, self_pid, agent_pid, helper_pid}
if lazyfs_pids_file and os.path.isfile(lazyfs_pids_file):
    try:
        with open(lazyfs_pids_file, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                p_s = line.split("|", 1)[0].strip()
                if p_s.isdigit():
                    exclude.add(int(p_s))
    except OSError:
        pass
if nydus_proxy_pid_file and os.path.isfile(nydus_proxy_pid_file):
    try:
        with open(nydus_proxy_pid_file, "r", encoding="utf-8", errors="ignore") as f:
            p_s = f.read().strip()
            if p_s.isdigit():
                exclude.add(int(p_s))
    except OSError:
        pass

def in_root_tree(p: str) -> bool:
    return p == root_real or p.startswith(root_real + os.sep)

def find_targets() -> set[int]:
    targets: set[int] = set()
    ppid_children: dict[int, list[int]] = {}
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        pid = int(name)
        if pid in exclude:
            continue
        try:
            with open(f"/proc/{pid}/stat", "r", encoding="utf-8", errors="ignore") as f:
                raw = f.read()
            rparen = raw.rfind(")")
            if rparen > 0:
                rest = raw[rparen + 2 :].split()
                if len(rest) >= 2:
                    ppid = int(rest[1])
                    ppid_children.setdefault(ppid, []).append(pid)
        except OSError:
            pass
        matched = False
        for attr in ("root", "cwd", "exe"):
            try:
                link_path = f"/proc/{pid}/{attr}"
                target = os.readlink(link_path)
                if attr == "exe" and target.endswith(" (deleted)"):
                    target = target[:-10]
                if not target.startswith("/") or "/../" in target or target.endswith("/.."):
                    target = os.path.realpath(link_path)
                if in_root_tree(target):
                    matched = True
                    break
            except OSError:
                pass
        if matched:
            targets.add(pid)
    visited: set[int] = set()
    stack: list[int] = list(targets)
    if child_pid > 0 and child_pid not in exclude and os.path.exists(f"/proc/{child_pid}"):
        stack.append(child_pid)
    while stack:
        p = stack.pop()
        if p in visited or p in exclude:
            continue
        visited.add(p)
        targets.add(p)
        stack.extend(ppid_children.get(p, []))
    return targets

def alive(pids: set[int]) -> set[int]:
    out = set()
    for p in pids:
        try:
            os.kill(p, 0)
            with open(f"/proc/{p}/stat", "r", encoding="utf-8", errors="ignore") as f:
                raw = f.read()
            rparen = raw.rfind(")")
            if rparen > 0 and raw[rparen + 2 : rparen + 3] == "Z":
                continue
            out.add(p)
        except OSError:
            pass
    return out

pids = find_targets()
if not pids:
    sys.exit(0)
for p in pids:
    try:
        os.kill(p, signal.SIGTERM)
    except OSError:
        pass

still: set[int] = set(pids)
deadline = time.monotonic() + 2.0
tries = 0
while time.monotonic() < deadline:
    still = alive(pids | find_targets())
    if not still:
        break
    time.sleep(0.01 if tries < 10 else 0.05)
    tries += 1

if still:
    k_deadline = time.monotonic() + 1.0
    while time.monotonic() < k_deadline:
        still = alive(find_targets() | pids)
        if not still:
            break
        for p in still:
            try:
                os.kill(p, signal.SIGKILL)
            except OSError:
                pass
        time.sleep(0.02)
SBX_KILL_GUEST
  elif [ -n "$main_child" ]; then
    kill -TERM "$main_child" 2>/dev/null || true
    local tries=0
    while kill -0 "$main_child" 2>/dev/null && [ "$tries" -lt 40 ]; do
      sleep 0.05
      tries=$((tries + 1))
    done
    kill -KILL "$main_child" 2>/dev/null || true
  fi
  if [ -n "$main_child" ]; then
    wait "$main_child" 2>/dev/null || true
  fi
}

_sbx_rollback_fail() {
  local reason="$1"
  _sbx_lock_release
  echo "sbx: rollback failed: $reason" >&2
  printf 'rollback: %s\n' "$reason" > "${RUN_DIR}/sbx-rollback-failed" 2>/dev/null || true
  _sbx_stream_fail "rollback: $reason"
  rm -f "${RUN_DIR}/sbx-rollback-req" 2>/dev/null || true
  return 1
}

_sbx_do_rollback() {
  local t_rb_start
  t_rb_start=$(_sbx_now_ms)
  if [ "$_sbx_term_requested" = "1" ]; then
    _sbx_rollback_fail "pod terminating"
    return 1
  fi
  if [ ! -w "$NITRO_DIR" ] || [ ! -w "$SNAPSHOT_DIR" ]; then
    _sbx_rollback_fail "read-only nitro or snapshot mount"
    return 1
  fi
  rm -f "$READY" "${RUN_DIR}/sbx-rollback-failed" "${RUN_DIR}/sbx-standby-premounted" 2>/dev/null || true

  local stage_dir="${RUN_DIR}/sbx-rollback-stage"
  [ -d "$stage_dir" ] || { _sbx_rollback_fail "missing stage directory"; return 1; }

  _sbx_lock_acquire 30 || { _sbx_rollback_fail "disk lock timeout"; return 1; }

  # 1. Stop any async overlay worker and all processes inside $ROOT (SIGTERM -> 2s -> SIGKILL).
  _sbx_stop_async_overlays
  _sbx_stop_guest_pids "${child:-}"

  # 2. Unmount $ROOT and nested bind mounts strictly (NO lazy umount; abort on EBUSY).
  local um_try=0 um_ok=0
  while [ "$um_try" -lt 10 ]; do
    if _sbx_umount_root_strict; then
      um_ok=1
      break
    fi
    sleep 0.05
    um_try=$((um_try + 1))
  done
  if [ "$um_ok" != "1" ]; then
    _sbx_rollback_fail "umount root busy"
    return 1
  fi

  # 3. Parse rollback metadata and restore upper/base/docker via Tier-1 CoW or Tier-2 direct restore.
  local snap_key_id="" target_base_id="" target_docker_digest="" has_base="0" has_delta="0" has_docker="0"
  local cow_base_id="" cow_kind="" has_cow_meta="0" stage_base_id="" has_rb_base_id="0"
  if [ -f "${stage_dir}/rollback-meta.json" ] && command -v python3 >/dev/null 2>&1; then
    eval "$(python3 - "${stage_dir}/rollback-meta.json" "$DISK/.snapshots" "${stage_dir}/direct-restore.json" "${stage_dir}/restore-meta.json" <<'SBX_RB_META' 2>/dev/null || true
import json, os, re, shlex, sys, urllib.parse
rb_path, snaps_dir, direct_p, meta_p = sys.argv[1:5]
d = json.load(open(rb_path, encoding="utf-8"))
snap_key = str(d.get("snapKeyId") or "")
fallback = str(d.get("targetBaseId") or "")
print(f"snap_key_id={shlex.quote(snap_key)}")
print(f"target_base_id={shlex.quote(fallback)}")
print(f"target_docker_digest={shlex.quote(str(d.get('dockerDigest') or ''))}")
print(f"has_base={1 if d.get('hasBase') else 0}")
print(f"has_delta={1 if d.get('hasDelta') else 0}")
print(f"has_docker={1 if d.get('hasDocker') else 0}")
valid_key = bool(snap_key) and not snap_key.startswith(".") and "/" not in snap_key and snap_key not in (".", "..")
if valid_key:
    meta_path = os.path.join(snaps_dir, snap_key, "meta.json")
    if os.path.isfile(meta_path):
        try:
            cd = json.load(open(meta_path, encoding="utf-8"))
            print(f"cow_base_id={shlex.quote(str(cd.get('diskBaseId') or ''))}")
            print(f"cow_kind={shlex.quote(str(cd.get('kind') or ''))}")
            print("has_cow_meta=1")
        except Exception:
            pass

def load_obj(p):
    if p and os.path.isfile(p):
        try:
            with open(p, encoding="utf-8") as f:
                obj = json.load(f)
            return obj if isinstance(obj, dict) else {}
        except Exception:
            return {}
    return {}

def id_from_url(u):
    if not u:
        return ""
    parsed = urllib.parse.urlsplit(u)
    qs = urllib.parse.parse_qs(parsed.query)
    key = (qs.get("key") or [""])[0]
    if key:
        m = re.search(r"(?:^|/)([^/]+?)(?:\.tar(?:\.[A-Za-z0-9]+)?|\.nydus)$", key)
        return m.group(1) if m else key
    m = re.search(r"/([^/]+?)(?:\.tar(?:\.[A-Za-z0-9]+)?|\.nydus)$", parsed.path)
    return m.group(1) if m else ""

dj = load_obj(direct_p)
mj = load_obj(meta_p)
bid = str(mj.get("base_id") or dj.get("baseId") or "").strip()
if not bid:
    base = dj.get("base")
    if not isinstance(base, dict):
        for l in (dj.get("layers") or []):
            if isinstance(l, dict) and l.get("name") == "base":
                base = l
                break
    if isinstance(base, dict):
        bid = str(base.get("id") or "").strip()
        if not bid:
            bid = id_from_url(str(base.get("cacheUrl") or "")) or id_from_url(str(base.get("s3Url") or ""))
if not bid and fallback:
    has_delta = isinstance(dj.get("delta"), dict) or any(
        isinstance(l, dict) and l.get("name") == "delta" for l in (dj.get("layers") or [])
    )
    if not has_delta:
        bid = fallback
print(f"stage_base_id={shlex.quote(bid)}")
print("has_rb_base_id=1")
SBX_RB_META
)"
  fi
  case "$snap_key_id" in
    ""|"."|".."|.*|*/*) snap_key_id="" ;;
  esac

  _sbx_refresh_disk_vars
  local btrfs_bin=""
  [ "$DISK_FS" = "btrfs" ] && btrfs_bin=$(_sbx_find_bin btrfs || true)

  local disk_base_id=""
  disk_base_id=$(cat "$DISK/.base-id" 2>/dev/null || true)

  local tier1_ok=0 rollback_tier="tier2_full"
  local cow_dir="$DISK/.snapshots/${snap_key_id}"
  if [ "$has_cow_meta" = "1" ] && [ -n "$snap_key_id" ] && [ -d "$cow_dir" ]; then
    local tier1_mode=""
    if [ -n "$disk_base_id" ] \
      && [ "$cow_kind" != "base" ] \
      && [ "$target_base_id" = "$disk_base_id" ] \
      && [ "$cow_base_id" = "$disk_base_id" ] \
      && { [ -d "$DISK/base/upper" ] || _sbx_lazy_base_alive; }; then
      tier1_mode="delta"
    elif [ "$cow_kind" = "base" ] \
      && [ -z "$cow_base_id" ] \
      && [ "$target_base_id" = "$snap_key_id" ]; then
      tier1_mode="promote_base"
    fi

    if [ -n "$tier1_mode" ] && { [ "$has_docker" != "1" ] || [ -d "$cow_dir/docker" ]; }; then
      if [ "$DISK_FS" = "btrfs" ] && [ -n "$btrfs_bin" ] && [ -d "$cow_dir/active" ]; then
        local t1_upper_ok=0 t1_docker_ok=0
        if [ "$tier1_mode" = "delta" ]; then
          _sbx_umount_lazy_mounts 1
          _sbx_btrfs_del_subvol "$btrfs_bin" "$DISK/active" || rm -rf "$DISK/active"
          if "$btrfs_bin" subvolume snapshot "$cow_dir/active" "$DISK/active" >/dev/null 2>&1; then
            rm -rf "$DISK/active/work" && mkdir -p "$DISK/active/upper" "$DISK/active/work"
            t1_upper_ok=1
          fi
        else
          _sbx_umount_lazy_mounts 0
          _sbx_btrfs_del_subvol "$btrfs_bin" "$DISK/base" || rm -rf "$DISK/base"
          if "$btrfs_bin" subvolume snapshot "$cow_dir/active" "$DISK/base" >/dev/null 2>&1; then
            rm -rf "$DISK/base/work" && mkdir -p "$DISK/base/upper"
            _sbx_btrfs_del_subvol "$btrfs_bin" "$DISK/active" || rm -rf "$DISK/active"
            if "$btrfs_bin" subvolume create "$DISK/active" >/dev/null 2>&1; then
              mkdir -p "$DISK/active/upper" "$DISK/active/work"
              printf '%s\n' "$target_base_id" > "$DISK/.base-id" 2>/dev/null || true
              t1_upper_ok=1
            fi
          fi
        fi
        if [ "$t1_upper_ok" = "1" ]; then
          if [ -d "$cow_dir/docker" ]; then
            _sbx_btrfs_del_subvol "$btrfs_bin" "$DISK/docker" || rm -rf "$DISK/docker"
            if "$btrfs_bin" subvolume snapshot "$cow_dir/docker" "$DISK/docker" >/dev/null 2>&1; then
              t1_docker_ok=1
            fi
          else
            _sbx_empty_dir "$DOCKER_DIR"
            t1_docker_ok=1
          fi
        fi
        if [ "$t1_upper_ok" = "1" ] && [ "$t1_docker_ok" = "1" ]; then
          tier1_ok=1
          rollback_tier="tier1_btrfs"
        fi
      elif [ "$DISK_FS" = "xfs" ] && [ -d "$cow_dir/upper" ]; then
        local t1_upper_ok=0 t1_docker_ok=0
        if [ "$tier1_mode" = "delta" ]; then
          _sbx_umount_lazy_mounts 1
          rm -rf "$UPPER_DIR" "$WORK_DIR"
          if cp -a --reflink=always "$cow_dir/upper" "$UPPER_DIR" >/dev/null 2>&1; then
            mkdir -p "$WORK_DIR"
            t1_upper_ok=1
          fi
        else
          _sbx_umount_lazy_mounts 0
          rm -rf "$DISK/base" && mkdir -p "$DISK/base"
          if cp -a --reflink=always "$cow_dir/upper" "$DISK/base/upper" >/dev/null 2>&1; then
            rm -rf "$UPPER_DIR" "$WORK_DIR" && mkdir -p "$UPPER_DIR" "$WORK_DIR"
            printf '%s\n' "$target_base_id" > "$DISK/.base-id" 2>/dev/null || true
            t1_upper_ok=1
          fi
        fi
        if [ "$t1_upper_ok" = "1" ]; then
          if [ -d "$cow_dir/docker" ]; then
            rm -rf "$DOCKER_DIR"
            if cp -a --reflink=always "$cow_dir/docker" "$DOCKER_DIR" >/dev/null 2>&1; then
              t1_docker_ok=1
            fi
          else
            _sbx_empty_dir "$DOCKER_DIR"
            t1_docker_ok=1
          fi
        fi
        if [ "$t1_upper_ok" = "1" ] && [ "$t1_docker_ok" = "1" ]; then
          tier1_ok=1
          rollback_tier="tier1_xfs"
        fi
      fi
    fi
  fi

  if [ "$tier1_ok" != "1" ]; then
    local same_base=0 same_docker=0
    if [ -n "$target_base_id" ] && [ "$target_base_id" = "$disk_base_id" ] && { [ -d "$DISK/base/upper" ] || _sbx_lazy_base_alive; }; then
      same_base=1
    fi
    if [ "$has_docker" = "1" ] && [ -n "$target_docker_digest" ] && [ -d "$DOCKER_DIR" ]; then
      local cur_docker_digest=""
      cur_docker_digest=$(python3 "$(_sbx_runtime_file layer.py)" docker-digest "$DOCKER_DIR" 2>/dev/null || true)
      if [ -n "$cur_docker_digest" ] && [ "$cur_docker_digest" = "$target_docker_digest" ]; then
        same_docker=1
      fi
    fi

    if [ "$DISK_FS" = "btrfs" ] && [ -n "$btrfs_bin" ]; then
      _sbx_btrfs_del_subvol "$btrfs_bin" "$DISK/active" || rm -rf "$DISK/active"
      "$btrfs_bin" subvolume create "$DISK/active" >/dev/null 2>&1 || mkdir -p "$DISK/active"
      mkdir -p "$DISK/active/upper" "$DISK/active/work"
    else
      rm -rf "$UPPER_DIR" "$WORK_DIR"
      mkdir -p "$UPPER_DIR" "$WORK_DIR"
    fi

    if [ "$same_base" != "1" ]; then
      _sbx_umount_lazy_mounts 0
      if [ "$DISK_FS" = "btrfs" ] && [ -n "$btrfs_bin" ]; then
        _sbx_btrfs_del_subvol "$btrfs_bin" "$DISK/base" || true
      fi
      rm -rf "$DISK/base" "$DISK/.base-id" 2>/dev/null || true
      _sbx_prune_local_snapshots 0
    else
      _sbx_umount_lazy_mounts 1
    fi
    if [ "$same_docker" != "1" ]; then
      if [ "$DISK_FS" = "btrfs" ] && [ -n "$btrfs_bin" ] && [ ! -d "$DISK/docker" ]; then
        "$btrfs_bin" subvolume create "$DISK/docker" >/dev/null 2>&1 || mkdir -p "$DISK/docker"
      fi
      _sbx_empty_dir "$DOCKER_DIR"
    fi

    local stage_direct="${stage_dir}/direct-restore.json"
    local stage_restore="${stage_dir}/restore.json"
    local stage_tok="${stage_dir}/token"
    [ -s "$stage_tok" ] || stage_tok="${SNAPSHOT_DIR}/token"
    local stage_url=""
    [ -s "${stage_dir}/snapshot-url" ] && stage_url=$(cat "${stage_dir}/snapshot-url" 2>/dev/null || true)
    [ -n "$stage_url" ] || stage_url=$(cat "${NITRO_DIR}/snapshot-url" 2>/dev/null || true)

    if [ -s "$stage_direct" ] || [ -s "$stage_restore" ]; then
      if ! SBX_SKIP_BASE_RESTORE="$same_base" SBX_SKIP_DOCKER_RESTORE="$same_docker" SBX_RESTORE_RETURN_ON_ERR=1 \
        _sbx_restore_layers "$DISK" "$stage_restore" "$stage_url" "$stage_tok" "$(_sbx_runtime_file layer.py)" "$stage_direct"; then
        _sbx_rollback_fail "restore layers failed"
        return 1
      fi
    fi

    if [ "$has_rb_base_id" = "1" ]; then
      if [ -n "$stage_base_id" ]; then
        printf '%s\n' "$stage_base_id" > "$DISK/.base-id" 2>/dev/null || true
      elif [ ! -d "$DISK/base/upper" ] && ! _sbx_lazy_base_alive; then
        rm -f "$DISK/.base-id" 2>/dev/null || true
      fi
    else
      _sbx_record_base_id "$stage_direct" "${stage_dir}/restore-meta.json" "$target_base_id"
    fi
    if [ "$same_base" = "1" ]; then
      rollback_tier="tier2_same_base"
    else
      rollback_tier="tier2_full"
    fi
  fi

  # 4. Promote staged metadata, tokens, env, command, and guest bundle atomically.
  if [ -f "${stage_dir}/direct-restore.json" ]; then
    cp -f "${stage_dir}/direct-restore.json" "${SNAPSHOT_DIR}/.direct-restore.json.tmp.$$" 2>/dev/null \
      && chmod 400 "${SNAPSHOT_DIR}/.direct-restore.json.tmp.$$" 2>/dev/null \
      && mv -f "${SNAPSHOT_DIR}/.direct-restore.json.tmp.$$" "${SNAPSHOT_DIR}/direct-restore.json" \
      || { rm -f "${SNAPSHOT_DIR}/.direct-restore.json.tmp.$$" 2>/dev/null; _sbx_rollback_fail "failed updating direct-restore.json"; return 1; }
  fi
  if [ -s "${stage_dir}/token" ]; then
    cp -f "${stage_dir}/token" "${SNAPSHOT_DIR}/.token.tmp.$$" 2>/dev/null \
      && chmod 400 "${SNAPSHOT_DIR}/.token.tmp.$$" 2>/dev/null \
      && mv -f "${SNAPSHOT_DIR}/.token.tmp.$$" "${SNAPSHOT_DIR}/token" \
      || { rm -f "${SNAPSHOT_DIR}/.token.tmp.$$" 2>/dev/null; _sbx_rollback_fail "failed updating snapshot token"; return 1; }
  fi
  local nf
  for nf in restore.json restore-meta.json exit-id snapshot-url restore-compression snapshot-format hosts egress-ca.crt egress-ca.hash timeout-seconds; do
    if [ -f "${stage_dir}/${nf}" ]; then
      cp -f "${stage_dir}/${nf}" "${NITRO_DIR}/.${nf}.tmp.$$" 2>/dev/null \
        && mv -f "${NITRO_DIR}/.${nf}.tmp.$$" "${NITRO_DIR}/${nf}" \
        || { rm -f "${NITRO_DIR}/.${nf}.tmp.$$" 2>/dev/null; _sbx_rollback_fail "failed updating $nf"; return 1; }
    fi
  done
  _sbx_hup_lazy_mounts
  if [ "$tier1_ok" = "1" ] && [ "${tier1_mode:-}" = "delta" ] && [ -s "${SNAPSHOT_DIR}/direct-restore.json" ]; then
    SBX_SKIP_BASE_RESTORE=1 SBX_SKIP_DELTA_RESTORE=1 SBX_SKIP_DOCKER_RESTORE=1 SBX_RESTORE_RETURN_ON_ERR=1 \
      _sbx_direct_restore "$DISK" "$(cat "${NITRO_DIR}/snapshot-url" 2>/dev/null || true)" "${SNAPSHOT_DIR}/direct-restore.json" "$(_sbx_runtime_file layer.py)" || true
  fi
  if [ -f "${stage_dir}/sbx-claim-env.sh" ]; then
    chmod 600 "${stage_dir}/sbx-claim-env.sh" 2>/dev/null || true
    mv -f "${stage_dir}/sbx-claim-env.sh" "${RUN_DIR}/sbx-claim-env.sh"
  fi
  if [ -f "${stage_dir}/sbx-claim-env.json" ]; then
    chmod 600 "${stage_dir}/sbx-claim-env.json" 2>/dev/null || true
    mv -f "${stage_dir}/sbx-claim-env.json" "${RUN_DIR}/sbx-claim-env.json"
  elif [ -f "${stage_dir}/sbx-claim-env.sh" ]; then
    rm -f "${RUN_DIR}/sbx-claim-env.json" 2>/dev/null || true
  fi
  if [ -f "${stage_dir}/sbx-claim-command.json" ]; then
    chmod 600 "${stage_dir}/sbx-claim-command.json" 2>/dev/null || true
    mv -f "${stage_dir}/sbx-claim-command.json" "${RUN_DIR}/sbx-claim-command.json"
  fi
  if [ -e "${stage_dir}/sbx-bundle-ready" ]; then
    rm -rf "${RUN_DIR}/sbx-bundle" "${RUN_DIR}/sbx-bundle-root" 2>/dev/null || true
    [ -d "${stage_dir}/sbx-bundle" ] && mv "${stage_dir}/sbx-bundle" "${RUN_DIR}/sbx-bundle"
    [ -d "${stage_dir}/sbx-bundle-root" ] && mv "${stage_dir}/sbx-bundle-root" "${RUN_DIR}/sbx-bundle-root"
    mv -f "${stage_dir}/sbx-bundle-ready" "${RUN_DIR}/sbx-bundle-ready"
  fi

  # 5. Remount $ROOT, install guest bundle, sync CA/hosts, launch async overlays, mark $READY.
  local rb_lowerdir="/"
  rb_lowerdir=$(_sbx_build_lowerdir)
  if ! _sbx_mount_root "$rb_lowerdir"; then
    _sbx_rollback_fail "mount root failed"
    return 1
  fi
  _sbx_bundle_installed=0
  if ! _sbx_install_bundle; then
    _sbx_rollback_fail "install bundle failed"
    return 1
  fi
  _sbx_sync_ca_and_hosts
  if [ -s "${SNAPSHOT_DIR}/direct-restore.json" ]; then
    _sbx_start_async_overlays "$ROOT" "${SNAPSHOT_DIR}/direct-restore.json" "$(_sbx_runtime_file layer.py)" "$OVERLAY_STATUS_DIR"
  else
    rm -f "${OVERLAY_STATUS_DIR}/overlay-async" "${OVERLAY_STATUS_DIR}/overlay-ready" "${OVERLAY_STATUS_DIR}/overlay-failed" 2>/dev/null || true
  fi

  rm -rf "$stage_dir" "${RUN_DIR}/sbx-rollback-req" 2>/dev/null || true
  _sbx_lock_release
  : > "$READY"
  local rb_ms=$(( $(_sbx_now_ms) - t_rb_start ))
  _sbx_timing "phase=rollback snap=${snap_key_id:-unknown} tier=$rollback_tier fs=$DISK_FS total_ms=$rb_ms"
  return 0
}

_sbx_spawn_guest() {
  local fifo_arg=""
  [ -p "${RUN_DIR}/sbx-boot-stream.fifo" ] && fifo_arg="${RUN_DIR}/sbx-boot-stream.fifo"
  if command -v python3 >/dev/null 2>&1; then
    python3 -c '
import errno, fcntl, json, os, re, shlex, sys, time
fifo, root, env_json, env_sh = sys.argv[1:5]
cmd = sys.argv[5:]

for k in list(os.environ.keys()):
    if k.startswith("SBX_AGENT_") or k in (
        "SBX_DISK_DIR", "SBX_ROOT_DIR", "SBX_RUN_DIR", "SBX_NITRO_DIR",
        "SBX_RUNTIME_DIR", "SBX_SNAPSHOT_DIR", "SBX_DISK_BACKING_DIR",
        "SBX_PROC_FILESYSTEMS", "SBX_STANDBY_BIN_DIR", "SBX_STREAM_FD",
        "SBX_TEST_DISK_FREE_PCT", "SBX_LAZY_NYDUS_ROOT", "SBX_LAZY_BASE_DIR", "SBX_LAZY_OVERLAY_PREFIX",
        "SBX_NYDUSD_BIN", "SBX_NYDUS_IMAGE_BIN", "SBX_NYDUS_MODE", "SBX_DISABLE_FUSE", "SBX_SNAPSHOT_FORMAT", "SBX_NYDUS_MIN_BYTES",
        "SBX_NFS_BIN", "SBX_DISABLE_NFS", "SBX_LAZY_BACKEND",
    ):
        os.environ.pop(k, None)

loaded = False
if os.path.isfile(env_json):
    try:
        with open(env_json, "r", encoding="utf-8") as f:
            d = json.load(f)
        if isinstance(d, dict):
            for k, v in d.items():
                if isinstance(k, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k) and not k.startswith("SBX_AGENT_"):
                    os.environ[k] = str(v)
            loaded = True
    except Exception:
        pass
if not loaded and os.path.isfile(env_sh):
    try:
        with open(env_sh, "r", encoding="utf-8") as f:
            for line in f:
                s = line.strip()
                if s.startswith("export ") and "=" in s:
                    rest = s[len("export "):]
                    k, v_raw = rest.split("=", 1)
                    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k) and not k.startswith("SBX_AGENT_"):
                        vals = shlex.split(v_raw)
                        os.environ[k] = vals[0] if vals else ""
    except Exception:
        pass

try:
    os.close(8)
except OSError:
    pass

if fifo:
    fd = None
    deadline = time.monotonic() + 2.0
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
os.execvp("chroot", ["chroot", root, *cmd])
' "$fifo_arg" "$ROOT" "${RUN_DIR}/sbx-claim-env.json" "${RUN_DIR}/sbx-claim-env.sh" "$@" </dev/null &
    child=$!
  else
    (
      { exec 8>&-; } 2>/dev/null || true
      if [ -f "${RUN_DIR}/sbx-claim-env.sh" ]; then
        set -a
        . "${RUN_DIR}/sbx-claim-env.sh"
        set +a
      fi
      unset SBX_AGENT_TOKEN_HASH SBX_STREAM_FD
      exec chroot "$ROOT" "$@"
    ) &
    child=$!
  fi
}

if [ "${SBX_LAUNCH_LIB_ONLY:-0}" = "1" ]; then
  return 0 2>/dev/null || exit 0
fi

stop_first=0
if [ "${1:-}" = "--stop-first" ]; then
  stop_first=1
  shift
fi

if [ "${1:-}" = "--snapshot" ]; then
  snap_id="${2:-}"
  [ -n "$snap_id" ] || { echo "sbx: missing snapshot id" >&2; exit 1; }
  [ -e "$READY" ] || { echo "sbx: this sandbox's filesystem was never mounted" >&2; exit 1; }
  _sbx_lock_acquire 60 || { echo "sbx: timed out waiting for disk lock" >&2; exit 1; }
  if [ "$stop_first" = "1" ]; then
    _sbx_wait_async_overlays || { _sbx_lock_release; exit 1; }
    if [ -x "$ROOT/run/sbx/stop.sh" ]; then
      env -u SBX_AGENT_TOKEN_HASH timeout 180 chroot "$ROOT" /run/sbx/stop.sh >/dev/null 2>&1 || true
    fi
  fi
  if ! _sbx_upload_snapshot "$snap_id" 0 "$stop_first"; then
    _sbx_lock_release
    exit 1
  fi
  if [ "$stop_first" = "1" ]; then
    : > "${RUN_DIR}/sbx-skip-exit"
    rm -rf "$ROOT/run/sbx/"* 2>/dev/null || true
  fi
  _sbx_lock_release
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

if [ "${1:-}" = "--unmount-lazy" ]; then
  _sbx_umount_lazy_mounts "${2:-0}"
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
  printf '%s\n' "$$" > "${RUN_DIR}/sbx-launcher.pid" 2>/dev/null || true
  chmod 700 "$SNAPSHOT_DIR"
  _sbx_copy_runtime_bin "launch.sh" 755 1 || die "missing launch.sh in runtime directory"
  _sbx_copy_runtime_bin "layer.py" 644 1 || die "missing layer.py in runtime directory"
  _sbx_copy_runtime_bin "agent.py" 644 0 || true
  _sbx_copy_runtime_bin "nydus.py" 644 0 || true

  rm -f "${RUN_DIR}/sbx-claim-fifo"
  mkfifo -m 600 "${RUN_DIR}/sbx-claim-fifo" || die "cannot create standby claim fifo"

  _sbx_start_agent
  unset SBX_AGENT_TOKEN_HASH

  standby_mkfs_ms=0
  t_standby_mkfs=$(_sbx_now_ms)
  _sbx_init_disk "$standby_gib" || die "standby disk is not writable"
  standby_mkfs_ms=$(( $(_sbx_now_ms) - t_standby_mkfs ))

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
  if _sbx_lazy_backend >/dev/null 2>&1; then
    _sbx_ensure_nydus_proxy "$(_sbx_runtime_file nydus.py)" </dev/null >/dev/null 2>&1 || true
  fi
  if [ "$wait_mode" = "--cold-agent" ]; then
    _sbx_timing "phase=cold_agent_ready disk_fs=$DISK_FS mkfs_ms=$standby_mkfs_ms premount_ms=$standby_premount_ms"
  else
    _sbx_timing "phase=standby_ready disk_fs=$DISK_FS mkfs_ms=$standby_mkfs_ms premount_ms=$standby_premount_ms"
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
  trap 'kill -TERM "$standby_wait_pid" 2>/dev/null || true; [ -n "${_sbx_agent_pid:-}" ] && kill -TERM "$_sbx_agent_pid" 2>/dev/null || true; _sbx_umount_lazy_mounts 0 >/dev/null 2>&1 || true; wait "$standby_wait_pid" 2>/dev/null || true; exit 0' TERM INT
  : > "${RUN_DIR}/sbx-standby-disk-ready"
  if ! wait "$standby_wait_pid"; then
    [ -n "${_sbx_agent_pid:-}" ] && kill -TERM "$_sbx_agent_pid" 2>/dev/null || true
    _sbx_umount_lazy_mounts 0 >/dev/null 2>&1 || true
    exit 0
  fi
  trap - TERM INT

  _sbx_read_claim_command
  [ "${#_sbx_claim_cmd[@]}" -gt 0 ] || die "missing standby claim command"
  set -- "${_sbx_claim_cmd[@]}"
  standby_timeout_s=$(cat "${NITRO_DIR}/timeout-seconds" 2>/dev/null || echo "0")
fi

t_boot_start=$(_sbx_now_ms)
mkfs_ms=0
health_wait_ms=0
health_tries=0
restore_ms=0
overlay_ms=0

mkdir -p "$DISK" "$ROOT" "$RUN_DIR" || die "the disk is not writable"
printf '%s\n' "$$" > "${RUN_DIR}/sbx-launcher.pid" 2>/dev/null || true

disk_mode=$(cat "${NITRO_DIR}/disk-mode" 2>/dev/null || echo "ebs")
if [ ! -e "${RUN_DIR}/sbx-standby-disk-ready" ] && [ "$disk_mode" = "ephemeral" ] && [ -d "${SBX_DISK_BACKING_DIR:-/sbx-disk-backing}" ]; then
  disk_gib=$(cat "${NITRO_DIR}/disk-gib" 2>/dev/null || echo "30")
  t_mkfs=$(_sbx_now_ms)
  _sbx_init_disk "$disk_gib" || die "the disk is not writable"
  mkfs_ms=$(( $(_sbx_now_ms) - t_mkfs ))
elif [ ! -e "${RUN_DIR}/sbx-standby-disk-ready" ]; then
  if [ ! -s "${RUN_DIR}/sbx-disk-fs" ]; then
    printf '%s\n' "ext4" > "${RUN_DIR}/sbx-disk-fs" 2>/dev/null || true
  fi
  _sbx_refresh_disk_vars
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
  _sbx_record_base_id "${SNAPSHOT_DIR}/direct-restore.json" "${NITRO_DIR}/restore-meta.json"
  lowerdir=$(_sbx_build_lowerdir)
elif [ -s "${NITRO_DIR}/restore-compression" ]; then
  restore_comp=$(cat "${NITRO_DIR}/restore-compression")
  snap_url=$(cat "${NITRO_DIR}/snapshot-url" 2>/dev/null || true)
  snap_token=$(cat "${SNAPSHOT_DIR}/token" 2>/dev/null || true)
  [ -n "$snap_url" ] && [ -n "$snap_token" ] || die "snapshot sidecar config missing for restore"
  t_health=$(_sbx_now_ms)
  _sbx_wait_snapshot_health "$snap_url" "$snap_token" 3600 || die "snapshot sidecar did not become ready"
  health_wait_ms=$(( $(_sbx_now_ms) - t_health ))
  t_restore=$(_sbx_now_ms)
  _sbx_refresh_disk_vars
  _sbx_http_get "${snap_url}/restore" "$snap_token" \
    | _sbx_decompress "$restore_comp" \
    | _sbx_tar_extract "$UPPER_PARENT"
  rc=("${PIPESTATUS[@]}")
  restore_ms=$(( $(_sbx_now_ms) - t_restore ))
  [ "${rc[0]:-1}" -eq 0 ] && [ "${rc[1]:-1}" -eq 0 ] && [ "${rc[2]:-1}" -eq 0 ] \
    || die "could not restore snapshot from S3 (get=${rc[0]:-1} decompress=${rc[1]:-1} tar=${rc[2]:-1})"
elif [ "$needs_sync_restore" -eq 1 ]; then
  snap_url=$(cat "${NITRO_DIR}/snapshot-url" 2>/dev/null || true)
  _sbx_restore_layers "$DISK" "${NITRO_DIR}/restore.json" "$snap_url" "${SNAPSHOT_DIR}/token" "$_sbx_layer_py" "${SNAPSHOT_DIR}/direct-restore.json"
  _sbx_record_base_id "${SNAPSHOT_DIR}/direct-restore.json" "${NITRO_DIR}/restore-meta.json"
  lowerdir=$(_sbx_build_lowerdir)
fi

t_overlay=$(_sbx_now_ms)
if [ ! -e "${RUN_DIR}/sbx-standby-premounted" ]; then
  _sbx_mount_root "$lowerdir" || die "could not layer the filesystem over the disk"
fi
_sbx_install_bundle || die "could not install guest bundle"
_sbx_maybe_rewrite_boot_cmd "$@" && set -- bash /run/sbx/boot.sh

# Start in-pod agent on direct cold pods before syncing CA/hosts and marking READY (and scrub token hash).
if [ -z "${_sbx_agent_pid:-}" ] && [ -n "${SBX_AGENT_TOKEN_HASH:-}" ]; then
  _sbx_start_agent
fi
unset SBX_AGENT_TOKEN_HASH

# The egress proxy's certificate for this boot, never its key, plus /etc/hosts entries.
_sbx_sync_ca_and_hosts

# Launch any phase="async" overlays in the background alongside guest boot.
rm -f "${OVERLAY_STATUS_DIR}/overlay-async" "${OVERLAY_STATUS_DIR}/overlay-ready" "${OVERLAY_STATUS_DIR}/overlay-failed" 2>/dev/null || true
if [ -s "${SNAPSHOT_DIR}/direct-restore.json" ]; then
  _sbx_start_async_overlays "$ROOT" "${SNAPSHOT_DIR}/direct-restore.json" "$_sbx_layer_py" "$OVERLAY_STATUS_DIR"
fi

# Install signal handlers BEFORE marking $READY so SIGUSR1 / SIGTERM are never dropped.
trap '_sbx_term_requested=1; [ -n "$child" ] && kill -TERM "$child" 2>/dev/null || true' TERM INT
trap '_sbx_rollback_requested=1; [ -n "$child" ] && kill -TERM "$child" 2>/dev/null || true' USR1

overlay_ms=$(( $(_sbx_now_ms) - t_overlay ))
: > "$READY"
boot_ready_ms=$(( $(_sbx_now_ms) - t_boot_start ))
_sbx_timing "phase=boot disk_fs=$DISK_FS mkfs_ms=$mkfs_ms health_wait_ms=$health_wait_ms health_tries=$health_tries restore_ms=$restore_ms overlay_ms=$overlay_ms boot_ready_ms=$boot_ready_ms"

_sbx_start_timeout "${standby_timeout_s:-0}"

while true; do
  if [ "$_sbx_term_requested" = "1" ]; then
    break
  fi
  if [ "$_sbx_rollback_requested" != "1" ] && [ ! -e "${RUN_DIR}/sbx-rollback-req" ]; then
    _sbx_spawn_guest "$@"
    if [ "$_sbx_rollback_requested" = "1" ] || [ -e "${RUN_DIR}/sbx-rollback-req" ]; then
      [ -n "$child" ] && kill -TERM "$child" 2>/dev/null || true
    elif [ "$_sbx_term_requested" = "1" ]; then
      [ -n "$child" ] && kill -TERM "$child" 2>/dev/null || true
    fi
    while true; do
      wait "$child"
      code=$?
      if [ "$_sbx_rollback_requested" = "1" ] || [ -e "${RUN_DIR}/sbx-rollback-req" ]; then
        break
      fi
      if ! kill -0 "$child" 2>/dev/null; then
        break
      fi
    done
  fi

  if [ "$_sbx_term_requested" != "1" ] && { [ "$_sbx_rollback_requested" = "1" ] || [ -e "${RUN_DIR}/sbx-rollback-req" ]; }; then
    _sbx_rollback_requested=0
    if _sbx_do_rollback; then
      child=""
      standby_timeout_s=$(cat "${NITRO_DIR}/timeout-seconds" 2>/dev/null || echo "0")
      _sbx_start_timeout "${standby_timeout_s:-0}"
      if [ -s "${RUN_DIR}/sbx-claim-command.json" ]; then
        _sbx_read_claim_command
      else
        _sbx_claim_cmd=()
      fi
      if [ "${#_sbx_claim_cmd[@]}" -gt 0 ]; then
        set -- "${_sbx_claim_cmd[@]}"
      fi
      _sbx_maybe_rewrite_boot_cmd "$@" && set -- bash /run/sbx/boot.sh
      continue
    else
      : > "${RUN_DIR}/sbx-skip-exit"
      code=70
      _rb_wait=0
      while [ -p "${RUN_DIR}/sbx-boot-stream.fifo" ] && [ "$_rb_wait" -lt 40 ]; do
        sleep 0.05
        _rb_wait=$((_rb_wait + 1))
      done
      break
    fi
  fi
  break
done
child=""
_sbx_stop_timeout
[ "$disk_mode" != "ephemeral" ] && sync

if [ -e "$READY" ] && [ ! -e "${RUN_DIR}/sbx-skip-exit" ] && [ -s "${NITRO_DIR}/snapshot-url" ] && [ -s "${NITRO_DIR}/exit-id" ]; then
  if _sbx_lock_acquire 60; then
    if [ ! -e "${RUN_DIR}/sbx-skip-exit" ]; then
      snap_url=$(cat "${NITRO_DIR}/snapshot-url" 2>/dev/null || true)
      snap_token=$(cat "${SNAPSHOT_DIR}/token" 2>/dev/null || true)
      if [ -n "$snap_url" ] && _sbx_http_health "${snap_url}/health" "$snap_token"; then
        _sbx_wait_async_overlays || true
        if [ -x "$ROOT/run/sbx/stop.sh" ] && [ ! -e "$ROOT/run/sbx/stopped" ]; then
          env -u SBX_AGENT_TOKEN_HASH timeout 60 chroot "$ROOT" /run/sbx/stop.sh >/dev/null 2>&1 || true
          rm -rf "$ROOT/run/sbx/"* 2>/dev/null || true
          [ "$disk_mode" != "ephemeral" ] && sync
        fi
        exit_id=$(cat "${NITRO_DIR}/exit-id" 2>/dev/null || true)
        [ -n "$exit_id" ] && _sbx_upload_snapshot "$exit_id" 1 0 || true
      fi
    fi
    _sbx_lock_release
  fi
fi

rm -f "${RUN_DIR}/sbx-launcher.pid" 2>/dev/null || true
if [ -s "$LAZY_PIDS_FILE" ] || [ -s "$NYDUS_PROXY_PID_FILE" ] || [ -s "$NYDUSD_SHARED_PID_FILE" ]; then
  _sbx_umount_root
  _sbx_umount_lazy_mounts 0
fi
[ -n "${_sbx_agent_pid:-}" ] && kill -TERM "$_sbx_agent_pid" 2>/dev/null || true
exit "$code"
