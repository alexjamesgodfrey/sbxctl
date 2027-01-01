#!/usr/bin/env bash
# Nitro sandbox PID 1 entrypoint and CLI modes:
#   launch.sh COMMAND...             restore if asked, mount overlayfs, run COMMAND, upload exit snapshot
#   launch.sh --in COMMAND...        run COMMAND inside the mounted filesystem
#   launch.sh [--stop-first] --snapshot ID
#   launch.sh --claim [--stream]     claim a standby pod cleanly
#   launch.sh --restore DISK RESTORE_JSON SNAP_URL TOKEN_FILE [LAYER_BIN] [DIRECT_JSON]
#   launch.sh --unmount-lazy [SKIP_BASE] | --standby TTL [GIB] | --cold-agent [GIB] | --sync-ca ROOT [SRC] [HASH]
set -u

DISK="${SBX_DISK_DIR:-/sbx-disk}"
ROOT="${SBX_ROOT_DIR:-/sbx-root}"
RUN_DIR="${SBX_RUN_DIR:-/run}"
NITRO_DIR="${SBX_NITRO_DIR:-${RUN_DIR}/sbx-nitro}"
RUNTIME_DIR="${SBX_RUNTIME_DIR:-/run/sbx-runtime}"
SNAPSHOT_DIR="${SBX_SNAPSHOT_DIR:-${RUN_DIR}/sbx-snapshot}"
LAZY_ROOT="${SBX_LAZY_ROOT:-${RUN_DIR}/sbx-lazy}"
LAZY_BASE_DIR="${SBX_LAZY_BASE_DIR:-${LAZY_ROOT}/base}"
LAZY_OVERLAY_PREFIX="${SBX_LAZY_OVERLAY_PREFIX:-${LAZY_ROOT}/overlay}"
LAZY_PIDS_FILE="${RUN_DIR}/sbx-lazy.pids"
LAZY_DAEMON_PID_FILE="${RUN_DIR}/sbx-nfs.pid"
LAZY_DAEMON_PORT_FILE="${RUN_DIR}/sbx-nfs.port"
LAZY_LAYERS_FILE="${RUN_DIR}/sbx-lazy-layers.json"
LAZY_CTRL_SOCK="${RUN_DIR}/sbx-nfs.sock"
# In the pod's own /run, which is not the sandbox's (never bind-mounted into $ROOT).
READY="${RUN_DIR}/sbx-root-ready"
FAILED="${RUN_DIR}/sbx-root-failed"
# The sandbox's own mount namespace, whose root is $ROOT (pivot_root, not chroot: a chrooted
# process may not make a user namespace, and runc under one can't give `docker exec` the
# container's root). Kept by a bind mount of its file, which every way in enters.
NS_DIR="${RUN_DIR}/sbx-ns"
ROOT_NS="${NS_DIR}/mnt"
# Written when the image can't make that namespace (no unshare, nsenter or pivot_root): chroot then.
CHROOTED="${RUN_DIR}/sbx-root-chroot"

# What a command is run under to run it in the sandbox's filesystem: ${ENTER[@]} COMMAND...
_sbx_enter() {
  if [ -e "$CHROOTED" ]; then
    ENTER=(chroot "$ROOT")
  else
    ENTER=(nsenter --mount="$ROOT_NS" --)
  fi
}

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
_SBX_BG_INIT_DONE=0
_SBX_ROOT_NS_INFO=""
_sbx_bg_cmd=()
child=""
code=0
timeout_pid=""
_self="${BASH_SOURCE[0]:-$0}"
case "$_self" in
  */*) _SBX_SCRIPT_DIR=$(cd "${_self%/*}" 2>/dev/null && pwd || printf '%s' "${_self%/*}") ;;
  *) _SBX_SCRIPT_DIR="$PWD" ;;
esac

_sbx_refresh_disk_vars() {
  if [ -s "${RUN_DIR}/sbx-disk-fs" ]; then
    DISK_FS=$(cat "${RUN_DIR}/sbx-disk-fs" 2>/dev/null || echo "ext4")
  else
    DISK_FS="${DISK_FS:-ext4}"
  fi
  UPPER_PARENT="$DISK"; UPPER_DIR="$DISK/upper"; WORK_DIR="$DISK/work"; DOCKER_DIR="$DISK/docker"
}

_sbx_refresh_disk_vars

if [ "${1:-}" = "--in" ]; then
  shift
  tries=0
  until [ -e "$READY" ]; do
    [ -e "$FAILED" ] && { cat "$FAILED" >&2; exit 70; }
    tries=$((tries + 1))
    [ "$tries" -gt 60000 ] && { echo "sbx: this sandbox's filesystem was never mounted" >&2; exit 70; }
    sleep 0.01
  done
  _sbx_enter
  if [ -f "${RUN_DIR}/sbx-claim-env.sh" ]; then set -a; . "${RUN_DIR}/sbx-claim-env.sh"; set +a; fi
  unset SBX_AGENT_TOKEN_HASH
  exec "${ENTER[@]}" "$@"
fi

_sbx_runtime_file() {
  local name="$1" d
  for d in "$RUNTIME_DIR" "$NITRO_DIR" "${SBX_STANDBY_BIN_DIR:-/run/sbx-standby-bin}" "$_SBX_SCRIPT_DIR"; do
    if [ -n "$d" ] && [ -f "${d}/${name}" ]; then printf '%s\n' "${d}/${name}"; return 0; fi
  done
  printf '%s\n' "${NITRO_DIR}/${name}"
}

_sbx_layer_bin() {
  if [ -n "${SBX_NFS_BIN:-}" ] && [ -x "$SBX_NFS_BIN" ]; then
    printf '%s\n' "$SBX_NFS_BIN"; return 0
  fi
  local cand
  for cand in "${RUNTIME_DIR}/sbx-nfs" "${RUN_DIR}/sbx-nfs" "/usr/local/bin/sbx-nfs" "/usr/bin/sbx-nfs"; do
    [ -x "$cand" ] && { printf '%s\n' "$cand"; return 0; }
  done
  cand=$(command -v sbx-nfs 2>/dev/null || true)
  [ -n "$cand" ] && [ -x "$cand" ] && { printf '%s\n' "$cand"; return 0; }
  return 1
}

_sbx_agent_py() {
  local src
  src=$(_sbx_runtime_file agent.py)
  if [ -s "${RUN_DIR}/agent.pyc" ] && [ ! "$src" -nt "${RUN_DIR}/agent.pyc" ]; then
    printf '%s\n' "${RUN_DIR}/agent.pyc"
    return 0
  fi
  printf '%s\n' "$src"
}

_sbx_copy_runtime_bin() {
  local name="$1" mode="${2:-644}" required="${3:-1}" src="" d
  for d in "$RUNTIME_DIR" "${SBX_STANDBY_BIN_DIR:-/run/sbx-standby-bin}" "$NITRO_DIR" "$_SBX_SCRIPT_DIR"; do
    if [ -n "$d" ] && [ -f "${d}/${name}" ]; then src="${d}/${name}"; break; fi
  done
  if [ -n "$src" ]; then
    if [ "$src" != "${NITRO_DIR}/${name}" ]; then
      cp "$src" "${NITRO_DIR}/${name}" || return 1
    else
      [ "$required" = "0" ] || [ -f "${NITRO_DIR}/${name}" ] || return 1
    fi
    chmod "$mode" "${NITRO_DIR}/${name}" || return 1
    return 0
  fi
  [ "$required" != "1" ]
}

_sbx_ca_paths_safe() {
  local root="$1" chk
  for chk in \
    "${root}/usr" "${root}/usr/local" "${root}/usr/local/share" "${root}/usr/local/share/ca-certificates" \
    "${root}/etc" "${root}/etc/ssl" "${root}/etc/ssl/certs" "${root}/etc/ssl/certs/ca-certificates.crt" \
    "${root}/usr/local/share/ca-certificates/sbx-nitro-egress.crt"; do
    [ -L "$chk" ] && return 1
  done
  return 0
}

_sbx_atomic_write_file() {
  local dst="$1" tmp="${1%/*}/.${1##*/}.${RANDOM}-${RANDOM}-$$.tmp"
  if ( set -C; cat > "$tmp" ) && [ ! -L "$tmp" ] && chmod 644 "$tmp" && mv -f "$tmp" "$dst"; then
    return 0
  fi
  rm -f "$tmp"; return 1
}

sync_egress_ca() {
  local root="$1" src="${2:-}" ca_hash="${3:-}"
  local trusted="${root}/usr/local/share/ca-certificates/sbx-nitro-egress.crt"
  local certs_dir="${root}/etc/ssl/certs" bundle="${root}/etc/ssl/certs/ca-certificates.crt" pem_link="${root}/etc/ssl/certs/sbx-nitro-egress.pem"
  local ca_safe=1
  _sbx_ca_paths_safe "$root" || ca_safe=0

  if [ "$ca_safe" -eq 1 ] && [ -f "$bundle" ]; then
    # Fast path 1: unchanged cert already installed and linked -> 0ms.
    if [ -n "$src" ] && [ -s "$src" ] && [ -s "$trusted" ] && [ -L "$pem_link" ] \
      && cmp -s "$src" "$trusted" 2>/dev/null && grep -q '^# BEGIN sbx-nitro-egress$' "$bundle" 2>/dev/null; then
      if [[ "$ca_hash" =~ ^[0-9a-f]{8}$ ]]; then
        local _hl
        for _hl in "${certs_dir}/${ca_hash}".*; do
          [ -L "$_hl" ] && return 0
        done
      else
        return 0
      fi
    fi

    # Fast path 2: fresh install with precomputed 8-hex subject hash -> pure bash.
    if [ -n "$src" ] && [ -s "$src" ] && [[ "$ca_hash" =~ ^[0-9a-f]{8}$ ]] \
      && [ ! -e "$trusted" ] && [ ! -L "$trusted" ] && ! grep -q '^# BEGIN sbx-nitro-egress$' "$bundle" 2>/dev/null; then
      local n=0
      mkdir -p "${trusted%/*}" || return 1
      [ -L "${trusted%/*}" ] && return 2
      _sbx_atomic_write_file "$trusted" < "$src" || return 1
      rm -f "$pem_link"
      ln -s "../../../usr/local/share/ca-certificates/sbx-nitro-egress.crt" "$pem_link" || return 1
      while [ -e "${certs_dir}/${ca_hash}.${n}" ] || [ -L "${certs_dir}/${ca_hash}.${n}" ]; do n=$((n + 1)); done
      ln -s "sbx-nitro-egress.pem" "${certs_dir}/${ca_hash}.${n}" || return 1
      { cat "$bundle"; printf '\n# BEGIN sbx-nitro-egress\n'; cat "$src"; printf '\n# END sbx-nitro-egress\n'; } | _sbx_atomic_write_file "$bundle" || return 1
      return 0
    fi
  fi

  local lb
  lb=$(_sbx_layer_bin || true)
  if [ -z "$lb" ]; then
    [ "$ca_safe" -eq 0 ] && return 2
    return 1
  fi
  "$lb" sync-ca "$root" "$src" "$ca_hash"
}

if [ "${1:-}" = "--sync-ca" ]; then
  shift
  sync_egress_ca "${1:?missing root}" "${2:-}" "${3:-}"
  exit $?
fi

_sbx_py() {
  local script="$1" p=""
  shift
  command -v python3 >/dev/null 2>&1 || return 127
  if [ "$script" = "agent.py" ]; then p=$(_sbx_agent_py); else p=$(_sbx_runtime_file "$script"); fi
  [ -f "$p" ] || return 127
  python3 "$p" "$@"
}

_sbx_source_lib() {
  local p
  p=$(_sbx_runtime_file "$1")
  [ -f "$p" ] && . "$p"
}
_sbx_source_lib launch-disk.sh
_sbx_source_lib launch-restore.sh

_sbx_upload_snapshot() {
  local snap_id="$1" is_exit="${2:-0}" stop_first_flag="${3:-0}" skip_health="${4:-0}" layer_bin
  _sbx_refresh_disk_vars
  layer_bin=$(_sbx_layer_bin 2>/dev/null || true)
  [ -n "$layer_bin" ] && [ -x "$layer_bin" ] || { echo "sbx: sbx-nfs binary not found" >&2; return 1; }
  local -a args=(snapshot --id "$snap_id" --disk "$DISK" --nitro-dir "$NITRO_DIR" --snapshot-dir "$SNAPSHOT_DIR" --run-dir "$RUN_DIR")
  [ "$is_exit" = "1" ] && args+=(--exit)
  [ "$stop_first_flag" = "1" ] && args+=(--stop-first)
  [ "$skip_health" = "1" ] && args+=(--skip-health)
  "$layer_bin" "${args[@]}"
}

_sbx_proc_alive() {
  local p="${1:-}" st rest
  [ -n "$p" ] && [[ "$p" =~ ^[0-9]+$ ]] && [ "$p" -gt 1 ] && kill -0 "$p" 2>/dev/null || return 1
  if [ -r "/proc/${p}/stat" ]; then
    IFS= read -r st < "/proc/${p}/stat" 2>/dev/null || return 1
    rest="${st##*) }"
    case "${rest%% *}" in ""|Z|X) return 1 ;; esac
  fi
  return 0
}

_sbx_kill_grace() {
  local pid="${1:-}" max_tries="${2:-20}" interval="${3:-0.02}" tries=0
  _sbx_proc_alive "$pid" || return 0
  kill -TERM "$pid" 2>/dev/null || true
  while _sbx_proc_alive "$pid" && [ "$tries" -lt "$max_tries" ]; do
    sleep "$interval"; tries=$((tries + 1))
  done
  _sbx_proc_alive "$pid" && kill -KILL "$pid" 2>/dev/null || true
}

_sbx_start_agent() {
  [ -n "${SBX_AGENT_TOKEN_HASH:-}" ] && command -v python3 >/dev/null 2>&1 || return 0
  local agent_py
  agent_py=$(_sbx_runtime_file agent.py)
  [ -f "$agent_py" ] || return 0
  SBX_RUN_DIR="$RUN_DIR" SBX_NITRO_DIR="$NITRO_DIR" SBX_SNAPSHOT_DIR="$SNAPSHOT_DIR" \
  SBX_ROOT_DIR="$ROOT" SBX_DISK_DIR="$DISK" SBX_RUNTIME_DIR="$RUNTIME_DIR" \
    python3 "$agent_py" </dev/null >>"${RUN_DIR}/sbx-agent.log" 2>&1 7<&- 8>&- &
  _sbx_agent_pid=$!
}

_sbx_stream_fail() {
  local msg="$1" fifo="${RUN_DIR}/sbx-boot-stream.fifo"
  [ -p "$fifo" ] || return 0
  if command -v python3 >/dev/null 2>&1; then
    local agent_py
    agent_py=$(_sbx_runtime_file agent.py)
    if [ -f "$agent_py" ] && grep -q -- '--stream-fail' "$agent_py" 2>/dev/null; then
      python3 "$(_sbx_agent_py)" --stream-fail "$fifo" "$msg" >/dev/null 2>&1 || true
      return 0
    fi
  fi
  ( exec 9>"$fifo" 2>/dev/null || exit 0; printf 'S:failed: %s\n' "$msg" >&9 2>/dev/null || true ) 7<&- 8>&- &
  _sbx_kill_grace "$!" 40 0.05
  wait "$!" 2>/dev/null || true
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
  [[ "$ms" =~ ^[0-9]+$ ]] && echo "$ms" || echo "$(($(date +%s) * 1000))"
}

_sbx_timing() {
  echo "sbx-timing: $*" >&2
  [ "$$" -ne 1 ] && [ -w /proc/1/fd/2 ] && echo "sbx-timing: $*" > /proc/1/fd/2 2>/dev/null || true
}

_sbx_http_health_code() {
  local url="$1" token="${2:-}" code=""
  if command -v curl >/dev/null 2>&1; then
    local -a h=()
    [ -n "$token" ] && h=(-H "X-Sbx-Snapshot-Token: $token")
    code=$(curl -s --connect-timeout 1 --max-time 3 ${h[@]+"${h[@]}"} -o /dev/null -w "%{http_code}" "$url" 2>/dev/null || true)
    printf '%s\n' "${code:-000}"
  elif command -v python3 >/dev/null 2>&1; then
    code=$(python3 -c '
import sys, urllib.error, urllib.request
req = urllib.request.Request(sys.argv[1], headers={"X-Sbx-Snapshot-Token": sys.argv[2]} if sys.argv[2] else {})
try:
    with urllib.request.urlopen(req, timeout=3) as r: print(r.status)
except urllib.error.HTTPError as e: print(e.code)
except Exception: print("000")
' "$url" "$token" 2>/dev/null || true)
    printf '%s\n' "${code:-000}"
  else
    echo "000"
  fi
}

_sbx_http_health() { [ "$(_sbx_http_health_code "$1" "${2:-}")" = "200" ]; }

# Shared retry loop for snapshot sidecar /health or /presign/restore endpoints.
# Returns 0 on HTTP 200, 1 on retry exhaustion, 2 on fatal non-retryable HTTP status.
_sbx_poll_snap_endpoint() {
  local url="$1" token="${2:-}" max_tries="${3:-3600}" out_file="${4:-/dev/null}" tries=0 code
  while true; do
    if [ "$out_file" != "/dev/null" ]; then
      code=$(curl -s --connect-timeout 0.5 --max-time 3 -H "X-Sbx-Snapshot-Token: $token" -o "$out_file" -w "%{http_code}" "$url" 2>/dev/null || true)
      code="${code:-000}"
    else
      code=$(_sbx_http_health_code "$url" "$token")
    fi
    case "$code" in
      200) health_tries=$(( ${health_tries:-0} + tries )); return 0 ;;
      000|502|503|504)
        tries=$((tries + 1))
        [ "$tries" -gt "$max_tries" ] && { health_tries=$(( ${health_tries:-0} + tries )); return 1; }
        sleep 0.05
        ;;
      *) health_tries=$(( ${health_tries:-0} + tries )); return 2 ;;
    esac
  done
}

_sbx_wait_snapshot_health() { _sbx_poll_snap_endpoint "${1}/health" "${2:-}" "${3:-3600}" && return 0 || return 1; }

_sbx_prewarm_snapshot_proxy() {
  local url=""
  [ -s "${NITRO_DIR}/snapshot-url" ] && url=$(cat "${NITRO_DIR}/snapshot-url" 2>/dev/null || true)
  [ -n "$url" ] || url="${1:-${SBX_SNAPSHOT_WARM_URL:-}}"
  [ -n "$url" ] || return 0
  url="${url%/}"
  (
    local _to code
    for _to in 0.2 0.4 1.5; do
      if command -v curl >/dev/null 2>&1; then
        code=$(curl -s --connect-timeout "$_to" --max-time "$_to" -o /dev/null -w "%{http_code}" "${url}/livez" 2>/dev/null || true)
        [ "$code" = "200" ] && exit 0
      elif command -v python3 >/dev/null 2>&1; then
        python3 -c 'import sys, urllib.request; urllib.request.urlopen(sys.argv[1], timeout=float(sys.argv[2])).read()' "${url}/livez" "$_to" >/dev/null 2>&1 && exit 0
      else
        exit 0
      fi
    done
  ) </dev/null >/dev/null 2>&1 7<&- 8>&- &
}

_sbx_find_bin() {
  local name="$1" cand
  for cand in "$name" "/sbin/${name}" "/usr/sbin/${name}" "/bin/${name}" "/usr/bin/${name}"; do
    command -v "$cand" >/dev/null 2>&1 && { command -v "$cand"; return 0; }
    [ -x "$cand" ] && { echo "$cand"; return 0; }
  done
  return 1
}

_sbx_bg_prefix_init() {
  [ "${_SBX_BG_INIT_DONE:-0}" = "1" ] && return 0
  _sbx_bg_cmd=()
  command -v ionice >/dev/null 2>&1 && ionice -c3 true >/dev/null 2>&1 && _sbx_bg_cmd+=(ionice -c3)
  command -v nice >/dev/null 2>&1 && nice -n 19 true >/dev/null 2>&1 && _sbx_bg_cmd+=(nice -n 19)
  _SBX_BG_INIT_DONE=1
}

_sbx_run_bg() {
  local is_live="$1"; shift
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
  flock -w "${1:-30}" 8 || { { exec 8>&-; } 2>/dev/null || true; return 1; }
  _sbx_lock_held=1
}

_sbx_lock_release() {
  [ "$_sbx_lock_held" = "1" ] && { { exec 8>&-; } 2>/dev/null || true; _sbx_lock_held=0; }
}

_sbx_claim_cleanup() {
  local f
  for f in disk-mode disk-gib hosts egress-ca.crt egress-ca.hash snapshot-url exit-id restore-compression snapshot-format restore.json restore-meta.json timeout-seconds; do
    rm -f "${NITRO_DIR}/${f}" 2>/dev/null || true
  done
  rm -f "${SNAPSHOT_DIR}/token" "${SNAPSHOT_DIR}/direct-restore.json" "${SNAPSHOT_DIR}/dataset-mounts.json" \
    "${RUN_DIR}/sbx-claim-env.sh" "${RUN_DIR}/sbx-claim-env.json" "${RUN_DIR}/sbx-claim-command.json" "${RUN_DIR}/sbx-bundle-ready" 2>/dev/null || true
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
  mkdir -p "$NITRO_DIR" "$SNAPSHOT_DIR" && chmod 700 "$SNAPSHOT_DIR" || { rmdir "${RUN_DIR}/sbx-claimed" 2>/dev/null || true; exit 1; }
  local agent_py
  agent_py=$(_sbx_runtime_file agent.py)
  if ! command -v python3 >/dev/null 2>&1 || [ ! -f "$agent_py" ]; then
    _sbx_claim_cleanup; echo "sbx: python3 and agent.py are required for standby claim" >&2; exit 1
  fi
  SBX_RUN_DIR="$RUN_DIR" SBX_NITRO_DIR="$NITRO_DIR" SBX_SNAPSHOT_DIR="$SNAPSHOT_DIR" \
    python3 "$agent_py" --unpack-claim - || { _sbx_claim_cleanup; exit 1; }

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
  if [ "$stream_mode" -eq 1 ]; then
    python3 "$agent_py" --stream-claim "${RUN_DIR}/sbx-claim-fifo" "${RUN_DIR}/sbx-boot-stream.fifo" "$FAILED"
  else
    printf 'go\n' > "${RUN_DIR}/sbx-claim-fifo"
  fi
}

_sbx_mount_root() {
  local ldir="${1:-/}" disk_mode="" dir file
  _sbx_refresh_disk_vars
  mkdir -p "$UPPER_DIR" "$WORK_DIR" "$DOCKER_DIR" || return 1
  rm -rf "$WORK_DIR/work/incompat" 2>/dev/null || true
  if [ -s "${NITRO_DIR}/disk-mode" ]; then disk_mode=$(cat "${NITRO_DIR}/disk-mode" 2>/dev/null || echo "ebs")
  elif [ -d "${SBX_DISK_BACKING_DIR:-/sbx-disk-backing}" ]; then disk_mode="ephemeral"
  else disk_mode="ebs"; fi
  local base_opts="lowerdir=${ldir},upperdir=${UPPER_DIR},workdir=${WORK_DIR}"
  if [ "$disk_mode" = "ephemeral" ] && [ "${SBX_OVERLAY_VOLATILE:-1}" != "0" ]; then
    if ! mount -t overlay overlay -o "${base_opts},volatile" "$ROOT" 2>/dev/null; then
      rm -rf "$WORK_DIR/work/incompat" 2>/dev/null || true
      mount -t overlay overlay -o "$base_opts" "$ROOT" || return 1
    fi
  else
    mount -t overlay overlay -o "$base_opts" "$ROOT" || return 1
  fi
  for dir in proc sys dev; do mount --rbind "/$dir" "$ROOT/$dir" || return 1; mount --make-rslave "$ROOT/$dir" || true; done
  mount -t tmpfs -o mode=755 tmpfs "$ROOT/run" || return 1
  for file in hosts resolv.conf hostname; do [ -e "/etc/$file" ] && { mount --bind "/etc/$file" "$ROOT/etc/$file" || return 1; }; done
  mkdir -p "$ROOT/var/lib/docker" && mount --bind "$DOCKER_DIR" "$ROOT/var/lib/docker" || return 1
  _sbx_setup_root_ns
}

# The sandbox's mount namespace: a copy of this one, $ROOT made its root and the pod's own
# filesystem detached from it. What the pod's side needs ($DISK, $ROOT/run) stays where it is here.
_sbx_make_root_ns() {
  local tool holder="" procsub_pid="" extra_path="" found=""
  _SBX_ROOT_NS_INFO=""
  for tool in unshare nsenter pivot_root umount sleep; do
    if command -v "$tool" >/dev/null 2>&1; then
      continue
    fi
    found=$(_sbx_find_bin "$tool" 2>/dev/null || true)
    [ -n "$found" ] || { _SBX_ROOT_NS_INFO="no $tool"; return 1; }
    case ":${PATH:-}:$extra_path:" in *":${found%/*}:"*) ;; *) extra_path="${extra_path:+$extra_path:}${found%/*}" ;; esac
  done
  mkdir -p "$NS_DIR" && chmod 700 "$NS_DIR" || { _SBX_ROOT_NS_INFO="mkdir ns_dir failed"; return 1; }
  mkdir -p "$ROOT/run/.sbx-old-root" || { _SBX_ROOT_NS_INFO="mkdir old_root failed"; return 1; }
  { exec 7<&-; } 2>/dev/null || true
  # Hold the mount namespace via an FD on PID 1 and symlink $ROOT_NS to /proc/$$/fd/7 instead of
  # bind-mounting /proc/$holder/ns/mnt (Linux 6.18 rejects valid new namespaces with EINVAL).
  # Callers must invoke _sbx_make_root_ns directly (never inside $(...)) so FD 7 stays open here.
  exec 6< <(exec env PATH="${PATH:-}${extra_path:+:$extra_path}" unshare --mount --propagation private -- bash -c '
    cd "$1" && pivot_root . run/.sbx-old-root && cd / && umount -l /run/.sbx-old-root && rmdir /run/.sbx-old-root || exit 1
    printf "%s\n" "$$"
    exec sleep 600 >/dev/null 2>&1
  ' sbx-root "$ROOT" 7<&- 8>&- 2>/dev/null)
  procsub_pid=$!
  IFS= read -r -t 10 holder <&6 || holder=""
  { exec 6<&-; } 2>/dev/null || true
  if [[ "$holder" =~ ^[0-9]+$ ]] && [ -e "/proc/$holder/ns/mnt" ]; then
    exec 7<"/proc/$holder/ns/mnt" 2>/dev/null || {
      kill -KILL "$holder" "$procsub_pid" 2>/dev/null || true
      wait "$procsub_pid" 2>/dev/null || true
      rmdir "$ROOT/run/.sbx-old-root" 2>/dev/null || true
      _SBX_ROOT_NS_INFO="the namespace was not made"
      return 1
    }
    kill -KILL "$holder" "$procsub_pid" 2>/dev/null || true
    wait "$procsub_pid" 2>/dev/null || true
    if ! ln -sfn "/proc/$$/fd/7" "$ROOT_NS" 2>/dev/null; then
      { exec 7<&-; } 2>/dev/null || true
      _SBX_ROOT_NS_INFO="root_ns link failed"
      return 1
    fi
    return 0
  fi
  [ -n "$holder" ] && kill -KILL "$holder" 2>/dev/null || true
  [ -n "$procsub_pid" ] && kill -KILL "$procsub_pid" 2>/dev/null || true
  [ -n "$procsub_pid" ] && wait "$procsub_pid" 2>/dev/null || true
  rmdir "$ROOT/run/.sbx-old-root" 2>/dev/null || true
  _SBX_ROOT_NS_INFO="the namespace was not made"
  return 1
}

_sbx_umount_root_ns() {
  local strict="${1:-0}"
  { exec 7<&-; } 2>/dev/null || true
  if [ -L "$ROOT_NS" ]; then
    rm -f "$ROOT_NS" 2>/dev/null || true
  elif [ -e "$ROOT_NS" ] || _sbx_is_path_mounted "$ROOT_NS"; then
    if [ "$strict" = "1" ]; then
      umount "$ROOT_NS" 2>/dev/null || true
      ! _sbx_is_path_mounted "$ROOT_NS" || return 1
    else
      umount "$ROOT_NS" 2>/dev/null || umount -l "$ROOT_NS" 2>/dev/null || true
    fi
  fi
  if [ -d "$NS_DIR" ] && _sbx_is_path_mounted "$NS_DIR"; then
    if [ "$strict" = "1" ]; then
      umount "$NS_DIR" 2>/dev/null || true
      ! _sbx_is_path_mounted "$NS_DIR" || return 1
    else
      umount "$NS_DIR" 2>/dev/null || umount -l "$NS_DIR" 2>/dev/null || true
    fi
  fi
  rm -f "$ROOT_NS" "$CHROOTED" 2>/dev/null || true
  return 0
}

_sbx_setup_root_ns() {
  local t_ns why="" threads
  _sbx_umount_root_ns 0
  t_ns=$(_sbx_now_ms)
  if ! _sbx_make_root_ns; then
    why="$_SBX_ROOT_NS_INFO"
    _sbx_umount_root_ns 0
    : > "$CHROOTED"
    _sbx_timing "phase=root_ns mode=chroot reason=$(printf '%s' "$why" | tr -s ' \n' '_' | cut -c1-160)"
  else
    why="$_SBX_ROOT_NS_INFO"
    _sbx_timing "phase=root_ns mode=pivot_root ms=$(( $(_sbx_now_ms) - t_ns ))$([ -n "$why" ] && printf ' %s' "$(printf '%s' "$why" | tr -s ' \n' '_')")"
  fi

  # Containers in the sandbox (bubblewrap, rootless Docker, browsers' sandboxes) need user
  # namespaces. The kernel is this sandbox's own, in its own microVM; some leave them at 0.
  if [ -w /proc/sys/user/max_user_namespaces ] && [ "$(cat /proc/sys/user/max_user_namespaces 2>/dev/null || echo 1)" = "0" ]; then
    threads=$(cat /proc/sys/kernel/threads-max 2>/dev/null || echo 0)
    [ "$threads" -gt 2048 ] 2>/dev/null || threads=2048
    echo $((threads / 2)) > /proc/sys/user/max_user_namespaces 2>/dev/null || true
  fi
  [ -w /proc/sys/kernel/unprivileged_userns_clone ] && { echo 1 > /proc/sys/kernel/unprivileged_userns_clone; } 2>/dev/null || true
  return 0
}

_sbx_umount_std_mounts() {
  local lazy_dev="$1" file dir
  umount "$ROOT/var/lib/docker" 2>/dev/null || true
  for file in hosts resolv.conf hostname; do umount "$ROOT/etc/$file" 2>/dev/null || true; done
  umount "$ROOT/run" 2>/dev/null || true
  for dir in dev sys proc; do
    umount "$ROOT/$dir" 2>/dev/null || { [ "$lazy_dev" = "1" ] && umount -l "$ROOT/$dir" 2>/dev/null; } || true
  done
}

_sbx_mounts_under() {
  local mode="$1" root_norm="${ROOT%/}" simple_path=0
  [ -r /proc/mounts ] || return 1
  case "$root_norm" in ""|*" "*|*$'\t'*|*$'\n'*|*"\\"*) ;; *) simple_path=1 ;; esac
  if [ "$mode" = "check" ]; then
    [ "$simple_path" = "1" ] && ! grep -qF "$root_norm" /proc/mounts 2>/dev/null && return 1
  else
    [ "$simple_path" = "1" ] && ! grep -qF "${root_norm}/" /proc/mounts 2>/dev/null && return 0
  fi
  local agent_py
  agent_py=$(_sbx_agent_py)
  if command -v python3 >/dev/null 2>&1 && [ -f "$agent_py" ]; then
    python3 "$agent_py" --mounts-under "$mode" "$root_norm" 2>/dev/null
    return $?
  fi
  if [ "$mode" = "check" ]; then
    awk -v r="$root_norm" '$2 == r || index($2, r "/") == 1 { f=1; exit } END { exit !f }' /proc/mounts 2>/dev/null
  else
    awk -v r="$root_norm" 'index($2, r "/") == 1 { t=$2; d=gsub(/\//,"/",t); printf "%06d\t%06d\t%s\n",d,length($2),$2 }' /proc/mounts 2>/dev/null | sort -r | cut -f3- | tr '\n' '\0'
  fi
}

_sbx_umount_root() {
  local attempt=0
  _sbx_umount_root_ns 0
  _sbx_umount_std_mounts 1
  while [ "$attempt" -lt 20 ]; do
    if umount "$ROOT" 2>/dev/null || ! _sbx_is_path_mounted "$ROOT"; then return 0; fi
    attempt=$((attempt + 1)); sleep 0.05
  done
  ! _sbx_is_path_mounted "$ROOT"
}

_sbx_is_root_mounted() {
  if command -v mountpoint >/dev/null 2>&1; then
    mountpoint -q "$ROOT" 2>/dev/null && return 0
    [ -d "$ROOT/var/lib/docker" ] && mountpoint -q "$ROOT/var/lib/docker" 2>/dev/null && return 0
  fi
  _sbx_mounts_under check
}

_sbx_umount_root_strict() {
  local mp
  _sbx_umount_root_ns 1 || return 1
  # Unmount nested mounts under $ROOT/ deepest-first (NO lazy umount!).
  while IFS= read -r -d '' mp; do
    [ -n "$mp" ] && umount "$mp" 2>/dev/null || true
  done < <(_sbx_mounts_under list)
  _sbx_umount_std_mounts 0
  umount "$ROOT" 2>/dev/null || true
  ! _sbx_is_root_mounted
}

_sbx_sync_proxy_env() {
  if [ -f "$ROOT/etc/environment" ]; then
    sed '/^# BEGIN sbx-nitro-proxy$/,/^# END sbx-nitro-proxy$/d' "$ROOT/etc/environment" > "$ROOT/etc/environment.tmp" 2>/dev/null || : > "$ROOT/etc/environment.tmp"
    mv "$ROOT/etc/environment.tmp" "$ROOT/etc/environment"
  fi
  rm -f "$ROOT/etc/profile.d/sbx-proxy.sh"
  (
    if [ -f "${RUN_DIR}/sbx-claim-env.sh" ]; then
      set -a
      . "${RUN_DIR}/sbx-claim-env.sh"
      set +a
    fi
    if [ -n "${HTTP_PROXY:-}" ]; then
      mkdir -p "$ROOT/etc/profile.d" "$ROOT/etc"
      : > "$ROOT/etc/profile.d/sbx-proxy.sh"
      printf '# BEGIN sbx-nitro-proxy\n' >> "$ROOT/etc/environment"
      for _pvar in HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY http_proxy https_proxy all_proxy no_proxy; do
        if [ -n "${!_pvar:-}" ]; then
          printf 'export %s=%q\n' "$_pvar" "${!_pvar}" >> "$ROOT/etc/profile.d/sbx-proxy.sh"
          printf '%s=%s\n' "$_pvar" "${!_pvar}" >> "$ROOT/etc/environment"
        fi
      done
      printf '# END sbx-nitro-proxy\n' >> "$ROOT/etc/environment"
      chmod 644 "$ROOT/etc/profile.d/sbx-proxy.sh"
    fi
  )
}

_sbx_sync_ca_and_hosts() {
  local trusted="$ROOT/usr/local/share/ca-certificates/sbx-nitro-egress.crt" egress_ca_hash ca_rc=0
  egress_ca_hash=$(cat "${NITRO_DIR}/egress-ca.hash" 2>/dev/null || true)
  if [ -s "${NITRO_DIR}/egress-ca.crt" ] || [ -e "$trusted" ]; then
    sync_egress_ca "$ROOT" "${NITRO_DIR}/egress-ca.crt" "$egress_ca_hash" 2>/dev/null || ca_rc=$?
    if [ "$ca_rc" -eq 1 ] && _sbx_ca_paths_safe "$ROOT"; then
      if [ -s "${NITRO_DIR}/egress-ca.crt" ]; then
        mkdir -p "${trusted%/*}" && cp "${NITRO_DIR}/egress-ca.crt" "$trusted"
        _sbx_enter
        env -u SBX_AGENT_TOKEN_HASH "${ENTER[@]}" update-ca-certificates >/dev/null 2>&1 7<&- 8>&- || true
      elif [ -e "$trusted" ]; then
        rm -f "$trusted"
        _sbx_enter
        env -u SBX_AGENT_TOKEN_HASH "${ENTER[@]}" update-ca-certificates --fresh >/dev/null 2>&1 7<&- 8>&- || true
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
  _sbx_sync_proxy_env
}

_sbx_wait_agent() {
  local n=150
  while [ "$n" -gt 0 ] && _sbx_pid_alive "${_sbx_agent_pid:-}" && ! (exec 9<>"/dev/tcp/127.0.0.1/${SBX_AGENT_PORT:-19222}") 2>/dev/null; do n=$((n - 1)); sleep 0.02; done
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
    && [ -d "$ROOT" ] && [ ! -L "$ROOT" ] && [ ! -L "$ROOT/run" ] && [ ! -L "$ROOT/run/sbx" ]; then
    local _fast=1 _bf _bdst
    if [ -e "${RUN_DIR}/sbx-bundle" ] || [ -L "${RUN_DIR}/sbx-bundle" ]; then
      if [ -L "${RUN_DIR}/sbx-bundle" ] || [ ! -d "${RUN_DIR}/sbx-bundle" ]; then _fast=0
      else
        for _bf in "${RUN_DIR}/sbx-bundle"/* "${RUN_DIR}/sbx-bundle"/.*; do
          case "${_bf##*/}" in .|..) continue ;; esac
          [ -e "$_bf" ] || [ -L "$_bf" ] || continue
          [ -L "$_bf" ] || [ ! -f "$_bf" ] && { _fast=0; break; }
          _bdst="$ROOT/run/sbx/${_bf##*/}"
          { [ -L "$_bdst" ] || { [ -e "$_bdst" ] && [ ! -f "$_bdst" ]; }; } && { _fast=0; break; }
        done
      fi
    fi
    if [ "$_fast" = "1" ]; then
      if [ -d "${RUN_DIR}/sbx-bundle" ]; then
        mkdir -p "$ROOT/run/sbx" && chmod 700 "$ROOT/run/sbx" || return 1
        for _bf in "${RUN_DIR}/sbx-bundle"/* "${RUN_DIR}/sbx-bundle"/.*; do
          case "${_bf##*/}" in .|..) continue ;; esac
          [ -e "$_bf" ] && { cp -pf "$_bf" "$ROOT/run/sbx/${_bf##*/}" || return 1; }
        done
      fi
      rm -rf "${RUN_DIR}/sbx-bundle" "${RUN_DIR}/sbx-bundle-ready" 2>/dev/null || true
      _sbx_bundle_installed=1; return 0
    fi
  fi
  local agent_py bundle_rc=0
  agent_py=$(_sbx_agent_py)
  if command -v python3 >/dev/null 2>&1 && [ -f "$agent_py" ]; then
    python3 "$agent_py" --install-bundle "$ROOT" "${RUN_DIR}/sbx-bundle" "${RUN_DIR}/sbx-bundle-root" || bundle_rc=$?
    rm -rf "${RUN_DIR}/sbx-bundle" "${RUN_DIR}/sbx-bundle-root" 2>/dev/null || true
    [ "$bundle_rc" -eq 0 ] || return 1
  else
    [ -d "${RUN_DIR}/sbx-bundle" ] && { mkdir -p "$ROOT/run/sbx" && chmod 700 "$ROOT/run/sbx"; cp -a "${RUN_DIR}/sbx-bundle/." "$ROOT/run/sbx/" 2>/dev/null || true; rm -rf "${RUN_DIR}/sbx-bundle" 2>/dev/null || true; }
    [ -d "${RUN_DIR}/sbx-bundle-root" ] && { cp -a "${RUN_DIR}/sbx-bundle-root/." "$ROOT/" 2>/dev/null || true; rm -rf "${RUN_DIR}/sbx-bundle-root" 2>/dev/null || true; }
  fi
  rm -f "${RUN_DIR}/sbx-bundle-ready" 2>/dev/null || true
  _sbx_bundle_installed=1
}

_sbx_claim_cmd=()
_sbx_read_claim_command() {
  _sbx_claim_cmd=()
  if command -v jq >/dev/null 2>&1; then
    while IFS= read -r -d '' _a; do _sbx_claim_cmd+=("$_a"); done < <(jq -j '.[] | tostring + "\u0000"' "${RUN_DIR}/sbx-claim-command.json")
  elif command -v python3 >/dev/null 2>&1 && [ -f "$(_sbx_runtime_file agent.py)" ]; then
    while IFS= read -r -d '' _a; do _sbx_claim_cmd+=("$_a"); done < <(_sbx_py agent.py --read-cmd "${RUN_DIR}/sbx-claim-command.json")
  else
    die "jq and python3 missing for standby command"
  fi
}

_sbx_maybe_rewrite_boot_cmd() {
  [ "$_sbx_bundle_installed" = "1" ] && [ -f "$ROOT/run/sbx/boot.sh" ] || return 1
  case "${1:-}:${2:-}:${3:-}" in
    bash:-c:*/run/sbx/go-*"/run/sbx/boot.sh"*|sh:-c:*/run/sbx/go-*"/run/sbx/boot.sh"*) return 0 ;;
  esac
  return 1
}

_sbx_stop_timeout() { [ -n "${timeout_pid:-}" ] && { kill "$timeout_pid" 2>/dev/null || true; wait "$timeout_pid" 2>/dev/null || true; timeout_pid=""; }; }
_sbx_start_timeout() { _sbx_stop_timeout; [ "${1:-0}" -gt 0 ] 2>/dev/null && { ( trap 'kill "${_s:-}" 2>/dev/null || true; wait "${_s:-}" 2>/dev/null || true; exit 0' TERM INT; sleep "$1" </dev/null >/dev/null 2>&1 & _s=$!; wait "$_s" && kill -TERM $$ 2>/dev/null || true ) </dev/null >/dev/null 2>&1 7<&- 8>&- & timeout_pid=$!; }; }

_sbx_stop_guest_pids() {
  local main_child="${1:-}" agent_py="" stop_rc=1
  if [ -x "$ROOT/run/sbx/stop.sh" ] && [ -n "$main_child" ]; then
    _sbx_enter
    stop_rc=0
    env -u SBX_AGENT_TOKEN_HASH -u SBX_STREAM_FD SBX_STOP_NO_SYNC=1 SBX_STOP_ROLLBACK=1 timeout 5 "${ENTER[@]}" /run/sbx/stop.sh --no-sync </dev/null >/dev/null 2>&1 7<&- 8>&- || stop_rc=$?
  fi
  agent_py=$(_sbx_agent_py)
  if [ -d /proc ] && command -v python3 >/dev/null 2>&1 && [ -f "$agent_py" ]; then
    if [ "$stop_rc" -eq 0 ]; then
      SBX_RUN_DIR="$RUN_DIR" SBX_STOP_GRACE_SECS=0.5 python3 "$agent_py" --stop-guest-pids "$ROOT" "$$" "${_sbx_agent_pid:-0}" "${main_child:-0}" 2>/dev/null || true
    else
      SBX_RUN_DIR="$RUN_DIR" python3 "$agent_py" --stop-guest-pids "$ROOT" "$$" "${_sbx_agent_pid:-0}" "${main_child:-0}" 2>/dev/null || true
    fi
  elif [ -n "$main_child" ]; then
    _sbx_kill_grace "$main_child" 40 0.05
  fi
  [ -n "$main_child" ] && wait "$main_child" 2>/dev/null || true
}

_sbx_spawn_guest() {
  local fifo_arg="" agent_py
  [ -p "${RUN_DIR}/sbx-boot-stream.fifo" ] && fifo_arg="${RUN_DIR}/sbx-boot-stream.fifo"
  agent_py=$(_sbx_agent_py)
  if command -v python3 >/dev/null 2>&1 && [ -f "$agent_py" ]; then
    python3 "$agent_py" --spawn-guest "$fifo_arg" "$ROOT" "${RUN_DIR}/sbx-claim-env.json" "${RUN_DIR}/sbx-claim-env.sh" -- "$@" </dev/null 7<&- 8>&- &
    child=$!
  else
    (
      { exec 7<&- 8>&-; } 2>/dev/null || true
      _sbx_enter
      if [ -f "${RUN_DIR}/sbx-claim-env.sh" ]; then set -a; . "${RUN_DIR}/sbx-claim-env.sh"; set +a; fi
      unset SBX_AGENT_TOKEN_HASH SBX_STREAM_FD
      exec "${ENTER[@]}" "$@"
    ) &
    child=$!
  fi
}

_sbx_cleanup_daemons() {
  [ -n "${_sbx_agent_pid:-}" ] && kill -TERM "$_sbx_agent_pid" 2>/dev/null || true
  _sbx_umount_datasets || true
  if [ -s "$LAZY_PIDS_FILE" ] || [ -s "$LAZY_DAEMON_PID_FILE" ]; then
    _sbx_umount_root || true
    _sbx_umount_lazy_mounts 0 >/dev/null 2>&1 || true
  else
    _sbx_umount_root_ns 0 || true
  fi
}

if [ "${SBX_LAUNCH_LIB_ONLY:-0}" = "1" ]; then
  return 0 2>/dev/null || exit 0
fi

stop_first=0
[ "${1:-}" = "--stop-first" ] && { stop_first=1; shift; }

case "${1:-}" in
  --snapshot)
    snap_id="${2:-}"
    [ -n "$snap_id" ] || { echo "sbx: missing snapshot id" >&2; exit 1; }
    [ -e "$READY" ] || { echo "sbx: this sandbox's filesystem was never mounted" >&2; exit 1; }
    _sbx_lock_acquire 60 || { echo "sbx: timed out waiting for disk lock" >&2; exit 1; }
    [ -e "$READY" ] || { _sbx_lock_release; echo "sbx: this sandbox's filesystem is not mounted" >&2; exit 1; }
    if [ "$stop_first" = "1" ] && [ -x "$ROOT/run/sbx/stop.sh" ]; then
      _sbx_enter
      env -u SBX_AGENT_TOKEN_HASH -u SBX_STREAM_FD timeout 180 "${ENTER[@]}" /run/sbx/stop.sh </dev/null >/dev/null 2>&1 7<&- 8>&- || true
    fi
    if ! _sbx_upload_snapshot "$snap_id" 0 "$stop_first"; then _sbx_lock_release; exit 1; fi
    if [ "$stop_first" = "1" ]; then
      : > "${RUN_DIR}/sbx-skip-exit"
      rm -rf "$ROOT/run/sbx/"* 2>/dev/null || true
    fi
    _sbx_lock_release; exit 0
    ;;
  --claim) shift; _sbx_claim "$@"; exit $? ;;
  --restore)
    shift
    _sbx_restore_layers "${1:?missing disk}" "${2:?missing restore.json}" "${3:-}" "${4:?missing token_file}" "${5:-$(_sbx_layer_bin 2>/dev/null || true)}" "${6:-${SNAPSHOT_DIR}/direct-restore.json}"
    exit $?
    ;;
  --unmount-lazy) _sbx_umount_lazy_mounts "${2:-0}"; exit $? ;;
esac

# A container here has no /dev/fd and friends, which bash needs for <(...).
for pair in fd:/proc/self/fd stdin:/proc/self/fd/0 stdout:/proc/self/fd/1 stderr:/proc/self/fd/2; do
  [ -e "/dev/${pair%%:*}" ] || ln -s "${pair#*:}" "/dev/${pair%%:*}" 2>/dev/null || true
done

standby_timeout_s=0
if [ "${1:-}" = "--standby" ] || [ "${1:-}" = "--cold-agent" ]; then
  wait_mode="$1"
  [ "$wait_mode" = "--standby" ] && { standby_ttl="${2:?missing standby ttl}"; standby_gib="${3:-30}"; } || { standby_ttl="0"; standby_gib="${2:-30}"; }
  mkdir -p "$NITRO_DIR" "$SNAPSHOT_DIR" "$DISK" "$ROOT" "$RUN_DIR" || die "cannot initialize standby runtime"
  printf '%s\n' "$$" > "${RUN_DIR}/sbx-launcher.pid" 2>/dev/null || true
  chmod 700 "$SNAPSHOT_DIR"
  for f in launch.sh launch-disk.sh launch-restore.sh; do
    _sbx_copy_runtime_bin "$f" 755 "$([ "$f" = launch.sh ] && echo 1 || echo 0)" || die "missing $f in runtime directory"
  done
  _sbx_copy_runtime_bin "agent.py" 644 0 || true
  rm -f "${RUN_DIR}/sbx-claim-fifo" && mkfifo -m 600 "${RUN_DIR}/sbx-claim-fifo" || die "cannot create standby claim fifo"
  _sbx_snapshot_warm_url="${SBX_SNAPSHOT_WARM_URL:-}"
  _sbx_start_agent
  unset SBX_AGENT_TOKEN_HASH SBX_SNAPSHOT_WARM_URL

  t_standby_mkfs=$(_sbx_now_ms)
  _sbx_init_disk "$standby_gib" || die "standby disk is not writable"
  standby_mkfs_ms=$(( $(_sbx_now_ms) - t_standby_mkfs ))

  standby_premount_ms=0
  t_standby_premount=$(_sbx_now_ms)
  if _sbx_mount_root "/" >/dev/null 2>&1; then
    : > "${RUN_DIR}/sbx-standby-premounted"
    standby_premount_ms=$(( $(_sbx_now_ms) - t_standby_premount ))
  else
    _sbx_umount_root || true
  fi
  # After the agent answers: both read the image's disk, which gives a new sandbox some 300 MB/s,
  # and the agent is what the start waits for.
  ( _sbx_wait_agent; _sbx_prewarm_t3 ) </dev/null >/dev/null 2>&1 7<&- 8>&- &
  _sbx_prewarm_snapshot_proxy "$_sbx_snapshot_warm_url"
  _sbx_lazy_backend >/dev/null 2>&1 && { _sbx_ensure_lazy_daemon </dev/null >/dev/null 2>&1 || true; }
  _sbx_timing "phase=$([ "$wait_mode" = --cold-agent ] && echo cold_agent_ready || echo standby_ready) disk_fs=$DISK_FS${_SBX_DISK_FS_REASON:+ disk_fs_reason=$_SBX_DISK_FS_REASON} mkfs_ms=$standby_mkfs_ms premount_ms=$standby_premount_ms"

  (
    exec 3<>"${RUN_DIR}/sbx-claim-fifo"
    claim_sig=""
    if [ "$standby_ttl" -gt 0 ] 2>/dev/null; then IFS= read -r -t "$standby_ttl" -u 3 claim_sig || exit 1
    else IFS= read -r -u 3 claim_sig || exit 1; fi
    [ "$claim_sig" = "go" ]
  ) 7<&- 8>&- &
  standby_wait_pid=$!
  trap 'kill -TERM "$standby_wait_pid" 2>/dev/null || true; _sbx_cleanup_daemons; wait "$standby_wait_pid" 2>/dev/null || true; exit 0' TERM INT
  : > "${RUN_DIR}/sbx-standby-disk-ready"
  if ! wait "$standby_wait_pid"; then _sbx_cleanup_daemons; exit 0; fi
  trap - TERM INT

  _sbx_read_claim_command
  [ "${#_sbx_claim_cmd[@]}" -gt 0 ] || die "missing standby claim command"
  set -- "${_sbx_claim_cmd[@]}"
  standby_timeout_s=$(cat "${NITRO_DIR}/timeout-seconds" 2>/dev/null || echo "0")
fi

t_boot_start=$(_sbx_now_ms)
mkfs_ms=0 health_wait_ms=0 health_tries=0 restore_ms=0 overlay_ms=0
mkdir -p "$DISK" "$ROOT" "$RUN_DIR" || die "the disk is not writable"
printf '%s\n' "$$" > "${RUN_DIR}/sbx-launcher.pid" 2>/dev/null || true

disk_mode=$(cat "${NITRO_DIR}/disk-mode" 2>/dev/null || echo "ebs")
if [ ! -e "${RUN_DIR}/sbx-standby-disk-ready" ]; then
  if [ "$disk_mode" = "ephemeral" ] && [ -d "${SBX_DISK_BACKING_DIR:-/sbx-disk-backing}" ]; then
    t_mkfs=$(_sbx_now_ms)
    _sbx_init_disk "$(cat "${NITRO_DIR}/disk-gib" 2>/dev/null || echo 30)" || die "the disk is not writable"
    mkfs_ms=$(( $(_sbx_now_ms) - t_mkfs ))
  else
    [ -s "${RUN_DIR}/sbx-disk-fs" ] || printf '%s\n' "ext4" > "${RUN_DIR}/sbx-disk-fs" 2>/dev/null || true
    _sbx_refresh_disk_vars
    _sbx_clean_stale_rb_trash
  fi
fi

needs_sync_restore=0
if [ -s "${NITRO_DIR}/restore.json" ] || { [ -s "${SNAPSHOT_DIR}/direct-restore.json" ] && _sbx_direct_has_sync "${SNAPSHOT_DIR}/direct-restore.json"; }; then
  needs_sync_restore=1
fi
if [ "$needs_sync_restore" -eq 1 ] && [ -e "${RUN_DIR}/sbx-standby-premounted" ]; then
  _sbx_umount_datasets || true
  _sbx_umount_root || die "could not unmount standby root before restore"
  rm -f "${RUN_DIR}/sbx-standby-premounted"
  rm -rf "$DISK/upper" "$DISK/work"
  mkdir -p "$DISK/upper" "$DISK/work" "$DISK/docker" || die "could not reset standby overlay directories"
fi

lowerdir="/"
_sbx_layer_bin_path=$(_sbx_layer_bin 2>/dev/null || true)
if [ "$needs_sync_restore" -eq 1 ]; then
  snap_url=$(cat "${NITRO_DIR}/snapshot-url" 2>/dev/null || true)
  if [ -s "${NITRO_DIR}/restore.json" ] && [ ! -s "${SNAPSHOT_DIR}/direct-restore.json" ]; then
    [ -e "${SNAPSHOT_DIR}/token" ] && [ -n "$snap_url" ] || die "snapshot sidecar config missing for restore"
  fi
  _sbx_restore_layers "$DISK" "${NITRO_DIR}/restore.json" "$snap_url" "${SNAPSHOT_DIR}/token" "$_sbx_layer_bin_path" "${SNAPSHOT_DIR}/direct-restore.json"
  _sbx_record_base_id "${SNAPSHOT_DIR}/direct-restore.json" "${NITRO_DIR}/restore-meta.json"
  lowerdir=$(_sbx_build_lowerdir)
fi

t_overlay=$(_sbx_now_ms)
[ -e "${RUN_DIR}/sbx-standby-premounted" ] || _sbx_mount_root "$lowerdir" || die "could not layer the filesystem over the disk"
_sbx_mount_datasets || die "could not mount .rafs datasets"
_sbx_install_bundle || die "could not install guest bundle"
_sbx_maybe_rewrite_boot_cmd "$@" && set -- bash /run/sbx/boot.sh

if [ -z "${_sbx_agent_pid:-}" ] && [ -n "${SBX_AGENT_TOKEN_HASH:-}" ]; then
  _sbx_start_agent
fi
unset SBX_AGENT_TOKEN_HASH SBX_SNAPSHOT_WARM_URL
_sbx_sync_ca_and_hosts
[ "$needs_sync_restore" -eq 0 ] && _sbx_prewarm_snapshot_proxy "${_sbx_snapshot_warm_url:-}"

# Install signal handlers BEFORE marking $READY so SIGUSR1 / SIGTERM are never dropped.
trap '_sbx_term_requested=1; [ -n "$child" ] && kill -TERM "$child" 2>/dev/null || true' TERM INT
trap '_sbx_rollback_requested=1; [ -n "$child" ] && kill -TERM "$child" 2>/dev/null || true' USR1

overlay_ms=$(( $(_sbx_now_ms) - t_overlay ))
: > "$READY"
boot_ready_ms=$(( $(_sbx_now_ms) - t_boot_start ))
_sbx_timing "phase=boot disk_fs=$DISK_FS${_SBX_DISK_FS_REASON:+ disk_fs_reason=$_SBX_DISK_FS_REASON} mkfs_ms=$mkfs_ms health_wait_ms=$health_wait_ms health_tries=$health_tries restore_ms=$restore_ms overlay_ms=$overlay_ms boot_ready_ms=$boot_ready_ms"
_sbx_start_timeout "${standby_timeout_s:-0}"

while true; do
  [ "$_sbx_term_requested" = "1" ] && break
  if [ "$_sbx_rollback_requested" != "1" ] && [ ! -e "${RUN_DIR}/sbx-rollback-req" ]; then
    _sbx_spawn_guest "$@"
    if [ "$_sbx_rollback_requested" = "1" ] || [ -e "${RUN_DIR}/sbx-rollback-req" ] || [ "$_sbx_term_requested" = "1" ]; then
      [ -n "$child" ] && kill -TERM "$child" 2>/dev/null || true
    fi
    while true; do
      wait "$child"; code=$?
      [ "$_sbx_rollback_requested" = "1" ] || [ -e "${RUN_DIR}/sbx-rollback-req" ] && break
      kill -0 "$child" 2>/dev/null || break
    done
  fi
  if [ "$_sbx_term_requested" != "1" ] && { [ "$_sbx_rollback_requested" = "1" ] || [ -e "${RUN_DIR}/sbx-rollback-req" ]; }; then
    _sbx_rollback_requested=0
    if _sbx_do_rollback; then
      child=""
      standby_timeout_s=$(cat "${NITRO_DIR}/timeout-seconds" 2>/dev/null || echo "0")
      _sbx_start_timeout "${standby_timeout_s:-0}"
      [ -s "${RUN_DIR}/sbx-claim-command.json" ] && _sbx_read_claim_command || _sbx_claim_cmd=()
      [ "${#_sbx_claim_cmd[@]}" -gt 0 ] && set -- "${_sbx_claim_cmd[@]}"
      _sbx_maybe_rewrite_boot_cmd "$@" && set -- bash /run/sbx/boot.sh
      continue
    else
      : > "${RUN_DIR}/sbx-skip-exit"; code=70; _rb_wait=0
      while [ -p "${RUN_DIR}/sbx-boot-stream.fifo" ] && [ "$_rb_wait" -lt 40 ]; do sleep 0.05; _rb_wait=$((_rb_wait + 1)); done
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
        if [ -x "$ROOT/run/sbx/stop.sh" ] && [ ! -e "$ROOT/run/sbx/stopped" ]; then
          _sbx_enter
          env -u SBX_AGENT_TOKEN_HASH -u SBX_STREAM_FD timeout 60 "${ENTER[@]}" /run/sbx/stop.sh </dev/null >/dev/null 2>&1 7<&- 8>&- || true
          rm -rf "$ROOT/run/sbx/"* 2>/dev/null || true
          [ "$disk_mode" != "ephemeral" ] && sync
        fi
        exit_id=$(cat "${NITRO_DIR}/exit-id" 2>/dev/null || true)
        [ -n "$exit_id" ] && { _sbx_upload_snapshot "$exit_id" 1 0 0 || echo "sbx: warning: exit snapshot upload failed" >&2; }
      else
        echo "sbx: warning: skipping exit snapshot (snapshot sidecar unhealthy)" >&2
      fi
    fi
    _sbx_lock_release
  else
    echo "sbx: warning: skipping exit snapshot (timed out waiting for disk lock)" >&2
  fi
fi

rm -f "${RUN_DIR}/sbx-launcher.pid" 2>/dev/null || true
_sbx_cleanup_daemons
exit "$code"
