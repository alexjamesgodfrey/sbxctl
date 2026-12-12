#!/usr/bin/env bash
# Disk setup, overlay smoke-testing, trash reaping, space checks, and local CoW snapshots for launch.sh.

_sbx_find_mkfs() {
  _sbx_find_bin mkfs.ext4
}

_sbx_kernel_has_fs() {
  local fs="$1" proc_fs="${SBX_PROC_FILESYSTEMS:-/proc/filesystems}"
  [ -r "$proc_fs" ] && grep -qw "$fs" "$proc_fs" 2>/dev/null && return 0
  command -v modprobe >/dev/null 2>&1 && modprobe "$fs" >/dev/null 2>&1 \
    && [ -r "$proc_fs" ] && grep -qw "$fs" "$proc_fs" 2>/dev/null && return 0
  return 1
}

_sbx_has_loop_dev() {
  local dev_dir="${SBX_LOOP_DEV_DIR:-/dev}"
  if [ -z "${SBX_LOOP_DEV_DIR:-}" ] && [ -n "${SBX_PROC_FILESYSTEMS:-}" ]; then
    return 0
  fi
  [ -e "${dev_dir}/loop-control" ] || [ -e "${dev_dir}/loop0" ]
}

_sbx_is_protected_dir() {
  local d="${1:-}" extra="${2:-}"
  [ -n "$d" ] || return 0
  local n="${d%/}"
  [ -n "$n" ] || return 0
  case "$n" in
    "/"|"${ROOT%/}"|"${DISK%/}"|"${UPPER_PARENT%/}"|${extra:+"${extra%/}"}) return 0 ;;
  esac
  return 1
}

_sbx_empty_dir() {
  local dir="$1"
  _sbx_is_protected_dir "$dir" && return 0
  mkdir -p "$dir" 2>/dev/null || return 1
  find "$dir" -mindepth 1 -maxdepth 1 -exec rm -rf -- {} + 2>/dev/null || true
}

_sbx_clean_dir_safe() {
  local dir="${1:-}" disk_arg="${2:-$DISK}" d_canon="" g_canon="" u_canon=""
  _sbx_is_protected_dir "$dir" "$disk_arg" && return 0
  [ -e "$disk_arg" ] && d_canon=$(_sbx_safe_target_dir "$disk_arg" "/" 2>/dev/null || printf '%s' "${disk_arg%/}")
  [ -e "$DISK" ] && g_canon=$(_sbx_safe_target_dir "$DISK" "/" 2>/dev/null || printf '%s' "${DISK%/}")
  [ -n "${UPPER_PARENT:-}" ] && [ -e "$UPPER_PARENT" ] && u_canon=$(_sbx_safe_target_dir "$UPPER_PARENT" "/" 2>/dev/null || printf '%s' "${UPPER_PARENT%/}")
  case "${dir%/}" in
    "$d_canon"|"$g_canon"|"$u_canon") return 0 ;;
  esac
  _sbx_empty_dir "$dir"
}

_sbx_rb_trash_seq=0
_SBX_RB_LAST_TRASH=""
_SBX_RB_LAST_WIPE="none"

_sbx_clean_stale_rb_trash() {
  local d
  [ -n "${DISK:-}" ] && [ -d "$DISK" ] || return 0
  for d in "$DISK"/.rb-trash.*; do
    [ -e "$d" ] || [ -L "$d" ] || continue
    rm -rf -- "$d" 2>/dev/null || true
  done
}

_sbx_path_avail_kb() {
  local probe="$1" avail_kb=""
  while [ -n "$probe" ] && [ ! -e "$probe" ]; do
    local parent
    parent=$(dirname "$probe")
    [ "$parent" = "$probe" ] && break
    probe="$parent"
  done
  [ -e "$probe" ] || return 1
  avail_kb=$(df -Pk "$probe" 2>/dev/null | awk 'NR==2 && $2 > 0 { printf "%d", $4 }')
  case "$avail_kb" in
    ""|*[!0-9]*) return 1 ;;
  esac
  printf '%s\n' "$avail_kb"
}

_sbx_path_avail_bytes() {
  local kb
  kb=$(_sbx_path_avail_kb "$1") || return 1
  printf '%s\n' "$(( kb * 1024 ))"
}

_sbx_min_avail_bytes() {
  local disk="$1" backing="${2:-${SBX_DISK_BACKING_DIR:-/sbx-disk-backing}}" avail="" back_avail=""
  avail=$(_sbx_path_avail_bytes "$disk" || true)
  if [ -n "$backing" ] && [ -d "$backing" ]; then
    back_avail=$(_sbx_path_avail_bytes "$backing" || true)
    if [ -n "$back_avail" ] && { [ -z "$avail" ] || [ "$back_avail" -lt "$avail" ]; }; then
      avail="$back_avail"
    fi
  fi
  [ -n "$avail" ] && printf '%s\n' "$avail"
}

_sbx_disk_nearly_full() {
  local d="${1:-}" avail_kb=""
  [ -n "$d" ] && [ -e "$d" ] || return 1
  avail_kb=$(_sbx_path_avail_kb "$d" || true)
  [ -n "$avail_kb" ] && [ "$avail_kb" -lt 1024 ] 2>/dev/null
}

_sbx_any_disk_full() {
  local d
  for d in "$@"; do
    _sbx_disk_nearly_full "$d" && return 0
  done
  return 1
}

_sbx_assert_disk_bytes() {
  local disk="$1" req_bytes="${2:-0}" avail_bytes=""
  case "$req_bytes" in
    ""|*[!0-9]*|0) return 0 ;;
  esac
  avail_bytes=$(_sbx_min_avail_bytes "$disk" || true)
  case "$avail_bytes" in
    ""|*[!0-9]*|0) return 0 ;;
  esac
  if [ "$req_bytes" -gt "$avail_bytes" ]; then
    echo "sbx: snapshot requires ${req_bytes} bytes unpacked, but disk only has ${avail_bytes} bytes available (raise [nitro] disk_gib)" >&2
    return 28
  fi
  return 0
}

_sbx_async_trash_dir() {
  _SBX_RB_LAST_TRASH=""
  _SBX_RB_LAST_WIPE="none"
  local -a targets=()
  local t
  for t in "$@"; do
    _sbx_is_protected_dir "$t" && continue
    if [ -e "$t" ] || [ -L "$t" ]; then
      targets+=("$t")
    fi
  done
  [ "${#targets[@]}" -gt 0 ] || return 0

  local async_on="${SBX_ROLLBACK_ASYNC_WIPE:-1}"
  local min_free_kb="${SBX_ROLLBACK_TRASH_MIN_FREE_KB:-1048576}"
  local max_dirs="${SBX_ROLLBACK_TRASH_MAX_DIRS:-4}"
  local free_kb="" trash_count=0 d

  if [ -n "${SBX_TEST_DISK_FREE_KB:-}" ] && [[ "$SBX_TEST_DISK_FREE_KB" =~ ^[0-9]+$ ]]; then
    free_kb="$SBX_TEST_DISK_FREE_KB"
  else
    free_kb=$(_sbx_path_avail_kb "$DISK" || echo "104857600")
  fi
  for d in "$DISK"/.rb-trash.*; do
    [ -e "$d" ] || [ -L "$d" ] || continue
    trash_count=$((trash_count + 1))
  done

  if [ "$async_on" != "1" ] || [ "$free_kb" -lt "$min_free_kb" ] || [ "$trash_count" -ge "$max_dirs" ]; then
    _sbx_clean_stale_rb_trash
    for t in "${targets[@]}"; do
      rm -rf -- "$t" 2>/dev/null || true
    done
    _SBX_RB_LAST_WIPE="sync"
    return 0
  fi

  _sbx_rb_trash_seq=$((_sbx_rb_trash_seq + 1))
  local trash_root="$DISK/.rb-trash.$(_sbx_now_ms).$$.${_sbx_rb_trash_seq}"
  if [ -z "$DISK" ] || [ "$DISK" = "/" ] || [ -e "$trash_root" ] || ! mkdir -p "$trash_root" 2>/dev/null; then
    for t in "${targets[@]}"; do
      rm -rf -- "$t" 2>/dev/null || true
    done
    _SBX_RB_LAST_WIPE="sync"
    return 0
  fi

  local idx=0 moved_any=0
  for t in "${targets[@]}"; do
    if mv -- "$t" "$trash_root/${idx}_$(basename -- "$t")" 2>/dev/null; then
      moved_any=1
    else
      rm -rf -- "$t" 2>/dev/null || true
    fi
    idx=$((idx + 1))
  done

  if [ "$moved_any" = "1" ]; then
    _SBX_RB_LAST_TRASH="$trash_root"
    _SBX_RB_LAST_WIPE="async"
  else
    rmdir "$trash_root" 2>/dev/null || rm -rf -- "$trash_root" 2>/dev/null || true
    _SBX_RB_LAST_WIPE="sync"
  fi
}

_sbx_reap_trash_dir() {
  local trash_root="${1:-}"
  [ -n "$trash_root" ] && [ -e "$trash_root" ] || return 0
  local -a _sbx_bg_cmd=()
  _sbx_bg_prefix_init
  # Close lock/FIFO FDs (3, 8, 9) and stdio so background rm never holds flock or blocks streams.
  (
    cd / 2>/dev/null || true
    _sbx_run_bg 1 rm -rf -- "$trash_root" 2>/dev/null || rm -rf -- "$trash_root" 2>/dev/null || true
  ) 3>&- 8>&- 9>&- </dev/null >/dev/null 2>&1 &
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
  local upper="$1" work="$2" probe_dir="${RUN_DIR}/sbx-ovl-probe-$$" rc=1
  mkdir -p "$probe_dir" || return 1
  if mount -t overlay overlay -o "lowerdir=/,upperdir=${upper},workdir=${work}" "$probe_dir" >/dev/null 2>&1; then
    umount "$probe_dir" >/dev/null 2>&1 && rc=0 || umount -l "$probe_dir" >/dev/null 2>&1 || true
  fi
  rmdir "$probe_dir" 2>/dev/null || true
  _sbx_empty_dir "$work"
  return "$rc"
}

_sbx_init_disk() {
  local gib="${1:-30}" backing="${SBX_DISK_BACKING_DIR:-/sbx-disk-backing}"
  local img="${backing}/disk.img"
  mkdir -p "$DISK" "$ROOT" "$RUN_DIR" || return 1

  if [ ! -d "$backing" ]; then
    [ -s "${RUN_DIR}/sbx-disk-fs" ] || printf '%s\n' "ext4" > "${RUN_DIR}/sbx-disk-fs"
    _sbx_refresh_disk_vars
    _sbx_clean_stale_rb_trash
    mkdir -p "$UPPER_DIR" "$WORK_DIR" "$DOCKER_DIR" || return 1
    return 0
  fi

  _sbx_try_loop_fs() {
    local fs="$1" mopts="$2" prep="$3" mkfs_cmd="$4"
    rm -f "$img" 2>/dev/null || true
    if truncate -s "${gib}G" "$img" 2>/dev/null && eval "$mkfs_cmd" && mount -o "$mopts" "$img" "$DISK" 2>/dev/null; then
      if eval "$prep"; then
        printf '%s\n' "$fs" > "${RUN_DIR}/sbx-disk-fs"
        _sbx_refresh_disk_vars
        return 0
      fi
      umount "$DISK" 2>/dev/null || umount -l "$DISK" 2>/dev/null || true
    fi
    rm -f "$img" 2>/dev/null || true
    return 1
  }

  if _sbx_has_loop_dev; then
    local mkfs_xfs mkfs_ext4
    mkfs_xfs=$(_sbx_find_bin mkfs.xfs || true)
    if [ -n "$mkfs_xfs" ] && _sbx_kernel_has_fs xfs; then
      _sbx_try_loop_fs xfs "loop,noatime" \
        'mkdir -p "$DISK/upper" "$DISK/work" "$DISK/docker" && _sbx_smoke_test_overlay "$DISK/upper" "$DISK/work"' \
        '"$mkfs_xfs" -q -f -K -m reflink=1,crc=1 "$img" >/dev/null 2>&1' \
        && return 0
    fi
    mkfs_ext4=$(_sbx_find_mkfs || true)
    if [ -n "$mkfs_ext4" ]; then
      _sbx_try_loop_fs ext4 "loop,noatime" \
        'mkdir -p "$DISK/upper" "$DISK/work" "$DISK/docker" && _sbx_smoke_test_overlay "$DISK/upper" "$DISK/work"' \
        '"$mkfs_ext4" -q -F -m 0 -E lazy_itable_init=1,lazy_journal_init=1,nodiscard -O ^has_journal "$img" >/dev/null 2>&1' \
        && return 0
    fi
  fi

  # Tier C: bind mount fallback
  rm -f "$img" 2>/dev/null || true
  mount --bind "$backing" "$DISK" || return 1
  printf '%s\n' "bind" > "${RUN_DIR}/sbx-disk-fs"
  _sbx_refresh_disk_vars
  _sbx_clean_stale_rb_trash
  mkdir -p "$UPPER_DIR" "$WORK_DIR" "$DOCKER_DIR" || return 1
}

_sbx_disk_free_pct() {
  local dir="$1" pct
  [ -n "${SBX_TEST_DISK_FREE_PCT:-}" ] && { echo "$SBX_TEST_DISK_FREE_PCT"; return 0; }
  pct=$(df -Pk "$dir" 2>/dev/null | awk 'NR==2 && $2 > 0 { printf "%d", ($4 * 100) / $2 }')
  [[ "$pct" =~ ^[0-9]+$ ]] && echo "$pct" || echo "100"
}

_sbx_delete_local_snapshot() {
  local snap_dir="${1:-}"
  [ -n "$snap_dir" ] && [ -e "$snap_dir" ] || return 0
  rm -rf "$snap_dir" 2>/dev/null || true
}

_sbx_prune_local_snapshots() {
  local max_keep="${1:-${SBX_LOCAL_COW_SNAPSHOTS:-3}}" min_free="${SBX_LOCAL_COW_MIN_FREE_PCT:-20}"
  local snaps_root="$DISK/.snapshots" entry
  [ -d "$snaps_root" ] || return 0
  local -a entries=()
  while IFS= read -r entry; do
    [ -n "$entry" ] && entries+=("$entry")
  done < <(ls -1tr "$snaps_root" 2>/dev/null || true)

  local total="${#entries[@]}" idx=0 free_pct
  free_pct=$(_sbx_disk_free_pct "$DISK")
  while [ "$idx" -lt "$total" ]; do
    [ "$((total - idx))" -le "$max_keep" ] && [ "$free_pct" -ge "$min_free" ] && break
    _sbx_delete_local_snapshot "${snaps_root}/${entries[$idx]}"
    idx=$((idx + 1))
    free_pct=$(_sbx_disk_free_pct "$DISK")
  done
  [ "$free_pct" -lt "$min_free" ] && _sbx_clean_stale_rb_trash
}

_sbx_extract_base_id() {
  local agent_py
  agent_py=$(_sbx_runtime_file agent.py)
  if command -v python3 >/dev/null 2>&1 && [ -f "$agent_py" ]; then
    python3 "$agent_py" --extract-base-id "${1:-}" "${2:-}" "${3:-}" 2>/dev/null || true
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
