#!/usr/bin/env bash
# Lazy sbx-nfs management, direct/cache/sidecar restore, disk-fit checks, and Tier-1/Tier-2 rollback.

_sbx_find_sbx_nfs() {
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

_sbx_nfs_available() {
  [ "${SBX_DISABLE_NFS:-0}" != "1" ] || return 1
  local proc_fs="${SBX_PROC_FILESYSTEMS:-/proc/filesystems}"
  [ -r "$proc_fs" ] && grep -qw nfs "$proc_fs" 2>/dev/null || return 1
  _sbx_find_sbx_nfs >/dev/null 2>&1
}

_sbx_lazy_backend() {
  local pref="${SBX_LAZY_BACKEND:-auto}"
  if [ "$pref" = "nfs" ] || [ "$pref" = "auto" ]; then
    _sbx_nfs_available && { printf 'nfs\n'; return 0; }
  fi
  return 1
}

_sbx_is_path_mounted() {
  local mp="${1%/}"
  [ -n "$mp" ] || return 1
  command -v mountpoint >/dev/null 2>&1 && mountpoint -q "$mp" 2>/dev/null && return 0
  [ -r /proc/mounts ] && awk -v m="$mp" '$2 == m { f=1; exit } END { exit !f }' /proc/mounts 2>/dev/null
}

_sbx_lazy_ctrl() {
  local endpoint="$1" body="${2-}"
  [ -S "$LAZY_CTRL_SOCK" ] && command -v curl >/dev/null 2>&1 || return 1
  if [ -n "$body" ]; then
    printf '%s' "$body" | curl -fsS --unix-socket "$LAZY_CTRL_SOCK" -X POST -H "Content-Type: application/json" --data-binary @- "http://localhost/${endpoint#/}" >/dev/null 2>&1
  else
    curl -fsS --unix-socket "$LAZY_CTRL_SOCK" -X POST -H "Content-Type: application/json" -d '{}' "http://localhost/${endpoint#/}" >/dev/null 2>&1
  fi
}

_sbx_sync_lazy_layers_json() {
  local direct_json="$1" snap_url="${2:-}" tok_file="${3:-}" keep_existing="${4:-0}" layer_bin=""
  layer_bin=$(_sbx_layer_bin 2>/dev/null || true)
  [ -n "$direct_json" ] && [ -s "$direct_json" ] && [ -n "$layer_bin" ] && [ -x "$layer_bin" ] || return 1
  local -a args=(restore --sync-lazy --direct-json "$direct_json" --out "$LAZY_LAYERS_FILE")
  [ -n "$snap_url" ] && args+=(--snap-url "$snap_url")
  [ -n "$tok_file" ] && args+=(--token-file "$tok_file")
  [ "$keep_existing" = "1" ] && args+=(--keep-existing)
  "$layer_bin" "${args[@]}"
}

_sbx_ensure_lazy_daemon() {
  local backend sbx_nfs_bin existing_pid
  backend=$(_sbx_lazy_backend 2>/dev/null || true)
  [ "$backend" = "nfs" ] || return 1
  sbx_nfs_bin=$(_sbx_find_sbx_nfs || true)
  [ -n "$sbx_nfs_bin" ] || return 1
  if [ -s "$LAZY_DAEMON_PID_FILE" ]; then
    existing_pid=$(cat "$LAZY_DAEMON_PID_FILE" 2>/dev/null || true)
    if _sbx_pid_alive "$existing_pid" && [ -S "$LAZY_CTRL_SOCK" ] && [ -s "$LAZY_DAEMON_PORT_FILE" ]; then
      if [ -s "$LAZY_LAYERS_FILE" ] && ! _sbx_lazy_ctrl reload; then
        kill -HUP "$existing_pid" 2>/dev/null || true
      fi
      cat "$LAZY_DAEMON_PORT_FILE" 2>/dev/null || true
      return 0
    fi
  fi
  rm -f "$LAZY_DAEMON_PID_FILE" "$LAZY_DAEMON_PORT_FILE" "$LAZY_CTRL_SOCK" 2>/dev/null || true
  mkdir -p "$LAZY_ROOT" 2>/dev/null || true
  "$sbx_nfs_bin" daemon --control-sock "$LAZY_CTRL_SOCK" --config-file "$LAZY_LAYERS_FILE" --port-file "$LAZY_DAEMON_PORT_FILE" --pid-file "$LAZY_DAEMON_PID_FILE" --daemon 7<&- 8>&- || return 1
  [ -s "$LAZY_DAEMON_PORT_FILE" ] || return 1
  cat "$LAZY_DAEMON_PORT_FILE" 2>/dev/null || true
}

_sbx_pid_alive() {
  local p="${1:-}" st rest
  [ -n "$p" ] && [[ "$p" =~ ^[0-9]+$ ]] && [ "$p" -gt 1 ] && kill -0 "$p" 2>/dev/null || return 1
  if [ -r "/proc/${p}/stat" ]; then
    IFS= read -r st < "/proc/${p}/stat" 2>/dev/null || return 1
    rest="${st##*) }"
    case "${rest%% *}" in ""|Z|X) return 1 ;; esac
  fi
  return 0
}

_sbx_is_lazy_mp_live() {
  local mp="${1:-}"
  [ -n "$mp" ] || return 1
  case "$mp" in
    "${LAZY_ROOT}/"*)
      _sbx_is_path_mounted "$mp" && return 0
      _sbx_is_path_mounted "$LAZY_ROOT" && [ -d "$mp" ]
      ;;
    *) _sbx_is_path_mounted "$mp" ;;
  esac
}

_sbx_lazy_base_alive() {
  [ -s "${RUN_DIR}/sbx-base-lazy-mount" ] && [ -s "$LAZY_PIDS_FILE" ] || return 1
  local mp lp lmp lb
  mp=$(cat "${RUN_DIR}/sbx-base-lazy-mount" 2>/dev/null || true)
  _sbx_is_lazy_mp_live "$mp" || return 1
  while IFS='|' read -r lp lmp lb; do
    if [ "${lb:-0}" = "1" ] && [ "${lmp%/}" = "${mp%/}" ] && _sbx_pid_alive "$lp"; then
      return 0
    fi
  done < "$LAZY_PIDS_FILE"
  return 1
}

_sbx_hup_lazy_mounts() {
  local sn_url="" ppid=""
  [ -s "$LAZY_DAEMON_PID_FILE" ] || return 0
  if [ -s "${SNAPSHOT_DIR}/direct-restore.json" ]; then
    sn_url=$(cat "${NITRO_DIR}/snapshot-url" 2>/dev/null || true)
    _sbx_sync_lazy_layers_json "${SNAPSHOT_DIR}/direct-restore.json" "$sn_url" "${SNAPSHOT_DIR}/token" 1 >/dev/null 2>&1 || true
  fi
  ppid=$(cat "$LAZY_DAEMON_PID_FILE" 2>/dev/null || true)
  _sbx_pid_alive "$ppid" && kill -HUP "$ppid" 2>/dev/null || true
}

_sbx_umount_lazy_mounts() {
  local skip_base="${1:-0}" lp lmp lb idx pid mp ib
  local -a pids=() mps=() is_bases=() kept=()
  if [ -s "$LAZY_PIDS_FILE" ]; then
    while IFS='|' read -r lp lmp lb; do
      [ -n "$lmp" ] || continue
      pids+=("$lp"); mps+=("$lmp"); is_bases+=("${lb:-0}")
    done < "$LAZY_PIDS_FILE"
  fi
  for (( idx=${#mps[@]}-1; idx>=0; idx-- )); do
    pid="${pids[$idx]}"; mp="${mps[$idx]}"; ib="${is_bases[$idx]}"
    if [ "$skip_base" = "1" ] && [ "$ib" = "1" ]; then
      kept=("${pid}|${mp}|${ib}" ${kept[@]+"${kept[@]}"})
      continue
    fi
    case "$mp" in
      "${LAZY_ROOT}/"*)
        _sbx_lazy_ctrl unmount-part "{\"mountpoint\":\"/${mp##*/}\"}" || true
        _sbx_is_path_mounted "$mp" && { umount "$mp" >/dev/null 2>&1 || umount -l "$mp" >/dev/null 2>&1 || true; }
        continue
        ;;
    esac
    local tries um_ok=0
    for tries in 1 2 3 4 5 6 7 8 9 10; do
      ! _sbx_is_path_mounted "$mp" || umount "$mp" >/dev/null 2>&1 && { um_ok=1; break; }
      sleep 0.05
    done
    [ "$um_ok" != "1" ] && [ -n "$pid" ] && ! _sbx_pid_alive "$pid" && { umount -l "$mp" >/dev/null 2>&1 || true; }
    _sbx_pid_alive "$pid" && _sbx_kill_grace "$pid" 20 0.02
    [ "$um_ok" != "1" ] && _sbx_is_path_mounted "$mp" && { umount "$mp" >/dev/null 2>&1 || umount -l "$mp" >/dev/null 2>&1 || true; }
  done
  if [ "${#kept[@]}" -gt 0 ]; then
    printf '%s\n' "${kept[@]}" > "$LAZY_PIDS_FILE"
  else
    rm -f "$LAZY_PIDS_FILE" 2>/dev/null || true
  fi
  if [ "$skip_base" != "1" ]; then
    _sbx_lazy_ctrl shutdown || true
    if [ -s "$LAZY_DAEMON_PID_FILE" ]; then
      local ppid ptry=0
      ppid=$(cat "$LAZY_DAEMON_PID_FILE" 2>/dev/null || true)
      while _sbx_pid_alive "$ppid" && [ "$ptry" -lt 10 ]; do sleep 0.02; ptry=$((ptry + 1)); done
      _sbx_pid_alive "$ppid" && _sbx_kill_grace "$ppid" 20 0.02
    fi
    _sbx_is_path_mounted "$LAZY_ROOT" && { umount "$LAZY_ROOT" >/dev/null 2>&1 || umount -l "$LAZY_ROOT" >/dev/null 2>&1 || true; }
    rm -f "${RUN_DIR}/sbx-base-lazy-mount" "$LAZY_DAEMON_PID_FILE" "$LAZY_DAEMON_PORT_FILE" "$LAZY_LAYERS_FILE" "$LAZY_CTRL_SOCK" 2>/dev/null || true
  fi
  rm -rf "$DISK/lazy-fallback" 2>/dev/null || true
  rm -f "${RUN_DIR}/sbx-lazy-overlay-mounts" "${RUN_DIR}/sbx-lazy-mounted.names" "${RUN_DIR}"/sbx-lazy-*.pid "${RUN_DIR}"/sbx-lazy-*.mode 2>/dev/null || true
}

_sbx_mount_datasets() {
  local ds_file="${SNAPSHOT_DIR}/dataset-mounts.json"
  [ -s "$ds_file" ] || return 0
  command -v python3 >/dev/null 2>&1 || die "python3 required to mount .rafs datasets"
  _sbx_ensure_lazy_daemon >/dev/null || die "sbx-nfs daemon unavailable for .rafs dataset mounts"
  local req_json
  while IFS= read -r mp; do
    [ -n "$mp" ] && mkdir -p "$mp" || true
  done < <(python3 - "$ds_file" <<'PY'
import json, sys
for item in json.load(open(sys.argv[1], "r", encoding="utf-8")):
    if item.get("mount"):
        print(item["mount"])
PY
)
  req_json=$(python3 - "$ds_file" <<'PY'
import json, sys
items = json.load(open(sys.argv[1], "r", encoding="utf-8"))
layers = []
for item in items:
    layer = {"url": item["url"]}
    if item.get("fallback_url"):
        layer["fallback_url"] = item["fallback_url"]
    layers.append({
        "part": item["part"],
        "mount": item["mount"],
        "cache_dir": item.get("cache_dir", ""),
        **layer,
    })
print(json.dumps({"keep_existing": True, "layers": layers}))
PY
) || die "invalid dataset-mounts.json"
  _sbx_lazy_ctrl mount-stack "$req_json" || die "sbx-nfs mount-stack failed for .rafs dataset mounts"
  local rec_file="${RUN_DIR}/sbx-dataset-mounts"
  : > "$rec_file"
  while IFS=$'\t' read -r src dst; do
    [ -n "$src" ] && [ -n "$dst" ] || continue
    local full="${ROOT}${dst}"
    mkdir -p "$full" || die "failed to create dataset mountpoint ${dst}"
    mount --bind "$src" "$full" || die "failed to bind-mount dataset at ${dst}"
    mount -o remount,ro,bind "$full" || die "failed to mark dataset read-only at ${dst}"
    printf '%s\n' "$full" >> "$rec_file"
  done < <(python3 - "$ds_file" <<'PY'
import json, sys
for item in json.load(open(sys.argv[1], "r", encoding="utf-8")):
    print(f"{item['mount']}\t{item['target']}")
PY
)
}

_sbx_umount_datasets() {
  local rec_file="${RUN_DIR}/sbx-dataset-mounts"
  [ -s "$rec_file" ] || return 0
  local mp
  while IFS= read -r mp; do
    [ -n "$mp" ] || continue
    umount "$mp" 2>/dev/null || umount -l "$mp" 2>/dev/null || true
  done < <(tac "$rec_file" 2>/dev/null || cat "$rec_file")
  rm -f "$rec_file" 2>/dev/null || true
}

_sbx_build_lowerdir() {
  local -a ovls=() parts=()
  local omp i base_lazy="" joined="" part
  if [ -s "${RUN_DIR}/sbx-lazy-overlay-mounts" ]; then
    while IFS= read -r omp; do
      [ -n "$omp" ] && [ -d "$omp" ] && ovls+=("$omp")
    done < "${RUN_DIR}/sbx-lazy-overlay-mounts"
  fi
  for (( i=${#ovls[@]}-1; i>=0; i-- )); do parts+=("${ovls[$i]}"); done
  [ -s "${RUN_DIR}/sbx-base-lazy-mount" ] && base_lazy=$(cat "${RUN_DIR}/sbx-base-lazy-mount" 2>/dev/null || true)
  if [ -n "$base_lazy" ] && [ -d "$base_lazy" ]; then
    parts+=("$base_lazy")
  elif [ -d "$DISK/base/upper" ]; then
    parts+=("$DISK/base/upper")
  fi
  parts+=("/")
  for part in ${parts[@]+"${parts[@]}"}; do joined="${joined:+${joined}:}${part}"; done
  printf '%s\n' "$joined"
}

_sbx_direct_has_sync() {
  local direct_json="$1" lb="" rc=0
  [ -s "$direct_json" ] || return 1
  lb=$(_sbx_layer_bin 2>/dev/null || true)
  [ -n "$lb" ] && [ -x "$lb" ] || return 0
  "$lb" restore --has-sync --direct-json "$direct_json" 2>/dev/null || rc=$?
  [ "$rc" -eq 0 ] || [ "$rc" -ge 2 ]
}

_sbx_required_disk_bytes() {
  local direct_json="$1" restore_json="$2" layer_bin="${3:-$(_sbx_layer_bin 2>/dev/null || true)}" req_bytes="0" lazy_ok=0
  [ -n "$layer_bin" ] && [ -x "$layer_bin" ] && { [ -s "$direct_json" ] || [ -s "$restore_json" ]; } || { printf '0\n'; return 0; }
  _sbx_lazy_backend >/dev/null 2>&1 && lazy_ok=1
  local -a fit_args=(restore --check-fit --disk "$DISK" --backing "${SBX_DISK_BACKING_DIR:-/sbx-disk-backing}" --phase sync --print-bytes)
  [ -s "$direct_json" ] && fit_args+=(--direct-json "$direct_json")
  [ -s "$restore_json" ] && fit_args+=(--restore-json "$restore_json")
  [ "${SBX_SKIP_BASE_RESTORE:-0}" = "1" ] && fit_args+=(--skip-part base)
  [ "${SBX_SKIP_DOCKER_RESTORE:-0}" = "1" ] && fit_args+=(--skip-part docker)
  [ "$lazy_ok" -eq 1 ] && fit_args+=(--skip-rafs)
  req_bytes=$("$layer_bin" ${fit_args[@]+"${fit_args[@]}"} 2>/dev/null || echo "0")
  [[ "$req_bytes" =~ ^[0-9]+$ ]] && printf '%s\n' "$req_bytes" || printf '0\n'
}

_sbx_check_disk_fit() {
  local disk="$1" direct_json="$2" restore_json="$3" layer_bin="${4:-$(_sbx_layer_bin 2>/dev/null || true)}" lazy_ok=0
  [ -n "$layer_bin" ] && [ -x "$layer_bin" ] && { [ -s "$direct_json" ] || [ -s "$restore_json" ]; } || return 0
  _sbx_lazy_backend >/dev/null 2>&1 && lazy_ok=1
  local -a fit_args=(restore --check-fit --disk "$disk" --backing "${SBX_DISK_BACKING_DIR:-/sbx-disk-backing}" --phase sync)
  [ -s "$direct_json" ] && fit_args+=(--direct-json "$direct_json")
  [ -s "$restore_json" ] && fit_args+=(--restore-json "$restore_json")
  [ "${SBX_SKIP_BASE_RESTORE:-0}" = "1" ] && fit_args+=(--skip-part base)
  [ "${SBX_SKIP_DOCKER_RESTORE:-0}" = "1" ] && fit_args+=(--skip-part docker)
  [ "$lazy_ok" -eq 1 ] && fit_args+=(--skip-rafs)
  "$layer_bin" ${fit_args[@]+"${fit_args[@]}"}
}

_sbx_restore_err() {
  local rc="$1" msg="$2"
  [ "${SBX_RESTORE_RETURN_ON_ERR:-0}" = "1" ] && return "$rc" || die "$msg"
}

_sbx_restore_layers() {
  local disk="$1" restore_json="$2" snap_url="$3" token_file="$4" layer_bin="${5:-$(_sbx_layer_bin 2>/dev/null || true)}" direct_json="${6:-${SNAPSHOT_DIR}/direct-restore.json}"
  health_wait_ms=0; health_tries=0; restore_ms=0
  local t_restore rc=0
  [ -n "$layer_bin" ] && [ -x "$layer_bin" ] || { _sbx_restore_err 1 "sbx-nfs binary not found for restore"; return $?; }
  local -a args=(restore --disk "$disk" --run-dir "$RUN_DIR" --nitro-dir "$NITRO_DIR" --backing "${SBX_DISK_BACKING_DIR:-/sbx-disk-backing}" --phase sync)
  [ "$disk" = "$DISK" ] && { _sbx_refresh_disk_vars; args+=(--upper-parent "$UPPER_PARENT"); }
  [ -s "$direct_json" ] && args+=(--direct-json "$direct_json")
  [ -s "$restore_json" ] && args+=(--restore-json "$restore_json")
  [ -n "$snap_url" ] && args+=(--url "$snap_url")
  [ -n "$token_file" ] && args+=(--token-file "$token_file")
  [ "${SBX_SKIP_BASE_RESTORE:-0}" = "1" ] && args+=(--skip-part base)
  [ "${SBX_SKIP_DELTA_RESTORE:-0}" = "1" ] && args+=(--skip-part delta)
  [ "${SBX_SKIP_DOCKER_RESTORE:-0}" = "1" ] && args+=(--skip-part docker)

  t_restore=$(_sbx_now_ms)
  "$layer_bin" "${args[@]}" || rc=$?
  [ "$rc" -eq 28 ] && { _sbx_restore_err 28 "snapshot does not fit on sandbox disk (raise [nitro] disk_gib)"; return $?; }
  [ "$rc" -eq 0 ] || { _sbx_restore_err 1 "could not restore snapshot from S3"; return $?; }
  restore_ms=$(( $(_sbx_now_ms) - t_restore ))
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

_sbx_atomic_stage_file() {
  local src="$1" dst="$2" mode="${3:-}"
  local tmp="${dst%/*}/.${dst##*/}.tmp.$$"
  cp -f "$src" "$tmp" 2>/dev/null || { rm -f "$tmp" 2>/dev/null; return 1; }
  [ -n "$mode" ] && { chmod "$mode" "$tmp" 2>/dev/null || { rm -f "$tmp" 2>/dev/null; return 1; }; }
  mv -f "$tmp" "$dst" || { rm -f "$tmp" 2>/dev/null; return 1; }
}

_sbx_do_rollback() {
  local t_rb_start stage_dir="${RUN_DIR}/sbx-rollback-stage"
  t_rb_start=$(_sbx_now_ms)
  [ "$_sbx_term_requested" = "1" ] && { _sbx_rollback_fail "pod terminating"; return 1; }
  [ -w "$NITRO_DIR" ] && [ -w "$SNAPSHOT_DIR" ] || { _sbx_rollback_fail "read-only nitro or snapshot mount"; return 1; }
  rm -f "$READY" "${RUN_DIR}/sbx-rollback-failed" "${RUN_DIR}/sbx-standby-premounted" 2>/dev/null || true
  [ -d "$stage_dir" ] || { _sbx_rollback_fail "missing stage directory"; return 1; }
  _sbx_lock_acquire "${SBX_ROLLBACK_LOCK_WAIT:-240}" || { _sbx_rollback_fail "disk lock timeout"; return 1; }

  # 1. Stop all processes inside $ROOT (SIGTERM -> 2s -> SIGKILL).
  _sbx_stop_guest_pids "${child:-}"

  # 2. Unmount $ROOT and nested bind mounts strictly (NO lazy umount; abort on EBUSY).
  _sbx_umount_datasets || true
  local um_try=0 um_ok=0
  while [ "$um_try" -lt 10 ]; do
    _sbx_umount_root_strict && { um_ok=1; break; }
    sleep 0.05; um_try=$((um_try + 1))
  done
  [ "$um_ok" = "1" ] || { _sbx_rollback_fail "umount root busy"; return 1; }

  # 3. Restore via Tier-1 CoW or Tier-2 direct/cache restore.
  local snap_key_id="" target_base_id="" target_docker_digest="" has_base="0" has_delta="0" has_docker="0"
  local cow_base_id="" cow_kind="" has_cow_meta="0" stage_base_id="" has_rb_base_id="0"
  local agent_py
  agent_py=$(_sbx_agent_py)
  if [ -f "${stage_dir}/rollback-meta.json" ] && command -v python3 >/dev/null 2>&1 && [ -f "$agent_py" ]; then
    eval "$(python3 "$agent_py" --rollback-meta "${stage_dir}/rollback-meta.json" "$DISK/.snapshots" "${stage_dir}/direct-restore.json" "${stage_dir}/restore-meta.json" 2>/dev/null || true)"
  fi
  case "$snap_key_id" in ""|"."|".."|.*|*/*) snap_key_id="" ;; esac

  _sbx_refresh_disk_vars
  local disk_base_id="" tier1_ok=0 rollback_tier="tier2_full" rb_wipe_mode="none" tier1_mode=""
  disk_base_id=$(cat "$DISK/.base-id" 2>/dev/null || true)
  local cow_dir="$DISK/.snapshots/${snap_key_id}"

  if [ "$has_cow_meta" = "1" ] && [ -n "$snap_key_id" ] && [ -d "$cow_dir" ]; then
    if [ -n "$disk_base_id" ] && [ "$cow_kind" != "base" ] && [ "$target_base_id" = "$disk_base_id" ] && [ "$cow_base_id" = "$disk_base_id" ] && [ -d "$DISK/base/upper" ]; then
      tier1_mode="delta"
    elif [ "$cow_kind" = "base" ] && [ -z "$cow_base_id" ] && [ "$target_base_id" = "$snap_key_id" ]; then
      tier1_mode="promote_base"
    fi
    if [ -n "$tier1_mode" ] && { [ "$has_docker" != "1" ] || [ -d "$cow_dir/docker" ]; }; then
      local t1_upper_ok=0 t1_docker_ok=0
      if [ "$DISK_FS" = "xfs" ] && [ -d "$cow_dir/upper" ]; then
        local rb_xfs_trash=""
        if [ "$tier1_mode" = "delta" ]; then
          _sbx_async_trash_dir "$UPPER_DIR" "$WORK_DIR"; rb_wipe_mode="$_SBX_RB_LAST_WIPE"; rb_xfs_trash="$_SBX_RB_LAST_TRASH"
          cp -a --reflink=always "$cow_dir/upper" "$UPPER_DIR" >/dev/null 2>&1 && mkdir -p "$WORK_DIR" && t1_upper_ok=1
        else
          _sbx_async_trash_dir "$DISK/base" "$UPPER_DIR" "$WORK_DIR"; rb_wipe_mode="$_SBX_RB_LAST_WIPE"; rb_xfs_trash="$_SBX_RB_LAST_TRASH"
          mkdir -p "$DISK/base"
          if cp -a --reflink=always "$cow_dir/upper" "$DISK/base/upper" >/dev/null 2>&1; then
            mkdir -p "$UPPER_DIR" "$WORK_DIR"
            printf '%s\n' "$target_base_id" > "$DISK/.base-id" 2>/dev/null || true; t1_upper_ok=1
          else
            rm -rf "$DISK/base" "$DISK/.base-id" 2>/dev/null || true
            disk_base_id=""
          fi
        fi
        _sbx_reap_trash_dir "$rb_xfs_trash"
        if [ "$t1_upper_ok" = "1" ]; then
          if [ -d "$cow_dir/docker" ]; then
            _sbx_async_trash_dir "$DOCKER_DIR"; [ "$rb_wipe_mode" = "none" ] && rb_wipe_mode="$_SBX_RB_LAST_WIPE"
            local rb_xfs_dk_trash="$_SBX_RB_LAST_TRASH"
            cp -a --reflink=always "$cow_dir/docker" "$DOCKER_DIR" >/dev/null 2>&1 && t1_docker_ok=1
            _sbx_reap_trash_dir "$rb_xfs_dk_trash"
          else
            _sbx_empty_dir "$DOCKER_DIR"; t1_docker_ok=1
          fi
        fi
        [ "$t1_upper_ok" = "1" ] && [ "$t1_docker_ok" = "1" ] && { tier1_ok=1; rollback_tier="tier1_xfs"; }
      fi
    fi
  fi

  if [ "$tier1_ok" != "1" ]; then
    local same_base=0 same_docker=0 cur_docker_digest="" rb_layer_bin=""
    rb_layer_bin=$(_sbx_layer_bin 2>/dev/null || true)
    if [ -n "$target_base_id" ] && [ "$target_base_id" = "$disk_base_id" ] && { [ -d "$DISK/base/upper" ] || _sbx_lazy_base_alive; }; then
      same_base=1
    fi
    if [ "$has_docker" = "1" ] && [ -n "$target_docker_digest" ] && [ -d "$DOCKER_DIR" ]; then
      [ -n "$rb_layer_bin" ] && cur_docker_digest=$("$rb_layer_bin" snapshot --docker-digest "$DOCKER_DIR" 2>/dev/null || true)
      [ -n "$cur_docker_digest" ] && [ "$cur_docker_digest" = "$target_docker_digest" ] && same_docker=1
    fi
    _sbx_umount_lazy_mounts "$same_base"

    local stage_direct="${stage_dir}/direct-restore.json" stage_restore="${stage_dir}/restore.json"
    local stage_tok="${stage_dir}/token" stage_url=""
    [ -s "$stage_tok" ] || stage_tok="${SNAPSHOT_DIR}/token"
    [ -s "${stage_dir}/snapshot-url" ] && stage_url=$(cat "${stage_dir}/snapshot-url" 2>/dev/null || true)
    [ -n "$stage_url" ] || stage_url=$(cat "${NITRO_DIR}/snapshot-url" 2>/dev/null || true)

    local -a trash_targets=("$UPPER_DIR" "$WORK_DIR")
    local clear_docker=0
    [ "$same_base" != "1" ] && { { [ -e "$DISK/base" ] || [ -L "$DISK/base" ]; } && trash_targets+=("$DISK/base"); rm -f "$DISK/.base-id" 2>/dev/null || true; }
    if [ "$same_docker" != "1" ]; then
      if [ -d "$DOCKER_DIR" ] && [ -n "$(ls -A "$DOCKER_DIR" 2>/dev/null)" ]; then trash_targets+=("$DOCKER_DIR"); clear_docker=1
      elif [ ! -d "$DOCKER_DIR" ]; then clear_docker=1; fi
    fi
    local rb_async_wipe="${SBX_ROLLBACK_ASYNC_WIPE:-1}" rb_req_bytes="0" rb_avail_bytes=""
    if [ "$rb_async_wipe" = "1" ] && { [ -s "$stage_direct" ] || [ -s "$stage_restore" ]; }; then
      rb_req_bytes=$(SBX_SKIP_BASE_RESTORE="$same_base" SBX_SKIP_DOCKER_RESTORE="$same_docker" _sbx_required_disk_bytes "$stage_direct" "$stage_restore" "$rb_layer_bin")
      if [ -n "${SBX_TEST_DISK_FREE_KB:-}" ] && [[ "$SBX_TEST_DISK_FREE_KB" =~ ^[0-9]+$ ]]; then
        rb_avail_bytes=$(( SBX_TEST_DISK_FREE_KB * 1024 ))
      else
        rb_avail_bytes=$(_sbx_min_avail_bytes "$DISK" || true)
      fi
      if [[ "${rb_req_bytes:-0}" =~ ^[0-9]+$ ]] && [ "$rb_req_bytes" -gt 0 ] 2>/dev/null \
        && [[ "${rb_avail_bytes:-}" =~ ^[0-9]+$ ]] && [ "$rb_avail_bytes" -lt "$rb_req_bytes" ] 2>/dev/null; then
        rb_async_wipe=0
      fi
    fi
    SBX_ROLLBACK_ASYNC_WIPE="$rb_async_wipe" _sbx_async_trash_dir "${trash_targets[@]}"
    [ "$rb_wipe_mode" = "none" ] && rb_wipe_mode="$_SBX_RB_LAST_WIPE"
    local rb_t2_trash="$_SBX_RB_LAST_TRASH"
    mkdir -p "$UPPER_DIR" "$WORK_DIR"
    [ "$clear_docker" = "1" ] && mkdir -p "$DOCKER_DIR"
    [ "$same_base" != "1" ] && _sbx_prune_local_snapshots 0
    _sbx_reap_trash_dir "$rb_t2_trash"

    if [ -s "$stage_direct" ] || [ -s "$stage_restore" ]; then
      SBX_SKIP_BASE_RESTORE="$same_base" SBX_SKIP_DOCKER_RESTORE="$same_docker" SBX_RESTORE_RETURN_ON_ERR=1 \
        _sbx_restore_layers "$DISK" "$stage_restore" "$stage_url" "$stage_tok" "$rb_layer_bin" "$stage_direct" \
        || { _sbx_rollback_fail "restore layers failed"; return 1; }
    fi
    if [ "$has_rb_base_id" = "1" ]; then
      if [ -n "$stage_base_id" ]; then printf '%s\n' "$stage_base_id" > "$DISK/.base-id" 2>/dev/null || true
      elif [ ! -d "$DISK/base/upper" ] && ! _sbx_lazy_base_alive; then rm -f "$DISK/.base-id" 2>/dev/null || true; fi
    else
      _sbx_record_base_id "$stage_direct" "${stage_dir}/restore-meta.json" "$target_base_id"
    fi
    rollback_tier=$([ "$same_base" = "1" ] && echo tier2_same_base || echo tier2_full)
  fi

  # 4. Promote staged metadata, tokens, env, command, and guest bundle atomically.
  [ -f "${stage_dir}/direct-restore.json" ] && { _sbx_atomic_stage_file "${stage_dir}/direct-restore.json" "${SNAPSHOT_DIR}/direct-restore.json" 400 || { _sbx_rollback_fail "failed updating direct-restore.json"; return 1; }; }
  [ -s "${stage_dir}/token" ] && { _sbx_atomic_stage_file "${stage_dir}/token" "${SNAPSHOT_DIR}/token" 400 || { _sbx_rollback_fail "failed updating snapshot token"; return 1; }; }
  local nf
  for nf in restore.json restore-meta.json exit-id snapshot-url restore-compression snapshot-format hosts egress-ca.crt egress-ca.hash timeout-seconds; do
    [ -f "${stage_dir}/${nf}" ] && { _sbx_atomic_stage_file "${stage_dir}/${nf}" "${NITRO_DIR}/${nf}" || { _sbx_rollback_fail "failed updating $nf"; return 1; }; }
  done
  _sbx_hup_lazy_mounts
  if [ "$tier1_ok" = "1" ] && [ "${tier1_mode:-}" = "delta" ] && _sbx_direct_has_sync "${SNAPSHOT_DIR}/direct-restore.json"; then
    local custom_rc=0 lb_custom=""
    lb_custom=$(_sbx_layer_bin 2>/dev/null || true)
    if [ -n "$lb_custom" ] && [ -x "$lb_custom" ]; then
      "$lb_custom" restore --disk "$DISK" --direct-json "${SNAPSHOT_DIR}/direct-restore.json" \
        --url "$(cat "${NITRO_DIR}/snapshot-url" 2>/dev/null || true)" --token-file "${SNAPSHOT_DIR}/token" \
        --run-dir "$RUN_DIR" --nitro-dir "$NITRO_DIR" --backing "${SBX_DISK_BACKING_DIR:-/sbx-disk-backing}" \
        --upper-parent "$UPPER_PARENT" --phase sync --skip-part base --skip-part delta --skip-part docker || custom_rc=$?
    else
      custom_rc=1
    fi
    [ "$custom_rc" -eq 0 ] || { _sbx_rollback_fail "custom layer restore failed"; return 1; }
  fi
  for nf in sbx-claim-env.sh sbx-claim-env.json sbx-claim-command.json; do
    [ -f "${stage_dir}/${nf}" ] && { chmod 600 "${stage_dir}/${nf}" 2>/dev/null || true; mv -f "${stage_dir}/${nf}" "${RUN_DIR}/${nf}"; }
  done
  [ ! -f "${RUN_DIR}/sbx-claim-env.json" ] && [ -f "${stage_dir}/sbx-claim-env.sh" ] && rm -f "${RUN_DIR}/sbx-claim-env.json" 2>/dev/null || true
  if [ -e "${stage_dir}/sbx-bundle-ready" ]; then
    rm -rf "${RUN_DIR}/sbx-bundle" "${RUN_DIR}/sbx-bundle-root" 2>/dev/null || true
    [ -d "${stage_dir}/sbx-bundle" ] && mv "${stage_dir}/sbx-bundle" "${RUN_DIR}/sbx-bundle"
    [ -d "${stage_dir}/sbx-bundle-root" ] && mv "${stage_dir}/sbx-bundle-root" "${RUN_DIR}/sbx-bundle-root"
    mv -f "${stage_dir}/sbx-bundle-ready" "${RUN_DIR}/sbx-bundle-ready"
  fi

  # 5. Remount $ROOT, install guest bundle, sync CA/hosts, mark $READY.
  _sbx_mount_root "$(_sbx_build_lowerdir)" || { _sbx_rollback_fail "mount root failed"; return 1; }
  _sbx_mount_datasets || { _sbx_rollback_fail "mount datasets failed"; return 1; }
  _sbx_bundle_installed=0
  _sbx_install_bundle || { _sbx_rollback_fail "install bundle failed"; return 1; }
  _sbx_sync_ca_and_hosts
  rm -rf "$stage_dir" "${RUN_DIR}/sbx-rollback-req" 2>/dev/null || true
  _sbx_lock_release
  : > "$READY"
  _sbx_timing "phase=rollback snap=${snap_key_id:-unknown} tier=$rollback_tier fs=$DISK_FS trash_wipe=$rb_wipe_mode total_ms=$(( $(_sbx_now_ms) - t_rb_start ))"
}
