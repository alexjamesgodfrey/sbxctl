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
  local direct_json="$1" snap_url="${2:-}" tok_file="${3:-}" keep_existing="${4:-0}" layer_py=""
  layer_py=$(_sbx_runtime_file layer.py)
  [ -n "$direct_json" ] && [ -s "$direct_json" ] && [ -f "$layer_py" ] && command -v python3 >/dev/null 2>&1 || return 1
  local -a args=(sync-lazy-layers --direct-json "$direct_json" --out "$LAZY_LAYERS_FILE")
  [ -n "$snap_url" ] && args+=(--snap-url "$snap_url")
  [ -n "$tok_file" ] && args+=(--token-file "$tok_file")
  [ "$keep_existing" = "1" ] && args+=(--keep-existing)
  python3 "$layer_py" "${args[@]}"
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
  "$sbx_nfs_bin" daemon --control-sock "$LAZY_CTRL_SOCK" --config-file "$LAZY_LAYERS_FILE" --port-file "$LAZY_DAEMON_PORT_FILE" --pid-file "$LAZY_DAEMON_PID_FILE" --daemon 8>&- || return 1
  [ -s "$LAZY_DAEMON_PORT_FILE" ] || return 1
  cat "$LAZY_DAEMON_PORT_FILE" 2>/dev/null || true
}

_sbx_mount_lazy_layer() {
  local part="$1" mountpoint="$2" primary_url="$3" fallback_url="${4:-}" toc_hint="${5:-0}" pid_file="$6" refresh_url="${7:-}" refresh_token_file="${8:-}"
  [ "$(_sbx_lazy_backend 2>/dev/null || true)" = "nfs" ] || return 1
  mkdir -p "$mountpoint" || return 1
  local toc_num=0 req_json=""
  [[ "${toc_hint:-0}" =~ ^[0-9]+$ ]] && toc_num="$toc_hint"
  [ -S "$LAZY_CTRL_SOCK" ] && command -v curl >/dev/null 2>&1 && command -v jq >/dev/null 2>&1 || return 1
  req_json=$(printf '%s\n' "$part" "$mountpoint" "$pid_file" "$primary_url" "$fallback_url" "$refresh_url" "$refresh_token_file" | jq -Rsc --argjson toc_hint "$toc_num" \
    'split("\n") | {keep_existing: true, layers: [{part: .[0], mount: .[1], pid_file: .[2], url: .[3], fallback_url: .[4], refresh_url: .[5], refresh_token_file: .[6], toc_hint: $toc_hint}]}') || return 1
  [ -n "$req_json" ] && _sbx_lazy_ctrl mount-stack "$req_json"
}

_sbx_copy_prefix_attrs() {
  local fb_root="$1" rel_prefix="$2" disk_dir="${3:-$DISK}"
  [ -n "$fb_root" ] && [ -n "$rel_prefix" ] || return 0
  _sbx_py layer.py copy-prefix-attrs "$fb_root" "$rel_prefix" "${LAZY_BASE_DIR}" "${disk_dir}/base/upper" 2>/dev/null || true
}

_sbx_pid_alive() {
  local p="${1:-}"
  [ -n "$p" ] && [[ "$p" =~ ^[0-9]+$ ]] && [ "$p" -gt 1 ] && kill -0 "$p" 2>/dev/null || return 1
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

_sbx_stream_cache_part() {
  local part="$1" cache_url="$2" comp="$3" size_bytes="$4" target_dir="$5" mode="${6:-cache}"
  local t_p0 total_p_ms rc connect_to="2" max_time="${SBX_RESTORE_MAX_TIME:-900}" speed_time="30"
  { [ "$mode" = "cache" ] || [ "$mode" = "pull_through" ]; } && connect_to="0.25"
  [ "$mode" = "pull_through" ] && speed_time="${SBX_PULL_THROUGH_SPEED_TIME:-180}"
  t_p0=$(_sbx_now_ms)
  mkdir -p "$target_dir"
  curl -fsS --connect-timeout "$connect_to" --speed-limit 1 --speed-time "$speed_time" --max-time "$max_time" "$cache_url" 2>/dev/null \
    | _sbx_decompress "$comp" | _sbx_tar_extract "$target_dir"
  rc=("${PIPESTATUS[@]}")
  [ "${rc[0]:-1}" -eq 0 ] && [ "${rc[1]:-1}" -eq 0 ] && [ "${rc[2]:-1}" -eq 0 ] || return 1
  total_p_ms=$(( $(_sbx_now_ms) - t_p0 ))
  _sbx_timing "phase=restore_part part=$part mode=$mode comp=$comp bytes=$size_bytes chunks=1 retries=0 fast=1 total_ms=$total_p_ms"
}

_sbx_safe_target_dir() {
  local base_dir="$1" raw_target="$2" layer_py=""
  if command -v python3 >/dev/null 2>&1; then
    layer_py=$(_sbx_runtime_file layer.py)
    if [ -f "$layer_py" ] && grep -q 'safe-target-dir' "$layer_py" 2>/dev/null; then
      python3 "$layer_py" safe-target-dir "$base_dir" "$raw_target"
      return $?
    fi
  fi
  if [ -z "$raw_target" ] || [ "$raw_target" = "/" ] || [ "$raw_target" = "." ]; then
    [ -d "$base_dir" ] && (CDPATH="" cd -P -- "$base_dir" 2>/dev/null && pwd -P) && return 0
    printf '%s\n' "${base_dir%/}"; return 0
  fi
  case "/$raw_target/" in *"../"*) return 1 ;; esac
  local rel="${raw_target#/}" cur seg
  cur=$( (cd "$base_dir" 2>/dev/null && pwd -P) || printf '%s\n' "${base_dir%/}" )
  local -a segs=()
  IFS='/' read -r -a segs <<< "$rel"
  for seg in ${segs[@]+"${segs[@]}"}; do
    [ -n "$seg" ] && [ "$seg" != "." ] || continue
    cur="${cur}/${seg}"
    [ -L "$cur" ] && return 1
  done
  printf '%s\n' "$cur"
}

_sbx_resolve_upper_vars() {
  local disk="$1"
  _sbx_res_upper_parent="$disk"
  _sbx_res_upper_dir="$disk/upper"
  if [ "$disk" = "$DISK" ]; then
    _sbx_refresh_disk_vars
    _sbx_res_upper_parent="$UPPER_PARENT"
    _sbx_res_upper_dir="$UPPER_DIR"
  fi
}

_sbx_finalize_base_docker() {
  local disk="$1" has_docker="$2" skip_base="$3"
  [ "$skip_base" != "1" ] && mkdir -p "$disk/base/upper"
  if [ "$has_docker" != "1" ] && [ "${SBX_SKIP_DOCKER_RESTORE:-0}" != "1" ] && [ -d "$disk/base/docker" ]; then
    [ -z "$(ls -A "$disk/docker" 2>/dev/null)" ] && _sbx_move_dir_contents "$disk/base/docker" "$disk/docker"
  fi
}

_sbx_direct_part() {
  local p="$1" c_url="$2" s_url="$3" w_url="$4" pt_url="$5" comp="$6" bytes="$7" target="$8" clean_dir="$9" layer_py="${10:-}" pull_through="${11:-0}"
  local tried_cache=0 back_dir="${SBX_DISK_BACKING_DIR:-/sbx-disk-backing}"
  if [ "$pull_through" = "1" ] && [ -n "$pt_url" ]; then
    tried_cache=1; _sbx_stream_cache_part "$p" "$pt_url" "$comp" "$bytes" "$target" "pull_through" && return 0
  elif [ -n "$c_url" ]; then
    tried_cache=1; _sbx_stream_cache_part "$p" "$c_url" "$comp" "$bytes" "$target" "cache" && return 0
  fi

  if [ "$tried_cache" -eq 1 ]; then
    local disk_full=0
    _sbx_any_disk_full "$target" "$DISK" "$back_dir" && disk_full=1
    _sbx_clean_dir_safe "$clean_dir" "$DISK"
    [ "$disk_full" -eq 1 ] && { echo "sbx: disk full while restoring $p (raise [nitro] disk_gib)" >&2; return 28; }
  fi

  if [ -n "$s_url" ]; then
    local range_thresh="${SBX_RANGE_THRESHOLD_BYTES:-16777216}"
    if [ "${bytes:-0}" -gt "$range_thresh" ] 2>/dev/null && [ -n "$layer_py" ] && [ -f "$layer_py" ] && command -v python3 >/dev/null 2>&1; then
      local -a lpy_args=(restore-url --url "$s_url" --compression "$comp" --target-dir "$target" --size-bytes "$bytes" --part "$p")
      [ -n "$clean_dir" ] && lpy_args+=(--owned-dir "$clean_dir")
      [ "$pull_through" != "1" ] && [ -n "$w_url" ] && lpy_args+=(--cache-warm-url "$w_url")
      local lrc=0
      python3 "$layer_py" ${lpy_args[@]+"${lpy_args[@]}"} || lrc=$?
      return "$lrc"
    fi
    if [ "$pull_through" != "1" ] && [ -n "$w_url" ]; then
      local warm_body
      warm_body=$(jq -cn --arg u "$s_url" '{url:$u}' 2>/dev/null || true)
      [ -n "$warm_body" ] && curl -s -X POST --connect-timeout 0.5 --max-time 2 -H "Content-Type: application/json" -d "$warm_body" "$w_url" </dev/null >/dev/null 2>&1 &
    fi
    _sbx_stream_cache_part "$p" "$s_url" "$comp" "$bytes" "$target" "direct_s3" && return 0
    if _sbx_any_disk_full "$target" "$DISK" "$back_dir"; then
      _sbx_clean_dir_safe "$clean_dir" "$DISK"
      echo "sbx: disk full while restoring $p (raise [nitro] disk_gib)" >&2
      return 28
    fi
  fi
  return 1
}

_SBX_JQ_SYNC_DEFS='
  def is_rafs: ((.format // "") == "rafs") or ((((.cacheUrl // "") + " " + (.s3Url // "")) | test("\\.rafs(\\?|$|\\s)")));
  def sync_layers:
    . as $root |
    ([($root.layers // [])[] | select((.phase // "sync") == "sync") | (.name // "")]) as $ln |
    [
      (["base","delta","docker"][] as $p | select($root[$p] != null and ($ln | index($p) | not)) | $root[$p] + {name:$p, phase:"sync"}),
      (($root.layers // [])[] | select((.phase // "sync") == "sync"))
    ];
'

_sbx_direct_has_sync() {
  local direct_json="$1"
  [ -s "$direct_json" ] || return 1
  if command -v jq >/dev/null 2>&1; then
    [ "$(jq -r "($_SBX_JQ_SYNC_DEFS sync_layers | length)" "$direct_json" 2>/dev/null || echo 0)" -gt 0 ] 2>/dev/null
    return $?
  fi
  _sbx_py layer.py direct-has-sync "$direct_json" 2>/dev/null
}

_sbx_parse_direct_layers() {
  jq -r "
    def qs(\$u; \$k): try (\$u | capture(\"[?&]\" + \$k + \"=(?<v>[^&]+)\") | .v) catch \"\";
    def build_pt(\$c; \$s; \$w; \$peer; \$pe; \$ps):
      if (\$c != \"\") and ((\$s != \"\") or (\$peer != \"\")) then
        \$c + (if (\$c | contains(\"?\")) then \"&\" else \"?\" end) + ([
          (if \$s != \"\" then \"origin=\" + (\$s|@uri), (qs(\$w;\"exp\") as \$e | if \$e!=\"\" then \"origin_exp=\"+(\$e|@uri) else empty end), (qs(\$w;\"sig\") as \$g | if \$g!=\"\" then \"origin_sig=\"+(\$g|@uri) else empty end) else empty end),
          (if \$peer != \"\" then \"peer=\" + (\$peer|@uri), (if \$pe!=\"\" then \"peer_exp=\"+(\$pe|@uri) else empty end), (if \$ps!=\"\" then \"peer_sig=\"+(\$ps|@uri) else empty end) else empty end)
        ] | join(\"&\"))
      else \"\" end;
    $_SBX_JQ_SYNC_DEFS
    (.pullThrough // false) as \$gp |
    sync_layers[] |
    (.cacheUrl // \"\") as \$c | (.s3Url // \"\") as \$s | (.cacheWarmUrl // \"\") as \$w |
    (.peerUrl // \"\") as \$pr | ((.peerExp // \"\") | tostring) as \$pe | (.peerSig // \"\") as \$ps |
    ((if has(\"pullThrough\") then .pullThrough else (\$gp or (\$pr != \"\")) end) | if . then \"1\" else \"0\" end) as \$pt |
    [(.name // \"\"), \$c, \$s, \$w, (if \$pt==\"1\" then build_pt(\$c;\$s;\$w;\$pr;\$pe;\$ps) else \"\" end),
     (.compression // \"zstd\"), ((.sizeBytes // 0) | tostring), (.targetDir // \"\"), \$pt,
     (if is_rafs then \"rafs\" else (.format // \"tar\") end), ((.tocSizeBytes // 0) | tostring),
     (.fallbackCacheUrl // \"\"), (.fallbackS3Url // \"\"), (.fallbackCompression // \"zstd\"), ((.fallbackSizeBytes // 0) | tostring)] | join(\"|\")
  " "$1" 2>/dev/null || true
}

_sbx_direct_restore() {
  local disk="$1" snap_url="$2" direct_json="$3" layer_py="${4:-$(_sbx_runtime_file layer.py)}"
  [ -s "$direct_json" ] && command -v curl >/dev/null 2>&1 && command -v jq >/dev/null 2>&1 || return 1

  local eff_snap_url="${snap_url:-}" eff_tok_file="${SNAPSHOT_DIR}/token"
  [ -z "$eff_snap_url" ] && [ -s "${NITRO_DIR}/snapshot-url" ] && eff_snap_url=$(cat "${NITRO_DIR}/snapshot-url" 2>/dev/null || true)
  _sbx_resolve_upper_vars "$disk"
  local upper_parent="$_sbx_res_upper_parent" upper_dir="$_sbx_res_upper_dir"
  local lazy_backend="" lazy_ok=0
  lazy_backend=$(_sbx_lazy_backend 2>/dev/null || true)
  [ -n "$lazy_backend" ] && lazy_ok=1

  local disk_real upper_parent_real upper_dir_real
  disk_real=$(_sbx_safe_target_dir "$disk" "/") || return 1
  upper_parent_real=$([ "$upper_parent" = "$disk" ] && printf '%s' "$disk_real" || _sbx_safe_target_dir "$upper_parent" "/" 2>/dev/null || printf '%s' "$upper_parent")
  upper_dir_real="$upper_parent_real/upper"

  local -a lines=() targets=() clean_dirs=() lazy_mps=() is_rafss=()
  local line p c_url s_url w_url pt_url c_comp c_bytes raw_target pt_flag c_fmt c_toc fb_c fb_s fb_comp fb_bytes target clean_dir lazy_mp
  local has_docker="0" has_base="0" has_rafs=0 skipped_any="0" ovl_idx=0 parse_rc=0
  while IFS= read -r line; do
    IFS='|' read -r p c_url s_url w_url pt_url c_comp c_bytes raw_target pt_flag c_fmt c_toc fb_c fb_s fb_comp fb_bytes <<< "$line"
    [ -n "$p" ] || continue
    [ "$c_fmt" != "rafs" ] && [ "$c_comp" != "zstd" ] && [ "$c_comp" != "gzip" ] && { parse_rc=1; break; }
    [ -n "$c_url" ] || [ -n "$s_url" ] || { parse_rc=1; break; }
    if { [ "$p" = "base" ] && [ "${SBX_SKIP_BASE_RESTORE:-0}" = "1" ]; } \
      || { [ "$p" = "delta" ] && [ "${SBX_SKIP_DELTA_RESTORE:-0}" = "1" ]; } \
      || { [ "$p" = "docker" ] && [ "${SBX_SKIP_DOCKER_RESTORE:-0}" = "1" ]; }; then
      skipped_any="1"; continue
    fi
    clean_dir=""
    if [ "$p" = "delta" ] && { [ -z "$raw_target" ] || [ "$raw_target" = "." ] || [ "$raw_target" = "/" ]; }; then
      target="$upper_parent_real"; clean_dir="$upper_dir_real"
    elif [ "$p" != "base" ] && [ "$p" != "delta" ] && [ "$p" != "docker" ]; then
      target=$(_sbx_safe_target_dir "$upper_dir_real" "${raw_target:-/}") || { parse_rc=1; break; }
    elif [ -n "$raw_target" ]; then
      target=$(_sbx_safe_target_dir "$disk_real" "$raw_target") || { parse_rc=1; break; }
      [ "$p" = "base" ] && clean_dir=$([ "$target" != "$disk_real" ] && printf '%s' "$target" || printf '%s/base' "$disk_real")
      [ "$p" = "docker" ] && clean_dir="$disk_real/docker"
    elif [ "$p" = "base" ]; then
      target="$disk_real/base"; clean_dir="$disk_real/base"
    elif [ "$p" = "docker" ]; then
      target="$disk_real"; clean_dir="$disk_real/docker"
    else
      target="$upper_parent_real"; clean_dir="$upper_dir_real"
    fi
    [ "$p" = "base" ] && has_base="1"
    [ "$p" = "docker" ] && has_docker="1"
    lazy_mp=""
    if [ "$c_fmt" = "rafs" ]; then
      has_rafs=1
      if [ "$p" = "base" ]; then lazy_mp="$LAZY_BASE_DIR"
      else ovl_idx=$((ovl_idx + 1)); lazy_mp=$([ "$ovl_idx" -eq 1 ] && printf '%s' "$LAZY_OVERLAY_PREFIX" || printf '%s-%d' "$LAZY_OVERLAY_PREFIX" "$ovl_idx"); fi
    fi
    lines+=("$line"); targets+=("$target"); clean_dirs+=("$clean_dir"); lazy_mps+=("$lazy_mp"); is_rafss+=("$([ "$c_fmt" = "rafs" ] && echo 1 || echo 0)")
  done < <(_sbx_parse_direct_layers "$direct_json")
  [ "$parse_rc" -eq 0 ] || return 1

  if [ "${#lines[@]}" -eq 0 ]; then
    [ "$skipped_any" = "1" ] && { health_wait_ms=0; health_tries=0; t_restore=$(_sbx_now_ms); return 0; }
    return 1
  fi

  health_wait_ms=0; health_tries=0; t_restore=$(_sbx_now_ms)
  mkdir -p "$upper_dir" "$disk/docker"

  local proxy_port=""
  if [ "$has_rafs" -eq 1 ] && [ "$lazy_ok" -eq 1 ]; then
    _sbx_sync_lazy_layers_json "$direct_json" "$eff_snap_url" "$eff_tok_file" "${SBX_SKIP_BASE_RESTORE:-0}" \
      && proxy_port=$(_sbx_ensure_lazy_daemon || true)
  fi

  _sbx_run_rafs_layer() {
    { exec 8>&-; } 2>/dev/null || true
    local idx="$1" mp="$2" line_s="$3"
    local p c s w pt comp bytes raw_t pt_f fmt toc fb_c fb_s fb_comp fb_bytes
    IFS='|' read -r p c s w pt comp bytes raw_t pt_f fmt toc fb_c fb_s fb_comp fb_bytes <<< "$line_s"
    local is_base=0 prefix="" primary="$s" fallback="" refresh="" tok="" fb_root="" fb_dest=""
    [ "$p" = "base" ] && is_base=1
    [ "$is_base" -eq 0 ] && [ -n "$raw_t" ] && [ "$raw_t" != "." ] && [ "$raw_t" != "/" ] && prefix="${raw_t#/}"
    if [ "$pt_f" = "1" ] && [ -n "$pt" ]; then primary="$pt"; elif [ -n "$c" ]; then primary="$c"; fi
    [ -n "$s" ] && [ "$s" != "$primary" ] && fallback="$s"
    if [ -n "$eff_snap_url" ] && [ -s "$eff_tok_file" ]; then
      tok="$eff_tok_file"
      if [ "$p" = "base" ] || [ "$p" = "delta" ] || [ "$p" = "docker" ]; then
        refresh="${eff_snap_url%/}/presign/restore?part=${p}"
      else
        refresh="${eff_snap_url%/}/presign/restore?part=layer&name=${p}"
      fi
    fi
    if [ "$lazy_ok" -eq 1 ] && [ -n "$proxy_port" ] && [ -n "$mp" ] && [ "$lazy_backend" = "nfs" ]; then
      if _sbx_mount_lazy_layer "$p" "$mp" "$primary" "$fallback" "$toc" "${RUN_DIR}/sbx-lazy-${idx}.pid" "$refresh" "$tok"; then
        printf 'lazy|%s|%s\n' "$mp" "$is_base" > "${RUN_DIR}/sbx-lazy-${idx}.mode"; exit 0
      fi
    fi
    [ -n "$fb_c" ] || [ -n "$fb_s" ] || { echo "sbx: cannot restore rafs ${p} layer without sbx-nfs or .tar.zst fallback" >&2; exit 1; }
    if [ "$is_base" -eq 1 ]; then
      mkdir -p "$disk/base"
      _sbx_direct_part "base" "$fb_c" "$fb_s" "" "" "$fb_comp" "$fb_bytes" "$disk/base" "$disk/base" "$layer_py" 0 || exit $?
      printf 'eager_base\n' > "${RUN_DIR}/sbx-lazy-${idx}.mode"
    else
      fb_root="$disk/lazy-fallback/${idx}"; fb_dest="${fb_root}${prefix:+/${prefix}}"
      rm -rf "$fb_root" && mkdir -p "$fb_dest"
      _sbx_copy_prefix_attrs "$fb_root" "$prefix" "$disk"
      _sbx_direct_part "$p" "$fb_c" "$fb_s" "" "" "$fb_comp" "$fb_bytes" "$fb_dest" "$fb_root" "$layer_py" 0 || exit $?
      printf 'fallback_dir|%s\n' "$fb_root" > "${RUN_DIR}/sbx-lazy-${idx}.mode"
    fi
  }

  local i stream_failed=0 disk_full=0 spid wrc
  local -a stream_pids=()
  rm -f "${RUN_DIR}"/sbx-lazy-*.pid "${RUN_DIR}"/sbx-lazy-*.mode "${RUN_DIR}/sbx-lazy-overlay-mounts" 2>/dev/null || true
  for i in "${!lines[@]}"; do
    if [ "${is_rafss[$i]}" = "1" ]; then
      ( _sbx_run_rafs_layer "$i" "${lazy_mps[$i]}" "${lines[$i]}" ) &
    else
      IFS='|' read -r p c_url s_url w_url pt_url c_comp c_bytes raw_target pt_flag _ <<< "${lines[$i]}"
      [ "$p" = "base" ] && mkdir -p "$disk/base"
      _sbx_direct_part "$p" "$c_url" "$s_url" "$w_url" "$pt_url" "$c_comp" "${c_bytes:-0}" "${targets[$i]}" "${clean_dirs[$i]}" "$layer_py" "${pt_flag:-0}" &
    fi
    stream_pids+=($!)
  done
  for spid in ${stream_pids[@]+"${stream_pids[@]}"}; do
    wrc=0; wait "$spid" || wrc=$?
    [ "$wrc" -ne 0 ] && { stream_failed=1; [ "$wrc" -eq 28 ] && disk_full=1; }
  done

  local base_is_lazy=0 m_line m_kind m_val1 m_val2 f_pid
  for i in "${!lines[@]}"; do
    if [ "${is_rafss[$i]}" = "1" ] && [ -s "${RUN_DIR}/sbx-lazy-${i}.mode" ]; then
      IFS='|' read -r m_kind m_val1 m_val2 < "${RUN_DIR}/sbx-lazy-${i}.mode" || true
      if [ "$m_kind" = "lazy" ]; then
        f_pid=$(cat "${RUN_DIR}/sbx-lazy-${i}.pid" 2>/dev/null || true)
        printf '%s|%s|%s\n' "$f_pid" "$m_val1" "${m_val2:-0}" >> "$LAZY_PIDS_FILE"
        if [ "${m_val2:-0}" = "1" ]; then printf '%s\n' "$m_val1" > "${RUN_DIR}/sbx-base-lazy-mount"; base_is_lazy=1
        else printf '%s\n' "$m_val1" >> "${RUN_DIR}/sbx-lazy-overlay-mounts"; fi
      elif [ "$m_kind" = "fallback_dir" ]; then
        printf '%s\n' "$m_val1" >> "${RUN_DIR}/sbx-lazy-overlay-mounts"
      fi
    fi
    rm -f "${RUN_DIR}/sbx-lazy-${i}.pid" "${RUN_DIR}/sbx-lazy-${i}.mode" 2>/dev/null || true
  done

  if [ "$stream_failed" -eq 0 ]; then
    [ "$base_is_lazy" -eq 0 ] && _sbx_finalize_base_docker "$disk" "$has_docker" "$([ "$has_base" = "1" ] && echo 0 || echo 1)"
    return 0
  fi
  _sbx_umount_lazy_mounts "${SBX_SKIP_BASE_RESTORE:-0}"
  for i in "${!clean_dirs[@]}"; do _sbx_clean_dir_safe "${clean_dirs[$i]}" "$disk"; done
  [ "$disk_full" -eq 1 ] && return 28
  return 1
}

_sbx_fast_restore_cache() {
  local disk="$1" restore_json="$2" snap_url="$3" token_file="$4" snap_token has_base has_delta has_docker
  command -v curl >/dev/null 2>&1 && command -v jq >/dev/null 2>&1 || return 1
  snap_token=$(cat "$token_file" 2>/dev/null || true)
  [ -n "$snap_token" ] || return 1
  IFS='|' read -r has_base has_delta has_docker < <(
    jq -r '[(if .base.compression then "1" else "" end),(if .delta.compression then "1" else "" end),(if .docker.compression then "1" else "" end)]|join("|")' "$restore_json" 2>/dev/null || true
  )
  [ "$has_base" = "1" ] || return 1

  local rf_tmp t_h poll_rc=0
  rf_tmp=$(mktemp -d "${TMPDIR:-/tmp}/sbx-restore.XXXXXX") || return 1
  t_h=$(_sbx_now_ms)
  _sbx_poll_snap_endpoint "${snap_url}/presign/restore?part=base" "$snap_token" 3600 "${rf_tmp}/base.json" || poll_rc=$?
  health_wait_ms=$(( $(_sbx_now_ms) - t_h ))
  if [ "$poll_rc" -ne 0 ]; then
    rm -rf "$rf_tmp"
    [ "$poll_rc" -eq 2 ] && { fast_sidecar_ready=1; t_restore=$(_sbx_now_ms); return 1; }
    _sbx_restore_err 1 "snapshot sidecar did not become ready"; return $?
  fi
  fast_sidecar_ready=1
  t_restore=$(_sbx_now_ms)

  local -a presign_pids=()
  local p pid
  for p in delta docker; do
    if { [ "$p" = "delta" ] && [ "$has_delta" = "1" ]; } || { [ "$p" = "docker" ] && [ "$has_docker" = "1" ]; }; then
      curl -fsS --connect-timeout 2 --max-time 10 -H "X-Sbx-Snapshot-Token: $snap_token" -o "${rf_tmp}/${p}.json" "${snap_url}/presign/restore?part=${p}" 2>/dev/null &
      presign_pids+=($!)
    fi
  done
  for pid in ${presign_pids[@]+"${presign_pids[@]}"}; do wait "$pid" || { rm -rf "$rf_tmp"; return 1; }; done

  _sbx_resolve_upper_vars "$disk"
  local upper_parent="$_sbx_res_upper_parent" upper_dir="$_sbx_res_upper_dir"
  local -a parts=() part_urls=() part_comps=() part_bytes=() part_targets=()
  [ "${SBX_SKIP_BASE_RESTORE:-0}" != "1" ] && parts+=("base")
  [ "$has_delta" = "1" ] && parts+=("delta")
  [ "$has_docker" = "1" ] && [ "${SBX_SKIP_DOCKER_RESTORE:-0}" != "1" ] && parts+=("docker")
  [ "${#parts[@]}" -eq 0 ] && { rm -rf "$rf_tmp"; return 0; }

  local c_url c_comp c_bytes c_unpacked target total_unpacked=0
  for p in "${parts[@]}"; do
    IFS='|' read -r c_url c_comp c_bytes c_unpacked < <(
      jq -r '[(.cacheUrl // ""), (.compression // ""), ((.sizeBytes // 0)|tostring), (((.unpackedBytes // 0)|floor)|tostring)]|join("|")' "${rf_tmp}/${p}.json" 2>/dev/null || true
    )
    if [ -z "$c_url" ] || { [ "$c_comp" != "zstd" ] && [ "$c_comp" != "gzip" ]; }; then
      rm -rf "$rf_tmp"; return 1
    fi
    [[ "$c_unpacked" =~ ^[0-9]+$ ]] && total_unpacked=$((total_unpacked + c_unpacked))
    target="$disk"; [ "$p" = "base" ] && target="$disk/base"; [ "$p" = "delta" ] && target="$upper_parent"
    part_urls+=("$c_url"); part_comps+=("$c_comp"); part_bytes+=("$c_bytes"); part_targets+=("$target")
  done
  _sbx_assert_disk_bytes "$disk" "$total_unpacked" || { rm -rf "$rf_tmp"; return 28; }

  local i stream_failed=0
  local -a stream_pids=()
  mkdir -p "$upper_dir" "$disk/docker" "$disk/base"
  for i in "${!parts[@]}"; do
    _sbx_stream_cache_part "${parts[$i]}" "${part_urls[$i]}" "${part_comps[$i]}" "${part_bytes[$i]}" "${part_targets[$i]}" "cache" &
    stream_pids+=($!)
  done
  for pid in "${stream_pids[@]}"; do wait "$pid" || stream_failed=1; done
  rm -rf "$rf_tmp"

  if [ "$stream_failed" -ne 0 ]; then
    local disk_full=0
    _sbx_any_disk_full "$disk" "${SBX_DISK_BACKING_DIR:-/sbx-disk-backing}" && disk_full=1
    [ "${SBX_SKIP_BASE_RESTORE:-0}" != "1" ] && rm -rf "$disk/base"
    _sbx_empty_dir "$upper_dir"
    [ "${SBX_SKIP_DOCKER_RESTORE:-0}" != "1" ] && _sbx_empty_dir "$disk/docker"
    [ "$disk_full" -eq 1 ] && { echo "sbx: disk full while restoring snapshot (raise [nitro] disk_gib)" >&2; return 28; }
    return 1
  fi
  _sbx_finalize_base_docker "$disk" "$has_docker" "${SBX_SKIP_BASE_RESTORE:-0}"
}

_sbx_required_disk_bytes() {
  local direct_json="$1" restore_json="$2" layer_py="${3:-}" req_bytes="0" lazy_ok=0
  _sbx_lazy_backend >/dev/null 2>&1 && lazy_ok=1
  if command -v jq >/dev/null 2>&1; then
    local sb="${SBX_SKIP_BASE_RESTORE:-0}" sd="${SBX_SKIP_DOCKER_RESTORE:-0}"
    if [ -s "$direct_json" ]; then
      req_bytes=$(jq -r --arg sb "$sb" --arg sd "$sd" --argjson lazy "$lazy_ok" "
        def skip(\$n): (\$sb == \"1\" and \$n == \"base\") or (\$sd == \"1\" and \$n == \"docker\");
        def sz: ((.unpackedBytes // 0) as \$u | (.sizeBytes // 0) as \$s | if \$u > \$s then \$u else \$s end) | floor;
        $_SBX_JQ_SYNC_DEFS
        [sync_layers[] | select((skip(.name // \"\") | not) and (\$lazy == 0 or (is_rafs | not))) | sz] | add // 0 | floor
      " "$direct_json" 2>/dev/null || echo "0")
    elif [ -s "$restore_json" ]; then
      req_bytes=$(jq -r --arg sb "$sb" --arg sd "$sd" --argjson lazy "$lazy_ok" '
        def skip($n): ($sb == "1" and $n == "base") or ($sd == "1" and $n == "docker");
        . as $r | [(["base","delta","docker"][] as $p | select($r[$p]!=null and (skip($p)|not) and ($lazy==0 or (($r[$p].format//"tar")!="rafs"))) | (($r[$p].unpackedBytes//0)|floor))] | add // 0 | floor
      ' "$restore_json" 2>/dev/null || echo "0")
    fi
  elif [ -n "$layer_py" ] && [ -f "$layer_py" ] && command -v python3 >/dev/null 2>&1 && { [ -s "$direct_json" ] || [ -s "$restore_json" ]; }; then
    local -a fit_args=(check-fit --disk "$DISK" --backing "${SBX_DISK_BACKING_DIR:-/sbx-disk-backing}" --phase sync --print-bytes)
    [ -s "$direct_json" ] && fit_args+=(--direct-json "$direct_json")
    [ -s "$restore_json" ] && fit_args+=(--restore-json "$restore_json")
    [ "${SBX_SKIP_BASE_RESTORE:-0}" = "1" ] && fit_args+=(--skip-part base)
    [ "${SBX_SKIP_DOCKER_RESTORE:-0}" = "1" ] && fit_args+=(--skip-part docker)
    [ "$lazy_ok" -eq 1 ] && fit_args+=(--skip-rafs)
    req_bytes=$(python3 "$layer_py" ${fit_args[@]+"${fit_args[@]}"} 2>/dev/null || echo "0")
  fi
  [[ "$req_bytes" =~ ^[0-9]+$ ]] && printf '%s\n' "$req_bytes" || printf '0\n'
}

_sbx_check_disk_fit() {
  local disk="$1" direct_json="$2" restore_json="$3" layer_py="${4:-}" req_bytes="0"
  req_bytes=$(_sbx_required_disk_bytes "$direct_json" "$restore_json" "$layer_py")
  if [ "${req_bytes:-0}" -gt 0 ] 2>/dev/null; then
    _sbx_assert_disk_bytes "$disk" "$req_bytes"
    return $?
  fi
  if ! command -v jq >/dev/null 2>&1 && [ -n "$layer_py" ] && [ -f "$layer_py" ] && command -v python3 >/dev/null 2>&1 && { [ -s "$direct_json" ] || [ -s "$restore_json" ]; }; then
    local lazy_ok=0
    _sbx_lazy_backend >/dev/null 2>&1 && lazy_ok=1
    local -a fit_args=(check-fit --disk "$disk" --backing "${SBX_DISK_BACKING_DIR:-/sbx-disk-backing}" --phase sync)
    [ -s "$direct_json" ] && fit_args+=(--direct-json "$direct_json")
    [ -s "$restore_json" ] && fit_args+=(--restore-json "$restore_json")
    [ "${SBX_SKIP_BASE_RESTORE:-0}" = "1" ] && fit_args+=(--skip-part base)
    [ "${SBX_SKIP_DOCKER_RESTORE:-0}" = "1" ] && fit_args+=(--skip-part docker)
    [ "$lazy_ok" -eq 1 ] && fit_args+=(--skip-rafs)
    python3 "$layer_py" ${fit_args[@]+"${fit_args[@]}"}; return $?
  fi
  return 0
}

_sbx_restore_json_can_fallback() {
  local restore_json="$1" lazy_ok=0 trimmed
  [ -s "$restore_json" ] || return 1
  if command -v jq >/dev/null 2>&1; then
    _sbx_lazy_backend >/dev/null 2>&1 && lazy_ok=1
    jq -e --argjson lazy "$lazy_ok" 'type == "object" and ((.base != null) or (.delta != null) or (.docker != null)) and ($lazy == 1 or (((.base.format // "tar") != "rafs") and ((.delta.format // "tar") != "rafs")))' "$restore_json" >/dev/null 2>&1
    return $?
  fi
  trimmed=$(tr -d '[:space:]' < "$restore_json" 2>/dev/null || true)
  [ -n "$trimmed" ] && [ "$trimmed" != "{}" ]
}

_sbx_restore_err() {
  local rc="$1" msg="$2"
  [ "${SBX_RESTORE_RETURN_ON_ERR:-0}" = "1" ] && return "$rc" || die "$msg"
}

_sbx_restore_layers() {
  local disk="$1" restore_json="$2" snap_url="$3" token_file="$4" layer_py="${5:-$(_sbx_runtime_file layer.py)}" direct_json="${6:-${SNAPSHOT_DIR}/direct-restore.json}"
  health_wait_ms=0; health_tries=0; restore_ms=0
  local fast_sidecar_ready=0 t_restore=0 t_health=0 snap_token="" rc=0
  local -a lpy_common_args=()
  [ "$disk" = "$DISK" ] && { _sbx_refresh_disk_vars; lpy_common_args+=(--upper-parent "$UPPER_PARENT"); }
  [ "${SBX_SKIP_BASE_RESTORE:-0}" = "1" ] && lpy_common_args+=(--skip-part base)
  [ "${SBX_SKIP_DOCKER_RESTORE:-0}" = "1" ] && lpy_common_args+=(--skip-part docker)

  _sbx_check_disk_fit "$disk" "$direct_json" "$restore_json" "$layer_py" || rc=$?
  [ "$rc" -eq 28 ] && { _sbx_restore_err 28 "snapshot does not fit on sandbox disk (raise [nitro] disk_gib)"; return $?; }

  if [ -s "$direct_json" ]; then
    rc=0; _sbx_direct_restore "$disk" "$snap_url" "$direct_json" "$layer_py" || rc=$?
    [ "$rc" -eq 0 ] && { restore_ms=$(( $(_sbx_now_ms) - t_restore )); return 0; }
    [ "$rc" -eq 28 ] && { _sbx_restore_err 28 "snapshot does not fit on sandbox disk (raise [nitro] disk_gib)"; return $?; }
    if [ -n "$layer_py" ] && [ -f "$layer_py" ] && command -v python3 >/dev/null 2>&1; then
      t_restore=$(_sbx_now_ms); rc=0
      python3 "$layer_py" restore-direct --disk "$disk" --direct-json "$direct_json" --phase sync ${lpy_common_args[@]+"${lpy_common_args[@]}"} || rc=$?
      [ "$rc" -eq 0 ] && { restore_ms=$(( $(_sbx_now_ms) - t_restore )); return 0; }
      [ "$rc" -eq 28 ] && { _sbx_restore_err 28 "snapshot does not fit on sandbox disk (raise [nitro] disk_gib)"; return $?; }
    fi
  elif [ -s "$restore_json" ]; then
    rc=0; _sbx_fast_restore_cache "$disk" "$restore_json" "$snap_url" "$token_file" || rc=$?
    [ "$rc" -eq 0 ] && { restore_ms=$(( $(_sbx_now_ms) - t_restore )); return 0; }
    [ "$rc" -eq 28 ] && { _sbx_restore_err 28 "snapshot does not fit on sandbox disk (raise [nitro] disk_gib)"; return $?; }
  fi

  _sbx_restore_json_can_fallback "$restore_json" && [ -n "$snap_url" ] && [ -e "$token_file" ] || { _sbx_restore_err 1 "could not restore snapshot from S3"; return $?; }
  snap_token=$(cat "$token_file" 2>/dev/null || true)
  if [ "$fast_sidecar_ready" -eq 0 ]; then
    t_health=$(_sbx_now_ms)
    _sbx_wait_snapshot_health "$snap_url" "$snap_token" 3600 || { _sbx_restore_err 1 "snapshot sidecar did not become ready"; return $?; }
    health_wait_ms=$(( $(_sbx_now_ms) - t_health ))
    t_restore=$(_sbx_now_ms)
  fi
  [ "$t_restore" -eq 0 ] && t_restore=$(_sbx_now_ms)
  rc=0; python3 "$layer_py" restore --url "$snap_url" --token-file "$token_file" --disk "$disk" --restore-json "$restore_json" ${lpy_common_args[@]+"${lpy_common_args[@]}"} || rc=$?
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
  agent_py=$(_sbx_runtime_file agent.py)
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
    local same_base=0 same_docker=0 cur_docker_digest=""
    if [ -n "$target_base_id" ] && [ "$target_base_id" = "$disk_base_id" ] && { [ -d "$DISK/base/upper" ] || _sbx_lazy_base_alive; }; then
      same_base=1
    fi
    if [ "$has_docker" = "1" ] && [ -n "$target_docker_digest" ] && [ -d "$DOCKER_DIR" ]; then
      cur_docker_digest=$(python3 "$(_sbx_runtime_file layer.py)" docker-digest "$DOCKER_DIR" 2>/dev/null || true)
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
      rb_req_bytes=$(SBX_SKIP_BASE_RESTORE="$same_base" SBX_SKIP_DOCKER_RESTORE="$same_docker" _sbx_required_disk_bytes "$stage_direct" "$stage_restore" "$(_sbx_runtime_file layer.py)")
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
        _sbx_restore_layers "$DISK" "$stage_restore" "$stage_url" "$stage_tok" "$(_sbx_runtime_file layer.py)" "$stage_direct" \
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
  if [ "$tier1_ok" = "1" ] && [ "${tier1_mode:-}" = "delta" ] && [ -s "${SNAPSHOT_DIR}/direct-restore.json" ]; then
    local custom_rc=0
    SBX_SKIP_BASE_RESTORE=1 SBX_SKIP_DELTA_RESTORE=1 SBX_SKIP_DOCKER_RESTORE=1 SBX_RESTORE_RETURN_ON_ERR=1 \
      _sbx_direct_restore "$DISK" "$(cat "${NITRO_DIR}/snapshot-url" 2>/dev/null || true)" "${SNAPSHOT_DIR}/direct-restore.json" "$(_sbx_runtime_file layer.py)" || custom_rc=$?
    if [ "$custom_rc" -ne 0 ] && [ "$custom_rc" -ne 28 ]; then
      local lpy_custom
      lpy_custom=$(_sbx_runtime_file layer.py)
      if [ -f "$lpy_custom" ] && command -v python3 >/dev/null 2>&1; then
        custom_rc=0
        python3 "$lpy_custom" restore-direct --disk "$DISK" --direct-json "${SNAPSHOT_DIR}/direct-restore.json" --phase sync --upper-parent "$UPPER_PARENT" --skip-part base --skip-part delta --skip-part docker || custom_rc=$?
      fi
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
  _sbx_bundle_installed=0
  _sbx_install_bundle || { _sbx_rollback_fail "install bundle failed"; return 1; }
  _sbx_sync_ca_and_hosts
  rm -rf "$stage_dir" "${RUN_DIR}/sbx-rollback-req" 2>/dev/null || true
  _sbx_lock_release
  : > "$READY"
  _sbx_timing "phase=rollback snap=${snap_key_id:-unknown} tier=$rollback_tier fs=$DISK_FS trash_wipe=$rb_wipe_mode total_ms=$(( $(_sbx_now_ms) - t_rb_start ))"
}
