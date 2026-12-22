#!/usr/bin/env bash
# Snapshot CoW capture, tar/zstd/gzip & RAFS streaming upload, and sidecar commit for launch.sh.

_sbx_upload_part_archive() {
  local layer_py="$1" url="$2" snap_id="$3" comp="$4" part="$5" src_dir="$6" local_keys_file="$7" is_live="${8:-0}" allow_tar_warn="${9:-1}"
  shift 9
  local -a tar_flags=(${_SBX_TAR_XATTRS[@]+"${_SBX_TAR_XATTRS[@]}"} --numeric-owner ${_SBX_TAR_WARN[@]+"${_SBX_TAR_WARN[@]}"} "$@")
  local -a extra_args=()
  [ -n "$local_keys_file" ] && extra_args=(--local-keys-file "$local_keys_file")

  local tar_rc=1 comp_rc=1 put_rc=1
  _arc_pipe() {
    _sbx_run_bg "$is_live" tar "${tar_flags[@]}" -cf - -C "$src_dir" "$part" \
      | _sbx_compress "$comp" "$is_live" \
      | _sbx_run_bg "$is_live" python3 "$layer_py" upload --url "$url" --token-file "${SNAPSHOT_DIR}/token" --id "$snap_id" --compression "$comp" --part "$part" "$@"
    local rc=("${PIPESTATUS[@]}")
    tar_rc="${rc[0]:-1}"; comp_rc="${rc[1]:-1}"; put_rc="${rc[2]:-1}"
  }

  _arc_pipe ${extra_args[@]+"${extra_args[@]}"}
  if [ "$put_rc" -eq 75 ]; then
    echo "sbx: local blob-cache write-through rejected large $part stream (code=75); retrying sync S3" >&2
    _arc_pipe --sync-s3
  fi
  if { [ "$tar_rc" -eq 0 ] || { [ "$allow_tar_warn" = "1" ] && [ "$tar_rc" -eq 1 ]; }; } && [ "$comp_rc" -eq 0 ] && [ "$put_rc" -eq 0 ]; then
    return 0
  fi
  echo "sbx: snapshot $part upload failed (tar=$tar_rc compress=$comp_rc upload=$put_rc)" >&2
  return 1
}

_sbx_upload_part_rafs() {
  local layer_py="$1" url="$2" snap_id="$3" src_upper="$4" local_keys_file="$5" toc_meta_file="$6" is_live="${7:-0}" allow_warn="${8:-1}"
  local sbx_nfs_bin=""
  if [ "${SBX_DISABLE_NFS:-0}" != "1" ] && declare -F _sbx_find_sbx_nfs >/dev/null 2>&1; then
    sbx_nfs_bin=$(_sbx_find_sbx_nfs || true)
  fi
  [ -n "$sbx_nfs_bin" ] || { echo "sbx: sbx-nfs binary not found for rafs snapshot pack" >&2; return 1; }

  local pack_threads=0 pack_err_file="" pack_rc=1 put_rc=1 skip_pipe=0
  [ "$is_live" = "1" ] && pack_threads=4
  local -a rust_pack_args=(--src "$src_upper" --exclude-throwaway --compressor lz4_block --threads "$pack_threads")
  { [ "$is_live" = "1" ] || [ "$allow_warn" = "1" ]; } && rust_pack_args+=(--live)
  [ -n "$toc_meta_file" ] && rust_pack_args+=(--meta-out "$toc_meta_file")
  local -a lpy_common=(upload --url "$url" --token-file "${SNAPSHOT_DIR}/token" --id "$snap_id" --compression zstd --part upper --format rafs)
  [ -n "$toc_meta_file" ] && lpy_common+=(--toc-meta-file "$toc_meta_file")
  local -a lpy_local_args=()
  [ -n "$local_keys_file" ] && lpy_local_args=(--local-keys-file "$local_keys_file")
  pack_err_file=$(mktemp "${TMPDIR:-/tmp}/sbx-rafs-pack-err.XXXXXX" 2>/dev/null || true)
  local err_sink="${pack_err_file:-/dev/stderr}"

  _rafs_cleanup_err() { [ -n "$pack_err_file" ] && rm -f "$pack_err_file" 2>/dev/null || true; }
  _rafs_fail() {
    local tail=""
    if [ -n "$pack_err_file" ] && [ -s "$pack_err_file" ]; then
      cat "$pack_err_file" >&2
      tail=$(awk 'NF { line = $0 } END { print line }' "$pack_err_file" 2>/dev/null || true)
    fi
    _rafs_cleanup_err
    echo "sbx: snapshot rafs pack failed${tail:+ (${tail})}" >&2
    return 1
  }
  _rafs_pipe() {
    if ! command -v python3 >/dev/null 2>&1 || [ -z "$layer_py" ] || [ ! -f "$layer_py" ]; then
      _rafs_cleanup_err
      echo "sbx: python3/layer.py missing for rafs upload" >&2
      return 2
    fi
    [ -n "$pack_err_file" ] && : > "$pack_err_file" 2>/dev/null || true
    _sbx_run_bg "$is_live" "$sbx_nfs_bin" pack "${rust_pack_args[@]}" -o - 2>"$err_sink" \
      | _sbx_run_bg "$is_live" python3 "$layer_py" "${lpy_common[@]}" "$@"
    local rc=("${PIPESTATUS[@]}")
    pack_rc="${rc[0]:-1}"; put_rc="${rc[1]:-1}"
    return 0
  }

  if [ "${SBX_LAZY_DIRECT_UPLOAD:-1}" != "0" ]; then
    local -a direct_args=(--upload-url "$url" --token-file "${SNAPSHOT_DIR}/token" --snap-id "$snap_id" --compression-label zstd)
    [ -n "$local_keys_file" ] && direct_args+=(--local-keys-file "$local_keys_file")
    local direct_rc=0
    _sbx_run_bg "$is_live" "$sbx_nfs_bin" pack "${rust_pack_args[@]}" "${direct_args[@]}" 2>"$err_sink" || direct_rc=$?
    case "$direct_rc" in
      0)
        [ -n "$pack_err_file" ] && [ -s "$pack_err_file" ] && grep -E '^sbx-timing:' "$pack_err_file" >&2 || true
        _rafs_cleanup_err
        return 0
        ;;
      75)
        echo "sbx: local blob-cache write-through rejected large rafs object (code=75); retrying sync S3" >&2
        _rafs_pipe --sync-s3 || return 1
        skip_pipe=1
        ;;
      76) [ -n "$pack_err_file" ] && : > "$pack_err_file" 2>/dev/null || true ;;
      *) _rafs_fail; return 1 ;;
    esac
  fi

  if [ "$skip_pipe" -eq 0 ]; then
    _rafs_pipe ${lpy_local_args[@]+"${lpy_local_args[@]}"} || return 1
    if [ "$put_rc" -eq 75 ]; then
      echo "sbx: local blob-cache write-through rejected large rafs object (code=75); retrying sync S3" >&2
      _rafs_pipe --sync-s3 || return 1
    fi
  fi

  [ "$pack_rc" -ne 0 ] && { _rafs_fail; return 1; }
  [ -n "$pack_err_file" ] && [ -s "$pack_err_file" ] && grep -E '^sbx-timing:' "$pack_err_file" >&2 || true
  _rafs_cleanup_err
  [ "$put_rc" -eq 0 ] || { echo "sbx: snapshot rafs upload failed (upload=$put_rc)" >&2; return 1; }
}

_sbx_cow_capture() {
  local safe_id="$1" pre_keep="$2" t_step
  cow_snap_dir=""; cow_retain=0; cow_mode="live_direct"; cow_docker_failed=0; cow_ms=0
  snap_upper_parent="$UPPER_PARENT"; snap_upper_dir="$UPPER_DIR"
  snap_docker_parent="$DISK"; snap_docker_dir="$DOCKER_DIR"
  case "$safe_id" in
    ""|"."|".."|.*|*/*) return 0 ;;
  esac
  [ "$DISK_FS" = "xfs" ] || return 0

  local snap_path="$DISK/.snapshots/${safe_id}"
  _sbx_prune_local_snapshots "$pre_keep"
  t_step=$(_sbx_now_ms)
  _sbx_delete_local_snapshot "$snap_path"
  mkdir -p "$snap_path"
  if cp -a --reflink=always "$UPPER_DIR" "$snap_path/upper" >/dev/null 2>&1; then
    snap_upper_parent="$snap_path"; snap_upper_dir="$snap_path/upper"
    cow_snap_dir="$snap_path"; cow_retain=1; cow_mode="xfs_reflink"
    if [ -d "$DOCKER_DIR" ] && [ -n "$(ls -A "$DOCKER_DIR" 2>/dev/null)" ]; then
      if cp -a --reflink=always "$DOCKER_DIR" "$snap_path/docker.tmp" >/dev/null 2>&1 && mv "$snap_path/docker.tmp" "$snap_path/docker"; then
        snap_docker_parent="$snap_path"; snap_docker_dir="$snap_path/docker"
      else
        rm -rf "$snap_path/docker.tmp" "$snap_path/docker" 2>/dev/null || true
        cow_docker_failed=1
      fi
    fi
  else
    _sbx_delete_local_snapshot "$snap_path"
  fi
  cow_ms=$(( $(_sbx_now_ms) - t_step ))
}

_sbx_upload_snapshot() {
  local snap_id="$1" is_exit="${2:-0}" stop_first_flag="${3:-0}" is_live=0
  [ "$is_exit" != "1" ] && [ "$stop_first_flag" != "1" ] && is_live=1
  _sbx_refresh_disk_vars
  local -a _sbx_bg_cmd=()
  [ "$is_live" = "1" ] && _sbx_bg_prefix_init

  local url token comp exit_q="" enc_snap_id t_total_start t_step layer_py
  local sync_ms=0 cow_ms=0 plan_ms=0 merge_ms=0 upload_upper_ms=0 upload_docker_ms=0 commit_ms=0 total_ms=0
  t_total_start=$(_sbx_now_ms)
  enc_snap_id=$(_sbx_url_encode "$snap_id")
  url=$(cat "${NITRO_DIR}/snapshot-url" 2>/dev/null || true)
  token=$(cat "${SNAPSHOT_DIR}/token" 2>/dev/null || true)
  [ -n "$url" ] && [ -n "$token" ] && [ -s "${SNAPSHOT_DIR}/token" ] || { echo "sbx: snapshot sidecar config missing" >&2; return 1; }
  layer_py=$(_sbx_runtime_file layer.py)
  _sbx_wait_snapshot_health "$url" "$token" 1200 || { echo "sbx: snapshot sidecar did not become ready" >&2; return 1; }
  [ "$is_exit" = "1" ] && exit_q="&exit=1"
  mkdir -p "$UPPER_DIR" "$DOCKER_DIR"

  local disk_mode
  disk_mode=$(cat "${NITRO_DIR}/disk-mode" 2>/dev/null || echo "ebs")
  if [ "$is_live" != "1" ] && [ "$disk_mode" != "ephemeral" ]; then
    t_step=$(_sbx_now_ms); sync; sync_ms=$(( $(_sbx_now_ms) - t_step ))
  fi

  local cow_snap_dir="" cow_retain=0 cow_mode="live_direct" cow_docker_failed=0
  local snap_upper_parent="$UPPER_PARENT" snap_upper_dir="$UPPER_DIR" snap_docker_parent="$DISK" snap_docker_dir="$DOCKER_DIR"
  if [ "$is_live" = "1" ]; then
    local max_keep="${SBX_LOCAL_COW_SNAPSHOTS:-3}"
    _sbx_cow_capture "$snap_id" "$(( max_keep > 1 ? max_keep - 1 : 0 ))"
  fi

  local eff_base_dir="$DISK/base/upper" lazy_base_mnt="" stage="" local_keys_file="" toc_meta_file=""
  [ -s "${RUN_DIR}/sbx-base-lazy-mount" ] && lazy_base_mnt=$(cat "${RUN_DIR}/sbx-base-lazy-mount" 2>/dev/null || true)
  [ -n "$lazy_base_mnt" ] && eff_base_dir="$lazy_base_mnt"

  _snap_abort() {
    [ -n "$stage" ] && rm -rf "$stage" "${stage}.bytes" 2>/dev/null || true
    rm -f "$local_keys_file" "$toc_meta_file" 2>/dev/null || true
    [ -n "$cow_snap_dir" ] && _sbx_delete_local_snapshot "$cow_snap_dir"
    [ "${1:-0}" = "1" ] && _sbx_http_post "${url}/abort?id=${enc_snap_id}" "$token" >/dev/null 2>&1 || true
  }

  local SBX_KIND="" SBX_REBASE_REASON="" SBX_NEEDS_MERGE=0 SBX_DOCKER_MODE="" SBX_DOCKER_DIGEST="" SBX_UPPER_BYTES=0 SBX_DOCKER_BYTES=0
  local plan_out=""
  t_step=$(_sbx_now_ms)
  plan_out=$(_sbx_run_bg "$is_live" python3 "$layer_py" plan --disk "$DISK" --upper-dir "$snap_upper_dir" --docker-dir "$snap_docker_dir" --base-dir "$eff_base_dir" --meta "${NITRO_DIR}/restore-meta.json" --shell) || {
    _snap_abort 0; echo "sbx: could not plan snapshot" >&2; return 1
  }
  eval "$plan_out"
  plan_ms=$(( $(_sbx_now_ms) - t_step ))

  [ "$SBX_NEEDS_MERGE" = "1" ] && cow_retain=0
  [ "$SBX_DOCKER_MODE" = "new" ] && [ "$cow_docker_failed" = "1" ] && cow_retain=0
  local allow_upper_warn=1 allow_docker_warn=1
  if [ "$cow_mode" = "xfs_reflink" ] && [ "$SBX_NEEDS_MERGE" != "1" ]; then
    allow_upper_warn=0
    [ "$snap_docker_parent" = "$cow_snap_dir" ] && allow_docker_warn=0
  fi

  local -a excludes=("--exclude=upper/tmp/*" "--exclude=upper/var/tmp/*" "--exclude=upper/var/cache/apt/archives/*.deb" "--exclude=upper/var/cache/apt/archives/partial/*" "--exclude=upper/var/lib/apt/lists/*" "--exclude=upper/var/log/journal/*")
  comp=$(_sbx_pick_compression)
  local upper_src="$snap_upper_parent"
  if [ "$SBX_NEEDS_MERGE" = "1" ]; then
    stage="$DISK/.merge-stage-$$"
    rm -rf "$stage" "${stage}.bytes" && mkdir -p "$stage"
    t_step=$(_sbx_now_ms)
    _sbx_run_bg "$is_live" python3 "$layer_py" merge --disk "$DISK" --upper-dir "$snap_upper_dir" --base-dir "$eff_base_dir" --dest "$stage" --bytes-file "${stage}.bytes" || {
      _snap_abort 0; echo "sbx: merging base and delta failed" >&2; return 1
    }
    SBX_UPPER_BYTES=$(cat "${stage}.bytes" 2>/dev/null || echo "${SBX_UPPER_BYTES:-0}")
    rm -f "${stage}.bytes" 2>/dev/null || true
    merge_ms=$(( $(_sbx_now_ms) - t_step ))
    upper_src="$stage"
  fi

  local req_fmt="${SBX_SNAPSHOT_FORMAT:-}"
  [ -n "$req_fmt" ] || req_fmt=$(tr -d ' \t\r\n' < "${NITRO_DIR}/snapshot-format" 2>/dev/null || true)
  [ -n "$req_fmt" ] || req_fmt="auto"
  local upper_fmt="tar" min_lazy_bytes="${SBX_LAZY_MIN_BYTES:-67108864}"
  if [ "$SBX_KIND" = "base" ]; then
    if [ "$req_fmt" = "rafs" ]; then
      upper_fmt="rafs"
    elif [ "$req_fmt" = "auto" ] && [ "${SBX_DISABLE_NFS:-0}" != "1" ] && _sbx_find_sbx_nfs >/dev/null 2>&1; then
      if [ "${SBX_UPPER_BYTES:-0}" -ge "$min_lazy_bytes" ] 2>/dev/null || [ -s "${RUN_DIR}/sbx-base-lazy-mount" ]; then
        upper_fmt="rafs"
      fi
    fi
  fi

  local_keys_file=$(mktemp "${TMPDIR:-/tmp}/sbx-local-keys.XXXXXX" 2>/dev/null || true)
  [ "$upper_fmt" = "rafs" ] && toc_meta_file=$(mktemp "${TMPDIR:-/tmp}/sbx-toc-meta.XXXXXX" 2>/dev/null || true)

  t_step=$(_sbx_now_ms)
  if [ "$upper_fmt" = "rafs" ]; then
    _sbx_upload_part_rafs "$layer_py" "$url" "$snap_id" "$upper_src/upper" "$local_keys_file" "$toc_meta_file" "$is_live" "$allow_upper_warn"
  else
    _sbx_upload_part_archive "$layer_py" "$url" "$snap_id" "$comp" upper "$upper_src" "$local_keys_file" "$is_live" "$allow_upper_warn" ${excludes[@]+"${excludes[@]}"}
  fi || { upload_upper_ms=$(( $(_sbx_now_ms) - t_step )); _snap_abort 1; return 1; }
  upload_upper_ms=$(( $(_sbx_now_ms) - t_step ))
  [ -n "$stage" ] && rm -rf "$stage" && stage=""

  if [ "$SBX_DOCKER_MODE" = "new" ]; then
    t_step=$(_sbx_now_ms)
    _sbx_upload_part_archive "$layer_py" "$url" "$snap_id" "$comp" docker "$snap_docker_parent" "$local_keys_file" "$is_live" "$allow_docker_warn" \
      || { upload_docker_ms=$(( $(_sbx_now_ms) - t_step )); _snap_abort 1; return 1; }
    upload_docker_ms=$(( $(_sbx_now_ms) - t_step ))
  fi

  local commit_body=""
  if [ -s "${local_keys_file:-}" ] || [ -s "${toc_meta_file:-}" ]; then
    if command -v jq >/dev/null 2>&1; then
      local lk_json="null" tm_tsz="0"
      [ -s "${local_keys_file:-}" ] && lk_json=$(jq -Rcn '[inputs | select(length > 0)]' "$local_keys_file" 2>/dev/null || echo "null")
      [ -s "${toc_meta_file:-}" ] && tm_tsz=$(jq -r '(.tocFetchHintBytes // .tocSizeBytes // .tocCompBytes // 0) | floor' "$toc_meta_file" 2>/dev/null || echo "0")
      commit_body=$(jq -cn --argjson keys "$lk_json" --argjson tsz "${tm_tsz:-0}" \
        '({} + (if ($keys|type)=="array" and ($keys|length)>0 then {localFlushedKeys:$keys} else {} end) + (if ($tsz|type)=="number" and $tsz>0 then {tocSizeBytes:$tsz} else {} end)) | select(length > 0)' 2>/dev/null || true)
    elif command -v python3 >/dev/null 2>&1; then
      commit_body=$(_sbx_py layer.py commit-body "${local_keys_file:-}" "${toc_meta_file:-}" 2>/dev/null || true)
    fi
  fi
  rm -f "$local_keys_file" "$toc_meta_file" 2>/dev/null || true

  local commit_resp=""
  t_step=$(_sbx_now_ms)
  if ! commit_resp=$(_sbx_http_post "${url}/commit?id=${enc_snap_id}&kind=${SBX_KIND}&docker=${SBX_DOCKER_MODE}&docker_digest=${SBX_DOCKER_DIGEST}&unpacked_bytes=${SBX_UPPER_BYTES:-0}&docker_unpacked_bytes=${SBX_DOCKER_BYTES:-0}${exit_q}" "$token" "$commit_body"); then
    _snap_abort 1; echo "sbx: snapshot commit failed" >&2; return 1
  fi

  if [ "$cow_retain" = "1" ] && [ -n "$cow_snap_dir" ] && [ -d "$cow_snap_dir" ]; then
    local free_pct min_free="${SBX_LOCAL_COW_MIN_FREE_PCT:-20}"
    free_pct=$(_sbx_disk_free_pct "$DISK")
    if [ "$free_pct" -lt "$min_free" ]; then
      _sbx_prune_local_snapshots 0
    else
      local disk_base_id=""
      disk_base_id=$(cat "$DISK/.base-id" 2>/dev/null || true)
      if command -v jq >/dev/null 2>&1; then
        jq -cn --arg id "$snap_id" --arg bid "$disk_base_id" --arg k "$SBX_KIND" --arg dd "$SBX_DOCKER_DIGEST" --arg fs "$DISK_FS" --arg ts "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
          '{snapId:$id,diskBaseId:$bid,kind:$k,dockerDigest:$dd,fs:$fs,createdAt:$ts}' > "$cow_snap_dir/meta.json" 2>/dev/null || true
      elif command -v python3 >/dev/null 2>&1; then
        _sbx_py layer.py write-cow-meta "$cow_snap_dir/meta.json" "$snap_id" "$disk_base_id" "$SBX_KIND" "$SBX_DOCKER_DIGEST" "$DISK_FS" 2>/dev/null || true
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
