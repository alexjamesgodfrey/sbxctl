_gh_hdr=""
if [ -n "${SBX_GH_OWNER:-}" ]; then
  _gh_b64=$(printf 'x-access-token:sbx-gh-%s' "$SBX_GH_OWNER" | base64 | tr -d '\r\n')
  [ -n "$_gh_b64" ] && _gh_hdr="Authorization: Basic $_gh_b64"
fi
_img_pids=()
_img_dirs=()
for d in $(printf '%s\n' "${SBX_WORKDIR:-}" ${SBX_REPO_DIRS:-} | awk 'NF && !seen[$0]++'); do
  [ -d "$d/.git" ] || continue
  _img_dirs+=("$d")
  (
    b=$(git -C "$d" symbolic-ref --short -q HEAD || true)
    [ "$d" = "${SBX_WORKDIR:-}" ] && b=${SBX_BRANCH:-$b}
    [ -n "$b" ] || exit 0
    cd "$d"
    _repo_name=$(basename "$d")
    _want_sha=""
    for _entry in ${SBX_REPO_HEADS:-}; do
      case "$_entry" in
        "${_repo_name}:${b}="*) _want_sha="${_entry#*=}"; break ;;
      esac
    done
    if [ -n "$_want_sha" ]; then
      _cur=$(git rev-parse HEAD 2>/dev/null || true)
      _cur_b=$(git symbolic-ref --short -q HEAD 2>/dev/null || true)
      _cur_origin=$(git rev-parse "refs/remotes/origin/$b" 2>/dev/null || true)
      if [ "$_cur" = "$_want_sha" ] && [ "$_cur_b" = "$b" ] && [ "$_cur_origin" = "$_want_sha" ]; then
        echo "[sbx] ${_repo_name} is at $(git log -1 --format='%h %s') ($b)"
        exit 0
      fi
    fi
    _ew=6000; while [ -f /run/sbx/aws-edge-wait ] && [ "$_ew" -gt 0 ]; do _ew=$((_ew - 1)); sleep 0.01; done
    state "updating ${_repo_name}"
    _git_opts=(-c protocol.version=2)
    if [ -n "$_gh_hdr" ]; then
      _origin_url=$(git remote get-url origin 2>/dev/null || true)
      case "$_origin_url" in
        https://github.com/*) _git_opts+=(-c "http.https://github.com/.extraheader=$_gh_hdr") ;;
      esac
    fi
    _refspec="+refs/heads/${b}:refs/remotes/origin/${b}"
    _fetch_ok=0
    if [ -f .git/shallow ] || [ "${SBX_GIT_CLONE:-full}" = "thin" ]; then
      git "${_git_opts[@]}" fetch --quiet --depth=1 --no-tags --no-recurse-submodules origin "$_refspec" 2>/dev/null && _fetch_ok=1
    else
      git "${_git_opts[@]}" fetch --quiet --no-tags --no-recurse-submodules origin "$_refspec" 2>/dev/null && _fetch_ok=1
    fi
    if [ "$_fetch_ok" = "1" ]; then
      _cur=$(git rev-parse HEAD 2>/dev/null || true)
      _target=$(git rev-parse FETCH_HEAD 2>/dev/null || true)
      _cur_b=$(git symbolic-ref --short -q HEAD 2>/dev/null || true)
      if [ -z "$_target" ] || [ "$_cur" != "$_target" ] || [ "$_cur_b" != "$b" ]; then
        if ! git config --get-all remote.origin.fetch 2>/dev/null | grep -Fqx "+refs/heads/*:refs/remotes/origin/*" \
          && ! git config --get-all remote.origin.fetch 2>/dev/null | grep -Fqx "$_refspec"; then
          git remote set-branches --add origin "$b" >/dev/null 2>&1 || true
        fi
        git checkout --quiet -B "$b" FETCH_HEAD && { git branch --quiet --set-upstream-to="origin/$b" "$b" >/dev/null 2>&1 || true; }
      fi
    else
      # Not a branch of the remote: a new one, from where the image is.
      git checkout --quiet -B "$b"
    fi && echo "[sbx] $(basename "$d") is at $(git log -1 --format='%h %s') ($b)"
  ) || echo "[sbx] warning: could not bring $d to the head of $(basename "$d")'s branch; it is as the image was baked" &
  _img_pids+=("$!")
done
for _p in "${_img_pids[@]:-}"; do [ -n "$_p" ] && wait "$_p" 2>/dev/null || true; done
if [ "${SBX_GIT_CLONE:-full}" = "full" ] && [ "${#_img_dirs[@]}" -gt 0 ]; then
  _img_shallow=()
  for d in "${_img_dirs[@]}"; do
    [ -f "$d/.git/shallow" ] && _img_shallow+=("$d")
  done
  if [ "${#_img_shallow[@]}" -gt 0 ]; then
    mkdir -p /var/lib/sbx
    printf '%s\n' "${_img_shallow[@]}" >> /var/lib/sbx/unshallow-pending
  fi
fi
