while [ -f /run/sbx/aws-edge-wait ]; do sleep 0.01; done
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
    state "updating $(basename "$d")"
    b=$(git -C "$d" symbolic-ref --short -q HEAD || true)
    [ "$d" = "${SBX_WORKDIR:-}" ] && b=${SBX_BRANCH:-$b}
    [ -n "$b" ] || exit 0
    cd "$d"
    _git_opts=(-c protocol.version=2)
    if [ -n "$_gh_hdr" ]; then
      _origin_url=$(git remote get-url origin 2>/dev/null || true)
      case "$_origin_url" in
        https://github.com/*) _git_opts+=(-c "http.https://github.com/.extraheader=$_gh_hdr") ;;
      esac
    fi
    _fetch_ok=0
    if [ -f .git/shallow ]; then
      git "${_git_opts[@]}" fetch --quiet --depth=1 --no-tags --no-recurse-submodules origin "$b" 2>/dev/null && _fetch_ok=1
    else
      git "${_git_opts[@]}" fetch --quiet --no-tags --no-recurse-submodules origin "$b" 2>/dev/null && _fetch_ok=1
    fi
    if [ "$_fetch_ok" = "1" ]; then
      _cur=$(git rev-parse HEAD 2>/dev/null || true)
      _target=$(git rev-parse FETCH_HEAD 2>/dev/null || true)
      _cur_b=$(git symbolic-ref --short -q HEAD 2>/dev/null || true)
      if [ -z "$_target" ] || [ "$_cur" != "$_target" ] || [ "$_cur_b" != "$b" ]; then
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
if [ "${#_img_dirs[@]}" -gt 0 ]; then
  _img_shallow=()
  for d in "${_img_dirs[@]}"; do
    [ -f "$d/.git/shallow" ] && _img_shallow+=("$d")
  done
  if [ "${#_img_shallow[@]}" -gt 0 ]; then
    mkdir -p /var/lib/sbx
    printf '%s\n' "${_img_shallow[@]}" >> /var/lib/sbx/unshallow-pending
  fi
fi
