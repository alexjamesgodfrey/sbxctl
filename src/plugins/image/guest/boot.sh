# sbx-parallel: boot
# The first boot of a sandbox made from a baked image (`sbx image bake`): the repos are here
# already, as they were when the image was baked. Bring each to the head of its branch, the main
# one to the branch that was asked for. What the setup scripts made stays where it is, and the
# setup scripts run after this as on every boot. A repo that can't be moved is left as it is.
# On every other boot this does nothing.
if [ -e /var/lib/sbx/baked ]; then
  rm -f /var/lib/sbx/baked
  # As for a clone: the edge sidecar that holds the credentials may still be coming up.
  while [ -f /run/sbx/aws-edge-wait ]; do sleep 0.05; done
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
      cd "$d" && if git fetch --quiet --depth=1 --no-tags --no-recurse-submodules origin "$b" 2>/dev/null; then
        git checkout --quiet -B "$b" FETCH_HEAD && { git branch --quiet --set-upstream-to="origin/$b" "$b" >/dev/null 2>&1 || true; }
      else
        # Not a branch of the remote: a new one, from where the image is.
        git checkout --quiet -B "$b"
      fi && echo "[sbx] $(basename "$d") is at $(git log -1 --format='%h %s') ($b)"
    ) || echo "[sbx] warning: could not bring $d to the head of $(basename "$d")'s branch; it is as the image was baked" &
    _img_pids+=("$!")
  done
  for _p in "${_img_pids[@]}"; do wait "$_p" 2>/dev/null || true; done
  if [ "${#_img_dirs[@]}" -gt 0 ]; then
    mkdir -p /var/lib/sbx
    printf '%s\n' "${_img_dirs[@]}" >> /var/lib/sbx/unshallow-pending
  fi
fi
