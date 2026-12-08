# sbx-parallel: boot
# The first boot of a sandbox made from a baked image (`sbx image bake`): the repos are here
# already, as they were when the image was baked. Bring each to the head of its branch, the main
# one to the branch that was asked for. What the setup scripts made stays where it is, and the
# setup scripts run after this as on every boot. A repo that can't be moved is left as it is.
# On every other boot this does nothing.
if [ -f /run/sbx-overlay/pending ]; then
  while [ -f /run/sbx-overlay/pending ]; do sleep 0.05; done
fi
if [ -f /run/sbx-overlay/error ]; then
  fail "overlay: $(cat /run/sbx-overlay/error)"
fi
if [ -e /var/lib/sbx/baked ]; then
  rm -f /var/lib/sbx/baked
  # As for a clone: the edge sidecar that holds the credentials may still be coming up.
  while [ -f /run/sbx/aws-edge-wait ]; do sleep 0.05; done
  for d in $(printf '%s\n' "${SBX_WORKDIR:-}" ${SBX_REPO_DIRS:-} | awk 'NF && !seen[$0]++'); do
    [ -d "$d/.git" ] || continue
    state "updating $(basename "$d")"
    b=$(git -C "$d" symbolic-ref --short -q HEAD || true)
    [ "$d" = "${SBX_WORKDIR:-}" ] && b=${SBX_BRANCH:-$b}
    [ -n "$b" ] || continue
    ( cd "$d" && if git fetch --quiet origin "$b" 2>/dev/null; then
        git checkout --quiet -B "$b" FETCH_HEAD && { git branch --quiet --set-upstream-to="origin/$b" "$b" >/dev/null 2>&1 || true; }
      else
        # Not a branch of the remote: a new one, from where the image is.
        git checkout --quiet -B "$b"
      fi && echo "[sbx] $(basename "$d") is at $(git log -1 --format='%h %s') ($b)" ) \
      || echo "[sbx] warning: could not bring $d to the head of $b; it is as the image was baked"
  done
fi
