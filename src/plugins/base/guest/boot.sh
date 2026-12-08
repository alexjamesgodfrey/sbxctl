# sbx-parallel: boot
# The sandbox's repos: shallow-cloned on the first boot for speed (unshallowed in the background
# by post-unshallow), with the broker host's commit author.
git config --global user.name >/dev/null || git config --global user.name "${SBX_GIT_NAME:-sbx}"
git config --global user.email >/dev/null || git config --global user.email "${SBX_GIT_EMAIL:-sbx@localhost}"
mkdir -p /var/lib/sbx
wait_edge() { while [ -f /run/sbx/aws-edge-wait ]; do sleep 0.05; done; }
wait_overlay() {
  if [ -f /run/sbx-overlay/pending ]; then
    state "loading overlay"
    while [ -f /run/sbx-overlay/pending ]; do sleep 0.05; done
  fi
  if [ -f /run/sbx-overlay/error ]; then
    fail "overlay: $(cat /run/sbx-overlay/error)"
  fi
}
wait_overlay
# Once the overlay has extracted, ensure /work stays group-writable for shared sbx users (background).
if [ -f /run/sbx-overlay/done ] && getent group sbx >/dev/null 2>&1 && [ -d /work ]; then
  ( chgrp -R sbx /work 2>/dev/null; chmod -R g+rwX /work 2>/dev/null ) </dev/null >/dev/null 2>&1 &
fi
if [ -n "${SBX_REPO:-}" ] && [ ! -d "$SBX_WORKDIR/.git" ]; then
  wait_edge
  state cloning
  if [ -n "${SBX_BRANCH:-}" ]; then
    git clone --depth=1 --single-branch --no-tags --branch "$SBX_BRANCH" -- "$SBX_REPO" "$SBX_WORKDIR" 2>&1 \
      || { rm -rf "$SBX_WORKDIR" && git clone --depth=1 --single-branch --no-tags -- "$SBX_REPO" "$SBX_WORKDIR" && git -C "$SBX_WORKDIR" checkout -b "$SBX_BRANCH"; } \
      || fail "git clone"
  else
    git clone --depth=1 --single-branch --no-tags -- "$SBX_REPO" "$SBX_WORKDIR" || fail "git clone"
  fi
  echo "$SBX_WORKDIR" >> /var/lib/sbx/unshallow-pending
fi
# If booted directly from an overlay without [image] enabled, refresh baked repos to branch heads once.
if [ -e /var/lib/sbx/baked ] && ! ls /run/sbx/boot.d/*-image.sh >/dev/null 2>&1; then
  rm -f /var/lib/sbx/baked
  wait_edge
  for d in $(printf '%s\n' "${SBX_WORKDIR:-}" ${SBX_REPO_DIRS:-} | awk 'NF && !seen[$0]++'); do
    [ -d "$d/.git" ] || continue
    state "updating $(basename "$d")"
    b=$(git -C "$d" symbolic-ref --short -q HEAD || true)
    [ "$d" = "${SBX_WORKDIR:-}" ] && b=${SBX_BRANCH:-$b}
    [ -n "$b" ] || continue
    ( cd "$d" && if git fetch --quiet origin "$b" 2>/dev/null; then
        git checkout --quiet -B "$b" FETCH_HEAD && { git branch --quiet --set-upstream-to="origin/$b" "$b" >/dev/null 2>&1 || true; }
      else
        git checkout --quiet -B "$b"
      fi && echo "[sbx] $(basename "$d") is at $(git log -1 --format='%h %s') ($b)" ) \
      || echo "[sbx] warning: could not bring $d to the head of $b; it is as the overlay was baked"
  done
fi
# A preview follows its branch: when asked (`sbx preview`), bring the checkout to the branch's
# head. What was changed here by hand is put aside with git stash, not lost.
if [ "${SBX_SYNC:-0}" = 1 ] && [ ! -e /var/lib/sbx/baked ] && [ -n "${SBX_BRANCH:-}" ] && [ -d "$SBX_WORKDIR/.git" ]; then
  wait_edge
  state syncing
  ( cd "$SBX_WORKDIR" && git fetch --quiet origin "$SBX_BRANCH" \
      && { [ -z "$(git status --porcelain)" ] || git stash push --quiet -u -m "sbx preview, put aside $(date -u +%FT%TZ)"; } \
      && git checkout --quiet -B "$SBX_BRANCH" FETCH_HEAD \
      && echo "[sbx] $SBX_BRANCH is at $(git log -1 --format='%h %s')" ) \
    || echo "[sbx] warning: could not bring $SBX_WORKDIR to the head of $SBX_BRANCH"
fi
mkdir -p "$SBX_WORKDIR"
# The profile's extra repos, side by side under /work. Not fatal.
for url in ${SBX_EXTRA_REPOS:-}; do
  d="/work/$(basename "${url%.git}")"
  [ "$d" = "$SBX_WORKDIR" ] && continue
  if [ ! -d "$d/.git" ]; then
    wait_edge
    if git clone --quiet --depth=1 --single-branch --no-tags -- "$url" "$d" 2>&1; then
      echo "$d" >> /var/lib/sbx/unshallow-pending
    else
      echo "[sbx] warning: could not clone $url"
    fi
  fi
done
