# sbx-parallel: boot
# The sandbox's repos: cloned on the first boot according to SBX_GIT_CLONE (full: depth=1 then
# unshallowed in the background by post-unshallow; thin: depth=1 single-branch without background
# unshallowing; blobless: single-branch history without historical blobs), with the broker host's
# commit author.
git config --global user.name >/dev/null || git config --global user.name "${SBX_GIT_NAME:-sbx}"
git config --global user.email >/dev/null || git config --global user.email "${SBX_GIT_EMAIL:-sbx@localhost}"
mkdir -p /var/lib/sbx
wait_edge() { local n=1200; while [ -f /run/sbx/aws-edge-wait ] && [ "$n" -gt 0 ]; do n=$((n - 1)); sleep 0.05; done; }
[ -f /run/sbx/cache-clone.sh ] && . /run/sbx/cache-clone.sh
_sbx_clone_mode=${SBX_GIT_CLONE:-full}
case "$_sbx_clone_mode" in
  thin) _sbx_clone_opts=(--depth=1 --single-branch --no-tags) ;;
  blobless) _sbx_clone_opts=(--single-branch --no-tags --filter=blob:none) ;;
  *) _sbx_clone_opts=(--depth=1 --single-branch --no-tags) ;;
esac
if [ -n "${SBX_REPO:-}" ] && [ ! -d "$SBX_WORKDIR/.git" ]; then
  # Begun when the instance started, before these files came (core/guest.ts, earlyCloneScript).
  if [ -e /run/sbx/early-clone.lock ]; then
    state cloning
    flock /run/sbx/early-clone.lock true
    if [ -e /run/sbx/early-clone.ok ] && { [ ! -e "$SBX_WORKDIR" ] || rmdir "$SBX_WORKDIR" 2>/dev/null; }; then
      mkdir -p "$(dirname "$SBX_WORKDIR")"
      # Shared with people's accounts before it is in its place, as a clone made in /work would be.
      ! declare -F share_with_people >/dev/null || share_with_people /var/lib/sbx/early-clone
      mv /var/lib/sbx/early-clone "$SBX_WORKDIR" || fail "git clone (moving it to $SBX_WORKDIR)"
    fi
    rm -rf /var/lib/sbx/early-clone
  fi
  if [ -d "$SBX_WORKDIR/.git" ]; then
    :
  elif wait_edge; state cloning; [ -n "${SBX_BRANCH:-}" ]; then
    git clone "${_sbx_clone_opts[@]}" --branch "$SBX_BRANCH" -- "$SBX_REPO" "$SBX_WORKDIR" 2>&1 \
      || { rm -rf "$SBX_WORKDIR" && git clone "${_sbx_clone_opts[@]}" -- "$SBX_REPO" "$SBX_WORKDIR" && git -C "$SBX_WORKDIR" checkout -b "$SBX_BRANCH"; } \
      || fail "git clone"
  else
    git clone "${_sbx_clone_opts[@]}" -- "$SBX_REPO" "$SBX_WORKDIR" || fail "git clone"
  fi
  if [ "$_sbx_clone_mode" = full ]; then
    echo "$SBX_WORKDIR" >> /var/lib/sbx/unshallow-pending
  fi
fi
# A preview follows its branch: when asked (`sbx preview`), bring the checkout to the branch's
# head. What was changed here by hand is put aside with git stash, not lost.
if [ "${SBX_SYNC:-0}" = 1 ] && [ -n "${SBX_BRANCH:-}" ] && [ -d "$SBX_WORKDIR/.git" ]; then
  wait_edge
  state syncing
  _sbx_sync_opts=(--quiet)
  case "$_sbx_clone_mode" in
    thin) _sbx_sync_opts+=(--depth=1 --no-tags) ;;
    blobless) _sbx_sync_opts+=(--no-tags) ;;
  esac
  ( cd "$SBX_WORKDIR" && git fetch "${_sbx_sync_opts[@]}" origin "$SBX_BRANCH" \
      && { [ -z "$(git status --porcelain)" ] || git stash push --quiet -u -m "sbx preview, put aside $(date -u +%FT%TZ)"; } \
      && git checkout --quiet -B "$SBX_BRANCH" FETCH_HEAD \
      && echo "[sbx] $SBX_BRANCH is at $(git log -1 --format='%h %s')" ) \
    || echo "[sbx] warning: could not bring $SBX_WORKDIR to the head of $SBX_BRANCH"
fi
mkdir -p "$SBX_WORKDIR"
# The other repos (the sandbox's own, then the profile's), side by side under /work, each
# `URL` or `URL#BRANCH`: on that branch, made when the repo does not have it. Not fatal.
for spec in ${SBX_EXTRA_REPOS:-}; do
  url=${spec%#*}
  branch=
  [ "$url" = "$spec" ] || branch=${spec##*#}
  d="/work/$(basename "${url%.git}")"
  [ "$d" = "$SBX_WORKDIR" ] && continue
  if [ ! -d "$d/.git" ]; then
    wait_edge
    if git clone --quiet "${_sbx_clone_opts[@]}" ${branch:+--branch "$branch"} -- "$url" "$d" 2>&1 \
      || { [ -n "$branch" ] && rm -rf "$d" && git clone --quiet "${_sbx_clone_opts[@]}" -- "$url" "$d" 2>&1 && git -C "$d" checkout -q -b "$branch"; }; then
      if [ "$_sbx_clone_mode" = full ]; then
        echo "$d" >> /var/lib/sbx/unshallow-pending
      fi
    else
      echo "[sbx] warning: could not clone $url${branch:+ (branch $branch)}"
    fi
  fi
done
unset _sbx_clone_mode _sbx_clone_opts _sbx_sync_opts
