# sbx-parallel: boot
# The sandbox's repos: shallow-cloned on the first boot for speed (unshallowed in the background
# by post-unshallow), with the broker host's commit author.
git config --global user.name >/dev/null || git config --global user.name "${SBX_GIT_NAME:-sbx}"
git config --global user.email >/dev/null || git config --global user.email "${SBX_GIT_EMAIL:-sbx@localhost}"
mkdir -p /var/lib/sbx
wait_edge() { while [ -f /run/sbx/aws-edge-wait ]; do sleep 0.05; done; }
# A bare mirror of a repo, where a plugin keeps some (SBX_GIT_MIRROR_DIR, the registry's
# `gitMirror`): `<dir>/<name>.git`, the name being the URL without the scheme, a user and `.git`,
# with `_` for anything but letters, digits, dots and dashes. Prints its path when it is there.
mirror_of() {
  [ -n "${SBX_GIT_MIRROR_DIR:-}" ] || return 0
  local m
  m="$SBX_GIT_MIRROR_DIR/$(printf '%s' "$1" | sed -E 's#^[A-Za-z0-9+.-]+://##; s#^[^/@]*@##; s#/+$##; s#\.git$##; s#[^A-Za-z0-9.-]+#_#g').git"
  [ -f "$m/HEAD" ] && [ -d "$m/objects" ] && printf '%s' "$m"
  return 0
}
# clone_repo URL DIR [git clone options]: the shallow clone of one branch. With a mirror, git
# borrows the objects the mirror has and copies them in (--dissociate), so the clone needs the
# mirror for nothing afterwards. The clone is still of the real remote: which commit a branch is
# at, and every object the mirror lacks, come from there, so a mirror that is behind costs only
# time. One that git can't use is skipped, and a clone that fails with it is made again without.
clone_repo() {
  local url=$1 dir=$2 mirror
  shift 2
  mirror=$(mirror_of "$url")
  if [ -n "$mirror" ]; then
    echo "[sbx] cloning $url with the mirror $mirror"
    git clone --reference-if-able "$mirror" --dissociate --depth=1 --single-branch --no-tags "$@" -- "$url" "$dir" && return 0
    echo "[sbx] that failed; cloning $url without the mirror"
    rm -rf "$dir"
  fi
  git clone --depth=1 --single-branch --no-tags "$@" -- "$url" "$dir"
}
if [ -n "${SBX_REPO:-}" ] && [ ! -d "$SBX_WORKDIR/.git" ]; then
  wait_edge
  state cloning
  if [ -n "${SBX_BRANCH:-}" ]; then
    clone_repo "$SBX_REPO" "$SBX_WORKDIR" --branch "$SBX_BRANCH" 2>&1 \
      || { rm -rf "$SBX_WORKDIR" && clone_repo "$SBX_REPO" "$SBX_WORKDIR" && git -C "$SBX_WORKDIR" checkout -b "$SBX_BRANCH"; } \
      || fail "git clone"
  else
    clone_repo "$SBX_REPO" "$SBX_WORKDIR" || fail "git clone"
  fi
  echo "$SBX_WORKDIR" >> /var/lib/sbx/unshallow-pending
fi
# A preview follows its branch: when asked (`sbx preview`), bring the checkout to the branch's
# head. What was changed here by hand is put aside with git stash, not lost.
if [ "${SBX_SYNC:-0}" = 1 ] && [ -n "${SBX_BRANCH:-}" ] && [ -d "$SBX_WORKDIR/.git" ]; then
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
    if clone_repo "$url" "$d" --quiet 2>&1; then
      echo "$d" >> /var/lib/sbx/unshallow-pending
    else
      echo "[sbx] warning: could not clone $url"
    fi
  fi
done
