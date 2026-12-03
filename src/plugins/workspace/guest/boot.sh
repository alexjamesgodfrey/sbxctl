# The workspace's repos: cloned on the first boot (after that they live in the snapshot), with the
# broker host's commit author.
git config --global user.name >/dev/null || git config --global user.name "${SBX_GIT_NAME:-sbx}"
git config --global user.email >/dev/null || git config --global user.email "${SBX_GIT_EMAIL:-sbx@localhost}"
if [ -n "${SBX_REPO:-}" ] && [ ! -d "$SBX_WORKDIR/.git" ]; then
  state cloning
  if [ -n "${SBX_BRANCH:-}" ]; then
    git clone --branch "$SBX_BRANCH" "$SBX_REPO" "$SBX_WORKDIR" 2>&1 \
      || { git clone "$SBX_REPO" "$SBX_WORKDIR" && git -C "$SBX_WORKDIR" checkout -b "$SBX_BRANCH"; } \
      || fail "git clone"
  else
    git clone "$SBX_REPO" "$SBX_WORKDIR" || fail "git clone"
  fi
fi
# A preview follows its branch: when asked (`sbx preview`), bring the checkout to the branch's
# head. What was changed here by hand is put aside with git stash, not lost.
if [ "${SBX_SYNC:-0}" = 1 ] && [ -n "${SBX_BRANCH:-}" ] && [ -d "$SBX_WORKDIR/.git" ]; then
  state syncing
  ( cd "$SBX_WORKDIR" && git fetch --quiet origin "$SBX_BRANCH" \
      && { { git diff --quiet && git diff --cached --quiet; } || git stash push --quiet -u -m "sbx preview, put aside $(date -u +%FT%TZ)"; } \
      && git checkout --quiet -B "$SBX_BRANCH" FETCH_HEAD \
      && echo "[sbx] $SBX_BRANCH is at $(git log -1 --format='%h %s')" ) \
    || echo "[sbx] warning: could not bring $SBX_WORKDIR to the head of $SBX_BRANCH"
fi
mkdir -p "$SBX_WORKDIR"
# The profile's extra repos, side by side under /work. Not fatal.
for url in ${SBX_EXTRA_REPOS:-}; do
  d="/work/$(basename "${url%.git}")"
  [ "$d" = "$SBX_WORKDIR" ] && continue
  [ -d "$d/.git" ] || git clone --quiet "$url" "$d" 2>&1 || echo "[sbx] warning: could not clone $url"
done
