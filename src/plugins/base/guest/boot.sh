# sbx-parallel: boot
# The sandbox's repos: shallow-cloned on the first boot for speed (unshallowed in the background
# by post-unshallow), with the broker host's commit author.
git config --global user.name >/dev/null || git config --global user.name "${SBX_GIT_NAME:-sbx}"
git config --global user.email >/dev/null || git config --global user.email "${SBX_GIT_EMAIL:-sbx@localhost}"
mkdir -p /var/lib/sbx
wait_edge() { while [ -f /run/sbx/aws-edge-wait ]; do sleep 0.05; done; }
if [ -n "${SBX_REPO:-}" ] && [ ! -d "$SBX_WORKDIR/.git" ]; then
  wait_edge
  state cloning
  _cloned=0
  if [ "${SBX_CACHE_GIT_MIRRORS:-0}" = 1 ] && [ -n "${SBX_CACHE_DIR:-}" ]; then
    _slug=$(printf '%s' "$SBX_REPO" | sed -E 's#^https?://[^/]+/##; s#^[^@]+@[^:]+:##; s#\.git$##; s#/#__#g; s#[^A-Za-z0-9._-]+#_#g')
    _mirror="${SBX_CACHE_DIR}/git/${_slug}.git"
    if [ -n "$_slug" ] && [ -f "${_mirror}/HEAD" ]; then
      if ( umask 002; git clone --no-hardlinks --depth=1 --single-branch --no-tags ${SBX_BRANCH:+--branch "$SBX_BRANCH"} -- "$_mirror" "$SBX_WORKDIR" 2>&1 ); then
        git -C "$SBX_WORKDIR" remote set-url origin "$SBX_REPO" 2>/dev/null || true
        if git -C "$SBX_WORKDIR" fetch --quiet --depth=1 --no-tags origin "${SBX_BRANCH:-HEAD}" >/dev/null 2>&1; then
          git -C "$SBX_WORKDIR" reset --quiet --hard FETCH_HEAD >/dev/null 2>&1 || true
        fi
        _cloned=1
      else
        rm -rf "$SBX_WORKDIR"
      fi
    fi
  fi
  if [ "$_cloned" = 0 ]; then
    if [ -n "${SBX_BRANCH:-}" ]; then
      ( umask 002; git clone --depth=1 --single-branch --no-tags --branch "$SBX_BRANCH" -- "$SBX_REPO" "$SBX_WORKDIR" 2>&1 ) \
        || { rm -rf "$SBX_WORKDIR" && ( umask 002; git clone --depth=1 --single-branch --no-tags -- "$SBX_REPO" "$SBX_WORKDIR" ) && ( umask 002; git -C "$SBX_WORKDIR" checkout -b "$SBX_BRANCH" ); } \
        || fail "git clone"
    else
      ( umask 002; git clone --depth=1 --single-branch --no-tags -- "$SBX_REPO" "$SBX_WORKDIR" ) || fail "git clone"
    fi
  fi
  echo "$SBX_WORKDIR" >> /var/lib/sbx/unshallow-pending
elif [ -n "${SBX_REPO:-}" ] && [ -d "$SBX_WORKDIR/.git" ] && [ "${SBX_SYNC:-0}" != 1 ] && [ -n "${SBX_BRANCH:-}" ]; then
  _cur=$(git -C "$SBX_WORKDIR" rev-parse --abbrev-ref HEAD 2>/dev/null || true)
  if [ "$_cur" != "$SBX_BRANCH" ] || [ -f /var/lib/sbx/baked-base ]; then
    wait_edge
    state syncing
    ( umask 002; cd "$SBX_WORKDIR" && {
      { git fetch --quiet --depth=1 origin "$SBX_BRANCH" && git checkout --quiet -B "$SBX_BRANCH" FETCH_HEAD; } \
        || git checkout --quiet -B "$SBX_BRANCH"
    } ) >/dev/null 2>&1 || echo "[sbx] warning: could not switch $SBX_WORKDIR to $SBX_BRANCH"
    rm -f /var/lib/sbx/baked-base 2>/dev/null || true
  fi
elif [ -f /var/lib/sbx/baked-base ]; then
  rm -f /var/lib/sbx/baked-base 2>/dev/null || true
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
    if ( umask 002; git clone --quiet --depth=1 --single-branch --no-tags -- "$url" "$d" 2>&1 ); then
      echo "$d" >> /var/lib/sbx/unshallow-pending
    else
      echo "[sbx] warning: could not clone $url"
    fi
  fi
done
