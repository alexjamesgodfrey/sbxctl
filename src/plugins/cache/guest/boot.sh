# The cache volume (see plugins/cache): the directories the package managers and the mirrors use.
# Nothing here may fail the boot: a sandbox without its cache is slower, not broken.
if [ -n "${SBX_CACHE_DIR:-}" ] && [ -d "$SBX_CACHE_DIR" ]; then
  _cache_dirs=""
  [ "${SBX_CACHE_PKG:-0}" = 1 ] && _cache_dirs="pkg/uv pkg/pip pkg/npm pkg/pnpm pkg/bun pkg/go/mod"
  [ "${SBX_CACHE_GIT_MIRRORS:-0}" = 1 ] && _cache_dirs="$_cache_dirs git"
  for _d in $_cache_dirs; do
    mkdir -p "$SBX_CACHE_DIR/$_d" 2>/dev/null || { echo "[sbx] warning: the cache at $SBX_CACHE_DIR can't be written; going without it"; break; }
  done
  unset _cache_dirs _d
else
  echo "[sbx] warning: no cache volume at ${SBX_CACHE_DIR:-(unset)}; going without it"
fi
# A repo that has a mirror on the volume is cloned here, with it, before the repos step (60), which
# then finds the checkout and leaves it. git borrows the objects the mirror has and copies them in
# (--dissociate), so the clone needs the mirror for nothing afterwards. The clone is still of the
# real remote: which commit a branch is at, and every object the mirror lacks, come from there, so
# a mirror that is behind costs only time. A repo without a mirror, and a clone that fails with
# one, are left to the repos step, which clones as it always does.
if [ "${SBX_CACHE_GIT_MIRRORS:-0}" = 1 ] && [ -n "${SBX_GIT_MIRROR_DIR:-}" ] && [ -d "$SBX_GIT_MIRROR_DIR" ]; then
  # A repo's mirror: `<dir>/<name>.git`, the name being the URL without the scheme, a user and
  # `.git`, with `_` for anything but letters, digits, dots and dashes. The same rule as in
  # post-mirror.sh, which makes them. Prints its path when it is there.
  _cache_mirror_of() {
    local m
    m="$SBX_GIT_MIRROR_DIR/$(printf '%s' "$1" | sed -E 's#^[A-Za-z0-9+.-]+://##; s#^[^/@]*@##; s#/+$##; s#\.git$##; s#[^A-Za-z0-9.-]+#_#g').git"
    [ -f "$m/HEAD" ] && [ -d "$m/objects" ] && printf '%s' "$m"
    return 0
  }
  # _cache_clone URL DIR [BRANCH]
  _cache_clone() {
    local url=$1 dir=$2 branch=${3:-} mirror
    [ -d "$dir/.git" ] && return 0
    mirror=$(_cache_mirror_of "$url")
    [ -n "$mirror" ] || return 0
    # As for any clone: the edge sidecar that holds the credentials may still be coming up.
    while [ -f /run/sbx/aws-edge-wait ]; do sleep 0.05; done
    state cloning
    echo "[sbx] cloning $url with the mirror $mirror"
    mkdir -p /var/lib/sbx "$(dirname "$dir")"
    if git clone --reference-if-able "$mirror" --dissociate --depth=1 --single-branch --no-tags ${branch:+--branch "$branch"} -- "$url" "$dir" 2>&1; then
      echo "$dir" >> /var/lib/sbx/unshallow-pending
    else
      echo "[sbx] that failed; $url is cloned without the mirror"
      rm -rf "$dir"
    fi
    return 0
  }
  [ -n "${SBX_REPO:-}" ] && [ -n "${SBX_WORKDIR:-}" ] && _cache_clone "$SBX_REPO" "$SBX_WORKDIR" "${SBX_BRANCH:-}"
  for _spec in ${SBX_EXTRA_REPOS:-}; do
    _url=${_spec%#*}
    _branch=
    [ "$_url" = "$_spec" ] || _branch=${_spec##*#}
    _d="/work/$(basename "${_url%.git}")"
    [ "$_d" = "${SBX_WORKDIR:-}" ] || _cache_clone "$_url" "$_d" "$_branch"
  done
  unset -f _cache_mirror_of _cache_clone
  unset _spec _url _branch _d
fi
