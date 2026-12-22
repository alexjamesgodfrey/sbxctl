# Invoked by 60-repos.sh inside `# sbx-parallel: boot` so mirror work runs concurrently with
# the rest of the boot group without blocking harnesses or SSH setup.
# A repo that has a mirror on the volume is cloned here, before 60-repos' fallback clone, which
# then finds the checkout and leaves it. git borrows the objects the mirror has and copies them in
# (--dissociate), so the clone needs the mirror for nothing afterwards. The clone is still of the
# real remote: which commit a branch is at, and every object the mirror lacks, come from there, so
# a mirror that is behind costs only time. A repo without a mirror, and a clone that fails with
# one, are left to 60-repos, which clones as it always does.
if [ "${SBX_CACHE_GIT_MIRRORS:-0}" = 1 ] && [ -n "${SBX_GIT_MIRROR_DIR:-}" ] && [ -d "$SBX_GIT_MIRROR_DIR" ]; then
  _cache_clone_mode=${SBX_GIT_CLONE:-full}
  case "$_cache_clone_mode" in
    thin) _cache_clone_opts=(--depth=1 --single-branch --no-tags) ;;
    blobless) _cache_clone_opts=(--single-branch --no-tags --filter=blob:none) ;;
    *) _cache_clone_opts=(--depth=1 --single-branch --no-tags) ;;
  esac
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
    local _ew=1200; while [ -f /run/sbx/aws-edge-wait ] && [ "$_ew" -gt 0 ]; do _ew=$((_ew - 1)); sleep 0.05; done
    state cloning
    echo "[sbx] cloning $url with the mirror $mirror"
    mkdir -p /var/lib/sbx "$(dirname "$dir")"
    if git clone --reference-if-able "$mirror" --dissociate "${_cache_clone_opts[@]}" ${branch:+--branch "$branch"} -- "$url" "$dir" 2>&1; then
      if [ "$_cache_clone_mode" = full ]; then
        echo "$dir" >> /var/lib/sbx/unshallow-pending
      fi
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
  unset _spec _url _branch _d _cache_clone_mode _cache_clone_opts
fi
