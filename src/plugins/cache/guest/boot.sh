# The cache volume (see plugins/cache): prepare the directories the package managers and mirrors use.
# Mirror work runs inside 60-repos.sh (`# sbx-parallel: boot`) via /run/sbx/cache-clone.sh so
# it never blocks harnesses, ssh account setup, or the other parallel boot steps.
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
