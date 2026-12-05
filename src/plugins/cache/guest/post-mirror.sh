# Asynchronously maintain a bare git mirror on the shared cache volume so future sandboxes
# cloning this repo start from local objects instead of re-fetching full blobs over the network.
[ "${SBX_CACHE_GIT_MIRRORS:-0}" = 1 ] || exit 0
[ -n "${SBX_CACHE_DIR:-}" ] && [ -n "${SBX_REPO:-}" ] && [ -d "${SBX_WORKDIR:-}/.git" ] || exit 0

_slug=$(printf '%s' "$SBX_REPO" | sed -E 's#^https?://[^/]+/##; s#^[^@]+@[^:]+:##; s#\.git$##; s#/#__#g; s#[^A-Za-z0-9._-]+#_#g')
[ -n "$_slug" ] || exit 0

_git_root="$SBX_CACHE_DIR/git"
_mirror="$_git_root/${_slug}.git"
_lock="$_git_root/.lock-${_slug}"
mkdir -p "$_git_root" 2>/dev/null || exit 0

# Break abandoned locks older than 5 minutes.
if [ -d "$_lock" ]; then
  _lock_ts=$(stat -c '%Y' "$_lock" 2>/dev/null || echo 0)
  _now_ts=$(date +%s 2>/dev/null || echo 0)
  if [ "$_now_ts" -gt 0 ] && [ $((_now_ts - _lock_ts)) -gt 300 ]; then
    rmdir "$_lock" 2>/dev/null || rm -rf "$_lock" 2>/dev/null || true
  fi
fi

mkdir "$_lock" 2>/dev/null || exit 0
trap 'rmdir "$_lock" 2>/dev/null || true' EXIT

_stamp="$_mirror/.sbx-mirror-updated"
_now_ts=$(date +%s 2>/dev/null || echo 0)
if [ -f "$_mirror/HEAD" ] && [ -f "$_stamp" ]; then
  _last_ts=$(stat -c '%Y' "$_stamp" 2>/dev/null || echo 0)
  if [ "$_now_ts" -gt 0 ] && [ $((_now_ts - _last_ts)) -lt 300 ]; then
    exit 0
  fi
fi

if [ -f "$_mirror/HEAD" ]; then
  git -C "$_mirror" fetch --quiet --prune --no-tags origin '+refs/heads/*:refs/heads/*' >/dev/null 2>&1 \
    && touch "$_stamp" 2>/dev/null || true
else
  _tmp="$_git_root/.tmp-${_slug}-$$"
  rm -rf "$_tmp" 2>/dev/null || true
  if git clone --quiet --mirror --no-tags -- "$SBX_REPO" "$_tmp" >/dev/null 2>&1; then
    touch "$_tmp/.sbx-mirror-updated" 2>/dev/null || true
    mv "$_tmp" "$_mirror" 2>/dev/null || rm -rf "$_tmp" 2>/dev/null || true
  else
    rm -rf "$_tmp" 2>/dev/null || true
  fi
fi
