# Shared volume caches: package manager caches, bare git mirrors, .t3-runtime, and optional compressed binary packs.
dir="${SBX_CACHE_DIR:-/mnt/sbx-cache}"
mkdir -p \
  "$dir/pkg/uv" \
  "$dir/pkg/pip" \
  "$dir/pkg/npm" \
  "$dir/pkg/pnpm" \
  "$dir/pkg/bun" \
  "$dir/pkg/go/mod" \
  "$dir/pkg/go/build" \
  "$dir/git" \
  "$dir/.t3-runtime" \
  "$dir/bins" 2>/dev/null || true

if getent group sbx >/dev/null 2>&1; then
  chgrp sbx "$dir" "$dir/pkg" "$dir/git" "$dir/.t3-runtime" "$dir/bins" 2>/dev/null || true
  chmod 2775 "$dir" "$dir/pkg" "$dir/git" "$dir/.t3-runtime" "$dir/bins" 2>/dev/null || chmod 1777 "$dir" 2>/dev/null || true
else
  chmod 1777 "$dir" 2>/dev/null || true
fi

if compgen -G "$dir/bins/*.tar.zst" >/dev/null 2>&1 && command -v zstd >/dev/null 2>&1; then
  mkdir -p /var/lib/sbx/cache-bins /usr/local/bin
  for _pack in "$dir"/bins/*.tar.zst; do
    _key=$(basename "$_pack")
    _stamp=$(stat -c '%Y-%s' "$_pack" 2>/dev/null || echo 1)
    _mark="/var/lib/sbx/cache-bins/${_key}.stamp"
    if [ "$(cat "$_mark" 2>/dev/null || true)" != "$_stamp" ]; then
      zstd -dc "$_pack" | tar -xf - -C /usr/local/bin && printf '%s\n' "$_stamp" > "$_mark" || true
    fi
  done
fi
