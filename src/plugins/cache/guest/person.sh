# A person's account gets package caches of its own on the volume, people/<account>/pkg, which it
# owns: the sandbox's own are written by root, and not every volume keeps the groups and ACLs that
# sharing one directory between accounts would take. Where that can't be made, the package
# managers' own places in the person's home are used. Sourced by ssh's person.sh with $person and
# $home.
# (Only there when the package caches are on. SBX_CACHE_DIR is in the sandbox's own environment,
# so this works whoever starts it.)
if [ -n "${SBX_CACHE_DIR:-}" ]; then
  _env="/run/sbx/ssh/people/$person.env"
  _own="$SBX_CACHE_DIR/people/$person/pkg"
  { grep -v -E '^(UV_CACHE_DIR|UV_LINK_MODE|PIP_CACHE_DIR|npm_config_cache|pnpm_config_store_dir|BUN_INSTALL_CACHE_DIR|GOMODCACHE)=' "$_env" 2>/dev/null || true; } > "$_env.cache"
  if install -d -o "$person" -g "$person" "$SBX_CACHE_DIR/people/$person" "$_own" "$_own/uv" "$_own/pip" "$_own/npm" "$_own/pnpm" "$_own/bun" "$_own/go" "$_own/go/mod" 2>/dev/null \
      && sudo -u "$person" sh -c 'touch "$1/.mine" && rm "$1/.mine"' sh "$_own/uv" 2>/dev/null; then
    {
      echo "UV_CACHE_DIR=$_own/uv"; echo "PIP_CACHE_DIR=$_own/pip"; echo "npm_config_cache=$_own/npm"; echo "pnpm_config_store_dir=$_own/pnpm"
      echo "BUN_INSTALL_CACHE_DIR=$_own/bun"; echo "GOMODCACHE=$_own/go/mod"
    } >> "$_env.cache"
  else
    # An empty value is "not set" to each of them.
    for _name in UV_CACHE_DIR UV_LINK_MODE PIP_CACHE_DIR npm_config_cache pnpm_config_store_dir BUN_INSTALL_CACHE_DIR GOMODCACHE; do echo "$_name="; done >> "$_env.cache"
  fi
  mv "$_env.cache" "$_env"
fi
