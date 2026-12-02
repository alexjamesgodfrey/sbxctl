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
mkdir -p "$SBX_WORKDIR"
# The profile's extra repos, side by side under /work. Not fatal.
for url in ${SBX_EXTRA_REPOS:-}; do
  d="/work/$(basename "${url%.git}")"
  [ "$d" = "$SBX_WORKDIR" ] && continue
  [ -d "$d/.git" ] || git clone --quiet "$url" "$d" 2>&1 || echo "[sbx] warning: could not clone $url"
done
