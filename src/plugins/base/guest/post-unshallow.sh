# Finish full git history and tags in the background without blocking setup, welcome, or panes.
case "${SBX_GIT_CLONE:-full}" in
  thin|blobless) exit 0 ;;
esac
[ -s /var/lib/sbx/unshallow-pending ] || exit 0
(
  exec >>/var/log/sbx-unshallow.log 2>&1
  echo "[unshallow] $(date -u +%FT%TZ) start"
  while IFS= read -r d; do
    [ -d "$d/.git" ] || continue
    git -C "$d" config remote.origin.fetch '+refs/heads/*:refs/remotes/origin/*' || true
    if [ -f "$d/.git/shallow" ]; then
      git -C "$d" fetch --quiet --unshallow --tags 2>/dev/null || git -C "$d" fetch --quiet --unshallow 2>/dev/null || true
    else
      git -C "$d" fetch --quiet origin --tags 2>/dev/null || git -C "$d" fetch --quiet --tags 2>/dev/null || true
    fi
    echo "[unshallow] done: $d ($(date -u +%FT%TZ))"
  done < /var/lib/sbx/unshallow-pending
  rm -f /var/lib/sbx/unshallow-pending
) </dev/null >/dev/null 2>&1 &
true
