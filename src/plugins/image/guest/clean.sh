#!/usr/bin/env bash
# Run by `sbx image bake` in its throwaway sandbox, after the setup scripts and the stop steps
# and just before the snapshot that becomes the image.
#
# That sandbox ran only the repos step, the setup scripts and the credential plugins' steps: no
# account was made in it, no host key, no network identity, and no agent or app ever started.
# What is left to take out is the little that the repos step and the boot itself keep about one
# sandbox. It prints "baked" last when all of it worked.
set -uo pipefail
# The history that is still being fetched in the background: an image taken in the middle of it
# would hold half a fetch.
alive_git_fetch() {
  local p line rest
  for p in $(pgrep -f 'git .*fetch' 2>/dev/null); do
    [ "$p" = "$$" ] && continue
    IFS= read -r line < "/proc/$p/stat" 2>/dev/null || continue
    rest="${line##*) }"
    case "${rest%% *}" in ""|Z|X) ;; *) return 0 ;; esac
  done
  return 1
}
for _ in $(seq 1 4500); do
  [ -s /var/lib/sbx/unshallow-pending ] && alive_git_fetch || break
  sleep 0.2
done
# The commit author was whoever baked the image: each sandbox sets its own on its first boot.
git config --global --unset-all user.name 2>/dev/null
git config --global --unset-all user.email 2>/dev/null
# This sandbox's name and owner, and how its setup went: the next boot writes its own.
rm -f /var/lib/sbx/sbx.env /var/lib/sbx/setup-status
# Logs, histories and temporary files of the bake itself.
find /var/log -type f -delete 2>/dev/null
rm -f /root/.bash_history /root/.lesshst /root/.viminfo /root/.python_history /root/.node_repl_history
find /tmp /var/tmp -mindepth 1 -delete 2>/dev/null
# Pre-bake /work sharing ACLs so ssh boot skips recursive find/setfacl on every sandbox start.
if [ -d /work ]; then
  getent group sbx >/dev/null || groupadd sbx
  chgrp -R sbx /work && chmod -R g+rwX /work && find /work -type d -exec chmod g+s {} +
  command -v setfacl >/dev/null 2>&1 && find /work -type d -exec setfacl -m g:sbx:rwX -m d:g:sbx:rwX {} + 2>/dev/null || true
fi
# git reads a file again when it was written in the same second as the index or later, as many of a
# fresh clone are: write each index once more, now that its files are older.
sleep 1.1
for d in /work/*; do
  [ -d "$d/.git" ] && git -C "$d" update-index -q --refresh --force-write-index >/dev/null 2>&1
done
# For the first boot from the image: the repos are here, to be brought to their heads (boot.sh).
mkdir -p /var/lib/sbx && touch /var/lib/sbx/baked || exit 1
sync
echo baked
