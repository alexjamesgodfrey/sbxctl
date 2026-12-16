#!/usr/bin/env bash
# Keep a bare mirror of each of the sandbox's repos on the cache volume, for the next sandbox to
# clone with (SBX_GIT_MIRROR_DIR; this plugin's boot.sh says how it is used). In the
# background, after the boot: the first mirror of a repo is a full clone.
#
# A mirror is only ever a help. It is made next to its final name and moved into place whole, one
# sandbox at a time (a lock directory), and whoever uses it copes with one that is missing, behind
# or broken.
[ "${SBX_CACHE_GIT_MIRRORS:-0}" = 1 ] && [ -n "${SBX_GIT_MIRROR_DIR:-}" ] || exit 0
mkdir -p "$SBX_GIT_MIRROR_DIR" 2>/dev/null || exit 0
log=${SBX_CACHE_MIRROR_LOG:-/var/log/sbx-cache-mirror.log}
# Fetched again at most this often: several sandboxes of one person start close together.
fresh=${SBX_CACHE_MIRROR_FRESH_SECONDS:-300}
repack_packs=${SBX_CACHE_MIRROR_REPACK_PACKS:-4}
repack_loose=${SBX_CACHE_MIRROR_REPACK_LOOSE:-16}

# The mirror's name for a repo: its URL without the scheme, a user and `.git`, with `_` for
# anything but letters, digits, dots and dashes. The same rule as in boot.sh / cache-clone.sh.
mirror_name() { printf '%s' "$1" | sed -E 's#^[A-Za-z0-9+.-]+://##; s#^[^/@]*@##; s#/+$##; s#\.git$##; s#[^A-Za-z0-9.-]+#_#g'; }

repack_if_needed() {
  local mirror=$1 name=$2 packs loose_dirs
  packs=$(find "$mirror/objects/pack" -maxdepth 1 -type f -name '*.pack' 2>/dev/null | wc -l | tr -d ' ')
  loose_dirs=$(find "$mirror/objects" -maxdepth 1 -type d -name '[0-9a-f][0-9a-f]' 2>/dev/null | wc -l | tr -d ' ')
  if [ "${packs:-0}" -ge "$repack_packs" ] || [ "${loose_dirs:-0}" -ge "$repack_loose" ]; then
    if git -c safe.directory='*' -C "$mirror" repack -a -d -q --write-bitmap-index 2>/dev/null \
        || git -c safe.directory='*' -C "$mirror" repack -a -d -q 2>/dev/null; then
      git -c safe.directory='*' -C "$mirror" prune-packed -q 2>/dev/null || true
      rmdir "$mirror"/objects/[0-9a-f][0-9a-f] 2>/dev/null || true
      echo "[mirror] $name: repacked (was ${packs} packs, ${loose_dirs} loose dirs)"
    fi
  fi
}

mirror_one() {
  local url=$1 name mirror lock tmp now at
  name=$(mirror_name "$url")
  [ -n "$name" ] || return 0
  mirror="$SBX_GIT_MIRROR_DIR/$name.git"
  lock="$SBX_GIT_MIRROR_DIR/.lock-$name"
  now=$(date +%s)
  # A lock left by a sandbox that stopped mid-way is taken over after 30 minutes.
  if [ -d "$lock" ]; then
    at=$(stat -c %Y "$lock" 2>/dev/null || echo "$now")
    [ $((now - at)) -gt 1800 ] && rmdir "$lock" 2>/dev/null
  fi
  mkdir "$lock" 2>/dev/null || { echo "[mirror] $name: another sandbox is at it"; return 0; }
  if [ -f "$mirror/HEAD" ]; then
    at=$(stat -c %Y "$mirror/.sbx-fetched" 2>/dev/null || echo 0)
    if [ $((now - at)) -lt "$fresh" ]; then
      echo "[mirror] $name: fetched $((now - at))s ago"
    elif git -c safe.directory='*' -c maintenance.auto=false -c gc.auto=0 -C "$mirror" fetch --quiet --prune --no-tags origin; then
      touch "$mirror/.sbx-fetched"
      echo "[mirror] $name: fetched"
      repack_if_needed "$mirror" "$name"
    elif git ls-remote --quiet --exit-code "$url" HEAD >/dev/null 2>&1; then
      # The remote answers, so it is the mirror that is broken: made anew on the next boot.
      rm -rf "$mirror"
      echo "[mirror] $name: fetch failed though the remote answers; removed"
    else
      echo "[mirror] $name: fetch failed"
    fi
  else
    tmp="$SBX_GIT_MIRROR_DIR/.tmp-$name-$$"
    rm -rf "$tmp"
    # Branches only: no tags, no pull request refs.
    if git init --quiet --bare "$tmp" && git -C "$tmp" remote add origin -- "$url" \
        && git -C "$tmp" config remote.origin.fetch '+refs/heads/*:refs/heads/*' \
        && git -c safe.directory='*' -c maintenance.auto=false -c gc.auto=0 -C "$tmp" fetch --quiet --no-tags origin \
        && touch "$tmp/.sbx-fetched" && rm -rf "$mirror" && mv "$tmp" "$mirror"; then
      echo "[mirror] $name: made"
    else
      rm -rf "$tmp"
      echo "[mirror] $name: could not be made"
    fi
  fi
  rmdir "$lock" 2>/dev/null
}

(
  exec >>"$log" 2>&1
  echo "[mirror] $(date -u +%FT%TZ) start"
  # An extra repo may be URL#BRANCH: the mirror is of the repo, every branch.
  for url in ${SBX_REPO:-} ${SBX_EXTRA_REPOS:-}; do mirror_one "${url%#*}"; done
  sync -f "$SBX_GIT_MIRROR_DIR" 2>/dev/null || sync
  echo "[mirror] $(date -u +%FT%TZ) done"
) </dev/null >/dev/null 2>&1 &
[ "${SBX_CACHE_MIRROR_WAIT:-0}" = 1 ] && wait
true
