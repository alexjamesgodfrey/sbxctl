#!/usr/bin/env bash
# For `sbx image bake`: after the stop steps and before the snapshot that becomes an image. The
# plugins' bake steps run in order, each taking out what belongs to this one sandbox or to one
# person (an account, a device identity, pairing, history), then what is sbxctl's own goes.
#
# Unlike a stop, this must not half-work: a step that fails ends it, and the broker then makes no
# image. An image with someone's account in it is worse than none.
set -uo pipefail
[ -e /run/sbx/stopped ] || { echo "bake: the sandbox was not stopped first"; exit 1; }
for step in /run/sbx/bake.d/*.sh; do
  [ -f "$step" ] || continue
  name=$(basename "$step" .sh); name=${name#*-}
  bash "$step" || { echo "bake: the ${name} step failed"; exit 1; }
done
# sbxctl's own. This sandbox's name and owner: written anew on every boot.
rm -f /var/lib/sbx/sbx.env /var/lib/sbx/sbx.env.new
# What this boot logged, and what root typed or left lying about.
find /var/log -type f -delete 2>/dev/null
rm -f /root/.bash_history /root/.lesshst /root/.viminfo /root/.python_history /root/.node_repl_history
find /tmp /var/tmp -mindepth 1 -delete 2>/dev/null
sync
echo baked
