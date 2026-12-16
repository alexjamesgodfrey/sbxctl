# sbx-parallel: boot
# The first boot of a sandbox made from a baked image (`sbx image bake`): the repos are here
# already, as they were when the image was baked. Bring each to the head of its branch, the main
# one to the branch that was asked for. What the setup scripts made stays where it is, and the
# setup scripts run after this as on every boot. A repo that can't be moved is left as it is.
# On every other boot this does nothing.
if [ -f /run/sbx/bg/image-prefetch.pid ]; then
  read -r _img_bg_pid < /run/sbx/bg/image-prefetch.pid || _img_bg_pid=""
  while [ ! -e /run/sbx/image-prefetch-done ] && [ -n "$_img_bg_pid" ]; do
    _st=$(awk '{print $3}' "/proc/$_img_bg_pid/stat" 2>/dev/null || true)
    [ -z "$_st" ] || [ "$_st" = Z ] || [ "$_st" = X ] && break
    sleep 0.01
  done
  rm -f /run/sbx/bg/image-prefetch.pid /var/lib/sbx/baked /run/sbx/image-prefetch-started /run/sbx/image-prefetch-done
elif [ -e /var/lib/sbx/baked ]; then
  if [ -f /run/sbx/image/update-repos.sh ]; then
    . /run/sbx/image/update-repos.sh
  fi
  rm -f /var/lib/sbx/baked /run/sbx/image-prefetch-started /run/sbx/image-prefetch-done
fi
