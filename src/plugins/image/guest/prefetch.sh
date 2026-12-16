# Start updating baked repos in the background right after creds/edge initialization so git fetch
# overlaps with sshd, harness setup, rex, and t3 startup; 61-image awaits completion and removes /var/lib/sbx/baked.
if [ -e /var/lib/sbx/baked ] && [ ! -e /run/sbx/image-prefetch-started ]; then
  touch /run/sbx/image-prefetch-started
  rm -f /run/sbx/image-prefetch-done
  mkdir -p /run/sbx/bg
  (
    trap 'touch /run/sbx/image-prefetch-done' EXIT
    umask 002
    . /run/sbx/image/update-repos.sh
  ) &
  echo $! > /run/sbx/bg/image-prefetch.pid
fi
