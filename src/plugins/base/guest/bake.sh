# What the repos step and the setup scripts leave that an image must not carry.
# The history that is still being fetched in the background: an image taken in the middle of it
# would hold half a fetch.
for _ in $(seq 1 900); do
  [ -s /var/lib/sbx/unshallow-pending ] && pgrep -f 'git .*fetch' >/dev/null || break
  sleep 1
done
# The commit author was whoever baked the image: each sandbox sets its own on its first boot.
git config --global --unset-all user.name 2>/dev/null
git config --global --unset-all user.email 2>/dev/null
# The setup scripts that ran here, so the first boot from the image doesn't run the same ones
# again (run-setup.sh), and when: that was this sandbox's run, not the next one's.
rm -f /var/lib/sbx/baked-setup /var/lib/sbx/setup-status
[ -f /var/lib/sbx/setup-ran ] && mv /var/lib/sbx/setup-ran /var/lib/sbx/baked-setup
# The repos are as they were now; the first boot from the image brings them to their heads.
touch /var/lib/sbx/baked
exit 0
