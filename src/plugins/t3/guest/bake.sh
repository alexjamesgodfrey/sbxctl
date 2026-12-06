# T3's own state is one sandbox's: the environment's identity, who is paired with it, its
# projects and threads. The server it runs (runtime/) is what an image is for, and stays.
find /root/.t3 -mindepth 1 -maxdepth 1 ! -name runtime -exec rm -rf {} + 2>/dev/null
[ -z "$(find /root/.t3 -mindepth 1 -maxdepth 1 ! -name runtime 2>/dev/null)" ] || exit 1
rm -f /var/lib/sbx/welcomed /var/lib/sbx/welcomed-t3 /var/lib/sbx/project-added /var/lib/sbx/project-added-* /var/lib/sbx/t3-providers
exit 0
