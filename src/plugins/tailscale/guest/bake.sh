# The device's identity on the tailnet is one sandbox's: a sandbox made from the image joins as a
# device of its own. (The device this one was is deleted when the sandbox is removed.)
rm -rf /var/lib/tailscale
rm -f /var/lib/sbx/ts-node-id /var/lib/sbx/ts-dns-name /var/lib/sbx/served-ports
exit 0
