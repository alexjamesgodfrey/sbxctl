# Tailscale, with userspace networking: gVisor has no TUN device, and it works the same on a VM.
# A workspace whose snapshot predates the plugin gets it now.
if ! command -v tailscaled >/dev/null 2>&1; then
  state "installing tailscale"
  curl -fsSL https://tailscale.com/install.sh | sh >/var/log/tailscale-install.log 2>&1 || fail "tailscale install (see /var/log/tailscale-install.log)"
fi
mkdir -p /var/lib/tailscale /var/run/tailscale
tailscaled --tun=userspace-networking --statedir=/var/lib/tailscale \
  --socket=/var/run/tailscale/tailscaled.sock >/var/log/tailscaled.log 2>&1 &
for _ in $(seq 1 100); do [ -S /var/run/tailscale/tailscaled.sock ] && break; sleep 0.1; done
tailscale up ${TS_AUTHKEY:+--auth-key="$TS_AUTHKEY"} --hostname="$SBX_TS_HOSTNAME" \
  --advertise-tags="$SBX_TS_TAG" --accept-dns=false --timeout=90s || fail "tailscale up"
unset TS_AUTHKEY
tailscale status --json | jq -r '.Self.ID' > /var/lib/sbx/ts-node-id
tailscale status --json | jq -r '.Self.DNSName' | sed 's/\.$//' > /var/lib/sbx/ts-dns-name

# Tailnet services that plugins need (e.g. the model proxy) appear at their real names inside
# the sandbox, so TLS verifies normally.
for fwd in ${SBX_TAILNET_FORWARDS:-}; do
  host=${fwd%:*}; port=${fwd##*:}
  grep -q " $host\$" /etc/hosts || echo "127.0.0.1 $host" >> /etc/hosts
  socat "TCP-LISTEN:$port,bind=127.0.0.1,fork,reuseaddr" "EXEC:tailscale nc $host $port" &
done
