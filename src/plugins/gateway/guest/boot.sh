# sbx-parallel: boot
# The gateway: the control plane reaches published ports through the provider's proxy, which
# connects to this sandbox's own address. forward.py takes the gateway's requests there, on one
# port, and passes each on to its app on loopback. It is started again if it ends, until the
# sandbox stops.
if [ -n "${SBX_GATEWAY_PORTS:-}" ] && [ -n "${SBX_GATEWAY_SECRET:-}" ]; then
  (while [ ! -e /run/sbx/stopping ]; do
     python3 /run/sbx/gateway/forward.py >>/var/log/sbx-gateway.log 2>&1
     [ -e /run/sbx/stopping ] || sleep 5
   done) &
  echo "[sbx] gateway: published ports for the control plane, on port 9933"
fi
