# The gateway: the control plane reaches published ports through the provider's proxy, which
# connects to this sandbox's own address. forward.py passes each port on from there to the app on
# loopback, and is started again if it ends, until the sandbox stops.
if [ -n "${SBX_GATEWAY_PORTS:-}" ]; then
  (while [ ! -e /run/sbx/stopping ]; do
     python3 /run/sbx/gateway/forward.py >>/var/log/sbx-gateway.log 2>&1
     [ -e /run/sbx/stopping ] || sleep 5
   done) &
  echo "[sbx] gateway: published ports on this sandbox's own address"
fi
