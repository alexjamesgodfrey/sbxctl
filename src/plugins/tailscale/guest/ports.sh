# The profile's published ports ($SBX_PORTS, as name:port:serve:local): each is reached from the
# tailnet at https://<this device>:<port>. With serve=1 that address is mapped to the app's
# loopback port `local` (the same number unless the profile says otherwise); with serve=0 the app
# publishes it itself. Programs find the addresses in SBX_URL (the workspace) and
# SBX_URL_<NAME> (each port).
SBX_URL="https://$(cat /var/lib/sbx/ts-dns-name)"
{
  echo "export SBX_URL=$SBX_URL"
  for entry in ${SBX_PORTS:-}; do
    IFS=: read -r name port _ _ <<<"$entry"
    echo "export SBX_URL_$(echo "$name" | tr 'a-z-' 'A-Z_')=$SBX_URL:$port"
  done
} > /etc/profile.d/sbx-urls.sh
. /etc/profile.d/sbx-urls.sh
# Also for what is run later without a login shell (`sbx setup`, `sbx run`).
{ grep -v '^SBX_URL' /var/lib/sbx/sbx.env; sed 's/^export //' /etc/profile.d/sbx-urls.sh; } > /var/lib/sbx/sbx.env.new
mv /var/lib/sbx/sbx.env.new /var/lib/sbx/sbx.env

# The workspace's own address, from inside it: a program that is told its public origin calls
# itself there. Userspace Tailscale gives the sandbox no route to its own name, so for a profile
# that publishes ports the name points at loopback, and each published port whose number is
# free there (the app listens on another one) goes out to the tailnet and back in through
# Serve, as does 443.
if [ -n "${SBX_PORTS:-}" ]; then
  SBX_OWN_NAME=${SBX_URL#https://}
  grep -q " $SBX_OWN_NAME\$" /etc/hosts || echo "127.0.0.1 $SBX_OWN_NAME" >> /etc/hosts
  for entry in "workspace:443:0:0" $SBX_PORTS; do
    IFS=: read -r _ port _ local <<<"$entry"
    [ "$local" != "$port" ] || continue
    socat "TCP-LISTEN:$port,bind=127.0.0.1,fork,reuseaddr" "EXEC:tailscale nc $SBX_OWN_NAME $port" &
  done
fi

# Ports that were served on an earlier boot and are no longer asked for.
for port in $(cat /var/lib/sbx/served-ports 2>/dev/null); do
  case " ${SBX_PORTS:-} " in *":$port:1:"*) ;; *) tailscale serve --https="$port" off >/dev/null 2>&1 || true ;; esac
done
: > /var/lib/sbx/served-ports
for entry in ${SBX_PORTS:-}; do
  IFS=: read -r name port serve local <<<"$entry"
  [ "$serve" = 1 ] || continue
  tailscale serve --bg --https="$port" "http://127.0.0.1:$local" >/dev/null \
    && { echo "$port" >> /var/lib/sbx/served-ports; echo "[sbx] $name on $SBX_URL:$port"; } \
    || echo "[sbx] warning: could not publish port $port ($name)"
done
