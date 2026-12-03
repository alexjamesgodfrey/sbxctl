# AWS: point AWS hostnames at the edge sidecar, which re-signs requests with the real credentials.
# /etc/resolv.conf can be read-only, so: the libnss_sbx module covers every glibc program for any
# intercepted name; static /etc/hosts entries cover static Go binaries, which bypass NSS, for the
# common endpoints only.
sed -i '/# sbx-edge$/d' /etc/hosts 2>/dev/null || true
rm -f /run/sbx/nss
# Normally in the image already. A sandbox whose snapshot predates the plugin, or whose CA was
# rotated, gets the name-service module and the edge CA here.
AWS_NSS="/usr/lib/$(uname -m)-linux-gnu/libnss_sbx.so.2"
if [ ! -e "$AWS_NSS" ] && [ -f /run/sbx/aws/nss_sbx.c ]; then
  gcc -shared -fPIC -O2 -o "$AWS_NSS" /run/sbx/aws/nss_sbx.c || fail "could not build the AWS name-service module"
fi
grep -Eq '^hosts:.*\bsbx\b' /etc/nsswitch.conf || sed -i -E 's/^hosts:.*/hosts:          files sbx dns/' /etc/nsswitch.conf
if [ -f /run/sbx/aws/edge-ca.crt ] && ! cmp -s /run/sbx/aws/edge-ca.crt /usr/local/share/ca-certificates/sbx-edge.crt; then
  cp /run/sbx/aws/edge-ca.crt /usr/local/share/ca-certificates/sbx-edge.crt && update-ca-certificates >/dev/null 2>&1
  echo "[sbx] trusted the edge CA"
fi
EDGE_IP=""
for _ in $(seq 1 400); do EDGE_IP=$(getent hosts edge | awk '{print $1; exit}'); [ -n "$EDGE_IP" ] && break; sleep 0.05; done
[ -n "$EDGE_IP" ] || fail "edge sidecar not reachable"
{ echo "$EDGE_IP"; tr ',' '\n' <<<"$SBX_INTERCEPT"; } > /run/sbx/nss.tmp && mv /run/sbx/nss.tmp /run/sbx/nss
chmod 644 /run/sbx/nss
[ -n "${SBX_EDGE_HOSTS:-}" ] && printf "$EDGE_IP %s # sbx-edge\n" ${SBX_EDGE_HOSTS} >> /etc/hosts
got=$(getent ahostsv4 sts.amazonaws.com | awk '{print $1; exit}')
[ "$got" = "$EDGE_IP" ] || fail "AWS names do not resolve to the edge ($got != $EDGE_IP)"
for _ in $(seq 1 400); do curl -s -o /dev/null --max-time 1 "http://$EDGE_IP:443/" 2>/dev/null; [ $? -ne 7 ] && break; sleep 0.05; done
echo "[sbx] AWS traffic via edge $EDGE_IP"
