# AWS: point AWS hostnames at the edge sidecar, which re-signs requests with the real credentials.
# /etc/resolv.conf can be read-only, so: the libnss_sbx module covers every glibc program for any
# intercepted name; static /etc/hosts entries cover static Go binaries, which bypass NSS, for the
# common endpoints only.
sed -i '/# sbx-edge$/d' /etc/hosts 2>/dev/null || true
rm -f /run/sbx/nss
EDGE_IP=""
for _ in $(seq 1 100); do EDGE_IP=$(getent hosts edge | awk '{print $1; exit}'); [ -n "$EDGE_IP" ] && break; sleep 0.2; done
[ -n "$EDGE_IP" ] || fail "edge sidecar not reachable"
{ echo "$EDGE_IP"; tr ',' '\n' <<<"$SBX_INTERCEPT"; } > /run/sbx/nss.tmp && mv /run/sbx/nss.tmp /run/sbx/nss
chmod 644 /run/sbx/nss
for h in ${SBX_EDGE_HOSTS:-}; do echo "$EDGE_IP $h # sbx-edge" >> /etc/hosts; done
got=$(getent ahostsv4 sts.amazonaws.com | awk '{print $1; exit}')
[ "$got" = "$EDGE_IP" ] || fail "AWS names do not resolve to the edge ($got != $EDGE_IP)"
for _ in $(seq 1 100); do curl -s -o /dev/null --max-time 1 "http://$EDGE_IP:443/" 2>/dev/null; [ $? -ne 7 ] && break; sleep 0.2; done
echo "[sbx] AWS traffic via edge $EDGE_IP"
