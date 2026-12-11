# AWS: point AWS hostnames at the edge sidecar, which re-signs requests with the real credentials.
# /etc/resolv.conf can be read-only, so: the libnss_sbx module covers every glibc program for any
# intercepted name; static /etc/hosts entries cover static Go binaries, which bypass NSS, for the
# common endpoints only.
sed -i '/# sbx-edge$/d' /etc/hosts 2>/dev/null || true
rm -f /run/sbx/nss
# Normally in the image already. A sandbox whose snapshot predates the plugin, or whose CA was
# rotated, gets the name-service module and the edge CA here.
AWS_NSS="/usr/lib/$(uname -m)-linux-gnu/libnss_sbx.so.2"
if [ -f /run/sbx/aws/nss_sbx.c ] && { [ ! -e "$AWS_NSS" ] || ! cmp -s /run/sbx/aws/nss_sbx.c /opt/sbx/nss_sbx.c 2>/dev/null; }; then
  if [ -e "$AWS_NSS" ] && ! command -v gcc >/dev/null 2>&1; then
    echo "[sbx] warning: gcc unavailable; keeping existing $AWS_NSS"
  else
    mkdir -p /opt/sbx
    if gcc -shared -fPIC -O2 -o "${AWS_NSS}.tmp" /run/sbx/aws/nss_sbx.c; then
      chmod 755 "${AWS_NSS}.tmp" && mv -f "${AWS_NSS}.tmp" "$AWS_NSS"
      cp /run/sbx/aws/nss_sbx.c /opt/sbx/nss_sbx.c && chmod 644 /opt/sbx/nss_sbx.c
    else
      rm -f "${AWS_NSS}.tmp"
      fail "could not build the AWS name-service module"
    fi
  fi
fi
grep -Eq '^hosts:.*\bsbx\b' /etc/nsswitch.conf || sed -i -E 's/^hosts:.*/hosts:          files sbx dns/' /etc/nsswitch.conf
EDGE_IP=""
for _ in $(seq 1 400); do EDGE_IP=$(getent hosts edge | awk '{print $1; exit}'); [ -n "$EDGE_IP" ] && break; sleep 0.05; done
[ -n "$EDGE_IP" ] || fail "edge sidecar not reachable"
# EKS cluster Kubernetes API servers (<id>.<cell>.<region>.eks.amazonaws.com) serve a
# cluster-private CA and bearer-token auth (not SigV4), so exclude them from edge interception.
# The AWS EKS control-plane API (eks.<region>.amazonaws.com) remains intercepted.
{
  echo "$EDGE_IP"
  tr ',' '\n' <<<"$SBX_INTERCEPT"
  printf '!.eks.amazonaws.com\n!.eks.amazonaws.com.cn\n'
} > /run/sbx/nss.tmp && mv /run/sbx/nss.tmp /run/sbx/nss
chmod 644 /run/sbx/nss
[ -n "${SBX_EDGE_HOSTS:-}" ] && printf "$EDGE_IP %s # sbx-edge\n" ${SBX_EDGE_HOSTS} >> /etc/hosts
got=$(getent ahostsv4 sts.amazonaws.com | awk '{print $1; exit}')
[ "$got" = "$EDGE_IP" ] || fail "AWS names do not resolve to the edge ($got != $EDGE_IP)"
mkdir -p /run/sbx/bg
touch /run/sbx/aws-edge-wait
(
  trap 'rm -f /run/sbx/aws-edge-wait' EXIT
  for _ in $(seq 1 400); do curl -s -o /dev/null --max-time 1 "http://$EDGE_IP:443/" 2>/dev/null; [ $? -ne 7 ] && break; sleep 0.05; done
  # Trust the CA the edge signs with: it sends it after the host certificate in every handshake. The
  # copy the waking machine sent can be stale (rotated from another machine), so it is the fallback.
  EDGE_CA=/run/sbx/aws/edge-ca.crt
  openssl s_client -connect "$EDGE_IP:443" -servername sts.amazonaws.com -showcerts </dev/null 2>/dev/null \
    | awk '/-----BEGIN CERTIFICATE-----/{n++} n==2{print} n==2&&/-----END CERTIFICATE-----/{exit}' > /run/sbx/aws/edge-ca.live
  openssl x509 -noout -in /run/sbx/aws/edge-ca.live 2>/dev/null && EDGE_CA=/run/sbx/aws/edge-ca.live
  ca_print() { openssl x509 -noout -fingerprint -sha256 -in "$1" 2>/dev/null; }
  if [ -f "$EDGE_CA" ] && [ "$(ca_print "$EDGE_CA")" != "$(ca_print /usr/local/share/ca-certificates/sbx-edge.crt)" ]; then
    cp "$EDGE_CA" /usr/local/share/ca-certificates/sbx-edge.crt && update-ca-certificates >/dev/null 2>&1
    echo "[sbx] trusted the edge CA"
  fi
  if [ -n "${SBX_EDGE_HOSTS:-}" ] && ! grep -q '# sbx-edge$' /etc/hosts 2>/dev/null; then
    printf "$EDGE_IP %s # sbx-edge\n" ${SBX_EDGE_HOSTS} >> /etc/hosts
  fi
) &
echo $! > /run/sbx/bg/aws-edge.pid
echo "[sbx] AWS traffic via edge $EDGE_IP"
