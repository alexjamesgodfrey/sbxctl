# sbx-parallel: creds
# AWS: point AWS hostnames at the edge sidecar, which re-signs requests with the real credentials.
# /etc/resolv.conf can be read-only, so: the libnss_sbx module covers every glibc program for any
# intercepted name; static /etc/hosts entries cover static Go binaries, which bypass NSS, for the
# common endpoints only.
grep -q '# sbx-edge$' /etc/hosts 2>/dev/null && { sed -i '/# sbx-edge$/d' /etc/hosts 2>/dev/null || true; }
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
# The name the boot checks the edge with: an AWS one, or with no AWS access (an edge only for
# token exchanges) the first name it intercepts.
EDGE_PROBE=sts.amazonaws.com
if [ -n "${SBX_AWS_OFF:-}" ]; then
  EDGE_PROBE=$(tr ',' '\n' <<<"$SBX_INTERCEPT" | grep -v '^!' | sed 's/^\.//' | grep . | head -n1 || true)
fi
# No AWS and no name to intercept: the edge is there for the one store of sandbox secrets only, and
# nothing the sandbox sends goes through it, so there is nothing to check or trust.
EDGE_NONE=
[ -n "$EDGE_PROBE" ] || EDGE_NONE=1
_aws_write_nss() {
  if [ -n "$EDGE_NONE" ]; then
    echo "[sbx] the edge intercepts no names: nothing goes through it, or waits for it"
    return 0
  fi
  EDGE_IP=""
  for _ in $(seq 1 2000); do EDGE_IP=$(getent hosts edge | awk '{print $1; exit}'); [ -n "$EDGE_IP" ] && break; sleep 0.01; done
  [ -n "$EDGE_IP" ] || fail "edge sidecar not reachable"
  # EKS cluster Kubernetes API servers (<id>.<cell>.<region>.eks.amazonaws.com) serve a
  # cluster-private CA and bearer-token auth (not SigV4), so exclude them from edge interception.
  # The AWS EKS control-plane API (eks.<region>.amazonaws.com) remains intercepted.
  {
    echo "$EDGE_IP"
    printf '!.eks.amazonaws.com\n!.eks.amazonaws.com.cn\n'
    tr ',' '\n' <<<"$SBX_INTERCEPT"
  } > /run/sbx/nss.tmp && mv /run/sbx/nss.tmp /run/sbx/nss
  chmod 644 /run/sbx/nss
  [ -n "${SBX_EDGE_HOSTS:-}" ] && printf "$EDGE_IP %s # sbx-edge\n" ${SBX_EDGE_HOSTS} >> /etc/hosts
  got=$(getent ahostsv4 "$EDGE_PROBE" | awk '{print $1; exit}')
  [ "$got" = "$EDGE_IP" ] || fail "$EDGE_PROBE does not resolve to the edge ($got != $EDGE_IP)"
  echo "[sbx] ${SBX_AWS_OFF:+edge (no AWS) }traffic via edge $EDGE_IP"
}
mkdir -p /run/sbx/bg
touch /run/sbx/aws-edge-wait
# Check whether the bundle's edge CA is already baked into the image/snapshot so the background
# task can skip redundant CA updates when the live handshake matches/falls back to it.
# Always record aws-edge.pid so runner.sh waits for edge reachability before marking ready.
EDGE_CA_BAKED=0
if [ -f /run/sbx/aws/edge-ca.crt ] && [ -f /usr/local/share/ca-certificates/sbx-edge.crt ]; then
  if cmp -s /run/sbx/aws/edge-ca.crt /usr/local/share/ca-certificates/sbx-edge.crt; then
    EDGE_CA_BAKED=1
  else
    _b_fp=$(openssl x509 -noout -fingerprint -sha256 -in /run/sbx/aws/edge-ca.crt 2>/dev/null || true)
    _i_fp=$(openssl x509 -noout -fingerprint -sha256 -in /usr/local/share/ca-certificates/sbx-edge.crt 2>/dev/null || true)
    [ -n "$_b_fp" ] && [ "$_b_fp" = "$_i_fp" ] && EDGE_CA_BAKED=1
  fi
fi
[ "$EDGE_CA_BAKED" = "1" ] && touch /run/sbx/aws-edge-ca-baked
(
  fail() { [ -f /run/sbx/failed ] || echo "$1" > /run/sbx/failed; exit 1; }
  trap 'rm -f /run/sbx/aws-edge-wait' EXIT
  _aws_write_nss
  [ -n "$EDGE_NONE" ] && exit 0
  EDGE_CA=/run/sbx/aws/edge-ca.crt
  # Wait for a real TLS handshake returning a certificate chain rather than curl != 7 (fail-closed resets exit 52).
  rm -f /run/sbx/aws/edge-ca.live
  _aws_verify_live_ca() {
    for _ in $(seq 1 2000); do
      if (exec 3<>"/dev/tcp/$EDGE_IP/443") 2>/dev/null; then
        exec 3>&- 2>/dev/null || true
        _live_certs=$(
          if command -v timeout >/dev/null 2>&1; then
            timeout 2 openssl s_client -connect "$EDGE_IP:443" -servername "$EDGE_PROBE" -showcerts </dev/null 2>/dev/null || true
          else
            openssl s_client -connect "$EDGE_IP:443" -servername "$EDGE_PROBE" -showcerts </dev/null 2>/dev/null || true
          fi
        )
        if printf '%s\n' "$_live_certs" | grep -qF -- '-----BEGIN CERTIFICATE-----'; then
          printf '%s\n' "$_live_certs" | awk '/-----BEGIN CERTIFICATE-----/{n++} n==2{print} n==2&&/-----END CERTIFICATE-----/{exit}' > /run/sbx/aws/edge-ca.live
          break
        fi
      fi
      sleep 0.01
    done
    # Trust the CA the edge signs with: it sends it after the host certificate in every handshake. The
    # copy the waking machine sent can be stale (rotated from another machine), so it is the fallback.
    openssl x509 -noout -in /run/sbx/aws/edge-ca.live 2>/dev/null && EDGE_CA=/run/sbx/aws/edge-ca.live
    ca_print() { openssl x509 -noout -fingerprint -sha256 -in "$1" 2>/dev/null; }
    if ! { [ "$EDGE_CA_BAKED" = "1" ] && [ "$EDGE_CA" = /run/sbx/aws/edge-ca.crt ]; }; then
      if [ -f "$EDGE_CA" ] && [ "$(ca_print "$EDGE_CA")" != "$(ca_print /usr/local/share/ca-certificates/sbx-edge.crt)" ]; then
        cp "$EDGE_CA" /usr/local/share/ca-certificates/sbx-edge.crt && update-ca-certificates >/dev/null 2>&1
        echo "[sbx] trusted the edge CA"
      fi
    fi
  }
  if [ "$EDGE_CA_BAKED" = "1" ]; then
    for _ in $(seq 1 2000); do
      if (exec 3<>"/dev/tcp/$EDGE_IP/443") 2>/dev/null; then
        exec 3>&- 2>/dev/null || true
        break
      fi
      sleep 0.01
    done
    if [ -n "${SBX_EDGE_HOSTS:-}" ] && ! grep -q '# sbx-edge$' /etc/hosts 2>/dev/null; then
      printf "$EDGE_IP %s # sbx-edge\n" ${SBX_EDGE_HOSTS} >> /etc/hosts
    fi
    rm -f /run/sbx/aws-edge-wait
    (
      [ -n "${SBX_STREAM_FD:-}" ] && eval "exec ${SBX_STREAM_FD}>&-" 2>/dev/null || true
      _aws_verify_live_ca
    ) </dev/null >/dev/null 2>&1 &
  else
    _aws_verify_live_ca
    if [ -n "${SBX_EDGE_HOSTS:-}" ] && ! grep -q '# sbx-edge$' /etc/hosts 2>/dev/null; then
      printf "$EDGE_IP %s # sbx-edge\n" ${SBX_EDGE_HOSTS} >> /etc/hosts
    fi
  fi
) &
echo $! > /run/sbx/bg/aws-edge.pid
