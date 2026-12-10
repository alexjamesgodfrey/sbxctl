#!/usr/bin/env bash
# Started by T3's boot step only when the T3 server had to start before the aws plugin was done
# trusting the edge's current CA (it waited a minute for /run/sbx/aws-edge-wait). Once that is done,
# if the CA bundle is no longer what the server started with, end the server: the loop that
# supervises it starts it again, and the new one reads the new bundle. The edge's CA changes only
# when a sandbox wakes, so this is the only time it is needed.
#   ca-watch.sh SUM    SUM: `cksum` of /etc/ssl/certs/ca-certificates.crt when the server started
set -u
for _ in $(seq 1 6000); do [ -f /run/sbx/aws-edge-wait ] || break; sleep 0.1; done
# Still not done after ten more minutes: the boot itself is stuck; leave the server alone.
[ -f /run/sbx/aws-edge-wait ] && exit 0
[ -e /run/sbx/stopping ] && exit 0
[ "$(cksum < /etc/ssl/certs/ca-certificates.crt 2>/dev/null || true)" = "${1:-}" ] && exit 0
pid=$(cat /run/sbx/t3-serve.pid 2>/dev/null || true)
[ -n "$pid" ] || exit 0
echo "[sbx] $(date -u +%FT%TZ) the edge CA changed after t3 started; restarting t3"
kill -TERM "$pid" 2>/dev/null || true
