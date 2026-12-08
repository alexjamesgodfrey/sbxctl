# Telemetry setup: store the per-boot bearer token outside the environment and install sbx-psp.
mkdir -p /run/sbx/telemetry
chmod 755 /run/sbx/telemetry
if [ -n "${TELEMETRY_TOKEN:-}" ]; then
  (
    umask 077
    printf '%s\n' "$TELEMETRY_TOKEN" > /run/sbx/telemetry/token
    chmod 600 /run/sbx/telemetry/token
  )
  unset TELEMETRY_TOKEN
fi
if [ -f /run/sbx/telemetry/emit.py ]; then
  install -m 755 /run/sbx/telemetry/emit.py /usr/local/bin/sbx-psp
fi
