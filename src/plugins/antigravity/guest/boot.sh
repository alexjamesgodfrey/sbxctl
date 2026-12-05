# sbx-parallel: boot
# Antigravity CLI: on PATH as `agy`, and enabled in T3 Code's server settings.
[ -L /opt/sbx/disabled/agy ] && mv /opt/sbx/disabled/agy /usr/local/bin/agy
if ! command -v agy >/dev/null 2>&1; then
  state "installing antigravity"
  /run/sbx/antigravity/install.sh >/var/log/antigravity-install.log 2>&1 \
    || echo "[sbx] warning: antigravity did not install (see /var/log/antigravity-install.log)"
fi
/run/sbx/antigravity/enable-t3.sh /root || echo "[sbx] warning: could not enable antigravity in T3 settings"
