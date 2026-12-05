# Antigravity is no longer enabled: park its CLI launcher out of PATH (enabling it again puts it back).
mkdir -p /opt/sbx/disabled
[ -L /usr/local/bin/agy ] && mv /usr/local/bin/agy /opt/sbx/disabled/agy
