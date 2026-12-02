# Claude is no longer enabled: park its CLI out of PATH (enabling it again puts it back).
mkdir -p /opt/sbx/disabled
[ -L /usr/bin/claude ] && mv /usr/bin/claude /opt/sbx/disabled/claude
true
