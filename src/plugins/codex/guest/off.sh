# Codex is no longer enabled: park its CLI out of PATH (enabling it again puts it back).
mkdir -p /opt/sbx/disabled
[ -L /usr/bin/codex ] && mv /usr/bin/codex /opt/sbx/disabled/codex
true
