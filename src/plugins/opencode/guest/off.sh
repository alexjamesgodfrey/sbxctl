# OpenCode is no longer enabled: park it out of PATH (enabling it again puts it back).
mkdir -p /opt/sbx/disabled
[ -e /usr/local/bin/opencode ] && mv /usr/local/bin/opencode /opt/sbx/disabled/opencode
true
