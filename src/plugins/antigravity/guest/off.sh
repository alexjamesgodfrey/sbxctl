# Antigravity is no longer enabled: park its CLI out of PATH (enabling it again puts it back).
# A sign-in someone made stays where it is, in their own ~/.gemini and in T3's profile.
mkdir -p /opt/sbx/disabled
[ -e /usr/local/bin/agy ] && mv /usr/local/bin/agy /opt/sbx/disabled/agy
true
