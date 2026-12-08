# The profile's start command, on its own: it outlives this step, and the steps after it don't wait.
if [ -n "${SBX_START_COMMAND:-}" ] && [ "${SBX_START_SKIP:-0}" != 1 ]; then
  setsid nohup /run/sbx/start/run-start.sh >/dev/null 2>&1 &
fi
