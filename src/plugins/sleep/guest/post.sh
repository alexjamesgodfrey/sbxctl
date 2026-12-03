# The watchdog, on its own: it outlives this step and whatever started the boot.
setsid nohup /run/sbx/sleep/watchdog.sh >/dev/null 2>&1 &
