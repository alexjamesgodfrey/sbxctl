# Rex saves its sessions on SIGTERM, so they are restored on the next wake. (`rex server stop`
# can't find a server that uses --state-dir.)
pkill -TERM -f 'rex server run' 2>/dev/null
for _ in $(seq 1 50); do pgrep -f 'rex server run' >/dev/null || break; sleep 0.2; done
