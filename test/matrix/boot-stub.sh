#!/bin/sh
# A stand-in for a program a plugin's image layer installs (boot.ts): notes that it ran and does
# nothing, but for the daemons a boot waits on, which open the socket or port they would.
name=$(basename "$0")
printf '%s\n' "$name $*" >> /var/log/sbx-stubs.log
listen() {
  python3 - "$1" <<'PY' &
import os, socket, sys, time
path = sys.argv[1]
os.makedirs(os.path.dirname(path), exist_ok=True)
try:
    os.unlink(path)
except FileNotFoundError:
    pass
s = socket.socket(socket.AF_UNIX)
s.bind(path)
s.listen()
time.sleep(10**9)
PY
  wait
}
listen_http() {
  python3 - "$1" <<'PY' &
import os, socket, sys
path = sys.argv[1]
os.makedirs(os.path.dirname(path), exist_ok=True)
try:
    os.unlink(path)
except FileNotFoundError:
    pass
s = socket.socket(socket.AF_UNIX)
s.bind(path)
s.listen()
while True:
    try:
        c, _ = s.accept()
        c.settimeout(0.5)
        try:
            c.recv(4096)
        except OSError:
            pass
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
        c.close()
    except OSError:
        pass
PY
  _lp=$!
  trap 'kill "$_lp" 2>/dev/null || true; exit 0' TERM INT
  wait "$_lp"
}
case "$name ${1:-}" in
  "t3 serve" | "t3 __service-launcher")
    mkdir -p /opt/stubs/www && echo ok > /opt/stubs/www/index.html
    exec python3 -m http.server 3773 --bind 127.0.0.1 --directory /opt/stubs/www >/dev/null 2>&1 ;;
  "tailscaled "*) listen /var/run/tailscale/tailscaled.sock ;;
  "rex server") listen /run/rex/server.sock ;;
  "rex serve") listen /run/rex/serve.sock ;;
  "dockerd "*) listen_http /var/run/docker.sock ;;
esac
exit 0
