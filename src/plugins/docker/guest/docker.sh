#!/usr/bin/env bash
# Docker inside a sandbox ([sandbox] docker = true; needs the "vm" runtime).
#   docker.sh install   Docker Engine with the buildx and compose plugins (image build, or at boot
#                       for a sandbox whose snapshot predates the setting)
#   docker.sh start     every boot: dockerd, then the containers that were running before sleep
#   docker.sh stop      before the sleep snapshot: stop those containers and dockerd cleanly
set -uo pipefail
RUNNING=/var/lib/sbx/docker-running
# dockerd is alive (an exited dockerd can linger as a zombie, which pgrep would still match).
alive() { ps -o stat= -C dockerd 2>/dev/null | grep -qv '^Z'; }

install_docker() {
  command -v dockerd >/dev/null 2>&1 && return 0
  export DEBIAN_FRONTEND=noninteractive
  . /etc/os-release
  # No init system here: keep the packages from trying to start services while they install.
  printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d && chmod +x /usr/sbin/policy-rc.d
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL "https://download.docker.com/linux/$ID/gpg" -o /etc/apt/keyrings/docker.asc
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/$ID $VERSION_CODENAME stable" \
    > /etc/apt/sources.list.d/docker.list
  apt-get update -qq \
    && apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
  local rc=$?
  rm -f /usr/sbin/policy-rc.d
  return $rc
}

docker_ready() {
  [ -S /var/run/docker.sock ] || return 1
  if command -v curl >/dev/null 2>&1; then
    curl -sf --max-time 1 --unix-socket /var/run/docker.sock http://localhost/_ping >/dev/null 2>&1
  else
    docker info >/dev/null 2>&1
  fi
}

start_docker() {
  install_docker >/var/log/docker-install.log 2>&1 || { echo "[sbx] warning: Docker did not install (see /var/log/docker-install.log)"; return 1; }
  if ! alive; then
    rm -f /var/run/docker.pid
    (nohup dockerd >>/var/log/dockerd.log 2>&1 &)
  fi
  for _ in $(seq 1 1200); do docker_ready && break; sleep 0.05; done
  docker_ready || { echo "[sbx] warning: dockerd did not start (see /var/log/dockerd.log); Docker needs [sandbox] runtime = \"vm\""; return 1; }
  if [ -s "$RUNNING" ]; then
    xargs -r docker start < "$RUNNING" >/dev/null 2>&1 || true
    echo "[sbx] docker: restarted $(wc -l < "$RUNNING" | tr -d ' ') container(s) from before sleep"
  fi
  rm -f "$RUNNING"
  echo "[sbx] docker $(docker version --format '{{.Server.Version}}' 2>/dev/null) ready"
}

stop_docker() {
  alive || return 0
  if [ "${SBX_STOP_ROLLBACK:-0}" = "1" ]; then
    local running_ids
    running_ids=$(docker ps -q 2>/dev/null || true)
    [ -n "$running_ids" ] && printf '%s\n' "$running_ids" | xargs -r docker stop -t 2 >/dev/null 2>&1 || true
  else
    mkdir -p "$(dirname "$RUNNING")"
    docker ps -q > "$RUNNING" 2>/dev/null || true
    [ -s "$RUNNING" ] && xargs -r docker stop -t 20 < "$RUNNING" >/dev/null 2>&1
  fi
  pkill -TERM -x dockerd 2>/dev/null
  for _ in $(seq 1 300); do alive || break; sleep 0.05; done
  alive && pkill -KILL -x dockerd 2>/dev/null
  return 0
}

case ${1:-} in
  install) install_docker ;;
  start) start_docker ;;
  stop) stop_docker ;;
  *) echo "usage: docker.sh install|start|stop" >&2; exit 2 ;;
esac
