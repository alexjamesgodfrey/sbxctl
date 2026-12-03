# sbx-parallel: boot
# Docker: dockerd, plus the containers that were running before the last sleep. Not fatal: the
# sandbox works without it.
command -v dockerd >/dev/null 2>&1 || state "installing docker"
/run/sbx/docker.sh start
