# sbx-parallel: boot
# Docker: dockerd, plus the containers that were running before the last sleep. Not fatal: the
# sandbox works without it.
command -v dockerd >/dev/null 2>&1 || state "installing docker"
# dockerd reads the CA bundle once, when it starts, and pulls from ECR go through the edge: wait,
# a minute at most, for the aws plugin to trust the edge's current CA (see the aws boot step).
for _ in $(seq 1 1200); do [ -f /run/sbx/aws-edge-wait ] || break; sleep 0.05; done
/run/sbx/docker.sh start
