#!/usr/bin/env bash
# Runs on every wake, as the sandbox's main process. Uploaded fresh by the broker each time,
# so changes here apply to existing workspaces without rebuilding their snapshots.
set -uo pipefail
mkdir -p /var/log /var/lib/sbx
exec > >(tee -a /var/log/sbx-boot.log) 2>&1

state() { echo "$1" > /run/sbx/state; echo "[sbx] $(date -u +%FT%TZ) $1"; }
fail() { state "failed: $1"; sleep infinity; }

set -a; . /run/sbx/env; set +a
rm -f /run/sbx/env
# Workspace settings (SBX_*, no credentials) for scripts run later via `sbx setup` / `sbx run`.
env | grep '^SBX_' | sed "s/'/'\\''/g; s/=\(.*\)/='\1'/" > /var/lib/sbx/sbx.env
state booting

# ---- Point AWS hostnames at the edge sidecar (the re-signing gateway).
# /etc/resolv.conf is read-only under Modal, so: the libnss_sbx module covers every glibc
# program for any *.amazonaws.com name; static /etc/hosts entries cover static Go binaries,
# which bypass NSS, for the common endpoints only.
sed -i '/# sbx-edge$/d' /etc/hosts 2>/dev/null || true
rm -f /run/sbx/nss
if [ "${SBX_EDGE:-0}" = 1 ]; then
  EDGE_IP=""
  for _ in $(seq 1 100); do EDGE_IP=$(getent hosts edge | awk '{print $1; exit}'); [ -n "$EDGE_IP" ] && break; sleep 0.2; done
  [ -n "$EDGE_IP" ] || fail "edge sidecar not reachable"
  { echo "$EDGE_IP"; tr ',' '\n' <<<"$SBX_INTERCEPT"; } > /run/sbx/nss.tmp && mv /run/sbx/nss.tmp /run/sbx/nss
  chmod 644 /run/sbx/nss
  for h in ${SBX_EDGE_HOSTS:-}; do echo "$EDGE_IP $h # sbx-edge" >> /etc/hosts; done
  got=$(getent ahostsv4 sts.amazonaws.com | awk '{print $1; exit}')
  [ "$got" = "$EDGE_IP" ] || fail "AWS names do not resolve to the edge ($got != $EDGE_IP)"
  for _ in $(seq 1 100); do curl -s -o /dev/null --max-time 1 "http://$EDGE_IP:443/" 2>/dev/null; [ $? -ne 7 ] && break; sleep 0.2; done
  echo "[sbx] AWS traffic via edge $EDGE_IP"
fi

# ---- Tailscale (userspace networking: gVisor has no TUN device, and it works the same on "vm").
if [ "${SBX_NETWORK}" = tailscale ]; then
  mkdir -p /var/lib/tailscale /var/run/tailscale
  tailscaled --tun=userspace-networking --statedir=/var/lib/tailscale \
    --socket=/var/run/tailscale/tailscaled.sock >/var/log/tailscaled.log 2>&1 &
  for _ in $(seq 1 100); do [ -S /var/run/tailscale/tailscaled.sock ] && break; sleep 0.1; done
  tailscale up ${TS_AUTHKEY:+--auth-key="$TS_AUTHKEY"} --hostname="$SBX_TS_HOSTNAME" \
    --advertise-tags="$SBX_TS_TAG" --accept-dns=false --timeout=90s || fail "tailscale up"
  unset TS_AUTHKEY
  tailscale status --json | jq -r '.Self.ID' > /var/lib/sbx/ts-node-id
  tailscale status --json | jq -r '.Self.DNSName' | sed 's/\.$//' > /var/lib/sbx/ts-dns-name

  # Tailnet services (e.g. the model gateway) appear at their real names inside the sandbox.
  for fwd in ${SBX_TAILNET_FORWARDS:-}; do
    host=${fwd%:*}; port=${fwd##*:}
    grep -q " $host\$" /etc/hosts || echo "127.0.0.1 $host" >> /etc/hosts
    socat "TCP-LISTEN:$port,bind=127.0.0.1,fork,reuseaddr" "EXEC:tailscale nc $host $port" &
  done
fi

# ---- Optional second tailnet (e.g. the company one): its own userspace tailscaled, used only
# for Tailscale SSH to hosts there. No keys: the tailnet identity is the credential.
if [ "${SBX_NETWORK}" = tailscale ] && [ -n "${SBX_TS2_NAME:-}" ]; then
  T2DIR="/var/lib/tailscale-$SBX_TS2_NAME"; T2SOCK="/var/run/tailscale-$SBX_TS2_NAME/tailscaled.sock"
  mkdir -p "$T2DIR" "$(dirname "$T2SOCK")"
  tailscaled --tun=userspace-networking --statedir="$T2DIR" --socket="$T2SOCK" --port=0 \
    >"/var/log/tailscaled-$SBX_TS2_NAME.log" 2>&1 &
  for _ in $(seq 1 100); do [ -S "$T2SOCK" ] && break; sleep 0.1; done
  if tailscale --socket="$T2SOCK" up ${TS2_AUTHKEY:+--auth-key="$TS2_AUTHKEY"} --hostname="$SBX_TS2_HOSTNAME" \
      --advertise-tags="$SBX_TS2_TAG" --accept-dns=false --timeout=90s; then
    tailscale --socket="$T2SOCK" status --json | jq -r '.Self.ID' > /var/lib/sbx/ts2-node-id
    mkdir -p /root/.ssh && chmod 700 /root/.ssh && touch /root/.ssh/config
    sed -i '/# >>> sbx/,/# <<< sbx/d' /root/.ssh/config
    { echo "# >>> sbx (managed: $SBX_TS2_NAME tailnet, Tailscale SSH)"
      for t in ${SBX_TS2_SSH:-}; do
        IFS== read -r alias host user <<<"$t"
        printf 'Host %s %s\n  HostName %s\n  User %s\n  ProxyCommand tailscale --socket=%s nc %%h %%p\n  StrictHostKeyChecking accept-new\n  UserKnownHostsFile /root/.ssh/known_hosts\n' \
          "$alias" "$host" "$host" "$user" "$T2SOCK"
      done
      echo "# <<< sbx"; } >> /root/.ssh/config
    chmod 600 /root/.ssh/config
    echo "[sbx] joined the $SBX_TS2_NAME tailnet; ssh targets: ${SBX_TS2_SSH:-none}"
  else
    echo "[sbx] warning: could not join the $SBX_TS2_NAME tailnet"
  fi
  unset TS2_AUTHKEY
fi

# ---- Docker ([sandbox] docker): dockerd, plus the containers that were running before sleep.
# Non-fatal: the workspace works without it.
if [ "${SBX_DOCKER:-0}" = 1 ] && [ -x /run/sbx/docker.sh ]; then
  command -v dockerd >/dev/null 2>&1 || state "installing docker"
  /run/sbx/docker.sh start
fi

# ---- Agents on/off for this profile (SBX_AGENTS). A disabled agent's CLI is parked out of PATH,
# its T3 provider is disabled and its Rex pane closed; enabling it again reverses all of that.
has_agent() { case " ${SBX_AGENTS:-claude codex} " in *" $1 "*) return 0;; *) return 1;; esac; }
mkdir -p /opt/sbx/disabled /root/.t3/userdata
[ -f /root/.t3/userdata/settings.json ] || echo '{}' > /root/.t3/userdata/settings.json
for pair in claude:claudeAgent codex:codex; do
  agent=${pair%%:*}; provider=${pair##*:}; bin=/usr/bin/$agent
  if has_agent "$agent"; then
    [ -L "/opt/sbx/disabled/$agent" ] && mv "/opt/sbx/disabled/$agent" "$bin"
    enabled=true
  else
    [ -L "$bin" ] && mv "$bin" "/opt/sbx/disabled/$agent"
    enabled=false
  fi
  jq --arg p "$provider" --argjson on "$enabled" \
    '.providerInstances[$p] = ((.providerInstances[$p] // {driver: $p}) + {enabled: $on})' \
    /root/.t3/userdata/settings.json > /root/.t3/userdata/settings.json.tmp \
    && mv /root/.t3/userdata/settings.json.tmp /root/.t3/userdata/settings.json
done
echo "[sbx] agents: ${SBX_AGENTS:-claude codex}"

# ---- Agent configuration (placeholders only; the real credentials live outside).
if [ -n "${ANTHROPIC_BASE_URL:-}" ]; then
  mkdir -p /root/.claude
  [ -f /root/.claude/settings.json ] || echo '{}' > /root/.claude/settings.json
  jq --arg u "$ANTHROPIC_BASE_URL" '.env.ANTHROPIC_BASE_URL=$u | .env.ANTHROPIC_AUTH_TOKEN="sbx-placeholder"' \
    /root/.claude/settings.json > /root/.claude/settings.json.tmp && mv /root/.claude/settings.json.tmp /root/.claude/settings.json
fi
if [ "${SBX_CODEX_AUTH:-gateway}" = api-key ]; then
  # Straight to OpenAI: Codex sends the placeholder OPENAI_API_KEY and Modal's egress layer
  # replaces the Authorization header with the real key.
  mkdir -p /root/.codex
  cat > /root/.codex/config.toml <<CODEX
model_provider = "sbx-openai"
[model_providers.sbx-openai]
name = "OpenAI API (key added at the sbx egress)"
base_url = "https://api.openai.com/v1"
wire_api = "responses"
env_key = "OPENAI_API_KEY"
requires_openai_auth = false
supports_websockets = false
CODEX
elif [ -n "${SBX_OPENAI_BASE_URL:-}" ]; then
  mkdir -p /root/.codex
  cat > /root/.codex/config.toml <<CODEX
model_provider = "sbx"
[model_providers.sbx]
name = "sbx gateway"
base_url = "${SBX_OPENAI_BASE_URL}"
wire_api = "responses"
requires_openai_auth = false
supports_websockets = false
experimental_bearer_token = "sbx-placeholder"
CODEX
fi
git config --global user.name >/dev/null || git config --global user.name "${SBX_GIT_NAME:-sbx}"
git config --global user.email >/dev/null || git config --global user.email "${SBX_GIT_EMAIL:-sbx@localhost}"

# ---- Keep the T3 server on the version the broker asks for.
if [ "$(t3 --version 2>/dev/null | awk '{print $2}')" != "v${SBX_T3_VERSION}" ]; then
  state "installing t3 ${SBX_T3_VERSION}"
  npm i -g "t3@${SBX_T3_VERSION}" >/var/log/t3-install.log 2>&1 || fail "t3 install"
fi

# ---- Neovim with your config (non-fatal).
[ "${SBX_NVIM:-0}" = 1 ] && [ -x /run/sbx/nvim.sh ] && /run/sbx/nvim.sh

# ---- Repo (first boot only; after that it lives in the snapshot).
if [ -n "${SBX_REPO:-}" ] && [ ! -d "$SBX_WORKDIR/.git" ]; then
  state cloning
  if [ -n "${SBX_BRANCH:-}" ]; then
    git clone --branch "$SBX_BRANCH" "$SBX_REPO" "$SBX_WORKDIR" 2>&1 \
      || { git clone "$SBX_REPO" "$SBX_WORKDIR" && git -C "$SBX_WORKDIR" checkout -b "$SBX_BRANCH"; } \
      || fail "git clone"
  else
    git clone "$SBX_REPO" "$SBX_WORKDIR" || fail "git clone"
  fi
fi
mkdir -p "$SBX_WORKDIR"
# Profile repos: cloned once, side by side under /work (non-fatal).
EXTRA_DIRS=""
for url in ${SBX_EXTRA_REPOS:-}; do
  d="/work/$(basename "${url%.git}")"
  [ "$d" = "$SBX_WORKDIR" ] && continue
  EXTRA_DIRS="$EXTRA_DIRS $d"
  [ -d "$d/.git" ] || git clone --quiet "$url" "$d" 2>&1 || echo "[sbx] warning: could not clone $url"
done

# ---- Interactive claude/codex skip first-run onboarding and trust every repo under /work.
# Before T3 starts: T3 runs claude as it comes up, and a claude that finds no config writes a
# fresh one, which would discard these settings.
dirs=$(ls -d /work/*/ 2>/dev/null | sed 's:/$::' | jq -R . | jq -s .)
{ cat /root/.claude.json 2>/dev/null || echo '{}'; } | jq --argjson dirs "${dirs:-[]}" '.hasCompletedOnboarding = true
  | .projects = ((.projects // {}) + ([$dirs[] | {(.): {hasTrustDialogAccepted: true, hasCompletedProjectOnboarding: true}}] | add // {}))' \
  > /root/.claude.json.tmp && mv /root/.claude.json.tmp /root/.claude.json
if [ -f /root/.codex/config.toml ]; then
  for d in /work/*/; do
    d=${d%/}; grep -qF "[projects.\"$d\"]" /root/.codex/config.toml || printf '\n[projects."%s"]\ntrust_level = "trusted"\n' "$d" >> /root/.codex/config.toml
  done
fi

# ---- Rex server: a Rex host at https://<tailnet name>:$SBX_REX_PORT. Tailscale Serve passes the
# caller's identity to the tailnet-serve socket; only identified tailnet users get in, and the
# tailnet policy decides who can reach this device at all.
if [ "${SBX_REX:-0}" = 1 ] && command -v rex >/dev/null; then
  mkdir -p /run/rex /var/lib/rex
  rm -f /run/rex/server.sock /run/rex/serve.sock
  (cd "$SBX_WORKDIR" 2>/dev/null || cd /root
   while [ ! -e /run/sbx/stopping ]; do
     rex server run --listen /run/rex/server.sock --state-dir /var/lib/rex --log-format text \
       --extra-listen tailnet-serve:///run/rex/serve.sock --tailnet-allow-identified >>/var/log/rex.log 2>&1
     [ -e /run/sbx/stopping ] || { echo "[sbx] rex exited; restarting"; sleep 2; }
   done) &
  for _ in $(seq 1 100); do [ -S /run/rex/serve.sock ] && break; sleep 0.1; done
  # Sessions made before they were named after the workspace were all called "dev".
  for _ in $(seq 1 50); do [ -S /run/rex/server.sock ] && break; sleep 0.1; done
  REX_SERVER=unix:///run/rex/server.sock rex session rename dev "$SBX_NAME" >/dev/null 2>&1 || true
  for agent in claude codex; do
    has_agent "$agent" && continue
    for b in $(REX_SERVER=unix:///run/rex/server.sock rex block ls -s "$SBX_NAME" 2>/dev/null | awk -v a="$agent" 'NR>1 && $4==a {print $2}'); do
      REX_SERVER=unix:///run/rex/server.sock rex block close "$b" >/dev/null 2>&1 && echo "[sbx] closed the $agent pane"
    done
  done
  if [ -S /run/rex/serve.sock ]; then
    tailscale serve --bg --https="$SBX_REX_PORT" unix:/run/rex/serve.sock >/dev/null \
      && echo "[sbx] rex on https://$(cat /var/lib/sbx/ts-dns-name):$SBX_REX_PORT" \
      || echo "[sbx] warning: tailscale serve for rex failed"
  else
    echo "[sbx] warning: rex server did not start (see /var/log/rex.log)"
  fi
fi

# ---- T3 server, supervised until the broker asks us to stop.
cat > /run/sbx/stop.sh <<'EOF'
#!/usr/bin/env bash
# Before the sleep snapshot: stop everything cleanly. Steps are timed in /var/log/sbx-stop.log.
step() { echo "$(date -u +%FT%TZ) $1" >> /var/log/sbx-stop.log; }
touch /run/sbx/stopping
step "t3"
pkill -TERM -f 't3 serve' 2>/dev/null
for _ in $(seq 1 100); do pgrep -f 't3 serve' >/dev/null || break; sleep 0.2; done
pkill -KILL -f 't3 serve' 2>/dev/null
tailscale serve --https=443 off >/dev/null 2>&1 || true
# Ctrl-C what the repo panes run (e.g. a dev server), while the network and Docker are still up.
step "panes"
[ -x /run/sbx/panes.sh ] && /run/sbx/panes.sh stop
# Rex saves its sessions on SIGTERM, so they are restored on the next wake. (`rex server stop`
# can't find a server that uses --state-dir.)
step "rex"
pkill -TERM -f 'rex server run' 2>/dev/null
for _ in $(seq 1 50); do pgrep -f 'rex server run' >/dev/null || break; sleep 0.2; done
# Containers and dockerd stop cleanly, so their data is consistent in the snapshot.
step "docker"
[ -x /run/sbx/docker.sh ] && /run/sbx/docker.sh stop
step "tailscale"
pkill -TERM tailscaled 2>/dev/null
for _ in $(seq 1 50); do pgrep tailscaled >/dev/null || break; sleep 0.2; done
sync
step "stopped"
echo stopped
EOF
chmod +x /run/sbx/stop.sh

export T3CODE_SERVER_BROWSER_SANDBOX=0
# Name the environment after the workspace in T3 (otherwise every sandbox is "modal").
export T3CODE_ENVIRONMENT_LABEL="${SBX_TS_HOSTNAME:-sbx-$SBX_NAME}"
start_t3() {
  local host=127.0.0.1 extra=()
  [ "$SBX_NETWORK" = tunnel ] && host=0.0.0.0
  [ "$SBX_NETWORK" = tailscale ] && extra+=(--tailscale-serve)
  (cd "$SBX_WORKDIR" && exec t3 serve --host "$host" --port 3773 --base-dir /root/.t3 --no-browser \
     "${extra[@]}" "$SBX_WORKDIR") >>/var/log/t3.log 2>&1 &
  T3_PID=$!
}

state starting-t3
start_t3
for _ in $(seq 1 300); do
  code=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:3773/ || true)
  [ "$code" = 200 ] && break
  kill -0 "$T3_PID" 2>/dev/null || fail "t3 exited (see /var/log/t3.log)"
  sleep 0.5
done
[ "$code" = 200 ] || fail "t3 not healthy"
if [ ! -e /var/lib/sbx/project-added ]; then
  t3 project add "$SBX_WORKDIR" --title "$SBX_NAME" --base-dir /root/.t3 && touch /var/lib/sbx/project-added \
    || echo "[sbx] warning: could not add the project"
fi
for d in $EXTRA_DIRS; do
  m="/var/lib/sbx/project-added-$(basename "$d")"
  [ -d "$d/.git" ] && [ ! -e "$m" ] && { t3 project add "$d" --title "$(basename "$d")" --base-dir /root/.t3 >/dev/null && touch "$m" \
    || echo "[sbx] warning: could not add project $d"; }
done
state ready
# The setup scripts (the profile's, then each repo's; every boot), the first-boot welcome, then
# the repo panes (every boot). In the background: the workspace is already usable, and none of
# these may block or fail the boot.
(
  [ -x /run/sbx/run-setup.sh ] && /run/sbx/run-setup.sh
  if [ "${SBX_WELCOME:-0}" = 1 ] && [ ! -e /var/lib/sbx/welcomed ] && [ -x /run/sbx/welcome.sh ]; then
    /run/sbx/welcome.sh
  fi
  [ -x /run/sbx/panes.sh ] && /run/sbx/panes.sh
) &

while true; do
  wait "$T3_PID"
  [ -e /run/sbx/stopping ] && break
  echo "[sbx] t3 exited; restarting"
  sleep 2
  start_t3
done
sleep infinity
