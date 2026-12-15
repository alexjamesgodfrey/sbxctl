# sbx-parallel: harnesses
# A second tailnet (e.g. a company one): its own userspace tailscaled, used only for Tailscale SSH
# to hosts there. No keys: the tailnet identity is the credential. Not fatal if it can't join.
T2DIR="/var/lib/tailscale-$SBX_TS2_NAME"; T2SOCK="/var/run/tailscale-$SBX_TS2_NAME/tailscaled.sock"
mkdir -p "$T2DIR" "$(dirname "$T2SOCK")"
_ts2_key=""
if [ -f /run/sbx/ts2-authkey ]; then
  IFS= read -r _ts2_key < /run/sbx/ts2-authkey || true
  rm -f /run/sbx/ts2-authkey
fi
tailscaled --tun=userspace-networking --statedir="$T2DIR" --socket="$T2SOCK" --port=0 \
  >"/var/log/tailscaled-$SBX_TS2_NAME.log" 2>&1 &
for _ in $(seq 1 500); do [ -S "$T2SOCK" ] && break; sleep 0.02; done
if tailscale --socket="$T2SOCK" up ${_ts2_key:+--auth-key="$_ts2_key"} --hostname="$SBX_TS2_HOSTNAME" \
    --advertise-tags="$SBX_TS2_TAG" --accept-dns=false --timeout=90s; then
  _ts2_id=$(tailscale --socket="$T2SOCK" status --json | jq -r '.Self.ID // ""')
  printf '%s\n' "$_ts2_id" > /var/lib/sbx/ts2-node-id
  [ -n "$_ts2_id" ] && event "ts2:node-id:$_ts2_id"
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
unset _ts2_key
