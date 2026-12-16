# sbx-parallel: boot
# Rex server: one for the sandbox, shared by everyone who works in it.
# - On a tailnet, a Rex host at https://<tailnet name>:$SBX_REX_PORT. Tailscale Serve passes the
#   caller's identity to the tailnet-serve socket; only identified tailnet users get in, and the
#   tailnet policy decides who can reach this device at all.
# - Over ssh, Rex.app connects as the person's own account and opens the server's socket, which
#   the group of people with accounts here (sbx) may use.
# A sandbox whose snapshot predates the plugin gets the server now.
if ! command -v rex >/dev/null; then
  state "installing rex"
  curl -fsSL https://pkgs.superlogical.com/rex/install.sh | sh -s -- --tarball --channel "${SBX_REX_CHANNEL:-preview}" >/var/log/rex-install.log 2>&1 \
    || echo "[sbx] warning: rex did not install (see /var/log/rex-install.log)"
fi
if command -v rex >/dev/null; then
  export REX_SERVER=unix:///run/rex/server.sock
  mkdir -p /run/rex /var/lib/rex
  rm -f /run/rex/server.sock /run/rex/serve.sock
  REX_EXTRA=()
  [ "${SBX_NETWORK:-}" = tailscale ] && REX_EXTRA=(--extra-listen tailnet-serve:///run/rex/serve.sock --tailnet-allow-identified)
  if [ "${SBX_NETWORK:-}" = ssh ]; then
    # People's ssh sessions run `rex` from PATH to reach the server.
    rex_bin=$(readlink -f "$(command -v rex)")
    case "$rex_bin" in /usr/local/bin/*|/usr/bin/*) ;; *) install -m 755 "$rex_bin" /usr/local/bin/rex ;; esac
    getent group sbx >/dev/null || groupadd sbx
    chgrp sbx /run/rex && chmod 750 /run/rex
    # Also on loopback over plain HTTP, for Rex.app through the person's forward. Only what runs
    # inside the sandbox reaches it, and everyone there may use sudo anyway.
    REX_EXTRA=(--socket-mode 0660 --extra-listen "http://127.0.0.1:${SBX_REX_LOOPBACK_PORT:-7297}" --allow-anonymous)
  fi
  setsid bash -c 'cd "$1" 2>/dev/null || cd /root; shift; while [ ! -e /run/sbx/stopping ]; do rex server run --listen /run/rex/server.sock --state-dir /var/lib/rex --log-format text "$@" >>/var/log/rex.log 2>&1; [ -e /run/sbx/stopping ] || { echo "[sbx] rex exited; restarting" >>/var/log/sbx-boot.log; sleep 2; }; done' _ "$SBX_WORKDIR" "${REX_EXTRA[@]}" 3>&- </dev/null >/dev/null 2>&1 &
  if [ "${SBX_FIRST_BOOT:-0}" = "1" ] && [ "${SBX_NETWORK:-}" != tailscale ] && [ ! -f /var/lib/sbx/rex-agent-panes ]; then
    (
      [ -n "${SBX_STREAM_FD:-}" ] && eval "exec ${SBX_STREAM_FD}>&-" 2>/dev/null || true
      for _ in $(seq 1 500); do [ -S /run/rex/server.sock ] && break; sleep 0.01; done
      if [ -S /run/rex/server.sock ]; then
        [ "${SBX_NETWORK:-}" = ssh ] && chgrp sbx /run/rex/server.sock
      else
        echo "[sbx] warning: rex server did not start (see /var/log/rex.log)" >>/var/log/sbx-boot.log
      fi
    ) 3>&- </dev/null >/dev/null 2>&1 &
    echo "[sbx] rex on /run/rex/server.sock"
  else
    [ "${SBX_NETWORK:-}" = tailscale ] && for _ in $(seq 1 200); do [ -S /run/rex/serve.sock ] && break; sleep 0.05; done
    for _ in $(seq 1 500); do [ -S /run/rex/server.sock ] && break; sleep 0.01; done
    [ "${SBX_NETWORK:-}" = ssh ] && [ -S /run/rex/server.sock ] && chgrp sbx /run/rex/server.sock
    # Sessions made before they were named after the sandbox were all called "dev".
    if [ "${SBX_FIRST_BOOT:-0}" != "1" ] || [ -f /var/lib/sbx/rex-agent-panes ]; then
      rex session rename dev "$SBX_NAME" >/dev/null 2>&1 || true
      # Agent panes from the first-boot layout whose agent is no longer enabled.
      for label in $(cat /var/lib/sbx/rex-agent-panes 2>/dev/null || echo "claude codex"); do
        has_word "${SBX_AGENTS:-}" "$label" && continue
        for b in $(rex block ls -s "$SBX_NAME" 2>/dev/null | awk -v a="$label" 'NR>1 && $4==a {print $2}'); do
          rex block close "$b" >/dev/null 2>&1 && echo "[sbx] closed the $label pane"
        done
      done
    fi
    if [ "${SBX_NETWORK:-}" != tailscale ]; then
      [ -S /run/rex/server.sock ] && echo "[sbx] rex on /run/rex/server.sock" || echo "[sbx] warning: rex server did not start (see /var/log/rex.log)"
    elif [ -S /run/rex/serve.sock ]; then
      [ -f /run/sbx/boot.d/20-tailscale.sh ] && for _ in $(seq 1 4500); do [ -e /run/sbx/ts-ready ] && break; sleep 0.02; done
      tailscale serve --bg --https="$SBX_REX_PORT" unix:/run/rex/serve.sock >/dev/null \
        && echo "[sbx] rex on https://$(cat /var/lib/sbx/ts-dns-name):$SBX_REX_PORT" \
        || echo "[sbx] warning: tailscale serve for rex failed"
    else
      echo "[sbx] warning: rex server did not start (see /var/log/rex.log)"
    fi
  fi
else
  echo "[sbx] warning: rex is not installed in this image"
fi
