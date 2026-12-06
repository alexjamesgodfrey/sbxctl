# SSH, the way people reach this sandbox: sshd on loopback only, and a relay that carries SSH over
# the WebSocket connections the provider's proxy lets through (each needs a connect token). Who
# may log in is decided by each person's account here (see person.sh); there is no password.
if ! command -v sshd >/dev/null 2>&1; then
  state "installing ssh"
  { apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssh-server sudo acl; } >/var/log/ssh-install.log 2>&1 \
    || fail "installing openssh-server (see /var/log/ssh-install.log)"
fi
python3 -c 'import websockets' 2>/dev/null || pip install -q websockets >>/var/log/ssh-install.log 2>&1 \
  || { apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3-websockets; } >>/var/log/ssh-install.log 2>&1 \
  || fail "installing the ssh relay (see /var/log/ssh-install.log)"
getent group sbx >/dev/null || groupadd sbx
mkdir -p /run/sshd /etc/ssh/sshd_config.d
cat > /etc/ssh/sshd_config.d/sbx.conf <<'CONF'
ListenAddress 127.0.0.1
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
AllowGroups sbx
PermitUserEnvironment yes
AcceptEnv LANG LC_* COLORTERM TERM_PROGRAM
ClientAliveInterval 30
StreamLocalBindUnlink yes
CONF
# What people's own machines lend this sandbox (a browser, say): a directory per lend, where each
# person's connection puts a socket of their own that leads to their machine.
install -d -m 755 /run/sbx-lend
for lend in ${SBX_LENDS:-}; do install -d -o root -g sbx -m 1770 "/run/sbx-lend/$lend"; done
ls /etc/ssh/ssh_host_*_key >/dev/null 2>&1 || ssh-keygen -A >/dev/null
pkill -x sshd 2>/dev/null || true
/usr/sbin/sshd -E /var/log/sshd.log || fail "sshd did not start (see /var/log/sshd.log)"

# What the sandbox's own processes get from it, for people's sessions too: sshd starts those with
# an environment of their own, so it is written where sshd reads it (person.sh copies it). This
# boot step has all of it: the sandbox's environment and its SBX_* settings.
while IFS= read -r -d '' pair; do
  name=${pair%%=*}
  case "$name" in
    HOME|PWD|OLDPWD|SHLVL|HOSTNAME|TERM|USER|LOGNAME|MAIL|SHELL|_|PATH|TS_AUTHKEY|SBX_STEP|SBX_STEP_T0|BASH_*) continue ;;
  esac
  [[ "$name" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || continue
  has_word "${SBX_ONE_SHOT:-}" "$name" && continue
  case "$pair" in *$'\n'*) continue ;; esac
  printf '%s\n' "$pair"
done < <(env -0) > /run/sbx/ssh/environment
echo "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" >> /run/sbx/ssh/environment
chmod 644 /run/sbx/ssh/environment

# Everyone in group sbx can work in /work, whoever made a file there (the sandbox itself runs as
# root). Done once for what exists; the default ACL covers what comes later, the clone included.
mkdir -p /work
if [ ! -e /var/lib/sbx/ssh-work-shared ]; then
  state "sharing /work"
  chgrp -R sbx /work 2>/dev/null; chmod -R g+rwX /work 2>/dev/null
  find /work -type d -exec chmod g+s {} + 2>/dev/null
  setfacl -R -m g:sbx:rwX -m d:g:sbx:rwX /work 2>/dev/null || echo "[sbx] warning: no ACLs on /work; files made later by root may need sudo to change"
  touch /var/lib/sbx/ssh-work-shared
fi

(while [ ! -e /run/sbx/stopping ]; do
   python3 /run/sbx/ssh/relay.py >>/var/log/ssh-relay.log 2>&1
   [ -e /run/sbx/stopping ] || sleep 1
 done) &

# Wait for the relay and run account setup in the background so heavy boot steps overlap;
# runner.sh waits on /run/sbx/bg/*.pid before marking the sandbox ready.
mkdir -p /run/sbx/bg
(
  for _ in $(seq 1 200); do (exec 3<>/dev/tcp/127.0.0.1/${SBX_SSH_RELAY_PORT:-2222}) 2>/dev/null && break; sleep 0.05; done
  for _ in $(seq 1 100); do [ -e /run/sbx/boot-serial-done ] && break; sleep 0.05; done
  init_user=""
  if [ -f /run/sbx/ssh/init-person ]; then
    IFS= read -r init_user < /run/sbx/ssh/init-person || init_user=""
    if [ -n "$init_user" ]; then
      tail -n +2 /run/sbx/ssh/init-person | /run/sbx/ssh/person.sh "$init_user" >>/var/log/sbx-people.log 2>&1 || true
      echo "ssh:ready" >> /run/sbx/events
    fi
    rm -f /run/sbx/ssh/init-person
  fi
  for person in $(getent group sbx | cut -d: -f4 | tr ',' ' '); do
    [ "$person" = "$init_user" ] && continue
    /run/sbx/ssh/person.sh "$person" --refresh </dev/null >>/var/log/sbx-people.log 2>&1 || true
  done
  [ -z "$init_user" ] && echo "ssh:ready" >> /run/sbx/events
) &
echo $! > /run/sbx/bg/ssh.pid
echo "[sbx] ssh on port ${SBX_SSH_RELAY_PORT:-2222}, through the provider's proxy"
