# SSH, the way people reach this sandbox: sshd on loopback only, and a relay that carries SSH over
# the WebSocket connections the provider's proxy lets through (each needs a connect token). Who
# may log in is decided by each person's account here (see person.sh); there is no password.
#
# People work in /work side by side with the sandbox itself (root: the clone, T3, the agents), so
# from here on files are made writable by their group. This step is sourced, so every later step
# and what it starts has this umask. (The boot used to leave 077 behind, and gVisor applies the
# umask even under a default ACL: a person could not so much as enter the clone.)
umask 002
if ! command -v sshd >/dev/null 2>&1; then
  state "installing ssh"
  { apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssh-server sudo acl; } >/var/log/ssh-install.log 2>&1 \
    || fail "installing openssh-server (see /var/log/ssh-install.log)"
fi
compgen -G '/usr/local/lib/python*/site-packages/websockets' >/dev/null || compgen -G '/usr/lib/python*/dist-packages/websockets' >/dev/null || python3 -c 'import websockets' 2>/dev/null || pip install -q websockets >>/var/log/ssh-install.log 2>&1 || fail "installing the ssh relay"
# Start the relay as soon as websockets is available so Python import overlaps with sshd,
# environment setup, and later boot steps; relay.py only dials 127.0.0.1:22 on client connect.
(while [ ! -e /run/sbx/stopping ]; do
   python3 /run/sbx/ssh/relay.py >>/var/log/ssh-relay.log 2>&1
   [ -e /run/sbx/stopping ] || sleep 1
 done) &
getent group sbx >/dev/null || groupadd sbx
# A sandbox given to another person (`sbx team merge`): the account its maker had here before is
# renamed to theirs now, before anyone's account is made, so that they land in the same home.
if [ -n "${SBX_OWNER_WAS:-}" ] && [ -n "${SBX_SSH_OWNER:-}" ]; then
  # shellcheck disable=SC2086
  if _reown=$(/run/sbx/ssh/person.sh "$SBX_SSH_OWNER" --reown $SBX_OWNER_WAS 2>&1); then
    [ -z "$_reown" ] || printf '%s\n' "$_reown" | tee -a /var/log/sbx-people.log
  else
    printf '%s\n' "$_reown" >>/var/log/sbx-people.log
    echo "[sbx] warning: the account its maker had before ($SBX_OWNER_WAS) could not be made $SBX_SSH_OWNER's (see /var/log/sbx-people.log)"
  fi
fi
# Everyone in group sbx can work in /work, whoever made a file there (the sandbox itself runs as
# root): directories hand their group on (setgid), and the umask above, here and in people's
# sessions, keeps files open to it. The default ACL does the same for a root process with another
# umask, where the kernel lets it. Some providers' snapshots keep neither the setgid bit nor the
# ACLs, so this is not done once: a boot that finds /work without them puts them back, /work
# itself at once (the clone lands in it) and what is in it in the background, in one walk that
# changes only what is wrong, so that nothing waits for a large repo.
# share_with_people DIR: group sbx everywhere in it; the group may do what the owner may;
# directories hand both on, as /work does. Also for the repos step, which clones outside /work.
share_with_people() {
  find "$1" "${@:2}" \( ! -group sbx -exec chgrp -h sbx {} + \) , \
    \( ! -type l \( -perm -u+r ! -perm -g+r -o -perm -u+w ! -perm -g+w -o -perm -u+x ! -perm -g+x \) -exec chmod g=u {} + \) , \
    \( -type d \( ! -perm -g+s -exec chmod g+s {} + \) , \( -type d -exec setfacl -m g:sbx:rwX -m d:g:sbx:rwX {} + \) \) 2>/dev/null
}
mkdir -p /work
if [ ! -g /work ]; then
  chgrp sbx /work; chmod g+rwxs /work
  setfacl -m g:sbx:rwX -m d:g:sbx:rwX /work 2>/dev/null || echo "[sbx] warning: no ACLs on /work; files made there by root outside a boot (sbx run) may need sudo to change"
  if [ ! -e /var/lib/sbx/baked ] || [ ! -d "${SBX_WORKDIR:-/work}" ] || [ "$(stat -c '%G' "${SBX_WORKDIR:-/work}" 2>/dev/null || true)" != "sbx" ]; then
    (
      t0=$(date +%s%N)
      share_with_people /work -mindepth 1
      echo "[sbx] /work shared with people's accounts: $(( ($(date +%s%N) - t0) / 1000000 )) ms"
    ) &
  fi
fi

# Start sshd, environment export, and account setup in parallel with relay startup and heavy boot
# steps so neither blocks the other; runner.sh waits on /run/sbx/bg/*.pid before marking ready.
mkdir -p /run/sbx/bg
(
  (
    mkdir -p /run/sshd /etc/ssh/sshd_config.d
    # Not the group's to write, whatever the umask above made it: sshd refuses to start otherwise.
    # Where /run is made anew on every boot (Modal), this is where the directory comes from.
    chmod 755 /run/sshd
    cat > /etc/ssh/sshd_config.d/sbx.conf <<'CONF'
ListenAddress 127.0.0.1
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
AllowGroups sbx
PermitUserEnvironment yes
AcceptEnv LANG LC_* COLORTERM TERM_PROGRAM
ClientAliveInterval 30
# Everyone comes through the relay, so for sshd they are all one address and only people the
# provider let in. Its defaults refuse some of 20 commands that start at once (MaxStartups
# 10:30:100), and more than 10 over one connection.
MaxStartups 200
MaxSessions 100
StreamLocalBindUnlink yes
CONF
    # What people's own machines lend this sandbox (a browser, say): a directory per lend, where each
    # person's connection puts a socket of their own that leads to their machine.
    install -d -m 755 /run/sbx-lend
    for lend in ${SBX_LENDS:-}; do install -d -o root -g sbx -m 1770 "/run/sbx-lend/$lend"; done
    ls /etc/ssh/ssh_host_*_key >/dev/null 2>&1 || ssh-keygen -A >/dev/null
    [ "${SBX_FIRST_BOOT:-0}" = "1" ] || pkill -x sshd 2>/dev/null || true
    /usr/sbin/sshd -E /var/log/sshd.log || { [ -f /run/sbx/failed ] || echo "sshd did not start (see /var/log/sshd.log)" > /run/sbx/failed; exit 1; }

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

    # People's own sessions: sshd passes on no umask below 022, so theirs is set as a session opens.
    if [ -f /etc/pam.d/sshd ] && ! grep -q 'pam_umask.so umask=002' /etc/pam.d/sshd; then
      echo 'session optional pam_umask.so umask=002' >> /etc/pam.d/sshd
    fi
  ) &
  _sshd_pid=$!

  has_person_d=0
  for _f in /run/sbx/person.d/*.sh; do
    [ -e "$_f" ] && { has_person_d=1; break; }
  done
  init_user=""
  if [ -f /run/sbx/ssh/init-person ]; then
    IFS= read -r init_user < /run/sbx/ssh/init-person || init_user=""
    if [ -n "$init_user" ]; then
      if [ "$has_person_d" -eq 0 ]; then
        wait "$_sshd_pid" || exit 1
        _sshd_pid=""
        tail -n +2 /run/sbx/ssh/init-person | /run/sbx/ssh/person.sh "$init_user" >>/var/log/sbx-people.log 2>&1 || true
      else
        tail -n +2 /run/sbx/ssh/init-person | /run/sbx/ssh/person.sh "$init_user" --account-only >>/var/log/sbx-people.log 2>&1 || true
      fi
    fi
    rm -f /run/sbx/ssh/init-person
  fi
  if [ -n "$_sshd_pid" ]; then
    wait "$_sshd_pid" || exit 1
  fi
  if [ "$has_person_d" -eq 1 ]; then
    i=0
    while [ ! -e /run/sbx/boot-serial-done ] && [ "$i" -lt 1000 ]; do
      i=$((i + 1))
      sleep 0.01
    done
    if [ -n "$init_user" ]; then
      /run/sbx/ssh/person.sh "$init_user" --refresh </dev/null >>/var/log/sbx-people.log 2>&1 || true
    fi
  fi
  for person in $(getent group sbx | cut -d: -f4 | tr ',' ' '); do
    [ "$person" = "$init_user" ] && continue
    /run/sbx/ssh/person.sh "$person" --refresh </dev/null >>/var/log/sbx-people.log 2>&1 || true
  done
  i=0
  while [ "$i" -lt 1000 ]; do
    (exec 3<>/dev/tcp/127.0.0.1/${SBX_SSH_RELAY_PORT:-2222}) 2>/dev/null && break
    i=$((i + 1))
    sleep 0.01
  done
  event "ssh:ready"
) &
echo $! > /run/sbx/bg/ssh.pid
echo "[sbx] ssh on port ${SBX_SSH_RELAY_PORT:-2222}, through the provider's proxy"
