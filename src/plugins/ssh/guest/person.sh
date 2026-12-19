#!/usr/bin/env bash
# A person's account: made the first time they connect, brought up to date each time after.
#   person.sh USER [--account-only]  stdin: their public key, then their git name, then their email
#   person.sh USER --refresh         only what other plugins add (on every boot)
#   person.sh USER --reown OLD...     the account OLD becomes USER's (see below)
# Everyone with an account may use sudo: the account is for knowing who did what, not to keep
# people apart. Plugins add steps of their own in /run/sbx/person.d/*.sh, which get $person.
set -euo pipefail
person=$1
mode=${2:-}
[[ "$person" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] && [ "$person" != root ] || { echo "not an account name: $person" >&2; exit 2; }
# A sandbox given to another person (`sbx team merge`): the account its maker had here before
# (the first of OLD... that is still here) becomes theirs, with its home, its files and its
# groups, so that they land where they left off. Run as the sandbox boots, before anyone's account
# is made; once it is done there is nothing left to do. Where both accounts are here (they had
# used it under both names), both are left as they are.
if [ "$mode" = --reown ]; then
  shift 2
  for old in "$@"; do
    [[ "$old" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] && [ "$old" != root ] && [ "$old" != "$person" ] || continue
    old_entry=$(getent passwd "$old" || true)
    [ -n "$old_entry" ] || continue
    if getent passwd "$person" >/dev/null; then
      echo "[sbx] $person and $old both have an account here: $old's is left as it is, in $(printf '%s' "$old_entry" | cut -d: -f6)"
      exit 0
    fi
    old_home=$(printf '%s' "$old_entry" | cut -d: -f6)
    old_gid=$(printf '%s' "$old_entry" | cut -d: -f4)
    usermod -l "$person" "$old"
    # Its own group (the one made with it, of the same name) is renamed with it.
    old_group=$(getent group "$old" || true)
    if [ -n "$old_group" ] && [ "$(printf '%s' "$old_group" | cut -d: -f3)" = "$old_gid" ] && ! getent group "$person" >/dev/null; then
      groupmod -n "$person" "$old"
    fi
    home=$old_home
    new_home="$(dirname "$old_home")/$person"
    if [ -d "$old_home" ] && [ ! -e "$new_home" ] && [ ! -L "$new_home" ]; then
      usermod -d "$new_home" -m "$person"
      home=$new_home
      # What has the old path written in it (a virtualenv, a tool's settings) still finds it.
      ln -s "$new_home" "$old_home"
    fi
    if [ -f "/etc/sudoers.d/sbx-$old" ]; then
      [ -f "/etc/sudoers.d/sbx-$person" ] || { echo "$person ALL=(ALL) NOPASSWD:ALL" > "/etc/sudoers.d/sbx-$person" && chmod 440 "/etc/sudoers.d/sbx-$person"; }
      rm -f "/etc/sudoers.d/sbx-$old"
    fi
    if [ -f "/run/sbx/ssh/people/$old.env" ]; then
      if [ -e "/run/sbx/ssh/people/$person.env" ]; then rm -f "/run/sbx/ssh/people/$old.env"; else mv "/run/sbx/ssh/people/$old.env" "/run/sbx/ssh/people/$person.env"; fi
    fi
    echo "[sbx] the account $old is now $person's, in $home"
    exit 0
  done
  exit 0
fi
home=$(getent passwd "$person" | cut -d: -f6 || true)
if [ "$mode" != --refresh ]; then
  IFS= read -r key; IFS= read -r name || true; IFS= read -r email || true
  [[ "$key" =~ ^ssh-(ed25519|rsa)\ [A-Za-z0-9+/=]+ ]] || { echo "not a public key" >&2; exit 2; }
  getent group sbx >/dev/null || groupadd sbx
  _new_acct=0
  if [ -z "$home" ]; then
    # Where an account was renamed (--reown), its old home is a link to the new one: never a
    # home for someone new.
    [ ! -L "/home/$person" ] || rm -f "/home/$person"
    useradd -m -s /bin/bash -G sbx "$person"
    home=$(getent passwd "$person" | cut -d: -f6)
    _new_acct=1
    echo "[sbx] made an account for $person"
  fi
  if [ "$_new_acct" -eq 1 ]; then
    if getent group docker >/dev/null; then
      usermod -aG docker "$person"
    fi
  else
    groups_of=" $(id -nG "$person" 2>/dev/null || true) "
    case "$groups_of" in *" sbx "*) ;; *) usermod -aG sbx "$person" ;; esac
    if getent group docker >/dev/null; then
      case "$groups_of" in *" docker "*) ;; *) usermod -aG docker "$person" ;; esac
    fi
  fi
  [ -f "/etc/sudoers.d/sbx-$person" ] || { echo "$person ALL=(ALL) NOPASSWD:ALL" > "/etc/sudoers.d/sbx-$person" && chmod 440 "/etc/sudoers.d/sbx-$person"; }
  [ -d "$home/.ssh" ] || install -d -m 700 -o "$person" -g "$person" "$home/.ssh"
  if [ ! -f "$home/.ssh/authorized_keys" ]; then
    printf '%s\n' "$key" > "$home/.ssh/authorized_keys"
    chown "$person:$person" "$home/.ssh/authorized_keys" && chmod 600 "$home/.ssh/authorized_keys"
  elif ! grep -qxF "$key" "$home/.ssh/authorized_keys"; then
    printf '%s\n' "$key" >> "$home/.ssh/authorized_keys"
    chown "$person:$person" "$home/.ssh/authorized_keys" && chmod 600 "$home/.ssh/authorized_keys"
  fi
  gitconfig="$home/.gitconfig"
  _git_val_safe() {
    case "$1" in
      *[\\\"\;\#\[\]$'\n'$'\r']*) return 1 ;;
      [[:space:]]*|*[[:space:]]) return 1 ;;
    esac
    return 0
  }
  if [ ! -f "$gitconfig" ] && { [ -z "$name" ] || _git_val_safe "$name"; } && { [ -z "$email" ] || _git_val_safe "$email"; }; then
    {
      if [ -n "$name" ] || [ -n "$email" ]; then
        printf '[user]\n'
        [ -n "$name" ] && printf '\tname = %s\n' "$name"
        [ -n "$email" ] && printf '\temail = %s\n' "$email"
      fi
      printf '[safe]\n\tdirectory = *\n'
    } > "$gitconfig"
    chown "$person:$person" "$gitconfig" && chmod 644 "$gitconfig"
  else
    git_cur=$([ -f "$gitconfig" ] && git config --file "$gitconfig" --list 2>/dev/null || true)
    git_changed=0
    if [ -n "$name" ] && ! printf '%s\n' "$git_cur" | grep -qxF "user.name=$name"; then
      git config --file "$gitconfig" user.name "$name"
      git_changed=1
    fi
    if [ -n "$email" ] && ! printf '%s\n' "$git_cur" | grep -qxF "user.email=$email"; then
      git config --file "$gitconfig" user.email "$email"
      git_changed=1
    fi
    if ! printf '%s\n' "$git_cur" | grep -qxF "safe.directory=*"; then
      git config --file "$gitconfig" --replace-all safe.directory '*'
      git_changed=1
    fi
    if [ "$git_changed" -eq 1 ] && [ -f "$gitconfig" ]; then
      chown "$person:$person" "$gitconfig" && chmod 644 "$gitconfig"
    fi
  fi
  grep -q 'umask 002' "$home/.profile" 2>/dev/null || echo 'umask 002' >> "$home/.profile"
  grep -q 'SBX_WORKDIR' "$home/.bashrc" 2>/dev/null || echo '[ "$PWD" = "$HOME" ] && [ -n "${SBX_WORKDIR:-}" ] && cd "$SBX_WORKDIR"' >> "$home/.bashrc"
fi
if [ "$mode" = --account-only ]; then exit 0; fi
[ -n "$home" ] || exit 0
mkdir -p /run/sbx/ssh/people
_sbx_pristine=0
if [ "${SBX_FIRST_BOOT:-0}" = "1" ]; then
  _sbx_st=""
  [ -r /run/sbx/state ] && IFS= read -r _sbx_st < /run/sbx/state || true
  [ "$_sbx_st" != "ready" ] && _sbx_pristine=1
fi
_par_pids=()
for step in /run/sbx/person.d/*.sh; do
  [ -e "$step" ] || continue
  if grep -qE '(ssh/people|\.env)' "$step" 2>/dev/null; then
    # Steps that mutate /run/sbx/ssh/people/$person.env run serially so atomic mv never races.
    # shellcheck disable=SC1090
    ( . "$step" ) || echo "[sbx] warning: $(basename "$step") failed for $person"
  else
    # shellcheck disable=SC1090
    ( ( . "$step" ) || echo "[sbx] warning: $(basename "$step") failed for $person" ) &
    _par_pids+=("$!")
  fi
done
for _p in "${_par_pids[@]:-}"; do [ -n "$_p" ] && wait "$_p" 2>/dev/null || true; done
# The sandbox's environment, then what those steps set for this person (later lines win).
# (No plugin may have set anything for them: that file is then missing, which is fine.)
{ cat /run/sbx/ssh/environment 2>/dev/null || true; cat "/run/sbx/ssh/people/$person.env" 2>/dev/null || true; } > "$home/.ssh/environment.new"
chown "$person:$person" "$home/.ssh/environment.new" && chmod 600 "$home/.ssh/environment.new" && mv "$home/.ssh/environment.new" "$home/.ssh/environment"
