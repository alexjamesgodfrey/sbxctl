#!/bin/bash
# Every git hook of a commit by the sandbox's shared account: this one script, under each hook's
# name, in the directory that commit's git is pointed at (/opt/sbx/coauthors/hooks; see the
# plugin's index.ts, and guest/git.sh for what points it there).
#
# It runs the repo's own hook of that name, the one git would have run without this plugin, with
# the same arguments and stdin; that hook's exit status is this one's.
#
# As commit-msg it then adds a `Co-authored-by: Name <email>` trailer for each person connected
# to the sandbox right now, when the commit is made by the shared account (root). Who is behind a
# commit made there is otherwise not on record: T3, Rex and the agents all run as that account.
hooks=${0%/*}
hook=${0##*/}

# Our entry out of the environment's git config, by making it name an empty file: the repo's own
# hook and what it starts see git as it is without this plugin, and so does the question below.
for ((i = 0; i < ${GIT_CONFIG_COUNT:-0}; i++)); do
  value=GIT_CONFIG_VALUE_$i
  [ "${!value:-}" = "${hooks%/*}/gitconfig" ] && export "$value=/dev/null"
done

# Where git looks for this hook now: the repo's own core.hooksPath (husky sets one), else the
# hooks of the clone. Never this directory again, should a config file name it too.
own=$(git rev-parse --git-path "hooks/$hook" 2>/dev/null)
if [ -f "$own" ] && [ -x "$own" ] && ! [ "${own%/*}" -ef "$hooks" ]; then
  [ "$hook" = commit-msg ] || exec "$own" "$@"
  "$own" "$@" || exit $?
fi
[ "$hook" = commit-msg ] || exit 0

# A commit a person makes from their own account says who they are already.
[ "$(id -u)" = 0 ] || exit 0

lower() { tr '[:upper:]' '[:lower:]'; }
author=$(git var GIT_AUTHOR_IDENT 2>/dev/null)   # Name <email> time zone
author=${author%>*}
author=$(printf %s "${author##*<}" | lower)
# Connected: an account of group sbx (the people; see the ssh plugin) that owns an sshd process.
# Each machine connected to the sandbox keeps an ssh login open under its person's account. The
# width keeps ps from cutting a long account name short; sshd-session is what newer OpenSSH calls
# the process of one login. A login that has ended can stay in the list for good, as a process
# nobody collected (state Z; seen on Modal, whose first process doesn't collect them): not counted.
people=$(getent group sbx)
people=,${people##*:},
trailers=()
for person in $(ps -o user:32=,stat= -C sshd,sshd-session 2>/dev/null | awk '$2 !~ /^Z/ { print $1 }' | sort -u); do
  case $people in *",$person,"*) ;; *) continue ;; esac
  # Their name and email: what their own account's git config says.
  home=$(getent passwd "$person")   # name:x:uid:gid:comment:home:shell
  home=${home%:*}
  config=${home##*:}/.gitconfig
  name=$(git config --file "$config" user.name 2>/dev/null)
  email=$(git config --file "$config" user.email 2>/dev/null)
  [ -n "$name" ] && [ -n "$email" ] || continue
  # The author is on the commit already.
  [ "$(printf %s "$email" | lower)" = "$author" ] && continue
  trailers+=(--trailer "Co-authored-by: $name <$email>")
done
[ ${#trailers[@]} -gt 0 ] || exit 0

# An empty message stays empty, so that git still gives the commit up: one with nothing but
# comments, sign-offs, and the diff that `git commit -v` shows below its scissors line.
sed '/ -\{24\} >8 -\{24\}$/,$d' "$1" | git stripspace --strip-comments | grep -qv '^Signed-off-by: ' || exit 0
# A trailer that is there already is not added again (an amend, a rebase).
git interpret-trailers --in-place --no-divider --if-exists addIfDifferent "${trailers[@]}" "$1" \
  || echo "[sbx] warning: could not add the co-authors to the commit message" >&2
exit 0
