#!/bin/bash
set -u
say() { printf '@@%s\n' "$*"; }
T0=$(date +%s%3N)
clock() { say "clock $1 $(( $(date +%s%3N) - T0 ))"; }
mkdir -p /opt/stubs /var/log
for s in $(cat /cell/stubs); do cp /cell/stub.sh /opt/stubs/$s; chmod 755 /opt/stubs/$s; done
cp /cell/stub-env.sh /opt/stub-env.sh
# The files, where the provider's upload puts them, with their modes.
while IFS=' ' read -r mode path; do
  mkdir -p "$(dirname "$path")"
  cp "/cell/files$path" "$path"
  chmod "$mode" "$path"
done < /cell/manifest
export PATH=/opt/stubs:$PATH BASH_ENV=/opt/stub-env.sh
# Every script parses.
while IFS=' ' read -r mode path; do
  case "$path" in
    *.sh) out=$(bash -n "$path" 2>&1) || say "syntax $path: $(printf '%s' "$out" | head -n 2 | tr '\n' ' ')" ;;
    *.py) out=$(python3 -m py_compile "$path" 2>&1) || say "syntax $path: $(printf '%s' "$out" | tail -n 1)" ;;
  esac
done < /cell/manifest
clock parsed
# After-ready steps are run here, one by one, so that each one's exit is known.
[ -d /run/sbx/post.d ] && mv /run/sbx/post.d /run/sbx-matrix-post.d
mkdir -p /run/sbx/post.d
bash /run/sbx/boot.sh >/dev/null 2>&1 &
state=""
for i in $(seq 1 600); do
  state=$(cat /run/sbx/state 2>/dev/null || true)
  case "$state" in ready|failed*) break ;; esac
  sleep 0.1
done
say "state ${state:-none}"
clock booted
grep -a '^\[sbx\] step ' /var/log/sbx-boot.log 2>/dev/null | sed 's/^\[sbx\] step /@@step /'
grep -av '^\[sbx\] ' /var/log/sbx-boot.log 2>/dev/null | grep -av '^$' | head -n 40 | sed 's/^/@@said /'
if [ "$state" = ready ]; then
  # As the runner runs them: in its environment, everything /run/sbx/env sets (which it removes
  # once read), without the one-shot secrets it unsets after the boot.
  set -a; . /cell/files/run/sbx/env; set +a
  for _one in ${SBX_ONE_SHOT:-}; do unset "$_one"; done
  unset _one SBX_ONE_SHOT
  for step in /run/sbx-matrix-post.d/*.sh; do
    [ -f "$step" ] || continue
    out=$(timeout 30 bash "$step" </dev/null 2>&1); code=$?
    say "post $(basename "$step" .sh) $code $(printf '%s' "$out" | tail -n 2 | tr '\n' ' ' | cut -c1-200)"
    clock "post:$(basename "$step" .sh)"
  done
  if [ -f /run/sbx/stop.sh ]; then
    out=$(timeout 60 bash /run/sbx/stop.sh </dev/null 2>&1); code=$?
    say "stop $code $(printf '%s' "$out" | tail -n 2 | tr '\n' ' ' | cut -c1-200)"
    clock stopped
  fi
fi
sed 's/^/@@ran /' /var/log/sbx-stubs.log 2>/dev/null | sort -u | head -n 200
clock end
say done
