#!/usr/bin/env bash
# The instance's main process, on every wake. The broker uploads it fresh each time, together with
# the steps that the profile's plugins contribute, so changes apply to existing sandboxes without
# rebuilding their snapshots:
#
#   /run/sbx/boot.d/NN-<plugin>.sh   sourced in order (or concurrently for `# sbx-parallel: <grp>`);
#                                    the sandbox is "ready" after the last one
#   /run/sbx/post.d/NN-<plugin>.sh   run in order, in the background, once it is ready
#   /run/sbx/stop.d/NN-<plugin>.sh   run in order by /run/sbx/stop.sh before the sleep snapshot
#   /run/sbx/off.d/<plugin>.sh       a plugin's cleanup, kept for the boot on which it is no
#                                    longer enabled (see below)
#   /run/sbx/activity.d/<name>.sh    probes for what is in use, run by /run/sbx/activity.sh
#
# Boot steps are sourced, so they share this shell: end a fatal error with `fail "why"`, never
# `exit`. Anything else a step prints is a warning and the boot goes on.
set -uo pipefail
mkdir -p /var/log /var/lib/sbx/off.d /run/sbx/boot.d /run/sbx/post.d /run/sbx/stop.d /run/sbx/off.d /run/sbx/activity.d /run/sbx/bg
rm -f /run/sbx/failed /run/sbx/boot-serial-done /run/sbx/events /run/sbx/bg/*.pid
[ -n "${SBX_STREAM_FD:-}" ] || exec > >(tee -a /var/log/sbx-boot.log) 2>&1
# This is the instance's main process: the instance lives exactly as long as it does.
echo $$ > /run/sbx/pid
date +%s > /run/sbx/booted

if [ -n "${SBX_STREAM_FD:-}" ]; then
  state() { echo "$1" > /run/sbx/state; echo "[sbx] $(date -u +%FT%TZ) $1"; printf 'S:%s\n' "$1" >&"$SBX_STREAM_FD" 2>/dev/null || true; }
  event() { echo "$1" >> /run/sbx/events; printf 'E:%s\n' "$1" >&"$SBX_STREAM_FD" 2>/dev/null || true; }
  secret_event() { printf 'P:%s\n' "$1" >&"$SBX_STREAM_FD" 2>/dev/null || true; }
else
  state() { echo "$1" > /run/sbx/state; echo "[sbx] $(date -u +%FT%TZ) $1"; }
  event() { echo "$1" >> /run/sbx/events; }
  secret_event() { :; }
fi
fail() { state "failed: $1"; [ -n "${SBX_STREAM_FD:-}" ] && eval "exec ${SBX_STREAM_FD}>&-" 2>/dev/null || true; sleep infinity 2>/dev/null || while true; do sleep 5; done; }
has_word() { case " $1 " in *" $2 "*) return 0;; *) return 1;; esac; }   # has_word "$LIST" WORD

set -a; . /run/sbx/env; set +a
rm -f /run/sbx/env
# Sandbox settings (SBX_*, no credentials) for scripts run later via `sbx setup` / `sbx run`.
# In single quotes, and not as bash's %q writes them: /etc/profile.d reads this in any login shell,
# and `sh` stops at a $'...'.
sbx_quote="'\\''"
for name in ${!SBX_@}; do
  [ "$name" = "SBX_STREAM_FD" ] && continue
  sbx_value=${!name}
  printf "%s='%s'\n" "$name" "${sbx_value//\'/$sbx_quote}"
done > /var/lib/sbx/sbx.env
unset sbx_value sbx_quote
chmod 644 /var/lib/sbx/sbx.env
echo '[ -f /var/lib/sbx/sbx.env ] && { set -a; . /var/lib/sbx/sbx.env; set +a; }' > /etc/profile.d/sbx-env.sh
chmod 644 /etc/profile.d/sbx-env.sh
state booting

# A plugin that was enabled on an earlier boot and isn't now: run the cleanup it left in the
# snapshot, once. Then remember this boot's cleanups for the future.
for off in /var/lib/sbx/off.d/*.sh; do
  [ -f "$off" ] || continue
  plugin=$(basename "$off" .sh)
  [ -f "/run/sbx/off.d/$plugin.sh" ] && continue
  echo "[sbx] $plugin is no longer enabled; cleaning up"
  bash "$off" || echo "[sbx] warning: cleanup for $plugin failed"
  rm -f "$off"
done
cp /run/sbx/off.d/*.sh /var/lib/sbx/off.d/ 2>/dev/null || true

SBX_PAR_GROUP=""
SBX_PAR_PIDS=()
wait_parallel() {
  local p
  for p in "${SBX_PAR_PIDS[@]:-}"; do
    [ -n "$p" ] && wait "$p" 2>/dev/null || true
  done
  SBX_PAR_PIDS=()
  SBX_PAR_GROUP=""
  if [ -f /run/sbx/failed ]; then
    fail "$(cat /run/sbx/failed)"
  fi
}

for step in /run/sbx/boot.d/*.sh; do
  [ -f "$step" ] || continue
  SBX_STEP=$(basename "$step" .sh); SBX_STEP=${SBX_STEP#*-}
  IFS= read -r SBX_HDR < "$step" || SBX_HDR=""
  if [[ "$SBX_HDR" == "# sbx-parallel: "* ]]; then
    SBX_GRP=${SBX_HDR#\# sbx-parallel: }
    if [ -n "$SBX_PAR_GROUP" ] && [ "$SBX_PAR_GROUP" != "$SBX_GRP" ]; then
      wait_parallel
    fi
    # SSH account setup reads the harness configs before the main boot group starts.
    [ "$SBX_GRP" = boot ] && touch /run/sbx/boot-serial-done
    SBX_PAR_GROUP="$SBX_GRP"
    (
      fail() { [ -f /run/sbx/failed ] || echo "$1" > /run/sbx/failed; exit 1; }
      SBX_STEP_T0=$(date +%s%N)
      . "$step"
      echo "[sbx] step $SBX_STEP: $(( ($(date +%s%N) - SBX_STEP_T0) / 1000000 )) ms"
    ) &
    SBX_PAR_PIDS+=($!)
  else
    [ -n "$SBX_PAR_GROUP" ] && wait_parallel
    SBX_STEP_T0=$(date +%s%N)
    . "$step"
    echo "[sbx] step $SBX_STEP: $(( ($(date +%s%N) - SBX_STEP_T0) / 1000000 )) ms"
  fi
done
[ -n "$SBX_PAR_GROUP" ] && wait_parallel
for _sbx_one_shot in ${SBX_ONE_SHOT:-}; do unset "$_sbx_one_shot" 2>/dev/null || true; done
unset _sbx_one_shot SBX_ONE_SHOT
touch /run/sbx/boot-serial-done
for pidf in /run/sbx/bg/*.pid; do
  [ -f "$pidf" ] || continue
  read -r bg_pid < "$pidf" || bg_pid=""
  if [ -n "$bg_pid" ]; then
    wait "$bg_pid" 2>/dev/null
    _bg_rc=$?
    if [ "$_bg_rc" = 127 ]; then
      while [ -r "/proc/$bg_pid/stat" ]; do
        _bg_st=$(awk -F') ' '{print substr($2,1,1)}' "/proc/$bg_pid/stat" 2>/dev/null || true)
        [ -z "$_bg_st" ] || [ "$_bg_st" = Z ] || [ "$_bg_st" = X ] && break
        sleep 0.01
      done
    fi
  fi
  rm -f "$pidf"
done
if [ -f /run/sbx/failed ]; then
  fail "$(cat /run/sbx/failed)"
fi
if [ -n "${SBX_EDGE_HOSTS:-}" ] && ! grep -q '# sbx-edge$' /etc/hosts 2>/dev/null; then
  _edge_ip=$(head -n1 /run/sbx/nss 2>/dev/null || true)
  [ -n "$_edge_ip" ] || _edge_ip=$(getent hosts edge 2>/dev/null | awk '{print $1; exit}')
  [ -n "$_edge_ip" ] && printf "$_edge_ip %s # sbx-edge\n" ${SBX_EDGE_HOSTS} >> /etc/hosts
fi
if [ -f /run/sbx/post.d/10-setup.sh ] && [ -x /run/sbx/run-setup.sh ]; then
  _sbx_has_setup=0
  [ -f /run/sbx/setup/profile.sh ] && _sbx_has_setup=1
  if [ "$_sbx_has_setup" = 0 ]; then
    for _sd in ${SBX_REPO_DIRS:-}; do
      [ -d "$_sd" ] || continue
      _sn=$(basename "$_sd")
      case " ${SBX_OWN_SETUP:-} " in
        *" $_sn "*) [ -f "$_sd/.sbxctl/setup.sh" ] && { _sbx_has_setup=1; break; } ;;
      esac
      [ -f "/run/sbx/setup/repo/$_sn.sh" ] && { _sbx_has_setup=1; break; }
    done
  fi
  if [ "$_sbx_has_setup" = 0 ]; then
    rm -f /var/lib/sbx/setup-status
    printf 'none\n' > /run/sbx/setup-done.tmp && mv -f /run/sbx/setup-done.tmp /run/sbx/setup-done
    event "setup:none"
  fi
fi
state ready
if [ -n "${SBX_STREAM_FD:-}" ]; then
  eval "exec ${SBX_STREAM_FD}>&-" 2>/dev/null || true
  unset SBX_STREAM_FD
fi

# In the background: the sandbox is already usable, and none of these may block or fail the boot.
(
  for step in /run/sbx/post.d/*.sh; do
    [ -f "$step" ] || continue
    case "$(basename "$step")" in
      *-unshallow.sh|*-cache-mirror.sh|*-refresh.sh)
        # Non-setup background maintenance must never delay 10-setup.sh (`--wait-setup`).
        bash "$step" </dev/null >/dev/null 2>&1 &
        ;;
      *)
        bash "$step"
        ;;
    esac
  done
) </dev/null >/dev/null 2>&1 &

# Stay until the instance is stopped from outside, or until /run/sbx/sleep.sh ends this process
# after a clean stop, which is how a sandbox puts itself to sleep.
trap 'echo "[sbx] $(date -u +%FT%TZ) exiting"; exit 0' TERM
sleep infinity &
wait $!
