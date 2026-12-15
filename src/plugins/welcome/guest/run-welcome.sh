#!/usr/bin/env bash
# Runs the sandbox's first-boot welcome script, with logging and first-boot guards.
#
# Usage:
#   /run/sbx/run-welcome.sh            # first-boot mode (honors SBX_WELCOME and welcomed markers)
#   /run/sbx/run-welcome.sh --force    # run even if already welcomed or SBX_WELCOME=0 (`sbx welcome run`)
#   /run/sbx/run-welcome.sh --reset    # imply --force and reset the Rex session first
set -uo pipefail
FORCE=0
RESET=0
for arg in "$@"; do
  case "$arg" in
    --force) FORCE=1 ;;
    --reset) FORCE=1; RESET=1 ;;
  esac
done

log=/var/log/sbx-welcome.log
mkdir -p "$(dirname "$log")" /var/lib/sbx
exec >>"$log" 2>&1

_ov_prompt="${SBX_WELCOME_PROMPT-}"
_ov_starter="${SBX_WELCOME_STARTER-}"
_ov_source="${SBX_WELCOME_SOURCE-}"
_ov_ed_label="${SBX_EDITOR_LABEL-}"
_ov_ed_cmd="${SBX_EDITOR_COMMAND-}"
[ -f /var/lib/sbx/sbx.env ] && { set -a; . /var/lib/sbx/sbx.env; set +a; }
if [ "$FORCE" = 1 ]; then
  [ -n "$_ov_prompt" ] && export SBX_WELCOME_PROMPT="$_ov_prompt"
  [ -n "$_ov_starter" ] && export SBX_WELCOME_STARTER="$_ov_starter"
  [ -n "$_ov_source" ] && export SBX_WELCOME_SOURCE="$_ov_source"
  [ -n "$_ov_ed_label" ] && export SBX_EDITOR_LABEL="$_ov_ed_label"
  [ -n "$_ov_ed_cmd" ] && export SBX_EDITOR_COMMAND="$_ov_ed_cmd"
fi
unset _ov_prompt _ov_starter _ov_source _ov_ed_label _ov_ed_cmd
if [ "$FORCE" = 0 ]; then
  [ "${SBX_WELCOME:-0}" = 1 ] || exit 0
  [ -e /var/lib/sbx/welcomed ] || [ -e /var/lib/sbx/welcomed-rex ] && exit 0
fi

echo "===== sbx welcome $(date -u +%FT%TZ)"

[ -r /run/sbx/welcome-lib.sh ] && . /run/sbx/welcome-lib.sh

if [ "$RESET" = 1 ]; then
  rm -f /var/lib/sbx/welcomed /var/lib/sbx/welcomed-rex /var/lib/sbx/rex-agent-panes
  if declare -F sbx_rex_reset >/dev/null 2>&1; then
    sbx_rex_reset
  fi
fi

# Precedence:
#   1. /run/sbx/welcome/custom.sh     (welcome.script, <profileDir>/welcome.sh, or non-default starter)
#   2. $SBX_WORKDIR/.sbxctl/welcome.sh (trusted main repo's own welcome script, when SBX_OWN_SETUP allows it)
#   3. /run/sbx/welcome/starter.sh    (the built-in starter, default: default.sh)
SCRIPT=""
SOURCE=""
if [ -f /run/sbx/welcome/custom.sh ]; then
  SCRIPT=/run/sbx/welcome/custom.sh
  SOURCE="${SBX_WELCOME_SOURCE:-custom}"
else
  main_repo=$(basename "${SBX_WORKDIR:-}")
  case " ${SBX_OWN_SETUP:-} " in
    *" $main_repo "*)
      if [ -n "$main_repo" ] && [ -f "${SBX_WORKDIR}/.sbxctl/welcome.sh" ]; then
        SCRIPT="${SBX_WORKDIR}/.sbxctl/welcome.sh"
        SOURCE="repo (.sbxctl/welcome.sh)"
      fi
      ;;
  esac
  if [ -z "$SCRIPT" ] && [ -f /run/sbx/welcome/starter.sh ]; then
    SCRIPT=/run/sbx/welcome/starter.sh
    SOURCE="starter (${SBX_WELCOME_STARTER:-default})"
  fi
fi

if [ -z "$SCRIPT" ]; then
  echo "[welcome] no welcome script to run"
  echo "===== exit 0"
  exit 0
fi

echo "[welcome] running $SOURCE"
shebang=$(head -n1 "$SCRIPT" 2>/dev/null || true)
case "$shebang" in
  ""|"#!"*bash*|"#!"*"/sh"|"#!"*" sh"|"#!"*" sh "*)
    (
      cd "${SBX_WORKDIR:-/root}" 2>/dev/null || cd /root
      set -uo pipefail
      [ -r /run/sbx/welcome-lib.sh ] && . /run/sbx/welcome-lib.sh
      . "$SCRIPT"
    )
    ;;
  "#!"*)
    exec_script="$SCRIPT"
    if [ ! -x "$exec_script" ]; then
      mkdir -p /run/sbx/welcome
      cp "$SCRIPT" /run/sbx/welcome/exec.tmp
      chmod 700 /run/sbx/welcome/exec.tmp
      exec_script=/run/sbx/welcome/exec.tmp
    fi
    (
      cd "${SBX_WORKDIR:-/root}" 2>/dev/null || cd /root
      "$exec_script"
    )
    ;;
  *)
    (
      cd "${SBX_WORKDIR:-/root}" 2>/dev/null || cd /root
      set -uo pipefail
      [ -r /run/sbx/welcome-lib.sh ] && . /run/sbx/welcome-lib.sh
      . "$SCRIPT"
    )
    ;;
esac
rc=$?

# Keep the marker on first-boot runs (even on non-zero exit, so a failing script never loops on
# every wake) and on successful forced runs.
if [ "$FORCE" = 0 ] || [ "$rc" -eq 0 ]; then
  touch /var/lib/sbx/welcomed-rex
fi
echo "===== exit $rc"
exit "$rc"
