# The setup scripts: the profile's, then each repo's. Every boot.
# Leaves /run/sbx/setup-done once finished: "none" when no script applied, else the exit code.
if [ -x /run/sbx/run-setup.sh ]; then
  out=$(/run/sbx/run-setup.sh)
  rc=$?
  case "$out" in
    *"sbx-setup: nothing to run"*) printf 'none\n' > /run/sbx/setup-done.tmp ;;
    *) printf '%s\n' "$rc" > /run/sbx/setup-done.tmp ;;
  esac
else
  printf 'none\n' > /run/sbx/setup-done.tmp
fi
mv -f /run/sbx/setup-done.tmp /run/sbx/setup-done
true
