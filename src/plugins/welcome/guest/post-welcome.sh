# First boot only: run the sandbox's welcome script (starter, repo, or custom).
[ -x /run/sbx/run-welcome.sh ] && /run/sbx/run-welcome.sh
true
