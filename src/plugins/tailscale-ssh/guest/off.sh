# The extra tailnet is no longer enabled: drop the SSH aliases that went through it.
[ -f /root/.ssh/config ] && sed -i '/# >>> sbx/,/# <<< sbx/d' /root/.ssh/config
true
