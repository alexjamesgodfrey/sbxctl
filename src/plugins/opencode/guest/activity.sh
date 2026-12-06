# OpenCode is in use while it writes to its database, whoever started it (T3, a terminal) and in
# whichever account.
find /root/.local/share/opencode /home/*/.local/share/opencode -maxdepth 1 -name 'opencode.db*' -printf '%T@\n' 2>/dev/null | sort -n | tail -1 | cut -d. -f1
