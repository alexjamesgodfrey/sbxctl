# Claude Code is in use while it writes to a session's transcript, whoever started it (T3, a
# terminal, a script).
find /root/.claude/projects /home/*/.claude/projects -name '*.jsonl' -printf '%T@\n' 2>/dev/null | sort -n | tail -1 | cut -d. -f1
