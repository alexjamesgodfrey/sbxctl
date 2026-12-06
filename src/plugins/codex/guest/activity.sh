# Codex is in use while it writes to a session's rollout file, whoever started it (T3, a
# terminal, a script) and in whichever account: the sandbox's own (root), or a person's (an app
# on their machine that runs Codex over ssh runs it as them). The newest of them all counts.
find /root/.codex/sessions /home/*/.codex/sessions -name '*.jsonl' -printf '%T@\n' 2>/dev/null | sort -n | tail -1 | cut -d. -f1
