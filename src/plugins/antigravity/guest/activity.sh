# Antigravity is in use while it writes to a conversation or brain artifact, whoever started it and
# in whichever account: T3 (which keeps a profile of its own for it), a terminal, a script.
{
  find /root/.t3/userdata/providers/antigravity/*/antigravity-acp/conversations /home/*/.t3/userdata/providers/antigravity/*/antigravity-acp/conversations /root/.gemini/antigravity-cli/conversations /home/*/.gemini/antigravity-cli/conversations \
    -maxdepth 1 -type f -printf '%T@\n' 2>/dev/null
  find /root/.t3/userdata/providers/antigravity/*/antigravity-acp/brain /home/*/.t3/userdata/providers/antigravity/*/antigravity-acp/brain \
    -type f -printf '%T@\n' 2>/dev/null
} | sort -n | tail -1 | cut -d. -f1
