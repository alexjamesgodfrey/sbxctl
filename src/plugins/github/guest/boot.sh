# sbx-parallel: creds
# GitHub as each person: what the sandbox itself runs (as root: its agents, T3, Rex) acts as the
# person who made it. git sends the placeholder as its password and the edge swaps it for their
# token; gh reads GH_TOKEN, which holds the same placeholder.
git config --global --unset-all credential.helper 2>/dev/null || true
git config --global --replace-all 'credential.https://github.com.helper' \
  "!f() { test \"\$1\" = get && printf 'username=x-access-token\npassword=sbx-gh-%s\n' '$SBX_GH_OWNER'; }; f"
