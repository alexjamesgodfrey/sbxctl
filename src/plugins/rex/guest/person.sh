# A person's own Rex server, which Rex.app reaches over ssh as them, is the sandbox's shared one:
# the same sessions and panes for everyone. Nothing starts a second server for them.
# Sourced by ssh's person.sh with $person and $home.
install -d -o "$person" -g "$person" -m 700 "$home/.local" "$home/.local/state" "$home/.local/state/rex" "$home/.local/state/rex/run"
ln -sfn /run/rex/server.sock "$home/.local/state/rex/run/server.sock"
chown -h "$person:$person" "$home/.local/state/rex/run/server.sock"
{ echo "REX_AUTOSTART=0"; grep -v '^REX_AUTOSTART=' "/run/sbx/ssh/people/$person.env" 2>/dev/null || true; } > "/run/sbx/ssh/people/$person.env.rex"
mv "/run/sbx/ssh/people/$person.env.rex" "/run/sbx/ssh/people/$person.env"
