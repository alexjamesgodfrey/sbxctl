# Co-authors are no longer enabled: the plugin's `git` goes from PATH, and with its config file
# gone git is as it was before, in every repo.
if [ -L /usr/local/bin/git ] && [ "$(readlink /usr/local/bin/git)" = /opt/sbx/coauthors/git ]; then rm -f /usr/local/bin/git; fi
rm -rf /opt/sbx/coauthors
rmdir /opt/sbx 2>/dev/null || true
