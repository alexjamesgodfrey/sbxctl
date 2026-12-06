# Co-authors: `git commit` by the shared account goes through the hooks in /opt/sbx/coauthors (see
# the plugin's index.ts). The hooks are made anew on every boot. Open to everyone to read: the
# `git` on PATH is the plugin's for people's accounts too, where it does nothing but run the real one.
(
  rm -rf /opt/sbx/coauthors/hooks
  install -d -m 755 /opt/sbx /opt/sbx/coauthors /opt/sbx/coauthors/hooks && cd /opt/sbx/coauthors/hooks || exit 1
  # The one script under the name of every hook git has (githooks(5)), so that a repo's own hook
  # of any name still runs. All but push-to-checkout: where one exists, git leaves bringing the
  # checkout up to date to it, and this script would not.
  hooks="applypatch-msg pre-applypatch post-applypatch pre-commit pre-merge-commit prepare-commit-msg commit-msg post-commit
    pre-rebase post-checkout post-merge pre-push pre-receive update proc-receive post-receive post-update reference-transaction
    pre-auto-gc post-rewrite sendemail-validate post-index-change p4-changelist p4-prepare-changelist p4-post-changelist p4-pre-submit"
  tee $hooks < /run/sbx/coauthors/hook.sh > /dev/null && chmod 755 $hooks || exit 1
  # The config file that a commit is given, and last, what gives it: the plugin's `git`, ahead of
  # the real one on PATH. Never in place of a git that someone else put there.
  printf '[core]\n\thooksPath = /opt/sbx/coauthors/hooks\n' > /opt/sbx/coauthors/gitconfig && chmod 644 /opt/sbx/coauthors/gitconfig || exit 1
  [ -x /usr/bin/git ] || { echo "[sbx] co-authors: there is no /usr/bin/git here"; exit 1; }
  install -m 755 /run/sbx/coauthors/git.sh /opt/sbx/coauthors/git || exit 1
  if [ -e /usr/local/bin/git ] && ! [ /usr/local/bin/git -ef /opt/sbx/coauthors/git ]; then
    echo "[sbx] co-authors: /usr/local/bin/git is a git of this sandbox's own, and is left as it is"
    exit 1
  fi
  install -d -m 755 /usr/local/bin && ln -sfn /opt/sbx/coauthors/git /usr/local/bin/git || exit 1
  # It only counts where it is the git that is found first.
  hash -r
  found=$(command -v git)
  [ "$found" = /usr/local/bin/git ] || { echo "[sbx] co-authors: on this sandbox's PATH, $found comes before /usr/local/bin/git"; exit 1; }
) || echo "[sbx] warning: co-authors could not be set up; commits get none"
