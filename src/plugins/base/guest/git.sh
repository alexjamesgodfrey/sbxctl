# git keeps each file's inode and change time in its index, and reads a file again when either is
# not what it was. After a snapshot is restored every file has others, so the first `git status`,
# and the checkout that brings a baked repo to its branch's head, read the whole repo: over a
# minute for 40,000 files that are fetched as they are read. Size and modification time are kept.
grep -qs 'checkStat = minimal' /etc/gitconfig || printf '[core]\n\tcheckStat = minimal\n\ttrustctime = false\n' >> /etc/gitconfig
