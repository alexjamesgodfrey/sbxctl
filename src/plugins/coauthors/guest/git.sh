#!/bin/sh
# `git` in a sandbox with co-authors (see the plugin's index.ts): /usr/local/bin/git, ahead of the
# real one on PATH.
#
# `git commit` by the sandbox's shared account (root) is given the plugin's hooks, by one more
# config file in that command's environment. Every other git command, and everyone else's git, is
# git as it is: nothing but a commit ever sees a hooks path that isn't the repo's own. Tools that
# put hooks where git says hooks go (lefthook, Git LFS, pre-commit) therefore put them into the
# repo, where the plugin's hooks find them and run them.
real=/usr/bin/git
config=/opt/sbx/coauthors/gitconfig
# An environment that gives git config of its own is left as it is.
if [ -z "${GIT_CONFIG_COUNT:-}" ] && [ -f "$config" ]; then
  skip=
  for arg do
    if [ -n "$skip" ]; then
      skip=
      continue
    fi
    case $arg in
      # git's own options that take their value as the next word.
      -C | -c | --git-dir | --work-tree | --namespace | --config-env | --attr-source | --super-prefix) skip=1 ;;
      -*) ;;
      commit)
        if [ "$(id -u)" = 0 ]; then
          export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=include.path GIT_CONFIG_VALUE_0="$config"
        fi
        break
        ;;
      *) break ;;
    esac
  done
fi
exec "$real" "$@"
