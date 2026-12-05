/**
 * Co-authors: a commit made by the sandbox's shared account names the people connected then.
 *
 * T3, Rex and the agents all run as one account (root), so a commit made there can't say who
 * asked for it. With this plugin git adds a `Co-authored-by: Name <email>` trailer for each person
 * who is connected to the sandbox at that moment, with the name and email of their own account's
 * git config. A commit a person makes from their own account is theirs already and gets none.
 *
 * How: `git commit` by the shared account is given one more config file, in that one command's
 * environment (GIT_CONFIG_COUNT and its key and value, git's own way to be given config by the
 * environment). The file is the plugin's, inside the sandbox, and sets core.hooksPath to a
 * directory of the plugin's where every hook is one script: it runs the repo's own hook of that
 * name, and as commit-msg it then adds the trailers (guest/hook.sh). That reaches the clones and
 * worktrees that exist already, wins over a repo's own core.hooksPath (husky sets one), and writes
 * nothing into any repo or gitconfig.
 *
 * What gives the commit that environment is a `git` of the plugin's ahead of the real one on PATH
 * (guest/git.sh). Only a commit: with the hooks path set for the whole sandbox, every tool that
 * installs hooks where git says they go (lefthook, Git LFS, pre-commit) wrote into the plugin's
 * directory or refused, and a clone with Git LFS pushed without its files.
 *
 * The environment names a file, not the directory of hooks, because git reads a config file only
 * if it is there: with the file gone git is as it would be without the variables.
 */
import type { SandboxPlugin } from "../../core/plugin.ts"
import boot from "./guest/boot.sh" with { type: "text" }
import git from "./guest/git.sh" with { type: "text" }
import hook from "./guest/hook.sh" with { type: "text" }
import off from "./guest/off.sh" with { type: "text" }

export const coauthors = (): SandboxPlugin => ({
  id: "coauthors",
  kind: "tool",
  // Who is connected is read from people's ssh logins, each under an account of their own.
  needs: ["ssh"],
  guest: () => ({
    files: [
      { path: "/run/sbx/coauthors/hook.sh", content: hook },
      { path: "/run/sbx/coauthors/git.sh", content: git },
    ],
    steps: [
      // Before the steps that run side by side (docker at 30, the repos, Rex, T3): in place before
      // a repo is cloned, and without making those wait for one another.
      { kind: "boot", order: 29, name: "coauthors", script: boot },
      { kind: "off", name: "coauthors", script: off },
    ],
  }),
})
