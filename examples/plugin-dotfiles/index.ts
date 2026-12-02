/**
 * An example plugin, as a third party would write one: your dotfiles in every workspace.
 *
 *   // sbxctl.config.ts
 *   import { dotfiles } from "./plugins/dotfiles/index.ts"   // or from an npm package
 *   ... plugins: [dotfiles({ repo: "you/dotfiles" })]
 *
 * A plugin is a plain object. This one only contributes steps that run inside the sandbox:
 * a boot step, and an `off` step that cleans up on the first boot after you remove the plugin
 * from the profile. See src/core/plugin.ts for every hook.
 */
import type { WorkspacePlugin } from "sbxctl"

export interface DotfilesOptions {
  /** "owner/name" on GitHub, or a git URL. */
  readonly repo: string
  /** A script in the repo to run after cloning or updating. */
  readonly install?: string
}

const boot = `# Your dotfiles: cloned on the first boot, updated on later ones, then their install script.
if [ -d /root/.dotfiles/.git ]; then
  git -C /root/.dotfiles pull --quiet --ff-only || echo "[sbx] warning: dotfiles did not update"
else
  git clone --quiet "$SBX_DOTFILES_REPO" /root/.dotfiles || echo "[sbx] warning: could not clone $SBX_DOTFILES_REPO"
fi
if [ -n "$SBX_DOTFILES_INSTALL" ] && [ -f "/root/.dotfiles/$SBX_DOTFILES_INSTALL" ]; then
  (cd /root/.dotfiles && bash "./$SBX_DOTFILES_INSTALL") || echo "[sbx] warning: the dotfiles install script failed"
fi
`

export const dotfiles = (options: DotfilesOptions): WorkspacePlugin => ({
  id: "dotfiles",
  kind: "feature",
  guest: () => ({
    env: {
      SBX_DOTFILES_REPO: options.repo.includes("://") ? options.repo : `https://github.com/${options.repo}`,
      SBX_DOTFILES_INSTALL: options.install ?? "",
    },
    steps: [
      // After the repos are cloned (60), before agents and services start.
      { kind: "boot", order: 62, name: "dotfiles", script: boot },
      { kind: "off", name: "dotfiles", script: "rm -rf /root/.dotfiles\n" },
    ],
  }),
})
