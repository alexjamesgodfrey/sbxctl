/**
 * LazyVim in every sandbox: Neovim (with `vim` and `vi` pointing at it), lazygit (also as `lg`),
 * and your Neovim config copied from the broker host on each boot (so edits to it reach existing
 * sandboxes). Without a config of yours, sandboxes get LazyVim's starter, which the image has with its plugins. It is also the editor
 * pane of the first-boot terminal layout.
 */
import { spawnSync } from "node:child_process"
import { existsSync } from "node:fs"
import { expandHome } from "../../core/host.ts"
import type { GuestFile, SandboxPlugin } from "../../core/plugin.ts"
import boot from "./guest/boot.sh" with { type: "text" }
import lazyvimSh from "./guest/lazyvim.sh" with { type: "text" }

export interface LazyvimOptions {
  readonly nvimVersion?: string
  readonly lazygitVersion?: string
  /** Your Neovim config directory on this host. */
  readonly config?: string
}

/** The release file names of both say x86_64 or arm64. */
const ARCH = "$(uname -m | sed s/aarch64/arm64/)"

/** The editor pane opens while the boot is still installing plugins (guest/lazyvim.sh). An nvim
 * started then installs the missing ones itself, into the same directories, and both fail. So the
 * pane waits for the install's lock first. */
const lock = "/run/sbx/nvim-plugins.lock"
const waitForPlugins = `flock -n ${lock} true 2>/dev/null || { echo "installing nvim plugins..."; flock -w 120 ${lock} true; }`

export const lazyvim = (options: LazyvimOptions = {}): SandboxPlugin => {
  const nvimVersion = options.nvimVersion ?? "0.12.4"
  const lazygitVersion = options.lazygitVersion ?? "0.67.0"
  const configDir = expandHome(options.config ?? "~/.config/nvim")
  let cachedTarB64: string | null | undefined
  const readTarB64 = (): string | null => {
    if (cachedTarB64 !== undefined) return cachedTarB64
    if (!existsSync(configDir)) return (cachedTarB64 = null)
    const env = { ...process.env, COPYFILE_DISABLE: "1" }
    let tar = spawnSync("tar", ["--no-xattrs", "-czf", "-", "--exclude", ".git", "-C", configDir, "."], { maxBuffer: 64 * 1024 * 1024, env })
    if (tar.status !== 0) tar = spawnSync("tar", ["-czf", "-", "--exclude", ".git", "-C", configDir, "."], { maxBuffer: 64 * 1024 * 1024, env })
    return (cachedTarB64 = tar.status === 0 ? tar.stdout.toString("base64") : null)
  }
  return {
    id: "lazyvim",
    kind: "tool",
    register: (ctx) => {
      ctx.registry.editor = { label: "nvim", command: `${waitForPlugins}; nvim .` }
    },
    image: () => [
      {
        id: "lazyvim", order: 50,
        commands: [
          `RUN mkdir -p /opt/nvim && curl -fsSL https://github.com/neovim/neovim/releases/download/v${nvimVersion}/nvim-linux-${ARCH}.tar.gz | tar -xz -C /opt/nvim --strip-components=1` +
            " && for n in nvim vim vi; do ln -sf /opt/nvim/bin/nvim /usr/local/bin/$n; done",
          `RUN curl -fsSL https://github.com/jesseduffield/lazygit/releases/download/v${lazygitVersion}/lazygit_${lazygitVersion}_linux_${ARCH}.tar.gz | tar -xz -C /usr/local/bin lazygit` +
            " && ln -sf /usr/local/bin/lazygit /usr/local/bin/lg",
        ],
      },
      {
        // The starter and its plugins (some 70 MB), which each new sandbox fetched for itself while
        // its first nvim waited: 5 to 24 s, measured 2026-12-25. A person's own config takes the
        // starter's place at boot and finds the plugins it shares with it there. An image is made
        // without them when they can't be fetched: the boot then does it, as for one without this.
        id: "lazyvim-starter", order: 51,
        commands: [
          "RUN export HOME=/root; [ -e /root/.config/nvim ] || { mkdir -p /root/.config" +
            " && git clone -q --depth 1 https://github.com/LazyVim/starter /root/.config/nvim && rm -rf /root/.config/nvim/.git" +
            ' && timeout 300 nvim --headless "+Lazy! install" +qa >/dev/null 2>&1 && [ -d /root/.local/share/nvim/lazy/LazyVim ]; }' +
            " || rm -rf /root/.config/nvim /root/.local/share/nvim /root/.local/state/nvim",
        ],
      },
    ],
    guest: (ctx) => {
      const files: GuestFile[] = [{ path: "/run/sbx/lazyvim.sh", content: lazyvimSh, mode: "700" }]
      if (!ctx.planning) {
        const tarB64 = readTarB64()
        if (tarB64 !== null) files.push({ path: "/run/sbx/nvim-config.tgz.b64", content: tarB64 })
        else if (!existsSync(configDir)) ctx.say(`no nvim config at ${configDir}; sandboxes get LazyVim's starter`)
      }
      return {
        env: { SBX_LAZYVIM: "1", SBX_NVIM_VERSION: nvimVersion, SBX_LAZYGIT_VERSION: lazygitVersion },
        files,
        steps: [{ kind: "post", order: 8, name: "lazyvim", script: boot }],
      }
    },
  }
}
