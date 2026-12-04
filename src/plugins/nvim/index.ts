/**
 * Neovim in every sandbox, with `vim` and `vi` pointing at it and your config copied from the
 * broker host on each boot (so edits to it reach existing sandboxes). It is also the editor
 * pane of the first-boot terminal layout.
 */
import { spawnSync } from "node:child_process"
import { existsSync } from "node:fs"
import { expandHome } from "../../core/host.ts"
import type { GuestFile, SandboxPlugin } from "../../core/plugin.ts"
import boot from "./guest/boot.sh" with { type: "text" }
import nvimSh from "./guest/nvim.sh" with { type: "text" }

export interface NvimOptions {
  readonly version?: string
  /** Your Neovim config directory on this host. */
  readonly config?: string
}

export const nvim = (options: NvimOptions = {}): SandboxPlugin => {
  const version = options.version ?? "0.12.4"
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
    id: "nvim",
    kind: "feature",
    register: (ctx) => {
      ctx.registry.editor = { label: "nvim", command: "nvim ." }
    },
    image: () => [
      {
        id: "nvim", order: 50,
        commands: [
          `RUN mkdir -p /opt/nvim && curl -fsSL https://github.com/neovim/neovim/releases/download/v${version}/nvim-linux-$(uname -m | sed s/aarch64/arm64/).tar.gz | tar -xz -C /opt/nvim --strip-components=1` +
            " && for n in nvim vim vi; do ln -sf /opt/nvim/bin/nvim /usr/local/bin/$n; done",
        ],
      },
    ],
    guest: (ctx) => {
      const files: GuestFile[] = [{ path: "/run/sbx/nvim.sh", content: nvimSh, mode: "700" }]
      if (!ctx.planning) {
        const tarB64 = readTarB64()
        if (tarB64 !== null) files.push({ path: "/run/sbx/nvim-config.tgz.b64", content: tarB64 })
        else if (!existsSync(configDir)) ctx.say(`no nvim config at ${configDir}; sandboxes get plain nvim`)
      }
      return {
        env: { SBX_NVIM: "1", SBX_NVIM_VERSION: version },
        files,
        steps: [{ kind: "post", order: 8, name: "nvim", script: boot }],
      }
    },
  }
}
