/**
 * Where a repo's own sandbox config is (`.sbxctl/`; repo.ts says what it is and when it is trusted).
 *
 * Every `sbx` command looks for one before anything else, for the repo's pin (pin.ts), so this
 * imports nothing but Node: what reads and trusts the config is in repo.ts.
 */
import { existsSync, realpathSync } from "node:fs"
import { homedir } from "node:os"
import { dirname, join } from "node:path"

export const REPO_DIR = ".sbxctl"

export interface RepoSource {
  /** The repo's root: the directory that holds `.sbxctl/`. */
  readonly root: string
  /** The config file. */
  readonly file: string
  readonly kind: "toml" | "ts"
}

/** The config of the repo whose root this is, if it has one. */
export const sourceAt = (root: string): RepoSource | null => {
  // As for ~/.config/sbx: config as code wins when both exist.
  for (const kind of ["ts", "toml"] as const) {
    const file = join(root, REPO_DIR, `config.${kind}`)
    if (existsSync(file)) return { root, file, kind }
  }
  return null
}

export const realpathOr = (path: string) => {
  try {
    return realpathSync(path)
  } catch {
    return path
  }
}

/** The nearest repo config at or above `from`. `SBX_REPO=off` turns the lookup off; a path names the repo. */
export const findRepo = (from: string = process.cwd()): RepoSource | null => {
  const given = process.env.SBX_REPO
  if (given === "off") return null
  if (given) return sourceAt(realpathSync(given))
  let dir: string
  try {
    dir = realpathSync(from)
  } catch {
    return null
  }
  const home = realpathSync(homedir())
  while (true) {
    // ~/.sbxctl would make every directory under home "a repo".
    if (dir !== home) {
      const found = sourceAt(dir)
      if (found) return found
    }
    const parent = dirname(dir)
    if (parent === dir) return null
    dir = parent
  }
}
