/**
 * `sbx update`: puts the latest release (or a given one) where this sbx is, by running the install
 * script again (site/install.sh) into the same directory. It leaves the PATH lines and the
 * configuration alone. A checkout is updated with git, not with this.
 */
import { spawnSync } from "node:child_process"
import { realpathSync } from "node:fs"
import { basename, dirname } from "node:path"
import pkg from "../package.json" with { type: "json" }
import { COMPILED } from "./core/build.ts"

export const INSTALL_URL = "https://sbxctl.dev/install"
const RELEASES = "https://github.com/alexjamesgodfrey/sbxctl/releases"

export interface Updated {
  readonly from: string
  readonly to: string
  readonly path: string
  readonly updated: boolean
  readonly dryRun: boolean
}

const tag = (version: string) => (version.startsWith("v") ? version : `v${version}`)

/** The latest release's tag, from where GitHub's /releases/latest redirects to. */
export const latestVersion = async (signal?: AbortSignal): Promise<string> => {
  const response = await fetch(`${RELEASES}/latest`, { redirect: "manual", signal })
  const at = response.headers.get("location") ?? ""
  const found = /\/tag\/(v[^/]+)$/.exec(at)?.[1]
  if (!found) throw new Error(`could not tell which release is the latest (${RELEASES}/latest answered ${response.status}): try again, or name one with --version`)
  return found
}

/** Where the install script put this sbx: SBX_INSTALL/bin/sbx. */
export const installedAt = (exe: string): string => {
  const path = realpathSync(exe)
  if (basename(path) !== "sbx" || basename(dirname(path)) !== "bin") {
    throw new Error(`${path} is not where the install script puts sbx (a directory's bin/sbx): update it the way it was installed, or install again with curl -fsSL ${INSTALL_URL} | bash`)
  }
  return path
}

export const update = async (options: { version?: string; dryRun: boolean; exe?: string }): Promise<Updated> => {
  if (!options.exe && !COMPILED) {
    throw new Error(`this sbx runs from a checkout (${dirname(import.meta.dir)}), not from the install script: \`git pull && bun install\` in it updates it`)
  }
  const path = installedAt(options.exe ?? process.execPath)
  const from = tag(pkg.version)
  const to = options.version ? tag(options.version) : await latestVersion()
  if (to === from || options.dryRun) return { from, to, path, updated: false, dryRun: options.dryRun }
  const script = await fetch(INSTALL_URL)
  if (!script.ok) throw new Error(`could not download the install script from ${INSTALL_URL} (${script.status})`)
  // What the script says goes to stderr, as everything a person reads while a command works.
  const r = spawnSync("bash", ["-s"], {
    input: await script.text(),
    stdio: ["pipe", process.stderr, "inherit"],
    env: { ...process.env, SBX_INSTALL: dirname(dirname(path)), SBX_VERSION: to, SBX_NO_MODIFY_PATH: "1", SBX_NO_SETUP: "1" },
  })
  if (r.status !== 0) throw new Error(`the install script failed (exit ${r.status ?? r.signal}); ${path} is as it was`)
  return { from, to, path, updated: true, dryRun: false }
}
