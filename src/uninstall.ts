/**
 * `sbx uninstall`: takes away what the install script put on this machine (site/install.sh): the
 * sbx file it runs from, the `sbxctl` link beside it, and the PATH lines it added to the shell's
 * startup files. The configuration, the state and the sandboxes stay: it says where, and how to
 * remove those too.
 */
import { existsSync, lstatSync, readdirSync, readFileSync, readlinkSync, realpathSync, rmdirSync, rmSync, writeFileSync } from "node:fs"
import { homedir } from "node:os"
import { basename, dirname, join } from "node:path"
import { COMPILED } from "./core/build.ts"
import { CONFIG_DIR, STATE_DIR } from "./core/host.ts"

export interface Uninstalled {
  readonly removed: ReadonlyArray<string>
  readonly kept: ReadonlyArray<string>
  readonly dryRun: boolean
}

/** The startup files the install script may have written to, and fish's file of its own. */
const startupFiles = (home: string) => [
  join(process.env.ZDOTDIR || home, ".zshrc"),
  join(home, ".bash_profile"),
  join(home, ".bashrc"),
]

const safeReal = (path: string) => {
  try {
    return realpathSync(path)
  } catch {
    return path
  }
}

/** A startup file without the lines the install script added for `bin`: `# sbxctl` and the PATH line after it. */
export const withoutPathLines = (text: string, bin: string, home: string): string => {
  // The directory as the line may say it: as is, under $HOME, with or without a link resolved.
  const homes = [...new Set([home, safeReal(home)])]
  const bins = [...new Set([bin, safeReal(bin)])]
  const forms = bins.flatMap((b) => [b, ...homes.filter((h) => b.startsWith(`${h}/`)).map((h) => `$HOME${b.slice(h.length)}`)])
  const lines = text.split("\n")
  const out: string[] = []
  for (let i = 0; i < lines.length; i++) {
    const next = lines[i + 1] ?? ""
    if (lines[i]!.trim() === "# sbxctl" && forms.some((f) => next.includes(f))) {
      if (out.length && out.at(-1)!.trim() === "") out.pop()
      i++
      continue
    }
    out.push(lines[i]!)
  }
  return out.join("\n")
}

export const uninstall = (options: { dryRun: boolean; exe?: string; home?: string }): Uninstalled => {
  const home = options.home ?? (process.env.HOME || homedir())
  if (!options.exe && !COMPILED) {
    throw new Error(
      `this sbx runs from a checkout (${dirname(import.meta.dir)}), not from the install script: \`bun unlink\` in it takes \`sbx\` off PATH, and the checkout is yours to delete`,
    )
  }
  const exe = realpathSync(options.exe ?? process.execPath)
  const bin = dirname(exe)
  const removed: string[] = []
  const remove = (path: string, how: () => void) => {
    removed.push(path)
    if (!options.dryRun) how()
  }
  // `sbxctl` beside it, when it is the install script's link to this file.
  const link = join(bin, basename(exe) === "sbx" ? "sbxctl" : "sbx")
  if (existsSync(link) && lstatSync(link).isSymbolicLink() && readlinkSync(link) === basename(exe)) remove(link, () => rmSync(link))
  remove(exe, () => rmSync(exe))
  for (const file of startupFiles(home)) {
    if (!existsSync(file)) continue
    const before = readFileSync(file, "utf8")
    const after = withoutPathLines(before, bin, home)
    if (after !== before) remove(`${file} (the PATH lines for ${bin})`, () => writeFileSync(file, after))
  }
  const fish = join(process.env.XDG_CONFIG_HOME || join(home, ".config"), "fish", "conf.d", "sbx.fish")
  if (existsSync(fish) && readFileSync(fish, "utf8").includes(bin)) remove(fish, () => rmSync(fish))
  // ~/.sbx/bin, and ~/.sbx, once nothing else is in them.
  if (!options.dryRun) {
    for (const dir of [bin, dirname(bin)]) {
      if (basename(dir) !== "bin" && !basename(dir).startsWith(".sbx")) break
      try {
        if (readdirSync(dir).length) break
        rmdirSync(dir)
        removed.push(dir)
      } catch {
        break
      }
    }
  }
  const kept = [
    `${CONFIG_DIR} (your configuration)`,
    `${STATE_DIR} (what this machine knows of your sandboxes)`,
    "your sandboxes, with their providers: `sbx rm` them first if they should go too",
  ]
  return { removed, kept, dryRun: options.dryRun }
}
