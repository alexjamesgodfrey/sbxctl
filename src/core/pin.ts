/**
 * A repo can pin the sbxctl it is run with: `sbxctl = "<commit>"` at the top of
 * `.sbxctl/config.toml`. Any sbxctl started in that repo (your installed `sbx`, or the repo's
 * own launcher) runs the pinned commit instead of itself when they differ, fetched once into
 * `~/.cache/sbxctl/<commit>`. Only sbxctl's own repository is fetched from (SBXCTL_GIT
 * overrides it), and the pinned sbxctl still asks for `sbx trust` like any other.
 *
 * SBXCTL_DIR (a checkout to run instead) and SBX_NO_PIN=1 turn this off, for working on
 * sbxctl itself.
 */
import { spawnSync } from "node:child_process"
import { existsSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs"
import { homedir } from "node:os"
import { dirname, join, resolve } from "node:path"
import { parse } from "smol-toml"
import { BUILD_COMMIT, COMPILED } from "./build.ts"
import { envOf } from "./context.ts"
import { findRepo } from "./repo-find.ts"

export const SBXCTL_GIT = "https://github.com/alexjamesgodfrey/sbxctl.git"
const COMMIT_RE = /^[0-9a-f]{7,40}$/

/** The commit a repo's config pins, if it pins one. */
export const pinOf = (configToml: string): string | undefined => {
  let parsed: Record<string, unknown>
  try {
    parsed = parse(configToml) as Record<string, unknown>
  } catch {
    return undefined
  }
  const pin = parsed.sbxctl
  if (pin === undefined) return undefined
  if (typeof pin !== "string" || !COMMIT_RE.test(pin)) throw new Error(`.sbxctl/config.toml: sbxctl = "${String(pin)}" must be a commit of sbxctl (7 to 40 hex digits)`)
  return pin
}

/** Resolve `.git/HEAD` (including linked worktrees and loose/packed refs) without spawning `git`. */
export const readGitHeadFast = (root: string): string | undefined => {
  try {
    const dotGit = join(root, ".git")
    if (!existsSync(dotGit)) return undefined
    let gitDir = dotGit
    if (statSync(dotGit).isFile()) {
      const m = /^gitdir:\s*(.+)$/m.exec(readFileSync(dotGit, "utf8"))
      if (!m) return undefined
      gitDir = resolve(root, m[1]!.trim())
    }
    const head = readFileSync(join(gitDir, "HEAD"), "utf8").trim()
    if (/^[0-9a-f]{40}$/.test(head)) return head
    const refMatch = /^ref:\s*(\S+)$/.exec(head)
    if (!refMatch) return undefined
    const ref = refMatch[1]!
    const candidates = [gitDir]
    const commonPath = join(gitDir, "commondir")
    if (existsSync(commonPath)) {
      const rel = readFileSync(commonPath, "utf8").trim()
      if (rel) candidates.push(resolve(gitDir, rel))
    }
    for (const dir of candidates) {
      const loose = join(dir, ref)
      if (existsSync(loose)) {
        const val = readFileSync(loose, "utf8").trim()
        if (/^[0-9a-f]{40}$/.test(val)) return val
        // Nested symbolic ref: fall back to `git rev-parse HEAD` rather than stale `packed-refs`.
        if (/^ref:\s*/.test(val)) return undefined
      }
      const packed = join(dir, "packed-refs")
      if (existsSync(packed)) {
        for (const line of readFileSync(packed, "utf8").split("\n")) {
          if (!line || line.startsWith("#") || line.startsWith("^")) continue
          const sp = line.indexOf(" ")
          if (sp > 0 && line.slice(sp + 1).trim() === ref) {
            const sha = line.slice(0, sp).trim()
            if (/^[0-9a-f]{40}$/.test(sha)) return sha
          }
        }
      }
    }
    return undefined
  } catch {
    return undefined
  }
}

/** The commit this sbxctl was built from (a release), or started from (a git checkout). */
export const ownCommit = (root: string = resolve(import.meta.dir, "..", "..")) => {
  if (BUILD_COMMIT) return BUILD_COMMIT
  if (COMPILED) return undefined
  const fast = readGitHeadFast(root)
  if (fast) return fast
  const r = spawnSync("git", ["-C", root, "rev-parse", "HEAD"], { encoding: "utf8" })
  return r.status === 0 ? r.stdout.trim() : undefined
}

/**
 * The Bun that runs a fetched checkout: this one, from a checkout; from a release, which is not
 * Bun itself, the `bun` on PATH.
 */
const bunToRun = (pin: string): string => {
  if (!COMPILED) return process.execPath
  const found = Bun.which("bun")
  if (!found) throw new Error(`this repo pins sbxctl ${pin.slice(0, 12)}, which runs on Bun, and there is no \`bun\` on PATH: install it (https://bun.sh), or run with SBX_NO_PIN=1 to use this sbxctl instead`)
  return found
}

/** A checkout of `commit`, fetched once. */
const fetched = (commit: string) => {
  const dir = join(process.env.XDG_CACHE_HOME || join(process.env.HOME || homedir(), ".cache"), "sbxctl", commit)
  if (existsSync(join(dir, ".ready"))) return dir
  process.stderr.write(`sbx: fetching sbxctl ${commit.slice(0, 12)} (pinned by this repo)\n`)
  rmSync(dir, { recursive: true, force: true })
  mkdirSync(dirname(dir), { recursive: true })
  const git = (...args: string[]) => spawnSync("git", args, { stdio: ["ignore", "ignore", "inherit"] }).status === 0
  if (!git("clone", "--quiet", process.env.SBXCTL_GIT || SBXCTL_GIT, dir) || !git("-C", dir, "checkout", "--quiet", "--detach", commit)) {
    throw new Error(`could not fetch sbxctl ${commit}`)
  }
  if (spawnSync(Bun.which("bun") ?? "bun", ["install", "--frozen-lockfile", "--silent"], { cwd: dir, stdio: ["ignore", "ignore", "inherit"] }).status !== 0) {
    throw new Error(`could not install the dependencies of sbxctl ${commit}`)
  }
  writeFileSync(join(dir, ".ready"), "")
  return dir
}

/**
 * When this repo pins another sbxctl: run that one with the same arguments and return its exit
 * code. Undefined when this one is the one to run.
 */
export const runPinned = (argv: ReadonlyArray<string>): number | undefined => {
  if (envOf("SBX_NO_PIN") === "1" || envOf("SBXCTL_DIR") || envOf("SBXCTL_PINNED")) return undefined
  const repo = findRepo()
  if (!repo || repo.kind !== "toml") return undefined
  const pin = pinOf(readFileSync(repo.file, "utf8"))
  if (!pin) return undefined
  const own = ownCommit(resolve(import.meta.dir, "..", ".."))
  if (own?.startsWith(pin)) return undefined
  const bun = bunToRun(pin)
  const dir = fetched(pin)
  const r = spawnSync(bun, [join(dir, "src", "cli.ts"), ...argv], { stdio: "inherit", env: { ...process.env, SBXCTL_PINNED: pin } })
  return r.status ?? 1
}
