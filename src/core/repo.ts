/**
 * A repo's own sandbox config: `.sbxctl/config.toml` or `.sbxctl/config.ts` at its root, shared by
 * everyone who clones it. It defines profiles like `~/.config/sbx` does, usually one that
 * `extends` a profile of your own, which keeps the accounts and credentials on your machine.
 *
 * Such a config decides what runs in your sandboxes, with your profile's credentials, and a
 * `config.ts` is code that runs on this machine. So it is only read from repos you have told sbx
 * to trust (`sbx trust`). How long that lasts depends on what the config can do:
 *
 * - a `config.toml` whose profiles all extend one of yours and set only what stays inside the
 *   sandbox (repos, setup, panes, ports, sizing, the sleep rule) is trusted once, for the clone
 *   and its worktrees. Whatever it changes to within those bounds, it can't reach your accounts.
 *   Which of your profiles each of its profiles builds on is part of what was agreed to: a
 *   config that later names another, or brings a new profile, asks again.
 * - anything else (a `config.ts`, a profile with a provider or credentials of its own) is trusted
 *   as it is: when a file under `.sbxctl/` changes, sbx asks again.
 *
 * Trusted repos are remembered, which is also how their profiles are found when a command runs
 * somewhere else (`sbx ls`, `sbx up NAME` from another directory).
 */
import { spawnSync } from "node:child_process"
import { createHash } from "node:crypto"
import { existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs"
import { homedir } from "node:os"
import { dirname, join } from "node:path"
import { parse } from "smol-toml"
import { STATE_DIR } from "./host.ts"

// Loaded when a repo's config is read, not before: every command looks for one (pin.ts), and this
// brings effect with it, which would be most of what `sbx help` or a Tab loads (test/light-start.test.ts).
const localPlugins = () => require("./external-plugins.ts") as typeof import("./external-plugins.ts")

export const REPO_DIR = ".sbxctl"

export interface RepoSource {
  /** The repo's root: the directory that holds `.sbxctl/`. */
  readonly root: string
  /** The config file. */
  readonly file: string
  readonly kind: "toml" | "ts"
}

const sourceAt = (root: string): RepoSource | null => {
  // As for ~/.config/sbx: config as code wins when both exist.
  for (const kind of ["ts", "toml"] as const) {
    const file = join(root, REPO_DIR, `config.${kind}`)
    if (existsSync(file)) return { root, file, kind }
  }
  return null
}

const realpathOr = (path: string) => {
  try {
    return realpathSync(path)
  } catch {
    return path
  }
}

/** A git URL (`https://…`, `git@host:owner/repo`), not a path. Inside a sandbox `SBX_REPO` is the
 * repo's URL (the guest's environment, see docs/plugins.md), which names no repo config here. */
const isGitUrl = (value: string) => /^[a-z][a-z0-9+.-]*:\/\//i.test(value) || /^[\w.-]+@[\w.-]+:/.test(value)

/** The nearest repo config at or above `from`. `SBX_REPO=off` turns the lookup off; a path names the
 * repo. A URL there is a sandbox's own and is passed over. */
export const findRepo = (from: string = process.cwd()): RepoSource | null => {
  // Inside a sandbox SBX_REPO is something else, the address of its main repo: no path to look at.
  const given = /^[a-z+]+:\/\/|^[\w.-]+@[\w.-]+:/.test(process.env.SBX_REPO ?? "") ? undefined : process.env.SBX_REPO
  if (given === "off") return null
  if (given && !isGitUrl(given)) return sourceAt(realpathSync(given))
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

const git = (root: string, ...args: string[]) => {
  const r = spawnSync("git", ["-C", root, ...args], { encoding: "utf8" })
  return r.status === 0 ? r.stdout.trim() : ""
}

/** "owner/name" of the repo's origin, for the profile's default repo. */
export const originOf = (root: string): string | undefined => {
  const url = git(root, "remote", "get-url", "origin")
  const slug = /github\.com[:/]([^/]+\/[^/]+?)(?:\.git)?$/.exec(url)?.[1]
  return slug ?? (url || undefined)
}

/** Worktrees of one clone share this directory, and with it the trust given to any of them. */
const commonDir = (root: string): string => {
  const dir = git(root, "rev-parse", "--path-format=absolute", "--git-common-dir")
  try {
    return dir ? realpathSync(dir) : ""
  } catch {
    return ""
  }
}

/** What a repo's `config.toml` may set and still be trusted once: nothing outside the sandbox. */
export const SANDBOX_ONLY = ["extends", "shared", "sandbox", "repo", "preview", "sleep", "welcome", "agents", "antigravity", "coauthors", "sessions"]
/** Sections of which only these keys stay inside the sandbox: [codex] and [claude] auth and secret
 * say which of your provider's secrets is added to requests to OpenAI or Anthropic, [opencode]
 * providers which keys go to which hosts. */
export const SANDBOX_ONLY_KEYS: Readonly<Record<string, ReadonlyArray<string>>> = { codex: ["enabled", "model"], claude: ["enabled", "model"], opencode: ["enabled", "version"], git: ["clone"] }
const lockedBeyondSandbox = (value: unknown): boolean => {
  if (!Array.isArray(value)) return true
  return value.some((one) => {
    if (typeof one !== "string") return true
    const rule = one.trim()
    const dot = rule.indexOf(".")
    if (dot <= 0) return true
    const section = rule.slice(0, dot)
    const key = rule.slice(dot + 1)
    if (!key) return true
    if (SANDBOX_ONLY.includes(section) && section !== "extends" && section !== "shared") return false
    return !(key !== "*" && Boolean(SANDBOX_ONLY_KEYS[section]?.includes(key)))
  })
}
const beyondSandbox = (section: string, value: unknown): boolean => {
  if (section === "locked") return lockedBeyondSandbox(value)
  if (SANDBOX_ONLY.includes(section)) return false
  const keys = SANDBOX_ONLY_KEYS[section]
  return !(keys && typeof value === "object" && value !== null && !Array.isArray(value) && Object.keys(value).every((key) => keys.includes(key)))
}

/**
 * Why a config is trusted only as it is, or null when trusting it once is enough (see above).
 */
export const pinnedBecause = (source: RepoSource): string | null => {
  if (source.kind === "ts") return "it is code that runs on this machine"
  let file: Record<string, any>
  try {
    file = parse(readFileSync(source.file, "utf8")) as Record<string, any>
  } catch {
    return "it can't be read"
  }
  const label = (key: string) => (key === "locked" ? "locked" : `[${key}]`)
  for (const [name, profile] of Object.entries((file.profiles ?? {}) as Record<string, Record<string, unknown>>)) {
    if (typeof profile?.extends !== "string") return `its profile ${name} stands by itself, with accounts of its own, where others extend one of yours`
    const beyond = Object.keys(profile).filter((key) => beyondSandbox(key, profile[key]))
    if (beyond.length) return `its profile ${name} sets ${beyond.map(label).join(", ")}, which reaches beyond the sandbox`
  }
  const beyond = Object.keys(file.defaults ?? {}).filter((key) => key === "extends" || beyondSandbox(key, file.defaults[key]))
  if (beyond.length) return `its [defaults] set ${beyond.map(label).join(", ")}, which reaches beyond the sandbox`
  return null
}

/** The profile of yours that each profile of a `config.toml` says it builds on. */
const declaredBases = (source: RepoSource): Record<string, string> => {
  if (source.kind !== "toml") return {}
  try {
    const file = parse(readFileSync(source.file, "utf8")) as { profiles?: Record<string, { extends?: unknown }> }
    return Object.fromEntries(Object.entries(file.profiles ?? {}).flatMap(([name, profile]) => (typeof profile?.extends === "string" ? [[name, profile.extends]] : [])))
  } catch {
    return {}
  }
}

/**
 * A link under `.sbxctl/`, or `.sbxctl` being one: its target could change without the config
 * looking any different, so such a config is never trusted. Returns the first one found.
 */
export const linkIn = (source: RepoSource): string | null => {
  const dir = join(source.root, REPO_DIR)
  if (lstatSync(dir).isSymbolicLink()) return dir
  const walk = (at: string): string | null => {
    for (const name of readdirSync(at).sort()) {
      const path = join(at, name)
      const stat = lstatSync(path)
      if (stat.isSymbolicLink()) return path
      const inside = stat.isDirectory() ? walk(path) : null
      if (inside) return inside
    }
    return null
  }
  const found = walk(dir)
  if (found) return found
  if (source.kind === "toml") {
    let parsed: Record<string, any> | null = null
    try {
      parsed = parse(readFileSync(source.file, "utf8")) as Record<string, any>
    } catch {}
    if (parsed) return localPlugins().localPluginSymlinkInToml(parsed, dirname(source.file), source.root)
  }
  return null
}

const IMPORT_ENDINGS = ["", ".ts", ".tsx", ".mts", ".js", ".mjs", "/index.ts", "/index.js"]

/** The files a `config.ts` pulls in by relative path, wherever they are, followed all the way. */
const importedBy = (entry: string): string[] => {
  const seen = new Set<string>()
  const queue = [entry]
  const transpiler = new Bun.Transpiler({ loader: "ts" })
  while (queue.length) {
    const file = queue.pop()!
    if (seen.has(file)) continue
    seen.add(file)
    let imports: Array<{ path: string }>
    try {
      imports = transpiler.scanImports(readFileSync(file, "utf8"))
    } catch {
      continue // not something to scan (JSON, text): its content is hashed all the same
    }
    for (const { path } of imports) {
      if (!path.startsWith(".")) continue
      const base = join(dirname(file), path)
      const found = IMPORT_ENDINGS.map((ending) => base + ending).find((candidate) => existsSync(candidate) && lstatSync(candidate).isFile())
      // One that can't be found still counts, by name: it may appear later.
      queue.push(found ?? `${base}?`)
    }
  }
  seen.delete(entry)
  return [...seen].sort()
}

/**
 * What a config is trusted as: everything under `.sbxctl/`, and for a `config.ts` every file it
 * imports by relative path from anywhere else, as one hash. (Packages it imports by name are
 * not covered.)
 */
export const contentHash = (source: RepoSource): string => {
  const hash = createHash("sha256")
  const add = (label: string, path: string) => hash.update(`${label}\0`).update(existsSync(path) ? readFileSync(path) : "(missing)").update("\0")
  const dir = join(source.root, REPO_DIR)
  const inside: string[] = []
  const walk = (at: string) => {
    for (const name of readdirSync(at).sort()) {
      const path = join(at, name)
      const stat = lstatSync(path)
      if (stat.isDirectory()) walk(path)
      else if (stat.isFile()) inside.push(path)
    }
  }
  walk(dir)
  for (const path of inside) add(path.slice(dir.length + 1), path)
  if (source.kind === "ts") {
    for (const path of inside.filter((p) => /\.(ts|tsx|mts|js|mjs)$/.test(p)).flatMap(importedBy)) {
      if (!path.startsWith(`${dir}/`)) add(`import:${path.slice(source.root.length + 1)}`, path.replace(/\?$/, ""))
    }
  } else {
    let parsed: Record<string, any> | null = null
    try {
      parsed = parse(readFileSync(source.file, "utf8")) as Record<string, any>
    } catch {}
    if (parsed) {
      const localFiles = localPlugins().localPluginPathsInToml(parsed, dirname(source.file), source.root)
      const allPluginFiles = new Set<string>(localFiles)
      for (const path of localFiles.filter((p) => /\.(ts|tsx|mts|js|mjs)$/.test(p) && existsSync(p)).flatMap(importedBy)) {
        const clean = path.replace(/\?$/, "")
        if (clean.startsWith(`${source.root}/`)) allPluginFiles.add(clean)
      }
      for (const path of [...allPluginFiles].sort()) {
        if (path.startsWith(`${dir}/`)) continue
        if (existsSync(path) && !lstatSync(path).isFile()) continue
        add(`plugin:${path.slice(source.root.length + 1)}`, path)
      }
    }
  }
  return hash.digest("hex")
}

export interface KnownRepo {
  readonly root: string
  readonly commonDir: string
  /** The profiles its config defined when it was last read. */
  readonly profiles: ReadonlyArray<string>
  readonly trustedAt: number
  readonly usedAt: number
  /** For a config trusted only as it is: the hash it had then. */
  readonly hash?: string
  /** Your own choice of the profile each of its profiles builds on (`sbx trust --base`). */
  readonly bases?: Readonly<Record<string, string>>
  /** For a config.toml trusted once: the profile of yours each of its profiles was built on
   * when you agreed. That is whose credentials its sandboxes act with. */
  readonly approved?: Readonly<Record<string, string>>
}

const knownFile = () => join(STATE_DIR, "repos.json")

export const knownRepos = (): KnownRepo[] => {
  try {
    const parsed = JSON.parse(readFileSync(knownFile(), "utf8")) as { repos?: KnownRepo[] }
    return (parsed.repos ?? []).filter((r) => typeof r.root === "string")
  } catch {
    return []
  }
}

const save = (repos: ReadonlyArray<KnownRepo>) => {
  mkdirSync(STATE_DIR, { recursive: true })
  writeFileSync(knownFile(), JSON.stringify({ repos }, null, 2) + "\n")
}

/** What this machine knows of a checkout: its own entry, or that of another worktree of the clone. */
export const knownAs = (root: string): KnownRepo | undefined => {
  const known = knownRepos()
  const own = known.find((r) => r.root === root)
  if (own) return own
  const common = commonDir(root)
  return common === "" ? undefined : known.find((r) => r.commonDir === common)
}

/** Whether a repo's config may be read: "new" was never trusted, "changed" was, as something else. */
export const trustOf = (source: RepoSource): "trusted" | "new" | "changed" => {
  if (process.env.SBX_TRUST === "1") return "trusted"
  // Run through the repo's own launcher (`./sbx`): running it already trusts the repo's code.
  if (process.env.SBX_TRUST_REPO && realpathOr(process.env.SBX_TRUST_REPO) === source.root) return "trusted"
  const known = knownAs(source.root)
  if (!known) return "new"
  if (linkIn(source)) return "changed"
  if (pinnedBecause(source) !== null) return known.hash === contentHash(source) ? "trusted" : "changed"
  // Trusted once, for what it does inside the sandbox. Whose accounts that sandbox uses was
  // part of the agreement.
  for (const [name, base] of Object.entries(declaredBases(source))) {
    if ((known.bases?.[name] ?? base) !== known.approved?.[name]) return "changed"
  }
  return "trusted"
}

/**
 * After profile `from` of yours is called `to`: each trusted repo whose profiles were built on it
 * builds on `to` on this machine, as `sbx trust --base` would say, and stays trusted (the profile
 * whose credentials it uses is the same one). The repo's file itself still names `from`. Returns
 * the checkouts it changed.
 */
export const rebaseRepos = (from: string, to: string): string[] => {
  const changed: string[] = []
  const swap = (map: Readonly<Record<string, string>> | undefined) => (map ? Object.fromEntries(Object.entries(map).map(([name, base]) => [name, base === from ? to : base])) : undefined)
  const repos = knownRepos().map((repo) => {
    const onIt = Object.entries({ ...repo.approved, ...repo.bases }).filter(([, base]) => base === from).map(([name]) => name)
    if (!onIt.length) return repo
    changed.push(repo.root)
    const bases = { ...swap(repo.bases), ...Object.fromEntries(onIt.map((name) => [name, to])) }
    const approved = swap(repo.approved)
    return { ...repo, bases, ...(approved ? { approved } : {}) }
  })
  if (changed.length) save(repos)
  return changed
}

/** Trust a repo's config as it is now. */
export const trust = (source: RepoSource, profiles: ReadonlyArray<string>, bases?: Readonly<Record<string, string>>) => {
  const link = linkIn(source)
  if (link) throw new Error(`${link} is a link. What it points at could change without the config looking any different, so a repo's config has to be files of its own`)
  const now = Date.now() / 1000
  const old = knownRepos().find((r) => r.root === source.root)
  const kept = bases ?? old?.bases ?? knownAs(source.root)?.bases
  const pinned = pinnedBecause(source) !== null
  const entry: KnownRepo = {
    root: source.root, commonDir: commonDir(source.root), profiles: [...profiles], trustedAt: now, usedAt: now,
    ...(pinned ? { hash: contentHash(source) } : { approved: { ...declaredBases(source), ...kept } }),
    ...(kept && Object.keys(kept).length ? { bases: kept } : {}),
  }
  save([entry, ...knownRepos().filter((r) => r.root !== source.root)])
}

/** Note that a trusted repo's config was just used: keeps its profile names current and says
 * which checkout was last worked in. */
export const touch = (source: RepoSource, profiles: ReadonlyArray<string>) => {
  if (process.env.SBX_TRUST === "1" && !knownAs(source.root)) return
  const known = knownRepos()
  const now = Date.now() / 1000
  const old = known.find((r) => r.root === source.root)
  if (old && now - old.usedAt < 3600 && old.profiles.join() === profiles.join()) return
  const like = old ?? knownAs(source.root)
  if (!like) return
  save([{ ...like, root: source.root, commonDir: commonDir(source.root), profiles: [...profiles], usedAt: now }, ...known.filter((r) => r.root !== source.root)])
}

export const forget = (root: string): boolean => {
  const known = knownRepos()
  const common = commonDir(root)
  const kept = known.filter((r) => r.root !== root && (common === "" || r.commonDir !== common))
  if (kept.length === known.length) return false
  save(kept)
  return true
}

/** The repos this machine was told to trust that still exist and define `profile`, most
 * recently used first. Their config may have changed since: see `trustOf`. */
export const reposDefining = (profile: string): RepoSource[] =>
  knownRepos()
    .filter((r) => r.profiles.includes(profile))
    .sort((a, b) => b.usedAt - a.usedAt)
    .flatMap((r) => {
      const source = existsSync(r.root) ? sourceAt(r.root) : null
      return source ? [source] : []
    })
