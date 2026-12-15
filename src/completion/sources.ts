/**
 * Fast, read-only local data loaders for shell tab completion.
 *
 * Every function here reads local files/SQLite only and never blocks on the network, so Tab
 * stays responsive (~10-30ms). Control-plane profiles come from the `.config.json` files already
 * cached on disk by `control/client.ts` (and `.about.json` for code-configured control planes);
 * when a signed-in control plane's cache is missing or stale, a detached background refresh is
 * kicked off so the next Tab press sees fresh profiles without delaying this one.
 */
import { Database } from "bun:sqlite"
import { spawn } from "node:child_process"
import { existsSync, mkdirSync, readdirSync, readFileSync, realpathSync, statSync, writeFileSync } from "node:fs"
import { homedir } from "node:os"
import { dirname, join, resolve } from "node:path"
import { parse } from "smol-toml"
import { COMPILED } from "../core/build.ts"
import { expandHome } from "../core/host.ts"
import { awsProfiles, modalProfiles, sshKeys } from "../core/new-profile.ts"

const HANDED_SECONDS = 600
const REFRESH_COOLDOWN_SECONDS = 60
const HASH_RE = /^[0-9a-f]{16}\.json$/

export interface CompletionPaths {
  readonly configDir?: string
  readonly stateDir?: string
  readonly home?: string
  readonly cwd?: string
  readonly env?: Readonly<Record<string, string | undefined>>
}

export interface ProfileCandidate {
  readonly name: string
  readonly source: "repo" | "control" | "local" | "trusted-repo"
  readonly default: boolean
  readonly url?: string
  readonly description: string
  readonly providers: ReadonlyArray<string>
  readonly plugins: ReadonlySet<string>
  readonly opencodeProviders: ReadonlyArray<string>
  readonly repoTables: ReadonlyArray<string>
  readonly externalPlugins: ReadonlyArray<string>
  readonly ownExternalPlugins: ReadonlyArray<string>
  readonly setKeys: ReadonlyMap<string, unknown>
  readonly locked: ReadonlyArray<string>
}

export interface ProfileCatalog {
  readonly profiles: ReadonlyArray<ProfileCandidate>
  readonly defaultProfile: string
  readonly defaultExternalPlugins: ReadonlyArray<string>
  readonly needsRefresh: boolean
}

export interface SandboxCandidate {
  readonly name: string
  readonly profile: string
  readonly status: string
  readonly kind: string
  readonly owner: string
  readonly provider: string | null
  readonly snapshots: ReadonlyArray<string>
  readonly tags: Readonly<Record<string, string>>
  readonly repos: ReadonlyArray<string>
}

interface RawHandedConfig {
  readonly url?: unknown
  readonly at?: unknown
  readonly defaultProfile?: unknown
  readonly profiles?: unknown
  readonly providerFacts?: unknown
}

interface RawAboutCache {
  readonly url?: unknown
  readonly at?: unknown
  readonly defaultProfile?: unknown
  readonly profiles?: unknown
}

interface RawKnownRepo {
  readonly root?: unknown
  readonly commonDir?: unknown
  readonly profiles?: unknown
  readonly bases?: unknown
}

const isTable = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value)

const resolveEnv = (paths?: CompletionPaths) => paths?.env ?? process.env

const resolveHome = (paths?: CompletionPaths) => paths?.home ?? resolveEnv(paths).HOME ?? homedir()

const expandWithHome = (raw: string, home: string) => (raw === "~" ? home : raw.startsWith("~/") ? join(home, raw.slice(2)) : expandHome(raw))

export const completionConfigDir = (paths?: CompletionPaths): string =>
  paths?.configDir ?? expandWithHome(resolveEnv(paths).SBX_CONFIG_DIR ?? "~/.config/sbx", resolveHome(paths))

export const completionStateDir = (paths?: CompletionPaths): string =>
  paths?.stateDir ?? expandWithHome(resolveEnv(paths).SBX_STATE_DIR ?? "~/.local/state/sbx", resolveHome(paths))

const hostLabel = (url: string): string => {
  try {
    return new URL(url).host
  } catch {
    return url
  }
}

const mergeSections = (base: Record<string, unknown>, over: Record<string, unknown>): Record<string, unknown> => {
  const out: Record<string, unknown> = { ...base }
  for (const [k, v] of Object.entries(over)) {
    out[k] = isTable(v) && isTable(out[k]) ? mergeSections(out[k] as Record<string, unknown>, v) : v
  }
  return out
}

const flattenKeys = (sections: Record<string, unknown>): Map<string, unknown> => {
  const keys = new Map<string, unknown>()
  for (const [section, value] of Object.entries(sections)) {
    if (section === "repo" && isTable(value)) {
      for (const repo of Object.keys(value)) keys.set(`repo.${repo}`, value[repo])
      continue
    }
    if (section === "plugins" && isTable(value)) {
      for (const name of Object.keys(value)) keys.set(`plugins.${name}`, value[name])
      continue
    }
    if (isTable(value)) {
      for (const [k, v] of Object.entries(value)) keys.set(`${section}.${k}`, v)
    } else {
      keys.set(section, value)
    }
  }
  return keys
}

const listStrings = (value: unknown): string[] => (Array.isArray(value) ? value.filter((x): x is string => typeof x === "string") : [])

const inferProviders = (sections: Record<string, unknown>, factProviders?: ReadonlyArray<string>): string[] => {
  const found: string[] = []
  const add = (name: string) => {
    if (name && !found.includes(name)) found.push(name)
  }
  if (typeof sections.provider === "string") add(sections.provider)
  for (const p of factProviders ?? []) add(p)
  const modal = isTable(sections.modal) ? sections.modal : undefined
  if (modal && (modal.profile || modal.secret)) add("modal")
  const exe = isTable(sections.exe) ? sections.exe : undefined
  if (exe && (exe.ssh_key || exe.secret)) add("exe")
  const nitro = isTable(sections.nitro) ? sections.nitro : undefined
  if (nitro && (nitro.region || nitro.aws_profile || nitro.cluster)) add("nitro")
  return found
}

const inferPlugins = (sections: Record<string, unknown>): Set<string> => {
  const on = new Set<string>()
  const bool = (section: string, key: string, fallback = false): boolean => {
    const table = sections[section]
    if (!isTable(table) || table[key] === undefined) return fallback
    return table[key] === true
  }
  const str = (section: string, key: string): string => {
    const table = sections[section]
    return isTable(table) && typeof table[key] === "string" ? table[key] : ""
  }
  if (bool("ssh", "enabled")) on.add("ssh")
  if (bool("tailscale", "enabled")) on.add("tailscale")
  if (bool("github", "enabled")) on.add("github")
  if (bool("aws", "enabled")) on.add("aws")
  if (bool("codex", "enabled", true) && str("codex", "auth") === "api-key") on.add("codex-secret")
  if (bool("claude", "enabled", true) && str("claude", "auth") === "api-key") on.add("claude-secret")
  if (str("models", "key_secret")) on.add("models-secret")
  if (bool("opencode", "enabled")) on.add("opencode")
  if (bool("browse", "enabled")) on.add("browse")
  if (bool("sessions", "enabled")) on.add("sessions")
  if (bool("board", "enabled")) on.add("board")
  if (bool("image", "enabled")) on.add("image")
  if (bool("t3_link", "enabled") || bool("t3_link", "sandboxes")) on.add("t3-link")
  if (bool("telemetry", "enabled")) on.add("telemetry")
  if (str("start", "command")) on.add("start")
  const nitro = isTable(sections.nitro) ? sections.nitro : undefined
  if (nitro && typeof nitro.reserve === "number" && nitro.reserve > 0) on.add("reserve")
  return on
}

const readJsonSafe = <A>(path: string): A | null => {
  try {
    return JSON.parse(readFileSync(path, "utf8")) as A
  } catch {
    return null
  }
}

const readTomlSafe = (path: string): Record<string, unknown> | null => {
  try {
    const parsed = parse(readFileSync(path, "utf8"))
    return isTable(parsed) ? parsed : null
  } catch {
    return null
  }
}

const safeReal = (path: string): string => {
  try {
    return realpathSync(path)
  } catch {
    return path
  }
}

/** Find `.sbxctl/config.{ts,toml}` at or above `cwd` without spawning git. */
const findRepoFast = (cwd: string, home: string, env: Readonly<Record<string, string | undefined>>): { readonly root: string; readonly file: string; readonly kind: "ts" | "toml" } | null => {
  if (env.SBX_REPO === "off") return null
  const at = (root: string) => {
    for (const kind of ["ts", "toml"] as const) {
      const file = join(root, ".sbxctl", `config.${kind}`)
      if (existsSync(file)) return { root, file, kind }
    }
    return null
  }
  if (env.SBX_REPO) return at(safeReal(env.SBX_REPO))
  let dir = safeReal(cwd)
  const realHome = safeReal(home)
  while (true) {
    if (dir !== realHome) {
      const found = at(dir)
      if (found) return found
    }
    const parent = dirname(dir)
    if (parent === dir) return null
    dir = parent
  }
}

/** Resolve git common dir from `.git` without spawning `git`. */
const gitCommonDirFast = (root: string): string | null => {
  try {
    const dotGit = join(root, ".git")
    if (!existsSync(dotGit)) return null
    let gitDir = dotGit
    if (statSync(dotGit).isFile()) {
      const m = /^gitdir:\s*(.+)$/m.exec(readFileSync(dotGit, "utf8"))
      if (!m) return null
      gitDir = resolve(root, m[1]!.trim())
    }
    const commonPath = join(gitDir, "commondir")
    if (existsSync(commonPath)) {
      const rel = readFileSync(commonPath, "utf8").trim()
      if (rel) return safeReal(resolve(gitDir, rel))
    }
    return safeReal(gitDir)
  } catch {
    return null
  }
}

/** Read profiles from all local + cached control-plane sources without touching the network. */
export const readProfiles = (paths?: CompletionPaths): ProfileCatalog => {
  const env = resolveEnv(paths)
  const home = resolveHome(paths)
  const configDir = completionConfigDir(paths)
  const stateDir = completionStateDir(paths)
  const cwd = paths?.cwd ?? process.cwd()

  const userToml = readTomlSafe(join(configDir, "config.toml"))
  const userDefaults = userToml && isTable(userToml.defaults) ? userToml.defaults : {}
  const userProfiles = userToml && isTable(userToml.profiles) ? userToml.profiles : {}
  const userDefault = typeof userToml?.default_profile === "string" ? userToml.default_profile : ""
  const defaultExternalPlugins = isTable(userDefaults.plugins) ? Object.keys(userDefaults.plugins).sort() : []
  const defaultsLocked = listStrings(userDefaults.locked)

  // Known trusted repos from state/repos.json.
  const knownFile = readJsonSafe<{ repos?: RawKnownRepo[] }>(join(stateDir, "repos.json"))
  const knownRepos = (knownFile?.repos ?? []).filter(
    (r): r is { root: string; commonDir?: string; profiles?: string[]; bases?: Record<string, unknown> } => typeof r?.root === "string",
  )
  const basesOf = (raw: unknown): Record<string, string> => {
    if (!isTable(raw)) return {}
    const out: Record<string, string> = {}
    for (const [k, v] of Object.entries(raw)) if (typeof v === "string" && v) out[k] = v
    return out
  }

  // 1. Cached control-plane profiles (`<state>/control/*.config.json` and `*.about`).
  // Loaded before repo profiles so a repo profile extending a control-plane profile inherits its base.
  const handedProfiles = new Map<string, { url: string; sections: Record<string, unknown>; factProviders: string[] }>()
  let handedDefault = ""
  let needsRefresh = false
  if (env.SBX_CONTROL !== "off" && env.SBX_SERVED !== "1") {
    const controlDir = join(stateDir, "control")
    const now = Date.now() / 1000
    let entries: string[] = []
    try {
      entries = readdirSync(controlDir).sort()
    } catch {
      entries = []
    }
    // Check signed-in control planes (`<16hex>.json`) to know if any cache is missing or stale.
    const signedHashes = new Set(entries.filter((f) => HASH_RE.test(f)).map((f) => f.slice(0, 16)))
    for (const hash of signedHashes) {
      const cfg = readJsonSafe<RawHandedConfig>(join(controlDir, `${hash}.config.json`))
      if (cfg && typeof cfg.url === "string" && isTable(cfg.profiles)) {
        if (typeof cfg.at !== "number" || now - cfg.at >= HANDED_SECONDS) needsRefresh = true
        if (!handedDefault && typeof cfg.defaultProfile === "string") handedDefault = cfg.defaultProfile
        const facts = isTable(cfg.providerFacts) ? cfg.providerFacts : undefined
        for (const [name, raw] of Object.entries(cfg.profiles)) {
          if (handedProfiles.has(name)) continue
          const sections = isTable(raw) ? raw : {}
          const pFacts = facts && isTable(facts[name]) ? Object.keys(facts[name] as Record<string, unknown>) : []
          handedProfiles.set(name, { url: cfg.url, sections, factProviders: pFacts })
        }
        continue
      }
      // Fallback for code-configured control planes that don't serve `/v1/config`.
      needsRefresh = true
      const aboutCache = readJsonSafe<RawAboutCache>(join(controlDir, `${hash}.about`))
      if (aboutCache && typeof aboutCache.url === "string" && Array.isArray(aboutCache.profiles)) {
        if (!handedDefault && typeof aboutCache.defaultProfile === "string") handedDefault = aboutCache.defaultProfile
        for (const name of listStrings(aboutCache.profiles)) {
          if (!handedProfiles.has(name)) handedProfiles.set(name, { url: aboutCache.url, sections: {}, factProviders: [] })
        }
      }
    }
    // Also pick up any `.config.json` files present even without a token file (e.g. local serve / SBX_TOKEN).
    for (const file of entries.filter((f) => f.endsWith(".config.json"))) {
      const hash = file.slice(0, -".config.json".length)
      if (signedHashes.has(hash)) continue
      const cfg = readJsonSafe<RawHandedConfig>(join(controlDir, file))
      if (!cfg || typeof cfg.url !== "string" || !isTable(cfg.profiles)) continue
      if (!handedDefault && typeof cfg.defaultProfile === "string") handedDefault = cfg.defaultProfile
      const facts = isTable(cfg.providerFacts) ? cfg.providerFacts : undefined
      for (const [name, raw] of Object.entries(cfg.profiles)) {
        if (handedProfiles.has(name)) continue
        const sections = isTable(raw) ? raw : {}
        const pFacts = facts && isTable(facts[name]) ? Object.keys(facts[name] as Record<string, unknown>) : []
        handedProfiles.set(name, { url: cfg.url, sections, factProviders: pFacts })
      }
    }
  }

  // Resolve a repo profile's merged sections including its base (`sbx trust --base` override,
  // `extends`, or repo `[defaults].extends`), matching `repoTomlRoot` in `src/core/toml.ts`:
  //   user [defaults] <- base profile <- repo [defaults] <- repo [profiles.<name>]
  const resolveRepoSections = (
    name: string,
    rProfiles: Record<string, unknown>,
    rDefaults: Record<string, unknown>,
    bases: Readonly<Record<string, string>>,
    seen: ReadonlyArray<string> = [],
  ): { sections: Record<string, unknown>; own: Record<string, unknown>; factProviders: string[] } => {
    const own = isTable(rProfiles[name]) ? (rProfiles[name] as Record<string, unknown>) : {}
    const baseName =
      bases[name] ??
      (typeof own.extends === "string" && own.extends ? own.extends : undefined) ??
      (typeof rDefaults.extends === "string" && rDefaults.extends ? rDefaults.extends : undefined)

    let inherited: Record<string, unknown> = userDefaults
    let factProviders: string[] = []
    if (baseName && !seen.includes(baseName)) {
      if (baseName in rProfiles) {
        const resolved = resolveRepoSections(baseName, rProfiles, rDefaults, bases, [...seen, name])
        inherited = resolved.sections
        factProviders = resolved.factProviders
      } else if (isTable(userProfiles[baseName])) {
        inherited = mergeSections(userDefaults, userProfiles[baseName] as Record<string, unknown>)
      } else if (handedProfiles.has(baseName)) {
        const handedBase = handedProfiles.get(baseName)!
        inherited = mergeSections(userDefaults, handedBase.sections)
        factProviders = handedBase.factProviders
      }
    }
    const merged = mergeSections(mergeSections(inherited, rDefaults), own)
    return { sections: merged, own, factProviders }
  }

  // 2. Current repo config (only when trusted in repos.json or SBX_TRUST=1).
  const repoProfiles = new Map<string, { sections: Record<string, unknown>; own: Record<string, unknown>; factProviders: string[] }>()
  let repoDefault = ""
  const foundRepo = findRepoFast(cwd, home, env)
  if (foundRepo) {
    const common = gitCommonDirFast(foundRepo.root)
    const knownHere = knownRepos.find((r) => safeReal(r.root) === foundRepo.root || (common !== null && r.commonDir === common))
    const trusted =
      env.SBX_TRUST === "1" ||
      (env.SBX_TRUST_REPO ? safeReal(env.SBX_TRUST_REPO) === foundRepo.root : false) ||
      Boolean(knownHere)
    if (trusted) {
      const bases = basesOf(knownHere?.bases)
      if (foundRepo.kind === "toml") {
        const parsed = readTomlSafe(foundRepo.file)
        const rDefaults = parsed && isTable(parsed.defaults) ? parsed.defaults : {}
        const rProfiles = parsed && isTable(parsed.profiles) ? parsed.profiles : {}
        if (typeof parsed?.default_profile === "string") repoDefault = parsed.default_profile
        for (const name of Object.keys(rProfiles)) {
          repoProfiles.set(name, resolveRepoSections(name, rProfiles, rDefaults, bases))
        }
      } else {
        for (const name of listStrings(knownHere?.profiles)) {
          repoProfiles.set(name, resolveRepoSections(name, {}, {}, bases))
        }
      }
      if (!repoDefault && repoProfiles.size) repoDefault = [...repoProfiles.keys()][0]!
    }
  }

  // 3. Other trusted repos in state/repos.json.
  const otherRepoProfiles = new Map<string, { sections: Record<string, unknown>; own: Record<string, unknown>; factProviders: string[] }>()
  if (env.SBX_REPO !== "off") {
    for (const repo of knownRepos) {
      if (!existsSync(repo.root)) continue
      const toml = readTomlSafe(join(repo.root, ".sbxctl", "config.toml"))
      const rDefaults = toml && isTable(toml.defaults) ? toml.defaults : {}
      const rProfiles = toml && isTable(toml.profiles) ? toml.profiles : {}
      const bases = basesOf(repo.bases)
      for (const name of listStrings(repo.profiles)) {
        if (repoProfiles.has(name) || handedProfiles.has(name) || otherRepoProfiles.has(name)) continue
        otherRepoProfiles.set(name, resolveRepoSections(name, rProfiles, rDefaults, bases))
      }
    }
  }

  // 4. Fallback profile names from state.db when user uses config-as-code (`sbxctl.config.ts`).
  const codeProfiles: string[] = []
  if (!userToml && existsSync(join(configDir, "sbxctl.config.ts"))) {
    for (const sb of readSandboxes(paths)) {
      if (!codeProfiles.includes(sb.profile)) codeProfiles.push(sb.profile)
    }
  }

  // Combine in `loadRoot` precedence order: current repo -> control plane -> user -> other trusted repos.
  const orderedNames = [
    ...new Set([
      ...repoProfiles.keys(),
      ...handedProfiles.keys(),
      ...Object.keys(userProfiles),
      ...codeProfiles,
      ...otherRepoProfiles.keys(),
    ]),
  ]
  const defaultProfile = repoDefault || userDefault || handedDefault || orderedNames[0] || ""

  const profiles: ProfileCandidate[] = orderedNames.map((name) => {
    const isDefault = name === defaultProfile
    const inRepo = repoProfiles.get(name)
    const handed = !inRepo ? handedProfiles.get(name) : undefined
    const userOwn = isTable(userProfiles[name]) ? (userProfiles[name] as Record<string, unknown>) : undefined
    const other = !inRepo && !handed ? otherRepoProfiles.get(name) : undefined

    let source: ProfileCandidate["source"] = "local"
    let sections: Record<string, unknown> = {}
    let ownForUnset: Record<string, unknown> = {}
    let url: string | undefined
    let factProviders: string[] = []

    if (inRepo) {
      source = "repo"
      sections = userOwn ? mergeSections(inRepo.sections, userOwn) : inRepo.sections
      ownForUnset = userOwn ?? inRepo.own
      factProviders = inRepo.factProviders
    } else if (handed) {
      source = "control"
      sections = userOwn ? mergeSections(handed.sections, userOwn) : handed.sections
      ownForUnset = handed.sections
      url = handed.url
      factProviders = handed.factProviders
    } else if (other) {
      source = "trusted-repo"
      sections = userOwn ? mergeSections(other.sections, userOwn) : other.sections
      ownForUnset = userOwn ?? other.own
      factProviders = other.factProviders
    } else {
      source = "local"
      sections = mergeSections(userDefaults, userOwn ?? {})
      ownForUnset = userOwn ?? {}
      const ctrl = isTable(sections.control) ? sections.control : undefined
      if (ctrl && typeof ctrl.url === "string" && ctrl.url) url = ctrl.url
    }

    const locked = [...new Set([...defaultsLocked, ...listStrings(sections.locked)])]
    const opencode = isTable(sections.opencode) && isTable(sections.opencode.providers) ? Object.keys(sections.opencode.providers).sort() : []
    const repoTables = isTable(sections.repo) ? Object.keys(sections.repo).sort() : []
    const externalPlugins = isTable(sections.plugins) ? Object.keys(sections.plugins).sort() : []
    const ownExternalPlugins = isTable(ownForUnset.plugins) ? Object.keys(ownForUnset.plugins).sort() : []

    const parts: string[] = []
    if (isDefault) parts.push("default")
    if (source === "control" && url) parts.push(`control plane (${hostLabel(url)})`)
    else if (source === "repo") parts.push("repo profile")
    else if (source === "trusted-repo") parts.push("trusted repo")
    else if (url) parts.push(`control plane (${hostLabel(url)})`)
    else parts.push("local profile")

    return {
      name,
      source,
      default: isDefault,
      ...(url ? { url } : {}),
      description: parts.join(", "),
      providers: inferProviders(sections, factProviders),
      plugins: inferPlugins(sections),
      opencodeProviders: opencode,
      repoTables,
      externalPlugins,
      ownExternalPlugins,
      setKeys: flattenKeys(ownForUnset),
      locked,
    }
  })

  return { profiles, defaultProfile, defaultExternalPlugins, needsRefresh }
}

/** Kick off a non-blocking, detached background refresh of stale control-plane caches. */
export const triggerBackgroundRefresh = (paths?: CompletionPaths): boolean => {
  const env = resolveEnv(paths)
  if (env.SBX_COMPLETION_NO_REFRESH === "1" || env.SBX_CONTROL === "off" || env.SBX_SERVED === "1") return false
  const stateDir = completionStateDir(paths)
  const controlDir = join(stateDir, "control")
  const stamp = join(controlDir, ".refresh-stamp")
  try {
    if (existsSync(stamp) && (Date.now() - statSync(stamp).mtimeMs) / 1000 < REFRESH_COOLDOWN_SECONDS) return false
    mkdirSync(controlDir, { recursive: true, mode: 0o700 })
    writeFileSync(stamp, `${Math.floor(Date.now() / 1000)}\n`, { mode: 0o600 })
  } catch {
    return false
  }
  try {
    const cliEntry = process.argv[1]
    const args = COMPILED ? ["_refresh-config"] : cliEntry ? [cliEntry, "_refresh-config"] : null
    if (!args) return false
    const child = spawn(process.execPath, args, {
      detached: true,
      stdio: "ignore",
      env: { ...env, SBX_NO_PIN: "1" },
    })
    child.unref()
    return true
  } catch {
    return false
  }
}

/** Read sandboxes from the local SQLite mirror (`state.db`) in read-only mode. */
export const readSandboxes = (paths?: CompletionPaths): SandboxCandidate[] => {
  const dbPath = join(completionStateDir(paths), "state.db")
  if (!existsSync(dbPath)) return []
  let db: Database | undefined
  try {
    db = new Database(dbPath, { readonly: true })
    const rows = db
      .query(
        "select name, profile, status, kind, owner, snapshot_id, snapshot_history, plugin_state from sandboxes order by name",
      )
      .all() as Array<{
      name: string
      profile: string
      status: string
      kind: string
      owner: string
      snapshot_id: string | null
      snapshot_history: string | null
      plugin_state: string | null
    }>
    return rows.map((row) => {
      let history: string[] = []
      try {
        const parsed = JSON.parse(row.snapshot_history ?? "[]")
        if (Array.isArray(parsed)) history = parsed.filter((x): x is string => typeof x === "string")
      } catch {
        history = []
      }
      const snapshots = [...new Set([...(row.snapshot_id ? [row.snapshot_id] : []), ...history])]
      let pluginState: Record<string, unknown> = {}
      try {
        const parsed = JSON.parse(row.plugin_state ?? "{}")
        if (isTable(parsed)) pluginState = parsed
      } catch {
        pluginState = {}
      }
      const core = isTable(pluginState.core) ? pluginState.core : {}
      const rawTags = isTable(core.tags) ? core.tags : {}
      const tags: Record<string, string> = {}
      for (const [k, v] of Object.entries(rawTags)) if (typeof v === "string") tags[k] = v
      const repos = listStrings(core.repos)
      const provider = typeof core.provider === "string" ? core.provider : null
      return {
        name: row.name,
        profile: row.profile,
        status: row.status,
        kind: row.kind,
        owner: row.owner,
        provider,
        snapshots,
        tags,
        repos,
      }
    })
  } catch {
    return []
  } finally {
    try {
      db?.close()
    } catch {
      // Ignore close errors on read-only DB.
    }
  }
}

/** Read known control-plane URLs (signed-in + configured in local profiles). */
export const readControlUrls = (paths?: CompletionPaths): string[] => {
  const urls = new Set<string>()
  const controlDir = join(completionStateDir(paths), "control")
  try {
    for (const file of readdirSync(controlDir)) {
      if (!HASH_RE.test(file)) continue
      const kept = readJsonSafe<{ url?: unknown }>(join(controlDir, file))
      if (typeof kept?.url === "string" && kept.url) urls.add(kept.url)
    }
  } catch {
    // No signed-in control planes yet.
  }
  const userToml = readTomlSafe(join(completionConfigDir(paths), "config.toml"))
  if (userToml) {
    const defaultsControl = isTable(userToml.defaults) && isTable(userToml.defaults.control) ? userToml.defaults.control : undefined
    if (typeof defaultsControl?.url === "string" && defaultsControl.url) urls.add(defaultsControl.url)
    if (isTable(userToml.profiles)) {
      for (const prof of Object.values(userToml.profiles)) {
        if (isTable(prof) && isTable(prof.control) && typeof prof.control.url === "string" && prof.control.url) {
          urls.add(prof.control.url)
        }
      }
    }
  }
  return [...urls].sort()
}

/** Read local git branches directly from `.git/refs/heads` and `packed-refs` without spawning `git`. */
export const readGitBranches = (paths?: CompletionPaths): string[] => {
  const cwd = paths?.cwd ?? process.cwd()
  let dir = safeReal(cwd)
  let gitCommon: string | null = null
  let headBranch: string | undefined
  while (true) {
    const dotGit = join(dir, ".git")
    if (existsSync(dotGit)) {
      gitCommon = gitCommonDirFast(dir)
      try {
        let gitDir = dotGit
        if (statSync(dotGit).isFile()) {
          const m = /^gitdir:\s*(.+)$/m.exec(readFileSync(dotGit, "utf8"))
          if (m) gitDir = resolve(dir, m[1]!.trim())
        }
        const head = readFileSync(join(gitDir, "HEAD"), "utf8").trim()
        if (head.startsWith("ref: refs/heads/")) headBranch = head.slice("ref: refs/heads/".length)
      } catch {
        // Ignore unreadable HEAD.
      }
      break
    }
    const parent = dirname(dir)
    if (parent === dir) break
    dir = parent
  }
  if (!gitCommon) return []

  const branches = new Set<string>()
  const MAX = 200
  const walk = (base: string, prefix: string, depth: number) => {
    if (depth > 5 || branches.size >= MAX) return
    let entries: string[]
    try {
      entries = readdirSync(base).sort()
    } catch {
      return
    }
    for (const entry of entries) {
      if (branches.size >= MAX) break
      const full = join(base, entry)
      const rel = prefix ? `${prefix}/${entry}` : entry
      try {
        const st = statSync(full)
        if (st.isDirectory()) walk(full, rel, depth + 1)
        else if (st.isFile()) branches.add(rel)
      } catch {
        // Skip unreadable ref.
      }
    }
  }
  walk(join(gitCommon, "refs", "heads"), "", 0)

  const packed = join(gitCommon, "packed-refs")
  if (branches.size < MAX && existsSync(packed)) {
    try {
      for (const line of readFileSync(packed, "utf8").split("\n")) {
        if (branches.size >= MAX) break
        if (!line || line.startsWith("#") || line.startsWith("^")) continue
        const sp = line.indexOf(" ")
        if (sp <= 0) continue
        const ref = line.slice(sp + 1).trim()
        if (ref.startsWith("refs/heads/")) branches.add(ref.slice("refs/heads/".length))
      }
    } catch {
      // Ignore unreadable packed-refs.
    }
  }

  return [...branches].sort((a, b) => Number(b === headBranch) - Number(a === headBranch) || a.localeCompare(b))
}

/** Read local browse context names (`$SBX_STATE_DIR/browse/contexts.json`). */
export const readBrowseContexts = (paths?: CompletionPaths): string[] => {
  const data = readJsonSafe<Record<string, unknown>>(join(completionStateDir(paths), "browse", "contexts.json"))
  return data && isTable(data) ? Object.keys(data).sort() : []
}

export const readAwsProfiles = (): string[] => {
  try {
    return awsProfiles()
  } catch {
    return []
  }
}

export const readModalProfiles = (): string[] => {
  try {
    return modalProfiles()
  } catch {
    return []
  }
}

export const readSshKeys = (): string[] => {
  try {
    return sshKeys()
  } catch {
    return []
  }
}
