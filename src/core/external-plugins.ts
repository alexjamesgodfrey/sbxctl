/**
 * External plugins loaded from a source link — like Python packages (`pip` / `uv`) for sbxctl.
 *
 * A profile in `config.toml` declares external plugins under `[profiles.<name>.plugins.<plugin>]`
 * (or `[defaults.plugins.<plugin>]`), pointing at a package source link:
 *
 *   - git repository: `https://github.com/org/repo`, `https://github.com/org/repo#v1`,
 *     `git+https://github.com/org/repo.git@v1#subdirectory=plugins/foo`, `github:org/repo#ref`,
 *     `org/repo#ref`, `git@github.com:org/repo.git`, `https://github.com/org/repo/tree/main/sub`
 *   - npm package: `npm:sbxctl-plugin-foo@^1.0.0`, `@acme/sbx-plugin`, `sbxctl-plugin-foo`
 *   - tarball URL: `https://example.com/my-plugin.tar.gz`, `https://example.com/my-plugin.tgz`
 *   - local directory: `./plugins/dotfiles`, `../my-plugin`, `/abs/path`, `~/plugins/foo`, `file:///...`
 *
 * Every external plugin package MUST ship an `sbx-plugin.toml` manifest at its package root
 * declaring `id`, `version`, `description`, and `entry` (plus optional `export`, `sbxctl`,
 * `homepage`, `author`). The loaded `SandboxPlugin.id` must match `manifest.id`.
 *
 * Loading is governed by `[plugin_policy]` (lockable via `locked = ["plugin_policy.*"]`):
 *   - `enabled`: `false` disables all external plugins (default: `true`)
 *   - `allow_domains`: `["*"]` allows all sources (default); otherwise host patterns (`"github.com"`,
 *     `"*.acme.com"`), `"local"`, and `"npm"` (`[]` blocks all)
 *   - `allow_plugins`: when non-empty, restricts loading to exact `{ name, source, path? }` entries
 *
 * Remote sources are fetched once into `<stateDir>/plugins/<hash>` (or `SBX_PLUGINS_DIR`), with
 * their own `package.json` dependencies installed if any. Local directories are imported directly
 * from disk (editable). `import ... from "sbxctl"` inside any external plugin resolves to the
 * running sbxctl via `ensureSelfPlugin()`.
 */
import { createHash, randomBytes } from "node:crypto"
import { spawnSync } from "node:child_process"
import { existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, realpathSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs"
import { basename, dirname, extname, isAbsolute, join, relative, resolve } from "node:path"
import { fileURLToPath, pathToFileURL } from "node:url"
import { parse } from "smol-toml"
import pkg from "../../package.json" with { type: "json" }
import { COMPILED } from "./build.ts"
import { expandHome, say, STATE_DIR } from "./host.ts"
import { EXTERNAL, isExternalCommand, type PluginKind, type SandboxPlugin } from "./plugin.ts"
import { SbxError } from "./provider.ts"

export const SBXCTL_VERSION: string = pkg.version
export const PLUGIN_DECL_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
export const PLUGIN_DECL_KEYS = ["source", "enabled", "path", "export", "options"] as const
export const PLUGIN_MANIFEST_FILE = "sbx-plugin.toml"
export const PLUGIN_MANIFEST_KEYS = ["id", "version", "description", "entry", "export", "sbxctl", "homepage", "author"] as const
export const PLUGIN_POLICY_KEYS = ["enabled", "allow_domains", "allow_plugins"] as const
const ALLOW_PLUGIN_ENTRY_KEYS = ["name", "source", "path"] as const

const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/
const SEMVER_PARTIAL_RE = /^v?\d+(?:\.(?:\d+|x|X|\*)(?:\.(?:\d+|x|X|\*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)?)?$/
const SEMVER_COMPARATOR_RE = /^(?:>=|<=|>|<|=|\^|~)?(?:v?\d+(?:\.(?:\d+|x|X|\*)(?:\.(?:\d+|x|X|\*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)?)?|\*|x|X)$/
const HOST_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/

/** Validate a semver range string strictly (since `Bun.semver.satisfies` returns `true` for invalid ranges). */
export const isValidSemverRange = (range: string): boolean => {
  const trimmed = range.trim()
  if (!trimmed) return false
  for (const rawClause of trimmed.split("||")) {
    const clause = rawClause.trim()
    if (!clause) return false
    const hyphen = clause.split(/\s+-\s+/)
    if (hyphen.length === 2) {
      if (!SEMVER_PARTIAL_RE.test(hyphen[0]!.trim()) || !SEMVER_PARTIAL_RE.test(hyphen[1]!.trim())) return false
      continue
    }
    if (hyphen.length > 2) return false
    const tokens = clause.replace(/(>=|<=|>|<|=|\^|~)\s+/g, "$1").split(/\s+/)
    if (!tokens.length || tokens.some((tok) => !SEMVER_COMPARATOR_RE.test(tok))) return false
  }
  return true
}
const PLUGIN_KINDS: ReadonlySet<string> = new Set<PluginKind>(["network", "credential", "harness", "client", "tool", "core"])
const MODULE_EXTS = [".ts", ".tsx", ".mts", ".js", ".mjs", ".cjs"]
const GIT_HOSTS = new Set(["github.com", "gitlab.com", "bitbucket.org", "codeberg.org", "sr.ht"])

/** One `[plugins.<name>]` declaration as read from `config.toml` (after shorthand normalization). */
export interface ExternalPluginSpec {
  readonly source: string
  readonly enabled?: boolean
  readonly path?: string
  readonly export?: string
  readonly options?: Readonly<Record<string, unknown>>
}

/** Required `sbx-plugin.toml` manifest shipped at the root of every external plugin package. */
export interface PluginManifest {
  readonly id: string
  readonly version: string
  readonly description: string
  readonly entry: string
  readonly export?: string
  readonly sbxctl?: string
  readonly homepage?: string
  readonly author?: string
}

/** One entry in `[plugin_policy]` `allow_plugins`. */
export interface AllowPluginRule {
  readonly name: string
  readonly source: string
  readonly path?: string
}

/** Profile-level `[plugin_policy]` settings (lockable via `locked = ["plugin_policy.*"]`). */
export interface PluginPolicy {
  readonly enabled: boolean
  readonly allowDomains: ReadonlyArray<string>
  readonly allowPlugins: ReadonlyArray<AllowPluginRule>
}

export const DEFAULT_PLUGIN_POLICY: PluginPolicy = {
  enabled: true,
  allowDomains: ["*"],
  allowPlugins: [],
}

export type ParsedPluginSource =
  | { readonly kind: "local"; readonly raw: string; readonly path: string; readonly subpath?: string }
  | { readonly kind: "git"; readonly raw: string; readonly url: string; readonly ref?: string; readonly subpath?: string }
  | { readonly kind: "tarball"; readonly raw: string; readonly url: string; readonly subpath?: string }
  | { readonly kind: "npm"; readonly raw: string; readonly pkg: string; readonly version: string; readonly subpath?: string }

/** Metadata stored alongside a cached remote plugin (`.sbx-plugin.json`). */
export interface InstalledPluginMeta {
  readonly kind: ParsedPluginSource["kind"]
  readonly source: string
  readonly cacheDir: string
  readonly entry: string
  readonly manifest: PluginManifest
  readonly commit?: string
  readonly ref?: string
  readonly version?: string
  readonly description?: string
  /** SHA-256 content digest for `tarball` sources (used to detect updates). */
  readonly digest?: string
  /** Hosts contacted while fetching this package (including redirects), checked against `allow_domains` on cache hit. */
  readonly fetchedHosts?: ReadonlyArray<string>
  /** Subpaths whose package.json dependencies have been installed in this cache directory. */
  readonly installedSubpaths?: ReadonlyArray<string>
  readonly installedAt?: string
}

interface LoadedEntry {
  readonly state: "loaded"
  readonly module: Record<string, unknown>
  readonly meta: InstalledPluginMeta
}
interface UncachedEntry {
  readonly state: "uncached"
  readonly parsed: ParsedPluginSource
}
interface FailedEntry {
  readonly state: "failed"
  readonly error: string
}
type CacheRecord = LoadedEntry | UncachedEntry | FailedEntry

/** Modules imported during async preload, keyed by canonical resolved key, for synchronous `profileInput`. */
const loadedCache = new Map<string, CacheRecord>()

/** Serialize concurrent disk installs/updates targeting the same cache directory (e.g. monorepo plugins). */
const destLocks = new Map<string, Promise<unknown>>()
const withDestLock = async <T>(dest: string, fn: () => Promise<T>): Promise<T> => {
  const prev = destLocks.get(dest) ?? Promise.resolve()
  const next = prev.then(fn, fn)
  const settled = next.then(
    () => undefined,
    () => undefined,
  )
  destLocks.set(dest, settled)
  try {
    return await next
  } finally {
    if (destLocks.get(dest) === settled) destLocks.delete(dest)
  }
}

// ---------------------------------------------------------------- sbxctl virtual module

let selfRegistered = false

/**
 * Register the Bun virtual module so `import ... from "sbxctl"` in `sbxctl.config.ts` and in
 * external plugin packages resolves to this running sbxctl. Safe to call repeatedly.
 */
export const ensureSelfPlugin = () => {
  if (selfRegistered) return
  Bun.plugin({
    name: "sbxctl-self",
    setup(build) {
      build.module("sbxctl", async () => ({ exports: await import("../index.ts"), loader: "object" }))
    },
  })
  selfRegistered = true
}

// ---------------------------------------------------------------- plugin policy validation & matching

const isPlainTable = (v: unknown): v is Record<string, any> => typeof v === "object" && v !== null && !Array.isArray(v)

/** Validate one entry of `plugin_policy.allow_domains`; returns an error message when invalid. */
export const checkAllowDomainPattern = (raw: string): string | undefined => {
  const pattern = raw.trim().toLowerCase()
  if (!pattern) return 'allow_domains cannot contain an empty string (use "*", "local", "npm", "github.com", or "*.example.com")'
  if (pattern === "*" || pattern === "local" || pattern === "npm") return undefined
  if (pattern.startsWith("*.")) {
    const rest = pattern.slice(2)
    if (!rest || !HOST_RE.test(rest)) {
      return `invalid domain pattern ${JSON.stringify(raw)} in plugin_policy.allow_domains (write "*.example.com", without scheme, port, or path)`
    }
    return undefined
  }
  if (!HOST_RE.test(pattern)) {
    return `invalid domain pattern ${JSON.stringify(raw)} in plugin_policy.allow_domains (write "*", "local", "npm", a hostname like "github.com", or "*.example.com")`
  }
  return undefined
}

/** Validate a `[plugin_policy]` table, returning problem messages for `sbx config check`. */
export const pluginPolicyProblems = (raw: unknown, at: string): Array<{ readonly setting: string; readonly level: "error" | "warning"; readonly message: string }> => {
  if (raw === undefined) return []
  if (!isPlainTable(raw)) {
    return [{ setting: "plugin_policy", level: "error", message: `${at}: [plugin_policy] must be a table, not ${JSON.stringify(raw)}` }]
  }
  const problems: Array<{ readonly setting: string; readonly level: "error" | "warning"; readonly message: string }> = []
  for (const key of Object.keys(raw)) {
    if (!(PLUGIN_POLICY_KEYS as ReadonlyArray<string>).includes(key)) {
      problems.push({
        setting: `plugin_policy.${key}`,
        level: "error",
        message: `[${at}.plugin_policy] has unknown key "${key}" (valid keys: ${PLUGIN_POLICY_KEYS.join(", ")})`,
      })
    }
  }
  if ("enabled" in raw && typeof raw.enabled !== "boolean") {
    problems.push({
      setting: "plugin_policy.enabled",
      level: "error",
      message: `${at}: plugin_policy.enabled must be true or false, not ${JSON.stringify(raw.enabled)}`,
    })
  }
  if ("allow_domains" in raw) {
    if (!Array.isArray(raw.allow_domains) || raw.allow_domains.some((v) => typeof v !== "string")) {
      problems.push({
        setting: "plugin_policy.allow_domains",
        level: "error",
        message: `${at}: plugin_policy.allow_domains must be a list of domain patterns (such as ["*"] or ["github.com", "*.acme.com", "local"]), not ${JSON.stringify(raw.allow_domains)}`,
      })
    } else {
      for (const item of raw.allow_domains) {
        const problem = checkAllowDomainPattern(item)
        if (problem) problems.push({ setting: "plugin_policy.allow_domains", level: "error", message: `${at}: ${problem}` })
      }
    }
  }
  if ("allow_plugins" in raw) {
    if (!Array.isArray(raw.allow_plugins)) {
      problems.push({
        setting: "plugin_policy.allow_plugins",
        level: "error",
        message: `${at}: plugin_policy.allow_plugins must be a list of { name, source } tables, not ${JSON.stringify(raw.allow_plugins)}`,
      })
    } else {
      for (let i = 0; i < raw.allow_plugins.length; i++) {
        const item = raw.allow_plugins[i]
        if (!isPlainTable(item)) {
          problems.push({
            setting: "plugin_policy.allow_plugins",
            level: "error",
            message: `${at}: plugin_policy.allow_plugins[${i}] must be a table { name = "...", source = "..." }`,
          })
          continue
        }
        for (const key of Object.keys(item)) {
          if (!(ALLOW_PLUGIN_ENTRY_KEYS as ReadonlyArray<string>).includes(key)) {
            problems.push({
              setting: "plugin_policy.allow_plugins",
              level: "error",
              message: `${at}: plugin_policy.allow_plugins[${i}] has unknown key "${key}" (valid keys: ${ALLOW_PLUGIN_ENTRY_KEYS.join(", ")})`,
            })
          }
        }
        if (typeof item.name !== "string" || !PLUGIN_DECL_NAME_RE.test(item.name.trim())) {
          problems.push({
            setting: "plugin_policy.allow_plugins",
            level: "error",
            message: `${at}: plugin_policy.allow_plugins[${i}].name must be a valid plugin name, not ${JSON.stringify(item.name)}`,
          })
        }
        if (typeof item.source !== "string" || !item.source.trim()) {
          problems.push({
            setting: "plugin_policy.allow_plugins",
            level: "error",
            message: `${at}: plugin_policy.allow_plugins[${i}].source must be a non-empty source string`,
          })
        }
        if ("path" in item && (typeof item.path !== "string" || !item.path.trim())) {
          problems.push({
            setting: "plugin_policy.allow_plugins",
            level: "error",
            message: `${at}: plugin_policy.allow_plugins[${i}].path must be a non-empty string`,
          })
        }
      }
    }
  }
  return problems
}

/** Parse and validate a `[plugin_policy]` section (with defaults filled in). */
export const parsePluginPolicy = (raw: unknown, refuse: (message: string) => never): PluginPolicy => {
  if (raw === undefined) return DEFAULT_PLUGIN_POLICY
  const problems = pluginPolicyProblems(raw, "plugin_policy")
  if (problems.length) refuse(problems[0]!.message.replace(/^plugin_policy:\s*/, ""))
  const table = raw as Record<string, unknown>
  const enabled = typeof table.enabled === "boolean" ? table.enabled : DEFAULT_PLUGIN_POLICY.enabled
  const allowDomains = Array.isArray(table.allow_domains)
    ? [...new Set((table.allow_domains as string[]).map((s) => s.trim().toLowerCase()))]
    : [...DEFAULT_PLUGIN_POLICY.allowDomains]
  const allowPlugins: AllowPluginRule[] = Array.isArray(table.allow_plugins)
    ? (table.allow_plugins as Array<Record<string, unknown>>).map((item) => ({
        name: String(item.name).trim(),
        source: String(item.source).trim(),
        ...(typeof item.path === "string" && item.path.trim() ? { path: item.path.trim() } : {}),
      }))
    : []
  return { enabled, allowDomains, allowPlugins }
}

/** Whether `host` (lowercase hostname) matches one pattern in `allow_domains`. */
const hostMatchesPattern = (host: string, pattern: string): boolean => {
  const h = host.toLowerCase()
  const p = pattern.toLowerCase()
  if (p === "*") return true
  if (p === "local" || p === "npm") return false
  if (p.startsWith("*.")) {
    const suffix = p.slice(1) // ".example.com"
    return h.endsWith(suffix) && h.length > suffix.length
  }
  return h === p
}

const parseUrlHost = (urlStr: string): string => {
  try {
    return new URL(urlStr).hostname.toLowerCase().replace(/^\[|\]$/g, "")
  } catch {
    throw new SbxError({ message: `invalid plugin source URL: ${JSON.stringify(urlStr)}` })
  }
}

/** Extract the policy target ("local", "npm", or remote hostname) of a parsed source. */
export const sourcePolicyTarget = (parsed: ParsedPluginSource): { readonly kind: "local" } | { readonly kind: "npm" } | { readonly kind: "host"; readonly host: string } => {
  if (parsed.kind === "local") return { kind: "local" }
  if (parsed.kind === "npm") return { kind: "npm" }
  if (parsed.kind === "tarball") {
    return { kind: "host", host: parseUrlHost(parsed.url) }
  }
  // git
  if (parsed.url.startsWith("file://")) return { kind: "local" }
  if (parsed.url.includes("://")) {
    return { kind: "host", host: parseUrlHost(parsed.url) }
  }
  const scp = /^(?:[^@:/]+@)?([^:/]+):/.exec(parsed.url)
  if (scp?.[1]) return { kind: "host", host: scp[1].toLowerCase() }
  return { kind: "local" }
}

/** Ensure every host visited when caching a remote plugin is permitted under `allowDomains`. */
const assertCachedHostsAllowed = (
  meta: Pick<InstalledPluginMeta, "fetchedHosts"> | null | undefined,
  label: string,
  allowDomains?: ReadonlyArray<string>,
) => {
  if (!allowDomains || allowDomains.includes("*") || !meta?.fetchedHosts?.length) return
  for (const host of meta.fetchedHosts) {
    if (!allowDomains.some((pat) => hostMatchesPattern(host, pat))) {
      throw new PluginPolicyError({
        message: `cached plugin ${label} was fetched via host "${host}", which is not allowed by plugin_policy.allow_domains (${JSON.stringify(allowDomains)})`,
      })
    }
  }
}

/**
 * Check whether an external plugin is allowed under `policy`.
 * Returns a human-readable refusal reason if blocked, or `undefined` if allowed.
 */
export const pluginPolicyViolation = (
  policy: PluginPolicy,
  declName: string,
  spec: Pick<ExternalPluginSpec, "source" | "path">,
  parsed: ParsedPluginSource,
): string | undefined => {
  if (!policy.enabled) {
    return `external plugins are disabled by [plugin_policy] (enabled = false)`
  }
  if (!policy.allowDomains.includes("*")) {
    const target = sourcePolicyTarget(parsed)
    if (target.kind === "local") {
      if (!policy.allowDomains.includes("local")) {
        return `plugin "${declName}" (${spec.source}) is a local path, which is not allowed by plugin_policy.allow_domains (${JSON.stringify(policy.allowDomains)}; add "local" or "*")`
      }
    } else if (target.kind === "npm") {
      if (!policy.allowDomains.includes("npm")) {
        return `plugin "${declName}" (${spec.source}) is an npm package, which is not allowed by plugin_policy.allow_domains (${JSON.stringify(policy.allowDomains)}; add "npm" or "*")`
      }
    } else if (!policy.allowDomains.some((pat) => hostMatchesPattern(target.host, pat))) {
      return `plugin "${declName}" (${spec.source}) uses host "${target.host}", which is not allowed by plugin_policy.allow_domains (${JSON.stringify(policy.allowDomains)})`
    }
  }
  if (policy.allowPlugins.length > 0) {
    const wantSource = spec.source.trim()
    const wantPath = spec.path?.trim() ?? ""
    const matched = policy.allowPlugins.some(
      (rule) => rule.name === declName && rule.source === wantSource && (rule.path ?? "") === wantPath,
    )
    if (!matched) {
      return `plugin "${declName}" (${spec.source}${wantPath ? `, path "${wantPath}"` : ""}) is not in plugin_policy.allow_plugins`
    }
  }
  return undefined
}

/** Thrown when a plugin violates `[plugin_policy]` (never stored in the shared `loadedCache` so other profiles with looser policy aren't poisoned). */
class PluginPolicyError extends SbxError {}

/** Throw `PluginPolicyError` if the plugin violates `policy`. */
export const assertPluginAllowed = (
  policy: PluginPolicy | undefined,
  declName: string,
  spec: Pick<ExternalPluginSpec, "source" | "path">,
  parsed: ParsedPluginSource,
) => {
  if (!policy) return
  const reason = pluginPolicyViolation(policy, declName, spec, parsed)
  if (reason) throw new PluginPolicyError({ message: reason })
}

// ---------------------------------------------------------------- paths & containment guards

/** Where remote external plugin packages are cached on disk. */
export const pluginsCacheDir = (): string =>
  process.env.SBX_PLUGINS_DIR ? expandHome(process.env.SBX_PLUGINS_DIR) : join(STATE_DIR, "plugins")

const safeDecode = (value: string, label: string): string => {
  try {
    return decodeURIComponent(value)
  } catch {
    throw new SbxError({ message: `${label}: invalid URL escape in ${JSON.stringify(value)}` })
  }
}

/** Validate a git ref (branch, tag, or commit): never starts with `-`, no whitespace or NUL. */
const safeGitRef = (ref: string | undefined, label: string): string | undefined => {
  if (ref === undefined || ref === "") return undefined
  if (ref.startsWith("-") || /[\s\0]/.test(ref)) {
    throw new SbxError({ message: `${label}: invalid git ref ${JSON.stringify(ref)} (must not start with "-" or contain whitespace)` })
  }
  return ref
}

/** Ensure a relative subpath never escapes its package root. */
const safeSubpath = (subpath: string | undefined, label: string): string | undefined => {
  if (subpath === undefined || subpath === "") return undefined
  const trimmed = subpath.trim().replace(/^\/+|\/+$/g, "")
  if (!trimmed) return undefined
  if (trimmed.split("/").some((seg) => seg === ".." || seg === "" || seg.includes("\0"))) {
    throw new SbxError({ message: `${label}: path "${subpath}" must be a relative path inside the plugin package` })
  }
  return trimmed
}

/** Combine an optional subpath from the source URL and an explicit `path` option. */
const combineSubpath = (a?: string, b?: string): string | undefined => {
  const first = safeSubpath(a, "plugin source")
  const second = safeSubpath(b, "plugin path")
  return first && second ? `${first}/${second}` : (first ?? second)
}

/** True when `candidate` is inside (or equal to) `root`, after symlink resolution. */
const isInsideRealDir = (realRoot: string, candidate: string): boolean => {
  const realCandidate = realpathSync(candidate)
  const rel = relative(realRoot, realCandidate)
  return rel === "" || (!rel.startsWith("..") && !isAbsolute(rel))
}

// ---------------------------------------------------------------- source link parsing

const isUnsafeSource = (raw: string): boolean => !raw || raw.startsWith("-") || /[\s\0]/.test(raw)

/** Parse `#subdirectory=...&ref=...` / `#egg=...` or plain `#ref` fragment of a git URL. */
const parseGitFragment = (fragment: string | undefined, label = "plugin source"): { ref?: string; subpath?: string } => {
  if (!fragment) return {}
  if (fragment.includes("=")) {
    let ref: string | undefined
    let subpath: string | undefined
    for (const part of fragment.split("&")) {
      const eq = part.indexOf("=")
      if (eq <= 0) continue
      const key = part.slice(0, eq).toLowerCase()
      const val = safeDecode(part.slice(eq + 1), label)
      if (key === "subdirectory" || key === "subdir" || key === "path") subpath = safeSubpath(val, label)
      else if (key === "ref" || key === "rev" || key === "branch" || key === "tag") ref = safeGitRef(val, label)
    }
    return { ...(ref ? { ref } : {}), ...(subpath ? { subpath } : {}) }
  }
  const ref = safeGitRef(safeDecode(fragment, label), label)
  return { ...(ref ? { ref } : {}) }
}

/** Parse a `git+...` URL (Python pip style: `git+https://host/repo.git@ref#subdirectory=sub`). */
const parsePipGit = (raw: string): ParsedPluginSource => {
  const withoutPrefix = raw.slice("git+".length)
  const hashAt = withoutPrefix.indexOf("#")
  const beforeHash = hashAt < 0 ? withoutPrefix : withoutPrefix.slice(0, hashAt)
  const frag = hashAt < 0 ? undefined : withoutPrefix.slice(hashAt + 1)
  const parsedFrag = parseGitFragment(frag, `plugin source ${JSON.stringify(raw)}`)
  // `@ref` after the host/path (ignore `user@host` before the first `/` or `:` after scheme).
  const schemeEnd = beforeHash.indexOf("://")
  const searchFrom = schemeEnd >= 0 ? beforeHash.indexOf("/", schemeEnd + 3) : beforeHash.indexOf(":")
  const atIdx = searchFrom >= 0 ? beforeHash.lastIndexOf("@") : -1
  let url = beforeHash
  let ref = parsedFrag.ref
  if (atIdx > searchFrom) {
    url = beforeHash.slice(0, atIdx)
    const atRef = safeGitRef(safeDecode(beforeHash.slice(atIdx + 1), `plugin source ${JSON.stringify(raw)}`), `plugin source ${JSON.stringify(raw)}`)
    ref = atRef ?? ref
  }
  if (!url || url.startsWith("-")) throw new SbxError({ message: `invalid git plugin source: ${JSON.stringify(raw)}` })
  if (url.includes("://") && !url.startsWith("file://")) {
    try {
      new URL(url)
    } catch {
      throw new SbxError({ message: `invalid git plugin source URL: ${JSON.stringify(raw)}` })
    }
  }
  return { kind: "git", raw, url, ...(ref ? { ref } : {}), ...(parsedFrag.subpath ? { subpath: parsedFrag.subpath } : {}) }
}

/** Parse an npm package specifier (`pkg`, `pkg@1.0.0`, `@scope/pkg`, `@scope/pkg@^2`). */
const parseNpmSpec = (raw: string, spec: string): ParsedPluginSource => {
  const hashAt = spec.indexOf("#")
  const main = hashAt < 0 ? spec : spec.slice(0, hashAt)
  const subpath = hashAt < 0 ? undefined : safeSubpath(spec.slice(hashAt + 1), "plugin source")
  let pkgName = main
  let version = "latest"
  if (main.startsWith("@")) {
    const slash = main.indexOf("/")
    if (slash < 2 || slash === main.length - 1) throw new SbxError({ message: `invalid npm plugin package: ${JSON.stringify(raw)}` })
    const verAt = main.indexOf("@", slash + 1)
    if (verAt > slash + 1) {
      pkgName = main.slice(0, verAt)
      version = main.slice(verAt + 1) || "latest"
    }
  } else {
    const verAt = main.indexOf("@")
    if (verAt > 0) {
      pkgName = main.slice(0, verAt)
      version = main.slice(verAt + 1) || "latest"
    }
  }
  if (!/^(@[a-z0-9-~][a-z0-9-._~]*\/)?[a-z0-9-~][a-z0-9-._~]*$/i.test(pkgName)) {
    throw new SbxError({ message: `invalid npm plugin package name: ${JSON.stringify(raw)}` })
  }
  return { kind: "npm", raw, pkg: pkgName, version, ...(subpath ? { subpath } : {}) }
}

/**
 * Parse a plugin source link into its kind and normalized fields.
 * Local relative paths are resolved against `baseDir` (the config file's directory, or cwd).
 */
export const parsePluginSource = (rawInput: string, baseDir: string = process.cwd(), extraPath?: string): ParsedPluginSource => {
  const raw = rawInput.trim()
  if (isUnsafeSource(raw)) {
    throw new SbxError({ message: `plugin source must be a git URL, owner/repo, npm package, tarball URL, or local directory, not ${JSON.stringify(rawInput)}` })
  }
  const extra = safeSubpath(extraPath, "plugin path")

  // Local paths: ./..., ../..., /..., ~/..., file:...
  if (raw.startsWith("file://")) {
    let localPath: string
    try {
      localPath = fileURLToPath(raw)
    } catch {
      throw new SbxError({ message: `invalid file URL for plugin source: ${JSON.stringify(raw)}` })
    }
    return { kind: "local", raw, path: localPath, ...(extra ? { subpath: extra } : {}) }
  }
  if (raw.startsWith("file:")) {
    const target = raw.slice("file:".length)
    const resolved = target.startsWith("~/") || target === "~" ? expandHome(target) : isAbsolute(target) ? target : resolve(baseDir, target)
    return { kind: "local", raw, path: resolved, ...(extra ? { subpath: extra } : {}) }
  }
  if (raw.startsWith("./") || raw.startsWith("../") || raw === "." || raw === ".." || raw.startsWith("/") || raw.startsWith("~/") || raw === "~") {
    const resolved = raw.startsWith("~/") || raw === "~" ? expandHome(raw) : isAbsolute(raw) ? raw : resolve(baseDir, raw)
    return { kind: "local", raw, path: resolved, ...(extra ? { subpath: extra } : {}) }
  }

  // Explicit npm: prefix
  if (raw.startsWith("npm:")) {
    const parsed = parseNpmSpec(raw, raw.slice("npm:".length))
    const subpath = combineSubpath(parsed.kind === "npm" ? parsed.subpath : undefined, extra)
    return { ...parsed, ...(subpath ? { subpath } : {}) }
  }

  // Python pip style git+...
  if (raw.startsWith("git+")) {
    const parsed = parsePipGit(raw)
    if (parsed.kind === "git") {
      const subpath = combineSubpath(parsed.subpath, extra)
      return { ...parsed, ...(subpath ? { subpath } : {}) }
    }
    return parsed
  }

  // github:owner/repo[/subpath][#ref]
  if (raw.startsWith("github:")) {
    const rest = raw.slice("github:".length)
    const hashAt = rest.indexOf("#")
    const main = hashAt < 0 ? rest : rest.slice(0, hashAt)
    const frag = parseGitFragment(hashAt < 0 ? undefined : rest.slice(hashAt + 1))
    const segments = main.split("/").filter(Boolean)
    if (segments.length < 2) throw new SbxError({ message: `github: plugin source must be github:owner/repo, not ${JSON.stringify(raw)}` })
    const [owner, repo, ...sub] = segments
    const cleanRepo = repo!.endsWith(".git") ? repo!.slice(0, -4) : repo!
    const subpath = combineSubpath(sub.length ? sub.join("/") : frag.subpath, extra)
    return { kind: "git", raw, url: `https://github.com/${owner}/${cleanRepo}.git`, ...(frag.ref ? { ref: frag.ref } : {}), ...(subpath ? { subpath } : {}) }
  }

  // SSH git URLs: git@host:owner/repo.git[#ref] or ssh://...
  if (raw.startsWith("git@") || raw.startsWith("ssh://")) {
    const hashAt = raw.indexOf("#")
    const url = hashAt < 0 ? raw : raw.slice(0, hashAt)
    const frag = parseGitFragment(hashAt < 0 ? undefined : raw.slice(hashAt + 1))
    const subpath = combineSubpath(frag.subpath, extra)
    return { kind: "git", raw, url, ...(frag.ref ? { ref: frag.ref } : {}), ...(subpath ? { subpath } : {}) }
  }

  // HTTP(S) URLs: GitHub tree/blob links, tarballs, or git repos
  if (raw.startsWith("https://") || raw.startsWith("http://")) {
    let u: URL
    try {
      u = new URL(raw)
    } catch {
      throw new SbxError({ message: `invalid URL for plugin source: ${JSON.stringify(raw)}` })
    }
    const pathname = u.pathname
    // GitHub browser link: https://github.com/owner/repo/tree/<ref>/<subpath> or /blob/<ref>/.../sbx-plugin.toml
    if (u.hostname === "github.com") {
      const gh = /^\/([^/]+)\/([^/]+)\/(tree|blob)\/([^/]+)(?:\/(.+))?$/.exec(pathname)
      if (gh) {
        const [, owner, repo, , rawRef, sub] = gh
        const ref = safeGitRef(safeDecode(rawRef!, `plugin source ${JSON.stringify(raw)}`), `plugin source ${JSON.stringify(raw)}`)
        const subpath = combineSubpath(sub ? safeDecode(sub, `plugin source ${JSON.stringify(raw)}`) : undefined, extra)
        return { kind: "git", raw, url: `https://github.com/${owner}/${repo}.git`, ...(ref ? { ref } : {}), ...(subpath ? { subpath } : {}) }
      }
    }
    // Tarball URL (.tar.gz / .tgz)
    if (pathname.endsWith(".tar.gz") || pathname.endsWith(".tgz")) {
      const hashAt = raw.indexOf("#")
      const url = hashAt < 0 ? raw : raw.slice(0, hashAt)
      const frag = parseGitFragment(hashAt < 0 ? undefined : raw.slice(hashAt + 1))
      const subpath = combineSubpath(frag.subpath, extra)
      return { kind: "tarball", raw, url, ...(subpath ? { subpath } : {}) }
    }
    // Direct single-file module URLs (.ts / .js / .mjs) are refused because every external plugin
    // must ship an `sbx-plugin.toml` manifest alongside its code (except two-segment git repo roots
    // on git hosts such as `https://github.com/org/foo.js`, which are git repositories).
    const pathSegments = pathname.split("/").filter(Boolean)
    const isGitHostRepoRoot = GIT_HOSTS.has(u.hostname.toLowerCase()) && pathSegments.length === 2
    const ext = extname(pathname).toLowerCase()
    if (!isGitHostRepoRoot && MODULE_EXTS.includes(ext)) {
      throw new SbxError({
        message: `plugin source ${JSON.stringify(raw)} is a single module file: external plugins must be a package (git repo, .tar.gz/.tgz tarball, npm package, or local directory) shipping ${PLUGIN_MANIFEST_FILE}`,
      })
    }
    // Otherwise: git repository URL
    const hashAt = raw.indexOf("#")
    const url = hashAt < 0 ? raw : raw.slice(0, hashAt)
    const frag = parseGitFragment(hashAt < 0 ? undefined : raw.slice(hashAt + 1))
    const subpath = combineSubpath(frag.subpath, extra)
    return { kind: "git", raw, url, ...(frag.ref ? { ref: frag.ref } : {}), ...(subpath ? { subpath } : {}) }
  }

  // Scoped npm package: @scope/name[@version]
  if (raw.startsWith("@")) {
    const parsed = parseNpmSpec(raw, raw)
    const subpath = combineSubpath(parsed.kind === "npm" ? parsed.subpath : undefined, extra)
    return { ...parsed, ...(subpath ? { subpath } : {}) }
  }

  // GitHub owner/repo[#ref] shorthand (same convention as sandbox.repo)
  const ghShort = /^([A-Za-z0-9][A-Za-z0-9._-]*)\/([A-Za-z0-9._-]+)(?:#(.+))?$/.exec(raw)
  if (ghShort) {
    const [, owner, repo, fragment] = ghShort
    const frag = parseGitFragment(fragment)
    const cleanRepo = repo!.endsWith(".git") ? repo!.slice(0, -4) : repo!
    const subpath = combineSubpath(frag.subpath, extra)
    return { kind: "git", raw, url: `https://github.com/${owner}/${cleanRepo}.git`, ...(frag.ref ? { ref: frag.ref } : {}), ...(subpath ? { subpath } : {}) }
  }

  // Bare npm package name: sbxctl-plugin-foo[@version]
  const parsed = parseNpmSpec(raw, raw)
  const subpath = combineSubpath(parsed.kind === "npm" ? parsed.subpath : undefined, extra)
  return { ...parsed, ...(subpath ? { subpath } : {}) }
}

const sanitizeSlug = (candidate: string): string => {
  const stripped = candidate
    .replace(/^(sbxctl|sbx)[_-]?plugin[_-]?/i, "")
    .replace(/^plugin[_-]/i, "")
    .replace(/[^A-Za-z0-9._-]+/g, "-")
    .replace(/^[^A-Za-z0-9]+|[^A-Za-z0-9]+$/g, "")
    .toLowerCase()
  return stripped && PLUGIN_DECL_NAME_RE.test(stripped) ? stripped : "plugin"
}

/** A sensible default declaration name for `sbx plugin add SOURCE` when `--name` is omitted. */
export const defaultPluginName = (source: string, extraPath?: string): string => {
  let parsed: ParsedPluginSource
  try {
    parsed = parsePluginSource(source, process.cwd(), extraPath)
  } catch {
    return "plugin"
  }
  let candidate = ""
  if (parsed.kind === "local") {
    const target = parsed.subpath ? join(parsed.path, parsed.subpath) : parsed.path
    const base = basename(target)
    candidate = base === PLUGIN_MANIFEST_FILE ? basename(dirname(target)) : basename(target, extname(target))
    if (candidate === "index" || candidate === "plugin") candidate = basename(dirname(target))
  } else if (parsed.kind === "git") {
    if (parsed.subpath) {
      const base = basename(parsed.subpath)
      candidate = base === PLUGIN_MANIFEST_FILE ? basename(dirname(parsed.subpath)) : basename(parsed.subpath, extname(parsed.subpath))
      if (candidate === "index" || candidate === "plugin") candidate = basename(dirname(parsed.subpath))
    } else {
      const last = parsed.url.replace(/\/+$/, "").split("/").pop()?.split(":").pop() ?? "plugin"
      candidate = last.endsWith(".git") ? last.slice(0, -4) : last
    }
  } else if (parsed.kind === "npm") {
    candidate = parsed.pkg.includes("/") ? parsed.pkg.split("/").pop()! : parsed.pkg
  } else if (parsed.kind === "tarball") {
    candidate = basename(new URL(parsed.url).pathname).replace(/\.(tar\.gz|tgz)$/, "")
  }
  return sanitizeSlug(candidate)
}

// ---------------------------------------------------------------- manifest & entry resolution

/** Read and strictly validate `sbx-plugin.toml` inside `pkgDir` (which must be inside `realRoot`). */
export const readPluginManifest = (pkgDir: string, realRoot: string, label = pkgDir): PluginManifest => {
  const manifestPath = join(pkgDir, PLUGIN_MANIFEST_FILE)
  if (!existsSync(manifestPath)) {
    throw new SbxError({
      message: `${label}: missing required ${PLUGIN_MANIFEST_FILE} manifest in ${pkgDir} (every external plugin must ship ${PLUGIN_MANIFEST_FILE} with id, version, description, and entry)`,
    })
  }
  if (!isInsideRealDir(realRoot, manifestPath) || !statSync(manifestPath).isFile()) {
    throw new SbxError({
      message: `${label}: ${PLUGIN_MANIFEST_FILE} must be a regular file inside the plugin package directory`,
    })
  }
  let raw: unknown
  try {
    raw = parse(readFileSync(manifestPath, "utf8"))
  } catch (cause) {
    throw new SbxError({
      message: `${label}: invalid ${PLUGIN_MANIFEST_FILE}: ${cause instanceof Error ? cause.message : String(cause)}`,
    })
  }
  if (!isPlainTable(raw)) {
    throw new SbxError({ message: `${label}: ${PLUGIN_MANIFEST_FILE} must be a TOML table` })
  }
  for (const key of Object.keys(raw)) {
    if (!(PLUGIN_MANIFEST_KEYS as ReadonlyArray<string>).includes(key)) {
      throw new SbxError({
        message: `${label}: ${PLUGIN_MANIFEST_FILE} has unknown key "${key}" (valid keys: ${PLUGIN_MANIFEST_KEYS.join(", ")})`,
      })
    }
  }
  const id = typeof raw.id === "string" ? raw.id.trim() : ""
  if (!id || !PLUGIN_DECL_NAME_RE.test(id)) {
    throw new SbxError({
      message: `${label}: ${PLUGIN_MANIFEST_FILE} requires id (letters, digits, dots, dashes or underscores, starting with a letter or digit)`,
    })
  }
  const version = typeof raw.version === "string" ? raw.version.trim() : ""
  if (!version || !SEMVER_RE.test(version)) {
    throw new SbxError({
      message: `${label}: ${PLUGIN_MANIFEST_FILE} requires a semver version (e.g. "0.1.0"), got ${JSON.stringify(raw.version)}`,
    })
  }
  const description = typeof raw.description === "string" ? raw.description.trim() : ""
  if (!description) {
    throw new SbxError({
      message: `${label}: ${PLUGIN_MANIFEST_FILE} requires a non-empty description string`,
    })
  }
  const entry = typeof raw.entry === "string" ? raw.entry.trim() : ""
  if (!entry || isAbsolute(entry) || entry.includes("\0")) {
    throw new SbxError({
      message: `${label}: ${PLUGIN_MANIFEST_FILE} requires a relative entry path (e.g. "index.ts"), got ${JSON.stringify(raw.entry)}`,
    })
  }
  let exportName: string | undefined
  if ("export" in raw) {
    if (typeof raw.export !== "string" || !raw.export.trim()) {
      throw new SbxError({ message: `${label}: ${PLUGIN_MANIFEST_FILE} export must be a non-empty string` })
    }
    exportName = raw.export.trim()
  }
  let sbxctlRange: string | undefined
  if ("sbxctl" in raw) {
    if (typeof raw.sbxctl !== "string" || !raw.sbxctl.trim()) {
      throw new SbxError({ message: `${label}: ${PLUGIN_MANIFEST_FILE} sbxctl must be a semver range string (e.g. ">=0.5.0")` })
    }
    sbxctlRange = raw.sbxctl.trim()
    if (!isValidSemverRange(sbxctlRange)) {
      throw new SbxError({ message: `${label}: ${PLUGIN_MANIFEST_FILE} has invalid sbxctl version range ${JSON.stringify(sbxctlRange)}` })
    }
    let compatible = false
    try {
      compatible = Bun.semver.satisfies(SBXCTL_VERSION, sbxctlRange)
    } catch {
      throw new SbxError({ message: `${label}: ${PLUGIN_MANIFEST_FILE} has invalid sbxctl version range ${JSON.stringify(sbxctlRange)}` })
    }
    if (!compatible) {
      throw new SbxError({
        message: `${label}: plugin "${id}" requires sbxctl ${sbxctlRange}, but this is sbxctl ${SBXCTL_VERSION}`,
      })
    }
  }
  let homepage: string | undefined
  if ("homepage" in raw) {
    if (typeof raw.homepage !== "string" || !/^https?:\/\//i.test(raw.homepage.trim())) {
      throw new SbxError({ message: `${label}: ${PLUGIN_MANIFEST_FILE} homepage must be an http:// or https:// URL` })
    }
    homepage = raw.homepage.trim()
  }
  let author: string | undefined
  if ("author" in raw) {
    if (typeof raw.author !== "string" || !raw.author.trim()) {
      throw new SbxError({ message: `${label}: ${PLUGIN_MANIFEST_FILE} author must be a non-empty string` })
    }
    author = raw.author.trim()
  }
  return {
    id,
    version,
    description,
    entry,
    ...(exportName ? { export: exportName } : {}),
    ...(sbxctlRange ? { sbxctl: sbxctlRange } : {}),
    ...(homepage ? { homepage } : {}),
    ...(author ? { author } : {}),
  }
}

/**
 * Resolve a plugin package directory, its required `sbx-plugin.toml` manifest, and its entry file,
 * guarding against path traversal and symlink escapes.
 */
export const resolvePluginPackage = (
  rootDir: string,
  subpath?: string,
  label = rootDir,
): { readonly pkgDir: string; readonly entry: string; readonly manifest: PluginManifest } => {
  const absRoot = resolve(rootDir)
  if (!existsSync(absRoot)) throw new SbxError({ message: `${label}: not found (${absRoot})` })
  const realRoot = realpathSync(absRoot)

  const target = subpath ? resolve(absRoot, subpath) : absRoot
  if (subpath) {
    const lexRel = relative(absRoot, target)
    if (lexRel.startsWith("..") || isAbsolute(lexRel)) {
      throw new SbxError({ message: `${label}: path "${subpath}" escapes the plugin package directory` })
    }
  }
  if (!existsSync(target)) {
    throw new SbxError({ message: `${label}: not found (${target})` })
  }
  if (!isInsideRealDir(realRoot, target)) {
    throw new SbxError({ message: `${label}: path "${subpath ?? "."}" escapes the plugin package directory via symlink` })
  }

  let pkgDir: string
  if (statSync(target).isFile()) {
    if (basename(target) === PLUGIN_MANIFEST_FILE) {
      pkgDir = dirname(realpathSync(target))
    } else {
      throw new SbxError({
        message: `${label}: external plugins must be a directory containing ${PLUGIN_MANIFEST_FILE} (point at the plugin directory instead of ${basename(target)})`,
      })
    }
  } else {
    pkgDir = realpathSync(target)
  }

  const manifest = readPluginManifest(pkgDir, realRoot, label)
  const fullEntry = resolve(pkgDir, manifest.entry)
  const lexEntryRel = relative(pkgDir, fullEntry)
  if (lexEntryRel.startsWith("..") || isAbsolute(lexEntryRel)) {
    throw new SbxError({
      message: `${label}: ${PLUGIN_MANIFEST_FILE} entry (${JSON.stringify(manifest.entry)}) escapes the plugin package directory`,
    })
  }
  if (!existsSync(fullEntry)) {
    throw new SbxError({
      message: `${label}: ${PLUGIN_MANIFEST_FILE} entry ${JSON.stringify(manifest.entry)} not found in ${pkgDir}`,
    })
  }
  if (!isInsideRealDir(pkgDir, fullEntry)) {
    throw new SbxError({
      message: `${label}: ${PLUGIN_MANIFEST_FILE} entry (${JSON.stringify(manifest.entry)}) escapes the plugin package directory via symlink`,
    })
  }
  if (!statSync(fullEntry).isFile()) {
    throw new SbxError({
      message: `${label}: ${PLUGIN_MANIFEST_FILE} entry (${JSON.stringify(manifest.entry)}) must be a file`,
    })
  }
  return { pkgDir, entry: realpathSync(fullEntry), manifest }
}

/** Resolve the entry TypeScript/JavaScript file inside a plugin directory (via `sbx-plugin.toml`). */
export const resolveEntryFile = (rootDir: string, subpath?: string, label = rootDir): string =>
  resolvePluginPackage(rootDir, subpath, label).entry

// ---------------------------------------------------------------- cache keys & disk metadata

/** Stable cache key for one resolved plugin source (used in memory). */
export const sourceCacheKey = (parsed: ParsedPluginSource): string => {
  switch (parsed.kind) {
    case "local":
      return `local:${resolve(parsed.path)}${parsed.subpath ? `#${parsed.subpath}` : ""}`
    case "git":
      return `git:${parsed.url}#${parsed.ref ?? ""}${parsed.subpath ? `::${parsed.subpath}` : ""}`
    case "tarball":
      return `tarball:${parsed.url}${parsed.subpath ? `::${parsed.subpath}` : ""}`
    case "npm":
      return `npm:${parsed.pkg}@${parsed.version}${parsed.subpath ? `::${parsed.subpath}` : ""}`
  }
}

/** Disk directory for a cached remote package (independent of subpath, so monorepo plugins share one clone). */
const diskCacheDir = (parsed: Exclude<ParsedPluginSource, { kind: "local" }>): string => {
  let identity: string
  let slugBase: string
  if (parsed.kind === "git") {
    identity = `git:${parsed.url}#${parsed.ref ?? ""}`
    const last = parsed.url.replace(/\/+$/, "").split("/").pop()?.split(":").pop() ?? "plugin"
    slugBase = last.endsWith(".git") ? last.slice(0, -4) : last
  } else if (parsed.kind === "npm") {
    identity = `npm:${parsed.pkg}@${parsed.version}`
    slugBase = parsed.pkg.includes("/") ? parsed.pkg.split("/").pop()! : parsed.pkg
  } else {
    identity = `tarball:${parsed.url}`
    slugBase = basename(new URL(parsed.url).pathname).replace(/\.(tar\.gz|tgz)$/, "")
  }
  const hash = createHash("sha256").update(identity).digest("hex").slice(0, 16)
  const slug = sanitizeSlug(slugBase).slice(0, 24)
  return join(pluginsCacheDir(), `${slug}-${hash}`)
}

const META_FILE = ".sbx-plugin.json"

/** Read the `.sbx-plugin.json` metadata of a cached remote plugin, if present. */
export const readCachedMeta = (parsed: ParsedPluginSource): InstalledPluginMeta | null => {
  if (parsed.kind === "local") return null
  const file = join(diskCacheDir(parsed), META_FILE)
  if (!existsSync(file)) return null
  try {
    return JSON.parse(readFileSync(file, "utf8")) as InstalledPluginMeta
  } catch {
    return null
  }
}

/** Disk cache directory for a remote plugin source (null for local sources); shared across subpaths of one monorepo. */
export const remoteCacheDir = (parsed: ParsedPluginSource): string | null =>
  parsed.kind === "local" ? null : diskCacheDir(parsed)

/** Read the cached `sbx-plugin.toml` manifest version for a specific subpath of a cached remote plugin. */
export const readCachedSubpathVersion = (parsed: ParsedPluginSource): string | undefined => {
  if (parsed.kind === "local") return undefined
  const dest = diskCacheDir(parsed)
  const packageRoot = parsed.kind === "npm" ? join(dest, "node_modules", parsed.pkg) : dest
  if (!existsSync(packageRoot)) return undefined
  try {
    return resolvePluginPackage(packageRoot, parsed.subpath, parsed.raw).manifest.version
  } catch {
    return undefined
  }
}

// ---------------------------------------------------------------- package installation

const bunExecutable = (why: string): string => {
  if (!COMPILED) return process.execPath
  const found = Bun.which("bun")
  if (!found) {
    throw new SbxError({
      message: `${why} requires \`bun\` on PATH to install package dependencies: install Bun (https://bun.sh)`,
    })
  }
  return found
}

/** Install third-party `dependencies` of one package directory (excluding `sbxctl`, which is provided by `ensureSelfPlugin`). */
const installPackageDeps = (pkgDir: string, label: string) => {
  const pkgFile = join(pkgDir, "package.json")
  if (!existsSync(pkgFile)) return
  let pkgJson: Record<string, any>
  try {
    pkgJson = JSON.parse(readFileSync(pkgFile, "utf8")) as Record<string, any>
  } catch {
    return
  }
  const deps = pkgJson.dependencies && typeof pkgJson.dependencies === "object" ? { ...(pkgJson.dependencies as Record<string, unknown>) } : {}
  const hasSbxctl = "sbxctl" in deps
  delete deps.sbxctl
  if (Object.keys(deps).length === 0) return
  if (hasSbxctl) {
    writeFileSync(pkgFile, JSON.stringify({ ...pkgJson, dependencies: deps }, null, 2) + "\n")
  }
  const bun = bunExecutable(`plugin ${label}`)
  const r = spawnSync(bun, ["install", "--production", "--no-save", "--silent"], { cwd: pkgDir, encoding: "utf8" })
  if (r.status !== 0) {
    const detail = (r.stderr || r.stdout || "").trim().split("\n").pop() ?? `exit ${r.status}`
    throw new SbxError({ message: `could not install dependencies of plugin ${label}: ${detail}` })
  }
}

/** Install dependencies for the package root and (if different) the subpath's directory (after verifying symlink containment). */
const installPackageDepsForSubpath = (rootDir: string, subpath: string | undefined, label: string) => {
  const absRoot = resolve(rootDir)
  const realRoot = realpathSync(absRoot)
  installPackageDeps(absRoot, label)
  if (!subpath) return
  const target = resolve(absRoot, subpath)
  const lexRel = relative(absRoot, target)
  if (lexRel.startsWith("..") || isAbsolute(lexRel) || !existsSync(target) || !isInsideRealDir(realRoot, target)) {
    throw new SbxError({ message: `${label}: path "${subpath}" escapes or is missing from the plugin package directory` })
  }
  const subDir = statSync(target).isFile() ? dirname(realpathSync(target)) : realpathSync(target)
  if (subDir !== realRoot && isInsideRealDir(realRoot, subDir)) {
    installPackageDeps(subDir, label)
  }
}

/** Verify no extracted file or symlink escapes `rootDir`. */
const assertExtractedTreeSafe = (rootDir: string, label: string) => {
  const realRoot = realpathSync(rootDir)
  const walk = (at: string) => {
    for (const name of readdirSync(at)) {
      const full = join(at, name)
      const stat = lstatSync(full)
      if (stat.isSymbolicLink()) {
        if (!existsSync(full) || !isInsideRealDir(realRoot, full)) {
          throw new SbxError({ message: `${label}: archive contains symlink escaping package directory (${relative(realRoot, full)})` })
        }
        continue
      }
      if (stat.isDirectory()) walk(full)
    }
  }
  walk(realRoot)
}

/** Download a tarball with manual redirect handling so every redirect hop is checked against `allowDomains` BEFORE contacting it. */
const fetchTarballWithPolicy = async (
  startUrl: string,
  label: string,
  allowDomains?: ReadonlyArray<string>,
): Promise<{ readonly bytes: Buffer; readonly fetchedHosts: ReadonlyArray<string> }> => {
  const checkHost = (u: URL, redirected: boolean): string => {
    if (u.protocol !== "http:" && u.protocol !== "https:") {
      throw new PluginPolicyError({ message: `plugin ${label}: unsupported redirect protocol ${JSON.stringify(u.protocol)}` })
    }
    const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, "")
    if (allowDomains && !allowDomains.includes("*") && !allowDomains.some((pat) => hostMatchesPattern(host, pat))) {
      throw new PluginPolicyError({
        message: redirected
          ? `plugin ${label} redirected to host "${host}", which is not allowed by plugin_policy.allow_domains (${JSON.stringify(allowDomains)})`
          : `plugin ${label} uses host "${host}", which is not allowed by plugin_policy.allow_domains (${JSON.stringify(allowDomains)})`,
      })
    }
    return host
  }
  let current: URL
  try {
    current = new URL(startUrl)
  } catch {
    throw new SbxError({ message: `invalid plugin tarball URL: ${JSON.stringify(startUrl)}` })
  }
  const visitedHosts: string[] = [checkHost(current, false)]
  const MAX_REDIRECTS = 10
  for (let hops = 0; hops <= MAX_REDIRECTS; hops++) {
    const res = await fetch(current.toString(), { redirect: "manual" })
    if (res.status >= 300 && res.status < 400) {
      const loc = res.headers.get("location")
      if (!loc) throw new SbxError({ message: `could not download plugin ${label}: HTTP ${res.status} without Location header` })
      if (hops === MAX_REDIRECTS) throw new SbxError({ message: `could not download plugin ${label}: too many redirects` })
      let next: URL
      try {
        next = new URL(loc, current)
      } catch {
        throw new SbxError({ message: `could not download plugin ${label}: invalid redirect URL ${JSON.stringify(loc)}` })
      }
      const nextHost = checkHost(next, true)
      if (!visitedHosts.includes(nextHost)) visitedHosts.push(nextHost)
      current = next
      continue
    }
    if (!res.ok) throw new SbxError({ message: `could not download plugin ${label}: HTTP ${res.status} ${res.statusText}` })
    return { bytes: Buffer.from(await res.arrayBuffer()), fetchedHosts: visitedHosts }
  }
  throw new SbxError({ message: `could not download plugin ${label}: too many redirects` })
}

const commitStaging = (staging: string, dest: string) => {
  rmSync(dest, { recursive: true, force: true })
  mkdirSync(dirname(dest), { recursive: true })
  renameSync(staging, dest)
}

/** Fetch/install a plugin source into the cache (if remote) and return its metadata + manifest + entry file. */
export const installPluginPackage = async (
  parsed: ParsedPluginSource,
  options: { readonly refresh?: boolean; readonly say?: (message: string) => void; readonly allowDomains?: ReadonlyArray<string> } = {},
): Promise<InstalledPluginMeta> => {
  const log = options.say ?? say

  if (parsed.kind === "local") {
    const { entry, manifest } = resolvePluginPackage(parsed.path, parsed.subpath, parsed.raw)
    return {
      kind: "local",
      source: parsed.raw,
      cacheDir: parsed.path,
      entry,
      manifest,
      version: manifest.version,
      description: manifest.description,
    }
  }

  const dest = diskCacheDir(parsed)
  return withDestLock(dest, async () => {
    const metaPath = join(dest, META_FILE)
    let previousSubpaths: ReadonlyArray<string> = []
    if (existsSync(metaPath)) {
      try {
        const prev = JSON.parse(readFileSync(metaPath, "utf8")) as InstalledPluginMeta
        previousSubpaths = prev.installedSubpaths ?? []
        if (!options.refresh) {
          assertCachedHostsAllowed(prev, parsed.raw, options.allowDomains)
          const packageRoot = parsed.kind === "npm" ? join(dest, "node_modules", parsed.pkg) : dest
          // For monorepo/shared cache hits on a new subpath, ensure that subpath's dependencies are installed too.
          const subKey = parsed.subpath ?? ""
          if ((parsed.kind === "git" || parsed.kind === "tarball") && subKey && !previousSubpaths.includes(subKey)) {
            installPackageDepsForSubpath(dest, subKey, parsed.raw)
            const updatedMeta: InstalledPluginMeta = {
              ...prev,
              installedSubpaths: [...new Set([...previousSubpaths, subKey])],
            }
            writeFileSync(metaPath, JSON.stringify(updatedMeta, null, 2) + "\n")
          }
          const { entry, manifest } = resolvePluginPackage(packageRoot, parsed.subpath, parsed.raw)
          if (existsSync(entry)) {
            return {
              ...prev,
              entry,
              manifest,
              version: manifest.version,
              description: manifest.description,
            }
          }
        }
      } catch (cause) {
        if (cause instanceof PluginPolicyError) throw cause
        // If the cached package itself has a manifest error (missing/invalid sbx-plugin.toml), surface it instead of re-fetching blindly.
        if (!options.refresh && cause instanceof SbxError && existsSync(dest)) throw cause
      }
    }

    mkdirSync(pluginsCacheDir(), { recursive: true })
    const token = `${process.pid}-${randomBytes(4).toString("hex")}`
    const staging = `${dest}.tmp-${token}`
    const extractDir = `${dest}.extract-${token}`
    mkdirSync(staging, { recursive: true })

    /** Install deps for the requested subpath plus any previously installed sibling subpaths that still exist in staging. */
    const installAllSubpathDeps = (): string[] => {
      const currentSub = parsed.subpath ?? ""
      installPackageDepsForSubpath(staging, parsed.subpath, parsed.raw)
      const kept = new Set<string>([currentSub])
      for (const prevSub of previousSubpaths) {
        if (!prevSub || prevSub === currentSub) continue
        try {
          installPackageDepsForSubpath(staging, prevSub, parsed.raw)
          kept.add(prevSub)
        } catch {
          // Sibling subpath may have been removed upstream; drop it from installedSubpaths.
        }
      }
      return [...kept]
    }

    try {
      if (parsed.kind === "git") {
        log(`fetching plugin ${parsed.raw}`)
        const gitEnv = { ...process.env, GIT_TERMINAL_PROMPT: "0" }
        const runGit = (...args: string[]) => spawnSync("git", args, { encoding: "utf8", env: gitEnv })
        const restrictRedirects = Boolean(options.allowDomains && !options.allowDomains.includes("*"))
        const cloned = runGit(
          "clone",
          "--quiet",
          ...(restrictRedirects ? ["-c", "http.followRedirects=false"] : []),
          "--",
          parsed.url,
          staging,
        )
        if (cloned.status !== 0) {
          const detail = (cloned.stderr || cloned.stdout || "").trim().split("\n").pop() ?? `exit ${cloned.status}`
          throw new SbxError({ message: `could not clone plugin ${parsed.raw}: ${detail}` })
        }
        if (parsed.ref) {
          const checkedRef = safeGitRef(parsed.ref, `plugin ${parsed.raw}`)!
          const checkedOut = runGit("-C", staging, "checkout", "--quiet", "--detach", checkedRef)
          if (checkedOut.status !== 0) {
            const detail = (checkedOut.stderr || checkedOut.stdout || "").trim().split("\n").pop() ?? `exit ${checkedOut.status}`
            throw new SbxError({ message: `could not checkout ref "${checkedRef}" of plugin ${parsed.raw}: ${detail}` })
          }
        }
        const head = runGit("-C", staging, "rev-parse", "HEAD")
        const commit = head.status === 0 ? head.stdout.trim() : undefined
        // Validate manifest BEFORE installing dependencies so non-plugin repos fail fast without running `bun install`.
        const { entry: stagingEntry, manifest } = resolvePluginPackage(staging, parsed.subpath, parsed.raw)
        const installedSubpaths = installAllSubpathDeps()
        const entryRel = relative(realpathSync(staging), stagingEntry)
        const target = sourcePolicyTarget(parsed)
        const meta: InstalledPluginMeta = {
          kind: "git",
          source: parsed.raw,
          cacheDir: dest,
          entry: join(dest, entryRel),
          manifest,
          version: manifest.version,
          description: manifest.description,
          ...(commit ? { commit } : {}),
          ...(parsed.ref ? { ref: parsed.ref } : {}),
          ...(target.kind === "host" ? { fetchedHosts: [target.host] } : {}),
          installedSubpaths,
          installedAt: new Date().toISOString(),
        }
        writeFileSync(join(staging, META_FILE), JSON.stringify(meta, null, 2) + "\n")
        commitStaging(staging, dest)
        return meta
      }

      if (parsed.kind === "tarball") {
        log(`downloading plugin ${parsed.raw}`)
        const { bytes: rawBytes, fetchedHosts } = await fetchTarballWithPolicy(parsed.url, parsed.raw, options.allowDomains)
        const digest = createHash("sha256").update(rawBytes).digest("hex")
        mkdirSync(extractDir, { recursive: true })
        const archive = `${extractDir}.tgz`
        writeFileSync(archive, rawBytes)
        try {
          // Inspect archive members BEFORE extracting: refuse absolute paths, `..` traversal, symlinks, hardlinks, and device nodes.
          const list = spawnSync("tar", ["-tzf", archive], { encoding: "utf8" })
          if (list.status !== 0) {
            const detail = (list.stderr || list.stdout || "").trim().split("\n").pop() ?? `exit ${list.status}`
            throw new SbxError({ message: `could not read plugin archive ${parsed.raw}: ${detail}` })
          }
          for (const member of list.stdout.split("\n").map((s) => s.trim()).filter(Boolean)) {
            if (member.startsWith("/") || member.split("/").includes("..")) {
              throw new SbxError({ message: `plugin archive ${parsed.raw} contains unsafe path ${JSON.stringify(member)}` })
            }
          }
          const verbose = spawnSync("tar", ["-tvzf", archive], { encoding: "utf8" })
          if (verbose.status !== 0) {
            const detail = (verbose.stderr || verbose.stdout || "").trim().split("\n").pop() ?? `exit ${verbose.status}`
            throw new SbxError({ message: `could not inspect plugin archive ${parsed.raw}: ${detail}` })
          }
          for (const line of verbose.stdout.split("\n")) {
            if (!line.trim()) continue
            const typeChar = line[0]
            if (typeChar === "l" || typeChar === "h") {
              throw new SbxError({
                message: `plugin archive ${parsed.raw} contains ${typeChar === "l" ? "symlink" : "hardlink"} entry (${line.trim()}), which is refused`,
              })
            }
            if (typeChar !== "-" && typeChar !== "d") {
              throw new SbxError({ message: `plugin archive ${parsed.raw} contains unsupported archive entry (${line.trim()})` })
            }
          }
          const tar = spawnSync("tar", ["-xzf", archive, "-C", extractDir], { encoding: "utf8" })
          if (tar.status !== 0) {
            const detail = (tar.stderr || tar.stdout || "").trim().split("\n").pop() ?? `exit ${tar.status}`
            throw new SbxError({ message: `could not extract plugin archive ${parsed.raw}: ${detail}` })
          }
        } finally {
          rmSync(archive, { force: true })
        }
        // Unwrap single top-level directory (standard for npm/GitHub tarballs, e.g. `package/`).
        const topEntries = readdirSync(extractDir).filter((name) => name !== "." && name !== "..")
        const contentRoot =
          topEntries.length === 1 && lstatSync(join(extractDir, topEntries[0]!)).isDirectory()
            ? join(extractDir, topEntries[0]!)
            : extractDir
        assertExtractedTreeSafe(contentRoot, parsed.raw)
        for (const name of readdirSync(contentRoot)) {
          renameSync(join(contentRoot, name), join(staging, name))
        }
        const { entry: stagingEntry, manifest } = resolvePluginPackage(staging, parsed.subpath, parsed.raw)
        const installedSubpaths = installAllSubpathDeps()
        const entryRel = relative(realpathSync(staging), stagingEntry)
        const meta: InstalledPluginMeta = {
          kind: "tarball",
          source: parsed.raw,
          cacheDir: dest,
          entry: join(dest, entryRel),
          manifest,
          version: manifest.version,
          description: manifest.description,
          digest,
          fetchedHosts,
          installedSubpaths,
          installedAt: new Date().toISOString(),
        }
        writeFileSync(join(staging, META_FILE), JSON.stringify(meta, null, 2) + "\n")
        commitStaging(staging, dest)
        return meta
      }

      // npm package
      log(`installing plugin ${parsed.pkg}@${parsed.version}`)
      const bun = bunExecutable(`npm plugin ${parsed.raw}`)
      writeFileSync(
        join(staging, "package.json"),
        JSON.stringify({ name: "sbx-plugin-cache", private: true, dependencies: { [parsed.pkg]: parsed.version } }, null, 2) + "\n",
      )
      const installed = spawnSync(bun, ["install", "--production", "--silent"], { cwd: staging, encoding: "utf8" })
      if (installed.status !== 0) {
        const detail = (installed.stderr || installed.stdout || "").trim().split("\n").pop() ?? `exit ${installed.status}`
        throw new SbxError({ message: `could not install npm plugin ${parsed.raw}: ${detail}` })
      }
      const pkgDir = join(staging, "node_modules", parsed.pkg)
      const { entry: stagingEntry, manifest } = resolvePluginPackage(pkgDir, parsed.subpath, parsed.raw)
      const entryRel = relative(realpathSync(staging), stagingEntry)
      const meta: InstalledPluginMeta = {
        kind: "npm",
        source: parsed.raw,
        cacheDir: dest,
        entry: join(dest, entryRel),
        manifest,
        version: manifest.version,
        description: manifest.description,
        installedAt: new Date().toISOString(),
      }
      writeFileSync(join(staging, META_FILE), JSON.stringify(meta, null, 2) + "\n")
      commitStaging(staging, dest)
      return meta
    } catch (cause) {
      rmSync(staging, { recursive: true, force: true })
      throw cause
    } finally {
      rmSync(extractDir, { recursive: true, force: true })
    }
  })
}

// ---------------------------------------------------------------- module loading & instantiation

const camelCase = (name: string) => name.replace(/[-_.]+([A-Za-z0-9])/g, (_, ch: string) => ch.toUpperCase())

/** True when `value` looks like a valid `SandboxPlugin` object. */
export const isSandboxPlugin = (value: unknown): value is SandboxPlugin =>
  typeof value === "object" &&
  value !== null &&
  !Array.isArray(value) &&
  typeof (value as SandboxPlugin).id === "string" &&
  (value as SandboxPlugin).id.trim().length > 0 &&
  PLUGIN_KINDS.has((value as SandboxPlugin).kind)

const isCandidate = (value: unknown): boolean => typeof value === "function" || isSandboxPlugin(value)

/** Resolve the export to use from an imported plugin module, instantiate a `SandboxPlugin`, and verify `plugin.id === manifest.id`. */
export const resolvePluginFromModule = (
  mod: Record<string, unknown>,
  name: string,
  spec: ExternalPluginSpec,
  manifest?: PluginManifest,
): SandboxPlugin => {
  let candidate: unknown
  let exportUsed = ""
  const explicitExport = spec.export ?? manifest?.export

  if (explicitExport) {
    if (!(explicitExport in mod)) {
      const available = Object.keys(mod).filter((k) => k !== "__esModule")
      throw new SbxError({
        message: `plugin ${name} (${spec.source}): has no export "${explicitExport}" (available: ${available.join(", ") || "none"})`,
      })
    }
    candidate = mod[explicitExport]
    exportUsed = explicitExport
  } else {
    const preferred = [
      "default",
      ...(manifest ? [manifest.id, camelCase(manifest.id)] : []),
      name,
      camelCase(name),
      "plugin",
    ]
    for (const key of preferred) {
      if (key in mod && isCandidate(mod[key])) {
        candidate = mod[key]
        exportUsed = key
        break
      }
    }
    if (candidate === undefined) {
      const candidates = Object.entries(mod).filter(([k, v]) => k !== "__esModule" && isCandidate(v))
      if (candidates.length === 1) {
        exportUsed = candidates[0]![0]
        candidate = candidates[0]![1]
      } else if (candidates.length > 1) {
        throw new SbxError({
          message: `plugin ${name} (${spec.source}) exports several plugin candidates (${candidates.map(([k]) => k).join(", ")}): set export = "<name>" in ${PLUGIN_MANIFEST_FILE} or [plugins.${name}]`,
        })
      } else {
        const available = Object.keys(mod).filter((k) => k !== "__esModule")
        throw new SbxError({
          message: `plugin ${name} (${spec.source}) exports no SandboxPlugin or plugin factory (exports: ${available.join(", ") || "none"})`,
        })
      }
    }
  }

  let plugin: unknown
  if (typeof candidate === "function") {
    try {
      plugin = (candidate as (opts: Record<string, unknown>) => unknown)(spec.options ? structuredClone(spec.options) : {})
    } catch (cause) {
      const msg = cause instanceof Error ? cause.message : String(cause)
      throw new SbxError({ message: `plugin ${name}: ${msg}`, cause })
    }
    if (plugin && typeof (plugin as PromiseLike<unknown>).then === "function") {
      throw new SbxError({
        message: `plugin ${name} (${spec.source}, export "${exportUsed}") returned a Promise: a plugin factory must return a SandboxPlugin synchronously (do async work in hooks like register, guest, or ready)`,
      })
    }
  } else {
    if (spec.options && Object.keys(spec.options).length > 0) {
      throw new SbxError({
        message: `plugin ${name} (${spec.source}, export "${exportUsed}") is a static SandboxPlugin object and does not take options`,
      })
    }
    plugin = candidate
  }

  if (!isSandboxPlugin(plugin)) {
    throw new SbxError({
      message: `plugin ${name} (${spec.source}, export "${exportUsed}") did not return a valid SandboxPlugin (needs non-empty string id and kind in ${[...PLUGIN_KINDS].join(", ")})`,
    })
  }
  if (manifest && plugin.id !== manifest.id) {
    throw new SbxError({
      message: `plugin ${name} (${spec.source}): ${PLUGIN_MANIFEST_FILE} declares id "${manifest.id}", but the loaded plugin returned id "${plugin.id}"`,
    })
  }
  return asExternal(plugin)
}

/**
 * The plugin with its commands under `sbx external` (EXTERNAL): `acme auth` becomes `external acme
 * auth`, and so do the commands its UI actions name. A copy, with the plugin's own prototype, so
 * that the module's object (shared by every profile that loads it) is left as it is.
 */
export const asExternal = (plugin: SandboxPlugin): SandboxPlugin => {
  if (!plugin.commands?.length) return plugin
  const named = (name: string) => (isExternalCommand(name) ? name : `${EXTERNAL} ${name}`)
  const own = new Set(plugin.commands.map((c) => c.name))
  const descriptors = Object.getOwnPropertyDescriptors(plugin) as Record<string, PropertyDescriptor>
  descriptors.commands = { value: plugin.commands.map((c) => ({ ...c, name: named(c.name) })), enumerable: true, writable: false, configurable: true }
  if (plugin.ui?.actions?.length) {
    const ui = { ...plugin.ui, actions: plugin.ui.actions.map((a) => (typeof a?.command === "string" && own.has(a.command) ? { ...a, command: named(a.command) } : a)) }
    descriptors.ui = { value: ui, enumerable: true, writable: false, configurable: true }
  }
  return Object.create(Object.getPrototypeOf(plugin) as object | null, descriptors) as SandboxPlugin
}

/**
 * Install (if needed) and import one external plugin module, storing the result in the in-memory
 * preload cache so synchronous `profileInput()` can instantiate it.
 *
 * Policy checks (when `policy` is provided) run BEFORE any cache lookup, disk read, or network
 * request, so disallowed plugins are never fetched and never pollute the cache for other profiles.
 *
 * With `cachedOnly: true` (used by `sbx config check`), remote packages that are not already
 * cached on disk are NOT fetched or written — only their source syntax and policy are validated.
 */
export const preloadExternalPlugin = async (...given: Parameters<typeof fetchAndImport>): Promise<InstalledPluginMeta | null> => {
  const [spec, baseDir] = given
  const key = sourceCacheKey(parsePluginSource(spec.source, baseDir, spec.path))
  loadingNow.set(key, (loadingNow.get(key) ?? 0) + 1)
  try {
    return await fetchAndImport(...given)
  } finally {
    const left = loadingNow.get(key)! - 1
    if (left) loadingNow.set(key, left)
    else loadingNow.delete(key)
  }
}
/** What is being loaded, and by how many: a profile that has one of these is made again once it is there. */
const loadingNow = new Map<string, number>()

const fetchAndImport = async (
  spec: Pick<ExternalPluginSpec, "source" | "path">,
  baseDir: string,
  options: {
    readonly name?: string
    readonly policy?: PluginPolicy
    readonly refresh?: boolean
    readonly cachedOnly?: boolean
    readonly say?: (message: string) => void
  } = {},
): Promise<InstalledPluginMeta | null> => {
  const parsed = parsePluginSource(spec.source, baseDir, spec.path)
  if (options.policy) {
    assertPluginAllowed(options.policy, options.name ?? defaultPluginName(spec.source, spec.path), spec, parsed)
  }
  const key = sourceCacheKey(parsed)
  if (!options.refresh) {
    const existing = loadedCache.get(key)
    if (existing) {
      if (existing.state === "loaded") {
        assertCachedHostsAllowed(existing.meta, parsed.raw, options.policy?.allowDomains)
        return existing.meta
      }
      if (existing.state === "failed") throw new SbxError({ message: existing.error })
      if (existing.state === "uncached" && options.cachedOnly) return null
    }
  }

  if (options.cachedOnly && parsed.kind !== "local") {
    const cachedMeta = readCachedMeta(parsed)
    if (cachedMeta) assertCachedHostsAllowed(cachedMeta, parsed.raw, options.policy?.allowDomains)
    const dest = diskCacheDir(parsed)
    const packageRoot = parsed.kind === "npm" ? join(dest, "node_modules", parsed.pkg) : dest
    let resolvedPkg: { readonly entry: string; readonly manifest: PluginManifest } | undefined
    if (cachedMeta && existsSync(packageRoot)) {
      try {
        resolvedPkg = resolvePluginPackage(packageRoot, parsed.subpath, parsed.raw)
      } catch (cause) {
        const message = cause instanceof Error ? cause.message : String(cause)
        loadedCache.set(key, { state: "failed", error: message })
        throw cause instanceof SbxError ? cause : new SbxError({ message, cause })
      }
    }
    if (!cachedMeta || !resolvedPkg || !existsSync(resolvedPkg.entry)) {
      loadedCache.set(key, { state: "uncached", parsed })
      return null
    }
    try {
      ensureSelfPlugin()
      const mod = (await import(pathToFileURL(resolvedPkg.entry).href)) as Record<string, unknown>
      const meta: InstalledPluginMeta = {
        ...cachedMeta,
        entry: resolvedPkg.entry,
        manifest: resolvedPkg.manifest,
        version: resolvedPkg.manifest.version,
        description: resolvedPkg.manifest.description,
      }
      loadedCache.set(key, { state: "loaded", module: mod, meta })
      return meta
    } catch (cause) {
      const message = cause instanceof Error ? cause.message : String(cause)
      loadedCache.set(key, { state: "failed", error: message })
      throw cause instanceof SbxError ? cause : new SbxError({ message, cause })
    }
  }

  try {
    ensureSelfPlugin()
    const meta = await installPluginPackage(parsed, {
      refresh: options.refresh,
      say: options.say,
      allowDomains: options.policy?.allowDomains,
    })
    // Clear Bun's module cache for the plugin directory when explicitly refreshed or for local edits.
    if (options.refresh || parsed.kind === "local") {
      const rootPrefix = `${resolve(meta.cacheDir)}/`
      delete require.cache[meta.entry]
      for (const cachedPath of Object.keys(require.cache)) {
        if (cachedPath === meta.entry || cachedPath.startsWith(rootPrefix)) delete require.cache[cachedPath]
      }
    }
    const mod = (await import(pathToFileURL(meta.entry).href)) as Record<string, unknown>
    loadedCache.set(key, { state: "loaded", module: mod, meta })
    return meta
  } catch (cause) {
    const message = cause instanceof Error ? cause.message : String(cause)
    if (!(cause instanceof PluginPolicyError)) loadedCache.set(key, { state: "failed", error: message })
    throw cause instanceof SbxError ? cause : new SbxError({ message, cause })
  }
}

/**
 * Synchronously instantiate an external plugin that was preloaded during config loading.
 * Returns `null` when `allowUncached` is true and the plugin was only syntax-checked (`cachedOnly`).
 */
export const instantiatePreloadedPlugin = (
  name: string,
  spec: ExternalPluginSpec,
  baseDir: string,
  options: { readonly allowUncached?: boolean; readonly policy?: PluginPolicy } = {},
): SandboxPlugin | null => {
  const parsed = parsePluginSource(spec.source, baseDir, spec.path)
  if (options.policy) {
    assertPluginAllowed(options.policy, name, spec, parsed)
  }
  const key = sourceCacheKey(parsed)
  const cached = loadedCache.get(key)
  if (!cached) {
    if (options.allowUncached && parsed.kind !== "local") return null
    if (loadingNow.has(key)) throw new SbxError({ message: `plugin ${name} (${spec.source}) is still loading: the profile follows once it is there` })
    throw new SbxError({
      message: `plugin ${name} (${spec.source}) was not loaded yet: load the configuration through loadRoot() or preloadTomlPlugins()`,
    })
  }
  if (cached.state === "uncached") {
    if (options.allowUncached) return null
    throw new SbxError({
      message: `plugin ${name} (${spec.source}) is not cached yet: run a profile command or \`sbx plugin update ${name}\` to fetch it`,
    })
  }
  if (cached.state === "failed") throw new SbxError({ message: cached.error })
  assertCachedHostsAllowed(cached.meta, parsed.raw, options.policy?.allowDomains)
  return resolvePluginFromModule(cached.module, name, spec, cached.meta.manifest)
}

/**
 * Install, import, and instantiate one external plugin asynchronously (used by `sbx plugin add` and `update`).
 */
export const loadExternalPlugin = async (
  name: string,
  spec: ExternalPluginSpec,
  baseDir: string,
  options: { readonly policy?: PluginPolicy; readonly refresh?: boolean; readonly say?: (message: string) => void } = {},
): Promise<{ readonly plugin: SandboxPlugin; readonly meta: InstalledPluginMeta }> => {
  const meta = await preloadExternalPlugin(spec, baseDir, { ...options, name })
  if (!meta) throw new SbxError({ message: `plugin ${name} (${spec.source}) could not be loaded` })
  const plugin = instantiatePreloadedPlugin(name, spec, baseDir, { policy: options.policy })
  if (!plugin) throw new SbxError({ message: `plugin ${name} (${spec.source}) could not be instantiated` })
  return { plugin, meta }
}

/** Clear the in-memory preloaded module cache (for tests). */
export const clearExternalPluginCache = () => {
  loadedCache.clear()
}

// ---------------------------------------------------------------- local paths for repo trust (linkIn & contentHash)

const normalizePluginLayer = (plugins: unknown): Record<string, Record<string, unknown>> => {
  if (!isPlainTable(plugins)) return {}
  const out: Record<string, Record<string, unknown>> = {}
  for (const [name, raw] of Object.entries(plugins)) {
    if (typeof raw === "string") out[name] = { source: raw, enabled: true }
    else if (raw === false) out[name] = { enabled: false }
    else if (isPlainTable(raw)) out[name] = { ...raw }
  }
  return out
}

/** Resolve all enabled local plugin targets referenced by a parsed `.sbxctl/config.toml` (after merging defaults + profiles). */
const localPluginTargetsInToml = (parsed: Record<string, any>, baseDir: string, repoRoot: string): string[] => {
  const defaults = normalizePluginLayer(parsed.defaults?.plugins)
  const mergedTables: Array<Record<string, Record<string, unknown>>> = [defaults]
  if (isPlainTable(parsed.profiles)) {
    for (const profile of Object.values(parsed.profiles)) {
      if (!isPlainTable(profile)) continue
      const own = normalizePluginLayer(profile.plugins)
      const combined: Record<string, Record<string, unknown>> = {}
      for (const name of new Set([...Object.keys(defaults), ...Object.keys(own)])) {
        combined[name] = { ...(defaults[name] ?? {}), ...(own[name] ?? {}) }
      }
      mergedTables.push(combined)
    }
  }
  const targets = new Set<string>()
  for (const table of mergedTables) {
    for (const cfg of Object.values(table)) {
      if (cfg.enabled === false) continue
      if (typeof cfg.source !== "string" || !cfg.source.trim()) continue
      const extraPath = typeof cfg.path === "string" ? cfg.path : undefined
      let spec: ParsedPluginSource
      try {
        spec = parsePluginSource(cfg.source, baseDir, extraPath)
      } catch {
        continue
      }
      if (spec.kind !== "local") continue
      let target = spec.subpath ? resolve(spec.path, spec.subpath) : resolve(spec.path)
      if (basename(target) === PLUGIN_MANIFEST_FILE) target = dirname(target)
      const rel = relative(repoRoot, target)
      if (!rel.startsWith("..") && !isAbsolute(rel)) targets.add(target)
    }
  }
  return [...targets].sort()
}

/**
 * First symlink found at or under any local plugin path referenced by a repo's `.sbxctl/config.toml`.
 * Used by `linkIn()` in `repo.ts` so symlinked local plugins are refused just like symlinks in `.sbxctl/`.
 */
export const localPluginSymlinkInToml = (parsed: Record<string, any>, baseDir: string, repoRoot: string): string | null => {
  const walk = (at: string): string | null => {
    if (!existsSync(at)) {
      try {
        if (lstatSync(at).isSymbolicLink()) return at
      } catch {}
      return null
    }
    const stat = lstatSync(at)
    if (stat.isSymbolicLink()) return at
    if (stat.isDirectory()) {
      for (const entry of readdirSync(at).sort()) {
        if (entry === ".git" || entry === "node_modules") continue
        const found = walk(join(at, entry))
        if (found) return found
      }
    }
    return null
  }
  for (const target of localPluginTargetsInToml(parsed, baseDir, repoRoot)) {
    const found = walk(target)
    if (found) return found
  }
  return null
}

/**
 * Regular files (and missing target placeholders) referenced by local plugin sources in a repo's
 * `.sbxctl/config.toml`, for `repo.ts`'s `contentHash` (never returns directories or symlinks).
 */
export const localPluginPathsInToml = (parsed: Record<string, any>, baseDir: string, repoRoot: string): string[] => {
  const found = new Set<string>()
  const walk = (at: string) => {
    if (!existsSync(at)) {
      found.add(at)
      return
    }
    const stat = lstatSync(at)
    if (stat.isSymbolicLink()) return
    if (stat.isFile()) {
      found.add(at)
      return
    }
    if (stat.isDirectory()) {
      for (const entry of readdirSync(at).sort()) {
        if (entry === ".git" || entry === "node_modules") continue
        walk(join(at, entry))
      }
    }
  }
  for (const target of localPluginTargetsInToml(parsed, baseDir, repoRoot)) walk(target)
  return [...found].filter((p) => !relative(repoRoot, p).startsWith("..")).sort()
}
