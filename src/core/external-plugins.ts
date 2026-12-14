/**
 * External plugins loaded from a source link — like Python packages (`pip` / `uv`) for sbxctl.
 *
 * A profile in `config.toml` declares external plugins under `[profiles.<name>.plugins.<plugin>]`
 * (or `[defaults.plugins.<plugin>]`), pointing at a source link:
 *
 *   - git repository: `https://github.com/org/repo`, `https://github.com/org/repo#v1`,
 *     `git+https://github.com/org/repo.git@v1#subdirectory=plugins/foo`, `github:org/repo#ref`,
 *     `org/repo#ref`, `git@github.com:org/repo.git`, `https://github.com/org/repo/tree/main/sub`
 *   - npm package: `npm:sbxctl-plugin-foo@^1.0.0`, `@acme/sbx-plugin`, `sbxctl-plugin-foo`
 *   - direct URL: `https://example.com/my-plugin.ts`, `https://example.com/my-plugin.tar.gz`
 *   - local path: `./plugins/dotfiles`, `../my-plugin/index.ts`, `/abs/path`, `~/plugins/foo`, `file:///...`
 *
 * Remote sources are fetched once into `<stateDir>/plugins/<hash>` (or `SBX_PLUGINS_DIR`), with
 * their own `package.json` dependencies installed if any. Local paths are imported directly from
 * disk (editable). `import ... from "sbxctl"` inside any external plugin resolves to the running
 * sbxctl via `ensureSelfPlugin()`.
 */
import { createHash, randomBytes } from "node:crypto"
import { spawnSync } from "node:child_process"
import { existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, realpathSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs"
import { basename, dirname, extname, isAbsolute, join, relative, resolve } from "node:path"
import { fileURLToPath, pathToFileURL } from "node:url"
import { COMPILED } from "./build.ts"
import { expandHome, say, STATE_DIR } from "./host.ts"
import type { PluginKind, SandboxPlugin } from "./plugin.ts"
import { SbxError } from "./provider.ts"

export const PLUGIN_DECL_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
export const PLUGIN_DECL_KEYS = ["source", "enabled", "path", "export", "options"] as const
const PLUGIN_KINDS: ReadonlySet<string> = new Set<PluginKind>(["network", "credential", "harness", "client", "tool", "core"])
const MODULE_EXTS = [".ts", ".tsx", ".mts", ".js", ".mjs", ".cjs"]
const ENTRY_CANDIDATES = ["index.ts", "src/index.ts", "plugin.ts", "index.js", "src/index.js", "index.mjs"]
const GIT_HOSTS = new Set(["github.com", "gitlab.com", "bitbucket.org", "codeberg.org", "sr.ht"])

/** One `[plugins.<name>]` declaration as read from `config.toml` (after shorthand normalization). */
export interface ExternalPluginSpec {
  readonly source: string
  readonly enabled?: boolean
  readonly path?: string
  readonly export?: string
  readonly options?: Readonly<Record<string, unknown>>
}

export type ParsedPluginSource =
  | { readonly kind: "local"; readonly raw: string; readonly path: string; readonly subpath?: string }
  | { readonly kind: "git"; readonly raw: string; readonly url: string; readonly ref?: string; readonly subpath?: string }
  | { readonly kind: "url"; readonly raw: string; readonly url: string; readonly ext: string }
  | { readonly kind: "tarball"; readonly raw: string; readonly url: string; readonly subpath?: string }
  | { readonly kind: "npm"; readonly raw: string; readonly pkg: string; readonly version: string; readonly subpath?: string }

/** Metadata stored alongside a cached remote plugin (`.sbx-plugin.json`). */
export interface InstalledPluginMeta {
  readonly kind: ParsedPluginSource["kind"]
  readonly source: string
  readonly cacheDir: string
  readonly entry: string
  readonly commit?: string
  readonly ref?: string
  readonly version?: string
  /** SHA-256 content digest for `url` and `tarball` sources (used to detect updates). */
  readonly digest?: string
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
  return { kind: "git", raw, url, ...(ref ? { ref } : {}), ...(parsedFrag.subpath ? { subpath: parsedFrag.subpath } : {}) }
}

/** Parse an npm package specifier (`pkg`, `pkg@1.0.0`, `@scope/pkg`, `@scope/pkg@^2`). */
const parseNpmSpec = (raw: string, spec: string): ParsedPluginSource => {
  const hashAt = spec.indexOf("#")
  const main = hashAt < 0 ? spec : spec.slice(0, hashAt)
  const subpath = hashAt < 0 ? undefined : safeSubpath(spec.slice(hashAt + 1), "plugin source")
  let pkg = main
  let version = "latest"
  if (main.startsWith("@")) {
    const slash = main.indexOf("/")
    if (slash < 2 || slash === main.length - 1) throw new SbxError({ message: `invalid npm plugin package: ${JSON.stringify(raw)}` })
    const verAt = main.indexOf("@", slash + 1)
    if (verAt > slash + 1) {
      pkg = main.slice(0, verAt)
      version = main.slice(verAt + 1) || "latest"
    }
  } else {
    const verAt = main.indexOf("@")
    if (verAt > 0) {
      pkg = main.slice(0, verAt)
      version = main.slice(verAt + 1) || "latest"
    }
  }
  if (!/^(@[a-z0-9-~][a-z0-9-._~]*\/)?[a-z0-9-~][a-z0-9-._~]*$/i.test(pkg)) {
    throw new SbxError({ message: `invalid npm plugin package name: ${JSON.stringify(raw)}` })
  }
  return { kind: "npm", raw, pkg, version, ...(subpath ? { subpath } : {}) }
}

/**
 * Parse a plugin source link into its kind and normalized fields.
 * Local relative paths are resolved against `baseDir` (the config file's directory, or cwd).
 */
export const parsePluginSource = (rawInput: string, baseDir: string = process.cwd(), extraPath?: string): ParsedPluginSource => {
  const raw = rawInput.trim()
  if (isUnsafeSource(raw)) {
    throw new SbxError({ message: `plugin source must be a git URL, owner/repo, npm package, URL, or local path, not ${JSON.stringify(rawInput)}` })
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

  // HTTP(S) URLs: GitHub tree/blob links, tarballs, direct module files, or git repos
  if (raw.startsWith("https://") || raw.startsWith("http://")) {
    let u: URL
    try {
      u = new URL(raw)
    } catch {
      throw new SbxError({ message: `invalid URL for plugin source: ${JSON.stringify(raw)}` })
    }
    const pathname = u.pathname
    // GitHub browser link: https://github.com/owner/repo/tree/<ref>/<subpath> or /blob/<ref>/<file>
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
    // Direct module file URL (.ts / .js / .mjs) — EXCEPT two-segment repo roots on git hosts
    // such as `https://github.com/org/foo.js`, which are git repositories.
    const pathSegments = pathname.split("/").filter(Boolean)
    const isGitHostRepoRoot = GIT_HOSTS.has(u.hostname.toLowerCase()) && pathSegments.length === 2
    const ext = extname(pathname).toLowerCase()
    if (!isGitHostRepoRoot && MODULE_EXTS.includes(ext)) {
      if (extra) throw new SbxError({ message: `plugin source ${JSON.stringify(raw)} is a single file and does not take path = ${JSON.stringify(extra)}` })
      return { kind: "url", raw, url: raw, ext }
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
    candidate = basename(target, extname(target))
    if (candidate === "index" || candidate === "plugin") candidate = basename(dirname(target))
  } else if (parsed.kind === "git") {
    if (parsed.subpath) {
      candidate = basename(parsed.subpath, extname(parsed.subpath))
      if (candidate === "index" || candidate === "plugin") candidate = basename(dirname(parsed.subpath))
    } else {
      const last = parsed.url.replace(/\/+$/, "").split("/").pop()?.split(":").pop() ?? "plugin"
      candidate = last.endsWith(".git") ? last.slice(0, -4) : last
    }
  } else if (parsed.kind === "npm") {
    candidate = parsed.pkg.includes("/") ? parsed.pkg.split("/").pop()! : parsed.pkg
  } else if (parsed.kind === "url") {
    candidate = basename(new URL(parsed.url).pathname, parsed.ext)
  } else if (parsed.kind === "tarball") {
    candidate = basename(new URL(parsed.url).pathname).replace(/\.(tar\.gz|tgz)$/, "")
  }
  return sanitizeSlug(candidate)
}

// ---------------------------------------------------------------- cache key & entry resolution

/** Stable cache key for one resolved plugin source (used in memory). */
export const sourceCacheKey = (parsed: ParsedPluginSource): string => {
  switch (parsed.kind) {
    case "local":
      return `local:${resolve(parsed.path)}${parsed.subpath ? `#${parsed.subpath}` : ""}`
    case "git":
      return `git:${parsed.url}#${parsed.ref ?? ""}${parsed.subpath ? `::${parsed.subpath}` : ""}`
    case "url":
      return `url:${parsed.url}`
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
  } else if (parsed.kind === "url") {
    identity = `url:${parsed.url}`
    slugBase = basename(new URL(parsed.url).pathname, parsed.ext)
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

/** Resolve the entry TypeScript/JavaScript file inside a plugin directory (or return a direct file), guarding against path & symlink escapes. */
export const resolveEntryFile = (rootDir: string, subpath?: string, label = rootDir): string => {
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
  if (statSync(target).isFile()) return realpathSync(target)

  const checkedCandidate = (relPath: string, sourceField: string): string | undefined => {
    const full = resolve(target, relPath)
    const lexRel = relative(absRoot, full)
    if (lexRel.startsWith("..") || isAbsolute(lexRel)) {
      throw new SbxError({ message: `${label}: package.json ${sourceField} (${JSON.stringify(relPath)}) escapes the plugin package directory` })
    }
    if (!existsSync(full)) return undefined
    if (!isInsideRealDir(realRoot, full)) {
      throw new SbxError({ message: `${label}: package.json ${sourceField} (${JSON.stringify(relPath)}) escapes the plugin package directory via symlink` })
    }
    return statSync(full).isFile() ? realpathSync(full) : undefined
  }

  // Check package.json in the directory.
  const pkgFile = join(target, "package.json")
  if (existsSync(pkgFile)) {
    let pkg: Record<string, any>
    try {
      pkg = JSON.parse(readFileSync(pkgFile, "utf8")) as Record<string, any>
    } catch (cause) {
      throw new SbxError({ message: `${label}: invalid package.json: ${cause instanceof Error ? cause.message : String(cause)}` })
    }
    const pick = (candidate: unknown): string | undefined => {
      if (typeof candidate === "string") return candidate
      if (candidate && typeof candidate === "object" && !Array.isArray(candidate)) {
        const obj = candidate as Record<string, unknown>
        for (const cond of ["bun", "import", "default", "module", "require"]) {
          const found = pick(obj[cond])
          if (found) return found
        }
      }
      return undefined
    }
    const declared: Array<[string, string | undefined]> = [
      ["sbxctl.plugin", pick(pkg.sbxctl?.plugin)],
      ["exports", typeof pkg.exports === "string" ? pkg.exports : pick(pkg.exports?.["."])],
      ["module", pick(pkg.module)],
      ["main", pick(pkg.main)],
    ]
    for (const [field, relPath] of declared) {
      if (!relPath) continue
      const found = checkedCandidate(relPath, field)
      if (found) return found
    }
  }

  for (const candidate of ENTRY_CANDIDATES) {
    const full = join(target, candidate)
    if (!existsSync(full)) continue
    if (!isInsideRealDir(realRoot, full)) {
      throw new SbxError({ message: `${label}: entry file ${candidate} escapes the plugin package directory via symlink` })
    }
    if (statSync(full).isFile()) return realpathSync(full)
  }
  throw new SbxError({
    message: `${label}: could not find an entry file in ${target} (checked package.json and ${ENTRY_CANDIDATES.join(", ")})`,
  })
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
  let pkg: Record<string, any>
  try {
    pkg = JSON.parse(readFileSync(pkgFile, "utf8")) as Record<string, any>
  } catch {
    return
  }
  const deps = pkg.dependencies && typeof pkg.dependencies === "object" ? { ...(pkg.dependencies as Record<string, unknown>) } : {}
  const hasSbxctl = "sbxctl" in deps
  delete deps.sbxctl
  if (Object.keys(deps).length === 0) return
  if (hasSbxctl) {
    writeFileSync(pkgFile, JSON.stringify({ ...pkg, dependencies: deps }, null, 2) + "\n")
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

const commitStaging = (staging: string, dest: string) => {
  rmSync(dest, { recursive: true, force: true })
  mkdirSync(dirname(dest), { recursive: true })
  renameSync(staging, dest)
}

/** Fetch/install a plugin source into the cache (if remote) and return its metadata + entry file. */
export const installPluginPackage = async (
  parsed: ParsedPluginSource,
  options: { readonly refresh?: boolean; readonly say?: (message: string) => void } = {},
): Promise<InstalledPluginMeta> => {
  const log = options.say ?? say

  if (parsed.kind === "local") {
    const entry = resolveEntryFile(parsed.path, parsed.subpath, parsed.raw)
    let version: string | undefined
    const pkgDir = statSync(parsed.path).isDirectory() ? parsed.path : dirname(parsed.path)
    const pkgFile = join(pkgDir, "package.json")
    if (existsSync(pkgFile)) {
      try {
        const pkg = JSON.parse(readFileSync(pkgFile, "utf8")) as { version?: unknown }
        if (typeof pkg.version === "string") version = pkg.version
      } catch {}
    }
    return { kind: "local", source: parsed.raw, cacheDir: parsed.path, entry, ...(version ? { version } : {}) }
  }

  const dest = diskCacheDir(parsed)
  return withDestLock(dest, async () => {
    const metaPath = join(dest, META_FILE)
    if (!options.refresh && existsSync(metaPath)) {
      try {
        const existing = JSON.parse(readFileSync(metaPath, "utf8")) as InstalledPluginMeta
        const packageRoot = parsed.kind === "npm" ? join(dest, "node_modules", parsed.pkg) : dest
        // For monorepo/shared cache hits on a new subpath, ensure that subpath's dependencies are installed too.
        const subKey = parsed.kind === "url" ? "" : (parsed.subpath ?? "")
        if ((parsed.kind === "git" || parsed.kind === "tarball") && subKey && !(existing.installedSubpaths ?? []).includes(subKey)) {
          installPackageDepsForSubpath(dest, subKey, parsed.raw)
          const updatedMeta: InstalledPluginMeta = {
            ...existing,
            installedSubpaths: [...new Set([...(existing.installedSubpaths ?? []), subKey])],
          }
          writeFileSync(metaPath, JSON.stringify(updatedMeta, null, 2) + "\n")
        }
        const entry = parsed.kind === "url" ? existing.entry : resolveEntryFile(packageRoot, parsed.subpath, parsed.raw)
        if (existsSync(entry)) return { ...existing, entry }
      } catch {
        // Cache metadata corrupt; re-fetch cleanly.
      }
    }

    mkdirSync(pluginsCacheDir(), { recursive: true })
    const token = `${process.pid}-${randomBytes(4).toString("hex")}`
    const staging = `${dest}.tmp-${token}`
    const extractDir = `${dest}.extract-${token}`
    mkdirSync(staging, { recursive: true })

    try {
      if (parsed.kind === "git") {
        log(`fetching plugin ${parsed.raw}`)
        const gitEnv = { ...process.env, GIT_TERMINAL_PROMPT: "0" }
        const runGit = (...args: string[]) => spawnSync("git", args, { encoding: "utf8", env: gitEnv })
        const cloned = runGit("clone", "--quiet", "--", parsed.url, staging)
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
        installPackageDepsForSubpath(staging, parsed.subpath, parsed.raw)
        const stagingEntry = resolveEntryFile(staging, parsed.subpath, parsed.raw)
        const entryRel = relative(realpathSync(staging), stagingEntry)
        const meta: InstalledPluginMeta = {
          kind: "git",
          source: parsed.raw,
          cacheDir: dest,
          entry: join(dest, entryRel),
          ...(commit ? { commit } : {}),
          ...(parsed.ref ? { ref: parsed.ref } : {}),
          installedSubpaths: [parsed.subpath ?? ""],
          installedAt: new Date().toISOString(),
        }
        writeFileSync(join(staging, META_FILE), JSON.stringify(meta, null, 2) + "\n")
        commitStaging(staging, dest)
        return meta
      }

      if (parsed.kind === "url") {
        log(`downloading plugin ${parsed.raw}`)
        const res = await fetch(parsed.url)
        if (!res.ok) throw new SbxError({ message: `could not download plugin ${parsed.raw}: HTTP ${res.status} ${res.statusText}` })
        const content = await res.text()
        const digest = createHash("sha256").update(content).digest("hex")
        const fileName = `plugin${parsed.ext}`
        writeFileSync(join(staging, fileName), content)
        const meta: InstalledPluginMeta = {
          kind: "url",
          source: parsed.raw,
          cacheDir: dest,
          entry: join(dest, fileName),
          digest,
          installedAt: new Date().toISOString(),
        }
        writeFileSync(join(staging, META_FILE), JSON.stringify(meta, null, 2) + "\n")
        commitStaging(staging, dest)
        return meta
      }

      if (parsed.kind === "tarball") {
        log(`downloading plugin ${parsed.raw}`)
        const res = await fetch(parsed.url)
        if (!res.ok) throw new SbxError({ message: `could not download plugin ${parsed.raw}: HTTP ${res.status} ${res.statusText}` })
        const rawBytes = Buffer.from(await res.arrayBuffer())
        const digest = createHash("sha256").update(rawBytes).digest("hex")
        mkdirSync(extractDir, { recursive: true })
        const archive = `${extractDir}.tgz`
        writeFileSync(archive, rawBytes)
        try {
          // Inspect archive members before extracting to refuse absolute or `..` paths.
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
        installPackageDepsForSubpath(staging, parsed.subpath, parsed.raw)
        const stagingEntry = resolveEntryFile(staging, parsed.subpath, parsed.raw)
        const entryRel = relative(realpathSync(staging), stagingEntry)
        const meta: InstalledPluginMeta = {
          kind: "tarball",
          source: parsed.raw,
          cacheDir: dest,
          entry: join(dest, entryRel),
          digest,
          installedSubpaths: [parsed.subpath ?? ""],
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
      let version: string | undefined
      const pkgJson = join(pkgDir, "package.json")
      if (existsSync(pkgJson)) {
        try {
          const parsedPkg = JSON.parse(readFileSync(pkgJson, "utf8")) as { version?: unknown }
          if (typeof parsedPkg.version === "string") version = parsedPkg.version
        } catch {}
      }
      const stagingEntry = resolveEntryFile(pkgDir, parsed.subpath, parsed.raw)
      const entryRel = relative(realpathSync(staging), stagingEntry)
      const meta: InstalledPluginMeta = {
        kind: "npm",
        source: parsed.raw,
        cacheDir: dest,
        entry: join(dest, entryRel),
        ...(version ? { version } : {}),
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

/** Resolve the export to use from an imported plugin module, then instantiate a `SandboxPlugin`. */
export const resolvePluginFromModule = (
  mod: Record<string, unknown>,
  name: string,
  spec: ExternalPluginSpec,
): SandboxPlugin => {
  let candidate: unknown
  let exportUsed = ""

  if (spec.export) {
    if (!(spec.export in mod)) {
      const available = Object.keys(mod).filter((k) => k !== "__esModule")
      throw new SbxError({
        message: `plugin ${name} (${spec.source}): has no export "${spec.export}" (available: ${available.join(", ") || "none"})`,
      })
    }
    candidate = mod[spec.export]
    exportUsed = spec.export
  } else {
    const preferred = ["default", name, camelCase(name), "plugin"]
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
          message: `plugin ${name} (${spec.source}) exports several plugin candidates (${candidates.map(([k]) => k).join(", ")}): set export = "<name>" in [plugins.${name}]`,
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
  return plugin
}

/**
 * Install (if needed) and import one external plugin module, storing the result in the in-memory
 * preload cache so synchronous `profileInput()` can instantiate it.
 *
 * With `cachedOnly: true` (used by `sbx config check`), remote packages that are not already
 * cached on disk are NOT fetched or written — only their source syntax is validated.
 */
export const preloadExternalPlugin = async (
  spec: Pick<ExternalPluginSpec, "source" | "path">,
  baseDir: string,
  options: { readonly refresh?: boolean; readonly cachedOnly?: boolean; readonly say?: (message: string) => void } = {},
): Promise<InstalledPluginMeta | null> => {
  const parsed = parsePluginSource(spec.source, baseDir, spec.path)
  const key = sourceCacheKey(parsed)
  if (!options.refresh) {
    const existing = loadedCache.get(key)
    if (existing) {
      if (existing.state === "loaded") return existing.meta
      if (existing.state === "failed") throw new SbxError({ message: existing.error })
      if (existing.state === "uncached" && options.cachedOnly) return null
    }
  }

  if (options.cachedOnly && parsed.kind !== "local") {
    const cachedMeta = readCachedMeta(parsed)
    const dest = diskCacheDir(parsed)
    const packageRoot = parsed.kind === "npm" ? join(dest, "node_modules", parsed.pkg) : dest
    let entry: string | undefined
    if (cachedMeta) {
      try {
        entry = parsed.kind === "url" ? cachedMeta.entry : resolveEntryFile(packageRoot, parsed.subpath, parsed.raw)
      } catch {
        entry = undefined
      }
    }
    if (!cachedMeta || !entry || !existsSync(entry)) {
      loadedCache.set(key, { state: "uncached", parsed })
      return null
    }
    try {
      ensureSelfPlugin()
      const mod = (await import(pathToFileURL(entry).href)) as Record<string, unknown>
      const meta: InstalledPluginMeta = { ...cachedMeta, entry }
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
    const meta = await installPluginPackage(parsed, options)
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
    loadedCache.set(key, { state: "failed", error: message })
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
  options: { readonly allowUncached?: boolean } = {},
): SandboxPlugin | null => {
  const parsed = parsePluginSource(spec.source, baseDir, spec.path)
  const key = sourceCacheKey(parsed)
  const cached = loadedCache.get(key)
  if (!cached) {
    if (options.allowUncached && parsed.kind !== "local") return null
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
  return resolvePluginFromModule(cached.module, name, spec)
}

/**
 * Install, import, and instantiate one external plugin asynchronously (used by `sbx plugin add` and `update`).
 */
export const loadExternalPlugin = async (
  name: string,
  spec: ExternalPluginSpec,
  baseDir: string,
  options: { readonly refresh?: boolean; readonly say?: (message: string) => void } = {},
): Promise<{ readonly plugin: SandboxPlugin; readonly meta: InstalledPluginMeta }> => {
  const meta = await preloadExternalPlugin(spec, baseDir, options)
  if (!meta) throw new SbxError({ message: `plugin ${name} (${spec.source}) could not be loaded` })
  const plugin = instantiatePreloadedPlugin(name, spec, baseDir)
  if (!plugin) throw new SbxError({ message: `plugin ${name} (${spec.source}) could not be instantiated` })
  return { plugin, meta }
}

/** Clear the in-memory preloaded module cache (for tests). */
export const clearExternalPluginCache = () => {
  loadedCache.clear()
}

// ---------------------------------------------------------------- local paths for repo trust (linkIn & contentHash)

const isPlainTable = (v: unknown): v is Record<string, any> => typeof v === "object" && v !== null && !Array.isArray(v)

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
      const target = spec.subpath ? resolve(spec.path, spec.subpath) : resolve(spec.path)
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
      // A broken symlink has existsSync(at) === false, so check lstatSync too.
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
