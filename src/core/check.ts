/**
 * `sbx config path` and `sbx config check`: where the configuration is, and whether it says what
 * its author meant. Nothing here talks to a provider or changes a file, so it is what to run
 * after every edit of a config, by hand or by an agent, before anything is made from it.
 *
 * A `config.toml` is layered onto defaults, so a setting sbx does not know (a typo, a key of
 * another version) would otherwise pass in silence and simply do nothing. `check` names those,
 * and the profiles that do not resolve.
 */
import { existsSync, readFileSync } from "node:fs"
import { join } from "node:path"
import { parse } from "smol-toml"
import { loadRoot } from "./config.ts"
import { PLUGIN_DECL_KEYS, PLUGIN_DECL_NAME_RE, pluginPolicyProblems } from "./external-plugins.ts"
import { CONFIG_DIR, STATE_DIR } from "./host.ts"
import { findRepo, trustOf, type RepoSource } from "./repo.ts"
import { FILE_KEYS, isSetting, PROFILE_KEYS, SETTABLE } from "./settings.ts"
import { configTagKeyProblem, configTagValueProblem, isConfigTagKey, MAX_TAGS } from "./tags.ts"
import { DEFAULTS, renamed, todaysName } from "./toml.ts"

export interface ConfigFile {
  readonly path: string
  readonly kind: "toml" | "ts"
  readonly whose: "yours" | "repo"
  /** A repo's config: whether this machine was told to use it (`sbx trust`). */
  readonly trust?: "trusted" | "new" | "changed"
}

export interface ConfigPaths {
  /** Where your configuration is looked for. */
  readonly configDir: string
  /** The file that would be made by `sbx profile set`, and the one to write a first config to. */
  readonly configToml: string
  /** The configuration files in effect here. */
  readonly files: ReadonlyArray<ConfigFile>
  /** Sandbox state (state.db) and the transcripts kept from sandboxes (archive/). */
  readonly stateDir: string
  /** A profile's own files: setup.sh, repos/<repo>/setup.sh, certificates. */
  readonly profilesDir: string
}

const repoFile = (repo: RepoSource): ConfigFile => ({ path: repo.file, kind: repo.kind, whose: "repo", trust: trustOf(repo) })

export const configPaths = (cwd: string = process.cwd()): ConfigPaths => {
  const code = join(CONFIG_DIR, "sbxctl.config.ts")
  const toml = join(CONFIG_DIR, "config.toml")
  // As loadUser has it: config as code wins when both are there.
  const yours: ConfigFile[] = existsSync(code) ? [{ path: code, kind: "ts", whose: "yours" }] : existsSync(toml) ? [{ path: toml, kind: "toml", whose: "yours" }] : []
  const repo = findRepo(cwd)
  return { configDir: CONFIG_DIR, configToml: toml, files: [...yours, ...(repo ? [repoFile(repo)] : [])], stateDir: STATE_DIR, profilesDir: join(CONFIG_DIR, "profiles") }
}

export interface ConfigProblem {
  /** error: nothing can be made from it as it is. warning: it is read, but not as written. */
  readonly level: "error" | "warning"
  readonly file?: string
  readonly profile?: string
  /** "section.key", or what stands at the file's or the profile's top level. */
  readonly setting?: string
  readonly message: string
}

export interface ConfigReport {
  /** Nothing in `problems`. A repo's config that is not trusted is not a problem with the
   * configuration: it is not read, and `files` says so (`trust`). */
  readonly ok: boolean
  readonly files: ReadonlyArray<ConfigFile>
  readonly defaultProfile: string | null
  readonly profiles: ReadonlyArray<{ readonly name: string; readonly ok: boolean; readonly error?: string }>
  readonly problems: ReadonlyArray<ConfigProblem>
}

type Table = Record<string, unknown>
const isTable = (value: unknown): value is Table => typeof value === "object" && value !== null && !Array.isArray(value)

/** The known name closest to a mistyped one, when one is close. */
const nearest = (given: string, known: ReadonlyArray<string>): string | undefined => {
  const distance = (a: string, b: string) => {
    const row = Array.from({ length: b.length + 1 }, (_, i) => i)
    for (let i = 1; i <= a.length; i++) {
      let diagonal = row[0]!
      row[0] = i
      for (let j = 1; j <= b.length; j++) {
        const above = row[j]!
        row[j] = Math.min(above + 1, row[j - 1]! + 1, diagonal + (a[i - 1] === b[j - 1] ? 0 : 1))
        diagonal = above
      }
    }
    return row[b.length]!
  }
  // The start of a longer name ("mem" for "memory"), when it is the start of only one.
  const starts = given.length >= 3 ? known.filter((name) => name.startsWith(given)) : []
  if (starts.length === 1) return starts[0]
  const [best] = known.map((name) => ({ name, d: distance(given, name) })).sort((a, b) => a.d - b.d)
  return best && best.d <= Math.max(1, Math.floor(given.length / 3)) ? best.name : undefined
}

/** What sbx calls what other tools have another word for. */
const OTHER_WORDS: Readonly<Record<string, string>> = {
  ...Object.fromEntries(["create", "new", "start", "launch", "boot", "resume"].map((word) => [word, "`sbx up NAME --no-open` makes a sandbox or wakes it"])),
  ...Object.fromEntries(["stop", "pause", "suspend", "halt", "down", "shutdown"].map((word) => [word, "`sbx sleep NAME` snapshots a sandbox and stops it"])),
  ...Object.fromEntries(["delete", "remove", "destroy", "kill", "terminate"].map((word) => [word, "`sbx rm NAME` deletes a sandbox for good"])),
  ...Object.fromEntries(["status", "info", "show", "describe", "get", "ps"].map((word) => [word, "`sbx ls --json` has every sandbox and its status, `sbx inspect NAME --json` what runs in one, `sbx activity NAME --json` when it sleeps"])),
  ...Object.fromEntries(["shell", "connect", "attach"].map((word) => [word, "`sbx run NAME -- COMMAND` runs a command in a sandbox"])),
  ...Object.fromEntries(["settings", "set"].map((word) => [word, "`sbx profile settings NAME` lists a profile's settings, `sbx profile set NAME SECTION.KEY VALUE` changes one"])),
  ...Object.fromEntries(["port", "ports", "expose", "publish", "forward"].map((word) => [word, "The ports a profile's sandboxes publish are its setting sandbox.ports (`sbx skill show config ports`), `sbx url NAME` says where they are"])),
  mcp: "A profile's MCP servers are its setting mcp.servers (`sbx skill show config mcp.servers`)",
  ...Object.fromEntries(["pane", "panes", "layout"].map((word) => [word, "The panes a repo opens are the setting repo.REPO, a table with `panes` (`sbx skill show config panes`)"])),
  snapshots: "`sbx snapshot NAME --ls` lists a sandbox's snapshots",
  guide: "`sbx skill show` prints the guide",
}

/** For a command sbx does not have: what it calls that, else a name close to it, else nothing. */
export const meantCommand = (given: string, known: ReadonlyArray<string>): string =>
  Object.hasOwn(OTHER_WORDS, given) ? ` ${OTHER_WORDS[given]}.` : meant(given, known)

/** " Did you mean X?" when a known name is close to the one given, else nothing. */
export const meant = (given: string, known: ReadonlyArray<string>) => {
  const close = nearest(given, known)
  return close ? ` Did you mean ${close}?` : ""
}

/**
 * The same for a setting given as "section.key", against the settings there are (also as
 * "section.key"). The section and the key are each looked at by themselves: two settings are not
 * alike for sharing a section's name.
 */
export const meantSetting = (given: string, settings: ReadonlyArray<string>): string => {
  const split = (name: string): [string, string] => (name.includes(".") ? [name.slice(0, name.indexOf(".")), name.slice(name.indexOf(".") + 1)] : ["", name])
  const [section, key] = split(given)
  const sections = [...new Set(settings.map((name) => split(name)[0]))]
  const keysOf = (of: string) => settings.filter((name) => split(name)[0] === of).map((name) => split(name)[1])
  const say = (to: string, k: string) => ` Did you mean ${to ? `${to}.${k}` : k}?`
  if (sections.includes(section)) {
    // The right key, in the wrong place: `docker` or `repo` at the top level is `sandbox.docker` or `sandbox.repo`.
    const elsewhere = keysOf(section).includes(key) ? [] : sections.filter((other) => other !== section && keysOf(other).includes(key))
    if (elsewhere.length === 1) return say(elsewhere[0]!, key)
    const close = nearest(key, keysOf(section))
    if (close) return say(section, close)
    return ""
  }
  const to = nearest(section, sections.filter(Boolean))
  if (to === undefined) return ""
  const close = keysOf(to).includes(key) ? key : nearest(key, keysOf(to))
  return close ? say(to, close) : ` Did you mean a setting of [${to}]?`
}

/** What a repo's panes table may hold: `[repo.<name>] panes`. */
const REPO_KEYS = ["panes"]

/** Whether one entry in `locked` names a setting or section sbx knows; returns a message when not. */
export const lockedPatternProblem = (raw: string): string | undefined => {
  const pattern = raw.trim()
  if (!pattern) return 'locked cannot contain an empty string (write "section.key", "section.*", or "*")'
  if (pattern === "*") return undefined
  const sections = Object.keys(DEFAULTS)
  if (pattern.endsWith(".*")) {
    const section = pattern.slice(0, -2)
    if (!sections.includes(section)) {
      const close = nearest(section, sections)
      return `"${raw}" in locked names [${section}], which is not a section sbx knows.${close ? ` Did you mean ${close}.*?` : ""}`
    }
    return undefined
  }
  if (!pattern.includes(".")) {
    if (pattern === "provider") return undefined
    if (pattern === "locked") return '"locked" is always non-overridable and does not need to be listed in locked'
    if (pattern === "extends") return '"extends" chooses which profile of a person\'s own a repo builds on and cannot be locked'
    if (pattern === "shared") return '"shared" is no longer a setting (a profile is shared when it has [state])'
    if (sections.includes(pattern)) {
      const homes = sections.filter((name) => pattern in DEFAULTS[name]!)
      return homes.length === 1
        ? `write "${pattern}.*" to lock all of [${pattern}], or "${homes[0]}.${pattern}" for that setting`
        : `write "${pattern}.*" to lock every setting in [${pattern}]`
    }
    return `"${raw}" in locked is not a setting sbx knows.${meantSetting(pattern, SETTABLE)}`
  }
  const canonical = todaysName(pattern)
  const dot = canonical.indexOf(".")
  const section = canonical.slice(0, dot)
  const key = canonical.slice(dot + 1)
  if (section === "repo") {
    if (!key) return `write "repo.*" to lock every repo's panes, or "repo.<name>" for one repo`
    if (key.endsWith(".panes") && key.length > 6) {
      const repoName = key.slice(0, -6)
      return `write "repo.${repoName}" to lock [repo.${repoName}], or "repo.*" for every repo`
    }
    if (/^[\w.-]+$/.test(key)) return undefined
    return `"${raw}" in locked is not a valid repo name`
  }
  if (section === "plugins") {
    if (!key) return `write "plugins.*" to lock every external plugin, or "plugins.<name>" for one plugin`
    if (PLUGIN_DECL_NAME_RE.test(key)) return undefined
    return `"${raw}" in locked is not a valid plugin name`
  }
  if (section === "tags") {
    if (!key) return `write "tags.*" to lock every default tag, or "tags.<key>" for one tag`
    if (isConfigTagKey(key)) return undefined
    return `"${raw}" in locked is not a valid tag key`
  }
  if (isSetting(section, key)) return undefined
  if (canonical.startsWith("mcp.servers.")) return `write "mcp.servers" to lock [mcp.servers], or "mcp.*" for all of [mcp]`
  if (canonical.startsWith("opencode.providers.")) return `write "opencode.providers" to lock [opencode.providers], or "opencode.*" for all of [opencode]`
  if (canonical.startsWith("preview.repo.")) return `write "preview.repo" to lock [preview.repo], or "preview.*" for all of [preview]`
  return `"${raw}" in locked is not a setting sbx knows.${meantSetting(canonical, SETTABLE)}`
}

/** Validate a `locked` setting value, returning error/warning items for `sbx config check`. */
export const lockedProblems = (value: unknown, at: string): Array<{ readonly level: "error" | "warning"; readonly message: string }> => {
  if (!Array.isArray(value) || value.some((one) => typeof one !== "string")) {
    return [{ level: "error", message: `${at}: locked must be a list of setting names (such as ["aws.bedrock", "models.*"]), not ${JSON.stringify(value)}` }]
  }
  const out: Array<{ readonly level: "error" | "warning"; readonly message: string }> = []
  for (const raw of value) {
    const problem = lockedPatternProblem(raw)
    if (problem) out.push({ level: raw.trim() ? "warning" : "error", message: `${at}: ${problem}` })
  }
  return out
}

/** The settings of one profile's (or the defaults') table that sbx does not know. */
const unknownIn = (table: Table, at: string, add: (setting: string, message: string, level?: "error" | "warning") => void) => {
  const sections = Object.keys(DEFAULTS)
  for (const [section, value] of Object.entries(table)) {
    if (section === "locked") {
      for (const problem of lockedProblems(value, at)) add("locked", problem.message, problem.level)
      continue
    }
    if (!isTable(value)) {
      if (!(section in PROFILE_KEYS)) {
        // A key of some section, written one level too high: say where it goes.
        const homes = sections.filter((name) => section in DEFAULTS[name]!)
        const hint = homes.length === 1 ? ` Did you mean [${at}.${homes[0]}] ${section}?` : meant(section, Object.keys(PROFILE_KEYS))
        add(section, `${at} has ${section}, which is not a setting. At a profile's top level there is ${Object.keys(PROFILE_KEYS).join(", ")}; everything else is in a section, [${at}.SECTION].${hint}`)
      }
      continue
    }
    if (!sections.includes(section)) {
      add(section, `[${at}.${section}] is not a section sbx knows, so it is ignored.${meant(section, sections)}`)
      continue
    }
    // Tables keyed by a repo's directory name.
    const repos = (holder: unknown, where: string) => {
      for (const [repo, settings] of Object.entries(isTable(holder) ? holder : {})) {
        for (const key of Object.keys(isTable(settings) ? settings : {})) {
          if (!REPO_KEYS.includes(key)) add(`${where}.${repo}.${key}`, `[${at}.${where}.${repo}] has ${key}, which is not a setting: a repo has ${REPO_KEYS.join(", ")}.${meant(key, REPO_KEYS)}`)
        }
      }
    }
    if (section === "repo") {
      repos(value, "repo")
      continue
    }
    if (section === "plugin_policy") {
      for (const problem of pluginPolicyProblems(value, at)) add(problem.setting, problem.message, problem.level)
      continue
    }
    if (section === "plugins") {
      for (const [pluginName, cfg] of Object.entries(value)) {
        if (!PLUGIN_DECL_NAME_RE.test(pluginName)) {
          add(`plugins.${pluginName}`, `[${at}.plugins.${pluginName}] is not a valid plugin name (letters, digits, dots, dashes and underscores)`, "error")
          continue
        }
        if (typeof cfg === "string" || cfg === false) continue
        if (!isTable(cfg)) {
          add(`plugins.${pluginName}`, `[${at}.plugins.${pluginName}] must be a table with source = "...", a source string, or false`, "error")
          continue
        }
        for (const key of Object.keys(cfg)) {
          if (!(PLUGIN_DECL_KEYS as ReadonlyArray<string>).includes(key)) {
            add(
              `plugins.${pluginName}.${key}`,
              `[${at}.plugins.${pluginName}] has unknown key ${key} (allowed: ${PLUGIN_DECL_KEYS.join(", ")}).${meant(key, PLUGIN_DECL_KEYS)}`,
              "error",
            )
          }
        }
      }
      continue
    }
    if (section === "tags") {
      let kept = 0
      for (const [k, v] of Object.entries(value)) {
        const keyErr = configTagKeyProblem(k)
        if (keyErr) {
          add(`tags.${k}`, `[${at}.tags] ${keyErr}`, "error")
          continue
        }
        const valErr = configTagValueProblem(k, v)
        if (valErr) {
          add(`tags.${k}`, `[${at}.tags] ${valErr}`, "error")
          continue
        }
        if (v !== "") kept++
      }
      if (kept > MAX_TAGS) add("tags", `[${at}.tags] has ${kept} tags; a sandbox has ${MAX_TAGS} at most`, "error")
      continue
    }
    // Each server's own keys are checked when the profile is resolved (plugins/mcp).
    const known = [...Object.keys(DEFAULTS[section]!), ...(section === "preview" ? ["ports"] : [])]
    for (const [key, setting] of Object.entries(value)) {
      if (section === "preview" && key === "repo") repos(setting, "preview.repo")
      else if (!known.includes(key)) add(`${section}.${key}`, `[${at}.${section}] has ${key}, which is not a setting sbx knows, so it is ignored.${meant(key, known)}`)
    }
  }
}

/** The settings of a `config.toml` that sbx does not know, as warnings; a file that is not TOML, as an error. */
export const unknownSettings = (file: ConfigFile, text: string): ConfigProblem[] => {
  const problems: ConfigProblem[] = []
  let parsed: Table
  try {
    parsed = parse(text) as Table
  } catch (cause) {
    return [{ level: "error", file: file.path, message: `${file.path} is not valid TOML: ${cause instanceof Error ? cause.message.split("\n")[0] : String(cause)}` }]
  }
  const top = Object.keys(FILE_KEYS).filter((key) => (key !== "sbxctl" || file.whose === "repo") && (key !== "aws_profile" || file.whose !== "repo"))
  for (const key of Object.keys(parsed)) {
    if (key === "aws_profile" && file.whose === "repo") {
      problems.push({ level: "warning", file: file.path, setting: key, message: "aws_profile at the top of a repo's config is not read: which AWS profile a person signs in with is theirs to say, in their own config (`sbx config aws-profile NAME`)" })
    } else if (!top.includes(key)) {
      problems.push({ level: "warning", file: file.path, setting: key, message: `${key} at the top of the file is not something sbx reads: there is ${top.join(", ")}. A profile's settings go under [profiles.NAME.SECTION].${meant(key, top)}` })
    }
  }
  const tables: Array<{ at: string; table: unknown; profile?: string }> = [
    { at: "defaults", table: parsed.defaults },
    ...Object.entries(isTable(parsed.profiles) ? parsed.profiles : {}).map(([name, table]) => ({ at: `profiles.${name}`, table, profile: name })),
  ]
  for (const { at, table, profile } of tables) {
    if (table === undefined) continue
    if (!isTable(table)) {
      problems.push({ level: "error", file: file.path, ...(profile ? { profile } : {}), message: `${at} must be a table: [${at}.SECTION]` })
      continue
    }
    // Under today's names: a setting written by a name it had before still works (core/toml.ts).
    unknownIn(renamed(table), at, (setting, message, level = "warning") => problems.push({ level, file: file.path, ...(profile ? { profile } : {}), setting, message }))
  }
  return problems
}

const text = (cause: unknown) => (cause instanceof Error ? cause.message : String(cause))

/** Read the configuration in effect in `cwd` and say what is wrong with it. */
export const checkConfig = async (cwd: string = process.cwd()): Promise<ConfigReport> => {
  const { files, configToml } = configPaths(cwd)
  const problems: ConfigProblem[] = []
  for (const file of files) {
    if (file.kind === "toml") problems.push(...unknownSettings(file, readFileSync(file.path, "utf8")))
  }
  const profiles: Array<{ name: string; ok: boolean; error?: string }> = []
  let defaultProfile: string | null = null
  // A file that does not parse was already said; loading it would only say so again, less well.
  if (!problems.some((p) => p.level === "error")) {
    try {
      // Never fetch remote plugins or write cache files during `config check`: validate syntax,
      // local plugins, and already-cached remote plugins only.
      const root = await loadRoot(cwd, { preload: "cached" })
      defaultProfile = root.defaultProfile || null
      for (const name of root.names) {
        try {
          await root.preloadProfile?.(name, { cachedOnly: true })
          root.profile(name)
          profiles.push({ name, ok: true })
        } catch (cause) {
          profiles.push({ name, ok: false, error: text(cause) })
          problems.push({ level: "error", profile: name, message: text(cause) })
        }
      }
      if (!root.names.length) problems.push({ level: "error", message: `the configuration has no profile: add [profiles.NAME.modal] or [profiles.NAME.exe], and a network, to ${configToml}` })
      else if (defaultProfile && !root.names.includes(defaultProfile)) {
        problems.push({ level: "error", setting: "default_profile", message: `default_profile names ${defaultProfile}, and there is no such profile (there is ${root.names.join(", ")})` })
      }
    } catch (cause) {
      problems.push({ level: "error", message: text(cause) })
    }
  }
  return { ok: problems.length === 0, files, defaultProfile, profiles, problems }
}
