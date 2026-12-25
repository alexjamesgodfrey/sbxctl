/**
 * Pure, fast shell-completion engine for `sbx` / `sbxctl`.
 *
 * Given the command-line words after `sbx` and the 0-based cursor index, returns completion
 * candidates (value + optional description) and a directive bitmask (NO_SPACE / FILES / NO_FILE_COMP).
 * Drives off `src/commands.ts` and `src/core/settings-data.ts` as single sources of truth, plus
 * fast read-only local sources (`src/completion/sources.ts`) including cached control-plane configs.
 */
import { NO_PROVIDER } from "../cli-parse.ts"
import { COMMANDS, type CommandInfo } from "../commands.ts"
import { ABOUT, BOOLEAN_SETTINGS, ENUM_SETTINGS, PROFILE_KEYS, SETTABLE } from "../core/settings-data.ts"
import {
  readAwsProfiles,
  readBrowseContexts,
  readControlUrls,
  readGitBranches,
  readModalProfiles,
  readProfiles,
  readSandboxes,
  readSshKeys,
  triggerBackgroundRefresh,
  type CompletionPaths,
  type ProfileCandidate,
  type ProfileCatalog,
  type SandboxCandidate,
} from "./sources.ts"

export interface CompletionCandidate {
  readonly value: string
  readonly description?: string
}

export const DIRECTIVE = {
  DEFAULT: 0,
  /** Do not append a trailing space after accepting the match (e.g. `key=` or `--flag=`). */
  NO_SPACE: 1,
  /** Allow the shell to fall back to / include local filename completion. */
  FILES: 2,
  /** Disable the shell's default filename fallback when completing non-file values. */
  NO_FILE_COMP: 4,
} as const

export interface CompletionResult {
  readonly candidates: ReadonlyArray<CompletionCandidate>
  readonly directive: number
}

export const SUPPORTED_SHELLS = ["zsh", "bash", "fish", "powershell", "nushell", "elvish"] as const
export type ShellName = (typeof SUPPORTED_SHELLS)[number]

const SHELL_DESCRIPTIONS: Readonly<Record<ShellName, string>> = {
  zsh: "Z shell (macOS / Ghostty default)",
  bash: "Bourne Again shell (bash 3.2+ / 4+ / 5+)",
  fish: "Friendly Interactive shell",
  powershell: "PowerShell (pwsh)",
  nushell: "Nushell (nu)",
  elvish: "Elvish shell",
}

const SKILL_TOPICS: ReadonlyArray<CompletionCandidate> = [
  { value: "guide", description: "overview and rules for driving sbx" },
  { value: "commands", description: "every command, option and --json output" },
  { value: "profiles", description: "creating, sharing and control-plane profiles" },
  { value: "schedules", description: "scheduled wakes and cron jobs" },
  { value: "webhooks", description: "wake a sandbox when a service sends something" },
  { value: "images", description: "prebuilt images and baking" },
  { value: "config", description: "config.toml reference and every setting" },
]

const AGENT_IDS: ReadonlyArray<CompletionCandidate> = [
  { value: "claude", description: "Claude Code" },
  { value: "codex", description: "Codex" },
  { value: "opencode", description: "OpenCode" },
  { value: "pi", description: "Pi" },
]

const HARNESS_NAMES: ReadonlyArray<string> = ["claude", "codex", "opencode", "antigravity", "t3"]
const T3_ACCESS_MODES: ReadonlyArray<string> = ["full-access", "auto", "auto-accept-edits", "approval-required", "read-only"]
const BOARD_TASK_STATES: ReadonlyArray<string> = ["open", "all", "waiting", "ready", "claimed", "blocked", "completed", "failed", "canceled"]
const TELEMETRY_STATES: ReadonlyArray<string> = ["working", "blocked", "idle", "done", "error"]
const AWS_REGIONS: ReadonlyArray<string> = ["us-west-2", "us-east-1", "us-east-2", "us-west-1", "eu-west-1", "eu-central-1", "ap-northeast-1", "ap-southeast-1"]
const COMMON_TIMEZONES: ReadonlyArray<string> = [
  "UTC",
  "America/Los_Angeles",
  "America/Denver",
  "America/Chicago",
  "America/New_York",
  "Europe/London",
  "Europe/Berlin",
  "Europe/Paris",
  "Asia/Tokyo",
  "Asia/Singapore",
  "Australia/Sydney",
]
const RELATIVE_TIMES: ReadonlyArray<CompletionCandidate> = [
  { value: "+30m", description: "30 minutes from now" },
  { value: "+1h", description: "1 hour from now" },
  { value: "+2h", description: "2 hours from now" },
  { value: "+4h", description: "4 hours from now" },
  { value: "+8h", description: "8 hours from now" },
  { value: "+1d", description: "1 day from now" },
]
const RESERVE_TTLS: ReadonlyArray<string> = ["15m", "30m", "1h", "2h", "4h", "8h", "12h"]
const SINCE_PRESETS: ReadonlyArray<string> = ["30m", "2h", "1d", "7d", "30d"]

/** Group summaries for multi-word command prefixes shown at top-level completion. */
const GROUP_SUMMARIES: Readonly<Record<string, string>> = {
  profile: "manage profiles, defaults and settings",
  config: "inspect, check, import and set up configuration",
  plugin: "manage external plugin packages",
  secret: "manage provider and credential secrets",
  team: "manage control-plane users and admins",
  welcome: "customize and run first-boot welcome scripts",
  cron: "manage scheduled-wake cron deployment",
  state: "set up shared sandbox state store",
  skill: "show or install the coding-agent guide",
  completion: "generate or install shell tab completion",
  sessions: "list, search, read and restore agent sessions",
  board: "cross-agent message board and tasks",
  browse: "lend your local browser to sandboxes",
  "t3-link": "link T3 Code environments to sandboxes",
  telemetry: "hardware and live agent session telemetry",
  runs: "inspect start-command run history",
  image: "build or bake sandbox images ahead of time",
  reserve: "hold AWS Nitro cluster capacity ahead of time",
}

interface OptionSpec {
  readonly name: string
  readonly value: string | null
  readonly description?: string
}

interface CommandSpec {
  readonly name: string
  readonly summary: string
  readonly options: ReadonlyArray<OptionSpec>
  /** Plugin key gating top-level advertisement (`undefined` for core commands). */
  readonly plugin?: string
}

const parseOptions = (args: string): OptionSpec[] =>
  [...args.matchAll(/\[(--?[A-Za-z][A-Za-z0-9-]*)(?: ("[^"]*"|[^\]\s[]+(?:\[[^\]]*\])?))?\]/g)].map((found) => ({
    name: found[1]!,
    value: found[2] ?? null,
  }))

const pluginCmd = (plugin: string, usage: string, summary: string): CommandSpec => {
  const words = usage.split(" ")
  const at = words.findIndex((word) => /^[[A-Z-]/.test(word))
  const name = words.slice(0, at < 0 ? words.length : at).join(" ")
  const args = at < 0 ? "" : words.slice(at).join(" ")
  return { name, summary, options: parseOptions(args), plugin }
}

/** Built-in plugin & provider commands mirrored statically so completion never imports providers/plugins. */
const PLUGIN_COMMANDS: ReadonlyArray<CommandSpec> = [
  pluginCmd("ssh", "ssh NAME [--no-wake] [-- COMMAND...]", "open a shell or run a command in a sandbox over ssh"),
  pluginCmd("aws", "init [--rotate-ca] [--json]", "create the profile's edge certificate authority"),
  pluginCmd("aws", "aws-setup [--aws-profile P] [--json]", "create or update the profile's AWS role"),
  pluginCmd("aws", "secret aws [--aws-profile P] [--json]", "store a local AWS profile's static keys"),
  pluginCmd("github", "secret github [--from-profile P] [--json]", "store your GitHub token with the provider"),
  pluginCmd("codex-secret", "secret openai [--json]", "store the OpenAI API key for Codex"),
  pluginCmd("claude-secret", "secret anthropic [--json]", "store the Anthropic API key for Claude Code"),
  pluginCmd("models-secret", "secret models [--json]", "store the model proxy key"),
  pluginCmd("opencode", "secret opencode PROVIDER [--json]", "store an API key for an OpenCode provider"),
  pluginCmd("sessions", "sessions ls [--repo R] [--person P] [--sandbox NAME] [--harness H] [--branch B] [--since T] [--until T] [--limit N] [--offset N] [--json]", "list stored agent sessions"),
  pluginCmd("sessions", "sessions search QUERY [--repo R] [--person P] [--sandbox NAME] [--harness H] [--branch B] [--since T] [--until T] [--limit N] [--offset N] [--json]", "search stored agent sessions"),
  pluginCmd("sessions", "sessions show ID [--sandbox NAME] [--harness H] [--max-chars N] [--offset N] [--json]", "read a stored session transcript"),
  pluginCmd("sessions", "sessions sync NAME [--json]", "store new sessions from an awake sandbox now"),
  pluginCmd("sessions", "sessions restore ID NAME [--json]", "restore a stored session into an awake sandbox"),
  pluginCmd("sessions", "sessions rm [ID] [--sandbox NAME] [--harness H] [--json]", "delete stored sessions"),
  pluginCmd("sessions", "sessions reindex [--repo R] [--json]", "reindex sessions from knowledge store into SQL"),
  pluginCmd("sessions", "sessions setup [--json]", "initialize or verify the session search database"),
  pluginCmd("board", "board status [--json]", "show board discovery metadata and caller access"),
  pluginCmd("board", "board channels [--create PATH] [--members LIST] [--text MSG] [--scopes] [--channel PATH] [--add-member M] [--remove-member M] [--unscope] [--json]", "list, create or update board channels"),
  pluginCmd("board", "board read [CHANNEL_OR_ID] [--limit N] [--json]", "read threads in a channel or a single message"),
  pluginCmd("board", "board post CHANNEL TEXT [--label K=V] [--json]", "post a message to a board channel"),
  pluginCmd("board", "board reply ID TEXT [--label K=V] [--json]", "reply to a board message or thread"),
  pluginCmd("board", "board tasks [--channel C] [--state S] [--label L] [--json]", "list board tasks"),
  pluginCmd("board", "board actors [--json]", "list participants on the board"),
  pluginCmd("board", "board grants [--json]", "list access grants on the board"),
  pluginCmd("board", "board inbox [--follow ID] [--unfollow ID] [--mark ID] [--json]", "read or manage your board inbox"),
  pluginCmd("start", "runs ls [--sandbox NAME] [--json]", "list past runs of the profile's start command"),
  pluginCmd("start", "runs show RUN [--json]", "show one run's exit status, log and output files"),
  pluginCmd("image", "image build [--provider P] [--json]", "build the profile's sandbox image now"),
  pluginCmd("image", "image bake [--repo R] [--branch B] [--clone full|thin|blobless] [--provider P] [--json]", "bake an image with the repo cloned and setup run"),
  pluginCmd("browse", "browse setup [--json]", "set up local browse relay and paired browser"),
  pluginCmd("browse", "browse status [--json]", "show local browse relay and attached sandboxes"),
  pluginCmd("browse", "browse pair [--json]", "pair another browser profile with browse"),
  pluginCmd("browse", "browse attach NAME [--json]", "lend this machine's browser to a sandbox"),
  pluginCmd("browse", "browse detach NAME [--json]", "stop lending this machine's browser to a sandbox"),
  pluginCmd("browse", "browse context ls [--json]", "list browse contexts"),
  pluginCmd("browse", "browse context add NAME [--json]", "create a dedicated browse context"),
  pluginCmd("browse", "browse context rm NAME [--json]", "remove a browse context"),
  pluginCmd("t3-link", "t3-link ls [--json]", "list T3 Code links to this profile's sandboxes"),
  pluginCmd("t3-link", "t3-link add NAME [--access MODE] [--json]", "link local T3 Code to an awake sandbox"),
  pluginCmd("t3-link", "t3-link rm NAME [--json]", "unlink local T3 Code from a sandbox"),
  pluginCmd("t3-link", "t3-link ticket NAME [--access MODE] [--json]", "create a one-time linking ticket for a sandbox"),
  pluginCmd("t3-link", "t3-link sandbox ls FROM [--json]", "list sandboxes linked from FROM"),
  pluginCmd("t3-link", "t3-link sandbox add FROM NAME [--access MODE] [--json]", "link sandbox FROM's T3 server to sandbox NAME"),
  pluginCmd("t3-link", "t3-link sandbox rm FROM NAME [--json]", "unlink sandbox FROM's T3 server from sandbox NAME"),
  pluginCmd("telemetry", "telemetry ls [--state S] [--active] [--json]", "latest hardware and agent telemetry per sandbox"),
  pluginCmd("telemetry", "telemetry show NAME [--history N] [--since T] [--json]", "hardware telemetry and sample history for a sandbox"),
  pluginCmd("telemetry", "telemetry agents [--sandbox NAME] [--state S] [--app A] [--json]", "live agent sessions across sandboxes"),
  pluginCmd("telemetry", "telemetry live NAME [--json]", "read live telemetry directly from an awake sandbox"),
  pluginCmd("telemetry", "telemetry setup [--json]", "initialize or verify the telemetry database"),
  pluginCmd("reserve", "reserve [--count N] [--ttl DURATION] [--wait] [--warm] [--no-scale] [--key KEY] [--no-image] [--json]", "hold room on an AWS Nitro cluster ahead of time"),
  pluginCmd("reserve", "reserve ls [--key KEY] [--json]", "list active Nitro capacity reservations"),
  pluginCmd("reserve", "reserve rm [ID] [--all] [--key KEY] [--json]", "release held Nitro capacity reservations"),
]

const ALL_COMMANDS: ReadonlyArray<CommandSpec> = [
  ...COMMANDS.map((c: CommandInfo): CommandSpec => ({ name: c.name, summary: c.summary, options: c.options })),
  ...PLUGIN_COMMANDS,
]

const REPEATABLE_FLAGS = new Set(["--repo", "--tag", "--set", "--rm", "--add", "--agent", "--label"])

const GLOBAL_OPTIONS: ReadonlyArray<OptionSpec> = [
  { name: "-p", value: "PROFILE", description: "use this profile" },
  { name: "--profile", value: "PROFILE", description: "use this profile" },
  { name: "--provider", value: "PROVIDER", description: "use this sandbox provider" },
]

/** Trim a long description into a crisp single-line label for shell menus. */
export const brief = (raw: string | undefined, max = 72): string | undefined => {
  if (!raw) return undefined
  const clean = raw.replace(/[\r\n\t]+/g, " ").replace(/\s+/g, " ").trim()
  if (!clean) return undefined
  if (clean.length <= max) return clean
  // Prefer stopping at a sentence or semicolon boundary if reasonably informative.
  for (const sep of [". ", "; "]) {
    const at = clean.indexOf(sep)
    if (at >= 16 && at <= max) return clean.slice(0, at)
  }
  const cut = clean.slice(0, max - 1)
  const sp = cut.lastIndexOf(" ")
  return `${(sp > 20 ? cut.slice(0, sp) : cut).replace(/[,:;(\s]+$/, "")}…`
}

const isLockedPattern = (key: string, locked: ReadonlyArray<string>): boolean =>
  locked.some((pattern) => pattern === "*" || pattern === key || (pattern.endsWith(".*") && key.startsWith(pattern.slice(0, -1))))

const filterPrefix = (items: ReadonlyArray<CompletionCandidate>, prefix: string): CompletionCandidate[] => {
  const seen = new Set<string>()
  const out: CompletionCandidate[] = []
  for (const item of items) {
    if (!item.value.startsWith(prefix) || seen.has(item.value)) continue
    seen.add(item.value)
    out.push(item.description ? { value: item.value, description: brief(item.description) } : { value: item.value })
  }
  return out
}

const plain = (values: ReadonlyArray<string>, description?: string): CompletionCandidate[] =>
  values.map((value) => (description ? { value, description } : { value }))

const isGlobalValueFlag = (word: string) => word === "-p" || word === "--profile" || word === "--provider"

const optionSpecFor = (cmd: CommandSpec | undefined, flag: string): OptionSpec | undefined => {
  if (flag === "-p" || flag === "--profile") return GLOBAL_OPTIONS[1]
  if (flag === "--provider") return GLOBAL_OPTIONS[2]
  return cmd?.options.find((o) => o.name === flag)
}

const systemTimeZone = (): string | undefined => {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || undefined
  } catch {
    return undefined
  }
}

const timezoneCandidates = (): CompletionCandidate[] => {
  const local = systemTimeZone()
  const ordered = [...new Set([...(local ? [local] : []), ...COMMON_TIMEZONES])]
  return ordered.map((tz) => ({ value: tz, ...(tz === local ? { description: "local time zone" } : tz === "UTC" ? { description: "Coordinated Universal Time" } : {}) }))
}

const settingValueCandidates = (key: string, paths?: CompletionPaths): { candidates: CompletionCandidate[]; files?: boolean } => {
  if (BOOLEAN_SETTINGS.has(key)) {
    return {
      candidates: [
        { value: "true", description: "enable" },
        { value: "false", description: "disable" },
      ],
    }
  }
  const choices = ENUM_SETTINGS[key]
  if (choices) return { candidates: plain(choices) }
  if (key === "modal.profile") return { candidates: plain(readModalProfiles(), "~/.modal.toml profile") }
  if (key === "secrets.profile" || key === "state.profile" || key === "nitro.aws_profile" || key === "knowledge.aws_profile") {
    return { candidates: plain(readAwsProfiles(), "AWS CLI profile") }
  }
  if (key === "exe.ssh_key") return { candidates: plain(readSshKeys(), "SSH private key"), files: true }
  if (key === "browse.context") return { candidates: plain(readBrowseContexts(paths), "browse context") }
  if (key === "schedule.tz") return { candidates: timezoneCandidates() }
  if (key === "secrets.region" || key === "state.region" || key === "cron.region" || key === "nitro.region" || key === "aws.region" || key === "knowledge.region") {
    return { candidates: plain(AWS_REGIONS, "AWS region") }
  }
  return { candidates: [] }
}

const settingKeyCandidates = (profile: ProfileCandidate | undefined, mode: "set" | "unset"): CompletionCandidate[] => {
  const describe = (key: string): string | undefined => {
    const base = ABOUT[key] ?? PROFILE_KEYS[key] ?? (key.startsWith("repo.") ? "repo-specific panes table" : key.startsWith("plugins.") ? "external plugin declaration" : undefined)
    const lockedNote = profile && isLockedPattern(key, profile.locked) ? "(locked) " : ""
    return base ? `${lockedNote}${base}` : lockedNote ? "locked in config" : undefined
  }

  const out: CompletionCandidate[] = []
  const added = new Set<string>()
  const push = (value: string, description?: string) => {
    if (added.has(value)) return
    added.add(value)
    out.push(description ? { value, description } : { value })
  }

  // For `profile unset`, prioritize keys actually set on that profile with their current value.
  if (mode === "unset" && profile) {
    for (const [k, v] of profile.setKeys) {
      const shown = typeof v === "string" || typeof v === "number" || typeof v === "boolean" ? `currently ${JSON.stringify(v)}` : "currently set"
      push(k, shown)
    }
  }

  for (const key of SETTABLE) push(key, describe(key))
  if (profile) {
    for (const repo of profile.repoTables) push(`repo.${repo}`, describe(`repo.${repo}`))
    for (const plugin of profile.externalPlugins) push(`plugins.${plugin}`, describe(`plugins.${plugin}`))
  }
  return out
}

const sandboxCandidates = (
  sandboxes: ReadonlyArray<SandboxCandidate>,
  options: {
    readonly profile?: string
    readonly onlyKind?: string
    readonly preferAwake?: boolean
    readonly exclude?: ReadonlySet<string>
  } = {},
): CompletionCandidate[] => {
  const filtered = sandboxes.filter((s) => {
    if (options.onlyKind && s.kind !== options.onlyKind) return false
    if (options.exclude?.has(s.name)) return false
    return true
  })
  const sorted = [...filtered].sort((a, b) => {
    if (options.profile) {
      const aMatch = Number(a.profile === options.profile)
      const bMatch = Number(b.profile === options.profile)
      if (aMatch !== bMatch) return bMatch - aMatch
    }
    if (options.preferAwake) {
      const aAwake = Number(a.status === "awake")
      const bAwake = Number(b.status === "awake")
      if (aAwake !== bAwake) return bAwake - aAwake
    }
    return a.name.localeCompare(b.name)
  })
  return sorted.map((s) => ({
    value: s.name,
    description: `${s.status} (${s.profile}${s.provider ? `, ${s.provider}` : ""})`,
  }))
}

const profileCandidates = (catalog: ProfileCatalog, options: { readonly preferControl?: boolean } = {}): CompletionCandidate[] => {
  const list = options.preferControl
    ? [...catalog.profiles].sort((a, b) => Number(b.source === "control" || Boolean(b.url)) - Number(a.source === "control" || Boolean(a.url)))
    : catalog.profiles
  return list.map((p) => ({ value: p.name, description: p.description }))
}

const providerCandidates = (profile: ProfileCandidate | undefined, commandName?: string): CompletionCandidate[] => {
  if (commandName === "profile add") {
    return [
      { value: "modal", description: "Modal cloud sandboxes" },
      { value: "exe", description: "exe.dev VMs" },
      { value: "nitro", description: "AWS Nitro Sandboxes on EKS" },
    ]
  }
  const known = profile?.providers.length ? profile.providers : ["modal", "exe", "nitro"]
  return plain(known, "sandbox provider")
}

const completeFlagValue = (
  flag: string,
  valPrefix: string,
  cmd: CommandSpec | undefined,
  positionals: ReadonlyArray<string>,
  ctx: {
    readonly paths?: CompletionPaths
    readonly catalog: () => ProfileCatalog
    readonly activeProfile: () => ProfileCandidate | undefined
    readonly sandboxes: () => ReadonlyArray<SandboxCandidate>
  },
): { candidates: CompletionCandidate[]; directive: number } => {
  const noFiles = (candidates: CompletionCandidate[], extra = 0) => ({ candidates, directive: DIRECTIVE.NO_FILE_COMP | extra })

  if (flag === "-p" || flag === "--profile" || flag === "--like" || flag === "--base" || flag === "--from-profile") {
    return noFiles(profileCandidates(ctx.catalog()))
  }
  if (flag === "--provider") return noFiles(providerCandidates(ctx.activeProfile(), cmd?.name))
  if (flag === "--modal-profile") return noFiles(plain(readModalProfiles(), "~/.modal.toml profile"))
  if (flag === "--aws-profile") return noFiles(plain(readAwsProfiles(), "AWS CLI profile"))
  if (flag === "--ssh-key") return { candidates: plain(readSshKeys(), "SSH private key"), directive: DIRECTIVE.FILES }
  if (flag === "--settings") return { candidates: [{ value: "-", description: "read TOML/JSON settings from stdin" }], directive: DIRECTIVE.FILES }
  if (flag === "--file") return { candidates: [{ value: "-", description: "read from stdin" }], directive: DIRECTIVE.FILES }
  if (flag === "--starter") return noFiles(plain(ENUM_SETTINGS["welcome.starter"] ?? [], "welcome layout starter"))
  if (flag === "--branch") return noFiles(plain(readGitBranches(ctx.paths), "git branch"))
  if (flag === "--clone") return noFiles(plain(ENUM_SETTINGS["git.clone"] ?? [], "git clone mode"))
  if (flag === "--tz") return noFiles(timezoneCandidates())
  if (flag === "--region") return noFiles(plain(AWS_REGIONS, "AWS region"))
  if (flag === "--agent") return noFiles([...AGENT_IDS])
  if (flag === "--harness") return noFiles(plain(HARNESS_NAMES, "coding agent harness"))
  if (flag === "--access") return noFiles(plain(T3_ACCESS_MODES, "T3 access mode"))
  if (flag === "--ttl") return noFiles(plain(RESERVE_TTLS, "reservation duration"))
  if (flag === "--until" || flag === "--at") return noFiles([...RELATIVE_TIMES])
  if (flag === "--since") return noFiles(plain(SINCE_PRESETS, "relative lookback window"))
  if (flag === "--sandbox") return noFiles(sandboxCandidates(ctx.sandboxes(), { profile: ctx.activeProfile()?.name }))
  if (flag === "--state") {
    if (cmd?.name.startsWith("board")) return noFiles(plain(BOARD_TASK_STATES, "board task state"))
    if (cmd?.name.startsWith("telemetry")) return noFiles(plain(TELEMETRY_STATES, "agent session state"))
  }
  if (flag === "--snapshot") {
    const all = ctx.sandboxes().flatMap((s) => s.snapshots.map((id) => ({ value: id, description: `snapshot of ${s.name}` })))
    return noFiles(all)
  }
  if (flag === "--tag") {
    const sandboxes = ctx.sandboxes()
    if (cmd?.name === "ls") {
      const items: CompletionCandidate[] = []
      const keys = new Set<string>()
      for (const s of sandboxes) {
        for (const [k, v] of Object.entries(s.tags)) {
          keys.add(k)
          if (v) items.push({ value: `${k}=${v}`, description: `tag on ${s.name}` })
        }
      }
      for (const k of [...keys].sort()) items.push({ value: k, description: "has tag key" })
      return noFiles(items)
    }
    // `up --tag KEY=VALUE` / `spawn --tag KEY=VALUE`
    const eq = valPrefix.indexOf("=")
    if (eq > 0) {
      const tagKey = valPrefix.slice(0, eq)
      const vals = [...new Set(sandboxes.map((s) => s.tags[tagKey]).filter((v): v is string => Boolean(v)))].sort()
      return noFiles(vals.map((v) => ({ value: `${tagKey}=${v}`, description: `existing ${tagKey} value` })))
    }
    const keys = [...new Set(sandboxes.flatMap((s) => Object.keys(s.tags)))].sort()
    return noFiles(keys.map((k) => ({ value: `${k}=`, description: "existing tag key" })), DIRECTIVE.NO_SPACE)
  }
  if (flag === "--rm") {
    const sandboxName = positionals[0]
    const sb = sandboxName ? ctx.sandboxes().find((s) => s.name === sandboxName) : undefined
    if (cmd?.name === "tag" && sb) {
      return noFiles(Object.entries(sb.tags).map(([k, v]) => ({ value: k, description: v ? `currently ${v}` : "tag" })))
    }
    if (cmd?.name === "repos" && sb) {
      const items: CompletionCandidate[] = []
      for (const url of sb.repos) {
        const short = url.replace(/#.*$/, "").replace(/\.git$/, "").split("/").pop()
        if (short) items.push({ value: short, description: url })
        items.push({ value: url, description: "extra repo" })
      }
      return noFiles(items)
    }
  }
  if (flag === "--set" && cmd?.name === "profile add") {
    const eq = valPrefix.indexOf("=")
    if (eq > 0) {
      const key = valPrefix.slice(0, eq)
      const { candidates, files } = settingValueCandidates(key, ctx.paths)
      return {
        candidates: candidates.map((c) => ({ ...c, value: `${key}=${c.value}` })),
        directive: files ? DIRECTIVE.FILES : DIRECTIVE.NO_FILE_COMP,
      }
    }
    return noFiles(
      SETTABLE.map((k) => ({ value: `${k}=`, description: ABOUT[k] ?? PROFILE_KEYS[k] })),
      DIRECTIVE.NO_SPACE,
    )
  }
  return noFiles([])
}

const completePositional = (
  cmd: CommandSpec,
  positionals: ReadonlyArray<string>,
  cur: string,
  usedFlags: ReadonlySet<string>,
  ctx: {
    readonly paths?: CompletionPaths
    readonly catalog: () => ProfileCatalog
    readonly activeProfile: () => ProfileCandidate | undefined
    readonly sandboxes: () => ReadonlyArray<SandboxCandidate>
  },
): CompletionResult => {
  const noFiles = (candidates: ReadonlyArray<CompletionCandidate>, extra = 0): CompletionResult => ({
    candidates: filterPrefix(candidates, cur),
    directive: DIRECTIVE.NO_FILE_COMP | extra,
  })
  const pos = positionals.length
  const active = () => ctx.activeProfile()

  switch (cmd.name) {
    case "profile set":
    case "profile unset": {
      const mode = cmd.name === "profile set" ? "set" : "unset"
      if (pos === 0) return noFiles(profileCandidates(ctx.catalog()))
      const targetProfile = ctx.catalog().profiles.find((p) => p.name === positionals[0])
      if (pos === 1) return noFiles(settingKeyCandidates(targetProfile, mode))
      if (pos === 2 && mode === "set") {
        const { candidates, files } = settingValueCandidates(positionals[1]!, ctx.paths)
        return { candidates: filterPrefix(candidates, cur), directive: files ? DIRECTIVE.FILES : DIRECTIVE.NO_FILE_COMP }
      }
      return noFiles([])
    }
    case "profile show":
    case "profile settings":
    case "profile default":
    case "profile rename":
    case "profile rm":
      return pos === 0 ? noFiles(profileCandidates(ctx.catalog())) : noFiles([])
    case "profile history":
      return pos === 0 ? noFiles(profileCandidates(ctx.catalog(), { preferControl: true })) : noFiles([])

    case "up":
    case "plan":
    case "url":
    case "logs":
    case "wake":
    case "pair":
    case "repos":
    case "spawn":
    case "children":
    case "ssh":
      return pos === 0 ? noFiles(sandboxCandidates(ctx.sandboxes(), { profile: active()?.name })) : noFiles([])

    case "sleep":
    case "resize":
    case "inspect":
    case "activity":
    case "run":
    case "setup":
    case "snapshot":
    case "sessions sync":
    case "browse attach":
    case "browse detach":
    case "t3-link add":
    case "t3-link ticket":
    case "telemetry show":
    case "telemetry live":
    case "welcome run":
      return pos === 0 ? noFiles(sandboxCandidates(ctx.sandboxes(), { profile: active()?.name, preferAwake: true })) : noFiles([])

    case "welcome show":
      return pos === 0 ? noFiles(plain(ENUM_SETTINGS["welcome.starter"] ?? [], "welcome layout starter")) : noFiles([])

    case "t3-link rm":
      return pos === 0 ? noFiles(sandboxCandidates(ctx.sandboxes(), { profile: active()?.name })) : noFiles([])

    case "t3-link sandbox ls":
      return pos === 0 ? noFiles(sandboxCandidates(ctx.sandboxes(), { profile: active()?.name, preferAwake: true })) : noFiles([])

    case "t3-link sandbox add":
    case "t3-link sandbox rm": {
      if (pos === 0) return noFiles(sandboxCandidates(ctx.sandboxes(), { profile: active()?.name, preferAwake: true }))
      if (pos === 1) return noFiles(sandboxCandidates(ctx.sandboxes(), { profile: active()?.name, preferAwake: cmd.name === "t3-link sandbox add", exclude: new Set([positionals[0]!]) }))
      return noFiles([])
    }

    case "rm":
      return noFiles(sandboxCandidates(ctx.sandboxes(), { profile: active()?.name, exclude: new Set(positionals) }))

    case "restore": {
      if (pos === 0) return noFiles(sandboxCandidates(ctx.sandboxes(), { profile: active()?.name }))
      if (pos === 1) {
        const sb = ctx.sandboxes().find((s) => s.name === positionals[0])
        return noFiles((sb?.snapshots ?? []).map((id, i) => ({ value: id, description: i === 0 ? "current snapshot" : "previous snapshot" })))
      }
      return noFiles([])
    }

    case "tag": {
      if (pos === 0) return noFiles(sandboxCandidates(ctx.sandboxes(), { profile: active()?.name }))
      const eq = cur.indexOf("=")
      const sandboxes = ctx.sandboxes()
      if (eq > 0) {
        const key = cur.slice(0, eq)
        const vals = [...new Set(sandboxes.map((s) => s.tags[key]).filter((v): v is string => Boolean(v)))].sort()
        return noFiles(vals.map((v) => ({ value: `${key}=${v}`, description: `existing ${key} value` })))
      }
      const keys = [...new Set(sandboxes.flatMap((s) => Object.keys(s.tags)))].sort()
      return noFiles(keys.map((k) => ({ value: `${k}=`, description: "existing tag key" })), DIRECTIVE.NO_SPACE)
    }

    case "preview":
      if (pos === 0) {
        const subs: CompletionCandidate[] = [
          { value: "ls", description: "the previews" },
          { value: "rm", description: "remove previews" },
        ]
        const branches = plain(readGitBranches(ctx.paths), "git branch")
        return noFiles([...subs, ...branches])
      }
      return noFiles([])

    case "preview rm":
      return noFiles(sandboxCandidates(ctx.sandboxes(), { profile: active()?.name, onlyKind: "preview", exclude: new Set(positionals) }))

    case "config aws-profile":
      return pos === 0 ? noFiles(plain(readAwsProfiles(), "AWS CLI profile")) : noFiles([])

    case "config import":
      return pos === 0 ? { candidates: filterPrefix([{ value: "-", description: "read config.toml from stdin" }], cur), directive: DIRECTIVE.FILES } : noFiles([])

    case "plugin add":
      return pos === 0 ? { candidates: [], directive: DIRECTIVE.FILES } : noFiles([])

    case "plugin rm":
    case "plugin update": {
      if (pos > 0) return noFiles([])
      const catalog = ctx.catalog()
      const names = usedFlags.has("--defaults")
        ? catalog.defaultExternalPlugins
        : cmd.name === "plugin rm"
          ? active()?.ownExternalPlugins ?? []
          : active()?.externalPlugins ?? []
      return noFiles(plain(names, "external plugin"))
    }

    case "skill show":
      return pos === 0 ? noFiles(SKILL_TOPICS) : noFiles([])

    case "completion":
    case "completion setup":
    case "completion remove": {
      if (pos > 0) return noFiles([])
      const shells: CompletionCandidate[] = SUPPORTED_SHELLS.map((s) => ({ value: s, description: SHELL_DESCRIPTIONS[s] }))
      if (cmd.name === "completion") {
        return noFiles([
          ...shells,
          { value: "setup", description: "install shell tab completion into your shell config" },
          { value: "remove", description: "remove installed shell tab completion" },
        ])
      }
      return noFiles(shells)
    }

    case "login":
    case "logout":
    case "whoami":
      return pos === 0 ? noFiles(plain(readControlUrls(ctx.paths), "control plane")) : noFiles([])

    case "secret opencode":
      return pos === 0 ? noFiles(plain(active()?.opencodeProviders ?? [], "OpenCode provider")) : noFiles([])

    case "sessions restore":
      return pos === 1 ? noFiles(sandboxCandidates(ctx.sandboxes(), { profile: active()?.name, preferAwake: true })) : noFiles([])

    case "browse context rm":
      return pos === 0 ? noFiles(plain(readBrowseContexts(ctx.paths), "browse context")) : noFiles([])

    case "reserve":
      if (pos === 0) {
        return noFiles([
          { value: "ls", description: "list held Nitro capacity reservations" },
          { value: "rm", description: "release held Nitro capacity reservations" },
        ])
      }
      return noFiles([])

    default:
      return noFiles([])
  }
}

/**
 * Compute shell completion candidates for `words` (everything after `sbx`) at 0-based `index`.
 * Triggers a non-blocking detached refresh if control-plane caches are stale.
 */
export const complete = (
  rawWords: ReadonlyArray<string>,
  rawIndex: number,
  options: { readonly paths?: CompletionPaths; readonly refresh?: boolean } = {},
): CompletionResult => {
  const index = Math.max(0, Math.min(rawIndex, rawWords.length))
  const words = [...rawWords]
  while (words.length <= index) words.push("")
  const cur = words[index] ?? ""

  // Lazy loaders so simple completions (like `sbx pr<TAB>` or `sbx skill show <TAB>`) do zero unnecessary I/O.
  let cachedCatalog: ProfileCatalog | undefined
  let cachedSandboxes: SandboxCandidate[] | undefined
  let refreshTriggered = false

  const catalog = (): ProfileCatalog => {
    if (!cachedCatalog) {
      cachedCatalog = readProfiles(options.paths)
      if (cachedCatalog.needsRefresh && options.refresh !== false && !refreshTriggered) {
        refreshTriggered = true
        triggerBackgroundRefresh(options.paths)
      }
    }
    return cachedCatalog
  }
  const sandboxes = (): ReadonlyArray<SandboxCandidate> => (cachedSandboxes ??= readSandboxes(options.paths))

  // Scan the entire line (excluding the cursor token) for an explicit `-p`/`--profile` so context stays accurate.
  let explicitProfile: string | undefined
  for (let i = 0; i < words.length; i++) {
    if (i === index) continue
    const w = words[i]!
    if (w === "--") break
    if ((w === "-p" || w === "--profile") && i + 1 < words.length && i + 1 !== index) {
      explicitProfile = words[i + 1]
      i++
    } else if (w.startsWith("--profile=")) {
      explicitProfile = w.slice("--profile=".length)
    }
  }
  const activeProfile = (): ProfileCandidate | undefined => {
    const cat = catalog()
    const wanted = explicitProfile || cat.defaultProfile
    return cat.profiles.find((p) => p.name === wanted)
  }

  const ctx = { paths: options.paths, catalog, activeProfile, sandboxes }

  // Walk tokens before the cursor (`0 .. index - 1`) to identify command words, options and positionals.
  const before = words.slice(0, index)
  const usedFlags = new Set<string>()
  const nonFlagBefore: string[] = []
  let matchedCmd: CommandSpec | undefined
  const positionals: string[] = []
  let awaitingFlag: string | undefined
  let afterDoubleDash = false

  // Helper: check whether `seq` is an exact command name or a prefix of any command name.
  const exactCommand = (seq: ReadonlyArray<string>): CommandSpec | undefined => {
    const joined = seq.join(" ")
    return ALL_COMMANDS.find((c) => c.name === joined)
  }
  const subcommandsOf = (seq: ReadonlyArray<string>): CommandSpec[] => {
    const prefix = `${seq.join(" ")} `
    return ALL_COMMANDS.filter((c) => c.name.startsWith(prefix))
  }

  for (let i = 0; i < before.length; i++) {
    const w = before[i]!
    if (afterDoubleDash) {
      positionals.push(w)
      continue
    }
    if (awaitingFlag) {
      awaitingFlag = undefined
      continue
    }
    if (w === "--") {
      afterDoubleDash = true
      continue
    }
    if (w.startsWith("-") && w !== "-") {
      const eq = w.indexOf("=")
      const flag = eq > 0 ? w.slice(0, eq) : w
      usedFlags.add(flag)
      if (eq < 0) {
        if (isGlobalValueFlag(flag)) {
          awaitingFlag = flag
          continue
        }
        const spec = optionSpecFor(matchedCmd, flag)
        if (spec?.value !== null && spec !== undefined) {
          awaitingFlag = flag
          continue
        }
      }
      continue
    }

    // Non-flag word: try extending the command path first (up to 3 words, e.g. `t3-link sandbox add`).
    if (positionals.length === 0) {
      const candidatePath = [...nonFlagBefore, w]
      const exact = exactCommand(candidatePath)
      const subs = subcommandsOf(candidatePath)
      if (exact || subs.length > 0) {
        nonFlagBefore.push(w)
        if (exact) matchedCmd = exact
        continue
      }
    }
    positionals.push(w)
  }

  // 1. After `--`: stop completing sbx flags/commands, EXCEPT `profile set NAME KEY -- VALUE`.
  if (afterDoubleDash) {
    if (matchedCmd?.name === "profile set" && positionals.length === 2) {
      const { candidates, files } = settingValueCandidates(positionals[1]!, options.paths)
      return { candidates: filterPrefix(candidates, cur), directive: files ? DIRECTIVE.FILES : DIRECTIVE.NO_FILE_COMP }
    }
    // For `run NAME -- ...` / `ssh NAME -- ...`, allow default filename completion.
    return { candidates: [], directive: DIRECTIVE.FILES }
  }

  // 2. Previous token was a flag expecting a value (`-p <TAB>`, `--provider <TAB>`, `--set <TAB>`, ...).
  if (awaitingFlag) {
    const { candidates, directive } = completeFlagValue(awaitingFlag, cur, matchedCmd, positionals, ctx)
    return { candidates: filterPrefix(candidates, cur), directive }
  }

  // 3. Current token is `--flag=value` (e.g. `--profile=sbxctl-<TAB>`, `--set=rex.enabled=t<TAB>`).
  if (cur.startsWith("-") && cur.includes("=")) {
    const eq = cur.indexOf("=")
    const flag = cur.slice(0, eq)
    const valPrefix = cur.slice(eq + 1)
    const { candidates, directive } = completeFlagValue(flag, valPrefix, matchedCmd, positionals, ctx)
    const prefixed = candidates.map((c) => ({ ...c, value: `${flag}=${c.value}` }))
    return { candidates: filterPrefix(prefixed, cur), directive }
  }

  // 4. Current token starts with `-`: complete flags for the current command (+ applicable global flags).
  if (cur.startsWith("-")) {
    const rootWord = nonFlagBefore[0]
    const optionsList: OptionSpec[] = []
    if (matchedCmd) {
      for (const opt of matchedCmd.options) {
        if (usedFlags.has(opt.name) && !REPEATABLE_FLAGS.has(opt.name)) continue
        optionsList.push(opt)
      }
    }
    if (!usedFlags.has("-p") && !usedFlags.has("--profile")) {
      optionsList.push(GLOBAL_OPTIONS[0]!, GLOBAL_OPTIONS[1]!)
    }
    const providerAllowed = !rootWord || !NO_PROVIDER.has(rootWord) || matchedCmd?.name === "profile add"
    if (providerAllowed && !usedFlags.has("--provider") && !optionsList.some((o) => o.name === "--provider")) {
      optionsList.push(GLOBAL_OPTIONS[2]!)
    }
    if (!optionsList.some((o) => o.name === "--help")) {
      optionsList.push({ name: "--help", value: null, description: "show usage for this command" })
    }
    const candidates = optionsList.map((o) => ({
      value: o.name,
      description: o.description ?? (o.value ? `takes ${o.value}` : "option"),
    }))
    return { candidates: filterPrefix(candidates, cur), directive: DIRECTIVE.NO_FILE_COMP }
  }

  // 5. Completing a subcommand of a command group (`sbx profile <TAB>`, `sbx t3-link sandbox <TAB>`, ...).
  if (nonFlagBefore.length > 0 && positionals.length === 0) {
    const subs = subcommandsOf(nonFlagBefore)
    if (subs.length > 0 && !matchedCmd) {
      const active = activeProfile()
      const knownPluginState = active !== undefined && (active.plugins.size > 0 || active.setKeys.size > 0)
      const nextWordMap = new Map<string, string>()
      for (const sub of subs) {
        const parts = sub.name.split(" ")
        const nextWord = parts[nonFlagBefore.length]!
        // When completing a core group that plugins extend (e.g. `secret`), filter plugin subcommands
        // to those enabled on the active profile unless the user already typed a matching prefix.
        if (sub.plugin && knownPluginState && !active!.plugins.has(sub.plugin) && !(cur.length >= 2 && nextWord.startsWith(cur))) {
          // Only skip if the group itself has non-plugin siblings (like `secret set|rm|has`).
          if (subs.some((s) => !s.plugin)) continue
        }
        if (!nextWordMap.has(nextWord)) {
          const isLeaf = parts.length === nonFlagBefore.length + 1
          nextWordMap.set(nextWord, isLeaf ? sub.summary : `${nextWord} commands`)
        }
      }
      const items: CompletionCandidate[] = [...nextWordMap.entries()].map(([value, description]) => ({ value, description }))
      return { candidates: filterPrefix(items, cur), directive: DIRECTIVE.NO_FILE_COMP }
    }
  }

  // 6. Completing a matched command's positional arguments (`sbx profile set sbxctl-<TAB>`, ...).
  if (matchedCmd) {
    return completePositional(matchedCmd, positionals, cur, usedFlags, ctx)
  }

  // 7. Completing top-level command (`sbx <TAB>` or `sbx -p sbxctl-infra <TAB>`).
  const active = activeProfile()
  // If we know the active profile's enabled plugins (from TOML or handed `.config.json`), only
  // advertise enabled plugin roots unless the user explicitly typed a prefix matching another plugin.
  const knownPluginState = active !== undefined && (active.plugins.size > 0 || active.setKeys.size > 0)
  const topMap = new Map<string, string>()
  for (const c of COMMANDS) {
    const word = c.name.split(" ")[0]!
    if (!topMap.has(word)) topMap.set(word, c.name === word ? c.summary : (GROUP_SUMMARIES[word] ?? c.summary))
  }
  for (const c of PLUGIN_COMMANDS) {
    const word = c.name.split(" ")[0]!
    if (topMap.has(word)) continue
    const enabled = !knownPluginState || !c.plugin || active!.plugins.has(c.plugin)
    if (enabled || (cur.length >= 2 && word.startsWith(cur))) {
      topMap.set(word, c.name === word ? c.summary : (GROUP_SUMMARIES[word] ?? c.summary))
    }
  }
  const items: CompletionCandidate[] = [...topMap.entries()].map(([value, description]) => ({ value, description }))
  return { candidates: filterPrefix(items, cur), directive: DIRECTIVE.NO_FILE_COMP }
}

/** Format completion results in the wire protocol consumed by every shell script. */
export const formatCompleteOutput = (result: CompletionResult, options: { readonly descriptions?: boolean } = {}): string => {
  const withDesc = options.descriptions !== false
  const lines = result.candidates.map((c) => (withDesc && c.description ? `${c.value}\t${c.description}` : c.value))
  lines.push(`:${result.directive}`)
  return `${lines.join("\n")}\n`
}
