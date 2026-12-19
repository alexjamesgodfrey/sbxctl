/**
 * A team's settings for a profile, changed on its control plane by an admin, with no file edited
 * and nothing deployed. The control plane keeps them in the profile's state provider
 * (`team/<profile>`), reads them for each request and hands them to the command it runs
 * (SBX_TEAM_SETTINGS), and puts them into what it hands a person's machine (GET /v1/config).
 *
 * They go over the file and under each person's own (person-settings.ts):
 *   built in <- the file's [defaults] <- its [profiles.<name>] <- the team's, kept here <- a person's
 *
 * Some settings stay the file's alone (TEAM_FILE_ONLY): changed from a sign-in, they could lock
 * people out or send a secret somewhere else. Every change is written down (`team-log/...`), and
 * `sbx profile history` reads it back.
 */
import { randomBytes } from "node:crypto"
import { envOf } from "./context.ts"
import { served } from "./served.ts"
import type { StateProvider } from "./state-provider.ts"

const teamWriteListeners = new Set<(state: StateProvider, profile: string) => void>()

/** Subscribe to in-process team settings writes (used by `sbx serve` to invalidate its TTL cache). */
export const onTeamSettingsWritten = (listener: (state: StateProvider, profile: string) => void): (() => void) => {
  teamWriteListeners.add(listener)
  return () => void teamWriteListeners.delete(listener)
}

/** As parsed from TOML: { provider: "nitro", sandbox: { cpu: 8 } }. A top-level setting is a value of its own. */
export type TeamSections = Record<string, unknown>

export const teamKey = (profile: string) => `team/${profile}`
export const teamLogPrefix = (profile: string) => `team-log/${profile}/`

/** A history entry's key: when, then this process's count (one millisecond holds many in order), then a random part (other processes). */
let logCount = 0
export const teamLogKey = (profile: string, at: string) => `${teamLogPrefix(profile)}${at}-${String(++logCount).padStart(10, "0")}-${randomBytes(4).toString("hex")}`

const isTable = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value)

/**
 * What an admin can't change on a control plane: only the profile's file can. Each is about how
 * people sign in, where things are kept, or which credentials and secrets are used and where they
 * are sent, so a change made from a sign-in could lock everyone out or send a secret elsewhere.
 */
const FILE_ONLY_SECTIONS = new Set([
  "auth", // who may sign in, and who is an admin
  "state", // where the profile's sandboxes and these very settings are kept
  "secrets", // where the provider's credentials are read from
  "cron", // what wakes sandboxes on their schedules, with its own role and secrets
  "knowledge", // where a team's knowledge is kept, and the sign-in that reaches it
  "control", // where people's machines send their commands
  "plugin_policy", // which external plugins and domains are allowed to run on the host
])
const FILE_ONLY_KEYS = new Set([
  // Credentials the control plane uses to reach the team's accounts.
  "modal.profile", "modal.secret", "exe.ssh_key", "exe.secret", "nitro.aws_profile", "nitro.kubeconfig", "nitro.kube_context", "nitro.sidecar_service_account",
  "tailscale.oauth_file", "extra_tailnet.oauth_file",
  // Provider secrets, and the addresses a secret is sent to: a new one could send a team secret anywhere.
  "codex.secret", "claude.secret", "github.secret", "aws.secret", "aws.role_arn", "s3.secret", "s3.relay_url", "edge.ca_secret",
  "control.sandbox_url",
  // Where the one store of sandbox secrets is: whether a profile uses it is an admin's to say.
  "sandbox_secrets.region", "sandbox_secrets.prefix",
  "sandbox.visibility", "sandbox.max_depth", "sandbox.max_children", "sandbox.self_resize",
  "models.key_secret", "models.anthropic_base_url", "models.openai_base_url", "opencode.providers", "egress.header", "egress.allow", "mcp.servers",
  "board.url", "board.secret", "board.can",
  // Whether the profile is shared at all, and what it is built on.
  "shared", "extends",
])

/** Why `setting` stays in the file, or undefined when an admin may change it on the control plane. */
export const teamFileOnly = (setting: string): string | undefined => {
  if (setting === "locked") return "it says which settings personal settings may not overwrite"
  const [section] = setting.split(".")
  if (FILE_ONLY_SECTIONS.has(section!)) return `[${section}] is how people sign in, where things are kept, or which credentials are used`
  if (FILE_ONLY_KEYS.has(setting)) return "it names credentials or a secret, or where one is sent"
  return undefined
}

/**
 * Which settings `sbx profile set` and `unset` change, run on a control plane for a person: their
 * own, or (an admin's, for a setting that is not each person's own, or with --team) the team's.
 * `refused` says why neither, for the person.
 */
export const settingLayer = (setting: string, given: { readonly admin: boolean; readonly team: boolean; readonly personOnly: ReadonlyArray<string>; readonly profile: string; readonly locked?: boolean }): { layer: "person" | "team" } | { refused: string } => {
  const own = given.personOnly.includes(setting)
  if (own && !given.team) return { layer: "person" }
  if (!given.admin) {
    if (given.team) return { refused: `only an admin of ${given.profile} changes the team's settings (whoever runs its control plane names them, [auth] admins)` }
    const yours = given.personOnly.length ? ` Yours to change here: ${given.personOnly.join(", ")}` : ""
    if (given.locked) {
      return { refused: `${setting} is locked in ${given.profile}'s config: personal settings may not overwrite it (only ${teamFileOnly(setting) ? `${given.profile}'s config file` : "that, or an admin,"} changes it).${yours}` }
    }
    return { refused: `${setting} is the team's, in ${given.profile}'s config: only that, or an admin, changes it.${yours}` }
  }
  const why = teamFileOnly(setting)
  if (why) {
    if (setting === "locked") return { refused: `${setting} is changed only in ${given.profile}'s config file on the control plane, not from a sign-in: ${why}` }
    return { refused: `${setting} is changed only in ${given.profile}'s config file on the control plane, not from a sign-in: ${why}, so a change here could lock people out or send a secret elsewhere` }
  }
  if (setting.split(".").length > 2 && !setting.startsWith("tags.") && !setting.startsWith("plugins.")) return { refused: `${setting} is a table inside a table: the team's settings here take SECTION.KEY, so change it in ${given.profile}'s config file` }
  return { layer: "team" }
}

/** Only what may be kept for the team, from what was read: the rest is left out. */
export const teamKept = (sections: TeamSections): TeamSections => {
  const kept: TeamSections = {}
  for (const [section, value] of Object.entries(sections)) {
    if (!isTable(value)) {
      if (!teamFileOnly(section)) kept[section] = value
      continue
    }
    for (const [key, setting] of Object.entries(value)) {
      if (!teamFileOnly(`${section}.${key}`)) ((kept[section] ??= {}) as Record<string, unknown>)[key] = setting
    }
  }
  return kept
}

/** What is kept for the team, as sections; {} when nothing is, or what is there can't be read. */
export const readTeamSettings = async (state: StateProvider, profile: string): Promise<TeamSections> => {
  const text = await state.get(teamKey(profile))
  if (!text) return {}
  try {
    const parsed = JSON.parse(text) as unknown
    return isTable(parsed) ? parsed : {}
  } catch {
    return {}
  }
}

/** One setting ("section.key", or "key" at the top) as the sections have it. */
export const teamValue = (sections: TeamSections, setting: string): unknown => {
  const [section, key] = splitSetting(setting)
  if (key === undefined) return isTable(sections[section]) ? undefined : sections[section]
  const table = sections[section]
  return isTable(table) ? table[key] : undefined
}

const splitSetting = (setting: string): [string, string | undefined] => {
  const at = setting.indexOf(".")
  return at < 0 ? [setting, undefined] : [setting.slice(0, at), setting.slice(at + 1)]
}

/** A change written down: who made it, to what, from what. */
export interface TeamChange {
  readonly person: string
  readonly setting: string
  readonly before: unknown
  readonly after: unknown
  readonly at: string
}

/**
 * Set one of the team's settings, or take it out (`value` undefined), as `person`, and write the
 * change down. Says what it was before and whether it changed.
 */
export const writeTeamSetting = async (state: StateProvider, profile: string, person: string, setting: string, value: unknown): Promise<{ changed: boolean; before: unknown }> => {
  // Written only over exactly what was read, with its record in the same write where the store
  // can: two admins can't lose a change while the record says it happened.
  const read = await state.get(teamKey(profile))
  const now = await readTeamSettings(state, profile)
  const before = teamValue(now, setting)
  if (JSON.stringify(before) === JSON.stringify(value)) return { changed: false, before }
  const next = withTeamValue(now, setting, value)
  const at = new Date().toISOString()
  const change: TeamChange = { person, setting, before: before ?? null, after: value ?? null, at }
  const log = { key: teamLogKey(profile, at), value: JSON.stringify(change) }
  const empty = !Object.keys(next).length
  const lost = new Error(`${setting} was not changed: the team's settings of ${profile} were changed meanwhile (by another admin?); try again`)
  if (state.transactWrite) {
    const ok = await state.transactWrite([
      empty
        ? { op: "delete" as const, key: teamKey(profile), ...(read !== null ? { ifValueEquals: read } : {}) }
        : { op: "put" as const, key: teamKey(profile), value: JSON.stringify(next), ...(read === null ? { ifAbsent: true } : { ifValueEquals: read }) },
      { op: "put" as const, key: log.key, value: log.value },
    ])
    if (!ok) throw lost
  } else {
    if (empty) {
      if ((await state.get(teamKey(profile))) !== read) throw lost
      await state.delete(teamKey(profile))
    } else if (!(await state.put(teamKey(profile), JSON.stringify(next), read === null ? { ifAbsent: true } : { ifValueEquals: read }))) throw lost
    await state.put(log.key, log.value)
  }
  for (const listener of teamWriteListeners) listener(state, profile)
  return { changed: true, before }
}

/** The sections with one setting set, or taken out; a table left empty goes too. */
export const withTeamValue = (sections: TeamSections, setting: string, value: unknown): TeamSections => {
  const [section, key] = splitSetting(setting)
  const next: TeamSections = { ...sections }
  if (key === undefined) {
    if (value === undefined) delete next[section]
    else next[section] = value
    return next
  }
  const table = { ...(isTable(next[section]) ? (next[section] as Record<string, unknown>) : {}) }
  if (value === undefined) delete table[key]
  else table[key] = value
  if (Object.keys(table).length) next[section] = table
  else delete next[section]
  return next
}

/** Every change to the team's settings of `profile`, the newest first. */
export const readTeamLog = async (state: StateProvider, profile: string): Promise<TeamChange[]> => {
  const entries = await state.list(teamLogPrefix(profile))
  return [...entries]
    .sort((a, b) => (a.key < b.key ? 1 : a.key > b.key ? -1 : 0))
    .flatMap(({ value }) => {
      try {
        const change = JSON.parse(value) as TeamChange
        return isTable(change) && typeof change.setting === "string" ? [change] : []
      } catch {
        return []
      }
    })
}

/**
 * For an `sbx` a control plane started for one request: the team's settings for `profile`, as it
 * read them for this request. Undefined anywhere else, and for another profile.
 */
export const servedTeamSettings = (profile: string): TeamSections | undefined => {
  if (!served()) return undefined
  try {
    const given = JSON.parse(envOf("SBX_TEAM_SETTINGS") ?? "null") as { profile?: unknown; sections?: unknown } | null
    return given?.profile === profile && isTable(given.sections) ? given.sections : undefined
  } catch {
    return undefined
  }
}
