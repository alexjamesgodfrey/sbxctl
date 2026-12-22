/**
 * What a control plane keeps of the settings of its profiles and team: which only an admin may
 * change (`adminOnly`), one setting of a table of them, and the history of every change
 * (`team-log/<profile>/...`, and under `defaults` the team's own and its people's), which `sbx
 * profile history` and `sbx team history` read back.
 */
import { randomBytes } from "node:crypto"
import type { StateProvider } from "./state-provider.ts"

/** As parsed from TOML: { provider: "nitro", sandbox: { cpu: 8 } }. A top-level setting is a value of its own. */
export type TeamSections = Record<string, unknown>

export const teamLogPrefix = (profile: string) => `team-log/${profile}/`

/** A history entry's key: when, then this process's count (one millisecond holds many in order), then a random part (other processes). */
let logCount = 0
export const teamLogKey = (profile: string, at: string) => `${teamLogPrefix(profile)}${at}-${String(++logCount).padStart(10, "0")}-${randomBytes(4).toString("hex")}`

const isTable = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value)

/**
 * What only an admin may give a profile made on a control plane (core/stored-profiles.ts): each is
 * about how people sign in, where things are kept, or which credentials and secrets are used and
 * where they are sent.
 */
const ADMIN_SECTIONS = new Set([
  "auth", // who may sign in, and who is an admin
  "state", // where the profile's sandboxes and these very settings are kept
  "secrets", // where the provider's credentials are read from
  "cron", // what wakes sandboxes on their schedules, with its own role and secrets
  "knowledge", // where a team's knowledge is kept, and the sign-in that reaches it
  "control", // where people's machines send their commands
  "plugin_policy", // which external plugins and domains are allowed to run on the host
])
const ADMIN_KEYS = new Set([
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

/** Why `setting` is only an admin's to give, or undefined when it is a profile's maker's too. */
export const adminOnly = (setting: string): string | undefined => {
  if (setting === "locked") return "it says which settings personal settings may not overwrite"
  const [section] = setting.split(".")
  if (ADMIN_SECTIONS.has(section!)) return `[${section}] is how people sign in, where things are kept, or which credentials are used`
  if (ADMIN_KEYS.has(setting)) return "it names credentials or a secret, or where one is sent"
  return undefined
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
