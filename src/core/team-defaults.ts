/**
 * A control plane's team settings, kept in its database (core/stored-profiles.ts, `control/defaults`)
 * instead of its config file: the settings every profile made on it is on (`sbx team set`), what
 * a config.toml's [defaults] says for a machine of one's own.
 *
 * Only what the control plane needs before it can read its database stays in its file, the
 * bootstrap: where the database is ([defaults.state]), how people sign in ([defaults.auth]
 * provider, issuer, client_id, audience, scopes, and allow_domain, also, require, delegators) and
 * its first admins ([defaults.auth] admins, who are always admins and can't be taken off from a
 * sign-in, so nobody is locked out). Once the
 * settings were moved (`sbx team settings import FILE`), a control plane whose file says anything
 * else does not start, and says what to take out.
 *
 * Who may sign in (allow, people, admins beyond the first, those taken off) is the team, kept
 * beside them (`sbx team add`, `control/team`). A few settings are the team's alone and are no
 * profile's (TEAM_ONLY: the AWS roles the control plane makes for each person, control/person-roles.ts).
 */
import type { ProfileSections, TeamMember } from "./stored-profiles.ts"
import { teamFileOnly } from "./team-settings.ts"

type Table = Record<string, unknown>
const isTable = (value: unknown): value is Table => typeof value === "object" && value !== null && !Array.isArray(value)

/** [defaults.auth] keys that say how people sign in: the file's, before the database can be read. */
export const SIGN_IN_KEYS = ["provider", "issuer", "client_id", "audience", "scopes"] as const
/** [defaults.auth] keys the file keeps besides the sign-in and its first admins: who else signs in how (programs, a whole domain, claims a sign-in must carry, delegated callers). */
export const BOOTSTRAP_AUTH_KEYS = [...SIGN_IN_KEYS, "admins", "allow_domain", "also", "require", "delegators"] as const
/** [defaults.auth] keys that are the team, kept with `sbx team add` / `rm`. */
export const TEAM_KEYS = ["allow", "people", "admins", "removed"] as const

/** Sections of the team's settings that are no profile's: read by the control plane itself. */
export const TEAM_ONLY: ReadonlyArray<string> = ["aws_roles"]

/** What each team-only setting is for (`sbx team settings`, the guide). */
export const TEAM_ONLY_ABOUT: Readonly<Record<string, string>> = {
  "aws_roles.deny": "statements denied in every role it makes, as JSON policy statements: e.g. reading the secrets sbx keeps for sandboxes",
  "aws_roles.scopes":
    "the roles each person gets, by scope: { dev = { managed = [\"arn:…\"] }, ops = { profiles = [\"ops\"], inline = '{\"Version\": …}' } }, made as <path><person>.<scope> under the path, provider and permissions boundary the control plane's deployment gives it (SBX_AWS_ROLES_PATH, SBX_AWS_ROLES_PROVIDER_ARN, SBX_AWS_ROLES_BOUNDARY). profiles: only sandboxes of these profiles may take it; managed: managed policy ARNs; inline: one policy document (JSON)",
}

/** Sections that are never the team's settings: the control plane's own file's, or not settings of a team at all. */
const NEVER = new Set(["state", "control", "plugin_policy", "auth", "cron", "locked", "profiles", "default_profile", "defaults", "extends", "shared"])
/**
 * The team's own by Alex's choice even where a profile made from a sign-in may not set them
 * (team-settings.ts teamFileOnly): the providers and their credentials, and where things are
 * kept. Every other setting a profile has is a team setting when no profile-only rule covers it.
 */
const PROVIDER_SECTIONS = new Set(["modal", "nitro", "exe", "secrets", "sandbox_secrets", "knowledge", "sessions"])
const PROVIDER_KEYS = new Set(["edge.ca_secret", "provider"])

/**
 * The settings of a control plane's config file that are not the bootstrap, as "section.key"
 * (and top-level keys): what must move to the database. [] when the file is only the bootstrap.
 */
export const beyondBootstrap = (file: Table): string[] => {
  const out: string[] = []
  for (const [key, value] of Object.entries(file)) {
    if (key === "default_profile") continue
    if (key !== "defaults") {
      out.push(isTable(value) ? `[${key}]` : key)
      continue
    }
    if (!isTable(value)) {
      out.push("defaults")
      continue
    }
    const needsSecrets = secretsFindTheDatabase(value)
    for (const [section, settings] of Object.entries(value)) {
      if (section === "state") continue
      // A database found through the secret provider (its sign-in, its region, or a secret) needs the file to say that, too.
      if (section === "secrets" && needsSecrets) continue
      if (section === "auth" && isTable(settings)) {
        for (const auth of Object.keys(settings)) if (!(BOOTSTRAP_AUTH_KEYS as ReadonlyArray<string>).includes(auth)) out.push(`auth.${auth}`)
        continue
      }
      if (!isTable(settings)) out.push(section)
      else for (const one of Object.keys(settings)) out.push(`${section}.${one}`)
    }
  }
  return out
}

/** Whether the database is found through [secrets]: a Cloudflare one (its token is a secret), or an AWS one whose [state] names no region or sign-in of its own. */
const secretsFindTheDatabase = (defaults: Table): boolean => {
  const state = isTable(defaults.state) ? defaults.state : {}
  const secrets = isTable(defaults.secrets) ? defaults.secrets : {}
  if (state.provider === "cloudflare") return true
  return state.provider === "aws" && secrets.provider === "aws" && Boolean((!state.region && secrets.region) || (!state.profile && secrets.profile))
}

/** Only the bootstrap of a config file. */
export const bootstrapOf = (file: Table): Table => {
  const defaults = isTable(file.defaults) ? file.defaults : {}
  const auth = isTable(defaults.auth) ? defaults.auth : undefined
  const keptAuth = auth ? Object.fromEntries(Object.entries(auth).filter(([key]) => (BOOTSTRAP_AUTH_KEYS as ReadonlyArray<string>).includes(key))) : undefined
  return {
    ...(file.default_profile !== undefined ? { default_profile: file.default_profile } : {}),
    defaults: { ...(isTable(defaults.state) ? { state: defaults.state } : {}), ...(secretsFindTheDatabase(defaults) && isTable(defaults.secrets) ? { secrets: defaults.secrets } : {}), ...(keptAuth ? { auth: keptAuth } : {}) },
  }
}

/**
 * Why `setting` can't be one of the team's settings (`sbx team set`, `unset`, `team settings
 * import`), or undefined when it can: the providers and their credentials, where things are kept,
 * and the sandboxes' defaults. Not how people sign in or who they are (the file's, `sbx team add`),
 * not where the database is, and not what only a profile may name (a secret, an address a secret
 * is sent to): `sbx profile set NAME` sets those for one profile, as an admin.
 */
export const teamDefaultRefusal = (setting: string): string | undefined => {
  const at = setting.indexOf(".")
  const section = at < 0 ? setting : setting.slice(0, at)
  const key = at < 0 ? undefined : setting.slice(at + 1).split(".")[0]!
  if (section === "auth") {
    if (key !== undefined && (SIGN_IN_KEYS as ReadonlyArray<string>).includes(key)) return `auth.${key} is how people sign in, which the control plane's config file says (it is read before the database is)`
    if (key !== undefined && (TEAM_KEYS as ReadonlyArray<string>).includes(key)) return `auth.${key} is the team: \`sbx team add EMAIL [--admin] [--name NAME]\` and \`sbx team rm EMAIL\``
    return "[auth] is who may use the control plane: only its config file and `sbx team add` say that"
  }
  if (section === "state") return "[state] is where this very database is: the control plane's config file says it"
  if (NEVER.has(section)) return `${section} is not one of the team's settings: it is the control plane's config file's, or a profile's (\`sbx profile set NAME\`, as an admin)`
  if (TEAM_ONLY.includes(section)) return key !== undefined && `${section}.${key}` in TEAM_ONLY_ABOUT ? undefined : `${setting} is not a team setting: ${Object.keys(TEAM_ONLY_ABOUT).join(", ")} are (the path, provider and boundary are the control plane's deployment's)`
  if (PROVIDER_SECTIONS.has(section) || PROVIDER_KEYS.has(setting) || (key === undefined && PROVIDER_KEYS.has(section))) return undefined
  const why = teamFileOnly(key === undefined ? setting : `${section}.${key}`)
  if (why) return `${setting} is set for one profile only, by an admin (\`sbx profile set NAME ${setting} VALUE\`), never for every profile at once: ${why}`
  return undefined
}

/** Every setting of the sections the team's settings can't have, with why. */
export const teamRefusals = (sections: ProfileSections): string[] => {
  const out: string[] = []
  for (const [section, value] of Object.entries(sections)) {
    const settings = isTable(value) && section !== "provider" ? Object.keys(value).map((key) => `${section}.${key}`) : [section]
    for (const setting of settings) {
      const why = teamDefaultRefusal(setting)
      if (why) out.push(`${setting}: ${why}`)
    }
  }
  return out
}

/** The team's settings without what is no profile's (TEAM_ONLY) and what may never be kept there. */
export const profileDefaultsOf = (sections: ProfileSections): ProfileSections => {
  const out: ProfileSections = {}
  for (const [section, value] of Object.entries(sections)) {
    if (TEAM_ONLY.includes(section)) continue
    if (isTable(value) && section !== "provider") {
      const kept = Object.fromEntries(Object.entries(value).filter(([key]) => !teamDefaultRefusal(`${section}.${key}`)))
      if (Object.keys(kept).length) out[section] = structuredClone(kept)
    } else if (!teamDefaultRefusal(section)) out[section] = structuredClone(value)
  }
  return out
}

/** What a control plane's config file holds, split for the database (`sbx team settings import`). */
export interface Split {
  /** The team's settings: its [defaults] without the bootstrap and the team. */
  readonly defaults: ProfileSections
  /** Its team, by email: allow, admins beyond the bootstrap ones, people's names, those taken off. */
  readonly team: Readonly<Record<string, Pick<TeamMember, "admin" | "person" | "removed">>>
  /** Its profiles, as [profiles.NAME] has them. */
  readonly profiles: Readonly<Record<string, ProfileSections>>
}

export const splitFile = (file: Table): Split => {
  const defaults = isTable(file.defaults) ? file.defaults : {}
  const auth = isTable(defaults.auth) ? defaults.auth : {}
  const list = (value: unknown) => (Array.isArray(value) ? value.map((one) => String(one).trim().toLowerCase()).filter(Boolean) : [])
  const bootstrapAdmins = list(auth.admins)
  const people = isTable(auth.people) ? (auth.people as Record<string, unknown>) : {}
  const team: Record<string, { admin: boolean; person?: string; removed?: boolean }> = {}
  for (const email of new Set([...list(auth.allow), ...Object.keys(people).map((one) => one.toLowerCase())])) {
    if (bootstrapAdmins.includes(email)) continue
    const named = Object.entries(people).find(([one]) => one.toLowerCase() === email)?.[1]
    team[email] = { admin: false, ...(typeof named === "string" ? { person: named } : {}) }
  }
  // The bootstrap admins stay in the file; their names in sandboxes are the team's to keep.
  for (const email of bootstrapAdmins) {
    const named = Object.entries(people).find(([one]) => one.toLowerCase() === email)?.[1]
    if (typeof named === "string") team[email] = { admin: true, person: named }
  }
  for (const email of list(auth.removed)) team[email] = { admin: false, removed: true }
  const sections: ProfileSections = {}
  for (const [section, value] of Object.entries(defaults)) {
    if (section === "state") continue
    // [auth] is the file's (how people sign in) or the team (`sbx team add`), never a team setting.
    if (section === "auth") continue
    sections[section] = structuredClone(value)
  }
  const profiles = isTable(file.profiles) ? Object.fromEntries(Object.entries(file.profiles).filter(([, one]) => isTable(one)).map(([name, one]) => [name, structuredClone(one) as ProfileSections])) : {}
  return { defaults: sections, team, profiles }
}
