/**
 * A control plane's team settings, kept in its database (core/stored-profiles.ts, `control/defaults`)
 * instead of its config file: the settings every profile made on it is on (`sbx team set`), what
 * a config.toml's [defaults] says for a machine of one's own.
 *
 * Only what the control plane needs before it can read its database stays in its file, the
 * bootstrap: where the database is ([defaults.state]), how people sign in ([defaults.auth]
 * provider, issuer, client_id, audience, scopes) and its first admins ([defaults.auth] admins, who
 * are always admins and can't be taken off from a sign-in, so nobody is locked out). Once the
 * settings were moved (`sbx team settings import FILE`), a control plane whose file says anything
 * else does not start, and says what to take out.
 *
 * Who may sign in (allow, people, admins beyond the first, those taken off) is the team, kept
 * beside them (`sbx team add`, `control/team`). A few settings are the team's alone and are no
 * profile's (TEAM_ONLY: the AWS roles the control plane makes for each person, control/person-roles.ts).
 */
import type { ProfileSections, TeamMember } from "./stored-profiles.ts"

type Table = Record<string, unknown>
const isTable = (value: unknown): value is Table => typeof value === "object" && value !== null && !Array.isArray(value)

/** [defaults.auth] keys that say how people sign in: the file's, before the database can be read. */
export const SIGN_IN_KEYS = ["provider", "issuer", "client_id", "audience", "scopes"] as const
/** [defaults.auth] keys that are the team, kept with `sbx team add` / `rm`. */
export const TEAM_KEYS = ["allow", "people", "admins", "removed"] as const

/** Sections of the team's settings that are no profile's: read by the control plane itself. */
export const TEAM_ONLY: ReadonlyArray<string> = ["aws_roles"]

/** What each team-only setting is for (`sbx team settings`, the guide). */
export const TEAM_ONLY_ABOUT: Readonly<Record<string, string>> = {
  "aws_roles.path":
    "the IAM path under which the control plane makes each person's own AWS roles, e.g. \"/sbx-team/\": a role is <path><person>-<scope>. It changes only roles there that it made (tagged sbxctl.dev/managed = control-plane), and takes away those of people no longer on the team. Unset: it makes none",
  "aws_roles.provider_arn": "the IAM OIDC identity provider for this control plane as an issuer (arn:aws:iam::ACCOUNT:oidc-provider/HOST): what each role trusts, for tokens whose sub is sbx:<person>:… and aud sts.amazonaws.com",
  "aws_roles.boundary": "the permissions boundary every role it makes gets (a policy ARN); required, so that a role made from a sign-in can never do more than it allows",
  "aws_roles.deny": "statements denied in every role it makes, as JSON policy statements: e.g. reading the secrets sbx keeps for sandboxes",
  "aws_roles.scopes":
    "the roles each person gets, by scope: { dev = { managed = [\"arn:…\"] }, ops = { profiles = [\"ops\"], inline = '{\"Version\": …}' } }. profiles: only sandboxes of these profiles may take it; managed: managed policy ARNs; inline: one policy document (JSON)",
}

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
    const cloudflare = isTable(value.state) && value.state.provider === "cloudflare"
    for (const [section, settings] of Object.entries(value)) {
      if (section === "state") continue
      // A database reached with a secret needs the file to say where its secrets are, too.
      if (section === "secrets" && cloudflare) continue
      if (section === "auth" && isTable(settings)) {
        for (const auth of Object.keys(settings)) if (!(SIGN_IN_KEYS as ReadonlyArray<string>).includes(auth) && auth !== "admins") out.push(`auth.${auth}`)
        continue
      }
      if (!isTable(settings)) out.push(section)
      else for (const one of Object.keys(settings)) out.push(`${section}.${one}`)
    }
  }
  return out
}

/** Only the bootstrap of a config file. */
export const bootstrapOf = (file: Table): Table => {
  const defaults = isTable(file.defaults) ? file.defaults : {}
  const auth = isTable(defaults.auth) ? defaults.auth : undefined
  const keptAuth = auth ? Object.fromEntries(Object.entries(auth).filter(([key]) => (SIGN_IN_KEYS as ReadonlyArray<string>).includes(key) || key === "admins")) : undefined
  const cloudflare = isTable(defaults.state) && defaults.state.provider === "cloudflare"
  return {
    ...(file.default_profile !== undefined ? { default_profile: file.default_profile } : {}),
    defaults: { ...(isTable(defaults.state) ? { state: defaults.state } : {}), ...(cloudflare && isTable(defaults.secrets) ? { secrets: defaults.secrets } : {}), ...(keptAuth ? { auth: keptAuth } : {}) },
  }
}

/** Why `setting` can't be one of the team's settings (`sbx team set`), or undefined when it can. */
export const teamDefaultRefusal = (setting: string): string | undefined => {
  const at = setting.indexOf(".")
  const section = at < 0 ? setting : setting.slice(0, at)
  const key = at < 0 ? undefined : setting.slice(at + 1).split(".")[0]!
  if (section === "state") return "[state] is where this very database is: the control plane's config file says it"
  if (section === "profiles" || section === "default_profile" || section === "defaults") return `${section} is not a team setting: profiles are made with \`sbx profile add NAME --control\``
  if (section === "auth") {
    if (key === undefined) return "auth is a table: auth.KEY"
    if ((SIGN_IN_KEYS as ReadonlyArray<string>).includes(key)) return `auth.${key} is how people sign in, which the control plane's config file says (it is read before the database is)`
    if ((TEAM_KEYS as ReadonlyArray<string>).includes(key)) return `auth.${key} is the team: \`sbx team add EMAIL [--admin] [--name NAME]\` and \`sbx team rm EMAIL\``
  }
  if (TEAM_ONLY.includes(section) && key !== undefined && !(`${section}.${key}` in TEAM_ONLY_ABOUT)) return `there is no setting ${section}.${key}: ${Object.keys(TEAM_ONLY_ABOUT).join(", ")}`
  return undefined
}

/** The team's settings without what is no profile's (TEAM_ONLY) and what may never be kept there. */
export const profileDefaultsOf = (sections: ProfileSections): ProfileSections => {
  const out: ProfileSections = {}
  for (const [section, value] of Object.entries(sections)) {
    if (TEAM_ONLY.includes(section) || section === "state" || section === "profiles" || section === "default_profile") continue
    if (section === "auth" && isTable(value)) {
      const kept = Object.fromEntries(Object.entries(value).filter(([key]) => !(SIGN_IN_KEYS as ReadonlyArray<string>).includes(key) && !(TEAM_KEYS as ReadonlyArray<string>).includes(key)))
      if (Object.keys(kept).length) out.auth = kept
      continue
    }
    out[section] = structuredClone(value)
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
    if (section === "auth") {
      if (!isTable(value)) continue
      const kept = Object.fromEntries(Object.entries(value).filter(([key]) => !(SIGN_IN_KEYS as ReadonlyArray<string>).includes(key) && !(TEAM_KEYS as ReadonlyArray<string>).includes(key)))
      if (Object.keys(kept).length) sections.auth = kept
      continue
    }
    sections[section] = structuredClone(value)
  }
  const profiles = isTable(file.profiles) ? Object.fromEntries(Object.entries(file.profiles).filter(([, one]) => isTable(one)).map(([name, one]) => [name, structuredClone(one) as ProfileSections])) : {}
  return { defaults: sections, team, profiles }
}
