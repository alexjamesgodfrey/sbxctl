/**
 * Profiles made on a control plane (`sbx profile add NAME --control`), by the people and programs
 * who sign in to it: no file is edited and nothing is deployed. The control plane keeps them in
 * the state provider of its configuration's [defaults] (`profile/<name>`), as the sections a
 * `[profiles.<name>]` of its config.toml would have, so that each is a profile like any written
 * in the file: on the file's [defaults], with the team's settings and each person's own over it.
 *
 * What one may hold:
 *   - never: where things are kept ([state]), where machines send their commands ([control]), and
 *     how people sign in ([auth] provider, issuer, client_id, scopes, audience): a control plane
 *     has one store and one sign-in, its file's;
 *   - only from an admin: what a team setting can't be changed to from a sign-in (team-settings.ts,
 *     teamFileOnly), such as credentials, secrets and the addresses a secret is sent to, and the
 *     rest of [auth] (who may use it, programs that may call it);
 *   - from anyone signed in: every other setting.
 *
 * Its maker and the admins change it (`sbx profile set`) and remove it (`sbx profile rm`). Every
 * change is written down with the team's (`sbx profile history`).
 *
 * The team is kept there the same way (`control/team`, `sbx team add EMAIL`): who may sign in,
 * who of them is an admin and what each is called in sandboxes. Only its first admins are its
 * file's ([defaults.auth] admins), so that nobody is locked out.
 *
 * The control plane reads both as it runs (control/server.ts) and hands them to each command it
 * starts as a file (SBX_STORED_PROFILES), which config.toml's reader adds to the file's own.
 */
import { createHash, randomBytes } from "node:crypto"
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { envOf } from "./context.ts"
import type { StateProvider } from "./state-provider.ts"
import { teamFileOnly, teamLogKey, teamLogPrefix, type TeamChange } from "./team-settings.ts"

/** As parsed from TOML: { sandbox: { repo: "acme/app" }, provider: "nitro" }. */
export type ProfileSections = Record<string, unknown>

export interface StoredProfile {
  readonly sections: ProfileSections
  /** Who made it: the person (or program) the control plane signed in. */
  readonly by: string
  /** When it was made, and last changed. */
  readonly at: string
  readonly changedAt?: string
}

/** Someone the control plane lets in besides those its file names. */
export interface TeamMember {
  readonly admin: boolean
  /** Taken off the team (`sbx team rm`): kept so that what they were let in with (an edge token
   * that outlives it, their name on a profile any of a domain may use) is known to be gone. */
  readonly removed?: boolean
  /** Their name in sandboxes, where the start of their email is not it. */
  readonly person?: string
  /**
   * The names this email signed in as before it was merged into `person` (`sbx team merge`),
   * oldest first: nobody signs in as them any more, and what was made for them (an AWS role) goes.
   */
  readonly formerly?: ReadonlyArray<string>
  readonly by: string
  readonly at: string
}

/**
 * One person merged into another (`sbx team merge`), kept at `control/merge/<from>` while what was
 * theirs is moved, so that a merge that stopped half way is taken up again where it stopped.
 */
export interface PersonMerge {
  readonly from: string
  readonly into: string
  /** The emails that signed in as `from`, now `into`'s. */
  readonly emails: ReadonlyArray<string>
  readonly by: string
  readonly at: string
  /** The team was changed: these emails sign in as `into`. */
  readonly named?: boolean
  /** Each profile whose part of it is done, with what was moved there. */
  readonly profiles?: Readonly<Record<string, unknown>>
  /** When everything was moved. */
  readonly done?: string
}

export const MERGE_PREFIX = "control/merge/"
export const mergeKey = (from: string) => `${MERGE_PREFIX}${from}`

export const readMerges = async (state: StateProvider): Promise<PersonMerge[]> =>
  (await state.list(MERGE_PREFIX)).flatMap(({ value }) => {
    try {
      const one = JSON.parse(value) as PersonMerge
      return isTable(one) && typeof one.from === "string" && typeof one.into === "string" && Array.isArray(one.emails) ? [one] : []
    } catch {
      return []
    }
  })

/** What a control plane keeps of profiles and people, as it read it. */
export interface Catalog {
  readonly profiles: Readonly<Record<string, StoredProfile>>
  /** By email, as the issuer verifies it. */
  readonly team: Readonly<Record<string, TeamMember>>
  /**
   * The team's settings, which every profile made here is on (`sbx team set`): what a config.toml's
   * [defaults] would say, kept here instead. Undefined until a control plane's settings were moved
   * here (`sbx team settings import`): until then its file says them, as before.
   */
  readonly defaults?: TeamDefaults
}

/** The team's settings as kept (`control/defaults`). */
export interface TeamDefaults {
  readonly sections: ProfileSections
  /** When they were first moved here, and from where (`sbx team settings import`). */
  readonly since: string
  readonly from?: string
}

export const EMPTY_CATALOG: Catalog = { profiles: {}, team: {} }
export const TEAM_KEY = "control/team"
export const DEFAULTS_KEY = "control/defaults"

export const storedKey = (name: string) => `profile/${name}`
const PREFIX = "profile/"
/** Where a command a control plane starts finds them. */
export const STORED_ENV = "SBX_STORED_PROFILES"
/** The name the control plane resolves its file's [defaults] under, for what is not about one profile. */
export const DEFAULTS_PROFILE = "defaults"

const isTable = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value)

/** Read where it is kept: every profile made there, by name. One that can't be read is left out. */
export const readStoredProfiles = async (state: StateProvider): Promise<Record<string, StoredProfile>> => {
  const found: Record<string, StoredProfile> = {}
  for (const { key, value } of await state.list(PREFIX)) {
    const one = parseStored(value)
    if (one) found[key.slice(PREFIX.length)] = one
  }
  return found
}

/** Profiles, people and the team's settings, as kept. */
export const readCatalog = async (state: StateProvider): Promise<Catalog> => {
  const [profiles, team, defaults] = await Promise.all([readStoredProfiles(state), readTeam(state), readTeamDefaults(state)])
  return { profiles, team, ...(defaults ? { defaults } : {}) }
}

/** The team's settings, or undefined when none were ever kept here; what is there but can't be read is an error, never "none". */
export const readTeamDefaults = async (state: StateProvider): Promise<TeamDefaults | undefined> => {
  const text = await state.get(DEFAULTS_KEY)
  if (!text) return undefined
  let parsed: TeamDefaults
  try {
    parsed = JSON.parse(text) as TeamDefaults
  } catch (cause) {
    throw new Error(`the team's settings kept in ${state.description} (${DEFAULTS_KEY}) are not JSON: ${cause instanceof Error ? cause.message : String(cause)}`)
  }
  if (!isTable(parsed) || !isTable(parsed.sections) || typeof parsed.since !== "string") throw new Error(`the team's settings kept in ${state.description} (${DEFAULTS_KEY}) are not what they should be`)
  return parsed
}

export const writeTeamDefaults = async (state: StateProvider, defaults: TeamDefaults) => {
  await state.put(DEFAULTS_KEY, JSON.stringify(defaults))
}

export const readTeam = async (state: StateProvider): Promise<Record<string, TeamMember>> => {
  const text = await state.get(TEAM_KEY)
  if (!text) return {}
  try {
    const parsed = JSON.parse(text) as unknown
    if (!isTable(parsed)) return {}
    return Object.fromEntries(Object.entries(parsed).filter(([, one]) => isTable(one) && typeof one.by === "string")) as Record<string, TeamMember>
  } catch {
    return {}
  }
}

export const writeTeam = async (state: StateProvider, team: Readonly<Record<string, TeamMember>>) => {
  if (Object.keys(team).length) await state.put(TEAM_KEY, JSON.stringify(team))
  else await state.delete(TEAM_KEY)
}

export const EMAIL_RE = /^[^\s@]{1,100}@[^\s@]{1,100}\.[^\s@]{1,50}$/
export const PERSON_RE = /^[a-z][a-z0-9_-]{0,31}$/

/**
 * The control plane's [auth] as people sign in to it: its file's sign-in and first admins, and the
 * team kept on it (`sbx team add`), which is who may sign in, who else is an admin, what each is
 * called in sandboxes, and who was taken off.
 */
export const authWithTeam = (auth: Record<string, unknown>, team: Readonly<Record<string, TeamMember>>): Record<string, unknown> => {
  const removed = Object.keys(team).filter((email) => team[email]!.removed)
  const emails = Object.keys(team).filter((email) => !team[email]!.removed)
  if (!emails.length && !removed.length) return auth
  const list = (value: unknown) => (Array.isArray(value) ? value.map(String) : [])
  // Names merged into another's (`sbx team merge`): nobody's any more.
  const formerly = [...new Set(emails.flatMap((email) => team[email]!.formerly ?? []))]
  return {
    ...auth,
    allow: emails,
    admins: [...new Set([...list(auth.admins), ...emails.filter((email) => team[email]!.admin)])],
    people: Object.fromEntries(emails.filter((email) => team[email]!.person).map((email) => [email, team[email]!.person!])),
    ...(removed.length ? { removed } : {}),
    ...(formerly.length ? { formerly } : {}),
  }
}

export const readStoredProfile = async (state: StateProvider, name: string): Promise<StoredProfile | null> => parseStored(await state.get(storedKey(name)))

const parseStored = (text: string | null): StoredProfile | null => {
  if (!text) return null
  try {
    const parsed = JSON.parse(text) as StoredProfile
    return isTable(parsed) && isTable(parsed.sections) && typeof parsed.by === "string" ? parsed : null
  } catch {
    return null
  }
}

/** Keep it: a new one only when there is none of that name yet (says whether it wrote). */
export const writeStoredProfile = async (state: StateProvider, name: string, profile: StoredProfile, options: { readonly create?: boolean } = {}): Promise<boolean> =>
  state.put(storedKey(name), JSON.stringify(profile), options.create ? { ifAbsent: true } : {})

export const deleteStoredProfile = async (state: StateProvider, name: string) => state.delete(storedKey(name))

/** Write a change to one down with the team's (`sbx profile history`). */
export const logProfileChange = async (state: StateProvider, name: string, change: Omit<TeamChange, "at">) => {
  const at = new Date().toISOString()
  await state.put(teamLogKey(name, at), JSON.stringify({ ...change, at } satisfies TeamChange))
}

/** Top-level keys a profile's sections may have that are not tables. */
const TOP = new Set(["provider", "locked"])
/** What is never a profile's own on a control plane: its file's alone. */
const NEVER_SECTIONS = new Set(["state", "control", "plugin_policy"])
const SIGN_IN = new Set(["provider", "issuer", "client_id", "scopes", "audience"])

/** Why `setting` ("section.key", or a top-level key) can't be in a profile made on a control plane by this person; undefined when it can. */
export const storedRefusal = (setting: string, admin: boolean, isSettingLocked: (setting: string) => boolean = () => false): string | undefined => {
  const [section, key] = setting.includes(".") ? [setting.slice(0, setting.indexOf(".")), setting.slice(setting.indexOf(".") + 1)] : [setting, undefined]
  if (section === "locked" && !admin) return "locked says which settings personal settings may not overwrite: only an admin of the control plane sets it"
  if (key === undefined) {
    if (!TOP.has(section)) return `${section} is not something a profile made on a control plane has (its sections are tables, "provider" and "locked")`
    if (!admin && isSettingLocked(section)) return `${section} is locked in the config: only an admin of the control plane sets it`
    return undefined
  }
  if (NEVER_SECTIONS.has(section)) return `[${section}] is the control plane's own, from its config file: every profile made there keeps its sandboxes where the control plane does, and is reached through it`
  if (section === "auth" && SIGN_IN.has(key.split(".")[0]!)) return `auth.${key} is how people sign in to the control plane, which is its config file's: one sign-in for every profile it serves`
  if (!admin && isSettingLocked(setting)) return `${setting} is locked in the config: only an admin of the control plane sets it`
  if (!admin && (section === "auth" || teamFileOnly(`${section}.${key.split(".")[0]}`))) {
    return `${section}.${key.split(".")[0]} ${section === "auth" ? "says who may use the profile" : "names credentials or a secret, or where one is sent"}: only an admin of the control plane sets it`
  }
  return undefined
}

/** Every setting the sections have, as "section.key" (and the top-level ones by themselves). */
export const settingsIn = (sections: ProfileSections): string[] =>
  Object.entries(sections).flatMap(([section, value]) => (isTable(value) ? Object.keys(value).map((key) => `${section}.${key}`) : [section]))

/** Why these sections can't be a profile made by this person, or undefined. */
export const sectionsRefusal = (sections: ProfileSections, admin: boolean, isSettingLocked: (setting: string) => boolean = () => false): string | undefined => {
  for (const setting of settingsIn(sections)) {
    const why = storedRefusal(setting, admin, isSettingLocked)
    if (why) return why
  }
  return undefined
}

/**
 * For a command a control plane started: the profiles made there, as it read them for this
 * request. Undefined anywhere else.
 */
export const servedCatalog = (): Catalog | undefined => {
  const path = envOf(STORED_ENV)
  if (!path) return undefined
  // What the control plane read for this request, or nothing at all: never the file alone instead.
  let parsed: Partial<Catalog>
  try {
    parsed = JSON.parse(readFileSync(path, "utf8")) as Partial<Catalog>
  } catch (cause) {
    throw new Error(`what the control plane read of its database for this request (${path}) can't be read: ${cause instanceof Error ? cause.message : String(cause)}`)
  }
  if (!isTable(parsed)) throw new Error(`what the control plane read of its database for this request (${path}) is not what it should be`)
  const defaults = parsed.defaults === undefined ? undefined : isTable(parsed.defaults) && isTable(parsed.defaults.sections) && typeof parsed.defaults.since === "string" ? parsed.defaults : null
  if (defaults === null) throw new Error(`the team's settings the control plane read for this request (${path}) are not what they should be`)
  return { profiles: isTable(parsed.profiles) ? parsed.profiles : {}, team: isTable(parsed.team) ? parsed.team : {}, ...(defaults ? { defaults } : {}) }
}

/**
 * Write them where the commands a control plane starts read them: a file named by what is in it,
 * so that one a command is reading is never changed under it. Says where.
 */
export const catalogSnapshot = (dir: string, catalog: Catalog): string => {
  const text = JSON.stringify(catalog)
  const path = join(dir, `profiles-${createHash("sha256").update(text).digest("hex").slice(0, 16)}.json`)
  if (!existsSync(path)) {
    mkdirSync(dir, { recursive: true, mode: 0o700 })
    const temporary = `${path}.${process.pid}.tmp`
    writeFileSync(temporary, text, { mode: 0o600 })
    renameSync(temporary, path)
  }
  return path
}
