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
 *     teamFileOnly), such as credentials, secrets and the addresses a secret is sent to, the rest
 *     of [auth] (programs that may call it) and which of the people may use it ([access]);
 *   - from anyone signed in: every other setting.
 *
 * Its maker and the admins change it (`sbx profile set`) and remove it (`sbx profile rm`). Every
 * change is written down with the team's (`sbx profile history`).
 *
 * The people are kept there the same way, in one record (core/people.ts, `sbx team`): who may sign
 * in, by which emails, and who of them is an admin. No file names anyone.
 *
 * The control plane reads both as it runs (control/server.ts) and hands them to each command it
 * starts as a file (SBX_STORED_PROFILES), which config.toml's reader adds to the file's own.
 */
import { createHash, randomBytes } from "node:crypto"
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { envOf } from "./context.ts"
import { isAdmin, parsePeople, PEOPLE_KEY, type People } from "./people.ts"
import { accountOf } from "./names.ts"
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
  /** Whom an admin said a schedule's runs are (`schedule.owner`), where that is not its maker (ownerRefusal). */
  readonly scheduleOwner?: string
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
  /** The people (core/people.ts). Undefined: there is no record, so the control plane has no one yet. */
  readonly people?: People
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

export const EMPTY_CATALOG: Catalog = { profiles: {} }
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
  const { catalog, badDefaults } = await readCatalogParts(state)
  if (badDefaults) throw badDefaults
  return catalog
}

/** The same, where team settings that are there and make no sense (`badDefaults`) don't keep the people from being known. */
export const readCatalogParts = async (state: StateProvider): Promise<{ readonly catalog: Catalog; readonly badDefaults?: Error }> => {
  const [profiles, people, text] = await Promise.all([readStoredProfiles(state), readPeople(state), state.get(DEFAULTS_KEY)])
  const catalog: Catalog = { profiles, ...(people ? { people } : {}) }
  try {
    const defaults = parseTeamDefaults(text, state.description)
    return { catalog: { ...catalog, ...(defaults ? { defaults } : {}) } }
  } catch (cause) {
    return { catalog, badDefaults: cause as Error }
  }
}

/** The people, or undefined when there is no record at all; one that can't be read is an error (PeopleUnreadable), never "no one". */
export const readPeople = async (state: StateProvider): Promise<People | undefined> => {
  const text = await state.get(PEOPLE_KEY)
  return text === null ? undefined : parsePeople(text, state.description)
}

/** The team's settings, or undefined when none were ever kept here; what is there but can't be read is an error, never "none". */
export const readTeamDefaults = async (state: StateProvider): Promise<TeamDefaults | undefined> => parseTeamDefaults(await state.get(DEFAULTS_KEY), state.description)

const parseTeamDefaults = (text: string | null, from: string): TeamDefaults | undefined => {
  if (!text) return undefined
  let parsed: TeamDefaults
  try {
    parsed = JSON.parse(text) as TeamDefaults
  } catch (cause) {
    throw new Error(`the team's settings kept in ${from} (${DEFAULTS_KEY}) are not JSON: ${cause instanceof Error ? cause.message : String(cause)}`)
  }
  if (!isTable(parsed) || !isTable(parsed.sections) || typeof parsed.since !== "string") throw new Error(`the team's settings kept in ${from} (${DEFAULTS_KEY}) are not what they should be`)
  return parsed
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

/** The same with its exact text: what a change is written over. */
export const readStoredText = async (state: StateProvider, name: string): Promise<{ readonly text: string; readonly stored: StoredProfile } | null> => {
  const text = await state.get(storedKey(name))
  const stored = parseStored(text)
  return stored ? { text: text!, stored } : null
}

/** Top-level keys a profile's sections may have that are not tables. */
const TOP = new Set(["provider", "locked"])
/** What is never a profile's own on a control plane: its file's alone. */
const NEVER_SECTIONS = new Set(["state", "control", "plugin_policy"])
const SIGN_IN = new Set(["provider", "issuer", "client_id", "scopes", "audience"])
/** What once named people in a profile's [auth], and names no one now. */
const NO_ACCOUNTS = new Set(["allow", "allow_domain", "admins", "people", "removed", "formerly"])

/** Whether the sections still have any of them: put back from a backup, or kept beside `access.people` for a way back. */
export const saysAccounts = (sections: ProfileSections): boolean => isTable(sections.auth) && Object.keys(sections.auth).some((key) => NO_ACCOUNTS.has(key))

/** The sections without them. */
export const withoutAccounts = (sections: ProfileSections): ProfileSections => {
  if (!isTable(sections.auth)) return sections
  const { auth, ...rest } = sections
  const kept = Object.fromEntries(Object.entries(auth as Record<string, unknown>).filter(([key]) => !NO_ACCOUNTS.has(key)))
  return { ...rest, ...(Object.keys(kept).length ? { auth: kept } : {}) }
}

/**
 * A stored profile as it is read. One that still says by email whom it is for (put back from a
 * backup, say) is open to nobody until an admin says whom by name: never to everyone, for a list
 * that is not read any more.
 */
export const asRead = (sections: ProfileSections): ProfileSections => {
  const access = isTable(sections.access) ? sections.access : {}
  if (access.people !== undefined || !saysAccounts(sections)) return sections
  return { ...sections, access: { ...access, people: ["(nobody: its auth.allow is by email, which is not read any more)"] } }
}

/** Whose a schedule's runs are, as these sections say it: "" for no one's. */
export const scheduleOwnerOf = (sections: ProfileSections): string => {
  const owner = isTable(sections.schedule) ? sections.schedule.owner : undefined
  return typeof owner === "string" ? owner.trim() : ""
}

/**
 * Why the runs of a stored profile's schedule are not made as `owner`, or undefined when they are:
 * they get that person's secrets and identity, and what they run is the profile's to say. So it is
 * the maker, or someone an admin chose (kept with the profile, `scheduleOwner`), or anyone where the
 * maker is an admin.
 */
export const ownerRefusal = (stored: StoredProfile, owner: string, people: People | undefined): string | undefined => {
  if (!owner || accountOf(owner) === accountOf(stored.by) || isAdmin(people, stored.by)) return undefined
  if (stored.scheduleOwner !== undefined && accountOf(stored.scheduleOwner) === accountOf(owner)) return undefined
  return `schedule.owner is ${owner}, whose secrets and identity its runs would have, and ${stored.by}, who made it, is no admin: an admin says it again (\`sbx profile set NAME schedule.owner ${owner}\`)`
}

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
  if (section === "auth" && NO_ACCOUNTS.has(key.split(".")[0]!)) return `auth.${key} is no setting: who signs in is the control plane's team (\`sbx team ls\`), and which of them may use a profile is access.people`
  if (!admin && (section === "auth" || section === "access" || teamFileOnly(`${section}.${key.split(".")[0]}`))) {
    return `${section}.${key.split(".")[0]} ${section === "auth" || section === "access" ? "says who may use the profile" : "names credentials or a secret, or where one is sent"}: only an admin of the control plane sets it`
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
  const people = parsed.people === undefined ? undefined : parsePeople(JSON.stringify(parsed.people), path)
  return { profiles: isTable(parsed.profiles) ? parsed.profiles : {}, ...(people ? { people } : {}), ...(defaults ? { defaults } : {}) }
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
