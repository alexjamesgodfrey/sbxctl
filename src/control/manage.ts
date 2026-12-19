/**
 * Profiles and people made on a control plane (core/stored-profiles.ts): the commands that do it,
 * in their two halves.
 *
 *   - served: what the `sbx` a control plane starts for one request does, as the person who asked
 *     (`profile add`, `profile rm`, `profile set` of a profile made there, `team ...`). It reads
 *     and writes where the control plane keeps them, and says what it did as a JSON document.
 *   - client: what a person's machine does with the same commands: finds the control plane it is
 *     signed in to and runs them there (`--control`, `team`).
 */
import { readFileSync } from "node:fs"
import { parse, stringify } from "smol-toml"
import { personOf } from "../core/auth.ts"
import { lockedProblems } from "../core/check.ts"
import { servedAdmin, servedEmail, servedUser } from "../core/served.ts"
import type { Root } from "../core/config.ts"
import { PROFILE_NAME_RULE, PROFILE_RE } from "../core/names.ts"
import { envOf } from "../core/context.ts"
import { say } from "../core/host.ts"
import { fail } from "../core/provider.ts"
import { PROFILE_KEYS, isSetting, SETTABLE } from "../core/settings.ts"
import type { StateProvider } from "../core/state-provider.ts"
import {
  DEFAULTS_PROFILE,
  deleteStoredProfile,
  EMAIL_RE,
  logProfileChange,
  PERSON_RE,
  readStoredProfile,
  readTeam,
  sectionsRefusal,
  settingsIn,
  storedRefusal,
  writeStoredProfile,
  writeTeam,
  type ProfileSections,
  type TeamMember,
} from "../core/stored-profiles.ts"
import { renamePins } from "../core/rename.ts"
import { PLUGIN_DECL_NAME_RE } from "../core/external-plugins.ts"
import { isConfigTagKey } from "../core/tags.ts"
import { teamKey, teamLogKey, teamLogPrefix, withTeamValue, type TeamChange } from "../core/team-settings.ts"
import { randomBytes } from "node:crypto"
import { catalogStateOf, checkedLocked, isLocked, mergeLocked, profileWithTeam, todaysName, validateAndPreloadProfilePlugins } from "../core/toml.ts"

const printJson = (value: unknown) => console.log(JSON.stringify(value, null, 2))
const isTable = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value)
const text = (cause: unknown) => (cause instanceof Error ? cause.message : String(cause))

const merge = (base: Record<string, unknown>, over: Record<string, unknown>): Record<string, unknown> => {
  const out: Record<string, unknown> = structuredClone(base)
  for (const [key, value] of Object.entries(over)) out[key] = isTable(value) && isTable(out[key]) ? merge(out[key] as Record<string, unknown>, value) : structuredClone(value)
  return out
}

/** A profile's sections as given: JSON (an object), else TOML. */
export const parseSections = (given: string): ProfileSections => {
  const trimmed = given.trim()
  if (!trimmed) return {}
  let parsed: unknown
  try {
    parsed = trimmed.startsWith("{") ? JSON.parse(trimmed) : parse(trimmed)
  } catch (cause) {
    throw fail(`--settings is a profile's sections, as TOML ([sandbox]\nrepo = "acme/app") or as JSON ({"sandbox": {"repo": "acme/app"}}): ${text(cause).split("\n")[0]}`)
  }
  if (!isTable(parsed)) throw fail("--settings is a profile's sections: a table of tables")
  // Written as a whole [profiles.NAME] table: what is in it.
  return parsed
}

/** A value as `sbx profile set` takes it: TOML (false, 16384, "x", ["a"]), else the text as a string. */
export const valueOf = (given: string): unknown => {
  try {
    return (parse(`v = ${given}`) as { v: unknown }).v
  } catch {
    return given
  }
}

const isTagSetting = (key: string) => key.startsWith("tags.") && isConfigTagKey(key.slice("tags.".length))
const isPluginSetting = (key: string) => key.startsWith("plugins.") && PLUGIN_DECL_NAME_RE.test(key.slice("plugins.".length))

/** `--set SECTION.KEY=VALUE`, each, into the sections. */
export const withSets = (sections: ProfileSections, sets: ReadonlyArray<string>): ProfileSections => {
  let out = sections
  for (const one of sets) {
    const at = one.indexOf("=")
    const key = at > 0 ? todaysName(one.slice(0, at).trim()) : ""
    if (!/^[\w-]+(\.[\w-]+)?$/.test(key) && !isTagSetting(key) && !isPluginSetting(key)) throw fail(`--set is SECTION.KEY=VALUE (sandbox.cpu=8, sandbox.repo=acme/app), not ${JSON.stringify(one)}`)
    out = withTeamValue(out, key, valueOf(one.slice(at + 1)))
  }
  return out
}

// ---------------------------------------------------------------- served: on the control plane

export interface Asker {
  readonly person: string
  readonly admin: boolean
}

export const asker = (): Asker => ({ person: servedUser() ?? "", admin: servedAdmin() })

/** Where this control plane keeps what is made on it. */
export const catalogOf = (root: Root): StateProvider => {
  if (!root.toml || !root.path.endsWith(".toml")) throw fail("this control plane's configuration is code, so profiles and people are not made on it: add them to the code")
  let state: StateProvider | undefined
  try {
    state = catalogStateOf(root.toml, root.path)
  } catch (cause) {
    throw fail(`its [defaults] do not resolve, so nothing can be kept: ${text(cause)}`)
  }
  if (!state) throw fail(`this control plane keeps nothing of its own: its config (${root.path}) has no [defaults.state], where profiles and people made on it would be kept`)
  return state
}

/** The file's own profile, as it is in the file itself (not one made here). */
const ownFile = (root: Root): Record<string, any> => parse(readFileSync(root.path, "utf8")) as Record<string, any>

const defaultsLockedOf = (root: Root): string[] =>
  checkedLocked((message) => {
    throw fail(message)
  }, root.toml?.defaults?.locked)

/** Why these sections are no profile: an unknown setting, or one that does not resolve. Says nothing when they are one. */
const checkSections = async (
  root: Root,
  name: string,
  sections: ProfileSections,
  options: { readonly touchedPlugins?: ReadonlySet<string>; readonly dryRun?: boolean } = {},
) => {
  for (const setting of settingsIn(sections)) {
    const [section, key] = setting.includes(".") ? [setting.slice(0, setting.indexOf(".")), setting.slice(setting.indexOf(".") + 1)] : ["", setting]
    if (!isSetting(section, key)) throw fail(`there is no setting ${setting}: \`sbx profile settings NAME\` lists them (\`sbx skill show config\` says what each does)`)
  }
  if (sections.locked !== undefined) {
    const problems = lockedProblems(sections.locked, `profiles.${name}`)
    if (problems.length) throw fail(problems[0]!.message)
  }
  const candidate = { ...root.toml, profiles: { ...(root.toml?.profiles ?? {}), [name]: sections } }
  try {
    await validateAndPreloadProfilePlugins(candidate, root.path, name, undefined, {
      touchedPlugins: options.touchedPlugins,
      cachedOnly: options.dryRun,
    })
    profileWithTeam(candidate, name, {}, root.path, options.dryRun ? { allowUncachedPlugins: true } : undefined)
  } catch (cause) {
    throw fail(`${name} would not be a profile that works, so it was not kept: ${text(cause).replace(new RegExp(`^profile ${name}: `), "")}`)
  }
}

export interface AddGiven {
  readonly name: string
  readonly provider?: string
  readonly repo?: string
  readonly like?: string
  readonly set: ReadonlyArray<string>
  readonly settings?: string
  readonly dryRun: boolean
  readonly json: boolean
}

/** `profile add` as a control plane runs it: a profile for everyone there, kept there. */
export const addServed = async (root: Root, given: AddGiven): Promise<number> => {
  const who = asker()
  const state = catalogOf(root)
  const { name } = given
  if (!PROFILE_RE.test(name) || name === DEFAULTS_PROFILE) throw fail(`"${name}" is not a name a profile can have here: ${PROFILE_NAME_RULE}${name === DEFAULTS_PROFILE ? ` (and not "${DEFAULTS_PROFILE}")` : ""}`)
  if (root.names.includes(name)) throw fail(`there is a profile called ${name} already: choose another name (\`sbx profile ls\`), or change it with \`sbx profile set ${name} SECTION.KEY VALUE\``)
  let sections: ProfileSections = {}
  if (given.like !== undefined) {
    if (!root.names.includes(given.like)) throw fail(`--like ${given.like}: there is no profile called ${given.like} here (\`sbx profile ls\`)`)
    sections = structuredClone((root.toml?.profiles?.[given.like] ?? {}) as ProfileSections)
  }
  if (given.settings !== undefined) sections = merge(sections, parseSections(given.settings))
  sections = withSets(sections, given.set)
  if (given.provider !== undefined) {
    if (!["modal", "exe", "nitro"].includes(given.provider)) throw fail(`--provider is modal, exe or nitro, not ${JSON.stringify(given.provider)}`)
    sections.provider = given.provider
  }
  if (given.repo !== undefined) sections = withTeamValue(sections, "sandbox.repo", given.repo)
  const defaultsLocked = defaultsLockedOf(root)
  const refused = sectionsRefusal(sections, who.admin, (setting) => isLocked(setting, defaultsLocked))
  if (refused) throw fail(`${name} was not made: ${refused}`)
  const touchedPlugins = new Set(Object.keys(isTable(sections.plugins) ? sections.plugins : {}))
  await checkSections(root, name, sections, { touchedPlugins, dryRun: given.dryRun })
  const at = new Date().toISOString()
  if (!given.dryRun) {
    if (!(await writeStoredProfile(state, name, { sections, by: who.person, at }, { create: true }))) throw fail(`someone made a profile called ${name} just now: choose another name`)
    await logProfileChange(state, name, { person: who.person, setting: "(made)", before: null, after: sections })
  }
  say(`${given.dryRun ? "would make" : "made"} ${name} on the control plane, for everyone who signs in to it${settingsIn(sections).length ? ` (${settingsIn(sections).join(", ")})` : " (its [defaults] alone)"}`)
  if (!given.dryRun) say(`next: \`sbx up NAME -p ${name}\`; \`sbx profile settings ${name}\` says what it is`)
  if (given.json) printJson({ profile: name, made: !given.dryRun, dryRun: given.dryRun, by: who.person, at, sections, kept: "control plane" })
  return 0
}

/** The profile made here, and whether the one who asked may change it; fails when it is not one. */
const madeHere = async (root: Root, state: StateProvider, name: string, doing: string) => {
  const stored = await readStoredProfile(state, name)
  if (!stored) {
    if (root.names.includes(name)) throw fail(`${name} is in the control plane's config file, not made on it: only that file ${doing} it`)
    throw fail(`there is no profile called ${name} (\`sbx profile ls\`)`)
  }
  const who = asker()
  if (!who.admin && stored.by !== who.person) throw fail(`${name} was made by ${stored.by}: only they or an admin of the control plane ${doing} it`)
  return stored
}

/** `profile rm` as a control plane runs it: one made there, once it has no sandboxes. */
export const rmServed = async (root: Root, name: string, sandboxes: () => Promise<ReadonlyArray<string>>, json: boolean): Promise<number> => {
  const state = catalogOf(root)
  await madeHere(root, state, name, "removes")
  const left = await sandboxes()
  if (left.length) throw fail(`${name} still has sandboxes: ${left.join(", ")}. Remove them first (\`sbx rm ${left.join(" ")} -p ${name}\`), or they'd be left with no profile to wake or remove them with`)
  await deleteStoredProfile(state, name)
  await state.delete(teamKey(name))
  await logProfileChange(state, name, { person: asker().person, setting: "(removed)", before: null, after: null })
  say(`removed ${name} from the control plane: nobody can use it any more`)
  if (json) printJson({ removed: name, kept: "control plane" })
  return 0
}

/**
 * `profile rename` as a control plane runs it: one made there, by its maker or an admin, once it
 * has no sandboxes. What is kept for it here moves with it: the team's settings, each person's
 * own, and its history. Settings whose default is made from its name are pinned to the old one.
 */
export const renameServed = async (root: Root, from: string, to: string, sandboxes: () => Promise<ReadonlyArray<string>>, json: boolean): Promise<number> => {
  const state = catalogOf(root)
  const stored = await madeHere(root, state, from, "renames")
  if (!PROFILE_RE.test(to) || to === DEFAULTS_PROFILE) throw fail(`"${to}" is not a name a profile can have here: ${PROFILE_NAME_RULE}${to === DEFAULTS_PROFILE ? ` (and not "${DEFAULTS_PROFILE}")` : ""}`)
  if (root.names.includes(to)) throw fail(`there is a profile called ${to} already: choose another name (\`sbx profile ls\`)`)
  const left = await sandboxes()
  if (left.length) throw fail(`${from} still has sandboxes: ${left.join(", ")}. A sandbox keeps the name of the profile it was made with, so remove them first (\`sbx rm ${left.join(" ")} -p ${from}\`), or keep the name`)
  const pins = renamePins(root.describe?.(from), from)
  const sections = structuredClone(stored.sections)
  for (const pin of pins) {
    const [section, key] = pin.setting.split(".") as [string, string]
    sections[section] = { ...(isTable(sections[section]) ? sections[section] : {}), [key]: pin.value }
  }
  const person = asker().person
  const at = new Date().toISOString()
  if (!(await writeStoredProfile(state, to, { ...stored, sections, changedAt: at }, { create: true }))) throw fail(`someone made a profile called ${to} just now: choose another name`)
  // What is kept under its name: copied to the new one first, then taken away from the old.
  const team = await state.get(teamKey(from))
  if (team !== null) await state.put(teamKey(to), team)
  const people = await state.list(`settings/${from}/`)
  for (const { key, value } of people) await state.put(`settings/${to}/${key.slice(`settings/${from}/`.length)}`, value)
  const history = await state.list(teamLogPrefix(from))
  for (const { key, value } of history) await state.put(`${teamLogPrefix(to)}${key.slice(teamLogPrefix(from).length)}`, value)
  await logProfileChange(state, to, { person, setting: "(renamed)", before: from, after: to })
  await deleteStoredProfile(state, from)
  if (team !== null) await state.delete(teamKey(from))
  for (const { key } of [...people, ...history]) await state.delete(key)
  say(`renamed ${from} to ${to} on the control plane, for everyone who signs in to it: \`sbx profile ls\` on their machines shows the new name`)
  for (const pin of pins) say(`kept: ${pin.setting} = ${JSON.stringify(pin.value)}, ${pin.why}, made under the old name`)
  say(`kept under the old name ${from}: sessions recorded under it, and a repo's config that extends it (the repo's file names the profile it builds on)`)
  if (json) printJson({ renamed: from, to, by: person, at, pinned: Object.fromEntries(pins.map((p) => [p.setting, p.value])), moved: { teamSettings: team !== null, personSettings: people.length, history: history.length }, kept: "control plane" })
  return 0
}

/** Whether `profile set` of this setting changes a profile made here as it was made (and not the team's settings, or the person's own). */
export const isStoredSet = (root: Root, name: string): boolean => (root.toml?.profiles?.[name] !== undefined && !(name in (ownFile(root).profiles ?? {})))

/** Update one setting of a stored profile on the control plane; returns whether it changed. */
export const writeStoredSetting = async (root: Root, name: string, key: string, value: unknown): Promise<{ readonly changed: boolean }> => {
  const state = catalogOf(root)
  const who = asker()
  const existing = await readStoredProfile(state, name)
  const effectiveLocked = existing
    ? checkedLocked((message) => {
        throw fail(message)
      }, mergeLocked(root.toml?.defaults?.locked, existing.sections.locked))
    : defaultsLockedOf(root)
  if (existing && !who.admin && existing.by !== who.person && isLocked(key, effectiveLocked)) {
    throw fail(`${key} is locked in ${name}'s config: personal settings may not overwrite it`)
  }
  const stored = await madeHere(root, state, name, "changes")
  const why = storedRefusal(key, who.admin, (setting) => isLocked(setting, effectiveLocked))
  if (why) throw fail(`${key} was not changed: ${why}`)
  if (value !== undefined && !SETTABLE.includes(key) && !/^repo\.[\w.-]+$/.test(key) && !isTagSetting(key) && !isPluginSetting(key) && !(key in PROFILE_KEYS)) throw fail(`there is no setting ${key}: \`sbx profile settings ${name}\` lists them`)
  if (key === "locked" && value !== undefined) {
    const problems = lockedProblems(value, `profiles.${name}`)
    if (problems.length) throw fail(problems[0]!.message)
  }
  const before = key.includes(".") ? (stored.sections[key.split(".")[0]!] as Record<string, unknown> | undefined)?.[key.slice(key.indexOf(".") + 1)] : stored.sections[key]
  if (JSON.stringify(before) === JSON.stringify(value)) return { changed: false }
  const sections = withTeamValue(stored.sections, key, value)
  await checkSections(root, name, sections, value !== undefined && isPluginSetting(key) ? { touchedPlugins: new Set([key.slice("plugins.".length)]) } : {})
  await writeStoredProfile(state, name, { ...stored, sections, changedAt: new Date().toISOString() })
  await logProfileChange(state, name, { person: who.person, setting: key, before: before ?? null, after: value ?? null })
  return { changed: true }
}

/** `profile set` and `unset` of a profile made here, by its maker or an admin: the profile itself changes. */
export const setStoredServed = async (root: Root, name: string, key: string, value: unknown, json: boolean): Promise<number> => {
  const { changed } = await writeStoredSetting(root, name, key, value)
  if (!changed) {
    say(`${key} of ${name} was already ${value === undefined ? "unset" : stringify({ v: value }).replace(/^v = /, "").trim()}`)
    if (json) printJson({ profile: name, setting: key, value: value ?? null, changed: false, kept: "control plane", layer: "profile" })
    return 0
  }
  say(value === undefined ? `${name}: ${key} unset (the profile's, for everyone, kept by the control plane)` : `${name}: ${key} = ${stringify({ v: value }).replace(/^v = /, "").trim()} (the profile's, for everyone, kept by the control plane)`)
  if (json) printJson({ profile: name, setting: key, value: value ?? null, changed: true, kept: "control plane", layer: "profile" })
  return 0
}

/** Who may sign in to the control plane: its first admins (its file's) and the team kept on it. */
export const teamOf = async (root: Root, state: StateProvider) => {
  const file = (ownFile(root).defaults?.auth ?? {}) as Record<string, any>
  const auth = (root.toml?.defaults?.auth ?? {}) as Record<string, any>
  const list = (value: unknown) => (Array.isArray(value) ? value.map((one) => String(one).toLowerCase()) : [])
  const nameOf = (email: string, kept?: TeamMember) => {
    try {
      return kept?.person ?? personOf(email)
    } catch {
      return null
    }
  }
  const all = await readTeam(state)
  // Those taken off are kept only as that (a tombstone), and are no one's member.
  const kept = Object.fromEntries(Object.entries(all).filter(([, one]) => !one.removed))
  const fromFile = list(file.admins)
  const members = [
    ...fromFile.map((email) => ({ email, name: nameOf(email, all[email]), admin: true, from: "config file" as const, ...(all[email]?.formerly?.length ? { formerly: all[email]!.formerly! } : {}) })),
    ...Object.entries(kept)
      .filter(([email]) => !fromFile.includes(email))
      .map(([email, one]) => ({ email, name: nameOf(email, one), admin: one.admin, from: "control plane" as const, by: one.by, at: one.at, ...(one.formerly?.length ? { formerly: one.formerly } : {}) })),
  ]
  const programs = (Array.isArray(auth.also) ? auth.also : []).filter((one: any) => isTable(one) && typeof one.person === "string").map((one: any) => ({ name: String(one.person), issuer: String(one.issuer ?? "") }))
  return { members, kept, all, fromFile, ...(auth.allow_domain ? { allowDomain: String(auth.allow_domain) } : {}), programs }
}

export interface TeamGiven {
  readonly action: string
  readonly email?: string
  /** --admin: true; --not-admin: false; neither: as they were. */
  readonly admin?: boolean
  readonly name?: string
  readonly json: boolean
}

/** `team ls`, `add` and `rm` as a control plane runs them. */
export const teamServed = async (root: Root, given: TeamGiven): Promise<number> => {
  const state = catalogOf(root)
  const { TEAM_KEY } = await import("../core/stored-profiles.ts")
  // As read: written only over exactly this, so that two admins can't lose a change.
  const read = await state.get(TEAM_KEY)
  const team = await teamOf(root, state)
  const keep = async (email: string, before: unknown, after: TeamMember, next: Record<string, TeamMember>) =>
    writeRecorded(state, [{ name: DEFAULTS_PROFILE, change: { person: who.person, setting: `(team) ${email}`, before: before ?? null, after } }], [{ key: TEAM_KEY, value: JSON.stringify(next), ...(read === null ? { ifAbsent: true } : { ifValueEquals: read }) }])
  const who = asker()
  if (given.action === "ls") {
    if (given.json) printJson({ members: team.members, allowDomain: team.allowDomain ?? null, programs: team.programs, you: who.person, admin: who.admin })
    else {
      for (const one of team.members) console.log(`${one.email.padEnd(36)} ${(one.name ?? "-").padEnd(14)} ${one.admin ? "admin" : "     "}  ${one.from}`)
      if (team.allowDomain) console.log(`and everyone at ${team.allowDomain}`)
      for (const one of team.programs) console.log(`program ${one.name} (${one.issuer})`)
    }
    return 0
  }
  if (!who.admin) throw fail(`only an admin of the control plane ${given.action === "add" ? "lets people in" : "takes people out"}: \`sbx team ls\` says who the admins are`)
  const email = (given.email ?? "").trim().toLowerCase()
  if (!EMAIL_RE.test(email)) throw fail(`${JSON.stringify(given.email ?? "")} is not an email: the one the person signs in with`)
  // A first admin (the file's) stays one and stays on the team, so that nobody is locked out; their name in sandboxes is the team's.
  if (team.fromFile.includes(email) && (given.action === "rm" || given.admin === false)) throw fail(`${email} is one of the control plane's first admins, in its config file ([defaults.auth] admins), so that nobody is locked out: only that file changes it`)
  const now = { ...team.all }
  if (given.action === "rm") {
    if (!now[email] || now[email]!.removed) throw fail(`${email} was not let in here (\`sbx team ls\`)`)
    // Kept as taken off: an edge token or a domain sign-in of theirs is then known to be gone.
    // Their name stays with them: what was made for them by it (an AWS role) is known to be theirs.
    const was = now[email]
    now[email] = { admin: false, removed: true, ...(now[email]!.person ? { person: now[email]!.person! } : {}), by: who.person, at: new Date().toISOString() }
    await keep(email, was, now[email]!, now)
    say(`${email} can no longer sign in to the control plane (their sandboxes stay: \`sbx ls\`)`)
    if (given.json) printJson({ removed: email, kept: "control plane" })
    return 0
  }
  if (given.name !== undefined && (!PERSON_RE.test(given.name) || given.name === "root" || given.name === "cron")) throw fail(`--name is what they are called in sandboxes: lowercase letters, digits, - and _, starting with a letter, 32 at most (not root or cron)`)
  const before = now[email]?.removed ? undefined : now[email]
  const person = given.name ?? before?.person
  let named: string
  try {
    named = person ?? personOf(email)
  } catch {
    throw fail(`${email} gives no name to use in sandboxes: --name NAME`)
  }
  // A name another email has is refused only as a new one: one this email has already (given to
  // both on purpose, `sbx team merge`) stays as it is when something else of theirs changes.
  const taken = named === before?.person ? undefined : team.members.find((one) => one.email !== email && one.name === named)
  if (taken) throw fail(`${taken.email} is called ${named} in sandboxes already: give ${email} another, --name NAME, or, when they are the same person, \`sbx team merge ${email} --into ${named}\``)
  // An admin stays one, and someone else stays not one, unless --admin or --not-admin says otherwise.
  const admin = team.fromFile.includes(email) || (given.admin === undefined ? (before?.admin ?? false) : given.admin)
  if (!admin && before?.admin && email === (servedEmail() ?? "").toLowerCase()) throw fail("you can't take back your own admin: another admin does that")
  const was = now[email]
  // The names they had before a merge stay theirs (`sbx team merge`): nobody else takes one up.
  now[email] = { admin, ...(person ? { person } : {}), ...(before?.formerly?.length ? { formerly: before.formerly } : {}), by: who.person, at: before?.at ?? new Date().toISOString() }
  await keep(email, was, now[email]!, now)
  say(`${email} ${before ? "is now" : "can sign in to the control plane, as"} ${named}${now[email]!.admin ? ", an admin" : ""}`)
  if (given.json) printJson({ email, name: named, admin: now[email]!.admin, added: !before, kept: "control plane" })
  return 0
}

// ---------------------------------------------------------------- client: on a person's machine

/**
 * The control plane a command that is about it goes to: that of the profile named (or the default
 * one), else the only one this machine is signed in to.
 */
export const controlPlaneFor = async (root: Root | null, named: string | undefined): Promise<string> => {
  const name = named ?? root?.defaultProfile
  if (root && name && root.names.includes(name)) {
    const handed = root.handed?.[name]
    if (handed) return handed
    try {
      await root.preloadProfile?.(name)
      const url = root.profile(name).direct?.control?.url
      if (url) return url
    } catch {
      // One that does not resolve here says nothing of where its control plane is.
    }
    if (named) throw fail(`profile ${named} has no control plane ([control] url): -p names a profile of the control plane to use, or leave it out when this machine is signed in to one`)
  }
  const { signedInUrls } = await import("./client.ts")
  const urls = signedInUrls()
  if (urls.length === 1) return urls[0]!
  throw fail(urls.length ? `this machine is signed in to several control planes (${urls.join(", ")}): -p PROFILE, one of the profiles of the one to use` : "this machine is signed in to no control plane: `sbx login URL` first")
}

// ---------------------------------------------------------------- the team's settings, kept on the control plane

export interface TeamSettingsGiven {
  readonly action: "settings" | "set" | "unset" | "history" | "import"
  readonly setting?: string
  /** For `set`: as typed (TOML, else text). */
  readonly value?: string
  /** For `import`: the config file's text, and where it came from. */
  readonly file?: { readonly text: string; readonly from: string }
  readonly dryRun?: boolean
  readonly json: boolean
}

const literal = (value: unknown) => stringify({ v: value }).replace(/^v = /, "").trim()

/**
 * Changes, each only over exactly what was read (`ifValueEquals`, `ifAbsent`), and what writes
 * them down: one write where the store can; else the changes first and their records after, so
 * that nothing is recorded that did not happen. A change made meanwhile by someone else fails it.
 */
export const writeRecorded = async (
  state: StateProvider,
  records: ReadonlyArray<{ readonly name: string; readonly change: Omit<TeamChange, "at"> }>,
  writes: ReadonlyArray<{ readonly key: string; readonly value: string; readonly ifAbsent?: boolean; readonly ifValueEquals?: string }>,
) => {
  const at = new Date().toISOString()
  const logs = records.map((one) => ({ key: teamLogKey(one.name, at), value: JSON.stringify({ ...one.change, at } satisfies TeamChange) }))
  const lost = "nothing was changed: what it would change was changed meanwhile (by another admin?); read it again and try again"
  if (state.transactWrite && logs.length + writes.length <= 25) {
    const ok = await state.transactWrite([
      ...writes.map((one) => ({ op: "put" as const, key: one.key, value: one.value, ...(one.ifAbsent ? { ifAbsent: true } : {}), ...(one.ifValueEquals !== undefined ? { ifValueEquals: one.ifValueEquals } : {}) })),
      ...logs.map((one) => ({ op: "put" as const, key: one.key, value: one.value })),
    ])
    if (!ok) throw fail(lost)
    return
  }
  for (const [i, one] of writes.entries()) {
    const done = await state.put(one.key, one.value, { ...(one.ifAbsent ? { ifAbsent: true } : {}), ...(one.ifValueEquals !== undefined ? { ifValueEquals: one.ifValueEquals } : {}) })
    if (!done) throw fail(i === 0 ? lost : `${lost} (some of it was kept: ${writes.slice(0, i).map((w) => w.key).join(", ")})`)
  }
  for (const one of logs) await state.put(one.key, one.value)
}

/** `team settings`, `set`, `unset`, `history` and `settings import` as a control plane runs them. */
export const teamSettingsServed = async (root: Root, given: TeamSettingsGiven): Promise<number> => {
  const { readTeamDefaults, writeTeamDefaults, readTeam, writeTeam } = await import("../core/stored-profiles.ts")
  const { readTeamLog } = await import("../core/team-settings.ts")
  const { teamDefaultRefusal, TEAM_ONLY, TEAM_ONLY_ABOUT, splitFile, bootstrapOf } = await import("./../core/team-defaults.ts")
  const { teamRolesOf, readRolesStatus } = await import("./person-roles.ts")
  const { withCatalog, defaultsProfileOf } = await import("../core/toml.ts")
  const state = catalogOf(root)
  const who = asker()
  const { DEFAULTS_KEY: KEPT_KEY, TEAM_KEY: PEOPLE_KEY } = await import("../core/stored-profiles.ts")
  // As read: a change is written only over exactly this, so that two admins can't lose one.
  const keptText = await state.get(KEPT_KEY)
  const kept = await readTeamDefaults(state)
  const peopleText = await state.get(PEOPLE_KEY)
  const file = ownFile(root)

  if (given.action === "history") {
    const changes = await readTeamLog(state, DEFAULTS_PROFILE)
    if (given.json) printJson({ changes })
    else if (!changes.length) say("no change to the team's settings yet")
    else for (const one of changes) console.log(`${one.at}  ${one.person.padEnd(14)} ${one.setting} ${one.before === null ? "(unset)" : literal(one.before)} -> ${one.after === null ? "(unset)" : literal(one.after)}`)
    return 0
  }

  if (given.action === "settings") {
    const rows: { setting: string; value: unknown; from: string }[] = []
    const add = (sections: Record<string, unknown>, from: string) => {
      for (const setting of settingsIn(sections)) {
        const [section, key] = setting.includes(".") ? [setting.slice(0, setting.indexOf(".")), setting.slice(setting.indexOf(".") + 1)] : [setting, undefined]
        rows.push({ setting, value: key === undefined ? sections[section] : (sections[section] as Record<string, unknown>)[key], from })
      }
    }
    add((bootstrapOf(file).defaults ?? {}) as Record<string, unknown>, "config file (bootstrap)")
    if (kept) add(kept.sections, "control plane")
    const roles = await readRolesStatus(state).catch(() => undefined)
    if (given.json) {
      printJson({ settings: rows, kept: kept ? { since: kept.since, ...(kept.from ? { from: kept.from } : {}) } : null, teamOnly: TEAM_ONLY_ABOUT, awsRoles: roles ?? null })
      return 0
    }
    if (!kept) say(`no team settings are kept on the control plane yet: \`sbx team settings import FILE\` puts a config file's there`)
    for (const row of rows) console.log(`${row.setting.padEnd(34)} ${literal(row.value).slice(0, 80).padEnd(40)} ${row.from}`)
    if (roles) {
      console.log(`\nAWS roles under ${roles.path} (${roles.at}): ${roles.ok ? "as they should be" : "NOT as they should be"}; ${roles.roles.length} roles${roles.created.length ? `, made ${roles.created.join(", ")}` : ""}${roles.removed.length ? `, removed ${roles.removed.join(", ")}` : ""}`)
      for (const error of roles.errors) console.log(`  refused: ${error}`)
      for (const skipped of roles.skipped) console.log(`  left out: ${skipped}`)
    }
    return 0
  }

  if (!who.admin) throw fail("only an admin of the control plane changes the team's settings: `sbx team ls` says who the admins are")

  if (given.action === "import") {
    const { sectionsRefusal, storedKey, TEAM_KEY, DEFAULTS_KEY } = await import("../core/stored-profiles.ts")
    const { teamRefusals } = await import("../core/team-defaults.ts")
    const source = given.file?.text ?? ""
    let parsed: Record<string, unknown>
    try {
      parsed = parse(source) as Record<string, unknown>
    } catch (cause) {
      throw fail(`${given.file?.from ?? "the file"} is not TOML: ${String(cause instanceof Error ? cause.message : cause).split("\n")[0]}`)
    }
    const firstsOf = (Array.isArray((file.defaults as Record<string, any> | undefined)?.auth?.admins) ? ((file.defaults as Record<string, any>).auth.admins as unknown[]) : []).map((one) => String(one).toLowerCase())
    const split = splitFile(parsed, firstsOf)
    // What can't be the team's, or a profile here: refused, saying where each goes instead.
    const refused = [
      ...teamRefusals(split.defaults),
      ...Object.entries(split.profiles).flatMap(([name, sectionsOf]) => {
        const why = sectionsRefusal(sectionsOf, true)
        return why ? [`[profiles.${name}]: ${why}`] : []
      }),
    ]
    if (refused.length) throw fail(`nothing imported: ${refused.join("; ")}`)
    const now = new Date().toISOString()
    // Settings: the file's, over what is kept.
    const before = kept?.sections ?? {}
    let sections: ProfileSections = structuredClone(before)
    const changed: { setting: string; before: unknown; after: unknown }[] = []
    for (const setting of settingsIn(split.defaults)) {
      const [section, key] = setting.includes(".") ? [setting.slice(0, setting.indexOf(".")), setting.slice(setting.indexOf(".") + 1)] : [setting, undefined]
      const value = key === undefined ? split.defaults[section] : (split.defaults[section] as Record<string, unknown>)[key]
      const was = key === undefined ? before[section] : isTable(before[section]) ? (before[section] as Record<string, unknown>)[key] : undefined
      if (JSON.stringify(was) === JSON.stringify(value)) continue
      sections = withTeamValue(sections, setting, value)
      changed.push({ setting, before: was ?? null, after: value })
    }
    // The team: its first admins (this control plane's file's) are never taken off or renamed;
    // someone on it now is taken off only when its operator moves its own file.
    const firsts = (Array.isArray((file.defaults as Record<string, any> | undefined)?.auth?.admins) ? ((file.defaults as Record<string, any>).auth.admins as unknown[]) : []).map((one) => String(one).toLowerCase())
    const team = await readTeam(state)
    const next = { ...team }
    const added: { email: string; before: unknown; after: unknown }[] = []
    for (const [email, one] of Object.entries(split.team)) {
      const has = next[email]
      if (firsts.includes(email)) {
        if (one.removed) throw fail(`nothing imported: ${email} is one of the control plane's first admins (its config file's), who is never taken off`)
        if (one.person && has?.person && has.person !== one.person) throw fail(`nothing imported: ${email} is one of the control plane's first admins, called ${has.person}: the file would rename them ${one.person}`)
      }
      if (one.removed && has && !has.removed) throw fail(`nothing imported: ${email} is on the team now; the file would take them off, which only \`sbx team rm ${email}\` does`)
      if (has && !has.removed && (has.person || !one.person) && !one.removed) continue
      if (has?.removed && !one.removed) continue
      if (has && one.removed && has.removed) continue
      const after: TeamMember = { admin: one.admin || (has?.admin ?? false), ...(one.person ?? has?.person ? { person: (one.person ?? has?.person)! } : {}), ...(one.removed ? { removed: true } : {}), by: who.person, at: has?.at ?? now }
      next[email] = after
      added.push({ email, before: has ?? null, after })
    }
    // Profiles: one not kept yet is kept as the file has it; one kept already stays as it is.
    const profiles: string[] = []
    const differ: string[] = []
    for (const [name, sectionsOf] of Object.entries(split.profiles)) {
      if (!PROFILE_RE.test(name) || name === DEFAULTS_PROFILE) throw fail(`[profiles.${name}]: "${name}" is not a profile name: ${PROFILE_NAME_RULE}`)
      const has = await readStoredProfile(state, name)
      if (!has) profiles.push(name)
      else if (JSON.stringify(has.sections) !== JSON.stringify(sectionsOf)) differ.push(name)
    }
    // What it would be has to resolve, as the control plane will read it.
    try {
      const candidate = withCatalog(bootstrapOf(file) as never, { profiles: {}, team: next, defaults: { sections, since: kept?.since ?? now } })
      defaultsProfileOf(candidate.file, root.path)
    } catch (cause) {
      throw fail(`nothing imported: the team's settings would not resolve: ${text(cause)}`)
    }
    const summary = { settings: changed.map((one) => one.setting), people: added.map((one) => one.email), profiles, profilesKeptAsTheyAre: differ, dryRun: given.dryRun ?? false }
    if (!given.dryRun) {
      const records = [
        ...changed.map((one) => ({ name: DEFAULTS_PROFILE, change: { person: who.person, setting: one.setting, before: one.before, after: one.after } })),
        ...added.map((one) => ({ name: DEFAULTS_PROFILE, change: { person: who.person, setting: `(team) ${one.email}`, before: one.before, after: one.after } })),
        ...profiles.map((name) => ({ name, change: { person: who.person, setting: "(made)", before: null, after: split.profiles[name]! } })),
      ]
      const writes = [
        ...(changed.length || !kept ? [{ key: DEFAULTS_KEY, value: JSON.stringify({ sections, since: kept?.since ?? now, from: kept?.from ?? given.file?.from ?? "import" }), ...(keptText === null ? { ifAbsent: true } : { ifValueEquals: keptText }) }] : []),
        ...(added.length ? [{ key: TEAM_KEY, value: JSON.stringify(next), ...(peopleText === null ? { ifAbsent: true } : { ifValueEquals: peopleText }) }] : []),
        ...profiles.map((name) => ({ key: storedKey(name), value: JSON.stringify({ sections: split.profiles[name]!, by: who.person, at: now }), ifAbsent: true })),
      ]
      await writeRecorded(state, records, writes)
    }
    const count = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`
    say(`${given.dryRun ? "would keep" : "kept"} on the control plane: ${count(changed.length, "setting", "settings")}${changed.length ? ` (${summary.settings.join(", ")})` : ""}, ${count(added.length, "person", "people")}${added.length ? ` (${summary.people.join(", ")})` : ""}, ${count(profiles.length, "profile", "profiles")}${profiles.length ? ` (${profiles.join(", ")})` : ""}`)
    if (differ.length) say(`kept as they are on the control plane, though the file says otherwise: profiles ${differ.join(", ")} (\`sbx profile set\` changes them)`)
    if (!given.dryRun) say(`next: leave only [defaults.state] and [defaults.auth] (how people sign in, and its first admins) in ${given.file?.from ?? "the file"}`)
    if (given.json) printJson(summary)
    return 0
  }

  // set / unset
  const setting = todaysName((given.setting ?? "").trim())
  if (!/^[\w-]+(\.[\w-]+)?$/.test(setting)) throw fail(`a team setting is SECTION.KEY (sandbox.cpu, modal.workspace), not ${JSON.stringify(given.setting ?? "")}`)
  const refused = teamDefaultRefusal(setting)
  if (refused) throw fail(`${setting} was not changed: ${refused}`)
  const [section, key] = setting.includes(".") ? [setting.slice(0, setting.indexOf(".")), setting.slice(setting.indexOf(".") + 1)] : [setting, undefined]
  const known = TEAM_ONLY.includes(section) ? `${section}.${key}` in TEAM_ONLY_ABOUT : key === undefined ? setting in PROFILE_KEYS : isSetting(section, key) || SETTABLE.includes(setting)
  if (given.action === "set" && !known) throw fail(`there is no setting ${setting}: \`sbx profile settings NAME\` lists them (\`sbx skill show config\` says what each does)`)
  const value = given.action === "set" ? valueOf(given.value ?? "") : undefined
  // None kept yet (a new control plane): this is the first.
  const current = kept ?? { sections: {}, since: new Date().toISOString(), from: "sbx team set" }
  const before = key === undefined ? current.sections[section] : isTable(current.sections[section]) ? (current.sections[section] as Record<string, unknown>)[key] : undefined
  if (JSON.stringify(before) === JSON.stringify(value)) {
    say(`${setting} was already ${value === undefined ? "unset" : literal(value)}`)
    if (given.json) printJson({ setting, value: value ?? null, changed: false, kept: "control plane", layer: "team" })
    return 0
  }
  const sections = withTeamValue(current.sections, setting, value)
  if (section === "aws_roles") {
    try {
      teamRolesOf(sections)
    } catch (cause) {
      throw fail(`${setting} was not changed: ${text(cause)}`)
    }
  }
  if (setting === "locked" && value !== undefined) {
    const problems = lockedProblems(value, "defaults")
    if (problems.length) throw fail(problems[0]!.message)
  }
  // A change that leaves settings that resolved unresolved is refused; ones that do not resolve
  // yet (a new team, filled in one setting at a time) may be changed.
  const team = await readTeam(state)
  const resolves = (of: ProfileSections) => {
    try {
      defaultsProfileOf(withCatalog(file as never, { profiles: {}, team, defaults: { sections: of, since: current.since } }).file, root.path)
      return undefined
    } catch (cause) {
      return text(cause)
    }
  }
  const after = resolves(sections)
  if (after && !resolves(current.sections)) throw fail(`${setting} was not changed: the team's settings would not resolve: ${after}`)
  const { DEFAULTS_KEY } = await import("../core/stored-profiles.ts")
  await writeRecorded(state, [{ name: DEFAULTS_PROFILE, change: { person: who.person, setting, before: before ?? null, after: value ?? null } }], [{ key: DEFAULTS_KEY, value: JSON.stringify({ ...current, sections }), ...(keptText === null ? { ifAbsent: true } : { ifValueEquals: keptText }) }])
  say(value === undefined ? `${setting} unset (the team's, for every profile, kept by the control plane)` : `${setting} = ${literal(value)} (the team's, for every profile, kept by the control plane)`)
  if (given.json) printJson({ setting, value: value ?? null, changed: true, kept: "control plane", layer: "team" })
  return 0
}
