/**
 * Profiles made on a control plane, and its team's settings (core/stored-profiles.ts): the commands that do it,
 * in their two halves.
 *
 *   - served: what the `sbx` a control plane starts for one request does, as the person who asked
 *     (`profile add`, `profile rm`, `profile set` of a profile made there, `team settings`; the
 *     people are control/people.ts). It reads
 *     and writes where the control plane keeps them, and says what it did as a JSON document.
 *   - client: what a person's machine does with the same commands: finds the control plane it is
 *     signed in to and runs them there (`--control`, `team`).
 */
import { readFileSync } from "node:fs"
import { parse, stringify } from "smol-toml"
import { lockedProblems } from "../core/check.ts"
import { servedAdmin, servedUser } from "../core/served.ts"
import { closedTo, type Root } from "../core/config.ts"
import { PROFILE_NAME_RULE, PROFILE_RE } from "../core/names.ts"
import { envOf } from "../core/context.ts"
import { say } from "../core/host.ts"
import { fail } from "../core/provider.ts"
import { PROFILE_KEYS, isSetting, SETTABLE } from "../core/settings.ts"
import { isActive, isAdmin, isGone, parsePeople, PEOPLE_KEY, type People } from "../core/people.ts"
import { account } from "../core/shared.ts"
import { MAYBE_WRITTEN, type StateProvider } from "../core/state-provider.ts"
import {
  DEFAULTS_PROFILE,
  ownerRefusal,
  readPeople,
  readStoredProfile,
  readStoredText,
  saysAccounts,
  scheduleOwnerOf,
  storedKey,
  withoutAccounts,
  sectionsRefusal,
  settingsIn,
  storedRefusal,
  type ProfileSections,
  type StoredProfile,
} from "../core/stored-profiles.ts"
import { renamePins } from "../core/rename.ts"
import { PLUGIN_DECL_NAME_RE } from "../core/external-plugins.ts"
import { isConfigTagKey } from "../core/tags.ts"
import { readTeamLog, teamKey, teamLogKey, teamLogPrefix, teamValue as teamValueOf, withTeamValue, type TeamChange } from "../core/team-settings.ts"
import { randomBytes } from "node:crypto"
import { catalogStateOf, checkedLocked, isLocked, mergeLocked, profileWithTeam, renamed, todaysName, validateAndPreloadProfilePlugins } from "../core/toml.ts"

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

/**
 * The same store, for one command: once something was written, a failure of any call after that says
 * so. The command failed, and what it did before is there (the control plane goes by it: server.ts).
 */
const saysWritten = (state: StateProvider): StateProvider => {
  let wrote = false
  const attempt = async <A>(call: () => Promise<A>, writes = false): Promise<A> => {
    try {
      const done = await call()
      if (writes && done !== false) wrote = true
      return done
    } catch (cause) {
      const why = text(cause)
      if (why.includes(MAYBE_WRITTEN)) wrote = true
      else if (wrote) throw new Error(`${why}. Some of the change was made: ${MAYBE_WRITTEN}`, { cause })
      throw cause
    }
  }
  return {
    ...state,
    list: (prefix) => attempt(() => state.list(prefix)),
    get: (key) => attempt(() => state.get(key)),
    put: (...given) => attempt(() => state.put(...given), true),
    delete: (key) => attempt(() => state.delete(key), true),
    ...(state.transactWrite ? { transactWrite: (ops) => attempt(() => state.transactWrite!(ops), true) } : {}),
  }
}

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
  return saysWritten(state)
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
  given: ProfileSections,
  options: { readonly touchedPlugins?: ReadonlySet<string>; readonly dryRun?: boolean } = {},
) => {
  // What a profile still says of people by email is kept, and is no setting.
  const sections = withoutAccounts(given)
  for (const setting of settingsIn(sections)) {
    const [section, key] = setting.includes(".") ? [setting.slice(0, setting.indexOf(".")), setting.slice(setting.indexOf(".") + 1)] : ["", setting]
    if (!isSetting(section, key)) throw fail(`there is no setting ${setting}: \`sbx profile settings NAME\` lists them (\`sbx skill show config\` says what each does)`)
  }
  if (sections.locked !== undefined) {
    const problems = lockedProblems(sections.locked, `profiles.${name}`)
    if (problems.length) throw fail(problems[0]!.message)
  }
  const access = isTable(sections.access) ? sections.access.people : undefined
  if (access !== undefined) {
    if (!Array.isArray(access) || !access.length || access.some((one) => typeof one !== "string")) throw fail(`access.people is a list of names (\`sbx team ls\`), with someone in it: \`sbx profile unset ${name} access.people\` opens ${name} to everyone on the team`)
    const people = await readPeople(catalogOf(root))
    // Someone it named before and who was taken off since stops no other change to it.
    const were = (root.toml?.profiles?.[name] as ProfileSections | undefined)?.access as { people?: unknown } | undefined
    const before = Array.isArray(were?.people) ? were.people : []
    const nobody = access.filter((one) => !isActive(people, one as string) && !before.includes(one))
    if (nobody.length) throw fail(`access.people names ${nobody.join(", ")}, who ${nobody.length > 1 ? "are" : "is"} nobody on the team (\`sbx team ls\` has the names)`)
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

/** Who asks, as the people's record has them now, whatever they were as they signed in. */
export interface AskerNow extends Asker {
  readonly people: People | undefined
  /** That the record is still as it was read: it goes with every change made on its word. */
  readonly guard: ReadonlyArray<StateWrite>
}

export const askerNow = async (state: StateProvider): Promise<AskerNow> => {
  const who = asker()
  const text = await state.get(PEOPLE_KEY)
  if (text === null) return { ...who, people: undefined, guard: [] }
  const people = parsePeople(text, state.description)
  if (isGone(people, who.person)) throw fail(`${who.person} is no longer on the control plane's team`)
  return { person: who.person, admin: who.admin && isAdmin(people, who.person), people, guard: [{ key: PEOPLE_KEY, check: text }] }
}

const logged = (name: string, person: string, setting: string, before: unknown, after: unknown) => ({ name, change: { person, setting, before: before ?? null, after: after ?? null } })

/** Why someone who is no admin can't have these sections run as whom they say, or undefined. */
const ownerProblem = (sections: ProfileSections, who: Asker): string | undefined => {
  const owner = scheduleOwnerOf(sections)
  return who.admin || !owner || account(owner) === account(who.person) ? undefined : `schedule.owner is whose secrets and identity the profile's runs have: yours to set to ${who.person}, and anyone else only an admin's, not ${owner}`
}
/** What is kept of whom an admin said its runs are. */
const ownerKept = (sections: ProfileSections, who: Asker): { readonly scheduleOwner?: string } => (who.admin && scheduleOwnerOf(sections) ? { scheduleOwner: scheduleOwnerOf(sections) } : {})

/**
 * Whom the profile that last had this name was open to, when that was not everyone: its sessions,
 * board and telemetry are still kept under the name. Undefined when it was everyone's, or there was none.
 */
const keptFrom = async (state: StateProvider, name: string): Promise<ReadonlyArray<string> | undefined> => {
  const listed = (value: unknown): string[] | undefined => (Array.isArray(value) && value.length ? value.map(String) : undefined)
  const inSections = (value: unknown) => {
    const sections = (isTable(value) ? value : {}) as ProfileSections
    return listed(isTable(sections.access) ? sections.access.people : undefined) ?? listed(isTable(sections.auth) ? sections.auth.allow : undefined)
  }
  // Its history says it, the newest first: what it was as it went, else its last change of that, else how it was made.
  for (const one of await readTeamLog(state, name)) {
    if ((one.setting === "(removed)" || one.setting === "(renamed away)") && isTable(one.before)) return inSections(one.before)
    if (one.setting === "access.people") return listed(one.after)
    if (one.setting === "(made)") return inSections(one.after)
  }
  return undefined
}
const nameProblem = async (state: StateProvider, name: string, who: Asker): Promise<string | undefined> => {
  if (who.admin) return undefined
  const open = await keptFrom(state, name)
  return !open || open.includes(who.person) ? undefined : `a profile called ${name} was here before, and not open to you: its sessions, board and telemetry are still kept under that name. Choose another name, or ask an admin`
}

/** `profile add` as a control plane runs it: a profile for everyone there, kept there. */
export const addServed = async (root: Root, given: AddGiven): Promise<number> => {
  const state = catalogOf(root)
  const who = await askerNow(state)
  const { name } = given
  if (!PROFILE_RE.test(name) || name === DEFAULTS_PROFILE) throw fail(`"${name}" is not a name a profile can have here: ${PROFILE_NAME_RULE}${name === DEFAULTS_PROFILE ? ` (and not "${DEFAULTS_PROFILE}")` : ""}`)
  if (root.names.includes(name)) throw fail(`there is a profile called ${name} already: choose another name (\`sbx profile ls\`), or change it with \`sbx profile set ${name} SECTION.KEY VALUE\``)
  let sections: ProfileSections = {}
  if (given.like !== undefined) {
    if (!root.names.includes(given.like) || (closedTo(root, given.like) && !who.admin)) throw fail(`--like ${given.like}: there is no profile called ${given.like} here (\`sbx profile ls\`)`)
    sections = withoutAccounts(structuredClone((root.toml?.profiles?.[given.like] ?? {}) as ProfileSections))
  }
  if (given.settings !== undefined) sections = merge(sections, parseSections(given.settings))
  sections = withSets(sections, given.set)
  if (given.provider !== undefined) {
    if (!["modal", "exe", "nitro"].includes(given.provider)) throw fail(`--provider is modal, exe or nitro, not ${JSON.stringify(given.provider)}`)
    sections.provider = given.provider
  }
  if (given.repo !== undefined) sections = withTeamValue(sections, "sandbox.repo", given.repo)
  // Under today's names before anything is asked of them: a setting's rule goes by the name it has now.
  sections = renamed(sections)
  const defaultsLocked = defaultsLockedOf(root)
  const refused = sectionsRefusal(sections, who.admin, (setting) => isLocked(setting, defaultsLocked)) ?? ownerProblem(sections, who) ?? (await nameProblem(state, name, who))
  if (refused) throw fail(`${name} was not made: ${refused}`)
  const touchedPlugins = new Set(Object.keys(isTable(sections.plugins) ? sections.plugins : {}))
  await checkSections(root, name, sections, { touchedPlugins, dryRun: given.dryRun })
  const at = new Date().toISOString()
  if (!given.dryRun) {
    const stored: StoredProfile = { sections, by: who.person, at, ...ownerKept(sections, who) }
    await writeRecorded(state, [logged(name, who.person, "(made)", null, sections)], [...who.guard, { key: storedKey(name), value: JSON.stringify(stored), ifAbsent: true }], { lost: `${name} was not made: someone made a profile called that just now (choose another name), or the team was changed as you asked (try again)` })
  }
  say(`${given.dryRun ? "would make" : "made"} ${name} on the control plane, for everyone who signs in to it${settingsIn(sections).length ? ` (${settingsIn(sections).join(", ")})` : " (its [defaults] alone)"}`)
  if (!given.dryRun) say(`next: \`sbx up NAME -p ${name}\`; \`sbx profile settings ${name}\` says what it is`)
  if (given.json) printJson({ profile: name, made: !given.dryRun, dryRun: given.dryRun, by: who.person, at, sections, kept: "control plane" })
  return 0
}

/** The profile made here as it is kept, with who asks; fails when it is not one, or not theirs to change. */
const madeHere = async (root: Root, state: StateProvider, name: string, doing: string) => {
  const [who, found] = await Promise.all([askerNow(state), readStoredText(state, name)])
  if (!found) {
    if (root.names.includes(name)) throw fail(`${name} is in the control plane's config file, not made on it: only that file ${doing} it`)
    throw fail(`there is no profile called ${name} (\`sbx profile ls\`)`)
  }
  if (!who.admin && found.stored.by !== who.person) throw fail(`${name} was made by ${found.stored.by}: only they or an admin of the control plane ${doing} it`)
  return { who, ...found }
}

/** What a removed or renamed profile's name is remembered by: whom it was open to (keptFrom). */
const wasOpen = (stored: StoredProfile) => ({ ...(isTable(stored.sections.access) ? { access: stored.sections.access } : {}), ...(isTable(stored.sections.auth) && stored.sections.auth.allow ? { auth: { allow: stored.sections.auth.allow } } : {}) })

/** `profile rm` as a control plane runs it: one made there, once it has no sandboxes. */
export const rmServed = async (root: Root, name: string, sandboxes: () => Promise<ReadonlyArray<string>>, json: boolean): Promise<number> => {
  const state = catalogOf(root)
  await madeHere(root, state, name, "removes")
  const left = await sandboxes()
  if (left.length) throw fail(`${name} still has sandboxes: ${left.join(", ")}. Remove them first (\`sbx rm ${left.join(" ")} -p ${name}\`), or they'd be left with no profile to wake or remove them with`)
  const { who, text: as, stored } = await madeHere(root, state, name, "removes")
  await writeRecorded(state, [logged(name, who.person, "(removed)", wasOpen(stored), null)], [...who.guard, { key: storedKey(name), delete: true, ifValueEquals: as }])
  await state.delete(teamKey(name))
  say(`removed ${name} from the control plane: nobody can use it any more`)
  if (json) printJson({ removed: name, kept: "control plane" })
  return 0
}

/**
 * `profile rename` as a control plane runs it: one made there, by its maker or an admin, once it
 * has no sandboxes. What is kept for it here moves with it: the team's settings, each person's
 * own, and its history. Settings whose default is made from its name are pinned to the old one.
 * The profile itself changes its name in one write, over exactly what was read: a change made to
 * it meanwhile stops the rename, and is not lost.
 */
export const renameServed = async (root: Root, from: string, to: string, sandboxes: () => Promise<ReadonlyArray<string>>, json: boolean): Promise<number> => {
  const state = catalogOf(root)
  await madeHere(root, state, from, "renames")
  if (!PROFILE_RE.test(to) || to === DEFAULTS_PROFILE) throw fail(`"${to}" is not a name a profile can have here: ${PROFILE_NAME_RULE}${to === DEFAULTS_PROFILE ? ` (and not "${DEFAULTS_PROFILE}")` : ""}`)
  if (root.names.includes(to)) throw fail(`there is a profile called ${to} already: choose another name (\`sbx profile ls\`)`)
  const left = await sandboxes()
  if (left.length) throw fail(`${from} still has sandboxes: ${left.join(", ")}. A sandbox keeps the name of the profile it was made with, so remove them first (\`sbx rm ${left.join(" ")} -p ${from}\`), or keep the name`)
  const { who, text: as, stored } = await madeHere(root, state, from, "renames")
  const taken = await nameProblem(state, to, who)
  if (taken) throw fail(`${from} was not renamed: ${taken}`)
  const pins = renamePins(root.describe?.(from), from)
  const sections = structuredClone(stored.sections)
  for (const pin of pins) {
    const [section, key] = pin.setting.split(".") as [string, string]
    sections[section] = { ...(isTable(sections[section]) ? sections[section] : {}), [key]: pin.value }
  }
  const person = who.person
  const at = new Date().toISOString()
  // What is kept under its name: there under the new one first, and taken away from the old last.
  const team = await state.get(teamKey(from))
  const people = await state.list(`settings/${from}/`)
  const history = await state.list(teamLogPrefix(from))
  const moved = [
    ...(team !== null ? [{ was: teamKey(from), key: teamKey(to), value: team }] : []),
    ...people.map(({ key, value }) => ({ was: key, key: `settings/${to}/${key.slice(`settings/${from}/`.length)}`, value })),
    ...history.map(({ key, value }) => ({ was: key, key: `${teamLogPrefix(to)}${key.slice(teamLogPrefix(from).length)}`, value })),
  ]
  for (const one of moved) await state.put(one.key, one.value)
  try {
    await writeRecorded(
      state,
      [logged(to, person, "(renamed)", from, to)],
      [...who.guard, { key: storedKey(to), value: JSON.stringify({ ...stored, sections, changedAt: at }), ifAbsent: true }, { key: storedKey(from), delete: true, ifValueEquals: as }],
      { lost: `${from} was not renamed: it was changed meanwhile, or someone made a profile called ${to} just now; try again` },
    )
  } catch (cause) {
    // Not renamed: what was copied for it goes, unless a profile of that name is there after all.
    if ((await state.get(storedKey(to))) === null) for (const one of moved) await state.delete(one.key)
    throw cause
  }
  for (const one of moved) await state.delete(one.was)
  await writeRecorded(state, [logged(from, person, "(renamed away)", wasOpen(stored), to)], [])
  say(`renamed ${from} to ${to} on the control plane, for everyone who signs in to it: \`sbx profile ls\` on their machines shows the new name`)
  for (const pin of pins) say(`kept: ${pin.setting} = ${JSON.stringify(pin.value)}, ${pin.why}, made under the old name`)
  say(`kept under the old name ${from}: sessions recorded under it, and a repo's config that extends it (the repo's file names the profile it builds on)`)
  if (json) printJson({ renamed: from, to, by: person, at, pinned: Object.fromEntries(pins.map((p) => [p.setting, p.value])), moved: { teamSettings: team !== null, personSettings: people.length, history: history.length }, kept: "control plane" })
  return 0
}

/** Whether `profile set` of this setting changes a profile made here as it was made (and not the team's settings, or the person's own). */
export const isStoredSet = (root: Root, name: string): boolean => (root.toml?.profiles?.[name] !== undefined && !(name in (ownFile(root).profiles ?? {})))

/** Update one setting of a stored profile on the control plane, over exactly what was read; returns whether it changed. */
export const writeStoredSetting = async (root: Root, name: string, asWritten: string, value: unknown, state: StateProvider = catalogOf(root)): Promise<{ readonly changed: boolean }> => {
  const key = todaysName(asWritten)
  const [who, existing] = await Promise.all([askerNow(state), readStoredText(state, name)])
  const effectiveLocked = existing
    ? checkedLocked((message) => {
        throw fail(message)
      }, mergeLocked(root.toml?.defaults?.locked, existing.stored.sections.locked))
    : defaultsLockedOf(root)
  if (existing && !who.admin && existing.stored.by !== who.person && isLocked(key, effectiveLocked)) {
    throw fail(`${key} is locked in ${name}'s config: personal settings may not overwrite it`)
  }
  const { text: as, stored } = existing ?? (await madeHere(root, state, name, "changes"))
  if (!who.admin && stored.by !== who.person) throw fail(`${name} was made by ${stored.by}: only they or an admin of the control plane changes it`)
  const why = storedRefusal(key, who.admin, (setting) => isLocked(setting, effectiveLocked))
  if (why) throw fail(`${key} was not changed: ${why}`)
  if (value !== undefined && !SETTABLE.includes(key) && !/^repo\.[\w.-]+$/.test(key) && !isTagSetting(key) && !isPluginSetting(key) && !(key in PROFILE_KEYS)) throw fail(`there is no setting ${key}: \`sbx profile settings ${name}\` lists them`)
  if (key === "locked" && value !== undefined) {
    const problems = lockedProblems(value, `profiles.${name}`)
    if (problems.length) throw fail(problems[0]!.message)
  }
  // Unset, it is everyone's: what it still says by email of whom it is for goes with it, or it would stay closed.
  const opening = key === "access.people" && value === undefined
  const was = renamed(opening ? withoutAccounts(stored.sections) : stored.sections)
  const before = teamValueOf(was, key)
  // An admin saying again whose the runs are, where its maker had said it, is what lets them be made.
  const confirming = key === "schedule.owner" && who.admin && typeof value === "string" && ownerRefusal(stored, value.trim(), who.people) !== undefined
  if (JSON.stringify(before) === JSON.stringify(value) && !confirming && !(opening && saysAccounts(stored.sections))) return { changed: false }
  const sections = withTeamValue(was, key, value)
  // Whose runs they are, only an admin says of anyone else; and then what they run is an admin's to change.
  const owner = ownerProblem(sections, who)
  if (owner) throw fail(`${key} was not changed: ${owner}`)
  await checkSections(root, name, sections, value !== undefined && isPluginSetting(key) ? { touchedPlugins: new Set([key.slice("plugins.".length)]) } : {})
  const { scheduleOwner: chosen, ...rest } = stored
  const next: StoredProfile = { ...rest, sections, changedAt: new Date().toISOString(), ...(key === "schedule.owner" ? ownerKept(sections, who) : chosen !== undefined ? { scheduleOwner: chosen } : {}) }
  await writeRecorded(state, [logged(name, who.person, key, before, value)], [...who.guard, { key: storedKey(name), value: JSON.stringify(next), ifValueEquals: as }], { lost: `${key} of ${name} was not changed: ${name} was changed meanwhile (by someone else?); try again` })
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
  throw fail(urls.length ? `this machine is signed in to several control planes (${urls.join(", ")}): -p PROFILE, one of the profiles of the one to use` : "this machine is signed in to no control plane: the person runs `sbx login URL` first, with the address of theirs (it signs them in in a browser, and needs no config here)")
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

/** One key of a change: a value put, or the key taken away, on what it was read to be. */
export type StateWrite =
  | { readonly key: string; readonly value: string; readonly ifAbsent?: boolean; readonly ifValueEquals?: string }
  | { readonly key: string; readonly delete: true; readonly ifValueEquals: string }
  /** Not written: the others only while it holds exactly that. */
  | { readonly key: string; readonly check: string }

/** How many keys go in one transaction: what DynamoDB takes. */
const AT_ONCE = 100

/**
 * Changes, with what each was written down beside them: at once where the store can (up to AT_ONCE
 * keys), else one after another, each only over what was read, in the order given. What is written
 * down goes last then, or first with `logFirst`, for a change that is finished by doing it again.
 */
export const writeRecorded = async (
  state: StateProvider,
  records: ReadonlyArray<{ readonly name: string; readonly change: Omit<TeamChange, "at"> }>,
  writes: ReadonlyArray<StateWrite>,
  options: { readonly lost?: string; readonly logFirst?: boolean } = {},
) => {
  const at = new Date().toISOString()
  const logs = records.map((one) => ({ key: teamLogKey(one.name, at), value: JSON.stringify({ ...one.change, at } satisfies TeamChange) }))
  const lost = options.lost ?? "nothing was changed: what it would change was changed meanwhile (by another admin?); read it again and try again"
  if (state.transactWrite && logs.length + writes.length <= AT_ONCE) {
    const ok = await state.transactWrite([
      ...writes.map((one) =>
        "check" in one
          ? { op: "check" as const, key: one.key, ifValueEquals: one.check }
          : "delete" in one
          ? { op: "delete" as const, key: one.key, ifValueEquals: one.ifValueEquals }
          : { op: "put" as const, key: one.key, value: one.value, ...(one.ifAbsent ? { ifAbsent: true } : {}), ...(one.ifValueEquals !== undefined ? { ifValueEquals: one.ifValueEquals } : {}) },
      ),
      ...logs.map((one) => ({ op: "put" as const, key: one.key, value: one.value })),
    ])
    if (!ok) throw fail(lost)
    return
  }
  const writeLogs = async () => {
    for (const one of logs) await state.put(one.key, one.value)
  }
  if (options.logFirst) await writeLogs()
  for (const [i, one] of writes.entries()) {
    let done: boolean
    if ("check" in one) done = (await state.get(one.key)) === one.check
    else if ("delete" in one) {
      // Marked as going over what was read, so that nobody's change is taken away with it.
      done = await state.put(one.key, "", { ifValueEquals: one.ifValueEquals })
      if (done) await state.delete(one.key)
    } else done = await state.put(one.key, one.value, { ...(one.ifAbsent ? { ifAbsent: true } : {}), ...(one.ifValueEquals !== undefined ? { ifValueEquals: one.ifValueEquals } : {}) })
    if (!done) throw fail(i === 0 ? lost : `${lost} (some of it was kept: ${writes.slice(0, i).map((w) => w.key).join(", ")})`)
  }
  if (!options.logFirst) await writeLogs()
}

/** `team settings`, `set`, `unset`, `history` and `settings import` as a control plane runs them. */
export const teamSettingsServed = async (root: Root, given: TeamSettingsGiven): Promise<number> => {
  const { readTeamDefaults } = await import("../core/stored-profiles.ts")
  const { teamDefaultRefusal, TEAM_ONLY, TEAM_ONLY_ABOUT, splitFile, bootstrapOf } = await import("./../core/team-defaults.ts")
  const { teamRolesOf, readRolesStatus } = await import("./person-roles.ts")
  const { withCatalog, defaultsProfileOf } = await import("../core/toml.ts")
  const state = catalogOf(root)
  const { DEFAULTS_KEY: KEPT_KEY } = await import("../core/stored-profiles.ts")
  // As read: a change is written only over exactly this, so that two admins can't lose one.
  const keptText = await state.get(KEPT_KEY)
  const kept = await readTeamDefaults(state)
  const file = ownFile(root)

  if (given.action === "history") {
    const changes = await readTeamLog(state, DEFAULTS_PROFILE)
    if (given.json) printJson({ changes })
    else if (!changes.length) say("no change to the team's settings yet")
    else {
      // A line each, a person's whole entry too.
      const shown = (value: unknown) => (value === null ? "(unset)" : isTable(value) ? JSON.stringify(value) : literal(value))
      for (const one of changes) console.log(`${one.at}  ${one.person.padEnd(14)} ${one.setting} ${shown(one.before)} -> ${shown(one.after)}`)
    }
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

  const who = await askerNow(state)
  if (!who.admin) throw fail("only an admin of the control plane changes the team's settings: `sbx team ls` says who the admins are")

  if (given.action === "import") {
    const { sectionsRefusal, storedKey, DEFAULTS_KEY } = await import("../core/stored-profiles.ts")
    const { teamRefusals } = await import("../core/team-defaults.ts")
    const source = given.file?.text ?? ""
    let parsed: Record<string, unknown>
    try {
      parsed = parse(source) as Record<string, unknown>
    } catch (cause) {
      throw fail(`${given.file?.from ?? "the file"} is not TOML: ${String(cause instanceof Error ? cause.message : cause).split("\n")[0]}`)
    }
    const file_ = splitFile(parsed)
    // Under today's names, which the rules below go by.
    const split = { defaults: renamed(file_.defaults), profiles: Object.fromEntries(Object.entries(file_.profiles).map(([name, one]) => [name, renamed(one)])) }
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
      const candidate = withCatalog(bootstrapOf(file) as never, { profiles: {}, defaults: { sections, since: kept?.since ?? now } })
      defaultsProfileOf(candidate.file, root.path)
    } catch (cause) {
      throw fail(`nothing imported: the team's settings would not resolve: ${text(cause)}`)
    }
    const summary = { settings: changed.map((one) => one.setting), profiles, profilesKeptAsTheyAre: differ, dryRun: given.dryRun ?? false }
    if (!given.dryRun) {
      const records = [
        ...changed.map((one) => ({ name: DEFAULTS_PROFILE, change: { person: who.person, setting: one.setting, before: one.before, after: one.after } })),
        ...profiles.map((name) => ({ name, change: { person: who.person, setting: "(made)", before: null, after: split.profiles[name]! } })),
      ]
      const writes = [
        ...who.guard,
        ...(changed.length || !kept ? [{ key: DEFAULTS_KEY, value: JSON.stringify({ sections, since: kept?.since ?? now, from: kept?.from ?? given.file?.from ?? "import" }), ...(keptText === null ? { ifAbsent: true } : { ifValueEquals: keptText }) }] : []),
        ...profiles.map((name) => ({ key: storedKey(name), value: JSON.stringify({ sections: split.profiles[name]!, by: who.person, at: now }), ifAbsent: true })),
      ]
      await writeRecorded(state, records, writes)
    }
    const count = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`
    say(`${given.dryRun ? "would keep" : "kept"} on the control plane: ${count(changed.length, "setting", "settings")}${changed.length ? ` (${summary.settings.join(", ")})` : ""}, ${count(profiles.length, "profile", "profiles")}${profiles.length ? ` (${profiles.join(", ")})` : ""}`)
    if (differ.length) say(`kept as they are on the control plane, though the file says otherwise: profiles ${differ.join(", ")} (\`sbx profile set\` changes them)`)
    if (!given.dryRun) say(`next: leave only [defaults.state] and [defaults.auth] (how people sign in) in ${given.file?.from ?? "the file"}`)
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
  const resolves = (of: ProfileSections) => {
    try {
      defaultsProfileOf(withCatalog(file as never, { profiles: {}, defaults: { sections: of, since: current.since } }).file, root.path)
      return undefined
    } catch (cause) {
      return text(cause)
    }
  }
  const after = resolves(sections)
  if (after && !resolves(current.sections)) throw fail(`${setting} was not changed: the team's settings would not resolve: ${after}`)
  const { DEFAULTS_KEY } = await import("../core/stored-profiles.ts")
  await writeRecorded(state, [{ name: DEFAULTS_PROFILE, change: { person: who.person, setting, before: before ?? null, after: value ?? null } }], [...who.guard, { key: DEFAULTS_KEY, value: JSON.stringify({ ...current, sections }), ...(keptText === null ? { ifAbsent: true } : { ifValueEquals: keptText }) }])
  say(value === undefined ? `${setting} unset (the team's, for every profile, kept by the control plane)` : `${setting} = ${literal(value)} (the team's, for every profile, kept by the control plane)`)
  if (given.json) printJson({ setting, value: value ?? null, changed: true, kept: "control plane", layer: "team" })
  return 0
}
