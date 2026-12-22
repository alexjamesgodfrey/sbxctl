/**
 * `sbx team merge PERSON --into NAME`, as a control plane runs it: PERSON (their name, or one of
 * their emails) is one with NAME from now on. Every email of theirs signs in as NAME, and what was
 * kept under their old name becomes NAME's:
 *
 *   - on the control plane: the people (core/people.ts: their emails become NAME's, the old name is
 *     kept in NAME's `formerly`, so that nobody is called it again and its AWS roles go), the
 *     team's settings and each profile's that name them (`access.people`, `endpoint.submitters`,
 *     `schedule.owner`, `s3.accounts`), and the profiles they made there;
 *   - in each profile: their sandboxes (asleep; each renames their old account to the new one on
 *     its next boot), their own settings, their own secrets, their sessions, and the board scopes
 *     they made.
 *
 * Only while none of their sandboxes is awake: a running one carries its maker's name in its
 * tokens until it sleeps. What it did is kept at `control/merge/<old name>` as it goes, so that a
 * merge that stopped half way (a sandbox that woke meanwhile, a provider that could not be reached)
 * is taken up where it stopped by running it again. Running it again after it is done finds nothing.
 */
import type { Effect } from "effect"
import type { Root } from "../core/config.ts"
import type { Engine } from "../core/engine.ts"
import { say } from "../core/host.ts"
import { movePersonSettings, readPersonSettings } from "../core/person-settings.ts"
import { fail, type SandboxProviderShape, type SbxError } from "../core/provider.ts"
import { holderOf, isAdmin, normalEmail, personNamed, type People } from "../core/people.ts"
import { servedEmail } from "../core/served.ts"
import { account } from "../core/shared.ts"
import type { Store } from "../core/state.ts"
import type { StateProvider } from "../core/state-provider.ts"
import {
  DEFAULTS_KEY,
  DEFAULTS_PROFILE,
  mergeKey,
  readMerges,
  readStoredProfiles,
  readStoredText,
  storedKey,
  type PersonMerge,
  type ProfileSections,
} from "../core/stored-profiles.ts"
import { readTeamSettings, teamValue, withTeamValue, writeTeamSetting } from "../core/team-settings.ts"
import { asker, catalogOf, writeRecorded } from "./manage.ts"
import { programsIn, readPeopleText, writePeople } from "./people.ts"

const printJson = (value: unknown) => console.log(JSON.stringify(value, null, 2))
const isTable = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value)
const text = (cause: unknown) => (cause instanceof Error ? cause.message : String(cause)).split("\n")[0]!

export interface MergeGiven {
  /** Who is merged: their name, or one of their emails. */
  readonly person: string
  readonly into: string
  readonly dryRun: boolean
  readonly json: boolean
}

/** How the command reaches each profile's sandboxes and providers (cli-main.ts's own). */
export interface MergeRunners {
  readonly store: Store
  readonly runEngine: <A>(profile: string, use: (engine: Engine) => Effect.Effect<A, SbxError>, on?: string) => Promise<A>
  readonly runProvider: <A>(profile: string, use: (provider: SandboxProviderShape) => Effect.Effect<A, SbxError>, on?: string) => Promise<A>
  /** The provider a sandbox was made on, where it is not its profile's own. */
  readonly providerOf: (sandbox: string) => string | undefined
  /** What a profile's own part of it does: the steps below unless a test gives its own. */
  readonly profileSteps?: (profile: string, from: string, to: string, dryRun: boolean) => Promise<ProfileMerge>
}

/** What was done in one profile. */
export interface ProfileMerge {
  readonly profile: string
  readonly sandboxes: { readonly given: string[]; readonly awake: string[]; readonly busy: string[]; readonly failed: Array<{ sandbox: string; error: string }> }
  readonly settings: { readonly moved: string[]; readonly keptTheirs: string[] } | null
  readonly teamSettings: string[]
  readonly secrets: unknown
  readonly sessions: unknown
  readonly board: unknown
  /** What stopped a step, by step. */
  readonly errors: Array<{ step: string; error: string }>
  /** Nothing is left to move here. */
  readonly done: boolean
}

/** A setting that names a person, as the sections have it, and what it is with `from` named `to`. */
interface Ref {
  readonly setting: string
  readonly before: unknown
  readonly after: unknown
}

/**
 * The settings of these sections that name `from` as a person: who may use the profile
 * (`access.people`), who may submit runs (`endpoint.submitters`), whose a schedule's sandboxes are (`schedule.owner`), and a person's S3
 * account (`s3.accounts`), each with `to` in their place.
 */
export const personRefs = (sections: ProfileSections, from: string, to: string): Ref[] => {
  const was = (name: unknown) => typeof name === "string" && name !== "" && account(name) === account(from)
  const refs: Ref[] = []
  for (const setting of ["access.people", "endpoint.submitters"]) {
    const names = teamValue(sections, setting)
    if (Array.isArray(names) && names.some(was)) refs.push({ setting, before: names, after: [...new Set(names.map((one) => (was(one) ? to : one)))] })
  }
  const owner = teamValue(sections, "schedule.owner")
  if (was(owner)) refs.push({ setting: "schedule.owner", before: owner, after: to })
  const accounts = teamValue(sections, "s3.accounts")
  if (isTable(accounts) && Object.keys(accounts).some(was)) {
    const after: Record<string, unknown> = {}
    for (const [name, value] of Object.entries(accounts)) if (!was(name)) after[name] = value
    // Theirs is kept where both have one.
    const old = Object.entries(accounts).find(([name]) => was(name))![1]
    if (!(to in after)) after[to] = old
    refs.push({ setting: "s3.accounts", before: accounts, after })
  }
  return refs
}

const withRefs = (sections: ProfileSections, refs: ReadonlyArray<Ref>): ProfileSections => refs.reduce((out, ref) => withTeamValue(out, ref.setting, ref.after), sections)

/** One profile's part: its sandboxes, their own settings, secrets, sessions and board, given from `from` to `to`. */
const profileSteps = (root: Root, runners: MergeRunners) => async (name: string, from: string, to: string, dryRun: boolean): Promise<ProfileMerge> => {
  const errors: Array<{ step: string; error: string }> = []
  const step = async <A>(what: string, work: () => Promise<A>): Promise<A | null> => {
    try {
      return await work()
    } catch (cause) {
      errors.push({ step: what, error: text(cause) })
      return null
    }
  }
  const profile = root.profile(name)
  const sandboxes = { given: [] as string[], awake: [] as string[], busy: [] as string[], failed: [] as Array<{ sandbox: string; error: string }> }
  await step("sandboxes", async () => {
    // Everyone's, as the profile keeps them, before deciding which are theirs.
    await runners.runEngine(name, (engine) => engine.sync)
    const theirs = runners.store.all().filter((one) => one.profile === name && one.owner !== "" && account(one.owner) === account(from))
    for (const sandbox of theirs) {
      if (sandbox.status === "awake") {
        sandboxes.awake.push(sandbox.name)
        continue
      }
      if (dryRun) {
        sandboxes.given.push(sandbox.name)
        continue
      }
      try {
        const done = await runners.runEngine(name, (engine) => engine.reown(sandbox.name, to), runners.providerOf(sandbox.name))
        if (done === "busy") sandboxes.busy.push(sandbox.name)
        else sandboxes.given.push(sandbox.name)
      } catch (cause) {
        // Woken meanwhile, most often.
        if (/is awake/.test(text(cause))) sandboxes.awake.push(sandbox.name)
        else sandboxes.failed.push({ sandbox: sandbox.name, error: text(cause) })
      }
    }
  })
  const state = profile.state
  // The secrets of theirs their own settings name, for a provider that can't list what it keeps:
  // read before those settings are moved.
  const known: string[] = []
  if (state) {
    const collect = (value: unknown): void => {
      if (typeof value === "string" && value.startsWith(`p.${account(from)}.`)) known.push(value)
      else if (Array.isArray(value)) value.forEach(collect)
      else if (isTable(value)) Object.values(value).forEach(collect)
    }
    collect(await readPersonSettings(state, name, account(from)).catch(() => ({})))
  }
  const settings = state ? await step("settings", () => movePersonSettings(state, name, account(from), account(to), dryRun)) : null
  // The team's settings of a profile written in the file (kept in its own state): what names them.
  const teamSettings: string[] = []
  if (state) {
    await step("team settings", async () => {
      for (const ref of personRefs(await readTeamSettings(state, name), from, to)) {
        teamSettings.push(ref.setting)
        if (!dryRun) await writeTeamSetting(state, name, asker().person, ref.setting, ref.after)
      }
    })
  }
  const { mergeProfileSecrets } = await import("../core/merge-secrets.ts")
  const secrets = await step("secrets", () => mergeProfileSecrets({ root, profileName: name, runProvider: runners.runProvider, runEngine: runners.runEngine, known }, from, to, dryRun))
  const { mergeProfileSessions } = await import("../core/merge-sessions.ts")
  const sessions = await step("sessions", () => mergeProfileSessions({ root, profileName: name }, from, to, dryRun))
  const { mergeBoardPerson } = await import("./merge-board.ts")
  const board = await step("board", async () => mergeBoardPerson({ profile: name, from, to, dryRun }))
  const secretsFailed = isTable(secrets) && Array.isArray(secrets.failed) ? secrets.failed.length : 0
  const done = !errors.length && !secretsFailed && !sandboxes.awake.length && !sandboxes.busy.length && !sandboxes.failed.length
  return { profile: name, sandboxes, settings, teamSettings, secrets, sessions, board, errors, done }
}

/** `team merge` as a control plane runs it. */
export const mergeServed = async (root: Root, given: MergeGiven, runners: MergeRunners): Promise<number> => {
  const who = asker()
  if (!who.admin) throw fail("only an admin of the control plane merges people: `sbx team ls` says who the admins are")
  const state = catalogOf(root)
  const read = await readPeopleText(state)
  const all = read.people
  if (!all) throw fail("the control plane has no one on its team yet")
  if (!isAdmin(all, who.person)) throw fail("only an admin of the control plane merges people, and you are none now: `sbx team ls` says who they are")
  const into = personNamed(all, given.into)
  if (!into) throw fail(`--into is whom they become: the name to keep, as \`sbx team ls\` shows it, or one of that person's emails; ${JSON.stringify(given.into)} is nobody on the team`)
  const asked = given.person.trim()
  const name = asked.includes("@") ? holderOf(all, normalEmail(asked))?.[0] : asked
  // One that stopped half way is taken up again: the emails already sign in as `into`.
  const pending = (await readMerges(state)).find((one) => !one.done && one.into === into && (one.from === asked || one.emails.includes(normalEmail(asked))))
  const from = pending?.from ?? name
  if (!from) throw fail(`${asked} is nobody on the team (\`sbx team ls\`)`)
  if (from === into) {
    say(`${asked} is ${into} already: nothing to merge`)
    if (given.json) printJson({ from: into, into, emails: [...all.people[into]!.emails], dryRun: given.dryRun, named: false, profiles: [], done: true })
    return 0
  }
  if (programsIn(root.toml).some((one) => one.name === from)) throw fail(`${from} is a program's name here, not a person's: only people are merged`)
  const theirs = all.people[from]
  // Their emails are `into`'s already: said so, or stopped right after it was done and before it was.
  const named = pending !== undefined && (pending.named === true || (!theirs && Boolean(all.people[into]!.formerly?.includes(from))))
  if (!named) {
    if (!theirs) throw fail(all.people[into]!.formerly?.includes(from) ? `${from} was merged into ${into} already` : `${from} is nobody on the team (\`sbx team ls\`)`)
    if (theirs.removed) throw fail(`${from} was taken off the team: let them in again first (\`sbx team add ${theirs.emails[0] ?? "EMAIL"}\`), then merge`)
    // What they may do is one thing for one person: nobody becomes an admin, or stops being one, by a merge.
    if (theirs.admin !== all.people[into]!.admin) throw fail(`${theirs.admin ? from : into} is an admin and ${theirs.admin ? into : from} is not: make them the same first (\`sbx team change NAME --admin\`, or \`--not-admin\`)`)
  }
  const fromEmails = pending ? [...pending.emails] : [...theirs!.emails]

  // Each profile this control plane serves, and what of theirs is awake there.
  const steps = runners.profileSteps ?? profileSteps(root, runners)
  const names = [...root.names]
  const awake: string[] = []
  if (!named) {
    for (const name of names) {
      try {
        await runners.runEngine(name, (engine) => engine.sync)
      } catch {
        // One that can't be read says so in its own step below.
      }
      for (const one of runners.store.all()) if (one.profile === name && one.owner !== "" && account(one.owner) === account(from) && one.status === "awake") awake.push(`${one.name} (${name})`)
    }
    if (awake.length && !given.dryRun) {
      throw fail(`${from} has sandboxes awake: ${awake.join(", ")}. A running sandbox carries its maker's name until it sleeps: put them to sleep (\`sbx sleep NAME -p PROFILE\`), then merge again`)
    }
  }

  const at = new Date().toISOString()
  let record: PersonMerge = pending ? { ...pending, ...(named ? { named } : {}) } : { from, into, emails: fromEmails, by: who.person, at }
  const keep = async (next: PersonMerge) => {
    record = next
    if (!given.dryRun) await state.put(mergeKey(from), JSON.stringify(record))
  }
  if (!pending && !given.dryRun) {
    if (!(await state.put(mergeKey(from), JSON.stringify(record), { ifAbsent: true }))) {
      const other = (await readMerges(state)).find((one) => one.from === from)
      if (other && !other.done) throw fail(`a merge of ${from} into ${other.into} is under way (by ${other.by}, ${other.at}): run \`sbx team merge ${other.from} --into ${other.into}\` to take it up`)
      await state.put(mergeKey(from), JSON.stringify(record))
    }
  }

  // The people: every email of theirs is `into`'s, and their old name nobody's.
  if (!record.named) {
    const kept = all.people[into]!
    const { [from]: gone, ...people } = all.people
    const next: People = {
      ...all,
      people: { ...people, [into]: { ...kept, emails: [...kept.emails, ...gone!.emails], formerly: [...new Set([...(kept.formerly ?? []), ...(gone!.formerly ?? []), from])], by: who.person, at } },
      removedEmails: Object.fromEntries(Object.entries(all.removedEmails).map(([email, one]) => [email, one.person === from ? { ...one, person: into } : one])),
    }
    if (!given.dryRun) {
      await writePeople(state, read, next, who.person, [{ setting: `(team) merge ${from} into ${into}`, before: { [from]: gone, [into]: kept }, after: { [into]: next.people[into] } }])
      await keep({ ...record, named: true })
    }
    say(`${given.dryRun ? "would sign in" : "signs in"} as ${into}: ${fromEmails.join(", ")} (was ${from})${fromEmails.includes(normalEmail(servedEmail() ?? "")) ? "; sign in again (`sbx login`) to be called that here" : ""}`)
  }

  // What the control plane keeps for everyone that names them: the team's settings, and the
  // profiles made here (their maker, and what of their settings names them).
  const changed: string[] = []
  const defaultsText = await state.get(DEFAULTS_KEY)
  if (defaultsText) {
    const kept = JSON.parse(defaultsText) as { sections: ProfileSections }
    const refs = personRefs(kept.sections, from, into)
    if (refs.length) {
      changed.push(...refs.map((ref) => `team ${ref.setting}`))
      if (!given.dryRun) {
        await writeRecorded(
          state,
          refs.map((ref) => ({ name: DEFAULTS_PROFILE, change: { person: who.person, setting: ref.setting, before: ref.before, after: ref.after } })),
          [{ key: DEFAULTS_KEY, value: JSON.stringify({ ...kept, sections: withRefs(kept.sections, refs) }), ifValueEquals: defaultsText }],
        )
      }
    }
  }
  for (const name of Object.keys(await readStoredProfiles(state))) {
    // Over exactly what was read, and read again when someone else changed it in between.
    for (let tries = 0; ; tries++) {
      const found = await readStoredText(state, name)
      if (!found) break
      const { text: as, stored } = found
      const refs = personRefs(stored.sections, from, into)
      const maker = account(stored.by) === account(from)
      const chosen = stored.scheduleOwner !== undefined && account(stored.scheduleOwner) === account(from)
      if (!refs.length && !maker && !chosen) break
      if (!tries) changed.push(...(maker ? [`profile ${name} (made by)`] : []), ...refs.map((ref) => `profile ${name} ${ref.setting}`))
      if (given.dryRun) break
      try {
        await writeRecorded(
          state,
          [...(maker ? [{ name, change: { person: who.person, setting: "(made by)", before: stored.by, after: into } }] : []), ...refs.map((ref) => ({ name, change: { person: who.person, setting: ref.setting, before: ref.before, after: ref.after } }))],
          [{ key: storedKey(name), value: JSON.stringify({ ...stored, ...(maker ? { by: into } : {}), ...(chosen ? { scheduleOwner: into } : {}), sections: withRefs(stored.sections, refs), changedAt: new Date().toISOString() }), ifValueEquals: as }],
        )
        break
      } catch (cause) {
        if (tries >= 4 || (await state.get(storedKey(name))) === as) throw cause
      }
    }
  }
  for (const one of changed) say(`${given.dryRun ? "would name" : "names"} ${into} in place of ${from}: ${one}`)

  // Each profile's own part.
  const profiles: ProfileMerge[] = []
  for (const name of names) {
    let done: ProfileMerge
    try {
      done = await steps(name, from, into, given.dryRun)
    } catch (cause) {
      done = { profile: name, sandboxes: { given: [], awake: [], busy: [], failed: [] }, settings: null, teamSettings: [], secrets: null, sessions: null, board: null, errors: [{ step: "profile", error: text(cause) }], done: false }
    }
    profiles.push(done)
    const verb = given.dryRun ? "would give" : "gave"
    if (done.sandboxes.given.length) say(`${name}: ${verb} ${into} ${done.sandboxes.given.join(", ")} (each renames ${account(from)}'s account to ${account(into)}'s on its next boot)`)
    if (done.settings?.moved.length) say(`${name}: ${verb} ${into} ${from}'s settings ${done.settings.moved.join(", ")}${done.settings.keptTheirs.length ? `; kept ${into}'s own ${done.settings.keptTheirs.join(", ")}` : ""}`)
    const secrets = done.secrets as { moved?: string[]; keptTheirs?: string[]; failed?: Array<{ name: string; error: string }>; unchecked?: string[] } | null
    for (const one of secrets?.moved ?? []) say(`${name}: secret ${one}${given.dryRun ? " (would move)" : ""}`)
    for (const one of secrets?.failed ?? []) say(`${name}: secret ${one.name} was left where it was: ${one.error}`)
    for (const one of secrets?.unchecked ?? []) say(`${name}: ${one}`)
    const sessions = done.sessions as { sessions?: number | null; knowledge?: { copied: number } | null } | null
    if (sessions?.sessions) say(`${name}: ${verb} ${into} ${sessions.sessions} session${sessions.sessions === 1 ? "" : "s"}`)
    if (sessions?.knowledge?.copied) say(`${name}: ${given.dryRun ? "would copy" : "copied"} ${sessions.knowledge.copied} of ${from}'s knowledge files to ${into}'s`)
    for (const one of done.sandboxes.awake) say(`${name}: ${one} is awake and stays ${from}'s: put it to sleep (\`sbx sleep ${one} -p ${name}\`), then merge again`)
    for (const one of done.sandboxes.busy) say(`${name}: ${one} was being changed by someone else: merge again`)
    for (const one of [...done.sandboxes.failed.map((f) => ({ step: f.sandbox, error: f.error })), ...done.errors]) say(`${name}: ${one.step}: ${one.error}`)
    if (done.done && !given.dryRun) await keep({ ...record, profiles: { ...(record.profiles ?? {}), [name]: at } })
  }

  const finished = profiles.every((one) => one.done)
  if (finished && !given.dryRun) await keep({ ...record, done: new Date().toISOString() })
  if (given.dryRun) say(`nothing was changed (--dry-run)${awake.length ? `; first put to sleep: ${awake.join(", ")}` : ""}`)
  else if (finished) say(`${from} is merged into ${into}: ${from}'s sandboxes boot as ${into}, and the package cache in them starts empty under the new name`)
  else say(`not all of ${from}'s was moved: what is said above is left; run \`sbx team merge ${from} --into ${into}\` again once it is put right`)
  if (given.json) {
    printJson({
      from,
      into,
      emails: fromEmails,
      dryRun: given.dryRun,
      named: given.dryRun ? false : (record.named ?? false),
      awake,
      changed,
      profiles,
      done: !given.dryRun && finished,
    })
  }
  return 0
}
