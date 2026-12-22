/**
 * Changing the people of a control plane (core/people.ts says what the record is and its rules).
 *
 * Every write goes through `writePeople`: only over exactly what was read, so that two admins
 * can't lose a change, with what it changed written down beside it, and never one that leaves
 * nobody who is an admin. Who makes one:
 *
 *   - an admin, signed in: `sbx team add`, `change`, `rm`, `email add`, `email rm`, `domain`
 *     (here) and `merge` (person-merge.ts);
 *   - the first person, with the setup code of a control plane that has no one yet (`claimWith`);
 *   - someone whose email's domain lets them in, by signing in (`joinByDomain`);
 *   - whoever can write its database by themselves, on its host: `sbx team recover`.
 */
import { randomBytes, timingSafeEqual, createHash } from "node:crypto"
import type { Root } from "../core/config.ts"
import { say } from "../core/host.ts"
import {
  activePeople,
  DOMAIN_RE,
  EMAIL_RE,
  hasAdmin,
  holderOf,
  isAdmin,
  isPersonName,
  nameFrom,
  NAME_RULE,
  nameTaken,
  normalEmail,
  parsePeople,
  PEOPLE_KEY,
  peopleProblem,
  personNamed,
  type People,
  type Person,
} from "../core/people.ts"
import { fail } from "../core/provider.ts"
import { servedEmail } from "../core/served.ts"
import type { StateProvider } from "../core/state-provider.ts"
import { DEFAULTS_PROFILE } from "../core/stored-profiles.ts"
import { asker, catalogOf, writeRecorded } from "./manage.ts"

const printJson = (value: unknown) => console.log(JSON.stringify(value, null, 2))
const isTable = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value)

/** The record as read: `text` is what a change is written over. */
export interface PeopleRead {
  readonly people: People | undefined
  readonly text: string | null
}

export const readPeopleText = async (state: StateProvider): Promise<PeopleRead> => {
  const text = await state.get(PEOPLE_KEY)
  return { text, people: text === null ? undefined : parsePeople(text, state.description) }
}

/** The names of the programs a configuration signs in (`[[auth.also]]` with person): no person is called one. */
export const programsIn = (file: { readonly defaults?: unknown; readonly profiles?: unknown } | undefined): Array<{ readonly name: string; readonly issuer: string }> => {
  const sections = [file?.defaults, ...(isTable(file?.profiles) ? Object.values(file.profiles) : [])]
  const found = sections.flatMap((one) => (isTable(one) && isTable(one.auth) && Array.isArray(one.auth.also) ? one.auth.also : []))
  const named = found.filter((one): one is Record<string, unknown> => isTable(one) && typeof one.person === "string")
  return [...new Map(named.map((one) => [String(one.person), { name: String(one.person), issuer: String(one.issuer ?? "") }])).values()]
}

export interface PeopleChange {
  /** What it is about: "(team) ada", "(team) domain". */
  readonly setting: string
  readonly before: unknown
  readonly after: unknown
}

/** The one write of the record: `next` over exactly what was read, as `by`, with `changes` written down. */
export const writePeople = async (state: StateProvider, read: PeopleRead, next: People, by: string, changes: ReadonlyArray<PeopleChange>, more: Parameters<typeof writeRecorded>[2] = [], options: Parameters<typeof writeRecorded>[3] = {}): Promise<void> => {
  const why = peopleProblem(next)
  if (why) throw fail(`nothing was changed: ${why}`)
  if (!hasAdmin(next)) throw fail("nothing was changed: the control plane would have no admin left, and nobody could let anyone in again. Make someone else an admin first (`sbx team change NAME --admin`)")
  await writeRecorded(
    state,
    changes.map((one) => ({ name: DEFAULTS_PROFILE, change: { person: by, setting: one.setting, before: one.before ?? null, after: one.after ?? null } })),
    // The record last: what goes with it (`more`) never waits on it half way.
    [...more, { key: PEOPLE_KEY, value: JSON.stringify(next), ...(read.text === null ? { ifAbsent: true } : { ifValueEquals: read.text }) }],
    options,
  )
}

const withPerson = (all: People, name: string, one: Person | undefined): People => {
  const people = { ...all.people }
  if (one) people[name] = one
  else delete people[name]
  return { ...all, people }
}
const withoutRemovedEmail = (all: People, email: string): People => {
  const { [email]: _, ...removedEmails } = all.removedEmails
  return { ...all, removedEmails }
}

// ---------------------------------------------------------------- the commands, on the control plane

export interface TeamGiven {
  readonly action: "ls" | "add" | "change" | "rm" | "email add" | "email rm" | "domain"
  /** The person: their name, or (for change and rm) one of their emails. */
  readonly name?: string
  readonly email?: string
  /** --admin: true; --not-admin: false; neither: as they are. */
  readonly admin?: boolean
  /** For `domain`: the domain, or null for none (--off). */
  readonly domain?: string | null
  readonly json: boolean
}

const checkedEmail = (given: string | undefined): string => {
  const email = normalEmail(given ?? "")
  if (!EMAIL_RE.test(email)) throw fail(`${JSON.stringify(given ?? "")} is not an email: one the person signs in with`)
  return email
}

/** Someone there now, by name or by one of their emails. */
const there = (all: People, given: string | undefined): [string, Person] => {
  const name = personNamed(all, given ?? "")
  if (name === undefined) throw fail(`${given ?? ""} is nobody on the team now (\`sbx team ls\`)`)
  return [name, all.people[name]!]
}

export const teamServed = async (root: Root, given: TeamGiven): Promise<number> => {
  const state = catalogOf(root)
  const read = await readPeopleText(state)
  const who = asker()
  const all = read.people
  const programs = programsIn(root.toml)
  if (given.action === "ls") {
    // Read on its own machine while the team it kept by email waits to be made into people: not an empty one.
    if (!all && (await state.get("control/team")) !== null) throw fail("the team here is kept by email still (control/team) and is not made into people yet, so nobody signs in: `sbx team convert --dry-run`, on this machine, shows what it would be or what it has to be told, and `sbx team convert` does it (the control plane tries by itself, and its log says why it waits)")
    const row = ([name, one]: [string, Person]) => ({ name, admin: one.admin, emails: [...one.emails], formerly: [...(one.formerly ?? [])], by: one.by, at: one.at, you: name === who.person })
    const active = all ? activePeople(all).map(row).sort((a, b) => a.name.localeCompare(b.name)) : []
    const removed = [
      ...Object.entries(all?.people ?? {}).filter(([, one]) => one.removed).map(([name, one]) => ({ name, emails: [...one.emails], person: null as string | null, by: one.removed!.by, at: one.removed!.at })),
      ...Object.entries(all?.removedEmails ?? {}).map(([email, one]) => ({ name: null as string | null, emails: [email], person: one.person as string | null, by: one.by, at: one.at })),
    ]
    if (given.json) printJson({ people: active, removed, domain: all?.domain ?? null, programs, you: who.person, admin: who.admin })
    else {
      for (const one of active) console.log(`${one.name.padEnd(16)} ${one.admin ? "admin" : "     "}  ${one.emails.join(", ")}${one.formerly.length ? `  (was ${one.formerly.join(", ")})` : ""}${one.you ? "  you" : ""}`)
      if (all?.domain) console.log(`everyone at ${all.domain} joins when they sign in`)
      for (const one of programs) console.log(`program ${one.name} (${one.issuer})`)
      for (const one of removed) console.log(`taken off: ${one.name ?? one.emails[0]}${one.name ? ` (${one.emails.join(", ")})` : `, from ${one.person}`}`)
    }
    return 0
  }

  if (given.action === "domain" && given.domain === undefined) {
    if (given.json) printJson({ domain: all?.domain ?? null, changed: false, kept: "control plane" })
    else console.log(all?.domain ? `everyone at ${all.domain} joins when they sign in` : "no domain: only those added sign in")
    return 0
  }

  if (!who.admin) throw fail("only an admin of the control plane changes its team: `sbx team ls` says who the admins are")
  if (!all) throw fail("the control plane has no one on its team yet: its first admin signs in with the setup code in its log (`sbx login URL --setup-code-stdin`)")
  // As the very record this is written over has them, whatever they were as they signed in.
  if (!isAdmin(all, who.person)) throw fail("only an admin of the control plane changes its team, and you are none now: `sbx team ls` says who they are")
  const at = new Date().toISOString()
  const names = programs.map((one) => one.name)
  /** Kept, said, and printed. */
  const done = async (next: People, name: string, changes: ReadonlyArray<PeopleChange>, line: string, more: Record<string, unknown> = {}) => {
    await writePeople(state, read, next, who.person, changes)
    say(line)
    const now = next.people[name]
    if (given.json) printJson({ name, ...(now ? { admin: now.admin, emails: [...now.emails] } : {}), changed: true, ...more, kept: "control plane" })
    return 0
  }
  const unchanged = (name: string, line: string) => {
    say(line)
    const now = all.people[name]!
    if (given.json) printJson({ name, admin: now.admin, emails: [...now.emails], changed: false, kept: "control plane" })
    return 0
  }

  if (given.action === "add") {
    const email = checkedEmail(given.email)
    if (given.name !== undefined && !isPersonName(given.name)) throw fail(`--name is what they are called in sandboxes: ${NAME_RULE}`)
    const held = holderOf(all, email)
    if (held && !held[1].removed) throw fail(`${email} is ${held[0]}'s already: \`sbx team change ${held[0]} --admin\` or \`--not-admin\` changes what they may do`)
    if (held) {
      // Someone taken off, let in again: they are who they were, with what is still under their name.
      const [name, was] = held
      if (given.name !== undefined && given.name !== name) throw fail(`${email} is ${name}'s, who was taken off: they come back as ${name}, whose sandboxes and secrets are still theirs (leave --name out)`)
      const { removed: _, ...rest } = was
      const now: Person = { ...rest, admin: given.admin ?? false, by: who.person, at }
      return done(withPerson(all, name, now), name, [{ setting: `(team) ${name}`, before: was, after: now }], `${name} can sign in to the control plane again, as ${now.emails.join(", ")}${now.admin ? ", an admin" : ""}`, { added: true })
    }
    const name = given.name ?? nameFrom(email)
    if (name === undefined) throw fail(`${email} gives no name to use in sandboxes: --name NAME (${NAME_RULE})`)
    const taken = nameTaken(all, name, names)
    if (taken) throw fail(`${taken}: ${personNamed(all, name) ? `\`sbx team email add ${name} ${email}\` when they are the same person, or ` : ""}give ${email} another name, --name NAME`)
    const now: Person = { admin: given.admin ?? false, emails: [email], by: who.person, at }
    return done(withPerson(withoutRemovedEmail(all, email), name, now), name, [{ setting: `(team) ${name}`, before: null, after: now }], `${email} can sign in to the control plane, as ${name}${now.admin ? ", an admin" : ""}`, { added: true })
  }

  if (given.action === "change") {
    const [name, was] = there(all, given.name)
    if (given.admin === undefined) throw fail(`\`sbx team change ${name}\` takes --admin or --not-admin`)
    if (was.admin === given.admin) return unchanged(name, `${name} was ${given.admin ? "an admin already" : "no admin"}`)
    if (!given.admin && name === who.person) throw fail("you can't take back your own admin: another admin does that")
    const now: Person = { ...was, admin: given.admin, by: who.person, at }
    return done(withPerson(all, name, now), name, [{ setting: `(team) ${name}`, before: was, after: now }], `${name} is ${given.admin ? "an admin now" : "no admin any more"}`)
  }

  if (given.action === "rm") {
    const [name, was] = there(all, given.name)
    if (name === who.person) throw fail("you can't take yourself off the team: another admin does that")
    const now: Person = { ...was, admin: false, removed: { by: who.person, at } }
    return done(withPerson(all, name, now), name, [{ setting: `(team) ${name}`, before: was, after: now }], `${name} can no longer sign in to the control plane (${was.emails.join(", ")}); their sandboxes stay: \`sbx ls\``, { removed: true })
  }

  if (given.action === "email add") {
    const [name, was] = there(all, given.name)
    const email = checkedEmail(given.email)
    const held = holderOf(all, email)
    if (held?.[0] === name) return unchanged(name, `${email} was ${name}'s already`)
    if (held) throw fail(`${email} is ${held[0]}'s${held[1].removed ? ", who was taken off" : ""}: ${held[1].removed ? `let them in again (\`sbx team add ${email}\`), then ` : ""}\`sbx team merge ${held[0]} --into ${name}\` makes the two one person`)
    const now: Person = { ...was, emails: [...was.emails, email], at, by: who.person }
    return done(withPerson(withoutRemovedEmail(all, email), name, now), name, [{ setting: `(team) ${name}`, before: was, after: now }], `${email} signs in as ${name}`)
  }

  if (given.action === "email rm") {
    const email = checkedEmail(given.email)
    const held = holderOf(all, email)
    if (!held || held[1].removed) throw fail(`${email} is nobody's on the team now (\`sbx team ls\`)`)
    const [name, was] = held
    if (was.emails.length === 1) throw fail(`${email} is the only email ${name} signs in with: \`sbx team email add ${name} EMAIL\` first, or \`sbx team rm ${name}\` takes them off`)
    const now: Person = { ...was, emails: was.emails.filter((one) => one !== email), by: who.person, at }
    const next = withPerson(all, name, now)
    const mine = email === normalEmail(servedEmail() ?? "") ? "; you signed in with it, so sign in again with another (`sbx login`)" : ""
    return done({ ...next, removedEmails: { ...next.removedEmails, [email]: { person: name, by: who.person, at } } }, name, [{ setting: `(team) ${name}`, before: was, after: now }], `${email} no longer signs in as ${name}${mine}`)
  }

  // The domain whose people join when they sign in, or none.
  const domain = given.domain == null ? undefined : normalEmail(given.domain).replace(/^@/, "")
  if (domain !== undefined && !DOMAIN_RE.test(domain)) throw fail(`${JSON.stringify(given.domain)} is not a domain (example.com)`)
  if (domain !== all.domain) {
    const { domain: _, ...rest } = all
    await writePeople(state, read, { ...rest, ...(domain ? { domain } : {}) }, who.person, [{ setting: "(team) domain", before: all.domain ?? null, after: domain ?? null }])
  }
  say(domain ? `everyone whose email is at ${domain} joins the team when they sign in, as no admin` : "only those added to the team sign in")
  if (given.json) printJson({ domain: domain ?? null, changed: domain !== all.domain, kept: "control plane" })
  return 0
}

// ---------------------------------------------------------------- joining by the domain

/**
 * Someone at the team's domain signing in for the first time: a person of their own, never an
 * admin. Refused, with what an admin does, when the name their email gives can't be theirs.
 * Undefined when they are there after all (someone else's request added them just now).
 */
export const joinByDomain = async (state: StateProvider, given: string, programs: ReadonlyArray<string>): Promise<string | undefined> => {
  const email = normalEmail(given)
  for (let tries = 0; ; tries++) {
    const read = await readPeopleText(state)
    const all = read.people
    if (!all || holderOf(all, email) || email in all.removedEmails || all.domain === undefined || !email.endsWith(`@${all.domain}`) || !EMAIL_RE.test(email)) return undefined
    const name = nameFrom(email)
    const why = name === undefined ? `${email} gives no name to use in sandboxes` : nameTaken(all, name, programs)
    if (name === undefined || why) throw new Error(`${email} may not use this control plane yet: ${why}. An admin adds you with a name of your own (\`sbx team add ${email} --name NAME\`)${name !== undefined && personNamed(all, name) ? `, or to who you are there already (\`sbx team email add ${name} ${email}\`)` : ""}`)
    const now: Person = { admin: false, emails: [email], by: "domain", at: new Date().toISOString() }
    try {
      await writePeople(state, read, withPerson(all, name, now), "domain", [{ setting: `(team) ${name}`, before: null, after: now }])
      return name
    } catch (cause) {
      // Changed meanwhile: read again, a few times.
      if (tries >= 4 || (await state.get(PEOPLE_KEY)) === read.text) throw cause
    }
  }
}

// ---------------------------------------------------------------- the first admin

const EMPTY: People = { version: 1, people: {}, removedEmails: {} }

/** Someone made the first person of a control plane that has no record: they are its admin. */
const first = (email: string, name: string, by: string): { readonly all: People; readonly one: Person } => {
  const one: Person = { admin: true, emails: [email], by, at: new Date().toISOString() }
  return { one, all: withPerson(EMPTY, name, one) }
}

export interface SetupCode {
  /** The code, for the log: made anew each time the process starts, and kept nowhere. */
  readonly code: string
  /** Whether this is it, given by `who`; counts their tries, and takes no more of theirs for a while after too many. */
  readonly try: (given: string, who: string) => "yes" | "no" | "wait"
}

export const TRIES = 10
/** Everyone's together: enough that one account, which waits long before, keeps nobody else out. */
export const TRIES_OF_ALL = 200
const TRIES_MS = 60_000

export const setupCode = (now: () => number = Date.now): SetupCode => {
  const code = randomBytes(24).toString("base64url")
  const digest = (text: string) => createHash("sha256").update(text).digest()
  const wanted = digest(code)
  let since = 0
  let all = 0
  const tries = new Map<string, number>()
  return {
    code,
    try: (given, who) => {
      if (now() - since > TRIES_MS) {
        since = now()
        all = 0
        tries.clear()
      }
      const theirs = tries.get(who) ?? 0
      if (theirs >= TRIES || all >= TRIES_OF_ALL) return "wait"
      tries.set(who, theirs + 1)
      all++
      return timingSafeEqual(digest(given.trim()), wanted) ? "yes" : "no"
    },
  }
}

/** Make the person with this verified email the first admin. Only over no record at all: one of two at once wins. */
export const claimWith = async (state: StateProvider, given: string, name: string | undefined, programs: ReadonlyArray<string>): Promise<{ readonly person: string }> => {
  const email = checkedEmail(given)
  if (name !== undefined && !isPersonName(name)) throw fail(`the name is what you are called in sandboxes: ${NAME_RULE}`)
  const person = name ?? nameFrom(email)
  if (person === undefined) throw fail(`${email} gives no name to use in sandboxes: give one (--name NAME: ${NAME_RULE})`)
  const taken = nameTaken(EMPTY, person, programs)
  if (taken) throw fail(`${taken}: choose another (--name NAME)`)
  const { all, one } = first(email, person, "setup code")
  await writePeople(state, { people: undefined, text: null }, all, person, [{ setting: `(team) ${person}`, before: null, after: one }])
  return { person }
}

// ---------------------------------------------------------------- when nobody can sign in

/**
 * `sbx team recover`, on the control plane's host: the person who has this email is an admin again,
 * written straight to the database. Being able to write that database is the whole of its
 * authority; it goes through no sign-in, so nothing asks it over the control plane.
 */
export const recover = async (state: StateProvider, programs: ReadonlyArray<string>, given: { readonly email: string; readonly name?: string; readonly json: boolean }, by: string): Promise<number> => {
  const email = checkedEmail(given.email)
  if (given.name !== undefined && !isPersonName(given.name)) throw fail(`--name is what they are called in sandboxes: ${NAME_RULE}`)
  const read = await readPeopleText(state)
  // A record made now would be the whole team, and those kept by email would be nobody.
  if (!read.people && (await state.get("control/team")) !== null) throw fail("the team here is kept by email still (control/team) and is not made into people yet: `sbx team convert --dry-run`, on this machine, shows what it would be, and `sbx team convert` does it; then recover, if nobody can sign in still")
  const all = read.people ?? EMPTY
  const at = new Date().toISOString()
  const held = holderOf(all, email)
  let name: string
  let now: Person
  let was: Person | null = null
  if (held) {
    name = held[0]
    if (given.name !== undefined && given.name !== name) throw fail(`${email} is ${name}'s: leave --name out`)
    const { removed: _, ...rest } = held[1]
    was = held[1]
    now = { ...rest, admin: true, by, at }
  } else if (given.name !== undefined && personNamed(all, given.name)) {
    // Someone there whose emails are all lost: this one is theirs too, on the word of whoever runs the host.
    name = given.name
    was = all.people[name]!
    now = { ...was, admin: true, emails: [...was.emails, email], by, at }
  } else {
    const made = given.name ?? nameFrom(email)
    if (made === undefined) throw fail(`${email} gives no name to use in sandboxes: --name NAME (${NAME_RULE})`)
    const taken = nameTaken(all, made, programs)
    if (taken) throw fail(`${taken}: ${personNamed(all, made) ? `--name ${made} gives ${email} to them, or ` : ""}--name NAME another`)
    name = made
    now = { admin: true, emails: [email], by, at }
  }
  await writePeople(state, read, withPerson(withoutRemovedEmail(all, email), name, now), by, [{ setting: `(team) ${name}`, before: was, after: now }])
  say(`${email} signs in to the control plane as ${name}, an admin (written to ${state.description}; a running control plane reads it within seconds)`)
  if (given.json) printJson({ name, admin: true, emails: [...now.emails], changed: true, kept: state.description })
  return 0
}
