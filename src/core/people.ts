/**
 * The people of a control plane (`sbx serve`): who may sign in, by which emails, and who of them
 * is an admin. One record, `control/people` in the control plane's database, and nowhere else: no
 * file names anyone.
 *
 * A person is one record under their name in sandboxes, with every email they sign in with. What
 * is theirs (sandboxes, secrets, settings, AWS roles, a service's delegation) goes by that name,
 * so an email belongs to one person at most, and a name, once someone's, is never given to
 * someone else: not after they were taken off, nor after they were merged into another.
 *
 * This file is the record and its rules, and reads and writes nothing: `whoIs` is the only thing
 * that turns an email into a person, and `peopleProblem` what every write passes first
 * (control/people.ts, writePeople). A record that can't be read is an error, never "nobody":
 * only a record that is not there at all means the control plane has no one yet, which is when
 * its setup code makes someone its first admin.
 */
import { personOf } from "./auth.ts"

export const PEOPLE_KEY = "control/people"

export interface Person {
  /** They change what is the team's: people, settings, secrets that are not a person's own. */
  readonly admin: boolean
  /** Every email they sign in with, as the issuer verifies it. */
  readonly emails: ReadonlyArray<string>
  /** Who let them in ("domain": their email's domain did; "setup code": the first admin). */
  readonly by: string
  readonly at: string
  /** The names of those merged into them (`sbx team merge`): nobody's any more. */
  readonly formerly?: ReadonlyArray<string>
  /** Taken off (`sbx team rm`): kept so that their name and emails are known to be gone. */
  readonly removed?: { readonly by: string; readonly at: string }
}

export interface RemovedEmail {
  /** Whose it was. */
  readonly person: string
  readonly by: string
  readonly at: string
}

export interface People {
  readonly version: 1
  readonly people: Readonly<Record<string, Person>>
  /** Emails taken from someone who is still there: refused, at the team's domain too. */
  readonly removedEmails: Readonly<Record<string, RemovedEmail>>
  /** Everyone whose email is at this domain joins at their first sign-in. */
  readonly domain?: string
}

/** ASCII alone: another letter that folds to one of its (a Kelvin sign to k) would be someone else's address. */
export const EMAIL_RE = /^(?=[\x21-\x7e]+$)[^\s@*?]{1,100}@[^\s@*?]{1,100}\.[^\s@*?]{1,50}$/
/** A name a new person may be given. */
export const PERSON_RE = /^[a-z][a-z0-9_-]{0,31}$/
/** A name someone may have: also one that an email starting with an underscore once gave. */
const KEPT_NAME_RE = /^[a-z_][a-z0-9_-]{0,31}$/
export const DOMAIN_RE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/
const RESERVED = new Set(["root", "cron", "__proto__"])

export const NAME_RULE = "lowercase letters, digits, - and _, starting with a letter, 32 at most (not root or cron)"
export const isPersonName = (name: string): boolean => PERSON_RE.test(name) && !RESERVED.has(name)
export const normalEmail = (given: string): string => given.trim().replace(/[A-Z]/g, (letter) => letter.toLowerCase())

const isTable = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value)

/** The record is there and can't be used: nobody is signed in by it, and nobody is taken to be missing. */
export class PeopleUnreadable extends Error {}

/** The entry of this name, there now or not: only one of its own, never what every object has ("constructor"). */
export const personOfName = (all: People | undefined, name: string): Person | undefined => (all && Object.hasOwn(all.people, name) ? all.people[name] : undefined)

/** Whether a name is an admin's who is there now. */
export const isAdmin = (all: People | undefined, name: string): boolean => ((one) => one !== undefined && !one.removed && one.admin)(personOfName(all, name))

/** The active people: those not taken off. */
export const activePeople = (all: People): Array<[string, Person]> => Object.entries(all.people).filter(([, one]) => !one.removed)

/** Every name that was someone's before they were merged into another. */
export const formerNames = (all: People): Set<string> => new Set(Object.values(all.people).flatMap((one) => one.formerly ?? []))

/** What is wrong with a record, or undefined: what a read refuses, and every write first passes. */
export const peopleProblem = (all: People): string | undefined => {
  const emails = new Map<string, string>()
  for (const [name, one] of Object.entries(all.people)) {
    if (!KEPT_NAME_RE.test(name) || RESERVED.has(name)) return `${JSON.stringify(name)} is not a person's name`
    if (!one.removed && !one.emails.length) return `${name} has no email to sign in with`
    for (const email of one.emails) {
      if (email !== normalEmail(email) || !EMAIL_RE.test(email)) return `${JSON.stringify(email)} (${name}'s) is not an email`
      const other = emails.get(email)
      if (other !== undefined) return `${email} is both ${other}'s and ${name}'s`
      emails.set(email, name)
      if (Object.hasOwn(all.removedEmails, email)) return `${email} is ${name}'s and also taken off`
    }
  }
  const former = formerNames(all)
  for (const name of Object.keys(all.people)) if (former.has(name)) return `${name} is someone's name and also one that was merged into another's`
  if (all.domain !== undefined && !DOMAIN_RE.test(all.domain)) return `${JSON.stringify(all.domain)} is not a domain`
  return undefined
}

/** Whether anyone who can sign in is an admin: a control plane always has one, so that nobody is locked out. */
export const hasAdmin = (all: People): boolean => activePeople(all).some(([, one]) => one.admin && one.emails.length > 0)

/** The record as kept, checked whole. Throws PeopleUnreadable, saying what is wrong, for one that is not one. */
export const parsePeople = (text: string, where: string): People => {
  const refuse = (why: string): never => {
    throw new PeopleUnreadable(`the people kept in ${where} (${PEOPLE_KEY}) can't be read: ${why}. Nobody is signed in until it is put right`)
  }
  let given: unknown
  try {
    given = JSON.parse(text)
  } catch (cause) {
    return refuse(`not JSON (${cause instanceof Error ? cause.message : String(cause)})`)
  }
  if (!isTable(given)) return refuse("not an object")
  if (given.version !== 1) return refuse(`version ${JSON.stringify(given.version)}, which this sbx does not know`)
  if (!isTable(given.people) || !isTable(given.removedEmails)) return refuse("it has no people or removedEmails")
  const strings = (value: unknown): value is string[] => Array.isArray(value) && value.every((one) => typeof one === "string")
  for (const [name, one] of Object.entries(given.people)) {
    if (!isTable(one) || typeof one.admin !== "boolean" || !strings(one.emails) || typeof one.by !== "string" || typeof one.at !== "string") return refuse(`${name} is not a person as they are kept`)
    if (one.formerly !== undefined && !strings(one.formerly)) return refuse(`${name}'s former names are not a list`)
    if (one.removed !== undefined && !(isTable(one.removed) && typeof one.removed.by === "string" && typeof one.removed.at === "string")) return refuse(`${name} is taken off by nobody`)
  }
  for (const [email, one] of Object.entries(given.removedEmails)) if (!isTable(one) || typeof one.person !== "string") return refuse(`${email} was taken from nobody`)
  if (given.domain !== undefined && typeof given.domain !== "string") return refuse("its domain is not text")
  const all = given as unknown as People
  const why = peopleProblem(all)
  return why ? refuse(why) : all
}

/** Whose email this is, active or taken off. */
export const holderOf = (all: People, email: string): [string, Person] | undefined => Object.entries(all.people).find(([, one]) => one.emails.includes(email))

/** The person a name or one of their emails says, among those there now. */
export const personNamed = (all: People, given: string): string | undefined => {
  const text = given.trim()
  const name = text.includes("@") ? holderOf(all, normalEmail(text))?.[0] : text
  return name !== undefined && isActive(all, name) ? name : undefined
}

/** Why a name can't be given to someone new, or undefined when it can. `programs`: names of what signs in and is no person. */
export const nameTaken = (all: People, name: string, programs: ReadonlyArray<string> = []): string | undefined => {
  const has = personOfName(all, name)
  if (has && !has.removed) return `${name} is ${has.emails.join(" and ")} already`
  if (has) return `${name} is someone who was taken off (${has.emails.join(", ") || "no email"}), and what they made is still under that name`
  const into = Object.entries(all.people).find(([, one]) => one.formerly?.includes(name))
  if (into) return `${name} was merged into ${into[0]}`
  if (programs.includes(name)) return `${name} is a program's name here`
  return undefined
}

/** Someone the domain lets in and who is not there yet: they join when they sign in (control/people.ts). */
export class MayJoin extends Error {
  constructor(readonly email: string) {
    super(`${email} is not on this control plane's team yet, and joins it by its domain when they sign in`)
  }
}

/** Nobody is here yet: the control plane waits for its setup code. */
export class Unclaimed extends Error {
  constructor() {
    super("this control plane has no one on its team yet: whoever runs it signs in with the setup code in its log (`sbx login URL --setup-code-stdin`)")
  }
}

/**
 * Who signs in with this email, which the issuer verified. The one place an email becomes a
 * person. Throws, in words for them, when they are nobody here.
 */
export const whoIs = (all: People | undefined, given: string): { readonly person: string; readonly admin: boolean } => {
  if (!all) throw new Unclaimed()
  const email = normalEmail(given)
  if (!EMAIL_RE.test(email)) throw new Error(`${JSON.stringify(given)} is not an email this control plane takes (letters of ASCII alone)`)
  const held = holderOf(all, email)
  if (held && !held[1].removed) return { person: held[0], admin: held[1].admin }
  if (held || Object.hasOwn(all.removedEmails, email)) throw new Error(`${email} may not use this control plane: it was taken off its team, and an admin lets it in again (\`sbx team add\`, or \`sbx team email add\` for someone who is there)`)
  if (all.domain !== undefined && email.endsWith(`@${all.domain}`)) throw new MayJoin(email)
  throw new Error(`${email} may not use this control plane: an admin adds you to its team (\`sbx team add ${email}\`, or \`sbx team email add NAME ${email}\` when you are there by another email)`)
}

/** The emails of someone who is there now. */
export const emailsOf = (all: People | undefined, person: string): string[] => {
  const one = personOfName(all, person)
  return one && !one.removed ? [...one.emails].sort() : []
}

/** Whether a name is someone's who is there now. */
export const isActive = (all: People | undefined, person: string): boolean => ((one) => one !== undefined && !one.removed)(personOfName(all, person))

/** What someone who was called this is called now: the same, or the name they were merged into. Undefined for nobody there now. */
export const nameNow = (all: People, name: string): string | undefined => (isActive(all, name) ? name : activePeople(all).find(([, one]) => one.formerly?.includes(name))?.[0])

/** Whether a name was someone's here and is not now: taken off, or merged into another's. */
export const isGone = (all: People | undefined, person: string): boolean => Boolean(all && (personOfName(all, person)?.removed || formerNames(all).has(person)))

/** The name a new person gets from their email, when it gives one that may be given. */
export const nameFrom = (email: string): string | undefined => {
  try {
    const name = personOf(email)
    return isPersonName(name) ? name : undefined
  } catch {
    return undefined
  }
}
