/**
 * The people a control plane kept by email (`control/team`, with its first admins in its config
 * file) made into people (`control/people`, core/people.ts), once, when it starts:
 *
 *   - the emails with one name are one person, an admin when any of theirs was;
 *   - an email taken off someone who is still there is kept as taken off; the rest of those taken
 *     off are people taken off;
 *   - a profile's own `[auth] allow` (and admins) becomes the names of those it let in, `access.people`.
 *
 * It never guesses whose an email is: two emails that only happen to spell one name stop it, with
 * what to say (`--same EMAIL=NAME`), and until it is done the control plane signs nobody in and
 * offers no setup code. What it read stays as it was (`control/team`), for a way back.
 */
import { EMAIL_RE, hasAdmin, isPersonName, NAME_RULE, nameFrom, normalEmail, parsePeople, PEOPLE_KEY, peopleProblem, type People, type Person, type RemovedEmail } from "../core/people.ts"
import type { StateProvider } from "../core/state-provider.ts"
import { storedKey, type ProfileSections, type StoredProfile } from "../core/stored-profiles.ts"
import { writePeople } from "./people.ts"

const OLD_KEY = "control/team"

/** Someone as `control/team` kept them, under their email. */
interface OldMember {
  readonly admin: boolean
  readonly removed?: boolean
  readonly person?: string
  readonly formerly?: ReadonlyArray<string>
  readonly by: string
  readonly at: string
}

type Table = Record<string, unknown>
const isTable = (value: unknown): value is Table => typeof value === "object" && value !== null && !Array.isArray(value)
const list = (value: unknown): string[] => (Array.isArray(value) ? value.map((one) => normalEmail(String(one))).filter(Boolean) : [])

/** What stops the conversion: a person has to say. */
export class ConvertStopped extends Error {}

export interface Converted {
  readonly people: People
  /** Profiles whose sections change, with what they become. */
  readonly profiles: Readonly<Record<string, { readonly before: Table; readonly people: ReadonlyArray<string> | undefined; readonly sections: ProfileSections }>>
  /** What to know about what it did. */
  readonly notes: ReadonlyArray<string>
}

/** The conversion itself, from what is there. `same`: emails said to be someone's, by name. */
export const convert = (from: {
  /** `control/team`, parsed. */
  readonly team: Readonly<Record<string, OldMember>>
  /** The config file's [defaults.auth]. */
  readonly auth: Table
  readonly profiles: Readonly<Record<string, ProfileSections>>
  readonly same?: Readonly<Record<string, string>>
  readonly at: string
}): Converted => {
  const stop = (why: string): never => {
    throw new ConvertStopped(why)
  }
  const notes: string[] = []
  const admins = list(from.auth.admins)
  const team = Object.fromEntries(Object.entries(from.team).map(([email, one]) => [normalEmail(email), one]))
  const domain = typeof from.auth.allow_domain === "string" && from.auth.allow_domain.trim() ? from.auth.allow_domain.trim().toLowerCase().replace(/^@/, "") : undefined
  // Each email that may sign in, and the name it signs in as. The file's admins always may, whatever the record says of them.
  const active = new Map<string, { name: string; given: boolean; admin: boolean; was?: OldMember }>()
  for (const email of new Set([...Object.keys(team).filter((one) => !team[one]!.removed), ...admins])) {
    if (!EMAIL_RE.test(email)) stop(`${JSON.stringify(email)} is not an email`)
    const was = team[email]
    const said = from.same?.[email] ?? was?.person
    const name = said ?? nameFrom(email)
    if (name === undefined) stop(`${email} gives no name to use in sandboxes: say whose it is, --same ${email}=NAME`)
    active.set(email, { name: name!, given: said !== undefined, admin: admins.includes(email) || Boolean(was && !was.removed && was.admin), ...(was ? { was } : {}) })
  }
  const byName = new Map<string, string[]>()
  for (const [email, one] of active) byName.set(one.name, [...(byName.get(one.name) ?? []), email])
  const people: Record<string, Person> = {}
  for (const [name, emails] of byName) {
    const guessed = emails.filter((email) => !active.get(email)!.given)
    if (emails.length > 1 && guessed.length) {
      stop(`${guessed.join(", ")} would be called ${name}, as ${emails.filter((one) => !guessed.includes(one)).join(", ") || "the other"} is, and nothing says they are one person. If they are: --same ${guessed[0]}=${name}; if not, another name: --same ${guessed[0]}=NAME`)
    }
    const all = emails.map((email) => active.get(email)!)
    const admin = all.some((one) => one.admin)
    if (admin && !all.every((one) => one.admin)) notes.push(`${name} is an admin by every email now: before, only by ${emails.filter((email) => active.get(email)!.admin).join(", ")}`)
    const first = all.map((one) => one.was).filter((one): one is OldMember => one !== undefined && !one.removed).sort((a, b) => a.at.localeCompare(b.at))[0]
    const formerly = [...new Set(all.flatMap((one) => one.was?.formerly ?? []))].filter((one) => one !== name)
    people[name] = { admin, emails: emails.sort(), by: first?.by ?? "config file", at: first?.at ?? from.at, ...(formerly.length ? { formerly } : {}) }
  }
  // Those taken off: an email of someone still there, or someone.
  const removedEmails: Record<string, RemovedEmail> = {}
  for (const [email, was] of Object.entries(team)) {
    if (!was.removed || active.has(email)) continue
    const name = was.person ?? nameFrom(email)
    if (name === undefined) stop(`${email} was taken off, and gives no name: say whose it was, --same ${email}=NAME`)
    const there = people[name!]
    if (there && !there.removed) removedEmails[email] = { person: name!, by: was.by, at: was.at }
    else people[name!] = { admin: false, emails: [...(there?.emails ?? []), email].sort(), by: was.by, at: was.at, removed: { by: was.by, at: was.at } }
  }
  for (const email of Object.keys(from.same ?? {})) if (!active.has(email)) stop(`--same ${email}: nobody signs in with that email`)
  const made: People = { version: 1, people, removedEmails, ...(domain ? { domain } : {}) }
  const why = peopleProblem(made)
  if (why) stop(why)
  if (!hasAdmin(made)) stop("nobody would be an admin")

  const holder = (email: string) => active.get(email)?.name
  const profiles: Record<string, Converted["profiles"][string]> = {}
  for (const [profile, sections] of Object.entries(from.profiles)) {
    const auth = isTable(sections.auth) ? sections.auth : undefined
    const old = auth ? ["allow", "allow_domain", "admins", "people", "removed", "formerly"].filter((key) => key in auth) : []
    if (!auth || !old.length) continue
    if (auth.allow_domain) stop(`profile ${profile} lets in everyone at ${String(auth.allow_domain)} (auth.allow_domain), which a profile can't any more: \`sbx team domain\` does for all of them; take it out of the profile first`)
    for (const [email, name] of Object.entries(isTable(auth.people) ? auth.people : {})) {
      if (holder(normalEmail(email)) !== name) stop(`profile ${profile} calls ${email} ${String(name)} (auth.people), and the team does not: they have one name now`)
    }
    // As it was: those it lists, and its admins (its own, or everyone's). One with admins only was open to all.
    let open: string[] | undefined
    if (list(auth.allow).length) {
      const names = [...list(auth.allow), ...("admins" in auth ? list(auth.admins) : [...active].filter(([, one]) => one.admin).map(([email]) => email))].map((email) => {
        const name = holder(email)
        if (name === undefined) stop(`profile ${profile} is open to ${email} (auth.allow), who is not on the team: \`sbx team add ${email}\`, or take them out of the profile, first`)
        return name!
      })
      open = [...new Set(names)].sort()
    }
    if ("admins" in auth) notes.push(`profile ${profile} had admins of its own (${list(auth.admins).join(", ") || "none"}): the control plane's admins are its admins now${open ? `; it stays open to ${open.join(", ")} only` : ""}`)
    const kept = Object.fromEntries(Object.entries(auth).filter(([key]) => !old.includes(key)))
    const { auth: _, ...rest } = sections
    profiles[profile] = {
      before: Object.fromEntries(old.map((key) => [key, auth[key]])),
      people: open,
      sections: { ...rest, ...(Object.keys(kept).length ? { auth: kept } : {}), ...(open ? { access: { ...(isTable(rest.access) ? rest.access : {}), people: open } } : {}) },
    }
  }
  return { people: made, profiles, notes }
}

/** Whether there is anything to convert: no people yet, and some kept or named as before. */
const oldTeam = (text: string | null, where: string): Record<string, OldMember> => {
  if (text === null) return {}
  let parsed: unknown
  try {
    parsed = JSON.parse(text)
  } catch {
    parsed = undefined
  }
  if (!isTable(parsed) || Object.values(parsed).some((one) => !isTable(one) || typeof one.by !== "string" || typeof one.at !== "string")) throw new ConvertStopped(`the team kept in ${where} (${OLD_KEY}) can't be read, so it was not made into people`)
  return parsed as unknown as Record<string, OldMember>
}

/**
 * Convert what is kept in `state`, once. Undefined when there is nothing to do: the people are
 * there already, or nobody ever was. Everything is written at once, over exactly what was read,
 * or (where the store can't) the profiles first and the people last, so that one that stopped is
 * started again and nobody signs in until it is whole.
 */
export const convertPeople = async (state: StateProvider, file: Table, options: { readonly dryRun?: boolean; readonly same?: Readonly<Record<string, string>>; readonly by?: string } = {}): Promise<Converted | undefined> => {
  const there = await state.get(PEOPLE_KEY)
  if (there !== null) {
    parsePeople(there, state.description)
    return undefined
  }
  const defaults = isTable(file.defaults) ? file.defaults : {}
  const auth = isTable(defaults.auth) ? defaults.auth : {}
  const text = await state.get(OLD_KEY)
  if (text === null && !list(auth.admins).length) return undefined
  const kept = new Map<string, { text: string; stored: StoredProfile }>()
  for (const { key, value } of await state.list("profile/")) {
    let stored: StoredProfile | undefined
    try {
      stored = JSON.parse(value) as StoredProfile
    } catch {
      stored = undefined
    }
    // One that can't be read is not served either; who might use it is for whoever puts it right.
    if (stored && isTable(stored.sections)) kept.set(key.slice("profile/".length), { text: value, stored })
  }
  const at = new Date().toISOString()
  const made = convert({ team: oldTeam(text, state.description), auth, profiles: Object.fromEntries([...kept].map(([name, one]) => [name, one.stored.sections])), ...(options.same ? { same: options.same } : {}), at })
  if (options.dryRun) return made
  const by = options.by ?? "sbx serve"
  try {
    await writePeople(
      state,
      { people: undefined, text: null },
      made.people,
      by,
      [
        { setting: "(team) made into people", before: { [OLD_KEY]: "kept as it was", admins: list(auth.admins) }, after: { people: Object.keys(made.people.people) } },
        ...Object.entries(made.profiles).map(([name, one]) => ({ setting: `(profile ${name}) access.people`, before: one.before, after: one.people ?? null })),
      ],
      Object.entries(made.profiles).map(([name, one]) => ({ key: storedKey(name), value: JSON.stringify({ ...kept.get(name)!.stored, sections: one.sections, changedAt: at }), ifValueEquals: kept.get(name)!.text })),
    )
  } catch (cause) {
    // Another process did it meanwhile: what it wrote stands.
    if ((await state.get(PEOPLE_KEY)) !== null) return undefined
    throw cause
  }
  return made
}

/** `--same EMAIL=NAME`, as given. */
export const sameOf = (given: ReadonlyArray<string>): Record<string, string> =>
  Object.fromEntries(
    given.map((one) => {
      const [email = "", name = ""] = [one.slice(0, one.lastIndexOf("=")), one.slice(one.lastIndexOf("=") + 1)]
      if (!EMAIL_RE.test(normalEmail(email)) || !isPersonName(name)) throw new ConvertStopped(`--same is EMAIL=NAME (${NAME_RULE}), not ${JSON.stringify(one)}`)
      return [normalEmail(email), name]
    }),
  )

/** What a conversion did, a line each. */
export const convertSaid = (made: Converted, dryRun: boolean): string[] => [
  `${dryRun ? "would make" : "made"} the team into people: ${Object.entries(made.people.people)
    .map(([name, one]) => `${name}${one.removed ? " (taken off)" : one.admin ? " (admin)" : ""}: ${one.emails.join(", ")}`)
    .join("; ")}`,
  ...Object.entries(made.people.removedEmails).map(([email, one]) => `${email} stays taken off ${one.person}`),
  ...Object.entries(made.profiles).map(([name, one]) => `profile ${name}: ${one.people ? `open to ${one.people.join(", ")} (access.people)` : "open to everyone on the team"}`),
  ...made.notes,
]
