/**
 * Scheduled wakes: a sandbox that comes up at set times with nobody's machine on.
 *
 * A sandbox that is asleep runs nothing, so it cannot wake itself. Its schedule is therefore
 * kept with the sandbox, where everyone who uses the profile can read it (in a shared profile:
 * the state provider), and something that is always on runs `sbx wake --due` every minute: a
 * cron provider (cron-provider.ts), or any machine's own cron.
 *
 * A schedule is a cron line (five fields, in a time zone), a single time, or both. A wake only
 * wakes: what the sandbox then does is up to what runs in it, and it goes back to sleep by the
 * usual rule.
 */

export interface WakeSchedule {
  /** Five fields: minute, hour, day of month, month, day of week. */
  readonly cron?: string
  /** The time zone the cron line is read in (IANA, "America/Los_Angeles"). Default: UTC. */
  readonly tz?: string
  /** One wake, at this time (epoch seconds). Forgotten once it has happened. */
  readonly at?: number
  /** Who set it, and when: nothing before this is due. */
  readonly by: string
  readonly since: number
  /** The time (epoch seconds) of the last wake that was acted on. */
  readonly last?: number
  /** What went wrong the last time, if anything did. */
  readonly error?: string
}

/** A wake that was missed by more than this (nothing was running `sbx wake --due`) is skipped. */
export const GRACE_SECONDS = 60 * 60

type Field = ReadonlySet<number>
interface Cron {
  readonly minute: Field
  readonly hour: Field
  readonly day: Field
  readonly month: Field
  readonly weekday: Field
  /** A day matches when the day of the month or the day of the week does, if both are limited. */
  readonly either: boolean
}

const MONTHS = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"]
const DAYS = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"]

const field = (text: string, low: number, high: number, what: string, names?: ReadonlyArray<string>): Field => {
  const number = (word: string): number => {
    const named = names?.indexOf(word.toLowerCase()) ?? -1
    const value = named >= 0 ? named + (names === MONTHS ? 1 : 0) : /^\d+$/.test(word) ? Number(word) : NaN
    // 7 is Sunday too.
    const fixed = names === DAYS && value === 7 ? 0 : value
    if (!Number.isInteger(fixed) || fixed < low || fixed > high) throw new Error(`${JSON.stringify(word)} is not ${what} (${low} to ${high})`)
    return fixed
  }
  const found = new Set<number>()
  for (const part of text.split(",")) {
    const [range, stepText, extra] = part.split("/")
    if (!range || extra !== undefined) throw new Error(`${JSON.stringify(part)} is not ${what}`)
    const step = stepText === undefined ? 1 : Number(stepText)
    if (!Number.isInteger(step) || step < 1) throw new Error(`the step in ${JSON.stringify(part)} is a whole number, 1 or more`)
    const ends = range === "*" ? [low, high] : range.split("-")
    if (ends.length > 2) throw new Error(`${JSON.stringify(part)} is not ${what}`)
    const from = typeof ends[0] === "number" ? ends[0] : number(ends[0]!)
    // "5/15": from 5 on, every 15.
    const to = ends[1] === undefined ? (stepText === undefined ? from : high) : typeof ends[1] === "number" ? ends[1] : number(ends[1])
    if (to < from) throw new Error(`${JSON.stringify(part)} runs backwards`)
    for (let value = from; value <= to; value += step) found.add(value)
  }
  return found
}

/** Read a cron line. Throws an Error that says which part is wrong. */
export const parseCron = (line: string): Cron => {
  const words = line.trim().split(/\s+/)
  if (words.length !== 5) throw new Error(`a cron line has five fields (minute hour day-of-month month day-of-week), e.g. "0 8 * * 1-5"; ${JSON.stringify(line)} has ${words.length}`)
  const [minute, hour, day, month, weekday] = words as [string, string, string, string, string]
  return {
    minute: field(minute, 0, 59, "a minute"),
    hour: field(hour, 0, 23, "an hour"),
    day: field(day, 1, 31, "a day of the month"),
    month: field(month, 1, 12, "a month", MONTHS),
    weekday: field(weekday, 0, 6, "a day of the week", DAYS),
    either: !day.startsWith("*") && !weekday.startsWith("*"),
  }
}

const formats = new Map<string, Intl.DateTimeFormat>()
/** Throws when the zone is not one this machine knows. */
const formatFor = (tz: string) => {
  let format = formats.get(tz)
  if (!format) {
    try {
      format = new Intl.DateTimeFormat("en-US", { timeZone: tz, hourCycle: "h23", year: "numeric", month: "numeric", day: "numeric", hour: "numeric", minute: "numeric", weekday: "short" })
    } catch {
      throw new Error(`${JSON.stringify(tz)} is not a time zone: use a name like "America/Los_Angeles" or "UTC"`)
    }
    formats.set(tz, format)
  }
  return format
}
export const checkZone = (tz: string) => void formatFor(tz)

/** The clock on the wall in `tz` at a moment (epoch seconds). */
const wall = (seconds: number, tz: string) => {
  const parts: Record<string, string> = {}
  for (const part of formatFor(tz).formatToParts(new Date(seconds * 1000))) parts[part.type] = part.value
  return { minute: Number(parts.minute), hour: Number(parts.hour), day: Number(parts.day), month: Number(parts.month), weekday: DAYS.indexOf(parts.weekday!.toLowerCase()) }
}

const dayMatches = (cron: Cron, at: ReturnType<typeof wall>) => {
  if (!cron.month.has(at.month)) return false
  const day = cron.day.has(at.day)
  const weekday = cron.weekday.has(at.weekday)
  return cron.either ? day || weekday : day && weekday
}
const matches = (cron: Cron, seconds: number, tz: string) => {
  const at = wall(seconds, tz)
  return cron.minute.has(at.minute) && cron.hour.has(at.hour) && dayMatches(cron, at)
}

const minuteOf = (seconds: number) => Math.floor(seconds / 60) * 60

/** The first time a cron line matches after `after` (epoch seconds); null when none does in five years. */
export const nextCron = (line: string, tz: string, after: number): number | null => {
  const cron = parseCron(line)
  let t = minuteOf(after) + 60
  const end = t + 5 * 366 * 86_400
  while (t < end) {
    const at = wall(t, tz)
    // Skip what cannot match: the rest of the day, then the rest of the hour. A change of the
    // clocks only makes a skip land an hour off, and the loop looks again from there.
    if (!dayMatches(cron, at)) t += (24 * 60 - (at.hour * 60 + at.minute)) * 60
    else if (!cron.hour.has(at.hour)) t += (60 - at.minute) * 60
    else if (!cron.minute.has(at.minute)) t += 60
    else return t
  }
  return null
}

/** When a schedule next wakes its sandbox, after `now`: the sooner of its single time and its cron line. */
export const nextWake = (schedule: WakeSchedule, now: number): number | null => {
  const times: number[] = []
  if (schedule.at !== undefined) times.push(Math.max(schedule.at, now))
  if (schedule.cron) {
    const next = nextCron(schedule.cron, schedule.tz ?? "UTC", now)
    if (next !== null) times.push(next)
  }
  return times.length ? Math.min(...times) : null
}

/**
 * Whether a schedule asks for a wake now, and what it is once that wake was acted on. A cron
 * line is due when it matched at some minute since the schedule was set and since the last wake
 * that was acted on; a single time, when it has come. One that was missed by more than the
 * grace is not made up for: `skipped` says so, and the schedule moves on all the same.
 */
export const dueNow = (schedule: WakeSchedule, now: number): { readonly due: boolean; readonly skipped: boolean; readonly after: WakeSchedule | null } => {
  const from = Math.max(schedule.last ?? 0, schedule.since)
  let fired: number | undefined
  let missed = false
  let { at } = schedule
  if (at !== undefined && at <= now) {
    if (now - at <= GRACE_SECONDS) fired = at
    else missed = true
    at = undefined
  }
  if (schedule.cron) {
    const cron = parseCron(schedule.cron)
    const tz = schedule.tz ?? "UTC"
    // The latest minute that matched, within the grace.
    for (let t = minuteOf(now); t > from && now - t <= GRACE_SECONDS; t -= 60) {
      if (matches(cron, t, tz)) {
        fired = Math.max(fired ?? 0, t)
        break
      }
    }
  }
  if (fired === undefined && !missed) return { due: false, skipped: false, after: schedule }
  const { at: _, error: __, ...rest } = schedule
  const after: WakeSchedule = { ...rest, ...(at !== undefined ? { at } : {}), last: now }
  return { due: fired !== undefined, skipped: fired === undefined, after: after.cron || after.at !== undefined ? after : null }
}

/** A schedule as it was kept (a JSON object of the sandbox's notes), or null when it is none. */
export const scheduleOf = (kept: unknown): WakeSchedule | null => {
  if (typeof kept !== "object" || kept === null) return null
  const k = kept as Record<string, unknown>
  if (typeof k.cron !== "string" && typeof k.at !== "number") return null
  return {
    ...(typeof k.cron === "string" ? { cron: k.cron } : {}),
    ...(typeof k.tz === "string" ? { tz: k.tz } : {}),
    ...(typeof k.at === "number" ? { at: k.at } : {}),
    by: typeof k.by === "string" ? k.by : "",
    since: typeof k.since === "number" ? k.since : 0,
    ...(typeof k.last === "number" ? { last: k.last } : {}),
    ...(typeof k.error === "string" ? { error: k.error } : {}),
  }
}

/** A time a person wrote: ISO 8601 ("2026-12-08T08:00", with or without a zone), or "+90m", "+2h", "+3d". */
export const parseWhen = (text: string, now: number, tz?: string): number => {
  const ahead = /^\+(\d+)([mhd])$/.exec(text.trim())
  if (ahead) return now + Number(ahead[1]) * { m: 60, h: 3600, d: 86_400 }[ahead[2] as "m" | "h" | "d"]
  const iso = /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2}))?(Z|[+-]\d{2}:?\d{2})?$/.exec(text.trim())
  if (!iso) throw new Error(`${JSON.stringify(text)} is not a time: write 2026-12-08T08:00 (in --tz, else this machine's zone), one with a zone (2026-12-08T16:00Z), or +90m, +2h, +3d from now`)
  if (iso[7]) {
    const at = Date.parse(text.trim().replace(" ", "T"))
    if (Number.isNaN(at)) throw new Error(`${JSON.stringify(text)} is not a time`)
    return Math.floor(at / 1000)
  }
  const want = { year: Number(iso[1]), month: Number(iso[2]), day: Number(iso[3]), hour: Number(iso[4]), minute: Number(iso[5]) }
  if (!tz) return Math.floor(new Date(want.year, want.month - 1, want.day, want.hour, want.minute, Number(iso[6] ?? 0)).getTime() / 1000)
  // The moment whose clock in `tz` shows that time: start from UTC and correct by what the zone shows.
  let guess = Date.UTC(want.year, want.month - 1, want.day, want.hour, want.minute) / 1000
  for (let i = 0; i < 3; i++) {
    const shown = wall(guess, tz)
    const shownAt = Date.UTC(want.year, shown.month - 1, shown.day, shown.hour, shown.minute) / 1000
    const wantAt = Date.UTC(want.year, want.month - 1, want.day, want.hour, want.minute) / 1000
    // Across a year's end the months are 11 apart, not 1.
    let off = wantAt - shownAt
    if (off > 180 * 86_400) off -= 365 * 86_400
    if (off < -180 * 86_400) off += 365 * 86_400
    if (off === 0) break
    guess += off
  }
  return guess
}

/** Where to look for how a run of a profile's schedule ended: its sandbox is gone once it succeeded. */
export const runEnds = (prog: string, profile: string, sandbox: string): string =>
  `it is over once \`${prog} cron status -p ${profile} --json\` has ${sandbox} as removed, with \`exit\` (\`recent\`), or \`${prog} ls -p ${profile} --json\` has it asleep, with \`lastRun.exit\`: a failed one is kept to look into`
