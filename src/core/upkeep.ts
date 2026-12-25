/**
 * What plugins do for their profiles on a schedule (`SandboxPlugin.upkeep`), on the control plane
 * that serves them: baking an image anew, say. Looked at every minute, like the schedules, and one
 * at a time for the whole control plane, since it may build images.
 *
 * When each was last begun is kept in the profile's state before it runs, so one that fails is not
 * tried again each minute, nor by another control plane of the same state: its next time is the
 * next try. Why it failed is kept with it, for `sbx doctor`.
 *
 * One that was cut off did not fail: a deploy restarts the control plane, whatever it is at. While
 * one is at work it says so each minute (`beat`), so one that neither ended nor said so for a few
 * minutes has nobody at it, and is begun again, a few times at most.
 */
import type { ProfileConfig } from "./config.ts"
import { duration } from "./host.ts"
import type { StateProvider } from "./state-provider.ts"
import { dueNow } from "./wake.ts"

const text = (cause: unknown) => (cause instanceof Error ? cause.message : String(cause))

/** One plugin's upkeep of one profile, as it is kept. */
export interface UpkeepRecord {
  /** When its schedule was first seen: nothing from before is made up for. */
  readonly since: number
  /** When it was last begun, and ended. */
  readonly last?: number
  readonly ended?: number
  /** While it is at work: when it last said so. */
  readonly beat?: number
  /** How many times it was begun again since it was last due, for having been cut off. */
  readonly again?: number
  /** Why the last one failed. */
  readonly error?: string
  /** What the plugin keeps for its next one. */
  readonly kept?: Readonly<Record<string, unknown>>
}

export const upkeepKey = (profile: string, plugin: string) => `upkeep/${profile}/${plugin}`

const parsed = (kept: string | null): UpkeepRecord | null => {
  try {
    const record = JSON.parse(kept ?? "null") as UpkeepRecord | null
    return typeof record?.since === "number" ? record : null
  } catch {
    return null
  }
}

export const readUpkeep = async (state: StateProvider, profile: string, plugin: string): Promise<UpkeepRecord | null> => parsed(await state.get(upkeepKey(profile, plugin)).catch(() => null))

const BEAT_MS = 60_000
/** One at work that has not said so for this long, in seconds, was cut off. */
const CUT_OFF = 5 * 60
/** How often one is begun again before its next time: what it does may be what stops the control plane. */
const AGAIN = 2

const cutOff = (record: UpkeepRecord, now: number) => record.last !== undefined && record.ended === undefined && now - (record.beat ?? record.last) >= CUT_OFF

/** What `sbx doctor` says of one: `fix` when it did not do its work. */
export const upkeepFinding = (record: UpkeepRecord | null, now: number): { readonly said: string; readonly fix?: string } => {
  if (record?.last === undefined) return { said: "not yet done" }
  const ago = (at: number) => `${duration((now - at) * 1000)} ago`
  if (record.error) return { said: `failed ${ago(record.last)}`, fix: record.error }
  if (record.ended !== undefined) return { said: `last done ${ago(record.ended)}` }
  if (!cutOff(record, now)) return { said: `begun ${ago(record.last)}, still at it` }
  const next = (record.again ?? 0) < AGAIN ? "it is begun again by itself in a few minutes, once nothing else is at work" : `that was so ${AGAIN + 1} times in a row, so it is tried again at its next time only`
  return { said: `begun ${ago(record.last)} and never ended`, fix: `the control plane was most likely restarted meanwhile; ${next}` }
}

/** Another control plane began it again meanwhile. */
class TakenOver extends Error {}

export interface UpkeepOptions {
  readonly profiles: () => Iterable<ProfileConfig>
  /** Run sbx in a profile, as whoever made the profile. */
  readonly run: (profile: ProfileConfig, argv: ReadonlyArray<string>) => Promise<{ readonly exit: number; readonly stderr: string; readonly document: unknown }>
  readonly say: (line: string) => void
  /** Whether this control plane is stopping: what fails then was cut off. */
  readonly stopping?: () => boolean
  /** How often one at work says so, in milliseconds. */
  readonly beatMs?: number
}

export const createUpkeep = ({ profiles, run, say, stopping = () => false, beatMs = BEAT_MS }: UpkeepOptions) => {
  let running: Promise<void> | undefined

  const one = async (profile: ProfileConfig, state: StateProvider, plugin: ProfileConfig["plugins"][number], now: number) => {
    const { cron, run: work } = plugin.upkeep!
    const key = upkeepKey(profile.name, plugin.id)
    const kept = await state.get(key)
    const record = parsed(kept)
    if (!record) return void (await state.put(key, JSON.stringify({ since: now })))
    const { due } = dueNow({ cron, tz: "UTC", by: "", since: record.since, ...(record.last !== undefined ? { last: record.last } : {}) }, now)
    const again = (record.again ?? 0) + 1
    if (!due && !(cutOff(record, now) && again <= AGAIN)) return
    const { error: _, ended: __, beat: ___, again: ____, ...before } = record
    const begun: UpkeepRecord = { ...before, last: now, ...(due ? {} : { again }) }
    // Begun over exactly what was read, so that of two control planes with this state one does it.
    // `now` is when this look began, and those before it may have taken long: it is at work as of this moment.
    const claim = JSON.stringify({ ...begun, beat: Date.now() / 1000 })
    if (!(await state.put(key, claim, { ifValueEquals: kept! }))) return
    if (!due) say(`${profile.name}: the ${plugin.id} plugin's upkeep was cut off, most likely by a restart: begun again`)
    // It is this one's while the record is one it wrote (or tried to: a write whose answer was lost
    // may have landed). One that could not say it is at work for too long finds another's there, and
    // then neither writes nor runs anything more.
    const mine = new Set([claim])
    const write = async (how: Partial<UpkeepRecord>) => {
      const next = JSON.stringify({ ...begun, ...how })
      const there = await state.get(key)
      if (there === null || !mine.has(there)) throw new TakenOver()
      mine.add(next)
      if (!(await state.put(key, next, { ifValueEquals: there }))) throw new TakenOver()
    }
    // One write after the other, so that none of these lands on top of how it ended.
    let writes: Promise<void> = Promise.resolve()
    const inTurn = (how: () => Partial<UpkeepRecord>) => {
      const written = writes.then(() => write(how()))
      writes = written.catch(() => {})
      return written
    }
    const beat = () => inTurn(() => ({ beat: Date.now() / 1000 }))
    const beating = setInterval(() => void beat().catch(() => {}), beatMs)
    const end = (how: Partial<UpkeepRecord>) => {
      clearInterval(beating)
      return inTurn(() => ({ ended: Date.now() / 1000, ...how }))
    }
    const sbx = async (argv: ReadonlyArray<string>) => {
      await beat()
      const done = await run(profile, argv)
      if (done.exit !== 0) throw new Error(done.stderr.trim().split("\n").pop() || `sbx ${argv.join(" ")} ended with exit ${done.exit}`)
      return done.document
    }
    try {
      const kept = await work({
        kept: record.kept ?? {},
        sbx,
        set: async (setting, value) => void (await sbx(["profile", "set", profile.name, setting, value, "--json"])),
        say: (line) => say(`${profile.name}: ${line}`),
      })
      await end({ kept })
    } catch (cause) {
      if (stopping()) return
      if (cause instanceof TakenOver) return say(`${profile.name}: the ${plugin.id} plugin's upkeep is left to the control plane that began it again`)
      const error = text(cause).split("\n")[0]!.slice(0, 400)
      say(`${profile.name}: the ${plugin.id} plugin's upkeep failed: ${error}`)
      await end({ error })
    } finally {
      clearInterval(beating)
    }
  }

  return {
    /** Do what is due, unless the last look is still at it. */
    due: (now: number = Date.now() / 1000): Promise<void> =>
      (running ??= (async () => {
        for (const profile of profiles()) {
          for (const plugin of profile.plugins) {
            if (!plugin.upkeep || !profile.state) continue
            try {
              await one(profile, profile.state, plugin, now)
            } catch (cause) {
              say(`${profile.name}: the ${plugin.id} plugin's upkeep was not looked at: ${text(cause).split("\n")[0]}`)
            }
          }
        }
      })().finally(() => {
        running = undefined
      })),
  }
}
