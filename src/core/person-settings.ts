/**
 * A person's own settings for a profile they use through its control plane, kept by the control
 * plane in the profile's state provider (`settings/<profile>/<person>`), so that they follow the
 * person from machine to machine and app to app with nothing in a file of theirs.
 *
 * They are the settings a person may change in a shared profile (MACHINE_ONLY in toml.ts: their
 * model proxy, their apps, their commit author), layered on the team's as a person's own
 * `[profiles.<name>]` is layered on a repo's. The control plane reads them for each request and
 * hands them to the command it runs (SBX_PERSON_SETTINGS); `sbx profile set` and `unset`, run there,
 * write them.
 */
import type { StateProvider } from "./state-provider.ts"
import { currentServedContext, served } from "./served.ts"

const writeListeners = new Set<(state: StateProvider, profile: string, person: string) => void>()

/** Subscribe to in-process person settings writes (used by `sbx serve` to invalidate its TTL cache). */
export const onPersonSettingsWritten = (listener: (state: StateProvider, profile: string, person: string) => void): (() => void) => {
  writeListeners.add(listener)
  return () => void writeListeners.delete(listener)
}

/** A TOML document's tables, as parsed: { git: { name: "Ada" } }. */
export type Sections = Record<string, Record<string, unknown>>

export const settingsKey = (profile: string, person: string) => `settings/${profile}/${person}`

const isTable = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value)

/** What is kept for them, as sections; {} when nothing is, or what is there can't be read. */
export const readPersonSettings = async (state: StateProvider, profile: string, person: string): Promise<Sections> => {
  const text = await state.get(settingsKey(profile, person))
  if (!text) return {}
  try {
    const parsed = JSON.parse(text) as unknown
    return isTable(parsed) ? (Object.fromEntries(Object.entries(parsed).filter(([, value]) => isTable(value))) as Sections) : {}
  } catch {
    return {}
  }
}

/** Set one setting ("section.key") of theirs, or take it out (`value` undefined). Says whether it changed. */
export const writePersonSetting = async (state: StateProvider, profile: string, person: string, setting: string, value: unknown): Promise<boolean> => {
  const [section, ...rest] = setting.split(".")
  const key = rest.join(".")
  const now = await readPersonSettings(state, profile, person)
  const table = { ...(now[section!] ?? {}) }
  if (value === undefined) {
    if (!(key in table)) return false
    delete table[key]
  } else {
    if (JSON.stringify(table[key]) === JSON.stringify(value)) return false
    table[key] = value
  }
  const next: Sections = { ...now, [section!]: table }
  if (!Object.keys(table).length) delete next[section!]
  if (Object.keys(next).length) await state.put(settingsKey(profile, person), JSON.stringify(next))
  else await state.delete(settingsKey(profile, person))
  for (const listener of writeListeners) listener(state, profile, person)
  return true
}

/**
 * For an `sbx` a control plane started for one person: their settings for `profile`, as it read
 * them for this request. Undefined anywhere else, and for another profile.
 */
export const servedSettings = (profile: string): Sections | undefined => {
  const ctx = currentServedContext()
  if (ctx) {
    if (!ctx.served) return undefined
    const given = ctx.personSettings
    return given?.profile === profile && isTable(given.sections) ? (given.sections as Sections) : undefined
  }
  if (!served()) return undefined
  try {
    const given = JSON.parse(process.env.SBX_PERSON_SETTINGS ?? "null") as { profile?: unknown; sections?: unknown } | null
    return given?.profile === profile && isTable(given.sections) ? (given.sections as Sections) : undefined
  } catch {
    return undefined
  }
}
