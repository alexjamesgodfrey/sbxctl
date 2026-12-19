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
import { envOf } from "./context.ts"
import { served } from "./served.ts"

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
  if (!served()) return undefined
  try {
    const given = JSON.parse(envOf("SBX_PERSON_SETTINGS") ?? "null") as { profile?: unknown; sections?: unknown } | null
    return given?.profile === profile && isTable(given.sections) ? (given.sections as Sections) : undefined
  } catch {
    return undefined
  }
}

/** Each text in a setting's value that names one of `from`'s own secrets (`p.<from>.NAME`), named as `to`'s. */
const renamedSecrets = (value: unknown, from: string, to: string): unknown => {
  if (typeof value === "string") return value.startsWith(`p.${from}.`) ? `p.${to}.${value.slice(`p.${from}.`.length)}` : value
  if (Array.isArray(value)) return value.map((one) => renamedSecrets(one, from, to))
  if (isTable(value)) return Object.fromEntries(Object.entries(value).map(([key, one]) => [key, renamedSecrets(one, from, to)]))
  return value
}

/**
 * Give what is kept for `from` in `profile` to `to` (`sbx team merge`): their settings join `to`'s,
 * with `to`'s own kept where both set one, and a secret of `from`'s they name (`p.<from>.NAME`)
 * named as `to`'s, as the merge moves those too. `from` and `to` are accounts. Says which settings
 * moved and which of `to`'s were kept; with `dryRun`, what would be, and nothing is written.
 */
export const movePersonSettings = async (state: StateProvider, profile: string, from: string, to: string, dryRun: boolean): Promise<{ readonly moved: string[]; readonly keptTheirs: string[] }> => {
  if (from === to || !(await state.get(settingsKey(profile, from)))) return { moved: [], keptTheirs: [] }
  const old = await readPersonSettings(state, profile, from)
  const next: Sections = structuredClone(await readPersonSettings(state, profile, to))
  const moved: string[] = []
  const keptTheirs: string[] = []
  for (const [section, table] of Object.entries(old)) {
    for (const [key, value] of Object.entries(table)) {
      if (next[section] && key in next[section]!) keptTheirs.push(`${section}.${key}`)
      else {
        ;(next[section] ??= {})[key] = renamedSecrets(value, from, to)
        moved.push(`${section}.${key}`)
      }
    }
  }
  if (!dryRun) {
    // Theirs first, then the old taken away: a merge that stops between the two loses nothing.
    if (moved.length) await state.put(settingsKey(profile, to), JSON.stringify(next))
    await state.delete(settingsKey(profile, from))
    for (const listener of writeListeners) {
      listener(state, profile, to)
      listener(state, profile, from)
    }
  }
  return { moved, keptTheirs }
}
