/**
 * An `sbx` typed on a control plane's own machine, by whoever runs it: its config file is only the
 * bootstrap (core/team-defaults.ts), and its profiles are in the database that names. A command
 * that reads, or sets up what a profile needs (`init`), finds them there. One that would change
 * them does not: that is an admin's, signed in, through the control plane.
 */
import { existsSync, readFileSync, statSync } from "node:fs"
import { join } from "node:path"
import { parse } from "smol-toml"
import { rowsFor } from "../commands.ts"
import { envOf } from "../core/context.ts"
import { CONFIG_DIR, STATE_DIR } from "../core/host.ts"
import { fail } from "../core/provider.ts"
import { served } from "../core/served.ts"
import type { StateProvider } from "../core/state-provider.ts"
import { readCatalog, STORED_ENV, type Catalog, type ProfileSections } from "../core/stored-profiles.ts"
import { beyondBootstrap } from "../core/team-defaults.ts"
import { readTeamSettings, teamKept } from "../core/team-settings.ts"
import { catalogStateOf, merge, renamed } from "../core/toml.ts"

const isTable = (value: unknown): value is Record<string, any> => typeof value === "object" && value !== null && !Array.isArray(value)

/** Commands of plugins, which are no rows of the table, that whoever runs the machine sets it up with. */
const SETS_UP = ["init", "sessions setup", "telemetry setup"]

/** Whether a command, as typed, is one that reads what the control plane keeps from its own machine. */
export const readsHere = (words: ReadonlyArray<string>): boolean => {
  const typed = words.join(" ")
  if (SETS_UP.some((one) => typed === one || typed.startsWith(`${one} `))) return true
  const rows = rowsFor(words)
  return rows.length > 0 && rows.every((row) => row.effect === "read")
}

/** What a control plane keeps is read on its machine by its service's user alone: who owns its state directory. */
export const checkItsUser = (path: string): void => {
  let owner: number | undefined
  try {
    owner = statSync(STATE_DIR).uid
  } catch {
    owner = undefined
  }
  if (owner !== undefined && owner === process.getuid?.()) return
  throw fail(`this machine's configuration (${path}) is a control plane's, which only its service's user reads here (the owner of ${STATE_DIR}): run it as that user (\`sudo -u <it> …\`), or through the control plane, signed in`)
}

/** What this machine's control plane keeps; undefined where this machine's configuration is no control plane's bootstrap. */
export const hostCatalog = async (): Promise<Catalog | undefined> => {
  const path = join(CONFIG_DIR, "config.toml")
  if (served() || envOf(STORED_ENV) || existsSync(join(CONFIG_DIR, "sbxctl.config.ts")) || !existsSync(path)) return undefined
  let file: Record<string, any>
  try {
    file = parse(readFileSync(path, "utf8"))
  } catch {
    // Said where the file is read for the command itself.
    return undefined
  }
  if (!isTable(file.defaults) || !file.defaults.state?.provider || !file.defaults.auth?.provider || beyondBootstrap(file).length) return undefined
  checkItsUser(path)
  let state: StateProvider | undefined
  try {
    state = catalogStateOf(file, path)
    const catalog = await readCatalog(state!)
    return { ...catalog, profiles: await withTeams(state!, catalog) }
  } catch (cause) {
    throw fail(`the control plane's database (${state?.description ?? `[defaults.state] of ${path}`}) was not read, and its profiles are nowhere else: ${cause instanceof Error ? cause.message : String(cause)}`)
  }
}

/** Each profile with the team's settings of it in: what the control plane gives a command it starts beside them. */
const withTeams = async (state: StateProvider, catalog: Catalog): Promise<Catalog["profiles"]> =>
  Object.fromEntries(
    await Promise.all(
      Object.entries(catalog.profiles).map(async ([name, stored]) => {
        const team = await readTeamSettings(state, name)
        if (!Object.keys(team).length) return [name, stored] as const
        return [name, { ...stored, sections: merge(renamed(stored.sections), teamKept(renamed(team))) as ProfileSections }] as const
      }),
    ),
  )
