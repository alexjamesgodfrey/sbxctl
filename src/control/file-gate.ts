import { readFileSync } from "node:fs"
import { parse } from "smol-toml"
import type { Root } from "../core/config.ts"
import { fail } from "../core/provider.ts"

/**
 * A control plane's config file is only its bootstrap once its settings were moved to its database
 * (core/team-defaults.ts): one that still says more does not start, and says what to take out.
 * Before they were moved it starts as before, and says loudly how to move them.
 */
/** The database could not be read: tried again, never taken as "nothing kept" and never answered from the file alone. */
export class DatabaseUnreadable extends Error {}

export const servedFileGate = async (root: Root, say: (line: string) => void): Promise<Root | undefined> => {
  if (!root.toml || !root.path.endsWith(".toml") || root.repo || !root.toml.defaults?.state?.provider || !root.toml.defaults?.auth?.provider) return undefined
  const { catalogStateOf, tomlRoot } = await import("../core/toml.ts")
  const { readCatalog } = await import("../core/stored-profiles.ts")
  const { beyondBootstrap } = await import("../core/team-defaults.ts")
  const beyond = beyondBootstrap(parse(readFileSync(root.path, "utf8")) as Record<string, unknown>)
  const state = catalogStateOf(root.toml, root.path)
  let catalog: Awaited<ReturnType<typeof readCatalog>> | undefined
  try {
    catalog = state ? await readCatalog(state) : undefined
  } catch (cause) {
    throw new DatabaseUnreadable(`the control plane's database (${state!.description}) was not read: ${cause instanceof Error ? cause.message : String(cause)}`)
  }
  const moved = catalog?.defaults
  if (!beyond.length) return moved ? tomlRoot(root.path, catalog) : undefined
  const list = beyond.length > 12 ? `${beyond.slice(0, 12).join(", ")} and ${beyond.length - 12} more` : beyond.join(", ")
  if (moved) {
    throw fail(
      `${root.path} says more than where the database is and how people sign in, but the team's settings are kept in the database (since ${moved.since}): take these out of the file, then start again: ${list}. They are changed with \`sbx team set\` and \`sbx team add\`; \`sbx team settings import ${root.path} --dry-run\` says whether any differ from what is kept`,
    )
  }
  say(`WARNING: ${root.path} still holds the team's settings and people (${list}). Move them to the database, as the service's user on this machine: \`sbx team settings import ${root.path}\`, then leave only [defaults.state] and [defaults.auth] provider, issuer, client_id and admins in the file. Until then they are read from the file, as before`)
  return undefined
}
