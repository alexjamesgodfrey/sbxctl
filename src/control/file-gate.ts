import { readFileSync } from "node:fs"
import { parse } from "smol-toml"
import type { Root } from "../core/config.ts"
import { fail } from "../core/provider.ts"

/**
 * A control plane's config file is only its bootstrap (core/team-defaults.ts): where its database
 * is, how people sign in and its first admins. One that says more does not start, and says what to
 * take out. One that says only that starts from what its database keeps, which may be nothing yet:
 * a new control plane signs its first admins in, and one of them puts the team's settings there.
 */
/** The database could not be read: tried again, never taken as "nothing kept" and never answered from the file alone. */
export class DatabaseUnreadable extends Error {}

export const servedFileGate = async (root: Root, _say?: (line: string) => void): Promise<Root | undefined> => {
  if (!root.toml || !root.path.endsWith(".toml") || root.repo || !root.toml.defaults?.state?.provider || !root.toml.defaults?.auth?.provider) return undefined
  const { catalogStateOf, tomlRoot } = await import("../core/toml.ts")
  const { readCatalog } = await import("../core/stored-profiles.ts")
  const { beyondBootstrap } = await import("../core/team-defaults.ts")
  const beyond = beyondBootstrap(parse(readFileSync(root.path, "utf8")) as Record<string, unknown>)
  if (beyond.length) {
    const list = beyond.length > 12 ? `${beyond.slice(0, 12).join(", ")} and ${beyond.length - 12} more` : beyond.join(", ")
    throw fail(
      `${root.path} says more than where the database is and how people sign in (${list}). A control plane's file is only that: [defaults.state] and [defaults.auth] (provider, issuer, client_id, its first admins). Start it from that, then, as one of its first admins, put the rest in its database: \`sbx team settings import FILE\` (\`--dry-run\` first)`,
    )
  }
  const state = catalogStateOf(root.toml, root.path)
  let catalog: Awaited<ReturnType<typeof readCatalog>> | undefined
  try {
    catalog = state ? await readCatalog(state) : undefined
  } catch (cause) {
    throw new DatabaseUnreadable(`the control plane's database (${state!.description}) was not read: ${cause instanceof Error ? cause.message : String(cause)}`)
  }
  return tomlRoot(root.path, catalog)
}
