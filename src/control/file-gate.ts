import { readFileSync } from "node:fs"
import { parse } from "smol-toml"
import type { Root } from "../core/config.ts"
import { PeopleUnreadable } from "../core/people.ts"
import { fail } from "../core/provider.ts"

/**
 * A control plane's config file is only its bootstrap (core/team-defaults.ts): where its database
 * is and how people sign in. One that says more does not start, and says what to take out. One
 * that says only that starts from what its database keeps, which may be nothing yet: a new control
 * plane has no one, its setup code makes its first admin, and an admin puts the team's settings there.
 */
/** What it needs from its database could not be read, or made whole: tried again, never taken as "nothing kept" and never answered from the file alone. */
export class DatabaseUnreadable extends Error {
  /** `told`: what whoever asks it is told meanwhile, who may be anyone: the log has the rest. */
  constructor(
    message: string,
    readonly told: string,
  ) {
    super(message)
  }
}

const text = (cause: unknown) => (cause instanceof Error ? cause.message : String(cause))
const isTable = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value)

/** The profiles of a configuration people sign in to with sbx's own sign-in: another auth provider (docs/plugins.md) knows its people itself. */
const signsIn = (root: Root): string[] =>
  root.names.filter((name) => {
    const written = root.toml?.profiles?.[name]
    if (isTable(written) && isTable(written.auth) && written.auth.provider) return true
    try {
      return root.profile(name).auth?.name === "oidc"
    } catch {
      return false
    }
  })

export const servedFileGate = async (root: Root, say: (line: string) => void = () => {}): Promise<Root | undefined> => {
  const file = root.toml && root.path.endsWith(".toml") && !root.repo ? root.toml : undefined
  if (!file?.defaults?.state?.provider || !file.defaults.auth?.provider) {
    const names = signsIn(root)
    if (!names.length && !file?.defaults?.auth?.provider) return undefined
    // Who signs in is kept in a database, and in nothing else: without one, nobody could.
    throw fail(`${root.path} has people sign in (${names.length ? names.join(", ") : "[defaults.auth]"}), and who they are is kept in a control plane's database: its file is a config.toml with [defaults.state] (where that is) and [defaults.auth] (provider, issuer, client_id), and its profiles are made on it (\`sbx profile add NAME --control\`)`)
  }
  const { catalogStateOf, tomlRoot } = await import("../core/toml.ts")
  const { readCatalog } = await import("../core/stored-profiles.ts")
  const { beyondBootstrap, CONVERTED_AUTH_KEYS } = await import("../core/team-defaults.ts")
  const written = parse(readFileSync(root.path, "utf8")) as Record<string, unknown>
  const beyond = beyondBootstrap(written)
  if (beyond.length) {
    const list = beyond.length > 12 ? `${beyond.slice(0, 12).join(", ")} and ${beyond.length - 12} more` : beyond.join(", ")
    throw fail(
      `${root.path} says more than where the database is and how people sign in (${list}). A control plane's file is only that: [defaults.state] and [defaults.auth] (provider, issuer, client_id), and it names no person. Start it from that, then, as an admin, put the rest in its database: \`sbx team settings import FILE\` (\`--dry-run\` first)`,
    )
  }
  const state = catalogStateOf(root.toml!, root.path)!
  // The people kept by email before they were people: made into them once, before anyone signs in.
  const { convertPeople, convertSaid, ConvertStopped } = await import("./convert-people.ts")
  let catalog: Awaited<ReturnType<typeof readCatalog>>
  try {
    const made = await convertPeople(state, written)
    if (made) for (const line of convertSaid(made, false)) say(line)
    catalog = await readCatalog(state)
  } catch (cause) {
    if (cause instanceof ConvertStopped) {
      throw new DatabaseUnreadable(`the team kept in ${state.description} was not made into people, and nobody signs in until it is: ${cause.message}. Say it on this machine: \`sbx team convert --same EMAIL=NAME\` (\`--dry-run\` first)`, "its team is not ready yet, and its log says why")
    }
    if (cause instanceof PeopleUnreadable) throw new DatabaseUnreadable(cause.message, "its team can't be read, and its log says why")
    throw new DatabaseUnreadable(`the control plane's database (${state.description}) was not read: ${text(cause)}`, "its database was not read, and its log says why")
  }
  const auth = isTable(written.defaults) && isTable(written.defaults.auth) ? written.defaults.auth : {}
  const old = CONVERTED_AUTH_KEYS.filter((key) => key in auth)
  if (old.length) say(`[defaults.auth] ${old.join(" and ")} in ${root.path} ${old.length > 1 ? "are" : "is"} not read any more: who signs in, and who is an admin, is the team kept in the database (\`sbx team ls\`). Take ${old.length > 1 ? "them" : "it"} out of the file`)
  return tomlRoot(root.path, catalog)
}
