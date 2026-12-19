/**
 * `sbx team merge`, for one profile's sessions: what the sessions plugin keeps under a person's name
 * in sbx, given to the name they are merged into.
 *
 *   - The database ("sql" store): each row of the profile whose owner is the old name gets the new
 *     one. Ingesting a session again would not do that: its owner is not part of what tells a
 *     changed session from one that did not change.
 *   - The knowledge store ("knowledge" store): everything under any repo's `people/<old>/` is
 *     copied to `people/<new>/`, sessions and what other folders keep there (a start command's
 *     runs), with each index line's person changed. The store can't take anything away, so the old
 *     copy stays where it was, under a name nobody signs in as any more.
 *
 * Both can be run again: what was moved is not moved twice. With `dryRun`, each says how much it
 * would move, and nothing is written.
 */
import type { Root } from "./config.ts"
import { copyPerson } from "./knowledge.ts"
import { account } from "./shared.ts"
import type { SessionStore } from "../sessions/stores.ts"

export interface SessionsMergeReport {
  readonly profile: string
  readonly dryRun: boolean
  /** Rows of the sessions database given to the new name (with dryRun: that would be); null when the profile keeps none there. */
  readonly sessions: number | null
  /** What of the knowledge store was copied to the new name's place; null when the profile keeps sessions in none. */
  readonly knowledge: { readonly copied: number; readonly entries: number; readonly kept: number } | null
  /** What was not moved, and why, in a few words for people. */
  readonly notes: ReadonlyArray<string>
}

export interface SessionsMergeDeps {
  readonly root: Root
  readonly profileName: string
  /** The profile's session stores; by default, those its sessions plugin keeps them in. */
  readonly stores?: () => ReadonlyArray<SessionStore>
}

/** The names a person's sessions may be kept under: their name, and the account it makes (the same for a name sbx gave). */
const namesOf = (person: string) => [...new Set([person, account(person)])]

/** The same for stores already open: give `from`'s sessions of `profile` to `to`. */
export const mergeSessionStores = async (profile: string, stores: ReadonlyArray<SessionStore>, from: string, to: string, dryRun: boolean): Promise<SessionsMergeReport> => {
  const notes: string[] = []
  const olds = namesOf(from)
  const target = account(to)
  let sessions: number | null = null
  const knowledge = { copied: 0, entries: 0, kept: 0 }
  let hasKnowledge = false
  for (const store of stores) {
    if (store.reown) sessions = (sessions ?? 0) + (await store.reown(profile, olds, target, { dryRun }))
    if (store.knowledge) {
      const done = await copyPerson(store.knowledge, olds, target, { dryRun })
      hasKnowledge = true
      knowledge.copied += done.copied
      knowledge.entries += done.entries
      knowledge.kept += done.kept
      if (done.copied || done.entries) notes.push(`the knowledge store (${store.knowledge.description}) can't take anything away: ${from}'s copy stays under people/${account(from)}/, and nothing reads it under that name`)
      if (done.kept) notes.push(`${done.kept} of ${from}'s ${done.kept === 1 ? "item was" : "items were"} different from what ${to} already had at the same place in the knowledge store: ${to}'s ${done.kept === 1 ? "is" : "are"} kept`)
      notes.push("what a person's own machine put in the knowledge store is under their GitHub name (or [knowledge] person), not their name in sbx, and is not moved")
    }
  }
  return { profile, dryRun, sessions, knowledge: hasKnowledge ? knowledge : null, notes: [...new Set(notes)] }
}

/** The stores the profile's sessions plugin keeps sessions in; undefined when sessions are off for it. */
const storesOf = (root: Root, profileName: string): (() => ReadonlyArray<SessionStore>) | undefined => {
  const plugin = root.profile(profileName).plugins.find((one) => one.id === "sessions") as { readonly stores?: () => ReadonlyArray<SessionStore> } | undefined
  return plugin?.stores
}

/**
 * Give `from`'s sessions of one profile to `to`, as a control plane's `sbx` runs it for an admin
 * (with its credentials, and its database of sessions where SBX_SESSIONS_DATABASE_URL says).
 */
export const mergeProfileSessions = async (deps: SessionsMergeDeps, from: string, to: string, dryRun: boolean): Promise<SessionsMergeReport> => {
  const stores = deps.stores ?? storesOf(deps.root, deps.profileName)
  if (!stores) return { profile: deps.profileName, dryRun, sessions: null, knowledge: null, notes: [`sessions are off for ${deps.profileName} ([sessions] enabled): it keeps none to move`] }
  const opened = stores()
  try {
    return await mergeSessionStores(deps.profileName, opened, from, to, dryRun)
  } finally {
    await Promise.all(opened.map((store) => store.close().catch(() => {})))
  }
}
