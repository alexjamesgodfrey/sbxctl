/**
 * Shared workspaces. A profile with `shared` keeps its workspaces in the provider's registry (a
 * small key-value store everyone using the provider account sees), so teammates and CI see, wake
 * and remove the same ones. The state database on each machine is then that machine's copy:
 *
 *   ws/<name>     a workspace, as JSON, with a revision that goes up with every change
 *   gone/<name>   it was removed, and by whom (so that other machines drop their copy)
 *   lock/<name>   someone is changing it right now
 *
 * Every command that changes a workspace takes its lock, reads the registry's version, does its
 * work on the local copy and publishes the result. Two people waking the same workspace at once
 * are thereby served one after the other, and the second finds it awake.
 *
 * Nothing here is specific to a provider. One thing about Modal's store shapes it all the same:
 * an entry nobody reads or writes for 7 days is dropped. So entries are rewritten now and then,
 * and a machine that finds one of its workspaces missing without a `gone` note publishes it
 * again from its own copy. A workspace is only ever forgotten because someone removed it.
 */
import { randomBytes } from "node:crypto"
import { hostname, userInfo } from "node:os"
import { Effect } from "effect"
import type { ProfileConfig } from "./config.ts"
import { duration, say } from "./host.ts"
import { fail, type SandboxProviderShape, type SbxError } from "./provider.ts"
import type { Store, Workspace } from "./state.ts"

/** Who is at this machine, as teammates see it. */
export const me = (): string => process.env.SBX_USER || userInfo().username

const STALE_LOCK_SECONDS = 20 * 60
/** Entries older than this are rewritten when read, well inside the store's 7 days. */
const REFRESH_SECONDS = 2 * 86_400
/** A note of a removal has done its work once every machine has read it. */
const GONE_SECONDS = 30 * 86_400

interface Entry {
  readonly v: 1
  readonly by: string
  readonly at: number
  readonly ws: Workspace
}
interface Lock {
  readonly id: string
  readonly by: string
  readonly host: string
  readonly what: string
  readonly at: number
}

const parse = <A>(text: string | null | undefined): A | null => {
  if (!text) return null
  try {
    return JSON.parse(text) as A
  } catch {
    return null
  }
}
/** A workspace's content without its revision, to tell whether two copies say the same. */
const content = (ws: Workspace) => JSON.stringify({ ...ws, rev: 0 })

/** Locks this process holds, to give back if it is interrupted (see `releaseHeld`). */
const held = new Map<string, () => Promise<unknown>>()
export const releaseHeld = () => Promise.allSettled([...held.values()].map((release) => release()))

export interface Sharing {
  readonly enabled: boolean
  /** Bring this machine's copy of the profile's workspaces up to date with the registry. */
  readonly pull: Effect.Effect<void, SbxError>
  /** The same for one workspace. */
  readonly refresh: (name: string) => Effect.Effect<void, SbxError>
  /**
   * Change one workspace: with its lock held and the registry's version in the local copy, and
   * with the result published afterwards. With `skipIfBusy`, resolves to undefined without
   * running `body` when someone else holds the lock.
   */
  readonly exclusive: <A>(name: string, what: string, body: Effect.Effect<A, SbxError>, options?: { readonly skipIfBusy?: boolean }) => Effect.Effect<A | undefined, SbxError>
}

const NOT_SHARED: Sharing = { enabled: false, pull: Effect.void, refresh: () => Effect.void, exclusive: (_name, _what, body) => body }

export const makeSharing = (kv: SandboxProviderShape["kv"], store: Store, profile: ProfileConfig): Sharing => {
  if (!profile.shared) return NOT_SHARED
  const now = () => Date.now() / 1000
  const key = (name: string) => `ws/${name}`

  /** Write a workspace of this profile to the registry as this machine has it now. */
  const publish = (name: string) =>
    Effect.gen(function* () {
      const ws = store.get(name)
      if (!ws || ws.profile !== profile.name) return
      const rev = ws.rev + 1
      const entry: Entry = { v: 1, by: me(), at: now(), ws: { ...ws, rev } }
      yield* kv.put(key(name), JSON.stringify(entry))
      yield* kv.delete(`gone/${name}`)
      store.update(name, { rev })
    })

  /** A workspace of this profile was removed here: remove it for everyone, and leave a note. */
  const retract = (name: string) =>
    Effect.gen(function* () {
      yield* kv.delete(key(name))
      yield* kv.put(`gone/${name}`, JSON.stringify({ by: me(), at: now() }))
    })

  /** Take the registry's version of a workspace into the local copy, if it is newer. */
  const take = (entry: Entry) => {
    const local = store.get(entry.ws.name)
    if (local && local.profile !== profile.name) return
    if (!local || entry.ws.rev > local.rev) store.put(entry.ws)
  }
  /** This machine has a change the registry lacks: one that failed to publish, or a newer copy
   * than what another machine published again after the store dropped the entry. */
  const ahead = (local: Workspace, entry: Entry) => local.rev > entry.ws.rev || (local.rev === entry.ws.rev && content(local) !== content(entry.ws))

  const refresh = (name: string) =>
    Effect.gen(function* () {
      const entry = parse<Entry>(yield* kv.get(key(name)))
      const local = store.get(name)
      if (entry) {
        if (entry.ws.profile !== profile.name) {
          return yield* fail(`the name ${name} is taken: profile ${entry.ws.profile} has a workspace called that${entry.ws.owner ? ` (${entry.ws.owner}'s)` : ""}`)
        }
        if (local && local.profile !== profile.name) return yield* fail(`${name} is also the name of a workspace of your profile ${local.profile}; one of them needs another name`)
        take(entry)
      } else if (local && local.profile === profile.name && local.rev > 0 && (yield* kv.get(`gone/${name}`))) {
        store.delete(name)
      }
    })

  const pull = Effect.gen(function* () {
    const entries = yield* kv.list("")
    const remote = new Map<string, Entry>()
    const gone = new Map<string, { by?: string; at?: number }>()
    for (const { key: k, value } of entries) {
      if (k.startsWith("ws/")) {
        const entry = parse<Entry>(value)
        if (entry?.ws?.profile === profile.name) remote.set(entry.ws.name, entry)
      } else if (k.startsWith("gone/")) {
        const note = parse<{ by?: string; at?: number }>(value) ?? {}
        gone.set(k.slice(5), note)
        // On a store that keeps entries for good, old notes would pile up.
        if (now() - (note.at ?? 0) > GONE_SECONDS) yield* Effect.ignore(kv.delete(k))
      }
    }
    for (const [name, entry] of remote) {
      const local = store.get(name)
      if (local && local.profile !== profile.name) {
        say(`warning: ${profile.name} has a shared workspace called ${name}, and so does your profile ${local.profile}; the shared one is not shown`)
        continue
      }
      take(entry)
      // Write again what the registry lacks, and what nobody has touched for a while.
      if (ahead(store.get(name)!, entry)) yield* publish(name)
      else if (now() - entry.at > REFRESH_SECONDS) yield* kv.put(key(name), JSON.stringify({ ...entry, at: now() } satisfies Entry))
    }
    for (const local of store.all()) {
      if (local.profile !== profile.name || remote.has(local.name)) continue
      if (local.rev === 0) {
        // Made before the profile was shared, or while the registry couldn't be reached.
        if (yield* kv.put(key(local.name), JSON.stringify({ v: 1, by: me(), at: now(), ws: { ...local, rev: 1 } } satisfies Entry), { ifAbsent: true })) {
          store.update(local.name, { rev: 1 })
          say(`${local.name} is now shared with everyone who uses profile ${profile.name}`)
        } else say(`warning: ${local.name} can't be shared: another profile's workspace has that name in ${profile.provider.description}`)
      } else if (gone.has(local.name)) {
        store.delete(local.name)
        say(`${local.name} was removed${gone.get(local.name)!.by ? ` by ${gone.get(local.name)!.by}` : ""}`)
      } else {
        // Missing, and nobody removed it: the store dropped the entry. Losing track of a
        // workspace would lose its snapshot, so this machine's copy goes back in.
        store.update(local.name, { rev: local.rev - 1 })
        yield* publish(local.name)
        say(`${local.name} was missing from the registry of ${profile.provider.description}; put back from this machine's copy`)
      }
    }
  })

  const acquire = (name: string, what: string, skipIfBusy: boolean) =>
    Effect.gen(function* () {
      const lock: Lock = { id: randomBytes(6).toString("hex"), by: me(), host: hostname().split(".")[0]!, what, at: now() }
      for (let attempt = 0; attempt < 2; attempt++) {
        if (yield* kv.put(`lock/${name}`, JSON.stringify(lock), { ifAbsent: true })) return lock
        const other = parse<Lock>(yield* kv.get(`lock/${name}`))
        // Gone again already, or left behind by a command that was killed: take it over.
        if (!other || now() - other.at > STALE_LOCK_SECONDS) {
          yield* kv.delete(`lock/${name}`)
          continue
        }
        if (skipIfBusy) return null
        return yield* fail(`${name} is busy: ${other.by} is ${other.what} it (for ${duration((now() - other.at) * 1000)} now, on ${other.host}). Try again shortly`)
      }
      if (skipIfBusy) return null
      return yield* fail(`${name} is busy; try again shortly`)
    })

  const exclusive: Sharing["exclusive"] = (name, what, body, options = {}) =>
    Effect.gen(function* () {
      const id = `${profile.provider.description}/${name}`
      // Already ours: a command that does several things to one workspace (the sweep, then a sleep).
      if (held.has(id)) return yield* body
      const lock = yield* acquire(name, what, options.skipIfBusy ?? false)
      if (!lock) return undefined
      const release = kv.delete(`lock/${name}`).pipe(Effect.ignore)
      held.set(id, () => Effect.runPromise(release))
      // Whatever the command does, the registry gets what it changed: the workspace as it is
      // afterwards, or its removal if it was this profile's and is gone. A command that changed
      // nothing writes nothing, and a name that never was this profile's is none of its business.
      const mine = () => {
        const ws = store.get(name)
        return ws?.profile === profile.name ? ws : null
      }
      const settled = (before: Workspace | null) =>
        Effect.suspend(() => {
          const after = mine()
          if (after) return before && content(before) === content(after) ? Effect.void : publish(name)
          return before ? retract(name) : Effect.void
        }).pipe(Effect.catch((e) => Effect.sync(() => say(`warning: couldn't publish ${name}'s state (${e.message}); the next command does`))))
      return yield* refresh(name).pipe(
        Effect.andThen(Effect.suspend(() => body.pipe(Effect.ensuring(settled(mine()))))),
        Effect.ensuring(release.pipe(Effect.andThen(Effect.sync(() => void held.delete(id))))),
      )
    })

  return { enabled: true, pull, refresh, exclusive }
}
