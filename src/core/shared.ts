/**
 * Shared sandboxes. A profile with a state provider (state-provider.ts) keeps its sandboxes
 * there, in a small key-value store everyone who uses the profile can reach, so teammates and CI
 * see, wake and remove the same ones. The state database on each machine is then that machine's
 * copy:
 *
 *   sandbox/<name>   a sandbox, as JSON, with a revision that goes up with every change
 *   gone/<name>      it was removed, and by whom (so that other machines drop their copy)
 *   lock/<name>      someone is changing it right now
 *
 * Every command that changes a sandbox takes its lock, reads the store's version, does its
 * work on the local copy and publishes the result. Two people waking the same sandbox at once
 * are thereby served one after the other, and the second finds it awake.
 *
 * Nothing here is specific to a store. A store may drop an entry (one that keeps them for a
 * while only, or one that is new: moving a profile to another store starts it empty). So
 * entries are rewritten now and then, and a machine that finds one of its sandboxes missing
 * without a `gone` note publishes it again from its own copy. A sandbox is only ever forgotten
 * because someone removed it.
 */
import { randomBytes } from "node:crypto"
import { hostname, userInfo } from "node:os"
import { Effect } from "effect"
import type { ProfileConfig } from "./config.ts"
import type { McpServer } from "./plugin.ts"
import { envOf } from "./context.ts"
import { duration, say } from "./host.ts"
import { fail, type SbxError } from "./provider.ts"
import { stateStore, type StateProvider } from "./state-provider.ts"
import type { Sandbox, Store } from "./state.ts"

/** Who is at this machine, as teammates see it. */
export const me = (): string => envOf("SBX_USER") || userInfo().username

/** A person's account name inside sandboxes (a Linux user name): `me()` made fit for one. */
export const account = (who: string = me()): string => {
  let name = who.toLowerCase().replace(/[^a-z0-9_-]+/g, "-").replace(/^[^a-z_]+/, "").slice(0, 32)
  if (!name || name === "root") name = `u-${name || "person"}`
  return name
}

/**
 * What a person set for the sandboxes they make, and for those only (their model proxy, their
 * OpenCode providers), kept with each sandbox under `key` of the plugin's own data. Whoever
 * wakes it later, a teammate or a scheduled wake, then makes it as its maker would: with the
 * maker's, never with their own.
 *
 * As the maker: `mine` is what it gets, and what is kept. As anyone else: what the maker's last
 * wake kept. Names only, as everything in a sandbox's data: a key stays a secret at the provider.
 */
export const makersOwn = <A>(
  ctx: { readonly sandbox: { readonly owner: string }; readonly state: { readonly get: () => Record<string, unknown>; readonly set: (patch: Record<string, unknown>) => void }; readonly planning: boolean },
  key: string,
  mine: A | undefined,
): A | undefined => {
  const kept = ctx.state.get()[key] as A | null | undefined
  if (ctx.sandbox.owner && account(ctx.sandbox.owner) !== account()) return kept ?? undefined
  if (!ctx.planning && JSON.stringify(kept ?? null) !== JSON.stringify(mine ?? null)) ctx.state.set({ [key]: mine ?? null })
  return mine
}

/** Whether whoever runs this command made the sandbox (one with no maker yet is theirs). */
export const madeByMe = (owner: string): boolean => !owner || account(owner) === account()

/**
 * The MCP servers written into a sandbox's agents: everyone's, and a person's own
 * (`makersOnly`) only in a sandbox that person made. One they wake of a teammate's gets the
 * team's alone, and nothing of theirs is kept with it.
 */
export const mcpServersFor = (servers: ReadonlyArray<McpServer>, owner: string): McpServer[] =>
  servers.filter((server) => !server.makersOnly || madeByMe(owner)).map(({ makersOnly: _, ...server }) => server as McpServer)

/** The model proxy a sandbox's agents use: its maker's (see `makersOwn`), kept by each agent's plugin. */
export const modelsFor = (ctx: Parameters<typeof makersOwn>[0] & { readonly registry: { readonly models?: { readonly anthropicBaseUrl?: string; readonly openaiBaseUrl?: string } } }) => {
  const models = ctx.registry.models
  return makersOwn(
    ctx,
    "models",
    models?.anthropicBaseUrl || models?.openaiBaseUrl
      ? { ...(models.anthropicBaseUrl ? { anthropicBaseUrl: models.anthropicBaseUrl } : {}), ...(models.openaiBaseUrl ? { openaiBaseUrl: models.openaiBaseUrl } : {}) }
      : undefined,
  )
}

const STALE_LOCK_SECONDS = 20 * 60
/** Entries older than this are rewritten when read, for a store that drops what nobody touched. */
const REFRESH_SECONDS = 2 * 86_400
/** A note of a removal has done its work once every machine has read it. */
const GONE_SECONDS = 30 * 86_400

interface Entry {
  readonly v: 1
  readonly by: string
  readonly at: number
  readonly sandbox: Sandbox
}
interface Lock {
  readonly id: string
  readonly by: string
  readonly host: string
  readonly pid: number
  readonly what: string
  readonly at: number
}

const HOST = hostname().split(".")[0]!
const alive = (pid: number) => {
  try {
    process.kill(pid, 0)
    return true
  } catch (cause) {
    return (cause as { code?: string }).code === "EPERM"
  }
}

const parse = <A>(text: string | null | undefined): A | null => {
  if (!text) return null
  try {
    return JSON.parse(text) as A
  } catch {
    return null
  }
}
/** A sandbox's content without its revision, to tell whether two copies say the same. */
const content = (sandbox: Sandbox) => JSON.stringify({ ...sandbox, rev: 0 })

/** Locks this process holds, to give back if it is interrupted (see `releaseHeld`). */
const held = new Map<string, { readonly id: string; readonly release: () => Promise<unknown> }>()
export const releaseHeld = () => Promise.allSettled([...held.values()].map((lock) => lock.release()))

/** Steps that must not stop half-way, such as a sleep between its stop step and its snapshot: Ctrl-C waits for them. */
let unfinished = 0
export const finishing = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.acquireUseRelease(Effect.sync(() => void unfinished++), () => effect, () => Effect.sync(() => void unfinished--))
export const isFinishing = () => unfinished > 0
export const whenFinished = async () => {
  while (unfinished > 0) await new Promise((resolve) => setTimeout(resolve, 200))
}

export interface Sharing {
  readonly enabled: boolean
  /** Bring this machine's copy of the profile's sandboxes up to date with the store. */
  readonly pull: Effect.Effect<void, SbxError>
  /** The same for one sandbox. */
  readonly refresh: (name: string) => Effect.Effect<void, SbxError>
  /**
   * Change one sandbox: with its lock held and the store's version in the local copy, and
   * with the result published afterwards. With `skipIfBusy`, resolves to undefined without
   * running `body` when someone else holds the lock.
   */
  readonly exclusive: <A>(name: string, what: string, body: Effect.Effect<A, SbxError>, options?: { readonly skipIfBusy?: boolean }) => Effect.Effect<A | undefined, SbxError>
  /**
   * Inside `exclusive`, before a step that can't be taken back (stopping the instance, deleting
   * snapshots): fails if the lock is no longer this command's. A command that was held up for
   * long, on a laptop that slept say, loses its lock to whoever came next.
   */
  readonly holding: (name: string) => Effect.Effect<void, SbxError>
  /** Inside `exclusive`, publish the current local sandbox state early so `settled()` becomes a no-op
   * unless something changes later. */
  readonly flush: (name: string) => Effect.Effect<void, SbxError>
}

const NOT_SHARED: Sharing = { enabled: false, pull: Effect.void, refresh: () => Effect.void, exclusive: (_name, _what, body) => body, holding: () => Effect.void, flush: () => Effect.void }

export const makeSharing = (state: StateProvider | undefined, store: Store, profile: ProfileConfig): Sharing => {
  if (!state) return NOT_SHARED
  const kv = stateStore(state)
  const now = () => Date.now() / 1000
  const key = (name: string) => `sandbox/${name}`
  const lockKey = (name: string) => `lock/${name}`
  const heldId = (name: string) => `${state.description}/${name}`
  const verifiedAt = new Map<string, number>()
  const published = new Map<string, string>()

  /** Write a sandbox of this profile to the store as this machine has it now, as the next
   * revision (or as `rev`, for one that goes back in as it was). */
  const publish = (name: string, rev?: number) =>
    Effect.gen(function* () {
      const sandbox = store.get(name)
      if (!sandbox || sandbox.profile !== profile.name) return
      const next = rev ?? sandbox.rev + 1
      const entry: Entry = { v: 1, by: me(), at: now(), sandbox: { ...sandbox, rev: next } }
      yield* Effect.all([kv.put(key(name), JSON.stringify(entry)), kv.delete(`gone/${name}`)], { concurrency: 2, discard: true })
      store.update(name, { rev: next })
      const id = heldId(name)
      if (held.has(id)) published.set(id, content(store.get(name)!))
    })

  /** A sandbox of this profile was removed here: remove it for everyone. The note goes in
   * first, so that a machine looking in between finds it removed and not merely missing. */
  const retract = (name: string) =>
    Effect.gen(function* () {
      yield* kv.put(`gone/${name}`, JSON.stringify({ by: me(), at: now() }))
      yield* kv.delete(key(name))
    })

  /** The same sandbox, and not a later one that was given the name of one that was removed. */
  const same = (a: Sandbox, b: Sandbox) => a.createdAt === b.createdAt

  /** Take the store's version of a sandbox into the local copy: when it is newer, or when
   * it is another sandbox than the one this machine knew by that name. */
  const take = (entry: Entry) => {
    const local = store.get(entry.sandbox.name)
    if (local && local.profile !== profile.name) return
    if (local && !same(local, entry.sandbox)) store.delete(local.name) // with what this machine noted about the old one
    if (!local || !same(local, entry.sandbox) || entry.sandbox.rev > local.rev) store.put(entry.sandbox)
  }
  /** This machine has a change the store lacks: one that failed to publish, or a newer copy
   * than what another machine published again after the store dropped the entry. */
  const ahead = (local: Sandbox, entry: Entry) =>
    same(local, entry.sandbox) && (local.rev > entry.sandbox.rev || (local.rev === entry.sandbox.rev && content(local) !== content(entry.sandbox)))

  const refresh = (name: string) =>
    Effect.gen(function* () {
      const entry = parse<Entry>(yield* kv.get(key(name)))
      const local = store.get(name)
      if (entry) {
        if (entry.sandbox.profile !== profile.name) {
          return yield* fail(`the name ${name} is taken: profile ${entry.sandbox.profile} has a sandbox called that${entry.sandbox.owner ? ` (${entry.sandbox.owner}'s)` : ""}`)
        }
        if (local && local.profile !== profile.name) return yield* fail(`${name} is also the name of a sandbox of your profile ${local.profile}; one of them needs another name`)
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
      if (k.startsWith("sandbox/")) {
        const entry = parse<Entry>(value)
        if (entry?.sandbox?.profile === profile.name) remote.set(entry.sandbox.name, entry)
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
        say(`warning: ${profile.name} has a shared sandbox called ${name}, and so does your profile ${local.profile}; the shared one is not shown`)
        continue
      }
      take(entry)
      // Write again what the store lacks, and what nobody has touched for a while.
      if (ahead(store.get(name)!, entry)) yield* publish(name)
      else if (now() - entry.at > REFRESH_SECONDS) yield* kv.put(key(name), JSON.stringify({ ...entry, at: now() } satisfies Entry))
    }
    for (const local of store.all()) {
      if (local.profile !== profile.name || remote.has(local.name)) continue
      if (local.rev === 0) {
        // Made before the profile was shared, or while the store couldn't be reached.
        if (yield* kv.put(key(local.name), JSON.stringify({ v: 1, by: me(), at: now(), sandbox: { ...local, rev: 1 } } satisfies Entry), { ifAbsent: true })) {
          store.update(local.name, { rev: 1 })
          say(`${local.name} is now shared with everyone who uses profile ${profile.name}`)
        } else say(`warning: ${local.name} can't be shared: another profile's sandbox has that name in ${state.description}`)
      } else if (gone.has(local.name)) {
        store.delete(local.name)
        say(`${local.name} was removed${gone.get(local.name)!.by ? ` by ${gone.get(local.name)!.by}` : ""}`)
      } else {
        // Missing, and nobody removed it: the store dropped the entry. Losing track of a
        // sandbox would lose its snapshot, so this machine's copy goes back in as it was.
        yield* publish(local.name, local.rev)
        say(`${local.name} was missing from ${state.description}; put back from this machine's copy`)
      }
    }
  })

  const acquire = (name: string, what: string, skipIfBusy: boolean) =>
    Effect.gen(function* () {
      const lock: Lock = { id: randomBytes(6).toString("hex"), by: me(), host: HOST, pid: process.pid, what, at: now() }
      for (let attempt = 0; attempt < 3; attempt++) {
        if (yield* kv.put(lockKey(name), JSON.stringify(lock), { ifAbsent: true })) return lock
        const other = parse<Lock>(yield* kv.get(lockKey(name)))
        if (!other) continue // given back in the meantime: ask again
        // Left behind: by a command on this machine that has ended (it was killed, or could not
        // reach the store to give the lock back), or by one anywhere that was held up for
        // long. Take its place; if that command comes back it finds the lock gone (see `holding`).
        const ended = other.host === HOST && (other.pid === process.pid ? ![...held.values()].some((mine) => mine.id === other.id) : !alive(other.pid))
        if (ended || now() - other.at > STALE_LOCK_SECONDS) {
          yield* kv.delete(lockKey(name))
          continue
        }
        if (skipIfBusy) return null
        return yield* fail(`${name} is busy: ${other.by} is ${other.what} it (for ${duration((now() - other.at) * 1000)} now, on ${other.host}). Try again shortly`)
      }
      if (skipIfBusy) return null
      return yield* fail(`${name} is busy; try again shortly`)
    })

  const holding = (name: string) =>
    Effect.gen(function* () {
      const id = heldId(name)
      const mine = held.get(id)
      const there = parse<Lock>(yield* kv.get(lockKey(name)))
      if (mine && there?.id === mine.id) {
        verifiedAt.set(id, Date.now())
        return
      }
      return yield* fail(`${name}: this command was held up for too long and lost its turn${there ? ` (${there.by} is ${there.what} it now)` : ""}. Nothing more was changed; look at \`sbx ls\` and run it again if it is still needed`)
    })

  const mineFor = (name: string) => {
    const sandbox = store.get(name)
    return sandbox?.profile === profile.name ? sandbox : null
  }

  const flush = (name: string) =>
    Effect.suspend(() => {
      const id = heldId(name)
      if (!held.has(id)) return Effect.void
      const after = mineFor(name)
      if (!after || published.get(id) === content(after)) return Effect.void
      return holding(name).pipe(
        Effect.andThen(publish(name)),
        Effect.mapError((e) => fail(`${name} is changed on this machine, but the shared list could not be told (${e.message}). The next sbx command here tells it`)),
      )
    })

  const exclusive: Sharing["exclusive"] = (name, what, body, options = {}) =>
    Effect.gen(function* () {
      const id = heldId(name)
      // Already ours: a command that does several things to one sandbox.
      if (held.has(id)) return yield* body
      const lock = yield* acquire(name, what, options.skipIfBusy ?? false)
      if (!lock) return undefined
      // Given back only if it is still this command's: after a long hold-up it may be another's.
      const release = Effect.gen(function* () {
        const recentlyVerified = Date.now() - (verifiedAt.get(id) ?? 0) < 30_000
        if (recentlyVerified || parse<Lock>(yield* kv.get(lockKey(name)))?.id === lock.id) yield* kv.delete(lockKey(name))
      }).pipe(Effect.ignore)
      held.set(id, { id: lock.id, release: () => Effect.runPromise(release) })

      // The store gets what the command changed: the sandbox as it is afterwards, or its
      // removal if it was this profile's and is gone. A command that changed nothing writes
      // nothing, and a name that never was this profile's is none of its business.
      const settled = (before: Sandbox | null) =>
        Effect.suspend(() => {
          const after = mineFor(name)
          if (after) {
            if (published.get(id) === content(after)) return Effect.void
            return holding(name).pipe(
              Effect.andThen(publish(name)),
              Effect.mapError((e) => fail(`${name} is changed on this machine, but the shared list could not be told (${e.message}). The next sbx command here tells it`)),
            )
          }
          if (!before) return Effect.void
          return holding(name).pipe(
            Effect.andThen(retract(name)),
            Effect.mapError((e) => fail(`${name} is removed, but the shared list still has it (${e.message}). Run \`sbx rm --force ${name}\` again`)),
          )
        })
      return yield* refresh(name).pipe(
        Effect.andThen(
          Effect.suspend(() => {
            const before = mineFor(name)
            published.set(id, before ? content(before) : "")
            return body.pipe(
              // A command that failed part-way still says how far it got, if it can.
              Effect.tapError(() => settled(before).pipe(Effect.catch((e) => Effect.sync(() => say(`warning: ${e.message}`))))),
              // One that went through is not done until everyone else can see it.
              Effect.tap(() => settled(before)),
            )
          }),
        ),
        Effect.ensuring(
          release.pipe(
            Effect.andThen(
              Effect.sync(() => {
                held.delete(id)
                verifiedAt.delete(id)
                published.delete(id)
              }),
            ),
          ),
        ),
      )
    })

  return { enabled: true, pull, refresh, exclusive, holding, flush }
}
