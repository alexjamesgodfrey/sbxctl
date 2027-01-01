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
import { Cause, Effect, Exit } from "effect"
import type { ProfileConfig } from "./config.ts"
import type { McpServer } from "./plugin.ts"
import { currentRequestContext, envOf } from "./context.ts"
import { served } from "./served.ts"
import { duration, say } from "./host.ts"
import { accountOf } from "./names.ts"
import { fail, SbxError } from "./provider.ts"
import { stateStore, type StateProvider, type StateWriteOp } from "./state-provider.ts"
import type { Sandbox, Store } from "./state.ts"

/** Who is at this machine, as teammates see it. */
export const me = (): string => envOf("SBX_USER") || userInfo().username

/** A person's account name inside sandboxes (a Linux user name): `me()` made fit for one. */
export const account = (who: string = me()): string => accountOf(who)

export const canonicalOwner = (who: string): string => who.trim().toLowerCase()

export const sameOwner = (a: string | undefined, b: string | undefined): boolean =>
  Boolean(a && b && canonicalOwner(a) === canonicalOwner(b))

export const sandboxVisibleToCurrentCaller = (visibility: "profile" | "owner" | undefined, owner: string | undefined): boolean => {
  if (visibility !== "owner" || envOf("SBX_SERVED") !== "1" || envOf("SBX_PERSON_ADMIN") === "1") return true
  return sameOwner(owner, me())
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
/**
 * How many old entries are rewritten and old notes deleted by one read, how many of them at once, and
 * for how long new ones are begun. Entries of a few kilobytes: together well under what one partition
 * of a DynamoDB table takes in a second (1,000 units of 1 KB).
 */
const UPKEEP_PER_READ = 32
const UPKEEP_AT_ONCE = 8
const UPKEEP_MS = 1_000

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

/** Locks this process holds, keyed by lock id (for releaseHeld and same-PID liveness checks). */
const activeLocks = new Map<string, { readonly id: string; readonly release: () => Promise<unknown> }>()
const PROCESS_SCOPE = {}
const currentScope = (): object => currentRequestContext()?.scope ?? PROCESS_SCOPE
interface HeldLockEntry {
  readonly id: string
  readonly lockRaw?: string
  readonly singleWriter?: boolean
  clearGoneNeeded?: boolean
  publishedValue?: string
  refreshed?: boolean
  readonly release: () => Promise<unknown>
}

/** Per-request lock table so concurrent in-process control-plane requests never share lock ownership. */
const heldByScope = new WeakMap<object, Map<string, HeldLockEntry>>()
const scopeHeld = (): Map<string, HeldLockEntry> => {
  const scope = currentScope()
  let map = heldByScope.get(scope)
  if (!map) heldByScope.set(scope, (map = new Map()))
  return map
}
/** Sandboxes currently inside an in-process `exclusive()` section (non-blocking same-PID guard & skipped by `pull()`). */
const activeExclusiveLocks = new Map<string, { readonly by: string; readonly what: string; readonly at: number; readonly host: string }>()
/**
 * When each sandbox last came out of `exclusive()` in this process, as a count and not a time. A
 * `pull()` reads every entry first and takes them in after: what it read of a sandbox that was
 * changed in between is old. A removed one came back that way, awake, with nothing behind it.
 */
const lastTurn = new Map<string, number>()
let turns = 0
/** More than are changed while one list is read. */
const KEPT_TURNS = 5000
const unlock = (id: string) => {
  if (!activeExclusiveLocks.delete(id)) return
  lastTurn.delete(id)
  lastTurn.set(id, ++turns)
  if (lastTurn.size > KEPT_TURNS) lastTurn.delete(lastTurn.keys().next().value!)
}
/** Single-writer hydration tracker keyed per Store -> `${state.description}\0${profileName}`. */
const hydrationByStore = new WeakMap<
  Store,
  {
    readonly done: Set<string>
    readonly inflight: Map<string, Promise<void>>
    readonly foreignOwners: Map<string, Map<string, { readonly profile: string; readonly owner: string }>>
  }
>()
const hydrationStateFor = (store: Store) => {
  let entry = hydrationByStore.get(store)
  if (!entry) {
    entry = { done: new Set(), inflight: new Map(), foreignOwners: new Map() }
    hydrationByStore.set(store, entry)
  }
  return entry
}
export const releaseHeld = () => Promise.allSettled([...activeLocks.values()].map((lock) => lock.release()))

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
  const heldId = (name: string) => `${state.description}\0${name}`
  const hydrationKey = `${state.description}\0${profile.name}`
  const verifiedAt = new Map<string, number>()
  const published = new Map<string, string>()
  const singleWriterEnabled = () => envOf("SBX_STATE_SINGLE_WRITER") === "1"

  /** Write a sandbox of this profile to the store as this machine has it now, as the next
   * revision (or as `rev`, for one that goes back in as it was). */
  const publish = (name: string, rev?: number, options?: { readonly clearGone?: boolean }) =>
    Effect.gen(function* () {
      const sandbox = store.get(name)
      if (!sandbox || sandbox.profile !== profile.name) return
      // Local ephemeral sandboxes stay on this machine; control-plane ones publish normally.
      if (sandbox.plugins.core?.ephemeral === true && !served()) return
      const next = rev ?? sandbox.rev + 1
      const entry: Entry = { v: 1, by: me(), at: now(), sandbox: { ...sandbox, rev: next } }
      const written = content(entry.sandbox)
      const clearGone = options?.clearGone ?? true
      const writes: Array<Effect.Effect<unknown, SbxError>> = [kv.put(key(name), JSON.stringify(entry))]
      if (clearGone) writes.push(kv.delete(`gone/${name}`))
      yield* Effect.all(writes, { concurrency: 2, discard: true })
      store.update(name, { rev: next })
      const id = heldId(name)
      const mine = scopeHeld().get(id)
      // Record the exact payload written to KV (not a fresh `store.get`) so later mutations in `body` are never skipped in `settled()`.
      if (mine) {
        published.set(mine.id, written)
        mine.publishedValue = written
        if (clearGone) mine.clearGoneNeeded = false
      }
    })

  /** A sandbox of this profile was removed here: remove it for everyone. The note goes in
   * first, so that a machine looking in between finds it removed and not merely missing. */
  const retract = (name: string) =>
    Effect.gen(function* () {
      const gonePayload = JSON.stringify({ by: me(), at: now() })
      if (kv.transactWrite) {
        yield* kv.transactWrite([
          { op: "put", key: `gone/${name}`, value: gonePayload },
          { op: "delete", key: key(name) },
        ])
      } else {
        yield* kv.put(`gone/${name}`, gonePayload)
        yield* kv.delete(key(name))
      }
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

  /**
   * Writes that only look after the store: a few of them, side by side. None has to happen now, and
   * the next read finds what is left. So they are few enough for the smallest store, and no more are
   * begun once one failed (the store throttles, or doesn't answer), once one was refused (someone
   * else is at the same entries), or after UPKEEP_MS. Nothing is lost by that, and nothing is said.
   */
  const upkeep = (writes: ReadonlyArray<Effect.Effect<unknown, SbxError>>) =>
    Effect.suspend(() => {
      const until = performance.now() + UPKEEP_MS
      let stop = false
      const one = (write: Effect.Effect<unknown, SbxError>) =>
        Effect.suspend(() => {
          if (stop || performance.now() > until) return Effect.void
          return write.pipe(
            Effect.map((wrote) => void (stop ||= wrote === false)),
            Effect.catch(() => Effect.sync(() => void (stop = true))),
          )
        })
      return Effect.forEach(writes.slice(0, UPKEEP_PER_READ), one, { concurrency: UPKEEP_AT_ONCE, discard: true })
    })

  const pull = Effect.gen(function* () {
    const began = turns
    const entries = yield* kv.list("")
    /** Being changed here, or changed since the list was asked for: what it says of it is old. */
    const passedBy = (name: string) => activeExclusiveLocks.has(heldId(name)) || (lastTurn.get(heldId(name)) ?? 0) > began
    const remote = new Map<string, Entry>()
    const foreign = new Map<string, { readonly profile: string; readonly owner: string }>()
    const gone = new Map<string, { by?: string; at?: number }>()
    /** Each entry as the store gave it: it is only rewritten while it is still that. */
    const asRead = new Map<string, string>()
    const renewals: Array<{ readonly at: number; readonly write: Effect.Effect<unknown, SbxError> }> = []
    const oldNotes: Array<Effect.Effect<unknown, SbxError>> = []
    for (const { key: k, value } of entries) {
      if (k.startsWith("sandbox/")) {
        const entry = parse<Entry>(value)
        if (entry?.sandbox?.profile === profile.name) {
          remote.set(entry.sandbox.name, entry)
          asRead.set(entry.sandbox.name, value)
        } else if (entry?.sandbox?.profile) foreign.set(entry.sandbox.name, { profile: entry.sandbox.profile, owner: entry.sandbox.owner })
      } else if (k.startsWith("gone/")) {
        const note = parse<{ by?: string; at?: number }>(value) ?? {}
        gone.set(k.slice(5), note)
        // On a store that keeps entries for good, old notes would pile up. Not one written since: the
        // name was used again, and that sandbox was removed too.
        if (now() - (note.at ?? 0) > GONE_SECONDS) {
          oldNotes.push(
            kv.transactWrite
              ? kv.transactWrite([{ op: "delete", key: k, ifValueEquals: value }])
              : kv.get(k).pipe(Effect.flatMap((there) => (there === value ? kv.delete(k) : Effect.void))),
          )
        }
      }
    }
    const hState = hydrationStateFor(store)
    hState.foreignOwners.set(hydrationKey, foreign)
    for (const [name, entry] of remote) {
      if (passedBy(name)) continue
      const local = store.get(name)
      if (local && local.profile !== profile.name) {
        say(`warning: ${profile.name} has a shared sandbox called ${name}, and so does your profile ${local.profile}; the shared one is not shown`)
        continue
      }
      take(entry)
      // Write again what the store lacks, and what nobody has touched for a while. The second only
      // over what was read: someone may have removed the sandbox since, or woken it.
      if (ahead(store.get(name)!, entry)) yield* publish(name)
      else if (now() - entry.at > REFRESH_SECONDS) {
        const write = Effect.suspend(() => (passedBy(name) ? Effect.void : kv.put(key(name), JSON.stringify({ ...entry, at: now() } satisfies Entry), { ifValueEquals: asRead.get(name)! })))
        renewals.push({ at: entry.at, write })
      }
    }
    for (const local of store.all()) {
      if (local.profile !== profile.name || remote.has(local.name)) continue
      if (passedBy(local.name)) continue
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
    hState.done.add(hydrationKey)
    store.markSynced(profile.name)
    // Last, when this machine has all it came for; the oldest first.
    yield* upkeep([...renewals.sort((a, b) => a.at - b.at).map((one) => one.write), ...oldNotes])
  })

  /** Hydrate Store from KV at most once per (Store, state, profile) in single-writer mode using singleflight. */
  const ensureHydrated: Effect.Effect<void, SbxError> = Effect.suspend(() => {
    const hState = hydrationStateFor(store)
    if (hState.done.has(hydrationKey)) return Effect.void
    let flight = hState.inflight.get(hydrationKey)
    if (!flight) {
      // Run the shared pull decoupled from any single caller's fiber so client disconnects do not abort concurrent waiters.
      flight = Effect.runPromiseExit(pull).then((exit) => {
        hState.inflight.delete(hydrationKey)
        if (Exit.isSuccess(exit)) {
          hState.done.add(hydrationKey)
          return
        }
        throw Cause.squash(exit.cause)
      })
      flight.catch(() => {})
      hState.inflight.set(hydrationKey, flight)
    }
    return Effect.tryPromise({
      try: () => flight!,
      catch: (cause) => (cause instanceof SbxError ? cause : fail(cause instanceof Error ? cause.message : String(cause))),
    })
  })

  const refresh = (name: string) =>
    Effect.gen(function* () {
      const id = heldId(name)
      const owned = scopeHeld().get(id)
      // Inside exclusive(), we already refreshed on lock acquisition and hold exclusive ownership.
      if (owned?.refreshed) return
      if (singleWriterEnabled()) {
        yield* ensureHydrated
        const local = store.get(name)
        if (local && local.profile !== profile.name) return yield* fail(`${name} is also the name of a sandbox of your profile ${local.profile}; one of them needs another name`)
        const foreign = hydrationStateFor(store).foreignOwners.get(hydrationKey)?.get(name)
        if (foreign && !local) {
          return yield* fail(`the name ${name} is taken: profile ${foreign.profile} has a sandbox called that${foreign.owner ? ` (${foreign.owner}'s)` : ""}`)
        }
        return
      }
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

  const acquire = (name: string, what: string, skipIfBusy: boolean) =>
    Effect.gen(function* () {
      const lock: Lock = { id: randomBytes(6).toString("hex"), by: me(), host: HOST, pid: process.pid, what, at: now() }
      const lockRaw = JSON.stringify(lock)
      const releaseEarly = {
        id: lock.id,
        release: () =>
          Effect.runPromise(
            kv
              .get(lockKey(name))
              .pipe(
                Effect.flatMap((raw) => (parse<Lock>(raw)?.id === lock.id ? kv.delete(lockKey(name)) : Effect.void)),
                Effect.ignore,
              ),
          ),
      }
      for (let attempt = 0; attempt < 3; attempt++) {
        // Register in activeLocks before kv.put so concurrent/interrupted cleanup sees it immediately.
        activeLocks.set(lock.id, releaseEarly)
        const putAttempt = yield* kv
          .put(lockKey(name), lockRaw, { ifAbsent: true })
          .pipe(
            Effect.onInterrupt(() =>
              Effect.gen(function* () {
                activeLocks.delete(lock.id)
                const there = parse<Lock>(yield* kv.get(lockKey(name)).pipe(Effect.catch(() => Effect.succeed(null))))
                if (there?.id === lock.id) yield* kv.delete(lockKey(name)).pipe(Effect.ignore)
              }),
            ),
            Effect.tapError(() => Effect.sync(() => activeLocks.delete(lock.id))),
          )
        if (putAttempt) return { lock, lockRaw }
        activeLocks.delete(lock.id)
        const other = parse<Lock>(yield* kv.get(lockKey(name)))
        if (!other) continue // given back in the meantime: ask again
        // Left behind: by a command on this machine that has ended (it was killed, or could not
        // reach the store to give the lock back), or by one anywhere that was held up for
        // long. Take its place; if that command comes back it finds the lock gone (see `holding`).
        const ended = other.host === HOST && (other.pid === process.pid ? !activeLocks.has(other.id) : !alive(other.pid))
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

  const lostTurnFail = (name: string, there: Lock | null) =>
    fail(
      `${name}: this command was held up for too long and lost its turn${there ? ` (${there.by} is ${there.what} it now)` : ""}. Nothing more was changed; look at \`sbx ls\` and run it again if it is still needed`,
    )

  const verifyHolding = (name: string, force: boolean) =>
    Effect.gen(function* () {
      const id = heldId(name)
      const mine = scopeHeld().get(id)
      if (mine?.singleWriter) return
      if (mine && !force && performance.now() - (verifiedAt.get(mine.id) ?? -Infinity) < 30_000) return
      const there = parse<Lock>(yield* kv.get(lockKey(name)))
      if (mine && there?.id === mine.id) {
        verifiedAt.set(mine.id, performance.now())
        return
      }
      if (mine) verifiedAt.delete(mine.id)
      return yield* lostTurnFail(name, there)
    })

  const holding = (name: string) => verifyHolding(name, true)

  const mineFor = (name: string) => {
    const sandbox = store.get(name)
    return sandbox?.profile === profile.name ? sandbox : null
  }

  const flush = (name: string) =>
    Effect.suspend(() => {
      const id = heldId(name)
      const mine = scopeHeld().get(id)
      if (!mine) return Effect.void
      const after = mineFor(name)
      const prevPublished = mine.publishedValue ?? published.get(mine.id)
      if (!after || prevPublished === content(after)) return Effect.void
      const clearGone = mine.clearGoneNeeded ?? true
      return verifyHolding(name, false).pipe(
        Effect.andThen(publish(name, undefined, { clearGone })),
        Effect.mapError((e) => fail(`${name} is changed on this machine, but the shared list could not be told (${e.message}). The next sbx command here tells it`)),
      )
    })

  const exclusive: Sharing["exclusive"] = (name, what, body, options = {}) =>
    Effect.suspend(() => {
      const id = heldId(name)
      const owned = scopeHeld()
      // Already ours in this request scope: a command that does several things to one sandbox.
      if (owned.has(id)) return body
      const skipIfBusy = options.skipIfBusy ?? false
      const busyBefore = activeExclusiveLocks.get(id)
      if (busyBefore) {
        if (skipIfBusy) return Effect.succeed(undefined)
        return Effect.fail(fail(`${name} is busy: ${busyBefore.by} is ${busyBefore.what} it (for ${duration((now() - busyBefore.at) * 1000)} now, on ${busyBefore.host}). Try again shortly`))
      }

      if (singleWriterEnabled()) {
        const swLockId = `sw-${randomBytes(6).toString("hex")}`
        const entry: HeldLockEntry = {
          id: swLockId,
          singleWriter: true,
          clearGoneNeeded: true,
          publishedValue: "",
          refreshed: false,
          release: () => Promise.resolve(),
        }
        let swReserved = false
        return Effect.gen(function* () {
          // Hydrate BEFORE setting activeExclusiveLocks so pull() does not skip loading this sandbox on cold boot.
          if (!hydrationStateFor(store).done.has(hydrationKey)) {
            yield* ensureHydrated
          }
          const busyAfter = activeExclusiveLocks.get(id)
          if (busyAfter) {
            if (skipIfBusy) return undefined
            return yield* fail(`${name} is busy: ${busyAfter.by} is ${busyAfter.what} it (for ${duration((now() - busyAfter.at) * 1000)} now, on ${busyAfter.host}). Try again shortly`)
          }
          activeExclusiveLocks.set(id, { by: me(), what, at: now(), host: HOST })
          swReserved = true

          const local = store.get(name)
          if (local && local.profile !== profile.name) {
            return yield* fail(`${name} is also the name of a sandbox of your profile ${local.profile}; one of them needs another name`)
          }
          const foreign = hydrationStateFor(store).foreignOwners.get(hydrationKey)?.get(name)
          if (foreign && !local) {
            return yield* fail(`the name ${name} is taken: profile ${foreign.profile} has a sandbox called that${foreign.owner ? ` (${foreign.owner}'s)` : ""}`)
          }
          const before = mineFor(name)
          entry.clearGoneNeeded = !before || before.rev === 0
          entry.publishedValue = before ? content(before) : ""
          entry.refreshed = true
          published.set(swLockId, entry.publishedValue)
          owned.set(id, entry)
          const settledSw = Effect.suspend(() => {
            const after = mineFor(name)
            if (after) {
              if ((entry.publishedValue ?? published.get(swLockId)) === content(after)) return Effect.void
              return publish(name, undefined, { clearGone: entry.clearGoneNeeded ?? false }).pipe(
                Effect.mapError((e) => fail(`${name} is changed on this machine, but the shared list could not be told (${e.message}). The next sbx command here tells it`)),
              )
            }
            if (!before) return Effect.void
            return retract(name).pipe(
              Effect.mapError((e) => fail(`${name} is removed, but the shared list still has it (${e.message}). Run \`sbx rm --force ${name}\` again`)),
            )
          })
          return yield* body.pipe(
            Effect.tapError(() => settledSw.pipe(Effect.catch((e) => Effect.sync(() => say(`warning: ${e.message}`))))),
            Effect.tap(() => settledSw),
          )
        }).pipe(
          Effect.ensuring(
            Effect.sync(() => {
              if (owned.get(id)?.id === swLockId) owned.delete(id)
              if (swReserved) unlock(id)
              published.delete(swLockId)
            }),
          ),
        )
      }

      // Reserve synchronously before any yield/await so a concurrent same-PID fiber fails busy cleanly.
      activeExclusiveLocks.set(id, { by: me(), what, at: now(), host: HOST })

      let releasedToInner = false
      return Effect.gen(function* () {
        const acquired = yield* acquire(name, what, skipIfBusy)
        if (!acquired) return undefined
        const { lock, lockRaw } = acquired
        releasedToInner = true
        let lockAlreadyReleased = false
        let lockAlreadyLost = false
        verifiedAt.set(lock.id, performance.now())
        // Given back only if it is still this command's: after a long hold-up it may be another's.
        const release = Effect.gen(function* () {
          if (lockAlreadyReleased || lockAlreadyLost) return
          const recentlyVerified = performance.now() - (verifiedAt.get(lock.id) ?? -Infinity) < 30_000
          if (recentlyVerified || parse<Lock>(yield* kv.get(lockKey(name)))?.id === lock.id) yield* kv.delete(lockKey(name))
        }).pipe(Effect.ignore)
        const entry: HeldLockEntry = {
          id: lock.id,
          lockRaw,
          clearGoneNeeded: true,
          refreshed: false,
          release: () => Effect.runPromise(release),
        }
        owned.set(id, entry)
        activeLocks.set(lock.id, entry)

        // The store gets what the command changed: the sandbox as it is afterwards, or its
        // removal if it was this profile's and is gone. A command that changed nothing writes
        // nothing, and a name that never was this profile's is none of its business.
        const settled = (before: Sandbox | null, atomicUnlock: boolean) =>
          Effect.suspend(() => {
            const after = mineFor(name)
            if (after) {
              const prevPublished = entry.publishedValue ?? published.get(lock.id)
              if (prevPublished === content(after)) return Effect.void
              const clearGone = entry.clearGoneNeeded ?? (!before || before.rev === 0)
              if (atomicUnlock && kv.transactWrite) {
                const next = after.rev + 1
                const nextEntry: Entry = { v: 1, by: me(), at: now(), sandbox: { ...after, rev: next } }
                const written = content(nextEntry.sandbox)
                const ops: StateWriteOp[] = [
                  { op: "put", key: key(name), value: JSON.stringify(nextEntry) },
                  ...(clearGone ? [{ op: "delete" as const, key: `gone/${name}` }] : []),
                  { op: "delete", key: lockKey(name), ifValueEquals: lockRaw },
                ]
                return kv.transactWrite(ops).pipe(
                  Effect.mapError((e) => fail(`${name} is changed on this machine, but the shared list could not be told (${e.message}). The next sbx command here tells it`)),
                  Effect.flatMap((ok) => {
                    if (!ok) {
                      lockAlreadyLost = true
                      verifiedAt.delete(lock.id)
                      return kv.get(lockKey(name)).pipe(
                        Effect.catch(() => Effect.succeed(null)),
                        Effect.flatMap((raw) => lostTurnFail(name, parse<Lock>(raw))),
                      )
                    }
                    lockAlreadyReleased = true
                    store.update(name, { rev: next })
                    published.set(lock.id, written)
                    entry.publishedValue = written
                    entry.clearGoneNeeded = false
                    return Effect.void
                  }),
                )
              }
              return verifyHolding(name, false).pipe(
                Effect.andThen(publish(name, undefined, { clearGone })),
                Effect.mapError((e) => fail(`${name} is changed on this machine, but the shared list could not be told (${e.message}). The next sbx command here tells it`)),
              )
            }
            if (!before) return Effect.void
            if (atomicUnlock && kv.transactWrite) {
              const ops: StateWriteOp[] = [
                { op: "put", key: `gone/${name}`, value: JSON.stringify({ by: me(), at: now() }) },
                { op: "delete", key: key(name) },
                { op: "delete", key: lockKey(name), ifValueEquals: lockRaw },
              ]
              return kv.transactWrite(ops).pipe(
                Effect.mapError((e) => fail(`${name} is removed, but the shared list still has it (${e.message}). Run \`sbx rm --force ${name}\` again`)),
                Effect.flatMap((ok) => {
                  if (!ok) {
                    lockAlreadyLost = true
                    verifiedAt.delete(lock.id)
                    return kv.get(lockKey(name)).pipe(
                      Effect.catch(() => Effect.succeed(null)),
                      Effect.flatMap((raw) => lostTurnFail(name, parse<Lock>(raw))),
                    )
                  }
                  lockAlreadyReleased = true
                  return Effect.void
                }),
              )
            }
            return verifyHolding(name, false).pipe(
              Effect.andThen(retract(name)),
              Effect.mapError((e) => fail(`${name} is removed, but the shared list still has it (${e.message}). Run \`sbx rm --force ${name}\` again`)),
            )
          })
        return yield* refresh(name).pipe(
          Effect.andThen(
            Effect.suspend(() => {
              entry.refreshed = true
              const before = mineFor(name)
              entry.clearGoneNeeded = !before || before.rev === 0
              const initPublished = before ? content(before) : ""
              entry.publishedValue = initPublished
              published.set(lock.id, initPublished)
              return body.pipe(
                // A command that failed part-way still says how far it got, if it can.
                Effect.tapError(() => settled(before, false).pipe(Effect.catch((e) => Effect.sync(() => say(`warning: ${e.message}`))))),
                // One that went through is not done until everyone else can see it.
                Effect.tap(() => settled(before, true)),
              )
            }),
          ),
          Effect.ensuring(
            release.pipe(
              Effect.andThen(
                Effect.sync(() => {
                  if (owned.get(id)?.id === lock.id) owned.delete(id)
                  activeLocks.delete(lock.id)
                  unlock(id)
                  verifiedAt.delete(lock.id)
                  published.delete(lock.id)
                }),
              ),
            ),
          ),
        )
      }).pipe(
        Effect.ensuring(
          Effect.sync(() => {
            if (!releasedToInner) unlock(id)
          }),
        ),
      )
    })

  return { enabled: true, pull, refresh, exclusive, holding, flush }
}
