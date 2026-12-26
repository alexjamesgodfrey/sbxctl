/**
 * Shared sandboxes (src/core/shared.ts): two people, each with their own machine (their own
 * state database), and one state provider both read and write. Here that is the in-memory
 * store of one fake provider that both engines use.
 */
import { afterAll, afterEach, beforeEach, describe, expect, spyOn, test, type Mock } from "bun:test"
import { mkdirSync, mkdtempSync, realpathSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Cause, Clock, Duration, Effect, Exit, Fiber, Layer } from "effect"
import type { Engine } from "../src/core/engine.ts"
import type { CoreSettings, SandboxPlugin } from "../src/core/plugin.ts"
import { SandboxProvider, SbxError, type SandboxProviderShape } from "../src/core/provider.ts"
import type { Store } from "../src/core/state.ts"
import type { StateProvider } from "../src/core/state-provider.ts"
import { fakeProvider, type FakeProvider } from "./fake-provider.ts"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-shared-test-")))
process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")
const { makeEngine } = await import("../src/core/engine.ts")
const { runWithServedContext } = await import("../src/core/served.ts")
const { makeSharing } = await import("../src/core/shared.ts")
const state = await import("../src/core/state.ts")
const EMPTY_DIR = join(TMP, "profile")
mkdirSync(EMPTY_DIR)
afterAll(() => rmSync(TMP, { recursive: true, force: true }))

let said: string[] = []
let stderr: Mock<typeof process.stderr.write>
let log: Mock<typeof console.log>
const USER = process.env.SBX_USER
beforeEach(() => {
  said = []
  stderr = spyOn(process.stderr, "write").mockImplementation(((chunk: unknown) => {
    said.push(String(chunk).replace(/^sbx: /, "").replace(/\n$/, ""))
    return true
  }) as typeof process.stderr.write)
  log = spyOn(console, "log").mockImplementation(() => {})
})
afterEach(() => {
  stderr.mockRestore()
  log.mockRestore()
  if (USER === undefined) delete process.env.SBX_USER
  else process.env.SBX_USER = USER
})

const real = await Effect.runPromise(Effect.clockWith((clock) => Effect.succeed(clock)))
const quick: Clock.Clock = {
  currentTimeMillisUnsafe: () => real.currentTimeMillisUnsafe(),
  currentTimeMillis: real.currentTimeMillis,
  currentTimeNanosUnsafe: () => real.currentTimeNanosUnsafe(),
  currentTimeNanos: real.currentTimeNanos,
  monotonicTimeNanosUnsafe: () => real.monotonicTimeNanosUnsafe(),
  monotonicTimeNanos: real.monotonicTimeNanos,
  sleep: (duration) => real.sleep(Duration.millis(Duration.toMillis(duration) / 1000)),
}

const SETTINGS: CoreSettings = {
  cpu: 2, memoryMiB: 4096, timeoutHours: 24, idleMinutes: 30, keepSnapshots: 2,
  git: { name: "Test Person", email: "test@example.com" }, welcome: { enabled: true, prompt: "hello world" }, repos: [], repoPanes: {}, image: [], ports: [], preview: {},
}

interface Person {
  readonly name: string
  readonly engine: Engine
  readonly store: Store
  /** Run one of their commands, as them. */
  readonly does: <A>(effect: (engine: Engine) => Effect.Effect<A, SbxError>) => Promise<A>
  readonly refused: (effect: (engine: Engine) => Effect.Effect<unknown, SbxError>) => Promise<string>
}

/** Someone with a machine of their own (a state database), using `provider`'s account. */
const person = async (name: string, provider: FakeProvider, options: { profile?: string; shared?: boolean; plugins?: ReadonlyArray<SandboxPlugin>; store?: Store } = {}): Promise<Person> => {
  const store: Store = options.store ?? new state.Store(":memory:")
  const profile = options.profile ?? "team"
  const engine: Engine = await Effect.runPromise(
    makeEngine({ name: profile, base: "mine", dir: EMPTY_DIR, provider: provider.definition, plugins: options.plugins ?? [], settings: SETTINGS, ...((options.shared ?? true) ? { state: provider.state } : {}), shared: options.shared ?? true, source: "" }, store).pipe(
      Effect.provide(provider.layer),
    ),
  )
  const as = <A>(effect: Effect.Effect<A, SbxError>) => {
    process.env.SBX_USER = name
    return effect.pipe(Effect.provideService(Clock.Clock, quick))
  }
  return {
    name, engine, store,
    does: (effect) => Effect.runPromise(as(effect(engine))),
    refused: async (effect) => {
      const exit = await Effect.runPromiseExit(as(effect(engine)))
      if (Exit.isSuccess(exit)) throw new Error("expected the command to be refused, but it went through")
      const error = Cause.squash(exit.cause)
      if (!(error instanceof SbxError)) throw error
      return error.message
    },
  }
}
const account = () => fakeProvider()
const entry = (provider: FakeProvider, name: string) => JSON.parse(provider.registry.get(`sandbox/${name}`) ?? "null") as { by: string; at: number; sandbox: { status: string; owner: string; rev: number; snapshotId: string | null; instanceId: string | null } } | null
const statuses = (store: Store) => Object.fromEntries(store.all().map((sandbox) => [sandbox.name, sandbox.status]))

const makeCountingSharing = (opts: { transactional?: boolean; provider?: FakeProvider; store?: Store } = {}) => {
  const provider = opts.provider ?? account()
  const kvCalls: string[] = []
  const store = opts.store ?? new state.Store(":memory:")
  const kept: StateProvider = {
    ...provider.state,
    list: (p) => (kvCalls.push(`list:${p}`), provider.state.list(p)),
    get: (k) => (kvCalls.push(`get:${k}`), provider.state.get(k)),
    put: (k, v, o) => (kvCalls.push(`put:${k}`), provider.state.put(k, v, o)),
    delete: (k) => (kvCalls.push(`delete:${k}`), provider.state.delete(k)),
    ...(opts.transactional
      ? {
          transactWrite: async (ops) => {
            kvCalls.push(`tx:${ops.map((o) => `${o.op}:${o.key}`).join(",")}`)
            for (const op of ops) {
              if (op.op === "put" && op.ifAbsent && provider.registry.has(op.key)) return false
              if (op.op === "delete" && op.ifValueEquals !== undefined && provider.registry.get(op.key) !== op.ifValueEquals) return false
            }
            for (const op of ops) if (op.op === "put") provider.registry.set(op.key, op.value); else provider.registry.delete(op.key)
            return true
          },
        }
      : {}),
  }
  const profile = { name: "team", base: "mine", dir: EMPTY_DIR, provider: provider.definition, plugins: [], settings: SETTINGS, state: kept, shared: true, source: "" }
  return { provider, store, kvCalls, sharing: makeSharing(kept, store, profile) }
}

const holdExclusive = async (sharing: ReturnType<typeof makeSharing>, box: string, user: string, holdBody: () => Promise<void> | void) => {
  let release!: () => void
  const held = new Promise<void>((r) => (release = r))
  let entered!: () => void
  const ready = new Promise<void>((r) => (entered = r))
  const active = runWithServedContext({ served: true, user }, () =>
    Effect.runPromise(sharing.exclusive(box, "waking", Effect.tryPromise({ try: async () => { entered(); await held }, catch: () => new SbxError({ message: "fail" }) }))),
  )
  await ready
  await holdBody()
  release()
  await active
}

// ---------------------------------------------------------------- seeing each other's sandboxes

describe("a shared profile", () => {
  test("what one person makes, the other sees, with whose it is", async () => {
    const provider = account()
    const alice = await person("alice", provider)
    const bob = await person("bob", provider)
    await alice.does((e) => e.up("api"))
    expect(entry(provider, "api")).toMatchObject({ by: "alice", sandbox: { status: "awake", owner: "alice", rev: 1 } })
    // Nobody is left holding it.
    expect([...provider.registry.keys()]).toEqual(["sandbox/api"])

    expect(bob.store.all()).toEqual([])
    await bob.does((e) => e.sync)
    expect(bob.store.get("api")).toMatchObject({ profile: "team", status: "awake", owner: "alice", instanceId: "sb-1", rev: 1 })
  })

  test("waking a sandbox someone else has awake finds it awake: no second instance", async () => {
    const provider = account()
    const alice = await person("alice", provider)
    const bob = await person("bob", provider)
    await alice.does((e) => e.up("api"))
    // Bob never listed anything: the command itself looks the sandbox up.
    await bob.does((e) => e.up("api"))
    expect(said).toContain("api is already awake")
    expect(provider.instances).toHaveLength(1)
    expect(bob.store.get("api")).toMatchObject({ status: "awake", owner: "alice" })
  })

  test("one sleeps it, the other wakes it from that snapshot", async () => {
    const provider = account()
    const alice = await person("alice", provider)
    const bob = await person("bob", provider)
    await alice.does((e) => e.up("api"))
    await bob.does((e) => e.sleep("api"))
    expect(entry(provider, "api")).toMatchObject({ by: "bob", sandbox: { status: "asleep", snapshotId: "im-1", instanceId: null, owner: "alice" } })

    // Alice's machine still says awake until she looks; waking it looks.
    expect(alice.store.get("api")!.status).toBe("awake")
    await alice.does((e) => e.up("api"))
    expect(provider.requests.at(-1)!.image).toEqual({ snapshot: "im-1" })
    expect(said).not.toContain("api: its instance stopped without leaving a snapshot; the last one is what it wakes from")
    expect(entry(provider, "api")).toMatchObject({ by: "alice", sandbox: { status: "awake", instanceId: "sb-2" } })
  })

  test("removing it removes it for everyone, and says who did", async () => {
    const provider = account()
    const alice = await person("alice", provider)
    const bob = await person("bob", provider)
    await alice.does((e) => e.up("api"))
    await bob.does((e) => e.sync)
    await alice.does((e) => e.rm("api"))
    expect(provider.registry.has("sandbox/api")).toBe(false)
    expect(JSON.parse(provider.registry.get("gone/api")!)).toMatchObject({ by: "alice" })

    await bob.does((e) => e.sync)
    expect(bob.store.all()).toEqual([])
    expect(said).toContain("api was removed by alice")
    // The name is free again, for anyone.
    await bob.does((e) => e.up("api"))
    expect(entry(provider, "api")).toMatchObject({ sandbox: { owner: "bob", status: "awake" } })
    expect(provider.registry.has("gone/api")).toBe(false)
  })

  test("the note of a removal is itself removed once it is old enough to have been read everywhere", async () => {
    const provider = account()
    const alice = await person("alice", provider)
    await alice.does((e) => e.up("api"))
    await alice.does((e) => e.rm("api"))
    await alice.does((e) => e.sync)
    expect(provider.registry.has("gone/api")).toBe(true)
    provider.registry.set("gone/api", JSON.stringify({ by: "alice", at: Date.now() / 1000 - 31 * 86_400 }))
    await alice.does((e) => e.sync)
    expect([...provider.registry.keys()]).toEqual([])
  })

  test("a name used again is another sandbox: a machine that knew the old one takes the new one", async () => {
    const provider = account()
    const dana = await person("dana", provider, { plugins: [{ id: "client", kind: "client", ready: (ctx) => void ctx.local.set({ paired: true }) }] })
    const eli = await person("eli", provider, { plugins: [{ id: "client", kind: "client", ready: (ctx) => void ctx.local.set({ paired: true }) }] })
    await dana.does((e) => e.up("scratch"))
    await eli.does((e) => e.up("scratch", { pair: true })) // Eli has it, with a note of his own
    await eli.does((e) => e.sync)
    expect(eli.store.local("scratch", "client").get()).toEqual({ paired: true })
    // Dana removes it and makes another under the same name, before Eli looks again.
    await dana.does((e) => e.rm("scratch"))
    await dana.does((e) => e.up("scratch"))
    const made = provider.registry.get("sandbox/scratch")
    expect(entry(provider, "scratch")).toMatchObject({ sandbox: { instanceId: "sb-2", rev: 1 } })

    await eli.does((e) => e.sync)
    // His copy of the old one neither wins nor lingers.
    expect(provider.registry.get("sandbox/scratch")).toBe(made)
    expect(eli.store.get("scratch")).toMatchObject({ instanceId: "sb-2", rev: 1 })
    expect(eli.store.local("scratch", "client").get()).toEqual({})
    await dana.does((e) => e.sync)
    expect(dana.store.get("scratch")).toMatchObject({ instanceId: "sb-2", status: "awake" })
  })

  test("a removal the registry couldn't be told of is an error, and running it again finishes it", async () => {
    const provider = account()
    let cuts = 1
    const cut: SandboxPlugin = { id: "cut", kind: "tool", removed: () => void (cuts-- > 0 && (provider.failing.registry = "no network")) }
    const alice = await person("alice", provider, { plugins: [cut] })
    await alice.does((e) => e.up("api"))
    expect(await alice.refused((e) => e.rm("api"))).toBe("api is removed, but the shared list still has it (fake registry: no network). Run `sbx rm --force api` again")
    delete provider.failing.registry
    // It is back in the list, as the registry has it.
    await alice.does((e) => e.sync)
    expect(alice.store.get("api")).not.toBeNull()
    await alice.does((e) => e.rm("api", { force: true }))
    expect([...provider.registry.keys()]).toEqual(["gone/api"])
  })

  test("the note of a removal is written before the entry goes, so nobody finds it merely missing", async () => {
    const provider = account()
    const alice = await person("alice", provider)
    await alice.does((e) => e.up("api"))
    const order: string[] = []
    const { set, delete: remove } = provider.registry
    provider.registry.set = function (key: string, value: string) {
      order.push(`set ${key}`)
      return set.call(this, key, value)
    }
    provider.registry.delete = function (key: string) {
      order.push(`delete ${key}`)
      return remove.call(this, key)
    }
    await alice.does((e) => e.rm("api"))
    expect(order.indexOf("set gone/api")).toBeGreaterThanOrEqual(0)
    expect(order.indexOf("set gone/api")).toBeLessThan(order.indexOf("delete sandbox/api"))
  })

  test("a command on a sandbox that was removed meanwhile says so", async () => {
    const provider = account()
    const alice = await person("alice", provider)
    const bob = await person("bob", provider)
    await alice.does((e) => e.up("api"))
    await bob.does((e) => e.sync)
    await alice.does((e) => e.rm("api"))
    expect(await bob.refused((e) => e.sleep("api"))).toBe("no sandbox named api")
  })

  describe("looking at the awake ones", () => {
    /** `count` awake sandboxes of alice's, and bob, whose `find` is `look`. */
    const awake = async (count: number, change: (base: SandboxProviderShape) => Partial<SandboxProviderShape>) => {
      const provider = account()
      const alice = await person("alice", provider)
      const names = Array.from({ length: count }, (_, i) => `box-${i}`)
      for (const name of names) await alice.does((e) => e.up(name))
      const base = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(provider.layer)))
      const locks: string[] = []
      const state: StateProvider = { ...provider.state, put: (key, ...rest) => (key.startsWith("lock/") && process.env.SBX_USER === "bob" && locks.push(key.slice(5)), provider.state.put(key, ...rest)) }
      const bob = await person("bob", { ...provider, state, layer: Layer.succeed(SandboxProvider, { ...base, ...change(base) }) })
      said = []
      return { provider, alice, bob, names, locks }
    }
    /** What a teammate does while bob's first look at a sandbox is under way: it answers what was true before. */
    const during = (act: () => Promise<unknown>) => {
      let first = true
      return (base: SandboxProviderShape): Partial<SandboxProviderShape> => ({
        find: (id) =>
          Effect.gen(function* () {
            const seen = yield* base.find(id)
            if (first) {
              first = false
              yield* Effect.promise(act)
              process.env.SBX_USER = "bob"
            }
            return seen
          }),
      })
    }

    test("takes no lock of one that runs, and only that of one that stopped", async () => {
      const { provider, bob, names, locks } = await awake(12, () => ({}))
      await bob.does((e) => e.check)
      expect(locks).toEqual([])
      provider.exit(bob.store.get(names[4]!)!.instanceId!)
      await bob.does((e) => e.check)
      expect(locks).toEqual([names[4]!])
      expect(entry(provider, names[4]!)).toMatchObject({ by: "bob", sandbox: { status: "asleep" } })
    })

    test("a teammate's command is not refused meanwhile", async () => {
      let act = async () => {}
      const { alice, bob } = await awake(1, during(() => act()))
      act = () => alice.does((e) => e.sleep("box-0"))
      await bob.does((e) => e.check)
      expect(alice.store.get("box-0")).toMatchObject({ status: "asleep", snapshotId: "im-1" })
    })

    test("one that stopped, and that a teammate woke before the lock was had, stays awake", async () => {
      let act = async () => {}
      const { provider, alice, bob, locks } = await awake(1, during(() => act()))
      provider.exit("sb-1")
      act = () => alice.does((e) => e.up("box-0"))
      await bob.does((e) => e.check)
      expect(locks).toEqual(["box-0"])
      expect(entry(provider, "box-0")).toMatchObject({ by: "alice", sandbox: { status: "awake", instanceId: "sb-2" } })
      expect(bob.store.get("box-0")).toMatchObject({ status: "awake", instanceId: "sb-2" })
    })

    test("one that a teammate slept or removed before the lock was had is left as they left it", async () => {
      for (const how of ["sleep", "rm"] as const) {
        let act = async () => {}
        const { provider, alice, bob } = await awake(1, during(() => act()))
        provider.exit("sb-1")
        act = () => alice.does((e) => (how === "sleep" ? e.sleep("box-0") : e.rm("box-0", { force: true })))
        await bob.does((e) => e.check)
        if (how === "sleep") expect(entry(provider, "box-0")).toMatchObject({ by: "alice", sandbox: { status: "asleep", snapshotId: "im-1" } })
        else {
          expect(entry(provider, "box-0")).toBeNull()
          expect(bob.store.get("box-0")).toBeNull()
        }
      }
    })

    test("one that a teammate is changing right now is left alone", async () => {
      const { provider, bob } = await awake(1, () => ({}))
      provider.exit("sb-1")
      provider.registry.set("lock/box-0", JSON.stringify({ id: "x", by: "alice", host: "elsewhere", pid: 1, what: "waking", at: Date.now() / 1000 }))
      await bob.does((e) => e.check)
      expect(entry(provider, "box-0")).toMatchObject({ by: "alice", sandbox: { status: "awake", instanceId: "sb-1" } })
    })

    test("one whose snapshot is still being written stays awake", async () => {
      const { provider, bob } = await awake(1, () => ({}))
      provider.exit("sb-1")
      provider.failing.exitSnapshot = "not written yet"
      await bob.does((e) => e.check)
      expect(entry(provider, "box-0")).toMatchObject({ by: "alice", sandbox: { status: "awake", instanceId: "sb-1" } })
    })

    test("one there is no answer about is said, not locked, and stays as it was; the others are looked at", async () => {
      const { provider, bob, names, locks } = await awake(12, (base) => ({
        find: (id) => (id === "sb-1" ? Effect.fail(new SbxError({ message: "fake find: 429 too many requests" })) : id === "sb-2" ? Effect.never : base.find(id)),
      }))
      for (const id of ["sb-1", "sb-2", "sb-12"]) provider.exit(id)
      await bob.does((e) => e.check)
      expect(locks).toEqual(["box-11"])
      expect(statuses(bob.store)).toEqual(Object.fromEntries(names.map((name) => [name, name === "box-11" ? "asleep" : "awake"])))
      expect(said.filter((line) => /^box-[01]:/.test(line)).sort()).toEqual(["box-0: fake find: 429 too many requests", "box-1: Fake fake did not answer within 60s"])
    })

    test("one that a look took for stopped by mistake is found running with the lock, and nothing is recorded", async () => {
      let asked = 0
      const { provider, bob, locks } = await awake(1, (base) => ({ find: (id) => (asked++ ? base.find(id) : Effect.succeed(null)) }))
      const before = provider.registry.get("sandbox/box-0")
      await bob.does((e) => e.check)
      expect(locks).toEqual(["box-0"])
      expect(provider.registry.get("sandbox/box-0")).toBe(before)
    })

    test("no more than eight at once, as before", async () => {
      let now = 0, most = 0
      const { bob, locks } = await awake(20, (base) => ({
        listRunning: Effect.fail(new SbxError({ message: "no list" })),
        find: (id) => Effect.gen(function* () {
          most = Math.max(most, ++now)
          yield* Effect.promise(() => Bun.sleep(2))
          now--
          return yield* base.find(id)
        }),
      }))
      await bob.does((e) => e.check)
      expect(most).toBe(8)
      expect(locks).toEqual([])
    })
  })

  test("looking from one machine takes over a sandbox another person woke", async () => {
    const provider = fakeProvider()
    const alice = await person("alice", provider)
    const bob = await person("bob", provider)
    await alice.does((e) => e.up("api"))
    provider.exit("sb-1") // it put itself to sleep
    // Bob's machine has never heard of it, and looking still settles it.
    await bob.does((e) => e.check)
    expect(said).toContain("api went to sleep by itself (snapshot im-1)")
    expect(entry(provider, "api")).toMatchObject({ by: "bob", sandbox: { status: "asleep", snapshotId: "im-1" } })
    await alice.does((e) => e.sync)
    expect(alice.store.get("api")).toMatchObject({ status: "asleep", snapshotId: "im-1" })
  })

  test("what a plugin notes about the sandbox is shared; what it notes about this machine is not", async () => {
    const provider = account()
    const notes: SandboxPlugin = {
      id: "client",
      kind: "client",
      ready: (ctx) => {
        ctx.state.set({ device: "node-1" })
        ctx.local.set({ paired: true })
      },
    }
    const alice = await person("alice", provider, { plugins: [notes] })
    const bob = await person("bob", provider, { plugins: [notes] })
    await alice.does((e) => e.up("api"))
    await bob.does((e) => e.sync)
    expect(bob.store.plugin("api", "client").get()).toEqual({ device: "node-1" })
    expect(bob.store.local("api", "client").get()).toEqual({})
    expect(alice.store.local("api", "client").get()).toEqual({ paired: true })
    expect(provider.registry.get("sandbox/api")).not.toContain("paired")
    // Taking the registry's newer version keeps what is local.
    await bob.does((e) => e.sleep("api"))
    await alice.does((e) => e.sync)
    expect(alice.store.local("api", "client").get()).toEqual({ paired: true })
  })
})

// ---------------------------------------------------------------- one at a time

describe("two people at the same sandbox", () => {
  const holding = (provider: FakeProvider, name: string, lock: { by: string; what: string; secondsAgo: number }) =>
    provider.registry.set(`lock/${name}`, JSON.stringify({ id: "other", by: lock.by, host: "laptop", what: lock.what, at: Date.now() / 1000 - lock.secondsAgo }))

  test("tags are kept with the sandbox: what one sets, the other reads and adds to, asleep or awake", async () => {
    const provider = account()
    const alice = await person("alice", provider)
    const bob = await person("bob", provider)
    await alice.does((e) => e.up("api"))
    expect(await alice.does((e) => e.tag("api", { team: "search", ticket: "ENG-812" }, []))).toEqual({ team: "search", ticket: "ENG-812" })
    expect(entry(provider, "api")).toMatchObject({
      by: "alice",
      sandbox: { rev: 2, plugins: { core: { resources: { cpu: 2, memory_mb: 4096 } } } },
    })
    await alice.does((e) => e.sleep("api"))

    // Bob's machine never saw it: his change is made on the store's version, not over it.
    expect(await bob.does((e) => e.tag("api", { env: "dev" }, ["ticket"]))).toEqual({ env: "dev", team: "search" })
    expect(provider.running()).toHaveLength(0)
    await alice.does((e) => e.sync)
    expect(alice.store.get("api")!.plugins.core!.tags).toEqual({ env: "dev", team: "search" })
    expect(alice.store.get("api")!.plugins.core!.resources).toEqual({ cpu: 2, memory_mb: 4096 })
    expect(alice.store.get("api")).toMatchObject({ status: "asleep", owner: "alice" })

    const many = Object.fromEntries(Array.from({ length: 49 }, (_, i) => [`k${i}`, ""]))
    expect(await bob.refused((e) => e.tag("api", many, []))).toBe("api would have 51 tags; a sandbox has 50 at most")
    expect(await bob.refused((e) => e.tag("nope", { a: "b" }, []))).toBe("no sandbox named nope")
  })

  test("while one is changing it, the other is told who and what, and nothing happens", async () => {
    const provider = account()
    const alice = await person("alice", provider)
    const bob = await person("bob", provider)
    await alice.does((e) => e.up("api"))
    await alice.does((e) => e.sleep("api"))
    holding(provider, "api", { by: "alice", what: "waking", secondsAgo: 12 })
    expect(await bob.refused((e) => e.up("api"))).toBe("api is busy: alice is waking it (for 12s now, on laptop). Try again shortly")
    expect(await bob.refused((e) => e.rm("api", { force: true }))).toContain("api is busy: alice is waking it")
    expect(provider.running()).toEqual([])
    // Alice's lock is still hers.
    expect(JSON.parse(provider.registry.get("lock/api")!)).toMatchObject({ by: "alice" })
  })

  test("a lock left behind by a command that died is taken over", async () => {
    const provider = account()
    const alice = await person("alice", provider)
    const bob = await person("bob", provider)
    await alice.does((e) => e.up("api"))
    await alice.does((e) => e.sleep("api"))
    holding(provider, "api", { by: "alice", what: "waking", secondsAgo: 3600 })
    await bob.does((e) => e.up("api"))
    expect(bob.store.get("api")!.status).toBe("awake")
    expect(provider.registry.has("lock/api")).toBe(false)
  })

  // Her laptop slept in the middle of `sbx sleep`; twenty minutes on, Bob's command took the
  // abandoned lock and is working in the sandbox when her command comes back to life.
  test("a command that was held up and lost its lock stops before it stops the instance", async () => {
    const provider = account()
    const takenOver: SandboxPlugin = { id: "nap", kind: "tool", beforeSleep: () => void holding(provider, "api", { by: "bob", what: "waking", secondsAgo: 30 }) }
    const alice = await person("alice", provider, { plugins: [takenOver] })
    await alice.does((e) => e.up("api"))
    const before = provider.registry.get("sandbox/api")
    expect(await alice.refused((e) => e.sleep("api"))).toContain("api: this command was held up for too long and lost its turn (bob is waking it now)")
    expect(provider.running()).toHaveLength(1)
    expect(provider.snapshots.size).toBe(0)
    // Bob's lock and the registry's entry are as he has them.
    expect(JSON.parse(provider.registry.get("lock/api")!)).toMatchObject({ by: "bob" })
    expect(provider.registry.get("sandbox/api")).toBe(before)
  })

  test("looking leaves a sandbox alone that someone is busy with, without a word", async () => {
    const provider = account()
    const alice = await person("alice", provider)
    const bob = await person("bob", provider)
    await alice.does((e) => e.up("api"))
    await alice.does((e) => e.up("web"))
    for (const id of ["sb-1", "sb-2"]) provider.exit(id) // both put themselves to sleep
    holding(provider, "api", { by: "alice", what: "putting to sleep", secondsAgo: 5 })
    said.length = 0
    await bob.does((e) => e.check)
    expect(statuses(bob.store)).toEqual({ api: "awake", web: "asleep" })
    expect(said.filter((line) => line.includes("api"))).toEqual([])
  })

  test("a command that fails still gives the sandbox back and publishes what it did", async () => {
    const provider = account()
    const alice = await person("alice", provider)
    await alice.does((e) => e.up("api"))
    provider.failing.snapshot = "the provider is having a bad day"
    expect(await alice.refused((e) => e.sleep("api"))).toBe("fake snapshot: the provider is having a bad day")
    expect(provider.registry.has("lock/api")).toBe(false)
    expect(entry(provider, "api")).toMatchObject({ sandbox: { status: "awake" } })
  })
})

// ---------------------------------------------------------------- names

describe("names", () => {
  test("a name another profile's shared sandbox has is taken", async () => {
    const provider = account()
    const alice = await person("alice", provider, { profile: "team" })
    const carol = await person("carol", provider, { profile: "other-repo" })
    await alice.does((e) => e.up("api"))
    expect(await carol.refused((e) => e.up("api"))).toBe("the name api is taken: profile team has a sandbox called that (alice's)")
    expect(provider.instances).toHaveLength(1)
    // And each profile only sees its own.
    await carol.does((e) => e.sync)
    expect(carol.store.all()).toEqual([])
  })

  test("a command that is refused for a name leaves the registry as it was", async () => {
    const provider = account()
    const alice = await person("alice", provider, { profile: "team" })
    const carol = await person("carol", provider, { profile: "other-repo" })
    await alice.does((e) => e.up("api"))
    const before = provider.registry.get("sandbox/api")
    // Another profile's sandbox: not hers to remove, sleep or wake.
    for (const command of [(e: Engine) => e.rm("api", { force: true }), (e: Engine) => e.sleep("api"), (e: Engine) => e.up("api")]) {
      expect(await carol.refused(command)).toContain("the name api is taken")
    }
    // A name nobody has.
    expect(await carol.refused((e) => e.rm("ghost"))).toBe("no sandbox named ghost")
    expect([...provider.registry.keys()]).toEqual(["sandbox/api"])
    expect(provider.registry.get("sandbox/api")).toBe(before)
  })

  test("a shared sandbox with the name of one of your own is not shown, and that is said", async () => {
    const provider = account()
    const alice = await person("alice", provider)
    await alice.does((e) => e.up("api"))
    const store: Store = new state.Store(":memory:")
    store.create("api", "personal", null, null, "/work/work")
    const bob = await person("bob", provider, { store })
    await bob.does((e) => e.sync)
    expect(bob.store.get("api")!.profile).toBe("personal")
    expect(said).toContain("warning: team has a shared sandbox called api, and so does your profile personal; the shared one is not shown")
  })
})

// ---------------------------------------------------------------- becoming shared, and the registry's limits

describe("the registry", () => {
  test("sandboxes a profile had before it was shared are published the first time it is read", async () => {
    const provider = account()
    const store: Store = new state.Store(":memory:")
    const before = await person("alice", provider, { shared: false, store })
    await before.does((e) => e.up("old"))
    await before.does((e) => e.sleep("old"))
    expect([...provider.registry.keys()]).toEqual([])

    const alice = await person("alice", provider, { store })
    await alice.does((e) => e.sync)
    expect(said).toContain("old is now shared with everyone who uses profile team")
    expect(entry(provider, "old")).toMatchObject({ sandbox: { status: "asleep", snapshotId: "im-1", rev: 1 } })
    const bob = await person("bob", provider)
    await bob.does((e) => e.up("old"))
    expect(provider.requests.at(-1)!.image).toEqual({ snapshot: "im-1" })
  })

  test("doctor says that a profile is shared, and what is shared with it", async () => {
    const provider = account()
    const alice = await person("alice", provider)
    const findings = await alice.does((e) => e.doctor)
    expect(findings.map((f) => f.label)).toContain("shared: its sandboxes are kept in fake registry. Everyone who uses the profile sees them, and acts with the credentials of Fake fake")
    const alone = await person("alice", provider, { shared: false })
    expect((await alone.does((e) => e.doctor)).some((f) => f.label.startsWith("shared"))).toBe(false)
  })

  test("a profile that isn't shared never touches it", async () => {
    const provider = account()
    const alice = await person("alice", provider, { shared: false })
    await alice.does((e) => e.up("api"))
    await alice.does((e) => e.sleep("api"))
    await alice.does((e) => e.check)
    expect([...provider.registry.keys()]).toEqual([])
  })

  test("any provider can be shared: the store is the state provider's, not the provider's", async () => {
    const provider = fakeProvider({ capabilities: ["snapshots"] })
    const alice = await person("alice", provider)
    const bob = await person("bob", provider)
    await alice.does((e) => e.up("api"))
    await bob.does((e) => e.sync)
    expect(bob.store.get("api")).toMatchObject({ owner: "alice", status: "awake" })
  })

  test("this machine notes when it last read them, and only when it did", async () => {
    const provider = account()
    const alice = await person("alice", provider)
    const bob = await person("bob", provider)
    await alice.does((e) => e.up("api"))
    expect(bob.store.syncedAt("team")).toBeNull()
    provider.failing.registry = "no network"
    await bob.does((e) => e.sync)
    expect(bob.store.syncedAt("team")).toBeNull()
    provider.failing.registry = undefined
    await bob.does((e) => e.sync)
    expect(bob.store.syncedAt("team")).toBeGreaterThan(0)
    expect(bob.store.syncedAt("other")).toBeNull()
  })

  test("when it can't be reached, listing goes by what this machine last saw, and changing things waits", async () => {
    const provider = account()
    const alice = await person("alice", provider)
    await alice.does((e) => e.up("api"))
    provider.failing.registry = "no network"
    await alice.does((e) => e.sync)
    expect(said).toContain("warning: couldn't read team's shared sandboxes (fake registry: no network); going by what this machine last saw")
    expect(alice.store.get("api")!.status).toBe("awake")
    expect(await alice.refused((e) => e.sleep("api"))).toBe("fake registry: no network")
    expect(provider.running()).toHaveLength(1)
  })

  test("an entry the store dropped is put back from a machine that has it: only a removal forgets a sandbox", async () => {
    const provider = account()
    const alice = await person("alice", provider)
    await alice.does((e) => e.up("api"))
    await alice.does((e) => e.sleep("api"))
    await alice.does((e) => e.sync)
    // Nobody read or wrote it for longer than the store keeps entries.
    provider.registry.clear()
    await alice.does((e) => e.sync)
    expect(said).toContain("api was missing from fake registry; put back from this machine's copy")
    expect(alice.store.get("api")).toMatchObject({ status: "asleep", snapshotId: "im-1" })
    expect(entry(provider, "api")).toMatchObject({ sandbox: { status: "asleep", snapshotId: "im-1" } })
  })

  test("a command that changes nothing writes nothing", async () => {
    const provider = account()
    const alice = await person("alice", provider)
    const bob = await person("bob", provider)
    await alice.does((e) => e.up("api"))
    const before = provider.registry.get("sandbox/api")
    // Looking finds it running; a second `up` finds it awake; someone else looks at it.
    await alice.does((e) => e.check)
    await alice.does((e) => e.up("api"))
    await bob.does((e) => e.up("api"))
    expect(provider.registry.get("sandbox/api")).toBe(before)
    expect(entry(provider, "api")).toMatchObject({ by: "alice", sandbox: { rev: 1 } })
  })

  test("the newer copy wins when an older one was published again", async () => {
    const provider = account()
    const alice = await person("alice", provider)
    const bob = await person("bob", provider)
    await alice.does((e) => e.up("api"))
    await bob.does((e) => e.sync) // bob has it awake, at revision 1
    await alice.does((e) => e.sleep("api")) // revision 2, which bob never saw
    // The store drops it; bob comes back first and puts back what he has.
    provider.registry.clear()
    await bob.does((e) => e.sync)
    expect(entry(provider, "api")).toMatchObject({ sandbox: { status: "awake" } })
    // Alice's copy is the later one, and it replaces his.
    await alice.does((e) => e.sync)
    expect(entry(provider, "api")).toMatchObject({ by: "alice", sandbox: { status: "asleep", snapshotId: "im-1" } })
    await bob.does((e) => e.sync)
    expect(bob.store.get("api")).toMatchObject({ status: "asleep", snapshotId: "im-1" })
  })

  test("entries nobody wrote for days are written again when read, so the store keeps them", async () => {
    const provider = account()
    const alice = await person("alice", provider)
    await alice.does((e) => e.up("api"))
    const old = entry(provider, "api")!
    provider.registry.set("sandbox/api", JSON.stringify({ ...old, at: old.at - 3 * 86_400 }))
    await alice.does((e) => e.sync)
    expect(entry(provider, "api")!.at).toBeGreaterThan(old.at - 60)
    expect(entry(provider, "api")!.sandbox.rev).toBe(old.sandbox.rev)
  })

  describe("writing many old entries again", () => {
    const DAY = 86_400
    /** A store with `count` sandboxes nobody touched for three days, and a machine that has none of them. */
    const oldOnes = async (count: number) => {
      const provider = account()
      const alice = await person("alice", provider)
      await alice.does((e) => e.up("api"))
      await alice.does((e) => e.sleep("api"))
      const one = entry(provider, "api")!
      provider.registry.clear()
      said = []
      const names = Array.from({ length: count }, (_, i) => `box-${String(i).padStart(3, "0")}`)
      const at = Date.now() / 1000 - 3 * DAY
      for (const name of names) provider.registry.set(`sandbox/${name}`, JSON.stringify({ ...one, at, sandbox: { ...one.sandbox, name } }))
      const renewed = () => names.filter((name) => (entry(provider, name)?.at ?? 0) > at + DAY)
      return { provider, names, renewed, at }
    }
    const withState = (provider: FakeProvider, more: Partial<StateProvider>) => person("bob", { ...provider, state: { ...provider.state, ...more } })

    test("goes side by side, some at a time, and the oldest first: the rest is for the next read", async () => {
      const { provider, names, renewed } = await oldOnes(60)
      let now = 0, most = 0
      const bob = await withState(provider, {
        put: async (...args) => {
          most = Math.max(most, ++now)
          await Bun.sleep(2)
          now--
          return provider.state.put(...args)
        },
      })
      const oldest = names[59]!
      provider.registry.set(`sandbox/${oldest}`, JSON.stringify({ ...entry(provider, oldest)!, at: Date.now() / 1000 - 5 * DAY }))
      await bob.does((e) => e.sync)
      expect(bob.store.all()).toHaveLength(60)
      expect(renewed()).toHaveLength(32)
      expect(renewed()).toContain(oldest)
      expect(most).toBe(8)
      await bob.does((e) => e.sync)
      expect(renewed()).toEqual(names)
      expect(said).toEqual([])
    })

    test("leaves what a teammate removed or changed since they were read", async () => {
      const { provider, names, renewed } = await oldOnes(20)
      const [removed, woken] = [names[6]!, names[7]!]
      const theirs = JSON.stringify({ ...entry(provider, woken)!, by: "carol", at: Date.now() / 1000, sandbox: { ...entry(provider, woken)!.sandbox, status: "awake", instanceId: "sb-9", rev: 9 } })
      let first = true
      const bob = await withState(provider, {
        put: async (...args) => {
          if (first) {
            first = false
            provider.registry.set(`gone/${removed}`, JSON.stringify({ by: "carol", at: Date.now() / 1000 }))
            provider.registry.delete(`sandbox/${removed}`)
            provider.registry.set(`sandbox/${woken}`, theirs)
          }
          return provider.state.put(...args)
        },
      })
      await bob.does((e) => e.sync)
      expect(provider.registry.has(`sandbox/${removed}`)).toBe(false)
      expect(provider.registry.get(`sandbox/${woken}`)).toBe(theirs)
      expect(entry(provider, names[0]!)!.at).toBeGreaterThan(Date.now() / 1000 - 60)
      await bob.does((e) => e.sync)
      expect(renewed()).toEqual(names.filter((name) => name !== removed))
      expect(bob.store.get(removed)).toBeNull()
      expect(bob.store.get(woken)).toMatchObject({ status: "awake", instanceId: "sb-9" })
    })

    test("a store that passes the condition over still has them written again", async () => {
      const { provider, names, renewed } = await oldOnes(20)
      const bob = await withState(provider, { put: (key, value, options) => provider.state.put(key, value, options?.ifAbsent ? { ifAbsent: true } : undefined) })
      await bob.does((e) => e.sync)
      expect(renewed()).toEqual(names)
    })

    test("a store that refuses in the middle is asked no more, and every sandbox is listed", async () => {
      const { provider, names, renewed } = await oldOnes(100)
      let asked = 0
      const refusing = async (...args: Parameters<StateProvider["put"]>) => {
        if (++asked > 10) {
          await Bun.sleep(1)
          throw new Error("ThrottlingException")
        }
        return provider.state.put(...args)
      }
      const bob = await withState(provider, { put: refusing })
      await bob.does((e) => e.sync)
      expect(bob.store.all().map((s) => s.name).sort()).toEqual(names)
      expect(bob.store.syncedAt("team")).toBeGreaterThan(0)
      expect(asked).toBeLessThanOrEqual(10 + 8)
      expect(renewed()).toHaveLength(10)
      expect(said).toEqual([])
      // The next look goes on with the rest.
      asked = -1000
      for (let i = 0; i < 3; i++) await bob.does((e) => e.sync)
      expect(renewed()).toEqual(names)
    })

    test("old notes of removals go side by side; one written anew since is left, and a refusal is nobody's trouble", async () => {
      const { provider } = await oldOnes(0)
      const old = JSON.stringify({ by: "carol", at: Date.now() / 1000 - 31 * DAY })
      const fresh = JSON.stringify({ by: "carol", at: Date.now() / 1000 })
      for (let i = 0; i < 20; i++) provider.registry.set(`gone/box-${i}`, old)
      let now = 0, most = 0, refuse = true
      const bob = await withState(provider, {
        transactWrite: async (ops) => {
          most = Math.max(most, ++now)
          provider.registry.set("gone/box-19", fresh)
          await Bun.sleep(2)
          now--
          if (refuse) throw new Error("ThrottlingException")
          for (const op of ops) {
            if (op.op !== "delete" || provider.registry.get(op.key) !== op.ifValueEquals) return false
            provider.registry.delete(op.key)
          }
          return true
        },
      })
      await bob.does((e) => e.sync)
      expect(said).toEqual([])
      expect(provider.registry.size).toBe(20)
      refuse = false
      provider.registry.set("gone/box-19", old)
      await bob.does((e) => e.sync)
      expect(most).toBe(8)
      expect([...provider.registry]).toEqual([["gone/box-19", fresh]])
    })
  })

  test("flush publishes during exclusive, settled skips duplicate put, and release skips redundant lock get", async () => {
    const { makeSharing } = await import("../src/core/shared.ts")
    const provider = account()
    const kvCalls: string[] = []
    const store = new state.Store(":memory:")
    const kept: StateProvider = {
      ...provider.state,
      list: (prefix) => (kvCalls.push(`list:${prefix}`), provider.state.list(prefix)),
      get: (key) => (kvCalls.push(`get:${key}`), provider.state.get(key)),
      put: (key, value, opts) => (kvCalls.push(`put:${key}`), provider.state.put(key, value, opts)),
      delete: (key) => (kvCalls.push(`delete:${key}`), provider.state.delete(key)),
    }
    const profile = { name: "team", base: "mine", dir: EMPTY_DIR, provider: provider.definition, plugins: [], settings: SETTINGS, state: kept, shared: true, source: "" }
    const sharing = makeSharing(kept, store, profile)
    process.env.SBX_USER = "alice"

    await Effect.runPromise(
      sharing.exclusive(
        "api",
        "waking",
        Effect.gen(function* () {
          store.create("api", "team", null, null, "/work/app", { owner: "alice" })
          store.update("api", { status: "awake", instanceId: "sb-1" })
          yield* sharing.flush("api")
          expect(entry(provider, "api")).toMatchObject({ sandbox: { rev: 1, status: "awake" } })
        }),
      ),
    )

    // Expect only ONE put:sandbox/api (no duplicate in settled) and ZERO redundant get:lock/api
    // in flush/settled/release because acquire verified the lock <30s ago.
    expect(kvCalls.filter((c) => c === "put:sandbox/api")).toHaveLength(1)
    expect(kvCalls.filter((c) => c === "get:lock/api")).toHaveLength(0)
    expect(kvCalls.filter((c) => c === "delete:lock/api")).toHaveLength(1)
    expect(provider.registry.has("lock/api")).toBe(false)
  })

  test("flush re-verifies lock after 30s and concurrent in-process request scopes do not bypass each other's lock", async () => {
    const { store, kvCalls, sharing } = makeCountingSharing()
    let perfMs = 1_000
    const nowSpy = spyOn(performance, "now").mockImplementation(() => perfMs)
    try {
      await runWithServedContext({ served: true, user: "alice" }, () =>
        Effect.runPromise(sharing.exclusive("slow", "waking", Effect.gen(function* () {
          store.create("slow", "team", null, null, "/work/app", { owner: "alice" })
          perfMs += 35_000
          yield* sharing.flush("slow")
        }))),
      )
      expect(kvCalls.filter((c) => c === "get:lock/slow")).toHaveLength(1)
    } finally {
      nowSpy.mockRestore()
    }

    await holdExclusive(sharing, "contended", "alice", async () => {
      const reqBExit = await runWithServedContext({ served: true, user: "bob" }, () => Effect.runPromiseExit(sharing.exclusive("contended", "waking", Effect.succeed("nope"))))
      expect(Exit.isFailure(reqBExit)).toBe(true)
      if (Exit.isFailure(reqBExit)) expect((Cause.squash(reqBExit.cause) as Error).message).toContain("contended is busy: alice is waking it")
    })
  })

  test("C3: publish records exact written payload so post-flush mutation publishes in settled(), and pull() skips sandboxes inside exclusive()", async () => {
    const { provider, store, sharing } = makeCountingSharing()
    await runWithServedContext({ served: true, user: "alice" }, () =>
      Effect.runPromise(sharing.exclusive("c3box", "waking", Effect.gen(function* () {
        store.create("c3box", "team", null, null, "/work/app", { owner: "alice" })
        store.update("c3box", { status: "awake", instanceId: "sb-1" })
        yield* sharing.flush("c3box")
        store.update("c3box", { snapshotId: "im-c3" })
      }))),
    )
    expect(entry(provider, "c3box")).toMatchObject({ sandbox: { rev: 2, snapshotId: "im-c3" } })

    await holdExclusive(sharing, "c3box", "alice", async () => {
      provider.registry.set("sandbox/c3box", JSON.stringify({ v: 1, by: "bob", at: Date.now() / 1000, sandbox: { ...store.get("c3box")!, rev: 99, snapshotId: "im-stale-overwrite" } }))
      await runWithServedContext({ served: true, user: "bob" }, () => Effect.runPromise(sharing.pull))
      expect(store.get("c3box")!.snapshotId).toBe("im-c3")
    })
  })
})

// ---------------------------------------------------------------- scheduled wakes (src/core/wake.ts)

describe("a scheduled wake", () => {
  const T0 = Date.parse("2026-12-07T07:00:00Z") / 1000
  const clock = (iso: string) => spyOn(Date, "now").mockReturnValue(Date.parse(iso))
  /** Alice makes a sandbox, gives it a schedule at 07:00 UTC on a Monday, and puts it to sleep. */
  const scheduled = async (change: { cron?: string; tz?: string; at?: number }) => {
    const provider = account()
    const alice = await person("alice", provider)
    await alice.does((e) => e.up("api"))
    const now = clock("2026-12-07T07:00:00Z")
    await alice.does((e) => e.schedule("api", change))
    now.mockRestore()
    await alice.does((e) => e.sleep("api"))
    // Whatever runs `sbx wake --due`: a machine of its own, that never saw the sandbox.
    const cron = await person("cron", provider)
    return { provider, alice, cron }
  }
  const at = (iso: string) => Date.parse(iso) / 1000

  test("is kept with the sandbox, where everyone who uses the profile reads it", async () => {
    const { provider, alice } = await scheduled({ cron: "0 8 * * 1-5", tz: "UTC" })
    const bob = await person("bob", provider)
    await bob.does((e) => e.sync)
    expect(bob.store.get("api")!.plugins.core!.wake).toEqual({ cron: "0 8 * * 1-5", tz: "UTC", by: "alice", since: T0 })
    // Taken away again, for everyone.
    expect(await bob.does((e) => e.schedule("api", null))).toBeNull()
    await alice.does((e) => e.sync)
    expect(alice.store.get("api")!.plugins.core!.wake).toBeNull()
    expect(await alice.refused((e) => e.schedule("nope", { cron: "0 8 * * *" }))).toBe("no sandbox named nope")
  })

  test("wakes it when its time has come, once, from the snapshot it left, as its maker's sandbox", async () => {
    const { provider, alice, cron } = await scheduled({ cron: "0 8 * * 1-5", tz: "UTC" })
    expect(await cron.does((e) => e.wakeDue(at("2026-12-07T07:59:30Z")))).toEqual([])
    expect(provider.running()).toHaveLength(0)

    expect(await cron.does((e) => e.wakeDue(at("2026-12-07T08:00:10Z")))).toEqual([{ sandbox: "api", outcome: "woken" }])
    expect(provider.requests.at(-1)!.image).toEqual({ snapshot: "im-1" })
    expect(entry(provider, "api")).toMatchObject({ by: "cron", sandbox: { status: "awake", owner: "alice" } })
    expect(said).toContain("api: woken, as scheduled")

    // The next minute, and the next person to look: nothing more to do.
    expect(await cron.does((e) => e.wakeDue(at("2026-12-07T08:01:10Z")))).toEqual([])
    expect(provider.instances).toHaveLength(2)
    await alice.does((e) => e.sync)
    expect(alice.store.get("api")).toMatchObject({ status: "awake" })
    // And the day after, again.
    await alice.does((e) => e.sleep("api"))
    expect(await cron.does((e) => e.wakeDue(at("2026-12-08T08:00:40Z")))).toEqual([{ sandbox: "api", outcome: "woken" }])
  })

  test("a single time is forgotten once it has happened", async () => {
    const { alice, cron } = await scheduled({ at: at("2026-12-07T07:30:00Z") })
    expect(await cron.does((e) => e.wakeDue(at("2026-12-07T07:30:20Z")))).toEqual([{ sandbox: "api", outcome: "woken" }])
    await alice.does((e) => e.sync)
    expect(alice.store.get("api")!.plugins.core!.wake).toBeNull()
  })

  test("one that is awake already is left as it is", async () => {
    const { provider, alice, cron } = await scheduled({ cron: "0 8 * * 1-5", tz: "UTC" })
    await alice.does((e) => e.up("api"))
    expect(await cron.does((e) => e.wakeDue(at("2026-12-07T08:00:10Z")))).toEqual([{ sandbox: "api", outcome: "awake" }])
    expect(provider.instances).toHaveLength(2)
    expect(await cron.does((e) => e.wakeDue(at("2026-12-07T08:01:10Z")))).toEqual([])
  })

  test("a wake that fails is tried once and said, not tried again every minute", async () => {
    const { provider, alice, cron } = await scheduled({ cron: "0 8 * * 1-5", tz: "UTC" })
    provider.exec = () => ({ stdout: "failed: no disk\n" })
    const [outcome] = await cron.does((e) => e.wakeDue(at("2026-12-07T08:00:10Z")))
    expect(outcome).toMatchObject({ sandbox: "api", outcome: "failed" })
    expect(outcome!.error).toContain("boot failed: no disk")
    expect(await cron.does((e) => e.wakeDue(at("2026-12-07T08:01:10Z")))).toEqual([])
    await alice.does((e) => e.sync)
    expect((alice.store.get("api")!.plugins.core!.wake as { error: string }).error).toContain("boot failed: no disk")
  })

  test("someone else is changing it right then: looked at again the next minute", async () => {
    const { provider, cron } = await scheduled({ cron: "0 8 * * 1-5", tz: "UTC" })
    provider.registry.set("lock/api", JSON.stringify({ id: "x", by: "bob", host: "elsewhere", pid: 1, what: "removing", at: Date.now() / 1000 }))
    expect(await cron.does((e) => e.wakeDue(at("2026-12-07T08:00:10Z")))).toEqual([{ sandbox: "api", outcome: "busy" }])
    provider.registry.delete("lock/api")
    expect(await cron.does((e) => e.wakeDue(at("2026-12-07T08:01:10Z")))).toEqual([{ sandbox: "api", outcome: "woken" }])
  })

  test("each run is noted where everyone can read it, with the last things any run did", async () => {
    const { provider, alice, cron } = await scheduled({ cron: "0 8 * * 1-5", tz: "UTC" })
    await cron.does((e) => e.wakeDue(at("2026-12-07T07:59:00Z")))
    expect(await alice.does((e) => e.lastRun)).toMatchObject({ at: at("2026-12-07T07:59:00Z"), by: "cron", outcomes: [], recent: [] })
    await cron.does((e) => e.wakeDue(at("2026-12-07T08:00:10Z")))
    await cron.does((e) => e.wakeDue(at("2026-12-07T08:01:10Z")))
    expect(await alice.does((e) => e.lastRun)).toMatchObject({ at: at("2026-12-07T08:01:10Z"), outcomes: [], recent: [{ sandbox: "api", outcome: "woken", at: at("2026-12-07T08:00:10Z") }] })
    expect([...provider.registry.keys()].sort()).toEqual(["cron/team/fake", "sandbox/api"])
    // Nobody's list of sandboxes is disturbed by the note.
    await alice.does((e) => e.sync)
    expect(statuses(alice.store)).toEqual({ api: "awake" })
  })

  test("a run that cannot read the sandboxes fails: it does not find nothing due", async () => {
    const { provider, cron } = await scheduled({ cron: "0 8 * * 1-5", tz: "UTC" })
    provider.failing.registry = "the table is away"
    expect(await cron.refused((e) => e.wakeDue(at("2026-12-07T08:00:10Z")))).toContain("the table is away")
  })
})

describe("a scheduled wake on a control plane", () => {
  test("a person who signed in gives a sandbox a schedule; each maker's run wakes only theirs, as them", async () => {
    const provider = account()
    const seen: string[] = []
    const watching: SandboxPlugin = { id: "watching", kind: "client", guest: () => (seen.push(`guest as ${process.env.SBX_USER}`), {}) }
    process.env.SBX_SERVED = "1"
    try {
      const alice = await person("alice", provider, { plugins: [watching] })
      const bob = await person("bob", provider, { plugins: [watching] })
      await alice.does((e) => e.up("api"))
      await bob.does((e) => e.up("web"))
      const now = spyOn(Date, "now").mockReturnValue(Date.parse("2026-12-07T07:00:00Z"))
      // What `sbx wake NAME --cron ... --tz ...` and `--off` do, for someone signed in to the control plane.
      await alice.does((e) => e.schedule("api", { cron: "0 8 * * *", tz: "America/Los_Angeles" }))
      expect(await bob.does((e) => e.schedule("web", { cron: "0 8 * * *", tz: "UTC" }))).toMatchObject({ cron: "0 8 * * *", tz: "UTC", by: "bob" })
      expect(await bob.does((e) => e.schedule("web", null))).toBeNull()
      await bob.does((e) => e.schedule("web", { cron: "0 8 * * *", tz: "UTC" }))
      now.mockRestore()
      await alice.does((e) => e.sleep("api"))
      await bob.does((e) => e.sleep("web"))
      seen.length = 0
      // The control plane's run for bob, as bob (control/server.ts).
      const forBob = await person("bob", provider, { plugins: [watching] })
      expect(await forBob.does((e) => e.wakeDue(Date.parse("2026-12-07T08:00:10Z") / 1000, (s) => s.owner === "bob"))).toEqual([{ sandbox: "web", outcome: "woken" }])
      expect(seen).toEqual(["guest as bob"])
      expect(entry(provider, "web")).toMatchObject({ by: "bob", sandbox: { status: "awake", owner: "bob" } })
      expect(entry(provider, "api")).toMatchObject({ sandbox: { status: "asleep", owner: "alice" } })
      expect(await forBob.does((e) => e.lastRun)).toMatchObject({ by: "bob", outcomes: [{ sandbox: "web", outcome: "woken" }] })
    } finally {
      delete process.env.SBX_SERVED
    }
  })
})

describe("a scheduled wake, and whoever runs it", () => {
  test("adds nothing of its own to the sandbox: no hook that introduces a machine or its person runs", async () => {
    const provider = account()
    const seen: string[] = []
    const watching: SandboxPlugin = {
      id: "watching",
      kind: "client",
      guest: () => (seen.push(`guest as ${process.env.SBX_USER}`), {}),
      bootEvent: (_ctx, _instance, event) => void seen.push(`event ${event}`),
      ready: () => void seen.push(`ready as ${process.env.SBX_USER}`),
      afterBoot: () => void seen.push("after boot"),
    }
    const alice = await person("alice", provider, { plugins: [watching] })
    await alice.does((e) => e.up("api"))
    expect([...seen].sort()).toEqual(["after boot", "event created", "guest as alice", "ready as alice"])
    const now = spyOn(Date, "now").mockReturnValue(Date.parse("2026-12-07T07:00:00Z"))
    await alice.does((e) => e.schedule("api", { cron: "0 8 * * *", tz: "UTC" }))
    now.mockRestore()
    await alice.does((e) => e.sleep("api"))
    seen.length = 0
    const cron = await person("cron", provider, { plugins: [watching] })
    expect(await cron.does((e) => e.wakeDue(Date.parse("2026-12-07T08:00:10Z") / 1000))).toEqual([{ sandbox: "api", outcome: "woken" }])
    // What makes the sandbox what it is still runs; what would introduce this machine does not.
    expect(seen).toEqual(["guest as cron", "after boot"])
  })
})

describe("KV round-trip optimizations", () => {
  test("skips redundant delete:gone/<name> on updates, while deleting gone/<name> when recreating after rm", async () => {
    const { provider, store, kvCalls, sharing } = makeCountingSharing()
    process.env.SBX_USER = "alice"
    await Effect.runPromise(sharing.exclusive("optbox", "making", Effect.sync(() => { store.create("optbox", "team", null, null, "/work/app", { owner: "alice" }); store.update("optbox", { status: "awake", instanceId: "sb-1" }) })))
    expect(kvCalls).toContain("delete:gone/optbox")

    kvCalls.length = 0
    await Effect.runPromise(sharing.exclusive("optbox", "sleeping", Effect.gen(function* () { yield* sharing.refresh("optbox"); store.update("optbox", { status: "asleep", instanceId: null, snapshotId: "im-1" }) })))
    expect(kvCalls.filter((c) => c === "delete:gone/optbox")).toHaveLength(0)
    expect(kvCalls.filter((c) => c === "get:sandbox/optbox")).toHaveLength(1)

    await Effect.runPromise(sharing.exclusive("optbox", "removing", Effect.sync(() => { store.delete("optbox") })))
    expect(provider.registry.has("gone/optbox")).toBe(true)

    kvCalls.length = 0
    await Effect.runPromise(sharing.exclusive("optbox", "making", Effect.sync(() => { store.create("optbox", "team", null, null, "/work/app", { owner: "alice" }); store.update("optbox", { status: "awake", instanceId: "sb-2" }) })))
    expect(kvCalls).toContain("delete:gone/optbox")
    expect(provider.registry.has("gone/optbox")).toBe(false)
  })

  test("transactional StateProvider collapses publish+unlock and retract+unlock into 1 transactWrite, and fails cleanly when lock is stolen", async () => {
    const { provider, store, kvCalls, sharing } = makeCountingSharing({ transactional: true })
    process.env.SBX_USER = "alice"

    await Effect.runPromise(sharing.exclusive("txbox", "waking", Effect.sync(() => { store.create("txbox", "team", null, null, "/work/app", { owner: "alice" }); store.update("txbox", { status: "awake", instanceId: "sb-1" }) })))
    expect(kvCalls.filter((c) => c.startsWith("tx:"))).toEqual(["tx:put:sandbox/txbox,delete:gone/txbox,delete:lock/txbox"])
    expect(kvCalls.filter((c) => c === "delete:lock/txbox")).toHaveLength(0)
    expect(store.get("txbox")!.rev).toBe(1)

    kvCalls.length = 0
    await Effect.runPromise(sharing.exclusive("txbox", "removing", Effect.sync(() => { store.delete("txbox") })))
    expect(kvCalls.filter((c) => c.startsWith("tx:"))).toEqual(["tx:put:gone/txbox,delete:sandbox/txbox,delete:lock/txbox"])
    expect([provider.registry.has("gone/txbox"), provider.registry.has("sandbox/txbox")]).toEqual([true, false])

    await Effect.runPromise(sharing.exclusive("txbox", "waking", Effect.sync(() => { store.create("txbox", "team", null, null, "/work/app", { owner: "alice" }); store.update("txbox", { status: "awake", instanceId: "sb-2" }) })))
    kvCalls.length = 0
    const stolenExit = await Effect.runPromiseExit(sharing.exclusive("txbox", "sleeping", Effect.sync(() => {
      provider.registry.set("lock/txbox", JSON.stringify({ id: "thief", by: "bob", host: "other", pid: 1, what: "stealing", at: Date.now() / 1000 }))
      store.update("txbox", { status: "asleep", instanceId: null })
    })))
    expect(Exit.isFailure(stolenExit)).toBe(true)
    if (Exit.isFailure(stolenExit)) expect((Cause.squash(stolenExit.cause) as Error).message).toContain("lost its turn (bob is stealing it now)")
    expect(store.get("txbox")!.rev).toBe(1)
    expect(JSON.parse(provider.registry.get("lock/txbox")!).id).toBe("thief")
  })

  test("a sandbox removed while the list is being read stays removed, and one changed keeps its change", async () => {
    for (const single of [false, true]) {
      const prev = process.env.SBX_STATE_SINGLE_WRITER
      if (single) process.env.SBX_STATE_SINGLE_WRITER = "1"
      try {
        const provider = fakeProvider()
        const state0 = provider.state
        // The list as a slow read gives it: what was there when it was asked for.
        let during: (() => Promise<void>) | undefined
        const slow: StateProvider = {
          ...state0,
          list: async (prefix) => {
            const listed = await state0.list(prefix)
            const work = during
            during = undefined
            await work?.()
            return listed
          },
        }
        const ada = await person("ada", { ...provider, state: slow })
        await ada.does((e) => e.up("gone"))
        await ada.does((e) => e.up("kept"))
        during = async () => {
          await ada.does((e) => e.rm("gone", { force: true }))
          await ada.does((e) => e.sleep("kept"))
        }
        await ada.does((e) => e.sync)
        expect(during).toBeUndefined()
        expect(ada.store.get("gone")).toBeNull()
        expect(ada.store.get("kept")!.status).toBe("asleep")
        // And it is not put back for everyone by the next look.
        await ada.does((e) => e.sync)
        expect(provider.registry.has("sandbox/gone")).toBe(false)
      } finally {
        if (prev === undefined) delete process.env.SBX_STATE_SINGLE_WRITER
        else process.env.SBX_STATE_SINGLE_WRITER = prev
      }
    }
  })

  test("SBX_STATE_SINGLE_WRITER=1 hydrates cold store once, skips lock & per-op refresh RTTs, and enforces in-memory mutual exclusion", async () => {
    const provider = account()
    const preSeeded = await person("alice", provider)
    await preSeeded.does((e) => e.up("existing"))
    await preSeeded.does((e) => e.sleep("existing"))

    const { store: coldStore, kvCalls, sharing } = makeCountingSharing({ provider })
    const prevEnv = process.env.SBX_STATE_SINGLE_WRITER
    process.env.SBX_STATE_SINGLE_WRITER = "1"
    try {
      await runWithServedContext({ served: true, user: "alice" }, () =>
        Effect.runPromise(sharing.exclusive("existing", "waking", Effect.sync(() => {
          expect(coldStore.get("existing")?.snapshotId).toBe("im-1")
          coldStore.update("existing", { status: "awake", instanceId: "sb-cold" })
        }))),
      )
      expect([kvCalls.filter((c) => c === "list:").length, kvCalls.filter((c) => c.includes("lock/")).length, kvCalls.filter((c) => c.startsWith("get:")).length, kvCalls.filter((c) => c === "put:sandbox/existing").length]).toEqual([1, 0, 0, 1])

      kvCalls.length = 0
      await runWithServedContext({ served: true, user: "alice" }, () =>
        Effect.runPromise(sharing.exclusive("existing", "snapshotting", Effect.gen(function* () { yield* sharing.refresh("existing"); coldStore.update("existing", { snapshotId: "im-2" }) }))),
      )
      expect(kvCalls).toEqual(["put:sandbox/existing"])

      await holdExclusive(sharing, "existing", "alice", async () => {
        const reqBExit = await runWithServedContext({ served: true, user: "bob" }, () => Effect.runPromiseExit(sharing.exclusive("existing", "sleeping", Effect.void)))
        expect(Exit.isFailure(reqBExit)).toBe(true)
        if (Exit.isFailure(reqBExit)) expect((Cause.squash(reqBExit.cause) as Error).message).toContain("existing is busy: alice is waking it")
      })
    } finally {
      if (prevEnv === undefined) delete process.env.SBX_STATE_SINGLE_WRITER
      else process.env.SBX_STATE_SINGLE_WRITER = prevEnv
    }
  })

  test("ensureHydrated completes for concurrent waiters even if initiating caller fiber is interrupted", async () => {
    const provider = account()
    const seed = await person("alice", provider)
    await seed.does((e) => e.up("concurrent"))
    const origList = provider.state.list.bind(provider.state)
    let releaseList!: () => void
    const listGate = new Promise<void>((r) => (releaseList = r))
    Object.assign(provider.state, {
      list: async (prefix: string) => {
        await listGate
        return origList(prefix)
      },
    })

    const { store: coldStore, sharing } = makeCountingSharing({ provider })
    const prevEnv = process.env.SBX_STATE_SINGLE_WRITER
    process.env.SBX_STATE_SINGLE_WRITER = "1"
    try {
      const f1 = Effect.runFork(sharing.refresh("concurrent"))
      const f2 = Effect.runFork(sharing.refresh("concurrent"))
      await Bun.sleep(10)
      await Effect.runPromise(Fiber.interrupt(f1))
      releaseList()
      const exit2 = await Effect.runPromise(Fiber.await(f2))
      expect(Exit.isSuccess(exit2)).toBe(true)
      expect(coldStore.get("concurrent")?.status).toBe("awake")
    } finally {
      if (prevEnv === undefined) delete process.env.SBX_STATE_SINGLE_WRITER
      else process.env.SBX_STATE_SINGLE_WRITER = prevEnv
    }
  })
})
