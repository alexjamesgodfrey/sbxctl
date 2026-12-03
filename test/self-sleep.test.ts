/**
 * Instances that stop by themselves, on a provider that snapshots an instance as it exits
 * (capability `snapshots.onExit`): a sandbox that put itself to sleep or ran into the lifetime
 * limit, and what the engine makes of it the next time it looks (`up`, `reap`, `sleep`, `rm`).
 * Also `sbx activity`. On the in-memory provider (test/fake-provider.ts).
 */
import { afterAll, afterEach, beforeEach, describe, expect, spyOn, test, type Mock } from "bun:test"
import { mkdirSync, mkdtempSync, realpathSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Cause, Clock, Duration, Effect, Exit } from "effect"
import type { Engine } from "../src/core/engine.ts"
import type { Activity, CoreSettings, SandboxPlugin } from "../src/core/plugin.ts"
import { SbxError } from "../src/core/provider.ts"
import type { Store } from "../src/core/state.ts"
import { ALL_CAPABILITIES, fakeProvider, WITH_EXIT_SNAPSHOTS, type FakeProvider } from "./fake-provider.ts"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-self-sleep-test-")))
process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")
const { makeEngine } = await import("../src/core/engine.ts")
const state = await import("../src/core/state.ts")
const EMPTY_DIR = join(TMP, "profile")
mkdirSync(EMPTY_DIR)
afterAll(() => rmSync(TMP, { recursive: true, force: true }))

/** Progress lines (`sbx: ...` on stderr), without the prefix. */
let said: string[] = []
let stderr: Mock<typeof process.stderr.write>
let log: Mock<typeof console.log>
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
})

/** The engine's waits, a thousand times shorter. */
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
const run = <A>(effect: Effect.Effect<A, SbxError>): Promise<A> => Effect.runPromise(effect.pipe(Effect.provideService(Clock.Clock, quick)))
const refused = async (effect: Effect.Effect<unknown, SbxError>): Promise<string> => {
  const exit = await Effect.runPromiseExit(effect.pipe(Effect.provideService(Clock.Clock, quick)))
  if (Exit.isSuccess(exit)) throw new Error("expected the command to be refused, but it went through")
  const error = Cause.squash(exit.cause)
  if (!(error instanceof SbxError)) throw error
  return error.message
}

const SETTINGS: CoreSettings = {
  cpu: 2, memoryMiB: 4096, timeoutHours: 24, idleMinutes: 30, keepSnapshots: 2,
  git: { name: "Test Person", email: "test@example.com" }, welcome: { enabled: true, prompt: "hello world" }, repos: [], repoPanes: {}, image: [], ports: [], preview: {},
}

/** An engine on a provider that snapshots instances as they exit (or, with `plain`, one that doesn't). */
const setup = async (plugins: ReadonlyArray<SandboxPlugin> = [], options: { plain?: boolean; settings?: Partial<CoreSettings> } = {}) => {
  const provider: FakeProvider = fakeProvider({ capabilities: options.plain ? ALL_CAPABILITIES : WITH_EXIT_SNAPSHOTS })
  const store: Store = new state.Store(":memory:")
  const engine: Engine = await Effect.runPromise(
    makeEngine({ name: "test", base: "test", dir: EMPTY_DIR, provider: provider.definition, plugins, settings: { ...SETTINGS, ...options.settings }, shared: false, source: "" }, store).pipe(Effect.provide(provider.layer)),
  )
  return { engine, provider, store }
}
const envOf = (provider: FakeProvider, sandbox = 0) => provider.instances[sandbox]!.files.get("/run/sbx/env")!.content
const rule = (answer: () => Activity): SandboxPlugin => ({ id: "rule", kind: "feature", activity: answer })

// ---------------------------------------------------------------- what the sandbox is told

describe("what the sandbox is told", () => {
  test("whether exiting leaves a snapshot, which is what lets it sleep by itself", async () => {
    const yes = await setup()
    await run(yes.engine.up("api"))
    expect(envOf(yes.provider)).toContain("SBX_EXIT_SNAPSHOT='1'\n")
    expect(yes.provider.instances[0]!.files.has("/run/sbx/sleep.sh")).toBe(true)

    const no = await setup([], { plain: true })
    await run(no.engine.up("api"))
    expect(envOf(no.provider)).toContain("SBX_EXIT_SNAPSHOT='0'\n")
  })
})

// ---------------------------------------------------------------- taking over the snapshot it left

describe("a sandbox that put itself to sleep", () => {
  test("the idle sweep takes over the snapshot it left and records the sandbox as asleep", async () => {
    const { engine, provider, store } = await setup([rule(() => "busy")])
    await run(engine.up("api"))
    const instance = store.get("api")!.instanceId!
    provider.exit(instance)
    // Nothing on the broker noticed yet.
    expect(store.get("api")).toMatchObject({ status: "awake", instanceId: instance, snapshotId: null })

    const before = Date.now() / 1000
    await run(engine.reap)
    const sandbox = store.get("api")!
    expect(sandbox).toMatchObject({ status: "asleep", instanceId: null, snapshotId: "im-1", snapshotHistory: [] })
    expect(sandbox.sleptAt).toBeGreaterThanOrEqual(before)
    expect(said).toContain("api went to sleep by itself (snapshot im-1)")
    // It was not stopped or snapshotted again from here.
    expect(provider.timeline.filter((line) => /^(snapshot|terminate|exec .*stop\.sh)/.test(line))).toEqual([])

    // A second sweep finds nothing to do.
    said.length = 0
    await run(engine.reap)
    expect(said).toEqual([])
  })

  test("the next wake starts from that snapshot", async () => {
    const { engine, provider, store } = await setup()
    await run(engine.up("api"))
    await run(engine.sleep("api")) // im-1, and the terminated instance's own exit snapshot im-2
    await run(engine.up("api"))
    provider.exit(store.get("api")!.instanceId!) // im-3

    // Straight to `up`, without a sweep in between.
    await run(engine.up("api"))
    expect(said).toContain("api went to sleep by itself (snapshot im-3)")
    expect(provider.requests.at(-1)!.image).toEqual({ snapshot: "im-3" })
    expect(store.get("api")).toMatchObject({ status: "awake", snapshotId: "im-3", snapshotHistory: ["im-1"] })
    expect(said).not.toContain("api: its instance stopped without leaving a snapshot; the last one is what it wakes from")
  })

  test("older snapshots are pruned as after any other sleep", async () => {
    const { engine, provider, store } = await setup([], { settings: { keepSnapshots: 2 } })
    for (let round = 0; round < 4; round++) {
      await run(engine.up("api"))
      provider.exit(store.get("api")!.instanceId!)
      await run(engine.sleep("api")) // `sbx sleep` on a sandbox whose instance is already gone takes its snapshot over too
    }
    const sandbox = store.get("api")!
    expect([sandbox.snapshotId, ...sandbox.snapshotHistory]).toEqual(["im-4", "im-3"])
    expect([...provider.snapshots].sort()).toEqual(["im-3", "im-4"])
    expect(provider.deletedSnapshots).toEqual(["im-1", "im-2"])
  })

  test("while the snapshot is still being written nothing changes, and waking waits for it", async () => {
    const { engine, provider, store } = await setup([rule(() => "busy")])
    await run(engine.up("api"))
    await run(engine.sleep("api"))
    await run(engine.up("api"))
    const instance = store.get("api")!.instanceId!
    provider.exit(instance)
    provider.failing.exitSnapshot = "not written yet"

    // Waking now would start from the older snapshot and lose the session: refuse instead.
    expect(await refused(engine.up("api"))).toBe("api's instance stopped and the snapshot it left isn't there yet (fake exit snapshot: not written yet); try again shortly")
    await run(engine.reap)
    expect(said).toContain("api: its instance stopped; the snapshot it left isn't there yet (fake exit snapshot: not written yet)")
    expect(store.get("api")).toMatchObject({ status: "awake", instanceId: instance, snapshotId: "im-1" })
    expect(provider.running()).toEqual([])

    delete provider.failing.exitSnapshot
    await run(engine.reap)
    expect(store.get("api")).toMatchObject({ status: "asleep", instanceId: null, snapshotId: "im-3", snapshotHistory: ["im-1"] })
  })

  test("an instance that crashed left nothing: the previous snapshot is what there is, and the engine says so", async () => {
    const { engine, provider, store } = await setup([rule(() => "busy")])
    await run(engine.up("api"))
    await run(engine.sleep("api"))
    await run(engine.up("api"))
    provider.kill(store.get("api")!.instanceId!)
    await run(engine.reap)
    expect(store.get("api")).toMatchObject({ status: "asleep", instanceId: null, snapshotId: "im-1" })
    expect(said).toContain("api: its instance stopped without leaving a snapshot (it left none); the last one is what it wakes from")
  })

  test("on a provider that doesn't snapshot on exit, a stopped instance is never asked for one", async () => {
    const { engine, provider, store } = await setup([rule(() => "busy")], { plain: true })
    await run(engine.up("api"))
    provider.exit(store.get("api")!.instanceId!)
    provider.failing.exitSnapshot = "must not be asked"
    await run(engine.reap)
    expect(store.get("api")).toMatchObject({ status: "crashed", instanceId: null, snapshotId: null })
    expect(said).toContain("api: its instance stopped without leaving a snapshot; there is none to wake from")
  })

  test("it sleeps itself while the broker is putting it to sleep: either snapshot will do", async () => {
    const { engine, provider, store } = await setup()
    await run(engine.up("api"))
    const instance = store.get("api")!.instanceId!
    // The broker's stop steps return, and the instance is gone before the snapshot can be taken.
    provider.exec = (command) => {
      if (command.includes("/run/sbx/stop.sh")) provider.exit(instance)
    }
    await run(engine.sleep("api"))
    expect(store.get("api")).toMatchObject({ status: "asleep", instanceId: null, snapshotId: "im-1" })
    expect(said).toContain("api went to sleep by itself (snapshot im-1)")
  })

  test("a snapshot that fails on an instance that still runs is still an error", async () => {
    const { engine, provider, store } = await setup()
    await run(engine.up("api"))
    provider.failing.snapshot = "the provider is having a bad day"
    expect(await refused(engine.sleep("api"))).toBe("fake snapshot: the provider is having a bad day")
    expect(store.get("api")!.status).toBe("awake")
  })
})

// ---------------------------------------------------------------- snapshots nobody needs

describe("the exit snapshot of an instance the broker stopped", () => {
  test("is deleted the next time the sandbox wakes: its state was saved by `sbx sleep`", async () => {
    const { engine, provider, store } = await setup()
    await run(engine.up("api"))
    await run(engine.sleep("api"))
    // The snapshot taken by the sleep, and the one the provider made as the instance was stopped.
    expect([...provider.snapshots].sort()).toEqual(["im-1", "im-2"])
    expect(store.get("api")!.snapshotId).toBe("im-1")

    await run(engine.up("api"))
    expect([...provider.snapshots]).toEqual(["im-1"])
    expect(provider.timeline).toContain("discard exit sb-1")
    expect(store.get("api")!.plugins.core).toEqual({ leftovers: [] })
  })

  test("one that is still being written is tried again at the wake after", async () => {
    const { engine, provider, store } = await setup()
    await run(engine.up("api"))
    await run(engine.sleep("api"))
    provider.failing.exitSnapshot = "not written yet"
    await run(engine.up("api"))
    expect(store.get("api")!.plugins.core).toEqual({ leftovers: ["sb-1"] })
    delete provider.failing.exitSnapshot
    await run(engine.sleep("api"))
    await run(engine.up("api"))
    expect(store.get("api")!.plugins.core).toEqual({ leftovers: [] })
    // Left: the snapshot the sandbox wakes from and the one before it.
    expect([...provider.snapshots].sort()).toEqual([store.get("api")!.snapshotId!, ...store.get("api")!.snapshotHistory].sort())
  })

  test("removing a sandbox leaves no snapshot behind, whichever way its instances stopped", async () => {
    const { engine, provider, store } = await setup()
    // Asleep by `sbx sleep`, woken, then gone by itself, and never looked at since.
    await run(engine.up("gone"))
    await run(engine.sleep("gone"))
    await run(engine.up("gone"))
    provider.exit(store.get("gone")!.instanceId!)
    await run(engine.rm("gone"))
    // Still running when removed.
    await run(engine.up("running"))
    await run(engine.rm("running"))
    expect(store.all()).toEqual([])
    expect([...provider.snapshots]).toEqual([])
    expect(provider.running()).toEqual([])
  })

  test("a provider without exit snapshots has none to forget", async () => {
    const { engine, provider, store } = await setup([], { plain: true })
    await run(engine.up("api"))
    await run(engine.sleep("api"))
    await run(engine.up("api"))
    expect(store.get("api")!.plugins.core).toBeUndefined()
    expect(provider.timeline.filter((line) => line.startsWith("discard"))).toEqual([])
  })
})

// ---------------------------------------------------------------- the engine's own notes

describe("the engine's notes on a sandbox", () => {
  test("are kept under a name no plugin can take", async () => {
    const provider = fakeProvider()
    const making = makeEngine({ name: "test", base: "test", dir: EMPTY_DIR, provider: provider.definition, plugins: [{ id: "core", kind: "feature" }], settings: SETTINGS, shared: false, source: "" }, new state.Store(":memory:")).pipe(
      Effect.provide(provider.layer),
    )
    expect(await refused(making)).toBe('profile test: a plugin can\'t be called "core"; that name is sbxctl\'s own')
  })
})

// ---------------------------------------------------------------- sbx activity

describe("activity", () => {
  const reporting = (report: string, code = 0) => (command: string) => (command === "/run/sbx/activity.sh" ? { code, stdout: report } : undefined)
  const epoch = (minutesAgo: number) => Math.floor(Date.now() / 1000 - minutesAgo * 60)

  test("what is in use in a sandbox, most recent first, and what the idle rule makes of it", async () => {
    const { engine, provider } = await setup([rule(() => ({ verdict: "busy", note: "in use (t3)" }))])
    await run(engine.up("api"))
    provider.exec = reporting(`claude ${epoch(40)}\npane:dev ${epoch(3)}\nt3 busy\nnonsense\ntty:4 soon\n`)
    const report = await run(engine.activity("api"))
    expect(report.sandbox).toBe("api")
    expect(report.probed).toBe(true)
    expect(report.sources.map((s) => s.name)).toEqual(["t3", "pane:dev", "claude"])
    expect(report.sources[0]!.use).toBe("busy")
    expect(report.sources[1]!.use).toEqual(new Date(epoch(3) * 1000))
    expect(report.verdict).toEqual({ keep: "in use (t3)" })
  })

  test("the rule's reason to sleep is passed on", async () => {
    const { engine } = await setup([rule(() => ({ verdict: "idle", note: "idle 31m" }))])
    await run(engine.up("api"))
    expect((await run(engine.activity("api"))).verdict).toEqual({ sleep: "idle 31m" })
  })

  test("without a rule of its own a plugin's date is held against the profile's idle time", async () => {
    const used = { minutesAgo: 10 }
    const { engine, store } = await setup([rule(() => new Date(Date.now() - used.minutesAgo * 60_000))])
    await run(engine.up("api"))
    store.update("api", { wokeAt: Date.now() / 1000 - 3 * 3600 }) // waking it counts as using it
    expect((await run(engine.activity("api"))).verdict).toEqual({ keep: "last used 10m ago; sleeps after 30m without use" })
    used.minutesAgo = 45
    expect((await run(engine.activity("api"))).verdict).toEqual({ sleep: "idle 45m" })
  })

  test("a profile without any idle rule says so", async () => {
    const { engine } = await setup()
    await run(engine.up("api"))
    expect((await run(engine.activity("api"))).verdict).toEqual({ keep: "no plugin in this profile says when a sandbox is idle" })
  })

  test("a report that can't be read has no sources", async () => {
    const { engine, provider } = await setup()
    await run(engine.up("api"))
    provider.exec = reporting("", 127)
    expect(await run(engine.activity("api"))).toMatchObject({ probed: false, sources: [] })
  })

  test("needs the sandbox awake", async () => {
    const { engine } = await setup()
    await run(engine.up("api"))
    await run(engine.sleep("api"))
    expect(await refused(engine.activity("api"))).toBe("api is asleep; `sbx up api` first")
  })

  test("asking a sandbox that went to sleep by itself records that it did", async () => {
    const { engine, provider, store } = await setup()
    await run(engine.up("api"))
    provider.exit(store.get("api")!.instanceId!)
    for (const command of [engine.activity("api"), engine.run("api", "true"), engine.logs("api", 10)]) {
      expect(await refused(command)).toBe("api is asleep; `sbx up api` first")
    }
    expect(store.get("api")).toMatchObject({ status: "asleep", instanceId: null, snapshotId: "im-1" })
    expect(said.filter((line) => line.includes("went to sleep by itself"))).toHaveLength(1)
  })
})
