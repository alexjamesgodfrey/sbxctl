/**
 * What each command does while the provider can't say whether a sandbox runs: it is down, says "too
 * many requests", or a sign-in has run out. `find` then fails (test/modal-instances.test.ts and
 * test/docker.test.ts: it is not null), and so does everything else asked of the provider.
 *
 * Nothing that is known of the sandbox may change, no command may call it asleep, and once the
 * provider answers again it wakes, sleeps and goes as ever, whether it ran on or stopped meanwhile.
 */
import { afterAll, afterEach, beforeEach, describe, expect, spyOn, test, type Mock } from "bun:test"
import { mkdirSync, mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Clock, Duration, Effect, Layer } from "effect"
import type { Engine } from "../src/core/engine.ts"
import type { CoreSettings, SandboxPlugin } from "../src/core/plugin.ts"
import { SandboxProvider, SbxError, type SandboxProviderShape } from "../src/core/provider.ts"
import { fakeProvider } from "./fake-provider.ts"

const TMP = mkdtempSync(join(tmpdir(), "sbx-outage-"))
process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")
const { makeEngine } = await import("../src/core/engine.ts")
const { Store } = await import("../src/core/state.ts")
const DIR = join(TMP, "profile")
mkdirSync(DIR)
afterAll(() => rmSync(TMP, { recursive: true, force: true }))

let said: string[] = []
let quiet: Array<Mock<any>> = []
beforeEach(() => {
  said = []
  quiet = [spyOn(process.stderr, "write").mockImplementation(((text: unknown) => (said.push(String(text)), true)) as typeof process.stderr.write), spyOn(console, "log").mockImplementation(() => {})]
})
afterEach(() => quiet.forEach((one) => one.mockRestore()))

const SETTINGS: CoreSettings = {
  cpu: 2, memoryMiB: 4096, timeoutHours: 24, idleMinutes: 30, keepSnapshots: 2,
  git: { name: "T", email: "t@example.com" }, welcome: { enabled: false, prompt: "" }, repos: [], repoPanes: {}, image: [], ports: [], preview: {},
}
const real = await Effect.runPromise(Effect.clockWith((clock) => Effect.succeed(clock)))
const quick: Clock.Clock = {
  currentTimeMillisUnsafe: () => real.currentTimeMillisUnsafe(), currentTimeMillis: real.currentTimeMillis,
  currentTimeNanosUnsafe: () => real.currentTimeNanosUnsafe(), currentTimeNanos: real.currentTimeNanos,
  monotonicTimeNanosUnsafe: () => real.monotonicTimeNanosUnsafe(), monotonicTimeNanos: real.monotonicTimeNanos,
  sleep: (duration) => real.sleep(Duration.millis(Duration.toMillis(duration) / 1000)),
}
const NOW = 1_790_000_000
const WHY = "fake: 429 too many requests"

/** One sandbox that was slept and woken, so that it has a snapshot, on a provider that then goes away. */
const world = async (meanwhile: "runs on" | "stops", shared = true) => {
  const fake = fakeProvider()
  const base = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(fake.layer)))
  let down = false
  const answers = <A, E>(effect: Effect.Effect<A, E>) => Effect.suspend((): Effect.Effect<A, E | SbxError> => (down ? Effect.fail(new SbxError({ message: WHY })) : effect))
  const service: SandboxProviderShape = {
    ...base,
    find: (id) => answers(base.find(id)),
    create: (request, options) => answers(base.create(request, options)),
    exitSnapshot: (id, options) => answers(base.exitSnapshot(id, options)),
    deleteSnapshot: (id) => answers(base.deleteSnapshot(id)),
    discardExitSnapshot: (id) => answers(base.discardExitSnapshot(id)),
  }
  const layer = Layer.succeed(SandboxProvider, service)
  let watched = 0
  const watcher: SandboxPlugin = { id: "watcher", watch: async () => void watched++ } as unknown as SandboxPlugin
  const store = new Store(":memory:")
  const engine: Engine = await Effect.runPromise(
    makeEngine({ name: "work", base: "mine", dir: DIR, provider: { ...fake.definition, layer }, plugins: [watcher], settings: SETTINGS, ...(shared ? { state: fake.state } : {}), shared, source: "" }, store).pipe(Effect.provide(layer)),
  )
  const go = <A>(effect: Effect.Effect<A, SbxError>) => Effect.runPromise(effect.pipe(Effect.provideService(Clock.Clock, quick)))
  const outcome = (effect: Effect.Effect<unknown, SbxError>) => go(effect.pipe(Effect.match({ onSuccess: (value) => ({ value }), onFailure: (e) => ({ error: e.message }) })))
  await go(engine.up("api", { open: false }))
  await go(engine.sleep("api"))
  await go(engine.up("api", { open: false }))
  await go(engine.schedule("api", { at: NOW - 60 }))
  const id = store.get("api")!.instanceId!
  const known = () => {
    const { status, instanceId, snapshotId, snapshotHistory } = store.get("api") ?? {}
    return { status, instanceId, snapshotId, snapshotHistory }
  }
  const before = known()
  said = []
  down = true
  if (meanwhile === "stops") fake.exit(id)
  return { fake, engine, store, go, outcome, known, before, id, back: () => void (down = false), down: () => void (down = true), watched: () => watched }
}

const COMMANDS: Record<string, (engine: Engine) => Effect.Effect<unknown, SbxError>> = {
  up: (e) => e.up("api", { open: false }),
  sleep: (e) => e.sleep("api"),
  rm: (e) => e.rm("api"),
  "rm --tree": (e) => e.rm("api", { tree: true }),
  "rm --force": (e) => e.rm("api", { force: true }),
  "rm --tree --force": (e) => e.rm("api", { tree: true, force: true }),
  "run (exec)": (e) => e.exec("api", "true"),
  logs: (e) => e.readLogs("api", 10),
  "ls --activity": (e) => e.activity("api"),
  inspect: (e) => e.inspect("api"),
  snapshot: (e) => e.snapshot("api"),
  restore: (e) => e.restore("api"),
  resize: (e) => e.resize("api", { cpu: 4 }),
  pair: (e) => e.pair("api"),
  "repo add": (e) => e.repos("api", ["acme/web"], []),
  "a way in, from another machine": (e) => e.instance("api", { id: "sb-2", action: "alive" }),
  "a plugin's command (ssh, sessions)": (e) => Effect.tryPromise({ try: () => e.commandContext(e.plugins[0]!).open("api", { wake: false }), catch: (cause) => cause as SbxError }),
  "the same, waking (sbx ssh)": (e) => Effect.tryPromise({ try: () => e.commandContext(e.plugins[0]!).open("api", { wake: true }), catch: (cause) => cause as SbxError }),
}

for (const meanwhile of ["runs on", "stops"] as const) {
  describe(`while the provider does not answer, a sandbox that ${meanwhile}`, () => {
    for (const [name, command] of Object.entries(COMMANDS)) {
      test(`${name}: says why, changes nothing, and leaves it to be woken, slept and removed`, async () => {
        const w = await world(meanwhile)
        const done = (await w.outcome(command(w.engine))) as { error?: string }
        expect(done.error).toContain(WHY)
        expect(done.error).not.toContain("is asleep")
        expect(w.known()).toEqual(w.before)
        expect([...w.fake.registry.keys()].filter((key) => key.startsWith("lock/"))).toEqual([])
        const snapshots = [...w.fake.snapshots]
        expect(snapshots).toContain(w.before.snapshotId!)

        w.back()
        await w.go(w.engine.up("api", { open: false }))
        expect(w.known().status).toBe("awake")
        expect(w.fake.running().map((one) => one.id)).toEqual([w.known().instanceId!])
        if (meanwhile === "runs on") expect(w.known().instanceId).toBe(w.id)
        else expect(w.fake.instances.at(-1)!.request.image).toEqual({ snapshot: w.fake.exitSnapshots.get(w.id)! })
        await w.go(w.engine.sleep("api"))
        expect(w.known()).toMatchObject({ status: "asleep", instanceId: null })
        await w.go(w.engine.rm("api"))
        expect(w.store.get("api")).toBeNull()
        expect(w.fake.running()).toEqual([])
      })
    }

    test("ls: shows it as last seen, and settles it once there is an answer", async () => {
      const w = await world(meanwhile)
      await w.go(w.engine.check)
      expect(w.known()).toEqual(w.before)
      w.back()
      await w.go(w.engine.check)
      expect(w.known().status).toBe(meanwhile === "stops" ? "asleep" : "awake")
    })

    test("the wake tick: the wake that was due is said to have failed, and the plugins' watch goes without it", async () => {
      const w = await world(meanwhile)
      const outcomes = await w.go(w.engine.wakeDue(NOW))
      expect(outcomes).toHaveLength(1)
      expect(outcomes[0]).toMatchObject({ sandbox: "api", outcome: "failed" })
      expect((outcomes[0] as { error?: string }).error).toContain(WHY)
      expect(w.known()).toEqual(w.before)
      expect(w.watched()).toBe(0)
      w.back()
      await w.go(w.engine.up("api", { open: false }))
      expect(w.known().status).toBe("awake")
    })

    test("the wake tick: a wake that comes again has its failure noted with it, as `sbx ls` shows it", async () => {
      const w = await world(meanwhile)
      w.back()
      await w.go(w.engine.schedule("api", { cron: "* * * * *", tz: "UTC" }))
      w.down()
      const later = Math.floor(Date.now() / 1000) + 120
      expect((await w.go(w.engine.wakeDue(later)))[0]).toMatchObject({ sandbox: "api", outcome: "failed" })
      expect((w.store.get("api")!.plugins.core!.wake as { error?: string }).error).toContain(WHY)
    })

    test("the wake tick: one whose boot never got ready is not taken for stopped, and is once there is an answer", async () => {
      const w = await world(meanwhile)
      w.store.plugin("api", "core").set({ boot: { id: w.id, at: NOW - 3600 } })
      await w.go(w.engine.wakeDue(NOW))
      expect(w.known()).toEqual(w.before)
      w.back()
      w.store.plugin("api", "core").set({ boot: { id: w.id, at: NOW - 3600, unattended: true } })
      await w.go(w.engine.wakeDue(NOW))
      expect(w.known()).toMatchObject({ status: "asleep", instanceId: null })
      expect(w.fake.running()).toEqual([])
    })

    test("rm --forget: takes it off the list all the same, and says what may be left", async () => {
      const w = await world(meanwhile)
      await w.go(w.engine.rm("api", { force: true, forget: true }))
      expect(w.store.get("api")).toBeNull()
      expect(w.fake.registry.has("sandbox/api")).toBe(false)
      expect(said.join("")).toContain(`warning: ${WHY}. api is forgotten all the same: what is left of it at Fake fake (${w.id}) is yours to remove there`)
    })
  })
}

test("a preview that runs is not brought up to date, nor started a second time", async () => {
  const w = await world("runs on")
  w.back()
  await w.go(w.engine.preview("pr-1", { branch: "one", open: false }))
  const before = w.store.get("pr-1")!
  w.down()
  expect(await w.outcome(w.engine.preview("pr-1", { branch: "two", open: false }))).toEqual({ error: WHY })
  expect(w.store.get("pr-1")).toMatchObject({ branch: "one", status: "awake", instanceId: before.instanceId })
  w.back()
  await w.go(w.engine.preview("pr-1", { branch: "two", open: false }))
  expect(w.store.get("pr-1")).toMatchObject({ branch: "two", status: "awake" })
  expect(w.fake.running()).toHaveLength(2)
})

test("rm says how to go on", async () => {
  const w = await world("runs on")
  expect(await w.outcome(w.engine.rm("api"))).toEqual({ error: `${WHY}. api is not removed, since it may still run: try again once Fake fake answers (\`sbx rm --force --forget api\` takes it off the list anyway, and what runs there stays)` })
})

test("rm --forget is an ordinary removal while the provider answers: nothing is left running", async () => {
  const w = await world("runs on")
  w.back()
  await w.go(w.engine.rm("api", { forget: true }))
  expect(w.store.get("api")).toBeNull()
  expect(w.fake.running()).toEqual([])
  expect(said.join("")).not.toContain("forgotten")
})

test("one that is asleep is not asked about: it is removed, and what can't be deleted is said", async () => {
  const w = await world("runs on")
  w.back()
  await w.go(w.engine.sleep("api"))
  expect(w.store.get("api")!.instanceId).toBeNull()
  await w.go(w.engine.rm("api"))
  expect(w.store.get("api")).toBeNull()
})
