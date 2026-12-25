/**
 * `sbx ls` looks at the awake sandboxes without their locks, while others wake, sleep and remove
 * them (`check` in src/core/engine.ts). Three machines on one team do random things to a few
 * sandboxes, over a provider that answers late and in any order, refuses, takes one that runs for
 * stopped, or is still writing a snapshot. Whatever comes first: none that runs is recorded as
 * asleep, none that stopped stays awake for good, and each wakes from what it last had.
 *
 * Left out of that: a sandbox that a machine wrote without holding its lock. Reading the shared
 * list does so (`pull` in src/core/shared.ts, for a copy it takes to be ahead), and can undo what a
 * teammate did in that moment, whoever looks and however.
 *
 * SBX_RACE_ROUNDS makes it longer. SBX_RACE_SEED gives other rounds, and not the same ones again:
 * the machines take turns as real timers end, so a busy computer makes another order of one seed.
 */
import { afterAll, expect, spyOn, test } from "bun:test"
import { mkdirSync, mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Clock, Duration, Effect, Layer } from "effect"
import type { Engine } from "../src/core/engine.ts"
import type { CoreSettings } from "../src/core/plugin.ts"
import { NameInUse, SandboxProvider, SbxError, type SandboxProviderShape } from "../src/core/provider.ts"
import type { Sandbox } from "../src/core/state.ts"
import type { StateProvider, StateWriteOp } from "../src/core/state-provider.ts"
import { fakeProvider } from "./fake-provider.ts"

const TMP = mkdtempSync(join(tmpdir(), "sbx-look-races-"))
process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")
const { makeEngine } = await import("../src/core/engine.ts")
const state = await import("../src/core/state.ts")
const DIR = join(TMP, "profile")
mkdirSync(DIR)
afterAll(() => rmSync(TMP, { recursive: true, force: true }))

const ROUNDS = Number(process.env.SBX_RACE_ROUNDS ?? 25)
const SEED = Number(process.env.SBX_RACE_SEED ?? 1)
const STEPS = 15
const SETTINGS: CoreSettings = {
  cpu: 2, memoryMiB: 4096, timeoutHours: 24, idleMinutes: 30, keepSnapshots: 2,
  git: { name: "T", email: "t@example.com" }, welcome: { enabled: false, prompt: "" }, repos: [], repoPanes: {}, image: [], ports: [], preview: {},
}
const random = (seed: number) => () => {
  seed = (seed + 0x6d2b79f5) | 0
  let t = Math.imul(seed ^ (seed >>> 15), 1 | seed)
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296
}
const real = await Effect.runPromise(Effect.clockWith((clock) => Effect.succeed(clock)))
/** A thousand times as fast: the minute a look may take is 60 ms here. */
const quick: Clock.Clock = {
  currentTimeMillisUnsafe: () => real.currentTimeMillisUnsafe(), currentTimeMillis: real.currentTimeMillis,
  currentTimeNanosUnsafe: () => real.currentTimeNanosUnsafe(), currentTimeNanos: real.currentTimeNanos,
  monotonicTimeNanosUnsafe: () => real.monotonicTimeNanosUnsafe(), monotonicTimeNanos: real.monotonicTimeNanos,
  sleep: (duration) => real.sleep(Duration.millis(Duration.toMillis(duration) / 1000)),
}

const round = async (seed: number, seen: Record<string, number>): Promise<string[]> => {
  const rand = random(seed)
  const wrong: string[] = []
  const count = (what: string) => void (seen[what] = (seen[what] ?? 0) + 1)
  const fake = fakeProvider()
  const names = ["a", "b", "c"]
  /** How many are waking it now, by its instances' name. */
  const waking = new Map<string, number>()
  let faults = true
  const late = () => (faults ? Bun.sleep(rand() < 0.03 ? 80 : rand() * 4) : Promise.resolve())
  const refused = (what: string) => new SbxError({ message: `${what}: 429 too many requests` })
  const base = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(fake.layer)))

  /** The machine that has each lock, and the sandboxes written by one that had not. */
  const holder = new Map<string, string>()
  const unheld = new Set<string>()
  /** What is written is held against what is true: one recorded as no longer awake has stopped. */
  const written = (key: string, value: string, machine: string) => {
    if (!key.startsWith("sandbox/")) return
    const name = key.slice(8)
    if (holder.get(name) !== machine) unheld.add(name), count("written without the lock")
    const before = JSON.parse(fake.registry.get(key) ?? "null") as { sandbox: Sandbox } | null
    const after = (JSON.parse(value) as { sandbox: Sandbox }).sandbox
    if (before?.sandbox.status !== "awake" || after.status === "awake") return
    count("recorded as stopped")
    if (fake.instance(before.sandbox.instanceId)?.running) say(name, `recorded as ${after.status} while ${before.sandbox.instanceId} runs`)
  }
  const say = (name: string, what: string) => {
    if (unheld.has(name)) count("wrong after that")
    else wrong.push(`${name} ${what}`)
  }
  const remove = (key: string) => {
    if (key.startsWith("lock/")) holder.delete(key.slice(5))
    fake.registry.delete(key)
  }
  const write = (op: StateWriteOp, machine: string) => {
    if (op.op === "put") written(op.key, op.value, machine), fake.registry.set(op.key, op.value)
    else if (op.op === "delete") remove(op.key)
  }
  /** Its description is what tells one machine's locks from another's within this process. */
  const stateOf = (machine: string): StateProvider => ({
    ...fake.state, description: `store seen from ${machine} ${seed}`,
    list: async (prefix) => { const now = [...fake.registry].filter(([key]) => key.startsWith(prefix)); await late(); return now.map(([key, value]) => ({ key, value })) },
    get: async (key) => { await late(); return fake.registry.get(key) ?? null },
    put: async (key, value, options) => {
      await late()
      if (options?.ifAbsent && fake.registry.has(key)) return false
      const wanted = (options as { ifValueEquals?: string } | undefined)?.ifValueEquals
      if (wanted !== undefined && fake.registry.get(key) !== wanted) return false
      if (key.startsWith("lock/")) holder.set(key.slice(5), machine)
      written(key, value, machine)
      fake.registry.set(key, value)
      return true
    },
    delete: async (key) => { await late(); remove(key) },
    transactWrite: async (ops) => {
      await late()
      for (const op of ops) if ("ifValueEquals" in op && op.ifValueEquals !== undefined && fake.registry.get(op.key) !== op.ifValueEquals) return false
      ops.forEach((op) => write(op, machine))
      return true
    },
  })

  const actor = async (machine: string, store: InstanceType<typeof state.Store>) => {
    const doing = { check: false }
    const service: SandboxProviderShape = {
      ...base,
      find: (id) =>
        Effect.gen(function* () {
          // What was true when it was asked, told some time later.
          const found = yield* base.find(id)
          const luck = faults ? rand() : 1
          yield* Effect.promise(late)
          if (luck < 0.1) return yield* Effect.fail(refused("find"))
          // As a provider that says "not running" to whatever it could not find out.
          if (luck < 0.25 && doing.check) return (count("taken for stopped by mistake"), null)
          return found
        }),
      // A sandbox recorded as asleep that runs still has its name. (`up` would wait minutes for it.)
      create: (request, options) =>
        base.create(request, options).pipe(
          Effect.catch((e) => {
            if (!(e instanceof NameInUse)) return Effect.fail(e)
            say(request.name.slice(4), "is woken while it runs")
            return Effect.fail(refused("create"))
          }),
        ),
      exitSnapshot: (id, options) =>
        Effect.gen(function* () {
          yield* Effect.promise(late)
          if (fake.instance(id)?.running) return yield* Effect.fail(refused("exit snapshot of one that runs"))
          if (faults && rand() < 0.25) return (count("snapshot still being written"), yield* Effect.fail(refused("exit snapshot")))
          return yield* base.exitSnapshot(id, options)
        }),
    }
    const layer = Layer.succeed(SandboxProvider, service)
    const engine: Engine = await Effect.runPromise(
      makeEngine({ name: "team", base: "mine", dir: DIR, provider: { ...fake.definition, layer }, plugins: [], settings: SETTINGS, state: stateOf(machine), shared: true, source: "" }, store).pipe(Effect.provide(layer)),
    )
    const run = (effect: Effect.Effect<unknown, SbxError>) => Effect.runPromise(effect.pipe(Effect.provideService(Clock.Clock, quick), Effect.match({ onSuccess: () => true, onFailure: () => false })))
    const check = async () => {
      doing.check = true
      await run(engine.check)
      doing.check = false
      count("looks")
    }
    const step = async () => {
      const name = names[Math.floor(rand() * names.length)]!
      const what = rand()
      if (what < 0.45) return check()
      if (what < 0.7) {
        waking.set(`sbx-${name}`, (waking.get(`sbx-${name}`) ?? 0) + 1)
        if (await run(engine.up(name, { open: false }))) count("woken")
        return void waking.set(`sbx-${name}`, waking.get(`sbx-${name}`)! - 1)
      }
      if (what < 0.82) return void ((await run(engine.sleep(name))) && count("slept"))
      if (what < 0.87) return void ((await run(engine.rm(name, { force: true }))) && count("removed"))
      // Not one that boots: `up` waits for that by the wall clock, and no look has a part in it.
      const running = fake.running().filter((instance) => !waking.get(instance.request.name))
      const one = running[Math.floor(rand() * running.length)]
      if (one) what < 0.98 ? (fake.exit(one.id), count("stopped by itself")) : (fake.kill(one.id), count("crashed"))
      await Bun.sleep(rand() * 6)
    }
    return { store, engine, run, check, step }
  }

  const stores = [0, 1, 2].map(() => new state.Store(":memory:"))
  const actors = await Promise.all([actor("m1", stores[0]!), actor("m2", stores[1]!), actor("m3", stores[2]!)])
  await Promise.all(actors.map(async (one) => { for (let i = 0; i < STEPS; i++) await one.step() }))

  // The provider answers again: one look by anyone settles what is left.
  faults = false
  await actors[0]!.check()
  for (const one of actors) await one.run(one.engine.sync)
  for (const name of names) {
    const entry = (JSON.parse(fake.registry.get(`sandbox/${name}`) ?? "null") as { sandbox: Sandbox } | null)?.sandbox
    for (const store of stores) if ((store.get(name)?.rev ?? null) !== (entry?.rev ?? null)) say(name, `: a machine has another version than the store`)
    const last = fake.instances.findLast((instance) => instance.request.name === `sbx-${name}`)
    const unknown = fake.running().filter((one) => one.request.name === `sbx-${name}` && one.id !== entry?.instanceId)
    if (unknown.length) say(name, `: ${unknown.map((one) => one.id).join(", ")} runs, and nobody knows of it`)
    if (!entry || !last) continue
    if ((entry.status === "awake") !== last.running) say(name, `is recorded as ${entry.status}, and ${last.id} ${last.running ? "runs" : "stopped"}`)
    if (entry.status === "awake" && entry.instanceId !== last.id) say(name, `is recorded with ${entry.instanceId}, not ${last.id}`)
    if (entry.snapshotId && !fake.snapshots.has(entry.snapshotId)) say(name, `: its snapshot ${entry.snapshotId} was deleted`)
    const left = [...last.snapshots, fake.exitSnapshots.get(last.id)].filter(Boolean)
    if (entry.status !== "awake" && left.length && !left.includes(entry.snapshotId ?? undefined)) say(name, `wakes from ${entry.snapshotId}, and ${last.id} left ${left.join(", ")}`)
  }
  if ([...fake.registry.keys()].some((key) => key.startsWith("lock/"))) wrong.push("a lock was left behind")
  return wrong.map((what) => `seed ${seed}: ${what}`)
}

test("looks without locks, against wakes, sleeps and removals from other machines", async () => {
  const quiet = [spyOn(process.stderr, "write").mockImplementation((() => true) as typeof process.stderr.write), spyOn(console, "log").mockImplementation(() => {})]
  const seen: Record<string, number> = {}
  const wrong: string[] = []
  try {
    for (let i = 0; i < ROUNDS; i += 5) wrong.push(...(await Promise.all(Array.from({ length: Math.min(5, ROUNDS - i) }, (_, k) => round(SEED * 100_000 + i + k, seen)))).flat())
  } finally {
    for (const one of quiet) one.mockRestore()
  }
  if (process.env.SBX_RACE_ROUNDS) console.log(JSON.stringify(seen))
  expect(wrong).toEqual([])
  // Seldom (1 in 180 rounds): a look that records without the lock does it in most.
  expect(seen["written without the lock"] ?? 0).toBeLessThan(Math.max(4, ROUNDS / 10))
  // It did happen.
  for (const what of ["looks", "recorded as stopped", "taken for stopped by mistake", "snapshot still being written", "woken", "slept", "removed", "stopped by itself"]) expect(seen[what] ?? 0).toBeGreaterThan(0)
}, 120_000)
