/** What a run leaves in shared state (`run/<profile>/<id>`): it goes when the run does, and what older versions left goes too. */
import { afterAll, expect, test } from "bun:test"
import { Database } from "bun:sqlite"
import { randomUUID } from "node:crypto"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { profileRuns } from "../src/control/profile-runs.ts"
import type { StateProvider } from "../src/core/state-provider.ts"
import { fileState } from "../src/state/file.ts"
import { fakeProvider } from "./fake-provider.ts"

const DAY = 86_400_000
const dir = mkdtempSync(join(tmpdir(), "sbx-run-rows-"))
afterAll(() => rmSync(dir, { recursive: true, force: true }))

const done = { stdout: "", stderr: "", document: null, exit: 0 }
const endpoint = { command: "x", concurrency: 16, retentionDays: 1, timeoutMinutes: 1, outputs: [], submitters: [], dailyLimit: 10_000 }
type Actor = Parameters<ReturnType<typeof profileRuns>["request"]>[0]
const actor: Actor = { identity: null, endpoint, execute: async () => done }

const settle = async () => {
  for (let i = 0; i < 40; i++) await Bun.sleep(1)
}

/** The queue, with its 5 s timer and its clock in the test's hands. */
const open = (state: (profile: string) => StateProvider | undefined, more: { path?: string; clock?: { at: number }; profiles?: string[]; stateMs?: number; actor?: Actor } = {}) => {
  const clock = more.clock ?? { at: Date.now() }
  const said: string[] = []
  const timers = globalThis.setInterval
  let pump = () => {}
  globalThis.setInterval = ((work: () => void) => ((pump = work), timers(() => {}, 1e9))) as typeof setInterval
  try {
    const runs = profileRuns({
      path: more.path ?? ":memory:", state, profiles: () => more.profiles ?? ["jobs"], now: () => clock.at, say: (line) => said.push(line),
      resolve: async () => more.actor ?? actor, remove: async () => done, ...(more.stateMs ? { stateMs: more.stateMs } : {}),
    })
    const tick = async (ms = 5_000) => {
      clock.at += ms
      pump()
      await settle()
    }
    return { runs, clock, said, tick, submit: (key: string, profile = "jobs") => (runs.request(more.actor ?? actor, profile, "submit", { key, input: {} }) as { id: string }).id }
  } finally {
    globalThis.setInterval = timers
  }
}
const rowsOf = async (state: StateProvider) => (await state.list("run/")).map(({ key }) => key)
const old = (profile: string, daysAgo: number, more: Record<string, unknown> = {}) => {
  const id = randomUUID()
  return [`run/${profile}/${id}`, JSON.stringify({ id, profile, status: "succeeded", updatedAt: new Date(Date.now() - daysAgo * DAY).toISOString(), ...more })] as const
}

test("a run's row goes when its retention is over, and not before", async () => {
  const state = fileState({ path: join(dir, "kept.db") })
  await state.put("sandbox/box", "{}")
  const { runs, tick, submit } = open(() => state)
  try {
    const id = submit("a")
    await tick()
    await tick(DAY - 60_000)
    expect(await rowsOf(state)).toEqual([`run/jobs/${id}`])
    await tick(120_000)
    expect(await rowsOf(state)).toEqual([])
    expect(await state.get("sandbox/box")).toBe("{}")
  } finally { runs.stop() }
})

test("a delete that fails or never answers is made again, a store in trouble is left alone for longer each time, and another profile's is not held up", async () => {
  const bad = fakeProvider(), good = fakeProvider()
  let mode: "hang" | "throttle" | "ok" = "hang"
  let tries = 0
  const flaky: StateProvider = {
    ...bad.state,
    delete: async (key) => {
      tries++
      if (mode === "hang") return new Promise<void>(() => {})
      if (mode === "throttle") throw new Error("ProvisionedThroughputExceededException")
      return bad.state.delete(key)
    },
  }
  const { runs, tick, submit, said } = open((profile) => (profile === "bad" ? flaky : good.state), { profiles: ["bad", "good"], stateMs: 20 })
  try {
    for (let i = 0; i < 5; i++) submit(`k${i}`, "bad")
    submit("k", "good")
    await tick()
    await tick(2 * DAY)
    expect(await rowsOf(good.state)).toEqual([])
    expect(tries).toBe(1)
    mode = "throttle"
    for (let i = 0; i < 60; i++) await tick(10_000) // ten minutes
    expect(tries).toBeLessThan(10)
    expect((await rowsOf(bad.state)).length).toBe(5)
    expect(said.filter((line) => line.includes("will retry"))).toHaveLength(1)
    mode = "ok"
    await tick(11 * 60_000)
    expect(await rowsOf(bad.state)).toEqual([])
  } finally { runs.stop() }
}, 30_000)

test("a control plane that stops after its own row went still removes the shared one when it is back", async () => {
  const fake = fakeProvider()
  const path = join(dir, "restart.db")
  const clock = { at: Date.now() }
  const stuck: StateProvider = { ...fake.state, delete: () => new Promise<void>(() => {}) }
  const before = open(() => stuck, { path, clock })
  before.submit("a")
  await before.tick()
  await before.tick(2 * DAY)
  expect(before.runs.request(actor, "jobs", "list", {})).toEqual({ runs: [] })
  before.runs.stop()
  expect(await rowsOf(fake.state)).toHaveLength(1)
  const after = open(() => fake.state, { path, clock })
  try {
    await after.tick()
    expect(await rowsOf(fake.state)).toEqual([])
  } finally { after.runs.stop() }
})

test("the writes of one run's row are made in order, whatever each takes", async () => {
  const fake = fakeProvider()
  let first = true
  const slow: StateProvider = {
    ...fake.state,
    put: async (key, value) => {
      const wait = first ? 30 : 0
      first = false
      await Bun.sleep(wait)
      return fake.state.put(key, value)
    },
  }
  const { runs, tick, submit } = open(() => slow)
  try {
    const id = submit("a")
    await tick()
    await tick()
    expect(JSON.parse((await fake.state.get(`run/jobs/${id}`))!).status).toBe("succeeded")
    first = true
    const late = submit("b")
    await tick(0)
    await tick(2 * DAY)
    await tick()
    expect(await fake.state.get(`run/jobs/${late}`)).toBeNull()
  } finally { runs.stop() }
})

test("rows of older versions are cleared, and never one that may be of a run someone still has", async () => {
  const fake = fakeProvider()
  const forgotten = [old("jobs", 40), old("jobs", 32, { status: "failed" })]
  const kept = [
    old("jobs", 29), // another control plane may keep its runs for 30 days
    old("jobs", 40, { status: "running" }),
    old("jobs", 40, { status: "queued" }),
    old("jobs", 40, { controller: "another" }),
    old("elsewhere", 40), // a profile that is not served here
    old("jobs", 40, { updatedAt: "not a date" }),
    ["run/jobs/not-json", "{"] as const,
    ["run/jobs/another-id", old("jobs", 40)[1]] as const,
    ["sandbox/run", old("jobs", 40)[1]] as const,
  ]
  for (const [key, value] of [...forgotten, ...kept]) fake.registry.set(key, value)
  const { runs, tick, said } = open(() => fake.state)
  try {
    await tick()
    await tick()
    expect([...fake.registry.keys()].sort()).toEqual(kept.map(([key]) => key).sort())
    expect(said).toEqual(["profile runs: clearing 2 old runs of jobs from shared state"])
  } finally { runs.stop() }
})

test("an old row of a run that is still here stays: its sandbox could not be removed yet", async () => {
  const fake = fakeProvider()
  const path = join(dir, "here.db")
  const clock = { at: Date.now() }
  const first = open(() => fake.state, { path, clock })
  const id = first.submit("a")
  await first.tick()
  first.runs.stop()
  const db = new Database(path)
  db.run("UPDATE runs SET cleanup=? WHERE id=?", [clock.at + 1000 * DAY, id])
  db.close()
  clock.at += 60 * DAY
  const second = open(() => fake.state, { path, clock })
  try {
    await second.tick()
    await second.tick()
    expect(await rowsOf(fake.state)).toEqual([`run/jobs/${id}`])
  } finally { second.runs.stop() }
})

test("a write that was given up on, and lands after the delete, is found later", async () => {
  const fake = fakeProvider()
  const written: Array<readonly [string, string]> = []
  const state: StateProvider = { ...fake.state, put: async (key, value) => (written.push([key, value]), fake.state.put(key, value)) }
  const { runs, tick, submit } = open(() => state)
  try {
    submit("a")
    await tick()
    await tick(2 * DAY)
    await tick()
    expect(fake.registry.size).toBe(0)
    const running = written.find(([, value]) => JSON.parse(value).status === "running")!
    fake.registry.set(...running)
    await tick(2 * DAY)
    expect(fake.registry.size).toBe(1)
    await tick(40 * DAY)
    await tick()
    expect(fake.registry.size).toBe(0)
  } finally { runs.stop() }
})

test("many old rows go a few at a time, the store is listed once a day, and a list that fails is tried again", async () => {
  const fake = fakeProvider()
  for (let i = 0; i < 400; i++) fake.registry.set(...old("jobs", 40))
  let lists = 0, now = 0, most = 0
  const counted: StateProvider = {
    ...fake.state,
    list: async (prefix) => {
      if (++lists === 1) throw new Error("throttled")
      return fake.state.list(prefix)
    },
    delete: async (key) => {
      most = Math.max(most, ++now)
      await fake.state.delete(key)
      now--
    },
  }
  const { runs, tick } = open(() => counted)
  try {
    await tick()
    expect(fake.registry.size).toBe(400)
    await tick(10_000)
    const before = fake.registry.size
    await tick()
    expect(before - fake.registry.size).toBe(20)
    for (let i = 0; i < 25; i++) await tick()
    expect(fake.registry.size).toBe(0)
    expect(most).toBe(1)
    expect(lists).toBe(2)
    await tick(DAY)
    expect(lists).toBe(3)
  } finally { runs.stop() }
}, 30_000)

test("a profile that shares nothing leaves nothing waiting; one that is not served just now keeps its place", async () => {
  const path = join(dir, "unshared.db")
  const fake = fakeProvider()
  const clock = { at: Date.now() }
  const served = ["jobs", "away"]
  const { runs, tick, submit } = open((profile) => (profile === "away" ? fake.state : undefined), { path, clock, profiles: served })
  try {
    submit("a")
    submit("b", "away")
    await tick()
    served.pop()
    await tick(2 * DAY)
    await tick()
    const db = new Database(path, { readonly: true })
    expect(db.query("SELECT profile FROM row_deletes").all()).toEqual([{ profile: "away" }])
    db.close()
    served.push("away")
    await tick()
    expect(await rowsOf(fake.state)).toEqual([])
  } finally { runs.stop() }
})
