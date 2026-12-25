/**
 * The start command ([start]): what a sandbox runs by itself on every wake, how its result is
 * read out and kept, and sandboxes that start every wake from the profile's image
 * ([sandbox] fresh). On the in-memory provider (test/fake-provider.ts).
 */
import { afterAll, afterEach, beforeEach, describe, expect, spyOn, test, type Mock } from "bun:test"
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Effect } from "effect"
import type { Engine } from "../src/core/engine.ts"
import type { KnowledgeStore } from "../src/core/knowledge.ts"
import type { CoreSettings, SandboxPlugin } from "../src/core/plugin.ts"
import type { SbxError } from "../src/core/provider.ts"
import type { StateProvider } from "../src/core/state-provider.ts"
import type { Store } from "../src/core/state.ts"
import { fakeProvider, type FakeProvider } from "./fake-provider.ts"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-start-test-")))
process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")
const { makeEngine } = await import("../src/core/engine.ts")
const state = await import("../src/core/state.ts")
const { fileState } = await import("../src/state/file.ts")
const { sandboxReport } = await import("../src/core/report.ts")
const { fileKey, fileName, start } = await import("../src/plugins/start/index.ts")
// host.ts reads SBX_STATE_DIR once, when first imported: in a full run another file may have
// imported it before this one set it, so the schedules' notes are wherever it points.
const { STATE_DIR } = await import("../src/core/host.ts")
const EMPTY_DIR = join(TMP, "profile")
mkdirSync(EMPTY_DIR)
afterAll(() => rmSync(TMP, { recursive: true, force: true }))

let said: string[] = []
let stderr: Mock<typeof process.stderr.write>
let log: Mock<typeof console.log>
beforeEach(() => {
  log = spyOn(console, "log").mockImplementation(() => {})
  said = []
  stderr = spyOn(process.stderr, "write").mockImplementation(((chunk: unknown) => {
    said.push(String(chunk).replace(/^sbx: /, "").replace(/\n$/, ""))
    return true
  }) as typeof process.stderr.write)
})
afterEach(() => {
  stderr.mockRestore()
  log.mockRestore()
})

const run = <A>(effect: Effect.Effect<A, SbxError>): Promise<A> => Effect.runPromise(effect)

const SETTINGS: CoreSettings = {
  cpu: 2, memoryMiB: 4096, timeoutHours: 24, idleMinutes: 30, keepSnapshots: 2,
  git: { name: "Test Person", email: "test@example.com" }, welcome: { enabled: false, prompt: "" }, repos: [], repoPanes: {}, image: [], ports: [], preview: {},
}

/** A knowledge store that is a Map. */
const memoryStore = (): KnowledgeStore & { readonly kept: Map<string, string> } => {
  const kept = new Map<string, string>()
  return {
    kind: "knowledge",
    name: "memory",
    description: "a store in memory",
    kept,
    list: async (prefix) => [...kept.keys()].filter((key) => key.startsWith(prefix)),
    get: async (key) => kept.get(key) ?? null,
    put: async (key, body) => void kept.set(key, body),
  }
}

const setup = async (plugins: ReadonlyArray<SandboxPlugin>, settings: Partial<CoreSettings> = {}, shared?: StateProvider) => {
  const provider: FakeProvider = fakeProvider()
  const store: Store = new state.Store(":memory:")
  const engine: Engine = await Effect.runPromise(
    makeEngine({ name: "jobs", base: "jobs", dir: EMPTY_DIR, provider: provider.definition, plugins, settings: { ...SETTINGS, ...settings }, shared: shared !== undefined, source: "", ...(shared ? { state: shared } : {}) }, store).pipe(Effect.provide(provider.layer)),
  )
  return { engine, provider, store }
}

/** The environment a boot was given: /run/sbx/env, as the upload wrote it. */
const envOf = (provider: FakeProvider): Record<string, string> => {
  const file = provider.instances.at(-1)!.files.get("/run/sbx/env")!.content
  return Object.fromEntries(file.split("\n").filter(Boolean).map((line) => [line.slice(0, line.indexOf("=")), line.slice(line.indexOf("=") + 1).replace(/^'|'$/g, "")]))
}

const DONE = { run: "20261208T080012Z-a1b2c3", state: "done", startedAt: 1796803212, unattended: true, exit: 0, endedAt: 1796803500, timedOut: false }
const GATHERED = {
  log: "working\n[sbx] the start command ended: exit 0 after 288s\n",
  files: [
    { path: "result.json", size: 17, text: '{"outcome":"noop"}' },
    { path: "patches/0001.diff", size: 9, text: "--- a\n+++ b" },
    { path: "../escape.txt", size: 3, text: "out" },
    { path: "core.bin", size: 9000000, skipped: "larger than 1048576 bytes" },
  ],
}
/** A sandbox whose start command has ended, as the commands the plugin runs in it would say. */
const ended = (provider: FakeProvider, status: Record<string, unknown> = DONE, gathered: unknown = GATHERED) => {
  provider.exec = (command) => {
    if (command.includes("cat /run/sbx/state")) return { stdout: "ready\n" }
    if (command.startsWith("cat /var/lib/sbx/start/status")) return { stdout: `${JSON.stringify(status)}\n` }
    if (command.startsWith("python3 /run/sbx/start/gather.py")) return { stdout: JSON.stringify(gathered) }
    return {}
  }
}

describe("a profile with a start command", () => {
  test("gives every boot the command, its time limit, the runner, a step after the setup scripts and an activity probe", async () => {
    const { engine, provider } = await setup([start({ command: " .sbxctl/jobs/nightly.sh --all ", timeoutMinutes: 45 })])
    await run(engine.up("job", { repo: "acme/app" }))
    expect(envOf(provider)).toMatchObject({ SBX_START_COMMAND: ".sbxctl/jobs/nightly.sh --all", SBX_START_TIMEOUT_SECONDS: "2700", SBX_START_UNATTENDED: "0", SBX_START_SKIP: "0" })
    const files = provider.instances[0]!.files
    expect(files.get("/run/sbx/start/run-start.sh")!.mode).toBe("700")
    expect(files.get("/run/sbx/start/run-start.sh")!.content).toContain('setsid bash -lc "$SBX_START_COMMAND"')
    expect(files.has("/run/sbx/start/gather.py")).toBe(true)
    // After the setup scripts (post 10), and it does not hold up the steps after it.
    expect(files.get("/run/sbx/post.d/12-start.sh")!.content).toContain("setsid nohup /run/sbx/start/run-start.sh")
    expect(files.has("/run/sbx/activity.d/start.sh")).toBe(true)
  })

  test("a scheduled wake says so, and --no-start says not to run it", async () => {
    const { engine, provider } = await setup([start({ command: "true" })])
    await run(engine.up("job", { unattended: true }))
    expect(envOf(provider)).toMatchObject({ SBX_START_UNATTENDED: "1", SBX_START_SKIP: "0" })
    await run(engine.sleep("job"))
    await run(engine.up("job", { start: false }))
    expect(envOf(provider)).toMatchObject({ SBX_START_UNATTENDED: "0", SBX_START_SKIP: "1" })
  })

  test("every boot is handed the sandbox's tags as they are then, and the profile's name", async () => {
    const { engine, provider } = await setup([start({ command: "true" })])
    await run(engine.up("job", { tags: { ref: "4f2a91c", pr: "812" } }))
    expect(JSON.parse(provider.instances[0]!.files.get("/run/sbx/tags.json")!.content)).toEqual({ pr: "812", ref: "4f2a91c" })
    expect(envOf(provider)).toMatchObject({ SBX_PROFILE: "jobs", SBX_NAME: "job" })
    await run(engine.sleep("job"))
    await run(engine.tag("job", { ref: "9c0ffee" }, ["pr"]))
    await run(engine.up("job"))
    expect(JSON.parse(provider.instances.at(-1)!.files.get("/run/sbx/tags.json")!.content)).toEqual({ ref: "9c0ffee" })
  })

  test("refuses a command that is empty or a time limit that is not one", () => {
    expect(() => start({ command: "  " })).toThrow("command is a shell command line")
    expect(() => start({ command: "true", timeoutMinutes: -1 })).toThrow("timeout_minutes")
  })
})

describe("how a run ended", () => {
  test("is read out by `sbx wake --due`, kept in the knowledge store and noted on the sandbox, once", async () => {
    const kept = memoryStore()
    const { engine, provider, store } = await setup([start({ command: ".sbxctl/jobs/nightly.sh", store: kept, person: async () => "octo" })])
    await run(engine.up("job", { repo: "acme/app", unattended: true }))

    // Still running: nothing to note.
    ended(provider, { run: DONE.run, state: "running", startedAt: DONE.startedAt, unattended: true })
    await run(engine.wakeDue())
    expect(store.get("job")!.plugins.start?.last).toBeUndefined()
    expect(kept.kept.size).toBe(0)

    ended(provider)
    await run(engine.wakeDue())
    const at = `v1/repos/acme/app/people/octo/runs/items/job/${DONE.run}`
    expect(store.get("job")!.plugins.start!.last).toEqual({ run: DONE.run, exit: 0, startedAt: DONE.startedAt, endedAt: DONE.endedAt, timedOut: false, unattended: true, stored: at })
    expect(kept.kept.get(`${at}/log.txt`)).toBe(GATHERED.log)
    expect(kept.kept.get(`${at}/out/result.json`)).toBe('{"outcome":"noop"}')
    expect(kept.kept.get(`${at}/out/patches/0001.diff`)).toBe("--- a\n+++ b")
    // A path cannot climb out of the run, and what was too large is listed, not kept.
    expect(kept.kept.get(`${at}/out/escape.txt`)).toBe("out")
    expect([...kept.kept.keys()].some((key) => key.includes(".."))).toBe(false)
    const status = JSON.parse(kept.kept.get(`${at}/status.json`)!)
    expect(status).toMatchObject({ run: DONE.run, exit: 0, profile: "jobs", sandbox: "job", command: ".sbxctl/jobs/nightly.sh" })
    expect(status.files).toContainEqual({ path: "core.bin", size: 9000000, skipped: "larger than 1048576 bytes" })
    const index = kept.kept.get("v1/repos/acme/app/people/octo/runs/_index/job.jsonl")!.trim().split("\n").map((line) => JSON.parse(line))
    expect(index).toHaveLength(1)
    expect(index[0]).toMatchObject({ folder: "runs", id: DONE.run, source: "job", bodyKey: `${at}/log.txt`, extra: { exit: "0", profile: "jobs", unattended: "true", files: "3" } })
    // The sandbox is told, which is what lets it go to sleep.
    expect(provider.execs.some((call) => call.command.includes(`echo ${DONE.run} > /run/sbx/start/collected`))).toBe(true)
    expect(said.some((line) => line.startsWith("job: the start command ended with exit 0 after 288s"))).toBe(true)
    expect(sandboxReport(store.get("job")!).lastRun).toMatchObject({ run: DONE.run, exit: 0, timedOut: false, unattended: true, endedAt: new Date(DONE.endedAt * 1000).toISOString() })

    // The next minute: the same run is not kept again.
    const writes = kept.kept.size
    const gathers = provider.execs.filter((call) => call.command.startsWith("python3 /run/sbx/start/gather.py")).length
    await run(engine.wakeDue())
    expect(kept.kept.size).toBe(writes)
    expect(provider.execs.filter((call) => call.command.startsWith("python3 /run/sbx/start/gather.py")).length).toBe(gathers)
  })

  test("a run that hit its time limit is noted as failed, and a sandbox asleep is left alone", async () => {
    const { engine, provider, store } = await setup([start({ command: "sleep 9999", timeoutMinutes: 1 })])
    await run(engine.up("job"))
    ended(provider, { ...DONE, exit: 124, timedOut: true })
    await run(engine.wakeDue())
    // No knowledge store: noted on the sandbox only.
    expect(store.get("job")!.plugins.start!.last).toMatchObject({ exit: 124, timedOut: true, stored: null })
    await run(engine.sleep("job"))
    const before = provider.execs.length
    await run(engine.wakeDue())
    expect(provider.execs.length).toBe(before)
  })

  test("is kept before `sbx sleep` puts the sandbox to sleep, and a store that fails does not lose it", async () => {
    const failing: KnowledgeStore = { kind: "knowledge", name: "broken", description: "a store that is down", list: async () => [], get: async () => null, put: async () => Promise.reject(new Error("the bucket is gone")) }
    const { engine, provider, store } = await setup([start({ command: "true", store: failing })])
    await run(engine.up("job"))
    ended(provider)
    await run(engine.sleep("job"))
    expect(store.get("job")!.plugins.start!.last).toMatchObject({ run: DONE.run, exit: 0, stored: null })
    expect(said.some((line) => line.includes("was not kept in a store that is down (the bucket is gone)"))).toBe(true)
  })

  test("without python3 in the sandbox the log is still kept", async () => {
    const kept = memoryStore()
    const { engine, provider } = await setup([start({ command: "true", store: kept, person: async () => "octo" })])
    await run(engine.up("job"))
    provider.exec = (command) => {
      if (command.includes("cat /run/sbx/state")) return { stdout: "ready\n" }
      if (command.startsWith("cat /var/lib/sbx/start/status")) return { stdout: `${JSON.stringify(DONE)}\n` }
      if (command.startsWith("python3 /run/sbx/start/gather.py")) return { code: 127, stderr: "bash: python3: command not found\n" }
      if (command.startsWith("tail -c 262144 /var/log/sbx-start.log")) return { stdout: "just the log\n" }
      return {}
    }
    await run(engine.wakeDue())
    expect(kept.kept.get(`v1/repos/_none/_none/people/octo/runs/items/job/${DONE.run}/log.txt`)).toBe("just the log\n")
  })
})

describe("the files a run left", () => {
  test("are kept under names that never collide, and are read back as they were", async () => {
    const names = ["report a.txt", "report_a.txt", "report+a.txt", "report+20a.txt", ".hidden", "dir/.env", "héllo wörld.md", "a/b/c.json", "we ird/na:me@x.txt"]
    const keys = names.map(fileKey)
    expect(new Set(keys).size).toBe(names.length)
    for (const key of keys) expect(key).toMatch(/^[A-Za-z0-9_+./-]+$/)
    for (const key of keys) for (const piece of key.split("/")) expect(piece.startsWith(".")).toBe(false)
    expect(keys.map(fileName)).toEqual(names)
    // A path cannot climb out, whatever it says.
    expect(fileKey("../../etc/passwd")).toBe("etc/passwd")
    expect(fileKey("a/./b//c")).toBe("a/b/c")

    const kept = memoryStore()
    const { engine, provider } = await setup([start({ command: "true", store: kept, person: async () => "octo" })])
    await run(engine.up("job"))
    ended(provider, DONE, { log: "", files: [{ path: "report a.txt", size: 1, text: "space" }, { path: "report_a.txt", size: 1, text: "underscore" }] })
    await run(engine.wakeDue())
    const at = `v1/repos/_none/_none/people/octo/runs/items/job/${DONE.run}/out`
    expect(kept.kept.get(`${at}/report+20a.txt`)).toBe("space")
    expect(kept.kept.get(`${at}/report_a.txt`)).toBe("underscore")
  })

  test("are gathered as text, within bounds, with what is left out listed", async () => {
    const out = join(TMP, "out")
    mkdirSync(join(out, "nested"), { recursive: true })
    writeFileSync(join(out, "result.json"), '{"ok":true}')
    writeFileSync(join(out, "nested", "notes.md"), "héllo\n")
    writeFileSync(join(out, "blob.bin"), Buffer.from([0xff, 0xfe, 0x00, 0x80]))
    writeFileSync(join(out, "huge.txt"), "x".repeat(1024 * 1024 + 1))
    const log = join(TMP, "start.log")
    writeFileSync(log, "one\ntwo\n")
    const ran = Bun.spawnSync(["python3", join(import.meta.dir, "../src/plugins/start/guest/gather.py")], { env: { ...process.env, SBX_START_OUT: out, SBX_START_LOG: log } })
    expect(ran.exitCode).toBe(0)
    const got = JSON.parse(ran.stdout.toString()) as { log: string; files: Array<{ path: string; size: number; text?: string; skipped?: string }> }
    expect(got.log).toBe("one\ntwo\n")
    const byPath = Object.fromEntries(got.files.map((file) => [file.path, file]))
    expect(byPath["result.json"]).toEqual({ path: "result.json", size: 11, text: '{"ok":true}' })
    expect(byPath["nested/notes.md"]!.text).toBe("héllo\n")
    expect(byPath["blob.bin"]).toMatchObject({ skipped: "not text" })
    expect(byPath["huge.txt"]).toMatchObject({ skipped: "larger than 1048576 bytes" })
  })
})

describe("a profile whose sandboxes start every wake from its image", () => {
  test("wakes from the image, not from the snapshot the last wake left; `sbx restore` wakes from the snapshot and runs nothing", async () => {
    const { engine, provider, store } = await setup([start({ command: "true" })], { fresh: true })
    await run(engine.up("job"))
    expect(provider.requests.at(-1)!.image).toHaveProperty("spec")
    await run(engine.sleep("job"))
    const snapshot = store.get("job")!.snapshotId
    expect(snapshot).not.toBeNull()

    await run(engine.up("job"))
    expect(provider.requests.at(-1)!.image).toHaveProperty("spec")
    expect(said).toContain("waking job from the profile's image")

    await run(engine.sleep("job"))
    await run(engine.restore("job"))
    expect(provider.requests.at(-1)!.image).toEqual({ snapshot: store.get("job")!.snapshotId! })
    expect(envOf(provider)).toMatchObject({ SBX_START_SKIP: "1" })
  })

  test("a new sandbox made from a snapshot that was asked for by name starts from that snapshot", async () => {
    const { engine, provider, store } = await setup([start({ command: "true" })], { fresh: true })
    await run(engine.up("job"))
    await run(engine.sleep("job"))
    const snapshot = store.get("job")!.snapshotId!
    await run(engine.up("fork", { snapshot }))
    expect(provider.requests.at(-1)!.image).toEqual({ snapshot })
  })

  test("a profile that does not ask for it wakes from its snapshot, as before", async () => {
    const { engine, provider, store } = await setup([start({ command: "true" })])
    await run(engine.up("job"))
    await run(engine.sleep("job"))
    await run(engine.up("job"))
    expect(provider.requests.at(-1)!.image).toEqual({ snapshot: store.get("job")!.snapshotId! })
  })
})

describe("a profile that makes a new sandbox for each run ([schedule])", () => {
  const PLAN = { cron: "0 6 * * *", tz: "UTC", owner: "", keepFailed: true }
  const at = (iso: string) => Date.parse(iso) / 1000
  // An unshared profile keeps its schedule's notes on this machine.
  beforeEach(() => rmSync(join(STATE_DIR, "schedules"), { recursive: true, force: true }))

  test("makes one from the image when due, skips a run while the last is awake, and removes one that succeeded once it slept", async () => {
    const { engine, provider, store } = await setup([start({ command: "true" })], { schedule: PLAN })
    // The first look only notes when the schedule was set: nothing from before is made up for.
    expect(await run(engine.scheduledRuns(at("2026-12-10T06:30:00Z")))).toEqual([])
    expect(await run(engine.scheduledRuns(at("2026-12-11T05:59:00Z")))).toEqual([])
    expect(await run(engine.scheduledRuns(at("2026-12-11T06:00:20Z")))).toEqual([{ sandbox: "jobs-12110600", outcome: "made" }])
    const made = store.get("jobs-12110600")!
    expect(made.status).toBe("awake")
    expect(made.plugins.core?.tags).toEqual({ schedule: "jobs" })
    expect(provider.requests.at(-1)!.image).toHaveProperty("spec")
    expect(envOf(provider)).toMatchObject({ SBX_START_UNATTENDED: "1" })
    // Once a minute is enough.
    expect(await run(engine.scheduledRuns(at("2026-12-11T06:00:50Z")))).toEqual([])
    // The next day it is still at work: that run is skipped, not stacked.
    expect(await run(engine.scheduledRuns(at("2026-12-12T06:00:10Z")))).toEqual([{ sandbox: "jobs-12110600", outcome: "busy" }])
    // It ended, its result was read out, and it slept: it goes, and the next run is made.
    ended(provider)
    await run(engine.wakeDue())
    await run(engine.sleep("jobs-12110600"))
    expect(await run(engine.scheduledRuns(at("2026-12-13T06:00:10Z")))).toEqual([
      { sandbox: "jobs-12110600", outcome: "removed", exit: 0 },
      { sandbox: "jobs-12130600", outcome: "made" },
    ])
    expect(store.get("jobs-12110600")).toBeNull()
    // Sandboxes people made in the profile are never touched.
    await run(engine.up("mine"))
    await run(engine.sleep("mine"))
    await run(engine.scheduledRuns(at("2026-12-13T06:30:00Z")))
    expect(store.get("mine")).not.toBeNull()
  })

  test("a run whose sandbox went to sleep by itself, with nobody looking, does not hold up the next one", async () => {
    const { engine, provider, store } = await setup([start({ command: "true" })], { schedule: PLAN })
    await run(engine.scheduledRuns(at("2026-12-10T06:30:00Z")))
    await run(engine.scheduledRuns(at("2026-12-11T06:00:20Z")))
    ended(provider)
    await run(engine.wakeDue())
    provider.exit(store.get("jobs-12110600")!.instanceId!)
    expect(store.get("jobs-12110600")!.status).toBe("awake")
    // Its snapshot is still being written: over it is not, yet.
    provider.failing.exitSnapshot = "still being written"
    expect(await run(engine.scheduledRuns(at("2026-12-11T07:00:00Z")))).toEqual([])
    delete provider.failing.exitSnapshot
    expect(await run(engine.scheduledRuns(at("2026-12-12T06:00:10Z")))).toEqual([
      { sandbox: "jobs-12110600", outcome: "removed", exit: 0 },
      { sandbox: "jobs-12120600", outcome: "made" },
    ])
  })

  test("keeps the newest failed run asleep to look into and removes the older ones; keep_failed = false keeps none", async () => {
    const { engine, provider, store } = await setup([start({ command: "false" })], { schedule: PLAN })
    ended(provider, { ...DONE, exit: 1 })
    await run(engine.scheduledRuns(at("2026-12-10T05:00:00Z")))
    for (const day of ["11", "12"]) {
      await run(engine.scheduledRuns(at(`2026-12-${day}T06:00:05Z`)))
      await run(engine.wakeDue())
      await run(engine.sleep(`jobs-12${day}0600`))
    }
    expect(await run(engine.scheduledRuns(at("2026-12-12T07:00:00Z")))).toEqual([{ sandbox: "jobs-12110600", outcome: "removed", exit: 1 }])
    expect(store.get("jobs-12120600")!.status).toBe("asleep")

    const strict = await setup([start({ command: "false" })], { schedule: { ...PLAN, keepFailed: false } })
    ended(strict.provider, { ...DONE, exit: 1 })
    rmSync(join(STATE_DIR, "schedules"), { recursive: true, force: true })
    await run(strict.engine.scheduledRuns(at("2026-12-10T05:00:00Z")))
    await run(strict.engine.scheduledRuns(at("2026-12-11T06:00:05Z")))
    await run(strict.engine.wakeDue())
    await run(strict.engine.sleep("jobs-12110600"))
    expect(await run(strict.engine.scheduledRuns(at("2026-12-11T07:00:00Z")))).toEqual([{ sandbox: "jobs-12110600", outcome: "removed", exit: 1 }])
  })

  test("one asked for is made now, beside the cron line, and not while the last is going", async () => {
    const { engine, store } = await setup([start({ command: "true" })], { schedule: PLAN })
    await run(engine.scheduledRuns(at("2026-12-10T05:00:00Z")))
    expect(await run(engine.scheduledRuns(at("2026-12-11T05:58:00Z"), { asked: true }))).toEqual([{ sandbox: "jobs-12110558", outcome: "made" }])
    expect(store.get("jobs-12110558")!.plugins.core?.tags).toEqual({ schedule: "jobs" })
    expect(await run(engine.scheduledRuns(at("2026-12-11T05:59:00Z"), { asked: true }))).toEqual([{ sandbox: "jobs-12110558", outcome: "busy" }])
    // Its line is as it was: due at six, when it finds that one still going.
    expect(await run(engine.scheduledRuns(at("2026-12-11T06:00:05Z")))).toEqual([{ sandbox: "jobs-12110558", outcome: "busy" }])
    // Without a look at the schedule before, too.
    rmSync(join(STATE_DIR, "schedules"), { recursive: true, force: true })
    const fresh = await setup([start({ command: "true" })], { schedule: PLAN })
    expect(await run(fresh.engine.scheduledRuns(at("2026-12-20T09:00:00Z"), { asked: true }))).toEqual([{ sandbox: "jobs-12200900", outcome: "made" }])
    const none = await setup([start({ command: "true" })])
    expect(await run(none.engine.scheduledRuns(at("2026-12-20T09:00:00Z"), { asked: true }))).toEqual([])
  })

  test("what was made and how it ended is noted for everyone, as its sandbox is gone", async () => {
    const shared = fileState({ path: join(TMP, "runs-noted.db") })
    const { engine, provider } = await setup([start({ command: "true" })], { schedule: PLAN }, shared)
    const recent = async () => ((await run(engine.lastRun))?.recent ?? []).map(({ at: _, ...o }) => o)
    await run(engine.wakeDue())
    await run(engine.scheduledRuns(at("2026-12-11T05:58:00Z"), { asked: true }))
    await run(engine.scheduledRuns(at("2026-12-11T05:58:30Z"), { asked: true }))
    expect(await recent()).toEqual([{ sandbox: "jobs-12110558", outcome: "made" }])
    ended(provider)
    await run(engine.wakeDue())
    await run(engine.sleep("jobs-12110558"))
    await run(engine.scheduledRuns(at("2026-12-11T06:30:00Z")))
    // A look that finds nothing to do keeps them.
    await run(engine.wakeDue())
    expect(await recent()).toEqual([
      { sandbox: "jobs-12110558", outcome: "removed", exit: 0 },
      { sandbox: "jobs-12110558", outcome: "made" },
    ])
  })

  test("two asked for at once, in different minutes, make one", async () => {
    const { engine, store } = await setup([start({ command: "true" })], { schedule: PLAN }, fileState({ path: join(TMP, "runs-at-once.db") }))
    const both = await Promise.all(["58", "59"].map((minute) => run(engine.scheduledRuns(at(`2026-12-11T05:${minute}:00Z`), { asked: true }))))
    expect(both.flat().map((one) => one.outcome).sort()).toEqual(["busy", "made"])
    expect(store.all()).toHaveLength(1)
    // And the lock is given back.
    expect(await run(engine.scheduledRuns(at("2026-12-11T06:10:00Z"), { asked: true }))).toEqual([{ sandbox: store.all()[0]!.name, outcome: "busy" }])
  })

  test("a run missed by more than an hour is not made up for, and a profile without a schedule makes none", async () => {
    const { engine } = await setup([start({ command: "true" })], { schedule: PLAN })
    await run(engine.scheduledRuns(at("2026-12-10T05:00:00Z")))
    expect(await run(engine.scheduledRuns(at("2026-12-10T09:00:00Z")))).toEqual([])
    const none = await setup([start({ command: "true" })])
    expect(await run(none.engine.scheduledRuns(at("2026-12-11T06:00:00Z")))).toEqual([])
    expect(none.store.all()).toEqual([])
  })
})
