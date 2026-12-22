import { afterAll, expect, test } from "bun:test"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { profileRuns } from "../src/control/profile-runs.ts"

const dir = mkdtempSync(join(tmpdir(), "sbx-runs-"))
afterAll(() => rmSync(dir, { recursive: true, force: true }))
const endpoint = {
  command: 'cat "$SBX_INPUT" > "$SBX_OUT/result"; echo hidden > "$SBX_OUT/other"',
  concurrency: 1, retentionDays: 1, timeoutMinutes: 1, outputs: ["result"], submitters: [],
}
const identity = { subject: "member-1", person: "sam", admin: false }
const done = { stdout: "", stderr: "", document: null, exit: 0 }
const deferred = () => {
  let resolve!: () => void
  const promise = new Promise<void>((ready) => { resolve = ready })
  return { promise, resolve }
}

test("one fresh sandbox per unique key, bounded concurrency, selected outputs after removal, owner isolation", async () => {
  const created: string[] = []
  const removed: string[] = []
  const first = deferred(), release = deferred(), complete = deferred()
  const actor = {
    identity, endpoint,
    execute: async (args: string[], stdin?: string) => {
      if (args[0] === "up") {
        created.push(args[1]!)
        first.resolve()
        await release.promise
      }
      if (args[0] === "run") {
        const proc = Bun.spawn(args.slice(args.indexOf("--") + 1), { env: { ...process.env, TMPDIR: dir }, stdin: new Blob([stdin!]), stdout: "pipe", stderr: "pipe" })
        const stdout = await new Response(proc.stdout).text()
        return { ...done, exit: await proc.exited, stdout }
      }
      if (args[0] === "rm") {
        removed.push(args[1]!)
        if (removed.length === 2) complete.resolve()
      }
      return done
    },
  }
  const service = profileRuns({ path: ":memory:", resolve: async () => actor, remove: (_profile, sandbox) => actor.execute(["rm", sandbox, "--tree", "--force", "--json"]), say: () => {} })
  try {
    const request = { key: "one", input: { message: "a quote ' and $(echo command)" } }
    const submit = (key: string) => service.request(actor, "jobs", "submit", { ...request, key }) as { id: string; sandbox: string }
    const a = submit("one")
    const b = submit("two")
    await first.promise
    expect(submit("one").id).toBe(a.id)
    expect(created).toEqual([a.sandbox])
    expect(() => service.request(actor, "jobs", "submit", { ...request, input: "different" })).toThrow("different input")
    const c = submit("three")
    expect(service.request(actor, "jobs", "cancel", { id: c.id })).toMatchObject({ status: "cancelled" })
    release.resolve()
    await complete.promise
    expect(a.sandbox).not.toBe(b.sandbox)
    expect(created).toEqual([a.sandbox, b.sandbox])
    expect(removed).toEqual(created)
    const read = (id: string) => service.request(actor, "jobs", "read", { id }) as { sequence: number; outputs: object }
    expect(read(a.id).outputs).toEqual({ result: JSON.stringify(request.input) })
    const restricted = { ...actor, endpoint: { ...endpoint, mcpOutputs: [] } }
    expect((service.request(restricted, "jobs", "read", { id: a.id }, true) as { outputs: object }).outputs).toEqual({})
    expect(read(b.id).sequence).toBeGreaterThan(read(a.id).sequence)
    expect(service.request(actor, "jobs", "list", { after: read(a.id).sequence })).toMatchObject({ runs: [{ id: b.id, status: "succeeded" }] })
    expect(() => service.request(actor, "other", "read", { id: a.id })).toThrow("No such run")
    const other = { ...actor, identity: { ...identity, subject: "member-2" } }
    expect(service.request(other, "jobs", "list", {})).toEqual({ runs: [] })
    expect(service.request(actor, "jobs", "list", { key: "one" })).toMatchObject({ runs: [{ id: a.id }] })
    expect(service.request(actor, "jobs", "list", { key: "never-accepted" })).toEqual({ key: "never-accepted", runs: [] })
    const admin = { ...other, identity: { ...other.identity, admin: true } }
    expect(service.request(admin, "jobs", "list", { key: "one" })).toEqual({ key: "one", runs: [] })
    expect(created).toEqual([a.sandbox, b.sandbox])
    expect(() => service.request(other, "jobs", "cancel", { id: a.id })).toThrow("No such run")
  } finally { service.stop() }
})

test("restart never re-executes an interrupted task and still removes its sandbox", async () => {
  const starting = deferred(), release = deferred(), removed = deferred()
  const calls: string[] = []
  const actor = { identity, endpoint, execute: async (args: string[]) => {
    calls.push(args[0]!)
    if (args[0] === "up") {
      starting.resolve()
      await release.promise
    }
    if (args[0] === "rm") {
      expect(args).toEqual(["rm", expect.stringMatching(/^run-/), "--tree", "--force", "--json"])
      removed.resolve()
    }
    return done
  } }
  const path = join(dir, "restart.db")
  const open = () => profileRuns({ path, resolve: async () => actor, remove: (_profile, sandbox) => actor.execute(["rm", sandbox, "--tree", "--force", "--json"]), say: () => {} })
  const before = open()
  const request = { key: "abc", input: true }
  const run = before.request(actor, "jobs", "submit", request) as { id: string }
  await starting.promise
  before.stop()
  release.resolve()
  const after = open()
  try {
    await removed.promise
    expect(after.request(actor, "jobs", "submit", request)).toMatchObject({ id: run.id, status: "failed" })
    expect(calls).toEqual(["up", "rm"])
  } finally { after.stop() }
})

test("cleanup waits out a sandbox in the tree that is still waking, then removes the run's sandbox", async () => {
  const removed = deferred()
  const reports: string[] = []
  let rmCalls = 0
  const actor = { identity, endpoint, execute: async (args: string[]) => {
    if (args[0] === "rm") {
      rmCalls += 1
      if (rmCalls < 3) return { ...done, exit: 1, stderr: "sbx: removing kid-1\nsbx: kid-1 is busy: sam is waking it (for 11s now, on host). Try again shortly\n" }
      removed.resolve()
    }
    return done
  } }
  const service = profileRuns({ path: ":memory:", resolve: async () => actor, remove: (_profile, sandbox) => actor.execute(["rm", sandbox, "--tree", "--force", "--json"]), say: (line) => reports.push(line), busyRetry: { every: 10, within: 5_000 } })
  try {
    service.request(actor, "jobs", "submit", { key: "busy", input: true })
    await removed.promise
    expect(rmCalls).toBe(3)
    expect(reports.filter((line) => line.includes("cleanup will retry"))).toEqual([])
  } finally { service.stop() }
})

test("a cleanup that fails says why", async () => {
  const reported = deferred()
  const reports: string[] = []
  const actor = { identity, endpoint, execute: async (args: string[]) => {
    if (args[0] === "rm") return { ...done, exit: 1, stderr: "sbx: provider said no\n" }
    return done
  } }
  const service = profileRuns({ path: ":memory:", resolve: async () => actor, remove: (_profile, sandbox) => actor.execute(["rm", sandbox, "--tree", "--force", "--json"]), say: (line) => { reports.push(line); if (line.includes("cleanup will retry")) reported.resolve() }, busyRetry: { every: 10, within: 50 } })
  try {
    service.request(actor, "jobs", "submit", { key: "fails", input: true })
    await reported.promise
    expect(reports.find((line) => line.includes("cleanup will retry"))).toEndWith("sandbox cleanup will retry: sbx: provider said no")
  } finally { service.stop() }
})
