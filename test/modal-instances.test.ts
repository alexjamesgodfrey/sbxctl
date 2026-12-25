/**
 * Modal's provider over a stand-in for its SDK: which requests a command, a wake and a removal
 * cost, and what happens to a command whose sandbox is gone.
 */
import { afterAll, beforeEach, describe, expect, mock, test } from "bun:test"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Effect, ManagedRuntime } from "effect"

const TMP = mkdtempSync(join(tmpdir(), "sbx-modal-instances-"))
const STATE = process.env.SBX_STATE_DIR
process.env.SBX_STATE_DIR = join(TMP, "state")

class AlreadyExistsError extends Error {}
class NotFoundError extends Error {}
class Grpc extends Error {
  constructor(readonly code: number) {
    super(`grpc ${code}`)
  }
}

let calls: string[] = []
let made = 0
/** Names Modal says are taken, as while an instance shuts down. */
let taken = new Set<string>()
let creates: Array<{ name: string }> = []
/** How the next command ends, by instance: a refusal, or a failure once it runs. */
let refuse = new Map<string, number>()
let breaks = new Map<string, number>()
let stopped = new Set<string>()

const bytes = (text: string) => ({
  readBytes: async () => new TextEncoder().encode(text),
  getReader: () => new ReadableStream<Uint8Array>({ start: (c) => (c.enqueue(new TextEncoder().encode(text)), c.close()) }).getReader(),
})
const sandbox = (sandboxId: string, how: string) => ({
  sandboxId,
  poll: async () => (calls.push(`poll ${sandboxId}`), stopped.has(sandboxId) ? 137 : null),
  terminate: async () => void (calls.push(`terminate ${sandboxId}`), stopped.add(sandboxId)),
  exec: async (command: string[]) => {
    calls.push(`exec ${sandboxId} (${how}): ${command[2]}`)
    const code = refuse.get(sandboxId)
    if (code !== undefined) throw new Grpc(code)
    return {
      stdout: bytes("out\n"),
      stderr: bytes(""),
      wait: async () => {
        const lost = breaks.get(sandboxId)
        if (lost !== undefined) throw new Grpc(lost)
        return 0
      },
    }
  },
})

mock.module("modal", () => ({
  AlreadyExistsError,
  NotFoundError,
  InvalidError: class extends Error {},
  SnapshotCreationError: class extends Error {},
  OutboundPolicy: class {},
  OutboundRoute: { https: (x: unknown) => x },
  ModalClient: class {
    apps = { fromName: async () => ({}) }
    images = { fromId: async (imageId: string) => ({ imageId }) }
    sandboxes = {
      create: async (_app: unknown, _image: unknown, options: { name: string }) => {
        creates.push(options)
        if (taken.has(options.name)) throw new AlreadyExistsError(options.name)
        return sandbox(`sb-${++made}`, "kept")
      },
      fromId: async (id: string) => sandbox(id, "looked up"),
    }
    close() {}
  },
}))

const { modal } = await import("../src/providers/modal/index.ts")
const { SandboxProvider } = await import("../src/core/provider.ts")
type Shape = import("../src/core/provider.ts").SandboxProviderShape

const secrets = { kind: "secrets" as const, name: "test", description: "a test", read: async () => ({ token_id: "ak-test", token_secret: "as-test" }) }
const runtimes: Array<{ dispose: () => Promise<void> }> = []
const provider = async (): Promise<Shape> => {
  const rt = ManagedRuntime.make(modal({ secret: { from: secrets, name: "modal" } }).layer)
  runtimes.push(rt)
  return rt.runPromise(Effect.gen(function* () { return yield* SandboxProvider }))
}
const start = (p: Shape, name = "sbx-api") =>
  Effect.runPromise(
    p.create(
      { name, image: { snapshot: "im-1" }, command: ["true"], spec: { env: {}, egress: [], sidecars: [] }, cpu: 1, memoryMiB: 1024, timeoutSeconds: 60 },
      { announceBuild: () => {} },
    ),
  )

afterAll(async () => {
  for (const rt of runtimes) await rt.dispose()
  if (STATE === undefined) delete process.env.SBX_STATE_DIR
  else process.env.SBX_STATE_DIR = STATE
  mock.restore()
  rmSync(TMP, { recursive: true, force: true })
})
beforeEach(() => {
  calls = []
  creates = []
  taken = new Set()
  refuse = new Map()
  breaks = new Map()
  stopped = new Set()
})

describe("a command in a Modal sandbox", () => {
  test("goes over the connection there is, with nothing asked first", async () => {
    const p = await provider()
    const it = await start(p)
    expect(await Effect.runPromise(p.directExec!(it.id, "id"))).toEqual({ code: 0, stdout: "out\n", stderr: "" })
    expect(calls).toEqual([`exec ${it.id} (kept): id`])
  })

  test("in one this process has not met, is left to the lookup, which keeps it for the next", async () => {
    const p = await provider()
    expect(await Effect.runPromise(p.directExec!("sb-other", "id"))).toBeNull()
    expect(await Effect.runPromise(p.find("sb-other"))).not.toBeNull()
    expect((await Effect.runPromise(p.directExec!("sb-other", "id")))?.code).toBe(0)
    expect(calls).toEqual(["poll sb-other", "exec sb-other (looked up): id"])
  })

  test("refused because the sandbox stopped, never ran: it is left to the lookup", async () => {
    for (const code of [9, 5]) {
      const p = await provider()
      const it = await start(p)
      refuse.set(it.id, code)
      let started = false
      expect(await Effect.runPromise(p.directExec!(it.id, "id", { onStarted: () => { started = true } }))).toBeNull()
      expect(started).toBe(false)
      expect(await Effect.runPromise(p.directExec!(it.id, "id"))).toBeNull()
    }
  })

  test("whose connection is lost may have run: that is said, so that it is not run again", async () => {
    const p = await provider()
    const asking = await start(p, "sbx-b")
    refuse.set(asking.id, 14)
    // Once it runs, even what would have meant "never ran" before that.
    const after = await Promise.all([14, 9, 5].map(async (code) => {
      const it = await start(p, `sbx-a${code}`)
      breaks.set(it.id, code)
      return it
    }))
    for (const it of [...after, asking]) {
      let started = false
      await expect(Effect.runPromise(p.directExec!(it.id, "id", { onStarted: () => { started = true } }))).rejects.toThrow()
      expect(started).toBe(true)
    }
  })
})

describe("the name of a Modal sandbox's instance", () => {
  test("is another one right after a stop, while Modal holds the first", async () => {
    const p = await provider()
    const first = await start(p)
    taken.add("sbx-api")
    await Effect.runPromise(first.terminate)
    await start(p)
    expect(creates.map((c) => c.name)).toEqual(["sbx-api", expect.stringMatching(/^sbx-api-[0-9a-f]{6}$/)])
  })

  test("held by an instance that was not stopped here is in use", async () => {
    const p = await provider()
    taken.add("sbx-api")
    const refused = await Effect.runPromise(Effect.flip(p.create({ name: "sbx-api", image: { snapshot: "im-1" }, command: ["true"], spec: { env: {}, egress: [], sidecars: [] }, cpu: 1, memoryMiB: 1024, timeoutSeconds: 60 }, { announceBuild: () => {} })))
    expect(refused._tag).toBe("NameInUse")
  })
})
