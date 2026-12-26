/**
 * A way in to a port of a sandbox, made by the control plane itself (src/control/in-process.ts,
 * `wayIn`): when it starts no `sbx _connect` for one, and when it still does. The server is the
 * real one, on a loopback port; what it would start is a stand-in that notes that it was started.
 */
import { afterAll, describe, expect, test } from "bun:test"
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Effect, Layer } from "effect"
import type { Identity } from "../src/core/auth.ts"
import type { SandboxProviderShape } from "../src/core/provider.ts"
import type { Sandbox } from "../src/core/state.ts"
import { fakeProvider } from "./fake-provider.ts"

// core/host.ts reads these when it is first imported: point them at a temp dir before that.
const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-way-in-test-")))
process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")
delete process.env.SBX_TOKEN
delete process.env.SBX_SERVED
delete process.env.SBX_CONTROL
const { serve } = await import("../src/control/server.ts")
const { createInProcessRunner } = await import("../src/control/in-process.ts")
const { rootFromInput } = await import("../src/core/config.ts")
const { envOf } = await import("../src/core/context.ts")
const { SandboxProvider, SbxError } = await import("../src/core/provider.ts")
const state = await import("../src/core/state.ts")
afterAll(() => rmSync(TMP, { recursive: true, force: true }))

const SECRET = "s".repeat(40)
const record = (name: string, more: Partial<Sandbox> = {}): Sandbox => ({
  name, profile: "team", repo: null, branch: null, workdir: "/work", status: "awake", instanceId: `i-${name}`, snapshotId: null, snapshotHistory: [], createdAt: 1, wokeAt: 1, sleptAt: null, kind: "dev", owner: "bo", rev: 0,
  plugins: { core: { provider: "fake" }, gateway: { secret: SECRET } }, ...more,
})

interface Behaves {
  ephemeral?: boolean
  url?: string
  /** Called for each `find`; false: it no longer runs. */
  find?: () => Promise<boolean>
  token?: () => void
}
let worlds = 0
const world = (behaves: Behaves = {}) => {
  const dir = join(TMP, `w${++worlds}`)
  const base = fakeProvider({ name: "fake" })
  const tokens: Array<{ id: string; port: number; metadata: unknown; person: string | undefined }> = []
  const find = (id: string) =>
    Effect.tryPromise({
      try: async () => {
        if (!(await (behaves.find?.() ?? true))) return null
        return {
          id, exec: () => Effect.succeed({ code: 0, stdout: "", stderr: "" }), alive: Effect.succeed(true), snapshot: Effect.succeed("s"), terminate: Effect.void, tunnelUrl: () => Effect.succeed(""),
          connectToken: (port: number, metadata: string) =>
            Effect.try({
              try: () => {
                behaves.token?.()
                tokens.push({ id, port, metadata: JSON.parse(metadata), person: envOf("SBX_USER") })
                return { url: behaves.url ?? `https://${id}.example.com`, token: `made-here-${tokens.length}`, header: "X-Way-In" }
              },
              catch: (cause) => new SbxError({ message: (cause as Error).message }),
            }),
          sidecarExec: () => Effect.succeed({ code: 0, stdout: "", stderr: "" }),
        }
      },
      catch: (cause) => new SbxError({ message: (cause as Error).message }),
    })
  const layer = Layer.effect(
    SandboxProvider,
    Effect.map(SandboxProvider, (svc) => ({ ...svc, find, exitSnapshot: () => Effect.succeed({ snapshot: "left" }), ...(behaves.ephemeral ? { ephemeralConnectTokens: true } : {}) }) as SandboxProviderShape),
  ).pipe(Layer.provide(base.definition.layer))
  const people: Record<string, Identity> = Object.fromEntries(["ada", "bo", "cy"].map((person) => [person, { subject: `sub:${person}`, person, admin: person === "ada" }]))
  const root = rootFromInput(`${dir}.ts`, {
    profiles: {
      team: {
        provider: { ...base.definition, layer }, plugins: [], cpu: 2, memoryMiB: 4096, visibility: "owner",
        auth: { kind: "auth", name: "stub", description: "stub", signIn: () => ({ kind: "oidc", issuer: "https://issuer.example.com", clientId: "sbx", scopes: ["openid"] }), verify: async (token) => people[token]!, admit: (who) => people[who.person!]! },
        gateway: { domain: "previews.example.com", hosts: "subdomain", public: true, clientId: "" },
        ports: [{ name: "app", port: 3000 }],
      },
    },
  })
  const store = new state.Store(":memory:")
  store.put(record("api"))
  const started = `${dir}.started`
  writeFileSync(`${dir}.mjs`, `import { appendFileSync } from "node:fs"\nappendFileSync(${JSON.stringify(started)}, JSON.stringify(process.argv.slice(2)) + "\\n")\nconsole.log(JSON.stringify({ url: "https://from-a-process.example.com", token: "from-a-process" }))\n`)
  const children = (): string[][] => (existsSync(started) ? readFileSync(started, "utf8").trim().split("\n").map((line) => JSON.parse(line)) : [])
  const runner = (wayInWithinMs?: number) => createInProcessRunner({ root, store, ...(wayInWithinMs ? { wayInWithinMs } : {}) })
  const asked = { instance: "i-api", port: 2222, metadata: '{"user":"bo"}' }
  const bo = { profile: root.profile("team"), identity: people.bo!, person: {} }
  const served = async (use: (base: string, connect: (who: string, more?: object) => Promise<{ status: number; body: any }>) => Promise<void>) => {
    const srv = serve({ root, host: "127.0.0.1", port: 0, say: () => {}, store, wakeEveryMs: 0, self: [process.execPath, `${dir}.mjs`], inProcess: true })
    const at = `http://127.0.0.1:${srv.server.port}`
    try {
      await use(at, async (who, more = {}) => {
        const answer = await fetch(`${at}/v1/connect`, { method: "POST", headers: { authorization: `Bearer ${who}`, "content-type": "application/json" }, body: JSON.stringify({ profile: "team", instance: "i-api", port: 2222, ...more }) })
        return { status: answer.status, body: await answer.json() }
      })
    } finally {
      await srv.stop()
    }
  }
  return { store, tokens, children, runner, asked, bo, served }
}

describe("a way in for a provider whose tokens lead to its own proxy", () => {
  test("is made with no process started: its header, who asked, and what the sandbox hears of them", async () => {
    const w = world()
    await w.served(async (_at, connect) => {
      const made = await connect("bo", { metadata: '{"user":"root","from":"laptop"}' })
      expect(made).toEqual({ status: 200, body: { url: "https://i-api.example.com", token: "made-here-1", header: "X-Way-In" } })
      expect(w.tokens).toEqual([{ id: "i-api", port: 2222, metadata: { user: "bo", from: "laptop" }, person: "bo" }])
      expect((await Promise.all(Array.from({ length: 20 }, () => connect("ada")))).every((one) => one.status === 200)).toBe(true)
      expect(w.children()).toEqual([])
    })
  })

  test("the internal command that makes one says who asked too, whatever name was sent, to its end and streamed", async () => {
    for (const path of ["/v1/call", "/v1/run"]) {
      const w = world()
      await w.served(async (at) => {
        const send = async (who: string, argv: string[], stdin: string) =>
          (await fetch(`${at}${path}`, { method: "POST", headers: { authorization: `Bearer ${who}`, "content-type": "application/json" }, body: JSON.stringify({ profile: "team", argv, stdin }) })).text()
        const asked = (metadata: unknown) => JSON.stringify({ id: "i-api", action: "connect", port: 2222, metadata })
        await send("bo", ["_instance"], asked('{"user":"ada","from":"laptop"}'))
        await send("bo", ["--provider", "fake", "_instance"], asked('{"user":"ada"}'))
        await send("bo", ["--provider=fake", "_instance"], asked("not JSON"))
        // Two of a name: the last one counts, here and where it is read.
        await send("bo", ["_instance"], '{"id":"i-api","action":"exec","port":2222,"metadata":"{}","action":"connect","metadata":"{\\"user\\":\\"ada\\"}"}')
        expect(w.tokens.map((one) => one.metadata)).toEqual([{ user: "bo", from: "laptop" }, { user: "bo" }, { user: "bo" }, { user: "bo" }])
        // What is no connection goes on as it was sent.
        expect(await send("bo", ["_instance"], JSON.stringify({ id: "i-api", action: "alive" }))).toContain("alive")
        expect(await send("bo", ["_instance"], "not JSON")).toContain("reads a JSON request")
        expect(w.tokens).toHaveLength(4)
      })
    }
  })

  test("someone who may not see the sandbox gets none", async () => {
    const w = world()
    await w.served(async (_at, connect) => {
      expect((await connect("cy")).status).toBe(404)
      expect([w.tokens, w.children()]).toEqual([[], []])
    })
  })

  test("the gateway makes its own so too, and makes one anew when that is refused later", async () => {
    let refused = ""
    const proxy = Bun.serve({
      hostname: "0.0.0.0", port: 0,
      fetch: (request) => (request.headers.get("x-way-in") === refused ? new Response("no", { status: 401 }) : new Response("the app", { headers: { "x-sbx-forwarder": "ok" } })),
    })
    const w = world({ url: `http://0.0.0.0:${proxy.port}` })
    try {
      await w.served(async (at) => {
        const open = async () => (await fetch(`${at}/`, { headers: { host: "app.api.previews.example.com" } })).text()
        expect(await open()).toBe("the app")
        expect(await open()).toBe("the app")
        expect(w.tokens).toEqual([{ id: "i-api", port: 9933, metadata: { user: "bo", from: "gateway" }, person: "bo" }])
        refused = "Bearer made-here-1"
        expect(await open()).toBe("the app")
        expect([w.tokens.length, w.children()]).toEqual([2, []])
      })
    } finally {
      proxy.stop(true)
    }
  })

  test("a sandbox that went to sleep is said to be asleep, and noted", async () => {
    const w = world({ find: async () => false })
    await w.served(async (_at, connect) => {
      expect(await connect("bo")).toEqual({ status: 502, body: { error: expect.stringContaining("api is asleep; `sbx up api` first") } })
      expect(w.store.get("api")).toMatchObject({ status: "asleep", snapshotId: "left" })
      expect(w.children()).toEqual([])
    })
  })
})

describe("a process of its own is still asked", () => {
  test("when the way in lives with the process that asks: nothing is opened here", async () => {
    const w = world({ ephemeral: true })
    await w.served(async (_at, connect) => {
      expect((await connect("bo")).body.token).toBe("from-a-process")
      expect(w.tokens).toEqual([])
      expect(w.children()).toEqual([["-p", "team", "_connect", "i-api", "--port", "2222", "--metadata", '{"user":"bo"}']])
    })
  })

  test("when it leads to this machine though the provider did not say so, which is tried once", async () => {
    const w = world({ url: "http://127.0.0.1:9" })
    await w.served(async (_at, connect) => {
      for (let i = 0; i < 3; i++) expect((await connect("bo")).body.token).toBe("from-a-process")
      expect([w.tokens.length, w.children().length]).toEqual([1, 3])
    })
  })

  test("when the provider fails here, and here again once it doesn't", async () => {
    let failing = true
    const w = world({ token: () => { if (failing) throw new Error("too many requests") } })
    await w.served(async (_at, connect) => {
      expect((await connect("bo")).body.token).toBe("from-a-process")
      failing = false
      expect((await connect("bo")).body.token).toBe("made-here-1")
      expect(w.children()).toHaveLength(1)
    })
  })

  test("when it takes too long here: that instance's are then not tried here for a while, another's are", async () => {
    let hangs = true
    let finds = 0
    const w = world({ find: async () => (finds++, hangs && (await Bun.sleep(400)), true) })
    w.store.put(record("web"))
    const runner = w.runner(50)
    try {
      const at = performance.now()
      expect(await runner.wayIn(w.bo, [], w.asked)).toBeNull()
      expect(performance.now() - at).toBeLessThan(350)
      hangs = false
      expect(await runner.wayIn(w.bo, [], w.asked)).toBeNull()
      expect(finds).toBe(1)
      expect(await runner.wayIn(w.bo, [], { ...w.asked, instance: "i-web" })).toMatchObject({ token: "made-here-1" })
      // What was given up on makes no token later.
      await Bun.sleep(500)
      expect(w.tokens.map((one) => one.id)).toEqual(["i-web"])
    } finally {
      await runner.dispose()
    }
  })

  test("settings that change while it is made neither stop it nor what comes after", async () => {
    let changed = () => {}
    const w = world({ find: async () => (await Bun.sleep(5), changed(), await Bun.sleep(20), true) })
    const runner = w.runner()
    changed = () => runner.invalidateAll()
    try {
      const made = await Promise.all(Array.from({ length: 5 }, () => runner.wayIn(w.bo, [], w.asked)))
      expect(made.every((one) => one !== null && "token" in one)).toBe(true)
      expect(await runner.wayIn(w.bo, [], w.asked)).toMatchObject({ url: "https://i-api.example.com" })
    } finally {
      await runner.dispose()
    }
  })
})
