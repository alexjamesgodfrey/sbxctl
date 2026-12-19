/**
 * The plugin matrix on a control plane (control.ts, children.ts): a run inside a sandbox against a
 * stand-in for its own sbx, runs merged into one, and a run submitted and waited for against a
 * stand-in for the control plane.
 */
import { describe, expect, test } from "bun:test"
import { runChildren, validInput, type Ran } from "./children.ts"
import { mergeRuns, runProfile, type MatrixConfig } from "./control.ts"
import type { MatrixEvent } from "./events.ts"

const ok = (out = ""): Ran => ({ code: 0, out, err: "", ms: 5 })

describe("a run inside a sandbox", () => {
  test("makes, looks inside, sleeps, wakes and removes a child on each provider", async () => {
    const calls: string[][] = []
    let n = 0
    const sbx = async (args: ReadonlyArray<string>): Promise<Ran> => {
      calls.push([...args])
      if (args[0] === "spawn") return ok(JSON.stringify({ sandbox: { name: `kid-${args[2]}-${++n}` } }))
      if (args[0] === "run" && args.at(-1) === "cat /work/.matrix-kept") return ok("kept\n")
      // nitro's child doesn't wake: its cell fails, and it is removed all the same.
      if (args[0] === "up" && String(args[1]).startsWith("kid-nitro")) return { code: 1, out: "", err: "sbx: no answer\n", ms: 5 }
      return ok("1.0\n")
    }
    const events: MatrixEvent[] = []
    const cells = await runChildren(validInput({ stack: "agents", providers: ["modal", "nitro"], plugins: ["claude", "sleep"], resources: { cpu: 2, memoryMiB: 4096 } }), sbx, (e) => events.push(e))
    const modal = cells.find((c) => c.provider === "modal")!
    const nitro = cells.find((c) => c.provider === "nitro")!
    expect(modal.status).toBe("planned")
    expect(modal.checks.map((c) => c.id)).toEqual(["created", "plugin:claude", "plugin:sleep", "wrote", "slept", "woke", "kept", "removed"])
    expect(modal.resources).toEqual({ cpu: 2, memoryMiB: 4096 })
    expect(nitro.status).toBe("failed")
    expect(nitro.checks.map((c) => c.id).slice(-2)).toEqual(["woke", "removed"])
    // Each child is removed, and spawned on its own provider.
    expect(calls.filter((c) => c[0] === "rm").map((c) => c[1]).sort()).toEqual(cells.map((c) => c.checks[0]!.detail!.split(",")[0]).sort())
    expect(calls.filter((c) => c[0] === "spawn").map((c) => c[2]).sort()).toEqual(["modal", "nitro"])
    expect(events[0]).toMatchObject({ type: "begin", tier: "live", ids: ["modal/agents", "nitro/agents"] })
    expect(events.at(-1)).toMatchObject({ type: "end", passed: 1, failed: 1 })
  })

  test("a child that was never made is not removed, and the cell says why", async () => {
    const calls: string[][] = []
    const sbx = async (args: ReadonlyArray<string>): Promise<Ran> => {
      calls.push([...args])
      return args[0] === "spawn" ? { code: 1, out: "", err: "sbx: depth_limit_reached\n", ms: 3 } : ok()
    }
    const [cell] = await runChildren(validInput({ stack: "bare", providers: ["modal"], plugins: [] }), sbx, () => {})
    expect(cell!.status).toBe("failed")
    expect(cell!.checks[0]!.detail).toContain("depth_limit_reached")
    expect(calls.some((c) => c[0] === "rm")).toBe(false)
  })

  test("refuses an input that isn't one", () => {
    expect(() => validInput({ providers: ["modal"] })).toThrow("stack")
    expect(() => validInput({ stack: "x", providers: ["modal; rm -rf /"] })).toThrow("providers")
  })
})

const config: MatrixConfig = {
  url: "https://control.example.com",
  profiles: [
    { profile: "matrix-agents", stack: "agents", providers: ["modal", "nitro"], plugins: ["claude"] },
    { profile: "matrix-bare", stack: "bare", providers: ["modal", "nitro"], plugins: [] },
  ],
}

describe("runs as one", () => {
  test("puts each run's cells on one clock and stands in for a run that reported nothing", () => {
    const begin = (at: string, stack: string): MatrixEvent => ({ type: "begin", at, tier: "live", title: "t", providers: [], stacks: [], cells: 1, ids: [`modal/${stack}`] })
    const cell = (stack: string, t1: number): MatrixEvent => ({ type: "cell", cell: { id: `modal/${stack}`, provider: "modal", stack, status: "planned", t0: 0, t1, plugins: [], checks: [{ id: "created", label: "made", ok: true, t: t1 }] } })
    const events = mergeRuns(config, [
      { entry: config.profiles[0]!, events: [begin("2026-12-17T10:00:00.000Z", "agents"), cell("agents", 1000)], ms: 2000, at: "2026-12-17T10:00:00.000Z" },
      { entry: config.profiles[1]!, events: [], error: "the run failed: no sandbox", ms: 500, at: "2026-12-17T10:00:03.000Z" },
    ])
    expect(events[0]).toMatchObject({ type: "begin", tier: "live", ids: ["modal/agents", "modal/bare", "nitro/agents", "nitro/bare"] })
    const cells = events.filter((e): e is Extract<MatrixEvent, { type: "cell" }> => e.type === "cell").map((e) => e.cell)
    // The first run's own cell, and a failed one for each cell it and the second run never reported.
    expect(cells.find((c) => c.id === "modal/agents")!.status).toBe("planned")
    expect(cells.find((c) => c.id === "nitro/agents")!.checks[0]!.detail).toContain("reported nothing")
    const bare = cells.find((c) => c.id === "modal/bare")!
    expect(bare.status).toBe("failed")
    expect(bare.t0).toBe(3000)
    expect(bare.checks[0]!.detail).toBe("the run failed: no sandbox")
    expect(events.at(-1)).toMatchObject({ type: "end", passed: 1, failed: 3 })
  })
})

describe("a profile run on the control plane", () => {
  test("is submitted with the key, waited for, and its events read back", async () => {
    const seen: Array<{ url: string; auth: string | null; body?: unknown }> = []
    let polls = 0
    const outputs = { "events.jsonl": `${JSON.stringify({ type: "begin", at: "2026-12-17T10:00:00.000Z" })}\n${JSON.stringify({ type: "cell", cell: { id: "modal/agents" } })}\n` }
    const fake = (async (url: string, init?: RequestInit) => {
      seen.push({ url, auth: new Headers(init?.headers).get("authorization"), ...(init?.body ? { body: JSON.parse(String(init.body)) } : {}) })
      if (init?.method === "POST") return Response.json({ id: "r1", status: "queued", statusUrl: "/v1/profiles/matrix-agents/runs/r1", sandbox: "matrix-agents-r1" }, { status: 202 })
      polls++
      return Response.json(polls < 2 ? { id: "r1", status: "running" } : { id: "r1", status: "succeeded", outputs })
    }) as unknown as typeof fetch
    const done = await runProfile({ ...config, sbxctl: "abc123" }, config.profiles[0]!, "sbxrun_key", { fetch: fake, pollMs: 1 })
    expect(done.error).toBeUndefined()
    expect(done.events.map((e) => e.type)).toEqual(["begin", "cell"])
    expect(seen[0]).toMatchObject({ url: "https://control.example.com/v1/profiles/matrix-agents/runs", auth: "Bearer sbxrun_key" })
    expect((seen[0]!.body as { input: unknown }).input).toMatchObject({ sbxctl: "abc123", stack: "agents", providers: ["modal", "nitro"], plugins: ["claude"] })
    expect(seen.at(-1)!.url).toBe("https://control.example.com/v1/profiles/matrix-agents/runs/r1")
  })

  test("a run the control plane won't take says why", async () => {
    const fake = (async () => Response.json({ error: "This admin cannot submit runs here." }, { status: 403 })) as unknown as typeof fetch
    const done = await runProfile(config, config.profiles[0]!, "sbxrun_key", { fetch: fake, pollMs: 1 })
    expect(done.events).toEqual([])
    expect(done.error).toContain("403 This admin cannot submit runs here.")
  })
})

describe("the run keys", () => {
  const k = (c: string) => `sbxrun_${c.repeat(43)}`
  test("one for each profile, from a JSON object; a lone key only for a config of one profile", async () => {
    const { keysOf } = await import("./control.ts")
    const keys = keysOf(JSON.stringify({ "matrix-agents": k("a"), "matrix-bare": k("b") }), config)
    expect(keys("matrix-agents")).toBe(k("a"))
    expect(keys("matrix-bare")).toBe(k("b"))
    expect(keys("other")).toBeUndefined()
    expect(() => keysOf(k("a"), config)).toThrow("one key for several profiles")
    expect(keysOf(k("a"), { ...config, profiles: [config.profiles[0]!] })("matrix-agents")).toBe(k("a"))
    expect(() => keysOf(JSON.stringify({ "matrix-agents": "secret" }), config)).toThrow("not a run key")
  })

  test("or the fields of the key secret, by profile", async () => {
    const { keysOf } = await import("./control.ts")
    const keys = keysOf({ "matrix-agents": k("a"), "matrix-bare": k("b") }, config)
    expect(keys("matrix-bare")).toBe(k("b"))
    expect(() => keysOf({ "matrix-agents": "secret" }, config)).toThrow("not a run key")
  })
})

describe("making run keys (keys.ts)", () => {
  type Sent = { method: string; path: string; body?: unknown }
  const controlPlane = (answer: (s: Sent) => { status: number; error?: string } = () => ({ status: 200 })) => {
    const sent: Sent[] = []
    const call = async (method: "PUT" | "DELETE", path: string, body?: unknown) => {
      const s = { method, path, ...(body === undefined ? {} : { body }) }
      sent.push(s)
      const a = answer(s)
      return { ok: a.status < 300, status: a.status, ...(a.error ? { error: a.error } : {}) }
    }
    return { sent, call }
  }

  test("a new key for each profile, registered by its digest only", async () => {
    const { makeKeys } = await import("./keys.ts")
    const { isRunKey } = await import("./control.ts")
    const { createHash } = await import("node:crypto")
    const cp = controlPlane()
    const keys = await makeKeys(config, "people", cp.call)
    expect(Object.keys(keys)).toEqual(config.profiles.map((p) => p.profile))
    for (const key of Object.values(keys)) expect(isRunKey(key)).toBe(true)
    expect(new Set(Object.values(keys)).size).toBe(config.profiles.length)
    expect(cp.sent.map((s) => `${s.method} ${s.path}`)).toEqual(config.profiles.map((p) => `PUT /v1/profiles/${p.profile}/run-keys/people`))
    cp.sent.forEach((s, i) => {
      const key = keys[config.profiles[i]!.profile]!
      expect(s.body).toEqual({ sha256: createHash("sha256").update(key).digest("hex") })
      expect(JSON.stringify(s.body)).not.toContain(key)
    })
  })

  test("--rotate revokes the name's keys first; a name in use without it says so", async () => {
    const { makeKeys } = await import("./keys.ts")
    const cp = controlPlane()
    await makeKeys(config, "people", cp.call, { rotate: true })
    expect(cp.sent.map((s) => s.method)).toEqual([...config.profiles.map(() => "DELETE"), ...config.profiles.map(() => "PUT")])
    const busy = controlPlane((s) => (s.path.includes("matrix-bare") ? { status: 409, error: "This name is in use. Revoke the old key or use another name." } : { status: 200 }))
    await expect(makeKeys(config, "people", busy.call)).rejects.toThrow(/\(--rotate replaces people's keys\); matrix-agents already have a new key/)
  })
})
