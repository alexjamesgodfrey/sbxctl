/**
 * The model proxy plugin: what it tells the agent plugins, and `sbx doctor`'s check, which asks
 * a proxy for its models the way an agent would. The proxy here is a local HTTP server.
 */
import { account, modelsFor } from "../src/core/shared.ts"
import { afterAll, describe, expect, test } from "bun:test"
import type { ProfileContext, Registry } from "../src/core/plugin.ts"
import { codex } from "../src/plugins/codex/index.ts"
import { models, PLACEHOLDER_TOKEN } from "../src/plugins/models/index.ts"

const seen: Array<{ path: string; authorization: string | null; apiKey: string | null }> = []
let accept = true
const proxy = Bun.serve({
  port: 0,
  hostname: "127.0.0.1",
  fetch: (request) => {
    const url = new URL(request.url)
    seen.push({ path: url.pathname, authorization: request.headers.get("authorization"), apiKey: request.headers.get("x-api-key") })
    if (url.pathname.startsWith("/broken")) return new Response("oops", { status: 500 })
    return accept ? Response.json({ data: [] }) : new Response("unauthorized", { status: 401 })
  },
})
const origin = `http://127.0.0.1:${proxy.port}`
afterAll(() => proxy.stop(true))

const context = () => ({ registry: { agents: [], sessionSources: [], mcpServers: [], lends: [], forwards: [], clientPorts: [], edge: { domains: [], hosts: [], secrets: [], exchanges: [] } } as Registry }) as unknown as ProfileContext
const doctor = (options: Parameters<typeof models>[0]) => Promise.resolve(models(options).doctor!(context())) as Promise<ReadonlyArray<{ level: string; label: string; fix?: string }>>

describe("what it tells the other plugins", () => {
  test("the endpoints for the agents and the tailnet address to make reachable", () => {
    const ctx = context()
    models({ anthropicBaseUrl: "https://model-host.example.ts.net:8318", openaiBaseUrl: "https://model-host.example.ts.net:8318/v1", forwards: ["model-host.example.ts.net:8318"] }).register!(ctx)
    expect(ctx.registry.models).toEqual({ owner: account(), anthropicBaseUrl: "https://model-host.example.ts.net:8318", openaiBaseUrl: "https://model-host.example.ts.net:8318/v1" })
    expect(ctx.registry.forwards).toEqual(["model-host.example.ts.net:8318"])
  })

  test("Codex goes through the proxy unless it has an API key", async () => {
    const ctx = { ...context(), registry: { agents: [], sessionSources: [], mcpServers: [], lends: [], forwards: [], clientPorts: [], edge: { domains: [], hosts: [], secrets: [], exchanges: [] }, models: { openaiBaseUrl: "https://model-host.example.ts.net:8318/v1" } }, sandbox: { owner: "" }, state: { get: () => ({}), set: () => {} }, planning: false } as never
    const env = async (auth?: "proxy" | "api-key") => (await Promise.resolve(codex(auth ? { auth } : {}).guest!(ctx)) as { env: Record<string, string> }).env
    for (const auth of [undefined, "proxy"] as const) {
      expect(await env(auth)).toEqual({ SBX_CODEX_AUTH: "proxy", SBX_OPENAI_BASE_URL: "https://model-host.example.ts.net:8318/v1" })
    }
    expect(await env("api-key")).toEqual({ SBX_CODEX_AUTH: "api-key", SBX_OPENAI_BASE_URL: "" })
  })
})

describe("doctor", () => {
  test("asks the proxy for its models with the token sandboxes send", async () => {
    accept = true
    seen.length = 0
    expect(await doctor({ openaiBaseUrl: `${origin}/v1` })).toEqual([{ level: "ok", label: `model proxy ${origin}` }])
    expect(await doctor({ anthropicBaseUrl: `${origin}/` })).toEqual([{ level: "ok", label: `model proxy ${origin}` }])
    expect(seen).toEqual([
      { path: "/v1/models", authorization: `Bearer ${PLACEHOLDER_TOKEN}`, apiKey: PLACEHOLDER_TOKEN },
      { path: "/v1/models", authorization: `Bearer ${PLACEHOLDER_TOKEN}`, apiKey: PLACEHOLDER_TOKEN },
    ])
  })

  test("a proxy that refuses that token is something to fix, with what to do", async () => {
    accept = false
    const [finding] = await doctor({ openaiBaseUrl: `${origin}/v1` })
    expect(finding).toMatchObject({ level: "fix", label: `model proxy ${origin}` })
    expect(finding!.fix).toContain(`add "${PLACEHOLDER_TOKEN}" to the proxy's accepted client keys`)
    accept = true
  })

  test("so is any other failure, and a proxy that isn't there", async () => {
    expect((await doctor({ openaiBaseUrl: `${origin}/broken/v1` }))[0]!.fix).toContain("HTTP 500")
    const [down] = await doctor({ openaiBaseUrl: "http://127.0.0.1:1/v1" })
    expect(down).toMatchObject({ level: "fix", label: "model proxy http://127.0.0.1:1" })
    expect(down!.fix).toContain("not reachable from this host")
  })

  test("nothing to check without an endpoint", async () => {
    expect(await doctor({ forwards: ["model-host.example.ts.net:8318"] })).toEqual([])
  })
})

describe("whose model proxy it is", () => {
  /** A plugin's own data about one sandbox, as the state database keeps it. */
  const data = () => {
    let kept: Record<string, unknown> = {}
    return { get: () => kept, set: (patch: Record<string, unknown>) => void (kept = { ...kept, ...patch }) }
  }
  const registry = { models: { anthropicBaseUrl: "https://proxy.example", owner: account() } }

  test("agents use yours in the sandboxes you made (and in ones from before sandboxes had owners)", () => {
    expect(modelsFor({ registry, sandbox: { owner: account() }, state: data(), planning: false })?.anthropicBaseUrl).toBe("https://proxy.example")
    expect(modelsFor({ registry, sandbox: { owner: "" }, state: data(), planning: false })?.anthropicBaseUrl).toBe("https://proxy.example")
    expect(modelsFor({ registry: {}, sandbox: { owner: account() }, state: data(), planning: false })).toBeUndefined()
  })

  test("never in a teammate's sandbox, which keeps its maker's: whoever wakes it, it is made the same", () => {
    const state = data()
    // Nothing kept yet: a sandbox its maker has not woken since sbx kept such things.
    expect(modelsFor({ registry, sandbox: { owner: "someone-else" }, state, planning: false })).toBeUndefined()
    expect(state.get()).toEqual({})
    // The maker wakes it: theirs is kept with it.
    process.env.SBX_USER = "someone-else"
    try {
      modelsFor({ registry: { models: { anthropicBaseUrl: "https://theirs.example" } }, sandbox: { owner: "someone-else" }, state, planning: false })
    } finally {
      delete process.env.SBX_USER
    }
    expect(state.get()).toEqual({ models: { anthropicBaseUrl: "https://theirs.example" } })
    // Anyone else, with a proxy of their own or with none (a scheduled wake): the maker's.
    expect(modelsFor({ registry, sandbox: { owner: "someone-else" }, state, planning: false })).toEqual({ anthropicBaseUrl: "https://theirs.example" })
    expect(modelsFor({ registry: {}, sandbox: { owner: "someone-else" }, state, planning: false })).toEqual({ anthropicBaseUrl: "https://theirs.example" })
    expect(state.get()).toEqual({ models: { anthropicBaseUrl: "https://theirs.example" } })
  })

  test("a maker who no longer has one takes it out of their sandbox; `sbx plan` keeps nothing", () => {
    const state = data()
    modelsFor({ registry, sandbox: { owner: account() }, state, planning: true })
    expect(state.get()).toEqual({})
    modelsFor({ registry, sandbox: { owner: account() }, state, planning: false })
    expect(state.get()).toEqual({ models: { anthropicBaseUrl: "https://proxy.example" } })
    modelsFor({ registry: {}, sandbox: { owner: account() }, state, planning: false })
    expect(state.get()).toEqual({ models: null })
  })

  test("the key that is added is the maker's too, by the name of its secret", () => {
    const plugin = models({ anthropicBaseUrl: "https://proxy.example/models", keySecret: "my-key" })
    const state = data()
    const said: string[] = []
    const ctx = (owner: string) => ({ sandbox: { name: "api", owner }, state, planning: false, say: (m: string) => void said.push(m) }) as never
    const rule = { domain: "proxy.example", secret: "my-key", headers: { Authorization: "Bearer $SBX_MODELS_KEY", "x-api-key": "$SBX_MODELS_KEY" } }
    const maker = account()
    expect(plugin.sandbox!(ctx(maker))).toEqual({ egress: [rule] })
    expect(state.get()).toEqual({ egress: { hosts: ["proxy.example"], keySecret: "my-key" } })
    // A scheduled wake has no proxy of its own, and is nobody's maker: it adds what was kept.
    process.env.SBX_USER = "cron"
    try {
      expect(models({}).sandbox!(ctx(maker))).toEqual({ egress: [rule] })
      expect(said).toEqual([])
      // A teammate with a proxy of their own is told that theirs is not what it gets.
      expect(models({ anthropicBaseUrl: "https://other.example", keySecret: "their-key" }).sandbox!(ctx(maker))).toEqual({ egress: [rule] })
      expect(said).toEqual([`your model proxy is not added to api: it is ${maker}'s sandbox, and keeps theirs`])
    } finally {
      delete process.env.SBX_USER
    }
  })
})
