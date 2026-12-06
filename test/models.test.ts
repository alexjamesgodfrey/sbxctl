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

const context = () => ({ registry: { agents: [], sessionSources: [], mcpServers: [], lends: [], forwards: [], clientPorts: [], edge: { domains: [], hosts: [], secrets: [] } } as Registry }) as unknown as ProfileContext
const doctor = (options: Parameters<typeof models>[0]) => Promise.resolve(models(options).doctor!(context())) as Promise<ReadonlyArray<{ level: string; label: string; fix?: string }>>

describe("what it tells the other plugins", () => {
  test("the endpoints for the agents and the tailnet address to make reachable", () => {
    const ctx = context()
    models({ anthropicBaseUrl: "https://model-host.example.ts.net:8318", openaiBaseUrl: "https://model-host.example.ts.net:8318/v1", forwards: ["model-host.example.ts.net:8318"] }).register!(ctx)
    expect(ctx.registry.models).toEqual({ owner: account(), anthropicBaseUrl: "https://model-host.example.ts.net:8318", openaiBaseUrl: "https://model-host.example.ts.net:8318/v1" })
    expect(ctx.registry.forwards).toEqual(["model-host.example.ts.net:8318"])
  })

  test("Codex goes through the proxy unless it has an API key", async () => {
    const ctx = { ...context(), registry: { agents: [], sessionSources: [], mcpServers: [], lends: [], forwards: [], clientPorts: [], edge: { domains: [], hosts: [], secrets: [] }, models: { openaiBaseUrl: "https://model-host.example.ts.net:8318/v1" } } } as never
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
  test("agents use it only in sandboxes its owner made (or ones from before owners)", () => {
    const registry = { models: { anthropicBaseUrl: "https://proxy.example", owner: account() } }
    expect(modelsFor({ registry, sandbox: { owner: account() } })?.anthropicBaseUrl).toBe("https://proxy.example")
    expect(modelsFor({ registry, sandbox: { owner: "" } })?.anthropicBaseUrl).toBe("https://proxy.example")
    expect(modelsFor({ registry, sandbox: { owner: "someone-else" } })).toBeUndefined()
    expect(modelsFor({ registry: {}, sandbox: { owner: account() } })).toBeUndefined()
  })
})
