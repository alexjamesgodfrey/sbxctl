/**
 * The S3 Connect plugin (src/plugins/s3): it links a sandbox to its maker's account by asking the
 * relay from outside the sandbox, and only hands the sandbox's T3 server what it signs and keeps.
 * The relay and the sandbox are stand-ins.
 */
import { describe, expect, test } from "bun:test"
import type { Instance, Registry, SandboxContext } from "../src/core/plugin.ts"
import { account } from "../src/core/shared.ts"
import { s3Connect } from "../src/plugins/s3/index.ts"

const RELAY = "https://relay.example.com"
const registry = (): Registry => ({ agents: [], sessionSources: [], mcpServers: [], lends: [], forwards: [], clientPorts: [{ name: "t3", port: 3773 }], edge: { domains: [], hosts: [], secrets: [] } })

const world = (linked = false, more: { account?: string; accounts?: Record<string, string> } = {}) => {
  const asked: Array<{ action: string; body: unknown }> = []
  const relay: Array<{ method: string; path: string; headers: Record<string, string>; body: unknown }> = []
  const state: Record<string, unknown> = {}
  const said: string[] = []
  const instance = {
    id: "i-1",
    exec: async (command: string, options?: { stdin?: string }) => {
      const action = command.split(" ").pop()!
      asked.push({ action, body: options?.stdin ? JSON.parse(options.stdin) : undefined })
      const answers: Record<string, unknown> = { state: { linked, relayUrl: RELAY }, proof: { signed: "proof" }, config: { ok: true } }
      return { code: 0, stdout: JSON.stringify(answers[action]), stderr: "" }
    },
  } as unknown as Instance
  const fetch = async (url: string, init: RequestInit) => {
    const path = url.replace(RELAY, "")
    relay.push({ method: String(init.method), path, headers: init.headers as Record<string, string>, body: init.body ? JSON.parse(String(init.body)) : undefined })
    const answers: Record<string, unknown> = {
      "/v1/client/environment-link-challenges": { challenge: "c1" },
      "/v1/client/environment-links": { ok: true, environmentId: "env-1", relayIssuer: RELAY, cloudUserId: "user_1", environmentCredential: "cred", cloudMintPublicKey: "key", endpointRuntime: null },
    }
    return new Response(JSON.stringify(answers[path] ?? { ok: true }))
  }
  const ctx = (owner: string) =>
    ({
      sandbox: { name: "api", owner },
      registry: registry(),
      state: { get: () => state, set: (patch: Record<string, unknown>) => Object.assign(state, patch) },
      say: (line: string) => void said.push(line),
      provider: { readSecret: async () => ({ S3_LINK_SECRET: "relaylink_s" }) },
    }) as unknown as SandboxContext
  const plugin = s3Connect({ relayUrl: RELAY, accounts: { [account()]: "me@example.com" }, ...more }, { fetch })
  return { asked, relay, state, said, instance, ctx, plugin }
}

describe("the S3 Connect plugin", () => {
  test("links a new sandbox to its maker's account, the relay asked from outside it", async () => {
    const w = world()
    await w.plugin.admit!(w.ctx(account()), w.instance)
    expect(w.relay.map((r) => `${r.method} ${r.path}`)).toEqual(["POST /v1/client/environment-link-challenges", "POST /v1/client/environment-links"])
    expect(w.relay[0]!.headers).toMatchObject({ authorization: "Bearer relaylink_s", "x-relay-link-for": "me@example.com" })
    // The sandbox signs the challenge, and is handed only its own credential.
    expect(w.asked.map((a) => a.action)).toEqual(["state", "proof", "config"])
    expect(w.asked[1]!.body).toMatchObject({ challenge: "c1", relayIssuer: RELAY, origin: { localHttpHost: "127.0.0.1", localHttpPort: 3773 } })
    expect(w.relay[1]!.body).toMatchObject({ proof: { signed: "proof" } })
    expect(w.asked[2]!.body).toEqual({ relayUrl: RELAY, relayIssuer: RELAY, cloudUserId: "user_1", environmentCredential: "cred", cloudMintPublicKey: "key", endpointRuntime: null })
    expect(JSON.stringify(w.asked)).not.toContain("relaylink_s")
    expect(w.state).toEqual({ environmentId: "env-1", email: "me@example.com", relayUrl: RELAY })
  })

  test("links to the account its maker keeps as theirs (s3.account), over the team's list", async () => {
    const w = world(false, { account: "mine@personal.example" })
    await w.plugin.admit!(w.ctx(account()), w.instance)
    expect(w.relay[0]!.headers).toMatchObject({ "x-relay-link-for": "mine@personal.example" })
    expect(w.state).toMatchObject({ email: "mine@personal.example" })
    // Theirs only: a sandbox someone else made is not linked to it.
    const theirs = world(false, { account: "mine@personal.example" })
    await theirs.plugin.admit!(theirs.ctx("someone-else"), theirs.instance)
    expect(theirs.relay).toEqual([])
  })

  test("leaves one that is linked, or someone else's, as it is", async () => {
    const linked = world(true)
    await linked.plugin.admit!(linked.ctx(account()), linked.instance)
    expect(linked.relay).toEqual([])
    const theirs = world()
    await theirs.plugin.admit!(theirs.ctx("someone-else"), theirs.instance)
    expect(theirs.asked).toEqual([])
  })

  test("a scheduled wake links it too, as its maker's; a wake someone asked for is left to admit", async () => {
    const scheduled = world()
    const unattended = { ...scheduled.ctx(account()), sandbox: { name: "api", owner: account(), unattended: true } } as unknown as SandboxContext
    await scheduled.plugin.afterBoot!(unattended, scheduled.instance)
    expect(scheduled.relay.map((r) => `${r.method} ${r.path}`)).toEqual(["POST /v1/client/environment-link-challenges", "POST /v1/client/environment-links"])
    expect(scheduled.state).toEqual({ environmentId: "env-1", email: "me@example.com", relayUrl: RELAY })
    const attended = world()
    await attended.plugin.afterBoot!(attended.ctx(account()), attended.instance)
    expect(attended.relay).toEqual([])
    // Someone else's is not linked by whoever happens to run the schedules.
    const theirs = world()
    await theirs.plugin.afterBoot!({ ...theirs.ctx("someone-else"), sandbox: { name: "api", owner: "someone-else", unattended: true } } as unknown as SandboxContext, theirs.instance)
    expect(theirs.relay).toEqual([])
  })

  test("a scheduled wake of someone known only by their sign-in links to the account the sandbox had before", async () => {
    // No [s3] accounts entry and no s3.account: the email came from their sign-in, which a schedule's wake has none of.
    const w = world(false, { accounts: {} })
    Object.assign(w.state, { environmentId: "env-0", email: "signed-in@example.com" })
    await w.plugin.afterBoot!({ ...w.ctx(account()), sandbox: { name: "api", owner: account(), unattended: true } } as unknown as SandboxContext, w.instance)
    expect(w.relay[0]!.headers).toMatchObject({ "x-relay-link-for": "signed-in@example.com" })
    expect(w.state).toMatchObject({ environmentId: "env-1", email: "signed-in@example.com" })
    // With nothing to go by, it says so and links nothing.
    const none = world(false, { accounts: {} })
    await none.plugin.afterBoot!({ ...none.ctx(account()), sandbox: { name: "api", owner: account(), unattended: true } } as unknown as SandboxContext, none.instance)
    expect(none.relay).toEqual([])
    expect(none.said.join(" ")).toContain("no S3 Connect account")
  })

  test("a sandbox whose T3 server is a new one takes the old server's link away, and keeps it in mind until the relay lets go", async () => {
    // What was noted of the server before: another environment than the one it is linked as now.
    const w = world()
    Object.assign(w.state, { environmentId: "env-0", email: "me@example.com" })
    await w.plugin.admit!(w.ctx(account()), w.instance)
    expect(w.relay.map((r) => `${r.method} ${r.path}`)).toEqual(["POST /v1/client/environment-link-challenges", "POST /v1/client/environment-links", "DELETE /v1/client/environment-links/env-0"])
    expect(w.state).toEqual({ environmentId: "env-1", email: "me@example.com", relayUrl: RELAY, stale: [] })
    // The same server linked again (its link was revoked): nothing of its own is taken away.
    const same = world()
    Object.assign(same.state, { environmentId: "env-1", email: "me@example.com" })
    await same.plugin.admit!(same.ctx(account()), same.instance)
    expect(same.relay.some((r) => r.method === "DELETE")).toBe(false)
    expect(same.state).toEqual({ environmentId: "env-1", email: "me@example.com", relayUrl: RELAY })
  })

  test("unlinks it when it is removed", async () => {
    const w = world()
    w.state.environmentId = "env-1"
    w.state.email = "me@example.com"
    await w.plugin.removed!(w.ctx(account()))
    expect(w.relay.map((r) => `${r.method} ${r.path}`)).toEqual(["DELETE /v1/client/environment-links/env-1"])
  })

  test("removing it also takes away the links its earlier T3 servers had, asking again while a tunnel is still closing", async () => {
    const relay: string[] = []
    let busy = 2
    const fetch = async (url: string, init: RequestInit) => {
      const path = url.replace(RELAY, "")
      relay.push(`${String(init.method)} ${path}`)
      // The old server's tunnel has not closed yet, twice.
      if (path.endsWith("/env-0") && busy-- > 0) return new Response(JSON.stringify({ reason: "upstream_unavailable" }), { status: 503 })
      return new Response(JSON.stringify({ ok: true }))
    }
    const state: Record<string, unknown> = { environmentId: "env-1", email: "me@example.com", stale: [{ environmentId: "env-0", email: "me@example.com" }] }
    const waits: number[] = []
    const plugin = s3Connect({ relayUrl: RELAY, accounts: { [account()]: "me@example.com" } }, { fetch, linkSecret: async () => "relaylink_s", pause: async (ms) => void waits.push(ms) })
    await plugin.removed!({ sandbox: { name: "api", owner: account() }, state: { get: () => state, set: () => {} }, say: () => {}, provider: {} } as unknown as SandboxContext)
    expect(relay).toEqual(["DELETE /v1/client/environment-links/env-0", "DELETE /v1/client/environment-links/env-0", "DELETE /v1/client/environment-links/env-0", "DELETE /v1/client/environment-links/env-1"])
    expect(waits).toEqual([10_000, 10_000])
  })

  test("tells the sandbox's T3 its relay, and needs T3", () => {
    const { plugin } = world()
    expect(plugin.sandbox!({} as never)).toEqual({ env: { T3CODE_RELAY_URL: RELAY } })
    expect(() => plugin.register!({ registry: { ...registry(), clientPorts: [] } } as never)).toThrow("s3: needs the T3 server")
    expect(() => s3Connect({ relayUrl: "http://relay.example.com" })).toThrow("relay_url is the relay's https address")
  })

  test("skips link-state exec on wake when environmentId, email, and relayUrl are already in state, and caches S3_LINK_SECRET", async () => {
    const w = world()
    let secretReads = 0
    const ctx = (firstBoot: boolean) => ({
      ...w.ctx(account()),
      sandbox: { name: "api", owner: account(), firstBoot },
      provider: { name: "fake", app: "sbx", readSecret: async () => (secretReads++, { S3_LINK_SECRET: "relaylink_s" }) },
    }) as unknown as SandboxContext

    // First boot links and only reads S3_LINK_SECRET once across challenge + environment-links.
    await w.plugin.admit!(ctx(true), w.instance)
    expect(secretReads).toBe(1)
    expect(w.state).toEqual({ environmentId: "env-1", email: "me@example.com", relayUrl: RELAY })

    // Subsequent wake with recorded environmentId + matching relayUrl skips guest exec and relay calls completely.
    w.asked.length = 0
    w.relay.length = 0
    await w.plugin.admit!(ctx(false), w.instance)
    expect(w.asked).toEqual([])
    expect(w.relay).toEqual([])
  })

  test("M3: re-links when relayUrl changes across wakes and retries once on 401/403 after refreshing cached S3_LINK_SECRET", async () => {
    // 1. Different relayUrl in state -> does not skip link check on wake and deletes old link.
    const w = world(false)
    Object.assign(w.state, { environmentId: "env-0", email: "me@example.com", relayUrl: "https://old-relay.example.com" })
    await w.plugin.admit!({ ...w.ctx(account()), sandbox: { name: "api", owner: account(), firstBoot: false } } as unknown as SandboxContext, w.instance)
    expect(w.asked.map((a) => a.action)).toEqual(["state", "proof", "config"])
    expect(w.state).toEqual({ environmentId: "env-1", email: "me@example.com", relayUrl: RELAY, stale: [] })

    // 2. 401 invalidates cached S3_LINK_SECRET and retries once with refreshed secret.
    const authHeaders: string[] = []
    let readCount = 0
    const state2: Record<string, unknown> = {}
    const retryPlugin = s3Connect(
      { relayUrl: RELAY, accounts: { [account()]: "me@example.com" } },
      {
        fetch: async (url, init) => {
          const auth = String((init.headers as Record<string, string>).authorization ?? "")
          authHeaders.push(auth)
          if (auth === "Bearer stale-secret") return new Response(JSON.stringify({ code: "unauthorized" }), { status: 401 })
          const path = url.replace(RELAY, "")
          if (path === "/v1/client/environment-link-challenges") return new Response(JSON.stringify({ challenge: "c1" }))
          return new Response(JSON.stringify({ ok: true, environmentId: "env-2", relayIssuer: RELAY, cloudUserId: "u1", environmentCredential: "c", cloudMintPublicKey: "k", endpointRuntime: null }))
        },
      },
    )
    const ctx2 = {
      ...w.ctx(account()),
      state: { get: () => state2, set: (patch: Record<string, unknown>) => Object.assign(state2, patch) },
      provider: {
        name: "fake",
        app: "sbx",
        readSecret: async () => ({ S3_LINK_SECRET: ++readCount === 1 ? "stale-secret" : "fresh-secret" }),
      },
    } as unknown as SandboxContext
    await retryPlugin.admit!(ctx2, w.instance)
    expect(readCount).toBe(2)
    expect(authHeaders).toEqual(["Bearer stale-secret", "Bearer fresh-secret", "Bearer fresh-secret"])
    expect(state2).toMatchObject({ environmentId: "env-2", relayUrl: RELAY })
  })
})
