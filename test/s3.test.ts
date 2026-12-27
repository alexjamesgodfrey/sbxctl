/**
 * The S3 Connect plugin (src/plugins/s3): it links a sandbox to its maker's account by asking the
 * relay from outside the sandbox, and only hands the sandbox's T3 server what it signs and keeps.
 * The relay and the sandbox are stand-ins.
 */
import { describe, expect, test } from "bun:test"
import { mkdtempSync, realpathSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import * as Effect from "effect/Effect"
import { withRequestContext } from "../src/core/context.ts"
import { makeEngine } from "../src/core/engine.ts"
import type { CommandContext, GuestContribution, Instance, PluginState, Registry, SandboxContext } from "../src/core/plugin.ts"
import { account } from "../src/core/shared.ts"
import { Store } from "../src/core/state.ts"
import type { StateProvider } from "../src/core/state-provider.ts"
import { s3Link, tokenCandidates, type TokenCommand } from "../src/guest/s3.ts"
import { DEFAULT_S3_RELEASE_BASE_URL, s3Connect, validateLoopbackProof } from "../src/plugins/s3/index.ts"
import { DEFAULT_RELEASE_BASE_URL, t3 } from "../src/plugins/t3/index.ts"
import { fakeProvider } from "./fake-provider.ts"

const makeProof = (port: number, overrides: Record<string, unknown> = {}) => {
  const header = Buffer.from(JSON.stringify({ alg: "EdDSA", typ: "JWT" })).toString("base64url")
  const payload = Buffer.from(
    JSON.stringify({
      challenge: "c1",
      origin: { localHttpHost: "127.0.0.1", localHttpPort: port },
      endpoint: { httpBaseUrl: `http://127.0.0.1:${port}`, wsBaseUrl: `ws://127.0.0.1:${port}`, providerKind: "cloudflare_tunnel" },
      ...overrides,
    }),
  ).toString("base64url")
  return `${header}.${payload}.sig`
}

const RELAY = "https://relay.example.com"
const registry = (): Registry => ({ agents: [], sessionSources: [], mcpServers: [], lends: [], forwards: [], clientPorts: [{ name: "t3", port: 3773 }], edge: { domains: [], hosts: [], secrets: [], exchanges: [] } })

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

import { verify as cryptoVerify } from "node:crypto"
import { runWithServedContext } from "../src/core/served.ts"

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
    expect(relay.filter((line) => line.endsWith("/env-0"))).toEqual(["DELETE /v1/client/environment-links/env-0", "DELETE /v1/client/environment-links/env-0", "DELETE /v1/client/environment-links/env-0"])
    expect(relay.filter((line) => line.endsWith("/env-1"))).toEqual(["DELETE /v1/client/environment-links/env-1"])
    expect(waits).toEqual([10_000, 10_000])
  })

  test("removing unlinks stock, extra slots, and stale links in parallel even when primary environmentId is absent", async () => {
    const deleted: Array<{ id: string; email: string }> = []
    const fetch = async (url: string, init: RequestInit) => {
      const id = decodeURIComponent(url.split("/").pop()!)
      deleted.push({ id, email: String((init.headers as Record<string, string>)["x-relay-link-for"]) })
      return new Response(JSON.stringify({ ok: true }))
    }
    const state: Record<string, unknown> = {
      extra: {
        dev: { environmentId: "env-dev", email: "dev@example.com", port: 13773 },
        preview: { environmentId: "env-prev", email: "me@example.com", port: 14773 },
      },
      stale: [{ environmentId: "env-old", email: "me@example.com" }],
    }
    const plugin = s3Connect({ relayUrl: RELAY }, { fetch, linkSecret: async () => "relaylink_s" })
    await plugin.removed!({ sandbox: { name: "api", owner: account() }, state: { get: () => state, set: () => {} }, say: () => {}, provider: {} } as unknown as SandboxContext)
    expect(deleted.sort((a, b) => a.id.localeCompare(b.id))).toEqual([
      { id: "env-dev", email: "dev@example.com" },
      { id: "env-old", email: "me@example.com" },
      { id: "env-prev", email: "me@example.com" },
    ])
  })

  test("tells the sandbox's T3 its relay, persists maker email early during sandbox(), and needs T3", () => {
    const { plugin, ctx, state } = world(false, { account: "early@example.com" })
    expect(plugin.sandbox!({} as never)).toEqual({ env: { T3CODE_RELAY_URL: RELAY } })
    expect(plugin.sandbox!({ ...ctx(account()), planning: true } as unknown as SandboxContext)).toEqual({ env: { T3CODE_RELAY_URL: RELAY } })
    expect(state.email).toBeUndefined()
    expect(plugin.sandbox!({ ...ctx(account()), planning: false } as unknown as SandboxContext)).toEqual({ env: { T3CODE_RELAY_URL: RELAY } })
    expect(state.email).toBe("early@example.com")
    expect(() => plugin.register!({ registry: { ...registry(), clientPorts: [] } } as never)).toThrow("s3: needs the T3 server")
    expect(() => s3Connect({ relayUrl: "http://relay.example.com" })).toThrow("relay_url is the relay's https address")
  })

  test("caches link secret across relay calls and pre-warms it during sandbox()", async () => {
    let secretReads = 0
    const w = world()
    const baseCtx = w.ctx(account())
    const ctx = {
      ...baseCtx,
      planning: false,
      profile: { name: "team" },
      provider: {
        readSecret: async () => {
          secretReads++
          return { S3_LINK_SECRET: "relaylink_s" }
        },
      },
    } as unknown as SandboxContext
    // Pre-warm starts during sandbox() before admit(), and admit() reuses the cached secret for both relay calls.
    expect(w.plugin.sandbox!(ctx)).toEqual({ env: { T3CODE_RELAY_URL: RELAY } })
    await w.plugin.admit!(ctx, w.instance)
    expect(secretReads).toBe(1)
    expect(w.relay.map((r) => `${r.method} ${r.path}`)).toEqual(["POST /v1/client/environment-link-challenges", "POST /v1/client/environment-links"])
  })

  test("validateLoopbackProof accepts valid loopback cloudflare_tunnel JWS (including trailing slash) and rejects bad origins or endpoints", () => {
    expect(validateLoopbackProof(makeProof(13773))).toEqual({ port: 13773 })
    expect(validateLoopbackProof(makeProof(13773, { endpoint: { httpBaseUrl: "http://127.0.0.1:13773/", wsBaseUrl: "ws://127.0.0.1:13773/", providerKind: "cloudflare_tunnel" } }))).toEqual({ port: 13773 })
    expect(() => validateLoopbackProof("not-a-jwt")).toThrow("3-part JWS")
    expect(() => validateLoopbackProof(makeProof(13773, { origin: { localHttpHost: "0.0.0.0", localHttpPort: 13773 } }))).toThrow("127.0.0.1:<port>")
    expect(() => validateLoopbackProof(makeProof(13773, { endpoint: { httpBaseUrl: "http://127.0.0.1:13773", wsBaseUrl: "ws://127.0.0.1:13773", providerKind: "direct" } }))).toThrow("cloudflare_tunnel")
    expect(() => validateLoopbackProof(makeProof(13773, { endpoint: { httpBaseUrl: "http://127.0.0.1:9999", wsBaseUrl: "ws://127.0.0.1:13773", providerKind: "cloudflare_tunnel" } }))).toThrow("127.0.0.1:13773")
  })

  test("sandbox-callable s3 _challenge and s3 _complete link extra servers, retry busy locks, replace stale slots, and roll back on disappearance", async () => {
    const relay: Array<{ method: string; path: string; headers: Record<string, string>; body: unknown }> = []
    let nextEnvId = 1
    const fetch = async (url: string, init: RequestInit) => {
      const path = url.replace(RELAY, "")
      const body = init.body ? JSON.parse(String(init.body)) : undefined
      relay.push({ method: String(init.method), path, headers: init.headers as Record<string, string>, body })
      if (path === "/v1/client/environment-link-challenges") return new Response(JSON.stringify({ challenge: "ch-dev" }))
      if (path === "/v1/client/environment-links") {
        const id = `env-dev-${nextEnvId++}`
        return new Response(
          JSON.stringify({
            ok: true,
            environmentId: id,
            relayIssuer: RELAY,
            cloudUserId: "user_1",
            environmentCredential: `cred-${id}`,
            cloudMintPublicKey: "pub-1",
            endpointRuntime: { hostname: `${id}.example.com` },
          }),
        )
      }
      return new Response(JSON.stringify({ ok: true }))
    }

    const state: Record<string, unknown> = { email: "personal@example.com", environmentId: "env-stock" }
    let sandboxStatus = "awake"
    let sandboxExists = true
    let busyFailures = 2
    const waits: number[] = []
    const plugin = s3Connect({ relayUrl: RELAY, accounts: { alex: "team@example.com" } }, { fetch, linkSecret: async () => "relaylink_secret", pause: async (ms) => void waits.push(ms) })
    const cmd = (name: string) => plugin.commands!.find((c) => c.name === name)!
    const stateBox: PluginState = { get: () => state, set: (patch) => Object.assign(state, patch) }
    const cmdCtx = {
      profile: { name: "devprofile" },
      say: () => {},
      provider: { readSecret: async () => ({ S3_LINK_SECRET: "relaylink_secret" }) },
      sandboxState: async () => (sandboxExists ? { sandbox: { name: "api", owner: "alex", status: sandboxStatus }, state } : null),
      updateState: async (_name: string, _what: string, fn: (sb: any, s: PluginState) => any) => {
        if (busyFailures > 0) {
          busyFailures--
          throw new Error("api is busy: alex is waking it")
        }
        if (!sandboxExists) return null
        return await fn({ name: "api", owner: "alex", status: sandboxStatus }, stateBox)
      },
    } as unknown as CommandContext

    const runCmd = async (name: string, caller: Record<string, string> | null, stdin?: string) => {
      const stdout: string[] = []
      const stderr: string[] = []
      await withRequestContext(
        {
          env: caller ? { SBX_SANDBOX_CALLER: JSON.stringify(caller) } : { SBX_SANDBOX_CALLER: undefined },
          ...(stdin !== undefined ? { stdin } : {}),
          stdout,
          stderr,
        },
        () => Promise.resolve(cmd(name).run(cmdCtx, { values: { json: true }, positionals: [] })),
      )
      return JSON.parse(stdout.join("")) as Record<string, unknown>
    }

    // Refused outside sandbox caller context, and rejects stock T3 port 3773.
    await expect(runCmd("s3 _challenge", null)).rejects.toThrow("only for a sandbox")
    await expect(runCmd("s3 _challenge", { profile: "other", sandbox: "api", owner: "alex" })).rejects.toThrow("only for a sandbox")
    await expect(runCmd("s3 _complete", { profile: "devprofile", sandbox: "api", owner: "alex" }, JSON.stringify({ slot: "dev", proof: makeProof(3773) }))).rejects.toThrow("port 3773")

    // Challenge uses maker's recorded email (personal@example.com over team@example.com) and never leaks secret.
    const ch = await runCmd("s3 _challenge", { profile: "devprofile", sandbox: "api", owner: "alex" })
    expect(ch).toMatchObject({ challenge: "ch-dev", relayUrl: RELAY })
    expect(JSON.stringify(ch)).not.toContain("relaylink_secret")
    expect(relay[0]!.headers["x-relay-link-for"]).toBe("personal@example.com")

    // Complete retries transient busy lock, stores extra.dev before returning relay config, and hides link secret.
    const linked = await runCmd("s3 _complete", { profile: "devprofile", sandbox: "api", owner: "alex" }, JSON.stringify({ slot: "dev", proof: makeProof(13773) }))
    expect(linked).toMatchObject({ environmentId: "env-dev-1", relayUrl: RELAY, environmentCredential: "cred-env-dev-1" })
    expect(JSON.stringify(linked)).not.toContain("relaylink_secret")
    expect(waits).toEqual([500, 500])
    expect(state.extra).toEqual({ dev: { environmentId: "env-dev-1", email: "personal@example.com", port: 13773 } })

    // Re-linking same slot moves superseded env-dev-1 to stale and unlinks it.
    const relinked = await runCmd("s3 _complete", { profile: "devprofile", sandbox: "api", owner: "alex" }, JSON.stringify({ slot: "dev", proof: makeProof(13773) }))
    expect(relinked.environmentId).toBe("env-dev-2")
    expect(state.extra).toEqual({ dev: { environmentId: "env-dev-2", email: "personal@example.com", port: 13773 } })
    expect(relay.some((r) => r.method === "DELETE" && r.path.endsWith("/env-dev-1"))).toBe(true)
    expect(state.stale).toEqual([])

    // Enforces max 4 extra slots.
    for (const slot of ["s2", "s3", "s4"]) {
      await runCmd("s3 _complete", { profile: "devprofile", sandbox: "api", owner: "alex" }, JSON.stringify({ slot, proof: makeProof(13774) }))
    }
    await expect(runCmd("s3 _complete", { profile: "devprofile", sandbox: "api", owner: "alex" }, JSON.stringify({ slot: "s5", proof: makeProof(13775) }))).rejects.toThrow("at most 4")

    // If sandbox disappears between relay call and updateState, rolls back the newly created link via DELETE.
    const rollbackCtx = {
      ...cmdCtx,
      updateState: async () => null,
    } as unknown as CommandContext
    const beforeRollback = relay.length
    await expect(
      withRequestContext(
        {
          env: { SBX_SANDBOX_CALLER: JSON.stringify({ profile: "devprofile", sandbox: "api", owner: "alex" }) },
          stdin: JSON.stringify({ slot: "dev", proof: makeProof(13773) }),
          stdout: [],
          stderr: [],
        },
        () => Promise.resolve(cmd("s3 _complete").run(rollbackCtx, { values: { json: true }, positionals: [] })),
      ),
    ).rejects.toThrow("removed while linking")
    const rollbackCalls = relay.slice(beforeRollback)
    expect(rollbackCalls.map((r) => `${r.method} ${r.path}`)).toEqual(["POST /v1/client/environment-links", "DELETE /v1/client/environment-links/env-dev-6"])

    // Asleep sandbox is refused.
    sandboxStatus = "asleep"
    await expect(runCmd("s3 _challenge", { profile: "devprofile", sandbox: "api", owner: "alex" })).rejects.toThrow("not awake")
    sandboxExists = false
    await expect(runCmd("s3 _challenge", { profile: "devprofile", sandbox: "api", owner: "alex" })).rejects.toThrow("no sandbox named api")
  })

  test("engine commandContext.updateState publishes extra S3 links to shared KV so sbx rm unlinks both stock and dev", async () => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), "sbx-s3-shared-")))
    try {
      const kv = new Map<string, string>()
      const sharedState: StateProvider = {
        kind: "state",
        name: "memory",
        description: "memory-kv",
        get: async (key) => kv.get(key) ?? null,
        put: async (key, value, opts) => {
          if (opts?.ifAbsent && kv.has(key)) return false
          kv.set(key, value)
          return true
        },
        delete: async (key) => void kv.delete(key),
        list: async (prefix) => [...kv.entries()].filter(([k]) => k.startsWith(prefix)).map(([key, value]) => ({ key, value })),
        setup: async () => ({ made: false, said: "ok" }),
      }
      const deleted: string[] = []
      let envSeq = 1
      const fakeFetch = async (url: string, init: RequestInit) => {
        const path = url.replace(RELAY, "")
        if (init.method === "DELETE") {
          deleted.push(decodeURIComponent(path.split("/").pop()!))
          return new Response(JSON.stringify({ ok: true }))
        }
        if (path === "/v1/client/environment-link-challenges") return new Response(JSON.stringify({ challenge: `c-${envSeq}` }))
        if (path === "/v1/client/environment-links") {
          const id = `env-${envSeq++}`
          return new Response(JSON.stringify({ ok: true, environmentId: id, relayIssuer: RELAY, cloudUserId: "u1", environmentCredential: "cred", cloudMintPublicKey: "k", endpointRuntime: null }))
        }
        return new Response(JSON.stringify({ ok: true }))
      }
      const t3Stub = { id: "t3", kind: "client" as const, register: (ctx: any) => void ctx.registry.clientPorts.push({ name: "t3", port: 3773 }) }
      const s3Plugin = s3Connect({ relayUrl: RELAY, accounts: { [account()]: "me@example.com" } }, { fetch: fakeFetch, linkSecret: async () => "relaylink_s", pause: async () => {} })
      const fake = fakeProvider()
      const profile = {
        name: "devprofile",
        base: "devprofile",
        dir,
        shared: true,
        state: sharedState,
        provider: { name: "fake", description: "fake", layer: fake.layer },
        plugins: [t3Stub, s3Plugin],
        settings: { cpu: 4, memoryMiB: 4096, timeoutHours: 1, idleMinutes: 30, keepSnapshots: 1, repos: [], ports: [], preview: {} },
      } as any

      // Simulate control-plane writer (sandbox up + extra link) and a second Store instance running `sbx rm`.
      const storeA = new Store(join(dir, "a.sqlite"))
      const storeB = new Store(join(dir, "b.sqlite"))
      try {
        const engineA = await Effect.runPromise(makeEngine(profile, storeA).pipe(Effect.provide(fake.layer)))
        // Seed an awake sandbox already in shared KV with stock env-stock linked.
        const nowSec = Date.now() / 1000
        storeA.create("devbox", "devprofile", null, null, "/work", { owner: account(), kind: "dev" })
        storeA.update("devbox", { status: "awake", instanceId: null, wokeAt: nowSec, rev: 1 })
        storeA.plugin("devbox", "s3").set({ environmentId: "env-stock", email: "me@example.com" })
        await sharedState.put("sandbox/devbox", JSON.stringify({ v: 1, by: account(), at: nowSec, sandbox: storeA.get("devbox")! }))

        // Run `s3 _complete` through engineA.commandContext (writes through sharing.exclusive -> sharedState).
        const completeCmd = s3Plugin.commands!.find((c) => c.name === "s3 _complete")!
        const stdout: string[] = []
        await withRequestContext(
          {
            env: { SBX_SANDBOX_CALLER: JSON.stringify({ profile: "devprofile", sandbox: "devbox", owner: account() }) },
            stdin: JSON.stringify({ slot: "dev", proof: makeProof(13773) }),
            stdout,
            stderr: [],
          },
          () => Promise.resolve(completeCmd.run(engineA.commandContext(s3Plugin), { values: { json: true }, positionals: [] })),
        )
        const linked = JSON.parse(stdout.join("")) as { environmentId: string }
        expect(linked.environmentId).toBe("env-1")

        // A completely fresh Store B running `sbx rm` sees both env-stock AND extra.dev (env-1) from shared KV and unlinks both!
        const engineB = await Effect.runPromise(makeEngine(profile, storeB).pipe(Effect.provide(fake.layer)))
        await Effect.runPromise(engineB.rm("devbox", { force: true }))
        expect(deleted.sort()).toEqual(["env-1", "env-stock"])
      } finally {
        storeA.db.close()
        storeB.db.close()
      }
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("guest sbx s3 link uses VITE_DEV_SERVER_URL (never --base-dir) for --dev-url, falls back on 401, skips control plane when already linked, and links cleanly", async () => {
    // 1. Verify tokenCandidates env & args contract for --dev-url vs --base-dir.
    const devCandidates = tokenCandidates(
      { slot: "dev", devUrl: "http://127.0.0.1:5733" },
      "/work/t3code",
      (p) => p === "/root/.t3/dev" || p === "/work/t3code/apps/server/.dev-bundle/bin.mjs" || p === "/work/t3code/apps/server/src/bin.ts",
      { T3CODE_HOME: "/should/be/removed", HOME: "/home/alex" },
    )
    expect(devCandidates.map((c) => [c.command, c.args[0]])).toEqual([
      ["t3", "auth"],
      ["node", "/work/t3code/apps/server/.dev-bundle/bin.mjs"],
      ["node", "/work/t3code/apps/server/src/bin.ts"],
    ])
    for (const c of devCandidates) {
      expect(c.args).not.toContain("--base-dir")
      expect(c.env.T3CODE_HOME).toBeUndefined()
      expect(c.env.HOME).toBe("/root")
      expect(c.env.VITE_DEV_SERVER_URL).toBe("http://127.0.0.1:5733")
    }
    const baseCandidates = tokenCandidates({ slot: "stock", baseDir: "/root/.t3" }, "/work/t3code", () => false, { VITE_DEV_SERVER_URL: "http://127.0.0.1:5733" })
    expect(baseCandidates[0]!.args).toContain("--base-dir")
    expect(baseCandidates[0]!.args).toContain("/root/.t3")
    expect(baseCandidates[0]!.env.VITE_DEV_SERVER_URL).toBeUndefined()

    // 2. Live fake local dev server for --wait, 401 fallback, transient busy retry (re-minting fresh
    // challenge/proof on _complete retry!), relay-config 503 retry, and idempotent already_linked (with trailing /).
    let sessionChecks = 0
    let linked = false
    let relayConfigAttempts = 0
    let receivedConfig: unknown = null
    const server = Bun.serve({
      port: 0,
      fetch: async (req) => {
        const path = new URL(req.url).pathname
        if (path === "/api/auth/session") {
          sessionChecks++
          return new Response(sessionChecks >= 2 ? "{}" : "booting", { status: sessionChecks >= 2 ? 200 : 503 })
        }
        if (req.headers.get("authorization") !== "Bearer good-token") return new Response("unauthorized", { status: 401 })
        if (path === "/api/connect/link-state") return Response.json({ linked, linkRevoked: false, relayUrl: linked ? `${RELAY}/` : null })
        if (path === "/api/connect/link-proof") {
          const body = (await req.json()) as { challenge: string; origin: { localHttpPort: number } }
          return Response.json(makeProof(body.origin.localHttpPort, { challenge: body.challenge }))
        }
        if (path === "/api/connect/relay-config") {
          relayConfigAttempts++
          if (relayConfigAttempts === 1) return new Response("transient relay hiccup", { status: 503 })
          receivedConfig = await req.json()
          linked = true
          return Response.json({ ok: true })
        }
        return new Response("not found", { status: 404 })
      },
    })
    try {
      const port = server.port!
      const guestConfig = { v: 1 as const, version: "0.5.36", commit: "", profile: "devprofile", sandbox: "api", owner: "alex", bootId: "b1", repo: null, branch: null, workdir: "/work/t3code", api: "https://sbx.example.com" }
      const triedCommands: string[] = []
      const runTokenCommand = (spec: TokenCommand) => {
        triedCommands.push(spec.command)
        return { ok: true, stdout: spec.command === "t3" ? "stale-token\n" : "good-token\n", stderr: "" }
      }
      const asked: Array<{ command: string; stdin?: string }> = []
      const seenCompleteChallenges: string[] = []
      let challengeAttempts = 0
      let completeAttempts = 0
      const fakeAsk = async <A>(_cfg: unknown, command: string, _args: ReadonlyArray<string>, _opts?: Record<string, unknown>, stdin?: string): Promise<A> => {
        asked.push({ command, ...(stdin !== undefined ? { stdin } : {}) })
        if (command === "s3 _challenge") {
          challengeAttempts++
          if (challengeAttempts === 1) throw new Error("s3: no S3 Connect account recorded yet for api")
          return { challenge: `ch-${challengeAttempts}`, relayUrl: `${RELAY}/` } as A
        }
        if (command === "s3 _complete") {
          completeAttempts++
          const parsed = JSON.parse(stdin ?? "{}") as { proof: string }
          const payload = JSON.parse(Buffer.from(parsed.proof.split(".")[1]!, "base64url").toString("utf8")) as { challenge: string }
          seenCompleteChallenges.push(payload.challenge)
          // Fail transiently on first _complete so we prove retry mints a fresh challenge & proof!
          if (completeAttempts === 1) throw new Error("api is busy: alex is waking it")
          return {
            environmentId: "env-dev-9",
            relayUrl: RELAY,
            relayIssuer: RELAY,
            cloudUserId: "u1",
            environmentCredential: "cred-dev-9",
            cloudMintPublicKey: "pub-9",
            endpointRuntime: { hostname: "dev9.example.com" },
          } as A
        }
        throw new Error(`unexpected command ${command}`)
      }

      const first = await s3Link(
        { port, slot: "dev", devUrl: "http://127.0.0.1:5733", wait: true, timeoutSeconds: 5 },
        {
          config: () => guestConfig,
          ask: fakeAsk,
          runTokenCommand,
          exists: (p) => p === "/root/.t3/dev" || p === "/work/t3code/apps/server/.dev-bundle/bin.mjs",
          sleep: async () => {},
          relayUrlEnv: () => RELAY,
        },
      )
      expect(sessionChecks).toBe(2)
      expect(triedCommands).toEqual(["t3", "node"])
      expect(asked.map((a) => a.command)).toEqual(["s3 _challenge", "s3 _challenge", "s3 _complete", "s3 _challenge", "s3 _complete"])
      // Second _complete attempt carried a freshly minted challenge, never replaying ch-2!
      expect(seenCompleteChallenges).toEqual(["ch-2", "ch-3"])
      expect(relayConfigAttempts).toBe(2)
      expect(first).toEqual({ status: "linked", slot: "dev", port, relayUrl: RELAY, environmentId: "env-dev-9" })
      expect(receivedConfig).toEqual({
        relayUrl: RELAY,
        relayIssuer: RELAY,
        cloudUserId: "u1",
        environmentCredential: "cred-dev-9",
        cloudMintPublicKey: "pub-9",
        endpointRuntime: { hostname: "dev9.example.com" },
      })

      // Second run sees already linked (normalizing trailing / on state.relayUrl) and makes ZERO control-plane calls!
      const callsBefore = asked.length
      const second = await s3Link(
        { port, slot: "dev", devUrl: "http://127.0.0.1:5733" },
        {
          config: () => guestConfig,
          ask: fakeAsk,
          runTokenCommand: () => ({ ok: true, stdout: "good-token\n", stderr: "" }),
          exists: () => false,
          sleep: async () => {},
          relayUrlEnv: () => `${RELAY}/`,
        },
      )
      expect(second).toEqual({ status: "already_linked", slot: "dev", port, relayUrl: RELAY })
      expect(asked.length).toBe(callsBefore)
    } finally {
      server.stop(true)
    }
  })

  test("points t3 at S3 Code's release feed via registry and falls back safely on explicit upstream pins", () => {
    const baseRegistry = (): Registry => ({
      agents: [],
      sessionSources: [],
      mcpServers: [],
      lends: [],
      forwards: [],
      clientPorts: [],
      edge: { domains: [], hosts: [], secrets: [], exchanges: [] },
    })

    // Control plane (no desktop version): resolves latest S3 release from latest-linux*.yml instead of npm i -g t3.
    const reg1 = baseRegistry()
    const s3Plugin = s3Connect({ relayUrl: RELAY })
    const t3Unpinned = t3({}, { desktopVersion: () => "" })
    t3Unpinned.register!({ registry: reg1 } as never)
    s3Plugin.register!({ registry: reg1 } as never)
    expect(reg1.t3ReleaseBaseUrl).toBe(DEFAULT_S3_RELEASE_BASE_URL)
    const imgCmd = t3Unpinned.image!({ registry: reg1 } as never)[0]!.commands[0]!
    expect(imgCmd).toContain(DEFAULT_S3_RELEASE_BASE_URL)
    expect(imgCmd).toContain("latest-linux.yml")
    expect(imgCmd).toContain("SHA256SUMS")
    expect(imgCmd).not.toContain("npm i -g t3")
    expect(t3Unpinned.sandbox!({ registry: reg1 } as never)).toEqual({
      env: { T3CODE_SERVER_BROWSER_SANDBOX: "0", T3CODE_RELEASE_BASE_URL: DEFAULT_S3_RELEASE_BASE_URL },
    })
    const guest1 = t3Unpinned.guest!({ registry: reg1, sandbox: { name: "api" } } as never) as GuestContribution
    expect(guest1.env?.SBX_T3_VERSION).toBe("")
    expect(guest1.env?.SBX_T3_RELEASE_BASE_URL).toBe(DEFAULT_S3_RELEASE_BASE_URL)

    // Matching S3 desktop version is pinned directly against the S3 feed.
    const reg2 = baseRegistry()
    const t3S3Desktop = t3({}, { desktopVersion: () => "0.1.16-s3.8" })
    t3S3Desktop.register!({ registry: reg2 } as never)
    s3Plugin.register!({ registry: reg2 } as never)
    const guest2 = t3S3Desktop.guest!({ registry: reg2, sandbox: { name: "api" } } as never) as GuestContribution
    expect(guest2.env?.SBX_T3_VERSION).toBe("0.1.16-s3.8")
    expect(guest2.env?.SBX_T3_RELEASE_BASE_URL).toBe(DEFAULT_S3_RELEASE_BASE_URL)
    expect(t3S3Desktop.image!({ registry: reg2 } as never)[0]!.commands[0]!).toContain("/v0.1.16-s3.8/SHA256SUMS")

    // Upstream desktop version alongside [s3] is ignored so S3 feed resolves latest S3 Code instead.
    const reg3 = baseRegistry()
    const t3UpstreamDesktop = t3({}, { desktopVersion: () => "0.1.15-nightly.20261207.5864" })
    t3UpstreamDesktop.register!({ registry: reg3 } as never)
    s3Plugin.register!({ registry: reg3 } as never)
    const guest3 = t3UpstreamDesktop.guest!({ registry: reg3, sandbox: { name: "api" } } as never) as GuestContribution
    expect(guest3.env?.SBX_T3_VERSION).toBe("")
    expect(guest3.env?.SBX_T3_RELEASE_BASE_URL).toBe(DEFAULT_S3_RELEASE_BASE_URL)

    // Explicit upstream sandbox.t3_version pin uses upstream release base URL instead of 404ing S3 feed.
    const reg4 = baseRegistry()
    const t3PinnedUpstream = t3({ version: "0.1.15-nightly.20261207.5864" })
    t3PinnedUpstream.register!({ registry: reg4 } as never)
    s3Plugin.register!({ registry: reg4 } as never)
    expect(t3PinnedUpstream.image!({ registry: reg4 } as never)[0]!.commands[0]!).toContain(DEFAULT_RELEASE_BASE_URL)
    expect(t3PinnedUpstream.sandbox!({ registry: reg4 } as never)).toEqual({ env: { T3CODE_SERVER_BROWSER_SANDBOX: "0" } })
    const guest4 = t3PinnedUpstream.guest!({ registry: reg4, sandbox: { name: "api" } } as never) as GuestContribution
    expect(guest4.env?.SBX_T3_VERSION).toBe("0.1.15-nightly.20261207.5864")
    expect(guest4.env?.SBX_T3_RELEASE_BASE_URL).toBeUndefined()

    // Custom releaseBaseUrl overrides the default S3 feed and invalid URLs throw.
    const reg5 = baseRegistry()
    t3Unpinned.register!({ registry: reg5 } as never)
    s3Connect({ relayUrl: RELAY, releaseBaseUrl: "https://mirror.example/s3/" }).register!({ registry: reg5 } as never)
    expect(reg5.t3ReleaseBaseUrl).toBe("https://mirror.example/s3")
    expect(() => s3Connect({ relayUrl: RELAY, releaseBaseUrl: "http://insecure.example/s3" })).toThrow(/release_base_url/)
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

    // Subsequent wake with recorded environmentId + matching relayUrl skips the guest exec; the one
    // relay request asks whether the link is still held, and an answer it can't read changes nothing.
    w.asked.length = 0
    w.relay.length = 0
    await w.plugin.admit!(ctx(false), w.instance)
    expect(w.asked).toEqual([])
    expect(w.relay.map((r) => `${r.method} ${r.path}`)).toEqual(["GET /v1/client/environment-links/env-1"])
    expect(secretReads).toBe(1)
  })

  test("a wake pairs the sandbox again when the relay no longer holds its link", async () => {
    // The server inside still believes it is linked (linked = true): only the relay knows better.
    const held = { linked: false as boolean | undefined, fails: false }
    const asked: string[] = []
    const relayCalls: string[] = []
    const state: Record<string, unknown> = { environmentId: "env-1", email: "me@example.com", relayUrl: RELAY }
    const said: string[] = []
    const instance = {
      id: "i-1",
      exec: async (command: string) => {
        const action = command.split(" ").pop()!
        asked.push(action)
        const answers: Record<string, unknown> = { state: { linked: true, relayUrl: RELAY }, proof: { signed: "proof" }, config: { ok: true } }
        return { code: 0, stdout: JSON.stringify(answers[action]), stderr: "" }
      },
    } as unknown as Instance
    const plugin = s3Connect(
      { relayUrl: RELAY, accounts: { [account()]: "me@example.com" } },
      {
        fetch: async (url: string, init: RequestInit) => {
          const path = url.replace(RELAY, "")
          relayCalls.push(`${init.method} ${path}`)
          if (init.method === "GET") {
            if (held.fails) return new Response(JSON.stringify({ code: "not_authorized" }), { status: 403 })
            return new Response(JSON.stringify(held.linked === undefined ? {} : { linked: held.linked }))
          }
          if (path === "/v1/client/environment-link-challenges") return new Response(JSON.stringify({ challenge: "c1" }))
          return new Response(JSON.stringify({ ok: true, environmentId: "env-1", relayIssuer: RELAY, cloudUserId: "user_1", environmentCredential: "fresh", cloudMintPublicKey: "key", endpointRuntime: null }))
        },
      },
    )
    const wake = () =>
      plugin.admit!(
        {
          sandbox: { name: "api", owner: account(), firstBoot: false },
          registry: registry(),
          state: { get: () => state, set: (patch: Record<string, unknown>) => Object.assign(state, patch) },
          say: (line: string) => void said.push(line),
          provider: { readSecret: async () => ({ S3_LINK_SECRET: "relaylink_s" }) },
        } as unknown as SandboxContext,
        instance,
      )

    await wake()
    expect(relayCalls).toEqual([
      "GET /v1/client/environment-links/env-1",
      "POST /v1/client/environment-link-challenges",
      "POST /v1/client/environment-links",
    ])
    // Not asked "state": its stale "linked" would have stopped the pairing.
    expect(asked).toEqual(["proof", "config"])
    expect(state).toEqual({ environmentId: "env-1", email: "me@example.com", relayUrl: RELAY })
    expect(said.some((line) => /pairing it again/.test(line))).toBe(true)

    // Held, or a relay that can't say (one that refuses is asked once more with a fresh secret, as
    // every relay request is): the link is left as it is.
    for (const [answer, asks] of [
      [{ linked: true, fails: false }, 1],
      [{ linked: undefined, fails: false }, 1],
      [{ linked: false, fails: true }, 2],
    ] as const) {
      Object.assign(held, answer)
      asked.length = 0
      relayCalls.length = 0
      await wake()
      expect(asked).toEqual([])
      expect(relayCalls).toEqual(Array(asks).fill("GET /v1/client/environment-links/env-1"))
    }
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

  test("pre-links firstBoot in sandbox()/guest() with valid Ed25519 JWS and non-blocking served admit(), falling back on error", async () => {
    const w = world()
    const firstCtx = {
      ...w.ctx(account()),
      sandbox: { name: "fast-1", owner: account(), firstBoot: true },
      planning: false,
    } as unknown as SandboxContext

    expect(w.plugin.sandbox!(firstCtx)).toEqual({ env: { T3CODE_RELAY_URL: RELAY } })
    const g = (await w.plugin.guest!(firstCtx)) as GuestContribution
    expect(g.files?.map((f) => [f.path, f.mode])).toEqual([
      ["/root/.t3/userdata/environment-id", "600"],
      ["/root/.t3/userdata/secrets/cloud-link-ed25519-key-pair.bin", "600"],
    ])
    const envId = g.files![0]!.content.trim()
    const kp = JSON.parse(g.files![1]!.content) as { privateKey: string; publicKey: string }
    expect(envId).toMatch(/^[0-9a-f-]{36}$/i)

    // Admit inside served(): returns immediately after persisting environmentId, delivers config asynchronously.
    let deliveredConfig = false
    const asyncInst = {
      id: "i-pre",
      exec: async (command: string, opts?: { stdin?: string }) => {
        const action = command.split(" ").pop()!
        w.asked.push({ action, body: opts?.stdin ? JSON.parse(opts.stdin) : undefined })
        if (action === "config") deliveredConfig = true
        return { code: 0, stdout: JSON.stringify({ ok: true }), stderr: "" }
      },
    } as unknown as Instance

    await runWithServedContext({ served: true, user: account() }, async () => {
      await w.plugin.admit!(firstCtx, asyncInst)
      // Optimistic state is already set synchronously when admit() returns.
      expect(w.state).toMatchObject({ environmentId: envId, email: "me@example.com", relayUrl: RELAY })
    })
    for (let i = 0; i < 40 && !deliveredConfig; i++) await Bun.sleep(5)
    expect(deliveredConfig).toBe(true)
    expect(w.asked.map((a) => a.action)).toEqual(["config"])
    // Verify the JWS proof sent to relay was validly signed with the injected keypair.
    const linkCall = w.relay.find((r) => r.path === "/v1/client/environment-links")!
    const proof = String((linkCall.body as { proof: string }).proof)
    const [hdr, pay, sig] = proof.split(".")
    expect(cryptoVerify(null, Buffer.from(`${hdr}.${pay}`), kp.publicKey, Buffer.from(sig!, "base64url"))).toBe(true)
    const payload = JSON.parse(Buffer.from(pay!, "base64url").toString("utf8")) as Record<string, unknown>
    expect(payload).toMatchObject({
      iss: `t3-env:${envId}`,
      aud: RELAY,
      sub: envId,
      environmentId: envId,
      descriptor: { environmentId: envId, platform: { os: "linux", arch: "x64" } },
      origin: { localHttpHost: "127.0.0.1", localHttpPort: 3773 },
    })

    // Fallback when prelink fails: falls back cleanly to standard ask(proof) -> relay -> ask(config).
    let failChallenge = true
    const fbRelay: Array<string> = []
    const fbAsked: Array<string> = []
    const fbState: Record<string, unknown> = {}
    const fbPlugin = s3Connect(
      { relayUrl: RELAY, accounts: { [account()]: "me@example.com" } },
      {
        fetch: async (url) => {
          const path = url.replace(RELAY, "")
          fbRelay.push(path)
          if (path === "/v1/client/environment-link-challenges" && failChallenge) {
            failChallenge = false
            return new Response(JSON.stringify({ reason: "transient" }), { status: 503 })
          }
          if (path === "/v1/client/environment-link-challenges") return new Response(JSON.stringify({ challenge: "c2" }))
          return new Response(JSON.stringify({ ok: true, environmentId: "env-fb", relayIssuer: RELAY, cloudUserId: "u1", environmentCredential: "c", cloudMintPublicKey: "k", endpointRuntime: null }))
        },
        linkSecret: async () => "relaylink_s",
      },
    )
    const fbCtx = {
      ...w.ctx(account()),
      sandbox: { name: "fast-fb", owner: account(), firstBoot: true },
      state: { get: () => fbState, set: (patch: Record<string, unknown>) => Object.assign(fbState, patch) },
      planning: false,
    } as unknown as SandboxContext
    fbPlugin.sandbox!(fbCtx)
    const fbInst = {
      id: "i-fb",
      exec: async (command: string) => {
        const action = command.split(" ").pop()!
        fbAsked.push(action)
        const answers: Record<string, unknown> = { state: { linked: false }, proof: { signed: "fb-proof" }, config: { ok: true } }
        return { code: 0, stdout: JSON.stringify(answers[action]), stderr: "" }
      },
    } as unknown as Instance
    await fbPlugin.admit!(fbCtx, fbInst)
    expect(fbAsked).toEqual(["state", "proof", "config"])
    expect(fbRelay).toEqual(["/v1/client/environment-link-challenges", "/v1/client/environment-link-challenges", "/v1/client/environment-links"])
  })
})

describe("the S3 plugin's guest helper", () => {
  // Runs the real script with bash, `t3` and `curl` stubbed: right after a wake the sandbox's T3
  // server can't issue a session yet (t3 prints nothing), then can.
  test("issues the session again when the server refused an empty or unknown token, then links", async () => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), "s3-ask-")))
    try {
      const bin = join(dir, "bin")
      const run = join(dir, "run")
      await Bun.write(join(dir, "issued"), "0")
      await Bun.write(
        join(bin, "t3"),
        `#!/bin/bash\nn=$(( $(cat ${dir}/issued) + 1 )); echo $n > ${dir}/issued\n[ "$n" -ge 3 ] && printf 'tok-%s' "$n"\nexit 0\n`,
      )
      await Bun.write(
        join(bin, "curl"),
        `#!/bin/bash\nauth=""; path=""\nwhile [ $# -gt 0 ]; do case "$1" in -H) case "$2" in authorization:*) auth=\${2#authorization: Bearer };; esac; shift;; http*) path=\${1#http://127.0.0.1:3773};; esac; shift; done\nif [ -z "$auth" ]; then printf '{"code":"auth_invalid","reason":"missing_credential"}\\n401'; exit 0; fi\ncase "$path" in /api/connect/link-state) printf '{"linked":false}\\n200';; /api/connect/link-proof) printf '{"proof":"p"}\\n200';; *) printf '{"ok":true}\\n200';; esac\n`,
      )
      Bun.spawnSync(["chmod", "+x", join(bin, "t3"), join(bin, "curl")])
      const asked: string[] = []
      const instance = {
        id: "i-1",
        exec: async (command: string, options?: { stdin?: string }) => {
          asked.push(command.split(" ").pop()!)
          const done = Bun.spawnSync(["bash", "-c", command.replaceAll("/run/sbx", run)], {
            env: { ...process.env, PATH: `${bin}:${process.env.PATH}` },
            stdin: new TextEncoder().encode(options?.stdin ?? ""),
          })
          return { code: done.exitCode ?? 1, stdout: done.stdout.toString(), stderr: done.stderr.toString() }
        },
      } as unknown as Instance
      const state: Record<string, unknown> = {}
      const plugin = s3Connect(
        { relayUrl: RELAY, accounts: { [account()]: "me@example.com" } },
        {
          fetch: async (url: string) =>
            new Response(
              JSON.stringify(
                url.endsWith("/environment-link-challenges")
                  ? { challenge: "c1" }
                  : { ok: true, environmentId: "env-1", relayIssuer: RELAY, cloudUserId: "user_1", environmentCredential: "cred", cloudMintPublicKey: "key", endpointRuntime: null },
              ),
            ),
        },
      )
      await plugin.admit!(
        {
          sandbox: { name: "api", owner: account(), firstBoot: false },
          registry: registry(),
          state: { get: () => state, set: (patch: Record<string, unknown>) => Object.assign(state, patch) },
          say: () => {},
          provider: { readSecret: async () => ({ S3_LINK_SECRET: "relaylink_s" }) },
        } as unknown as SandboxContext,
        instance,
      )
      expect(asked).toEqual(["state", "proof", "config"])
      expect(state).toMatchObject({ environmentId: "env-1", relayUrl: RELAY })
      // Two empty tokens refused, the third issued; none of the empty ones was cached.
      expect(Number((await Bun.file(join(dir, "issued")).text()).trim())).toBe(3)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  }, 30_000)
})
