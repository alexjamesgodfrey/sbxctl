/**
 * Sandboxes made for a delegator (src/core/delegation.ts): the control plane alone says a request
 * is a delegator's, a new sandbox keeps it, its children inherit it, and its edge's identity
 * tokens name the delegator and whose behalf it acts on instead of a person
 * (`sbx:@<delegator>:<on behalf of>:<profile>/<sandbox>`).
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { mkdtempSync, realpathSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Effect } from "effect"
import type { Engine } from "../src/core/engine.ts"
import type { SbxError as SbxErrorType } from "../src/core/provider.ts"
import type { Sandbox } from "../src/core/state.ts"
import { fakeProvider } from "./fake-provider.ts"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-delegated-identity-")))
process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")
for (const name of ["SBX_OIDC_KEY", "SBX_OIDC_KEY_FILE", "SBX_OIDC_ISSUER", "SBX_SANDBOX_CONTROL_URL", "SBX_TOKEN", "SBX_SERVED", "SBX_CONTROL", "SBX_REQUEST_CONTEXT"]) delete process.env[name]

const delegation = await import("../src/core/delegation.ts")
const identity = await import("../src/control/sandbox-identity.ts")
const { EDGE_USE, signSandboxToken } = await import("../src/control/sandbox-token.ts")
const { serve } = await import("../src/control/server.ts")
const { rootFromInput } = await import("../src/core/config.ts")
const { withRequestContext } = await import("../src/core/context.ts")
const { makeEngine } = await import("../src/core/engine.ts")
const state = await import("../src/core/state.ts")

afterAll(() => rmSync(TMP, { recursive: true, force: true }))

const payload = (jwt: string) => JSON.parse(Buffer.from(jwt.split(".")[1]!, "base64url").toString()) as Record<string, unknown>
const pages = { subject: "acme:page:0b9d", person: "p-0b9d", admin: false, delegatedBy: "acme-pages" }

describe("the delegation in a request's context", () => {
  test("is the control plane's to say: a caller's own keys are thrown away, a delegator's caller gets its delegation", () => {
    const forged = { "sbx.delegator": "acme-pages", "sbx.on_behalf_of": "acme:page:other", prompt: "hi" }
    expect(delegation.stampContext(forged, { subject: "u1", person: "ada", admin: false })).toEqual({ prompt: "hi" })
    expect(delegation.stampContext(forged, null)).toEqual({ prompt: "hi" })
    expect(delegation.stampContext({ "sbx.access": "read" }, null)).toBeUndefined()
    const stamped = delegation.stampContext(forged, pages)
    expect(stamped).toEqual({ prompt: "hi", "sbx.delegator": "acme-pages", "sbx.on_behalf_of": "acme:page:0b9d" })
    expect(delegation.delegationOfContext(stamped)).toEqual({ delegator: "acme-pages", onBehalfOf: "acme:page:0b9d" })
  })

  test("narrows to reading when the work asks for read (access, or a service's <name>_access)", () => {
    expect(delegation.delegationOfContext(delegation.stampContext({ access: "read" }, pages))).toEqual({ delegator: "acme-pages", onBehalfOf: "acme:page:0b9d", access: "read" })
    expect(delegation.delegationOfContext(delegation.stampContext({ acme_access: "read" }, pages))?.access).toBe("read")
    expect(delegation.delegationOfContext(delegation.stampContext({ acme_access: "write" }, pages))?.access).toBeUndefined()
  })

  test("a delegator's caller whose sub or name a token can't carry is refused, never served as a person", () => {
    expect(() => delegation.stampContext({}, { ...pages, subject: "page 1/2" })).toThrow(delegation.DelegationRefused)
    expect(() => delegation.stampContext({}, { ...pages, delegatedBy: "Pages" })).toThrow(/delegator's name "Pages"/)
    expect(delegation.delegationRefusal({ ...pages, subject: "page 1/2" })).toMatch(/sub "page 1\/2" is not one a sandbox identity can carry/)
    expect(delegation.delegationRefusal(pages)).toBeNull()
    expect(delegation.delegationRefusal({ subject: "x y", person: "ada", admin: false })).toBeNull()
    expect(delegation.delegationFrom({ delegator: "Pages", onBehalfOf: "x" })).toBeUndefined()
  })
})

describe("a delegated identity token", () => {
  test("names the delegator and whose behalf, no person's emails, and the access asked for", () => {
    const key = identity.resolveOidcKey({ stateDir: join(TMP, "keys") })
    const base = { issuer: "https://agents.example.com", audience: "https://auth.example.com", person: "p-0b9d", profile: "agents", sandbox: "run-1", boot: "b" }
    const t = payload(identity.signIdentityToken({ ...base, emails: ["x@example.com"], delegation: { delegator: "acme-pages", onBehalfOf: "acme:page:0b9d", access: "read" } }, key).token)
    expect(t).toMatchObject({
      sub: "sbx:@acme-pages:acme:page:0b9d:agents/run-1",
      sbx_delegator: "acme-pages",
      sbx_on_behalf_of: "acme:page:0b9d",
      sbx_access: "read",
      sbx_emails: [],
      sbx_person: "p-0b9d",
      sbx_profile: "agents",
      sbx_sandbox: "run-1",
    })
    const w = payload(identity.signIdentityToken({ ...base, delegation: { delegator: "acme-pages", onBehalfOf: "acme:page:0b9d" } }, key).token)
    expect(w).not.toHaveProperty("sbx_access")
    // A person's sandbox: as before, and no delegation claims.
    expect(payload(identity.signIdentityToken(base, key).token)).not.toHaveProperty("sbx_delegator")
  })
})

describe("a sandbox made for a delegator is no person's", () => {
  test("no person's secret is loaded for it, and plugins are told it is a delegator's", async () => {
    const fake = fakeProvider()
    const seen: Array<{ sandbox: string; delegated?: string }> = []
    const personal = {
      id: "personal",
      kind: "credential" as const,
      sandbox: (ctx: { sandbox: { name: string; delegated?: string } }) => {
        seen.push({ sandbox: ctx.sandbox.name, ...(ctx.sandbox.delegated ? { delegated: ctx.sandbox.delegated } : {}) })
        return { egress: [{ domain: "api.acme.example", headers: { Authorization: "Bearer $TOKEN" }, secret: "p.{person}.acme" }, { domain: "team.acme.example", headers: { Authorization: "Bearer $TOKEN" }, secret: "acme-team" }] }
      },
    }
    const root = rootFromInput(join(TMP, "engine-personal.ts"), { defaultProfile: "agents", profiles: { agents: { provider: fake.definition, plugins: [personal as never] } } })
    const store = new state.Store(":memory:")
    const call = <A>(env: Record<string, string>, fn: (e: Engine) => Effect.Effect<A, SbxErrorType>, requestContext?: Readonly<Record<string, string>>) =>
      withRequestContext({ env: { ...process.env, ...env }, stdout: [], stderr: [], root, ...(requestContext ? { requestContext } : {}) }, () =>
        Effect.runPromise(makeEngine(root.profile("agents"), store).pipe(Effect.flatMap(fn), Effect.provide(fake.layer))),
      )
    // Named "ada" by its delegator: still no one's.
    await call({ SBX_SERVED: "1", SBX_USER: "ada" }, (e) => e.up("run-p", { open: false }), delegation.stampContext({}, { ...pages, person: "ada" }))
    await call({ SBX_SERVED: "1", SBX_USER: "ada" }, (e) => e.up("ada-own", { open: false }), {})
    const secretsOf = (name: string) => fake.requests.find((r) => r.name.endsWith(name))!.spec.egress.map((rule) => rule.secret)
    expect(secretsOf("run-p")).toEqual(["acme-team"])
    expect(secretsOf("ada-own")).toEqual(["p.ada.acme", "acme-team"])
    expect(seen.find((one) => one.sandbox === "run-p")).toEqual({ sandbox: "run-p", delegated: "acme-pages" })
    expect(seen.find((one) => one.sandbox === "ada-own")).toEqual({ sandbox: "ada-own" })
  })
})

describe("a sandbox made for a delegator", () => {
  test("keeps the delegation; its child inherits it; a person's sandbox and its child have none", async () => {
    const fake = fakeProvider()
    const root = rootFromInput(join(TMP, "engine.ts"), { defaultProfile: "agents", profiles: { agents: { provider: fake.definition, maxDepth: 2, maxChildren: 2 } } })
    const profile = root.profile("agents")
    const store = new state.Store(":memory:")
    const call = <A>(env: Record<string, string>, fn: (e: Engine) => Effect.Effect<A, SbxErrorType>, requestContext?: Readonly<Record<string, string>>) =>
      withRequestContext({ env: { ...process.env, ...env }, stdout: [], stderr: [], root, ...(requestContext ? { requestContext } : {}) }, () =>
        Effect.runPromise(makeEngine(profile, store).pipe(Effect.flatMap(fn), Effect.provide(fake.layer))),
      )
    const asPages = { SBX_SERVED: "1", SBX_USER: "p-0b9d" }
    await call(asPages, (e) => e.up("run-1", { open: false }), delegation.stampContext({ access: "read" }, pages))
    expect(store.get("run-1")!.plugins.core?.delegation).toEqual({ delegator: "acme-pages", onBehalfOf: "acme:page:0b9d", access: "read" })
    // Spawned from inside it (no context of its own): the parent's delegation.
    const child = await call(asPages, (e) => e.spawn("run-1", { name: "run-1-c1" }))
    expect(child.sandbox.plugins.core?.delegation).toEqual({ delegator: "acme-pages", onBehalfOf: "acme:page:0b9d", access: "read" })

    const asAda = { SBX_SERVED: "1", SBX_USER: "ada" }
    await call(asAda, (e) => e.up("ada-box", { open: false }), delegation.stampContext({ "sbx.delegator": "acme-pages", "sbx.on_behalf_of": "acme:page:0b9d" }, { subject: "u-ada", person: "ada", admin: false }))
    expect(store.get("ada-box")!.plugins.core?.delegation).toBeUndefined()
    const adaChild = await call(asAda, (e) => e.spawn("ada-box", { name: "ada-box-c1" }), {})
    expect(adaChild.sandbox.plugins.core?.delegation).toBeUndefined()

    // A delegated caller acts only on its delegation's sandboxes: not ada's, not another page's.
    const pagesCtx = delegation.stampContext({}, pages)
    for (const act of [(e: Engine) => e.up("ada-box", { open: false }), (e: Engine) => e.sleep("ada-box"), (e: Engine) => e.rm("ada-box", { force: true }), (e: Engine) => e.spawn("ada-box", { name: "ada-box-c2" })]) {
      await expect(call(asPages, act, pagesCtx)).rejects.toThrow("ada-box was not made for this delegation (acme-pages for acme:page:0b9d): a delegated caller acts only on the sandboxes made for it")
    }
    const otherPage = delegation.stampContext({}, { ...pages, subject: "acme:page:other" })
    await expect(call(asPages, (e) => e.sleep("run-1"), otherPage)).rejects.toThrow("run-1 was not made for this delegation (acme-pages for acme:page:other)")
    expect(store.get("ada-box")).toBeDefined()
    // Its own: fine.
    expect((await call(asPages, (e) => e.children("run-1"), pagesCtx)).map((s) => s.name)).toEqual(["run-1-c1"])
  })
})

describe("the control plane's identity route, for a delegated sandbox", () => {
  const SECRET = "delegated-identity-hmac-signing-key-0123456789"
  let srv: ReturnType<typeof serve>
  let base = ""
  const store = new state.Store(":memory:")
  const now = Date.now() / 1000
  const sandbox = (name: string, owner: string, core: Record<string, unknown> = {}): Sandbox => ({ name, profile: "agents", repo: null, branch: null, workdir: "/work", status: "awake", instanceId: `i-${name}`, snapshotId: null, snapshotHistory: [], createdAt: now, wokeAt: now, sleptAt: null, kind: "dev", owner, rev: 0, plugins: { core } })
  const ask = (owner: string, name: string) =>
    fetch(`${base}/v1/sandbox/identity-token`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${signSandboxToken({ profile: "agents", sandbox: name, owner, bootId: "boot-1", use: EDGE_USE }, SECRET)}` },
      body: JSON.stringify({ audience: "https://auth.example.com" }),
    })

  beforeAll(() => {
    store.put(sandbox("run-1", "p-0b9d", { delegation: { delegator: "acme-pages", onBehalfOf: "acme:page:0b9d" } }))
    store.put(sandbox("odd", "p-0b9d", { delegation: { delegator: "Bad Name", onBehalfOf: "x" } }))
    // A maker whose name isn't an account as it is: its edge token names account("ada.l") = "ada-l".
    store.put(sandbox("dotted", "ada.l", { delegation: { delegator: "acme-pages", onBehalfOf: "acme:page:0b9d" } }))
    const delegators = { "acme-pages": { issuer: "https://pages.acme.example", publicKey: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" } }
    const root = rootFromInput(join(TMP, "server.ts"), { profiles: { agents: { provider: fakeProvider().definition, cpu: 2, memoryMiB: 4096, delegators } } })
    process.env.SBX_SANDBOX_CONTROL_URL = "https://agents.example.com/"
    srv = serve({ root, host: "127.0.0.1", port: 0, say: () => {}, store, inProcess: true, wakeEveryMs: 0, telemetrySecret: SECRET })
    base = `http://127.0.0.1:${srv.server.port}`
  })
  afterAll(async () => {
    delete process.env.SBX_SANDBOX_CONTROL_URL
    await srv?.stop()
  })

  test("signs its maker's edge the delegation's identity", async () => {
    const r = await ask("p-0b9d", "run-1")
    expect(r.status).toBe(200)
    expect(payload(((await r.json()) as { token: string }).token)).toMatchObject({
      iss: "https://agents.example.com",
      sub: "sbx:@acme-pages:acme:page:0b9d:agents/run-1",
      sbx_delegator: "acme-pages",
      sbx_on_behalf_of: "acme:page:0b9d",
      sbx_emails: [],
    })
  })

  test("a delegator the profile no longer has gets nothing for what it made", async () => {
    const root = rootFromInput(join(TMP, "server-nodelegators.ts"), { profiles: { agents: { provider: fakeProvider().definition, cpu: 2, memoryMiB: 4096 } } })
    const other = serve({ root, host: "127.0.0.1", port: 0, say: () => {}, store, inProcess: true, wakeEveryMs: 0, telemetrySecret: SECRET })
    try {
      const r = await fetch(`http://127.0.0.1:${other.server.port}/v1/sandbox/identity-token`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${signSandboxToken({ profile: "agents", sandbox: "run-1", owner: "p-0b9d", bootId: "boot-1", use: EDGE_USE }, SECRET)}` },
        body: JSON.stringify({ audience: "https://auth.example.com" }),
      })
      expect(r.status).toBe(403)
      expect(((await r.json()) as { error: string }).error).toContain("acme-pages is no longer a delegator of profile agents")
    } finally {
      await other.stop()
    }
  })

  test("compares the maker as the edge token names it (its account)", async () => {
    const r = await ask("ada-l", "dotted")
    expect(r.status).toBe(200)
    expect(payload(((await r.json()) as { token: string }).token)).toMatchObject({ sub: "sbx:@acme-pages:acme:page:0b9d:agents/dotted", sbx_delegator: "acme-pages" })
  })

  test("never falls back to a person: anyone else let in, and a delegation that can't be read, get nothing", async () => {
    const other = await ask("ada", "run-1")
    expect(other.status).toBe(403)
    expect(((await other.json()) as { error: string }).error).toContain("run-1 was made for acme-pages (for acme:page:0b9d): only that delegation's identity is signed for it, not ada's")
    const odd = await ask("p-0b9d", "odd")
    expect(odd.status).toBe(403)
    expect(((await odd.json()) as { error: string }).error).toContain("can't carry")
  })
})

describe("a delegator's caller at the control plane", () => {
  const { generateKeyPairSync, sign } = require("node:crypto") as typeof import("node:crypto")
  const { publicKey, privateKey } = generateKeyPairSync("ed25519")
  const raw = Buffer.from((publicKey.export({ type: "spki", format: "der" }) as Buffer).subarray(12)).toString("base64url")
  let srv: ReturnType<typeof serve>
  let base = ""
  const store = new state.Store(":memory:")
  const now = Date.now() / 1000
  const sandbox = (name: string, owner: string, core: Record<string, unknown> = {}): Sandbox => ({ name, profile: "agents", repo: null, branch: null, workdir: "/work", status: "awake", instanceId: `i-${name}`, snapshotId: null, snapshotHistory: [], createdAt: now, wokeAt: now, sleptAt: null, kind: "dev", owner, rev: 0, plugins: { core } })
  const token = (sub: string) => {
    const t = Math.floor(Date.now() / 1000)
    const head = `${Buffer.from(JSON.stringify({ alg: "EdDSA", typ: "sbx-delegator+jwt" })).toString("base64url")}.${Buffer.from(JSON.stringify({ iss: "pages", sub, person: "p-0b9d", aud: base, profile: "agents", iat: t, exp: t + 120 })).toString("base64url")}`
    return `${head}.${sign(null, Buffer.from(head), privateKey).toString("base64url")}`
  }
  const as = (sub: string, path: string, init: RequestInit = {}) =>
    fetch(`${base}${path}`, { ...init, headers: { "content-type": "application/json", authorization: `Bearer ${token(sub)}`, ...(init.headers ?? {}) } })

  beforeAll(() => {
    store.put(sandbox("ada-box", "ada"))
    store.put(sandbox("run-1", "p-0b9d", { delegation: { delegator: "pages", onBehalfOf: "acme:page:0b9d" } }))
    const root = rootFromInput(join(TMP, "delegator-server.ts"), { profiles: { agents: { provider: fakeProvider().definition, cpu: 2, memoryMiB: 4096, delegators: { pages: { publicKey: raw, profiles: ["agents"] } } } } })
    srv = serve({ root, host: "127.0.0.1", port: 0, say: () => {}, store, inProcess: true, wakeEveryMs: 0, telemetrySecret: "delegator-server-hmac-signing-key-0123456789" })
    base = `http://127.0.0.1:${srv.server.port}`
  })
  afterAll(async () => {
    await srv?.stop()
  })

  test("a delegated token whose sub a sandbox identity can't carry is refused outright", async () => {
    const r = await as("page 1/2", "/v1/telemetry?profile=agents")
    expect(r.status).toBe(403)
    expect(((await r.json()) as { error: string }).error).toContain(`the delegated token's sub "page 1/2" is not one a sandbox identity can carry`)
  })

  test("is refused a way in to a sandbox not made for its delegation, by name or instance, and its telemetry", async () => {
    for (const body of [{ profile: "agents", sandbox: "ada-box", port: 22 }, { profile: "agents", instance: "i-ada-box", port: 22 }]) {
      const r = await as("acme:page:0b9d", "/v1/connect", { method: "POST", body: JSON.stringify(body) })
      expect(r.status).toBe(403)
      expect(((await r.json()) as { error: string }).error).toContain("ada-box was not made for this delegation (pages for acme:page:0b9d)")
    }
    const other = await as("acme:page:other", "/v1/connect", { method: "POST", body: JSON.stringify({ profile: "agents", sandbox: "run-1", port: 22 }) })
    expect(other.status).toBe(403)
    expect((await as("acme:page:0b9d", "/v1/telemetry/ada-box?profile=agents")).status).toBe(403)
    expect((await as("acme:page:0b9d", "/v1/telemetry/ada-box?profile=agents", { method: "DELETE" })).status).toBe(403)
    // Its own sandbox is not refused for that reason.
    const own = await as("acme:page:0b9d", "/v1/connect", { method: "POST", body: JSON.stringify({ profile: "agents", sandbox: "run-1", port: 22 }) })
    expect(own.status).not.toBe(403)
  })

  test("commands it runs refuse the person's sandboxes, and ls shows only its own", async () => {
    const call = async (argv: string[]) => (await (await as("acme:page:0b9d", "/v1/call", { method: "POST", body: JSON.stringify({ profile: "agents", argv }) })).json()) as { exit: number; stdout: string; stderr: string }
    const slept = await call(["sleep", "ada-box"])
    expect(slept.exit).not.toBe(0)
    expect(slept.stderr).toContain("ada-box was not made for this delegation (pages for acme:page:0b9d)")
    const ls = await call(["ls", "--json"])
    expect((JSON.parse(ls.stdout) as { sandboxes: Array<{ name: string }> }).sandboxes.map((s) => s.name)).toEqual(["run-1"])
  })
})

describe("[edge.exchanges] in TOML", () => {
  test("without [aws]: the edge without AWS access, with the exchange; without exchanges or plugins: no edge", async () => {
    const { writeFileSync, mkdirSync } = await import("node:fs")
    const { tomlRoot } = await import("../src/core/toml.ts")
    const dir = join(TMP, "toml-exchanges")
    mkdirSync(dir, { recursive: true })
    const path = join(dir, "config.toml")
    writeFileSync(path, [
      'default_profile = "a"',
      "[profiles.a.modal]", 'profile = "m"', "[profiles.a.ssh]", "enabled = true",
      "[profiles.a.edge.exchanges.acme]", 'domains = ["api.acme.test"]', 'token_endpoint = "https://auth.acme.test/token"', 'audience = "https://auth.acme.test"',
      "[profiles.b.modal]", 'profile = "m"', "[profiles.b.ssh]", "enabled = true",
    ].join("\n"))
    const root = tomlRoot(path)
    const a = root.profile("a").plugins
    expect(a.find((p) => p.id === "aws")?.requires).toEqual([])
    expect(a.find((p) => p.id === "aws")?.commands?.map((c) => c.name)).toEqual(["init"])
    expect(a.some((p) => p.id === "edge-exchanges")).toBe(true)
    expect(root.profile("b").plugins.some((p) => p.id === "aws")).toBe(false)
  })
})
