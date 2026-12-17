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
const pages = { subject: "spandrel:page:0b9d", person: "p-0b9d", admin: false, delegatedBy: "spandrel-pages" }

describe("the delegation in a request's context", () => {
  test("is the control plane's to say: a caller's own keys are thrown away, a delegator's caller gets its delegation", () => {
    const forged = { "sbx.delegator": "spandrel-pages", "sbx.on_behalf_of": "spandrel:page:other", prompt: "hi" }
    expect(delegation.stampContext(forged, { subject: "u1", person: "ada", admin: false })).toEqual({ prompt: "hi" })
    expect(delegation.stampContext(forged, null)).toEqual({ prompt: "hi" })
    expect(delegation.stampContext({ "sbx.access": "read" }, null)).toBeUndefined()
    const stamped = delegation.stampContext(forged, pages)
    expect(stamped).toEqual({ prompt: "hi", "sbx.delegator": "spandrel-pages", "sbx.on_behalf_of": "spandrel:page:0b9d" })
    expect(delegation.delegationOfContext(stamped)).toEqual({ delegator: "spandrel-pages", onBehalfOf: "spandrel:page:0b9d" })
  })

  test("narrows to reading when the work asks for read (access, or a service's <name>_access)", () => {
    expect(delegation.delegationOfContext(delegation.stampContext({ access: "read" }, pages))).toEqual({ delegator: "spandrel-pages", onBehalfOf: "spandrel:page:0b9d", access: "read" })
    expect(delegation.delegationOfContext(delegation.stampContext({ spandrel_access: "read" }, pages))?.access).toBe("read")
    expect(delegation.delegationOfContext(delegation.stampContext({ spandrel_access: "write" }, pages))?.access).toBeUndefined()
  })

  test("a subject a token's subject can't carry is no delegation", () => {
    expect(delegation.stampContext({}, { ...pages, subject: "page 1/2" })).toBeUndefined()
    expect(delegation.delegationFrom({ delegator: "Pages", onBehalfOf: "x" })).toBeUndefined()
  })
})

describe("a delegated identity token", () => {
  test("names the delegator and whose behalf, no person's emails, and the access asked for", () => {
    const key = identity.resolveOidcKey({ stateDir: join(TMP, "keys") })
    const base = { issuer: "https://agents.example.com", audience: "https://auth.example.com", person: "p-0b9d", profile: "agents", sandbox: "run-1", boot: "b" }
    const t = payload(identity.signIdentityToken({ ...base, emails: ["x@example.com"], delegation: { delegator: "spandrel-pages", onBehalfOf: "spandrel:page:0b9d", access: "read" } }, key).token)
    expect(t).toMatchObject({
      sub: "sbx:@spandrel-pages:spandrel:page:0b9d:agents/run-1",
      sbx_delegator: "spandrel-pages",
      sbx_on_behalf_of: "spandrel:page:0b9d",
      sbx_access: "read",
      sbx_emails: [],
      sbx_person: "p-0b9d",
      sbx_profile: "agents",
      sbx_sandbox: "run-1",
    })
    const w = payload(identity.signIdentityToken({ ...base, delegation: { delegator: "spandrel-pages", onBehalfOf: "spandrel:page:0b9d" } }, key).token)
    expect(w).not.toHaveProperty("sbx_access")
    // A person's sandbox: as before, and no delegation claims.
    expect(payload(identity.signIdentityToken(base, key).token)).not.toHaveProperty("sbx_delegator")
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
    expect(store.get("run-1")!.plugins.core?.delegation).toEqual({ delegator: "spandrel-pages", onBehalfOf: "spandrel:page:0b9d", access: "read" })
    // Spawned from inside it (no context of its own): the parent's delegation.
    const child = await call(asPages, (e) => e.spawn("run-1", { name: "run-1-c1" }))
    expect(child.sandbox.plugins.core?.delegation).toEqual({ delegator: "spandrel-pages", onBehalfOf: "spandrel:page:0b9d", access: "read" })

    const asAda = { SBX_SERVED: "1", SBX_USER: "ada" }
    await call(asAda, (e) => e.up("ada-box", { open: false }), delegation.stampContext({ "sbx.delegator": "spandrel-pages", "sbx.on_behalf_of": "spandrel:page:0b9d" }, { subject: "u-ada", person: "ada", admin: false }))
    expect(store.get("ada-box")!.plugins.core?.delegation).toBeUndefined()
    const adaChild = await call(asAda, (e) => e.spawn("ada-box", { name: "ada-box-c1" }), { "sbx.delegator": "spandrel-pages", "sbx.on_behalf_of": "spandrel:page:0b9d" })
    expect(adaChild.sandbox.plugins.core?.delegation).toBeUndefined()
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
    store.put(sandbox("run-1", "p-0b9d", { delegation: { delegator: "spandrel-pages", onBehalfOf: "spandrel:page:0b9d" } }))
    store.put(sandbox("odd", "p-0b9d", { delegation: { delegator: "Bad Name", onBehalfOf: "x" } }))
    const root = rootFromInput(join(TMP, "server.ts"), { profiles: { agents: { provider: fakeProvider().definition, cpu: 2, memoryMiB: 4096 } } })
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
      sub: "sbx:@spandrel-pages:spandrel:page:0b9d:agents/run-1",
      sbx_delegator: "spandrel-pages",
      sbx_on_behalf_of: "spandrel:page:0b9d",
      sbx_emails: [],
    })
  })

  test("someone let in to it is themselves, and a delegation that can't be carried is none", async () => {
    expect(payload(((await (await ask("ada", "run-1")).json()) as { token: string }).token)).toMatchObject({ sub: "sbx:ada:agents/run-1", sbx_person: "ada" })
    const odd = payload(((await (await ask("p-0b9d", "odd")).json()) as { token: string }).token)
    expect(odd.sub).toBe("sbx:p-0b9d:agents/odd")
    expect(odd).not.toHaveProperty("sbx_delegator")
  })
})
