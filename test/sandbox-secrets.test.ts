/**
 * The one store of sandbox secrets (`[sandbox_secrets] store`): the store itself (AWS Secrets
 * Manager, its HTTP faked), a provider whose secrets it keeps, a sandbox's spec that names no
 * provider secret, the edge token that names what its edge may fetch, the control plane's route
 * that hands them out (and to whom it refuses), and `sbx secret migrate`.
 */
import { peopleOf } from "./people.ts"
import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { mkdtempSync, realpathSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Effect } from "effect"
import type { Sandbox } from "../src/core/state.ts"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-store-test-")))
process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")
const KEY = "store-test-hmac-signing-key-0123456789"
process.env.SBX_SANDBOX_SECRET = KEY
for (const name of ["SBX_SANDBOX_SECRET_FILE", "SBX_SANDBOX_CONTROL_URL", "SBX_USER"]) delete process.env[name]

const { awsSecretStore, withSecretStore, EXPIRES_KEY } = await import("../src/secrets/store.ts")
type SandboxSecretStore = import("../src/secrets/store.ts").SandboxSecretStore
const { EDGE_USE, sealEdgeSecrets, signSandboxToken, verifySandboxToken } = await import("../src/control/sandbox-token.ts")
const { answerSecretFetch } = await import("../src/control/sandbox-secrets.ts")
const { secretOwner } = await import("../src/core/plugin.ts")
const { migrateSecrets } = await import("../src/core/migrate-secrets.ts")
const { makeEngine, secretsUrlIsSafe } = await import("../src/core/engine.ts")
const { SandboxProvider } = await import("../src/core/provider.ts")
const { serve } = await import("../src/control/server.ts")
const { rootFromInput } = await import("../src/core/config.ts")
const { oidc } = await import("../src/auth/oidc.ts")
const state = await import("../src/core/state.ts")
const { fakeProvider } = await import("./fake-provider.ts")
const { github, notFineGrained, tokenKind, expiryLine } = await import("../src/plugins/github/index.ts")

/** A store in memory, which says what was done with it. */
const memoryStore = (kept: Record<string, Record<string, string>> = {}): SandboxSecretStore & { readonly kept: Record<string, Record<string, string>>; readonly reads: string[] } => {
  const reads: string[] = []
  return {
    kind: "sandbox-secrets",
    name: "memory",
    description: "the test's store",
    kept,
    reads,
    has: async (name) => name in kept,
    read: async (name) => (reads.push(name), kept[name] ?? null),
    put: async (name, values) => void (kept[name] = { ...values }),
    remove: async (name) => (name in kept ? (delete kept[name], true) : false),
    list: async () => Object.keys(kept).sort(),
  }
}

describe("the store in AWS Secrets Manager", () => {
  /** Secrets Manager as far as the store uses it, in memory. */
  const secretsManager = () => {
    const secrets = new Map<string, string>()
    const calls: Array<{ action: string; body: Record<string, unknown>; headers: Record<string, string> }> = []
    const answer = (status: number, body: unknown) => ({ status, text: async () => JSON.stringify(body) })
    const fetch = async (_url: string, init: { headers: Record<string, string>; body: string }) => {
      const action = init.headers["x-amz-target"]!.replace("secretsmanager.", "")
      const body = JSON.parse(init.body) as Record<string, unknown>
      calls.push({ action, body, headers: init.headers })
      const id = String(body.SecretId ?? body.Name ?? "")
      if (action === "GetSecretValue") return secrets.has(id) ? answer(200, { SecretString: secrets.get(id) }) : answer(400, { __type: "ResourceNotFoundException", message: "no" })
      if (action === "PutSecretValue") return secrets.has(id) ? (secrets.set(id, String(body.SecretString)), answer(200, {})) : answer(400, { __type: "ResourceNotFoundException", message: "no" })
      if (action === "CreateSecret") return (secrets.set(id, String(body.SecretString)), answer(200, {}))
      if (action === "DeleteSecret") return secrets.delete(id) ? answer(200, {}) : answer(400, { __type: "ResourceNotFoundException", message: "no" })
      if (action === "ListSecrets") return answer(200, { SecretList: [...secrets.keys(), "other/thing"].map((Name) => ({ Name })) })
      return answer(400, { __type: "InvalidAction" })
    }
    return { secrets, calls, fetch }
  }
  const credentials = async () => ({ AccessKeyId: "AKIDEXAMPLE", SecretAccessKey: "secret" })

  test("keeps each secret under its prefix as a JSON object, creating it the first time; reads, lists and takes it away", async () => {
    const sm = secretsManager()
    const store = awsSecretStore({ region: "us-west-2", prefix: "sbx/store/" }, { fetch: sm.fetch, credentials, cacheMs: 0 })
    expect(store.description).toBe("AWS Secrets Manager (us-west-2), under sbx/store/")
    expect(await store.has("sbx-github-ada")).toBe(false)
    await store.put("sbx-github-ada", { SBX_GH_TOKEN_ADA: "github_pat_1" })
    expect(sm.calls.map((c) => c.action)).toEqual(["GetSecretValue", "PutSecretValue", "CreateSecret"])
    expect(sm.calls.at(-1)!.body).toMatchObject({ Name: "sbx/store/sbx-github-ada", Tags: [{ Key: "sbxctl:kind", Value: "sandbox-secret" }] })
    // Signed for Secrets Manager in its region.
    expect(sm.calls[0]!.headers.authorization).toContain("/us-west-2/secretsmanager/aws4_request")
    expect(await store.read("sbx-github-ada")).toEqual({ SBX_GH_TOKEN_ADA: "github_pat_1" })
    await store.put("sbx-github-ada", { SBX_GH_TOKEN_ADA: "github_pat_2" })
    expect(await store.read("sbx-github-ada")).toEqual({ SBX_GH_TOKEN_ADA: "github_pat_2" })
    expect(await store.list()).toEqual(["sbx-github-ada"])
    expect(await store.remove("sbx-github-ada")).toBe(true)
    expect(await store.remove("sbx-github-ada")).toBe(false)
    expect(await store.read("sbx-github-ada")).toBeNull()
  })

  test("refuses a name that is not a secret's, and a prefix Secrets Manager can't have", () => {
    const store = awsSecretStore({ region: "us-west-2" }, { fetch: secretsManager().fetch, credentials })
    expect(store.put("../x", { A: "1" })).rejects.toThrow(/letters, digits/)
    expect(() => awsSecretStore({ region: "us-west-2", prefix: "sbx store" })).toThrow(/can't have/)
  })

  test("says what to allow when the control plane's role may not use it", async () => {
    const fetch = async () => ({ status: 400, text: async () => JSON.stringify({ __type: "AccessDeniedException", message: "not authorized" }) })
    const store = awsSecretStore({ region: "us-west-2", prefix: "sbx/store/" }, { fetch, credentials })
    expect(store.read("x")).rejects.toThrow(/must be allowed secretsmanager on sbx\/store\/\*/)
  })
})

describe("a provider with the store", () => {
  test("keeps nothing itself: every secret call is the store's, and its own are kept for migrate", async () => {
    const provider = fakeProvider({ capabilities: ["sidecars", "egress.headerInjection", "snapshots"] })
    const store = memoryStore()
    const def = withSecretStore(provider.definition, store)
    // Wrapped twice (a profile built on another's): one store, the provider's own beneath.
    const again = withSecretStore(def, store)
    expect(again.unstored).toBe(provider.definition)
    const got = await Effect.runPromise(
      Effect.scoped(
        Effect.gen(function* () {
          const p = yield* SandboxProvider
          yield* p.putSecret("p.ada.linear", { KEY: "k", [EXPIRES_KEY]: "2027-01-01T00:00:00.000Z" })
          return { caps: p.capabilities, has: yield* p.hasSecret("p.ada.linear"), read: yield* p.readSecret("p.ada.linear"), described: yield* p.describeSecret!("p.ada.linear"), copies: p.providerCopies, theStore: p.secretStore }
        }).pipe(Effect.provide(again.layer)),
      ),
    )
    expect(store.kept["p.ada.linear"]).toEqual({ KEY: "k", [EXPIRES_KEY]: "2027-01-01T00:00:00.000Z" })
    expect(provider.secrets.size).toBe(0)
    expect(got.caps.has("secrets")).toBe(true)
    expect(got.has).toBe(true)
    expect(got.described).toEqual({ has: true, expires: "2027-01-01T00:00:00.000Z" })
    expect(got.copies?.description).toBe(provider.definition.description)
    expect(got.theStore).toBe(store)
  })
})

describe("whose a secret is", () => {
  const github = (account: string) => `sbx-github-${account}`
  test("the maker's own, another person's, or the team's", () => {
    expect(secretOwner("p.ada.linear", "ada")).toBe("maker")
    expect(secretOwner("p.bo.linear", "ada")).toEqual({ other: "bo" })
    expect(secretOwner("sbx-github-ada", "ada", [github])).toBe("maker")
    expect(secretOwner("sbx-github-bo", "ada", [github])).toEqual({ other: "bo" })
    expect(secretOwner("sbx-github", "ada", [github])).toBe("team")
    expect(secretOwner("sbx-edge-ca", "ada", [github])).toBe("team")
  })
})

describe("the edge token", () => {
  test("is signed again with the secrets its edge may fetch, the rest as it was; a sandbox's own token can't be", () => {
    const edge = signSandboxToken({ profile: "team", sandbox: "api", owner: "ada", bootId: "b", use: EDGE_USE, ttlSeconds: 3600 }, KEY)
    const sealed = sealEdgeSecrets(edge, { "sbx-github-ada": "maker", "sbx-edge-ca": "team" }, KEY)
    const before = verifySandboxToken(edge, KEY)!
    const after = verifySandboxToken(sealed, KEY)!
    expect(after).toEqual({ ...before, secrets: { "sbx-github-ada": "maker", "sbx-edge-ca": "team" } })
    const own = signSandboxToken({ profile: "team", sandbox: "api", owner: "ada", bootId: "b" }, KEY)
    expect(() => sealEdgeSecrets(own, {}, KEY)).toThrow(/only an edge token/)
    // A token whose secrets say anything but "maker" or "team" is no token.
    const body = Buffer.from(JSON.stringify({ ...before, secrets: { x: "anyone" } })).toString("base64url")
    expect(verifySandboxToken(`v1.${body}.${sealed.split(".")[2]}`, KEY)).toBeNull()
  })
})

describe("what the control plane hands an edge", () => {
  const store = memoryStore({
    "sbx-github-ada": { SBX_GH_TOKEN_ADA: "github_pat_ada" },
    "sbx-github-bo": { SBX_GH_TOKEN_BO: "github_pat_bo" },
    "p.ada.linear": { KEY: "lin" },
    "p.bo.linear": { KEY: "bo-lin" },
    "sbx-edge-ca": { SBX_CA_KEY: "k", SBX_CA_CERT: "c" },
  })
  const claims = (over: Record<string, unknown> = {}) => ({
    profile: "team", sandbox: "api", owner: "ada", bootId: "b", use: EDGE_USE, iat: 0, exp: 9e9,
    secrets: { "sbx-github-ada": "maker", "p.ada.linear": "maker", "sbx-edge-ca": "team" } as Record<string, "maker" | "team">,
    ...over,
  })
  const profile = { name: "team", store, knows: (person: string) => person !== "eve", delegators: ["ci"] }
  const awake = { owner: "ada", status: "awake" }

  test("the maker's own and the team's, read from the store", async () => {
    const got = await answerSecretFetch({ claims: claims(), profile, sandbox: awake })
    expect(got.status).toBe(200)
    expect(got.body.secrets).toEqual({ "sbx-github-ada": { SBX_GH_TOKEN_ADA: "github_pat_ada" }, "p.ada.linear": { KEY: "lin" }, "sbx-edge-ca": { SBX_CA_KEY: "k", SBX_CA_CERT: "c" } })
    expect(got.body.refreshSeconds).toBe(300)
  })

  test("never another person's, whatever the token says", async () => {
    const forged = await answerSecretFetch({ claims: claims({ secrets: { "sbx-github-bo": "maker", "p.bo.linear": "maker", "p.bo.other": "team" } }), profile, sandbox: awake })
    expect(forged.status).toBe(200)
    expect(forged.body.secrets).toEqual({})
    expect(Object.keys(forged.body.refused!)).toEqual(["sbx-github-bo", "p.bo.linear", "p.bo.other"])
    expect(forged.body.refused!["sbx-github-bo"]).toContain("a sandbox acts as its maker only")
  })

  test("not a secret its spec does not name", async () => {
    const got = await answerSecretFetch({ claims: claims(), profile, sandbox: awake, names: ["p.ada.linear", "p.ada.other"] })
    expect(Object.keys(got.body.secrets!)).toEqual(["p.ada.linear"])
    expect(got.body.refused!["p.ada.other"]).toContain("gives its edge no secret called p.ada.other")
  })

  test("nothing to a visitor: an edge token for someone other than the maker", async () => {
    const got = await answerSecretFetch({ claims: claims({ owner: "bo" }), profile, sandbox: awake })
    expect(got.status).toBe(403)
    expect(got.body.error).toContain("a sandbox acts as its maker only")
    expect(got.body.error).toContain("use a sandbox of your own")
  })

  test("nothing to a sandbox whose maker was taken off the team", async () => {
    const got = await answerSecretFetch({ claims: claims({ owner: "eve" }), profile, sandbox: { owner: "eve", status: "awake" } })
    expect(got.status).toBe(403)
    expect(got.body.error).toContain("eve may no longer use profile team")
  })

  test("a delegated sandbox (sbx:@...): the team's only, and only while its delegator is trusted", async () => {
    const got = await answerSecretFetch({ claims: claims(), profile, sandbox: { ...awake, delegator: "ci" } })
    expect(got.body.secrets).toEqual({ "sbx-edge-ca": { SBX_CA_KEY: "k", SBX_CA_CERT: "c" } })
    expect(got.body.refused!["sbx-github-ada"]).toContain("acts as no person")
    const untrusted = await answerSecretFetch({ claims: claims(), profile, sandbox: { ...awake, delegator: "gone" } })
    expect(untrusted.status).toBe(403)
    expect(untrusted.body.error).toContain("no longer a delegator")
  })

  // The claims' boot is "b".
  test("the token answered is the current boot's, recorded as the wake begins", async () => {
    // Waking: the edge starts with the instance, and the record says asleep until the provider
    // has made it; the wake recorded its boot first.
    const waking = await answerSecretFetch({ claims: claims(), profile, sandbox: { owner: "ada", status: "asleep", sleptAt: 2_000, edgeBoot: "b" } })
    expect(waking.status).toBe(200)
    expect(Object.keys(waking.body.secrets ?? {}).sort()).toEqual(["p.ada.linear", "sbx-edge-ca", "sbx-github-ada"])
    expect((await answerSecretFetch({ claims: claims(), profile, sandbox: { owner: "ada", status: "awake", edgeBoot: "b" } })).status).toBe(200)
    // Restored to a snapshot it never slept into, then woken: no time of sleep, and its boot.
    expect((await answerSecretFetch({ claims: claims(), profile, sandbox: { owner: "ada", status: "asleep", sleptAt: null, edgeBoot: "b" } })).status).toBe(200)
    // An earlier boot's token, awake or waking, whenever it was signed.
    for (const status of ["awake", "asleep"]) {
      const old = await answerSecretFetch({ claims: claims({ iat: 9e9 }), profile, sandbox: { owner: "ada", status, sleptAt: 2_000, edgeBoot: "later" } })
      expect(old.status).toBe(403)
      expect(old.body.error).toContain("not of api's current boot")
    }
  })

  test("a wake given up on (reaped, failed) or a sandbox at rest is given nothing, whenever its record says it slept", async () => {
    // Reaped while stuck: the record says asleep (with no new time of sleep) and its boot is
    // cleared, though the old instance may still run.
    const reaped = await answerSecretFetch({ claims: claims({ iat: 3_000 }), profile, sandbox: { owner: "ada", status: "asleep", sleptAt: 2_000, edgeBoot: null } })
    expect(reaped.status).toBe(403)
    expect(reaped.body.error).toContain("no wake in flight")
    expect((await answerSecretFetch({ claims: claims({ iat: 3_000 }), profile, sandbox: { owner: "ada", status: "asleep", sleptAt: null, edgeBoot: null } })).status).toBe(403)
  })

  test("a sandbox removed and made again with the same name does not answer the old one's token", async () => {
    // Made again, not booted yet: no boot recorded, but made after the token was signed.
    const remade = await answerSecretFetch({ claims: claims({ iat: 1_000 }), profile, sandbox: { owner: "ada", status: "new", createdAt: 5_000 } })
    expect(remade.status).toBe(403)
    expect(remade.body.error).toContain("since removed")
    // Booted: its own boot.
    expect((await answerSecretFetch({ claims: claims({ iat: 9e9 }), profile, sandbox: { owner: "ada", status: "awake", createdAt: 5_000, edgeBoot: "new-boot" } })).status).toBe(403)
  })

  test("only awake, new or waking: never another status", async () => {
    for (const status of ["failed", "crashed", "gone"]) {
      for (const edgeBoot of ["b", undefined]) {
        const got = await answerSecretFetch({ claims: claims({ iat: 3_000 }), profile, sandbox: { owner: "ada", status, sleptAt: 2_000, edgeBoot } })
        expect(got.status).toBe(403)
        expect(got.body.error).toContain(`is ${status}`)
      }
    }
  })

  test("a record from before each boot was kept: a token signed since it was made and last slept", async () => {
    expect((await answerSecretFetch({ claims: claims({ iat: 2_010 }), profile, sandbox: { owner: "ada", status: "asleep", sleptAt: 2_000, createdAt: 100 } })).status).toBe(200)
    // The clocks of the machine that slept it and the one that signed may differ a little.
    expect((await answerSecretFetch({ claims: claims({ iat: 1_998 }), profile, sandbox: { owner: "ada", status: "asleep", sleptAt: 2_000.5 } })).status).toBe(200)
    expect((await answerSecretFetch({ claims: claims({ iat: 0 }), profile, sandbox: { owner: "ada", status: "new", sleptAt: null } })).status).toBe(200)
    // Asleep with no time of sleep, or an older token: refused.
    const unknown = await answerSecretFetch({ claims: claims({ iat: 3_000 }), profile, sandbox: { owner: "ada", status: "asleep", sleptAt: null } })
    expect(unknown.status).toBe(403)
    expect(unknown.body.error).toContain("not since when")
    for (const status of ["asleep", "awake"]) {
      const older = await answerSecretFetch({ claims: claims({ iat: 1_000 }), profile, sandbox: { owner: "ada", status, sleptAt: 2_000 } })
      expect(older.status).toBe(403)
      expect(older.body.error).toContain("not of api's current boot")
    }
  })

  test("nothing to a sandbox that is gone, a token that isn't the edge's, or none", async () => {
    expect((await answerSecretFetch({ claims: claims(), profile, sandbox: null })).status).toBe(403)
    expect((await answerSecretFetch({ claims: claims({ use: undefined }), profile, sandbox: awake })).status).toBe(403)
    expect((await answerSecretFetch({ claims: null, profile, sandbox: awake })).status).toBe(401)
    expect((await answerSecretFetch({ claims: claims({ secrets: undefined }), profile, sandbox: awake })).status).toBe(403)
    expect((await answerSecretFetch({ claims: claims(), profile: { ...profile, store: undefined }, sandbox: awake })).status).toBe(404)
    expect((await answerSecretFetch({ claims: claims(), profile: null, sandbox: awake })).status).toBe(404)
  })

  test("knows the maker by their account name, as the edge token does (jane.doe is jane-doe)", async () => {
    const got = await answerSecretFetch({ claims: claims({ owner: "jane-doe", secrets: { "sbx-edge-ca": "team", "p.jane-doe.linear": "maker" } }), profile: { ...profile, store: memoryStore({ "sbx-edge-ca": { SBX_CA_KEY: "k" }, "p.jane-doe.linear": { KEY: "j" } }) }, sandbox: { owner: "jane.doe", status: "awake" } })
    expect(got.status).toBe(200)
    expect(Object.keys(got.body.secrets!).sort()).toEqual(["p.jane-doe.linear", "sbx-edge-ca"])
  })

  test("a sandbox no one made: the team's only", async () => {
    const got = await answerSecretFetch({ claims: claims({ owner: "" }), profile, sandbox: { status: "awake" } })
    expect(got.status).toBe(200)
    expect(Object.keys(got.body.secrets!)).toEqual(["sbx-edge-ca"])
    expect(got.body.refused!["p.ada.linear"]).toContain("made by no one")
  })

  test("a name is only one the token names as its own, not one an object has by itself", async () => {
    const got = await answerSecretFetch({ claims: claims(), profile, sandbox: awake, names: ["toString", "constructor", "__proto__"] })
    expect(got.body.secrets).toEqual({})
    expect(Object.keys(got.body.refused!)).toEqual(["toString", "constructor", "__proto__"])
  })

  test("says which it does not keep", async () => {
    const got = await answerSecretFetch({ claims: claims({ secrets: { "p.ada.missing": "maker" } }), profile, sandbox: awake })
    expect(got.body).toMatchObject({ secrets: {}, missing: ["p.ada.missing"] })
  })
})

describe("the route, on a control plane", () => {
  let srv: ReturnType<typeof serve>
  let base = ""
  const said: string[] = []
  const kept = memoryStore({ "sbx-github-ada": { SBX_GH_TOKEN_ADA: "github_pat_ada" }, "sbx-edge-ca": { SBX_CA_KEY: "k", SBX_CA_CERT: "c" } })
  const db = new state.Store(":memory:")
  const now = Date.now() / 1000
  const sandbox = (name: string, owner: string): Sandbox => ({ name, profile: "team", repo: null, branch: null, workdir: "/work", status: "awake", instanceId: `i-${name}`, snapshotId: null, snapshotHistory: [], createdAt: now, wokeAt: now, sleptAt: null, kind: "dev", owner, rev: 0, plugins: {} })
  const sealed = (over: Partial<{ sandbox: string; owner: string }> = {}) =>
    sealEdgeSecrets(signSandboxToken({ profile: "team", sandbox: "api", owner: "ada", bootId: "b", use: EDGE_USE, ...over }, KEY), { "sbx-github-ada": "maker", "sbx-edge-ca": "team" }, KEY)
  const ask = (token: string | undefined, body: unknown = {}, method = "POST") =>
    fetch(`${base}/v1/sandbox/secrets`, { method, headers: { "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}) }, ...(method === "POST" ? { body: JSON.stringify(body) } : {}) })

  beforeAll(() => {
    db.put(sandbox("api", "ada"))
    db.put(sandbox("web", "bo"))
    db.put(sandbox("old", "eve"))
    // Waking: its record says asleep until the provider has made it, and its edge asks meanwhile.
    db.put({ ...sandbox("waking", "ada"), status: "asleep", instanceId: null, sleptAt: now - 600, plugins: { core: { edgeBoot: "b" } } })
    // Awake in a later boot than the token's.
    db.put({ ...sandbox("slept", "ada"), status: "awake", sleptAt: now - 60, plugins: { core: { edgeBoot: "later" } } })
    // A wake reaped while stuck: asleep, its boot cleared.
    db.put({ ...sandbox("reaped", "ada"), status: "asleep", instanceId: null, sleptAt: now - 600, plugins: { core: { edgeBoot: null } } })
    const root = rootFromInput(join(TMP, "route.ts"), {
      profiles: { team: { provider: fakeProvider().definition, cpu: 2, memoryMiB: 4096, secretStore: kept, auth: oidc({ issuer: "https://auth.example.com", clientId: "sbx", people: peopleOf({ ada: {}, bo: {} }) }) } },
    })
    srv = serve({ root, host: "127.0.0.1", port: 0, say: (line) => said.push(line), store: db, inProcess: true, wakeEveryMs: 0, telemetrySecret: KEY })
    base = `http://127.0.0.1:${srv.server.port}`
  })
  afterAll(async () => {
    await srv?.stop()
  })

  test("a waking sandbox's edge is answered; another boot's token, or a reaped wake's, is not", async () => {
    const waking = await ask(sealed({ sandbox: "waking" }))
    expect(waking.status).toBe(200)
    const refused = await ask(sealed({ sandbox: "slept" }))
    expect(refused.status).toBe(403)
    expect(((await refused.json()) as { error: string }).error).toContain("not of slept's current boot")
    expect((await ask(sealed({ sandbox: "reaped" }))).status).toBe(403)
  })

  test("hands the edge its sandbox's secrets, and says which (never what they hold)", async () => {
    const r = await ask(sealed())
    expect(r.status).toBe(200)
    expect(((await r.json()) as { secrets: unknown }).secrets).toEqual({ "sbx-github-ada": { SBX_GH_TOKEN_ADA: "github_pat_ada" }, "sbx-edge-ca": { SBX_CA_KEY: "k", SBX_CA_CERT: "c" } })
    const line = said.find((one) => one.startsWith("sandbox secrets: team/api"))!
    expect(line).toContain("gave sbx-github-ada, sbx-edge-ca")
    expect(said.join("\n")).not.toContain("github_pat_ada")
  })

  test("refuses another's sandbox's edge token, a sandbox's own token, a forged one, none, a GET and a bad body", async () => {
    // ada's token, for bo's sandbox: whoever let her in, she is not its maker.
    const visitor = await ask(sealed({ sandbox: "web" }))
    expect(visitor.status).toBe(403)
    expect(((await visitor.json()) as { error: string }).error).toContain("use a sandbox of your own")
    expect((await ask(signSandboxToken({ profile: "team", sandbox: "api", owner: "ada", bootId: "b" }, KEY))).status).toBe(403)
    expect((await ask(sealEdgeSecrets(signSandboxToken({ profile: "team", sandbox: "api", owner: "ada", bootId: "b", use: EDGE_USE }, "another-signing-key-0123456789abc"), {}, "another-signing-key-0123456789abc"))).status).toBe(401)
    expect((await ask(undefined)).status).toBe(401)
    expect((await ask(sealed(), undefined, "GET")).status).toBe(405)
    expect((await ask(sealed(), { names: "all" })).status).toBe(400)
  })

  test("refuses the edge of a sandbox whose maker is no longer on the team", async () => {
    const r = await ask(sealed({ sandbox: "old", owner: "eve" }))
    expect(r.status).toBe(403)
    expect(((await r.json()) as { error: string }).error).toContain("eve may no longer use profile team")
  })
})

describe("a sandbox's spec with the store", () => {
  const SETTINGS = { cpu: 2, memoryMiB: 4096, timeoutHours: 24, idleMinutes: 30, keepSnapshots: 2, git: { name: "T", email: "t@example.com" }, welcome: { enabled: false, prompt: "" }, repos: [], repoPanes: {}, image: [], ports: [], preview: {} }
  /** An edge like the aws plugin's, with what it is to be given, and a header rule with a secret. */
  const edgePlugin = (secrets: string[]) => ({
    id: "aws",
    kind: "credential" as const,
    sandbox: (ctx: import("../src/core/plugin.ts").SandboxContext) => ({
      sidecars: [{ name: "edge", image: { base: "python", steps: [] }, command: ["python3"], memoryMiB: 512, secrets, env: { SBX_INTERCEPT: "amazonaws.com", SBX_EDGE_TOKEN: signSandboxToken({ profile: "team", sandbox: ctx.sandbox.name, owner: ctx.sandbox.owner, bootId: "b", use: EDGE_USE }, KEY) } }],
    }),
    guest: () => ({ env: { SBX_INTERCEPT: "amazonaws.com", SBX_EDGE_HOSTS: "sts.amazonaws.com" } }),
  })
  const rule: import("../src/core/plugin.ts").SandboxPlugin = { id: "linear", kind: "credential", sandbox: () => ({ egress: [{ domain: "api.linear.app", headers: { Authorization: "Bearer $KEY" } as Record<string, string>, secret: "p.{person}.linear" }, { domain: "plain.example", headers: { X: "1" } as Record<string, string> }] }) }
  const engineFor = async (plugins: import("../src/core/plugin.ts").SandboxPlugin[], options: { store?: SandboxSecretStore; owner?: string } = {}) => {
    const provider = fakeProvider()
    const db = new state.Store(":memory:")
    process.env.SBX_SANDBOX_CONTROL_URL = "https://sbx.example.com"
    const engine = await Effect.runPromise(
      makeEngine({ name: "team", base: "team", dir: join(TMP, "profile"), provider: provider.definition, plugins, settings: SETTINGS, shared: false, source: "", ...(options.store !== undefined ? { secretStore: options.store } : { secretStore: memoryStore() }) }, db).pipe(Effect.provide(provider.layer)),
    )
    return { engine, provider, db }
  }
  afterAll(() => {
    delete process.env.SBX_SANDBOX_CONTROL_URL
  })

  test("names no secret for the provider: the edge fetches them, its token says which and whose", async () => {
    const { engine, provider } = await engineFor([edgePlugin(["sbx-edge-ca", "sbx-github-test"]), rule])
    await Effect.runPromise(engine.up("api"))
    const spec = provider.instances[0]!.request.spec
    const edge = spec.sidecars.find((s) => s.name === "edge")!
    expect(edge.secrets).toEqual([])
    expect(spec.egress).toEqual([{ domain: "plain.example", headers: { X: "1" } }])
    expect(edge.env!.SBX_SECRETS_URL).toBe("https://sbx.example.com/v1/sandbox/secrets")
    expect(JSON.parse(edge.env!.SBX_EDGE_HEADERS!)).toEqual([{ domain: "api.linear.app", headers: { Authorization: "Bearer $KEY" }, secret: expect.stringMatching(/^p\..+\.linear$/) }])
    expect(edge.env!.SBX_INTERCEPT).toBe("amazonaws.com,api.linear.app")
    const claims = verifySandboxToken(edge.env!.SBX_EDGE_TOKEN!, KEY)!
    expect(claims.secrets!["sbx-edge-ca"]).toBe("team")
    expect(claims.secrets!["sbx-github-test"]).toBe("team")
    expect(Object.entries(claims.secrets!).find(([name]) => name.endsWith(".linear"))![1]).toBe("maker")
    // The boot points the rule's host at the edge.
    const env = provider.instances[0]!.files.get("/run/sbx/env")!.content
    expect(env).toContain("SBX_INTERCEPT='amazonaws.com,api.linear.app'")
    expect(env).toContain("SBX_EDGE_HOSTS='sts.amazonaws.com api.linear.app'")
  })

  test("a wake records the boot its edge's token is for, and a sleep clears it", async () => {
    const { engine, provider, db } = await engineFor([edgePlugin(["sbx-edge-ca"])])
    await Effect.runPromise(engine.up("api"))
    const token = provider.instances[0]!.request.spec.sidecars.find((s) => s.name === "edge")!.env!.SBX_EDGE_TOKEN!
    expect(db.get("api")!.plugins.core?.edgeBoot).toBe(verifySandboxToken(token, KEY)!.bootId)
    await Effect.runPromise(engine.sleep("api"))
    expect(db.get("api")!.status).toBe("asleep")
    expect(db.get("api")!.plugins.core?.edgeBoot).toBeNull()
  })

  test("refuses a spec that would give a sandbox another person's secret", async () => {
    const { engine } = await engineFor([edgePlugin(["p.someone-else.linear"])])
    expect(Effect.runPromise(engine.up("api"))).rejects.toThrow(/which is someone-else's: a sandbox acts as its maker/)
  })

  test("the secrets are fetched over https only, or from a control plane on the machine itself", async () => {
    expect(secretsUrlIsSafe("https://sbx.example.com")).toBe(true)
    for (const local of ["http://127.0.0.1:8787", "http://localhost:8787", "http://host.docker.internal:8787", "http://[::1]:8787"]) expect(secretsUrlIsSafe(local)).toBe(true)
    for (const bad of ["http://sbx.example.com", "http://10.0.0.5:8787", "ftp://sbx.example.com", "nonsense"]) expect(secretsUrlIsSafe(bad)).toBe(false)
    const provider = fakeProvider()
    process.env.SBX_SANDBOX_CONTROL_URL = "http://sbx.example.com"
    const engine = await Effect.runPromise(
      makeEngine({ name: "team", base: "team", dir: join(TMP, "profile-http"), provider: provider.definition, plugins: [edgePlugin(["sbx-edge-ca"])], settings: SETTINGS, shared: false, source: "", secretStore: memoryStore() }, new state.Store(":memory:")).pipe(Effect.provide(provider.layer)),
    )
    process.env.SBX_SANDBOX_CONTROL_URL = "https://sbx.example.com"
    await expect(Effect.runPromise(engine.up("api"))).rejects.toThrow(/which is not https/)
  })

  test("refuses a sidecar other than the edge that is to be given a secret, and secrets with no edge", async () => {
    const other = { id: "other", kind: "tool" as const, sandbox: () => ({ sidecars: [{ name: "db", image: { base: "x", steps: [] }, command: ["x"], memoryMiB: 64, secrets: ["db-pass"] }] }) }
    expect(Effect.runPromise((await engineFor([edgePlugin([]), other])).engine.up("api"))).rejects.toThrow(/only the edge fetches them/)
    expect(Effect.runPromise((await engineFor([rule])).engine.up("api"))).rejects.toThrow(/which this profile has none of/)
  })
})

describe("sbx secret migrate", () => {
  const provider = (name: string, kept: Record<string, Record<string, string>>, removed: string[]) => ({
    name,
    within: async <A,>(use: (copies: import("../src/core/migrate-secrets.ts").ProviderCopies) => Promise<A>) =>
      use({ list: async () => Object.keys(kept).sort(), read: async (n) => kept[n]!, remove: async (n) => (removed.push(`${name}:${n}`), delete kept[n], true) }),
  })
  const whose = (name: string) => (name.startsWith("p.") || name.startsWith("sbx-github-") ? "person" : name === "sbx-edge-ca" || name === "sbx-github" ? "team" : null)

  test("moves sbx's secrets into the store, keeps the store's where it has one, takes every copy away and leaves the rest", async () => {
    const store = memoryStore({ "sbx-github-ada": { SBX_GH_TOKEN_ADA: "github_pat_new" } })
    const removed: string[] = []
    const modal = { "sbx-github-ada": { SBX_GH_TOKEN_ADA: "gho_old" }, "p.bo.linear": { KEY: "1" }, "sbx-edge-ca": { SBX_CA_KEY: "k" }, "modal-token": { T: "x" } }
    const nitro = { "sbx-edge-ca": { SBX_CA_KEY: "k" }, "p.bo.linear": { KEY: "1" } }
    const providers = [provider("modal", modal, removed), provider("nitro", nitro, removed)]

    const dry = await migrateSecrets({ store, providers, whose, dryRun: true })
    expect(dry.secrets.map((s) => [s.name, s.action])).toEqual([["p.bo.linear", "would move"], ["sbx-edge-ca", "would move"], ["sbx-github-ada", "would keep the store's"]])
    expect(removed).toEqual([])
    expect(Object.keys(store.kept)).toEqual(["sbx-github-ada"])

    const done = await migrateSecrets({ store, providers, whose, dryRun: false })
    expect(done.secrets.map((s) => [s.name, s.action, s.removed])).toEqual([
      ["p.bo.linear", "moved", ["modal", "nitro"]],
      ["sbx-edge-ca", "moved", ["modal", "nitro"]],
      ["sbx-github-ada", "in store", ["modal"]],
    ])
    expect(store.kept["sbx-github-ada"]).toEqual({ SBX_GH_TOKEN_ADA: "github_pat_new" })
    expect(store.kept["p.bo.linear"]).toEqual({ KEY: "1" })
    expect(done.leftAlone).toBe(1)
    expect(Object.keys(modal)).toEqual(["modal-token"])
    expect(Object.keys(nitro)).toEqual([])

    // Again: nothing left to move.
    expect((await migrateSecrets({ store, providers, whose, dryRun: false })).secrets).toEqual([])
  })

  test("a person's GitHub token that is not fine-grained is not kept; --keep-copies leaves every copy", async () => {
    const store = memoryStore()
    const removed: string[] = []
    const modal = { "sbx-github-ada": { SBX_GH_TOKEN_ADA: "gho_old" }, "sbx-github-bo": { SBX_GH_TOKEN_BO: "github_pat_bo" }, "sbx-edge-ca": { SBX_CA_KEY: "k" } }
    const drop = {
      applies: (name: string) => name.startsWith("sbx-github-"),
      why: (name: string, values: Readonly<Record<string, string>>) => (Object.values(values)[0]!.startsWith("github_pat_") ? null : `${name}: not fine-grained`),
    }
    const dry = await migrateSecrets({ store, providers: [provider("modal", modal, removed)], whose, drop, dryRun: true })
    expect(dry.secrets.find((s) => s.name === "sbx-github-ada")).toMatchObject({ action: "would drop", reason: "sbx-github-ada: not fine-grained" })
    const kept = await migrateSecrets({ store, providers: [provider("modal", modal, removed)], whose, drop, dryRun: false, keepCopies: true })
    expect(kept.keepCopies).toBe(true)
    expect(kept.secrets.map((s) => [s.name, s.action, s.removed])).toEqual([["sbx-edge-ca", "moved", []], ["sbx-github-ada", "dropped", []], ["sbx-github-bo", "moved", []]])
    expect(Object.keys(store.kept).sort()).toEqual(["sbx-edge-ca", "sbx-github-bo"])
    expect(removed).toEqual([])
    expect(Object.keys(modal).length).toBe(3)
    const done = await migrateSecrets({ store, providers: [provider("modal", modal, removed)], whose, drop, dryRun: false })
    expect(done.secrets.map((s) => [s.name, s.action])).toEqual([["sbx-edge-ca", "in store"], ["sbx-github-ada", "dropped"], ["sbx-github-bo", "in store"]])
    expect(Object.keys(modal)).toEqual([])
    expect(store.kept["sbx-github-ada"]).toBeUndefined()
  })

  test("a store where the provider keeps its own: the copy is put back, and nothing is lost", async () => {
    // The store and the provider are one place (the same prefix).
    const shared: Record<string, Record<string, string>> = { "sbx-edge-ca": { SBX_CA_KEY: "k" } }
    const store = memoryStore(shared)
    const same = { name: "nitro", within: async <A,>(use: (c: import("../src/core/migrate-secrets.ts").ProviderCopies) => Promise<A>) => use({ list: async () => Object.keys(shared), read: async (n) => shared[n]!, remove: async (n) => (delete shared[n], true) }) }
    const got = await migrateSecrets({ store, providers: [same], whose, dryRun: false })
    expect(got.secrets[0]).toMatchObject({ name: "sbx-edge-ca", action: "failed", error: expect.stringContaining("in the same place") })
    expect(shared["sbx-edge-ca"]).toEqual({ SBX_CA_KEY: "k" })
  })

  test("says which it left alone", async () => {
    const got = await migrateSecrets({ store: memoryStore(), providers: [provider("modal", { "modal-token": { T: "x" }, "other-app": { A: "1" } }, [])], whose, dryRun: true })
    expect(got.others).toEqual(["modal-token", "other-app"])
  })

  test("a provider that can't list what it keeps is asked, name by name, about every name the store and the others know", async () => {
    const store = memoryStore({ "sbx-github-ada": { SBX_GH_TOKEN_ADA: "github_pat_new" }, "unused-team-thing": { X: "1" } })
    const removed: string[] = []
    const modal = { "p.bo.linear": { KEY: "1" }, "modal-token": { T: "x" } }
    // exe's vault: no list, only has/read/remove; it keeps one copy only it had.
    const vault: Record<string, Record<string, string>> = { "sbx-github-ada": { SBX_GH_TOKEN_ADA: "gho_old" }, "p.bo.linear": { KEY: "1" }, "sbx-edge-ca": { SBX_CA_KEY: "k" }, "modal-token": { T: "y" } }
    const asked: string[] = []
    const exe = {
      name: "exe",
      within: async <A,>(use: (copies: import("../src/core/migrate-secrets.ts").ProviderCopies) => Promise<A>) =>
        use({ has: async (n) => (asked.push(n), n in vault), read: async (n) => vault[n]!, remove: async (n) => (removed.push(`exe:${n}`), delete vault[n], true) }),
    }
    // exe first: it is still asked after the providers that can list.
    const done = await migrateSecrets({ store, providers: [exe, provider("modal", modal, removed)], whose, dryRun: false })
    expect(done.unlisted).toEqual([])
    expect(done.secrets.map((s) => [s.name, s.action, s.providers])).toEqual([
      ["p.bo.linear", "moved", ["modal", "exe"]],
      ["sbx-github-ada", "in store", ["exe"]],
    ])
    // Only sbx's names are asked about (never another app's), and what it alone had stays unknown.
    expect(asked.sort()).toEqual(["p.bo.linear", "sbx-github-ada"])
    expect(Object.keys(vault).sort()).toEqual(["modal-token", "sbx-edge-ca"])
    expect(store.kept["sbx-github-ada"]).toEqual({ SBX_GH_TOKEN_ADA: "github_pat_new" })
    // One that can neither list nor say is reported, as before.
    const mute = { name: "mute", within: async <A,>(use: (c: import("../src/core/migrate-secrets.ts").ProviderCopies) => Promise<A>) => use({ read: async () => ({}) }) }
    expect((await migrateSecrets({ store, providers: [mute], whose, dryRun: true })).unlisted).toEqual(["mute"])
  })

  test("a copy that can't be read is left where it was, and said", async () => {
    const store = memoryStore()
    const broken = { name: "modal", within: async <A,>(use: (c: import("../src/core/migrate-secrets.ts").ProviderCopies) => Promise<A>) => use({ list: async () => ["p.ada.x"], read: async () => { throw new Error("no access") }, remove: async () => true }) }
    const got = await migrateSecrets({ store, providers: [broken], whose, dryRun: false })
    expect(got.secrets).toEqual([{ name: "p.ada.x", whose: "person", action: "failed", providers: ["modal"], removed: [], error: "no access" }])
    expect(got.keepCopies).toBe(false)
  })
})

describe("GitHub with the store", () => {
  test("takes a fine-grained token only, and says how to make one", () => {
    expect(tokenKind("github_pat_11ABC")).toBe("fine-grained")
    expect(notFineGrained("github_pat_11ABC")).toBeNull()
    for (const [token, said] of [["ghp_abc", "classic"], ["gho_abc", "`gh auth token`"], ["ghs_abc", "App"], ["xyz", "not a GitHub token"]] as const) {
      const why = notFineGrained(token)!
      expect(why).toContain(said)
      expect(why).toContain("https://github.com/settings/personal-access-tokens/new")
      expect(why).toContain("Contents, Pull requests and Issues: Read and write")
      expect(why).toContain("Expiration")
    }
  })

  test("says when a token runs out", () => {
    const now = Date.parse("2027-01-01T00:00:00Z")
    expect(expiryLine(undefined, now)).toEqual({ text: "it never runs out", soon: false, gone: false })
    expect(expiryLine("2027-03-01T00:00:00.000Z", now)).toMatchObject({ text: "it runs out on 2027-03-01 (in 59 days)", soon: false })
    expect(expiryLine("2027-01-05T00:00:00.000Z", now)).toMatchObject({ soon: true, gone: false })
    expect(expiryLine("2026-12-01T00:00:00.000Z", now)).toMatchObject({ text: "it ran out on 2026-12-01", gone: true })
  })

  /** The plugin's context, with the store's provider calls. */
  const ctxWith = (store: ReturnType<typeof memoryStore>) => {
    const said: string[] = []
    const ctx = {
      profile: { name: "team", base: "team", dir: TMP, providerDir: TMP, flags: "-p team", secretStore: store.description, sandboxUrl: "https://sbx.example.com" },
      provider: {
        name: "fake", description: "Fake", app: "sbx", capabilities: new Set(["sidecars", "secrets"]),
        hasSecret: store.has, putSecret: store.put, readSecret: async (n: string) => (await store.read(n))!, deleteSecret: store.remove,
        describeSecret: async (n: string) => { const v = await store.read(n); return v ? { has: true, ...(v.EXPIRES_AT ? { expires: v.EXPIRES_AT } : {}) } : { has: false } },
        identity: async () => { throw new Error("no") },
      },
      registry: { agents: [], sessionSources: [], mcpServers: [], lends: [], forwards: [], clientPorts: [], clientAddresses: [], welcomeStarters: [], edge: { domains: [], hosts: [], secrets: [], exchanges: [] } },
      say: (line: string) => said.push(line),
    }
    return { ctx, said }
  }

  test("`github token --stdin` keeps the person's fine-grained token in the store, with when it runs out; a classic one is refused", async () => {
    process.env.SBX_USER = "ada"
    const store = memoryStore()
    const plugin = github({ perPerson: true }, { about: async () => ({ login: "ada-gh", expires: "2027-03-01T00:00:00.000Z" }), now: () => Date.parse("2027-01-01T00:00:00Z"), token: () => { throw new Error("the machine's token is never read") } })
    const command = plugin.commands!.find((c) => c.name === "github token")!
    expect(command.remote).toBe(true)
    const { ctx, said } = ctxWith(store)
    const { withRequestContext } = await import("../src/core/context.ts")
    const runWithStdin = <A,>(stdin: string, use: () => Promise<A> | A) => withRequestContext({ env: { SBX_USER: "ada" }, stdin, stdout: [], stderr: [] }, async () => await use())
    expect(runWithStdin("ghp_classic\n", () => command.run(ctx as never, { values: { stdin: true }, positionals: [] } as never))).rejects.toThrow(/classic personal access token/)
    await runWithStdin("github_pat_fine\n", () => command.run(ctx as never, { values: { stdin: true }, positionals: [] } as never))
    expect(store.kept["sbx-github-ada"]).toEqual({ SBX_GH_TOKEN_ADA: "github_pat_fine", SBX_GH_LOGIN_ADA: "ada-gh", EXPIRES_AT: "2027-03-01T00:00:00.000Z" })
    expect(said.join("\n")).toContain("kept your fine-grained GitHub token (ada-gh)")
    expect(said.join("\n")).not.toContain("github_pat_fine")
    // The edge is given the maker's, from the store, and nothing of a machine.
    plugin.register!(ctx as never)
    await store.put("sbx-github-ada", { SBX_GH_TOKEN_ADA: "github_pat_fine" })
    const ask = (ctx.registry.edge.secrets as Array<(s: unknown, p: boolean) => Promise<ReadonlyArray<string>>>)[0]!
    expect(await ask({ name: "api", owner: "ada" }, false)).toEqual(["sbx-github-ada"])
    // Named before it is kept, too: one kept later reaches a sandbox already awake (the control
    // plane says it is missing until then).
    expect(await ask({ name: "api", owner: "bo" }, false)).toEqual(["sbx-github-bo"])
    expect(await ask({ name: "api", owner: "ada", delegated: "ci" }, false)).toEqual([])
    // doctor: when it runs out.
    await store.put("sbx-github-ada", { SBX_GH_TOKEN_ADA: "x", EXPIRES_AT: "2027-01-05T00:00:00.000Z" })
    const findings = (await plugin.doctor!(ctx as never)) as ReadonlyArray<import("../src/core/plugin.ts").Finding>
    expect(findings[0]).toMatchObject({ level: "fix", label: expect.stringContaining("it runs out on 2027-01-05") })
    delete process.env.SBX_USER
  })
})
