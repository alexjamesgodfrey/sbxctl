import { afterAll, describe, expect, test } from "bun:test"
import { createHmac, generateKeyPairSync, sign as edSign } from "node:crypto"
import { Database } from "bun:sqlite"
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Effect } from "effect"
import type { Engine } from "../src/core/engine.ts"
import type { SandboxPlugin } from "../src/core/plugin.ts"
import type { SbxError as SbxErrorType } from "../src/core/provider.ts"
import { fakeProvider } from "./fake-provider.ts"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-page-agents-test-")))
process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")
process.env.SBX_TELEMETRY_DATABASE_URL = join(TMP, "telemetry.sqlite")
delete process.env.SBX_TOKEN
delete process.env.SBX_SERVED
delete process.env.SBX_CONTROL

const { parseEd25519PublicKey, sanitizeRequestContext, verifyDelegatedToken } = await import("../src/auth/delegated.ts")
const { DelegationRefused } = await import("../src/core/delegation.ts")
const { resolveProfile, rootFromInput } = await import("../src/core/config.ts")
const { withRequestContext } = await import("../src/core/context.ts")
const { makeEngine } = await import("../src/core/engine.ts")
const { profileRuns } = await import("../src/control/profile-runs.ts")
const { runCliArgv } = await import("../src/cli-main.ts")
const { signSandboxToken } = await import("../src/control/sandbox-token.ts")
const { serve } = await import("../src/control/server.ts")
const state = await import("../src/core/state.ts")
const { tomlRoot } = await import("../src/core/toml.ts")
const { openTelemetryStore } = await import("../src/control/telemetry-db.ts")
const { fileState } = await import("../src/state/file.ts")

afterAll(() => rmSync(TMP, { recursive: true, force: true }))

const { publicKey: pemPub, privateKey: pemPriv } = generateKeyPairSync("ed25519")
const pemPubString = pemPub.export({ type: "spki", format: "pem" }).toString()
const rawPubKeyBase64Url = Buffer.from((pemPub.export({ type: "spki", format: "der" }) as Buffer).subarray(12)).toString("base64url")
const { privateKey: otherPriv } = generateKeyPairSync("ed25519")

const signJwt = (priv: typeof pemPriv, payload: Record<string, unknown>, header: Record<string, unknown> = { alg: "EdDSA", typ: "JWT" }) => {
  const h = Buffer.from(JSON.stringify(header)).toString("base64url")
  const p = Buffer.from(JSON.stringify(payload)).toString("base64url")
  const sig = edSign(null, Buffer.from(`${h}.${p}`, "utf8"), priv).toString("base64url")
  return `${h}.${p}.${sig}`
}

const b64u = (v: unknown) => Buffer.from(JSON.stringify(v)).toString("base64url")

describe("delegated Ed25519 auth & TOML config", () => {
  test("verifies SPKI PEM and raw 32-byte base64url keys and enforces claims", () => {
    expect(() => parseEd25519PublicKey(pemPubString)).not.toThrow()
    expect(() => parseEd25519PublicKey(rawPubKeyBase64Url)).not.toThrow()

    const nowSec = Math.floor(Date.now() / 1000)
    const delegators = {
      pages: { publicKey: pemPubString, profiles: ["agents"] },
      rawkey: { publicKey: rawPubKeyBase64Url, issuer: "custom-iss", profiles: ["agents"] },
    }
    const token = signJwt(pemPriv, {
      iss: "pages",
      sub: "user-123",
      email: "alice@example.com",
      aud: "https://agents.sbx.test/",
      profile: "agents",
      admin: true,
      iat: nowSec - 5,
      exp: nowSec + 120,
      context: { agent_grant: "spg_secret", depth: "2" },
    })
    const verified = verifyDelegatedToken(token, delegators, {
      profile: "agents",
      audiences: ["https://agents.sbx.test"],
    })
    expect(verified).not.toBeNull()
    expect(verified!.identity).toEqual({
      subject: "user-123",
      email: "alice@example.com",
      person: "alice",
      admin: false,
      delegatedBy: "pages",
    })
    expect(verified!.requestContext).toEqual({ agent_grant: "spg_secret", depth: "2" })

    // A delegator names its own people, never the team's: a person (made from its email, or named)
    // that is, or was, one of the control plane's people is refused, even with that person's own address.
    const nameOf = (person: string) => (person === "alice" ? person : undefined)
    expect(() => verifyDelegatedToken(token, delegators, { profile: "agents", audiences: ["https://agents.sbx.test"], nameOf })).toThrow("delegator pages names its caller alice, which is or was a person's name on this control plane: a delegator names its own people (person), never the team's")
    expect(() => verifyDelegatedToken(token, delegators, { profile: "agents", audiences: ["https://agents.sbx.test"], nameOf })).toThrow(DelegationRefused)
    expect(verifyDelegatedToken(token, delegators, { profile: "agents", audiences: ["https://agents.sbx.test"], nameOf: () => undefined })!.identity.person).toBe("alice")

    // By the account a name makes, too: 1ada is ada's; and one that is only cut or dotted is its own.
    const as = (person: string, taken: string[]) => () => verifyDelegatedToken(signJwt(pemPriv, { iss: "pages", sub: "u", person, aud: "https://agents.sbx.test", profile: "agents", exp: nowSec + 60 }), delegators, { profile: "agents", audiences: ["https://agents.sbx.test"], nameOf: (name) => (taken.includes(name) ? name : undefined) })!.identity.person
    for (const taken of [["ada"], []]) expect(as("1ada", taken), String(taken)).toThrow(DelegationRefused)
    expect(as("ada.l", ["ada-l"])).toThrow("ada-l, as its account")
    const page = `p-page_${"a1".repeat(16)}`
    expect(as(page, ["ada"])()).toBe(page)

    const rawToken = signJwt(pemPriv, {
      iss: "custom-iss",
      sub: "svc-page",
      person: "page-service",
      aud: "https://agents.sbx.test",
      profile: "agents",
      exp: nowSec + 60,
    })
    const rawVerified = verifyDelegatedToken(rawToken, delegators, {
      profile: "agents",
      audiences: ["https://agents.sbx.test"],
    })
    expect(rawVerified!.identity.person).toBe("page-service")
    expect(rawVerified!.identity.delegatedBy).toBe("rawkey")

    // RS256 or non-matching OIDC EdDSA token returns null rather than throwing so OIDC verification can proceed.
    expect(
      verifyDelegatedToken(
        signJwt(pemPriv, { iss: "pages", sub: "u", person: "alice", aud: "https://agents.sbx.test", profile: "agents", exp: nowSec + 60 }, { alg: "RS256" }),
        delegators,
        { profile: "agents", audiences: ["https://agents.sbx.test"] },
      ),
    ).toBeNull()
    expect(
      verifyDelegatedToken(
        signJwt(pemPriv, { iss: "https://oidc.example.com", sub: "u", aud: "sbx", exp: nowSec + 60 }, { alg: "EdDSA", typ: "JWT" }),
        delegators,
        { profile: "agents", audiences: ["https://agents.sbx.test"] },
      ),
    ).toBeNull()
    expect(() =>
      verifyDelegatedToken(
        signJwt(pemPriv, { iss: "unknown", sub: "u", person: "alice", aud: "https://agents.sbx.test", profile: "agents", exp: nowSec + 60 }, { alg: "EdDSA", typ: "sbx-delegator+jwt" }),
        delegators,
        { profile: "agents", audiences: ["https://agents.sbx.test"] },
      ),
    ).toThrow("not trusted")

    expect(() =>
      verifyDelegatedToken(
        signJwt(otherPriv, { iss: "pages", sub: "u", person: "alice", aud: "https://agents.sbx.test", profile: "agents", exp: nowSec + 60 }),
        delegators,
        { profile: "agents", audiences: ["https://agents.sbx.test"] },
      ),
    ).toThrow("did not verify")

    expect(() =>
      verifyDelegatedToken(
        signJwt(pemPriv, { iss: "pages", sub: "u", person: "alice", aud: "https://wrong.test", profile: "agents", exp: nowSec + 60 }),
        delegators,
        { profile: "agents", audiences: ["https://agents.sbx.test"] },
      ),
    ).toThrow("audience")

    expect(() =>
      verifyDelegatedToken(
        signJwt(pemPriv, { iss: "pages", sub: "u", person: "alice", aud: "https://agents.sbx.test", profile: "other", exp: nowSec + 60 }),
        delegators,
        { profile: "agents", audiences: ["https://agents.sbx.test"] },
      ),
    ).toThrow("profile")

    expect(() =>
      verifyDelegatedToken(
        signJwt(pemPriv, { iss: "pages", sub: "u", person: "alice", aud: "https://agents.sbx.test", profile: "agents", iat: nowSec - 120, exp: nowSec - 60 }),
        delegators,
        { profile: "agents", audiences: ["https://agents.sbx.test"] },
      ),
    ).toThrow("expired")

    expect(() =>
      verifyDelegatedToken(
        signJwt(pemPriv, { iss: "pages", sub: "u", person: "root", aud: "https://agents.sbx.test", profile: "agents", exp: nowSec + 60 }),
        delegators,
        { profile: "agents", audiences: ["https://agents.sbx.test"] },
      ),
    ).toThrow("invalid person")
  })

  test("parses [sandbox] visibility/max_depth/max_children and [auth.delegators.*] in TOML", () => {
    const dir = join(TMP, "toml-delegators")
    mkdirSync(dir, { recursive: true })
    const tomlPath = join(dir, "config.toml")
    writeFileSync(
      tomlPath,
      [
        'default_profile = "agents"',
        "[profiles.agents.modal]",
        'profile = "m"',
        "[profiles.agents.ssh]",
        "enabled = true",
        "[profiles.agents.sandbox]",
        'visibility = "owner"',
        "max_depth = 3",
        "max_children = 5",
        "[profiles.agents.auth.delegators.pages]",
        `public_key = ${JSON.stringify(rawPubKeyBase64Url)}`,
        'profiles = ["agents"]',
        'issuer = "acme-pages"',
      ].join("\n"),
    )
    const root = tomlRoot(tomlPath)
    const profile = root.profile("agents")
    expect(profile.settings.visibility).toBe("owner")
    expect(profile.settings.maxDepth).toBe(3)
    expect(profile.settings.maxChildren).toBe(5)
    expect(profile.delegators?.pages).toEqual({
      publicKey: rawPubKeyBase64Url,
      profiles: ["agents"],
      issuer: "acme-pages",
    })
  })
})

describe("spawn hierarchy, depth/child limits, owner visibility, and requestContext isolation", () => {
  test("enforces owner visibility, depth/child limits, tag protection, onSpawnChild, bottom-up rmTree, and non-persisted requestContext", async () => {
    const hookEvents: Array<{ hook: string; sandbox: string; grant?: string; parent?: string; depth?: number }> = []
    const removeOrder: string[] = []
    const hookPlugin: SandboxPlugin = {
      id: "page-agent-test",
      kind: "tool",
      guest: async (ctx) => {
        hookEvents.push({ hook: "guest", sandbox: ctx.sandbox.name, grant: ctx.requestContext?.grant })
        return { env: { SAFE_ENV: "ok" } }
      },
      admit: async (ctx) => {
        hookEvents.push({ hook: "admit", sandbox: ctx.sandbox.name, grant: ctx.requestContext?.grant })
      },
      onSpawnChild: async (ctx, req) => {
        hookEvents.push({ hook: "onSpawnChild", sandbox: req.childName, parent: req.parent.name, depth: req.childDepth, grant: ctx.requestContext?.grant })
        return {
          tags: { "acme.role": "worker", "sbx.depth": "99" },
          requestContext: { grant: `${ctx.requestContext?.grant ?? "none"}->child-${req.childDepth}` },
          extraPrompt: "respect team boundaries",
        }
      },
      beforeRemove: async (ctx) => {
        if (ctx.requestContext?.blockRemove === ctx.sandbox.name) return "refused by plugin"
        return null
      },
      removed: async (ctx) => {
        removeOrder.push(ctx.sandbox.name)
      },
    }

    const fake = fakeProvider()
    const root = rootFromInput("test.ts", {
      defaultProfile: "agents",
      profiles: {
        agents: {
          provider: fake.definition,
          plugins: [hookPlugin],
          visibility: "owner",
          maxDepth: 2,
          maxChildren: 2,
        },
      },
    })
    const profile = root.profile("agents")

    const store = new state.Store(":memory:")
    const aliceEnv = { SBX_SERVED: "1", SBX_USER: "alice", SBX_REQUEST_CONTEXT: JSON.stringify({ grant: "grant-root" }) }
    const bobEnv = { SBX_SERVED: "1", SBX_USER: "bob" }
    const adminEnv = { SBX_SERVED: "1", SBX_USER: "admin", SBX_PERSON_ADMIN: "1" }

    const engineCall = async <A>(
      envMap: Record<string, string | undefined>,
      fn: (e: Engine) => Effect.Effect<A, SbxErrorType>,
      reqCtx?: Readonly<Record<string, string>>,
    ): Promise<A> => {
      const mergedEnv = { ...process.env, ...envMap }
      for (const [k, v] of Object.entries(envMap)) if (v === undefined) delete mergedEnv[k]
      return withRequestContext(
        {
          env: mergedEnv,
          stdout: [],
          stderr: [],
          root,
          ...(reqCtx ? { requestContext: reqCtx } : {}),
        },
        () => Effect.runPromise(makeEngine(profile, store).pipe(Effect.flatMap(fn), Effect.provide(fake.layer))),
      )
    }

    // Forged depth / reserved system tags on `up` must fail for non-admin callers.
    await expect(engineCall(aliceEnv, (e) => e.up("bad-tag-box", { open: false, tags: { "sbx.depth": "5" } }))).rejects.toThrow(/max_depth|cannot be set/)
    await expect(engineCall(aliceEnv, (e) => e.up("bad-parent-box", { open: false, tags: { "sbx.parent": "other" } }))).rejects.toThrow(/cannot be set/)

    // Alice wakes root agent with depth=2 requestContext grant.
    await engineCall(aliceEnv, (e) => e.up("agent-root", { open: false }), { grant: "grant-root" })
    await expect(engineCall(aliceEnv, (e) => e.tag("agent-root", { "sbx.depth": "4" }, []))).rejects.toThrow(/cannot be|max_depth/)

    // Bob cannot see or touch Alice's sandbox on visibility="owner"; Admin sees all.
    await expect(engineCall(bobEnv, (e) => e.children("agent-root"))).rejects.toThrow(/no sandbox named/)
    expect(await engineCall(aliceEnv, (e) => e.children("agent-root"))).toEqual([])
    expect(await engineCall(adminEnv, (e) => e.children("agent-root"))).toEqual([])
    await expect(engineCall(bobEnv, (e) => e.rm("agent-root", { force: true }))).rejects.toThrow(/no sandbox named/)
    const lsViaCli = async (envMap: Record<string, string | undefined>) => {
      const stdout: string[] = []
      const stderr: string[] = []
      const mergedEnv = { ...process.env, ...envMap }
      for (const [k, v] of Object.entries(envMap)) if (v === undefined) delete mergedEnv[k]
      await withRequestContext({ env: mergedEnv, stdout, stderr, root, store }, () => runCliArgv(["-p", "agents", "ls", "--json"], "sbx"))
      return (JSON.parse(stdout.join("")) as { sandboxes: Array<{ name: string }> }).sandboxes.map((s) => s.name)
    }
    expect(await lsViaCli(bobEnv)).toEqual([])
    expect(await lsViaCli(aliceEnv)).toEqual(["agent-root"])
    expect(await lsViaCli(adminEnv)).toEqual(["agent-root"])

    // Alice spawns child (depth 1 -> inherits attenuated requestContext, system tags protected from plugin overwrite).
    const c1 = await engineCall(aliceEnv, (e) => e.spawn("agent-root", { name: "agent-c1", prompt: "analyze gene", harness: "codex" }), { grant: "grant-root" })
    expect(c1.depth).toBe(1)
    expect(c1.parent).toBe("agent-root")
    expect(c1.root).toBe("agent-root")
    expect(c1.sandbox.owner).toBe("alice")
    expect(c1.sandbox.plugins.core?.tags).toMatchObject({
      "acme.role": "worker",
      "sbx.parent": "agent-root",
      "sbx.root": "agent-root",
      "sbx.depth": "1",
      harness: "codex",
    })
    expect(hookEvents.some((e) => e.hook === "guest" && e.sandbox === "agent-c1" && e.grant === "grant-root->child-1")).toBe(true)

    // Ensure transient requestContext was NEVER persisted in store/state/notes.
    expect(JSON.stringify(store.get("agent-root"))).not.toContain("grant-root")
    expect(JSON.stringify(store.get("agent-c1"))).not.toContain("grant-root")

    // Child spawns grandchild from inside sandbox (`SBX_SANDBOX_CALLER`), reaching depth 0.
    const c1Caller = { ...aliceEnv, SBX_SANDBOX_CALLER: JSON.stringify({ profile: "agents", sandbox: "agent-c1", owner: "alice" }) }
    const g1 = await engineCall(c1Caller, (e) => e.spawn("agent-c1", { name: "agent-g1", prompt: "leaf work" }), { grant: "grant-c1" })
    expect(g1.depth).toBe(0)
    expect(g1.root).toBe("agent-root")

    // Grandchild cannot spawn another level (depth_limit_reached).
    const g1Caller = { ...aliceEnv, SBX_SANDBOX_CALLER: JSON.stringify({ profile: "agents", sandbox: "agent-g1", owner: "alice" }) }
    await expect(engineCall(g1Caller, (e) => e.spawn("agent-g1", { name: "agent-gg1" }))).rejects.toThrow("depth_limit_reached")

    // Grandchild cannot spawn under parent/root or rm parent.
    await expect(engineCall(g1Caller, (e) => e.spawn("agent-root", { name: "agent-hijack" }))).rejects.toThrow("only spawn children under itself")
    await expect(engineCall(g1Caller, (e) => e.rm("agent-root", { force: true }))).rejects.toThrow("descendants")
    await expect(engineCall(g1Caller, (e) => e.rmTree("agent-root", { force: true }))).rejects.toThrow("descendants")

    // A sandbox runs commands in, sleeps and wakes only itself and what it spawned, and wakes
    // nothing that isn't there: making one is spawn's.
    await expect(engineCall(g1Caller, (e) => e.exec("agent-root", "true"))).rejects.toThrow("descendants")
    await expect(engineCall(g1Caller, (e) => e.sleep("agent-c1"))).rejects.toThrow("descendants")
    await expect(engineCall(g1Caller, (e) => e.up("agent-root", { open: false }))).rejects.toThrow("descendants")
    await expect(engineCall(c1Caller, (e) => e.up("agent-new", { open: false }))).rejects.toThrow("makes its children with `sbx spawn`")
    const ran = await engineCall(c1Caller, (e) => e.exec("agent-g1", "echo from-parent"))
    expect(ran.code).toBe(0)

    // Second child succeeds; third child hits child_limit_reached (maxChildren = 2).
    await engineCall(aliceEnv, (e) => e.spawn("agent-root", { name: "agent-c2" }), { grant: "grant-root" })
    await expect(engineCall(aliceEnv, (e) => e.spawn("agent-root", { name: "agent-c3" }))).rejects.toThrow("child_limit_reached")

    // `children` returns only direct children of parent.
    const kids = await engineCall(aliceEnv, (e) => e.children("agent-root"))
    expect(kids.map((k) => k.name).sort()).toEqual(["agent-c1", "agent-c2"])

    // `beforeRemove` blocks removal of a leaf before parent removal when not forced.
    await expect(engineCall(aliceEnv, (e) => e.rmTree("agent-root", { force: false }), { blockRemove: "agent-g1" })).rejects.toThrow("refused by plugin")

    // A child on another of the profile's providers (`spawn --provider`) is handed to that
    // provider's engine, in its place in the order; without that hand-off it is refused here.
    store.plugin("agent-c2", "core").set({ provider: "elsewhere" })
    const handed: string[] = []
    const elsewhere = (name: string, provider: string) =>
      Effect.sync(() => {
        handed.push(`${name}@${provider}`)
        store.delete(name)
      })

    // Bottom-up removal order removes grandchild before child before root.
    const removed = await engineCall(aliceEnv, (e) => e.rmTree("agent-root", { force: true, elsewhere }))
    expect(removed.indexOf("agent-g1")).toBeLessThan(removed.indexOf("agent-c1"))
    expect(removed.indexOf("agent-c1")).toBeLessThan(removed.indexOf("agent-root"))
    expect(removed.indexOf("agent-c2")).toBeLessThan(removed.indexOf("agent-root"))
    expect(handed).toEqual(["agent-c2@elsewhere"])
    expect(removeOrder).toEqual(removed.filter((n) => n !== "agent-c2"))
    expect(await lsViaCli(adminEnv)).toEqual([])
  })

  test("rejects lossy account collisions on visibility=owner and serializes concurrent spawn child limits per parent", async () => {
    let failHook = false
    const racePlugin: SandboxPlugin = {
      id: "race-hook",
      kind: "tool",
      onSpawnChild: async () => {
        await Bun.sleep(35)
        if (failHook) throw new Error("boom in hook")
        return {}
      },
    }
    const fake = fakeProvider()
    const root = rootFromInput("race.ts", {
      defaultProfile: "agents",
      profiles: {
        agents: {
          provider: fake.definition,
          plugins: [racePlugin],
          visibility: "owner",
          maxDepth: 2,
          maxChildren: 1,
        },
      },
    })
    const profile = root.profile("agents")
    const store = new state.Store(":memory:")
    const runEngine = <A>(person: string, fn: (e: Engine) => Effect.Effect<A, SbxErrorType>) =>
      withRequestContext(
        { env: { ...process.env, SBX_SERVED: "1", SBX_USER: person }, stdout: [], stderr: [], root },
        () => Effect.runPromise(makeEngine(profile, store).pipe(Effect.flatMap(fn), Effect.provide(fake.layer))),
      )

    const longA = `user-${"a".repeat(30)}-one`
    const longB = `user-${"a".repeat(30)}-two`
    await runEngine("alice.foo", (e) => e.up("dot-parent", { open: false }))
    await runEngine(longA, (e) => e.up("long-box", { open: false }))

    // `alice-foo` and `longB` share `account()` values with `alice.foo` and `longA` but must not see them.
    await expect(runEngine("alice-foo", (e) => e.children("dot-parent"))).rejects.toThrow(/no sandbox named/)
    await expect(runEngine("alice-foo", (e) => e.rm("dot-parent", { force: true }))).rejects.toThrow(/no sandbox named/)
    await expect(runEngine(longB, (e) => e.rm("long-box", { force: true }))).rejects.toThrow(/no sandbox named/)
    await expect(runEngine("alice.foo", (e) => e.children("dot-parent"))).resolves.toEqual([])

    // Concurrent spawn calls against maxChildren=1 must admit at most 1 child even with async onSpawnChild hooks.
    const results = await Promise.allSettled([
      runEngine("alice.foo", (e) => e.spawn("dot-parent", { name: "race-c1" })),
      runEngine("alice.foo", (e) => e.spawn("dot-parent", { name: "race-c2" })),
      runEngine("alice.foo", (e) => e.spawn("dot-parent", { name: "race-c3" })),
    ])
    const fulfilled = results.filter((r) => r.status === "fulfilled")
    const rejected = results.filter((r) => r.status === "rejected") as Array<PromiseRejectedResult>
    expect(fulfilled.length).toBe(1)
    expect(rejected.length).toBe(2)
    for (const r of rejected) expect(String(r.reason)).toContain("child_limit_reached")
    expect((await runEngine("alice.foo", (e) => e.children("dot-parent"))).length).toBe(1)

    // Failed spawn releases its reserved slot so a subsequent spawn succeeds.
    await runEngine(longA, (e) => e.up("recover-parent", { open: false }))
    failHook = true
    await expect(runEngine(longA, (e) => e.spawn("recover-parent", { name: "rec-fail" }))).rejects.toThrow(/boom in hook/)
    failHook = false
    const rec = await runEngine(longA, (e) => e.spawn("recover-parent", { name: "rec-ok" }))
    expect(rec.sandbox.name).toBe("rec-ok")
  })
})

describe("server integration: delegator auth, body.context, v1 sandbox spawn/rm, and owner telemetry/connect/dashboard", () => {
  test("serves delegator calls, enforces owner visibility across endpoints, and routes v1 sandbox tokens for spawn/children/rm", async () => {
    const dir = join(TMP, "srv-delegators")
    const cfgDir = join(dir, "cfg")
    const stateDir = join(dir, "state")
    const worldDir = join(dir, "world")
    mkdirSync(cfgDir, { recursive: true })
    mkdirSync(stateDir, { recursive: true })
    mkdirSync(worldDir, { recursive: true })

    const tomlPath = join(cfgDir, "config.toml")
    writeFileSync(
      tomlPath,
      [
        'default_profile = "agents"',
        "[profiles.agents.modal]",
        'profile = "m"',
        "[profiles.agents.ssh]",
        "enabled = true",
        "[profiles.agents.sandbox]",
        'visibility = "owner"',
        "max_depth = 2",
        "max_children = 3",
        "[profiles.agents.auth.delegators.pages]",
        `public_key = ${JSON.stringify(rawPubKeyBase64Url)}`,
        'profiles = ["agents"]',
      ].join("\n"),
    )

    const records = [
      {
        name: "alice-box",
        profile: "agents",
        repo: null,
        branch: null,
        workdir: "/work/alice-box",
        status: "awake",
        instanceId: "inst-alice",
        snapshotId: null,
        snapshotHistory: [],
        createdAt: 1_800_000_000,
        wokeAt: 1_800_000_010,
        sleptAt: null,
        // Made for pages on alice's behalf: what a delegated caller may act on (core/delegation.ts).
        plugins: { core: { provider: "modal", delegation: { delegator: "pages", onBehalfOf: "u-alice" } } },
        kind: "dev",
        owner: "alice",
        rev: 1,
      },
      {
        name: "bob-box",
        profile: "agents",
        repo: null,
        branch: null,
        workdir: "/work/bob-box",
        status: "awake",
        instanceId: "inst-bob",
        snapshotId: null,
        snapshotHistory: [],
        createdAt: 1_800_000_000,
        wokeAt: 1_800_000_010,
        sleptAt: null,
        // Made for pages on bob's behalf: what a delegated caller may act on (core/delegation.ts).
        plugins: { core: { provider: "modal", delegation: { delegator: "pages", onBehalfOf: "u-bob" } } },
        kind: "dev",
        owner: "bob",
        rev: 1,
      },
      {
        name: "alice-dot-box",
        profile: "agents",
        repo: null,
        branch: null,
        workdir: "/work/alice-dot-box",
        status: "awake",
        instanceId: "inst-alice-dot",
        snapshotId: null,
        snapshotHistory: [],
        createdAt: 1_800_000_000,
        wokeAt: 1_800_000_010,
        sleptAt: null,
        plugins: { core: { provider: "modal", delegation: { delegator: "pages", onBehalfOf: "u-alice.alt" } } },
        kind: "dev",
        owner: "alice.alt",
        rev: 1,
      },
    ]
    writeFileSync(join(worldDir, "records.json"), JSON.stringify(records))

    // Seed telemetry store for both owners.
    const tdbUrl = `sqlite://${join(dir, "telemetry.sqlite")}`
    const tStore = openTelemetryStore({ url: tdbUrl })
    const tNow = Math.floor(Date.now() / 1000)
    const hwFixture = (cpuPercent: number) => ({
      cpuPercent,
      cpuCoresUsed: 1.0,
      cpuCount: 2,
      loadAvg: [0.5, 0.4, 0.3] as [number, number, number],
      memoryUsedBytes: 1_000_000_000,
      memoryTotalBytes: 4_000_000_000,
      memoryAvailableBytes: 3_000_000_000,
      memoryPercent: 25,
      swapUsedBytes: 0,
      swapTotalBytes: 0,
      diskUsedBytes: 1_000_000_000,
      diskTotalBytes: 10_000_000_000,
      diskAvailableBytes: 9_000_000_000,
      diskPercent: 10,
      powerWatts: 10,
      estimatedPowerWatts: 12,
      energyJoules: 100,
      powerSource: "rapl" as const,
      netRxBytes: 100,
      netTxBytes: 100,
      netRxBps: 10,
      netTxBps: 10,
      uptimeSeconds: 60,
      bootedAt: new Date().toISOString(),
      processCount: 10,
      runtime: "vm" as const,
    })
    await tStore.ingest(
      { profile: "agents", sandbox: "alice-box", owner: "alice", bootId: "b-alice", iat: tNow, exp: tNow + 300 },
      {
        event: "sample",
        reportedAt: new Date().toISOString(),
        hardware: hwFixture(10),
        sessions: [{ source: "rex", sessionId: "s-alice", recordId: "r-a", app: "agent", state: "working", kind: null, progress: 50, title: "alice", msg: null, label: "alice", pid: null, cwd: "/work", updatedAt: new Date().toISOString() }],
      },
    )
    await tStore.ingest(
      { profile: "agents", sandbox: "bob-box", owner: "bob", bootId: "b-bob", iat: tNow, exp: tNow + 300 },
      {
        event: "sample",
        reportedAt: new Date().toISOString(),
        hardware: hwFixture(20),
        sessions: [{ source: "rex", sessionId: "s-bob", recordId: "r-b", app: "agent", state: "working", kind: null, progress: 50, title: "bob", msg: null, label: "bob", pid: null, cwd: "/work", updatedAt: new Date().toISOString() }],
      },
    )
    await tStore.ingest(
      { profile: "agents", sandbox: "alice-dot-box", owner: "alice.alt", bootId: "b-dot", iat: tNow, exp: tNow + 300 },
      {
        event: "sample",
        reportedAt: new Date().toISOString(),
        hardware: hwFixture(30),
        sessions: [{ source: "rex", sessionId: "s-dot", recordId: "r-d", app: "agent", state: "working", kind: null, progress: 50, title: "dot", msg: null, label: "dot", pid: null, cwd: "/work", updatedAt: new Date().toISOString() }],
      },
    )
    await tStore.close()

    const stub = join(dir, "stub.ts")
    writeFileSync(
      stub,
      `
import { appendFileSync, readFileSync } from "node:fs"
import { join } from "node:path"
const WORLD = ${JSON.stringify(worldDir)}
const all = process.argv.slice(2)
appendFileSync(join(WORLD, "calls.jsonl"), JSON.stringify({
  argv: all,
  SBX_SERVED: process.env.SBX_SERVED,
  SBX_USER: process.env.SBX_USER,
  SBX_PERSON_ADMIN: process.env.SBX_PERSON_ADMIN,
  SBX_REQUEST_CONTEXT: process.env.SBX_REQUEST_CONTEXT,
  SBX_SANDBOX_CALLER: process.env.SBX_SANDBOX_CALLER,
}) + "\\n")
let argv = all.slice(2)
if (argv[0] === "--provider") argv = argv.slice(2)
const [cmd, ...rest] = argv
const records = JSON.parse(readFileSync(join(WORLD, "records.json"), "utf8"))
if (cmd === "_records") {
  console.log(JSON.stringify({ sandboxes: records }))
} else if (cmd === "ls") {
  const user = process.env.SBX_USER
  const mine = process.env.SBX_SERVED === "1" && process.env.SBX_PERSON_ADMIN !== "1"
    ? records.filter((r) => r.owner === user)
    : records
  console.log(JSON.stringify({ sandboxes: mine }))
} else if (cmd === "spawn" || cmd === "children" || cmd === "rm" || cmd === "run" || cmd === "sleep" || cmd === "up") {
  console.log(JSON.stringify({ ok: true, cmd, rest, user: process.env.SBX_USER, caller: JSON.parse(process.env.SBX_SANDBOX_CALLER ?? "null"), reqCtx: JSON.parse(process.env.SBX_REQUEST_CONTEXT ?? "null") }))
} else {
  console.log(JSON.stringify({ ok: true, cmd, rest, reqCtx: JSON.parse(process.env.SBX_REQUEST_CONTEXT ?? "null") }))
}
`,
    )

    const signingKey = "test-signing-key-0123456789abcdef"
    const srv = serve({
      root: tomlRoot(tomlPath),
      host: "127.0.0.1",
      port: 0,
      say: () => {},
      wakeEveryMs: 0,
      telemetrySecret: signingKey,
      telemetryDb: tdbUrl,
      self: ["env", `SBX_CONFIG_DIR=${cfgDir}`, `SBX_STATE_DIR=${stateDir}`, process.execPath, stub],
    })
    try {
      const base = `http://127.0.0.1:${srv.server.port}`
      const nowSec = Math.floor(Date.now() / 1000)
      const makeUserJwt = (person: string, context?: Record<string, string>) =>
        signJwt(pemPriv, { iss: "pages", sub: `u-${person}`, person, aud: base, profile: "agents", exp: nowSec + 120, admin: true, ...(context ? { context } : {}) })

      const aliceJwt = makeUserJwt("alice", { token_secret: "tok-123" })
      const bobJwt = makeUserJwt("bob")

      // Delegated /v1/call works, passes non-persisted requestContext + body.context, keeps admin=false.
      const callRes = await fetch(`${base}/v1/call`, {
        method: "POST",
        headers: { authorization: `Bearer ${aliceJwt}`, "content-type": "application/json" },
        body: JSON.stringify({ profile: "agents", argv: ["ls", "--json"], context: { extra: "val" } }),
      })
      expect(callRes.status).toBe(200)
      const callJson = (await callRes.json()) as { exit: number; document: { sandboxes: Array<{ name: string }> } }
      expect(callJson.exit).toBe(0)
      expect(callJson.document.sandboxes.map((s) => s.name)).toEqual(["alice-box"])

      const calls = readFileSync(join(worldDir, "calls.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l))
      const lsCall = calls.find((c) => c.argv.includes("ls"))!
      expect(lsCall.SBX_USER).toBe("alice")
      expect(lsCall.SBX_PERSON_ADMIN).toBeUndefined()
      // The control plane adds the delegation of a delegator's caller (core/delegation.ts).
      expect(JSON.parse(lsCall.SBX_REQUEST_CONTEXT)).toEqual({ token_secret: "tok-123", extra: "val", "sbx.delegator": "pages", "sbx.on_behalf_of": "u-alice" })

      // Dashboard API filters by owner on visibility="owner".
      const dashAlice = await fetch(`${base}/v1/dashboard/sandboxes`, { headers: { authorization: `Bearer ${aliceJwt}` } })
      expect(dashAlice.status).toBe(200)
      const dashJson = (await dashAlice.json()) as { sandboxes: Array<{ name: string }> }
      expect(dashJson.sandboxes.map((s) => s.name)).toEqual(["alice-box"])

      // Telemetry list/agents/sandbox hide Bob's sandbox from Alice.
      const telList = await fetch(`${base}/v1/telemetry?profile=agents`, { headers: { authorization: `Bearer ${aliceJwt}` } })
      expect(telList.status).toBe(200)
      expect(((await telList.json()) as { sandboxes: Array<{ sandbox: string }> }).sandboxes.map((s) => s.sandbox)).toEqual(["alice-box"])

      const telAgents = await fetch(`${base}/v1/telemetry/agents?profile=agents`, { headers: { authorization: `Bearer ${aliceJwt}` } })
      expect(telAgents.status).toBe(200)
      expect(((await telAgents.json()) as { sessions: Array<{ sandbox: string }> }).sessions.map((s) => s.sandbox)).toEqual(["alice-box"])

      // bob-box exists but was not made for alice's delegation: refused, saying so.
      const telBob = await fetch(`${base}/v1/telemetry/bob-box?profile=agents`, { headers: { authorization: `Bearer ${aliceJwt}` } })
      expect(telBob.status).toBe(403)

      // Connect refuses Bob's sandbox (by name and by instanceId) to Alice: a delegated caller is
      // told it was not made for its delegation (403).
      const connBobName = await fetch(`${base}/v1/connect`, {
        method: "POST",
        headers: { authorization: `Bearer ${aliceJwt}`, "content-type": "application/json" },
        body: JSON.stringify({ profile: "agents", sandbox: "bob-box", port: 8080 }),
      })
      expect(connBobName.status).toBe(403)

      const connBobInstance = await fetch(`${base}/v1/connect`, {
        method: "POST",
        headers: { authorization: `Bearer ${aliceJwt}`, "content-type": "application/json" },
        body: JSON.stringify({ profile: "agents", instance: "inst-bob", port: 8080 }),
      })
      expect(connBobInstance.status).toBe(403)

      // Bob sees only bob-box on dashboard.
      const dashBob = await fetch(`${base}/v1/dashboard/sandboxes`, { headers: { authorization: `Bearer ${bobJwt}` } })
      expect(((await dashBob.json()) as { sandboxes: Array<{ name: string }> }).sandboxes.map((s) => s.name)).toEqual(["bob-box"])

      // Distinct delegated identities `alice.alt` and `alice-alt` normalize to the same `account()`,
      // yet must NOT access each other's sandboxes across dashboard, telemetry, connect, or delete.
      const dotJwt = makeUserJwt("alice.alt")
      const dashAltJwt = makeUserJwt("alice-alt")
      const dashDot = await fetch(`${base}/v1/dashboard/sandboxes`, { headers: { authorization: `Bearer ${dotJwt}` } })
      expect(((await dashDot.json()) as { sandboxes: Array<{ name: string }> }).sandboxes.map((s) => s.name)).toEqual(["alice-dot-box"])
      const dashAlt = await fetch(`${base}/v1/dashboard/sandboxes`, { headers: { authorization: `Bearer ${dashAltJwt}` } })
      expect(((await dashAlt.json()) as { sandboxes: Array<{ name: string }> }).sandboxes.map((s) => s.name)).toEqual([])
      const telAltList = await fetch(`${base}/v1/telemetry?profile=agents`, { headers: { authorization: `Bearer ${dashAltJwt}` } })
      expect(((await telAltList.json()) as { sandboxes: Array<{ sandbox: string }> }).sandboxes.map((s) => s.sandbox)).toEqual([])
      const connAltDot = await fetch(`${base}/v1/connect`, {
        method: "POST",
        headers: { authorization: `Bearer ${dashAltJwt}`, "content-type": "application/json" },
        body: JSON.stringify({ profile: "agents", sandbox: "alice-dot-box", port: 8080 }),
      })
      expect(connAltDot.status).toBe(403)
      const telDelOther = await fetch(`${base}/v1/telemetry/alice-dot-box?profile=agents`, {
        method: "DELETE",
        headers: { authorization: `Bearer ${dashAltJwt}` },
      })
      expect(telDelOther.status).toBe(403)

      // Sandbox v1 token may call spawn, children, rm on max_depth > 0 profile with SBX_SERVED=1, SBX_USER=alice, non-admin.
      const sbxToken = signSandboxToken({ profile: "agents", sandbox: "alice-box", owner: "alice", bootId: "b-alice", ttlSeconds: 300 }, signingKey)
      const spawnRes = await fetch(`${base}/v1/call`, {
        method: "POST",
        headers: { authorization: `Bearer ${sbxToken}`, "content-type": "application/json" },
        body: JSON.stringify({ argv: ["spawn", "alice-box", "--prompt", "hi", "--json"] }),
      })
      expect(spawnRes.status).toBe(200)
      const spawnDoc = ((await spawnRes.json()) as { document: { cmd: string; user: string; caller: { sandbox: string } } }).document
      expect(spawnDoc.cmd).toBe("spawn")
      expect(spawnDoc.user).toBe("alice")
      expect(spawnDoc.caller.sandbox).toBe("alice-box")

      // Sandbox v1 token still blocked from arbitrary non-allowlisted commands like `ls`.
      const deniedRes = await fetch(`${base}/v1/call`, {
        method: "POST",
        headers: { authorization: `Bearer ${sbxToken}`, "content-type": "application/json" },
        body: JSON.stringify({ argv: ["ls", "--json"] }),
      })
      expect(deniedRes.status).toBe(403)

      // What a sandbox does to the children it spawns: which child is the engine's to check; the
      // control plane passes on only these commands with these few options, as the sandbox's owner.
      const asSandbox = (path: string, argv: string[]) =>
        fetch(`${base}${path}`, { method: "POST", headers: { authorization: `Bearer ${sbxToken}`, "content-type": "application/json" }, body: JSON.stringify({ argv }) })
      const spawnOn = await asSandbox("/v1/call", ["spawn", "alice-box", "--provider", "nitro", "--json"])
      expect(spawnOn.status).toBe(200)
      expect(((await spawnOn.json()) as { document: { rest: string[] } }).document.rest).toContain("alice-box")
      for (const argv of [["up", "alice-c1", "--no-open", "--json"], ["sleep", "alice-c1", "--json"]]) {
        const res = await asSandbox("/v1/call", argv)
        expect(res.status).toBe(200)
        expect(((await res.json()) as { document: { cmd: string; user: string } }).document).toMatchObject({ cmd: argv[0], user: "alice" })
      }
      // `run` answered as it goes (/v1/run), its command after --.
      const streamed = await asSandbox("/v1/run", ["run", "--timeout", "60", "alice-c1", "--", "echo", "--provider"])
      expect(streamed.status).toBe(200)
      const lines = (await streamed.text()).trim().split("\n").map((l) => JSON.parse(l) as { out?: string; exit?: number })
      expect(lines.at(-1)).toEqual({ exit: 0 })
      expect(lines.map((l) => l.out ?? "").join("")).toContain('"cmd":"run"')
      // Refused: a provider for anything but spawn, options these commands don't take, run without --.
      for (const argv of [
        ["up", "alice-c1", "--provider", "nitro"],
        ["up", "alice-c1", "--repo", "acme/app"],
        ["sleep", "alice-c1", "--until", "+1h"],
        ["run", "alice-c1", "echo", "hi"],
        ["run", "--provider", "nitro", "alice-c1", "--", "true"],
      ]) {
        expect((await asSandbox("/v1/call", argv)).status).toBe(400)
      }
    } finally {
      srv.server.stop(true)
    }
  })
})

describe("profileRuns extensions: tags, transient context, delegator submitter, webhook & state mirror", () => {
  test("passes transient context only to up, persists tags to state mirror without secrets, and sends HMAC webhook with tags and outputs", async () => {
    const dir = join(TMP, "profile-runs-ext")
    mkdirSync(dir, { recursive: true })
    const dbPath = join(dir, "runs.sqlite")
    const webhookFile = join(dir, "webhooks.json")
    const stateProvider = fileState({ path: join(dir, "state-mirror.sqlite") })
    const webhooks: Array<{ headers: Record<string, string>; body: Record<string, unknown> }> = []
    const webhookSecret = "whsec_0123456789abcdef0123456789abcdef"

    const hookSrv = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: async (req) => {
        const bodyText = await req.text()
        const headers: Record<string, string> = {}
        req.headers.forEach((v, k) => {
          headers[k] = v
        })
        webhooks.push({ headers, body: JSON.parse(bodyText) })
        return new Response("ok")
      },
    })
    // Wait: hookFor in profile-runs.ts requires https:// unless loopback or wait - check hookFor: `url.protocol !== "https:"`!
    hookSrv.stop(true)

    const seenExecs: Array<{ args: string[]; reqCtx: Record<string, string> | undefined }> = []
    let actorRef: Parameters<ReturnType<typeof profileRuns>["request"]>[0]
    const actor = {
      identity: { subject: "u-1", person: "alice", admin: false, delegatedBy: "pages" },
      endpoint: {
        command: 'echo -n "done-answer" > "$SBX_OUT/answer"; cat "$SBX_INPUT" > "$SBX_OUT/extra"',
        concurrency: 1,
        retentionDays: 1,
        timeoutMinutes: 1,
        outputs: ["answer"],
        submitters: ["delegator:pages"],
      },
      requestContext: { from_token: "token-secret" },
      execute: async (args: string[], stdin?: string, reqCtx?: Readonly<Record<string, string>>) => {
        seenExecs.push({ args: [...args], reqCtx: reqCtx ? { ...reqCtx } : undefined })
        if (args[0] === "run") {
          const proc = Bun.spawn(args.slice(args.indexOf("--") + 1), {
            env: { ...process.env, TMPDIR: dir },
            stdin: new Blob([stdin!]),
            stdout: "pipe",
            stderr: "pipe",
          })
          const stdout = await new Response(proc.stdout).text()
          return { stdout, stderr: "", document: null, exit: await proc.exited }
        }
        return { stdout: "", stderr: "", document: null, exit: 0 }
      },
    }
    actorRef = actor
    const svc = profileRuns({ path: dbPath, state: () => stateProvider, resolve: async () => actorRef, remove: (_profile, sandbox) => actorRef.execute(["rm", sandbox, "--tree", "--force", "--json"]), say: () => {} })
    try {
      const submitted = svc.request(actor, "agents", "submit", {
        key: "k1",
        input: { q: "input-only-secret" },
        tags: { page: "pages/demo", team: "demo-lab" },
        context: { page_grant: "spg_live_secret" },
      }) as { id: string; tags?: Record<string, string> }
      expect(submitted.tags).toEqual({ page: "pages/demo", team: "demo-lab" })

      // Non-delegated non-admin submitter fails `submitters: ["delegator:pages"]`.
      expect(() =>
        svc.request({ ...actor, identity: { subject: "u-2", person: "bob", admin: false } }, "agents", "submit", {
          key: "k2",
          input: { q: "nope" },
        }),
      ).toThrow("cannot submit")

      // Wait for run completion.
      for (let i = 0; i < 60; i++) {
        const read = svc.request(actor, "agents", "read", { id: submitted.id }) as { status: string; outputs?: Record<string, string> }
        if (read.status === "succeeded") break
        await Bun.sleep(25)
      }
      const done = svc.request(actor, "agents", "read", { id: submitted.id }) as { status: string; outputs: Record<string, string>; tags: Record<string, string> }
      expect(done.status).toBe("succeeded")
      expect(done.outputs).toEqual({ answer: "done-answer" })
      expect(done.tags).toEqual({ page: "pages/demo", team: "demo-lab" })

      // Transient context was passed ONLY to `up`, NEVER to `run` or `rm`, and never stored in SQLite or state mirror.
      const upCall = seenExecs.find((c) => c.args[0] === "up")!
      expect(upCall.reqCtx).toEqual({ from_token: "token-secret", page_grant: "spg_live_secret" })
      expect(upCall.args).toContain("--tag")
      expect(upCall.args).toContain("page=pages/demo")
      const runCall = seenExecs.find((c) => c.args[0] === "run")!
      expect(runCall.reqCtx).toBeUndefined()

      // SQLite DB never contains transient context secrets.
      const rawDb = new Database(dbPath, { readonly: true })
      const row = rawDb.query<Record<string, unknown>, [string]>("SELECT * FROM runs WHERE id=?").get(submitted.id)!
      rawDb.close()
      expect(JSON.stringify(row)).not.toContain("spg_live_secret")
      expect(JSON.stringify(row)).not.toContain("token-secret")

      // State mirror contains metadata/tags/key/outputs but NO payload or secrets.
      const mirrored = await stateProvider.get(`run/agents/${submitted.id}`)
      expect(mirrored).not.toBeNull()
      expect(JSON.parse(mirrored!)).toMatchObject({
        id: submitted.id,
        profile: "agents",
        key: "k1",
        status: "succeeded",
        tags: { page: "pages/demo", team: "demo-lab" },
        outputs: { answer: "done-answer" },
      })
      expect(mirrored!).not.toContain("spg_live_secret")
      expect(mirrored!).not.toContain("token-secret")
      expect(mirrored!).not.toContain("input-only-secret")

      // Verify webhook file signature & payload format via mock fetch.
      writeFileSync(webhookFile, JSON.stringify({ agents: { url: "https://webhook.example.test/hook", key: webhookSecret } }))
      const realFetch = globalThis.fetch
      const posted: Array<{ headers: Record<string, string>; body: string }> = []
      globalThis.fetch = (async (_url: unknown, init?: RequestInit) => {
        const headers: Record<string, string> = {}
        new Headers(init?.headers).forEach((v, k) => {
          headers[k] = v
        })
        posted.push({ headers, body: String(init?.body ?? "") })
        return new Response("ok", { status: 200 })
      }) as typeof fetch
      const svcHook = profileRuns({ path: join(dir, "runs-hook.sqlite"), webhookFile, resolve: async () => actorRef, remove: (_profile, sandbox) => actorRef.execute(["rm", sandbox, "--tree", "--force", "--json"]), say: () => {} })
      try {
        const rHook = svcHook.request(actor, "agents", "submit", {
          key: "hook-key-1",
          input: { q: "wh" },
          tags: { team: "t1" },
          context: { grant: "secret-wh" },
        }) as { id: string }
        for (let i = 0; i < 80; i++) {
          if (posted.length > 0) break
          await Bun.sleep(25)
        }
        expect(posted.length).toBe(1)
        const payload = JSON.parse(posted[0]!.body) as { profile: string; id: string; key: string; status: string; sequence: number; tags: Record<string, string>; outputs: Record<string, string> }
        expect(payload).toMatchObject({
          profile: "agents",
          id: rHook.id,
          key: "hook-key-1",
          status: "succeeded",
          tags: { team: "t1" },
          outputs: { answer: "done-answer" },
        })
        expect(posted[0]!.body).not.toContain("secret-wh")
        const tsHeader = posted[0]!.headers["x-sbx-timestamp"]!
        const sigHeader = posted[0]!.headers["x-sbx-signature"]!
        expect(/^\d+$/.test(tsHeader)).toBe(true)
        const expected = createHmac("sha256", webhookSecret).update(`${tsHeader}.${posted[0]!.body}`).digest("hex")
        expect(sigHeader).toBe(expected)
      } finally {
        globalThis.fetch = realFetch
        svcHook.stop()
      }
    } finally {
      svc.stop()
    }
    void existsSync
    void b64u
    void webhooks
    void sanitizeRequestContext
  })
})
