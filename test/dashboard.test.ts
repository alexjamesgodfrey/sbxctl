/**
 * Control-plane dashboard API (`/v1/dashboard/*`), optional DynamoDB tracking integration,
 * 15-minute SQLite history store, read-only dashboard token isolation, and `sbx serve --dashboard`
 * (`/dashboard` UI + browser OIDC sign-in).
 */
import { keepPeople, keepProfile, peopleOf } from "./people.ts"
import { afterAll, describe, expect, test } from "bun:test"
import { mkdirSync, writeFileSync, mkdtempSync, realpathSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { oidc } from "../src/auth/oidc.ts"
import {
  computeFacets,
  createTrackingReader,
  DashboardHistoryStore,
  filterSandboxes,
  mergeSandboxes,
  normalizeSandbox,
  normalizeTrackingItem,
  reconstructHistoryFromSandboxes,
  summarizeSandboxes,
  UNASSIGNED_TEAM,
  type MonitoredSandbox,
  type TrackingReader,
} from "../src/control/dashboard.ts"
import { CALLBACK_PATH, safeTo, SESSION_COOKIE, SIGN_IN_COOKIE, START_PATH } from "../src/control/gateway.ts"
import { serve } from "../src/control/server.ts"
import { preloadTomlPlugins, tomlRoot } from "../src/core/toml.ts"
import { rootFromInput } from "../src/core/config.ts"
import type { Sandbox } from "../src/core/state.ts"
import { fileState } from "../src/state/file.ts"
import { fakeProvider } from "./fake-provider.ts"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-dashboard-test-")))
afterAll(() => rmSync(TMP, { recursive: true, force: true }))

// In-process OIDC issuer for remote + browser sign-in tests
const subtle = crypto.subtle as unknown as {
  generateKey: (algorithm: unknown, extractable: boolean, usages: string[]) => Promise<{ publicKey: unknown; privateKey: unknown }>
  exportKey: (format: "jwk", key: unknown) => Promise<Record<string, unknown>>
  sign: (algorithm: unknown, key: unknown, data: Uint8Array) => Promise<ArrayBuffer>
}
const pair = await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])
const jwk = { ...(await subtle.exportKey("jwk", pair.publicKey)), kid: "k1", alg: "EdDSA", use: "sig" }
const b64 = (data: string | Uint8Array) => Buffer.from(data as Uint8Array).toString("base64url")
const signJwt = async (claims: Record<string, unknown>) => {
  const head = `${b64(JSON.stringify({ alg: "EdDSA", kid: "k1" }))}.${b64(JSON.stringify(claims))}`
  return `${head}.${b64(new Uint8Array(await subtle.sign({ name: "Ed25519" }, pair.privateKey, new TextEncoder().encode(head))))}`
}

let issuerOrigin = ""
let nextNonce = ""
const issuerServer = Bun.serve({
  hostname: "127.0.0.1",
  port: 0,
  fetch: async (request) => {
    const url = new URL(request.url)
    const json = (value: unknown, status = 200) => new Response(JSON.stringify(value), { status, headers: { "content-type": "application/json" } })
    if (url.pathname === "/.well-known/openid-configuration") {
      return json({
        issuer: issuerOrigin,
        jwks_uri: `${issuerOrigin}/jwks`,
        device_authorization_endpoint: `${issuerOrigin}/device`,
        authorization_endpoint: `${issuerOrigin}/authorize`,
        token_endpoint: `${issuerOrigin}/token`,
      })
    }
    if (url.pathname === "/device") return json({ device_code: "private", user_code: "123", verification_uri: issuerOrigin, interval: 1 })
    if (url.pathname === "/jwks") return json({ keys: [jwk] })
    if (url.pathname === "/token") {
      const form = new URLSearchParams(await request.text())
      const clientId = form.get("client_id") ?? "sbx-cli"
      const now = Math.floor(Date.now() / 1000)
      const token = await signJwt({
        iss: issuerOrigin,
        aud: clientId,
        sub: "user-ada",
        email: "ada@example.com",
        email_verified: true,
        nonce: nextNonce,
        iat: now,
        exp: now + 3600,
      })
      return json({ id_token: token, access_token: "acc-ada", expires_in: 3600 })
    }
    return json({ error: "not found" }, 404)
  },
})
issuerOrigin = `http://127.0.0.1:${issuerServer.port}`
afterAll(() => void issuerServer.stop(true))

const makeToken = (aud = "sbx-cli", email = "ada@example.com") => {
  const now = Math.floor(Date.now() / 1000)
  return signJwt({ iss: issuerOrigin, aud, sub: `user-${email}`, email, email_verified: true, iat: now, exp: now + 3600 })
}

const sampleSandbox = (overrides: Partial<Sandbox> = {}): Sandbox => ({
  name: "api",
  profile: "work",
  repo: "acme/sbxctl",
  branch: "main",
  workdir: "/work/sbxctl",
  status: "awake",
  instanceId: "pod-123",
  snapshotId: "snap-1",
  snapshotHistory: [],
  createdAt: 1765000000,
  wokeAt: 1765001000,
  sleptAt: null,
  plugins: { core: { provider: "nitro", tags: { team: "infra" } } },
  kind: "dev",
  owner: "ada",
  rev: 3,
  ...overrides,
})

describe("dashboard normalization, merging, and tracking reader", () => {
  test("normalizes control-plane sandboxes with profile defaults and deduplicates against sbx-tracking", () => {
    const devState = normalizeSandbox(sampleSandbox(), {
      defaultProvider: "modal",
      defaultRegion: "us-west-2",
      defaultResources: { cpu: 4, memory_mb: 8192 },
    })
    expect(devState.sandbox_id).toBe("dev:api")
    expect(devState.team).toBe("infra")
    expect(devState.project).toBe("work")
    expect(devState.provider).toBe("nitro")
    expect(devState.resources).toEqual({ cpu: 4, memory_mb: 8192 })
    expect(devState.source).toBe("sbx-state")

    const devTracking = normalizeTrackingItem({
      sandbox_id: "dev:api",
      name: "api",
      type: "dev",
      owner: "ada",
      team: "infra",
      project: "work",
      status: "running",
      created_at: "2026-12-07T04:15:00.000Z",
      resources: { cpu: 8, memory_mb: 16384 },
    })!
    const rlTracking = normalizeTrackingItem({
      sandbox_id: "rl-run-42-w01",
      type: "rl",
      owner: "cole",
      team: "research",
      project: "vibemol",
      status: "running",
      provider: "modal",
      run_id: "run-42",
      env_name: "mol-opt",
      created_at: "2026-12-08T04:15:00.000Z",
      resources: { cpu: 4, memory_mb: 16384, gpu: "H100", gpu_count: 2 },
    })!

    const merged = mergeSandboxes([devTracking, rlTracking], [devState])
    expect(merged).toHaveLength(2)
    expect(merged[0]!.sandbox_id).toBe("rl-run-42-w01")
    // sbx-tracking takes precedence over sbx-state for matching dev sandbox
    expect(merged[1]!.source).toBe("sbx-tracking")
    expect(merged[1]!.resources?.cpu).toBe(8)

    const filtered = filterSandboxes(merged, { type: "rl" })
    expect(filtered.map((s) => s.sandbox_id)).toEqual(["rl-run-42-w01"])

    const facets = computeFacets(merged)
    expect(facets.teams).toEqual(["infra", "research"])
    const summary = summarizeSandboxes(merged, "team")
    expect(summary.total).toBe(2)
    expect(summary.active).toBe(2)
    expect(summary.activeResources.cpu).toBe(12)
    expect(summary.activeResources.gpuCount).toBe(2)
    expect(summary.groups?.map((g) => g.key)).toEqual(["infra", "research"])
  })

  test("createTrackingReader uses Query on GSI for single indexed tracking filter and Scan otherwise", async () => {
    const calls: Array<{ target: string; body: Record<string, unknown> }> = []
    const reader = createTrackingReader({
      table: "sbx-tracking",
      region: "us-west-2",
      run: async () => ({
        code: 0,
        stdout: JSON.stringify({ AccessKeyId: "AKIA123", SecretAccessKey: "secret123" }),
        stderr: "",
      }),
      fetch: async (_url, init) => {
        calls.push({ target: init.headers["x-amz-target"]!, body: JSON.parse(init.body) })
        return {
          status: 200,
          text: async () =>
            JSON.stringify({
              Items: [
                {
                  sandbox_id: { S: "rl-1" },
                  type: { S: "rl" },
                  owner: { S: "cole" },
                  team: { S: "research" },
                  project: { S: "vibemol" },
                  status: { S: "running" },
                  created_at: { S: "2026-12-08T00:00:00.000Z" },
                  resources: { M: { cpu: { N: "4" }, memory_mb: { N: "16384" }, gpu: { S: "H100" }, gpu_count: { N: "1" } } },
                },
              ],
            }),
        }
      },
    })

    const gsiRes = await reader.read({ source: "sbx-tracking", type: "rl" })
    expect(gsiRes.items).toHaveLength(1)
    expect(calls[0]!.target).toBe("DynamoDB_20120810.Query")
    expect(calls[0]!.body.IndexName).toBe("by-type")

    await reader.read({})
    expect(calls[1]!.target).toBe("DynamoDB_20120810.Scan")

    await reader.read({ source: "sbx-tracking", team: UNASSIGNED_TEAM })
    expect(calls[2]!.target).toBe("DynamoDB_20120810.Scan")
  })

  test("DashboardHistoryStore records 15-minute snapshots, queries recorded history, and reconstructs lifecycle fallback", async () => {
    const store = new DashboardHistoryStore(":memory:")
    const nowMs = Date.parse("2026-12-11T12:00:00.000Z")
    const items: MonitoredSandbox[] = [
      normalizeTrackingItem({
        sandbox_id: "rl-1",
        type: "rl",
        owner: "cole",
        team: "research",
        project: "vibemol",
        status: "running",
        created_at: "2026-12-11T08:00:00.000Z",
        resources: { cpu: 8, memory_mb: 32768, gpu: "H100", gpu_count: 1 },
      })!,
    ]
    const loaded = {
      sandboxes: items,
      sources: { tracking: { ok: true, count: 1, truncated: false }, state: { ok: true, count: 0, truncated: false } },
    }

    // With 0 snapshots, auto falls back to lifecycle reconstruction and records 1 live snapshot
    const recon = await store.loadHistory({ range: "24h", seriesBy: "team", basis: "auto", nowMs, loadSandboxes: async () => loaded })
    expect(recon.resolvedBasis).toBe("reconstructed")
    expect(recon.snapshotStats.totalSnapshots).toBe(1)
    expect(recon.points.length).toBeGreaterThan(2)

    // After a second snapshot in range, 24h auto switches to recorded
    store.recordSnapshot(loaded, { ts: nowMs - 30 * 60_000, triggerKind: "cron" })
    const rec = await store.loadHistory({ range: "24h", seriesBy: "team", basis: "auto", nowMs, loadSandboxes: async () => loaded })
    expect(rec.resolvedBasis).toBe("recorded")
    expect(rec.points).toHaveLength(2)
    expect(rec.breakdowns.team.seriesKeys).toEqual(["research"])

    // Pure reconstruction also works directly
    const directRecon = reconstructHistoryFromSandboxes(items, { range: "24h", seriesBy: "owner", nowMs })
    expect(directRecon.breakdowns.owner.seriesKeys).toEqual(["cole"])
    store.close()
  })

  test("untagged sandboxes produce null team, empty team facets/breakdowns, and unassigned grouping when mixed", async () => {
    const untaggedState = normalizeSandbox(sampleSandbox({ name: "plain", plugins: { core: { provider: "modal" } } }))
    expect(untaggedState.team).toBeNull()

    const untaggedTracking = normalizeTrackingItem({
      sandbox_id: "dev:plain",
      name: "plain",
      type: "dev",
      owner: "ada",
      project: "work",
      status: "running",
      created_at: "2026-12-08T04:15:00.000Z",
    })!
    expect(untaggedTracking.team).toBeNull()

    // mergeSandboxes inherits team from sbx-state when tracking item has team: null
    const stateWithTeam = normalizeSandbox(sampleSandbox({ name: "plain" }), { defaultTeam: "infra" })
    const mergedWithFallback = mergeSandboxes([untaggedTracking], [stateWithTeam])
    expect(mergedWithFallback).toHaveLength(1)
    expect(mergedWithFallback[0]!.team).toBe("infra")

    // Purely untagged fleet: no teams, empty breakdown
    const onlyUntagged = [untaggedState]
    expect(computeFacets(onlyUntagged).teams).toEqual([])
    const untaggedSummary = summarizeSandboxes(onlyUntagged, "team")
    expect(untaggedSummary.distinctTeams).toBe(0)
    expect(untaggedSummary.groups?.map((g) => g.key)).toEqual([UNASSIGNED_TEAM])

    const nowMs = Date.parse("2026-12-11T12:00:00.000Z")
    const emptyRecon = reconstructHistoryFromSandboxes(onlyUntagged, { range: "24h", seriesBy: "team", nowMs })
    expect(emptyRecon.breakdowns.team.seriesKeys).toEqual([])
    expect(emptyRecon.breakdowns.team.series).toEqual([])

    const emptyStore = new DashboardHistoryStore(":memory:")
    const emptyLoaded = {
      sandboxes: onlyUntagged,
      sources: { tracking: { ok: true, count: 0, truncated: false }, state: { ok: true, count: 1, truncated: false } },
    }
    emptyStore.recordSnapshot(emptyLoaded, { ts: nowMs - 30 * 60_000, triggerKind: "cron" })
    emptyStore.recordSnapshot(emptyLoaded, { ts: nowMs, triggerKind: "cron" })
    const emptyRec = emptyStore.queryRecordedHistory({ range: "24h", seriesBy: "team", nowMs })
    expect(emptyRec.breakdowns.team.seriesKeys).toEqual([])
    emptyStore.close()

    // Mixed fleet: tagged + untagged -> "unassigned" bucket and team=unassigned filter
    const tagged = normalizeSandbox(sampleSandbox({ name: "tagged" }))
    const mixed = [tagged, untaggedState]
    expect(computeFacets(mixed).teams).toEqual(["infra"])
    const mixedSummary = summarizeSandboxes(mixed, "team")
    expect(mixedSummary.distinctTeams).toBe(1)
    expect(mixedSummary.groups?.map((g) => g.key).sort()).toEqual(["infra", UNASSIGNED_TEAM])
    expect(filterSandboxes(mixed, { team: UNASSIGNED_TEAM }).map((s) => s.name)).toEqual(["plain"])

    const mixedRecon = reconstructHistoryFromSandboxes(mixed, { range: "24h", seriesBy: "team", nowMs })
    expect(mixedRecon.breakdowns.team.seriesKeys.sort()).toEqual(["infra", UNASSIGNED_TEAM])

    const mixedStore = new DashboardHistoryStore(":memory:")
    const mixedLoaded = {
      sandboxes: mixed,
      sources: { tracking: { ok: true, count: 0, truncated: false }, state: { ok: true, count: 2, truncated: false } },
    }
    mixedStore.recordSnapshot(mixedLoaded, { ts: nowMs - 30 * 60_000, triggerKind: "cron" })
    mixedStore.recordSnapshot(mixedLoaded, { ts: nowMs, triggerKind: "cron" })
    const mixedRec = mixedStore.queryRecordedHistory({ range: "24h", seriesBy: "team", nowMs })
    expect(mixedRec.breakdowns.team.seriesKeys.sort()).toEqual(["infra", UNASSIGNED_TEAM])
    const filteredRec = mixedStore.queryRecordedHistory({
      range: "24h",
      seriesBy: "team",
      filters: { team: UNASSIGNED_TEAM },
      nowMs,
    })
    expect(filteredRec.breakdowns.team.seriesKeys).toEqual([UNASSIGNED_TEAM])
    expect(filteredRec.points.at(-1)?.total).toBe(1)
    mixedStore.close()
  })
})

describe("sbx serve --dashboard and /v1/dashboard/* endpoints", () => {
  test("local sbx serve --dashboard serves /dashboard UI and merges control-plane state with tracking reader", async () => {
    const sharedDir = join(TMP, "shared-local")
    const shared = fileState({ path: sharedDir })
    await shared.put(
      "sandbox/devbox",
      JSON.stringify({ v: 1, by: "ada", at: 1765001000, sandbox: sampleSandbox({ name: "devbox", profile: "work", owner: "ada" }) }),
    )

    const root = rootFromInput(join(TMP, "local.config.ts"), {
      defaultProfile: "work",
      profiles: {
        work: {
          provider: fakeProvider().definition,
          state: shared,
          cpu: 4,
          memoryMiB: 8192,
        },
      },
    })

    const trackingReader: TrackingReader = {
      table: "sbx-tracking",
      region: "us-west-2",
      read: async () => ({
        truncated: false,
        items: [
          {
            sandbox_id: "rl-worker-1",
            type: "rl",
            owner: "cole",
            team: "research",
            project: "vibemol",
            status: "running",
            provider: "modal",
            created_at: "2026-12-10T10:00:00.000Z",
            resources: { cpu: 8, memory_mb: 32768, gpu: "H100", gpu_count: 1 },
          },
        ],
      }),
    }

    const served = serve({
      root,
      host: "127.0.0.1",
      port: 0,
      say: () => {},
      wakeEveryMs: 0,
      catalog: null,
      dashboard: true,
      dashboardDb: ":memory:",
      dashboardSnapshotMs: 0,
      trackingReader,
    })

    try {
      const base = `http://127.0.0.1:${served.server.port}`

      const htmlRes = await fetch(`${base}/dashboard`)
      expect(htmlRes.status).toBe(200)
      expect(htmlRes.headers.get("content-type")).toContain("text/html")
      const html = await htmlRes.text()
      expect(html).toContain("Sandbox monitor")
      expect(html).toContain('"/dashboard/api"')

      const apiRes = await fetch(`${base}/v1/dashboard/sandboxes?groupBy=team`)
      expect(apiRes.status).toBe(200)
      const data = (await apiRes.json()) as {
        sandboxes: MonitoredSandbox[]
        sources: { tracking: { ok: boolean; count: number }; state: { ok: boolean; count: number } }
        summary: { total: number; activeResources: { cpu: number; gpuCount: number } }
      }
      expect(data.sources.tracking).toMatchObject({ ok: true, count: 1 })
      expect(data.sources.state).toMatchObject({ ok: true, count: 1 })
      expect(data.summary.total).toBe(2)
      expect(data.summary.activeResources.cpu).toBe(12)
      expect(data.summary.activeResources.gpuCount).toBe(1)

      const oneRes = await fetch(`${base}/v1/dashboard/sandboxes/devbox`)
      expect(oneRes.status).toBe(200)
      const one = (await oneRes.json()) as { sandbox: MonitoredSandbox }
      expect(one.sandbox.sandbox_id).toBe("dev:devbox")
      expect(one.sandbox.resources).toEqual({ cpu: 4, memory_mb: 8192 })

      const histRes = await fetch(`${base}/v1/dashboard/history?range=24h&seriesBy=team`)
      expect(histRes.status).toBe(200)
      const hist = (await histRes.json()) as { resolvedBasis: string; points: unknown[]; breakdowns: Record<string, unknown> }
      expect(hist.resolvedBasis).toBe("reconstructed")
      expect(hist.points.length).toBeGreaterThan(0)
      expect(hist.breakdowns.team).toBeDefined()
    } finally {
      served.stop()
    }
  })

  test("omitting --dashboard disables /dashboard HTML while keeping /v1/dashboard/* API available", async () => {
    const root = rootFromInput(join(TMP, "no-ui.config.ts"), {
      defaultProfile: "work",
      profiles: { work: { provider: fakeProvider().definition, state: fileState({ path: join(TMP, "shared-no-ui") }) } },
    })
    const served = serve({
      root,
      host: "127.0.0.1",
      port: 0,
      say: () => {},
      wakeEveryMs: 0,
      catalog: null,
      dashboard: false,
      dashboardDb: ":memory:",
      trackingReader: null,
    })
    try {
      const base = `http://127.0.0.1:${served.server.port}`
      expect((await fetch(`${base}/dashboard`)).status).toBe(404)
      expect((await fetch(`${base}/v1/dashboard/sandboxes`)).status).toBe(200)
    } finally {
      served.stop()
    }
  })

  test("read-only dashboard token is scoped strictly to GET /v1/dashboard/* and browser OIDC protects /dashboard", async () => {
    const DOMAIN = "sbx.example.com"
    expect(safeTo(`https://${DOMAIN}/dashboard`, DOMAIN)).toBeNull()
    expect(safeTo(`https://${DOMAIN}/dashboard?range=24h`, DOMAIN, { dashboard: true })?.toString()).toBe(`https://${DOMAIN}/dashboard?range=24h`)
    expect(safeTo(`https://${DOMAIN}/v1/call`, DOMAIN, { dashboard: true })).toBeNull()

    const shared = fileState({ path: join(TMP, "shared-auth") })
    await shared.put(
      "sandbox/box1",
      JSON.stringify({ v: 1, by: "ada", at: 1765001000, sandbox: sampleSandbox({ name: "box1", profile: "work", owner: "ada" }) }),
    )
    const auth = oidc({ issuer: issuerOrigin, clientId: "sbx-cli", people: peopleOf({ ada: { admin: true } }) })
    const gatewayAuth = oidc({ issuer: issuerOrigin, clientId: "sbx-web", people: peopleOf({ ada: { admin: true } }) })
    const root = rootFromInput(join(TMP, "auth.config.ts"), {
      defaultProfile: "work",
      profiles: {
        work: {
          provider: fakeProvider().definition,
          state: shared,
          auth,
          gateway: { domain: DOMAIN, clientId: "sbx-web", auth: gatewayAuth },
        },
      },
    })

    const READ_TOKEN = "dash-readonly-secret-token"
    const served = serve({
      root,
      host: "127.0.0.1",
      port: 0,
      say: () => {},
      wakeEveryMs: 0,
      catalog: null,
      dashboard: true,
      dashboardDb: ":memory:",
      dashboardSnapshotMs: 0,
      dashboardToken: READ_TOKEN,
      trackingReader: null,
    })

    try {
      const base = `http://127.0.0.1:${served.server.port}`

      // 1. Unauthenticated /v1/dashboard/sandboxes -> 401
      expect((await fetch(`${base}/v1/dashboard/sandboxes`)).status).toBe(401)

      // 2. Read-only dashboard token works on /v1/dashboard/*
      const tokRes = await fetch(`${base}/v1/dashboard/sandboxes`, { headers: { Authorization: `Bearer ${READ_TOKEN}` } })
      expect(tokRes.status).toBe(200)
      const tokBody = (await tokRes.json()) as { sandboxes: MonitoredSandbox[] }
      expect(tokBody.sandboxes.map((s) => s.name)).toEqual(["box1"])

      // 3. Read-only dashboard token is REFUSED on command/control routes
      expect((await fetch(`${base}/v1/me`, { headers: { Authorization: `Bearer ${READ_TOKEN}` } })).status).toBe(401)
      expect((await fetch(`${base}/v1/profiles`, { headers: { Authorization: `Bearer ${READ_TOKEN}` } })).status).toBe(401)
      expect(
        (
          await fetch(`${base}/v1/call`, {
            method: "POST",
            headers: { Authorization: `Bearer ${READ_TOKEN}`, "content-type": "application/json" },
            body: JSON.stringify({ argv: ["ls", "--json"] }),
          })
        ).status,
      ).toBe(401)

      // 4. Normal OIDC Bearer token also works on /v1/dashboard/*
      const oidcJwt = await makeToken("sbx-cli", "ada@example.com")
      const oidcRes = await fetch(`${base}/v1/dashboard/sandboxes`, { headers: { Authorization: `Bearer ${oidcJwt}` } })
      expect(oidcRes.status).toBe(200)

      // 5. Browser OIDC flow for https://sbx.example.com/dashboard
      // Not signed in: straight to the issuer's sign-in, by way of the start path.
      const r1 = await fetch(`${base}/dashboard?range=24h`, { headers: { host: DOMAIN }, redirect: "manual" })
      expect(r1.status).toBe(302)
      const startLoc = new URL(r1.headers.get("location")!)
      expect(startLoc.pathname).toBe(START_PATH)
      expect(startLoc.searchParams.get("to")).toBe(`https://${DOMAIN}/dashboard?range=24h`)

      const r2 = await fetch(`${base}${startLoc.pathname}${startLoc.search}`, { headers: { host: DOMAIN }, redirect: "manual" })
      expect(r2.status).toBe(302)
      const authLoc = new URL(r2.headers.get("location")!)
      const signInCookie = r2.headers.get("set-cookie")!.split(";")[0]!
      expect(signInCookie).toStartWith(`${SIGN_IN_COOKIE}=`)
      nextNonce = authLoc.searchParams.get("nonce")!
      const stateParam = authLoc.searchParams.get("state")!

      const r3 = await fetch(`${base}${CALLBACK_PATH}?code=abc&state=${encodeURIComponent(stateParam)}`, {
        headers: { host: DOMAIN, cookie: signInCookie },
        redirect: "manual",
      })
      expect(r3.status).toBe(302)
      expect(r3.headers.get("location")).toBe("/dashboard?range=24h")
      const setCookies = r3.headers.getSetCookie()
      const sessionCookie = setCookies.find((c) => c.startsWith(`${SESSION_COOKIE}=`))!.split(";")[0]!

      // Authenticated browser can open /dashboard and call /dashboard/api/sandboxes
      const dashRes = await fetch(`${base}/dashboard`, { headers: { host: DOMAIN, cookie: sessionCookie } })
      expect(dashRes.status).toBe(200)
      const html = await dashRes.text()
      expect(html).toContain("ada@example.com")
      expect(html).toContain('"workspace":true')
      expect(html).not.toContain("acc-ada")
      expect(dashRes.headers.get("content-security-policy")).toContain("frame-ancestors 'none'")
      const authHeaders = { host: DOMAIN, cookie: sessionCookie }
      const catalog = await fetch(base + "/v1/marks.json", { headers: { host: DOMAIN, origin: "https://app.t3.codes" } })
      expect(catalog.status).toBe(200)
      expect(catalog.headers.get("access-control-allow-origin")).toBe("*")
      const { marks, images } = await catalog.json() as typeof import("../src/control/marks.ts") & { images: Record<string, string> }
      expect(marks.codex?.agent).toBe(true)
      expect(marks["codex-app"]).toEqual(marks.codex_app)
      expect(marks["egress-allow"]).toEqual(marks.egress)
      for (const mark of Object.values(marks)) expect(images[mark.asset]).toMatch(/^data:image\/(png|svg\+xml);base64,/)
      for (const path of ["app.js", "marks.js", "style.css", "icons/workflow.svg", "logos/aws-ec2.svg", "marks/t3.png"]) {
        const url = `${base}/dashboard/assets/${path}`
        expect((await fetch(url, { headers: { host: DOMAIN } })).status).toBe(401)
        const asset = await fetch(url, { headers: authHeaders })
        expect(asset.status, path).toBe(200)
        expect((await asset.arrayBuffer()).byteLength).toBeGreaterThan(20)
      }
      // The page names its files by what is in them, and they are kept; a sign-in is still asked for.
      const named = /"assets":"([^"]+)"/.exec(html)![1]!
      expect(named).toMatch(/^\/dashboard\/assets\/[0-9a-f]{16}\/$/)
      expect((await fetch(`${base}${named}app.js`, { headers: { host: DOMAIN } })).status).toBe(401)
      expect((await fetch(`${base}${named}inter.woff2`, { headers: { host: DOMAIN } })).status).toBe(200)
      const app = await fetch(`${base}${named}app.js`, { headers: authHeaders })
      expect(app.headers.get("cache-control")).toContain("immutable")
      const again304 = { "if-none-match": app.headers.get("etag")! }
      expect((await fetch(`${base}/dashboard/assets/app.js`, { headers: { ...authHeaders, ...again304 } })).status).toBe(304)
      expect((await fetch(`${base}/dashboard/assets/app.js`, { headers: { host: DOMAIN, ...again304 } })).status).toBe(401)
      // The page and its data are compressed when asked; what `sbx` and sandboxes call never is.
      const encoding = async (path: string, headers: Record<string, string>) => {
        const answer = await fetch(base + path, { headers })
        expect(answer.status, path).toBe(200)
        return answer.headers.get("content-encoding")
      }
      const gzip = { "accept-encoding": "gzip" }
      for (const path of ["/dashboard", `${named}app.js`, "/dashboard/api/sandboxes", "/dashboard/api/history?range=7d"]) {
        expect(await encoding(path, { ...authHeaders, ...gzip }), path).toBe("gzip")
        expect(await encoding(path, { ...authHeaders, "accept-encoding": "identity" }), path).toBeNull()
      }
      for (const path of ["/v1/dashboard/sandboxes", "/v1/dashboard/history?range=7d"]) {
        expect(await encoding(path, { Authorization: `Bearer ${READ_TOKEN}`, ...gzip }), path).toBeNull()
      }
      for (const path of ["/v1/marks.json", "/v1", "/v1/openapi.json"]) expect(await encoding(path, gzip), path).toBeNull()
      expect(await encoding("/dashboard/workspace/v1/profiles", { ...authHeaders, ...gzip })).toBeNull()
      const workspace = base + "/dashboard/workspace"
      expect((await fetch(workspace + "/v1/team", { headers: { Authorization: `Bearer ${READ_TOKEN}` } })).status).toBe(403)
      expect((await fetch(base + "/v1/team", { headers: authHeaders })).status).toBe(401)
      expect((await fetch(workspace + "/repositories", { headers: authHeaders })).status).toBe(200)
      for (const origin of ["", "https://box." + DOMAIN, "http://" + DOMAIN]) {
        expect((await fetch(workspace + "/v1/team", { method: "POST", headers: { ...authHeaders, origin, "content-type": "application/json" }, body: "{}" })).status).toBe(403)
      }
      expect((await fetch(workspace + "/v1/call", { method: "POST", headers: { ...authHeaders, origin: "https://" + DOMAIN, "content-type": "application/json" }, body: "{}" })).status).toBe(404)

      const apiWithCookie = await fetch(`${base}/dashboard/api/sandboxes`, {
        headers: { host: DOMAIN, cookie: sessionCookie, "sec-fetch-site": "same-origin" },
      })
      expect(apiWithCookie.status).toBe(200)

      // Cross-site request with cookie is rejected (CSRF protection)
      const crossSite = await fetch(`${base}/dashboard/api/sandboxes`, {
        headers: { host: DOMAIN, cookie: sessionCookie, "sec-fetch-site": "cross-site" },
      })
      expect(crossSite.status).toBe(401)

      // Sign-out clears the session cookie and goes on to the issuer, which asks again
      const signOut = await fetch(`${base}/dashboard/sign-out`, { headers: { host: DOMAIN, cookie: sessionCookie }, redirect: "manual" })
      expect(signOut.status).toBe(302)
      expect(signOut.headers.get("set-cookie")).toContain(`${SESSION_COOKIE}=;`)
      const again = new URL(signOut.headers.get("location")!)
      expect(again.pathname).toBe(START_PATH)
      expect(again.searchParams.get("to")).toBe(`https://${DOMAIN}/dashboard`)
      expect(again.searchParams.get("prompt")).toBe("login")
      const posted = await fetch(`${base}/dashboard/sign-out`, { method: "POST", headers: { host: DOMAIN, cookie: sessionCookie, origin: `https://${DOMAIN}`, "content-type": "application/json" }, body: "{}" })
      expect(((await posted.json()) as { to?: string }).to).toBe(again.toString())
      const asked = await fetch(`${base}${again.pathname}${again.search}`, { headers: { host: DOMAIN }, redirect: "manual" })
      expect(new URL(asked.headers.get("location")!).searchParams.get("prompt")).toBe("login")
      expect(new URL(r2.headers.get("location")!).searchParams.get("prompt")).toBeNull()
      expect((await fetch(workspace + "/repositories", { headers: authHeaders })).status).toBe(401)
    } finally {
      served.stop()
    }
  })
})

test("device sign-in for a configured dashboard host applies current per-profile permissions", async () => {
  const file = join(TMP, "config.toml")
  writeFileSync(file, `default_profile = "open"
[defaults]
provider = "modal"
[defaults.modal]
profile = "team"
[defaults.ssh]
enabled = true
[defaults.state]
provider = "file"
path = "${join(TMP, "team.db")}"
[defaults.auth]
provider = "oidc"
issuer = "${issuerOrigin}"
client_id = "sbx-cli"
[profiles.open.sandbox]
repo = "org/app"
repos = ["org/design#next"]
[profiles.other.access]
people = ["someone"]
`)
  await keepPeople(join(TMP, "team.db"), peopleOf({ ada: {}, someone: { admin: true } }))
  const origin = "https://dev.example.com:8443"
  const before = process.env.SBX_DASHBOARD_ORIGIN
  process.env.SBX_DASHBOARD_ORIGIN = origin
  const served = serve({ root: tomlRoot(file), host: "127.0.0.1", port: 0, dashboard: true, say: () => {}, wakeEveryMs: 0, dashboardSnapshotMs: 0, dashboardDb: ":memory:", trackingReader: null })
  if (before === undefined) delete process.env.SBX_DASHBOARD_ORIGIN
  else process.env.SBX_DASHBOARD_ORIGIN = before
  let cookie = ""
  const send = (path: string, method = "GET", body = {}) => fetch(`http://127.0.0.1:${served.server.port}/dashboard${path}`, {
    method, headers: { host: "dev.example.com:8443", origin, "content-type": "application/json", cookie },
    body: method === "GET" ? undefined : JSON.stringify(body),
  })
  try {
    const start = await send("/sign-in", "POST")
    cookie = start.headers.get("set-cookie")!.split(";")[0]!
    expect((await send("/workspace/v1/team")).status).toBe(401)
    await Bun.sleep(1050)
    const ready = await send("/poll", "POST")
    expect(await ready.json()).toEqual({ ready: true })
    cookie = ready.headers.get("set-cookie")!.split(";")[0]!
    const dashboard = await (await send("")).text()
    expect(dashboard).toContain('"admin":false')
    expect(dashboard).toContain(origin)
    const otherPort = await fetch(`http://127.0.0.1:${served.server.port}/dashboard/workspace/v1/team`, {
      headers: { host: "dev.example.com", cookie },
    })
    expect(otherPort.status).toBe(401)
    expect(await (await send("/workspace/repositories")).json()).toEqual({ open: { primary: "org/app", extra: ["org/design#next"] } })
    expect((await send("/workspace/v1/profiles/other")).status).toBe(404)
    expect((await send("/workspace/release")).status).toBe(403)
    expect((await send("/workspace/v1/team", "POST", { email: "friend@example.com" })).status).toBe(403)
    const saved = await send("/workspace/v1/profiles/open", "PATCH", { set: { "git.name": "Ada" } })
    expect(await saved.json()).toMatchObject({ changes: [{ setting: "git.name" }] })
  } finally {
    served.stop()
  }
})

test("/v1/marks.json includes sanitized plugin UI metadata and filters remote-only actions", async () => {
  const { sanitizePluginUi } = await import("../src/control/marks.ts")
  const dirty = sanitizePluginUi({
    id: "bad-ui",
    kind: "tool",
    commands: [
      { name: "local-only", summary: "Local", run: () => {} },
      { name: "remote-ok", summary: "Remote", remote: true, run: () => {} },
    ],
    ui: {
      displayName: "Bad UI",
      markSvg: '<svg onload="alert(1)"><script>alert(1)</script><circle/></svg>',
      links: [
        { label: "XSS", tag: "url", urlTemplate: "javascript:alert(1)" },
        { label: "HTTP", tag: "url", urlTemplate: "http://example.com/{id}" },
        { label: "Valid", tag: "url", urlTemplate: "https://acme.example/p/{id}" },
      ],
      actions: [
        { command: "local-only", label: "Local Action" },
        { command: "remote-ok", label: "Close Agent", confirm: true, scope: "tree", tone: "danger" },
      ],
    },
  })
  expect(dirty?.markSvg).toBeUndefined()
  expect(dirty?.links).toEqual([{ label: "Valid", tag: "url", urlTemplate: "https://acme.example/p/{id}" }])
  expect(dirty?.actions).toEqual([{ command: "remote-ok", label: "Close Agent", confirm: true, scope: "tree", tone: "danger" }])

  const dir = mkdtempSync(join(TMP, "marks-plug-"))
  const plugDir = join(dir, "acme")
  mkdirSync(plugDir, { recursive: true })
  writeFileSync(join(plugDir, "sbx-plugin.toml"), 'id = "acme-agent"\nversion = "0.1.0"\ndescription = "Acme UI test"\nentry = "index.js"\n')
  writeFileSync(
    join(plugDir, "index.js"),
    `export default {
      id: "acme-agent",
      kind: "tool",
      commands: [{ name: "acme close", summary: "Close", remote: true, run: () => ({ closed: true }) }],
      ui: {
        displayName: "Acme Agent",
        markSvg: '<svg viewBox="0 0 16 16"><circle cx="8" cy="8" r="6"/></svg>',
        tags: [{ key: "acme.team", label: "Team", tone: "info" }],
        links: [{ label: "Open Page", tag: "acme.page_url", urlTemplate: "https://pages.example.com/{acme.page_url}" }],
        parentTag: "sbx.parent",
        actions: [{ command: "acme close", label: "Close", confirm: true, scope: "tree", tone: "danger" }],
      },
    }\n`,
  )
  const file = join(dir, "config.toml")
  writeFileSync(
    file,
    `default_profile = "p"
[profiles.p]
provider = "modal"
[profiles.p.modal]
profile = "team"
[profiles.p.ssh]
enabled = true
[profiles.p.plugins.acme]
source = ${JSON.stringify(plugDir)}
`,
  )
  await preloadTomlPlugins(file)
  const root = tomlRoot(file)
  const served = serve({ root, host: "127.0.0.1", port: 0, say: () => {}, wakeEveryMs: 0, dashboardSnapshotMs: 0, dashboardDb: ":memory:", trackingReader: null })
  try {
    const res = await fetch(`http://127.0.0.1:${served.server.port}/v1/marks.json`)
    expect(res.status).toBe(200)
    const body = (await res.json()) as { marks: Record<string, unknown>; images: Record<string, string>; plugins: Record<string, any> }
    expect(body.marks.codex).toBeDefined()
    expect(body.marks.tags).toBeDefined()
    expect(body.plugins["acme-agent"]).toEqual({
      displayName: "Acme Agent",
      markSvg: '<svg viewBox="0 0 16 16"><circle cx="8" cy="8" r="6"/></svg>',
      tags: [{ key: "acme.team", label: "Team", tone: "info" }],
      links: [{ label: "Open Page", tag: "acme.page_url", urlTemplate: "https://pages.example.com/{acme.page_url}" }],
      parentTag: "sbx.parent",
      actions: [{ command: "external acme close", label: "Close", confirm: true, scope: "tree", tone: "danger" }],
    })
  } finally {
    served.stop()
  }
})

describe("config [tags] dashboard resolution, precedence, and API edits", () => {
  test("validates [tags] in TOML and rootFromInput", () => {
    const dir = mkdtempSync(join(TMP, "team-val-"))
    const badTomlType = join(dir, "bad-type.toml")
    writeFileSync(badTomlType, '[profiles.p.modal]\nprofile = "m"\n[profiles.p.ssh]\nenabled = true\n[profiles.p.tags]\nteam = 123\n')
    expect(() => tomlRoot(badTomlType).profile("p")).toThrow("must be a string")

    const badTomlTable = join(dir, "bad-table.toml")
    writeFileSync(badTomlTable, '[profiles.p.modal]\nprofile = "m"\n[profiles.p.ssh]\nenabled = true\n[profiles.p.tags]\nacme.team = "infra"\n')
    expect(() => tomlRoot(badTomlTable).profile("p")).toThrow("quote dotted tag keys in TOML")

    const badTomlCtrl = join(dir, "bad-ctrl.toml")
    writeFileSync(badTomlCtrl, '[profiles.p.modal]\nprofile = "m"\n[profiles.p.ssh]\nenabled = true\n[profiles.p.tags]\nteam = "a\\nb"\n')
    expect(() => tomlRoot(badTomlCtrl).profile("p")).toThrow("one line of text")

    const badTomlReserved = join(dir, "bad-reserved.toml")
    writeFileSync(badTomlReserved, '[profiles.p.modal]\nprofile = "m"\n[profiles.p.ssh]\nenabled = true\n[profiles.p.tags]\n"sbx.parent" = "root"\n')
    expect(() => tomlRoot(badTomlReserved).profile("p")).toThrow("reserved by sbx")

    expect(() =>
      rootFromInput(join(dir, "bad-code-type.ts"), {
        profiles: { p: { provider: fakeProvider().definition, tags: { team: 123 as unknown as string } } },
      }).profile("p"),
    ).toThrow("must be a string")

    expect(() =>
      rootFromInput(join(dir, "bad-code-ctrl.ts"), {
        profiles: { p: { provider: fakeProvider().definition, tags: { team: "a\nb" } } },
      }).profile("p"),
    ).toThrow("one line of text")

    expect(() =>
      rootFromInput(join(dir, "bad-code-reserved.ts"), {
        profiles: { p: { provider: fakeProvider().definition, tags: { "sbx.depth": "1" } } },
      }).profile("p"),
    ).toThrow("reserved by sbx")
  })

  test("resolves [tags] defaults, precedence, live updates, PATCH /v1/profiles, and mergeSandboxes tag backfill", async () => {
    const dir = mkdtempSync(join(TMP, "team-prec-"))
    const state = fileState({ path: join(dir, "state") })
    const makeRecord = (name: string, profile: string, tags?: Record<string, string>) =>
      state.put(
        `sandbox/${profile}/${name}`,
        JSON.stringify({
          v: 1,
          by: "ada",
          at: 1765001000,
          sandbox: sampleSandbox({
            name,
            profile,
            plugins: { core: { provider: "fake", ...(tags ? { tags } : {}) } },
          }),
        }),
      )
    await Promise.all([
      makeRecord("box-inherited", "inherited"),
      makeRecord("box-override", "overridden", { cost_center: "own-99" }),
      makeRecord("box-cleared", "cleared"),
      makeRecord("box-tagged", "inherited", { team: "ml" }),
    ])

    // 1. Unset everywhere -> team is null, facets.teams empty, distinctTeams 0, HTML hides team card
    const unsetFile = join(dir, "unset.toml")
    writeFileSync(
      unsetFile,
      `default_profile = "inherited"
[defaults.state]
provider = "file"
path = ${JSON.stringify(join(dir, "state"))}
[defaults.ssh]
enabled = true
[defaults.modal]
profile = "m"
[profiles.inherited]
[profiles.overridden]
[profiles.cleared]
`,
    )
    const beforeEnv = process.env.SBX_DASHBOARD_TEAM
    delete process.env.SBX_DASHBOARD_TEAM
    try {
      const unsetServed = serve({
        root: tomlRoot(unsetFile),
        host: "127.0.0.1",
        port: 0,
        say: () => {},
        wakeEveryMs: 0,
        catalog: null,
        dashboard: true,
        dashboardDb: ":memory:",
        dashboardSnapshotMs: 0,
        trackingReader: null,
      })
      try {
        const base = `http://127.0.0.1:${unsetServed.server.port}`
        const html = await (await fetch(`${base}/dashboard`)).text()
        expect(html).toContain('<div class="charts-grid no-team">')
        expect(html).toContain('<div class="card hidden" id="card-team">')

        const data = (await (await fetch(`${base}/v1/dashboard/sandboxes`)).json()) as {
          sandboxes: MonitoredSandbox[]
          facets: { teams: string[] }
          summary: { distinctTeams: number }
        }
        const byName = Object.fromEntries(data.sandboxes.map((s) => [s.name, s.team]))
        expect(byName).toEqual({
          "box-inherited": null,
          "box-override": null,
          "box-cleared": null,
          "box-tagged": "ml",
        })
        expect(data.facets.teams).toEqual(["ml"])
        expect(data.summary.distinctTeams).toBe(1)
      } finally {
        unsetServed.stop()
      }

      // 2. SBX_DASHBOARD_TEAM applies when unset in config
      process.env.SBX_DASHBOARD_TEAM = "platform"
      const envServed = serve({
        root: tomlRoot(unsetFile),
        host: "127.0.0.1",
        port: 0,
        say: () => {},
        wakeEveryMs: 0,
        catalog: null,
        dashboard: true,
        dashboardDb: ":memory:",
        dashboardSnapshotMs: 0,
        trackingReader: null,
      })
      try {
        const base = `http://127.0.0.1:${envServed.server.port}`
        const data = (await (await fetch(`${base}/v1/dashboard/sandboxes`)).json()) as { sandboxes: MonitoredSandbox[] }
        const byName = Object.fromEntries(data.sandboxes.map((s) => [s.name, s.team]))
        expect(byName).toEqual({
          "box-inherited": "platform",
          "box-override": "platform",
          "box-cleared": "platform",
          "box-tagged": "ml",
        })
      } finally {
        envServed.stop()
      }

      // 3. [defaults.tags], [profiles.X.tags], "" clearing, live team settings, and PATCH /v1/profiles
      delete process.env.SBX_DASHBOARD_TEAM
      const cfgFile = join(dir, "configured.toml")
      writeFileSync(
        cfgFile,
        `default_profile = "inherited"
[defaults.state]
provider = "file"
path = ${JSON.stringify(join(dir, "state"))}
[defaults.ssh]
enabled = true
[defaults.modal]
profile = "m"
[defaults.tags]
team = "core"
env = "prod"
cost_center = "cc-0"
"acme.team" = "base"
[profiles.inherited]
[profiles.overridden.tags]
team = "infra"
"acme.team" = "override"
[profiles.cleared.tags]
team = ""
`,
      )
      const cfgServed = serve({
        root: tomlRoot(cfgFile),
        host: "127.0.0.1",
        port: 0,
        say: () => {},
        wakeEveryMs: 0,
        catalog: null,
        dashboard: true,
        dashboardDb: ":memory:",
        dashboardSnapshotMs: 0,
        dashboardTeam: "fallback-env",
        trackingReader: null,
      })
      try {
        const base = `http://127.0.0.1:${cfgServed.server.port}`
        const initial = (await (await fetch(`${base}/v1/dashboard/sandboxes`)).json()) as { sandboxes: MonitoredSandbox[] }
        const initialByName = Object.fromEntries(initial.sandboxes.map((s) => [s.name, s]))
        expect(Object.fromEntries(initial.sandboxes.map((s) => [s.name, s.team]))).toEqual({
          "box-inherited": "core",
          "box-override": "infra",
          "box-cleared": "fallback-env",
          "box-tagged": "ml",
        })
        expect(initialByName["box-override"]!.tags).toEqual({
          "acme.team": "override",
          cost_center: "own-99",
          env: "prod",
          team: "infra",
        })
        expect(initialByName["box-cleared"]!.tags).toEqual({
          "acme.team": "base",
          cost_center: "cc-0",
          env: "prod",
        })

      } finally {
        cfgServed.stop()
      }

      // Verify team = "" clears [defaults.tags] team to null when SBX_DASHBOARD_TEAM is unset
      const clearedServed = serve({
        root: tomlRoot(cfgFile),
        host: "127.0.0.1",
        port: 0,
        say: () => {},
        wakeEveryMs: 0,
        catalog: null,
        dashboard: true,
        dashboardDb: ":memory:",
        dashboardSnapshotMs: 0,
        trackingReader: null,
      })
      try {
        const base = `http://127.0.0.1:${clearedServed.server.port}`
        const data = (await (await fetch(`${base}/v1/dashboard/sandboxes`)).json()) as { sandboxes: MonitoredSandbox[] }
        expect(Object.fromEntries(data.sandboxes.map((s) => [s.name, s.team]))["box-cleared"]).toBeNull()
      } finally {
        clearedServed.stop()
      }

      // Verify mergeSandboxes backfills missing tags from sbx-state onto deduplicated sbx-tracking items
      const tracking = normalizeTrackingItem({
        sandbox_id: "trk-1",
        name: "box-dup",
        type: "dev",
        owner: "ada",
        status: "running",
        tags: { team: "trk-team" },
      })!
      const stateDup = normalizeSandbox(sampleSandbox({ name: "box-dup" }), {
        defaultTags: { team: "state-team", env: "prod", project: "web" },
      })
      const merged = mergeSandboxes([tracking], [stateDup])
      expect(merged).toHaveLength(1)
      expect(merged[0]!.tags).toEqual({ env: "prod", project: "web", team: "trk-team" })
    } finally {
      if (beforeEnv === undefined) delete process.env.SBX_DASHBOARD_TEAM
      else process.env.SBX_DASHBOARD_TEAM = beforeEnv
    }
  })

  test("authenticated admin PATCH /v1/profiles updates [tags] in state and reflects in dashboard and GET /v1/profiles", async () => {
    const dir = mkdtempSync(join(TMP, "team-auth-patch-"))
    const state = fileState({ path: join(dir, "state") })
    await state.put(
      "sandbox/overridden/box-override",
      JSON.stringify({
        v: 1,
        by: "ada",
        at: 1765001000,
        sandbox: sampleSandbox({ name: "box-override", profile: "overridden", plugins: { core: { provider: "fake" } } }),
      }),
    )
    const authCfgFile = join(dir, "auth-config.toml")
    writeFileSync(
      authCfgFile,
      `default_profile = "overridden"
[defaults.state]
provider = "file"
path = ${JSON.stringify(join(dir, "state"))}
[defaults.ssh]
enabled = true
[defaults.modal]
profile = "m"
[defaults.auth]
provider = "oidc"
issuer = ${JSON.stringify(issuerOrigin)}
client_id = "sbx-cli"
[defaults.tags]
team = "core"
`,
    )
    await keepPeople(join(dir, "state"), peopleOf({ ada: { admin: true } }))
    await keepProfile(join(dir, "state"), "overridden", {})
    const served = serve({
      root: tomlRoot(authCfgFile),
      host: "127.0.0.1",
      port: 0,
      say: () => {},
      wakeEveryMs: 0,
      freshMs: 0,
      dashboard: true,
      dashboardDb: ":memory:",
      dashboardSnapshotMs: 0,
      trackingReader: null,
    })
    try {
      const base = `http://127.0.0.1:${served.server.port}`
      const token = await makeToken("sbx-cli", "ada@example.com")
      const headers = { authorization: `Bearer ${token}`, "content-type": "application/json" }

      const patchSet = await fetch(`${base}/v1/profiles/overridden`, {
        method: "PATCH",
        headers,
        body: JSON.stringify({ set: { "tags.owner_group": "platform", "tags.acme.tier": "1" } }),
      })
      expect(patchSet.status).toBe(200)

      const getProf = (await (await fetch(`${base}/v1/profiles/overridden`, { headers })).json()) as {
        admin: boolean
        sections: Array<{ name: string; entries: Array<{ setting: string; value: unknown; scope?: string | null; about?: string; unknown?: boolean }> }>
      }
      expect(getProf.admin).toBe(true)
      const tagsSection = getProf.sections.find((s) => s.name === "tags")!
      const ownerEntry = tagsSection.entries.find((e) => e.setting === "tags.owner_group")!
      expect(ownerEntry.value).toBe("platform")
      expect(ownerEntry.scope).toBe("profile")
      expect(ownerEntry.unknown).toBeUndefined()
      expect(ownerEntry.about).toContain("default tag")
      const dottedEntry = tagsSection.entries.find((e) => e.setting === "tags.acme.tier")!
      expect(dottedEntry.value).toBe("1")
      expect(dottedEntry.scope).toBe("profile")
      expect(dottedEntry.about).toContain("default tag")

      const dash1 = (await (await fetch(`${base}/v1/dashboard/sandboxes`, { headers })).json()) as { sandboxes: MonitoredSandbox[] }
      expect(dash1.sandboxes.find((s) => s.name === "box-override")!.tags).toEqual({
        "acme.tier": "1",
        owner_group: "platform",
        team: "core",
      })

      const patchUnset = await fetch(`${base}/v1/profiles/overridden`, {
        method: "PATCH",
        headers,
        body: JSON.stringify({ unset: ["tags.owner_group"] }),
      })
      expect(patchUnset.status).toBe(200)

      const dash2 = (await (await fetch(`${base}/v1/dashboard/sandboxes`, { headers })).json()) as { sandboxes: MonitoredSandbox[] }
      expect(dash2.sandboxes.find((s) => s.name === "box-override")!.tags).toEqual({
        "acme.tier": "1",
        team: "core",
      })

      const patchBad = await fetch(`${base}/v1/profiles/overridden`, {
        method: "PATCH",
        headers,
        body: JSON.stringify({ set: { "tags.bad_num": 123 } }),
      })
      expect(patchBad.status).toBe(400)
    } finally {
      served.stop()
    }
  })
})
