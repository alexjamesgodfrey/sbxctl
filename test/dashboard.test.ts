/**
 * Control-plane dashboard API (`/v1/dashboard/*`), optional DynamoDB tracking integration,
 * 15-minute SQLite history store, read-only dashboard token isolation, and `sbx serve --dashboard`
 * (`/dashboard` UI + browser OIDC sign-in).
 */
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
    const auth = oidc({ issuer: issuerOrigin, clientId: "sbx-cli", allow: ["ada@example.com"], admins: ["ada@example.com"] })
    const gatewayAuth = oidc({ issuer: issuerOrigin, clientId: "sbx-web", allow: ["ada@example.com"], admins: ["ada@example.com"] })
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
      const r1 = await fetch(`${base}/dashboard?range=24h`, { headers: { host: DOMAIN }, redirect: "manual" })
      expect(r1.status).toBe(200)
      const locked = await r1.text()
      expect(locked).toContain(`OpenID Connect</strong><small>${issuerOrigin}</small>`)
      expect(locked).not.toContain("dashboard-context")
      expect(locked).not.toContain("ada@example.com")
      const startLoc = new URL(locked.match(/data-redirect="([^"]+)"/)![1]!)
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

      // Sign-out clears the session cookie
      const signOut = await fetch(`${base}/dashboard/sign-out`, { headers: { host: DOMAIN, cookie: sessionCookie } })
      expect(signOut.status).toBe(200)
      expect(signOut.headers.get("set-cookie")).toContain(`${SESSION_COOKIE}=;`)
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
allow = ["ada@example.com"]
admins = ["someone@example.com"]
[profiles.open.sandbox]
repo = "org/app"
repos = ["org/design#next"]
[profiles.other.auth]
allow = ["someone@example.com"]
`)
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
    expect((await send("/workspace/v1/profiles/other")).status).toBe(401)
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
        { label: "Valid", tag: "url", urlTemplate: "https://spandrelresearch.com/p/{id}" },
      ],
      actions: [
        { command: "local-only", label: "Local Action" },
        { command: "remote-ok", label: "Close Agent", confirm: true, scope: "tree", tone: "danger" },
      ],
    },
  })
  expect(dirty?.markSvg).toBeUndefined()
  expect(dirty?.links).toEqual([{ label: "Valid", tag: "url", urlTemplate: "https://spandrelresearch.com/p/{id}" }])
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
    expect(body.plugins["acme-agent"]).toEqual({
      displayName: "Acme Agent",
      markSvg: '<svg viewBox="0 0 16 16"><circle cx="8" cy="8" r="6"/></svg>',
      tags: [{ key: "acme.team", label: "Team", tone: "info" }],
      links: [{ label: "Open Page", tag: "acme.page_url", urlTemplate: "https://pages.example.com/{acme.page_url}" }],
      parentTag: "sbx.parent",
      actions: [{ command: "acme close", label: "Close", confirm: true, scope: "tree", tone: "danger" }],
    })
  } finally {
    served.stop()
  }
})
