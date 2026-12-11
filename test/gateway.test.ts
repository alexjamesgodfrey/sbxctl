/**
 * The gateway (control/gateway.ts): published ports in the browser, served by the control plane
 * to the profile's people. What it decides without a network, then a request's whole way through
 * with the issuer, the sandbox and its app stood in for.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { spawn, spawnSync } from "node:child_process"
import { mkdirSync, mkdtempSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs"
import { connect } from "node:net"
import { tmpdir } from "node:os"
import { join } from "node:path"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-gateway-test-")))
process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")
afterAll(() => rmSync(TMP, { recursive: true, force: true }))

import type { Identity } from "../src/core/auth.ts"
import type { ProfileConfig, Root } from "../src/core/config.ts"
import type { PublishedPort } from "../src/core/plugin.ts"
import { sandboxReport, sandboxReportOf } from "../src/core/report.ts"
import type { Sandbox } from "../src/core/state.ts"
import { tomlRoot } from "../src/core/toml.ts"
import {
  cookies,
  downstreamHeaders,
  enteredPath,
  gateway,
  gatewayKey,
  gatewayUrls,
  hostTarget,
  labelCandidates,
  rewriteLocation,
  safeTo,
  sessionOf,
  sign,
  unsign,
  upstreamHeaders,
  type GatewayDeps,
} from "../src/control/gateway.ts"
import { forwardedPorts, forwardSecret, GATEWAY_FORWARD_PORT } from "../src/plugins/gateway/index.ts"

const DOMAIN = "sbx.example.com"
const KEY = Buffer.alloc(32, 7)

describe("what the gateway decides by itself", () => {
  test("a host is the control plane, a sandbox's label, or not the gateway's", () => {
    expect(hostTarget(DOMAIN, DOMAIN)).toEqual({ control: true })
    expect(hostTarget(`api.${DOMAIN}`, DOMAIN)).toEqual({ label: "api" })
    expect(hostTarget(`api--docs.${DOMAIN}`, DOMAIN)).toEqual({ label: "api--docs" })
    expect(hostTarget(`a.b.${DOMAIN}`, DOMAIN)).toBeNull()
    expect(hostTarget(`evil${DOMAIN}`, DOMAIN)).toBeNull()
    expect(hostTarget("example.com", DOMAIN)).toBeNull()
  })

  test("a label is a sandbox, or a sandbox and a port", () => {
    expect(labelCandidates("api")).toEqual([{ sandbox: "api" }])
    expect(labelCandidates("api--docs")).toEqual([{ sandbox: "api--docs" }, { sandbox: "api", port: "docs" }])
    expect(labelCandidates("a--b--c")).toEqual([{ sandbox: "a--b--c" }, { sandbox: "a--b", port: "c" }])
  })

  test("the first port is at the sandbox's own name, the others beside it", () => {
    const ports: PublishedPort[] = [{ name: "web", port: 3000 }, { name: "api", port: 8080 }]
    expect(gatewayUrls({ domain: DOMAIN }, "app", ports)).toEqual([
      { name: "web", url: `https://app.${DOMAIN}` },
      { name: "api", url: `https://app--api.${DOMAIN}` },
    ])
  })

  test("sandboxReport includes gateway URLs for awake or asleep sandboxes when the profile publishes ports, and omits them otherwise", () => {
    const baseSandbox = (overrides: Partial<Sandbox> = {}): Sandbox => ({
      name: "app",
      profile: "s3dev",
      repo: "https://github.com/acme/repo",
      branch: null,
      workdir: "/work/repo",
      status: "asleep",
      instanceId: null,
      snapshotId: "snap-1",
      snapshotHistory: ["snap-1"],
      createdAt: 1_700_000_000,
      wokeAt: null,
      sleptAt: 1_700_000_100,
      plugins: {},
      kind: "dev",
      owner: "alex",
      rev: 1,
      ...overrides,
    })
    const withGateway = {
      gateway: { domain: "dev.example.com", clientId: "sbx-control" },
      settings: {
        ports: [{ name: "web", port: 5733 }, { name: "admin", port: 8080 }],
        preview: { ports: [{ name: "preview", port: 4000 }] },
      },
    } as unknown as ProfileConfig
    const withoutPorts = {
      gateway: { domain: "dev.example.com", clientId: "sbx-control" },
      settings: { ports: [], preview: {} },
    } as unknown as ProfileConfig

    expect(sandboxReport(baseSandbox(), withGateway).gateway).toEqual([
      { name: "web", url: "https://app.dev.example.com" },
      { name: "admin", url: "https://app--admin.dev.example.com" },
    ])
    expect(sandboxReport(baseSandbox({ kind: "preview" }), withGateway).gateway).toEqual([
      { name: "preview", url: "https://app.dev.example.com" },
    ])
    expect("gateway" in sandboxReport(baseSandbox(), withoutPorts)).toBe(false)
    expect("gateway" in sandboxReport(baseSandbox())).toBe(false)

    let lookups = 0
    const root = {
      names: ["s3dev"],
      defaultProfile: "s3dev",
      profile: (name: string) => {
        lookups++
        if (name === "s3dev") return withGateway
        throw new Error(`unknown profile ${name}`)
      },
    } as unknown as Root
    const reportOf = sandboxReportOf(root)
    expect(reportOf(baseSandbox({ name: "one" })).gateway).toEqual([
      { name: "web", url: "https://one.dev.example.com" },
      { name: "admin", url: "https://one--admin.dev.example.com" },
    ])
    expect(reportOf(baseSandbox({ name: "two" })).gateway).toEqual([
      { name: "web", url: "https://two.dev.example.com" },
      { name: "admin", url: "https://two--admin.dev.example.com" },
    ])
    // Profile is resolved once and cached across sandboxes; unknown profiles degrade cleanly.
    expect(lookups).toBe(1)
    expect("gateway" in reportOf(baseSandbox({ name: "orphan", profile: "gone" }))).toBe(false)
  })

  test("a sign-in sends a browser on only to a sandbox under the domain", () => {
    expect(safeTo(`https://app.${DOMAIN}/x?y=1`, DOMAIN)?.toString()).toBe(`https://app.${DOMAIN}/x?y=1`)
    for (const bad of [`http://app.${DOMAIN}/`, `https://${DOMAIN}/`, "https://evil.com/", `https://evil.com/?https://app.${DOMAIN}`, `https://u:p@app.${DOMAIN}/`, `https://app.${DOMAIN}:8443/`, "not a url", null]) {
      expect(safeTo(bad, DOMAIN)).toBeNull()
    }
  })

  test("a signed value comes back only unchanged and with the same key", () => {
    const signed = sign(KEY, { p: "ada", h: "x", x: 10 })
    expect(unsign(KEY, signed)).toEqual({ p: "ada", h: "x", x: 10 })
    expect(unsign(Buffer.alloc(32, 8), signed)).toBeNull()
    const [body, mac] = signed.split(".")
    expect(unsign(KEY, `${Buffer.from(JSON.stringify({ p: "eve", h: "x", x: 10 })).toString("base64url")}.${mac}`)).toBeNull()
    expect(unsign(KEY, body)).toBeNull()
    expect(unsign(KEY, undefined)).toBeNull()
  })

  test("a session is for one host, until it ends", () => {
    const session = sign(KEY, { p: "ada", a: false, h: `app.${DOMAIN}`, x: 1000 })
    expect(sessionOf(KEY, session, `app.${DOMAIN}`, 999)?.p).toBe("ada")
    expect(sessionOf(KEY, session, `other.${DOMAIN}`, 999)).toBeNull()
    expect(sessionOf(KEY, session, `app.${DOMAIN}`, 1000)).toBeNull()
  })

  test("its key is made once and kept where only this account reads it", () => {
    const path = join(TMP, "state", "gateway.key")
    const made = gatewayKey(path)
    expect(made.length).toBe(32)
    expect(statSync(path).mode & 0o777).toBe(0o600)
    expect(gatewayKey(path).equals(made)).toBe(true)
  })

  test("the app is sent the request as if it were opened on its loopback", () => {
    const own = `https://app.${DOMAIN}`
    const sent = upstreamHeaders(
      new Headers({
        host: `app.${DOMAIN}`,
        origin: own,
        referer: `${own}/page?a=1`,
        cookie: "__Host-sbx-session=secret; theirs=1; __Host-sbx-entered=e",
        authorization: "Bearer someone-elses",
        "x-verified-user-data": '{"user":"root"}',
        "x-forwarded-for": "1.2.3.4",
        "x-forwarded-host": "evil",
        "cloudfront-viewer-country": "US",
        "x-sbx-user": '{"person":"root"}',
        "x-sbx-gateway": "guessed",
        accept: "text/html",
        "accept-encoding": "gzip",
      }),
      own,
      5733,
    )
    if ("refused" in sent) throw new Error(sent.refused)
    // Host is the way in's own (the provider's proxy routes by it); the forwarder sets the app's.
    expect(sent.get("host")).toBeNull()
    expect(sent.get("origin")).toBe("http://127.0.0.1:5733")
    expect(sent.get("referer")).toBe("http://127.0.0.1:5733/page?a=1")
    expect(sent.get("cookie")).toBe("theirs=1")
    for (const gone of ["authorization", "x-verified-user-data", "x-forwarded-for", "x-forwarded-host", "cloudfront-viewer-country", "x-sbx-user", "x-sbx-gateway"]) expect(sent.get(gone)).toBeNull()
    expect(sent.get("accept")).toBe("text/html")
    expect(sent.get("accept-encoding")).toBe("gzip")
    const onlyOurs = upstreamHeaders(new Headers({ cookie: "__Host-sbx-session=secret" }), own, 5733)
    expect("refused" in onlyOurs ? "refused" : onlyOurs.get("cookie")).toBeNull()
  })

  test("a request from any other origin is refused: another sandbox's page may not drive this one", () => {
    const sent = upstreamHeaders(new Headers({ origin: `https://other.${DOMAIN}` }), `https://app.${DOMAIN}`, 5733)
    expect("refused" in sent && sent.refused).toContain(`https://other.${DOMAIN}`)
    const none = upstreamHeaders(new Headers({}), `https://app.${DOMAIN}`, 5733)
    expect("refused" in none).toBe(false)
  })

  test("another site's page may open this one, but not fetch from it without an Origin", () => {
    const own = `https://app.${DOMAIN}`
    const from = (site: string, mode: string, dest: string) => upstreamHeaders(new Headers({ "sec-fetch-site": site, "sec-fetch-mode": mode, "sec-fetch-dest": dest }), own, 5733)
    expect("refused" in from("same-site", "no-cors", "image")).toBe(true)
    expect("refused" in from("cross-site", "no-cors", "script")).toBe(true)
    expect("refused" in from("same-site", "navigate", "iframe")).toBe(true)
    expect("refused" in from("same-site", "navigate", "document")).toBe(false)
    expect("refused" in from("cross-site", "navigate", "document")).toBe(false)
    expect("refused" in from("same-origin", "cors", "empty")).toBe(false)
    expect("refused" in from("none", "navigate", "document")).toBe(false)
  })

  test("the app's redirects to its loopback come back to the gateway's address", () => {
    const own = `https://app.${DOMAIN}`
    expect(rewriteLocation("http://127.0.0.1:5733/pair#t=1", own, [5733])).toBe(`${own}/pair#t=1`)
    expect(rewriteLocation("http://localhost:5733", own, [5733])).toBe(own)
    expect(rewriteLocation("http://127.0.0.1:57330/x", own, [5733])).toBe("http://127.0.0.1:57330/x")
    expect(rewriteLocation("/relative", own, [5733])).toBe("/relative")
    expect(rewriteLocation("https://elsewhere.com/", own, [5733])).toBe("https://elsewhere.com/")
    const back = downstreamHeaders(new Headers([["location", "http://127.0.0.1:8000/x"], ["set-cookie", "a=1"], ["set-cookie", "b=2; Domain=.spandrelresearch.com; Path=/"], ["connection", "close"], ["content-type", "text/html"]]), own, [8000, 8080])
    expect(back.get("location")).toBe(`${own}/x`)
    expect(back.getSetCookie()).toEqual(["a=1", "b=2; Path=/"])
    expect(back.get("connection")).toBeNull()
    expect(back.get("content-type")).toBe("text/html")
  })

  test("enter's last address is where the browser goes, as a path", () => {
    expect(enteredPath("Issued.\nPair URL: http://127.0.0.1:5733/pair#token=ABC\n")).toBe("/pair#token=ABC")
    expect(enteredPath("first https://a.example/one then http://127.0.0.1:1/two?x=1")).toBe("/two?x=1")
    expect(enteredPath("nothing here")).toBeNull()
  })

  test("cookies are read by name", () => {
    expect([...cookies("a=1; b=x=y;  c=3")]).toEqual([["a", "1"], ["b", "x=y"], ["c", "3"]])
    expect(cookies(null).size).toBe(0)
  })

  test("the forwarder in the sandbox is told each port it serves itself, and the secret is the sandbox's", () => {
    expect(forwardedPorts([{ port: 5733 }, { port: 8080, local: 8000 }, { port: 9000, serve: false }])).toBe("5733:5733 8080:8000")
    // In exe.dev's directly proxied ports, so that no port of a VM has to be shared.
    expect(GATEWAY_FORWARD_PORT).toBeGreaterThanOrEqual(3000)
    expect(GATEWAY_FORWARD_PORT).toBeLessThanOrEqual(9999)
    expect(forwardSecret({ gateway: { secret: "s".repeat(43) } })).toBe("s".repeat(43))
    expect(forwardSecret({ gateway: { secret: "short" } })).toBeUndefined()
    expect(forwardSecret({})).toBeUndefined()
  })
})

describe("[gateway] in config.toml", () => {
  let files = 0
  const root = (text: string) => {
    const dir = join(TMP, `toml-${++files}`)
    mkdirSync(dir, { recursive: true })
    const path = join(dir, "config.toml")
    writeFileSync(path, text)
    return tomlRoot(path)
  }
  const base = '[profiles.team.ssh]\nenabled = true\n[profiles.team.modal]\nprofile = "m"\n[profiles.team.auth]\nprovider = "oidc"\nissuer = "https://auth.example.com"\nclient_id = "sbx-cli"\nallow = ["ada@example.com"]\n'

  test("it is off unless a profile turns it on, and then needs a domain and a client", () => {
    const off = root(base).profile("team")
    expect(off.gateway).toBeUndefined()
    expect(off.plugins.some((plugin) => plugin.id === "gateway")).toBe(false)
    const on = root(`${base}[profiles.team.gateway]\nenabled = true\ndomain = "SBX.example.com."\nclient_id = "sbx-control"\n[profiles.team.sandbox]\nports = [{ name = "web", port = 5733, enter = "echo http://127.0.0.1:5733/pair" }]\n`).profile("team")
    expect(on.gateway?.domain).toBe(DOMAIN)
    expect(on.gateway?.clientId).toBe("sbx-control")
    expect(on.gateway?.auth?.signIn().clientId).toBe("sbx-control")
    expect(on.plugins.some((plugin) => plugin.id === "gateway")).toBe(true)
    expect(on.settings.ports[0]?.enter).toBe("echo http://127.0.0.1:5733/pair")
    expect(() => root(`${base}[profiles.team.gateway]\nenabled = true\n`).profile("team")).toThrow(/domain/)
    expect(() => root(`${base}[profiles.team.gateway]\nenabled = true\ndomain = "sbx.example.com"\nclient_id = "c"\n[profiles.team.sandbox]\nports = [{ name = "web", port = 9933 }]\n`).profile("team")).toThrow(/9933/)
  })

  test("a profile with no control plane takes it without a domain, and does nothing with it", () => {
    const local = root('[profiles.solo.ssh]\nenabled = true\n[profiles.solo.modal]\nprofile = "m"\n[profiles.solo.gateway]\nenabled = true\n').profile("solo")
    expect(local.gateway).toBeUndefined()
    const plugin = local.plugins.find((one) => one.id === "gateway")!
    expect(plugin.guest!({} as never)).toEqual({})
  })
})

// ---------------------------------------------------------------- a request's whole way

const ISSUER = "https://auth.example.com"
const ada: Identity = { subject: "s-ada", email: "ada@example.com", person: "ada", admin: false }
const SECRET = "f".repeat(43)

const idToken = (claims: Record<string, unknown>) => `e30.${Buffer.from(JSON.stringify(claims)).toString("base64url")}.sig`

interface WorldOptions {
  status?: Sandbox["status"]
  enter?: string
  /** The way in: one this process holds (Nitro's port-forward), or none to be had. */
  held?: boolean
  noWay?: string
  /** What the provider's proxy says to the forwarder's probe: the forwarder's answer by default. */
  probe?: () => Response
  /** What comes back for the app's request. */
  app?: () => Response
}

const world = (options: WorldOptions = {}) => {
  const port: PublishedPort = { name: "web", port: 5733, ...(options.enter ? { enter: options.enter } : {}) }
  const profile = {
    name: "team",
    settings: { ports: [port], preview: {} },
    gateway: {
      domain: DOMAIN,
      clientId: "sbx-control",
      auth: {
        kind: "auth",
        name: "oidc",
        description: "",
        signIn: () => ({ kind: "oidc", issuer: ISSUER, clientId: "sbx-control", scopes: [] }),
        verify: async (token: string) => {
          if (!token.startsWith("e30.")) throw new Error("not signed by the issuer")
          return ada
        },
      },
    },
  } as unknown as ProfileConfig
  let sandbox = { name: "app", profile: "team", status: options.status ?? "awake", instanceId: "i-1", createdAt: 1, workdir: "/work/app", kind: "dev", plugins: { core: { provider: "modal" }, gateway: { secret: SECRET } } } as unknown as Sandbox
  const ran: string[][] = []
  const ways: number[] = []
  const upstream: Array<{ url: string; headers: Headers; method: string; body?: unknown }> = []
  const probes: Headers[] = []
  const fetches = async (url: string, init?: RequestInit): Promise<Response> => {
    if (url === `${ISSUER}/.well-known/openid-configuration`) return Response.json({ issuer: ISSUER, jwks_uri: `${ISSUER}/jwks`, authorization_endpoint: `${ISSUER}/authorize`, token_endpoint: `${ISSUER}/token` })
    if (url === `${ISSUER}/token`) {
      const form = new URLSearchParams(String(init?.body))
      expect(form.get("client_id")).toBe("sbx-control")
      expect(form.get("redirect_uri")).toBe(`https://${DOMAIN}/v1/auth/callback`)
      expect(form.get("code_verifier")?.length).toBeGreaterThan(40)
      return Response.json({ id_token: idToken({ nonce: nonceSeen }) })
    }
    if (url === "https://way-in.example/__sbx/forwarder") {
      probes.push(new Headers(init?.headers))
      return options.probe ? options.probe() : new Response(null, { status: 204, headers: { "x-sbx-forwarder": "ok" } })
    }
    if (url.startsWith("https://way-in.example")) {
      upstream.push({ url, headers: new Headers(init?.headers), method: init?.method ?? "GET", body: init?.body })
      return options.app ? options.app() : new Response("hello from the app", { status: 200, headers: { "content-type": "text/plain", location: "http://127.0.0.1:5733/next" } })
    }
    throw new Error(`unexpected fetch ${url}`)
  }
  let nonceSeen = ""
  const deps: GatewayDeps = {
    profiles: async () => [profile],
    sandboxes: async () => [sandbox],
    runAs: async (_profile, identity, argv) => {
      ran.push([identity.person, ...argv])
      if (argv[0] === "up") sandbox = { ...sandbox, status: "awake" }
      return { exit: 0, stdout: argv[0] === "run" ? "Pair URL: http://127.0.0.1:5733/pair#token=XYZ\n" : "{}", stderr: "" }
    },
    wayIn: async (_profile, _identity, request) => {
      ways.push(request.port)
      if (options.noWay) throw new Error(options.noWay)
      return { url: "https://way-in.example", token: options.held ? "port-forward" : "modal-token", ...(options.held ? { held: true } : {}) }
    },
    keyPath: join(TMP, "state", `key-${Math.random()}`),
    say: () => undefined,
    fetch: fetches,
  }
  const gate = gateway(deps)
  const ask = (url: string, init: { cookie?: string; accept?: string; origin?: string; method?: string; headers?: Record<string, string>; body?: string } = {}) => {
    const parsed = new URL(url)
    const headers = new Headers({ host: parsed.host, accept: init.accept ?? "text/html", ...init.headers })
    if (init.cookie) headers.set("cookie", init.cookie)
    if (init.origin) headers.set("origin", init.origin)
    return gate.handle(new Request(url, { headers, method: init.method ?? "GET", ...(init.body !== undefined ? { body: init.body } : {}) }), () => false)
  }
  const signIn = async (host = `app.${DOMAIN}`): Promise<string> => {
    const first = (await ask(`https://${host}/some/page?x=1`)) as Response
    expect(first.status).toBe(302)
    const start = new URL(first.headers.get("location")!)
    expect(`${start.origin}${start.pathname}`).toBe(`https://${DOMAIN}/v1/auth/start`)
    expect(start.searchParams.get("to")).toBe(`https://${host}/some/page?x=1`)
    const toIssuer = (await ask(start.toString())) as Response
    const at = new URL(toIssuer.headers.get("location")!)
    expect(`${at.origin}${at.pathname}`).toBe(`${ISSUER}/authorize`)
    expect(at.searchParams.get("client_id")).toBe("sbx-control")
    expect(at.searchParams.get("code_challenge_method")).toBe("S256")
    expect(at.searchParams.get("redirect_uri")).toBe(`https://${DOMAIN}/v1/auth/callback`)
    nonceSeen = at.searchParams.get("nonce")!
    const signInCookie = toIssuer.headers.get("set-cookie")!.split(";")[0]!
    expect(toIssuer.headers.get("set-cookie")).toContain("__Host-sbx-signin=")
    const back = (await ask(`https://${DOMAIN}/v1/auth/callback?code=c&state=${at.searchParams.get("state")}`, { cookie: signInCookie })) as Response
    expect(back.status).toBe(302)
    const handoff = new URL(back.headers.get("location")!)
    expect(handoff.host).toBe(host)
    expect(handoff.pathname).toBe("/__sbx/signed-in")
    const landed = (await ask(handoff.toString())) as Response
    expect(landed.headers.get("location")).toBe(`https://${host}/some/page?x=1`)
    const set = landed.headers.get("set-cookie")!
    expect(set).toContain("__Host-sbx-session=")
    expect(set).toContain("HttpOnly")
    expect(set).toContain("Secure")
    expect(set).toContain("SameSite=Lax")
    // A one-time code: the second time it is nothing.
    expect(((await ask(handoff.toString())) as Response).status).toBe(400)
    return set.split(";")[0]!
  }
  return { gate, ask, signIn, ran, upstream, probes, ways }
}

describe("a request's whole way through the gateway", () => {
  test("a browser signs in once, and then reaches the app as if on its loopback", async () => {
    const { ask, signIn, upstream, probes, ways } = world()
    const session = await signIn()
    const answer = (await ask(`https://app.${DOMAIN}/hello?q=1`, { cookie: `${session}; theirs=1`, origin: `https://app.${DOMAIN}`, headers: { "x-sbx-user": "forged", "x-sbx-port": "1" } })) as Response
    expect(answer.status).toBe(200)
    expect(await answer.text()).toBe("hello from the app")
    expect(answer.headers.get("location")).toBe(`https://app.${DOMAIN}/next`)
    expect(ways).toEqual([GATEWAY_FORWARD_PORT])
    expect(probes[0]!.get("x-sbx-gateway")).toBe(SECRET)
    const sent = upstream[0]!.headers
    expect(upstream[0]!.url).toBe("https://way-in.example/hello?q=1")
    expect(sent.get("authorization")).toBe("Bearer modal-token")
    expect(sent.get("host")).toBeNull()
    expect(sent.get("x-sbx-gateway")).toBe(SECRET)
    expect(sent.get("x-sbx-port")).toBe("5733")
    expect(JSON.parse(sent.get("x-sbx-user")!)).toEqual({ person: "ada", email: "ada@example.com" })
    expect(sent.get("origin")).toBe("http://127.0.0.1:5733")
    expect(sent.get("cookie")).toBe("theirs=1")
    // One way in for the sandbox, kept.
    await ask(`https://app.${DOMAIN}/again`, { cookie: session })
    expect(ways.length).toBe(1)
    expect(probes.length).toBe(1)
  })

  test("a way in the control plane holds itself (a port-forward) is sent no token", async () => {
    const { ask, signIn, upstream, probes } = world({ held: true })
    const session = await signIn()
    expect(((await ask(`https://app.${DOMAIN}/`, { cookie: session })) as Response).status).toBe(200)
    expect(upstream[0]!.headers.get("authorization")).toBeNull()
    expect(probes[0]!.get("authorization")).toBeNull()
    expect(upstream[0]!.headers.get("x-sbx-gateway")).toBe(SECRET)
  })

  test("a body the browser gave a length goes on with that length, not chunked", async () => {
    const { ask, signIn, upstream } = world()
    const session = await signIn()
    await ask(`https://app.${DOMAIN}/post`, { cookie: session, method: "POST", body: "a body", headers: { "content-length": "6" } })
    const sent = upstream[0]!.body
    expect(sent instanceof ArrayBuffer && new TextDecoder().decode(sent)).toBe("a body")
  })

  test("a page of another sandbox can't fetch from this one without opening it", async () => {
    const { ask, signIn, upstream } = world()
    const session = await signIn()
    const image = (await ask(`https://app.${DOMAIN}/delete?id=1`, { cookie: session, accept: "image/*", headers: { "sec-fetch-site": "same-site", "sec-fetch-mode": "no-cors", "sec-fetch-dest": "image" } })) as Response
    expect(image.status).toBe(403)
    expect(upstream.length).toBe(0)
    const opened = (await ask(`https://app.${DOMAIN}/`, { cookie: session, headers: { "sec-fetch-site": "same-site", "sec-fetch-mode": "navigate", "sec-fetch-dest": "document" } })) as Response
    expect(opened.status).toBe(200)
  })

  test("what went wrong is told apart: no way in, the provider's proxy, the app not running", async () => {
    const noWay = world({ noWay: "the sandbox's instance is gone" })
    const page = (await noWay.ask(`https://app.${DOMAIN}/`, { cookie: await noWay.signIn() })) as Response
    expect(page.status).toBe(502)
    expect(await page.text()).toContain("no way in to it could be made: the sandbox's instance is gone")

    const proxy = world({ probe: () => new Response("404 page not found", { status: 404 }) })
    const proxied = (await proxy.ask(`https://app.${DOMAIN}/`, { cookie: await proxy.signIn() })) as Response
    expect(proxied.status).toBe(502)
    expect(await proxied.text()).toContain("answered for itself (HTTP 404)")
    expect(proxy.upstream.length).toBe(0)

    const down = world({ app: () => new Response("nothing listens\n", { status: 502, headers: { "x-sbx-gateway-error": "app-down" } }) })
    const session = await down.signIn()
    const notRunning = (await down.ask(`https://app.${DOMAIN}/`, { cookie: session })) as Response
    expect(notRunning.status).toBe(502)
    expect(await notRunning.text()).toContain("nothing listens on port 5733 in the sandbox: is the app running?")
    const program = (await down.ask(`https://app.${DOMAIN}/api`, { cookie: session, accept: "application/json" })) as Response
    expect(program.headers.get("content-type")).toContain("text/plain")
  })

  test("not signed in: a page is sent to sign in, a program is told so", async () => {
    const { ask } = world()
    expect(((await ask(`https://app.${DOMAIN}/`)) as Response).status).toBe(302)
    expect(((await ask(`https://app.${DOMAIN}/api`, { accept: "application/json" })) as Response).status).toBe(401)
  })

  test("an address with no sandbox signs in there too, and then says there is none, on that address", async () => {
    const { ask, signIn } = world()
    const session = await signIn(`nope.${DOMAIN}`)
    const none = (await ask(`https://nope.${DOMAIN}/`, { cookie: session })) as Response
    expect(none.status).toBe(404)
    expect(await none.text()).toContain("No such sandbox")
  })

  test("a session is for its own sandbox: another sandbox's address does not take it", async () => {
    const { ask, signIn } = world()
    const session = await signIn()
    const elsewhere = (await ask(`https://other.${DOMAIN}/`, { cookie: session, accept: "application/json" })) as Response
    expect(elsewhere.status).toBe(401)
    const fromOther = (await ask(`https://app.${DOMAIN}/x`, { cookie: session, origin: `https://other.${DOMAIN}`, method: "POST" })) as Response
    expect(fromOther.status).toBe(403)
  })

  test("a sleeping sandbox is woken by the person who opens it", async () => {
    const { ask, signIn, ran } = world({ status: "asleep" })
    const session = await signIn()
    const waiting = (await ask(`https://app.${DOMAIN}/`, { cookie: session })) as Response
    expect(waiting.status).toBe(202)
    expect(await waiting.text()).toContain("Waking app")
    expect(ran).toContainEqual(["ada", "up", "app", "--no-open", "--json"])
  })

  test("enter runs once per browser, and sends it to the address it printed", async () => {
    const { ask, signIn, ran } = world({ enter: "./pair.sh" })
    const session = await signIn()
    const first = (await ask(`https://app.${DOMAIN}/`, { cookie: session })) as Response
    expect(first.status).toBe(302)
    expect(first.headers.get("location")).toBe(`https://app.${DOMAIN}/pair#token=XYZ`)
    expect(ran).toContainEqual(["ada", "run", "app", "--cwd", "/work/app", "--timeout", "120", "--", "bash", "-lc", "./pair.sh"])
    const entered = first.headers.get("set-cookie")!.split(";")[0]!
    const after = (await ask(`https://app.${DOMAIN}/`, { cookie: `${session}; ${entered}` })) as Response
    expect(after.status).toBe(200)
  })

  test("a host that is not the gateway's is left to the rest of the control plane", async () => {
    const { ask } = world()
    expect(await ask("https://elsewhere.example.org/v1")).toBe("not-mine")
    expect(await ask(`https://${DOMAIN}/v1`)).toBe("not-mine")
  })
})

// ---------------------------------------------------------------- the forwarder in the sandbox

const hasPython = spawnSync("python3", ["--version"]).status === 0

describe.skipIf(!hasPython)("the forwarder in the sandbox (python3 forward.py)", () => {
  const FORWARD = join(import.meta.dir, "..", "src", "plugins", "gateway", "guest", "forward.py")
  const KEY = "k".repeat(43)
  let app: ReturnType<typeof Bun.serve>
  let forwarder: ReturnType<typeof spawn>
  let at = 0

  /** A port nothing listens on. */
  const freePort = () => {
    const probe = Bun.serve({ port: 0, fetch: () => new Response() })
    const port = probe.port!
    probe.stop(true)
    return port
  }

  beforeAll(async () => {
    app = Bun.serve({
      port: 0,
      fetch: async (request, server) => {
        if (request.headers.get("upgrade") === "websocket") return server.upgrade(request, { data: undefined }) ? undefined : new Response("no", { status: 400 })
        return Response.json({ method: request.method, path: new URL(request.url).pathname, headers: Object.fromEntries(request.headers), body: await request.text() })
      },
      websocket: { message: (socket, message) => void socket.send(`echo:${message}`) },
    })
    forwarder = spawn("python3", [FORWARD], { env: { ...process.env, SBX_GATEWAY_LISTEN: "0", SBX_GATEWAY_SECRET: KEY, SBX_GATEWAY_PORTS: `5733:${app.port} 6000:${freePort()}` }, stdio: ["ignore", "pipe", "inherit"] })
    at = await new Promise<number>((done, fail) => {
      forwarder.stdout!.once("data", (line: Buffer) => done(Number(String(line).split(":")[0])))
      forwarder.once("exit", (code) => fail(new Error(`forward.py ended (${code})`)))
    })
  })
  afterAll(() => {
    forwarder?.kill()
    app?.stop(true)
  })

  const gatewayHeaders = (more: Record<string, string> = {}) => ({ "x-sbx-gateway": KEY, "x-sbx-port": "5733", ...more })
  const send = (path: string, headers: Record<string, string>, init: RequestInit = {}) => fetch(`http://127.0.0.1:${at}${path}`, { ...init, headers, keepalive: false })
  /** What one raw connection gets back, to its end. */
  const raw = (text: string) =>
    new Promise<string>((done, fail) => {
      const socket = connect(at, "127.0.0.1", () => socket.write(text))
      let got = ""
      socket.on("data", (data) => (got += data))
      socket.on("end", () => done(got))
      socket.on("error", fail)
    })

  test("only the gateway gets in, and only to published ports", async () => {
    const none = await send("/", { "x-sbx-port": "5733" })
    expect(none.status).toBe(403)
    expect(none.headers.get("x-sbx-gateway-error")).toBe("secret")
    expect((await send("/", gatewayHeaders({ "x-sbx-gateway": "k".repeat(42) + "j" }))).status).toBe(403)
    const unpublished = await send("/", gatewayHeaders({ "x-sbx-port": String(app.port) }))
    expect(unpublished.status).toBe(400)
    expect(unpublished.headers.get("x-sbx-gateway-error")).toBe("port")
    const probed = await send("/__sbx/forwarder", { "x-sbx-gateway": KEY })
    expect(probed.status).toBe(204)
    expect(probed.headers.get("x-sbx-forwarder")).toBe("ok")
  })

  test("the app sees its loopback Host, the gateway's X-Sbx-User, and no provider identity", async () => {
    const answer = await send("/who", gatewayHeaders({ "x-sbx-user": '{"person":"ada"}', authorization: "Bearer modal", "x-exedev-authorization": "Bearer exe", "x-exedev-email": "owner@example.com", "x-exedev-userid": "u1", "x-exedev-token-ctx": "{}", "x-verified-user-data": "{}", "x-kept": "yes" }))
    const seen = (await answer.json()) as { path: string; headers: Record<string, string> }
    expect(seen.path).toBe("/who")
    expect(seen.headers.host).toBe(`127.0.0.1:${app.port}`)
    expect(seen.headers["x-sbx-user"]).toBe('{"person":"ada"}')
    expect(seen.headers["x-kept"]).toBe("yes")
    for (const gone of ["x-sbx-gateway", "x-sbx-port", "authorization", "x-exedev-authorization", "x-exedev-email", "x-exedev-userid", "x-exedev-token-ctx", "x-verified-user-data"]) expect(seen.headers[gone]).toBeUndefined()
  })

  test("bodies by length and chunked, and several requests on one connection, in order", async () => {
    const posted = (await (await send("/post", gatewayHeaders({ "content-type": "text/plain" }), { method: "POST", body: "a body" })).json()) as { method: string; body: string }
    expect(posted).toMatchObject({ method: "POST", body: "a body" })
    const head = `x-sbx-gateway: ${KEY}\r\nx-sbx-port: 5733\r\nhost: way-in\r\n`
    const both = await raw(
      `POST /one HTTP/1.1\r\n${head}transfer-encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n` +
        `GET /two HTTP/1.1\r\n${head}connection: close\r\n\r\n`,
    )
    expect(both.match(/HTTP\/1\.1 200/g)?.length).toBe(2)
    expect(both.indexOf('"path":"/one"')).toBeLessThan(both.indexOf('"path":"/two"'))
    expect(both).toContain('"body":"hello world"')
    // A provider's proxy reuses its connections for any port: the next app gets a connection of its own.
    const switched = await raw(`GET /a HTTP/1.1\r\n${head}\r\nGET /b HTTP/1.1\r\nx-sbx-gateway: ${KEY}\r\nx-sbx-port: 6000\r\n\r\n`)
    expect(switched).toMatch(/^HTTP\/1\.1 200[^]*"path":"\/a"[^]*HTTP\/1\.1 502[^]*X-Sbx-Gateway-Error: app-down/)
    const refused = await raw(`GET /a HTTP/1.1\r\n${head}\r\nGET /b HTTP/1.1\r\nx-sbx-gateway: wrong\r\nx-sbx-port: 5733\r\n\r\n`)
    expect(refused).toMatch(/^HTTP\/1\.1 200[^]*"path":"\/a"[^]*HTTP\/1\.1 403/)
    // The gateway's probe may come on a connection that already reached the app.
    const probed = await raw(`GET /a HTTP/1.1\r\n${head}\r\nGET /__sbx/forwarder HTTP/1.1\r\nx-sbx-gateway: ${KEY}\r\n\r\n`)
    expect(probed).toMatch(/^HTTP\/1\.1 200[^]*"path":"\/a"[^]*HTTP\/1\.1 204[^]*X-Sbx-Forwarder: ok/)
  })

  test("a WebSocket is passed on both ways", async () => {
    const socket = new WebSocket(`ws://127.0.0.1:${at}/ws`, { headers: gatewayHeaders() } as unknown as string[])
    const echoed = await new Promise<string>((done, fail) => {
      socket.onopen = () => socket.send("ping")
      socket.onmessage = (event) => done(String(event.data))
      socket.onerror = () => fail(new Error("the WebSocket did not open"))
    })
    socket.close()
    expect(echoed).toBe("echo:ping")
  })

  test("an app that is not running is told apart from one that answers", async () => {
    const down = await send("/", gatewayHeaders({ "x-sbx-port": "6000" }))
    expect(down.status).toBe(502)
    expect(down.headers.get("x-sbx-gateway-error")).toBe("app-down")
    expect(await down.text()).toContain("nothing listens on port 6000")
  })
})
