/**
 * The gateway (control/gateway.ts): published ports in the browser, served by the control plane
 * to the profile's people. What it decides without a network, then a request's whole way through
 * with the issuer, the sandbox and its app stood in for.
 */
import { afterAll, describe, expect, test } from "bun:test"
import { mkdirSync, mkdtempSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-gateway-test-")))
process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")
afterAll(() => rmSync(TMP, { recursive: true, force: true }))

import type { Identity } from "../src/core/auth.ts"
import type { ProfileConfig } from "../src/core/config.ts"
import type { PublishedPort } from "../src/core/plugin.ts"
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
import { forwardedPorts, gatewayPort } from "../src/plugins/gateway/index.ts"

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
        accept: "text/html",
        "accept-encoding": "gzip",
      }),
      own,
      5733,
    )
    if ("refused" in sent) throw new Error(sent.refused)
    expect(sent.get("host")).toBe("127.0.0.1:5733")
    expect(sent.get("origin")).toBe("http://127.0.0.1:5733")
    expect(sent.get("referer")).toBe("http://127.0.0.1:5733/page?a=1")
    expect(sent.get("cookie")).toBe("theirs=1")
    for (const gone of ["authorization", "x-verified-user-data", "x-forwarded-for", "x-forwarded-host", "cloudfront-viewer-country"]) expect(sent.get(gone)).toBeNull()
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

  test("the forwarder in the sandbox is told each port it serves itself", () => {
    expect(forwardedPorts([{ port: 5733 }, { port: 8080, local: 8000 }, { port: 9000, serve: false }])).toBe("25733:5733 28080:8000")
    expect(gatewayPort(5733)).toBe(25733)
    expect(gatewayPort(50000)).toBe(30000)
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
  })
})

// ---------------------------------------------------------------- a request's whole way

const ISSUER = "https://auth.example.com"
const ada: Identity = { subject: "s-ada", email: "ada@example.com", person: "ada", admin: false }

const idToken = (claims: Record<string, unknown>) => `e30.${Buffer.from(JSON.stringify(claims)).toString("base64url")}.sig`

const world = (options: { status?: Sandbox["status"]; enter?: string } = {}) => {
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
  let sandbox = { name: "app", profile: "team", status: options.status ?? "awake", instanceId: "i-1", createdAt: 1, workdir: "/work/app", kind: "dev", plugins: { core: { provider: "modal" } } } as unknown as Sandbox
  const ran: string[][] = []
  const upstream: Array<{ url: string; headers: Headers; method: string }> = []
  const fetches = async (url: string, init?: RequestInit): Promise<Response> => {
    if (url === `${ISSUER}/.well-known/openid-configuration`) return Response.json({ issuer: ISSUER, jwks_uri: `${ISSUER}/jwks`, authorization_endpoint: `${ISSUER}/authorize`, token_endpoint: `${ISSUER}/token` })
    if (url === `${ISSUER}/token`) {
      const form = new URLSearchParams(String(init?.body))
      expect(form.get("client_id")).toBe("sbx-control")
      expect(form.get("redirect_uri")).toBe(`https://${DOMAIN}/v1/auth/callback`)
      expect(form.get("code_verifier")?.length).toBeGreaterThan(40)
      return Response.json({ id_token: idToken({ nonce: nonceSeen }) })
    }
    if (url.startsWith("https://way-in.example")) {
      upstream.push({ url, headers: new Headers(init?.headers), method: init?.method ?? "GET" })
      return new Response("hello from the app", { status: 200, headers: { "content-type": "text/plain", location: "http://127.0.0.1:5733/next" } })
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
    wayIn: async () => ({ url: "https://way-in.example", token: "modal-token" }),
    keyPath: join(TMP, "state", `key-${Math.random()}`),
    say: () => undefined,
    fetch: fetches,
  }
  const gate = gateway(deps)
  const ask = (url: string, init: { cookie?: string; accept?: string; origin?: string; method?: string } = {}) => {
    const parsed = new URL(url)
    const headers = new Headers({ host: parsed.host, accept: init.accept ?? "text/html" })
    if (init.cookie) headers.set("cookie", init.cookie)
    if (init.origin) headers.set("origin", init.origin)
    return gate.handle(new Request(url, { headers, method: init.method ?? "GET" }), () => false)
  }
  const signIn = async (): Promise<string> => {
    const first = (await ask(`https://app.${DOMAIN}/some/page?x=1`)) as Response
    expect(first.status).toBe(302)
    const start = new URL(first.headers.get("location")!)
    expect(`${start.origin}${start.pathname}`).toBe(`https://${DOMAIN}/v1/auth/start`)
    expect(start.searchParams.get("to")).toBe(`https://app.${DOMAIN}/some/page?x=1`)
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
    expect(handoff.host).toBe(`app.${DOMAIN}`)
    expect(handoff.pathname).toBe("/__sbx/signed-in")
    const landed = (await ask(handoff.toString())) as Response
    expect(landed.headers.get("location")).toBe(`https://app.${DOMAIN}/some/page?x=1`)
    const set = landed.headers.get("set-cookie")!
    expect(set).toContain("__Host-sbx-session=")
    expect(set).toContain("HttpOnly")
    expect(set).toContain("Secure")
    expect(set).toContain("SameSite=Lax")
    // A one-time code: the second time it is nothing.
    expect(((await ask(handoff.toString())) as Response).status).toBe(400)
    return set.split(";")[0]!
  }
  return { gate, ask, signIn, ran, upstream }
}

describe("a request's whole way through the gateway", () => {
  test("a browser signs in once, and then reaches the app as if on its loopback", async () => {
    const { ask, signIn, upstream } = world()
    const session = await signIn()
    const answer = (await ask(`https://app.${DOMAIN}/hello?q=1`, { cookie: `${session}; theirs=1`, origin: `https://app.${DOMAIN}` })) as Response
    expect(answer.status).toBe(200)
    expect(await answer.text()).toBe("hello from the app")
    expect(answer.headers.get("location")).toBe(`https://app.${DOMAIN}/next`)
    expect(upstream[0]!.url).toBe("https://way-in.example/hello?q=1")
    expect(upstream[0]!.headers.get("authorization")).toBe("Bearer modal-token")
    expect(upstream[0]!.headers.get("host")).toBe("127.0.0.1:5733")
    expect(upstream[0]!.headers.get("origin")).toBe("http://127.0.0.1:5733")
    expect(upstream[0]!.headers.get("cookie")).toBe("theirs=1")
  })

  test("not signed in: a page is sent to sign in, a program is told so", async () => {
    const { ask } = world()
    expect(((await ask(`https://app.${DOMAIN}/`)) as Response).status).toBe(302)
    expect(((await ask(`https://app.${DOMAIN}/api`, { accept: "application/json" })) as Response).status).toBe(401)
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
