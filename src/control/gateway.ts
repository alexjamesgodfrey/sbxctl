/**
 * The gateway ([gateway]): a control plane serves its sandboxes' published ports in the browser,
 * at https://<sandbox>.<domain> (a sandbox's first port) and https://<sandbox>--<port>.<domain>
 * (the others), to whoever signs in there and may use the sandbox's profile. Nothing has to run
 * on the person's machine, so a phone or a teammate's browser opens a dev server as it is.
 *
 *   https://<domain>/v1/auth/start      the sign-in, at the profile's issuer (authorization code
 *                                       with PKCE, for the gateway's own public client)
 *   https://<domain>/v1/auth/callback   back from the issuer: who signed in, and whether the profile
 *                                       lets them in; then on to the sandbox with a one-time code
 *   https://<sandbox>.<domain>/__sbx/…  the gateway's own: signed-in, enter, sign-out
 *   https://<sandbox>.<domain>/…        everything else is the app's, through the provider's way
 *                                       in (a connect token) to the gateway's forwarder in the
 *                                       sandbox (plugins/gateway), which passes it on to the app
 *
 * There is one way in to each running sandbox, to the forwarder's port; each request names the
 * app's published port (X-Sbx-Port), carries the sandbox's own secret (X-Sbx-Gateway) and says who
 * opened it (X-Sbx-User). The app is shown the request as if it were opened on the sandbox's own
 * loopback, as a port forward does: Host and Origin are http://127.0.0.1:<port>, and a redirect to
 * there is sent back as one to the gateway. The gateway's own cookies never reach it. Every
 * sandbox host is the same site as the others, so a request that says it comes from any origin
 * but its own is refused, and so is one from another site that is not a page opened in the
 * browser (Sec-Fetch-*): a page in one sandbox can't drive another.
 *
 * A sandbox that is asleep is woken by the first person who opens it, as the doorman does.
 *
 * With [gateway] hosts = "subdomain", a port is at https://<port>.<sandbox>.<domain> instead, and a
 * port with `wildcard` at any <label>.<port>.<sandbox>.<domain> as well. With [gateway] public, a
 * profile's ports are anyone's on the internet, for apps that authenticate on their own: no
 * sign-in, no cookie of the gateway's, no person in X-Sbx-User, and none of the refusals above,
 * since each host is an app's own origin. The app is shown the request as it was opened: the
 * forwarder gives it the public Host, the client's Authorization (which the provider's way in may
 * need for itself, so it goes as X-Sbx-Authorization) and X-Forwarded-*; its redirects go back as
 * they are. A sleeping sandbox is woken by the first visit, as the sandbox's maker. Set-Cookie
 * never keeps a Domain, public or not.
 */
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto"
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs"
import { dirname } from "node:path"
import type { ServerWebSocket } from "bun"
import { discover } from "../auth/oidc.ts"
import type { Identity } from "../core/auth.ts"
import type { Gateway, ProfileConfig } from "../core/config.ts"
import { publishedPorts, type PublishedPort } from "../core/plugin.ts"
import { BRIDGE_AUTH_HEADER } from "../core/loopback-bridge.ts"
import { account, sameOwner } from "../core/shared.ts"
import type { Sandbox } from "../core/state.ts"
import { passOn } from "./slow-reader.ts"
import { forwardSecret, GATEWAY_FORWARD_PORT } from "../plugins/gateway/index.ts"
import { atMost, lengthOf, MOST_HELD, TooLarge } from "./body-limit.ts"

/** The gateway's own path prefix on a sandbox host. */
export const OWN = "/__sbx/"
export const SESSION_COOKIE = "__Host-sbx-session"
export const ENTERED_COOKIE = "__Host-sbx-entered"
export const SIGN_IN_COOKIE = "__Host-sbx-signin"
export const CALLBACK_PATH = "/v1/auth/callback"
export const START_PATH = "/v1/auth/start"
const SESSION_SECONDS = 12 * 3600
const SIGN_IN_SECONDS = 600
const HANDOFF_MS = 60_000
const LOOK_MS = 15_000
const WAY_IN_MS = 20 * 60_000
const ENTER_SECONDS = 120
/** How soon a host that named nothing reads the sandboxes again: a public host is anyone's to ask for. */
const AGAIN_MS = 2_000
/** A body up to this long is read whole before it goes on: forms and API calls. A longer one goes on as it comes. */
export const WHOLE = 1024 ** 2

// ---------------------------------------------------------------- what can be said without a network

/** A request's host, without a port, in lower case. */
export const hostOf = (request: Request): string => (request.headers.get("host") ?? new URL(request.url).host).toLowerCase().replace(/:\d+$/, "").replace(/\.$/, "")

const LABEL_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/

/** What a host under a domain is: the control plane itself, or the labels in front of the domain. */
export const hostLabels = (host: string, domain: string): { readonly control: true } | { readonly labels: ReadonlyArray<string> } | null => {
  if (host === domain) return { control: true }
  if (!host.endsWith(`.${domain}`)) return null
  const labels = host.slice(0, -domain.length - 1).split(".")
  return labels.every((label) => LABEL_RE.test(label)) ? { labels } : null
}

/** What a host under a domain names: the control plane itself, or a sandbox and (maybe) a port. */
export const hostTarget = (host: string, domain: string): { readonly control: true } | { readonly label: string } | null => {
  const found = hostLabels(host, domain)
  if (!found || "control" in found) return found
  return found.labels.length === 1 ? { label: found.labels[0]! } : null
}

/** The sandbox and port a host label may mean: the whole label as a sandbox (its first port), or
 * `<sandbox>--<port>`. A sandbox whose name has `--` in it is found by its whole name first. */
export const labelCandidates = (label: string): ReadonlyArray<{ readonly sandbox: string; readonly port?: string }> => {
  const found: Array<{ sandbox: string; port?: string }> = [{ sandbox: label }]
  const at = label.lastIndexOf("--")
  if (at > 0 && at < label.length - 2) found.push({ sandbox: label.slice(0, at), port: label.slice(at + 2) })
  return found
}

/** The sandbox, port and (for a wildcard port) extra label a host's labels may mean, for a
 * profile's host form: flat (one label, `labelCandidates`) or subdomain (`<port>.<sandbox>`, or
 * `<label>.<port>.<sandbox>`). Anything else means nothing. */
export const hostCandidates = (labels: ReadonlyArray<string>, hosts: Gateway["hosts"]): ReadonlyArray<{ readonly sandbox: string; readonly port?: string; readonly sub?: string }> => {
  if (hosts === "subdomain") {
    if (labels.length === 2) return [{ sandbox: labels[1]!, port: labels[0]! }]
    if (labels.length === 3) return [{ sandbox: labels[2]!, port: labels[1]!, sub: labels[0]! }]
    return []
  }
  return labels.length === 1 ? labelCandidates(labels[0]!) : []
}

/** The host a sandbox's port is served at. */
export const portHost = (sandbox: string, port: PublishedPort, ports: ReadonlyArray<PublishedPort>, domain: string, hosts?: Gateway["hosts"]): string =>
  hosts === "subdomain" ? `${port.name}.${sandbox}.${domain}` : ports[0]?.name === port.name ? `${sandbox}.${domain}` : `${sandbox}--${port.name}.${domain}`

/** The gateway's address of each of a sandbox's published ports. */
export const gatewayUrls = (gateway: Pick<Gateway, "domain" | "hosts">, sandbox: string, ports: ReadonlyArray<PublishedPort>): Array<{ name: string; url: string }> =>
  ports.map((port) => ({ name: port.name, url: `https://${portHost(sandbox, port, ports, gateway.domain, gateway.hosts)}` }))

/** Where a sign-in may send a browser on to: a sandbox host under the domain (or, on the control
 * plane's host itself, `/dashboard` when the dashboard is enabled, and `/oauth/authorize`, where an
 * MCP client's sign-in goes on), nowhere else. */
export const safeTo = (to: string | null, domain: string, options?: { readonly dashboard?: boolean }): URL | null => {
  if (!to) return null
  let url: URL
  try {
    url = new URL(to)
  } catch {
    return null
  }
  if (url.protocol !== "https:" || url.username || url.password || url.port) return null
  const target = hostLabels(url.hostname.toLowerCase(), domain)
  if (!target) return null
  if ("labels" in target) return url
  if (options?.dashboard && "control" in target && (url.pathname === "/dashboard" || url.pathname.startsWith("/dashboard/"))) return url
  if ("control" in target && url.pathname === "/oauth/authorize") return url
  return null
}

const b64 = (data: Buffer | string) => Buffer.from(data).toString("base64url")

/** A value signed with the gateway's key: what a cookie carries. */
export const sign = (key: Buffer, value: unknown): string => {
  const body = b64(JSON.stringify(value))
  return `${body}.${b64(createHmac("sha256", key).update(body).digest())}`
}

/** What `sign` made, when it was made with this key; else null. */
export const unsign = <A>(key: Buffer, signed: string | undefined | null): A | null => {
  if (!signed) return null
  const [body, mac] = signed.split(".")
  if (!body || !mac) return null
  const wanted = createHmac("sha256", key).update(body).digest()
  const given = Buffer.from(mac, "base64url")
  if (given.length !== wanted.length || !timingSafeEqual(given, wanted)) return null
  try {
    return JSON.parse(Buffer.from(body, "base64url").toString("utf8")) as A
  } catch {
    return null
  }
}

/** A person signed in to one sandbox host, until `x` (epoch seconds). */
export interface Session {
  readonly p: string
  /** The profile it was signed in with. */
  readonly pr?: string
  readonly e?: string
  readonly a: boolean
  readonly h: string
  readonly x: number
}

export const sessionOf = (key: Buffer, cookie: string | undefined, host: string, now: number): Session | null => {
  const session = unsign<Session>(key, cookie)
  return session && session.h === host && typeof session.x === "number" && session.x > now && typeof session.p === "string" ? session : null
}

/** A request's cookies, by name. */
export const cookies = (header: string | null): Map<string, string> => {
  const found = new Map<string, string>()
  for (const part of (header ?? "").split(";")) {
    const at = part.indexOf("=")
    if (at < 1) continue
    found.set(part.slice(0, at).trim(), part.slice(at + 1).trim())
  }
  return found
}

/** A cookie of the gateway's: on the host that sets it only, never read by the page. */
export const setCookie = (name: string, value: string, maxAge: number) => `${name}=${value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=${maxAge}`

/** Headers no proxy passes on, and ones only the gateway may set. */
const DROPPED = new Set(["host", "authorization", "connection", "keep-alive", "transfer-encoding", "te", "trailer", "upgrade", "proxy-authorization", "proxy-connection", "forwarded", "via", "x-verified-user-data", "content-length"])
const dropped = (name: string) => DROPPED.has(name) || name.startsWith("x-sbx-") || name.startsWith("x-forwarded-") || name.startsWith("cloudfront-") || name.startsWith("x-amz-cf-") || name.startsWith("sec-websocket-")

/**
 * What the app is sent, from what the browser sent: as if opened on the sandbox's loopback (the
 * forwarder sets Host). `refused` when the request says it comes from another origin than its
 * own, or from another site without being a page the browser opens there.
 */
export const upstreamHeaders = (incoming: Headers, own: string, appPort: number): Headers | { readonly refused: string } => {
  const loopback = `http://127.0.0.1:${appPort}`
  const origin = incoming.get("origin")
  if (origin !== null && origin !== own) return { refused: `a request from ${origin} may not reach ${own}` }
  // Every sandbox host is one site with the others, so the session cookie goes with a request one
  // of them makes without an Origin (an <img>, a no-cors fetch): only a page opened is let through.
  const site = incoming.get("sec-fetch-site")
  if ((site === "same-site" || site === "cross-site") && !(incoming.get("sec-fetch-mode") === "navigate" && incoming.get("sec-fetch-dest") === "document")) {
    return { refused: `a request from another site's page may not reach ${own}, only a page opened there` }
  }
  const out = new Headers()
  incoming.forEach((value, name) => {
    const lower = name.toLowerCase()
    if (dropped(lower) || lower === "cookie" || lower === "origin" || lower === "referer") return
    out.append(name, value)
  })
  if (origin !== null) out.set("origin", loopback)
  const referer = incoming.get("referer")
  if (referer) out.set("referer", referer === own || referer.startsWith(`${own}/`) ? loopback + referer.slice(own.length) : referer)
  const kept = [...cookies(incoming.get("cookie"))].filter(([name]) => !name.startsWith("__Host-sbx-"))
  if (kept.length) out.set("cookie", kept.map(([name, value]) => `${name}=${value}`).join("; "))
  return out
}

/** What X-Sbx-User says on a public request: nobody signed in. */
export const PUBLIC_USER = JSON.stringify({ person: null, email: null, public: true })

/**
 * What the app is sent of a public request: as the client sent it, Origin, Referer and cookies too
 * (but the gateway's). The forwarder gives the app back the public Host (X-Sbx-Host), the client's
 * Authorization (X-Sbx-Authorization) and the client's address (X-Sbx-Forwarded-For), as
 * X-Forwarded-*; whatever the client sent of those is dropped here.
 */
export const publicUpstreamHeaders = (incoming: Headers, host: string, client?: string): Headers => {
  const out = new Headers()
  incoming.forEach((value, name) => {
    const lower = name.toLowerCase()
    if (dropped(lower) || lower === "cookie") return
    out.append(name, value)
  })
  const authorization = incoming.get("authorization")
  if (authorization !== null) out.set("x-sbx-authorization", authorization)
  out.set("x-sbx-host", host)
  if (client) out.set("x-sbx-forwarded-for", client)
  const kept = [...cookies(incoming.get("cookie"))].filter(([name]) => !name.startsWith("__Host-sbx-"))
  if (kept.length) out.set("cookie", kept.map(([name, value]) => `${name}=${value}`).join("; "))
  return out
}

/** Where a redirect of the app's points, on the gateway: one to its own loopback address is to the gateway. */
export const rewriteLocation = (location: string, own: string, ports: ReadonlyArray<number>): string => {
  for (const port of ports) {
    for (const base of [`http://127.0.0.1:${port}`, `http://localhost:${port}`]) {
      if (location === base || location.startsWith(`${base}/`) || location.startsWith(`${base}?`) || location.startsWith(`${base}#`)) return own + location.slice(base.length)
    }
  }
  return location
}

/** What the browser is sent of the app's answer. */
export const downstreamHeaders = (upstream: Headers, own: string, ports: ReadonlyArray<number>): Headers => {
  const out = new Headers()
  upstream.forEach((value, name) => {
    const lower = name.toLowerCase()
    if (lower === "connection" || lower === "keep-alive" || lower === "transfer-encoding" || lower === "set-cookie") return
    out.append(name, lower === "location" ? rewriteLocation(value, own, ports) : value)
  })
  // Host-only: a Domain would reach every sandbox under the domain, and the sites beside it.
  for (const cookie of upstream.getSetCookie?.() ?? []) out.append("set-cookie", cookie.replace(/;\s*domain=[^;]*/gi, ""))
  return out
}

/** The address an `enter` command printed last, as a path on the gateway: path, query and fragment. */
export const enteredPath = (output: string): string | null => {
  const found = output.match(/https?:\/\/[^\s"'<>`]+/g)
  if (!found?.length) return null
  try {
    const url = new URL(found[found.length - 1]!)
    return `${url.pathname}${url.search}${url.hash}`
  } catch {
    return null
  }
}

const escape = (text: string) => text.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]!)
export const page = (title: string, body: string, status = 200, refreshSeconds?: number, headers: Record<string, string> = {}) =>
  new Response(
    `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">${refreshSeconds ? `<meta http-equiv="refresh" content="${refreshSeconds}">` : ""}<title>${escape(title)}</title>` +
      `<body style="font: 16px/1.5 system-ui, sans-serif; max-width: 40rem; margin: 15vh auto; padding: 0 1rem"><h1 style="font-size: 1.25rem">${escape(title)}</h1>${body}</body>`,
    { status, headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", ...headers } },
  )
const wantsPage = (request: Request) => request.method === "GET" && (request.headers.get("accept") ?? "").includes("text/html") && request.headers.get("upgrade")?.toLowerCase() !== "websocket"
const plain = (text: string, status: number) => new Response(`${text}\n`, { status, headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" } })

/** The gateway's key: made once, kept where only this machine's account reads it. */
export const gatewayKey = (path: string): Buffer => {
  if (existsSync(path)) {
    const kept = Buffer.from(readFileSync(path, "utf8").trim(), "base64url")
    if (kept.length >= 32) return kept
  }
  mkdirSync(dirname(path), { recursive: true })
  const made = randomBytes(32)
  writeFileSync(path, `${made.toString("base64url")}\n`, { mode: 0o600 })
  chmodSync(path, 0o600)
  return made
}

const pkceChallenge = (verifier: string) => createHash("sha256").update(verifier).digest("base64url")

// ---------------------------------------------------------------- the gateway

/** Why the gateway could not reach an app: no way in was made, or the provider's proxy did not pass it on. */
class GatewayFailure extends Error {
  constructor(
    readonly kind: "way-in" | "proxy",
    message: string,
  ) {
    super(message)
  }
}

/** A way in to one port of a running instance: where, and the token it takes. */
export interface WayIn {
  readonly url: string
  readonly token: string
  readonly header?: string
  /** One this process holds (a loopback port-forward): it takes no token. */
  readonly held?: boolean
  /** It leads through a bridge in this process, which can't be held back (slow-reader.ts). */
  readonly bridged?: boolean
  /** Ends what keeps it open, for one that this process holds (a port-forward). */
  readonly close?: () => void
}

export interface GatewayDeps {
  /** The profiles this control plane serves that have a gateway, as the team's settings make them. */
  readonly profiles: () => Promise<ReadonlyArray<ProfileConfig>>
  /** A profile's sandboxes, as the control plane's own sbx knows them. */
  readonly sandboxes: (profile: ProfileConfig) => Promise<ReadonlyArray<Sandbox>>
  /** An sbx command in the profile, run as the person: what it printed. */
  readonly runAs: (profile: ProfileConfig, identity: Identity, argv: ReadonlyArray<string>) => Promise<{ readonly exit: number; readonly stdout: string; readonly stderr: string }>
  /** A way in to a port of a running instance, for the person. */
  readonly wayIn: (profile: ProfileConfig, identity: Identity, request: { readonly provider?: string; readonly instance: string; readonly port: number }) => Promise<WayIn>
  /**
   * Who signed in, as the control plane has them now for this profile: their name, and whether they
   * are an admin. Throws, in words for them, when they are not there any more or it is not open to them.
   */
  readonly admit: (profile: string, who: { readonly person: string; readonly email?: string; readonly subject: string }) => Identity
  /** Why nothing is woken for this person in the profile any more, or undefined. */
  readonly barred: (profile: string, person: string) => string | undefined
  /** Where the key that signs the gateway's cookies is kept. */
  readonly keyPath: string
  readonly say: (line: string) => void
  /** Allow browser sign-in to redirect back to `/dashboard` on the control plane's own host. */
  readonly dashboard?: boolean
  /**
   * The profile whose browser sign-in ([gateway] domain and client_id, `browserSignIn`) signs
   * people in on the control plane's own host when no profile's gateway serves that domain: for
   * the dashboard and MCP clients' OAuth, which need no sandbox served.
   */
  readonly controlSignIn?: () => ProfileConfig | undefined
  readonly dashboardCookie?: (host: string, tokens: { id_token?: string; access_token?: string }, userinfo: string | undefined, email: string | null, clientId: string) => Promise<string>
  /** Stand-ins (tests). */
  readonly fetch?: (url: string, init?: RequestInit) => Promise<Response>
  readonly now?: () => number
}

/** What a WebSocket the gateway carries keeps. */
export interface GatewaySocket {
  readonly gateway: true
  readonly upstream: WebSocket
  readonly bridged?: boolean
  pending?: Array<string | ArrayBuffer>
  /** Whose it is: undefined for a public visit, which is nobody's. */
  readonly of: Held
}

/** What an open connection was let through for, to be asked again when that may have changed. */
interface Held {
  readonly profile: string
  readonly owner?: string
  readonly who?: { readonly person: string; readonly email?: string; readonly subject: string }
}

interface Target {
  readonly profile: ProfileConfig
  readonly gateway: Gateway
  readonly sandbox: Sandbox
  readonly port: PublishedPort
}

export const gateway = (deps: GatewayDeps) => {
  const get = deps.fetch ?? fetch
  const nowSeconds = () => (deps.now ? deps.now() : Date.now()) / 1000
  let key: Buffer | undefined
  const keyOf = () => (key ??= gatewayKey(deps.keyPath))

  // What was read of the profiles and their sandboxes: for a moment, not for each request.
  let domains: ReadonlyArray<string> = []
  let profilesSeen: { at: number; list: Promise<ReadonlyArray<ProfileConfig>> } | undefined
  const profiles = () => {
    if (!profilesSeen || Date.now() - profilesSeen.at > LOOK_MS) {
      // A public profile has no sign-in of its own, but is still one whose people sign in here.
      const list = deps.profiles().then((all) => all.filter((profile) => profile.gateway?.auth || (profile.gateway?.public === true && profile.auth)))
      list.then((all) => void (domains = [...new Set(all.map((profile) => profile.gateway!.domain))])).catch(() => (profilesSeen = undefined))
      profilesSeen = { at: Date.now(), list }
    }
    return profilesSeen.list
  }
  const looked = new Map<string, { at: number; list: Promise<ReadonlyArray<Sandbox>> }>()
  const sandboxesOf = (profile: ProfileConfig, fresh = false) => {
    const seen = looked.get(profile.name)
    if (!seen || (fresh && Date.now() - seen.at > AGAIN_MS) || Date.now() - seen.at > LOOK_MS) {
      const list = deps.sandboxes(profile)
      list.catch(() => looked.delete(profile.name))
      looked.set(profile.name, { at: Date.now(), list })
      return list
    }
    return seen.list
  }

  /** The domains served, so that a request can be told to be the gateway's. */
  const domainOf = async (host: string): Promise<string | undefined> => {
    let all: ReadonlyArray<ProfileConfig>
    try {
      all = await profiles()
    } catch (cause) {
      // The rest of the control plane goes on: only the gateway's own requests wait for this.
      deps.say(`gateway: the profiles were not read: ${cause instanceof Error ? cause.message : String(cause)}`)
      return claims(host) ? domains.find((domain) => host.endsWith(`.${domain}`)) : undefined
    }
    for (const profile of all) {
      const domain = profile.gateway!.domain
      if (host === domain || host.endsWith(`.${domain}`)) return domain
    }
    const control = deps.controlSignIn?.()?.browserSignIn
    return control && host === control.domain ? control.domain : undefined
  }

  /** How a profile signs a browser in: its gateway's client, or (for the control plane's own host) its browser sign-in. */
  const clientOf = (profile: ProfileConfig) => (profile.gateway ?? profile.browserSignIn)!
  /** The profile that signs people in on the control plane's own host, under `domain`. */
  const controlProfile = async (domain: string): Promise<ProfileConfig | undefined> => {
    const served = (await profilesOf(domain, false))[0]
    if (served) return served
    const control = deps.controlSignIn?.()
    return control?.browserSignIn?.auth && control.browserSignIn.domain === domain ? control : undefined
  }

  /** The profiles of a domain that people sign in to see, or (open) the public ones. */
  const profilesOf = async (domain: string, open: boolean) => (await profiles()).filter((one) => one.gateway!.domain === domain && (open ? one.gateway!.public === true : one.gateway!.public !== true && Boolean(one.gateway!.auth)))

  /** The sandbox and port a host names, among the profiles with this domain: the public ones (open), or the others. */
  const resolve = async (labels: ReadonlyArray<string>, domain: string, open = false, fresh = false): Promise<Target | { readonly missing: string } | { readonly ambiguous: string }> => {
    const found: Target[] = []
    const at = `${labels.join(".")}.${domain}`
    for (const profile of await profilesOf(domain, open)) {
      const candidates = hostCandidates(labels, profile.gateway!.hosts)
      if (!candidates.length) continue
      const sandboxes = await sandboxesOf(profile, fresh)
      for (const candidate of candidates) {
        const sandbox = sandboxes.find((one) => one.name === candidate.sandbox)
        if (!sandbox) continue
        const ports = publishedPorts(profile.settings, sandbox.kind)
        const port = candidate.port === undefined ? ports[0] : ports.find((one) => one.name === candidate.port)
        if (port && (candidate.sub === undefined || port.wildcard === true)) found.push({ profile, gateway: profile.gateway!, sandbox, port })
      }
      if (found.length) break
    }
    if (found.length === 1) return found[0]!
    if (found.length > 1) return { ambiguous: `${at} names more than one sandbox's port` }
    if (!fresh) return resolve(labels, domain, open, true)
    return { missing: `there is no sandbox port at ${at}` }
  }

  // ------------------------------------------------------------ signing in

  /** One-time codes that carry a sign-in from the control plane's host to a sandbox's. */
  const handoffs = new Map<string, { readonly session: Session; readonly until: number }>()

  const start = async (request: Request, domain: string): Promise<Response> => {
    const url = new URL(request.url)
    const to = safeTo(url.searchParams.get("to"), domain, { dashboard: deps.dashboard })
    if (!to) return page("Not a sandbox address", "<p>A sign-in here is for an address of a sandbox under this control plane.</p>", 400)
    const where = hostLabels(to.hostname, domain)
    if (!where) return page("Not a sandbox address", "<p>A sign-in here is for an address of a sandbox under this control plane.</p>", 400)
    let profile: ProfileConfig | undefined
    if ("control" in where) {
      profile = await controlProfile(domain)
      if (!profile) return page("Can't sign in", "<p>No profile on this control plane is configured for browser sign-in.</p>", 404)
    } else {
      const target = await resolve(where.labels, domain)
      if ("ambiguous" in target) return page("More than one sandbox", `<p>${escape(target.ambiguous)}</p>`, 409)
      // A host with no sandbox is signed in to as well (with a profile of the domain's), so that the
      // browser ends up on that host, which then says there is none.
      profile = "profile" in target ? target.profile : (await profilesOf(domain, false))[0]
      if (!profile) return page("No such sandbox", `<p>${escape("missing" in target ? target.missing : to.hostname)}</p>`, 404)
    }
    const issuer = clientOf(profile).auth!.signIn().issuer
    const found = await discover(issuer, get)
    if (!found.authorization_endpoint) return page("Can't sign in", `<p>${escape(issuer)} names no authorization endpoint.</p>`, 502)
    const verifier = randomBytes(32).toString("base64url")
    const state = randomBytes(16).toString("base64url")
    const nonce = randomBytes(16).toString("base64url")
    const signIn = sign(keyOf(), { s: state, n: nonce, v: verifier, t: to.toString(), pr: profile.name, x: Math.floor(nowSeconds()) + SIGN_IN_SECONDS })
    const at = new URL(found.authorization_endpoint)
    at.searchParams.set("response_type", "code")
    at.searchParams.set("client_id", clientOf(profile).clientId)
    at.searchParams.set("redirect_uri", `https://${domain}${CALLBACK_PATH}`)
    at.searchParams.set("scope", "openid email profile")
    at.searchParams.set("state", state)
    at.searchParams.set("nonce", nonce)
    at.searchParams.set("code_challenge", pkceChallenge(verifier))
    at.searchParams.set("code_challenge_method", "S256")
    // After signing out: the issuer asks again (and goes on to Google) rather than answering from its own session.
    if (url.searchParams.get("prompt") === "login") at.searchParams.set("prompt", "login")
    return new Response(null, { status: 302, headers: { location: at.toString(), "set-cookie": setCookie(SIGN_IN_COOKIE, signIn, SIGN_IN_SECONDS), "cache-control": "no-store" } })
  }

  const callback = async (request: Request, domain: string): Promise<Response> => {
    const url = new URL(request.url)
    const kept = unsign<{ s: string; n: string; v: string; t: string; pr: string; x: number }>(keyOf(), cookies(request.headers.get("cookie")).get(SIGN_IN_COOKIE))
    const clear = setCookie(SIGN_IN_COOKIE, "", 0)
    const again = (why: string, status = 400) => page("Sign-in did not finish", `<p>${escape(why)}</p>`, status, undefined, { "set-cookie": clear })
    if (!kept || kept.x <= nowSeconds()) return again("This sign-in is too old or was not started here. Open the sandbox's address again.")
    if (url.searchParams.get("state") !== kept.s) return again("This answer is not for the sign-in started here. Open the sandbox's address again.")
    const error = url.searchParams.get("error")
    if (error) return again(`The issuer said: ${url.searchParams.get("error_description") ?? error}`, 403)
    const to = safeTo(kept.t, domain, { dashboard: deps.dashboard })
    const profile = (await profilesOf(domain, false)).find((one) => one.name === kept.pr) ?? (await controlProfile(domain).then((one) => (one?.name === kept.pr ? one : undefined)))
    if (!to || !profile) return again("The address this sign-in was for is no longer served here.", 404)
    const auth = clientOf(profile).auth!
    const found = await discover(auth.signIn().issuer, get)
    if (!found.token_endpoint) return again("The issuer names no token endpoint.", 502)
    const answer = await get(found.token_endpoint, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
      body: new URLSearchParams({ grant_type: "authorization_code", code: url.searchParams.get("code") ?? "", redirect_uri: `https://${domain}${CALLBACK_PATH}`, client_id: clientOf(profile).clientId, code_verifier: kept.v }),
      signal: AbortSignal.timeout(20_000),
    })
    const tokens = (await answer.json().catch(() => ({}))) as { id_token?: string; access_token?: string; error?: string; error_description?: string }
    if (!answer.ok || !tokens.id_token) return again(`The issuer did not give a sign-in: ${tokens.error_description ?? tokens.error ?? `HTTP ${answer.status}`}`, 502)
    let identity: Identity
    try {
      identity = await auth.verify(tokens.id_token, tokens.access_token ? { accessToken: tokens.access_token } : {})
    } catch (cause) {
      return again(cause instanceof Error ? cause.message : String(cause), 403)
    }
    let nonce: unknown
    try {
      nonce = (JSON.parse(Buffer.from(tokens.id_token.split(".")[1] ?? "", "base64url").toString("utf8")) as { nonce?: unknown }).nonce
    } catch {
      nonce = undefined
    }
    if (nonce !== kept.n) return again("The sign-in is not the one started here. Open the address again.", 403)
    const session: Session = { p: identity.person, pr: profile.name, ...(identity.email ? { e: identity.email } : {}), a: identity.admin, h: to.hostname, x: Math.floor(nowSeconds()) + SESSION_SECONDS }
    const where = hostTarget(to.hostname, domain)
    if (where && "control" in where) {
      deps.say(`gateway: ${identity.email ?? identity.person} signed in for ${to.hostname}${to.pathname}`)
      const headers = new Headers({ location: `${to.pathname}${to.search}`, "cache-control": "no-store" })
      headers.append("set-cookie", clear)
      if (!deps.dashboardCookie) return again("Dashboard sign-in is unavailable.", 403)
      headers.append("set-cookie", await deps.dashboardCookie(to.hostname, tokens, found.userinfo_endpoint, identity.email ?? null, clientOf(profile).clientId))
      return new Response(null, { status: 302, headers })
    }
    const code = randomBytes(24).toString("base64url")
    for (const [one, handoff] of handoffs) if (handoff.until < Date.now()) handoffs.delete(one)
    handoffs.set(code, { session, until: Date.now() + HANDOFF_MS })
    deps.say(`gateway: ${identity.email ?? identity.person} signed in for ${to.hostname}`)
    const on = new URL(`https://${to.hostname}${OWN}signed-in`)
    on.searchParams.set("code", code)
    on.searchParams.set("to", `${to.pathname}${to.search}`)
    return new Response(null, { status: 302, headers: { location: on.toString(), "set-cookie": clear, "cache-control": "no-store" } })
  }

  /** The gateway's own pages on a sandbox host. */
  const own = (request: Request, host: string, path: string, origin: string): Response => {
    const url = new URL(request.url)
    if (path === `${OWN}signed-in`) {
      const code = url.searchParams.get("code") ?? ""
      const handoff = handoffs.get(code)
      handoffs.delete(code)
      if (!handoff || handoff.until < Date.now() || handoff.session.h !== host) return page("Sign-in did not finish", `<p>This link was used already or is too old. <a href="${origin}/">Open the sandbox again</a>.</p>`, 400)
      const to = url.searchParams.get("to") ?? "/"
      const path = to.startsWith("/") && !to.startsWith("//") ? to : "/"
      return new Response(null, { status: 302, headers: { location: `${origin}${path}`, "set-cookie": setCookie(SESSION_COOKIE, sign(keyOf(), handoff.session), SESSION_SECONDS), "cache-control": "no-store" } })
    }
    if (path === `${OWN}enter`) return new Response(null, { status: 302, headers: { location: `${origin}/`, "set-cookie": setCookie(ENTERED_COOKIE, "", 0), "cache-control": "no-store" } })
    if (path === `${OWN}sign-out`) {
      const headers = new Headers({ "content-type": "text/html; charset=utf-8", "cache-control": "no-store" })
      headers.append("set-cookie", setCookie(SESSION_COOKIE, "", 0))
      headers.append("set-cookie", setCookie(ENTERED_COOKIE, "", 0))
      return new Response(page("Signed out", `<p>This browser is signed out of ${escape(host)}. <a href="${origin}/">Sign in again</a>.</p>`).body, { headers })
    }
    return plain("the gateway has nothing there", 404)
  }

  // ------------------------------------------------------------ waking, entering, ways in

  const waking = new Map<string, { readonly since: number; error?: string }>()
  const wake = (target: Target, identity: Identity, why = `for ${identity.person}`) => {
    const key = `${target.profile.name}/${target.sandbox.name}`
    const under = waking.get(key)
    if (under) return under
    const entry: { since: number; error?: string } = { since: Date.now() }
    waking.set(key, entry)
    deps.say(`gateway: waking ${target.sandbox.name} ${why}`)
    void deps
      .runAs(target.profile, identity, ["up", target.sandbox.name, "--no-open", "--json"])
      .then((done) => {
        if (done.exit === 0) waking.delete(key)
        else entry.error = done.stderr.trim().split("\n").pop()?.replace(/^sbx(ctl)?: /, "") || `exit ${done.exit}`
      })
      .catch((cause: unknown) => void (entry.error = cause instanceof Error ? cause.message : String(cause)))
      .finally(() => looked.delete(target.profile.name))
    return entry
  }

  const ways = new Map<string, { readonly at: number; readonly way: Promise<WayIn> }>()
  // A held way in keeps a process and a port-forward: close each when it is too old to be used.
  const sweep = setInterval(() => {
    for (const [key, kept] of ways) if (Date.now() - kept.at >= WAY_IN_MS) dropWay(key)
  }, 60_000)
  sweep.unref?.()
  /** One way in for each running instance: to the forwarder, which every published port goes through. */
  const wayKey = (target: Target) => `${target.profile.name}/${target.sandbox.instanceId}`
  const wayIn = (target: Target, identity: Identity, secret: string) => {
    const key = wayKey(target)
    const kept = ways.get(key)
    if (kept && Date.now() - kept.at < WAY_IN_MS) return kept.way
    if (kept) dropWay(key)
    const provider = typeof target.sandbox.plugins.core?.provider === "string" ? target.sandbox.plugins.core.provider : undefined
    const way = deps
      .wayIn(target.profile, identity, { ...(provider ? { provider } : {}), instance: target.sandbox.instanceId!, port: GATEWAY_FORWARD_PORT })
      .catch((cause: unknown) => Promise.reject(new GatewayFailure("way-in", cause instanceof Error ? cause.message : String(cause))))
      .then(async (made) => {
        try {
          await probe(made, secret)
        } catch (cause) {
          made.close?.()
          throw cause
        }
        return made
      })
    way.catch(() => ways.get(key)?.way === way && ways.delete(key))
    ways.set(key, { at: Date.now(), way })
    return way
  }
  const dropWay = (key: string) => {
    const kept = ways.get(key)
    ways.delete(key)
    kept?.way.then((way) => way.close?.()).catch(() => undefined)
  }
  /** What every request through a way in carries for the provider's proxy and the forwarder. */
  const wayHeaders = (way: WayIn, secret: string, headers: Headers = new Headers()) => {
    // A held way in has no proxy of the provider's in it: a token would only reach the app.
    if (!way.held) headers.set(way.header ?? "authorization", `Bearer ${way.token}`)
    headers.set("x-sbx-gateway", secret)
    return headers
  }
  /** That the way in reaches the forwarder, and not only the provider's proxy, which answers for itself when it can't. */
  const probe = async (way: WayIn, secret: string) => {
    let answer: Response
    try {
      answer = await get(`${way.url.replace(/\/+$/, "")}${OWN}forwarder`, { headers: wayHeaders(way, secret), redirect: "manual", signal: AbortSignal.timeout(20_000) })
    } catch (cause) {
      throw new GatewayFailure("proxy", `the provider's proxy did not answer (${cause instanceof Error ? cause.message : String(cause)})`)
    }
    await answer.body?.cancel().catch(() => undefined)
    if (answer.headers.get("x-sbx-forwarder") === "ok") return
    if (answer.headers.get("x-sbx-gateway-error") === "secret") throw new GatewayFailure("proxy", "the gateway's forwarder in the sandbox has another secret: put the sandbox to sleep (`sbx sleep NAME`) and open it again")
    throw new GatewayFailure("proxy", `the provider's proxy answered for itself (HTTP ${answer.status}) without reaching the gateway's forwarder in the sandbox. One started by an older sbx gets it when it sleeps (\`sbx sleep NAME\`) and wakes again`)
  }

  const entered = (target: Target) => b64(createHash("sha256").update(`${target.sandbox.name}\n${target.sandbox.createdAt}\n${target.port.name}`).digest()).slice(0, 22)

  const enter = async (target: Target, identity: Identity, origin: string): Promise<Response> => {
    const done = await deps.runAs(target.profile, identity, ["run", target.sandbox.name, "--cwd", target.sandbox.workdir, "--timeout", String(ENTER_SECONDS), "--", "bash", "-lc", target.port.enter!])
    const path = done.exit === 0 ? enteredPath(done.stdout) : null
    if (!path) {
      const said = (done.stderr || done.stdout).trim().split("\n").slice(-3).join("\n")
      return page(`Could not open ${target.port.name}`, `<p>What lets a browser in to this port did not finish (exit ${done.exit}).</p><pre style="white-space: pre-wrap">${escape(said)}</pre><p><a href="${origin}${OWN}enter">Try again</a></p>`, 502)
    }
    return new Response(null, { status: 302, headers: { location: `${origin}${path}`, "set-cookie": setCookie(ENTERED_COOKIE, entered(target), 30 * 86400), "cache-control": "no-store" } })
  }

  // ------------------------------------------------------------ the app's requests

  const appPorts = (port: PublishedPort) => [...new Set([port.local ?? port.port, port.port])]

  /** Who opened it, for the app: JSON, in ASCII as a header must be. */
  const userHeader = (identity: Identity) => JSON.stringify({ person: identity.person, email: identity.email ?? null }).replace(/[\u007f-￿]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`)

  /** `visit`: a public request, for this public host, from this client address (if known). */
  const proxy = async (request: Request, target: Target, identity: Identity, origin: string, upgrade: (data: GatewaySocket, headers: Record<string, string>) => boolean, visit?: { readonly host: string; readonly client?: string }): Promise<Response | undefined> => {
    const appPort = target.port.local ?? target.port.port
    const what = `${target.sandbox.name}'s ${target.port.name}`
    // Anyone may make a public request: what went wrong inside is for the control plane's log.
    const failed = (title: string, text: string, status = 502) => {
      if (visit) deps.say(`gateway: ${visit.host}: ${title}: ${text}`)
      const said = visit ? "Try again in a moment." : text
      return wantsPage(request) ? page(title, `<p>${escape(said)}</p><p><a href="${origin}/">Try again</a></p>`, status) : plain(`${title}: ${said}`, status)
    }
    const headers = visit ? publicUpstreamHeaders(request.headers, visit.host, visit.client) : upstreamHeaders(request.headers, origin, appPort)
    if ("refused" in headers) return plain(headers.refused, 403)
    const secret = forwardSecret(target.sandbox.plugins)
    if (!secret) return failed(`Can't reach ${what}`, `${target.sandbox.name} was started by an older sbx, without the gateway's secret: put it to sleep (\`sbx sleep ${target.sandbox.name}\`) and open it again`)
    const url = new URL(request.url)
    const isSocket = request.headers.get("upgrade")?.toLowerCase() === "websocket"
    const held: Held = { profile: target.profile.name, ...(target.sandbox.owner ? { owner: target.sandbox.owner } : {}), ...(visit ? {} : { who: { person: identity.person, ...(identity.email ? { email: identity.email } : {}), subject: identity.subject } }) }
    const appDown = () => failed(`${what} is not running`, `nothing listens on port ${appPort} in the sandbox: is the app running?`)
    const once = async (): Promise<Response | undefined | "again"> => {
      const way = await wayIn(target, identity, secret)
      const send = wayHeaders(way, secret, new Headers(headers))
      send.set("x-sbx-port", String(target.port.port))
      send.set("x-sbx-user", visit ? PUBLIC_USER : userHeader(identity))
      const at = `${way.url.replace(/\/+$/, "")}${url.pathname}${url.search}`
      if (isSocket) {
        const protocols = (request.headers.get("sec-websocket-protocol") ?? "").split(",").map((one) => one.trim()).filter(Boolean)
        const upstream = new WebSocket(at.replace(/^http/, "ws"), { headers: Object.fromEntries(send), ...(protocols.length ? { protocols } : {}) } as unknown as string[])
        upstream.binaryType = "arraybuffer"
        const data: GatewaySocket = { gateway: true, upstream, pending: [], of: held, ...(way.bridged ? { bridged: true } : {}) }
        // From the first on: it may send before it is known here that it opened.
        upstream.onmessage = (event) => void data.pending?.push(event.data as string | ArrayBuffer)
        const opened = await new Promise<boolean>((done) => {
          const timer = setTimeout(() => done(false), 20_000)
          upstream.onopen = () => (clearTimeout(timer), done(true))
          upstream.onerror = () => (clearTimeout(timer), done(false))
          upstream.onclose = () => (clearTimeout(timer), done(false))
        })
        if (!opened) {
          try {
            upstream.close()
          } catch {
            // Never opened.
          }
          return "again"
        }
        if (!(await allowed(held))) {
          upstream.close()
          return plain("not open to you any more", 403)
        }
        return upgrade(data, upstream.protocol ? { "sec-websocket-protocol": upstream.protocol } : {}) ? undefined : plain("this is a WebSocket", 426)
      }
      const bodied = request.method !== "GET" && request.method !== "HEAD"
      const length = lengthOf(request)
      // A way in through a bridge (Nitro's, in this process or the one that holds it) can't hold back who
      // sends, and does not end a connection of its own: there a body is held whole, as large as ever.
      const bridged = way.held === true || way.header === BRIDGE_AUTH_HEADER
      // A visit has no more than that either: nobody signed in to it. (Its length was looked at already.)
      const limited = bridged || visit !== undefined
      const tooLong = () => (visit ? plain(new TooLarge().message, 413) : failed(`Too large for ${what}`, `an upload to a sandbox on this provider can be at most ${MOST_HELD / 1024 ** 2} MB`, 413))
      if (bodied && limited && length !== undefined && length > MOST_HELD) return tooLong()
      // A body the browser gave a length goes on with that length, never chunked, which some apps
      // (Python's http.server among them) read as empty. A long one goes on as it comes, held back by
      // how fast the app takes it. It can be sent only once, so it gets a connection of its own: one
      // kept from before may have been closed by the other side just now.
      const long = bodied && !bridged && length !== undefined && length > WHOLE && request.body !== null
      if (long) {
        send.set("content-length", String(length))
        send.set("connection", "keep-alive")
      }
      // One without a length is counted as it comes; `coming` until all of it did.
      const counted = bodied && limited && length === undefined && request.body !== null
      let coming = counted
      const body = !bodied ? undefined : counted ? atMost(() => request.body, MOST_HELD, undefined, () => void (coming = false)) : long || length === undefined ? request.body : await request.arrayBuffer()
      let answer: Response
      try {
        answer = await get(at, { method: request.method, headers: send, redirect: "manual", decompress: false, ...(long ? { keepalive: false } : {}), ...(body instanceof ArrayBuffer ? { body } : body ? { body, duplex: "half" } : {}) } as unknown as RequestInit)
      } catch (cause) {
        if (cause instanceof TooLarge) return tooLong()
        // The client went away in the middle of its upload, which ended it to the app too: nobody is there to be told.
        if (long && request.signal.aborted) throw cause
        if (bodied) throw new GatewayFailure("proxy", `the provider's proxy did not answer (${cause instanceof Error ? cause.message : String(cause)})`)
        return "again"
      }
      if (answer.headers.get("x-sbx-gateway-error") === "app-down") {
        await answer.body?.cancel().catch(() => undefined)
        return appDown()
      }
      if (answer.status === 401 && !bodied && !answer.headers.get("www-authenticate")) {
        // The provider's proxy's, or (public apps say it to visitors all the time) the app's own:
        // the way in still reaching the forwarder says which.
        if (!visit) return "again"
        try {
          await probe(way, secret)
        } catch {
          await answer.body?.cancel().catch(() => undefined)
          return "again"
        }
      }
      // A public app redirects to its own public origin: its Location goes back as it is.
      const follows = answer.body !== null && (answer.headers.get("content-type") ?? "").includes("text/event-stream")
      if (follows && !(await allowed(held))) {
        await answer.body!.cancel().catch(() => undefined)
        return plain("not open to you any more", 403)
      }
      const streamed = follows ? following(answer.body!, held) : answer.body
      const back = downstreamHeaders(answer.headers, origin, visit ? [] : appPorts(target.port))
      // Answered before all of a counted body came: nobody counts the rest, so the connection ends with the answer.
      if (coming) back.set("connection", "close")
      return new Response(streamed, { status: answer.status, statusText: answer.statusText, headers: back })
    }
    try {
      const first = await once()
      if (first !== "again") return first
      dropWay(wayKey(target))
      const second = await once()
      if (second !== "again") return second
      return isSocket ? failed(`Can't reach ${what}`, `the WebSocket to port ${appPort} in the sandbox did not open: is the app running, and does it take WebSockets there?`) : failed(`Can't reach ${what}`, "the provider's proxy did not let the gateway through")
    } catch (cause) {
      if (!(cause instanceof GatewayFailure)) throw cause
      return cause.kind === "way-in" ? failed(`Can't reach ${target.sandbox.name}`, `no way in to it could be made: ${cause.message}`) : failed(`Can't reach ${what}`, cause.message)
    }
  }

  // ------------------------------------------------------------ requests

  /** A request of the gateway's (its domain, or a host under it); undefined for any other. */
  /** A request to a public profile's sandbox: no sign-in, no cookie of the gateway's, woken and reached as the sandbox's maker. */
  const visit = async (request: Request, target: Target, host: string, upgrade: (data: GatewaySocket, headers: Record<string, string>) => boolean, client?: string): Promise<Response | undefined> => {
    const origin = `https://${host}`
    // Before anything is woken or taken for it.
    if ((lengthOf(request) ?? 0) > MOST_HELD) return plain(new TooLarge().message, 413)
    if (new URL(request.url).pathname.startsWith(OWN)) return plain("the gateway has nothing there", 404)
    const maker = target.sandbox.owner ? account(target.sandbox.owner) : ""
    if (!maker) {
      deps.say(`gateway: ${host}: ${target.sandbox.name} has no maker, so a public visit has nobody to wake and reach it as`)
      return plain(`${host} is not served`, 404)
    }
    const identity: Identity = { subject: `sbx-gateway-public:${maker}`, person: maker, admin: false }
    const key = `${target.profile.name}/${target.sandbox.name}`
    const state = waking.get(key)
    if (state?.error) {
      waking.delete(key)
      deps.say(`gateway: ${target.sandbox.name} did not wake for a public visit: ${state.error}`)
      return wantsPage(request) ? page(`${target.sandbox.name} did not wake`, `<p>Try again in a moment.</p><p><a href="${origin}/">Try again</a></p>`, 502) : plain(`${target.sandbox.name} did not wake`, 502)
    }
    if (state || target.sandbox.status !== "awake" || !target.sandbox.instanceId) {
      const why = deps.barred(target.profile.name, maker)
      if (why) {
        deps.say(`gateway: ${host}: ${target.sandbox.name} is not woken for a public visit: ${why}`)
        return plain(`${host} is not served`, 404)
      }
      const entry = state ?? wake(target, identity, `for a public visit to ${host}, as ${maker}`)
      if (!wantsPage(request)) return new Response(`${target.sandbox.name} is waking\n`, { status: 503, headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store", "retry-after": "5" } })
      const seconds = Math.round((Date.now() - entry.since) / 1000)
      return page(`Waking ${target.sandbox.name}`, `<p>It was asleep. This page goes on to it by itself once it is up, usually within a minute${seconds >= 5 ? ` (${seconds}s so far)` : ""}.</p>`, 202, 4)
    }
    return proxy(request, target, identity, origin, upgrade, { host, ...(client ? { client } : {}) })
  }

  /** `client`: the address the request came from, where the server knows it. */
  const handle = async (request: Request, upgrade: (data: GatewaySocket, headers: Record<string, string>) => boolean, client?: string): Promise<Response | undefined | "not-mine"> => {
    const host = hostOf(request)
    const domain = await domainOf(host)
    if (!domain) return "not-mine"
    const where = hostLabels(host, domain)
    const path = new URL(request.url).pathname
    if (!where) return plain(`${host} is not an address the gateway serves`, 404)
    if ("control" in where) {
      if (path === START_PATH && request.method === "GET") return start(request, domain)
      if (path === CALLBACK_PATH && request.method === "GET") return callback(request, domain)
      return "not-mine"
    }
    // A public profile's sandbox first: only public profiles are looked in, so nothing is said of the others.
    const opened = await resolve(where.labels, domain, true)
    if ("ambiguous" in opened) return plain(opened.ambiguous, 409)
    if ("profile" in opened) return visit(request, opened, host, upgrade, client)
    if (!(await profilesOf(domain, false)).length) return wantsPage(request) ? page("No such sandbox", `<p>${escape(opened.missing)}.</p>`, 404) : plain(opened.missing, 404)
    const origin = `https://${host}`
    if (path.startsWith(OWN)) return own(request, host, path, origin)
    const session = sessionOf(keyOf(), cookies(request.headers.get("cookie")).get(SESSION_COOKIE), host, nowSeconds())
    const signIn = () => {
      if (!wantsPage(request)) return plain("not signed in: open this address in a browser to sign in", 401)
      const url = new URL(request.url)
      return new Response(null, { status: 302, headers: { location: `https://${domain}${START_PATH}?to=${encodeURIComponent(`${origin}${url.pathname}${url.search}`)}`, "cache-control": "no-store" } })
    }
    if (!session) return signIn()
    // The cookie says who signed in; who they are now, and whether this is open to them, is asked each time.
    let identity: Identity
    try {
      identity = deps.admit(session.pr ?? "", { subject: `gateway:${session.e ?? session.p}`, person: session.p, ...(session.e ? { email: session.e } : {}) })
    } catch (cause) {
      const why = cause instanceof Error ? cause.message : String(cause)
      return wantsPage(request) ? page("Not open to you", `<p>${escape(why)}.</p><p><a href="${origin}${OWN}sign-out">Sign out</a></p>`, 403) : plain(why, 403)
    }
    const target = await resolve(where.labels, domain)
    if ("missing" in target) return wantsPage(request) ? page("No such sandbox", `<p>${escape(target.missing)}.</p>`, 404) : plain(target.missing, 404)
    if ("ambiguous" in target) return page("More than one sandbox", `<p>${escape(target.ambiguous)}.</p>`, 409)
    // Signed in with another profile (the host had no sandbox then): this one's people decide.
    if (session.pr !== target.profile.name) return signIn()
    if (!identity.admin && target.profile.settings.visibility === "owner" && !sameOwner(target.sandbox.owner, identity.person)) {
      return wantsPage(request) ? page("No such sandbox", `<p>there is no sandbox port at ${escape(host)}.</p>`, 404) : plain(`there is no sandbox port at ${host}`, 404)
    }
    const key = `${target.profile.name}/${target.sandbox.name}`
    const state = waking.get(key)
    if (state?.error) {
      waking.delete(key)
      return page(`${target.sandbox.name} did not wake`, `<p>${escape(state.error)}</p><p><a href="${origin}/">Try again</a></p>`, 502)
    }
    if (state || target.sandbox.status !== "awake" || !target.sandbox.instanceId) {
      const entry = state ?? wake(target, identity)
      if (!wantsPage(request)) return plain(`${target.sandbox.name} is waking`, 503)
      const seconds = Math.round((Date.now() - entry.since) / 1000)
      return page(`Waking ${target.sandbox.name}`, `<p>It was asleep. This page goes on to it by itself once it is up, usually within a minute${seconds >= 5 ? ` (${seconds}s so far)` : ""}.</p>`, 202, 4)
    }
    if (target.port.enter && wantsPage(request) && cookies(request.headers.get("cookie")).get(ENTERED_COOKIE) !== entered(target)) return enter(target, identity, origin)
    return proxy(request, target, identity, origin, upgrade)
  }

  /** What is open now, with what ends each. */
  const connections = new Map<object, { readonly of: Held; readonly end: () => void }>()
  /** Known from now on, and looked at once more: what changed while it was being made ended only those known then. */
  const hold = (key: object, one: { readonly of: Held; readonly end: () => void }): void => {
    connections.set(key, one)
    void allowed(one.of).then((yes) => void (!yes && connections.has(key) && one.end()))
  }
  /** An answer that goes on for as long as it is listened to: ended, too, when it is no longer theirs. */
  const following = (body: ReadableStream<Uint8Array>, of: Held): ReadableStream<Uint8Array> => {
    const key = {}
    const reader = body.getReader()
    const over = () => void connections.delete(key)
    return new ReadableStream<Uint8Array>({
      start: (to) =>
        void hold(key, {
          of,
          end: () => {
            over()
            void reader.cancel().catch(() => undefined)
            try {
              to.close()
            } catch {
              // Over already.
            }
          },
        }),
      pull: async (to) => {
        const next = await reader.read().catch(() => ({ done: true as const, value: undefined }))
        if (!connections.has(key)) return
        if (next.done) {
          over()
          to.close()
        } else to.enqueue(next.value)
      },
      cancel: () => {
        over()
        return reader.cancel()
      },
    })
  }
  /** Whether what is open is still for whoever has it: not when they were taken off, the profile is not open to them, or it shows a sandbox to its owner alone now. */
  const allowed = async (of: Held): Promise<boolean> => {
    const all = await profiles().catch(() => undefined)
    const profile = all?.find((one) => one.name === of.profile)
    if (all && !profile) return false
    if (!of.who) return !profile || profile.gateway?.public === true
    try {
      const now = deps.admit(of.profile, of.who)
      return now.admin || profile?.settings.visibility !== "owner" || sameOwner(of.owner, now.person)
    } catch {
      return false
    }
  }
  /** What is served changed: end what is no longer for whoever has it. */
  const recheck = async (): Promise<void> => {
    profilesSeen = undefined
    for (const { of, end } of [...connections.values()]) if (!(await allowed(of))) end()
  }

  /** What a carried WebSocket does, for the server's own handlers. */
  const socket = {
    open(client: ServerWebSocket<GatewaySocket>) {
      const { of } = client.data
      try {
        if (of.who) deps.admit(of.profile, of.who)
      } catch {
        return client.close(1008, "not open to you any more")
      }
      hold(client.data, { of, end: () => client.close(1008, "not open to you any more") })
      const { upstream, bridged } = client.data
      for (const message of client.data.pending ?? []) client.send(message)
      delete client.data.pending
      upstream.onmessage = (event) => passOn(client, upstream, event.data as string | ArrayBuffer, bridged)
      upstream.onclose = (event) => client.close(event.code === 1005 || event.code === 1006 ? 1000 : event.code, event.reason)
      upstream.onerror = () => client.close(1011, "the sandbox's port went away")
    },
    message(client: ServerWebSocket<GatewaySocket>, message: string | Buffer) {
      try {
        client.data.upstream.send(message)
      } catch {
        client.close(1011, "the sandbox's port went away")
      }
    },
    close(client: ServerWebSocket<GatewaySocket>) {
      connections.delete(client.data)
      try {
        client.data.upstream.close()
      } catch {
        // Already closed.
      }
    },
  }

  /** Whether a host is a sandbox's, as far as the gateway last knew: without waiting for anything. */
  const claims = (host: string) => domains.some((domain) => host.endsWith(`.${domain}`))

  /** Redirect a browser on the control plane host to sign in via OIDC for `/dashboard`, when `[gateway]` is configured. */
  const dashboardSignIn = async (request: Request): Promise<Response | null> => {
    const url = new URL(request.url)
    return controlSignIn(request, `${url.pathname}${url.search}`)
  }

  /** Redirect a browser on the control plane's own host to sign in, and back to `back` there; null without a browser sign-in.
   * `again`: the issuer asks again, even with a session of its own (after signing out). */
  const controlSignIn = async (request: Request, back: string, again = false): Promise<Response | null> => {
    const host = hostOf(request)
    const domain = await domainOf(host)
    if (!domain) return null
    const where = hostTarget(host, domain)
    if (!where || !("control" in where)) return null
    const to = `https://${domain}${back.startsWith("/") ? back : new URL(back).pathname + new URL(back).search}`
    return new Response(null, { status: 302, headers: { location: `https://${domain}${START_PATH}?to=${encodeURIComponent(to)}${again ? "&prompt=login" : ""}`, "cache-control": "no-store" } })
  }

  const dashboardSignOut = (request: Request): Response => {
    const host = hostOf(request)
    const headers = new Headers({ "content-type": "text/html; charset=utf-8", "cache-control": "no-store" })
    headers.append("set-cookie", setCookie(SESSION_COOKIE, "", 0))
    return new Response(page("Signed out", `<p>This browser is signed out of ${escape(host)}/dashboard. <a href="/dashboard">Sign in again</a>.</p>`).body, { headers })
  }

  return { handle, socket, recheck, connections: () => connections.size, claims, dashboardSignIn, controlSignIn, dashboardSignOut, stop: () => (clearInterval(sweep), [...ways.keys()].forEach(dropWay)) }
}
