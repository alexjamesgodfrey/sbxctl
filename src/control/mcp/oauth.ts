/**
 * The control plane as an OAuth 2.1 authorization server for its MCP endpoint, so that an MCP
 * client (Claude, ChatGPT, Codex, an IDE) signs a person in with nothing set up beforehand: it
 * finds this server from the endpoint (Protected Resource Metadata, RFC 9728; Authorization Server
 * Metadata, RFC 8414), says who it is with a Client ID Metadata Document (its client_id is a URL)
 * or registers itself (RFC 7591, with `application_type`), sends the person here with PKCE (S256)
 * and the resource it wants a token for (RFC 8707), and gets a code back with `iss` (RFC 9207).
 *
 * Who the person is is not this server's to say: they sign in with the profiles' own auth provider
 * (auth/oidc.ts), in the browser, as they do for the gateway and the
 * dashboard (control/gateway.ts), and the profile's people (`allow`, `admins`, the team) decide
 * whether they may. This server then asks them whether the client may act for them, and gives
 * the client a token made out to this MCP endpoint alone, for an hour, and a refresh token that
 * changes each time it is used (a used one again ends the grant). Tokens it did not make are not
 * taken at /mcp; a program that has a sign-in of the issuer already (`sbx login`) exchanges it for
 * one (RFC 8693) without a browser.
 *
 * What is kept: the refresh tokens' grants, where the profiles are kept (the state provider), as a
 * hash; the codes, in memory for a minute. A registered client is its own client_id, signed: there
 * is nothing to keep for it.
 */
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto"
import { lookup } from "node:dns/promises"
import { isIP } from "node:net"
import type { Identity } from "../../core/auth.ts"
import { ALL_SCOPES, SCOPES } from "../api/operation.ts"

/** How long an access token lasts, and a refresh token's grant without use. */
export const ACCESS_SECONDS = 3600
const GRANT_SECONDS = 30 * 86400
const CODE_MS = 60_000
const CONSENT_SECONDS = 600
/** A refresh token just replaced still counts this long, for a client whose answer was lost. */
const REUSE_GRACE_MS = 60_000
const TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
const ID_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:id_token"
const ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"

export const MCP_PATH = "/mcp"
/** REST resource URI for read-only access to one profile's runs (RFC 8707). */
export const runResourceOf = (origin: string, profile: string) => `${origin}/v1/profiles/${encodeURIComponent(profile)}/runs`

/** Who an access token is for, once it checks out. */
export interface TokenClaims {
  readonly iss: string
  readonly aud: string
  readonly sub: string
  readonly email?: string
  readonly person: string
  readonly scope: string
  readonly runProfile?: string
  readonly client_id: string
  readonly grant?: string
  readonly iat: number
  readonly exp: number
}

/** A grant: what a refresh token stands for. */
interface Grant {
  readonly id: string
  readonly sub: string
  readonly email?: string
  readonly person: string
  readonly clientId: string
  readonly clientName: string
  readonly scope: string
  readonly runProfile?: string
  readonly resource: string
  readonly created: number
  used: number
  hash: string
  previous?: { readonly hash: string; readonly until: number }
}

/** Where grants are kept: the profiles' state provider, or (with none) this machine. */
export interface GrantStore {
  readonly get: (id: string) => Promise<string | null>
  readonly put: (id: string, value: string) => Promise<void>
  readonly delete: (id: string) => Promise<void>
}

/** A client, as registered or as its metadata document says. */
interface Client {
  readonly id: string
  readonly name: string
  readonly redirectUris: ReadonlyArray<string>
  /** none: a public client (PKCE is what protects it); else how it proves itself at the token endpoint. */
  readonly auth: "none" | "client_secret_post" | "client_secret_basic"
  readonly type: "web" | "native"
  readonly refresh: boolean
  readonly uri?: string
  /** Where its id came from: registered here, or a document at a URL. */
  readonly from: "registered" | "document"
}

export interface OAuthDeps {
  readonly runProfiles?: (identity: Identity) => Promise<ReadonlyArray<string>>
  /** The key everything here is signed with (made once, kept on this machine). */
  readonly key: () => Buffer
  readonly grants: () => GrantStore
  /** The person signed in on this browser, at the control plane's own address (the gateway's session); null when nobody is. */
  readonly session: (request: Request) => Promise<Identity | null>
  /** Where a browser signs in, to come back to `to`; null when this control plane has no browser sign-in. */
  readonly signIn: (request: Request, to: string) => Promise<Response | null>
  /** Who a person is, by their email, among the profiles' people: throws, saying why, when they may not use it. */
  readonly admit: (who: { readonly email?: string; readonly subject: string; readonly person: string }) => Identity
  /** Who a sign-in of the profiles' issuer is (an ID token, and its access token where the issuer needs one). */
  readonly exchange: (token: string, accessToken?: string) => Promise<Identity>
  readonly say: (line: string) => void
  /** Stand-ins (tests). */
  readonly fetch?: (url: string, init?: RequestInit) => Promise<Response>
  readonly resolve?: (host: string) => Promise<ReadonlyArray<string>>
  readonly now?: () => number
}

const b64 = (data: Buffer | string) => Buffer.from(data).toString("base64url")
const sha256 = (text: string) => createHash("sha256").update(text).digest("base64url")
const escapeHtml = (text: string) => text.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!)
const equal = (a: string, b: string) => {
  const x = Buffer.from(a)
  const y = Buffer.from(b)
  return x.length === y.length && timingSafeEqual(x, y)
}

const json = (value: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(`${JSON.stringify(value)}\n`, { status, headers: { "content-type": "application/json", "cache-control": "no-store", pragma: "no-cache", ...CORS, ...headers } })

/** What a browser-based client (an inspector, a web app) may ask of the metadata and token endpoints. */
export const CORS: Record<string, string> = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET, POST, OPTIONS",
  "access-control-allow-headers": "authorization, content-type, mcp-protocol-version, mcp-method, mcp-name, mcp-session-id, last-event-id, x-sbx-access-token",
  "access-control-expose-headers": "www-authenticate, mcp-session-id, mcp-protocol-version",
  "access-control-max-age": "86400",
}

const oauthError = (error: string, description: string, status = 400, headers: Record<string, string> = {}) => json({ error, error_description: description }, status, headers)

/** A page for a person in the browser. */
const page = (title: string, body: string, status = 200) =>
  new Response(
    `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${escapeHtml(title)}</title>` +
      `<style>:root{color-scheme:light dark}body{font:16px/1.5 system-ui,sans-serif;max-width:34rem;margin:12vh auto;padding:0 1rem}h1{font-size:1.25rem}code{font-size:.9em}` +
      `.who{opacity:.75}form{display:flex;flex-wrap:wrap;gap:.75rem;margin-top:1.5rem}label,small{width:100%}select{font:inherit;display:block;padding:.5rem;margin-top:.35rem;width:100%}button{font:inherit;padding:.5rem 1.25rem;border-radius:.5rem;border:1px solid #8886;cursor:pointer}button[value=allow]{background:#2563eb;color:#fff;border-color:#2563eb}ul{padding-left:1.25rem}</style>` +
      `<h1>${escapeHtml(title)}</h1>${body}`,
    {
      status,
      headers: {
        "content-type": "text/html; charset=utf-8",
        "cache-control": "no-store",
        // Never in a frame: the page is a decision, and a frame could make it someone else's click.
        "x-frame-options": "DENY",
        "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
        "referrer-policy": "no-referrer",
      },
    },
  )

/** A loopback redirect URI: any port, as a native app's (RFC 8252). */
/** The grants a client asked for that this server gives it: authorization_code and refresh_token, the rest left out. */
const clientGrants = (asked: unknown[]) => [...new Set(asked.map(String).filter((grant) => grant === "authorization_code" || grant === "refresh_token"))]

const loopback = (url: URL) => url.protocol === "http:" && (url.hostname === "localhost" || url.hostname === "127.0.0.1" || url.hostname === "[::1]")

/** Whether a redirect URI is one a client may register: https, a loopback address, or an app's own scheme (native). */
const redirectProblem = (uri: string, type: "web" | "native"): string | undefined => {
  let url: URL
  try {
    url = new URL(uri)
  } catch {
    return `${uri} is not a URL`
  }
  if (url.hash) return `${uri} has a fragment`
  if (url.protocol === "https:") return undefined
  if (loopback(url)) return undefined
  if (/^(javascript|data|file|vbscript|blob|about|http):$/.test(url.protocol)) return `${uri}: a redirect is https, or http to localhost`
  // A private-use scheme (com.example.app:/callback) is a native app's.
  return type === "native" ? undefined : `${uri}: a web client redirects to https (a native app, with application_type "native", may use its own scheme)`
}

/** Whether `given` is one of the client's redirect URIs: exactly, or for a loopback one on any port. */
const redirectMatches = (client: Client, given: string) =>
  client.redirectUris.some((uri) => {
    if (uri === given) return true
    try {
      const a = new URL(uri)
      const b = new URL(given)
      return loopback(a) && loopback(b) && a.hostname === b.hostname && a.pathname === b.pathname && a.search === b.search
    } catch {
      return false
    }
  })

/** An address a server must not be made to fetch: this machine, its network, the cloud's metadata. */
export const privateAddress = (ip: string): boolean => {
  if (isIP(ip) === 4) {
    const [a, b] = ip.split(".").map(Number) as [number, number]
    return a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || a >= 224
  }
  const low = ip.toLowerCase()
  if (low.startsWith("::ffff:")) return privateAddress(low.slice(7))
  return low === "::1" || low === "::" || low.startsWith("fc") || low.startsWith("fd") || low.startsWith("fe8") || low.startsWith("fe9") || low.startsWith("fea") || low.startsWith("feb") || low.startsWith("ff")
}

export const oauth = (deps: OAuthDeps) => {
  const now = () => (deps.now ? deps.now() : Date.now())
  const seconds = () => Math.floor(now() / 1000)
  const mac = (text: string, bytes = 32) => createHmac("sha256", deps.key()).update(text).digest().subarray(0, bytes)
  const sign = (value: unknown) => {
    const body = b64(JSON.stringify(value))
    return `${body}.${b64(mac(`signed\0${body}`))}`
  }
  const unsign = <A>(signed: string | null | undefined): A | null => {
    if (!signed) return null
    const [body, given] = signed.split(".")
    if (!body || !given || !equal(given, b64(mac(`signed\0${body}`)))) return null
    try {
      return JSON.parse(Buffer.from(body, "base64url").toString("utf8")) as A
    } catch {
      return null
    }
  }

  // ---------------------------------------------------------------- access tokens (a JWT, HS256)

  const accessToken = (claims: Omit<TokenClaims, "iat" | "exp">): string => {
    const head = b64(JSON.stringify({ alg: "HS256", typ: "at+jwt", kid: "sbx-mcp-1" }))
    const body = b64(JSON.stringify({ ...claims, iat: seconds(), exp: seconds() + ACCESS_SECONDS, jti: b64(randomBytes(9)) }))
    return `${head}.${body}.${b64(createHmac("sha256", deps.key()).update(`${head}.${body}`).digest())}`
  }

  /** Who an access token at `resource` is for; null when it is not one of this server's for it, or is over. */
  const verify = (token: string, resource: string): TokenClaims | null => {
    const parts = token.split(".")
    if (parts.length !== 3) return null
    const wanted = b64(createHmac("sha256", deps.key()).update(`${parts[0]}.${parts[1]}`).digest())
    if (!equal(parts[2]!, wanted)) return null
    let claims: TokenClaims
    try {
      claims = JSON.parse(Buffer.from(parts[1]!, "base64url").toString("utf8")) as TokenClaims
    } catch {
      return null
    }
    if (claims.aud !== resource || typeof claims.exp !== "number" || claims.exp <= seconds() || typeof claims.person !== "string") return null
    return claims
  }

  // ---------------------------------------------------------------- clients

  /** A client registered here is its own id: what it registered, signed. */
  const registeredId = (client: Omit<Client, "id" | "from">) =>
    `sbxc_${sign({ n: client.name, r: client.redirectUris, a: client.auth, t: client.type, ...(client.uri ? { u: client.uri } : {}), ...(!client.refresh ? { g: 0 } : {}) })}`
  const secretOf = (clientId: string) => b64(mac(`client-secret\0${clientId}`))

  const documents = new Map<string, { readonly client: Client; readonly until: number }>()
  const get = deps.fetch ?? ((url: string, init?: RequestInit) => fetch(url, init))
  const resolve = deps.resolve ?? (async (host: string) => (await lookup(host, { all: true })).map((one) => one.address))

  /** A client by its id: one registered here, or the metadata document at its URL. */
  const clientOf = async (id: string): Promise<Client | string> => {
    if (id.startsWith("sbxc_")) {
      const made = unsign<{ n: string; r: string[]; a: Client["auth"]; t: Client["type"]; u?: string; g?: number }>(id.slice(5))
      if (!made) return "this client_id was not registered here"
      return { id, name: made.n, redirectUris: made.r, auth: made.a, type: made.t, refresh: made.g !== 0, ...(made.u ? { uri: made.u } : {}), from: "registered" }
    }
    if (!id.startsWith("https://")) return "client_id is one this server registered, or the https URL of a client metadata document"
    const kept = documents.get(id)
    if (kept && kept.until > now()) return kept.client
    let url: URL
    try {
      url = new URL(id)
    } catch {
      return "client_id is not a URL"
    }
    if (url.pathname === "/" || url.username || url.password || url.hash) return "a client metadata document's URL has a path, and no credentials or fragment"
    const host = url.hostname.replace(/^\[|\]$/g, "")
    try {
      const addresses = isIP(host) ? [host] : await resolve(host)
      if (!addresses.length || addresses.some(privateAddress)) return `${url.host} is not an address this server fetches a client's document from`
    } catch {
      return `${url.host} does not resolve`
    }
    let document: Record<string, unknown>
    let maxAge = 600
    try {
      const response = await get(id, { redirect: "error", headers: { accept: "application/json" }, signal: AbortSignal.timeout(5_000) })
      if (!response.ok) return `the client's metadata document answered HTTP ${response.status}`
      const text = await response.text()
      if (text.length > 20_000) return "the client's metadata document is too large"
      document = JSON.parse(text) as Record<string, unknown>
      const age = /max-age=(\d+)/.exec(response.headers.get("cache-control") ?? "")?.[1]
      if (age) maxAge = Math.min(86_400, Math.max(60, Number(age)))
    } catch {
      return "the client's metadata document could not be read"
    }
    if (document.client_id !== id) return "the client's metadata document names another client_id than its own URL"
    const uris = document.redirect_uris
    if (!Array.isArray(uris) || !uris.length || uris.some((uri) => typeof uri !== "string")) return "the client's metadata document has no redirect_uris"
    const type = document.application_type === "native" ? "native" : "web"
    for (const uri of uris as string[]) {
      const problem = redirectProblem(uri, uris.every((one) => loopback(new URL(one))) ? "native" : type)
      if (problem) return problem
    }
    // Grants this server does not offer (Claude's document lists jwt-bearer, say) are left out, as
    // RFC 7591 lets a server do; the client needs authorization_code, and refresh_token if it wants one.
    const grants = document.grant_types === undefined ? ["authorization_code", "refresh_token"] : Array.isArray(document.grant_types) ? clientGrants(document.grant_types) : null
    if (!grants || !grants.includes("authorization_code")) {
      return "the client's metadata document does not list the authorization_code grant"
    }
    const client: Client = {
      id,
      name: typeof document.client_name === "string" && document.client_name.trim() ? document.client_name.trim().slice(0, 100) : url.host,
      redirectUris: uris as string[],
      // A document's client proves itself with PKCE (this server takes no private_key_jwt).
      auth: "none",
      type,
      refresh: grants.includes("refresh_token"),
      ...(typeof document.client_uri === "string" ? { uri: document.client_uri } : {}),
      from: "document",
    }
    if (documents.size > 1000) documents.clear()
    documents.set(id, { client, until: now() + maxAge * 1000 })
    return client
  }

  /** The client a token request is from, proving itself as it registered to. */
  const authenticated = async (request: Request, form: URLSearchParams): Promise<Client | Response> => {
    let id = form.get("client_id") ?? ""
    let secret = form.get("client_secret") ?? undefined
    const basic = /^Basic\s+(\S+)$/i.exec(request.headers.get("authorization") ?? "")?.[1]
    if (basic) {
      const [user, pass] = Buffer.from(basic, "base64").toString("utf8").split(":")
      id = decodeURIComponent(user ?? "")
      secret = decodeURIComponent(pass ?? "")
    }
    if (!id) return oauthError("invalid_client", "client_id is missing", 401)
    const client = await clientOf(id)
    if (typeof client === "string") return oauthError("invalid_client", client, 401)
    if (client.auth !== "none") {
      if (!secret || !equal(secret, secretOf(client.id))) return oauthError("invalid_client", "the client's secret is wrong or missing", 401, basic ? { "www-authenticate": 'Basic realm="sbx"' } : {})
    }
    return client
  }

  // ---------------------------------------------------------------- what this server says of itself

  const metadata = (origin: string) => ({
    issuer: origin,
    authorization_endpoint: `${origin}/oauth/authorize`,
    token_endpoint: `${origin}/oauth/token`,
    registration_endpoint: `${origin}/oauth/register`,
    revocation_endpoint: `${origin}/oauth/revoke`,
    scopes_supported: ALL_SCOPES,
    response_types_supported: ["code"],
    response_modes_supported: ["query"],
    grant_types_supported: ["authorization_code", "refresh_token", TOKEN_EXCHANGE],
    token_endpoint_auth_methods_supported: ["none", "client_secret_post", "client_secret_basic"],
    revocation_endpoint_auth_methods_supported: ["none", "client_secret_post", "client_secret_basic"],
    code_challenge_methods_supported: ["S256"],
    client_id_metadata_document_supported: true,
    authorization_response_iss_parameter_supported: true,
    service_documentation: `${origin}/v1/openapi.json`,
  })

  const protectedResource = (origin: string) => ({
    resource: `${origin}${MCP_PATH}`,
    authorization_servers: [origin],
    scopes_supported: ALL_SCOPES,
    bearer_methods_supported: ["header"],
    resource_name: "sbx control plane",
    resource_documentation: `${origin}/v1/openapi.json`,
  })

  /** What a client is told when it has no token, or a bad one (401). */
  const unauthorized = (origin: string, error?: { readonly code: string; readonly description: string }) =>
    json(
      { jsonrpc: "2.0", id: null, error: { code: -32001, message: error?.description ?? "sign in: this MCP server needs a token from its authorization server" } },
      401,
      { "www-authenticate": `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource${MCP_PATH}", scope="${ALL_SCOPES.join(" ")}"${error ? `, error="${error.code}", error_description="${error.description.replace(/"/g, "'")}"` : ""}` },
    )

  /** What a client is told when its token lacks a scope (403), so that it asks for it (step-up). */
  const insufficient = (origin: string, scopes: ReadonlyArray<string>, description: string) =>
    json({ jsonrpc: "2.0", id: null, error: { code: -32001, message: description } }, 403, {
      "www-authenticate": `Bearer error="insufficient_scope", scope="${scopes.join(" ")}", resource_metadata="${origin}/.well-known/oauth-protected-resource${MCP_PATH}", error_description="${description.replace(/"/g, "'")}"`,
    })

  // ---------------------------------------------------------------- registration (RFC 7591)

  const register = async (request: Request, origin: string): Promise<Response> => {
    let body: Record<string, unknown>
    try {
      body = (await request.json()) as Record<string, unknown>
      if (typeof body !== "object" || body === null || Array.isArray(body)) throw new Error()
    } catch {
      return oauthError("invalid_client_metadata", "the registration is a JSON object")
    }
    const uris = body.redirect_uris
    if (!Array.isArray(uris) || !uris.length || uris.length > 20 || uris.some((uri) => typeof uri !== "string" || uri.length > 2000)) return oauthError("invalid_redirect_uri", "redirect_uris is a list of URLs")
    const type: Client["type"] = body.application_type === "native" ? "native" : body.application_type === undefined && (uris as string[]).every((uri) => /^http:\/\/(localhost|127\.0\.0\.1|\[::1\])[:/]/.test(uri) || !/^https?:/.test(uri)) ? "native" : "web"
    for (const uri of uris as string[]) {
      const problem = redirectProblem(uri, type)
      if (problem) return oauthError("invalid_redirect_uri", problem)
    }
    const method = body.token_endpoint_auth_method ?? "client_secret_basic"
    if (method !== "none" && method !== "client_secret_post" && method !== "client_secret_basic") return oauthError("invalid_client_metadata", `token_endpoint_auth_method ${JSON.stringify(method)} is not one this server takes: none, client_secret_post or client_secret_basic`)
    const grants = Array.isArray(body.grant_types) ? clientGrants(body.grant_types) : ["authorization_code", "refresh_token"]
    if (!grants.includes("authorization_code")) return oauthError("invalid_client_metadata", "grant_types include authorization_code (and optionally refresh_token); others are left out")
    const name = typeof body.client_name === "string" && body.client_name.trim() ? body.client_name.trim().slice(0, 100) : "An MCP client"
    const uri = typeof body.client_uri === "string" && /^https:\/\//.test(body.client_uri) ? body.client_uri.slice(0, 500) : undefined
    const client = { name, redirectUris: uris as string[], auth: method as Client["auth"], type, refresh: grants.includes("refresh_token"), ...(uri ? { uri } : {}) }
    const id = registeredId(client)
    deps.say(`mcp: registered client "${name}" (${type}, redirects to ${[...new Set((uris as string[]).map((one) => new URL(one).host || one))].join(", ")})`)
    return json(
      {
        client_id: id,
        client_id_issued_at: seconds(),
        ...(method !== "none" ? { client_secret: secretOf(id), client_secret_expires_at: 0 } : {}),
        client_name: name,
        redirect_uris: uris,
        token_endpoint_auth_method: method,
        grant_types: grants,
        response_types: ["code"],
        application_type: type,
        scope: ALL_SCOPES.join(" "),
        ...(uri ? { client_uri: uri } : {}),
      },
      201,
    )
  }

  // ---------------------------------------------------------------- authorization

  interface Ask {
    readonly clientId: string
    readonly redirectUri: string
    readonly state?: string
    readonly challenge: string
    readonly runProfile?: string
    readonly scope: string
    readonly resource: string
  }

  /** Where the client is sent back to, with `iss` always (RFC 9207). */
  const back = (ask: Pick<Ask, "redirectUri" | "state">, origin: string, params: Record<string, string>) => {
    const url = new URL(ask.redirectUri)
    for (const [key, value] of Object.entries(params)) url.searchParams.set(key, value)
    if (ask.state !== undefined) url.searchParams.set("state", ask.state)
    url.searchParams.set("iss", origin)
    return new Response(null, { status: 302, headers: { location: url.toString(), "cache-control": "no-store" } })
  }

  /** The scopes asked for that this server has; all of them when none (or none it has) were asked. */
  const scopesOf = (asked: string | null) => {
    const known = (asked ?? "").split(/\s+/).filter((one) => ALL_SCOPES.includes(one))
    return (known.length ? [...new Set(known)] : [...ALL_SCOPES]).join(" ")
  }

  /** The resource a request names: this server's MCP endpoint, or (with run_profile) that profile's runs REST endpoint. */
  const resourceOf = (named: string | null, origin: string, runProfile?: string): string | null => {
    const own = `${origin}${MCP_PATH}`
    if (!named) return own
    try {
      const url = new URL(named)
      const canonical = `${url.protocol}//${url.host}`.toLowerCase() + url.pathname.replace(/\/+$/, "")
      if (canonical === own.toLowerCase() || canonical === origin.toLowerCase()) return own
      if (runProfile) {
        const runs = runResourceOf(origin, runProfile)
        if (canonical === runs.toLowerCase()) return runs
      }
      return null
    } catch {
      return null
    }
  }

  /** The person, signed in on this browser, as the profiles' people have them; a page that says why not. */
  const personOf = async (request: Request): Promise<Identity | Response | null> => {
    let signedIn: Identity | null
    try {
      signedIn = await deps.session(request)
    } catch (cause) {
      return page("You may not use this control plane", `<p>${escapeHtml(cause instanceof Error ? cause.message : String(cause))}</p>`, 403)
    }
    if (!signedIn) return null
    try {
      return deps.admit({ ...(signedIn.email ? { email: signedIn.email } : {}), subject: signedIn.subject, person: signedIn.person })
    } catch (cause) {
      return page("You may not use this control plane", `<p>${escapeHtml(cause instanceof Error ? cause.message : String(cause))}</p>`, 403)
    }
  }


  const canReadRuns = async (person: Identity, profile: string) => Boolean((await deps.runProfiles?.(person))?.includes(profile))
  const authorize = async (request: Request, url: URL, origin: string): Promise<Response> => {
    const params = url.searchParams
    const clientId = params.get("client_id") ?? ""
    const client = clientId ? await clientOf(clientId) : "client_id is missing"
    if (typeof client === "string") return page("This app can't sign in here", `<p>${escapeHtml(client)}.</p>`, 400)
    const redirectUri = params.get("redirect_uri") ?? (client.redirectUris.length === 1 ? client.redirectUris[0]! : "")
    if (!redirectUri || !redirectMatches(client, redirectUri)) return page("This app can't sign in here", "<p>It asked to be sent back to an address it did not register.</p>", 400)
    const state = params.get("state") ?? undefined
    const fail = (error: string, description: string) => back({ redirectUri, ...(state !== undefined ? { state } : {}) }, origin, { error, error_description: description })
    if (params.get("response_type") !== "code") return fail("unsupported_response_type", "response_type is code")
    const challenge = params.get("code_challenge") ?? ""
    if (!/^[A-Za-z0-9_-]{43}$/.test(challenge) || (params.get("code_challenge_method") ?? "plain") !== "S256") return fail("invalid_request", "PKCE with S256 is required: code_challenge and code_challenge_method=S256")
    const target = params.get("run_profile")
    if (target !== null && (!target || !scopesOf(params.get("scope")).split(" ").includes(SCOPES.read))) return fail("invalid_scope", "Request read access for one run profile.")
    const resource = resourceOf(params.get("resource"), origin, target ?? undefined)
    if (!resource) return fail("invalid_target", target ? `this server gives tokens for ${origin}${MCP_PATH} or ${runResourceOf(origin, target)} only` : `this server gives tokens for ${origin}${MCP_PATH} only`)
    const ask: Ask = { clientId: client.id, redirectUri, ...(state !== undefined ? { state } : {}), challenge, ...(target ? { scope: SCOPES.read, runProfile: target } : { scope: scopesOf(params.get("scope")) }), resource }

    const person = await personOf(request)
    if (person instanceof Response) return person
    if (!person) {
      const signIn = await deps.signIn(request, `${origin}${url.pathname}${url.search}`)
      if (signIn) return signIn
      return page("No sign-in here", "<p>This control plane has no browser sign-in ([gateway] domain and client_id with its [auth]), so an app can't be let in from a browser. A program that has a sign-in already exchanges it for a token at the token endpoint.</p>", 501)
    }
    if (target && !await canReadRuns(person, target)) return fail("invalid_scope", "This profile is unavailable.")
    const consent = sign({ ...ask, p: person.person, x: seconds() + CONSENT_SECONDS })
    const redirectHost = (() => {
      const target = new URL(redirectUri)
      return target.host || `${target.protocol}//`
    })()
    const scopes = ask.scope.split(" ")
    const localOnly = loopback(new URL(redirectUri))
    const profiles = !target && scopes.includes(SCOPES.read) ? await deps.runProfiles?.(person) : undefined
    const access = profiles?.length ? `<label>Access<select name="run_profile"><option value="">All requested permissions</option>${profiles.map((name) => `<option value="${escapeHtml(name)}">Only read runs · ${escapeHtml(name)}</option>`).join("")}</select></label><small>When limited to one profile, this app can only read its run history and selected result files. It cannot run commands or change anything.</small>` : ""
    return page(
      `Let ${client.name} use sbx?`,
      `<p class="who">Signed in as <b>${escapeHtml(person.email ?? person.person)}</b> on ${escapeHtml(new URL(origin).host)}.</p>` +
        `<p><b>${escapeHtml(client.name)}</b>${client.from === "document" ? ` (<code>${escapeHtml(new URL(client.id).host)}</code>)` : ""} asks to act as you here. It will be able to:</p><ul>` +
        (target ? `<li>only read run history and selected result files of <b>${escapeHtml(target)}</b></li>` : scopes.includes(SCOPES.read) ? "<li>see your profiles, sandboxes, boards and the team</li>" : "") +
        (scopes.includes(SCOPES.write) ? "<li>make, wake, run commands in, put to sleep and remove sandboxes, and change profiles and settings, as you may</li>" : "") +
        `</ul><p>You will be sent back to <code>${escapeHtml(redirectHost)}</code>.${localOnly ? " That is a program on your own computer: allow it only if you just started it." : ""}</p>` +
        `<form method="post" action="/oauth/authorize"><input type="hidden" name="consent" value="${escapeHtml(consent)}">${access}<button type="submit" name="decision" value="allow">Allow</button><button type="submit" name="decision" value="deny">Deny</button></form>`,
    )
  }

  /** The person's answer, from the page above. */
  const decide = async (request: Request, origin: string): Promise<Response> => {
    // From this server's own page only: a form posted from anywhere else is not the person's answer.
    const from = request.headers.get("origin")
    const site = request.headers.get("sec-fetch-site")
    if ((from !== null && from !== origin && from !== "null") || (site !== null && site !== "same-origin")) return page("Not sent from here", "<p>This answer did not come from this server's own page.</p>", 403)
    const form = new URLSearchParams(await request.text())
    const ask = unsign<Ask & { p: string; x: number }>(form.get("consent"))
    if (!ask || ask.x <= seconds()) return page("This page is too old", "<p>Start again from the app.</p>", 400)
    const person = await personOf(request)
    if (person instanceof Response) return person
    if (!person || person.person !== ask.p) return page("Signed in as someone else", "<p>Start again from the app.</p>", 400)
    if (form.get("decision") !== "allow") {
      deps.say(`mcp: ${person.email ?? person.person} did not let a client in`)
      return back(ask, origin, { error: "access_denied", error_description: "the person did not allow it" })
    }
    const profile = ask.runProfile ?? form.get("run_profile")
    if (profile && (!ask.scope.split(" ").includes(SCOPES.read) || !await canReadRuns(person, profile))) return page("Profile unavailable", "<p>Choose a profile with an enabled run endpoint.</p>", 403)
    const approved = profile ? { ...ask, scope: SCOPES.read, runProfile: profile } : ask
    const code = b64(randomBytes(32))
    for (const [one, kept] of codes) if (kept.until < now()) codes.delete(one)
    codes.set(code, { ask: approved, identity: person, until: now() + CODE_MS })
    deps.say(`mcp: ${person.email ?? person.person} let ${ask.clientId.startsWith("https://") ? new URL(ask.clientId).host : "a registered client"} in (${approved.scope}${profile ? " runs of " + profile : ""})`)
    return back(ask, origin, { code })
  }

  const codes = new Map<string, { readonly ask: Ask; readonly identity: Identity; readonly until: number }>()

  // ---------------------------------------------------------------- tokens

  const tokens = async (identity: Identity, client: Pick<Client, "id" | "name">, scope: string, resource: string, origin: string, refresh: boolean, grantId?: string, runProfile?: string, exchanged = false) => {
    const claims = { iss: origin, aud: resource, sub: identity.subject, ...(identity.email ? { email: identity.email } : {}), person: identity.person, scope, client_id: client.id, ...(runProfile ? { runProfile } : {}) }
    if (!refresh) return { access_token: accessToken(claims), token_type: "Bearer", expires_in: ACCESS_SECONDS, scope, ...(exchanged ? { issued_token_type: ACCESS_TOKEN_TYPE } : {}) }
    const secret = b64(randomBytes(32))
    const id = grantId ?? b64(randomBytes(12))
    const at = now()
    const kept = grantId ? ((await readGrant(id)) ?? null) : null
    const grant: Grant = kept
      ? { ...kept, used: at, hash: sha256(secret), previous: { hash: kept.hash, until: at + REUSE_GRACE_MS } }
      : { id, sub: identity.subject, ...(identity.email ? { email: identity.email } : {}), person: identity.person, clientId: client.id, clientName: client.name, scope, ...(runProfile ? { runProfile } : {}), resource, created: at, used: at, hash: sha256(secret) }
    await deps.grants().put(id, JSON.stringify(grant))
    return { access_token: accessToken({ ...claims, grant: id }), token_type: "Bearer", expires_in: ACCESS_SECONDS, refresh_token: `sbxr1.${id}.${secret}`, scope }
  }

  const readGrant = async (id: string): Promise<Grant | null> => {
    const raw = await deps.grants().get(id)
    if (!raw) return null
    try {
      return JSON.parse(raw) as Grant
    } catch {
      return null
    }
  }

  const token = async (request: Request, origin: string): Promise<Response> => {
    const type = request.headers.get("content-type") ?? ""
    const raw = await request.text()
    let form: URLSearchParams
    if (type.includes("application/json")) {
      try {
        form = new URLSearchParams(Object.entries(JSON.parse(raw) as Record<string, unknown>).map(([key, value]): [string, string] => [key, String(value)]))
      } catch {
        return oauthError("invalid_request", "the request is a form (application/x-www-form-urlencoded)")
      }
    } else form = new URLSearchParams(raw)
    const grantType = form.get("grant_type")

    if (grantType === TOKEN_EXCHANGE) {
      // A sign-in of the profiles' issuer, for a token of this server's: for a program that has one (`sbx login`).
      const subject = form.get("subject_token") ?? ""
      const subjectType = form.get("subject_token_type")
      if (!subject || (subjectType !== ID_TOKEN_TYPE && subjectType !== "urn:ietf:params:oauth:token-type:jwt")) return oauthError("invalid_request", `subject_token is an ID token of the profiles' issuer, subject_token_type ${ID_TOKEN_TYPE}`)
      const profile = form.get("run_profile")
      const resource = resourceOf(form.get("resource") ?? form.get("audience"), origin, profile ?? undefined)
      if (!resource) return oauthError("invalid_target", profile ? `this server gives tokens for ${origin}${MCP_PATH} or ${runResourceOf(origin, profile)} only` : `this server gives tokens for ${origin}${MCP_PATH} only`)
      let identity: Identity
      try {
        const accessFrom = form.get("access_token") ?? request.headers.get("x-sbx-access-token") ?? undefined
        const signedIn = await deps.exchange(subject, accessFrom ?? undefined)
        identity = deps.admit({ ...(signedIn.email ? { email: signedIn.email } : {}), subject: signedIn.subject, person: signedIn.person })
      } catch (cause) {
        return oauthError("invalid_grant", cause instanceof Error ? cause.message : String(cause))
      }
      if (profile !== null && (!profile || !await canReadRuns(identity, profile))) return oauthError("invalid_scope", "This profile does not accept runs for this person.")
      return json(await tokens(identity, { id: form.get("client_id") || "token-exchange", name: "a program" }, profile ? SCOPES.read : scopesOf(form.get("scope")), resource, origin, false, undefined, profile ?? undefined, true))
    }

    if (grantType === "authorization_code") {
      const client = await authenticated(request, form)
      if (client instanceof Response) return client
      const code = form.get("code") ?? ""
      const kept = codes.get(code)
      // A code is used once: a second try finds nothing.
      codes.delete(code)
      if (!kept || kept.until < now()) return oauthError("invalid_grant", "the code is unknown, used or too old: start again")
      if (kept.ask.clientId !== client.id) return oauthError("invalid_grant", "the code was given to another client")
      const redirect = form.get("redirect_uri")
      if (redirect !== null && redirect !== kept.ask.redirectUri) return oauthError("invalid_grant", "redirect_uri is not the one the code was asked with")
      const verifier = form.get("code_verifier") ?? ""
      if (!/^[A-Za-z0-9._~-]{43,128}$/.test(verifier) || !equal(sha256(verifier), kept.ask.challenge)) return oauthError("invalid_grant", "code_verifier does not match the code_challenge")
      const resource = form.get("resource")
      if (resource !== null && resourceOf(resource, origin, kept.ask.runProfile) !== kept.ask.resource) return oauthError("invalid_target", "resource is not the one the code was asked for")
      return json(await tokens(kept.identity, client, kept.ask.scope, kept.ask.resource, origin, client.refresh, undefined, kept.ask.runProfile, false))
    }

    if (grantType === "refresh_token") {
      const client = await authenticated(request, form)
      if (client instanceof Response) return client
      if (!client.refresh) return oauthError("unauthorized_client", "this client is not configured for refresh_token")
      const [prefix, id, secret] = (form.get("refresh_token") ?? "").split(".")
      if (prefix !== "sbxr1" || !id || !secret) return oauthError("invalid_grant", "that is not a refresh token of this server's")
      const grant = await readGrant(id)
      if (!grant || grant.clientId !== client.id) return oauthError("invalid_grant", "the refresh token is unknown or was ended: sign in again")
      if (grant.used + GRANT_SECONDS * 1000 < now()) {
        await deps.grants().delete(id)
        return oauthError("invalid_grant", "the refresh token went unused too long: sign in again")
      }
      const hash = sha256(secret)
      const current = equal(hash, grant.hash)
      const retried = !current && grant.previous && grant.previous.until > now() && equal(hash, grant.previous.hash)
      if (!current && !retried) {
        // A refresh token used again after it was replaced: someone else has it. The grant ends.
        await deps.grants().delete(id)
        deps.say(`mcp: a replaced refresh token of ${grant.email ?? grant.person} was used again; their grant to ${grant.clientName} is ended`)
        return oauthError("invalid_grant", "the refresh token was used already: sign in again")
      }
      let identity: Identity
      try {
        identity = deps.admit({ ...(grant.email ? { email: grant.email } : {}), subject: grant.sub, person: grant.person })
      } catch (cause) {
        await deps.grants().delete(id)
        return oauthError("invalid_grant", cause instanceof Error ? cause.message : String(cause))
      }
      // Fewer scopes may be asked for, never more.
      const asked = form.get("scope")
      const scope = asked ? asked.split(/\s+/).filter((one) => grant.scope.split(" ").includes(one)).join(" ") || grant.scope : grant.scope
      if (grant.runProfile && !await canReadRuns(identity, grant.runProfile)) return oauthError("invalid_grant", "This profile is no longer available.")
      return json(await tokens(identity, client, scope, grant.resource, origin, true, id, grant.runProfile))
    }

    return oauthError("unsupported_grant_type", "grant_type is authorization_code, refresh_token or token exchange")
  }

  /** RFC 7009: a refresh token's grant ends; an access token ends by itself within the hour. */
  const revoke = async (request: Request): Promise<Response> => {
    const form = new URLSearchParams(await request.text())
    const client = await authenticated(request, form)
    if (client instanceof Response) return client
    const [prefix, id] = (form.get("token") ?? "").split(".")
    if (prefix === "sbxr1" && id) {
      const grant = await readGrant(id)
      if (grant && grant.clientId === client.id) await deps.grants().delete(id)
    }
    return new Response(null, { status: 200, headers: { "cache-control": "no-store", ...CORS } })
  }

  /** A request of this server's (metadata, authorization, tokens); undefined for any other. */
  const handle = async (request: Request, url: URL, origin: string): Promise<Response | undefined> => {
    const path = url.pathname.replace(/\/+$/, "") || "/"
    const method = request.method
    const ours = path.startsWith("/oauth/") || path.startsWith("/.well-known/oauth-")
    if (!ours) return undefined
    if (method === "OPTIONS") return new Response(null, { status: 204, headers: CORS })
    if (path === `/.well-known/oauth-protected-resource${MCP_PATH}` || path === "/.well-known/oauth-protected-resource") return method === "GET" ? json(protectedResource(origin), 200, { "cache-control": "public, max-age=300" }) : oauthError("invalid_request", "GET only", 405)
    if (path === "/.well-known/oauth-authorization-server" || path === `/.well-known/oauth-authorization-server${MCP_PATH}`) return method === "GET" ? json(metadata(origin), 200, { "cache-control": "public, max-age=300" }) : oauthError("invalid_request", "GET only", 405)
    if (path === "/oauth/register") return method === "POST" ? register(request, origin) : oauthError("invalid_request", "POST only", 405)
    if (path === "/oauth/authorize") return method === "GET" ? authorize(request, url, origin) : method === "POST" ? decide(request, origin) : oauthError("invalid_request", "GET or POST", 405)
    if (path === "/oauth/token") return method === "POST" ? token(request, origin) : oauthError("invalid_request", "POST only", 405)
    if (path === "/oauth/revoke") return method === "POST" ? revoke(request) : oauthError("invalid_request", "POST only", 405)
    return json({ error: `there is nothing at ${method} ${path}` }, 404)
  }

  const granted = async (claims: TokenClaims) => {
    if (!claims.grant) return true
    const grant = await readGrant(claims.grant)
    return grant?.runProfile === claims.runProfile && grant?.sub === claims.sub && grant?.clientId === claims.client_id
  }
  return { handle, verify, granted, unauthorized, insufficient, metadata, protectedResource }
}
