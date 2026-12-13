// bun scripts/dashboard-dev.ts https://CONTROL [PUBLIC_ORIGIN]
// Only the dev dashboard. The tunnel gets no credentials from this machine.
import { randomBytes } from "node:crypto"
import { join } from "node:path"
import logos from "@iconify-json/logos/icons.json"
import { parse } from "smol-toml"
import { about, controlUrl, type About } from "../src/control/client.ts"
import { discover } from "../src/auth/oidc.ts"

type Session = { expires: number } & (
  | { kind: "waiting"; code: string; interval: number; next: number }
  | { kind: "ready"; headers: Record<string, string>; person: string; email: string | null; picture?: string }
)
type SignedIn = Extract<Session, { kind: "ready" }>
const assets = join(import.meta.dir, "dashboard")
const cookie = "__Host-sbx-dev"
const json = Response.json
const fail = (error: string, status = 400) => json({ error }, { status })
const nonce = () => randomBytes(32).toString("base64url")
const sessionCookie = (id: string, seconds: number) => ({
  "set-cookie": `${cookie}=${id}; Max-Age=${seconds}; Secure; HttpOnly; SameSite=Lax; Path=/`,
})

// Never forward an arbitrary request, cookie, origin, redirect or response header.
export function permitted(path: string, method: string) {
  if (path === "/v1/profiles" || path === "/v1/team") return ["GET", "POST"].includes(method)
  if (/^\/v1\/profiles\/[a-z][a-z0-9-]{0,19}$/.test(path)) return ["GET", "PATCH", "DELETE"].includes(method)
  if (/^\/v1\/team\/[a-zA-Z0-9._%+@-]+$/.test(path)) return ["PUT", "DELETE"].includes(method)
  return (
    method === "GET" &&
    (/^\/v1\/profiles\/[a-z][a-z0-9-]{0,19}\/history$/.test(path) || path === "/v1/dashboard/history" || path === "/v1/dashboard/sandboxes")
  )
}

// In 0.5.38 PATCH serializes a table as [v] instead of an inline TOML value.
// For compound settings use the same profile set command as the CLI.
function literal(value: unknown): string {
  if (Array.isArray(value)) return "[" + value.map(literal).join(", ") + "]"
  if (value && typeof value === "object") {
    return (
      "{ " +
      Object.entries(value)
        .map(([k, v]) => JSON.stringify(k) + " = " + literal(v))
        .join(", ") +
      " }"
    )
  }
  return JSON.stringify(value)
}

export function profileEdit(path: string, input: { set?: Record<string, unknown>; team?: boolean; unset?: string[] }) {
  const entries = Object.entries(input.set ?? {})
  if (entries.length !== 1 || input.unset?.length) return
  const [key, value] = entries[0]!
  if (!value || typeof value !== "object") return
  if (!/^[a-zA-Z_][\w-]*(?:\.[\w.-]+)?$/.test(key)) throw Error("Invalid setting name.")
  const profile = path.split("/").at(-1)!
  const toml = literal(value)
  parse("v = " + toml)
  return { profile, argv: ["profile", "set", profile, key, ...(input.team ? ["--team"] : []), "--json", "--", toml] }
}

async function postForm(url: string, fields: Record<string, string>) {
  const response = await fetch(url, {
    method: "POST",
    headers: { accept: "application/json" },
    body: new URLSearchParams(fields),
    redirect: "error",
    signal: AbortSignal.timeout(20_000),
  })
  return (await response.json()) as Record<string, any>
}

// Called only after /v1/me has accepted this sign-in. A photo is optional.
export function googlePhoto(value: unknown) {
  if (typeof value !== "string") return
  const url = URL.parse(value)
  if (url && url.protocol === "https:" && /^lh\d+\.googleusercontent\.com$/.test(url.hostname) && !url.username && !url.password && !url.port)
    return url.href
}

async function accountPhoto(endpoint: string | undefined, tokens: Record<string, unknown>, email: string | null) {
  let subject
  if (typeof tokens.id_token === "string") {
    try {
      const claims = JSON.parse(Buffer.from(tokens.id_token.split(".")[1]!, "base64url").toString())
      subject = claims.sub
      const picture = googlePhoto(claims.picture)
      if (picture) return picture
    } catch {
      /* The issuer may only return a picture at userinfo. */
    }
  }
  if (!endpoint || !tokens.access_token) return
  const res = await fetch(endpoint, {
    headers: { authorization: "Bearer " + tokens.access_token },
    redirect: "error",
    signal: AbortSignal.timeout(2500),
  })
  if (!res.ok) return
  const user = (await res.json()) as { sub?: string; email?: string; picture?: string }
  if (subject ? user.sub === subject : email && user.email?.toLowerCase() === email.toLowerCase()) return googlePhoto(user.picture)
}

// Limit /v1/config to repository names for the profiles this identity can use.
export function repositoriesOf(config: { profiles: Record<string, { sandbox?: { repo?: string; repos?: string[] } }> }) {
  return Object.fromEntries(
    Object.entries(config.profiles).map(([name, { sandbox }]) => [
      name,
      {
        primary: typeof sandbox?.repo === "string" ? sandbox.repo : "",
        extra: Array.isArray(sandbox?.repos) ? sandbox.repos.filter((repo) => typeof repo === "string") : [],
      },
    ]),
  )
}

export async function preview(control: string, origin: string) {
  const info = await about(control)
  const auth = info.signIn
  if (auth?.kind !== "oidc") throw Error("Use a control plane with OIDC sign-in.")
  const { device_authorization_endpoint: start, token_endpoint: token, userinfo_endpoint } = await discover(auth.issuer)
  if (!start || !token) throw Error("This issuer has no device sign-in.")
  const sessions = new Map<string, Session>()
  const sweep = setInterval(() => {
    for (const [key, session] of sessions) if (session.expires <= Date.now()) sessions.delete(key)
  }, 60_000)
  sweep.unref()
  const stop = () => {
    clearInterval(sweep)
    sessions.clear()
  }

  async function handle(req: Request, scriptNonce: string): Promise<Response> {
    const url = new URL(req.url)
    const path = url.pathname
    const method = req.method
    const id = new Bun.CookieMap(req.headers.get("cookie") ?? "").get(cookie) ?? ""
    const found = sessions.get(id)
    const session = found && found.expires > Date.now() ? found : undefined
    if (req.headers.get("host") !== new URL(origin).host) return fail("Unknown host", 403)
    if (method === "GET") {
      if (path === "/" || path === "/dashboard") {
        if (session?.kind === "ready") {
          const check = await fetch(control + "/v1/me", { headers: session.headers, redirect: "error", signal: AbortSignal.timeout(20_000) })
          if (check.ok) return page(await about(control), control, auth!.issuer, session, scriptNonce)
          if (check.status !== 401 && check.status !== 403) return fail("Unable to verify access. Try again.", 502)
          sessions.delete(id)
        }
        const html = await Bun.file(join(assets, "sign-in.html")).text()
        return new Response(
          html.replace("__NONCE__", scriptNonce).replace("__ISSUER__", () => Bun.escapeHTML(auth!.issuer)),
          {
            headers: { "content-type": "text/html; charset=utf-8" },
          },
        )
      }
      if (path === "/inter.woff2")
        return new Response(Bun.file(join(import.meta.dir, "../node_modules/@fontsource-variable/inter/files/inter-latin-wght-normal.woff2")))
      if (session?.kind !== "ready") return fail("Sign in to continue.", 401)
      if (/^\/((app|map|settings|team|ui|repos)\.js|style\.css|marks\/(rex|modal|exe|t3)\.png)$/.test(path)) {
        return new Response(Bun.file(join(assets, path)))
      }
      const icon = path.match(/^\/(?:icons|logos)\/([a-z0-9-]+)\.svg$/)?.[1]
      if (icon) {
        const logo = (logos.icons as Record<string, { body: string; width?: number; height?: number }>)[icon]
        if (path.startsWith("/logos/") && logo)
          return new Response(
            `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${logo.width ?? 256} ${logo.height ?? 256}">${logo.body}</svg>`,
            { headers: { "content-type": "image/svg+xml" } },
          )
        const svg = Bun.file(join(import.meta.dir, "../node_modules/lucide-static/icons", icon + ".svg"))
        if (await svg.exists()) return new Response(svg)
      }
    }
    if (
      (req.headers.get("sec-fetch-site") ?? "same-origin") !== "same-origin" ||
      (method !== "GET" && (req.headers.get("origin") !== origin || req.headers.get("content-type") !== "application/json"))
    ) {
      return fail("Open the dashboard on its own host.", 403)
    }
    if (path === "/sign-out" && method === "POST") {
      sessions.delete(id)
      return json({}, { headers: sessionCookie("", 0) })
    }
    if (path === "/sign-in" && method === "POST") {
      if (sessions.size >= 100) return fail("Too many sign-ins. Try again later.", 429)
      const result = await postForm(start!, {
        client_id: auth!.clientId,
        scope: auth!.scopes.join(" "),
        ...(auth!.audience ? { resource: auth!.audience } : {}),
      })
      if (!result.device_code || !result.verification_uri) return fail(result.error_description ?? "Unable to start sign-in.", 502)
      const link = new URL(result.verification_uri_complete || result.verification_uri, auth!.issuer)
      if (link.protocol !== "https:" && !["localhost", "127.0.0.1"].includes(link.hostname)) return fail("Invalid sign-in address.")
      const key = nonce(),
        interval = Math.max(1, result.interval || 5),
        ttl = Math.min(900, result.expires_in || 600)
      sessions.delete(id)
      sessions.set(key, {
        kind: "waiting",
        code: result.device_code,
        interval,
        next: Date.now() + interval * 1000,
        expires: Date.now() + ttl * 1000,
      })
      return json({ url: link.href, code: result.user_code, interval }, { headers: sessionCookie(key, ttl) })
    }
    if (path === "/poll" && method === "POST" && session?.kind === "waiting") {
      if (Date.now() < session.next) return json({ interval: session.interval })
      session.next = Date.now() + session.interval * 1000
      const result = await postForm(token!, {
        client_id: auth!.clientId,
        device_code: session.code,
        grant_type: "urn:ietf:params:oauth:grant-type:device_code",
      })
      if (result.error === "slow_down") session.interval += 5
      if (["authorization_pending", "slow_down"].includes(result.error)) return json({ interval: session.interval })
      if (!sessions.delete(id) || !(result.id_token || result.access_token)) return fail("Sign-in expired or declined. Start again.")
      const headers = {
        authorization: "Bearer " + (result.id_token ?? result.access_token),
        ...(result.id_token && result.access_token ? { "x-sbx-access-token": result.access_token } : {}),
      }
      const check = await fetch(control + "/v1/me", { headers, redirect: "error", signal: AbortSignal.timeout(20_000) })
      if (!check.ok) return fail("This account does not have access to the control plane.", 403)
      const me = (await check.json()) as { person: string; email: string | null }
      const key = nonce(),
        ttl = Math.min(3600, result.expires_in || 3600)
      const picture = await accountPhoto(userinfo_endpoint, result, me.email).catch(() => undefined)
      sessions.set(key, { kind: "ready", expires: Date.now() + ttl * 1000, headers, person: me.person, email: me.email, picture })
      return json({ ready: true }, { headers: sessionCookie(key, ttl) })
    }
    if (session?.kind !== "ready") return fail("Sign in to continue.", 401)
    if (path === "/repositories" && method === "GET") {
      const response = await fetch(control + "/v1/config", { headers: session.headers, redirect: "error", signal: AbortSignal.timeout(30_000) })
      if (!response.ok) return fail("Could not load additional repositories.", response.status)
      return json(repositoriesOf((await response.json()) as Parameters<typeof repositoriesOf>[0]))
    }
    if (!permitted(path, method)) return fail("No such dashboard action.", 404)
    const body = method === "GET" ? undefined : await req.text()
    let edit
    if (method === "PATCH") {
      try {
        edit = profileEdit(path, JSON.parse(body!))
      } catch {
        return fail("Expected a valid profile setting. Use JSON without null values.")
      }
    }
    const response = await fetch(control + (edit ? "/v1/call" : path + url.search), {
      method: edit ? "POST" : method,
      headers: { ...session.headers, "content-type": "application/json" },
      body: edit ? JSON.stringify(edit) : body,
      signal: AbortSignal.timeout(60_000),
      redirect: "error",
    })
    if (response.status === 401) sessions.delete(id)
    if (!response.headers.get("content-type")?.includes("application/json")) return fail(`Control plane returned HTTP ${response.status}.`, 502)
    if (edit && response.ok) {
      const done = (await response.json()) as { exit: number; document: unknown; stderr: string }
      return done.exit === 0 ? json({ changes: [done.document] }) : fail(done.stderr || "The setting was refused.")
    }
    return new Response(response.body, { status: response.status, headers: { "content-type": "application/json" } })
  }
  return {
    stop,
    async fetch(req: Request) {
      const value = nonce()
      const response = await handle(req, value).catch(() => fail("Could not reach the control plane or sign-in service. Try again.", 502))
      response.headers.set("cache-control", "no-store")
      response.headers.set("referrer-policy", "no-referrer")
      response.headers.set("x-content-type-options", "nosniff")
      response.headers.set(
        "content-security-policy",
        `default-src 'self'; img-src 'self' https://*.googleusercontent.com; script-src 'self' 'nonce-${value}'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'`,
      )
      return response
    },
  }
}

async function page(info: About, control: string, issuer: string, session: SignedIn, value: string) {
  const context = JSON.stringify({
    control,
    version: info.version,
    count: info.profiles.length,
    apiBase: "/v1/dashboard",
    workspace: true,
    issuer,
    signedIn: true,
    person: session.person,
    picture: session.picture,
    email: session.email,
    expires: session.expires,
  }).replaceAll("<", "\\u003c")
  const html = await Bun.file(join(import.meta.dir, "../src/control/dashboard-ui.txt")).text()
  return new Response(
    html
      .replace("__DASHBOARD_CONTEXT__", () => context)
      .replace('<script type="module">', `<script nonce="${value}" type="module">`)
      .replace("</head>", '<link rel="stylesheet" href="/style.css"></head>'),
    { headers: { "content-type": "text/html; charset=utf-8" } },
  )
}

if (import.meta.main) {
  const port = Number(process.env.PORT ?? 8472)
  const origin = new URL(process.argv[3] ?? `http://127.0.0.1:${port}`).origin
  const app = await preview(controlUrl(process.argv[2] ?? ""), origin)
  Bun.serve({ port, hostname: "127.0.0.1", development: false, idleTimeout: 75, maxRequestBodySize: 1024 * 1024, fetch: app.fetch })
  console.log(origin + "/dashboard")
}
