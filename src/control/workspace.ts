import { controlStack } from "./stack.ts"
import type { ProfileConfig } from "../core/config.ts"
import { collectPluginUiCatalog, marks } from "./marks.ts"
import { accountPhoto, nonce, sessionCookie, type Tokens } from "./dashboard-login.ts"
import { cookies, SESSION_COOKIE } from "./gateway.ts"
import { latestVersion } from "../update.ts"
import pkg from "../../package.json" with { type: "json" }
import dashboard from "./dashboard-ui.txt" with { type: "text" }
import signIn from "./workspace/sign-in.txt" with { type: "text" }
import icons from "./workspace/icons.json" with { type: "json" }
import app from "./workspace/app.js" with { type: "file" }
import map from "./workspace/map.js" with { type: "file" }
import settings from "./workspace/settings.js" with { type: "file" }
import repos from "./workspace/repos.js" with { type: "file" }
import team from "./workspace/team.js" with { type: "file" }
import webhooks from "./workspace/webhooks.js" with { type: "file" }
import ui from "./workspace/ui.js" with { type: "file" }
import css from "./workspace/style.css" with { type: "file" }
import inter from "./workspace/inter.woff2" with { type: "file" }
import rex from "./workspace/marks/rex.png" with { type: "file" }
import modal from "./workspace/marks/modal.png" with { type: "file" }
import exe from "./workspace/marks/exe.png" with { type: "file" }
import t3 from "./workspace/marks/t3.png" with { type: "file" }

const files: Record<string, string> = {
  "app.js": app,
  "map.js": map,
  "ui.js": ui,
  "settings.js": settings,
  "team.js": team,
  "webhooks.js": webhooks,
  "repos.js": repos,
  "style.css": css,
  "inter.woff2": inter,
  "marks/rex.png": rex,
  "marks/exe.png": exe,
  "marks/modal.png": modal,
  "marks/t3.png": t3,
}

/** Every file `asset` has. */
export const assetNames: ReadonlyArray<string> = ["marks.js", ...Object.keys(files), ...Object.keys(icons)]

export function asset(name: string) {
  const headers = { "cache-control": "private, no-cache", "x-content-type-options": "nosniff", "cross-origin-resource-policy": "same-origin" }
  if (name === "marks.js")
    return new Response(`export default ${JSON.stringify(marks)}`, { headers: { ...headers, "content-type": "text/javascript" } })
  if (Object.hasOwn(files, name)) return new Response(Bun.file(files[name]!), { headers })
  if (Object.hasOwn(icons, name))
    return new Response(icons[name as keyof typeof icons], { headers: { ...headers, "content-type": "image/svg+xml" } })
  return new Response(null, { status: 404 })
}

// The portable catalog embeds each image once. Clients need neither dashboard
// cookies nor one HTTP request per plugin. Only static, shipped assets go in it,
// alongside sanitized public UI metadata declared by active plugins.
let staticCatalog: Promise<{ marks: typeof marks; images: Record<string, string> }> | undefined
async function baseCatalog() {
  return (staticCatalog ??= (async () => {
    const images: Record<string, string> = {}
    for (const path of new Set(Object.values(marks).map((mark) => mark.asset))) {
      const image = asset(path)
      if (!image.ok) throw Error(`Missing mark: ${path}`)
      const type = path.endsWith(".png") ? "image/png" : "image/svg+xml"
      images[path] = `data:${type};base64,${Buffer.from(await image.arrayBuffer()).toString("base64")}`
    }
    return { marks, images }
  })())
}

export async function markCatalog(profiles?: Iterable<ProfileConfig>) {
  const base = await baseCatalog()
  const plugins = collectPluginUiCatalog(
    (function* () {
      if (!profiles) return
      for (const profile of profiles) yield* profile.plugins
    })(),
  )
  return JSON.stringify({ ...base, plugins })
}

function html(body: string, key: string) {
  return new Response(body, {
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "referrer-policy": "no-referrer",
      "x-content-type-options": "nosniff",
      "content-security-policy": `default-src 'self'; img-src 'self' https://*.googleusercontent.com; script-src 'self' 'nonce-${key}'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'`,
    },
  })
}

/** The device sign-in page; `unclaimed`: the control plane has no one yet, and asks for its setup code. */
export function identityPage(issuer: string, unclaimed = false, assets = "/dashboard/assets/") {
  const key = nonce()
  return html(
    signIn
      .replace("__NONCE__", key)
      .replace("/inter.woff2", `${assets}inter.woff2`)
      .replace('id="login"', `id="login" data-native="true"${unclaimed ? ' data-unclaimed="true"' : ""}`)
      .replace("__ISSUER__", () => Bun.escapeHTML(issuer)),
    key,
  )
}

export function workspacePage(context: Record<string, unknown>, assets = "/dashboard/assets/") {
  const key = nonce()
  const data = JSON.stringify({ stack: controlStack(), ...context, version: pkg.version, workspace: true, signedIn: true, apiBase: "/dashboard/api", assets }).replaceAll(
    "<",
    "\\u003c",
  )
  return html(
    dashboard
      .replace('<script type="module">', `<script nonce="${key}" type="module">`)
      .replace("</head>", `<link rel="stylesheet" href="${assets}style.css"></head>`)
      .replace("__DASHBOARD_CONTEXT__", () => data),
    key,
  )
}

export type BrowserLogin = { host: string; token: string; accessToken?: string; clientId?: string; picture?: string; expires: number }
// Gateway routing uses the DNS name. A browser origin also includes a nonstandard port.
export const dashboardHost = (request: Request) => (request.headers.get("host") ?? new URL(request.url).host).toLowerCase().replace(/:443$/, "")
export const browserId = (request: Request) => cookies(request.headers.get("cookie")).get(SESSION_COOKIE) ?? ""

/** Keep credentials off the page and out of the cookie. Only dashboard routes associate a
 * request with a browser login. A normal /v1 request still needs its own bearer token. */
export function browserSessions() {
  const logins = new Map<string, BrowserLogin>()
  const sweep = setInterval(() => {
    for (const [key, item] of logins) if (item.expires <= Date.now()) logins.delete(key)
  }, 60_000)
  sweep.unref()
  return {
    async create(host: string, tokens: Tokens, userinfo: string | undefined, email: string | null, clientId?: string) {
      const token = tokens.id_token || tokens.access_token
      if (!token || logins.size >= 5000) throw Error("Unable to start a dashboard session.")
      const key = nonce()
      const picture = await accountPhoto(userinfo, tokens, email).catch(() => undefined)
      const ttl = Math.min(3600, tokens.expires_in || 3600)
      logins.set(key, { host, token, clientId, picture, accessToken: tokens.access_token, expires: Date.now() + ttl * 1000 })
      return sessionCookie(SESSION_COOKIE, key, ttl)["set-cookie"]
    },
    read(request: Request, api: boolean) {
      const session = logins.get(browserId(request))
      if (!session || session.host !== dashboardHost(request) || session.expires <= Date.now()) return
      const origin = request.headers.get("origin")
      const site = request.headers.get("sec-fetch-site")
      if (api && ((origin && origin !== "https://" + session.host) || (site && site !== "same-origin"))) return
      return session
    },
    end(request: Request) {
      logins.delete(browserId(request))
    },
    stop() {
      clearInterval(sweep)
      logins.clear()
    },
  }
}

let cached: { until: number; result: Promise<string | null> } | undefined
export function availableRelease() {
  if (!cached || Date.now() > cached.until) {
    const result = latestVersion(AbortSignal.timeout(3500))
      .then((tag) => (/^v\d+\.\d+\.\d+$/.test(tag) && Bun.semver.order(tag.slice(1), pkg.version) > 0 ? tag : null))
      .catch(() => null)
    cached = { until: Date.now() + 3600_000, result }
  }
  return cached.result
}
