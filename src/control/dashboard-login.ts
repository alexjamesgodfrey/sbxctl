import { randomBytes } from "node:crypto"
import { discover } from "../auth/oidc.ts"
import type { SignIn } from "../core/auth.ts"

export type Tokens = { id_token?: string; access_token?: string; expires_in?: number }
export const nonce = () => randomBytes(32).toString("base64url")
const json = Response.json
const fail = (error: string, status = 400) => json({ error }, { status })
export const sessionCookie = (cookie: string, id: string, seconds: number) => ({
  "set-cookie": `${cookie}=${id}; Max-Age=${seconds}; Secure; HttpOnly; SameSite=Lax; Path=/`,
})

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

export async function accountPhoto(endpoint: string | undefined, tokens: Record<string, unknown>, email: string | null) {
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

/** Device sign-in for a preview or a control plane without a browser client. A waiting
 * cookie never authenticates. Exchange it for a new session only after verifying the user. */
export function deviceLogin(cookie: string) {
  const sessions = new Map<string, { code: string; interval: number; next: number; expires: number; issuer: string; client: string }>()
  return async (path: string, id: string, auth: SignIn, ready: (tokens: Tokens, userinfo?: string) => Promise<Response>) => {
    for (const [key, item] of sessions) if (item.expires <= Date.now()) sessions.delete(key)
    const session = sessions.get(id)
    if (path === "/poll" && (!session || session.issuer !== auth.issuer || session.client !== auth.clientId))
      return fail("Sign-in expired. Start again.")
    if (sessions.size >= 100 && path === "/sign-in") return fail("Too many sign-ins. Try again later.", 429)
    const { device_authorization_endpoint: start, token_endpoint: token, userinfo_endpoint } = await discover(auth.issuer)
    if (!start || !token) return fail("The issuer does not support device sign-in.", 502)
    if (path === "/sign-in") {
      const result = await postForm(start!, {
        client_id: auth.clientId,
        scope: auth.scopes.join(" "),
        ...(auth.audience ? { resource: auth.audience } : {}),
      })
      if (!result.device_code || !result.verification_uri) return fail(result.error_description ?? "Unable to start sign-in.", 502)
      const link = new URL(result.verification_uri_complete || result.verification_uri, auth.issuer)
      if (link.protocol !== "https:" && !["localhost", "127.0.0.1"].includes(link.hostname)) return fail("Invalid sign-in address.")
      const key = nonce(),
        interval = Math.max(1, result.interval || 5),
        ttl = Math.min(900, result.expires_in || 600)
      sessions.delete(id)
      sessions.set(key, {
        issuer: auth.issuer,
        client: auth.clientId,
        code: result.device_code,
        interval,
        next: Date.now() + interval * 1000,
        expires: Date.now() + ttl * 1000,
      })
      return json({ url: link.href, code: result.user_code, interval }, { headers: sessionCookie(cookie, key, ttl) })
    }
    if (path === "/poll" && session) {
      if (Date.now() < session.next) return json({ interval: session.interval })
      session.next = Date.now() + session.interval * 1000
      const result = await postForm(token!, {
        client_id: auth.clientId,
        device_code: session.code,
        grant_type: "urn:ietf:params:oauth:grant-type:device_code",
      })
      if (result.error === "slow_down") session.interval += 5
      if (["authorization_pending", "slow_down"].includes(result.error)) return json({ interval: session.interval })
      if (!sessions.delete(id) || !(result.id_token || result.access_token)) return fail("Sign-in expired or declined. Start again.")
      return ready(result, userinfo_endpoint)
    }
    return fail("Sign-in expired. Start again.")
  }
}
