/**
 * A stand-in OpenID Connect issuer, for trying a control plane by hand (TESTING.md, "A control
 * plane, and two people signed in to it"). It signs in whoever asks: a device code is approved at
 * once as ISSUER_EMAIL, and /mint?email= gives a token for anyone. Never for anything real.
 *
 *   ISSUER_PORT=8399 ISSUER_EMAIL=ada@example.com bun test/control-issuer.ts
 *
 * ISSUER_BARE=1: ID tokens without an email, which /userinfo then gives for the access token of
 * the same sign-in, as some issuers do.
 */
export {}

const port = Number(process.env.ISSUER_PORT ?? 8399)
const issuer = `http://127.0.0.1:${port}`
const subtle = crypto.subtle as unknown as {
  generateKey: (algorithm: unknown, extractable: boolean, usages: string[]) => Promise<{ publicKey: unknown; privateKey: unknown }>
  exportKey: (format: "jwk", key: unknown) => Promise<Record<string, unknown>>
  sign: (algorithm: unknown, key: unknown, data: Uint8Array) => Promise<ArrayBuffer>
}
const pair = await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])
const jwk = { ...(await subtle.exportKey("jwk", pair.publicKey)), kid: "test-1", alg: "EdDSA", use: "sig" }
const b64 = (data: Uint8Array | string) => Buffer.from(data as Uint8Array).toString("base64url")
const sign = async (claims: Record<string, unknown>) => {
  const head = b64(JSON.stringify({ alg: "EdDSA", kid: "test-1", typ: "JWT" }))
  const body = b64(JSON.stringify(claims))
  const sig = await subtle.sign({ name: "Ed25519" }, pair.privateKey, new TextEncoder().encode(`${head}.${body}`))
  return `${head}.${body}.${b64(new Uint8Array(sig))}`
}
const bare = process.env.ISSUER_BARE === "1"
const idToken = (email: string, aud: string, ttl = 3600) => {
  const now = Math.floor(Date.now() / 1000)
  return sign({ iss: issuer, aud, sub: `user-${email}`, ...(bare ? {} : { email, email_verified: true }), iat: now, exp: now + ttl })
}
const access = new Map<string, string>()
const devices = new Map<string, { email: string; aud: string }>()
const refreshes = new Map<string, { email: string; aud: string }>()
const json = (v: unknown, status = 200) => new Response(JSON.stringify(v), { status, headers: { "content-type": "application/json" } })
Bun.serve({
  hostname: "127.0.0.1",
  port,
  fetch: async (request) => {
    const url = new URL(request.url)
    if (url.pathname === "/.well-known/openid-configuration") {
      return json({ issuer, jwks_uri: `${issuer}/jwks`, token_endpoint: `${issuer}/token`, device_authorization_endpoint: `${issuer}/device/code`, userinfo_endpoint: `${issuer}/userinfo` })
    }
    if (url.pathname === "/jwks") return json({ keys: [jwk] })
    if (url.pathname === "/mint") return new Response(await idToken(url.searchParams.get("email")!, url.searchParams.get("aud") ?? "sbx", Number(url.searchParams.get("ttl") ?? 3600)))
    const form = request.method === "POST" ? new URLSearchParams(await request.text()) : new URLSearchParams()
    if (url.pathname === "/device/code") {
      const code = crypto.randomUUID()
      devices.set(code, { email: process.env.ISSUER_EMAIL ?? "alex@example.com", aud: form.get("client_id") ?? "sbx" })
      return json({ device_code: code, user_code: "TEST-CODE", verification_uri: `${issuer}/device`, verification_uri_complete: `${issuer}/device?user_code=TEST-CODE`, interval: 1, expires_in: 60 })
    }
    if (url.pathname === "/token") {
      const grant = form.get("grant_type")
      const found = grant === "refresh_token" ? refreshes.get(form.get("refresh_token") ?? "") : devices.get(form.get("device_code") ?? "")
      if (!found) return json({ error: "invalid_grant" }, 400)
      const refresh = crypto.randomUUID()
      refreshes.set(refresh, found)
      const opaque = crypto.randomUUID()
      access.set(opaque, found.email)
      return json({ id_token: await idToken(found.email, found.aud, Number(process.env.ISSUER_TTL ?? 3600)), access_token: opaque, refresh_token: refresh, expires_in: 86400 })
    }
    if (url.pathname === "/userinfo") {
      const email = access.get((request.headers.get("authorization") ?? "").replace(/^Bearer /, ""))
      return email ? json({ sub: `user-${email}`, email, email_verified: true }) : json({ error: "invalid_token" }, 401)
    }
    if (url.pathname === "/access") {
      const opaque = crypto.randomUUID()
      access.set(opaque, url.searchParams.get("email")!)
      return new Response(opaque)
    }
    return json({ error: "not found" }, 404)
  },
})
console.log(issuer)
