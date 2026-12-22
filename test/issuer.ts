/** A stand-in OpenID Connect issuer in the test's own process: it signs whatever it is told. */
export interface Issuer {
  readonly origin: string
  /** An ID token for this email, made out to `sbx`, with `more` over its claims. */
  readonly token: (email: string, more?: Record<string, unknown>) => Promise<string>
  readonly as: (email: string, more?: Record<string, unknown>) => Promise<{ authorization: string }>
  readonly stop: () => void
}

export const testIssuer = async (): Promise<Issuer> => {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as unknown as CryptoKeyPair
  const jwk = { ...(await crypto.subtle.exportKey("jwk", pair.publicKey)), kid: "k1", alg: "EdDSA", use: "sig" }
  const b64 = (data: string | Uint8Array) => Buffer.from(data as Uint8Array).toString("base64url")
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch: (request): Response => {
      const path = new URL(request.url).pathname
      if (path === "/.well-known/openid-configuration") return Response.json({ issuer: origin, jwks_uri: `${origin}/jwks` })
      if (path === "/jwks") return Response.json({ keys: [jwk] })
      return new Response("not found", { status: 404 })
    },
  })
  const origin = `http://127.0.0.1:${server.port}`
  const token = async (email: string, more: Record<string, unknown> = {}) => {
    const at = Math.floor(Date.now() / 1000)
    const text = `${b64(JSON.stringify({ alg: "EdDSA", kid: "k1" }))}.${b64(JSON.stringify({ iss: origin, aud: "sbx", sub: `user-${email}`, email, email_verified: true, iat: at, exp: at + 3600, ...more }))}`
    return `${text}.${b64(new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, pair.privateKey, new TextEncoder().encode(text))))}`
  }
  return { origin, token, as: async (email, more) => ({ authorization: `Bearer ${await token(email, more)}` }), stop: () => void server.stop(true) }
}
