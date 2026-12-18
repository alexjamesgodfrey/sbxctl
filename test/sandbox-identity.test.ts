/**
 * The control plane as an OIDC issuer of sandbox identities (src/control/sandbox-identity.ts):
 * its key, its discovery documents, the tokens it signs and who may ask for one (only a sandbox's
 * edge, with its token of `use` "edge"; and the sandbox's own token may not). The tokens are
 * checked with WebCrypto against the JWKS the server answers, not with the code that signed them.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { createPrivateKey, createPublicKey, generateKeyPairSync } from "node:crypto"
import { mkdtempSync, realpathSync, statSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import type { Sandbox } from "../src/core/state.ts"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-identity-test-")))
process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")
for (const name of ["SBX_OIDC_KEY", "SBX_OIDC_KEY_FILE", "SBX_OIDC_ES256_KEY", "SBX_OIDC_ES256_KEY_FILE", "SBX_OIDC_ISSUER", "SBX_SANDBOX_CONTROL_URL", "SBX_CONTROL_PUBLIC_URL", "SBX_SANDBOX_SECRET", "SBX_SANDBOX_SECRET_FILE"]) delete process.env[name]

const { EDGE_USE, signSandboxToken, verifySandboxToken } = await import("../src/control/sandbox-token.ts")
const identity = await import("../src/control/sandbox-identity.ts")
const { serve } = await import("../src/control/server.ts")
const { oidc } = await import("../src/auth/oidc.ts")
const { rootFromInput } = await import("../src/core/config.ts")
const state = await import("../src/core/state.ts")
const { fakeProvider } = await import("./fake-provider.ts")

const SECRET = "identity-test-hmac-signing-key-0123456789"
const parts = (jwt: string) => {
  const [h, p, s] = jwt.split(".")
  return { header: JSON.parse(Buffer.from(h!, "base64url").toString()), payload: JSON.parse(Buffer.from(p!, "base64url").toString()), signed: `${h}.${p}`, signature: Buffer.from(s!, "base64url") }
}
/** Whether `jwt` is signed by a key of `jwks`, checked with WebCrypto, by the key's own alg. */
const verifies = async (jwt: string, jwks: { keys: ReadonlyArray<{ readonly kid?: unknown; readonly x?: unknown; readonly y?: unknown; readonly alg?: unknown }> }) => {
  const { header, signed, signature } = parts(jwt)
  const jwk = jwks.keys.find((k) => k.kid === header.kid)
  if (!jwk || jwk.alg !== header.alg) return false
  if (header.alg === "ES256") {
    const key = await crypto.subtle.importKey("jwk", { kty: "EC", crv: "P-256", x: jwk.x as string, y: jwk.y as string }, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"])
    return crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, signature, new TextEncoder().encode(signed))
  }
  const key = await crypto.subtle.importKey("jwk", { kty: "OKP", crv: "Ed25519", x: jwk.x as string }, { name: "Ed25519" }, false, ["verify"])
  return crypto.subtle.verify({ name: "Ed25519" }, key, signature, new TextEncoder().encode(signed))
}

describe("the sandbox token's use", () => {
  test("is kept when signed, read back, and absent from a sandbox's own token (which still verifies as before)", () => {
    const edge = signSandboxToken({ profile: "team", sandbox: "api", owner: "ada", bootId: "b", use: EDGE_USE }, SECRET)
    const own = signSandboxToken({ profile: "team", sandbox: "api", owner: "ada", bootId: "b" }, SECRET)
    expect(verifySandboxToken(edge, SECRET)?.use).toBe("edge")
    expect(verifySandboxToken(own, SECRET)).not.toHaveProperty("use")
    expect(JSON.parse(Buffer.from(own.split(".")[1]!, "base64url").toString())).not.toHaveProperty("use")
  })
})

describe("the signing key", () => {
  test("is made once, Ed25519, readable by its owner only, and the same thereafter", () => {
    const dir = join(TMP, "keys")
    const key = identity.resolveOidcKey({ stateDir: dir })
    expect(key.asymmetricKeyType).toBe("ed25519")
    expect(statSync(join(dir, "control", "oidc-signing.pem")).mode & 0o777).toBe(0o600)
    expect(identity.publicJwk(identity.resolveOidcKey({ stateDir: dir }))).toEqual(identity.publicJwk(key))
  })

  test("comes from SBX_OIDC_KEY before the file, and an RSA key is refused", () => {
    const pem = generateKeyPairSync("ed25519").privateKey.export({ format: "pem", type: "pkcs8" }).toString()
    process.env.SBX_OIDC_KEY = pem
    try {
      expect(identity.publicJwk(identity.resolveOidcKey({ stateDir: join(TMP, "keys") })).x).toBe(createPublicKey(pem).export({ format: "jwk" }).x!)
      process.env.SBX_OIDC_KEY = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey.export({ format: "pem", type: "pkcs8" }).toString()
      expect(() => identity.resolveOidcKey()).toThrow(/not Ed25519/)
    } finally {
      delete process.env.SBX_OIDC_KEY
    }
  })

  test("the ES256 one is P-256, in a file of its own, from SBX_OIDC_ES256_KEY first; an Ed25519 key is refused for it", () => {
    const dir = join(TMP, "keys-es")
    const key = identity.resolveOidcKey({ stateDir: dir, alg: "ES256" })
    expect(key.asymmetricKeyType).toBe("ec")
    expect(statSync(join(dir, "control", "oidc-signing-es256.pem")).mode & 0o777).toBe(0o600)
    expect(identity.publicJwk(identity.resolveOidcKey({ stateDir: dir, alg: "ES256" }))).toEqual(identity.publicJwk(key))
    expect(identity.publicJwk(key)).toMatchObject({ kty: "EC", crv: "P-256", alg: "ES256", use: "sig" })
    const pem = generateKeyPairSync("ec", { namedCurve: "prime256v1" }).privateKey.export({ format: "pem", type: "pkcs8" }).toString()
    process.env.SBX_OIDC_ES256_KEY = pem
    try {
      expect(identity.publicJwk(identity.resolveOidcKey({ stateDir: dir, alg: "ES256" })).kid).not.toBe(identity.publicJwk(key).kid)
      process.env.SBX_OIDC_ES256_KEY = generateKeyPairSync("ed25519").privateKey.export({ format: "pem", type: "pkcs8" }).toString()
      expect(() => identity.resolveOidcKey({ alg: "ES256" })).toThrow(/not P-256/)
      process.env.SBX_OIDC_ES256_KEY = generateKeyPairSync("ec", { namedCurve: "secp384r1" }).privateKey.export({ format: "pem", type: "pkcs8" }).toString()
      expect(() => identity.resolveOidcKey({ alg: "ES256" })).toThrow(/not P-256/)
    } finally {
      delete process.env.SBX_OIDC_ES256_KEY
    }
  })

  test("its kid is the RFC 7638 thumbprint", () => {
    // RFC 8037, appendix A.3: the thumbprint of its example Ed25519 key.
    const key = createPrivateKey({ key: { kty: "OKP", crv: "Ed25519", d: "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A", x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" }, format: "jwk" })
    expect(identity.publicJwk(key).kid).toBe("kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k")
  })
})

describe("identity tokens", () => {
  test("carry the contract's claims, for five minutes, and verify with the JWKS", async () => {
    const key = identity.resolveOidcKey({ stateDir: join(TMP, "keys") })
    const { token, expires_in } = identity.signIdentityToken({ issuer: "https://sbx.example.com", audience: "https://auth.example.com", person: "ada", profile: "team", sandbox: "api", boot: "b1", nowSeconds: 1_900_000_000 }, key)
    expect(expires_in).toBe(300)
    const { header, payload } = parts(token)
    expect(header).toEqual({ alg: "EdDSA", typ: "JWT", kid: identity.publicJwk(key).kid })
    expect(payload).toEqual({
      iss: "https://sbx.example.com", sub: "sbx:ada:team/api", aud: "https://auth.example.com",
      iat: 1_900_000_000, nbf: 1_900_000_000, exp: 1_900_000_300, jti: expect.stringMatching(/^[A-Za-z0-9_-]{22,}$/),
      sbx_person: "ada", sbx_profile: "team", sbx_sandbox: "api", sbx_boot: "b1",
    })
    expect(await verifies(token, identity.jwksOf(key))).toBe(true)
    expect(parts(identity.signIdentityToken({ issuer: "https://x", audience: "a", person: "ada", profile: "team", sandbox: "api", boot: "b" }, key).token).payload.jti).not.toBe(payload.jti)
  })

  test("for AWS STS are ES256 (it takes no EdDSA), and verify with the JWKS of both keys", async () => {
    const ed = identity.resolveOidcKey({ stateDir: join(TMP, "keys") })
    const es = identity.resolveOidcKey({ stateDir: join(TMP, "keys"), alg: "ES256" })
    expect(identity.algFor("sts.amazonaws.com")).toBe("ES256")
    expect(identity.algFor("https://auth.example.com")).toBe("EdDSA")
    expect(identity.algFor("https://auth.example.com", "ES256")).toBe("ES256")
    expect(identity.algFor("sts.amazonaws.com", "EdDSA")).toBe("EdDSA")
    const { token } = identity.signIdentityToken({ issuer: "https://sbx.example.com", audience: "sts.amazonaws.com", person: "ada", profile: "team", sandbox: "api", boot: "b1" }, es)
    const { header, payload, signature } = parts(token)
    expect(header).toEqual({ alg: "ES256", typ: "JWT", kid: identity.publicJwk(es).kid })
    // JWS wants r||s, 64 bytes, not DER.
    expect(signature.length).toBe(64)
    expect(payload).toMatchObject({ sub: "sbx:ada:team/api", aud: "sts.amazonaws.com" })
    expect(await verifies(token, identity.jwksOf(ed, es))).toBe(true)
    expect(await verifies(token, identity.jwksOf(ed))).toBe(false)
  })

  test("name the person's emails, lowercased, and leave sbx_emails out when there are none", () => {
    const key = identity.resolveOidcKey({ stateDir: join(TMP, "keys") })
    const base = { issuer: "https://x", audience: "a", person: "cole", profile: "team", sandbox: "api", boot: "b" }
    expect(parts(identity.signIdentityToken({ ...base, emails: ["Cole@SHV.com", "cole.christini@acme.example"] }, key).token).payload.sbx_emails).toEqual(["cole@shv.com", "cole.christini@acme.example"])
    expect(parts(identity.signIdentityToken({ ...base, emails: [] }, key).token).payload).not.toHaveProperty("sbx_emails")
  })

  test("the emails are each address the auth config names by itself that is that person's; no domain or pattern", () => {
    const auth = oidc({
      issuer: "https://auth.example.com", clientId: "sbx",
      allow: ["alex.godfrey@shv.com", "cole@shv.com", "cole.christini@acme.example", "*@wild.example"],
      allowDomain: "acme.example",
      admins: ["Ada@Example.com"],
      people: { "cole.christini@acme.example": "cole", "ops@example.com": "ada" },
    })
    // A name made from an email never takes one given to another: cole@shv.com and ada@example.com
    // aren't cole's and ada's until they are named so.
    expect(auth.emailsOf!("cole")).toEqual(["cole.christini@acme.example"])
    expect(auth.emailsOf!("alex-godfrey")).toEqual(["alex.godfrey@shv.com"])
    // ops@example.com is named "ada" by a line left behind: it may not sign in, so it is no one's.
    expect(auth.emailsOf!("ada")).toEqual(["ada@example.com"])
    // Named so (one person, two addresses): both.
    const named = oidc({ issuer: "https://auth.example.com", clientId: "sbx", allow: ["cole@shv.com", "cole.christini@acme.example"], people: { "cole.christini@acme.example": "cole", "cole@shv.com": "cole" } })
    expect(named.emailsOf!("cole")).toEqual(["cole.christini@acme.example", "cole@shv.com"])
    expect(auth.emailsOf!("cole-christini")).toEqual([])
    expect(auth.emailsOf!("nobody")).toEqual([])
  })

  test("are refused for names a subject can't carry, and without an audience", () => {
    expect(identity.identityRefusal({ audience: "a", person: "", profile: "team", sandbox: "api" })).toMatch(/no owner/)
    expect(identity.identityRefusal({ audience: "a", person: "Ada", profile: "team", sandbox: "api" })).toMatch(/owner/)
    expect(identity.identityRefusal({ audience: "a", person: "ada", profile: "x".repeat(64), sandbox: "api" })).toMatch(/longer than 63/)
    expect(identity.identityRefusal({ audience: "", person: "ada", profile: "team", sandbox: "api" })).toMatch(/audience/)
    expect(identity.identityRefusal({ audience: "https://auth.example.com", person: "ada.b", profile: "team", sandbox: "api-1" })).toBeNull()
  })
})

describe("the control plane", () => {
  let srv: ReturnType<typeof serve>
  let base = ""
  const store = new state.Store(":memory:")
  const now = Date.now() / 1000
  const sandbox = (name: string, owner: string): Sandbox => ({ name, profile: "team", repo: null, branch: null, workdir: "/work", status: "awake", instanceId: `i-${name}`, snapshotId: null, snapshotHistory: [], createdAt: now, wokeAt: now, sleptAt: null, kind: "dev", owner, rev: 0, plugins: {} })
  const edgeToken = (over: Partial<{ profile: string; sandbox: string; owner: string }> = {}) => signSandboxToken({ profile: "team", sandbox: "api", owner: "ada", bootId: "boot-1", use: EDGE_USE, ...over }, SECRET)
  const ask = (token: string | undefined, body: unknown = { audience: "https://auth.example.com" }, method = "POST") =>
    fetch(`${base}/v1/sandbox/identity-token`, { method, headers: { "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}) }, ...(method === "POST" ? { body: JSON.stringify(body) } : {}) })

  beforeAll(() => {
    store.put(sandbox("api", "ada"))
    store.put(sandbox("web", "bo"))
    const root = rootFromInput(join(TMP, "identity.ts"), { profiles: { team: { provider: fakeProvider().definition, cpu: 2, memoryMiB: 4096 } } })
    process.env.SBX_SANDBOX_CONTROL_URL = "https://sbx.example.com/"
    srv = serve({ root, host: "127.0.0.1", port: 0, say: () => {}, store, inProcess: true, wakeEveryMs: 0, telemetrySecret: SECRET })
    base = `http://127.0.0.1:${srv.server.port}`
  })
  afterAll(async () => {
    delete process.env.SBX_SANDBOX_CONTROL_URL
    await srv?.stop()
  })

  test("answers its discovery documents, public and cached, with the issuer sandboxes reach it at", async () => {
    const conf = await fetch(`${base}/.well-known/openid-configuration`)
    expect(conf.headers.get("cache-control")).toBe("public, max-age=300")
    expect(await conf.json()).toEqual({
      issuer: "https://sbx.example.com",
      jwks_uri: "https://sbx.example.com/.well-known/jwks.json",
      id_token_signing_alg_values_supported: ["EdDSA", "ES256"],
      subject_types_supported: ["public"],
      response_types_supported: ["id_token"],
      claims_supported: [...identity.IDENTITY_CLAIMS],
    })
    const jwks = await fetch(`${base}/.well-known/jwks.json`)
    expect(jwks.headers.get("cache-control")).toBe("public, max-age=300")
    const { keys } = (await jwks.json()) as { keys: Array<Record<string, unknown>> }
    expect(keys).toEqual([
      { kty: "OKP", crv: "Ed25519", x: expect.any(String), kid: expect.any(String), alg: "EdDSA", use: "sig" },
      { kty: "EC", crv: "P-256", x: expect.any(String), y: expect.any(String), kid: expect.any(String), alg: "ES256", use: "sig" },
    ])
    expect((await fetch(`${base}/.well-known/jwks.json`, { method: "POST" })).status).toBe(405)
  })

  test("SBX_OIDC_ISSUER wins", async () => {
    process.env.SBX_OIDC_ISSUER = "https://id.example.com"
    try {
      expect(((await (await fetch(`${base}/.well-known/openid-configuration`)).json()) as { issuer: string }).issuer).toBe("https://id.example.com")
    } finally {
      delete process.env.SBX_OIDC_ISSUER
    }
  })

  test("signs the edge's sandbox an identity token that verifies with its JWKS", async () => {
    const r = await ask(edgeToken())
    expect(r.status).toBe(200)
    const body = (await r.json()) as { token: string; expires_in: number }
    expect(body.expires_in).toBe(300)
    const { payload } = parts(body.token)
    expect(payload).toMatchObject({ iss: "https://sbx.example.com", sub: "sbx:ada:team/api", aud: "https://auth.example.com", sbx_person: "ada", sbx_profile: "team", sbx_sandbox: "api", sbx_boot: "boot-1" })
    expect(payload.exp - payload.iat).toBe(300)
    expect(await verifies(body.token, (await (await fetch(`${base}/.well-known/jwks.json`)).json()) as { keys: Array<Record<string, unknown>> })).toBe(true)
  })

  test("signs for AWS STS with ES256, by its audience or when asked; refuses an alg it has no key for", async () => {
    const jwks = (await (await fetch(`${base}/.well-known/jwks.json`)).json()) as { keys: Array<Record<string, unknown>> }
    const sts = await ask(edgeToken(), { audience: "sts.amazonaws.com" })
    expect(sts.status).toBe(200)
    const token = ((await sts.json()) as { token: string }).token
    expect(parts(token).header.alg).toBe("ES256")
    expect(parts(token).payload).toMatchObject({ sub: "sbx:ada:team/api", aud: "sts.amazonaws.com" })
    expect(await verifies(token, jwks)).toBe(true)
    const asked = ((await (await ask(edgeToken(), { audience: "https://auth.example.com", alg: "ES256" })).json()) as { token: string }).token
    expect(parts(asked).header.alg).toBe("ES256")
    expect(await verifies(asked, jwks)).toBe(true)
    expect((await ask(edgeToken(), { audience: "https://auth.example.com", alg: "RS256" })).status).toBe(400)
  })

  test("with sign-in, the token names the emails the control plane knows the person by", async () => {
    const root = rootFromInput(join(TMP, "identity-auth.ts"), {
      profiles: { team: { provider: fakeProvider().definition, cpu: 2, memoryMiB: 4096, auth: oidc({ issuer: "https://auth.example.com", clientId: "sbx", allow: ["ada.l@example.com", "bo@example.com"], people: { "ada.l@example.com": "ada" } }) } },
    })
    const signed = serve({ root, host: "127.0.0.1", port: 0, say: () => {}, store, inProcess: true, wakeEveryMs: 0, telemetrySecret: SECRET })
    try {
      const r = await fetch(`http://127.0.0.1:${signed.server.port}/v1/sandbox/identity-token`, { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${edgeToken()}` }, body: JSON.stringify({ audience: "https://auth.example.com" }) })
      expect(r.status).toBe(200)
      expect(parts(((await r.json()) as { token: string }).token).payload).toMatchObject({ sub: "sbx:ada:team/api", sbx_emails: ["ada.l@example.com"] })
      // Someone the profile no longer lets in (taken off the team): their edge token, though still
      // good for days, gets no identity, for any audience.
      for (const audience of ["https://auth.example.com", "sts.amazonaws.com"]) {
        const gone = await fetch(`http://127.0.0.1:${signed.server.port}/v1/sandbox/identity-token`, { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${edgeToken({ owner: "eve" })}` }, body: JSON.stringify({ audience }) })
        expect(gone.status).toBe(403)
        expect(((await gone.json()) as { error: string }).error).toContain("eve may no longer use profile team")
      }
    } finally {
      await signed.stop()
    }
  })

  test("refuses the sandbox's own token, a forged one, none, and a GET", async () => {
    const own = signSandboxToken({ profile: "team", sandbox: "api", owner: "ada", bootId: "boot-1" }, SECRET)
    expect((await ask(own)).status).toBe(403)
    expect((await ask(signSandboxToken({ profile: "team", sandbox: "api", owner: "ada", bootId: "b", use: "other" }, SECRET))).status).toBe(403)
    expect((await ask(signSandboxToken({ profile: "team", sandbox: "api", owner: "ada", bootId: "b", use: EDGE_USE }, "another-signing-key-0123456789abcdef"))).status).toBe(401)
    expect((await ask(undefined)).status).toBe(401)
    expect((await ask(edgeToken(), undefined, "GET")).status).toBe(405)
  })

  test("names the person the edge token was signed for: someone let in to another's sandbox is themselves", async () => {
    const r = await ask(edgeToken({ sandbox: "web", owner: "ada" }))
    expect(r.status).toBe(200)
    expect(parts(((await r.json()) as { token: string }).token).payload).toMatchObject({ sub: "sbx:ada:team/web", sbx_person: "ada", sbx_sandbox: "web" })
  })

  test("refuses a sandbox that is gone, a profile it doesn't serve, and no audience", async () => {
    expect((await ask(edgeToken({ sandbox: "gone" }))).status).toBe(403)
    expect((await ask(edgeToken({ profile: "other" }))).status).toBe(404)
    expect((await ask(edgeToken(), {})).status).toBe(400)
  })

  test("an edge token does nothing a sandbox's own token does", async () => {
    const edge = edgeToken()
    const report = await fetch(`${base}/v1/telemetry/report`, { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${edge}` }, body: "{}" })
    expect(report.status).toBe(403)
    const call = await fetch(`${base}/v1/call`, { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${edge}` }, body: JSON.stringify({ argv: ["wake", "api"] }) })
    expect(call.status).toBe(403)
    const board = await fetch(`${base}/v1/board/team/me/inbox`, { headers: { authorization: `Bearer ${edge}` } })
    expect(board.status).toBe(403)
  })
})
