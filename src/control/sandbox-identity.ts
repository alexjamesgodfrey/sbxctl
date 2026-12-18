/**
 * The control plane as an OpenID Connect issuer of sandbox identities.
 *
 * A service outside sbx can trust a sandbox without any secret of its own being kept in it: the
 * sandbox's edge sidecar (plugins/aws) asks the control plane for a short-lived JWT that says
 * which sandbox it is (`POST /v1/sandbox/identity-token`, with the edge's token, see
 * sandbox-token.ts), and trades that JWT at the service for a token of the service's own
 * (RFC 8693 token exchange), which it attaches to the sandbox's requests on the way out.
 * The service checks the JWT with the keys at `<issuer>/.well-known/jwks.json`.
 *
 * Tokens are signed with Ed25519 (EdDSA), from SBX_OIDC_KEY (a PEM), SBX_OIDC_KEY_FILE, or
 * `<stateDir>/control/oidc-signing.pem`; and, for services that don't take EdDSA (AWS STS), with
 * a P-256 key (ES256), from SBX_OIDC_ES256_KEY, SBX_OIDC_ES256_KEY_FILE, or
 * `<stateDir>/control/oidc-signing-es256.pem`. Each is made on first use, readable by its owner
 * only. Control planes that serve the same issuer share them.
 */
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign, type KeyObject } from "node:crypto"
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { envOf } from "../core/context.ts"
import type { Delegation } from "../core/delegation.ts"
import { STATE_DIR } from "../core/host.ts"

/** How long a sandbox identity token is good for, in seconds. */
export const IDENTITY_TTL_SECONDS = 300

/** What a person, profile and sandbox are called in a token's subject. */
export const IDENTITY_NAME_RE = /^[a-z0-9][a-z0-9._-]*$/

export const IDENTITY_CLAIMS = ["iss", "sub", "aud", "iat", "nbf", "exp", "jti", "sbx_person", "sbx_profile", "sbx_sandbox", "sbx_boot", "sbx_emails", "sbx_delegator", "sbx_on_behalf_of", "sbx_access"] as const

/** The algorithms the issuer signs with: EdDSA (Ed25519) by default, ES256 (P-256) for those
 * that don't take EdDSA. */
export type IdentityAlg = "EdDSA" | "ES256"

/** The audiences that get ES256 without asking: AWS STS takes no EdDSA. */
export const ES256_AUDIENCES: ReadonlySet<string> = new Set(["sts.amazonaws.com"])

const KEYS: Record<IdentityAlg, { readonly env: string; readonly file: string; readonly what: string; readonly ok: (k: KeyObject) => boolean; readonly make: () => KeyObject }> = {
  EdDSA: {
    env: "SBX_OIDC_KEY",
    file: "oidc-signing.pem",
    what: "Ed25519",
    ok: (k) => k.asymmetricKeyType === "ed25519",
    make: () => generateKeyPairSync("ed25519").privateKey,
  },
  ES256: {
    env: "SBX_OIDC_ES256_KEY",
    file: "oidc-signing-es256.pem",
    what: "P-256 (ES256)",
    ok: (k) => k.asymmetricKeyType === "ec" && k.asymmetricKeyDetails?.namedCurve === "prime256v1",
    make: () => generateKeyPairSync("ec", { namedCurve: "prime256v1" }).privateKey,
  },
}

const loadKey = (alg: IdentityAlg, pem: string, source: string): KeyObject => {
  let key: KeyObject
  try {
    key = createPrivateKey(pem)
  } catch (cause) {
    throw new Error(`the OIDC signing key from ${source} is not a PEM private key: ${cause instanceof Error ? cause.message : String(cause)}`)
  }
  if (!KEYS[alg].ok(key)) throw new Error(`the OIDC signing key from ${source} is ${key.asymmetricKeyType ?? "not asymmetric"}, not ${KEYS[alg].what}`)
  return key
}

/**
 * The control plane's key for sandbox identity tokens signed with `alg` (EdDSA by default):
 * 1. `SBX_OIDC_KEY` / `SBX_OIDC_ES256_KEY` (a PEM private key)
 * 2. `SBX_OIDC_KEY_FILE` / `SBX_OIDC_ES256_KEY_FILE`
 * 3. `<stateDir>/control/oidc-signing.pem` / `oidc-signing-es256.pem` (made atomically with
 *    mode 0600 on first use)
 */
export const resolveOidcKey = (options: { readonly stateDir?: string; readonly alg?: IdentityAlg } = {}): KeyObject => {
  const alg = options.alg ?? "EdDSA"
  const { env, file: name } = KEYS[alg]
  const pem = envOf(env)?.trim()
  if (pem) return loadKey(alg, pem.replace(/\\n/g, "\n"), env)
  const file = envOf(`${env}_FILE`)?.trim()
  if (file) return loadKey(alg, readFileSync(file, "utf8"), `${env}_FILE (${file})`)

  const path = join(options.stateDir ?? STATE_DIR, "control", name)
  if (existsSync(path)) return loadKey(alg, readFileSync(path, "utf8"), path)
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
  const made = KEYS[alg].make().export({ format: "pem", type: "pkcs8" }).toString()
  try {
    writeFileSync(path, made, { flag: "wx", mode: 0o600 })
    chmodSync(path, 0o600)
    return loadKey(alg, made, path)
  } catch (cause) {
    if ((cause as NodeJS.ErrnoException)?.code === "EEXIST") return loadKey(alg, readFileSync(path, "utf8"), path)
    throw cause
  }
}

export type PublicJwk =
  | { readonly kty: "OKP"; readonly crv: "Ed25519"; readonly x: string; readonly kid: string; readonly alg: "EdDSA"; readonly use: "sig" }
  | { readonly kty: "EC"; readonly crv: "P-256"; readonly x: string; readonly y: string; readonly kid: string; readonly alg: "ES256"; readonly use: "sig" }

/** The algorithm a key signs with. */
export const algOf = (key: KeyObject): IdentityAlg => (key.asymmetricKeyType === "ec" ? "ES256" : "EdDSA")

/** The key's public half as a JWK, its `kid` the RFC 7638 thumbprint (base64url SHA-256). */
export const publicJwk = (key: KeyObject): PublicJwk => {
  // RFC 7638: the required members, in lexicographic order, no whitespace.
  if (algOf(key) === "ES256") {
    const { x, y } = createPublicKey(key).export({ format: "jwk" }) as { x: string; y: string }
    const kid = createHash("sha256").update(JSON.stringify({ crv: "P-256", kty: "EC", x, y })).digest("base64url")
    return { kty: "EC", crv: "P-256", x, y, kid, alg: "ES256", use: "sig" }
  }
  const { x } = createPublicKey(key).export({ format: "jwk" }) as { x: string }
  const kid = createHash("sha256").update(JSON.stringify({ crv: "Ed25519", kty: "OKP", x })).digest("base64url")
  return { kty: "OKP", crv: "Ed25519", x, kid, alg: "EdDSA", use: "sig" }
}

/** `{ keys: [...] }`, what `/.well-known/jwks.json` answers: every key the issuer signs with. */
export const jwksOf = (...keys: ReadonlyArray<KeyObject>) => ({ keys: keys.map(publicJwk) })

/** What `/.well-known/openid-configuration` answers for `issuer`. */
export const discoveryOf = (issuer: string) => ({
  issuer,
  jwks_uri: `${issuer}/.well-known/jwks.json`,
  id_token_signing_alg_values_supported: ["EdDSA", "ES256"],
  subject_types_supported: ["public"],
  response_types_supported: ["id_token"],
  claims_supported: [...IDENTITY_CLAIMS],
})

/** An issuer as tokens name it: an http(s) URL with no trailing slash, query or fragment. */
export const normalIssuer = (raw: string): string => {
  const trimmed = raw.trim().replace(/\/+$/, "")
  let url: URL
  try {
    url = new URL(trimmed)
  } catch {
    throw new Error(`the OIDC issuer is a URL, not ${JSON.stringify(raw)}`)
  }
  if ((url.protocol !== "https:" && url.protocol !== "http:") || url.search || url.hash) throw new Error(`the OIDC issuer is an https URL with no query, not ${JSON.stringify(raw)}`)
  return trimmed
}

export interface IdentityInput {
  readonly issuer: string
  readonly audience: string
  readonly person: string
  readonly profile: string
  readonly sandbox: string
  readonly boot: string
  /** The addresses the control plane knows the person by (its auth's own list): `sbx_emails`,
   * left out when there are none. A service can ask that whoever trusts the subject is one. */
  readonly emails?: ReadonlyArray<string>
  /** A sandbox made for a delegator (core/delegation.ts): the token says whose behalf it acts on,
   * not a person, and has no person's emails. */
  readonly delegation?: Delegation
  readonly nowSeconds?: number
}

/** `sbx:<person>:<profile>/<sandbox>`, the token's `sub`. */
export const identitySubject = (person: string, profile: string, sandbox: string) => `sbx:${person}:${profile}/${sandbox}`

/** `sbx:@<delegator>:<on behalf of>:<profile>/<sandbox>`, a delegated sandbox's `sub`. No person's
 * name begins with @, so no person's sandbox has a subject like it. */
export const delegatedSubject = (d: Delegation, profile: string, sandbox: string) => `sbx:@${d.delegator}:${d.onBehalfOf}:${profile}/${sandbox}`

/** Why these can't be in a token, or null when they can. */
export const identityRefusal = (input: Pick<IdentityInput, "audience" | "person" | "profile" | "sandbox">): string | null => {
  if (!input.person) return "this sandbox has no owner (it was made on a control plane without sign-in), so it has no identity to sign"
  for (const [what, name] of [["owner", input.person], ["profile", input.profile], ["sandbox", input.sandbox]] as const) {
    if (!IDENTITY_NAME_RE.test(name)) return `the sandbox's ${what} ${JSON.stringify(name)} is not a name a token can carry (lowercase letters, digits, ., _ and -)`
  }
  if (input.profile.length > 63) return `the profile name ${input.profile} is longer than 63`
  if (!input.audience || input.audience.length > 512 || /[\s\u0000-\u001f\u007f]/.test(input.audience)) return 'the body is { "audience": "<who the token is for, such as https://auth.example.com>" }'
  return null
}

const b64 = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url")

/** Which algorithm a token for `audience` is signed with: ES256 when asked for, or for an
 * audience that takes no EdDSA (AWS STS); EdDSA otherwise. */
export const algFor = (audience: string, asked?: unknown): IdentityAlg =>
  asked === "ES256" || asked === "EdDSA" ? asked : ES256_AUDIENCES.has(audience) ? "ES256" : "EdDSA"

/** A sandbox identity token: a compact JWT signed with the key's algorithm (EdDSA or ES256),
 * good for IDENTITY_TTL_SECONDS. */
export const signIdentityToken = (input: IdentityInput, key: KeyObject): { readonly token: string; readonly expires_in: number } => {
  const why = identityRefusal(input)
  if (why) throw new Error(why)
  const iat = Math.floor(input.nowSeconds ?? Date.now() / 1000)
  const claims = {
    iss: input.issuer,
    sub: input.delegation ? delegatedSubject(input.delegation, input.profile, input.sandbox) : identitySubject(input.person, input.profile, input.sandbox),
    aud: input.audience,
    iat,
    nbf: iat,
    exp: iat + IDENTITY_TTL_SECONDS,
    jti: randomBytes(18).toString("base64url"),
    sbx_person: input.person,
    sbx_profile: input.profile,
    sbx_sandbox: input.sandbox,
    sbx_boot: input.boot,
    ...(input.delegation
      ? {
          sbx_emails: [],
          sbx_delegator: input.delegation.delegator,
          sbx_on_behalf_of: input.delegation.onBehalfOf,
          ...(input.delegation.access ? { sbx_access: input.delegation.access } : {}),
        }
      : input.emails?.length
        ? { sbx_emails: [...new Set(input.emails.map((one) => one.trim().toLowerCase()).filter(Boolean))] }
        : {}),
  }
  const alg = algOf(key)
  const head = `${b64({ alg, typ: "JWT", kid: publicJwk(key).kid })}.${b64(claims)}`
  // ES256's signature is r||s (IEEE P1363), as JWS wants, not DER.
  const signature = (alg === "ES256" ? sign("sha256", Buffer.from(head), { key, dsaEncoding: "ieee-p1363" }) : sign(null, Buffer.from(head), key)).toString("base64url")
  return { token: `${head}.${signature}`, expires_in: IDENTITY_TTL_SECONDS }
}
