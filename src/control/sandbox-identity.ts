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
 * The signing key is Ed25519, from SBX_OIDC_KEY (a PEM), SBX_OIDC_KEY_FILE, or
 * `<stateDir>/control/oidc-signing.pem` (made on first use, readable by its owner only). Control
 * planes that serve the same issuer share it.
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

const loadKey = (pem: string, source: string): KeyObject => {
  let key: KeyObject
  try {
    key = createPrivateKey(pem)
  } catch (cause) {
    throw new Error(`the OIDC signing key from ${source} is not a PEM private key: ${cause instanceof Error ? cause.message : String(cause)}`)
  }
  if (key.asymmetricKeyType !== "ed25519") throw new Error(`the OIDC signing key from ${source} is ${key.asymmetricKeyType ?? "not asymmetric"}, not Ed25519`)
  return key
}

/**
 * The control plane's Ed25519 key for sandbox identity tokens:
 * 1. `SBX_OIDC_KEY` (a PEM private key)
 * 2. `SBX_OIDC_KEY_FILE`
 * 3. `<stateDir>/control/oidc-signing.pem` (made atomically with mode 0600 on first use)
 */
export const resolveOidcKey = (options: { readonly stateDir?: string } = {}): KeyObject => {
  const pem = envOf("SBX_OIDC_KEY")?.trim()
  if (pem) return loadKey(pem.replace(/\\n/g, "\n"), "SBX_OIDC_KEY")
  const file = envOf("SBX_OIDC_KEY_FILE")?.trim()
  if (file) return loadKey(readFileSync(file, "utf8"), `SBX_OIDC_KEY_FILE (${file})`)

  const path = join(options.stateDir ?? STATE_DIR, "control", "oidc-signing.pem")
  if (existsSync(path)) return loadKey(readFileSync(path, "utf8"), path)
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
  const made = generateKeyPairSync("ed25519").privateKey.export({ format: "pem", type: "pkcs8" }).toString()
  try {
    writeFileSync(path, made, { flag: "wx", mode: 0o600 })
    chmodSync(path, 0o600)
    return loadKey(made, path)
  } catch (cause) {
    if ((cause as NodeJS.ErrnoException)?.code === "EEXIST") return loadKey(readFileSync(path, "utf8"), path)
    throw cause
  }
}

export interface PublicJwk {
  readonly kty: "OKP"
  readonly crv: "Ed25519"
  readonly x: string
  readonly kid: string
  readonly alg: "EdDSA"
  readonly use: "sig"
}

/** The key's public half as a JWK, its `kid` the RFC 7638 thumbprint (base64url SHA-256). */
export const publicJwk = (key: KeyObject): PublicJwk => {
  const { x } = createPublicKey(key).export({ format: "jwk" }) as { x: string }
  // RFC 7638: the required members, in lexicographic order, no whitespace.
  const kid = createHash("sha256").update(JSON.stringify({ crv: "Ed25519", kty: "OKP", x })).digest("base64url")
  return { kty: "OKP", crv: "Ed25519", x, kid, alg: "EdDSA", use: "sig" }
}

/** `{ keys: [...] }`, what `/.well-known/jwks.json` answers. */
export const jwksOf = (key: KeyObject) => ({ keys: [publicJwk(key)] })

/** What `/.well-known/openid-configuration` answers for `issuer`. */
export const discoveryOf = (issuer: string) => ({
  issuer,
  jwks_uri: `${issuer}/.well-known/jwks.json`,
  id_token_signing_alg_values_supported: ["EdDSA"],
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

/** A sandbox identity token: a compact JWT signed with EdDSA, good for IDENTITY_TTL_SECONDS. */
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
  const head = `${b64({ alg: "EdDSA", typ: "JWT", kid: publicJwk(key).kid })}.${b64(claims)}`
  const signature = sign(null, Buffer.from(head), key).toString("base64url")
  return { token: `${head}.${signature}`, expires_in: IDENTITY_TTL_SECONDS }
}
