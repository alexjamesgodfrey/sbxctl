/**
 * A sandbox's own sign-in to its control plane: a per-boot HMAC-SHA256 bearer token for
 * `(profile, sandbox, owner, bootId)`, minted where the sandbox is booted and checked where the
 * control plane runs (the same machine, or ones that share the key).
 *
 * A sandbox never receives a database URL or any credential of the profile; with this token it
 * can only do what a sandbox may: report telemetry (`POST /v1/telemetry/report`) and run the
 * commands a plugin marks `sandbox: true` (`POST /v1/call`), such as storing and searching
 * sessions. The in-sandbox `sbx` (src/guest) reads it from /run/sbx/token.
 *
 * A token may say what it is for (`use`). The sandbox's own has none. The edge sidecar's
 * (plugins/aws, `SBX_EDGE_TOKEN`) says "edge": with it the edge asks for the sandbox's identity
 * token (control/oidc.ts) and for nothing else, and the sandbox's own token cannot ask for that.
 */
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto"
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { envOf } from "../core/context.ts"
import { STATE_DIR } from "../core/host.ts"

export interface SandboxTokenClaims {
  readonly profile: string
  readonly sandbox: string
  readonly owner: string
  readonly bootId: string
  /** What the token is for, when not the sandbox's own: "edge" for the edge sidecar's. */
  readonly use?: string
  /**
   * An edge token's: the sandbox secrets its edge may fetch from the control plane, each the
   * maker's own or the team's (`[sandbox_secrets] store`, control/sandbox-secrets.ts). Said by the
   * control plane at boot, from the sandbox's spec, and signed with the rest.
   */
  readonly secrets?: Readonly<Record<string, SecretWhose>>
  readonly iat: number
  readonly exp: number
}

/** The `use` of the edge sidecar's token. */
export const EDGE_USE = "edge"

/** The engine's note (plugins.core) naming the boot whose edge token the control plane answers
 * (control/sandbox-secrets.ts): set as a wake begins, null when the sandbox stops or the wake
 * fails; left out on a record from before it was kept. */
export const EDGE_BOOT_NOTE = "edgeBoot"

/** Whose a secret an edge may fetch is: the sandbox's maker's own, or the team's. */
export type SecretWhose = "maker" | "team"

const MIN_KEY_LENGTH = 16

const validateKey = (key: string, source: string): string => {
  const trimmed = key.trim()
  if (trimmed.length < MIN_KEY_LENGTH) {
    throw new Error(`sandbox signing key from ${source} must be at least ${MIN_KEY_LENGTH} characters`)
  }
  return trimmed
}

/**
 * Resolve the control-plane HMAC signing key:
 * 1. Explicit `options.secret`
 * 2. `SBX_SANDBOX_SECRET`
 * 3. `SBX_SANDBOX_SECRET_FILE`
 * 4. `<stateDir>/control/sandbox-signing.key` (created atomically with mode 0600 on first use)
 */
export const resolveSigningKey = (options: { readonly secret?: string; readonly stateDir?: string } = {}): string => {
  if (options.secret !== undefined) return validateKey(options.secret, "options.secret")

  const envSecret = envOf("SBX_SANDBOX_SECRET")?.trim()
  if (envSecret) return validateKey(envSecret, "SBX_SANDBOX_SECRET")

  const envFile = envOf("SBX_SANDBOX_SECRET_FILE")?.trim()
  if (envFile) {
    return validateKey(readFileSync(envFile, "utf8"), `SBX_SANDBOX_SECRET_FILE (${envFile})`)
  }

  const keyPath = join(options.stateDir ?? STATE_DIR, "control", "sandbox-signing.key")
  if (existsSync(keyPath)) {
    return validateKey(readFileSync(keyPath, "utf8"), keyPath)
  }

  mkdirSync(dirname(keyPath), { recursive: true, mode: 0o700 })
  const generated = randomBytes(32).toString("hex")
  try {
    writeFileSync(keyPath, `${generated}\n`, { flag: "wx", mode: 0o600 })
    chmodSync(keyPath, 0o600)
    return generated
  } catch (cause) {
    if ((cause as NodeJS.ErrnoException)?.code === "EEXIST") {
      return validateKey(readFileSync(keyPath, "utf8"), keyPath)
    }
    throw cause
  }
}

export const signSandboxToken = (
  input: {
    readonly profile: string
    readonly sandbox: string
    readonly owner: string
    readonly bootId: string
    readonly use?: string
    readonly secrets?: Readonly<Record<string, SecretWhose>>
    readonly ttlSeconds?: number
    readonly nowSeconds?: number
    /** When it runs out, in place of `ttlSeconds` (a token signed again with more claims). */
    readonly expSeconds?: number
  },
  key?: string,
): string => {
  if (!input.profile || !input.sandbox || !input.bootId) {
    throw new Error("a sandbox token requires non-empty profile, sandbox, and bootId")
  }
  const signingKey = key ?? resolveSigningKey()
  const iat = Math.floor(input.nowSeconds ?? Date.now() / 1000)
  const ttl = Math.max(60, Math.floor(input.ttlSeconds ?? 90_000))
  const claims: SandboxTokenClaims = {
    profile: input.profile,
    sandbox: input.sandbox,
    owner: input.owner,
    bootId: input.bootId,
    ...(input.use ? { use: input.use } : {}),
    ...(input.secrets ? { secrets: { ...input.secrets } } : {}),
    iat,
    exp: input.expSeconds ?? iat + ttl,
  }
  const payload = Buffer.from(JSON.stringify(claims), "utf8").toString("base64url")
  const body = `v1.${payload}`
  const sig = createHmac("sha256", signingKey).update(body).digest("base64url")
  return `${body}.${sig}`
}

export const verifySandboxToken = (token: string, key?: string, nowSeconds?: number): SandboxTokenClaims | null => {
  if (typeof token !== "string") return null
  const parts = token.split(".")
  if (parts.length !== 3 || parts[0] !== "v1" || !parts[1] || !parts[2]) return null

  const body = `v1.${parts[1]}`
  let signingKey: string
  try {
    signingKey = key ?? resolveSigningKey()
  } catch {
    return null
  }
  const expected = createHmac("sha256", signingKey).update(body).digest("base64url")
  const actualBuf = Buffer.from(parts[2], "utf8")
  const expectedBuf = Buffer.from(expected, "utf8")
  if (actualBuf.length !== expectedBuf.length || !timingSafeEqual(actualBuf, expectedBuf)) return null

  let parsed: unknown
  try {
    parsed = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"))
  } catch {
    return null
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return null
  const obj = parsed as Record<string, unknown>

  if (
    typeof obj.profile !== "string" ||
    !obj.profile ||
    typeof obj.sandbox !== "string" ||
    !obj.sandbox ||
    typeof obj.owner !== "string" ||
    typeof obj.bootId !== "string" ||
    !obj.bootId ||
    typeof obj.iat !== "number" ||
    !Number.isFinite(obj.iat) ||
    typeof obj.exp !== "number" ||
    !Number.isFinite(obj.exp) ||
    (obj.use !== undefined && (typeof obj.use !== "string" || !obj.use))
  ) {
    return null
  }
  const secrets = obj.secrets
  if (
    secrets !== undefined &&
    (typeof secrets !== "object" || secrets === null || Array.isArray(secrets) || Object.values(secrets).some((whose) => whose !== "maker" && whose !== "team"))
  ) {
    return null
  }

  const now = nowSeconds ?? Date.now() / 1000
  if (obj.exp <= now) return null

  return {
    profile: obj.profile,
    sandbox: obj.sandbox,
    owner: obj.owner,
    bootId: obj.bootId,
    ...(typeof obj.use === "string" ? { use: obj.use } : {}),
    ...(secrets ? { secrets: secrets as Record<string, SecretWhose> } : {}),
    iat: obj.iat,
    exp: obj.exp,
  }
}

/**
 * An edge token signed again with the sandbox secrets its edge may fetch (`secrets`), the rest as
 * it was. Done where the sandbox's spec is made, which is what says which secrets those are.
 */
export const sealEdgeSecrets = (token: string, secrets: Readonly<Record<string, SecretWhose>>, key?: string): string => {
  const claims = verifySandboxToken(token, key)
  if (!claims || claims.use !== EDGE_USE) throw new Error("only an edge token is given the secrets its edge may fetch")
  return signSandboxToken({ profile: claims.profile, sandbox: claims.sandbox, owner: claims.owner, bootId: claims.bootId, use: EDGE_USE, secrets, nowSeconds: claims.iat, expSeconds: claims.exp }, key)
}
